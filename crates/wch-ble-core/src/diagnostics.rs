//! Optional measurements for an authorized WCH bench.
//! The reader and GUI only enqueue small values. Neither waits for the writer.
mod audit;
use super::{Duration, Instant, Packet, SystemTime, UNIX_EPOCH};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, BufWriter, Write},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    thread,
};

#[derive(Clone)]
pub struct Monitor {
    start: Instant,
    detailed: bool,
    tx: SyncSender<(u64, Event)>,
    missed: Arc<AtomicU64>,
}

pub(super) enum Event {
    State(&'static str),
    Command(u8, bool),
    Written(u8, bool, bool),
    StopTimeout(u8),
    Route(u8, usize),
    Read(u8, Option<usize>, u64, usize),
    Parsed(u8, usize, usize, bool),
    Bad(u8, bool),
    Frame(u8, Frame),
    DecodeMismatch,
    Decoded(u8, u64, bool, Option<crate::integrity::Observation>),
    Packet(u8, bool, bool, Option<u64>, u64),
    Delivered(u8, u64, Option<u64>),
    Consumed(u64, usize, usize),
    Limit(usize),
    History(u8, usize),
    View(View),
}

#[derive(Clone, Copy, Default, Serialize)]
pub struct View {
    pub counts: [usize; 3],
    pub rows: usize,
    pub paused: bool,
    pub quiet: [bool; 3],
    pub limit: usize,
    pub done: bool,
    pub stored: usize,
    pub query_empty: bool,
    pub input_empty: bool,
    pub filter_revision: u64,
    pub filtering: bool,
    pub device_filter: bool,
    pub snapshot: bool,
    pub pause_cutoff: Option<usize>,
    pub page: &'static str,
    pub selected: Option<usize>,
    pub window_visible: Option<bool>,
    pub minimized: Option<bool>,
    pub maximized: bool,
    pub generation: u64,
}

impl Monitor {
    pub(super) fn emit(&self, event: Event) {
        let us = self.start.elapsed().as_micros() as u64;
        if self.tx.try_send((us, event)).is_err() {
            self.missed.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn decoded(&self, p: &Packet, raw: &[u8]) {
        if self.detailed {
            if p.ch != raw[8]
                || (p.error == Some("radio")) != (raw[9] != 0)
                || p.rssi != raw[12] as i8
                || p.aa != super::ADV
                || p.pdu != raw[14..]
            {
                self.emit(Event::DecodeMismatch);
            }
            self.emit(Event::Decoded(
                p.ch,
                signature(p),
                target(p),
                crate::integrity::parse(p),
            ));
        }
    }

    /// Compare the stored packet and one-based queue and store positions.
    pub fn received(&self, packet: &Packet, enqueued: usize, stored: usize) {
        self.emit(Event::Consumed(signature(packet), enqueued, stored));
    }
    pub fn request_stop(&self) {
        self.emit(Event::State("user_stop"));
    }
    pub fn discard_start(&self) {
        self.emit(Event::State("discarded"));
    }

    /// Sample unfiltered channel totals alongside the current projection.
    pub fn display(&self, view: View) {
        self.emit(Event::View(view));
    }
}

pub(super) fn start() -> Option<(Monitor, thread::JoinHandle<io::Result<()>>)> {
    let dir = PathBuf::from(std::env::var_os("WCH_BLE_DIAGNOSTICS")?);
    let detailed = std::env::var_os("WCH_BLE_INTEGRITY").as_deref() == Some("1".as_ref());
    start_in(dir, detailed)
        .inspect_err(|err| eprintln!("WCH_BLE_DIAGNOSTICS: {}", err.kind()))
        .ok()
}

pub(super) fn start_in(
    dir: PathBuf,
    detailed: bool,
) -> io::Result<(Monitor, thread::JoinHandle<io::Result<()>>)> {
    if !dir.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_micros();
    let path = dir.join(format!("live-{epoch}-{}.jsonl", std::process::id()));
    let file = File::create_new(&path)?;
    let audit = detailed.then(|| audit::Audit::new(&path)).transpose()?;
    let (tx, rx) = mpsc::sync_channel(8192);
    let missed = Arc::new(AtomicU64::new(0));
    let start = Instant::now();
    let monitor = Monitor {
        start,
        detailed,
        tx,
        missed: missed.clone(),
    };
    let worker = thread::Builder::new().spawn(move || {
        record(BufWriter::new(file), start, rx, &missed, audit)
            .inspect_err(|err| eprintln!("WCH_BLE_DIAGNOSTICS: {}", err.kind()))
    })?;
    Ok((monitor, worker))
}

pub(super) fn signature(p: &Packet) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut h = DefaultHasher::new();
    (p.us, p.ch, p.rssi, p.aa, &p.pdu, p.error).hash(&mut h);
    h.finish()
}

// Only classifications cross the thread boundary. No identifiers, PDU or USB payloads.
pub(super) enum Frame {
    Echo {
        mode: Option<u8>,
        paired: bool,
    },
    Data {
        channel: u8,
        tick: u32,
        pdu: Option<u8>,
        radio: bool,
    },
    Short(usize, Option<u8>),
    Twenty(usize, Option<u32>),
    Other(u8),
}

impl Frame {
    pub(super) fn classify(ch: u8, frame: &[u8]) -> Self {
        match frame[1] {
            1 => Self::Echo {
                mode: super::echo_mode(ch, frame),
                paired: super::selectors_match(frame),
            },
            16 if frame.len() >= 16 => Self::Data {
                channel: frame[8],
                tick: u32::from_le_bytes(frame[4..8].try_into().unwrap()),
                pdu: (frame[9] == 0 && frame.len() == 16 + frame[15] as usize)
                    .then_some(frame[14] & 15),
                radio: frame[9] != 0,
            },
            16 => Self::Short(frame.len() - 4, frame.get(8).copied()),
            32 => Self::Twenty(
                frame.len() - 4,
                frame
                    .get(4..8)
                    .map(|b| u32::from_le_bytes(b.try_into().unwrap())),
            ),
            kind => Self::Other(kind),
        }
    }
}

pub(super) fn target(p: &Packet) -> bool {
    p.error.is_none()
        && p.kind == "ADV_NONCONN_IND"
        && p.pdu.get(8..) == Some(b"\x02\x01\x04\x04\xffble\x04\x08abc".as_slice())
}

#[derive(Default, Serialize)]
struct Window {
    history_bytes: usize,
    starts: usize,
    stops: usize,
    started_writes: usize,
    stopped_writes: usize,
    write_failures: usize,
    stop_timeouts: usize,
    stop_retries: usize,
    stale_stop_ack: usize,
    reads: u64,
    empty: u64,
    bytes: u64,
    failures: u64,
    read_us: u64,
    max_read_us: u64,
    poll_us: u64,
    carry_in: usize,
    carry_peak: usize,
    carry_out: usize,
    fragments: u64,
    multiple: u64,
    bad_head: u64,
    bad_len: u64,
    frames: u64,
    start_ack: u64,
    stop_ack: u64,
    mismatch: u64,
    paired: u64,
    same: u64,
    before_ack: u64,
    after_stop: u64,
    other_adv: u64,
    non_adv: u64,
    short: u64,
    channels: BTreeMap<u8, u64>,
    short_lengths: BTreeMap<usize, u64>,
    short_channels: BTreeMap<u8, u64>,
    twenty: BTreeMap<usize, u64>,
    other: BTreeMap<u8, u64>,
    period_us: [u64; 3],
    tick_changes: u64,
    twenty_counter_changes: u64,
    radio: u64,
    after_stop_radio: u64,
    connect: u64,
    forwarded: u64,
    valid: u64,
    target: u64,
    blocked: u64,
    max_send_us: u64,
}

#[derive(Default, Serialize)]
struct Lane {
    route: usize,
    last_poll: Option<u64>,
    last_tick: Option<u32>,
    #[serde(skip)]
    last_twenty_counter: Option<u32>,
    ack_us: Option<u64>,
    start_written_us: Option<u64>,
    stop_written_us: Option<u64>,
    last_stop_attempt_us: Option<u64>,
    last_timeout_us: Option<u64>,
    tail_us: Option<u64>,
    stopped_us: Option<u64>,
    first_us: Option<u64>,
    last_us: u64,
    last_target_us: u64,
    gap_us: u64,
    target_gap_us: u64,
    last_kind: Option<u8>,
    connect_us: Option<u64>,
    first_non_adv_us: Option<u64>,
    last_before_twenty: Option<u64>,
    kind_before_twenty: Option<u8>,
    first_twenty_us: Option<u64>,
    last_twenty_us: Option<u64>,
    #[serde(skip)]
    interval: Option<u64>,
    interval_matches: u64,
    total: u64,
    targets: u64,
    window: Window,
}

impl Lane {
    fn received(&mut self, ch: u8, us: u64, frame: Frame) {
        let w = &mut self.window;
        w.frames += 1;
        match frame {
            Frame::Echo { mode, paired } => {
                match mode {
                    Some(1) => {
                        w.start_ack += 1;
                        self.ack_us.get_or_insert(us);
                    }
                    Some(0) if self.stop_written_us.is_some() => {
                        w.stop_ack += 1;
                        self.stopped_us.get_or_insert(us);
                    }
                    Some(0) => w.stale_stop_ack += 1,
                    _ => w.mismatch += 1,
                }
                w.paired += u64::from(paired);
            }
            Frame::Data {
                channel,
                tick,
                pdu,
                radio,
            } => {
                *w.channels.entry(channel).or_default() += 1;
                w.tick_changes += u64::from(self.last_tick.replace(tick) != Some(tick));
                if channel == ch {
                    w.same += 1;
                    w.before_ack += u64::from(self.ack_us.is_none());
                    w.after_stop += u64::from(self.stopped_us.is_some());
                    w.radio += u64::from(radio);
                    w.after_stop_radio += u64::from(radio && self.stopped_us.is_some());
                    self.first_us.get_or_insert(us);
                    self.gap_us = self.gap_us.max(us - self.last_us);
                    self.last_us = us;
                    if let Some(stop) = self.stop_written_us {
                        self.tail_us = Some(us.saturating_sub(stop));
                    }
                    self.last_kind = pdu;
                } else if (37..=39).contains(&channel) {
                    w.other_adv += 1;
                } else {
                    w.non_adv += 1;
                    self.first_non_adv_us.get_or_insert(us);
                }
            }
            Frame::Short(len, ch) => {
                w.short += 1;
                *w.short_lengths.entry(len).or_default() += 1;
                if let Some(c) = ch {
                    *w.short_channels.entry(c).or_default() += 1;
                }
            }
            Frame::Twenty(len, counter) => {
                *w.twenty.entry(len).or_default() += 1;
                if let Some(value) = counter {
                    w.twenty_counter_changes += u64::from(
                        self.last_twenty_counter
                            .replace(value)
                            .is_some_and(|p| p != value),
                    );
                }
                if self.first_twenty_us.is_none() {
                    self.last_before_twenty = Some(self.last_us);
                    self.kind_before_twenty = self.last_kind;
                    self.first_twenty_us = Some(us);
                }
                if let Some(prev) = self.last_twenty_us.replace(us) {
                    let dt = us - prev;
                    let [n, sum, max] = &mut w.period_us;
                    *n += 1;
                    *sum += dt;
                    *max = (*max).max(dt);
                    if self.interval.is_some_and(|ci| ci.abs_diff(dt) <= 5000) {
                        self.interval_matches += 1;
                    }
                }
            }
            Frame::Other(kind) => *w.other.entry(kind).or_default() += 1,
        }
    }
}

#[derive(Default, Serialize)]
struct Sample {
    us: u64,
    missed: u64,
    complete: bool,
    audit: Option<audit::Report>,
    lanes: [Lane; 3],
    view: Option<View>,
    view_us: u64,
    sent: usize,
    consumed: usize,
    prefix_equal: Option<bool>,
    #[serde(skip)]
    sent_hash: u64,
    #[serde(skip)]
    received_hash: u64,
    #[serde(skip)]
    limit: Option<usize>,
    max_in_flight: usize,
    delivered: usize,
    states: BTreeMap<&'static str, u64>,
}

impl Sample {
    fn event(&mut self, us: u64, e: Event) {
        let lane = |ch: u8| (ch - 37) as usize;
        match e {
            Event::State(name) => {
                self.states.insert(name, us);
            }
            Event::Route(ch, index) => self.lanes[lane(ch)].route = index,
            Event::Command(ch, on) => {
                let l = &mut self.lanes[lane(ch)];
                let w = &mut l.window;
                if on {
                    w.starts += 1;
                } else {
                    w.stops += 1;
                    w.stop_retries += usize::from(l.last_stop_attempt_us.replace(us).is_some());
                }
            }
            Event::Written(ch, start, ok) => {
                let l = &mut self.lanes[lane(ch)];
                if !ok {
                    l.window.write_failures += 1;
                } else if start {
                    l.start_written_us = Some(us);
                    l.window.started_writes += 1;
                } else {
                    l.stop_written_us.get_or_insert(us);
                    l.window.stopped_writes += 1;
                }
            }
            Event::StopTimeout(ch) => {
                let l = &mut self.lanes[lane(ch)];
                l.window.stop_timeouts += 1;
                l.last_timeout_us = Some(us);
            }
            Event::Read(ch, size, latency, before) => {
                let l = &mut self.lanes[lane(ch)];
                let w = &mut l.window;
                if let Some(p) = l.last_poll.replace(us) {
                    w.poll_us = w.poll_us.max(us - p);
                }
                if let Some(size) = size {
                    w.reads += 1;
                    w.empty += u64::from(size == 0);
                    w.bytes += size as u64;
                } else {
                    w.failures += 1;
                }
                w.read_us += latency;
                w.max_read_us = w.max_read_us.max(latency);
                w.carry_peak = w.carry_peak.max(before);
                if w.reads == 1 {
                    w.carry_in = before;
                }
            }
            Event::Parsed(ch, after, count, nonempty) => {
                let w = &mut self.lanes[lane(ch)].window;
                w.fragments += u64::from(after > 0 && nonempty);
                w.carry_out = after;
                w.carry_peak = w.carry_peak.max(after);
                w.multiple += u64::from(count > 1);
            }
            Event::Bad(ch, head) => {
                let w = &mut self.lanes[lane(ch)].window;
                if head {
                    w.bad_head += 1;
                } else {
                    w.bad_len += 1;
                }
            }
            Event::Frame(ch, frame) => self.lanes[lane(ch)].received(ch, us, frame),
            Event::Decoded(..) | Event::DecodeMismatch => {}
            Event::Packet(ch, valid, target, interval, _) => {
                let l = &mut self.lanes[lane(ch)];
                l.total += 1;
                l.window.forwarded += 1;
                l.window.valid += u64::from(valid);
                if let Some(ci) = interval {
                    l.window.connect += 1;
                    l.connect_us = Some(us);
                    l.interval = Some(ci);
                }
                if target {
                    l.targets += 1;
                    l.window.target += 1;
                    l.target_gap_us = l.target_gap_us.max(us - l.last_target_us);
                    l.last_target_us = us;
                }
            }
            Event::Limit(limit) => self.limit = Some(limit),
            Event::History(ch, size) => self.lanes[lane(ch)].window.history_bytes += size,
            Event::Consumed(hash, ..) => {
                self.consumed += 1;
                self.received_hash = self.received_hash.rotate_left(7).wrapping_add(hash);
            }
            Event::Delivered(ch, cost, hash) => {
                let w = &mut self.lanes[lane(ch)].window;
                w.blocked += u64::from(cost >= 1000);
                w.max_send_us = w.max_send_us.max(cost);
                self.delivered += 1;
                if let Some(hash) = hash
                    && self.limit.is_some()
                {
                    self.sent += 1;
                    self.sent_hash = self.sent_hash.rotate_left(7).wrapping_add(hash);
                    self.max_in_flight = self
                        .max_in_flight
                        .max(self.sent.saturating_sub(self.consumed));
                    if Some(self.sent) == self.limit {
                        self.states.insert("limit", us);
                    }
                }
            }
            Event::View(v) => {
                self.view = Some(v);
                self.view_us = us;
            }
        }
    }
    fn write(&mut self, mut out: impl Write, us: u64, missed: &AtomicU64) -> io::Result<()> {
        self.us = us;
        self.missed = missed.load(Ordering::Relaxed);
        if self.missed == 0 && self.limit.is_some() && self.sent == self.consumed {
            self.prefix_equal = Some(self.sent_hash == self.received_hash);
        } else {
            self.prefix_equal = None;
        }
        serde_json::to_writer(&mut out, &self)?;
        writeln!(out)?;
        out.flush()?;
        for l in &mut self.lanes {
            l.window = Window::default();
        }
        Ok(())
    }
}

fn record(
    mut out: impl Write,
    start: Instant,
    rx: Receiver<(u64, Event)>,
    missed: &AtomicU64,
    mut audit: Option<audit::Audit>,
) -> io::Result<()> {
    let mut sample = Sample::default();
    let mut next = 1_000_000;
    loop {
        let wait = Duration::from_micros(next).saturating_sub(start.elapsed());
        let msg = rx.recv_timeout(wait);
        let us = msg
            .as_ref()
            .map_or_else(|_| start.elapsed().as_micros() as u64, |m| m.0);
        while us >= next {
            if let Some(a) = &mut audit {
                sample.audit = Some(a.snapshot()?);
            }
            sample.write(&mut out, next, missed)?;
            next += 1_000_000;
        }
        match msg {
            Ok((_, e)) => {
                if let Some(a) = &mut audit {
                    a.event(&sample, us, &e)?;
                }
                sample.event(us, e);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if let Some(a) = &mut audit {
                    sample.audit = Some(a.finish(&sample, missed.load(Ordering::Relaxed))?);
                }
                sample.complete = true;
                return sample.write(out, us, missed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ADV;

    #[test]
    fn only_the_complete_broadcaster_advertisement_is_a_hit() {
        let mut pdu =
            b"\x02\x13\x01\x02\x03\x04\x05\x06\x02\x01\x04\x04\xffble\x04\x08abc".to_vec();
        let matches = |bytes: &[u8], error| target(&Packet::new(0, 37, -40, ADV, bytes, error));
        assert!(matches(&pdu, None));
        assert!(!matches(&pdu, Some("radio")));
        pdu[0] = 4;
        assert!(!matches(&pdu, None));
        pdu[0] = 2;
        pdu[10] = 0;
        assert!(!matches(&pdu, None));
    }

    #[test]
    fn unknown_periodic_frames_do_not_refresh_the_lane_or_the_target() {
        let mut s = Sample::default();
        let frame = |ch| {
            Event::Frame(
                37,
                Frame::Data {
                    channel: ch,
                    tick: 0,
                    pdu: Some(5),
                    radio: false,
                },
            )
        };
        s.event(100, frame(37));
        s.event(110, Event::Packet(37, true, true, None, 0));
        s.event(300, frame(37));
        s.event(320, Event::Packet(37, true, false, Some(52500), 0));
        s.event(330, frame(38));
        s.event(340, frame(22));
        s.event(350, Event::Frame(37, Frame::Short(8, None)));
        s.event(360, Event::Frame(37, Frame::Other(7)));
        s.event(1000, Event::Frame(37, Frame::Twenty(9, Some(10))));
        s.event(53500, Event::Frame(37, Frame::Twenty(9, Some(11))));
        assert_eq!(s.lanes[0].window.twenty_counter_changes, 1);
        let l = &s.lanes[0];
        let w = &l.window;
        assert_eq!(
            (w.frames, w.same, w.other_adv, w.non_adv, w.short),
            (8, 2, 1, 1, 1)
        );
        assert_eq!((w.twenty[&9], w.other[&7], l.interval_matches), (2, 1, 1));
        assert_eq!(
            (l.last_us, l.last_target_us, l.kind_before_twenty),
            (300, 110, Some(5))
        );
        let mut output = vec![];
        for t in [1_000_000, 2_000_000] {
            s.write(&mut output, t, &AtomicU64::new(0)).unwrap();
        }
        let records: Vec<serde_json::Value> = serde_json::Deserializer::from_slice(&output)
            .into_iter()
            .map(Result::unwrap)
            .collect();
        assert_eq!(records[1]["lanes"][0]["window"]["frames"], 0);
        assert_eq!(records[1]["lanes"][0]["last_target_us"], 110);
        s.event(12_000_300, frame(37));
        s.event(12_000_310, Event::Packet(37, true, true, None, 0));
        assert_eq!(
            (s.lanes[0].gap_us, s.lanes[0].target_gap_us),
            (12_000_000, 12_000_200)
        );
    }

    #[test]
    fn tail_and_lost_samples_are_distinct_from_prefix_comparison() {
        let mut sample = Sample::default();
        sample.event(0, Event::Limit(2));
        for hash in [Some(1), Some(3), None] {
            sample.event(1, Event::Delivered(38, 10, hash));
        }
        for hash in [1, 3] {
            sample.event(2, Event::Consumed(hash, 0, 0));
        }
        let missed = AtomicU64::new(0);
        let mut buf = vec![];
        sample.write(&mut buf, 10, &missed).unwrap();
        assert_eq!((sample.delivered, sample.sent, sample.consumed), (3, 2, 2));
        assert_eq!(sample.prefix_equal, Some(true));
        assert!(!String::from_utf8(buf).unwrap().contains("_hash"));
        sample.received_hash += 1;
        sample.write(io::sink(), 20, &missed).unwrap();
        assert_eq!(sample.prefix_equal, Some(false));
        missed.store(1, Ordering::Relaxed);
        sample.write(io::sink(), 30, &missed).unwrap();
        assert_eq!(sample.prefix_equal, None);
    }
}
