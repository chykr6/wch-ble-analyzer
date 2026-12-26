//! The recorder owns the comparison queues. Packet signatures never leave memory.
use super::{BufWriter, Event, File, Frame, Sample, Serialize, Write, io};
use std::{collections::VecDeque, path::Path};

// A drained GUI batch can coexist with the refilled 8192-slot queue.
// Startup can also overshoot its limit by one driver read.
const MAX_PENDING: usize = 16_384;

#[derive(Clone, Copy, Default, Serialize)]
pub(super) struct Report {
    decoded: [usize; 3],
    observations: [usize; 3],
    summaries: [usize; 3],
    before_ready: [usize; 3],
    forwarded: [usize; 3],
    enqueued: [usize; 3],
    stored: [usize; 3],
    over_limit: [usize; 3],
    rejected: [usize; 3],
    ticks: [Fit; 3],
    views: usize,
    empty_projections: usize,
    view_errors: usize,
    violations: usize,
    first_violation: Option<(&'static str, usize)>,
    pending: [usize; 3],
    verified: Option<bool>,
}

#[derive(Clone, Copy, Default, Serialize)]
struct Fit {
    n: u64,
    wraps: u64,
    discontinuities: u64,
    #[serde(skip)]
    last: u32,
    elapsed_us: u64,
    #[serde(skip)]
    mean: [f64; 2],
    #[serde(skip)]
    sums: [f64; 3],
    slope_ppm: Option<f64>,
    intercept_us: Option<f64>,
    rms_us: Option<f64>,
}

impl Fit {
    // Fit host arrival = offset + rate * unwrapped receiver time.
    fn add(&mut self, tick: u32, us: u64) {
        if self.n != 0 {
            let delta = tick.wrapping_sub(self.last);
            if delta >= (1 << 31) {
                self.discontinuities += 1;
            } else {
                self.wraps += u64::from(tick < self.last);
                self.elapsed_us += u64::from(delta);
            }
        }
        self.last = tick;
        self.n += 1;
        let (x, y) = (self.elapsed_us as f64, us as f64);
        let [mx, my] = &mut self.mean;
        let (dx, dy) = (x - *mx, y - *my);
        *mx += dx / self.n as f64;
        *my += dy / self.n as f64;
        self.sums[0] += dx * (x - *mx);
        self.sums[1] += dx * (y - *my);
        self.sums[2] += dy * (y - *my);
    }

    fn fit(&mut self) {
        let [xx, xy, yy] = self.sums;
        if xx > 0. && self.discontinuities == 0 {
            let slope = xy / xx;
            self.slope_ppm = Some((slope - 1.) * 1e6);
            self.intercept_us = Some(self.mean[1] - slope * self.mean[0]);
            self.rms_us = Some(((yy - slope * xy).max(0.) / self.n as f64).sqrt());
        }
    }
}

#[derive(Default)]
struct Chain {
    report: Report,
    frame: Option<(u8, u64)>,
    decoded: VecDeque<(u8, u64)>,
    callback: Option<(u8, u64)>,
    queued: VecDeque<(usize, u8, u64)>,
    received: VecDeque<(usize, usize, u64)>,
}

impl Chain {
    fn fail(&mut self, reason: &'static str, position: usize) {
        self.report.violations += 1;
        self.report
            .first_violation
            .get_or_insert((reason, position));
    }

    // A receiver can consume the packet before send() returns to the producer.
    fn reconcile(&mut self) {
        while !self.queued.is_empty() && !self.received.is_empty() {
            let (expected, ch, signature) = self.queued.pop_front().unwrap();
            let (id, stored, got) = self.received.pop_front().unwrap();
            if (id, stored, got) != (expected, expected, signature) {
                self.fail("store_order_or_content", expected);
            }
            self.report.stored[(ch - 37) as usize] += 1;
        }
    }

    fn track(&mut self, s: &Sample, us: u64, e: &Event) {
        let lane = |ch: u8| (ch - 37) as usize;
        match *e {
            Event::Frame(ch, Frame::Data { channel, tick, .. })
                if channel == ch && s.lanes[lane(ch)].stopped_us.is_none() =>
            {
                // A prior message in the same read may block on the GUI queue.
                let arrival = s.lanes[lane(ch)].last_poll.unwrap_or(us);
                self.report.ticks[lane(ch)].add(tick, arrival);
                if self.frame.replace((ch, arrival)).is_some() {
                    self.fail("missing_decode", s.delivered + 1);
                }
            }
            Event::DecodeMismatch => self.fail("raw_decode_content", s.delivered + 1),
            Event::Decoded(ch, hash, _, value) => {
                let i = lane(ch);
                if self.frame.take().map(|(c, _)| c) != Some(ch) {
                    self.fail("unexpected_decode", s.delivered + 1);
                }
                self.report.decoded[i] += 1;
                if !s.states.contains_key("ready") {
                    self.report.before_ready[i] += 1;
                }
                if let Some(v) = value {
                    if v.is_summary() {
                        self.report.summaries[i] += 1;
                    } else {
                        self.report.observations[i] += 1;
                    }
                }
                if self.decoded.len() < MAX_PENDING {
                    self.decoded.push_back((ch, hash));
                } else {
                    self.fail("decode_overflow", s.delivered + 1);
                }
            }
            Event::Packet(ch, _, _, _, hash) => {
                self.report.forwarded[lane(ch)] += 1;
                if self.decoded.pop_front() != Some((ch, hash)) {
                    self.fail("callback_order_or_content", s.delivered + 1);
                }
                if self.callback.replace((ch, hash)).is_some() {
                    self.fail("missing_delivery", s.delivered + 1);
                }
            }
            Event::Delivered(ch, _, sent) => {
                let callback = self.callback.take();
                if callback.map(|c| c.0) != Some(ch) {
                    self.fail("unexpected_delivery", s.delivered + 1);
                }
                if let Some(hash) = sent {
                    if callback != Some((ch, hash)) {
                        self.fail("changed_delivery", s.delivered + 1);
                    }
                    if let Some(limit) = s.limit {
                        if s.sent >= limit || self.queued.len() >= MAX_PENDING {
                            self.fail("queue_overflow", s.sent + 1);
                        } else {
                            self.queued.push_back((s.sent + 1, ch, hash));
                            self.report.enqueued[lane(ch)] += 1;
                            self.reconcile();
                        }
                    }
                } else if s.limit == Some(s.sent) {
                    self.report.over_limit[lane(ch)] += 1;
                } else {
                    self.report.rejected[lane(ch)] += 1;
                    self.fail("rejected_delivery", s.delivered + 1);
                }
            }
            Event::Consumed(hash, id, stored) => {
                if self.received.len() >= MAX_PENDING {
                    self.fail("store_overflow", stored);
                } else {
                    self.received.push_back((id, stored, hash));
                    self.reconcile();
                }
            }
            Event::View(v) => {
                self.report.views += 1;
                self.report.empty_projections += usize::from(v.rows == 0 && v.stored > 0);
                if v.stored != s.consumed
                    || v.counts.iter().sum::<usize>() != v.stored
                    || (v.query_empty
                        && !v.filtering
                        && !v.snapshot
                        && !v.device_filter
                        && v.rows != v.pause_cutoff.unwrap_or(v.stored))
                {
                    self.report.view_errors += 1;
                    self.fail("projection", v.stored);
                }
            }
            _ => {}
        }
    }

    fn finish(&mut self, s: &Sample, missed: u64) {
        if self.frame.is_some() || !self.decoded.is_empty() || self.callback.is_some() {
            self.fail("incomplete_dispatch", s.delivered + 1);
        }
        if !self.queued.is_empty() || !self.received.is_empty() {
            self.fail("incomplete_drain", s.consumed.min(s.sent) + 1);
        }
        if s.limit.is_some()
            && !s
                .view
                .is_some_and(|v| v.done && v.counts == self.report.stored && v.stored == s.sent)
        {
            self.fail("missing_final_view", s.sent);
        }
        self.report.verified = Some(
            missed == 0
                && self.report.violations == 0
                && ["ready", "stopped", "released"]
                    .iter()
                    .all(|k| s.states.contains_key(k))
                && !["failed", "cancel_start", "discarded"]
                    .iter()
                    .any(|k| s.states.contains_key(k)),
        );
    }
}

pub(super) struct Audit {
    out: BufWriter<File>,
    chain: Chain,
}

impl Audit {
    pub(super) fn new(path: &Path) -> io::Result<Self> {
        let mut out = BufWriter::new(File::create_new(path.with_extension("tsv"))?);
        writeln!(out, "us\tchannel\trun\tsegment\tmode\tseq")?;
        Ok(Self {
            out,
            chain: Chain::default(),
        })
    }

    pub(super) fn event(&mut self, s: &Sample, us: u64, e: &Event) -> io::Result<()> {
        if let Event::Decoded(ch, _, original, value) = e {
            let t = self.chain.frame.map_or(us, |(_, t)| t);
            let (run, segment, mode, seq) = value.map_or((0, 0, 0, u32::from(*original)), |v| {
                (v.run, v.segment, v.mode, v.seq)
            });
            writeln!(self.out, "{t}\t{ch}\t{run}\t{segment}\t{mode}\t{seq}")?;
        }
        self.chain.track(s, us, e);
        Ok(())
    }

    pub(super) fn snapshot(&mut self) -> io::Result<Report> {
        self.out.flush()?;
        let mut r = self.chain.report;
        r.pending = [
            self.chain.decoded.len(),
            self.chain.queued.len(),
            self.chain.received.len(),
        ];
        for fit in &mut r.ticks {
            fit.fit();
        }
        Ok(r)
    }

    pub(super) fn finish(&mut self, s: &Sample, missed: u64) -> io::Result<Report> {
        self.chain.finish(s, missed);
        writeln!(
            self.out,
            "{}\t{}\t{missed}",
            if self.chain.report.verified == Some(true) {
                "#end"
            } else {
                "#invalid"
            },
            self.chain.report.decoded.iter().sum::<usize>()
        )?;
        self.snapshot()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::View;

    fn exercise(store: &[(u64, usize, usize)], missed: u64, rows: usize) -> Report {
        let mut c = Chain::default();
        let mut s = Sample::default();
        let mut send = |e| {
            c.track(&s, 1, &e);
            s.event(1, e);
        };
        send(Event::Limit(2));
        send(Event::State("ready"));
        for i in 1..=3 {
            send(Event::Frame(
                37,
                Frame::Data {
                    channel: 37,
                    tick: i,
                    pdu: Some(2),
                    radio: false,
                },
            ));
            let hash = i as u64;
            send(Event::Decoded(37, hash, false, None));
            send(Event::Packet(37, true, false, None, hash));
            if i == 1 {
                // Deliberately let the consumer run first.
                for &(sig, id, n) in store {
                    send(Event::Consumed(sig, id, n));
                }
            }
            send(Event::Delivered(37, 10, (i <= 2).then_some(hash)));
        }
        send(Event::State("stopped"));
        send(Event::State("released"));
        send(Event::View(View {
            done: true,
            stored: 2,
            counts: [2, 0, 0],
            rows,
            query_empty: true,
            ..Default::default()
        }));
        c.finish(&s, missed);
        c.report
    }

    #[test]
    fn compares_actual_order_despite_consumer_race_and_excludes_limit_tail() {
        let r = exercise(&[(1, 1, 1), (2, 2, 2)], 0, 2);
        assert_eq!(r.verified, Some(true));
        assert_eq!(
            (r.decoded[0], r.enqueued[0], r.stored[0], r.over_limit[0]),
            (3, 2, 2, 1)
        );
    }

    #[test]
    fn dropped_duplicated_swapped_mutated_and_hidden_rows_cannot_pass() {
        let ok = [(1, 1, 1), (2, 2, 2)];
        for bad in [
            &ok[..1],
            &[(1, 1, 1), (1, 1, 2)],
            &[(2, 2, 1), (1, 1, 2)],
            &[(1, 1, 1), (3, 2, 2)],
            &[(1, 1, 1), (2, 2, 3)],
            &[(1, 1, 1), (2, 2, 2), (2, 2, 2)],
        ] {
            let r = exercise(bad, 0, 2);
            assert_eq!(r.verified, Some(false));
            assert!(r.first_violation.is_some());
        }
        assert_eq!(exercise(&ok, 1, 2).verified, Some(false));
        assert_eq!(exercise(&ok, 0, 0).view_errors, 1);
    }

    #[test]
    fn stale_stop_and_slow_callback_do_not_move_the_next_arrival() {
        let mut s = Sample::default();
        let mut c = Chain::default();
        s.event(
            1,
            Event::Frame(
                37,
                Frame::Echo {
                    mode: Some(0),
                    paired: true,
                },
            ),
        );
        assert_eq!(s.lanes[0].window.stale_stop_ack, 1);
        s.event(42, Event::Read(37, Some(50), 3, 0));
        c.track(
            &s,
            10_000_000,
            &Event::Frame(
                37,
                Frame::Data {
                    channel: 37,
                    tick: 5,
                    pdu: Some(2),
                    radio: false,
                },
            ),
        );
        assert_eq!(c.frame, Some((37, 42)));
        c.track(&s, 10_000_001, &Event::DecodeMismatch);
        assert_eq!(c.report.violations, 1);
    }

    #[test]
    fn failed_recording_cannot_supply_an_apparently_complete_interval() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("failed.tsv");
        let mut a = Audit::new(&path).unwrap();
        let s = Sample::default();
        a.finish(&s, 0).unwrap();
        let input = std::fs::read_to_string(path).unwrap();
        assert!(input.ends_with("#invalid\t0\t0\n"));
        assert!(crate::integrity::Log::read(&input).is_err());
    }

    #[test]
    fn drift_is_fitted_per_unwrapped_clock() {
        let mut f = Fit::default();
        for n in 0..100u32 {
            f.add(
                (u32::MAX - 1).wrapping_add(n * 10000),
                391 + u64::from(n) * 10001,
            );
        }
        f.fit();
        assert!((f.slope_ppm.unwrap() - 100.).abs() < 1e-5);
        assert_eq!(f.intercept_us, Some(391.));
        assert!(f.rms_us.unwrap() < 0.01);
        assert_eq!(f.wraps, 1);
        let mut reversed = Fit::default();
        for (t, u) in [(10, 100), (11, 101), (9, 102)] {
            reversed.add(t, u);
        }
        reversed.fit();
        assert!(reversed.slope_ppm.is_none());
        assert_eq!(reversed.discontinuities, 1);
    }
}
