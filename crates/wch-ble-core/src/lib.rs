use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
pub mod analytics;
#[cfg(test)]
mod capture_tests;
pub mod diagnostics;
pub mod integrity;
mod update;
pub use update::check_installed_update;
#[cfg(windows)]
mod native;
use diagnostics::{Event, Frame, Monitor};
use std::sync::atomic::{AtomicBool, Ordering};
mod overview;
mod packet;
pub use overview::*;
pub use packet::*;
#[derive(Serialize, Clone, Debug)]
pub struct Device {
    pub path: String,
    pub service: String,
    pub backend: &'static str,
    pub channel: u8,
}
pub trait UsbTransport {
    fn write(&mut self, d: &[u8]) -> Result<()>;
    fn read(&mut self) -> Result<Vec<u8>>;
}
type Bulk = rusb::DeviceHandle<rusb::GlobalContext>;
impl UsbTransport for Bulk {
    fn write(&mut self, d: &[u8]) -> Result<()> {
        ensure!(self.write_bulk(2, d, Duration::from_secs(1))? == d.len());
        Ok(())
    }
    fn read(&mut self) -> Result<Vec<u8>> {
        let mut b = vec![0; 4096];
        match self.read_bulk(0x82, &mut b, Duration::from_millis(5)) {
            Ok(n) => b.truncate(n),
            Err(rusb::Error::Timeout) => b.clear(),
            Err(e) => return Err(e.into()),
        }
        Ok(b)
    }
}
fn bulk_id(d: &rusb::Device<rusb::GlobalContext>) -> String {
    format!("usb:{}:{}", d.bus_number(), d.address())
}
pub fn devices() -> Result<Vec<Device>> {
    #[cfg(windows)]
    let mut v = native::enumerate()?;
    #[cfg(not(windows))]
    let mut v = Vec::new();
    if v.len() < 3 {
        for d in rusb::devices()?.iter() {
            let Ok(desc) = d.device_descriptor() else {
                continue;
            };
            if (desc.vendor_id(), desc.product_id()) != (0x1a86, 0x8009) {
                continue;
            }
            #[cfg(windows)]
            if d.open().and_then(|h| h.claim_interface(0)).is_err() {
                continue;
            }
            v.push(Device {
                path: bulk_id(&d),
                service: if cfg!(windows) { "WinUSB" } else { "libusb" }.into(),
                backend: "libusb",
                channel: 0,
            })
        }
    }
    v.sort_by_key(|d| d.path.clone());
    for (i, d) in v.iter_mut().take(3).enumerate() {
        d.channel = 37 + i as u8
    }
    Ok(v)
}
fn open(d: &Device) -> Result<Box<dyn UsbTransport>> {
    #[cfg(windows)]
    if d.backend == "wch" {
        return Ok(Box::new(native::Native::open(&d.path)?));
    }
    if d.backend == "libusb" {
        for dev in rusb::devices()?.iter() {
            if bulk_id(&dev) == d.path {
                let h = dev.open()?;
                h.claim_interface(0)?;
                return Ok(Box::new(h));
            }
        }
    }
    bail!("Cannot open {}", d.path)
}
const INITIATOR: [u8; 6] = [0xab; 6];
const ADVERTISER: [u8; 6] = [0x97; 6];
const ADVERTISING_1M: [u8; 8] = [214, 190, 137, 142, 85, 85, 85, 16];

fn selectors_match(frame: &[u8]) -> bool {
    frame.len() == 29 && frame[9..15] == INITIATOR && frame[23..29] == ADVERTISER
}

fn echo_mode(ch: u8, frame: &[u8]) -> Option<u8> {
    if frame.len() != 29 || frame[1] != 1 || frame[6] != ch {
        return None;
    }
    // The two enabled address selectors add bits 3 and 7 in the start
    // response. Stop clears them. The response mask is not the request mask.
    match (frame[4], frame[5]) {
        (0x33, 0) => Some(0),
        (0xbb, 1) if selectors_match(frame) && frame[15..23] == ADVERTISING_1M => Some(1),
        _ => None,
    }
}

struct Radio {
    io: Box<dyn UsbTransport>,
    ch: u8,
    active: bool,
    starting: bool,
    buf: Vec<u8>,
    last: Option<u32>,
    ts: u64,
    monitor: Option<Monitor>,
}

impl Radio {
    fn new(io: Box<dyn UsbTransport>, ch: u8, monitor: Option<Monitor>) -> Self {
        Self {
            io,
            ch,
            active: false,
            starting: false,
            buf: vec![],
            last: None,
            ts: 0,
            monitor,
        }
    }

    // Consume stale driver data before any new start write, never an unbounded stream.
    fn clear_history(&mut self, cancel: &AtomicBool) -> Result<()> {
        for _ in 0..16 {
            if cancel.load(Ordering::Relaxed) {
                return Ok(());
            }
            let bytes = self.io.read()?;
            if let Some(m) = &self.monitor {
                m.emit(Event::History(self.ch, bytes.len()));
            }
            if bytes.is_empty() {
                return Ok(());
            }
        }
        bail!("pending data on channel {} before start", self.ch)
    }

    fn switch(&mut self, on: bool) -> Result<()> {
        if let Some(m) = &self.monitor {
            m.emit(Event::Command(self.ch, on));
        }
        // Once the first write is attempted, even a partial start needs cleanup.
        if on {
            self.active = true;
            self.starting = true;
        }
        let mut cmd = [0; 29];
        cmd[..7].copy_from_slice(&[
            0xaa,
            0x81,
            25,
            0,
            if on { 255 } else { 1 },
            on as u8,
            self.ch,
        ]);
        // Blank initiator and advertiser selectors allow unrelated CONNECT_IND
        // to take the receiver off its advertising channel. Use two non-device
        // values (reserved random prefix 10, group bit set) for this mode only.
        cmd[9..15].copy_from_slice(&INITIATOR);
        cmd[15..23].copy_from_slice(&ADVERTISING_1M);
        cmd[23..29].copy_from_slice(&ADVERTISER);
        let written = self
            .io
            .write(&cmd)
            .and_then(|_| self.io.write(&[170, 161, 0, 0]));
        if let Some(m) = &self.monitor {
            m.emit(Event::Written(self.ch, on, written.is_ok()));
        }
        written?;
        self.active = on;
        Ok(())
    }

    fn drain(&mut self, send: &mut impl FnMut(Packet)) -> Result<bool> {
        let t = self.monitor.as_ref().map(|_| Instant::now());
        let result = self.io.read();
        if let (Some(m), Some(t)) = (&self.monitor, t) {
            m.emit(Event::Read(
                self.ch,
                result.as_ref().ok().map(Vec::len),
                t.elapsed().as_micros() as u64,
                self.buf.len(),
            ));
        }
        let b = result?;
        self.buf.extend_from_slice(&b);
        let mut stop = false;
        let mut count = 0;
        while self.buf.len() >= 4 {
            let s = &self.buf;
            let n = u16::from_le_bytes([s[2], s[3]]) as usize + 4;
            if s[0] != 85 || n > 1024 {
                if let Some(m) = &self.monitor {
                    m.emit(Event::Bad(self.ch, s[0] != 85));
                }
                ensure!(s[0] == 85, "bad WCH header");
                bail!("bad WCH length");
            }
            if s.len() < n {
                break;
            }
            count += 1;
            if let Some(m) = &self.monitor {
                m.emit(Event::Frame(self.ch, Frame::classify(self.ch, &s[..n])));
            }
            match echo_mode(self.ch, &s[..n]) {
                Some(1) if self.active => self.starting = false,
                Some(0) if !self.active => stop = true,
                _ => {}
            }
            // Only accepted records share the channel's wrapping clock.
            if s[1] == 16 && n >= 16 && s[8] == self.ch && !stop {
                let tick = u32::from_le_bytes(s[4..8].try_into()?);
                if let Some(prev) = self.last {
                    self.ts += tick.wrapping_sub(prev) as u64;
                } else {
                    self.ts = SystemTime::now().duration_since(UNIX_EPOCH)?.as_micros() as u64;
                }
                self.last = Some(tick);
                let packet = Packet::new(
                    self.ts,
                    s[8],
                    s[12] as i8,
                    ADV,
                    &s[14..n],
                    (s[9] != 0).then_some("radio"),
                );
                if let Some(m) = &self.monitor {
                    m.decoded(&packet, &s[..n]);
                }
                send(packet);
            }
            self.buf.drain(..n);
        }
        if let Some(m) = &self.monitor {
            m.emit(Event::Parsed(self.ch, self.buf.len(), count, !b.is_empty()));
        }
        Ok(stop)
    }

    fn finish(&mut self, timeout: Duration, send: &mut impl FnMut(Packet)) -> Result<()> {
        for attempt in 0..=3 {
            if attempt != 0 {
                self.switch(false)?;
            }
            let t = Instant::now();
            loop {
                if self.drain(send)? {
                    return Ok(());
                }
                if t.elapsed() >= timeout {
                    if let Some(m) = &self.monitor {
                        m.emit(Event::StopTimeout(self.ch));
                    }
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        bail!("stop ack timeout on channel {}", self.ch)
    }
}
impl Drop for Radio {
    fn drop(&mut self) {
        if self.active {
            let _ = self.switch(false);
        }
    }
}

pub fn capture(
    seconds: u64,
    channels: &[u8],
    cancel: &AtomicBool,
    send: impl FnMut(Packet),
) -> Result<()> {
    capture_ready(seconds, channels, cancel, || {}, send)
}

pub fn capture_ready(
    seconds: u64,
    channels: &[u8],
    cancel: &AtomicBool,
    ready: impl FnOnce(),
    mut send: impl FnMut(Packet),
) -> Result<()> {
    capture_observed(
        seconds,
        channels,
        cancel,
        None,
        |_| ready(),
        |packet| {
            send(packet);
            true
        },
    )
}

/// The GUI can report its separate queue boundary to the optional bench recorder.
/// The callback returns true only when the packet entered the queue.
pub fn capture_display(
    seconds: u64,
    channels: &[u8],
    cancel: &AtomicBool,
    limit: usize,
    ready: impl FnOnce(Option<Monitor>),
    send: impl FnMut(Packet) -> bool,
) -> Result<()> {
    capture_observed(seconds, channels, cancel, Some(limit), ready, send)
}

fn capture_observed(
    seconds: u64,
    channels: &[u8],
    cancel: &AtomicBool,
    limit: Option<usize>,
    ready: impl FnOnce(Option<Monitor>),
    mut send: impl FnMut(Packet) -> bool,
) -> Result<()> {
    ensure!((1..=3600).contains(&seconds), "duration must be 1..3600");
    let devs = devices()?;
    let recording = diagnostics::start();
    let monitor = recording.as_ref().map(|(m, _)| m);
    if let (Some(m), Some(n)) = (monitor, limit) {
        m.emit(Event::Limit(n));
    }
    let result = (|| {
        let radios = open_radios(devs, channels, monitor, open)?;
        run_radios(
            radios,
            Duration::from_secs(seconds),
            cancel,
            monitor,
            || ready(monitor.cloned()),
            |p| {
                if let Some(m) = monitor {
                    let ch = p.ch;
                    let interval = p.fields["connection"]["ci_ms"]
                        .as_f64()
                        .map(|v| (v * 1000.) as u64);
                    let hash = diagnostics::signature(&p);
                    m.emit(Event::Packet(
                        ch,
                        p.error.is_none(),
                        diagnostics::target(&p),
                        interval,
                        hash,
                    ));
                    let t = Instant::now();
                    let sent = send(p);
                    m.emit(Event::Delivered(
                        ch,
                        t.elapsed().as_micros() as u64,
                        sent.then_some(hash),
                    ));
                } else {
                    send(p);
                }
            },
        )
    })();
    if let Some((m, worker)) = recording {
        if result.is_err() {
            m.emit(Event::State("failed"));
        }
        m.emit(Event::State("released"));
        drop(m);
        // The GUI still owns a sender until its Done event. Never join it here.
        if limit.is_none() {
            let _ = worker.join();
        }
    }
    result
}

fn open_radios(
    devs: Vec<Device>,
    channels: &[u8],
    monitor: Option<&Monitor>,
    mut opener: impl FnMut(&Device) -> Result<Box<dyn UsbTransport>>,
) -> Result<Vec<Radio>> {
    ensure!(devs.len() == 3, "expected 3 radios, found {}", devs.len());
    let mut radios = vec![];
    for (i, d) in devs.into_iter().enumerate() {
        if channels.is_empty() || channels.contains(&d.channel) {
            if let Some(m) = monitor {
                m.emit(Event::Route(d.channel, i + 1));
            }
            radios.push(Radio::new(opener(&d)?, d.channel, monitor.cloned()));
        }
    }
    ensure!(!radios.is_empty(), "invalid channel");
    Ok(radios)
}

fn run_radios(
    mut radios: Vec<Radio>,
    duration: Duration,
    cancel: &AtomicBool,
    monitor: Option<&Monitor>,
    ready: impl FnOnce(),
    mut send: impl FnMut(Packet),
) -> Result<()> {
    let state = |name| {
        if let Some(m) = monitor {
            m.emit(Event::State(name))
        }
    };
    let cancelled = || cancel.load(Ordering::Relaxed);
    let mut live = false;
    let result: Result<()> = (|| {
        for r in &mut radios {
            r.clear_history(cancel)?;
        }
        let start = Instant::now();
        for r in &mut radios {
            if cancelled() {
                return Ok(());
            }
            r.switch(true)?;
        }
        state("written");
        // Data can precede or share the read containing the start echo. The
        // pre-write flush excluded history. Publish this prefix only after Ready.
        let mut early = Vec::new();
        while radios.iter().any(|r| r.starting) {
            if cancelled() {
                return Ok(());
            }
            for r in &mut radios {
                r.drain(&mut |p| early.push(p))?;
                ensure!(
                    early.len() <= 8192,
                    "too many packets before start confirmation"
                );
            }
            if let Some(pending) = radios.iter().find(|r| r.starting) {
                ensure!(
                    start.elapsed() < Duration::from_millis(600),
                    "start ack timeout on channel {}",
                    pending.ch
                );
                std::thread::sleep(Duration::from_millis(3));
            }
        }
        if cancelled() {
            return Ok(());
        }
        live = true;
        state("ready");
        ready();
        for p in early {
            send(p);
        }
        while start.elapsed() < duration && !cancelled() {
            for r in &mut radios {
                r.drain(&mut send)?;
            }
            std::thread::sleep(Duration::from_millis(3));
        }
        state(if cancelled() { "cancel" } else { "duration" });
        Ok(())
    })();
    if !live && cancelled() {
        state("cancel_start");
    }
    state("stopping");
    let mut errors = Vec::new();
    // Stop every started lane first. A failed read or ack must not abandon its peers.
    let mut waiting = vec![];
    for r in radios.iter_mut().filter(|r| r.active) {
        match r.switch(false) {
            Ok(()) => waiting.push(r),
            Err(e) => errors.push(format!("channel {}: {e:#}", r.ch)),
        }
    }
    for r in waiting {
        if let Err(e) = r.finish(Duration::from_millis(150), &mut |p| {
            if live {
                send(p)
            }
        }) {
            errors.push(format!("channel {}: {e:#}", r.ch));
        }
    }
    if errors.is_empty() {
        state("stopped");
        return result;
    }
    let reasons = errors.join(", ");
    match result {
        Err(cause) => Err(cause.context(format!("stop also failed: {reasons}"))),
        Ok(()) => bail!("stop failed: {reasons}"),
    }
}
pub fn identify(d: &Device) -> Result<Vec<u8>> {
    let mut io = open(d)?;
    io.write(b"\xaa\x84\x13\0\0\0\0\0BLEAnalyzer&IAP")?;
    std::thread::sleep(Duration::from_millis(100));
    let response = io.read()?;
    ensure!(
        response.starts_with(b"32"),
        "unexpected handshake (no firmware update attempted)"
    );
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Mock(std::collections::VecDeque<Vec<u8>>);
    impl UsbTransport for Mock {
        fn read(&mut self) -> Result<Vec<u8>> {
            Ok(self.0.pop_front().unwrap())
        }
        fn write(&mut self, _: &[u8]) -> Result<()> {
            Ok(())
        }
    }
    #[test]
    fn split_frames_wrap_and_stop() {
        let mut bytes = vec![];
        for tick in [u32::MAX - 4, 3] {
            bytes.extend([85, 16, 12, 0]);
            bytes.extend(tick.to_le_bytes());
            bytes.extend([37, 0, 0, 0, 188, 0, 7, 0]);
        }
        bytes.extend([85, 1, 25, 0, 51, 0, 37]);
        bytes.extend([0; 22]);
        let mut radio = Radio {
            starting: false,
            monitor: None,
            io: Box::new(Mock([bytes[..9].to_vec(), bytes[9..].to_vec()].into())),
            active: false,
            buf: vec![],
            ts: 0,
            last: None,
            ch: 37,
        };
        assert!(!radio.drain(&mut |_| panic!()).unwrap());
        let mut packets = vec![];
        assert!(radio.drain(&mut |x| packets.push(x)).unwrap());
        assert_eq!(packets[1].us - packets[0].us, 8);
        assert_eq!(packets[0].rssi, -68)
    }
}
