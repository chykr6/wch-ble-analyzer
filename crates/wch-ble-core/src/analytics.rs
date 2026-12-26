//! Time-domain summaries of a packet-store snapshot. Only source IDs survive the scan.
use crate::{DeviceKey, Packet, overview::gap_stats};
use std::collections::HashMap;

const SECOND: i128 = 1_000_000;
pub const MAX_DEVICES: usize = 4;

/// Half-open microseconds. The exclusive endpoint may be u64::MAX + 1.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Span {
    pub start: i128,
    pub end: i128,
}

impl Span {
    pub fn width(self) -> i128 {
        self.end.saturating_sub(self.start).max(0)
    }
    pub fn contains(self, us: u64) -> bool {
        (self.start..self.end).contains(&i128::from(us))
    }
    fn extend(range: &mut Option<Self>, us: u64) {
        let us = i128::from(us);
        let current = range.get_or_insert(Self {
            start: us,
            end: us + 1,
        });
        current.start = current.start.min(us);
        current.end = current.end.max(us + 1);
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    /// Empty means one combined series. Only the first four comparisons are used.
    pub devices: Vec<DeviceKey>,
    /// Empty includes offline channels too.
    pub channels: Vec<u8>,
    pub window: Option<Span>,
    /// Horizontal resolution in logical columns. Zero uses 512, maximum 4096.
    pub columns: usize,
    /// Distinguishes a muted comparison from an unfiltered aggregate.
    pub hidden_all: bool,
}

#[derive(Default, Debug, PartialEq)]
pub struct Analysis {
    /// Extent after source, channel and device constraints, before windowing.
    pub full: Option<Span>,
    pub window: Option<Span>,
    /// All in-window records in source order, including non-samples.
    pub ids: Vec<usize>,
    pub rssi: Vec<Series>,
    /// Nominal time-bin width. Counts in partial bins are not extrapolated.
    pub step_us: i128,
    pub time: Vec<TimeBin>,
    pub channels: Vec<Channel>,
    pub interval: Histogram,
    pub checked: usize,
    pub crc: usize,
    pub radio: usize,
    pub missing: usize,
}

#[derive(Default, Debug, PartialEq)]
pub struct Series {
    pub device: Option<DeviceKey>,
    pub bins: Vec<Signal>,
    pub samples: usize,
    pub min: Option<i8>,
    pub max: Option<i8>,
    pub mean: Option<f64>,
}

#[derive(Default, Debug, PartialEq)]
pub struct Signal {
    pub span: Span,
    /// Valid readings, ordered by timestamp then source ID.
    pub ids: Vec<usize>,
    pub min: Option<i8>,
    pub max: Option<i8>,
    pub mean: Option<f64>,
    sum: i64,
}

impl Signal {
    fn add(&mut self, id: usize, value: i8) {
        self.ids.push(id);
        self.sum += i64::from(value);
        self.min = Some(self.min.unwrap_or(value).min(value));
        self.max = Some(self.max.unwrap_or(value).max(value));
    }
}

impl Series {
    fn finish(&mut self) {
        let mut sum = 0;
        for b in &mut self.bins {
            if !b.ids.is_empty() {
                b.mean = Some(b.sum as f64 / b.ids.len() as f64);
                self.samples += b.ids.len();
                sum += b.sum;
            }
        }
        self.min = self.bins.iter().filter_map(|b| b.min).min();
        self.max = self.bins.iter().filter_map(|b| b.max).max();
        self.mean = (self.samples > 0).then(|| sum as f64 / self.samples as f64);
    }
}

#[derive(Default, Debug, PartialEq)]
pub struct TimeBin {
    pub span: Span,
    pub ids: Vec<usize>,
    pub checked: usize,
    pub crc: usize,
    /// Only records with an explicit failed CRC check.
    pub errors: Vec<usize>,
    pub radio: usize,
    pub missing: usize,
    pub partial: bool,
    /// Overlaps the supplied capture extent. This does not imply continuous reception.
    pub observed: bool,
}

impl TimeBin {
    pub fn ratio(&self) -> Option<f64> {
        (self.checked > 0).then(|| self.crc as f64 / self.checked as f64)
    }

    fn add(&mut self, id: usize, p: &Packet) {
        self.ids.push(id);
        match p.error {
            Some("radio") => self.radio += 1,
            Some("missing") => self.missing += 1,
            _ => {
                if let Some(failed) = p.crc_failed() {
                    self.checked += 1;
                    if failed {
                        self.crc += 1;
                        self.errors.push(id);
                    }
                }
            }
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct Channel {
    pub ch: u8,
    pub ids: Vec<usize>,
}

#[derive(Default, Debug, PartialEq)]
pub struct Histogram {
    pub bins: Vec<GapBin>,
    pub samples: usize,
    /// Gap median and unscaled median absolute deviation, both in microseconds.
    pub median: Option<f64>,
    pub mad: Option<f64>,
}

#[derive(Default, Debug, PartialEq)]
pub struct GapBin {
    pub span: Span,
    /// Each gap maps to its later observation.
    pub ids: Vec<usize>,
}

fn ceil_width(width: i128, count: usize) -> i128 {
    (width - 1) / count as i128 + 1
}

#[derive(Clone, Copy)]
struct Grid {
    origin: i128,
    step: i128,
    window: Span,
}

impl Grid {
    fn index(self, us: u64) -> usize {
        ((i128::from(us) - self.origin) / self.step) as usize
    }

    fn spans(self) -> impl Iterator<Item = Span> {
        let count = (self.window.end - self.origin - 1) / self.step + 1;
        (0..count).map(move |i| {
            let start = self.origin + i * self.step;
            Span {
                start: start.max(self.window.start),
                end: (start + self.step).min(self.window.end),
            }
        })
    }
}

fn intervals(records: &[(usize, &Packet)], columns: usize) -> Histogram {
    // Records are globally ordered by (time, ID). Only the last observation
    // per stream is needed. Equal timestamps never generate a second gap.
    let mut last = HashMap::new();
    let mut gaps = Vec::new();
    let mut extent = None;
    for &(id, p) in records {
        if p.kind == "SCAN_RSP" {
            continue;
        }
        if let Some(key) = DeviceKey::observation(p)
            && let Some(prev) = last.insert((key, p.ch, p.pdu[0] & 15), p.us)
            && p.us > prev
        {
            let delta = p.us - prev;
            Span::extend(&mut extent, delta);
            gaps.push((delta, id));
        }
    }
    let Some(window) = extent else {
        return Histogram::default();
    };
    drop(last);
    let grid = Grid {
        origin: window.start,
        step: ceil_width(window.width(), columns.min(40)),
        window,
    };
    let mut bins: Vec<_> = grid
        .spans()
        .map(|span| GapBin {
            span,
            ..Default::default()
        })
        .collect();
    let mut values = Vec::with_capacity(gaps.len());
    for (delta, id) in gaps {
        bins[grid.index(delta)].ids.push(id);
        values.push(i128::from(delta));
    }
    let (median, mad) = gap_stats(&mut values);
    Histogram {
        bins,
        samples: values.len(),
        median,
        mad,
    }
}

/// Accepts prefiltered, unique session IDs. Work buffers borrow the immutable packet store.
/// Run on a worker. Scratch space and drill-down IDs are linear in the packet count.
/// Already ordered input needs no sort. Plot geometry is bounded by the column count.
pub fn analyze<'a>(
    packets: impl IntoIterator<Item = (usize, &'a Packet)>,
    scope: &Scope,
) -> Analysis {
    let mut a = Analysis::default();
    if scope.hidden_all {
        return a;
    }
    let columns = if scope.columns == 0 {
        512
    } else {
        scope.columns.min(4096)
    };
    let devices = &scope.devices[..scope.devices.len().min(MAX_DEVICES)];
    let mut records = Vec::new();
    let mut observed = None;
    for (id, p) in packets {
        Span::extend(&mut observed, p.us);
        if (!scope.channels.is_empty() && !scope.channels.contains(&p.ch))
            || (!devices.is_empty() && !devices.iter().any(|d| d.matches(p)))
        {
            continue;
        }
        Span::extend(&mut a.full, p.us);
        if scope.window.is_none_or(|w| w.contains(p.us)) {
            records.push((id, p));
        }
    }
    let Some(mut window) = scope.window.or(a.full) else {
        return a;
    };
    // Accommodate negative relative positions and avoid overflow on external input.
    let limit = i128::from(u64::MAX) + 1;
    window.start = window.start.max(-limit);
    window.end = window.end.min(limit);
    if window.width() == 0 {
        return a;
    }
    a.window = Some(window);
    a.ids = records.iter().map(|&(id, _)| id).collect();
    if !records.is_sorted_by_key(|&(id, p)| (p.us, id)) {
        records.sort_unstable_by_key(|&(id, p)| (p.us, id));
    }
    let signal = Grid {
        origin: window.start,
        step: ceil_width(window.width(), columns),
        window,
    };
    for i in 0..devices.len().max(1) {
        a.rssi.push(Series {
            device: devices.get(i).cloned(),
            bins: signal
                .spans()
                .map(|span| Signal {
                    span,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        });
    }
    // Anchor on absolute seconds, even for a panned window with a partial first bin.
    let origin = window.start.div_euclid(SECOND) * SECOND;
    a.step_us = ceil_width(ceil_width(window.end - origin, SECOND as usize), columns) * SECOND;
    let time = Grid {
        origin,
        step: a.step_us,
        window,
    };
    a.time = time
        .spans()
        .map(|span| TimeBin {
            span,
            partial: span.width() < time.step
                || observed.is_some_and(|w| span.start < w.start || span.end > w.end),
            observed: observed.is_some_and(|w| span.start < w.end && w.start < span.end),
            ..Default::default()
        })
        .collect();
    let mut channels: [Vec<usize>; 256] = std::array::from_fn(|_| Vec::new());
    for &(id, p) in &records {
        channels[p.ch as usize].push(id);
        a.time[time.index(p.us)].add(id, p);
        if !matches!(p.error, Some("radio" | "missing"))
            && (devices.is_empty() || !matches!(p.kind, "SCAN_REQ" | "CONNECT_IND"))
            && let Some(value) = p.signal_dbm()
        {
            let series = devices.iter().position(|d| d.matches(p)).unwrap_or(0);
            a.rssi[series].bins[signal.index(p.us)].add(id, value);
        }
    }
    for s in &mut a.rssi {
        s.finish();
    }
    for b in &a.time {
        a.checked += b.checked;
        a.crc += b.crc;
        a.radio += b.radio;
        a.missing += b.missing;
    }
    a.channels = channels
        .into_iter()
        .enumerate()
        .filter(|(_, ids)| !ids.is_empty())
        .map(|(ch, ids)| Channel { ch: ch as u8, ids })
        .collect();
    a.interval = intervals(&records, columns);
    a
}

#[cfg(test)]
mod tests;
