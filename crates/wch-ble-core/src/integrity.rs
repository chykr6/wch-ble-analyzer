//! 07B bench records. Only the fixed-size matcher runs on the capture path.
//! Offline analysis uses monotonic host arrival times, never PCAP timestamps.

use crate::{ADV, Packet};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

mod sequence;
#[cfg(test)]
mod tests;
pub use sequence::{Comparison, ExpectedKeys, LaneSequences, Sequence, Sequences};

const PREFIX: &[u8] = &[
    0x02, 0x01, 0x04, 0x1b, 0x21, 0x9d, 0xa7, 0x24, 0x33, 0x4c, 0x8b, 0x48, 0xa0, 0xa6, 0x23, 0x77,
    0x19, 0x07, 0x0b, 0x00, 0x01,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub run: u32,
    pub segment: u8,
    pub mode: u8,
    pub seq: u32,
}

impl Observation {
    pub fn is_summary(self) -> bool {
        self.segment & 0x80 != 0
    }

    fn valid(self) -> bool {
        self.run != 0
            && (data_mode(self.segment, self.mode)
                || matches!((self.segment, self.mode), (129..=147, 128..=143)))
    }
}

// Segment 20 is continuous and has no summary of its own.
fn data_mode(segment: u8, mode: u8) -> bool {
    matches!((segment, mode), (1..=20, 1..=12))
}

/// Match both AD structures, the complete UUID including version, and the
/// exact wire length. The address and the GUI's disposable AD cache are unused.
pub fn parse(packet: &Packet) -> Option<Observation> {
    if packet.error.is_some()
        || packet.aa != ADV
        || !(37..=39).contains(&packet.ch)
        || packet.kind != "ADV_NONCONN_IND"
        || packet.pdu.len() != 39
        || packet.pdu[0] & !0x40 != 2
        || packet.pdu[1] != 37
    {
        return None;
    }
    let b = packet.pdu[8..].strip_prefix(PREFIX)?;
    let o = Observation {
        run: u32::from_le_bytes(b[..4].try_into().ok()?),
        segment: b[4],
        mode: b[5],
        seq: u32::from_le_bytes(b[6..].try_into().ok()?),
    };
    o.valid().then_some(o)
}

#[derive(Debug)]
struct Record {
    us: u64,
    lane: usize,
    value: Observation,
}

#[derive(Default, Debug, Serialize)]
pub struct BoardField {
    pub value: u32,
    pub observations: [usize; 3],
    pub first_us: u64,
    pub last_us: u64,
}

pub const BOARD_FIELDS: [&str; 16] = [
    "segment_start_tick",
    "segment_end_tick",
    "callbacks",
    "generated",
    "requests",
    "accepted",
    "completed",
    "rejects",
    "failed_done",
    "late",
    "overflow",
    "first_completed_seq",
    "last_completed_seq",
    "first_callback_tick",
    "last_callback_tick",
    "flags",
];

/// Board-side software checks only. Even an exact rolling comparison
/// cannot establish the on-air value, interval boundaries or lane mask.
#[derive(Debug, Serialize)]
pub struct BoardCheck {
    pub fields_present: usize,
    pub status_bits: Option<u8>,
    pub before_start: Option<u8>,
    pub after_stop: Option<u8>,
    pub elapsed_ticks: Option<u32>,
    pub accounting_balanced: Option<bool>,
    pub callback_snapshot_matches: Option<bool>,
}

fn check_board(fields: &[Option<BoardField>; 16], mode: u8) -> BoardCheck {
    let values = fields.each_ref().map(|f| f.as_ref().map(|v| v.value));
    let accounting_balanced = match values[3..9] {
        [
            Some(g),
            Some(r),
            Some(a),
            Some(c),
            Some(rejected),
            Some(failed),
        ] => Some(
            a.checked_add(rejected) == Some(r)
                && c.checked_add(failed) == Some(a)
                && c.checked_add(1) == Some(g),
        ),
        _ => None,
    };
    let callback_snapshot_matches = match (values[2], values[9], values[10], values[15]) {
        (Some(n @ 1..=100_000), Some(0), Some(0), Some(flags))
            if matches!(flags & 0xfff, 7 | 15) && accounting_balanced == Some(true) =>
        {
            // Recompute independently from the injection schedule.
            let sum = (0..n).fold(0u32, |sum, i| {
                let seq = match mode {
                    7 => 0,
                    8 | 9 => {
                        i - i.saturating_sub(9).min(3) + 2 * u32::from(i >= 25) - u32::from(i >= 40)
                    }
                    10 => i.wrapping_sub(16),
                    _ => i,
                };
                sum.wrapping_mul(33).wrapping_add(seq).wrapping_add(1) & 0xffff
            });
            Some(sum == flags >> 16)
        }
        _ => None,
    };
    BoardCheck {
        fields_present: values.iter().flatten().count(),
        status_bits: values[15].map(|v| v as u8),
        before_start: values[15].map(|v| ((v >> 8) & 15) as u8),
        after_stop: values[15].map(|v| ((v >> 12) & 15) as u8),
        elapsed_ticks: values[1]
            .zip(values[0])
            .map(|(end, start)| end.wrapping_sub(start)),
        accounting_balanced,
        callback_snapshot_matches,
    }
}

/// Input row order is retained. Each board field can be received many times.
/// A missing field remains unknown even when the other fields agree.
pub struct Log {
    rows: Vec<Record>,
    pub board: BTreeMap<(u32, u8), [Option<BoardField>; 16]>,
    runs: Vec<u32>,
    modes: BTreeMap<(u32, u8), u8>,
}

fn record(line: &str) -> Result<Record> {
    let mut columns = line.split('\t');
    let mut next = || columns.next().context("missing column");
    let us = next()?.parse()?;
    let channel: u8 = next()?.parse()?;
    ensure!((37..=39).contains(&channel), "invalid channel");
    let value = Observation {
        run: next()?.parse()?,
        segment: next()?.parse()?,
        mode: next()?.parse()?,
        seq: next()?.parse()?,
    };
    ensure!(columns.next().is_none(), "unexpected column");
    // The writer reserves 0/0/0/0 for background and 0/0/0/1 for 07A.
    ensure!(
        value.valid()
            || matches!(
                (value.run, value.segment, value.mode, value.seq),
                (0, 0, 0, 0..=1)
            ),
        "invalid observation"
    );
    Ok(Record {
        us,
        lane: usize::from(channel - 37),
        value,
    })
}

impl Log {
    /// Reject missing trailers, dropped measurements and malformed or
    /// contradictory source records before producing any coverage numbers.
    pub fn read(tsv: &str) -> Result<Self> {
        ensure!(tsv.ends_with('\n'), "truncated record");
        let mut lines = tsv.trim_start_matches('\u{feff}').lines();
        ensure!(
            lines.next() == Some("us\tchannel\trun\tsegment\tmode\tseq"),
            "unexpected event header"
        );
        let footer = lines.next_back().context("missing trailer")?;
        let mut log = Self {
            rows: Vec::new(),
            board: BTreeMap::new(),
            runs: Vec::new(),
            modes: BTreeMap::new(),
        };
        let mut seen = BTreeSet::new();
        let mut last = [0; 3];
        for (i, line) in lines.enumerate() {
            ensure!(i < 1_000_000, "too many event records");
            let row = record(line).with_context(|| format!("event line {}", i + 2))?;
            ensure!(
                log.rows.last().is_none_or(|p| p.us <= row.us),
                "host clock reversed"
            );
            let o = row.value;
            if o.run != 0 {
                if log.runs.last() != Some(&o.run) {
                    ensure!(seen.insert(o.run), "run ID reused or sources interleaved");
                    log.runs.push(o.run);
                    last = [0; 3];
                }
                let seg = o.segment & 127;
                // Each finite data phase is followed by a distinct summary phase.
                let phase = 2 * seg + u8::from(o.is_summary());
                ensure!(phase >= last[row.lane], "segment rollback on one lane");
                last[row.lane] = phase;
                if o.is_summary() {
                    let fields = log.board.entry((o.run, seg)).or_default();
                    let field =
                        fields[usize::from(o.mode - 128)].get_or_insert_with(|| BoardField {
                            value: o.seq,
                            first_us: row.us,
                            ..BoardField::default()
                        });
                    ensure!(field.value == o.seq, "conflicting board summaries");
                    field.observations[row.lane] += 1;
                    field.last_us = row.us;
                } else {
                    ensure!(
                        *log.modes.entry((o.run, seg)).or_insert(o.mode) == o.mode,
                        "conflicting segment modes"
                    );
                }
            }
            log.rows.push(row);
        }
        let mut fields = footer.split('\t');
        ensure!(fields.next() == Some("#end"), "missing #end trailer");
        ensure!(
            fields.next().context("missing total")?.parse::<usize>()? == log.rows.len(),
            "event count mismatch"
        );
        ensure!(
            fields.next() == Some("0") && fields.next().is_none(),
            "missing or incomplete measurement"
        );
        Ok(log)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Evidence {
    Synthetic,
    Update,
    Callback,
    Reference,
}

/// A list gives the actual order and multiplicity at the named comparison
/// layer. Reference entries require the independently observed lane mask.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Expected {
    Sequence(u32),
    Routed { seq: u32, channels: u8 },
}

/// One independently bounded interval. Bits 0..2 are CH37..39.
/// Use run=segment=mode=0 for the unnumbered 07A advertiser.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interval {
    pub run: u32,
    pub segment: u8,
    pub mode: u8,
    pub from_us: u64,
    pub to_us: u64,
    pub rx: u8,
    #[serde(default)]
    pub silent: bool,
    pub evidence: Option<Evidence>,
    pub expected: Option<Vec<Expected>>,
    #[serde(default)]
    pub anchors: Vec<[u64; 2]>,
    #[serde(default)]
    pub uncertainty_us: u64,
}

impl Interval {
    fn tx(&self) -> u8 {
        match self.mode {
            _ if self.silent => 0,
            1 | 8 => 1,
            2 => 2,
            3 => 4,
            _ => 7,
        }
    }

    fn matches(&self, o: Observation) -> bool {
        if self.run == 0 {
            return o.run == 0 && o.seq == 1;
        }
        o.run == self.run && o.segment == self.segment && o.mode == self.mode
    }
}

#[derive(Debug, Serialize)]
pub struct ClockFit {
    pub samples: usize,
    pub drift_ppm: f64,
    pub offset_us: f64,
    pub max_residual_us: f64,
}

/// Independent [unwrapped source_us, host_us] anchors. USB arrival time of
/// a repeated summary cannot serve as the original source timestamp.
fn fit(anchors: &[[u64; 2]]) -> Result<Option<ClockFit>> {
    if anchors.is_empty() {
        return Ok(None);
    }
    ensure!(
        anchors.len() >= 3
            && anchors
                .windows(2)
                .all(|w| w[0][0] < w[1][0] && w[0][1] < w[1][1]),
        "need at least three strictly increasing clock anchors"
    );
    let n = anchors.len() as f64;
    let points = anchors.iter().map(|&[x, y]| (x as f64, y as f64));
    let (sx, sy) = points
        .clone()
        .fold((0., 0.), |(a, b), (x, y)| (a + x, b + y));
    let (mx, my) = (sx / n, sy / n);
    let (xy, xx) = points.clone().fold((0., 0.), |(a, b), (x, y)| {
        (a + (x - mx) * (y - my), b + (x - mx).powi(2))
    });
    ensure!(xx > 0., "clock anchors lack precision");
    let slope = xy / xx;
    let offset_us = my - slope * mx;
    let max_residual_us = points
        .map(|(x, y)| (slope * x + offset_us - y).abs())
        .fold(0., f64::max);
    Ok(Some(ClockFit {
        samples: anchors.len(),
        drift_ppm: (slope - 1.) * 1e6,
        offset_us,
        max_residual_us,
    }))
}

#[derive(Default, Debug, Serialize)]
pub struct Activity {
    pub count: usize,
    pub first_us: Option<u64>,
    pub last_us: Option<u64>,
    pub max_gap_us: u64,
    pub empty_1s: usize,
    pub longest_empty_1s: usize,
    pub empty_5s: usize,
    pub longest_empty_5s: usize,
    pub gap_at_least_10s: bool,
}

impl Activity {
    fn observe(&mut self, us: u64, start: u64) {
        self.first_us.get_or_insert(us);
        self.count += 1;
        self.max_gap_us = self
            .max_gap_us
            .max(us - self.last_us.replace(us).unwrap_or(start));
    }

    fn finish(&mut self, p: &Interval, windows: &[Window], empty: impl Fn(&Window) -> bool) {
        self.max_gap_us = self
            .max_gap_us
            .max(p.to_us - self.last_us.unwrap_or(p.from_us));
        self.gap_at_least_10s = self.max_gap_us >= 10_000_000;
        for (width, count, longest) in [
            (1_000_000, &mut self.empty_1s, &mut self.longest_empty_1s),
            (5_000_000, &mut self.empty_5s, &mut self.longest_empty_5s),
        ] {
            let mut streak = 0;
            for window in windows
                .iter()
                .filter(|w| w.width_s * 1_000_000 == width && w.to_us - w.from_us == width)
            {
                if empty(window) {
                    *count += 1;
                    streak += 1;
                    *longest = (*longest).max(streak);
                } else {
                    streak = 0;
                }
            }
        }
    }
}

#[derive(Debug)]
pub struct Window {
    pub width_s: u64,
    pub from_us: u64,
    pub to_us: u64,
    pub same: [usize; 3],
    pub target: [usize; 3],
}

#[derive(Debug, Serialize)]
pub struct Analysis {
    pub run_ids: Vec<u32>,
    pub records: usize,
    pub before: usize,
    pub between: usize,
    pub after: usize,
    pub intervals: Vec<Report>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub run: u32,
    pub segment: u8,
    pub mode: u8,
    pub from_us: u64,
    pub to_us: u64,
    pub rx: u8,
    pub tx: u8,
    pub silent: bool,
    pub same: [Activity; 3],
    pub target: [Activity; 3],
    pub board_records: [usize; 3],
    pub board_check: Option<BoardCheck>,
    pub other_test_data: [usize; 3],
    pub boundary_targets: [usize; 3],
    pub unexpected_target: [usize; 3],
    pub disabled_rx_frames: [usize; 3],
    pub clock: Option<ClockFit>,
    pub uncertainty_us: u64,
    pub sequences: Option<Sequences>,
    #[serde(skip)]
    pub windows: Vec<Window>,
}

impl Log {
    /// Intervals are disjoint and half-open. No clock alignment is guessed.
    pub fn analyze(&self, plan: &[Interval]) -> Result<Analysis> {
        ensure!((1..=256).contains(&plan.len()), "expected 1..256 intervals");
        let mut intervals = Vec::new();
        let mut total_us = 0;
        let mut boundary = 0;
        let mut end = 0;
        let mut between = 0;
        let mut before = 0;
        for p in plan {
            ensure!(
                p.from_us >= boundary && p.to_us > p.from_us,
                "overlap or invalid interval"
            );
            total_us += p.to_us - p.from_us;
            ensure!(total_us <= 7_200_000_000, "plan exceeds two hours");
            ensure!(matches!(p.rx, 1..=7), "invalid receiver mask");
            ensure!(
                (p.run == 0 && p.segment == 0 && p.mode == 0)
                    || (p.run != 0 && data_mode(p.segment, p.mode)),
                "invalid target"
            );
            ensure!(
                self.modes
                    .get(&(p.run, p.segment))
                    .is_none_or(|&mode| mode == p.mode),
                "plan mode conflicts with observed segment"
            );
            ensure!(
                p.evidence.is_some() == p.expected.is_some()
                    && ((p.run > 0 && !p.silent) || p.expected.is_none()),
                "expected requires evidence and a numbered, active interval"
            );
            let from = self.rows.partition_point(|r| r.us < p.from_us);
            if intervals.is_empty() {
                before = from;
            } else {
                between += from - end;
            }
            end = self.rows.partition_point(|r| r.us < p.to_us);
            let mut report = analyze(p, &self.rows[from..end])?;
            report.board_check = self
                .board
                .get(&(p.run, p.segment))
                .map(|fields| check_board(fields, p.mode));
            intervals.push(report);
            boundary = p.to_us;
        }
        Ok(Analysis {
            run_ids: self.runs.clone(),
            records: self.rows.len(),
            before,
            between,
            after: self.rows.len() - end,
            intervals,
        })
    }
}

fn analyze(p: &Interval, rows: &[Record]) -> Result<Report> {
    let mut windows = Vec::new();
    let mut same: [Activity; 3] = Default::default();
    let mut target: [Activity; 3] = Default::default();
    let mut board_records = [0; 3];
    let mut other_test_data = [0; 3];
    let mut boundary_targets = [0; 3];
    let mut unexpected_target = [0; 3];
    let mut disabled_rx_frames = [0; 3];
    let clock = fit(&p.anchors)?;
    let uncertainty_us = p.uncertainty_us.max(
        clock
            .as_ref()
            .map_or(0, |c| c.max_residual_us.ceil() as u64),
    );
    for width_s in [1, 5] {
        let width = width_s * 1_000_000;
        let mut rest = rows;
        let mut from_us = p.from_us;
        while from_us < p.to_us {
            let to_us = from_us.saturating_add(width).min(p.to_us);
            let len = rest.partition_point(|r| r.us < to_us);
            let mut w = Window {
                width_s,
                from_us,
                to_us,
                same: [0; 3],
                target: [0; 3],
            };
            for r in &rest[..len] {
                let i = r.lane;
                let hit = p.matches(r.value);
                w.same[i] += 1;
                w.target[i] += usize::from(hit);
                if width_s == 1 {
                    same[i].observe(r.us, p.from_us);
                    disabled_rx_frames[i] += usize::from(p.rx & (1 << i) == 0);
                    if hit {
                        target[i].observe(r.us, p.from_us);
                        unexpected_target[i] += usize::from(p.tx() & p.rx & (1 << i) == 0);
                        boundary_targets[i] += usize::from(
                            r.us - p.from_us < uncertainty_us || p.to_us - r.us <= uncertainty_us,
                        );
                    } else if r.value.is_summary() {
                        board_records[i] += 1;
                    } else if r.value.run != 0 || r.value.seq == 1 {
                        other_test_data[i] += 1;
                    }
                }
            }
            windows.push(w);
            rest = &rest[len..];
            from_us = to_us;
        }
    }
    for i in 0..3 {
        same[i].finish(p, &windows, |w| w.same[i] == 0);
        target[i].finish(p, &windows, |w| w.target[i] == 0);
        if p.silent {
            // A trailing summary or an early next segment also violates silence.
            unexpected_target[i] += board_records[i] + other_test_data[i];
        }
    }
    let sequences = if p.run > 0 && !p.silent {
        Some(sequence::compare(p, rows)?)
    } else {
        None
    };
    Ok(Report {
        run: p.run,
        segment: p.segment,
        mode: p.mode,
        from_us: p.from_us,
        to_us: p.to_us,
        rx: p.rx,
        tx: p.tx(),
        silent: p.silent,
        same,
        target,
        board_records,
        board_check: None,
        other_test_data,
        boundary_targets,
        unexpected_target,
        disabled_rx_frames,
        clock,
        uncertainty_us,
        sequences,
        windows,
    })
}
