//! Offline reconciliation. Work is proportional to input keys, including
//! across wrap and very large intentional jumps. No synthetic ranges.
use super::{BTreeMap, Evidence, Expected, Interval, Record, Result, Serialize, ensure};

const REORDER: i64 = 64;

#[derive(Default, Debug, Serialize)]
pub struct LaneSequences {
    pub unique: usize,
    pub repeats: usize,
    pub reordered: usize,
    pub within_window: usize,
    pub past_watermark: usize,
    pub first: Option<i64>,
    pub last: Option<i64>,
    /// Raw numeric holes only. A source may deliberately skip those values.
    pub interior_holes: u64,
    pub longest_interior_hole: u64,
    pub comparison: Option<Comparison>,
}

#[derive(Default, Debug, Serialize)]
pub struct Comparison {
    pub expected: usize,
    pub hits: usize,
    pub missing: usize,
    pub extra: usize,
    pub coverage: Option<f64>,
    pub longest_missing: Option<usize>,
}

#[derive(Default, Debug)]
pub struct Sequence {
    pub expected: [usize; 3],
    pub observed: [usize; 3],
    pub first_us: [Option<u64>; 3],
    /// Distance behind the high-water mark at first arrival. Zero means in order.
    pub behind: [u64; 3],
}

#[derive(Debug, Serialize)]
pub struct Sequences {
    pub evidence: Option<Evidence>,
    pub reorder_window: i64,
    pub lanes: [LaneSequences; 3],
    pub observed_union: usize,
    pub union_interior_holes: u64,
    pub longest_union_interior_hole: u64,
    /// Index = bit mask of lanes observing a unique key. Reused keys count once.
    pub observed_keys_by_mask: [usize; 8],
    pub expected: Option<ExpectedKeys>,
    #[serde(skip)]
    pub keys: BTreeMap<i64, Sequence>,
}

#[derive(Default, Debug, Serialize)]
pub struct ExpectedKeys {
    pub multiset: bool,
    pub keys: usize,
    pub matched_keys_by_mask: [usize; 8],
    pub missing_on_only_one: [usize; 3],
    pub missing_on_all: usize,
    pub longest_missing_on_all: usize,
    pub outside_rx: usize,
}

fn mask(counts: [usize; 3]) -> u8 {
    counts
        .into_iter()
        .enumerate()
        .fold(0, |mask, (i, n)| mask | (u8::from(n != 0) << i))
}

/// Compare absolute expected and received multisets when a source reuses
/// payloads. Partial hits on a reused value have no unique time assignment.
fn reconcile(
    lanes: &mut [LaneSequences; 3],
    keys: &BTreeMap<i64, Sequence>,
    mut source: ExpectedKeys,
) -> ExpectedKeys {
    let mut absent = 0;
    let mut streak = [0; 3];
    for lane in lanes.iter_mut() {
        lane.comparison = Some(Comparison {
            longest_missing: Some(0),
            ..Comparison::default()
        });
    }
    for key in keys.values() {
        let enabled = mask(key.expected);
        if enabled != 0 {
            let matched = enabled & mask(key.observed);
            source.keys += 1;
            source.matched_keys_by_mask[matched as usize] += 1;
            if matched == 0 {
                source.missing_on_all += 1;
                absent += 1;
                source.longest_missing_on_all = source.longest_missing_on_all.max(absent);
            } else {
                absent = 0;
                let missing = enabled ^ matched;
                if missing.is_power_of_two() {
                    source.missing_on_only_one[missing.trailing_zeros() as usize] += 1;
                }
            }
        }
        for (i, lane) in lanes.iter_mut().enumerate() {
            let c = lane.comparison.as_mut().unwrap();
            let wanted = key.expected[i];
            let got = if source.multiset {
                key.observed[i]
            } else {
                key.observed[i].min(1)
            };
            c.expected += wanted;
            c.hits += got.min(wanted);
            c.extra += got.saturating_sub(wanted);
            if got == 0 {
                streak[i] += wanted;
                c.longest_missing = c.longest_missing.map(|v| v.max(streak[i]));
            } else if got < wanted {
                c.longest_missing = None;
            } else if wanted != 0 {
                streak[i] = 0;
            }
        }
    }
    for lane in lanes.iter_mut() {
        let c = lane.comparison.as_mut().unwrap();
        c.missing = c.expected - c.hits;
        if c.expected > 0 {
            c.coverage = Some(c.hits as f64 / c.expected as f64);
        } else {
            c.longest_missing = None;
        }
    }
    source
}

pub(super) fn compare(p: &Interval, rows: &[Record]) -> Result<Sequences> {
    // RFC 1982. The entire short bench interval must fit within one open
    // half space. A negative coordinate means an arrival before the anchor
    // across wrap, so normalize every lane by the same whole cycle below.
    let mut anchor = None;
    let mut extend = |seq: u32| {
        let origin = *anchor.get_or_insert(seq);
        i64::from(origin) + i64::from(seq.wrapping_sub(origin) as i32)
    };
    let mut keys = BTreeMap::<i64, Sequence>::new();
    let mut source = ExpectedKeys::default();
    let mut previous = None;
    for event in p.expected.iter().flatten() {
        let (seq, channels) = match *event {
            Expected::Sequence(n) => {
                ensure!(
                    !matches!(p.evidence, Some(Evidence::Reference)),
                    "reference entries require explicit channels"
                );
                (n, p.tx())
            }
            Expected::Routed { seq, channels } => (seq, channels),
        };
        ensure!(
            channels != 0 && channels & !p.tx() == 0,
            "unexpected source channel mask"
        );
        let n = extend(seq);
        ensure!(
            previous.is_none_or(|prev| n >= prev),
            "source list reversed or ambiguous"
        );
        source.multiset |= previous == Some(n);
        previous = Some(n);
        if channels & p.rx == 0 {
            source.outside_rx += 1;
        }
        let key = keys.entry(n).or_default();
        for (i, count) in key.expected.iter_mut().enumerate() {
            *count += usize::from(channels & p.rx & (1 << i) != 0);
        }
    }

    // Detect disorder before sorting. Older observations are retained for
    // the drained set comparison, even after crossing the reorder watermark.
    let mut lanes: [LaneSequences; 3] = Default::default();
    let mut high = [i64::MIN; 3];
    for r in rows.iter().filter(|r| p.matches(r.value)) {
        let i = r.lane;
        let lane = &mut lanes[i];
        let n = extend(r.value.seq);
        let key = keys.entry(n).or_default();
        key.observed[i] += 1;
        if key.observed[i] > 1 {
            lane.repeats += 1;
            continue;
        }
        lane.unique += 1;
        key.first_us[i] = Some(r.us);
        if n < high[i] {
            let behind = high[i] - n;
            key.behind[i] = behind as u64;
            lane.reordered += 1;
            if behind <= REORDER {
                lane.within_window += 1;
            } else {
                lane.past_watermark += 1;
            }
        } else {
            high[i] = n;
        }
    }
    if let (Some((&min, _)), Some((&max, _))) = (keys.first_key_value(), keys.last_key_value()) {
        ensure!(max - min < 1 << 31, "ambiguous serial span");
        if min < 0 {
            keys = keys.into_iter().map(|(n, k)| (n + (1 << 32), k)).collect();
        }
    }
    let mut observed_keys_by_mask = [0; 8];
    let mut observed_union = 0;
    let mut union_interior_holes = 0;
    let mut longest_union_interior_hole = 0;
    let mut previous_seen = None;
    for (&n, key) in &keys {
        let seen = mask(key.observed);
        if seen == 0 {
            continue;
        }
        observed_keys_by_mask[seen as usize] += 1;
        observed_union += 1;
        if let Some(prev) = previous_seen.replace(n) {
            let gap = (n - prev - 1) as u64;
            union_interior_holes += gap;
            longest_union_interior_hole = longest_union_interior_hole.max(gap);
        }
        for (i, lane) in lanes.iter_mut().enumerate() {
            if key.observed[i] > 0 {
                lane.first.get_or_insert(n);
                if let Some(prev) = lane.last.replace(n) {
                    let gap = (n - prev - 1) as u64;
                    lane.interior_holes += gap;
                    lane.longest_interior_hole = lane.longest_interior_hole.max(gap);
                }
            }
        }
    }
    let expected = p.evidence.map(|_| reconcile(&mut lanes, &keys, source));
    Ok(Sequences {
        evidence: p.evidence,
        reorder_window: REORDER,
        lanes,
        observed_union,
        union_interior_holes,
        longest_union_interior_hole,
        observed_keys_by_mask,
        expected,
        keys,
    })
}
