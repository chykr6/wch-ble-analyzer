use super::*;
use crate::{ADV, Overview, WINDOW};

fn sample(us: u64, ch: u8, rssi: i8, header: u8) -> Packet {
    Packet::new(us, ch, rssi, ADV, &[header, 6, 1, 0, 0, 0, 0, 0], None)
}

fn run(packets: &[Packet], scope: &Scope) -> Analysis {
    analyze(packets.iter().enumerate(), scope)
}

#[test]
fn half_open_windows_and_observation_boundaries() {
    let packets = [500_000, 999_999, 1_000_000, 3_200_000].map(|us| sample(us, 37, -50, 0));
    let mut scope = Scope::default();
    let all = run(&packets, &scope);
    assert_eq!(
        all.full,
        Some(Span {
            start: 500_000,
            end: 3_200_001
        })
    );
    assert_eq!(all.step_us, SECOND);
    assert_eq!(all.time.len(), 4);
    assert!(all.time[0].partial && all.time[3].partial);
    assert!(!all.time[1].partial);
    assert_eq!(all.time[0].ids, [0, 1]);
    assert_eq!(all.time[1].ids, [2]);
    assert!(all.time[2].ids.is_empty() && all.time[2].observed);
    assert_eq!(all.time[3].ids, [3]);
    scope.window = Some(Span {
        start: -SECOND,
        end: SECOND,
    });
    let left = run(&packets, &scope);
    assert!(!left.time[0].observed && left.time[0].ids.is_empty());
    scope.window = Some(Span {
        start: SECOND,
        end: 4 * SECOND,
    });
    let right = run(&packets, &scope);
    assert_eq!([left.ids, right.ids].concat(), all.ids);
    assert_eq!(right.interval.samples, 1);
    assert_eq!(right.interval.median, Some(2_200_000.));
    assert_eq!(right.interval.mad, None);
    scope.window = Some(Span {
        start: SECOND,
        end: SECOND + 1,
    });
    let point = run(&packets, &scope);
    assert_eq!(point.ids, [2]);
    assert_eq!(point.rssi[0].bins.len(), 1);
    assert!(point.interval.bins.is_empty());
    scope.window = Some(Span {
        start: SECOND,
        end: SECOND,
    });
    assert!(run(&packets, &scope).ids.is_empty());
}

#[test]
fn interval_streams_sort_deduplicate_and_exclude_responses() {
    let packets = [
        sample(100, 37, -50, 0),
        sample(340, 37, -50, 0),
        sample(200, 37, -50, 0),
        sample(200, 37, -50, 0),
        sample(210, 37, -50, 4),
        sample(230, 37, -50, 2),
        sample(240, 38, -50, 0),
        sample(250, 39, -50, 0),
        sample(260, 37, -50, 0x40),
        sample(270, 37, -50, 4),
    ];
    let all = run(&packets, &Scope::default());
    let h = &all.interval;
    assert_eq!((h.samples, h.median, h.mad), (2, Some(120.), Some(20.)));
    assert!(h.bins.len() <= 40);
    assert_eq!(h.bins[0].ids, [2]);
    assert!(h.bins[0].span.contains(100));
    let last = h.bins.last().unwrap();
    assert!(last.span.contains(140));
    assert_eq!(last.ids, [1]);
    assert!(
        h.bins
            .windows(2)
            .all(|pair| pair[0].span.end == pair[1].span.start)
    );
    assert_eq!(all.ids.len(), 10);
    assert_eq!(all, run(&packets, &Scope::default()));
}

#[test]
fn full_history_and_rolling_overview_use_the_same_units() {
    let mut overview = Overview::default();
    let packets: Vec<_> = (0..100).map(|i| sample(i * 100_000, 37, -50, 0)).collect();
    for (i, p) in packets.iter().enumerate() {
        overview.push(p, i);
    }
    let a = run(&packets, &Scope::default());
    let h = a.interval;
    assert_eq!(h.bins.len(), 1);
    assert_eq!((h.samples, h.median, h.mad), (99, Some(100_000.), Some(0.)));
    assert_eq!(
        overview.devices.values().next().unwrap().interval(37),
        (WINDOW, h.median, h.mad)
    );
}

#[test]
fn comparison_keeps_address_types_separate_and_requests_traceable() {
    let packets = [
        sample(100, 37, -40, 0),
        sample(100, 37, -90, 0x40),
        sample(180, 38, -50, 0),
        sample(200, 37, -80, 0x40),
        Packet::new(
            205,
            37,
            -10,
            ADV,
            &[0x83, 12, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0],
            None,
        ),
        sample(300, 39, -60, 0),
        sample(400, 7, -30, 0),
    ];
    let mut scope = Scope {
        devices: packets[..2]
            .iter()
            .map(|p| DeviceKey::from_packet(p).unwrap())
            .collect(),
        channels: vec![37, 38],
        ..Default::default()
    };
    let a = run(&packets, &scope);
    assert_eq!(a.rssi.len(), 2);
    assert_eq!(a.ids, [0, 1, 2, 3, 4]);
    assert_eq!(a.channels[0].ids, [0, 1, 3, 4]);
    assert_eq!(a.channels[1].ids, [2]);
    assert_eq!(a.rssi[0].mean, Some(-45.));
    assert_eq!(a.rssi[1].mean, Some(-85.));
    assert_eq!(a.interval.samples, 1);
    scope.devices.remove(0);
    assert_eq!(run(&packets, &scope).ids, [1, 3, 4]);
    scope.hidden_all = true;
    assert!(run(&packets, &scope).ids.is_empty());
    let offline = run(
        &packets,
        &Scope {
            channels: vec![7],
            ..Default::default()
        },
    );
    assert_eq!(offline.channels[0].ch, 7);
    assert_eq!(offline.ids, [6]);
}

#[test]
fn downsampling_preserves_extrema_gaps_and_noncontiguous_ids() {
    let packets = [
        sample(9, 37, -60, 0),
        sample(1, 37, -120, 0),
        sample(2, 37, -10, 0),
        sample(3, 37, 127, 0),
        sample(4, 37, i8::MIN, 0),
        sample(60, 37, -50, 0),
    ];
    let a = analyze(
        packets.iter().enumerate().map(|(i, p)| (i * 7, p)),
        &Scope {
            columns: 3,
            ..Default::default()
        },
    );
    assert_eq!(a.ids, [0, 7, 14, 21, 28, 35]);
    let s = &a.rssi[0];
    assert_eq!(s.samples, 4);
    assert_eq!((s.min, s.max, s.mean), (Some(-120), Some(-10), Some(-60.)));
    assert_eq!(s.bins.len(), 3);
    assert_eq!(s.bins[0].ids, [7, 14, 0]);
    assert_eq!(s.bins[0].min, s.min);
    assert_eq!(s.bins[0].max, s.max);
    assert_eq!(s.bins[1].mean, None);
    assert_eq!(s.bins[2].ids, [35]);
}

#[test]
fn crc_uses_evidence_not_trailing_bytes() {
    let mut packets = [0, 1, 2, 3, 4, 1_000_000].map(|us| sample(us, 37, -70, 0));
    packets[0].checked = true;
    packets[1].checked = true;
    packets[1].error = Some("crc");
    packets[2].crc = Some([1, 2, 3]);
    packets[3].error = Some("missing");
    packets[4].error = Some("radio");
    let a = run(&packets, &Scope::default());
    assert_eq!((a.checked, a.crc, a.missing, a.radio), (2, 1, 1, 1));
    assert_eq!(a.time[0].ratio(), Some(0.5));
    assert_eq!(a.time[0].errors, [1]);
    assert_eq!(a.time[0].ids, [0, 1, 2, 3, 4]);
    assert_eq!(a.time[1].ratio(), None);
    assert_eq!(a.rssi[0].samples, 4);
}

#[test]
fn empty_single_extreme_and_adaptive_time() {
    let scope = Scope {
        columns: 2,
        ..Default::default()
    };
    assert_eq!(run(&[], &scope), Analysis::default());
    let packets = [u64::MAX, 0, 1].map(|us| sample(us, 37, -70, 0));
    let one = run(&packets[..1], &scope);
    assert_eq!(one.full.unwrap().width(), 1);
    assert_eq!(one.time[0].ids, [0]);
    let a = run(&packets, &scope);
    assert_eq!(a.time.len(), 2);
    assert!(a.step_us > SECOND);
    assert_eq!(a.time[0].ids, [1, 2]);
    assert_eq!(a.time[1].ids, [0]);
    assert_eq!(a.rssi[0].bins[1].ids, [0]);
    assert_eq!(a.interval.samples, 2);
    assert!(a.interval.bins.last().unwrap().span.contains(u64::MAX - 1));
    let top = i128::from(u64::MAX);
    assert_eq!(gap_stats(&mut [top, top - 1]).1, Some(0.5));
    let mut clipped = scope;
    clipped.window = Some(Span {
        start: i128::MIN,
        end: i128::MAX,
    });
    assert_eq!(run(&packets, &clipped).ids, a.ids);
}
