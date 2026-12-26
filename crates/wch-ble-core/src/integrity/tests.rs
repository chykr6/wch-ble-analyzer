use super::*;
use std::fmt::Write;

// Written as bytes independently of the production prefix and endian helpers.
const VECTOR: [u8; 31] = [
    2, 1, 4, 27, 33, 157, 167, 36, 51, 76, 139, 72, 160, 166, 35, 119, 25, 7, 11, 0, 1, 120, 86,
    52, 18, 1, 1, 254, 255, 255, 255,
];

#[test]
fn firmware_vector_requires_both_exact_ad_elements_and_a_valid_pdu() {
    let mut pdu = vec![2, 37, 1, 2, 3, 4, 5, 6];
    pdu.extend(VECTOR);
    let read = |pdu: &[u8], error| parse(&Packet::new(1, 37, -60, ADV, pdu, error));
    let valid = Observation {
        run: 0x12345678,
        segment: 1,
        mode: 1,
        seq: 0xffff_fffe,
    };
    assert_eq!(read(&pdu, None), Some(valid));
    for n in 0..pdu.len() {
        assert_eq!(read(&pdu[..n], None), None);
    }
    for i in 8..29 {
        let mut bad = pdu.clone();
        bad[i] ^= 1;
        assert_eq!(read(&bad, None), None);
    }
    for error in ["radio", "crc", "missing"] {
        assert_eq!(read(&pdu, Some(error)), None);
    }
    assert_eq!(parse(&Packet::new(1, 36, -60, ADV, &pdu, None)), None);
    pdu[0] = 4;
    assert_eq!(read(&pdu, None), None);
    pdu[0] = 0x42;
    let mut p = Packet::new(1, 38, -60, ADV, &pdu, None);
    p.drop_ad_cache();
    assert_eq!(parse(&p), Some(valid));
    pdu[34] = 13;
    assert_eq!(read(&pdu, None), None);
    pdu[34] = 144;
    assert_eq!(read(&pdu, None), None);
    pdu[34] = 128;
    assert_eq!(read(&pdu, None), None);
    pdu[33] = 129;
    assert!(read(&pdu, None).unwrap().is_summary());
    pdu[33] = 148;
    assert_eq!(read(&pdu, None), None);
    pdu[33] = 129;
    pdu[29..33].fill(0);
    assert_eq!(read(&pdu, None), None);
}

const HEADER: &str = "us\tchannel\trun\tsegment\tmode\tseq\n";

#[test]
fn split_and_joined_wch_frames_match_the_same_vector_at_every_boundary() {
    struct Input(std::collections::VecDeque<Vec<u8>>);
    impl crate::UsbTransport for Input {
        fn read(&mut self) -> Result<Vec<u8>> {
            Ok(self.0.pop_front().unwrap())
        }
        fn write(&mut self, _: &[u8]) -> Result<()> {
            panic!("unexpected write")
        }
    }
    let mut frame = vec![
        85, 16, 49, 0, 1, 2, 3, 4, 37, 0, 0, 0, 201, 0, 2, 37, 0, 1, 2, 3, 4, 5,
    ];
    frame.extend(VECTOR);
    let mut bad = frame.clone();
    bad[9] = 1;
    let wire = [frame.clone(), bad, frame].concat();
    for i in 0..=wire.len() {
        let input = Input([wire[..i].to_vec(), wire[i..].to_vec()].into());
        let mut radio = crate::Radio::new(Box::new(input), 37, None);
        let mut observed = Vec::new();
        for _ in 0..2 {
            radio
                .drain(&mut |p| observed.push(parse(&p).map(|v| v.seq)))
                .unwrap();
        }
        assert_eq!(observed, [Some(0xffff_fffe), None, Some(0xffff_fffe)]);
    }
}

fn log(rows: &str) -> Result<Log> {
    let data = rows.replace(' ', "\t");
    Log::read(&format!(
        "{HEADER}{data}#end\t{}\t0\n",
        rows.lines().count()
    ))
}

fn bench(lanes: [&[u32]; 3], expected: Option<&[u32]>) -> Report {
    let mut rows = String::new();
    let mut us = 0;
    for (i, values) in lanes.iter().enumerate() {
        for seq in *values {
            us += 1;
            writeln!(&mut rows, "{us} {} 42 11 4 {seq}", i + 37).unwrap();
        }
    }
    let mut p = plan();
    p.evidence = expected.map(|_| Evidence::Synthetic);
    p.expected = expected.map(|values| values.iter().copied().map(Expected::Sequence).collect());
    log(&rows)
        .unwrap()
        .analyze(&[p])
        .unwrap()
        .intervals
        .remove(0)
}

fn plan() -> Interval {
    serde_json::from_str(r#"{"run":42,"segment":11,"mode":4,"from_us":0,"to_us":12500000,"rx":7}"#)
        .unwrap()
}

#[test]
fn independent_six_event_list_detects_the_shared_hole_after_late_fill() {
    let s = bench(
        [
            &[100, 101, 101, 103, 102, 105],
            &[100, 101, 102, 103, 105],
            &[100, 101, 103, 105],
        ],
        Some(&[100, 101, 102, 103, 104, 105]),
    )
    .sequences
    .unwrap();
    assert_eq!(s.observed_union, 5);
    assert_eq!(s.union_interior_holes, 1);
    assert_eq!(s.observed_keys_by_mask, [0, 0, 0, 1, 0, 0, 0, 4]);
    let source = s.expected.unwrap();
    assert_eq!((source.keys, source.missing_on_all), (6, 1));
    assert_eq!(source.missing_on_only_one, [0, 0, 1]);
    assert_eq!(s.keys[&104].observed, [0, 0, 0]);
    assert_eq!(s.keys[&102].behind, [1, 0, 0]);
    assert_eq!(s.lanes.each_ref().map(|l| l.repeats), [1, 0, 0]);
    assert_eq!(s.lanes[0].within_window, 1);
    for (lane, missing) in s.lanes.iter().zip([1, 1, 2]) {
        let c = lane.comparison.as_ref().unwrap();
        assert_eq!(
            (c.hits, c.missing, c.extra, c.longest_missing),
            (6 - missing, missing, 0, Some(1))
        );
        assert_eq!(c.coverage, Some((6 - missing) as f64 / 6.));
    }
}

#[test]
fn no_endpoints_or_channel_union_can_reconstruct_a_missing_source_list() {
    let s = bench([&[300, 310], &[310], &[]], None).sequences.unwrap();
    assert!(s.expected.is_none());
    assert!(s.lanes.iter().all(|l| l.comparison.is_none()));
    assert_eq!(s.lanes[0].longest_interior_hole, 9);
    let empty = bench([&[1], &[], &[]], Some(&[])).sequences.unwrap();
    let c = empty.lanes[0].comparison.as_ref().unwrap();
    assert_eq!((c.expected, c.extra, c.coverage), (0, 1, None));
}

#[test]
fn missing_first_last_entire_lane_and_shared_consecutive_absences() {
    let s = bench([&[2, 3, 4, 8], &[2, 4], &[]], Some(&[1, 2, 3, 4, 5, 6, 7]))
        .sequences
        .unwrap();
    let [a, b, c] = s.lanes.each_ref().map(|l| l.comparison.as_ref().unwrap());
    assert_eq!((a.hits, a.extra, a.longest_missing), (3, 1, Some(3)));
    assert_eq!(b.missing, 5);
    assert_eq!((c.longest_missing, c.coverage), (Some(7), Some(0.)));
    assert_eq!(s.expected.unwrap().longest_missing_on_all, 3);
}

#[test]
fn wrap_out_of_order_and_past_watermark_observations_remain_visible() {
    let max = u32::MAX;
    let s = bench([&[0, max, 100, 1, 1], &[max, 0], &[]], None)
        .sequences
        .unwrap();
    assert_eq!(s.observed_union, 4);
    assert_eq!(s.keys[&(1 << 32)].observed, [1, 1, 0]);
    assert_eq!(s.keys[&i64::from(max)].behind[0], 1);
    let l = &s.lanes[0];
    assert_eq!(
        (l.reordered, l.within_window, l.past_watermark, l.repeats),
        (2, 1, 1, 1)
    );
    let s = bench([&[0, max, 100, 1], &[], &[]], Some(&[max, 0, 1, 100]))
        .sequences
        .unwrap();
    assert_eq!(s.lanes[0].comparison.as_ref().unwrap().hits, 4);
    let invalid = log("0 37 42 11 4 0\n1 37 42 11 4 2147483648\n").unwrap();
    assert!(invalid.analyze(&[plan()]).is_err());
}

#[test]
fn reuse_and_intentional_jumps_compare_occurrences_without_guessing_event_times() {
    let s = bench([&[9, 9, 9, 12], &[9, 12], &[9, 9, 12]], Some(&[9, 9, 12]))
        .sequences
        .unwrap();
    let [a, b, c] = s.lanes.each_ref().map(|l| l.comparison.as_ref().unwrap());
    assert!(s.expected.unwrap().multiset);
    assert_eq!((a.extra, a.missing, a.hits), (1, 0, 3));
    assert_eq!((b.missing, b.longest_missing), (1, None));
    assert_eq!((c.missing, c.longest_missing), (0, Some(0)));
}

#[test]
fn routed_reference_excludes_disabled_lanes_and_keeps_unexpected_hits() {
    let data = log("0 37 42 11 4 2\n1 39 42 11 4 1\n").unwrap();
    let p = serde_json::from_str(
        r#"{"run":42,"segment":11,"mode":4,"from_us":0,"to_us":20,"rx":3,
        "evidence":"reference","expected":[{"seq":1,"channels":4},{"seq":2,"channels":3}]}"#,
    )
    .unwrap();
    let mut result = data.analyze(&[p]).unwrap();
    let r = result.intervals.remove(0);
    assert_eq!(r.unexpected_target, [0, 0, 1]);
    let s = r.sequences.unwrap();
    assert_eq!(s.expected.unwrap().outside_rx, 1);
    let [a, b, c] = s.lanes.each_ref().map(|l| l.comparison.as_ref().unwrap());
    assert_eq!(
        (a.coverage, b.coverage, c.coverage),
        (Some(1.), Some(0.), None)
    );
    let mut p = plan();
    p.expected = Some(vec![]);
    assert!(data.analyze(&[p]).is_err());
    let mut p = plan();
    p.evidence = Some(Evidence::Reference);
    p.expected = Some(vec![
        Expected::Routed {
            seq: 1,
            channels: 2,
        },
        Expected::Sequence(2),
    ]);
    assert!(data.analyze(&[p]).is_err());
}

#[test]
fn mode_conflict_rejects_the_plan_but_absent_segments_remain_measurable() {
    let data = log("0 37 42 11 5 1\n").unwrap();
    let mut p = plan();
    p.from_us = 1;
    assert!(data.analyze(&[p]).is_err());
    let mut p = plan();
    p.segment = 12;
    assert!(data.analyze(&[p]).is_ok());
    let mut p = plan();
    p.mode = 13;
    assert!(log("").unwrap().analyze(&[p]).is_err());
    assert!(log("0 37 42 11 13 1\n").is_err());
    assert!(log("0 37 42 21 4 1\n").is_err());
    assert!(log("0 37 42 148 128 1\n").is_err());
}

#[test]
fn half_open_windows_retain_partial_tail_silence_and_07a_background() {
    let mut p = plan();
    p.run = 0;
    p.segment = 0;
    p.mode = 0;
    let mut silence = plan();
    silence.from_us = p.to_us;
    silence.to_us = 30_000_000;
    silence.silent = true;
    let data = log("0 37 0 0 0 0\n5000000 37 0 0 0 1\n10000000 38 0 0 0 0\n12500000 37 0 0 0 0\n30000000 37 42 11 4 1\n").unwrap();
    let result = data.analyze(&[p, silence]).unwrap();
    let r = &result.intervals[0];
    assert_eq!(result.after, 1);
    assert!(r.sequences.is_none());
    assert_eq!(r.windows.len(), 13 + 3);
    assert_eq!(r.windows[13].target[0], 0);
    assert_eq!(r.windows[14].target[0], 1);
    assert_eq!(r.windows[15].same[1], 1);
    assert_eq!(r.target[0].max_gap_us, 7_500_000);
    assert_eq!(r.target[2].longest_empty_1s, 12);
    assert_eq!(
        (r.target[2].longest_empty_5s, r.target[2].max_gap_us),
        (2, 12_500_000)
    );
    let quiet = &result.intervals[1];
    assert!(quiet.silent && quiet.sequences.is_none());
    assert_eq!(quiet.same[0].count, 1);
    assert!(quiet.target[0].gap_at_least_10s);
}

#[test]
fn a_lane_cannot_return_to_data_after_its_summary() {
    assert!(log("0 37 42 1 7 0\n1 37 42 129 128 1\n2 37 42 1 7 0\n").is_err());
    // Independent USB reads may interleave the end of one lane with the next.
    assert!(log("0 37 42 129 128 1\n1 38 42 1 7 0\n2 37 42 2 1 0\n").is_ok());
}

#[test]
fn planned_silence_checks_summaries_and_early_resumption_on_every_lane() {
    let mut p = plan();
    p.segment = 18;
    p.mode = 11;
    p.silent = true;
    let data = log("0 37 42 18 11 4\n1 37 42 146 128 1\n2 38 42 19 12 0\n3 39 0 0 0 0\n").unwrap();
    let result = data.analyze(&[p]).unwrap();
    let r = &result.intervals[0];
    assert_eq!(r.target.each_ref().map(|a| a.count), [1, 0, 0]);
    assert_eq!(r.board_records, [1, 0, 0]);
    assert_eq!(r.other_test_data, [0, 1, 0]);
    assert_eq!(r.unexpected_target, [2, 1, 0]);
    assert_eq!(r.same[2].count, 1);
    assert!(r.sequences.is_none());
}

#[test]
fn incomplete_or_corrupt_measurements_are_rejected() {
    for text in [
        "0\t37\t0\t0\t0\t0\n",
        "#end\t0\t0",
        "#end\t1\t0\n",
        "#end\t0\t1\n",
        "#end\t0\t0\n#end\t0\t0\n",
    ] {
        assert!(Log::read(&format!("{HEADER}{text}")).is_err());
    }
    for rows in [
        "0 40 0 0 0 0\n",
        "0 37 0 0 0 2\n",
        "0 37 1 0 4 2\n",
        "0 37 1 1 14 2\n",
        "0 37 1 1 4 2\n1 38 1 1 5 3\n",
        "0 37 1 2 4 0\n1 37 1 1 4 0\n",
        "0 37 1 1 4 0\n1 37 2 1 4 0\n2 37 1 1 4 0\n",
        "0 37 1 129 128 1\n1 38 1 129 128 2\n",
        "2 38 1 1 4 0\n1 37 1 1 4 1\n",
    ] {
        assert!(log(rows).is_err());
    }
}

#[test]
fn source_restart_and_board_records_are_not_data_duplicates() {
    let data =
        log("0 37 42 11 4 0\n1 37 42 139 130 10\n2 38 42 139 130 10\n3 37 43 1 7 0\n").unwrap();
    let result = data.analyze(&[plan()]).unwrap();
    assert_eq!(result.run_ids, vec![42, 43]);
    let r = &result.intervals[0];
    assert_eq!(r.board_records, [1, 1, 0]);
    assert_eq!(r.other_test_data, [1, 0, 0]);
    assert_eq!(r.target[0].count, 1);
    assert_eq!(r.sequences.as_ref().unwrap().lanes[0].repeats, 0);
    assert_eq!(
        r.board_check.as_ref().unwrap().callback_snapshot_matches,
        None
    );
}

#[test]
fn board_snapshot_checks_update_accounting_and_callback_order_separately() {
    // Three callback snapshots 0,1,2 produce ((1*33+2)*33+3) = 1158.
    let mut fields = [
        u32::MAX,
        2,
        3,
        3,
        3,
        2,
        2,
        1,
        0,
        0,
        0,
        1,
        2,
        0,
        1,
        (1158 << 16) | 0x100f,
    ]
    .map(|value| {
        Some(BoardField {
            value,
            ..Default::default()
        })
    });
    let c = check_board(&fields, 4);
    assert_eq!(c.elapsed_ticks, Some(3));
    assert_eq!(c.accounting_balanced, Some(true));
    assert_eq!(c.after_stop, Some(1));
    assert_eq!(c.callback_snapshot_matches, Some(true));
    assert_eq!(
        check_board(&fields, 7).callback_snapshot_matches,
        Some(false)
    );
    fields[9].as_mut().unwrap().value = 1;
    assert_eq!(check_board(&fields, 4).callback_snapshot_matches, None);
    fields[7].as_mut().unwrap().value = 0;
    assert_eq!(check_board(&fields, 4).accounting_balanced, Some(false));
}

#[test]
fn independent_clock_anchors_show_drift_and_boundary_uncertainty() {
    let mut p = plan();
    p.anchors = vec![[0, 10], [1_000_000, 1_000_110], [2_000_000, 2_000_210]];
    p.uncertainty_us = 10;
    let data = log("0 37 42 11 4 1\n5000 37 42 11 4 2\n12499990 37 42 11 4 3\n").unwrap();
    let result = data.analyze(&[p]).unwrap();
    let r = &result.intervals[0];
    let c = r.clock.as_ref().unwrap();
    assert!((c.drift_ppm - 100.).abs() < 1e-6 && c.max_residual_us < 1e-6);
    assert_eq!(r.boundary_targets, [2, 0, 0]);
}
