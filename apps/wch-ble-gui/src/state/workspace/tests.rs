use super::*;
use serde_json::{Value, json};
use wch_ble_core::{
    ADV, Packet,
    analytics::{Scope, analyze},
    session::{open, save},
};

fn broadcast(us: u64, ch: u8, random: bool) -> Packet {
    Packet::new(
        us,
        ch,
        -50,
        ADV,
        &[if random { 64 } else { 0 }, 6, 1, 2, 3, 4, 5, 6],
        None,
    )
}

fn round_trip(before: &Session, view: &ViewState) -> Session {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("会话 位置.wchs");
    let progress = Progress::default();
    let context = serde_json::to_value(view).unwrap();
    let packets = (0..before.packets.len()).map(|id| before.packets[id].as_ref());
    save(&path, false, &context, packets, &progress).unwrap();
    let reader = open(&path).unwrap();
    let mut restored: ViewState = serde_json::from_value(reader.context.clone()).unwrap();
    let mut after = Session::default();
    reader.read(&progress, |p| after.push(p)).unwrap();
    restored
        .restore_with_progress(&mut after, &progress)
        .unwrap();
    assert_eq!(serde_json::to_value(&restored).unwrap(), context);
    assert_eq!(before.packets.len(), after.packets.len());
    for id in 0..before.packets.len() {
        let a = &before.packets[id];
        let b = &after.packets[id];
        assert_eq!(a.inspect().bytes, b.inspect().bytes);
        assert_eq!(a.signal_dbm(), b.signal_dbm());
        assert_eq!(
            serde_json::to_value(a).unwrap(),
            serde_json::to_value(b).unwrap()
        );
    }
    assert_eq!(before.counts, after.counts);
    assert_eq!(before.errors, after.errors);
    assert_eq!(before.devices.devices.len(), after.devices.devices.len());
    assert_eq!(before.devices.skipped, after.devices.skipped);
    for (key, a) in &before.devices.devices {
        let b = &after.devices.devices[key];
        assert_eq!(
            (
                a.n,
                a.first_us,
                a.last_us,
                a.latest,
                a.counts,
                a.rssi,
                a.mean()
            ),
            (
                b.n,
                b.first_us,
                b.last_us,
                b.latest,
                b.counts,
                b.rssi,
                b.mean()
            )
        );
        assert_eq!(a.trend, b.trend);
        for ch in 37..=39 {
            assert_eq!(a.interval(ch), b.interval(ch));
        }
    }
    assert_eq!(before.rows(), after.rows());
    assert_eq!(before.selected, after.selected);
    assert_eq!(before.reference, after.reference);
    assert_eq!(before.bookmarks, after.bookmarks);
    assert_eq!(before.delta_us(), after.delta_us());
    assert_eq!(before.query, after.query);
    assert_eq!(before.condition, after.condition);
    assert_eq!(before.device, after.device);
    assert_eq!(before.history, after.history);
    assert_eq!(before.export_boundary(), after.export_boundary());
    assert_eq!(after.edit_revision, 0);
    for scope in [
        Scope::default(),
        Scope {
            channels: vec![37],
            ..Default::default()
        },
    ] {
        let charts = |s: &Session| {
            analyze(
                (0..s.visible_len()).map(|i| (i, s.packets[i].as_ref())),
                &scope,
            )
        };
        assert_eq!(charts(before), charts(&after));
    }
    after
}

#[test]
fn paused_projection_and_original_browser_survive_append() {
    let mut s = Session::default();
    for us in [90, 40, 40] {
        s.push(broadcast(us, 37, false));
    }
    s.toggle_reference();
    s.select(1);
    s.toggle_bookmark();
    s.pause();
    s.push(broadcast(120, 37, false));
    s.project(vec![1, 2], 3);
    s.select(2);
    let mut view = ViewState::from_session(&s);
    let mut reopened = round_trip(&s, &view);
    assert_eq!(reopened.delta_us(), Some(-50));
    assert_eq!(reopened.rows(), [1, 2]);
    assert_eq!(reopened.selected, Some(2));
    assert_eq!(reopened.pending(), 1);
    assert_eq!(reopened.packets.len(), 4);
    reopened.unproject();
    assert_eq!(reopened.selected, Some(1));
    assert_eq!(reopened.rows(), [0, 1, 2]);
    reopened.resume();
    assert_eq!(reopened.rows(), [0, 1, 2, 3]);

    // Snapshot owns shared pages and a frozen set of marks while capture continues.
    let prefix = s.packets.clone();
    s.toggle_bookmark();
    s.push(broadcast(130, 38, true));
    let mut frozen = Session::default();
    for id in 0..prefix.len() {
        frozen.push((*prefix[id]).clone());
    }
    view.restore_with_progress(&mut frozen, &Progress::default())
        .unwrap();
    assert_eq!(frozen.packets.len(), 4);
    assert!(!frozen.bookmarks.contains(&2));
    assert!(s.bookmarks.contains(&2));
}

#[test]
fn returning_to_empty_filter_includes_newly_matching_packets() {
    let mut s = Session::with_query("CH=39".into());
    s.push(broadcast(5, 37, false));
    assert_eq!(s.selected, None);
    s.project(vec![0], 1);
    s.push(broadcast(6, 39, false));
    let mut after = round_trip(&s, &ViewState::from_session(&s));
    assert_eq!(after.rows(), [0]);
    assert_eq!(after.selected, Some(0));
    after.unproject();
    assert_eq!(after.rows(), [1]);
    assert_eq!(after.selected, Some(1));
}

#[test]
fn empty_single_duplicate_times_address_types_and_errors() {
    let mut s = Session::default();
    for us in [u64::MAX, 40] {
        round_trip(&s, &ViewState::from_session(&s));
        s.push(broadcast(us, 37, false));
    }
    s.toggle_reference();
    s.push(broadcast(40, 37, true));
    s.push(Packet::new(3, 38, -128, ADV, &[], Some("missing")));
    s.push(Packet::new(4, 39, 127, ADV, &[], Some("radio")));
    let mut crc = Packet::new(5, 37, -72, ADV, &[0, 0], Some("crc"));
    crc.checked = true;
    s.push(crc);
    s.select(2);
    s.toggle_bookmark();
    let mut keys = s.devices.devices.keys().cloned();
    let public = keys.next().unwrap();
    s.device = keys.next();
    assert!(s.device.as_ref().unwrap().random);
    s.set_condition(Some(public));
    s.refilter("CH=37".into());
    s.remember_filter();
    s.select(1);
    assert_eq!(s.rows(), [0, 1]);
    assert_eq!(s.delta_us(), Some(40 - i128::from(u64::MAX)));
    let mut after = round_trip(&s, &ViewState::from_session(&s));
    after.set_condition(None);
    after.refilter("CH=37".into());
    assert_eq!(after.rows(), [0, 1, 2, 5]);
    assert_eq!(after.next_bookmark(), Some(2));
}

#[test]
fn truncated_pcap_keeps_source_bytes_and_crc_evidence_after_removing_input() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("source.pcap");
    let mut raw = Vec::new();
    for word in [0xa1b2c3d4u32, 0x40002, 0, 0, 65535, 256] {
        raw.extend(word.to_le_bytes());
    }
    for (ch, signal, crc, captured) in [(0, 2, 12, 25), (12, 0, 4, 24), (39, 2, 0, 14)] {
        let mut body = vec![ch, 200, 130, 5, 1, 2, 3, 4, 0x11 | signal, crc];
        body.extend(ADV.to_le_bytes());
        body.extend([0, 6, 1, 2, 3, 4, 5, 6, 0x9a, 0x8b, 0x77]);
        for word in [1_u32, ch.into(), captured, body.len() as u32] {
            raw.extend(word.to_le_bytes());
        }
        raw.extend(&body[..captured as usize]);
    }
    std::fs::write(&path, raw).unwrap();
    let mut s = Session::default();
    wch_ble_core::load_into(&path, |p| s.push(p)).unwrap();
    std::fs::rename(path, dir.path().join("moved.pcap")).unwrap();
    s.refilter("CH=38".into());
    s.toggle_bookmark();
    let mut view = ViewState::from_session(&s);
    let inspector = Inspector::restore(Some((1, s.packets[1].inspect())), None);
    view.0.browser = BrowserState::capture(&Scroll(345.).handle(), false, &inspector, s.selected);
    view.0.overview.search = "测试".into();
    view.0.overview.sort.descending = true;
    view.0.comparison.scroll = Scroll(345.);
    let after = round_trip(&s, &view);
    assert_eq!(after.rows(), [1]);
    let chart = analyze(
        (0..3).map(|id| (id, after.packets[id].as_ref())),
        &Scope::default(),
    );
    assert_eq!((chart.checked, chart.crc), (2, 1));
    assert_eq!(after.packets[1].signal_dbm(), None);
    assert_eq!(after.packets[1].error, Some("length"));
    let filtered = dir.path().join("filtered.pcap");
    assert_eq!(
        wch_ble_core::export_refs(&filtered, after.snapshot().sorted()).unwrap(),
        1
    );
    let exported = wch_ble_core::load(filtered).unwrap();
    assert_eq!(
        exported[0].inspect().bytes,
        after.packets[1].inspect().bytes
    );
    assert_eq!(exported[0].error, Some("length"));
    assert_eq!(after.packets.len(), 3);
    s.refilter("CRC".into());
    assert_eq!(
        s.rows(),
        [1],
        "match the failed RF check even on a snaplen cut"
    );
    assert_eq!(round_trip(&s, &ViewState::from_session(&s)).rows(), [1]);
    let mut legacy = serde_json::to_value(ViewState::from_session(&s)).unwrap();
    legacy["capture"]["selected"] = Value::Null;
    let legacy: ViewState = serde_json::from_value(legacy).unwrap();
    assert_eq!(round_trip(&s, &legacy).selected, Some(1));
}

#[test]
fn malformed_references_do_not_create_a_working_view() {
    let mut s = Session::default();
    s.push(broadcast(0, 37, false));
    s.project(vec![0], 1);
    let context = serde_json::to_value(ViewState::from_session(&s)).unwrap();
    for (path, invalid) in [
        ("/version", json!(2)),
        ("/page", json!("future_page")),
        ("/page", json!("overview")),
        ("/overview/search", json!("x".repeat(4097))),
        ("/browser/scroll", json!(-1)),
        ("/capture/history", json!(vec!["q"; 17])),
        ("/capture/history", json!(["q", "q"])),
        ("/capture/pause_at", json!(2)),
        ("/capture/selected", json!(1)),
        ("/capture/reference", json!(1)),
        ("/capture/bookmarks", json!("8")),
        ("/capture/bookmarks", json!("f".repeat(250_001))),
        ("/capture/projection/ids", json!("2")),
        ("/capture/projection/ids", json!("!")),
        ("/capture/projection/boundary", json!(2)),
        ("/capture/projection/preferred", json!(1)),
        ("/capture/device", json!({"mac":"unknown","random":false})),
        ("/previous", Value::Null),
        ("/analysis/filters/channels", json!([2, 37])),
        ("/analysis/filters/channels", json!([37, 37])),
        ("/analysis/filters/channels", json!([37, 38, 39, 37])),
        ("/analysis/filters/window", json!([3, 2])),
        (
            "/analysis/filters/devices",
            json!([{"mac":"unknown","random":true}]),
        ),
        (
            "/browser/inspection",
            json!({"field":999,"cursor":1,"collapsed":[]}),
        ),
        (
            "/browser/inspection",
            json!({"field":0,"cursor":999,"collapsed":[]}),
        ),
    ] {
        let mut bad = context.clone();
        *bad.pointer_mut(path).unwrap() = invalid;
        let mut stage = Session::default();
        stage.push(broadcast(0, 37, false));
        if let Ok(mut view) = serde_json::from_value::<ViewState>(bad) {
            assert!(
                view.restore_with_progress(&mut stage, &Progress::default())
                    .is_err(),
                "{path}"
            );
        }
        assert_eq!(s.rows(), [0]);
        assert!(s.projected());
    }
}

#[test]
fn edit_revisions_and_cancelled_rebuild() {
    let mut s = Session::default();
    s.push(broadcast(0, 37, false));
    s.select(0);
    s.pause();
    s.resume();
    s.refilter(String::new());
    assert!(!s.set_condition(None));
    assert_eq!(s.edit_revision, 0);
    s.toggle_bookmark();
    s.toggle_reference();
    s.refilter("CH=37".into());
    let key = s.devices.devices.keys().next().cloned();
    assert!(s.set_condition(key.clone()));
    assert!(!s.set_condition(key));
    s.refilter("CH=37".into());
    assert_eq!(s.edit_revision, 4);
    let progress = Progress::default();
    progress.cancel();
    assert!(
        ViewState::from_session(&s)
            .restore_with_progress(&mut s, &progress)
            .is_err()
    );
}

#[test]
#[ignore = "requires WCH_EXAMPLES"]
fn official_session_charts_and_drilldown() {
    let root = std::path::PathBuf::from(std::env::var_os("WCH_EXAMPLES").unwrap());
    for (name, n, ch37, mid, radio, missing, rssi, gaps) in [
        ("Connect", 2574, 804, 423, 245, 22, 2307, 370),
        ("Pair", 4548, 1710, 848, 472, 55, 4021, 899),
    ] {
        let mut s = Session::default();
        wch_ble_core::load_into(root.join(format!("BLE_{name}.blemn")), |p| s.push(p)).unwrap();
        s.toggle_reference();
        s.select(n - 1);
        s.toggle_bookmark();
        s.refilter("CH=37".into());
        assert_eq!(s.rows().len(), ch37);
        let before = s.rows().to_vec();
        let analyze_scope = |s: &Session, scope: &Scope| {
            analyze(
                (0..s.packets.len()).map(|i| (i, s.packets[i].as_ref())),
                scope,
            )
        };
        let scope = Scope {
            channels: vec![37],
            ..Default::default()
        };
        let full = analyze_scope(&s, &scope).window.unwrap();
        let half = (full.width() as f64 * 0.5).round() as i128;
        let start = full.start + (full.width() - half) / 2;
        let window = wch_ble_core::analytics::Span {
            start,
            end: start + half,
        };
        let narrowed = Scope {
            window: Some(window),
            ..scope
        };
        let ids = analyze_scope(&s, &narrowed).ids;
        assert_eq!(ids.len(), mid);
        s.project(ids.clone(), n);
        s.select(ids[ids.len() / 2]);
        let mut after = round_trip(&s, &ViewState::from_session(&s));
        drop(s);
        assert_eq!(after.packets.len(), n);
        let all = analyze_scope(&after, &Scope::default());
        assert_eq!(
            (all.checked, all.crc, all.radio, all.missing),
            (0, 0, radio, missing)
        );
        assert!(all.time.iter().all(|b| b.ratio().is_none()));
        assert_eq!((all.rssi[0].samples, all.interval.samples), (rssi, gaps));
        assert_eq!(analyze_scope(&after, &narrowed).ids, ids);
        assert_eq!(after.rows(), ids);
        after.unproject();
        assert_eq!(after.rows(), before);
        after.refilter(String::new());
        assert_eq!(after.selected, Some(n - 1));
    }
}
