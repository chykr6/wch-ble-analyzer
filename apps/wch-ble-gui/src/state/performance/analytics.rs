use super::{Session, fixture};
use std::time::Instant;
use wch_ble_core::{
    DeviceKey,
    analytics::{Analysis, Scope, Span, analyze},
};

// Compare compute time with a complete handoff to a fresh worker. This excludes
// GPUI, rendering and user input. The previous result stays alive until return.
fn measure(session: &Session, scope: Scope, label: &str) -> Analysis {
    let start = Instant::now();
    let packets = session.packets.clone();
    let (result, compute) = std::thread::spawn(move || {
        let start = Instant::now();
        let iter = (0..packets.len()).map(|id| (id, packets[id].as_ref()));
        let result = analyze(iter, &scope);
        (result, start.elapsed())
    })
    .join()
    .unwrap();
    let elapsed = start.elapsed();
    println!("{label} compute {compute:?} worker {elapsed:?}");
    result
}

fn benchmark(count: usize) {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("input.pcap");
    fixture(&path, &temp.path().join("cycle.pcap"), count);
    let mut session = Session::default();
    wch_ble_core::load_into(path, |p| session.push(p)).unwrap();
    let all = Scope {
        columns: 1000,
        ..Scope::default()
    };
    let mut result = measure(&session, all.clone(), "initial");
    assert_eq!(result.ids, session.rows());
    assert_eq!(result.checked, 0);
    assert_eq!(result.rssi.iter().map(|s| s.samples).sum::<usize>(), count);
    assert_eq!(result.interval.samples, count - 4200);

    let device = DeviceKey::from_packet(&session.packets[0]).unwrap();
    let selected = Scope {
        devices: vec![device],
        ..all.clone()
    };
    result = measure(&session, selected, "device");
    assert!(result.ids.iter().copied().eq((0..count).step_by(4200)));
    for (offset, label) in [(0, "zoom"), (count / 4, "pan")] {
        let end = offset + count / 2;
        let scope = Scope {
            window: Some(Span {
                start: offset as i128 * 1000,
                end: end as i128 * 1000,
            }),
            ..all.clone()
        };
        result = measure(&session, scope, label);
        assert_eq!(result.ids, session.rows()[offset..end]);
    }
    for _ in 0..5 {
        result = measure(&session, all.clone(), "repeat");
        assert_eq!(result.ids, session.rows());
        assert_eq!(result.interval.samples, count - 4200);
    }
}

#[test]
#[ignore = "100k analytics benchmark"]
fn analytics_100k() {
    benchmark(100_000)
}

#[test]
#[ignore = "500k analytics benchmark"]
fn analytics_500k() {
    benchmark(500_000)
}

#[test]
fn replay_paused_boundary_projection_and_export() {
    use super::{ADV, Packet, export_refs};
    use std::sync::mpsc::sync_channel;

    // Cross two shared page boundaries while a filtered view and a projected
    // export are frozen. A bounded source keeps the schedule deterministic.
    let (tx, rx) = sync_channel(64);
    let producer = std::thread::spawn(move || {
        for id in 0..6000 {
            let mut packet = Packet::new(
                id * 1000,
                37 + (id % 3) as u8,
                -45 - (id % 40) as i8,
                ADV,
                &[0, 6, (id % 2) as u8, 0, 0, 0, 0, 0],
                (id % 100 == 0).then_some("crc"),
            );
            packet.checked = !id.is_multiple_of(7) || packet.error.is_some();
            tx.send(packet).unwrap();
        }
    });
    let mut s = Session::with_query("CH=37".into());
    let read = |s: &mut Session, n| {
        for _ in 0..n {
            s.push(rx.recv().unwrap());
        }
    };
    let analyze_visible = |s: &Session, window| {
        let scope = Scope {
            window,
            channels: vec![37],
            ..Scope::default()
        };
        analyze(
            (0..s.visible_len()).map(|i| (i, s.packets[i].as_ref())),
            &scope,
        )
    };
    read(&mut s, 2100);
    s.select(90);
    s.pause();
    let first = analyze_visible(&s, None);
    assert_eq!(first.ids, s.rows());
    assert_eq!((first.ids.len(), first.crc, first.checked), (700, 7, 601));
    let window = Some(Span {
        start: 600_000,
        end: 1_500_000,
    });
    let history = analyze_visible(&s, window);
    assert!(history.ids.iter().copied().eq((600..1500).step_by(3)));
    read(&mut s, 2100);
    assert_eq!(first, analyze_visible(&s, None));
    assert_eq!(s.pending(), 2100);
    s.project(history.ids.clone(), s.visible_len());
    assert_eq!(s.selected, Some(600));
    let export = s.snapshot();
    assert_eq!((export.len(), export.boundary), (300, 2100));
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("history.pcap");
    let writer = std::thread::spawn(move || {
        assert_eq!(export_refs(&path, export.sorted()).unwrap(), 300);
        wch_ble_core::load(path).unwrap()
    });
    read(&mut s, 1800);
    producer.join().unwrap();
    assert_eq!(s.rows(), history.ids);
    s.unproject();
    assert_eq!(s.selected, Some(90));
    assert_eq!(s.query, "CH=37");
    assert_eq!(s.rows(), first.ids);
    s.resume();
    assert_eq!(s.pending(), 0);
    assert_eq!(s.counts, [2000; 3]);
    let last = analyze_visible(&s, None);
    assert_eq!(last.ids, s.rows());
    assert_eq!((last.ids.len(), last.crc), (2000, 20));
    assert_eq!(analyze_visible(&s, window).ids, history.ids);
    let reopened = writer.join().unwrap();
    assert!(
        reopened
            .iter()
            .map(|p| p.us)
            .eq(history.ids.iter().map(|&id| s.packets[id].us))
    );
    assert_eq!(
        analyze(reopened.iter().enumerate(), &Scope::default()).crc,
        3
    );
}
