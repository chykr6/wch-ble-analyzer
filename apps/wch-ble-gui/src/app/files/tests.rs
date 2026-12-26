use super::*;
use std::fs;

#[test]
fn repeated_open_export_cancel_and_failed_replacement_preserve_the_snapshot() {
    let folder = tempfile::tempdir().unwrap();
    let path = |name: &str| folder.path().join(name);
    let source = path("source.pcap");
    let input = [(37, 95), (38, 1), (37, 40), (37, 40)]
        .into_iter()
        .enumerate()
        .map(|(id, (channel, time))| {
            ble::Packet::new(
                time,
                channel,
                -40 - id as i8,
                ble::ADV,
                &[0, 6, 1, 2, 3, 4, 5, 6],
                None,
            )
        })
        .collect::<Vec<_>>();
    ble::export(&source, &input).unwrap();
    let open = |path: &Path, expected: Option<&Recent>, progress: &Progress| {
        read(path.into(), "CH=37".into(), false, expected, progress)
    };
    let mut loaded = open(&source, None, &Progress::default()).unwrap();
    loaded.session.step(1);
    loaded.session.toggle_bookmark();
    let full = Snapshot {
        packets: loaded.session.packets.clone(),
        context: ContextData {
            source: loaded.source,
            view: ViewState::from_session(&loaded.session),
        },
    };
    let file = path("review.wchs");
    let recent = full.save(&file, None, &Progress::default()).unwrap();
    let original = fs::read(&file).unwrap();
    let broken = path("broken.wchs");
    fs::write(&broken, &original[..original.len() - 1]).unwrap();
    let cancelled = Progress::default();
    cancelled.cancel();
    let never = path("cancelled.wchs");
    assert!(full.save(&never, None, &cancelled).is_err());
    assert!(!never.exists());
    let mut bytes = None;
    for i in 0..3 {
        assert!(open(&source, None, &cancelled).is_err());
        assert!(open(&file, Some(&recent), &cancelled).is_err());
        assert!(matches!(
            open(&broken, None, &Progress::default()),
            Err(Status::Unreadable)
        ));
        assert!(matches!(
            full.save(&file, None, &Progress::default()),
            Err(Status::Exists)
        ));
        assert_eq!(fs::read(&file).unwrap(), original);
        let reopened = open(&file, Some(&recent), &Progress::default()).unwrap();
        let s = &reopened.session;
        assert_eq!(s.packets.len(), 4);
        assert_eq!(s.rows(), [0, 2, 3]);
        assert_eq!(s.selected, Some(2));
        let frozen = s.snapshot();
        let output = path(&format!("export-{i}.pcap"));
        assert_eq!(ble::export_refs(&output, frozen.sorted()).unwrap(), 3);
        assert!(ble::export_refs(&output, frozen.sorted()).is_err());
        let current = fs::read(&output).unwrap();
        assert_eq!(&current, bytes.get_or_insert_with(|| current.clone()));
        let saved = open(&output, None, &Progress::default()).unwrap().session;
        let order = saved.rows().iter().map(|&id| saved.packets[id].rssi);
        assert!(order.eq([-42, -43, -40]));
    }
    assert_eq!(loaded.session.rows(), [0, 2, 3]);
    assert_eq!(loaded.session.selected, Some(2));
}
