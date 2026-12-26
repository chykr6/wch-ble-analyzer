use super::session::Session;
use std::path::PathBuf;
use wch_ble_core::analytics::{Analysis, Scope, analyze};

fn analyze_store(session: &Session, scope: &Scope) -> Analysis {
    let input = (0..session.packets.len()).map(|id| (id, session.packets[id].as_ref()));
    analyze(input, scope)
}

#[test]
#[ignore = "requires WCH_EXAMPLES"]
fn channels_devices_and_time_windows() {
    let dir = PathBuf::from(std::env::var_os("WCH_EXAMPLES").unwrap());
    for (name, count, ch37, radio, missing, advertisements, gaps) in [
        ("Connect", 2574, 804, 245, 22, 463, 370),
        ("Pair", 4548, 1710, 472, 55, 1032, 899),
    ] {
        let mut session = Session::default();
        let path = dir.join(format!("BLE_{name}.blemn"));
        wch_ble_core::load_into(path, |p| session.push(p)).unwrap();
        assert_eq!(session.packets.len(), count);
        let observed: usize = session.devices.devices.values().map(|d| d.n).sum();
        assert_eq!(observed, advertisements);
        let all = analyze_store(&session, &Scope::default());
        assert_eq!(all.ids, session.rows());
        assert_eq!((all.radio, all.missing), (radio, missing));
        assert_eq!(all.rssi[0].samples, count - radio - missing);
        assert_eq!(all.interval.samples, gaps);
        assert_eq!((all.checked, all.crc), (0, 0));
        assert!(all.time.iter().all(|b| b.ratio().is_none()));
        assert!(all.channels.iter().any(|b| b.ch < 37));
        assert_eq!(
            all.channels.iter().find(|b| b.ch == 37).unwrap().ids.len(),
            ch37
        );
        for channel in all.channels {
            session.refilter(format!("CH={}", channel.ch));
            let mut ids = channel.ids;
            ids.sort_unstable();
            assert_eq!(ids, session.rows());
        }
        session.refilter(String::new());
        let mut covered = Vec::new();
        for bin in all.time {
            let window = Scope {
                window: Some(bin.span),
                ..Scope::default()
            };
            let result = analyze_store(&session, &window);
            let mut expected = bin.ids;
            expected.sort_unstable();
            assert_eq!(result.ids, expected);
            assert!(
                expected
                    .iter()
                    .all(|&id| bin.span.contains(session.packets[id].us))
            );
            session.project(result.ids, count);
            assert_eq!(session.rows(), expected);
            session.unproject();
            covered.extend(expected);
        }
        covered.sort_unstable();
        assert_eq!(covered, session.rows());
        let devices: Vec<_> = session.devices.devices.keys().cloned().collect();
        for key in devices {
            let device = Scope {
                devices: vec![key.clone()],
                channels: vec![37],
                ..Scope::default()
            };
            session.condition = Some(key);
            session.refilter("CH=37".into());
            let result = analyze_store(&session, &device);
            assert_eq!(result.ids, session.rows());
        }
    }
}
