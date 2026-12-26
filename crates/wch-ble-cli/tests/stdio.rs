mod common;
use common::Process;
use serde_json::json;

#[test]
#[ignore = "requires three WCH radios"]
fn all_tools() {
    let mut c = Process::start(&["mcp"]);
    assert!(c.rpc("initialize", json!({}))["capabilities"]["tools"].is_object());
    assert_eq!(
        c.rpc("tools/list", json!({}))["tools"]
            .as_array()
            .unwrap()
            .len(),
        7
    );
    let mut call = |name: &str, a| c.call(name, a);
    assert_eq!(call("list_devices", json!({})).as_array().unwrap().len(), 3);
    assert!(
        !call("scan_advertisers", json!({"seconds":1}))
            .as_array()
            .unwrap()
            .is_empty()
    );
    let started = call("capture_start", json!({"seconds":10}));
    assert_eq!(started["running"], true);
    let id = started["session"].as_u64().unwrap();
    assert_eq!(id, 1);
    std::thread::sleep(std::time::Duration::from_secs(1));
    let a = json!({"session":id});
    let stop = call("capture_stop", a.clone());
    assert_eq!(stop["session"], id);
    let summary = call("analyze_session", a);
    assert_eq!(summary["running"], false);
    assert_eq!(stop["packets"], summary["packets"]);
    let total = summary["packets"].as_u64().unwrap();
    assert!((3..=500_000).contains(&total));
    let mut by_channel = [0_u64; 3];
    let mut offset = 0;
    while offset < total {
        let limit: u64 = if offset == 0 { 2 } else { 50 };
        let page = call(
            "query_packets",
            json!({"session":id,"offset":offset,"limit":limit}),
        );
        let rows = page["rows"].as_array().unwrap();
        assert_eq!(rows.len() as u64, limit.min(total - offset));
        for row in rows {
            let ch = row["ch"].as_u64().unwrap();
            assert!((37..=39).contains(&ch));
            by_channel[(ch - 37) as usize] += 1;
        }
        offset += rows.len() as u64;
        assert_eq!(page["next"], json!((offset < total).then_some(offset)));
    }
    let mut channels = json!({});
    for (i, count) in by_channel.iter().enumerate() {
        if *count > 0 {
            channels[(37 + i).to_string()] = json!(count);
        }
    }
    assert_eq!(summary["channels"], channels);
    println!("packets={total} channels={by_channel:?}");

    // Only the new, synthetic session is allowed to reach export_pcap.
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.pcap");
    let out = dir.path().join("out.pcap");
    common::synthetic_roundtrip(&mut c, id, &source, &out);
    assert!(c.finish(0).is_empty());
}
