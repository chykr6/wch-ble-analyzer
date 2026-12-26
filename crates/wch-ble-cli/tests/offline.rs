//! Process-level contracts. Never enumerate, identify or start live radios here.
mod common;
use common::Process;
use serde_json::{Value, json};
use std::{fs, path::Path};
use wch_ble_core::{ADV, Packet, export, load};

const AD: &[u8] = &[0, 9, 0xab, 2, 3, 4, 5, 6, 2, 9, b'Q'];

fn fixture(path: &Path) {
    // RSSI identifies the original row even for equal timestamps.
    let mut packets: Vec<_> = (0..52)
        .map(|i| {
            let us = if i == 0 { 150 } else { 100 + i / 2 };
            Packet::new(us, 37, -40 - i as i8, ADV, AD, None)
        })
        .collect();
    packets.push(Packet::new(
        151,
        0,
        -128,
        1,
        &[2, 7, 3, 0, 4, 0, 10, 5, 0],
        None,
    ));
    let mut error = Packet::new(140, 39, 127, ADV, AD, Some("crc"));
    error.checked = true;
    packets.push(error);
    assert_eq!(export(path, &packets).unwrap(), 54);
}

fn expected_summary() -> Value {
    json!({
        "packets":54, "types":{"ADV_IND":52,"ATT_READ_REQ":1,"ERROR":1},
        "channels":{"0":1,"37":52,"39":1}, "errors":{"crc":1},
        "rssi_range_dbm":[-91,-40], "crc_checked":1, "crc_error_rate":1.0,
        "first_data_delay_us":null, "mtu":null, "last_phy_update":null,
        "last_length_response":null, "terminations":[], "start_us":100, "end_us":151,
        "events":[{"us":151,"kind":"ATT_READ_REQ","handle":5,
            "fields":{"cid":4,"length":3,"opcode":10}}]
    })
}

fn cli(args: &[&str], code: i32) -> Value {
    let lines = Process::start(args).finish(code);
    assert_eq!(lines.len(), 1);
    serde_json::from_str(&lines[0]).unwrap()
}

#[test]
fn cli_binary_help_exit_codes_and_json_lines() {
    let bin = Path::new(env!("CARGO_BIN_EXE_wch-ble"));
    assert_eq!(bin.file_stem().unwrap(), "wch-ble");
    let help = Process::start(&["--help"]).finish(0).join("\n");
    for (cmd, terms) in [
        ("mcp", &[][..]),
        ("analyze", &["<PATH>"]),
        ("devices", &["--identify"]),
        ("scan", &["--seconds"]),
        ("capture", &["--seconds", "--output", "--mac", "--channel"]),
        ("follow", &["--mac"]),
        ("24g", &["--channel", "--aa", "--crc-init"]),
    ] {
        assert!(help.split_whitespace().any(|word| word == cmd));
        let usage = Process::start(&[cmd, "--help"]).finish(0).join("\n");
        assert!(usage.contains("Usage: wch-ble"));
        for key in ["--json", "--jsonl"].iter().chain(terms) {
            assert!(usage.contains(key), "{cmd} {key}");
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("三 信道.pcap");
    let path = file.to_str().unwrap();
    for switch in ["--json", "--jsonl"] {
        let e = cli(&["analyze", path, switch], 1);
        assert_eq!(e.as_object().unwrap().len(), 1);
        assert!(!e["error"].as_str().unwrap().is_empty());
        assert!(
            cli(&["analyze", switch], 2)["error"]
                .as_str()
                .unwrap()
                .contains("<PATH>")
        );
    }
    assert!(cli(&["--json", "--jsonl", "analyze", path], 2)["error"].is_string());
    fixture(&file);
    assert_eq!(cli(&["analyze", path, "--json"], 0), expected_summary());
    assert_eq!(cli(&["--jsonl", "analyze", path], 0), expected_summary());
    fs::write(&file, b"broken").unwrap();
    assert_eq!(
        cli(&["analyze", path, "--json"], 1),
        json!({"error":"short file"})
    );
}

fn connect() -> Process {
    let mut c = Process::start(&["mcp"]);
    let info = c.rpc("initialize", json!({"protocolVersion":"2025-03-26"}));
    assert_eq!(
        info,
        json!({
            "protocolVersion":"2025-03-26", "capabilities":{"tools":{}},
            "serverInfo":{"name":"wch-ble","version":env!("CARGO_PKG_VERSION")}
        })
    );
    c.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    assert_eq!(c.rpc("ping", json!({})), json!({}));
    c
}

#[test]
fn cli_and_mcp_agree_on_synthetic_bench_records_across_sequence_wrap() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.pcap");
    let output = dir.path().join("out.pcap");
    let mut c = connect();
    let mut summary = common::synthetic_roundtrip(&mut c, 0, &source, &output);
    assert!(c.finish(0).is_empty());
    assert_eq!(
        summary.as_object_mut().unwrap().remove("running"),
        Some(json!(false))
    );
    assert_eq!(
        cli(&["analyze", source.to_str().unwrap(), "--json"], 0),
        summary
    );
}

fn reject(c: &mut Process, name: &str, arguments: Value) {
    let result = c.rpc("tools/call", json!({"name":name,"arguments":arguments}));
    assert_eq!(result["isError"], true, "{name}");
    assert_eq!(result["content"][0]["type"], "text");
    assert!(!result["content"][0]["text"].as_str().unwrap().is_empty());
}

#[test]
fn mcp_tool_schemas_and_request_errors() {
    let mut c = connect();
    let specs = c.rpc("tools/list", json!({}));
    let tools = specs["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 7);
    let int = json!({"type":"integer","minimum":0});
    let string = json!({"type":"string"});
    for (name, properties, required) in [
        ("list_devices", json!({}), json!([])),
        ("scan_advertisers", json!({"seconds":int}), json!([])),
        (
            "capture_start",
            json!({"seconds":int,"mac":string,"path":string}),
            json!([]),
        ),
        ("capture_stop", json!({"session":int}), json!(["session"])),
        (
            "analyze_session",
            json!({"session":int}),
            json!(["session"]),
        ),
        (
            "export_pcap",
            json!({"session":int,"output":string}),
            json!(["session", "output"]),
        ),
        (
            "query_packets",
            json!({"session":int,"mac":string,"pdu":string,
            "handle":int,"from_us":int,"to_us":int,"errors_only":{"type":"boolean"},
            "offset":int,"limit":int}),
            json!(["session"]),
        ),
    ] {
        let tool = tools.iter().find(|t| t["name"] == name).unwrap();
        assert!(!tool["description"].as_str().unwrap().is_empty());
        assert_eq!(
            tool["inputSchema"],
            json!({
                "type":"object","properties":properties,"required":required,"additionalProperties":false
            }),
            "{name}"
        );
    }
    for (line, id, code) in [
        ("{", Value::Null, -32700),
        (
            r#"{"jsonrpc":"2.0","id":"x","method":"absent"}"#,
            json!("x"),
            -32601,
        ),
        (
            r#"{"jsonrpc":"2.0","id":42,"method":55}"#,
            json!(42),
            -32600,
        ),
        (
            r#"{"jsonrpc":"1.0","id":43,"method":"ping"}"#,
            json!(43),
            -32600,
        ),
        (
            r#"{"jsonrpc":"2.0","id":[],"method":"ping"}"#,
            Value::Null,
            -32600,
        ),
    ] {
        c.send(line);
        let reply = c.reply();
        assert_eq!(reply["id"], id);
        assert_eq!(reply["error"]["code"], code);
    }
    reject(&mut c, "unknown", json!({}));
    reject(&mut c, "query_packets", json!({"session":0}));
    assert_eq!(c.rpc("ping", json!({})), json!({}));
    assert!(c.finish(0).is_empty());
}

#[test]
fn mcp_invalid_ids_and_notifications_cannot_export() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("input.pcap");
    fixture(&source);
    let mut c = connect();
    let session = c.call("capture_start", json!({"path":source}))["session"].clone();
    let request = |output: &Path| {
        json!({
            "jsonrpc":"2.0","method":"tools/call",
            "params":{"name":"export_pcap","arguments":{"session":session,"output":output}}
        })
    };
    let no_id = dir.path().join("notification.pcap");
    c.send(&request(&no_id).to_string());
    assert_eq!(c.rpc("ping", json!({})), json!({}));
    assert!(!no_id.exists());

    for id in [Value::Null, json!(3.5), json!(true)] {
        let output = dir.path().join(format!("{id}.pcap"));
        let mut call = request(&output);
        call["id"] = id.clone();
        c.send(&call.to_string());
        let reply = c.reply();
        assert!(!output.exists(), "unexpected export for id {id}");
        assert_eq!(reply.get("id"), Some(&Value::Null));
        assert_eq!(reply["error"]["code"], -32600);
    }
    for id in [json!("3.5"), json!(-1), json!(0), json!(u64::MAX)] {
        c.send(&json!({"jsonrpc":"2.0","id":id,"method":"ping"}).to_string());
        assert_eq!(c.reply(), json!({"jsonrpc":"2.0","id":id,"result":{}}));
    }
    assert!(c.finish(0).is_empty());
}

#[test]
fn mcp_import_page_filter_export_and_replace_session() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("input file.pcap");
    let output = dir.path().join("out.pcap");
    fixture(&source);
    let mut c = connect();
    let session = c.call("capture_start", json!({"path":source}));
    assert_eq!(
        session,
        json!({"session":1,"running":false,"max_live_packets":500000})
    );
    assert_eq!(
        c.call("capture_stop", json!({"session":1})),
        json!({"session":1,"packets":54})
    );
    let mut summary = expected_summary();
    summary["running"] = json!(false);
    assert_eq!(c.call("analyze_session", json!({"session":1})), summary);
    for bad in [
        json!({}),
        json!({"session":1,"bad":true}),
        json!({"session":"1"}),
        json!({"session":1,"limit":-1}),
        json!({"session":1,"errors_only":1}),
    ] {
        reject(&mut c, "query_packets", bad);
    }
    let first = c.call("query_packets", json!({"session":1,"limit":51}));
    assert_eq!(first["rows"].as_array().unwrap().len(), 50);
    assert_eq!(first["next"], 50);
    let row = &first["rows"][0];
    assert_eq!(row["crc"].as_array().unwrap().len(), 3);
    assert_eq!(
        *row,
        json!({
            "us":150,"ch":37,"rssi":-40,"aa":ADV,"pdu":AD,"kind":"ADV_IND",
            "mac":"06:05:04:03:02:AB","name":"Q","handle":null,"error":null,
            "fields":{"ad":[{"type":9,"hex":"51"}]},"crc":[252,211,136],"checked":false
        })
    );
    let tail = c.call("query_packets", json!({"session":1,"offset":first["next"]}));
    assert_eq!(tail["rows"].as_array().unwrap().len(), 4);
    assert_eq!(tail["rows"][0]["rssi"], -90);
    assert_eq!(tail["rows"][3]["error"], "crc");
    assert_eq!(tail["next"], Value::Null);
    for offset in [54, 99] {
        assert_eq!(
            c.call("query_packets", json!({"session":1,"offset":offset})),
            json!({"rows":[],"next":null})
        );
    }
    let matches = c.call(
        "query_packets",
        json!({"session":1,"mac":"06:05:04:03:02:ab",
        "pdu":"adv_ind","from_us":101,"to_us":101}),
    );
    assert_eq!(
        matches,
        json!({"rows":[first["rows"][2],first["rows"][3]],"next":null})
    );
    assert_eq!(
        c.call("query_packets", json!({"session":1,"errors_only":true})),
        json!({"rows":[tail["rows"][3]],"next":null})
    );
    assert_eq!(
        c.call("query_packets", json!({"session":1,"handle":5})),
        json!({"rows":[tail["rows"][2]],"next":null})
    );
    reject(&mut c, "capture_start", json!({"path":output}));
    reject(
        &mut c,
        "export_pcap",
        json!({"session":1,"output":dir.path().join("no.txt")}),
    );
    let args = json!({"session":1,"output":output});
    assert_eq!(c.call("export_pcap", args.clone()), json!({"written":54}));
    let bytes = fs::read(&output).unwrap();
    reject(&mut c, "export_pcap", args);
    assert_eq!(fs::read(&output).unwrap(), bytes);
    let rows = load(&output).unwrap();
    assert_eq!(rows.len(), 54);
    assert!(rows.windows(2).all(|p| p[0].us <= p[1].us));
    assert_eq!((rows[1].rssi, rows[2].rssi), (-42, -43));
    assert_eq!(
        c.call("capture_start", json!({"path":output}))["session"],
        2
    );
    reject(&mut c, "analyze_session", json!({"session":1}));
    assert_eq!(c.call("analyze_session", json!({"session":2})), summary);
    let one = c.call("query_packets", json!({"session":2,"limit":0}));
    assert_eq!(one, json!({"rows":[first["rows"][1]],"next":1}));
    assert!(c.finish(0).is_empty());
}
