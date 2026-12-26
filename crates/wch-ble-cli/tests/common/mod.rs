use serde_json::{Value, json};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};
use wch_ble_core::{ADV, Packet, export, integrity, load};

const TIMEOUT: Duration = Duration::from_secs(20);

fn lines(pipe: impl Read + Send + 'static) -> Receiver<io::Result<String>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(pipe).lines() {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}

pub struct Process {
    child: Child,
    stdout: Receiver<io::Result<String>>,
    stderr: Receiver<io::Result<String>>,
    id: u32,
}

impl Drop for Process {
    fn drop(&mut self) {
        // Child does not reap on drop. This path also runs on a failed assertion.
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

impl Process {
    pub fn start(args: &[&str]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_wch-ble"))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            stdout: lines(child.stdout.take().unwrap()),
            stderr: lines(child.stderr.take().unwrap()),
            child,
            id: 0,
        }
    }

    pub fn finish(mut self, code: i32) -> Vec<String> {
        drop(self.child.stdin.take());
        let start = Instant::now();
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(start.elapsed() < TIMEOUT, "child did not exit on EOF");
            thread::sleep(Duration::from_millis(5));
        };
        let stderr: Vec<_> = self.stderr.iter().collect::<io::Result<_>>().unwrap();
        assert_eq!(status.code(), Some(code), "stderr lines: {}", stderr.len());
        assert!(stderr.is_empty(), "stderr lines: {}", stderr.len());
        self.stdout.iter().collect::<io::Result<_>>().unwrap()
    }

    pub fn send(&mut self, line: &str) {
        writeln!(self.child.stdin.as_mut().unwrap(), "{line}").unwrap();
    }

    pub fn reply(&self) -> Value {
        let line = self
            .stdout
            .recv_timeout(TIMEOUT)
            .expect("MCP reply")
            .unwrap();
        let message: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(message["jsonrpc"], "2.0");
        assert_ne!(
            message.get("result").is_some(),
            message.get("error").is_some()
        );
        message
    }

    pub fn rpc(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        self.send(
            &json!({"jsonrpc":"2.0","id":self.id,"method":method,"params":params}).to_string(),
        );
        let mut msg = self.reply();
        assert_eq!(msg["id"], self.id);
        assert!(msg.get("error").is_none(), "RPC failed: {method}");
        msg["result"].take()
    }

    pub fn call(&mut self, name: &str, arguments: Value) -> Value {
        let result = self.rpc("tools/call", json!({"name":name,"arguments":arguments}));
        assert_eq!(result["isError"], false, "Tool failed: {name}");
        assert_eq!(result["content"].as_array().unwrap().len(), 1);
        assert_eq!(result["content"][0]["type"], "text");
        serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap()
    }
}

// Exercise the same export path on and off the bench without ever persisting
// the live session. Use a zero test address and the 07B three-lane wrap segment.
pub fn synthetic_roundtrip(c: &mut Process, previous: u64, source: &Path, out: &Path) -> Value {
    let mut packets = Vec::new();
    for (i, seq) in [0xffff_fffe_u32, 0xffff_ffff, 0].into_iter().enumerate() {
        let mut pdu = vec![
            2, 37, 0, 0, 0, 0, 0, 0, 0x02, 0x01, 0x04, 0x1b, 0x21, 0x9d, 0xa7, 0x24, 0x33, 0x4c,
            0x8b, 0x48, 0xa0, 0xa6, 0x23, 0x77, 0x19, 0x07, 0x0b, 0x00, 0x01, 0x78, 0x56, 0x34,
            0x12, 17, 10,
        ];
        pdu.extend_from_slice(&seq.to_le_bytes());
        for ch in 37..=39 {
            let us = i as u64 * 100_000 + u64::from(ch);
            packets.push(Packet::new(us, ch, -60, ADV, &pdu, None));
        }
    }
    assert_eq!(export(source, &packets).unwrap(), 9);
    let expected = load(source).unwrap();
    assert_eq!(expected.len(), 9);
    for (i, p) in expected.iter().enumerate() {
        let o = integrity::parse(p).unwrap();
        assert_eq!((o.run, o.segment, o.mode), (0x1234_5678, 17, 10));
        assert_eq!(o.seq, [u32::MAX - 1, u32::MAX, 0][i / 3]);
        assert_eq!(p.ch, 37 + (i % 3) as u8);
    }
    let session = previous + 1;
    let imported = c.call("capture_start", json!({"path":source}));
    assert_eq!(imported["session"], session);
    assert_eq!(imported["running"], false);
    let summary = c.call("analyze_session", json!({"session":session}));
    assert_eq!(summary["packets"], 9);
    assert_eq!(summary["channels"], json!({"37":3,"38":3,"39":3}));
    assert_eq!(summary["types"], json!({"ADV_NONCONN_IND":9}));
    for offset in [0, 4, 8] {
        let result = c.call(
            "query_packets",
            json!({"session":session,"offset":offset,"limit":4}),
        );
        let end = (offset + 4).min(expected.len());
        assert!(
            result["rows"] == json!(&expected[offset..end]),
            "rows at offset {offset}"
        );
        assert_eq!(result["next"], json!((end < expected.len()).then_some(end)));
    }
    let exported = c.call("export_pcap", json!({"session":session,"output":out}));
    assert_eq!(exported["written"], 9);
    assert!(std::fs::read(source).unwrap() == std::fs::read(out).unwrap());
    let reopened = c.call("capture_start", json!({"path":out}));
    assert_eq!(reopened["session"], session + 1);
    assert_eq!(
        c.call("analyze_session", json!({"session":session+1})),
        summary
    );
    summary
}
