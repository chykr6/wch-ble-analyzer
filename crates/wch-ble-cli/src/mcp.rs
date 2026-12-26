use super::*;
use anyhow::{Context, ensure};
use std::{
    io::{self, BufRead, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};
const MAX_LIVE_PACKETS: usize = 500_000;
type Capture = fn(u64, &AtomicBool, &dyn Fn(), &mut dyn FnMut(Packet)) -> Result<()>;

const TOOLS: [(&str, &str, &str); 7] = [
    (
        "list_devices",
        "Enumerate radios and channel assignments",
        "",
    ),
    (
        "scan_advertisers",
        "Aggregate up to 64 advertisers",
        "seconds",
    ),
    (
        "capture_start",
        "Start background capture or import a local capture file",
        "seconds path mac",
    ),
    (
        "capture_stop",
        "Stop live collection and keep session",
        "session",
    ),
    (
        "analyze_session",
        "Read summary before requesting rows",
        "session",
    ),
    (
        "query_packets",
        "Query records with inclusive timestamps in microseconds",
        "session mac pdu handle from_us to_us errors_only offset limit",
    ),
    ("export_pcap", "Save to a new .pcap file", "session output"),
];
fn specs() -> Value {
    let mut tools = vec![];
    for (name, desc, keys) in TOOLS {
        let mut props = json!({});
        let mut req = vec![];
        for k in keys.split_whitespace() {
            if matches!(k, "session" | "output") {
                req.push(k)
            }
            props[k] = match k {
                "pdu" | "mac" | "path" | "output" => json!({"type":"string"}),
                "errors_only" => json!({"type":"boolean"}),
                _ => json!({"type":"integer","minimum":0}),
            };
        }
        tools.push(json!({"name":name,"description":desc,"inputSchema":{"type":"object","properties":props,"required":req,"additionalProperties":false}}))
    }
    json!({"tools":tools})
}
#[derive(Default)]
struct Server {
    id: u64,
    packets: Arc<Mutex<Vec<Packet>>>,
    cancel: Arc<AtomicBool>,
    job: Option<thread::JoinHandle<Result<()>>>,
    failure: Option<String>,
    failure_reported_by_stop: bool,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.finish()
    }
}
impl Server {
    fn finish(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        if let Some(job) = self.job.take() {
            self.failure = match job.join() {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(format!("{e:#}")),
                Err(_) => Some("worker failed".into()),
            }
        }
    }
    fn start(&mut self, a: &Value, mac: Option<String>, run: Capture) -> Result<Value> {
        ensure!(self.job.is_none(), "busy");
        let seconds = a["seconds"].as_u64().unwrap_or(60);
        ensure!((1..=3600).contains(&seconds));
        // Do not retire the last readable session until import or radio startup succeeds.
        let mut pending = Server::default();
        if let Some(path) = a["path"].as_str() {
            let mut p = load(path)?;
            if let Some(m) = &mac {
                p.retain(|x| &x.mac == m)
            }
            pending.packets = Arc::new(Mutex::new(p));
        } else {
            let stop = pending.cancel.clone();
            let packets = pending.packets.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            pending.job = Some(thread::Builder::new().spawn(move || {
                let ready = || {
                    let _ = tx.send(());
                };
                run(seconds, &stop, &ready, &mut |x| {
                    if mac.as_ref().is_some_and(|m| m != &x.mac) {
                        return;
                    }
                    let mut v = packets.lock().unwrap();
                    // A radio may still deliver packets while draining stop acknowledgments.
                    if v.len() >= MAX_LIVE_PACKETS {
                        return;
                    }
                    v.push(x);
                    if v.len() == MAX_LIVE_PACKETS {
                        stop.store(true, Ordering::Relaxed)
                    }
                })
            })?);
            if rx.recv_timeout(std::time::Duration::from_secs(8)).is_err() {
                pending.finish();
                bail!("{}", pending.failure.as_deref().unwrap_or("start timeout"))
            }
        }
        pending.id = self.id + 1;
        *self = pending;
        Ok(
            json!({"session":self.id,"running":self.job.is_some(),"max_live_packets":MAX_LIVE_PACKETS}),
        )
    }
    fn call(&mut self, name: &str, a: &Value) -> Result<Value> {
        let schema = specs();
        let s = &schema["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == name)
            .context("unknown tool")?["inputSchema"];
        for (k, v) in a.as_object().context("expected object")? {
            ensure!(
                match s["properties"][k]["type"].as_str() {
                    Some("integer") => v.is_u64(),
                    Some("string") => v.is_string(),
                    Some("boolean") => v.is_boolean(),
                    _ => false,
                },
                "invalid {k}"
            )
        }
        for k in s["required"].as_array().unwrap() {
            ensure!(!a[k.as_str().unwrap()].is_null(), "missing {k}")
        }
        if self.job.as_ref().is_some_and(|j| j.is_finished()) {
            self.finish()
        }
        let mac = a["mac"].as_str().map(str::to_ascii_uppercase);
        match name {
            "list_devices" => return Ok(json!(devices()?)),
            "scan_advertisers" => {
                ensure!(self.job.is_none(), "busy");
                let seconds = a["seconds"].as_u64().unwrap_or(3);
                ensure!((1..=60).contains(&seconds));
                let mut p = vec![];
                capture(seconds, &[], &false.into(), |x| p.push(x))?;
                let mut v = advertisers(&p);
                v.as_array_mut().unwrap().truncate(64);
                return Ok(v);
            }
            "capture_start" => {
                return self.start(a, mac, |seconds, stop, ready, send| {
                    capture_ready(seconds, &[], stop, ready, send)
                });
            }
            _ => ensure!(
                self.id > 0 && a["session"] == self.id,
                "unknown or expired session"
            ),
        }
        if name == "capture_stop" {
            self.finish()
        }
        if let Some(e) = &self.failure {
            // Allow reads of an incomplete capture only after the client has
            // seen this session's stop error. Repeated stops still report it.
            if name == "capture_stop" {
                self.failure_reported_by_stop = true;
                bail!("{e}")
            }
            if !self.failure_reported_by_stop {
                bail!("{e}")
            }
        }
        let p = self.packets.lock().unwrap();
        Ok(match name {
            "capture_stop" => json!({"session":self.id,"packets":p.len()}),
            "analyze_session" => {
                let mut v = summary(&p);
                v["running"] = json!(self.job.is_some());
                v
            }
            "export_pcap" => {
                let path = a["output"].as_str().context("output")?;
                ensure!(path.ends_with(".pcap"));
                let mut v = p.clone();
                drop(p);
                v.sort_by_key(|x| x.us);
                json!({"written":export(path,&v)?})
            }
            "query_packets" => {
                let limit = a["limit"].as_u64().unwrap_or(15).clamp(1, 50) as usize;
                let offset = a["offset"].as_u64().unwrap_or(0) as usize;
                let mut rows: Vec<_> = p
                    .iter()
                    .filter(|x| {
                        mac.as_ref().is_none_or(|m| m == &x.mac)
                            && a["pdu"]
                                .as_str()
                                .is_none_or(|k| x.kind.eq_ignore_ascii_case(k))
                            && a["handle"]
                                .as_u64()
                                .is_none_or(|h| x.handle.map(u64::from) == Some(h))
                            && x.us >= a["from_us"].as_u64().unwrap_or(0)
                            && x.us <= a["to_us"].as_u64().unwrap_or(u64::MAX)
                            && (a["errors_only"] != true || x.error.is_some())
                    })
                    .skip(offset)
                    .take(limit + 1)
                    .collect();
                let next = (rows.len() > limit).then(|| offset + limit);
                rows.truncate(limit);
                json!({"rows":rows,"next":next})
            }
            _ => bail!("unknown tool"),
        })
    }

    fn reply(&mut self, line: &str) -> Option<Value> {
        let error = |id: &Value, code: i32, message: &str| {
            Some(json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}}))
        };
        let Ok(msg) = serde_json::from_str::<Value>(line) else {
            return error(&Value::Null, -32700, "parse error");
        };
        // Reject malformed envelopes before dispatching a tool with side effects.
        let id = msg.get("id");
        if id.is_some_and(|v| !v.is_string() && !v.is_i64() && !v.is_u64()) {
            return error(&Value::Null, -32600, "invalid request");
        }
        if msg["jsonrpc"] != "2.0"
            || !msg["method"].is_string()
            || msg
                .get("params")
                .is_some_and(|v| !v.is_object() && !v.is_array())
        {
            return error(id.unwrap_or(&Value::Null), -32600, "invalid request");
        }
        let id = id?;
        let params = &msg["params"];
        let result = match msg["method"].as_str() {
            Some("initialize") => {
                json!({"protocolVersion":params["protocolVersion"].as_str().filter(|v|matches!(*v,"2024-11-05"|"2025-03-26"|"2025-06-18"|"2025-11-25")).unwrap_or("2025-06-18"),"capabilities":{"tools":{}},"serverInfo":{"name":"wch-ble","version":env!("CARGO_PKG_VERSION")}})
            }
            Some("ping") => json!({}),
            Some("tools/list") => specs(),
            Some("tools/call") => {
                let res = self.call(
                    params["name"].as_str().unwrap_or(""),
                    params.get("arguments").unwrap_or(&json!({})),
                );
                let err = res.is_err();
                let text = match res {
                    Ok(v) => v.to_string(),
                    Err(e) => format!("{e:#}"),
                };
                json!({"isError":err,"content":[{"type":"text","text":text}]})
            }
            _ => return error(id, -32601, "unknown method"),
        };
        Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
    }
}
pub fn serve() -> Result<()> {
    let mut server = Server::default();
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        if let Some(reply) = server.reply(&line?) {
            writeln!(out, "{reply}")?;
            out.flush()?
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_start_keeps_previous_packets_and_does_not_consume_a_session_id() {
        let mut server = Server::default();
        let old = json!({"session":1});
        let first = server
            .start(&json!({}), None, |_, _, ready, send| {
                ready();
                send(Packet::new(42, 37, -45, ADV, &[], None));
                Ok(())
            })
            .unwrap();
        assert_eq!(
            first,
            json!({"session":1,"running":true,"max_live_packets":500000})
        );
        assert_eq!(server.call("capture_stop", &old).unwrap()["packets"], 1);
        let err = server
            .start(&json!({}), None, |_, _, _, _| {
                bail!("simulated open failure")
            })
            .unwrap_err();
        assert_eq!(err.to_string(), "simulated open failure");
        let no_signal = server
            .start(&json!({}), None, |_, _, _, _| Ok(()))
            .unwrap_err();
        assert_eq!(no_signal.to_string(), "start timeout");
        assert_eq!(server.id, 1);
        assert_eq!(
            server.call("query_packets", &old).unwrap()["rows"][0]["us"],
            42
        );
        let second = server
            .start(&json!({}), None, |_, _, ready, _| {
                ready();
                Ok(())
            })
            .unwrap();
        assert_eq!(second["session"], 2);
        assert!(server.call("query_packets", &old).is_err());
        assert_eq!(
            server.call("capture_stop", &json!({"session":2})).unwrap()["packets"],
            0
        );
    }

    #[test]
    fn disconnect_keeps_packets_readable_only_after_capture_stop_reports_it() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("prefix.pcap");
        let mut server = Server::default();
        server
            .start(&json!({}), None, |_, _, ready, send| {
                ready();
                let ad = [0, 6, 1, 2, 3, 4, 5, 6];
                send(Packet::new(42, 37, -45, ADV, &ad, None));
                bail!("simulated disconnect")
            })
            .unwrap();
        // Reap the failed worker before a client has issued capture_stop.
        server.finish();
        let session = json!({"session":1});
        let export = json!({"session":1,"output":out});
        assert_eq!(
            server
                .call("capture_stop", &json!({"session":0}))
                .unwrap_err()
                .to_string(),
            "unknown or expired session"
        );
        for (name, args) in [
            ("query_packets", &session),
            ("analyze_session", &session),
            ("export_pcap", &export),
            ("capture_stop", &session),
        ] {
            assert_eq!(
                server.call(name, args).unwrap_err().to_string(),
                "simulated disconnect"
            );
        }
        assert!(!out.exists());
        assert_eq!(
            server.call("query_packets", &session).unwrap()["rows"][0]["us"],
            42
        );
        assert_eq!(
            server.call("analyze_session", &session).unwrap()["packets"],
            1
        );
        assert_eq!(server.call("export_pcap", &export).unwrap()["written"], 1);
        assert_eq!(load(&out).unwrap()[0].us, 42);
        assert_eq!(
            server
                .call("capture_stop", &session)
                .unwrap_err()
                .to_string(),
            "simulated disconnect"
        );
    }

    #[test]
    fn live_limit_stops_on_last_matching_packet_and_ignores_drain_tail() {
        let mut server = Server::default();
        server
            .start(&json!({}), Some(String::new()), |_, stop, ready, send| {
                ready();
                send(Packet::new(
                    0,
                    37,
                    -45,
                    ADV,
                    &[0, 6, 1, 2, 3, 4, 5, 6],
                    None,
                ));
                let packet = |us| Packet::new(us, 37, -45, ADV, &[], None);
                for us in 1..500_000 {
                    send(packet(us));
                }
                assert!(!stop.load(Ordering::Relaxed));
                send(packet(500_000));
                assert!(stop.load(Ordering::Relaxed));
                send(packet(500_001));
                Ok(())
            })
            .unwrap();
        // Calling capture_stop here would set the flag independently of the limit.
        server.job.take().unwrap().join().unwrap().unwrap();
        let packets = server.packets.lock().unwrap();
        assert_eq!(packets.len(), 500_000);
        assert_eq!(packets.last().unwrap().us, 500_000);
    }
}
