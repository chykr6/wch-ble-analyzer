mod mcp;
use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use wch_ble_core::*;
#[derive(Parser)]
#[command(name = "wch-ble")]
struct Args {
    #[arg(long, global = true)]
    json: bool,
    #[arg(long, global = true, conflicts_with = "json")]
    jsonl: bool,
    #[command(subcommand)]
    cmd: Cmd,
}
#[derive(Subcommand)]
enum Cmd {
    Mcp,
    Devices {
        #[arg(long)]
        identify: bool,
    },
    Scan {
        #[arg(long, default_value_t = 3)]
        seconds: u64,
    },
    Capture {
        #[arg(long, default_value_t = 5)]
        seconds: u64,
        #[arg(short, long)]
        output: String,
        #[arg(long)]
        mac: Option<String>,
        #[arg(long,value_parser=clap::value_parser!(u8).range(37..=39))]
        channel: Option<u8>,
    },
    Analyze {
        path: String,
    },
    Follow {
        #[arg(long)]
        mac: String,
    },
    #[command(name = "24g")]
    Custom {
        #[arg(long)]
        channel: u8,
        #[arg(long)]
        aa: String,
        #[arg(long)]
        crc_init: String,
    },
}
fn run(cmd: Cmd, stream: bool) -> Result<Value> {
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    if matches!(cmd, Cmd::Scan { .. } | Cmd::Capture { .. }) {
        let cancelled = stop.clone();
        ctrlc::set_handler(move || cancelled.store(true, std::sync::atomic::Ordering::Relaxed))?;
    }
    Ok(match cmd {
        Cmd::Mcp => {
            mcp::serve()?;
            return Ok(Value::Null);
        }
        Cmd::Devices { identify: probe } => {
            let mut v = vec![];
            for d in devices()? {
                let mut j = json!(d);
                if probe {
                    j["reply"] = json!(hex(&identify(&d)?));
                }
                v.push(j)
            }
            Value::Array(v)
        }
        Cmd::Analyze { path } => summary(&load(path)?),
        Cmd::Scan { seconds } => {
            let mut p = vec![];
            capture(seconds, &[], &stop, |x| p.push(x))?;
            advertisers(&p)
        }
        Cmd::Capture {
            seconds,
            output,
            mac,
            channel,
        } => {
            let mut p = vec![];
            anyhow::ensure!(
                !std::path::Path::new(&output).exists(),
                "output already exists"
            );
            capture(seconds, channel.as_slice(), &stop, |x| {
                if mac.as_ref().is_none_or(|s| s.eq_ignore_ascii_case(&x.mac)) {
                    if stream {
                        println!("{}", json!({"packet":x}))
                    }
                    p.push(x)
                }
            })?;
            p.sort_by_key(|x| x.us);
            let count = export(&output, &p)?;
            json!({"path":output,"written":count,"summary":summary(&p)})
        }
        Cmd::Follow { .. } | Cmd::Custom { .. } => {
            bail!("TODO: this hardware mode is unverified; no commands sent")
        }
    })
}
fn main() {
    check_installed_update();
    let args = Args::try_parse().unwrap_or_else(|e| {
        if e.use_stderr() && std::env::args().any(|x| matches!(x.as_str(), "--json" | "--jsonl")) {
            println!("{}", json!({"error":e.to_string()}));
            std::process::exit(2)
        }
        e.exit()
    });
    match run(args.cmd, args.jsonl) {
        Ok(Value::Null) => (),
        Ok(Value::Array(v)) if args.jsonl => {
            for row in v {
                println!("{row}")
            }
        }
        Ok(v) => {
            if args.json || args.jsonl {
                println!("{v}")
            } else {
                println!("{v:#}")
            }
        }
        Err(e) => {
            if args.json || args.jsonl {
                println!("{}", json!({"error":format!("{e:#}")}))
            } else {
                eprintln!("{e:#}")
            }
            std::process::exit(1)
        }
    }
}
