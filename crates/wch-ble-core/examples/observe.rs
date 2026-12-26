//! Explicit live bench only. Accept no payloads on disk. Stop on a stage
//! transition or the time budget, without issuing any further start command.
use anyhow::{Context, Result, bail, ensure};
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use wch_ble_core::{capture_ready, integrity::parse};

// A normal return from capture does not guarantee the optional writer
// opened or flushed its files. Never advance the bench on a partial trace.
fn check_output(dir: &Path) -> Result<()> {
    let suffix = format!("-{}.jsonl", std::process::id());
    let mut log = None;
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.to_string_lossy().ends_with(&suffix) {
            ensure!(log.replace(path).is_none(), "ambiguous recording");
        }
    }
    let path = log.context("no recording")?;
    let last = BufReader::new(std::fs::File::open(&path)?)
        .lines()
        .last()
        .context("empty recording")??;
    let final_row: serde_json::Value = serde_json::from_str(&last)?;
    ensure!(
        final_row["complete"] == true
            && final_row["missed"] == 0
            && final_row["audit"]["verified"] == true,
        "incomplete or failed audit"
    );
    let decoded = final_row["audit"]["decoded"]
        .as_array()
        .filter(|lanes| lanes.len() == 3)
        .context("missing decoded counts")?
        .iter()
        .try_fold(0u64, |total, n| total.checked_add(n.as_u64()?))
        .context("invalid decoded counts")?;
    let mut rows = BufReader::new(std::fs::File::open(path.with_extension("tsv"))?);
    let mut line = String::new();
    ensure!(
        rows.read_line(&mut line)? > 0 && line == "us\tchannel\trun\tsegment\tmode\tseq\n",
        "invalid trace header"
    );
    let mut count = 0u64;
    loop {
        line.clear();
        ensure!(rows.read_line(&mut line)? > 0, "missing trace footer");
        if line.starts_with('#') {
            ensure!(
                count == decoded
                    && line == format!("#end\t{count}\t0\n")
                    && rows.fill_buf()?.is_empty(),
                "invalid trace footer"
            );
            return Ok(());
        }
        count += 1;
    }
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let [_, live, channel, duration, segment] = args.as_slice() else {
        bail!("observe --live all|37|38|39 SECONDS STOP_AFTER_SEGMENT (0 for timed capture)");
    };
    ensure!(live == "--live", "explicit --live required");
    let channels: &[u8] = match channel.as_str() {
        "all" => &[],
        "37" => &[37],
        "38" => &[38],
        "39" => &[39],
        _ => bail!("unknown channel"),
    };
    let seconds: u64 = duration.parse()?;
    let end: u8 = segment.parse()?;
    ensure!(end < 20 && (1..=3600).contains(&seconds));
    let dir = std::path::PathBuf::from(
        std::env::var_os("WCH_BLE_DIAGNOSTICS").context("missing directory")?,
    );
    ensure!(
        dir.is_absolute()
            && dir.is_dir()
            && std::env::var("WCH_BLE_INTEGRITY").as_deref() == Ok("1")
    );
    for entry in std::fs::read_dir(&dir)? {
        ensure!(
            !entry?.file_name().to_string_lossy().starts_with("live-"),
            "use a new recording directory"
        );
    }
    drop(tempfile::tempfile_in(&dir)?);
    let stop = AtomicBool::new(false);
    let mut run = None;
    let mut conflicting = false;
    let mut fields = 0u16;
    let mut stage = 0;
    capture_ready(
        seconds,
        channels,
        &stop,
        || println!("ready"),
        |packet| {
            let Some(o) = parse(&packet) else { return };
            if *run.get_or_insert(o.run) != o.run {
                conflicting = true;
                stop.store(true, Ordering::Relaxed);
                return;
            }
            let n = o.segment & 127;
            if n > stage {
                stage = n;
                println!("run={} segment={n}", o.run);
            }
            if end != 0 && n == end && o.is_summary() {
                fields |= 1 << (o.mode - 128);
                if fields == u16::MAX {
                    stop.store(true, Ordering::Relaxed);
                }
            }
            if end != 0 && n > end {
                stop.store(true, Ordering::Relaxed);
            }
        },
    )?;
    check_output(&dir)?;
    ensure!(!conflicting, "run changed");
    ensure!(
        end == 0 || fields == u16::MAX,
        "boundary unconfirmed; inspect recording"
    );
    Ok(())
}

#[test]
fn rejects_incomplete_or_mismatched_outputs() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let log = dir.join(format!("live-0-{}.jsonl", std::process::id()));
    assert!(check_output(dir).is_err());
    let row = r#"{"complete":true,"missed":0,"audit":{"verified":true,"decoded":[1,0,0]}}"#;
    std::fs::write(&log, row)?;
    let tsv = log.with_extension("tsv");
    let header = "us\tchannel\trun\tsegment\tmode\tseq\n";
    let event = "10\t37\t0\t0\t0\t0\n";
    for footer in ["", "#end\t1\t0", "#invalid\t1\t0\n", "#end\t1\t0\nx"] {
        std::fs::write(&tsv, format!("{header}{event}{footer}"))?;
        assert!(check_output(dir).is_err());
    }
    std::fs::write(&tsv, format!("{header}#end\t0\t0\n"))?;
    assert!(check_output(dir).is_err());
    std::fs::write(&tsv, format!("{header}{event}#end\t1\t0\n"))?;
    check_output(dir)?;
    std::fs::write(&log, row.replace("true", "false"))?;
    assert!(check_output(dir).is_err());
    Ok(())
}
