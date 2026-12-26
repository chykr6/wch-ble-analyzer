//! Offline only. Run `integrity EVENTS.tsv PLAN.json NEW_DIRECTORY`.
//! The TSV includes all same-lane frames and a final #end / rows / missed row.
//! A plan is an array of non-overlapping half-open host intervals, e.g.
//! [{"run":42,"segment":11,"mode":4,"rx":7,"from_us":0,"to_us":1000000,
//!   "evidence":"synthetic","expected":[100,101,102,103,104,105]}].
//! Omit both evidence and expected when no independent list is available.
//! Evidence = synthetic, update, callback or reference. Each reference entry
//! must include its observed channels, e.g. {"seq":102,"channels":5}.
//! Exit 0 = analysis complete, 1 = invalid/incomplete data or I/O, 2 = usage.

use anyhow::{Result, ensure};
use std::{
    fs::{self, File},
    io::{BufWriter, Read, Write},
    path::Path,
    process::ExitCode,
};
use wch_ble_core::integrity::{BOARD_FIELDS, Interval, Log};

fn read(path: &Path, limit: u64) -> Result<String> {
    let mut input = String::new();
    File::open(path)?
        .take(limit + 1)
        .read_to_string(&mut input)?;
    ensure!(input.len() as u64 <= limit, "input exceeds {limit} bytes");
    Ok(input)
}

fn run(events: &Path, plan: &Path, dir: &Path) -> Result<()> {
    let log = Log::read(&read(events, 80 << 20)?)?;
    let input = read(plan, 16 << 20)?;
    let plan: Vec<Interval> = serde_json::from_str(input.trim_start_matches('\u{feff}'))?;
    let result = log.analyze(&plan)?;
    fs::create_dir(dir)?;
    let output = |name| File::create_new(dir.join(name)).map(BufWriter::new);
    let mut board = output("board.tsv")?;
    writeln!(
        board,
        "run\tsegment\tfield\tvalue\tch37\tch38\tch39\tfirst_us\tlast_us"
    )?;
    for ((run, segment), fields) in &log.board {
        for (name, data) in BOARD_FIELDS.into_iter().zip(fields) {
            write!(board, "{run}\t{segment}\t{name}\t")?;
            if let Some(v) = data {
                let [a, b, c] = v.observations;
                writeln!(
                    board,
                    "{}\t{a}\t{b}\t{c}\t{}\t{}",
                    v.value, v.first_us, v.last_us
                )?;
            } else {
                writeln!(board, "\t0\t0\t0\t\t")?;
            }
        }
    }
    board.flush()?;
    let mut windows = output("windows.tsv")?;
    let mut seq = output("sequences.tsv")?;
    writeln!(
        windows,
        "interval\twidth_s\tfrom_us\tto_us\tpartial\tch\trx_on\ttx_on\tsame\ttarget\tzero_same\tzero_target"
    )?;
    writeln!(
        seq,
        "interval\trun\tsegment\tmode\tch\textended\tseq\texpected\tobserved\tfirst_us\tbehind"
    )?;
    for (index, report) in result.intervals.iter().enumerate() {
        for w in &report.windows {
            let partial = w.to_us - w.from_us < w.width_s * 1_000_000;
            for i in 0..3 {
                let rx = report.rx & (1 << i) != 0;
                let tx = report.tx & (1 << i) != 0;
                writeln!(
                    windows,
                    "{index}\t{}\t{}\t{}\t{partial}\t{}\t{rx}\t{tx}\t{}\t{}\t{}\t{}",
                    w.width_s,
                    w.from_us,
                    w.to_us,
                    i + 37,
                    w.same[i],
                    w.target[i],
                    w.same[i] == 0,
                    w.target[i] == 0
                )?;
            }
        }
        if let Some(data) = &report.sequences {
            for (&n, key) in &data.keys {
                for i in 0..3 {
                    let first = key.first_us[i].map(|t| t.to_string()).unwrap_or_default();
                    let expected = data
                        .evidence
                        .map(|_| key.expected[i].to_string())
                        .unwrap_or_default();
                    writeln!(
                        seq,
                        "{index}\t{}\t{}\t{}\t{}\t{n}\t{}\t{expected}\t{}\t{first}\t{}",
                        report.run,
                        report.segment,
                        report.mode,
                        i + 37,
                        n as u32,
                        key.observed[i],
                        key.behind[i]
                    )?;
                }
            }
        }
    }
    windows.flush()?;
    seq.flush()?;
    let mut summary = output("summary.json")?;
    serde_json::to_writer_pretty(&mut summary, &result)?;
    writeln!(summary)?;
    summary.flush()?;
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().collect();
    let [_, events, plan, dir] = args.as_slice() else {
        eprintln!("Usage: integrity EVENTS.tsv PLAN.json NEW_DIRECTORY");
        return ExitCode::from(2);
    };
    match run(events.as_ref(), plan.as_ref(), dir.as_ref()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error:#}");
            ExitCode::FAILURE
        }
    }
}
