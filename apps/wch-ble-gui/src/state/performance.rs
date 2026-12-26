//! Opt-in model benchmark. Run each size in its own process to compare peak memory.
mod analytics;
mod mixed;
mod sessions;

use super::session::Session;
use std::{fs, hint::black_box, io::Write, path::Path, time::Instant};
use wch_ble_core::{ADV, Packet, export, export_refs};

// Generate one cycle with the production writer. Replay it with increasing
// timestamps so fixture construction never needs to hold the full capture.
fn fixture(path: &Path, template: &Path, count: usize) {
    let cycle: Vec<_> = (0_u16..4200)
        .map(|id| {
            let [a, b] = id.to_le_bytes();
            Packet::new(
                0,
                37 + (id % 3) as u8,
                -70,
                ADV,
                &[0, 11, a, b, 0, 0, 0, 0, 4, 9, b'L', b'A', b'B'],
                None,
            )
        })
        .collect();
    assert_eq!(export(template, &cycle).unwrap(), cycle.len());
    let bytes = fs::read(template).unwrap();
    let (header, records) = bytes.split_at(24);
    let mut out = std::io::BufWriter::new(fs::File::create_new(path).unwrap());
    out.write_all(header).unwrap();
    // Record header, RF header + AA + CRC, fixed-length advertising PDU.
    let (frames, rest) = records.as_chunks::<{ 16 + 17 + 13 }>();
    assert!(rest.is_empty());
    assert_eq!(frames.len(), cycle.len());
    for (i, record) in frames.iter().cycle().take(count).enumerate() {
        out.write_all(&((i / 1000) as u32).to_le_bytes()).unwrap();
        out.write_all(&((i % 1000 * 1000) as u32).to_le_bytes())
            .unwrap();
        out.write_all(&record[8..]).unwrap();
    }
    out.flush().unwrap();
}

fn run(count: usize) {
    let temp = tempfile::tempdir().unwrap();
    // An explicit directory retains synthetic input for desktop replay.
    let folder = std::env::var_os("WCH_PERF_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| temp.path().to_owned());
    let input = folder.join(format!("{}k.pcap", count / 1000));
    let output = temp.path().join("filtered.pcap");
    fixture(&input, &temp.path().join("cycle.pcap"), count);
    let mut s = Session::default();
    let t = Instant::now();
    wch_ble_core::load_into(&input, |p| s.push(p)).unwrap();
    println!("{count} import {:?}", t.elapsed());
    assert_eq!(s.rows().len(), count);
    assert_eq!(s.devices.devices.len(), 4096);
    assert_eq!(
        s.devices.skipped,
        count / 4200 * 104 + (count % 4200).saturating_sub(4096)
    );
    assert_eq!(s.errors, 0);

    let t = Instant::now();
    s.refilter("CH=37 PDU=ADV_IND".into());
    println!("filter {:?}", t.elapsed());
    assert_eq!(s.rows().len(), count.div_ceil(3));
    assert!(s.rows().iter().enumerate().all(|(j, &id)| id == j * 3));

    // Same virtual viewport workload on both revisions, excluding GPUI paint.
    let t = Instant::now();
    for page in 0..1000 {
        let start = page * (s.rows().len() - 32) / 999;
        for &id in &s.rows()[start..start + 32] {
            let p = &s.packets[id];
            let seconds = (p.us as i128 - s.packets[0].us as i128) as f64 / 1e6;
            black_box(format!(
                "{} {seconds:.6} {} {} {} {} {}",
                id + 1,
                p.ch,
                p.rssi,
                p.kind,
                p.mac,
                p.name
            ));
        }
    }
    println!("1000 viewports {:?}", t.elapsed());

    let t = Instant::now();
    for step in 1..=1000 {
        assert_eq!(s.step(1), Some(step));
        let p = &s.packets[s.selected.unwrap()];
        black_box(p.inspect());
    }
    println!("1000 selections {:?}", t.elapsed());
    assert_eq!(s.selected, Some(3000));

    let t = Instant::now();
    let snapshot = s.snapshot();
    assert_eq!(
        export_refs(&output, snapshot.sorted()).unwrap(),
        s.rows().len()
    );
    println!("export {:?}", t.elapsed());
    drop(snapshot);
    drop(s);
    let mut read = 0;
    wch_ble_core::load_into(output, |p| {
        assert_eq!((p.us, p.ch, p.kind), (read as u64 * 3000, 37, "ADV_IND"));
        read += 1;
    })
    .unwrap();
    assert_eq!(read, count.div_ceil(3));
}

#[test]
#[ignore = "100k packet benchmark"]
fn capture_100k() {
    run(100_000)
}

#[test]
#[ignore = "500k packet benchmark"]
fn capture_500k() {
    run(500_000)
}
