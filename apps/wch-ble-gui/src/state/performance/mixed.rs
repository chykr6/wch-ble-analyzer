//! A stable desktop fixture with known packet IDs, independent of rand versions.
use super::*;

const SEED: u32 = 0x07c0_ffee;

fn records(count: usize) -> impl Iterator<Item = (usize, u32)> {
    let mut state = SEED;
    (0..count).map(move |id| {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        (id, state)
    })
}

fn generate(path: &Path, cycle: &Path, count: usize) {
    // 128 addresses, two address types, two advertising types.
    let templates = (0..512)
        .map(|i| {
            let first = ((i >> 7) & 1) * 64 + (i >> 8) * 2;
            Packet::new(
                0,
                37,
                -60,
                ADV,
                &[
                    first as u8,
                    11,
                    (i & 127) as u8,
                    0,
                    0,
                    0,
                    0,
                    0,
                    4,
                    9,
                    b'L',
                    b'A',
                    b'B',
                ],
                None,
            )
        })
        .collect::<Vec<_>>();
    export(cycle, &templates).unwrap();
    let bytes = fs::read(cycle).unwrap();
    let mut out = std::io::BufWriter::new(fs::File::create_new(path).unwrap());
    out.write_all(&bytes[..24]).unwrap();
    let (packets, rest) = bytes[24..].as_chunks::<46>();
    assert!(rest.is_empty());
    for (id, bits) in records(count) {
        let index = (bits >> 24) as usize + usize::from(id % 8 == 0) * 256;
        let mut frame = packets[index];
        let t = id * 1000 - if id > 0 && id % 127 == 0 { 1800 } else { 0 };
        frame[..4].copy_from_slice(&((t / 1_000_000) as u32).to_le_bytes());
        frame[4..8].copy_from_slice(&((t % 1_000_000) as u32).to_le_bytes());
        frame[16] = [0, 12, 39][(bits % 3) as usize];
        frame[17] = (-30 - ((bits >> 8) % 60) as i8) as u8;
        if id % 31 == 0 {
            frame[24] &= !2;
        }
        if id % 97 == 0 {
            frame[25] = 4;
            frame[45] ^= 1;
        } else if id % 11 != 0 {
            frame[25] = 12;
        }
        out.write_all(&frame).unwrap();
    }
    out.flush().unwrap();
}

fn check(count: usize) {
    let temp = tempfile::tempdir().unwrap();
    let folder = (count == 500_000)
        .then(|| std::env::var_os("WCH_PERF_DIR"))
        .flatten()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| temp.path().to_owned());
    let path = folder.join("mixed.pcap");
    generate(&path, &temp.path().join("templates.pcap"), count);
    let mut s = Session::default();
    let t = Instant::now();
    wch_ble_core::load_into(path, |packet| s.push(packet)).unwrap();
    println!("mixed {SEED:#x} import {:?}", t.elapsed());
    assert_eq!(s.packets.len(), count);
    assert_eq!(s.errors, count.div_ceil(97));
    assert_eq!(s.devices.devices.len(), 256);
    assert!(s.packets[127].us < s.packets[126].us);
    for query in [
        "CH=37 PDU=ADV_IND",
        "MAC=00:00:00:00:00:2A",
        "ERROR",
        "",
        "PDU=ADV_IND",
        "CH=40",
        "LAB MAC=00:00 CH=38 PDU=ADV_IND",
        "CH=39",
    ] {
        let now = Instant::now();
        s.refilter(query.into());
        println!(
            "filter {query:?} {:?} hits={}",
            now.elapsed(),
            s.rows().len()
        );
        let expected = records(count).filter_map(|(id, bits)| {
            let valid = id % 97 != 0;
            let adv = valid && id % 8 != 0;
            let hit = match query {
                "CH=37 PDU=ADV_IND" => adv && bits % 3 == 0,
                "MAC=00:00:00:00:00:2A" => valid && (bits >> 24) & 127 == 42,
                "ERROR" => !valid,
                "" => true,
                "PDU=ADV_IND" => adv,
                "CH=40" => false,
                "LAB MAC=00:00 CH=38 PDU=ADV_IND" => adv && bits % 3 == 1,
                "CH=39" => bits % 3 == 2,
                _ => unreachable!(),
            };
            hit.then_some(id)
        });
        assert!(s.rows().iter().copied().eq(expected), "{query}");
    }
}

#[test]
fn mixed_filter_ids() {
    check(8192);
}

#[test]
#[ignore = "500k mixed packet and filter benchmark"]
fn mixed_500k() {
    check(500_000);
}
