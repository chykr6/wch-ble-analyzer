use super::*;
use std::fs;
use tempfile::tempdir;

// Construct an independent fixture. Only the PCAP headers use file byte order.
fn file(big: bool, nano: bool, captured: usize) -> Vec<u8> {
    let word = |n: u32| {
        if big {
            n.to_be_bytes()
        } else {
            n.to_le_bytes()
        }
    };
    let mut bytes = Vec::new();
    for n in [
        if nano { 0xa1b23c4d } else { 0xa1b2c3d4 },
        if big { 0x00020004 } else { 0x00040002 },
        0,
        0,
        65535,
        256,
        10,
        if nano { 987_654_321 } else { 987_654 },
        captured as u32,
        25,
    ] {
        bytes.extend(word(n));
    }
    let mut rf = vec![12, 196, 128, 0];
    rf.extend(ADV.to_le_bytes());
    rf.extend([0x13, 0x0c]);
    rf.extend(ADV.to_le_bytes());
    rf.extend([0, 6, 1, 2, 3, 4, 5, 6, 0xa1, 0xa2, 0xa3]);
    bytes.extend(&rf[..captured]);
    bytes
}

#[test]
fn byte_order_precision_and_invalid_headers() -> Result<()> {
    for big in [false, true] {
        for nano in [false, true] {
            let mut data = file(big, nano, 25);
            let mut packets = vec![];
            pcap(&data, |p| packets.push(p))?;
            assert_eq!(packets.len(), 1);
            let p = &packets[0];
            assert_eq!((p.us, p.ch, p.aa), (10_987_654, 38, ADV));
            assert_eq!(p.signal_dbm(), Some(-60));
            assert_eq!(p.crc_failed(), Some(false));
            assert_eq!(p.crc, Some([0xa1, 0xa2, 0xa3]));
            for end in 0..data.len() {
                assert_eq!(pcap(&data[..end], |_| panic!()).is_ok(), end == 24);
            }
            let overflow: u32 = if nano { 1_000_000_000 } else { 1_000_000 };
            data[28..32].copy_from_slice(&if big {
                overflow.to_be_bytes()
            } else {
                overflow.to_le_bytes()
            });
            assert!(pcap(&data, |_| panic!()).is_err());
        }
    }
    for (at, value) in [
        (0, 0),
        (4, 0x40003),
        (16, 0),
        (16, 24),
        (20, 1),
        (32, u32::MAX),
        (32, 13),
        (40, 40),
    ] {
        let mut data = file(false, false, 25);
        data[at..at + 4].copy_from_slice(&value.to_le_bytes());
        assert!(pcap(&data, |_| panic!()).is_err(), "offset {at}");
    }
    let mut cut = file(false, false, 14);
    cut[36..40].copy_from_slice(&18u32.to_le_bytes());
    assert!(pcap(&cut, |_| panic!()).is_err());
    Ok(())
}

#[test]
fn rf_evidence_survives_a_truncated_crc() -> Result<()> {
    let mut packets = vec![];
    for (level, flags, n) in [
        (-60i8, 0xc02u16, 25),
        (-100, 0x400, 24),
        (-128, 2, 25),
        (0, 0, 25),
    ] {
        let mut data = file(false, false, n);
        data[41] = level as u8;
        data[48..50].copy_from_slice(&flags.to_le_bytes());
        pcap(&data, |p| packets.push(p))?;
    }
    let result = summary(&packets);
    assert_eq!(result["rssi_range_dbm"], json!([-60, -60]));
    assert_eq!(result["errors"], json!({"length":1}));
    assert_eq!(result["crc_checked"], 2);
    assert_eq!(result["crc_error_rate"], 0.5);
    assert_eq!(summary(&packets[1..])["rssi_range_dbm"], Value::Null);
    assert_eq!(summary(&packets[2..])["crc_error_rate"], Value::Null);
    Ok(())
}

#[test]
fn filtered_pcap_and_full_session_have_distinct_boundaries() -> Result<()> {
    let mut packets = vec![];
    // A legacy source can declare a smaller original length. Keep its metadata
    // in the session and normalize only on PCAP export (PCAP draft section 5).
    for (time, captured, original) in [(90, 25, 23), (40, 23, 25), (40, 24, 25)] {
        let bytes = file(false, false, captured);
        packets.push(pcap_packet(time, original, &bytes[40..])?);
    }
    packets.push(Packet::new(10, 39, -50, ADV, &[], Some("radio")));
    packets.push(Packet::new(20, 39, -50, ADV, &[], Some("missing")));
    assert_eq!(summary(&packets)["rssi_range_dbm"], json!([-60, -60]));
    assert_eq!(summary(&packets[3..])["rssi_range_dbm"], Value::Null);
    let dir = tempdir()?;
    let path = dir.path().join("full.wchs");
    let progress = session::Progress::default();
    let context = json!({"selected":2,"bookmarks":[1,2]});
    session::save(&path, false, &context, packets.iter(), &progress)?;
    let reader = session::open(&path)?;
    assert_eq!(reader.context, context);
    let mut restored = vec![];
    reader.read(&progress, |p| restored.push(p))?;
    assert_eq!(restored.len(), 5);
    for (id, p) in restored.iter().enumerate() {
        let expected = &packets[id];
        assert_eq!(json!(p), json!(expected));
        assert_eq!(p.inspect().bytes, expected.inspect().bytes);
        assert_eq!(
            p.source.as_ref().map(|s| s.original_len),
            expected.source.as_ref().map(|s| s.original_len)
        );
    }
    let filtered = dir.path().join("errors.pcap");
    let errors = restored.iter().filter(|p| p.error.is_some());
    assert_eq!(export_refs(&filtered, errors)?, 2);
    let written = load(&filtered)?;
    assert_eq!(written.len(), 2);
    for (p, expected) in written.iter().zip(&packets[1..3]) {
        assert_eq!(p.us, 40);
        assert_eq!(p.inspect().bytes, expected.inspect().bytes);
        assert_eq!(p.source.as_ref().unwrap().original_len, 25);
        assert!(p.crc.is_none());
    }
    let all = dir.path().join("all.pcap");
    assert_eq!(export(&all, &restored)?, 3);
    assert_eq!(load(&all)?[0].source.as_ref().unwrap().original_len, 25);
    Ok(())
}

#[test]
fn long_anomalous_record_still_fits_exported_snaplen() -> Result<()> {
    let mut bytes = file(false, false, 25);
    let len = 65_536u32;
    for offset in [16, 32, 36] {
        bytes[offset..offset + 4].copy_from_slice(&len.to_le_bytes());
    }
    bytes.resize(40 + len as usize, 1);
    let mut records = vec![];
    pcap(&bytes, |p| records.push(p))?;
    assert_eq!(records[0].error, Some("length"));
    let dir = tempdir()?;
    let path = dir.path().join("out.pcap");
    assert_eq!(export(&path, &records)?, 1);
    assert_eq!(fs::read(&path)?, bytes);
    assert_eq!(load(&path)?[0].inspect().bytes, &bytes[40..]);
    Ok(())
}
