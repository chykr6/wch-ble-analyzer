use super::*;
use crate::packet::{export, load, pcap};
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

const AD: &[u8] = &[0x40, 14, 1, 2, 3, 4, 5, 6, 3, 9, 65, 66, 3, 255, 0x34, 0x12];

fn field<'a>(view: &'a PacketInspection, label: &str) -> &'a PacketField {
    view.fields.iter().find(|f| f.label == label).unwrap()
}

fn at(view: &PacketInspection, offset: usize) -> &PacketField {
    &view.fields[view.field_at(offset).unwrap()]
}

fn check_bounds(view: &PacketInspection) {
    for (i, f) in view.fields.iter().enumerate() {
        if let Some(parent) = f.parent {
            assert!(parent < i);
            assert_eq!(f.depth, view.fields[parent].depth + 1);
            if let Some(span) = &f.range {
                let outer = view.fields[parent].range.as_ref().unwrap();
                assert!(outer.start <= span.start && span.end <= outer.end);
            }
        }
        if let Some(bits) = &f.bits {
            assert!(!bits.is_empty() && bits.end <= 8);
            assert_eq!(f.range.as_ref().unwrap().len(), 1);
        }
        if let Some(range) = &f.range {
            assert!(!range.is_empty() && view.bytes.get(range.clone()).is_some());
        }
    }
    for i in 0..view.bytes.len() {
        assert!(at(view, i).range.as_ref().unwrap().contains(&i));
    }
    assert_eq!(view.field_at(view.bytes.len()), None);
    assert_eq!(view.field_at(usize::MAX), None);
}

#[test]
fn ad_offsets_bits_and_little_endian_values() {
    let view = Packet::new(1, 37, -65, ADV, AD, None).inspect();
    check_bounds(&view);
    assert_eq!(view.bytes, AD);
    assert_eq!(view.pdu_offset, 0);
    assert_eq!(field(&view, "Access Address").range, None);
    assert_eq!(field(&view, "PDU Type").bits, Some(0..4));
    assert_eq!(at(&view, 0).label, "TxAdd");
    assert_eq!(at(&view, 0).bits, Some(6..7));
    assert_eq!(at(&view, 0).value, "1");
    assert_eq!(at(&view, 2).value, "06:05:04:03:02:01");
    assert_eq!(at(&view, 7).range, Some(2..8));
    assert_eq!(at(&view, 10).value, "AB");
    assert_eq!(at(&view, 11).range, Some(10..12));
    assert_eq!(at(&view, 14).label, "company_id");
    assert_eq!(at(&view, 15).value, "4660");
    assert_eq!(at(&view, 15).range, Some(14..16));
}

#[test]
fn offline_connection_control_and_l2cap_paths() {
    let mut request = [0; 36];
    request[..2].copy_from_slice(&[0xc5, 34]);
    request[24] = 12;
    request[35] = 0xe9;
    let view = Packet::new(0, 38, -44, ADV, &request, None).inspect();
    check_bounds(&view);
    assert_eq!(at(&view, 2).label, "initiator");
    assert_eq!(at(&view, 8).label, "AdvA");
    assert_eq!(at(&view, 24).label, "ci_ms");
    assert_eq!(at(&view, 25).value, "15.0");
    assert_eq!(at(&view, 35).bits, Some(0..5));
    assert_eq!(at(&view, 35).value, "9");

    let data = |bytes: &[u8]| {
        let mut p = Packet::new(0, 0, -55, 1, bytes, None);
        p.mac = "linked".into();
        p.crc = Some([1, 2, 3]);
        let view = p.inspect();
        check_bounds(&view);
        assert_eq!(field(&view, "MAC").range, None);
        assert_eq!(field(&view, "Blemn[12..15]").range, None);
        view
    };
    let dle = data(&[3, 9, 21, 27, 0, 0, 0, 251, 0, 0, 0]);
    assert_eq!(at(&dle, 3).label, "rx");
    assert_eq!(at(&dle, 7).value, "251");
    let mtu = data(&[2, 7, 3, 0, 4, 0, 3, 0xc8, 0]);
    assert_eq!(at(&mtu, 5).label, "cid");
    assert_eq!(at(&mtu, 7).label, "mtu");
    assert_eq!(at(&mtu, 8).value, "200");
    let att = data(&[2, 9, 5, 0, 4, 0, 1, 10, 0x34, 0x12, 5]);
    assert_eq!(at(&att, 8).value, "0x1234");
    assert_eq!(at(&att, 9).range, Some(8..10));
    assert_eq!(at(&att, 10).label, "att_error");
    let smp = data(&[2, 6, 2, 0, 6, 0, 1, 0]);
    assert_eq!(at(&smp, 6).label, "opcode");
    assert_eq!(at(&smp, 7).label, "SMP");
}

#[test]
fn unknown_malformed_and_missing_bytes() {
    for n in 0..=AD.len() {
        for error in [None, Some("radio"), Some("crc")] {
            let view = Packet::new(0, 37, 0, ADV, &AD[..n], error).inspect();
            check_bounds(&view);
            assert_eq!(view.bytes, &AD[..n]);
        }
    }
    let missing = Packet::new(0, 0, 0, ADV, &[], Some("missing")).inspect();
    assert_eq!(field(&missing, "PDU").range, None);
    assert_eq!(missing.field_at(0), None);
    let unknown = Packet::new(0, 37, 0, ADV, &[15, 1, 42], None).inspect();
    assert_eq!(at(&unknown, 2).label, "Payload");
    let mut raw = AD.to_vec();
    raw[9] = 0x7e;
    raw[12] = 0xff;
    let malformed = Packet::new(0, 37, 0, ADV, &raw, None).inspect();
    check_bounds(&malformed);
    assert_eq!(at(&malformed, 10).label, "hex");
    assert_eq!(at(&malformed, 12).label, "ad_length");
    assert_eq!(field(&malformed, "error").range, None);
}

fn file(body: &[u8], captured: usize) -> Vec<u8> {
    let mut data = Vec::new();
    for word in [
        0xa1b2c3d4u32,
        0x40002,
        0,
        0,
        65535,
        256,
        1,
        0,
        captured as u32,
        body.len() as u32,
    ] {
        data.extend(word.to_le_bytes());
    }
    data.extend(&body[..captured]);
    data
}

#[test]
fn analytics_uses_rf_flags_even_when_snaplen_masks_decode_result() {
    use crate::analytics::{Scope, analyze};
    let mut body = vec![12, 200, 130, 5, 1, 2, 3, 4, 0x11, 0];
    body.extend(ADV.to_le_bytes());
    body.extend(AD);
    body.extend([1, 2, 3]);
    let mut packets = Vec::new();
    for flags in [4, 12, 0, 8] {
        body[9] = flags;
        pcap(&file(&body, 14), |p| packets.push(p)).unwrap();
    }
    assert!(packets.iter().all(|p| p.error == Some("length")));
    let a = analyze(packets.iter().enumerate(), &Scope::default());
    assert_eq!(a.time[0].errors, [0]);
    assert_eq!(a.time[0].ratio(), Some(0.5));
    assert_eq!(a.rssi[0].samples, 0);
}

#[test]
fn raw_pcap_compaction_snaplen_and_roundtrip() {
    let mut body = vec![12, 200, 130, 5, 1, 2, 3, 4, 0x13, 0x0c];
    body.extend(ADV.to_le_bytes());
    body.extend(AD);
    body.extend([1, 2, 3]);
    let mut packets = Vec::new();
    for n in 0..14 {
        assert!(pcap(&file(&body, n), |_| {}).is_err());
    }
    for n in 14..=body.len() {
        pcap(&file(&body, n), |mut p| {
            let json = serde_json::to_value(&p).unwrap();
            assert!(json.get("source").is_none());
            p.drop_ad_cache();
            assert_eq!(serde_json::to_value(p.decoded().as_ref()).unwrap(), json);
            let view = p.inspect();
            assert_eq!(view.bytes, &body[..n]);
            assert_eq!(view.pdu_offset, 14);
            check_bounds(&view);
            assert_eq!(at(&view, 8).bits, Some(1..2));
            assert_eq!(at(&view, 9).label, "CRC_checked");
            assert_eq!(at(&view, 10).value, "0x8E89BED6");
            if n < body.len() {
                assert_eq!(p.error, Some("length"));
                assert!(p.crc.is_none());
            } else {
                assert_eq!(at(&view, 28).label, "company_id");
                assert_eq!(at(&view, 32).range, Some(30..33));
            }
            packets.push(p);
        })
        .unwrap();
    }
    let mut broken = file(&body, body.len());
    broken.pop();
    assert!(pcap(&broken, |_| {}).is_err());
    for rssi in [127, 128] {
        body[1] = rssi;
        pcap(&file(&body, body.len()), |p| packets.push(p)).unwrap();
    }
    let path = std::env::temp_dir().join(format!(
        "inspect-{}-{}.pcap",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    assert_eq!(export(&path, &packets).unwrap(), packets.len());
    assert!(export(&path, &[]).is_err());
    let restored = load(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    assert_eq!(restored.len(), packets.len());
    for (a, b) in restored.iter().zip(&packets) {
        let mut expected = b.inspect().bytes;
        if matches!(b.rssi, 127 | i8::MIN) {
            assert_eq!(a.signal_dbm(), None);
            expected[8] &= !2;
        }
        assert_eq!(a.inspect().bytes, expected);
        assert_eq!(a.pdu, b.pdu);
        assert_eq!(a.crc, b.crc);
    }
}

#[test]
#[ignore = "requires WCH_EXAMPLES"]
fn official_packet_inspection() {
    for name in ["Connect", "Pair"] {
        let path =
            Path::new(&std::env::var("WCH_EXAMPLES").unwrap()).join(format!("BLE_{name}.blemn"));
        let mut packets = load(path).unwrap();
        let mut has_dle = false;
        for p in &mut packets {
            p.drop_ad_cache();
            let view = p.inspect();
            check_bounds(&view);
            assert_eq!(view.bytes, p.pdu);
            has_dle |= view.fields.iter().any(|f| f.label == "DLE");
        }
        assert!(has_dle);
    }
}
