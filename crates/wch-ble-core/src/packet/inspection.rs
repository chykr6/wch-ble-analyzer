//! A transient protocol tree over one selected packet. No per-session tree cache.

use super::{ADV, Packet, Value, addr, hex, u16le};
use std::{cmp::Reverse, ops::Range};

#[cfg(test)]
mod tests;

#[derive(Debug, Clone)]
pub struct PacketField {
    /// Index of the enclosing field in pre-order.
    pub parent: Option<usize>,
    pub label: &'static str,
    pub value: String,
    /// Half-open offsets in PacketInspection::bytes. None for metadata outside
    /// that byte stream, missing bytes and values inferred across packets.
    pub range: Option<Range<usize>>,
    /// Half-open bit numbers in a single octet, least significant bit first.
    pub bits: Option<Range<u8>>,
    depth: usize,
}

#[derive(Debug, Clone, Default)]
pub struct PacketInspection {
    /// DLT 256 record body, or just the LL PDU for live and Blemn inputs.
    pub bytes: Vec<u8>,
    pub pdu_offset: usize,
    pub fields: Vec<PacketField>,
}

impl Packet {
    pub fn inspect(&self) -> PacketInspection {
        let packet = self.decoded();
        let mut view = PacketInspection::default();
        if let Some(source) = &packet.source {
            view.pseudo_header(&source.header, &packet);
            view.bytes.extend(packet.aa.to_le_bytes());
        } else {
            view.add(None, "CH", packet.ch, None);
            view.add(None, "RSSI", signal(&packet), None);
        }
        view.pdu_offset = view.bytes.len();
        view.add(
            None,
            "Access Address",
            format!("0x{:08X}", packet.aa),
            packet.source.as_ref().map(|_| 10..14),
        );
        if let Some(error) = packet.error {
            view.add(None, "error", error, None);
        }
        if packet.aa != ADV && !packet.mac.is_empty() {
            view.add(None, "MAC", &packet.mac, None);
        }
        view.pdu(&packet);
        if let Some(source) = &packet.source {
            let start = view.bytes.len();
            let crc = source.tail(&packet);
            view.bytes.extend_from_slice(crc);
            view.add(
                None,
                "CRC",
                if crc.is_empty() {
                    "—".into()
                } else {
                    hex(crc)
                },
                Some(start..view.bytes.len()),
            );
        } else if let Some(crc) = packet.crc {
            // Blemn stores a vendor checksum outside the PDU.
            view.add(None, "Blemn[12..15]", hex(&crc), None);
        }
        view
    }
}

fn signal(p: &Packet) -> String {
    p.signal_dbm()
        .map_or_else(|| "—".into(), |s| format!("{s} dBm"))
}

impl PacketInspection {
    /// Prefer nested fields, then the shortest span. Shared header bits
    /// resolve to the narrowest field, with ties in declaration order.
    pub fn field_at(&self, offset: usize) -> Option<usize> {
        self.bytes.get(offset)?;
        self.fields
            .iter()
            .enumerate()
            .filter_map(|(i, f)| {
                let range = f.range.as_ref()?;
                range.contains(&offset).then(|| {
                    (
                        Reverse(f.depth),
                        range.len(),
                        f.bits.as_ref().map_or(8, Range::len),
                        i,
                    )
                })
            })
            .min()
            .map(|(_, _, _, i)| i)
    }

    fn add(
        &mut self,
        parent: Option<usize>,
        label: &'static str,
        value: impl ToString,
        range: Option<Range<usize>>,
    ) -> usize {
        let index = self.fields.len();
        self.fields.push(PacketField {
            parent,
            label,
            value: value.to_string(),
            range: range.filter(|r| !r.is_empty() && r.end <= self.bytes.len()),
            bits: None,
            depth: parent.map_or(0, |id| self.fields[id].depth + 1),
        });
        index
    }

    fn child(
        &mut self,
        parent: usize,
        label: &'static str,
        value: impl ToString,
        range: Range<usize>,
    ) -> usize {
        self.add(Some(parent), label, value, Some(range))
    }

    fn bits(&mut self, parent: usize, label: &'static str, offset: usize, bits: Range<u8>) {
        let Some(byte) = self.bytes.get(offset) else {
            return;
        };
        let value = (byte >> bits.start) & (u8::MAX >> (8 - bits.len()));
        let id = self.child(parent, label, value, offset..offset + 1);
        self.fields[id].bits = Some(bits);
    }

    fn pseudo_header(&mut self, header: &[u8; 10], packet: &Packet) {
        self.bytes.extend(header);
        let id = self.add(None, "DLT 256", "10 B", Some(0..10));
        self.child(id, "RF", header[0], 0..1);
        self.child(id, "CH", packet.ch, 0..1);
        self.child(id, "RSSI", signal(packet), 1..2);
        self.child(id, "noise", header[2] as i8, 2..3);
        self.child(id, "AA offenses", header[3], 3..4);
        let aa = u32::from_le_bytes(header[4..8].try_into().unwrap());
        self.child(id, "reference AA", format!("0x{aa:08X}"), 4..8);
        let flags = self.child(id, "flags", format!("0x{:04X}", u16le(&header[8..])), 8..10);
        self.bits(flags, "RSSI_valid", 8, 1..2);
        self.bits(flags, "CRC_checked", 9, 2..3);
        self.bits(flags, "CRC_valid", 9, 3..4);
    }

    fn pdu(&mut self, packet: &Packet) {
        let start = self.pdu_offset;
        let pdu = &packet.pdu;
        self.bytes.extend(pdu);
        let end = self.bytes.len();
        let id = self.add(None, "PDU", packet.kind, Some(start..end));
        let Some(&first) = pdu.first() else { return };
        let header = self.child(
            id,
            "LL Header",
            format!("0x{first:02X}"),
            start..(start + 2).min(end),
        );
        if packet.aa == ADV {
            self.bits(header, "PDU Type", start, 0..4);
            if first & 15 < 7 {
                self.bits(header, "TxAdd", start, 6..7);
            }
            if matches!(first & 15, 1 | 3 | 5) {
                self.bits(header, "RxAdd", start, 7..8);
            }
        } else {
            self.bits(header, "LLID", start, 0..2);
            self.bits(header, "NESN", start, 2..3);
            self.bits(header, "SN", start, 3..4);
            self.bits(header, "MD", start, 4..5);
        }
        let Some(&length) = pdu.get(1) else { return };
        self.child(header, "Length", length, start + 1..start + 2);
        if pdu.len() <= 2 {
            return;
        }
        let payload = self.child(
            id,
            "Payload",
            format!("{} B", pdu.len() - 2),
            start + 2..end,
        );
        if packet.aa == ADV {
            self.advertising(payload, packet);
        } else if packet.fields.get("cid").is_some() {
            self.l2cap(payload, packet);
        } else if packet.fields.get("opcode").is_some() {
            self.control(payload, packet);
        }
    }

    fn decoded(&mut self, parent: usize, object: &Value, label: &'static str, range: Range<usize>) {
        if let Some(value) = object.get(label) {
            let value = value
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| value.to_string());
            self.child(parent, label, value, range);
        }
    }

    fn advertising(&mut self, parent: usize, p: &Packet) {
        let start = self.pdu_offset + 2;
        if p.mac.is_empty() {
            return;
        }
        let mut mac = start;
        if p.fields.get("initiator").is_some() {
            self.decoded(parent, &p.fields, "initiator", start..start + 6);
            mac += 6;
        } else if matches!(p.kind, "SCAN_REQ" | "CONNECT_IND") {
            // A short request can contain the sender but no advertiser.
            let sender = if p.kind == "SCAN_REQ" {
                "ScanA"
            } else {
                "InitA"
            };
            self.child(parent, sender, &p.mac, start..start + 6);
            return;
        }
        self.child(parent, "AdvA", &p.mac, mac..mac + 6);
        if p.kind == "ADV_DIRECT_IND"
            && let Some(target) = p.pdu.get(8..14)
        {
            self.child(parent, "TargetA", addr(target), start + 6..start + 12);
        }
        if let Some(connection) = p.fields.get("connection") {
            let id = self.child(parent, "CONNECT_IND", "LLData", start + 12..start + 34);
            for (name, range) in [
                ("aa", 12..16),
                ("crc_init", 16..19),
                ("ci_ms", 22..24),
                ("latency", 24..26),
                ("timeout_ms", 26..28),
                ("map", 28..33),
            ] {
                self.decoded(id, connection, name, start + range.start..start + range.end);
            }
            self.bits(id, "hop", start + 33, 0..5);
        }
        let Some(items) = p.fields["ad"].as_array() else {
            return;
        };
        let mut offset = start + 6;
        for item in items {
            let Some(&len) = self.bytes.get(offset) else {
                break;
            };
            let end = offset + 1 + usize::from(len);
            if len == 0 || end > self.bytes.len() {
                break;
            }
            let ty = self.bytes[offset + 1];
            let id = self.child(parent, "AD", format!("0x{ty:02X}"), offset..end);
            self.child(id, "Length", len, offset..offset + 1);
            self.decoded(id, item, "type", offset + 1..offset + 2);
            let data = offset + 2;
            if matches!(ty, 8 | 9) {
                self.child(
                    id,
                    "Local Name",
                    String::from_utf8_lossy(&self.bytes[data..end]).into_owned(),
                    data..end,
                );
            }
            self.decoded(id, item, "company_id", data..data + 2);
            self.decoded(id, item, "hex", data..end);
            offset = end;
        }
        if p.error == Some("ad_length")
            && let Some(&len) = self.bytes.get(offset)
        {
            self.child(parent, "ad_length", len, offset..offset + 1);
        }
    }

    fn control(&mut self, parent: usize, p: &Packet) {
        let start = self.pdu_offset + 2;
        let end = self.bytes.len();
        let id = self.child(parent, "LL Control", p.kind, start..end);
        self.decoded(id, &p.fields, "opcode", start..start + 1);
        self.decoded(id, &p.fields, "reason", start + 1..start + 2);
        if let Some(dle) = p.fields.get("dle") {
            let group = self.child(id, "DLE", "octets", start + 1..start + 9);
            self.decoded(group, dle, "rx", start + 1..start + 3);
            self.decoded(group, dle, "tx", start + 5..start + 7);
        }
        self.decoded(id, &p.fields, "phy", start + 1..start + 3);
        self.decoded(id, &p.fields, "parameters", start + 1..end);
    }

    fn l2cap(&mut self, parent: usize, p: &Packet) {
        let start = self.pdu_offset + 2;
        let end = self.bytes.len();
        let id = self.child(parent, "L2CAP", format!("{} B", end - start), start..end);
        self.decoded(id, &p.fields, "length", start..start + 2);
        self.decoded(id, &p.fields, "cid", start + 2..start + 4);
        let Some(op) = p.fields["opcode"].as_u64() else {
            return;
        };
        let data = start + 4;
        let protocol = match p.fields["cid"].as_u64() {
            Some(4) => "ATT",
            Some(6) => "SMP",
            _ => "L2CAP SDU",
        };
        let inner = self.child(id, protocol, p.kind, data..end);
        self.child(inner, "opcode", op, data..data + 1);
        self.decoded(inner, &p.fields, "mtu", data + 1..data + 3);
        if let Some(handle) = p.handle {
            let at = data + if op == 1 { 2 } else { 1 };
            self.child(inner, "handle", format!("0x{handle:04X}"), at..at + 2);
        }
        self.decoded(inner, &p.fields, "att_error", data + 4..data + 5);
    }
}
