use super::*;
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    io::{Seek, SeekFrom, Write},
    path::Path,
};
mod inspection;
#[cfg(test)]
mod pcap_tests;
pub mod session;
pub use inspection::{PacketField, PacketInspection};
pub const ADV: u32 = 0x8e89bed6;
fn u16le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}
fn addr(b: &[u8]) -> String {
    b[..6]
        .iter()
        .rev()
        .map(|v| format!("{v:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02X}")).collect()
}
// Keep the original DLT 256 metadata inline, without duplicating the PDU.
#[derive(Clone, Debug)]
struct PcapSource {
    header: [u8; 10],
    original_len: u32,
    partial_crc: [u8; 2],
    partial_len: u8,
}
impl PcapSource {
    fn tail<'a>(&'a self, packet: &'a Packet) -> &'a [u8] {
        match &packet.crc {
            Some(crc) => crc,
            None => &self.partial_crc[..self.partial_len as usize],
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Packet {
    pub us: u64,
    pub ch: u8,
    pub rssi: i8,
    #[serde(skip)]
    signal_valid: bool,
    #[serde(skip)]
    source: Option<PcapSource>,
    pub aa: u32,
    pub pdu: Vec<u8>,
    pub kind: &'static str,
    pub mac: String,
    pub name: String,
    pub handle: Option<u16>,
    pub error: Option<&'static str>,
    pub fields: Value,
    pub crc: Option<[u8; 3]>,
    pub checked: bool,
}
impl Packet {
    /// A snaplen cut may mask the decoder error, but preserves the RF check flags.
    pub fn crc_failed(&self) -> Option<bool> {
        if !self.checked || matches!(self.error, Some("radio" | "missing")) {
            return None;
        }
        Some(match &self.source {
            Some(source) => source.header[9] & 8 == 0,
            None => self.error == Some("crc"),
        })
    }

    /// Preserve the raw byte for JSON while respecting PCAP validity flags in statistics.
    pub fn signal_dbm(&self) -> Option<i8> {
        (self.signal_valid
            && !matches!(self.error, Some("radio" | "missing"))
            && self.rssi != 127
            && self.rssi != i8::MIN)
            .then_some(self.rssi)
    }

    pub fn new(
        us: u64,
        ch: u8,
        rssi: i8,
        aa: u32,
        pdu: &[u8],
        error: Option<&'static str>,
    ) -> Self {
        let mut p = Self {
            us,
            ch,
            rssi,
            signal_valid: true,
            source: None,
            aa,
            pdu: pdu.to_vec(),
            kind: "UNKNOWN",
            mac: String::new(),
            name: String::new(),
            handle: None,
            error,
            fields: json!({}),
            crc: None,
            checked: false,
        };
        if error.is_some() {
            p.kind = "ERROR";
            return p;
        }
        if pdu.len() < 2 || pdu[1] as usize + 2 != pdu.len() {
            p.error = Some("length");
            return p;
        }
        let b = &pdu[2..];
        if aa == ADV {
            let t = pdu[0] & 15;
            p.kind = [
                "ADV_IND",
                "ADV_DIRECT_IND",
                "ADV_NONCONN_IND",
                "SCAN_REQ",
                "SCAN_RSP",
                "CONNECT_IND",
                "ADV_SCAN_IND",
                "ADV_EXT_IND",
            ]
            .get(t as usize)
            .copied()
            .unwrap_or("ADV_OTHER");
            if t < 7 && b.len() >= 6 {
                p.mac = addr(b)
            }
            if matches!(t, 3 | 5) && b.len() >= 12 {
                p.fields["initiator"] = json!(p.mac);
                p.mac = addr(&b[6..])
            }
            if t == 5 && b.len() == 34 {
                p.fields["connection"] = json!({"aa":u32::from_le_bytes(b[12..16].try_into().unwrap()),"crc_init":hex(&b[16..19]),"ci_ms":u16le(&b[22..]) as f64*1.25,"latency":u16le(&b[24..]),"timeout_ms":u16le(&b[26..]) as u32*10,"map":hex(&b[28..33]),"hop":b[33]&31})
            }
            if matches!(t, 0 | 2 | 4 | 6) && b.len() >= 6 {
                p.decode_ad()
            }
        } else if pdu[0] & 3 == 3 && !b.is_empty() {
            p.kind = match b[0] {
                0 => "LL_CONNECTION_UPDATE_IND",
                1 => "LL_CHANNEL_MAP_IND",
                2 => "LL_TERMINATE_IND",
                3 => "LL_ENC_REQ",
                4 => "LL_ENC_RSP",
                5 => "LL_START_ENC_REQ",
                6 => "LL_START_ENC_RSP",
                8 => "LL_FEATURE_REQ",
                9 => "LL_FEATURE_RSP",
                12 => "LL_VERSION_IND",
                20 => "LL_LENGTH_REQ",
                21 => "LL_LENGTH_RSP",
                22 => "LL_PHY_REQ",
                23 => "LL_PHY_RSP",
                24 => "LL_PHY_UPDATE_IND",
                _ => "LL_CONTROL",
            };
            p.fields = json!({"opcode":b[0],"parameters":hex(&b[1..])});
            match b[0] {
                2 if b.len() >= 2 => p.fields["reason"] = json!(b[1]),
                20 | 21 if b.len() >= 9 => {
                    p.fields["dle"] = json!({"rx":u16le(&b[1..]),"tx":u16le(&b[5..])})
                }
                22..=24 if b.len() >= 3 => p.fields["phy"] = json!(&b[1..3]),
                _ => (),
            }
        } else if pdu[0] & 3 == 2 && b.len() >= 4 {
            let cid = u16le(&b[2..]);
            let data = &b[4..];
            p.kind = "L2CAP";
            p.fields = json!({"cid":cid,"length":u16le(b)});
            if !data.is_empty() && data.len() == u16le(b) as usize {
                let op = data[0];
                p.fields["opcode"] = json!(op);
                match cid {
                    4 => {
                        p.kind = match op {
                            1 => "ATT_ERROR_RSP",
                            2 => "ATT_EXCHANGE_MTU_REQ",
                            3 => "ATT_EXCHANGE_MTU_RSP",
                            8 => "ATT_READ_BY_TYPE_REQ",
                            9 => "ATT_READ_BY_TYPE_RSP",
                            10 => "ATT_READ_REQ",
                            11 => "ATT_READ_RSP",
                            16 => "ATT_READ_BY_GROUP_REQ",
                            17 => "ATT_READ_BY_GROUP_RSP",
                            18 => "ATT_WRITE_REQ",
                            19 => "ATT_WRITE_RSP",
                            27 => "ATT_NOTIFY",
                            29 => "ATT_INDICATE",
                            30 => "ATT_CONFIRM",
                            82 => "ATT_WRITE_CMD",
                            _ => "ATT",
                        };
                        if data.len() >= 3 {
                            match op {
                                2 | 3 => p.fields["mtu"] = json!(u16le(&data[1..])),
                                10 | 12 | 18 | 22 | 27 | 29 | 82 => {
                                    p.handle = Some(u16le(&data[1..]))
                                }
                                1 if data.len() >= 5 => {
                                    p.handle = Some(u16le(&data[2..]));
                                    p.fields["att_error"] = json!(data[4]);
                                    p.error = Some("att")
                                }
                                _ => (),
                            }
                        }
                    }
                    5 => p.kind = "L2CAP_SIGNAL",
                    6 => {
                        p.kind = match op {
                            1 => "SMP_PAIR_REQ",
                            2 => "SMP_PAIR_RSP",
                            3 => "SMP_CONFIRM",
                            4 => "SMP_RANDOM",
                            5 => "SMP_FAILED",
                            _ => "SMP",
                        }
                    }
                    _ => (),
                }
            }
        } else {
            p.kind = if b.is_empty() { "LL_EMPTY" } else { "LL_DATA" }
        }
        p
    }

    fn decode_ad(&mut self) {
        let mut ad = self.pdu.get(8..).unwrap_or_default();
        let mut items = vec![];
        while let Some(&n) = ad.first() {
            let n = n as usize;
            if n == 0 {
                break;
            }
            if n >= ad.len() {
                self.error.get_or_insert("ad_length");
                break;
            }
            let v = &ad[2..=n];
            let ty = ad[1];
            if matches!(ty, 8 | 9) {
                self.name = String::from_utf8_lossy(v).into_owned()
            }
            let mut item = json!({"type":ty,"hex":hex(v)});
            if ty == 255 && v.len() >= 2 {
                item["company_id"] = json!(u16le(v))
            }
            items.push(item);
            ad = &ad[n + 1..]
        }
        self.fields["ad"] = Value::Array(items);
    }

    /// Release the redundant AD JSON after indexing. Use decoded() before
    /// consuming fields or serializing a packet compacted by the GUI.
    pub fn drop_ad_cache(&mut self) {
        if self.fields["ad"].is_array() {
            self.fields = Value::Null;
        }
    }

    pub fn decoded(&self) -> Cow<'_, Packet> {
        if self.fields.is_null() {
            let mut packet = self.clone();
            packet.decode_ad();
            Cow::Owned(packet)
        } else {
            Cow::Borrowed(self)
        }
    }
}
pub fn load(path: impl AsRef<Path>) -> Result<Vec<Packet>> {
    let mut packets = Vec::new();
    load_into(path, |packet| packets.push(packet))?;
    Ok(packets)
}

/// Decode records directly into a staging store. Discard the store on error,
/// since complete records can precede a malformed one.
pub fn load_into(path: impl AsRef<Path>, sink: impl FnMut(Packet)) -> Result<()> {
    let a = std::fs::read(path)?;
    if a.starts_with(b"FILEHEAD...EX") {
        blemn(&a, sink)
    } else {
        pcap(&a, sink)
    }
}
fn blemn(a: &[u8], mut sink: impl FnMut(Packet)) -> Result<()> {
    blemn_into(a, |packet, _| {
        sink(packet);
        Ok(())
    })
}

fn blemn_into(a: &[u8], mut sink: impl FnMut(Packet, usize) -> Result<()>) -> Result<()> {
    ensure!(a.len() >= 17);
    let mut pos = 17 + u32::from_le_bytes(a[13..17].try_into()?) as usize;
    ensure!(pos <= a.len() && pos > 17);
    let meta: Value = serde_json::from_slice(a[17..pos].strip_suffix(&[0]).unwrap_or(&a[17..pos]))?;
    let mut addrs = BTreeMap::new();
    for row in meta["accessaddr"]
        .as_array()
        .context("missing accessaddr")?
    {
        let bytes: Vec<u8> = serde_json::from_value(row[1].clone())?;
        ensure!(bytes.len() >= 4);
        addrs.insert(
            row[0].as_u64().context("invalid AA index")?,
            u32::from_le_bytes(bytes[..4].try_into()?),
        );
    }
    let mut links = BTreeMap::new();
    while pos < a.len() {
        ensure!(a.len() - pos >= 2);
        let n = u16le(&a[pos..]) as usize;
        ensure!(n >= 17 && pos + n <= a.len(), "invalid record at {pos}");
        let r = &a[pos..pos + n];
        pos += n;
        let aa = *addrs.get(&(r[16] as u64)).context("AA index")?;
        let mut p = Packet::new(
            u64::from_le_bytes(r[4..12].try_into()?),
            r[3] & 63,
            r[15] as i8,
            aa,
            r.get(18..).unwrap_or_default(),
            match r[2] & 7 {
                2 => Some("missing"),
                5 => Some("radio"),
                _ if r.get(17) == Some(&0xfe) => Some("crc"),
                _ => None,
            },
        );
        if n >= 18 {
            p.checked = p.error == Some("crc");
            if aa != ADV {
                p.crc = Some(r[12..15].try_into()?);
            }
        }
        apply_link(&mut p, &mut links);
        sink(p, pos)?;
    }
    Ok(())
}
fn apply_link(p: &mut Packet, links: &mut BTreeMap<u32, String>) {
    if let Some(x) = p.fields["connection"]["aa"].as_u64() {
        links.insert(x as u32, p.mac.clone());
    }
    if let Some(mac) = links.get(&p.aa) {
        p.mac = mac.clone()
    }
}
fn rf(c: u8) -> Result<u8> {
    Ok(match c {
        37 => 0,
        38 => 12,
        39 => 39,
        0..=10 => c + 1,
        11..=36 => c + 2,
        _ => bail!("channel {c}"),
    })
}
fn crc24(data: &[u8]) -> [u8; 3] {
    let mut crc = 0xaaaaaau32;
    for &byte in data {
        for i in 0..8 {
            let bit = (crc as u8 ^ (byte >> i)) & 1;
            crc >>= 1;
            if bit != 0 {
                crc ^= 0xda6000
            }
        }
    }
    crc.to_le_bytes()[..3].try_into().unwrap()
}
pub fn export(path: impl AsRef<Path>, packets: &[Packet]) -> Result<usize> {
    export_refs(path, packets)
}

/// Write a filtered snapshot without cloning decoded packet bodies.
pub fn export_refs<'a>(
    path: impl AsRef<Path>,
    packets: impl IntoIterator<Item = &'a Packet>,
) -> Result<usize> {
    let mut w = std::io::BufWriter::new(std::fs::File::create_new(path)?);
    const SNAPLEN: u32 = 65535;
    let mut snaplen = SNAPLEN;
    for v in [0xa1b2c3d4u32, 0x00040002, 0, 0, SNAPLEN, 256] {
        w.write_all(&v.to_le_bytes())?
    }
    let mut count = 0;
    for p in packets {
        if matches!(p.error, Some("radio" | "missing")) || (p.source.is_none() && p.pdu.len() < 2) {
            continue;
        }
        let aa = p.aa.to_le_bytes();
        // A snaplen cut may end inside the PDU or CRC. Preserve the original
        // length and captured suffix instead of synthesizing missing bytes.
        let generated;
        let (mut header, tail) = if let Some(source) = &p.source {
            (source.header, source.tail(p))
        } else {
            let mut header = [0; 10];
            header[2] = 128;
            header[4..8].copy_from_slice(&aa);
            header[8] = 0x11;
            header[9] = if p.error == Some("crc") {
                4
            } else if p.checked {
                12
            } else {
                0
            };
            generated = p.crc.unwrap_or_else(|| crc24(&p.pdu));
            (header, generated.as_slice())
        };
        header[0] = rf(p.ch)?;
        header[1] = p.rssi as u8;
        header[8] = (header[8] & !2) | if p.signal_dbm().is_some() { 2 } else { 0 };
        let n = u32::try_from(14 + p.pdu.len() + tail.len())?;
        snaplen = snaplen.max(n);
        let original = p.source.as_ref().map_or(n, |s| n.max(s.original_len));
        for v in [
            (p.us / 1000000).try_into()?,
            (p.us % 1000000) as u32,
            n,
            original,
        ] {
            w.write_all(&v.to_le_bytes())?
        }
        w.write_all(&header)?;
        w.write_all(&aa)?;
        w.write_all(&p.pdu)?;
        w.write_all(tail)?;
        count += 1
    }
    // A malformed PDU can still be valuable evidence. Keep the usual header
    // byte-for-byte unless a captured record exceeds its declared maximum.
    if snaplen > SNAPLEN {
        w.seek(SeekFrom::Start(16))?;
        w.write_all(&snaplen.to_le_bytes())?;
    }
    w.flush()?;
    Ok(count)
}
fn pcap(a: &[u8], mut sink: impl FnMut(Packet)) -> Result<()> {
    pcap_into(a, usize::MAX, |packet, _| {
        sink(packet);
        Ok(())
    })
}

fn pcap_into(
    a: &[u8],
    max_frame: usize,
    mut sink: impl FnMut(Packet, usize) -> Result<()>,
) -> Result<()> {
    ensure!(a.len() >= 24, "short file");
    let magic = u32::from_le_bytes(a[..4].try_into()?);
    let big = matches!(magic, 0xd4c3b2a1 | 0x4d3cb2a1);
    let word = |i: usize| {
        let b = a[i..i + 4].try_into().unwrap();
        if big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    };
    ensure!(
        matches!(word(0), 0xa1b2c3d4 | 0xa1b23c4d) && word(20) == 256,
        "expected classic pcap DLT 256"
    );
    let version = if big { 0x00020004 } else { 0x00040002 };
    ensure!(word(4) == version, "expected pcap version 2.4");
    let snaplen = word(16) as usize;
    ensure!(snaplen != 0, "invalid pcap snaplen");
    let units_per_us = if word(0) == 0xa1b2c3d4 { 1 } else { 1000 };
    let mut pos = 24;
    let mut links = BTreeMap::new();
    while pos < a.len() {
        ensure!(a.len() - pos >= 16);
        let fraction = word(pos + 4);
        ensure!(
            fraction < units_per_us * 1_000_000,
            "invalid pcap timestamp"
        );
        let us = u64::from(word(pos)) * 1_000_000 + u64::from(fraction / units_per_us);
        let n = word(pos + 8) as usize;
        let original_len = word(pos + 12);
        pos += 16;
        ensure!(n <= a.len() - pos, "truncated packet");
        ensure!(n <= snaplen, "captured length exceeds pcap snaplen");
        ensure!(n <= max_frame, "oversized packet");
        let r = &a[pos..pos + n];
        pos += n;
        let mut p = pcap_packet(us, original_len, r)?;
        apply_link(&mut p, &mut links);
        sink(p, pos)?;
    }
    Ok(())
}
fn pcap_packet(us: u64, original_len: u32, r: &[u8]) -> Result<Packet> {
    let n = r.len();
    ensure!(
        n >= 14 && n.max(original_len as usize) >= 19,
        "truncated packet"
    );
    let truncated = (original_len as usize) > n;
    let ch = match r[0] {
        0 => 37,
        12 => 38,
        39 => 39,
        1..=11 => r[0] - 1,
        13..=38 => r[0] - 2,
        _ => bail!("invalid RF channel"),
    };
    let f = u16le(&r[8..]);
    let end = n.min(n.max(original_len as usize) - 3);
    let mut source = PcapSource {
        header: r[..10].try_into()?,
        original_len,
        partial_crc: [0; 2],
        partial_len: 0,
    };
    if truncated {
        source.partial_len = (n - end) as u8;
        source.partial_crc[..n - end].copy_from_slice(&r[end..]);
    }
    let mut p = Packet::new(
        us,
        ch,
        r[1] as i8,
        u32::from_le_bytes(r[10..14].try_into()?),
        &r[14..end],
        (f & 0xc00 == 0x400).then_some("crc"),
    );
    if truncated {
        p.error = Some("length");
    } else {
        p.crc = Some(r[end..].try_into()?);
    }
    p.source = Some(source);
    p.checked = f & 0x400 != 0;
    p.signal_valid = f & 2 != 0;
    Ok(p)
}

pub fn advertisers(p: &[Packet]) -> Value {
    let mut map = BTreeMap::<_, Vec<&Packet>>::new();
    for x in p {
        if !x.mac.is_empty()
            && x.aa == ADV
            && x.error.is_none()
            && x.kind != "SCAN_REQ"
            && x.kind != "CONNECT_IND"
        {
            map.entry(&x.mac).or_default().push(x)
        }
    }
    Value::Array(map.into_iter().map(|(mac,v)|{
 let mut gaps:Vec<_>=v.iter().filter(|x|x.ch==v[0].ch&&x.kind==v[0].kind).map(|x|x.us).collect();
 gaps.sort_unstable();let mut gaps:Vec<_>=gaps.windows(2).map(|w|w[1]-w[0]).collect();gaps.sort_unstable();
 json!({"mac":mac,"name":v.iter().find(|x|!x.name.is_empty()).map(|x|&x.name),"rssi":v.last().unwrap().rssi,"packets":v.len(),"median_gap_us":gaps.get(gaps.len()/2),"ad":v[0].fields["ad"]})
 }).collect())
}
pub fn summary(p: &[Packet]) -> Value {
    let mut counts = BTreeMap::new();
    let mut errors = BTreeMap::new();
    let mut events = vec![];
    let mut connect = None;
    let mut delay = None;
    let mut reasons = vec![];
    let mut mtu_requests = BTreeMap::new();
    let mut negotiated_mtu = None;
    let mut last_phy = None;
    let mut last_dle = None;
    let mut channels = BTreeMap::new();
    let mut min_rssi = i8::MAX;
    let mut max_rssi = i8::MIN;
    let mut checked = 0usize;
    let mut crc_errors = 0usize;
    for x in p {
        *channels.entry(x.ch).or_insert(0usize) += 1;
        if let Some(dbm) = x.signal_dbm() {
            min_rssi = min_rssi.min(dbm);
            max_rssi = max_rssi.max(dbm);
        }
        if let Some(failed) = x.crc_failed() {
            checked += 1;
            crc_errors += usize::from(failed);
        }
        match x.kind {
            "LL_TERMINATE_IND" if reasons.len() < 16 => {
                reasons.push(json!({"us":x.us,"reason":x.fields["reason"]}))
            }
            "LL_PHY_UPDATE_IND" => last_phy = Some(&x.fields["phy"]),
            "LL_LENGTH_RSP" => last_dle = Some(&x.fields["dle"]),
            "ATT_EXCHANGE_MTU_REQ" => {
                if let Some(n) = x.fields["mtu"].as_u64() {
                    mtu_requests.insert(x.aa, n);
                }
            }
            "ATT_EXCHANGE_MTU_RSP" => {
                if let (Some(req), Some(rsp)) =
                    (mtu_requests.remove(&x.aa), x.fields["mtu"].as_u64())
                {
                    negotiated_mtu = Some(req.min(rsp))
                }
            }
            _ => (),
        }
        *counts.entry(x.kind).or_insert(0usize) += 1;
        if let Some(e) = x.error {
            *errors.entry(e).or_insert(0usize) += 1
        }
        if let Some(aa) = x.fields["connection"]["aa"].as_u64() {
            connect = Some((aa as u32, x.us))
        }
        if let Some((aa, t)) = connect
            && x.aa == aa
            && x.error.is_none()
        {
            delay = x.us.checked_sub(t);
            connect = None
        }
        if events.len() < 48
            && (x.kind == "CONNECT_IND"
                || x.kind.starts_with("ATT")
                || x.kind.starts_with("LL_") && !matches!(x.kind, "LL_EMPTY" | "LL_DATA")
                || x.kind.starts_with("SMP"))
        {
            events.push(json!({"us":x.us,"kind":x.kind,"fields":x.fields,"handle":x.handle}))
        }
    }
    json!({
        "packets":p.len(),"types":counts,"channels":channels,"errors":errors,
        "rssi_range_dbm":(min_rssi<=max_rssi).then_some([min_rssi,max_rssi]),
        "crc_checked":checked,
        "crc_error_rate":(checked>0).then(||crc_errors as f64/checked as f64),
        "first_data_delay_us":delay,"mtu":negotiated_mtu,"last_phy_update":last_phy,
        "last_length_response":last_dle,"terminations":reasons,"events":events,
        "start_us":p.iter().map(|x|x.us).min(),"end_us":p.iter().map(|x|x.us).max()
    })
}
#[test]
#[ignore = "requires WCH_EXAMPLES"]
fn official() {
    for (name, n) in [("Connect", 2574), ("Pair", 4548)] {
        let p = load(
            Path::new(&std::env::var("WCH_EXAMPLES").unwrap()).join(format!("BLE_{name}.blemn")),
        )
        .unwrap();
        assert_eq!(p.len(), n);
        let v = summary(&p);
        assert_eq!(v["types"]["LL_LENGTH_RSP"], 1);
        if name == "Pair" {
            assert_eq!(v["mtu"], 200);
            assert_eq!(v["types"]["SMP_PAIR_REQ"], 1);
        }
        assert_eq!(v["errors"]["missing"], if name == "Pair" { 55 } else { 22 });
        assert!(p.iter().any(|x| x.kind == "CONNECT_IND"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ads_and_manufacturer() {
        let p = Packet::new(
            10,
            37,
            -40,
            ADV,
            &[0, 14, 1, 2, 3, 4, 5, 6, 3, 9, 65, 66, 3, 255, 0x34, 0x12],
            None,
        );
        assert_eq!(p.mac, "06:05:04:03:02:01");
        assert_eq!(p.name, "AB");
        assert_eq!(p.fields["ad"][1]["company_id"], 4660);
        assert_eq!(
            Packet::new(0, 38, -70, ADV, &[0, 7, 1, 2, 3, 4, 5, 6, 9], None).error,
            Some("ad_length")
        )
    }
    #[test]
    fn pcap_roundtrip() {
        let file = std::env::temp_dir().join(format!(
            "wch-test-{}-{}.pcap",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut v: Vec<_> = (0..40)
            .map(|ch| {
                Packet::new(
                    1234567,
                    ch,
                    -68,
                    0x12345678,
                    &[2, 7, 3, 0, 4, 0, 10, 5, 0],
                    None,
                )
            })
            .collect();
        for p in &mut v {
            p.crc = Some([1, 2, 3]);
            p.checked = true;
        }
        v[0].error = Some("crc");
        v[1].signal_valid = false;
        assert_eq!(export(&file, &v).unwrap(), 40);
        let p = load(&file).unwrap();
        std::fs::remove_file(file).unwrap();
        assert_eq!(p[1].signal_dbm(), None);
        assert_eq!(p[1].rssi, -68);
        assert_eq!(p[2].signal_dbm(), Some(-68));
        assert!(json!(p[1]).get("signal_valid").is_none());
        assert_eq!(p[38].handle, Some(5));
        assert_eq!(p[39].us, 1234567);
        assert_eq!(summary(&p)["crc_error_rate"], 0.025);
        assert!(p.iter().enumerate().all(|(i, x)| i == x.ch as usize));
    }
    #[test]
    fn short_files() {
        for n in 0..50 {
            let a = vec![0; n];
            assert!(pcap(&a, |_| {}).is_err());
            assert!(blemn(&a, |_| {}).is_err())
        }
    }
}
