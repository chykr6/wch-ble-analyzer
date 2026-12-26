//! Incremental legacy advertising observations. No packet bodies are retained.
use crate::{ADV, Packet};
use std::collections::{BTreeMap, VecDeque};

pub const DEVICE_LIMIT: usize = 4096;
pub const WINDOW: usize = 64;

#[derive(
    Debug, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct DeviceKey {
    pub mac: String,
    pub random: bool,
}

impl DeviceKey {
    pub(crate) fn observation(p: &Packet) -> Option<(&str, bool)> {
        if p.error.is_some()
            || !(37..=39).contains(&p.ch)
            || matches!(p.kind, "SCAN_REQ" | "CONNECT_IND")
        {
            return None;
        }
        Some((&p.mac, Self::random(p)?))
    }

    fn random(p: &Packet) -> Option<bool> {
        if p.aa != ADV || p.mac.is_empty() {
            return None;
        }
        // The advertiser is the receiver only for scan and connection requests.
        let mask = match p.kind {
            "SCAN_REQ" | "CONNECT_IND" if p.pdu.len() >= 14 => 0x80,
            "ADV_IND" | "ADV_DIRECT_IND" | "ADV_NONCONN_IND" | "ADV_SCAN_IND" | "SCAN_RSP" => 0x40,
            _ => return None,
        };
        Some(p.pdu.first()? & mask != 0)
    }

    pub fn from_packet(p: &Packet) -> Option<Self> {
        Some(Self {
            random: Self::random(p)?,
            mac: p.mac.clone(),
        })
    }

    pub fn matches(&self, p: &Packet) -> bool {
        self.mac == p.mac && Self::random(p) == Some(self.random)
    }
}

// Selected IDs from Nordic's Bluetooth Numbers Database, see docs/OVERVIEW-STATS.md.
fn vendor(id: u64) -> String {
    let brand = match id {
        6 => "Microsoft",
        76 => "Apple",
        89 => "Nordic",
        117 => "Samsung",
        224 | 398 => "Google",
        637 => "Huawei",
        911 => "Xiaomi",
        2007 => "Qinheng",
        _ => return format!("0x{id:04X}"),
    };
    brand.to_owned()
}

#[derive(Default)]
pub struct Overview {
    pub devices: BTreeMap<DeviceKey, DeviceStats>,
    /// Number of otherwise eligible packets skipped for untracked devices.
    pub skipped: usize,
}

impl Overview {
    pub fn push(&mut self, p: &Packet, index: usize) {
        let Some((mac, random)) = DeviceKey::observation(p) else {
            return;
        };
        let key = DeviceKey {
            mac: mac.to_owned(),
            random,
        };
        if self.devices.len() >= DEVICE_LIMIT && !self.devices.contains_key(&key) {
            self.skipped += 1;
            return;
        }
        self.devices.entry(key).or_default().observe(p, index);
    }
}

#[derive(Default)]
pub struct DeviceStats {
    pub name: String,
    pub vendor: String,
    pub n: usize,
    pub first_us: u64,
    pub last_us: u64,
    /// Index of the newest observation in the session packet store.
    pub latest: usize,
    pub counts: [usize; 3],
    pub rssi: Option<i8>,
    pub min: Option<i8>,
    pub max: Option<i8>,
    pub samples: usize,
    pub trend: VecDeque<i8>,
    sum: i64,
    name_us: u64,
    vendor_us: u64,
    // Sorted by time, one window per channel. Keep the PDU type to avoid mixing streams.
    times: [Vec<(u64, u8)>; 3],
}

impl DeviceStats {
    fn observe(&mut self, p: &Packet, index: usize) {
        if self.n == 0 || p.us < self.first_us {
            self.first_us = p.us;
        }
        self.n += 1;
        let ch = usize::from(p.ch - 37);
        self.counts[ch] += 1;
        if p.us >= self.last_us {
            self.last_us = p.us;
            self.latest = index;
            self.rssi = p.signal_dbm();
        }
        if !p.name.is_empty() && p.us >= self.name_us {
            self.name_us = p.us;
            self.name.clone_from(&p.name);
        }
        if p.us >= self.vendor_us
            && let Some(id) = p.fields["ad"]
                .as_array()
                .and_then(|ad| ad.iter().find_map(|item| item["company_id"].as_u64()))
        {
            self.vendor_us = p.us;
            self.vendor = vendor(id);
        }
        if let Some(value) = p.signal_dbm() {
            self.samples += 1;
            self.sum += i64::from(value);
            self.min = Some(self.min.unwrap_or(value).min(value));
            self.max = Some(self.max.unwrap_or(value).max(value));
            if self.trend.len() == WINDOW {
                self.trend.pop_front();
            }
            self.trend.push_back(value);
        }
        if p.kind != "SCAN_RSP" {
            let times = &mut self.times[ch];
            let observation = (p.us, p.pdu[0] & 15);
            if let Err(pos) = times.binary_search(&observation) {
                times.insert(pos, observation);
                if times.len() > WINDOW + 1 {
                    times.remove(0);
                }
            }
        }
    }

    pub fn mean(&self) -> Option<f64> {
        (self.samples > 0).then(|| self.sum as f64 / self.samples as f64)
    }

    /// Sample count, median gap and median absolute deviation, in microseconds.
    pub fn interval(&self, channel: u8) -> (usize, Option<f64>, Option<f64>) {
        let Some(times) = self.times.get(usize::from(channel.wrapping_sub(37))) else {
            return (0, None, None);
        };
        let mut last = [None; 16];
        let mut gaps = Vec::with_capacity(WINDOW);
        for &(us, kind) in times {
            if let Some(prev) = last[kind as usize].replace(us) {
                gaps.push(i128::from(us - prev));
            }
        }
        let (median, mad) = gap_stats(&mut gaps);
        (gaps.len(), median, mad)
    }
}

/// Keep half-microseconds exact even for differences near u64::MAX.
pub(crate) fn gap_stats(gaps: &mut [i128]) -> (Option<f64>, Option<f64>) {
    fn twice_median(values: &mut [i128]) -> i128 {
        let n = values.len();
        let (lower, center, _) = values.select_nth_unstable(n / 2);
        if n.is_multiple_of(2) {
            *center + lower.iter().max().unwrap()
        } else {
            *center * 2
        }
    }
    if gaps.is_empty() {
        return (None, None);
    }
    let center = twice_median(gaps);
    let mad = (gaps.len() > 1).then(|| {
        for gap in gaps.iter_mut() {
            *gap = (2 * *gap - center).abs();
        }
        twice_median(gaps) as f64 / 4.
    });
    (Some(center as f64 / 2.), mad)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(us: u64, ch: u8, rssi: i8, header: u8, id: u16) -> Packet {
        let [lo, hi] = id.to_le_bytes();
        Packet::new(
            us,
            ch,
            rssi,
            ADV,
            &[header, 13, lo, hi, 0, 0, 0, 0, 2, 9, b'A', 3, 255, 76, 0],
            None,
        )
    }

    #[test]
    fn observations_and_intervals_are_distinct() {
        let mut overview = Overview::default();
        assert!(overview.devices.is_empty());
        for (i, (us, ch, rssi, header)) in [
            (100, 37, -50, 0),
            (98, 38, -60, 0),
            (105, 39, -70, 0),
            (105, 39, -50, 0),
            (340, 37, 127, 0),
            (200, 37, -40, 0),
            (280, 37, -30, 4),
            (290, 37, -50, 2),
        ]
        .into_iter()
        .enumerate()
        {
            overview.push(&sample(us, ch, rssi, header, 1), i);
        }
        let s = overview.devices.values().next().unwrap();
        assert_eq!(s.n, 8);
        assert_eq!(s.counts, [5, 1, 2]);
        assert_eq!((s.first_us, s.last_us, s.latest), (98, 340, 4));
        assert_eq!((s.min, s.mean(), s.max), (Some(-70), Some(-50.), Some(-30)));
        assert_eq!(s.rssi, None);
        assert_eq!(s.samples, 7);
        assert_eq!(s.interval(37), (2, Some(120.), Some(20.)));
        assert_eq!(s.interval(38), (0, None, None));
        assert_eq!(s.interval(39), (0, None, None));
        assert_eq!(s.vendor, "Apple");
        assert_eq!(s.name, "A");
    }

    #[test]
    fn address_type_and_request_direction() {
        let mut overview = Overview::default();
        let random = sample(0, 37, 127, 0x40, 1);
        let key = DeviceKey::from_packet(&random).unwrap();
        let request = Packet::new(
            0,
            37,
            -60,
            ADV,
            &[0x83, 12, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0],
            None,
        );
        assert!(key.matches(&request));
        assert!(!key.matches(&sample(0, 37, -60, 0, 1)));
        let mut bad = sample(1, 37, -80, 0x40, 1);
        bad.error = Some("ad_length");
        for (i, p) in [
            random,
            sample(0, 37, -70, 0, 1),
            sample(0, 37, -70, 0x40, 2),
            request,
            bad,
        ]
        .iter()
        .enumerate()
        {
            overview.push(p, i)
        }
        assert_eq!(overview.devices.len(), 3);
        let s = &overview.devices[&key];
        assert_eq!(s.n, 1);
        assert_eq!((s.min, s.mean(), s.max), (None, None, None));
        assert!(s.trend.is_empty());
        assert_eq!(vendor(0xabcd), "0xABCD");
    }

    #[test]
    fn full_index_still_updates_existing_peers() {
        let mut overview = Overview::default();
        for i in 0..=DEVICE_LIMIT {
            overview.push(&sample(0, 37, -60, 0, i as u16), i)
        }
        assert_eq!(overview.devices.len(), DEVICE_LIMIT);
        assert_eq!(overview.skipped, 1);
        let key = DeviceKey::from_packet(&sample(0, 37, -60, 0, 0)).unwrap();
        overview.push(&sample(100, 37, -60, 0, 0), DEVICE_LIMIT + 1);
        assert_eq!(overview.devices[&key].interval(37), (1, Some(100.), None));
        for i in 1..=WINDOW + 2 {
            overview.push(&sample(100 + i as u64, 37, -50, 0, 0), DEVICE_LIMIT + 1 + i);
        }
        let s = &overview.devices[&key];
        assert_eq!(s.trend.len(), WINDOW);
        assert!(s.trend.iter().all(|&r| r == -50));
        assert_eq!(s.interval(37), (WINDOW, Some(1.), Some(0.)));
    }

    #[test]
    #[ignore = "requires WCH_EXAMPLES"]
    fn official_overview() {
        let dir = std::path::PathBuf::from(std::env::var_os("WCH_EXAMPLES").unwrap());
        for (name, expected) in [("Connect", 463), ("Pair", 1032)] {
            let packets = crate::load(dir.join(format!("BLE_{name}.blemn"))).unwrap();
            let mut overview = Overview::default();
            for (i, p) in packets.iter().enumerate() {
                overview.push(p, i);
            }
            assert_eq!(overview.skipped, 0);
            let mut total = 0;
            for (key, s) in &overview.devices {
                assert!(key.matches(&packets[s.latest]));
                assert_eq!(s.n, s.counts.iter().sum::<usize>());
                total += s.n;
            }
            assert_eq!(total, expected);
        }
    }
}
