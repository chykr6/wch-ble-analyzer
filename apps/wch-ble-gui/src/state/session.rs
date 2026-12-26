use super::packet_store::{PacketStore, Snapshot};
use crate::app::Analyzer;
use gpui_kit::Context;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Weak};
use wch_ble_core::{DeviceKey, Overview, Packet};
mod persist;
pub(super) use persist::CaptureState;

pub(crate) fn accepts(p: &Packet, q: &str, key: Option<&DeviceKey>) -> bool {
    key.is_none_or(|k| k.matches(p)) && matches(p, q)
}

fn matches(p: &Packet, q: &str) -> bool {
    q.split_whitespace().all(|s| match s {
        "CRC" => p.error == Some("crc") || p.crc_failed() == Some(true),
        "ERROR" => p.error.is_some(),
        "L2CAP" => !p.fields["cid"].is_null(),
        "GATT" => p.kind.starts_with("ATT"),
        _ if s.starts_with("CH=") => s[3..].parse() == Ok(p.ch),
        _ if s.starts_with("MAC=") => p.mac.contains(&s[4..]),
        _ if s.starts_with("PDU=") => p.kind == &s[4..],
        _ => p.kind.contains(s) || p.mac.contains(s) || p.name.to_uppercase().contains(s),
    })
}

#[derive(Default)]
pub(crate) struct Peer {
    pub(crate) name: String,
    pub(crate) rssi: Option<i8>,
    pub(crate) n: usize,
}

// IDs are append-only store offsets, never positions in the filtered list.
#[derive(Default)]
pub(crate) struct Session {
    pub(crate) edit_revision: u64,
    pub(crate) devices: Overview,
    pub(crate) device: Option<DeviceKey>,
    pub(crate) condition: Option<DeviceKey>,
    pub(crate) packets: PacketStore,
    projection: Option<Projection>,
    rows: Vec<usize>,
    pause_at: Option<usize>,
    pub(crate) selected: Option<usize>,
    preferred: Option<usize>,
    pub(crate) bookmarks: Arc<BTreeSet<usize>>,
    pub(crate) reference: Option<usize>,
    pub(crate) peers: BTreeMap<String, Peer>,
    pub(crate) query: String,
    pub(crate) history: Vec<String>,
    pub(crate) counts: [usize; 3],
    pub(crate) errors: usize,
    filter_revision: u64,
    scanning: Option<Arc<()>>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Projection {
    #[serde(with = "persist::ids")]
    ids: Arc<Vec<usize>>,
    boundary: usize,
    selected: Option<usize>,
    preferred: Option<usize>,
}

impl Session {
    // Only counts, one-based packet numbers and flags leave the GUI.
    pub(crate) fn diagnostic_view(&self) -> wch_ble_core::diagnostics::View {
        wch_ble_core::diagnostics::View {
            counts: self.counts,
            stored: self.packets.len(),
            rows: self.rows().len(),
            selected: self.selected.map(|id| id + 1),
            paused: self.paused(),
            pause_cutoff: self.pause_at,
            query_empty: self.query.is_empty(),
            device_filter: self.condition.is_some(),
            filter_revision: self.filter_revision,
            filtering: self.scanning.is_some(),
            snapshot: self.projected(),
            ..Default::default()
        }
    }

    pub(crate) fn projected(&self) -> bool {
        self.projection.is_some()
    }

    pub(crate) fn project(&mut self, ids: Vec<usize>, boundary: usize) {
        self.unproject();
        self.projection = Some(Projection {
            selected: self.selected,
            preferred: self.preferred,
            ids: Arc::new(ids),
            boundary,
        });
        self.selected = self.rows().first().copied();
    }
    pub(crate) fn unproject(&mut self) {
        if let Some(p) = self.projection.take() {
            self.selected = p.selected;
            self.preferred = p.preferred;
            self.restore_selection();
        }
    }
    pub(crate) fn with_query(query: String) -> Self {
        Self {
            query,
            ..Self::default()
        }
    }

    pub(crate) fn visible_len(&self) -> usize {
        self.pause_at.unwrap_or(self.packets.len())
    }

    // Keep filtering the hidden suffix so resume never has to rescan it.
    pub(crate) fn rows(&self) -> &[usize] {
        if let Some(p) = &self.projection {
            return &p.ids;
        }
        match self.pause_at {
            Some(end) => &self.rows[..self.rows.partition_point(|&id| id < end)],
            None => &self.rows,
        }
    }

    pub(crate) fn pause(&mut self) {
        self.pause_at.get_or_insert(self.packets.len());
    }

    pub(crate) fn resume(&mut self) {
        self.pause_at = None;
        self.restore_selection();
    }

    pub(crate) fn paused(&self) -> bool {
        self.pause_at.is_some()
    }

    pub(crate) fn pending(&self) -> usize {
        self.packets.len() - self.visible_len()
    }

    pub(crate) fn export_boundary(&self) -> usize {
        self.projection
            .as_ref()
            .map_or_else(|| self.visible_len(), |p| p.boundary)
    }
    pub(crate) fn snapshot(&self) -> Snapshot {
        self.packets.snapshot(self.rows(), self.export_boundary())
    }

    pub(crate) fn push(&mut self, mut p: Packet) {
        if (37..=39).contains(&p.ch) {
            self.counts[(p.ch - 37) as usize] += 1
        }
        if p.error.is_some() {
            self.errors += 1
        }
        if !p.mac.is_empty() && p.error.is_none() {
            let peer = self.peers.entry(p.mac.clone()).or_default();
            peer.n += 1;
            peer.rssi = p.signal_dbm();
            if !p.name.is_empty() {
                peer.name = p.name.clone()
            }
        }
        let i = self.packets.len();
        self.devices.push(&p, i);

        if self.scanning.is_none() && accepts(&p, &self.query, self.condition.as_ref()) {
            self.rows.push(i);
            if !self.paused() && !self.projected() {
                self.selected.get_or_insert(i);
            }
        }
        p.drop_ad_cache();
        self.packets.push(p);
    }

    pub(crate) fn toggle_bookmark(&mut self) {
        if let Some(id) = self.selected {
            let marks = Arc::make_mut(&mut self.bookmarks);
            if !marks.remove(&id) {
                marks.insert(id);
            }
            self.edit_revision = self.edit_revision.wrapping_add(1);
        }
    }

    pub(crate) fn next_bookmark(&mut self) -> Option<usize> {
        let start = self.selected? + 1;
        let rows = self.rows();
        let pos = self
            .bookmarks
            .range(start..)
            .chain(self.bookmarks.range(..start))
            .find_map(|id| rows.binary_search(id).ok())?;
        self.select(rows[pos]);
        Some(pos)
    }

    pub(crate) fn toggle_reference(&mut self) {
        if let Some(id) = self.selected {
            self.reference = (self.reference != Some(id)).then_some(id);
            self.edit_revision = self.edit_revision.wrapping_add(1);
        }
    }

    pub(crate) fn packet_time_us(&self, id: usize) -> i128 {
        i128::from(self.packets[id].us) - i128::from(self.packets[0].us)
    }

    pub(crate) fn delta_us(&self) -> Option<i128> {
        Some(self.packet_time_us(self.selected?) - self.packet_time_us(self.reference?))
    }

    pub(crate) fn remember_filter(&mut self) {
        if !self.query.is_empty() {
            self.history.retain(|q| q != &self.query);
            self.history.insert(0, self.query.clone());
            self.history.truncate(16);
        }
    }

    pub(crate) fn toggled_error_query(&self) -> String {
        let mut parts: Vec<_> = self.query.split_whitespace().collect();
        if parts.contains(&"ERROR") {
            parts.retain(|x| *x != "ERROR");
        } else {
            parts.push("ERROR");
        }
        parts.join(" ")
    }

    #[cfg(test)]
    pub(crate) fn refilter(&mut self, query: String) -> usize {
        let mut scan = self.begin_filter(query);
        scan.extend(&self.packets);
        self.finish_filter(scan).unwrap()
    }

    pub(crate) fn set_condition(&mut self, key: Option<DeviceKey>) -> bool {
        if self.condition == key {
            return false;
        }
        self.condition = key;
        self.edit_revision = self.edit_revision.wrapping_add(1);
        true
    }

    fn begin_filter(&mut self, query: String) -> Scan {
        // Count scans separately from edits to bookmarks and references.
        self.filter_revision = self.filter_revision.wrapping_add(1);
        if self.query != query {
            self.edit_revision = self.edit_revision.wrapping_add(1);
        }
        self.query = query.clone();
        let owner = self.scanning.insert(Arc::new(()));
        Scan {
            owner: Arc::downgrade(owner),
            query,
            key: self.condition.clone(),
            rows: Vec::new(),
            end: 0,
        }
    }

    fn finish_filter(&mut self, scan: Scan) -> Option<usize> {
        if !scan.current(self) {
            return None;
        }
        debug_assert_eq!(scan.end, self.packets.len());
        self.rows = scan.rows;
        self.scanning = None;
        Some(self.restore_selection())
    }

    // Automatic fallback to a displayed row must not replace an explicit
    // choice while a temporary filter hides it.
    fn restore_selection(&mut self) -> usize {
        let rows = self.rows();
        let pos = self
            .preferred
            .into_iter()
            .chain(self.selected)
            .find_map(|id| rows.binary_search(&id).ok())
            .unwrap_or_default();
        self.selected = rows.get(pos).copied();
        pos
    }

    pub(crate) fn select(&mut self, id: usize) {
        if self.rows().binary_search(&id).is_ok() {
            self.selected = Some(id);
            self.preferred = Some(id);
        }
    }

    pub(crate) fn step(&mut self, by: isize) -> Option<usize> {
        let rows = self.rows();
        let pos = rows.binary_search(&self.selected?).ok()?;
        let next = pos.saturating_add_signed(by).min(rows.len() - 1);
        self.select(rows[next]);
        Some(next)
    }
}

struct Scan {
    // Only the session owns this token. Retiring it cancels CPU work even
    // when the background future has already started running.
    owner: Weak<()>,
    query: String,
    key: Option<DeviceKey>,
    rows: Vec<usize>,
    end: usize,
}

impl Scan {
    fn current(&self, session: &Session) -> bool {
        session
            .scanning
            .as_ref()
            .is_some_and(|owner| self.owner.ptr_eq(&Arc::downgrade(owner)))
    }

    fn extend(&mut self, packets: &PacketStore) {
        while self.end < packets.len() && self.owner.strong_count() != 0 {
            let end = (self.end + 2048).min(packets.len());
            if self.key.is_none() && self.query.is_empty() {
                self.rows.extend(self.end..end);
            } else {
                self.rows.extend(
                    (self.end..end)
                        .filter(|&id| accepts(&packets[id], &self.query, self.key.as_ref())),
                );
            }
            self.end = end;
        }
    }
}

impl Analyzer {
    pub(crate) fn apply_filter(&mut self, cx: &mut Context<Self>) {
        self.restore_packets();
        let query = self.filter.read(cx).value().trim().to_uppercase();
        // Dropping the retained task revokes publication on edits or replacement.
        self.filter_task = None;
        let mut scan = self.session.begin_filter(query);
        let mut packets = self.session.packets.clone();
        self.filter_task = Some(cx.spawn(async move |this, cx| {
            loop {
                scan = cx
                    .background_executor()
                    .spawn(async move {
                        scan.extend(&packets);
                        scan
                    })
                    .await;
                // Publish only after including any new arrivals exactly once.
                let Ok(Some((next, current))) = this.update(cx, |s, cx| {
                    if scan.end < s.session.packets.len() && scan.current(&s.session) {
                        return Some((scan, s.session.packets.clone()));
                    }
                    let pos = s.session.finish_filter(scan)?;
                    s.filter_task = None;
                    if s.follow {
                        s.scroll.scroll_to_bottom();
                        cx.notify();
                    } else {
                        s.reveal(pos, cx);
                    }
                    None
                }) else {
                    break;
                };
                scan = next;
                packets = current;
            }
        }));
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(ch: u8) -> Packet {
        Packet::new(
            0,
            ch,
            -70,
            wch_ble_core::ADV,
            &[0, 6, 1, 2, 3, 4, 5, 6],
            None,
        )
    }

    #[test]
    fn diagnostic_view_distinguishes_empty_filters_scans_pauses_and_snapshots() {
        let mut s = Session::default();
        s.push(packet(37));
        s.push(packet(38));
        s.select(1);
        s.toggle_bookmark();
        let v = s.diagnostic_view();
        assert_eq!((v.stored, v.rows, v.selected), (2, 2, Some(2)));
        assert!(v.query_empty && !v.filtering && !v.device_filter && !v.snapshot);
        assert_eq!(v.filter_revision, 0);

        s.refilter("PDU=NO_MATCH_PRIVATE".into());
        let v = s.diagnostic_view();
        assert!(!v.query_empty && !v.filtering && !v.paused);
        assert_eq!((v.stored, v.rows, v.selected), (2, 0, None));
        assert!(
            !serde_json::to_string(&v)
                .unwrap()
                .contains("NO_MATCH_PRIVATE")
        );
        s.pause();
        let mut clearing = s.begin_filter(String::new());
        s.push(packet(39));
        let v = s.diagnostic_view();
        assert_eq!((v.filter_revision, v.stored, v.rows), (2, 3, 0));
        assert!(v.query_empty && v.filtering && v.paused);
        assert_eq!(v.pause_cutoff, Some(2));
        clearing.extend(&s.packets);
        s.finish_filter(clearing).unwrap();
        let v = s.diagnostic_view();
        assert_eq!((v.counts, v.rows, v.selected), ([1, 1, 1], 2, Some(2)));
        assert!(!v.filtering);

        s.resume();
        s.project(vec![], 3);
        let v = s.diagnostic_view();
        assert!(v.snapshot && v.query_empty && !v.paused);
        assert_eq!((v.rows, v.selected, v.pause_cutoff), (0, None, None));
        s.unproject();
        let v = s.diagnostic_view();
        assert_eq!((v.rows, v.selected), (3, Some(2)));
        let key = s.devices.devices.keys().next().unwrap().clone();
        s.set_condition(Some(key));
        s.refilter(String::new());
        let v = s.diagnostic_view();
        assert!(v.device_filter && v.query_empty && !v.snapshot);
        assert_eq!(v.filter_revision, 3);
    }

    #[test]
    fn late_filter_cannot_replace_a_newer_result_or_a_fresh_session() {
        let mut s = Session::default();
        s.push(packet(37));
        s.push(packet(38));
        let mut late = s.begin_filter("CH=38".into());
        late.extend(&s.packets);
        s.refilter("CH=37".into());
        assert!(s.finish_filter(late).is_none());
        assert_eq!(s.rows(), [0]);
        let mut old = s.begin_filter("CH=37".into());
        old.extend(&s.packets);
        let mut replacement = Session::default();
        replacement.push(packet(38));
        replacement.push(packet(37));
        let mut retired = replacement.begin_filter("CH=37".into());
        retired.extend(&replacement.packets);
        let mut current = replacement.begin_filter("CH=37".into());
        assert!(replacement.finish_filter(old).is_none());
        assert!(replacement.finish_filter(retired).is_none());
        current.extend(&replacement.packets);
        assert!(replacement.finish_filter(current).is_some());
        assert_eq!(replacement.rows(), [1]);
        let mut cancelled = replacement.begin_filter(String::new());
        replacement.refilter("CH=38".into());
        cancelled.extend(&replacement.packets);
        assert_eq!(cancelled.end, 0);
    }

    #[test]
    fn selection_tracks_original_packet_across_filters() {
        let mut s = Session::default();
        for ch in [37, 38, 37] {
            s.push(packet(ch))
        }
        assert_eq!(s.step(-1), Some(0));
        s.step(1);
        s.step(1);
        assert_eq!(s.refilter("CH=37".into()), 1);
        assert_eq!(s.rows(), [0, 2]);
        assert_eq!(s.step(1), Some(1));
        assert_eq!(s.selected, Some(2));
        assert_eq!(s.refilter("CH=38".into()), 0);
        assert_eq!(s.selected, Some(1));
        s.refilter("CH=39".into());
        assert_eq!(s.selected, None);
        assert_eq!(s.step(1), None);
        s.push(packet(39));
        assert_eq!(s.selected, Some(3));
    }

    #[test]
    fn error_toggle_preserves_terms_and_snapshot_survives_clear() {
        let mut s = Session::default();
        s.push(packet(37));
        s.push(Packet::new(1, 37, -70, wch_ble_core::ADV, &[], Some("crc")));
        s.push(Packet::new(
            2,
            38,
            -70,
            wch_ble_core::ADV,
            &[],
            Some("radio"),
        ));
        s.refilter("CH=37".into());
        s.refilter(s.toggled_error_query());
        assert_eq!(s.rows(), [1]);
        let snapshot = s.snapshot();
        assert!(std::ptr::eq(snapshot.sorted()[0], s.packets[1].as_ref()));
        s.refilter(s.toggled_error_query());
        assert_eq!(s.query, "CH=37");
        assert_eq!(s.rows(), [0, 1]);
        assert_eq!(s.counts, [2, 1, 0]);
        assert_eq!(s.errors, 2);
        assert_eq!(s.peers.len(), 1);
        s = Session::with_query(s.query);
        assert!(s.rows().is_empty() && s.packets.is_empty() && s.peers.is_empty());
        assert_eq!(s.counts, [0; 3]);
        assert_eq!(s.errors, 0);
        assert_eq!(s.selected, None);
        s.push(packet(38));
        assert!(s.rows().is_empty());
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot.sorted()[0].error, Some("crc"));
    }

    #[test]
    fn independent_device_condition() {
        let mut s = Session::default();
        s.push(packet(37));
        s.push(packet(38));
        let key = s.devices.devices.keys().next().unwrap().clone();
        s.device = Some(key.clone());
        s.condition = Some(key.clone());
        s.refilter("CH=37".into());
        assert_eq!(s.rows(), [0]);
        s.push(Packet::new(
            0,
            37,
            -70,
            wch_ble_core::ADV,
            &[64, 6, 1, 2, 3, 4, 5, 6],
            None,
        ));
        assert_eq!(s.rows(), [0]);
        assert_eq!(s.devices.devices.len(), 2);
        s.condition = None;
        s.refilter(s.query.clone());
        assert_eq!(s.rows(), [0, 2]);
        assert_eq!(s.device, Some(key));
        assert_eq!(s.query, "CH=37");
    }

    #[test]
    fn pause_and_filter_include_concurrent_arrivals_exactly_once() {
        let mut s = Session::default();
        let replay = |s: &mut Session, end| {
            for id in s.packets.len()..end {
                let mut p = packet(37 + (id % 3) as u8);
                p.us = id as u64;
                s.push(p);
            }
        };
        replay(&mut s, 2137);
        s.select(21);
        s.pause();
        replay(&mut s, 4105);
        s.pause();
        assert_eq!(s.rows().len(), 2137);
        let mut scan = s.begin_filter("CH=37".into());
        let prefix = s.packets.clone();
        replay(&mut s, 8100);
        scan.extend(&prefix);
        scan.extend(&s.packets);
        s.finish_filter(scan).unwrap();
        replay(&mut s, 10_000);
        assert_eq!(s.pending(), 10_000 - 2137);
        assert_eq!(s.counts, [3334, 3333, 3333]);
        assert_eq!(s.devices.devices.values().next().unwrap().n, 10_000);
        assert_eq!(s.selected, Some(21));
        assert_eq!(s.rows(), (0..2137).step_by(3).collect::<Vec<_>>());
        let snapshot = s.snapshot();
        assert_eq!((snapshot.boundary, snapshot.len()), (2137, 713));
        s.resume();
        s.resume();
        assert_eq!(s.pending(), 0);
        assert_eq!(s.rows(), (0..10_000).step_by(3).collect::<Vec<_>>());
        assert_eq!(s.selected, Some(21));
        assert_eq!(snapshot.sorted().last().unwrap().us, 2136);
    }

    #[test]
    fn paused_empty_selection_and_reference_survive_hidden_rows() {
        let mut s = Session::default();
        s.pause();
        for (ch, us) in [(37, u64::MAX), (38, 1), (37, 12)] {
            let mut p = packet(ch);
            p.us = us;
            s.push(p);
        }
        assert!(s.rows().is_empty());
        assert!(s.selected.is_none());
        assert_eq!(s.snapshot().len(), 0);
        s.resume();
        assert_eq!(s.selected, Some(0));
        s.toggle_reference();
        s.toggle_bookmark();
        s.select(1);
        s.toggle_bookmark();
        assert_eq!(s.delta_us(), Some(1 - i128::from(u64::MAX)));
        s.refilter("CH=37".into());
        assert_eq!(s.selected, Some(0));
        s.refilter("ERROR".into());
        assert_eq!(s.next_bookmark(), None);
        assert_eq!(s.reference, Some(0));
        assert_eq!(s.delta_us(), None);
        s.refilter(String::new());
        assert_eq!(s.selected, Some(1));
        s.select(2);
        s.toggle_bookmark();
        s.refilter("CH=37".into());
        assert_eq!(s.next_bookmark(), Some(0));
        assert_eq!(s.next_bookmark(), Some(1));
        assert_eq!(s.selected, Some(2));
        s.toggle_bookmark();
        assert_eq!(*s.bookmarks, BTreeSet::from([0, 1]));
        s.select(0);
        s.toggle_reference();
        assert!(s.reference.is_none());
    }

    #[test]
    fn history_is_recent_unique_bounded_and_session_local() {
        let mut s = Session::default();
        for ch in 0..20 {
            s.refilter(format!("CH={ch}"));
            s.remember_filter();
        }
        s.refilter("CH=5".into());
        s.remember_filter();
        s.refilter(String::new());
        s.remember_filter();
        assert_eq!(s.history.len(), 16);
        assert_eq!(s.history[0], "CH=5");
        assert_eq!(s.history[1], "CH=19");
        assert_eq!(s.history.last().unwrap(), "CH=4");
        assert!(Session::with_query(s.history[0].clone()).history.is_empty());
        s.history.clear();
        assert!(s.history.is_empty());
    }

    #[test]
    fn ad_is_rebuilt_only_after_statistics_and_without_changing_filter_results() {
        let mut s = Session::default();
        let mut pdu = vec![0, 13, 1, 2, 3, 4, 5, 6, 3, 255, 76, 0, 2, 9, b'x'];
        for id in 0..2 {
            let p = Packet::new(1, 37, -70, wch_ble_core::ADV, &pdu, None);
            let fields = p.fields.clone();
            s.push(p);
            let stored = &s.packets[id];
            assert!(stored.fields.is_null());
            assert_eq!(stored.decoded().fields, fields);
            assert_eq!(stored.pdu, pdu);
            assert!(matches(stored, "PDU=ADV_IND X CH=37"));
            assert!(!matches(stored, "GATT"));
            assert!(!matches(stored, "L2CAP"));
            pdu.extend([4, 9]);
            pdu[1] += 2;
        }
        assert_eq!(s.devices.devices.values().next().unwrap().vendor, "Apple");
        assert_eq!(s.packets[1].decoded().error, Some("ad_length"));
        s.refilter("ERROR X".into());
        assert_eq!(s.rows(), [1]);
    }

    #[test]
    fn export_uses_frozen_visible_ids_and_refuses_existing_files() {
        let mut s = Session::default();
        for (ch, us) in [(37, 90), (38, 5), (37, 10), (37, 90)] {
            let mut p = packet(ch);
            p.us = us;
            s.push(p);
        }
        s.push(Packet::new(
            0,
            37,
            -70,
            wch_ble_core::ADV,
            &[],
            Some("missing"),
        ));
        s.refilter("CH=37".into());
        s.pause();
        s.push(packet(37));
        let snapshot = s.snapshot();
        assert_eq!((snapshot.boundary, snapshot.len()), (5, 4));
        s.resume();
        s.push(packet(37));
        s.refilter(String::new());
        let out = tempfile::tempdir().unwrap();
        let path = out.path().join("snapshot.pcap");
        assert_eq!(
            wch_ble_core::export_refs(&path, snapshot.sorted()).unwrap(),
            3
        );
        let before = std::fs::read(&path).unwrap();
        assert!(wch_ble_core::export_refs(&path, s.snapshot().sorted()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let reopened = wch_ble_core::load(path).unwrap();
        assert_eq!(
            reopened.iter().map(|p| (p.us, p.ch)).collect::<Vec<_>>(),
            [(10, 37), (90, 37), (90, 37)]
        );
        assert_eq!(s.rows(), [0, 1, 2, 3, 4, 5, 6]);
    }
    #[test]
    fn projection_preserves_expression_pause_selection_and_future_rows() {
        let mut s = Session::with_query("CH=37".into());
        for ch in [38, 37, 37, 39] {
            s.push(packet(ch))
        }
        s.select(2);
        s.pause();
        s.project(vec![0, 3], 4);
        s.select(3);
        s.push(packet(37));
        assert_eq!(s.rows(), [0, 3]);
        assert_eq!(s.snapshot().boundary, 4);
        s.unproject();
        assert_eq!(s.selected, Some(2));
        assert_eq!(s.query, "CH=37");
        assert_eq!(s.rows(), [1, 2]);
        s.resume();
        assert_eq!(s.rows(), [1, 2, 4]);
        assert_eq!(s.selected, Some(2));
    }
    #[test]
    fn filter_large_list() {
        let p = packet(37);
        let packets = vec![p; 100000];
        let now = std::time::Instant::now();
        let n = packets
            .iter()
            .filter(|p| matches(p, "CH=37 MAC=06:05 PDU=ADV_IND"))
            .count();
        println!("100k filter {:?}", now.elapsed());
        assert_eq!(n, 100000);
        assert!(!matches(&packets[0], "CRC"))
    }
}
