use std::{ops::Index, sync::Arc};
use wch_ble_core::Packet;

// Each page owns a small vector of references. Taking a snapshot shares both
// the immutable packets and all pages. Appending may copy only the last
// page's references, even if an export dialog remains open for a long time.
const PAGE: usize = 2048;

#[derive(Default, Clone)]
pub(crate) struct PacketStore {
    pages: Vec<Arc<Vec<Arc<Packet>>>>,
    len: usize,
}

impl PacketStore {
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(super) fn push(&mut self, packet: Packet) {
        if self.len.is_multiple_of(PAGE) {
            self.pages.push(Arc::new(Vec::with_capacity(PAGE)));
        }
        let tail = self.pages.last_mut().unwrap();
        Arc::make_mut(tail).push(Arc::new(packet));
        self.len += 1;
    }

    pub(super) fn snapshot(&self, rows: &[usize], boundary: usize) -> Snapshot {
        Snapshot {
            packets: self.clone(),
            rows: rows.to_vec(),
            boundary,
        }
    }
}

impl Index<usize> for PacketStore {
    type Output = Arc<Packet>;

    fn index(&self, id: usize) -> &Self::Output {
        &self.pages[id / PAGE][id % PAGE]
    }
}

pub(crate) struct Snapshot {
    packets: PacketStore,
    rows: Vec<usize>,
    pub(crate) boundary: usize,
}

impl Snapshot {
    pub(crate) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(crate) fn sorted(&self) -> Vec<&Packet> {
        let mut packets = self
            .rows
            .iter()
            .map(|&id| self.packets[id].as_ref())
            .collect::<Vec<_>>();
        packets.sort_by_key(|p| p.us);
        packets
    }
}
