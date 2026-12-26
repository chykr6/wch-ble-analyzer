use super::*;
use wch_ble_core::session::Progress;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CaptureState {
    query: String,
    #[serde(deserialize_with = "crate::state::workspace::bounded::<16,_,_>")]
    history: Vec<String>,
    device: Option<DeviceKey>,
    condition: Option<DeviceKey>,
    #[serde(with = "ids")]
    bookmarks: Arc<BTreeSet<usize>>,
    reference: Option<usize>,
    selected: Option<usize>,
    preferred: Option<usize>,
    pause_at: Option<usize>,
    projection: Option<Projection>,
}

impl From<&Session> for CaptureState {
    fn from(s: &Session) -> Self {
        Self {
            query: s.query.clone(),
            history: s.history.clone(),
            device: s.device.clone(),
            condition: s.condition.clone(),
            bookmarks: s.bookmarks.clone(),
            reference: s.reference,
            selected: s.selected,
            preferred: s.preferred,
            pause_at: s.pause_at,
            projection: s.projection.clone(),
        }
    }
}

impl CaptureState {
    pub(crate) fn text_fits(&self) -> bool {
        std::iter::once(&self.query)
            .chain(&self.history)
            .all(|s| s.len() <= 4096)
    }
    pub(crate) fn previous(&self) -> Option<Option<usize>> {
        self.projection.as_ref().map(|p| p.selected)
    }

    // The staging store was built without filters. Reuse its index capacity,
    // and keep the hidden suffix ready for Resume even after a paused restore.
    pub(crate) fn restore(&self, s: &mut Session, progress: &Progress) -> Result<(), String> {
        let n = s.packets.len();
        let end = self.pause_at.unwrap_or(n);
        if end > n
            || self
                .history
                .iter()
                .enumerate()
                .any(|(i, q)| q.is_empty() || self.history[..i].contains(q))
            || self.bookmarks.last().is_some_and(|&i| i >= n)
            || self.reference.is_some_and(|i| i >= n)
            || self.preferred.is_some_and(|i| i >= n)
            || self
                .device
                .iter()
                .chain(&self.condition)
                .any(|k| !s.devices.devices.contains_key(k))
        {
            return Err("invalid capture state".into());
        }
        if progress.cancelled() {
            return Err("cancelled".into());
        }
        if !self.query.is_empty() || self.condition.is_some() {
            s.rows.clear();
            for start in (0..n).step_by(2048) {
                if progress.cancelled() {
                    return Err("cancelled".into());
                }
                s.rows.extend(
                    (start..(start + 2048).min(n)).filter(|&id| {
                        accepts(&s.packets[id], &self.query, self.condition.as_ref())
                    }),
                );
            }
        }
        s.pause_at = self.pause_at;
        if let Some(p) = &self.projection {
            if p.boundary > end
                || p.ids.last().is_some_and(|&id| id >= p.boundary)
                || p.selected
                    .is_some_and(|id| s.rows().binary_search(&id).is_err())
                || p.preferred.is_some_and(|id| id >= n)
            {
                return Err("invalid packet projection".into());
            }
            s.projection = Some(p.clone());
        }
        // Early v1 readers missed failed RF checks when truncation was
        // the primary error. Their CRC-only result could be empty.
        let mut selected = self.selected;
        if selected.is_none()
            && self.projection.is_none()
            && self.query.split_whitespace().any(|term| term == "CRC")
            && s.rows()
                .iter()
                .all(|&id| s.packets[id].error == Some("length"))
        {
            selected = s.rows().first().copied();
        }
        if selected.is_some_and(|id| s.rows().binary_search(&id).is_err())
            || selected.is_none() && !s.rows().is_empty()
        {
            return Err("invalid packet selection".into());
        }
        s.device = self.device.clone();
        s.condition = self.condition.clone();
        s.query = self.query.clone();
        s.history = self.history.clone();
        s.selected = selected;
        s.preferred = self.preferred;
        s.reference = self.reference;
        s.bookmarks = self.bookmarks.clone();
        Ok(())
    }
}

// Four consecutive packet IDs per character. A dense million-row projection
// takes 250 kB and avoids a million temporary serde_json::Value allocations.
pub(super) mod ids {
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _, ser::Error as _};
    use std::sync::Arc;
    const MAX_DIGITS: usize = 250_000;
    const HEX: &[u8; 16] = b"0123456789abcdef";

    pub fn serialize<'a, S, T>(set: &'a Arc<T>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        &'a T: IntoIterator<Item = &'a usize>,
    {
        let mut digits: Vec<u8> = Vec::new();
        for &id in set.as_ref() {
            let index = id / 4;
            if index >= MAX_DIGITS || index + 1 < digits.len() {
                return Err(S::Error::custom("packet ID exceeds session limit"));
            }
            digits.resize(index + 1, 0);
            digits[index] |= 1 << (id % 4);
        }
        let encoded: String = digits.iter().map(|&d| HEX[d as usize] as char).collect();
        serializer.serialize_str(&encoded)
    }
    pub fn deserialize<'de, D, T>(deserializer: D) -> Result<Arc<T>, D::Error>
    where
        D: Deserializer<'de>,
        T: FromIterator<usize>,
    {
        let encoded = String::deserialize(deserializer)?;
        if encoded.len() > MAX_DIGITS
            || encoded.ends_with('0')
            || !encoded.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(D::Error::custom("invalid packet ID set"));
        }
        let ids = encoded.chars().enumerate().flat_map(|(i, c)| {
            let bits = c.to_digit(16).unwrap();
            (0..4)
                .filter(move |bit| bits & (1 << bit) != 0)
                .map(move |bit| 4 * i + bit)
        });
        Ok(Arc::new(ids.collect()))
    }
}
