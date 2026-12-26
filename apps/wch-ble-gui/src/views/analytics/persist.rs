use super::{AnalysisState, Chart, DeviceKey, Filters, Span};
use serde::{Deserialize, Serialize};
use wch_ble_core::{Overview, analytics::MAX_DEVICES};

#[derive(Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AnalysisView {
    chart: Chart,
    filters: Filters,
    #[serde(with = "span")]
    selection: Option<Span>,
    #[serde(deserialize_with = "crate::state::workspace::bounded::<24,_,_>")]
    history: Vec<Previous>,
    inherited: Option<(String, Option<DeviceKey>, Option<DeviceKey>)>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Previous(Filters, #[serde(with = "span")] Option<Span>);

impl From<&AnalysisState> for AnalysisView {
    fn from(a: &AnalysisState) -> Self {
        Self {
            chart: a.chart,
            filters: a.filters.clone(),
            selection: a.selection,
            history: a
                .history
                .iter()
                .map(|(f, s)| Previous(f.clone(), *s))
                .collect(),
            inherited: a.inherited.clone(),
        }
    }
}

impl AnalysisView {
    pub(crate) fn text_fits(&self) -> bool {
        self.inherited
            .as_ref()
            .is_none_or(|(q, _, _)| q.len() <= 4096)
            && std::iter::once(&self.filters)
                .chain(self.history.iter().map(|p| &p.0))
                .all(|f| f.expression.as_ref().is_none_or(|q| q.len() <= 4096))
    }

    pub(crate) fn valid(&self, overview: &Overview) -> bool {
        let present = |k: &DeviceKey| overview.devices.contains_key(k);
        let valid = |f: &Filters, selection: Option<Span>| {
            f.devices.len() <= MAX_DEVICES
                && f.hidden.len() <= f.devices.len()
                && f.channels.len() <= 3
                && unique(&f.devices)
                && unique(&f.hidden)
                && unique(&f.channels)
                && f.devices.iter().all(present)
                && f.hidden.iter().all(|k| f.devices.contains(k))
                && f.channels.iter().all(|&ch| (37..=39).contains(&ch))
                && f.window
                    .zip(selection)
                    .is_none_or(|(w, s)| w.start <= s.start && w.end >= s.end)
        };
        self.history.len() <= 24
            && self
                .inherited
                .as_ref()
                .is_none_or(|(_, key, device)| key.iter().chain(device).all(present))
            && valid(&self.filters, self.selection)
            && self.history.iter().all(|Previous(f, s)| valid(f, *s))
    }

    pub(crate) fn apply(self, a: &mut AnalysisState) {
        a.replace_session();
        a.chart = self.chart;
        a.selection = self.selection;
        a.filters = self.filters;
        a.inherited = self.inherited;
        a.history = self
            .history
            .into_iter()
            .map(|Previous(f, s)| (f, s))
            .collect();
    }
}

fn unique<T: PartialEq>(keys: &[T]) -> bool {
    keys.iter().enumerate().all(|(i, k)| !keys[..i].contains(k))
}

// Store two inclusive u64 endpoints. The exclusive upper bound can exceed
// u64::MAX and cannot be represented losslessly by a JSON Value number.
pub(super) mod span {
    use super::*;
    use serde::{Deserializer, Serializer, de::Error as _, ser::Error as _};
    pub fn serialize<S: Serializer>(
        value: &Option<Span>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value
            .map(|s| {
                if s.start < 0 || s.start >= s.end || s.end > i128::from(u64::MAX) + 1 {
                    return Err(S::Error::custom("invalid time range"));
                }
                Ok([s.start as u64, (s.end - 1) as u64])
            })
            .transpose()?
            .serialize(serializer)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Span>, D::Error> {
        Option::<[u64; 2]>::deserialize(deserializer)?
            .map(|[first, last]| {
                if first > last {
                    return Err(D::Error::custom("inverted time range"));
                }
                Ok(Span {
                    start: i128::from(first),
                    end: i128::from(last) + 1,
                })
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wch_ble_core::{ADV, Packet, analytics::Analysis};

    #[test]
    fn restored_filters_keep_hidden_type_range_undo_and_revoke_workers() {
        let mut overview = Overview::default();
        for (id, header) in [0, 64].into_iter().enumerate() {
            overview.push(
                &Packet::new(u64::MAX, 37, -70, ADV, &[header, 6, 1, 2, 3, 4, 5, 6], None),
                id,
            );
        }
        let devices: Vec<_> = overview.devices.keys().cloned().collect();
        assert_eq!(devices.len(), 2);
        let key = devices[1].clone();
        let point = Span {
            start: i128::from(u64::MAX),
            end: i128::from(u64::MAX) + 1,
        };
        let mut a = AnalysisState {
            chart: Chart::Crc,
            selection: Some(point),
            inherited: Some(("CH=38".into(), None, Some(key.clone()))),
            ..Default::default()
        };
        a.change(Filters {
            expression: Some("CH=37".into()),
            devices,
            hidden: vec![key],
            channels: vec![37, 39],
            window: Some(point),
        });
        a.selection = Some(point);
        let original = AnalysisView::from(&a);
        let old = a.revision;
        let restored: AnalysisView =
            serde_json::from_value(serde_json::to_value(&original).unwrap()).unwrap();
        assert!(restored.valid(&overview));
        assert!(!restored.valid(&Overview::default()));
        restored.apply(&mut a);
        a.publish(old, 99, Analysis::default());
        assert!(a.data.is_none());
        assert!(AnalysisView::from(&a) == original);
        assert_eq!(a.selection, Some(point));
        assert_eq!(a.history[0].1, Some(point));
        assert!(!a.filters.scope(200).devices[0].random);
    }
}
