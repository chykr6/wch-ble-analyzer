use crate::{app::Analyzer, settings::Preferences, state::session::Session};
use gpui_kit::{
    App, AppContext, Context, Entity, ScrollStrategy, Subscription, UniformListScrollHandle,
    Window,
    component::input::{InputEvent, InputState},
};
use serde::{Deserialize, Serialize};
use wch_ble_core::{DeviceKey, Overview};

#[derive(Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Column {
    Name,
    #[default]
    Address,
    Vendor,
    Rssi,
    Count,
    Last,
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Sort {
    pub(crate) column: Column,
    pub(crate) descending: bool,
}

impl Sort {
    pub(crate) fn toggle(&mut self, column: Column) {
        self.descending = if column == self.column {
            !self.descending
        } else {
            matches!(column, Column::Count | Column::Last | Column::Rssi)
        };
        self.column = column;
    }

    fn rows(&self, source: &Overview, prefs: &Preferences, search: &str) -> Vec<DeviceKey> {
        let query = search.trim().to_uppercase();
        if self.column == Column::Address && prefs.labels.is_empty() && query.is_empty() {
            let keys = source.devices.keys().cloned();
            return if self.descending {
                keys.rev().collect()
            } else {
                keys.collect()
            };
        }
        // Resolve metadata once per device, never inside the comparator.
        let mut rows = Vec::with_capacity(source.devices.len());
        for (key, stats) in &source.devices {
            let label = prefs.label(key);
            if !query.is_empty()
                && ![
                    &key.mac,
                    &stats.name,
                    &stats.vendor,
                    &label.alias,
                    &label.note,
                ]
                .iter()
                .any(|s| s.to_uppercase().contains(&query))
            {
                continue;
            }
            let name = if label.alias.is_empty() {
                &stats.name
            } else {
                &label.alias
            };
            let name = (self.column == Column::Name).then(|| name.to_uppercase());
            rows.push((key, stats, label.favorite, name));
        }
        rows.sort_unstable_by(|(a, x, fav_a, name_a), (b, y, fav_b, name_b)| {
            fav_b
                .cmp(fav_a)
                .then_with(|| {
                    let cmp = match self.column {
                        Column::Address => a.cmp(b),
                        Column::Name => name_a.cmp(name_b),
                        Column::Vendor => x.vendor.cmp(&y.vendor),
                        Column::Rssi => x.rssi.cmp(&y.rssi),
                        Column::Count => x.n.cmp(&y.n),
                        Column::Last => x.last_us.cmp(&y.last_us),
                    };
                    if self.descending { cmp.reverse() } else { cmp }
                })
                .then_with(|| a.cmp(b))
        });
        rows.into_iter().map(|(key, ..)| key.clone()).collect()
    }
}

pub(crate) struct DeviceList {
    pub(crate) search: Entity<InputState>,
    pub(crate) scroll: UniformListScrollHandle,
    pub(crate) sort: Sort,
    pub(crate) rows: Vec<DeviceKey>,
    _changes: Subscription,
}

impl DeviceList {
    pub(crate) fn new(w: &mut Window, cx: &mut Context<Analyzer>) -> Self {
        Self::create(w, cx, false)
    }
    pub(crate) fn create(w: &mut Window, cx: &mut Context<Analyzer>, analysis: bool) -> Self {
        let search = cx.new(|cx| {
            InputState::new(w, cx)
                .placeholder(tr!("device_search"))
                .validate(|s, _| s.len() <= super::workspace::TEXT_LIMIT)
        });
        let changes = cx.subscribe_in(&search, w, move |s, _, event, w, cx| match event {
            InputEvent::Change if analysis => {
                s.analytics.list.refresh(&s.session, &s.prefs, cx);
                s.analytics.list.reset_scroll();
                cx.notify();
            }
            InputEvent::PressEnter { .. } if analysis => {
                if let Some(k) = s.analytics.list.rows.first().cloned() {
                    s.compare_device(k, cx)
                }
            }
            InputEvent::Change => {
                s.refresh_list(cx);
                s.list.reset_scroll();
                cx.notify();
            }
            InputEvent::PressEnter { .. } if s.move_device(0, w, cx) => s.open_device(w, cx),
            _ => {}
        });
        Self {
            search,
            scroll: UniformListScrollHandle::new(),
            sort: Sort::default(),
            rows: Vec::new(),
            _changes: changes,
        }
    }

    pub(crate) fn reset_scroll(&self) {
        self.scroll.scroll_to_item_strict(0, ScrollStrategy::Top);
    }

    pub(crate) fn refresh(&mut self, session: &Session, prefs: &Preferences, cx: &App) {
        self.rows = self
            .sort
            .rows(&session.devices, prefs, &self.search.read(cx).value());
    }
}

fn position(rows: &[DeviceKey], selected: Option<&DeviceKey>, by: isize) -> Option<usize> {
    let last = rows.len().checked_sub(1)?;
    Some(match rows.iter().position(|key| Some(key) == selected) {
        Some(ix) => ix.saturating_add_signed(by).min(last),
        None if by < 0 => last,
        None => 0,
    })
}

impl Analyzer {
    pub(crate) fn move_device(
        &mut self,
        by: isize,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(ix) = position(&self.list.rows, self.session.device.as_ref(), by) else {
            return false;
        };
        if !self
            .session
            .devices
            .devices
            .contains_key(&self.list.rows[ix])
        {
            return false;
        }
        self.list.scroll.scroll_to_item(ix, ScrollStrategy::Nearest);
        self.select_device(self.list.rows[ix].clone(), w, cx);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::Label;
    use wch_ble_core::{ADV, Packet};

    #[test]
    fn search_and_sort_reach_beyond_capture_sidebar() {
        let mut data = Overview::default();
        let prefs = Preferences::default();
        let mut sort = Sort::default();
        for ix in 0..wch_ble_core::DEVICE_LIMIT {
            let [lo, hi] = (ix as u16).to_le_bytes();
            let packet = Packet::new(ix as u64, 38, -65, ADV, &[0, 6, lo, hi, 3, 4, 5, 6], None);
            data.push(&packet, ix);
        }
        let keys = sort.rows(&data, &prefs, "");
        assert_eq!(keys.len(), wch_ble_core::DEVICE_LIMIT);
        let last = keys.last().unwrap();
        let stats = data.devices.get_mut(last).unwrap();
        stats.vendor = "TestVendor".into();
        stats.name = "TestName".into();
        for query in ["testvendor", "testname", &last.mac.to_lowercase()] {
            assert_eq!(sort.rows(&data, &prefs, query), std::slice::from_ref(last));
        }
        sort.toggle(Column::Address);
        assert_eq!(&sort.rows(&data, &prefs, "")[0], last);
        sort.toggle(Column::Last);
        assert_eq!(&sort.rows(&data, &prefs, "")[0], last);
        sort.toggle(Column::Last);
        assert_eq!(sort.rows(&data, &prefs, ""), keys);
    }

    #[test]
    fn search_sort_and_navigation_use_address_and_type() {
        let mut data = Overview::default();
        let mut prefs = Preferences::default();
        let mut sort = Sort::default();
        assert!(sort.rows(&data, &prefs, "").is_empty());
        assert_eq!(position(&[], None, 1), None);
        for (ix, header) in [0, 64, 64].into_iter().enumerate() {
            let packet = Packet::new(
                ix as u64,
                37,
                -60,
                ADV,
                &[header, 6, 1, 2, 3, 4, 5, 6],
                None,
            );
            data.push(&packet, ix);
        }
        let keys = sort.rows(&data, &prefs, "");
        assert_eq!(keys.len(), 2);
        let public = &keys[0];
        let random = &keys[1];
        assert!(!public.random && random.random);
        sort.toggle(Column::Count);
        let ordered = sort.rows(&data, &prefs, "");
        assert_eq!(position(&ordered, Some(public), 0), Some(1));
        assert_eq!(position(&ordered, Some(public), 1), Some(1));
        assert_eq!(position(&ordered, Some(public), -1), Some(0));
        prefs.set_label(
            public,
            Label {
                favorite: true,
                alias: "Lab".into(),
                note: "Beacon".into(),
                ..Default::default()
            },
        );
        assert_eq!(sort.rows(&data, &prefs, "  06:05  "), keys);
        for q in ["lab", "BEACON"] {
            let found = sort.rows(&data, &prefs, q);
            assert_eq!(found, std::slice::from_ref(public));
            assert_eq!(position(&found, Some(random), 0), Some(0));
        }
        assert!(sort.rows(&data, &prefs, "other").is_empty());
    }
}
