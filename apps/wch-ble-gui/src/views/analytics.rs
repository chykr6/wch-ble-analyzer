mod controls;
mod persist;
use super::{
    inspection::Inspector,
    plot::{Chart, Cursor},
};
use crate::{
    app::Analyzer,
    settings::Page,
    state::{device_list::DeviceList, session::accepts},
};
use gpui_kit::{component::ResizableState, *};
pub(crate) use persist::AnalysisView;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use wch_ble_core::{
    DeviceKey,
    analytics::{Analysis, Scope, Span, analyze},
};

#[derive(Default, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Filters {
    expression: Option<String>,
    #[serde(deserialize_with = "crate::state::workspace::bounded::<4,_,_>")]
    devices: Vec<DeviceKey>,
    #[serde(deserialize_with = "crate::state::workspace::bounded::<4,_,_>")]
    hidden: Vec<DeviceKey>,
    #[serde(deserialize_with = "crate::state::workspace::bounded::<3,_,_>")]
    channels: Vec<u8>,
    #[serde(with = "persist::span")]
    window: Option<Span>,
}

impl Filters {
    fn scope(&self, columns: usize) -> Scope {
        let devices: Vec<_> = self
            .devices
            .iter()
            .filter(|k| !self.hidden.contains(k))
            .cloned()
            .collect();
        Scope {
            hidden_all: !self.devices.is_empty() && devices.is_empty(),
            devices,
            channels: self.channels.clone(),
            window: self.window,
            columns,
        }
    }
}
pub(crate) struct Browser {
    pub(crate) scroll: UniformListScrollHandle,
    pub(crate) inspector: Inspector,
    pub(crate) follow: bool,
}

#[derive(Default)]
pub(crate) struct AnalysisState {
    pub(crate) chart: Chart,
    pub(crate) cursor: Cursor,
    pub(crate) selection: Option<Span>,
    pub(crate) data: Option<Arc<Analysis>>,
    filters: Filters,
    history: Vec<(Filters, Option<Span>)>,
    inherited: Option<(String, Option<DeviceKey>, Option<DeviceKey>)>,
    pub(crate) browser: Option<Browser>,
    boundary: usize,
    columns: usize,
    refreshed: Option<Instant>,
    task: Option<Task<()>>,
    lookup: Option<Task<()>>,
    revision: u64,
}
pub(crate) struct Analytics {
    pub(crate) list: DeviceList,
    split: Entity<ResizableState>,
    state: AnalysisState,
}
impl std::ops::Deref for Analytics {
    type Target = AnalysisState;
    fn deref(&self) -> &AnalysisState {
        &self.state
    }
}
impl std::ops::DerefMut for Analytics {
    fn deref_mut(&mut self) -> &mut AnalysisState {
        &mut self.state
    }
}
impl Analytics {
    pub(crate) fn new(w: &mut Window, cx: &mut Context<Analyzer>) -> Self {
        Self {
            list: DeviceList::create(w, cx, true),
            split: cx.new(|_| Default::default()),
            state: Default::default(),
        }
    }
    pub(crate) fn reset(&mut self) {
        self.list.rows.clear();
        self.list.reset_scroll();
        self.state.replace_session();
    }
}

impl AnalysisState {
    fn replace_session(&mut self) {
        *self = Self {
            revision: self.revision.wrapping_add(1),
            ..Default::default()
        };
    }
    fn change(&mut self, filters: Filters) {
        if self.history.len() == 24 {
            self.history.remove(0);
        }
        self.history.push((
            std::mem::replace(&mut self.filters, filters),
            self.selection.take(),
        ));
    }
    pub(crate) fn cancel_lookup(&mut self) {
        self.lookup = None;
    }
    fn invalidate(&mut self) {
        self.cancel_lookup();
        self.data = None;
        self.revision = self.revision.wrapping_add(1);
        self.cursor = Default::default();
    }
    fn publish(&mut self, revision: u64, boundary: usize, data: Analysis) {
        if self.revision == revision && !self.cursor.dragging() {
            self.boundary = boundary;
            self.data = Some(Arc::new(data));
        }
    }
}
impl Analyzer {
    fn inherited_filters(&self, overview: bool) -> Filters {
        let key = if overview {
            self.session.device.clone()
        } else {
            None
        }
        .or_else(|| self.session.condition.clone());
        Filters {
            expression: Some(self.session.query.clone()),
            devices: key.into_iter().collect(),
            ..Default::default()
        }
    }
    pub(crate) fn enter_analytics(
        &mut self,
        previous: Page,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let source = (
            self.session.query.clone(),
            self.session.condition.clone(),
            self.session.device.clone(),
        );
        let a = &self.analytics;
        if a.inherited.as_ref() != Some(&source) {
            let filters = self.inherited_filters(previous == Page::Overview);
            if a.inherited.is_some() {
                self.analytics.change(filters)
            } else {
                self.analytics.filters = filters
            }
            self.analytics.inherited = Some(source);
            self.analytics.invalidate();
        }
        self.analytics.list.refresh(&self.session, &self.prefs, cx);
        if self.session.packets.is_empty() {
            self.settings_focus.focus(w, cx)
        } else {
            self.analytics.list.search.focus_handle(cx).focus(w, cx)
        }
        if self.analytics.columns == 0 {
            self.analytics.columns = resolution(w.viewport_size().width, self.prefs.collapsed);
        }
        self.refresh_analytics(cx);
    }
    pub(crate) fn refresh_analytics(&mut self, cx: &mut Context<Self>) {
        let end = self.session.visible_len();
        let a = &mut self.analytics;
        if let Some(width) = a
            .split
            .read(cx)
            .sizes()
            .get(1)
            .copied()
            .filter(|v| *v > px(0.))
        {
            let columns = plot_columns(f32::from(width));
            if columns.abs_diff(a.columns) >= 64 && a.task.is_none() {
                a.columns = columns;
                a.invalidate();
            }
        }
        if a.cursor.dragging()
            || end == 0
            || a.task.is_some()
            || (a.data.is_some()
                && (a.boundary == end
                    || a.refreshed
                        .is_some_and(|t| t.elapsed() < Duration::from_millis(350))))
        {
            return;
        }
        if a.boundary != end {
            a.list.refresh(&self.session, &self.prefs, cx);
        }
        let packets = self.session.packets.clone();
        let query = a.filters.expression.clone().unwrap_or_default();
        let scope = a.filters.scope(a.columns);
        let revision = a.revision;
        a.refreshed = Some(Instant::now());
        a.task = Some(cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    analyze(
                        (0..end)
                            .filter(|&i| query.is_empty() || accepts(&packets[i], &query, None))
                            .map(|i| (i, packets[i].as_ref())),
                        &scope,
                    )
                })
                .await;
            let _ = this.update(cx, |s, cx| {
                s.analytics.task = None;
                s.analytics.publish(revision, end, result);
                if s.page == Page::Analytics {
                    if s.analytics.data.is_none() {
                        s.refresh_analytics(cx);
                    }
                    cx.notify();
                }
            });
        }));
    }
    fn recalculate(&mut self, cx: &mut Context<Self>) {
        self.analytics.invalidate();
        self.refresh_analytics(cx);
        cx.notify();
    }
    fn set_scope(&mut self, filters: Filters, cx: &mut Context<Self>) {
        self.analytics.change(filters);
        self.recalculate(cx);
    }
    pub(crate) fn compare_device(&mut self, k: DeviceKey, cx: &mut Context<Self>) {
        let mut f = self.analytics.filters.clone();
        if f.devices.contains(&k) {
            f.devices.retain(|key| key != &k);
            f.hidden.retain(|key| key != &k);
        } else if f.devices.len() < wch_ble_core::analytics::MAX_DEVICES {
            f.devices.push(k);
        } else {
            return;
        }
        self.set_scope(f, cx);
    }
    pub(crate) fn fit_plot(&mut self, cx: &mut Context<Self>) {
        self.set_scope(
            Filters {
                window: None,
                ..self.analytics.filters.clone()
            },
            cx,
        );
    }
    pub(crate) fn zoom(&mut self, factor: f64, cx: &mut Context<Self>) {
        self.shift(factor, 0, cx);
    }
    pub(crate) fn pan(&mut self, by: i128, cx: &mut Context<Self>) {
        self.shift(1., by, cx);
    }
    fn shift(&mut self, factor: f64, by: i128, cx: &mut Context<Self>) {
        let Some(data) = self.analytics.data.as_ref() else {
            return;
        };
        let (Some(full), Some(window)) = (data.full, data.window) else {
            return;
        };
        let next = if let Some(range) = self.analytics.selection
            && factor < 1.
        {
            range
        } else {
            move_window(full, window, factor, by)
        };
        self.set_scope(
            Filters {
                window: Some(next),
                ..self.analytics.filters.clone()
            },
            cx,
        );
    }
    pub(crate) fn inspect_window(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let Some(data) = self.analytics.data.clone() else {
            return;
        };
        let packets = self.session.packets.clone();
        let span = self.analytics.selection;
        self.lookup(w, cx, move || {
            data.ids
                .iter()
                .copied()
                .filter(|&id| span.is_none_or(|s| s.contains(packets[id].us)))
                .collect()
        })
    }
    pub(super) fn lookup(
        &mut self,
        w: &mut Window,
        cx: &mut Context<Self>,
        read: impl FnOnce() -> Vec<usize> + Send + 'static,
    ) {
        if self.filtering() {
            return;
        }
        let boundary = self.analytics.boundary;
        let revision = self.analytics.revision;
        self.analytics.lookup = Some(cx.spawn_in(w, async move |this, cx| {
            let ids = cx
                .background_executor()
                .spawn(async move {
                    let mut ids = read();
                    ids.sort_unstable();
                    ids.dedup();
                    ids
                })
                .await;
            let _ = cx.update(|w, cx| {
                this.update(cx, |s, cx| {
                    if s.page != Page::Analytics || s.analytics.revision != revision {
                        return;
                    }
                    s.analytics.browser = Some(Browser {
                        scroll: std::mem::take(&mut s.scroll),
                        inspector: std::mem::take(&mut s.inspection),
                        follow: std::mem::take(&mut s.follow),
                    });
                    s.session.project(ids, boundary);
                    s.navigate(Page::Capture, w, cx)
                })
            });
        }));
    }
    pub(crate) fn restore_packets(&mut self) {
        if let Some(b) = self.analytics.browser.take() {
            self.session.unproject();
            self.scroll = b.scroll;
            self.inspection = b.inspector;
            self.follow = b.follow;
            if self.follow && !self.session.paused() {
                self.scroll.scroll_to_bottom();
            }
        }
    }
}

fn plot_columns(width: f32) -> usize {
    (((width - 100.) / 2.) as usize).clamp(128, 2048)
}
fn resolution(width: Pixels, collapsed: bool) -> usize {
    plot_columns(f32::from(width) - 252. - if collapsed { 48. } else { 134. })
}

fn move_window(full: Span, window: Span, factor: f64, by: i128) -> Span {
    let width = ((window.width() as f64 * factor).round() as i128).clamp(1, full.width());
    let start = (window.start + (window.width() - width) / 2 + by * (width / 2).max(1))
        .clamp(full.start, full.end - width);
    Span {
        start,
        end: start + width,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[::core::prelude::v1::test]
    fn bounded_history_and_resolution_release_previous_results() {
        assert_eq!(plot_columns(1.), 128);
        assert_eq!(plot_columns(100_000.), 2048);
        let mut state = AnalysisState::default();
        for i in 0..30 {
            state.change(Filters {
                expression: Some(i.to_string()),
                ..Default::default()
            });
            let previous = state.data.as_ref().map(Arc::downgrade);
            state.publish(state.revision, i, Analysis::default());
            assert!(previous.is_none_or(|weak| weak.upgrade().is_none()));
            assert!(state.history.len() <= 24);
        }
        assert_eq!(state.history.len(), 24);
        assert_eq!(state.history[0].0.expression.as_deref(), Some("5"));
        assert_eq!(state.boundary, 29);
    }

    #[::core::prelude::v1::test]
    fn old_workers_cannot_publish_after_filter_or_session_change() {
        let mut state = AnalysisState::default();
        let first = state.revision;
        state.invalidate();
        state.invalidate();
        state.publish(state.revision, 17, Analysis::default());
        state.publish(first, 400, Analysis::default());
        assert_eq!(state.boundary, 17);
        let prior = state.revision;
        state.replace_session();
        state.publish(prior, 17, Analysis::default());
        assert!(state.data.is_none());
        assert_eq!(state.boundary, 0);
    }

    #[::core::prelude::v1::test]
    fn zoom_and_pan_clamp_both_ends_and_retain_one_microsecond() {
        let end = i128::from(u64::MAX) + 1;
        let full = Span {
            start: end - 100,
            end,
        };
        let half = move_window(full, full, 0.5, 0);
        assert_eq!(
            half,
            Span {
                start: end - 75,
                end: end - 25
            }
        );
        let last = move_window(full, half, 1., 1);
        assert_eq!(last.end, end);
        assert_eq!(move_window(full, last, 1., 1), last);
        assert_eq!(move_window(full, last, 2., 0), full);
        assert_eq!(move_window(full, half, 1., -1).start, full.start);
        let point = Span {
            start: end - 1,
            end,
        };
        assert_eq!(move_window(full, point, 0.5, 0), point);
    }
}
