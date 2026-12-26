//! Persist only the analysis position. The packet stream and all derived
//! indexes have a separate lifetime from the GPUI controls displaying them.
use super::{
    device_list::{DeviceList, Sort},
    session::{CaptureState, Session},
};
use crate::{
    app::Analyzer,
    settings::Page,
    views::{
        analytics::{AnalysisView, Browser},
        inspection::{InspectionState, Inspector},
    },
};
use gpui_kit::{App, Context, UniformListScrollHandle, Window, point, px};
use serde::{Deserialize, Serialize, Serializer, ser::Error as _};
use wch_ble_core::{PacketInspection, session::Progress};

#[cfg(test)]
mod tests;

pub(crate) const TEXT_LIMIT: usize = 4096;

pub(crate) fn filter_fits(s: &str) -> bool {
    // Session history stores the normalized expression, which can grow in UTF-8.
    s.len() <= TEXT_LIMIT && (s.is_ascii() || s.trim().to_uppercase().len() <= TEXT_LIMIT)
}

#[test]
fn normalized_filter_must_fit_session_history() {
    let limit = "a".repeat(TEXT_LIMIT);
    assert!(filter_fits(&limit));
    assert!(!filter_fits(&format!("{limit} ERROR")));
    assert!(!filter_fits(&"ŉ".repeat(TEXT_LIMIT / 2)));
}

// Reject oversized JSON arrays before materializing a second copy of their
// contents. serde_json::Value supplies an exact size hint, streams may not.
pub(crate) fn bounded<'de, const MAX: usize, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<Vec<T>, D::Error> {
    use serde::de::{Error, SeqAccess, Visitor};
    struct Items<T, const N: usize>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for Items<T, N> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            write!(f, "at most {N} items")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Vec<T>, A::Error> {
            if let Some(n) = sequence.size_hint()
                && n > N
            {
                return Err(A::Error::invalid_length(n, &self));
            }
            let mut data = Vec::new();
            while let Some(item) = sequence.next_element()? {
                if data.len() == N {
                    return Err(A::Error::invalid_length(N + 1, &self));
                }
                data.push(item);
            }
            Ok(data)
        }
    }
    decoder.deserialize_seq(Items::<T, MAX>(std::marker::PhantomData))
}

#[derive(Deserialize)]
#[serde(transparent)]
pub(crate) struct ViewState(View);

// Settings deliberately fall back for unknown startup pages. A saved session
// must instead describe a page we can reconstruct.
#[derive(Deserialize)]
#[serde(remote = "Page", rename_all = "snake_case")]
enum SessionPage {
    Overview,
    Capture,
    Analytics,
    History,
    Settings,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct View {
    version: u8,
    #[serde(deserialize_with = "SessionPage::deserialize")]
    page: Page,
    capture: CaptureState,
    browser: BrowserState,
    previous: Option<BrowserState>,
    overview: ListState,
    comparison: ListState,
    analysis: AnalysisView,
}

impl View {
    fn text_fits(&self) -> bool {
        self.overview.search.len() <= TEXT_LIMIT
            && self.comparison.search.len() <= TEXT_LIMIT
            && self.capture.text_fits()
            && self.analysis.text_fits()
    }
}

impl Serialize for ViewState {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if !self.0.text_fits() {
            return Err(S::Error::custom("session query exceeds limit"));
        }
        self.0.serialize(serializer)
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BrowserState {
    scroll: Scroll,
    follow: bool,
    inspection: Option<InspectionState>,
    #[serde(skip)]
    prepared: Option<(usize, PacketInspection)>,
}

#[derive(Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
struct Scroll(f32);

impl Scroll {
    fn read(handle: &UniformListScrollHandle) -> Self {
        Self(f32::from(-handle.0.borrow().base_handle.offset().y).max(0.))
    }
    fn valid(self) -> bool {
        (0.0..=100_000_000.).contains(&self.0)
    }
    fn handle(self) -> UniformListScrollHandle {
        let handle = UniformListScrollHandle::new();
        handle
            .0
            .borrow()
            .base_handle
            .set_offset(point(px(0.), px(-self.0)));
        handle
    }
}

impl BrowserState {
    fn capture(
        scroll: &UniformListScrollHandle,
        follow: bool,
        inspector: &Inspector,
        selected: Option<usize>,
    ) -> Self {
        Self {
            scroll: Scroll::read(scroll),
            follow,
            inspection: inspector.snapshot(selected),
            prepared: None,
        }
    }
    fn prepare(&mut self, s: &Session, selected: Option<usize>) -> bool {
        self.prepared = selected.map(|id| (id, s.packets[id].inspect()));
        self.scroll.valid()
            && self.inspection.as_ref().is_none_or(|saved| {
                self.prepared
                    .as_ref()
                    .is_some_and(|(_, view)| saved.valid(view))
            })
    }
    fn restore(self) -> Browser {
        Browser {
            scroll: self.scroll.handle(),
            follow: self.follow,
            inspector: Inspector::restore(self.prepared, self.inspection),
        }
    }
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListState {
    sort: Sort,
    search: String,
    scroll: Scroll,
}

impl ListState {
    fn capture(list: &DeviceList, cx: &App) -> Self {
        Self {
            sort: list.sort.clone(),
            search: list.search.read(cx).value().to_string(),
            scroll: Scroll::read(&list.scroll),
        }
    }
    fn restore(self, list: &mut DeviceList, w: &mut Window, cx: &mut Context<Analyzer>) {
        list.sort = self.sort;
        list.scroll = self.scroll.handle();
        list.search
            .update(cx, |input, cx| input.set_value(self.search, w, cx));
    }
}

impl ViewState {
    #[cfg(test)]
    pub(crate) fn from_session(session: &Session) -> Self {
        Self(View {
            version: 1,
            page: Page::Capture,
            capture: CaptureState::from(session),
            browser: BrowserState::default(),
            previous: session.projected().then(BrowserState::default),
            overview: ListState::default(),
            comparison: ListState::default(),
            analysis: AnalysisView::default(),
        })
    }

    /// Run on a worker after reading the raw stream into an unfiltered staging session.
    pub(crate) fn restore_with_progress(
        &mut self,
        s: &mut Session,
        progress: &Progress,
    ) -> Result<(), String> {
        let view = &mut self.0;
        if view.version != 1
            || !view.text_fits()
            || !view.overview.scroll.valid()
            || !view.comparison.scroll.valid()
            || !view.analysis.valid(&s.devices)
        {
            return Err("invalid workspace state".into());
        }
        view.capture.restore(s, progress)?;
        let previous_ok = match (&mut view.previous, view.capture.previous()) {
            (None, None) => true,
            (Some(browser), Some(selected)) => {
                view.page == Page::Capture && browser.prepare(s, selected)
            }
            _ => false,
        };
        if !previous_ok || !view.browser.prepare(s, s.selected) {
            return Err("invalid browser state".into());
        }
        Ok(())
    }
}

impl Analyzer {
    pub(crate) fn view_state(&self, cx: &App) -> ViewState {
        let capture = CaptureState::from(&self.session);
        let previous = self.analytics.browser.as_ref().map(|b| {
            BrowserState::capture(
                &b.scroll,
                b.follow,
                &b.inspector,
                capture.previous().flatten(),
            )
        });
        ViewState(View {
            version: 1,
            page: self.page,
            browser: BrowserState::capture(
                &self.scroll,
                self.follow,
                &self.inspection,
                self.session.selected,
            ),
            previous,
            overview: ListState::capture(&self.list, cx),
            comparison: ListState::capture(&self.analytics.list, cx),
            analysis: AnalysisView::from(&*self.analytics),
            capture,
        })
    }

    pub(crate) fn apply_view(&mut self, state: ViewState, w: &mut Window, cx: &mut Context<Self>) {
        let view = state.0;
        self.filter.update(cx, |input, cx| {
            input.set_value(self.session.query.clone(), w, cx)
        });
        if let Some(key) = self.session.device.take() {
            self.select_device(key, w, cx);
        }
        view.overview.restore(&mut self.list, w, cx);
        view.comparison.restore(&mut self.analytics.list, w, cx);
        view.analysis.apply(&mut self.analytics);
        self.analytics.browser = view.previous.map(BrowserState::restore);
        let browser = view.browser.restore();
        self.scroll = browser.scroll;
        self.follow = browser.follow;
        self.inspection = browser.inspector;
        self.navigate(view.page, w, cx);
    }
}
