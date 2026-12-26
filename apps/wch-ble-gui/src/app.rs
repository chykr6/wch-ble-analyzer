mod activity;
pub(crate) mod files;
mod guard;
mod recovery;
#[cfg(test)]
mod soak;
use files::Intent;

use crate::state::device_list::DeviceList;
use crate::state::session::Session;
use crate::{
    i18n::{self, Status},
    settings::{Appearance, Page, Preferences, Store},
};
#[cfg(windows)]
use gpui_kit::component::TitleBar;
use gpui_kit::component::{
    Theme, ThemeMode,
    input::{InputEvent, InputState},
};
use gpui_kit::{prelude::*, *};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
    },
    thread,
    time::Duration,
};
use wch_ble_core::{self as ble, Packet};

gpui_kit::actions!(
    analyzer,
    [
        ShowHistory,
        SaveSession,
        OpenCapture,
        ExportCapture,
        FocusFilter,
        NextPacket,
        PreviousPacket,
        ShowOverview,
        ShowAnalytics,
        InspectPlot,
        FitPlot,
        ZoomPlot,
        WidenPlot,
        InspectDevice,
        ClearDevice,
        ShowSettings,
        CheckForUpdates,
        ToggleUpdates,
        OpenReleaseNotes,
        ShowCapture,
        ToggleNavigation,
        PauseView,
        Tail,
        MarkPacket,
        NextMark,
        TimeReference,
        NextField,
        PreviousField,
        CopyValue,
        CopyHex,
        NextByte,
        PreviousByte,
        AutoScroll,
        ExpandField,
    ]
);
enum Event {
    Devices(usize),
    Ready(Option<ble::diagnostics::Monitor>),
    Data(usize, Packet),
    Done(Status),
}

#[derive(Clone, Copy, PartialEq)]
enum PendingStart {
    Waiting((usize, u64)),
    Cancelled,
}

const QUEUE_CAPACITY: usize = 8192;
const BATCH_LIMIT: usize = 5000;

fn forward_packet(
    tx: &mpsc::SyncSender<Event>,
    stop: &AtomicBool,
    count: &mut usize,
    limit: usize,
    packet: Packet,
) -> bool {
    // The driver can still deliver a tail while acknowledging the stop.
    if *count >= limit {
        return false;
    }
    // A single producer numbers each accepted record, including identical PDUs.
    if tx.send(Event::Data(*count + 1, packet)).is_err() {
        stop.store(true, Ordering::Relaxed);
        return false;
    }
    *count += 1;
    if *count == limit {
        stop.store(true, Ordering::Relaxed);
    }
    true
}

pub(crate) struct Analyzer {
    pub(crate) analytics: crate::views::analytics::Analytics,
    pub(crate) session: Session,
    pub(crate) list: DeviceList,
    pub(crate) alias: Entity<InputState>,
    pub(crate) note: Entity<InputState>,
    pub(crate) inspector: ScrollHandle,
    pub(crate) filter_task: Option<Task<()>>,
    list_dirty: bool,
    last_refresh: std::time::Instant,
    pub(crate) prefs: Preferences,
    pub(crate) page: Page,
    pub(crate) store: Store,
    pub(crate) settings_focus: FocusHandle,
    pub(crate) settings_scroll: ScrollHandle,
    pub(crate) updates: crate::views::updates::Updates,
    pub(crate) follow: bool,
    pub(crate) live_limit: usize,
    pub(crate) splits: [Entity<gpui_kit::component::resizable::ResizableState>; 3],
    pub(crate) inspection: crate::views::inspection::Inspector,
    pub(crate) active_channel: Option<u8>,
    pub(crate) activity: activity::ChannelActivity,
    pub(crate) connected: usize,
    pub(crate) channel: u8,
    pub(crate) file_busy: bool,
    pub(crate) files: recovery::Files,
    starting: Option<PendingStart>,
    generation: u64,
    monitor: Option<ble::diagnostics::Monitor>,
    pub(crate) status: Status,
    pub(crate) filter: Entity<InputState>,
    _filter_changes: Subscription,
    pub(crate) scroll: UniformListScrollHandle,
    pub(crate) peers_scroll: UniformListScrollHandle,
    stop: Arc<AtomicBool>,
    job: Option<thread::JoinHandle<()>>,
    rx: Option<Receiver<Event>>,
}

impl Drop for Analyzer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.rx.take();
        if let Some(j) = self.job.take() {
            let _ = j.join();
        }
    }
}

impl Analyzer {
    fn new(
        prefs: Preferences,
        store: Store,
        connected: usize,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let filter = cx.new(|cx| {
            InputState::new(w, cx)
                .placeholder(tr!("filter"))
                .validate(|s, _| crate::state::workspace::filter_fits(s))
        });

        let changes = cx.subscribe(&filter, |s, _, event, cx| {
            if matches!(event, InputEvent::Change) {
                s.follow = false;
                s.apply_filter(cx);
            } else if matches!(event, InputEvent::PressEnter { .. }) {
                s.session.remember_filter();
                cx.notify();
            }
        });
        let weak = cx.weak_entity();
        w.observe_window_appearance(move |w, cx| {
            let _ = weak.update(cx, |s, cx| {
                if s.prefs.theme == Appearance::System {
                    Theme::sync_system_appearance(Some(w), cx);
                    cx.notify()
                }
            });
        })
        .detach();
        let mut app = Self {
            analytics: crate::views::analytics::Analytics::new(w, cx),
            page: prefs.startup,
            settings_focus: cx.focus_handle(),
            settings_scroll: ScrollHandle::default(),
            updates: Default::default(),
            channel: prefs.channel,
            follow: false,
            live_limit: prefs.limit,
            splits: std::array::from_fn(|_| cx.new(|_| Default::default())),
            inspection: Default::default(),
            peers_scroll: UniformListScrollHandle::default(),
            active_channel: None,
            activity: Default::default(),
            prefs,
            store,
            connected,

            session: Session::default(),
            list: DeviceList::new(w, cx),
            alias: cx.new(|cx| {
                InputState::new(w, cx)
                    .placeholder(tr!("alias"))
                    .validate(|s, _| s.chars().count() <= 64)
            }),
            note: cx.new(|cx| {
                InputState::new(w, cx)
                    .placeholder(tr!("note"))
                    .validate(|s, _| s.chars().count() <= 512)
            }),
            inspector: ScrollHandle::default(),
            filter_task: None,
            list_dirty: false,
            last_refresh: std::time::Instant::now(),
            file_busy: false,
            starting: None,
            generation: 0,
            monitor: None,
            files: Default::default(),
            status: Status::Ready,
            filter,
            _filter_changes: changes,
            scroll: UniformListScrollHandle::default(),
            stop: Arc::new(false.into()),
            job: None,
            rx: None,
        };
        let weak = cx.weak_entity();
        w.on_window_should_close(cx, move |w, cx| {
            let _ = weak.update(cx, |s, cx| s.protect(Intent::Close, w, cx));
            false
        });
        app.navigate(app.page, w, cx);
        app.scan_copies(w, cx);
        if let Some(path) = std::env::args_os().nth(1) {
            app.load_file(Some(path.into()), None, false, false, w, cx)
        }
        cx.spawn_in(w, async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(90))
                    .await;
                if !matches!(
                    cx.update(|w, cx| this.update(cx, |v, cx| v.tick(w, cx))),
                    Ok(Ok(()))
                ) {
                    break;
                }
            }
        })
        .detach();
        app
    }

    pub(crate) fn active(&self) -> bool {
        self.rx.is_some()
    }

    fn clear(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        self.generation = self.generation.wrapping_add(1);
        self.retire_copy();
        self.files.target = None;
        self.files.recovered = None;
        self.files.source = None;
        self.files.saved = Some((0, 0));
        self.analytics
            .list
            .search
            .update(cx, |input, cx| input.set_value("", w, cx));
        self.analytics.reset();
        self.filter_task = None;
        self.inspection = Default::default();
        self.peers_scroll = Default::default();
        self.list.rows.clear();
        self.list.reset_scroll();
        self.inspector = ScrollHandle::default();
        self.list_dirty = true;
        let old = std::mem::take(&mut self.session);
        self.session.query = old.query.clone();
        if self.page == Page::Analytics {
            self.enter_analytics(Page::Capture, w, cx);
        }
        if self.page == Page::Capture {
            self.filter.focus_handle(cx).focus(w, cx);
        }
        thread::spawn(move || drop(old));
        self.scroll.scroll_to_item(0, ScrollStrategy::Top);
    }

    pub(crate) fn set_filter(&mut self, value: String, w: &mut Window, cx: &mut Context<Self>) {
        if !crate::state::workspace::filter_fits(&value) {
            return;
        }
        // GPUI Kit 1.1.0 does not emit InputEvent::Change for set_value.
        self.restore_packets();
        self.filter.update(cx, |f, cx| f.set_value(value, w, cx));
        self.follow = false;
        self.apply_filter(cx);
        self.session.remember_filter();
    }

    pub(crate) fn filtering(&self) -> bool {
        self.filter_task.is_some()
    }

    pub(crate) fn save_busy(&self) -> bool {
        self.file_busy || self.filtering() || self.starting.is_some() || self.files.save_on_stop
    }
    pub(crate) fn reveal(&self, pos: usize, cx: &mut Context<Self>) {
        if self.session.selected.is_some() {
            self.scroll.scroll_to_item(pos, ScrollStrategy::Nearest);
        }
        cx.notify()
    }

    pub(crate) fn step(&mut self, by: isize, cx: &mut Context<Self>) {
        self.follow = false;
        if let Some(pos) = self.session.step(by) {
            self.reveal(pos, cx)
        }
    }

    fn tick(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        self.file_tick(w, cx);
        if self.page == Page::Settings {
            self.refresh_updates(cx);
        }
        if self.store.poll() {
            cx.notify()
        }
        if let Some(rx) = &self.rx {
            let mut previous = self.session.rows().len();
            let batch: Vec<_> = rx.try_iter().take(BATCH_LIMIT).collect();
            if !batch.is_empty() {
                self.list_dirty = true;
                cx.notify()
            }
            for e in batch {
                match e {
                    Event::Devices(n) => self.connected = n,
                    Event::Ready(monitor) => {
                        // Enumeration does not guarantee that all radios can start.
                        if self.starting == Some(PendingStart::Waiting(self.stamp())) {
                            self.monitor = monitor;
                            previous = 0;
                            self.clear(w, cx);
                            self.follow = self.prefs.auto_scroll;
                            self.starting = None;
                        } else {
                            if let Some(m) = monitor {
                                m.discard_start();
                            }
                            self.stop.store(true, Ordering::Relaxed);
                        }
                    }
                    Event::Data(enqueued, p) => {
                        if self.starting.is_none() {
                            self.session.push(p);
                            if let Some(m) = &self.monitor {
                                let store = &self.session.packets;
                                m.received(&store[store.len() - 1], enqueued, store.len());
                            }
                        }
                    }
                    Event::Done(msg) => {
                        self.status = match (self.starting.take(), msg) {
                            (Some(PendingStart::Cancelled), Status::Stopped(_)) => {
                                Status::Cancelled
                            }
                            (Some(PendingStart::Waiting(_)), Status::Stopped(_)) => Status::Edited,
                            (_, msg) => msg,
                        };
                        self.rx = None;
                        self.active_channel = None;
                        if let Some(j) = self.job.take() {
                            let _ = j.join();
                        }
                    }
                }
            }
            if self.starting.is_none()
                && self.activity.observe(
                    self.active_channel,
                    self.session.counts,
                    std::time::Instant::now(),
                )
            {
                cx.notify();
            }
            let count = self.session.rows().len();
            if let Some(m) = &self.monitor {
                m.display(ble::diagnostics::View {
                    generation: self.generation,
                    page: match self.page {
                        Page::Overview => "overview",
                        Page::Capture => "capture",
                        Page::Analytics => "analytics",
                        Page::Settings => "settings",
                        Page::History => "history",
                    },
                    input_empty: self.filter.read(cx).text().len() == 0,
                    window_visible: Some(w.is_visible()),
                    minimized: activity::minimized(w),
                    maximized: w.is_maximized(),
                    quiet: self.activity.quiet,
                    limit: self.live_limit,
                    done: self.rx.is_none(),
                    ..self.session.diagnostic_view()
                });
                if self.rx.is_none() {
                    self.monitor = None;
                }
            }
            if self.follow && count > previous {
                self.scroll.scroll_to_bottom();
            }
        }
        if self.page == Page::Analytics {
            self.refresh_analytics(cx);
        }
        if self.list_dirty
            && self.page == Page::Overview
            && self.last_refresh.elapsed() >= Duration::from_millis(250)
        {
            self.refresh_list(cx);
            cx.notify();
        }
    }
    pub(crate) fn refresh_list(&mut self, cx: &App) {
        self.list.refresh(&self.session, &self.prefs, cx);
        self.list_dirty = false;
        self.last_refresh = std::time::Instant::now();
    }

    pub(crate) fn navigate(&mut self, page: Page, w: &mut Window, cx: &mut Context<Self>) {
        let previous = self.page;
        if previous == Page::Analytics && page != previous {
            self.analytics.cancel_lookup();
            self.analytics.cursor = Default::default();
        }
        if page != Page::Capture {
            self.restore_packets();
        }
        self.page = page;
        match page {
            Page::Overview => {
                self.refresh_list(cx);
                self.list.search.focus_handle(cx).focus(w, cx)
            }
            Page::Analytics => self.enter_analytics(previous, w, cx),
            Page::Capture if self.session.projected() => self.settings_focus.focus(w, cx),
            Page::Capture => self.filter.focus_handle(cx).focus(w, cx),
            Page::History => {
                self.index(crate::library::Index::Refresh, cx);
                self.settings_focus.focus(w, cx);
            }
            Page::Settings => {
                self.refresh_updates(cx);
                self.settings_focus.focus(w, cx);
            }
        }
        cx.notify()
    }

    pub(crate) fn change_preferences(
        &mut self,
        prefs: Preferences,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if prefs.language != self.prefs.language {
            i18n::apply(prefs.language);
            for (input, hint) in [
                (&self.analytics.list.search, tr!("device_search")),
                (&self.list.search, tr!("device_search")),
                (&self.alias, tr!("alias")),
                (&self.note, tr!("note")),
            ] {
                input.update(cx, |f, cx| f.set_placeholder(hint, w, cx));
            }
            self.filter
                .update(cx, |f, cx| f.set_placeholder(tr!("filter"), w, cx));
        }
        if prefs.theme != self.prefs.theme {
            apply_theme(prefs.theme, Some(w), cx);
        }
        if prefs.channel != self.prefs.channel {
            self.channel = prefs.channel;
        }
        if self.prefs.layout != prefs.layout {
            self.splits = std::array::from_fn(|_| cx.new(|_| Default::default()));
        }
        let moved = self.prefs.recovery.directory != prefs.recovery.directory;
        if moved || self.prefs.recovery.enabled != prefs.recovery.enabled {
            self.retire_copy();
        }
        if self.prefs.recovery != prefs.recovery {
            self.retry(cx);
        }
        self.prefs = prefs;
        if moved {
            self.files.copies.clear();
            self.scan_copies(w, cx)
        }
        self.store.update(&self.prefs);
        cx.refresh_windows();
        cx.notify()
    }

    pub(crate) fn toggle(&mut self) {
        if self.rx.is_some() {
            // A user stop can overtake a queued Ready. The producer's stop flag
            // alone cannot distinguish cancellation from reaching the packet cap.
            if self.starting.is_some() {
                self.starting = Some(PendingStart::Cancelled);
            }
            if let Some(m) = &self.monitor {
                m.request_stop();
            }
            self.stop.store(true, Ordering::Relaxed);
            self.status = Status::Stopping;
            return;
        }
        if self.file_busy || self.files.save_on_stop {
            return;
        }
        self.starting = Some(PendingStart::Waiting(self.stamp()));
        self.active_channel = Some(self.channel);
        self.stop = Arc::new(false.into());
        let stop = self.stop.clone();
        let (tx, rx) = mpsc::sync_channel(QUEUE_CAPACITY);
        self.rx = Some(rx);
        let ch = self.channel;
        let limit = self.prefs.limit;
        self.live_limit = limit;
        self.status = Status::Live;
        self.job = Some(thread::spawn(move || {
            let connected = ble::devices().map_or(0, |v| v.len());
            if tx.send(Event::Devices(connected)).is_err() {
                return;
            }
            if connected != 3 {
                let _ = tx.send(Event::Done(Status::NeedRadios));
                return;
            }
            let mut n = 0;
            let result = ble::capture_display(
                3600,
                if ch == 0 {
                    &[]
                } else {
                    std::slice::from_ref(&ch)
                },
                &stop,
                limit,
                |monitor| {
                    if tx.send(Event::Ready(monitor)).is_err() {
                        stop.store(true, Ordering::Relaxed);
                    }
                },
                |p| forward_packet(&tx, &stop, &mut n, limit, p),
            );
            let _ = tx.send(Event::Done(match result {
                Ok(()) => Status::Stopped(n),
                Err(e) => Status::Failed(format!("{e:#}")),
            }));
        }));
    }
}
fn shortcuts() -> [KeyBinding; 34] {
    [
        KeyBinding::new(
            if cfg!(target_os = "macos") {
                "cmd-o"
            } else {
                "ctrl-o"
            },
            OpenCapture,
            Some("Analyzer"),
        ),
        KeyBinding::new(
            if cfg!(target_os = "macos") {
                "cmd-s"
            } else {
                "ctrl-s"
            },
            ExportCapture,
            Some("Analyzer"),
        ),
        KeyBinding::new(
            if cfg!(target_os = "macos") {
                "cmd-f"
            } else {
                "ctrl-f"
            },
            FocusFilter,
            Some("Analyzer"),
        ),
        KeyBinding::new("alt-down", NextPacket, Some("Analyzer")),
        KeyBinding::new("ctrl-5", ShowHistory, Some("Analyzer")),
        KeyBinding::new("ctrl-shift-s", SaveSession, Some("Analyzer")),
        KeyBinding::new("ctrl-4", ShowAnalytics, Some("Analyzer")),
        KeyBinding::new("f9", InspectPlot, Some("Analytics")),
        KeyBinding::new("f6", FitPlot, Some("Analytics")),
        KeyBinding::new("f8", ZoomPlot, Some("Analytics")),
        KeyBinding::new("f7", WidenPlot, Some("Analytics")),
        KeyBinding::new("ctrl-3", ShowOverview, Some("Analyzer")),
        KeyBinding::new("ctrl-enter", InspectDevice, Some("Analyzer")),
        KeyBinding::new("ctrl-shift-backspace", ClearDevice, Some("Analyzer")),
        KeyBinding::new("ctrl-1", ShowCapture, Some("Analyzer")),
        KeyBinding::new("ctrl-2", ShowSettings, Some("Analyzer")),
        KeyBinding::new("ctrl-u", CheckForUpdates, Some("Settings")),
        KeyBinding::new("ctrl-shift-u", ToggleUpdates, Some("Settings")),
        KeyBinding::new("ctrl-r", OpenReleaseNotes, Some("Settings")),
        KeyBinding::new("ctrl-b", ToggleNavigation, Some("Analyzer")),
        KeyBinding::new("ctrl-shift-p", PauseView, Some("Capture")),
        KeyBinding::new("f6", Tail, Some("Capture")),
        KeyBinding::new("ctrl-m", MarkPacket, Some("Capture")),
        KeyBinding::new("f2", NextMark, Some("Capture")),
        KeyBinding::new("ctrl-t", TimeReference, Some("Capture")),
        KeyBinding::new("f8", NextField, Some("Capture")),
        KeyBinding::new("f7", PreviousField, Some("Capture")),
        KeyBinding::new("ctrl-shift-c", CopyValue, Some("Capture")),
        KeyBinding::new("ctrl-alt-c", CopyHex, Some("Capture")),
        KeyBinding::new("shift-f8", NextByte, Some("Capture")),
        KeyBinding::new("shift-f7", PreviousByte, Some("Capture")),
        KeyBinding::new("ctrl-shift-a", AutoScroll, Some("Capture")),
        KeyBinding::new("f9", ExpandField, Some("Capture")),
        KeyBinding::new("alt-up", PreviousPacket, Some("Analyzer")),
    ]
}

#[::core::prelude::v1::test]
fn startup_shortcuts_parse() {
    let _ = shortcuts();
}

fn apply_theme(mode: Appearance, w: Option<&mut Window>, cx: &mut App) {
    match mode {
        Appearance::System => Theme::sync_system_appearance(w, cx),
        Appearance::Dark => Theme::change(ThemeMode::Dark, w, cx),
        Appearance::Light => Theme::change(ThemeMode::Light, w, cx),
    }
}

pub(crate) fn run() {
    std::panic::set_hook(Box::new(|info| {
        use std::io::Write;
        if let Ok(mut log) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(std::env::temp_dir().join("wch-ble-gui-panic.log"))
        {
            let _ = writeln!(
                log,
                "GUI panic at line {}",
                info.location().map_or(0, |l| l.line())
            );
        }
    }));
    let (prefs, store) = Store::open();
    let connected = ble::devices().map_or(0, |v| v.len());
    gpui_kit::application()
        .with_assets(gpui_kit::assets::AllAssets)
        .run(move |cx| {
            gpui_kit::init(cx);
            cx.bind_keys(shortcuts());
            store.on_quit(cx);
            i18n::apply(prefs.language);
            apply_theme(prefs.theme, None, cx);
            cx.on_window_closed(|cx, _| {
                if cx.windows().is_empty() {
                    cx.quit()
                }
            })
            .detach();
            let bounds = Bounds::centered(None, size(px(1320.), px(820.)), cx);
            #[cfg(windows)]
            let mut options = TitleBar::window_options();
            #[cfg(not(windows))]
            let mut options = WindowOptions::default();
            options
                .titlebar
                .get_or_insert_with(TitlebarOptions::default)
                .title = Some(tr!("title").into());
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    window_min_size: Some(size(px(1070.), px(560.))),
                    ..options
                },
                cx,
                move |w, cx| cx.new(|cx| Analyzer::new(prefs, store, connected, w, cx)),
            )
            .detach_and_log_err(cx);
            cx.activate(true)
        })
}
