use super::{
    Analyzer, Page,
    files::{Intent, Snapshot},
};
use crate::{
    library::{self, CopyInfo, Index, Lease, Pause, Recent},
    settings::{self, Recovery},
};
use gpui_kit::{Context, Window};
use std::{
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};
use wch_ble_core::session::{self, Progress};

pub(crate) struct Files {
    pub source: Option<String>,
    pub target: Option<Recent>,
    pub recovered: Option<Recent>,
    pub saved: Option<(usize, u64)>,
    pub progress: Option<Progress>,
    pub save_on_stop: bool,
    pub recent: Vec<Recent>,
    pub index_error: bool,
    pub copies: Vec<CopyInfo>,
    pub scan_error: bool,
    pub scanning: Option<Progress>,
    pub auto: Auto,
    scan_id: u64,
    index: Option<mpsc::Receiver<std::io::Result<Vec<Recent>>>>,
    startup: bool,
}
impl Default for Files {
    fn default() -> Self {
        Self {
            source: None,
            target: None,
            recovered: None,
            saved: Some((0, 0)),
            progress: None,
            save_on_stop: false,
            recent: Vec::new(),
            index_error: false,
            copies: Vec::new(),
            scan_error: false,
            scanning: None,
            auto: Auto::default(),
            scan_id: 0,
            index: None,
            startup: true,
        }
    }
}

#[derive(Default)]
pub(crate) struct Auto {
    lease: Option<Arc<Lease>>,
    pub last: Option<(u64, usize)>,
    pub pause: Option<Pause>,
    pub progress: Option<Progress>,
    generation: u64,
    next: Option<Instant>,
    previous: Option<Arc<serde_json::Value>>,
}

impl Snapshot {
    pub(crate) fn checkpoint(
        &self,
        config: &Recovery,
        current: Option<Arc<Lease>>,
        start: usize,
        progress: &Progress,
        context: &serde_json::Value,
    ) -> Result<(Arc<Lease>, u64), Pause> {
        library::write_copy(config, current, |path, free, previous| {
            session::checkpoint_checked(
                path,
                start,
                previous,
                free,
                context,
                self.iter(start),
                progress,
            )
            .map_err(|e| {
                if session::space_error(&e) {
                    Pause::Space
                } else if e
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::InvalidData)
                {
                    Pause::Changed
                } else {
                    Pause::Io
                }
            })
        })
    }
}
impl Analyzer {
    pub(crate) fn index(&mut self, action: Index, cx: &mut Context<Self>) {
        let (tx, rx) = mpsc::channel();
        if self.store.enqueue(move || {
            let result = settings::config_dir()
                .ok_or_else(|| std::io::ErrorKind::NotFound.into())
                .and_then(|dir| library::recent(&dir, action));
            let _ = tx.send(result);
        }) {
            self.files.index = Some(rx);
        } else {
            self.files.index_error = true
        }
        cx.notify()
    }

    pub(crate) fn scan_copies(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let startup = std::mem::take(&mut self.files.startup);
        let root = self.prefs.recovery.root();
        if let Some(p) = self.files.scanning.take() {
            p.cancel()
        }
        self.files.scan_id += 1;
        let id = self.files.scan_id;
        let progress = Progress::default();
        self.files.scanning = Some(progress.clone());
        cx.spawn_in(w, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    root.and_then(|dir| library::copies(&dir, &progress).ok())
                        .filter(|_| !progress.cancelled())
                })
                .await;
            let _ = cx.update(|w, cx| {
                this.update(cx, |s, cx| {
                    if id != s.files.scan_id {
                        return;
                    }
                    s.files.scanning = None;
                    s.files.scan_error = result.is_none();
                    if let Some(rows) = result {
                        let prompt = startup
                            && rows.iter().any(|r| !r.closed)
                            && !s.active()
                            && !s.file_busy
                            && s.files.target.is_none()
                            && s.files.source.is_none()
                            && s.session.packets.is_empty()
                            && !s.dirty();
                        s.files.copies = rows;
                        if prompt {
                            s.navigate(Page::History, w, cx)
                        }
                    }
                    cx.notify()
                })
            });
        })
        .detach()
    }
    // A restored copy stays discoverable on every restart until the user
    // actually commits a manual session. Keep all its original bytes.
    pub(super) fn acknowledge_recovery(&mut self) {
        if let Some(item) = self.files.recovered.take() {
            self.store.enqueue(move || {
                if session::open(&item.path).is_ok_and(|reader| {
                    reader.recovery_fingerprint() == Some(item.fingerprint.as_str())
                }) {
                    let _ = std::fs::File::create_new(item.path.join("closed"));
                }
            });
        }
    }
    pub(super) fn retire_copy(&mut self) {
        let auto = &mut self.files.auto;
        if let Some(p) = auto.progress.take() {
            p.cancel();
        }
        if let Some(lease) = auto.lease.take() {
            self.store.enqueue(move || {
                let _ = lease.finish();
            });
        }
        *auto = Auto {
            generation: auto.generation.wrapping_add(1),
            ..Default::default()
        };
    }
    pub(crate) fn retry(&mut self, cx: &mut Context<Self>) {
        self.files.auto.pause = None;
        self.files.auto.next = Some(Instant::now());
        cx.notify();
    }

    pub(super) fn file_tick(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if let Some(rx) = &self.files.index
            && let Ok(result) = rx.try_recv()
        {
            self.files.index = None;
            self.files.index_error = result.is_err();
            if let Ok(rows) = result {
                self.files.recent = rows
            }
            cx.notify()
        }
        if self.files.progress.is_some()
            || self.files.auto.progress.is_some()
            || self.files.scanning.is_some()
        {
            cx.notify()
        }
        if self.files.save_on_stop && !self.active() && !self.filtering() && !self.file_busy {
            self.files.save_on_stop = false;
            self.write_session(true, Some(Intent::Close), w, cx);
            return;
        }
        let config = self.prefs.recovery.clone();
        let a = &self.files.auto;
        if !config.enabled
            || a.pause.is_some()
            || a.progress.is_some()
            || self.file_busy
            || self.filtering()
            || self.starting.is_some()
            || (self.session.packets.is_empty() && !self.dirty())
            || a.next.is_some_and(|at| Instant::now() < at)
        {
            return;
        }
        let snapshot = self.snapshot(cx);
        let end = snapshot.packets.len();
        let a = &mut self.files.auto;
        let previous = a.previous.clone();
        let current = a.lease.clone();
        let start = a.last.map_or(0, |(_, end)| end);
        let generation = a.generation;
        let progress = Progress::default();
        a.progress = Some(progress.clone());
        cx.notify();
        cx.spawn(async move |this, cx| {
            let cancel = progress.clone();
            let result = cx
                .background_executor()
                .spawn(async move {
                    let context = serde_json::to_value(&snapshot.context).map_err(|_| Pause::Io)?;
                    if start == end && previous.as_deref() == Some(&context) {
                        return Ok(None);
                    }
                    let (lease, _) =
                        snapshot.checkpoint(&config, current, start, &progress, &context)?;
                    Ok(Some((lease, Arc::new(context))))
                })
                .await;
            let _ = this.update(cx, |s, cx| {
                let a = &mut s.files.auto;
                if generation != a.generation {
                    if let Ok(Some((lease, _))) = result {
                        s.store.enqueue(move || {
                            let _ = lease.finish();
                        });
                    }
                    return;
                }
                a.progress = None;
                a.next = Some(Instant::now() + Duration::from_secs(s.prefs.recovery.seconds));
                match result {
                    Ok(Some((lease, context))) => {
                        a.previous = Some(context);
                        a.lease = Some(lease);
                        a.last = Some((library::now(), end));
                    }
                    Ok(None) => {}
                    Err(e) => {
                        a.pause = Some(if cancel.cancelled() {
                            Pause::Cancelled
                        } else {
                            e
                        })
                    }
                }
                cx.notify()
            });
        })
        .detach()
    }
}
