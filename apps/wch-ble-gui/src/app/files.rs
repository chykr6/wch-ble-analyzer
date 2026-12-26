use super::{Analyzer, Page, Session, Status};
use crate::{
    library::{self, Index, Recent},
    state::{packet_store::PacketStore, workspace::ViewState},
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use wch_ble_core::session::{self, Progress};

use gpui_kit::{Context, Window};
use wch_ble_core as ble;

#[cfg(test)]
mod tests;

pub(crate) fn file_picker(window: &Window) -> rfd::AsyncFileDialog {
    #[cfg(windows)]
    {
        // Use the native HWND without relying on GPUI display_handle support.
        // RFD requests both handles even though Windows needs no display data.
        use raw_window_handle::{DisplayHandle, HandleError, HasDisplayHandle, HasWindowHandle};
        struct Owner<'a>(&'a Window);
        impl HasDisplayHandle for Owner<'_> {
            fn display_handle(&self) -> Result<DisplayHandle<'_>, HandleError> {
                Ok(DisplayHandle::windows())
            }
        }
        impl HasWindowHandle for Owner<'_> {
            fn window_handle(&self) -> Result<raw_window_handle::WindowHandle<'_>, HandleError> {
                HasWindowHandle::window_handle(self.0)
            }
        }
        rfd::AsyncFileDialog::new().set_parent(&Owner(window))
    }
    #[cfg(not(windows))]
    rfd::AsyncFileDialog::new().set_parent(window)
}

#[derive(Clone)]
pub(crate) enum Intent {
    Open,
    Start,
    Close,
    Recent(Recent, bool),
    Recover(Recent, bool),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContextData {
    pub source: Option<String>,
    pub view: ViewState,
}
pub(crate) struct Snapshot {
    pub context: ContextData,
    pub packets: PacketStore,
}
impl Snapshot {
    pub fn iter(&self, start: usize) -> impl ExactSizeIterator<Item = &ble::Packet> {
        (start..self.packets.len()).map(|i| self.packets[i].as_ref())
    }
    pub fn save(
        &self,
        path: &Path,
        previous: Option<&Recent>,
        progress: &Progress,
    ) -> Result<Recent, Status> {
        if !is_session(path) {
            return Err(Status::Extension);
        }
        let _guard = previous
            .map(|_| library::save_guard())
            .transpose()
            .map_err(|_| Status::WriteFailed)?;
        if let Some(r) = previous
            && path != r.path
        {
            return Err(Status::Changed);
        }
        let context = serde_json::to_value(&self.context).map_err(|_| Status::WriteFailed)?;
        let (_, hash) = match previous {
            Some(r) => session::replace(path, &r.fingerprint, &context, self.iter(0), progress),
            None => session::save(path, false, &context, self.iter(0), progress),
        }
        .map_err(|e| {
            if session::space_error(&e) {
                Status::OutOfSpace
            } else if e
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::InvalidData)
            {
                Status::Changed
            } else if e
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists)
            {
                Status::Exists
            } else {
                Status::WriteFailed
            }
        })?;
        Ok(Recent::new(path.to_owned(), hash, self.packets.len()))
    }
}

fn is_session(path: &Path) -> bool {
    path.extension()
        .is_some_and(|v| v.eq_ignore_ascii_case("wchs"))
}
pub(crate) struct Loaded {
    pub session: Session,
    pub view: Option<ViewState>,
    pub source: Option<String>,
    pub recent: Recent,
}
pub(crate) fn read(
    path: PathBuf,
    query: String,
    recovery: bool,
    expected: Option<&Recent>,
    progress: &Progress,
) -> Result<Loaded, Status> {
    let path = std::path::absolute(path).map_err(|_| Status::Unreadable)?;
    if !path.exists() {
        return Err(Status::Unavailable);
    }
    let (session, view, source, hash) = if recovery || is_session(&path) {
        let mut reader = session::open(&path).map_err(|_| Status::Unreadable)?;
        if recovery
            && expected
                .is_some_and(|r| reader.recovery_fingerprint() != Some(r.fingerprint.as_str()))
        {
            return Err(Status::RecoveryChanged);
        }
        let mut data: ContextData =
            serde_json::from_value(reader.context.take()).map_err(|_| Status::Unreadable)?;
        if data
            .source
            .as_ref()
            .is_some_and(|s| s.len() > 4096 || s.contains(['\\', '/', '\0', '\n', '\r']))
        {
            return Err(Status::Unreadable);
        }
        let mut s = Session::default();
        let hash = reader
            .read(progress, |p| s.push(p))
            .map_err(|_| Status::Unreadable)?;
        data.view
            .restore_with_progress(&mut s, progress)
            .map_err(|_| Status::Unreadable)?;
        (s, Some(data.view), data.source, hash)
    } else {
        let mut s = Session::with_query(query);
        let hash =
            session::import(&path, progress, |p| s.push(p)).map_err(|_| Status::Unreadable)?;
        (s, None, Some(library::name(&path)), hash)
    };
    if expected.is_some_and(|r| !r.matches(&hash)) {
        return Err(Status::Changed);
    }
    let recent = Recent::new(path, hash, session.packets.len());
    Ok(Loaded {
        session,
        view,
        source,
        recent,
    })
}

impl Analyzer {
    pub(super) fn snapshot(&self, cx: &gpui_kit::App) -> Snapshot {
        Snapshot {
            context: ContextData {
                source: self.files.source.clone(),
                view: self.view_state(cx),
            },
            packets: self.session.packets.clone(),
        }
    }
    pub(crate) fn dirty(&self) -> bool {
        self.files.saved != Some(self.stamp())
    }
    pub(super) fn stamp(&self) -> (usize, u64) {
        (self.session.packets.len(), self.session.edit_revision)
    }
    fn start_file(&mut self, cx: &mut Context<Self>) -> Progress {
        self.file_busy = true;
        let progress = Progress::default();
        self.files.progress = Some(progress.clone());
        cx.notify();
        progress
    }
    fn end_file(&mut self, cx: &mut Context<Self>) {
        self.file_busy = false;
        self.files.progress = None;
        cx.notify()
    }
    pub(crate) fn choose_file(&mut self, export: bool, w: &mut Window, cx: &mut Context<Self>) {
        if self.file_busy {
            return;
        }
        if !export {
            self.protect(Intent::Open, w, cx);
            return;
        }
        if self.save_busy() {
            return;
        }
        if self.session.rows().is_empty() {
            self.status = Status::NoExport;
            cx.notify();
            return;
        }
        let mut picker = file_picker(w);
        if let Some(dir) = &self.prefs.export_dir {
            picker = picker.set_directory(dir);
        }
        let snapshot = self.session.snapshot();
        let picker = picker
            .set_title(tr!(
                "export_snapshot",
                count = snapshot.len(),
                end = snapshot.boundary
            ))
            .add_filter("PCAP", &["pcap"])
            .set_file_name("capture.pcap");
        self.file_busy = true;
        cx.notify();
        cx.spawn_in(w, async move |this, cx| {
            let Some(file) = picker.save_file().await else {
                let _ = this.update(cx, |s, cx| s.end_file(cx));
                return;
            };
            let mut path = file.path().to_owned();
            if path.extension().is_none() {
                path.set_extension("pcap");
            }
            let _ = this.update(cx, |s, cx| {
                s.status = Status::Saving(snapshot.len(), snapshot.boundary);
                cx.notify()
            });
            let result = cx
                .background_executor()
                .spawn(async move {
                    match ble::export_refs(&path, snapshot.sorted()) {
                        Ok(n) => Status::Saved(
                            n,
                            library::name(&path),
                            snapshot.len(),
                            snapshot.boundary,
                        ),
                        Err(e)
                            if e.downcast_ref::<std::io::Error>()
                                .is_some_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists) =>
                        {
                            Status::Exists
                        }
                        Err(e) => Status::SaveError(format!("{e:#}")),
                    }
                })
                .await;
            let _ = this.update(cx, |s, cx| {
                s.status = result;
                s.end_file(cx)
            });
        })
        .detach();
    }

    pub(super) fn load_file(
        &mut self,
        initial: Option<PathBuf>,
        expected: Option<Recent>,
        recovery: bool,
        save_as: bool,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let picker = initial
            .is_none()
            .then(|| file_picker(w).add_filter("BLE", &["pcap", "blemn", "wchs"]));
        let query = self.session.query.clone();
        let stamp = self.stamp();
        let progress = self.start_file(cx);
        self.status = Status::Reading;
        cx.spawn_in(w, async move |this, cx| {
            let path = match picker {
                Some(picker) => picker.pick_file().await.map(|f| f.path().to_owned()),
                None => initial,
            };
            let Some(path) = path else {
                let _ = this.update(cx, |s, cx| {
                    s.status = Status::Cancelled;
                    s.end_file(cx)
                });
                return;
            };
            let cancel = progress.clone();
            let (result, expected) = cx
                .background_executor()
                .spawn(async move {
                    let result = read(path, query, recovery, expected.as_ref(), &progress);
                    (result, expected)
                })
                .await;
            let _ = cx.update(|w, cx| {
                this.update(cx, |s, cx| {
                    s.end_file(cx);
                    if cancel.cancelled() || stamp != s.stamp() {
                        s.status = if cancel.cancelled() {
                            Status::Cancelled
                        } else {
                            Status::Edited
                        };
                        std::thread::spawn(move || drop(result));
                        return;
                    }
                    match result {
                        Ok(Loaded {
                            session,
                            view,
                            source,
                            recent,
                        }) => {
                            s.navigate(Page::Capture, w, cx);
                            s.clear(w, cx);
                            s.follow = false;
                            s.session = session;
                            s.files.source = source;
                            if recovery {
                                s.files.recovered = Some(recent.clone());
                            } else {
                                if view.is_some() {
                                    s.files.target = Some(recent.clone());
                                }
                                s.index(
                                    Index::Record(recent.clone(), expected.map(|r| r.path)),
                                    cx,
                                );
                            }
                            s.files.saved = (!recovery).then(|| s.stamp());
                            s.status = if recovery {
                                Status::Recovered
                            } else {
                                Status::Offline(library::name(&recent.path))
                            };
                            if let Some(view) = view {
                                s.apply_view(view, w, cx);
                            }
                            if save_as {
                                s.save_session(true, w, cx)
                            }
                        }
                        Err(e) => s.status = e,
                    }
                })
            });
        })
        .detach()
    }
    pub(super) fn write_session(
        &mut self,
        replace: bool,
        next: Option<Intent>,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.file_busy || self.filtering() {
            return;
        }
        let previous = self.files.target.clone().filter(|_| replace);
        let stamp = self.stamp();
        let snapshot = self.snapshot(cx);
        let picker = previous.is_none().then(|| {
            file_picker(w)
                .add_filter("WCH", &["wchs"])
                .set_file_name("session.wchs")
                .set_title(tr!("session_picker", n = stamp.0))
        });
        let progress = self.start_file(cx);
        self.status = Status::Writing(stamp.0);
        cx.spawn_in(w, async move |this, cx| {
            let path = match picker {
                Some(picker) => picker.save_file().await.map(|f| f.path().to_owned()),
                None => previous.as_ref().map(|r| r.path.clone()),
            };
            let Some(mut path) = path else {
                let _ = this.update(cx, |s, cx| {
                    s.status = Status::Cancelled;
                    s.end_file(cx)
                });
                return;
            };
            if path.extension().is_none() {
                path.set_extension("wchs");
            }
            let cancel = progress.clone();
            let result = cx
                .background_executor()
                .spawn(async move { snapshot.save(&path, previous.as_ref(), &progress) })
                .await;
            let _ = cx.update(|w, cx| {
                this.update(cx, |s, cx| {
                    s.end_file(cx);
                    match result {
                        Ok(entry) => {
                            s.files.target = Some(entry.clone());
                            s.index(Index::Record(entry, None), cx);
                            s.files.saved = Some(stamp);
                            s.acknowledge_recovery();
                            s.status = Status::SessionSaved(stamp.0);
                            if let Some(intent) = next {
                                if !s.dirty() {
                                    s.execute(intent, w, cx)
                                } else {
                                    s.status = Status::Edited
                                }
                            }
                        }
                        Err(e) => {
                            s.status = if cancel.cancelled() {
                                Status::Cancelled
                            } else {
                                e
                            }
                        }
                    }
                })
            });
        })
        .detach()
    }
}
