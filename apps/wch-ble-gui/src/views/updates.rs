//! Installed clients read local progress. Only explicit commands contact the updater.
use super::settings::field;
use crate::{app::Analyzer, components::col, library, settings::Page, theme::Colors};
use gpui_kit::{
    base::Link,
    component::{
        ActiveTheme, Disableable, Sizable, button::Button, switch::Switch, tooltip::Tooltip,
    },
    prelude::*,
    *,
};
use std::time::{Duration, Instant};
use wch_ble_update::{
    CURRENT_VERSION, Snapshot, Status, check_now, release_url, set_automatic, snapshot,
};

#[cfg(test)]
mod tests;

const READ_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Request {
    Read,
    Check,
    Set(bool),
}

impl Request {
    fn run(self) -> Result<Snapshot, String> {
        match self {
            Self::Read => Ok(snapshot()),
            Self::Check => check_now(),
            Self::Set(enabled) => set_automatic(enabled).map(|()| snapshot()),
        }
    }
}

#[derive(Default)]
pub(crate) struct Updates {
    latest: Option<Snapshot>,
    pending: Option<Request>,
    error: Option<Request>,
    task: Option<Task<()>>,
    next_read: Option<Instant>,
}

impl Updates {
    fn allows(&self, request: Request) -> bool {
        // Failed installation reads are recoverable. A portable result only lives
        // in this window and must survive page switches and timer ticks.
        let latest = self.latest.as_ref();
        match request {
            Request::Read => self.pending.is_none() && latest.is_none_or(|s| s.installed),
            _ if matches!(self.pending, Some(Request::Check | Request::Set(_))) => false,
            Request::Check => latest.is_some_and(|s| {
                !s.install_unavailable
                    && !matches!(
                        s.status,
                        Status::Checking | Status::Downloading | Status::Waiting
                    )
            }),
            Request::Set(enabled) => latest.is_some_and(|s| {
                s.installed && !s.install_unavailable && !s.env_disabled && enabled != s.automatic
            }),
        }
    }

    fn start(&mut self, request: Request, now: Instant) -> bool {
        if !self.allows(request)
            || (request == Request::Read && self.next_read.is_some_and(|at| at > now))
        {
            return false;
        }
        self.pending = Some(request);
        if request != Request::Read {
            self.error = None;
        }
        true
    }

    // Only publish the active command. A local refresh may have been superseded.
    fn finish(&mut self, request: Request, result: Result<Snapshot, String>, now: Instant) -> bool {
        if self.pending != Some(request) {
            return false;
        }
        self.task = None;
        self.pending = None;
        self.next_read = Some(now + READ_INTERVAL);
        match result {
            Ok(s) if request == Request::Read && self.latest.as_ref() == Some(&s) => return false,
            Ok(s) => {
                self.latest = Some(s);
                self.error = None;
            }
            Err(_) => self.error = Some(request),
        }
        true
    }

    fn automatic(&self) -> bool {
        self.latest.as_ref().is_some_and(|s| {
            s.installed && !s.install_unavailable && !s.env_disabled && s.automatic
        })
    }

    fn notes_version(&self) -> &str {
        self.latest
            .as_ref()
            .and_then(|s| s.version.as_deref())
            .unwrap_or(CURRENT_VERSION)
    }

    pub(super) fn notes_url(&self) -> String {
        release_url(self.notes_version())
    }
}

impl Analyzer {
    pub(crate) fn refresh_updates(&mut self, cx: &mut Context<Self>) {
        self.request_update(Request::Read, cx);
    }

    pub(super) fn check_for_updates(&mut self, cx: &mut Context<Self>) {
        self.request_update(Request::Check, cx);
    }

    pub(super) fn toggle_updates(&mut self, cx: &mut Context<Self>) {
        if let Some(s) = &self.updates.latest {
            self.request_update(Request::Set(!s.automatic), cx);
        }
    }

    fn request_update(&mut self, request: Request, cx: &mut Context<Self>) {
        let state = &mut self.updates;
        if !state.start(request, Instant::now()) {
            return;
        }
        if request != Request::Read {
            cx.notify();
        }
        // Replacing the foreground task cancels publication of an older local read.
        state.task = Some(cx.spawn(async move |this, cx| {
            let result = cx.background_spawn(async move { request.run() }).await;
            let _ = this.update(cx, |app, cx| {
                if app.updates.finish(request, result, Instant::now()) && app.page == Page::Settings
                {
                    cx.notify();
                }
            });
        }));
    }

    pub(super) fn update_section(&self, c: Colors, cx: &Context<Self>) -> Div {
        let state = &self.updates;
        let Some(s) = &state.latest else {
            return col().child(tr!("update_loading"));
        };
        let edition = if s.installed {
            tr!("update_installed")
        } else {
            tr!("update_portable")
        };
        let notes = tr!("update_notes", version = state.notes_version());
        // The styled Link in Kit 1.1.0 is pointer-only. Base also handles Tab and Enter.
        let link = Link::new("release-notes")
            .href(state.notes_url())
            .open_with(|url, _, _, cx| cx.open_url(url))
            .accessibility_label(notes.clone())
            .cursor_pointer()
            .text_color(cx.theme().link)
            .underline()
            .px_1()
            .border_1()
            .border_color(cx.theme().background)
            .rounded(cx.theme().radius)
            .focus_visible(|style| style.border_color(cx.theme().ring))
            .hover(|style| style.text_color(c.ink))
            .active(|style| style.bg(cx.theme().muted))
            .tooltip(|w, cx| Tooltip::new(tr!("update_notes_hint")).build(w, cx))
            .child(notes);
        let status = if state.pending == Some(Request::Check) {
            Status::Checking
        } else {
            s.status
        };
        let auto = state.automatic();
        let can_toggle = state.allows(Request::Set(!s.automatic));
        let show_error = matches!(
            status,
            Status::VerificationFailed | Status::DownloadFailed | Status::Failed
        );
        let hint = if s.env_disabled {
            tr!("update_env_disabled")
        } else if s.install_unavailable {
            tr!("update_retry_read")
        } else if !s.installed {
            tr!("update_manual_only")
        } else if auto {
            tr!("update_enabled")
        } else {
            tr!("update_disabled")
        };
        col()
            .child(
                field(tr!("title"))
                    .child(div().flex_1().child(tr!(
                        "version",
                        version = CURRENT_VERSION,
                        edition = edition
                    )))
                    .child(link),
            )
            .child(
                field(tr!("update_last"))
                    .child(
                        col()
                            .flex_1()
                            .min_w_0()
                            .gap_1()
                            .child(div().when(show_error, |d| d.text_color(c.red)).child(
                                if s.install_unavailable {
                                    tr!("update_install_unavailable")
                                } else {
                                    status_text(status)
                                },
                            ))
                            .when_some(s.checked_at, |d, time| {
                                d.child(
                                    div().text_xs().text_color(c.dim).child(library::time(time)),
                                )
                            }),
                    )
                    .child(
                        Button::new("check-for-updates")
                            .small()
                            .outline()
                            .label(tr!("update_check"))
                            .tooltip(tr!("update_check_hint"))
                            .loading(matches!(status, Status::Checking | Status::Downloading))
                            .disabled(!state.allows(Request::Check))
                            .on_click(cx.listener(|app, _, _, cx| app.check_for_updates(cx))),
                    ),
            )
            .child(
                field(tr!("update_automatic"))
                    .child(
                        Switch::new("automatic-updates")
                            .small()
                            .accessibility_label(tr!("update_automatic"))
                            .checked(auto)
                            .disabled(!can_toggle)
                            .when(can_toggle, |control| {
                                control.tooltip(tr!("update_toggle_hint"))
                            })
                            .on_change(cx.listener(|app, enabled, _, cx| {
                                app.request_update(Request::Set(*enabled), cx)
                            })),
                    )
                    .child(div().flex_1().min_w_0().text_color(c.dim).child(hint)),
            )
            .when_some(state.error, |d, error| {
                d.child(div().text_color(c.red).child(match error {
                    Request::Set(_) => tr!("update_write_failed"),
                    _ => tr!("update_check_failed"),
                }))
            })
    }
}

fn status_text(status: Status) -> String {
    match status {
        Status::Never => tr!("update_never"),
        Status::Checking => tr!("update_checking"),
        Status::Current => tr!("update_current"),
        Status::Available => tr!("update_available"),
        Status::Downloading => tr!("update_downloading"),
        Status::Waiting => tr!("update_waiting"),
        Status::Installed => tr!("update_applied"),
        Status::Offline => tr!("update_offline"),
        Status::RateLimited => tr!("update_limited"),
        Status::VerificationFailed => tr!("update_invalid"),
        Status::DownloadFailed => tr!("update_download_failed"),
        Status::Failed => tr!("update_failed"),
        Status::Deferred => tr!("update_deferred"),
    }
}
