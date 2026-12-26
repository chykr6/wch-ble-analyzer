use super::{Analyzer, Status, files::Intent};
use crate::{components::row, library};
use gpui_kit::{
    component::{
        WindowExt,
        button::{Button, ButtonVariants},
    },
    prelude::*,
    *,
};

fn drain_before_save(active: bool, next: Option<&Intent>) -> bool {
    active && matches!(next, Some(Intent::Close))
}

#[::core::prelude::v1::test]
fn replacing_a_live_snapshot_does_not_stop_or_close_capture() {
    assert!(!drain_before_save(true, None));
    assert!(drain_before_save(true, Some(&Intent::Close)));
    assert!(!drain_before_save(false, Some(&Intent::Close)));
}

fn display_name(path: &std::path::Path) -> String {
    let name = library::name(path);
    if name.chars().count() > 24 {
        format!(
            "{}…{}",
            name.chars().take(10).collect::<String>(),
            name.chars()
                .skip(name.chars().count() - 10)
                .collect::<String>()
        )
    } else {
        name
    }
}

impl Analyzer {
    pub(crate) fn request_capture(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.active() {
            self.toggle();
            cx.notify();
        } else {
            self.protect(Intent::Start, w, cx);
        }
    }

    pub(crate) fn save_session(&mut self, as_new: bool, w: &mut Window, cx: &mut Context<Self>) {
        if self.save_busy() {
            return;
        }
        if !as_new && let Some(r) = &self.files.target {
            let title = tr!("replace_session", file = display_name(&r.path));
            self.decision(title, None, w, cx);
        } else {
            self.write_session(false, None, w, cx)
        }
    }

    pub(crate) fn protect(&mut self, intent: Intent, w: &mut Window, cx: &mut Context<Self>) {
        if w.has_active_dialog(cx) {
            return;
        }
        if self.file_busy || self.files.save_on_stop {
            self.status = Status::Busy;
            cx.notify();
            return;
        }
        if self.active() && !matches!(intent, Intent::Close) {
            self.status = Status::StopFirst;
            cx.notify();
            return;
        }
        if self.active() || self.dirty() {
            self.decision(
                if self.active() {
                    tr!("stop_close")
                } else {
                    tr!("unsaved_session")
                },
                Some(intent),
                w,
                cx,
            );
        } else {
            self.execute(intent, w, cx)
        }
    }
    fn decision(
        &mut self,
        title: String,
        next: Option<Intent>,
        w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let weak = cx.weak_entity();
        let replace = self.files.target.as_ref().map(|r| display_name(&r.path));
        let title = match &replace {
            Some(file) if next.is_some() && !self.active() => tr!("replace_changes", file = file),
            _ => title,
        };
        w.open_alert_dialog(cx, move |alert, _, _| {
            let save = {
                let weak = weak.clone();
                let next = next.clone();
                move |w: &mut Window, cx: &mut App| {
                    let _ = weak.update(cx, |s, cx| {
                        if drain_before_save(s.active(), next.as_ref()) {
                            s.files.save_on_stop = true;
                            s.toggle();
                        } else if s.filtering() {
                            s.status = Status::Busy;
                        } else {
                            s.write_session(true, next.clone(), w, cx)
                        }
                        cx.notify()
                    });
                }
            };
            let confirm = save.clone();
            let discard = weak.clone();
            let another = weak.clone();
            let caption = match &replace {
                Some(_) => tr!("save_replace"),
                None => tr!("save_session"),
            };
            alert
                .title(title.clone())
                .description(tr!("session_notice"))
                .on_ok(move |_, w, cx| {
                    confirm(w, cx);
                    true
                })
                .footer(
                    row()
                        .justify_end()
                        .gap_2()
                        .child(
                            Button::new("cancel")
                                .outline()
                                .label(tr!("cancel"))
                                .on_click(|_, w, cx| w.close_dialog(cx)),
                        )
                        .when(next.is_none(), |r| {
                            r.child(
                                Button::new("save-new")
                                    .outline()
                                    .label(tr!("save_as"))
                                    .on_click(move |_, w, cx| {
                                        w.close_dialog(cx);
                                        let _ =
                                            another.update(cx, |s, cx| s.save_session(true, w, cx));
                                    }),
                            )
                        })
                        .when_some(next.clone(), |r, intent| {
                            r.child(
                                Button::new("discard")
                                    .danger()
                                    .label(tr!("discard"))
                                    .on_click(move |_, w, cx| {
                                        w.close_dialog(cx);
                                        let _ = discard
                                            .update(cx, |s, cx| s.execute(intent.clone(), w, cx));
                                    }),
                            )
                        })
                        .child(Button::new("save").primary().label(caption).on_click(
                            move |_, w, cx| {
                                w.close_dialog(cx);
                                save(w, cx)
                            },
                        )),
                )
        });
    }
    pub(super) fn execute(&mut self, intent: Intent, w: &mut Window, cx: &mut Context<Self>) {
        match intent {
            Intent::Start => self.toggle(),
            Intent::Close => {
                self.retire_copy();
                w.remove_window()
            }
            Intent::Open => self.load_file(None, None, false, false, w, cx),
            Intent::Recent(item, locate) => self.load_file(
                (!locate).then(|| item.path.clone()),
                Some(item),
                false,
                false,
                w,
                cx,
            ),
            Intent::Recover(item, save_as) => {
                self.load_file(Some(item.path.clone()), Some(item), true, save_as, w, cx)
            }
        }
        cx.notify()
    }
}
