use crate::{
    app::{
        Analyzer,
        files::{Intent, file_picker},
    },
    components::{col, label, row},
    library::{self, CopyInfo, Index, Pause},
    settings::Recovery,
    theme::Colors,
};
use gpui_kit::{
    component::{
        Disableable, Selectable, Sizable, WindowExt,
        button::{Button, ButtonVariants},
        tooltip::Tooltip,
    },
    prelude::*,
    *,
};

fn pause_text(reason: Pause) -> String {
    match reason {
        Pause::Space => tr!("auto_space"),
        Pause::Io => tr!("auto_io"),
        Pause::Busy => tr!("auto_busy"),
        Pause::Changed => tr!("auto_changed"),
        Pause::Cancelled => tr!("auto_cancel"),
    }
}

fn button(id: impl Into<ElementId>, text: String) -> Button {
    Button::new(id).small().outline().label(text)
}
fn path_text(id: impl Into<ElementId>, text: String, full: String) -> impl IntoElement {
    div()
        .id(id)
        .flex_1()
        .min_w_0()
        .truncate()
        .child(text)
        .tooltip(move |w, cx| Tooltip::new(full.clone()).build(w, cx))
}
fn copy_label(copy: &CopyInfo) -> String {
    tr!(
        "copy_label",
        time = library::time(copy.entry.at),
        count = copy.entry.count,
        source = copy.source.clone().unwrap_or_else(|| tr!("live"))
    )
}
impl Analyzer {
    pub(super) fn file_bar(&self, c: Colors, cx: &mut Context<Self>) -> Option<Div> {
        let f = &self.files;
        let bar = row()
            .flex_shrink_0()
            .px_4()
            .py_1()
            .gap_3()
            .border_t_1()
            .border_color(c.line);
        let running = f
            .progress
            .as_ref()
            .map(|p| (p, self.status.text()))
            .or_else(|| f.auto.progress.as_ref().map(|p| (p, tr!("writing_copy"))))
            .or_else(|| f.scanning.as_ref().map(|p| (p, tr!("checking_copy"))));
        if let Some((p, text)) = running {
            let cancel = p.clone();
            return Some(
                bar.child(label(text, c.ink))
                    .child(label(format!("{}%", p.percent()), c.blue))
                    .child(
                        button("cancel-file", tr!("cancel"))
                            .disabled(p.cancelled())
                            .on_click(move |_, _, _| cancel.cancel()),
                    ),
            );
        }
        if let Some(reason) = f.auto.pause {
            return Some(bar.child(label(pause_text(reason), c.red)).child(
                button("retry", tr!("retry")).on_click(cx.listener(|s, _, _, cx| s.retry(cx))),
            ));
        }
        if f.index_error {
            return Some(bar.child(label(tr!("index_error"), c.red)));
        }
        None
    }
    fn recovery_options(&self, c: Colors, cx: &mut Context<Self>) -> Div {
        let p = &self.prefs.recovery;
        let option = |id: &'static str, text: String, on: bool, value: Recovery| {
            button(id, text)
                .selected(on)
                .on_click(cx.listener(move |s, _, w, cx| {
                    let mut prefs = s.prefs.clone();
                    prefs.recovery = value.clone();
                    s.change_preferences(prefs, w, cx)
                }))
        };
        let dir = p
            .directory
            .as_ref()
            .map(|d| d.display().to_string())
            .unwrap_or_else(|| tr!("default_folder"));
        let full = p
            .root()
            .map(|d| d.display().to_string())
            .unwrap_or_else(|| dir.clone());
        let last = self
            .files
            .auto
            .last
            .map(|(at, n)| tr!("auto_last", time = library::time(at), count = n))
            .unwrap_or_else(|| tr!("auto_wait"));
        col()
            .gap_2()
            .child(
                row()
                    .gap_2()
                    .child(label(tr!("automatic"), c.ink))
                    .child(option(
                        "autosave-off",
                        tr!("disabled"),
                        !p.enabled,
                        Recovery {
                            enabled: false,
                            ..p.clone()
                        },
                    ))
                    .child(option(
                        "autosave-on",
                        tr!("enabled"),
                        p.enabled,
                        Recovery {
                            enabled: true,
                            ..p.clone()
                        },
                    ))
                    .child(div().w_3())
                    .child(label(tr!("interval_seconds"), c.dim))
                    .children(
                        [("fast", 5), ("regular", 30), ("slow", 120)]
                            .into_iter()
                            .map(|(id, n)| {
                                option(
                                    id,
                                    n.to_string(),
                                    p.seconds == n,
                                    Recovery {
                                        seconds: n,
                                        ..p.clone()
                                    },
                                )
                            }),
                    )
                    .child(div().w_3())
                    .child(label(tr!("quota"), c.dim))
                    .children([("low", 64), ("mid", 256), ("high", 1024)].into_iter().map(
                        |(id, n)| {
                            option(
                                id,
                                n.to_string(),
                                p.limit_mib == n,
                                Recovery {
                                    limit_mib: n,
                                    ..p.clone()
                                },
                            )
                        },
                    )),
            )
            .child(
                row()
                    .gap_2()
                    .child(label(tr!("copy_folder"), c.dim))
                    .child(path_text("recovery-folder", dir, full))
                    .child(button("folder-picker", tr!("choose")).on_click(cx.listener(
                        |_, _, w, cx| {
                            let picker = file_picker(w);
                            cx.spawn_in(w, async move |this, cx| {
                                if let Some(dir) = picker.pick_folder().await {
                                    let _ = cx.update(|w, cx| {
                                        this.update(cx, |s, cx| {
                                            let mut prefs = s.prefs.clone();
                                            prefs.recovery.directory = Some(dir.path().to_owned());
                                            s.change_preferences(prefs, w, cx)
                                        })
                                    });
                                }
                            })
                            .detach()
                        },
                    )))
                    .when(p.directory.is_some(), |r| {
                        r.child(option(
                            "default-copy",
                            tr!("reset_folder"),
                            false,
                            Recovery {
                                directory: None,
                                ..p.clone()
                            },
                        ))
                    })
                    .when(p.enabled, |r| r.child(label(last, c.dim))),
            )
            .child(div().text_sm().text_color(c.dim).child(tr!("privacy")))
    }

    fn preview(&self, copy: &CopyInfo, w: &mut Window, cx: &mut Context<Self>) {
        let source = copy.source.clone().unwrap_or_else(|| tr!("live"));
        let stamp = format!(
            "{} · {}",
            tr!("packets", n = copy.entry.count),
            library::time(copy.entry.at)
        );
        let details = tr!(
            "copy_details",
            selected = copy
                .selected
                .map(|i| i.to_string())
                .unwrap_or_else(|| "—".into()),
            marks = copy.bookmarks
        );
        let entry = copy.entry.clone();
        let weak = cx.weak_entity();
        w.open_dialog(cx, move |dialog, _, _| {
            dialog
                .centered()
                .title(tr!("preview_title"))
                .child(
                    col()
                        .gap_2()
                        .child(row().child(path_text(
                            "preview-source",
                            source.clone(),
                            source.clone(),
                        )))
                        .child(stamp.clone())
                        .child(details.clone())
                        .child(tr!("preview_info")),
                )
                .footer(
                    row()
                        .justify_end()
                        .gap_2()
                        .child(
                            button("back", tr!("cancel")).on_click(|_, w, cx| w.close_dialog(cx)),
                        )
                        .children(
                            [
                                ("restore", tr!("restore_copy"), false),
                                ("recover-save", tr!("restore_save"), true),
                            ]
                            .into_iter()
                            .map(|(id, text, save_as)| {
                                let entry = entry.clone();
                                let weak = weak.clone();
                                button(id, text).on_click(move |_, w, cx| {
                                    w.close_dialog(cx);
                                    let _ = weak.update(cx, |s, cx| {
                                        s.protect(Intent::Recover(entry.clone(), save_as), w, cx)
                                    });
                                })
                            }),
                        ),
                )
        });
    }

    pub(super) fn history_page(
        &self,
        c: Colors,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let blocked = self.file_busy || self.active();
        let section = || {
            row()
                .gap_2()
                .mt_2()
                .pt_3()
                .border_t_1()
                .border_color(c.line)
        };
        let line = || row().gap_2().py_1().min_w_0();
        let name = self
            .files
            .target
            .as_ref()
            .map(|r| library::name(&r.path))
            .or_else(|| self.files.source.clone())
            .unwrap_or_else(|| tr!("untitled"));
        let save_busy = self.save_busy();
        let header = row()
            .gap_2()
            .child(
                div()
                    .text_xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(tr!("recent_page")),
            )
            .child(div().flex_1().truncate().child(name))
            .when(self.dirty(), |r| r.child(label(tr!("modified"), c.blue)))
            .child(
                button("save-current", tr!("save_session"))
                    .disabled(save_busy)
                    .on_click(cx.listener(|s, _, w, cx| s.save_session(false, w, cx))),
            )
            .child(
                button("save-as", tr!("save_as"))
                    .disabled(save_busy)
                    .on_click(cx.listener(|s, _, w, cx| s.save_session(true, w, cx))),
            );
        let mut content = col()
            .flex_shrink_0()
            .p_5()
            .gap_1()
            .child(header)
            .child(
                div()
                    .text_sm()
                    .text_color(c.dim)
                    .child(tr!("session_notice")),
            )
            .child(
                section()
                    .child(label(tr!("recovery"), c.ink))
                    .child(div().flex_1())
                    .when(self.files.scan_error, |r| {
                        r.child(label(tr!("scan_error"), c.red))
                    })
                    .child(
                        button("refresh", tr!("refresh"))
                            .disabled(self.files.scanning.is_some())
                            .on_click(cx.listener(|s, _, w, cx| {
                                s.index(Index::Refresh, cx);
                                s.scan_copies(w, cx)
                            })),
                    ),
            )
            .child(self.recovery_options(c, cx));
        for copy in &self.files.copies {
            let id = library::name(&copy.entry.path);
            let entry = copy.entry.clone();
            let preview = copy.clone();
            content = content.child(
                line()
                    .child(label(
                        if !copy.intact {
                            tr!("corrupt_copy")
                        } else if copy.closed {
                            tr!("intact")
                        } else {
                            tr!("interrupted")
                        },
                        if copy.intact { c.ink } else { c.red },
                    ))
                    .child(path_text(
                        SharedString::from(format!("copy-{id}")),
                        copy_label(copy),
                        copy_label(copy),
                    ))
                    .child(
                        button(SharedString::from(format!("preview-{id}")), tr!("preview"))
                            .disabled(!copy.intact || blocked)
                            .on_click(cx.listener(move |s, _, w, cx| s.preview(&preview, w, cx))),
                    )
                    .child(
                        button(
                            SharedString::from(format!("restore-{id}")),
                            tr!("restore_copy"),
                        )
                        .disabled(!copy.intact || blocked)
                        .on_click(cx.listener(move |s, _, w, cx| {
                            s.protect(Intent::Recover(entry.clone(), false), w, cx)
                        })),
                    ),
            );
        }
        content = content.child(
            section()
                .child(label(tr!("recent_files"), c.ink))
                .child(label(tr!("index_hint"), c.dim))
                .child(div().flex_1())
                .when(!self.files.recent.is_empty(), |r| {
                    r.child(
                        button("clear-recent", tr!("clear_recent"))
                            .on_click(cx.listener(|s, _, _, cx| s.index(Index::Clear, cx))),
                    )
                }),
        );
        if self.files.recent.is_empty() {
            content = content.child(
                line().child(tr!("recent_empty")).child(
                    button("history-open", tr!("open"))
                        .disabled(blocked)
                        .on_click(cx.listener(|s, _, w, cx| s.choose_file(false, w, cx))),
                ),
            );
        }
        for recent in &self.files.recent {
            let path = recent.path.clone();
            let id = |role: &str| {
                use std::hash::{DefaultHasher, Hash, Hasher};
                let mut h = DefaultHasher::new();
                path.hash(&mut h);
                SharedString::from(format!("{role}-{}", h.finish()))
            };
            let open = recent.clone();
            let relocate = recent.clone();
            content = content.child(
                line()
                    .child(path_text(
                        id("file"),
                        library::name(&path),
                        path.display().to_string(),
                    ))
                    .when(recent.missing, |v| {
                        v.child(label(tr!("missing_file"), c.red))
                    })
                    .child(label(tr!("packets", n = recent.count), c.dim))
                    .child(label(library::time(recent.at), c.dim))
                    .child(
                        button(id("reopen"), tr!("reopen"))
                            .disabled(blocked || recent.missing)
                            .on_click(cx.listener(move |s, _, w, cx| {
                                s.protect(Intent::Recent(open.clone(), false), w, cx)
                            })),
                    )
                    .child(
                        button(id("locate"), tr!("locate"))
                            .disabled(blocked)
                            .on_click(cx.listener(move |s, _, w, cx| {
                                s.protect(Intent::Recent(relocate.clone(), true), w, cx)
                            })),
                    )
                    .child(button(id("remove"), tr!("remove_recent")).ghost().on_click(
                        cx.listener(move |s, _, _, cx| s.index(Index::Remove(path.clone()), cx)),
                    )),
            );
        }
        col()
            .id("history-view")
            .track_focus(&self.settings_focus)
            .size_full()
            .overflow_y_scroll()
            .child(content)
    }
}
