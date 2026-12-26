use crate::{
    app::Analyzer,
    components::{label, row},
    settings::Page,
    theme::Colors,
};
use gpui_kit::{
    component::{
        Disableable, Selectable, Sizable,
        button::{Button, ButtonVariants},
        menu::{DropdownMenu, PopupMenuItem},
    },
    prelude::*,
    *,
};

#[derive(Clone, Copy)]
pub(super) enum Command {
    Pause,
    Tail,
    Follow,
    Reference,
    Bookmark,
    Next,
    Reset,
    Field(isize),
    Byte(isize),
    Expand,
    CopyValue,
    CopyHex,
}
impl Analyzer {
    pub(super) fn packet_command(&mut self, action: Command, cx: &mut Context<Self>) {
        if self.page != Page::Capture {
            return;
        }
        use Command::*;
        if self.session.projected() && matches!(action, Pause | Follow | Tail) {
            return;
        }
        match action {
            Pause if self.session.paused() => {
                self.session.resume();
                if self.follow {
                    self.scroll.scroll_to_bottom();
                }
            }
            Pause if self.active() => self.session.pause(),
            Pause => return,
            Follow if self.follow => self.follow = false,
            Follow | Tail => {
                if self.session.paused() {
                    self.session.resume();
                }
                self.follow = true;
                self.scroll.scroll_to_bottom();
            }
            Reference => self.session.toggle_reference(),
            Bookmark => self.session.toggle_bookmark(),
            Next => {
                if let Some(pos) = self.session.next_bookmark() {
                    self.follow = false;
                    self.reveal(pos, cx);
                }
            }
            Reset => {
                self.prefs.layout = Default::default();
                self.splits = std::array::from_fn(|_| cx.new(|_| Default::default()));
                self.store.update(&self.prefs);
            }
            _ => {
                self.inspection.sync(&self.session);
                self.inspection.command(action, cx);
            }
        }
        cx.notify()
    }

    pub(super) fn history_menu(&self, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let owner = cx.weak_entity();
        Button::new("history")
            .small()
            .ghost()
            .label(tr!("history"))
            .tooltip(tr!("history_tip"))
            .dropdown_menu(move |mut menu, _, cx| {
                let Some(view) = owner.upgrade() else {
                    return menu;
                };
                let items = &view.read(cx).session.history;
                if items.is_empty() {
                    return menu.label(tr!("history_tip"));
                }
                menu = menu.scrollable(true).max_h(px(360.)).max_w(px(560.));
                for q in items {
                    let owner = owner.clone();
                    let value = q.clone();
                    menu = menu.item(PopupMenuItem::new(q.clone()).on_click(move |_, w, cx| {
                        let _ = owner.update(cx, |s, cx| s.set_filter(value.clone(), w, cx));
                    }));
                }
                let owner = owner.clone();
                menu.separator()
                    .item(
                        PopupMenuItem::new(tr!("clear_history")).on_click(move |_, _, cx| {
                            let _ = owner.update(cx, |s, cx| {
                                s.session.history.clear();
                                cx.notify()
                            });
                        }),
                    )
            })
    }

    pub(super) fn command_button(
        &self,
        id: &'static str,
        title: String,
        action: Command,
        cx: &mut Context<Self>,
    ) -> Button {
        Button::new(id)
            .small()
            .ghost()
            .label(title)
            .on_click(cx.listener(move |s, _, _, cx| s.packet_command(action, cx)))
    }

    pub(super) fn packet_tools(&self, c: Colors, cx: &mut Context<Self>) -> Div {
        use Command::*;
        let paused = self.session.paused();
        let selected = self.session.selected;
        let marked = selected.is_some_and(|i| self.session.bookmarks.contains(&i));
        row()
            .flex_shrink_0()
            .px_2()
            .gap_1()
            .h_8()
            .child(
                self.command_button(
                    "pause",
                    if paused { tr!("resume") } else { tr!("pause") },
                    Pause,
                    cx,
                )
                .selected(paused)
                .disabled(self.session.projected() || (!paused && !self.active()))
                .tooltip("Ctrl+Shift+P"),
            )
            .child(
                self.command_button("tail", tr!("tail"), Tail, cx)
                    .disabled(self.session.projected())
                    .tooltip("F6"),
            )
            .child(
                self.command_button("follow", tr!("scroll"), Follow, cx)
                    .selected(self.follow)
                    .disabled(self.session.projected())
                    .tooltip("Ctrl+Shift+A"),
            )
            .child(div().w_px().h_4().bg(c.line))
            .child(
                self.command_button("mark", tr!("bookmark"), Bookmark, cx)
                    .selected(marked)
                    .disabled(selected.is_none())
                    .tooltip("Ctrl+M"),
            )
            .child(
                self.command_button(
                    "next-mark",
                    tr!("next_mark", n = self.session.bookmarks.len()),
                    Next,
                    cx,
                )
                .disabled(self.session.bookmarks.is_empty())
                .tooltip("F2"),
            )
            .child(
                self.command_button("reference", tr!("reference"), Reference, cx)
                    .selected(selected.is_some() && self.session.reference == selected)
                    .disabled(selected.is_none())
                    .tooltip("Ctrl+T"),
            )
            .child(div().flex_1())
            .child(self.command_button("layout", tr!("reset_layout"), Reset, cx))
    }

    pub(super) fn timing(&self, c: Colors) -> Div {
        let mut line = row().px_2().gap_3().h_6().flex_shrink_0().bg(c.panel);
        if let (Some(i), Some(delta)) = (self.session.reference, self.session.delta_us()) {
            line = line.child(label(format!("Δ #{:06}   {delta:+} µs", i + 1), c.ink));
        }
        line.child(label(tr!("time_hint"), c.dim).truncate())
    }
}
