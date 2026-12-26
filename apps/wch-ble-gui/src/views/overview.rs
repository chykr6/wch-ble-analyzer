use crate::{
    app::Analyzer,
    components::{col, label, row},
    settings::{Page, marker},
    theme::Colors,
};
use gpui_kit::{
    component::{
        Selectable, Sizable,
        button::{Button, ButtonVariants},
        input::Input,
    },
    prelude::*,
    *,
};
use wch_ble_core::DeviceKey;

pub(super) fn identity(key: &DeviceKey) -> String {
    format!(
        "{}  {}",
        key.mac,
        if key.random {
            tr!("list_random")
        } else {
            tr!("list_public")
        }
    )
}

impl Analyzer {
    pub(crate) fn select_device(&mut self, key: DeviceKey, w: &mut Window, cx: &mut Context<Self>) {
        if self.session.device.as_ref() != Some(&key) {
            let edit = self.prefs.label(&key);
            self.alias
                .update(cx, |input, cx| input.set_value(edit.alias, w, cx));
            self.note
                .update(cx, |input, cx| input.set_value(edit.note, w, cx));
            self.inspector = ScrollHandle::default();
            self.session.device = Some(key);
        }
        self.list.search.focus_handle(cx).focus(w, cx);
        cx.notify()
    }

    pub(crate) fn open_device(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.session.device.is_none() {
            return;
        }
        if self.session.condition != self.session.device {
            self.session.set_condition(self.session.device.clone());
            self.follow = false;
            self.apply_filter(cx);
        }
        self.navigate(Page::Capture, w, cx)
    }

    pub(super) fn remove_condition(&mut self, cx: &mut Context<Self>) {
        if self.session.set_condition(None) {
            self.follow = false;
            self.apply_filter(cx);
        }
    }

    fn update_label(
        &mut self,
        update: impl FnOnce(&mut crate::settings::Label),
        cx: &mut Context<Self>,
    ) {
        let Some(key) = &self.session.device else {
            return;
        };
        let mut edit = self.prefs.label(key);
        update(&mut edit);
        self.prefs.set_label(key, edit);
        self.store.update(&self.prefs);
        self.refresh_list(cx);
        cx.notify();
    }

    fn editor(&self, c: Colors, cx: &mut Context<Self>) -> Div {
        let pane = col().gap_2().flex_shrink_0();
        let Some(key) = &self.session.device else {
            return pane;
        };
        let stats = &self.session.devices.devices[key];
        let edit = self.prefs.label(key);
        pane.child(
            row()
                .gap_2()
                .child(
                    div()
                        .flex_1()
                        .truncate()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(if stats.name.is_empty() {
                            tr!("unnamed")
                        } else {
                            stats.name.clone()
                        }),
                )
                .child(
                    Button::new("favorite")
                        .small()
                        .outline()
                        .selected(edit.favorite)
                        .label(tr!("favorite"))
                        .on_click(cx.listener(|s, _, _, cx| {
                            s.update_label(|l| l.favorite = !l.favorite, cx)
                        })),
                )
                .child(
                    Button::new("inspect")
                        .small()
                        .primary()
                        .label(tr!("capture"))
                        .tooltip(tr!("inspect_key"))
                        .on_click(cx.listener(|s, _, w, cx| s.open_device(w, cx))),
                ),
        )
        .child(
            row().gap_2().child(label(identity(key), c.dim)).child(
                div()
                    .flex_1()
                    .truncate()
                    .text_color(c.dim)
                    .child(stats.vendor.clone()),
            ),
        )
        .child(
            row()
                .gap_2()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(Input::new(&self.alias).small().aria_label(tr!("alias"))),
                )
                .children(
                    [tr!("unmarked"), tr!("blue"), tr!("green"), tr!("orange")]
                        .into_iter()
                        .enumerate()
                        .map(|(i, name)| {
                            Button::new(("marker", i))
                                .small()
                                .outline()
                                .selected(edit.color == i as u8)
                                .tooltip(name.clone())
                                .accessibility_label(name)
                                .child(if let Some(color) = marker(i as u8) {
                                    div().size_3().rounded_full().bg(color)
                                } else {
                                    div().child("×")
                                })
                                .on_click(cx.listener(move |s, _, _, cx| {
                                    s.update_label(|l| l.color = i as u8, cx)
                                }))
                        }),
                ),
        )
        .child(
            row()
                .gap_2()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(Input::new(&self.note).small().aria_label(tr!("note"))),
                )
                .child(
                    Button::new("save-label")
                        .small()
                        .outline()
                        .label(tr!("save_label"))
                        .on_click(cx.listener(|s, _, _, cx| {
                            let alias = s.alias.read(cx).value().to_string();
                            let note = s.note.read(cx).value().to_string();
                            s.update_label(
                                |l| {
                                    l.alias = alias;
                                    l.note = note
                                },
                                cx,
                            )
                        })),
                ),
        )
    }
    pub(super) fn overview(&mut self, c: Colors, cx: &mut Context<Self>) -> Div {
        row()
            .size_full()
            .items_stretch()
            .child(
                div()
                    .w(relative(0.55))
                    .min_w(px(520.))
                    .child(self.device_list(cx)),
            )
            .child(
                col()
                    .id("inspector")
                    .flex_1()
                    .min_w_0()
                    .bg(c.panel)
                    .border_l_1()
                    .border_color(c.line)
                    .p_3()
                    .gap_3()
                    .overflow_y_scroll()
                    .track_scroll(&self.inspector)
                    .child(self.editor(c, cx))
                    .child(self.device_detail(cx)),
            )
    }
}
