use crate::{
    app::{Analyzer, CheckForUpdates, OpenReleaseNotes, ToggleUpdates, files::file_picker},
    components::{col, label, row},
    settings::{Appearance, CHANNELS, LIMITS, Language, Page, Preferences},
    theme::Colors,
};
use gpui_kit::{
    assets::IconName,
    component::{
        Icon, Selectable, Sizable,
        button::{Button, ButtonVariants},
        scroll::ScrollableElement,
        tooltip::Tooltip,
    },
    prelude::*,
    *,
};

pub(super) fn field(name: String) -> Div {
    row()
        .min_h_10()
        .gap_2()
        .child(div().w_48().flex_shrink_0().child(name))
}

impl Analyzer {
    pub(super) fn toggle_navigation(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let mut prefs = self.prefs.clone();
        prefs.collapsed = !prefs.collapsed;
        self.change_preferences(prefs, w, cx);
    }

    pub(super) fn navigation(&self, c: Colors, cx: &mut Context<Self>) -> Div {
        let collapsed = self.prefs.collapsed;
        let toggle = if collapsed {
            tr!("expand")
        } else {
            tr!("collapse")
        };
        let item = |id: &'static str, page: Page, text: String, icon| {
            Button::new(id)
                .ghost()
                .icon(Icon::new(icon))
                .selected(self.page == page)
                .tooltip(text.clone())
                .accessibility_label(text.clone())
                .when(!collapsed, |b| b.label(text))
                .on_click(cx.listener(move |s, _, w, cx| s.navigate(page, w, cx)))
        };
        col()
            .w(px(if collapsed { 48. } else { 134. }))
            .flex_shrink_0()
            .bg(c.panel)
            .border_r_1()
            .border_color(c.line)
            .p_2()
            .gap_2()
            .child(
                Button::new("navigation")
                    .ghost()
                    .icon(Icon::new(if collapsed {
                        IconName::PanelLeftOpen
                    } else {
                        IconName::PanelLeftClose
                    }))
                    .accessibility_label(toggle.clone())
                    .tooltip(toggle)
                    .on_click(cx.listener(|s, _, w, cx| s.toggle_navigation(w, cx))),
            )
            .child(item(
                "overview-page",
                Page::Overview,
                tr!("overview"),
                IconName::Radio,
            ))
            .child(item(
                "packets-page",
                Page::Capture,
                tr!("capture"),
                IconName::List,
            ))
            .child(item(
                "analytics-page",
                Page::Analytics,
                tr!("analytics"),
                IconName::ChartLine,
            ))
            .child(item(
                "history-page",
                Page::History,
                tr!("recent_page"),
                IconName::Clock,
            ))
            .child(div().flex_1())
            .child(item(
                "settings-page",
                Page::Settings,
                tr!("settings"),
                IconName::Settings,
            ))
    }

    pub(super) fn settings(&self, c: Colors, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let p = &self.prefs;
        let heading = |name: String| {
            div()
                .mt_3()
                .mb_1()
                .pt_3()
                .border_t_1()
                .border_color(c.line)
                .child(label(name, c.dim))
        };
        let choice = |id: &'static str, text: String, selected: bool, prefs: Preferences| {
            Button::new(id)
                .small()
                .outline()
                .selected(selected)
                .label(text)
                .on_click(
                    cx.listener(move |s, _, w, cx| s.change_preferences(prefs.clone(), w, cx)),
                )
        };
        macro_rules! choices {
            ($field:ident,$name:expr,$options:expr) => {
                field($name).children($options.into_iter().map(|(id, text, value)| {
                    choice(
                        id,
                        text,
                        p.$field == value,
                        Preferences {
                            $field: value,
                            ..p.clone()
                        },
                    )
                }))
            };
        }
        let directory = p
            .export_dir
            .as_ref()
            .map(|d| d.display().to_string())
            .unwrap_or_else(|| tr!("default_folder"));
        let contents = col()
            .id("settings-view")
            .key_context("Settings")
            .tab_group()
            .track_focus(&self.settings_focus)
            .on_action(cx.listener(|s, _: &CheckForUpdates, _, cx| {
                s.settings_scroll.set_offset(Default::default());
                s.check_for_updates(cx);
                cx.notify();
            }))
            .on_action(cx.listener(|s, _: &ToggleUpdates, _, cx| {
                s.settings_scroll.set_offset(Default::default());
                s.toggle_updates(cx);
                cx.notify();
            }))
            .on_action(cx.listener(|s, _: &OpenReleaseNotes, _, cx| {
                cx.open_url(&s.updates.notes_url());
            }))
            .size_full()
            .overflow_y_scroll()
            .track_scroll(&self.settings_scroll)
            .child(
                col()
                    .max_w(rems(52.))
                    .p_6()
                    .flex_shrink_0()
                    .child(
                        row()
                            .justify_between()
                            .mb_3()
                            .child(
                                div()
                                    .text_xl()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(tr!("settings")),
                            )
                            .child(
                                choice(
                                    "reset",
                                    tr!("reset"),
                                    false,
                                    Preferences {
                                        labels: p.labels.clone(),
                                        ..Preferences::default()
                                    },
                                )
                                .tooltip(tr!("reset_preferences_hint")),
                            ),
                    )
                    .child(choices!(
                        language,
                        tr!("language"),
                        [
                            ("lang-system", tr!("system"), Language::System),
                            ("en", tr!("english"), Language::English),
                            ("zh-CN", tr!("chinese"), Language::Chinese)
                        ]
                    ))
                    .child(choices!(
                        theme,
                        tr!("theme"),
                        [
                            ("theme-system", tr!("system"), Appearance::System),
                            ("light", tr!("light"), Appearance::Light),
                            ("dark", tr!("dark"), Appearance::Dark)
                        ]
                    ))
                    .child(choices!(
                        startup,
                        tr!("startup"),
                        [
                            ("startup-overview", tr!("overview"), Page::Overview),
                            ("startup-capture", tr!("capture"), Page::Capture),
                            ("startup-analytics", tr!("analytics"), Page::Analytics),
                            ("startup-history", tr!("recent_page"), Page::History),
                            ("startup-settings", tr!("settings"), Page::Settings)
                        ]
                    ))
                    .child(heading(tr!("updates")))
                    .child(self.update_section(c, cx))
                    .child(heading(tr!("next_capture")))
                    .child(choices!(
                        channel,
                        tr!("default_channel"),
                        CHANNELS
                            .into_iter()
                            .zip(["all", "37", "38", "39"])
                            .map(|(ch, id)| (
                                id,
                                if ch == 0 {
                                    tr!("all_channels")
                                } else {
                                    ch.to_string()
                                },
                                ch
                            ))
                    ))
                    .child(choices!(
                        limit,
                        tr!("limit"),
                        LIMITS
                            .into_iter()
                            .zip(["10k", "50k", "100k", "500k"])
                            .map(|(n, id)| (id, n.to_string(), n))
                    ))
                    .child(choices!(
                        auto_scroll,
                        tr!("scroll"),
                        [
                            ("follow", tr!("enabled"), true),
                            ("stay", tr!("disabled"), false)
                        ]
                    ))
                    .child(heading(tr!("files")))
                    .child(
                        field(tr!("folder"))
                            .child(
                                div()
                                    .flex_1()
                                    .truncate()
                                    .child(directory.clone())
                                    .id("folder-path")
                                    .tooltip(move |w, cx| {
                                        Tooltip::new(directory.clone()).build(w, cx)
                                    }),
                            )
                            .child(
                                Button::new("choose-dir")
                                    .small()
                                    .outline()
                                    .label(tr!("choose"))
                                    .on_click(cx.listener(|_, _, w, cx| {
                                        let picker = file_picker(w);
                                        cx.spawn_in(w, async move |this, cx| {
                                            if let Some(dir) = picker.pick_folder().await {
                                                let _ = cx.update(|w, cx| {
                                                    this.update(cx, |s, cx| {
                                                        let mut prefs = s.prefs.clone();
                                                        prefs.export_dir =
                                                            Some(dir.path().to_owned());
                                                        s.change_preferences(prefs, w, cx);
                                                    })
                                                });
                                            }
                                        })
                                        .detach();
                                    })),
                            )
                            .when(p.export_dir.is_some(), |v| {
                                v.child(choice(
                                    "clear-folder",
                                    tr!("reset_folder"),
                                    false,
                                    Preferences {
                                        export_dir: None,
                                        ..p.clone()
                                    },
                                ))
                            }),
                    )
                    .child(
                        field(tr!("recovery")).child(
                            Button::new("open-history")
                                .outline()
                                .small()
                                .label(tr!("manage_recovery"))
                                .on_click(
                                    cx.listener(|s, _, w, cx| s.navigate(Page::History, w, cx)),
                                ),
                        ),
                    ),
            );
        div()
            .relative()
            .size_full()
            .child(contents)
            .vertical_scrollbar(&self.settings_scroll)
    }
}
