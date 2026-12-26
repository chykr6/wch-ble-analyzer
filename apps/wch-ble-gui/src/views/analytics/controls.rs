use super::*;
use crate::{
    components::{col, label, row},
    settings::marker,
    theme::{Colors, colors},
    views::overview::identity,
};
use gpui_kit::{
    component::{
        ActiveTheme, Disableable, Selectable, Sizable,
        button::{Button, ButtonVariants},
        h_resizable,
        input::Input,
        resizable_panel,
        tooltip::Tooltip,
    },
    prelude::*,
};

fn button(id: &'static str, text: impl Into<SharedString>) -> Button {
    Button::new(id).small().ghost().label(text)
}
fn band(c: Colors) -> Div {
    row()
        .flex_shrink_0()
        .px_2()
        .gap_1()
        .h_9()
        .border_b_1()
        .border_color(c.line)
}
fn format_span(span: Span, origin: i128) -> String {
    let format = |t: i128| {
        let x = t - origin;
        format!(
            "{}{}.{:06}",
            if x < 0 { "-" } else { "" },
            x.abs() / 1000000,
            x.abs() % 1000000
        )
    };
    format!("[{}, {}) s", format(span.start), format(span.end))
}
impl Analyzer {
    pub(crate) fn series_style(&self, key: Option<&DeviceKey>, cx: &App) -> (usize, Hsla, String) {
        let c = colors(cx);
        let Some(key) = key else {
            return (0, c.blue, tr!("combined"));
        };
        let i = self
            .analytics
            .filters
            .devices
            .iter()
            .position(|k| k == key)
            .unwrap_or_default();
        let label = self.prefs.label(key);
        let name = if label.alias.is_empty() {
            self.session
                .devices
                .devices
                .get(key)
                .map(|d| d.name.clone())
                .unwrap_or_default()
        } else {
            label.alias
        };
        let palette = [
            marker(1).unwrap_or(c.blue),
            marker(2).unwrap_or(c.accent),
            marker(3).unwrap_or(cx.theme().warning),
            c.red,
        ];
        let ink = marker(label.color).unwrap_or_else(|| {
            let assigned = self
                .analytics
                .filters
                .devices
                .iter()
                .map(|k| self.prefs.label(k).color)
                .collect::<Vec<_>>();
            let index = assigned[..i].iter().filter(|&&v| v == 0).count();
            palette
                .into_iter()
                .filter(|&v| !assigned.iter().any(|&m| marker(m) == Some(v)))
                .nth(index)
                .unwrap_or(palette[i])
        });
        (i, ink, format!("{}  {}", name, identity(key)))
    }
    fn comparisons(&self, c: Colors, cx: &mut Context<Self>) -> Div {
        let a = &self.analytics;
        let mut panel = col().size_full().overflow_hidden().bg(c.panel).child(
            band(c)
                .child(label(tr!("compare", n = a.filters.devices.len()), c.ink))
                .child(div().flex_1())
                .child(
                    button("clear-series", tr!("reset_folder"))
                        .disabled(a.filters.devices.is_empty())
                        .on_click(cx.listener(|s, _, _, cx| {
                            s.set_scope(
                                Filters {
                                    devices: vec![],
                                    hidden: vec![],
                                    ..s.analytics.filters.clone()
                                },
                                cx,
                            );
                        })),
                ),
        );
        if a.filters.devices.is_empty() {
            panel = panel.child(
                band(c)
                    .child(label("● ━", c.blue))
                    .child(label(tr!("combined"), c.dim)),
            );
        }
        for (i, k) in a.filters.devices.iter().enumerate() {
            let (_, ink, name) = self.series_style(Some(k), cx);
            let hidden = a.filters.hidden.contains(k);
            let key = k.clone();
            let solo = k.clone();
            let remove = k.clone();
            panel =
                panel.child(
                    row()
                        .h_8()
                        .px_1()
                        .flex_shrink_0()
                        .child(
                            Button::new(("legend", i))
                                .small()
                                .ghost()
                                .selected(!hidden)
                                .label(if hidden {
                                    "○"
                                } else {
                                    ["●", "■", "+", "▲"][i]
                                })
                                .text_color(ink)
                                .tooltip(tr!("visibility"))
                                .on_click(cx.listener(move |s, _, _, cx| {
                                    let mut f = s.analytics.filters.clone();
                                    if hidden {
                                        f.hidden.retain(|v| v != &key);
                                    } else {
                                        f.hidden.push(key.clone());
                                    }
                                    s.set_scope(f, cx)
                                })),
                        )
                        .child(
                            label(name.clone(), if hidden { c.dim } else { c.ink })
                                .pl_1()
                                .flex_1()
                                .truncate()
                                .id(("series", i))
                                .tooltip(move |w, cx| Tooltip::new(name.clone()).build(w, cx)),
                        )
                        .child(
                            Button::new(("solo", i))
                                .small()
                                .ghost()
                                .label(tr!("solo"))
                                .on_click(cx.listener(move |s, _, _, cx| {
                                    let mut f = s.analytics.filters.clone();
                                    f.hidden =
                                        f.devices.iter().filter(|k| *k != &solo).cloned().collect();
                                    s.set_scope(f, cx)
                                })),
                        )
                        .child(
                            Button::new(("remove-series", i))
                                .small()
                                .ghost()
                                .label("×")
                                .tooltip(tr!("remove_series"))
                                .on_click(cx.listener(move |s, _, _, cx| {
                                    s.compare_device(remove.clone(), cx)
                                })),
                        ),
                );
        }
        panel = panel.child(
            div().p_2().flex_shrink_0().child(
                Input::new(&a.list.search)
                    .aria_label(tr!("device_search"))
                    .small()
                    .cleanable(true),
            ),
        );
        let list = uniform_list(
            "compare-devices",
            a.list.rows.len(),
            cx.processor(move |s, range: std::ops::Range<usize>, _, cx| {
                range
                    .map(|i| {
                        let key = s.analytics.list.rows[i].clone();
                        let meta = s.prefs.label(&key);
                        let d = &s.session.devices.devices[&key];
                        let name = if meta.alias.is_empty() {
                            if d.name.is_empty() {
                                tr!("unnamed")
                            } else {
                                d.name.clone()
                            }
                        } else {
                            format!("{}   {}", meta.alias, d.name)
                        };
                        let selected = s.analytics.filters.devices.contains(&key);
                        let enabled = selected
                            || s.analytics.filters.devices.len()
                                < wch_ble_core::analytics::MAX_DEVICES;
                        col()
                            .id(SharedString::from(format!(
                                "compare-{}-{}",
                                key.mac, key.random
                            )))
                            .w_full()
                            .h_12()
                            .px_3()
                            .justify_center()
                            .border_b_1()
                            .border_color(c.line)
                            .bg(if selected { c.selected } else { c.panel })
                            .when(enabled, |v| {
                                v.cursor_pointer().hover(move |v| v.bg(c.selected))
                            })
                            .child(
                                row()
                                    .gap_2()
                                    .child(label(
                                        if selected { "✓" } else { "+" },
                                        marker(meta.color).unwrap_or(c.dim),
                                    ))
                                    .child(
                                        label(name, if enabled { c.ink } else { c.dim })
                                            .truncate()
                                            .flex_1(),
                                    )
                                    .child(label(d.n.to_string(), c.dim)),
                            )
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .text_color(c.dim)
                                    .child(identity(&key)),
                            )
                            .on_click(
                                cx.listener(move |s, _, _, cx| s.compare_device(key.clone(), cx)),
                            )
                    })
                    .collect()
            }),
        )
        .track_scroll(&a.list.scroll)
        .w_full()
        .min_h_0()
        .flex_1();
        panel
            .when(a.list.rows.is_empty(), |v| {
                v.child(label(tr!("list_none"), c.dim).px_2())
            })
            .child(list)
    }
    fn scope_bar(&self, c: Colors, cx: &mut Context<Self>) -> Div {
        let f = &self.analytics.filters;
        let q = f
            .expression
            .clone()
            .filter(|q| !q.is_empty())
            .unwrap_or_else(|| "—".into());
        band(c)
            .child(
                button("inherit", tr!("capture_scope"))
                    .tooltip(tr!("inherit_tip"))
                    .on_click(
                        cx.listener(|s, _, _, cx| s.set_scope(s.inherited_filters(false), cx)),
                    ),
            )
            .child(
                button("session", tr!("whole_session"))
                    .selected(*f == Filters::default() && self.analytics.selection.is_none())
                    .on_click(cx.listener(|s, _, _, cx| s.set_scope(Filters::default(), cx))),
            )
            .child(
                button("expression", tr!("expression"))
                    .selected(f.expression.is_some())
                    .on_click(cx.listener(|s, _, _, cx| {
                        s.set_scope(
                            Filters {
                                expression: s
                                    .analytics
                                    .filters
                                    .expression
                                    .is_none()
                                    .then(|| s.session.query.clone()),
                                ..s.analytics.filters.clone()
                            },
                            cx,
                        )
                    })),
            )
            .child(
                label(q.clone(), c.dim)
                    .flex_1()
                    .truncate()
                    .id("query-info")
                    .tooltip(move |w, cx| Tooltip::new(q.clone()).build(w, cx)),
            )
            .child(label("CH", c.dim))
            .child(
                button("any-channel", tr!("all_channels"))
                    .selected(f.channels.is_empty())
                    .on_click(cx.listener(|s, _, _, cx| {
                        s.set_scope(
                            Filters {
                                channels: vec![],
                                ..s.analytics.filters.clone()
                            },
                            cx,
                        )
                    })),
            )
            .children([37u8, 38, 39].map(|ch| {
                Button::new(("analysis-ch", ch as usize))
                    .small()
                    .ghost()
                    .label(ch.to_string())
                    .selected(f.channels.contains(&ch))
                    .on_click(cx.listener(move |s, _, _, cx| {
                        let mut f = s.analytics.filters.clone();
                        if f.channels.contains(&ch) {
                            f.channels.retain(|v| *v != ch);
                        } else {
                            f.channels.push(ch);
                        }
                        s.set_scope(f, cx)
                    }))
            }))
            .child(
                button("previous-scope", tr!("undo_scope"))
                    .disabled(self.analytics.history.is_empty())
                    .on_click(cx.listener(|s, _, _, cx| {
                        if let Some((f, selection)) = s.analytics.history.pop() {
                            s.analytics.filters = f;
                            s.analytics.selection = selection;
                            s.recalculate(cx);
                        }
                    })),
            )
    }
    fn timeline(&self, c: Colors, cx: &mut Context<Self>) -> Div {
        let a = &self.analytics;
        let window = a.data.as_ref().and_then(|d| d.window);
        let origin = i128::from(self.session.packets[0].us);
        let span = a
            .selection
            .or(window)
            .map(|v| format_span(v, origin))
            .unwrap_or_default();
        let scope = if a.selection.is_some() {
            tr!("selected_span")
        } else if a.filters.window.is_some() {
            tr!("window_span")
        } else {
            tr!("full_span")
        };
        band(c)
            .child(
                label(format!("{scope}  {span}"), c.ink)
                    .flex_1()
                    .truncate()
                    .id("current-range")
                    .tooltip(move |w, cx| Tooltip::new(format!("{scope}  {span}")).build(w, cx)),
            )
            .when(a.selection.is_some(), |v| {
                v.child(
                    button("deselect", "×")
                        .tooltip(tr!("clear_span"))
                        .on_click(cx.listener(|s, _, _, cx| {
                            s.analytics.cancel_lookup();
                            s.analytics.selection = None;
                            cx.notify()
                        })),
                )
            })
            .child(
                button("pan-left", "←")
                    .tooltip(tr!("pan_left"))
                    .on_click(cx.listener(|s, _, _, cx| s.pan(-1, cx))),
            )
            .child(
                button("zoom-out", "−")
                    .tooltip(tr!("zoom_out"))
                    .on_click(cx.listener(|s, _, _, cx| s.zoom(2., cx))),
            )
            .child(
                button("zoom-in", "+")
                    .tooltip(tr!("zoom_in"))
                    .on_click(cx.listener(|s, _, _, cx| s.zoom(0.5, cx))),
            )
            .child(
                button("pan-right", "→")
                    .tooltip(tr!("pan_right"))
                    .on_click(cx.listener(|s, _, _, cx| s.pan(1, cx))),
            )
            .child(
                button("fit", tr!("fit_range"))
                    .tooltip("F6")
                    .on_click(cx.listener(|s, _, _, cx| s.fit_plot(cx))),
            )
            .child(
                button("inspect-range", tr!("view_packets"))
                    .primary()
                    .tooltip("F9")
                    .disabled(window.is_none() || self.filtering())
                    .on_click(cx.listener(|s, _, w, cx| s.inspect_window(w, cx))),
            )
    }
    pub(crate) fn analysis_view(
        &self,
        c: Colors,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        if self.session.packets.is_empty() {
            return col()
                .size_full()
                .justify_center()
                .items_center()
                .gap_3()
                .child(div().text_lg().child(tr!("analytics")))
                .child(label(tr!("empty_hint"), c.dim))
                .child(
                    row()
                        .gap_2()
                        .child(
                            button(
                                "analysis-start",
                                if self.active() {
                                    tr!("stop")
                                } else {
                                    tr!("start")
                                },
                            )
                            .primary()
                            .disabled(self.file_busy && !self.active())
                            .on_click(cx.listener(|s, _, w, cx| s.request_capture(w, cx))),
                        )
                        .child(
                            button("analysis-open", tr!("open"))
                                .outline()
                                .disabled(self.active() || self.file_busy)
                                .on_click(cx.listener(|s, _, w, cx| s.choose_file(false, w, cx))),
                        ),
                )
                .into_any_element();
        }
        let a = &self.analytics;
        let tabs = band(c)
            .children(
                [
                    (Chart::Rssi, tr!("chart_signal")),
                    (Chart::Interval, tr!("chart_interval")),
                    (Chart::Rate, tr!("chart_rate")),
                    (Chart::Channels, tr!("chart_channels")),
                    (Chart::Crc, tr!("chart_crc")),
                ]
                .into_iter()
                .map(|(chart, name)| {
                    Button::new(("chart", chart as usize))
                        .small()
                        .ghost()
                        .label(name)
                        .selected(chart == a.chart)
                        .on_click(cx.listener(move |s, _, _, cx| {
                            s.analytics.cancel_lookup();
                            s.analytics.chart = chart;
                            cx.notify()
                        }))
                }),
            )
            .child(div().flex_1())
            .child(
                label(
                    tr!(
                        "raw_count",
                        n = a.data.as_ref().map_or(0, |d| d.ids.len()),
                        end = a.boundary
                    ),
                    c.dim,
                )
                .truncate(),
            );
        let content = col()
            .size_full()
            .min_w_0()
            .overflow_hidden()
            .child(tabs)
            .child(self.timeline(c, cx))
            .map(|v| {
                if self.session.visible_len() == 0
                    || a.data.as_ref().is_some_and(|d| d.ids.is_empty())
                {
                    v.child(
                        col()
                            .flex_1()
                            .justify_center()
                            .items_center()
                            .child(tr!("no_match")),
                    )
                } else {
                    v.child(self.plot(c, cx))
                }
            })
            .child(
                label(
                    if a.chart.timeline() {
                        tr!("plot_help")
                    } else {
                        tr!("category_help")
                    },
                    c.dim,
                )
                .px_3()
                .py_1()
                .flex_shrink_0(),
            )
            .child(
                label(tr!("plot_basis"), c.dim)
                    .px_3()
                    .pb_2()
                    .flex_shrink_0(),
            );
        col()
            .size_full()
            .child(self.scope_bar(c, cx))
            .child(
                div().flex_1().min_h_0().child(
                    h_resizable("analysis-workspace")
                        .with_state(&a.split)
                        .child(
                            resizable_panel()
                                .size(px(252.))
                                .size_range(px(212.)..px(320.))
                                .fixed()
                                .child(self.comparisons(c, cx)),
                        )
                        .child(
                            resizable_panel()
                                .size_range(px(610.)..Pixels::MAX)
                                .child(content),
                        ),
                ),
            )
            .into_any_element()
    }
    pub(crate) fn projection_bar(&self, c: Colors, cx: &mut Context<Self>) -> Div {
        band(c)
            .child(label(tr!("drill", n = self.session.rows().len()), c.ink))
            .child(div().flex_1())
            .child(
                button("remove-analysis", tr!("restore_rows"))
                    .tooltip("Ctrl+Shift+Backspace")
                    .on_click(cx.listener(|s, _, w, cx| {
                        s.restore_packets();
                        s.navigate(Page::Capture, w, cx)
                    })),
            )
            .child(
                button("back-analysis", tr!("analytics"))
                    .outline()
                    .tooltip("Ctrl+4")
                    .on_click(cx.listener(|s, _, w, cx| s.navigate(Page::Analytics, w, cx))),
            )
    }
}
