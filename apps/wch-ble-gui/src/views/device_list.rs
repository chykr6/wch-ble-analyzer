use crate::{
    app::Analyzer,
    components::{col, row},
    settings::marker,
    state::device_list::Column,
    theme::colors,
};
use gpui_kit::component::{
    ActiveTheme, Icon, IconName, Sizable,
    button::{Button, ButtonVariants},
    input::Input,
    scroll::Scrollbar,
    tooltip::Tooltip,
};
use gpui_kit::{prelude::*, *};
use wch_ble_core::{DEVICE_LIMIT, DeviceKey};

fn lane(column: Column) -> Div {
    let width = match column {
        Column::Name | Column::Address => return div().flex_1().min_w_0(),
        Column::Vendor => 6.25,
        Column::Rssi => 3.5,
        Column::Count => 4.25,
        Column::Last => 5.75,
    };
    div().w(rems(width)).flex_shrink_0()
}

fn number(column: Column, value: String) -> Div {
    lane(column)
        .text_right()
        .font_family("Consolas")
        .truncate()
        .child(value)
}

impl Analyzer {
    fn device_header(&self, cx: &mut Context<Self>) -> Div {
        let c = colors(cx);
        let header = |column, mut title: String| {
            if column == self.list.sort.column {
                title.push(if self.list.sort.descending {
                    '↓'
                } else {
                    '↑'
                });
            }
            Button::new(("device-sort", column as usize))
                .xsmall()
                .ghost()
                .compact()
                .label(title)
                .on_click(cx.listener(move |s, _, _, cx| {
                    s.list.sort.toggle(column);
                    s.refresh_list(cx);
                    s.list.reset_scroll();
                    cx.notify();
                }))
        };
        let numeric = |column, title| {
            lane(column)
                .flex()
                .justify_end()
                .child(header(column, title))
        };
        row()
            .px_3()
            .h_8()
            .flex_shrink_0()
            .bg(c.panel)
            .child(
                lane(Column::Name)
                    .flex()
                    .gap_1()
                    .child(header(Column::Name, tr!("list_name")))
                    .child(header(Column::Address, tr!("address"))),
            )
            .child(
                lane(Column::Vendor)
                    .flex()
                    .child(header(Column::Vendor, tr!("list_vendor"))),
            )
            .child(numeric(Column::Rssi, "RSSI".into()))
            .child(numeric(Column::Count, tr!("list_count")))
            .child(numeric(Column::Last, tr!("list_last")))
    }

    fn device_row(&self, key: &DeviceKey, cx: &mut Context<Self>) -> AnyElement {
        let Some(stats) = self.session.devices.devices.get(key) else {
            return div().h_12().into_any_element();
        };
        let c = colors(cx);
        let hover = cx.theme().list_hover;
        let selected = self.session.device.as_ref() == Some(key);
        let label = self.prefs.label(key);
        let name = match (label.alias.is_empty(), stats.name.is_empty()) {
            (true, true) => tr!("unnamed"),
            (true, false) => stats.name.clone(),
            (false, true) => label.alias,
            (false, false) => format!("{} · {}", label.alias, stats.name),
        };
        let vendor = if stats.vendor.is_empty() {
            "—".to_owned()
        } else {
            stats.vendor.clone()
        };
        let tip = format!("{name} · {vendor}");
        let origin = self.session.packets[0].us;
        let time = (stats.last_us as i128 - origin as i128) as f64 / 1e6;
        let target = key.clone();
        row()
            .id(SharedString::from(format!(
                "device-{}-{}",
                key.mac, key.random
            )))
            .h_12()
            .w_full()
            .px_3()
            .border_b_1()
            .border_color(c.line)
            .when(selected, |v| v.bg(c.selected))
            .when(!selected, |v| v.hover(move |v| v.bg(hover)))
            .child(
                lane(Column::Name)
                    .pr_2()
                    .child(
                        row()
                            .gap_1()
                            .when_some(marker(label.color), |v, color| {
                                v.child(div().size_2().rounded_full().bg(color).flex_shrink_0())
                            })
                            .when(label.favorite, |v| v.child("★"))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_weight(FontWeight::MEDIUM)
                                    .child(name),
                            ),
                    )
                    .child(
                        div()
                            .font_family("Consolas")
                            .text_color(c.dim)
                            .text_xs()
                            .child(key.mac.clone()),
                    ),
            )
            .child(
                lane(Column::Vendor)
                    .child(div().truncate().child(vendor))
                    .child(div().text_color(c.dim).text_xs().child(if key.random {
                        tr!("list_random")
                    } else {
                        tr!("list_public")
                    })),
            )
            .child(number(
                Column::Rssi,
                stats.rssi.map_or_else(|| "—".into(), |r| r.to_string()),
            ))
            .child(number(Column::Count, stats.n.to_string()))
            .child(number(Column::Last, format!("{time:.3}")))
            .tooltip(move |w, cx| Tooltip::new(tip.clone()).build(w, cx))
            .on_click(cx.listener(move |s, event: &ClickEvent, w, cx| {
                if !s.session.devices.devices.contains_key(&target) {
                    return;
                }
                let double = event.click_count() == 2 && s.session.device.as_ref() == Some(&target);
                s.select_device(target.clone(), w, cx);
                if double {
                    s.open_device(w, cx);
                }
            }))
            .into_any_element()
    }

    pub(super) fn device_list(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let c = colors(cx);
        let shown = self.list.rows.len();
        let total = self.session.devices.devices.len();
        let skipped = self.session.devices.skipped;
        let body = if shown == 0 {
            let message = if total > 0 {
                tr!("list_none")
            } else if self.active() {
                tr!("waiting")
            } else if self.session.packets.is_empty() {
                tr!("empty_hint")
            } else {
                tr!("list_no_ads")
            };
            col()
                .flex_1()
                .items_center()
                .justify_center()
                .text_color(c.dim)
                .child(message)
        } else {
            let list = uniform_list(
                "device-list",
                shown,
                cx.processor(|s, range: std::ops::Range<usize>, _, cx| {
                    range.map(|ix| s.device_row(&s.list.rows[ix], cx)).collect()
                }),
            )
            .track_scroll(&self.list.scroll)
            .size_full();
            div()
                .relative()
                .flex_1()
                .min_h_0()
                .overflow_hidden()
                .child(list)
                .child(Scrollbar::vertical(&self.list.scroll))
        };
        col()
            .size_full()
            .min_w_0()
            .text_sm()
            .child(
                row()
                    .p_3()
                    .gap_2()
                    .child(
                        div().flex_1().min_w_0().child(
                            Input::new(&self.list.search)
                                .aria_label(tr!("device_search"))
                                .prefix(Icon::new(IconName::Search).small())
                                .cleanable(true),
                        ),
                    )
                    .child(div().text_color(c.dim).child(tr!(
                        "list_total",
                        shown = shown,
                        total = total
                    ))),
            )
            .child(self.device_header(cx))
            .child(body)
            .child(
                row()
                    .px_3()
                    .h_8()
                    .flex_shrink_0()
                    .text_xs()
                    .text_color(c.dim)
                    .border_t_1()
                    .border_color(c.line)
                    .justify_between()
                    .map(|v| {
                        if skipped > 0 {
                            v.text_color(cx.theme().warning).child(tr!(
                                "list_skipped",
                                limit = DEVICE_LIMIT,
                                n = skipped
                            ))
                        } else {
                            v.child(tr!("list_hint"))
                                .child(tr!("list_limit", limit = DEVICE_LIMIT))
                        }
                    }),
            )
            .into_any_element()
    }
}
