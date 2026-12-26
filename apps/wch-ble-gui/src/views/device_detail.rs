use crate::{
    app::Analyzer,
    components::{col, label, row},
    theme::{Colors, colors},
};
use gpui_kit::{component::chart::LineChart, prelude::*, *};
use wch_ble_core::{DeviceStats, Packet, WINDOW};

impl Analyzer {
    pub(super) fn device_detail(&self, cx: &mut Context<Self>) -> AnyElement {
        let c = colors(cx);
        let Some((key, stats)) = self.session.device.as_ref().and_then(|key| {
            self.session
                .devices
                .devices
                .get(key)
                .map(|stats| (key, stats))
        }) else {
            return div()
                .text_color(c.dim)
                .child(tr!("select_device_detail"))
                .into_any_element();
        };
        let origin = self.session.packets[0].us;
        let seconds = |us: u64| format!("{:.6}", (us as i128 - origin as i128) as f64 / 1e6);
        let packet = &self.session.packets[stats.latest].decoded();
        col()
            .w_full()
            .flex_shrink_0()
            .gap_2()
            .text_sm()
            .when(key.random, |v| {
                v.child(div().text_color(c.dim).child(tr!("random_association")))
            })
            .child(
                row()
                    .justify_between()
                    .child(label(tr!("seen_relative"), c.dim))
                    .child(label(tr!("packets", n = stats.n), c.ink)),
            )
            .child(div().font_family("Consolas").child(format!(
                "{} → {} s",
                seconds(stats.first_us),
                seconds(stats.last_us)
            )))
            .child(div().h_px().bg(c.line))
            .child(signal(stats, c))
            .child(div().h_px().bg(c.line))
            .child(intervals(stats, c))
            .child(div().h_px().bg(c.line))
            .child(label(
                format!(
                    "{}   /   #{}    {}    CH {}",
                    tr!("ad"),
                    stats.latest + 1,
                    packet.kind,
                    packet.ch
                ),
                c.ink,
            ))
            .child(ad_fields(packet, c))
            .child(pdu_bytes(packet, c))
            .into_any_element()
    }
}

fn signal(stats: &DeviceStats, c: Colors) -> Div {
    let n = stats.trend.len();
    let title = tr!("signal_window", n = n, limit = WINDOW);
    let mut pane = col().gap_1().child(
        row()
            .justify_between()
            .child(label(tr!("signal_current", n = stats.samples), c.ink))
            .child(
                stats
                    .rssi
                    .map(|v| format!("{v} dBm"))
                    .unwrap_or_else(|| tr!("detail_unavailable")),
            ),
    );
    if let (Some(min), Some(mean), Some(max)) = (stats.min, stats.mean(), stats.max) {
        pane = pane.child(
            row()
                .justify_between()
                .child(label(tr!("signal_summary"), c.dim))
                .child(format!("{min} / {mean:.1} / {max} dBm")),
        );
    }
    pane = pane.child(label(title.clone(), c.dim));
    if n < 2 {
        return pane.child(tr!("detail_unavailable"));
    }
    // Keep a non-degenerate scale for constant signals and include negative values.
    let low = f64::from(*stats.trend.iter().min().unwrap()) - 2.;
    let high = f64::from(*stats.trend.iter().max().unwrap()) + 2.;
    pane.child(
        div().h_24().w_full().child(
            LineChart::new(stats.trend.iter().copied().enumerate())
                .accessibility_label(title)
                .appear(false)
                .linear()
                .x(|(i, _)| format!("#{}", i + 1))
                .x_axis(false)
                .y(|(_, v)| f64::from(*v))
                .y_domain(low, high)
                .y_axis(true)
                .y_tick_count(3)
                .y_padding(0., 0.)
                .name("RSSI")
                .tooltip_value(|_, v| format!("{v} dBm").into()),
        ),
    )
}

fn intervals(stats: &DeviceStats, c: Colors) -> Div {
    let line = |ch: String, packets: String, gaps: String, median: String, jitter: String| {
        row()
            .gap_1()
            .child(div().w_8().child(ch))
            .child(div().w_16().text_right().child(packets))
            .child(div().w_12().text_right().child(gaps))
            .child(div().flex_1().text_right().child(median))
            .child(div().flex_1().text_right().child(jitter))
    };
    let ms = |value: Option<f64>| {
        value
            .map(|us| format!("{:.3}", us / 1000.))
            .unwrap_or_else(|| tr!("detail_unavailable"))
    };
    col()
        .gap_1()
        .child(label(tr!("interval_title"), c.ink))
        .child(
            line(
                "CH".into(),
                tr!("interval_packets"),
                tr!("interval_samples"),
                tr!("interval_median"),
                tr!("interval_jitter"),
            )
            .text_xs()
            .text_color(c.dim),
        )
        .children(stats.counts.iter().enumerate().map(|(i, count)| {
            let channel = 37 + i as u8;
            let (n, median, jitter) = stats.interval(channel);
            line(
                channel.to_string(),
                count.to_string(),
                n.to_string(),
                ms(median),
                ms(jitter),
            )
        }))
        .child(
            div()
                .text_xs()
                .text_color(c.dim)
                .child(tr!("interval_method", limit = WINDOW + 1)),
        )
}

pub(super) fn ad_fields(p: &Packet, c: Colors) -> Div {
    let mut fields = col().flex_shrink_0().gap_1();
    let Some(ad) = p.fields["ad"].as_array().filter(|ad| !ad.is_empty()) else {
        return fields.child(tr!("detail_unavailable"));
    };
    if !p.name.is_empty() {
        fields = fields.child(p.name.clone());
    }
    for field in ad {
        let ty = field["type"].as_u64().unwrap_or_default();
        let title = match ty {
            1 => tr!("flags"),
            8 | 9 => tr!("name"),
            255 => tr!("manufacturer"),
            22 => tr!("service"),
            _ => tr!("structure"),
        };
        let company = field["company_id"]
            .as_u64()
            .map(|id| format!("    0x{id:04X}"))
            .unwrap_or_default();
        fields = fields.child(label(format!("0x{ty:02X}    {title}{company}"), c.dim));
        let hex = field["hex"].as_str().unwrap_or_default();
        fields = fields.children(hex.as_bytes().chunks(30).map(|chunk| {
            div()
                .font_family("Consolas")
                .text_xs()
                .child(String::from_utf8_lossy(chunk).into_owned())
        }));
    }
    fields
}

pub(super) fn pdu_bytes(p: &Packet, c: Colors) -> Div {
    col()
        .flex_shrink_0()
        .gap_1()
        .child(div().h_px().bg(c.line))
        .child(label(tr!("bytes", n = p.pdu.len()), c.dim))
        .children(p.pdu.chunks(8).enumerate().map(|(i, chunk)| {
            let ascii: String = chunk
                .iter()
                .map(|&v| if v.is_ascii_graphic() { v as char } else { '.' })
                .collect();
            let hex: String = chunk.iter().map(|v| format!("{v:02X} ")).collect();
            row()
                .font_family("Consolas")
                .text_xs()
                .child(
                    div()
                        .w_6()
                        .text_color(c.dim)
                        .child(format!("{:02X}", i * 8)),
                )
                .child(div().w(rems(10.)).child(hex))
                .child(ascii)
        }))
}
