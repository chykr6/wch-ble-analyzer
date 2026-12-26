//! Draw only the bounded analytics bins. Plotting and hit testing use the same
//! measured scale, in GPUI logical pixels, including at fractional display DPI.
use crate::{app::Analyzer, components::col, theme::Colors};
use gpui_kit::{prelude::*, *};
use std::{cell::Cell, rc::Rc, sync::Arc};
use wch_ble_core::{
    DeviceKey,
    analytics::{Analysis, Span, TimeBin},
};

#[derive(Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Chart {
    #[default]
    Rssi,
    Rate,
    Crc,
    Channels,
    Interval,
}

#[derive(Default, Clone, Copy)]
pub(crate) struct Cursor {
    position: Option<Point<Pixels>>,
    anchor: Option<(Chart, Pixels, i128)>,
}

impl Cursor {
    pub(super) fn dragging(&self) -> bool {
        self.anchor.is_some()
    }
}

impl Chart {
    pub(super) fn timeline(self) -> bool {
        matches!(self, Self::Rssi | Self::Rate | Self::Crc)
    }

    fn summary(self, data: &Analysis) -> String {
        let n = data.ids.len();
        match self {
            Self::Rssi => {
                let samples: usize = data.rssi.iter().map(|s| s.samples).sum();
                let sum: f64 = data
                    .rssi
                    .iter()
                    .map(|s| s.mean.unwrap_or_default() * s.samples as f64)
                    .sum();
                let (min, max) = signal_limits(data);
                tr!(
                    "plot_signal",
                    n = samples,
                    values = signal_values(min, sum / samples.max(1) as f64, max)
                )
            }
            Self::Crc => tr!(
                "plot_crc",
                ratio = ratio(data.crc, data.checked),
                radio = data.radio,
                missing = data.missing
            ),
            Self::Rate => tr!("plot_rate", n = n, step = data.step_us / 1_000_000),
            Self::Channels => tr!("plot_channels", n = n),
            Self::Interval => {
                let ms = |us: Option<f64>| {
                    us.map_or_else(|| "—".into(), |v| format!("{:.4} ms", v / 1000.))
                };
                tr!(
                    "plot_gaps",
                    n = data.interval.samples,
                    median = ms(data.interval.median),
                    mad = ms(data.interval.mad)
                )
            }
        }
    }

    fn empty(self, d: &Analysis) -> Option<String> {
        if d.ids.is_empty() {
            return Some(tr!("no_match"));
        }
        match self {
            Self::Rssi if d.rssi.iter().all(|s| s.samples == 0) => Some(tr!("plot_no_signal")),
            Self::Crc if d.checked == 0 => Some(tr!("plot_crc_empty")),
            Self::Interval if d.interval.samples == 0 => Some(tr!("plot_gap_empty")),
            _ => None,
        }
    }
}

fn ratio(n: usize, total: usize) -> String {
    let percent = if total == 0 {
        tr!("plot_unknown")
    } else if n > 0 && n * 10_000 < total {
        format!("{:.5}%", n as f64 * 100. / total as f64)
    } else {
        format!("{:.2}%", n as f64 * 100. / total as f64)
    };
    format!("{n} / {total}  ({percent})")
}

fn signal_limits(d: &Analysis) -> (Option<i8>, Option<i8>) {
    (
        d.rssi.iter().filter_map(|s| s.min).min(),
        d.rssi.iter().filter_map(|s| s.max).max(),
    )
}

fn signal_values(min: Option<i8>, mean: f64, max: Option<i8>) -> String {
    match (min, max) {
        (Some(min), Some(max)) => format!("{min} / {mean:.1} / {max}"),
        _ => "—".into(),
    }
}

// Convert differences only. An absolute timestamp can exceed f64 integer precision.
fn decimal(value: i128, digits: usize) -> String {
    let sign = if value < 0 { "-" } else { "" };
    let scale = 10_i128.pow(digits as u32);
    let value = value.abs();
    let s = format!("{sign}{}.{:0digits$}", value / scale, value % scale);
    s.trim_end_matches('0').trim_end_matches('.').to_owned()
}

fn bin_label(span: Span, origin: i128, gaps: bool) -> String {
    let (digits, unit) = if gaps { (3, "ms") } else { (6, "s") };
    tr!(
        "plot_bin",
        start = decimal(span.start - origin, digits),
        end = decimal(span.end - origin, digits),
        unit = unit
    )
}

#[derive(Clone, Copy)]
struct Scale {
    bounds: Bounds<Pixels>,
    domain: Span,
    low: f32,
    step: f32,
    ticks: usize,
}

impl Scale {
    fn new(bounds: Bounds<Pixels>, rem: Pixels, chart: Chart, d: &Analysis, window: Span) -> Self {
        let bounds = Bounds::new(
            bounds.origin + point(rem * 4., rem * 1.5),
            size(
                (bounds.size.width - rem * 6.5).max(px(1.)),
                (bounds.size.height - rem * 3.5).max(px(1.)),
            ),
        );
        let domain = match chart {
            Chart::Interval => Span {
                start: d.interval.bins.first().map_or(0, |b| b.span.start),
                end: d.interval.bins.last().map_or(1, |b| b.span.end),
            },
            Chart::Channels => Span {
                start: 0,
                end: d.channels.len().max(1) as i128,
            },
            _ => window,
        };
        let (low, high) = match chart {
            Chart::Rssi => {
                let (lo, hi) = signal_limits(d);
                (lo.unwrap_or(-90) as f32 - 2., hi.unwrap_or(-40) as f32 + 2.)
            }
            Chart::Rate => (
                0.,
                d.time.iter().map(|b| b.ids.len()).max().unwrap_or(0) as f32,
            ),
            Chart::Channels => (
                0.,
                d.channels.iter().map(|b| b.ids.len()).max().unwrap_or(0) as f32,
            ),
            Chart::Interval => (
                0.,
                d.interval
                    .bins
                    .iter()
                    .map(|b| b.ids.len())
                    .max()
                    .unwrap_or(0) as f32,
            ),
            Chart::Crc => (
                0.,
                d.time.iter().filter_map(|b| b.ratio()).fold(0., f64::max) as f32 * 100.,
            ),
        };
        let target = (bounds.size.height / (rem * 2.)).clamp(2., 8.);
        let raw = ((high - low) / target).max(if chart == Chart::Crc { 0.0001 } else { 1. });
        let base = 10_f32.powf(raw.log10().floor());
        let step = [1., 2., 5., 10.]
            .into_iter()
            .map(|v| v * base)
            .find(|&v| v >= raw)
            .unwrap_or(raw);
        let low = (low / step).floor() * step;
        let ticks = ((high - low) / step).ceil().max(1.) as usize;
        Self {
            bounds,
            domain,
            low,
            step,
            ticks,
        }
    }

    fn x(self, t: i128) -> Pixels {
        self.bounds.left()
            + self.bounds.size.width
                * ((t - self.domain.start) as f64 / self.domain.width() as f64) as f32
    }

    fn time(self, x: Pixels) -> i128 {
        let fraction = ((x - self.bounds.left()) / self.bounds.size.width).clamp(0., 1.);
        if fraction == 1. {
            return self.domain.end;
        }
        self.domain.start + (f64::from(fraction) * self.domain.width() as f64).floor() as i128
    }

    fn y(self, v: f32) -> Pixels {
        self.bounds.bottom()
            - self.bounds.size.height * ((v - self.low) / (self.step * self.ticks as f32))
    }

    fn selection(self, chart: Chart, cursor: Cursor) -> Option<Span> {
        let (start_chart, start_x, start) = cursor.anchor?;
        let x = cursor.position?.x;
        if chart != start_chart || !chart.timeline() || (x - start_x).abs() < px(3.) {
            return None;
        }
        let end = self.time(x);
        let lo = start.min(end).clamp(self.domain.start, self.domain.end - 1);
        Some(Span {
            start: lo,
            end: start.max(end).clamp(lo + 1, self.domain.end),
        })
    }

    fn hit(self, chart: Chart, d: &Analysis, pos: Point<Pixels>) -> Option<Hit> {
        // Compare directly against painted edges. Converting a fractional screen
        // coordinate to microseconds first can round it down to the previous bin.
        match chart {
            Chart::Rssi => {
                // Sparse signals are snapped only within a small screen distance.
                let mut best = f32::INFINITY;
                let mut hit = None;
                for (series, s) in d.rssi.iter().enumerate() {
                    let first = s
                        .bins
                        .partition_point(|b| self.x(b.span.end) < pos.x - px(5.));
                    for (i, b) in s.bins.iter().enumerate().skip(first) {
                        if self.x(b.span.start) > pos.x + px(5.) {
                            break;
                        }
                        let Some(mean) = b.mean else { continue };
                        let dx = f32::from(
                            pos.x - pos.x.clamp(self.x(b.span.start), self.x(b.span.end)),
                        );
                        if dx.abs() > 5. {
                            continue;
                        }
                        let dy = f32::from(pos.y - self.y(mean as f32));
                        let top = self.y(f32::from(b.max.unwrap_or_default()));
                        let bottom = self.y(f32::from(b.min.unwrap_or_default()));
                        let dy_range = f32::from(pos.y - pos.y.clamp(top, bottom));
                        let outside = pos.x < self.x(b.span.start) || pos.x >= self.x(b.span.end);
                        let cost = if outside {
                            f32::from(self.bounds.size.height) * 2.
                        } else {
                            0.
                        } + dx.abs() * 20.
                            + dy_range.abs()
                            + dy.abs() * 0.1;
                        if cost < best {
                            best = cost;
                            hit = Some(Hit::Signal(series, i))
                        }
                    }
                }
                hit
            }
            Chart::Rate | Chart::Crc => {
                let i = d
                    .time
                    .partition_point(|b| self.x(b.span.end) <= pos.x)
                    .min(d.time.len().saturating_sub(1));
                d.time.get(i).map(|_| Hit::Time(i, chart == Chart::Crc))
            }
            Chart::Channels => {
                let i = (0..d.channels.len())
                    .find(|i| self.x(*i as i128 + 1) > pos.x)
                    .or_else(|| d.channels.len().checked_sub(1))?;
                Some(Hit::Channel(i))
            }
            Chart::Interval => {
                let i = d
                    .interval
                    .bins
                    .partition_point(|b| self.x(b.span.end) <= pos.x)
                    .min(d.interval.bins.len().saturating_sub(1));
                d.interval.bins.get(i).map(|_| Hit::Gap(i))
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Hit {
    Signal(usize, usize),
    Time(usize, bool),
    Channel(usize),
    Gap(usize),
}

impl Hit {
    fn ids(self, d: &Analysis) -> &[usize] {
        match self {
            Self::Signal(s, i) => &d.rssi[s].bins[i].ids,
            Self::Time(i, true) => &d.time[i].errors,
            Self::Time(i, false) => &d.time[i].ids,
            Self::Channel(i) => &d.channels[i].ids,
            Self::Gap(i) => &d.interval.bins[i].ids,
        }
    }

    fn readout(self, d: &Analysis, origin: i128) -> Vec<String> {
        let n = self.ids(d).len();
        let time_readout = |b: &TimeBin| {
            let mut lines = vec![tr!(
                "plot_hover_packets",
                n = b.ids.len(),
                span = bin_label(b.span, origin, false)
            )];
            if !b.observed {
                return vec![tr!("plot_no_observation")];
            }
            lines.push(tr!(
                "plot_hover_crc",
                ratio = ratio(b.crc, b.checked),
                radio = b.radio,
                missing = b.missing
            ));
            if b.partial {
                lines.push(tr!("plot_partial"))
            }
            lines
        };
        match self {
            Self::Signal(s, i) => {
                let b = &d.rssi[s].bins[i];
                let mut lines = vec![
                    bin_label(b.span, origin, false),
                    tr!(
                        "plot_hover_signal",
                        n = n,
                        values = signal_values(b.min, b.mean.unwrap_or_default(), b.max)
                    ),
                ];
                let t = d.time.partition_point(|t| t.span.end <= b.span.start);
                if let Some(bin) = d.time.get(t).filter(|t| t.span.end >= b.span.end) {
                    lines.extend(time_readout(bin));
                }
                lines
            }
            Self::Time(i, errors) => {
                let mut lines = time_readout(&d.time[i]);
                if errors && n > 0 {
                    lines.push(tr!("plot_failed", n = n))
                }
                lines
            }
            Self::Channel(i) => vec![tr!(
                "plot_share",
                ch = d.channels[i].ch,
                n = n,
                total = d.ids.len(),
                share = format!("{:.2}%", n as f64 * 100. / d.ids.len().max(1) as f64)
            )],
            Self::Gap(i) => vec![
                bin_label(d.interval.bins[i].span, 0, true),
                tr!("plot_hover_gaps", n = n),
            ],
        }
    }
}

struct Painter<'a> {
    w: &'a mut Window,
    cx: &'a mut App,
    c: Colors,
    rem: Pixels,
    scale: Scale,
}

impl Painter<'_> {
    fn rect(&mut self, x: Pixels, y: Pixels, width: Pixels, height: Pixels, color: Hsla) {
        self.w
            .paint_quad(fill(Bounds::new(point(x, y), size(width, height)), color));
    }

    fn text(&self, s: String, color: Hsla) -> ShapedLine {
        let mut run = self.w.text_style().to_run(s.len());
        run.color = color;
        self.w
            .text_system()
            .shape_line(s.into(), self.rem * 0.75, &[run], None)
    }

    fn label(&mut self, s: String, x: Pixels, y: Pixels, align: f32, color: Hsla) {
        let line = self.text(s, color);
        let _ = line.paint(
            point(x - line.width * align, y - self.rem * 0.5),
            self.rem,
            TextAlign::Left,
            None,
            self.w,
            self.cx,
        );
    }

    fn grid(&mut self, chart: Chart, origin: i128) {
        let scale = self.scale;
        let bounds = scale.bounds;
        let r = self.rem;
        let unit = match chart {
            Chart::Crc => "CRC %".into(),
            Chart::Channels | Chart::Rate => tr!("interval_packets"),
            Chart::Interval => tr!("interval_samples"),
            Chart::Rssi => "dBm".into(),
        };
        self.label(
            unit,
            bounds.left() - r * 0.5,
            bounds.top() - r,
            1.,
            self.c.ink,
        );
        let digits = (-scale.step.log10().floor()).max(0.) as usize;
        for i in 0..=scale.ticks {
            let value = scale.low + i as f32 * scale.step;
            let y = scale.y(value);
            self.rect(
                bounds.left(),
                y,
                bounds.size.width,
                px(1.),
                if i == 0 { self.c.dim } else { self.c.line },
            );
            self.label(
                format!("{value:.digits$}"),
                bounds.left() - r * 0.5,
                y,
                1.,
                self.c.dim,
            );
        }
        if chart == Chart::Channels {
            return;
        }
        let domain = scale.domain;
        let gaps = chart == Chart::Interval;
        let zero = if gaps { 0 } else { origin };
        let budget = ((bounds.size.width / (r * 5.)) as i128).clamp(2, 16);
        let raw = (domain.width() - 1) / budget + 1;
        let base = 10_i128.pow(raw.ilog10());
        let step = [1, 2, 5, 10]
            .into_iter()
            .map(|k| k * base)
            .find(|&v| v >= raw)
            .unwrap_or(raw);
        let first = zero + (domain.start - zero).div_euclid(step) * step;
        let mut last_end = bounds.left() - r;
        for t in (0..=budget + 1)
            .map(|i| first + i * step)
            .take_while(|&t| t <= domain.end)
        {
            if t < domain.start {
                continue;
            }
            let x = scale.x(t);
            self.rect(x, bounds.top(), px(1.), bounds.size.height, self.c.line);
            let text = if gaps {
                decimal(t, 3)
            } else {
                decimal(t - origin, 6)
            };
            let width = self.text(text.clone(), self.c.dim).width;
            let left = (x - width * 0.5)
                .max(bounds.left())
                .min(bounds.right() - width);
            if left >= last_end + r * 0.5 {
                self.label(text, left, bounds.bottom() + r, 0., self.c.dim);
                last_end = left + width;
            }
        }
        self.label(
            if gaps { "ms" } else { "s" }.into(),
            bounds.right() + r,
            bounds.bottom() + r,
            0.5,
            self.c.ink,
        );
    }

    fn selection(&mut self, selected: Span) {
        let scale = self.scale;
        let bounds = scale.bounds;
        let x = scale.x(selected.start).max(bounds.left());
        let end = scale.x(selected.end).min(bounds.right());
        if end <= x {
            return;
        }
        self.rect(
            x,
            bounds.top(),
            end - x,
            bounds.size.height,
            self.c.blue.opacity(0.15),
        );
        for edge in [x, end] {
            self.rect(edge, bounds.top(), px(1.), bounds.size.height, self.c.blue);
        }
    }

    fn bar(&mut self, span: Span, value: f32, color: Hsla, gap: f32) {
        let left = self.scale.x(span.start);
        let right = self.scale.x(span.end);
        let width = ((right - left) * (1. - gap)).max(px(1.));
        let y = self.scale.y(value);
        self.rect(
            (left + right - width) * 0.5,
            y,
            width,
            (self.scale.bounds.bottom() - y).max(px(1.)),
            color,
        );
    }

    fn channels(&mut self, data: &Analysis) {
        let width = self.scale.bounds.size.width / data.channels.len().max(1) as f32;
        let stride = (self.rem * 1.6 / width).ceil().max(1.) as usize;
        for (i, b) in data.channels.iter().enumerate() {
            let n = b.ids.len();
            let span = Span {
                start: i as i128,
                end: i as i128 + 1,
            };
            let x = self.scale.x(span.start) + width * 0.5;
            self.bar(span, n as f32, self.c.blue, 0.35);
            if i.is_multiple_of(stride) {
                self.label(
                    b.ch.to_string(),
                    x,
                    self.scale.bounds.bottom() + self.rem,
                    0.5,
                    self.c.ink,
                );
            }
            if width > self.rem * 7.5 {
                self.label(
                    format!("{n}  ·  {:.1}%", n as f64 * 100. / data.ids.len() as f64),
                    x,
                    self.scale.y(n as f32) - self.rem * 0.75,
                    0.5,
                    self.c.ink,
                );
            }
        }
        self.label(
            "CH".into(),
            self.scale.bounds.right() + self.rem,
            self.scale.bounds.bottom() + self.rem,
            0.5,
            self.c.ink,
        );
    }

    fn histogram(&mut self, data: &Analysis) {
        let mut last_end = self.scale.bounds.left() - self.rem;
        for bin in &data.interval.bins {
            let count = bin.ids.len();
            if count == 0 {
                continue;
            }
            self.bar(bin.span, count as f32, self.c.blue, 0.08);
            // Long pauses can compress sparse outliers below a single pixel.
            let left = self.scale.x(bin.span.start);
            let right = self.scale.x(bin.span.end);
            let x = (left + right) * 0.5;
            let label = count.to_string();
            let half_width = self.text(label.clone(), self.c.ink).width * 0.5;
            if x - half_width > last_end + self.rem * 0.25
                && x + half_width < self.scale.bounds.right() + self.rem
            {
                self.label(
                    label,
                    x,
                    self.scale.y(count as f32) - self.rem * 0.75,
                    0.5,
                    self.c.ink,
                );
                last_end = x + half_width;
            }
        }
    }

    fn timeline(&mut self, chart: Chart, data: &Analysis) {
        for b in &data.time {
            let x = self.scale.x(b.span.start);
            let end = self.scale.x(b.span.end);
            let rect = self.scale.bounds;
            if !b.observed || (chart == Chart::Crc && b.checked == 0) {
                if end - x > self.rem {
                    self.label(
                        "—".into(),
                        (end + x) * 0.5,
                        rect.bottom() - self.rem,
                        0.5,
                        self.c.dim,
                    );
                }
                continue;
            }
            if chart == Chart::Crc {
                let ratio = b.ratio().unwrap_or_default() as f32 * 100.;
                if b.crc == 0 {
                    self.rect(
                        x,
                        rect.bottom() - px(1.),
                        (end - x).max(px(1.)),
                        px(2.),
                        self.c.blue,
                    );
                } else {
                    self.bar(b.span, ratio, self.c.red, 0.08);
                }
            } else {
                self.bar(b.span, b.ids.len() as f32, self.c.blue, 0.08);
                if b.partial {
                    self.label(
                        "*".into(),
                        (x + end) * 0.5,
                        rect.top() - self.rem * 0.75,
                        0.5,
                        self.c.ink,
                    );
                }
            }
        }
    }

    fn signal(&mut self, data: &Analysis, styles: &[(usize, Hsla)]) {
        let r = self.rem;
        for (s, &(index, mut color)) in data.rssi.iter().zip(styles) {
            // Preserve the marker hue while keeping thin strokes legible.
            color.l = if self.c.bg.l > self.c.ink.l {
                color.l.min(0.36)
            } else {
                color.l.max(0.59)
            };
            let path = PathBuilder::stroke(r * 0.105);
            let mut line = match index {
                0 => path,
                1 => path.dash_array(&[r * 0.42, r * 0.23]),
                2 => path.dash_array(&[r * 0.12, r * 0.19]),
                _ => path.dash_array(&[r * 0.8, r * 0.25]),
            };
            let mut open = false;
            let mut triangles = PathBuilder::fill();
            let mut markers = 0;
            let mut previous = None;
            for (i, b) in s.bins.iter().enumerate() {
                let (Some(mean), Some(min), Some(max)) = (b.mean, b.min, b.max) else {
                    open = false;
                    continue;
                };
                let x = (self.scale.x(b.span.start) + self.scale.x(b.span.end)) * 0.5;
                let y = self.scale.y(mean as f32);
                if max != min {
                    let top = self.scale.y(max as f32);
                    let width = (self.scale.x(b.span.end) - self.scale.x(b.span.start))
                        .clamp(px(1.), r * 0.2);
                    self.rect(
                        x - width * 0.5,
                        top,
                        width,
                        self.scale.y(min as f32) - top,
                        color.opacity(0.28),
                    );
                }
                if open {
                    line.line_to(point(x, y))
                } else {
                    line.move_to(point(x, y))
                }
                let isolated = !open && s.bins.get(i + 1).is_none_or(|b| b.mean.is_none());
                open = true;
                if !isolated && previous.is_some_and(|last| x - last < r * 1.5) {
                    continue;
                }
                previous = Some(x);
                let a = if isolated { r * 0.145 } else { r * 0.12 };
                match index {
                    0 | 1 => {
                        let dot = fill(
                            Bounds::new(point(x - a, y - a), size(a * 2., a * 2.)),
                            color,
                        );
                        self.w
                            .paint_quad(if index == 0 { dot.corner_radii(a) } else { dot });
                    }
                    2 => {
                        self.rect(x - a * 1.4, y - px(0.5), a * 2.8, px(1.), color);
                        self.rect(x - px(0.5), y - a * 1.4, px(1.), a * 2.8, color);
                    }
                    _ => {
                        triangles.move_to(point(x, y - a * 1.4));
                        triangles.line_to(point(x - a * 1.3, y + a));
                        triangles.line_to(point(x + a * 1.3, y + a));
                        triangles.close();
                        markers += 1;
                    }
                }
            }
            if markers > 0
                && let Ok(path) = triangles.build()
            {
                self.w.paint_path(path, color)
            }
            if let Ok(path) = line.build() {
                self.w.paint_path(path, color)
            }
        }
    }

    fn highlight(&mut self, hit: Hit, data: &Analysis) {
        let b = self.scale.bounds;
        let span = match hit {
            Hit::Signal(s, i) => {
                let bin = &data.rssi[s].bins[i];
                let x = (self.scale.x(bin.span.start) + self.scale.x(bin.span.end)) * 0.5;
                let y = self.scale.y(bin.mean.unwrap_or_default() as f32);
                let r = self.rem * 0.27;
                self.w.paint_quad(
                    fill(
                        Bounds::new(point(x - r, y - r), size(r * 2., r * 2.)),
                        self.c.bg,
                    )
                    .corner_radii(r)
                    .border_widths(self.rem * 0.12)
                    .border_color(self.c.ink),
                );
                return;
            }
            Hit::Time(i, _) => data.time[i].span,
            Hit::Gap(i) => data.interval.bins[i].span,
            Hit::Channel(i) => Span {
                start: i as i128,
                end: i as i128 + 1,
            },
        };
        let x = self.scale.x(span.start);
        self.rect(
            x,
            b.top(),
            self.scale.x(span.end) - x,
            b.size.height,
            self.c.ink.opacity(0.07),
        );
    }

    fn tooltip(&mut self, pos: Point<Pixels>, rows: Vec<String>) {
        let b = self.scale.bounds;
        self.rect(
            pos.x,
            b.top(),
            px(1.),
            b.size.height,
            self.c.ink.opacity(0.55),
        );
        self.rect(
            b.left(),
            pos.y,
            b.size.width,
            px(1.),
            self.c.ink.opacity(0.25),
        );
        if rows.is_empty() {
            return;
        }
        let r = self.rem;
        let labels = rows
            .into_iter()
            .map(|s| self.text(s, self.c.ink))
            .collect::<Vec<_>>();
        let width = labels
            .iter()
            .map(|line| line.width)
            .max()
            .unwrap_or_default()
            + r * 1.5;
        let height = r * (labels.len() as f32 * 1.2 + 0.8);
        let x = if pos.x + width + r < b.right() {
            pos.x + r
        } else {
            (pos.x - width - r).max(b.left())
        };
        let y = (pos.y - height * 0.5).min(b.bottom() - height).max(b.top());
        self.w.paint_quad(
            fill(Bounds::new(point(x, y), size(width, height)), self.c.bg)
                .border_widths(px(1.))
                .border_color(self.c.dim),
        );
        for (i, line) in labels.iter().enumerate() {
            let at = point(x + r * 0.75, y + r * (0.4 + 1.2 * i as f32));
            let _ = line.paint(at, r * 1.2, TextAlign::Left, None, self.w, self.cx);
        }
    }
}

impl Analyzer {
    fn sample_labels(&self, id: usize, origin: i128) -> Vec<String> {
        let p = &self.session.packets[id];
        let value = p
            .signal_dbm()
            .filter(|_| !matches!(p.error, Some("missing" | "radio")))
            .map(|v| format!("{v} dBm"))
            .unwrap_or_default();
        let mut lines = vec![tr!(
            "plot_first",
            id = id + 1,
            ch = p.ch,
            time = decimal(i128::from(p.us) - origin, 6),
            value = value
        )];
        if let Some(key) = DeviceKey::from_packet(p) {
            let address_type = if key.random {
                tr!("list_random")
            } else {
                tr!("list_public")
            };
            lines.push(format!("{}    {address_type}", key.mac));
        }
        lines
    }

    pub(crate) fn plot(&self, c: Colors, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let panel = col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_hidden()
            .text_xs()
            .text_color(c.ink);
        let a = &self.analytics;
        let Some(data) = a.data.clone() else {
            return panel
                .items_center()
                .justify_center()
                .child(tr!("plot_loading"));
        };
        let chart = a.chart;
        if data.window.is_none() || self.session.packets.is_empty() {
            return panel.items_center().justify_center().child(tr!("no_match"));
        }
        let span = data.window.unwrap();
        let origin = i128::from(self.session.packets[0].us);
        let styles: Vec<_> = data
            .rssi
            .iter()
            .map(|s| {
                let (index, color, _) = self.series_style(s.device.as_ref(), cx);
                (index, color)
            })
            .collect();
        let panel = panel.child(
            div()
                .px_3()
                .py_1()
                .flex_shrink_0()
                .child(chart.summary(&data)),
        );
        let geometry = Rc::new(Cell::new(None::<Scale>));
        let down = geometry.clone();
        let up = geometry.clone();
        let view = cx.entity().downgrade();
        let cursor = a.cursor;
        let selected = a.selection;
        let source = data.clone();
        panel.child(
            div()
                .id("analysis-plot")
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_hidden()
                .cursor(CursorStyle::Crosshair)
                .on_hover(cx.listener(|this, inside, _, cx| {
                    if !inside && this.analytics.cursor.position.take().is_some() {
                        cx.notify()
                    }
                }))
                .on_mouse_move(cx.listener(|this, e: &MouseMoveEvent, _, cx| {
                    let cursor = &mut this.analytics.cursor;
                    if !e.dragging() {
                        cursor.anchor = None
                    }
                    if cursor.position.replace(e.position) != Some(e.position) {
                        cx.notify()
                    }
                }))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, e: &MouseDownEvent, _, cx| {
                        if let Some(scale) = down.get().filter(|s| s.bounds.contains(&e.position)) {
                            this.analytics.cursor = Cursor {
                                position: Some(e.position),
                                anchor: Some((chart, e.position.x, scale.time(e.position.x))),
                            };
                            cx.notify()
                        }
                    }),
                )
                .on_mouse_up_out(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        if this.analytics.cursor.anchor.take().is_some() {
                            cx.notify()
                        }
                    }),
                )
                .on_mouse_up(
                    MouseButton::Left,
                    cx.listener(move |this, e: &MouseUpEvent, w, cx| {
                        let Some(scale) = up.get() else { return };
                        let cursor = Cursor {
                            position: Some(e.position),
                            anchor: this.analytics.cursor.anchor.take(),
                        };
                        let Some((start_chart, start_x, _)) = cursor.anchor else {
                            return;
                        };
                        cx.notify();
                        if start_chart != chart
                            || this
                                .analytics
                                .data
                                .as_ref()
                                .is_none_or(|d| !Arc::ptr_eq(d, &source))
                        {
                            return;
                        }
                        if let Some(range) = scale.selection(chart, cursor) {
                            this.analytics.cancel_lookup();
                            this.analytics.selection = Some(range);
                        } else if (e.position.x - start_x).abs() < px(3.)
                            && scale.bounds.contains(&e.position)
                            && let Some(hit) = scale.hit(chart, &source, e.position)
                            && !hit.ids(&source).is_empty()
                        {
                            this.analytics.cursor = Cursor::default();
                            let snapshot = source.clone();
                            this.lookup(w, cx, move || hit.ids(&snapshot).to_vec());
                        }
                    }),
                )
                .on_scroll(cx.listener(move |this, e: &ScrollEvent, w, cx| {
                    let dy = e.delta.pixel_delta(w.line_height()).y;
                    if chart.timeline() && dy != px(0.) {
                        this.zoom(if dy > px(0.) { 0.5 } else { 2. }, cx);
                        cx.stop_propagation()
                    }
                }))
                .child(
                    canvas(
                        move |bounds, w, _| Scale::new(bounds, w.rem_size(), chart, &data, span),
                        {
                            let data = a.data.clone().unwrap();
                            move |_, scale, w, cx| {
                                geometry.set(Some(scale));
                                let rem = w.rem_size();
                                let mut paint = Painter {
                                    w,
                                    cx,
                                    c,
                                    rem,
                                    scale,
                                };
                                if let Some(msg) = chart.empty(&data) {
                                    let center = scale.bounds.center();
                                    paint.label(msg, center.x, center.y, 0.5, c.ink);
                                    return;
                                }
                                paint.grid(chart, origin);
                                let drag = scale.selection(chart, cursor);
                                if chart.timeline()
                                    && let Some(range) = drag.or(selected)
                                {
                                    paint.selection(range)
                                }
                                match chart {
                                    Chart::Rssi => paint.signal(&data, &styles),
                                    Chart::Rate | Chart::Crc => paint.timeline(chart, &data),
                                    Chart::Channels => paint.channels(&data),
                                    Chart::Interval => paint.histogram(&data),
                                }
                                if let Some(pos) =
                                    cursor.position.filter(|p| scale.bounds.contains(p))
                                {
                                    let rows = if let Some(span) = drag {
                                        vec![bin_label(span, origin, false)]
                                    } else if let Some(hit) = scale.hit(chart, &data, pos) {
                                        paint.highlight(hit, &data);
                                        let mut lines = hit.readout(&data, origin);
                                        if let Some(&id) = hit.ids(&data).first()
                                            && let Some(entity) = view.upgrade()
                                        {
                                            lines.extend(
                                                entity.read(paint.cx).sample_labels(id, origin),
                                            );
                                        }
                                        lines
                                    } else {
                                        vec![
                                            format!("{} s", decimal(scale.time(pos.x) - origin, 6)),
                                            tr!("detail_unavailable"),
                                        ]
                                    };
                                    paint.tooltip(pos, rows);
                                }
                            }
                        },
                    )
                    .size_full(),
                ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{Chart, Cursor, Scale, decimal};
    use gpui_kit::{Bounds, point, px, size};
    use wch_ble_core::{
        ADV, Packet,
        analytics::{Scope, Span, analyze},
    };

    #[test]
    fn pixel_boundaries_and_reversed_selection() {
        let origin = i128::from(u64::MAX) - 99;
        let domain = Span {
            start: origin,
            end: origin + 100,
        };
        let scale = Scale {
            bounds: Bounds::new(point(px(10.), px(20.)), size(px(100.), px(50.))),
            domain,
            low: -100.,
            step: 10.,
            ticks: 10,
        };
        assert_eq!(decimal(-12, 6), "-0.000012");
        assert_eq!(decimal(0, 3), "0");
        assert_eq!(scale.time(px(110.)), domain.end);
        assert_eq!(scale.time(px(60.)), origin + 50);
        let cursor = Cursor {
            position: Some(point(px(60.), px(50.))),
            anchor: Some((Chart::Rssi, px(110.), domain.end)),
        };
        assert_eq!(
            scale.selection(Chart::Rssi, cursor),
            Some(Span {
                start: origin + 50,
                end: domain.end
            })
        );
        assert_eq!(scale.selection(Chart::Channels, cursor), None);
    }

    #[test]
    fn crc_and_gap_bins_open_only_contributing_packets() {
        let pdu = [0, 6, 0, 1, 2, 3, 4, 5];
        let mut packets =
            [0, 100_000, 200_000, 500_000].map(|t| Packet::new(t, 37, -60, ADV, &pdu, None));
        packets[3].error = Some("crc");
        packets[3].checked = true;
        let d = analyze(packets.iter().enumerate(), &Scope::default());
        let bounds = Bounds::new(point(px(0.), px(0.)), size(px(600.), px(200.)));
        for (chart, ids) in [(Chart::Crc, vec![3]), (Chart::Interval, vec![1, 2])] {
            let scale = Scale::new(bounds, px(16.), chart, &d, d.window.unwrap());
            assert_eq!(
                scale.hit(chart, &d, scale.bounds.center()).unwrap().ids(&d),
                ids
            );
        }
    }

    #[test]
    fn hit_ids_match_time_and_channels() {
        let packets = [
            Packet::new(100, 37, -60, ADV, &[0, 0], None),
            Packet::new(1_100_000, 38, -40, ADV, &[0, 0], None),
        ];
        let d = analyze(
            packets.iter().enumerate(),
            &Scope {
                columns: 2,
                ..Default::default()
            },
        );
        let bounds = Bounds::new(point(px(0.), px(0.)), size(px(600.), px(200.)));
        for chart in [Chart::Rssi, Chart::Channels, Chart::Rate] {
            let scale = Scale::new(bounds, px(16.), chart, &d, d.window.unwrap());
            let boundary = match chart {
                Chart::Rate => d.time[1].span.start,
                Chart::Rssi => d.rssi[0].bins[1].span.start,
                _ => 1,
            };
            assert_eq!(
                scale
                    .hit(chart, &d, point(scale.x(boundary), px(80.)))
                    .unwrap()
                    .ids(&d),
                [1]
            );
            for (expected, fraction) in [(0, 0.25), (1, 0.95)] {
                let pos = point(
                    scale.bounds.left() + scale.bounds.size.width * fraction,
                    px(80.),
                );
                assert_eq!(scale.hit(chart, &d, pos).unwrap().ids(&d), [expected]);
            }
        }
    }
}
