use super::packet_tools::Command;
use crate::{
    app::{
        Analyzer, ClearDevice, ExportCapture, FocusFilter, InspectDevice, NextPacket, OpenCapture,
        PreviousPacket, ShowCapture, ShowOverview, ShowSettings, ToggleNavigation,
    },
    components::{cell, col, label, row},
    settings::{Appearance, Page, Warning},
    theme::{Colors, colors},
};
#[cfg(windows)]
use gpui_kit::component::TitleBar;
use gpui_kit::component::{
    ActiveTheme, Disableable, Icon, IconName, ResizableState, Selectable, Sizable,
    button::{Button, ButtonGroup, ButtonVariants},
    h_resizable,
    input::Input,
    resizable_panel,
    tooltip::Tooltip,
    v_resizable,
};
use gpui_kit::{prelude::*, *};
fn summary(packet: &wch_ble_core::Packet) -> String {
    if let Some(e) = packet.error {
        return format!("! {e}");
    }
    let len = packet.pdu.len();
    let fields = &packet.fields;
    if !packet.name.is_empty() {
        format!("{len} B  {}", packet.name)
    } else if let Some(h) = packet.handle {
        format!("Handle 0x{h:04X}  {len} B")
    } else if let Some(mtu) = fields["mtu"].as_u64() {
        format!("MTU {mtu}")
    } else if let Some(ci) = fields["connection"]["ci_ms"].as_f64() {
        format!("CI {ci} ms")
    } else if let Some(cid) = fields["cid"].as_u64() {
        format!("CID 0x{cid:04X}  {len} B")
    } else if let Some(op) = fields["opcode"].as_u64() {
        format!("0x{op:02X}  {len} B")
    } else {
        format!("{len} B")
    }
}
fn signal(value: Option<i8>) -> String {
    value.map_or_else(|| tr!("detail_unavailable"), |r| format!("{r} dBm"))
}
impl Analyzer {
    fn toolbar(&self, c: Colors, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let active = self.active();
        let theme_tip = if cx.theme().is_dark() {
            tr!("to_light")
        } else {
            tr!("to_dark")
        };
        let channels = ButtonGroup::new("channels")
            .small()
            .outline()
            .disabled(active || self.file_busy)
            .children(
                [
                    (0, tr!("all_channels")),
                    (37, "37".into()),
                    (38, "38".into()),
                    (39, "39".into()),
                ]
                .into_iter()
                .map(|(ch, title)| {
                    Button::new(("ch", ch as usize))
                        .label(title)
                        .selected(self.active_channel.unwrap_or(self.channel) == ch)
                }),
            )
            .on_click(cx.listener(|s, indices: &Vec<usize>, _, cx| {
                if let Some(i) = indices.first() {
                    s.channel = [0, 37, 38, 39][*i];
                    cx.notify()
                }
            }));
        let bar = row()
            .w_full()
            .gap_2()
            .map(|bar| {
                #[cfg(windows)]
                {
                    bar.h_full().pr_3()
                }
                #[cfg(not(windows))]
                {
                    bar.h(rems(3.5))
                        .flex_shrink_0()
                        .px_4()
                        .border_b_1()
                        .border_color(c.line)
                }
            })
            .child(Icon::new(gpui_kit::assets::IconName::Bluetooth))
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(if self.dirty() {
                        format!("{} *", tr!("title"))
                    } else {
                        tr!("title")
                    }),
            )
            .child(div().w_4())
            .child(label(tr!("channels"), c.dim))
            // Keep the two interactive groups out of the Windows caption hit test.
            .child(
                row().gap_2().occlude().child(channels).child(
                    Button::new("capture")
                        .small()
                        .disabled(self.file_busy && !active)
                        .map(|b| {
                            if active {
                                b.danger().icon(IconName::Square).label(tr!("stop"))
                            } else {
                                b.primary().icon(IconName::Play).label(tr!("start"))
                            }
                        })
                        .on_click(cx.listener(|s, _, w, cx| s.request_capture(w, cx))),
                ),
            )
            .child(div().flex_1())
            .child(
                row()
                    .gap_2()
                    .occlude()
                    .child(
                        Button::new("open")
                            .small()
                            .outline()
                            .icon(IconName::FolderOpen)
                            .label(tr!("open"))
                            .disabled(active || self.file_busy)
                            .tooltip(if active {
                                tr!("stop_first")
                            } else {
                                tr!("open_tip")
                            })
                            .on_click(cx.listener(|s, _, w, cx| s.choose_file(false, w, cx))),
                    )
                    .child(
                        Button::new("save-session")
                            .small()
                            .outline()
                            .icon(Icon::new(gpui_kit::assets::IconName::Save))
                            .accessibility_label(tr!("save_session"))
                            .tooltip(tr!("session_tip"))
                            .disabled(self.save_busy())
                            .on_click(cx.listener(|s, _, w, cx| s.save_session(false, w, cx))),
                    )
                    .child(
                        Button::new("export")
                            .small()
                            .outline()
                            .icon(Icon::new(gpui_kit::assets::IconName::Download))
                            .label(tr!("export"))
                            .disabled(self.save_busy() || self.session.rows().is_empty())
                            .tooltip(tr!("export_tip"))
                            .on_click(cx.listener(|s, _, w, cx| s.choose_file(true, w, cx))),
                    )
                    .child(
                        Button::new("theme")
                            .small()
                            .ghost()
                            .icon(if cx.theme().is_dark() {
                                IconName::Sun
                            } else {
                                IconName::Moon
                            })
                            .accessibility_label(theme_tip.clone())
                            .tooltip(theme_tip)
                            .on_click(cx.listener(|s, _, w, cx| {
                                let mut prefs = s.prefs.clone();
                                prefs.theme = if cx.theme().is_dark() {
                                    Appearance::Light
                                } else {
                                    Appearance::Dark
                                };
                                s.change_preferences(prefs, w, cx)
                            })),
                    ),
            );
        #[cfg(windows)]
        let bar = TitleBar::new()
            .h(rems(3.))
            .bg(c.bg)
            .border_color(c.line)
            .child(bar);

        bar
    }

    fn sidebar(&self, c: Colors, cx: &mut Context<Self>) -> Div {
        let mut left = col()
            .w_full()
            .flex_shrink_0()
            .h_full()
            .bg(c.panel)
            .border_r_1()
            .border_color(c.line)
            .child(
                col()
                    .gap_2()
                    .p_4()
                    .child(
                        row()
                            .gap_2()
                            .child(Icon::new(gpui_kit::assets::IconName::Radio).small())
                            .child(label("CH582F", c.ink))
                            .child(div().flex_1())
                            .child(label(
                                tr!("connected", n = self.connected),
                                if self.connected == 3 { c.accent } else { c.red },
                            )),
                    )
                    .child(label(tr!("counts"), c.dim)),
            );
        let max = *self.session.counts.iter().max().unwrap_or(&1).max(&1);
        for (j, &n) in self.session.counts.iter().enumerate() {
            left = left.child(
                row()
                    .px_4()
                    .mb_2()
                    .when(self.activity.quiet[j], |r| r.text_color(c.red))
                    .font_family("Consolas")
                    .text_size(px(12.))
                    .child(cell(format!("CH {}", 37 + j), 46.))
                    .child(
                        div().w(px(74.)).rounded_full().bg(c.line).h(px(5.)).child(
                            div()
                                .h_full()
                                .rounded_full()
                                .w(px(74. * n as f32 / max as f32))
                                .bg(if self.activity.quiet[j] {
                                    c.red
                                } else {
                                    c.blue
                                }),
                        ),
                    )
                    .child(div().flex_1().text_right().child(n.to_string())),
            )
        }
        left = left.child(
            row()
                .px_4()
                .py_3()
                .justify_between()
                .child(label(tr!("devices"), c.dim))
                .child(label(
                    format!(
                        "{} / {}",
                        self.session.peers.len().min(256),
                        self.session.peers.len()
                    ),
                    c.ink,
                )),
        );
        if self.session.peers.is_empty() {
            return left.child(div().p_4().text_color(c.dim).child(tr!("waiting")));
        }
        let peers = uniform_list(
            "peers",
            self.session.peers.len().min(256),
            cx.processor(move |s, range: std::ops::Range<usize>, _, cx| {
                s.session
                    .peers
                    .iter()
                    .skip(range.start)
                    .take(range.len())
                    .map(|(mac, peer)| {
                        let address = mac.clone();
                        let selected = &s.session.query == mac;
                        let bars = row().gap(px(2.)).items_end().children((0..5).map(|k| {
                            div().w(px(3.)).h(px(4. + k as f32 * 2.)).bg(
                                if peer.rssi.is_some_and(|r| i32::from(r) > -100 + k * 10) {
                                    c.accent
                                } else {
                                    c.line
                                },
                            )
                        }));
                        col()
                            .h(rems(5.75))
                            .id(SharedString::from(address.clone()))
                            .px_4()
                            .py_3()
                            .gap_1()
                            .border_t_1()
                            .border_color(c.line)
                            .bg(if selected { c.selected } else { c.panel })
                            .hover(move |s| s.bg(c.selected))
                            .child(
                                row()
                                    .justify_between()
                                    .child(
                                        cell(
                                            if peer.name.is_empty() {
                                                tr!("unnamed")
                                            } else {
                                                peer.name.clone()
                                            },
                                            128.,
                                        )
                                        .font_weight(FontWeight::SEMIBOLD),
                                    )
                                    .child(bars),
                            )
                            .child(
                                div()
                                    .font_family("Consolas")
                                    .text_color(c.dim)
                                    .child(address.clone()),
                            )
                            .child(
                                row()
                                    .justify_between()
                                    .child(label(signal(peer.rssi), c.accent))
                                    .child(label(tr!("packets", n = peer.n), c.dim)),
                            )
                            .on_click(cx.listener(move |s, _, w, cx| {
                                let value = if selected {
                                    String::new()
                                } else {
                                    address.clone()
                                };
                                s.set_filter(value, w, cx)
                            }))
                    })
                    .collect()
            }),
        )
        .track_scroll(&self.peers_scroll)
        .flex_1()
        .min_h_0()
        .w_full();
        left.child(peers)
    }

    fn packet_list(&self, c: Colors, compact: bool, cx: &mut Context<Self>) -> Div {
        let pdu_width = if compact { 112. } else { 168. };
        let search = row()
            .flex_shrink_0()
            .px_2()
            .py_1()
            .gap_2()
            .child(
                div().flex_1().min_w_0().child(
                    Input::new(&self.filter)
                        .small()
                        .aria_label(tr!("filter"))
                        .prefix(Icon::new(IconName::Search).small())
                        .cleanable(true),
                ),
            )
            .child(self.history_menu(cx))
            .child(
                Button::new("errors")
                    .small()
                    .outline()
                    .label(tr!("errors_only"))
                    .disabled(
                        self.session.query.len() > crate::state::workspace::TEXT_LIMIT - 6
                            && !crate::state::workspace::filter_fits(
                                &self.session.toggled_error_query(),
                            ),
                    )
                    .selected(self.session.query.split_whitespace().any(|x| x == "ERROR"))
                    .on_click(cx.listener(|s, _, w, cx| {
                        s.set_filter(s.session.toggled_error_query(), w, cx)
                    })),
            );
        let header = row()
            .h_7()
            .flex_shrink_0()
            .px_3()
            .bg(c.panel)
            .text_color(c.dim)
            .text_size(px(12.))
            .child(cell("#", 66.))
            .child(cell(tr!("time"), 100.))
            .child(cell("CH", 38.))
            .child(cell("RSSI", 50.))
            .child(cell("PDU", pdu_width))
            .child(cell(tr!("address"), 145.))
            .child(div().flex_1().truncate().child(tr!("summary")));
        let list = uniform_list(
            "frames",
            self.session.rows().len(),
            cx.processor(move |s, range: std::ops::Range<usize>, _, cx| {
                range
                    .map(|j| {
                        let i = s.session.rows()[j];
                        let p = &s.session.packets[i];
                        let time = s.session.packet_time_us(i) as f64 / 1e6;
                        let color = if p.error.is_some() {
                            c.red
                        } else if p.kind.starts_with("ADV") {
                            c.accent
                        } else if p.kind.starts_with("ATT") {
                            c.blue
                        } else if p.kind.starts_with("SMP") {
                            cx.theme().warning
                        } else {
                            c.ink
                        };
                        // Keep short protocol names legible on both row backgrounds.
                        let color = c.ink.blend(color.opacity(0.6));
                        let kind = p.kind;
                        let marker = match (
                            s.session.bookmarks.contains(&i),
                            s.session.reference == Some(i),
                        ) {
                            (true, true) => "*R",
                            (true, false) => "*",
                            (false, true) => "R",
                            _ => "",
                        };
                        let info = summary(p);
                        row()
                            .id(("pkt", i))
                            .w_full()
                            .h_6()
                            .px_3()
                            .bg(if s.session.selected == Some(i) {
                                c.selected
                            } else if j % 2 == 0 {
                                c.bg
                            } else {
                                c.panel
                            })
                            .hover(move |v| v.bg(c.selected))
                            .font_family("Consolas")
                            .text_size(px(13.))
                            .child(
                                cell(format!("{}{}", marker, i + 1), 66.)
                                    .text_color(if marker.is_empty() { c.dim } else { c.ink }),
                            )
                            .child(cell(format!("{time:.6}"), 100.))
                            .child(cell(p.ch.to_string(), 38.))
                            .child(cell(
                                p.signal_dbm().map_or_else(|| "—".into(), |v| v.to_string()),
                                50.,
                            ))
                            .child(
                                cell(p.kind, pdu_width)
                                    .text_color(color)
                                    .id(("kind", i))
                                    .tooltip(move |w, cx| Tooltip::new(kind).build(w, cx)),
                            )
                            .child(cell(p.mac.clone(), 145.))
                            .child(
                                div()
                                    .flex_1()
                                    .truncate()
                                    .child(info.clone())
                                    .id(("summary", i))
                                    .tooltip(move |w, cx| Tooltip::new(info.clone()).build(w, cx)),
                            )
                            .on_click(cx.listener(move |s, _, _, cx| {
                                s.follow = false;
                                s.session.select(i);
                                cx.notify()
                            }))
                    })
                    .collect()
            }),
        )
        .track_scroll(&self.scroll)
        .w_full()
        .flex_1()
        .min_h_0();
        col()
            .min_h_0()
            .flex_1()
            .min_w_0()
            .overflow_hidden()
            .when(self.session.projected(), |v| {
                v.child(self.projection_bar(c, cx))
            })
            .when_some(
                self.session
                    .condition
                    .as_ref()
                    .filter(|_| !self.session.projected()),
                |v, key| {
                    v.child(
                        row()
                            .px_3()
                            .pt_2()
                            .gap_2()
                            .child(
                                Button::new("remove-device")
                                    .small()
                                    .outline()
                                    .label(format!("{}   ×", super::overview::identity(key)))
                                    .tooltip(tr!("remove_device"))
                                    .on_click(cx.listener(|s, _, _, cx| s.remove_condition(cx))),
                            )
                            .child(
                                Button::new("return")
                                    .small()
                                    .ghost()
                                    .label(tr!("back_overview"))
                                    .on_click(
                                        cx.listener(|s, _, w, cx| {
                                            s.navigate(Page::Overview, w, cx)
                                        }),
                                    ),
                            ),
                    )
                },
            )
            .when(!self.session.projected(), |v| v.child(search))
            .child(self.packet_tools(c, cx))
            .when(self.filtering(), |v| {
                v.child(label(tr!("filtering"), c.dim))
            })
            .child(header)
            .when(self.session.rows().is_empty(), |v| {
                v.child(
                    col()
                        .items_center()
                        .justify_center()
                        .flex_1()
                        .gap_2()
                        .child(div().text_lg().child(if self.session.packets.is_empty() {
                            tr!("empty")
                        } else {
                            tr!("no_match")
                        }))
                        .child(label(
                            if self.session.packets.is_empty() {
                                tr!("empty_hint")
                            } else {
                                if self.session.condition.is_some() {
                                    tr!("condition_hint")
                                } else {
                                    tr!("clear_hint")
                                }
                            },
                            c.dim,
                        )),
                )
            })
            .when(!self.session.rows().is_empty(), |v| {
                v.child(
                    div()
                        .id("packet-scroll")
                        .flex_1()
                        .min_h_0()
                        .flex()
                        .on_scroll(cx.listener(|s, e: &ScrollEvent, _, cx| {
                            if s.follow && e.delta.pixel_delta(px(1.)).y > px(0.) {
                                s.follow = false;
                                cx.notify();
                            }
                        }))
                        .child(list),
                )
            })
    }

    fn workspace(
        &self,
        c: Colors,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let layout = self.prefs.layout;
        let split = |index: usize| {
            let owner = cx.weak_entity();
            move |state: &Entity<ResizableState>, _: &mut Window, cx: &mut App| {
                let sizes = state.read(cx).sizes();
                if let Some(&size) = sizes.get(usize::from(index == 1)) {
                    let _ = owner.update(cx, |s, cx| {
                        let layout = &mut s.prefs.layout;
                        match index {
                            0 => layout.sidebar = size.into(),
                            1 => layout.bottom = size.into(),
                            _ => layout.tree = size.into(),
                        }
                        s.store.update(&s.prefs);
                        cx.notify();
                    });
                }
            }
        };
        let left = split(0);
        let bottom = split(1);
        let middle = split(2);
        // ResizableState accepts measured logical pixels. Keep a readable minimum at 1070 × 560.
        let lower = h_resizable("inspect")
            .with_state(&self.splits[2])
            .on_resize(middle)
            .child(
                resizable_panel()
                    .size(px(layout.tree.clamp(276., 1600.)))
                    .size_range(px(276.)..Pixels::MAX)
                    .child(self.tree(c, cx)),
            )
            .child(
                resizable_panel()
                    .size_range(px(336.)..Pixels::MAX)
                    .child(self.hex(c, cx)),
            );
        let content = v_resizable("packet-stack")
            .with_state(&self.splits[1])
            .on_resize(bottom)
            .child(
                resizable_panel().size_range(px(205.)..Pixels::MAX).child(
                    col()
                        .size_full()
                        .child(self.packet_list(c, compact, cx))
                        .child(self.timing(c)),
                ),
            )
            .child(
                resizable_panel()
                    .size(px(layout.bottom.clamp(156., 1200.)))
                    .size_range(px(156.)..Pixels::MAX)
                    .child(lower),
            );
        h_resizable("workspace")
            .with_state(&self.splits[0])
            .on_resize(left)
            .child(
                resizable_panel()
                    .size(px(layout.sidebar.clamp(190., 270.)))
                    .size_range(px(190.)..px(270.))
                    .fixed()
                    .child(self.sidebar(c, cx)),
            )
            .child(
                resizable_panel()
                    .size_range(px(660.)..Pixels::MAX)
                    .child(content),
            )
    }

    fn footer(&self, c: Colors) -> Div {
        let status = self.status.text();
        row()
            .h(px(34.))
            .flex_shrink_0()
            .bg(c.panel)
            .border_t_1()
            .border_color(c.line)
            .px_4()
            .gap_4()
            .when_some(self.activity.warning(), |v, warning| {
                v.child(label(warning, c.red).flex_shrink_0())
            })
            .child(
                label(status.clone(), c.ink)
                    .truncate()
                    .id("status")
                    .tooltip(move |w, cx| Tooltip::new(status.clone()).build(w, cx)),
            )
            .when_some(self.store.warning, |v, w| {
                v.child(label(
                    match w {
                        Warning::Invalid => tr!("invalid"),
                        Warning::Unsaved => tr!("unsaved"),
                        Warning::MissingDir => tr!("missing_dir"),
                    },
                    c.red,
                ))
            })
            .child(div().flex_1())
            .when(self.session.paused(), |v| {
                v.child(
                    label(
                        tr!(
                            "pending",
                            n = self.session.pending(),
                            total = self.session.packets.len(),
                            limit = self.live_limit
                        ),
                        c.ink,
                    )
                    .flex_shrink_0(),
                )
            })
            .child(label(
                tr!(
                    "shown",
                    shown = self.session.rows().len(),
                    total = self.session.packets.len()
                ),
                c.ink,
            ))
            .child(label(
                tr!("errors", n = self.session.errors),
                if self.session.errors == 0 {
                    c.dim
                } else {
                    c.red
                },
            ))
            .child(label(format!("CH582F   {}/3", self.connected), c.dim))
    }
}

impl Render for Analyzer {
    fn render(&mut self, w: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let c = colors(cx);
        if self.page == Page::Capture {
            self.inspection.sync(&self.session);
            let width = self.splits[2]
                .read(cx)
                .sizes()
                .get(1)
                .copied()
                .unwrap_or_default();
            self.inspection.resize(width >= w.rem_size() * 36.);
        }
        let compact =
            w.viewport_size().width < px(if self.prefs.collapsed { 1190. } else { 1276. });
        col()
            .size_full()
            .key_context(if self.page == Page::Capture {
                "Analyzer Capture"
            } else if self.page == Page::Analytics {
                "Analyzer Analytics"
            } else {
                "Analyzer"
            })
            .on_action(cx.listener(|s, _: &crate::app::PauseView, _, cx| {
                s.packet_command(Command::Pause, cx)
            }))
            .on_action(
                cx.listener(|s, _: &crate::app::Tail, _, cx| s.packet_command(Command::Tail, cx)),
            )
            .on_action(cx.listener(|s, _: &crate::app::MarkPacket, _, cx| {
                s.packet_command(Command::Bookmark, cx)
            }))
            .on_action(
                cx.listener(|s, _: &crate::app::NextMark, _, cx| {
                    s.packet_command(Command::Next, cx)
                }),
            )
            .on_action(cx.listener(|s, _: &crate::app::TimeReference, _, cx| {
                s.packet_command(Command::Reference, cx)
            }))
            .on_action(cx.listener(|s, _: &crate::app::NextField, _, cx| {
                s.packet_command(Command::Field(1), cx)
            }))
            .on_action(cx.listener(|s, _: &crate::app::PreviousField, _, cx| {
                s.packet_command(Command::Field(-1), cx)
            }))
            .on_action(cx.listener(|s, _: &crate::app::CopyValue, _, cx| {
                s.packet_command(Command::CopyValue, cx)
            }))
            .on_action(cx.listener(|s, _: &crate::app::CopyHex, _, cx| {
                s.packet_command(Command::CopyHex, cx)
            }))
            .on_action(cx.listener(|s, _: &crate::app::NextByte, _, cx| {
                s.packet_command(Command::Byte(1), cx)
            }))
            .on_action(cx.listener(|s, _: &crate::app::PreviousByte, _, cx| {
                s.packet_command(Command::Byte(-1), cx)
            }))
            .on_action(cx.listener(|s, _: &crate::app::AutoScroll, _, cx| {
                s.packet_command(Command::Follow, cx)
            }))
            .on_action(cx.listener(|s, _: &crate::app::ExpandField, _, cx| {
                s.packet_command(Command::Expand, cx)
            }))
            .when(
                (self.session.projected() && self.page == Page::Capture)
                    || (self.page == Page::Analytics),
                |v| v.track_focus(&self.settings_focus),
            )
            .on_action(cx.listener(|s, _: &crate::app::ShowAnalytics, w, cx| {
                s.navigate(Page::Analytics, w, cx)
            }))
            .on_action(cx.listener(|s, _: &crate::app::InspectPlot, w, cx| s.inspect_window(w, cx)))
            .on_action(cx.listener(|s, _: &crate::app::FitPlot, _, cx| s.fit_plot(cx)))
            .on_action(cx.listener(|s, _: &crate::app::ZoomPlot, _, cx| s.zoom(0.5, cx)))
            .on_action(cx.listener(|s, _: &crate::app::WidenPlot, _, cx| s.zoom(2., cx)))
            .on_action(cx.listener(|s, _: &ShowOverview, w, cx| s.navigate(Page::Overview, w, cx)))
            .on_action(cx.listener(|s, _: &InspectDevice, w, cx| {
                if s.page == Page::Overview && s.move_device(0, w, cx) {
                    s.open_device(w, cx)
                }
            }))
            .on_action(cx.listener(|s, _: &ClearDevice, w, cx| {
                if s.page == Page::Capture {
                    if s.session.projected() {
                        s.restore_packets();
                        s.navigate(Page::Capture, w, cx)
                    } else {
                        s.remove_condition(cx)
                    }
                }
            }))
            .on_action(cx.listener(|s, _: &ShowCapture, w, cx| s.navigate(Page::Capture, w, cx)))
            .on_action(cx.listener(|s, _: &ShowSettings, w, cx| s.navigate(Page::Settings, w, cx)))
            .on_action(cx.listener(|s, _: &ToggleNavigation, w, cx| s.toggle_navigation(w, cx)))
            .on_action(
                cx.listener(|s, _: &crate::app::SaveSession, w, cx| s.save_session(false, w, cx)),
            )
            .on_action(
                cx.listener(|s, _: &crate::app::ShowHistory, w, cx| {
                    s.navigate(Page::History, w, cx)
                }),
            )
            .on_action(cx.listener(|s, _: &OpenCapture, w, cx| s.choose_file(false, w, cx)))
            .on_action(cx.listener(|s, _: &ExportCapture, w, cx| s.choose_file(true, w, cx)))
            .on_action(cx.listener(|s, _: &FocusFilter, w, cx| {
                if s.page == Page::Analytics {
                    s.analytics.list.search.focus_handle(cx).focus(w, cx);
                    return;
                }
                s.restore_packets();
                s.navigate(
                    if s.page == Page::Overview {
                        Page::Overview
                    } else {
                        Page::Capture
                    },
                    w,
                    cx,
                )
            }))
            .on_action(cx.listener(|s, _: &NextPacket, w, cx| {
                if s.page == Page::Analytics {
                    s.pan(1, cx);
                }
                if s.page == Page::Overview {
                    s.move_device(1, w, cx);
                }
                if s.page == Page::Capture {
                    s.step(1, cx)
                }
            }))
            .on_action(cx.listener(|s, _: &PreviousPacket, w, cx| {
                if s.page == Page::Analytics {
                    s.pan(-1, cx);
                }
                if s.page == Page::Overview {
                    s.move_device(-1, w, cx);
                }
                if s.page == Page::Capture {
                    s.step(-1, cx)
                }
            }))
            .bg(c.bg)
            .text_color(c.ink)
            .text_size(px(14.))
            .child(self.toolbar(c, cx))
            .child(
                row()
                    .items_stretch()
                    .flex_1()
                    .min_h_0()
                    .child(self.navigation(c, cx))
                    .child(div().flex_1().min_w_0().map(|v| match self.page {
                        Page::Analytics => v.child(self.analysis_view(c, cx)),
                        Page::Overview => v.child(self.overview(c, cx)),
                        Page::History => v.child(self.history_page(c, cx)),
                        Page::Settings => v.child(self.settings(c, cx)),
                        Page::Capture => v.child(self.workspace(c, compact, cx)),
                    })),
            )
            .when_some(self.file_bar(c, cx), |v, bar| v.child(bar))
            .child(self.footer(c))
    }
}
