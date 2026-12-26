use super::packet_tools::Command;
use crate::{
    app::Analyzer,
    components::{col, label, row},
    state::session::Session,
    theme::Colors,
};
use gpui_kit::{
    component::{Disableable, tooltip::Tooltip},
    prelude::*,
    *,
};
use std::{collections::HashSet, ops::Range};
use wch_ble_core::{PacketField, PacketInspection};

#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InspectionState {
    field: Option<usize>,
    cursor: Option<usize>,
    #[serde(deserialize_with = "crate::state::workspace::bounded::<1024,_,_>")]
    collapsed: Vec<usize>,
}

impl InspectionState {
    pub(crate) fn valid(&self, view: &PacketInspection) -> bool {
        self.collapsed.len() <= view.fields.len()
            && self.collapsed.windows(2).all(|pair| pair[0] < pair[1])
            && self.collapsed.iter().all(|&id| {
                id < view.fields.len()
                    && view
                        .fields
                        .get(id + 1)
                        .is_some_and(|f| f.parent == Some(id))
            })
            && match self.field {
                Some(id) => view
                    .fields
                    .get(id)
                    .is_some_and(|f| match (&f.range, self.cursor) {
                        (Some(range), Some(byte)) => range.contains(&byte),
                        (None, None) => true,
                        _ => false,
                    }),
                None => self.cursor.is_none(),
            }
    }
}

const NARROW: usize = 8;
const WIDE: usize = 16;
#[derive(Default)]
pub(crate) struct Inspector {
    packet: Option<usize>,
    wide: bool,
    view: PacketInspection,
    field: Option<usize>,
    cursor: Option<usize>,
    collapsed: HashSet<usize>,
    visible: Vec<(usize, usize)>,
    tree: UniformListScrollHandle,
    bytes: UniformListScrollHandle,
}

impl Inspector {
    pub(crate) fn snapshot(&self, selected: Option<usize>) -> Option<InspectionState> {
        if selected.is_none() || selected != self.packet {
            return None;
        }
        let mut collapsed: Vec<_> = self.collapsed.iter().copied().collect();
        collapsed.sort_unstable();
        Some(InspectionState {
            field: self.field,
            cursor: self.cursor,
            collapsed,
        })
    }

    pub(crate) fn restore(
        prepared: Option<(usize, PacketInspection)>,
        saved: Option<InspectionState>,
    ) -> Self {
        let mut inspector = Self::default();
        if let Some((id, view)) = prepared {
            inspector.load(id, view, saved);
        }
        inspector
    }

    fn columns(&self) -> usize {
        if self.wide { WIDE } else { NARROW }
    }

    pub(super) fn resize(&mut self, wide: bool) {
        if self.wide != wide {
            self.wide = wide;
            if let Some(offset) = self.cursor {
                self.bytes
                    .scroll_to_item(offset / self.columns(), ScrollStrategy::Nearest);
            }
        }
    }

    pub(super) fn sync(&mut self, session: &Session) {
        if self.packet == session.selected {
            return;
        }
        *self = Self {
            wide: self.wide,
            ..Default::default()
        };
        if let Some(i) = session.selected {
            self.load(i, session.packets[i].inspect(), None);
        }
    }

    fn load(&mut self, i: usize, view: PacketInspection, saved: Option<InspectionState>) {
        self.packet = Some(i);
        self.view = view;
        if let Some(state) = saved {
            self.collapsed = state.collapsed.into_iter().collect();
            self.rebuild();
            if let Some(field) = state.field {
                self.select(field, state.cursor);
            }
        } else {
            for (ix, f) in self.view.fields.iter().enumerate() {
                if f.label == "DLT 256" {
                    self.collapsed.insert(ix);
                }
            }
            self.rebuild();
            if let Some(i) = self.view.fields.iter().position(|f| f.label == "PDU") {
                self.select(i, None);
            }
        }
    }

    fn rebuild(&mut self) {
        self.visible.clear();
        let mut depths: Vec<Option<usize>> = Vec::with_capacity(self.view.fields.len());
        for (i, f) in self.view.fields.iter().enumerate() {
            let depth = match f.parent {
                None => Some(0),
                Some(p) if self.collapsed.contains(&p) => None,
                Some(p) => depths[p].map(|d: usize| d + 1),
            };
            depths.push(depth);
            if let Some(depth) = depth {
                self.visible.push((i, depth));
            }
        }
    }

    fn current(&self) -> Option<&PacketField> {
        self.view.fields.get(self.field?)
    }
    fn branch(&self, i: usize) -> bool {
        self.view
            .fields
            .get(i + 1)
            .is_some_and(|f| f.parent == Some(i))
    }

    fn select(&mut self, i: usize, byte: Option<usize>) {
        let Some(f) = self.view.fields.get(i) else {
            return;
        };
        self.field = Some(i);
        self.cursor = byte.or_else(|| f.range.as_ref().map(|r| r.start));
        let mut parent = f.parent;
        let mut changed = false;
        while let Some(p) = parent {
            changed |= self.collapsed.remove(&p);
            parent = self.view.fields[p].parent;
        }
        if changed {
            self.rebuild();
        }
        if let Ok(pos) = self.visible.binary_search_by_key(&i, |entry| entry.0) {
            self.tree.scroll_to_item(pos, ScrollStrategy::Nearest);
        }
        if let Some(at) = self.cursor {
            self.bytes
                .scroll_to_item(at / self.columns(), ScrollStrategy::Nearest);
        }
    }

    fn locate(&mut self, at: usize) {
        if let Some(i) = self.view.field_at(at) {
            self.select(i, Some(at));
        }
    }

    fn toggle(&mut self, i: usize) {
        if !self.branch(i) {
            return;
        }
        if !self.collapsed.remove(&i) {
            self.collapsed.insert(i);
        }
        self.rebuild();
        self.select(i, None);
    }

    fn copy(&self, hex: bool) -> Option<String> {
        if !hex {
            return Some(self.current()?.value.clone());
        }
        let data = self.view.bytes.get(self.current()?.range.clone()?)?;
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut text = String::with_capacity(data.len() * 3);
        for byte in data {
            if !text.is_empty() {
                text.push(' ');
            }
            text.push(char::from(HEX[(byte >> 4) as usize]));
            text.push(char::from(HEX[(byte & 15) as usize]));
        }
        Some(text)
    }

    pub(super) fn command(&mut self, action: Command, cx: &mut App) {
        match action {
            Command::Field(by) => {
                if let Some(ix) = self
                    .field
                    .and_then(|id| self.visible.binary_search_by_key(&id, |v| v.0).ok())
                    && let Some(&(id, _)) = self.visible.get(ix.saturating_add_signed(by))
                {
                    self.select(id, None);
                }
            }
            Command::Byte(by) => {
                self.locate(self.cursor.map_or(0, |i| i.saturating_add_signed(by)))
            }
            Command::Expand => {
                if let Some(id) = self.field {
                    self.toggle(id)
                }
            }
            Command::CopyHex | Command::CopyValue => {
                if let Some(text) = self.copy(matches!(action, Command::CopyHex)) {
                    cx.write_to_clipboard(ClipboardItem::new_string(text));
                }
            }
            _ => {}
        }
    }
}

// Keep machine field names in core and localize descriptive labels here.
fn caption(f: &PacketField) -> SharedString {
    match f.label {
        "Local Name" => tr!("name").into(),
        "Length" => tr!("field_length").into(),
        "Payload" => tr!("payload").into(),
        "LL Header" => tr!("ll_header").into(),
        "error" => tr!("packet_error").into(),
        "noise" => tr!("noise").into(),
        "flags" => tr!("flags").into(),
        other => other.into(),
    }
}

fn source(f: &PacketField) -> String {
    let Some(r) = &f.range else {
        return tr!("no_source");
    };
    let mut text = format!("[{:04X}, {:04X})", r.start, r.end);
    if let Some(bits) = &f.bits {
        text.push_str(&format!("  LSB0 [{}, {})", bits.start, bits.end));
    }
    text
}

fn heading(c: Colors) -> Div {
    row().px_2().h_8().gap_2().flex_shrink_0().bg(c.panel)
}

impl Analyzer {
    pub(super) fn tree(&self, c: Colors, cx: &mut Context<Self>) -> Div {
        let state = &self.inspection;
        let mut pane = col().size_full().overflow_hidden();
        let Some(id) = state.packet else {
            return pane
                .child(heading(c).child(label(tr!("details"), c.ink)))
                .child(div().p_3().child(tr!("select_packet")));
        };
        let packet = &self.session.packets[id];
        let title = heading(c)
            .child(label(format!("{}  #{}", tr!("details"), id + 1), c.ink))
            .child(div().flex_1())
            .child(
                self.command_button("copy-value", tr!("copy_value"), Command::CopyValue, cx)
                    .disabled(state.field.is_none())
                    .tooltip("Ctrl+Shift+C"),
            );
        pane = pane.child(title).child(
            row()
                .px_2()
                .gap_2()
                .h_6()
                .flex_shrink_0()
                .child(label(format!("{} µs", packet.us), c.dim))
                .child(label(
                    packet.error.map(str::to_owned).unwrap_or_else(|| tr!("ok")),
                    if packet.error.is_some() { c.red } else { c.dim },
                )),
        );
        let tree = uniform_list(
            "fields",
            state.visible.len(),
            cx.processor(move |s, range: Range<usize>, _, cx| {
                let state = &s.inspection;
                range
                    .map(|j| {
                        let (i, depth) = state.visible[j];
                        let f = &state.view.fields[i];
                        let branch = state.branch(i);
                        let tooltip = format!("{}   {}   {}", caption(f), f.value, source(f));
                        let arrow = div()
                            .id(("expand", i))
                            .w_5()
                            .flex_shrink_0()
                            .text_center()
                            .when(branch, |v| {
                                v.child(if state.collapsed.contains(&i) {
                                    "▸"
                                } else {
                                    "▾"
                                })
                                .hover(move |v| v.bg(c.line))
                                .on_click(cx.listener(
                                    move |s, _, _, cx| {
                                        cx.stop_propagation();
                                        s.inspection.toggle(i);
                                        cx.notify();
                                    },
                                ))
                            });
                        row()
                            .id(("field", i))
                            .w_full()
                            .h_6()
                            .pr_2()
                            .pl(rems(0.25 + depth as f32 * 0.9))
                            .text_xs()
                            .bg(if state.field == Some(i) {
                                c.selected
                            } else {
                                c.bg
                            })
                            .when(state.field != Some(i), |v| v.hover(move |v| v.bg(c.panel)))
                            .child(arrow)
                            .child(
                                div()
                                    .mr_2()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(caption(f)),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .font_family("Consolas")
                                    .truncate()
                                    .child(f.value.clone()),
                            )
                            .tooltip(move |w, cx| Tooltip::new(tooltip.clone()).build(w, cx))
                            .on_click(cx.listener(move |s, _, _, cx| {
                                s.inspection.select(i, None);
                                cx.notify();
                            }))
                    })
                    .collect()
            }),
        )
        .track_scroll(&state.tree)
        .w_full()
        .flex_1()
        .min_h_0();
        pane.child(tree)
    }

    pub(super) fn hex(&self, c: Colors, cx: &mut Context<Self>) -> Div {
        let state = &self.inspection;
        let title = heading(c)
            .child(label("HEX / ASCII", c.ink))
            .child(label(format!("{} B", state.view.bytes.len()), c.dim))
            .child(div().flex_1())
            .child(
                self.command_button("copy-hex", tr!("copy_hex"), Command::CopyHex, cx)
                    .disabled(state.current().and_then(|f| f.range.as_ref()).is_none())
                    .tooltip("Ctrl+Alt+C"),
            );
        let mut pane = col().size_full().overflow_hidden().child(title);
        if state.packet.is_none() {
            return pane;
        }
        let tip = if state.view.pdu_offset == 0 {
            tr!("pdu_origin")
        } else {
            tr!("pcap_origin")
        };
        pane = pane.child(
            row().px_2().h_6().flex_shrink_0().child(
                label(tip.clone(), c.dim)
                    .truncate()
                    .id("origin")
                    .tooltip(move |w, cx| Tooltip::new(tip.clone()).build(w, cx)),
            ),
        );
        let columns = state.columns();
        let selected = c.blue.opacity(0.24);
        let bytes = uniform_list(
            "bytes",
            state.view.bytes.len().div_ceil(columns),
            cx.processor(move |s, range: Range<usize>, _, cx| {
                let state = &s.inspection;
                let highlight = state.current().and_then(|f| f.range.as_ref());
                range
                    .map(|j| {
                        let start = j * columns;
                        let mut line =
                            row().h_6().px_2().text_sm().font_family("Consolas").child(
                                div().w_10().text_color(c.dim).child(format!("{start:04X}")),
                            );
                        for ascii in [false, true] {
                            if ascii {
                                line = line.child(div().w_3());
                            }
                            for i in start..start + columns {
                                let cell = div()
                                    .w(rems(if ascii { 0.64 } else { 1.31 }))
                                    .h_6()
                                    .text_center();
                                let Some(&b) = state.view.bytes.get(i) else {
                                    line = line.child(cell);
                                    continue;
                                };
                                let text = if !ascii {
                                    format!("{b:02X}")
                                } else if (32..127).contains(&b) {
                                    char::from(b).to_string()
                                } else {
                                    ".".into()
                                };
                                line = line.child(
                                    cell.id((if ascii { "ascii" } else { "byte" }, i))
                                        .when(highlight.is_some_and(|r| r.contains(&i)), |v| {
                                            v.bg(selected).text_color(c.ink)
                                        })
                                        .when(state.cursor == Some(i), |v| v.underline())
                                        .hover(move |v| v.bg(c.line).text_color(c.ink))
                                        .child(text)
                                        .on_click(cx.listener(move |s, _, _, cx| {
                                            s.inspection.locate(i);
                                            cx.notify();
                                        })),
                                );
                            }
                        }
                        line
                    })
                    .collect()
            }),
        )
        .track_scroll(&state.bytes)
        .w_full()
        .flex_1()
        .min_h_0();
        pane.when(state.view.bytes.is_empty(), |v| {
            v.child(div().p_2().child(tr!("no_bytes")))
        })
        .child(bytes)
        .when_some(state.current(), |v, f| {
            v.child(
                heading(c)
                    .child(label(caption(f), c.ink))
                    .child(label(source(f), c.dim)),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[::core::prelude::v1::test]
    fn malformed_long_pdu_copies_every_byte() {
        let data: Vec<_> = (0u8..=255).cycle().take(1024 * 1024 - 22).collect();
        let mut session = Session::default();
        session.push(wch_ble_core::Packet::new(
            1,
            37,
            -42,
            wch_ble_core::ADV,
            &data,
            None,
        ));
        let mut inspector = Inspector::default();
        inspector.sync(&session);
        let hex = inspector.copy(true).unwrap();
        assert_eq!(hex.len(), data.len() * 3 - 1);
        assert!(
            hex.split(' ')
                .map(|word| u8::from_str_radix(word, 16).unwrap())
                .eq(data)
        );
    }

    #[::core::prelude::v1::test]
    fn byte_reopens_branch_and_copies_only_source() {
        let mut session = Session::default();
        session.push(wch_ble_core::Packet::new(
            1,
            37,
            -42,
            wch_ble_core::ADV,
            &[0, 6, 1, 2, 3, 4, 5, 6],
            None,
        ));
        let mut inspector = Inspector::default();
        inspector.sync(&session);
        let pdu = inspector.field.unwrap();
        inspector.toggle(pdu);
        let saved = inspector.snapshot(session.selected).unwrap();
        assert!(saved.valid(&session.packets[0].inspect()));
        let mut inspector =
            Inspector::restore(Some((0, session.packets[0].inspect())), Some(saved));
        assert!(inspector.collapsed.contains(&pdu));
        inspector.locate(4);
        assert!(!inspector.collapsed.contains(&pdu));
        assert_eq!(inspector.copy(true).unwrap(), "01 02 03 04 05 06");
        assert_eq!(inspector.copy(false).unwrap(), "06:05:04:03:02:01");
        inspector.locate(usize::MAX);
        assert_eq!(inspector.cursor, Some(4));
        let saved = inspector.snapshot(session.selected).unwrap();
        assert!(saved.valid(&session.packets[0].inspect()));
        let restored = Inspector::restore(Some((0, session.packets[0].inspect())), Some(saved));
        assert_eq!(restored.cursor, Some(4));
        assert_eq!(restored.field, inspector.field);
        inspector.select(0, None);
        assert!(inspector.copy(true).is_none());
        inspector.locate(0);
        assert!(inspector.current().unwrap().bits.is_some());
        assert_eq!(inspector.copy(true).unwrap(), "00");
    }
}
