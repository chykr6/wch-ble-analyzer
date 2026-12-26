use gpui_kit::{prelude::*, *};
pub(crate) fn row() -> Div {
    div().flex().items_center()
}

pub(crate) fn col() -> Div {
    div().flex().flex_col()
}

pub(crate) fn cell(s: impl Into<SharedString>, w: f32) -> Div {
    div().w(px(w)).flex_shrink_0().truncate().child(s.into())
}

pub(crate) fn label(s: impl Into<SharedString>, color: Hsla) -> Div {
    div()
        .text_size(px(12.))
        .text_color(color)
        .font_weight(FontWeight::SEMIBOLD)
        .child(s.into())
}
