use gpui_kit::{App, Hsla, component::ActiveTheme};
#[derive(Clone, Copy)]
pub(crate) struct Colors {
    pub(crate) bg: Hsla,
    pub(crate) panel: Hsla,
    pub(crate) line: Hsla,
    pub(crate) ink: Hsla,
    pub(crate) dim: Hsla,
    pub(crate) accent: Hsla,
    pub(crate) blue: Hsla,
    pub(crate) selected: Hsla,
    pub(crate) red: Hsla,
}

pub(crate) fn colors(cx: &App) -> Colors {
    let theme = cx.theme();
    Colors {
        bg: theme.background,
        panel: theme.sidebar,
        line: theme.border,
        ink: theme.foreground,
        dim: theme.muted_foreground,
        accent: theme.success,
        blue: theme.info,
        selected: theme.list_active,
        red: theme.danger,
    }
}
