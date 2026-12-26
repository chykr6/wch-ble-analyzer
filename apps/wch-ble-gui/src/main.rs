#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

rust_i18n::i18n!("locales", fallback = "en");
macro_rules! tr {
    ($($args:tt)*) => { rust_i18n::t!($($args)*).into_owned() };
}

mod app;
mod components;
mod i18n;
mod library;
mod settings;
mod state;
mod theme;
mod views;

fn main() {
    let _ = std::thread::Builder::new()
        .name("update-launcher".into())
        .spawn(wch_ble_core::check_installed_update);
    app::run();
}
