#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() -> std::process::ExitCode {
    #[cfg(windows)]
    return wch_ble_update::setup().into();
    #[cfg(not(windows))]
    std::process::ExitCode::FAILURE
}
