#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() -> std::process::ExitCode {
    #[cfg(windows)]
    return wch_ble_update::run_updater().into();
    #[cfg(not(windows))]
    std::process::ExitCode::FAILURE
}
