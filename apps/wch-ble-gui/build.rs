#[path = "../../tools/windows/resources.rs"]
mod resources;

fn main() {
    // The translation macro reads these files during expansion. Track them
    // in production builds as well as in tests that use include_str!.
    println!("cargo::rerun-if-changed=locales");
    resources::embed("wch-ble-gui", "WCH BLE Analyzer");
}
