#[path = "../../tools/windows/resources.rs"]
mod resources;

fn main() {
    resources::embed("wch-ble", "WCH BLE Analyzer CLI");
}
