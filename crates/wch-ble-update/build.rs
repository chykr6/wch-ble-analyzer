#[path = "../../tools/windows/resources.rs"]
mod resources;

fn main() {
    resources::embed("Update", "WCH BLE Analyzer Update");
    resources::embed("WCH-BLE-Setup", "WCH BLE Analyzer Setup");
}
