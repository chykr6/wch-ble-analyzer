//! Shared Windows update policy. Network, install and state reads are blocking.
//! Call from a worker, never from a GPUI render or event handler.
use serde::{Deserialize, Serialize};

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const REPO: &str = "chykr6/wch-ble-analyzer";
#[cfg(windows)]
const PRODUCT: &str = "WCH BLE Analyzer";

#[cfg(windows)]
mod github;
#[cfg(windows)]
mod install;
#[cfg(windows)]
mod service;
#[cfg(windows)]
pub use service::{check_installed_update, check_now, run_updater, set_automatic, setup, snapshot};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    #[default]
    Never,
    Checking,
    Current,
    Available,
    Downloading,
    Waiting,
    Installed,
    Offline,
    RateLimited,
    VerificationFailed,
    DownloadFailed,
    Failed,
    Deferred,
}

/// Point-in-time report for Settings. The file switch and environment override are independent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Snapshot {
    pub installed: bool,
    /// An installed path with a temporarily unreadable marker. Retry locally.
    pub install_unavailable: bool,
    pub automatic: bool,
    pub env_disabled: bool,
    pub checked_at: Option<u64>,
    pub status: Status,
    pub version: Option<String>,
}

// The v0.1.0 reader also requires canonical decimal triples in this range.
fn parse_version(value: &str) -> anyhow::Result<[u16; 3]> {
    let mut parts = value.split('.');
    let mut result = [0; 3];
    for part in &mut result {
        let text = parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("Missing version component"))?;
        *part = text.parse()?;
        anyhow::ensure!(
            *part < u16::MAX && part.to_string() == text,
            "Invalid product version"
        );
    }
    anyhow::ensure!(parts.next().is_none(), "Expected a stable release");
    Ok(result)
}

/// Return a fixed-repository Release URL, even for a malformed local stamp.
pub fn release_url(version: &str) -> String {
    let version = if parse_version(version).is_ok() {
        version
    } else {
        CURRENT_VERSION
    };
    format!("https://github.com/{REPO}/releases/tag/v{version}")
}

#[cfg(not(windows))]
pub fn check_installed_update() {}
#[cfg(not(windows))]
pub fn snapshot() -> Snapshot {
    Snapshot::default()
}
#[cfg(not(windows))]
pub fn set_automatic(_: bool) -> Result<(), String> {
    Err("Windows only".into())
}
#[cfg(not(windows))]
pub fn check_now() -> Result<Snapshot, String> {
    Err("Windows only".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_numeric_versions_and_links() {
        assert!(parse_version("0.10.0").unwrap() > parse_version("0.9.99").unwrap());
        assert_eq!(parse_version("65534.1.0").unwrap(), [65534, 1, 0]);
        for invalid in [
            "v0.1.0",
            "0.2.3-beta",
            "0.02.3",
            "80000.2.3",
            "1.65535.0",
            "1.2",
            "+1.2.3",
            "1.2.3.0",
            "1.2.3\n",
            "1.2.3/../../x",
        ] {
            assert!(parse_version(invalid).is_err());
            assert_eq!(release_url(invalid), release_url(CURRENT_VERSION));
        }
        assert!(release_url("2.0.1").ends_with("/releases/tag/v2.0.1"));
    }
}
