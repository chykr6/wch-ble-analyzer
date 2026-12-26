//! One exclusive install.lock shared with v0.1.0. Only the independent helper
//! downloads and switches installed apps, so the parent may exit at any time.
use std::{
    env,
    fs::{self, File},
    io::{self, Read, Seek, Write},
    os::windows::{fs::OpenOptionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::{CURRENT_VERSION, PRODUCT, Snapshot, Status, github, install, parse_version};

mod offline;
mod report;
#[cfg(test)]
mod tests;
pub use offline::setup;
use report::Check;

const DISABLED: &str = "updates.disabled";
const STAMP: &str = "last-check";
const DAY: Duration = Duration::from_secs(86_400);

fn lock(root: &Path) -> io::Result<File> {
    File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(root.join("install.lock"))
}

fn base_dir(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

fn root_dir() -> Option<PathBuf> {
    Some(base_dir("LOCALAPPDATA")?.join("Programs").join(PRODUCT))
}

fn marker_matches(root: &Path) -> io::Result<bool> {
    let mut text = String::new();
    match File::open(root.join("app/installed.version")) {
        Ok(file) => file.take(18).read_to_string(&mut text)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    Ok(text == CURRENT_VERSION)
}

fn matching_marker(root: &Path) -> bool {
    marker_matches(root).unwrap_or(false)
}

fn client_root(exe: &Path, root: PathBuf) -> io::Result<Option<PathBuf>> {
    let Some(parent) = exe.parent() else {
        return Ok(None);
    };
    let app = root.join("app");
    if parent != app && (!app.try_exists()? || parent.canonicalize()? != app.canonicalize()?) {
        return Ok(None);
    }
    Ok(marker_matches(&root)?.then_some(root))
}

fn installed_root() -> io::Result<Option<PathBuf>> {
    let Some(root) = root_dir().filter(|_| !cfg!(debug_assertions)) else {
        return Ok(None);
    };
    client_root(&env::current_exe()?, root)
}

fn helper_path(root: &Path) -> PathBuf {
    root.join(format!("Update-{CURRENT_VERSION}.exe"))
}

fn env_disabled() -> bool {
    env::var_os("WCH_BLE_NO_UPDATE").is_some()
}

fn automatic(root: &Path) -> bool {
    matches!(root.join(DISABLED).try_exists(), Ok(false))
}

fn recent(root: &Path) -> bool {
    root.join(STAMP)
        .metadata()
        .and_then(|m| m.modified())
        .ok()
        .and_then(|stamp| stamp.elapsed().ok())
        .is_some_and(|age| age < DAY)
}

fn launch(root: &Path, action: &str) -> io::Result<Child> {
    Command::new(helper_path(root))
        .arg(action)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(0x08000000) // CREATE_NO_WINDOW, including stdio MCP clients.
        .spawn()
}

/// Request a throttled check at launch without waiting for the updater.
pub fn check_installed_update() {
    if env_disabled() {
        return;
    }
    let Ok(Some(root)) = installed_root() else {
        return;
    };
    if !automatic(&root) || recent(&root) {
        return;
    }
    if launch(&root, "--background").is_ok() {
        return;
    }
    // A missing or blocked helper cannot report its own startup failure.
    if let Ok(_guard) = lock(&root)
        && !recent(&root)
        && let Ok(mut check) = Check::begin(&root)
    {
        let _ = check.publish(&root, Status::Failed);
    }
}

/// Read only the current installation's preferences and local update report.
pub fn snapshot() -> Snapshot {
    local_snapshot(installed_root())
}

fn local_snapshot(location: io::Result<Option<PathBuf>>) -> Snapshot {
    match location {
        Ok(Some(root)) => report::read(&root),
        Ok(None) => Snapshot {
            env_disabled: env_disabled(),
            ..Snapshot::default()
        },
        Err(_) => Snapshot {
            installed: true,
            install_unavailable: true,
            status: Status::Failed,
            env_disabled: env_disabled(),
            ..Snapshot::default()
        },
    }
}

fn toggle(root: &Path, enabled: bool) -> io::Result<()> {
    let path = root.join(DISABLED);
    if enabled {
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Ok(meta) if meta.is_file() && meta.len() == 0 => fs::remove_file(path),
            _ => Err(io::Error::other("Not an empty update marker")),
        }
    } else {
        match File::create_new(path) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// Change the existing install-root opt-out marker, independent of GUI preferences.
pub fn set_automatic(enabled: bool) -> Result<(), String> {
    let root = installed_root()
        .map_err(|e| e.to_string())?
        .filter(|_| !env_disabled())
        .ok_or("Unavailable")?;
    toggle(&root, enabled).map_err(|e| e.to_string())
}

/// Explicit checks bypass the daily timer. A disabled installation only checks metadata.
pub fn check_now() -> Result<Snapshot, String> {
    let Some(root) = installed_root().map_err(|e| e.to_string())? else {
        let mut report = local_snapshot(Ok(None));
        report.checked_at = Some(now());
        report.status = match github::latest(CURRENT_VERSION) {
            Ok(Some(asset)) => {
                report.version = Some(asset.version);
                Status::Available
            }
            Ok(None) => Status::Current,
            Err(status) => status,
        };
        return Ok(report);
    };
    let mut child = launch(&root, "--manual").map_err(|e| e.to_string())?;
    // Wait only for handoff or early failure, never for the client exit barrier.
    for _ in 0..100 {
        let state = report::read(&root);
        if matches!(
            state.status,
            Status::Checking | Status::Downloading | Status::Waiting
        ) {
            return Ok(state);
        }
        if let Some(code) = child.try_wait().map_err(|e| e.to_string())? {
            return if code.success() {
                Ok(report::read(&root))
            } else {
                Err("Updater unavailable".into())
            };
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err("Updater did not acknowledge request".into())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Entry point for the installed versioned helper. Do not run a portable ZIP in place.
pub fn run_updater() -> u8 {
    let mut args = env::args_os().skip(1);
    let manual = match (args.next().as_deref().and_then(|v| v.to_str()), args.next()) {
        (Some("--manual"), None) => true,
        (Some("--background"), None) => false,
        _ => return 2,
    };
    let Some(root) = root_dir() else { return 1 };
    let Ok(exe) = env::current_exe().and_then(fs::canonicalize) else {
        return 1;
    };
    if helper_path(&root).canonicalize().ok().as_ref() != Some(&exe) {
        return 2;
    }
    let Ok(_guard) = lock(&root) else { return 1 };
    let enabled = || !env_disabled() && automatic(&root);
    if !matching_marker(&root) || (!manual && (!enabled() || recent(&root))) {
        return 0;
    }
    let apply = enabled();
    let result = run_check(
        &root,
        || github::latest(CURRENT_VERSION),
        github::download,
        || apply && enabled() && matching_marker(&root),
        || install::busy(&root),
        Duration::from_secs(6 * 3600),
    );
    u8::from(result.is_err())
}

fn run_check(
    root: &Path,
    latest: impl FnOnce() -> Result<Option<github::Asset>, Status>,
    download: impl FnOnce(&github::Asset) -> Result<Vec<u8>, Status>,
    enabled: impl Fn() -> bool,
    busy: impl Fn() -> bool,
    timeout: Duration,
) -> io::Result<()> {
    // Publish before connecting so failures and simultaneous launches are also throttled.
    let mut check = Check::begin(root)?;
    let result = (|| {
        let Some(asset) = latest()? else {
            return Ok(Status::Current);
        };
        check.version = Some(asset.version.clone());
        if !enabled() {
            return Ok(Status::Available);
        }
        check
            .publish(root, Status::Downloading)
            .map_err(|_| Status::Failed)?;
        let mut bytes = download(&asset)?;
        if !enabled() {
            return Ok(Status::Deferred);
        }
        let mut stage = stage_package(root, &bytes, &asset.version)?;
        if busy() {
            // Report readiness only after ZIP and PE verification. Retain just the compressed
            // package in a delete-on-close file during a potentially long capture. Do not
            // activate a directory which has been left writable throughout the wait.
            drop(stage);
            let mut cache = tempfile::tempfile_in(root).map_err(|_| Status::Failed)?;
            cache.write_all(&bytes).map_err(|_| Status::Failed)?;
            let len = bytes.len();
            drop(bytes);
            check
                .publish(root, Status::Waiting)
                .map_err(|_| Status::Failed)?;
            let start = Instant::now();
            while busy() {
                if !enabled() || start.elapsed() >= timeout {
                    return Ok(Status::Deferred);
                }
                thread::sleep(Duration::from_secs(2));
            }
            if !enabled() {
                return Ok(Status::Deferred);
            }
            cache.rewind().map_err(|_| Status::Failed)?;
            bytes = vec![0; len];
            cache
                .read_exact(&mut bytes)
                .map_err(|_| Status::VerificationFailed)?;
            github::verify(&asset, &bytes)?;
            stage = stage_package(root, &bytes, &asset.version)?;
        }
        drop(bytes);
        if !enabled() {
            return Ok(Status::Deferred);
        }
        install::activate(root, stage.path(), &asset.version, || !enabled() || busy()).map_err(
            |error| {
                if install::is_deferred(&error) {
                    Status::Deferred
                } else {
                    Status::Failed
                }
            },
        )?;
        Ok(Status::Installed)
    })();
    let status = result.unwrap_or_else(|status| status);
    check.publish(root, status)?;
    if status == Status::Failed {
        return Err(io::Error::other("Update failed"));
    }
    Ok(())
}

fn extraction_status(error: anyhow::Error) -> Status {
    // The ZIP is read from memory. Native I/O errors on the destination
    // (permissions, sharing or disk space) do not imply a corrupt download.
    match error.downcast_ref::<io::Error>() {
        Some(e) if e.raw_os_error().is_some() && e.kind() != io::ErrorKind::NotFound => {
            Status::Failed
        }
        _ => Status::VerificationFailed,
    }
}

fn stage_package(root: &Path, bytes: &[u8], version: &str) -> Result<tempfile::TempDir, Status> {
    let stage = tempfile::Builder::new()
        .prefix("stage-")
        .tempdir_in(root)
        .map_err(|_| Status::Failed)?;
    install::extract(bytes, stage.path(), version).map_err(extraction_status)?;
    Ok(stage)
}
