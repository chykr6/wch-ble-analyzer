//! A single writer holds install.lock around extraction, switching and rollback.
use std::{
    fmt,
    fs::{self, File},
    io::{self, Read},
    os::windows::fs::MetadataExt,
    path::Path,
    thread,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use tempfile::{Builder, NamedTempFile};
use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

use crate::parse_version;

mod archive;
mod platform;
#[cfg(test)]
mod tests;

pub use archive::extract;
pub use platform::{busy, shortcut};

const MARKER: &str = "installed.version";
const UPDATER: &str = "Update.exe";
const CLIENTS: [&str; 2] = ["wch-ble.exe", "wch-ble-gui.exe"];
const RESTORE_RETRIES: usize = 50;

#[derive(Debug)]
struct Deferred;

impl fmt::Display for Deferred {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("A client or file is in use")
    }
}

impl std::error::Error for Deferred {}

/// Only a busy client or a confirmed sharing conflict with an intact install
/// is retryable. Restoration errors never receive this marker.
pub fn is_deferred(error: &anyhow::Error) -> bool {
    error.is::<Deferred>()
}

fn check_path(path: &Path, directory: bool) -> Result<()> {
    let metadata = path.symlink_metadata()?;
    ensure!(
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0
            && if directory {
                metadata.is_dir()
            } else {
                metadata.is_file()
            },
        "Unexpected installation path"
    );
    Ok(())
}

fn marker(dir: &Path) -> Result<String> {
    let path = dir.join(MARKER);
    check_path(&path, false)?;
    let mut value = String::new();
    // Three five-digit fields and two separators, plus one to detect overflow.
    File::open(path)?.take(18).read_to_string(&mut value)?;
    Ok(value)
}

fn copy_helper(source: &Path, root: &Path) -> Result<NamedTempFile> {
    let mut copy = NamedTempFile::new_in(root)?;
    io::copy(&mut File::open(source)?, &mut copy)?;
    copy.as_file().sync_all()?;
    Ok(copy)
}

/// Install only an extracted, verified stage in the installation directory.
pub fn activate(root: &Path, stage: &Path, version: &str, busy: impl Fn() -> bool) -> Result<()> {
    let next = parse_version(version)?;
    let app = root.join("app");
    ensure!(
        stage.parent() == Some(root) && stage != app,
        "Invalid stage"
    );
    check_path(stage, true)?;
    ensure!(marker(stage)? == version, "Wrong staged version");
    let replacing = app.try_exists()?;
    if replacing {
        check_path(&app, true)?;
        ensure!(parse_version(&marker(&app)?)? <= next, "Downgrade blocked");
    }

    // A same-version repair can have a different compiler timestamp. Never
    // overwrite an unrelated file, and restore the old helper on failure.
    let helper = root.join(format!("Update-{version}.exe"));
    let original = if helper.try_exists()? {
        check_path(&helper, false)?;
        platform::verify_exe(&helper, UPDATER, version)?;
        Some(copy_helper(&helper, root)?)
    } else {
        None
    };
    let new_helper = copy_helper(&stage.join(UPDATER), root)?;
    ensure!(!busy(), Deferred);
    if original.is_some() {
        new_helper.persist(&helper)?;
    } else {
        new_helper.persist_noclobber(&helper)?;
    }
    if let Err(error) = switch(root, &app, stage, replacing) {
        if let Some(original) = original {
            original
                .persist(&helper)
                .context("Cannot restore updater")?;
        } else {
            fs::remove_file(&helper)?;
        }
        return Err(error);
    }
    Ok(())
}

fn switch(root: &Path, app: &Path, stage: &Path, replacing: bool) -> Result<()> {
    if !replacing {
        return platform::move_directory(stage, app);
    }

    // Reserve a unique sibling name, then release it before renaming. No
    // cleanup guard may ever own the only remaining copy of the old program.
    let reservation = Builder::new()
        .prefix("previous-")
        .rand_bytes(16)
        .tempdir_in(root)?;
    let previous = reservation.path().to_owned();
    reservation.close()?;
    platform::move_directory(app, &previous)?;
    publish(stage, app, &previous, RESTORE_RETRIES)
}

fn publish(stage: &Path, app: &Path, previous: &Path, retries: usize) -> Result<()> {
    let Err(error) = platform::move_directory(stage, app) else {
        return Ok(());
    };
    // A temporary open handle (e.g. an antivirus scan) can also block the
    // reverse rename. Retry it for up to five seconds, never replacing app.
    let mut restore = platform::move_without_replacing(previous, app);
    for _ in 0..retries {
        if restore.is_ok() || !matches!(app.try_exists(), Ok(false)) {
            break;
        }
        thread::sleep(Duration::from_millis(100));
        restore = platform::move_without_replacing(previous, app);
    }
    restore.context("Restore failed, original version remains in previous-*")?;
    Err(error).context("Switch failed, original version restored")
}
