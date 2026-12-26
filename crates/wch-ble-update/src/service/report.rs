use super::*;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub(super) struct Check {
    checked_at: u64,
    status: Status,
    pub(super) version: Option<String>,
}

impl Check {
    pub(super) fn begin(root: &Path) -> io::Result<Self> {
        let mut check = Self {
            checked_at: now(),
            status: Status::Checking,
            version: None,
        };
        check.publish(root, Status::Checking)?;
        Ok(check)
    }

    pub(super) fn publish(&mut self, root: &Path, status: Status) -> io::Result<()> {
        self.status = status;
        let mut file = tempfile::NamedTempFile::new_in(root)?;
        serde_json::to_writer(&mut file, self)?;
        file.as_file().sync_all()?;
        file.persist(root.join(STAMP))?;
        Ok(())
    }
}

pub(super) fn read(root: &Path) -> Snapshot {
    let mut report = Snapshot {
        installed: true,
        automatic: automatic(root),
        env_disabled: env_disabled(),
        ..Snapshot::default()
    };
    let mut text = String::new();
    let stamp = root.join(STAMP);
    let Ok(file) = File::open(&stamp) else {
        if stamp.try_exists().unwrap_or(true) {
            report.status = Status::Failed;
        }
        return report;
    };
    report.checked_at = file
        .metadata()
        .and_then(|m| m.modified())
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    if file.take(1025).read_to_string(&mut text).is_err() || text.len() > 1024 {
        report.status = Status::Failed;
        return report;
    }
    if let Ok(check) = serde_json::from_str::<Check>(&text) {
        report.checked_at = Some(check.checked_at);
        report.version = check.version.filter(|v| parse_version(v).is_ok());
        report.status = check.status;
        if matches!(
            report.status,
            Status::Checking | Status::Downloading | Status::Waiting
        ) && !matches!(File::open(root.join("install.lock")), Err(e) if e.raw_os_error() == Some(32))
        {
            // A killed helper no longer owns the exclusive lock. Never strand the UI in progress.
            report.status = Status::Deferred;
        }
    } else {
        // v0.1.0 uses the file's modification time and a short text result.
        let value = text.trim_start_matches('\u{feff}').trim();
        report.status = if value == "current" {
            Status::Current
        } else if let Some(version) = value.strip_prefix("installed v")
            && parse_version(version).is_ok()
        {
            report.version = Some(version.to_owned());
            Status::Installed
        } else if value == "checking" || value.starts_with("deferred ") {
            Status::Deferred
        } else {
            Status::Failed
        };
    }
    // An offline setup can supersede a previously offered version without
    // writing the updater's stamp. Preserve the original check time.
    if let Some(version) = &report.version
        && let (Ok(target), Ok(current)) = (parse_version(version), parse_version(CURRENT_VERSION))
        && target <= current
        && !(target == current && report.status == Status::Installed)
    {
        report.version = None;
        report.status = Status::Current;
    }
    report
}
