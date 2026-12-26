//! File identities, recent-file transactions and per-session recovery leases.
//! All filesystem calls in this module run on a worker.
use crate::settings::{self, Recovery};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use wch_ble_core::session::{self, Progress};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub(crate) struct Recent {
    pub path: PathBuf,
    pub fingerprint: String,
    pub count: usize,
    pub at: u64,
    #[serde(skip)]
    pub missing: bool,
}
impl Recent {
    pub fn new(path: PathBuf, fingerprint: String, count: usize) -> Self {
        Self {
            path,
            fingerprint,
            count,
            at: now(),
            missing: false,
        }
    }
    pub fn matches(&self, fingerprint: &str) -> bool {
        self.fingerprint == fingerprint
    }
}

pub(crate) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub(crate) fn time(at: u64) -> String {
    i64::try_from(at)
        .ok()
        .and_then(|v| jiff::Timestamp::from_second(v).ok())
        .map(|v| v.strftime("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| "—".into())
}
pub(crate) fn name(path: &Path) -> String {
    path.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

pub(crate) enum Index {
    Refresh,
    Record(Recent, Option<PathBuf>),
    Remove(PathBuf),
    Clear,
}
fn exclusive(path: &Path) -> io::Result<File> {
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .read(true)
        .open(path)?;
    file.try_lock()?;
    Ok(file)
}
pub(crate) fn recent(dir: &Path, action: Index) -> io::Result<Vec<Recent>> {
    let path = dir.join("recent.json");
    let write = !matches!(action, Index::Refresh);
    let guard = if write {
        fs::create_dir_all(dir)?;
        Some(exclusive(&dir.join("recent.lock"))?)
    } else {
        None
    };
    let mut list: Vec<Recent> = match File::open(&path) {
        Ok(file) if file.metadata()?.len() <= 4 * 1024 * 1024 => serde_json::from_reader(file)?,
        Ok(_) => return Err(ErrorKind::InvalidData.into()),
        Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    if list.len() > 16
        || list
            .iter()
            .any(|r| !r.path.is_absolute() || r.fingerprint.len() != 64)
    {
        return Err(ErrorKind::InvalidData.into());
    }
    match action {
        Index::Record(entry, old) => {
            list.retain(|r| r.path != entry.path && Some(&r.path) != old.as_ref());
            list.insert(0, entry);
            list.truncate(16);
        }
        Index::Remove(path) => list.retain(|r| r.path != path),
        Index::Clear => list.clear(),
        Index::Refresh => {}
    }
    if write {
        settings::save(&path, &list)?;
    }
    drop(guard);
    for r in &mut list {
        r.missing = !r.path.is_file();
    }
    Ok(list)
}

// Serialize cooperating writers across the final fingerprint check and rename.
// Never create lock files beside user captures.
pub(crate) fn save_guard() -> io::Result<File> {
    let dir = settings::config_dir().ok_or(ErrorKind::NotFound)?;
    fs::create_dir_all(&dir)?;
    exclusive(&dir.join("save.lock"))
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Pause {
    Space,
    Io,
    Busy,
    Changed,
    Cancelled,
}
impl From<io::Error> for Pause {
    fn from(e: io::Error) -> Self {
        if matches!(e.kind(), ErrorKind::StorageFull | ErrorKind::QuotaExceeded) {
            Self::Space
        } else {
            Self::Io
        }
    }
}

#[derive(Debug)]
pub(crate) struct Lease {
    pub path: PathBuf,
    _lock: File,
    current: Mutex<Option<String>>,
}
impl Lease {
    pub fn finish(self: Arc<Self>) -> io::Result<()> {
        let current = self.current.lock().map_err(|_| ErrorKind::Other)?;
        let reader = session::open(&self.path).map_err(|_| ErrorKind::InvalidData)?;
        if current.is_none() || reader.recovery_fingerprint() != current.as_deref() {
            return Err(ErrorKind::InvalidData.into());
        }
        File::create_new(self.path.join("closed"))?.sync_all()
    }
}
fn is_copy(entry: &fs::DirEntry) -> io::Result<bool> {
    Ok(entry.file_name().to_string_lossy().starts_with("wch-") && entry.file_type()?.is_dir())
}
pub(crate) fn write_copy(
    config: &Recovery,
    current: Option<Arc<Lease>>,
    write: impl FnOnce(&Path, u64, Option<&str>) -> Result<(u64, String), Pause>,
) -> Result<(Arc<Lease>, u64), Pause> {
    let root = config.root().ok_or(Pause::Io)?;
    fs::create_dir_all(&root)?;
    let _budget = exclusive(&root.join(".wch-budget.lock")).map_err(|e| {
        if e.kind() == ErrorKind::WouldBlock {
            Pause::Busy
        } else {
            e.into()
        }
    })?;
    let mut free = config.limit_mib * 1024 * 1024;
    for entry in fs::read_dir(&root)? {
        let entry = entry?;
        if is_copy(&entry)? {
            for item in fs::read_dir(entry.path())? {
                let item = item?;
                if item.file_type()?.is_file() {
                    free = free.saturating_sub(item.metadata()?.len());
                }
            }
        }
    }
    if free == 0 {
        return Err(Pause::Space);
    }
    let lease = match current {
        Some(lease) if lease.path.parent() == Some(root.as_path()) => lease,
        Some(_) => return Err(Pause::Io),
        None => {
            let path = tempfile::Builder::new()
                .prefix("wch-")
                .tempdir_in(root)?
                .keep();
            Arc::new(Lease {
                _lock: exclusive(&path.join("owner.lock"))?,
                path,
                current: Mutex::new(None),
            })
        }
    };
    // Only workers take this lock. A pending close must observe the last
    // successful publication, including a commit that beat cancellation.
    let mut current = lease.current.lock().map_err(|_| Pause::Io)?;
    let (written, digest) = write(&lease.path, free, current.as_deref())?;
    *current = Some(digest);
    drop(current);
    Ok((lease, written))
}

#[derive(Clone, Debug)]
pub(crate) struct CopyInfo {
    pub entry: Recent,
    pub source: Option<String>,
    pub selected: Option<u64>,
    pub bookmarks: u32,
    pub intact: bool,
    pub closed: bool,
}
pub(crate) fn copies(root: &Path, progress: &Progress) -> io::Result<Vec<CopyInfo>> {
    let mut result = Vec::new();
    if !root.try_exists()? {
        return Ok(result);
    }
    let mut candidates = Vec::new();
    for entry in fs::read_dir(root)? {
        if progress.cancelled() {
            return Err(ErrorKind::Interrupted.into());
        }
        let entry = entry?;
        if !is_copy(&entry)? {
            continue;
        }
        let path = entry.path();
        let current = path.join("CURRENT");
        if !current.is_file() || !path.join("owner.lock").is_file() {
            continue;
        }
        let closed = path.join("closed").exists();
        candidates.push((!closed, current.metadata()?.modified()?, path));
    }
    candidates.sort_unstable_by(|a, b| b.cmp(a));
    for (pending, _, path) in candidates {
        if progress.cancelled() {
            return Err(ErrorKind::Interrupted.into());
        }
        let Ok(_owner) = exclusive(&path.join("owner.lock")) else {
            continue;
        };
        let reader = session::preview(&path, progress).ok();
        let fingerprint = reader
            .as_ref()
            .and_then(session::Reader::recovery_fingerprint)
            .map(str::to_owned);
        let meta = reader.or_else(|| session::open(&path).ok());
        let capture = meta.as_ref().map(|r| &r.context["view"]["capture"]);
        let selected = capture
            .and_then(|v| v["selected"].as_u64())
            .and_then(|v| v.checked_add(1));
        let bookmarks = capture
            .and_then(|v| v["bookmarks"].as_str())
            .unwrap_or_default()
            .chars()
            .take(250_000)
            .filter_map(|c| c.to_digit(16))
            .map(u32::count_ones)
            .sum();
        result.push(CopyInfo {
            selected,
            bookmarks,
            closed: !pending,
            intact: fingerprint.is_some(),
            entry: Recent {
                path,
                fingerprint: fingerprint.unwrap_or_default(),
                count: meta.as_ref().map_or(0, |r| r.count),
                at: meta.as_ref().map_or(0, |r| r.saved_at),
                missing: false,
            },
            source: meta.and_then(|r| {
                r.context["source"]
                    .as_str()
                    .filter(|v| v.len() <= 4096)
                    .map(str::to_owned)
            }),
        });
        if result.len() == 32 {
            break;
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        app::files::{self, ContextData, Snapshot},
        i18n::Status,
        state::{session::Session, workspace::ViewState},
    };
    use wch_ble_core::Packet;

    fn snapshot(s: &Session) -> Snapshot {
        Snapshot {
            packets: s.packets.clone(),
            context: ContextData {
                source: Some("lab.pcap".into()),
                view: ViewState::from_session(s),
            },
        }
    }

    #[test]
    fn history_checks_relocated_contents_and_never_removes_files() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let src = dir.join("抓包 样例.wchs");
        let moved = dir.join("移动 后.wchs");
        let p = Progress::default();
        let first = snapshot(&Session::default()).save(&src, None, &p).unwrap();
        recent(dir, Index::Record(first.clone(), None)).unwrap();
        let bytes = fs::read(&src).unwrap();
        fs::rename(&src, &moved).unwrap();
        assert!(recent(dir, Index::Refresh).unwrap()[0].missing);
        let mut s = Session::default();
        s.push(Packet::new(0, 37, 0, 0, &[], Some("missing")));
        snapshot(&s).save(&src, None, &p).unwrap();
        assert!(matches!(
            files::read(src.clone(), String::new(), false, Some(&first), &p),
            Err(Status::Changed)
        ));
        let ok = files::read(moved.clone(), String::new(), false, Some(&first), &p).unwrap();
        let relocated = Index::Record(ok.recent.clone(), Some(src.clone()));
        assert_eq!(
            recent(dir, relocated).unwrap(),
            std::slice::from_ref(&ok.recent)
        );
        assert!(
            recent(dir, Index::Remove(moved.clone()))
                .unwrap()
                .is_empty()
        );
        recent(dir, Index::Record(ok.recent, None)).unwrap();
        assert!(recent(dir, Index::Clear).unwrap().is_empty());
        assert_eq!(fs::read(moved).unwrap(), bytes);
        assert!(src.is_file());
    }

    #[test]
    fn replay_session_append_recovery_lease_quota_and_retry() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let mut config = Recovery {
            directory: Some(dir.to_owned()),
            ..Default::default()
        };
        assert!(!config.enabled);
        config.enabled = true;
        let mut s = Session::with_query("CH=37".into());
        let packet = |i: usize| {
            Packet::new(
                i as u64,
                37 + (i % 3) as u8,
                -42,
                wch_ble_core::ADV,
                &[0, 6, 1, 2, 3, 4, 5, 6],
                None,
            )
        };
        for i in 0..2100 {
            s.push(packet(i))
        }
        s.pause();
        s.toggle_reference();
        s.step(1);
        s.toggle_bookmark();
        s.project(vec![13, 14, 15], 2100);
        let progress = Progress::default();
        let checkpoint = |s: &Session, config: &Recovery, current, start| {
            let snap = snapshot(s);
            let value = serde_json::to_value(&snap.context).unwrap();
            snap.checkpoint(config, current, start, &progress, &value)
        };
        let guard = exclusive(&dir.join(".wch-budget.lock")).unwrap();
        assert!(matches!(checkpoint(&s, &config, None, 0), Err(Pause::Busy)));
        drop(guard);
        let (lease, _) = checkpoint(&s, &config, None, 0).unwrap();
        let path = lease.path.clone();
        assert!(copies(dir, &progress).unwrap().is_empty());
        let before = fs::read(path.join("CURRENT")).unwrap();
        for i in 2100..4200 {
            s.push(packet(i))
        }
        let frozen = snapshot(&s);
        let boundary = (s.packets.len(), s.edit_revision);
        for i in 4200..6000 {
            s.push(packet(i))
        }
        s.toggle_bookmark();
        assert_ne!(boundary, (s.packets.len(), s.edit_revision));
        assert_eq!(frozen.packets.len(), 4200);
        let full = dir.join("all.wchs");
        frozen.save(&full, None, &progress).unwrap();
        let manual = files::read(full, String::new(), false, None, &progress).unwrap();
        assert_eq!(manual.session.packets.len(), 4200);
        assert_eq!(manual.session.rows(), [13, 14, 15]);
        assert_eq!(manual.session.visible_len(), 2100);
        assert_eq!(manual.session.bookmarks.len(), 1);
        config.limit_mib = 0;
        assert!(matches!(
            checkpoint(&s, &config, Some(lease.clone()), 2100),
            Err(Pause::Space)
        ));
        assert_eq!(fs::read(path.join("CURRENT")).unwrap(), before);
        config.limit_mib = 64;
        let (lease2, _) = checkpoint(&s, &config, Some(lease.clone()), 2100).unwrap();
        drop(lease);
        s.unproject();
        let (lease3, bytes) = checkpoint(&s, &config, Some(lease2), 6000).unwrap();
        assert_eq!(bytes, path.join("CURRENT").metadata().unwrap().len());
        drop(lease3);
        assert_eq!(copies(dir, &progress).unwrap().len(), 1);
        let old = fs::read(path.join("CURRENT")).unwrap();
        for _ in 0..2 {
            let restored = files::read(path.clone(), String::new(), true, None, &progress)
                .unwrap()
                .session;
            assert_eq!(restored.rows().len(), 700);
            assert_eq!(restored.delta_us(), Some(3));
            assert_eq!(restored.packets.len(), 6000);
            for i in 0..6000 {
                assert_eq!(restored.packets[i].us, i as u64)
            }
        }
        assert_eq!(fs::read(path.join("CURRENT")).unwrap(), old);
        assert_eq!(
            fs::read_dir(path)
                .unwrap()
                .flatten()
                .filter(|f| f.path().extension().is_some_and(|s| s == "seg"))
                .count(),
            2
        );
    }

    #[test]
    fn recovery_requires_the_previewed_manifest_even_when_the_count_matches() {
        let root = tempfile::tempdir().unwrap();
        let config = Recovery {
            directory: Some(root.path().to_owned()),
            enabled: true,
            ..Default::default()
        };
        let p = Progress::default();
        let mut s = Session::default();
        s.push(Packet::new(
            90,
            37,
            -51,
            wch_ble_core::ADV,
            &[],
            Some("radio"),
        ));
        let snap = snapshot(&s);
        let context = serde_json::to_value(&snap.context).unwrap();
        let (lease, _) = snap.checkpoint(&config, None, 0, &p, &context).unwrap();
        let path = lease.path.clone();
        drop(lease);
        let before = copies(root.path(), &p).unwrap().pop().unwrap();
        assert!(before.intact);
        assert_eq!(before.entry.count, 1);
        assert_eq!(before.bookmarks, 0);
        assert_eq!(
            before.entry.fingerprint,
            session::fingerprint(&path.join("CURRENT"), &p).unwrap()
        );

        s.toggle_bookmark();
        let changed = serde_json::to_value(snapshot(&s).context).unwrap();
        let held = exclusive(&path.join("owner.lock")).unwrap();
        session::checkpoint(&path, 1, u64::MAX, &changed, std::iter::empty(), &p).unwrap();
        drop(held);
        let read = |item: &Recent| files::read(path.clone(), String::new(), true, Some(item), &p);
        assert!(matches!(read(&before.entry), Err(Status::RecoveryChanged)));
        let after = copies(root.path(), &p).unwrap().pop().unwrap();
        assert_eq!(after.entry.count, before.entry.count);
        assert_ne!(after.entry.fingerprint, before.entry.fingerprint);
        assert_eq!(after.bookmarks, 1);
        assert_eq!(read(&after.entry).unwrap().session.bookmarks, s.bookmarks);
    }

    #[cfg(windows)]
    #[test]
    fn recovery_owner_lock_excludes_a_second_process() {
        use std::{
            os::windows::process::CommandExt,
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        const PROBE: &str = "WCH_TEST_OWNER_LOCK";
        if std::env::var_os(PROBE).is_some() {
            let other = File::open("owner.lock").unwrap();
            assert!(matches!(
                other.try_lock(),
                Err(fs::TryLockError::WouldBlock)
            ));
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let config = Recovery {
            directory: Some(root.path().to_owned()),
            enabled: true,
            ..Default::default()
        };
        let snap = snapshot(&Session::default());
        let context = serde_json::to_value(&snap.context).unwrap();
        let (lease, _) = snap
            .checkpoint(&config, None, 0, &Progress::default(), &context)
            .unwrap();
        let path = lease.path.join("owner.lock");
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "library::tests::recovery_owner_lock_excludes_a_second_process",
            ])
            .current_dir(&lease.path)
            .env(PROBE, "1")
            .creation_flags(0x08000000)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("owner lock probe timed out");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().unwrap();
        let log = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success() && log.contains("1 passed"), "{log}");
        drop(lease);
        exclusive(&path).unwrap();
    }

    #[test]
    fn recovery_rejects_substitution_between_writes_and_retries_from_the_same_cutoff() {
        let root = tempfile::tempdir().unwrap();
        let config = Recovery {
            directory: Some(root.path().to_owned()),
            enabled: true,
            ..Default::default()
        };
        let p = Progress::default();
        let mut s = Session::default();
        s.push(Packet::new(
            90,
            37,
            -51,
            wch_ble_core::ADV,
            &[],
            Some("radio"),
        ));
        let first = snapshot(&s);
        let context = serde_json::to_value(&first.context).unwrap();
        let (lease, _) = first.checkpoint(&config, None, 0, &p, &context).unwrap();
        let current = lease.path.join("CURRENT");
        let original = fs::read(&current).unwrap();
        // An external tool that ignores owner.lock rewrites only the context.
        s.toggle_bookmark();
        let changed = serde_json::to_value(snapshot(&s).context).unwrap();
        session::checkpoint(&lease.path, 1, u64::MAX, &changed, std::iter::empty(), &p).unwrap();
        let external = fs::read(&current).unwrap();
        assert_ne!(original, external);

        s.push(Packet::new(
            40,
            38,
            -51,
            wch_ble_core::ADV,
            &[],
            Some("missing"),
        ));
        let second = snapshot(&s);
        let context = serde_json::to_value(&second.context).unwrap();
        let append = || second.checkpoint(&config, Some(lease.clone()), 1, &p, &context);
        assert!(matches!(append(), Err(Pause::Changed)));
        assert!(lease.clone().finish().is_err());
        assert!(!lease.path.join("closed").exists());
        assert_eq!(fs::read(&current).unwrap(), external);
        fs::write(&current, original).unwrap();
        let (next, _) = append().unwrap();
        let (latest, _) = second
            .checkpoint(&config, Some(next), 2, &p, &context)
            .unwrap();
        let result = files::read(latest.path.clone(), String::new(), true, None, &p).unwrap();
        assert_eq!(result.session.packets.len(), 2);
        assert_eq!(result.session.packets[0].us, 90);
        assert_eq!(result.session.packets[1].us, 40);
        assert_eq!(result.session.bookmarks, s.bookmarks);
        latest.finish().unwrap();
        assert!(lease.path.join("closed").is_file());
    }
}
