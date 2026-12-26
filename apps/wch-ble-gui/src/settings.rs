use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::mpsc,
};
use wch_ble_core::DeviceKey;

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    #[default]
    System,
    English,
    Chinese,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Appearance {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Page {
    History,
    Analytics,
    Settings,
    #[default]
    Overview,
    #[serde(other)]
    Capture,
}

pub const CHANNELS: [u8; 4] = [0, 37, 38, 39];
pub const LIMITS: [usize; 4] = [10000, 50000, 100000, 500000];

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preferences {
    pub(crate) version: u8,
    pub language: Language,
    pub theme: Appearance,
    pub startup: Page,
    pub channel: u8,
    pub limit: usize,
    pub auto_scroll: bool,
    pub export_dir: Option<PathBuf>,
    #[serde(default)]
    pub recovery: Recovery,
    #[serde(default)]
    pub layout: CaptureLayout,
    pub collapsed: bool,
    #[serde(default)]
    pub labels: Arc<BTreeMap<String, Label>>,
}

#[derive(Clone, Default, Debug, PartialEq, Serialize, Deserialize)]
pub struct Label {
    pub alias: String,
    pub note: String,
    pub favorite: bool,
    pub color: u8,
}

pub fn marker(color: u8) -> Option<gpui_kit::Hsla> {
    // User-defined swatches retain their identity across themes.
    Some(
        gpui_kit::rgb(match color {
            1 => 0x2985de,
            2 => 0x159b78,
            3 => 0xe28030,
            _ => return None,
        })
        .into(),
    )
}

impl Preferences {
    fn id(key: &DeviceKey) -> String {
        format!(
            "{}-{}",
            if key.random { "random" } else { "public" },
            key.mac
        )
    }
    pub fn label(&self, key: &DeviceKey) -> Label {
        self.labels.get(&Self::id(key)).cloned().unwrap_or_default()
    }
    pub fn set_label(&mut self, key: &DeviceKey, label: Label) {
        let id = Self::id(key);
        let labels = Arc::make_mut(&mut self.labels);
        if label == Label::default() {
            labels.remove(&id);
        } else {
            labels.insert(id, label);
        }
    }
}

// Store the three measured divider positions in GPUI logical pixels.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct CaptureLayout {
    pub sidebar: f32,
    pub bottom: f32,
    pub tree: f32,
}
impl Default for CaptureLayout {
    fn default() -> Self {
        Self {
            sidebar: 216.,
            bottom: 294.,
            tree: 420.,
        }
    }
}
impl Default for Preferences {
    fn default() -> Self {
        Self {
            version: 1,
            language: Language::System,
            theme: Appearance::System,
            startup: Page::Overview,
            channel: 0,
            limit: 500000,
            auto_scroll: false,
            export_dir: None,
            recovery: Recovery::default(),
            collapsed: true,
            layout: CaptureLayout::default(),
            labels: Default::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Warning {
    Invalid,
    Unsaved,
    MissingDir,
}

fn load(path: &Path) -> (Preferences, Option<Warning>) {
    let prefs = match fs::read(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return (Preferences::default(), None),
        data => data
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Preferences>(&bytes).ok()),
    };
    let Some(mut prefs) = prefs.filter(|p| {
        p.version == 1
            && p.recovery.valid()
            && CHANNELS.contains(&p.channel)
            && LIMITS.contains(&p.limit)
    }) else {
        return (Preferences::default(), Some(Warning::Invalid));
    };
    if prefs
        .export_dir
        .as_ref()
        .is_some_and(|p| !p.is_absolute() || !p.is_dir())
    {
        prefs.export_dir = None;
        return (prefs, Some(Warning::MissingDir));
    }
    (prefs, None)
}

pub(crate) fn save(path: &Path, prefs: &impl Serialize) -> io::Result<()> {
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer_pretty(&mut tmp, prefs)?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    Ok(())
}

// One writer keeps rapid changes ordered. A barrier drains pending writes at quit.
enum Request {
    Index(Box<dyn FnOnce() + Send>),
    Save(Preferences),
    Flush(mpsc::Sender<()>),
}
pub struct Store {
    tx: Option<mpsc::Sender<Request>>,
    results: mpsc::Receiver<bool>,
    pub warning: Option<Warning>,
}
impl Store {
    pub fn open() -> (Preferences, Self) {
        let dir = config_dir();
        let path = dir.map(|d| d.join("settings.json"));

        let (prefs, warning) = path
            .as_deref()
            .map(load)
            .unwrap_or((Preferences::default(), Some(Warning::Unsaved)));
        let (results_tx, results) = mpsc::channel();
        let tx = path
            .filter(|_| warning != Some(Warning::Invalid))
            .and_then(|path| {
                let (tx, rx) = mpsc::channel();
                std::thread::Builder::new()
                    .name("preferences".into())
                    .spawn(move || {
                        for request in rx {
                            match request {
                                Request::Index(job) => job(),
                                Request::Save(prefs) => {
                                    let _ = results_tx.send(save(&path, &prefs).is_ok());
                                }
                                Request::Flush(done) => {
                                    let _ = done.send(());
                                }
                            }
                        }
                    })
                    .ok()
                    .map(|_| tx)
            });
        (
            prefs,
            Self {
                tx,
                results,
                warning,
            },
        )
    }

    pub fn enqueue(&self, job: impl FnOnce() + Send + 'static) -> bool {
        self.tx
            .as_ref()
            .is_some_and(|tx| tx.send(Request::Index(Box::new(job))).is_ok())
    }
    pub fn on_quit(&self, cx: &mut gpui_kit::App) {
        let tx = self.tx.clone();
        cx.on_app_quit(move |cx| {
            let (done, rx) = mpsc::channel();
            if let Some(tx) = &tx {
                let _ = tx.send(Request::Flush(done));
            }
            cx.background_executor().spawn(async move {
                let _ = rx.recv();
            })
        })
        .detach();
    }

    pub fn update(&mut self, prefs: &Preferences) {
        if self.warning != Some(Warning::Invalid)
            && !self
                .tx
                .as_ref()
                .is_some_and(|tx| tx.send(Request::Save(prefs.clone())).is_ok())
        {
            self.warning = Some(Warning::Unsaved);
        }
    }

    pub fn poll(&mut self) -> bool {
        let Some(ok) = self.results.try_iter().last() else {
            return false;
        };
        self.warning = (!ok).then_some(Warning::Unsaved);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn edited_labels_survive_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let mut p = Preferences::default();
        let mut k = DeviceKey {
            mac: "synthetic".into(),
            random: false,
        };
        let label = Label {
            alias: "Lab".into(),
            note: "台架".into(),
            favorite: true,
            color: 2,
        };
        assert_eq!(p.startup, Page::Overview);
        p.set_label(&k, label.clone());
        save(&path, &p).unwrap();
        let mut reloaded = load(&path).0;
        assert_eq!(reloaded.label(&k), label);
        k.random = true;
        assert_eq!(reloaded.label(&k), Label::default());
        k.random = false;
        reloaded.set_label(&k, Label::default());
        assert!(reloaded.labels.is_empty());
        let mut old = serde_json::to_value(p).unwrap();
        old.as_object_mut().unwrap().remove("recovery");
        assert!(
            !serde_json::from_value::<Preferences>(old.clone())
                .unwrap()
                .recovery
                .enabled
        );
        old.as_object_mut().unwrap().remove("labels");
        old.as_object_mut().unwrap().remove("layout");
        old["startup"] = "capture".into();
        fs::write(&path, old.to_string()).unwrap();
        assert_eq!(load(&path).0.startup, Page::Capture);
    }
    #[test]
    fn round_trip_and_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let prefs = Preferences {
            layout: CaptureLayout {
                sidebar: 250.,
                bottom: 300.,
                tree: 364.,
            },
            theme: Appearance::Light,
            language: Language::Chinese,
            channel: 39,
            limit: 10000,
            startup: Page::Settings,
            ..Default::default()
        };
        assert_eq!(load(&path), (Preferences::default(), None));
        save(&path, &prefs).unwrap();
        assert_eq!(load(&path), (prefs.clone(), None));
        let mut future = serde_json::to_value(&prefs).unwrap();
        future["startup"] = "future".into();
        fs::write(&path, future.to_string()).unwrap();
        assert_eq!(load(&path).0.startup, Page::Capture);
        for (key, n) in [
            ("channel", 12),
            ("limit", 0),
            ("limit", 500001),
            ("version", 2),
        ] {
            let mut bad = future.clone();
            bad[key] = n.into();
            fs::write(&path, bad.to_string()).unwrap();
            assert_eq!(load(&path).1, Some(Warning::Invalid));
        }
        fs::write(&path, "{").unwrap();
        assert_eq!(load(&path).1, Some(Warning::Invalid));
        assert_eq!(fs::read(&path).unwrap(), b"{");
        assert!(save(&path.join("blocked"), &prefs).is_err());
        save(
            &path,
            &Preferences {
                export_dir: Some(path.join("missing")),
                ..prefs
            },
        )
        .unwrap();
        assert_eq!(load(&path).1, Some(Warning::MissingDir));
    }
}

pub(crate) fn config_dir() -> Option<PathBuf> {
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .filter(|p| cfg!(windows) && p.is_absolute())
        .or_else(dirs::config_dir)
        .map(|d| d.join("wch-ble-analyzer"))
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Recovery {
    pub enabled: bool,
    pub seconds: u64,
    pub limit_mib: u64,
    pub directory: Option<PathBuf>,
}
impl Default for Recovery {
    fn default() -> Self {
        Self {
            enabled: false,
            seconds: 30,
            limit_mib: 256,
            directory: None,
        }
    }
}
impl Recovery {
    fn valid(&self) -> bool {
        [5, 30, 120].contains(&self.seconds)
            && [64, 256, 1024].contains(&self.limit_mib)
            && self.directory.as_ref().is_none_or(|p| p.is_absolute())
    }
    pub fn root(&self) -> Option<PathBuf> {
        self.directory
            .clone()
            .or_else(|| config_dir().map(|dir| dir.join("recovery")))
    }
}
