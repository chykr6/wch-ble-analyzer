use crate::settings::Language;

pub fn locale(language: Language, system: Option<&str>) -> &'static str {
    match language {
        Language::English => "en",
        Language::Chinese => "zh-CN",
        Language::System => {
            let tag = system
                .unwrap_or_default()
                .split(['.', '@'])
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let mut parts = tag.split(['-', '_']);
            match (parts.next(), parts.next()) {
                (Some("zh"), None | Some("hans" | "cn" | "sg")) => "zh-CN",
                _ => "en",
            }
        }
    }
}

pub fn apply(language: Language) {
    gpui_kit::component::set_locale(locale(language, sys_locale::get_locale().as_deref()));
}

#[derive(Debug)]
pub enum Status {
    Ready,
    Stopping,
    NeedRadios,
    Live,
    Stopped(usize),
    Failed(String),
    StopFirst,
    NoExport,
    Saving(usize, usize),
    Reading,
    Saved(usize, String, usize, usize),
    Exists,
    SaveError(String),
    Offline(String),
    Extension,
    WriteFailed,
    Changed,
    RecoveryChanged,
    OutOfSpace,
    Unavailable,
    Unreadable,
    Cancelled,
    Edited,
    Recovered,
    Writing(usize),
    SessionSaved(usize),
    Busy,
}

impl Status {
    pub fn text(&self) -> String {
        match self {
            Self::Ready => tr!("ready"),
            Self::Stopping => tr!("stopping"),
            Self::NeedRadios => tr!("need_radios"),
            Self::Live => tr!("live"),
            Self::Stopped(n) => tr!("stopped", n = n),
            Self::Failed(reason) => tr!("failed", reason = reason),
            Self::StopFirst => tr!("stop_first"),
            Self::NoExport => tr!("no_export"),
            Self::Saving(count, end) => tr!("saving", count = count, end = end),
            Self::Reading => tr!("reading"),
            Self::Saved(n, file, count, end) => {
                tr!("saved", n = n, file = file, count = count, end = end)
            }
            Self::Exists => tr!("exists"),
            Self::SaveError(reason) => tr!("save_error", reason = reason),
            Self::Offline(file) => tr!("offline", file = file),
            Self::Unreadable => tr!("open_error"),
            Self::Extension => tr!("extension"),
            Self::WriteFailed => tr!("write_failed"),
            Self::Changed => tr!("changed_file"),
            Self::RecoveryChanged => tr!("recovery_changed"),
            Self::OutOfSpace => tr!("out_of_space"),
            Self::Unavailable => tr!("unavailable_file"),
            Self::Cancelled => tr!("cancelled"),
            Self::Edited => tr!("edited"),
            Self::Recovered => tr!("recovered"),
            Self::Writing(n) => tr!("writing", n = n),
            Self::SessionSaved(n) => tr!("session_saved", n = n),
            Self::Busy => tr!("file_busy"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn system_language_and_fallback() {
        for tag in ["zh", "zh_CN.UTF-8", "ZH-sg", "zh-Hans", "zh-Hans-TW"] {
            assert_eq!(locale(Language::System, Some(tag)), "zh-CN");
        }
        for tag in [
            None,
            Some("zh-Hant-CN"),
            Some("zh-TW"),
            Some("fr"),
            Some("en-US"),
        ] {
            assert_eq!(locale(Language::System, tag), "en");
        }
        assert_eq!(locale(Language::English, Some("zh")), "en");
        assert_eq!(locale(Language::Chinese, None), "zh-CN");
        assert_eq!(rust_i18n::t!("ready", locale = "fr"), "Ready");
        assert_eq!(rust_i18n::t!("ready", locale = "zh-CN"), "就绪");
    }

    fn dictionary(raw: &str) -> BTreeMap<&str, Vec<String>> {
        let mut keys = BTreeMap::new();
        for line in raw.lines() {
            let (key, value) = line.split_once(": ").unwrap();
            let text: String = serde_json::from_str(value).unwrap();
            assert!(!text.trim().is_empty());
            let mut params: Vec<_> = text
                .split("%{")
                .skip(1)
                .map(|p| p.split_once('}').unwrap().0.to_owned())
                .collect();
            params.sort();
            assert!(keys.insert(key, params).is_none());
        }
        keys
    }

    #[test]
    fn keys_parameters_and_usage() {
        let en = dictionary(include_str!("../locales/en.yml"));
        assert_eq!(en, dictionary(include_str!("../locales/zh-CN.yml")));
        fn scan(dir: &std::path::Path, used: &mut std::collections::BTreeSet<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    scan(&path, used);
                } else if path.extension().is_some_and(|v| v == "rs") {
                    let source = std::fs::read_to_string(path).unwrap();
                    for (pos, _) in source.match_indices(concat!("tr!", "(")) {
                        if source[..pos].ends_with(|c: char| c.is_alphanumeric() || c == '_') {
                            continue;
                        }
                        let arg = source[pos + 4..]
                            .trim_start()
                            .strip_prefix('"')
                            .expect("literal translation key");
                        used.insert(arg.split('"').next().unwrap().to_owned());
                    }
                }
            }
        }
        let mut used = std::collections::BTreeSet::new();
        scan(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("src")
                .as_path(),
            &mut used,
        );
        assert_eq!(used, en.keys().map(|s| s.to_string()).collect());
    }
}
