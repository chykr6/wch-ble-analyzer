//! The packaging script appends the signed-off ZIP, SHA-256, length and magic.
//! The digest detects corruption, not a malicious replacement of the installer.
use super::*;
use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    io::{Seek, SeekFrom},
    os::windows::ffi::OsStringExt,
};
use windows::{
    Win32::{
        System::Com::CoTaskMemFree,
        UI::Shell::{
            FOLDERID_LocalAppData, FOLDERID_Programs, FOLDERID_RoamingAppData, KF_FLAG_DONT_VERIFY,
            SHGetKnownFolderPath,
        },
    },
    core::GUID,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    IDOK, MB_ICONERROR, MB_OK, MB_OKCANCEL, MessageBoxW,
};

fn payload(mut input: impl Read + Seek) -> Result<Vec<u8>> {
    let offset = input.seek(SeekFrom::End(-48))?;
    let mut footer = [0u8; 48];
    input.read_exact(&mut footer)?;
    let length = u64::from_le_bytes(footer[32..40].try_into()?);
    ensure!(
        &footer[40..] == b"WCHZIP01"
            && (1..=128 * 1024 * 1024).contains(&length)
            && offset > length,
        "Invalid installer payload"
    );
    input.seek(SeekFrom::Start(offset - length))?;
    let mut data = vec![0; length as usize];
    input.read_exact(&mut data)?;
    ensure!(
        Sha256::digest(&data)[..] == footer[..32],
        "Damaged installer"
    );
    Ok(data)
}

fn known_folder(id: &GUID) -> Result<PathBuf> {
    // SAFETY: the shell returns a NUL-terminated UTF-16 path allocated by COM.
    // Copy it before releasing the allocation. Do not create folders on lookup.
    let path = unsafe {
        let raw = SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, None)?;
        ensure!(!raw.is_null(), "Missing known folder path");
        let path = PathBuf::from(OsString::from_wide(raw.as_wide()));
        CoTaskMemFree(Some(raw.0.cast()));
        path
    };
    ensure!(path.is_absolute(), "Invalid known folder path");
    Ok(path)
}

fn programs_dir(
    local: &Path,
    roaming: &Path,
    lookup: impl Fn(&GUID) -> Result<PathBuf>,
) -> Result<PathBuf> {
    let matches = |path: &Path, id: &GUID| -> Result<bool> {
        let system = lookup(id)?;
        Ok(path == system
            || (path.try_exists()? && path.canonicalize()? == system.canonicalize()?))
    };
    match (
        matches(local, &FOLDERID_LocalAppData)?,
        matches(roaming, &FOLDERID_RoamingAppData)?,
    ) {
        // Programs can be redirected independently of both AppData locations.
        (true, true) => lookup(&FOLDERID_Programs),
        // A private test profile must never resolve the user's Programs folder.
        (false, false) => Ok(roaming.join(r"Microsoft\Windows\Start Menu\Programs")),
        _ => anyhow::bail!("Inconsistent user profile"),
    }
}

fn start_menu(root: &Path) -> Result<()> {
    let local = base_dir("LOCALAPPDATA").ok_or_else(|| anyhow::anyhow!("Missing LOCALAPPDATA"))?;
    let roaming = base_dir("APPDATA").ok_or_else(|| anyhow::anyhow!("Missing APPDATA"))?;
    ensure!(
        root == local.join("Programs").join(PRODUCT),
        "Unexpected installation root"
    );
    let programs = programs_dir(&local, &roaming, known_folder)?;
    fs::create_dir_all(&programs)?;
    install::shortcut(root, &programs)
}

fn install_offline(root: &Path, data: &[u8]) -> Result<bool, u8> {
    fs::create_dir_all(root).map_err(|_| 1)?;
    let _guard = lock(root).map_err(|_| 1)?;
    let stage = stage_package(root, data, CURRENT_VERSION).map_err(|status| {
        if status == Status::VerificationFailed {
            2
        } else {
            1
        }
    })?;
    install::activate(root, stage.path(), CURRENT_VERSION, || install::busy(root))
        .map_err(|_| 1)?;
    Ok(start_menu(root).is_ok())
}

enum Message {
    Ask,
    Installed,
    Shortcut,
    Invalid,
    Failed,
}

// Keep system language selection in sync with the GUI's i18n::locale.
fn simplified_chinese(system: Option<&str>) -> bool {
    let tag = system
        .unwrap_or_default()
        .split(['.', '@'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut parts = tag.split(['-', '_']);
    matches!(
        (parts.next(), parts.next()),
        (Some("zh"), None | Some("hans" | "cn" | "sg"))
    )
}

impl Message {
    fn text(&self, chinese: bool) -> &'static str {
        let (en, zh) = match self {
            Self::Ask => (
                "Install WCH BLE Analyzer here? By default it checks GitHub daily on launch.",
                "要将 WCH BLE Analyzer 安装到以下目录吗？默认每天启动时检查 GitHub 更新。",
            ),
            Self::Installed => (
                "Installed. Open WCH BLE Analyzer from Start.",
                "安装完成。请从开始菜单打开 WCH BLE Analyzer。",
            ),
            Self::Shortcut => (
                "Installed without a Start shortcut. Open the application here.",
                "安装完成，但未能创建开始菜单快捷方式。请从以下位置打开应用。",
            ),
            Self::Invalid => (
                "The installation package is invalid. Download it again from GitHub Releases.",
                "安装包无效。请从 GitHub 发布页重新下载。",
            ),
            Self::Failed => (
                "Installation failed. Close GUI, CLI and MCP sessions, check folder access and retry.",
                "安装失败。请关闭图形界面、命令行和 MCP 会话，检查目录权限后重试。",
            ),
        };
        if chinese { zh } else { en }
    }

    fn show(&self, path: Option<&Path>) -> bool {
        let chinese = simplified_chinese(sys_locale::get_locale().as_deref());
        let mut body = self.text(chinese).to_string();
        if let Some(path) = path {
            body.push_str(&format!("\n\n{}", path.display()));
        }
        let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<_>>();
        let title = wide(&format!("{PRODUCT} {CURRENT_VERSION}"));
        let flags = match self {
            Self::Ask => MB_OKCANCEL,
            Self::Failed | Self::Invalid => MB_OK | MB_ICONERROR,
            _ => MB_OK,
        };
        // Both UTF-16 buffers remain alive for the synchronous modal call.
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                wide(&body).as_ptr(),
                title.as_ptr(),
                flags,
            ) == IDOK
        }
    }
}

/// Execute the interactive or quiet, per-user offline installer.
pub fn setup() -> u8 {
    let mut args = env::args_os().skip(1);
    let quiet = match (args.next(), args.next()) {
        (None, None) => false,
        (Some(arg), None) if arg == "--quiet" => true,
        _ => return 2,
    };
    let Some(root) = root_dir() else {
        if !quiet {
            Message::Failed.show(None);
        }
        return 1;
    };
    if !quiet && !Message::Ask.show(Some(&root)) {
        return 0;
    }
    let outcome = env::current_exe()
        .and_then(File::open)
        .map_err(|_| 1)
        .and_then(|file| payload(file).map_err(|_| 2))
        .and_then(|bytes| install_offline(&root, &bytes));
    let (code, message) = match outcome {
        Ok(true) => (0, Message::Installed),
        Ok(false) => (3, Message::Shortcut),
        Err(2) => (2, Message::Invalid),
        Err(_) => (1, Message::Failed),
    };
    if !quiet {
        let path = root.join("app/wch-ble-gui.exe");
        message.show((code == 3).then_some(path.as_path()));
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn only_matching_profiles_use_redirected_programs() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let local = temp.path().join("user/Local");
        let roaming = temp.path().join("user/Roaming");
        let redirected = temp.path().join("redirected/Programs");
        let isolated = temp.path().join("isolated/Local");
        let private = temp.path().join("isolated/Roaming");
        for dir in [&local, &roaming, &isolated] {
            fs::create_dir_all(dir)?;
        }
        let profile = |id: &GUID| -> Result<PathBuf> {
            if *id == FOLDERID_LocalAppData {
                Ok(local.clone())
            } else {
                assert_eq!(*id, FOLDERID_RoamingAppData);
                Ok(roaming.clone())
            }
        };
        let programs = programs_dir(&local, &roaming, |id| {
            if *id == FOLDERID_Programs {
                Ok(redirected.clone())
            } else {
                profile(id)
            }
        })?;
        assert_eq!(programs, redirected);
        assert_eq!(
            programs_dir(&isolated, &private, profile)?,
            private.join(r"Microsoft\Windows\Start Menu\Programs")
        );
        assert!(programs_dir(&local, &private, profile).is_err());
        assert!(programs_dir(&isolated, &roaming, profile).is_err());
        assert!(programs_dir(&local, &roaming, |_| anyhow::bail!("unavailable")).is_err());
        assert!(!redirected.exists());
        Ok(())
    }

    #[test]
    fn installer_languages_and_messages() {
        for tag in ["zh", "zh_CN.UTF-8", "ZH-sg", "zh-Hans", "zh-Hans-TW"] {
            assert!(simplified_chinese(Some(tag)), "{tag}");
        }
        for tag in [
            None,
            Some("zh-Hant-CN"),
            Some("zh-TW"),
            Some("fr"),
            Some("en-US"),
        ] {
            assert!(!simplified_chinese(tag), "{tag:?}");
        }
        let mut unique = std::collections::HashSet::new();
        for message in [
            Message::Ask,
            Message::Installed,
            Message::Shortcut,
            Message::Invalid,
            Message::Failed,
        ] {
            for chinese in [false, true] {
                let text = message.text(chinese);
                assert!(!text.trim().is_empty() && !text.contains('\0'));
                assert_ne!(text.is_ascii(), chinese);
                assert!(unique.insert(text));
            }
        }
    }

    #[test]
    fn reject_wrong_length_magic_and_damaged_embedded_package() {
        let data = b"test payload";
        let mut bytes = b"MZ".to_vec();
        bytes.extend(data);
        bytes.extend(Sha256::digest(data));
        bytes.extend((data.len() as u64).to_le_bytes());
        bytes.extend(b"WCHZIP01");
        assert_eq!(payload(Cursor::new(&bytes)).unwrap(), data);
        for i in [2, 14, bytes.len() - 9, bytes.len() - 1] {
            bytes[i] ^= 1;
            assert!(payload(Cursor::new(&bytes)).is_err());
            bytes[i] ^= 1;
        }
        assert!(payload(Cursor::new(&bytes[..4])).is_err());
    }
}
