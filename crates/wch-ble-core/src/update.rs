//! Start only the updater installed with this version. Portable and dev builds stay offline.

#[cfg(windows)]
pub fn check_installed_update() {
    use std::{
        env,
        os::windows::process::CommandExt,
        path::PathBuf,
        process::{Command, Stdio},
        time::Duration,
    };
    if env::var_os("WCH_BLE_NO_UPDATE").is_some() {
        return;
    }
    let (Ok(exe), Some(base)) = (env::current_exe(), env::var_os("LOCALAPPDATA")) else {
        return;
    };
    let root = PathBuf::from(base)
        .join("Programs")
        .join("WCH BLE Analyzer");
    let Some(parent) = exe.parent() else {
        return;
    };
    if !parent.join("installed.version").is_file() || root.join("updates.disabled").exists() {
        return;
    }
    let (Ok(actual), Ok(expected)) = (parent.canonicalize(), root.join("app").canonicalize())
    else {
        return;
    };
    if actual != expected {
        return;
    }
    let recent = root
        .join("last-check")
        .metadata()
        .and_then(|m| m.modified())
        .ok()
        .and_then(|stamp| stamp.elapsed().ok())
        .is_some_and(|age| age < Duration::from_secs(86400));
    if !recent {
        let helper = root.join(concat!("Update-", env!("CARGO_PKG_VERSION"), ".exe"));
        if helper.is_file() {
            let _ = Command::new(helper)
                .arg("--background")
                .current_dir(root)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(0x08000000) // CREATE_NO_WINDOW
                .spawn();
        }
    }
}

#[cfg(not(windows))]
pub fn check_installed_update() {}
