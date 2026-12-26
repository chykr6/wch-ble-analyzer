use super::*;
use anyhow::{Context, Result};
use serde_json::json;
use std::io::{BufRead, BufReader};

fn fixture(version: &str, bytes: &[u8]) -> Result<Option<github::Asset>, Status> {
    let name = format!("WCH-BLE-Analyzer-v{version}-windows-x64.zip");
    let source = format!(
        "https://github.com/{}/releases/download/v{version}/{name}",
        crate::REPO
    );
    let response = json!({
        "tag_name": format!("v{version}"), "draft": false, "prerelease": false,
        "assets": [{ "name": name, "size": bytes.len(), "state": "uploaded",
            "digest": github::digest(bytes), "browser_download_url": source }]
    });
    github::select(response.to_string().as_bytes(), CURRENT_VERSION)
}

#[test]
fn portable_wrong_version_and_copied_clients_are_not_installations() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join(PRODUCT);
    let exe = root.join("app/wch-ble.exe");
    let other = temp.path().join("other/wch-ble.exe");
    fs::create_dir_all(exe.parent().unwrap())?;
    fs::create_dir_all(other.parent().unwrap())?;
    assert!(client_root(&exe, root.clone())?.is_none());
    fs::write(root.join("app/installed.version"), "0.0.0")?;
    assert!(client_root(&exe, root.clone())?.is_none());
    fs::write(root.join("app/installed.version"), CURRENT_VERSION)?;
    assert!(client_root(&other, root.clone())?.is_none());
    let guard = File::options()
        .read(true)
        .share_mode(0)
        .open(root.join("app/installed.version"))?;
    let snap = local_snapshot(client_root(&exe, root.clone()));
    assert!(snap.installed && snap.install_unavailable);
    assert_eq!(snap.status, Status::Failed);
    drop(guard);
    assert_eq!(client_root(&exe, root.clone())?, Some(root));
    Ok(())
}

#[test]
fn local_io_failures_are_distinct_from_invalid_archives() {
    for code in [5, 32, 112] {
        assert_eq!(
            extraction_status(io::Error::from_raw_os_error(code).into()),
            Status::Failed
        );
    }
    for error in [
        io::Error::from_raw_os_error(2),
        io::ErrorKind::InvalidData.into(),
    ] {
        assert_eq!(extraction_status(error.into()), Status::VerificationFailed);
    }
}

#[test]
fn offline_repair_does_not_offer_the_running_or_an_older_release() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    fs::write(root.join(STAMP), "installed v0.0.0")?;
    assert_eq!(report::read(root).version, None);
    toggle(root, false)?;
    let mut check = Check::begin(root)?;
    let time = report::read(root).checked_at;
    for v in ["0.0.0", CURRENT_VERSION] {
        check.version = Some(v.to_owned());
        check.publish(root, Status::Available)?;
        let state = report::read(root);
        assert_eq!(state.version, None);
        assert_eq!(state.status, Status::Current);
        assert_eq!(state.checked_at, time);
        assert!(!state.automatic);
    }
    Ok(())
}

#[test]
fn daily_throttle_old_stamps_and_interrupted_writer() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let stamp = root.join(STAMP);
    assert!(!recent(root));
    assert_eq!(report::read(root).status, Status::Never);
    for (text, expected) in [
        ("current", Status::Current),
        ("deferred WebException", Status::Deferred),
        ("checking", Status::Deferred),
        ("installed v0.1.2/other", Status::Failed),
    ] {
        fs::write(&stamp, text)?;
        assert_eq!(report::read(root).status, expected);
        assert!(recent(root));
    }
    fs::write(&stamp, format!("installed v{CURRENT_VERSION}"))?;
    assert_eq!(report::read(root).status, Status::Installed);
    File::options()
        .write(true)
        .open(&stamp)?
        .set_modified(SystemTime::now() - DAY)?;
    assert!(!recent(root));
    let guard = lock(root)?;
    assert!(lock(root).is_err());
    let mut check = Check::begin(root)?;
    for status in [Status::Checking, Status::Downloading, Status::Waiting] {
        check.publish(root, status)?;
        let state = report::read(root);
        assert_eq!(state.status, status);
        assert!(state.checked_at.is_some());
    }
    drop(guard);
    assert_eq!(report::read(root).status, Status::Deferred);
    assert!(recent(root));
    Ok(())
}

#[test]
fn switches_preserve_nonempty_marker_and_disable_download() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    assert!(automatic(root));
    toggle(root, false)?;
    assert!(!automatic(root));
    run_check(
        root,
        || fixture("65534.0.0", b"package"),
        |_| panic!("manual metadata only"),
        || automatic(root),
        || false,
        Duration::ZERO,
    )?;
    let state = report::read(root);
    assert_eq!(state.status, Status::Available);
    assert_eq!(state.version.as_deref(), Some("65534.0.0"));
    toggle(root, true)?;
    assert!(automatic(root));
    fs::write(root.join(DISABLED), "custom marker")?;
    assert!(toggle(root, true).is_err());
    assert_eq!(fs::read(root.join(DISABLED))?, b"custom marker");
    Ok(())
}

#[test]
fn failures_are_visible_and_a_bad_zip_never_reports_ready() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let _guard = lock(root)?;
    for response in [
        Status::Offline,
        Status::RateLimited,
        Status::Current,
        Status::VerificationFailed,
        Status::DownloadFailed,
    ] {
        run_check(
            root,
            || {
                assert_eq!(report::read(root).status, Status::Checking);
                match response {
                    Status::Offline | Status::RateLimited => Err(response),
                    Status::Current => Ok(None),
                    _ => fixture("65534.0.0", b"bad zip"),
                }
            },
            |_| {
                assert_eq!(report::read(root).status, Status::Downloading);
                if response == Status::DownloadFailed {
                    Err(response)
                } else {
                    Ok(b"bad zip".to_vec())
                }
            },
            || true,
            || panic!("invalid archive reached exit barrier"),
            Duration::ZERO,
        )?;
        assert_eq!(report::read(root).status, response);
        assert!(recent(root));
        assert!(!root.join("app").exists());
    }
    Ok(())
}

#[test]
#[ignore = "requires trusted WCH_TEST_ZIP and a higher-version WCH_NEXT_ZIP from an isolated build"]
fn next_rust_release() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("Programs").join(PRODUCT);
    fs::create_dir_all(&root)?;
    let current = fs::read(env::var_os("WCH_TEST_ZIP").context("Missing current package")?)?;
    let file = PathBuf::from(env::var_os("WCH_NEXT_ZIP").context("Missing next package")?);
    let version = file
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|s| s.strip_prefix("WCH-BLE-Analyzer-v"))
        .and_then(|s| s.strip_suffix("-windows-x64.zip"))
        .context("Wrong ZIP name")?;
    let next = fs::read(&file)?;
    let _guard = lock(&root)?;
    let stage = stage_package(&root, &current, CURRENT_VERSION).unwrap();
    install::activate(&root, stage.path(), CURRENT_VERSION, || false)?;
    let app = root.join("app");
    let profile = temp.path().join("Roaming/wch-ble-analyzer");
    fs::create_dir_all(profile.join("recovery"))?;
    let personal = [
        profile.join("settings.json"),
        profile.join("recent.json"),
        profile.join("recovery/CURRENT"),
        temp.path().join("saved.wchs"),
        root.join("notes"),
    ];
    for path in &personal {
        fs::write(path, b"unchanged")?;
    }
    let latest = || fixture(version, &next);
    let download = |asset: &github::Asset| {
        github::verify(asset, &next)?;
        Ok(next.clone())
    };
    run_check(&root, latest, download, || true, || true, Duration::ZERO)?;
    assert_eq!(report::read(&root).status, Status::Deferred);
    assert!(matching_marker(&root));

    let mut client = Command::new(app.join("wch-ble.exe"))
        .arg("mcp")
        .current_dir(&root)
        .env("LOCALAPPDATA", temp.path())
        .env("APPDATA", profile.parent().unwrap())
        .env("WCH_BLE_NO_UPDATE", "1")
        .creation_flags(0x08000000)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let busy = || install::busy(&root);
    assert!(busy());
    thread::scope(|scope| -> Result<()> {
        let worker = scope.spawn(|| {
            run_check(
                &root,
                latest,
                download,
                || true,
                busy,
                Duration::from_secs(60),
            )
        });
        let start = Instant::now();
        while report::read(&root).status != Status::Waiting {
            if worker.is_finished() || start.elapsed().as_secs() > 20 {
                drop(client.stdin.take());
                client.wait()?;
                anyhow::bail!("No pending update");
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(matching_marker(&root));
        writeln!(
            client.stdin.take().unwrap(),
            r#"{{"jsonrpc":"2.0","method":"tools/list","id":17}}"#
        )?;
        let mut line = String::new();
        BufReader::new(client.stdout.take().unwrap()).read_line(&mut line)?;
        assert!(client.wait()?.success());
        let result: serde_json::Value = serde_json::from_str(&line)?;
        assert_eq!(result["id"], 17);
        assert_eq!(result["result"]["tools"].as_array().unwrap().len(), 7);
        worker.join().unwrap()?;
        Ok(())
    })?;
    assert_eq!(report::read(&root).status, Status::Installed);
    assert_eq!(fs::read_to_string(app.join("installed.version"))?, version);
    assert_eq!(
        fs::read(root.join(format!("Update-{version}.exe")))?,
        fs::read(app.join("Update.exe"))?
    );
    assert!(helper_path(&root).is_file());
    for path in personal {
        assert_eq!(fs::read(path)?, b"unchanged");
    }
    println!("Verified {CURRENT_VERSION} -> {version} after MCP exit.");
    Ok(())
}
