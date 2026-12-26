use std::{
    io::{Cursor, Write},
    os::windows::{fs::OpenOptionsExt, process::CommandExt},
    process::{Command, Stdio},
};

use tempfile::tempdir;
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

use super::*;
use crate::{CURRENT_VERSION, PRODUCT};

fn small_zip(names: &[&str]) -> Result<Vec<u8>> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for name in names {
        writer.start_file(
            name,
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
        )?;
        writer.write_all(b"content")?;
    }
    Ok(writer.finish()?.into_inner())
}

fn reject(data: &[u8]) -> String {
    let temp = tempdir().unwrap();
    let stage = temp.path().join("stage");
    fs::create_dir(&stage).unwrap();
    let err = extract(data, &stage, CURRENT_VERSION).unwrap_err();
    assert!(!stage.join(MARKER).exists());
    assert!(!temp.path().join("bad").exists());
    err.to_string()
}

#[test]
fn rejects_unsafe_entries_before_product_validation() -> Result<()> {
    for name in [
        "../bad",
        "/bad",
        "c:/bad",
        "A:bad",
        "CON",
        r"foo\..\bad",
        "notices/AuX.txt",
        "notices/NUL.txt",
        "notices/com1/a.txt",
        "notices/LPT9.txt",
        "notices/bad./a.txt",
        "notices/../LICENSE.txt",
        "notices//a.txt",
        "notices/a:stream.txt",
        "notices/中.txt",
        "installed.version",
        "version.dll",
        &format!("notices/{}.txt", "x".repeat(139)),
    ] {
        assert_eq!(
            reject(&small_zip(&[name])?),
            "Invalid package entry",
            "{name}"
        );
    }
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer.add_symlink("notices/file.txt", "../bad", SimpleFileOptions::default())?;
    assert_eq!(
        reject(&writer.finish()?.into_inner()),
        "Invalid package entry"
    );

    let mut data = small_zip(&["notices/q.txt", "notices/Q.txt"])?;
    assert_eq!(reject(&data), "Invalid package entry");
    // Make the names identical in both sets of headers.
    for byte in &mut data {
        if *byte == b'Q' {
            *byte = b'q';
        }
    }
    assert_eq!(reject(&data), "Invalid package entry");
    Ok(())
}

#[test]
fn rejects_corruption_and_bad_bounds() -> Result<()> {
    let names: Vec<_> = (0..257).map(|i| format!("notices/{i}.txt")).collect();
    let refs: Vec<_> = names.iter().map(String::as_str).collect();
    assert_eq!(reject(&small_zip(&refs)?), "Invalid entry count");
    let data = small_zip(&["LICENSE"])?;
    let central = data.windows(4).position(|s| s == b"PK\x01\x02").unwrap();
    let mut oversized = data.clone();
    for i in [22, central + 24] {
        oversized[i..i + 4].copy_from_slice(&((512u32 << 20) + 1).to_le_bytes());
    }
    assert_eq!(reject(&oversized), "Invalid expanded size");
    let mut crc = data.clone();
    crc[30 + "LICENSE".len()] ^= 1;
    assert!(reject(&crc).to_ascii_lowercase().contains("checksum"));
    let mut headers = data.clone();
    headers[30] = b'X';
    assert_ne!(reject(&headers), reject(&data));
    reject(&data[..data.len() - 1]);
    reject(b"not a zip");
    Ok(())
}

fn simulated_stage(root: &Path, version: &str) -> Result<tempfile::TempDir> {
    let stage = tempfile::tempdir_in(root)?;
    fs::write(stage.path().join(MARKER), version)?;
    fs::write(stage.path().join(UPDATER), version)?;
    Ok(stage)
}

fn previous_count(root: &Path) -> usize {
    root.read_dir()
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("previous-"))
        .count()
}

#[test]
fn busy_downgrade_and_rollback_keep_original_installation() -> Result<()> {
    let temp = tempdir()?;
    let root = temp.path();
    let app = root.join("app");
    let first = simulated_stage(root, "0.1.0")?;
    activate(root, first.path(), "0.1.0", || false)?;
    let next = simulated_stage(root, "0.1.1")?;
    let error = activate(root, next.path(), "0.1.1", || true).unwrap_err();
    assert!(is_deferred(&error));
    assert_eq!(marker(&app)?, "0.1.0");
    // A real non-delete-sharing file handle prevents moving the stage on Windows.
    let held = File::options()
        .read(true)
        .share_mode(1)
        .open(next.path().join(MARKER))?;
    let error = activate(root, next.path(), "0.1.1", || false).unwrap_err();
    assert!(error.to_string().contains("restored"), "{error:#}");
    assert!(is_deferred(&error), "{error:#}");
    assert_eq!(marker(&app)?, "0.1.0");
    assert_eq!(previous_count(root), 0);
    assert!(!root.join("Update-0.1.1.exe").exists());
    assert_eq!(fs::read(root.join("Update-0.1.0.exe"))?, b"0.1.0");
    drop(held);

    activate(root, next.path(), "0.1.1", || false)?;
    assert_eq!(previous_count(root), 1);
    let older = simulated_stage(root, "0.1.0")?;
    let error = activate(root, older.path(), "0.1.0", || false).unwrap_err();
    assert_eq!(error.to_string(), "Downgrade blocked");
    assert!(!is_deferred(&error));
    assert_eq!(marker(&app)?, "0.1.1");
    Ok(())
}

#[test]
fn rollback_outlasts_temporary_lock_and_preserves_both_failures() -> Result<()> {
    let temp = tempdir()?;
    let app = temp.path().join("app");
    let previous = temp.path().join("previous-old");
    let stage = simulated_stage(temp.path(), "0.1.1")?;
    fs::create_dir(&previous)?;
    fs::write(previous.join(MARKER), "0.1.0")?;
    fs::write(previous.join(UPDATER), "saved helper")?;
    let _stage_lock = File::open(stage.path().join(UPDATER))?;
    let previous_lock = File::open(previous.join(UPDATER))?;

    // A sharing violation during rollback is a failure, not a deferral.
    let error = publish(stage.path(), &app, &previous, 1).unwrap_err();
    assert!(!is_deferred(&error), "{error:#}");
    assert!(!app.exists());
    assert_eq!(marker(&previous)?, "0.1.0");
    assert_eq!(fs::read(previous.join(UPDATER))?, b"saved helper");

    // Keep the same real handle for longer than the original 500 ms budget.
    let release = thread::spawn(move || {
        thread::sleep(Duration::from_millis(750));
        drop(previous_lock);
    });
    let error = publish(stage.path(), &app, &previous, RESTORE_RETRIES).unwrap_err();
    release.join().unwrap();
    assert!(is_deferred(&error), "{error:#}");
    assert_eq!(marker(&app)?, "0.1.0");
    assert_eq!(fs::read(app.join(UPDATER))?, b"saved helper");
    assert!(!previous.exists());
    Ok(())
}

#[test]
fn rollback_never_replaces_a_foreign_destination() -> Result<()> {
    let temp = tempdir()?;
    let app = temp.path().join("app");
    let previous = temp.path().join("previous-old");
    let stage = simulated_stage(temp.path(), "0.1.1")?;
    fs::create_dir(&previous)?;
    fs::write(previous.join(MARKER), "0.1.0")?;
    fs::write(&app, b"foreign file")?;
    let error = publish(stage.path(), &app, &previous, RESTORE_RETRIES).unwrap_err();
    assert!(!is_deferred(&error), "{error:#}");
    assert_eq!(fs::read(&app)?, b"foreign file");
    assert_eq!(marker(&previous)?, "0.1.0");
    Ok(())
}

#[test]
fn refuses_foreign_helper_and_stale_stage() -> Result<()> {
    let temp = tempdir()?;
    let root = temp.path();
    let stage = simulated_stage(root, "1.0.0")?;
    assert!(activate(root, stage.path(), "1.0.1", || false).is_err());
    let helper = root.join("Update-1.0.0.exe");
    fs::write(&helper, b"unknown")?;
    assert!(activate(root, stage.path(), "1.0.0", || false).is_err());
    assert_eq!(fs::read(helper)?, b"unknown");
    assert!(!root.join("app").exists());
    Ok(())
}

#[test]
#[ignore = "Package.ps1 sets WCH_TEST_ZIP to its trusted release artifact"]
fn packaged_upgrade() -> Result<()> {
    let package = std::env::var_os("WCH_TEST_ZIP").context("Missing package")?;
    let expected = format!("WCH-BLE-Analyzer-v{CURRENT_VERSION}-windows-x64.zip");
    assert_eq!(Path::new(&package).file_name().unwrap(), expected.as_str());
    let zip = fs::read(package)?;
    let temp = tempdir()?;
    let root = temp.path().join(PRODUCT);
    let programs = temp.path().join("shortcuts");
    fs::create_dir(&root)?;
    fs::create_dir(&programs)?;
    let app = root.join("app");
    let version = CURRENT_VERSION;
    let helper = root.join(format!("Update-{version}.exe"));
    let stage = tempfile::tempdir_in(&root)?;
    extract(&zip, stage.path(), version)?;
    activate(&root, stage.path(), version, || busy(&root))?;
    assert_eq!(marker(&app)?, version);
    let original = fs::read(app.join(UPDATER))?;
    assert_eq!(fs::read(&helper)?, original);
    shortcut(&root, &programs)?;
    assert!(programs.join(format!("{PRODUCT}.lnk")).is_file());
    assert!(platform::verify_exe(&helper, CLIENTS[0], version).is_err());
    assert!(platform::verify_exe(&helper, UPDATER, "65534.65534.65534").is_err());

    fs::write(app.join(MARKER), "0.0.0")?;
    let stage = tempfile::tempdir_in(&root)?;
    extract(&zip, stage.path(), version)?;
    let mut child = Command::new(app.join("wch-ble.exe"))
        .arg("mcp")
        .current_dir(&root)
        .env("LOCALAPPDATA", temp.path())
        .env("APPDATA", temp.path())
        .env("WCH_BLE_NO_UPDATE", "1")
        .creation_flags(0x08000000)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    assert!(busy(&root));
    let error = activate(&root, stage.path(), version, || busy(&root)).unwrap_err();
    assert!(is_deferred(&error), "{error:#}");
    assert_eq!(marker(&app)?, "0.0.0");
    writeln!(
        child.stdin.take().unwrap(),
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list"}}"#
    )?;
    let result = child.wait_with_output()?;
    assert!(result.status.success());
    let response: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(response["result"]["tools"].as_array().unwrap().len(), 7);
    assert!(!busy(&root));
    activate(&root, stage.path(), version, || busy(&root))?;
    assert_eq!(marker(&app)?, version);
    assert_eq!(previous_count(&root), 1);

    // Same-version repair with a different build of the helper. Roll back
    // both copies if publishing the stage fails, then retry successfully.
    let stage = tempfile::tempdir_in(&root)?;
    extract(&zip, stage.path(), version)?;
    File::options()
        .append(true)
        .open(&helper)?
        .write_all(b"test build")?;
    let old = fs::read(&helper)?;
    let held = File::options()
        .read(true)
        .share_mode(1)
        .open(stage.path().join("LICENSE"))?;
    let error = activate(&root, stage.path(), version, || false).unwrap_err();
    assert!(error.to_string().contains("restored"), "{error:#}");
    assert!(is_deferred(&error), "{error:#}");
    assert_eq!(fs::read(&helper)?, old);
    assert_eq!(marker(&app)?, version);
    assert_eq!(previous_count(&root), 1);
    drop(held);
    activate(&root, stage.path(), version, || false)?;
    assert_eq!(fs::read(&helper)?, original);
    assert_eq!(previous_count(&root), 2);
    Ok(())
}
