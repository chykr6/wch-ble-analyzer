//! Shared build script support for the Windows executables.
use std::{env, fs, path::PathBuf, process::Command};

pub fn embed(bin: &str, description: &str) {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc")
    {
        return;
    }

    const ICON: &str = "../../assets/wch-ble.ico";
    println!("cargo::rerun-if-changed={ICON}");
    println!("cargo::rerun-if-changed=../../tools/windows/app.rc.in");
    println!("cargo::rerun-if-env-changed=GPUI_FXC_PATH");

    // The Windows SDK selected for GPUI shaders also ships rc.exe.
    let rc = env::var_os("GPUI_FXC_PATH")
        .map(|path| PathBuf::from(path).with_file_name("rc.exe"))
        .filter(|path| path.is_file())
        .unwrap_or_else(|| PathBuf::from("rc.exe"));
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join(bin);
    fs::create_dir_all(&out).expect("Cannot stage Windows resources");
    let [major, minor, patch] = [
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR"),
        env!("CARGO_PKG_VERSION_PATCH"),
    ]
    .map(|part| part.parse::<u16>().expect("Windows version exceeds 65535"));
    let script = format!(
        include_str!("app.rc.in"),
        bin = bin,
        description = description,
        version = env!("CARGO_PKG_VERSION"),
        numbers = format_args!("{major},{minor},{patch},0"),
    );
    // Keep file names inside the resource script independent of the checkout path.
    fs::copy(ICON, out.join("wch-ble.ico")).expect("Cannot stage the application icon");
    fs::write(out.join("app.rc"), script).expect("Cannot write the Windows resource script");
    let status = Command::new(rc)
        .current_dir(&out)
        .args(["/nologo", "/fo", "app.res", "app.rc"])
        .status()
        .expect("Install Windows SDK rc.exe alongside GPUI_FXC_PATH or on PATH");
    assert!(status.success(), "Windows resource compilation failed");
    let res = out.join("app.res");
    println!("cargo::rustc-link-arg-bin={bin}={}", res.display());
}
