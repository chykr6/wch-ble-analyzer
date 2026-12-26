use std::{
    ffi::OsString,
    fs::File,
    io::{Read, Seek, SeekFrom},
    os::windows::{
        ffi::OsStringExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use windows::{
    Win32::{
        Foundation::{
            ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, ERROR_NO_MORE_FILES, ERROR_SHARING_VIOLATION,
        },
        Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            GetFileVersionInfoSizeW, GetFileVersionInfoW, MoveFileExW, VerQueryValueW,
        },
        System::{
            Com::{
                CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
                CoUninitialize, IPersistFile,
            },
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
                TH32CS_SNAPPROCESS,
            },
            Threading::{
                OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
            },
        },
        UI::Shell::{IShellLinkW, ShellLink},
    },
    core::{HSTRING, Interface, Owned, PWSTR},
};

use super::{CLIENTS, Deferred};
use crate::PRODUCT;

pub(super) fn move_without_replacing(from: &Path, to: &Path) -> windows::core::Result<()> {
    // Keep both wide paths alive during this synchronous call. Zero flags
    // forbid replacing a file or directory that appeared during the switch.
    unsafe { MoveFileExW(&HSTRING::from(from), &HSTRING::from(to), Default::default()) }
}

pub(super) fn move_directory(from: &Path, to: &Path) -> Result<()> {
    move_without_replacing(from, to).map_err(|error| {
        let code = error.code();
        // Windows reports access denied even when a handle on a child file
        // blocks the directory rename. Confirm sharing before deferring.
        if code == ERROR_SHARING_VIOLATION.to_hresult()
            || code == ERROR_LOCK_VIOLATION.to_hresult()
            || (code == ERROR_ACCESS_DENIED.to_hresult() && has_open_handle(from))
        {
            anyhow::Error::new(error).context(Deferred)
        } else {
            error.into()
        }
    })
}

fn has_open_handle(dir: &Path) -> bool {
    let mut pending = vec![dir.to_owned()];
    // Bound the diagnostic walk even if the user has added unrelated files.
    let mut budget = 512;
    while let Some(path) = pending.pop() {
        // An open child can block renaming the parent even when the child's
        // own handle allows deletion. A read-only, unshared open detects it.
        if let Err(e) = File::options()
            .read(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(&path)
            && e.raw_os_error() == Some(ERROR_SHARING_VIOLATION.0 as i32)
        {
            return true;
        }
        if path
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0)
            && let Ok(children) = path.read_dir()
        {
            for child in children.take(budget) {
                budget -= 1;
                if let Ok(child) = child {
                    pending.push(child.path());
                }
            }
        }
    }
    false
}

pub(super) fn verify_exe(path: &Path, name: &str, version: &str) -> Result<()> {
    // Check the PE machine before querying version metadata. Reject DLLs
    // and 32-bit builds even when their product resources happen to match.
    let mut file = File::open(path)?;
    let mut dos = [0u8; 64];
    file.read_exact(&mut dos)?;
    ensure!(dos.starts_with(b"MZ"), "Invalid application");
    let offset = u32::from_le_bytes(dos[60..].try_into()?);
    file.seek(SeekFrom::Start(offset.into()))?;
    let mut header = [0u8; 24];
    file.read_exact(&mut header)?;
    let characteristics = u16::from_le_bytes(header[22..].try_into()?);
    ensure!(
        header.starts_with(b"PE\0\0\x64\x86") && characteristics & 0x2002 == 0x0002, // EXECUTABLE_IMAGE without DLL
        "Expected an x64 application"
    );

    let path = HSTRING::from(path);
    // The Windows API returns a byte size and UTF-16 counts for string values.
    let size = unsafe { GetFileVersionInfoSizeW(&path, None) };
    ensure!(
        (1..=1024 * 1024).contains(&size),
        "Invalid version resource"
    );
    let mut buffer = vec![0u16; size.div_ceil(2) as usize];
    unsafe { GetFileVersionInfoW(&path, None, size, buffer.as_mut_ptr().cast())? };
    for (key, expected) in [
        ("ProductName", PRODUCT),
        ("ProductVersion", version),
        ("OriginalFilename", name),
    ] {
        // tools/windows/app.rc.in fixes the language and Unicode code page.
        let query = HSTRING::from(format!(r"\StringFileInfo\040904B0\{key}"));
        let mut ptr = std::ptr::null_mut();
        let mut count = 0;
        unsafe { VerQueryValueW(buffer.as_ptr().cast(), &query, &mut ptr, &mut count).ok()? };
        // Convert the returned address to a checked range within our buffer.
        let offset = ptr
            .addr()
            .checked_sub(buffer.as_ptr().addr())
            .context("Invalid resource")?;
        let start = offset / 2;
        ensure!(
            offset % 2 == 0
                && buffer
                    .get(start..start + count as usize)
                    .is_some_and(|value| {
                        value.iter().copied().eq(expected.encode_utf16().chain([0]))
                    }),
            "Unexpected {key} for {name}"
        );
    }
    Ok(())
}

pub fn busy(root: &Path) -> bool {
    // If a matching process is inaccessible, leave it alone and try later.
    clients_running(&root.join("app")).unwrap_or(true)
}

fn clients_running(app: &Path) -> Result<bool> {
    if !app.try_exists()? {
        return Ok(false);
    }
    let app = app.canonicalize()?;
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // Take ownership of each returned handle. Only matching image names need
    // a process handle, opened for a read-only query of its full path.
    unsafe {
        let list = Owned::new(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)?);
        Process32FirstW(*list, &mut entry)?;
        loop {
            let name = entry
                .szExeFile
                .split(|c| *c == 0)
                .next()
                .unwrap_or_default();
            let name = String::from_utf16_lossy(name);
            if CLIENTS
                .iter()
                .any(|client| client.eq_ignore_ascii_case(&name))
            {
                let process = Owned::new(OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION,
                    false,
                    entry.th32ProcessID,
                )?);
                let mut image = vec![0u16; 32768];
                let mut size = image.len() as u32;
                QueryFullProcessImageNameW(
                    *process,
                    Default::default(),
                    PWSTR(image.as_mut_ptr()),
                    &mut size,
                )?;
                let path = PathBuf::from(OsString::from_wide(&image[..size as usize]));
                if path.canonicalize()?.parent() == Some(&app) {
                    return Ok(true);
                }
            }
            if let Err(error) = Process32NextW(*list, &mut entry) {
                if error.code() == ERROR_NO_MORE_FILES.to_hresult() {
                    return Ok(false);
                }
                return Err(error.into());
            }
        }
    }
}

pub fn shortcut(root: &Path, programs: &Path) -> Result<()> {
    let app = root.join("app");
    let target = HSTRING::from(app.join("wch-ble-gui.exe").as_path());
    let destination = HSTRING::from(programs.join(format!("{PRODUCT}.lnk")).as_path());
    // Release the link interfaces before balancing this thread's successful
    // CoInitializeEx call, including the S_FALSE and error paths.
    struct Apartment;
    impl Drop for Apartment {
        fn drop(&mut self) {
            unsafe { CoUninitialize() };
        }
    }
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
        let _apartment = Apartment;
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        link.SetPath(&target)?;
        link.SetWorkingDirectory(&HSTRING::from(app.as_path()))?;
        link.SetIconLocation(&target, 0)?;
        link.cast::<IPersistFile>()?.Save(&destination, true)?;
    }
    Ok(())
}
