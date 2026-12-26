use std::{
    collections::HashSet,
    fs::{self, File},
    io::{self, Cursor, Read, Write},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT};
use zip::{
    read::{ArchiveOffset, Config},
    unstable::read::ZipIterable,
};

use super::{CLIENTS, MARKER, UPDATER, check_path, platform::verify_exe};

const MAX_EXPANDED: u64 = 512 * 1024 * 1024;
const MAX_ENTRIES: usize = 256;

// Keep the v0.1.0 ASCII contract, including Windows device names with any
// extension. Do not normalize an invalid name into a different valid path.
fn valid_component(part: &str) -> bool {
    if part.is_empty()
        || part.starts_with('.')
        || part.ends_with('.')
        || !part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return false;
    }
    let stem = part
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        && !matches!(
            stem.as_bytes(),
            [b'C', b'O', b'M', b'0'..=b'9'] | [b'L', b'P', b'T', b'0'..=b'9']
        )
}

fn allowed(name: &str) -> bool {
    name.len() <= 150
        && name.split('/').all(valid_component)
        && (CLIENTS.contains(&name)
            || matches!(
                name,
                UPDATER | "LICENSE" | "INSTALL.txt" | "skills/wch-ble-analyzer/SKILL.md"
            )
            || (name.starts_with("notices/")
                && [".txt", ".md", ".tsv", ".html", ".crate"]
                    .iter()
                    .any(|ext| name.ends_with(ext))))
}

pub fn extract(data: &[u8], stage: &Path, version: &str) -> Result<()> {
    crate::parse_version(version)?;
    ensure!(data.len() <= 128 * 1024 * 1024, "Oversized package");
    check_path(stage, true)?;
    ensure!(stage.read_dir()?.next().is_none(), "Stage must be empty");

    // ZipArchive builds an index before len() and collapses duplicate names.
    // ZipIterable checks the count up front and visits each entry separately.
    let config = Config {
        archive_offset: ArchiveOffset::Known(0),
    };
    let mut zip = ZipIterable::try_new(Cursor::new(data), config)?.enforce_header_consistency(true);
    ensure!(
        (1..=MAX_ENTRIES).contains(&zip.len()),
        "Invalid entry count"
    );
    let mut entries = zip.files_with_cloned_reader(Default::default())?;
    let mut names = HashSet::new();
    let mut remaining = MAX_EXPANDED;
    let mut end = 0;
    let mut central = None;
    while let Some(item) = entries.next() {
        let entry = item?;
        let name = entry.name()?;
        let attrs = FILE_ATTRIBUTE_DIRECTORY.0 | FILE_ATTRIBUTE_REPARSE_POINT.0;
        ensure!(
            entry.is_file()
                && entry.external_attributes() & attrs == 0
                && entry
                    .unix_mode()
                    .is_none_or(|mode| matches!(mode & 0o170000, 0 | 0o100000))
                && !entry.encrypted()
                && entry.name_raw() == name.as_bytes()
                && entry.enclosed_name().is_some()
                && allowed(&name)
                && names.insert(name.to_ascii_lowercase()),
            "Invalid package entry"
        );
        // The release writer emits headers and payloads in directory order.
        ensure!(entry.header_start() >= end, "Overlapping entries");
        end = entry
            .data_start()
            .and_then(|start| start.checked_add(entry.compressed_size()))
            .context("Invalid package extent")?;
        ensure!(
            end <= *central.get_or_insert(entry.central_header_start()),
            "Invalid package extent"
        );

        let size = entry.size();
        ensure!(size > 0 && size <= remaining, "Invalid expanded size");
        remaining -= size;
        let path = stage.join(name.as_ref());
        let parent = path.parent().context("Missing entry parent")?;
        fs::create_dir_all(parent)?;
        let mut target = File::create_new(path)?;
        // Probe for the end of the stream and CRC, even when the advertised
        // uncompressed length is smaller than the real one.
        ensure!(
            io::copy(&mut entry.take(size + 1), &mut target)? == size,
            "Wrong entry size"
        );
        target.sync_all()?;
    }
    for file in CLIENTS.into_iter().chain([UPDATER]) {
        verify_exe(&stage.join(file), file, version)?;
    }
    for file in [
        "LICENSE",
        "INSTALL.txt",
        "skills/wch-ble-analyzer/SKILL.md",
        "notices/RELINK.md",
        "notices/LICENSES.txt",
        "notices/LGPL-2.1.txt",
        "notices/DEPENDENCIES.tsv",
    ] {
        ensure!(stage.join(file).is_file(), "Missing required package file");
    }
    let mut marker = File::create_new(stage.join(MARKER))?;
    marker.write_all(version.as_bytes())?;
    marker.sync_all()?;
    Ok(())
}
