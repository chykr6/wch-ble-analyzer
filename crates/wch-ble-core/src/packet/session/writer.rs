use super::*;

/// Distinguish the recovery budget and OS storage exhaustion from other failures.
pub fn space_error(error: &anyhow::Error) -> bool {
    error.downcast_ref::<io::Error>().is_some_and(|e| {
        matches!(
            e.kind(),
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
        ) || (cfg!(windows) && matches!(e.raw_os_error(), Some(39 | 112)))
    })
}

fn budget(amount: u64, available: u64) -> Result<()> {
    if amount > available {
        return Err(io::Error::from(io::ErrorKind::StorageFull).into());
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    pub(super) static FAIL_AT: std::cell::Cell<Option<(&'static str,bool)>> = const {std::cell::Cell::new(None)};
}

fn fault(_stage: &'static str, _manifest: bool) -> Result<()> {
    #[cfg(test)]
    if FAIL_AT.get() == Some((_stage, _manifest)) {
        return Err(io::Error::from(io::ErrorKind::StorageFull).into());
    }
    Ok(())
}

fn encode(out: &mut Vec<u8>, id: usize, packet: &Packet) -> Result<()> {
    ensure!(packet.pdu.len() <= MAX_RECORD, "oversized packet");
    out.extend((id as u32).to_le_bytes());
    out.extend(packet.us.to_le_bytes());
    let size = out.len();
    out.extend([0; 4]);
    if let Some(source) = &packet.source {
        out.push(1);
        out.extend(source.original_len.to_le_bytes());
        out.extend(source.header);
        out.extend(packet.aa.to_le_bytes());
        out.extend_from_slice(&packet.pdu);
        out.extend_from_slice(source.tail(packet));
    } else {
        ensure!(packet.ch < 64, "invalid channel");
        out.extend([0, packet.ch, packet.rssi as u8]);
        out.extend(packet.aa.to_le_bytes());
        out.push(match packet.error {
            None | Some("length" | "ad_length" | "att") => 0,
            Some("radio") => 1,
            Some("missing") => 2,
            Some("crc") => 3,
            _ => bail!("unsupported error"),
        });
        out.push(
            packet.signal_valid as u8
                | (packet.checked as u8) << 1
                | (packet.crc.is_some() as u8) << 2,
        );
        if let Some(crc) = packet.crc {
            out.extend(crc);
        }
        out.extend_from_slice(&packet.pdu);
    }
    let len = out.len() - size - 4;
    ensure!(len <= MAX_RECORD, "oversized packet");
    out[size..size + 4].copy_from_slice(&(len as u32).to_le_bytes());
    Ok(())
}

enum Publish<'a> {
    Create,
    Overwrite,
    Match(&'a str),
}

/// Hash and budget each block before appending to the temporary file.
struct Pending {
    file: NamedTempFile,
    hash: Sha256,
    bytes: u64,
    available: u64,
    manifest: bool,
}
impl Pending {
    fn new(dir: &Path, available: u64, manifest: bool) -> Result<Self> {
        Ok(Self {
            file: NamedTempFile::new_in(dir)?,
            hash: Sha256::new(),
            bytes: 0,
            available,
            manifest,
        })
    }
    fn append(&mut self, bytes: &[u8]) -> Result<()> {
        self.bytes += bytes.len() as u64;
        budget(self.bytes, self.available)?;
        self.hash.update(bytes);
        self.file.write_all(bytes)?;
        fault("write", self.manifest)
    }
    fn header(
        &mut self,
        context: &Value,
        count: usize,
        segments: Option<Vec<Segment>>,
    ) -> Result<()> {
        ensure!(
            context.is_object() && count <= MAX_PACKETS,
            "invalid session"
        );
        let manifest = Manifest {
            context: context.clone(),
            count,
            saved_at: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
            segments,
        };
        let json = serde_json::to_vec(&manifest)?;
        ensure!(json.len() <= MAX_JSON, "manifest too large");
        self.append(MAGIC)?;
        self.append(&VERSION.to_le_bytes())?;
        self.append(&(json.len() as u32).to_le_bytes())?;
        self.append(&json)
    }
    fn records<'a>(
        &mut self,
        offset: usize,
        packets: impl ExactSizeIterator<Item = &'a Packet>,
        progress: &Progress,
    ) -> Result<()> {
        let start = self.bytes;
        let count = packets.len();
        let mut buf = Vec::with_capacity(BUFFER);
        let mut written = 0;
        for packet in packets {
            if written % 256 == 0 || buf.is_empty() {
                progress.update(written, count + 1)?;
            }
            ensure!(written < count, "more records than declared");
            encode(&mut buf, offset + written, packet)?;
            ensure!(
                self.bytes - start + buf.len() as u64 <= MAX_BYTES,
                "session too large"
            );
            if buf.len() >= BUFFER {
                self.append(&buf)?;
                buf.clear();
            }
            written += 1;
        }
        ensure!(written == count, "fewer records than declared");
        self.append(&buf)
    }
    fn finish(&mut self) -> Result<()> {
        self.append(&self.hash.clone().finalize())
    }
    fn digest(&self) -> String {
        digest_hex(self.hash.clone())
    }
    fn publish(mut self, path: &Path, mode: Publish<'_>, progress: &Progress) -> Result<()> {
        ensure!(!progress.cancelled(), "cancelled");
        self.file.flush()?;
        fault("sync", self.manifest)?;
        self.file.as_file().sync_all()?;
        // Check the destination after the slow encode and sync, while the
        // caller's cross-process writer lease is held. Close the read handle
        // immediately after hashing as MoveFileExW may otherwise reject it.
        if let Publish::Match(expected) = mode {
            let mut options = File::options();
            options.read(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
                options.share_mode(FILE_SHARE_READ);
            }
            if path.symlink_metadata()?.file_type().is_symlink() {
                return Err(io::Error::from(io::ErrorKind::InvalidData).into());
            }
            let hash = hash_file(options.open(path)?, |_, _| {
                ensure!(!progress.cancelled(), "cancelled");
                Ok(())
            })?;
            if hash != expected {
                return Err(io::Error::from(io::ErrorKind::InvalidData).into());
            }
        }
        fault("replace", self.manifest)?;
        ensure!(!progress.cancelled(), "cancelled");
        if matches!(mode, Publish::Create) {
            self.file.persist_noclobber(path)
        } else {
            self.file.persist(path)
        }
        .map_err(|err| err.error)?;
        Ok(())
    }
}

fn destination(path: &Path) -> Result<PathBuf> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // Canonicalizing the parent also supplies the extended Windows path prefix.
    Ok(parent.canonicalize()?.join(
        path.file_name()
            .ok_or_else(|| anyhow::anyhow!("invalid destination"))?,
    ))
}

/// Atomically publish one full snapshot. The fingerprint covers the trailer too.
pub fn save<'a>(
    path: &Path,
    replace: bool,
    context: &Value,
    packets: impl ExactSizeIterator<Item = &'a Packet>,
    progress: &Progress,
) -> Result<(u64, String)> {
    let mode = if replace {
        Publish::Overwrite
    } else {
        Publish::Create
    };
    save_snapshot(path, mode, context, packets, progress)
}

/// Replace a known session only if its contents still match the last read.
/// Callers must serialize cooperating writers through this entire operation.
pub fn replace<'a>(
    path: &Path,
    expected: &str,
    context: &Value,
    packets: impl ExactSizeIterator<Item = &'a Packet>,
    progress: &Progress,
) -> Result<(u64, String)> {
    save_snapshot(path, Publish::Match(expected), context, packets, progress)
}

fn save_snapshot<'a>(
    path: &Path,
    mode: Publish<'_>,
    context: &Value,
    packets: impl ExactSizeIterator<Item = &'a Packet>,
    progress: &Progress,
) -> Result<(u64, String)> {
    progress.update(0, 1)?;
    let path = destination(path)?;
    let mut file = Pending::new(path.parent().unwrap(), u64::MAX, false)?;
    file.header(context, packets.len(), None)?;
    file.records(0, packets, progress)?;
    file.finish()?;
    let info = (file.bytes, file.digest());
    file.publish(&path, mode, progress)?;
    progress.percent.store(100, Ordering::Relaxed);
    Ok(info)
}

/// Append only packets[expected..] to a caller-owned, exclusively locked
/// directory. available is the free budget including temporary files.
/// The returned byte count includes the new manifest.
pub fn checkpoint<'a>(
    dir: &Path,
    expected: usize,
    available: u64,
    context: &Value,
    packets: impl ExactSizeIterator<Item = &'a Packet>,
    progress: &Progress,
) -> Result<u64> {
    checkpoint_checked(dir, expected, None, available, context, packets, progress)
        .map(|(written, _)| written)
}

/// Append under the caller's exclusive lease and return the new CURRENT fingerprint.
/// Supply the last successful fingerprint to reject replacement between writes,
/// even when the incoming manifest has the same packet count.
pub fn checkpoint_checked<'a>(
    dir: &Path,
    expected: usize,
    previous_hash: Option<&str>,
    available: u64,
    context: &Value,
    packets: impl ExactSizeIterator<Item = &'a Packet>,
    progress: &Progress,
) -> Result<(u64, String)> {
    progress.update(0, 1)?;
    ensure!(
        expected <= MAX_PACKETS && packets.len() <= MAX_PACKETS - expected,
        "too many packets"
    );
    fs::create_dir_all(dir)?;
    let dir = dir.canonicalize()?;
    let current = dir.join("CURRENT");
    let head = current.try_exists()?.then(|| open(&dir)).transpose()?;
    if previous_hash.is_some()
        && head.as_ref().and_then(Reader::recovery_fingerprint) != previous_hash
    {
        return Err(io::Error::from(io::ErrorKind::InvalidData).into());
    }
    let (mut segments, previous) = if let Some(reader) = head {
        ensure!(reader.count == expected, "stale recovery cutoff");
        let Data::Segments {
            segments,
            fingerprint,
            ..
        } = reader.data
        else {
            bail!("invalid recovery")
        };
        (segments, Some(fingerprint))
    } else {
        ensure!(expected == 0, "missing recovery");
        (Vec::new(), None)
    };
    // Check the immutable prefix without rehashing old payloads on every tick.
    // Preview and restore still verify every byte.
    for segment in &segments {
        ensure!(!progress.cancelled(), "cancelled");
        match segment.path(&dir).symlink_metadata() {
            Ok(meta) if meta.is_file() && meta.len() == segment.bytes => {}
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => return Err(io::Error::from(io::ErrorKind::InvalidData).into()),
        }
    }
    let count = packets.len();
    let mut written = 0;
    let mut pending = None;
    if count > 0 {
        ensure!(segments.len() < MAX_SEGMENTS, "too many segments");
        let mut file = Pending::new(&dir, available, false)?;
        file.records(expected, packets, progress)?;
        written = file.bytes;
        ensure!(
            segments.iter().map(|s| s.bytes).sum::<u64>() <= MAX_BYTES - written,
            "session too large"
        );
        let segment = Segment {
            count,
            bytes: written,
            digest: file.digest(),
        };
        let path = segment.path(&dir);
        if path.try_exists()? {
            // A previous interruption may have published this exact segment.
            ensure!(
                hash_file(plain_file(&path)?, |n, size| progress.update(n, size))?
                    == segment.digest,
                "conflicting segment"
            );
        } else {
            pending = Some((file, path));
        }
        segments.push(segment);
    }
    // A matching orphan was already included in the caller's directory budget.
    // Its temporary encoding has been dropped before we allocate the manifest.
    let reserved = pending.as_ref().map_or(0, |(file, _)| file.bytes);
    let mut manifest = Pending::new(&dir, available - reserved, true)?;
    manifest.header(context, expected + count, Some(segments))?;
    manifest.finish()?;
    written += manifest.bytes;
    if let Some((file, path)) = pending {
        file.publish(&path, Publish::Create, progress)?;
    }
    let mode = previous.as_deref().map_or(Publish::Create, Publish::Match);
    let fingerprint = manifest.digest();
    manifest.publish(&current, mode, progress)?;
    progress.percent.store(100, Ordering::Relaxed);
    Ok((written, fingerprint))
}
