//! Self-contained session streams and immutable recovery segments.
//! See docs/SESSION.md. Only publish a staging store after read() succeeds.
use super::{Packet, apply_link, blemn_into, pcap_into, pcap_packet};
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, BufReader, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tempfile::NamedTempFile;

mod writer;
pub use writer::{checkpoint, checkpoint_checked, replace, save, space_error};
#[cfg(test)]
mod tests;

const MAGIC: &[u8; 8] = b"WCHSESSN";
const VERSION: u32 = 1;
const MAX_PACKETS: usize = 1_000_000;
const MAX_BYTES: u64 = 512 * 1024 * 1024;
const MAX_RECORD: usize = 1024 * 1024;
const MAX_JSON: usize = 16 * 1024 * 1024;
const MAX_SEGMENTS: usize = 8192;
const BUFFER: usize = 256 * 1024;

/// Share one progress handle per task with the caller.
#[derive(Clone, Default, Debug)]
pub struct Progress {
    cancelled: Arc<AtomicBool>,
    percent: Arc<AtomicU8>,
}
impl Progress {
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }
    pub fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }
    pub fn percent(&self) -> u8 {
        self.percent.load(Ordering::Relaxed)
    }
    fn update(&self, done: usize, total: usize) -> Result<()> {
        ensure!(!self.cancelled(), "cancelled");
        self.percent.store(
            (done as u64 * 100 / total.max(1) as u64).min(100) as u8,
            Ordering::Relaxed,
        );
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    count: usize,
    saved_at: u64,
    context: Value,
    segments: Option<Vec<Segment>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Segment {
    digest: String,
    bytes: u64,
    count: usize,
}

impl Segment {
    fn path(&self, dir: &Path) -> PathBuf {
        dir.join(format!("{}.seg", self.digest))
    }
}

/// Opened header. Context and count are untrusted until checked by the caller
/// and read() has verified the file. Never follow paths in the context.
pub struct Reader {
    pub context: Value,
    pub count: usize,
    pub saved_at: u64,
    data: Data,
}

enum Data {
    Inline {
        file: File,
        hash: Sha256,
    },
    Segments {
        dir: PathBuf,
        segments: Vec<Segment>,
        fingerprint: String,
    },
}

fn digest_hex(hash: Sha256) -> String {
    super::hex(&hash.finalize()).to_ascii_lowercase()
}

fn finish_hash(mut hash: Sha256, tail: &[u8; 32]) -> Result<String> {
    ensure!(
        hash.clone().finalize().as_slice() == tail,
        "checksum mismatch"
    );
    hash.update(tail);
    Ok(digest_hex(hash))
}

fn plain_file(path: &Path) -> Result<File> {
    ensure!(path.symlink_metadata()?.is_file(), "expected regular file");
    Ok(File::open(path)?)
}

/// Read a bounded header from a manual session or recovery directory.
pub fn open(path: &Path) -> Result<Reader> {
    let recovery = fs::metadata(path)?.is_dir();
    let mut file = if recovery {
        plain_file(&path.join("CURRENT"))?
    } else {
        File::open(path)?
    };
    let size = file.metadata()?.len();
    let mut header = [0; 16];
    file.read_exact(&mut header)?;
    ensure!(&header[..8] == MAGIC, "not a session");
    ensure!(
        u32::from_le_bytes(header[8..12].try_into()?) == VERSION,
        "unsupported session version"
    );
    let len = u32::from_le_bytes(header[12..].try_into()?) as usize;
    ensure!(
        len <= MAX_JSON && size >= 48 + len as u64 && size <= MAX_BYTES + MAX_JSON as u64 + 48,
        "invalid size"
    );
    let mut json = vec![0; len];
    file.read_exact(&mut json)?;
    let mut hash = Sha256::new();
    hash.update(header);
    hash.update(&json);
    let Manifest {
        count,
        saved_at,
        context,
        segments,
    } = serde_json::from_slice(&json)?;
    ensure!(
        count <= MAX_PACKETS && context.is_object() && segments.is_some() == recovery,
        "invalid manifest"
    );
    let bytes = size - 48 - len as u64;
    let data = if let Some(segments) = segments {
        ensure!(
            bytes == 0 && segments.len() <= MAX_SEGMENTS,
            "invalid segment list"
        );
        let mut tail = [0; 32];
        file.read_exact(&mut tail)?;
        let fingerprint = finish_hash(hash, &tail)?;
        let mut total = 0;
        let mut payload = 0;
        for s in &segments {
            ensure!(
                s.count > 0
                    && s.count <= count - total
                    && s.bytes <= MAX_BYTES - payload
                    && s.bytes >= 25 * s.count as u64,
                "invalid segment size"
            );
            ensure!(
                s.digest.len() == 64
                    && s.digest
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "invalid segment ID"
            );
            total += s.count;
            payload += s.bytes;
        }
        ensure!(total == count, "incomplete segment list");
        Data::Segments {
            dir: path.to_owned(),
            segments,
            fingerprint,
        }
    } else {
        ensure!(
            bytes <= MAX_BYTES && bytes >= 25 * count as u64,
            "invalid payload size"
        );
        Data::Inline { file, hash }
    };
    Ok(Reader {
        context,
        count,
        saved_at,
        data,
    })
}

/// Hash the same bytes the decoder sees, once per buffered read.
struct HashedFile<'a> {
    file: &'a File,
    hash: Sha256,
}
impl Read for HashedFile<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let count = self.file.read(bytes)?;
        self.hash.update(&bytes[..count]);
        Ok(count)
    }
}

fn decode_record(us: u64, body: &[u8]) -> Result<Packet> {
    match body[0] {
        1 => pcap_packet(us, u32::from_le_bytes(body[1..5].try_into()?), &body[5..]),
        0 => {
            let flags = body[8];
            ensure!(body[1] < 64 && flags < 8, "invalid packet flags");
            let error = match body[7] {
                0 => None,
                1 => Some("radio"),
                2 => Some("missing"),
                3 => Some("crc"),
                _ => bail!("invalid reception error"),
            };
            let (crc, pdu) = if flags & 4 != 0 {
                ensure!(body.len() >= 12, "invalid checksum field");
                (Some(body[9..12].try_into()?), &body[12..])
            } else {
                (None, &body[9..])
            };
            let mut packet = Packet::new(
                us,
                body[1],
                body[2] as i8,
                u32::from_le_bytes(body[3..7].try_into()?),
                pdu,
                error,
            );
            packet.checked = flags & 2 != 0;
            packet.signal_valid = flags & 1 != 0;
            packet.crc = crc;
            Ok(packet)
        }
        _ => bail!("unknown packet layout"),
    }
}

impl Reader {
    /// Identify the exact CURRENT file whose metadata was shown for recovery.
    pub fn recovery_fingerprint(&self) -> Option<&str> {
        match &self.data {
            Data::Segments { fingerprint, .. } => Some(fingerprint),
            Data::Inline { .. } => None,
        }
    }

    /// Decode in arrival order. Returns the whole-file fingerprint (CURRENT
    /// for recovery). The sink may have received partial data on failure.
    pub fn read(self, progress: &Progress, mut sink: impl FnMut(Packet)) -> Result<String> {
        let mut links = BTreeMap::new();
        self.scan(progress, |us, body| {
            let mut packet = decode_record(us, body)?;
            apply_link(&mut packet, &mut links);
            sink(packet);
            Ok(())
        })
    }

    fn scan(
        &self,
        progress: &Progress,
        mut record: impl FnMut(u64, &[u8]) -> Result<()>,
    ) -> Result<String> {
        let total = self.count;
        let mut next = 0;
        let mut body = Vec::new();
        let mut decode = |file: &File, hash: Sha256, bytes: u64, count: usize| -> Result<Sha256> {
            let mut input = BufReader::with_capacity(BUFFER, HashedFile { file, hash }.take(bytes));
            let mut header = [0; 16];
            for _ in 0..count {
                if next % 256 == 0 || body.len() >= BUFFER {
                    progress.update(next, total)?;
                }
                input.read_exact(&mut header)?;
                ensure!(
                    u32::from_le_bytes(header[..4].try_into()?) as usize == next,
                    "invalid packet ID"
                );
                let us = u64::from_le_bytes(header[4..12].try_into()?);
                let len = u32::from_le_bytes(header[12..].try_into()?) as usize;
                ensure!((9..=MAX_RECORD).contains(&len), "invalid record size");
                body.resize(len, 0);
                input.read_exact(&mut body)?;
                record(us, &body)?;
                next += 1;
            }
            ensure!(
                input.buffer().is_empty() && input.get_ref().limit() == 0,
                "trailing data"
            );
            Ok(input.into_inner().into_inner().hash)
        };
        let fingerprint = match &self.data {
            Data::Inline { file, hash } => {
                use std::io::Seek;
                let mut file = file;
                let bytes = file
                    .metadata()?
                    .len()
                    .checked_sub(file.stream_position()? + 32)
                    .filter(|n| *n <= MAX_BYTES)
                    .ok_or_else(|| anyhow::anyhow!("invalid size"))?;
                let hash = decode(file, hash.clone(), bytes, total)?;
                let mut tail = [0; 32];
                file.read_exact(&mut tail)?;
                finish_hash(hash, &tail)?
            }
            Data::Segments {
                dir,
                segments,
                fingerprint,
            } => {
                for segment in segments {
                    ensure!(!progress.cancelled(), "cancelled");
                    let file = plain_file(&segment.path(dir))?;
                    ensure!(file.metadata()?.len() == segment.bytes, "changed segment");
                    let hash = decode(&file, Sha256::new(), segment.bytes, segment.count)?;
                    ensure!(digest_hex(hash) == segment.digest, "damaged segment");
                }
                fingerprint.clone()
            }
        };
        progress.update(1, 1)?;
        Ok(fingerprint)
    }
}

/// Check segment digests, record boundaries and ID order without building a packet store.
pub fn preview(path: &Path, progress: &Progress) -> Result<Reader> {
    let reader = open(path)?;
    if let Data::Inline { file, .. } = &reader.data {
        use std::io::{Seek, SeekFrom};
        let mut file = file;
        let start = file.stream_position()?;
        reader.scan(progress, |us, body| decode_record(us, body).map(drop))?;
        file.seek(SeekFrom::Start(start))?;
    } else {
        reader.scan(progress, |_, _| Ok(()))?;
    }
    Ok(reader)
}

fn hash_file(mut file: File, mut tick: impl FnMut(usize, usize) -> Result<()>) -> Result<String> {
    let len = file.metadata()?.len();
    ensure!(len <= MAX_BYTES + MAX_JSON as u64 + 48, "file too large");
    let mut hash = Sha256::new();
    let mut buf = vec![0; BUFFER];
    let mut done = 0;
    while done < len as usize {
        tick(done, len as usize)?;
        let n = buf.len().min(len as usize - done);
        file.read_exact(&mut buf[..n])?;
        hash.update(&buf[..n]);
        done += n;
    }
    ensure!(file.read(&mut [0])? == 0, "file changed");
    Ok(digest_hex(hash))
}

pub fn fingerprint(path: &Path, progress: &Progress) -> Result<String> {
    let digest = hash_file(File::open(path)?, |done, total| {
        progress.update(done, total)
    })?;
    progress.update(1, 1)?;
    Ok(digest)
}

/// Bound and cancel ordinary GUI imports while keeping load_into's CLI behavior.
pub fn import(path: &Path, progress: &Progress, mut sink: impl FnMut(Packet)) -> Result<String> {
    progress.update(0, 1)?;
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    ensure!(size <= MAX_BYTES, "file too large");
    let mut bytes = vec![0; size as usize];
    let mut hash = Sha256::new();
    for (i, block) in bytes.chunks_mut(BUFFER).enumerate() {
        progress.update(i * BUFFER, size as usize * 10)?;
        file.read_exact(block)?;
        hash.update(block);
    }
    ensure!(file.read(&mut [0])? == 0, "file changed");
    let mut count = 0;
    let decode = |packet: Packet, pos: usize| {
        ensure!(
            count < MAX_PACKETS && packet.pdu.len() <= MAX_RECORD - 22,
            "too many or oversized packets"
        );
        if count % 256 == 0 || packet.pdu.len() >= BUFFER {
            progress.update(bytes.len() + 9 * pos, bytes.len() * 10)?;
        }
        count += 1;
        sink(packet);
        Ok(())
    };
    if bytes.starts_with(b"FILEHEAD...EX") {
        ensure!(
            bytes.len() >= 17 && u32::from_le_bytes(bytes[13..17].try_into()?) as usize <= MAX_JSON,
            "invalid Blemn header"
        );
        blemn_into(&bytes, decode)?;
    } else {
        // Reserve the layout byte and original length before copying the PDU.
        pcap_into(&bytes, MAX_RECORD - 5, decode)?;
    }
    progress.update(1, 1)?;
    Ok(digest_hex(hash))
}
