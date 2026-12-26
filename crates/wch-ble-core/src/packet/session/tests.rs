use super::*;
use crate::ADV;
use serde_json::json;
use tempfile::tempdir;

fn samples() -> [Packet; 3] {
    [
        Packet::new(90, 37, -51, ADV, &[0, 6, 1, 2, 3, 4, 5, 6], None),
        Packet::new(40, 38, -128, ADV, &[], Some("radio")),
        Packet::new(40, 39, 127, ADV, &[], Some("missing")),
    ]
}

fn read_back(path: &Path) -> Result<(Vec<Packet>, String)> {
    let mut records = vec![];
    let digest = open(path)?.read(&Progress::default(), |p| records.push(p))?;
    Ok((records, digest))
}

fn assert_same(input: &[Packet], restored: &[Packet]) {
    assert_eq!(input.len(), restored.len());
    for (p, q) in input.iter().zip(restored) {
        assert_eq!(
            serde_json::to_value(p.decoded().as_ref()).unwrap(),
            serde_json::to_value(q).unwrap()
        );
        assert_eq!(p.inspect().bytes, q.inspect().bytes);
        assert_eq!(p.signal_dbm(), q.signal_dbm());
        assert_eq!(p.crc_failed(), q.crc_failed());
        assert_eq!(
            p.source.as_ref().map(|s| s.original_len),
            q.source.as_ref().map(|s| s.original_len)
        );
    }
}

#[test]
fn hand_calculated_round_trip() -> Result<()> {
    let d = tempdir()?;
    let progress = Progress::default();
    let packets = samples();
    let context = json!({"selected":2,"reference":0,"bookmarks":[0,2]});
    let path = d.path().join("三 信道.wchs");
    let (size, digest) = save(&path, false, &context, packets.iter(), &progress)?;
    let bytes = fs::read(&path)?;
    assert_eq!(size, bytes.len() as u64);
    let offset = 16 + u32::from_le_bytes(bytes[12..16].try_into()?) as usize;
    assert_eq!(bytes.len(), offset + 83 + 32);
    for (id, pos, len) in [(0, 0, 17), (1, 33, 9), (2, 58, 9)] {
        let data = &bytes[offset + pos..];
        assert_eq!(u32::from_le_bytes(data[..4].try_into()?), id);
        assert_eq!(u32::from_le_bytes(data[12..16].try_into()?), len);
    }
    let previewed = preview(&path, &progress)?;
    assert_eq!(previewed.context, context);
    assert!(previewed.recovery_fingerprint().is_none());
    let mut replayed = Vec::new();
    assert_eq!(previewed.read(&progress, |v| replayed.push(v))?, digest);
    assert_same(&packets, &replayed);
    let (restored, actual) = read_back(&path)?;
    assert_same(&packets, &restored);
    assert_eq!(digest, actual);
    assert_eq!(digest, fingerprint(&path, &progress)?);
    assert_eq!(restored[2].us as i128 - restored[0].us as i128, -50);
    assert_eq!(crate::export(d.path().join("out.pcap"), &restored)?, 1);
    for len in [0, 1] {
        save(&path, true, &json!({}), packets[..len].iter(), &progress)?;
        assert_same(&packets[..len], &read_back(&path)?.0);
    }
    Ok(())
}

#[test]
fn truncation_signal_and_crc_survive_session_not_standard_export() -> Result<()> {
    let dir = tempdir()?;
    let progress = Progress::default();
    let mut packets = vec![];
    for flags in [0, 0x402, 0xc02] {
        let mut body = vec![12, (-80i8) as u8, 128, 0];
        body.extend(ADV.to_le_bytes());
        body.extend((flags as u16).to_le_bytes());
        body.extend(ADV.to_le_bytes());
        body.extend([64, 6, 1, 2, 3, 4, 5, 6, 0x31, 0x32, 0x33]);
        for n in 14..=body.len() {
            let p = pcap_packet(u64::MAX, body.len() as u32, &body[..n])?;
            assert_eq!(p.signal_dbm(), (flags != 0).then_some(-80));
            assert_eq!(p.crc_failed(), (flags != 0).then_some(flags == 0x402));
            assert_eq!(p.inspect().bytes, body[..n]);
            packets.push(p);
        }
    }
    let mut crc = Packet::new(9, 39, -43, ADV, &[0, 0], Some("crc"));
    crc.checked = true;
    packets.push(crc);
    packets.extend(samples());
    let path = dir.path().join("snap.wchs");
    save(&path, false, &json!({}), packets.iter(), &progress)?;
    let restored = read_back(&path)?.0;
    assert_same(&packets, &restored);
    assert_eq!(restored[0].us, u64::MAX);
    Ok(())
}

#[test]
fn incremental_boundaries_empty_delta_and_partial_commit() -> Result<()> {
    let d = tempdir()?;
    let dir = d.path();
    let p = Progress::default();
    let packets = samples();
    let context = json!({"query":"CH=37"});
    let write = |start: usize, end: usize, limit: u64| {
        checkpoint(dir, start, limit, &context, packets[start..end].iter(), &p)
    };
    let current = dir.join("CURRENT");
    assert_eq!(write(0, 0, u64::MAX)?, current.metadata()?.len());
    assert_eq!(write(0, 1, u64::MAX)?, current.metadata()?.len() + 33);
    let initial = fs::read(&current)?;
    assert!(write(0, 1, u64::MAX).is_err());
    for limit in [0, 25, 50, 60] {
        assert!(space_error(&write(1, 3, limit).unwrap_err()));
        assert_eq!(fs::read(&current)?, initial);
    }
    assert_eq!(preview(dir, &p)?.count, 1);
    assert_eq!(write(1, 3, u64::MAX)?, current.metadata()?.len() + 50);
    let changed = json!({"selected":2});
    assert_eq!(
        checkpoint(dir, 3, u64::MAX, &changed, [].into_iter(), &p)?,
        current.metadata()?.len()
    );
    assert_eq!(preview(dir, &p)?.context, changed);
    let segments: Vec<_> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|s| s == "seg"))
        .collect();
    assert_eq!(segments.len(), 2);
    fs::write(dir.join(".tmp-stray"), b"unfinished")?;
    fs::write(dir.join("orphan.seg"), b"unfinished")?;
    assert_same(&packets, &read_back(dir)?.0);
    let mut bytes = fs::read(&segments[1])?;
    bytes[2] ^= 1;
    fs::write(&segments[1], bytes)?;
    assert!(preview(dir, &p).is_err());
    assert!(read_back(dir).is_err());
    Ok(())
}

#[test]
fn injected_storage_failure_during_write_flush_or_replace_keeps_previous_data() -> Result<()> {
    let progress = Progress::default();
    for stage in ["write", "sync", "replace"] {
        for manifest in [false, true] {
            let d = tempdir()?;
            let path = d.path().join("save.wchs");
            let packets = samples();
            let context = json!({});
            let manual = |n: usize| save(&path, true, &context, packets[..n].iter(), &progress);
            let recovery = |from: usize, to: usize| {
                checkpoint(
                    d.path(),
                    from,
                    10000,
                    &context,
                    packets[from..to].iter(),
                    &progress,
                )
            };
            manual(1)?;
            recovery(0, 1)?;
            let current = d.path().join("CURRENT");
            let old = fs::read(&path)?;
            let previous = fs::read(&current)?;
            writer::FAIL_AT.set(Some((stage, manifest)));
            if !manifest {
                assert!(space_error(&manual(3).unwrap_err()));
            }
            assert!(space_error(&recovery(1, 3).unwrap_err()));
            writer::FAIL_AT.set(None);
            assert_eq!(fs::read(&path)?, old);
            assert_eq!(fs::read(&current)?, previous);
            assert_same(&packets[..1], &read_back(&path)?.0);
            assert_same(&packets[..1], &read_back(d.path())?.0);
            recovery(1, 3)?;
            manual(3)?;
            assert_same(&packets, &read_back(&path)?.0);
            assert_same(&packets, &read_back(d.path())?.0);
        }
    }
    Ok(())
}

#[test]
fn cancel_active_import_save_load_and_recovery() -> Result<()> {
    let d = tempdir()?;
    let dir = d.path();
    let path = dir.join("session.wchs");
    let source = dir.join("source.pcap");
    let packets = vec![samples()[0].clone(); 8192];
    crate::export(&source, &packets)?;
    let import_task = Progress::default();
    let mut loaded = 0;
    assert!(
        import(&source, &import_task, |_| {
            loaded += 1;
            if loaded == 500 {
                import_task.cancel();
            }
        })
        .is_err()
    );
    assert!((500..=756).contains(&loaded));
    assert!(import_task.percent() < 100);
    let save_task = Progress::default();
    let context = json!({});
    save(&path, false, &context, packets.iter(), &save_task)?;
    let old = fs::read(&path)?;
    let cancel = packets.iter().enumerate().map(|(i, p)| {
        if i == 500 {
            save_task.cancel();
        }
        p
    });
    assert!(save(&path, true, &context, cancel, &save_task).is_err());
    assert_eq!(fs::read(&path)?, old);
    let task = Progress::default();
    checkpoint(dir, 0, u64::MAX, &context, packets.iter(), &task)?;
    for file in [path.as_path(), dir] {
        let p = Progress::default();
        let reader = open(file)?;
        let mut count = 0;
        assert!(
            reader
                .read(&p, |_| {
                    count += 1;
                    if count == 500 {
                        p.cancel();
                    }
                })
                .is_err()
        );
        assert!((500..=756).contains(&count));
        assert!(p.percent() < 100);
    }
    let file = dir.join("CURRENT");
    let old = fs::read(&file)?;
    task.cancel();
    assert!(checkpoint(dir, 8192, u64::MAX, &context, [].into_iter(), &task).is_err());
    assert_eq!(fs::read(file)?, old);
    Ok(())
}

fn repair_footer(bytes: &mut [u8]) {
    let (content, tail) = bytes.split_at_mut(bytes.len() - 32);
    tail.copy_from_slice(&Sha256::digest(content));
}

#[test]
fn damaged_or_hostile_lengths_ids_and_segment_references() -> Result<()> {
    let d = tempdir()?;
    let file = d.path().join("test.wchs");
    let p = Progress::default();
    let packets = samples();
    save(&file, false, &json!({}), packets.iter(), &p)?;
    let original = fs::read(&file)?;
    let start = 16 + u32::from_le_bytes(original[12..16].try_into()?) as usize;
    for (i, byte) in [
        (0, 0),
        (8, 2),
        (15, 0xff),
        (start, 1),
        (start + 15, 0xff),
        (start + 16, 4),
        (start + 24, 8),
    ] {
        let mut bytes = original.clone();
        bytes[i] = byte;
        repair_footer(&mut bytes);
        fs::write(&file, bytes)?;
        assert!(read_back(&file).is_err());
    }
    for len in [0, 8, 15, start, start + 16, original.len() - 1] {
        fs::write(&file, &original[..len])?;
        assert!(read_back(&file).is_err());
    }
    let mut changed = original.clone();
    changed[start + 4] ^= 1;
    fs::write(&file, changed)?;
    assert!(read_back(&file).is_err());
    let mut trailing = original;
    trailing.push(0);
    repair_footer(&mut trailing);
    fs::write(&file, trailing)?;
    assert!(read_back(&file).is_err());
    checkpoint(d.path(), 0, u64::MAX, &json!({}), packets.iter(), &p)?;
    let current = d.path().join("CURRENT");
    let mut bytes = fs::read(&current)?;
    let marker = br#""digest":""#;
    let offset = bytes
        .windows(marker.len())
        .position(|w| w == marker)
        .unwrap()
        + marker.len();
    bytes[offset..offset + 3].copy_from_slice(b"../");
    repair_footer(&mut bytes);
    fs::write(current, bytes)?;
    assert!(open(d.path()).is_err());
    Ok(())
}

#[cfg(windows)]
#[test]
fn windows_read_only_directory_locked_target_and_long_unicode_path() -> Result<()> {
    use std::os::windows::{fs::OpenOptionsExt, process::CommandExt};
    let d = tempdir()?;
    let nested = d
        .path()
        .join("会话 文件夹".repeat(18))
        .join("长 路径".repeat(32));
    fs::create_dir_all(&nested)?;
    let file = nested.join("包.wchs");
    assert!(file.as_os_str().len() > 260);
    let p = Progress::default();
    let packets = samples();
    let save_to = |file: &Path, n: usize, replace: bool| {
        save(file, replace, &json!({}), packets[..n].iter(), &p)
    };
    save_to(&file, 1, false)?;
    assert_same(&packets[..1], &read_back(&file)?.0);
    let old = fs::read(&file)?;
    assert!(save_to(&file, 3, false).is_err());
    let held = File::options().read(true).share_mode(0).open(&file)?;
    assert!(save_to(&file, 3, true).is_err());
    drop(held);
    assert_eq!(fs::read(&file)?, old);
    save_to(&file, 3, true)?;
    assert_same(&packets, &read_back(&file)?.0);

    // Deny FILE_ADD_FILE only inside this fixture. Windows ignores the
    // read-only attribute on a directory, so use an actual temporary DACL.
    let restricted = d.path().join("restricted");
    fs::create_dir(&restricted)?;
    let destination = restricted.join("test.wchs");
    save_to(&destination, 1, false)?;
    let old = fs::read(&destination)?;
    let acl = |switch: &str, mask: &str| {
        std::process::Command::new("icacls.exe")
            .arg(&restricted)
            .args([switch, mask])
            .creation_flags(0x08000000)
            .output()
    };
    ensure!(
        acl("/deny", "*S-1-1-0:(WD)")?.status.success(),
        "temporary ACL setup"
    );
    let result = save_to(&destination, 3, true);
    ensure!(
        acl("/remove:d", "*S-1-1-0")?.status.success(),
        "temporary ACL restore"
    );
    assert_eq!(
        result
            .unwrap_err()
            .downcast_ref::<io::Error>()
            .unwrap()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(fs::read(&destination)?, old);
    save_to(&destination, 3, true)?;
    Ok(())
}

#[test]
#[ignore = "requires WCH_EXAMPLES"]
fn official_session_recovery_without_source_and_separate_pcap_export() -> Result<()> {
    let d = tempdir()?;
    let p = Progress::default();
    for (name, count, radio, missing) in [("Connect", 2574, 245, 22), ("Pair", 4548, 472, 55)] {
        let example = PathBuf::from(std::env::var_os("WCH_EXAMPLES").unwrap())
            .join(format!("BLE_{name}.blemn"));
        let dir = d.path().join(name);
        let mut packets = Vec::new();
        let before = import(&example, &p, |packet| packets.push(packet))?;
        assert_eq!(packets.len(), count);
        assert_eq!(before, fingerprint(&example, &p)?);
        assert!(packets.iter().all(|p| p.crc_failed().is_none()));
        let context = json!({"source":"offline"});
        checkpoint(&dir, 0, u64::MAX, &context, packets[..100].iter(), &p)?;
        checkpoint(&dir, 100, u64::MAX, &context, packets[100..].iter(), &p)?;
        let copy = read_back(&dir)?.0;
        assert_same(&packets, &copy);
        let path = dir.join("manual.wchs");
        save(&path, false, &context, copy.iter(), &p)?;
        let restored = read_back(&path)?.0;
        assert_same(&packets, &restored);
        let pcap = dir.join("export.pcap");
        let written = crate::export(&pcap, &restored)?;
        assert_eq!(written, count - radio - missing);
        let exported = crate::load(&pcap)?;
        assert_eq!(exported.len(), written);
        assert!(exported.iter().all(|p| p.crc_failed().is_none()));
        assert_eq!(before, fingerprint(&example, &p)?);
    }
    Ok(())
}

#[test]
fn checked_replacement_detects_an_edit_during_encoding() -> Result<()> {
    let dir = tempdir()?;
    let file = dir.path().join("analysis.wchs");
    let p = Progress::default();
    let packets = samples();
    let context = json!({});
    let (_, first) = save(&file, false, &context, packets[..1].iter(), &p)?;
    let (_, second) = replace(&file, &first, &context, packets[..2].iter(), &p)?;
    assert_ne!(first, second);
    assert_same(&packets[..2], &read_back(&file)?.0);
    let concurrent = packets.iter().enumerate().map(|(i, v)| {
        if i == 2 {
            fs::write(&file, b"concurrent edit").unwrap();
        }
        v
    });
    let error = replace(&file, &second, &context, concurrent, &p).unwrap_err();
    assert_eq!(
        error.downcast_ref::<io::Error>().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(&fs::read(&file)?, b"concurrent edit");
    Ok(())
}

#[test]
fn checkpoint_does_not_replace_a_manifest_changed_during_encoding() -> Result<()> {
    let d = tempdir()?;
    let dir = d.path();
    let current = dir.join("CURRENT");
    let packets = samples();
    let p = Progress::default();
    let context = json!({"revision": 1});
    checkpoint(dir, 0, u64::MAX, &context, packets[..1].iter(), &p)?;
    let original = fs::read(&current)?;
    let mut external = original.clone();
    let marker = br#""revision":1"#;
    let pos = external
        .windows(marker.len())
        .position(|w| w == marker)
        .unwrap();
    external[pos + marker.len() - 1] = b'2';
    repair_footer(&mut external);
    let concurrent = packets[1..].iter().enumerate().map(|(i, packet)| {
        if i == 0 {
            fs::write(&current, &external).unwrap();
        }
        packet
    });
    assert!(checkpoint(dir, 1, u64::MAX, &context, concurrent, &p).is_err());
    assert_eq!(fs::read(&current)?, external);
    assert_eq!(open(dir)?.context["revision"], 2);
    assert_same(&packets[..1], &read_back(dir)?.0);
    fs::write(&current, original)?;
    checkpoint(dir, 1, u64::MAX, &context, packets[1..].iter(), &p)?;
    assert_same(&packets, &read_back(dir)?.0);
    Ok(())
}

#[test]
fn retry_can_reuse_an_orphan_with_only_one_manifest_of_free_budget() -> Result<()> {
    let d = tempdir()?;
    let dir = d.path();
    let p = Progress::default();
    let packets = samples();
    let context = json!({});
    let current = dir.join("CURRENT");
    checkpoint(dir, 0, u64::MAX, &context, packets[..1].iter(), &p)?;
    let first = fs::read(&current)?;
    let append = |free| checkpoint(dir, 1, free, &context, packets[1..].iter(), &p);
    append(u64::MAX)?;
    let manifest_size = current.metadata()?.len();
    // A crash after publishing the second segment leaves the previous CURRENT.
    fs::write(&current, &first)?;
    assert_same(&packets[..1], &read_back(dir)?.0);
    assert!(space_error(&append(manifest_size - 1).unwrap_err()));
    assert_eq!(fs::read(&current)?, first);
    append(manifest_size)?;
    assert_same(&packets, &read_back(dir)?.0);
    assert_eq!(fs::read_dir(dir)?.count(), 3);
    Ok(())
}

#[test]
fn preview_rejects_disordered_and_repeated_segments_with_valid_digests() -> Result<()> {
    let d = tempdir()?;
    let dir = d.path();
    let p = Progress::default();
    let packets = samples();
    let current = dir.join("CURRENT");
    for (id, packet) in packets.iter().enumerate() {
        checkpoint(dir, id, u64::MAX, &json!({}), std::iter::once(packet), &p)?;
    }
    assert_eq!(preview(dir, &p)?.count, 3);
    let original = fs::read(&current)?;
    let data: Value = serde_json::from_slice(&original[16..original.len() - 32])?;
    for repeat in [false, true] {
        let mut reordered = data.clone();
        let segments = reordered["segments"].as_array_mut().unwrap();
        if repeat {
            segments[2] = segments[1].clone();
        } else {
            segments.swap(1, 2);
        }
        let mut bytes = original.clone();
        let payload = serde_json::to_vec(&reordered)?;
        bytes[16..16 + payload.len()].copy_from_slice(&payload);
        repair_footer(&mut bytes);
        fs::write(&current, bytes)?;
        assert!(read_back(dir).is_err());
        assert!(preview(dir, &p).is_err());
    }
    Ok(())
}

#[test]
fn checkpoint_does_not_extend_a_copy_with_a_missing_or_truncated_prefix() -> Result<()> {
    let d = tempdir()?;
    let dir = d.path();
    let p = Progress::default();
    let packets = samples();
    let context = json!({});
    let (_, first) = checkpoint_checked(dir, 0, None, u64::MAX, &context, packets[..1].iter(), &p)?;
    let current = dir.join("CURRENT");
    let old = fs::read(&current)?;
    let segment = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|path| path.extension().is_some_and(|s| s == "seg"))
        .unwrap();
    let moved = dir.join("moved.seg");
    let append = || {
        checkpoint_checked(
            dir,
            1,
            Some(&first),
            u64::MAX,
            &context,
            packets[1..].iter(),
            &p,
        )
    };
    fs::rename(&segment, &moved)?;
    assert!(append().is_err());
    assert_eq!(fs::read(&current)?, old);
    fs::write(&segment, b"cut")?;
    assert!(append().is_err());
    assert_eq!(fs::read(&current)?, old);
    fs::copy(moved, segment)?;
    let (_, second) = append()?;
    assert_eq!(second, fingerprint(&current, &p)?);
    assert_same(&packets, &read_back(dir)?.0);
    Ok(())
}

#[test]
fn very_long_malformed_record_round_trips_up_to_the_body_limit() -> Result<()> {
    let d = tempdir()?;
    let path = d.path().join("malformed.wchs");
    let progress = Progress::default();
    let mut packet = Packet::new(1, 37, -80, ADV, &vec![0xAB; MAX_RECORD - 9], None);
    assert_eq!(packet.error, Some("length"));
    let save_one =
        |packet: &Packet| save(&path, true, &json!({}), std::iter::once(packet), &progress);
    let (_, hash) = save_one(&packet)?;
    let (packets, _) = read_back(&path)?;
    assert_eq!(packets[0].error, Some("length"));
    let view = packets[0].inspect();
    assert_eq!(view.bytes, packet.pdu);
    assert_eq!(
        view.fields[view.field_at(view.bytes.len() - 1).unwrap()].label,
        "Payload"
    );
    packet.pdu.push(0);
    assert!(save_one(&packet).is_err());
    assert_eq!(fingerprint(&path, &progress)?, hash);
    Ok(())
}
