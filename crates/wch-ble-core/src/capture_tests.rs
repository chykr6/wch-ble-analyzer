use super::*;
use std::{cell::RefCell, collections::VecDeque, rc::Rc};

#[derive(Default)]
struct Wire {
    input: VecDeque<Result<Vec<u8>>>,
    commands: Vec<Vec<u8>>,
    closed: bool,
}
struct Fake(Rc<RefCell<Wire>>);
impl UsbTransport for Fake {
    fn read(&mut self) -> Result<Vec<u8>> {
        self.0
            .borrow_mut()
            .input
            .pop_front()
            .expect("unexpected read")
    }
    fn write(&mut self, b: &[u8]) -> Result<()> {
        self.0.borrow_mut().commands.push(b.to_vec());
        Ok(())
    }
}
impl Drop for Fake {
    fn drop(&mut self) {
        self.0.borrow_mut().closed = true;
    }
}
fn radio(parts: impl IntoIterator<Item = Vec<u8>>) -> (Radio, Rc<RefCell<Wire>>) {
    let wire = Rc::new(RefCell::new(Wire {
        input: parts.into_iter().map(Ok).collect(),
        ..Wire::default()
    }));
    (Radio::new(Box::new(Fake(wire.clone())), 37, None), wire)
}

fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut b = vec![0x55, kind];
    b.extend((body.len() as u16).to_le_bytes());
    b.extend(body);
    b
}

fn adv(ch: u8, tick: u32, status: u8) -> Vec<u8> {
    let mut body = tick.to_le_bytes().to_vec();
    body.extend([ch, status, 0, 0, 200, 0, 2, 6, 1, 2, 3, 4, 5, 6]);
    frame(0x10, &body)
}

#[test]
fn advertising_does_not_arm_wildcard_connection_tracking() {
    let (mut r, wire) = radio([]);
    r.switch(true).unwrap();
    r.switch(false).unwrap();
    let w = wire.borrow();
    assert_eq!(w.commands.len(), 4);
    for (i, pair) in w.commands.as_chunks::<2>().0.iter().enumerate() {
        let cfg = &pair[0];
        assert_eq!(&cfg[..4], &[0xaa, 0x81, 25, 0]);
        assert_eq!(&cfg[4..6], if i == 0 { &[255, 1] } else { &[1, 0] });
        assert_eq!(&cfg[6..9], &[37, 0, 0]);
        assert_eq!(&cfg[9..15], &[0xab; 6]);
        assert_eq!(&cfg[15..23], &[214, 190, 137, 142, 85, 85, 85, 16]);
        assert_eq!(&cfg[23..], &[0x97; 6]);
        assert_eq!(pair[1], [0xaa, 0xa1, 0, 0]);
    }
}

#[test]
fn other_channels_do_not_advance_the_clock_or_enter_the_stream() {
    let data = [
        adv(37, 100, 0),
        adv(12, 50, 0),
        adv(39, 60, 0),
        adv(37, 200, 0),
    ]
    .concat();
    let (mut r, _) = radio([data]);
    let mut p = vec![];
    r.drain(&mut |x| p.push(x)).unwrap();
    assert_eq!(p.len(), 2);
    assert_eq!(p[1].us - p[0].us, 100);
}

#[test]
fn short_or_wrong_channel_state_cannot_confirm_stop() {
    let mut wrong_status = echo(37, false);
    wrong_status[4] = 0;
    let bad = [
        frame(1, &[51, 0]),
        frame(1, &[51, 0, 38]),
        frame(1, &[0; 25]),
        echo(38, false),
        wrong_status,
    ]
    .concat();
    let (mut r, _) = radio([bad]);
    assert!(!r.drain(&mut |_| panic!()).unwrap());
}

#[test]
fn all_split_points_keep_unknown_types_and_empty_reads_out_of_advertising() {
    let data = [
        adv(37, 1, 0),
        frame(0x20, &[0x55; 9]),
        frame(0x10, &[0; 11]),
        frame(0xaa, &[0x55, 0x10, 0, 0]),
        adv(37, 2, 1),
        adv(37, 9, 0),
    ]
    .concat();
    for n in 0..=data.len() {
        let (mut r, _) = radio([data[..n].to_vec(), vec![], data[n..].to_vec()]);
        let mut p = vec![];
        for _ in 0..3 {
            assert!(!r.drain(&mut |x| p.push(x)).unwrap());
        }
        assert!(r.buf.is_empty());
        assert_eq!(p.len(), 3);
        assert_eq!(p[1].error, Some("radio"));
        assert_eq!(p[2].us - p[0].us, 8);
    }
}

#[test]
fn corrupt_headers_and_read_failures_stay_visible() {
    for b in [vec![0, 16, 1, 0], vec![85, 16, 255, 255]] {
        let (mut r, _) = radio([b]);
        assert!(r.drain(&mut |_| panic!()).is_err());
    }
    let (mut r, wire) = radio([]);
    wire.borrow_mut()
        .input
        .push_back(Err(anyhow::anyhow!("disconnected")));
    assert!(r.drain(&mut |_| panic!()).is_err());
}

fn echo(ch: u8, on: bool) -> Vec<u8> {
    let mut body = [0; 25];
    body[..3].copy_from_slice(&[if on { 0xbb } else { 0x33 }, on as u8, ch]);
    body[11..18].copy_from_slice(&[214, 190, 137, 142, 85, 85, 85]);
    if on {
        body[5..11].fill(0xab);
        body[18] = 16;
        body[19..25].fill(0x97);
    }
    frame(1, &body)
}

#[test]
fn stale_wildcard_and_partial_echoes_do_not_authorize_a_capture() {
    let mut start = echo(37, true);
    assert_eq!(echo_mode(37, &start), Some(1));
    let mut stale = start.clone();
    stale[4] = 0x33;
    assert_eq!(echo_mode(37, &stale), None);
    stale[4] = 0xbb;
    stale[22] = 0;
    assert_eq!(echo_mode(37, &stale), None);
    assert_eq!(echo_mode(38, &start), None);
    for n in 0..start.len() {
        assert_eq!(echo_mode(37, &start[..n]), None);
    }
    start[9..15].fill(0);
    assert_eq!(echo_mode(37, &start), None);
    start[23..29].fill(0);
    assert_eq!(echo_mode(37, &start), None);
}

#[test]
fn partial_open_closes_first_handle_without_starting_it() {
    let wire = Rc::new(RefCell::new(Wire::default()));
    let devs = (37..=39)
        .map(|channel| Device {
            path: String::new(),
            service: String::new(),
            backend: "test",
            channel,
        })
        .collect();
    let result = open_radios(devs, &[], None, |d| {
        ensure!(d.channel == 37, "busy");
        Ok(Box::new(Fake(wire.clone())))
    });
    assert!(result.is_err());
    assert!(wire.borrow().closed);
    assert!(wire.borrow().commands.is_empty());
}

#[test]
fn ready_requires_each_ack_but_no_advertising() {
    let (a, wire) = radio([
        adv(37, 99, 0),
        vec![],
        [adv(37, 100, 0), echo(37, true), adv(37, 101, 0)].concat(),
        vec![],
        vec![],
        adv(37, 102, 0),
        [adv(37, 103, 0), echo(37, false)].concat(),
    ]);
    let start = echo(38, true);
    let stop = echo(38, false);
    let (mut b, second) = radio([
        vec![],
        echo(37, true),
        vec![],
        start[..4].to_vec(),
        start[4..].to_vec(),
        stop[..9].to_vec(),
        stop[9..].to_vec(),
    ]);
    b.ch = 38;
    let ready = std::cell::Cell::new(false);
    let done = AtomicBool::new(false);
    let mut packets = vec![];
    run_radios(
        vec![a, b],
        Duration::from_secs(1),
        &done,
        None,
        || {
            assert_eq!(second.borrow().input.len(), 2);
            ready.set(true);
            done.store(true, Ordering::Relaxed);
        },
        |p| {
            assert!(ready.get());
            packets.push(p);
        },
    )
    .unwrap();
    assert!(ready.get());
    assert_eq!(packets.len(), 4);
    assert_eq!(packets[1].us - packets[0].us, 1);
    assert_eq!(packets[2].us - packets[1].us, 1);
    assert_eq!(packets[3].us - packets[2].us, 1);
    for w in [wire, second] {
        let w = w.borrow();
        assert!(w.closed && w.input.is_empty());
        assert_eq!(w.commands.len(), 4);
    }
}

#[test]
fn failed_start_discards_staged_prefix_and_stops_every_started_lane() {
    let (a, wire) = radio([
        vec![],
        [echo(37, true), adv(37, 10, 0)].concat(),
        echo(37, false),
    ]);
    let (mut b, second) = radio([vec![], echo(38, false)]);
    b.ch = 38;
    second
        .borrow_mut()
        .input
        .insert(1, Err(anyhow::anyhow!("startup read failed")));
    let e = run_radios(
        vec![a, b],
        Duration::from_secs(1),
        &false.into(),
        None,
        || panic!(),
        |_| panic!(),
    )
    .unwrap_err();
    assert!(e.to_string().contains("startup read failed"));
    for w in [wire, second] {
        assert!(w.borrow().closed);
        assert!(w.borrow().input.is_empty());
    }
}

#[test]
fn cancelled_before_start_never_writes_or_signals_ready() {
    let (r, w) = radio([]);
    run_radios(
        vec![r],
        Duration::from_secs(1),
        &true.into(),
        None,
        || panic!(),
        |_| panic!(),
    )
    .unwrap();
    assert!(w.borrow().closed && w.borrow().commands.is_empty());
}

#[test]
fn failed_stop_is_reported_and_does_not_skip_the_next_radio() {
    let (a, wire) = radio([vec![], echo(37, true)]);
    wire.borrow_mut()
        .input
        .push_back(Err(anyhow::anyhow!("failed stop")));
    let (mut b, second) = radio([vec![], echo(38, true), echo(38, false)]);
    b.ch = 38;
    let stop = AtomicBool::new(false);
    let err = run_radios(
        vec![a, b],
        Duration::from_secs(1),
        &stop,
        None,
        || stop.store(true, Ordering::Relaxed),
        |_| panic!(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("failed stop"));
    assert!(second.borrow().input.is_empty());
    assert!(wire.borrow().closed && second.borrow().closed);
}

#[test]
fn perpetual_history_cannot_arm_a_new_session() {
    let (a, w) = radio(std::iter::repeat_n(echo(37, true), 16));
    let e = run_radios(
        vec![a],
        Duration::ZERO,
        &false.into(),
        None,
        || panic!(),
        |_| panic!(),
    )
    .unwrap_err();
    assert!(e.to_string().contains("pending data"));
    assert!(w.borrow().closed && w.borrow().commands.is_empty());
}

#[test]
fn missing_stop_ack_retries_only_stop_and_preserves_the_tail() {
    let (mut r, wire) = radio([adv(37, 11, 0), vec![], echo(38, false), vec![]]);
    r.switch(false).unwrap();
    let mut packets = vec![];
    let err = r
        .finish(Duration::ZERO, &mut |p| packets.push(p))
        .unwrap_err();
    assert!(err.to_string().contains("stop ack timeout"));
    assert_eq!(packets.len(), 1);
    let w = wire.borrow();
    assert_eq!(w.commands.len(), 8);
    assert!(
        w.commands
            .as_chunks::<2>()
            .0
            .iter()
            .all(|pair| pair[0][5] == 0)
    );
}

#[test]
fn cancellation_while_reading_the_start_ack_keeps_the_old_session() {
    use std::sync::Arc;
    struct CancelOnRead {
        reads: u8,
        stop: Arc<AtomicBool>,
    }
    impl UsbTransport for CancelOnRead {
        fn write(&mut self, _: &[u8]) -> Result<()> {
            Ok(())
        }
        fn read(&mut self) -> Result<Vec<u8>> {
            self.reads += 1;
            match self.reads {
                1 => Ok(vec![]),
                2 => {
                    self.stop.store(true, Ordering::Relaxed);
                    Ok([echo(37, true), adv(37, 1, 0)].concat())
                }
                3 => Ok(echo(37, false)),
                _ => panic!("unexpected read"),
            }
        }
    }
    let stop = Arc::new(AtomicBool::new(false));
    let io = CancelOnRead {
        reads: 0,
        stop: stop.clone(),
    };
    let r = Radio::new(Box::new(io), 37, None);
    run_radios(
        vec![r],
        Duration::from_secs(1),
        &stop,
        None,
        || panic!(),
        |_| panic!(),
    )
    .unwrap();
    assert!(stop.load(Ordering::Relaxed));
}

#[test]
fn bench_export_reconciles_split_early_packets_and_stop_tail() {
    let dir = tempfile::tempdir().unwrap();
    let (m, worker) = diagnostics::start_in(dir.path().to_owned(), true).unwrap();
    let vector = [
        2, 1, 4, 27, 33, 0x9d, 0xa7, 0x24, 0x33, 0x4c, 0x8b, 0x48, 0xa0, 0xa6, 0x23, 0x77, 0x19, 7,
        11, 0, 1, 0x78, 0x56, 0x34, 0x12, 1, 1, 0xfe, 0xff, 0xff, 0xff,
    ];
    let mut body = vec![200, 0, 0, 0, 37, 0, 0, 0, 200, 0, 2, 37, 1, 2, 3, 4, 5, 6];
    body.extend(vector);
    let early = frame(16, &body);
    let (mut r, _) = radio([
        vec![],
        early[..7].to_vec(),
        [early[7..].to_vec(), echo(37, true), adv(37, 201, 1)].concat(),
        [adv(37, 202, 0), echo(37, false), adv(37, 203, 0)].concat(),
    ]);
    r.monitor = Some(m.clone());
    let cancelled = AtomicBool::new(false);
    let mut n = 0;
    m.emit(Event::Limit(2));
    run_radios(
        vec![r],
        Duration::from_secs(1),
        &cancelled,
        Some(&m),
        || cancelled.store(true, Ordering::Relaxed),
        |p| {
            n += 1;
            let hash = diagnostics::signature(&p);
            m.emit(Event::Packet(37, p.error.is_none(), false, None, hash));
            m.emit(Event::Delivered(37, 1, (n <= 2).then_some(hash)));
            if n <= 2 {
                m.received(&p, n, n);
            }
        },
    )
    .unwrap();
    m.emit(Event::State("released"));
    m.display(diagnostics::View {
        counts: [2, 0, 0],
        stored: 2,
        rows: 2,
        query_empty: true,
        done: true,
        ..Default::default()
    });
    drop(m);
    worker.join().unwrap().unwrap();
    let file = std::fs::read_dir(dir.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let log = std::fs::read_to_string(file.with_extension("tsv")).unwrap();
    assert!(log.contains("\t37\t305419896\t1\t1\t4294967294\n"));
    assert!(log.ends_with("#end\t3\t0\n"));
    integrity::Log::read(&log).unwrap();
    let json = std::fs::read_to_string(file.with_extension("jsonl")).unwrap();
    assert!(!json.contains("305419896"));
    let s: serde_json::Value = serde_json::from_str(json.lines().last().unwrap()).unwrap();
    assert_eq!(s["complete"], true);
    assert_eq!(s["audit"]["verified"], true);
    assert_eq!(s["audit"]["before_ready"][0], 2);
    assert_eq!(s["audit"]["observations"][0], 1);
    assert_eq!(s["audit"]["over_limit"][0], 1);
    assert_eq!(s["lanes"][0]["window"]["after_stop"], 1);
}
