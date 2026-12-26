//! Opt-in, hardware-free queue and session checks for unattended runners.
use super::{BATCH_LIMIT, Event, QUEUE_CAPACITY, Session, forward_packet};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use wch_ble_core::{ADV, Packet};

fn sample(id: usize) -> Packet {
    Packet::new(
        id as u64 * 10_000,
        37 + (id % 3) as u8,
        -30 - (id % 60) as i8,
        ADV,
        &[0, 6, (id / 3 % 12) as u8, 0, 0, 0, 0, 0],
        None,
    )
}

#[test]
fn queue_numbers_identical_observations_and_preserves_the_unfiltered_prefix() {
    let (tx, rx) = mpsc::sync_channel(5);
    let stop = AtomicBool::new(false);
    let mut sent = 0;
    for id in [1, 1, 0, 2, 3] {
        let accepted = forward_packet(&tx, &stop, &mut sent, 4, sample(id));
        assert_eq!(accepted, id != 3);
    }
    assert_eq!(sent, 4);
    let mut session = Session::with_query("CH=39".into());
    session.pause();
    for (i, event) in rx.try_iter().enumerate() {
        let Event::Data(number, packet) = event else {
            panic!("unexpected event");
        };
        session.push(packet);
        assert_eq!(number, i + 1);
        assert_eq!(number, session.packets.len());
        assert_eq!(session.packets[i].us, [10_000, 10_000, 0, 20_000][i]);
    }
    assert_eq!(session.counts, [1, 2, 1]);
    assert!(session.rows().is_empty());
    session.resume();
    assert_eq!(session.rows(), [3]);
    session.refilter(String::new());
    assert_eq!(session.rows(), [0, 1, 2, 3]);
}

#[test]
fn stop_at_limit_ignores_driver_tail_and_dropped_receiver_requests_stop() {
    let (tx, rx) = mpsc::sync_channel(2);
    let stop = AtomicBool::new(false);
    let mut count = 0;
    for id in 0..3 {
        assert_eq!(
            forward_packet(&tx, &stop, &mut count, 2, sample(id)),
            id < 2
        );
        assert_eq!(stop.load(Ordering::Relaxed), id >= 1);
    }
    assert_eq!((count, rx.try_iter().count()), (2, 2));
    drop(rx);
    stop.store(false, Ordering::Relaxed);
    assert!(!forward_packet(&tx, &stop, &mut count, 10, sample(3)));
    assert_eq!(count, 2);
    assert!(stop.load(Ordering::Relaxed));
}

fn replay(duration: Option<Duration>) {
    let limit = 500_000;
    let (tx, rx) = mpsc::sync_channel(QUEUE_CAPACITY);
    let started = Instant::now();
    let producer = thread::spawn(move || {
        let stop = AtomicBool::new(false);
        let mut count = 0;
        let mut blocked = 0;
        while !stop.load(Ordering::Relaxed) {
            if let Some(end) = duration {
                let due = Duration::from_millis(count as u64 * 10);
                thread::sleep(due.min(end).saturating_sub(started.elapsed()));
                if due >= end {
                    break;
                }
            }
            let packet = sample(count);
            let before = Instant::now();
            forward_packet(&tx, &stop, &mut count, limit, packet);
            blocked += usize::from(before.elapsed() >= Duration::from_millis(1));
        }
        (count, stop.into_inner(), blocked, Instant::now())
    });

    let mut session = Session::default();
    let mut next = Duration::from_secs(30);
    let mut largest = 0;
    'drain: loop {
        thread::sleep(Duration::from_millis(90));
        for n in 1..=BATCH_LIMIT {
            let p = match rx.try_recv() {
                Ok(Event::Data(number, p)) => {
                    assert_eq!(number, session.packets.len() + 1);
                    p
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => break 'drain,
                _ => panic!("unexpected event"),
            };
            assert_eq!(p.us, session.packets.len() as u64 * 10_000);
            session.push(p);
            largest = largest.max(n);
        }
        if started.elapsed() >= next {
            println!(
                "elapsed={:?} packets={} largest_batch={largest}",
                started.elapsed(),
                session.packets.len()
            );
            next += Duration::from_secs(30);
        }
    }
    let (sent, stopped, blocked, end) = producer.join().unwrap();
    println!(
        "elapsed={:?} packets={sent} limit_stop={stopped} sends_over_1ms={blocked} drain={:?}",
        started.elapsed(),
        end.elapsed()
    );
    assert_eq!(stopped, duration.is_none());
    assert_eq!(sent, if duration.is_some() { 360_000 } else { limit });
    assert!(started.elapsed() >= duration.unwrap_or_default());
    assert_eq!(session.packets.len(), sent);
    assert_eq!(session.errors, 0);
    assert_eq!(session.devices.devices.len(), 12);
    assert!(session.rows().iter().copied().eq(0..sent));
    for id in 0..sent {
        assert_eq!(session.packets[id].us, id as u64 * 10_000);
    }
}

#[test]
#[ignore = "one real hour of synthetic packets at 100 Hz"]
fn soak_one_hour() {
    replay(Some(Duration::from_secs(3600)));
}

#[test]
#[ignore = "saturate the live queue and drain 500k packets"]
fn soak_packet_limit() {
    replay(None);
}
