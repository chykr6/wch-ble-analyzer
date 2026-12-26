//! Worker wall times, separate from the existing in-process model benchmarks.
use super::*;
use crate::{
    app::files::{self, ContextData, Snapshot},
    settings::Recovery,
    state::workspace::ViewState,
};
use std::thread;
use wch_ble_core::session::Progress;

fn measure<T: Send + 'static>(label: &str, work: impl FnOnce() -> T + Send + 'static) -> T {
    let start = Instant::now();
    let output = thread::spawn(work).join().unwrap();
    println!("{label}: {:?}", start.elapsed());
    output
}
fn snapshot(s: &Session) -> Snapshot {
    Snapshot {
        packets: s.packets.clone(),
        context: ContextData {
            source: Some("lab.pcap".into()),
            view: ViewState::from_session(s),
        },
    }
}
fn bench(count: usize) {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("lab.pcap");
    fixture(&input, &tmp.path().join("cycle.pcap"), count);
    let read = |path: std::path::PathBuf, recovery: bool| {
        files::read(path, String::new(), recovery, None, &Progress::default())
            .unwrap()
            .session
    };
    let mut s = measure("import + SHA256", move || read(input, false));
    s.refilter("CH=37 PDU=ADV_IND".into());
    s.step(1);
    s.toggle_bookmark();
    s.toggle_reference();
    let output = tmp.path().join("snapshot.wchs");
    let file = output.clone();
    let snap = snapshot(&s);
    measure("manual", move || {
        snap.save(&file, None, &Progress::default()).unwrap()
    });
    println!("file: {} bytes", output.metadata().unwrap().len());
    let file = output.clone();
    let reopened = measure("reopen", move || read(file, false));
    assert_eq!(reopened.rows(), s.rows());
    assert_eq!(reopened.selected, Some(3));
    drop(reopened);

    let config = Recovery {
        enabled: true,
        directory: Some(tmp.path().join("copies")),
        ..Default::default()
    };
    let write = move |snap: Snapshot, lease, start| {
        let context = serde_json::to_value(&snap.context).unwrap();
        snap.checkpoint(&config, lease, start, &Progress::default(), &context)
            .unwrap()
    };
    let snap = snapshot(&s);
    let append = write.clone();
    let (lease, bytes) = measure("first copy", move || write(snap, None, 0));
    println!("first: {bytes} bytes");
    for i in 0..2048 {
        let mut p = s.packets[i].as_ref().clone();
        p.us = (count + i) as u64 * 1000;
        s.push(p);
    }
    let snap = snapshot(&s);
    let (lease, bytes) = measure("increment +2048", move || append(snap, Some(lease), count));
    println!("increment: {bytes} bytes");
    assert!(bytes < 150_000);
    let directory = lease.path.clone();
    drop(lease);
    let recovered = measure("recover", move || read(directory, true));
    assert_eq!(recovered.packets.len(), count + 2048);
    assert_eq!(recovered.rows(), s.rows());
    for i in 0..count + 2048 {
        assert_eq!(recovered.packets[i].us, i as u64 * 1000)
    }
    drop(recovered);
    let progress = Progress::default();
    let flag = progress.clone();
    let job = thread::spawn(move || files::read(output, String::new(), false, None, &flag));
    while progress.percent() < 10 && !job.is_finished() {
        thread::yield_now()
    }
    let time = Instant::now();
    progress.cancel();
    assert!(job.join().unwrap().is_err());
    println!("cancellation incl. staging drop: {:?}", time.elapsed());
}
#[test]
#[ignore = "session worker benchmark"]
fn session_100k() {
    bench(100000)
}
#[test]
#[ignore = "session worker benchmark"]
fn session_500k() {
    bench(500000)
}
