//! Exercise the same policy as the settings controls without running a helper or opening a URL.
use super::{
    CURRENT_VERSION, Instant, READ_INTERVAL, Request, Snapshot, Status, Updates, release_url,
    status_text,
};
use Request::{Check, Read, Set};

fn installed(status: Status) -> Snapshot {
    let mut s = Snapshot::default();
    s.installed = true;
    s.automatic = true;
    s.status = status;
    s
}

fn panel(s: Snapshot) -> Updates {
    Updates {
        latest: Some(s),
        ..Updates::default()
    }
}

#[test]
fn manual_checks_keep_portable_results_and_respect_both_switches() {
    let now = Instant::now();
    let mut view = Updates::default();
    assert!(!view.allows(Check));
    assert!(view.start(Read, now));
    assert!(view.finish(Read, Ok(Snapshot::default()), now));
    assert!(!view.automatic());
    assert!(!view.allows(Set(true)));
    assert!(view.start(Check, now));
    let mut result = Snapshot::default();
    result.status = Status::Available;
    result.checked_at = Some(1234);
    result.version = Some("1.2.3".into());
    assert!(view.finish(Check, Ok(result.clone()), now));
    assert!(!view.start(Read, now + READ_INTERVAL * 100));
    assert_eq!(view.latest, Some(result));
    assert_eq!(view.notes_url(), release_url("1.2.3"));

    for automatic in [true, false] {
        for env_disabled in [true, false] {
            let mut s = installed(Status::Current);
            s.automatic = automatic;
            s.env_disabled = env_disabled;
            let view = panel(s);
            assert_eq!(view.automatic(), automatic && !env_disabled);
            assert!(view.allows(Check));
            assert_eq!(view.allows(Set(!automatic)), !env_disabled);
            assert!(!view.allows(Set(automatic)));
        }
    }
}

#[test]
fn background_progress_blocks_duplicates_but_allows_opting_out() {
    let now = Instant::now();
    for status in [Status::Checking, Status::Downloading, Status::Waiting] {
        let mut view = panel(installed(status));
        assert!(!view.start(Check, now));
        assert!(view.start(Set(false), now));
        assert!(!view.start(Set(false), now));
        assert!(!view.start(Read, now));
        assert!(view.automatic());
        let mut off = installed(Status::Deferred);
        off.automatic = false;
        assert!(view.finish(Set(false), Ok(off), now));
        assert!(!view.automatic());
        assert!(view.allows(Check));
        assert!(view.start(Set(true), now));
        assert!(view.finish(Set(true), Ok(installed(Status::Deferred)), now));
        assert!(view.automatic());
    }
}

#[test]
fn unavailable_installation_recovers_on_the_next_local_refresh() {
    let now = Instant::now();
    let mut view = Updates::default();
    let mut unreadable = installed(Status::Failed);
    unreadable.install_unavailable = true;
    assert!(view.start(Read, now));
    assert!(view.finish(Read, Ok(unreadable.clone()), now));
    assert!(!view.automatic());
    for request in [Check, Set(false), Set(true), Read] {
        assert!(!view.start(request, now), "{request:?}");
    }
    let next = now + READ_INTERVAL;
    assert!(view.start(Read, next));
    assert!(!view.start(Read, next));
    assert!(
        !view.finish(Read, Ok(unreadable), next),
        "No redraw for unchanged state"
    );
    assert!(!view.start(Read, next));
    let retry = next + READ_INTERVAL;
    assert!(view.start(Read, retry));
    assert!(view.finish(Read, Ok(installed(Status::Current)), retry));
    assert!(view.automatic());
    assert!(view.allows(Check));
    assert!(view.allows(Set(false)));
}

#[test]
fn a_late_read_cannot_replace_a_command_or_its_release_link() {
    let now = Instant::now();
    let mut view = panel(installed(Status::Current));
    let current_url = release_url(CURRENT_VERSION);
    assert_eq!(view.notes_url(), current_url);
    assert!(view.start(Read, now));
    assert!(view.start(Check, now));
    assert!(!view.finish(Read, Ok(installed(Status::Failed)), now));
    assert_eq!(view.pending, Some(Check));
    assert!(!view.start(Check, now));
    let mut s = installed(Status::Downloading);
    s.version = Some("2.3.4".into());
    assert!(view.finish(Check, Ok(s), now));
    assert_eq!(view.notes_url(), release_url("2.3.4"));
    assert!(!view.finish(Read, Ok(installed(Status::Current)), now));
    assert_eq!(view.notes_version(), "2.3.4");
    let mut malformed = installed(Status::Available);
    malformed.version = Some("../bad".into());
    assert_eq!(panel(malformed).notes_url(), current_url);
}

#[test]
fn command_failures_preserve_the_previous_snapshot_and_allow_retry() {
    let now = Instant::now();
    let prior = installed(Status::Current);
    for request in [Check, Set(false)] {
        let mut view = panel(prior.clone());
        assert!(view.start(request, now));
        assert!(view.finish(request, Err("denied".into()), now));
        assert_eq!(view.error, Some(request));
        assert_eq!(view.latest.as_ref(), Some(&prior));
        assert!(view.start(request, now));
        assert_eq!(view.error, None);
    }
}

#[test]
fn each_update_outcome_has_distinct_visible_feedback() {
    let mut messages = std::collections::HashSet::new();
    for status in [
        Status::Never,
        Status::Checking,
        Status::Current,
        Status::Available,
        Status::Downloading,
        Status::Waiting,
        Status::Installed,
        Status::Offline,
        Status::RateLimited,
        Status::VerificationFailed,
        Status::DownloadFailed,
        Status::Failed,
        Status::Deferred,
    ] {
        let text = status_text(status);
        assert!(!text.is_empty() && !text.starts_with("update_"));
        assert!(messages.insert(text), "Duplicate message for {status:?}");
        let view = panel(installed(status));
        let busy = matches!(
            status,
            Status::Checking | Status::Downloading | Status::Waiting
        );
        assert_eq!(view.allows(Check), !busy, "{status:?}");
        assert!(view.allows(Read));
        assert!(view.allows(Set(false)));
    }
}
