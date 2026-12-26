use std::time::{Duration, Instant};

const QUIET: Duration = Duration::from_secs(10);

// GPUI presentation visibility also covers hidden windows and virtual desktops.
#[cfg(windows)]
pub(super) fn minimized(window: &gpui_kit::Window) -> Option<bool> {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    #[link(name = "user32")]
    unsafe extern "system" {
        fn IsIconic(hwnd: *mut std::ffi::c_void) -> i32;
    }

    let handle = HasWindowHandle::window_handle(window).ok()?;
    let RawWindowHandle::Win32(win) = handle.as_raw() else {
        return None;
    };
    // SAFETY: The live window owns this HWND on this thread for the entire call.
    Some(unsafe { IsIconic(win.hwnd.get() as *mut _) } != 0)
}

#[cfg(not(windows))]
pub(super) fn minimized(_: &gpui_kit::Window) -> Option<bool> {
    None
}

/// Device enumeration does not establish that each selected channel is still
/// delivering frames. Use unfiltered receive counts, including during pause.
#[derive(Default)]
pub(crate) struct ChannelActivity {
    last: [Option<(usize, Instant)>; 3],
    pub(crate) quiet: [bool; 3],
}

impl ChannelActivity {
    pub(super) fn observe(
        &mut self,
        selected: Option<u8>,
        counts: [usize; 3],
        now: Instant,
    ) -> bool {
        let previous = self.quiet;
        for (i, count) in counts.into_iter().enumerate() {
            if !selected.is_some_and(|ch| ch == 0 || ch == 37 + i as u8) {
                self.last[i] = None;
                self.quiet[i] = false;
                continue;
            }
            let last = self.last[i].get_or_insert((count, now));
            if count != last.0 {
                *last = (count, now);
            }
            self.quiet[i] = now.duration_since(last.1) >= QUIET;
        }
        previous != self.quiet
    }

    pub(crate) fn warning(&self) -> Option<String> {
        if !self.quiet.contains(&true) {
            return None;
        }
        let channels = (0..3)
            .filter(|&i| self.quiet[i])
            .map(|i| (37 + i).to_string())
            .collect::<Vec<_>>()
            .join("/");
        Some(tr!(
            "silent_channels",
            channels = channels,
            seconds = QUIET.as_secs()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::session::Session;
    use wch_ble_core::{ADV, DeviceKey, Packet};

    fn advertisement(ch: u8, id: u8) -> Packet {
        Packet::new(0, ch, -50, ADV, &[2, 6, id, 0, 0, 0, 0, 0], None)
    }

    #[test]
    fn paused_filter_and_chart_projection_do_not_mask_channel_silence_or_recovery() {
        let mut session = Session::with_query("PDU=SCAN_RSP".into());
        let mut watch = ChannelActivity::default();
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        for ch in 37..=39 {
            session.push(advertisement(ch, 1));
        }
        assert!(session.rows().is_empty());
        session.pause();
        assert!(!watch.observe(Some(0), session.counts, start));

        session.push(advertisement(38, 1));
        session.push(Packet::new(0, 39, -75, ADV, &[], Some("radio")));
        assert!(!watch.observe(Some(0), session.counts, at(6)));
        assert!(!watch.observe(Some(0), session.counts, at(10) - Duration::from_millis(1)));
        assert!(watch.observe(Some(0), session.counts, at(10)));
        assert_eq!(watch.quiet, [true, false, false]);
        assert!(watch.warning().unwrap().contains("37"));

        session.project(vec![0], session.visible_len());
        session.push(Packet::new(0, 37, -75, ADV, &[], Some("radio")));
        session.push(advertisement(38, 1));
        assert!(watch.observe(Some(0), session.counts, at(11)));
        assert!(watch.warning().is_none());
        assert!(watch.observe(Some(0), session.counts, at(16)));
        assert_eq!(watch.quiet, [false, false, true]);
        session.push(advertisement(39, 1));
        assert!(watch.observe(Some(0), session.counts, at(17)));
        assert_eq!(watch.quiet, [false; 3]);
        assert_eq!(session.counts, [2, 3, 3]);
        assert_eq!((session.errors, session.pending()), (2, 5));
        assert_eq!(session.rows(), [0]);
        session.unproject();
        session.resume();
        assert!(session.rows().is_empty());
        session.refilter(String::new());
        assert_eq!(session.rows().len(), 8);
    }

    #[test]
    fn losing_one_advertiser_does_not_mean_the_selected_channel_is_quiet() {
        let mut session = Session::default();
        let target = advertisement(37, 1);
        let key = DeviceKey::from_packet(&target).unwrap();
        session.set_condition(Some(key.clone()));
        session.push(target);
        let mut watch = ChannelActivity::default();
        let start = Instant::now();
        assert!(!watch.observe(Some(37), session.counts, start));
        for second in [5, 10, 15] {
            session.push(advertisement(37, 2));
            assert!(!watch.observe(
                Some(37),
                session.counts,
                start + Duration::from_secs(second)
            ));
        }
        assert_eq!(session.devices.devices[&key].n, 1);
        assert_eq!(session.rows(), [0]);
        assert_eq!(session.counts, [4, 0, 0]);
        assert!(watch.observe(Some(37), session.counts, start + Duration::from_secs(25)));
        assert_eq!(watch.quiet, [true, false, false]);
        assert!(watch.observe(None, session.counts, start + Duration::from_secs(26)));
        assert!(watch.warning().is_none());
    }

    #[test]
    fn silence_is_per_active_radio_and_clears_on_new_traffic_or_stop() {
        let mut watch = ChannelActivity::default();
        let t = Instant::now();
        assert!(!watch.observe(Some(0), [4, 3, 2], t));
        assert!(!watch.observe(Some(0), [4, 5, 6], t + Duration::from_secs(9)));
        assert!(watch.observe(Some(0), [4, 6, 7], t + QUIET));
        assert_eq!(watch.quiet, [true, false, false]);
        assert!(watch.observe(Some(0), [5, 6, 7], t + QUIET));
        assert_eq!(watch.quiet, [false; 3]);
        assert!(!watch.observe(None, [5, 6, 7], t + QUIET * 2));
        assert!(!watch.observe(Some(39), [0; 3], t + QUIET * 3));
        assert!(watch.observe(Some(39), [0; 3], t + QUIET * 4));
        assert_eq!(watch.quiet, [false, false, true]);
        assert!(watch.observe(None, [0; 3], t + QUIET * 4));
        assert!(!watch.observe(None, [0; 3], t + QUIET * 5));
        assert!(watch.warning().is_none());
    }
}
