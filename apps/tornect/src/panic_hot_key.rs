//! The panic key's second path on Windows, the system hot key (audit
//! premortem-windows-4): it may see the chord while a window that runs as
//! administrator is in front, where the keyboard hook may not, but it cannot
//! tell a key a remote viewer injected from one pressed at the computer. So
//! a hot key's report the hook did not also make ends every session and
//! nothing more (`tornect_platform::hotkey::Pairing`): it is never a press
//! of the panic key, never counts toward the second press that turns
//! unattended access off, and ends sessions as the indicator's Stop does
//! (`bye::USER`), not with the panic's reason, after which each unattended
//! session's grant suspends itself until a local Resume.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use tornect_platform::hotkey::Pressed;
use tornect_signal::fsm::host::KillSwitch;
use tornect_signal::messages::bye;

/// What the owner is told when the system hot key alone ended the sessions
/// (integration review, hot-key-end-leaves-no-trace): without it the end
/// read as a Stop click, and nothing said that unattended access stayed on.
/// It names each way there to the hot key alone, a viewer's chord among
/// them (the security review of integration-2), and nobody. It follows
/// every end of the hot key, also one while no session was live (the kill
/// switch does not tell), so it says what the hot key does, not that
/// sessions ended.
pub const HOT_KEY_END_NOTE: &str = "The panic key was seen only as its system shortcut (for \
     one, pressed here while a window that runs as administrator was in front or with other \
     keys held, or sent by a viewer with control), which ends sessions only as Stop does: no \
     unattended access was suspended. `tornect panic`, or the panic key alone with no such \
     window in front, also suspends it.";

/// At most one [`HOT_KEY_END_NOTE`] in this long: a chord held down reports
/// at each auto-repeat, and a Control session's viewer that sends the chord
/// can do it again in each session it gets.
const HOT_KEY_NOTE_EVERY: Duration = Duration::from_secs(60);

/// What the system hot key does alone: every session ends, as the
/// indicator's Stop ends them, and the owner is told so
/// ([`HOT_KEY_END_NOTE`]) in the terminal, the log file and, through
/// `notes` (the panic key's own), the window's recent activity, at most
/// once every [`HOT_KEY_NOTE_EVERY`]. Nothing new reaches `sessions.log` or
/// a peer.
#[must_use]
pub fn end_only(kill: KillSwitch, notes: tokio::sync::broadcast::Sender<String>) -> Pressed {
    let said: Mutex<Option<Instant>> = Mutex::new(None);
    std::sync::Arc::new(move || {
        kill.kill(bye::USER);
        let now = Instant::now();
        {
            let mut said = said.lock().unwrap_or_else(PoisonError::into_inner);
            if said.is_some_and(|at| now.saturating_duration_since(at) < HOT_KEY_NOTE_EVERY) {
                return;
            }
            *said = Some(now);
        }
        tracing::warn!("{HOT_KEY_END_NOTE}");
        crate::host::note(format_args!("{HOT_KEY_END_NOTE}"));
        let _ = notes.send(HOT_KEY_END_NOTE.to_owned());
    })
}

/// Whether the system hot key's end was set when this process's panic key
/// was bound (by the first host of the test binary that bound it).
#[cfg(test)]
static BOUND_WITH_END: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// The panic key's binding in this crate's tests, which must not reach the
/// desktop: nothing is watched; whether the system hot key's end was set by
/// then is kept for the test.
#[cfg(test)]
pub fn bind_in_tests(
    _: tornect_platform::hotkey::Chord,
    _: Pressed,
) -> std::future::Ready<tornect_platform::hotkey::KeyState> {
    let _ = BOUND_WITH_END.set(tornect_platform::hotkey::end_only_set());
    std::future::ready(tornect_platform::hotkey::KeyState::NotTried)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use tornect_platform::hotkey::{Pairing, Source, act};

    use super::*;
    use crate::host::{ControlChannel, PanicPresses};

    /// premortem-windows-4: `start_control_channel`, which both hosts call
    /// (the terminal host as well as the window's), sets the system hot
    /// key's end before the panic key is bound, which registers the hot key
    /// only when the end is set: set after the binding, or by the window
    /// host alone, the terminal host's panic key was the keyboard hook
    /// alone, which may miss the chord while a window that runs as
    /// administrator is in front.
    #[tokio::test]
    async fn the_control_channel_sets_the_hot_keys_end_before_the_key_is_bound() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("a-file");
        std::fs::write(&file, "x").unwrap();
        let mut paths = tornect_core::Paths::from_home(tmp.path());
        // No channel: nothing can be created under a regular file.
        paths.state_dir = file.join("state");
        let served = crate::host::start_control_channel(
            &paths,
            Err("no store".to_owned()),
            KillSwitch::new(),
            ControlChannel::default(),
        )
        .await
        .unwrap();
        assert!(served.is_none(), "a channel was bound under a file");
        // The key is bound once per process: by this host, or by one of
        // another test that started first and may still be on its way.
        let mut bound = None;
        for _ in 0..1000 {
            bound = BOUND_WITH_END.get().copied();
            if bound.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            bound,
            Some(true),
            "the panic key was bound without its system hot key's end (None: never bound)"
        );
    }

    /// One host's panic key: its kill switch, its presses (no store: a
    /// second press says so in a note), the hot key's end, and the notes of
    /// each.
    struct Host {
        kill: KillSwitch,
        pressed: Pressed,
        end: Pressed,
        notes: tokio::sync::broadcast::Receiver<String>,
        end_notes: tokio::sync::broadcast::Receiver<String>,
    }

    impl Host {
        fn new() -> Self {
            let kill = KillSwitch::new();
            let presses = Arc::new(PanicPresses::new(kill.clone(), None));
            // Room for every note a run could make, so that a note said too
            // often fails as "said twice", not as a lagging receiver.
            let (said, end_notes) = tokio::sync::broadcast::channel(64);
            Self {
                notes: presses.notes(),
                pressed: presses.pressed(),
                end: end_only(kill.clone(), said),
                end_notes,
                kill,
            }
        }

        /// The reports at their milliseconds, as the watcher's thread runs
        /// them (ticks included); whether a second press was said.
        fn run(&mut self, reports: &[(Source, u64)]) -> bool {
            let start = Instant::now();
            let mut pairing = Pairing::default();
            for (source, ms) in reports {
                let now = start + Duration::from_millis(*ms);
                if let Some(due) = pairing.due().filter(|due| *due <= now)
                    && let Some(a) = pairing.tick(due)
                {
                    act(a, &self.pressed, Some(&self.end));
                }
                for a in pairing.feed(*source, now) {
                    act(a, &self.pressed, Some(&self.end));
                }
            }
            if let Some(due) = pairing.due()
                && let Some(a) = pairing.tick(due)
            {
                act(a, &self.pressed, Some(&self.end));
            }
            self.notes.try_recv().is_ok()
        }
    }

    /// premortem-windows-4, through the host's own press handling: the hot
    /// key alone, twice within two seconds, ends sessions (as Stop does)
    /// and turns nothing off; the hook twice still does; a hook report and
    /// a hot-key report of one physical press, in either order, are one
    /// press with the panic's reason.
    #[test]
    fn the_hot_key_ends_sessions_and_never_makes_a_second_press() {
        use Source::{Hook, HotKey};
        let mut host = Host::new();
        assert!(!host.run(&[(HotKey, 0), (HotKey, 600)]), "a second press");
        assert_eq!(host.kill.fired(), Some(bye::USER), "ended as Stop ends");

        for reports in [[(Hook, 0), (HotKey, 2)], [(HotKey, 0), (Hook, 2)]] {
            let mut host = Host::new();
            assert!(!host.run(&reports), "one press counted twice: {reports:?}");
            assert_eq!(host.kill.fired(), Some(bye::PANIC), "{reports:?}");
        }

        let mut host = Host::new();
        assert!(host.run(&[(Hook, 0), (HotKey, 1), (Hook, 600), (HotKey, 603)]));
        assert_eq!(host.kill.fired(), Some(bye::PANIC));
    }

    /// The integration review (hot-key-end-leaves-no-trace): sessions the
    /// system hot key alone ended are told apart from a Stop click, once,
    /// in words that say no unattended access was suspended; a chord held
    /// down (a report at each auto-repeat) or sent again says it no more
    /// often than once a minute; a press the hook made says nothing of it.
    #[test]
    fn an_end_by_the_hot_key_alone_says_so_once() {
        use Source::{Hook, HotKey};
        let mut host = Host::new();
        let repeats: Vec<(Source, u64)> = (0..30).map(|i| (HotKey, i * 33)).collect();
        host.run(&repeats);
        host.run(&[(HotKey, 0)]);
        assert_eq!(host.kill.fired(), Some(bye::USER));
        let line = host.end_notes.try_recv().expect("the end said nothing");
        assert_eq!(line, HOT_KEY_END_NOTE);
        for says in [
            "system shortcut",
            "Stop",
            "no unattended access was suspended",
        ] {
            assert!(line.contains(says), "{line}");
        }
        assert!(host.end_notes.try_recv().is_err(), "said twice");

        for reports in [[(Hook, 0), (HotKey, 2)], [(HotKey, 0), (Hook, 2)]] {
            let mut host = Host::new();
            host.run(&reports);
            assert!(host.end_notes.try_recv().is_err(), "{reports:?}");
        }
    }

    /// The QA reading of integration-2: the hot key's end the host sets
    /// speaks through the panic key's own notes, the channel
    /// `host::panic_key_notes` hands to the window's recent activity; through
    /// a channel of its own the window would be told nothing.
    #[test]
    fn the_hot_keys_end_reaches_the_windows_recent_activity() {
        let kill = KillSwitch::new();
        let presses = Arc::new(PanicPresses::new(kill.clone(), None));
        let mut activity = presses.notes();
        let end = presses.hot_key_end();
        end();
        assert_eq!(kill.fired(), Some(bye::USER), "ended as Stop ends");
        assert_eq!(
            activity.try_recv().as_deref().map_err(ToString::to_string),
            Ok(HOT_KEY_END_NOTE),
            "the window's recent activity was told nothing"
        );
    }

    /// The security review of integration-2: the system hot key alone also
    /// sees a chord a viewer with control sends, and the owner's chord with
    /// other keys held, not only a press behind a window that runs as
    /// administrator; the note names each cause, and nobody.
    #[test]
    fn the_hot_keys_note_names_a_viewer_with_control_as_a_cause() {
        for cause in ["administrator", "other keys held", "a viewer with control"] {
            assert!(
                HOT_KEY_END_NOTE.contains(cause),
                "{cause}: {HOT_KEY_END_NOTE}"
            );
        }
    }

    /// The QA reading of integration-2: the note follows every end of the
    /// hot key, also one while no session was live, so it claims no end; it
    /// says what the hot key does.
    #[test]
    fn the_hot_keys_note_claims_no_end_it_cannot_know() {
        assert!(
            !HOT_KEY_END_NOTE.contains("every session ended"),
            "{HOT_KEY_END_NOTE}"
        );
        assert!(
            HOT_KEY_END_NOTE.contains("ends sessions only as Stop does"),
            "{HOT_KEY_END_NOTE}"
        );
    }
}
