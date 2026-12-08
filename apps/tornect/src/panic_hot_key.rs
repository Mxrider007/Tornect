//! The panic key's second path on Windows, the system hot key (audit
//! premortem-windows-4): it may see the chord while a window that runs as
//! administrator is in front, where the keyboard hook may not, but it cannot
//! tell a key a remote viewer injected from one pressed at the computer. So
//! a hot key's report the hook did not also make ends every session and
//! nothing more (`tornect_platform::hotkey::Pairing`): it is never a press
//! of the panic key, never counts toward the second press that turns
//! unattended access off, and ends sessions as the indicator's Stop does
//! (`bye::USER`), not with the panic's reason, so it suspends no grant: only
//! an end with the panic's reason makes each unattended session it ended
//! suspend its own grant until a local Resume.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use tornect_platform::hotkey::Pressed;
use tornect_signal::fsm::host::KillSwitch;
use tornect_signal::messages::bye;

/// What the owner of a host with its unattended store is told when the
/// system hot key alone ended the sessions (integration review,
/// hot-key-end-leaves-no-trace): without it the end read as a Stop click,
/// and nothing said that unattended access stayed on. It names each way
/// there to the hot key alone, a viewer's chord among them (the security
/// review of integration-2), and nobody. It follows every end of the hot
/// key, also one while no session was live (the kill switch does not tell),
/// so it says what the hot key does, not that sessions ended; and what this
/// shortcut suspends, not what was suspended: in an administrator-level
/// session the elevated helper's own hook may have made a real panic on the
/// same press (hot-key-note-contradicts-the-helpers-panic). Once a session
/// this end ended is over, neither `tornect panic` nor the panic key
/// suspends its device (`suspend_after_panic` is checked once, at that
/// session's end, after its goodbye): the note names what still keeps a
/// device out (hot-key-note-points-to-a-suspend-that-no-longer-applies).
/// This is the window host's note, which names its own Settings, Security
/// page too; a terminal host says [`HOT_KEY_END_NOTE_TERMINAL_HOST`].
pub const HOT_KEY_END_NOTE: &str = "The panic key was seen only as its system shortcut (for \
     one, pressed here while a window that runs as administrator was in front or with other \
     keys held, or sent by a viewer with control), which ends sessions only as Stop does: this \
     shortcut suspends no unattended access. To keep a device out now, suspend it or turn \
     unattended access off: `tornect unattended suspend <device>` or `tornect unattended off`, \
     or Suspend on its row or Turn off in the window's Settings, Security. `tornect panic` and \
     the panic key suspend only a device whose unattended session has not ended yet.";

/// [`HOT_KEY_END_NOTE`] for a terminal host (`tornect host`) with its
/// unattended store. It has no window of its own, and a window opened beside
/// it does not take the host role, so that window's Settings, Security page
/// cannot change grants (it says "Unattended access cannot be changed from
/// this window right now."): the note names the command line's remedies
/// alone.
pub const HOT_KEY_END_NOTE_TERMINAL_HOST: &str = "The panic key was seen only as its system \
     shortcut (for one, pressed here while a window that runs as administrator was in front or \
     with other keys held, or sent by a viewer with control), which ends sessions only as Stop \
     does: this shortcut suspends no unattended access. To keep a device out now, suspend it or \
     turn unattended access off: `tornect unattended suspend <device>` or `tornect unattended \
     off`. `tornect panic` and the panic key suspend only a device whose unattended session has \
     not ended yet.";

/// [`HOT_KEY_END_NOTE`] for a host without its unattended store
/// (`host::PanicPresses` with no guard), which serves no unattended session:
/// nothing of unattended access.
pub const HOT_KEY_END_NOTE_WITHOUT_STORE: &str = "The panic key was seen only as its system \
     shortcut (for one, pressed here while a window that runs as administrator was in front or \
     with other keys held, or sent by a viewer with control), which ends sessions only as Stop \
     does.";

/// At most one [`HOT_KEY_END_NOTE`] in this long: a chord held down reports
/// at each auto-repeat, and a Control session's viewer that sends the chord
/// can do it again in each session it gets.
const HOT_KEY_NOTE_EVERY: Duration = Duration::from_secs(60);

/// What the system hot key does alone: every session ends, as the
/// indicator's Stop ends them, and the owner is told so (`note`:
/// [`HOT_KEY_END_NOTE`], or [`HOT_KEY_END_NOTE_WITHOUT_STORE`] on a host
/// without its unattended store) in the terminal, the log file and, through
/// `notes` (the panic key's own), the window's recent activity, at most
/// once every [`HOT_KEY_NOTE_EVERY`]. Nothing new reaches `sessions.log` or
/// a peer.
#[must_use]
pub fn end_only(
    kill: KillSwitch,
    notes: tokio::sync::broadcast::Sender<String>,
    note: &'static str,
) -> Pressed {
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
        tracing::warn!("{note}");
        crate::host::note(format_args!("{note}"));
        let _ = notes.send(note.to_owned());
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
    /// second press says so in a note), the hot key's end with the note of a
    /// host without its store, as `PanicPresses::hot_key_end` picks it there,
    /// and the notes of each.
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
                end: end_only(kill.clone(), said, HOT_KEY_END_NOTE_WITHOUT_STORE),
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
    /// system hot key alone ended are told apart from a Stop click, once; a
    /// chord held down (a report at each auto-repeat) or sent again says it
    /// no more often than once a minute; a press the hook made says nothing
    /// of it. A host with its store says that this shortcut suspends no
    /// unattended access (a statement about the shortcut, not about the
    /// outcome: in an administrator-level session the elevated helper's own
    /// hook may have made a real panic on the same press, hot-key-note-
    /// contradicts-the-helpers-panic).
    #[test]
    fn an_end_by_the_hot_key_alone_says_so_once() {
        use Source::{Hook, HotKey};
        let mut host = Host::new();
        let repeats: Vec<(Source, u64)> = (0..30).map(|i| (HotKey, i * 33)).collect();
        host.run(&repeats);
        host.run(&[(HotKey, 0)]);
        assert_eq!(host.kill.fired(), Some(bye::USER));
        let line = host.end_notes.try_recv().expect("the end said nothing");
        assert_eq!(line, HOT_KEY_END_NOTE_WITHOUT_STORE);
        for says in ["system shortcut", "Stop"] {
            assert!(line.contains(says), "{line}");
        }
        for note in [HOT_KEY_END_NOTE, HOT_KEY_END_NOTE_TERMINAL_HOST] {
            assert!(
                !note.contains("no unattended access was suspended"),
                "an outcome it cannot know: {note}"
            );
            assert!(
                note.contains("this shortcut suspends no unattended access"),
                "{note}"
            );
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
    /// a channel of its own the window would be told nothing. The window
    /// host with its unattended store says [`HOT_KEY_END_NOTE`]; a host without it
    /// (`PanicPresses` with no guard) serves no unattended session, and its
    /// note says nothing of unattended access (integration review,
    /// hot-key-note-points-to-a-suspend-that-no-longer-applies).
    #[test]
    fn the_hot_keys_end_reaches_the_windows_recent_activity() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = crate::unattended::test_context(tmp.path(), None);
        for guard in [Some(Arc::clone(&ctx.guard)), None] {
            let with_store = guard.is_some();
            let kill = KillSwitch::new();
            let presses = Arc::new(PanicPresses::new(kill.clone(), guard));
            let mut activity = presses.notes();
            let end = presses.hot_key_end(true);
            end();
            assert_eq!(kill.fired(), Some(bye::USER), "ended as Stop ends");
            let note = activity
                .try_recv()
                .expect("the window's recent activity was told nothing");
            if with_store {
                assert_eq!(note, HOT_KEY_END_NOTE);
            } else {
                assert_eq!(note, HOT_KEY_END_NOTE_WITHOUT_STORE);
                for unsaid in ["unattended", "tornect panic", "suspend"] {
                    assert!(!note.contains(unsaid), "`{unsaid}` without a store: {note}");
                }
                assert!(note.contains("ends sessions only as Stop does"), "{note}");
            }
        }
    }

    /// The integration review (hot-key-note-points-to-a-suspend-that-no-
    /// longer-applies): once the hot key's end has happened no session is
    /// armed, so neither `tornect panic` nor the panic key suspends the
    /// device it ended, and the note offered both as the remedy. It names
    /// what still works, a suspend or turning unattended access off, in the
    /// command line's words and the window's, and says that `tornect panic`
    /// and the key suspend only a device whose session has not ended yet.
    #[test]
    fn the_hot_keys_note_offers_no_panic_as_a_remedy_after_the_end() {
        for note in [HOT_KEY_END_NOTE, HOT_KEY_END_NOTE_TERMINAL_HOST] {
            let sentences: Vec<&str> = note.split(". ").collect();
            for later in &sentences[1..] {
                if later.contains("tornect panic") || later.contains("panic key") {
                    assert!(
                        later.contains(
                            "suspend only a device whose unattended session has not ended"
                        ),
                        "offered as a remedy after the end: {later}"
                    );
                }
            }
            assert!(!note.contains("also suspends"), "{note}");
            for remedy in [
                "`tornect unattended suspend <device>`",
                "`tornect unattended off`",
            ] {
                assert!(note.contains(remedy), "{remedy}: {note}");
            }
        }
        assert!(
            HOT_KEY_END_NOTE
                .contains("Suspend on its row or Turn off in the window's Settings, Security"),
            "{HOT_KEY_END_NOTE}"
        );
        // The commands it names are the command line's.
        let cli = <crate::Cli as clap::CommandFactory>::command();
        let unattended = cli
            .find_subcommand("unattended")
            .expect("tornect unattended");
        for sub in ["suspend", "off"] {
            assert!(
                unattended.find_subcommand(sub).is_some(),
                "tornect unattended {sub}"
            );
        }
    }

    /// The security review and the QA reading of integration-3: a terminal
    /// host (`tornect host`) has no window of its own, and a window opened
    /// beside it does not take the host role, so that window's Settings,
    /// Security page cannot change grants. The terminal host's note names
    /// the command line's remedies alone; the window host's names its own
    /// page as well. Both say the same of `tornect panic` and the key.
    #[test]
    fn a_terminal_hosts_note_names_no_window_remedy() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = crate::unattended::test_context(tmp.path(), None);
        for window_host in [false, true] {
            let kill = KillSwitch::new();
            let presses = PanicPresses::new(kill.clone(), Some(Arc::clone(&ctx.guard)));
            let mut activity = presses.notes();
            presses.hot_key_end(window_host)();
            assert_eq!(kill.fired(), Some(bye::USER), "ended as Stop ends");
            let note = activity.try_recv().expect("the end said nothing");
            for remedy in [
                "`tornect unattended suspend <device>`",
                "`tornect unattended off`",
                "suspend only a device whose unattended session has not ended yet",
            ] {
                assert!(
                    note.contains(remedy),
                    "{remedy}, window host {window_host}: {note}"
                );
            }
            for window_only in ["Settings", "Turn off", "Suspend on its row"] {
                assert_eq!(
                    note.contains(window_only),
                    window_host,
                    "`{window_only}`, window host {window_host}: {note}"
                );
            }
        }
    }

    /// The security review of integration-2: the system hot key alone also
    /// sees a chord a viewer with control sends, and the owner's chord with
    /// other keys held, not only a press behind a window that runs as
    /// administrator; the note names each cause, and nobody.
    #[test]
    fn the_hot_keys_note_names_a_viewer_with_control_as_a_cause() {
        for note in [
            HOT_KEY_END_NOTE,
            HOT_KEY_END_NOTE_TERMINAL_HOST,
            HOT_KEY_END_NOTE_WITHOUT_STORE,
        ] {
            for cause in ["administrator", "other keys held", "a viewer with control"] {
                assert!(note.contains(cause), "{cause}: {note}");
            }
        }
    }

    /// The QA reading of integration-2: the note follows every end of the
    /// hot key, also one while no session was live, so it claims no end; it
    /// says what the hot key does.
    #[test]
    fn the_hot_keys_note_claims_no_end_it_cannot_know() {
        for note in [
            HOT_KEY_END_NOTE,
            HOT_KEY_END_NOTE_TERMINAL_HOST,
            HOT_KEY_END_NOTE_WITHOUT_STORE,
        ] {
            assert!(!note.contains("every session ended"), "{note}");
            assert!(note.contains("ends sessions only as Stop does"), "{note}");
        }
    }
}
