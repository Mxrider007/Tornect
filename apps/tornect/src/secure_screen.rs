//! The secure-desktop notice (`docs/PLAN.md` §B.8.8; r7, M-FEAT-3): while a
//! Control session is shared, the host watches whether Windows switched the
//! input desktop to a secure screen — a UAC prompt, the Ctrl+Alt+Del screen,
//! the lock screen — which no input from a user-session process reaches
//! (`OpenInputDesktop` refuses such a desktop, or names another than
//! `Default`).
//!
//! The notice's words are [`NOTICE`]: the host's own window lists it with
//! the session's events, and its terminal and its log say it. The host also
//! tells the viewer, as bit 0x04 of the notice code its `PONG` carries
//! (decision M1-70, §B.8.4.1), and the viewer says its own sentence from
//! that number. With the same code every Control session's viewer learns at
//! the start whether the host runs Windows and whether the session's input
//! can reach windows that run as administrator ([`start_code`]); a
//! view-only session's viewer is told nothing. The probe is Windows-only
//! (NEEDS-DEVICE(windows)); the watch and the code are tested here over
//! fakes.
//!
//! A Windows session no one is connected to (a Remote Desktop session whose
//! window was closed, or one left by switching user) is not a secure screen,
//! and `OpenInputDesktop` does not even fail there; the watch reads the
//! session's kind (`tornect_platform::session`) as well, and such a session
//! is said with its own words ([`NOTICE_AWAY_REMOTE`], [`NOTICE_AWAY`]) and
//! its own bit, `notice::DISCONNECTED`, which an older viewer ignores (audit
//! premortem-windows-2). Whether the picture or the input then stop is not
//! documented, so the words say they may.
// The hosts start the watch on Windows only; the watch itself is tested on
// every system.
#![cfg_attr(not(windows), allow(dead_code))]

use std::sync::Arc;
use std::time::Duration;

use tornect_core::levels::Elevation;
use tornect_core::session_log::SessionMode;
use tornect_signal::fsm::host::{LiveSession, LiveSessions};
use tornect_signal::messages::notice;

/// What the viewer is to be told (§B.8.8).
pub const NOTICE: &str =
    "The computer is showing a secure Windows screen; the person there must answer it";

/// Said when the secure screen is gone again.
pub const NOTICE_GONE: &str = "The secure Windows screen closed";

/// The host's line while its Remote Desktop session has no client.
pub const NOTICE_AWAY_REMOTE: &str = "This computer's Remote Desktop session is disconnected: \
     the picture and input may stop until someone connects to it again";

/// The host's line while its session, not a Remote Desktop one, has no one
/// connected (switched away from).
pub const NOTICE_AWAY: &str = "No one is connected to this Windows session (it is not the one \
     at the computer's screen): the picture and input may stop until someone returns to it";

/// The host's line when someone is connected to its session again.
pub const NOTICE_BACK: &str = "The Windows session is connected again";

/// What the viewer says from the `DISCONNECTED` bit, which does not tell a
/// Remote Desktop session from another.
pub const VIEWER_AWAY: &str = "No one is connected to the other computer's Windows session \
     (a closed Remote Desktop window, or another user at its screen): the picture and input \
     may stop until someone connects to it again";

/// How often the input desktop is looked at.
pub const EVERY: Duration = Duration::from_secs(1);

/// What the session's screen is, as the watch reads it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Screen {
    /// The user's own desktop.
    #[default]
    Shared,
    /// A secure screen: a UAC prompt, Ctrl+Alt+Del, the lock screen.
    Secure,
    /// A session no one is connected to; `remote` for a Remote Desktop one.
    Away {
        /// A Remote Desktop session.
        remote: bool,
    },
}

/// A change of [`Screen`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Change {
    /// What it was.
    pub from: Screen,
    /// What it is now.
    pub to: Screen,
}

/// The input desktop: Windows' `OpenInputDesktop` and the session's kind,
/// or a fake in tests.
pub trait InputDesktop: Send + Sync {
    /// What the screen is; `None` when that could not be read.
    fn screen(&self) -> Option<Screen>;
}

/// Windows' input desktop and session (NEEDS-DEVICE(windows)).
#[cfg(windows)]
pub struct WindowsDesktop;

#[cfg(windows)]
impl InputDesktop for WindowsDesktop {
    fn screen(&self) -> Option<Screen> {
        reading(
            tornect_platform::helper::secure_desktop_shown(),
            tornect_platform::session::current(),
        )
    }
}

/// The screen from the secure-desktop probe's `secure` and the session's
/// `kind`: a session no one is connected to first (`OpenInputDesktop`
/// answers there for the next connection's desktop, so `secure` says
/// nothing of it), else what the probe read.
#[must_use]
pub fn reading(
    secure: Option<bool>,
    kind: tornect_platform::session::SessionKind,
) -> Option<Screen> {
    if kind.disconnected() {
        return Some(Screen::Away {
            remote: kind.remote(),
        });
    }
    secure.map(|secure| {
        if secure {
            Screen::Secure
        } else {
            Screen::Shared
        }
    })
}

/// Readings in, changes out: one change each time the screen becomes
/// something else; an unreadable reading changes nothing.
#[derive(Debug, Default)]
pub struct Watch {
    shown: Screen,
}

impl Watch {
    /// The change `reading` makes, if any.
    pub fn read(&mut self, reading: Option<Screen>) -> Option<Change> {
        match reading {
            Some(now) if now != self.shown => {
                let from = std::mem::replace(&mut self.shown, now);
                Some(Change { from, to: now })
            }
            _ => None,
        }
    }
}

/// The notice code a session's viewer is told at its start (decision M1-70,
/// §B.8.4.1): nothing in a view-only session; in a Control session always a
/// code, 0 included, so the viewer knows the host said it: on a Windows host
/// [`notice::WINDOWS`], with [`notice::NO_ADMIN_WINDOWS`] when the level
/// signed in the accept is none, since the session's input then cannot reach
/// windows that run as administrator (UIPI, §B.2.1). The signed level is the
/// one that counts: a host started elevated with UAC on refuses to serve, and
/// where control is administrator in effect no answer offers plain Allow.
#[must_use]
pub fn start_code(windows: bool, mode: SessionMode, elevation: Elevation) -> Option<u8> {
    if mode != SessionMode::Control {
        return None;
    }
    Some(match (windows, elevation) {
        (false, _) => 0,
        (true, Elevation::Admin) => notice::WINDOWS,
        (true, Elevation::None) => notice::WINDOWS | notice::NO_ADMIN_WINDOWS,
    })
}

/// A session went live: its start code, when it has one, is what `live`
/// tells its viewer from the first `PONG` on.
pub fn on_start(live: &LiveSessions, session: &LiveSession<'_>, windows: bool) {
    if let Some(code) = start_code(windows, session.mode, session.elevation) {
        live.set_notice(session.session_id, code);
    }
}

/// The watch saw the screen of session `id` change: the bits its viewer is
/// told follow (`SECURE_SCREEN` for a secure screen, `DISCONNECTED` for a
/// session no one is connected to, never both), and the line for the host's
/// window, terminal and log is returned.
pub fn on_change(live: &LiveSessions, id: &str, change: Change) -> &'static str {
    live.set_notice_bits(id, notice::SECURE_SCREEN, change.to == Screen::Secure);
    live.set_notice_bits(
        id,
        notice::DISCONNECTED,
        matches!(change.to, Screen::Away { .. }),
    );
    match (change.from, change.to) {
        (_, Screen::Secure) => NOTICE,
        (_, Screen::Away { remote: true }) => NOTICE_AWAY_REMOTE,
        (_, Screen::Away { remote: false }) => NOTICE_AWAY,
        (Screen::Away { .. }, Screen::Shared) => NOTICE_BACK,
        (Screen::Secure | Screen::Shared, Screen::Shared) => NOTICE_GONE,
    }
}

/// Look at `desktop` every `every` while `live()` holds; `told(change)` each
/// time the screen becomes something else.
///
/// Nothing is told when the session ends: the screen did not change then
/// (a secure screen may still show, the Windows session may still have no
/// one connected), and the session's code, bits included, went with its
/// entry (`LiveSessions::on_end`, which both hosts run before `live()`
/// turns false).
pub async fn run(
    desktop: Arc<dyn InputDesktop>,
    every: Duration,
    live: impl Fn() -> bool,
    told: impl Fn(Change),
) {
    let mut watch = Watch::default();
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if !live() {
            return;
        }
        // Off the runtime's threads: on Windows a reading loads wtsapi32 and
        // asks the Remote Desktop service and the registry, which block. One
        // that panics is unreadable.
        let reading = {
            let desktop = Arc::clone(&desktop);
            tokio::task::spawn_blocking(move || desktop.screen())
                .await
                .ok()
                .flatten()
        };
        if let Some(change) = watch.read(reading) {
            told(change);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;
    use tornect_platform::session::SessionKind;

    /// The probe's old reading, a secure screen or not, as a [`Screen`].
    fn secure(reading: Option<bool>) -> Option<Screen> {
        reading.map(|s| if s { Screen::Secure } else { Screen::Shared })
    }

    /// A secure screen appearing (`shown`) or going.
    fn change(shown: bool) -> Change {
        if shown {
            Change {
                from: Screen::Shared,
                to: Screen::Secure,
            }
        } else {
            Change {
                from: Screen::Secure,
                to: Screen::Shared,
            }
        }
    }

    #[test]
    fn a_change_is_told_once_and_an_unreadable_desktop_changes_nothing() {
        let mut w = Watch::default();
        assert_eq!(w.read(secure(Some(false))), None);
        assert_eq!(w.read(None), None);
        assert_eq!(w.read(secure(Some(true))), Some(change(true)));
        assert_eq!(w.read(secure(Some(true))), None);
        assert_eq!(w.read(None), None, "unreadable: still shown");
        assert_eq!(w.read(secure(Some(false))), Some(change(false)));
        assert_eq!(w.read(secure(Some(false))), None);
    }

    /// premortem-windows-2 / platform-windows-elevation-3: a session no one
    /// is connected to reads as away, whatever the secure-desktop probe said
    /// (it answers for the next connection's desktop there), with Remote
    /// Desktop kept apart; every other kind keeps the probe's reading.
    #[test]
    fn a_disconnected_session_reads_as_away_not_as_a_secure_screen() {
        for probe in [None, Some(false), Some(true)] {
            assert_eq!(
                reading(probe, SessionKind::RemoteDisconnected),
                Some(Screen::Away { remote: true })
            );
            assert_eq!(
                reading(probe, SessionKind::Disconnected),
                Some(Screen::Away { remote: false })
            );
            for kind in [
                SessionKind::Console,
                SessionKind::RemoteConnected,
                SessionKind::Remote,
                SessionKind::Unknown,
            ] {
                assert_eq!(reading(probe, kind), secure(probe), "{kind:?}");
            }
        }
    }

    /// The bits and lines of a session that loses its connection while a
    /// Control session is shared: its own bit and words, never the secure
    /// screen's (which name a person who is not there), Remote Desktop named
    /// only for a Remote Desktop session, and back again.
    #[test]
    fn a_disconnected_session_has_its_own_bit_and_words() {
        use tornect_signal::fsm::host::SessionSink as _;
        assert_eq!(notice::DISCONNECTED, 0x20);
        with_session(SessionMode::Control, Elevation::None, |live, session| {
            let id = session.session_id;
            on_start(live, session, true);
            let mut w = Watch::default();
            let mut tell = |screen| on_change(live, id, w.read(Some(screen)).unwrap());
            assert_eq!(tell(Screen::Away { remote: true }), NOTICE_AWAY_REMOTE);
            assert_eq!(live.notice(id), Some(0x03 | 0x20));
            assert_eq!(tell(Screen::Shared), NOTICE_BACK);
            assert_eq!(live.notice(id), Some(0x03));
            assert_eq!(tell(Screen::Secure), NOTICE);
            assert_eq!(live.notice(id), Some(0x07));
            assert_eq!(tell(Screen::Away { remote: false }), NOTICE_AWAY);
            assert_eq!(live.notice(id), Some(0x23), "the secure bit cleared");
            assert_eq!(tell(Screen::Secure), NOTICE);
            assert_eq!(live.notice(id), Some(0x07), "the away bit cleared");
            assert_eq!(tell(Screen::Shared), NOTICE_GONE);
            assert_eq!(live.notice(id), Some(0x03));
        });
        for line in [NOTICE_AWAY, VIEWER_AWAY, NOTICE_BACK] {
            assert!(!line.contains("secure"), "{line}");
        }
        assert!(NOTICE_AWAY_REMOTE.contains("Remote Desktop"));
        assert!(!NOTICE_AWAY.contains("Remote Desktop"));
        for line in [NOTICE_AWAY_REMOTE, NOTICE_AWAY, VIEWER_AWAY] {
            assert!(
                line.contains("may stop"),
                "never says it cannot work: {line}"
            );
        }
    }

    /// A session that ends while no one is connected to the Windows session
    /// (the capture outage ends it after 60 s in a closed Remote Desktop
    /// session) says nothing more of the Windows session: it is still
    /// disconnected, and "connected again" is what the device recipe reads
    /// as the sign that someone reconnected.
    #[tokio::test(start_paused = true)]
    async fn a_session_ending_while_away_does_not_say_connected_again() {
        struct Away;
        impl InputDesktop for Away {
            fn screen(&self) -> Option<Screen> {
                Some(Screen::Away { remote: true })
            }
        }
        let told = Arc::new(Mutex::new(Vec::new()));
        let live = Arc::new(AtomicBool::new(true));
        let task = {
            let (told, live) = (Arc::clone(&told), Arc::clone(&live));
            tokio::spawn(async move {
                run(
                    Arc::new(Away),
                    EVERY,
                    move || live.load(Ordering::SeqCst),
                    move |c: Change| told.lock().unwrap().push(c),
                )
                .await;
            })
        };
        tokio::time::sleep(EVERY * 3).await;
        live.store(false, Ordering::SeqCst);
        tokio::time::sleep(EVERY * 2).await;
        task.await.unwrap();
        let told = told.lock().unwrap().clone();
        with_session(SessionMode::Control, Elevation::None, |live, session| {
            on_start(live, session, true);
            let lines: Vec<&str> = told
                .iter()
                .map(|c| on_change(live, session.session_id, *c))
                .collect();
            assert!(
                !lines.contains(&NOTICE_BACK),
                "the session ended while still disconnected, yet the host says: {lines:?}"
            );
            assert_eq!(lines, [NOTICE_AWAY_REMOTE]);
        });
    }

    /// The desktop is read off the runtime's threads: on Windows a reading
    /// loads wtsapi32 and asks the Remote Desktop service (two RPCs) and the
    /// registry, every second of every Control session.
    #[tokio::test(start_paused = true)]
    async fn the_desktop_is_read_off_the_runtime_thread() {
        struct Where(Mutex<Vec<std::thread::ThreadId>>);
        impl InputDesktop for Where {
            fn screen(&self) -> Option<Screen> {
                self.0.lock().unwrap().push(std::thread::current().id());
                Some(Screen::Shared)
            }
        }
        let desktop = Arc::new(Where(Mutex::new(Vec::new())));
        let live = Arc::new(AtomicBool::new(true));
        let task = {
            let (desktop, live) = (Arc::clone(&desktop), Arc::clone(&live));
            tokio::spawn(async move {
                run(
                    desktop,
                    EVERY,
                    move || live.load(Ordering::SeqCst),
                    |_: Change| {},
                )
                .await;
            })
        };
        tokio::time::sleep(EVERY * 3).await;
        live.store(false, Ordering::SeqCst);
        tokio::time::sleep(EVERY * 2).await;
        task.await.unwrap();
        let read = desktop.0.lock().unwrap().clone();
        assert!(read.len() >= 3, "read {} times", read.len());
        let runtime = std::thread::current().id();
        assert!(
            read.iter().all(|t| *t != runtime),
            "the desktop was read on the runtime's thread"
        );
    }

    /// A fake desktop that plays a script of readings.
    struct Script(Mutex<Vec<Option<bool>>>);

    impl InputDesktop for Script {
        fn screen(&self) -> Option<Screen> {
            let mut s = self.0.lock().unwrap();
            secure(if s.len() > 1 { s.remove(0) } else { s[0] })
        }
    }

    /// The watch over a fake: the notice when the secure screen appears,
    /// its end when it goes, and nothing when the session ends while it
    /// still shows (it did not close then).
    #[tokio::test(start_paused = true)]
    async fn the_watch_tells_the_secure_screen_while_the_session_lives() {
        let desktop = Arc::new(Script(Mutex::new(vec![
            Some(false),
            Some(true),
            None,
            Some(true),
            Some(false),
            Some(true),
        ])));
        let told = Arc::new(Mutex::new(Vec::new()));
        let live = Arc::new(AtomicBool::new(true));
        let task = {
            let (told, live) = (Arc::clone(&told), Arc::clone(&live));
            tokio::spawn(async move {
                run(
                    desktop,
                    EVERY,
                    move || live.load(Ordering::SeqCst),
                    move |c: Change| told.lock().unwrap().push(c.to == Screen::Secure),
                )
                .await;
            })
        };
        tokio::time::sleep(EVERY * 7).await;
        live.store(false, Ordering::SeqCst);
        tokio::time::sleep(EVERY * 2).await;
        task.await.unwrap();
        assert_eq!(*told.lock().unwrap(), vec![true, false, true]);
        assert!(NOTICE.starts_with("The computer is showing a secure Windows screen"));
    }

    /// `f` over a session live in a fresh `LiveSessions`, at `mode` and
    /// `elevation`.
    fn with_session(
        mode: SessionMode,
        elevation: Elevation,
        f: impl FnOnce(&LiveSessions, &LiveSession<'_>),
    ) {
        use tornect_signal::fsm::host::SessionSink as _;
        let live = LiveSessions::new();
        let token = tornect_signal::consent::SessionToken::new([5; 32]);
        let id = token.session_id();
        let session = LiveSession {
            device: tornect_core::DeviceId::from_bytes([5; 32]),
            label: "Desk",
            session_id: &id,
            token: &token,
            th_final: [0; 32],
            mode,
            elevation,
            unattended: false,
            transport: tornect_signal::consent::TransportPolicy::Any,
            viewer_dir1: false,
        };
        live.on_start(&session);
        f(&live, &session);
    }

    /// What a session's viewer is told at its start: nothing in view-only;
    /// in control 0 on a host that does not run Windows, the Windows bit on a
    /// Windows host, and the administrator-windows bit with it only when the
    /// signed level is none.
    #[test]
    fn the_start_code_says_windows_and_the_line_only_for_control_without_administrator() {
        assert_eq!(
            (
                notice::WINDOWS,
                notice::NO_ADMIN_WINDOWS,
                notice::SECURE_SCREEN
            ),
            (0x01, 0x02, 0x04)
        );
        for windows in [false, true] {
            for elevation in [Elevation::None, Elevation::Admin] {
                assert_eq!(start_code(windows, SessionMode::ViewOnly, elevation), None);
                let want = match (windows, elevation) {
                    (false, _) => 0,
                    (true, Elevation::None) => 0x03,
                    (true, Elevation::Admin) => 0x01,
                };
                assert_eq!(
                    start_code(windows, SessionMode::Control, elevation),
                    Some(want),
                    "windows {windows}, {elevation:?}"
                );
            }
        }
    }

    /// A view-only session's viewer is told nothing, at its start or when a
    /// secure screen shows.
    #[test]
    fn a_view_only_session_gets_no_notice() {
        use tornect_signal::fsm::host::SessionSink as _;
        for windows in [false, true] {
            with_session(SessionMode::ViewOnly, Elevation::None, |live, session| {
                on_start(live, session, windows);
                assert_eq!(live.notice(session.session_id), None);
                on_change(live, session.session_id, change(true));
                assert_eq!(live.notice(session.session_id), None);
            });
        }
    }

    /// The start code lands in the session's entry, for every platform,
    /// mode and level.
    #[test]
    fn on_start_sets_the_sessions_code() {
        use tornect_signal::fsm::host::SessionSink as _;
        for windows in [false, true] {
            for mode in [SessionMode::Control, SessionMode::ViewOnly] {
                for elevation in [Elevation::None, Elevation::Admin] {
                    let want = match (windows, mode, elevation) {
                        (_, SessionMode::ViewOnly, _) => None,
                        (false, SessionMode::Control, _) => Some(0x00),
                        (true, SessionMode::Control, Elevation::None) => Some(0x03),
                        (true, SessionMode::Control, Elevation::Admin) => Some(0x01),
                    };
                    with_session(mode, elevation, |live, session| {
                        on_start(live, session, windows);
                        assert_eq!(
                            live.notice(session.session_id),
                            want,
                            "windows {windows}, {mode:?}, {elevation:?}"
                        );
                    });
                }
            }
        }
    }

    /// The watch's changes set and clear the secure-screen bit of a Control
    /// session's code, and give the host's own two lines.
    #[test]
    fn on_change_sets_and_clears_the_secure_screen_bit() {
        use tornect_signal::fsm::host::SessionSink as _;
        for (windows, start) in [(false, 0), (true, 0x03)] {
            with_session(SessionMode::Control, Elevation::None, |live, session| {
                let id = session.session_id;
                on_start(live, session, windows);
                assert_eq!(live.notice(id), Some(start));
                assert_eq!(on_change(live, id, change(true)), NOTICE);
                assert_eq!(live.notice(id), Some(start | 0x04));
                assert_eq!(on_change(live, id, change(false)), NOTICE_GONE);
                assert_eq!(live.notice(id), Some(start));
            });
        }
        assert_eq!(NOTICE_GONE, "The secure Windows screen closed");
    }

    /// The watch over the fake desktop, told through `on_change`: the bit the
    /// viewer reads follows the secure screen; the session's end, with the
    /// secure screen still shown, adds no line.
    #[tokio::test(start_paused = true)]
    async fn the_secure_screen_bit_follows_the_watch() {
        use tornect_signal::fsm::host::SessionSink as _;
        let live = Arc::new(LiveSessions::new());
        let token = tornect_signal::consent::SessionToken::new([6; 32]);
        let id = token.session_id();
        live.on_start(&LiveSession {
            device: tornect_core::DeviceId::from_bytes([6; 32]),
            label: "Desk",
            session_id: &id,
            token: &token,
            th_final: [0; 32],
            mode: SessionMode::Control,
            elevation: Elevation::None,
            unattended: false,
            transport: tornect_signal::consent::TransportPolicy::Any,
            viewer_dir1: false,
        });
        live.set_notice(
            &id,
            start_code(true, SessionMode::Control, Elevation::None).unwrap(),
        );
        let desktop = Arc::new(Script(Mutex::new(vec![
            Some(false),
            Some(true),
            None,
            Some(true),
            Some(false),
            Some(true),
        ])));
        let told = Arc::new(Mutex::new(Vec::new()));
        let going = Arc::new(AtomicBool::new(true));
        let task = {
            let (told, going, live, id) = (
                Arc::clone(&told),
                Arc::clone(&going),
                Arc::clone(&live),
                id.clone(),
            );
            tokio::spawn(async move {
                run(
                    desktop,
                    EVERY,
                    move || going.load(Ordering::SeqCst),
                    move |shown| {
                        let line = on_change(&live, &id, shown);
                        told.lock().unwrap().push((line, live.notice(&id)));
                    },
                )
                .await;
            })
        };
        tokio::time::sleep(EVERY * 7).await;
        going.store(false, Ordering::SeqCst);
        tokio::time::sleep(EVERY * 2).await;
        task.await.unwrap();
        assert_eq!(
            *told.lock().unwrap(),
            vec![
                (NOTICE, Some(0x07)),
                (NOTICE_GONE, Some(0x03)),
                (NOTICE, Some(0x07)),
            ]
        );
    }
}
