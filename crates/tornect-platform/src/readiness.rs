//! The readiness probes of §B.8.7.1 ⑥ (`docs/PLAN.md`): the rows of
//! [`ReadinessSnapshot`] that this crate can read honestly, from facts read at
//! host start and every [`REPROBE_EVERY`] (`tornect_core::unattended::readiness`).
//! A row this build cannot read stays `Unknown`, which never blocks and raises
//! the badge (§B.8.14): the copy claims only what a probe confirmed.
//!
//! [`rows`] is the decision, from [`Facts`] (tested everywhere); [`facts_now`]
//! reads them from this computer.
//!
//! [`REPROBE_EVERY`]: tornect_core::unattended::readiness::REPROBE_EVERY

use std::path::Path;

use tornect_core::levels::HelperPresence;
use tornect_core::unattended::readiness::{Probe, ReadinessSnapshot};

use crate::hotkey::KeyState;

/// What the probes read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    /// The desktop is Wayland, where the screen-sharing portal decides capture
    /// and input.
    pub wayland: bool,
    /// A screen-sharing grant is kept (the portal's restore token).
    pub restore_token: bool,
    /// The store's keystore is the file one (no OS keychain).
    pub file_keystore: bool,
    /// Automatic sign-in at boot: `None` where it cannot be read here.
    pub auto_login: Option<bool>,
    /// The panic key.
    pub panic_key: KeyState,
    /// The panic key's system hot key (Windows; premortem-windows-4).
    pub hot_key: crate::hotkey::HotKey,
    /// The window host is running, which shows the indicator; `false` for the
    /// terminal host.
    pub window: bool,
    /// A window host started in background mode (§B.1.1): whether this
    /// process drew its sharing indicator's window (`Some(true)`), or has not,
    /// yet or at all (`Some(false)`). `None` for a host started otherwise,
    /// whose row follows [`Self::window`].
    pub indicator_drawn: Option<bool>,
    /// Some grant holds the administrator level (Windows).
    pub admin_grant: bool,
    /// The administrator helper task (Windows).
    pub helper: HelperPresence,
    /// The kind of Windows session the host runs in (audit
    /// premortem-windows-2); `Unknown` elsewhere.
    pub session: crate::session::SessionKind,
}

/// The rows these facts give; the others stay `Unknown`.
#[must_use]
pub fn rows(facts: &Facts) -> ReadinessSnapshot {
    let mut snap = ReadinessSnapshot::unknown();
    // Capture and input: on Wayland the portal asks once and the grant is kept;
    // elsewhere (X11, Windows) no permission is needed. A missing grant is a
    // warning, never a refusal (`HOST_NOT_READY` is for a capture that cannot
    // work).
    let (capture, input) = if facts.wayland && !facts.restore_token {
        let why = "no screen-sharing grant is kept yet: the desktop asks once, at the first \
                   session, and someone must answer it"
            .to_owned();
        (Probe::Warn(why.clone()), Probe::Warn(why))
    } else {
        (Probe::Ok, Probe::Ok)
    };
    snap.capture = capture;
    snap.input = input;
    snap.auto_login = match facts.auto_login {
        Some(true) => Probe::Ok,
        Some(false) => Probe::Warn(
            "automatic sign-in is off: after a restart nobody is signed in, so this computer \
             cannot be reached until someone signs in (Tornect never turns it on)"
                .to_owned(),
        ),
        None => Probe::Unknown,
    };
    snap.keystore = if facts.file_keystore {
        Probe::Warn(
            "the keys are kept in a file, not in the system's keychain: passwords must be \
             stronger (or generated)"
                .to_owned(),
        )
    } else {
        Probe::Ok
    };
    snap.panic_key = crate::hotkey::probe(facts.panic_key, facts.hot_key);
    snap.consent_indicator = indicator_row(facts.window, facts.indicator_drawn);
    // A warning off the console, never a refusal (premortem-windows-2).
    snap.console_owner = crate::session::readiness_probe(facts.session);
    snap.admin_helper = match (facts.admin_grant, facts.helper) {
        (false, _) => Probe::Ok,
        (true, HelperPresence::Registered) => Probe::Ok,
        (true, HelperPresence::Absent) => Probe::Fail(
            "administrator helper not registered: unattended sessions at the administrator \
             level start without it"
                .to_owned(),
        ),
        (true, HelperPresence::Unreadable) => Probe::Warn(
            "whether the administrator helper is registered could not be read".to_owned(),
        ),
    };
    snap
}

/// What the row "indicator shown" says while a window host started in
/// background mode has not drawn its sharing indicator's window (§B.1.1).
pub const INDICATOR_NOT_SHOWN: &str = "not shown yet: Tornect started in the background and has \
     not drawn its sharing indicator yet, so it refuses unattended sessions until it has";

/// The row "indicator shown" (§B.8.7.1 ⑥, §B.1.1). Outside background mode
/// (`background` is `None`) the window host's indicator is a window on top and
/// the terminal host's is its terminal's lines. In background mode it passes
/// once this process drew its indicator's window, and warns until then; the
/// host's own gate refuses unattended sessions meanwhile, as this row alone
/// never does (§B.8.14).
#[must_use]
pub fn indicator_row(window: bool, background: Option<bool>) -> Probe {
    match background {
        Some(true) => Probe::Ok,
        Some(false) => Probe::Warn(INDICATOR_NOT_SHOWN.to_owned()),
        None if window => Probe::Ok,
        None => Probe::Warn(
            "no window: the sharing indicator is this terminal's lines, not a window on top"
                .to_owned(),
        ),
    }
}

/// Read the facts of this computer for a host whose home is `state_dir`.
#[must_use]
pub fn facts_now(
    state_dir: &Path,
    restore_token: &Path,
    file_keystore: bool,
    window: bool,
    indicator_drawn: Option<bool>,
    admin_grant: bool,
) -> Facts {
    let _ = state_dir;
    Facts {
        wayland: wayland(),
        restore_token: restore_token.exists(),
        file_keystore,
        auto_login: auto_login(),
        panic_key: crate::hotkey::state(),
        hot_key: crate::hotkey::hot_key(),
        window,
        indicator_drawn,
        admin_grant,
        helper: if admin_grant {
            crate::helper_task::presence_now()
        } else {
            HelperPresence::Absent
        },
        session: crate::session::current(),
    }
}

/// Whether this session's desktop is Wayland.
fn wayland() -> bool {
    cfg!(target_os = "linux")
        && (std::env::var_os("WAYLAND_DISPLAY").is_some()
            || std::env::var("XDG_SESSION_TYPE").is_ok_and(|t| t == "wayland"))
}

/// GDM's automatic sign-in (`/etc/gdm3/custom.conf` or `/etc/gdm/custom.conf`,
/// `[daemon] AutomaticLoginEnable`); `None` elsewhere or when it cannot be read.
fn auto_login() -> Option<bool> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    ["/etc/gdm3/custom.conf", "/etc/gdm/custom.conf"]
        .iter()
        .find_map(|path| std::fs::read_to_string(path).ok())
        .map(|text| gdm_auto_login(&text))
}

/// `AutomaticLoginEnable` of GDM's `[daemon]` section: on only when `true`.
fn gdm_auto_login(text: &str) -> bool {
    let mut daemon = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            daemon = line.eq_ignore_ascii_case("[daemon]");
        } else if daemon
            && let Some((key, value)) = line.split_once('=')
            && key.trim() == "AutomaticLoginEnable"
        {
            return value.trim().eq_ignore_ascii_case("true");
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> Facts {
        Facts {
            wayland: false,
            restore_token: false,
            file_keystore: false,
            auto_login: Some(true),
            panic_key: KeyState::Bound,
            hot_key: crate::hotkey::HotKey::NotApplicable,
            window: true,
            indicator_drawn: None,
            admin_grant: false,
            helper: HelperPresence::Absent,
            session: crate::session::SessionKind::Unknown,
        }
    }

    /// The probes' logic on fakes: each fact gives its row; no row these
    /// probes read ever gives `HOST_NOT_READY`, whose causes are a capture or
    /// input that cannot work, the lock and another user on the console
    /// (§B.8.14), which stay `Unknown` here.
    #[test]
    fn probe_rows_follow_the_facts_and_never_refuse_a_session() {
        let ok = rows(&facts());
        assert_eq!(ok.capture, Probe::Ok);
        assert_eq!(ok.input, Probe::Ok);
        assert_eq!(ok.auto_login, Probe::Ok);
        assert_eq!(ok.keystore, Probe::Ok);
        assert_eq!(ok.panic_key, Probe::Ok);
        assert_eq!(ok.consent_indicator, Probe::Ok);
        assert_eq!(ok.admin_helper, Probe::Ok);
        for unread in [
            &ok.os_password,
            &ok.idle_lock,
            &ok.lock_state,
            &ok.console_owner,
            &ok.tor_self_connect,
        ] {
            assert_eq!(*unread, Probe::Unknown);
        }

        let mut f = facts();
        f.wayland = true;
        assert!(
            matches!(rows(&f).capture, Probe::Warn(_)),
            "no grant kept yet"
        );
        assert!(matches!(rows(&f).input, Probe::Warn(_)));
        f.restore_token = true;
        assert_eq!(rows(&f).capture, Probe::Ok);

        let mut f = facts();
        f.auto_login = Some(false);
        assert!(matches!(rows(&f).auto_login, Probe::Warn(_)));
        f.auto_login = None;
        assert_eq!(rows(&f).auto_login, Probe::Unknown);
        f.file_keystore = true;
        assert!(matches!(rows(&f).keystore, Probe::Warn(_)));
        // premortem-windows-4: the hook alone, its hot key held elsewhere.
        f.hot_key = crate::hotkey::HotKey::Taken;
        assert!(matches!(rows(&f).panic_key, Probe::Warn(_)), "hook only");
        // Both paths warn too: the hot key only ends sessions.
        f.hot_key = crate::hotkey::HotKey::Registered;
        assert!(matches!(rows(&f).panic_key, Probe::Warn(_)), "hot key");
        f.hot_key = crate::hotkey::HotKey::NotApplicable;
        assert_eq!(rows(&f).panic_key, Probe::Ok);
        f.panic_key = KeyState::Unavailable;
        assert_eq!(
            rows(&f).panic_key,
            Probe::Fail("Panic key: unavailable".to_owned())
        );
        f.window = false;
        assert!(matches!(rows(&f).consent_indicator, Probe::Warn(_)));
        // The administrator helper, only while an admin grant exists.
        f.helper = HelperPresence::Absent;
        assert_eq!(rows(&f).admin_helper, Probe::Ok);
        f.admin_grant = true;
        assert!(matches!(rows(&f).admin_helper, Probe::Fail(_)));
        f.helper = HelperPresence::Unreadable;
        assert!(matches!(rows(&f).admin_helper, Probe::Warn(_)));
        f.helper = HelperPresence::Registered;
        assert_eq!(rows(&f).admin_helper, Probe::Ok);

        // Every combination: none of these rows refuses a session.
        for wayland in [false, true] {
            for token in [false, true] {
                for panic_key in [KeyState::NotTried, KeyState::Bound, KeyState::Unavailable] {
                    for helper in [
                        HelperPresence::Absent,
                        HelperPresence::Registered,
                        HelperPresence::Unreadable,
                    ] {
                        let snap = rows(&Facts {
                            wayland,
                            restore_token: token,
                            file_keystore: true,
                            auto_login: Some(false),
                            panic_key,
                            hot_key: crate::hotkey::HotKey::Taken,
                            window: false,
                            indicator_drawn: None,
                            admin_grant: true,
                            helper,
                            session: crate::session::SessionKind::RemoteDisconnected,
                        });
                        assert_eq!(snap.host_not_ready_cause(), None);
                    }
                }
            }
        }
    }

    /// §B.1.1: only a window host started in background mode reads the row
    /// "indicator shown" from its indicator's first frame. A window started
    /// by hand keeps the row as before (its window is up, with its banner),
    /// and so does the terminal host; a background start that has not drawn
    /// its indicator warns with its own text, never the terminal's. None of
    /// these rows refuses a session by itself (§B.8.14).
    #[test]
    fn a_window_started_by_hand_keeps_its_indicator_row() {
        let by_hand = rows(&facts());
        assert_eq!(by_hand.consent_indicator, Probe::Ok);
        assert_eq!(indicator_row(true, None), Probe::Ok);
        let terminal = indicator_row(false, None);
        assert_eq!(
            terminal,
            Probe::Warn(
                "no window: the sharing indicator is this terminal's lines, not a window on top"
                    .to_owned()
            )
        );

        let mut f = facts();
        f.indicator_drawn = Some(false);
        let pending = rows(&f).consent_indicator;
        assert_eq!(pending, Probe::Warn(INDICATOR_NOT_SHOWN.to_owned()));
        assert_ne!(pending, terminal, "not the terminal's text");
        f.window = false;
        assert_eq!(rows(&f).consent_indicator, pending, "the fact decides");
        f.indicator_drawn = Some(true);
        assert_eq!(rows(&f).consent_indicator, Probe::Ok);
        for drawn in [None, Some(false), Some(true)] {
            f.indicator_drawn = drawn;
            assert_eq!(rows(&f).host_not_ready_cause(), None);
        }
    }

    /// premortem-windows-2: the row "Console owner" follows the Windows
    /// session's kind, a warning in a Remote Desktop session (and in one no
    /// one is connected to), never a refusal; unknown where it cannot be
    /// told, as before.
    #[test]
    fn the_console_owner_row_follows_the_session_and_never_refuses() {
        use crate::session::SessionKind;
        let mut f = facts();
        assert_eq!(rows(&f).console_owner, Probe::Unknown);
        f.session = SessionKind::Console;
        assert_eq!(rows(&f).console_owner, Probe::Ok);
        for kind in [
            SessionKind::RemoteConnected,
            SessionKind::RemoteDisconnected,
            SessionKind::Remote,
            SessionKind::Disconnected,
        ] {
            f.session = kind;
            let snap = rows(&f);
            assert!(
                matches!(&snap.console_owner, Probe::Warn(text) if !text.is_empty()),
                "{kind:?}: {:?}",
                snap.console_owner
            );
            assert_eq!(snap.host_not_ready_cause(), None, "{kind:?}");
        }
    }

    /// GDM's automatic sign-in: on only in `[daemon]` with `true`.
    #[test]
    fn gdm_auto_login_is_read_from_its_daemon_section() {
        assert!(gdm_auto_login(
            "[daemon]\nAutomaticLoginEnable = True\nAutomaticLogin=a\n"
        ));
        assert!(!gdm_auto_login("[daemon]\n#AutomaticLoginEnable=true\n"));
        assert!(!gdm_auto_login("[security]\nAutomaticLoginEnable=true\n"));
        assert!(!gdm_auto_login("[daemon]\nAutomaticLoginEnable=false\n"));
        assert!(!gdm_auto_login(""));
    }
}
