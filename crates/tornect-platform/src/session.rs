//! Which kind of Windows session this process runs in (audits
//! premortem-windows-2 and platform-windows-elevation-3): the one at the
//! computer's screen (the console), a Remote Desktop session with its client
//! connected or not, or a session no one is connected to that is not a
//! Remote Desktop one (left by switching user). The classification is
//! [`classify`], a plain function of what Windows answered ([`SessionFacts`],
//! tested on every OS); [`current`] reads the facts on Windows
//! (NEEDS-DEVICE(windows)) and is [`SessionKind::Unknown`] elsewhere.
//!
//! What Microsoft documents and this module relies on
//! (`docs/research/windows-beta-fixes.md`, "What the code may rely on"):
//! `ProcessIdToSessionId` equal to `WTSGetActiveConsoleSessionId` means the
//! session is at the physical console (`0xFFFF_FFFF` is no console session
//! right now: unknown); a Remote Desktop session is told by
//! `WTSClientProtocolType` 2, `GetSystemMetrics(SM_REMOTESESSION)`, or, for
//! RemoteFX, a `GlassSessionId` other than this session's; whether a client
//! is connected only by `WTSConnectState` (`wtsapi32.dll`, loaded at run time
//! from the system folder, so `tornect.exe` imports no new DLL; missing, the
//! state is unknown and nothing stops). `WTSDisconnected` alone does not mean
//! Remote Desktop: a session left by switching user is disconnected too.
//! `OpenInputDesktop` does not fail in a disconnected session, so the
//! secure-desktop probe cannot tell this.
//!
//! The kind decides words only: the readiness row "Console owner" (a warning,
//! never a refusal), `tornect doctor`, and which notice an unreachable
//! screen gets. Whether capture or input work in a disconnected session is
//! not documented for GDI or `SendInput`; the capture's own outage detection
//! decides whether there is an outage. A disconnected session counts as
//! locked for everything that pauses while locked ([`counts_as_locked`]).

use tornect_core::unattended::readiness::Probe;

/// `WTS_CONNECTSTATE_CLASS` values (`wtsapi32.h`) the classification reads.
mod connect_state {
    /// A user is signed in and connected.
    pub(super) const ACTIVE: i32 = 0;
    /// The session is connected to a client.
    pub(super) const CONNECTED: i32 = 1;
    /// Connecting.
    pub(super) const CONNECT_QUERY: i32 = 2;
    /// Shadowing another session.
    pub(super) const SHADOW: i32 = 3;
    /// Signed in, but no client is connected.
    pub(super) const DISCONNECTED: i32 = 4;
}

/// `WTSClientProtocolType`'s value for the RDP protocol.
const PROTOCOL_RDP: u16 = 2;
/// `WTSClientProtocolType`'s value for the console session.
const PROTOCOL_CONSOLE: u16 = 0;

/// What Windows answered about this process's session; `None` where a call
/// failed or is not there.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionFacts {
    /// This process's session (`ProcessIdToSessionId`).
    pub own: Option<u32>,
    /// The session at the physical console (`WTSGetActiveConsoleSessionId`;
    /// `None` for its `0xFFFF_FFFF`, no session there right now).
    pub console: Option<u32>,
    /// `GetSystemMetrics(SM_REMOTESESSION)` was nonzero.
    pub remote_metric: bool,
    /// `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\GlassSessionId`.
    pub glass: Option<u32>,
    /// `WTSQuerySessionInformationW(WTSConnectState)`.
    pub connect_state: Option<i32>,
    /// `WTSQuerySessionInformationW(WTSClientProtocolType)`.
    pub protocol: Option<u16>,
}

/// The kind of this process's Windows session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    /// At the computer's own screen and keyboard.
    Console,
    /// A Remote Desktop session whose client is connected.
    RemoteConnected,
    /// A Remote Desktop session no client is connected to (its window was
    /// closed or the connection dropped).
    RemoteDisconnected,
    /// A Remote Desktop session whose connection could not be read.
    Remote,
    /// Not a Remote Desktop session, and no one is connected to it: it is
    /// not the one at the computer's screen (left by switching user).
    Disconnected,
    /// Could not be told (or not Windows).
    Unknown,
}

impl SessionKind {
    /// A Remote Desktop session, connected or not.
    #[must_use]
    pub fn remote(self) -> bool {
        matches!(
            self,
            Self::RemoteConnected | Self::RemoteDisconnected | Self::Remote
        )
    }

    /// No one is connected to the session.
    #[must_use]
    pub fn disconnected(self) -> bool {
        matches!(self, Self::RemoteDisconnected | Self::Disconnected)
    }
}

/// The kind of session `facts` describe. At the console when this session is
/// the console's; else Remote Desktop where the protocol, the system metric
/// or (while connected) RemoteFX's `GlassSessionId` says so, with the
/// connection from the connect state; a disconnected session that is not a
/// Remote Desktop one is [`SessionKind::Disconnected`]. What contradicts
/// itself, or says too little, is [`SessionKind::Unknown`].
#[must_use]
pub fn classify(facts: &SessionFacts) -> SessionKind {
    use connect_state::{ACTIVE, CONNECT_QUERY, CONNECTED, DISCONNECTED, SHADOW};
    if let (Some(own), Some(console)) = (facts.own, facts.console)
        && own == console
    {
        return SessionKind::Console;
    }
    let disconnected = facts.connect_state == Some(DISCONNECTED);
    let connected = matches!(
        facts.connect_state,
        Some(ACTIVE | CONNECTED | CONNECT_QUERY | SHADOW)
    );
    // Microsoft's RemoteFX check: a remote session that the system metric
    // calls local has another id than the local session's.
    let glass_remote = matches!((facts.glass, facts.own), (Some(g), Some(o)) if g != o);
    let remote =
        facts.protocol == Some(PROTOCOL_RDP) || facts.remote_metric || (connected && glass_remote);
    match (remote, disconnected, connected) {
        (true, true, _) => SessionKind::RemoteDisconnected,
        (true, false, true) => SessionKind::RemoteConnected,
        (true, false, false) => SessionKind::Remote,
        (false, true, _) => SessionKind::Disconnected,
        // The console's own protocol while the console's id could not be
        // read (attaching or detaching).
        (false, false, true)
            if facts.console.is_none() && facts.protocol == Some(PROTOCOL_CONSOLE) =>
        {
            SessionKind::Console
        }
        _ => SessionKind::Unknown,
    }
}

/// This process's session now: [`classify`] of what Windows answers
/// (NEEDS-DEVICE(windows)); [`SessionKind::Unknown`] on other systems.
#[must_use]
pub fn current() -> SessionKind {
    #[cfg(windows)]
    {
        classify(&crate::win::session_facts())
    }
    #[cfg(not(windows))]
    {
        SessionKind::Unknown
    }
}

/// A `WTSConnectState` answer's value: the first four bytes, in this
/// machine's order (a C `int`).
#[must_use]
pub fn connect_state_of(bytes: &[u8]) -> Option<i32> {
    Some(i32::from_ne_bytes(bytes.get(..4)?.try_into().ok()?))
}

/// A `WTSClientProtocolType` answer's value: the first two bytes (a
/// `USHORT`).
#[must_use]
pub fn protocol_of(bytes: &[u8]) -> Option<u16> {
    Some(u16::from_ne_bytes(bytes.get(..2)?.try_into().ok()?))
}

/// Whether the computer counts as locked for what pauses while it is
/// (files and the clipboard): a secure screen as `secure` read it, or a
/// session no one is connected to, which shows the sign-in screen when
/// someone returns. An unreadable `secure` stays unreadable unless the
/// session is disconnected.
#[must_use]
pub fn counts_as_locked(secure: Option<bool>, kind: SessionKind) -> Option<bool> {
    if kind.disconnected() {
        Some(true)
    } else {
        secure
    }
}

/// What a Remote Desktop session asks of the person (the readiness row and
/// `tornect doctor`): only what Microsoft confirms or what is harmless as
/// advice.
pub const REMOTE_ADVICE: &str = "sharing needs the Remote Desktop window to stay connected: keep \
     it open and not minimised. Ctrl+Alt+End belongs to Remote Desktop there, so end sessions \
     with the Stop button or set another panic key";

/// The readiness row "Console owner" (§B.8.7.1 ⑥, sourced per §B.8.8 from
/// `WTSGetActiveConsoleSessionId`): green at the console, a warning in any
/// other session (never a refusal: it raises the badge only), unknown where
/// it cannot be told.
#[must_use]
pub fn readiness_probe(kind: SessionKind) -> Probe {
    match kind {
        SessionKind::Console => Probe::Ok,
        SessionKind::RemoteConnected | SessionKind::Remote => {
            Probe::Warn(format!("a Remote Desktop session: {REMOTE_ADVICE}"))
        }
        SessionKind::RemoteDisconnected => Probe::Warn(format!(
            "a Remote Desktop session no one is connected to: {REMOTE_ADVICE}"
        )),
        SessionKind::Disconnected => Probe::Warn(
            "this Windows session is not the one at the computer's screen, and no one is \
             connected to it"
                .to_owned(),
        ),
        SessionKind::Unknown => Probe::Unknown,
    }
}

/// `tornect doctor`'s lines for the Windows session.
#[must_use]
pub fn doctor_lines(kind: SessionKind) -> Vec<String> {
    let first = match kind {
        SessionKind::Console => "at this computer's own screen (the console)",
        SessionKind::RemoteConnected => "Remote Desktop, connected",
        SessionKind::RemoteDisconnected => "Remote Desktop, no one connected to it",
        SessionKind::Remote => "Remote Desktop",
        SessionKind::Disconnected => {
            "not the one at the computer's screen, and no one connected to it"
        }
        SessionKind::Unknown => "unknown",
    };
    let mut lines = vec![format!("windows session: {first}")];
    if kind.remote() {
        lines.push(format!("  {REMOTE_ADVICE}"));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(own: u32, console: Option<u32>) -> SessionFacts {
        SessionFacts {
            own: Some(own),
            console,
            ..SessionFacts::default()
        }
    }

    /// The session at the console is the console, whatever else is said.
    #[test]
    fn the_consoles_own_session_is_the_console() {
        let mut f = facts(1, Some(1));
        assert_eq!(classify(&f), SessionKind::Console);
        f.connect_state = Some(connect_state::ACTIVE);
        f.protocol = Some(PROTOCOL_CONSOLE);
        assert_eq!(classify(&f), SessionKind::Console);
        // Without the console's id, the console protocol while connected.
        let mut f = facts(1, None);
        f.connect_state = Some(connect_state::ACTIVE);
        f.protocol = Some(PROTOCOL_CONSOLE);
        assert_eq!(classify(&f), SessionKind::Console);
    }

    /// premortem-windows-2: a Remote Desktop session, connected, then its
    /// window closed: the connect state tells the two apart, and the RDP
    /// protocol, the system metric or RemoteFX's glass id each say
    /// Remote Desktop.
    #[test]
    fn a_remote_desktop_session_is_told_connected_or_not() {
        for remote in ["protocol", "metric"] {
            let mut f = facts(2, Some(1));
            match remote {
                "protocol" => f.protocol = Some(PROTOCOL_RDP),
                _ => f.remote_metric = true,
            }
            f.connect_state = Some(connect_state::ACTIVE);
            assert_eq!(classify(&f), SessionKind::RemoteConnected, "{remote}");
            f.connect_state = Some(connect_state::DISCONNECTED);
            assert_eq!(classify(&f), SessionKind::RemoteDisconnected, "{remote}");
            f.connect_state = None;
            assert_eq!(classify(&f), SessionKind::Remote, "{remote}");
        }
        // RemoteFX: the metric says local, the glass id is another session's.
        let mut f = facts(2, Some(1));
        f.glass = Some(1);
        f.connect_state = Some(connect_state::ACTIVE);
        assert_eq!(classify(&f), SessionKind::RemoteConnected);
        f.glass = Some(2);
        assert_eq!(classify(&f), SessionKind::Unknown, "glass is this session");
        // The console's id unreadable (attaching): RDP is still RDP.
        let mut f = facts(2, None);
        f.protocol = Some(PROTOCOL_RDP);
        f.connect_state = Some(connect_state::DISCONNECTED);
        assert_eq!(classify(&f), SessionKind::RemoteDisconnected);
    }

    /// Microsoft: `WTSDisconnected` also describes a session left by
    /// switching user. Without a Remote Desktop sign it is not called one,
    /// and the glass id, which differs for any session off the screen, does
    /// not make it one.
    #[test]
    fn a_disconnected_session_is_not_called_remote_desktop_without_a_sign() {
        let mut f = facts(2, Some(3));
        f.connect_state = Some(connect_state::DISCONNECTED);
        f.protocol = Some(PROTOCOL_CONSOLE);
        f.glass = Some(3);
        assert_eq!(classify(&f), SessionKind::Disconnected);
        assert!(!classify(&f).remote());
        assert!(classify(&f).disconnected());
    }

    /// What says too little, or contradicts itself, is unknown: nothing read,
    /// or a connected session off the console with no Remote Desktop sign.
    #[test]
    fn too_little_is_unknown() {
        assert_eq!(classify(&SessionFacts::default()), SessionKind::Unknown);
        let mut f = facts(2, Some(1));
        assert_eq!(classify(&f), SessionKind::Unknown);
        f.connect_state = Some(connect_state::ACTIVE);
        f.protocol = Some(PROTOCOL_CONSOLE);
        assert_eq!(classify(&f), SessionKind::Unknown);
        f.connect_state = Some(5); // WTSIdle
        assert_eq!(classify(&f), SessionKind::Unknown);
    }

    /// The answers' bytes: four for the connect state, two for the protocol;
    /// a short answer is no answer.
    #[test]
    fn the_answers_are_read_from_their_bytes() {
        assert_eq!(connect_state_of(&4i32.to_ne_bytes()), Some(4));
        assert_eq!(connect_state_of(&[0, 0]), None);
        assert_eq!(protocol_of(&2u16.to_ne_bytes()), Some(2));
        assert_eq!(protocol_of(&[2]), None);
        assert_eq!(protocol_of(&[2, 0, 9, 9]), Some(u16::from_ne_bytes([2, 0])));
    }

    /// platform-windows-elevation-3: a disconnected session counts as locked
    /// (the services pause), whatever the secure-desktop probe read, which in
    /// a disconnected session reads the desktop of the next connection; other
    /// kinds keep the probe's reading.
    #[test]
    fn a_disconnected_session_counts_as_locked() {
        for secure in [None, Some(false), Some(true)] {
            assert_eq!(
                counts_as_locked(secure, SessionKind::RemoteDisconnected),
                Some(true)
            );
            assert_eq!(
                counts_as_locked(secure, SessionKind::Disconnected),
                Some(true)
            );
            for kind in [
                SessionKind::Console,
                SessionKind::RemoteConnected,
                SessionKind::Remote,
                SessionKind::Unknown,
            ] {
                assert_eq!(counts_as_locked(secure, kind), secure, "{kind:?}");
            }
        }
    }

    /// The readiness row warns in every session but the console's, never
    /// fails (a warning raises the badge and refuses nothing), and says
    /// Remote Desktop only for a Remote Desktop session.
    #[test]
    fn the_console_owner_row_warns_off_the_console_and_never_refuses() {
        assert_eq!(readiness_probe(SessionKind::Console), Probe::Ok);
        assert_eq!(readiness_probe(SessionKind::Unknown), Probe::Unknown);
        for kind in [
            SessionKind::RemoteConnected,
            SessionKind::RemoteDisconnected,
            SessionKind::Remote,
            SessionKind::Disconnected,
        ] {
            let Probe::Warn(text) = readiness_probe(kind) else {
                panic!("{kind:?} does not warn");
            };
            assert_eq!(text.contains("Remote Desktop"), kind.remote(), "{text}");
            assert!(
                text.chars().count() <= tornect_core::unattended::readiness::MAX_PROBE_MESSAGE,
                "{kind:?}: the IPC decoder would cut it"
            );
        }
        assert!(REMOTE_ADVICE.contains("not minimised"));
        assert!(!REMOTE_ADVICE.contains("tscon"));
    }

    /// `tornect doctor` names the kind; a Remote Desktop session adds the
    /// advice.
    #[test]
    fn doctor_names_the_kind_and_advises_remote_desktop() {
        assert_eq!(
            doctor_lines(SessionKind::Console),
            ["windows session: at this computer's own screen (the console)"]
        );
        let lines = doctor_lines(SessionKind::RemoteDisconnected);
        assert_eq!(
            lines[0],
            "windows session: Remote Desktop, no one connected to it"
        );
        assert!(lines[1].contains("Ctrl+Alt+End belongs to Remote Desktop"));
        assert_eq!(doctor_lines(SessionKind::Disconnected).len(), 1);
    }
}
