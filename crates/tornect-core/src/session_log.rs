//! Local, append-only audit log of consent and session events
//! (`docs/PLAN.md` §B.6: "all session starts/ends logged locally"; §B.8.13 for the
//! unattended events, the hash chain and the rotation).
//!
//! One JSON object per line so it is greppable and survives partial writes. Every
//! line written by this module carries two chain members appended *after* the
//! record's own fields: `prev` (SHA-256 of the previous line, `null` for the first
//! line ever) and `tag` (`HMAC-SHA256(K_log, line_without_tag)`, `null` while no
//! `K_master` exists). Readers of [`SessionRecord`] ignore both members (serde skips
//! unknown keys), so the record types stay independent of the chain.
//!
//! Ordering rule (§B.8.13): a line is appended and fsynced *before* the store head
//! is written; [`SessionLog::append_chained`] returns the line hash for that write.

use std::io::{BufRead as _, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hmac::{Hmac, KeyInit as _, Mac as _};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::id::DeviceId;

/// Rotate `sessions.log` once it reaches this size (§B.8.13: 10 MiB × 10).
pub const ROTATE_AT_BYTES: u64 = 10 * 1024 * 1024;
/// Number of rotated files kept (`sessions.log.1` … `sessions.log.9` plus the live file).
pub const ROTATE_KEEP: u32 = 9;
/// Bytes read from the end of the file to find its last line before every append (a
/// line is a few hundred bytes; a longer tail falls back to a full read).
const TAIL_WINDOW: u64 = 64 * 1024;

/// How long an append waits for another writer's lock on the log
/// ([`SessionLog::append_chained`]); a writer holds it for one append, a few
/// milliseconds around an fsync. Past it the append fails and writes nothing.
pub const APPEND_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

/// How long an append waits once a wait for the same log ran out in this
/// process, until one gets the lock again: a holder that stopped (Ctrl+Z)
/// holds the lock until it goes on, and the host's loops must not wait
/// [`APPEND_LOCK_WAIT`] on it at every line.
pub const STALLED_LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(100);

/// What happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionEvent {
    /// A device asked to pair.
    PairRequested,
    /// The user accepted a pairing (SAS confirmed).
    PairAccepted,
    /// The user rejected a pairing.
    PairRejected,
    /// A paired device was removed on this host (*Remove device*; `by`, the
    /// peer and its pinned label): it pairs again, comparing a code, before
    /// another session.
    DeviceUnpaired,
    /// A paired device asked for a session.
    SessionRequested,
    /// A session began streaming.
    SessionStarted,
    /// A session ended (either side, or error).
    SessionEnded,
    /// The user (or policy) denied a session.
    SessionDenied,
    /// An unattended-access authentication attempt failed (post-PAKE, per attempt).
    UnattendedAuthFailed,
    /// An unattended-access authentication succeeded (post-PAKE, per attempt).
    UnattendedAuthSucceeded,
    /// A grant entered hard lock (consecutive ladder or lifetime budget, §B.8.5.1).
    UnattendedHardLock,
    /// The host user hit the panic key.
    PanicDisconnect,
    /// The host identity was rotated; all pairings invalidated.
    HostIdRotated,
    /// A pre-PAKE reject (rate-aggregated: one line per reason per device per 60 s, `count`).
    UnattendedRejected,
    /// `AUTH_CHALLENGE` written after a charge (§B.8.5.1).
    UnattendedChallengeIssued,
    /// A grant was unlocked (locally with re-auth, or by a remote admin `unlock`).
    UnattendedUnlock,
    /// A grant was suspended (`reason`: `local_block` · `panic` · `admin` · `local`; `by` for `local`).
    UnattendedSuspended,
    /// A grant was resumed locally (re-auth).
    UnattendedResumed,
    /// The local user pressed **Block** during the block window.
    UnattendedBlockedByLocalUser,
    /// A grant was created.
    GrantCreated,
    /// A grant's policy changed.
    GrantChanged,
    /// A disabled grant was enabled again (re-auth).
    GrantEnabled,
    /// A grant was disabled (`by`: ui · cli · import · restore).
    GrantDisabled,
    /// A grant was revoked.
    GrantRevoked,
    /// A grant expired.
    GrantExpired,
    /// An expired grant's auth record was pruned (30 d after expiry).
    GrantPruned,
    /// Autostart was installed or removed (`by`).
    AutostartChanged,
    /// Unattended access was turned on host-wide.
    UnattendedEnabled,
    /// Unattended access was turned off host-wide (master off).
    UnattendedDisabled,
    /// Unattended access was paused (`detail` carries the end).
    UnattendedPaused,
    /// A grant password was set or changed (new OPAQUE registration).
    PasswordSet,
    /// A remote admin request was executed or refused (`op`, `ok`).
    AdminRequest,
    /// The emergency stop code was presented: master off + revoke all.
    EmergencyStop,
    /// A backup was exported (`by`, `path`).
    BackupExported,
    /// A consent popup was suppressed because a remote session was live.
    PopupSuppressedRemoteSession,
    /// The mutation guard refused an operation (`code` = the `G_*` code).
    GrantMutationRefused,
    /// The unattended store failed to load (fail closed).
    StoreLoadFailed,
    /// The wall clock went backwards (rate-aggregated).
    ClockAnomaly,
    /// A post-PAKE session was refused because the host is not ready (`cause`).
    HostNotReady,
    /// A session is about to end (`in_s`, `reason`).
    SessionEndingSoon,
    /// The administrator helper of a session connected and passed its
    /// checks (§B.8.7.5; r7, M-FEAT-3).
    AdminHelperStarted,
    /// The administrator helper of a session stopped (`reason`).
    AdminHelperStopped,
    /// The administrator helper could not be started or attached
    /// (`reason`): the session got no administrator access.
    AdminHelperFailed,
    /// Client side: one unattended connect or admin command of this device
    /// (§B.8.10): the host's pinned device and label, the outcome (`reason`),
    /// and for a session its id, mode and `elevation`; for a command `op`, `ok`.
    UnattendedConnect,
    /// `tornect install` (§B.1.1; `by`): logged by the guard before the first
    /// file is written.
    Installed,
    /// `tornect uninstall` (§B.1.1; `by`): logged by the guard before the first
    /// file is removed.
    Uninstalled,
    /// Host side: a file the other computer sent was verified and put in
    /// place (design `services` §2.5): `path` holds the name it was stored
    /// under (sanitised, no folder), `detail` its size ([`SessionRecord::bytes`]).
    /// The Sessions page does not show it.
    FileReceived,
    /// Host side: the other computer copied a file of this computer: `path`
    /// holds this computer's own path of it, `detail` its size. The Sessions
    /// page does not show it.
    FileSent,
    /// Host side: this computer's user turned services off for one session
    /// (one way): `op` holds what was turned off, the `[services]` key names
    /// `clipboard`, `receive_files` and `browse_files` joined by commas.
    ServicesTurnedOff,
    /// Host side: a session's services ended: `detail` holds the counts
    /// ([`ServicesCounts::detail`]), `reason` the services stream's closing
    /// reason; never a name or any text.
    ServicesSummary,
    /// Host or viewer: a router port mapping of the direct path changed
    /// (design `direct` §3.6, §8.1): `detail` holds what happened and the
    /// protocol only ([`RouterPort::detail`]), never an address or a port.
    RouterPort,
}

/// What happened to a router port mapping of the direct path, for its
/// `router_port` line (design `direct` §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortChange {
    /// The router granted the mapping.
    Opened,
    /// The mapping was released.
    Closed,
    /// Releasing the mapping failed (it lapses with its lease).
    CloseFailed,
    /// A mapping an earlier run left was removed at start.
    LeftoverRemoved,
}

/// The protocol a router port mapping was made with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortVia {
    /// Port Control Protocol (RFC 6887).
    Pcp,
    /// NAT-PMP (RFC 6886).
    NatPmp,
    /// UPnP IGD.
    Upnp,
}

/// One `router_port` line's facts: the change and the protocol, fixed
/// words only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RouterPort {
    /// What happened.
    pub change: PortChange,
    /// With which protocol.
    pub via: PortVia,
}

impl RouterPort {
    /// The line's `detail`: `opened <via>`, `closed <via>`, `close-failed
    /// <via>` or `leftover-removed <via>`, where `<via>` is `pcp`,
    /// `nat-pmp` or `upnp`.
    #[must_use]
    pub fn detail(self) -> String {
        let change = match self.change {
            PortChange::Opened => "opened",
            PortChange::Closed => "closed",
            PortChange::CloseFailed => "close-failed",
            PortChange::LeftoverRemoved => "leftover-removed",
        };
        let via = match self.via {
            PortVia::Pcp => "pcp",
            PortVia::NatPmp => "nat-pmp",
            PortVia::Upnp => "upnp",
        };
        format!("{change} {via}")
    }
}

/// What a session's services carried, for its `services_summary` line:
/// counts and byte totals only, never a file name or any text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServicesCounts {
    /// Clipboard texts this computer received.
    pub clip_in: u32,
    /// Clipboard texts this computer sent.
    pub clip_out: u32,
    /// Files received.
    pub files_in: u32,
    /// Bytes of the files received.
    pub bytes_in: u64,
    /// Files sent.
    pub files_out: u32,
    /// Bytes of the files sent.
    pub bytes_out: u64,
    /// Chat messages received.
    pub chat_in: u32,
    /// Chat messages sent.
    pub chat_out: u32,
}

impl ServicesCounts {
    /// The counts as one `detail` value, every count named, in a fixed
    /// order: `clip_in=0 clip_out=0 files_in=0 bytes_in=0 files_out=0
    /// bytes_out=0 chat_in=0 chat_out=0`.
    #[must_use]
    pub fn detail(&self) -> String {
        let Self {
            clip_in,
            clip_out,
            files_in,
            bytes_in,
            files_out,
            bytes_out,
            chat_in,
            chat_out,
        } = self;
        format!(
            "clip_in={clip_in} clip_out={clip_out} files_in={files_in} bytes_in={bytes_in} \
             files_out={files_out} bytes_out={bytes_out} chat_in={chat_in} chat_out={chat_out}"
        )
    }
}

/// What the client may do.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    minicbor::Encode,
    minicbor::Decode,
)]
#[serde(rename_all = "snake_case")]
#[cbor(index_only)]
pub enum SessionMode {
    /// View and control.
    #[n(0)]
    Control,
    /// View only; input is dropped host-side.
    #[n(1)]
    ViewOnly,
}

impl SessionMode {
    /// The more restrictive of two modes (§B.8.4.1: `want_mode` is clamped host-side;
    /// a view-only grant plus a Control request yields view-only, never Control).
    #[must_use]
    pub fn most_restrictive(a: Self, b: Self) -> Self {
        if a == Self::ViewOnly || b == Self::ViewOnly {
            Self::ViewOnly
        } else {
            Self::Control
        }
    }

    /// Wire encoding of §B.8.4.1 (`0` control, `1` view-only).
    #[must_use]
    pub fn wire(self) -> u8 {
        match self {
            Self::Control => 0,
            Self::ViewOnly => 1,
        }
    }

    /// Decode the §B.8.4.1 wire byte.
    #[must_use]
    pub fn from_wire(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Control),
            1 => Some(Self::ViewOnly),
            _ => None,
        }
    }
}

/// How media flowed.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    minicbor::Encode,
    minicbor::Decode,
)]
#[serde(rename_all = "snake_case")]
#[cbor(index_only)]
pub enum TransportKind {
    /// Direct hole-punched QUIC.
    #[n(0)]
    Direct,
    /// Same LAN.
    #[n(1)]
    Lan,
    /// Relayed through the Tor circuit.
    #[n(2)]
    TorRelay,
}

/// What a session's direct-path phase came to, as the host records it (design
/// `direct` §3.6 and §8.1, decision M1-82: the measured punch success). Names,
/// a kind and a time only: no address or port is ever in it (decision M1-83).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PathSummary {
    /// `direct`, the name of the viewer's `TOR_FALLBACK` reason, `old-viewer`,
    /// `pin-refused` or `bind-refused` (fixed words, never peer text).
    pub outcome: String,
    /// The kind of the remote candidate that won (`host`, `srflx`, `mapped`,
    /// `prflx`); none when the session did not go direct.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winner: Option<String>,
    /// Whether the direct route is IPv6.
    #[serde(default)]
    pub ipv6: bool,
    /// Milliseconds from the accept to the direct claim or to `TOR_FALLBACK`.
    #[serde(default)]
    pub ms: u32,
    /// The direct link's counters, when a link ran (finding net-direct-5):
    /// the evidence a failed direct path leaves without debug logging.
    /// Optional, so a line without it reads as before and a reader that
    /// does not know it ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counts: Option<PathCounts>,
}

/// A direct link's counters as `sessions.log` keeps them ([`PathSummary`]):
/// counts and flags only, never an address, a port or an identifier.
/// Every field defaults, so a later build may add more.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default)]
pub struct PathCounts {
    /// Sends the OS refused, other than as too large.
    pub os_errors: u64,
    /// Sends the OS refused as too large for the path.
    pub os_too_large: u64,
    /// Sends the session socket's inner layer refused.
    pub inner_errors: u64,
    /// Datagrams sent to an IPv4 peer in v4-mapped form.
    pub v4_mapped_sends: u64,
    /// Datagrams dropped for want of an offered IPv6 source.
    pub no_source: u64,
    /// QUIC sends dropped: their destination was not validated.
    pub send_gated: u64,
    /// Received datagrams hidden from QUIC: their source was not validated.
    pub gated: u64,
    /// QUIC datagrams received from a validated source.
    pub quic_received: u64,
    /// Probe requests sent.
    pub requests_sent: u64,
    /// The peer's authenticated probe requests received.
    pub requests_received: u64,
    /// Addresses a round trip of this side's validated.
    pub validated: u64,
    /// The controlling side nominated an address.
    pub nominated: bool,
    /// The controlling side dialled.
    pub dialled: bool,
    /// Handshakes this side accepted that ended with a TLS alert.
    pub handshakes_refused: u64,
    /// A QUIC connection passed the peer check.
    pub established: bool,
    /// The side was in VPN mode: global remotes go only through a tunnel,
    /// or nowhere (finding net-direct-4).
    pub vpn_mode: bool,
    /// STUN servers this side skipped because their name gave no address:
    /// the lookup failed or was slow, or the cache lacked it (finding
    /// premortem-e2e-8). A fallback with this above zero and no
    /// server-reflexive candidate is a DNS failure, not a NAT one.
    pub stun_no_name: u64,
}

/// Who performed a local change (§B.8.9 `created_by`, §B.8.13 `by`).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    minicbor::Encode,
    minicbor::Decode,
)]
#[serde(rename_all = "snake_case")]
#[cbor(index_only)]
pub enum Actor {
    /// The desktop app.
    #[n(0)]
    Ui,
    /// `tornect unattended …` (over IPC or offline).
    #[n(1)]
    Cli,
    /// A backup import (§B.8.9: imported grants arrive disabled).
    #[n(2)]
    Import,
    /// The machine-id check of a moved state dir (§B.8.12: only ever *disables*).
    #[n(3)]
    Restore,
}

/// Block-window evidence carried by `session_started` lines (§B.8.13 `block`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockEvidence {
    /// The window elapsed without a Block.
    Elapsed,
    /// The local user pressed Block.
    Blocked,
    /// `block_window_s = 0`.
    Skipped,
}

/// One log line (the record part; the chain members `prev`/`tag` are appended by
/// [`SessionLog`] and ignored on read).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecord {
    /// RFC 3339 UTC timestamp.
    pub ts: String,
    /// Event kind.
    pub event: SessionEvent,
    /// Session identifier (hex), if the event belongs to a session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// The remote device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_device: Option<DeviceId>,
    /// The remote device's pinned pairing label (never the self-declared HELLO name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_name: Option<String>,
    /// Session mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<SessionMode>,
    /// The administrator level signed in `SESSION_ACCEPT` (r7, §B.8.13):
    /// written only for an administrator session, so a line at none reads as
    /// it did before the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elevation: Option<crate::levels::Elevation>,
    /// Whether this was an unattended (popup-less) session.
    #[serde(default)]
    pub unattended: bool,
    /// Media transport, once known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<TransportKind>,
    /// Free-text detail (reason, error, duration).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Grant id (hex, distinct from `peer_device`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<String>,
    /// Who performed a local change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<Actor>,
    /// Reason code or name (suspension reason, `BYE` reason, ending reason).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Failure counter snapshot (consecutive failures).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failures: Option<u32>,
    /// Lock length armed by a failure, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_secs: Option<u32>,
    /// Aggregated count (`unattended_rejected`, `clock_anomaly`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u32>,
    /// How many distinct device keys a host-wide aggregated reject counted
    /// (no `peer_device` on such a line), at most
    /// [`RejectAggregator::MAX_DISTINCT`]: that value reads "at least".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distinct: Option<u32>,
    /// Block-window evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block: Option<BlockEvidence>,
    /// Who ended a session (`user` · `panic` · `admin` · `policy` · …).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_by: Option<String>,
    /// Whether a remote session was live while this happened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub during_remote_session: Option<bool>,
    /// Error code (`G_*` for `grant_mutation_refused`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<u16>,
    /// Cause byte (`host_not_ready`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause: Option<u8>,
    /// Seconds until the event (`session_ending_soon`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_s: Option<u32>,
    /// Operation name (`admin_request`, `grant_mutation_refused`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
    /// Whether the operation succeeded (`admin_request`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    /// File path (`backup_exported`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// What a session's direct-path phase came to (`session_ended`; design
    /// `direct` §8.1, which names it `path`: that key already holds
    /// `backup_exported`'s file path, so this one is `path_summary`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_summary: Option<PathSummary>,
}

impl SessionRecord {
    /// A record for `event` stamped with the current UTC time.
    #[must_use]
    pub fn now(event: SessionEvent) -> Self {
        let ts = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());
        Self::with_ts(ts, event)
    }

    /// A record for `event` stamped with the given unix time (aggregated lines
    /// carry the time of their first occurrence).
    #[must_use]
    pub fn at(unix: u64, event: SessionEvent) -> Self {
        let ts = i64::try_from(unix)
            .ok()
            .and_then(|s| OffsetDateTime::from_unix_timestamp(s).ok())
            .and_then(|t| t.format(&Rfc3339).ok())
            .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_owned());
        Self::with_ts(ts, event)
    }

    fn with_ts(ts: String, event: SessionEvent) -> Self {
        Self {
            ts,
            event,
            session_id: None,
            peer_device: None,
            peer_name: None,
            mode: None,
            elevation: None,
            unattended: false,
            transport: None,
            detail: None,
            grant: None,
            by: None,
            reason: None,
            failures: None,
            lock_secs: None,
            count: None,
            distinct: None,
            block: None,
            ended_by: None,
            during_remote_session: None,
            code: None,
            cause: None,
            in_s: None,
            op: None,
            ok: None,
            path: None,
            path_summary: None,
        }
    }

    /// Attach the peer device.
    #[must_use]
    pub fn peer(mut self, device: DeviceId, name: impl Into<String>) -> Self {
        self.peer_device = Some(device);
        self.peer_name = Some(name.into());
        self
    }

    /// Attach the peer device without a label.
    #[must_use]
    pub fn device(mut self, device: DeviceId) -> Self {
        self.peer_device = Some(device);
        self
    }

    /// Attach the session id.
    #[must_use]
    pub fn session(mut self, id: impl Into<String>) -> Self {
        self.session_id = Some(id.into());
        self
    }

    /// Attach the mode.
    #[must_use]
    pub fn mode(mut self, mode: SessionMode) -> Self {
        self.mode = Some(mode);
        self
    }

    /// Attach the administrator level: written only when it is
    /// [`Elevation::Admin`](crate::levels::Elevation::Admin).
    #[must_use]
    pub fn elevation(mut self, elevation: crate::levels::Elevation) -> Self {
        self.elevation = (elevation != crate::levels::Elevation::None).then_some(elevation);
        self
    }

    /// Mark as unattended.
    #[must_use]
    pub fn unattended(mut self, yes: bool) -> Self {
        self.unattended = yes;
        self
    }

    /// Attach the transport.
    #[must_use]
    pub fn transport(mut self, t: TransportKind) -> Self {
        self.transport = Some(t);
        self
    }

    /// Attach free-text detail.
    #[must_use]
    pub fn detail(mut self, d: impl Into<String>) -> Self {
        self.detail = Some(d.into());
        self
    }

    /// Attach the grant id (hex).
    #[must_use]
    pub fn grant(mut self, id: &[u8; 8]) -> Self {
        self.grant = Some(hex::encode(id));
        self
    }

    /// Attach the actor.
    #[must_use]
    pub fn by(mut self, actor: Actor) -> Self {
        self.by = Some(actor);
        self
    }

    /// Attach a reason.
    #[must_use]
    pub fn reason(mut self, r: impl Into<String>) -> Self {
        self.reason = Some(r.into());
        self
    }

    /// Attach the failure counter.
    #[must_use]
    pub fn failures(mut self, n: u32) -> Self {
        self.failures = Some(n);
        self
    }

    /// Attach the armed lock length.
    #[must_use]
    pub fn lock_secs(mut self, s: u32) -> Self {
        self.lock_secs = Some(s);
        self
    }

    /// Attach an aggregated count.
    #[must_use]
    pub fn count(mut self, n: u32) -> Self {
        self.count = Some(n);
        self
    }

    /// Attach the number of distinct keys of a host-wide aggregated reject.
    #[must_use]
    pub fn distinct(mut self, n: u32) -> Self {
        self.distinct = Some(n);
        self
    }

    /// Attach block-window evidence.
    #[must_use]
    pub fn block(mut self, b: BlockEvidence) -> Self {
        self.block = Some(b);
        self
    }

    /// Attach who ended the session.
    #[must_use]
    pub fn ended_by(mut self, who: impl Into<String>) -> Self {
        self.ended_by = Some(who.into());
        self
    }

    /// Attach whether a remote session was live.
    #[must_use]
    pub fn during_remote_session(mut self, yes: bool) -> Self {
        self.during_remote_session = Some(yes);
        self
    }

    /// Attach an error code.
    #[must_use]
    pub fn code(mut self, c: u16) -> Self {
        self.code = Some(c);
        self
    }

    /// Attach a cause byte.
    #[must_use]
    pub fn cause(mut self, c: u8) -> Self {
        self.cause = Some(c);
        self
    }

    /// Attach the seconds-until value.
    #[must_use]
    pub fn in_s(mut self, s: u32) -> Self {
        self.in_s = Some(s);
        self
    }

    /// Attach an operation name.
    #[must_use]
    pub fn op(mut self, op: impl Into<String>) -> Self {
        self.op = Some(op.into());
        self
    }

    /// Attach the outcome flag.
    #[must_use]
    pub fn ok(mut self, ok: bool) -> Self {
        self.ok = Some(ok);
        self
    }

    /// Attach a file path.
    #[must_use]
    pub fn path(mut self, p: impl Into<String>) -> Self {
        self.path = Some(p.into());
        self
    }

    /// Attach the direct-path summary of a session's end.
    #[must_use]
    pub fn path_summary(mut self, p: PathSummary) -> Self {
        self.path_summary = Some(p);
        self
    }

    /// Attach a size as `detail`: `"<n> bytes"` (`file_received`,
    /// `file_sent`).
    #[must_use]
    pub fn bytes(mut self, n: u64) -> Self {
        self.detail = Some(format!("{n} bytes"));
        self
    }
}

/// SHA-256 of one log line (without its trailing newline): the `prev` link.
#[must_use]
pub fn line_hash(line: &[u8]) -> [u8; 32] {
    Sha256::digest(line).into()
}

/// `tag = HMAC-SHA256(K_log, line_without_tag)` (§B.8.13).
#[must_use]
pub fn line_tag(k_log: &[u8; 32], line_without_tag: &[u8]) -> [u8; 32] {
    // A 32-byte key is always a valid HMAC key length.
    let mut mac = Hmac::<Sha256>::new_from_slice(k_log).unwrap_or_else(|_| unreachable!());
    mac.update(line_without_tag);
    mac.finalize().into_bytes().into()
}

/// The chain members parsed off one raw line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineChain {
    /// `prev` member (`None` = JSON `null`).
    pub prev: Option<[u8; 32]>,
    /// `tag` member (`None` = JSON `null`).
    pub tag: Option<[u8; 32]>,
    /// The line without its `tag` member (what the tag authenticates).
    pub without_tag: Vec<u8>,
}

const TAG_KEY: &str = ",\"tag\":";
const PREV_KEY: &str = ",\"prev\":";

fn parse_hex32(s: &str) -> Option<Option<[u8; 32]>> {
    if s == "null" {
        return Some(None);
    }
    let inner = s.strip_prefix('"')?.strip_suffix('"')?;
    if inner.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(inner, &mut out).ok()?;
    Some(Some(out))
}

/// Split the chain members off a raw line. `None` when the line carries no chain
/// suffix (a pre-chain line written by an M0 build, or a foreign line).
#[must_use]
pub fn parse_line_chain(line: &str) -> Option<LineChain> {
    let line = line.trim_end_matches(['\n', '\r']);
    let body = line.strip_suffix('}')?;
    let tag_at = body.rfind(TAG_KEY)?;
    let tag = parse_hex32(&body[tag_at + TAG_KEY.len()..])?;
    let before_tag = &body[..tag_at];
    let prev_at = before_tag.rfind(PREV_KEY)?;
    let prev = parse_hex32(&before_tag[prev_at + PREV_KEY.len()..])?;
    let mut without_tag = before_tag.as_bytes().to_vec();
    without_tag.push(b'}');
    Some(LineChain {
        prev,
        tag,
        without_tag,
    })
}

/// Outcome of the startup verifier (§B.8.13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainStatus {
    /// Every link and tag verified and the head matched a line.
    Valid,
    /// The chain is valid but no head was stored (warning badge).
    MissingHead,
    /// The log was modified or truncated; `line` counts across the rotated files in order.
    Broken {
        /// File the failure was found in.
        file: String,
        /// 1-based line number within that file.
        line: usize,
        /// What failed.
        reason: String,
    },
}

/// Report of [`SessionLog::verify_chain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReport {
    /// Verdict.
    pub status: ChainStatus,
    /// Lines examined.
    pub lines: usize,
    /// Hash of the last line, if any (the head to store).
    pub last_hash: Option<[u8; 32]>,
    /// Validly tagged lines found beyond the stored head (each one is accepted and the
    /// head must be advanced to [`ChainReport::last_hash`]).
    pub tagged_beyond_head: usize,
    /// Tagged lines at or before the key-epoch boundary: prev-linked, but tagged under
    /// a `K_log` that no longer exists (*Rotate ID* / store reset), so unverifiable.
    pub previous_epoch_lines: usize,
    /// Fragments torn by a crash mid-append and tolerated (a chained successor links to
    /// them, or they end the file); readers skip them as malformed lines.
    pub torn_lines: usize,
}

/// The walking state of [`SessionLog::verify_chain`].
struct Walk {
    total: usize,
    prev_hash: Option<[u8; 32]>,
    tagged_beyond_head: usize,
    previous_epoch_lines: usize,
    torn_lines: usize,
}

impl Walk {
    fn broken(&self, file: &str, line: usize, reason: &str) -> ChainReport {
        ChainReport {
            status: ChainStatus::Broken {
                file: file.to_owned(),
                line,
                reason: reason.to_owned(),
            },
            lines: self.total,
            last_hash: self.prev_hash,
            tagged_beyond_head: self.tagged_beyond_head,
            previous_epoch_lines: self.previous_epoch_lines,
            torn_lines: self.torn_lines,
        }
    }
}

/// Whether `line` is a complete JSON object: a fragment torn by a crash mid-append never
/// is (it is a strict prefix of one), so a members-less line that parses is a foreign
/// record, not a torn one.
fn is_json_object(line: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(line).is_ok_and(|v| v.is_object())
}

/// One rename of a rotation. `from` gone already is no error: a writer that takes
/// no lock (a published build) rotated meanwhile, and this append goes on with the
/// file it finds.
fn rename_unless_gone(from: &Path, to: &Path) -> Result<()> {
    match fs_err::rename(from, to) {
        Ok(()) => Ok(()),
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                && std::fs::symlink_metadata(from)
                    .is_err_and(|gone| gone.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// What an append's key provider answers where `K_master` exists but cannot be read
/// (`KeystoreLocked`): the append writes nothing ([`SessionLog::append_keyed_by`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyUnreadable;

/// Where an append reads `K_log` once it holds the sidecar lock
/// ([`SessionLog::append_keyed_by`]): `Ok(Some)` tags the line, `Ok(None)` writes it
/// untagged (no `K_master` exists), [`KeyUnreadable`] writes nothing. It runs while
/// the append holds the handle's chain mutex and the sidecar lock, so it must take no
/// lock of the unattended store (its mutex or `unattended.lock`) and wait on no other
/// process.
pub type LogKeyRead<'a> =
    dyn Fn() -> std::result::Result<Option<Zeroizing<[u8; 32]>>, KeyUnreadable> + 'a;

/// A [`LogKeyRead`] a handle keeps for every append
/// ([`SessionLog::read_key_at_each_append`]), or for those made while no key is
/// installed ([`SessionLog::with_key_fallback`]).
pub type LogKeySource =
    Arc<dyn Fn() -> std::result::Result<Option<Zeroizing<[u8; 32]>>, KeyUnreadable> + Send + Sync>;

/// Where one append takes its tag's key from.
#[derive(Clone, Copy)]
enum KeyFrom<'k> {
    /// The key [`SessionLog::set_log_key`] installed.
    Installed,
    /// Read under the sidecar lock ([`SessionLog::append_keyed_by`]).
    Read(&'k LogKeyRead<'k>),
    /// The installed key; while none is installed, read under the sidecar lock
    /// ([`SessionLog::with_key_fallback`]).
    InstalledElse(&'k LogKeyRead<'k>),
}

/// The error of an append whose key provider answered [`KeyUnreadable`]
/// ([`SessionLog::withheld`]). No path: it would name the account.
const KEY_UNREADABLE: &str = "this home's log key exists but cannot be read, so the line was not \
                              written to sessions.log (untagged, it would read as tampering at \
                              every later start)";

struct ChainState {
    /// Hash of the last line this handle wrote or saw (`None` until the first append);
    /// compared with the file's real tail before every append, which tells whether
    /// another writer appended since (the link itself is always to the real tail).
    last_hash: Option<Option<[u8; 32]>>,
    key: Option<Zeroizing<[u8; 32]>>,
    /// Read at each append instead of `key` ([`SessionLog::read_key_at_each_append`]).
    source: Option<LogKeySource>,
    /// Lines `source`, or a handle's key fallback, withheld since a handle with
    /// either last wrote one: said once when the first is withheld, and their count
    /// when a line is written again or the last clone of the handle goes.
    withheld: u64,
}

impl Drop for ChainState {
    fn drop(&mut self) {
        if self.withheld > 0 {
            tracing::warn!(
                lines = self.withheld,
                "lines were not written to sessions.log because this home's log key could not \
                 be read"
            );
        }
    }
}

/// The lock files (see [`SessionLog::lock_path`]) whose last wait in this process ran
/// out: until one of its appends gets the lock again, an append waits
/// [`STALLED_LOCK_WAIT`] only, by polling, with no waiting thread. Kept for the
/// process, not the handle: some callers build a new handle for every line.
static STALLED_LOCKS: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

/// Whether the last wait for the lock file `path` ran out.
fn lock_stalled(path: &Path) -> bool {
    STALLED_LOCKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .any(|p| p == path)
}

/// Note that a wait for the lock file `path` ran out (`true`) or that the lock was
/// taken (`false`); `true` when this changed what was noted.
fn note_lock_stalled(path: &Path, stalled: bool) -> bool {
    let mut noted = STALLED_LOCKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let at = noted.iter().position(|p| p == path);
    match (at, stalled) {
        (None, true) => {
            noted.push(path.to_path_buf());
            true
        }
        (Some(at), false) => {
            noted.swap_remove(at);
            true
        }
        _ => false,
    }
}

/// Wait up to `wait` for the lock on `file` on a thread of its own, blocked in the
/// system's lock call, which wakes as soon as the holder lets go (a poll could be
/// passed over for as long as other writers keep taking the lock in turn). When the
/// wait runs out, that thread waits on; once it has the lock it finds nobody to hand
/// the file to and drops it, which closes the file and so lets go again. `Ok(None)`
/// when the wait ran out.
fn wait_for_lock(
    file: std::fs::File,
    wait: std::time::Duration,
) -> std::io::Result<Option<std::fs::File>> {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("sessions-log-lock".into())
        .spawn(move || {
            let locked = file.lock().map(|()| file);
            let _ = tx.send(locked);
        })?;
    match rx.recv_timeout(wait) {
        Ok(locked) => locked.map(Some),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Ok(None),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(std::io::Error::other(
            "the wait for the session log's lock ended without an answer",
        )),
    }
}

/// Poll the lock on `file` for up to `wait`.
fn poll_for_lock(
    file: std::fs::File,
    wait: std::time::Duration,
) -> std::io::Result<Option<std::fs::File>> {
    let deadline = std::time::Instant::now() + wait;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Some(file)),
            Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(std::fs::TryLockError::WouldBlock) => return Ok(None),
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
        }
    }
}

/// The exclusive lock on the sidecar file that one append holds from its rotation
/// check to its fsync (audit core-storage-3); let go when dropped, and by the
/// system when the process ends however it ends (`flock` on Unix, `LockFileEx`
/// on Windows), so a crashed holder never blocks the next writer.
struct AppendLock(std::fs::File);

impl Drop for AppendLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// What one append has to say, said once it has let the sidecar lock go: the
/// stderr layer writes synchronously, and a stderr that blocks (a terminal
/// paused with Ctrl+S, a full pipe) must hold no other writer's append up,
/// which would fail after [`APPEND_LOCK_WAIT`].
#[derive(Default)]
struct AppendNotes {
    /// Another writer appended since this handle's last line: the chain was
    /// re-synced to the file.
    resynced: bool,
    /// The file ended with a torn line, which this append terminated.
    healed: bool,
}

impl AppendNotes {
    fn say(&self, path: &Path) {
        if self.resynced {
            tracing::warn!(
                path = %path.display(),
                "sessions.log was appended to by another writer; chain re-synced to the file"
            );
        }
        if self.healed {
            tracing::warn!(
                path = %path.display(),
                "sessions.log ends with a torn line; terminating it before appending"
            );
        }
    }
}

/// Open the sidecar lock file at `path`, creating it owner-only (`0600` on Unix; on
/// Windows it takes the log folder's ACL, the account's own). A link or anything
/// else that is not a regular file in its place is refused, never followed: a new
/// file is created with `create_new`, which never follows a link, and an existing
/// one is opened only after `symlink_metadata` found a regular file, which on Unix
/// must still be the file opened (same device and inode). Opened for reading and
/// writing: Windows grants its lock only to a handle that may read or write the
/// whole file. Nothing ever reads or writes its bytes (it stays empty), so on
/// Windows, where a locked range cannot be read through another handle, the lock
/// keeps no reader from anything: the readers open `sessions.log` and its
/// rotations, which carry no lock.
fn open_lock_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::io::{Error, ErrorKind};
    let not_a_file = || {
        Error::new(
            ErrorKind::InvalidInput,
            "the session log's lock file is not a regular file",
        )
    };
    // A second pass only when another writer created the file between our look
    // and our create.
    for _ in 0..2 {
        match std::fs::symlink_metadata(path) {
            Ok(found) if !found.is_file() => return Err(not_a_file()),
            Ok(found) => {
                let file = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(path)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
                    let opened = file.metadata()?;
                    if (opened.dev(), opened.ino()) != (found.dev(), found.ino()) {
                        return Err(not_a_file());
                    }
                    if opened.permissions().mode() & 0o777 != 0o600 {
                        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
                    }
                }
                #[cfg(not(unix))]
                let _ = found;
                return Ok(file);
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let mut opts = std::fs::OpenOptions::new();
                opts.read(true).write(true).create_new(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
                match opts.open(path) {
                    Ok(file) => return Ok(file),
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        }
    }
    Err(not_a_file())
}

/// Append-only writer/reader for `sessions.log`. Clones share one chain state; every
/// append re-reads the file's tail under the chain mutex and the exclusive lock on
/// the sidecar file `sessions.log.lock` (which every writer, in every process, holds
/// from its rotation check to its fsync) before linking, so independently
/// constructed handles and processes on the same path stay on one chain (a fresh
/// handle is nevertheless the expensive form — prefer cloning the host's). Readers
/// take no lock.
#[derive(Clone)]
pub struct SessionLog {
    path: PathBuf,
    chain: Arc<Mutex<ChainState>>,
    /// Read while no key is installed ([`Self::with_key_fallback`]): this handle's
    /// and its clones' own, never the chain's.
    key_fallback: Option<LogKeySource>,
}

impl std::fmt::Debug for SessionLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let st = self.chain.lock();
        f.debug_struct("SessionLog")
            .field("path", &self.path)
            .field("keyed", &st.key.is_some())
            .field("reads_key_at_each_append", &st.source.is_some())
            .field("key_fallback", &self.key_fallback.is_some())
            .finish()
    }
}

impl SessionLog {
    /// Use the log at `path` (created on first append).
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            chain: Arc::new(Mutex::new(ChainState {
                last_hash: None,
                key: None,
                source: None,
                withheld: 0,
            })),
            key_fallback: None,
        }
    }

    /// A handle on this one's chain (the cached tail, the installed key and the
    /// withheld count are shared, so lines of the two never read as another
    /// writer's) whose appends, and its clones', tag with the key
    /// [`Self::set_log_key`] installed and, while none is installed, read `K_log`
    /// from `fallback` once they hold the sidecar lock, as [`Self::append_keyed_by`]
    /// does; a line `fallback` withholds is said as on a handle that [reads its key
    /// at each append](Self::read_key_at_each_append). For the writers beside an
    /// unattended store that failed closed, which installs no key where `K_master`
    /// could not be read and holds its own lines back until it can (§B.8.13):
    /// theirs, untagged past the chain's start, would break it for good. `self`,
    /// the store's handle, and every other clone of it keep appending with the
    /// installed key only, so the store's lines never wait on `fallback`.
    #[must_use]
    pub fn with_key_fallback(&self, fallback: LogKeySource) -> Self {
        Self {
            path: self.path.clone(),
            chain: Arc::clone(&self.chain),
            key_fallback: Some(fallback),
        }
    }

    /// The file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Install (or remove) `K_log`; lines appended from now on carry a tag.
    pub fn set_log_key(&self, k_log: Option<Zeroizing<[u8; 32]>>) {
        self.chain.lock().key = k_log;
    }

    /// Read `K_log` from `source` at each append of this handle and its clones, once
    /// the append holds the sidecar lock ([`Self::append_keyed_by`]), instead of the
    /// key [`Self::set_log_key`] installs: for a writer outside the unattended store
    /// that lives long, whose home may get its `K_master` (another process turns
    /// unattended access on) after the handle was made. A line the source withholds
    /// ([`KeyUnreadable`]) fails its append with an error [`Self::withheld`] knows,
    /// and is said here, once for a run of them, with their count when a line is
    /// written again or the handle goes, so that its writers need not say it per line.
    pub fn read_key_at_each_append(&self, source: LogKeySource) {
        self.chain.lock().source = Some(source);
    }

    /// Whether `e`, an append's error, says that its key provider withheld the line:
    /// `K_master` exists but could not be read, and nothing was written.
    #[must_use]
    pub fn withheld(e: &CoreError) -> bool {
        matches!(e, CoreError::KeychainLocked(m) if m == KEY_UNREADABLE)
    }

    /// Whether a `K_log` is installed.
    #[must_use]
    pub fn has_log_key(&self) -> bool {
        self.chain.lock().key.is_some()
    }

    /// Path of the `n`-th rotated file (`sessions.log.n`).
    #[must_use]
    pub fn rotated_path(&self, n: u32) -> PathBuf {
        let mut name = self
            .path
            .file_name()
            .map(|s| s.to_os_string())
            .unwrap_or_default();
        name.push(format!(".{n}"));
        self.path.with_file_name(name)
    }

    /// The sidecar file whose lock every writer holds across an append
    /// (`sessions.log.lock`). No reader opens it.
    fn lock_path(&self) -> PathBuf {
        let mut name = self
            .path
            .file_name()
            .map(|s| s.to_os_string())
            .unwrap_or_default();
        name.push(".lock");
        self.path.with_file_name(name)
    }

    /// The last non-empty line of `path` (without its newline), read from a bounded
    /// tail window; `None` for a missing or empty file.
    fn last_line_of(path: &Path) -> Result<Option<Vec<u8>>> {
        use std::io::Seek as _;
        let mut f = match fs_err::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let len = f.metadata()?.len();
        let mut start = len.saturating_sub(TAIL_WINDOW);
        loop {
            f.seek(std::io::SeekFrom::Start(start))?;
            let mut bytes = Vec::new();
            f.read_to_end(&mut bytes)?;
            let mut end = bytes.len();
            while end > 0 && (bytes[end - 1] == b'\n' || bytes[end - 1] == b'\r') {
                end -= 1;
            }
            if end == 0 {
                if start == 0 {
                    return Ok(None);
                }
                // Only newlines in the window: widen.
                start = 0;
                continue;
            }
            match bytes[..end].iter().rposition(|b| *b == b'\n') {
                Some(p) => return Ok(Some(bytes[p + 1..end].to_vec())),
                None if start == 0 => return Ok(Some(bytes[..end].to_vec())),
                // The last line began before the window: read the whole file.
                None => start = 0,
            }
        }
    }

    /// Hash of the line the next append will link to: the live file's last line, or
    /// the rotated file's when the live one is empty or missing; `None` for an empty
    /// log. The store records it at bootstrap as the epoch boundary of a fresh `K_log`
    /// (§B.8.13 key rotation, [`Self::verify_chain`]).
    pub fn tail_hash(&self) -> Result<Option<[u8; 32]>> {
        let last = match Self::last_line_of(&self.path)? {
            Some(l) => Some(l),
            None => Self::last_line_of(&self.rotated_path(1))?,
        };
        Ok(last.map(|l| line_hash(&l)))
    }

    /// Whether the live file ends without a newline (a crash between `write_all` and
    /// `sync_all` left a torn last line); `false` for a missing or empty file.
    fn ends_without_newline(path: &Path) -> Result<bool> {
        use std::io::Seek as _;
        let mut f = match fs_err::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        let len = f.metadata()?.len();
        if len == 0 {
            return Ok(false);
        }
        f.seek(std::io::SeekFrom::Start(len - 1))?;
        let mut last = [0u8; 1];
        f.read_exact(&mut last)?;
        Ok(last[0] != b'\n')
    }

    fn rotate_if_needed(&self) -> Result<()> {
        let size = match fs_err::metadata(&self.path) {
            Ok(m) => m.len(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        if size < ROTATE_AT_BYTES {
            return Ok(());
        }
        let oldest = self.rotated_path(ROTATE_KEEP);
        match fs_err::remove_file(&oldest) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        for n in (1..ROTATE_KEEP).rev() {
            let from = self.rotated_path(n);
            if from.exists() {
                rename_unless_gone(&from, &self.rotated_path(n + 1))?;
            }
        }
        rename_unless_gone(&self.path, &self.rotated_path(1))?;
        tracing::info!(path = %self.path.display(), "rotated sessions.log");
        Ok(())
    }

    /// Take the sidecar lock for one append, waiting up to [`APPEND_LOCK_WAIT`] for
    /// another writer to let go, or [`STALLED_LOCK_WAIT`] once a wait for this file
    /// ran out in this process and until an append gets the lock again. A holder that
    /// does not let go in that time (a process stopped with Ctrl+Z in the middle of an
    /// append) fails the append: nothing is written, the caller gets the error, and the
    /// warning is logged once, when the waits start to run out, not at every append.
    fn lock_for_append(&self) -> Result<AppendLock> {
        let path = self.lock_path();
        let file = open_lock_file(&path)?;
        let locked = match file.try_lock() {
            Ok(()) => Some(file),
            Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
            Err(std::fs::TryLockError::WouldBlock) if lock_stalled(&path) => {
                poll_for_lock(file, STALLED_LOCK_WAIT)?
            }
            Err(std::fs::TryLockError::WouldBlock) => wait_for_lock(file, APPEND_LOCK_WAIT)?,
        };
        match locked {
            Some(file) => {
                if note_lock_stalled(&path, false) {
                    tracing::info!("the session log's lock is free again");
                }
                Ok(AppendLock(file))
            }
            None => {
                if note_lock_stalled(&path, true) {
                    tracing::warn!(
                        waited_ms = APPEND_LOCK_WAIT.as_millis(),
                        "another process holds the session log's lock and does not let go; \
                         lines are not written to sessions.log until it does"
                    );
                }
                Err(CoreError::SessionLog(
                    "another process holds the session log's lock and does not let go".into(),
                ))
            }
        }
    }

    /// Append one record and flush (chain members added; see [`Self::append_chained`]).
    pub fn append(&self, record: &SessionRecord) -> Result<()> {
        self.append_chained(record).map(|_| ())
    }

    /// Append one record with `prev`/`tag`, fsync, and return the line hash — the
    /// value to store as `log_chain_head` *after* this call returns (§B.8.13). Fails,
    /// writing nothing, when another writer holds the log's lock past
    /// [`APPEND_LOCK_WAIT`]. The tag's key is the one [`Self::set_log_key`]
    /// installed, or, on a handle that [reads it at each
    /// append](Self::read_key_at_each_append), the source's, or, on one [with a
    /// fallback](Self::with_key_fallback) while none is installed, the fallback's.
    pub fn append_chained(&self, record: &SessionRecord) -> Result<[u8; 32]> {
        let source = self.chain.lock().source.clone();
        let written = match (&source, &self.key_fallback) {
            (Some(source), _) => self.append_with(record, KeyFrom::Read(&**source)),
            (None, Some(fallback)) => self.append_with(record, KeyFrom::InstalledElse(&**fallback)),
            (None, None) => return self.append_with(record, KeyFrom::Installed),
        };
        // Said with no lock held: a blocked stderr must hold no other writer up.
        let mut st = self.chain.lock();
        match &written {
            Err(e) if Self::withheld(e) => {
                st.withheld = st.withheld.saturating_add(1);
                let first = st.withheld == 1;
                drop(st);
                if first {
                    tracing::warn!(
                        "this home's log key exists but cannot be read, so lines are not \
                         written to sessions.log until it can (untagged, they would read as \
                         tampering at every later start); how many is said then"
                    );
                }
            }
            Ok(_) if st.withheld > 0 => {
                let lines = std::mem::take(&mut st.withheld);
                drop(st);
                tracing::warn!(
                    lines,
                    "this home's log key can be read again; lines were not written to \
                     sessions.log while it could not be"
                );
            }
            _ => {}
        }
        written
    }

    /// [`Self::append_chained`] with the tag's key read from `key` by this append
    /// once it holds the sidecar lock, and before it builds the tag (or rotates the
    /// file): a key another process creates while this append waits for the lock (up
    /// to [`APPEND_LOCK_WAIT`]) tags this line, since that process's first tagged line
    /// needs the same lock. Where `key` answers [`KeyUnreadable`] nothing is written
    /// and the error is one [`Self::withheld`] knows. The way a writer outside the
    /// unattended store appends once a home may have a `K_master` (§B.8.13): every
    /// line after the first one tagged with a key must carry that key's tag.
    pub fn append_keyed_by(
        &self,
        record: &SessionRecord,
        key: &LogKeyRead<'_>,
    ) -> Result<[u8; 32]> {
        self.append_with(record, KeyFrom::Read(key))
    }

    /// The one append, its tag's key taken as `key` says.
    fn append_with(&self, record: &SessionRecord, key: KeyFrom<'_>) -> Result<[u8; 32]> {
        let mut notes = AppendNotes::default();
        let written = self.append_locked(record, key, &mut notes);
        // Said once the chain mutex and the sidecar lock are let go.
        notes.say(&self.path);
        written
    }

    /// [`Self::append_with`] under the chain mutex and the sidecar lock, which are
    /// let go when it returns; what it has to say goes into `notes`.
    fn append_locked(
        &self,
        record: &SessionRecord,
        key: KeyFrom<'_>,
        notes: &mut AppendNotes,
    ) -> Result<[u8; 32]> {
        if let Some(parent) = self.path.parent() {
            crate::keystore::create_private_dir(parent)?;
        }
        let mut st = self.chain.lock();
        // Every writer of this file, in this process or another, holds the sidecar
        // lock from here to the fsync, so no two link to the same tail.
        let _lock = self.lock_for_append()?;
        let read;
        let key = match key {
            KeyFrom::Installed => st.key.as_ref(),
            KeyFrom::InstalledElse(_) if st.key.is_some() => st.key.as_ref(),
            KeyFrom::Read(read_key) | KeyFrom::InstalledElse(read_key) => {
                read = read_key()
                    .map_err(|KeyUnreadable| CoreError::KeychainLocked(KEY_UNREADABLE.into()))?;
                read.as_ref()
            }
        };
        self.rotate_if_needed()?;
        // Link to the file's real tail, not to a cached one: another handle or process
        // may have appended since (the cache only tells us whether that happened).
        let prev = self.tail_hash()?;
        notes.resynced = st.last_hash.is_some_and(|cached| cached != prev);
        // A torn last line (crash mid-append) becomes its own line: `prev` already
        // hashes the fragment, so the chain stays intact and the verifier tolerates it.
        let heal = Self::ends_without_newline(&self.path)?;
        notes.healed = heal;

        let body = serde_json::to_string(record)
            .map_err(|e| CoreError::SessionLog(format!("serialize: {e}")))?;
        let Some(open) = body.strip_suffix('}') else {
            return Err(CoreError::SessionLog("record is not a JSON object".into()));
        };
        let mut without_tag = String::with_capacity(body.len() + 96);
        without_tag.push_str(open);
        without_tag.push_str(PREV_KEY);
        match prev {
            Some(h) => {
                without_tag.push('"');
                without_tag.push_str(&hex::encode(h));
                without_tag.push('"');
            }
            None => without_tag.push_str("null"),
        }
        without_tag.push('}');
        let tag = key.map(|k| line_tag(k, without_tag.as_bytes()));
        let mut line = without_tag;
        // `without_tag` ends with `}`; splice the tag member in before it.
        line.pop();
        line.push_str(TAG_KEY);
        match tag {
            Some(t) => {
                line.push('"');
                line.push_str(&hex::encode(t));
                line.push('"');
            }
            None => line.push_str("null"),
        }
        line.push('}');
        let hash = line_hash(line.as_bytes());
        line.push('\n');
        if heal {
            line.insert(0, '\n');
        }

        let mut opts = fs_err::OpenOptions::new();
        opts.append(true).create(true);
        #[cfg(unix)]
        {
            use fs_err::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts.open(&self.path)?;
        f.write_all(line.as_bytes())?;
        f.sync_all()?;
        st.last_hash = Some(Some(hash));
        Ok(hash)
    }

    /// Read every well-formed record of the live file; malformed lines are skipped
    /// with a warning.
    pub fn read_all(&self) -> Result<Vec<SessionRecord>> {
        Self::read_records_of(&self.path)
    }

    /// Every well-formed record of the retained rotated files (oldest first) and the
    /// live file — the view a per-device history needs once a 10 MiB rotation has
    /// moved older sessions out of the live file.
    pub fn read_all_including_rotated(&self) -> Result<Vec<SessionRecord>> {
        let mut out = Vec::new();
        for n in (1..=ROTATE_KEEP).rev() {
            out.extend(Self::read_records_of(&self.rotated_path(n))?);
        }
        out.extend(Self::read_records_of(&self.path)?);
        Ok(out)
    }

    /// Every well-formed record that could be read from the retained rotated files
    /// (oldest first) and the live file, and whether all of them could be: a line that
    /// is not UTF-8 is skipped, and a file that cannot be read to its end keeps the
    /// records read before the error, which the log names without the file's path
    /// (the window's Sessions page and device cards, §B.8.13).
    pub fn read_all_readable(&self) -> (Vec<SessionRecord>, bool) {
        let mut out = Vec::new();
        let mut whole = true;
        let files = (1..=ROTATE_KEEP)
            .rev()
            .map(|n| self.rotated_path(n))
            .chain([self.path.clone()]);
        for path in files {
            match Self::read_records_into(&path, &mut out) {
                Ok(read) => whole &= read,
                Err(_) => {
                    tracing::warn!("part of the session log could not be read");
                    whole = false;
                }
            }
        }
        (out, whole)
    }

    fn read_records_of(path: &Path) -> Result<Vec<SessionRecord>> {
        let mut out = Vec::new();
        Self::read_records_into(path, &mut out)?;
        Ok(out)
    }

    /// The well-formed records of the file at `path`, appended to `out` as they are
    /// read, line by line as bytes: a line that does not parse is skipped as malformed,
    /// and so is one that is not UTF-8 (then `false`). An I/O error ends the read, the
    /// records before it in `out`.
    fn read_records_into(path: &Path, out: &mut Vec<SessionRecord>) -> Result<bool> {
        let file = match fs_err::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
            Err(e) => return Err(e.into()),
        };
        let mut whole = true;
        for (n, line) in std::io::BufReader::new(file).split(b'\n').enumerate() {
            let line = line?;
            let Ok(line) = std::str::from_utf8(&line) else {
                tracing::warn!(line = n + 1, "skipping sessions.log line that is not UTF-8");
                whole = false;
                continue;
            };
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<SessionRecord>(line) {
                Ok(r) => out.push(r),
                Err(e) => {
                    tracing::warn!(line = n + 1, error = %e, "skipping malformed sessions.log line")
                }
            }
        }
        Ok(whole)
    }

    /// Raw lines of the live file (no rotated files), for the paged `Log` IPC op.
    pub fn read_lines(&self) -> Result<Vec<String>> {
        let file = match fs_err::File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut out = Vec::new();
        for line in std::io::BufReader::new(file).lines() {
            let line = line?;
            if !line.trim().is_empty() {
                out.push(line);
            }
        }
        Ok(out)
    }

    /// The startup verifier (§B.8.13): walk the rotated files oldest first, then the
    /// live file, checking every `prev` link and — once a tagged line was seen — every
    /// tag against the installed `K_log`; the stored `head` must equal the hash of some
    /// line, and every line after it must carry a valid tag (then it is accepted and the
    /// caller advances the head to [`ChainReport::last_hash`]). A missing head with a
    /// valid chain is [`ChainStatus::MissingHead`] (warning); anything else is
    /// [`ChainStatus::Broken`] ("log modified or truncated at line N").
    ///
    /// Three refinements of the plain rule:
    ///
    /// * **Key epochs.** `epoch` is the hash of the last line written before the
    ///   current `K_log`'s first tagged line (recorded by the store at bootstrap). Lines
    ///   up to and including it were tagged under a key that *Rotate ID* or a store
    ///   reset wiped: they are checked for their `prev` links only and counted in
    ///   [`ChainReport::previous_epoch_lines`]; tag verification starts after that line.
    ///   Tampering before the boundary still breaks a `prev` link, because the boundary
    ///   line's hash is inside the first current-epoch line, whose tag covers it. An
    ///   epoch line that rotation has already discarded is never reached, so every
    ///   retained line is then treated as the previous epoch — safe, because the chain
    ///   from the stored head backwards pins every earlier line anyway, and lines beyond
    ///   the head are still required to carry a valid tag.
    /// * **Front truncation.** While the retention window has never overflowed (no
    ///   `sessions.log.9`), the first retained line must be the first line ever written:
    ///   a pre-chain (M0) line, or a chained line with `prev = null`. Deleting a prefix
    ///   of the log is therefore "log truncated at the front"; once rotation has
    ///   discarded files the check is bounded to the retained window (10 × 10 MiB).
    /// * **Torn lines.** A members-less line that is not a complete JSON object (or
    ///   not UTF-8 at all: the cut fell inside a multi-byte character) is a
    ///   fragment torn by a crash between `write_all` and `sync_all`. It is tolerated —
    ///   counted in [`ChainReport::torn_lines`] — when the next line is chained and links
    ///   to it (the keyed writer vouched for it by hashing it into `prev`; [`Self::append_chained`]
    ///   terminates such a fragment with a newline first) or when it ends the log (the
    ///   crash state itself). A members-less line that *is* a complete JSON object is a
    ///   foreign record and breaks the chain.
    pub fn verify_chain(
        &self,
        head: Option<&[u8; 32]>,
        epoch: Option<&[u8; 32]>,
    ) -> Result<ChainReport> {
        let key = self.chain.lock().key.clone();
        self.walk(key.as_deref(), head, epoch)
    }

    /// [`Self::verify_chain`] without a key, a head or a key epoch, whatever key the
    /// handle holds: the `prev` links, the front and torn lines are checked, no tag
    /// is. What can be checked where the store that keeps the head and the epoch
    /// could not be read: a key without its epoch would judge lines tagged under a
    /// wiped key as forged.
    pub fn verify_links(&self) -> Result<ChainReport> {
        self.walk(None, None, None)
    }

    fn walk(
        &self,
        key: Option<&[u8; 32]>,
        head: Option<&[u8; 32]>,
        epoch: Option<&[u8; 32]>,
    ) -> Result<ChainReport> {
        let mut files: Vec<PathBuf> = (1..=ROTATE_KEEP)
            .rev()
            .map(|n| self.rotated_path(n))
            .filter(|p| p.exists())
            .collect();
        let front_checkable = !self.rotated_path(ROTATE_KEEP).exists();
        files.push(self.path.clone());

        let mut w = Walk {
            total: 0,
            prev_hash: None,
            tagged_beyond_head: 0,
            previous_epoch_lines: 0,
            torn_lines: 0,
        };
        let mut first_line_seen = false;
        let mut chained_seen = false;
        let mut tagged_started = false;
        let mut head_found = head.is_none();
        let mut epoch_passed = epoch.is_none();
        // A torn candidate waiting for the next line to vouch for it: (file, line).
        let mut pending_torn: Option<(String, usize)> = None;

        for file in &files {
            let f = match fs_err::File::open(file) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            let name = file
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let mut reader = std::io::BufReader::new(f);
            let mut raw = Vec::new();
            for n in 0usize.. {
                raw.clear();
                if reader.read_until(b'\n', &mut raw)? == 0 {
                    break;
                }
                // The framing of `BufRead::lines`: the newline, and a CR before it,
                // are not part of the line.
                if raw.last() == Some(&b'\n') {
                    raw.pop();
                    if raw.last() == Some(&b'\r') {
                        raw.pop();
                    }
                }
                // A crash mid-append can cut a multi-byte character: such a fragment
                // is not UTF-8, cannot be a JSON object, and is judged as a torn line
                // below (hashed as the bytes the next append links to), not an error
                // that would fail every later start.
                let text = std::str::from_utf8(&raw).ok();
                if text.is_some_and(|t| t.trim().is_empty()) {
                    continue;
                }
                w.total += 1;
                let hash = line_hash(&raw);
                let parsed = text.and_then(parse_line_chain);
                if let Some((tf, tl)) = pending_torn.take() {
                    let vouched = parsed.as_ref().is_some_and(|c| c.prev == w.prev_hash);
                    if !vouched {
                        return Ok(w.broken(&tf, tl, "line without chain members"));
                    }
                    w.torn_lines += 1;
                }
                let mut valid_tag = false;
                match &parsed {
                    None => {
                        if chained_seen {
                            if text.is_some_and(is_json_object) {
                                return Ok(w.broken(&name, n + 1, "line without chain members"));
                            }
                            // Torn by a crash mid-append: the next line must link to it.
                            pending_torn = Some((name.clone(), n + 1));
                        }
                        // else: a pre-chain (M0) line, allowed before the chain starts.
                    }
                    Some(chain) => {
                        if !first_line_seen && front_checkable && chain.prev.is_some() {
                            return Ok(w.broken(
                                &name,
                                n + 1,
                                "log truncated at the front: the first line links to a missing predecessor",
                            ));
                        }
                        if first_line_seen && chain.prev != w.prev_hash {
                            return Ok(w.broken(
                                &name,
                                n + 1,
                                "prev link does not match the previous line",
                            ));
                        }
                        match (key, chain.tag) {
                            (Some(k), Some(tag)) => {
                                let expected = line_tag(k, &chain.without_tag);
                                let verifies = bool::from(subtle::ConstantTimeEq::ct_eq(
                                    &expected[..],
                                    &tag[..],
                                ));
                                if epoch_passed {
                                    if !verifies {
                                        return Ok(w.broken(&name, n + 1, "tag does not verify"));
                                    }
                                    tagged_started = true;
                                }
                                if !epoch_passed {
                                    w.previous_epoch_lines += 1;
                                }
                                valid_tag = verifies;
                            }
                            (Some(_), None) => {
                                if epoch_passed && tagged_started {
                                    return Ok(w.broken(
                                        &name,
                                        n + 1,
                                        "untagged line after the chain started",
                                    ));
                                }
                            }
                            (None, _) => {}
                        }
                    }
                }
                if pending_torn.is_none() {
                    if head_found && head.is_some() {
                        if !valid_tag {
                            return Ok(w.broken(
                                &name,
                                n + 1,
                                "line beyond the stored head without a valid tag",
                            ));
                        }
                        w.tagged_beyond_head += 1;
                    } else if !head_found && head == Some(&hash) {
                        head_found = true;
                    }
                } else if !head_found && head == Some(&hash) {
                    // The head may sit on a fragment: a verifier run accepted it as the
                    // trailing torn line and advanced the head to it.
                    head_found = true;
                }
                if !epoch_passed && epoch == Some(&hash) {
                    epoch_passed = true;
                }
                w.prev_hash = Some(hash);
                first_line_seen = true;
                chained_seen |= parsed.is_some();
            }
        }
        if pending_torn.is_some() {
            // The crash state itself: nothing was appended after the torn line yet.
            w.torn_lines += 1;
        }

        let status = if !head_found {
            ChainStatus::Broken {
                file: String::new(),
                line: w.total,
                reason: "stored head matches no line (truncated log)".into(),
            }
        } else if head.is_none() && w.total > 0 {
            ChainStatus::MissingHead
        } else {
            ChainStatus::Valid
        };
        Ok(ChainReport {
            status,
            lines: w.total,
            last_hash: w.prev_hash,
            tagged_beyond_head: w.tagged_beyond_head,
            previous_epoch_lines: w.previous_epoch_lines,
            torn_lines: w.torn_lines,
        })
    }
}

/// One aggregated pre-PAKE reject line (§B.8.13: one line per reason per device per 60 s;
/// rejects that are not the device's own doing, one line per reason per 60 s).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregatedReject {
    /// The rejected device; `None` for a host-wide line, which counts many keys.
    pub device: Option<DeviceId>,
    /// The §B.8.4.6 reject code.
    pub reason: u16,
    /// Rejects inside the window.
    pub count: u32,
    /// For a host-wide line, how many distinct keys it counted (at most
    /// [`RejectAggregator::MAX_DISTINCT`]); `None` for a device's own line.
    pub distinct: Option<u32>,
    /// Wall time of the first reject in the window.
    pub first_at: u64,
}

/// Rate aggregation for pre-PAKE rejects: buckets per `(device, reason)` collect for
/// 60 s (monotonic) and are emitted once, with `count`, when the window closes.
///
/// A key costs nothing to make, so a per-device bucket alone lets a peer that signs
/// every attempt with a fresh key write one line per attempt (core-storage-1). Two
/// bounds keep the lines per window fixed whatever the peer does: rejects that a
/// fresh key can provoke (the host-wide pairing bucket empty) go to one host-wide
/// bucket per reason ([`Self::note_host_wide`]), and at most
/// [`Self::MAX_DEVICE_BUCKETS`] per-device buckets are open at once; a device past
/// that cap is counted in the host-wide bucket of its reason.
#[derive(Debug, Default)]
pub struct RejectAggregator {
    buckets: Vec<Bucket>,
    host_wide: Vec<HostWideBucket>,
}

#[derive(Debug)]
struct Bucket {
    device: DeviceId,
    reason: u16,
    count: u32,
    first_mono: std::time::Duration,
    first_wall: u64,
}

#[derive(Debug)]
struct HostWideBucket {
    reason: u16,
    count: u32,
    /// The keys seen in this window, at most [`RejectAggregator::MAX_DISTINCT`].
    keys: std::collections::HashSet<DeviceId>,
    first_mono: std::time::Duration,
    first_wall: u64,
}

impl HostWideBucket {
    fn line(&self) -> AggregatedReject {
        AggregatedReject {
            device: None,
            reason: self.reason,
            count: self.count,
            distinct: Some(u32::try_from(self.keys.len()).unwrap_or(u32::MAX)),
            first_at: self.first_wall,
        }
    }
}

impl Bucket {
    fn line(&self) -> AggregatedReject {
        AggregatedReject {
            device: Some(self.device),
            reason: self.reason,
            count: self.count,
            distinct: None,
            first_at: self.first_wall,
        }
    }
}

impl RejectAggregator {
    /// Aggregation window.
    pub const WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

    /// Most per-device buckets open at once. The per-device rejects (a ban, a
    /// request already in flight, a device's own bucket empty) each need host-wide
    /// pairing tokens or an owner's denials first, so an honest host never comes
    /// near this; past it the lines per window stay bounded however many keys ask.
    pub const MAX_DEVICE_BUCKETS: usize = 16;

    /// Most distinct keys one host-wide bucket remembers (32 KiB): beyond it the
    /// count goes on and `distinct` stays at this value, read as "at least".
    pub const MAX_DISTINCT: usize = 1024;

    /// Note one reject of `device`'s own doing; returns the lines whose windows
    /// closed (to be logged now).
    pub fn note(
        &mut self,
        device: DeviceId,
        reason: u16,
        mono: std::time::Duration,
        wall: u64,
    ) -> Vec<AggregatedReject> {
        let closed = self.drain(mono);
        if let Some(b) = self
            .buckets
            .iter_mut()
            .find(|b| b.device == device && b.reason == reason)
        {
            b.count = b.count.saturating_add(1);
        } else if self.buckets.len() < Self::MAX_DEVICE_BUCKETS {
            self.buckets.push(Bucket {
                device,
                reason,
                count: 1,
                first_mono: mono,
                first_wall: wall,
            });
        } else {
            self.count_host_wide(device, reason, mono, wall);
        }
        closed
    }

    /// Note one reject that any key could have provoked (the host-wide pairing
    /// bucket was empty): counted in the one host-wide bucket of `reason`, with
    /// `device` only as one of its distinct keys. Returns the lines whose windows
    /// closed.
    pub fn note_host_wide(
        &mut self,
        device: DeviceId,
        reason: u16,
        mono: std::time::Duration,
        wall: u64,
    ) -> Vec<AggregatedReject> {
        let closed = self.drain(mono);
        self.count_host_wide(device, reason, mono, wall);
        closed
    }

    fn count_host_wide(
        &mut self,
        device: DeviceId,
        reason: u16,
        mono: std::time::Duration,
        wall: u64,
    ) {
        let bucket = match self.host_wide.iter().position(|b| b.reason == reason) {
            Some(i) => &mut self.host_wide[i],
            None => {
                self.host_wide.push(HostWideBucket {
                    reason,
                    count: 0,
                    keys: std::collections::HashSet::new(),
                    first_mono: mono,
                    first_wall: wall,
                });
                let last = self.host_wide.len() - 1;
                &mut self.host_wide[last]
            }
        };
        bucket.count = bucket.count.saturating_add(1);
        if bucket.keys.len() < Self::MAX_DISTINCT {
            bucket.keys.insert(device);
        }
    }

    /// Emit every bucket whose window has closed at `mono`.
    pub fn drain(&mut self, mono: std::time::Duration) -> Vec<AggregatedReject> {
        let mut out = Vec::new();
        self.buckets.retain(|b| {
            if mono.saturating_sub(b.first_mono) >= Self::WINDOW {
                out.push(b.line());
                false
            } else {
                true
            }
        });
        self.host_wide.retain(|b| {
            if mono.saturating_sub(b.first_mono) >= Self::WINDOW {
                out.push(b.line());
                false
            } else {
                true
            }
        });
        out
    }

    /// Emit every bucket regardless of its window (shutdown).
    pub fn flush_all(&mut self) -> Vec<AggregatedReject> {
        let mut out: Vec<_> = self.buckets.drain(..).map(|b| b.line()).collect();
        out.extend(self.host_wide.drain(..).map(|b| b.line()));
        out
    }

    /// Open buckets, the host-wide ones included.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.buckets.len() + self.host_wide.len()
    }
}

/// How many of `device`'s admin commands ran nothing (§B.8.6.1, decision M1-67), over
/// `records` in their order (the rotated files' and the live file's, oldest first, as
/// [`SessionLog::read_all_including_rotated`] returns them): its `AdminRequest` lines
/// answered `ok` false (a refused command, an unknown one included), and its
/// `end_session` commands logged while it had no session open (a `SessionStarted` of it
/// whose `SessionEnded` had not come). A command answered `ok` that changed nothing
/// cannot be told from one that acted, and one refused before its grant was read wrote
/// no line: neither is counted. It reads only the records given; nothing is logged.
#[must_use]
pub fn admin_commands_that_ran_nothing(records: &[SessionRecord], device: &DeviceId) -> usize {
    let mut open: Vec<&str> = Vec::new();
    let mut count = 0;
    for r in records {
        let of_device = r.peer_device.as_ref() == Some(device);
        match r.event {
            SessionEvent::SessionStarted if of_device => {
                if let Some(id) = r.session_id.as_deref() {
                    open.push(id);
                }
            }
            SessionEvent::SessionEnded => {
                if let Some(id) = r.session_id.as_deref() {
                    open.retain(|o| *o != id);
                }
            }
            SessionEvent::AdminRequest if of_device => {
                let refused = r.ok == Some(false);
                let end_without_session = r.op.as_deref() == Some("end_session") && open.is_empty();
                if refused || end_without_session {
                    count += 1;
                }
            }
            _ => {}
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_and_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let log = SessionLog::new(dir.path().join("logs").join("sessions.log"));
        assert!(log.read_all().unwrap().is_empty());

        let dev = DeviceId::from_bytes([1u8; 32]);
        let r1 = SessionRecord::now(SessionEvent::PairAccepted).peer(dev, "Laptop");
        let r2 = SessionRecord::now(SessionEvent::SessionStarted)
            .peer(dev, "Laptop")
            .session("abcd")
            .mode(SessionMode::Control)
            .unattended(true)
            .transport(TransportKind::Direct);
        log.append(&r1).unwrap();
        log.append(&r2).unwrap();

        // a corrupt line must not poison the reader
        std::fs::OpenOptions::new()
            .append(true)
            .open(log.path())
            .unwrap()
            .write_all(b"{not json\n")
            .unwrap();

        let all = log.read_all().unwrap();
        assert_eq!(all, vec![r1, r2.clone()]);
        assert!(all[1].unattended);
        assert!(all[0].ts.ends_with('Z'));
        assert_eq!(r2.transport, Some(TransportKind::Direct));
    }

    /// §B.8.13 (r7): a `session_started` line carries `elevation` only for an
    /// administrator session, so a line at none is the line it always was;
    /// the helper's three events have their names (M-UI-3 Security F-16).
    /// So do the two of `tornect install` and `uninstall` (§B.1.1), and the
    /// removal of a paired device.
    #[test]
    fn the_level_and_the_helper_events_reach_the_log() {
        use crate::levels::Elevation;
        let dev = DeviceId::from_bytes([1u8; 32]);
        let started = |e| {
            SessionRecord::at(1_700_000_000, SessionEvent::SessionStarted)
                .peer(dev, "Laptop")
                .session("abcd")
                .mode(SessionMode::Control)
                .elevation(e)
        };
        let admin = serde_json::to_string(&started(Elevation::Admin)).unwrap();
        assert!(admin.contains(r#""elevation":"admin""#), "{admin}");
        let none = serde_json::to_string(&started(Elevation::None)).unwrap();
        assert!(!none.contains("elevation"), "{none}");
        let back: SessionRecord = serde_json::from_str(&admin).unwrap();
        assert_eq!(back.elevation, Some(Elevation::Admin));
        let old: SessionRecord = serde_json::from_str(&none).unwrap();
        assert_eq!(old.elevation, None);
        for (event, name) in [
            (SessionEvent::AdminHelperStarted, "admin_helper_started"),
            (SessionEvent::AdminHelperStopped, "admin_helper_stopped"),
            (SessionEvent::AdminHelperFailed, "admin_helper_failed"),
            (SessionEvent::Installed, "installed"),
            (SessionEvent::Uninstalled, "uninstalled"),
            (SessionEvent::DeviceUnpaired, "device_unpaired"),
        ] {
            let line = serde_json::to_string(&SessionRecord::at(0, event).reason("late")).unwrap();
            assert!(line.contains(&format!(r#""event":"{name}""#)), "{line}");
        }
    }

    /// Design `direct` §8.1: a `session_ended` line carries the media route
    /// and the direct-path summary when they are known and reads back as
    /// written; without them it is the line it always was, and such a line
    /// reads back with neither. A summary has names, a flag and a time only.
    #[test]
    fn a_session_end_carries_its_route_and_path_summary() {
        let dev = DeviceId::from_bytes([1u8; 32]);
        let ended = SessionRecord::at(1_700_000_000, SessionEvent::SessionEnded)
            .peer(dev, "Laptop")
            .session("abcd")
            .detail("PeerBye(1)");
        let plain = serde_json::to_string(&ended).unwrap();
        assert!(
            !plain.contains("transport") && !plain.contains("path_summary"),
            "{plain}"
        );
        let summary = PathSummary {
            outcome: "direct".into(),
            winner: Some("host".into()),
            ipv6: false,
            ms: 412,
            counts: None,
        };
        let full = ended
            .clone()
            .transport(TransportKind::Lan)
            .path_summary(summary);
        let line = serde_json::to_string(&full).unwrap();
        assert!(line.contains(r#""transport":"lan""#), "{line}");
        assert!(
            line.contains(
                r#""path_summary":{"outcome":"direct","winner":"host","ipv6":false,"ms":412}"#
            ),
            "{line}"
        );
        let back: SessionRecord = serde_json::from_str(&line).unwrap();
        assert_eq!(back, full);
        let old: SessionRecord = serde_json::from_str(&plain).unwrap();
        assert_eq!((old.transport, old.path_summary), (None, None));

        let fallback = PathSummary {
            outcome: "NO_PATH".into(),
            winner: None,
            ipv6: false,
            ms: 4000,
            counts: None,
        };
        assert_eq!(
            serde_json::to_string(&fallback).unwrap(),
            r#"{"outcome":"NO_PATH","ipv6":false,"ms":4000}"#
        );
        let minimal: PathSummary = serde_json::from_str(r#"{"outcome":"old-viewer"}"#).unwrap();
        assert_eq!(
            minimal,
            PathSummary {
                outcome: "old-viewer".into(),
                winner: None,
                ipv6: false,
                ms: 0,
                counts: None,
            }
        );
    }

    /// Finding net-direct-5: a summary may carry the direct link's counters
    /// (counts and flags only); it reads back as written, a line without
    /// them reads back with none, a reader built before them (the summary's
    /// first four fields) still reads the line, and a counter a later build
    /// adds is ignored.
    #[test]
    fn a_path_summary_carries_the_links_counts_and_old_readers_ignore_them() {
        let counts = PathCounts {
            os_errors: 3,
            v4_mapped_sends: 17,
            gated: 2,
            requests_sent: 6,
            requests_received: 4,
            validated: 1,
            ..PathCounts::default()
        };
        let summary = PathSummary {
            outcome: "no-path".into(),
            winner: None,
            ipv6: false,
            ms: 8000,
            counts: Some(counts),
        };
        let line = serde_json::to_string(&summary).unwrap();
        assert!(line.contains(r#""counts":{"os_errors":3,"#), "{line}");
        assert!(
            line.contains(r#""validated":1,"nominated":false"#),
            "{line}"
        );
        assert_eq!(serde_json::from_str::<PathSummary>(&line).unwrap(), summary);

        #[derive(Debug, PartialEq, Deserialize)]
        struct OldPathSummary {
            outcome: String,
            #[serde(default)]
            winner: Option<String>,
            #[serde(default)]
            ipv6: bool,
            #[serde(default)]
            ms: u32,
        }
        let old: OldPathSummary = serde_json::from_str(&line).unwrap();
        assert_eq!((old.outcome.as_str(), old.ms), ("no-path", 8000));

        let later = line.replace(r#""os_errors":3,"#, r#""os_errors":3,"a_later_counter":9,"#);
        assert_ne!(later, line);
        assert_eq!(
            serde_json::from_str::<PathSummary>(&later).unwrap(),
            summary
        );
        let partial: PathCounts = serde_json::from_str(r#"{"validated":2}"#).unwrap();
        assert_eq!(partial.validated, 2);
    }

    /// Design `direct` §3.6, §8.1: a router port line is named
    /// `router_port` and its detail is the change and the protocol, fixed
    /// words only; it reads back as written.
    #[test]
    fn a_router_port_line_says_the_change_and_the_protocol_only() {
        let mut details = Vec::new();
        for change in [
            PortChange::Opened,
            PortChange::Closed,
            PortChange::CloseFailed,
            PortChange::LeftoverRemoved,
        ] {
            for via in [PortVia::Pcp, PortVia::NatPmp, PortVia::Upnp] {
                details.push(RouterPort { change, via }.detail());
            }
        }
        assert_eq!(
            details,
            [
                "opened pcp",
                "opened nat-pmp",
                "opened upnp",
                "closed pcp",
                "closed nat-pmp",
                "closed upnp",
                "close-failed pcp",
                "close-failed nat-pmp",
                "close-failed upnp",
                "leftover-removed pcp",
                "leftover-removed nat-pmp",
                "leftover-removed upnp",
            ]
        );
        let record = SessionRecord::at(1_700_000_000, SessionEvent::RouterPort).detail(
            RouterPort {
                change: PortChange::Opened,
                via: PortVia::Pcp,
            }
            .detail(),
        );
        let line = serde_json::to_string(&record).unwrap();
        assert!(
            line.contains(r#""event":"router_port""#) && line.contains(r#""detail":"opened pcp""#),
            "{line}"
        );
        let back: SessionRecord = serde_json::from_str(&line).unwrap();
        assert_eq!(back, record);
    }

    /// Design `services` §8: the four services events have their names; a
    /// received file's line holds its stored name and size, a sent file's
    /// line this computer's path and size, the turn-off line what was
    /// turned off, and the summary line counts alone; each reads back as
    /// written. The Sessions page's rows and the admin-command count pass
    /// over them.
    #[test]
    fn the_services_events_reach_the_log() {
        for (event, name) in [
            (SessionEvent::FileReceived, "file_received"),
            (SessionEvent::FileSent, "file_sent"),
            (SessionEvent::ServicesTurnedOff, "services_turned_off"),
            (SessionEvent::ServicesSummary, "services_summary"),
        ] {
            let line = serde_json::to_string(&SessionRecord::at(0, event)).unwrap();
            assert!(line.contains(&format!(r#""event":"{name}""#)), "{line}");
        }
        let dir = tempfile::tempdir().unwrap();
        let log = SessionLog::new(dir.path().join("sessions.log"));
        let dev = DeviceId::from_bytes([3u8; 32]);
        let received = SessionRecord::at(1_700_000_000, SessionEvent::FileReceived)
            .peer(dev, "Laptop")
            .session("abcd")
            .path("report (2).pdf")
            .bytes(12_345);
        let sent = SessionRecord::at(1_700_000_001, SessionEvent::FileSent)
            .peer(dev, "Laptop")
            .session("abcd")
            .path("/home/u/Documents/plan.odt")
            .bytes(0);
        let off = SessionRecord::at(1_700_000_002, SessionEvent::ServicesTurnedOff)
            .session("abcd")
            .op("clipboard,receive_files,browse_files");
        let counts = ServicesCounts {
            clip_in: 1,
            clip_out: 2,
            files_in: 3,
            bytes_in: 4_294_967_296,
            files_out: 5,
            bytes_out: 6,
            chat_in: 7,
            chat_out: 8,
        };
        let summary = SessionRecord::at(1_700_000_003, SessionEvent::ServicesSummary)
            .session("abcd")
            .reason("session_over")
            .detail(counts.detail());
        for record in [&received, &sent, &off, &summary] {
            log.append(record).unwrap();
        }
        let lines = log.read_lines().unwrap();
        assert!(
            lines[0].contains(r#""detail":"12345 bytes""#)
                && lines[0].contains(r#""path":"report (2).pdf""#),
            "{}",
            lines[0]
        );
        assert!(lines[1].contains(r#""detail":"0 bytes""#), "{}", lines[1]);
        assert!(
            lines[3].contains(
                r#""detail":"clip_in=1 clip_out=2 files_in=3 bytes_in=4294967296 files_out=5 bytes_out=6 chat_in=7 chat_out=8""#
            ),
            "{}",
            lines[3]
        );
        assert_eq!(
            ServicesCounts::default().detail(),
            "clip_in=0 clip_out=0 files_in=0 bytes_in=0 files_out=0 bytes_out=0 chat_in=0 \
             chat_out=0"
        );
        let all = log.read_all().unwrap();
        assert_eq!(all, [received, sent, off, summary]);
        assert_eq!(admin_commands_that_ran_nothing(&all, &dev), 0);
        assert_eq!(log.verify_links().unwrap().status, ChainStatus::MissingHead);
    }

    #[test]
    fn most_restrictive_is_monotone_toward_view_only() {
        use SessionMode::*;
        assert_eq!(SessionMode::most_restrictive(Control, Control), Control);
        assert_eq!(SessionMode::most_restrictive(Control, ViewOnly), ViewOnly);
        assert_eq!(SessionMode::most_restrictive(ViewOnly, Control), ViewOnly);
        assert_eq!(SessionMode::most_restrictive(ViewOnly, ViewOnly), ViewOnly);
        assert_eq!(SessionMode::from_wire(1), Some(ViewOnly));
        assert_eq!(SessionMode::from_wire(7), None);
    }

    #[test]
    fn chain_links_and_tags_verify_and_tamper_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let log = SessionLog::new(dir.path().join("sessions.log"));
        // two untagged lines (attended-only), then a key, then tagged lines
        let h1 = log
            .append_chained(&SessionRecord::now(SessionEvent::PairAccepted))
            .unwrap();
        let h2 = log
            .append_chained(&SessionRecord::now(SessionEvent::SessionStarted))
            .unwrap();
        assert_ne!(h1, h2);
        log.set_log_key(Some(Zeroizing::new([9u8; 32])));
        let h3 = log
            .append_chained(&SessionRecord::now(SessionEvent::GrantCreated))
            .unwrap();
        let h4 = log
            .append_chained(&SessionRecord::now(SessionEvent::UnattendedEnabled))
            .unwrap();

        let lines = log.read_lines().unwrap();
        assert_eq!(lines.len(), 4);
        let c1 = parse_line_chain(&lines[0]).unwrap();
        assert_eq!(c1.prev, None);
        assert_eq!(c1.tag, None);
        let c2 = parse_line_chain(&lines[1]).unwrap();
        assert_eq!(c2.prev, Some(h1));
        let c3 = parse_line_chain(&lines[2]).unwrap();
        assert_eq!(c3.prev, Some(h2));
        assert!(c3.tag.is_some());
        assert_eq!(line_hash(lines[3].as_bytes()), h4);

        // head at the last line: valid
        let rep = log.verify_chain(Some(&h4), None).unwrap();
        assert_eq!(rep.status, ChainStatus::Valid);
        assert_eq!(rep.lines, 4);
        assert_eq!(rep.last_hash, Some(h4));
        assert_eq!(rep.tagged_beyond_head, 0);

        // head one behind: the tagged line beyond it is accepted and counted
        let rep = log.verify_chain(Some(&h3), None).unwrap();
        assert_eq!(rep.status, ChainStatus::Valid);
        assert_eq!(rep.tagged_beyond_head, 1);
        assert_eq!(rep.last_hash, Some(h4));

        // no head at all: warning
        let rep = log.verify_chain(None, None).unwrap();
        assert_eq!(rep.status, ChainStatus::MissingHead);

        // a foreign head: truncated
        let rep = log.verify_chain(Some(&[0xaa; 32]), None).unwrap();
        assert!(matches!(rep.status, ChainStatus::Broken { .. }));

        // a line appended without the key beyond the head is refused
        std::fs::OpenOptions::new()
            .append(true)
            .open(log.path())
            .unwrap()
            .write_all(
                format!(
                    "{{\"ts\":\"x\",\"event\":\"grant_revoked\",\"prev\":\"{}\",\"tag\":null}}\n",
                    hex::encode(h4)
                )
                .as_bytes(),
            )
            .unwrap();
        let rep = log.verify_chain(Some(&h4), None).unwrap();
        assert!(
            matches!(rep.status, ChainStatus::Broken { line: 5, .. }),
            "{rep:?}"
        );

        // tampering with an earlier line breaks the chain there
        let mut text = std::fs::read_to_string(log.path()).unwrap();
        text = text.replacen("grant_created", "grant_revoked", 1);
        std::fs::write(log.path(), text).unwrap();
        let rep = log.verify_chain(Some(&h4), None).unwrap();
        assert!(matches!(rep.status, ChainStatus::Broken { line: 3, .. }));
    }

    #[test]
    fn rotation_keeps_the_chain_across_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.log");
        let log = SessionLog::new(&path);
        log.set_log_key(Some(Zeroizing::new([1u8; 32])));
        let h1 = log
            .append_chained(&SessionRecord::now(SessionEvent::GrantCreated))
            .unwrap();
        // grow the live file past the rotation threshold with one (foreign) padding line
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            let big = vec![b'x'; ROTATE_AT_BYTES as usize];
            f.write_all(&big).unwrap();
            f.write_all(b"\n").unwrap();
        }
        let padding_hash = {
            let text = std::fs::read_to_string(&path).unwrap();
            line_hash(text.lines().last().unwrap().as_bytes())
        };
        // a fresh handle (as after a restart) picks the tail up from the file
        let log2 = SessionLog::new(&path);
        log2.set_log_key(Some(Zeroizing::new([1u8; 32])));
        let h2 = log2
            .append_chained(&SessionRecord::now(SessionEvent::GrantRevoked))
            .unwrap();
        assert!(log2.rotated_path(1).exists(), "rotation happened");
        let live = log2.read_lines().unwrap();
        assert_eq!(live.len(), 1);
        let c = parse_line_chain(&live[0]).unwrap();
        assert_eq!(
            c.prev,
            Some(padding_hash),
            "prev = last line of the rotated file"
        );
        assert_ne!(h1, h2);
        // a second rotation shifts .1 to .2
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            let big = vec![b'y'; ROTATE_AT_BYTES as usize];
            f.write_all(&big).unwrap();
            f.write_all(b"\n").unwrap();
        }
        log2.append(&SessionRecord::now(SessionEvent::GrantPruned))
            .unwrap();
        assert!(log2.rotated_path(2).exists());
        let one = std::fs::read_to_string(log2.rotated_path(2)).unwrap();
        assert!(one.starts_with('{'), "oldest file holds the first line");
    }

    #[test]
    fn two_handles_on_one_file_keep_a_single_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.log");
        let a = SessionLog::new(&path);
        let b = SessionLog::new(&path);
        let key = Zeroizing::new([4u8; 32]);
        a.set_log_key(Some(key.clone()));
        b.set_log_key(Some(key));
        let mut hashes = Vec::new();
        for i in 0..6 {
            let handle = if i % 2 == 0 { &a } else { &b };
            hashes.push(
                handle
                    .append_chained(&SessionRecord::now(SessionEvent::GrantChanged))
                    .unwrap(),
            );
        }
        let lines = a.read_lines().unwrap();
        assert_eq!(lines.len(), 6);
        for (i, line) in lines.iter().enumerate().skip(1) {
            let c = parse_line_chain(line).unwrap();
            assert_eq!(
                c.prev,
                Some(hashes[i - 1]),
                "line {i} links to its predecessor"
            );
        }
        let rep = a.verify_chain(Some(&hashes[5]), None).unwrap();
        assert_eq!(rep.status, ChainStatus::Valid, "{rep:?}");
        let rep = b.verify_chain(Some(&hashes[2]), None).unwrap();
        assert_eq!(rep.status, ChainStatus::Valid);
        assert_eq!(rep.tagged_beyond_head, 3);
        // a long last line (beyond the tail window) is still found
        let long = SessionRecord::now(SessionEvent::GrantChanged).detail("y".repeat(70_000));
        let h_long = a.append_chained(&long).unwrap();
        let h_next = b
            .append_chained(&SessionRecord::now(SessionEvent::GrantRevoked))
            .unwrap();
        let lines = a.read_lines().unwrap();
        assert_eq!(parse_line_chain(&lines[7]).unwrap().prev, Some(h_long));
        assert_eq!(
            a.verify_chain(Some(&h_next), None).unwrap().status,
            ChainStatus::Valid
        );
    }

    #[test]
    fn reject_aggregator_emits_one_line_per_window() {
        use std::time::Duration;
        let dev = DeviceId::from_bytes([3u8; 32]);
        let mut agg = RejectAggregator::default();
        assert!(
            agg.note(dev, 0x0010, Duration::from_secs(0), 100)
                .is_empty()
        );
        assert!(
            agg.note(dev, 0x0010, Duration::from_secs(10), 110)
                .is_empty()
        );
        assert!(
            agg.note(dev, 0x0011, Duration::from_secs(20), 120)
                .is_empty()
        );
        assert_eq!(agg.pending(), 2);
        let out = agg.note(dev, 0x0010, Duration::from_secs(61), 161);
        assert_eq!(
            out,
            vec![AggregatedReject {
                device: Some(dev),
                reason: 0x0010,
                count: 2,
                distinct: None,
                first_at: 100
            }]
        );
        assert_eq!(agg.pending(), 2);
        let out = agg.drain(Duration::from_secs(200));
        assert_eq!(out.len(), 2);
        assert!(agg.flush_all().is_empty());
    }

    /// core-storage-1: a stranger who signs every attempt with a fresh key must not
    /// get a line per key, or it rotates the whole retained log away.
    #[test]
    fn fresh_keys_share_a_bounded_number_of_lines() {
        use std::time::Duration;
        let mut agg = RejectAggregator::default();
        for i in 0..100u8 {
            let mut key = [0x5Au8; 32];
            key[0] = i;
            assert!(
                agg.note(
                    DeviceId::from_bytes(key),
                    0x0012,
                    Duration::from_secs(1),
                    100
                )
                .is_empty()
            );
        }
        let out = agg.drain(Duration::from_secs(61));
        assert!(
            out.len() <= RejectAggregator::MAX_DEVICE_BUCKETS + 1,
            "{} lines for 100 fresh keys",
            out.len()
        );
        assert_eq!(out.iter().map(|a| a.count).sum::<u32>(), 100);
        let overflow = out.iter().find(|a| a.device.is_none()).unwrap();
        let keys = 100 - RejectAggregator::MAX_DEVICE_BUCKETS;
        assert_eq!(overflow.count as usize, keys);
        assert_eq!(overflow.distinct, Some(keys as u32));
        assert_eq!(agg.pending(), 0);

        // Rejects any key could provoke: one host-wide line per reason and window,
        // whatever the number of keys; `distinct` stops at its cap.
        for i in 0..10_000u32 {
            let mut key = [0xA5u8; 32];
            key[..4].copy_from_slice(&i.to_be_bytes());
            assert!(
                agg.note_host_wide(
                    DeviceId::from_bytes(key),
                    0x0012,
                    Duration::from_secs(70),
                    170
                )
                .is_empty()
            );
        }
        let out = agg.flush_all();
        assert_eq!(
            out,
            vec![AggregatedReject {
                device: None,
                reason: 0x0012,
                count: 10_000,
                distinct: Some(RejectAggregator::MAX_DISTINCT as u32),
                first_at: 170,
            }]
        );
    }

    /// The host-wide line has no device and says how many keys it counted; a line
    /// without the new field keeps its bytes, and both read back.
    #[test]
    fn a_host_wide_reject_line_reads_back_and_old_lines_keep_their_bytes() {
        let host_wide = SessionRecord::at(0, SessionEvent::PairRejected)
            .detail("RATE_LIMITED")
            .count(500)
            .distinct(480);
        let line = serde_json::to_string(&host_wide).unwrap();
        assert!(line.contains("\"distinct\":480"), "{line}");
        assert!(!line.contains("peer_device"), "{line}");
        let back: SessionRecord = serde_json::from_str(&line).unwrap();
        assert_eq!(back, host_wide);
        let old = SessionRecord::at(0, SessionEvent::PairRejected)
            .device(DeviceId::from_bytes([3u8; 32]))
            .detail("BANNED")
            .count(2);
        let old_line = serde_json::to_string(&old).unwrap();
        assert!(!old_line.contains("distinct"), "{old_line}");
        let tmp = tempfile::tempdir().unwrap();
        let log = SessionLog::new(tmp.path().join("sessions.log"));
        log.append(&old).unwrap();
        let head = log.append_chained(&host_wide).unwrap();
        assert_eq!(log.read_all().unwrap(), vec![old, host_wide]);
        assert_eq!(
            log.verify_chain(Some(&head), None).unwrap().status,
            ChainStatus::Valid
        );
    }

    #[test]
    fn record_at_formats_unix_time() {
        let r = SessionRecord::at(1_700_000_000, SessionEvent::ClockAnomaly).count(3);
        assert_eq!(r.ts, "2023-11-14T22:13:20Z");
        assert_eq!(r.count, Some(3));
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains("\"event\":\"clock_anomaly\""));
        assert!(!json.contains("grant"));
    }

    #[test]
    fn torn_last_line_is_healed_by_the_next_append_and_tolerated_by_the_verifier() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.log");
        let log = SessionLog::new(&path);
        log.set_log_key(Some(Zeroizing::new([2u8; 32])));
        let h1 = log
            .append_chained(&SessionRecord::now(SessionEvent::GrantCreated))
            .unwrap();
        log.append_chained(&SessionRecord::now(SessionEvent::UnattendedEnabled))
            .unwrap();
        // a crash between write_all and sync_all: the last line loses its tail
        let text = std::fs::read_to_string(&path).unwrap();
        let cut = text.len() - 40;
        std::fs::write(&path, &text.as_bytes()[..cut]).unwrap();
        let fragment = std::fs::read_to_string(&path).unwrap();
        let fragment = fragment.lines().last().unwrap().to_owned();
        assert!(parse_line_chain(&fragment).is_none());
        // the crash state itself: tolerated as the trailing torn line
        let rep = log.verify_chain(Some(&h1), None).unwrap();
        assert_eq!(rep.status, ChainStatus::Valid, "{rep:?}");
        assert_eq!(rep.torn_lines, 1);
        assert_eq!(rep.tagged_beyond_head, 0);
        // the next append terminates the fragment and links to it
        let log2 = SessionLog::new(&path);
        log2.set_log_key(Some(Zeroizing::new([2u8; 32])));
        let h3 = log2
            .append_chained(&SessionRecord::now(SessionEvent::GrantRevoked))
            .unwrap();
        let lines = log2.read_lines().unwrap();
        assert_eq!(lines.len(), 3, "the fragment is its own line");
        assert_eq!(lines[1], fragment);
        assert_eq!(
            parse_line_chain(&lines[2]).unwrap().prev,
            Some(line_hash(fragment.as_bytes()))
        );
        let rep = log2.verify_chain(Some(&h1), None).unwrap();
        assert_eq!(rep.status, ChainStatus::Valid, "{rep:?}");
        assert_eq!(rep.torn_lines, 1);
        assert_eq!(
            rep.tagged_beyond_head, 1,
            "the vouching line is beyond the head"
        );
        assert_eq!(rep.last_hash, Some(h3));
        assert_eq!(
            log2.verify_chain(Some(&h3), None).unwrap().status,
            ChainStatus::Valid
        );
        // readers skip the fragment
        assert_eq!(log2.read_all().unwrap().len(), 2);
        // a foreign record without chain members is not a torn line
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"{\"ts\":\"x\",\"event\":\"session_ended\"}\n")
            .unwrap();
        let rep = log2.verify_chain(Some(&h3), None).unwrap();
        assert!(
            matches!(rep.status, ChainStatus::Broken { line: 4, .. }),
            "{rep:?}"
        );
    }

    /// B13: a crash that cuts the last line inside a multi-byte character leaves
    /// bytes that are not UTF-8. The verifier read lines as text and failed with an
    /// I/O error, which, run at every host start, would have failed every start
    /// after it; the fragment is now a torn line like any other, tolerated at the
    /// end and once the next append links to it, and the chain still verifies.
    #[test]
    fn a_line_cut_inside_a_character_is_a_torn_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.log");
        let log = SessionLog::new(&path);
        log.set_log_key(Some(Zeroizing::new([4u8; 32])));
        let h1 = log
            .append_chained(&SessionRecord::now(SessionEvent::GrantCreated))
            .unwrap();
        log.append_chained(
            &SessionRecord::now(SessionEvent::GrantChanged).detail("Zoë's laptop, 東京"),
        )
        .unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let cut = bytes.windows(2).rposition(|w| w == "ë".as_bytes()).unwrap() + 1;
        std::fs::write(&path, &bytes[..cut]).unwrap();
        let fragment =
            bytes[bytes[..cut].iter().rposition(|b| *b == b'\n').unwrap() + 1..cut].to_vec();
        assert!(std::str::from_utf8(&fragment).is_err(), "cut inside the ë");

        let rep = log.verify_chain(Some(&h1), None).unwrap();
        assert_eq!(rep.status, ChainStatus::Valid, "{rep:?}");
        assert_eq!((rep.lines, rep.torn_lines), (2, 1));
        assert_eq!(rep.last_hash, Some(line_hash(&fragment)));

        let log2 = SessionLog::new(&path);
        log2.set_log_key(Some(Zeroizing::new([4u8; 32])));
        let h3 = log2
            .append_chained(&SessionRecord::now(SessionEvent::GrantRevoked))
            .unwrap();
        let rep = log2.verify_chain(Some(&h1), None).unwrap();
        assert_eq!(rep.status, ChainStatus::Valid, "{rep:?}");
        assert_eq!(
            (rep.lines, rep.torn_lines, rep.tagged_beyond_head),
            (3, 1, 1)
        );
        assert_eq!(rep.last_hash, Some(h3));
        assert_eq!(
            log2.read_all().unwrap().len(),
            2,
            "readers skip the fragment"
        );

        // Bytes that are not UTF-8 and that no chained line vouches for still break it.
        let mut forged = std::fs::read(&path).unwrap();
        forged.extend_from_slice(b"\xff\xfe{\n");
        forged.extend_from_slice(
            b"{\"ts\":\"x\",\"event\":\"grant_created\",\"prev\":null,\"tag\":null}\n",
        );
        std::fs::write(&path, &forged).unwrap();
        let rep = log2.verify_chain(Some(&h3), None).unwrap();
        assert!(
            matches!(rep.status, ChainStatus::Broken { line: 4, .. }),
            "{rep:?}"
        );
    }

    #[test]
    fn front_truncation_is_detected_while_the_window_never_overflowed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.log");
        let log = SessionLog::new(&path);
        log.set_log_key(Some(Zeroizing::new([3u8; 32])));
        let mut last = [0u8; 32];
        for _ in 0..4 {
            last = log
                .append_chained(&SessionRecord::now(SessionEvent::GrantChanged))
                .unwrap();
        }
        assert_eq!(
            log.verify_chain(Some(&last), None).unwrap().status,
            ChainStatus::Valid
        );
        // delete the first line: the head still matches, but the front is gone
        let text = std::fs::read_to_string(&path).unwrap();
        let rest: String = text.lines().skip(1).map(|l| format!("{l}\n")).collect();
        std::fs::write(&path, rest).unwrap();
        let rep = log.verify_chain(Some(&last), None).unwrap();
        assert!(
            matches!(&rep.status, ChainStatus::Broken { line: 1, reason, .. } if reason.contains("front")),
            "{rep:?}"
        );
        // once the retention window overflowed the check is bounded to the window
        std::fs::write(log.rotated_path(ROTATE_KEEP), "").unwrap();
        assert_eq!(
            log.verify_chain(Some(&last), None).unwrap().status,
            ChainStatus::Valid
        );
    }

    #[test]
    fn key_epoch_skips_tags_of_a_wiped_key_but_keeps_the_links() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.log");
        let log = SessionLog::new(&path);
        // epoch 1 under K1
        log.set_log_key(Some(Zeroizing::new([1u8; 32])));
        log.append_chained(&SessionRecord::now(SessionEvent::GrantCreated))
            .unwrap();
        log.append_chained(&SessionRecord::now(SessionEvent::UnattendedEnabled))
            .unwrap();
        // Rotate ID: the key is gone, the marker line is untagged
        log.set_log_key(None);
        let boundary = log
            .append_chained(&SessionRecord::now(SessionEvent::HostIdRotated))
            .unwrap();
        assert_eq!(log.tail_hash().unwrap(), Some(boundary));
        // epoch 2 under K2
        log.set_log_key(Some(Zeroizing::new([2u8; 32])));
        let h4 = log
            .append_chained(&SessionRecord::now(SessionEvent::UnattendedEnabled))
            .unwrap();
        let h5 = log
            .append_chained(&SessionRecord::now(SessionEvent::GrantCreated))
            .unwrap();
        // without the epoch the K1 tags cannot verify under K2
        let rep = log.verify_chain(Some(&h5), None).unwrap();
        assert!(
            matches!(&rep.status, ChainStatus::Broken { line: 1, reason, .. } if reason == "tag does not verify"),
            "{rep:?}"
        );
        // with it the K1 lines are prev-linked only and the K2 lines verified
        let rep = log.verify_chain(Some(&h5), Some(&boundary)).unwrap();
        assert_eq!(rep.status, ChainStatus::Valid, "{rep:?}");
        assert_eq!(rep.previous_epoch_lines, 2);
        assert_eq!(rep.lines, 5);
        let rep = log.verify_chain(Some(&h4), Some(&boundary)).unwrap();
        assert_eq!(rep.status, ChainStatus::Valid);
        assert_eq!(rep.tagged_beyond_head, 1);
        // an epoch line that rotation discarded: every retained line is treated as
        // the previous epoch, and a forged line beyond the head is still refused
        let rep = log.verify_chain(Some(&h5), Some(&[0x42; 32])).unwrap();
        assert_eq!(rep.status, ChainStatus::Valid, "{rep:?}");
        assert_eq!(rep.previous_epoch_lines, 4);
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(
                format!(
                    "{{\"ts\":\"x\",\"event\":\"grant_revoked\",\"prev\":\"{}\",\"tag\":null}}\n",
                    hex::encode(h5)
                )
                .as_bytes(),
            )
            .unwrap();
        let rep = log.verify_chain(Some(&h5), Some(&[0x42; 32])).unwrap();
        assert!(
            matches!(rep.status, ChainStatus::Broken { line: 6, .. }),
            "{rep:?}"
        );
        // tampering before the boundary breaks a prev link, tampering at the boundary too
        let text = std::fs::read_to_string(&path).unwrap();
        let text = text.replacen("grant_created", "grant_revoked", 1);
        std::fs::write(&path, text).unwrap();
        let rep = log.verify_chain(Some(&h5), Some(&boundary)).unwrap();
        assert!(
            matches!(rep.status, ChainStatus::Broken { line: 2, .. }),
            "{rep:?}"
        );
    }

    /// §B.8.6.1 (decision M1-67): the device card's count rises for each admin command
    /// of the device that ran nothing: one refused, one unknown (refused too), an
    /// `end_session` while it had no session open; not for an `end_session` during its
    /// open session, an executed `revoke`, another device's commands, or after its
    /// session ended for nothing but a later `end_session`.
    #[test]
    fn the_card_count_rises_for_an_admin_command_that_ran_nothing() {
        let dev = DeviceId::from_bytes([1u8; 32]);
        let other = DeviceId::from_bytes([2u8; 32]);
        let admin = |device, op: &str, ok: bool| {
            SessionRecord::at(1_700_000_000, SessionEvent::AdminRequest)
                .device(device)
                .op(op)
                .ok(ok)
                .unattended(true)
        };
        let started = SessionRecord::at(1_700_000_000, SessionEvent::SessionStarted)
            .peer(dev, "Laptop")
            .session("s1")
            .mode(SessionMode::Control)
            .unattended(true);
        let ended = SessionRecord::at(1_700_000_100, SessionEvent::SessionEnded)
            .peer(dev, "Laptop")
            .session("s1");
        let mut records = Vec::new();
        let count = |records: &[SessionRecord]| admin_commands_that_ran_nothing(records, &dev);
        assert_eq!(count(&records), 0);
        records.push(admin(dev, "suspend", false));
        assert_eq!(count(&records), 1, "refused");
        records.push(admin(dev, "unknown", false));
        assert_eq!(count(&records), 2, "unknown");
        records.push(admin(dev, "end_session", true));
        assert_eq!(count(&records), 3, "no session open");
        records.push(started);
        records.push(admin(dev, "end_session", true));
        assert_eq!(count(&records), 3, "its session was open");
        records.push(ended);
        records.push(admin(dev, "revoke", true));
        assert_eq!(count(&records), 3, "an executed revoke");
        records.push(admin(other, "suspend", false));
        records.push(admin(other, "end_session", true));
        assert_eq!(count(&records), 3, "another device's");
        records.push(admin(dev, "end_session", true));
        assert_eq!(count(&records), 4, "its session had ended");
    }

    /// Counting reads the records only: the live file and a rotated one are
    /// byte-identical before and after.
    #[test]
    fn counting_writes_nothing_to_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let log = SessionLog::new(dir.path().join("logs").join("sessions.log"));
        let dev = DeviceId::from_bytes([1u8; 32]);
        let refused = SessionRecord::now(SessionEvent::AdminRequest)
            .device(dev)
            .op("suspend")
            .ok(false);
        log.append(&refused).unwrap();
        let rotated = log.rotated_path(1);
        std::fs::copy(log.path(), &rotated).unwrap();
        log.append(&refused).unwrap();
        let before = (
            std::fs::read(log.path()).unwrap(),
            std::fs::read(&rotated).unwrap(),
        );
        let records = log.read_all_including_rotated().unwrap();
        assert_eq!(admin_commands_that_ran_nothing(&records, &dev), 3);
        let after = (
            std::fs::read(log.path()).unwrap(),
            std::fs::read(&rotated).unwrap(),
        );
        assert_eq!(before, after);
    }

    /// A line that is not UTF-8 is skipped as malformed, and the records around it
    /// are read; the window's reader says that part could not be read.
    #[test]
    fn a_line_that_is_not_utf8_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let log = SessionLog::new(dir.path().join("logs").join("sessions.log"));
        let dev = DeviceId::from_bytes([1u8; 32]);
        let r1 = SessionRecord::now(SessionEvent::PairAccepted).peer(dev, "Laptop");
        let r2 = SessionRecord::now(SessionEvent::PairRejected).peer(dev, "Laptop");
        log.append(&r1).unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(log.path())
            .unwrap()
            .write_all(b"{\"event\":\"\xff\xfe\"}\n")
            .unwrap();
        log.append(&r2).unwrap();
        assert_eq!(log.read_all().unwrap(), vec![r1.clone(), r2.clone()]);
        assert_eq!(log.read_all_readable(), (vec![r1, r2], false));
    }

    /// A file that cannot be read keeps what the other files hold: the window's reader
    /// returns the records it could read and says that part could not be.
    #[test]
    fn a_file_that_cannot_be_read_keeps_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let log = SessionLog::new(dir.path().join("logs").join("sessions.log"));
        let dev = DeviceId::from_bytes([1u8; 32]);
        let r1 = SessionRecord::now(SessionEvent::PairAccepted).peer(dev, "Laptop");
        log.append(&r1).unwrap();
        std::fs::rename(log.path(), log.rotated_path(1)).unwrap();
        // A directory where the live file is: it opens, but cannot be read.
        std::fs::create_dir(log.path()).unwrap();
        assert!(log.read_all_including_rotated().is_err());
        assert_eq!(log.read_all_readable(), (vec![r1], false));
    }

    /// What a child process of the tests below is told by its environment,
    /// when this test binary was started as one.
    const CHILD_ROLE: &str = "TORNECT_TEST_SESSION_LOG_ROLE";
    const CHILD_LOG: &str = "TORNECT_TEST_SESSION_LOG_PATH";
    const CHILD_SIGNAL: &str = "TORNECT_TEST_SESSION_LOG_SIGNAL";
    /// How many records each appending child writes.
    const CHILD_APPENDS: usize = 150;

    /// Whether this process is a child of one of the tests below, after it
    /// did its part: `append` waits for the signal file and appends
    /// [`CHILD_APPENDS`] records; `hold` takes the log's lock as a writer
    /// does, writes the signal file and sleeps until it is killed (a writer
    /// stopped with Ctrl+Z holds the lock as long; a killed one, like a
    /// crashed one, lets the system release it).
    fn ran_as_child() -> bool {
        let Ok(role) = std::env::var(CHILD_ROLE) else {
            return false;
        };
        let log = SessionLog::new(std::env::var(CHILD_LOG).unwrap());
        let signal = PathBuf::from(std::env::var(CHILD_SIGNAL).unwrap());
        match role.as_str() {
            "append" => {
                wait_for(&signal);
                for _ in 0..CHILD_APPENDS {
                    log.append(&SessionRecord::now(SessionEvent::GrantChanged))
                        .unwrap();
                }
            }
            "hold" => {
                let file = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(log.lock_path())
                    .unwrap();
                file.lock().unwrap();
                std::fs::write(&signal, b"held").unwrap();
                std::thread::sleep(std::time::Duration::from_secs(120));
            }
            other => panic!("unknown role {other}"),
        }
        true
    }

    fn wait_for(path: &Path) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !path.exists() {
            assert!(std::time::Instant::now() < deadline, "{path:?} never came");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// This test binary again, running only the test `name`, as a child in
    /// `role` on the log at `log`.
    fn spawn_child(name: &str, role: &str, log: &Path, signal: &Path) -> std::process::Child {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--test-threads=1", "--quiet"])
            .env(CHILD_ROLE, role)
            .env(CHILD_LOG, log)
            .env(CHILD_SIGNAL, signal)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap()
    }

    /// core-storage-3: eight handles on one file, each on its own thread,
    /// append at once. The tail read and the append were serialised per
    /// handle only, so two handles could link to the same tail and fork the
    /// chain (a false "log modified" at every start); the sidecar lock now
    /// spans the rotation check, the tail read, the write and the fsync.
    #[test]
    fn concurrent_handles_never_fork_the_chain() {
        const THREADS: usize = 8;
        const EACH: usize = 100;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.log");
        let start = Arc::new(std::sync::Barrier::new(THREADS));
        let writers: Vec<_> = (0..THREADS)
            .map(|_| {
                let (path, start) = (path.clone(), Arc::clone(&start));
                std::thread::spawn(move || {
                    let log = SessionLog::new(path);
                    start.wait();
                    for _ in 0..EACH {
                        log.append(&SessionRecord::now(SessionEvent::GrantChanged))
                            .unwrap();
                    }
                })
            })
            .collect();
        for w in writers {
            w.join().unwrap();
        }
        let rep = SessionLog::new(&path).verify_links().unwrap();
        assert_eq!(rep.status, ChainStatus::MissingHead, "{rep:?}");
        assert_eq!(rep.lines, THREADS * EACH);
    }

    /// core-storage-3, across processes: two children of this test binary
    /// and this process append to one log at once (a window host beside a
    /// command-line `connect` in the same home), and the chain stays one.
    #[test]
    fn two_processes_never_fork_the_chain() {
        if ran_as_child() {
            return;
        }
        let name = "session_log::tests::two_processes_never_fork_the_chain";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.log");
        let go = dir.path().join("go");
        let mut children: Vec<_> = (0..2)
            .map(|_| spawn_child(name, "append", &path, &go))
            .collect();
        std::fs::write(&go, b"go").unwrap();
        let log = SessionLog::new(&path);
        for _ in 0..CHILD_APPENDS {
            log.append(&SessionRecord::now(SessionEvent::GrantRevoked))
                .unwrap();
        }
        for child in &mut children {
            assert!(child.wait().unwrap().success(), "a child failed");
        }
        let rep = log.verify_links().unwrap();
        assert_eq!(rep.status, ChainStatus::MissingHead, "{rep:?}");
        assert_eq!(rep.lines, 3 * CHILD_APPENDS);
    }

    /// core-storage-3: a holder that never lets go (stopped with Ctrl+Z)
    /// bounds the wait: the append fails after [`APPEND_LOCK_WAIT`] and
    /// writes nothing, and the next one of that handle gives up after
    /// [`STALLED_LOCK_WAIT`] instead of waiting the whole time again.
    /// Readers take no lock and read on meanwhile. A holder that dies (here
    /// killed) frees the log for the next append, and the chain is whole.
    #[test]
    fn a_stopped_holder_bounds_the_wait_and_a_dead_one_frees_the_log() {
        if ran_as_child() {
            return;
        }
        let name =
            "session_log::tests::a_stopped_holder_bounds_the_wait_and_a_dead_one_frees_the_log";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.log");
        let held = dir.path().join("held");
        let log = SessionLog::new(&path);
        let first = SessionRecord::now(SessionEvent::PairAccepted);
        log.append(&first).unwrap();
        let mut holder = spawn_child(name, "hold", &path, &held);
        wait_for(&held);
        let record = SessionRecord::now(SessionEvent::GrantChanged);
        let t = std::time::Instant::now();
        let refused = log.append(&record);
        let waited = t.elapsed();
        assert!(refused.is_err(), "appended while another holds the lock");
        assert!(
            waited >= APPEND_LOCK_WAIT
                && waited < APPEND_LOCK_WAIT + std::time::Duration::from_secs(3),
            "{waited:?}"
        );
        let t = std::time::Instant::now();
        assert!(log.append(&record).is_err(), "still held");
        let waited = t.elapsed();
        assert!(
            waited >= STALLED_LOCK_WAIT && waited < APPEND_LOCK_WAIT / 2,
            "{waited:?}"
        );
        assert_eq!(log.read_all().unwrap(), vec![first.clone()], "readers read");
        assert_eq!(log.verify_links().unwrap().status, ChainStatus::MissingHead);
        holder.kill().unwrap();
        holder.wait().unwrap();
        log.append(&record).expect("a dead holder frees the log");
        assert_eq!(log.read_all().unwrap(), vec![first, record]);
        let rep = log.verify_links().unwrap();
        assert_eq!(rep.status, ChainStatus::MissingHead, "{rep:?}");
    }

    /// core-storage-3: the lock file is this user's only, and a link in its
    /// place is refused, never followed: the append fails, and the link's
    /// target is neither created nor touched.
    #[cfg(unix)]
    #[test]
    fn the_lock_file_is_private_and_never_a_link() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let log = SessionLog::new(dir.path().join("sessions.log"));
        log.append(&SessionRecord::now(SessionEvent::PairAccepted))
            .unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&log.lock_path()), 0o600);
        // one an earlier writer left readable is made private
        std::fs::set_permissions(log.lock_path(), std::fs::Permissions::from_mode(0o644)).unwrap();
        let record = SessionRecord::now(SessionEvent::GrantChanged);
        log.append(&record).unwrap();
        assert_eq!(mode(&log.lock_path()), 0o600);
        for existing in [false, true] {
            std::fs::remove_file(log.lock_path()).unwrap();
            let target = dir.path().join(format!("elsewhere-{existing}"));
            if existing {
                std::fs::write(&target, b"untouched").unwrap();
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            std::os::unix::fs::symlink(&target, log.lock_path()).unwrap();
            assert!(log.append(&record).is_err(), "a link is refused");
            if existing {
                assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
                assert_eq!(mode(&target), 0o644, "its mode is not changed");
            } else {
                assert!(!target.exists(), "nothing is created through a link");
            }
        }
        std::fs::remove_file(log.lock_path()).unwrap();
        log.append(&record).expect("a new lock file");
        assert_eq!(log.verify_links().unwrap().lines, 3);
    }

    /// core-storage-3: a rotation that finds a file another writer already
    /// renamed (a published build, which takes no lock) goes on; another
    /// failure is still one.
    #[test]
    fn a_rename_another_writer_already_did_is_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let gone = dir.path().join("sessions.log");
        rename_unless_gone(&gone, &dir.path().join("sessions.log.1")).unwrap();
        std::fs::create_dir(dir.path().join("a-folder")).unwrap();
        std::fs::write(dir.path().join("a-folder").join("x"), b"x").unwrap();
        std::fs::write(&gone, b"x").unwrap();
        assert!(
            rename_unless_gone(&gone, &dir.path().join("a-folder")).is_err(),
            "another failure is still one"
        );
    }

    /// The warnings one test thread writes.
    #[derive(Clone, Default)]
    struct Said(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Said {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Run `f` with this thread's log lines written to a buffer; what it said.
    fn saying<T>(f: impl FnOnce() -> T) -> (T, String) {
        let said = Said::default();
        let writer = said.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        let out = tracing::subscriber::with_default(subscriber, || {
            // A call site another test's thread reached first, with no
            // subscriber, may be cached as "never"; this thread's answers now.
            tracing::callsite::rebuild_interest_cache();
            f()
        });
        let text = String::from_utf8(said.0.lock().unwrap().clone()).unwrap();
        (out, text)
    }

    /// Integration review, files and locks: an append given a key provider
    /// reads the key only once it holds the sidecar lock, so a key that
    /// appears while it waits for the lock (another process turned
    /// unattended access on) tags its line.
    #[test]
    fn the_key_is_read_once_the_lock_is_held() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let log = SessionLog::new(dir.path().join("sessions.log"));
        log.append(&SessionRecord::now(SessionEvent::PairAccepted))
            .unwrap();
        let held = open_lock_file(&log.lock_path()).unwrap();
        held.lock().unwrap();
        let key = Arc::new(Mutex::new(None::<[u8; 32]>));
        let read = Arc::new(AtomicBool::new(false));
        let writer = {
            let (log, key, read) = (log.clone(), Arc::clone(&key), Arc::clone(&read));
            std::thread::spawn(move || {
                log.append_keyed_by(&SessionRecord::now(SessionEvent::SessionEnded), &|| {
                    read.store(true, Ordering::SeqCst);
                    Ok((*key.lock()).map(Zeroizing::new))
                })
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!read.load(Ordering::SeqCst), "read before the lock");
        *key.lock() = Some([7; 32]);
        held.unlock().unwrap();
        drop(held);
        writer.join().unwrap().unwrap();
        assert!(read.load(Ordering::SeqCst));
        let lines = log.read_lines().unwrap();
        assert_eq!(lines.len(), 2);
        let chain = parse_line_chain(&lines[1]).unwrap();
        assert_eq!(chain.tag, Some(line_tag(&[7; 32], &chain.without_tag)));
    }

    /// Integration review, files and locks: a handle that reads its key at
    /// each append writes nothing while the key exists but cannot be read,
    /// and fails the append with an error [`SessionLog::withheld`] knows (no
    /// other error is one). The handle says so once for a run of such lines,
    /// then their count when a line is written again, tagged, or when it goes.
    #[test]
    fn a_withheld_line_writes_nothing_and_is_said_once_with_the_count() {
        use std::sync::atomic::{AtomicBool, Ordering};
        assert!(!SessionLog::withheld(&CoreError::KeychainLocked(
            "locked".into()
        )));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.log");
        let log = SessionLog::new(&path);
        log.append(&SessionRecord::now(SessionEvent::PairAccepted))
            .unwrap();
        let unreadable = Arc::new(AtomicBool::new(true));
        log.read_key_at_each_append({
            let unreadable = Arc::clone(&unreadable);
            Arc::new(move || {
                if unreadable.load(Ordering::SeqCst) {
                    Err(KeyUnreadable)
                } else {
                    Ok(Some(Zeroizing::new([5; 32])))
                }
            })
        });
        let reader = SessionLog::new(&path);
        let before = std::fs::read(&path).unwrap();
        let ((), said) = saying(move || {
            for _ in 0..3 {
                let e = log
                    .append(&SessionRecord::now(SessionEvent::SessionEnded))
                    .unwrap_err();
                assert!(SessionLog::withheld(&e), "{e}");
            }
            assert_eq!(std::fs::read(&path).unwrap(), before, "nothing written");
            unreadable.store(false, Ordering::SeqCst);
            log.append(&SessionRecord::now(SessionEvent::SessionEnded))
                .unwrap();
            unreadable.store(true, Ordering::SeqCst);
            let e = log
                .append(&SessionRecord::now(SessionEvent::SessionEnded))
                .unwrap_err();
            assert!(SessionLog::withheld(&e), "{e}");
            drop(log);
        });
        assert_eq!(said.matches("WARN").count(), 4, "{said}");
        assert_eq!(
            said.matches("cannot be read, so lines are not written")
                .count(),
            2,
            "{said}"
        );
        assert_eq!(said.matches("can be read again").count(), 1, "{said}");
        assert!(said.contains("lines=3"), "{said}");
        assert!(
            said.contains("because this home's log key could not be read lines=1"),
            "{said}"
        );
        let lines = reader.read_lines().unwrap();
        assert_eq!(lines.len(), 2, "{lines:?}");
        let chain = parse_line_chain(&lines[1]).unwrap();
        assert_eq!(chain.tag, Some(line_tag(&[5; 32], &chain.without_tag)));
    }

    /// Review of integration-1: a handle with a key fallback, on the chain of
    /// a store's handle that installed no key (its `K_master` could not be
    /// read), reads the fallback under the sidecar lock while no key is
    /// installed, writes nothing it cannot tag and says so once, while the
    /// store's own handle never reads it; once the store installs its key,
    /// both tag with that key and the fallback is not read again. The two
    /// share one chain, so their lines in turn are never said as another
    /// writer's.
    #[test]
    fn a_handle_with_a_key_fallback_reads_it_only_while_no_key_is_installed() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.log");
        let store = SessionLog::new(&path);
        store
            .append(&SessionRecord::now(SessionEvent::PairAccepted))
            .unwrap();
        let reads = Arc::new(AtomicUsize::new(0));
        let readable = Arc::new(AtomicBool::new(false));
        let beside = store.with_key_fallback({
            let (reads, readable, lock) =
                (Arc::clone(&reads), Arc::clone(&readable), store.lock_path());
            Arc::new(move || {
                let other = open_lock_file(&lock).unwrap();
                assert!(other.try_lock().is_err(), "read without the lock");
                reads.fetch_add(1, Ordering::SeqCst);
                if readable.load(Ordering::SeqCst) {
                    Ok(Some(Zeroizing::new([6; 32])))
                } else {
                    Err(KeyUnreadable)
                }
            })
        });
        let reader = SessionLog::new(&path);
        let ((), said) = saying(|| {
            for log in [&beside, &beside.clone()] {
                let e = log
                    .append(&SessionRecord::now(SessionEvent::SessionEnded))
                    .unwrap_err();
                assert!(SessionLog::withheld(&e), "{e}");
            }
            assert_eq!(reads.load(Ordering::SeqCst), 2);
            store
                .append(&SessionRecord::now(SessionEvent::StoreLoadFailed))
                .unwrap();
            assert_eq!(
                reads.load(Ordering::SeqCst),
                2,
                "the store's line read the fallback"
            );
            readable.store(true, Ordering::SeqCst);
            beside
                .append(&SessionRecord::now(SessionEvent::SessionEnded))
                .unwrap();
            assert_eq!(reads.load(Ordering::SeqCst), 3);
            // The store's recovery load installs its key.
            readable.store(false, Ordering::SeqCst);
            store.set_log_key(Some(Zeroizing::new([9; 32])));
            beside
                .append(&SessionRecord::now(SessionEvent::SessionEnded))
                .unwrap();
            store
                .append(&SessionRecord::now(SessionEvent::SessionStarted))
                .unwrap();
            assert_eq!(
                reads.load(Ordering::SeqCst),
                3,
                "the fallback was read beside an installed key"
            );
        });
        let lines = reader.read_lines().unwrap();
        assert_eq!(lines.len(), 5, "{lines:?}");
        let tagged = |n: usize, key: Option<[u8; 32]>| {
            let chain = parse_line_chain(&lines[n]).unwrap();
            assert_eq!(
                chain.tag,
                key.map(|k| line_tag(&k, &chain.without_tag)),
                "line {n}"
            );
        };
        tagged(0, None);
        tagged(1, None);
        tagged(2, Some([6; 32]));
        tagged(3, Some([9; 32]));
        tagged(4, Some([9; 32]));
        assert_eq!(
            said.matches("cannot be read, so lines are not written")
                .count(),
            1,
            "{said}"
        );
        assert!(said.contains("can be read again"), "{said}");
        assert!(said.contains("lines=2"), "{said}");
        assert!(!said.contains("another writer"), "{said}");
        // Linked whole (no stored head is given, hence not `Valid`).
        assert_eq!(
            reader.verify_links().unwrap().status,
            ChainStatus::MissingHead
        );
    }

    /// Integration review, files and locks (low): an append says its warnings
    /// (the chain re-synced after another writer's line, a torn last line
    /// terminated) once it has let `sessions.log.lock` go, so a stderr that
    /// blocks (a terminal paused with Ctrl+S, a full pipe) holds no other
    /// writer up: each of those waits [`APPEND_LOCK_WAIT`] for the lock, then
    /// fails, and a refused line refuses an unattended change. They were said
    /// while the lock was held.
    #[test]
    fn an_appends_warnings_are_said_after_it_lets_the_lock_go() {
        use std::io::Write as _;

        /// Notes, for each line written, whether the log's lock was held then.
        #[derive(Clone)]
        struct Probe {
            lock: PathBuf,
            held: Arc<std::sync::Mutex<Vec<bool>>>,
            text: Said,
        }
        impl std::io::Write for Probe {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                let lock = open_lock_file(&self.lock)?;
                // A lock this probe took is let go by name: Windows lets one go
                // when its handle closes only as soon as "available system
                // resources" allow, and the next line's probe would find it.
                let held = match lock.try_lock() {
                    Ok(()) => {
                        lock.unlock()?;
                        false
                    }
                    Err(_) => true,
                };
                self.held.lock().unwrap().push(held);
                self.text.write(bytes)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sessions.log");
        let (a, b) = (SessionLog::new(&path), SessionLog::new(&path));
        a.append(&SessionRecord::now(SessionEvent::PairAccepted))
            .unwrap();
        b.append(&SessionRecord::now(SessionEvent::SessionStarted))
            .unwrap();
        // A crash in the middle of the next line.
        let mut torn = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        torn.write_all(br#"{"ts":"2026-12-08T"#).unwrap();
        drop(torn);
        let probe = Probe {
            lock: a.lock_path(),
            held: Arc::default(),
            text: Said::default(),
        };
        let writer = probe.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            // A call site another test's thread reached first, with no
            // subscriber, may be cached as "never"; this thread's answers now.
            tracing::callsite::rebuild_interest_cache();
            a.append(&SessionRecord::now(SessionEvent::SessionEnded))
                .unwrap();
        });
        let said = String::from_utf8(probe.text.0.lock().unwrap().clone()).unwrap();
        assert!(said.contains("appended to by another writer"), "{said}");
        assert!(said.contains("torn line"), "{said}");
        let held = probe.held.lock().unwrap().clone();
        assert!(
            !held.is_empty() && held.iter().all(|held| !held),
            "said while the lock was held: {held:?}\n{said}"
        );
        assert_eq!(a.verify_links().unwrap().torn_lines, 1);
    }
}
