//! The `HELLO` … `SESSION_ACCEPT` state machines (`docs/PLAN.md` §B.2,
//! §B.8.4.2, §B.8.4.5) and the channel they share.
//!
//! * [`host`] — the host side: `Start → HelloVerified → (PairRequested →
//!   PairAccepted | PairRejected) → AwaitSessionRequest → AwaitConsent →
//!   Established → Closing`, behind the injected seams of [`host::HostDeps`].
//! * [`client`] — the client side: dial, `HELLO`, verify `HELLO_ACK` against
//!   the dialed address, pair with the SAS shown through
//!   [`client::ClientPairingUi`], `SESSION_REQUEST`, verify `SESSION_ACCEPT`.
//! * [`Channel`] — one framed stream with per-direction `msg_id`s, the
//!   negotiated version, the transcript, the strict-alternation window and
//!   the `ERROR` / close discipline. Its reads are cancel safe and its frame
//!   handling never writes ([`Channel::frame_ready`], [`Channel::take_frame`]).
//!   Every network wait is bounded by a [`timeouts`] constant.
//! * [`vectors`] and [`harness`] — the fixed inputs of the golden vectors and
//!   the F1 harness that feeds either FSM arbitrary frames (the fuzz target
//!   and its committed seeds are built on them).
//!
//! Both FSMs are generic over any `AsyncRead + AsyncWrite + Unpin + Send`
//! stream: [`crate::OnionStream`] in production, `tokio::io::duplex` in tests.

pub mod client;
pub mod harness;
pub mod host;
mod rx;
pub mod vectors;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::mpsc;
use tornect_core::DeviceId;
use tornect_core::session_log::{
    AggregatedReject, PathSummary, RejectAggregator, SessionEvent, SessionLog, SessionMode,
    SessionRecord, TransportKind,
};
use tornect_core::trusted;
use zeroize::{Zeroize as _, Zeroizing};

pub use crate::consent::SessionToken;
use crate::envelope::{Envelope, EnvelopeError, Kind, codes};
use crate::framing::{FrameError, HEADER_LEN, MAX_FRAME_LEN, write_frame};
use crate::messages::{self, Body, BodyError, decode_body, encode_body};
use crate::pairing::{BoxFuture, lock};
use crate::transcript::{HostSigner, Transcript, sign_envelope};
use rx::{Filled, RxBuf, RxFault};

/// Every timer of §B.8.4.5, plus the ones the plan leaves to M1 (decision M1-13).
pub mod timeouts {
    use std::time::Duration;

    /// Host: a stream that sends no `HELLO` (plan: unauthenticated peers never hold a slot for free).
    pub const HELLO: Duration = Duration::from_secs(30);
    /// Client: `HELLO_ACK` after `HELLO`.
    pub const HELLO_ACK: Duration = Duration::from_secs(20);
    /// Host: `SESSION_REQUEST` after `HELLO_ACK`, restarted at `PAIR_ACCEPT` / `PAIR_REJECT`.
    pub const SESSION_REQUEST: Duration = Duration::from_secs(60);
    /// Host: `PAIR_REQUEST` after `HELLO_ACK` from a key it does not pin. The
    /// client sends it the moment `HELLO_ACK` checks out, so one round trip,
    /// the bound the client gives its own `HELLO_ACK` ([`HELLO_ACK`]); a
    /// stranger past `HELLO` holds its signaling slot no longer than that
    /// before its pairing is asked (signal-protocol-1).
    pub const PAIR_REQUEST: Duration = HELLO_ACK;
    /// Host: the pairing and session popups.
    pub const POPUP: Duration = Duration::from_secs(60);
    /// Client: `PAIR_ACCEPT` / `PAIR_REJECT` after `PAIR_REQUEST` (the host popup's 60 s + Tor).
    pub const PAIR_ACCEPT: Duration = Duration::from_secs(90);
    /// Client: the fixed `30 + 60 + 20 s` for `SESSION_ACCEPT` (never shortened by grant policy).
    pub const SESSION_ACCEPT: Duration = Duration::from_secs(110);
    /// Client: `AUTH_CHALLENGE` after an unattended `SESSION_REQUEST`.
    pub const AUTH_CHALLENGE: Duration = Duration::from_secs(30);
    /// Host: `AUTH_RESPONSE` after `AUTH_CHALLENGE` (charged).
    pub const AUTH_RESPONSE: Duration = Duration::from_secs(30);
    /// Host: `CANDIDATES` / `TOR_FALLBACK` after `SESSION_ACCEPT`, else `BYE{ORPHANED}`.
    pub const ORPHAN: Duration = Duration::from_secs(15);
    /// Either side: a `PONG` after a `PING`.
    pub const PONG: Duration = Duration::from_secs(30);
    /// Host: an established stream with no frame at all (the client keeps the
    /// circuit alive with `PING`s, §B.2 "low-rate heartbeat").
    pub const ESTABLISHED_IDLE: Duration = Duration::from_secs(90);
    /// Client: sending `BYE`, waiting for the host to close, and closing. A
    /// Tor round trip must fit, and a host that stops reading must not keep
    /// the client from leaving (SLICE-B2 B2-8).
    pub const BYE: Duration = Duration::from_secs(3);
}

/// Largest frame accepted before the handshake window closes: a `HELLO`
/// is ≈ 200 bytes and a `SESSION_REQUEST{unattended}` ≈ 300, so an
/// unauthenticated peer can reserve at most this much per stream (A17;
/// decision M1-13). After `SESSION_ACCEPT` the §B.3 64 KiB limit applies.
pub const HANDSHAKE_FRAME_CAP: usize = 8 * 1024;

/// How a handshake or session ended without an accept.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HandshakeError {
    /// We detected a protocol violation, sent `ERROR{code}` and closed.
    #[error("protocol violation {}: {what}", codes::name(*code))]
    Violation {
        /// The `ERROR` code sent.
        code: u16,
        /// Which check failed (fixed text, never peer-controlled).
        what: &'static str,
    },
    /// Client side, unattended: the host's `SESSION_ACCEPT` or `ADMIN_RESULT` failed one of
    /// this side's checks of it (decoding and `validate`, the signature, `token_confirm`,
    /// `quic_spki`, `session_type`, or the request's bound, F-8). Raised where
    /// [`Self::Violation`] would be, after the same `ERROR{code}`, and only for those two
    /// frames, so that the client deletes a remembered password without marking it stale
    /// (decision M1-67, C4); a refused `HELLO_ACK` or `AUTH_CHALLENGE` stays a violation.
    #[error("protocol violation {}: {what}", codes::name(*code))]
    AnswerRefused {
        /// The `ERROR` code sent.
        code: u16,
        /// Which check failed (fixed text, never peer-controlled).
        what: &'static str,
    },
    /// The peer sent `ERROR{code}`.
    #[error("peer reported {}", codes::name(*code))]
    PeerError {
        /// The code.
        code: u16,
        /// The peer's free text (untrusted; render as plain text).
        detail: Option<String>,
    },
    /// The peer sent `BYE{reason}` before the session was established.
    #[error("peer said goodbye ({})", messages::bye::name(*reason))]
    PeerBye {
        /// The reason.
        reason: u16,
        /// Untrusted free text.
        detail: Option<String>,
    },
    /// Client side: the host answered `PAIR_REJECT`.
    #[error("pairing rejected ({})", messages::pair_reject::name(*reason))]
    PairRejected {
        /// A [`messages::pair_reject`] code.
        reason: u16,
        /// Untrusted free text.
        detail: Option<String>,
    },
    /// Client side: the host answered `SESSION_REJECT`.
    #[error("session rejected ({})", messages::reject::name(reject.reason))]
    SessionRejected {
        /// The full reject body.
        reject: Box<messages::SessionReject>,
    },
    /// Client side: the host answered `E_BAD_STATE` to the `SESSION_REQUEST`
    /// of a host this device believes it is paired with, or `PAIR_REJECT` to
    /// its `HELLO` (only a key the host does not pin gets one there) — the
    /// host no longer trusts this device (unpaired there, or its state was
    /// lost). Forget the host and pair again.
    #[error("the host no longer trusts this device: forget it and pair again")]
    PairingLost,
    /// A §B.8.4.5 timer elapsed; the payload says which wait.
    #[error("timed out waiting for {0}")]
    Timeout(&'static str),
    /// The peer closed the stream.
    #[error("peer closed the stream")]
    Closed,
    /// A local decision ended the exchange (SAS not confirmed, kill switch, …).
    #[error("aborted: {0}")]
    Aborted(&'static str),
    /// Client side, unattended: the host's `AUTH_CHALLENGE` did not verify under this
    /// password — a wrong password, or a grant registered again since — so no proof was
    /// sent and the host was told `BYE{CLIENT_AUTH_ABORT}` (§B.8.4.2). The password was not
    /// proven: what the host logs as a failed attempt.
    #[error("the unattended password was not accepted")]
    PasswordRefused,
    /// Client side, unattended: the host's OPAQUE key differs from the one pinned at the
    /// first accept (A16): its unattended setup was created again since, or this is not
    /// that host. Checked before the proof, so none was sent.
    #[error("the host's unattended setup changed since the last connection")]
    ServerKeyChanged,
    /// Framing failure (truncated frame, oversize frame we announced, I/O).
    #[error(transparent)]
    Frame(#[from] FrameError),
    /// Transport I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// A store (trusted devices, known hosts) could not be read or written.
    #[error(transparent)]
    Store(#[from] tornect_core::CoreError),
    /// The OS random number generator failed.
    #[error("random number generator failure: {0}")]
    Rng(String),
}

impl HandshakeError {
    /// The `ERROR` code this side sent, if the error is a violation (a refused answer
    /// included).
    #[must_use]
    pub fn violation_code(&self) -> Option<u16> {
        match self {
            HandshakeError::Violation { code, .. } | HandshakeError::AnswerRefused { code, .. } => {
                Some(*code)
            }
            _ => None,
        }
    }
}

/// Source of nonces and tokens: the OS RNG in production, a scripted one in
/// tests and golden vectors.
pub trait Randomness: Send + Sync {
    /// Fill `buf` with random bytes.
    fn fill(&self, buf: &mut [u8]) -> Result<(), HandshakeError>;
}

/// The OS RNG (`getrandom`).
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRandom;

impl Randomness for OsRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), HandshakeError> {
        getrandom::fill(buf).map_err(|e| HandshakeError::Rng(e.to_string()))
    }
}

/// A [`Randomness`] that hands out scripted values in order (tests and the
/// golden vector); once the script is exhausted it repeats the last value.
#[derive(Debug, Default)]
pub struct ScriptedRandom {
    values: Mutex<Vec<Vec<u8>>>,
}

impl ScriptedRandom {
    /// A script of fills, used in order.
    #[must_use]
    pub fn new(values: Vec<Vec<u8>>) -> Self {
        Self {
            values: Mutex::new(values),
        }
    }
}

impl Randomness for ScriptedRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), HandshakeError> {
        let mut values = lock(&self.values);
        let next = if values.len() > 1 {
            values.remove(0)
        } else {
            values.first().cloned().unwrap_or_default()
        };
        for (dst, src) in buf.iter_mut().zip(next.iter().cycle()) {
            *dst = *src;
        }
        Ok(())
    }
}

/// What happened to a session's administrator helper ([`AuditEvent::AdminHelper`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperEvent {
    /// Connected and checked in time: the accept carries the administrator level.
    Started,
    /// Stopped (the session ended, the helper's panic chord, a lost pipe).
    Stopped,
    /// Not started or not attached: the session got no administrator access.
    Failed,
}

/// Events the host FSM records in `sessions.log` (`docs/PLAN.md` §B.6:
/// every pairing / session event is appended locally). `peer_name` in the
/// log is the *pinned* label only (§B.8.13, §B.8.16): the name a not yet
/// paired peer declares is carried here for the popup and the CLI but never
/// written to the log, where any key could otherwise plant chosen text.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuditEvent {
    /// An unpaired peer asked to pair.
    PairRequested {
        /// The peer.
        device: DeviceId,
        /// Its declared name (normalized) — shown, never logged.
        declared_name: String,
    },
    /// The host user accepted the pairing.
    PairAccepted {
        /// The peer.
        device: DeviceId,
        /// The pinned label.
        label: String,
    },
    /// The pairing was rejected (by the user, a timeout, a ban or a limit).
    PairRejected {
        /// The peer.
        device: DeviceId,
        /// Its declared name (normalized) — shown, never logged.
        declared_name: String,
        /// A [`messages::pair_reject`] code.
        reason: u16,
        /// The refusal is one any key gets ([`PairRefusal::HostRateLimited`]):
        /// logged in the host-wide line of its reason, without the device, so a
        /// key made fresh for every attempt cannot write a line each
        /// (core-storage-1).
        ///
        /// [`PairRefusal::HostRateLimited`]: crate::pairing::PairRefusal::HostRateLimited
        host_wide: bool,
    },
    /// The pairing admission a key this host does not pin took at its `HELLO`
    /// (signal-protocol-1) ended before its `PAIR_REQUEST` opened the `HELLO`'s
    /// commitment: the stream closed or broke, the wait for the request ran
    /// out, or a rule was broken. Nobody was asked, and the host-wide pairing
    /// budget paid for it (finding A of the review of the first fix round).
    /// Logged on the host-wide line of [`PAIR_ABANDONED`], one per window, the
    /// key counted only among its `distinct` keys.
    PairAbandoned {
        /// The key.
        device: DeviceId,
    },
    /// A device that was pinned at its `HELLO` and removed since asked for
    /// a session (signal-protocol-4): answered `ERROR{E_BAD_STATE}`. Logged
    /// as a `session_denied` line with the detail [`UNPAIRED`], aggregated
    /// per device per window like the refusals a key can repeat: a removed
    /// device still holds its key (review note 8 of the first fix round).
    UnpairedSessionRequest {
        /// The key.
        device: DeviceId,
    },
    /// A paired device asked for a session.
    SessionRequested {
        /// The peer.
        device: DeviceId,
        /// The pinned label.
        label: String,
        /// Whether the request carried `unattended`.
        unattended: bool,
    },
    /// A session was accepted (`SESSION_ACCEPT` sent).
    SessionStarted {
        /// The peer.
        device: DeviceId,
        /// The pinned label.
        label: String,
        /// Session id ([`SessionToken::session_id`], a one-way derivation).
        session_id: String,
        /// The mode.
        mode: SessionMode,
        /// The administrator level signed in the accept (r7, §B.8.13).
        elevation: tornect_core::levels::Elevation,
        /// Whether it is an unattended session.
        unattended: bool,
    },
    /// The administrator helper of a session (§B.8.7.5): started (connected
    /// and checked, before the accept), stopped, or failed (the session got
    /// no administrator access).
    AdminHelper {
        /// The peer.
        device: DeviceId,
        /// The pinned label.
        label: String,
        /// The session, once there is one (a helper that failed before the
        /// accept has none).
        session_id: Option<String>,
        /// What happened.
        what: HelperEvent,
        /// Why, in fixed words (never peer-controlled).
        reason: &'static str,
    },
    /// A session request was rejected.
    SessionDenied {
        /// The peer.
        device: DeviceId,
        /// The pinned label.
        label: String,
        /// A [`messages::reject`] code.
        reason: u16,
    },
    /// An established session ended — however it ended: a peer `BYE`, a
    /// protocol violation, a truncated frame, an I/O error, the kill switch or
    /// a timer (§B.6: every session end is logged).
    SessionEnded {
        /// The peer.
        device: DeviceId,
        /// The pinned label.
        label: String,
        /// Session id.
        session_id: String,
        /// How (fixed text, never peer-controlled).
        detail: String,
        /// The route the media took ([`PathExchange::outcome`]), when it bound.
        transport: Option<TransportKind>,
        /// What the direct-path phase came to ([`PathExchange::outcome`]).
        path: Option<PathSummary>,
    },
    /// The requester left (its stream closed or broken) while its request
    /// waited for this host: a pairing or session card, the block window, or
    /// the answer that could not be written. The card was taken down; nothing
    /// was pinned or started.
    /// Logged as a `pair_rejected` or `session_denied` line with the detail
    /// [`REQUESTER_LEFT`].
    RequesterLeft {
        /// The peer.
        device: DeviceId,
        /// The pinned label for a session request; none for a pairing request
        /// (a declared name is never logged).
        label: Option<String>,
        /// Which card it was waiting on: what it asked for.
        popup: SuppressedPopup,
    },
    /// The owner allowed a pairing and `PAIR_ACCEPT` went out, but the pin
    /// could not be written: the device is not paired here, neither in the
    /// file nor in this running host. Logged as a `pair_rejected` line with
    /// the detail [`PAIR_NOT_SAVED`].
    PairNotSaved {
        /// The peer.
        device: DeviceId,
    },
    /// A consent question that no person answered because nobody could
    /// (findings app-cli-host-1, app-ui-consent-2): the host has no one to
    /// ask or could not put the question ([`PairDecision::NotAsked`],
    /// [`SessionDecision::NotAsked`]), or it was taken down before an answer
    /// (`withdrawn`: a kill, or another session going live). Logged as a
    /// `pair_rejected` or `session_denied` line with the detail
    /// [`NOT_ASKED`] or [`WITHDRAWN`]: neither a person's refusal (`DENIED`)
    /// nor an admission abandoned before its request ([`PAIR_ABANDONED`]).
    ///
    /// [`PairDecision::NotAsked`]: crate::pairing::PairDecision::NotAsked
    /// [`SessionDecision::NotAsked`]: crate::pairing::SessionDecision::NotAsked
    NotAsked {
        /// The peer.
        device: DeviceId,
        /// The pinned label (a session request, or the re-pair of a pinned
        /// device); none for a key this host does not pin (a declared name
        /// is never logged).
        label: Option<String>,
        /// Which question it was.
        popup: SuppressedPopup,
        /// The question was withdrawn rather than never put.
        withdrawn: bool,
    },
    /// A consent popup was not shown because a remote session is live
    /// (§B.8.6.2: answered `BUSY`, `popup_suppressed_remote_session` logged,
    /// the owner notified afterwards).
    PopupSuppressed {
        /// The peer.
        device: DeviceId,
        /// The pinned label, when the peer is paired.
        label: Option<String>,
        /// Which popup.
        popup: SuppressedPopup,
    },
}

/// The `detail` of the log line of [`AuditEvent::RequesterLeft`]: not a wire
/// code, nothing was sent.
pub const REQUESTER_LEFT: &str = "REQUESTER_LEFT";

/// The `detail` of the log line of [`AuditEvent::NotAsked`] for a question
/// nobody could answer: not a wire code (the requester was answered
/// `TIMEOUT` or `POPUP_TIMEOUT`). A `pair_rejected` or `session_denied` line
/// with a `detail` it does not know is one the v0.1.0-slice.2 reader already
/// reads.
pub const NOT_ASKED: &str = "NOT_ASKED";

/// The `detail` of the log line of [`AuditEvent::NotAsked`] for a question
/// withdrawn before an answer: not a wire code (the requester was answered
/// `BUSY`).
pub const WITHDRAWN: &str = "WITHDRAWN";

/// The `detail` of the log line of [`AuditEvent::PairNotSaved`]: not a wire
/// code, the requester was answered `PAIR_ACCEPT`.
pub const PAIR_NOT_SAVED: &str = "PAIR_NOT_SAVED";

/// The `detail` of the host-wide `pair_rejected` line that counts
/// [`AuditEvent::PairAbandoned`]: not a wire code, nothing was answered. A
/// `pair_rejected` line with a `detail` it does not know, a `count` and no
/// device is one the v0.1.0-slice.2 reader already reads.
pub const PAIR_ABANDONED: &str = "NO_PAIR_REQUEST";

/// The `detail` of the `session_denied` line of
/// [`AuditEvent::UnpairedSessionRequest`]: not a wire code, the answer was
/// `ERROR{E_BAD_STATE}`. A `session_denied` line with a `detail` it does not
/// know and a `count` is one the v0.1.0-slice.2 reader already reads.
pub const UNPAIRED: &str = "UNPAIRED";

/// Which consent popup [`AuditEvent::PopupSuppressed`] or
/// [`AuditEvent::RequesterLeft`] refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuppressedPopup {
    /// The pairing popup (`PAIR_REJECT{BUSY}`).
    Pairing,
    /// The session popup (`SESSION_REJECT{BUSY}`).
    Session,
}

impl SuppressedPopup {
    /// The `detail` word in the log line.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Pairing => "pairing",
            Self::Session => "session",
        }
    }
}

/// Where the host FSM records [`AuditEvent`]s.
pub trait HandshakeAudit: Send + Sync {
    /// Record `event`; failures are the implementation's to log, never fatal.
    fn record(&self, event: AuditEvent);
}

/// Records nothing (tests, the client role).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoAudit;

impl HandshakeAudit for NoAudit {
    fn record(&self, _: AuditEvent) {}
}

/// `sessions.log` as the host FSM's audit sink (§B.6 "all session starts/ends
/// logged locally", §B.8.13 field rules).
///
/// Every event is one line, except the rejects a peer can provoke without a
/// human in the loop — `PAIR_REJECT{BANNED | IN_FLIGHT | RATE_LIMITED}`,
/// `SESSION_REJECT{BUSY}` and the unattended refusals before a charge
/// ([`HostAudit::aggregates_session_reject`]) — which are rate-aggregated the way the plan
/// aggregates pre-PAKE rejects: one line per (device, reason) per
/// [`RejectAggregator::WINDOW`], stamped with the first occurrence and
/// carrying `count`, so one key cannot fill the log at the circuit rate. A
/// refusal that any key gets (the host-wide pairing bucket empty) is counted
/// in one host-wide line per reason and window instead, without a device and
/// with the number of `distinct` keys, so fresh keys cannot either; and at
/// most [`RejectAggregator::MAX_DEVICE_BUCKETS`] devices have a line of their
/// own per window (core-storage-1). The pairing admissions that ended without
/// a `PAIR_REQUEST` ([`AuditEvent::PairAbandoned`]) are counted the same
/// host-wide way, on a line of their own ([`PAIR_ABANDONED`]). A bucket is
/// written once its window closed, at the next recorded event, at
/// [`HostAudit::flush`], or when the last handle is dropped — the CLI keeps
/// one `Arc<HostAudit>` for the host's lifetime.
pub struct HostAudit {
    log: Arc<SessionLog>,
    epoch: std::time::Instant,
    pair_rejects: Mutex<RejectAggregator>,
    session_denials: Mutex<RejectAggregator>,
    /// [`AuditEvent::PairAbandoned`], host-wide only, under one pseudo-reason.
    abandoned: Mutex<RejectAggregator>,
    /// [`AuditEvent::UnpairedSessionRequest`], per device, under one
    /// pseudo-reason.
    unpaired: Mutex<RejectAggregator>,
}

/// The reason under which [`HostAudit`] aggregates the lines that carry no
/// wire code (their `detail` is a fixed word of their own).
const NO_CODE: u16 = 0;

impl HostAudit {
    /// Write to `log`.
    #[must_use]
    pub fn new(log: Arc<SessionLog>) -> Self {
        Self {
            log,
            epoch: std::time::Instant::now(),
            pair_rejects: Mutex::new(RejectAggregator::default()),
            session_denials: Mutex::new(RejectAggregator::default()),
            abandoned: Mutex::new(RejectAggregator::default()),
            unpaired: Mutex::new(RejectAggregator::default()),
        }
    }

    /// The log this sink writes to.
    #[must_use]
    pub fn log(&self) -> &Arc<SessionLog> {
        &self.log
    }

    /// Write every open aggregation bucket now (shutdown).
    pub fn flush(&self) {
        let pairs = lock(&self.pair_rejects).flush_all();
        let sessions = lock(&self.session_denials).flush_all();
        let abandoned = lock(&self.abandoned).flush_all();
        let unpaired = lock(&self.unpaired).flush_all();
        self.emit(
            SessionEvent::PairRejected,
            pairs,
            messages::pair_reject::name,
        );
        self.emit(
            SessionEvent::SessionDenied,
            sessions,
            messages::reject::name,
        );
        self.emit(SessionEvent::PairRejected, abandoned, |_| PAIR_ABANDONED);
        self.emit(SessionEvent::SessionDenied, unpaired, |_| UNPAIRED);
    }

    /// Whether a pairing reject with `reason` is aggregated rather than
    /// written per stream.
    #[must_use]
    pub const fn aggregates_pair_reject(reason: u16) -> bool {
        matches!(
            reason,
            messages::pair_reject::BANNED
                | messages::pair_reject::IN_FLIGHT
                | messages::pair_reject::RATE_LIMITED
        )
    }

    /// Whether a session reject with `reason` is aggregated rather than written
    /// per stream: the attended `BUSY` of the session limiter, and the
    /// unattended refusals of a request before its PAKE is charged (the gate,
    /// the host-wide budgets, a record or a charge that cannot be used), which
    /// a paired key can provoke at the circuit rate (signal-protocol-2).
    /// `NOT_GRANTED` and `NOT_YET_ACTIVE` can also follow a PAKE that
    /// succeeded; that attempt has its own `unattended_auth_succeeded` line.
    #[must_use]
    pub const fn aggregates_session_reject(reason: u16) -> bool {
        use messages::reject;
        matches!(
            reason,
            reject::BUSY
                | reject::NOT_GRANTED
                | reject::LOCKED_OUT
                | reject::HARD_LOCKED
                | reject::UA_BUSY
                | reject::UNSUPPORTED_SUITE
                | reject::NOT_YET_ACTIVE
                | reject::SUSPENDED
        )
    }

    fn mono(&self) -> Duration {
        self.epoch.elapsed()
    }

    fn write(&self, record: SessionRecord) {
        // A line withheld for want of its key is said by the handle, once for
        // the run of them, not here for each (a stranger can cause lines).
        if let Err(e) = self.log.append(&record)
            && !SessionLog::withheld(&e)
        {
            tracing::warn!(error = %e, "could not append to sessions.log");
        }
    }

    fn emit(
        &self,
        event: SessionEvent,
        closed: Vec<AggregatedReject>,
        name: fn(u16) -> &'static str,
    ) {
        for a in closed {
            let mut record = SessionRecord::at(a.first_at, event)
                .detail(name(a.reason))
                .count(a.count);
            if let Some(device) = a.device {
                record = record.device(device);
            }
            if let Some(distinct) = a.distinct {
                record = record.distinct(distinct);
            }
            self.write(record);
        }
    }

    /// Write the buckets whose windows closed, so lines stay in time order.
    fn drain(&self) {
        let mono = self.mono();
        let pairs = lock(&self.pair_rejects).drain(mono);
        let sessions = lock(&self.session_denials).drain(mono);
        let abandoned = lock(&self.abandoned).drain(mono);
        let unpaired = lock(&self.unpaired).drain(mono);
        self.emit(
            SessionEvent::PairRejected,
            pairs,
            messages::pair_reject::name,
        );
        self.emit(
            SessionEvent::SessionDenied,
            sessions,
            messages::reject::name,
        );
        self.emit(SessionEvent::PairRejected, abandoned, |_| PAIR_ABANDONED);
        self.emit(SessionEvent::SessionDenied, unpaired, |_| UNPAIRED);
    }
}

impl Drop for HostAudit {
    fn drop(&mut self) {
        self.flush();
    }
}

impl HandshakeAudit for HostAudit {
    fn record(&self, event: AuditEvent) {
        self.drain();
        let record = match event {
            // No pinned label exists before pairing: device only (§B.8.13).
            AuditEvent::PairRequested { device, .. } => {
                SessionRecord::now(SessionEvent::PairRequested).device(device)
            }
            AuditEvent::PairAccepted { device, label } => {
                SessionRecord::now(SessionEvent::PairAccepted).peer(device, label)
            }
            AuditEvent::PairRejected {
                device,
                reason,
                host_wide,
                ..
            } if Self::aggregates_pair_reject(reason) => {
                let (mono, wall) = (self.mono(), trusted::unix_now());
                let mut rejects = lock(&self.pair_rejects);
                let closed = if host_wide {
                    rejects.note_host_wide(device, reason, mono, wall)
                } else {
                    rejects.note(device, reason, mono, wall)
                };
                drop(rejects);
                self.emit(
                    SessionEvent::PairRejected,
                    closed,
                    messages::pair_reject::name,
                );
                return;
            }
            AuditEvent::PairRejected { device, reason, .. } => {
                SessionRecord::now(SessionEvent::PairRejected)
                    .device(device)
                    .detail(messages::pair_reject::name(reason))
            }
            AuditEvent::PairAbandoned { device } => {
                let closed = lock(&self.abandoned).note_host_wide(
                    device,
                    NO_CODE,
                    self.mono(),
                    trusted::unix_now(),
                );
                self.emit(SessionEvent::PairRejected, closed, |_| PAIR_ABANDONED);
                return;
            }
            AuditEvent::UnpairedSessionRequest { device } => {
                let closed =
                    lock(&self.unpaired).note(device, NO_CODE, self.mono(), trusted::unix_now());
                self.emit(SessionEvent::SessionDenied, closed, |_| UNPAIRED);
                return;
            }
            AuditEvent::SessionRequested {
                device,
                label,
                unattended,
            } => SessionRecord::now(SessionEvent::SessionRequested)
                .peer(device, label)
                .unattended(unattended),
            AuditEvent::SessionStarted {
                device,
                label,
                session_id,
                mode,
                elevation,
                unattended,
            } => SessionRecord::now(SessionEvent::SessionStarted)
                .peer(device, label)
                .session(session_id)
                .mode(mode)
                .elevation(elevation)
                .unattended(unattended),
            AuditEvent::AdminHelper {
                device,
                label,
                session_id,
                what,
                reason,
            } => {
                let record = SessionRecord::now(match what {
                    HelperEvent::Started => SessionEvent::AdminHelperStarted,
                    HelperEvent::Stopped => SessionEvent::AdminHelperStopped,
                    HelperEvent::Failed => SessionEvent::AdminHelperFailed,
                })
                .peer(device, label)
                .elevation(tornect_core::levels::Elevation::Admin)
                .reason(reason);
                match session_id {
                    Some(id) => record.session(id),
                    None => record,
                }
            }
            AuditEvent::SessionDenied { device, reason, .. }
                if Self::aggregates_session_reject(reason) =>
            {
                let closed = lock(&self.session_denials).note(
                    device,
                    reason,
                    self.mono(),
                    trusted::unix_now(),
                );
                self.emit(SessionEvent::SessionDenied, closed, messages::reject::name);
                return;
            }
            AuditEvent::SessionDenied {
                device,
                label,
                reason,
            } => SessionRecord::now(SessionEvent::SessionDenied)
                .peer(device, label)
                .detail(messages::reject::name(reason)),
            AuditEvent::SessionEnded {
                device,
                label,
                session_id,
                detail,
                transport,
                path,
            } => {
                let mut record = SessionRecord::now(SessionEvent::SessionEnded)
                    .peer(device, label)
                    .session(session_id)
                    .detail(detail);
                if let Some(t) = transport {
                    record = record.transport(t);
                }
                if let Some(p) = path {
                    record = record.path_summary(p);
                }
                record
            }
            AuditEvent::RequesterLeft {
                device,
                label,
                popup,
            } => {
                let record = SessionRecord::now(match popup {
                    SuppressedPopup::Pairing => SessionEvent::PairRejected,
                    SuppressedPopup::Session => SessionEvent::SessionDenied,
                })
                .detail(REQUESTER_LEFT);
                match label {
                    Some(label) => record.peer(device, label),
                    None => record.device(device),
                }
            }
            AuditEvent::NotAsked {
                device,
                label,
                popup,
                withdrawn,
            } => {
                let record = SessionRecord::now(match popup {
                    SuppressedPopup::Pairing => SessionEvent::PairRejected,
                    SuppressedPopup::Session => SessionEvent::SessionDenied,
                })
                .detail(if withdrawn { WITHDRAWN } else { NOT_ASKED });
                match label {
                    Some(label) => record.peer(device, label),
                    None => record.device(device),
                }
            }
            AuditEvent::PairNotSaved { device } => SessionRecord::now(SessionEvent::PairRejected)
                .device(device)
                .detail(PAIR_NOT_SAVED),
            AuditEvent::PopupSuppressed {
                device,
                label,
                popup,
            } => {
                let record = SessionRecord::now(SessionEvent::PopupSuppressedRemoteSession)
                    .detail(popup.name())
                    .during_remote_session(true);
                match label {
                    Some(label) => record.peer(device, label),
                    None => record.device(device),
                }
            }
        };
        self.write(record);
    }
}

/// One frame of a session's direct-path exchange on the signaling stream
/// (design `direct` §4 and §8.2), between the host FSM and the layer that
/// runs the direct path ([`PathExchange`]).
#[derive(Clone, PartialEq, Eq)]
pub enum PathFrame {
    /// `CANDIDATES`: in the inbox a checked body of the viewer's; in the
    /// outbox one the host sends (the scope it applied echoed).
    Candidates(messages::Candidates),
    /// `CANDIDATES_DONE`.
    Done,
    /// `TOR_FALLBACK` with its [`messages::fallback`] code (`None` for
    /// `TOR_FALLBACK{}`).
    TorFallback(Option<u32>),
    /// Outbox only: end the session with `BYE{reason}` (a `lan_only`
    /// session with no direct path ends `BYE{NO_LAN_PATH}`, decision M1-85).
    /// The FSM records it as [`host::SessionEnd::Transport`].
    End(u16),
}

/// By hand: kinds, counts and codes only, never an address or a port
/// (decision M1-83). [`messages::Candidates`] prints that way itself.
impl core::fmt::Debug for PathFrame {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Candidates(c) => f.debug_tuple("Candidates").field(c).finish(),
            Self::Done => f.write_str("Done"),
            Self::TorFallback(reason) => f
                .debug_tuple("TorFallback")
                .field(&reason.map(messages::fallback::name))
                .finish(),
            Self::End(reason) => f
                .debug_tuple("End")
                .field(&messages::bye::name(*reason))
                .finish(),
        }
    }
}

/// The capacity of a [`PathPort`] inbox (design `direct` §8.2): the FSM
/// never waits on it, and a frame that finds it full is dropped and counted
/// ([`host::HandshakeStats::path_frames_dropped`]).
pub const PATH_INBOX: usize = 8;

/// The two channels between the host FSM and a session's direct path,
/// opened once per accepted session by [`PathExchange::open`]. Either may be
/// absent: [`PathPort::default`] is the M1 behaviour (the viewer's path
/// frames are dropped, nothing is sent).
#[derive(Debug, Default)]
pub struct PathPort {
    /// Frames the FSM writes to the viewer, each raced against the kill
    /// switch alone; [`PathFrame::End`] ends the session. A closed outbox is
    /// simply no longer read.
    pub outbox: Option<mpsc::Receiver<PathFrame>>,
    /// The viewer's path frames, checked and passed through the path rules
    /// ([`PATH_INBOX`]); never [`PathFrame::End`].
    pub inbox: Option<mpsc::Sender<PathFrame>>,
}

/// How a session's media went, as the host's `sessions.log` line of its end
/// records it ([`AuditEvent::SessionEnded`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathRecord {
    /// The route the media bound on; none when no media bound.
    pub transport: Option<TransportKind>,
    /// What the direct-path phase came to.
    pub path: Option<PathSummary>,
}

/// The seam through which the host FSM hands an accepted session's
/// direct-path exchange to the layer that runs it (`tornect-session`'s
/// direct host; design `direct` §8.2). Replaces M1's candidate sink.
pub trait PathExchange: Send + Sync {
    /// Once per accepted session, after its `SESSION_ACCEPT` was written and
    /// [`host::SessionSink::on_start`] ran; never for a session that was
    /// not accepted (§5.2 rule 1). Must not block: it runs on the stream's
    /// task.
    fn open(&self, session: &host::LiveSession<'_>) -> PathPort;

    /// The media route and path summary of session `session_id`, read by the
    /// FSM before [`host::SessionSink::on_end`] (which ends the media), also
    /// when the session's task unwinds. Must not block.
    fn outcome(&self, session_id: &str) -> PathRecord {
        let _ = session_id;
        PathRecord::default()
    }

    /// The viewer's path frame `frame` of session `session_id`, told the
    /// moment the FSM admits it through the path rules, before it reads the
    /// session's next frame, whether or not the [`PathPort`] inbox takes it.
    /// The inbox is read on the path's own task, so a `BYE` right behind a
    /// `TOR_FALLBACK` could otherwise end the session, and have its
    /// [`Self::outcome`] read, before that task saw the reason. Must not
    /// block.
    fn heard(&self, session_id: &str, frame: &PathFrame) {
        let _ = (session_id, frame);
    }
}

/// No direct path: [`PathPort::default`] for every session (M1 behaviour,
/// the headless default).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoPaths;

impl PathExchange for NoPaths {
    fn open(&self, _: &host::LiveSession<'_>) -> PathPort {
        PathPort::default()
    }
}

/// A frame received and checked at the envelope level (not yet at the
/// state or signature level). Both copies of the body are zeroized on drop
/// and hidden from `Debug` (a `SESSION_ACCEPT` carries the attended token).
#[derive(Clone, PartialEq, Eq)]
pub struct Received {
    /// The decoded envelope.
    pub env: Envelope,
    /// The exact bytes that were on the wire, length prefix included.
    pub wire: Vec<u8>,
}

impl core::fmt::Debug for Received {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Received")
            .field("env", &self.env)
            .field("wire", &format_args!("<{} bytes>", self.wire.len()))
            .finish()
    }
}

impl Drop for Received {
    fn drop(&mut self) {
        self.wire.zeroize();
    }
}

/// What [`Channel::take_frame`] found.
#[derive(Debug)]
pub enum Taken {
    /// A whole frame that passed the envelope-level checks.
    Frame(Received),
    /// The peer closed the stream at a frame boundary.
    Eof,
    /// The frame failed an envelope-level check: `E_TOO_LARGE`, `E_BAD_LEN`,
    /// `E_UNKNOWN_KIND`, `E_BAD_MSG_ID` or `E_VERSION`. Nothing was written:
    /// the caller ends the exchange and answers `ERROR{code}` itself, as its
    /// goodbye. The channel reports the same fault from then on and reads no
    /// further.
    Fault {
        /// The `ERROR` code to answer with.
        code: u16,
        /// Which check failed (fixed text, never peer-controlled).
        what: &'static str,
    },
    /// No whole frame yet: [`Channel::frame_ready`] has not resolved since the
    /// last take.
    Pending,
}

/// One direction-aware framed stream: `msg_id`s, version, transcript,
/// strict-alternation phase and the close discipline.
///
/// **Reads are cancel safe; frame handling never writes** (design `direct`
/// §4 and §8.2). [`Channel::frame_ready`] only reads, keeps every byte it read
/// in the channel, and may be dropped at any point, so it can be raced in a
/// `select!` against a kill switch, a stop future, timers and channel
/// receives. [`Channel::take_frame`] then hands out the buffered frame without
/// awaiting and without writing: an envelope fault comes back as a value.
/// After the accept, frame handling uses only these two. A write there runs
/// either raced against the kill or stop future alone, or as the bounded
/// goodbye after the end of the session is recorded (`ERROR` included), so a
/// peer that stops reading can never hold the end of a session back.
/// [`Channel::recv`] puts the two together for the handshake phases, which
/// answer a fault in place.
///
/// A write cut short (its future dropped mid-frame, or failed) leaves the
/// stream with a partial frame in it, so nothing more is written after one.
#[derive(Debug)]
pub struct Channel<S> {
    stream: S,
    /// The frame being received: what a dropped read already took from the
    /// stream, and what [`Channel::departure`] read while it watched.
    rx: RxBuf,
    tx_next: u64,
    rx_next: u64,
    version: u8,
    negotiated: bool,
    th: Transcript,
    in_window: bool,
    closing: bool,
    /// A write started and did not finish.
    torn: bool,
    frame_cap: usize,
}

impl<S> Channel<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    /// A channel seeded with `th_0` for `host_onion_pk`, before `HELLO`.
    pub fn new(stream: S, host_onion_pk: &[u8; 32]) -> Self {
        Self {
            stream,
            rx: RxBuf::default(),
            tx_next: 1,
            rx_next: 1,
            version: tornect_core::PROTOCOL_VERSION,
            negotiated: false,
            th: Transcript::new(host_onion_pk),
            in_window: true,
            closing: false,
            torn: false,
            frame_cap: HANDSHAKE_FRAME_CAP,
        }
    }

    /// The current transcript hash.
    #[must_use]
    pub fn th(&self) -> [u8; 32] {
        self.th.current()
    }

    /// The protocol version frames carry (`1` until `HELLO_ACK` fixes it).
    #[must_use]
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Fix the negotiated version (after `HELLO_ACK`); later frames must carry it.
    pub fn set_version(&mut self, v: u8) {
        self.version = v;
        self.negotiated = true;
    }

    /// Whether the strict-alternation window is still open.
    #[must_use]
    pub fn in_window(&self) -> bool {
        self.in_window
    }

    /// Whether this side has closed (frames are dropped from then on).
    #[must_use]
    pub fn is_closing(&self) -> bool {
        self.closing
    }

    /// Take the stream back (after the handshake, for the session layer).
    /// Bytes buffered for a frame not yet taken go with the channel and are
    /// wiped: what a dropped [`Channel::frame_ready`] read of a frame still
    /// incomplete, or what [`Channel::departure`] read while it watched. Only
    /// the host's handshake watches, and it reads again before it hands
    /// anything on.
    pub fn into_stream(self) -> S {
        let Self { stream, rx, .. } = self;
        drop(rx);
        stream
    }

    /// Next `msg_id` this side will send.
    #[must_use]
    pub fn next_tx_id(&self) -> u64 {
        self.tx_next
    }

    /// Next `msg_id` expected from the peer.
    #[must_use]
    pub fn next_rx_id(&self) -> u64 {
        self.rx_next
    }

    /// The payload cap in force: [`HANDSHAKE_FRAME_CAP`] inside the window,
    /// the §B.3 limit after it.
    fn cap(&self) -> usize {
        self.frame_cap.min(MAX_FRAME_LEN)
    }

    /// Build the envelope for `body` with the next `msg_id`, sign it if a
    /// signer is given, send it, and absorb it into the transcript when it
    /// belongs to the open window. Returns the frame payload (zeroized on
    /// drop: a `SESSION_ACCEPT` carries the attended token).
    pub async fn send<B: Body>(
        &mut self,
        body: &B,
        signer: Option<&dyn HostSigner>,
    ) -> Result<Zeroizing<Vec<u8>>, HandshakeError> {
        self.send_kind(B::KIND, encode_body(body), signer).await
    }

    /// [`Channel::send`] with an already encoded body of `kind`.
    pub async fn send_kind(
        &mut self,
        kind: Kind,
        body: Vec<u8>,
        signer: Option<&dyn HostSigner>,
    ) -> Result<Zeroizing<Vec<u8>>, HandshakeError> {
        if self.closing {
            return Err(HandshakeError::Aborted("channel is closing"));
        }
        if self.torn {
            return Err(HandshakeError::Aborted("an earlier frame was cut short"));
        }
        let mut env = Envelope::new(self.version, self.tx_next, kind, body);
        if let Some(signer) = signer {
            sign_envelope(signer, &self.th.current(), &mut env);
        }
        let payload = Zeroizing::new(env.encode());
        self.torn = true;
        write_frame(&mut self.stream, &payload).await?;
        self.torn = false;
        self.tx_next = self.tx_next.saturating_add(1);
        self.note_handshake_frame(kind, &payload);
        Ok(payload)
    }

    /// Absorb a frame into the transcript if it belongs to the open window,
    /// and close the window on the kinds that end it.
    fn note_handshake_frame(&mut self, kind: Kind, payload: &[u8]) {
        if self.in_window && kind.in_handshake() {
            self.th.absorb_payload(payload);
            if kind.ends_handshake() {
                self.in_window = false;
                self.frame_cap = MAX_FRAME_LEN;
            }
        }
    }

    /// Absorb a verified received frame (call after its signature checked out).
    pub fn absorb(&mut self, rx: &Received) {
        if self.in_window && rx.env.kind.in_handshake() {
            self.th.absorb_wire(&rx.wire);
            if rx.env.kind.ends_handshake() {
                self.in_window = false;
                self.frame_cap = MAX_FRAME_LEN;
            }
        }
    }

    /// Resolves once [`Channel::take_frame`] has something to hand out: a whole
    /// frame, the end of the stream, or a fault (a length over the cap, or a
    /// fault already reported). `Err` when the stream ended inside a frame
    /// ([`FrameError::Truncated`]) or broke, and `Aborted` once this side is
    /// closing.
    ///
    /// Cancel safe and read-only: it reads only what the current frame still
    /// needs, keeps every byte it read in the channel before its next await,
    /// and writes nothing. Dropped in a `select!`, it loses nothing; the next
    /// call carries on.
    pub async fn frame_ready(&mut self) -> Result<(), HandshakeError> {
        if self.closing {
            return Err(HandshakeError::Aborted("channel is closing"));
        }
        if matches!(self.rx.fault(), Some(RxFault::Envelope { .. })) {
            return Ok(());
        }
        let cap = self.cap();
        match self.rx.fill(&mut self.stream, cap).await {
            Ok(Filled::Frame | Filled::Eof) | Err(FrameError::TooLarge { .. }) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Hand out the buffered frame, checked at the envelope level: size
    /// (`E_TOO_LARGE`), shape (`E_BAD_LEN` / `E_UNKNOWN_KIND`), `msg_id`
    /// (`E_BAD_MSG_ID`) and version (`E_VERSION`). Never awaits and never
    /// writes: a fault is [`Taken::Fault`], which the caller answers.
    /// [`Taken::Pending`] until [`Channel::frame_ready`] resolved.
    pub fn take_frame(&mut self) -> Taken {
        match self.rx.fault() {
            Some(RxFault::Eof) => return Taken::Eof,
            Some(RxFault::Envelope { code, what }) => return Taken::Fault { code, what },
            None => {}
        }
        let Some(len) = self.rx.announced() else {
            return Taken::Pending;
        };
        if len > self.cap() {
            return self.fault(codes::E_TOO_LARGE, "frame");
        }
        if !self.rx.complete() {
            return Taken::Pending;
        }
        let mut wire = self.rx.take_wire();
        let env = match Envelope::decode(&wire[HEADER_LEN..]) {
            Ok(env) => env,
            Err(e) => {
                let what = match e {
                    EnvelopeError::UnknownKind(_) => "kind",
                    _ => "envelope",
                };
                return self.fault(e.code(), what);
            }
        };
        if env.msg_id != self.rx_next {
            return self.fault(codes::E_BAD_MSG_ID, "msg_id");
        }
        self.rx_next = self.rx_next.saturating_add(1);
        // Before negotiation a `HELLO` must carry v = 1 and a `HELLO_ACK` may
        // carry any version (the client checks it against `v_max`); from the
        // negotiated version on, every frame must carry it.
        let expected_v = match (self.negotiated, env.kind) {
            (false, Kind::Hello) => Some(tornect_core::PROTOCOL_VERSION),
            (false, Kind::HelloAck) => None,
            _ => Some(self.version),
        };
        if expected_v.is_some_and(|v| env.v != v) {
            return self.fault(codes::E_VERSION, "version");
        }
        Taken::Frame(Received {
            // Moved, not copied: `Received` wipes it on drop.
            wire: std::mem::take(&mut *wire),
            env,
        })
    }

    /// Record an envelope fault, sticky, and report it.
    fn fault(&mut self, code: u16, what: &'static str) -> Taken {
        self.rx.set_fault(RxFault::Envelope { code, what });
        Taken::Fault { code, what }
    }

    /// Read one frame within `timeout` and check it at the envelope level
    /// ([`Channel::take_frame`]). A violation is answered with `ERROR` and the
    /// stream closed; `Ok(None)` is a clean EOF. For the handshake phases:
    /// after the accept, frames are read with [`Channel::frame_ready`] and
    /// [`Channel::take_frame`] (see [`Channel`]). A timeout keeps a partial
    /// frame for the next read.
    pub async fn recv(
        &mut self,
        timeout: Duration,
        what: &'static str,
    ) -> Result<Option<Received>, HandshakeError> {
        if self.closing {
            return Err(HandshakeError::Aborted("channel is closing"));
        }
        // `checked_add`: a timeout near `Duration::MAX` means "never".
        let deadline = tokio::time::Instant::now().checked_add(timeout);
        loop {
            let ready = match deadline {
                Some(deadline) => tokio::time::timeout_at(deadline, self.frame_ready()).await,
                None => Ok(self.frame_ready().await),
            };
            match ready {
                Err(_) => return Err(HandshakeError::Timeout(what)),
                Ok(ready) => ready?,
            }
            match self.take_frame() {
                Taken::Frame(rx) => return Ok(Some(rx)),
                Taken::Eof => return Ok(None),
                Taken::Fault { code, what } => return Err(self.fail(code, what).await),
                Taken::Pending => {}
            }
        }
    }

    /// [`Channel::recv`] restricted to `allowed` kinds: `ERROR` / `BYE`
    /// become [`HandshakeError::PeerError`] / [`HandshakeError::PeerBye`],
    /// EOF becomes [`HandshakeError::Closed`], any other kind is answered
    /// with `E_BAD_STATE`.
    pub async fn recv_expect(
        &mut self,
        timeout: Duration,
        what: &'static str,
        allowed: &[Kind],
    ) -> Result<Received, HandshakeError> {
        let rx = self
            .recv(timeout, what)
            .await?
            .ok_or(HandshakeError::Closed)?;
        if allowed.contains(&rx.env.kind) {
            return Ok(rx);
        }
        match rx.env.kind {
            Kind::Error => {
                self.closing = true;
                let (code, detail) = match decode_body::<messages::Error>(&rx.env.body) {
                    Ok(e) => (e.code, e.detail),
                    Err(_) => (0, None),
                };
                Err(HandshakeError::PeerError { code, detail })
            }
            Kind::Bye => {
                self.closing = true;
                let (reason, detail) = match decode_body::<messages::Bye>(&rx.env.body) {
                    Ok(b) => (b.reason, b.detail),
                    Err(_) => (0, None),
                };
                Err(HandshakeError::PeerBye { reason, detail })
            }
            _ => Err(self.fail(codes::E_BAD_STATE, "kind").await),
        }
    }

    /// Decode and validate a received body, answering `E_BAD_LEN` on failure.
    pub async fn body<B: Body>(&mut self, rx: &Received) -> Result<B, HandshakeError> {
        match decode_body::<B>(&rx.env.body) {
            Ok(b) => Ok(b),
            Err(e) => Err(self.fail(codes::E_BAD_LEN, body_fault(&e)).await),
        }
    }

    /// [`Channel::body`] for the host's `SESSION_ACCEPT` or `ADMIN_RESULT` on the client:
    /// a body that fails is [`HandshakeError::AnswerRefused`].
    pub(crate) async fn answer_body<B: Body>(
        &mut self,
        rx: &Received,
    ) -> Result<B, HandshakeError> {
        match decode_body::<B>(&rx.env.body) {
            Ok(b) => Ok(b),
            Err(e) => Err(self.refuse(codes::E_BAD_LEN, body_fault(&e)).await),
        }
    }

    /// Send `ERROR{code}` (fixed detail per code, so a pinned and an unpinned
    /// peer see byte-identical answers), close, and return the matching error.
    /// After a write that was cut short, only the close.
    pub async fn fail(&mut self, code: u16, what: &'static str) -> HandshakeError {
        if !self.closing {
            if !self.torn {
                let body = messages::Error {
                    code,
                    detail: Some(codes::name(code).to_owned()),
                };
                let env =
                    Envelope::new(self.version, self.tx_next, Kind::Error, encode_body(&body));
                self.tx_next = self.tx_next.saturating_add(1);
                self.torn = true;
                // Best effort: the peer may already be gone.
                if write_frame(&mut self.stream, &env.encode()).await.is_ok() {
                    self.torn = false;
                }
            }
            self.closing = true;
            let _ = self.stream.shutdown().await;
        }
        HandshakeError::Violation { code, what }
    }

    /// [`Channel::fail`] for a check of the host's `SESSION_ACCEPT` or `ADMIN_RESULT` on the
    /// client: the same `ERROR{code}` and close, reported as
    /// [`HandshakeError::AnswerRefused`] (C4).
    pub(crate) async fn refuse(&mut self, code: u16, what: &'static str) -> HandshakeError {
        match self.fail(code, what).await {
            HandshakeError::Violation { code, what } => {
                HandshakeError::AnswerRefused { code, what }
            }
            other => other,
        }
    }

    /// Resolves only when the peer leaves while this side decides (a popup,
    /// the block window): the stream closed ([`HandshakeError::Closed`]) or
    /// broken ([`HandshakeError::Io`]). The peer owes silence then (strict
    /// alternation, §B.3); what it sends anyway is kept, up to one frame, and
    /// handed to the next [`Channel::recv`], which judges it as it would have
    /// without this watch. Past such a frame the watch reads one byte more,
    /// kept for the next read too, so a peer that sends one frame and then
    /// leaves is still seen leaving (B04). It reads no further: a peer that
    /// begins a second frame while it owes silence, or announces a length
    /// over the cap, is not watched past that (its card stays until the
    /// owner answers or the card's timeout). Cancel safe: the caller drops
    /// this future once it decided, and no byte read by then is lost.
    pub async fn departure(&mut self) -> HandshakeError {
        if self.closing {
            return HandshakeError::Aborted("channel is closing");
        }
        match self.rx.fault() {
            Some(RxFault::Eof) => return HandshakeError::Closed,
            Some(RxFault::Envelope { .. }) => return std::future::pending().await,
            None => {}
        }
        let cap = self.cap();
        match self.rx.fill(&mut self.stream, cap).await {
            Ok(Filled::Eof) | Err(FrameError::Truncated) => return HandshakeError::Closed,
            Err(FrameError::Io(e)) => return HandshakeError::Io(e),
            // A length over the cap came early: the next read judges it, and
            // nothing of its body is read here.
            Err(FrameError::TooLarge { .. }) => return std::future::pending().await,
            // A whole frame came early: the next read judges it.
            Ok(Filled::Frame) => {}
        }
        match self.rx.watch_past_frame(&mut self.stream).await {
            Ok(true) => HandshakeError::Closed,
            Ok(false) => std::future::pending().await,
            Err(e) => HandshakeError::Io(e),
        }
    }

    /// Send `BYE{reason}` and close.
    pub async fn bye(&mut self, reason: u16) -> Result<(), HandshakeError> {
        if self.closing {
            return Ok(());
        }
        let body = messages::Bye {
            reason,
            detail: None,
        };
        let result = self.send(&body, None).await.map(|_| ());
        self.closing = true;
        let _ = self.stream.shutdown().await;
        result
    }

    /// Mark this side closing, with no frame and no shutdown: what a frame
    /// handler that must not write does on the peer's `BYE` or `ERROR`. Reads
    /// and writes are refused from then on; the stream closes when it is
    /// dropped.
    pub(crate) fn mark_closing(&mut self) {
        self.closing = true;
    }

    /// Close without a frame.
    pub async fn close(&mut self) {
        self.closing = true;
        let _ = self.stream.shutdown().await;
    }
}

/// Decode and validate a received body without answering: the error is the
/// `E_BAD_LEN` violation [`Channel::body`] would send. For a caller that must
/// record the end before it writes to the peer (SLICE-C3 C3-2), and then sends
/// the `ERROR` with [`Channel::fail`].
pub(crate) fn checked_body<B: Body>(rx: &Received) -> Result<B, HandshakeError> {
    decode_body::<B>(&rx.env.body).map_err(|e| HandshakeError::Violation {
        code: codes::E_BAD_LEN,
        what: body_fault(&e),
    })
}

/// Which body check failed, as `Violation::what`.
fn body_fault(e: &BodyError) -> &'static str {
    match e {
        BodyError::Malformed { .. } => "body",
        BodyError::TooLong { .. } => "bound",
        BodyError::Inconsistent { .. } => "field",
        BodyError::ForbiddenChar { .. } => "text",
    }
}

/// The seam through which the unattended handler drives `AUTH_CHALLENGE` /
/// `AUTH_RESPONSE` inside the strictly alternating window (§B.8.4.5).
pub trait AuthExchange: Send {
    /// Send `AUTH_CHALLENGE`, wait [`timeouts::AUTH_RESPONSE`] for
    /// `AUTH_RESPONSE`, and return it with `th_after(AUTH_RESPONSE)`.
    fn challenge<'a>(
        &'a mut self,
        challenge: messages::AuthChallenge,
    ) -> BoxFuture<'a, Result<(messages::AuthResponse, [u8; 32]), HandshakeError>>;

    /// Resolves when the requester leaves while the host decides after the
    /// PAKE (the `ask_before_start` popup, the block window), with why
    /// ([`Channel::departure`]). The default never resolves.
    fn departed<'a>(&'a mut self) -> BoxFuture<'a, HandshakeError> {
        Box::pin(std::future::pending())
    }
}

impl<S> AuthExchange for Channel<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    fn challenge<'a>(
        &'a mut self,
        challenge: messages::AuthChallenge,
    ) -> BoxFuture<'a, Result<(messages::AuthResponse, [u8; 32]), HandshakeError>> {
        Box::pin(async move {
            self.send(&challenge, None).await?;
            let rx = self
                .recv_expect(
                    timeouts::AUTH_RESPONSE,
                    "AUTH_RESPONSE",
                    &[Kind::AuthResponse],
                )
                .await?;
            let response: messages::AuthResponse = self.body(&rx).await?;
            self.absorb(&rx);
            Ok((response, self.th()))
        })
    }

    fn departed<'a>(&'a mut self) -> BoxFuture<'a, HandshakeError> {
        Box::pin(self.departure())
    }
}

#[cfg(test)]
mod channel_tests;
#[cfg(test)]
mod golden;
#[cfg(test)]
mod props;
#[cfg(test)]
mod tests;
