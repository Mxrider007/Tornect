//! The host's onion service ([`OnionListener`]) and peer streams ([`OnionStream`])
//! (docs/research/arti.md §8.2–§8.3).
//!
//! Resource bounds — the "small accept queue" of `docs/PLAN.md` §B.3, decision
//! M1-4 ([`RendezvousLimits`]). Every network wait on the host side, reads *and*
//! writes, has a deadline, so a peer that goes silent — or stops accepting
//! data — can hold a slot for a bounded time only:
//!
//! * [`MAX_CONCURRENT_HANDSHAKES`] rendezvous handshakes in flight, each bounded
//!   by [`RENDEZVOUS_TIMEOUT`]. The permit covers only `RendRequest::accept`
//!   (building the circuit to the client's rendezvous point), not the circuit's life.
//! * [`MAX_LIVE_CIRCUITS`] established rendezvous circuits. A circuit with no open
//!   signaling stream for [`CIRCUIT_IDLE_TIMEOUT`] is dropped, which closes it:
//!   the stream `RendRequest::accept` returns owns the rendezvous tunnel
//!   (`tor-hsservice-0.49.0/src/req.rs` 233–241). Only a signaling stream
//!   pauses that idle clock (`pauses_idle_clock`): a media or services
//!   stream proves nothing before its `Bind`, and an honest session's media
//!   and services streams never live on a circuit whose signaling stream is
//!   closed (the topology below), so they need no say in it.
//! * A circuit's whole life, not only its concurrent streams, is bounded: it
//!   may open at most [`MAX_SIGNALING_BEGINS_PER_CIRCUIT`] signaling streams
//!   and [`MAX_BEGINS_PER_CIRCUIT`] streams on the served ports in all; the
//!   `BEGIN` beyond either destroys it (audit tor-embedding-1: before, a
//!   stranger who opened a stream on any served port every 30 s kept one
//!   rendezvous' slot for the host's whole life, and 64 of them locked every
//!   client out).
//! * A request that is not `BEGIN` on one of the three served ports —
//!   [`SIGNALING_PORT`], [`MEDIA_PORT`] (a session's media stream) and
//!   [`SERVICES_PORT`] (its services stream) — destroys its circuit
//!   (`StreamRequest::shutdown_circuit`), exactly what Arti's own reverse proxy
//!   does for an unmatched port (`tor-hsrproxy-0.49.0/src/proxy.rs` 225–250).
//!   Rejected streams never count toward `max_concurrent_streams_per_circuit`, so
//!   without this one circuit could probe every virtual port. The media and
//!   services ports are accepted like signaling (the listener has no peer
//!   identity to check): nothing is served on them until the peer proves a
//!   live session's token in its first frame, within a deadline. A session
//!   uses all three, which leaves one of the circuit's four streams
//!   (`super::MAX_STREAMS_PER_CIRCUIT`).
//! * [`ACCEPT_QUEUE_LEN`] accepted streams waiting for [`OnionListener::accept`].
//!   When the queue is full a `BEGIN` is refused with `END(DONE)` *before* being
//!   accepted, which is what the reverse proxy sends when its target is
//!   unreachable; accepting and then dropping would show `CONNECTED` followed
//!   by `END(MISC)`, a Tornect-specific pattern. Accepting and refusing are each
//!   bounded by [`ACCEPT_TIMEOUT`].
//! * Writes on an [`OnionStream`], host or client side, fail with `TimedOut`
//!   after [`STREAM_WRITE_TIMEOUT`] without progress. Arti sends stream data
//!   only while the peer lets it, under one of two stream flow controls chosen
//!   per circuit (`tor-proto-0.49.0/src/circuit/circhop.rs` 760–784,
//!   `build_flow_ctrl`). On a circuit that negotiated congestion control
//!   (Vegas, `congestion/vegas.rs` 128–135; always on since Arti 0.46) it is
//!   XON/XOFF: an `XOFF` sets the stream's send rate to zero until an `XON`
//!   (`stream/flow_ctrl/xon_xoff/state.rs` 136–191), enforced in the
//!   `DataWriter` (`client/stream/data.rs` 262–295). Otherwise it is the
//!   `SENDME` window (`stream/flow_ctrl/window/state.rs` 35–37 `can_send`,
//!   `client/reactor/circuit/circhop.rs` 127–137). So a peer that sends `XOFF`
//!   and never `XON`, or one that withholds `SENDME`s, would otherwise pin the
//!   writing task — and, on the host, through the stream's guard the circuit's
//!   slot — forever; the timeout bounds both. Every protocol on the stream
//!   inherits the bound.
//!
//! What happens to a rendezvous request that arrives while every slot is busy
//! is the [`Admission`] policy, derived from whether Arti enforces
//! proof-of-work for the service (never configurable on its own):
//!
//! * **PoW on — [`Admission::Backpressure`]**: the accept loop reserves a slot
//!   *before* it polls Arti's request stream, so the overflow stays in Arti's
//!   own queue. That queue is effort-ordered (highest proof-of-work first,
//!   oldest first among equals, `tor-hsservice-0.49.0/src/pow/v1.rs` 793–814),
//!   bounded by `pow_rend_queue_depth` (a newcomer is inserted first, then the
//!   lowest-effort entry is dropped when the queue is over its depth, 1183–1192)
//!   and expired after `hs_pow_v1_service_intro_timeout`
//!   (300 s, 1215–1263). Its occupancy is also the only load signal Arti's
//!   control loop has: the suggested effort published in the descriptor can rise
//!   only for periods in which the queue was non-empty (`update_suggested_effort`,
//!   979–1047, every 300 s; a request leaves the queue exactly when the consumer
//!   polls `next()`, 1269–1287). A loop that drained the queue eagerly and
//!   dropped the overflow itself would therefore keep the effort at zero and
//!   hand admission to first-come budgets with no effort ordering (third
//!   security review, high). An Arti client whose attempt *fails* retries with
//!   a proof of work of at least effort 8 (`tor-hsclient-0.49.0/src/pow/v1.rs`
//!   30, 73–80, `connect.rs` 1093), which is dequeued before every request
//!   without one — but only inside one connect attempt series: the
//!   `HsPowClient` is created per series from the descriptor's suggested
//!   effort (`connect.rs` 929), and a request that merely sits in the queue is
//!   not failed, it is unanswered, which the client notices only after its
//!   rendezvous-completion timeout (`connect.rs` 1481–1518). What that means
//!   for Tornect's own client is in the residual exposure below.
//! * **PoW off — [`Admission::Drop`]**: Arti's queue is then an unbounded FIFO
//!   (`queue_pow_disabled`, 864, 1204), so the loop drains it eagerly and drops
//!   what finds no slot. Rejecting a `RendRequest` is free (arti.md §8.3).
//!
//! Which streams an honest client opens, on which circuit (the reason for the
//! two rules above). Every signaling stream is opened in a fresh isolation
//! group (`TorNode::connect`, and every `connect_on(SIGNALING_PORT, ..)` of
//! the app takes `Isolation::new()`), so it gets a rendezvous circuit of its
//! own: a ping, a pairing, an admin command and a session each open exactly
//! one `BEGIN` on [`SIGNALING_PORT`] there, and a reconnect is a new connect
//! and so a new circuit. A session's later streams take its signaling
//! stream's isolation group, and Arti's client hands every stream of a group
//! to the group's open circuit to that service (`tor-hsclient-0.49.0/src/
//! state.rs` 304–335) and keeps that circuit for new streams for 10 minutes
//! after the last one opened (`RETAIN_CIRCUIT_AFTER_LAST_USE`, 104); a
//! session opens all of them within its accept and bind waits. The longest
//! gap is the first: the media stream is opened at the accept, after the
//! client's handshake waits. A first pairing waits longest: `HELLO_ACK`
//! (20 s) + `PAIR_ACCEPT` (90 s) + the viewer's check of the code, which the
//! client does not bound but the host's `SESSION_REQUEST` (60 s from its
//! `PAIR_ACCEPT`) cuts, + `SESSION_ACCEPT` (110 s) = 280 s after the
//! signaling stream, well inside those 10 minutes (a stream opened past them
//! would get a circuit of its own, with no signaling stream to keep it; the
//! test `an_honest_sessions_streams_follow_one_another_within_arti_s_retention`
//! holds that sum to half of them). An unattended session's `AUTH_CHALLENGE`
//! (30 s) does not follow a pairing in the app, which sends an unattended
//! request only to a paired host; the protocol would allow it, 310 s and the
//! PAKE's own work, still inside them. On the Tor
//! path these are up to two `BEGIN`s on [`MEDIA_PORT`] (the stream opened
//! beside the path phase, decision M1-79, and a fresh one when that one
//! failed or is older than 8 s) and one on [`SERVICES_PORT`] after the media
//! stream's `BindOk`; neither is opened again later. On the direct path the
//! media and services streams ride the direct connection and the circuit
//! carries only the signaling stream (and a media stream opened beside the
//! path phase, dropped unused when the direct path wins). Each of these
//! streams lives no longer than its session, and the session no longer than
//! its signaling stream: the host's state machine holds that stream from
//! `HELLO` to `BYE`, and the media and services hosts close their streams at
//! the session's end. So an honest circuit opens one signaling stream and at
//! most four streams in all, and while one of its media or services streams
//! is open, its signaling stream is open too: a session on the Tor path,
//! however long, keeps its circuit through its signaling stream alone.
//!
//! What these bounds do **not** do: a signaling stream pauses the idle clock
//! from the moment it is accepted, before its peer has proved anything (an
//! honest pairing or consent question takes longer than the idle timeout),
//! and the listener has no peer identity to account against before the
//! envelope's signed `HELLO`. How long a stranger's signaling stream lives is
//! the application's bound, which drops the stream when its handshake ends:
//! one that never completes its first frame is dropped
//! `dispatch::FIRST_FRAME_DEADLINE` (30 s) after the host took it, with
//! nothing written, and one whose first frame is no valid `HELLO` gets an
//! `ERROR` and is closed, one write the peer can stall for
//! [`STREAM_WRITE_TIMEOUT`] (60 s in all); a ping session ends at most
//! `ping::SESSION_TIMEOUT` (120 s) after its first byte; and a handshake from
//! a key the host does not pin ends at most `HELLO` (30 s) + `PAIR_REQUEST`
//! (20 s) + the pairing popup (60 s) after it began, plus
//! [`STREAM_WRITE_TIMEOUT`] for each of its two writes the peer stalls
//! (`HELLO_ACK`, `PAIR_REJECT`), 170 s in all (`fsm::timeouts`; a key the
//! pairing limiter refuses gets its `PAIR_REJECT` in place of `HELLO_ACK`,
//! sooner). The listener holds the stream's guard
//! exactly as long as the stream exists. With [`MAX_SIGNALING_BEGINS_PER_CIRCUIT`]
//! of them, and the idle clock running before, between and after them, one
//! rendezvous keeps its circuit for at most 3 × [`CIRCUIT_IDLE_TIMEOUT`] +
//! 2 × 170 s = 430 s once it is up, and its slot, which it takes before the
//! rendezvous handshake ([`RENDEZVOUS_TIMEOUT`], 30 s, a wait a stranger
//! that names a slow rendezvous point can fill), for at most 460 s, under 8
//! minutes, when each `BEGIN` is answered at once, where before it held it
//! for the host's whole life (the test
//! `a_stranger_holds_a_circuit_for_three_idle_periods_and_two_handshakes_at_most`
//! plays that stranger, with answers that take no time). The idle deadline
//! is checked between `BEGIN`s, not while one is answered, and each answer
//! goes out through the circuit reactor's control channel and is bounded by
//! [`ACCEPT_TIMEOUT`] (10 s): if a peer could make both signaling answers
//! that slow, the figures would be 3 × 30 s + 2 × (10 s + 170 s) = 450 s for
//! the circuit and 480 s for the slot. Whether a peer can stall that answer
//! is not shown (decision M1-125 (4)).
//! A peer whose pairing or session the owner accepted is no stranger, and
//! its session keeps its circuit for as long as the session lasts. Promoting authenticated streams out of the
//! unauthenticated budget and the per-device temp-ban list remain the
//! envelope track's (`docs/PLAN.md` §B.3).
//!
//! Residual exposure, stated. The handshake budget is the tighter choke point:
//! a request whose rendezvous point is dead or slow holds a handshake permit
//! until Arti's circuit-build attempts give up (`hs_service_rendezvous_failures_max`
//! = 2) or [`RENDEZVOUS_TIMEOUT`] fires, so ≈ [`MAX_CONCURRENT_HANDSHAKES`] /
//! [`RENDEZVOUS_TIMEOUT`] ≈ 1 such introduction per second keeps it full — far
//! below the 25/s introduction rate limit — and the circuit budget needs ≈ 0.14
//! rendezvous per second (64 per the ≈ 460 s one rendezvous can hold a slot,
//! above). Without proof-of-work
//! that is a lockout of every later client, which is why `tor.pow_defense` is
//! on by default and refused rather than ignored when it cannot be honoured
//! (decision M1-5). With it, the same flood only fills the slots: everything
//! behind them waits in Arti's queue where effort decides the order and the
//! published effort rises at the next update, so a client that *pays* effort
//! is served before a flood that pays none. Whether a client pays is the
//! client's business, and Tornect's own client cannot yet on the path that
//! matters (fourth security review, medium). A queued request is unanswered,
//! not refused, and the Arti client gives up on an unanswered request only
//! after `rpt_ipt_timeout` (`connect.rs` 1481–1518): three
//! `BuildCircuit { length: 5 }` estimates plus one one-way transit, which its
//! Pareto estimator answers with the 60 s `cbtinitialtimeout` fallback scaled
//! by circuit length — 3 × 150 s + ≈ 40 s, ≈ 8 min — until its persisted
//! history holds `cbtmincircs` = 100 build times
//! (`tor-circmgr-0.49.0/src/timeouts/pareto.rs` 524–533, 617–638; the nine
//! logged `tornect ping` runs of the evidence note left 55 in
//! `target/tornect-test/h2`). `super::CONNECT_TIMEOUT` (60 s) bounds the whole
//! `TorNode::connect`, the CLI does not retry a `Timeout`, and every `connect`
//! uses a fresh isolation group, so Arti starts it from a blank per-service
//! record and a new `HsPowClient` at the descriptor's suggested effort
//! (`tor-hsclient-0.49.0/src/state.rs` 550, `connect.rs` 929): the effort
//! resets on every call. The effort ≥ 8 retry therefore fires only when an
//! attempt fails *fast* inside one `connect` (a stale intro point's
//! `NOT_RECOGNIZED`, seen live) or once the estimator is warm enough for the
//! rendezvous wait to end inside the 60 s. Meanwhile an honest effort-0
//! request is the youngest of its effort class — behind every older no-PoW
//! request, and the first displaced when the 1024-deep queue overflows
//! (`pop_first`, `pow/v1.rs` 1183–1192) — so a cold client sees `Timeout` for
//! as long as the flood lasts, without ever solving (unless *other* clients'
//! proofs lift the published effort above zero — only PoW-bearing arrivals
//! count, `pow/v1.rs` 1163–1171 — which a fresh `connect` then solves at on
//! its first attempt). The listener cannot fix this: it takes what Arti hands
//! it, in effort order. The fix is client-side
//! and tracked in decision M1-4 for the envelope track: retries under a longer
//! deadline inside `TorNode::connect` when the descriptor carries
//! `pow-params`, or an effort floor carried across calls, which needs Arti to
//! accept one. The cost the host cannot avoid is one circuit build per
//! admitted request, paid also for a request whose client stopped waiting
//! while it queued: a `RendRequest` carries no receive time (`req.rs` 25–47),
//! so the listener cannot tell a stale request from a live one before
//! `accept`; Arti's 300 s expiry bounds its age and [`RENDEZVOUS_TIMEOUT`]
//! what it costs. While the budget is saturated the accept loop logs
//! `rendezvous budget full` — the host's only view of the overflow — at most
//! once per [`WARN_EVERY`] with the count of the ones it left out, as it does
//! every per-request warning (the security review of 2026-12-06, finding C).
//!
//! Deviations from a stock Arti reverse-proxy service, accepted (decision M1-2):
//! a rendezvous circuit with no open signaling stream is torn down after
//! [`CIRCUIT_IDLE_TIMEOUT`] (Arti keeps it), so is one that opens more streams
//! over its life than [`MAX_SIGNALING_BEGINS_PER_CIRCUIT`] and
//! [`MAX_BEGINS_PER_CIRCUIT`] allow, a fifth concurrent stream tears the circuit down
//! (`max_concurrent_streams_per_circuit` = 4 instead of 65535, Arti's
//! `RequestFilter`, `rend_handshake.rs` 231), and `tornect host` closes its
//! 65th session after `CONNECTED`. Anyone holding the address can identify a
//! Tornect host by speaking its protocol on port 4000 regardless, so these are
//! DoS trade-offs, not a loss of anonymity; the anti-discovery control is
//! restricted discovery, which fails closed until implemented.
//!
//! Every task the listener spawns is owned by it: dropping the listener aborts
//! the accept loop, whose `JoinSet` aborts every circuit task in turn, and each
//! aborted circuit task drops its request stream, closing the circuit. What the
//! host's streams wrote just before and Tor has not sent yet is lost with it,
//! so a host that ends its sessions calls [`OnionListener::shutdown`], which
//! gives Tor a bounded [`SHUTDOWN_DRAIN`] first.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use arti_client::DataStream;
use futures::{Stream, StreamExt as _};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Sleep;
use tor_cell::relaycell::msg::{Connected, End, EndReason};
use tor_hsservice::status::{OnionServiceStatus, Problem, State};
use tor_hsservice::{RendRequest, RunningOnionService, StreamRequest};
use tor_proto::stream::IncomingStreamRequest;
use tornect_core::TornectId;

use super::{MEDIA_PORT, SERVICES_PORT, SIGNALING_PORT};

/// Rendezvous handshakes completed at once; what a request that finds them all
/// busy meets is the [`Admission`] policy. The permit is released as soon as
/// the rendezvous circuit is up; established circuits are bounded separately by
/// [`MAX_LIVE_CIRCUITS`]. Each handshake costs one circuit build, so 32 keeps a
/// burst of honest clients moving while Arti's effort ramps, without letting
/// the host build circuits faster than it can afford.
pub const MAX_CONCURRENT_HANDSHAKES: usize = 32;

/// Upper bound on one rendezvous handshake (`RendRequest::accept`). Arti already
/// bounds it by `hs_service_rendezvous_failures_max` (= 2) circuit-build
/// attempts (`tor-hsservice-0.49.0/src/rend_handshake.rs` 322–345), but a
/// build attempt can wait the circuit timeout estimator's full initial 60 s.
/// A handshake still running after 30 s has a client at or past its own 60 s
/// connect budget (`super::CONNECT_TIMEOUT`, which also covers its descriptor
/// fetch and introduction), so cutting it frees the permit for a live client;
/// measured handshakes take 1–3 s host-side (docs/notes/m1-track1-evidence.md).
pub const RENDEZVOUS_TIMEOUT: Duration = Duration::from_secs(30);

/// Established rendezvous circuits kept at once.
pub const MAX_LIVE_CIRCUITS: usize = 64;

/// How long a rendezvous circuit may exist with no open signaling stream —
/// right after the handshake, or after its last signaling stream closed —
/// before the host drops it. Media and services streams do not count
/// (`pauses_idle_clock`): an honest session's ride a circuit whose
/// signaling stream is open (module docs), and a stranger's would otherwise
/// hold the circuit by being reopened every half minute (audit
/// tor-embedding-1).
pub const CIRCUIT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Signaling streams (`BEGIN` on [`SIGNALING_PORT`]) one rendezvous circuit
/// may open over its whole life; the next destroys the circuit. An honest
/// client opens one: every signaling stream of Tornect's client, ping,
/// pairing, admin command or session, is opened in a fresh isolation group
/// and so on a circuit of its own, and a reconnect is a new circuit (module
/// docs); the three live tests open one per circuit too. The second is a
/// margin, so that a client that ever opens one more on its circuit (a
/// caller reusing an isolation group) is not cut together with a session it
/// carries; it costs a stranger's circuit at most one more handshake's time.
pub const MAX_SIGNALING_BEGINS_PER_CIRCUIT: u32 = 2;

/// Streams on any served port one rendezvous circuit may open over its
/// whole life; the next destroys the circuit. An honest session opens at
/// most four on its circuit: its signaling stream, two media streams on the
/// Tor path (the one opened beside the path phase and a fresh one when that
/// one failed or aged, decision M1-79) and its services stream; the live
/// test of the session ports opens three before the unserved fourth port
/// that destroys its circuit anyway. Twice that leaves room without letting
/// one rendezvous start more than a handful of host-side bind waits.
pub const MAX_BEGINS_PER_CIRCUIT: u32 = 8;

/// Accepted streams waiting for [`OnionListener::accept`]; beyond this, `BEGIN`
/// requests are refused with `END(DONE)` and their circuit is kept.
pub const ACCEPT_QUEUE_LEN: usize = 32;

/// Upper bound on answering one `BEGIN` with `CONNECTED` or `END(DONE)`
/// (`StreamRequest::{accept,reject}`), defense in depth: the cell goes out
/// through the circuit reactor's control channel, not the data path, so it
/// should never wait.
pub const ACCEPT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a write on an [`OnionStream`] may make no progress before it fails
/// with `TimedOut`. A peer reading normally grants credit within a round trip
/// (~1 s over Tor); one that has not for 30 s is not reading.
pub const STREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Upper bound on [`OnionListener::shutdown`]'s wait for Tor to send what the
/// host's streams already wrote (a `BYE`, the stream's `END`) before the
/// circuits are closed under them. A flushed write sits in the stream's queue
/// until the circuit reactor sends it, and the reactor stops as soon as the
/// last handle on its circuit is dropped, checking that before any ready
/// stream (`tor-proto-0.49.0/src/client/reactor.rs` 771–788,
/// `select_biased!`), so what is still queued then is lost and the peer reads
/// a broken circuit instead of the goodbye. Normally the reactor sends at
/// once; with the circuit's congestion window full it waits for a `SENDME`
/// from the peer (`client/reactor/circuit/circhop.rs` 107–124), about one
/// one-way trip over the rendezvous circuit (half the measured 0.5–1 s ping
/// round trip). A fixed bound: it never waits on a peer that does not read.
pub const SHUTDOWN_DRAIN: Duration = Duration::from_millis(500);

/// What the accept loop does with a rendezvous request that arrives while every
/// slot is busy (module docs). Chosen by [`Admission::for_pow`] from the
/// onion-service configuration, never on its own: each policy is sound only
/// with the matching Arti queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Leave it in Arti's effort-ordered, bounded, expiring queue until a slot
    /// frees up; the accept loop polls Arti only while it holds a slot. Sound
    /// only with `enable_pow`.
    Backpressure,
    /// Take it at once and drop it. Required without `enable_pow`, when Arti's
    /// queue is an unbounded FIFO.
    Drop,
}

impl Admission {
    /// The policy for an onion service with (`true`) or without proof-of-work.
    #[must_use]
    pub const fn for_pow(enable_pow: bool) -> Self {
        if enable_pow {
            Self::Backpressure
        } else {
            Self::Drop
        }
    }
}

/// The host-side rendezvous bounds (module docs). [`RendezvousLimits::default`]
/// is what `tornect host` runs with; tests use smaller values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RendezvousLimits {
    /// Rendezvous handshakes in flight at once ([`MAX_CONCURRENT_HANDSHAKES`]).
    pub max_handshakes: usize,
    /// Established rendezvous circuits kept at once ([`MAX_LIVE_CIRCUITS`]).
    pub max_live_circuits: usize,
    /// How long a circuit may have no open signaling stream
    /// ([`CIRCUIT_IDLE_TIMEOUT`]; only signaling streams pause it).
    pub circuit_idle_timeout: Duration,
}

impl Default for RendezvousLimits {
    fn default() -> Self {
        Self {
            max_handshakes: MAX_CONCURRENT_HANDSHAKES,
            max_live_circuits: MAX_LIVE_CIRCUITS,
            circuit_idle_timeout: CIRCUIT_IDLE_TIMEOUT,
        }
    }
}

/// Where publishing the service stands, in the words a user is told
/// (the final audit before the release): Arti's states, grouped. The
/// window says these; Arti's own names and problems go to the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnionPhase {
    /// Launched, its descriptor not out yet: `Shutdown` (the state a service
    /// reports as it launches) or `Bootstrapping`. A listener that really
    /// stops is no longer watched, so `Shutdown` is never its end here.
    #[default]
    Starting,
    /// `Running` or `DegradedReachable`: clients can reach it.
    Reachable,
    /// `DegradedUnreachable` or `Recovering`, and any state a later Arti
    /// adds: not reachable, and Tor keeps trying.
    Trying,
    /// `Broken`: Arti gave up on it.
    Broken,
}

impl OnionPhase {
    /// The phase of Arti's `state`.
    #[must_use]
    pub fn of(state: State) -> Self {
        match state {
            State::Shutdown | State::Bootstrapping => Self::Starting,
            State::Running | State::DegradedReachable => Self::Reachable,
            State::Broken => Self::Broken,
            // `DegradedUnreachable`, `Recovering`, and what the
            // non-exhaustive enum may add.
            _ => Self::Trying,
        }
    }
}

/// Reachability of the published service, driven from Arti's status stream.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OnionStatus {
    /// `true` once the descriptor is on both HsDir rings and intro points are up
    /// (`Running` or `DegradedReachable`).
    pub reachable: bool,
    /// Arti's state, grouped as a user is told it.
    pub phase: OnionPhase,
    /// Arti's state name: `Shutdown`, `Bootstrapping`, `Running`,
    /// `DegradedReachable`, `DegradedUnreachable`, `Recovering`, `Broken`.
    /// For the log and diagnostics, not for the window's words.
    pub state: String,
    /// The most severe current problem, if any (descriptor upload, intro points…).
    pub problem: Option<String>,
}

impl OnionStatus {
    fn from_arti(status: &OnionServiceStatus) -> Self {
        let state = status.state();
        Self {
            reachable: state.is_fully_reachable(),
            phase: OnionPhase::of(state),
            state: format!("{state:?}"),
            problem: status.current_problem().and_then(describe_problem),
        }
    }
}

/// Compact, secret-free description of an Arti problem report. Arti reports
/// empty error lists while components start up; those are not problems.
fn describe_problem(problem: &Problem) -> Option<String> {
    match problem {
        Problem::Runtime(e) => Some(format!("fatal: {e}")),
        Problem::DescriptorUpload(errors) if errors.is_empty() => None,
        Problem::Ipt(errors) if errors.is_empty() => None,
        Problem::DescriptorUpload(errors) => Some(format!(
            "descriptor upload failed ({} attempt(s))",
            errors.len()
        )),
        Problem::Ipt(errors) => Some(format!("introduction point errors ({})", errors.len())),
        other => Some(format!("{other:?}")),
    }
}

/// A published onion service.
///
/// Dropping it stops publishing and aborts every task it spawned: the accept
/// loop and, through it, each rendezvous circuit that has no accepted stream
/// handed out yet. Streams already returned by [`OnionListener::accept`] stay
/// open until their owner drops them. A host that ends its sessions first
/// calls [`OnionListener::shutdown`] instead, so that their goodbyes reach the
/// peers ([`SHUTDOWN_DRAIN`]).
pub struct OnionListener {
    /// Held only to keep the service alive: Arti stops publishing when the last
    /// `Arc<RunningOnionService>` is dropped (docs/research/arti.md §8.2).
    _service: Arc<RunningOnionService>,
    address: TornectId,
    admission: Admission,
    limits: RendezvousLimits,
    incoming: mpsc::Receiver<OnionStream>,
    status: watch::Receiver<OnionStatus>,
    /// Rendezvous circuit tasks running (handshake or open circuit).
    open_circuits: watch::Receiver<usize>,
    tasks: Vec<JoinHandle<()>>,
}

impl fmt::Debug for OnionListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnionListener")
            .field("address", &self.address)
            .field("admission", &self.admission)
            .field("limits", &self.limits)
            .field("status", &*self.status.borrow())
            .finish_non_exhaustive()
    }
}

impl OnionListener {
    pub(crate) fn new<S>(
        service: Arc<RunningOnionService>,
        rend_requests: S,
        address: TornectId,
        admission: Admission,
        limits: RendezvousLimits,
    ) -> Self
    where
        S: Stream<Item = RendRequest> + Send + 'static,
    {
        let mut last = OnionStatus::from_arti(&service.status());
        let (status_tx, status) = watch::channel(last.clone());
        let mut status_events = Box::pin(service.status_events());
        let status_task = tokio::spawn(async move {
            while let Some(st) = status_events.next().await {
                let status = OnionStatus::from_arti(&st);
                // Arti re-emits on every internal event; only changes are news.
                if status == last {
                    continue;
                }
                tracing::info!(
                    state = %status.state,
                    reachable = status.reachable,
                    problem = status.problem.as_deref().unwrap_or("-"),
                    "onion service status"
                );
                last = status.clone();
                status_tx.send_replace(status);
            }
        });

        let (incoming_tx, incoming) = mpsc::channel(ACCEPT_QUEUE_LEN);
        let (open_tx, open_circuits) = watch::channel(0usize);
        let accept_task = tokio::spawn(accept_loop(
            Box::pin(rend_requests),
            incoming_tx,
            admission,
            limits,
            Arc::new(open_tx),
        ));

        Self {
            _service: service,
            address,
            admission,
            limits,
            incoming,
            status,
            open_circuits,
            tasks: vec![status_task, accept_task],
        }
    }

    /// Stop serving, giving Tor up to [`SHUTDOWN_DRAIN`] to send what the
    /// host's streams already wrote before the circuits close: for a host
    /// that has just ended its sessions with a `BYE`. No stream is handed out
    /// meanwhile (a `BEGIN` is refused with `END(DONE)`). Returns at once when
    /// no rendezvous circuit is open, and early once every one has closed;
    /// then it is dropped, as in [`Drop`].
    pub async fn shutdown(mut self) {
        self.incoming.close();
        drain(self.open_circuits.clone(), SHUTDOWN_DRAIN).await;
    }

    /// The published address — always equal to the host's Tornect ID.
    #[must_use]
    pub fn onion_address(&self) -> TornectId {
        self.address
    }

    /// How rendezvous requests beyond the budgets are treated (module docs).
    #[must_use]
    pub fn admission(&self) -> Admission {
        self.admission
    }

    /// The rendezvous budgets in force.
    #[must_use]
    pub fn limits(&self) -> RendezvousLimits {
        self.limits
    }

    /// Live reachability view (`changed().await` wakes on updates).
    #[must_use]
    pub fn status(&self) -> watch::Receiver<OnionStatus> {
        self.status.clone()
    }

    /// Whether the service is currently reachable from the Tor network.
    #[must_use]
    pub fn is_reachable(&self) -> bool {
        self.status.borrow().reachable
    }

    /// Next accepted signaling stream; `None` once the listener has shut down.
    pub async fn accept(&mut self) -> Option<OnionStream> {
        self.incoming.recv().await
    }
}

impl Drop for OnionListener {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        tracing::info!(address = %self.address, "onion service stopped");
        // `self._service` is dropped right after this, which stops publishing.
    }
}

/// The two budgets of [`RendezvousLimits`] as semaphores; a [`Slot`] is one
/// rendezvous' share of both.
struct Slots {
    handshakes: Arc<Semaphore>,
    circuits: Arc<Semaphore>,
}

/// Permits for one rendezvous: the handshake permit is released once the
/// circuit is up ([`serve_rendezvous`]), the circuit permit when the circuit
/// closes.
struct Slot {
    handshake: OwnedSemaphorePermit,
    circuit: OwnedSemaphorePermit,
}

impl Slots {
    fn new(limits: &RendezvousLimits) -> Self {
        Self {
            handshakes: Arc::new(Semaphore::new(limits.max_handshakes)),
            circuits: Arc::new(Semaphore::new(limits.max_live_circuits)),
        }
    }

    /// Wait until both budgets have room. Cancel-safe: a permit taken by a
    /// dropped `reserve` goes back. `None` only if a semaphore was closed,
    /// which nothing here does.
    async fn reserve(&self) -> Option<Slot> {
        let circuit = Arc::clone(&self.circuits).acquire_owned().await.ok()?;
        let handshake = Arc::clone(&self.handshakes).acquire_owned().await.ok()?;
        Some(Slot { handshake, circuit })
    }

    /// Take a slot only if both budgets have room now; `Err` names the budget
    /// that is full.
    fn try_reserve(&self) -> Result<Slot, &'static str> {
        let circuit = Arc::clone(&self.circuits)
            .try_acquire_owned()
            .map_err(|_| "live rendezvous circuits")?;
        let handshake = Arc::clone(&self.handshakes)
            .try_acquire_owned()
            .map_err(|_| "rendezvous handshakes in flight")?;
        Ok(Slot { handshake, circuit })
    }
}

/// Wait until `open` (the circuit tasks running) is zero or `bound` has
/// passed, whichever is first ([`OnionListener::shutdown`]). A circuit's
/// slot is no measure here: under [`Admission::Backpressure`] the accept loop
/// holds one while it waits for the next request.
async fn drain(mut open: watch::Receiver<usize>, bound: Duration) {
    let _ = tokio::time::timeout(bound, open.wait_for(|open| *open == 0)).await;
}

/// `circuit`, counted in `open` from now until it ends or is dropped (aborted
/// with the accept loop). The counter is [`StreamGuard`]'s, here counting
/// circuit tasks.
fn counted<F>(open: &Arc<watch::Sender<usize>>, circuit: F) -> impl Future<Output = ()> + use<F>
where
    F: Future<Output = ()>,
{
    let open = StreamGuard::new(open);
    async move {
        let _open = open;
        circuit.await;
    }
}

/// How often at most each kind of the listener's per-request lines is
/// written (the security review of 2026-12-06, finding C): a peer causes one
/// per rendezvous request or stream, and the log file keeps every warning,
/// past the day's cap too, in the part of `LOG_FILE_RESERVE` that Tornect's
/// own warnings may use (1.5 MiB). Once a minute, the eight warning kinds
/// firing all day took about 1.96 MB of it, all of it, and a session log
/// that could not be appended to went unsaid for the rest of the day (the
/// review of those throttles). Every ten minutes, the nine kinds (the
/// `rendezvous budget full` line too) write at most 9 × 145 lines a day of
/// at most 256 bytes, about 326 KiB, a fifth of that part.
pub const WARN_EVERY: Duration = Duration::from_secs(600);

/// One kind of the listener's per-request lines, written at most once per
/// [`WARN_EVERY`], as Arti's own rate-limited logging does: the first at once,
/// the others counted, and the count written with the next line of the kind
/// once the interval has passed (`left_out`). The lines name no peer (the
/// listener knows none), so a count is all a line left out would have said,
/// and each kind keeps its own interval, so a flood of one kind hides no line
/// of another.
struct Throttle(std::sync::Mutex<Option<(tokio::time::Instant, u64)>>);

impl Throttle {
    const fn new() -> Self {
        Self(std::sync::Mutex::new(None))
    }

    /// `Some(left_out)` when a line of this kind is written now: how many
    /// were left out since the last one. `None`: this one is counted.
    fn admit(&self, now: tokio::time::Instant) -> Option<u64> {
        let mut last = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((at, left_out)) = last.as_mut()
            && now.saturating_duration_since(*at) < WARN_EVERY
        {
            *left_out = left_out.saturating_add(1);
            return None;
        }
        let left_out = last.map_or(0, |(_, left_out)| left_out);
        *last = Some((now, 0));
        Some(left_out)
    }

    /// [`Self::admit`] at the current time.
    fn now(&self) -> Option<u64> {
        self.admit(tokio::time::Instant::now())
    }

    /// How many lines were left out since the last one written.
    #[cfg(test)]
    fn left_out(&self) -> u64 {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .map_or(0, |(_, left_out)| left_out)
    }
}

/// `rendezvous budget full` (backpressure: once per admitted request while
/// saturated).
static BUDGET_FULL: Throttle = Throttle::new();
/// `rendezvous request dropped` (no proof-of-work: one per request).
static REQUEST_DROPPED: Throttle = Throttle::new();
/// `rendezvous failed`.
static RENDEZVOUS_FAILED: Throttle = Throttle::new();
/// `rendezvous handshake timed out`.
static RENDEZVOUS_TIMED_OUT: Throttle = Throttle::new();
/// `refusing stream with END(DONE)`.
static STREAM_REFUSED: Throttle = Throttle::new();
/// `refusing stream timed out`.
static REFUSING_TIMED_OUT: Throttle = Throttle::new();
/// `accept queue filled up meanwhile`.
static QUEUE_FILLED: Throttle = Throttle::new();
/// `accepting stream failed`.
static ACCEPT_FAILED: Throttle = Throttle::new();
/// `accepting stream timed out`.
static ACCEPT_TIMED_OUT: Throttle = Throttle::new();

/// Accept rendezvous requests under the budgets and serve each circuit in its
/// own task. Equivalent to `tor_hsservice::handle_rend_requests` plus the
/// bounds, and with every circuit task owned by this future. `open` counts
/// the circuit tasks running.
async fn accept_loop(
    rend_requests: Pin<Box<dyn Stream<Item = RendRequest> + Send>>,
    incoming: mpsc::Sender<OnionStream>,
    admission: Admission,
    limits: RendezvousLimits,
    open: Arc<watch::Sender<usize>>,
) {
    let slots = Slots::new(&limits);
    let idle = limits.circuit_idle_timeout;
    supervise(rend_requests, admission, &slots, move |request, slot| {
        counted(
            &open,
            serve_rendezvous(request, slot, incoming.clone(), idle),
        )
    })
    .await;
    tracing::debug!("rendezvous request stream ended");
}

/// Drive `requests` to completion under `admission`, spawning the task `spawn`
/// returns for each admitted item into a `JoinSet`. Finished children are
/// reaped as they complete, and dropping this future (the listener aborting its
/// accept task) aborts every child still running.
///
/// Under [`Admission::Backpressure`] a [`Slot`] is reserved *before* the stream
/// is polled, so a request that would find no slot is never taken out of it
/// (Arti's queue keeps, orders and expires it); under [`Admission::Drop`] the
/// stream is polled eagerly and a request that finds no slot is dropped.
async fn supervise<S, F, Fut>(mut requests: S, admission: Admission, slots: &Slots, mut spawn: F)
where
    S: Stream + Unpin,
    F: FnMut(S::Item, Slot) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut children = JoinSet::new();
    loop {
        let reserved = match admission {
            Admission::Backpressure => match slots.try_reserve() {
                Ok(slot) => Some(slot),
                Err(budget) => {
                    // Up to once per admitted request while saturated (≈ 1/s,
                    // the rate the handshake budget cycles), written once per
                    // `WARN_EVERY`: the host's only load signal, since the
                    // overflow is invisible from here.
                    if let Some(left_out) = BUDGET_FULL.now() {
                        tracing::info!(
                            budget,
                            left_out,
                            "rendezvous budget full; further requests wait in Tor's \
                             proof-of-work queue until a slot frees"
                        );
                    }
                    loop {
                        tokio::select! {
                            slot = slots.reserve() => match slot {
                                Some(slot) => break Some(slot),
                                None => return,
                            },
                            Some(_) = children.join_next(), if !children.is_empty() => {}
                        }
                    }
                }
            },
            Admission::Drop => None,
        };
        let request = loop {
            tokio::select! {
                request = requests.next() => break request,
                Some(_) = children.join_next(), if !children.is_empty() => {}
            }
        };
        let Some(request) = request else { break };
        let slot = match reserved {
            Some(slot) => slot,
            None => match slots.try_reserve() {
                Ok(slot) => slot,
                Err(budget) => {
                    // `request` is dropped here: rejecting costs nothing.
                    if let Some(left_out) = REQUEST_DROPPED.now() {
                        tracing::warn!(
                            budget,
                            left_out,
                            "rendezvous request dropped: budget exhausted"
                        );
                    }
                    continue;
                }
            },
        };
        children.spawn(spawn(request, slot));
    }
}

/// Complete one rendezvous handshake and serve the resulting circuit.
async fn serve_rendezvous(
    request: RendRequest,
    slot: Slot,
    incoming: mpsc::Sender<OnionStream>,
    idle: Duration,
) {
    let Slot {
        handshake,
        circuit: _circuit,
    } = slot;
    let accepted = complete_rendezvous(request.accept()).await;
    drop(handshake);
    let Some(stream_requests) = accepted else {
        return;
    };
    tracing::debug!("rendezvous established");
    let end = serve_circuit(stream_requests, &incoming, idle, OnionStream::with_guard).await;
    tracing::debug!(reason = ?end, "rendezvous circuit closed");
}

/// Wait for one rendezvous handshake (`accept`: `RendRequest::accept` on the
/// host, a stand-in in the tests) for at most [`RENDEZVOUS_TIMEOUT`]: the
/// circuit's stream requests, or `None` when it failed or timed out, each a
/// per-request line of its own kind.
async fn complete_rendezvous<S, E>(accept: impl Future<Output = Result<S, E>>) -> Option<S>
where
    E: fmt::Display,
{
    match tokio::time::timeout(RENDEZVOUS_TIMEOUT, accept).await {
        Ok(Ok(stream_requests)) => Some(stream_requests),
        Ok(Err(e)) => {
            if let Some(left_out) = RENDEZVOUS_FAILED.now() {
                tracing::warn!(error = %e, left_out, "rendezvous failed");
            }
            None
        }
        Err(_) => {
            if let Some(left_out) = RENDEZVOUS_TIMED_OUT.now() {
                tracing::warn!(
                    timeout_s = RENDEZVOUS_TIMEOUT.as_secs(),
                    left_out,
                    "rendezvous handshake timed out"
                );
            }
            None
        }
    }
}

/// Why a circuit's per-rendezvous loop ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CircuitEnd {
    /// The peer or the network closed the circuit.
    Closed,
    /// No signaling stream was open for the idle deadline; dropping the request
    /// stream closes the circuit.
    Idle,
    /// A request that was not `BEGIN` on a served port ([`admitted_port`]);
    /// the circuit was destroyed.
    Rejected,
    /// A `BEGIN` beyond the circuit's lifetime budget ([`BeginBudget`]); the
    /// circuit was destroyed.
    Exhausted,
}

/// What became of one admitted stream request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamOutcome {
    /// Accepted and handed to the listener.
    Accepted,
    /// Refused with `END(DONE)` (accept queue full), or accepting failed; the
    /// circuit stays.
    Failed,
}

/// One stream request on a rendezvous circuit, as the per-circuit loop
/// answers it: Arti's [`StreamRequest`] on the host, a stand-in in the tests
/// (nothing outside Arti can build a `StreamRequest`).
trait PeerRequest: Send + Sized {
    /// What accepting it yields.
    type Stream;
    /// Why answering it failed.
    type Error: fmt::Display;

    /// The served port it asks for ([`admitted_port`]); `None` destroys the
    /// circuit.
    fn served_port(&self) -> Option<u16>;

    /// Destroy the circuit it came on.
    fn destroy_circuit(self);

    /// Refuse it with `END(DONE)`; the circuit stays.
    fn refuse(self) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Accept it with an empty `CONNECTED`.
    fn connect(self) -> impl Future<Output = Result<Self::Stream, Self::Error>> + Send;
}

impl PeerRequest for StreamRequest {
    type Stream = DataStream;
    type Error = tor_hsservice::ClientError;

    fn served_port(&self) -> Option<u16> {
        admitted_port(self.request())
    }

    fn destroy_circuit(self) {
        if let Err(e) = self.shutdown_circuit() {
            tracing::debug!(error = %e, "destroying circuit failed");
        }
    }

    fn refuse(self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.reject(End::new_with_reason(EndReason::DONE))
    }

    fn connect(self) -> impl Future<Output = Result<Self::Stream, Self::Error>> + Send {
        self.accept(Connected::new_empty())
    }
}

/// What is left of one circuit's lifetime budget of `BEGIN`s
/// ([`MAX_SIGNALING_BEGINS_PER_CIRCUIT`], [`MAX_BEGINS_PER_CIRCUIT`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BeginBudget {
    signaling: u32,
    all: u32,
}

impl BeginBudget {
    /// A new circuit's budget.
    const FULL: Self = Self {
        signaling: MAX_SIGNALING_BEGINS_PER_CIRCUIT,
        all: MAX_BEGINS_PER_CIRCUIT,
    };

    /// Spend one `BEGIN` on the served `port`; `false`, and nothing spent,
    /// when the circuit has none left for it.
    fn spend(&mut self, port: u16) -> bool {
        let signaling = port == SIGNALING_PORT;
        if self.all == 0 || (signaling && self.signaling == 0) {
            return false;
        }
        self.all -= 1;
        if signaling {
            self.signaling -= 1;
        }
        true
    }
}

/// Serve every stream request of one rendezvous circuit until it closes,
/// idles out, a foreign request destroys it, or it has opened all the
/// streams it may. `wrap` makes what [`OnionListener::accept`] hands out
/// from an accepted stream, the guard on the circuit's idle clock it gets
/// (if any) and its port.
async fn serve_circuit<S, T>(
    stream_requests: S,
    incoming: &mpsc::Sender<T>,
    idle: Duration,
    wrap: fn(<S::Item as PeerRequest>::Stream, Option<StreamGuard>, u16) -> T,
) -> CircuitEnd
where
    S: Stream + Unpin,
    S::Item: PeerRequest,
{
    let (live_tx, live_rx) = watch::channel(0usize);
    let live_tx = Arc::new(live_tx);
    drive_circuit(
        stream_requests,
        idle,
        live_rx,
        BeginBudget::FULL,
        |request, port| {
            let incoming = incoming.clone();
            let live_tx = Arc::clone(&live_tx);
            async move { handle_stream_request(request, port, &incoming, &live_tx, wrap).await }
        },
    )
    .await
}

/// The per-circuit loop: `live` counts the circuit's open signaling streams
/// (see [`StreamGuard`]); the idle deadline runs only while that count is
/// zero. A request that is not `BEGIN` on a served port, or one beyond
/// `budget`, destroys the circuit before `handle` sees it.
async fn drive_circuit<S, F, Fut>(
    mut requests: S,
    idle: Duration,
    live: watch::Receiver<usize>,
    mut budget: BeginBudget,
    mut handle: F,
) -> CircuitEnd
where
    S: Stream + Unpin,
    S::Item: PeerRequest,
    F: FnMut(S::Item, u16) -> Fut,
    Fut: Future<Output = StreamOutcome>,
{
    let idle = idle_expired(live, idle);
    tokio::pin!(idle);
    loop {
        let request = tokio::select! {
            request = requests.next() => request,
            () = &mut idle => return CircuitEnd::Idle,
        };
        let Some(request) = request else {
            return CircuitEnd::Closed;
        };
        let Some(port) = request.served_port() else {
            tracing::debug!("stream request is not BEGIN on a served port; destroying circuit");
            request.destroy_circuit();
            return CircuitEnd::Rejected;
        };
        // Once per rendezvous at most, so debug: a peer causes it.
        if !budget.spend(port) {
            tracing::debug!(
                port,
                "the circuit has opened all the streams it may; destroying it"
            );
            request.destroy_circuit();
            return CircuitEnd::Exhausted;
        }
        match handle(request, port).await {
            StreamOutcome::Accepted | StreamOutcome::Failed => {}
        }
    }
}

/// Resolves once `live` has been zero for `idle` in a row (the clock restarts
/// whenever the last open signaling stream closes). An open stream is looked
/// at before the deadline: the per-circuit loop polls this only between
/// `BEGIN`s, so a signaling stream answered while the deadline passed is
/// already open when the expired deadline is first seen, and keeps its
/// circuit.
async fn idle_expired(mut live: watch::Receiver<usize>, idle: Duration) {
    loop {
        if live.wait_for(|open| *open == 0).await.is_err() {
            return;
        }
        tokio::select! {
            biased;
            reopened = live.wait_for(|open| *open > 0) => {
                if reopened.is_err() {
                    return;
                }
            }
            () = tokio::time::sleep(idle) => return,
        }
    }
}

/// Keeps its circuit's open-signaling-stream count raised for as long as the
/// accepted [`OnionStream`] exists, so the idle deadline does not fire under
/// a live session ([`pauses_idle_clock`]).
struct StreamGuard(Arc<watch::Sender<usize>>);

impl StreamGuard {
    fn new(live: &Arc<watch::Sender<usize>>) -> Self {
        live.send_modify(|open| *open += 1);
        Self(Arc::clone(live))
    }
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.0.send_modify(|open| *open = open.saturating_sub(1));
    }
}

/// The ports a peer may open a stream on: signaling, a session's media
/// stream and its services stream. Every other port destroys the circuit.
const SERVED_PORTS: [u16; 3] = [SIGNALING_PORT, MEDIA_PORT, SERVICES_PORT];

/// The port of a stream request the listener accepts: `BEGIN` on one of
/// [`SERVED_PORTS`]. `None` for anything else (another port, `BEGIN_DIR`,
/// `RESOLVE`), which destroys the circuit. A `BEGIN` for port 0 never gets
/// here, and it destroys its circuit too, one step earlier: Arti's cell
/// decoder refuses it (`tor-cell-0.49.0/src/relaycell/msg.rs` 324–325,
/// `Begin::port` is a `NonZero<u16>`), the circuit reactor propagates the
/// decode error (`tor-proto-0.49.0/src/client/reactor/circuit.rs` 904–906,
/// through `handle_cell`'s `?` in `src/client/reactor.rs` 811), and an error
/// stops the reactor, which closes the circuit (`reactor.rs` 713). The test
/// `a_begin_for_port_0_does_not_decode` breaks if an Arti update accepts it.
fn admitted_port(request: &IncomingStreamRequest) -> Option<u16> {
    match request {
        IncomingStreamRequest::Begin(begin) if SERVED_PORTS.contains(&begin.port().get()) => {
            Some(begin.port().get())
        }
        _ => None,
    }
}

/// Whether an accepted stream on the served `port` pauses its circuit's idle
/// clock while it is open: a signaling stream only. A media or services
/// stream has proved nothing until its `Bind`, and an honest session's never
/// outlives the signaling stream open on the same circuit (module docs), so
/// letting one count would only let a stranger keep a circuit by reopening
/// it (audit tor-embedding-1).
const fn pauses_idle_clock(port: u16) -> bool {
    port == SIGNALING_PORT
}

/// Answer a `BEGIN` on the served `port`: accept it and queue `wrap`'s
/// stream for [`OnionListener::accept`], or refuse it with `END(DONE)` when
/// nobody can take it. Only a stream that [`pauses_idle_clock`] gets a guard
/// on the circuit's idle clock (`live`).
async fn handle_stream_request<R, T>(
    request: R,
    port: u16,
    incoming: &mpsc::Sender<T>,
    live: &Arc<watch::Sender<usize>>,
    wrap: fn(R::Stream, Option<StreamGuard>, u16) -> T,
) -> StreamOutcome
where
    R: PeerRequest,
{
    // Refuse before accepting when nobody can take the stream: the peer then
    // sees END(DONE), as from Arti's reverse proxy with an unreachable target,
    // rather than CONNECTED followed by END(MISC). `try_send` below still
    // covers the race with other circuits filling the queue meanwhile.
    if incoming.is_closed() || incoming.capacity() == 0 {
        if let Some(left_out) = STREAM_REFUSED.now() {
            tracing::warn!(
                limit = ACCEPT_QUEUE_LEN,
                left_out,
                "accept queue full or listener gone; refusing stream with END(DONE)"
            );
        }
        let rejected = tokio::time::timeout(ACCEPT_TIMEOUT, request.refuse());
        match rejected.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::debug!(error = %e, "refusing stream failed"),
            Err(_) => {
                if let Some(left_out) = REFUSING_TIMED_OUT.now() {
                    tracing::warn!(
                        timeout_s = ACCEPT_TIMEOUT.as_secs(),
                        left_out,
                        "refusing stream timed out; dropping the request"
                    );
                }
            }
        }
        return StreamOutcome::Failed;
    }
    let accepted = tokio::time::timeout(ACCEPT_TIMEOUT, request.connect());
    match accepted.await {
        Ok(Ok(stream)) => {
            let guard = pauses_idle_clock(port).then(|| StreamGuard::new(live));
            match incoming.try_send(wrap(stream, guard, port)) {
                Ok(()) => StreamOutcome::Accepted,
                Err(_) => {
                    if let Some(left_out) = QUEUE_FILLED.now() {
                        tracing::warn!(
                            left_out,
                            "accept queue filled up meanwhile; dropping stream"
                        );
                    }
                    StreamOutcome::Failed
                }
            }
        }
        Ok(Err(e)) => {
            if let Some(left_out) = ACCEPT_FAILED.now() {
                tracing::warn!(error = %e, left_out, "accepting stream failed");
            }
            StreamOutcome::Failed
        }
        Err(_) => {
            if let Some(left_out) = ACCEPT_TIMED_OUT.now() {
                tracing::warn!(
                    timeout_s = ACCEPT_TIMEOUT.as_secs(),
                    left_out,
                    "accepting stream timed out; dropping the request"
                );
            }
            StreamOutcome::Failed
        }
    }
}

/// Fails a write that has made no progress for a deadline: the timer arms on
/// the first `Pending`, resets on any `Ready`, and turns a `Pending` past the
/// deadline into `TimedOut`. Both the inner I/O and the timer register the
/// task's waker, so whichever fires first is polled.
struct StallTimer {
    deadline: Duration,
    stalled: Option<Pin<Box<Sleep>>>,
}

impl StallTimer {
    fn new(deadline: Duration) -> Self {
        Self {
            deadline,
            stalled: None,
        }
    }

    fn bound<T>(&mut self, cx: &mut Context<'_>, poll: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        match poll {
            Poll::Pending => {
                let deadline = self.deadline;
                let sleep = self
                    .stalled
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(deadline)));
                match sleep.as_mut().poll(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(()) => {
                        self.stalled = None;
                        Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "peer stopped accepting data (stream write stalled)",
                        )))
                    }
                }
            }
            ready => {
                self.stalled = None;
                ready
            }
        }
    }
}

/// A stream over a Tor rendezvous circuit.
///
/// Implements tokio `AsyncRead` + `AsyncWrite`. Arti buffers writes: call
/// `flush()` (the [`crate::framing`] helpers do) or the peer sees nothing.
/// `shutdown()` closes our send side; Arti then emits `END(MISC)`, which the
/// peer's `OnionStream` reports as a clean EOF. A write, flush or shutdown that
/// makes no progress for [`STREAM_WRITE_TIMEOUT`] fails with `TimedOut`, on
/// either side (see the module docs): a host that withholds flow-control credit
/// cannot pin a client in `shutdown()` any more than the reverse.
pub struct OnionStream {
    inner: DataStream,
    /// Present on host-side signaling streams: keeps the circuit's idle
    /// deadline paused ([`pauses_idle_clock`]).
    _guard: Option<StreamGuard>,
    /// The write deadline.
    stall: StallTimer,
    /// The virtual port: [`SIGNALING_PORT`], [`MEDIA_PORT`] or [`SERVICES_PORT`].
    port: u16,
}

impl OnionStream {
    /// A client-side stream (`TorNode::connect`) to `port`.
    pub(crate) fn new(inner: DataStream, port: u16) -> Self {
        Self::with_guard(inner, None, port)
    }

    /// A stream to `port`; a host-side one's `guard`, if any, ties it to its
    /// circuit's idle deadline.
    fn with_guard(inner: DataStream, guard: Option<StreamGuard>, port: u16) -> Self {
        Self {
            inner,
            _guard: guard,
            stall: StallTimer::new(STREAM_WRITE_TIMEOUT),
            port,
        }
    }

    /// The virtual port this stream was opened on: [`SIGNALING_PORT`] for the
    /// envelope protocol, [`MEDIA_PORT`] for a session's Tor media stream,
    /// [`SERVICES_PORT`] for its services stream (chat, clipboard, files). A
    /// host-side stream is on one of these three; the accept loop dispatches by
    /// it.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    fn bound<T>(&mut self, cx: &mut Context<'_>, poll: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        self.stall.bound(cx, poll)
    }
}

impl fmt::Debug for OnionStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OnionStream")
    }
}

impl AsyncRead for OnionStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.get_mut().inner).poll_read(cx, buf) {
            // Arti closes a dropped or shut-down stream with END(MISC), which the
            // reader reports as an error; for Tornect that is simply the peer hanging up.
            Poll::Ready(Err(e)) if peer_closed(&e) => Poll::Ready(Ok(())),
            other => other,
        }
    }
}

/// Whether a read error means the peer ended the stream (as opposed to a
/// circuit collapse or a local fault): Arti's `END` with reason `MISC` (what a
/// dropped or shut-down `DataStream` sends) or `DONE`.
fn peer_closed(e: &io::Error) -> bool {
    e.get_ref()
        .and_then(|inner| inner.downcast_ref::<tor_proto::Error>())
        .is_some_and(|inner| match inner {
            tor_proto::Error::EndReceived(reason) => {
                *reason == EndReason::MISC || *reason == EndReason::DONE
            }
            _ => false,
        })
}

impl AsyncWrite for OnionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
        this.bound(cx, poll)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_flush(cx);
        this.bound(cx, poll)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_shutdown(cx);
        this.bound(cx, poll)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    use futures::channel::mpsc::unbounded;
    use futures::stream;
    use tokio::sync::Notify;

    use super::*;

    const SHORT: Duration = Duration::from_millis(50);
    const PATIENCE: Duration = Duration::from_secs(10);

    #[test]
    fn end_misc_and_done_are_peer_closes_but_collapses_are_not() {
        let misc = io::Error::from(tor_proto::Error::EndReceived(EndReason::MISC));
        let done = io::Error::from(tor_proto::Error::EndReceived(EndReason::DONE));
        let reset = io::Error::from(tor_proto::Error::EndReceived(EndReason::CONNRESET));
        let collapse = io::Error::from(tor_proto::Error::CircuitClosed);
        let plain = io::Error::other("something else");
        assert!(peer_closed(&misc));
        assert!(peer_closed(&done));
        assert!(!peer_closed(&reset));
        assert!(!peer_closed(&collapse));
        assert!(!peer_closed(&plain));
    }

    /// The final audit before the release: the window says the phase, so
    /// each of Arti's states falls in the group a user is told. `Shutdown`
    /// is the launch-time state, never a failure.
    #[test]
    fn each_onion_service_state_has_its_phase() {
        for (state, phase) in [
            (State::Shutdown, OnionPhase::Starting),
            (State::Bootstrapping, OnionPhase::Starting),
            (State::Running, OnionPhase::Reachable),
            (State::DegradedReachable, OnionPhase::Reachable),
            (State::DegradedUnreachable, OnionPhase::Trying),
            (State::Recovering, OnionPhase::Trying),
            (State::Broken, OnionPhase::Broken),
        ] {
            assert_eq!(OnionPhase::of(state), phase, "{state:?}");
            assert_eq!(
                phase == OnionPhase::Reachable,
                state.is_fully_reachable(),
                "{state:?}"
            );
        }
        assert_eq!(OnionStatus::default().phase, OnionPhase::Starting);
    }

    #[test]
    fn empty_problem_lists_are_not_problems() {
        assert!(describe_problem(&Problem::Ipt(Vec::new())).is_none());
        assert!(describe_problem(&Problem::DescriptorUpload(Vec::new())).is_none());
    }

    #[tokio::test]
    async fn stall_timer_fails_a_write_with_no_progress_and_resets_on_progress() {
        // Generous unit so the "still pending" checks cannot flake on a slow runner.
        const STALL: Duration = Duration::from_millis(200);
        let cx = &mut Context::from_waker(futures::task::noop_waker_ref());

        // A write that never progresses fails once the deadline passes.
        let mut timer = StallTimer::new(STALL);
        let started = Instant::now();
        let err = futures::future::poll_fn(|cx| timer.bound::<usize>(cx, Poll::Pending))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= STALL);

        // Progress disarms the timer; the next stall gets a full deadline again.
        let mut timer = StallTimer::new(STALL);
        assert!(timer.bound::<()>(cx, Poll::Pending).is_pending());
        tokio::time::sleep(STALL / 2).await;
        assert!(matches!(
            timer.bound(cx, Poll::Ready(Ok(1usize))),
            Poll::Ready(Ok(1))
        ));
        let rearmed = Instant::now();
        assert!(timer.bound::<()>(cx, Poll::Pending).is_pending());
        tokio::time::sleep(STALL * 3 / 4).await;
        // The original timer would have fired by now; the re-armed one has not.
        assert!(timer.bound::<()>(cx, Poll::Pending).is_pending());
        tokio::time::sleep(STALL / 2).await;
        let Poll::Ready(Err(err)) = timer.bound::<()>(cx, Poll::Pending) else {
            panic!("the re-armed timer must fire")
        };
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(rearmed.elapsed() >= STALL);
        // And an error is a completed poll too: it passes through and disarms.
        assert!(matches!(
            timer.bound::<()>(cx, Poll::Ready(Err(io::Error::other("x")))),
            Poll::Ready(Err(_))
        ));
        assert!(timer.stalled.is_none());
    }

    /// How a stand-in stream request is answered.
    #[derive(Debug, Clone, Copy)]
    enum Answer {
        /// `CONNECTED` (or `END(DONE)` when refused).
        Connect,
        /// Answering fails.
        Fail,
        /// Answering never ends.
        Hang,
        /// `CONNECTED` (or `END(DONE)`) after a while.
        After(Duration),
    }

    impl Answer {
        async fn give(self) -> Result<(), &'static str> {
            match self {
                Self::Connect => Ok(()),
                Self::Fail => Err("the stand-in's answer failed"),
                Self::Hang => std::future::pending().await,
                Self::After(wait) => {
                    tokio::time::sleep(wait).await;
                    Ok(())
                }
            }
        }
    }

    /// A stand-in for Arti's `StreamRequest`: a `BEGIN` on `port` (judged
    /// by [`admitted_port`]), answered as `answer` says.
    #[derive(Debug)]
    struct Fake {
        port: u16,
        answer: Answer,
    }

    impl Fake {
        fn begin(port: u16) -> Self {
            Self {
                port,
                answer: Answer::Connect,
            }
        }
    }

    impl PeerRequest for Fake {
        type Stream = ();
        type Error = &'static str;

        fn served_port(&self) -> Option<u16> {
            admitted_port(&begin(self.port))
        }

        fn destroy_circuit(self) {}

        async fn refuse(self) -> Result<(), Self::Error> {
            self.answer.give().await
        }

        async fn connect(self) -> Result<(), Self::Error> {
            self.answer.give().await
        }
    }

    /// What a stand-in circuit hands out: the port, and the guard on the
    /// idle clock a real `OnionStream` would hold.
    #[derive(Debug)]
    struct Served {
        port: u16,
        guard: Option<StreamGuard>,
    }

    fn served((): (), guard: Option<StreamGuard>, port: u16) -> Served {
        Served { port, guard }
    }

    impl fmt::Debug for StreamGuard {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("StreamGuard")
        }
    }

    #[tokio::test]
    async fn silent_circuit_is_dropped_after_the_idle_deadline() {
        // A peer that completes the rendezvous and never sends BEGIN.
        let (_live_tx, live_rx) = watch::channel(0usize);
        let started = Instant::now();
        let end = tokio::time::timeout(
            PATIENCE,
            drive_circuit(
                stream::pending::<Fake>(),
                SHORT,
                live_rx,
                BeginBudget::FULL,
                |_, _| async { StreamOutcome::Accepted },
            ),
        )
        .await
        .expect("idle deadline must fire");
        assert_eq!(end, CircuitEnd::Idle);
        assert!(started.elapsed() >= SHORT);
    }

    #[tokio::test]
    async fn open_stream_pauses_the_idle_deadline_until_it_closes() {
        let (live_tx, live_rx) = watch::channel(0usize);
        let live_tx = Arc::new(live_tx);
        let (tx, rx) = unbounded::<Fake>();
        let guards: Mutex<Vec<StreamGuard>> = Mutex::new(Vec::new());
        let drive = drive_circuit(rx, SHORT, live_rx, BeginBudget::FULL, |_, _| {
            guards.lock().unwrap().push(StreamGuard::new(&live_tx));
            async { StreamOutcome::Accepted }
        });
        tokio::pin!(drive);

        tx.unbounded_send(Fake::begin(SIGNALING_PORT)).unwrap();
        // With a stream open, several idle periods pass without the loop ending.
        assert!(
            tokio::time::timeout(SHORT * 4, &mut drive).await.is_err(),
            "open stream must keep the circuit alive"
        );
        // The peer closes its stream: the idle clock starts now.
        guards.lock().unwrap().clear();
        let closed_at = Instant::now();
        let end = tokio::time::timeout(PATIENCE, &mut drive)
            .await
            .expect("idle deadline must fire after the last stream closes");
        assert_eq!(end, CircuitEnd::Idle);
        assert!(closed_at.elapsed() >= SHORT);
        drop(tx);
    }

    #[tokio::test]
    async fn foreign_request_ends_the_circuit_immediately() {
        let (_live_tx, live_rx) = watch::channel(0usize);
        let (tx, rx) = unbounded::<Fake>();
        tx.unbounded_send(Fake::begin(80)).unwrap();
        let end = tokio::time::timeout(
            PATIENCE,
            drive_circuit(
                rx,
                Duration::from_secs(3600),
                live_rx,
                BeginBudget::FULL,
                |_, _| async { StreamOutcome::Accepted },
            ),
        )
        .await
        .unwrap();
        assert_eq!(end, CircuitEnd::Rejected);
    }

    /// The idle timeout the circuit tests run with, on tokio's paused clock.
    const IDLE: Duration = CIRCUIT_IDLE_TIMEOUT;

    /// A stand-in circuit served by the host's own loop ([`serve_circuit`],
    /// so [`handle_stream_request`] and its guards): `BEGIN`s go in through
    /// `requests`, the streams it hands out come out of `incoming`.
    struct Circuit {
        requests: futures::channel::mpsc::UnboundedSender<Fake>,
        incoming: Option<mpsc::Receiver<Served>>,
        end: JoinHandle<(CircuitEnd, tokio::time::Instant)>,
        started: tokio::time::Instant,
        /// How it ended, and how long after it opened, once it has.
        ended: Option<(CircuitEnd, Duration)>,
    }

    impl Circuit {
        fn start(idle: Duration) -> Self {
            let (requests, rx) = unbounded::<Fake>();
            let (tx, incoming) = mpsc::channel(ACCEPT_QUEUE_LEN);
            let started = tokio::time::Instant::now();
            let end = tokio::spawn(async move {
                let end = serve_circuit(rx, &tx, idle, served).await;
                (end, tokio::time::Instant::now())
            });
            Self {
                requests,
                incoming: Some(incoming),
                end,
                started,
                ended: None,
            }
        }

        /// Send a `BEGIN` on `port`; nothing happens once the circuit is gone.
        fn begin(&self, port: u16) {
            let _ = self.requests.unbounded_send(Fake::begin(port));
        }

        /// Open a stream on `port` and take what the host hands out for it.
        async fn open(&mut self, port: u16) -> Served {
            self.begin(port);
            let incoming = self.incoming.as_mut().expect("streams are taken here");
            tokio::time::timeout(PATIENCE, incoming.recv())
                .await
                .expect("the stream is handed out in time")
                .expect("the circuit is still served")
        }

        /// Hand every stream from now on to a task that closes it `after`
        /// it was accepted, as the host does with one that binds nothing.
        fn close_each_after(&mut self, after: Duration) {
            let mut incoming = self.incoming.take().expect("streams are taken here");
            tokio::spawn(async move {
                while let Some(stream) = incoming.recv().await {
                    tokio::spawn(async move {
                        tokio::time::sleep(after).await;
                        drop(stream);
                    });
                }
            });
        }

        /// How the circuit ended and how long after it opened, if it ends
        /// within `within`.
        async fn ended_within(&mut self, within: Duration) -> Option<(CircuitEnd, Duration)> {
            if self.ended.is_none() {
                let (end, at) = tokio::time::timeout(within, &mut self.end)
                    .await
                    .ok()?
                    .expect("the circuit task does not panic");
                self.ended = Some((end, at.duration_since(self.started)));
            }
            self.ended
        }
    }

    /// Audit tor-embedding-1: a stranger who opens a signaling stream every
    /// half idle period, each closed soon after, no longer keeps its circuit
    /// for ever: the `BEGIN` beyond the circuit's lifetime budget destroys
    /// it.
    #[tokio::test(start_paused = true)]
    async fn a_stranger_reopening_signaling_streams_is_ended_by_the_circuit_budget() {
        let mut circuit = Circuit::start(IDLE);
        circuit.close_each_after(Duration::from_millis(5));
        // Ten times what the budget lets through: the stranger keeps going.
        let tries = 20;
        for sent in 1..=tries {
            circuit.begin(SIGNALING_PORT);
            if let Some((end, after)) = circuit.ended_within(IDLE / 2).await {
                assert_eq!(end, CircuitEnd::Exhausted);
                assert_eq!(sent, MAX_SIGNALING_BEGINS_PER_CIRCUIT + 1);
                assert_eq!(after, IDLE / 2 * MAX_SIGNALING_BEGINS_PER_CIRCUIT);
                return;
            }
        }
        panic!(
            "{tries} signaling streams, one every {:?}, and the circuit is still served",
            IDLE / 2
        );
    }

    /// The security review of the tor group (info): a signaling `BEGIN`
    /// that came in before the idle deadline and was answered just after it
    /// keeps its circuit, since the idle clock sees the open stream before
    /// its own expired deadline. When the two were polled in random order,
    /// the circuit ended under the new stream in about half the trials.
    #[tokio::test(start_paused = true)]
    async fn a_signaling_stream_answered_across_the_idle_deadline_keeps_its_circuit() {
        let tick = Duration::from_millis(1);
        for trial in 0..32 {
            let mut circuit = Circuit::start(IDLE);
            assert_eq!(circuit.ended_within(IDLE - tick).await, None);
            circuit
                .requests
                .unbounded_send(Fake {
                    port: SIGNALING_PORT,
                    answer: Answer::After(tick * 2),
                })
                .unwrap();
            let incoming = circuit.incoming.as_mut().expect("streams are taken here");
            let stream = tokio::time::timeout(PATIENCE, incoming.recv())
                .await
                .expect("the stream is handed out in time")
                .expect("the circuit is still served");
            assert!(stream.guard.is_some());
            assert_eq!(circuit.ended_within(IDLE * 2).await, None, "trial {trial}");
            drop(stream);
            let (end, _) = circuit
                .ended_within(IDLE * 2)
                .await
                .expect("the circuit idles out once the stream closes");
            assert_eq!(end, CircuitEnd::Idle);
        }
    }

    /// Audit tor-embedding-1, the media port: media and services streams
    /// that bind nothing, each held open for an idle period and a new one
    /// opened every half period, do not keep the circuit: it ends idle one
    /// idle period after it opened, as a circuit with no stream does.
    #[tokio::test(start_paused = true)]
    async fn media_and_services_streams_do_not_pause_the_idle_clock() {
        let mut circuit = Circuit::start(IDLE);
        circuit.close_each_after(IDLE);
        for port in [
            MEDIA_PORT,
            SERVICES_PORT,
            MEDIA_PORT,
            SERVICES_PORT,
            MEDIA_PORT,
        ] {
            circuit.begin(port);
            if circuit.ended_within(IDLE / 2).await.is_some() {
                break;
            }
        }
        let (end, after) = circuit
            .ended_within(PATIENCE * 100)
            .await
            .expect("the circuit ends");
        assert_eq!(end, CircuitEnd::Idle);
        assert!(after >= IDLE && after < IDLE + IDLE / 2, "{after:?}");
    }

    /// Audit tor-embedding-1: a session on the Tor path keeps its circuit
    /// through its signaling stream, for hours, with the streams an honest
    /// viewer opens on it (the signaling stream, the media stream opened
    /// beside the path phase and left for a fresh one, the fresh one, the
    /// services stream) all within the circuit's budget; once the
    /// signaling stream closes, the circuit idles out with the media and
    /// services streams still open.
    #[tokio::test(start_paused = true)]
    async fn a_long_tor_session_keeps_its_circuit_through_its_signaling_stream() {
        let mut circuit = Circuit::start(IDLE);
        let signaling = circuit.open(SIGNALING_PORT).await;
        // The pairing and consent questions take longer than the idle timeout.
        tokio::time::sleep(IDLE * 4).await;
        let early = circuit.open(MEDIA_PORT).await;
        tokio::time::sleep(IDLE).await;
        drop(early);
        let media = circuit.open(MEDIA_PORT).await;
        let services = circuit.open(SERVICES_PORT).await;
        assert_eq!(
            [signaling.port, media.port, services.port],
            [SIGNALING_PORT, MEDIA_PORT, SERVICES_PORT]
        );
        assert!(signaling.guard.is_some());
        assert!(media.guard.is_none() && services.guard.is_none());
        // Hours of media and services later the circuit is still served.
        assert_eq!(
            circuit.ended_within(Duration::from_secs(8 * 3600)).await,
            None
        );
        // The session ends with its signaling stream: the circuit idles out
        // one idle period later, whatever else is still open on it.
        drop(signaling);
        let closed = tokio::time::Instant::now();
        let (end, _) = circuit
            .ended_within(IDLE * 2)
            .await
            .expect("the circuit idles out once its signaling stream is closed");
        assert_eq!(end, CircuitEnd::Idle);
        assert_eq!(closed.elapsed(), IDLE);
        drop((media, services));
    }

    /// How long the host's application keeps a stranger's signaling stream
    /// at most (module docs): a handshake from a key the host does not pin,
    /// both of its writes stalled. A ping session (its first frame, then
    /// `ping::SESSION_TIMEOUT`) and a stream with no valid first frame end
    /// sooner.
    fn strangers_signaling_stream() -> Duration {
        use crate::fsm::timeouts::{HELLO, PAIR_REQUEST, POPUP};
        let handshake = HELLO + PAIR_REQUEST + POPUP + STREAM_WRITE_TIMEOUT * 2;
        let ping = crate::dispatch::FIRST_FRAME_DEADLINE + crate::ping::SESSION_TIMEOUT;
        let no_hello = crate::dispatch::FIRST_FRAME_DEADLINE + STREAM_WRITE_TIMEOUT;
        assert!(ping < handshake && no_hello < handshake);
        handshake
    }

    /// Audit tor-embedding-1, the bound the module docs state: a stranger
    /// that does all it can (each signaling stream opened a millisecond
    /// before the idle clock runs out and kept as long as a stranger's
    /// handshake can last, a media stream opened just before each one
    /// closes, and round after round of that) holds its rendezvous circuit
    /// for three idle periods and two such handshakes at most, 430 s; its
    /// slot, which it takes before the rendezvous handshake, at most
    /// [`RENDEZVOUS_TIMEOUT`] longer, 460 s (the module docs' figures).
    #[tokio::test(start_paused = true)]
    async fn a_stranger_holds_a_circuit_for_three_idle_periods_and_two_handshakes_at_most() {
        let hold = strangers_signaling_stream();
        assert_eq!(hold, Duration::from_secs(170));
        let bound = IDLE * 3 + hold * MAX_SIGNALING_BEGINS_PER_CIRCUIT;
        assert_eq!(
            (bound, bound + RENDEZVOUS_TIMEOUT),
            (Duration::from_secs(430), Duration::from_secs(460))
        );
        let tick = Duration::from_millis(1);
        let mut circuit = Circuit::start(IDLE);
        circuit.close_each_after(hold);
        for _round in 0..6 {
            if circuit.ended_within(IDLE - tick).await.is_some() {
                break;
            }
            circuit.begin(SIGNALING_PORT);
            if circuit.ended_within(hold - tick).await.is_some() {
                break;
            }
            circuit.begin(MEDIA_PORT);
            // The signaling stream closes now.
            if circuit.ended_within(tick).await.is_some() {
                break;
            }
        }
        let (end, after) = circuit
            .ended_within(bound * 4)
            .await
            .expect("the circuit ends");
        assert!(after <= bound, "held for {after:?}, more than {bound:?}");
        // The stranger did hold it that long: the bound is the real one.
        assert!(after + Duration::from_secs(1) >= bound, "{after:?}");
        assert_eq!(end, CircuitEnd::Exhausted);
    }

    /// What the module docs' topology rests on: Arti's client hands a
    /// session's media stream to its signaling stream's circuit only while
    /// it opens within `RETAIN_CIRCUIT_AFTER_LAST_USE` of the stream before
    /// (`tor-hsclient-0.49.0/src/state.rs` 104, 304–335); one opened later
    /// would get a circuit with no signaling stream, which the idle clock
    /// would end under a live session. The media stream is opened at the
    /// accept, after every wait of the client's handshake: a first
    /// pairing's waits, the longest (the viewer's check of the code, which
    /// the client does not bound, is cut by the host's `SESSION_REQUEST`),
    /// stay within half of that retention; an unattended session's
    /// `AUTH_CHALLENGE`, which the app never sends after a pairing, would
    /// still fit within it.
    #[test]
    fn an_honest_sessions_streams_follow_one_another_within_arti_s_retention() {
        use crate::fsm::timeouts::{
            AUTH_CHALLENGE, HELLO_ACK, PAIR_ACCEPT, SESSION_ACCEPT, SESSION_REQUEST,
        };
        const RETAIN_CIRCUIT_AFTER_LAST_USE: Duration = Duration::from_secs(10 * 60);
        let first_pairing = HELLO_ACK + PAIR_ACCEPT + SESSION_REQUEST + SESSION_ACCEPT;
        assert_eq!(first_pairing, Duration::from_secs(280));
        assert!(
            first_pairing * 2 <= RETAIN_CIRCUIT_AFTER_LAST_USE,
            "{first_pairing:?}"
        );
        let unattended = HELLO_ACK + AUTH_CHALLENGE + SESSION_ACCEPT;
        assert!(unattended < first_pairing, "{unattended:?}");
        assert!(
            first_pairing + AUTH_CHALLENGE < RETAIN_CIRCUIT_AFTER_LAST_USE,
            "{first_pairing:?}"
        );
    }

    /// The lifetime budget holds what an honest viewer opens on its circuit
    /// (one signaling stream, up to two media streams, one services stream:
    /// the module docs) with room to spare, and refuses, spending nothing,
    /// the `BEGIN` beyond it.
    #[test]
    fn the_circuit_budget_holds_an_honest_session_and_ends_a_longer_one() {
        let mut budget = BeginBudget::FULL;
        for port in [SIGNALING_PORT, MEDIA_PORT, MEDIA_PORT, SERVICES_PORT] {
            assert!(budget.spend(port), "{port}");
        }
        // The margin: one more signaling stream, then no more.
        assert!(budget.spend(SIGNALING_PORT));
        assert!(!budget.spend(SIGNALING_PORT));
        for _ in 5..MAX_BEGINS_PER_CIRCUIT {
            assert!(budget.spend(MEDIA_PORT));
        }
        assert!(!budget.spend(MEDIA_PORT));
        assert!(!budget.spend(SERVICES_PORT));
        assert_eq!(
            budget,
            BeginBudget {
                signaling: 0,
                all: 0
            }
        );
        assert_eq!(
            (MAX_SIGNALING_BEGINS_PER_CIRCUIT, MAX_BEGINS_PER_CIRCUIT),
            (2, 8)
        );
    }

    fn begin(port: u16) -> IncomingStreamRequest {
        use tor_cell::relaycell::msg::{Begin, BeginAddr, BeginFlags};
        let port = std::num::NonZero::new(port).expect("a BEGIN names a non-zero port");
        let flags = BeginFlags::from(0_u32);
        IncomingStreamRequest::Begin(Begin::new(BeginAddr::empty().encode(), port, flags))
    }

    #[test]
    fn only_begin_on_the_signaling_media_and_services_ports_is_admitted() {
        assert_eq!(
            (SIGNALING_PORT, MEDIA_PORT, SERVICES_PORT),
            (4000, 4001, 4002)
        );
        for port in [SIGNALING_PORT, MEDIA_PORT, SERVICES_PORT] {
            assert_eq!(admitted_port(&begin(port)), Some(port));
        }
        // Every other port destroys the circuit: one more served port would be
        // one more way to probe, and an old peer's port must stay refused.
        // Port 0 cannot be built since Arti 0.49 (its decoder refuses it:
        // `a_begin_for_port_0_does_not_decode`).
        for port in 1..=u16::MAX {
            assert_eq!(
                admitted_port(&begin(port)).is_some(),
                (4000..=4002).contains(&port),
                "port {port}"
            );
        }
        // Not BEGIN: refused whatever it names.
        let dir = IncomingStreamRequest::BeginDir(tor_cell::relaycell::msg::BeginDir::default());
        assert_eq!(admitted_port(&dir), None);
        let resolve =
            IncomingStreamRequest::Resolve(tor_cell::relaycell::msg::Resolve::new("tornect.onion"));
        assert_eq!(admitted_port(&resolve), None);
    }

    /// A `BEGIN` for port 0 is refused by Arti's decoder, which is what
    /// destroys its circuit before [`admitted_port`] sees it (its doc). This
    /// decodes the relay cell the way the circuit reactor does
    /// (`UnparsedRelayMsg::decode::<Begin>`), so an Arti update that starts
    /// to accept port 0 fails here instead of reaching `admitted_port`.
    #[test]
    fn a_begin_for_port_0_does_not_decode() {
        use tor_cell::chancell::BoxedCellBody;
        use tor_cell::relaycell::msg::Begin;
        use tor_cell::relaycell::{RelayCellFormat, UnparsedRelayMsg};

        // A V0 relay cell body: command, "recognized", stream ID, digest,
        // length, then the message (`tor-cell-0.49.0/src/relaycell.rs` 832–846).
        // An onion-service BEGIN names an empty address: ":<port>\0".
        fn begin_cell(target: &[u8]) -> BoxedCellBody {
            const BEGIN: u8 = 1;
            let mut body: BoxedCellBody = Box::new([0; 509]);
            body[0] = BEGIN;
            body[3..5].copy_from_slice(&1_u16.to_be_bytes());
            let len = u16::try_from(target.len()).unwrap();
            body[9..11].copy_from_slice(&len.to_be_bytes());
            body[11..11 + target.len()].copy_from_slice(target);
            body
        }
        let decode = |target: &[u8]| {
            UnparsedRelayMsg::from_singleton_body(RelayCellFormat::V0, begin_cell(target))
                .unwrap()
                .decode::<Begin>()
        };

        // The same cell for a served port decodes, so the refusal below is
        // the port's and not the layout's.
        let served = decode(b":4000\0").expect("a BEGIN for port 4000 decodes");
        assert_eq!(served.into_msg().port().get(), SIGNALING_PORT);
        for zero in [&b":0\0"[..], b":00\0", b":00000\0"] {
            assert!(
                decode(zero).is_err(),
                "Arti decoded a BEGIN for port 0 ({:?}): admitted_port's doc and \
                 the port-0 handling no longer hold",
                String::from_utf8_lossy(zero)
            );
        }
    }

    #[tokio::test]
    async fn a_sessions_three_streams_keep_the_circuit_and_a_fourth_port_ends_it() {
        // The decision the circuit loop takes, over one circuit's requests:
        // signaling, media and services are handled; a BEGIN on 4003 then
        // destroys the circuit, and nothing after it is looked at.
        let (_live_tx, live_rx) = watch::channel(0usize);
        let (tx, rx) = unbounded::<Fake>();
        for port in [
            SIGNALING_PORT,
            MEDIA_PORT,
            SERVICES_PORT,
            4003,
            SIGNALING_PORT,
        ] {
            tx.unbounded_send(Fake::begin(port)).unwrap();
        }
        let seen = Mutex::new(Vec::new());
        let end = tokio::time::timeout(
            PATIENCE,
            drive_circuit(
                rx,
                Duration::from_secs(3600),
                live_rx,
                BeginBudget::FULL,
                |_, port| {
                    seen.lock().unwrap().push(port);
                    async { StreamOutcome::Accepted }
                },
            ),
        )
        .await
        .unwrap();
        assert_eq!(end, CircuitEnd::Rejected);
        assert_eq!(*seen.lock().unwrap(), [4000, 4001, 4002]);
        drop(tx);
    }

    #[tokio::test]
    async fn closed_request_stream_ends_the_circuit() {
        let (_live_tx, live_rx) = watch::channel(0usize);
        let end = drive_circuit(
            stream::empty::<Fake>(),
            Duration::from_secs(3600),
            live_rx,
            BeginBudget::FULL,
            |_, _| async { StreamOutcome::Accepted },
        )
        .await;
        assert_eq!(end, CircuitEnd::Closed);
    }

    /// Counts drops, standing in for a circuit task's request stream.
    struct DropCounter(Arc<AtomicUsize>);

    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    async fn wait_until(counter: &AtomicUsize, expected: usize) {
        tokio::time::timeout(PATIENCE, async {
            while counter.load(Ordering::SeqCst) < expected {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "expected {expected}, got {}",
                counter.load(Ordering::SeqCst)
            )
        });
    }

    fn limits(max_handshakes: usize, max_live_circuits: usize) -> RendezvousLimits {
        RendezvousLimits {
            max_handshakes,
            max_live_circuits,
            circuit_idle_timeout: SHORT,
        }
    }

    #[tokio::test]
    async fn aborting_the_accept_loop_aborts_every_circuit_task() {
        // What `OnionListener::drop` relies on: the accept task owns the circuit tasks.
        let started = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = unbounded::<()>();
        let supervisor = tokio::spawn({
            let started = Arc::clone(&started);
            let dropped = Arc::clone(&dropped);
            async move {
                let slots = Slots::new(&limits(3, 3));
                supervise(rx, Admission::Drop, &slots, move |(), slot| {
                    let started = Arc::clone(&started);
                    let owned = DropCounter(Arc::clone(&dropped));
                    async move {
                        let _owned = owned;
                        let _slot = slot;
                        started.fetch_add(1, Ordering::SeqCst);
                        // A circuit whose peer never hangs up.
                        futures::future::pending::<()>().await;
                    }
                })
                .await;
            }
        });
        for _ in 0..3 {
            tx.unbounded_send(()).unwrap();
        }
        wait_until(&started, 3).await;
        assert_eq!(dropped.load(Ordering::SeqCst), 0);

        supervisor.abort();
        assert!(supervisor.await.unwrap_err().is_cancelled());
        wait_until(&dropped, 3).await;
        // `tx` outlived the supervisor: the children ended because of the abort,
        // not because the request stream closed.
        drop(tx);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_drain_lets_queued_goodbyes_out_and_is_bounded() {
        // What `OnionListener::shutdown` does before the drop aborts the
        // accept loop: `drain` over the circuit tasks `counted` in `open`.
        // Each stand-in circuit sends what its host stream queued (a `BYE`)
        // after `send_after`, as a reactor waiting for a `SENDME` does, and
        // its peer never closes the circuit (the idle deadline is 30 s).
        let (open_tx, open) = watch::channel(0usize);
        let open_tx = Arc::new(open_tx);
        let sent = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = unbounded::<Duration>();
        let supervisor = tokio::spawn({
            let open_tx = Arc::clone(&open_tx);
            let sent = Arc::clone(&sent);
            async move {
                let slots = Slots::new(&limits(4, 4));
                supervise(
                    rx,
                    Admission::Backpressure,
                    &slots,
                    move |send_after, slot| {
                        let sent = Arc::clone(&sent);
                        counted(&open_tx, async move {
                            let _slot = slot;
                            tokio::time::sleep(send_after).await;
                            sent.fetch_add(1, Ordering::SeqCst);
                            futures::future::pending::<()>().await;
                        })
                    },
                )
                .await;
            }
        });

        // No circuit: nothing to wait for, even though the backpressure loop
        // holds a slot while it waits for the next request.
        let started = tokio::time::Instant::now();
        drain(open.clone(), SHUTDOWN_DRAIN).await;
        assert_eq!(started.elapsed(), Duration::ZERO);

        // Two circuits, one goodbye due within the bound and one after it.
        tx.unbounded_send(SHUTDOWN_DRAIN / 5).unwrap();
        tx.unbounded_send(SHUTDOWN_DRAIN * 4).unwrap();
        wait_until_open(&open, 2).await;
        let started = tokio::time::Instant::now();
        drain(open.clone(), SHUTDOWN_DRAIN).await;
        // Bounded: the circuits are still open, and the wait ended anyway.
        assert_eq!(started.elapsed(), SHUTDOWN_DRAIN);
        assert_eq!(*open.borrow(), 2);
        assert_eq!(
            sent.load(Ordering::SeqCst),
            1,
            "the goodbye due in time went out"
        );

        // The drop aborts both; the counter follows.
        supervisor.abort();
        assert!(supervisor.await.unwrap_err().is_cancelled());
        wait_until_open(&open, 0).await;
        assert_eq!(sent.load(Ordering::SeqCst), 1);
        drop(tx);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_drain_ends_once_every_circuit_has_closed() {
        let (open_tx, open) = watch::channel(0usize);
        let open_tx = Arc::new(open_tx);
        // A circuit its peer closes after a fifth of the bound.
        let circuit = tokio::spawn(counted(&open_tx, async {
            tokio::time::sleep(SHUTDOWN_DRAIN / 5).await;
        }));
        assert_eq!(*open.borrow(), 1);
        let started = tokio::time::Instant::now();
        drain(open.clone(), SHUTDOWN_DRAIN).await;
        assert_eq!(started.elapsed(), SHUTDOWN_DRAIN / 5);
        assert_eq!(*open.borrow(), 0);
        circuit.await.unwrap();
    }

    async fn wait_until_open(open: &watch::Receiver<usize>, expected: usize) {
        let mut open = open.clone();
        tokio::time::timeout(PATIENCE, open.wait_for(|n| *n == expected))
            .await
            .expect("the circuit tasks must reach the expected count")
            .unwrap();
    }

    /// Counts how often it is polled, standing in for Arti's rendezvous request
    /// stream: a poll is what takes a request out of Arti's effort-ordered queue.
    struct Polled<S> {
        inner: S,
        polls: Arc<AtomicUsize>,
    }

    impl<S: Stream + Unpin> Stream for Polled<S> {
        type Item = S::Item;

        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<S::Item>> {
            self.polls.fetch_add(1, Ordering::SeqCst);
            Pin::new(&mut self.inner).poll_next(cx)
        }
    }

    /// A supervisor over a one-slot budget whose circuit tasks hold their slot
    /// (and their request) until `release` is notified, once per task.
    struct Harness {
        polls: Arc<AtomicUsize>,
        started: Arc<AtomicUsize>,
        dropped: Arc<AtomicUsize>,
        release: Arc<Notify>,
        tx: futures::channel::mpsc::UnboundedSender<DropCounter>,
        supervisor: JoinHandle<()>,
    }

    impl Harness {
        fn start(admission: Admission) -> Self {
            let polls = Arc::new(AtomicUsize::new(0));
            let started = Arc::new(AtomicUsize::new(0));
            let dropped = Arc::new(AtomicUsize::new(0));
            let release = Arc::new(Notify::new());
            let (tx, rx) = unbounded::<DropCounter>();
            let supervisor = tokio::spawn({
                let polls = Arc::clone(&polls);
                let started = Arc::clone(&started);
                let release = Arc::clone(&release);
                async move {
                    let slots = Slots::new(&limits(1, 1));
                    let requests = Polled { inner: rx, polls };
                    supervise(requests, admission, &slots, move |request, slot| {
                        let started = Arc::clone(&started);
                        let release = Arc::clone(&release);
                        async move {
                            let _request = request;
                            let _slot = slot;
                            started.fetch_add(1, Ordering::SeqCst);
                            release.notified().await;
                        }
                    })
                    .await;
                }
            });
            Self {
                polls,
                started,
                dropped,
                release,
                tx,
                supervisor,
            }
        }

        fn request(&self) {
            self.tx
                .unbounded_send(DropCounter(Arc::clone(&self.dropped)))
                .unwrap();
        }

        fn polls(&self) -> usize {
            self.polls.load(Ordering::SeqCst)
        }

        async fn finish(self) {
            drop(self.tx);
            tokio::time::timeout(PATIENCE, self.supervisor)
                .await
                .expect("supervisor must end once the request stream closes")
                .unwrap();
        }
    }

    #[tokio::test]
    async fn backpressure_does_not_poll_the_request_stream_while_the_budget_is_full() {
        let h = Harness::start(Admission::Backpressure);
        h.request();
        wait_until(&h.started, 1).await;
        let polls_with_slot_taken = h.polls();

        // The one slot is taken: the second request must stay in the stream —
        // for Arti, in its effort-ordered queue — not be pulled and dropped.
        h.request();
        tokio::time::sleep(SHORT * 4).await;
        assert_eq!(h.started.load(Ordering::SeqCst), 1);
        assert_eq!(h.dropped.load(Ordering::SeqCst), 0);
        assert_eq!(
            h.polls(),
            polls_with_slot_taken,
            "the request stream was polled while the budget was full"
        );

        // The first circuit ends: its slot goes to the waiting request.
        h.release.notify_one();
        wait_until(&h.started, 2).await;
        assert!(h.polls() > polls_with_slot_taken);
        h.release.notify_one();
        h.finish().await;
    }

    #[tokio::test]
    async fn drop_policy_takes_every_request_and_drops_the_overflow() {
        let h = Harness::start(Admission::Drop);
        h.request();
        wait_until(&h.started, 1).await;

        // The one slot is taken: the second request is pulled out of the
        // stream at once and dropped (rejected), so nothing queues up in Arti's
        // unbounded PoW-off FIFO.
        h.request();
        wait_until(&h.dropped, 1).await;
        assert_eq!(h.started.load(Ordering::SeqCst), 1);

        // Nothing was deferred: freeing the slot starts no second task...
        h.release.notify_one();
        wait_until(&h.dropped, 2).await;
        tokio::time::sleep(SHORT * 4).await;
        assert_eq!(h.started.load(Ordering::SeqCst), 1);
        // ...but a request arriving with the slot free is served.
        h.request();
        wait_until(&h.started, 2).await;
        h.release.notify_one();
        h.finish().await;
    }

    /// The security review of 2026-12-06, finding C: a kind of per-request
    /// line is written once per [`WARN_EVERY`] at most, the first at once,
    /// and the next one written says how many were left out since.
    #[test]
    fn a_throttle_writes_once_per_interval_with_the_count_left_out() {
        let throttle = Throttle::new();
        let t0 = tokio::time::Instant::now();
        assert_eq!(throttle.admit(t0), Some(0));
        for s in 1..60 {
            assert_eq!(throttle.admit(t0 + Duration::from_secs(s)), None, "{s}");
        }
        assert_eq!(throttle.left_out(), 59);
        assert_eq!(throttle.admit(t0 + WARN_EVERY), Some(59));
        assert_eq!(throttle.admit(t0 + WARN_EVERY), None);
        assert_eq!(throttle.admit(t0 + WARN_EVERY * 3), Some(1));
        // Another kind keeps its own interval.
        let other = Throttle::new();
        assert_eq!(other.admit(t0 + WARN_EVERY * 3), Some(0));
    }

    /// Finding C: without proof-of-work every request that finds no slot is
    /// dropped, one warning each before; a flood of them is now counted by
    /// its kind's throttle, at most one line per [`WARN_EVERY`] reaching the
    /// log.
    #[tokio::test]
    async fn a_flood_of_dropped_requests_is_counted_not_written_each() {
        let h = Harness::start(Admission::Drop);
        h.request();
        wait_until(&h.started, 1).await;
        for _ in 0..20 {
            h.request();
        }
        wait_until(&h.dropped, 20).await;
        // The first of the flood may be written (when the last line of the
        // kind is older than `WARN_EVERY`); every one after it within that
        // interval is counted, whatever other tests drop meanwhile.
        assert!(
            REQUEST_DROPPED.left_out() >= 19,
            "{} left out",
            REQUEST_DROPPED.left_out()
        );
        h.release.notify_one();
        h.finish().await;
    }

    /// After `n` lines of `kind` within its interval, at least `n - 1` were
    /// counted, not written: the first may be written (when the kind's last
    /// line is older than [`WARN_EVERY`]), and other tests' lines of the kind
    /// only add to the count. A site that wrote each line would count none.
    fn assert_counted(kind: &Throttle, n: u64, what: &str) {
        let left_out = kind.left_out();
        assert!(left_out >= n - 1, "{what}: {left_out} of {n} left out");
    }

    /// The host's handler answering one stand-in `BEGIN` on the media port
    /// (no guard on the idle clock) as `answer` says, `incoming` its accept
    /// queue.
    async fn answer_one(answer: Answer, incoming: &mpsc::Sender<Served>) -> StreamOutcome {
        let (live, _) = watch::channel(0usize);
        let request = Fake {
            port: MEDIA_PORT,
            answer,
        };
        handle_stream_request(request, MEDIA_PORT, incoming, &Arc::new(live), served).await
    }

    /// Finding C's review, the throttle of `rendezvous budget full`: a
    /// rendezvous circuit that ends while the budget is full, and the next
    /// request that takes its slot, are written once per [`WARN_EVERY`].
    #[tokio::test]
    async fn a_budget_full_again_and_again_is_counted_not_written_each_time() {
        let h = Harness::start(Admission::Backpressure);
        let n = 10;
        h.request();
        wait_until(&h.started, 1).await;
        for started in 2..=n {
            // The circuit ends, the next request takes its slot, and the
            // loop finds the budget full again.
            h.request();
            h.release.notify_one();
            wait_until(&h.started, started).await;
        }
        assert_counted(&BUDGET_FULL, n as u64, "rendezvous budget full");
        h.release.notify_one();
        h.finish().await;
    }

    /// Finding C's review, `rendezvous failed`.
    #[tokio::test]
    async fn failed_rendezvous_are_counted_not_written_each() {
        let n = 20;
        for _ in 0..n {
            let failed = async { Err::<(), _>("the stand-in's rendezvous failed") };
            assert_eq!(complete_rendezvous(failed).await, None);
        }
        assert_counted(&RENDEZVOUS_FAILED, n, "rendezvous failed");
    }

    /// Finding C's review, `rendezvous handshake timed out`.
    #[tokio::test(start_paused = true)]
    async fn rendezvous_that_time_out_are_counted_not_written_each() {
        let n = 5;
        for _ in 0..n {
            let hangs = std::future::pending::<Result<(), &str>>();
            assert_eq!(complete_rendezvous(hangs).await, None);
        }
        assert_counted(&RENDEZVOUS_TIMED_OUT, n, "rendezvous handshake timed out");
    }

    /// Finding C's review, `refusing stream with END(DONE)`: a full accept
    /// queue refuses every `BEGIN`.
    #[tokio::test]
    async fn streams_refused_on_a_full_queue_are_counted_not_written_each() {
        let (incoming, queue) = mpsc::channel(1);
        incoming.try_send(served((), None, MEDIA_PORT)).unwrap();
        let n = 20;
        for _ in 0..n {
            assert_eq!(
                answer_one(Answer::Connect, &incoming).await,
                StreamOutcome::Failed
            );
        }
        assert_counted(&STREAM_REFUSED, n, "refusing stream with END(DONE)");
        drop(queue);
    }

    /// Finding C's review, `refusing stream timed out`: the listener is
    /// gone, and answering `END(DONE)` never ends.
    #[tokio::test(start_paused = true)]
    async fn refusals_that_time_out_are_counted_not_written_each() {
        let (incoming, queue) = mpsc::channel::<Served>(1);
        drop(queue);
        let n = 5;
        for _ in 0..n {
            assert_eq!(
                answer_one(Answer::Hang, &incoming).await,
                StreamOutcome::Failed
            );
        }
        assert_counted(&REFUSING_TIMED_OUT, n, "refusing stream timed out");
    }

    /// Finding C's review, `accept queue filled up meanwhile`: the queue has
    /// room when the `BEGIN` is looked at and none once it is accepted.
    #[tokio::test(start_paused = true)]
    async fn streams_the_queue_filled_up_under_are_counted_not_written_each() {
        let (incoming, mut queue) = mpsc::channel(1);
        let n = 10;
        for _ in 0..n {
            let accepting = tokio::spawn({
                let incoming = incoming.clone();
                async move { answer_one(Answer::After(SHORT), &incoming).await }
            });
            // It looks at the queue and starts accepting; the queue fills.
            tokio::task::yield_now().await;
            incoming.try_send(served((), None, MEDIA_PORT)).unwrap();
            assert_eq!(accepting.await.unwrap(), StreamOutcome::Failed);
            queue.recv().await.unwrap();
        }
        assert_counted(&QUEUE_FILLED, n, "accept queue filled up meanwhile");
    }

    /// Finding C's review, `accepting stream failed`.
    #[tokio::test]
    async fn streams_whose_accept_fails_are_counted_not_written_each() {
        let (incoming, _queue) = mpsc::channel(1);
        let n = 20;
        for _ in 0..n {
            assert_eq!(
                answer_one(Answer::Fail, &incoming).await,
                StreamOutcome::Failed
            );
        }
        assert_counted(&ACCEPT_FAILED, n, "accepting stream failed");
    }

    /// Finding C's review, `accepting stream timed out`.
    #[tokio::test(start_paused = true)]
    async fn streams_whose_accept_times_out_are_counted_not_written_each() {
        let (incoming, _queue) = mpsc::channel(1);
        let n = 5;
        for _ in 0..n {
            assert_eq!(
                answer_one(Answer::Hang, &incoming).await,
                StreamOutcome::Failed
            );
        }
        assert_counted(&ACCEPT_TIMED_OUT, n, "accepting stream timed out");
    }

    /// Finding C's review: the nine kinds of per-request line, every one
    /// firing all day, stay well under half of what Tornect's own warnings
    /// may write past a day's log cap (the reserve less its errors' part),
    /// so that a flood leaves the warnings that matter their room. A line
    /// is at most 256 bytes: the longest, `rendezvous budget full` with
    /// `budget` and the widest `left_out`, is 221 with its timestamp, level
    /// and target; the errors in two of them are Arti's fixed texts.
    #[test]
    fn the_nine_kinds_firing_all_day_take_under_a_quarter_of_the_warnings_reserve() {
        use tornect_core::telemetry::{LOG_FILE_ERROR_RESERVE, LOG_FILE_RESERVE};
        const LINE: u64 = 256;
        let kinds = [
            &BUDGET_FULL,
            &REQUEST_DROPPED,
            &RENDEZVOUS_FAILED,
            &RENDEZVOUS_TIMED_OUT,
            &STREAM_REFUSED,
            &REFUSING_TIMED_OUT,
            &QUEUE_FILLED,
            &ACCEPT_FAILED,
            &ACCEPT_TIMED_OUT,
        ];
        // The first line of a kind at once, then one per interval.
        let per_kind = 24 * 3600 / WARN_EVERY.as_secs() + 1;
        let day = kinds.len() as u64 * per_kind * LINE;
        let warnings = LOG_FILE_RESERVE - LOG_FILE_ERROR_RESERVE;
        assert!(
            day * 4 <= warnings,
            "{day} bytes a day, more than a quarter of {warnings}"
        );
    }

    #[test]
    fn admission_follows_the_pow_setting_and_defaults_match_the_constants() {
        assert_eq!(Admission::for_pow(true), Admission::Backpressure);
        assert_eq!(Admission::for_pow(false), Admission::Drop);
        assert_eq!(
            RendezvousLimits::default(),
            RendezvousLimits {
                max_handshakes: MAX_CONCURRENT_HANDSHAKES,
                max_live_circuits: MAX_LIVE_CIRCUITS,
                circuit_idle_timeout: CIRCUIT_IDLE_TIMEOUT,
            }
        );
        let slots = Slots::new(&limits(1, 1));
        let held = slots.try_reserve().unwrap();
        assert_eq!(slots.try_reserve().err(), Some("live rendezvous circuits"));
        drop(held);
        assert!(slots.try_reserve().is_ok());
    }
}
