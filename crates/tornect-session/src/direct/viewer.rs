//! The viewer's half of a session's direct path (the direct design §4,
//! §8.5): [`ViewerDirect::choose_path`], run once per session right after
//! its `SESSION_ACCEPT`, and what it hands back ([`PathChoice`],
//! [`DirectMedia`]).
//!
//! The rules it keeps, each pinned by a test in `tests/direct_path.rs`:
//!
//! - the decision comes from the accept alone ([`decide`](super::decide::decide)): no media, an
//!   old host, this same device and every `tor_only` cell send their
//!   `TOR_FALLBACK` with no call to the network at all, and a `lan_only`
//!   session that can have no same-site path ends with nothing revealed;
//! - the path phase ends with exactly one of: a direct stream for the
//!   caller's `Bind`, this side's `TOR_FALLBACK{reason}` (its link closed
//!   first), or the session's end;
//! - `punch_timeout` from the accept caps every wait of an attempt up to
//!   an open stream (the host's frames, the link's news, `open_stream`),
//!   and it is checked before each wait, so host frames already buffered
//!   cannot postpone it; the reason then says what was heard by then
//!   ([`FallbackWhy`]). The link's start before it is raced against the
//!   caller's `interrupted` only; its interface read is bounded on its own
//!   (`tornect_net::local::IFACE_READ_TIMEOUT`, 1 s, on the real network).
//!   The cap does not bound the Tor writes on the way (this side's
//!   `CANDIDATES` and `CANDIDATES_DONE`, an owed `PONG`, the
//!   `TOR_FALLBACK`): those are bounded only by the caller's `interrupted`
//!   (the design's §4 write rule (a)), and the link's close before the
//!   `TOR_FALLBACK` by [`CLOSE_WAIT`]. A host that stops reading its Tor
//!   stream therefore holds the call past the cap until the caller stops
//!   it, and the fallback can leave up to [`CLOSE_WAIT`] after the cap;
//! - the link is shut before the `TOR_FALLBACK` is written, so no QUIC
//!   connection can complete after the host has read it
//!   ([`ViewerDirectStats::links_open`] is 0 by then);
//! - at most [`MAX_PATH_CANDIDATES`] `CANDIDATES` and one `CANDIDATES_DONE`
//!   are taken from the host, and a frame whose scope is above this side's
//!   is dropped; both are counted, never answered;
//! - every `select!` races only cancel-safe futures, the only writes are
//!   raced against the caller's `interrupted`, and a host `PING` is
//!   answered on the way ([`ClientSession::flush_owed`]): `interrupted`
//!   always ends the call within one poll.
//!
//! [`CLOSE_WAIT`]: tornect_net::link::CLOSE_WAIT

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Instant;
use tornect_core::DeviceIdentity;
use tornect_net::{
    CandidateKind, DirectFail, DirectLink, DirectParams, Established, LinkNews, LinkStats,
    LocalBatch, NetEnv, QuicStream, Route, Scope, TornectRole, VpnCause,
};
use tornect_signal::HandshakeError;
use tornect_signal::consent::SessionToken;
use tornect_signal::fsm::client::{ClientSession, SessionEvent};
use tornect_signal::fsm::host::MAX_PATH_CANDIDATES;
use tornect_signal::messages::{bye, fallback, feats};
use zeroize::Zeroizing;

use super::decide::{Decision, FallbackWhy, Mine, PathEnd, TorWhy, decide_with};
use super::{
    AfterBind, DirectSettings, INTERNET_DIRECT, MEDIA_PRIORITY, SERVICES_PRIORITY,
    after_bind_close, from_wire, log_given_up, path_counts, to_wire,
};
use crate::services::ServicesBinding;
use crate::{Binding, MediaViewer, ViewerError};

/// The viewer's half of the direct path (the direct design §8.5), shared by
/// every session the viewer opens: [`ViewerDirect::choose_path`] runs one
/// session's path phase. Clones share the counters.
#[derive(Clone)]
pub struct ViewerDirect {
    identity: Arc<DeviceIdentity>,
    settings: DirectSettings,
    env: Arc<dyn NetEnv>,
    counters: Arc<Counters>,
    /// The timing of the latest attempt that gave up.
    last: Arc<Mutex<Option<PunchTiming>>>,
    /// Internet scope may be tried: [`INTERNET_DIRECT`], or a test's
    /// choice ([`ViewerDirect::with_internet`]).
    internet: bool,
}

/// The least time a punch needs after the host's candidates came: probe
/// rounds (each address retried after 500 ms) and the QUIC handshake.
/// Candidates that came later than this before the punch window's end could
/// not be tried in it ([`PunchTiming::late_candidates`]).
pub const LATE_MARGIN: Duration = Duration::from_millis(1500);

/// When the host's candidates came in a direct attempt that gave up
/// (finding premortem-e2e-10): durations and flags only. The viewer's
/// give-up line carries it, so that a fallback caused by a slow Tor circuit
/// reads as such and not as a NAT outcome.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PunchTiming {
    /// From this side's first `CANDIDATES` written to the host's first
    /// `CANDIDATES` taken: one Tor round trip and the host's start.
    pub tor_trip_ms: Option<u64>,
    /// From the accept to the host's first `CANDIDATES` taken.
    pub host_candidates_ms: Option<u64>,
    /// A server-reflexive candidate came among the host's.
    pub srflx_in: bool,
    /// The attempt ran out its punch window without a path while the
    /// host's server-reflexive candidate (or, without one, its first
    /// candidates) came within `LATE_MARGIN` (1.5 s) of the window's end: too
    /// late to be tried in it.
    pub late_candidates: bool,
}

/// The direct viewer's counters: counts only, never an address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ViewerDirectStats {
    /// Links started (one per session at most).
    pub links_started: u64,
    /// Links of path phases still running: started, and neither shut yet
    /// (closed, or dropped, which shuts the endpoint) nor handed over with
    /// an open media stream ([`PathChoice::Direct`]). The count drops only
    /// after the link is shut.
    pub links_open: u64,
    /// Sessions whose link could not start (no address, no socket).
    pub start_failed: u64,
    /// The host's path frames dropped: `CANDIDATES` beyond
    /// [`MAX_PATH_CANDIDATES`], a second `CANDIDATES_DONE`, and a session
    /// event this build does not know (a future [`SessionEvent`] variant).
    /// An envelope kind with no place after the accept is not dropped: it
    /// is a fault, answered `ERROR` ([`PathChoice::Broken`]).
    pub frames_dropped: u64,
    /// The host's `CANDIDATES` frames dropped because their scope is above
    /// this side's (the direct design §4).
    pub frames_out_of_scope: u64,
}

#[derive(Default)]
struct Counters {
    links_started: AtomicU64,
    links_open: AtomicU64,
    start_failed: AtomicU64,
    frames_dropped: AtomicU64,
    frames_out_of_scope: AtomicU64,
}

impl Counters {
    fn count(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// The session's link while its path phase holds it, counted in
/// [`ViewerDirectStats::links_open`]. The fields drop in order: the link
/// first (a drop shuts it when nothing else holds it), then the count.
struct Live {
    link: DirectLink,
    _open: OpenCount,
}

/// One in [`ViewerDirectStats::links_open`], given back on drop.
struct OpenCount(Arc<Counters>);

impl Drop for OpenCount {
    fn drop(&mut self) {
        self.0.links_open.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Live {
    fn new(link: DirectLink, counters: &Arc<Counters>) -> Self {
        Counters::count(&counters.links_started);
        Counters::count(&counters.links_open);
        Self {
            link,
            _open: OpenCount(Arc::clone(counters)),
        }
    }

    /// [`DirectLink::close`]: shut at once, then at most [`CLOSE_WAIT`]
    /// for the endpoint to drain; the count drops after both. Dropped
    /// early (the caller's stop), it has shut the link already, or its
    /// drop does.
    ///
    /// [`CLOSE_WAIT`]: tornect_net::link::CLOSE_WAIT
    async fn close(self) {
        let Self { link, _open: open } = self;
        link.close().await;
        drop(open);
    }
}

/// How a session's path phase ended ([`ViewerDirect::choose_path`]).
#[derive(Debug)]
pub enum PathChoice {
    /// The direct stream is open: the caller writes the `Bind` on it
    /// ([`DirectMedia::bind`]), the commit point (decision M1-79).
    Direct(Box<DirectMedia>),
    /// `TOR_FALLBACK` was sent: the caller binds the onion media stream.
    Tor {
        /// Why.
        why: TorWhy,
        /// From the accept to the fallback (the CLI's `PATH` line).
        elapsed: Duration,
        /// Why this side was in VPN mode, when its link ran in it (the
        /// CLI's `ROUTE` line says so, finding net-direct-4).
        vpn: Option<VpnCause>,
    },
    /// The session carries no media; `TOR_FALLBACK{NO_MEDIA}` was sent.
    NoMedia,
    /// The session must end: the caller sends `BYE{code}`. Only
    /// `NO_LAN_PATH` for now: a `lan_only` session with no same-site path
    /// (decision M1-85).
    End(u16),
    /// The host ended the session (`BYE` or `ERROR`) during the path phase.
    HostEnded(SessionEvent),
    /// The session's Tor stream broke, or the host broke the protocol (an
    /// `ERROR` was sent as far as it could be).
    Broken(HandshakeError),
    /// The caller's `interrupted` fired. Nothing more was written; the
    /// link, if any, is shut.
    Interrupted,
}

impl PathChoice {
    /// How the session's media path ended, for the window and the CLI;
    /// `None` when the session itself ended.
    #[must_use]
    pub fn path_end(&self) -> Option<PathEnd> {
        match self {
            Self::Direct(media) => Some(PathEnd::Direct(media.route)),
            Self::Tor { why, .. } => Some(PathEnd::Tor(*why)),
            Self::NoMedia => Some(PathEnd::NoMedia),
            Self::End(bye::NO_LAN_PATH) => Some(PathEnd::LanRefused),
            Self::End(_) | Self::HostEnded(_) | Self::Broken(_) | Self::Interrupted => None,
        }
    }
}

/// A session's open direct media stream, ready for the `Bind` (the direct
/// design §8.5 `DirectMedia`); a successful [`Self::bind`] also hands over
/// what opens the services stream beside it ([`DirectBound::services`]).
pub struct DirectMedia {
    /// The media stream, opened at priority 1. The host sees it once the
    /// `Bind` is written.
    pub stream: QuicStream,
    /// The direct binding: its `Bind` MAC and the `BindProof` it expects
    /// cover this connection's exporter output.
    pub binding: Binding,
    /// The path's route label.
    pub route: Route,
    /// The kind of the host candidate the connection runs to (the CLI's
    /// `PATH` line).
    pub winner: CandidateKind,
    /// From the accept to the open stream.
    pub elapsed: Duration,
    /// The connection: [`after_bind_close`] reads it when the bind fails,
    /// and [`Self::bind`] then shuts it.
    pub link: Established,
    /// The direct services binding, when the host's `HELLO_ACK` offers
    /// services (`svc1`).
    services: Option<ServicesBinding>,
}

impl fmt::Debug for DirectMedia {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectMedia")
            .field("binding", &self.binding)
            .field("route", &self.route)
            .field("winner", &self.winner)
            .field("elapsed", &self.elapsed)
            .finish_non_exhaustive()
    }
}

/// A direct `Bind` that failed ([`DirectMedia::bind`]), and what the viewer
/// does next ([`after_bind_close`]).
#[derive(Debug, thiserror::Error)]
#[error("{error}")]
pub struct DirectBindFailed {
    /// Why the bind failed.
    pub error: ViewerError,
    /// [`AfterBind::Fallback`]: send `TOR_FALLBACK{QUIC}` and bind the onion
    /// media stream; [`AfterBind::End`]: the session's media ends.
    pub after: AfterBind,
}

/// A direct media stream past its `Bind` ([`DirectMedia::bind`]), and what
/// opens the session's services stream beside it.
#[derive(Debug)]
pub struct DirectBound {
    /// The bound media stream.
    pub media: MediaViewer<QuicStream>,
    /// What opens the session's services stream on this connection (the
    /// direct design §6.7); `None` when the host offers no services
    /// (`svc1`). The onion services port is never used while the media is
    /// direct. It comes with the bound media only: nothing outside the
    /// path phase holds the connection while a failed bind may still fall
    /// back (§4).
    pub services: Option<DirectServices>,
}

impl DirectMedia {
    /// Write the `Bind` and wait up to `wait` for the host's `BindProof`
    /// and `BindOk` ([`MediaViewer::bind`]; the caller's bind wait, never
    /// the punch window). On failure the link is shut, whoever else still
    /// holds it, before [`DirectBindFailed`] is returned: the caller may
    /// then write `TOR_FALLBACK` (the direct design §4), and
    /// [`DirectBindFailed::after`] says whether the session may still use
    /// the onion path (decision M1-79's one exception).
    ///
    /// # Errors
    ///
    /// [`DirectBindFailed`], as above.
    pub async fn bind(self, wait: Duration) -> Result<DirectBound, DirectBindFailed> {
        let Self {
            stream,
            binding,
            link,
            services,
            ..
        } = self;
        match MediaViewer::bind(stream, &binding, wait).await {
            Ok(media) => Ok(DirectBound {
                media,
                services: services.map(|binding| DirectServices { link, binding }),
            }),
            Err(error) => {
                // The reading first: this side's shut would otherwise be
                // the connection's close reason.
                let after = after_bind_close(&link);
                link.shut();
                Err(DirectBindFailed { error, after })
            }
        }
    }
}

/// A session's services stream on its direct connection (the direct design
/// §6.7): the connection's second bidirectional stream, at the services
/// priority, bound with the direct services MAC over this connection's
/// exporter output ([`ServicesBinding::direct`]). Its `Debug` never prints
/// the MAC.
#[derive(Clone)]
pub struct DirectServices {
    link: Established,
    binding: ServicesBinding,
}

impl DirectServices {
    /// The stream's binding, for `ServicesViewer::bind`.
    #[must_use]
    pub fn binding(&self) -> &ServicesBinding {
        &self.binding
    }

    /// Opens the stream. Call it only after the media stream's `BindOk`:
    /// the host lets the viewer open it only once the media was claimed on
    /// this connection (until then the connection allows the media stream
    /// alone, [`tornect_net::quic::HOST_STREAMS`]), so the open waits for
    /// that credit; a host that never gives it never lets it open, so the
    /// caller bounds the wait. The host sees it once the `Bind` is written.
    ///
    /// # Errors
    ///
    /// [`DirectFail::Closed`] if the connection is gone.
    pub async fn open(&self) -> Result<QuicStream, DirectFail> {
        self.link.open_stream(SERVICES_PRIORITY).await
    }
}

impl fmt::Debug for DirectServices {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectServices")
            .field("binding", &self.binding)
            .finish_non_exhaustive()
    }
}

/// One direct attempt's state, from its link's start to its end.
struct Attempt {
    accepted: Instant,
    deadline: Instant,
    scope: Scope,
    lan_only: bool,
    token: SessionToken,
    /// A path frame came from the host.
    heard_frame: bool,
    /// The host's `CANDIDATES` frames taken.
    candidates_in: usize,
    /// The host's `CANDIDATES_DONE` came.
    done_in: bool,
    /// This side's `CANDIDATES` frames written.
    candidates_out: usize,
    /// When this side's first `CANDIDATES` was written.
    first_out: Option<Instant>,
    /// When the host's first `CANDIDATES` was taken.
    host_first: Option<Instant>,
    /// When the host's first server-reflexive candidate was taken.
    srflx_at: Option<Instant>,
}

/// How a wait in the attempt's loop ended.
enum Wake {
    Stop,
    Event(Result<(), HandshakeError>),
    News(Box<LinkNews>),
    Deadline,
}

/// What one wake leaves the attempt with.
enum Step {
    /// Wait again.
    Go,
    /// The media stream is open.
    Open(Box<DirectMedia>),
    /// The session ended, broke or the caller stopped: close the link and
    /// hand this back.
    Done(PathChoice),
    /// The attempt failed: close the link, then fall back (or end, under
    /// `lan_only`).
    GiveUp(TorWhy),
    /// The host broke the protocol: shut the link, then answer `ERROR`.
    Fault(HandshakeError),
}

impl ViewerDirect {
    /// The viewer's half for this device (`identity`), the direct path's
    /// `settings` (read once per session) and the network (`env`).
    #[must_use]
    pub fn new(
        identity: Arc<DeviceIdentity>,
        settings: DirectSettings,
        env: Arc<dyn NetEnv>,
    ) -> Self {
        Self {
            identity,
            settings,
            env,
            counters: Arc::default(),
            last: Arc::default(),
            internet: INTERNET_DIRECT,
        }
    }

    /// The same viewer with internet scope on or off, whatever
    /// [`INTERNET_DIRECT`] says: the NAT matrix (the direct design §12.4)
    /// runs in internet scope and the same-site tables in same-site scope,
    /// whichever the build has.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_internet(mut self, on: bool) -> Self {
        self.internet = on;
        self
    }

    /// When the host's candidates came in this viewer's latest direct
    /// attempt that gave up ([`PunchTiming`]); `None` before one did.
    #[must_use]
    pub fn last_timing(&self) -> Option<PunchTiming> {
        *self.last.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The counters.
    #[must_use]
    pub fn stats(&self) -> ViewerDirectStats {
        let c = &self.counters;
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        ViewerDirectStats {
            links_started: get(&c.links_started),
            links_open: get(&c.links_open),
            start_failed: get(&c.start_failed),
            frames_dropped: get(&c.frames_dropped),
            frames_out_of_scope: get(&c.frames_out_of_scope),
        }
    }

    /// Run `session`'s path phase (the direct design §4, §8.5
    /// `choose_path`), called at once after the accept: that call is `T0`,
    /// from which `punch_timeout` runs.
    ///
    /// `mine` is this computer's effective policy ([`Mine::from_knob`], or
    /// `tor_only` for `--tor-only`), `media` whether the session carries
    /// media. The host's policy is the one its accept signed (verified by
    /// `connect`, which refuses an unknown code). [`decide`](super::decide::decide) picks what to
    /// do; then:
    ///
    /// - a Tor decision writes its `TOR_FALLBACK` (`TOR_FALLBACK{}` to an
    ///   old host) and touches nothing else;
    /// - a try starts the session's one link, writes this side's
    ///   `CANDIDATES` (each with the scope), and waits for the host's
    ///   frames, the link's news and the hard cap. Success is the open
    ///   media stream ([`PathChoice::Direct`]); a failure closes the link,
    ///   then writes `TOR_FALLBACK{reason}`, or, under `lan_only`, returns
    ///   [`PathChoice::End`]`(NO_LAN_PATH)` for the caller's `BYE`.
    ///
    /// `interrupted` (the caller's stop: the window closed, the panic key)
    /// is raced against every wait and every write: once it fires the call
    /// returns [`PathChoice::Interrupted`] within one poll, with the link
    /// shut and nothing more written. It is not polled after it fired.
    pub async fn choose_path<S, F>(
        &self,
        session: &mut ClientSession<S>,
        mine: Mine,
        media: bool,
        interrupted: F,
    ) -> PathChoice
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
        F: Future<Output = ()>,
    {
        let accepted = Instant::now();
        let mut stop = std::pin::pin!(interrupted);
        let own_pk = self.identity.verifying_key().to_bytes();
        let decision = decide_with(
            self.internet,
            session.transport_policy(),
            mine,
            media,
            session.host_has(feats::DIR1),
            session.host_device_pk() == own_pk,
        );
        tracing::debug!(?decision, "direct path decided");
        match decision {
            Decision::NoMedia => {
                match race(
                    &mut stop,
                    session.send_tor_fallback(Some(fallback::NO_MEDIA)),
                )
                .await
                {
                    None => PathChoice::Interrupted,
                    Some(Err(e)) => PathChoice::Broken(e),
                    Some(Ok(())) => PathChoice::NoMedia,
                }
            }
            Decision::Tor { reason, why } => {
                send_fallback(session, &mut stop, reason, why, accepted, None).await
            }
            Decision::LanRefused => PathChoice::End(bye::NO_LAN_PATH),
            Decision::Try { scope, lan_only } => {
                let deadline = accepted + self.settings.get().punch_timeout;
                let attempt = Attempt {
                    accepted,
                    deadline,
                    scope,
                    lan_only,
                    token: session.session_token().clone(),
                    heard_frame: false,
                    candidates_in: 0,
                    done_in: false,
                    candidates_out: 0,
                    first_out: None,
                    host_first: None,
                    srflx_at: None,
                };
                self.attempt(session, &mut stop, attempt).await
            }
        }
    }

    /// The `Try` decision: the link, the exchange and the hard cap.
    async fn attempt<S, F>(
        &self,
        session: &mut ClientSession<S>,
        stop: &mut Pin<&mut F>,
        mut at: Attempt,
    ) -> PathChoice
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
        F: Future<Output = ()>,
    {
        let options = self.settings.get();
        let params = DirectParams {
            me: TornectRole::Viewer,
            identity: Arc::clone(&self.identity),
            peer_pk: session.host_device_pk(),
            session_token: Zeroizing::new(*at.token.bytes()),
            direct_port: options.direct_port,
            scope: at.scope,
            gather: options.gather(TornectRole::Viewer),
        };
        let Some(started) = race(stop, DirectLink::start(params, Arc::clone(&self.env))).await
        else {
            return PathChoice::Interrupted;
        };
        let (link, offered) = match started {
            Ok(started) => started,
            Err(fail) => {
                Counters::count(&self.counters.start_failed);
                let why = match fail {
                    DirectFail::NoAddresses => TorWhy::Fallback(FallbackWhy::HereNoAddresses),
                    DirectFail::SameKey => TorWhy::SameDevice,
                    _ => TorWhy::Fallback(FallbackWhy::HereSocket),
                };
                return give_up(session, stop, None, &at, why, &self.last).await;
            }
        };
        let mut link = Live::new(link, &self.counters);
        if let Err(choice) = send_batch(session, stop, &mut at, &offered).await {
            return end(link, choice);
        }
        loop {
            // The cap is checked before every wait: the select below polls
            // the host's frames before the deadline, so frames already
            // buffered (or a write that outlasted the cap) must not keep
            // the attempt going.
            let wake = if Instant::now() >= at.deadline {
                Wake::Deadline
            } else {
                tokio::select! {
                    biased;
                    () = stop.as_mut() => Wake::Stop,
                    ready = session.event_ready() => Wake::Event(ready),
                    news = link.link.next_news() => Wake::News(Box::new(news)),
                    () = tokio::time::sleep_until(at.deadline) => Wake::Deadline,
                }
            };
            let step = match wake {
                Wake::Stop => Step::Done(PathChoice::Interrupted),
                Wake::Deadline => Step::GiveUp(TorWhy::Fallback(timeout_reason(
                    at.heard_frame,
                    &link.link.stats(),
                ))),
                Wake::Event(Err(e)) => Step::Done(PathChoice::Broken(e)),
                Wake::Event(Ok(())) => match self.host_frame(session, &link.link, &mut at) {
                    Step::Go if session.owes() => match race(stop, session.flush_owed()).await {
                        None => Step::Done(PathChoice::Interrupted),
                        Some(Err(e)) => Step::Done(PathChoice::Broken(e)),
                        Some(Ok(())) => Step::Go,
                    },
                    step => step,
                },
                Wake::News(news) => link_news(session, stop, &mut at, &link.link, *news).await,
            };
            match step {
                Step::Go => {}
                Step::Open(media) => {
                    // The stream and the connection hold the link's socket;
                    // its driver is over.
                    drop(link);
                    return PathChoice::Direct(media);
                }
                Step::Done(choice) => return end(link, choice),
                Step::GiveUp(why) => {
                    return give_up(session, stop, Some(link), &at, why, &self.last).await;
                }
                Step::Fault(e) => {
                    drop(link);
                    return match race(stop, session.fail_bounded(e)).await {
                        None => PathChoice::Interrupted,
                        Some(e) => PathChoice::Broken(e),
                    };
                }
            }
        }
    }

    /// The one frame [`ClientSession::event_ready`] announced, taken
    /// without waiting or writing ([`ClientSession::take_event`]).
    fn host_frame<S>(
        &self,
        session: &mut ClientSession<S>,
        link: &DirectLink,
        at: &mut Attempt,
    ) -> Step
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let event = match session.take_event() {
            Ok(Some(event)) => event,
            // A host `PING` (its `PONG` is owed) or no whole frame yet.
            Ok(None) => return Step::Go,
            Err(e @ HandshakeError::Violation { .. }) => return Step::Fault(e),
            Err(e) => return Step::Done(PathChoice::Broken(e)),
        };
        match event {
            SessionEvent::Candidates(frame) => {
                at.heard_frame = true;
                if at.candidates_in >= MAX_PATH_CANDIDATES {
                    Counters::count(&self.counters.frames_dropped);
                    return Step::Go;
                }
                at.candidates_in += 1;
                let (batch, scope) = from_wire(&frame);
                if scope > at.scope {
                    Counters::count(&self.counters.frames_out_of_scope);
                } else {
                    let now = Instant::now();
                    at.host_first.get_or_insert(now);
                    if batch.iter().any(|c| c.kind == CandidateKind::Srflx) {
                        at.srflx_at.get_or_insert(now);
                    }
                    link.add_remote(batch, scope);
                }
                Step::Go
            }
            SessionEvent::CandidatesDone => {
                at.heard_frame = true;
                if at.done_in {
                    Counters::count(&self.counters.frames_dropped);
                } else {
                    at.done_in = true;
                    link.remote_done();
                }
                Step::Go
            }
            SessionEvent::TorFallback(reason) => Step::GiveUp(TorWhy::from_host_reason(reason)),
            event @ (SessionEvent::Bye { .. } | SessionEvent::Error { .. }) => {
                Step::Done(PathChoice::HostEnded(event))
            }
            _ => {
                Counters::count(&self.counters.frames_dropped);
                Step::Go
            }
        }
    }
}

/// `fut`, unless `stop` fires first (`None`). `stop` is polled first.
async fn race<F, T>(stop: &mut Pin<&mut F>, fut: impl Future<Output = T>) -> Option<T>
where
    F: Future<Output = ()>,
{
    tokio::select! {
        biased;
        () = stop.as_mut() => None,
        out = fut => Some(out),
    }
}

/// The link's news: this side's next batch or the end of gathering (each
/// written to the host), or its connection, whose media stream is opened
/// before the hard cap.
async fn link_news<S, F>(
    session: &mut ClientSession<S>,
    stop: &mut Pin<&mut F>,
    at: &mut Attempt,
    link: &DirectLink,
    news: LinkNews,
) -> Step
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    F: Future<Output = ()>,
{
    match news {
        LinkNews::Local(LocalBatch::More(batch)) => {
            match send_batch(session, stop, at, &batch).await {
                Ok(()) => Step::Go,
                Err(choice) => Step::Done(choice),
            }
        }
        // Gathering is over and this side offered nothing: it had no host
        // candidate in scope (only a carrier-grade address, say) and found
        // no server-reflexive or mapped one. The host starts its link at
        // the first `CANDIDATES`, which an empty frame cannot be, so
        // nothing would ever reach it: fall back now, as a link that could
        // not start does, rather than at the punch timeout.
        LinkNews::Local(LocalBatch::Done) if at.candidates_out == 0 => {
            Step::GiveUp(TorWhy::Fallback(FallbackWhy::HereNoAddresses))
        }
        LinkNews::Local(LocalBatch::Done) => match race(stop, session.send_candidates_done()).await
        {
            None => Step::Done(PathChoice::Interrupted),
            Some(Err(e)) => Step::Done(PathChoice::Broken(e)),
            Some(Ok(())) => Step::Go,
        },
        LinkNews::Connection(Ok(established)) => {
            let opened = tokio::select! {
                biased;
                () = stop.as_mut() => return Step::Done(PathChoice::Interrupted),
                opened = established.open_stream(MEDIA_PRIORITY) => opened.ok(),
                () = tokio::time::sleep_until(at.deadline) => None,
            };
            let ekm = established.binding_secret(at.token.bytes());
            let (Some(stream), Ok(ekm)) = (opened, ekm) else {
                return Step::GiveUp(TorWhy::Fallback(FallbackWhy::Quic));
            };
            let binding = Binding::direct(&at.token, &session.th(), &ekm);
            let services = session
                .host_has(feats::SVC1)
                .then(|| ServicesBinding::direct(&at.token, &session.th(), &ekm));
            let elapsed = at.accepted.elapsed();
            // Counts only (decision M1-83): the device rows of the direct
            // design §13 read `dual_stack` and the send counters here.
            tracing::debug!(
                ms = elapsed.as_millis(),
                winner = ?established.winner(),
                route = ?established.route(),
                stats = ?established.stats(),
                "direct path open"
            );
            Step::Open(Box::new(DirectMedia {
                stream,
                binding,
                route: established.route(),
                winner: established.winner(),
                elapsed,
                link: established,
                services,
            }))
        }
        LinkNews::Connection(Err(fail)) => {
            let why = match fail {
                DirectFail::NoPath { heard } => FallbackWhy::NoPath { heard },
                DirectFail::Quic => FallbackWhy::Quic,
                _ => timeout_reason(at.heard_frame, &link.stats()),
            };
            Step::GiveUp(TorWhy::Fallback(why))
        }
    }
}

/// Writes `batch` as `CANDIDATES` frames with the attempt's scope, at most
/// [`MAX_PATH_CANDIDATES`] frames per session (the rest are not sent).
async fn send_batch<S, F>(
    session: &mut ClientSession<S>,
    stop: &mut Pin<&mut F>,
    at: &mut Attempt,
    batch: &[tornect_net::Candidate],
) -> Result<(), PathChoice>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    F: Future<Output = ()>,
{
    for frame in to_wire(batch, at.scope) {
        if at.candidates_out >= MAX_PATH_CANDIDATES {
            tracing::debug!("own candidates beyond the frame limit not sent");
            break;
        }
        match race(stop, session.send_candidates(&frame)).await {
            None => return Err(PathChoice::Interrupted),
            Some(Err(e)) => return Err(PathChoice::Broken(e)),
            Some(Ok(())) => {
                at.candidates_out += 1;
                at.first_out.get_or_insert_with(Instant::now);
            }
        }
    }
    Ok(())
}

/// Why a direct attempt ended without a connection at its hard cap (the
/// direct design §8.5 "Timeout reason"): nothing heard from the host (no
/// path frame, no probe) is [`FallbackWhy::HostSilent`]; else a QUIC
/// handshake that began is [`FallbackWhy::Quic`]; else
/// [`FallbackWhy::NoPath`].
///
/// A handshake began when this side nominated or dialled, a handshake it
/// accepted was refused by a TLS alert, a connection passed the peer
/// check, or QUIC datagrams reached it from a validated address (the
/// dialler's). An address this side validated alone is not one: the host
/// may never have validated this side (a one-sided punch across two NATs,
/// finding net-direct-1), which is a NAT outcome, not a QUIC or TLS one.
fn timeout_reason(heard_frame: bool, stats: &LinkStats) -> FallbackWhy {
    let handshake = stats.nominated
        || stats.dialled
        || stats.handshakes_refused > 0
        || stats.established
        || stats.socket.quic_received > 0;
    if !heard_frame && !stats.heard {
        FallbackWhy::HostSilent
    } else if handshake {
        FallbackWhy::Quic
    } else {
        FallbackWhy::NoPath { heard: stats.heard }
    }
}

/// What `at` says, at `now`, of when the host's candidates came, for an
/// attempt that gives up for `why` (finding premortem-e2e-10).
fn punch_timing(at: &Attempt, why: TorWhy, now: Instant) -> PunchTiming {
    let ms = |from: Instant, to: Instant| {
        u64::try_from(to.saturating_duration_since(from).as_millis()).unwrap_or(u64::MAX)
    };
    let ran_out = now >= at.deadline
        && matches!(
            why,
            TorWhy::Fallback(FallbackWhy::HostSilent | FallbackWhy::NoPath { .. })
        );
    let latest = at.srflx_at.or(at.host_first);
    PunchTiming {
        tor_trip_ms: at
            .first_out
            .zip(at.host_first)
            .map(|(out, back)| ms(out, back)),
        host_candidates_ms: at.host_first.map(|first| ms(at.accepted, first)),
        srflx_in: at.srflx_at.is_some(),
        late_candidates: ran_out && latest.is_some_and(|t| t + LATE_MARGIN > at.deadline),
    }
}

/// The attempt failed: close the link (when there is one), then
/// `TOR_FALLBACK{reason}`, or `End(NO_LAN_PATH)` under `lan_only`. The
/// order is the design's (§4 "Who does what"): no QUIC connection can
/// complete after the host has read the fallback. The attempt's timing is
/// kept in `last` ([`ViewerDirect::last_timing`]) and written in the
/// give-up line.
async fn give_up<S, F>(
    session: &mut ClientSession<S>,
    stop: &mut Pin<&mut F>,
    link: Option<Live>,
    at: &Attempt,
    why: TorWhy,
    last: &Mutex<Option<PunchTiming>>,
) -> PathChoice
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    F: Future<Output = ()>,
{
    let timing = punch_timing(at, why, Instant::now());
    *last.lock().unwrap_or_else(PoisonError::into_inner) = Some(timing);
    let mut vpn = None;
    if let Some(link) = link {
        let stats = link.link.stats();
        vpn = stats.vpn;
        tracing::debug!(?stats, reason = why.cli_name(), "direct path failed");
        log_given_up(
            "viewer",
            why.cli_name(),
            &path_counts(&stats),
            Some(&timing),
        );
        // Dropped on a stop, the close has shut the link already.
        if race(stop, link.close()).await.is_none() {
            return PathChoice::Interrupted;
        }
    } else {
        tracing::info!(
            side = "viewer",
            reason = why.cli_name(),
            "direct path given up before its link started"
        );
    }
    if at.lan_only {
        tracing::debug!(reason = why.cli_name(), "no same-site path");
        return PathChoice::End(bye::NO_LAN_PATH);
    }
    send_fallback(session, stop, why.code(), why, at.accepted, vpn).await
}

/// The session ended, broke or the caller stopped during the attempt: the
/// link is shut at once (no endpoint drain to wait for, since nothing more
/// is sent on the session), then `choice` is handed back.
fn end(link: Live, choice: PathChoice) -> PathChoice {
    drop(link);
    choice
}

/// Writes `TOR_FALLBACK{reason}`: the session's media goes over Tor.
async fn send_fallback<S, F>(
    session: &mut ClientSession<S>,
    stop: &mut Pin<&mut F>,
    reason: Option<u32>,
    why: TorWhy,
    accepted: Instant,
    vpn: Option<VpnCause>,
) -> PathChoice
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    F: Future<Output = ()>,
{
    match race(stop, session.send_tor_fallback(reason)).await {
        None => PathChoice::Interrupted,
        Some(Err(e)) => PathChoice::Broken(e),
        Some(Ok(())) => {
            let elapsed = accepted.elapsed();
            tracing::debug!(
                reason = why.cli_name(),
                code = reason.map(fallback::name),
                ms = elapsed.as_millis(),
                "media over Tor"
            );
            PathChoice::Tor { why, elapsed, vpn }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The timeout reason of the direct design §8.5: nothing heard is
    /// `host-silent`, a QUIC handshake that began `quic`, else `no-path`
    /// with whether the host's probes arrived. An address validated here
    /// with no handshake begun (a one-sided punch, finding net-direct-1) is
    /// `no-path`, not `quic` (finding net-direct-5).
    #[test]
    fn the_timeout_reason_says_what_was_heard() {
        let stats = |heard, validated| LinkStats {
            heard,
            validated,
            ..LinkStats::default()
        };
        assert_eq!(
            timeout_reason(false, &stats(false, 0)),
            FallbackWhy::HostSilent
        );
        assert_eq!(
            timeout_reason(true, &stats(false, 0)),
            FallbackWhy::NoPath { heard: false }
        );
        assert_eq!(
            timeout_reason(false, &stats(true, 0)),
            FallbackWhy::NoPath { heard: true }
        );
        assert_eq!(
            timeout_reason(true, &stats(false, 1)),
            FallbackWhy::NoPath { heard: false },
            "validated here only"
        );
        assert_eq!(
            timeout_reason(false, &stats(true, 2)),
            FallbackWhy::NoPath { heard: true },
            "validated here only"
        );
        let began: [fn(&mut LinkStats); 5] = [
            |s| s.nominated = true,
            |s| s.dialled = true,
            |s| s.handshakes_refused = 1,
            |s| s.established = true,
            |s| s.socket.quic_received = 3,
        ];
        for (k, begin) in began.into_iter().enumerate() {
            let mut s = stats(true, 1);
            begin(&mut s);
            assert_eq!(timeout_reason(true, &s), FallbackWhy::Quic, "{k}");
        }
    }

    /// Finding premortem-e2e-10: an attempt that ran out its window reads
    /// its host candidates as late when the server-reflexive one (or, with
    /// none, the first) came within `LATE_MARGIN` of the end; early ones, a
    /// QUIC failure or an attempt that ended before its window are not.
    #[test]
    fn late_candidates_are_the_ones_that_left_no_time_to_punch() {
        let t0 = Instant::now();
        let s = Duration::from_secs;
        let attempt = |first: Option<u64>, srflx: Option<u64>| Attempt {
            accepted: t0,
            deadline: t0 + s(8),
            scope: Scope::Internet,
            lan_only: false,
            token: SessionToken::new([7; 32]),
            heard_frame: first.is_some(),
            candidates_in: 0,
            done_in: false,
            candidates_out: 1,
            first_out: Some(t0 + Duration::from_millis(400)),
            host_first: first.map(|f| t0 + s(f)),
            srflx_at: srflx.map(|f| t0 + s(f)),
        };
        let no_path = TorWhy::Fallback(FallbackWhy::NoPath { heard: false });
        let at_cap = t0 + s(8);
        let early = punch_timing(&attempt(Some(1), Some(2)), no_path, at_cap);
        assert_eq!(
            early,
            PunchTiming {
                tor_trip_ms: Some(600),
                host_candidates_ms: Some(1000),
                srflx_in: true,
                late_candidates: false,
            }
        );
        let late_srflx = punch_timing(&attempt(Some(1), Some(7)), no_path, at_cap);
        assert!(late_srflx.late_candidates, "{late_srflx:?}");
        let late_first = punch_timing(&attempt(Some(7), None), no_path, at_cap);
        assert!(
            late_first.late_candidates && !late_first.srflx_in,
            "{late_first:?}"
        );
        let early_first = punch_timing(&attempt(Some(2), None), no_path, at_cap);
        assert!(!early_first.late_candidates, "no srflx: a NAT outcome");
        let silent = punch_timing(
            &attempt(None, None),
            TorWhy::Fallback(FallbackWhy::HostSilent),
            at_cap,
        );
        assert_eq!(
            silent,
            PunchTiming {
                tor_trip_ms: None,
                host_candidates_ms: None,
                srflx_in: false,
                late_candidates: false,
            }
        );
        let quic = punch_timing(
            &attempt(Some(7), Some(7)),
            TorWhy::Fallback(FallbackWhy::Quic),
            at_cap,
        );
        assert!(!quic.late_candidates);
        let before = punch_timing(&attempt(Some(7), Some(7)), no_path, t0 + s(7));
        assert!(!before.late_candidates, "the window had not run out");
    }

    /// `path_end` is the window's and the CLI's reading of a choice: the
    /// session's own end has none, `NO_LAN_PATH` is the `lan_only` end.
    #[test]
    fn a_choice_has_a_path_end_unless_the_session_ended() {
        let tor = PathChoice::Tor {
            why: TorWhy::OldHost,
            elapsed: Duration::ZERO,
            vpn: None,
        };
        assert_eq!(tor.path_end(), Some(PathEnd::Tor(TorWhy::OldHost)));
        assert_eq!(PathChoice::NoMedia.path_end(), Some(PathEnd::NoMedia));
        assert_eq!(
            PathChoice::End(bye::NO_LAN_PATH).path_end(),
            Some(PathEnd::LanRefused)
        );
        assert_eq!(PathChoice::End(bye::USER).path_end(), None);
        assert_eq!(PathChoice::Interrupted.path_end(), None);
        assert_eq!(PathChoice::Broken(HandshakeError::Closed).path_end(), None);
        let bye = SessionEvent::Bye {
            reason: bye::USER,
            detail: None,
        };
        assert_eq!(PathChoice::HostEnded(bye).path_end(), None);
    }
}
