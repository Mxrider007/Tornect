//! The RemoteDesktop portal session (`docs/research/slice.md` §4; research
//! report §3): one session that casts a monitor and takes keyboard and pointer
//! input, so one consent dialog covers both.
//!
//! The call sequence is the report's: `CreateSession`, `SelectDevices`
//! (keyboard and pointer, persistence "until revoked" with the stored restore
//! token), `SelectSources` (one monitor, the cursor embedded in the picture),
//! `Start` (the dialog), then `OpenPipeWireRemote`; before them, GNOME's lock
//! screen is asked about, since a locked GNOME shares nothing
//! (capture-input-ffi-2). Input goes through the
//! `Notify*` methods; `ConnectToEIS` is never called, because once it is, every
//! `Notify*` call fails (RemoteDesktop.xml 446–448).
//!
//! ashpd speaks D-Bus through zbus, and zbus runs its connection on the tokio
//! runtime it was created on, for as long as the connection lives. The session
//! therefore lives on a thread of its own, with a current-thread runtime and a
//! connection of its own (never ashpd's process-wide one, which would outlive
//! this runtime). Input reaches that thread through a bounded queue, so an
//! injector never blocks the session's task on a D-Bus round trip.
//!
//! With [`Setup::clipboard`] (`[services] wayland_clipboard`, design
//! `services` §4.2) the session asks for the desktop's clipboard as well:
//! `RequestClipboard` after `SelectSources` and before `Start`, the only
//! moment the portal takes it, with the clipboard's signals subscribed first
//! (`docs/research/services.md` R1). The same thread then serves the
//! clipboard's loop (`clip.rs`) beside the input calls. Without it, the calls
//! are the ones above, one for one.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use ashpd::desktop::clipboard::{Clipboard, RequestClipboardOptions};
use ashpd::desktop::remote_desktop::{
    Axis, DeviceType, KeyState, RemoteDesktop, SelectDevicesOptions, StartOptions,
};
use ashpd::desktop::screencast::{
    CursorMode, OpenPipeWireRemoteOptions, Screencast, SelectSourcesOptions, SourceType,
};
use ashpd::desktop::{CreateSessionOptions, PersistMode, ResponseError, Session};
use ashpd::zbus;
use futures::StreamExt as _;
use tokio::sync::{mpsc, watch};
use tornect_input::InputError;
use tornect_input::clipboard::{ClipboardLink, DesktopEnds};

use super::clip::{self, Clip, PortalCalls, Signals};
use super::pipewire::PW_ID_ANY;
use crate::CaptureError;

/// How long one portal call may take (the dialog aside).
const STEP_WAIT: Duration = Duration::from_secs(10);
/// Portal calls made before the dialog, each bounded by [`STEP_WAIT`] (the
/// watch of the session's `Closed` among them).
const STEPS: u32 = 7;
/// The calls the clipboard adds before the dialog: its proxy, the signals'
/// subscription and `RequestClipboard`.
const CLIPBOARD_STEPS: u32 = 3;
/// How long closing the session may take.
const CLOSE_WAIT: Duration = Duration::from_secs(2);
/// How long the desktop's lock screen is asked about (before the start, and
/// once more after one that failed).
const LOCK_WAIT: Duration = Duration::from_secs(2);
/// How long one input call may take before it is given up.
const INPUT_WAIT: Duration = Duration::from_secs(1);
/// Input calls queued for the portal thread; one beyond that is dropped.
/// Above the session's input burst (500 events, up to two calls each).
const INPUT_QUEUE: usize = 1024;
/// The longest restore token read back (the portal's are UUIDs, or shorter).
const MAX_TOKEN: usize = 256;
/// How long a restored start is still waited for once its session has ended
/// (capture-input-ffi-1). The portal deletes the stored grant when
/// `SelectDevices` looks the token up and stores it again only when `Start`
/// succeeds (xdg-desktop-portal 1.21.1: `handle_select_devices` and
/// `start_done` in `remote-desktop.c`), so a restore cut short would cost the
/// grant. A restore without a dialog took 0.31 s on GNOME 50 (decision
/// M1-48). A start that has not answered within it is closed and forgets the
/// token it presented, since no grant stands behind it any more; a dialog the
/// desktop shows instead (the grant was revoked or lost) thus outlives the
/// session by this much, plus the [`CLOSE_WAIT`] that closing the portal
/// session may take, at most.
const RESTORE_GRACE: Duration = Duration::from_secs(3);

/// The D-Bus the portal is reached on.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Bus {
    /// The desktop's session bus (`DBUS_SESSION_BUS_ADDRESS`).
    #[default]
    Session,
    /// A bus at this D-Bus address.
    Address(String),
}

/// What opening a portal session needs.
#[derive(Debug, Clone)]
pub(crate) struct Setup {
    pub(crate) bus: Bus,
    /// Where the restore token lives; `None` keeps nothing and asks every time.
    pub(crate) token_file: Option<PathBuf>,
    /// How long the user has to answer the dialog.
    pub(crate) dialog_wait: Duration,
    /// Turns `true` when the session this is for is over before it started.
    pub(crate) cancel: Option<watch::Receiver<bool>>,
    /// Also open a second PipeWire remote ([`Opened::spare`]), for a stream
    /// that must be connected once more.
    pub(crate) spare_remote: bool,
    /// Ask for the desktop's clipboard too (`RequestClipboard` before
    /// `Start`). Off, no clipboard call is made at all.
    pub(crate) clipboard: bool,
}

/// A started session, as the capture side needs it.
#[derive(Debug)]
pub(crate) struct Opened {
    /// The screen cast's PipeWire node.
    pub(crate) node_id: u32,
    /// The stream's size in the compositor's logical coordinates, which is what
    /// absolute pointer motion is expressed in (not pixels).
    pub(crate) logical: Option<(u32, u32)>,
    /// Keyboard and pointer were both granted.
    pub(crate) input: bool,
    /// The PipeWire remote the node is reachable on.
    pub(crate) fd: OwnedFd,
    /// A second remote to the same node, when [`Setup::spare_remote`] asked
    /// for one and the portal gave it.
    pub(crate) spare: Option<OwnedFd>,
    /// The desktop shares its clipboard with the session: [`Setup::clipboard`]
    /// asked for it and `Start` answered `clipboard_enabled`. The link is then
    /// [`Portal::take_clip_link`]'s.
    pub(crate) clipboard: bool,
}

/// The screen cast the portal started, before it is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StreamInfo {
    pub(crate) node_id: u32,
    pub(crate) logical: Option<(u32, u32)>,
}

/// The first stream of a `Start` response, refused if it cannot be consumed
/// safely: no stream, or a node id that would let PipeWire pick any node.
pub(crate) fn choose_stream(
    streams: impl IntoIterator<Item = (u32, Option<(i32, i32)>)>,
) -> Result<StreamInfo, CaptureError> {
    let (node_id, size) = streams.into_iter().next().ok_or_else(|| {
        unavailable("the portal started the session but shared no screen (no PipeWire stream)")
    })?;
    if node_id == 0 || node_id == PW_ID_ANY {
        return Err(unavailable(format!(
            "the portal returned PipeWire node {node_id}, which names no screen cast"
        )));
    }
    let positive = |v: i32| u32::try_from(v).ok().filter(|&v| v > 0);
    let logical = size.and_then(|(w, h)| Some((positive(w)?, positive(h)?)));
    Ok(StreamInfo { node_id, logical })
}

/// A scroll axis, as `NotifyPointerAxisDiscrete` numbers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScrollAxis {
    Vertical,
    Horizontal,
}

/// One `Notify*` call.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Call {
    /// `NotifyPointerMotionAbsolute`, in the stream's logical coordinates.
    Motion { x: f64, y: f64 },
    /// `NotifyPointerButton`, an evdev button code.
    Button { code: i32, pressed: bool },
    /// `NotifyPointerAxisDiscrete`; `steps` is never 0.
    Scroll { axis: ScrollAxis, steps: i32 },
    /// `NotifyKeyboardKeycode`, an evdev key code.
    Key { code: i32, pressed: bool },
}

impl Call {
    /// What kind of call this is, for logs: never the key, which could be part
    /// of a password being typed.
    fn kind(&self) -> &'static str {
        match self {
            Self::Motion { .. } => "pointer motion",
            Self::Button { .. } => "pointer button",
            Self::Scroll { .. } => "scroll",
            Self::Key { .. } => "key",
        }
    }

    /// The key or button this presses (`true`) or lets go of (`false`);
    /// `None` for motion and scrolling.
    fn held(&self) -> Option<(Held, bool)> {
        match *self {
            Self::Key { code, pressed } => Some((Held::Key(code), pressed)),
            Self::Button { code, pressed } => Some((Held::Button(code), pressed)),
            Self::Motion { .. } | Self::Scroll { .. } => None,
        }
    }
}

/// A key or a button the calls can hold down, by its evdev code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    Key(i32),
    Button(i32),
}

impl Held {
    /// The call that lets go of it.
    fn release(self) -> Call {
        match self {
            Self::Key(code) => Call::Key {
                code,
                pressed: false,
            },
            Self::Button(code) => Call::Button {
                code,
                pressed: false,
            },
        }
    }
}

/// A live portal session, owned by its thread. Dropping the last handle ends
/// it: the thread makes no queued call any more, lets go of the keys and
/// buttons its calls still hold down, clears the clipboard if it still holds
/// text the session put there, and closes the session, which takes the
/// desktop's sharing indicator away.
pub(crate) struct Portal {
    calls: Option<mpsc::Sender<Call>>,
    /// The session's end of the clipboard's loop, until it is taken; `None`
    /// for a session that does not share the clipboard.
    clip_link: Mutex<Option<ClipboardLink>>,
    /// How long after `Start` returned the desktop first announced the
    /// clipboard's owner (gate G2).
    announced: Arc<OnceLock<Duration>>,
    /// Set once the session is over, whoever ended it.
    over: Arc<AtomicBool>,
    /// Set when the last handle goes (a kill, or the session's end), before
    /// the queue ends.
    closing: Arc<AtomicBool>,
    /// Disconnects when the thread has finished.
    finished: Mutex<Option<Receiver<()>>>,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for Portal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Portal")
            .field("over", &self.is_over())
            .finish_non_exhaustive()
    }
}

fn unavailable(why: impl Into<String>) -> CaptureError {
    CaptureError::Unavailable(why.into())
}

impl Portal {
    /// Start a session, asking the user unless a stored restore token still
    /// holds. Blocks until it is started, refused, or out of time.
    pub(crate) fn open(setup: Setup) -> Result<(Self, Opened), CaptureError> {
        let (opened_tx, opened_rx) = std::sync::mpsc::sync_channel(1);
        let (calls_tx, calls_rx) = mpsc::channel(INPUT_QUEUE);
        let (finished_tx, finished_rx) = std::sync::mpsc::sync_channel::<()>(0);
        let over = Arc::new(AtomicBool::new(false));
        let closing = Arc::new(AtomicBool::new(false));
        let announced = Arc::new(OnceLock::new());
        let (clip_link, clip_ends) = if setup.clipboard {
            let (link, ends) = ClipboardLink::pair();
            (Some(link), Some(ends))
        } else {
            (None, None)
        };
        // Every step on the thread is bounded, so this only guards against a
        // thread that is stuck anyway: the steps before the dialog, then one
        // `OpenPipeWireRemote` or two.
        let wait = setup.dialog_wait
            + RESTORE_GRACE
            + LOCK_WAIT * 2
            + STEP_WAIT
                * (STEPS
                    + 1
                    + u32::from(setup.spare_remote)
                    + CLIPBOARD_STEPS * u32::from(setup.clipboard));
        let thread = std::thread::Builder::new()
            .name("tornect-portal".to_owned())
            .spawn({
                let over = Arc::clone(&over);
                let closing = Arc::clone(&closing);
                let announced = Arc::clone(&announced);
                move || {
                    let _finished = finished_tx;
                    let _over = SetOnDrop(Arc::clone(&over));
                    let thread = Thread {
                        calls: calls_rx,
                        clip_ends,
                        announced,
                        over: &over,
                        closing: &closing,
                    };
                    run(&setup, &opened_tx, thread);
                }
            })
            .map_err(|e| unavailable(format!("cannot start the portal thread: {e}")))?;
        let portal = Self {
            calls: Some(calls_tx),
            clip_link: Mutex::new(None),
            announced,
            over,
            closing,
            finished: Mutex::new(Some(finished_rx)),
            thread: Some(thread),
        };
        match opened_rx.recv_timeout(wait) {
            Ok(Ok(opened)) => {
                if opened.clipboard {
                    *portal
                        .clip_link
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = clip_link;
                }
                Ok((portal, opened))
            }
            Ok(Err(e)) => Err(e),
            Err(RecvTimeoutError::Timeout) => Err(unavailable(format!(
                "the screen-sharing portal did not answer within {} s",
                wait.as_secs()
            ))),
            Err(RecvTimeoutError::Disconnected) => Err(unavailable(
                "the portal thread stopped before the session started",
            )),
        }
    }

    /// Whether the session is over (closed here, by the desktop, or failed).
    pub(crate) fn is_over(&self) -> bool {
        self.over.load(Ordering::SeqCst)
    }

    /// The clipboard's link, once: `None` when it was taken already, or the
    /// session does not share the desktop's clipboard.
    pub(crate) fn take_clip_link(&self) -> Option<ClipboardLink> {
        self.clip_link
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// How long after `Start` returned the desktop first announced the
    /// clipboard's owner, once it has (gate G2).
    pub(crate) fn announced_after_start(&self) -> Option<Duration> {
        self.announced.get().copied()
    }

    /// Queue one call; never blocks.
    pub(crate) fn send(&self, call: Call) -> Result<(), InputError> {
        if self.is_over() {
            return Err(InputError::Inject(
                "the remote-desktop session is over".to_owned(),
            ));
        }
        let Some(calls) = &self.calls else {
            return Err(InputError::Inject(
                "the remote-desktop session is closing".to_owned(),
            ));
        };
        calls.try_send(call).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => InputError::Inject(
                "the desktop is not keeping up with the viewer's input; an event was dropped"
                    .to_owned(),
            ),
            mpsc::error::TrySendError::Closed(_) => {
                InputError::Inject("the remote-desktop session is over".to_owned())
            }
        })
    }
}

impl Drop for Portal {
    fn drop(&mut self) {
        // Marked first, so the thread sees it before the queue ends.
        self.closing.store(true, Ordering::SeqCst);
        // The queue ends, so the thread closes the session and returns.
        drop(self.calls.take());
        let finished = self
            .finished
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        // The thread may still clear the clipboard before it closes.
        let done = finished.is_some_and(|f| {
            matches!(
                f.recv_timeout(CLOSE_WAIT + STEP_WAIT + clip::CALL_WAIT),
                Err(RecvTimeoutError::Disconnected) | Ok(())
            )
        });
        match self.thread.take() {
            Some(thread) if done => {
                let _ = thread.join();
            }
            Some(_) => tracing::warn!("the portal thread did not finish; left to end on its own"),
            None => {}
        }
    }
}

#[cfg(test)]
impl Portal {
    /// A handle with no session or thread behind it: its calls land in the
    /// receiver.
    pub(crate) fn detached(capacity: usize) -> (Self, mpsc::Receiver<Call>) {
        let (calls, rx) = mpsc::channel(capacity);
        let portal = Self {
            calls: Some(calls),
            clip_link: Mutex::new(None),
            announced: Arc::new(OnceLock::new()),
            over: Arc::new(AtomicBool::new(false)),
            closing: Arc::new(AtomicBool::new(false)),
            finished: Mutex::new(None),
            thread: None,
        };
        (portal, rx)
    }

    /// The flag the handle's drop sets, as the thread sees it.
    pub(crate) fn closing(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.closing)
    }

    /// Give the handle a clipboard link, as a session the desktop shares its
    /// clipboard with has; the loop's ends are returned.
    pub(crate) fn with_clip_link(self) -> (Self, DesktopEnds) {
        let (link, ends) = ClipboardLink::pair();
        *self
            .clip_link
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(link);
        (self, ends)
    }
}

/// Marks the session over when the portal thread ends, however it ends.
struct SetOnDrop(Arc<AtomicBool>);

impl Drop for SetOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// What the portal thread keeps beside its [`Setup`].
struct Thread<'a> {
    calls: mpsc::Receiver<Call>,
    /// The clipboard loop's ends, when [`Setup::clipboard`] asked for it.
    clip_ends: Option<DesktopEnds>,
    announced: Arc<OnceLock<Duration>>,
    over: &'a AtomicBool,
    closing: &'a AtomicBool,
}

/// The portal thread: start the session, report it, then pass input calls on
/// (and serve the clipboard) until every handle is gone or the desktop closes
/// the session.
fn run(setup: &Setup, opened: &SyncSender<Result<Opened, CaptureError>>, thread: Thread<'_>) {
    let Thread {
        mut calls,
        clip_ends,
        announced,
        over,
        closing,
    } = thread;
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            let _ = opened.send(Err(unavailable(format!("no runtime for the portal: {e}"))));
            return;
        }
    };
    runtime.block_on(async {
        let started = match start(setup).await {
            Ok(started) => started,
            Err(e) => {
                let _ = opened.send(Err(e));
                return;
            }
        };
        let Started {
            remote,
            session,
            mut closed,
            reply,
            clip,
        } = started;
        let node_id = reply.node_id;
        if opened.send(Ok(reply)).is_err() {
            // The opener stopped waiting: nobody will use this session.
            close(&session).await;
            return;
        }
        let (remote, session) = (&remote, &session);
        let mut clip = clip
            .zip(clip_ends)
            .map(|(clip, ends)| clip.into_loop(session, ends, announced));
        let passed = tokio::select! {
            passed = pass_on(&mut calls, closing, &mut closed, move |call| {
                notify(remote, session, node_id, call)
            }) => passed,
            never = clip::serve(clip.as_mut()) => match never {},
        };
        over.store(true, Ordering::SeqCst);
        if passed == PassedOn::DesktopEnded {
            tracing::info!("the desktop ended the screen-sharing session");
            return;
        }
        // Before the session goes: text it set is not left behind.
        if let Some(clip) = clip.as_mut() {
            clip.finish().await;
        }
        close(session).await;
    });
}

/// How [`pass_on`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PassedOn {
    /// Every handle is gone and the queue is empty: the caller closes the
    /// session.
    HandlesGone,
    /// The desktop ended the session itself.
    DesktopEnded,
}

/// Pass the queued input calls on to `notify`, each bounded by
/// [`INPUT_WAIT`], until every handle is gone or the desktop ends the
/// session (`closed`).
///
/// Once `closing` is set (the last handle went: a kill, or the session's
/// end), no queued call is made any more, and when the queue ends this lets
/// go of what its own calls still hold down (slice-G G1-4). The handle's own
/// releases can find the queue full while the portal stalls, and whether
/// closing the session lets go of what its devices hold is not known.
pub(super) async fn pass_on<S, F, Fut>(
    calls: &mut mpsc::Receiver<Call>,
    closing: &AtomicBool,
    closed: &mut Option<S>,
    mut notify: F,
) -> PassedOn
where
    S: futures::Stream + Unpin,
    F: FnMut(Call) -> Fut,
    Fut: Future<Output = Result<(), ashpd::Error>>,
{
    // What the calls made hold down, oldest press first. A call that timed
    // out counts as made: it may have reached the desktop.
    let mut down: Vec<Held> = Vec::new();
    loop {
        let call = tokio::select! {
            call = calls.recv() => call,
            () = ended(closed) => return PassedOn::DesktopEnded,
        };
        let Some(call) = call else { break };
        if closing.load(Ordering::SeqCst) {
            continue;
        }
        match call.held() {
            Some((held, true)) if !down.contains(&held) => down.push(held),
            Some((held, false)) => down.retain(|d| *d != held),
            _ => {}
        }
        make(&mut notify, call).await;
    }
    for held in down.into_iter().rev() {
        make(&mut notify, held.release()).await;
    }
    PassedOn::HandlesGone
}

/// Make one call, bounded by [`INPUT_WAIT`].
async fn make<F, Fut>(notify: &mut F, call: Call)
where
    F: FnMut(Call) -> Fut,
    Fut: Future<Output = Result<(), ashpd::Error>>,
{
    match tokio::time::timeout(INPUT_WAIT, notify(call)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            tracing::debug!(error = %e, kind = call.kind(), "the portal refused an input event");
        }
        Err(_) => tracing::debug!(kind = call.kind(), "an input event timed out at the portal"),
    }
}

/// Resolves when the session's `Closed` signal arrives (or its stream ends).
async fn ended<S: futures::Stream + Unpin>(closed: &mut Option<S>) {
    match closed {
        Some(signal) => {
            signal.next().await;
        }
        None => std::future::pending::<()>().await,
    }
}

async fn close(session: &Session<RemoteDesktop>) {
    match tokio::time::timeout(CLOSE_WAIT, session.close()).await {
        Ok(Ok(())) => tracing::debug!("portal session closed"),
        Ok(Err(e)) => tracing::debug!(error = %e, "closing the portal session failed"),
        Err(_) => tracing::debug!("closing the portal session timed out"),
    }
}

async fn notify(
    remote: &RemoteDesktop,
    session: &Session<RemoteDesktop>,
    node_id: u32,
    call: Call,
) -> Result<(), ashpd::Error> {
    let state = |pressed| {
        if pressed {
            KeyState::Pressed
        } else {
            KeyState::Released
        }
    };
    match call {
        Call::Motion { x, y } => {
            remote
                .notify_pointer_motion_absolute(session, node_id, x, y, Default::default())
                .await
        }
        Call::Button { code, pressed } => {
            remote
                .notify_pointer_button(session, code, state(pressed), Default::default())
                .await
        }
        Call::Scroll { axis, steps } => {
            let axis = match axis {
                ScrollAxis::Vertical => Axis::Vertical,
                ScrollAxis::Horizontal => Axis::Horizontal,
            };
            remote
                .notify_pointer_axis_discrete(session, axis, steps, Default::default())
                .await
        }
        Call::Key { code, pressed } => {
            remote
                .notify_keyboard_keycode(session, code, state(pressed), Default::default())
                .await
        }
    }
}

struct Started {
    remote: RemoteDesktop,
    session: Session<RemoteDesktop>,
    /// The session's `Closed` signal, watched since `CreateSession`; `None`
    /// when it could not be.
    closed: Option<futures::stream::BoxStream<'static, ()>>,
    reply: Opened,
    /// The clipboard, when the desktop shares it with the session.
    clip: Option<ClipStarted>,
}

/// The clipboard of a session started with it.
struct ClipStarted {
    clipboard: Clipboard,
    ready: ClipReady,
}

/// What [`negotiate`] keeps of a clipboard the desktop shares.
struct ClipReady {
    /// Subscribed before `Start`.
    signals: Signals,
    /// The session's path, as the signals name it.
    path: String,
    /// When `Start` returned.
    started: tokio::time::Instant,
}

impl ClipStarted {
    fn into_loop(
        self,
        session: &Session<RemoteDesktop>,
        ends: DesktopEnds,
        announced: Arc<OnceLock<Duration>>,
    ) -> Clip<PortalCalls<'_>, Signals> {
        let ClipReady {
            signals,
            path,
            started,
        } = self.ready;
        Clip::new(
            PortalCalls {
                clipboard: self.clipboard,
                session,
            },
            signals,
            ends,
            path,
            started,
            announced,
        )
    }
}

/// A portal call bounded by [`STEP_WAIT`], its errors made `Unavailable`.
async fn step<T>(
    what: &str,
    call: impl Future<Output = Result<T, ashpd::Error>>,
) -> Result<T, CaptureError> {
    match tokio::time::timeout(STEP_WAIT, call).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(e)) => Err(unavailable(format!(
            "the screen-sharing portal ({what}): {e}"
        ))),
        Err(_) => Err(unavailable(format!(
            "the screen-sharing portal did not answer {what} within {} s",
            STEP_WAIT.as_secs()
        ))),
    }
}

async fn connect(bus: &Bus) -> zbus::Result<zbus::Connection> {
    match bus {
        Bus::Session => zbus::Connection::session().await,
        Bus::Address(address) => {
            zbus::connection::Builder::address(address.as_str())
                .build()
                .await
        }
    }
}

async fn start(setup: &Setup) -> Result<Started, CaptureError> {
    let connection = match tokio::time::timeout(STEP_WAIT, connect(&setup.bus)).await {
        Ok(Ok(connection)) => connection,
        Ok(Err(e)) => {
            return Err(unavailable(format!(
                "cannot reach the desktop's D-Bus session bus, so there is no screen-sharing \
                 portal: {e}"
            )));
        }
        Err(_) => return Err(unavailable("the D-Bus session bus did not answer")),
    };
    // A locked or blanked GNOME refuses remote access, restore token or not,
    // and its portal says only "failed" (xdg-desktop-portal-gnome's
    // `handle_create_session` answers response 2 and keeps mutter's "Session
    // creation inhibited" for its own log): refused here, before any portal
    // call, so the desktop shows nothing and the stored grant is not looked
    // up (capture-input-ffi-2).
    if screen_locked(&connection).await == Some(true) {
        return Err(CaptureError::Locked);
    }
    let remote = step(
        "RemoteDesktop",
        RemoteDesktop::with_connection(connection.clone()),
    )
    .await?;
    let screencast = step(
        "ScreenCast",
        Screencast::with_connection(connection.clone()),
    )
    .await?;
    // A desktop without the clipboard's portal shares no clipboard; the
    // session goes on without one.
    let clipboard = if setup.clipboard {
        step("Clipboard", Clipboard::with_connection(connection.clone()))
            .await
            .inspect_err(|e| {
                tracing::debug!(error = %e, "no clipboard portal; the session shares no clipboard")
            })
            .ok()
    } else {
        None
    };
    let session = match step(
        "CreateSession",
        remote.create_session(CreateSessionOptions::default()),
    )
    .await
    {
        Ok(session) => session,
        Err(e) => return Err(told(&connection, setup, e).await),
    };
    // Watched before the desktop is asked anything: a close during the
    // dialog or right after it (a lock, "Stop sharing") is then seen as soon
    // as the session is handed over, not missed until its handles go.
    let closed = watch_closed(&connection, &session).await;
    match negotiate(setup, &remote, &screencast, clipboard.as_ref(), &session).await {
        Ok((reply, ready)) => Ok(Started {
            remote,
            session,
            closed,
            reply,
            clip: clipboard
                .zip(ready)
                .map(|(clipboard, ready)| ClipStarted { clipboard, ready }),
        }),
        Err(e) => {
            close(&session).await;
            Err(told(&connection, setup, e).await)
        }
    }
}

/// The session's `Closed` signal from the portal, as a stream that does not
/// borrow the session, so that it is watched from before `SelectDevices` and
/// handed over with the session. `None` when it cannot be watched.
///
/// Only the portal's own `Closed` counts: the rule names the portal by its
/// unique name, looked up here, because zbus checks a rule's sender itself
/// only when it is a unique name, and a signal another program sends
/// straight to this connection arrives whatever the rules say, so a
/// well-known sender would let any program on the session bus end the
/// session.
async fn watch_closed(
    connection: &zbus::Connection,
    session: &Session<RemoteDesktop>,
) -> Option<futures::stream::BoxStream<'static, ()>> {
    let path = clip::session_path(session)?;
    let watch = async {
        let portal = zbus::fdo::DBusProxy::new(connection)
            .await?
            .get_name_owner(zbus::names::BusName::try_from(
                "org.freedesktop.portal.Desktop",
            )?)
            .await?;
        let rule = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .sender(portal.as_str())
            .path(path.as_str())
            .interface("org.freedesktop.portal.Session")
            .member("Closed")
            .build()?;
        zbus::MessageStream::for_match_rule(rule, connection, std::num::NonZeroUsize::new(4)).await
    };
    match tokio::time::timeout(STEP_WAIT, watch).await {
        Ok(Ok(stream)) => Some(stream.map(|_| ()).boxed()),
        Ok(Err(e)) => {
            tracing::debug!(error = %e, "cannot watch the portal session for its end");
            None
        }
        Err(_) => {
            tracing::debug!("watching the portal session for its end timed out");
            None
        }
    }
}

/// Whether the desktop's lock screen is up: GNOME's `org.gnome.ScreenSaver`
/// `GetActive`, which answers `true` exactly while gnome-shell's shield is
/// up, and putting the shield up switches the shell to its `unlock-dialog`
/// mode, which refuses remote access (gnome-shell `screenShield.js`
/// `activate`; `docs/research/wayland.md` §7). The shield also comes up when
/// the screen blanks for idleness, with the automatic lock off as well
/// (`_onStatusChanged` fades to it whatever `lock-enabled` says, and
/// `_onLongLightbox` activates it): only gsd-power's dim, and the fade
/// before it completes, answer `false`. Such a shield goes away at the first
/// touch at the computer, without a password, but until then the desktop
/// is shared with nobody. The call never starts the service: the name has
/// a service file wherever gnome-shell is installed, and on a desktop that is
/// not GNOME (or a test's private bus) asking would launch GNOME's helper.
/// `None` where nothing answers in time: the start goes on, and the portal
/// decides.
async fn screen_locked(connection: &zbus::Connection) -> Option<bool> {
    use zbus::proxy::{Builder, CacheProperties, MethodFlags};
    let ask = async {
        let saver: zbus::Proxy<'_> = Builder::new(connection)
            .destination("org.gnome.ScreenSaver")
            .path("/org/gnome/ScreenSaver")
            .interface("org.gnome.ScreenSaver")
            .cache_properties(CacheProperties::No)
            .build()
            .await?;
        saver
            .call_with_flags::<_, _, bool>("GetActive", MethodFlags::NO_AUTO_START, &())
            .await
    };
    match tokio::time::timeout(LOCK_WAIT, ask).await {
        Ok(Ok(active)) => active,
        Ok(Err(_)) | Err(_) => None,
    }
}

/// A failed start, as it is told: [`CaptureError::Locked`] when the lock
/// screen is up now (it came up during the start, so the desktop refused it
/// or nobody could answer its dialog), `e` otherwise, and always for a
/// session that is already over. What became of the restore token was
/// settled before, by the start's own answer.
async fn told(connection: &zbus::Connection, setup: &Setup, e: CaptureError) -> CaptureError {
    let over = setup.cancel.as_ref().is_some_and(|cancel| *cancel.borrow());
    if over || matches!(e, CaptureError::Locked) {
        return e;
    }
    if screen_locked(connection).await == Some(true) {
        tracing::debug!(error = %e, "the start failed while the desktop's lock screen is up");
        return CaptureError::Locked;
    }
    e
}

async fn negotiate(
    setup: &Setup,
    remote: &RemoteDesktop,
    screencast: &Screencast,
    clipboard: Option<&Clipboard>,
    session: &Session<RemoteDesktop>,
) -> Result<(Opened, Option<ClipReady>), CaptureError> {
    // A session already over presents nothing: the token's lookup at
    // SelectDevices would take the stored grant away, and the desktop would
    // show its indicator or dialog for a session nobody wants any more. One
    // that ends after this point is the grace's (`RESTORE_GRACE`).
    if setup.cancel.as_ref().is_some_and(|cancel| *cancel.borrow()) {
        return Err(unavailable(
            "the session ended before the desktop was asked to share the screen",
        ));
    }
    // Persistence belongs on SelectDevices (RemoteDesktop v2), never on
    // SelectSources for a remote-desktop session (ScreenCast.xml 125–140).
    let token_file = setup
        .token_file
        .as_deref()
        .filter(|_| remote.version() >= 2);
    let read = token_file.and_then(read_token_from);
    let read_from = read.as_ref().and_then(|(_, from)| *from);
    let token = read.map(|(token, _)| token);
    let mut devices =
        SelectDevicesOptions::default().set_devices(DeviceType::KEYBOARD | DeviceType::POINTER);
    if token_file.is_some() {
        devices = devices
            .set_persist_mode(PersistMode::ExplicitlyRevoked)
            .set_restore_token(token.as_deref());
    }
    step("SelectDevices", remote.select_devices(session, devices))
        .await?
        .response()
        .map_err(|e| {
            unavailable(format!(
                "the screen-sharing portal refused SelectDevices: {e}"
            ))
        })?;
    let sources = SelectSourcesOptions::default()
        .set_sources(SourceType::MONITOR)
        .set_cursor_mode(CursorMode::EMBEDDED)
        .set_multiple(false);
    step("SelectSources", screencast.select_sources(session, sources))
        .await?
        .response()
        .map_err(|e| {
            unavailable(format!(
                "the screen-sharing portal refused SelectSources: {e}"
            ))
        })?;
    let clip_requested = match clipboard {
        Some(clipboard) => request_clipboard(clipboard, session).await,
        None => None,
    };
    tracing::info!(
        restore = token.is_some(),
        "asking the desktop to share the screen and take input (a dialog unless it was allowed before)"
    );
    // A restored start: the person at the desktop gave the grant earlier.
    let restored = token.is_some();
    let mut start = std::pin::pin!(remote.start(session, None, StartOptions::default()));
    let mut answer = dialog(start.as_mut(), setup.dialog_wait, setup.cancel.as_ref()).await;
    if restored && matches!(answer, Dialog::Cancelled) {
        // The portal took the stored grant away when SelectDevices looked the
        // token up and stores it again only when Start succeeds
        // (`RESTORE_GRACE`): a restore is let finish, so the session's end
        // does not cost the grant.
        if let Ok(late) = tokio::time::timeout(RESTORE_GRACE, start).await {
            answer = Dialog::Answered(late);
        }
    }
    let start_returned = tokio::time::Instant::now();
    let started = match answer {
        Dialog::Answered(Ok(answer)) => answer.response(),
        Dialog::Answered(Err(e)) => Err(e),
        Dialog::TimedOut | Dialog::Cancelled => {
            // A first run keeps nothing, and neither does a restored start
            // that did not answer (in time, or within its grace): the lookup
            // at SelectDevices took the stored grant away, the caller closes
            // the session now, and a closed session never stores it again
            // (xdg-desktop-portal 1.21.1: only `start_done` with response 0
            // does). A dead token kept would make readiness claim a grant and
            // count every later start as restored (§B.8.7.1 ⑥, Security §10
            // Q3).
            if let Some(file) = token_file {
                forget_spent(file, token.as_deref(), read_from);
            }
            return Err(if matches!(answer, Dialog::Cancelled) {
                unavailable("the session ended while the screen-sharing dialog was open")
            } else {
                CaptureError::NotAnswered(setup.dialog_wait)
            });
        }
    };
    let started = match started {
        Ok(started) => started,
        Err(e) => {
            // A refusal (a response other than 0) is the portal's word that
            // no grant is stored behind the token any more; any other error
            // (the bus, the reply's parsing) says nothing of it.
            if let Some(file) = token_file
                && (!restored || matches!(e, ashpd::Error::Response(_)))
            {
                forget_spent(file, token.as_deref(), read_from);
            }
            return Err(match e {
                ashpd::Error::Response(ResponseError::Cancelled) => {
                    unavailable("screen sharing was declined at the desktop's dialog")
                }
                e => unavailable(format!(
                    "the screen-sharing portal did not start the session: {e}"
                )),
            });
        }
    };
    if !settle_token(
        token_file,
        started.restore_token(),
        setup.cancel.as_ref(),
        token.as_deref(),
    ) {
        return Err(unavailable(
            "the session ended while the screen-sharing dialog was open",
        ));
    }
    let stream = choose_stream(
        started
            .streams()
            .iter()
            .map(|s| (s.pipe_wire_node_id(), s.size())),
    )?;
    let input = started
        .devices()
        .contains(DeviceType::KEYBOARD | DeviceType::POINTER);
    let clip = clip_requested
        .filter(|_| started.is_clipboard_enabled())
        .map(|(signals, path)| ClipReady {
            signals,
            path,
            started: start_returned,
        });
    if setup.clipboard {
        tracing::info!(
            shared = clip.is_some(),
            "asked the desktop to share its clipboard with the session"
        );
    }
    let fd = step(
        "OpenPipeWireRemote",
        screencast.open_pipe_wire_remote(session, OpenPipeWireRemoteOptions::default()),
    )
    .await?;
    // Best effort: without a spare, a stream the desktop refuses fails the
    // cast as it would have anyway.
    let spare = if setup.spare_remote {
        step(
            "OpenPipeWireRemote",
            screencast.open_pipe_wire_remote(session, OpenPipeWireRemoteOptions::default()),
        )
        .await
        .inspect_err(|e| tracing::debug!(error = %e, "no second PipeWire remote"))
        .ok()
    } else {
        None
    };
    tracing::info!(
        node = stream.node_id,
        logical = ?stream.logical,
        input,
        remembered = started.restore_token().is_some(),
        "the desktop is shared"
    );
    Ok((
        Opened {
            node_id: stream.node_id,
            logical: stream.logical,
            input,
            fd,
            spare,
            clipboard: clip.is_some(),
        },
        clip,
    ))
}

/// Subscribe to the clipboard's signals, then ask for the clipboard
/// (`RequestClipboard`, which the portal takes only between `CreateSession`
/// and `Start`). Subscribed first, so the owner the desktop announces when it
/// enables the clipboard is seen (R1.2) and taken as the baseline. Anything
/// failing leaves the session without a clipboard; it goes on.
async fn request_clipboard(
    clipboard: &Clipboard,
    session: &Session<RemoteDesktop>,
) -> Option<(Signals, String)> {
    let Some(path) = clip::session_path(session) else {
        tracing::debug!("the portal session has no path; no clipboard asked for");
        return None;
    };
    let signals = match tokio::time::timeout(STEP_WAIT, clip::subscribe(clipboard)).await {
        Ok(Ok(signals)) => signals,
        Ok(Err(e)) => {
            tracing::debug!(error = %e, "cannot watch the clipboard; no clipboard asked for");
            return None;
        }
        Err(_) => {
            tracing::debug!("watching the clipboard timed out; no clipboard asked for");
            return None;
        }
    };
    match step(
        "RequestClipboard",
        clipboard.request(session, RequestClipboardOptions::default()),
    )
    .await
    {
        Ok(()) => Some((signals, path)),
        Err(e) => {
            tracing::debug!(error = %e, "the desktop did not take the clipboard request");
            None
        }
    }
}

/// How the wait for the desktop's dialog ended.
#[derive(Debug, PartialEq, Eq)]
enum Dialog<T> {
    /// The portal answered.
    Answered(T),
    /// Nobody answered in time.
    TimedOut,
    /// The session this was for ended first.
    Cancelled,
}

/// Wait up to `wait` for the dialog's `answer`, unless `cancel` turns `true`
/// first: then the caller closes the portal session, which takes the dialog
/// down (the slice-D review's addendum, Q3).
async fn dialog<F: Future>(
    answer: F,
    wait: Duration,
    cancel: Option<&watch::Receiver<bool>>,
) -> Dialog<F::Output> {
    tokio::select! {
        biased;
        () = cancelled(cancel) => Dialog::Cancelled,
        answer = tokio::time::timeout(wait, answer) => match answer {
            Ok(answer) => Dialog::Answered(answer),
            Err(_) => Dialog::TimedOut,
        },
    }
}

/// Resolves once `cancel` is `true`; never without one, or once its sender is
/// gone without cancelling.
async fn cancelled(cancel: Option<&watch::Receiver<bool>>) {
    let Some(cancel) = cancel else {
        return std::future::pending().await;
    };
    let mut cancel = cancel.clone();
    if cancel.wait_for(|cancelled| *cancelled).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Keep the token a started session returned, for the next one; `false` when
/// the session this was for is already over. A first run's grant answered
/// after its session ended is not kept (Security §10 Q3); the token of a
/// restored start (one that `presented` a stored token) is kept either way
/// (capture-input-ffi-1): the grant was given at the desktop earlier, and the
/// token the start was given is spent. It is kept only while the file still
/// holds the token presented, though ([`settle_presented`]).
fn settle_token(
    file: Option<&Path>,
    token: Option<&str>,
    cancel: Option<&watch::Receiver<bool>>,
    presented: Option<&str>,
) -> bool {
    let wanted = !cancel.is_some_and(|cancel| *cancel.borrow());
    match (file, presented) {
        (Some(file), Some(presented)) => settle_presented(file, presented, token),
        (Some(file), None) if wanted => remember_token(file, token),
        (Some(file), None) => forget_token(file),
        (None, _) => {}
    }
    wanted
}

/// Forget the token a start spent: a first run's file whatever it holds, a
/// restored start's only while it is still the file the token it `presented`
/// was read from (`read_from`). xdg-desktop-portal 1.21.1 hands a restored
/// start back the token it was given, so another start that restored the
/// grant meanwhile (an ended session's start in its grace, beside a new
/// session's start that waits on a dialog) writes the same text again: that
/// file stands for a grant the portal holds again, and is kept.
fn forget_spent(file: &Path, presented: Option<&str>, read_from: Option<FileId>) {
    let Some(presented) = presented else {
        forget_token(file);
        return;
    };
    let _held = token_files();
    match read_token_from(file) {
        Some((now, from)) if now == presented && from == read_from => delete_token(file),
        _ => tracing::debug!(
            "the portal restore token was revoked, replaced or stored again during the start; left \
             as it is"
        ),
    }
}

/// Replace (`Some`) or forget (`None`) the token of a restored start that
/// presented `presented`, only while `file` still holds it. A file deleted
/// meanwhile was revoked (the window's Revoke deletes it, and says the desktop
/// asks again), and one holding another token was granted again meanwhile:
/// either way this start's word is older and is dropped.
fn settle_presented(file: &Path, presented: &str, token: Option<&str>) {
    let _held = token_files();
    if read_token(file).as_deref() == Some(presented) {
        replace_token(file, token);
    } else {
        tracing::debug!(
            "the portal restore token was revoked or replaced during the start; left as it is"
        );
    }
}

// ---- The restore token -------------------------------------------------------
//
// With it, a later session starts without the dialog until the user revokes
// the permission. It grants the screen and input to whoever presents it, so it
// is kept like a key: a 0600 file in the private state directory, never
// logged, and neither is its path (`tornect doctor` names it to the owner).
// Each token is good for one start: the portal takes the grant it stands for
// away when `SelectDevices` looks it up, and stores it again only when `Start`
// succeeds, under the token that start returns (the same one, on
// xdg-desktop-portal 1.21.1). A token the portal no longer knows is ignored,
// and the dialog is shown instead; one it does not take for a token at all
// (only a file edited by hand holds one) is refused at `SelectDevices`
// (`validate_restore_token`), and every start fails until the file is
// removed. Which tokens it takes depends on its version: 1.21.1 takes UUIDs
// only, and its main branch (23.0, not released) also takes the shorter
// tokens it now makes itself (`xdp_generate_token`), so `valid_token` must not
// insist on a UUID, or a newer portal's grant would never be read back. A
// `Start` that is refused, not answered in time, or closed before it
// succeeded forgets the token, since no grant stands behind it any more
// (only an answer this side could not read leaves the file: the portal may
// have stored the grant again). A first run's
// grant is kept only for a session still wanted (Security §10 Q3); a restored
// start's token is kept whether or not its session still is
// (capture-input-ffi-1). Either way someone answered the desktop's dialog,
// now or at an earlier start. A restored start changes the file only while it
// still holds the token that start presented: a Revoke, or a newer grant,
// made meanwhile wins. It forgets a spent token only while the file is the
// one it read it from: the same token stored again by another start is kept.

fn valid_token(token: &str) -> bool {
    !token.is_empty() && token.len() <= MAX_TOKEN && token.bytes().all(|b| b.is_ascii_graphic())
}

/// Which file a token was read from: its device, inode and change time.
/// Every write renames a new file into place ([`replace_token`]), so a token
/// written again after it was read is another file, even with the same text.
/// The change time tells that file from the one read when it was given the
/// same inode number: ext4 hands a freed number out again at once (a third
/// write of one token got the first file's number in 200 rounds of 200 on
/// the build VM).
type FileId = (u64, u64, i64, i64);

/// The stored token, if there is a well-formed one.
pub(crate) fn read_token(file: &Path) -> Option<String> {
    read_token_from(file).map(|(token, _)| token)
}

/// [`read_token`], with the file the token was read from (`None` when that
/// file cannot say).
fn read_token_from(file: &Path) -> Option<(String, Option<FileId>)> {
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;
    let mut text = String::new();
    let from = match std::fs::File::open(file) {
        Ok(f) => {
            let from = f
                .metadata()
                .ok()
                .map(|m| (m.dev(), m.ino(), m.ctime(), m.ctime_nsec()));
            if let Err(e) = f.take(MAX_TOKEN as u64 + 2).read_to_string(&mut text) {
                tracing::warn!(error = %e, "the portal restore token is unreadable; the desktop will ask again");
                return None;
            }
            from
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            tracing::warn!(error = %e, "cannot open the portal restore token; the desktop will ask again");
            return None;
        }
    };
    let token = text.trim();
    if valid_token(token) {
        Some((token.to_owned(), from))
    } else {
        tracing::warn!("the portal restore token is malformed; ignored");
        None
    }
}

/// Held by every change to a token file in this process: an ended session's
/// restored start still in its grace, a new session's open and the window's
/// grant can settle the same file at once, and they share its spare file
/// ([`spare_of`]). One host runs per home (the host lock), so no other
/// process writes it.
static TOKEN_FILES: Mutex<()> = Mutex::new(());

fn token_files() -> std::sync::MutexGuard<'static, ()> {
    TOKEN_FILES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Keep `token` for the next session, or forget the old one when there is none.
pub(crate) fn remember_token(file: &Path, token: Option<&str>) {
    let _held = token_files();
    replace_token(file, token);
}

/// [`remember_token`], with [`TOKEN_FILES`] held.
fn replace_token(file: &Path, token: Option<&str>) {
    let Some(token) = token.filter(|t| valid_token(t)) else {
        delete_token(file);
        return;
    };
    if let Some(dir) = file.parent()
        && !dir.exists()
        && let Err(e) = tornect_core::keystore::create_private_dir(dir)
    {
        cannot_keep(&e);
        return;
    }
    // Written beside the file and renamed over it: a write cut short leaves
    // the old token, never a truncated file that loses the grant.
    let Some(spare) = spare_of(file) else {
        tracing::warn!("cannot keep the portal restore token; the desktop will ask again");
        return;
    };
    let kept = tornect_core::keystore::write_private_file(&spare, token.as_bytes())
        .and_then(|()| std::fs::rename(&spare, file).map_err(tornect_core::CoreError::Io));
    if let Err(e) = kept {
        cannot_keep(&e);
        let _ = std::fs::remove_file(&spare);
    }
}

/// The file a new token is written to before it replaces `file`.
fn spare_of(file: &Path) -> Option<PathBuf> {
    let mut name = file.file_name()?.to_owned();
    name.push(".tmp");
    Some(file.with_file_name(name))
}

/// Say that the token could not be kept, with the error's kind and never its
/// text: the keystore's errors come from fs-err, which puts the file's path in
/// the text (slice-G G1-2).
fn cannot_keep(e: &tornect_core::CoreError) {
    match e {
        tornect_core::CoreError::Io(io) => tracing::warn!(
            kind = ?io.kind(),
            "cannot keep the portal restore token; the desktop will ask again"
        ),
        _ => tracing::warn!("cannot keep the portal restore token; the desktop will ask again"),
    }
}

/// Delete the token, and a new one a killed write left beside it.
pub(crate) fn forget_token(file: &Path) {
    let _held = token_files();
    delete_token(file);
}

/// The owner's Revoke: delete the token and the spare file a killed write
/// can leave beside it, under [`TOKEN_FILES`], so a restored start settling
/// the same file at that moment cannot write it back after the delete. The
/// first error other than a file already gone.
pub(crate) fn revoke_token(file: &Path) -> std::io::Result<()> {
    let _held = token_files();
    let mut first = Ok(());
    for file in std::iter::once(file.to_owned()).chain(spare_of(file)) {
        match std::fs::remove_file(&file) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) if first.is_ok() => first = Err(e),
            Err(_) => {}
        }
    }
    first
}

/// [`forget_token`], with [`TOKEN_FILES`] held.
fn delete_token(file: &Path) {
    for file in std::iter::once(file.to_owned()).chain(spare_of(file)) {
        match std::fs::remove_file(&file) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!(error = %e, "cannot remove a spent portal restore token")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::super::fake_bus::{FRESH_TOKEN, FakeBus, Script};
    use super::*;

    #[test]
    fn a_session_without_a_usable_stream_is_refused() {
        match choose_stream([]) {
            Err(CaptureError::Unavailable(why)) => {
                assert!(why.contains("no PipeWire stream"), "{why}")
            }
            other => panic!("{other:?}"),
        }
        for node in [0, PW_ID_ANY] {
            match choose_stream([(node, Some((1920, 1080)))]) {
                Err(CaptureError::Unavailable(why)) => {
                    assert!(why.contains("names no screen cast"), "{why}")
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(
            choose_stream([(47, Some((1280, 800))), (48, Some((1920, 1080)))]).unwrap(),
            StreamInfo {
                node_id: 47,
                logical: Some((1280, 800))
            }
        );
        // A size that is missing, empty or negative is no size.
        for size in [None, Some((0, 800)), Some((1280, -1))] {
            assert_eq!(
                choose_stream([(47, size)]).unwrap().logical,
                None,
                "{size:?}"
            );
        }
    }

    /// No session bus, no portal: an honest `Unavailable`, quickly, and no
    /// dialog anywhere.
    #[test]
    fn an_unreachable_bus_is_unavailable_not_a_panic() {
        let started = Instant::now();
        let setup = Setup {
            bus: Bus::Address("unix:path=/nonexistent/tornect-test/bus".to_owned()),
            token_file: None,
            dialog_wait: Duration::from_secs(1),
            cancel: None,
            spare_remote: true,
            clipboard: true,
        };
        match Portal::open(setup) {
            Err(CaptureError::Unavailable(why)) => assert!(why.contains("D-Bus"), "{why}"),
            Ok(_) => panic!("a bus that does not exist opened a session"),
            Err(e) => panic!("{e}"),
        }
        assert!(started.elapsed() < STEP_WAIT, "{:?}", started.elapsed());
    }

    #[test]
    fn the_restore_token_is_kept_private_and_read_back_only_when_sound() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("state").join("portal-restore-token");
        assert_eq!(read_token(&file), None);
        remember_token(&file, Some("0bf6c3a4-2f3e-4f7e-9d7c-6b1a2e3f4a5b"));
        assert_eq!(
            read_token(&file).as_deref(),
            Some("0bf6c3a4-2f3e-4f7e-9d7c-6b1a2e3f4a5b")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let dir_mode = std::fs::metadata(file.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
        }
        // A start that returned no token forgets the spent one.
        remember_token(&file, None);
        assert!(!file.exists());
        // Nothing malformed is written or read back.
        for bad in ["", "two words", "tab\there", &"x".repeat(MAX_TOKEN + 1)] {
            remember_token(&file, Some(bad));
            assert!(!file.exists(), "{bad:?} was written");
            std::fs::write(&file, bad).unwrap();
            assert_eq!(read_token(&file), None, "{bad:?} was read back");
        }
        // Surrounding whitespace (an editor's newline) is not part of it.
        std::fs::write(&file, "abc-123\n").unwrap();
        assert_eq!(read_token(&file).as_deref(), Some("abc-123"));
        forget_token(&file);
        forget_token(&file);
        assert!(!file.exists());
    }

    /// The token file is replaced whole, never rewritten in place, so a
    /// process killed while it writes leaves the old token or the new one
    /// (on xdg-desktop-portal both stand for the grant), never a truncated
    /// file that loses it. A second name for the old file still reads the old
    /// token only when the new one went to a new file; no temporary file is
    /// left behind, and a stale one is removed with the token.
    #[cfg(unix)]
    #[test]
    fn the_restore_token_is_replaced_whole() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("portal-restore-token");
        remember_token(&file, Some("old-token"));
        let alias = dir.path().join("alias");
        std::fs::hard_link(&file, &alias).unwrap();
        remember_token(&file, Some("new-token"));
        assert_eq!(read_token(&file).as_deref(), Some("new-token"));
        assert_eq!(
            std::fs::read_to_string(&alias).unwrap(),
            "old-token",
            "the token was rewritten in place"
        );
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let mut names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["alias", "portal-restore-token"]);
        // A temporary file a killed write left is not a second copy of the
        // grant once the token is forgotten.
        std::fs::write(dir.path().join("portal-restore-token.tmp"), "new-token").unwrap();
        forget_token(&file);
        assert!(!file.exists());
        assert!(!dir.path().join("portal-restore-token.tmp").exists());
    }

    /// A rename that fails (the token's name is taken by a directory that is
    /// not empty) leaves no spare file beside it: the spare holds a bearer
    /// token.
    #[cfg(unix)]
    #[test]
    fn a_rename_that_fails_leaves_no_spare_beside_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("portal-restore-token");
        std::fs::create_dir(&file).unwrap();
        std::fs::write(file.join("x"), "y").unwrap();
        remember_token(&file, Some("new-token"));
        assert!(
            !dir.path().join("portal-restore-token.tmp").exists(),
            "a bearer token was left beside a failed rename"
        );
        assert!(file.join("x").exists());
    }

    /// Two writers of one token file at once (an ended session's restored
    /// start still in its grace and a new session's open) leave one token
    /// or the other, whole: they share the spare file, so one's truncating
    /// write must not land in what the other renames into place.
    #[test]
    fn two_writers_at_once_never_leave_a_mixed_or_lost_token() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("portal-restore-token");
        let long = "a".repeat(200);
        let short = "b".repeat(36);
        let mut seen_mixed = 0usize;
        let mut seen_none = 0usize;
        for _ in 0..200 {
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let spawn = |t: String| {
                let (file, barrier) = (file.clone(), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    barrier.wait();
                    for _ in 0..20 {
                        remember_token(&file, Some(&t));
                    }
                })
            };
            let a = spawn(long.clone());
            let b = spawn(short.clone());
            a.join().unwrap();
            b.join().unwrap();
            match read_token(&file) {
                Some(t) if t == long || t == short => {}
                Some(_) => seen_mixed += 1,
                None => seen_none += 1,
            }
        }
        assert_eq!((seen_mixed, seen_none), (0, 0), "of 200 rounds");
    }

    /// Addendum Q3: a session that ends while the desktop's dialog is open
    /// ends the wait at once (the caller then closes the portal session, which
    /// takes the dialog down), and a grant answered after that end is not kept:
    /// no restore token is left that no session asked for.
    #[tokio::test(start_paused = true)]
    async fn a_session_that_ends_during_the_dialog_keeps_no_grant() {
        let (end, cancel) = watch::channel(false);
        let started = tokio::time::Instant::now();
        let wait = dialog(
            std::future::pending::<()>(),
            Duration::from_secs(30),
            Some(&cancel),
        );
        let ended = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            end.send_replace(true);
        };
        let (outcome, ()) = tokio::join!(wait, ended);
        assert_eq!(outcome, Dialog::Cancelled);
        assert_eq!(started.elapsed(), Duration::from_secs(1));

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("portal-restore-token");
        std::fs::write(&file, "spent-token").unwrap();
        assert!(!settle_token(
            Some(&file),
            Some("new-token"),
            Some(&cancel),
            None
        ));
        assert!(!file.exists(), "a grant nobody asked for was kept");

        // A session that is still wanted keeps the new token.
        let (_live, wanted) = watch::channel(false);
        assert!(settle_token(
            Some(&file),
            Some("new-token"),
            Some(&wanted),
            None
        ));
        assert_eq!(read_token(&file).as_deref(), Some("new-token"));
        let answered = dialog(async { 7 }, Duration::from_secs(30), Some(&wanted)).await;
        assert_eq!(answered, Dialog::Answered(7));
        let timed_out = dialog(std::future::pending::<()>(), Duration::from_secs(2), None).await;
        assert_eq!(timed_out, Dialog::TimedOut);
    }

    /// capture-input-ffi-1: a restored start whose session is over keeps the
    /// token it returned (the grant was given at the desktop earlier, and the
    /// token it was given is spent), and still says the session is over; one
    /// that returned no token forgets the spent one.
    #[test]
    fn a_restored_start_keeps_its_token_when_its_session_is_over() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("portal-restore-token");
        std::fs::write(&file, "old-token").unwrap();
        let (_end, over) = watch::channel(true);
        assert!(!settle_token(
            Some(&file),
            Some("new-token"),
            Some(&over),
            Some("old-token")
        ));
        assert_eq!(read_token(&file).as_deref(), Some("new-token"));
        assert!(!settle_token(
            Some(&file),
            None,
            Some(&over),
            Some("new-token")
        ));
        assert!(!file.exists());
    }

    /// A restored start that spent its token, and was refused or not
    /// answered, forgets it only while the file is still the one it read the
    /// token from. Another start that restored the same grant meanwhile got
    /// the same token back (xdg-desktop-portal 1.21.1) and wrote it again:
    /// the portal holds that grant again, so it is kept.
    #[test]
    fn a_spent_token_stored_again_meanwhile_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("portal-restore-token");
        remember_token(&file, Some("same-token"));
        let (presented, read_from) = read_token_from(&file).unwrap();
        assert!(read_from.is_some());
        // The other start's grant, stored again under the same token.
        remember_token(&file, Some("same-token"));
        forget_spent(&file, Some(&presented), read_from);
        assert_eq!(
            read_token(&file).as_deref(),
            Some("same-token"),
            "a grant stored again was forgotten"
        );
        // Not written again since it was read: spent, and forgotten.
        let (presented, read_from) = read_token_from(&file).unwrap();
        forget_spent(&file, Some(&presented), read_from);
        assert!(!file.exists(), "a spent token was kept");
    }

    /// The same token stored again in a new file that was given the inode
    /// number of the file it was read from is kept too. ext4 hands a freed
    /// number out again at once: when two starts store one token again in
    /// turn (an ended session's start in its grace, then a later session's)
    /// while a third start that presented it waits on a dialog, the second
    /// of those writes gets the number of the file the third read. Written in
    /// place here, which keeps the device and the inode and changes the rest,
    /// as such a file does.
    #[cfg(unix)]
    #[test]
    fn a_token_stored_again_under_a_reused_inode_number_is_kept() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("portal-restore-token");
        remember_token(&file, Some("same-token"));
        let (presented, read_from) = read_token_from(&file).unwrap();
        let inode = |file: &Path| {
            let m = std::fs::metadata(file).unwrap();
            (m.dev(), m.ino())
        };
        let first = inode(&file);
        // A change time can be as coarse as a clock tick.
        std::thread::sleep(Duration::from_millis(50));
        std::fs::write(&file, "same-token").unwrap();
        assert_eq!(inode(&file), first);
        forget_spent(&file, Some(&presented), read_from);
        assert_eq!(
            read_token(&file).as_deref(),
            Some("same-token"),
            "a grant stored again under a reused inode number was forgotten"
        );
    }

    /// Records every event's fields as text.
    struct Recorder(Arc<Mutex<Vec<String>>>);

    struct Text<'a>(&'a mut String);

    impl tracing::field::Visit for Text<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let _ = write!(self.0, "{}={value:?} ", field.name());
        }
    }

    impl tracing::Subscriber for Recorder {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut line = String::new();
            event.record(&mut Text(&mut line));
            self.0.lock().unwrap().push(line);
        }

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// The restore token's file stays out of every log line (the slice-D
    /// review's addendum): a log can travel where the state directory does not,
    /// and the path says where the bearer grant lies. That includes a token
    /// that cannot be written, whose error names the file (slice-G G1-2).
    #[test]
    fn no_log_line_names_the_restore_token_file() {
        let dir = tempfile::tempdir().unwrap();
        let malformed = dir.path().join("portal-restore-token");
        let unreadable = dir.path().join("a-directory");
        std::fs::write(&malformed, "two words").unwrap();
        std::fs::create_dir(&unreadable).unwrap();
        let lines = Arc::new(Mutex::new(Vec::new()));
        tracing::subscriber::with_default(Recorder(Arc::clone(&lines)), || {
            assert_eq!(read_token(&malformed), None);
            assert_eq!(read_token(&unreadable), None);
            forget_token(&unreadable);
            // The file is a directory: it cannot be opened for writing.
            remember_token(&unreadable, Some("a-token"));
            // Its directory would lie under a regular file: it cannot be made.
            remember_token(
                &malformed.join("sub").join("portal-restore-token"),
                Some("a-token"),
            );
        });
        let lines = lines.lock().unwrap();
        assert_eq!(lines.len(), 5, "{lines:?}");
        let root = dir.path().display().to_string();
        for line in lines.iter() {
            assert!(!line.contains(&root), "{line}");
        }
    }

    /// The owner's Revoke never loses to a restored start that settles its
    /// token at the same moment: it waits for the token lock that start
    /// holds from its read to its rename, so the grant it deletes does not
    /// come back. It also removes the spare file a killed write can leave,
    /// a bearer grant too (note of the portal-token re-check).
    #[test]
    fn a_revoke_waits_for_a_start_settling_its_token_and_leaves_no_spare() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("portal-restore-token");
        remember_token(&file, Some("old-token"));
        // A restored start, between its read and its rename.
        let settling = token_files();
        assert_eq!(read_token(&file).as_deref(), Some("old-token"));
        let (task_tx, task_rx) = std::sync::mpsc::channel();
        let revoke = {
            let file = file.clone();
            std::thread::spawn(move || {
                task_tx
                    .send(std::fs::read_link("/proc/thread-self").unwrap())
                    .unwrap();
                revoke_token(&file)
            })
        };
        // The start settles only once the Revoke is under way: when it has
        // finished (it took no lock) or sleeps (on the lock), never at a
        // guess of how long a thread takes to get there.
        let stat = Path::new("/proc")
            .join(task_rx.recv().unwrap())
            .join("stat");
        let sleeping = || {
            std::fs::read_to_string(&stat).is_ok_and(|stat| {
                stat.rsplit_once(") ")
                    .is_some_and(|(_, rest)| rest.starts_with('S'))
            })
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while !revoke.is_finished() && !sleeping() {
            assert!(
                Instant::now() < deadline,
                "the Revoke neither ended nor waited"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        replace_token(&file, Some("restored-token"));
        drop(settling);
        revoke.join().unwrap().unwrap();
        assert!(!file.exists(), "a revoked grant came back");
        let spare = spare_of(&file).unwrap();
        std::fs::write(&spare, "restored-token").unwrap();
        revoke_token(&file).unwrap();
        assert!(!spare.exists(), "a spare grant was left after Revoke");
    }

    fn bus_setup(bus: &FakeBus, token: Option<&Path>, clipboard: bool) -> Setup {
        Setup {
            bus: Bus::Address(bus.address.clone()),
            token_file: token.map(Path::to_owned),
            dialog_wait: Duration::from_secs(5),
            cancel: None,
            spare_remote: false,
            clipboard,
        }
    }

    /// With the switch off (`[services] wayland_clipboard`, the default) a
    /// session makes the calls it made before the clipboard existed, one for
    /// one, with the same token file: no `Clipboard` proxy, no
    /// `RequestClipboard`, no link.
    #[test]
    fn fake_bus_without_the_switch_no_clipboard_call_is_made() {
        let Some(bus) = FakeBus::start(Script::default()) else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("portal-restore-token");
        remember_token(&token, Some("old-token"));
        let (portal, opened) = Portal::open(bus_setup(&bus, Some(&token), false)).unwrap();
        assert!(!opened.clipboard);
        // `devices` = 3 in `Start`'s results: keyboard and pointer.
        assert!(opened.input);
        assert!(portal.take_clip_link().is_none());
        drop(opened);
        drop(portal);
        // Keyboard | pointer = 3, monitor = 1, the cursor embedded = 2: plain
        // `u` options on the wire. One monitor, never several, and the grant
        // kept until revoked (2) is asked for on SelectDevices only, as a
        // remote-desktop session must (ScreenCast.xml).
        assert_eq!(
            bus.calls(),
            [
                "RemoteDesktop.CreateSession",
                "RemoteDesktop.SelectDevices types=Some(3) persist_mode=Some(2) \
                 restore=Some(\"old-token\")",
                "ScreenCast.SelectSources types=Some(1) cursor_mode=Some(2) multiple=Some(false) \
                 persist_mode=None",
                "RemoteDesktop.Start",
                "ScreenCast.OpenPipeWireRemote",
                "Session.Close",
            ]
        );
        assert!(!bus.clipboard_proxy(), "a Clipboard proxy was made");
        assert_eq!(read_token(&token).as_deref(), Some(FRESH_TOKEN));
    }

    /// With the switch on, `RequestClipboard` comes after `SelectSources` and
    /// before `Start`, the only moment the portal takes it, and the link is
    /// handed out once.
    #[test]
    fn fake_bus_the_clipboard_is_asked_for_between_select_sources_and_start() {
        let Some(bus) = FakeBus::start(Script::default()) else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("portal-restore-token-2");
        let (portal, opened) = Portal::open(bus_setup(&bus, Some(&token), true)).unwrap();
        assert!(opened.clipboard);
        assert!(bus.clipboard_proxy());
        let link = portal.take_clip_link();
        assert!(link.is_some());
        assert!(
            portal.take_clip_link().is_none(),
            "the link is handed out once"
        );
        drop(opened);
        drop(portal);
        drop(link);
        assert_eq!(
            bus.calls(),
            [
                "RemoteDesktop.CreateSession",
                "RemoteDesktop.SelectDevices types=Some(3) persist_mode=Some(2) restore=None",
                "ScreenCast.SelectSources types=Some(1) cursor_mode=Some(2) multiple=Some(false) \
                 persist_mode=None",
                "Clipboard.RequestClipboard",
                "RemoteDesktop.Start",
                "ScreenCast.OpenPipeWireRemote",
                // Nothing was set: nothing is cleared.
                "Session.Close",
            ]
        );
        assert_eq!(read_token(&token).as_deref(), Some(FRESH_TOKEN));
    }

    /// A desktop that answers `Start` without `clipboard_enabled` (its
    /// dialog's clipboard choice off, or a token made without the clipboard)
    /// shares none, and one without the clipboard's portal is not asked; the
    /// screen is shared either way.
    #[test]
    fn fake_bus_a_desktop_that_shares_no_clipboard_still_shares_the_screen() {
        for (script, asked) in [
            (
                Script {
                    has_clipboard: true,
                    clipboard_enabled: false,
                    ..Script::default()
                },
                true,
            ),
            (
                Script {
                    has_clipboard: false,
                    clipboard_enabled: true,
                    ..Script::default()
                },
                false,
            ),
        ] {
            let Some(bus) = FakeBus::start(script.clone()) else {
                return;
            };
            let (portal, opened) = Portal::open(bus_setup(&bus, None, true)).unwrap();
            assert!(!opened.clipboard, "{script:?}");
            assert!(portal.take_clip_link().is_none(), "{script:?}");
            assert_eq!(opened.node_id, 42);
            drop(opened);
            drop(portal);
            let calls = bus.calls();
            assert_eq!(
                calls.contains(&"Clipboard.RequestClipboard".to_owned()),
                asked,
                "{calls:?}"
            );
            assert_eq!(calls.last().map(String::as_str), Some("Session.Close"));
        }
    }

    /// A clipboard link dropped while the session goes on (the services end,
    /// the screen is still shared) leaves the session working. The loop goes
    /// on taking the clipboard's signals off the bus, so more owner changes
    /// than zbus queues for one subscription (64; a full queue stops the
    /// connection's reader) do not stall the connection: each input call is
    /// answered before the next is made (an unanswered one would hold the
    /// next back for `INPUT_WAIT`), `Session.Close` is answered when the
    /// handle goes (unanswered, the drop would wait `CLOSE_WAIT`), and the
    /// desktop's own end of the session is seen. Nothing is read from the
    /// clipboard once the link is gone.
    #[test]
    fn fake_bus_a_dropped_clipboard_link_leaves_the_session_working() {
        for desktop_ends in [false, true] {
            let Some(bus) = FakeBus::start(Script::default()) else {
                return;
            };
            let (portal, opened) = Portal::open(bus_setup(&bus, None, true)).unwrap();
            assert!(opened.clipboard);
            let session = bus.session();
            let link = portal.take_clip_link().unwrap();
            link.active.send_replace(true);
            drop(link);
            for _ in 0..200 {
                bus.owner_changed(&session, &[clip::UTF8, clip::PLAIN], false);
            }
            let keys = |bus: &FakeBus| {
                bus.calls()
                    .iter()
                    .filter(|c| c.starts_with("RemoteDesktop.NotifyKeyboardKeycode"))
                    .count()
            };
            let sent = Instant::now();
            for pressed in [true, false, true, false] {
                portal.send(Call::Key { code: 30, pressed }).unwrap();
            }
            bus.wait_for("the input calls", |bus| keys(bus) == 4);
            assert!(
                sent.elapsed() < INPUT_WAIT,
                "{:?}: an input call went unanswered",
                sent.elapsed()
            );
            assert!(
                !bus.calls()
                    .iter()
                    .any(|c| c.starts_with("Clipboard.SelectionRead")),
                "{:?}",
                bus.calls()
            );
            if desktop_ends {
                bus.close_session(&session);
                bus.wait_for("the desktop's end to be seen", |_| portal.is_over());
                drop(opened);
                drop(portal);
                assert!(!bus.calls().contains(&"Session.Close".to_owned()));
            } else {
                let dropped = Instant::now();
                drop(opened);
                drop(portal);
                assert!(
                    dropped.elapsed() < CLOSE_WAIT,
                    "{:?}: Session.Close went unanswered",
                    dropped.elapsed()
                );
                assert_eq!(
                    bus.calls().last().map(String::as_str),
                    Some("Session.Close")
                );
            }
        }
    }

    /// When the session ends in a restored start (capture-input-ffi-1).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Ends {
        /// Never.
        Never,
        /// Before the open begins: it is over before `Start` is made.
        Before,
        /// As soon as the desktop has `Start`.
        AtStart,
    }

    /// Open a session on `bus`, the restore token file `token` holding what
    /// it holds, the dialog given `dialog_wait`, the session ending as
    /// `ends` says. The open's error, if it failed, and how long it took.
    fn open_ending(
        bus: &FakeBus,
        token: &Path,
        dialog_wait: Duration,
        ends: Ends,
    ) -> (Option<String>, Duration) {
        let (end, cancel) = watch::channel(ends == Ends::Before);
        let mut setup = bus_setup(bus, Some(token), false);
        setup.dialog_wait = dialog_wait;
        setup.cancel = Some(cancel);
        let began = Instant::now();
        let open = std::thread::spawn(move || match Portal::open(setup) {
            Ok(_) => None,
            Err(CaptureError::Unavailable(why)) => Some(why),
            Err(e) => Some(e.to_string()),
        });
        if ends == Ends::AtStart {
            bus.wait_for("Start", |bus| {
                bus.calls().contains(&"RemoteDesktop.Start".to_owned())
            });
            end.send_replace(true);
        }
        let failed = open.join().unwrap();
        (failed, began.elapsed())
    }

    fn bus_with(start_delay: Duration, start_response: u32) -> Option<FakeBus> {
        FakeBus::start(Script {
            start_delay,
            start_response,
            ..Script::default()
        })
    }

    /// capture-input-ffi-1: a session that ends while a restored start is
    /// under way does not cost the standing grant. The portal deleted the
    /// stored grant when `SelectDevices` looked the token up and stores it
    /// again only when `Start` succeeds, so the start is still waited for (a
    /// restore takes well under a second) and the token it returns is kept,
    /// the session being over or not. (One over before `SelectDevices` never
    /// presents the token:
    /// `fake_bus_a_session_over_before_the_open_presents_no_token`.) The
    /// fake restores in 1 s, well inside the grace, so that a test thread
    /// slow to see `Start` still ends the session before the restore answers.
    #[test]
    fn fake_bus_a_restored_start_whose_session_ends_keeps_the_grant() {
        let Some(bus) = bus_with(Duration::from_secs(1), 0) else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("portal-restore-token");
        remember_token(&token, Some("old-token"));
        let (failed, _) = open_ending(&bus, &token, Duration::from_secs(5), Ends::AtStart);
        let why = failed.expect("an open for a session that is over failed");
        assert!(why.contains("the session ended"), "{why}");
        assert_eq!(
            read_token(&token).as_deref(),
            Some(FRESH_TOKEN),
            "the grant was lost; calls {:?}",
            bus.calls()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&token).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // The session the portal started for nobody is closed at once.
        let calls = bus.calls();
        assert_eq!(
            calls[calls.len() - 2..],
            ["RemoteDesktop.Start answered", "Session.Close"]
        );
    }

    /// A session that is over before the token would be presented (a panic,
    /// the viewer gone) never presents it: no `SelectDevices`, so the portal
    /// neither takes the grant away nor shows its indicator or dialog for a
    /// session that is over, and the token file is left exactly as it was. A
    /// first run makes no call beyond `CreateSession` either.
    #[test]
    fn fake_bus_a_session_over_before_the_open_presents_no_token() {
        for restored in [true, false] {
            let Some(bus) = bus_with(Duration::from_millis(300), 0) else {
                return;
            };
            let dir = tempfile::tempdir().unwrap();
            let token = dir.path().join("portal-restore-token");
            if restored {
                remember_token(&token, Some("old-token"));
            }
            let (failed, _) = open_ending(&bus, &token, Duration::from_secs(5), Ends::Before);
            let why = failed.expect("an open for a session that is over failed");
            assert!(why.contains("the session ended"), "{restored}: {why}");
            assert_eq!(
                bus.calls(),
                ["RemoteDesktop.CreateSession", "Session.Close"],
                "{restored}"
            );
            assert_eq!(
                read_token(&token).as_deref(),
                restored.then_some("old-token"),
                "{restored}"
            );
        }
    }

    /// Open a restored session on `bus` and, once the desktop has `Start`,
    /// end the session when `end` says so, then do `meanwhile` to the token
    /// file. The open's error, if it failed.
    fn open_and_meanwhile(
        bus: &FakeBus,
        token: &Path,
        dialog_wait: Duration,
        end: bool,
        meanwhile: impl FnOnce(&Path),
    ) -> Option<String> {
        let (ender, cancel) = watch::channel(false);
        let mut setup = bus_setup(bus, Some(token), false);
        setup.dialog_wait = dialog_wait;
        setup.cancel = Some(cancel);
        let open = std::thread::spawn(move || Portal::open(setup).err().map(|e| e.to_string()));
        bus.wait_for("Start", |bus| {
            bus.calls().contains(&"RemoteDesktop.Start".to_owned())
        });
        if end {
            ender.send_replace(true);
        }
        meanwhile(token);
        open.join().unwrap()
    }

    /// A restored start never brings back a grant the owner revoked while it
    /// was under way (the window's Revoke deletes the file; here within the
    /// grace of a session that just ended): the token it returns is kept
    /// only while the file still holds the token it presented.
    #[test]
    fn fake_bus_a_restored_start_does_not_bring_back_a_revoked_grant() {
        let Some(bus) = bus_with(Duration::from_secs(1), 0) else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("portal-restore-token");
        remember_token(&token, Some("old-token"));
        let failed = open_and_meanwhile(&bus, &token, Duration::from_secs(5), true, |file| {
            std::fs::remove_file(file).unwrap();
        });
        let why = failed.expect("an open for a session that is over failed");
        assert!(why.contains("the session ended"), "{why}");
        assert!(
            bus.calls()
                .contains(&"RemoteDesktop.Start answered".to_owned()),
            "{:?}",
            bus.calls()
        );
        assert!(!token.exists(), "a revoked grant came back");
    }

    /// A restored start that nobody answers does not delete a token granted
    /// again while it waited (the window's Grant screen sharing): it forgets
    /// only the token it presented.
    #[test]
    fn fake_bus_a_restored_start_that_times_out_keeps_a_newer_grant() {
        let Some(bus) = bus_with(Duration::from_secs(30), 0) else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("portal-restore-token");
        remember_token(&token, Some("old-token"));
        let failed = open_and_meanwhile(&bus, &token, Duration::from_secs(1), false, |file| {
            remember_token(file, Some("newer-token"));
        });
        let why = failed.expect("the open failed");
        assert!(why.contains("nobody answered"), "{why}");
        assert_eq!(read_token(&token).as_deref(), Some("newer-token"));
    }

    /// A restored start whose session ended and that the desktop does not
    /// answer within [`RESTORE_GRACE`] (a dialog: the token was revoked, or
    /// the grant lost) is closed, and its token is forgotten: the lookup at
    /// `SelectDevices` took the grant away, and a session closed before
    /// `Start` succeeded never stores it again. Kept, the dead token would
    /// make readiness claim a grant and every later start count as restored.
    #[test]
    fn fake_bus_a_restored_start_that_outlasts_its_grace_forgets_the_spent_token() {
        let Some(bus) = bus_with(Duration::from_secs(30), 0) else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("portal-restore-token");
        remember_token(&token, Some("old-token"));
        let (failed, took) = open_ending(&bus, &token, Duration::from_secs(20), Ends::AtStart);
        let why = failed.expect("the open failed");
        assert!(why.contains("the session ended"), "{why}");
        assert!(took < RESTORE_GRACE + STEP_WAIT, "{took:?}");
        assert_eq!(read_token(&token), None, "a dead token was kept");
        assert!(!token.exists());
        assert_eq!(
            bus.calls().last().map(String::as_str),
            Some("Session.Close")
        );
    }

    /// A restored start nobody answers in time (the desktop showed its
    /// dialog, and nobody is at the desk) is closed and its token forgotten,
    /// as after a refusal: no grant stands behind it any more.
    #[test]
    fn fake_bus_a_restored_start_that_times_out_forgets_the_spent_token() {
        let Some(bus) = bus_with(Duration::from_secs(30), 0) else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("portal-restore-token");
        remember_token(&token, Some("old-token"));
        let (failed, took) = open_ending(&bus, &token, Duration::from_secs(1), Ends::Never);
        let why = failed.expect("the open failed");
        assert!(why.contains("nobody answered"), "{why}");
        assert!(took < Duration::from_secs(1) + STEP_WAIT, "{took:?}");
        assert_eq!(read_token(&token), None, "a dead token was kept");
        assert!(!token.exists());
        assert_eq!(
            bus.calls().last().map(String::as_str),
            Some("Session.Close")
        );
    }

    /// A start the portal refuses (declined at the dialog, or failed) is the
    /// portal's word that no grant is stored behind the token any more: the
    /// lookup at `SelectDevices` removed it, and only a successful `Start`
    /// stores it again. The spent token is forgotten, so the readiness row
    /// does not claim a grant; a first-run start keeps none either.
    #[test]
    fn fake_bus_a_start_the_portal_refuses_forgets_the_spent_token() {
        for (code, words) in [(1, "declined"), (2, "did not start")] {
            for restored in [true, false] {
                let Some(bus) = bus_with(Duration::ZERO, code) else {
                    return;
                };
                let dir = tempfile::tempdir().unwrap();
                let token = dir.path().join("portal-restore-token");
                if restored {
                    remember_token(&token, Some("old-token"));
                }
                let (failed, _) = open_ending(&bus, &token, Duration::from_secs(5), Ends::Never);
                let why = failed.expect("the open failed");
                assert!(why.contains(words), "{code} {restored}: {why}");
                assert!(!token.exists(), "{code} {restored}");
            }
        }
    }

    /// A restored start that failed here without the portal refusing it (an
    /// answer that cannot be read) leaves the token file: the portal may have
    /// started the session and stored the grant again under that token.
    #[test]
    fn fake_bus_a_restored_start_that_fails_here_leaves_the_token_file() {
        let Some(bus) = FakeBus::start(Script {
            start_garbled: true,
            ..Script::default()
        }) else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("portal-restore-token");
        remember_token(&token, Some("old-token"));
        let (failed, _) = open_ending(&bus, &token, Duration::from_secs(5), Ends::Never);
        let why = failed.expect("the open failed");
        assert!(why.contains("did not start"), "{why}");
        assert_eq!(read_token(&token).as_deref(), Some("old-token"));
    }

    /// The first-run rule (Security §10 Q3) is unchanged: with no token, a
    /// session that ends during the dialog stops the wait at once, closes the
    /// portal session (which takes the dialog down) and keeps no grant.
    #[test]
    fn fake_bus_a_first_run_start_whose_session_ends_keeps_no_grant() {
        for ends in [Ends::AtStart, Ends::Before] {
            let Some(bus) = bus_with(Duration::from_secs(2), 0) else {
                return;
            };
            let dir = tempfile::tempdir().unwrap();
            let token = dir.path().join("portal-restore-token");
            let (failed, took) = open_ending(&bus, &token, Duration::from_secs(5), ends);
            let why = failed.expect("the open failed");
            assert!(why.contains("the session ended"), "{ends:?}: {why}");
            assert!(took < Duration::from_secs(2), "{ends:?}: {took:?}");
            assert!(!token.exists(), "{ends:?}");
            let calls = bus.calls();
            assert_eq!(
                calls.contains(&"RemoteDesktop.Start".to_owned()),
                ends == Ends::AtStart,
                "{ends:?}: {calls:?}"
            );
            assert_eq!(calls.last().map(String::as_str), Some("Session.Close"));
        }
    }

    fn locking_bus(start_delay: Duration, start_response: u32) -> Option<FakeBus> {
        FakeBus::start(Script {
            start_delay,
            start_response,
            screen_saver: true,
            ..Script::default()
        })
    }

    /// capture-input-ffi-2: GNOME refuses remote access while its lock
    /// screen is up, restore token or not, and its portal says only "failed"
    /// (response 2, xdg-desktop-portal-gnome's `handle_create_session`). A
    /// start on a locked screen is refused as [`CaptureError::Locked`]
    /// before any portal call: no session, nothing shown, and the stored
    /// grant is not looked up, so it still holds once someone has unlocked.
    #[test]
    fn fake_bus_a_locked_screen_is_refused_before_any_portal_call() {
        for restored in [true, false] {
            let Some(bus) = locking_bus(Duration::ZERO, 0) else {
                return;
            };
            bus.lock_screen(true);
            let dir = tempfile::tempdir().unwrap();
            let token = dir.path().join("portal-restore-token");
            if restored {
                remember_token(&token, Some("old-token"));
            }
            let refused = Portal::open(bus_setup(&bus, Some(&token), false));
            assert!(
                matches!(&refused, Err(CaptureError::Locked)),
                "{restored}: {refused:?}"
            );
            // A blanked screen is refused the same way, so the words say
            // both (the idle blank puts GNOME's shield up, lock or not).
            let words = refused.err().unwrap().to_string();
            assert!(words.contains("locked or asleep"), "{words}");
            assert!(words.contains("wake or unlock"), "{words}");
            assert_eq!(bus.calls(), Vec::<String>::new(), "{restored}");
            assert!(bus.lock_queries() > 0, "{restored}");
            assert_eq!(
                read_token(&token).as_deref(),
                restored.then_some("old-token"),
                "{restored}"
            );
            // Unlocked, the same start goes through.
            bus.lock_screen(false);
            let (portal, opened) = Portal::open(bus_setup(&bus, Some(&token), false)).unwrap();
            drop(opened);
            drop(portal);
            assert_eq!(
                read_token(&token).as_deref(),
                Some(FRESH_TOKEN),
                "{restored}"
            );
        }
    }

    /// A screen that locks while `Start` waits (the desktop then refuses it,
    /// or nobody can answer its dialog) is told as [`CaptureError::Locked`],
    /// not as a bare failure or an unanswered dialog; the token is treated
    /// exactly as for any start refused or not answered (forgotten: the
    /// lookup at `SelectDevices` took the grant away).
    #[test]
    fn fake_bus_a_screen_locked_during_the_start_is_told_as_locked() {
        // (how long `Start` takes, its response, the dialog's wait)
        let cases = [
            (Duration::from_secs(2), 2, Duration::from_secs(10)),
            (Duration::from_secs(30), 0, Duration::from_secs(2)),
        ];
        for (start_delay, response, dialog_wait) in cases {
            for restored in [true, false] {
                let Some(bus) = locking_bus(start_delay, response) else {
                    return;
                };
                let dir = tempfile::tempdir().unwrap();
                let token = dir.path().join("portal-restore-token");
                if restored {
                    remember_token(&token, Some("old-token"));
                }
                let mut setup = bus_setup(&bus, Some(&token), false);
                setup.dialog_wait = dialog_wait;
                let open = std::thread::spawn(move || Portal::open(setup).err());
                bus.wait_for("Start", |bus| {
                    bus.calls().contains(&"RemoteDesktop.Start".to_owned())
                });
                bus.lock_screen(true);
                let failed = open.join().unwrap();
                let case = format!("{response} {restored}");
                assert!(
                    matches!(failed, Some(CaptureError::Locked)),
                    "{case}: {failed:?}"
                );
                assert!(!token.exists(), "{case}");
                assert_eq!(
                    bus.calls().last().map(String::as_str),
                    Some("Session.Close"),
                    "{case}"
                );
            }
        }
    }

    /// A session that ended while `Start` waited is told as ended, even
    /// when the screen locked meanwhile: the person who ended it is told
    /// nothing about the host's screen.
    #[test]
    fn fake_bus_an_ended_session_on_a_locking_screen_is_told_as_ended() {
        let Some(bus) = locking_bus(Duration::from_secs(30), 0) else {
            return;
        };
        let (end, over) = watch::channel(false);
        let mut setup = bus_setup(&bus, None, false);
        setup.cancel = Some(over);
        let open = std::thread::spawn(move || Portal::open(setup).err());
        bus.wait_for("Start", |bus| {
            bus.calls().contains(&"RemoteDesktop.Start".to_owned())
        });
        bus.lock_screen(true);
        end.send(true).unwrap();
        let failed = open.join().unwrap();
        assert!(
            matches!(&failed, Some(CaptureError::Unavailable(why)) if why.contains("the session ended")),
            "{failed:?}"
        );
    }

    /// A screen that locks while `CreateSession` is under way (the desktop
    /// then refuses it) is told as [`CaptureError::Locked`] as well.
    #[test]
    fn fake_bus_a_session_refused_on_a_screen_that_locked_is_told_as_locked() {
        let Some(bus) = FakeBus::start(Script {
            screen_saver: true,
            create_locks: true,
            ..Script::default()
        }) else {
            return;
        };
        let failed = Portal::open(bus_setup(&bus, None, false)).err();
        assert!(matches!(failed, Some(CaptureError::Locked)), "{failed:?}");
        assert_eq!(bus.calls(), ["RemoteDesktop.CreateSession"]);
        assert!(bus.lock_queries() >= 2, "{}", bus.lock_queries());
    }

    /// Asking about the lock screen never starts a service: wherever
    /// gnome-shell is installed `org.gnome.ScreenSaver` has a service file,
    /// which a bus without the name (a desktop that is not GNOME) would
    /// otherwise launch. Here a bus of its own carries such a file, whose
    /// program leaves a mark: unanswered, the lock is unknown, at once, and
    /// nothing was started.
    #[test]
    fn the_lock_screen_is_asked_without_starting_a_service() {
        use std::io::BufRead as _;

        let dir = tempfile::tempdir().unwrap();
        let services = dir.path().join("services");
        std::fs::create_dir(&services).unwrap();
        let started = dir.path().join("started");
        std::fs::write(
            services.join("org.gnome.ScreenSaver.service"),
            format!(
                "[D-BUS Service]\nName=org.gnome.ScreenSaver\nExec=/usr/bin/touch {}\n",
                started.display()
            ),
        )
        .unwrap();
        let config = dir.path().join("bus.conf");
        std::fs::write(
            &config,
            format!(
                "<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\" \
                 \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\n<busconfig>\
                 <type>session</type><listen>unix:path={}</listen><servicedir>{}</servicedir>\
                 <policy context=\"default\"><allow send_destination=\"*\" eavesdrop=\"true\"/>\
                 <allow eavesdrop=\"true\"/><allow own=\"*\"/></policy></busconfig>",
                dir.path().join("bus").display(),
                services.display()
            ),
        )
        .unwrap();
        let spawned = std::process::Command::new("dbus-daemon")
            .arg(format!("--config-file={}", config.display()))
            .args(["--nofork", "--print-address=1"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn();
        let mut daemon = match spawned {
            Ok(daemon) => daemon,
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && std::env::var_os("TORNECT_FAKE_BUS").is_none() =>
            {
                return;
            }
            Err(e) => panic!("dbus-daemon runs (this test needs it on the PATH): {e}"),
        };
        let mut address = String::new();
        std::io::BufReader::new(daemon.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let asked = Instant::now();
        let locked = runtime.block_on(async {
            let bus = Bus::Address(address.trim().to_owned());
            let connection = connect(&bus).await.unwrap();
            screen_locked(&connection).await
        });
        let took = asked.elapsed();
        std::thread::sleep(Duration::from_millis(300));
        let _ = daemon.kill();
        let _ = daemon.wait();
        assert_eq!(locked, None);
        assert!(took < LOCK_WAIT, "{took:?}");
        assert!(
            !started.exists(),
            "asking started the screen saver's service"
        );
    }

    /// The desktop's `Session.Closed` is watched from before the desktop is
    /// asked anything: a close while `Start` waits (a lock, "Stop sharing"
    /// at once after the dialog) ends the session as soon as it is handed
    /// over, not only when its handles go (note c of the portal update's
    /// security review). The token is settled by `Start`'s answer, as
    /// before.
    #[test]
    fn fake_bus_a_close_during_the_start_is_not_missed() {
        let Some(bus) = bus_with(Duration::from_secs(1), 0) else {
            return;
        };
        let setup = bus_setup(&bus, None, false);
        let open = std::thread::spawn(move || Portal::open(setup));
        bus.wait_for("Start", |bus| {
            bus.calls().contains(&"RemoteDesktop.Start".to_owned())
        });
        bus.close_session(&bus.session());
        let (portal, opened) = open.join().unwrap().expect("Start answered");
        bus.wait_for("the desktop's close to be seen", |_| portal.is_over());
        drop(opened);
        drop(portal);
        assert!(!bus.calls().contains(&"Session.Close".to_owned()));
    }

    /// Only the portal ends the session: a `Session.Closed` that another
    /// program on the session bus sends straight to the host's connection
    /// (a unicast signal is delivered whatever the match rules, and zbus
    /// cannot check a well-known sender by itself) is ignored.
    #[test]
    fn fake_bus_a_forged_close_from_another_peer_is_ignored() {
        let Some(bus) = bus_with(Duration::ZERO, 0) else {
            return;
        };
        let (portal, opened) = Portal::open(bus_setup(&bus, None, false)).unwrap();
        let session = bus.session();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let sent = runtime.block_on(async {
            let forger = zbus::connection::Builder::address(bus.address.as_str())
                .build()
                .await
                .unwrap();
            let daemon = zbus::fdo::DBusProxy::new(&forger).await.unwrap();
            let me = forger.unique_name().unwrap().to_string();
            let portal_owner = daemon
                .get_name_owner("org.freedesktop.portal.Desktop".try_into().unwrap())
                .await
                .unwrap()
                .to_string();
            let details: std::collections::HashMap<&str, zbus::Variant<'_>> =
                std::collections::HashMap::new();
            let mut sent = Vec::new();
            for name in daemon.list_names().await.unwrap() {
                let name = name.to_string();
                if name.starts_with(':') && name != me && name != portal_owner {
                    forger
                        .emit_signal(
                            Some(name.as_str()),
                            session.as_str(),
                            "org.freedesktop.portal.Session",
                            "Closed",
                            &details,
                        )
                        .await
                        .unwrap();
                    sent.push(name);
                }
            }
            sent
        });
        std::thread::sleep(Duration::from_millis(500));
        let over = portal.is_over();
        // The portal's own close still ends it.
        bus.close_session(&session);
        bus.wait_for("the portal's close to be seen", |_| portal.is_over());
        drop(opened);
        drop(portal);
        assert!(!sent.is_empty());
        assert!(!over, "a peer that is not the portal ended the session");
    }

    /// A dialog nobody answers in time, on a screen that is not locked (or
    /// a desktop that cannot say), is [`CaptureError::NotAnswered`], so the
    /// viewer can be told to have someone answer it.
    #[test]
    fn fake_bus_an_unanswered_dialog_is_told_as_not_answered() {
        for screen_saver in [true, false] {
            let Some(bus) = FakeBus::start(Script {
                start_delay: Duration::from_secs(30),
                screen_saver,
                ..Script::default()
            }) else {
                return;
            };
            let mut setup = bus_setup(&bus, None, false);
            setup.dialog_wait = Duration::from_secs(1);
            let failed = Portal::open(setup).err();
            assert!(
                matches!(failed, Some(CaptureError::NotAnswered(wait)) if wait == Duration::from_secs(1)),
                "{screen_saver}: {failed:?}"
            );
        }
    }

    /// The live check of capture-input-ffi-1 (`docs/VERIFICATION.md`), on a
    /// desktop whose grant is already kept: an open whose session is over
    /// before it begins presents no token, so it fails as a session that
    /// ended, leaves the token file exactly as it was, and a second start
    /// then opens with no dialog. **No dialog may appear**; one that does
    /// means the grant was lost (press Cancel). (A session that ends during
    /// `Start`, which the grace keeps the grant for, is checked on the fake
    /// portal only.)
    /// Run at the desktop, with its session environment, after the first-run
    /// grant in the same home:
    ///
    /// ```text
    /// TORNECT_HOME=$PWD/target/tornect-test/ffi1-host \
    ///   cargo test --workspace -- --ignored --nocapture live_portal_restore_survives
    /// ```
    #[test]
    #[ignore = "opens a real portal session twice: the grant must be kept in TORNECT_HOME first"]
    #[allow(clippy::print_stderr)] // the live test reports what it saw
    fn live_portal_restore_survives_a_session_that_ends() {
        let home = std::env::var_os(tornect_core::paths::HOME_ENV)
            .expect("TORNECT_HOME names the home whose grant is kept");
        let file =
            tornect_core::Paths::from_home(PathBuf::from(home)).portal_restore_token_for(false);
        let before = read_token(&file).expect("a kept grant (Grant screen sharing first)");
        let modified = |file: &Path| std::fs::metadata(file).and_then(|m| m.modified()).ok();
        let written_before = modified(&file);
        let setup = |cancel| Setup {
            bus: Bus::Session,
            token_file: Some(file.clone()),
            dialog_wait: Duration::from_secs(30),
            cancel,
            spare_remote: false,
            clipboard: false,
        };
        // The session is over before the open begins: the token is never
        // presented.
        let (_end, over) = watch::channel(true);
        let began = Instant::now();
        let ended = Portal::open(setup(Some(over)));
        let took = began.elapsed();
        let after = read_token(&file);
        eprintln!(
            "ended open: {:?} in {:.2} s; token kept: {}, same token: {}, file rewritten: {}",
            ended.as_ref().err(),
            took.as_secs_f64(),
            after.is_some(),
            after.as_deref() == Some(before.as_str()),
            modified(&file) != written_before
        );
        assert!(ended.is_err(), "an open for a session that is over started");
        assert_eq!(after, Some(before), "the grant's token was changed or lost");
        assert_eq!(
            modified(&file),
            written_before,
            "the token file was rewritten"
        );
        let began = Instant::now();
        let (portal, opened) = Portal::open(setup(None)).expect("the second start restores");
        eprintln!(
            "LIVE RESTORE CHECK second start in {:.2} s, input={}",
            began.elapsed().as_secs_f64(),
            opened.input
        );
        drop(opened);
        drop(portal);
    }

    /// A call queued after the session is over is refused, not lost silently.
    #[test]
    fn input_after_the_session_is_over_is_refused() {
        let (portal, _rx) = Portal::detached(1);
        let key = Call::Key {
            code: 30,
            pressed: true,
        };
        portal.send(key).unwrap();
        // The queue is full (capacity 1): dropped, and said so.
        assert!(
            matches!(portal.send(key), Err(InputError::Inject(m)) if m.contains("not keeping up"))
        );
        portal.over.store(true, Ordering::SeqCst);
        assert!(matches!(portal.send(key), Err(InputError::Inject(m)) if m.contains("over")));
    }
}
