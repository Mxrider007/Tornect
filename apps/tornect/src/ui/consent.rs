//! The window's side of the two consent seams, replacing the terminal's
//! (`crate::prompt`) when the GUI runs: [`GuiConsent`] is the host's
//! pairing and session popups (`docs/UI_PLAN.md` §6.1, §6.2) and the
//! unattended "Ask before starting" popup (§B.8.6.3), and [`GuiPairingUi`]
//! the client's code comparison. The block window's Block answers through
//! [`Popups`] too (`super::block`).
//!
//! A popup is on screen exactly as long as its question is open. It is taken
//! down when it is answered, when the handshake stops waiting for it (the
//! FSM's popup timeout drops the future, and an unanswered popup ends as the
//! FSM's `POPUP_TIMEOUT` refusal), and when it is **withdrawn**: a kill (Stop,
//! `tornect panic`) or another session going live while it is open answers
//! it as a refusal at once. Before, the popup stayed up until answered and
//! only its accept was refused (the SLICE-B1 B1-3 / B2-5 residual).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::{oneshot, watch};
use tornect_core::TornectId;
use tornect_core::levels::{Availability, Elevation};
use tornect_core::session_log::SessionMode;
use tornect_signal::consent::{GrantId, LocalAllow};
use tornect_signal::fsm::client::ClientPairingUi;
use tornect_signal::fsm::host::KillSwitch;
use tornect_signal::fsm::timeouts;
use tornect_signal::pairing::{
    BoxFuture, Consent, PairDecision, PairingPeer, SessionDecision, SessionRequestSummary,
    TrustedPeer,
};

use super::model::{
    BlockRequest, ClientStage, Confirm, Popup, PopupKind, Recognition, Shared, SheetLevels, Wake,
};
use super::recognize::{GoneOnDrop, Recognizer};

/// How long the client's user has to say whether the codes matched for the
/// session to follow: the host gives the client 60 s after `PAIR_ACCEPT` to
/// ask for its session, and the answer still has to cross Tor (as
/// `crate::prompt` does).
pub const CONFIRM_TIMEOUT: Duration = Duration::from_secs(50);

/// How long the code question stays up at most. It outlives the host's wait
/// ([`CONFIRM_TIMEOUT`]) so that it cannot run out unseen: the window never
/// takes the focus (SLICE-E E1-1), so its card can sit behind another window.
/// The host paired this device when its user accepted, so a late "the codes
/// match" still pairs this computer, and only the session has to be asked for
/// again.
pub const CONFIRM_LIMIT: Duration = Duration::from_secs(600);

/// How the client's code question ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeCheck {
    /// The codes match, answered while the host still waited.
    Matched,
    /// The codes match, answered after the host's wait: this computer pinned
    /// the host, but its session request is likely too late.
    MatchedLate,
    /// The codes differ.
    Differ,
    /// Nobody answered before the question closed.
    Unanswered,
}

/// Where an answer goes.
enum Answer {
    Pair {
        tx: oneshot::Sender<PairDecision>,
        /// The code this computer shows (and, when the alarm fired, hides).
        sas: String,
        /// The look-alike alarm fired: only the typed code pairs (W-B3).
        typed_only: bool,
        /// The name the device declared: what an accept without a label pins.
        declared: String,
        /// The key is pinned already (a re-pair): the store keeps its label.
        pinned: bool,
    },
    Session(oneshot::Sender<SessionDecision>),
    Confirm(oneshot::Sender<bool>),
    /// "Ask before starting": `true` allows.
    Ask(oneshot::Sender<bool>),
    /// The block window's Block.
    Block(oneshot::Sender<()>),
}

/// What the app has reported about the block windows of one request
/// (§B.8.6.3): a window counts as shown only once it drew its first frame,
/// never because it was created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BlockSurfaces {
    /// No window drew yet, and not every one failed to open.
    Waiting,
    /// A window of the request drew its first frame.
    Drew,
    /// None of the request's windows could be opened.
    Failed,
}

/// The open questions and their answer channels.
pub struct Popups {
    shared: Arc<Shared>,
    next: AtomicU64,
    answers: Mutex<HashMap<u64, Answer>>,
    /// Where the app's reports on each open block window go.
    block_surfaces: Mutex<HashMap<u64, watch::Sender<BlockSurfaces>>>,
    /// Tests: every block window counts as drawn as soon as it opens.
    #[cfg(test)]
    draw_at_once: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for Popups {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Popups").finish_non_exhaustive()
    }
}

impl Popups {
    /// No question open yet.
    #[must_use]
    pub fn new(shared: Arc<Shared>) -> Arc<Self> {
        Arc::new(Self {
            shared,
            next: AtomicU64::new(1),
            answers: Mutex::new(HashMap::new()),
            block_surfaces: Mutex::new(HashMap::new()),
            #[cfg(test)]
            draw_at_once: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// The model the questions are shown in.
    #[must_use]
    pub fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    fn take(&self, id: u64) -> Option<Answer> {
        self.answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id)
    }

    /// The host user's answer to pairing popup `id`; `false` when it is no
    /// longer open.
    ///
    /// On a sheet whose look-alike alarm fired, an accept is a refusal: only
    /// the code typed from the other device pairs there
    /// ([`Popups::answer_pairing_code`]; §B.6.1 W-B3).
    ///
    /// An accept whose label may not be pinned (it would put device words in
    /// the name slot, or imitate a sheet's lines: `words::label_refusal`) is a
    /// refusal too; the sheet never offers one.
    pub fn answer_pairing(&self, id: u64, decision: PairDecision) -> bool {
        match self.take(id) {
            Some(Answer::Pair {
                tx,
                typed_only,
                declared,
                pinned,
                ..
            }) => {
                let decision = match decision {
                    PairDecision::Accept { .. } if typed_only => PairDecision::Reject,
                    PairDecision::Accept { label }
                        if !pinnable(label.as_deref(), &declared, pinned) =>
                    {
                        PairDecision::Reject
                    }
                    other => other,
                };
                tx.send(decision).is_ok()
            }
            _ => false,
        }
    }

    /// The code the host user typed on pairing sheet `id`, from the other
    /// device's screen: this computer compares it with its own code. The
    /// same six digits pair (as `label`, if one was typed); anything else
    /// refuses, a refusal like any other (it counts toward the temp-ban).
    ///
    /// Only a sheet whose alarm fired takes a typed code: anywhere else this
    /// computer's own code is on the screen, so typed digits prove nothing,
    /// and only the armed pointer click pairs. There the code is ignored and
    /// the sheet stays open (`false`).
    pub fn answer_pairing_code(&self, id: u64, code: &str, label: Option<String>) -> bool {
        let answer = {
            let mut answers = self.answers.lock().unwrap_or_else(PoisonError::into_inner);
            if !matches!(
                answers.get(&id),
                Some(Answer::Pair {
                    typed_only: true,
                    ..
                })
            ) {
                return false;
            }
            answers.remove(&id)
        };
        match answer {
            Some(Answer::Pair {
                tx,
                sas,
                declared,
                pinned,
                ..
            }) => {
                let decision =
                    if same_code(code, &sas) && pinnable(label.as_deref(), &declared, pinned) {
                        PairDecision::Accept { label }
                    } else {
                        PairDecision::Reject
                    };
                tx.send(decision).is_ok()
            }
            _ => false,
        }
    }

    /// The host user's answer to session popup `id`. An answer that allows
    /// the session marks the screen as shared in the model before it goes
    /// out, so the window hides what it hides while sharing from the click
    /// on: before the accept is sent, and so before any picture can leave.
    pub fn answer_session(&self, id: u64, decision: SessionDecision) -> bool {
        match self.take(id) {
            Some(Answer::Session(tx)) => {
                if matches!(
                    decision,
                    SessionDecision::AllowOnce
                        | SessionDecision::AllowOnceViewOnly
                        | SessionDecision::AllowOnceAdmin
                ) {
                    self.shared.update(|m| m.accepted = Some(Instant::now()));
                }
                tx.send(decision).is_ok()
            }
            _ => false,
        }
    }

    /// The client user's answer to code question `id`.
    pub fn answer_confirm(&self, id: u64, matched: bool) -> bool {
        match self.take(id) {
            Some(Answer::Confirm(tx)) => tx.send(matched).is_ok(),
            _ => false,
        }
    }

    /// The host user's answer to "Ask before starting" popup `id` (§B.8.6.3):
    /// `true` allows the request to go on to its block window.
    pub fn answer_ask(&self, id: u64, allow: bool) -> bool {
        match self.take(id) {
            Some(Answer::Ask(tx)) => tx.send(allow).is_ok(),
            _ => false,
        }
    }

    /// Block, in the block window of request `id` (§B.8.6.3); `false` when that
    /// window has ended.
    pub fn answer_block(&self, id: u64) -> bool {
        match self.take(id) {
            Some(Answer::Block(tx)) => tx.send(()).is_ok(),
            _ => false,
        }
    }

    /// Show the block window of `label`'s request until `ends_at`: the window is
    /// up while the returned guard lives, the first receiver resolves on Block,
    /// and the second carries what the app reports of the request's windows
    /// ([`Popups::block_drew`], [`Popups::block_failed`]). Where the session
    /// may be `control`, the window says what control also gives here.
    pub(super) fn open_block(
        &self,
        label: &str,
        ends_at: Instant,
        control: bool,
    ) -> (
        OnScreen<'_>,
        oneshot::Receiver<()>,
        watch::Receiver<BlockSurfaces>,
    ) {
        let (tx, rx) = oneshot::channel();
        let (reports, surfaces) = watch::channel(BlockSurfaces::Waiting);
        #[cfg(test)]
        if self.draw_at_once.load(Ordering::Relaxed) {
            reports.send_replace(BlockSurfaces::Drew);
        }
        let label = label.to_owned();
        // The report channel is in place before the app can see the request.
        let shown = self.open_registered(
            Answer::Block(tx),
            |id| {
                self.block_surfaces
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(id, reports);
            },
            |id, m| {
                // What control also gives, from the settings saved now.
                let offered = m.services_offered();
                let services =
                    control && (offered.clipboard || offered.receive_files || offered.browse_files);
                m.blocks.push(BlockRequest {
                    id,
                    label,
                    ends_at,
                    services,
                });
            },
        );
        (shown, rx, surfaces)
    }

    /// The app drew the first frame of a block window of request `id`
    /// (§B.8.6.3): that request's window was shown.
    pub fn block_drew(&self, id: u64) {
        self.report_block(id, BlockSurfaces::Drew);
    }

    /// None of request `id`'s block windows could be opened (§B.8.6.3).
    pub fn block_failed(&self, id: u64) {
        self.report_block(id, BlockSurfaces::Failed);
    }

    /// The first report for an open block window stands; a later one, and one
    /// for a window that has ended, changes nothing.
    fn report_block(&self, id: u64, what: BlockSurfaces) {
        if let Some(reports) = self
            .block_surfaces
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&id)
        {
            reports.send_if_modified(|now| {
                let first = *now == BlockSurfaces::Waiting;
                if first {
                    *now = what;
                }
                first
            });
        }
    }

    /// Tests: count every block window opened from now on as drawn, as the
    /// app reports its first frame.
    #[cfg(test)]
    pub(super) fn draw_blocks_at_once(&self) {
        self.draw_at_once.store(true, Ordering::Relaxed);
    }

    fn open(
        &self,
        answer: Answer,
        show: impl FnOnce(u64, &mut super::model::Model),
    ) -> OnScreen<'_> {
        self.open_registered(answer, |_| {}, show)
    }

    fn open_registered(
        &self,
        answer: Answer,
        register: impl FnOnce(u64),
        show: impl FnOnce(u64, &mut super::model::Model),
    ) -> OnScreen<'_> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, answer);
        register(id);
        self.shared.update(|m| show(id, m));
        self.shared.wake(Wake::Attention);
        OnScreen { popups: self, id }
    }
}

/// A question on screen; dropping it takes the question down, however it
/// ended: answered, withdrawn, timed out, or its task cancelled.
pub(super) struct OnScreen<'a> {
    popups: &'a Popups,
    id: u64,
}

impl Drop for OnScreen<'_> {
    fn drop(&mut self) {
        let id = self.id;
        drop(self.popups.take(id));
        drop(
            self.popups
                .block_surfaces
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&id),
        );
        self.popups.shared.update(|m| {
            m.popups.retain(|p| p.id != id);
            m.recognition.remove(&id);
            m.levels.remove(&id);
            m.admin_confirm.remove(&id);
            m.admin_not_given.remove(&id);
            m.paired_recently.remove(&id);
            m.sheet_screens.remove(&id);
            m.blocks.retain(|b| b.id != id);
            if m.confirm.as_ref().is_some_and(|c| c.id == id) {
                m.confirm = None;
            }
        });
    }
}

/// What takes an open host popup down before it is answered.
#[derive(Clone)]
pub struct Withdraw {
    /// Any kill: the Stop button, `tornect panic`, shutting down.
    pub kill: KillSwitch,
    /// Bumped each time a session goes live on this host.
    pub started: watch::Receiver<u64>,
    /// Whether a session is live or reserved right now (`SessionActivity`).
    pub live: Arc<dyn Fn() -> bool + Send + Sync>,
}

impl Withdraw {
    /// Resolves once the popup opened now must go: a kill after this call, or
    /// a session going live after it. Returns at once when a session is
    /// already live (the FSM refuses popups then, but one can go live between
    /// its check and the popup).
    fn armed(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut guard = self.kill.arm();
        let mut started = self.started.clone();
        started.borrow_and_update();
        let live_now = (self.live)();
        async move {
            if live_now {
                return;
            }
            tokio::select! {
                _ = guard.killed() => {}
                changed = started.changed() => {
                    if changed.is_err() {
                        // No sink left to say so: only a kill takes it down.
                        guard.killed().await;
                    }
                }
            }
        }
    }
}

/// Whether an accept may pin its label: `label`, or without one the name
/// the device declared. A re-pair keeps the label pinned before, so it is
/// not checked again.
fn pinnable(label: Option<&str>, declared: &str, pinned: bool) -> bool {
    pinned || tornect_core::words::label_refusal(label.unwrap_or(declared)).is_none()
}

/// Whether `typed` is the six digits of `sas` (spaces ignored).
fn same_code(typed: &str, sas: &str) -> bool {
    let digits =
        |s: &str| -> String { s.chars().filter(|c| !c.is_whitespace()).collect::<String>() };
    let (typed, sas) = (digits(typed), digits(sas));
    typed.len() == 6 && typed.bytes().all(|b| b.is_ascii_digit()) && typed == sas
}

/// Counts the screens a session on this computer could show (see
/// [`GuiConsent::with_screens`]).
pub type ScreenCount = Arc<dyn Fn() -> usize + Send + Sync>;

/// The host's popups in the window.
pub struct GuiConsent {
    popups: Arc<Popups>,
    withdraw: Withdraw,
    /// The device words and the look-alike alarm (§B.6.1); without them the
    /// sheets show neither.
    words: Option<Arc<Recognizer>>,
    /// Counts the screens a session could show; without it a session sheet
    /// asks for "this screen".
    screens: Option<ScreenCount>,
}

impl GuiConsent {
    /// Popups shown through `popups`, withdrawn on `withdraw`.
    #[must_use]
    pub fn new(popups: Arc<Popups>, withdraw: Withdraw) -> Self {
        Self {
            popups,
            withdraw,
            words: None,
            screens: None,
        }
    }

    /// A session sheet counts the screens a session could show with `count`
    /// as it opens, off the network task (it may ask the X server or
    /// Windows), and with two or more asks for "this computer's N screens"
    /// (decision M1-75 (3)): the viewer can switch between them.
    #[must_use]
    pub fn with_screens(mut self, count: ScreenCount) -> Self {
        self.screens = Some(count);
        self
    }

    /// The sheets show device words and run the look-alike alarm: a pairing
    /// sheet's key is derived (paced) before the sheet is shown, off the
    /// network task, after the pairing rate limiter admitted the request.
    #[must_use]
    pub fn with_words(mut self, words: Arc<Recognizer>) -> Self {
        self.words = Some(words);
        self
    }
}

impl Consent for GuiConsent {
    fn pairing<'a>(&'a self, peer: &'a PairingPeer, sas: &'a str) -> BoxFuture<'a, PairDecision> {
        let withdrawn = self.withdraw.armed();
        Box::pin(async move {
            let deadline = Instant::now() + timeouts::POPUP;
            let mut withdrawn = std::pin::pin!(withdrawn);
            // The device words and the alarm, before the sheet is shown: the
            // FSM's limiter admitted this request; the derivation runs off
            // the network task, paced for a key nobody saved (W-B5).
            // Set when this answer is dropped — withdrawn, timed out by the
            // FSM, or the stream gone — so a derivation still queued on the
            // pacer never runs for a sheet nobody will see (F-3).
            let gone = GoneOnDrop::default();
            let seen = match &self.words {
                None => None,
                Some(words) => {
                    let words = Arc::clone(words);
                    let (device, name) = (peer.device, peer.name.clone());
                    let pinned = peer.pinned_label.is_some();
                    let flag = gone.flag();
                    let derived = tokio::task::spawn_blocking(move || {
                        words.pairing_sheet_unless(&flag, &device, &name, pinned)
                    });
                    // Neither a withdrawal nor a failed derivation is the
                    // owner's answer (finding app-ui-consent-2): never
                    // counted toward the temp-ban.
                    tokio::select! {
                        biased;
                        () = &mut withdrawn => return PairDecision::Withdrawn,
                        derived = derived => match derived {
                            Ok(Some(seen)) => Some(seen),
                            // No words, no alarm verdict: nothing is asked.
                            Ok(None) | Err(_) => return PairDecision::NotAsked,
                        },
                    }
                }
            };
            let typed_only = seen.as_ref().is_some_and(Recognition::typed_only);
            let (tx, rx) = oneshot::channel();
            let kind = PopupKind::Pairing {
                name: peer.name.clone(),
                fingerprint: peer.fingerprint.clone(),
                sas: sas.to_owned(),
                pinned: peer.pinned_label.clone(),
            };
            let answer = Answer::Pair {
                tx,
                sas: sas.to_owned(),
                typed_only,
                declared: peer.name.clone(),
                pinned: peer.pinned_label.is_some(),
            };
            let _on_screen = self.popups.open(answer, |id, m| {
                if let Some(seen) = seen {
                    m.recognition.insert(id, seen);
                }
                m.popups.push(Popup { id, kind, deadline });
            });
            // A withdrawal wins over an answer given at the same moment. A
            // sheet taken away without an answer was answered by nobody.
            tokio::select! {
                biased;
                () = withdrawn => PairDecision::Withdrawn,
                answer = rx => answer.unwrap_or(PairDecision::NotAsked),
            }
        })
    }

    fn session<'a>(
        &'a self,
        peer: &'a TrustedPeer,
        _: &'a SessionRequestSummary,
    ) -> BoxFuture<'a, SessionDecision> {
        self.session_sheet(peer, None, None)
    }

    fn session_at<'a>(
        &'a self,
        peer: &'a TrustedPeer,
        _: &'a SessionRequestSummary,
        levels: &'a Availability,
    ) -> BoxFuture<'a, SessionDecision> {
        self.session_sheet(peer, Some(SheetLevels::of(levels)), None)
    }

    fn session_again<'a>(
        &'a self,
        peer: &'a TrustedPeer,
        _: &'a SessionRequestSummary,
        levels: &'a Availability,
        left: Duration,
    ) -> BoxFuture<'a, SessionDecision> {
        self.session_sheet(peer, Some(SheetLevels::of(levels)), Some(left))
    }
}

/// "Ask before starting" (§B.8.6.3, `AwaitLocalAllow`): a sheet with Deny and
/// Allow only, naming administrator access for an admin grant (r7) and, where
/// the session may be control, what control also gives (the services design
/// §7.4); taken down, as a refusal, when `timeout` ends or it is withdrawn (a
/// kill, or a session going live).
impl LocalAllow for GuiConsent {
    /// Without the session's mode the sheet names no service (the state
    /// machine always says the mode, through [`LocalAllow::ask_for`]).
    fn ask_at<'a>(
        &'a self,
        who: &'a GrantId,
        label: &'a str,
        level: Elevation,
        timeout: Duration,
    ) -> BoxFuture<'a, bool> {
        self.ask_for(who, label, level, SessionMode::ViewOnly, timeout)
    }

    fn ask_for<'a>(
        &'a self,
        _: &'a GrantId,
        label: &'a str,
        level: Elevation,
        mode: SessionMode,
        timeout: Duration,
    ) -> BoxFuture<'a, bool> {
        let withdrawn = self.withdraw.armed();
        Box::pin(async move {
            let deadline = Instant::now() + timeout;
            let (tx, rx) = oneshot::channel();
            let kind = PopupKind::Ask {
                label: label.to_owned(),
                administrator: level == Elevation::Admin,
                control: mode == SessionMode::Control,
            };
            let _on_screen = self.popups.open(Answer::Ask(tx), |id, m| {
                m.popups.push(Popup { id, kind, deadline });
            });
            // A withdrawal wins over an answer given at the same moment.
            tokio::select! {
                biased;
                () = withdrawn => false,
                answer = tokio::time::timeout(timeout, rx) => matches!(answer, Ok(Ok(true))),
            }
        })
    }
}

impl GuiConsent {
    /// The session sheet of `peer`, offering `levels` (§B.2.1) when given.
    /// `again`: the sheet after an administrator answer that ended without
    /// administrator access, with what is left of the popup's time; it says
    /// so and keeps the other answers (a new card: armed after its second).
    fn session_sheet<'a>(
        &'a self,
        peer: &'a TrustedPeer,
        levels: Option<SheetLevels>,
        again: Option<Duration>,
    ) -> BoxFuture<'a, SessionDecision> {
        let withdrawn = self.withdraw.armed();
        Box::pin(async move {
            let deadline = Instant::now() + again.unwrap_or(timeouts::POPUP);
            let mut withdrawn = std::pin::pin!(withdrawn);
            // A paired device's identicon, beside its pinned label: a saved
            // key, derived once.
            let seen = match &self.words {
                None => None,
                Some(words) => {
                    let (words, device) = (Arc::clone(words), peer.device);
                    let derived = tokio::task::spawn_blocking(move || {
                        let recent =
                            words.paired_recently(&device, tornect_core::trusted::unix_now());
                        (words.session_sheet(&device), recent)
                    });
                    tokio::select! {
                        biased;
                        () = &mut withdrawn => return SessionDecision::Withdrawn,
                        derived = derived => derived.ok(),
                    }
                }
            };
            let (seen, recent) = match seen {
                Some((seen, recent)) => (Some(seen), recent),
                None => (None, false),
            };
            let screens = match &self.screens {
                None => None,
                Some(count) => {
                    let count = Arc::clone(count);
                    let counted = tokio::task::spawn_blocking(move || count());
                    tokio::select! {
                        biased;
                        () = &mut withdrawn => return SessionDecision::Withdrawn,
                        counted = counted => counted.ok(),
                    }
                }
            };
            let (tx, rx) = oneshot::channel();
            let kind = PopupKind::Session {
                label: peer.label.clone(),
                fingerprint: peer.device.fingerprint(),
            };
            let _on_screen = self.popups.open(Answer::Session(tx), |id, m| {
                if let Some(seen) = seen {
                    m.recognition.insert(id, seen);
                }
                if let Some(levels) = levels {
                    m.levels.insert(id, levels);
                }
                if recent {
                    m.paired_recently.insert(id);
                }
                if again.is_some() {
                    m.admin_not_given.insert(id);
                }
                if let Some(screens) = screens {
                    m.sheet_screens.insert(id, screens);
                }
                m.popups.push(Popup { id, kind, deadline });
            });
            // A withdrawn sheet, or one taken away without an answer, is no
            // refusal by the owner (finding app-ui-consent-2).
            tokio::select! {
                biased;
                () = withdrawn => SessionDecision::Withdrawn,
                answer = rx => answer.unwrap_or(SessionDecision::NotAsked),
            }
        })
    }
}

/// The client's code comparison in the window.
pub struct GuiPairingUi {
    popups: Arc<Popups>,
    /// How long the host waits for the session request.
    host_waits: Duration,
    /// How long the question stays up.
    wait: Duration,
    /// How the last question ended.
    ended: Mutex<Option<CodeCheck>>,
}

impl GuiPairingUi {
    /// Ask through `popups`, for up to [`CONFIRM_LIMIT`]; the session follows
    /// only an answer within [`CONFIRM_TIMEOUT`].
    #[must_use]
    pub fn new(popups: Arc<Popups>) -> Self {
        Self {
            popups,
            host_waits: CONFIRM_TIMEOUT,
            wait: CONFIRM_LIMIT,
            ended: Mutex::new(None),
        }
    }

    /// How the last code question ended; `None` if none was asked.
    pub fn ended(&self) -> Option<CodeCheck> {
        *self.ended.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl ClientPairingUi for GuiPairingUi {
    fn show_sas<'a>(&'a self, _: &'a TornectId, sas: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.popups.shared().update(|m| {
                m.client = ClientStage::Pairing {
                    sas: sas.to_owned(),
                };
                m.dial.paired_now = true;
            });
        })
    }

    fn confirm<'a>(
        &'a self,
        _: &'a TornectId,
        host_name: &'a str,
        sas: &'a str,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            // `host_name` comes from `PAIR_ACCEPT` through `normalize_label`.
            let now = Instant::now();
            let confirm = Confirm {
                id: 0,
                host_name: host_name.to_owned(),
                sas: sas.to_owned(),
                host_waits_until: now + self.host_waits,
                deadline: now + self.wait,
            };
            let _on_screen = self.popups.open(Answer::Confirm(tx), |id, m| {
                m.confirm = Some(Confirm { id, ..confirm });
            });
            let asked = tokio::time::Instant::now();
            let ended = match tokio::time::timeout(self.wait, rx).await {
                Ok(Ok(true)) if asked.elapsed() < self.host_waits => CodeCheck::Matched,
                Ok(Ok(true)) => CodeCheck::MatchedLate,
                Ok(Ok(false)) => CodeCheck::Differ,
                Ok(Err(_)) | Err(_) => CodeCheck::Unanswered,
            };
            *self.ended.lock().unwrap_or_else(PoisonError::into_inner) = Some(ended);
            let matched = matches!(ended, CodeCheck::Matched | CodeCheck::MatchedLate);
            if matched {
                // Next: the session request, which the host's user answers.
                self.popups
                    .shared()
                    .update(|m| m.client = ClientStage::Asking);
            }
            matched
        })
    }
}

#[cfg(test)]
mod tests {
    use tornect_core::{DeviceIdentity, HostIdentity};
    use tornect_signal::messages::{Caps, bye};

    use super::super::model::Model;
    use super::*;

    fn popups() -> Arc<Popups> {
        Popups::new(Shared::new(Model::default(), Arc::new(|_| {})))
    }

    fn withdraw(kill: &KillSwitch, started: watch::Receiver<u64>) -> Withdraw {
        Withdraw {
            kill: kill.clone(),
            started,
            live: Arc::new(|| false),
        }
    }

    fn peer() -> TrustedPeer {
        TrustedPeer {
            device: DeviceIdentity::from_seed(&[7; 32]).id(),
            label: "Laptop".to_owned(),
        }
    }

    fn summary() -> SessionRequestSummary {
        SessionRequestSummary {
            caps: Caps::default(),
        }
    }

    fn pairing_peer() -> PairingPeer {
        let device = DeviceIdentity::from_seed(&[8; 32]).id();
        PairingPeer {
            device,
            name: "Phone".to_owned(),
            fingerprint: device.fingerprint(),
            pinned_label: None,
        }
    }

    /// Wait until the model shows `n` host popups.
    async fn shown(popups: &Popups, n: usize) -> Vec<Popup> {
        for _ in 0..500 {
            let open = popups.shared().read(|m| m.popups.clone());
            if open.len() == n {
                return open;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("{n} popup(s) never shown");
    }

    /// §B.8.6.3, r7: "Ask before starting" is a sheet among the popups, naming
    /// administrator access for an admin grant; Allow reaches the handshake, the
    /// popup's time running out is a refusal, and so is a kill while it is open;
    /// each time the sheet leaves the screen.
    #[tokio::test(start_paused = true)]
    async fn ask_before_starting_answers_through_the_popups() {
        let popups = popups();
        let kill = KillSwitch::new();
        let (_started_tx, started) = watch::channel(0);
        let consent = GuiConsent::new(Arc::clone(&popups), withdraw(&kill, started));
        // The mode the state machine says: the sheet says what control
        // also gives only for a session that may be control; without a mode
        // (`ask_at`) it names no service.
        for (level, administrator, mode, control) in [
            (Elevation::Admin, true, Some(SessionMode::Control), true),
            (Elevation::None, false, Some(SessionMode::Control), true),
            (Elevation::None, false, Some(SessionMode::ViewOnly), false),
            (Elevation::Admin, true, None, false),
            (Elevation::None, false, None, false),
        ] {
            let timeout = Duration::from_secs(60);
            let asking = match mode {
                Some(mode) => consent.ask_for(&[1; 8], "Laptop", level, mode, timeout),
                None => consent.ask_at(&[1; 8], "Laptop", level, timeout),
            };
            tokio::pin!(asking);
            tokio::select! {
                _ = &mut asking => panic!("answered before anyone clicked"),
                open = shown(&popups, 1) => {
                    assert_eq!(
                        open[0].kind,
                        PopupKind::Ask { label: "Laptop".to_owned(), administrator, control },
                        "{mode:?}"
                    );
                    assert!(popups.answer_ask(open[0].id, true));
                }
            }
            assert!(asking.await, "allowed");
            assert!(popups.shared().read(|m| m.popups.is_empty()));
        }
        // Nobody answers within the popup's time: a refusal.
        let asking = consent.ask_at(&[1; 8], "Laptop", Elevation::None, Duration::from_secs(60));
        tokio::pin!(asking);
        tokio::select! {
            _ = &mut asking => panic!("answered at once"),
            _ = shown(&popups, 1) => {}
        }
        assert!(!asking.await, "60 s: denied");
        assert!(popups.shared().read(|m| m.popups.is_empty()));
        // A kill while it is open: a refusal at once.
        let asking = consent.ask_at(&[1; 8], "Laptop", Elevation::None, Duration::from_secs(60));
        tokio::pin!(asking);
        tokio::select! {
            _ = &mut asking => panic!("answered at once"),
            _ = shown(&popups, 1) => kill.kill(bye::PANIC),
        }
        assert!(!asking.await, "withdrawn: denied");
        assert!(popups.shared().read(|m| m.popups.is_empty()));
    }

    /// The answer goes to the FSM, and the popup leaves the screen.
    #[tokio::test]
    async fn an_answer_reaches_the_handshake_and_takes_the_popup_down() {
        let popups = popups();
        let kill = KillSwitch::new();
        let (_started_tx, started) = watch::channel(0);
        let consent = GuiConsent::new(Arc::clone(&popups), withdraw(&kill, started));
        let (peer, summary) = (peer(), summary());
        let asking = consent.session(&peer, &summary);
        tokio::pin!(asking);
        tokio::select! {
            _ = &mut asking => panic!("answered before anyone clicked"),
            open = shown(&popups, 1) => {
                assert!(matches!(&open[0].kind, PopupKind::Session { label, .. } if label == "Laptop"));
                assert!(popups.answer_session(open[0].id, SessionDecision::AllowOnceViewOnly));
            }
        }
        assert_eq!(asking.await, SessionDecision::AllowOnceViewOnly);
        assert!(popups.shared().read(|m| m.popups.is_empty()));
    }

    /// The B1-3 residual: a kill while the popup is open withdraws it at once,
    /// instead of leaving it up until someone answers; withdrawn, it is no
    /// refusal by the owner (finding app-ui-consent-2), a pairing card's
    /// included.
    #[tokio::test]
    async fn a_kill_withdraws_an_open_popup() {
        let popups = popups();
        let kill = KillSwitch::new();
        let (_started_tx, started) = watch::channel(0);
        let consent = GuiConsent::new(Arc::clone(&popups), withdraw(&kill, started));
        let (peer, summary) = (peer(), summary());
        let asking = consent.session(&peer, &summary);
        tokio::pin!(asking);
        tokio::select! {
            _ = &mut asking => panic!("answered before the kill"),
            _ = shown(&popups, 1) => kill.kill(bye::USER),
        }
        assert_eq!(asking.await, SessionDecision::Withdrawn);
        let pairing = pairing_peer();
        let pair = consent.pairing(&pairing, "654 321");
        tokio::pin!(pair);
        tokio::select! {
            _ = &mut pair => panic!("answered before the kill"),
            _ = shown(&popups, 1) => kill.kill(bye::USER),
        }
        assert_eq!(pair.await, PairDecision::Withdrawn);
        assert!(popups.shared().read(|m| m.popups.is_empty()));
    }

    /// A kill fired before the popup opened (an earlier session's) does not
    /// withdraw it: only a kill during it does.
    #[tokio::test]
    async fn an_earlier_kill_does_not_withdraw_a_new_popup() {
        let popups = popups();
        let kill = KillSwitch::new();
        kill.kill(bye::PANIC);
        let (_started_tx, started) = watch::channel(0);
        let consent = GuiConsent::new(Arc::clone(&popups), withdraw(&kill, started));
        let peer = pairing_peer();
        let asking = consent.pairing(&peer, "123 456");
        tokio::pin!(asking);
        tokio::select! {
            _ = &mut asking => panic!("withdrawn by a kill that came before it"),
            open = shown(&popups, 1) => {
                assert!(matches!(&open[0].kind, PopupKind::Pairing { sas, .. } if sas == "123 456"));
                assert!(popups.answer_pairing(open[0].id, PairDecision::Accept { label: None }));
            }
        }
        assert_eq!(asking.await, PairDecision::Accept { label: None });
    }

    /// The B2-5 residual: another session going live while a popup is open
    /// withdraws it, pairing and session popups alike.
    #[tokio::test]
    async fn a_session_start_withdraws_open_popups() {
        let popups = popups();
        let kill = KillSwitch::new();
        let (started_tx, started) = watch::channel(0u64);
        let consent = GuiConsent::new(Arc::clone(&popups), withdraw(&kill, started));
        let (peer, summary, pairing) = (peer(), summary(), pairing_peer());
        let session = consent.session(&peer, &summary);
        let pair = consent.pairing(&pairing, "654 321");
        tokio::pin!(session, pair);
        tokio::select! {
            _ = &mut session => panic!("answered early"),
            _ = &mut pair => panic!("answered early"),
            _ = shown(&popups, 2) => started_tx.send_modify(|n| *n += 1),
        }
        assert_eq!(session.await, SessionDecision::Withdrawn);
        assert_eq!(pair.await, PairDecision::Withdrawn);
        assert!(popups.shared().read(|m| m.popups.is_empty()));
    }

    /// A popup asked while a session is already live is refused without
    /// staying on screen.
    #[tokio::test]
    async fn a_popup_while_a_session_is_live_is_refused_at_once() {
        let popups = popups();
        let kill = KillSwitch::new();
        let (_started_tx, started) = watch::channel(0);
        let consent = GuiConsent::new(
            Arc::clone(&popups),
            Withdraw {
                live: Arc::new(|| true),
                ..withdraw(&kill, started)
            },
        );
        let (peer, summary) = (peer(), summary());
        assert_eq!(
            consent.session(&peer, &summary).await,
            SessionDecision::Withdrawn
        );
        assert!(popups.shared().read(|m| m.popups.is_empty()));
    }

    /// The consent timeout denies: through the real handshake, a session popup
    /// nobody answers is refused as `POPUP_TIMEOUT` when the FSM's 60 s run
    /// out, and it leaves the screen.
    #[tokio::test(start_paused = true)]
    async fn the_consent_timeout_denies_and_takes_the_popup_down() {
        use tornect_core::{Config, Paths};
        use tornect_signal::fsm::HandshakeError;
        use tornect_signal::fsm::client::{
            ClientConfig, ClientDeps, ClientOutcome, Intent, ScriptedClientUi, connect,
        };
        use tornect_signal::messages::reject;
        use tornect_signal::pairing::KnownHostStore;

        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(tmp.path());
        paths.ensure().unwrap();
        let identity = Arc::new(HostIdentity::from_seed(&[0x11; 32]));
        let media = Arc::new(tornect_session::MediaHost::new(
            Arc::new(tornect_session::SystemBackend::new(
                tornect_session::Source::TestCard,
            )),
            Arc::new(tornect_session::NoObserver),
            tornect_session::MediaLimits::default(),
        ));
        let mut wiring = crate::host::wire(
            &paths,
            &Config::default(),
            Arc::clone(&identity),
            crate::direct::DirectWiring::for_test(0x33),
            Arc::new(tornect_signal::pairing::AutoDeny),
            media,
            crate::host::ControlChannel::default(),
        )
        .unwrap();
        let popups = popups();
        let (_started_tx, started) = watch::channel(0);
        let live = Arc::clone(&wiring.live);
        wiring.deps.consent = Arc::new(GuiConsent::new(
            Arc::clone(&popups),
            Withdraw {
                kill: wiring.deps.kill.clone(),
                started,
                live: Arc::new(move || {
                    tornect_signal::fsm::host::SessionActivity::session_live(&*live)
                }),
            },
        ));
        let (cfg, deps) = (wiring.cfg.clone(), wiring.deps.clone());
        let (client_end, host_end) = tokio::io::duplex(64 * 1024);
        let host = tokio::spawn(async move {
            crate::host::serve_signaling(host_end, &cfg, &deps, |_| {}).await
        });

        // The window's user: accepts the pairing, then leaves the session
        // popup unanswered.
        let answering = {
            let popups = Arc::clone(&popups);
            tokio::spawn(async move {
                let open = shown(&popups, 1).await;
                assert!(matches!(open[0].kind, PopupKind::Pairing { .. }));
                popups.answer_pairing(open[0].id, PairDecision::Accept { label: None });
                loop {
                    let open = popups.shared().read(|m| m.popups.clone());
                    if let Some(p) = open.first()
                        && matches!(p.kind, PopupKind::Session { .. })
                    {
                        return p.deadline;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        };
        let known = Arc::new(
            KnownHostStore::open(paths.state_dir.join("client-known-hosts.toml")).unwrap(),
        );
        let mut cdeps = ClientDeps::headless(known);
        cdeps.ui = Arc::new(ScriptedClientUi::new(true));
        let device = DeviceIdentity::from_seed(&[0x22; 32]);
        let ccfg = ClientConfig::new(identity.id(), "Laptop");
        let asked = tokio::time::Instant::now();
        let outcome = connect(client_end, &ccfg, &device, &cdeps, Intent::Session).await;
        let deadline = answering.await.unwrap();
        match outcome {
            Err(HandshakeError::SessionRejected { reject }) => {
                assert_eq!(reject.reason, reject::POPUP_TIMEOUT);
            }
            Ok(ClientOutcome::Session(_)) => panic!("a session nobody allowed"),
            other => panic!("expected the popup timeout, got {other:?}"),
        }
        assert!(
            asked.elapsed() >= timeouts::POPUP,
            "refused before the timeout"
        );
        // The countdown the window showed ran to the FSM's timeout.
        assert!(deadline > Instant::now() + timeouts::POPUP - Duration::from_secs(5));
        assert!(
            popups.shared().read(|m| m.popups.is_empty()),
            "the unanswered popup left the screen"
        );
        let _ = host.await;
    }

    /// The client's question: the answer is returned, silence refuses after
    /// the wait, and either way the question leaves the screen.
    #[tokio::test(start_paused = true)]
    async fn the_code_question_refuses_when_unanswered() {
        let popups = popups();
        let ui = GuiPairingUi::new(Arc::clone(&popups));
        let host = HostIdentity::from_seed(&[1; 32]).id();
        ui.show_sas(&host, "111 222").await;
        assert!(popups.shared().read(|m| matches!(
            &m.client,
            ClientStage::Pairing { sas } if sas == "111 222"
        )));

        let asking = ui.confirm(&host, "Desk", "111 222");
        tokio::pin!(asking);
        let id = loop {
            tokio::select! {
                _ = &mut asking => panic!("answered early"),
                () = tokio::time::sleep(Duration::from_millis(1)) => {}
            }
            if let Some(c) = popups.shared().read(|m| m.confirm.clone()) {
                break c.id;
            }
        };
        assert!(popups.answer_confirm(id, true));
        assert!(asking.await);
        assert_eq!(ui.ended(), Some(CodeCheck::Matched));
        assert!(popups.shared().read(|m| m.confirm.is_none()));

        let started = tokio::time::Instant::now();
        assert!(!ui.confirm(&host, "Desk", "111 222").await);
        assert!(started.elapsed() >= CONFIRM_LIMIT);
        assert_eq!(ui.ended(), Some(CodeCheck::Unanswered));
        assert!(popups.shared().read(|m| m.confirm.is_none()));
    }

    /// The live console check of 2026-09-24: the code question ran out unseen
    /// after 50 s, the host's wait for the session, although the host had
    /// paired the device when its user accepted. A "the codes match" given
    /// after the host's wait is taken now (it pins the host), and said to be
    /// late; the question itself closes only at its own limit.
    #[tokio::test(start_paused = true)]
    async fn the_code_question_takes_a_late_answer() {
        let popups = popups();
        let ui = GuiPairingUi::new(Arc::clone(&popups));
        let host = HostIdentity::from_seed(&[1; 32]).id();
        let asking = ui.confirm(&host, "Desk", "111 222");
        tokio::pin!(asking);
        let id = loop {
            tokio::select! {
                _ = &mut asking => panic!("answered early"),
                () = tokio::time::sleep(Duration::from_millis(1)) => {}
            }
            if let Some(c) = popups.shared().read(|m| m.confirm.clone()) {
                break c.id;
            }
        };
        let late = tokio::time::sleep(CONFIRM_TIMEOUT + Duration::from_secs(5));
        tokio::select! {
            refused = &mut asking => panic!("the question closed at the host's wait: {refused}"),
            () = late => {}
        }
        assert!(popups.answer_confirm(id, true));
        assert!(asking.await, "a late yes was not taken");
        assert_eq!(ui.ended(), Some(CodeCheck::MatchedLate));
        assert!(popups.shared().read(|m| m.confirm.is_none()));
    }
    /// §B.2.1: the FSM's `session_at` puts the sheet's levels in the model
    /// with the popup — only what this build can deliver — and takes them
    /// away with it; an administrator answer comes back as given.
    #[tokio::test]
    async fn a_session_sheet_carries_its_levels_and_drops_them() {
        use tornect_core::levels::{AdminPath, WindowsFacts};

        let popups = popups();
        let (_tx, started) = watch::channel(0);
        let consent = GuiConsent::new(Arc::clone(&popups), withdraw(&KillSwitch::new(), started));
        let always_admin = Availability::of(Some(&WindowsFacts {
            installed: true,
            administrator: true,
            enable_lua: Some(0),
            ..WindowsFacts::default()
        }));
        let (peer, summary) = (peer(), summary());
        let asking = consent.session_at(&peer, &summary, &always_admin);
        tokio::pin!(asking);
        let id = loop {
            tokio::select! {
                _ = &mut asking => panic!("answered before anyone did"),
                () = tokio::time::sleep(Duration::from_millis(5)) => {}
            }
            if let Some(p) = popups.shared().read(|m| m.popups.first().cloned()) {
                break p.id;
            }
        };
        let levels = popups
            .shared()
            .read(|m| m.levels.get(&id).copied())
            .unwrap();
        assert_eq!(levels, SheetLevels::of(&always_admin));
        assert_eq!(
            levels.answers.admin,
            Some(AdminPath::TornectConfirmation {
                needs_helper: false
            })
        );
        popups.shared().update(|m| {
            m.admin_confirm.insert(id);
        });
        assert!(popups.answer_session(id, SessionDecision::AllowOnceAdmin));
        assert_eq!(asking.await, SessionDecision::AllowOnceAdmin);
        assert!(
            popups
                .shared()
                .read(|m| m.levels.is_empty() && m.admin_confirm.is_empty())
        );
        // The prompt path waits for the helper: absent from the model.
        let prompt = Availability::of(Some(&WindowsFacts {
            installed: true,
            administrator: true,
            ..WindowsFacts::default()
        }));
        assert_eq!(SheetLevels::of(&prompt).answers.admin, None);
    }

    /// Decision M1-75 (3), the final review: a session sheet counts the
    /// screens a session could show as it opens, off the network task, puts
    /// the count in the model with the popup and takes it away with it;
    /// without a counter there is no entry, and the sheet asks for "this
    /// screen".
    #[tokio::test]
    async fn a_session_sheet_counts_the_screens_and_drops_the_count() {
        for counter in [None, Some(3)] {
            let popups = popups();
            let (_tx, started) = watch::channel(0);
            let mut consent =
                GuiConsent::new(Arc::clone(&popups), withdraw(&KillSwitch::new(), started));
            if let Some(n) = counter {
                consent = consent.with_screens(Arc::new(move || n));
            }
            let (peer, summary) = (peer(), summary());
            let asking = consent.session_at(&peer, &summary, &Availability::LINUX);
            tokio::pin!(asking);
            let open = tokio::select! {
                _ = &mut asking => panic!("answered before anyone did"),
                open = shown(&popups, 1) => open,
            };
            let id = open[0].id;
            assert_eq!(
                popups.shared().read(|m| m.sheet_screens.get(&id).copied()),
                counter
            );
            assert!(popups.answer_session(id, SessionDecision::Deny));
            assert_eq!(asking.await, SessionDecision::Deny);
            assert!(popups.shared().read(|m| m.sheet_screens.is_empty()));
        }
    }

    /// Only a sheet whose look-alike alarm fired takes a typed code: on any
    /// other, the right code pairs nothing and the question stays open for
    /// the armed click (§B.6.1 W-B3; M1-50).
    #[tokio::test]
    async fn a_typed_code_pairs_only_where_the_alarm_fired() {
        let popups = popups();
        let kill = KillSwitch::new();
        let (_started_tx, started) = watch::channel(0);
        let consent = GuiConsent::new(Arc::clone(&popups), withdraw(&kill, started));
        let peer = pairing_peer();
        let asking = consent.pairing(&peer, "123 456");
        tokio::pin!(asking);
        let open = tokio::select! {
            _ = &mut asking => panic!("answered before anyone did"),
            open = shown(&popups, 1) => open,
        };
        assert!(
            !popups.answer_pairing_code(open[0].id, "123 456", None),
            "a typed code paired a sheet without the alarm"
        );
        assert_eq!(popups.shared().read(|m| m.popups.len()), 1, "still open");
        assert!(popups.answer_pairing(
            open[0].id,
            PairDecision::Accept {
                label: Some("Phone".to_owned())
            }
        ));
        assert_eq!(
            asking.await,
            PairDecision::Accept {
                label: Some("Phone".to_owned())
            }
        );
    }

    /// §B.6.1 item 7 at pin time: an accept whose name would put device
    /// words in the name slot (the one typed, or without one the name the
    /// device declared) is a refusal; another name pairs.
    #[tokio::test]
    async fn an_accept_never_pins_words_as_a_name() {
        for (label, expected) in [
            (None, PairDecision::Reject),
            (Some("zone zoo yard wrist"), PairDecision::Reject),
            (Some("Kitchen \"PC\""), PairDecision::Reject),
            (
                Some("Tablet"),
                PairDecision::Accept {
                    label: Some("Tablet".to_owned()),
                },
            ),
        ] {
            let popups = popups();
            let kill = KillSwitch::new();
            let (_started_tx, started) = watch::channel(0);
            let consent = GuiConsent::new(Arc::clone(&popups), withdraw(&kill, started));
            let mut peer = pairing_peer();
            peer.name = "arctic crisp lamp orbit".to_owned();
            let asking = consent.pairing(&peer, "123 456");
            tokio::pin!(asking);
            let open = tokio::select! {
                _ = &mut asking => panic!("answered before anyone did"),
                open = shown(&popups, 1) => open,
            };
            assert!(popups.answer_pairing(
                open[0].id,
                PairDecision::Accept {
                    label: label.map(str::to_owned)
                }
            ));
            assert_eq!(asking.await, expected, "{label:?}");
        }
    }

    /// An answer that allows a session marks the screen as shared in the
    /// model before it reaches the handshake: the host's accept, and so any
    /// picture, can only follow it. Deny marks nothing.
    #[tokio::test]
    async fn an_allowed_session_counts_as_shared_before_the_accept() {
        for (decision, marked) in [
            (SessionDecision::AllowOnceViewOnly, true),
            (SessionDecision::AllowOnce, true),
            (SessionDecision::Deny, false),
        ] {
            let popups = popups();
            let kill = KillSwitch::new();
            let (_started_tx, started) = watch::channel(0);
            let consent = GuiConsent::new(Arc::clone(&popups), withdraw(&kill, started));
            let (peer, summary) = (peer(), summary());
            let asking = consent.session(&peer, &summary);
            tokio::pin!(asking);
            let open = tokio::select! {
                _ = &mut asking => panic!("answered before anyone clicked"),
                open = shown(&popups, 1) => open,
            };
            assert!(popups.shared().read(|m| m.accepted.is_none()));
            assert!(popups.answer_session(open[0].id, decision));
            // The model says so already; the handshake has not had the answer
            // yet (the future has not run since).
            assert_eq!(
                popups.shared().read(|m| m.screen_shared(Instant::now())),
                marked,
                "{decision:?}"
            );
            assert_eq!(asking.await, decision);
        }
    }
}
