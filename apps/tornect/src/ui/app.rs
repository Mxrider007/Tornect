//! The manual winit loop (`docs/research/slice.md` §2, decision D10): one
//! event loop on the main thread and four kinds of window, each an egui
//! context with its own egui-winit state and egui-wgpu painter: the main
//! window, the stream window of a viewed session, the sharing indicator
//! (`indicator`) while this screen is shared, and the block windows
//! (`block`) while an unattended request is in its block window. The others
//! paint on the main window's wgpu device. Never eframe: the stream window reads
//! `WindowEvent::KeyboardInput` itself, before egui, which drops the keys it
//! has no name for.

use std::io;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use egui::ViewportId;
use egui_wgpu::winit::Painter;
use egui_wgpu::{
    RendererOptions, WgpuConfiguration, WgpuSetup, WgpuSetupCreateNew, WgpuSetupExisting,
};
use tokio::sync::mpsc;
use tornect_core::levels::AdminPath;
use tornect_core::unattended::ipc::ShownLink;
use tornect_input::Button;
use tornect_proto::services::caps;
use tornect_session::services::{ViewerOp, sanitize_peer_text};
use winit::application::ApplicationHandler;
use winit::dpi::{LogicalSize, PhysicalPosition};
use winit::event::{ElementState, MouseScrollDelta, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow};
use winit::window::{UserAttentionType, Window, WindowAttributes, WindowId};

use super::backend::{Command, HostServicesOp, StreamLink};
use super::block;
use super::consent::Popups;
use super::indicator::{self, Change, Indicator};
use super::keys;
use super::model::{ClientStage, Model, Shared, Viewing, Wake};
use super::nav::Page;
use super::pages::viewer::{Combo, FileOp, FilesTab, ViewerAction, ViewerState, offered};
use super::stream::{Forwarder, Picture, PictureRect, VideoTexture, button};
use super::view::{self, Action, Form, HostServicesAction};

/// How long closing the window waits for the goodbyes before it quits anyway.
const QUIT_WAIT: Duration = Duration::from_secs(10);

/// Whether the window stops waiting for the tokio side to close at `now`,
/// having asked it to at `quit_at`: after [`QUIT_WAIT`], unless Rotate ID
/// runs, which the window waits for whatever it takes (§B.8.12: the new ID
/// must be written before the window goes).
fn gives_up(quit_at: Option<Instant>, now: Instant, rotating: bool) -> bool {
    !rotating && quit_at.is_some_and(|at| now.duration_since(at) >= QUIT_WAIT)
}
/// How long the indicator probe of a start in background mode may take to
/// draw its first frame before it counts as failed (§B.1.1).
const PROBE_WAIT: Duration = Duration::from_secs(10);
/// How often an owed `ReleaseAll` is tried again while the input queue is
/// full (`StreamLink::settle`).
const OWED_RETRY: Duration = Duration::from_millis(50);

/// What the tokio side sends the event loop.
#[derive(Debug, Clone, Copy)]
pub enum UserEvent {
    /// Something to redraw or raise.
    Wake(Wake),
}

/// The stream window's full screen: a seam, so a test can record the calls.
/// It reaches nothing else of the window, its title least of all.
pub(super) trait FullScreen {
    fn set_fullscreen(&self, on: bool);
}

impl FullScreen for Window {
    fn set_fullscreen(&self, on: bool) {
        Window::set_fullscreen(
            self,
            on.then_some(winit::window::Fullscreen::Borderless(None)),
        );
    }
}

/// Send what `forwarder` has ready through `send`, then tell `window` the
/// full screen the viewer wants (`wanted`) if it changed since it was last
/// told (`told`): a chord that leaves full screen has its ReleaseAll out
/// first.
fn drain_then_fullscreen(
    forwarder: &mut Forwarder,
    mut send: impl FnMut(tornect_input::InputEvent),
    window: &impl FullScreen,
    wanted: bool,
    told: &mut bool,
) {
    for event in forwarder.drain() {
        send(event);
    }
    if wanted != *told {
        window.set_fullscreen(wanted);
        *told = wanted;
    }
}

/// The window calls a question or a session start makes: a seam, so a test
/// can record them. There is deliberately no `focus_window` here.
pub(super) trait Attention {
    fn is_minimized(&self) -> Option<bool>;
    fn set_minimized(&self, minimized: bool);
    fn request_user_attention(&self, kind: Option<UserAttentionType>);
}

impl Attention for Window {
    fn is_minimized(&self) -> Option<bool> {
        Window::is_minimized(self)
    }

    fn set_minimized(&self, minimized: bool) {
        Window::set_minimized(self, minimized);
    }

    fn request_user_attention(&self, kind: Option<UserAttentionType>) {
        Window::request_user_attention(self, kind);
    }
}

/// A question opened or a session started: ask for the user's attention (a
/// flashing taskbar button, an urgency hint, GNOME's "is ready" notice) and
/// bring a minimized window back, but never take the keyboard focus
/// (`docs/UI_PLAN.md` §6.1: "dialog takes focus only on user click";
/// SLICE-E E1-1: on Windows `focus_window` forces the window to the
/// foreground, and keys typed for another program then answer the card).
/// X11's un-minimize is itself an activation request (`_NET_ACTIVE_WINDOW`),
/// so only a window known to be minimized gets it; Wayland cannot tell
/// (`None`) and cannot un-minimize. `true` when the window was brought back,
/// so its cards arm again (review N-1).
fn ask_attention(window: &impl Attention) -> bool {
    let restore = window.is_minimized() == Some(true);
    if restore {
        window.set_minimized(false);
    }
    window.request_user_attention(Some(UserAttentionType::Critical));
    restore
}

/// A shared session's viewer wrote while nothing of theirs was unread
/// (`Wake::Nudge`, the services design §7.2): an informational request for
/// attention and nothing else. Unlike [`ask_attention`] it never brings a
/// minimized window back (on X11 that is an activation), takes the focus or
/// arms a card again: a chat line is no question to answer.
fn nudge(window: &impl Attention) {
    window.request_user_attention(Some(UserAttentionType::Informational));
}

/// What the host's person did on a shared session's services strip or chat
/// card, as the tokio side takes it (`Command::HostServices`): what the chat
/// field held, sanitised as the viewer will show it, while that session's
/// chat is on (nothing when it is empty); a Cancel; the turn-off of the
/// clipboard and files. `Read` only marks the card's lines seen. The draft
/// goes with a Send, whether or not anything is sent.
fn host_services_action(
    shared: &Shared,
    form: &mut Form,
    session_id: String,
    op: HostServicesAction,
) -> Option<Command> {
    let op = match op {
        HostServicesAction::Send => {
            let text = form.chats.remove(&session_id).unwrap_or_default();
            let open = shared.read(|m| {
                m.sharing
                    .iter()
                    .find(|s| s.session_id == session_id)
                    .and_then(|s| s.services.as_ref())
                    .is_some_and(|c| c.ended.is_none() && c.caps & caps::CHAT != 0)
            });
            if !open || text.trim().is_empty() {
                return None;
            }
            HostServicesOp::Chat(sanitize_peer_text(&text)?)
        }
        HostServicesAction::Cancel(xfer) => HostServicesOp::Cancel(xfer),
        HostServicesAction::TurnOff => {
            HostServicesOp::TurnOff(caps::CLIP | caps::UPLOAD | caps::BROWSE)
        }
        HostServicesAction::Read => {
            let unread = |m: &Model| {
                m.sharing
                    .iter()
                    .find(|s| s.session_id == session_id)
                    .and_then(|s| s.services.as_ref())
                    .map_or(0, |c| c.unread)
            };
            if shared.read(unread) > 0 {
                shared.update(|m| {
                    if let Some(card) = m
                        .sharing
                        .iter_mut()
                        .find(|s| s.session_id == session_id)
                        .and_then(|s| s.services.as_mut())
                    {
                        card.unread = 0;
                    }
                });
            }
            return None;
        }
    };
    Some(Command::HostServices { session_id, op })
}

/// Background mode (§B.1.1): the main window is minimised right after it is
/// created; nothing asks for attention or takes the focus. Where the desktop
/// ignores the request (GNOME on Wayland may), it is an ordinary window.
fn start_minimised(window: &impl Attention, background: bool) {
    if background {
        window.set_minimized(true);
    }
}

/// The sharing indicator's window did not open at a session. In background
/// mode the main window is minimised, so it is brought back with the
/// attention a question asks for, and its banner shows the session (§B.1.1);
/// a window started by hand is up with its banner already. `true` when the
/// window was brought back, so its cards arm again.
fn indicator_failed(window: &impl Attention, background: bool) -> bool {
    background && ask_attention(window)
}

/// `IpcOp::Show` (a second launch, §B.1.1): the attention a question asks for
/// (a window known to be minimized is brought back, then the attention
/// request, never the keyboard focus), then `rearm`, whether or not the window
/// was brought back: a window raise re-arms every card (§B.2.1). It reaches no
/// card otherwise, so it answers, dismisses and re-orders nothing.
fn show_window(window: &impl Attention, rearm: impl FnOnce()) {
    ask_attention(window);
    rearm();
}

/// `Wake::Show`, as the event loop runs it: the raise of [`show_window`],
/// and every open card of `form` armed again (§B.2.1).
pub(super) fn on_show(window: &impl Attention, form: &mut Form) {
    show_window(window, || form.window_came_back());
}

/// The sharing indicator's window did not open at a session, as the event
/// loop handles it: [`indicator_failed`], and a window it brought back arms
/// the cards of `form` again (§B.2.1).
pub(super) fn on_indicator_failed(window: &impl Attention, background: bool, form: &mut Form) {
    if indicator_failed(window, background) {
        form.window_came_back();
    }
}

/// A window event after which the main window is back in view (focused, or
/// no longer hidden): its cards arm again (review N-1).
fn comes_back(event: &WindowEvent) -> bool {
    matches!(
        event,
        WindowEvent::Focused(true) | WindowEvent::Occluded(false)
    )
}

/// Where the indicator probe of a start in background mode stands (§B.1.1),
/// apart from its window: what decides the moment the "indicator shown" fact
/// is set, so that it is pinned without a desktop. Opening the probe decides
/// nothing; only the probe window's own `RedrawRequested` before its deadline
/// is its first frame, after which the fact is set; with none by
/// [`PROBE_WAIT`] after it opened, it has failed and the fact stays unset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeState<I> {
    /// The probe window `id` opened at `at` and waits for its first frame.
    Waiting { id: I, at: Instant },
    /// Its first frame came in time: draw it, then set the fact.
    Drew,
    /// It drew nothing in time.
    Failed,
}

impl<I: Copy + PartialEq> ProbeState<I> {
    /// The probe window `id` opened at `now`: it waits; nothing is set.
    fn opened(id: I, now: Instant) -> Self {
        Self::Waiting { id, at: now }
    }

    /// Whether the events of window `id` are the waiting probe's.
    fn owns(self, id: I) -> bool {
        matches!(self, Self::Waiting { id: own, .. } if own == id)
    }

    /// When a waiting probe falls due.
    fn due(self) -> Option<Instant> {
        match self {
            Self::Waiting { at, .. } => Some(at + PROBE_WAIT),
            Self::Drew | Self::Failed => None,
        }
    }

    /// `event` reached window `id` at `now`. Only the waiting probe window's
    /// own `RedrawRequested` is its first frame, and only before its
    /// deadline (at or after it the probe has failed); any other event, or
    /// another window's, changes nothing.
    fn on_event(self, id: I, event: &WindowEvent, now: Instant) -> Self {
        if !self.owns(id) || !matches!(event, WindowEvent::RedrawRequested) {
            return self;
        }
        match self.due() {
            Some(due) if now < due => Self::Drew,
            _ => Self::Failed,
        }
    }

    /// At `now`: a probe still waiting at or past its deadline has failed.
    fn at(self, now: Instant) -> Self {
        match self.due() {
            Some(due) if now >= due => Self::Failed,
            _ => self,
        }
    }
}

/// Why a probe that drew nothing in time failed.
fn probe_late() -> String {
    format!("it drew nothing within {} s", PROBE_WAIT.as_secs())
}

/// DX12's options for every wgpu instance this app creates: the FXC shader
/// compiler (`d3dcompiler_47.dll`, part of Windows 10 and later), never DXC,
/// whose `dxcompiler.dll` is not part of Windows and which wgpu's default
/// (`Auto`) loads by name (review finding E2-4); and nothing from the
/// `WGPU_DX12_*` variables, the Agility SDK's DLL path among them. Only the
/// Windows build has a DX12 backend; elsewhere the options are unused.
fn dx12_options() -> wgpu::Dx12BackendOptions {
    wgpu::Dx12BackendOptions {
        shader_compiler: wgpu::Dx12Compiler::Fxc,
        ..wgpu::Dx12BackendOptions::default()
    }
}

/// A new wgpu instance, adapter and device for a window, with
/// [`dx12_options`].
fn new_device(display: impl egui_wgpu::EguiDisplayHandle) -> WgpuSetup {
    let mut setup = WgpuSetupCreateNew::from_display_handle(display);
    setup.instance_descriptor.backend_options.dx12 = dx12_options();
    WgpuSetup::CreateNew(setup)
}

/// Whether the windows are Wayland's (where every window is composited).
fn wayland(el: &ActiveEventLoop) -> bool {
    #[cfg(target_os = "linux")]
    {
        use winit::platform::wayland::ActiveEventLoopExtWayland as _;
        el.is_wayland()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = el;
        false
    }
}

/// The stream window's title: it names neither the host nor its address.
pub const STREAM_TITLE: &str = "Tornect: remote screen";

/// How egui draws the saved theme: "Match the system" follows the theme
/// the desktop reports, and dark while it reports none.
fn preference(theme: tornect_core::config::Theme) -> egui::ThemePreference {
    match theme {
        tornect_core::config::Theme::Dark => egui::ThemePreference::Dark,
        tornect_core::config::Theme::Light => egui::ThemePreference::Light,
        tornect_core::config::Theme::System => egui::ThemePreference::System,
    }
}

/// One window with its egui context, input state and painter.
struct Surface {
    window: Arc<Window>,
    ctx: egui::Context,
    state: egui_winit::State,
    painter: Painter,
    /// When egui asked to be drawn again.
    repaint_at: Option<Instant>,
    /// What the window is cleared to before egui paints: see-through for a
    /// window the desktop composites transparently (the indicator's pill).
    clear: [f32; 4],
}

impl Surface {
    fn new(
        el: &ActiveEventLoop,
        attrs: WindowAttributes,
        setup: WgpuSetup,
        theme: egui::ThemePreference,
        transparent: bool,
    ) -> anyhow::Result<Self> {
        let window = Arc::new(el.create_window(attrs)?);
        let ctx = egui::Context::default();
        ctx.set_theme(theme);
        let config = WgpuConfiguration {
            wgpu_setup: setup,
            ..WgpuConfiguration::default()
        };
        let mut painter = pollster::block_on(Painter::new(
            ctx.clone(),
            config,
            transparent,
            RendererOptions::default(),
        ));
        pollster::block_on(painter.set_window(ViewportId::ROOT, Some(Arc::clone(&window))))
            .map_err(|e| anyhow::anyhow!("no GPU surface for the window: {e}"))?;
        let state = egui_winit::State::new(
            ctx.clone(),
            ViewportId::ROOT,
            &*window,
            Some(window.scale_factor() as f32),
            window.theme(),
            painter.max_texture_side(),
        );
        window.request_redraw();
        Ok(Self {
            window,
            ctx,
            state,
            painter,
            repaint_at: None,
            clear: if transparent {
                [0.0, 0.0, 0.0, 0.0]
            } else {
                [0.0, 0.0, 0.0, 1.0]
            },
        })
    }

    /// Hand `event` to egui; redraw if it wants.
    fn on_event(&mut self, event: &WindowEvent) {
        let response = self.state.on_window_event(&self.window, event);
        if response.repaint {
            self.window.request_redraw();
        }
    }

    fn resized(&mut self, width: u32, height: u32) {
        if let (Some(w), Some(h)) = (NonZeroU32::new(width), NonZeroU32::new(height)) {
            self.painter.on_window_resized(ViewportId::ROOT, w, h);
        }
        self.window.request_redraw();
    }

    /// Run one egui pass with `run` and paint it.
    fn paint(&mut self, run: impl FnMut(&mut egui::Ui)) {
        let raw = self.state.take_egui_input(&self.window);
        let out = self.ctx.run_ui(raw, run);
        self.state
            .handle_platform_output(&self.window, out.platform_output);
        let clipped = self.ctx.tessellate(out.shapes, out.pixels_per_point);
        let mut textures = out.textures_delta;
        self.painter.paint_and_update_textures(
            ViewportId::ROOT,
            out.pixels_per_point,
            self.clear,
            &clipped,
            &mut textures,
            Vec::new(),
            &self.window,
        );
        self.repaint_at = out
            .viewport_output
            .get(&ViewportId::ROOT)
            .map(|v| v.repaint_delay)
            .filter(|delay| *delay < Duration::from_secs(3600))
            .map(|delay| Instant::now() + delay);
    }
}

/// This computer's clipboard as the stream window reaches it (design
/// `services` §4.3): egui-winit's, smithay-clipboard on Wayland and arboard
/// on X11 and Windows. On Windows the host's text is set kept out of the
/// clipboard history and the cloud clipboard; one that cannot be set so is
/// not set at all.
impl super::pages::viewer::Board for egui_winit::State {
    fn read(&mut self) -> Option<String> {
        self.clipboard_text()
    }

    fn set(&mut self, text: &tornect_input::clipboard::ClipText) {
        #[cfg(windows)]
        if let Err(e) = tornect_input::clipboard::set_private(text) {
            tracing::debug!(error = %e, "the host's clipboard text was not set");
        }
        #[cfg(not(windows))]
        self.set_clipboard_text(text.as_str().to_owned());
    }
}

/// One block window (§B.8.6.3): request `request`'s, on one monitor.
struct BlockSurface {
    request: u64,
    surface: Surface,
}

/// A block window that opened, as [`App::place_blocks`] keeps it: the GPU surface
/// in the app, a stand-in in the tests, which open no GPU window.
trait KeptBlock {
    /// Keep the opened window of request `request`; it reports nothing (§B.8.6.3).
    fn keep(self, app: &mut App, request: u64);
}

impl KeptBlock for Surface {
    fn keep(self, app: &mut App, request: u64) {
        app.blocks.push(BlockSurface {
            request,
            surface: self,
        });
    }
}

/// The stream window of a live session.
struct StreamView {
    surface: Surface,
    video: VideoTexture,
    picture: Picture,
    forwarder: Forwarder,
    last_flush: Instant,
    input_sent: u64,
    /// The window's own state, built with it and dropped with it: nothing
    /// in it outlives the session.
    viewer: ViewerState,
    /// The viewer's own chord (decision M1-70), seeing every key first.
    chord: keys::Chord,
    /// Whether the window was last told to be full screen.
    fullscreen: bool,
    /// The seq of the picture in the texture, once one is.
    drawn: Option<u32>,
    /// The hold of the host's last `REMAPPED` list the forwarder was given
    /// (the monitors design's V5).
    hold: Option<u32>,
}

/// Where one key of the stream window went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyTo {
    /// To the window's own controls.
    Window,
    /// To the host, pressed (`true`) or let go of.
    Host(bool),
    /// Nowhere (the chord's own, or a session that sends no input).
    Nowhere,
}

/// One key of the stream window at `now`, through the chord first (decision
/// M1-70). `true` when it goes to the window's own controls.
#[cfg(test)]
fn on_key(
    chord: &mut keys::Chord,
    forwarder: &mut Forwarder,
    viewer: &mut ViewerState,
    key: keys::KeyInput,
    now: Instant,
) -> bool {
    route_key(chord, forwarder, viewer, key, now) == KeyTo::Window
}

/// One key of the stream window at `now`, through the chord first (decision
/// M1-70): where it went.
fn route_key(
    chord: &mut keys::Chord,
    forwarder: &mut Forwarder,
    viewer: &mut ViewerState,
    key: keys::KeyInput,
    now: Instant,
) -> KeyTo {
    // While paused, keys go to the window's controls, as in a view-only
    // session; the chord does not resume.
    let sends = forwarder.is_open() && !forwarder.is_paused();
    match keys::key_route(chord, viewer.keyboard_local, sends, key) {
        keys::Route::Host { usb, pressed } => {
            forwarder.key(usb, pressed);
            return KeyTo::Host(pressed);
        }
        keys::Route::Window => return KeyTo::Window,
        keys::Route::Nowhere => {}
        keys::Route::TakeBack => {
            // The modifiers pressed before the M already went to the host:
            // it lets go of everything first. Full screen is left after
            // that, once the ReleaseAll is out.
            forwarder.release_all();
            viewer.keyboard_local = true;
            viewer.show_toolbar(now);
            viewer.leave_fullscreen();
        }
        keys::Route::GiveBack => viewer.keyboard_local = false,
    }
    KeyTo::Nowhere
}

/// Whether a close request of a window with Alt held is the desktop's
/// Alt+F4: on Windows and the Linux desktops. On macOS Alt (Option)+F4
/// closes nothing, and an Option-click on the close button is the usual
/// "close every window": a close there ends the session as any other does.
const ALT_CLOSE_IS_ALT_F4: bool = !cfg!(target_os = "macos");

/// A close request of the stream window: whether it ends the session.
///
/// While the keyboard is on the remote computer in a control session (not
/// taken back with the chord, not paused, the picture in) and Alt is held,
/// it is the Alt+F4 that Windows (winit hands no F4 key, and DefWindowProc
/// turns it into a close) or the desktop (mutter takes the binding before
/// the window sees F4) made a close of this window: F4 goes to the remote
/// computer, where Alt already went, and the session stays. Every other
/// close ends it, as do End session and, with the keyboard taken back
/// (Ctrl+Alt+Shift+M, decision M1-70), Alt+F4 itself; so does every close
/// on macOS ([`ALT_CLOSE_IS_ALT_F4`]).
fn on_close_request(chord: &keys::Chord, forwarder: &mut Forwarder, viewer: &ViewerState) -> bool {
    close_ends_session(ALT_CLOSE_IS_ALT_F4, chord, forwarder, viewer)
}

/// [`on_close_request`] where a close with Alt held is (`alt_f4`) or is
/// not the desktop's Alt+F4.
fn close_ends_session(
    alt_f4: bool,
    chord: &keys::Chord,
    forwarder: &mut Forwarder,
    viewer: &ViewerState,
) -> bool {
    if alt_f4 && forwarder.takes_keys() && !viewer.keyboard_local && chord.alt_held() {
        forwarder.send_combo(&[keys::F4]);
        return false;
    }
    true
}

/// A pointer button of the stream window: a press that goes to the host
/// also gives it the keyboard back. A press while the details or the Send
/// keys, Quality or Screens menu are open only closes them: it goes
/// nowhere, nor does its release, which finds nothing held.
fn on_button(forwarder: &mut Forwarder, viewer: &mut ViewerState, button: Button, pressed: bool) {
    if pressed && (viewer.details || viewer.keys_menu || viewer.quality_menu || viewer.screens_menu)
    {
        return;
    }
    if pressed && forwarder.counts_press() {
        viewer.keyboard_local = false;
    }
    forwarder.button(button, pressed);
}

/// What one of the viewer's actions does (decision M1-70). The toolbar's
/// controls change only the window's own state; End session, a pick in the
/// Quality menu (a preset for the host) and a choice in the Screens menu (a
/// monitor for the host), both in control and view-only sessions alike,
/// and the services' panels (a message, the Clipboard switch, a request of
/// the Files panel, each only for what the window [`offered`]) are the ones
/// that ask the tokio side for anything. `viewing`, the signed level, is
/// only read: no action raises the level or opens a closed forwarder, and
/// neither a pick nor a choice touches the forwarder. Opening the chat, or
/// its field taking the focus, takes the keyboard from the host as the
/// chord does: everything held there is let go first.
fn apply_viewer_action(
    forwarder: &mut Forwarder,
    viewer: &mut ViewerState,
    viewing: Option<&Viewing>,
    action: &Action,
) -> Option<Command> {
    match action {
        Action::EndViewing => Some(Command::EndViewing),
        Action::Viewer(ViewerAction::Pin(on)) => {
            viewer.pinned = *on;
            None
        }
        Action::Viewer(ViewerAction::Details(open)) => {
            viewer.details = *open;
            None
        }
        Action::Viewer(ViewerAction::KeysMenu(open)) => {
            viewer.keys_menu = *open;
            // One menu at a time.
            viewer.quality_menu &= !*open;
            viewer.screens_menu &= !*open;
            None
        }
        Action::Viewer(ViewerAction::QualityMenu(open)) => {
            viewer.quality_menu = *open;
            viewer.keys_menu &= !*open;
            viewer.screens_menu &= !*open;
            None
        }
        Action::Viewer(ViewerAction::ScreensMenu(open)) => {
            viewer.screens_menu = *open;
            viewer.keys_menu &= !*open;
            viewer.quality_menu &= !*open;
            None
        }
        // To the host of the session being viewed, once it listed its
        // monitors; the menu closes, and the screen already shown asks for
        // nothing.
        Action::Viewer(ViewerAction::ShowScreen(id)) => {
            viewer.screens_menu = false;
            viewing
                .and_then(|v| v.screens.as_ref())
                .filter(|s| s.shown != *id)
                .map(|_| Command::ShowScreen(*id))
        }
        // To the host of the session being viewed, if one is; the menu
        // closes and says "Changing…" until the host applies it.
        Action::Viewer(ViewerAction::Quality(preset)) => {
            let applied = viewing.and_then(|v| v.stream.applied_preset());
            viewer.pick_quality(*preset, applied, Instant::now());
            viewing.map(|_| Command::Quality(*preset))
        }
        // In a control session only; Ctrl+Alt+Del only to a host that said
        // it does not run Windows, never into a silent loss.
        Action::Viewer(ViewerAction::SendKeys(combo)) => {
            let sendable = *combo != Combo::CtrlAltDel || viewer.host_windows() == Some(false);
            if sendable && viewing.is_some_and(|v| v.control) {
                forwarder.send_combo(combo.usages());
            }
            viewer.keys_menu = false;
            None
        }
        Action::Viewer(ViewerAction::OneToOne(on)) => {
            viewer.one_to_one = *on;
            None
        }
        // The window's own: nothing goes to the host.
        Action::Viewer(ViewerAction::Fullscreen(on)) => {
            viewer.fullscreen = *on;
            None
        }
        // The switch, in a control session only: the one way to resume.
        Action::Viewer(ViewerAction::Pause(pause)) => {
            if viewing.is_some_and(|v| v.control) {
                forwarder.pause(*pause);
            }
            None
        }
        // The window saves the picture it has; nothing goes to the host.
        Action::Viewer(ViewerAction::Screenshot) => None,
        Action::Viewer(ViewerAction::Chat(open)) => {
            viewer.open_chat(*open, forwarder);
            None
        }
        Action::Viewer(ViewerAction::ChatField) => {
            viewer.take_keyboard(forwarder);
            None
        }
        // What the field holds, sanitised as the host will show it; nothing
        // when it is empty or chat went.
        Action::Viewer(ViewerAction::SendChat) => {
            let offer = viewing.map_or(0, |v| offered(v, viewer));
            if offer & caps::CHAT == 0 {
                return None;
            }
            let text = viewer.take_chat();
            if text.trim().is_empty() {
                return None;
            }
            sanitize_peer_text(&text).map(|text| Command::Services(ViewerOp::Chat(text)))
        }
        // It opens only on a tab offered.
        Action::Viewer(ViewerAction::Files(open)) => {
            let offer = viewing.map_or(0, |v| offered(v, viewer));
            viewer.open_files(*open && offer & (caps::UPLOAD | caps::BROWSE) != 0, offer);
            None
        }
        Action::Viewer(ViewerAction::FilesTab(tab)) => {
            let offer = viewing.map_or(0, |v| offered(v, viewer));
            if offer & tab.cap() != 0 {
                viewer.files_tab = *tab;
            }
            None
        }
        // Only for a window that shares its clipboard, where the host
        // grants it.
        Action::Viewer(ViewerAction::Clipboard(on)) => {
            let v = viewing?;
            let shares = v.services.as_ref().is_some_and(|s| s.shares_clipboard);
            (shares && offered(v, viewer) & caps::CLIP != 0)
                .then_some(Command::Services(ViewerOp::ClipSwitch(*on)))
        }
        Action::Viewer(ViewerAction::File(op)) => {
            let offer = viewing.map_or(0, |v| offered(v, viewer));
            (offer & op.needs() != 0).then(|| Command::Services(file_op(*op)))
        }
        _ => None,
    }
}

/// A request of the Files panel as the services stream takes it: handles
/// only, never a path.
fn file_op(op: FileOp) -> ViewerOp {
    match op {
        FileOp::OpenRemote(handle) => ViewerOp::OpenRemote(handle),
        FileOp::Download(handle) => ViewerOp::Download(handle),
        FileOp::OpenLocal(handle) => ViewerOp::OpenLocal(handle),
        FileOp::Send(handle) => ViewerOp::UploadLocal(handle),
        FileOp::Cancel(xfer) => ViewerOp::Cancel(xfer),
    }
}

/// A file dropped on the stream window at `now` (X11, Windows): it goes to
/// the host only where the window offers sending files, and the Files panel
/// opens on "Send files" with the toolbar, so that its transfer shows. The
/// services stream judges the path by this computer's own rules before
/// anything is offered (a Tornect folder, a folder, a missing file: its row
/// fails and nothing is sent). Its path is never logged.
fn dropped_file(
    viewer: &mut ViewerState,
    viewing: Option<&Viewing>,
    path: std::path::PathBuf,
    now: Instant,
) -> Option<Command> {
    let offer = offered(viewing?, viewer);
    if offer & caps::UPLOAD == 0 {
        return None;
    }
    viewer.open_files(true, offer);
    viewer.files_tab = FilesTab::Mine;
    viewer.show_toolbar(now);
    Some(Command::Services(ViewerOp::UploadPath(path)))
}

/// Hand the forwarder the host's hold (`hold`, the seq of a `REMAPPED`
/// list's first picture) when it is new since the last frame (`seen`), then
/// the seq of the picture on screen (`drawn`): the monitors design's V5.
fn follow_hold(
    forwarder: &mut Forwarder,
    seen: &mut Option<u32>,
    hold: Option<u32>,
    drawn: Option<u32>,
) {
    if hold != *seen {
        *seen = hold;
        if let Some(seq) = hold {
            forwarder.hold_from(seq);
        }
    }
    if let Some(seq) = drawn {
        forwarder.drawn(seq);
    }
}

/// A rectangle in points as the forwarder takes it, in physical pixels.
fn to_pixels(rect: egui::Rect, pixels_per_point: f64) -> PictureRect {
    PictureRect {
        x: f64::from(rect.min.x) * pixels_per_point,
        y: f64::from(rect.min.y) * pixels_per_point,
        width: f64::from(rect.width()) * pixels_per_point,
        height: f64::from(rect.height()) * pixels_per_point,
    }
}

/// The stream window lost the keyboard: the chord forgets its modifiers,
/// and the host lets go of everything this viewer holds.
fn on_focus_lost(chord: &mut keys::Chord, forwarder: &mut Forwarder) {
    chord.reset();
    forwarder.focus_lost();
}

/// The application: the main window, the stream window while a session is
/// viewed, the indicator window while this screen is shared, and the channels
/// to the tokio side.
pub struct App {
    shared: Arc<Shared>,
    popups: Arc<Popups>,
    link: Arc<StreamLink>,
    commands: mpsc::UnboundedSender<Command>,
    main: Option<Surface>,
    stream: Option<StreamView>,
    /// The indicator window, while this screen is shared.
    indicator: Option<Surface>,
    /// Whether the indicator should be up, and what it shows.
    shown: Indicator,
    /// The indicator is a see-through pill (the desktop composites it).
    indicator_rounded: bool,
    /// Where the indicator window was last placed (not Wayland): it moves
    /// again only when the monitor it belongs on changes, so a window the
    /// person dragged elsewhere stays there until then.
    indicator_at: Option<PhysicalPosition<i32>>,
    /// The indicator probe of a start in background mode (§B.1.1): the
    /// indicator's window, opened once right after the main window and closed
    /// at its first frame, and where it stands.
    probe: Option<(Surface, ProbeState<WindowId>)>,
    /// Background mode (§B.1.1): which host sheets have their desktop
    /// notification.
    notices: super::notice::Notices,
    /// The block windows of the requests in their block window, one per
    /// monitor each (§B.8.6.3).
    blocks: Vec<BlockSurface>,
    /// The requests whose block windows were opened (or tried: a window that
    /// failed to open is not tried again for the same request).
    blocks_opened: Vec<u64>,
    /// When the block windows were last put back on top.
    blocks_asserted: Option<Instant>,
    /// The user closed the stream window of the session still in the model.
    stream_dismissed: bool,
    form: Form,
    quit_at: Option<Instant>,
    /// The card of a Rotate ID that did not finish was closed: the window
    /// goes (§B.8.12).
    leave: bool,
    /// Where the stream window opens (the preview puts it beside the main
    /// window; otherwise the desktop places it).
    pub stream_at: Option<(i32, i32)>,
    /// The main window's title: a connect-only instance says so, so that two
    /// instances on one desktop can be told apart.
    pub title: &'static str,
    /// The theme every window draws with: the one saved in the settings,
    /// from the model (`Settings::theme`).
    theme: egui::ThemePreference,
    /// The main window's height (the preview opens a taller one for a card
    /// low on its page).
    pub height: f64,
    /// Started in background mode (§B.1.1): the "indicator shown" fact that
    /// the indicator probe sets. `None` for a window started by hand.
    pub background: Option<crate::host::IndicatorShown>,
    /// The stream window offers screenshots, saved in the Pictures folder:
    /// off unless set, so the preview, which writes nothing on this
    /// computer, never offers them.
    pub screenshots: bool,
    /// The stream window reads and sets this computer's clipboard for the
    /// sessions' services ([`App::share_clipboard`]): off unless set.
    clipboard: bool,
    /// The preview's `--sheet viewer-…`: what the stream window opens with
    /// (its Quality menu with a pick on its way, or its details).
    pub stream_sheet: Option<super::preview::StreamSheet>,
    /// Why the window could not run.
    pub error: Option<anyhow::Error>,
}

impl App {
    /// Draw `shared`, answer through `popups`, view through `link`, and ask
    /// the tokio side through `commands`.
    #[must_use]
    pub fn new(
        shared: Arc<Shared>,
        popups: Arc<Popups>,
        link: Arc<StreamLink>,
        commands: mpsc::UnboundedSender<Command>,
    ) -> Self {
        let theme = preference(shared.read(|m| m.settings.theme));
        Self {
            shared,
            popups,
            link,
            commands,
            main: None,
            stream: None,
            indicator: None,
            shown: Indicator::default(),
            indicator_rounded: false,
            indicator_at: None,
            probe: None,
            notices: super::notice::Notices::default(),
            blocks: Vec::new(),
            blocks_opened: Vec::new(),
            blocks_asserted: None,
            stream_dismissed: false,
            form: Form::default(),
            quit_at: None,
            leave: false,
            stream_at: None,
            title: "Tornect",
            theme,
            height: 760.0,
            background: None,
            screenshots: false,
            clipboard: false,
            stream_sheet: None,
            error: None,
        }
    }

    /// Draw every window in the theme the settings hold now: a theme chosen
    /// on the settings page applies once it is saved, without a restart.
    fn sync_theme(&mut self) {
        let theme = preference(self.shared.read(|m| m.settings.theme));
        if theme == self.theme {
            return;
        }
        self.theme = theme;
        let surfaces = self
            .main
            .iter()
            .chain(self.stream.iter().map(|v| &v.surface))
            .chain(self.indicator.iter())
            .chain(self.blocks.iter().map(|b| &b.surface));
        for surface in surfaces {
            surface.ctx.set_theme(theme);
            surface.window.request_redraw();
        }
    }

    /// Open the main window on `page`.
    pub fn open_page(&mut self, page: Page) {
        self.form.page = page;
    }

    /// What the window remembers of what is typed and open (the preview
    /// opens a card through it).
    pub fn form_mut(&mut self) -> &mut Form {
        &mut self.form
    }

    /// A `tornect:` link this window was opened for, or one a later launch
    /// sent (design `invite` §2.4): at most an ID in the connect field,
    /// checked again against this computer's own (`Form::link_arrived`).
    /// It sends no command and changes nothing of the model.
    pub fn link_arrived(&mut self, link: ShownLink) {
        let own = self.shared.read(Model::own_id);
        self.form.link_arrived(link, own);
    }

    /// `Wake::Show` (a second launch, §B.1.1, or an opened link): the raise
    /// of [`on_show`] when the main window is up, every open card armed
    /// again; then the link, if one came, which the window takes whether or
    /// not it is up yet.
    fn show(&mut self, link: Option<ShownLink>) {
        if let Some(main) = &self.main {
            on_show(&*main.window, &mut self.form);
            main.window.request_redraw();
        }
        if let Some(link) = link {
            self.link_arrived(link);
        }
    }

    /// The wakes taken without the event loop: a new picture for the stream
    /// window, `Show` (its raise, then its link: [`Self::show`]) and
    /// `Nudge` ([`nudge`]). Any other is given back for `user_event` to take
    /// with the loop.
    fn wake_window(&mut self, why: Wake) -> Option<Wake> {
        match why {
            Wake::Frame => {
                if let Some(view) = &self.stream {
                    view.surface.window.request_redraw();
                }
                None
            }
            Wake::Show(link) => {
                self.show(link);
                None
            }
            Wake::Nudge => {
                if let Some(main) = &self.main {
                    nudge(&*main.window);
                }
                None
            }
            Wake::Model | Wake::Attention | Wake::Quit => Some(why),
        }
    }

    fn command(&self, command: Command) {
        // The tokio side outlives the window; a send can only fail after it
        // has shut down, when nothing is left to do anyway.
        let _ = self.commands.send(command);
    }

    /// Close the stream window, and forget a picture it never drew, so that
    /// the next session's window cannot show it (SLICE-E E1-3).
    fn close_stream(&mut self) {
        self.stream = None;
        self.link.slot.clear();
    }

    fn quit(&mut self, el: &ActiveEventLoop) {
        if self.quit_at.is_none() {
            self.quit_at = Some(Instant::now());
            self.command(Command::Quit);
            self.close_stream();
            self.shared
                .update(|m| m.note("closing: ending sessions and leaving Tor…"));
        }
        if self.shared.read(|m| m.closed) {
            el.exit();
        }
    }

    /// Open the stream window when a session goes live, close it when it ends.
    fn sync_stream(&mut self, el: &ActiveEventLoop) {
        let live = self.shared.read(|m| match &m.client {
            ClientStage::Live(v) => Some(v.control),
            _ => None,
        });
        match live {
            None => {
                self.close_stream();
                self.stream_dismissed = false;
            }
            Some(_) if self.stream.is_some() || self.stream_dismissed || self.quit_at.is_some() => {
            }
            Some(control) => {
                let setup = self.main_device(el);
                // How the window opens: as the settings hold it now.
                let stored = self.shared.read(|m| m.settings.viewer);
                // A neutral title: the window manager, the taskbar, Alt+Tab
                // and screen-share pickers read it, so it names nobody (the
                // toolbar inside the window names the host only while this
                // screen is not shared).
                let mut attrs = Window::default_attributes()
                    .with_title(STREAM_TITLE)
                    .with_inner_size(LogicalSize::new(1280.0, 760.0));
                if let Some((x, y)) = self.stream_at {
                    attrs = attrs.with_position(PhysicalPosition::new(x, y));
                }
                match Surface::new(el, attrs, setup, self.theme, false) {
                    Ok(surface) => {
                        let max = surface.painter.max_texture_side().unwrap_or(8192);
                        let mut viewer = ViewerState::opened(&stored);
                        // winit hands dropped files over on X11 and Windows,
                        // never on Wayland.
                        viewer.drops = !wayland(el);
                        if let Some(sheet) = self.stream_sheet {
                            super::preview::open_stream(sheet, &mut viewer, Instant::now());
                        }
                        self.stream = Some(StreamView {
                            surface,
                            video: VideoTexture::new(u32::try_from(max).unwrap_or(8192)),
                            picture: Picture::default(),
                            forwarder: Forwarder::new(control),
                            last_flush: Instant::now(),
                            input_sent: 0,
                            viewer,
                            chord: keys::Chord::default(),
                            fullscreen: false,
                            drawn: None,
                            hold: None,
                        });
                    }
                    Err(e) => {
                        let line = format!("the stream window did not open: {e:#}");
                        self.shared.update(|m| m.note(line));
                        self.command(Command::EndViewing);
                        self.stream_dismissed = true;
                    }
                }
            }
        }
    }

    /// The main window's wgpu device, for another window to paint on.
    fn main_device(&self, el: &ActiveEventLoop) -> WgpuSetup {
        self.main
            .as_ref()
            .and_then(|m| m.painter.render_state())
            .map_or_else(
                || new_device(el.owned_display_handle()),
                |rs| {
                    WgpuSetup::Existing(WgpuSetupExisting {
                        instance: rs.instance.clone(),
                        adapter: rs.adapter.clone(),
                        device: rs.device.clone(),
                        queue: rs.queue.clone(),
                    })
                },
            )
    }

    /// Where the indicator window of `rows` sessions belongs now
    /// (`indicator::place`): the top-right of the monitor the newest shared
    /// session's pictures show, else of the primary monitor (else the first
    /// one listed). The desktop honours it where it lets a client place its
    /// window (not Wayland).
    fn indicator_position(
        &self,
        el: &ActiveEventLoop,
        rows: usize,
    ) -> Option<PhysicalPosition<i32>> {
        let handles: Vec<_> = el.available_monitors().collect();
        let primary = el
            .primary_monitor()
            .and_then(|p| handles.iter().position(|m| *m == p));
        let monitors: Vec<_> = handles
            .iter()
            .map(|m| indicator::Monitor {
                position: m.position(),
                size: m.size(),
                scale: m.scale_factor(),
            })
            .collect();
        let sharing = self.shared.read(|m| m.sharing.clone());
        indicator::place(&sharing, &monitors, primary, rows)
    }

    /// A new indicator window for `rows` sessions, `window` large, and
    /// where it was put.
    fn open_indicator(
        &mut self,
        el: &ActiveEventLoop,
        rows: usize,
        window: LogicalSize<f64>,
    ) -> anyhow::Result<(Surface, Option<PhysicalPosition<i32>>)> {
        let position = self.indicator_position(el, rows);
        let setup = self.main_device(el);
        // A pill where the desktop composites transparent windows, a square
        // elsewhere.
        self.indicator_rounded = indicator::rounded_here(wayland(el));
        let attrs =
            indicator::attributes(window, position).with_transparent(self.indicator_rounded);
        Surface::new(el, attrs, setup, self.theme, self.indicator_rounded)
            .map(|surface| (surface, position))
    }

    /// The indicator probe of a start in background mode (§B.1.1): the
    /// indicator's window, opened once right after the main window; its first
    /// frame sets the "indicator shown" fact and it closes at once. Where the
    /// desktop cannot keep it on top (Wayland), the compositor's own
    /// screen-sharing indicator is the plan's fallback, and the probe proves
    /// the window itself. A window started by hand runs no probe.
    fn start_probe(&mut self, el: &ActiveEventLoop) {
        if self.background.is_none() || self.probe.is_some() {
            return;
        }
        match self.open_indicator(el, 1, indicator::size(1, 0)) {
            Ok((surface, _)) => {
                let state = ProbeState::opened(surface.window.id(), Instant::now());
                self.probe = Some((surface, state));
            }
            Err(e) => self.probe_failed(&format!("{e:#}")),
        }
    }

    /// An event of the probe window, as [`ProbeState`] decides it: its first
    /// frame is drawn and then sets the fact; a frame past its deadline
    /// fails it; anything else leaves it waiting.
    fn probe_event(&mut self, id: WindowId, event: &WindowEvent) {
        let Some((surface, state)) = self.probe.take() else {
            return;
        };
        match state.on_event(id, event, Instant::now()) {
            ProbeState::Drew => self.draw_probe(surface),
            ProbeState::Failed => self.probe_failed(&probe_late()),
            waiting @ ProbeState::Waiting { .. } => self.probe = Some((surface, waiting)),
        }
    }

    /// The probe's first frame: the indicator as it looks with no session
    /// (nothing on it can be pressed before it closes, so its actions are
    /// dropped), then the fact, then the window closes.
    fn draw_probe(&mut self, mut surface: Surface) {
        let rounded = self.indicator_rounded;
        surface.paint(|ui| {
            view::indicator_pill(
                ui,
                &[],
                &std::collections::HashSet::new(),
                Instant::now(),
                &mut Vec::new(),
                rounded,
            );
        });
        self.probe_drew();
    }

    /// The probe drew its first frame: the indicator can be shown, and the
    /// host may serve unattended sessions (§B.1.1).
    fn probe_drew(&mut self) {
        self.probe = None;
        if let Some(shown) = &self.background {
            shown.set();
        }
    }

    /// The probe did not open, or drew nothing in time: the fact stays unset,
    /// so unattended sessions stay refused, and the recent activity says so.
    fn probe_failed(&mut self, why: &str) {
        self.probe = None;
        let line = format!(
            "the sharing indicator could not be shown ({why}); unattended sessions are refused \
             until it is"
        );
        tracing::warn!("{line}");
        self.shared.update(|m| m.note(line));
    }

    /// Background mode (§B.1.1): each host sheet is mirrored by one desktop
    /// notification, shown when the sheet opens and taken down when it
    /// closes (the sheet itself raises the window through
    /// `Wake::Attention`). A window started by hand shows none: it is up,
    /// with its sheet.
    fn sync_notices(&mut self) {
        if self.background.is_none() {
            return;
        }
        let popups = self.shared.read(|m| m.popups.clone());
        for change in self.notices.sync(&popups) {
            self.command(Command::Notice(change));
        }
    }

    /// Open the indicator window at the first shared session, redraw it on a
    /// change, close it at the last end.
    fn sync_indicator(&mut self, el: &ActiveEventLoop) {
        let sharing = self.shared.read(|m| m.sharing.clone());
        match self.shown.sync(&sharing) {
            Change::Keep => {}
            Change::Open => {
                match self.open_indicator(el, self.shown.rows(), self.shown.window_size()) {
                    Ok((surface, at)) => {
                        self.indicator = Some(surface);
                        self.indicator_at = at;
                    }
                    Err(e) => {
                        // The banner in the main window still shows the session
                        // (brought up first in background mode); the next session
                        // tries again.
                        let line = format!("the sharing indicator did not open: {e:#}");
                        tracing::warn!("{line}");
                        self.shared.update(|m| m.note(line));
                        if let Some(main) = &self.main {
                            on_indicator_failed(
                                &*main.window,
                                self.background.is_some(),
                                &mut self.form,
                            );
                        }
                    }
                }
            }
            Change::Redraw => {
                if let Some(surface) = &self.indicator {
                    let _ = surface.window.request_inner_size(self.shown.window_size());
                    surface.window.request_redraw();
                }
            }
            Change::Close => {
                self.indicator = None;
                self.indicator_at = None;
            }
        }
        // The monitor the session shows changed (the monitors design §4):
        // the window moves to it. Wayland places windows itself.
        if self.indicator.is_some() && !wayland(el) {
            let at = self.indicator_position(el, self.shown.rows());
            if let (Some(surface), Some(pos)) = (&self.indicator, at)
                && at != self.indicator_at
            {
                surface.window.set_outer_position(pos);
                self.indicator_at = at;
            }
        }
    }

    /// Open a block window on every monitor for each request now in its block
    /// window, and close those of the requests that ended (§B.8.6.3).
    fn sync_blocks(&mut self, el: &ActiveEventLoop) {
        let requests: Vec<u64> = self
            .shared
            .read(|m| m.blocks.iter().map(|b| b.id).collect());
        self.blocks.retain(|b| requests.contains(&b.request));
        self.blocks_opened.retain(|id| requests.contains(id));
        if self.blocks.is_empty() {
            self.blocks_asserted = None;
        }
        let on_wayland = wayland(el);
        for request in requests {
            if self.blocks_opened.contains(&request) {
                continue;
            }
            self.blocks_opened.push(request);
            // Every monitor the desktop lists, centred; one window where it
            // lists none.
            let monitors: Vec<_> = el.available_monitors().collect();
            let positions: Vec<_> = if monitors.is_empty() {
                vec![None]
            } else {
                monitors
                    .iter()
                    .map(|m| {
                        Some(block::centred(
                            m.position(),
                            m.size(),
                            m.scale_factor(),
                            block::size(),
                        ))
                    })
                    .collect()
            };
            let mut opened = Vec::with_capacity(positions.len());
            for position in positions {
                let setup = self.main_device(el);
                let surface = Surface::new(
                    el,
                    block::attributes(position, on_wayland),
                    setup,
                    self.theme,
                    false,
                );
                // Wayland: no window stays on top; the focus is the best this
                // window can ask for (§B.8.6.3).
                if let (Ok(surface), true) = (&surface, on_wayland) {
                    surface.window.focus_window();
                }
                opened.push(surface);
            }
            self.place_blocks(request, opened);
        }
    }

    /// Request `request`'s block windows as they opened, one per monitor: each
    /// that opened is kept, each that did not is said in the recent activity,
    /// and when none opened the request's block window is told at once that
    /// it was shown nowhere (§B.8.6.3). A window that opened counts as shown
    /// only at its first frame ([`Self::draw_block`]).
    fn place_blocks(&mut self, request: u64, opened: Vec<anyhow::Result<Surface>>) {
        self.place_kept_blocks(request, opened);
    }

    /// [`Self::place_blocks`] for any kind of kept window (the tests keep no GPU
    /// surface): a window that opened is kept and reports nothing, so it is not
    /// shown before its first frame.
    fn place_kept_blocks<W: KeptBlock>(&mut self, request: u64, opened: Vec<anyhow::Result<W>>) {
        let mut any = false;
        for surface in opened {
            match surface {
                Ok(surface) => {
                    surface.keep(self, request);
                    any = true;
                }
                Err(e) => {
                    let line = format!("a block window did not open: {e:#}");
                    tracing::warn!("{line}");
                    self.shared.update(|m| m.note(line));
                }
            }
        }
        if !any {
            self.popups.block_failed(request);
        }
    }

    fn draw_block(&mut self, index: usize) {
        let Some(open) = self.blocks.get_mut(index) else {
            return;
        };
        let request = open.request;
        let Some(block) = self
            .shared
            .read(|m| m.blocks.iter().find(|b| b.id == request).cloned())
        else {
            return;
        };
        let mut actions = Vec::new();
        open.surface
            .paint(|ui| view::block_window(ui, &block, Instant::now(), &mut actions));
        // Its first frame: the request's block window was shown (§B.8.6.3);
        // later frames change nothing.
        self.popups.block_drew(request);
        for action in actions {
            self.act(action, None);
        }
    }

    fn block_event(&mut self, index: usize, event: &WindowEvent) {
        match event {
            // No close and no dismiss: the window lasts exactly its seconds.
            WindowEvent::CloseRequested => {
                tracing::debug!("a block window stays up until its time ends");
            }
            WindowEvent::RedrawRequested => self.draw_block(index),
            WindowEvent::Resized(size) => {
                if let Some(open) = self.blocks.get_mut(index) {
                    open.surface.resized(size.width, size.height);
                }
            }
            _ => {
                if let Some(open) = self.blocks.get_mut(index) {
                    open.surface.on_event(event);
                }
            }
        }
    }

    fn draw_indicator(&mut self) {
        let Some(surface) = &mut self.indicator else {
            return;
        };
        let (sharing, admin) = self
            .shared
            .read(|m| (m.sharing.clone(), m.admin_sessions.clone()));
        let mut actions = Vec::new();
        let rounded = self.indicator_rounded;
        surface.paint(|ui| {
            view::indicator_pill(ui, &sharing, &admin, Instant::now(), &mut actions, rounded);
        });
        for action in actions {
            self.act(action, None);
        }
    }

    fn indicator_event(&mut self, event: &WindowEvent) {
        let Some(surface) = &mut self.indicator else {
            return;
        };
        match event {
            // It stays up while the screen is shared (§B.6 "always"): Stop
            // ends the sharing, and the window goes with it.
            WindowEvent::CloseRequested => {
                tracing::debug!("the sharing indicator stays up while this screen is shared");
            }
            WindowEvent::RedrawRequested => self.draw_indicator(),
            WindowEvent::Resized(size) => surface.resized(size.width, size.height),
            _ => surface.on_event(event),
        }
    }

    fn draw_main(&mut self) {
        let Some(main) = &mut self.main else { return };
        let model = self.shared.read(Clone::clone);
        let mut actions = Vec::new();
        let form = &mut self.form;
        main.paint(|ui| view::main_window(ui, &model, form, Instant::now(), &mut actions));
        for action in actions {
            self.act(action, model.id.as_deref());
        }
    }

    fn draw_stream(&mut self) {
        let Some(view) = &mut self.stream else { return };
        if self.link.slot.take(&mut view.picture)
            && let Some(rs) = view.surface.painter.render_state()
        {
            let mut renderer = rs.renderer.write();
            // The details' "upload": this picture's write into the texture.
            let started = Instant::now();
            let upload = view
                .video
                .upload(&rs.device, &rs.queue, &mut renderer, &view.picture);
            view.viewer.upload_ms.add_duration(started.elapsed());
            if !matches!(upload, super::stream::Upload::Reject(_)) {
                view.drawn = Some(view.picture.seq);
            }
        }
        let viewing = self.shared.read(|m| match &m.client {
            ClientStage::Live(v) => Some(v.clone()),
            _ => None,
        });
        // Every frame: this computer may start sharing its screen during
        // the session, and the window then names nobody.
        view.viewer.shared = self.shared.read(|m| m.screen_shared(Instant::now()));
        // Every frame too: a live session of this computer's own host, as
        // the sharing indicator shows it; the strip says so in full screen.
        view.viewer.sharing = self.shared.read(|m| !m.sharing.is_empty());
        view.viewer.input_paused = view.forwarder.is_paused();
        view.viewer.screenshots = self.screenshots;
        view.viewer.host_notice = self.shared.read(Model::viewer_notice);
        self.sync_clipboard(viewing.as_ref(), Instant::now());
        let Some(view) = &mut self.stream else { return };
        let picture = view.video.id().zip(view.video.size());
        let mut actions = Vec::new();
        let mut drawn = None;
        let sent = view.input_sent;
        let viewer = &mut view.viewer;
        view.surface.paint(|ui| {
            drawn = view::stream_window(
                ui,
                viewing.as_ref(),
                picture,
                sent,
                Instant::now(),
                &mut actions,
                viewer,
            );
        });
        // What the toolbar drew over the picture never forwards its clicks.
        let ppp = f64::from(view.surface.ctx.pixels_per_point());
        let blocked = view.viewer.areas().iter().map(|r| to_pixels(*r, ppp));
        let visible = view.viewer.visible().map(|r| to_pixels(r, ppp));
        view.forwarder
            .set_areas(drawn.map(|r| to_pixels(r, ppp)), visible, blocked.collect());
        // V5: nothing positional made against a picture from before the
        // host's screen changed goes out, until a picture of the new one is
        // on screen; then the pointer's position goes out again.
        let hold = viewing
            .as_ref()
            .and_then(|v| v.screens.as_ref())
            .and_then(|s| s.hold_from);
        follow_hold(&mut view.forwarder, &mut view.hold, hold, view.drawn);
        for action in actions {
            self.act(action, None);
        }
    }

    fn act(&mut self, action: Action, id: Option<&str>) {
        match action {
            Action::Connect(id) => self.command(Command::Connect(id)),
            Action::ConnectAnyway(id) => self.command(Command::ConnectAnyway(id)),
            Action::AdminConfirm { id } => {
                // Only a sheet that offers the administrator answer shows its
                // confirmation (§B.2.1).
                self.popups.shared().update(|m| {
                    if m.levels.get(&id).is_some_and(|l| {
                        matches!(l.answers.admin, Some(AdminPath::TornectConfirmation { .. }))
                    }) {
                        m.admin_confirm.insert(id);
                    }
                });
            }
            Action::AdminPrompt { id } => {
                if tornect_core::levels::ADMIN_HELPER {
                    // The answer goes to the host, which asks Windows to
                    // start the administrator helper between the answer and
                    // the accept (§B.8.7.5). Cancelled, failed or late, the
                    // sheet comes back saying administrator access was not
                    // given, with the other answers, armed anew; the window's
                    // return from Windows' prompt re-arms it too.
                    let _ = self.popups.answer_session(
                        id,
                        tornect_signal::pairing::SessionDecision::AllowOnceAdmin,
                    );
                } else {
                    // No helper in this build: the answer ends at once as a
                    // cancelled prompt does: the sheet says administrator
                    // access was not given, keeps its other answers, and arms
                    // them again, as on the prompt's return.
                    self.form.rearm(id);
                    self.popups.shared().update(|m| {
                        if m.popups.iter().any(|p| p.id == id) {
                            m.admin_not_given.insert(id);
                        }
                    });
                }
            }
            Action::StopSharing => self.command(Command::StopSharing),
            Action::ShowChat { session_id } => {
                // The indicator's Chat (the services design §7.3): the raise
                // of a second launch (`Wake::Show`: never the focus, every
                // card armed again), and the session's chat field ready.
                self.form.chat_focus = Some(session_id);
                self.show(None);
            }
            Action::MoveIndicator => {
                if let Some(surface) = &self.indicator
                    && let Err(e) = surface.window.drag_window()
                {
                    tracing::debug!(error = %e, "moving the sharing indicator");
                }
            }
            Action::EndViewing | Action::Viewer(_) => {
                // Every action of the viewer goes through one function; with
                // no stream window up, End still ends.
                let viewing = self.shared.read(|m| match &m.client {
                    ClientStage::Live(v) => Some(v.clone()),
                    _ => None,
                });
                let (mut closed, mut unused) = (Forwarder::new(false), ViewerState::default());
                let (forwarder, viewer) = match &mut self.stream {
                    Some(view) => (&mut view.forwarder, &mut view.viewer),
                    None => (&mut closed, &mut unused),
                };
                if let Some(command) =
                    apply_viewer_action(forwarder, viewer, viewing.as_ref(), &action)
                {
                    self.command(command);
                }
                self.send_input();
                if action == Action::Viewer(ViewerAction::Screenshot) {
                    self.screenshot();
                }
            }
            Action::DismissConnect => self.popups.shared().update(|m| {
                if matches!(m.client, ClientStage::Ended(_)) {
                    m.client = ClientStage::Idle;
                    m.dial = super::model::Dial::default();
                }
            }),
            Action::Grant => self.command(Command::Grant),
            Action::Revoke => self.command(Command::Revoke),
            Action::Pair {
                id,
                decision,
                pointer,
            } => {
                // Not the label typed: no name goes to the log.
                let accepted = matches!(
                    decision,
                    tornect_signal::pairing::PairDecision::Accept { .. }
                );
                tracing::debug!(id, accepted, pointer, "pairing question answered");
                self.popups.answer_pairing(id, decision);
                self.form.labels.remove(&id);
                self.form.codes.remove(&id);
            }
            Action::PairCode { id, code, label } => {
                // Neither the code nor the label goes to the log.
                tracing::debug!(id, "pairing code typed");
                self.popups.answer_pairing_code(id, &code, label);
                self.form.labels.remove(&id);
                self.form.codes.remove(&id);
            }
            Action::Session {
                id,
                decision,
                pointer,
            } => {
                tracing::debug!(id, ?decision, pointer, "session question answered");
                self.popups.answer_session(id, decision);
            }
            Action::Ask { id, allow, pointer } => {
                tracing::debug!(id, allow, pointer, "\"Ask before starting\" answered");
                self.popups.answer_ask(id, allow);
            }
            Action::Block { id } => {
                tracing::debug!(id, "Block pressed in a block window");
                self.popups.answer_block(id);
            }
            Action::AcknowledgeBanner => self.command(Command::AcknowledgeBanner),
            Action::Confirm {
                id,
                matched,
                pointer,
            } => {
                tracing::debug!(id, matched, pointer, "code question answered");
                self.popups.answer_confirm(id, matched);
            }
            Action::CopyId => {
                if let (Some(main), Some(id)) = (&mut self.main, id) {
                    main.state.set_clipboard_text(id.replace(' ', ""));
                }
            }
            Action::Copy(text) => {
                if let Some(main) = &mut self.main {
                    main.state.set_clipboard_text(text);
                }
            }
            Action::Ping(id) => self.command(Command::Ping(id)),
            Action::ForgetHost(id) => self.command(Command::ForgetHost(id)),
            Action::RenameHost(id, name) => self.command(Command::RenameHost(id, name)),
            Action::SaveEntry(id, name) => self.command(Command::SaveEntry(id, name)),
            Action::ClearHistory => self.command(Command::ClearHistory),
            Action::SetHistory(on) => self.command(Command::SetHistory(on)),
            Action::SaveSettings(change) => self.command(Command::SaveSettings(change)),
            Action::Manager(op) => self.command(Command::Manager(op)),
            Action::FirstRunName(name) => self.command(Command::FirstRunName(name)),
            Action::AskPassword(id) => {
                self.form.ua.clear();
                self.command(Command::AskPassword(id, None, None));
            }
            Action::AskAdmin(id, action) => {
                self.form.ua.clear();
                self.command(Command::AskPassword(id, Some(action), None));
            }
            Action::AskUnlock(id, device) => {
                self.form.ua.clear();
                self.command(Command::AskPassword(
                    id,
                    Some(crate::ua_client::AdminAction::Unlock),
                    Some(device),
                ));
            }
            Action::SubmitPrompt { pointer } => {
                // The accept answers the pointer only: no key sequence sends
                // a password, remembered or typed (§B.8.10).
                if !pointer {
                    return;
                }
                let Some(prompt) = self.popups.shared().read(|m| m.prompt.clone()) else {
                    self.form.ua.clear();
                    return;
                };
                let ua = &mut self.form.ua;
                let typed = std::mem::take(&mut ua.password);
                let choice = super::backend::UaChoice {
                    password: (!typed.is_empty()).then(|| super::backend::Secret(typed)),
                    view_only: ua.view_only,
                    remember: ua.remember,
                    administrator: ua.administrator && prompt.may_admin,
                };
                self.form.ua.clear();
                self.popups.shared().update(|m| m.prompt = None);
                self.command(match prompt.admin {
                    Some(action) => Command::Admin(prompt.id, action, prompt.target, choice),
                    None => Command::ConnectUnattended(prompt.id, choice),
                });
            }
            Action::ClosePrompt => {
                self.form.ua.clear();
                self.popups.shared().update(|m| m.prompt = None);
            }
            Action::ConfirmSetupChanged(id) => self.command(Command::ConfirmSetupChanged(id)),
            Action::CloseWindow => self.leave = true,
            Action::DeviceWords(key) => self.command(Command::DeviceWords(key)),
            Action::RetryTor => self.command(Command::RetryTor),
            Action::HostServices { session_id, op } => {
                if let Some(command) =
                    host_services_action(&self.shared, &mut self.form, session_id, op)
                {
                    self.command(command);
                }
            }
        }
    }

    /// The stream window reads and sets this computer's clipboard for the
    /// viewed sessions' services (`on`; the design `services` §4.3), or not:
    /// off unless set, so the preview and the tests touch no clipboard.
    /// Sessions whose services start afterwards follow it. A session
    /// already viewed keeps the clipboard its services started with, except
    /// that turning it off takes it away at once: the window stops reading
    /// and setting, its switch goes, and the host hears the switch off.
    pub fn share_clipboard(&mut self, on: bool) {
        self.clipboard = on;
        if self.link.set_window_clipboard(on) || on {
            return;
        }
        let mut told = false;
        self.shared.update(|m| {
            if let ClientStage::Live(viewing) = &mut m.client
                && let Some(services) = &mut viewing.services
                && std::mem::take(&mut services.shares_clipboard)
            {
                told = services.clipboard;
            }
        });
        if told {
            self.command(Command::Services(ViewerOp::ClipSwitch(false)));
        }
    }

    /// Sync the stream window's clipboard with the viewed session's services
    /// at `now` (`viewing`: the session as this frame draws it, read from
    /// the model when `None`). Only where the window shares its clipboard.
    fn sync_clipboard(&mut self, viewing: Option<&Viewing>, now: Instant) {
        if !self.clipboard {
            return;
        }
        let Some(view) = &mut self.stream else { return };
        let read;
        let viewing = match viewing {
            Some(v) => Some(v),
            None => {
                read = self.shared.read(|m| match &m.client {
                    ClientStage::Live(v) => Some(v.clone()),
                    _ => None,
                });
                read.as_ref()
            }
        };
        view.viewer
            .follow_clipboard(viewing, &mut view.surface.state, &*self.link, now);
    }

    /// Save the stream window's last picture in the Pictures folder, on a
    /// thread of its own, never this one; the window says how it went at its
    /// next frame. No log line names the folder, the path or the file.
    fn screenshot(&mut self) {
        if !self.screenshots {
            return;
        }
        let Some(view) = &mut self.stream else { return };
        let done = view.viewer.screenshot_done();
        let failed = done.clone();
        let Some(dir) = tornect_core::paths::pictures_dir() else {
            let _ = failed.send(Err(io::ErrorKind::NotFound.into()));
            view.surface.window.request_redraw();
            return;
        };
        let picture = view.picture.clone();
        let now = SystemTime::now();
        let shared = Arc::clone(&self.shared);
        let spawned = std::thread::Builder::new()
            .name("tornect-screenshot".to_owned())
            .spawn(move || {
                let saved = super::screenshot::save(&dir, &picture, now);
                if let Err(e) = &saved {
                    tracing::debug!(kind = ?e.kind(), "a screenshot was not saved");
                }
                let _ = done.send(saved);
                shared.wake(Wake::Frame);
            });
        if spawned.is_err() {
            let _ = failed.send(Err(io::ErrorKind::Other.into()));
            view.surface.window.request_redraw();
        }
    }

    /// Send what the forwarder has ready, then apply the full screen the
    /// viewer wants.
    fn send_input(&mut self) {
        let Some(view) = &mut self.stream else { return };
        let (link, sent) = (&self.link, &mut view.input_sent);
        drain_then_fullscreen(
            &mut view.forwarder,
            |event| {
                if link.send(event) {
                    *sent += 1;
                } else {
                    tracing::debug!(
                        "an input event was not sent (no control session, or the queue is full)"
                    );
                }
            },
            &*view.surface.window,
            view.viewer.fullscreen,
            &mut view.fullscreen,
        );
    }

    fn stream_event(&mut self, event: WindowEvent) {
        let Some(view) = &mut self.stream else { return };
        let control = view.forwarder.is_open();
        match &event {
            WindowEvent::CloseRequested => {
                if !on_close_request(&view.chord, &mut view.forwarder, &view.viewer) {
                    self.send_input();
                    return;
                }
                // Closing the window ends the session, with its goodbye.
                self.command(Command::EndViewing);
                self.close_stream();
                self.stream_dismissed = true;
                return;
            }
            WindowEvent::RedrawRequested => {
                self.draw_stream();
                return;
            }
            WindowEvent::Resized(size) => {
                view.surface.resized(size.width, size.height);
                return;
            }
            // Every key goes through the chord first; keys go to the host by
            // physical scancode, and never to egui while the keyboard is on
            // the host in a control session (slice.md §2).
            WindowEvent::KeyboardInput {
                event: key,
                is_synthetic,
                ..
            } => {
                let input = keys::KeyInput {
                    usb: keys::usb_for_physical_key(key.physical_key),
                    pressed: key.state == ElementState::Pressed,
                    repeat: key.repeat,
                    synthetic: *is_synthetic,
                    is_m: keys::is_m(key),
                };
                let now = Instant::now();
                match route_key(
                    &mut view.chord,
                    &mut view.forwarder,
                    &mut view.viewer,
                    input,
                    now,
                ) {
                    KeyTo::Window => view.surface.on_event(&event),
                    // The first key to the host after a focus-in read that
                    // found nothing reads again, before the key goes out.
                    KeyTo::Host(true) => {
                        view.viewer.clip.key_to_host(now);
                        self.sync_clipboard(None, now);
                    }
                    KeyTo::Host(false) | KeyTo::Nowhere => {}
                }
            }
            WindowEvent::ModifiersChanged(_) if control && !view.viewer.keyboard_local => {}
            WindowEvent::CursorMoved { position, .. } => {
                view.forwarder.moved((position.x, position.y));
                view.surface.on_event(&event);
            }
            WindowEvent::CursorLeft { .. } => {
                view.forwarder.left();
                view.surface.on_event(&event);
            }
            WindowEvent::MouseInput {
                state, button: b, ..
            } => {
                if let Some(b) = button(*b) {
                    on_button(
                        &mut view.forwarder,
                        &mut view.viewer,
                        b,
                        *state == ElementState::Pressed,
                    );
                }
                view.surface.on_event(&event);
            }
            WindowEvent::MouseWheel { delta, .. } => {
                match delta {
                    MouseScrollDelta::LineDelta(x, y) => view
                        .forwarder
                        .wheel((f64::from(*x), f64::from(*y)), (0.0, 0.0)),
                    MouseScrollDelta::PixelDelta(p) => view.forwarder.wheel((0.0, 0.0), (p.x, p.y)),
                }
                view.surface.on_event(&event);
            }
            WindowEvent::Focused(false) => {
                on_focus_lost(&mut view.chord, &mut view.forwarder);
                view.viewer.clip.focus(false, Instant::now());
                view.surface.on_event(&event);
            }
            // The clipboard is read a while after the focus came, and the
            // host's text put on it then (design `services` §4.3).
            WindowEvent::Focused(true) => {
                view.viewer.clip.focus(true, Instant::now());
                view.surface.on_event(&event);
                view.surface.window.request_redraw();
            }
            WindowEvent::DroppedFile(path) => {
                let viewing = self.shared.read(|m| match &m.client {
                    ClientStage::Live(v) => Some(v.clone()),
                    _ => None,
                });
                let command = dropped_file(
                    &mut view.viewer,
                    viewing.as_ref(),
                    path.clone(),
                    Instant::now(),
                );
                view.surface.window.request_redraw();
                if let Some(command) = command {
                    self.command(command);
                }
            }
            _ => view.surface.on_event(&event),
        }
        self.send_input();
    }
}

impl ApplicationHandler<UserEvent> for App {
    fn resumed(&mut self, el: &ActiveEventLoop) {
        if self.main.is_some() {
            return;
        }
        let attrs = Window::default_attributes()
            .with_title(self.title)
            .with_inner_size(LogicalSize::new(1200.0, self.height))
            .with_min_inner_size(LogicalSize::new(960.0, 640.0));
        match Surface::new(
            el,
            attrs,
            new_device(el.owned_display_handle()),
            self.theme,
            false,
        ) {
            Ok(surface) => {
                start_minimised(&*surface.window, self.background.is_some());
                self.main = Some(surface);
                self.start_probe(el);
                self.sync_indicator(el);
                self.sync_blocks(el);
            }
            Err(e) => {
                self.error = Some(e.context("opening the Tornect window"));
                // Nothing can be shown: shut the tokio side down and leave.
                self.quit(el);
                el.exit();
            }
        }
    }

    fn user_event(&mut self, el: &ActiveEventLoop, event: UserEvent) {
        let UserEvent::Wake(why) = event;
        let Some(why) = self.wake_window(why) else {
            return;
        };
        match why {
            // Taken by `wake_window`.
            Wake::Frame | Wake::Show(_) | Wake::Nudge => {}
            Wake::Quit => {
                tracing::info!("asked to quit by a signal: ending every session");
                self.quit(el);
                if let Some(main) = &self.main {
                    main.window.request_redraw();
                }
            }
            Wake::Model | Wake::Attention => {
                // Rotate ID closes the window once it returned (§B.8.12).
                if self.quit_at.is_some() || self.shared.read(|m| m.rotating) {
                    self.quit(el);
                }
                self.sync_theme();
                self.sync_stream(el);
                self.sync_indicator(el);
                self.sync_blocks(el);
                self.sync_notices();
                for open in &self.blocks {
                    open.surface.window.request_redraw();
                }
                if let Some(main) = &self.main {
                    if why == Wake::Attention && ask_attention(&*main.window) {
                        self.form.window_came_back();
                    }
                    main.window.request_redraw();
                }
                if let Some(view) = &self.stream {
                    view.surface.window.request_redraw();
                }
                if let Some(surface) = &self.indicator {
                    surface.window.request_redraw();
                }
            }
        }
    }

    fn window_event(&mut self, el: &ActiveEventLoop, id: WindowId, event: WindowEvent) {
        if self
            .stream
            .as_ref()
            .is_some_and(|v| v.surface.window.id() == id)
        {
            self.stream_event(event);
            return;
        }
        if self.indicator.as_ref().is_some_and(|s| s.window.id() == id) {
            self.indicator_event(&event);
            return;
        }
        if let Some(index) = self.blocks.iter().position(|b| b.surface.window.id() == id) {
            self.block_event(index, &event);
            return;
        }
        if self.probe.as_ref().is_some_and(|(_, state)| state.owns(id)) {
            // Its first frame is all the probe waits for.
            self.probe_event(id, &event);
            return;
        }
        let Some(main) = &mut self.main else { return };
        if main.window.id() != id {
            return;
        }
        if comes_back(&event) {
            self.form.window_came_back();
            main.window.request_redraw();
        }
        match &event {
            // A Rotate ID that did not finish keeps the window on its card
            // (`closed` never comes): closing the window closes it.
            WindowEvent::CloseRequested if self.shared.read(|m| m.rotate_failed.is_some()) => {
                el.exit();
            }
            WindowEvent::CloseRequested => self.quit(el),
            WindowEvent::RedrawRequested => self.draw_main(),
            WindowEvent::Resized(size) => main.resized(size.width, size.height),
            _ => main.on_event(&event),
        }
    }

    fn about_to_wait(&mut self, el: &ActiveEventLoop) {
        if self.leave {
            el.exit();
            return;
        }
        let now = Instant::now();
        let rotating = self.shared.read(|m| m.rotating);
        if gives_up(self.quit_at, now, rotating) {
            tracing::warn!("the goodbyes took too long; quitting anyway");
            el.exit();
            return;
        }
        let mut wake_at: Option<Instant> =
            self.quit_at.filter(|_| !rotating).map(|at| at + QUIT_WAIT);
        let mut earliest = |at: Instant| {
            wake_at = Some(wake_at.map_or(at, |w| w.min(at)));
        };
        // Coalesced pointer moves and wheel turns go out at most every
        // `Forwarder::MOVE_EVERY`.
        let mut flushed = false;
        if let Some(view) = &mut self.stream
            && view.forwarder.has_pending()
        {
            let due = view.last_flush + Forwarder::MOVE_EVERY;
            if now >= due {
                view.forwarder.flush();
                view.last_flush = now;
                flushed = true;
            } else {
                earliest(due);
            }
        }
        if flushed {
            self.send_input();
        }
        // A release that found the input queue full is owed as a
        // `ReleaseAll` until the queue has room (SLICE-E E1-6).
        if self.stream.is_some() && self.link.settle() {
            earliest(now + OWED_RETRY);
        }
        // An indicator probe that drew nothing in time has failed.
        if let Some(state) = self.probe.as_ref().map(|(_, state)| *state) {
            match state.at(now) {
                ProbeState::Failed => self.probe_failed(&probe_late()),
                waiting => {
                    if let Some(due) = waiting.due() {
                        earliest(due);
                    }
                }
            }
        }
        // The block windows are put back on top every `block::REASSERT`.
        if !self.blocks.is_empty() {
            let due = self.blocks_asserted.map_or(now, |at| at + block::REASSERT);
            if now >= due {
                for open in &self.blocks {
                    block::reassert(&open.surface.window);
                }
                self.blocks_asserted = Some(now);
                earliest(now + block::REASSERT);
            } else {
                earliest(due);
            }
        }
        for surface in [
            self.main.as_mut(),
            self.stream.as_mut().map(|v| &mut v.surface),
            self.indicator.as_mut(),
        ]
        .into_iter()
        .flatten()
        .chain(self.blocks.iter_mut().map(|b| &mut b.surface))
        {
            if let Some(at) = surface.repaint_at {
                if at <= now {
                    surface.repaint_at = None;
                    surface.window.request_redraw();
                } else {
                    earliest(at);
                }
            }
        }
        el.set_control_flow(match wake_at {
            Some(at) => ControlFlow::WaitUntil(at),
            None => ControlFlow::Wait,
        });
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use tokio::sync::mpsc::error::TryRecvError;

    use super::super::model::Model;
    use super::super::pages::viewer::testing::{Window, granted};
    use super::*;

    /// §B.8.12: the window gives the tokio side 10 s to close, but waits for
    /// Rotate ID whatever it takes: the new ID is written before it goes.
    #[test]
    fn the_window_closes_only_after_the_rotation_returns() {
        let at = Instant::now();
        assert!(!gives_up(None, at + Duration::from_secs(60), false));
        assert!(!gives_up(Some(at), at + Duration::from_secs(9), false));
        assert!(gives_up(Some(at), at + QUIT_WAIT, false));
        assert!(
            !gives_up(Some(at), at + Duration::from_secs(600), true),
            "the rotation is waited for"
        );
    }

    /// Review finding E2-4: DX12 compiles shaders with FXC, whatever the
    /// environment says, so wgpu never looks for `dxcompiler.dll` by name, and
    /// no Agility SDK DLL path comes from `WGPU_DX12_AGILITY_SDK_PATH`.
    #[test]
    fn the_gpu_never_loads_a_shader_compiler_by_name() {
        let dx12 = dx12_options();
        assert!(
            matches!(dx12.shader_compiler, wgpu::Dx12Compiler::Fxc),
            "{:?}",
            dx12.shader_compiler
        );
        assert!(dx12.agility_sdk.is_none(), "{:?}", dx12.agility_sdk);
        /// A display that has no handle: `new_device` only stores it.
        #[derive(Debug, Clone)]
        struct NoDisplay;
        impl wgpu::rwh::HasDisplayHandle for NoDisplay {
            fn display_handle(
                &self,
            ) -> Result<wgpu::rwh::DisplayHandle<'_>, wgpu::rwh::HandleError> {
                Err(wgpu::rwh::HandleError::Unavailable)
            }
        }
        let WgpuSetup::CreateNew(setup) = new_device(NoDisplay) else {
            panic!("a window gets a new device");
        };
        assert!(matches!(
            setup
                .instance_descriptor
                .backend_options
                .dx12
                .shader_compiler,
            wgpu::Dx12Compiler::Fxc
        ));
    }

    /// A window call, as the recorder saw it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Call {
        SetMinimized(bool),
        Attention(Option<UserAttentionType>),
    }

    /// Records the calls instead of making them, for a window whose
    /// minimized state is `minimized`.
    struct Recorder {
        minimized: Option<bool>,
        calls: RefCell<Vec<Call>>,
    }

    impl Attention for Recorder {
        fn is_minimized(&self) -> Option<bool> {
            self.minimized
        }

        fn set_minimized(&self, minimized: bool) {
            self.calls.borrow_mut().push(Call::SetMinimized(minimized));
        }

        fn request_user_attention(&self, kind: Option<UserAttentionType>) {
            self.calls.borrow_mut().push(Call::Attention(kind));
        }
    }

    /// SLICE-E E1-1: a question or a session start asks for the user's
    /// attention and never takes the keyboard focus (on Windows,
    /// `focus_window` forced the window to the foreground, and the keys typed
    /// for another program then landed on the card). Only a window known to
    /// be minimized is brought back: on X11 that request is an activation
    /// too.
    #[test]
    fn the_wake_asks_for_attention_without_taking_the_focus() {
        let attention = Call::Attention(Some(UserAttentionType::Critical));
        for (minimized, expected) in [
            (Some(true), vec![Call::SetMinimized(false), attention]),
            (Some(false), vec![attention]),
            (None, vec![attention]),
        ] {
            let window = Recorder {
                minimized,
                calls: RefCell::default(),
            };
            // Review N-1: only a window brought back re-arms its cards.
            assert_eq!(ask_attention(&window), minimized == Some(true));
            assert_eq!(
                window.calls.into_inner(),
                expected,
                "minimized: {minimized:?}"
            );
        }
    }

    /// §B.1.1, §B.2.1: `Show` arms every open card again whatever the
    /// window's state, where a question's attention re-arms only a window it
    /// brought back. Shown failing first (with the question's rule, only the
    /// minimized window re-armed).
    #[test]
    fn show_rearms_every_open_sheet() {
        for minimized in [Some(true), Some(false), None] {
            let window = Recorder {
                minimized,
                calls: RefCell::default(),
            };
            let mut rearmed = 0;
            show_window(&window, || rearmed += 1);
            assert_eq!(rearmed, 1, "minimized: {minimized:?}");
        }
    }

    /// SLICE-E E1-1 for `Show`: a window known to be minimized is brought
    /// back, then the attention request; never the keyboard focus (the seam
    /// has no focus call), and nothing else.
    #[test]
    fn show_unminimises_and_asks_attention_without_focus() {
        let attention = Call::Attention(Some(UserAttentionType::Critical));
        for (minimized, expected) in [
            (Some(true), vec![Call::SetMinimized(false), attention]),
            (Some(false), vec![attention]),
            (None, vec![attention]),
        ] {
            let window = Recorder {
                minimized,
                calls: RefCell::default(),
            };
            show_window(&window, || {});
            assert_eq!(
                window.calls.into_inner(),
                expected,
                "minimized: {minimized:?}"
            );
        }
    }

    /// A window as the tests open it: the model, the popups, the link and the
    /// command channel, nothing on screen.
    fn app() -> (App, mpsc::UnboundedReceiver<Command>) {
        let shared = Shared::new(Model::default(), Arc::new(|_| {}));
        let popups = Popups::new(Arc::clone(&shared));
        let (tx, rx) = mpsc::unbounded_channel();
        (
            App::new(shared, popups, Arc::new(StreamLink::default()), tx),
            rx,
        )
    }

    /// Settings, General: a theme chosen on the page goes to the tokio side
    /// as one change, and once it is saved (the model holds it) the windows
    /// draw with it, without a restart; a window starts with the saved one.
    /// "Match the system" follows the desktop's theme.
    #[test]
    fn the_theme_choice_applies_at_once() {
        use super::super::model::SettingsChange;
        use tornect_core::config::Theme;
        let (mut app, mut rx) = app();
        assert_eq!(app.theme, egui::ThemePreference::Dark);
        app.act(
            Action::SaveSettings(SettingsChange::Theme(Theme::Light)),
            None,
        );
        assert_eq!(
            rx.try_recv(),
            Ok(Command::SaveSettings(SettingsChange::Theme(Theme::Light)))
        );
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
        app.sync_theme();
        assert_eq!(
            app.theme,
            egui::ThemePreference::Dark,
            "not before it is saved"
        );
        for (saved, drawn) in [
            (Theme::Light, egui::ThemePreference::Light),
            (Theme::System, egui::ThemePreference::System),
            (Theme::Dark, egui::ThemePreference::Dark),
        ] {
            app.shared.update(|m| m.settings.theme = saved);
            app.sync_theme();
            assert_eq!(app.theme, drawn);
        }

        let mut model = Model::default();
        model.settings.theme = Theme::Light;
        let shared = Shared::new(model, Arc::new(|_| {}));
        let popups = Popups::new(Arc::clone(&shared));
        let (tx, _rx) = mpsc::unbounded_channel();
        let started = App::new(shared, popups, Arc::new(StreamLink::default()), tx);
        assert_eq!(started.theme, egui::ThemePreference::Light);
    }

    /// §B.1.1 (decision M1-58): in background mode the row "indicator shown"
    /// passes only once the indicator probe drew its window, as the host
    /// reports it (the row of its readiness answer); until then it warns
    /// with its own text.
    #[test]
    fn the_indicator_row_passes_only_after_the_probe_drew() {
        use tornect_core::unattended::readiness::Probe;
        let (mut app, _rx) = app();
        let shown = crate::host::IndicatorShown::default();
        app.background = Some(shown.clone());
        let tmp = tempfile::tempdir().unwrap();
        let mut ctx = crate::unattended::test_context(tmp.path(), None);
        ctx.indicator = Some(shown.clone());
        let pending = Probe::Warn(tornect_platform::readiness::INDICATOR_NOT_SHOWN.to_owned());
        assert_eq!(ctx.readiness_now().consent_indicator, pending);
        assert!(!shown.is_set());
        app.probe_drew();
        assert!(shown.is_set());
        assert_eq!(ctx.readiness_now().consent_indicator, Probe::Ok);
        let t0 = Instant::now();
        let drew = ProbeState::opened(1_u32, t0).on_event(1, &WindowEvent::RedrawRequested, t0);
        assert!(
            drew == ProbeState::Drew && !drew.owns(1),
            "the probe closes at its first frame"
        );
    }

    /// §B.1.1 (decision M1-58): opening the indicator probe sets nothing: a
    /// probe just opened waits for its first frame, owns its own window's
    /// events only, and falls due `PROBE_WAIT` after it opened.
    #[test]
    fn opening_the_probe_sets_nothing() {
        let t0 = Instant::now();
        let probe = ProbeState::opened(1_u32, t0);
        assert_eq!(probe, ProbeState::Waiting { id: 1, at: t0 });
        assert!(probe.owns(1) && !probe.owns(2));
        assert_eq!(probe.due(), Some(t0 + PROBE_WAIT));
    }

    /// The moment the fact is set (§B.1.1): only the probe window's own
    /// `RedrawRequested` is its first frame; another window's redraw, and
    /// the probe window's other events, change nothing. Drawn, the probe
    /// owns no window any more, and nothing changes it.
    #[test]
    fn only_the_probe_windows_own_redraw_is_its_first_frame() {
        let t0 = Instant::now();
        let soon = t0 + Duration::from_millis(16);
        let probe = ProbeState::opened(1_u32, t0);
        assert_eq!(
            probe.on_event(2, &WindowEvent::RedrawRequested, soon),
            probe,
            "another window's frame"
        );
        for other in [
            WindowEvent::Focused(true),
            WindowEvent::Occluded(false),
            WindowEvent::Resized(winit::dpi::PhysicalSize::new(240, 48)),
            WindowEvent::CloseRequested,
        ] {
            assert_eq!(probe.on_event(1, &other, soon), probe, "{other:?}");
        }
        let drew = probe.on_event(1, &WindowEvent::RedrawRequested, soon);
        assert_eq!(drew, ProbeState::Drew);
        assert!(!drew.owns(1));
        assert_eq!(drew.due(), None);
        assert_eq!(
            drew.on_event(1, &WindowEvent::RedrawRequested, soon),
            ProbeState::Drew
        );
        assert_eq!(drew.at(t0 + PROBE_WAIT), ProbeState::Drew);
    }

    /// A redraw of the probe window at or after its deadline is no first
    /// frame: the probe has failed, and the fact stays unset.
    #[test]
    fn a_redraw_after_the_deadline_sets_nothing() {
        let t0 = Instant::now();
        let probe = ProbeState::opened(1_u32, t0);
        for late in [t0 + PROBE_WAIT, t0 + PROBE_WAIT + Duration::from_secs(5)] {
            assert_eq!(
                probe.on_event(1, &WindowEvent::RedrawRequested, late),
                ProbeState::Failed
            );
        }
        let just_in_time = t0 + PROBE_WAIT - Duration::from_millis(1);
        assert_eq!(
            probe.on_event(1, &WindowEvent::RedrawRequested, just_in_time),
            ProbeState::Drew
        );
    }

    /// The deadline: a probe with no frame fails `PROBE_WAIT` after it
    /// opened, not before; failed, it owns no window and stays failed.
    #[test]
    fn the_probe_fails_at_its_deadline() {
        let t0 = Instant::now();
        let probe = ProbeState::opened(1_u32, t0);
        assert_eq!(probe.due(), Some(t0 + PROBE_WAIT));
        assert_eq!(probe.at(t0 + PROBE_WAIT - Duration::from_millis(1)), probe);
        let failed = probe.at(t0 + PROBE_WAIT);
        assert_eq!(failed, ProbeState::Failed);
        assert!(!failed.owns(1));
        assert_eq!(
            failed.on_event(1, &WindowEvent::RedrawRequested, t0 + PROBE_WAIT),
            ProbeState::Failed
        );
    }

    /// A probe that cannot open, or draws nothing in time, keeps the row
    /// warning (and so the host refusing unattended sessions) and says why
    /// in the recent activity.
    #[test]
    fn a_failed_probe_keeps_the_row_failing() {
        use tornect_core::unattended::readiness::Probe;
        let (mut app, _rx) = app();
        let shown = crate::host::IndicatorShown::default();
        app.background = Some(shown.clone());
        app.probe_failed("no GPU surface for the window: lost");
        assert!(!shown.is_set());
        assert_eq!(
            shown.row(),
            Probe::Warn(tornect_platform::readiness::INDICATOR_NOT_SHOWN.to_owned())
        );
        let said = app.shared.read(|m| m.events.clone());
        assert!(
            said.iter()
                .any(|l| l.contains("the sharing indicator could not be shown")
                    && l.contains("unattended sessions are refused")),
            "{said:?}"
        );
    }

    /// §B.8.6.3: when none of a request's block windows opens, the app says
    /// why in the recent activity and tells the request's block window at
    /// once that it was shown nowhere; its block window then refuses the
    /// request without waiting for its end.
    #[tokio::test(start_paused = true)]
    async fn a_block_surface_that_fails_reports_it() {
        use tornect_signal::consent::{BlockOutcome, BlockWindow as _};
        let (mut app, _rx) = app();
        let window = block::GuiBlockWindow::without_notification(Arc::clone(&app.popups));
        let started = tokio::time::Instant::now();
        let run = tokio::spawn(async move { window.run(10, &[7; 8], "Laptop").await });
        tokio::time::sleep(Duration::from_secs(1)).await;
        let request = app.shared.read(|m| m.blocks[0].id);
        app.place_blocks(
            request,
            vec![
                Err(anyhow::anyhow!("no GPU surface for the window")),
                Err(anyhow::anyhow!("lost")),
            ],
        );
        assert_eq!(run.await.unwrap(), BlockOutcome::NotShown);
        assert!(started.elapsed() < Duration::from_secs(2), "at once");
        assert!(app.blocks.is_empty());
        let said = app.shared.read(|m| m.events.clone());
        assert_eq!(
            said.iter()
                .filter(|l| l.contains("a block window did not open"))
                .count(),
            2,
            "{said:?}"
        );
    }

    /// A block window that opened, kept without a GPU window.
    struct OpenedBlock;

    /// What a test's monitors opened, one result per block window.
    type Opened = fn() -> Vec<anyhow::Result<OpenedBlock>>;

    impl KeptBlock for OpenedBlock {
        fn keep(self, _: &mut App, _: u64) {}
    }

    /// §B.8.6.3: a block window that opened counts as shown only at its first
    /// frame. Placing one that opened, alone or beside one that did not, tells
    /// the request's block window nothing, so with no frame drawn it refuses the
    /// request at its end (10 s) and not before; once a window of the request
    /// drew its first frame, the request passes at its end.
    #[tokio::test(start_paused = true)]
    async fn a_block_window_that_opened_is_not_shown_until_it_draws() {
        use tornect_signal::consent::{BlockOutcome, BlockWindow as _, WindowPassed};
        let cases: [(&str, Opened, bool); 3] = [
            ("one opened", || vec![Ok(OpenedBlock)], false),
            (
                "one opened, one did not",
                || vec![Ok(OpenedBlock), Err(anyhow::anyhow!("lost"))],
                false,
            ),
            ("one opened and drew", || vec![Ok(OpenedBlock)], true),
        ];
        for (case, opened, drew) in cases {
            let (mut app, _rx) = app();
            let window = block::GuiBlockWindow::without_notification(Arc::clone(&app.popups));
            let started = tokio::time::Instant::now();
            let run = tokio::spawn(async move { window.run(10, &[7; 8], "Laptop").await });
            tokio::time::sleep(Duration::from_secs(1)).await;
            let request = app.shared.read(|m| m.blocks[0].id);
            app.place_kept_blocks(request, opened());
            if drew {
                // Its first frame, as `draw_block` reports it.
                app.popups.block_drew(request);
            }
            tokio::time::sleep(Duration::from_secs(8)).await;
            assert!(!run.is_finished(), "{case}: before its end");
            let outcome = run.await.unwrap();
            assert!(
                started.elapsed() >= Duration::from_secs(10),
                "{case}: at its end"
            );
            if drew {
                assert_eq!(
                    outcome,
                    BlockOutcome::Passed(WindowPassed::Elapsed),
                    "{case}"
                );
            } else {
                assert_eq!(outcome, BlockOutcome::NotShown, "{case}");
            }
        }
    }

    /// §B.1.1: in background mode the main window is minimised as it opens,
    /// and nothing asks for attention; a window started by hand is left as
    /// it opens.
    #[test]
    fn background_starts_the_window_minimised() {
        for (background, expected) in [(true, vec![Call::SetMinimized(true)]), (false, vec![])] {
            let window = Recorder {
                minimized: Some(false),
                calls: RefCell::default(),
            };
            start_minimised(&window, background);
            assert_eq!(
                window.calls.into_inner(),
                expected,
                "background: {background}"
            );
        }
    }

    /// §B.1.1: in background mode, an indicator that does not open at
    /// a session brings the minimised main window back with the attention a
    /// question asks for, so its banner shows the session, and its cards arm
    /// again; never the keyboard focus. A window started by hand is left as
    /// it was (its banner is up).
    #[test]
    fn a_failed_indicator_raises_the_banner_in_background() {
        let attention = Call::Attention(Some(UserAttentionType::Critical));
        for (minimized, expected) in [
            (Some(true), vec![Call::SetMinimized(false), attention]),
            (Some(false), vec![attention]),
            (None, vec![attention]),
        ] {
            let window = Recorder {
                minimized,
                calls: RefCell::default(),
            };
            assert_eq!(
                indicator_failed(&window, true),
                minimized == Some(true),
                "minimized: {minimized:?}"
            );
            assert_eq!(window.calls.into_inner(), expected);
            let by_hand = Recorder {
                minimized,
                calls: RefCell::default(),
            };
            assert!(!indicator_failed(&by_hand, false));
            assert!(by_hand.calls.into_inner().is_empty());
        }
    }

    /// A bus that records the notifications it is asked to show and take
    /// down (Linux).
    #[cfg(target_os = "linux")]
    #[derive(Default)]
    struct FakeBus {
        shown: std::sync::Mutex<Vec<tornect_platform::notify::Notice>>,
        closed: std::sync::Mutex<Vec<u32>>,
    }

    #[cfg(target_os = "linux")]
    impl tornect_platform::notify::NotificationBus for FakeBus {
        fn actions(
            &self,
        ) -> tornect_platform::polkit::BoxFuture<
            '_,
            Result<mpsc::Receiver<(u32, String)>, tornect_platform::notify::NotifyError>,
        > {
            let (_tx, rx) = mpsc::channel(1);
            Box::pin(async move { Ok(rx) })
        }

        fn notify<'a>(
            &'a self,
            notice: &'a tornect_platform::notify::Notice,
        ) -> tornect_platform::polkit::BoxFuture<
            'a,
            Result<u32, tornect_platform::notify::NotifyError>,
        > {
            let mut shown = self.shown.lock().unwrap();
            shown.push(notice.clone());
            let id = u32::try_from(shown.len()).unwrap();
            Box::pin(async move { Ok(id) })
        }

        fn close(&self, id: u32) -> tornect_platform::polkit::BoxFuture<'_, ()> {
            self.closed.lock().unwrap().push(id);
            Box::pin(async {})
        }
    }

    /// The first host sheet on screen, once there is one.
    async fn open_sheet(popups: &Popups) -> super::super::model::Popup {
        loop {
            if let Some(p) = popups.shared().read(|m| m.popups.first().cloned()) {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    /// §B.1.1 (MUST): in background mode a new sheet raises the window (the
    /// attention a question asks for, `Wake::Attention`) and mirrors one
    /// desktop notification, with a fixed text, which goes when the sheet
    /// goes, however it ends; a pairing sheet says so, any other host sheet
    /// says that a device asks to connect. A window started by hand shows
    /// none (its sheet is up).
    #[tokio::test]
    async fn a_sheet_in_background_raises_and_notifies() {
        use tornect_signal::consent::LocalAllow as _;
        use tornect_signal::fsm::host::KillSwitch;
        use tornect_signal::pairing::{Consent as _, PairDecision, PairingPeer};

        use super::super::consent::{GuiConsent, Withdraw};
        use super::super::notice::{Asks, NoticeChange};

        let woken = Arc::new(std::sync::Mutex::new(Vec::new()));
        let into = Arc::clone(&woken);
        let shared = Shared::new(
            Model::default(),
            Arc::new(move |why| into.lock().unwrap().push(why)),
        );
        let popups = Popups::new(Arc::clone(&shared));
        let (tx, mut commands) = mpsc::unbounded_channel();
        let mut app = App::new(
            Arc::clone(&shared),
            Arc::clone(&popups),
            Arc::new(StreamLink::default()),
            tx,
        );
        app.background = Some(crate::host::IndicatorShown::default());
        let (_started_tx, started) = tokio::sync::watch::channel(0u64);
        let consent = GuiConsent::new(
            Arc::clone(&popups),
            Withdraw {
                kill: KillSwitch::new(),
                started,
                live: Arc::new(|| false),
            },
        );
        // What the window hands the mirror, and the mirror on a fake bus.
        let (changes_tx, changes) = mpsc::unbounded_channel();
        #[cfg(target_os = "linux")]
        let bus = Arc::new(FakeBus::default());
        #[cfg(target_os = "linux")]
        let mirroring = {
            let bus = Arc::clone(&bus);
            tokio::spawn(super::super::notice::mirror(
                move || async move { Ok(bus as Arc<dyn tornect_platform::notify::NotificationBus>) },
                changes,
                |line| panic!("{line}"),
            ))
        };
        #[cfg(not(target_os = "linux"))]
        drop(changes);
        let mut handed = |app: &mut App| {
            app.sync_notices();
            let mut sent = Vec::new();
            while let Ok(command) = commands.try_recv() {
                let Command::Notice(change) = command else {
                    panic!("not a notification: {command:?}");
                };
                let _ = changes_tx.send(change);
                sent.push(change);
            }
            sent
        };

        // A pairing sheet: the raise, then one notification, then none more.
        let device = tornect_core::DeviceIdentity::from_seed(&[8; 32]).id();
        let peer = PairingPeer {
            device,
            name: "Phone".to_owned(),
            fingerprint: device.fingerprint(),
            pinned_label: None,
        };
        woken.lock().unwrap().clear();
        let asking = consent.pairing(&peer, "123 456");
        tokio::pin!(asking);
        let sheet = tokio::select! {
            _ = &mut asking => panic!("answered before anyone did"),
            sheet = open_sheet(&popups) => sheet,
        };
        assert!(
            woken.lock().unwrap().contains(&Wake::Attention),
            "the sheet raises the window"
        );
        assert_eq!(
            handed(&mut app),
            vec![NoticeChange::Show {
                sheet: sheet.id,
                asks: Asks::Pair
            }]
        );
        assert_eq!(handed(&mut app), vec![], "one notification per sheet");
        // Answered: the sheet goes, and its notification with it.
        assert!(popups.answer_pairing(sheet.id, PairDecision::Reject));
        assert_eq!(asking.await, PairDecision::Reject);
        assert_eq!(
            handed(&mut app),
            vec![NoticeChange::Close { sheet: sheet.id }]
        );

        // "Ask before starting", which times out: it says a device asks to
        // connect, and goes with its sheet.
        let asking = consent.ask_at(
            &[1; 8],
            "Laptop",
            tornect_core::levels::Elevation::None,
            Duration::from_millis(300),
        );
        tokio::pin!(asking);
        let ask = tokio::select! {
            _ = &mut asking => panic!("answered before its time"),
            sheet = open_sheet(&popups) => sheet,
        };
        assert_eq!(
            handed(&mut app),
            vec![NoticeChange::Show {
                sheet: ask.id,
                asks: Asks::Connect
            }]
        );
        assert!(!asking.await, "its time ran out: denied");
        assert_eq!(
            handed(&mut app),
            vec![NoticeChange::Close { sheet: ask.id }]
        );

        #[cfg(target_os = "linux")]
        {
            drop(changes_tx);
            mirroring.await.unwrap();
            let shown = bus.shown.lock().unwrap().clone();
            let texts: Vec<(&str, &str)> = shown
                .iter()
                .map(|n| (n.summary.as_str(), n.body.as_str()))
                .collect();
            assert_eq!(
                texts,
                vec![
                    (
                        "A device asks to pair with this computer.",
                        "Open Tornect to answer."
                    ),
                    (
                        "A device asks to connect to this computer.",
                        "Open Tornect to answer."
                    ),
                ]
            );
            assert!(
                shown
                    .iter()
                    .all(|n| n.actions.is_empty() && n.sound.is_none())
            );
            for _ in 0..100 {
                if bus.closed.lock().unwrap().len() == 2 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            let mut closed = bus.closed.lock().unwrap().clone();
            closed.sort_unstable();
            assert_eq!(closed, vec![1, 2], "each taken down");
        }

        // A window started by hand: the sheet raises it, no notification.
        app.background = None;
        let asking = consent.pairing(&peer, "654 321");
        tokio::pin!(asking);
        let sheet = tokio::select! {
            _ = &mut asking => panic!("answered before anyone did"),
            sheet = open_sheet(&popups) => sheet,
        };
        assert!(commands.try_recv().is_err());
        app.sync_notices();
        assert!(commands.try_recv().is_err(), "no notification by hand");
        assert!(popups.answer_pairing(sheet.id, PairDecision::Reject));
        assert_eq!(asking.await, PairDecision::Reject);
    }

    /// Review N-1: the main window is back in view when it gets the focus or
    /// stops being hidden; its cards then arm again.
    #[test]
    fn focus_and_unhiding_bring_the_window_back() {
        assert!(comes_back(&WindowEvent::Focused(true)));
        assert!(comes_back(&WindowEvent::Occluded(false)));
        assert!(!comes_back(&WindowEvent::Focused(false)));
        assert!(!comes_back(&WindowEvent::Occluded(true)));
        assert!(!comes_back(&WindowEvent::RedrawRequested));
    }

    /// The window titles, which the window manager, the taskbar, Alt+Tab,
    /// screen-share pickers and an attention request show, name nobody: the
    /// main window is "Tornect", the stream window "Tornect: remote screen",
    /// the indicator "Tornect: sharing". An attention request carries no
    /// text of its own (the main window's taskbar entry flashes).
    #[test]
    fn no_window_title_names_anyone() {
        let shared = Shared::new(Model::default(), Arc::new(|_| {}));
        let popups = Popups::new(Arc::clone(&shared));
        let (tx, _rx) = mpsc::unbounded_channel();
        let app = App::new(shared, popups, Arc::new(StreamLink::default()), tx);
        assert_eq!(app.title, "Tornect");
        assert_eq!(STREAM_TITLE, "Tornect: remote screen");
        assert_eq!(indicator::TITLE, "Tornect: sharing");
    }

    /// Design `invite` §2.4, L-1: a link the window takes, the one it was
    /// opened for or one `Show` brings (here before the main window is up,
    /// through the wake dispatch the event loop runs), at most fills the
    /// connect field: no command reaches the tokio side and the model is
    /// unchanged. The fill is checked against this computer's own ID and
    /// the key's validity again; a plain `Show` changes nothing of the
    /// field. The wakes that need the loop are given back to it.
    #[test]
    fn a_link_only_fills_the_connect_field() {
        let key = |seed: u8| {
            tornect_core::TornectId::from_public_key(
                &ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key(),
            )
        };
        let (own, id) = (key(6), key(7));
        let not_a_key = (0..=u8::MAX)
            .map(|i| tornect_core::TornectId::from_bytes([i; 32]))
            .find(|id| id.verifying_key().is_err())
            .expect("some repeated byte is no curve point");
        let model = Model {
            id: Some(own.display_groups()),
            ..Model::default()
        };
        let shared = Shared::new(model, Arc::new(|_| {}));
        let before = shared.read(|m| format!("{m:?}"));
        let popups = Popups::new(Arc::clone(&shared));
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut app = App::new(
            Arc::clone(&shared),
            popups,
            Arc::new(StreamLink::default()),
            tx,
        );
        app.open_page(Page::Sessions);
        assert_eq!(app.wake_window(Wake::Show(Some(ShownLink::Fill(id)))), None);
        assert_eq!(app.form.connect_to, id.display_groups());
        assert_eq!(app.form.page, Page::Home);
        let notes = |app: &App| app.form.link_notes().collect::<Vec<_>>();
        assert_eq!(notes(&app), vec![view::LinkNote::Filled(id)]);
        for (link, note) in [
            (ShownLink::Fill(own), view::LinkNote::Own),
            (ShownLink::Fill(not_a_key), view::LinkNote::Refused),
            (ShownLink::Refused, view::LinkNote::Refused),
        ] {
            app.link_arrived(link);
            assert_eq!(app.form.connect_to, id.display_groups(), "{link:?}");
            // The earlier fill is still in the field, and still said so.
            assert_eq!(
                notes(&app),
                vec![view::LinkNote::Filled(id), note],
                "{link:?}"
            );
        }
        assert_eq!(app.wake_window(Wake::Show(None)), None);
        assert_eq!(
            notes(&app),
            vec![view::LinkNote::Filled(id), view::LinkNote::Refused]
        );
        assert_eq!(app.form.connect_to, id.display_groups());
        for why in [Wake::Model, Wake::Attention, Wake::Quit] {
            assert_eq!(app.wake_window(why), Some(why));
        }
        assert_eq!(app.wake_window(Wake::Frame), None);
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
        assert_eq!(shared.read(|m| format!("{m:?}")), before);
    }

    /// The indicator's Stop asks the tokio side to stop sharing, as the
    /// banner's does, and nothing else; moving it with no window up does
    /// nothing.
    #[test]
    fn the_indicators_stop_asks_to_stop_sharing() {
        let shared = Shared::new(Model::default(), Arc::new(|_| {}));
        let popups = Popups::new(Arc::clone(&shared));
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut app = App::new(shared, popups, Arc::new(StreamLink::default()), tx);
        app.act(Action::StopSharing, None);
        assert_eq!(rx.try_recv(), Ok(Command::StopSharing));
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
        app.act(Action::MoveIndicator, None);
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
    }

    /// The services design §7.3: the indicator's Chat readies the session's
    /// chat field and raises the main window as a second launch does
    /// (`Wake::Show`, [`on_show`]); it sends nothing to the tokio side and
    /// changes nothing in the model.
    #[test]
    fn the_indicators_chat_readies_the_chat_without_a_command() {
        let shared = Shared::new(Model::default(), Arc::new(|_| {}));
        let before = shared.read(|m| format!("{m:?}"));
        let popups = Popups::new(Arc::clone(&shared));
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut app = App::new(
            Arc::clone(&shared),
            popups,
            Arc::new(StreamLink::default()),
            tx,
        );
        app.act(
            Action::ShowChat {
                session_id: "0011".to_owned(),
            },
            None,
        );
        assert_eq!(app.form.chat_focus.as_deref(), Some("0011"));
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
        assert_eq!(shared.read(|m| format!("{m:?}")), before);
    }

    /// The services design §7.2: a new chat line asks for attention only
    /// informationally, whatever the window's state: no window is brought
    /// back (an activation on X11), and with no main window up nothing
    /// happens and nothing goes to the tokio side.
    #[test]
    fn a_chat_nudge_only_asks_for_attention() {
        for minimized in [Some(true), Some(false), None] {
            let window = Recorder {
                minimized,
                calls: RefCell::default(),
            };
            nudge(&window);
            assert_eq!(
                window.calls.into_inner(),
                vec![Call::Attention(Some(UserAttentionType::Informational))],
                "{minimized:?}"
            );
        }
        let shared = Shared::new(Model::default(), Arc::new(|_| {}));
        let popups = Popups::new(Arc::clone(&shared));
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut app = App::new(shared, popups, Arc::new(StreamLink::default()), tx);
        assert_eq!(app.wake_window(Wake::Nudge), None);
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
    }

    /// The host's strip and chat card reach the tokio side as
    /// `Command::HostServices` (§7.2): the chat field's text, sanitised,
    /// only while the session's chat is on and when it holds something
    /// (the draft goes either way); a Cancel; the one-way turn-off of the
    /// clipboard and files, never of chat. `Read` sends nothing and clears
    /// the card's unread count.
    #[test]
    fn the_host_strip_and_chat_card_ask_the_tokio_side() {
        use tornect_session::services::HostEvent;

        use super::super::model::Sharing;
        use super::super::services::HostServices;

        let mut card = HostServices::opened(caps::ALL, true, false);
        card.apply(&HostEvent::Chat(sanitize_peer_text("hi").unwrap()));
        card.apply(&HostEvent::Chat(sanitize_peer_text("there").unwrap()));
        assert_eq!(card.unread, 2);
        let model = Model {
            sharing: vec![Sharing {
                session_id: "0011".to_owned(),
                label: "Laptop".to_owned(),
                control: true,
                unattended: false,
                since: Instant::now(),
                capture: None,
                services: Some(card),
            }],
            ..Model::default()
        };
        let shared = Shared::new(model, Arc::new(|_| {}));
        let popups = Popups::new(Arc::clone(&shared));
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut app = App::new(
            Arc::clone(&shared),
            popups,
            Arc::new(StreamLink::default()),
            tx,
        );
        let act = |app: &mut App, op| {
            app.act(
                Action::HostServices {
                    session_id: "0011".to_owned(),
                    op,
                },
                None,
            );
        };
        let sent = |op| {
            Ok(Command::HostServices {
                session_id: "0011".to_owned(),
                op,
            })
        };

        app.form
            .chats
            .insert("0011".to_owned(), "on my way".to_owned());
        act(&mut app, HostServicesAction::Send);
        assert_eq!(
            rx.try_recv(),
            sent(HostServicesOp::Chat(
                sanitize_peer_text("on my way").unwrap()
            ))
        );
        assert!(app.form.chats.is_empty(), "the field is emptied");
        app.form.chats.insert("0011".to_owned(), "   ".to_owned());
        act(&mut app, HostServicesAction::Send);
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty), "nothing typed");

        act(&mut app, HostServicesAction::Cancel(5));
        assert_eq!(rx.try_recv(), sent(HostServicesOp::Cancel(5)));
        act(&mut app, HostServicesAction::TurnOff);
        assert_eq!(
            rx.try_recv(),
            sent(HostServicesOp::TurnOff(
                caps::CLIP | caps::UPLOAD | caps::BROWSE
            ))
        );

        act(&mut app, HostServicesAction::Read);
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
        assert_eq!(
            shared.read(|m| m.sharing[0].services.as_ref().unwrap().unread),
            0
        );

        // Chat that went (turned off by policy or the stream's end): what
        // is typed is not sent.
        shared.update(|m| m.sharing[0].services.as_mut().unwrap().caps = caps::CLIP);
        app.form.chats.insert("0011".to_owned(), "late".to_owned());
        act(&mut app, HostServicesAction::Send);
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
        assert!(app.form.chats.is_empty());
    }

    const CTRL: u32 = 0x07_00e0;
    const ALT: u32 = 0x07_00e2;
    const SHIFT: u32 = 0x07_00e1;
    const KEY_M: u32 = 0x07_0010;
    const KEY_A: u32 = 0x07_0004;

    fn press(usb: u32) -> keys::KeyInput {
        keys::KeyInput {
            usb: Some(usb),
            pressed: true,
            repeat: false,
            synthetic: false,
            is_m: usb == KEY_M,
        }
    }

    fn release(usb: u32) -> keys::KeyInput {
        keys::KeyInput {
            pressed: false,
            ..press(usb)
        }
    }

    fn key(usb: u32, pressed: bool) -> tornect_input::InputEvent {
        tornect_input::InputEvent::Key { usb, pressed }
    }

    /// The stream window's input of one session, as `sync_stream` builds it,
    /// with a picture drawn over the whole of a 1000 × 600 window.
    fn viewer(control: bool) -> (keys::Chord, Forwarder, ViewerState) {
        let mut forwarder = Forwarder::new(control);
        forwarder.set_picture(Some(PictureRect {
            x: 0.0,
            y: 0.0,
            width: 1000.0,
            height: 600.0,
        }));
        (keys::Chord::default(), forwarder, ViewerState::default())
    }

    /// Feed `keys` to the window; whether each went to its own controls.
    fn type_keys(
        (chord, forwarder, viewer): &mut (keys::Chord, Forwarder, ViewerState),
        keys: &[keys::KeyInput],
    ) -> Vec<bool> {
        keys.iter()
            .map(|k| on_key(chord, forwarder, viewer, *k, Instant::now()))
            .collect()
    }

    /// The chord in a control session: the modifiers pressed before the M
    /// went to the host, then exactly one ReleaseAll; the M itself, pressed
    /// or released, never goes there, nor do the modifiers let go of after.
    #[test]
    fn the_chord_releases_everything_and_never_forwards_its_key() {
        let mut window = viewer(true);
        type_keys(
            &mut window,
            &[
                press(CTRL),
                press(ALT),
                press(SHIFT),
                press(KEY_M),
                release(KEY_M),
                release(SHIFT),
                release(ALT),
                release(CTRL),
            ],
        );
        assert_eq!(
            window.1.drain(),
            vec![
                key(CTRL, true),
                key(ALT, true),
                key(SHIFT, true),
                tornect_input::InputEvent::ReleaseAll,
            ]
        );
        assert!(window.2.keyboard_local);
    }

    /// In a view-only session the chord sends nothing, nor does anything
    /// else: the keys go to the window's own controls, the chord's M nowhere.
    #[test]
    fn the_chord_in_a_view_only_session_sends_nothing() {
        let mut window = viewer(false);
        let chord = [
            press(CTRL),
            press(ALT),
            press(SHIFT),
            press(KEY_M),
            release(KEY_M),
            release(SHIFT),
            release(ALT),
            release(CTRL),
        ];
        for _ in 0..2 {
            let to_window = type_keys(&mut window, &chord);
            assert_eq!(
                to_window,
                [true, true, true, false, false, true, true, true],
                "the M of the chord goes nowhere"
            );
        }
        window.1.moved((500.0, 300.0));
        on_button(&mut window.1, &mut window.2, Button::Left, true);
        on_button(&mut window.1, &mut window.2, Button::Left, false);
        on_focus_lost(&mut window.0, &mut window.1);
        window.1.flush();
        assert!(window.1.drain().is_empty());
    }

    /// B10: Alt+F4 in a control session reaches the remote computer. Windows
    /// and GNOME turn it into a close request of the stream window with Alt
    /// held (winit hands the window no F4): that close sends F4 after the
    /// Alt already sent and ends nothing. Before the fix every close request
    /// sent End session.
    #[test]
    fn alt_f4_in_a_control_session_goes_to_the_remote_computer() {
        for alt in [ALT, 0x07_00e6] {
            let mut window = viewer(true);
            type_keys(&mut window, &[press(alt)]);
            let (chord, forwarder, state) = &mut window;
            assert!(
                !close_ends_session(true, chord, forwarder, state),
                "the session stays"
            );
            type_keys(&mut window, &[release(alt)]);
            assert_eq!(
                window.1.drain(),
                vec![
                    key(alt, true),
                    key(keys::F4, true),
                    key(keys::F4, false),
                    key(alt, false),
                ]
            );
        }
    }

    /// B10 review: on macOS a close with Option held is no Alt+F4 (that
    /// closes nothing there; an Option-click on the close button closes
    /// every window): it ends the session, and no F4 goes to the remote
    /// computer.
    #[test]
    fn a_close_with_option_held_on_macos_ends_the_session() {
        for alt in [ALT, 0x07_00e6] {
            let mut window = viewer(true);
            type_keys(&mut window, &[press(alt)]);
            window.1.drain();
            let (chord, forwarder, state) = &mut window;
            assert!(close_ends_session(false, chord, forwarder, state));
            assert!(!window.1.drain().contains(&key(keys::F4, true)));
        }
        assert_eq!(ALT_CLOSE_IS_ALT_F4, !cfg!(target_os = "macos"));
    }

    /// B10: every other close request still ends the session: no Alt held
    /// (the title bar's close), Alt let go of or forgotten with the focus, the
    /// keyboard taken back with the chord (Alt+F4 then closes, decision
    /// M1-70), input paused, a view-only session, and a control session
    /// before its first picture (Alt went nowhere either). None sends F4.
    #[test]
    fn every_other_close_request_ends_the_session() {
        let no_alt = viewer(true);
        let mut released = viewer(true);
        type_keys(&mut released, &[press(ALT), release(ALT)]);
        let mut unfocused = viewer(true);
        type_keys(&mut unfocused, &[press(ALT)]);
        on_focus_lost(&mut unfocused.0, &mut unfocused.1);
        let mut taken_back = viewer(true);
        type_keys(
            &mut taken_back,
            &[
                press(CTRL),
                press(ALT),
                press(SHIFT),
                press(KEY_M),
                release(KEY_M),
                release(SHIFT),
                release(CTRL),
            ],
        );
        assert!(taken_back.2.keyboard_local && taken_back.0.alt_held());
        let mut paused = viewer(true);
        type_keys(&mut paused, &[press(ALT)]);
        paused.1.pause(true);
        let mut view_only = viewer(false);
        type_keys(&mut view_only, &[press(ALT)]);
        let mut no_picture = viewer(true);
        no_picture.1.set_picture(None);
        type_keys(&mut no_picture, &[press(ALT)]);
        for (case, mut window) in [
            ("no Alt", no_alt),
            ("Alt let go of", released),
            ("focus lost", unfocused),
            ("keyboard taken back", taken_back),
            ("paused", paused),
            ("view only", view_only),
            ("no picture yet", no_picture),
        ] {
            window.1.drain();
            let (chord, forwarder, state) = &mut window;
            assert!(on_close_request(chord, forwarder, state), "{case}");
            assert!(
                !window.1.drain().contains(&key(keys::F4, true)),
                "{case}: no F4"
            );
        }
    }

    /// B10: Send keys has Alt+F4, the sure way where the desktop takes the
    /// binding before Alt reaches this window: Alt and F4 down, then up.
    #[test]
    fn send_keys_sends_alt_f4() {
        let mut w = Window::new(true);
        w.viewer.keys_menu = true;
        w.pass(ms(0), Vec::new());
        w.pass(ms(0), Vec::new());
        assert!(!w.disabled("Alt+F4"));
        let action = Action::Viewer(ViewerAction::SendKeys(Combo::AltF4));
        assert_eq!(w.click(ms(100), "Alt+F4"), vec![action.clone()]);
        let (_, mut forwarder, mut state) = viewer(true);
        assert_eq!(
            apply_viewer_action(&mut forwarder, &mut state, Some(&w.viewing), &action),
            None
        );
        assert_eq!(
            forwarder.drain(),
            vec![
                key(ALT, true),
                key(keys::F4, true),
                key(keys::F4, false),
                key(ALT, false),
            ]
        );
        assert!(Combo::ALL.contains(&Combo::AltF4));
        assert_eq!(Combo::AltF4.label(), "Alt+F4");
    }

    /// After the chord, keys go to this window and none to the host until
    /// the chord again, or a press on the picture, gives the keyboard back;
    /// the chord sends no key of its own either way.
    #[test]
    fn after_the_chord_no_key_goes_to_the_host_until_it_is_given_back() {
        let chord = [
            press(CTRL),
            press(ALT),
            press(SHIFT),
            press(KEY_M),
            release(KEY_M),
            release(SHIFT),
            release(ALT),
            release(CTRL),
        ];
        let mut window = viewer(true);
        type_keys(&mut window, &chord);
        window.1.drain();
        assert_eq!(
            type_keys(&mut window, &[press(KEY_A), release(KEY_A)]),
            [true, true]
        );
        assert!(
            window.1.drain().is_empty(),
            "typed while the keyboard is here"
        );
        // The chord again: back to the host, its own keys not sent; the
        // modifiers let go of after it go out as releases the host drops.
        type_keys(&mut window, &chord);
        assert!(!window.2.keyboard_local);
        assert_eq!(
            window.1.drain(),
            vec![key(SHIFT, false), key(ALT, false), key(CTRL, false)]
        );
        assert_eq!(
            type_keys(&mut window, &[press(KEY_A), release(KEY_A)]),
            [false, false]
        );
        assert_eq!(window.1.drain(), vec![key(KEY_A, true), key(KEY_A, false)]);
        // A press on the picture gives it back too, and goes to the host.
        type_keys(&mut window, &chord);
        window.1.drain();
        window.1.moved((2000.0, 300.0)); // off the picture
        on_button(&mut window.1, &mut window.2, Button::Left, true);
        on_button(&mut window.1, &mut window.2, Button::Left, false);
        assert!(window.2.keyboard_local, "a press off the picture");
        assert!(window.1.drain().is_empty());
        window.1.moved((500.0, 300.0));
        on_button(&mut window.1, &mut window.2, Button::Left, true);
        assert!(!window.2.keyboard_local);
        type_keys(&mut window, &[press(KEY_A)]);
        let sent = window.1.drain();
        assert_eq!(
            sent[1..],
            [
                tornect_input::InputEvent::PointerButton {
                    button: Button::Left,
                    pressed: true
                },
                key(KEY_A, true)
            ],
            "{sent:?}"
        );
    }

    /// A focus loss makes the chord forget the modifiers held before it: an
    /// M pressed after it is an M for the host.
    #[test]
    fn focus_loss_forgets_the_chords_modifiers() {
        let mut window = viewer(true);
        type_keys(&mut window, &[press(CTRL), press(ALT), press(SHIFT)]);
        on_focus_lost(&mut window.0, &mut window.1);
        assert_eq!(type_keys(&mut window, &[press(KEY_M)]), [false]);
        assert!(!window.2.keyboard_local);
        assert_eq!(
            window.1.drain(),
            vec![
                key(CTRL, true),
                key(ALT, true),
                key(SHIFT, true),
                tornect_input::InputEvent::ReleaseAll,
                key(KEY_M, true),
            ]
        );
    }

    fn ms(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    /// Where the window drew the picture and its toolbar in the last pass,
    /// handed to `forwarder` as `draw_stream` does (one pixel a point).
    fn hand_areas(w: &Window, forwarder: &mut Forwarder) {
        forwarder.set_areas(
            w.drawn.map(|r| to_pixels(r, 1.0)),
            w.viewer.visible().map(|r| to_pixels(r, 1.0)),
            w.viewer
                .areas()
                .iter()
                .map(|r| to_pixels(*r, 1.0))
                .collect(),
        );
    }

    /// The pin keeps the toolbar shown however long the pointer rests;
    /// unpinned, it hides again.
    #[test]
    fn a_pinned_toolbar_never_hides() {
        let mut w = Window::new(true);
        w.pass(ms(0), Vec::new());
        w.pass(ms(0), Vec::new());
        let mut forwarder = Forwarder::new(true);
        let viewing = w.viewing.clone();
        let actions = w.click(ms(100), "Keep this bar shown");
        assert_eq!(actions, vec![Action::Viewer(ViewerAction::Pin(true))]);
        for a in &actions {
            assert_eq!(
                apply_viewer_action(&mut forwarder, &mut w.viewer, Some(&viewing), a),
                None
            );
        }
        for at in [3, 10, 600] {
            w.pass(Duration::from_secs(at), Vec::new());
            assert!(w.has("End session"), "{at} s");
        }
        let actions = w.click(Duration::from_secs(601), "Keep this bar shown");
        assert_eq!(actions, vec![Action::Viewer(ViewerAction::Pin(false))]);
        for a in &actions {
            apply_viewer_action(&mut forwarder, &mut w.viewer, Some(&viewing), a);
        }
        w.pass(Duration::from_secs(604), Vec::new());
        assert!(!w.has("End session"));
    }

    /// The chord brings the hidden toolbar back, in a control session and
    /// in a view-only one.
    #[test]
    fn the_chord_shows_the_toolbar() {
        for control in [true, false] {
            let mut w = Window::new(control);
            w.pass(ms(0), Vec::new());
            w.pass(ms(3000), Vec::new());
            assert!(!w.has("End session"));
            let (mut chord, mut forwarder, _) = viewer(control);
            let now = w.start + ms(3100);
            for k in [press(CTRL), press(ALT), press(SHIFT), press(KEY_M)] {
                on_key(&mut chord, &mut forwarder, &mut w.viewer, k, now);
            }
            w.pass(ms(3100), Vec::new());
            w.pass(ms(3100), Vec::new());
            assert!(w.has("End session"), "control: {control}");
        }
    }

    /// A press on the toolbar, on any of its controls, never reaches the
    /// host, though the toolbar floats over the picture; beside it, the
    /// picture still takes one.
    #[test]
    fn a_press_on_the_toolbar_never_reaches_the_host() {
        let mut w = Window::new(true);
        w.pass(ms(0), Vec::new());
        w.pass(ms(0), Vec::new());
        let picture = w.drawn.expect("a picture");
        let mut forwarder = Forwarder::new(true);
        hand_areas(&w, &mut forwarder);
        for name in [
            "End session",
            "Keep this bar shown",
            "control",
            "Tor relay",
            "\"Desk\"",
        ] {
            let at = w.centre(name);
            assert!(picture.contains(at), "{name} is over the picture");
            forwarder.moved((f64::from(at.x), f64::from(at.y)));
            on_button(&mut forwarder, &mut w.viewer, Button::Left, true);
            on_button(&mut forwarder, &mut w.viewer, Button::Left, false);
        }
        forwarder.flush();
        assert!(forwarder.drain().is_empty());
        forwarder.moved((640.0, 400.0));
        on_button(&mut forwarder, &mut w.viewer, Button::Left, true);
        assert!(
            forwarder
                .drain()
                .contains(&tornect_input::InputEvent::PointerButton {
                    button: Button::Left,
                    pressed: true
                })
        );
    }

    /// A wheel turn over the toolbar is not forwarded; beside it, it is.
    #[test]
    fn a_wheel_turn_over_the_toolbar_is_not_forwarded() {
        let mut w = Window::new(true);
        w.pass(ms(0), Vec::new());
        w.pass(ms(0), Vec::new());
        let mut forwarder = Forwarder::new(true);
        hand_areas(&w, &mut forwarder);
        let at = w.centre("End session");
        forwarder.moved((f64::from(at.x), f64::from(at.y)));
        forwarder.wheel((0.0, 1.0), (0.0, 0.0));
        forwarder.flush();
        assert!(forwarder.drain().is_empty());
        forwarder.moved((640.0, 400.0));
        forwarder.wheel((0.0, 1.0), (0.0, 0.0));
        forwarder.flush();
        assert!(
            forwarder
                .drain()
                .contains(&tornect_input::InputEvent::Wheel { dx: 0, dy: 120 })
        );
    }

    /// Nothing else drawn over the picture forwards a press, a wheel turn or
    /// a move either: the help line, the open details, the open Send keys
    /// menu, a toast and the administrator-windows line (under the toolbar
    /// and in the details), all up at once in a control session; beside them
    /// the picture still takes a press. To a screen reader the picture is
    /// "The remote screen", fitted and at its own size.
    #[test]
    fn a_press_on_a_line_a_menu_or_a_toast_never_reaches_the_host() {
        let mut w = Window::new(true);
        w.viewer.details = true;
        w.viewer.keys_menu = true;
        w.viewer.host_notice = Some(0x02);
        w.pass(ms(0), Vec::new());
        w.viewer
            .screenshot_done()
            .send(Err(io::ErrorKind::NotFound.into()))
            .unwrap();
        w.pass(ms(100), Vec::new());
        w.pass(ms(100), Vec::new());
        assert!(w.has("The remote screen"), "fitted: {:?}", w.texts());
        let picture = w.drawn.expect("a picture");
        let mut forwarder = Forwarder::new(true);
        hand_areas(&w, &mut forwarder);
        for name in [
            "While this window has the focus, your keyboard goes to \"Desk\".",
            "Route",
            "Print Screen",
            "The screenshot could not be saved.",
            "Some windows here run as administrator;",
        ] {
            let all = w.centres(name);
            assert!(!all.is_empty(), "no \"{name}\": {:?}", w.texts());
            for at in all {
                assert!(picture.contains(at), "{name} is over the picture");
                forwarder.moved((f64::from(at.x), f64::from(at.y)));
                forwarder.button(Button::Left, true);
                forwarder.button(Button::Left, false);
                forwarder.wheel((0.0, 1.0), (0.0, 0.0));
                forwarder.flush();
                assert!(forwarder.drain().is_empty(), "{name} at {at:?}");
            }
        }
        forwarder.moved((60.0, 650.0));
        forwarder.button(Button::Left, true);
        assert!(
            forwarder
                .drain()
                .contains(&tornect_input::InputEvent::PointerButton {
                    button: Button::Left,
                    pressed: true
                })
        );
        w.viewer.one_to_one = true;
        w.pass(ms(200), Vec::new());
        w.pass(ms(200), Vec::new());
        assert!(
            w.has("The remote screen"),
            "at its own size: {:?}",
            w.texts()
        );
    }

    /// A press on the picture while the details or the Send keys menu are
    /// open only closes them: neither it nor its release reaches the host,
    /// and the keyboard stays where it was; the next press goes out.
    #[test]
    fn the_press_that_closes_a_menu_goes_nowhere() {
        for (details, keys_menu) in [(true, false), (false, true)] {
            let mut w = Window::new(true);
            w.viewer.details = details;
            w.viewer.keys_menu = keys_menu;
            w.viewer.keyboard_local = true;
            w.pass(ms(0), Vec::new());
            w.pass(ms(0), Vec::new());
            let viewing = w.viewing.clone();
            let mut forwarder = Forwarder::new(true);
            hand_areas(&w, &mut forwarder);
            let away = egui::pos2(60.0, 650.0);
            forwarder.moved((f64::from(away.x), f64::from(away.y)));
            forwarder.flush();
            forwarder.drain();
            let press = |pressed| egui::Event::PointerButton {
                pos: away,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            // The window takes the press with the state of the last frame,
            // then egui's pass closes what was open.
            on_button(&mut forwarder, &mut w.viewer, Button::Left, true);
            let mut asked = w.pass(ms(100), vec![egui::Event::PointerMoved(away), press(true)]);
            asked.extend(w.pass(ms(100), vec![press(false)]));
            for a in &asked {
                apply_viewer_action(&mut forwarder, &mut w.viewer, Some(&viewing), a);
            }
            on_button(&mut forwarder, &mut w.viewer, Button::Left, false);
            forwarder.flush();
            assert!(forwarder.drain().is_empty(), "{asked:?}");
            assert!(!w.viewer.details && !w.viewer.keys_menu, "{asked:?}");
            assert!(w.viewer.keyboard_local);
            on_button(&mut forwarder, &mut w.viewer, Button::Left, true);
            assert!(!w.viewer.keyboard_local);
            assert_eq!(
                forwarder.drain(),
                vec![tornect_input::InputEvent::PointerButton {
                    button: Button::Left,
                    pressed: true
                }]
            );
        }
    }

    /// Every action of the viewer, at every signed level, on a closed and an
    /// open forwarder: the forwarder stays as it was built, a closed one
    /// sends nothing, and the only commands any of them gives are End and,
    /// for a pick in the Quality menu, that preset, and for a choice in the
    /// Screens menu once the host listed its monitors, that screen (at
    /// every level alike); the services' actions ask for nothing without a
    /// services stream.
    #[test]
    fn no_toolbar_action_raises_the_level_or_opens_input() {
        use tornect_core::config::QualityPreset;
        let all = [
            Action::EndViewing,
            Action::Viewer(ViewerAction::Pin(true)),
            Action::Viewer(ViewerAction::Pin(false)),
            Action::Viewer(ViewerAction::Details(true)),
            Action::Viewer(ViewerAction::Details(false)),
            Action::Viewer(ViewerAction::Pause(true)),
            Action::Viewer(ViewerAction::Pause(false)),
            Action::Viewer(ViewerAction::KeysMenu(true)),
            Action::Viewer(ViewerAction::KeysMenu(false)),
            Action::Viewer(ViewerAction::SendKeys(Combo::CtrlAltDel)),
            Action::Viewer(ViewerAction::SendKeys(Combo::AltTab)),
            Action::Viewer(ViewerAction::SendKeys(Combo::Super)),
            Action::Viewer(ViewerAction::SendKeys(Combo::PrintScreen)),
            Action::Viewer(ViewerAction::SendKeys(Combo::AltF4)),
            Action::Viewer(ViewerAction::OneToOne(true)),
            Action::Viewer(ViewerAction::OneToOne(false)),
            Action::Viewer(ViewerAction::QualityMenu(true)),
            Action::Viewer(ViewerAction::QualityMenu(false)),
            Action::Viewer(ViewerAction::Quality(QualityPreset::BestQuality)),
            Action::Viewer(ViewerAction::Quality(QualityPreset::Balanced)),
            Action::Viewer(ViewerAction::Quality(QualityPreset::BestPerformance)),
            Action::Viewer(ViewerAction::ScreensMenu(true)),
            Action::Viewer(ViewerAction::ScreensMenu(false)),
            Action::Viewer(ViewerAction::ShowScreen(0)),
            Action::Viewer(ViewerAction::ShowScreen(1)),
            Action::Viewer(ViewerAction::ShowScreen(2)),
            Action::Viewer(ViewerAction::Chat(true)),
            Action::Viewer(ViewerAction::Chat(false)),
            Action::Viewer(ViewerAction::ChatField),
            Action::Viewer(ViewerAction::SendChat),
            Action::Viewer(ViewerAction::Files(true)),
            Action::Viewer(ViewerAction::Files(false)),
            Action::Viewer(ViewerAction::FilesTab(FilesTab::Mine)),
            Action::Viewer(ViewerAction::Clipboard(true)),
            Action::Viewer(ViewerAction::File(FileOp::OpenRemote(0))),
            Action::Viewer(ViewerAction::File(FileOp::Download(1))),
            Action::Viewer(ViewerAction::File(FileOp::OpenLocal(0))),
            Action::Viewer(ViewerAction::File(FileOp::Send(1))),
            Action::Viewer(ViewerAction::File(FileOp::Cancel(1))),
        ];
        let w = Window::new(true);
        for open in [false, true] {
            for (control, administrator) in [(false, false), (true, false), (true, true)] {
                for unattended in [false, true] {
                    let viewing = Viewing {
                        control,
                        administrator,
                        unattended,
                        services: None,
                        screens: Some(listed(1)),
                        ..w.viewing.clone()
                    };
                    for action in &all {
                        let mut forwarder = Forwarder::new(open);
                        forwarder.set_picture(Some(PictureRect {
                            x: 0.0,
                            y: 0.0,
                            width: 1280.0,
                            height: 720.0,
                        }));
                        forwarder.moved((640.0, 400.0));
                        let mut state = ViewerState::default();
                        let command =
                            apply_viewer_action(&mut forwarder, &mut state, Some(&viewing), action);
                        assert_eq!(forwarder.is_open(), open, "{action:?}");
                        if !open {
                            forwarder.flush();
                            assert!(forwarder.drain().is_empty(), "{action:?}");
                        }
                        let asks = match action {
                            Action::EndViewing => Some(Command::EndViewing),
                            Action::Viewer(ViewerAction::Quality(p)) => Some(Command::Quality(*p)),
                            // Screen 1 is the one shown.
                            Action::Viewer(ViewerAction::ShowScreen(id)) if *id != 1 => {
                                Some(Command::ShowScreen(*id))
                            }
                            _ => None,
                        };
                        assert_eq!(command, asks, "{action:?}");
                    }
                }
            }
        }
        // With no session viewed, a pick asks for nothing either.
        let (mut app, mut commands) = app();
        for action in all {
            app.act(action, None);
        }
        assert_eq!(commands.try_recv(), Ok(Command::EndViewing));
        assert_eq!(commands.try_recv(), Err(TryRecvError::Empty));
    }

    /// The quality design §3.2: a pick in the Quality menu, in a control and
    /// a view-only session alike, goes to the tokio side as that preset,
    /// closes the menu and leaves "Changing…" for a preset the host does not
    /// apply yet; it sends nothing through the forwarder, open or closed,
    /// and pauses nothing. One menu at a time: the Quality menu closes the
    /// Send keys menu and the other way round; while it is open a press only
    /// closes it, and reaches nothing on the host.
    #[test]
    fn a_quality_pick_asks_for_the_preset_and_touches_no_input() {
        use super::super::model::StreamInfo;
        use tornect_core::config::QualityPreset::{Balanced, BestPerformance};
        let w = Window::new(true);
        for control in [false, true] {
            let viewing = Viewing {
                control,
                stream: StreamInfo {
                    applied: Some(tornect_proto::QualityInfo {
                        preset: 2,
                        max_fps: 15,
                        kbps: 1500,
                        max_long: 1920,
                        max_short: 1080,
                    }),
                    ..StreamInfo::default()
                },
                ..w.viewing.clone()
            };
            for open in [false, true] {
                let mut forwarder = Forwarder::new(open);
                forwarder.set_picture(Some(PictureRect {
                    x: 0.0,
                    y: 0.0,
                    width: 1280.0,
                    height: 720.0,
                }));
                forwarder.moved((640.0, 400.0));
                forwarder.flush();
                forwarder.drain();
                let mut state = ViewerState::default();
                state.quality_menu = true;
                let pick = Action::Viewer(ViewerAction::Quality(BestPerformance));
                assert_eq!(
                    apply_viewer_action(&mut forwarder, &mut state, Some(&viewing), &pick),
                    Some(Command::Quality(BestPerformance)),
                    "{control}, {open}"
                );
                assert!(!state.quality_menu);
                assert_eq!(state.changing(), Some(BestPerformance));
                let same = Action::Viewer(ViewerAction::Quality(Balanced));
                assert_eq!(
                    apply_viewer_action(&mut forwarder, &mut state, Some(&viewing), &same),
                    Some(Command::Quality(Balanced)),
                    "the applied preset still goes (it may undo a pick on its way)"
                );
                assert_eq!(state.changing(), None);
                forwarder.flush();
                assert!(forwarder.drain().is_empty(), "{control}, {open}");
                assert!(!forwarder.is_paused());
                assert_eq!(forwarder.is_open(), open);
            }
        }
        let mut forwarder = Forwarder::new(true);
        let mut state = ViewerState::default();
        let viewing = w.viewing.clone();
        let mut act = |state: &mut ViewerState, action: ViewerAction| {
            apply_viewer_action(
                &mut forwarder,
                state,
                Some(&viewing),
                &Action::Viewer(action),
            )
        };
        act(&mut state, ViewerAction::KeysMenu(true));
        act(&mut state, ViewerAction::QualityMenu(true));
        assert!(state.quality_menu && !state.keys_menu);
        act(&mut state, ViewerAction::KeysMenu(true));
        assert!(state.keys_menu && !state.quality_menu);
        act(&mut state, ViewerAction::QualityMenu(true));
        act(&mut state, ViewerAction::QualityMenu(false));
        assert!(!state.quality_menu && !state.keys_menu);
        // A press while the Quality menu is open goes nowhere.
        let mut forwarder = Forwarder::new(true);
        forwarder.set_picture(Some(PictureRect {
            x: 0.0,
            y: 0.0,
            width: 1280.0,
            height: 720.0,
        }));
        forwarder.moved((640.0, 400.0));
        forwarder.flush();
        forwarder.drain();
        let mut state = ViewerState::default();
        state.quality_menu = true;
        state.keyboard_local = true;
        on_button(&mut forwarder, &mut state, Button::Left, true);
        on_button(&mut forwarder, &mut state, Button::Left, false);
        forwarder.flush();
        assert!(forwarder.drain().is_empty());
        assert!(state.keyboard_local, "the keyboard stays here");
    }

    /// Two monitors side by side as the host listed them, `shown` shown.
    fn listed(shown: u8) -> super::super::model::ScreensView {
        super::super::model::ScreensView {
            monitors: vec![
                tornect_proto::MonitorEntry::saturating(true, 0, 0, 2560, 1440),
                tornect_proto::MonitorEntry::saturating(false, 2560, 0, 1920, 1080),
            ],
            all: true,
            shown,
            ..super::super::model::ScreensView::default()
        }
    }

    /// The monitors design §2: a choice in the Screens menu, in a control
    /// and a view-only session alike, goes to the tokio side as that screen
    /// (0: all of them) and closes the menu; the screen already shown, a
    /// host that listed no monitors and no session ask for nothing. It sends
    /// nothing through the forwarder, open or closed, and pauses nothing.
    /// One menu at a time: the Screens menu closes the Send keys and Quality
    /// menus and the other way round; while it is open a press only closes
    /// it, and reaches nothing on the host.
    #[test]
    fn a_screen_choice_asks_for_the_screen_and_touches_no_input() {
        let w = Window::new(true);
        for control in [false, true] {
            let viewing = Viewing {
                control,
                services: None,
                screens: Some(listed(1)),
                ..w.viewing.clone()
            };
            for open in [false, true] {
                let mut forwarder = Forwarder::new(open);
                forwarder.set_picture(Some(PictureRect {
                    x: 0.0,
                    y: 0.0,
                    width: 1280.0,
                    height: 720.0,
                }));
                forwarder.moved((640.0, 400.0));
                forwarder.flush();
                forwarder.drain();
                let mut state = ViewerState::default();
                for (id, asks) in [
                    (2, Some(Command::ShowScreen(2))),
                    (0, Some(Command::ShowScreen(0))),
                    (1, None),
                ] {
                    state.screens_menu = true;
                    let choice = Action::Viewer(ViewerAction::ShowScreen(id));
                    assert_eq!(
                        apply_viewer_action(&mut forwarder, &mut state, Some(&viewing), &choice),
                        asks,
                        "{control}, {open}, {id}"
                    );
                    assert!(!state.screens_menu, "a choice closes the menu");
                }
                let unlisted = Viewing {
                    services: None,
                    screens: None,
                    ..viewing.clone()
                };
                let choice = Action::Viewer(ViewerAction::ShowScreen(2));
                assert_eq!(
                    apply_viewer_action(&mut forwarder, &mut state, Some(&unlisted), &choice),
                    None
                );
                assert_eq!(
                    apply_viewer_action(&mut forwarder, &mut state, None, &choice),
                    None
                );
                forwarder.flush();
                assert!(forwarder.drain().is_empty(), "{control}, {open}");
                assert!(!forwarder.is_paused());
                assert_eq!(forwarder.is_open(), open);
            }
        }
        let mut forwarder = Forwarder::new(true);
        let mut state = ViewerState::default();
        let viewing = w.viewing.clone();
        let mut act = |state: &mut ViewerState, action: ViewerAction| {
            apply_viewer_action(
                &mut forwarder,
                state,
                Some(&viewing),
                &Action::Viewer(action),
            )
        };
        act(&mut state, ViewerAction::KeysMenu(true));
        act(&mut state, ViewerAction::ScreensMenu(true));
        assert!(state.screens_menu && !state.keys_menu);
        act(&mut state, ViewerAction::QualityMenu(true));
        assert!(state.quality_menu && !state.screens_menu);
        act(&mut state, ViewerAction::ScreensMenu(true));
        assert!(state.screens_menu && !state.quality_menu);
        act(&mut state, ViewerAction::KeysMenu(true));
        assert!(state.keys_menu && !state.screens_menu);
        act(&mut state, ViewerAction::ScreensMenu(true));
        act(&mut state, ViewerAction::ScreensMenu(false));
        assert!(!state.screens_menu && !state.keys_menu && !state.quality_menu);
        // The press that closes the open menu goes nowhere.
        let mut forwarder = Forwarder::new(true);
        forwarder.set_picture(Some(PictureRect {
            x: 0.0,
            y: 0.0,
            width: 1280.0,
            height: 720.0,
        }));
        forwarder.moved((640.0, 400.0));
        forwarder.flush();
        forwarder.drain();
        state.screens_menu = true;
        state.keyboard_local = true;
        on_button(&mut forwarder, &mut state, Button::Left, true);
        on_button(&mut forwarder, &mut state, Button::Left, false);
        assert!(forwarder.drain().is_empty());
        assert!(state.keyboard_local, "the keyboard stays here");
    }

    /// The window's V5 (the monitors design §5.7): the forwarder hears a
    /// host's hold once, when it is new, and every frame the seq of the
    /// picture on screen, so that the first picture at or after the hold
    /// ends it and sends the pointer's position again.
    #[test]
    fn the_window_hands_the_hold_and_the_drawn_picture_to_the_forwarder() {
        let mut forwarder = Forwarder::new(true);
        let rect = PictureRect {
            x: 0.0,
            y: 0.0,
            width: 1280.0,
            height: 720.0,
        };
        forwarder.set_picture(Some(rect));
        forwarder.moved((640.0, 400.0));
        forwarder.flush();
        forwarder.drain();
        let mut seen = None;
        follow_hold(&mut forwarder, &mut seen, None, Some(40));
        assert!(!forwarder.holding());
        // The list that remaps arrives before its picture.
        follow_hold(&mut forwarder, &mut seen, Some(41), Some(40));
        assert_eq!(seen, Some(41));
        assert!(forwarder.holding());
        forwarder.moved((650.0, 400.0));
        forwarder.button(Button::Left, true);
        forwarder.flush();
        assert!(forwarder.drain().is_empty(), "made against picture 40");
        follow_hold(&mut forwarder, &mut seen, Some(41), Some(40));
        assert!(forwarder.holding());
        // Its picture is drawn: the pointer goes where it is now.
        follow_hold(&mut forwarder, &mut seen, Some(41), Some(41));
        assert!(!forwarder.holding());
        forwarder.flush();
        let at = rect.normalized((650.0, 400.0));
        assert_eq!(
            forwarder.drain(),
            vec![tornect_input::InputEvent::PointerMove { x: at.0, y: at.1 }]
        );
        // The same hold again holds nothing back: it is handed over once.
        follow_hold(&mut forwarder, &mut seen, Some(41), Some(41));
        assert!(!forwarder.holding());
        // The list said before any picture was drawn.
        let mut fresh = Forwarder::new(true);
        let mut seen = None;
        follow_hold(&mut fresh, &mut seen, Some(0), None);
        assert!(fresh.holding());
        follow_hold(&mut fresh, &mut seen, Some(0), Some(0));
        assert!(!fresh.holding());
    }

    /// The actions' own check of the signed level: through a forwarder left
    /// open in a session whose accept says view only, no key combination
    /// and no ReleaseAll goes out, and nothing pauses.
    #[test]
    fn a_view_only_level_sends_nothing_through_an_open_forwarder() {
        let w = Window::new(false);
        for action in [
            Action::Viewer(ViewerAction::SendKeys(Combo::AltTab)),
            Action::Viewer(ViewerAction::SendKeys(Combo::Super)),
            Action::Viewer(ViewerAction::SendKeys(Combo::PrintScreen)),
            Action::Viewer(ViewerAction::SendKeys(Combo::AltF4)),
            Action::Viewer(ViewerAction::Pause(true)),
        ] {
            let mut forwarder = Forwarder::new(true);
            forwarder.set_picture(Some(PictureRect {
                x: 0.0,
                y: 0.0,
                width: 1280.0,
                height: 720.0,
            }));
            forwarder.moved((640.0, 400.0));
            forwarder.flush();
            forwarder.drain();
            let mut state = ViewerState::default();
            apply_viewer_action(&mut forwarder, &mut state, Some(&w.viewing), &action);
            forwarder.flush();
            let sent = forwarder.drain();
            assert!(
                !sent.iter().any(|e| matches!(
                    e,
                    tornect_input::InputEvent::Key { .. } | tornect_input::InputEvent::ReleaseAll
                )),
                "{action:?}: {sent:?}"
            );
            assert!(!forwarder.is_paused(), "{action:?}");
        }
    }

    /// A session's window starts unpaused with the keyboard on the host: the
    /// forwarder and the window's state are built anew for each session.
    #[test]
    fn a_new_session_starts_unpaused_with_the_keyboard_on_the_host() {
        let (_, forwarder, viewer) = viewer(true);
        assert!(!forwarder.is_paused());
        assert!(forwarder.is_open());
        assert!(!viewer.keyboard_local);
        assert!(!viewer.input_paused);
    }

    /// While paused, neither the chord, nor a press on the picture, nor
    /// winit's replay of held keys when the window gets the focus back, nor
    /// a new picture resumes input, and nothing goes out; the switch does.
    #[test]
    fn only_the_switch_resumes_input() {
        let mut window = viewer(true);
        let control = Viewing {
            control: true,
            ..Window::new(true).viewing
        };
        apply_viewer_action(
            &mut window.1,
            &mut window.2,
            Some(&control),
            &Action::Viewer(ViewerAction::Pause(true)),
        );
        assert_eq!(
            window.1.drain(),
            vec![tornect_input::InputEvent::ReleaseAll]
        );
        let chord = [
            press(CTRL),
            press(ALT),
            press(SHIFT),
            press(KEY_M),
            release(KEY_M),
        ];
        type_keys(&mut window, &chord);
        type_keys(&mut window, &chord);
        window.1.moved((500.0, 300.0));
        on_button(&mut window.1, &mut window.2, Button::Left, true);
        on_button(&mut window.1, &mut window.2, Button::Left, false);
        let replayed = keys::KeyInput {
            synthetic: true,
            ..press(KEY_A)
        };
        type_keys(&mut window, &[replayed, press(KEY_A)]);
        window.1.set_areas(
            Some(PictureRect {
                x: 0.0,
                y: 0.0,
                width: 800.0,
                height: 600.0,
            }),
            None,
            Vec::new(),
        );
        window.1.flush();
        assert!(window.1.is_paused());
        assert!(window.1.drain().is_empty());
        apply_viewer_action(
            &mut window.1,
            &mut window.2,
            Some(&control),
            &Action::Viewer(ViewerAction::Pause(false)),
        );
        assert!(!window.1.is_paused());
        // The chords left the keyboard here: a press on the picture gives
        // it back, and both go out.
        on_button(&mut window.1, &mut window.2, Button::Left, true);
        assert!(!window.2.keyboard_local);
        type_keys(&mut window, &[press(KEY_A)]);
        assert_eq!(
            window.1.drain(),
            vec![
                tornect_input::InputEvent::PointerButton {
                    button: Button::Left,
                    pressed: true
                },
                key(KEY_A, true)
            ]
        );
    }

    /// Ctrl+Alt+Del is greyed while the host has not said its platform (so
    /// always, until the host says it): a click on it does nothing, and the
    /// action, should it come, sends nothing; the other items send.
    #[test]
    fn ctrl_alt_del_is_greyed_while_the_hosts_platform_is_unknown() {
        let mut w = Window::new(true);
        w.viewer.keys_menu = true;
        w.pass(ms(0), Vec::new());
        w.pass(ms(0), Vec::new());
        assert!(w.disabled("Ctrl+Alt+Del"));
        for other in ["Alt+Tab", "Super (Windows key)", "Print Screen"] {
            assert!(!w.disabled(other), "{other}");
        }
        assert!(w.click(ms(100), "Ctrl+Alt+Del").is_empty());
        let viewing = w.viewing.clone();
        let mut forwarder = Forwarder::new(true);
        forwarder.set_picture(Some(PictureRect {
            x: 0.0,
            y: 0.0,
            width: 1280.0,
            height: 720.0,
        }));
        let send = |combo| Action::Viewer(ViewerAction::SendKeys(combo));
        assert_eq!(
            w.click(ms(200), "Alt+Tab"),
            vec![send(Combo::AltTab)],
            "{:?}",
            w.texts()
        );
        // Ctrl+Alt+Del's action, should it come, sends nothing and closes
        // the menu as any item does.
        apply_viewer_action(
            &mut forwarder,
            &mut w.viewer,
            Some(&viewing),
            &send(Combo::CtrlAltDel),
        );
        assert!(forwarder.drain().is_empty());
        assert!(!w.viewer.keys_menu);
        apply_viewer_action(
            &mut forwarder,
            &mut w.viewer,
            Some(&viewing),
            &send(Combo::AltTab),
        );
        assert_eq!(
            forwarder.drain(),
            vec![
                key(ALT, true),
                key(0x07_002b, true),
                key(0x07_002b, false),
                key(ALT, false)
            ]
        );
        assert!(!w.viewer.keys_menu, "sending closes the menu");
    }

    /// At its own size, scrolled: a 2000 × 1200 picture in a 1000 × 600
    /// view scrolled by (500, 300) puts the picture's centre under the
    /// view's centre, in the wire's units; drawn in the window, the picture
    /// keeps its size, and only the part on screen counts.
    #[test]
    fn one_to_one_maps_the_pointer_with_the_scroll_offset() {
        use super::super::pages::viewer::one_to_one_rect;
        let view = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1000.0, 600.0));
        let picture = one_to_one_rect(view, egui::vec2(500.0, 300.0), egui::vec2(2000.0, 1200.0));
        assert_eq!(
            picture,
            egui::Rect::from_min_size(egui::pos2(-500.0, -300.0), egui::vec2(2000.0, 1200.0))
        );
        let mut forwarder = Forwarder::new(true);
        forwarder.set_areas(
            Some(to_pixels(picture, 1.0)),
            Some(to_pixels(view, 1.0)),
            Vec::new(),
        );
        forwarder.moved((500.0, 300.0));
        forwarder.flush();
        let centre = (
            tornect_input::normalize(1000.0, 2000.0),
            tornect_input::normalize(600.0, 1200.0),
        );
        assert_eq!(
            forwarder.drain(),
            vec![tornect_input::InputEvent::PointerMove {
                x: centre.0,
                y: centre.1
            }]
        );
        // Half of the picture on each axis, to within one of its pixels.
        assert!((f64::from(centre.0) / 65_535.0 - 0.5).abs() <= 1.0 / 2000.0);
        assert!((f64::from(centre.1) / 65_535.0 - 0.5).abs() <= 1.0 / 1200.0);
        // In the window: the 1600 × 900 picture at its own size, not fitted.
        let mut w = Window::new(true);
        w.viewer.one_to_one = true;
        w.pass(ms(0), Vec::new());
        w.pass(ms(0), Vec::new());
        let drawn = w.drawn.expect("a picture");
        assert_eq!(drawn.size(), egui::vec2(1600.0, 900.0));
        let visible = w.viewer.visible().expect("a part on screen");
        assert!(
            visible.width() < 1280.0 && visible.height() < 760.0,
            "{visible:?}"
        );
    }

    /// At its own size, a press on the picture outside the part on screen,
    /// or on a scroll bar, never counts; inside it, it does.
    #[test]
    fn a_press_outside_the_visible_part_never_counts() {
        let mut w = Window::new(true);
        w.viewer.one_to_one = true;
        w.pass(ms(0), Vec::new());
        w.pass(ms(0), Vec::new());
        let mut forwarder = Forwarder::new(true);
        hand_areas(&w, &mut forwarder);
        let (drawn, visible) = (w.drawn.unwrap(), w.viewer.visible().unwrap());
        for at in [
            // the vertical bar, beside the visible part
            egui::pos2(visible.right() + 2.0, visible.center().y),
            // the horizontal bar
            egui::pos2(visible.center().x, visible.bottom() + 2.0),
        ] {
            assert!(drawn.contains(at), "{at:?} is on the whole picture");
            forwarder.moved((f64::from(at.x), f64::from(at.y)));
            on_button(&mut forwarder, &mut w.viewer, Button::Left, true);
            on_button(&mut forwarder, &mut w.viewer, Button::Left, false);
        }
        forwarder.flush();
        assert!(forwarder.drain().is_empty());
        forwarder.moved((640.0, 500.0));
        on_button(&mut forwarder, &mut w.viewer, Button::Left, true);
        assert!(
            forwarder
                .drain()
                .contains(&tornect_input::InputEvent::PointerButton {
                    button: Button::Left,
                    pressed: true
                })
        );
    }

    /// The preview runs the real window with nothing behind it and writes
    /// nothing on this computer: a window opened as it is offers no
    /// screenshot; the real one sets them on.
    #[test]
    fn the_preview_offers_no_screenshot() {
        let (app, _commands) = app();
        assert!(!app.screenshots);
        for control in [false, true] {
            let mut w = Window::new(control);
            w.viewer.screenshots = app.screenshots;
            w.pass(ms(0), Vec::new());
            w.pass(ms(0), Vec::new());
            assert!(!w.has("Save a screenshot"), "{:?}", w.texts());
            assert!(w.has("End session"));
            w.viewer.screenshots = true;
            w.pass(ms(100), Vec::new());
            w.pass(ms(100), Vec::new());
            assert!(w.has("Save a screenshot"), "{:?}", w.texts());
        }
    }

    /// A screenshot, in a control or a view-only session, is the window's
    /// own business: the button asks only for it, it neither opens a closed
    /// forwarder nor sends anything through an open one, and it gives the
    /// tokio side no command.
    #[test]
    fn a_screenshot_sends_nothing() {
        let shot = Action::Viewer(ViewerAction::Screenshot);
        for control in [false, true] {
            let mut w = Window::new(control);
            w.viewer.screenshots = true;
            w.pass(ms(0), Vec::new());
            w.pass(ms(0), Vec::new());
            assert_eq!(w.click(ms(100), "Save a screenshot"), vec![shot.clone()]);
        }
        let w = Window::new(true);
        for open in [false, true] {
            for (control, administrator) in [(false, false), (true, false), (true, true)] {
                for unattended in [false, true] {
                    let viewing = Viewing {
                        control,
                        administrator,
                        unattended,
                        ..w.viewing.clone()
                    };
                    let mut forwarder = Forwarder::new(open);
                    forwarder.set_picture(Some(PictureRect {
                        x: 0.0,
                        y: 0.0,
                        width: 1280.0,
                        height: 720.0,
                    }));
                    let mut state = ViewerState::default();
                    let command =
                        apply_viewer_action(&mut forwarder, &mut state, Some(&viewing), &shot);
                    assert_eq!(command, None);
                    assert_eq!(forwarder.is_open(), open);
                    forwarder.flush();
                    assert!(forwarder.drain().is_empty(), "open: {open}");
                }
            }
        }
        let (mut app, mut commands) = app();
        app.act(shot, None);
        assert_eq!(commands.try_recv(), Err(TryRecvError::Empty));
    }

    /// Ctrl+Alt+Del towards a host that said it does not run Windows is sent;
    /// towards one that said it does, it is greyed with the note and its
    /// action, should it come, sends nothing.
    #[test]
    fn ctrl_alt_del_is_sent_to_linux_hosts_and_greyed_with_a_note_on_windows_hosts() {
        let send = Action::Viewer(ViewerAction::SendKeys(Combo::CtrlAltDel));
        for (code, sent) in [(0x00, true), (0x04, true), (0x01, false), (0x03, false)] {
            let mut w = Window::new(true);
            w.viewer.host_notice = Some(code);
            w.viewer.keys_menu = true;
            w.pass(ms(0), Vec::new());
            w.pass(ms(0), Vec::new());
            assert_eq!(w.disabled("Ctrl+Alt+Del"), !sent, "{code:#x}");
            assert_eq!(
                w.has("not possible on Windows computers"),
                !sent,
                "{code:#x}"
            );
            let clicked = w.click(ms(100), "Ctrl+Alt+Del");
            assert_eq!(clicked.is_empty(), !sent, "{code:#x}");
            let viewing = w.viewing.clone();
            let mut forwarder = Forwarder::new(true);
            forwarder.set_picture(Some(PictureRect {
                x: 0.0,
                y: 0.0,
                width: 1280.0,
                height: 720.0,
            }));
            apply_viewer_action(&mut forwarder, &mut w.viewer, Some(&viewing), &send);
            let drained = forwarder.drain();
            if sent {
                assert_eq!(
                    drained,
                    vec![
                        key(CTRL, true),
                        key(ALT, true),
                        key(0x07_004c, true),
                        key(0x07_004c, false),
                        key(ALT, false),
                        key(CTRL, false)
                    ]
                );
            } else {
                assert!(drained.is_empty(), "{code:#x}");
            }
        }
    }

    /// A new session's window knows nothing of the host's platform, whatever
    /// the last one was told: Ctrl+Alt+Del is greyed without the note.
    #[test]
    fn the_hosts_platform_is_unknown_in_a_new_session() {
        let (_, _, viewer) = viewer(true);
        assert_eq!(viewer.host_notice, None);
        assert_eq!(viewer.host_windows(), None);
        let mut w = Window::new(true);
        w.viewer.keys_menu = true;
        w.pass(ms(0), Vec::new());
        w.pass(ms(0), Vec::new());
        assert!(w.disabled("Ctrl+Alt+Del"));
        assert!(!w.has("not possible on Windows computers"));
        let mut model = Model {
            host_notice: Some(0x01),
            ..Model::default()
        };
        model.client = ClientStage::Live(w.viewing.clone());
        assert_eq!(model.viewer_notice(), Some(0x01));
        model.host_notice = None;
        assert_eq!(model.viewer_notice(), None);
    }

    /// A window that records what it is told, in one log with what goes to
    /// the host.
    struct Screen<'a>(&'a RefCell<Vec<String>>);

    impl FullScreen for Screen<'_> {
        fn set_fullscreen(&self, on: bool) {
            self.0.borrow_mut().push(format!("fullscreen {on}"));
        }
    }

    /// The chord in full screen: the modifiers pressed before its M already
    /// went to the host, then ReleaseAll goes out, and only then is the
    /// window told to leave full screen; the toolbar shows.
    #[test]
    fn the_chord_leaves_fullscreen_after_releasing_everything() {
        let log = RefCell::new(Vec::new());
        for control in [true, false] {
            log.borrow_mut().clear();
            let mut window = viewer(control);
            window.2.fullscreen = true;
            let mut told = true;
            type_keys(
                &mut window,
                &[press(CTRL), press(ALT), press(SHIFT), press(KEY_M)],
            );
            assert!(!window.2.fullscreen);
            drain_then_fullscreen(
                &mut window.1,
                |e| log.borrow_mut().push(format!("{e:?}")),
                &Screen(&log),
                window.2.fullscreen,
                &mut told,
            );
            let want: Vec<String> = if control {
                [CTRL, ALT, SHIFT]
                    .iter()
                    .map(|k| format!("{:?}", key(*k, true)))
                    .chain([
                        format!("{:?}", tornect_input::InputEvent::ReleaseAll),
                        "fullscreen false".to_owned(),
                    ])
                    .collect()
            } else {
                vec!["fullscreen false".to_owned()]
            };
            assert_eq!(*log.borrow(), want, "control {control}");
            assert!(!told);
        }
    }

    /// Full screen is only ever told to the window as full screen on or
    /// off, once per change: nothing else of the window, and its title
    /// least of all, goes through it.
    #[test]
    fn fullscreen_never_changes_the_title() {
        let log = RefCell::new(Vec::new());
        let screen = Screen(&log);
        let (_, mut forwarder, mut state) = viewer(true);
        let viewing = Window::new(true).viewing;
        let mut told = false;
        for on in [true, true, false, false, true] {
            let action = Action::Viewer(ViewerAction::Fullscreen(on));
            assert_eq!(
                apply_viewer_action(&mut forwarder, &mut state, Some(&viewing), &action),
                None
            );
            drain_then_fullscreen(&mut forwarder, |_| {}, &screen, state.fullscreen, &mut told);
        }
        assert_eq!(
            *log.borrow(),
            ["fullscreen true", "fullscreen false", "fullscreen true"]
        );
        assert_eq!(STREAM_TITLE, "Tornect: remote screen");
    }

    /// The Fullscreen button, in a control or a view-only session, asks only
    /// for full screen: it neither opens a closed forwarder nor sends anything
    /// through an open one, gives no command, and toasts say where the bar
    /// is and when the window is back.
    #[test]
    fn the_fullscreen_button_sends_nothing() {
        for control in [false, true] {
            let mut w = Window::new(control);
            w.pass(ms(0), Vec::new());
            w.pass(ms(0), Vec::new());
            assert_eq!(
                w.click(ms(100), "Fullscreen"),
                vec![Action::Viewer(ViewerAction::Fullscreen(true))]
            );
            w.viewer.fullscreen = true;
            w.pass(ms(200), Vec::new());
            w.pass(ms(200), Vec::new());
            assert!(
                w.has("Fullscreen. Move the pointer to the top edge for this bar."),
                "{:?}",
                w.texts()
            );
            assert!(w.has("Relayed via Tor: quality limited"));
            w.viewer.fullscreen = false;
            w.pass(ms(300), Vec::new());
            w.pass(ms(300), Vec::new());
            assert!(w.has("Back to a window"), "{:?}", w.texts());
        }
        let w = Window::new(true);
        for open in [false, true] {
            for (control, administrator) in [(false, false), (true, false), (true, true)] {
                let viewing = Viewing {
                    control,
                    administrator,
                    ..w.viewing.clone()
                };
                for on in [true, false] {
                    let mut forwarder = Forwarder::new(open);
                    forwarder.set_picture(Some(PictureRect {
                        x: 0.0,
                        y: 0.0,
                        width: 1280.0,
                        height: 720.0,
                    }));
                    let mut state = ViewerState::default();
                    let action = Action::Viewer(ViewerAction::Fullscreen(on));
                    assert_eq!(
                        apply_viewer_action(&mut forwarder, &mut state, Some(&viewing), &action),
                        None
                    );
                    assert_eq!(forwarder.is_open(), open);
                    forwarder.flush();
                    assert!(forwarder.drain().is_empty(), "open: {open}");
                }
            }
        }
        let (mut app, mut commands) = app();
        app.act(Action::Viewer(ViewerAction::Fullscreen(true)), None);
        assert_eq!(commands.try_recv(), Err(TryRecvError::Empty));
    }

    /// The services design §7.1: opening the chat takes the keyboard from
    /// the host for its field, as the chord does (everything held there let
    /// go first): keys then stay in the window, a press on the panel reaches
    /// nothing there, and a press on the picture gives the keyboard back
    /// with the panel still open; the field taking the focus takes it
    /// again. A view-only session sends nothing either way.
    #[test]
    fn opening_the_chat_takes_the_keyboard_and_a_press_on_the_picture_gives_it_back() {
        use tornect_input::InputEvent;
        let mut w = Window::new(true);
        w.viewing.services = Some(granted(caps::ALL));
        w.pass(ms(0), Vec::new());
        w.pass(ms(0), Vec::new());
        let viewing = w.viewing.clone();
        let mut chord = keys::Chord::default();
        let mut forwarder = Forwarder::new(true);
        hand_areas(&w, &mut forwarder);
        forwarder.moved((300.0, 400.0));
        let now = Instant::now();
        assert!(!on_key(
            &mut chord,
            &mut forwarder,
            &mut w.viewer,
            press(KEY_A),
            now
        ));
        let open = Action::Viewer(ViewerAction::Chat(true));
        assert_eq!(
            apply_viewer_action(&mut forwarder, &mut w.viewer, Some(&viewing), &open),
            None
        );
        assert!(w.viewer.chat && w.viewer.keyboard_local);
        forwarder.flush();
        let sent = forwarder.drain();
        assert!(sent.contains(&key(KEY_A, true)), "{sent:?}");
        assert_eq!(sent.last(), Some(&InputEvent::ReleaseAll), "{sent:?}");
        for k in [release(KEY_A), press(KEY_A), release(KEY_A)] {
            assert!(on_key(&mut chord, &mut forwarder, &mut w.viewer, k, now));
        }
        forwarder.flush();
        assert!(forwarder.drain().is_empty(), "typed in the window");
        w.pass(ms(100), Vec::new());
        w.pass(ms(100), Vec::new());
        assert!(w.has("Not saved. It ends with the session."));
        hand_areas(&w, &mut forwarder);
        let panel = w.centre("Not saved.");
        forwarder.moved((f64::from(panel.x), f64::from(panel.y)));
        on_button(&mut forwarder, &mut w.viewer, Button::Left, true);
        on_button(&mut forwarder, &mut w.viewer, Button::Left, false);
        assert!(w.viewer.keyboard_local, "a press on the panel");
        forwarder.flush();
        assert!(forwarder.drain().is_empty());
        forwarder.moved((300.0, 400.0));
        on_button(&mut forwarder, &mut w.viewer, Button::Left, true);
        on_button(&mut forwarder, &mut w.viewer, Button::Left, false);
        assert!(
            !w.viewer.keyboard_local && w.viewer.chat,
            "a press on the picture"
        );
        assert!(!on_key(
            &mut chord,
            &mut forwarder,
            &mut w.viewer,
            press(KEY_A),
            now
        ));
        forwarder.flush();
        assert!(forwarder.drain().contains(&key(KEY_A, true)));
        let field = Action::Viewer(ViewerAction::ChatField);
        assert_eq!(
            apply_viewer_action(&mut forwarder, &mut w.viewer, Some(&viewing), &field),
            None
        );
        assert!(w.viewer.keyboard_local);
        forwarder.flush();
        assert_eq!(forwarder.drain(), vec![InputEvent::ReleaseAll]);
        let view_only = Viewing {
            control: false,
            ..viewing.clone()
        };
        let mut forwarder = Forwarder::new(false);
        let mut state = ViewerState::default();
        for action in [open, field] {
            assert_eq!(
                apply_viewer_action(&mut forwarder, &mut state, Some(&view_only), &action),
                None
            );
        }
        assert!(state.chat && !state.keyboard_local);
        forwarder.flush();
        assert!(forwarder.drain().is_empty());
    }

    /// The services' actions ask the tokio side for what the window offers
    /// and nothing else: a message (sanitised, the field emptied; nothing
    /// for a blank one), the Clipboard switch only for a window that shares
    /// its clipboard, the Files panel's requests by handle only for the cap
    /// each needs. A view-only session, and a control session whose input
    /// reaches nothing on the host or no longer does, chat only; before the
    /// host's `Welcome` and once the stream ended, nothing.
    #[test]
    fn the_services_actions_ask_only_for_what_the_window_offers() {
        use tornect_proto::services::reason;
        use tornect_session::services::ViewerServicesEnd;
        use tornect_signal::messages::notice;
        let w = Window::new(true);
        let mut all = granted(caps::ALL);
        all.shares_clipboard = true;
        let control = Viewing {
            services: Some(all),
            ..w.viewing.clone()
        };
        let act = |viewing: &Viewing, state: &mut ViewerState, action: ViewerAction| {
            let mut forwarder = Forwarder::new(viewing.control);
            apply_viewer_action(
                &mut forwarder,
                state,
                Some(viewing),
                &Action::Viewer(action),
            )
        };
        let chat = |text: &str| {
            Some(Command::Services(ViewerOp::Chat(
                sanitize_peer_text(text).unwrap(),
            )))
        };
        let ops = [
            (FileOp::OpenRemote(0), ViewerOp::OpenRemote(0)),
            (FileOp::Download(7), ViewerOp::Download(7)),
            (FileOp::OpenLocal(3), ViewerOp::OpenLocal(3)),
            (FileOp::Send(5), ViewerOp::UploadLocal(5)),
            (FileOp::Cancel(9), ViewerOp::Cancel(9)),
        ];
        let mut state = ViewerState::default();
        state.write_chat("see\u{202e} you");
        assert_eq!(
            act(&control, &mut state, ViewerAction::SendChat),
            chat("see you")
        );
        assert_eq!(state.take_chat(), "", "the field emptied");
        for blank in ["", "   ", "\u{200b}"] {
            state.write_chat(blank);
            assert_eq!(act(&control, &mut state, ViewerAction::SendChat), None);
        }
        for (op, asks) in ops.clone() {
            assert_eq!(
                act(&control, &mut state, ViewerAction::File(op)),
                Some(Command::Services(asks))
            );
        }
        for on in [false, true] {
            assert_eq!(
                act(&control, &mut state, ViewerAction::Clipboard(on)),
                Some(Command::Services(ViewerOp::ClipSwitch(on)))
            );
        }
        state.chat = true;
        assert_eq!(act(&control, &mut state, ViewerAction::Files(true)), None);
        assert!(state.files && !state.chat && state.files_tab == FilesTab::Theirs);
        act(&control, &mut state, ViewerAction::FilesTab(FilesTab::Mine));
        assert_eq!(state.files_tab, FilesTab::Mine);
        act(&control, &mut state, ViewerAction::Chat(true));
        assert!(state.chat && !state.files, "one panel at a time");
        let mut own = control.clone();
        own.services.as_mut().unwrap().shares_clipboard = false;
        assert_eq!(act(&own, &mut state, ViewerAction::Clipboard(true)), None);
        // Browsing only: sending, the switch and the chat ask for nothing.
        let browse = Viewing {
            services: Some(granted(caps::BROWSE)),
            ..control.clone()
        };
        let mut state = ViewerState::default();
        for (op, asks) in ops.clone() {
            let browsing = op.needs() & caps::BROWSE != 0;
            assert_eq!(
                act(&browse, &mut state, ViewerAction::File(op)),
                browsing.then_some(Command::Services(asks)),
                "{op:?}"
            );
        }
        assert_eq!(
            act(&browse, &mut state, ViewerAction::Clipboard(true)),
            None
        );
        state.write_chat("hi");
        assert_eq!(act(&browse, &mut state, ViewerAction::SendChat), None);
        assert_eq!(state.take_chat(), "hi", "kept");
        act(&browse, &mut state, ViewerAction::FilesTab(FilesTab::Mine));
        assert_eq!(state.files_tab, FilesTab::Theirs, "not offered");
        // Chat only.
        let view_only = Viewing {
            control: false,
            ..control.clone()
        };
        for (viewing, code) in [
            (&view_only, None),
            (&control, Some(notice::NO_INPUT)),
            (&control, Some(notice::INPUT_LOST)),
        ] {
            let mut state = ViewerState::default();
            state.host_notice = code;
            for (op, _) in ops.clone() {
                assert_eq!(act(viewing, &mut state, ViewerAction::File(op)), None);
            }
            assert_eq!(
                act(viewing, &mut state, ViewerAction::Clipboard(true)),
                None
            );
            assert_eq!(act(viewing, &mut state, ViewerAction::Files(true)), None);
            assert!(!state.files, "{code:?}");
            state.write_chat("hi");
            assert_eq!(act(viewing, &mut state, ViewerAction::SendChat), chat("hi"));
        }
        // Nothing yet, or nothing any more.
        let mut ended = control.clone();
        ended
            .services
            .as_mut()
            .unwrap()
            .finished(ViewerServicesEnd::Closed(reason::ENDED_BY_HOST));
        let opening = Viewing {
            services: Some(Box::new(super::super::model::ViewerServices::opening(true))),
            ..control.clone()
        };
        let none = Viewing {
            services: None,
            ..control.clone()
        };
        for viewing in [&ended, &opening, &none] {
            let mut state = ViewerState::default();
            state.write_chat("hi");
            assert_eq!(act(viewing, &mut state, ViewerAction::SendChat), None);
            assert_eq!(
                act(viewing, &mut state, ViewerAction::Clipboard(true)),
                None
            );
            for (op, _) in ops.clone() {
                assert_eq!(act(viewing, &mut state, ViewerAction::File(op)), None);
            }
        }
    }

    /// A file dropped on the stream window (X11, Windows) goes to the host
    /// as its path only where the window offers sending files, a locked
    /// host's included (the stream holds it until it is unlocked): the
    /// Files panel opens on "Send files" with the toolbar, so that its row
    /// shows. Elsewhere nothing goes and nothing opens. The services
    /// stream judges the path by this computer's own rules before anything
    /// is offered (`ServicesViewer`'s test 17).
    #[test]
    fn a_dropped_file_goes_to_the_host_only_where_sending_files_is_offered() {
        use tornect_proto::services::reason;
        use tornect_session::services::{ViewerEvent, ViewerServicesEnd};
        use tornect_signal::messages::notice;
        let w = Window::new(true);
        let path = std::path::PathBuf::from("/home/desk/report.pdf");
        let now = Instant::now();
        let control = Viewing {
            services: Some(granted(caps::ALL)),
            ..w.viewing.clone()
        };
        let mut locked = control.clone();
        locked.services.as_mut().unwrap().apply(ViewerEvent::Caps {
            caps: caps::ALL,
            paused: caps::CLIP | caps::UPLOAD | caps::BROWSE,
        });
        for viewing in [&control, &locked] {
            let mut w = Window::new(true);
            w.viewing = viewing.clone();
            w.pass(ms(0), Vec::new());
            w.pass(ms(3000), Vec::new());
            assert!(!w.viewer.toolbar_shown());
            w.viewer.chat = true;
            assert_eq!(
                dropped_file(
                    &mut w.viewer,
                    Some(viewing),
                    path.clone(),
                    w.start + ms(3000)
                ),
                Some(Command::Services(ViewerOp::UploadPath(path.clone())))
            );
            assert!(w.viewer.files && !w.viewer.chat);
            assert_eq!(w.viewer.files_tab, FilesTab::Mine);
            w.pass(ms(3100), Vec::new());
            w.pass(ms(3100), Vec::new());
            assert!(w.has("End session") && w.has("Send files"));
        }
        let browse = Viewing {
            services: Some(granted(caps::CHAT | caps::BROWSE)),
            ..control.clone()
        };
        let view_only = Viewing {
            control: false,
            ..control.clone()
        };
        let none = Viewing {
            services: None,
            ..control.clone()
        };
        let mut ended = control.clone();
        ended
            .services
            .as_mut()
            .unwrap()
            .finished(ViewerServicesEnd::Closed(reason::SESSION_OVER));
        for (viewing, code) in [
            (Some(&browse), None),
            (Some(&view_only), None),
            (Some(&none), None),
            (Some(&ended), None),
            (None, None),
            (Some(&control), Some(notice::NO_INPUT)),
            (Some(&control), Some(notice::INPUT_LOST)),
        ] {
            let mut state = ViewerState::default();
            state.host_notice = code;
            assert_eq!(dropped_file(&mut state, viewing, path.clone(), now), None);
            assert!(!state.files);
        }
    }

    /// The window shares its clipboard only once told (a real window is,
    /// before any session can start). Turned off while a session's services
    /// hold the window's clipboard, it goes from that session at once: the
    /// window's ends close, the toolbar's switch goes and the host hears the
    /// switch off. Turned on again, that session keeps none.
    #[test]
    fn turning_the_windows_clipboard_off_takes_it_from_the_session_viewed() {
        let (mut app, mut rx) = app();
        assert!(!app.clipboard);
        app.share_clipboard(true);
        assert!(app.clipboard);
        assert!(rx.try_recv().is_err(), "nothing to tell before a session");
        let _stream = app.link.start_clip(true).expect("the window shares one");
        let mut w = Window::new(true);
        let mut services = granted(caps::ALL);
        services.shares_clipboard = true;
        w.viewing.services = Some(services);
        app.shared
            .update(|m| m.client = ClientStage::Live(w.viewing.clone()));
        let shares = |app: &App| {
            app.shared.read(|m| match &m.client {
                ClientStage::Live(v) => v.services.as_ref().unwrap().shares_clipboard,
                _ => unreachable!(),
            })
        };
        app.share_clipboard(false);
        assert!(!app.clipboard);
        assert!(!shares(&app), "the switch goes");
        assert_eq!(
            rx.try_recv().ok(),
            Some(Command::Services(ViewerOp::ClipSwitch(false)))
        );
        assert!(
            !app.link
                .offer_clip(tornect_input::clipboard::ClipText::new("x".into()).unwrap())
        );
        app.share_clipboard(true);
        assert!(!shares(&app), "the session started without it");
        assert!(rx.try_recv().is_err());
        // A switch already off is not told again.
        app.share_clipboard(false);
        assert!(rx.try_recv().is_err());
    }

    /// A key goes to the host only as the route says, and only a press to
    /// the host counts as "a key routed to the host" for the clipboard's
    /// retry (design `services` §4.3).
    #[test]
    fn only_a_press_to_the_host_counts_as_a_key_to_the_host() {
        let (mut chord, mut forwarder, mut state) = viewer(true);
        let now = Instant::now();
        assert_eq!(
            route_key(&mut chord, &mut forwarder, &mut state, press(KEY_A), now),
            KeyTo::Host(true)
        );
        assert_eq!(
            route_key(&mut chord, &mut forwarder, &mut state, release(KEY_A), now),
            KeyTo::Host(false)
        );
        state.keyboard_local = true;
        assert_eq!(
            route_key(&mut chord, &mut forwarder, &mut state, press(KEY_A), now),
            KeyTo::Window
        );
        let (mut chord, mut forwarder, mut state) = viewer(false);
        assert_ne!(
            route_key(&mut chord, &mut forwarder, &mut state, press(KEY_A), now),
            KeyTo::Host(true),
            "a view-only session sends no key"
        );
    }

    /// The stream window keeps its own keys: in a control session Escape,
    /// Ctrl+1 and Ctrl+L go to the host like any other key, the window's
    /// controls taking none of them, and in a view-only session nothing goes
    /// there.
    #[test]
    fn the_viewer_forwards_escape_and_the_page_shortcuts_in_a_control_session() {
        const ESCAPE: u32 = 0x07_0029;
        const KEY_1: u32 = 0x07_001e;
        const KEY_L: u32 = 0x07_000f;
        for run in [
            vec![press(ESCAPE), release(ESCAPE)],
            vec![press(CTRL), press(KEY_1), release(KEY_1), release(CTRL)],
            vec![press(CTRL), press(KEY_L), release(KEY_L), release(CTRL)],
        ] {
            let mut window = viewer(true);
            let to_window = type_keys(&mut window, &run);
            assert!(to_window.iter().all(|own| !own), "{to_window:?}");
            let sent: Vec<tornect_input::InputEvent> = run
                .iter()
                .map(|k| key(k.usb.expect("a key"), k.pressed))
                .collect();
            assert_eq!(window.1.drain(), sent);
            let mut window = viewer(false);
            type_keys(&mut window, &run);
            window.1.flush();
            assert!(window.1.drain().is_empty());
        }
    }

    /// The page shortcuts' keys go to the host only while the keyboard is
    /// there: in a control session that is paused, or whose keyboard the
    /// chord took back, Escape, Ctrl+1 and Ctrl+L go to the window's own
    /// controls, every key of them, and nothing reaches the host.
    #[test]
    fn the_viewer_keeps_the_page_shortcuts_while_its_keyboard_is_here() {
        const ESCAPE: u32 = 0x07_0029;
        const KEY_1: u32 = 0x07_001e;
        const KEY_L: u32 = 0x07_000f;
        for run in [
            vec![press(ESCAPE), release(ESCAPE)],
            vec![press(CTRL), press(KEY_1), release(KEY_1), release(CTRL)],
            vec![press(CTRL), press(KEY_L), release(KEY_L), release(CTRL)],
        ] {
            let mut paused = viewer(true);
            paused.1.pause(true);
            let mut here = viewer(true);
            here.2.keyboard_local = true;
            for (case, mut window) in [("paused", paused), ("taken back", here)] {
                // What pausing let go of on the host is not these keys'.
                window.1.drain();
                let to_window = type_keys(&mut window, &run);
                assert!(to_window.iter().all(|own| *own), "{case}: {to_window:?}");
                window.1.flush();
                assert!(window.1.drain().is_empty(), "{case}");
            }
        }
    }
}
