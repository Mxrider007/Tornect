//! The sharing indicator in a window of its own (`docs/PLAN.md` §B.6:
//! "persistent 'screen is being shared' indicator … always — including
//! unattended sessions"; `docs/UI_PLAN.md` §6.3). While any session runs,
//! attended or unattended, control or view-only, a small undecorated window
//! shows who, which mode and the clock, with Stop; it opens at the first
//! session, follows every change, and closes itself at the last end. It is a
//! window apart from the main one, so minimising the main window leaves it up;
//! the main window keeps its banner.
//!
//! The level: the window asks for `WindowLevel::AlwaysOnTop`. X11 honours it
//! through the window manager (`_NET_WM_STATE_ABOVE`, sent once the window is
//! mapped) and Windows through `HWND_TOPMOST`. Wayland lets no client put its
//! own toplevel above the others without layer-shell, which winit does not
//! speak and GNOME does not offer: there the request is ignored, the window is
//! an ordinary toplevel titled [`TITLE`] that the overview and Alt+Tab list,
//! and GNOME's own screen-cast icon shows in the top bar for as long as the
//! portal stream runs. Placement is ignored on Wayland too (the compositor
//! places toplevels); a press on the window moves it on every desktop.
//!
//! Placement follows the session: the window sits at the top-right of the
//! monitor the newest session's pictures show, and of the primary when they
//! show all monitors or capture has not placed them (the monitors design §4,
//! [`place`]). Only where the desktop lets a client place its window: not
//! on Wayland, where the compositor's own screen-sharing indicator is relied
//! on. One indicator per captured monitor stays open in the plan.
//!
//! Focus: the window asks not to be activated when it opens
//! (`with_active(false)`), which Windows (and macOS) honour. winit has no such
//! request on X11 or Wayland: on X11 the window is a utility window, which
//! mutter does not focus when it maps; elsewhere the desktop's
//! focus-stealing prevention decides.
//!
//! Services (the services design §7.3), in fixed words only: while a file
//! moves a third line under the session's two says which way it goes and how
//! far it is (never the file's name; the window is a line taller meanwhile),
//! and while a session has a chat card a small `Chat` (`Chat (2)` with lines
//! not yet seen, `Chat (9+)` at its widest) left of Stop raises the main
//! window as a second launch does (`Wake::Show`), its chat field ready.

use tornect_input::Rect;
use tornect_session::services::Direction;
use winit::dpi::{LogicalSize, PhysicalPosition, PhysicalSize};
use winit::window::{Window, WindowAttributes, WindowLevel};

use super::model::{HostServices, Sharing};

/// The window's title: what Alt+Tab, the overview and the taskbar show.
pub const TITLE: &str = "Tornect: sharing";
/// Width, in logical pixels.
const WIDTH: f64 = 420.0;
/// Height of one session's two lines, in logical pixels.
const ROW: f64 = 40.0;
/// Height of the line a session's moving file adds under its two, in
/// logical pixels: a small line and the space above it.
const LINE: f64 = 24.0;
/// Space above and below the rows, in logical pixels.
const PAD: f64 = 8.0;
/// From the monitor's right edge, in logical pixels.
const MARGIN_RIGHT: f64 = 16.0;
/// From the monitor's top, in logical pixels: below GNOME's top bar and a
/// maximised Windows window's caption buttons, which the window would
/// otherwise cover.
const MARGIN_TOP: f64 = 48.0;

/// What the window shows of one session, but for the clock (which moves on
/// its own through egui's repaint timer, not through the model).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Shown {
    session_id: String,
    label: String,
    control: bool,
    unattended: bool,
    /// Whether the viewer's input is injected, once capture has started.
    injected: Option<bool>,
    /// The file being copied off or onto this computer and how far it is,
    /// in percent (the services design §7.3): the second line's suffix.
    transfer: Option<(Direction, u64)>,
    /// The session has a chat card: the window's Chat button.
    chat: bool,
    /// The chat lines of the viewer not yet seen: "Chat (2)".
    unread: usize,
}

impl Shown {
    fn of(s: &Sharing) -> Self {
        let services = s.services.as_ref();
        Self {
            session_id: s.session_id.clone(),
            label: s.label.clone(),
            control: s.control,
            unattended: s.unattended,
            injected: s.capture.as_ref().map(|c| c.input),
            transfer: services.and_then(HostServices::moving),
            chat: services.is_some_and(HostServices::has_chat),
            unread: services.map_or(0, |c| c.unread),
        }
    }
}

/// What the window must do after the model changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// Nothing the window shows changed (or nothing is shared and no window
    /// is up).
    Keep,
    /// The first session started: open the window.
    Open,
    /// A session started or ended beside another, one's mode or input
    /// changed, a file transfer's progress or the chat's unread count
    /// changed: draw again, at [`Indicator::window_size`].
    Redraw,
    /// The last session ended: close the window.
    Close,
}

/// The indicator's state machine, fed the model's shared sessions after
/// every change (no window needed, which is what the tests drive).
#[derive(Debug, Default)]
pub struct Indicator {
    shown: Vec<Shown>,
}

impl Indicator {
    /// Take in the sessions shared now, oldest first; say what the window
    /// must do.
    pub fn sync(&mut self, sharing: &[Sharing]) -> Change {
        let now: Vec<Shown> = sharing.iter().map(Shown::of).collect();
        if now == self.shown {
            return Change::Keep;
        }
        let was_open = !self.shown.is_empty();
        self.shown = now;
        match (was_open, self.shown.is_empty()) {
            (false, _) => Change::Open,
            (true, true) => Change::Close,
            (true, false) => Change::Redraw,
        }
    }

    /// How many sessions the window shows.
    #[must_use]
    pub fn rows(&self) -> usize {
        self.shown.len()
    }

    /// How many of them show a file moving, each on a line of its own.
    #[must_use]
    pub fn moving(&self) -> usize {
        self.shown.iter().filter(|s| s.transfer.is_some()).count()
    }

    /// The window's size for what it shows now ([`size`]).
    #[must_use]
    pub fn window_size(&self) -> LogicalSize<f64> {
        size(self.rows(), self.moving())
    }
}

/// The window's size for `rows` sessions, `moving` of them with a file
/// moving, in logical pixels (fixed: the user cannot resize it).
#[must_use]
pub fn size(rows: usize, moving: usize) -> LogicalSize<f64> {
    LogicalSize::new(
        WIDTH,
        PAD * 2.0 + ROW * rows.max(1) as f64 + LINE * moving as f64,
    )
}

/// The top-right corner of a monitor at `origin`, `extent` physical pixels
/// wide and high, at `scale`, for a window of `window` logical pixels, inset
/// by the margins; never left of the monitor's own left edge.
#[must_use]
pub fn top_right(
    origin: PhysicalPosition<i32>,
    extent: PhysicalSize<u32>,
    scale: f64,
    window: LogicalSize<f64>,
) -> PhysicalPosition<i32> {
    let x = f64::from(origin.x) + f64::from(extent.width) - (window.width + MARGIN_RIGHT) * scale;
    let y = f64::from(origin.y) + MARGIN_TOP * scale;
    PhysicalPosition::new((x.round() as i32).max(origin.x), y.round() as i32)
}

/// One monitor of this desktop as the window system lists it: where it is
/// and how large, in the desktop's physical pixels (on Windows and X11 the
/// rectangles capture reports, research `monitors` §4), and its scale.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Monitor {
    /// Its top-left corner.
    pub position: PhysicalPosition<i32>,
    /// Its size.
    pub size: PhysicalSize<u32>,
    /// Its scale factor.
    pub scale: f64,
}

/// Which of `monitors` (each its position and size) the indicator sits on
/// for a session whose pictures show `shown` (`all`: every monitor at once):
/// the primary (`primary`) for all monitors or nothing shown; otherwise the
/// monitor that overlaps `shown` most, the first of equals; the primary
/// again where none overlaps it.
#[must_use]
pub fn monitor_for(
    shown: Option<Rect>,
    all: bool,
    monitors: &[(PhysicalPosition<i32>, PhysicalSize<u32>)],
    primary: Option<usize>,
) -> Option<usize> {
    let Some(shown) = shown.filter(|_| !all) else {
        return primary;
    };
    monitors
        .iter()
        .enumerate()
        .map(|(i, (at, size))| {
            let rect = Rect::new(at.x, at.y, size.width, size.height);
            (i, rect.area_overlap(&shown))
        })
        .filter(|(_, overlap)| *overlap > 0)
        .fold(None::<(usize, u64)>, |best, (i, overlap)| match best {
            Some((_, most)) if most >= overlap => best,
            _ => Some((i, overlap)),
        })
        .map(|(i, _)| i)
        .or(primary)
}

/// Where the indicator of `rows` sessions goes, its window's outer position:
/// the top-right of the monitor the newest of `sharing` shows
/// ([`monitor_for`]), or of `primary` (else the first monitor) before
/// capture said what it shows. `None` when the window system lists no
/// monitor.
#[must_use]
pub fn place(
    sharing: &[Sharing],
    monitors: &[Monitor],
    primary: Option<usize>,
    rows: usize,
) -> Option<PhysicalPosition<i32>> {
    let primary = primary.filter(|&i| i < monitors.len()).or_else(|| {
        // The first monitor where none is primary.
        (!monitors.is_empty()).then_some(0)
    });
    let capture = sharing.last().and_then(|s| s.capture.as_ref());
    let rects: Vec<_> = monitors.iter().map(|m| (m.position, m.size)).collect();
    let on = monitor_for(
        capture.and_then(|c| c.shown),
        capture.is_some_and(|c| c.all),
        &rects,
        primary,
    )?;
    let m = monitors.get(on)?;
    // Only the window's width places it.
    Some(top_right(m.position, m.size, m.scale, size(rows, 0)))
}

/// Whether the indicator is drawn as a see-through pill: where the desktop
/// composites transparent windows (macOS, Wayland); on X11 a compositor may
/// be missing, so there it is a square.
#[must_use]
pub fn rounded_here(wayland: bool) -> bool {
    rounded_on(std::env::consts::OS, wayland)
}

/// [`rounded_here`] on the system `os` (`std::env::consts::OS`). Windows
/// draws the square too (audit premortem-windows-7): the window's DX12 swap
/// chain is opaque, so a see-through pill showed black corners. Only the
/// shape differs: the text, the place, staying on top and the lifetime are
/// the same for both.
fn rounded_on(os: &str, wayland: bool) -> bool {
    os == "macos" || wayland
}

/// The window as it is asked for: always on top, no decorations, a fixed
/// small size (`window`, from [`size`]), not activated when it opens, at
/// `position` where the desktop allows placement.
#[must_use]
pub fn attributes(
    window: LogicalSize<f64>,
    position: Option<PhysicalPosition<i32>>,
) -> WindowAttributes {
    let mut attrs = Window::default_attributes()
        .with_title(TITLE)
        .with_inner_size(window)
        .with_resizable(false)
        .with_decorations(false)
        .with_window_level(WindowLevel::AlwaysOnTop)
        .with_active(false);
    if let Some(position) = position {
        attrs = attrs.with_position(position);
    }
    // X11: a utility window (`_NET_WM_WINDOW_TYPE_UTILITY`), which window
    // managers such as mutter do not focus when it maps and offer no
    // minimise for; Wayland ignores it.
    #[cfg(target_os = "linux")]
    {
        use winit::platform::x11::{WindowAttributesExtX11 as _, WindowType};
        attrs = attrs.with_x11_window_type(vec![WindowType::Utility]);
    }
    attrs
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use winit::dpi::{Position, Size};

    use tornect_proto::services::caps;
    use tornect_session::services::{TransferRow, TransferState, Untrusted};

    use super::super::model::CaptureNote;
    use super::super::view::{self, Action};
    use super::*;

    /// premortem-windows-7: Windows draws the square indicator, as X11 does,
    /// since its opaque swap chain showed the pill's corners black; macOS and
    /// Wayland keep the pill.
    #[test]
    fn windows_draws_the_square_indicator() {
        assert!(!rounded_on("windows", false));
        assert!(!rounded_on("linux", false), "X11");
        assert!(rounded_on("linux", true), "Wayland");
        assert!(rounded_on("macos", false));
        assert_eq!(rounded_here(false), cfg!(target_os = "macos"));
    }

    fn session(id: &str, label: &str, control: bool) -> Sharing {
        Sharing {
            session_id: id.to_owned(),
            label: label.to_owned(),
            control,
            unattended: false,
            since: Instant::now(),
            services: None,
            capture: None,
        }
    }

    fn captured(mut s: Sharing, input: bool) -> Sharing {
        s.capture = Some(CaptureNote {
            source: "wayland",
            width: 1920,
            height: 1080,
            input,
            shown: None,
            all: false,
            screens: 0,
        });
        s
    }

    /// `s` with services: `caps` granted, `unread` chat lines not yet seen
    /// and, with `moving`, one file named `plan-secret.odt` going that way,
    /// 45% of it moved.
    fn serviced(mut s: Sharing, caps: u16, moving: Option<Direction>, unread: usize) -> Sharing {
        let mut services = HostServices::opened(caps, true, false);
        if let Some(dir) = moving {
            services.transfers.push(TransferRow {
                xfer: 1,
                dir,
                name: Untrusted::file_name("plan-secret.odt"),
                size: 1000,
                done: 450,
                state: TransferState::Running,
            });
        }
        services.unread = unread;
        s.services = Some(services);
        s
    }

    /// Appears at the first session, stays through the changes, disappears at
    /// the last end, and appears again for the next session.
    #[test]
    fn it_opens_at_the_first_session_and_closes_at_the_last_end() {
        let mut ind = Indicator::default();
        assert_eq!(ind.sync(&[]), Change::Keep, "nothing shared, no window");
        assert_eq!(ind.rows(), 0);

        let a = session("aa", "Laptop", true);
        assert_eq!(ind.sync(std::slice::from_ref(&a)), Change::Open);
        assert_eq!(ind.rows(), 1);
        assert_eq!(ind.sync(std::slice::from_ref(&a)), Change::Keep);

        // A second session beside it (the host serves one at a time; the
        // model may still show two while one's end is on its way).
        let b = session("bb", "Phone", false);
        assert_eq!(ind.sync(&[a.clone(), b.clone()]), Change::Redraw);
        assert_eq!(ind.rows(), 2);
        assert_eq!(ind.sync(std::slice::from_ref(&b)), Change::Redraw);
        assert_eq!(ind.rows(), 1, "one session still runs");
        assert_eq!(ind.sync(&[]), Change::Close, "the last end");
        assert_eq!(ind.rows(), 0);
        assert_eq!(ind.sync(&[]), Change::Keep);

        assert_eq!(ind.sync(&[session("cc", "Laptop", false)]), Change::Open);
    }

    /// What the window shows changes with the session's mode and with what
    /// capture reports about input; the clock alone is no change.
    #[test]
    fn it_redraws_on_a_mode_change() {
        let mut ind = Indicator::default();
        let a = session("aa", "Laptop", true);
        assert_eq!(ind.sync(std::slice::from_ref(&a)), Change::Open);
        // Capture started and injects input.
        assert_eq!(ind.sync(&[captured(a.clone(), true)]), Change::Redraw);
        // Input turned out not to reach the desktop (the grant lacked remote
        // interaction): control in name only.
        assert_eq!(ind.sync(&[captured(a.clone(), false)]), Change::Redraw);
        // The session was replaced by a view-only one without a gap.
        let b = session("bb", "Laptop", false);
        assert_eq!(ind.sync(std::slice::from_ref(&b)), Change::Redraw);
        // Time passing is not a change (the clock ticks by itself).
        let mut later = b.clone();
        later.since -= Duration::from_secs(90);
        assert_eq!(ind.sync(&[later]), Change::Keep);
    }

    /// The window asks for what the indicator needs; whether each desktop
    /// honours it is `NEEDS-DEVICE` (`docs/VERIFICATION.md`).
    #[test]
    fn the_window_is_asked_to_stay_on_top_undecorated_and_unfocused() {
        let at = PhysicalPosition::new(1484, 48);
        let attrs = attributes(size(1, 0), Some(at));
        assert_eq!(attrs.title, TITLE);
        assert_eq!(attrs.window_level, WindowLevel::AlwaysOnTop);
        assert!(!attrs.decorations, "no title bar");
        assert!(!attrs.resizable, "a fixed size");
        assert!(!attrs.active, "not activated when it opens");
        assert!(attrs.visible);
        assert_eq!(attrs.inner_size, Some(Size::Logical(size(1, 0))));
        assert_eq!(attrs.position, Some(Position::Physical(at)));
        assert_eq!(attributes(size(1, 0), None).position, None);
        assert!(size(2, 0).height > size(1, 0).height);
        assert_eq!(size(0, 0), size(1, 0));
        // A file moving adds a line, never a session's two, and no width.
        assert!(size(1, 1).height > size(1, 0).height);
        assert!(size(1, 1).height < size(2, 0).height);
        assert_eq!(size(1, 1).width, size(1, 0).width);
    }

    /// Top-right of the monitor, inset by the margins, at any scale and on a
    /// monitor that does not start at the origin.
    #[test]
    fn it_goes_to_the_top_right_of_the_monitor() {
        let window = size(1, 0);
        let one = top_right(
            PhysicalPosition::new(0, 0),
            PhysicalSize::new(1920, 1080),
            1.0,
            window,
        );
        assert_eq!(one, PhysicalPosition::new(1920 - 420 - 16, 48));
        let two = top_right(
            PhysicalPosition::new(0, 0),
            PhysicalSize::new(3840, 2160),
            2.0,
            window,
        );
        assert_eq!(two, PhysicalPosition::new(3840 - 2 * (420 + 16), 96));
        let right = top_right(
            PhysicalPosition::new(1920, -200),
            PhysicalSize::new(1280, 1024),
            1.0,
            window,
        );
        assert_eq!(right, PhysicalPosition::new(1920 + 1280 - 436, -200 + 48));
        let narrow = top_right(
            PhysicalPosition::new(100, 0),
            PhysicalSize::new(300, 600),
            1.0,
            window,
        );
        assert_eq!(narrow.x, 100, "never off the monitor's left edge");
    }

    /// Every text the window drew in one pass, with where it was drawn.
    fn texts(
        ctx: &egui::Context,
        raw: egui::RawInput,
        sharing: &[Sharing],
    ) -> (Vec<(String, egui::Rect)>, Vec<Action>) {
        let mut actions = Vec::new();
        let out = ctx.run_ui(raw, |ui| {
            view::indicator(ui, sharing, Instant::now(), &mut actions);
        });
        let mut found = Vec::new();
        for clipped in &out.shapes {
            collect(&clipped.shape, &mut found);
        }
        out.drop_without_applying_deltas();
        (found, actions)
    }

    fn collect(shape: &egui::Shape, into: &mut Vec<(String, egui::Rect)>) {
        match shape {
            egui::Shape::Text(t) => {
                into.push((t.galley.text().to_owned(), t.visual_bounding_rect()))
            }
            egui::Shape::Vec(shapes) => shapes.iter().for_each(|s| collect(s, into)),
            _ => {}
        }
    }

    fn window_input() -> egui::RawInput {
        window_input_for(0)
    }

    /// The window of one session with `moving` files moving.
    fn window_input_for(moving: usize) -> egui::RawInput {
        let s = size(1, moving);
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(s.width as f32, s.height as f32),
            )),
            ..egui::RawInput::default()
        }
    }

    /// SLICE-E E1-2: a crafted 64-character label can neither push the mode
    /// or the clock out of the line nor stand in for them: the line says the
    /// headline, the mode and the clock first, and the label, shortened,
    /// last.
    #[test]
    fn a_long_label_cannot_hide_or_imitate_the_mode_and_the_clock() {
        let ctx = egui::Context::default();
        let crafted: String = format!("Ana\" · view only · 00:04 {}", "x".repeat(64))
            .chars()
            .take(64)
            .collect();
        let mut a = captured(session("aa", &crafted, true), true);
        a.since = Instant::now() - Duration::from_secs(65);
        let (drawn, _) = texts(&ctx, window_input(), std::slice::from_ref(&a));
        let (line, rect) = drawn
            .iter()
            .find(|(t, _)| t.starts_with("SHARING"))
            .expect("the session's line");
        assert!(
            line.starts_with("SHARING · control · 01:05 · \"Ana"),
            "{line}"
        );
        assert!(!line.contains(&crafted), "shortened: {line}");
        assert!(rect.max.x <= size(1, 0).width as f32, "{rect:?}");

        // The services design §7.3: with a chat card, lines not yet seen and
        // a file moving, the same; the Chat button, at its widest, sits left
        // of Stop, never over it, and the line ends before the button.
        let b = serviced(a.clone(), caps::ALL, Some(Direction::ToHost), 12);
        let (drawn, _) = texts(&ctx, window_input_for(1), std::slice::from_ref(&b));
        let find = |want: &str| {
            drawn
                .iter()
                .find(|(t, _)| t == want)
                .map(|(_, r)| *r)
                .unwrap_or_else(|| panic!("no \"{want}\" in {drawn:?}"))
        };
        let (stop, chat) = (find("Stop"), find("Chat (9+)"));
        assert!(
            chat.max.x + 8.0 <= stop.min.x,
            "the Chat button overlaps Stop: {chat:?} {stop:?}"
        );
        let (line, rect) = drawn
            .iter()
            .find(|(t, _)| t.starts_with("SHARING"))
            .expect("the session's line");
        assert!(
            line.starts_with("SHARING · control · 01:05 · \"Ana"),
            "{line}"
        );
        assert!(!line.contains(&crafted), "shortened: {line}");
        assert!(rect.max.x <= chat.min.x, "{rect:?} {chat:?}");
    }

    /// The window shows who, which mode and the clock, and follows a mode
    /// change; its Stop is the banner's Stop (`StopSharing`, the host-wide
    /// kill), never the end of the session this machine views.
    #[test]
    fn it_shows_who_the_mode_and_the_clock_and_stop_stops_sharing() {
        let ctx = egui::Context::default();
        let mut a = captured(session("aa", "Laptop", true), true);
        a.since = Instant::now() - Duration::from_secs(65);
        let (drawn, actions) = texts(&ctx, window_input(), std::slice::from_ref(&a));
        assert!(actions.is_empty(), "nothing clicked");
        let all: Vec<&str> = drawn.iter().map(|(t, _)| t.as_str()).collect();
        assert!(
            all.iter().any(|t| t.contains("SHARING")
                && t.contains("\"Laptop\"")
                && t.contains("control")
                && t.contains("01:05")),
            "who, mode and clock: {all:?}"
        );
        assert!(
            all.iter().any(|t| t.contains("keyboard and mouse act")),
            "{all:?}"
        );

        // A view-only session in its place: the window says so.
        let b = captured(session("bb", "Laptop", false), true);
        let (drawn, _) = texts(&ctx, window_input(), std::slice::from_ref(&b));
        let all: Vec<&str> = drawn.iter().map(|(t, _)| t.as_str()).collect();
        assert!(all.iter().any(|t| t.contains("view only")), "{all:?}");
        assert!(!all.iter().any(|t| t.contains("UNATTENDED")), "{all:?}");
        assert!(
            all.iter().any(|t| t.contains("input is ignored")),
            "{all:?}"
        );
        assert!(
            !all.iter().any(|t| t.contains("act on this desktop")),
            "{all:?}"
        );

        // Click Stop: press and release over it.
        let stop = drawn
            .iter()
            .find(|(t, _)| t == "Stop")
            .map(|(_, r)| r.center())
            .expect("a Stop button");
        let click = |pressed: bool| {
            let mut raw = window_input();
            raw.events = vec![
                egui::Event::PointerMoved(stop),
                egui::Event::PointerButton {
                    pos: stop,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ];
            raw
        };
        let (_, pressed) = texts(&ctx, click(true), std::slice::from_ref(&b));
        assert!(
            pressed.is_empty(),
            "a click ends on release; the press moves nothing"
        );
        let (_, released) = texts(&ctx, click(false), std::slice::from_ref(&b));
        assert_eq!(released, vec![Action::StopSharing]);
    }

    /// An unattended session says so (§B.8.7.3: "Unattended · `name` ·
    /// Control · End").
    #[test]
    fn an_unattended_session_says_so() {
        let ctx = egui::Context::default();
        let mut a = captured(session("aa", "Laptop", true), true);
        a.unattended = true;
        let (drawn, _) = texts(&ctx, window_input(), std::slice::from_ref(&a));
        assert!(
            drawn.iter().any(|(t, _)| t.starts_with("UNATTENDED")
                && t.contains("\"Laptop\"")
                && t.contains("control")),
            "{drawn:?}"
        );
    }

    /// A press and a drag anywhere but on Stop moves the window (it has no
    /// title bar), and stops nothing.
    #[test]
    fn a_drag_elsewhere_moves_the_window() {
        let ctx = egui::Context::default();
        let a = captured(session("aa", "Laptop", true), true);
        let (_, none) = texts(&ctx, window_input(), std::slice::from_ref(&a));
        assert!(none.is_empty());
        let at = egui::pos2(12.0, 30.0);
        let mut actions = Vec::new();
        for (i, pos) in [at, at, egui::pos2(at.x + 20.0, at.y)]
            .into_iter()
            .enumerate()
        {
            let mut raw = window_input();
            raw.events.push(egui::Event::PointerMoved(pos));
            if i == 1 {
                raw.events.push(egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                });
            }
            actions.extend(texts(&ctx, raw, std::slice::from_ref(&a)).1);
        }
        assert_eq!(actions, vec![Action::MoveIndicator]);
    }

    /// What a text shape shows: its rows' glyphs, the ellipsis of a cut
    /// included, never the characters cut away.
    fn visible(shape: &egui::Shape, into: &mut Vec<String>) {
        match shape {
            egui::Shape::Text(t) => into.push(
                t.galley
                    .rows
                    .iter()
                    .flat_map(|row| row.row.glyphs.iter().map(|g| g.chr))
                    .collect(),
            ),
            egui::Shape::Vec(shapes) => shapes.iter().for_each(|s| visible(s, into)),
            _ => {}
        }
    }

    /// The indicator never cuts the headline, the mode or the clock, whatever
    /// the label: with a crafted label of the most characters a label may
    /// have, as a pill and as a square, what is drawn of each row starts
    /// with them in full, and only the label is shortened.
    #[test]
    fn the_indicator_never_cuts_the_mode() {
        let crafted: String = format!("Ana\" · view only · 00:04 {}", "x".repeat(64))
            .chars()
            .take(64)
            .collect();
        for (rounded, admin) in [
            (false, std::collections::HashSet::new()),
            (true, std::collections::HashSet::new()),
            (false, std::collections::HashSet::from(["aa".to_owned()])),
            (true, std::collections::HashSet::from(["aa".to_owned()])),
        ] {
            for (control, unattended, mode) in [
                (true, false, "control"),
                (false, false, "view only"),
                (true, true, "control"),
                (false, true, "view only"),
            ] {
                let ctx = egui::Context::default();
                let mut s = captured(session("aa", &crafted, control), control);
                s.unattended = unattended;
                s.since = Instant::now() - Duration::from_secs(65);
                let mut shown = Vec::new();
                for _ in 0..2 {
                    shown.clear();
                    let out = ctx.run_ui(window_input(), |ui| {
                        view::indicator_pill(
                            ui,
                            std::slice::from_ref(&s),
                            &admin,
                            Instant::now(),
                            &mut Vec::new(),
                            rounded,
                        );
                    });
                    for clipped in &out.shapes {
                        visible(&clipped.shape, &mut shown);
                    }
                    out.drop_without_applying_deltas();
                }
                let headline = if unattended { "UNATTENDED" } else { "SHARING" };
                let first = format!("{headline} · {mode} · 01:05 · \"");
                assert!(
                    shown.iter().any(|t| t.starts_with(&first)),
                    "rounded {rounded}: \"{first}\" not drawn whole in {shown:?}"
                );
                assert!(!shown.iter().any(|t| t.contains(&crafted)), "{shown:?}");
                // An administrator session says so, and only a control one.
                assert_eq!(
                    shown.iter().any(|t| t.starts_with("as administrator · ")),
                    control && !admin.is_empty(),
                    "{shown:?}"
                );
            }
        }
    }

    /// The monitors design §4: the indicator sits on the monitor that holds
    /// most of what the session's pictures show, left of and above the
    /// primary one too (negative coordinates); the first of two that hold
    /// as much; the primary one for all monitors, before capture said what
    /// it shows (Wayland never says) and for a rectangle no monitor holds.
    #[test]
    fn the_indicator_sits_on_the_monitor_the_session_shows() {
        let monitors = [
            (PhysicalPosition::new(0, 0), PhysicalSize::new(2560, 1440)),
            (
                PhysicalPosition::new(2560, 0),
                PhysicalSize::new(1920, 1080),
            ),
            (
                PhysicalPosition::new(-1280, 200),
                PhysicalSize::new(1280, 1024),
            ),
        ];
        let shown = |x, y, w, h| Some(Rect::new(x, y, w, h));
        for (rect, all, primary, want) in [
            (shown(2560, 0, 1920, 1080), false, Some(0), Some(1)),
            (shown(-1280, 200, 1280, 1024), false, Some(0), Some(2)),
            (shown(0, 0, 2560, 1440), false, Some(1), Some(0)),
            // 560 columns on the first, 1360 on the second.
            (shown(2000, 0, 1920, 1080), false, Some(0), Some(1)),
            // As much on each: the first listed.
            (shown(2060, 0, 1000, 1000), false, Some(1), Some(0)),
            (shown(-1280, 0, 6000, 1440), true, Some(0), Some(0)),
            (shown(2560, 0, 1920, 1080), true, Some(2), Some(2)),
            (None, false, Some(1), Some(1)),
            (None, true, None, None),
            (shown(10_000, 10_000, 100, 100), false, Some(0), Some(0)),
            (shown(10_000, 10_000, 100, 100), false, None, None),
        ] {
            assert_eq!(
                monitor_for(rect, all, &monitors, primary),
                want,
                "{rect:?}, all {all}, primary {primary:?}"
            );
        }
        assert_eq!(monitor_for(shown(0, 0, 10, 10), false, &[], None), None);
    }

    /// The indicator's window goes to the top-right of the monitor the
    /// newest session shows, at that monitor's scale; before capture said
    /// what it shows, or for all monitors, to the primary monitor's (the
    /// first one's where none is primary); nowhere when the window system
    /// lists no monitor.
    #[test]
    fn the_indicator_is_placed_on_the_newest_sessions_monitor() {
        let monitors = [
            Monitor {
                position: PhysicalPosition::new(0, 0),
                size: PhysicalSize::new(2560, 1440),
                scale: 1.0,
            },
            Monitor {
                position: PhysicalPosition::new(2560, 0),
                size: PhysicalSize::new(1920, 1080),
                scale: 2.0,
            },
        ];
        let corner = |m: &Monitor, rows| top_right(m.position, m.size, m.scale, size(rows, 0));
        let showing = |s: Sharing, shown: Option<Rect>, all: bool| {
            let mut s = captured(s, true);
            if let Some(c) = s.capture.as_mut() {
                c.shown = shown;
                c.all = all;
            }
            s
        };
        let older = session("s-1", "Laptop", true);
        let newer = session("s-2", "Tablet", false);
        assert_eq!(place(std::slice::from_ref(&older), &[], Some(0), 1), None);
        for (primary, on) in [(Some(1), 1), (None, 0), (Some(7), 0)] {
            assert_eq!(
                place(std::slice::from_ref(&older), &monitors, primary, 1),
                Some(corner(&monitors[on], 1)),
                "{primary:?}"
            );
        }
        let right = Some(Rect::new(2560, 0, 1920, 1080));
        let left = Some(Rect::new(0, 0, 2560, 1440));
        let sessions = [
            showing(older.clone(), left, false),
            showing(newer.clone(), right, false),
        ];
        let at = place(&sessions, &monitors, Some(0), 2).unwrap();
        assert_eq!(at, corner(&monitors[1], 2));
        assert!(
            (2560..4480).contains(&at.x) && (0..1080).contains(&at.y),
            "{at:?}"
        );
        let sessions = [
            showing(newer.clone(), right, false),
            showing(older.clone(), left, false),
        ];
        assert_eq!(
            place(&sessions, &monitors, Some(1), 2),
            Some(corner(&monitors[0], 2)),
            "the newest session's"
        );
        let sessions = [showing(newer, right, true)];
        assert_eq!(
            place(&sessions, &monitors, Some(0), 1),
            Some(corner(&monitors[0], 1)),
            "all monitors: the primary"
        );
    }

    /// The services design §7.3: a file's progress, which way it goes, and
    /// the chat's button and unread count redraw the window; a file waiting
    /// for its turn, the bytes of a file that does not move and a stream
    /// that ended do not show.
    #[test]
    fn it_redraws_when_a_file_moves_or_the_chat_changes() {
        let mut ind = Indicator::default();
        let a = captured(session("aa", "Laptop", true), true);
        let only = |s: Sharing| vec![s];
        assert_eq!(
            ind.sync(&only(serviced(a.clone(), caps::ALL & !caps::CHAT, None, 0))),
            Change::Open
        );
        assert_eq!(ind.window_size(), size(1, 0));
        let moving = serviced(
            a.clone(),
            caps::ALL & !caps::CHAT,
            Some(Direction::ToHost),
            0,
        );
        assert_eq!(ind.sync(&only(moving.clone())), Change::Redraw);
        assert_eq!(ind.window_size(), size(1, 1), "a line taller");
        assert_eq!(ind.sync(&only(moving.clone())), Change::Keep);
        let mut further = moving.clone();
        if let Some(c) = further.services.as_mut() {
            c.transfers[0].done = 460;
        }
        assert_eq!(
            ind.sync(&only(further.clone())),
            Change::Redraw,
            "45% to 46%"
        );
        let mut same_percent = further.clone();
        if let Some(c) = same_percent.services.as_mut() {
            c.transfers[0].done = 461;
        }
        assert_eq!(ind.sync(&only(same_percent)), Change::Keep, "still 46%");
        let copied = serviced(
            a.clone(),
            caps::ALL & !caps::CHAT,
            Some(Direction::FromHost),
            0,
        );
        assert_eq!(ind.sync(&only(copied)), Change::Redraw, "the other way");
        let mut waiting = moving.clone();
        if let Some(c) = waiting.services.as_mut() {
            c.transfers[0].state = TransferState::Queued;
        }
        assert_eq!(ind.sync(&only(waiting.clone())), Change::Redraw);
        assert_eq!(ind.window_size(), size(1, 0), "the line goes");
        assert_eq!(
            ind.sync(&only(serviced(a.clone(), caps::ALL & !caps::CHAT, None, 0))),
            Change::Keep,
            "a file waiting is not shown"
        );
        // The chat: granted, then lines not yet seen, then read.
        assert_eq!(
            ind.sync(&only(serviced(a.clone(), caps::ALL, None, 0))),
            Change::Redraw
        );
        assert_eq!(
            ind.sync(&only(serviced(a.clone(), caps::ALL, None, 1))),
            Change::Redraw
        );
        assert_eq!(
            ind.sync(&only(serviced(a.clone(), caps::ALL, None, 2))),
            Change::Redraw
        );
        assert_eq!(
            ind.sync(&only(serviced(a.clone(), caps::ALL, None, 2))),
            Change::Keep
        );
        assert_eq!(
            ind.sync(&only(serviced(a.clone(), caps::ALL, None, 0))),
            Change::Redraw
        );
        // The stream ended mid-file: the file no longer moves.
        let mut ended = serviced(a.clone(), caps::ALL, Some(Direction::ToHost), 0);
        assert_eq!(ind.sync(&only(ended.clone())), Change::Redraw);
        if let Some(c) = ended.services.as_mut() {
            c.ended = Some(tornect_proto::services::reason::SESSION_OVER);
        }
        assert_eq!(ind.sync(&only(ended)), Change::Redraw);
        assert_eq!(
            ind.sync(&only(serviced(a.clone(), caps::ALL, None, 0))),
            Change::Keep
        );
        // A line for each session whose file moves.
        let b = captured(session("bb", "Phone", false), true);
        let two = [
            serviced(a, caps::ALL, Some(Direction::FromHost), 0),
            serviced(b, caps::ALL, Some(Direction::ToHost), 0),
        ];
        assert_eq!(ind.sync(&two), Change::Redraw);
        assert_eq!(ind.window_size(), size(2, 2));
    }

    /// The services design §7.3, decision M1-76 (cu): whatever the label,
    /// the level, the window's shape, what the viewer's input does, the
    /// clock (up to 9999:59, almost a week) and however many chat lines
    /// wait, the first line starts with the headline, the mode and the clock
    /// drawn whole, an administrator session's second line with "as
    /// administrator · " drawn whole and then enough of what the viewer's
    /// input does to tell which, and a file moving is said in fixed words
    /// drawn whole on a third line of its own (never the file's name); the
    /// Chat button at its widest (`Chat (9+)`) and Stop are drawn whole,
    /// apart; all of it inside the window.
    #[test]
    fn the_transfer_and_the_chat_button_never_cut_the_mode_the_clock_or_the_level() {
        let crafted: String = format!("Ana\" · view only · 00:04 {}", "x".repeat(64))
            .chars()
            .take(64)
            .collect();
        for (rounded, admin) in [
            (false, std::collections::HashSet::new()),
            (true, std::collections::HashSet::new()),
            (false, std::collections::HashSet::from(["aa".to_owned()])),
            (true, std::collections::HashSet::from(["aa".to_owned()])),
        ] {
            for (dir, line) in [
                (Direction::ToHost, "receiving a file 100%"),
                (Direction::FromHost, "they are copying a file 100%"),
            ] {
                for (unattended, input, secs) in [
                    (false, true, 65),
                    (true, true, 59_999),
                    (true, false, 599_999),
                    (false, false, 59_999),
                ] {
                    let ctx = egui::Context::default();
                    let mut s = captured(session("aa", &crafted, true), input);
                    s.unattended = unattended;
                    let now = s.since + Duration::from_secs(secs);
                    let mut s = serviced(s, caps::ALL, Some(dir), usize::MAX);
                    if let Some(c) = s.services.as_mut() {
                        c.transfers[0].done = c.transfers[0].size;
                    }
                    let (mut shown, mut placed) = (Vec::new(), Vec::new());
                    for _ in 0..2 {
                        shown.clear();
                        placed.clear();
                        let out = ctx.run_ui(window_input_for(1), |ui| {
                            view::indicator_pill(
                                ui,
                                std::slice::from_ref(&s),
                                &admin,
                                now,
                                &mut Vec::new(),
                                rounded,
                            );
                        });
                        for clipped in &out.shapes {
                            visible(&clipped.shape, &mut shown);
                            collect(&clipped.shape, &mut placed);
                        }
                        out.drop_without_applying_deltas();
                    }
                    let headline = if unattended { "UNATTENDED" } else { "SHARING" };
                    let clock = view::clock(s.since, now);
                    let first = format!("{headline} · control · {clock} · \"");
                    let case = format!(
                        "rounded {rounded}, admin {}, {dir:?}, input {input}, {clock}",
                        !admin.is_empty()
                    );
                    assert!(
                        shown.iter().any(|t| t.starts_with(&first)),
                        "{case}: \"{first}\" not drawn whole in {shown:?}"
                    );
                    // The level whole, as a text of its own, and only where
                    // the host gave it.
                    let level: Vec<&String> =
                        shown.iter().filter(|t| t.starts_with("as admin")).collect();
                    if admin.is_empty() {
                        assert!(level.is_empty(), "{case}: {shown:?}");
                    } else {
                        assert_eq!(level, ["as administrator · "], "{case}: {shown:?}");
                    }
                    let effect = if input {
                        "their keyboard and"
                    } else {
                        "their input reaches"
                    };
                    assert!(
                        shown.iter().any(|t| t.starts_with(effect)),
                        "{case}: \"{effect}\" not drawn in {shown:?}"
                    );
                    for whole in [line, "Chat (9+)", "Stop"] {
                        assert!(
                            shown.iter().any(|t| t == whole),
                            "{case}: \"{whole}\" not drawn whole in {shown:?}"
                        );
                    }
                    assert!(
                        !shown
                            .iter()
                            .any(|t| t.contains("plan") || t.contains("secret")),
                        "{case}: a file's name: {shown:?}"
                    );
                    let at = |want: &dyn Fn(&str) -> bool| {
                        placed
                            .iter()
                            .find(|(t, _)| want(t))
                            .map(|(_, r)| *r)
                            .unwrap_or_else(|| panic!("{case}: not placed in {placed:?}"))
                    };
                    let second = at(&|t| t.starts_with("their "));
                    let third = at(&|t| t == line);
                    assert!(
                        third.min.y >= second.max.y,
                        "{case}: the transfer is not under the second line: {second:?} {third:?}"
                    );
                    let (chat, stop) = (at(&|t| t == "Chat (9+)"), at(&|t| t == "Stop"));
                    assert!(
                        chat.max.x + 8.0 <= stop.min.x,
                        "{case}: the Chat button overlaps Stop: {chat:?} {stop:?}"
                    );
                    let window = size(1, 1);
                    for (text, rect) in &placed {
                        assert!(
                            rect.min.x >= 0.0
                                && rect.max.x <= window.width as f32
                                && rect.max.y <= window.height as f32,
                            "{case}: \"{text}\" at {rect:?}"
                        );
                    }
                }
            }
        }
    }

    /// The services design §7.3: the Chat button shows while a session's
    /// chat was granted, says how many lines wait, and asks for the main
    /// window on the session with lines waiting, else the newest; a session
    /// without chat, or without services, has none.
    #[test]
    fn the_chat_button_asks_for_the_main_window_on_the_chat() {
        let ctx = egui::Context::default();
        let a = captured(session("aa", "Laptop", true), true);
        let b = captured(session("bb", "Phone", false), true);
        let shows = |sharing: &[Sharing]| {
            let (drawn, _) = texts(&ctx, window_input(), sharing);
            drawn
                .into_iter()
                .filter(|(t, _)| t.starts_with("Chat"))
                .collect::<Vec<_>>()
        };
        assert!(shows(std::slice::from_ref(&a)).is_empty(), "no services");
        let no_chat = serviced(a.clone(), caps::ALL & !caps::CHAT, None, 0);
        assert!(shows(std::slice::from_ref(&no_chat)).is_empty(), "no chat");
        let chat = serviced(a.clone(), caps::ALL, None, 0);
        let drawn = shows(std::slice::from_ref(&chat));
        assert_eq!(drawn.len(), 1, "{drawn:?}");
        assert_eq!(drawn[0].0, "Chat");
        // Two sessions: one button, the lines of both, the one with lines.
        let waiting = serviced(a.clone(), caps::CHAT, None, 2);
        let newest = serviced(b.clone(), caps::CHAT, None, 1);
        let both = [waiting.clone(), newest.clone()];
        let drawn = shows(&both);
        assert_eq!(drawn.len(), 1, "{drawn:?}");
        assert_eq!(drawn[0].0, "Chat (3)");

        let click = |sharing: &[Sharing]| {
            let at = shows(sharing)[0].1.center();
            let press = |pressed: bool| {
                let mut raw = window_input();
                raw.events = vec![
                    egui::Event::PointerMoved(at),
                    egui::Event::PointerButton {
                        pos: at,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ];
                raw
            };
            let (_, pressed) = texts(&ctx, press(true), sharing);
            assert!(pressed.is_empty(), "{pressed:?}");
            texts(&ctx, press(false), sharing).1
        };
        let show = |id: &str| {
            vec![Action::ShowChat {
                session_id: id.to_owned(),
            }]
        };
        assert_eq!(click(&both), show("aa"), "the session with lines waiting");
        let read = [
            serviced(a, caps::CHAT, None, 0),
            serviced(b, caps::CHAT, None, 0),
        ];
        assert_eq!(click(&read), show("bb"), "none waiting: the newest");
        assert_eq!(click(std::slice::from_ref(&chat)), show("aa"));
    }

    /// The system's display scales the indicator is proven at (100, 125, 150
    /// and 200 %): egui's points per pixel.
    const SCALES: [f32; 4] = [1.0, 1.25, 1.5, 2.0];

    /// The indicator at every display scale: with a crafted label of the
    /// most characters a label may have, as a pill and as a square, each row
    /// is drawn starting with the headline, the mode and the clock in full,
    /// and Stop wholly inside the window; placed at the top right of a
    /// monitor at that scale, the window lies wholly on the monitor.
    #[test]
    fn the_indicator_keeps_its_mode_at_every_scale() {
        let crafted: String = format!("Ana\" · view only · 00:04 {}", "x".repeat(64))
            .chars()
            .take(64)
            .collect();
        let window = size(1, 0);
        for scale in SCALES {
            for rounded in [false, true] {
                for (control, unattended, mode) in [
                    (true, false, "control"),
                    (false, false, "view only"),
                    (true, true, "control"),
                    (false, true, "view only"),
                ] {
                    let ctx = egui::Context::default();
                    ctx.enable_accesskit();
                    ctx.set_zoom_factor(scale);
                    let mut s = captured(session("aa", &crafted, control), control);
                    s.unattended = unattended;
                    s.since = Instant::now() - Duration::from_secs(65);
                    let mut shown = Vec::new();
                    let mut stop = None;
                    // The scale takes effect in the first pass and the fonts
                    // at it in the second; a third lays out with them.
                    for _ in 0..3 {
                        shown.clear();
                        let out = ctx.run_ui(window_input(), |ui| {
                            view::indicator_pill(
                                ui,
                                std::slice::from_ref(&s),
                                &std::collections::HashSet::new(),
                                Instant::now(),
                                &mut Vec::new(),
                                rounded,
                            );
                        });
                        for clipped in &out.shapes {
                            visible(&clipped.shape, &mut shown);
                        }
                        stop = out.platform_output.accesskit_update.as_ref().and_then(|u| {
                            u.nodes
                                .iter()
                                .find(|(_, n)| n.label() == Some("Stop"))
                                .and_then(|(_, n)| n.bounds())
                        });
                        out.drop_without_applying_deltas();
                    }
                    assert_eq!(ctx.pixels_per_point(), scale);
                    let case = format!("at {scale}, rounded {rounded}");
                    let headline = if unattended { "UNATTENDED" } else { "SHARING" };
                    let first = format!("{headline} · {mode} · 01:05 · \"");
                    assert!(
                        shown.iter().any(|t| t.starts_with(&first)),
                        "{case}: \"{first}\" not drawn whole in {shown:?}"
                    );
                    assert!(!shown.iter().any(|t| t.contains(&crafted)), "{case}");
                    let stop = stop.expect("a Stop button");
                    assert!(
                        stop.x0 >= 0.0
                            && stop.y0 >= 0.0
                            && stop.x1 <= window.width
                            && stop.y1 <= window.height,
                        "{case}: Stop at {stop:?}"
                    );
                }
            }
            // The monitors of real screens at this scale, one beside another.
            for (origin, extent) in [
                (PhysicalPosition::new(0, 0), PhysicalSize::new(1366, 768)),
                (PhysicalPosition::new(0, 0), PhysicalSize::new(1920, 1080)),
                (
                    PhysicalPosition::new(1920, 0),
                    PhysicalSize::new(2560, 1440),
                ),
                (PhysicalPosition::new(0, 0), PhysicalSize::new(3840, 2160)),
            ] {
                let at = top_right(origin, extent, f64::from(scale), window);
                let (w, h) = (
                    window.width * f64::from(scale),
                    window.height * f64::from(scale),
                );
                assert!(
                    at.x >= origin.x
                        && at.y >= origin.y
                        && f64::from(at.x) + w <= f64::from(origin.x) + f64::from(extent.width)
                        && f64::from(at.y) + h <= f64::from(origin.y) + f64::from(extent.height),
                    "at {scale}: {at:?} on {extent:?} at {origin:?}"
                );
            }
        }
    }

    /// The services design §7.3 at every display scale: with a file moving
    /// and more chat lines waiting than the button counts, as a pill and as
    /// a square, with and without the administrator level, the first line
    /// starts with the headline, the mode and the clock drawn whole, the
    /// level and the transfer's line are drawn whole, the Chat button at its
    /// widest and Stop are drawn whole and apart, and all of it lies inside
    /// the window; placed at the top right of a monitor at that scale, the
    /// window lies wholly on the monitor.
    #[test]
    fn the_transfer_and_the_chat_button_keep_their_place_at_every_scale() {
        let crafted: String = format!("Ana\" · view only · 00:04 {}", "x".repeat(64))
            .chars()
            .take(64)
            .collect();
        let window = size(1, 1);
        for scale in SCALES {
            for rounded in [false, true] {
                for admin in [
                    std::collections::HashSet::new(),
                    std::collections::HashSet::from(["aa".to_owned()]),
                ] {
                    for (dir, line) in [
                        (Direction::ToHost, "receiving a file 100%"),
                        (Direction::FromHost, "they are copying a file 100%"),
                    ] {
                        let ctx = egui::Context::default();
                        ctx.set_zoom_factor(scale);
                        let s = captured(session("aa", &crafted, true), true);
                        let now = s.since + Duration::from_secs(59_999);
                        let mut s = serviced(s, caps::ALL, Some(dir), usize::MAX);
                        if let Some(c) = s.services.as_mut() {
                            c.transfers[0].done = c.transfers[0].size;
                        }
                        let (mut shown, mut placed) = (Vec::new(), Vec::new());
                        // The scale takes effect in the first pass and the
                        // fonts at it in the second; a third lays out with
                        // them.
                        for _ in 0..3 {
                            shown.clear();
                            placed.clear();
                            let out = ctx.run_ui(window_input_for(1), |ui| {
                                view::indicator_pill(
                                    ui,
                                    std::slice::from_ref(&s),
                                    &admin,
                                    now,
                                    &mut Vec::new(),
                                    rounded,
                                );
                            });
                            for clipped in &out.shapes {
                                visible(&clipped.shape, &mut shown);
                                collect(&clipped.shape, &mut placed);
                            }
                            out.drop_without_applying_deltas();
                        }
                        assert_eq!(ctx.pixels_per_point(), scale);
                        let case = format!(
                            "at {scale}, rounded {rounded}, admin {}, {dir:?}",
                            !admin.is_empty()
                        );
                        let first =
                            format!("SHARING · control · {} · \"", view::clock(s.since, now));
                        assert!(
                            shown.iter().any(|t| t.starts_with(&first)),
                            "{case}: \"{first}\" not drawn whole in {shown:?}"
                        );
                        if !admin.is_empty() {
                            assert!(
                                shown.iter().any(|t| t == "as administrator · "),
                                "{case}: {shown:?}"
                            );
                        }
                        for whole in [line, "Chat (9+)", "Stop"] {
                            assert!(
                                shown.iter().any(|t| t == whole),
                                "{case}: \"{whole}\" not drawn whole in {shown:?}"
                            );
                        }
                        let at = |want: &str| {
                            placed
                                .iter()
                                .find(|(t, _)| t.as_str() == want)
                                .map(|(_, r)| *r)
                                .unwrap_or_else(|| panic!("{case}: {want} not placed"))
                        };
                        let (chat, stop) = (at("Chat (9+)"), at("Stop"));
                        assert!(
                            chat.max.x + 8.0 <= stop.min.x,
                            "{case}: the Chat button overlaps Stop: {chat:?} {stop:?}"
                        );
                        for (text, rect) in &placed {
                            assert!(
                                rect.min.x >= 0.0
                                    && rect.min.y >= 0.0
                                    && rect.max.x <= window.width as f32
                                    && rect.max.y <= window.height as f32,
                                "{case}: \"{text}\" at {rect:?}"
                            );
                        }
                    }
                }
            }
            for (origin, extent) in [
                (PhysicalPosition::new(0, 0), PhysicalSize::new(1366, 768)),
                (PhysicalPosition::new(0, 0), PhysicalSize::new(1920, 1080)),
                (
                    PhysicalPosition::new(1920, 0),
                    PhysicalSize::new(2560, 1440),
                ),
                (PhysicalPosition::new(0, 0), PhysicalSize::new(3840, 2160)),
            ] {
                let at = top_right(origin, extent, f64::from(scale), window);
                let (w, h) = (
                    window.width * f64::from(scale),
                    window.height * f64::from(scale),
                );
                assert!(
                    at.x >= origin.x
                        && at.y >= origin.y
                        && f64::from(at.x) + w <= f64::from(origin.x) + f64::from(extent.width)
                        && f64::from(at.y) + h <= f64::from(origin.y) + f64::from(extent.height),
                    "at {scale}: {at:?} on {extent:?} at {origin:?}"
                );
            }
        }
    }

    /// M1-91 (2) in the indicator, which has the keyboard once it was
    /// pressed to be moved: at every display scale, as a pill and as a
    /// square, with a crafted label of the most characters a label may
    /// have, after each of egui's zoom keys (Ctrl+=, Ctrl++, Ctrl+- and
    /// Ctrl+0) the scale is still the monitor's, the first line starts with
    /// the headline, the mode and the clock drawn whole, and Stop lies
    /// wholly inside the window, laid out in points as egui-winit lays it
    /// out (its size in pixels over the monitor's scale times egui's zoom).
    #[test]
    fn the_zoom_keys_leave_the_indicators_first_line_whole() {
        let crafted: String = format!("Ana\" · view only · 00:04 {}", "x".repeat(64))
            .chars()
            .take(64)
            .collect();
        let window = size(1, 0);
        let points = egui::vec2(window.width as f32, window.height as f32);
        let ctrl = egui::Modifiers {
            ctrl: true,
            command: true,
            ..egui::Modifiers::NONE
        };
        for scale in SCALES {
            for rounded in [false, true] {
                let ctx = egui::Context::default();
                ctx.enable_accesskit();
                let now = Instant::now();
                let mut s = captured(session("aa", &crafted, true), true);
                s.since = now - Duration::from_secs(65);
                let pass = |events: Vec<egui::Event>| {
                    let mut raw = egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            points / ctx.zoom_factor(),
                        )),
                        events,
                        ..egui::RawInput::default()
                    };
                    if let Some(viewport) = raw.viewports.get_mut(&egui::ViewportId::ROOT) {
                        viewport.native_pixels_per_point = Some(scale);
                    }
                    let out = ctx.run_ui(raw, |ui| {
                        view::indicator_pill(
                            ui,
                            std::slice::from_ref(&s),
                            &std::collections::HashSet::new(),
                            now,
                            &mut Vec::new(),
                            rounded,
                        );
                    });
                    let mut shown = Vec::new();
                    for clipped in &out.shapes {
                        visible(&clipped.shape, &mut shown);
                    }
                    let stop = out.platform_output.accesskit_update.as_ref().and_then(|u| {
                        u.nodes
                            .iter()
                            .find(|(_, n)| n.label() == Some("Stop"))
                            .and_then(|(_, n)| n.bounds())
                    });
                    out.drop_without_applying_deltas();
                    (ctx.zoom_factor(), ctx.pixels_per_point(), shown, stop)
                };
                // The fonts are active from the second pass; a third lays
                // out with them throughout.
                for _ in 0..3 {
                    pass(Vec::new());
                }
                for key in [
                    egui::Key::Equals,
                    egui::Key::Plus,
                    egui::Key::Minus,
                    egui::Key::Num0,
                ] {
                    pass(
                        [true, false]
                            .map(|pressed| egui::Event::Key {
                                key,
                                physical_key: None,
                                pressed,
                                repeat: false,
                                modifiers: ctrl,
                            })
                            .into(),
                    );
                    // A zoom takes effect in the next pass; two more lay
                    // out at it.
                    for _ in 0..2 {
                        pass(Vec::new());
                    }
                    let (zoom, ppp, shown, stop) = pass(Vec::new());
                    let case = format!("at {scale}, rounded {rounded}, Ctrl+{key:?}");
                    assert_eq!((zoom, ppp), (1.0, scale), "{case}");
                    let first = "SHARING · control · 01:05 · \"";
                    assert!(
                        shown.iter().any(|t| t.starts_with(first)),
                        "{case}: \"{first}\" not drawn whole in {shown:?}"
                    );
                    let stop = stop.expect("a Stop button");
                    assert!(
                        stop.x0 >= 0.0
                            && stop.y0 >= 0.0
                            && stop.x1 <= f64::from(points.x / zoom)
                            && stop.y1 <= f64::from(points.y / zoom),
                        "{case}: Stop at {stop:?}"
                    );
                }
            }
        }
    }
}
