//! The panic key (`docs/PLAN.md` §B.8.7.4): a physical key chord, the
//! setting `security.panic_key` (Ctrl+Alt+End by default), watched off the UI
//! thread (D10), so a hung window never stops it. Each press is told to the
//! caller's `pressed`, on a thread of this module's own; nothing else of the
//! keyboard is kept.
//!
//! - **Windows**: a low-level keyboard hook (`WH_KEYBOARD_LL`) on its own
//!   thread, with its own message loop, that ignores injected events
//!   (`LLKHF_INJECTED`, `LLKHF_LOWER_IL_INJECTED`): only physical keys press
//!   it. A modifier the hook saw go down counts only while the system's key
//!   state still has it down (the `Modifiers` state), and every switch of
//!   the input desktop forgets them (`EVENT_SYSTEM_DESKTOPSWITCH`), so one
//!   let go on the secure desktop never lingers. The hook only signals; a
//!   second thread calls `pressed`, so the hook returns at once
//!   (NEEDS-DEVICE(windows)).
//! - **Linux**: the GlobalShortcuts portal of xdg-desktop-portal (through
//!   `ashpd`) where the desktop offers it: the chord is the shortcut's
//!   preferred trigger, and the desktop may ask the person to confirm or
//!   change it (NEEDS-DEVICE(gnome)). Where the portal is missing or refuses,
//!   the key is not bound.
//!
//! Where the key is not bound the readiness row says so ("Panic key:
//! unavailable", [`KeyState::row`]); the indicator's End, the tray and
//! `tornect panic` work either way. Changing the chord is a setting, and
//! settings that touch the panic key are access-increasing (re-authentication,
//! §B.8.6.2): this module only reads it.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use std::time::{Duration, Instant};

/// One press of the panic key, told on the watcher's own thread.
pub type Pressed = Arc<dyn Fn() + Send + Sync>;

/// The keys a chord may end with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// End (the default).
    End,
    /// Pause / Break.
    Pause,
    /// Delete.
    Delete,
    /// Home.
    Home,
    /// Insert.
    Insert,
    /// F1 to F24.
    F(u8),
}

impl Key {
    fn parse(name: &str) -> Option<Self> {
        Some(match name.to_ascii_lowercase().as_str() {
            "end" => Self::End,
            "pause" | "break" => Self::Pause,
            "delete" | "del" => Self::Delete,
            "home" => Self::Home,
            "insert" | "ins" => Self::Insert,
            other => {
                let n: u8 = other.strip_prefix('f')?.parse().ok()?;
                if !(1..=24).contains(&n) {
                    return None;
                }
                Self::F(n)
            }
        })
    }

    /// The key's name in the XDG shortcut format (an XKB keysym name).
    fn xkb(self) -> String {
        match self {
            Self::End => "End".to_owned(),
            Self::Pause => "Pause".to_owned(),
            Self::Delete => "Delete".to_owned(),
            Self::Home => "Home".to_owned(),
            Self::Insert => "Insert".to_owned(),
            Self::F(n) => format!("F{n}"),
        }
    }
}

/// The chord of `security.panic_key`: modifiers and one key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chord {
    /// Ctrl held.
    pub ctrl: bool,
    /// Alt held.
    pub alt: bool,
    /// Shift held.
    pub shift: bool,
    /// The key pressed with them.
    pub key: Key,
}

impl Chord {
    /// Parse `Ctrl+Alt+End` and its kind: `+`-separated, any case, the
    /// modifiers Ctrl, Alt and Shift, at least one of Ctrl or Alt, and one key
    /// of [`Key`].
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut chord = Self {
            ctrl: false,
            alt: false,
            shift: false,
            key: Key::End,
        };
        let mut key = None;
        for part in text.split('+').map(str::trim) {
            match part.to_ascii_lowercase().as_str() {
                "ctrl" | "control" => chord.ctrl = true,
                "alt" => chord.alt = true,
                "shift" => chord.shift = true,
                _ if key.is_none() => {
                    key =
                        Some(Key::parse(part).ok_or_else(|| {
                            format!("\"{part}\" is not a key the panic key can use")
                        })?);
                }
                _ => return Err(format!("\"{text}\" names more than one key")),
            }
        }
        chord.key = key.ok_or_else(|| format!("\"{text}\" names no key"))?;
        if !(chord.ctrl || chord.alt) {
            return Err(format!("\"{text}\" needs Ctrl or Alt"));
        }
        Ok(chord)
    }

    /// The chord's modifiers as [`Modifiers`] bits.
    #[cfg(any(windows, test))]
    pub(crate) fn modifier_bits(&self) -> u8 {
        (if self.ctrl { Modifiers::CTRL } else { 0 })
            | (if self.alt { Modifiers::ALT } else { 0 })
            | (if self.shift { Modifiers::SHIFT } else { 0 })
    }

    /// The chord as the GlobalShortcuts portal's preferred trigger (the XDG
    /// shortcut format: `CTRL+ALT+End`).
    #[must_use]
    pub fn portal_trigger(&self) -> String {
        let mut parts = Vec::new();
        if self.ctrl {
            parts.push("CTRL".to_owned());
        }
        if self.alt {
            parts.push("ALT".to_owned());
        }
        if self.shift {
            parts.push("SHIFT".to_owned());
        }
        parts.push(self.key.xkb());
        parts.join("+")
    }
}

/// Whether the panic key is bound: the readiness row of §B.8.7.4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyState {
    /// Not tried yet (no host has started it).
    NotTried,
    /// Watched.
    Bound,
    /// Not bound: no portal, the portal refused, the chord could not be
    /// parsed, or the hook could not be set.
    Unavailable,
}

impl KeyState {
    /// The readiness row's text (§B.8.7.4, PLAN "Panic key: bound /
    /// unavailable").
    #[must_use]
    pub fn row(self) -> &'static str {
        match self {
            Self::Bound => "Panic key: bound",
            Self::NotTried | Self::Unavailable => "Panic key: unavailable",
        }
    }
}

/// What a low-level keyboard hook knows of a chord's modifiers (Windows: this
/// module's hook and the administrator helper's; plain logic, tested on every
/// OS).
///
/// A hook sees a modifier go down and up only while its desktop takes the
/// input. The key-ups of Ctrl+Alt+Del, and any key let go while a UAC prompt
/// or the lock screen is up, happen on the secure desktop and never reach it,
/// so what the hook saw alone kept Ctrl and Alt held after they were let go,
/// and a later Ctrl+End, or a bare End, pressed the panic key (audit B08). So
/// when the chord's key goes down, the system's own key state is read as
/// well, and a modifier the hook saw go down counts only while the system
/// still has it down; one the system has up is forgotten.
///
/// Only physical keys press the panic key: injected events never make a
/// modifier count by themselves. They do move the system's key state,
/// though, so an injected key-up can make it say "up" for a key someone
/// holds; after an injected event of a modifier, what the hook saw stands
/// until that modifier's next physical event, so a remote viewer's injected
/// key-ups cannot hold the panic key off. The price: injected events of a
/// modifier keep a stale one (its key-up missed) counted until that
/// modifier's next physical event. So every switch of the input desktop,
/// where key-ups go missing, also forgets all the hook saw
/// ([`Modifiers::desktop_switched`]): after Ctrl+Alt+Del, a viewer's Ctrl+C
/// and Alt+Tab no longer turn the owner's bare End into the chord.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Modifiers {
    /// The modifiers whose last physical event was a key-down.
    down: u8,
    /// The modifiers with an injected event since their last physical one.
    injected: u8,
}

#[cfg(any(windows, test))]
impl Modifiers {
    /// Ctrl, either side.
    pub(crate) const CTRL: u8 = 1;
    /// Alt, either side.
    pub(crate) const ALT: u8 = 2;
    /// Shift, either side.
    pub(crate) const SHIFT: u8 = 4;
    /// Nothing seen yet.
    pub(crate) const NONE: Self = Self {
        down: 0,
        injected: 0,
    };

    /// A key-down or key-up of the modifier `bit`, physical or injected.
    pub(crate) fn key(&mut self, bit: u8, down: bool, injected: bool) {
        if injected {
            self.injected |= bit;
            return;
        }
        self.injected &= !bit;
        if down {
            self.down |= bit;
        } else {
            self.down &= !bit;
        }
    }

    /// The modifiers held as the chord's key goes down, `system` being those
    /// the system's key state has down now (`GetAsyncKeyState`): each the
    /// hook saw go down physically and the system still has down, or whose
    /// system state an injected event has moved since. One the system has up
    /// otherwise was let go where the hook could not see it, and is forgotten.
    pub(crate) fn held(&mut self, system: u8) -> u8 {
        self.down &= system | self.injected;
        self.down
    }

    /// The input desktop switched (the secure desktop of Ctrl+Alt+Del, a UAC
    /// prompt or the lock screen came or went): the hook saw none of the
    /// key-ups there, so all it saw is forgotten, injected events included.
    /// A modifier held across the switch counts again at its next physical
    /// key-down: the chord pressed afresh works at once; one begun before the
    /// switch and finished after it does not, which errs toward not pressing
    /// the panic key rather than pressing it by mistake.
    pub(crate) fn desktop_switched(&mut self) {
        *self = Self::NONE;
    }
}

/// This process's panic key: one watch per process.
static STATE: AtomicU8 = AtomicU8::new(0);

/// A state's value once a thread of the watch has ended ([`Stopped`]):
/// unavailable for good.
const STOPPED: u8 = 3;

fn set_state(state: KeyState) {
    store_state(&STATE, state);
}

/// Keep `state` in `cell`, unless a thread of the watch has ended there
/// already: the binding tells its state after its threads started, and one
/// that ended first must not be made bound again.
fn store_state(cell: &AtomicU8, state: KeyState) {
    let value = match state {
        KeyState::NotTried => 0,
        KeyState::Bound => 1,
        KeyState::Unavailable => 2,
    };
    let _ = cell.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |now| {
        (now != STOPPED).then_some(value)
    });
}

fn load_state(cell: &AtomicU8) -> KeyState {
    match cell.load(Ordering::SeqCst) {
        1 => KeyState::Bound,
        2 | STOPPED => KeyState::Unavailable,
        _ => KeyState::NotTried,
    }
}

/// Whether this process's panic key is bound.
#[must_use]
pub fn state() -> KeyState {
    load_state(&STATE)
}

/// Ends the watch for good when a thread of it ends (Windows: the hook's
/// thread leaves its message loop, on a `WM_QUIT` any program of this user
/// can post to it or an error, or the acting thread unwinds from a panic in
/// `pressed`): dropped as the thread returns or unwinds, it makes the
/// state unavailable and keeps it so, and says it once in the log, so the
/// readiness row no longer says the key is bound while nothing watches it
/// (integration review, dead-hook-thread-keeps-row-green; the Linux half
/// does the same when the portal's stream ends).
#[cfg(any(windows, test))]
struct Stopped {
    /// The thread's name, for the log.
    thread: &'static str,
    /// The state it ends ([`STATE`]).
    cell: &'static AtomicU8,
}

#[cfg(any(windows, test))]
impl Drop for Stopped {
    fn drop(&mut self) {
        self.cell.store(STOPPED, Ordering::SeqCst);
        tracing::warn!(
            thread = self.thread,
            panicked = std::thread::panicking(),
            "a thread of the panic key ended: the panic key is no longer watched"
        );
    }
}

/// What the portal answered, as the key's state: bound only when it listed
/// the shortcut back.
#[cfg(any(target_os = "linux", test))]
fn portal_state(listed: Result<bool, String>) -> KeyState {
    match listed {
        Ok(true) => KeyState::Bound,
        Ok(false) => {
            tracing::info!("the GlobalShortcuts portal did not bind the panic key");
            KeyState::Unavailable
        }
        Err(e) => {
            tracing::info!(error = %e, "no GlobalShortcuts portal: the panic key is not bound");
            KeyState::Unavailable
        }
    }
}

/// Watch for `chord`, telling `pressed` of each press on a thread of this
/// module's own, never the caller's; the state it ends in (also
/// [`state`]). Linux binds through the portal, which needs a tokio runtime.
pub async fn bind(chord: Chord, pressed: Pressed) -> KeyState {
    let state = bind_here(chord, pressed).await;
    set_state(state);
    state
}

#[cfg(windows)]
async fn bind_here(chord: Chord, pressed: Pressed) -> KeyState {
    match win::watch(chord, pressed) {
        Ok(hot_key) => {
            set_hot_key(hot_key);
            KeyState::Bound
        }
        Err(e) => {
            tracing::warn!(error = %e, "the panic key's hook could not be set");
            KeyState::Unavailable
        }
    }
}

#[cfg(target_os = "linux")]
async fn bind_here(chord: Chord, pressed: Pressed) -> KeyState {
    use std::pin::pin;

    use ashpd::desktop::CreateSessionOptions;
    use ashpd::desktop::global_shortcuts::{BindShortcutsOptions, GlobalShortcuts, NewShortcut};
    use futures::Stream;

    const ID: &str = "tornect-panic";
    let trigger = chord.portal_trigger();
    let opened = bind_steps(
        async {
            let portal = GlobalShortcuts::new().await.map_err(|e| e.to_string())?;
            let session = portal
                .create_session(CreateSessionOptions::default())
                .await
                .map_err(|e| e.to_string())?;
            Ok((portal, session))
        },
        |opened| {
            let (portal, session) = opened;
            let shortcut = NewShortcut::new(ID, "End every session Tornect shares")
                .preferred_trigger(trigger.as_str());
            Box::pin(async move {
                let answer = portal
                    .bind_shortcuts(session, &[shortcut], None, BindShortcutsOptions::default())
                    .await
                    .map_err(|e| e.to_string())?
                    .response()
                    .map_err(|e| e.to_string())?;
                Ok(answer.shortcuts().iter().any(|s| s.id() == ID))
            })
        },
        |(portal, session)| async move {
            let _portal = portal;
            let _ = tokio::time::timeout(Duration::from_secs(2), session.close()).await;
        },
    )
    .await;
    let (portal, session) = match opened {
        Ok(opened) => opened,
        Err(state) => return state,
    };
    let state = KeyState::Bound;
    let activated = match portal.receive_activated().await {
        Ok(activated) => activated,
        Err(e) => return portal_state(Err(e.to_string())),
    };
    tokio::spawn(async move {
        // The session lives as long as the watch.
        let _session = session;
        let mut activated = pin!(activated);
        while let Some(event) = std::future::poll_fn(|cx| activated.as_mut().poll_next(cx)).await {
            if event.shortcut_id() == ID {
                // Off the portal's task: `pressed` may write the store.
                let pressed = Arc::clone(&pressed);
                tokio::task::spawn_blocking(move || pressed());
            }
        }
        set_state(KeyState::Unavailable);
        tracing::warn!("the GlobalShortcuts portal stopped: the panic key is no longer bound");
    });
    state
}

/// How long the GlobalShortcuts portal is waited for, its dialog included.
#[cfg(any(target_os = "linux", test))]
const BIND_WAIT: Duration = Duration::from_secs(60);

/// `bound`, or an error once it has not answered within `wait`
/// (platform-linux-ipc-3): the portal's requests never time out by
/// themselves, and an unanswered dialog would leave the key unbound with
/// nothing said (§B.6: the panic key works, or the host says it does not).
#[cfg(any(target_os = "linux", test))]
async fn within<T>(
    wait: Duration,
    bound: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    tokio::time::timeout(wait, bound).await.unwrap_or_else(|_| {
        Err(format!(
            "the desktop did not answer within {} s (a dialog of its own may be waiting)",
            wait.as_secs()
        ))
    })
}

/// The GlobalShortcuts portal's bind, its calls given: `open` (the portal
/// and its session), `bind` (whether the portal listed the shortcut back,
/// perhaps after a dialog) and `close` (the session's close). Each of the
/// first two waits at most [`BIND_WAIT`]; a bind that fails or is not
/// answered in time closes the session, which takes a dialog still up down
/// with it. What was opened when the shortcut is bound, the key's state
/// otherwise.
#[cfg(any(target_os = "linux", test))]
async fn bind_steps<S, C>(
    open: impl Future<Output = Result<S, String>>,
    bind: impl for<'a> FnOnce(
        &'a S,
    ) -> std::pin::Pin<
        Box<dyn Future<Output = Result<bool, String>> + Send + 'a>,
    >,
    close: impl FnOnce(S) -> C,
) -> Result<S, KeyState>
where
    C: Future<Output = ()>,
{
    let opened = within(BIND_WAIT, open)
        .await
        .map_err(|e| portal_state(Err(e)))?;
    match within(BIND_WAIT, bind(&opened)).await {
        Ok(true) => Ok(opened),
        Ok(false) => Err(portal_state(Ok(false))),
        Err(e) => {
            close(opened).await;
            Err(portal_state(Err(e)))
        }
    }
}

#[cfg(test)]
mod bind_wait_tests {
    use std::sync::atomic::AtomicBool;

    use super::*;

    /// One run of [`bind_steps`] over fakes: `open` and `bind` answer at
    /// once, or never (`None`). The state, how long it took (paused time),
    /// and whether the session was closed.
    async fn steps(
        open: Option<Result<(), String>>,
        bind: Option<Result<bool, String>>,
    ) -> (KeyState, Duration, bool) {
        let closed = Arc::new(AtomicBool::new(false));
        let began = tokio::time::Instant::now();
        let ran = tokio::time::timeout(
            BIND_WAIT * 3,
            bind_steps(
                async move {
                    match open {
                        Some(opened) => opened,
                        None => std::future::pending().await,
                    }
                },
                move |()| {
                    Box::pin(async move {
                        match bind {
                            Some(answer) => answer,
                            None => std::future::pending().await,
                        }
                    })
                },
                {
                    let closed = Arc::clone(&closed);
                    move |()| async move { closed.store(true, Ordering::SeqCst) }
                },
            ),
        )
        .await;
        let Ok(ran) = ran else {
            panic!("the bind still waited after {:?}", BIND_WAIT * 3);
        };
        let state = match ran {
            Ok(()) => KeyState::Bound,
            Err(state) => state,
        };
        (state, began.elapsed(), closed.load(Ordering::SeqCst))
    }

    /// platform-linux-ipc-3: the portal's session never opens, or the bind
    /// is never answered (its dialog is up and nobody answers it): either
    /// ends after [`BIND_WAIT`] as "not bound", so the host says that the
    /// key does nothing instead of saying nothing, and an unanswered bind
    /// closes the session, which takes its dialog down.
    #[tokio::test(start_paused = true)]
    async fn the_bind_never_waits_longer_than_its_bound() {
        let second = Duration::from_secs(1);
        let (state, took, closed) = steps(None, Some(Ok(true))).await;
        assert_eq!((state, closed), (KeyState::Unavailable, false));
        assert!(took >= BIND_WAIT && took < BIND_WAIT + second, "{took:?}");
        let (state, took, closed) = steps(Some(Ok(())), None).await;
        assert_eq!((state, closed), (KeyState::Unavailable, true), "not closed");
        assert!(took >= BIND_WAIT && took < BIND_WAIT + second, "{took:?}");
        // The portal's own answers, at once.
        let cases = [
            (Ok(()), Ok(true), KeyState::Bound, false),
            (Ok(()), Ok(false), KeyState::Unavailable, false),
            (Ok(()), Err("refused".into()), KeyState::Unavailable, true),
            (
                Err("no portal".into()),
                Ok(true),
                KeyState::Unavailable,
                false,
            ),
        ];
        for (open, bind, want, want_closed) in cases {
            let (state, took, closed) = steps(Some(open), Some(bind)).await;
            assert_eq!((state, closed), (want, want_closed), "{want:?}");
            assert!(took < second, "{took:?}");
        }
    }

    /// The bound's own words.
    #[tokio::test(start_paused = true)]
    async fn an_unanswered_bind_ends_as_not_bound() {
        let never = std::future::pending::<Result<bool, String>>();
        let ended = tokio::time::timeout(BIND_WAIT * 2, within(BIND_WAIT, never)).await;
        let Ok(answer) = ended else {
            panic!("the bind still waited after twice {BIND_WAIT:?}");
        };
        let e = answer.as_ref().expect_err("nothing answered");
        assert!(e.contains("60 s"), "{e}");
        assert_eq!(portal_state(answer), KeyState::Unavailable);
        // An answer in time is the portal's.
        let quick = within(BIND_WAIT, async { Ok::<_, String>(true) }).await;
        assert_eq!(portal_state(quick), KeyState::Bound);
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
async fn bind_here(_: Chord, _: Pressed) -> KeyState {
    KeyState::Unavailable
}

#[cfg(windows)]
#[allow(unsafe_code)] // the hook's FFI; each block says why it is sound
pub(crate) mod win {
    use std::cell::Cell;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicU8, AtomicU16, Ordering};
    use std::sync::{Mutex, PoisonError, mpsc};
    use std::time::Instant;

    use windows_sys::Win32::Foundation::{ERROR_HOTKEY_ALREADY_REGISTERED, GetLastError, HWND};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Threading::{
        GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_HIGHEST,
    };
    use windows_sys::Win32::UI::Accessibility::{HWINEVENTHOOK, SetWinEventHook};
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, MOD_ALT, MOD_CONTROL, MOD_SHIFT, MOD_WIN, RegisterHotKey,
        UnregisterHotKey, VK_CONTROL, VK_DELETE, VK_END, VK_F1, VK_HOME, VK_INSERT, VK_LCONTROL,
        VK_LMENU, VK_LSHIFT, VK_MENU, VK_PAUSE, VK_RCONTROL, VK_RMENU, VK_RSHIFT, VK_SHIFT,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CallNextHookEx, EVENT_SYSTEM_DESKTOPSWITCH, GetMessageW, HC_ACTION, KBDLLHOOKSTRUCT,
        LLKHF_INJECTED, LLKHF_LOWER_IL_INJECTED, MSG, SetWindowsHookExW, UnhookWindowsHookEx,
        WH_KEYBOARD_LL, WINEVENT_OUTOFCONTEXT, WM_HOTKEY, WM_KEYDOWN, WM_KEYUP, WM_SYSKEYDOWN,
        WM_SYSKEYUP,
    };

    use super::{Chord, HotKey, Key, Modifiers, Pressed, Source, hot_key_mods};

    // The registrations, built and tested on every system, use Windows' own
    // values.
    const _: () = assert!(
        hot_key_mods::ALT == MOD_ALT
            && hot_key_mods::CONTROL == MOD_CONTROL
            && hot_key_mods::SHIFT == MOD_SHIFT
            && hot_key_mods::WIN == MOD_WIN
            && super::HOT_KEY_TAKEN == ERROR_HOTKEY_ALREADY_REGISTERED
    );

    thread_local! {
        /// The chord's modifiers as this thread's hook saw them: the panic
        /// key's hook here, the administrator helper's chord hook there. A
        /// low-level hook, and an out-of-context WinEvent hook, run on the
        /// thread that set them, so only that thread touches its own.
        pub(crate) static MODS: Cell<Modifiers> = const { Cell::new(Modifiers::NONE) };
    }
    /// The chord watched: its key and modifiers (set once, before the hook).
    static KEY: AtomicU16 = AtomicU16::new(0);
    static WANT: AtomicU8 = AtomicU8::new(0);
    /// Where a press is signalled, with where it came from and when: a
    /// thread outside the hook and the message loop acts on it
    /// ([`super::deliver`]).
    static PRESSES: Mutex<Option<mpsc::Sender<(Source, Instant)>>> = Mutex::new(None);

    fn vk(key: Key) -> u16 {
        match key {
            Key::End => VK_END,
            Key::Pause => VK_PAUSE,
            Key::Delete => VK_DELETE,
            Key::Home => VK_HOME,
            Key::Insert => VK_INSERT,
            Key::F(n) => VK_F1 + u16::from(n) - 1,
        }
    }

    /// The modifier a virtual-key code is (either side's code or the generic
    /// one), as a [`Modifiers`] bit.
    fn modifier_of(vk: u16) -> Option<u8> {
        match vk {
            VK_CONTROL | VK_LCONTROL | VK_RCONTROL => Some(Modifiers::CTRL),
            VK_MENU | VK_LMENU | VK_RMENU => Some(Modifiers::ALT),
            VK_SHIFT | VK_LSHIFT | VK_RSHIFT => Some(Modifiers::SHIFT),
            _ => None,
        }
    }

    /// The modifiers the system's key state has down now, either side.
    fn system_modifiers() -> u8 {
        let down = |vk: u16| {
            // SAFETY: plain call with a virtual-key code; it takes no
            // pointer.
            let state = unsafe { GetAsyncKeyState(i32::from(vk)) };
            // The high bit (a negative answer) means down now.
            state < 0
        };
        [
            (VK_CONTROL, Modifiers::CTRL),
            (VK_MENU, Modifiers::ALT),
            (VK_SHIFT, Modifiers::SHIFT),
        ]
        .into_iter()
        .filter(|&(vk, _)| down(vk))
        .fold(0, |bits, (_, bit)| bits | bit)
    }

    /// One event of a low-level keyboard hook, kept in `mods`: a modifier's
    /// is recorded, an injected one too ([`Modifiers::key`]); the physical
    /// key-down of `trigger` answers the modifiers held with it
    /// ([`Modifiers::held`], against the system's key state). This module's
    /// hook and the administrator helper's both use it.
    pub(crate) fn chord_event(
        mods: &Cell<Modifiers>,
        key: &KBDLLHOOKSTRUCT,
        wparam: usize,
        trigger: u16,
    ) -> Option<u8> {
        let injected = key.flags & (LLKHF_INJECTED | LLKHF_LOWER_IL_INJECTED) != 0;
        let down = matches!(wparam as u32, WM_KEYDOWN | WM_SYSKEYDOWN);
        let up = matches!(wparam as u32, WM_KEYUP | WM_SYSKEYUP);
        let vk = key.vkCode as u16;
        let mut state = mods.get();
        let held = match modifier_of(vk) {
            Some(bit) => {
                if down || up {
                    state.key(bit, down, injected);
                }
                None
            }
            None if down && !injected && vk == trigger => Some(state.held(system_modifiers())),
            None => None,
        };
        mods.set(state);
        held
    }

    /// Forget this thread's [`MODS`] at every switch of the input desktop
    /// ([`Modifiers::desktop_switched`]): an out-of-context WinEvent hook for
    /// `EVENT_SYSTEM_DESKTOPSWITCH`, called on this thread's message loop,
    /// which the caller runs (a keyboard hook's thread). It lives as long as
    /// the thread. Where it cannot be set, the system's key state still
    /// clears what was let go unseen ([`Modifiers::held`]), short of a
    /// viewer's injected events of that modifier.
    pub(crate) fn forget_on_desktop_switch() {
        // SAFETY: an out-of-context hook (no module: nothing is loaded into
        // other processes) for one system event from every process and
        // thread; `desktop_switched` has the WINEVENTPROC signature and lives
        // as long as the program.
        let hook = unsafe {
            SetWinEventHook(
                EVENT_SYSTEM_DESKTOPSWITCH,
                EVENT_SYSTEM_DESKTOPSWITCH,
                null_mut(),
                Some(desktop_switched),
                0,
                0,
                WINEVENT_OUTOFCONTEXT,
            )
        };
        if hook.is_null() {
            tracing::warn!(
                "desktop switches cannot be watched; the panic key relies on the system's key state alone"
            );
        }
    }

    unsafe extern "system" fn desktop_switched(
        _hook: HWINEVENTHOOK,
        _event: u32,
        _window: HWND,
        _object: i32,
        _child: i32,
        _thread: u32,
        _time: u32,
    ) {
        let _ = MODS.try_with(|mods| {
            let mut state = mods.get();
            state.desktop_switched();
            mods.set(state);
        });
    }

    /// Raise the calling thread to `THREAD_PRIORITY_HIGHEST` (two points
    /// above its process's class; not `TIME_CRITICAL`, whose base priority
    /// Microsoft says interferes with the system): a low-level hook that
    /// misses Windows' timeout is removed without notice, and this thread
    /// only waits in `GetMessageW` (audit platform-windows-elevation-2). A
    /// refusal changes nothing else.
    pub(crate) fn raise_priority() {
        // SAFETY: plain calls; `GetCurrentThread` is the calling thread's
        // pseudo-handle, which needs no closing.
        if unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST) } == 0 {
            tracing::debug!(
                error = %std::io::Error::last_os_error(),
                "the panic key's thread keeps its priority"
            );
        }
    }

    /// Register `chord`'s system hot keys ([`super::register_all`]) on the
    /// calling thread (`RegisterHotKey` with no window: `WM_HOTKEY` comes to
    /// this thread's queue): what the hot key became, and the ids that
    /// live, which only this same thread can unregister.
    fn register_hot_keys(chord: Chord) -> (HotKey, Vec<i32>) {
        let vk = u32::from(vk(chord.key));
        super::register_all(chord, |id, modifiers| {
            // SAFETY: plain call: no window (the hot key belongs to this
            // thread), an id in the documented range 0x0000..=0xBFFF
            // (`super::hot_key_registrations` counts from 1), a
            // virtual-key code.
            if unsafe { RegisterHotKey(null_mut(), id, modifiers, vk) } != 0 {
                Ok(())
            } else {
                // SAFETY: plain call, right after the failed one on this
                // thread.
                Err(unsafe { GetLastError() })
            }
        })
    }

    /// Watch for `chord`: the low-level keyboard hook, and, where something
    /// ends sessions for it ([`super::set_end_only`]), the same chord as a
    /// system hot key, both on one thread of their own; what the hot key
    /// became is the answer.
    pub(super) fn watch(chord: Chord, pressed: Pressed) -> std::io::Result<HotKey> {
        KEY.store(vk(chord.key), Ordering::SeqCst);
        WANT.store(chord.modifier_bits(), Ordering::SeqCst);
        let (tx, rx) = mpsc::channel();
        *PRESSES.lock().unwrap_or_else(PoisonError::into_inner) = Some(tx.clone());
        std::thread::Builder::new()
            .name("panic-key".to_owned())
            .spawn(move || {
                // `deliver` returns only when every sender is gone, and
                // `PRESSES` keeps one: any end of this thread is a failure.
                let _stopped = super::Stopped {
                    thread: "panic-key",
                    cell: &super::STATE,
                };
                super::deliver(&rx, &pressed, super::end_only);
            })?;
        let wanted = super::end_only().is_some();
        let (set, hooked) = mpsc::channel();
        std::thread::Builder::new()
            .name("panic-key-hook".to_owned())
            // An explicit size: std then never reads `RUST_MIN_STACK`.
            .stack_size(256 * 1024)
            .spawn(move || {
                raise_priority();
                // SAFETY: the module handle of this executable; the hook
                // procedure lives in it and stays valid while it runs.
                let module = unsafe { GetModuleHandleW(null()) };
                // SAFETY: a global low-level hook needs the module handle and
                // thread id 0; it is called on this thread's message loop.
                let hook = unsafe { SetWindowsHookExW(WH_KEYBOARD_LL, Some(hook), module, 0) };
                if hook.is_null() {
                    let _ = set.send(Err(std::io::Error::last_os_error()));
                    return;
                }
                // Dropped last, after the hot keys and the hook are undone.
                let _stopped = super::Stopped {
                    thread: "panic-key-hook",
                    cell: &super::STATE,
                };
                forget_on_desktop_switch();
                let (hot_key, ids) = if wanted {
                    register_hot_keys(chord)
                } else {
                    (HotKey::NotUsed, Vec::new())
                };
                let _ = set.send(Ok(hot_key));
                // SAFETY: all-zero is a valid MSG to fill.
                let mut msg: MSG = unsafe { std::mem::zeroed() };
                // The hook runs inside this loop, and the hot keys'
                // `WM_HOTKEY` (a thread message) arrives in it, each of
                // them an end-only report; it is meant to end with the
                // process.
                // SAFETY: `msg` is writable; any window of this thread and its
                // thread messages.
                while unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) } > 0 {
                    if msg.message == WM_HOTKEY && super::is_ours(msg.wParam, &ids) {
                        let _ = tx.send((Source::HotKey, Instant::now()));
                    }
                }
                // The loop ended early (a `WM_QUIT` posted to this thread,
                // or an error): what this thread set goes with it.
                for id in ids {
                    // SAFETY: plain call on the thread that registered `id`
                    // with no window.
                    unsafe { UnregisterHotKey(null_mut(), id) };
                }
                // SAFETY: the hook this thread set above, removed once.
                unsafe { UnhookWindowsHookEx(hook) };
            })?;
        hooked
            .recv()
            .map_err(|_| std::io::Error::other("the panic key's hook thread ended"))?
    }

    unsafe extern "system" fn hook(code: i32, wparam: usize, lparam: isize) -> isize {
        if code == HC_ACTION as i32 && lparam != 0 {
            // SAFETY: for `HC_ACTION` a low-level keyboard hook's `lparam`
            // points to a KBDLLHOOKSTRUCT valid during this call.
            let key = unsafe { &*(lparam as *const KBDLLHOOKSTRUCT) };
            let held = MODS
                .try_with(|mods| chord_event(mods, key, wparam, KEY.load(Ordering::SeqCst)))
                .ok()
                .flatten();
            if held == Some(WANT.load(Ordering::SeqCst))
                && let Some(tx) = PRESSES
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_ref()
            {
                let _ = tx.send((Source::Hook, Instant::now()));
            }
        }
        // SAFETY: passes the event on unchanged, as a hook must.
        unsafe { CallNextHookEx(null_mut(), code, wparam, lparam) }
    }
}

/// Where a press of the panic key came from (audits premortem-windows-4 and
/// platform-windows-elevation-2). Windows watches the chord twice: the
/// low-level keyboard hook, which sees physical keys only (it skips injected
/// ones) but may miss keys while a window that runs as administrator is in
/// front; and a system hot key (`RegisterHotKey`), which cannot tell a key a
/// remote viewer injected from one pressed at the computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The keyboard hook: a physical press.
    Hook,
    /// The system hot key: a physical or an injected press.
    HotKey,
}

/// How close the hook's and the hot key's report of one physical press
/// are taken to be: both come on key-down, to the same thread (the hook
/// runs in its message loop, where `WM_HOTKEY` arrives), so a few
/// milliseconds apart; two presses of the chord are much further apart.
pub const PAIR_WITHIN: Duration = Duration::from_millis(100);

/// What a press does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// A press of the panic key (`pressed`): every session ends, and a
    /// second within two seconds turns unattended access off.
    Press,
    /// Every session ends, and nothing more (`end_only`).
    EndOnly,
}

/// The two paths' reports, made into presses. The hook's report is a
/// physical press: [`Act::Press`] at once. The hot key's report cannot be
/// told from an injected key, so it never makes a press: when the hook
/// reported the same press within [`PAIR_WITHIN`] (before or after), it is
/// dropped; alone, after [`PAIR_WITHIN`], it is [`Act::EndOnly`]. So one
/// physical press counts once whichever report arrives first, a remote
/// viewer's injected chord can only end sessions, and the hot key never
/// counts toward the second press that turns unattended access off.
#[derive(Debug, Default)]
pub struct Pairing {
    /// The hot key's report waiting for the hook's.
    hot_key_at: Option<Instant>,
    /// The hook's last report.
    hook_at: Option<Instant>,
}

impl Pairing {
    /// A report from `source` at `now`: what is due ([`Self::tick`] first,
    /// then the report's own).
    pub fn feed(&mut self, source: Source, now: Instant) -> Vec<Act> {
        let mut acts: Vec<Act> = self.tick(now).into_iter().collect();
        match source {
            Source::Hook => {
                // A hot key's report still waiting is this same press.
                self.hot_key_at = None;
                self.hook_at = Some(now);
                acts.push(Act::Press);
            }
            Source::HotKey => {
                let paired = self
                    .hook_at
                    .is_some_and(|at| now.saturating_duration_since(at) <= PAIR_WITHIN);
                if !paired && self.hot_key_at.is_none() {
                    self.hot_key_at = Some(now);
                }
            }
        }
        acts
    }

    /// When [`Self::tick`] has something to do.
    #[must_use]
    pub fn due(&self) -> Option<Instant> {
        self.hot_key_at.map(|at| at + PAIR_WITHIN)
    }

    /// The hot key's report the hook did not pair within [`PAIR_WITHIN`]:
    /// [`Act::EndOnly`].
    pub fn tick(&mut self, now: Instant) -> Option<Act> {
        let at = self.hot_key_at?;
        if now.saturating_duration_since(at) < PAIR_WITHIN {
            return None;
        }
        self.hot_key_at = None;
        Some(Act::EndOnly)
    }
}

/// Do `act`: a press with `pressed`, an end with `end_only` (nothing
/// without it).
pub fn act(act: Act, pressed: &Pressed, end_only: Option<&Pressed>) {
    match act {
        Act::Press => pressed(),
        Act::EndOnly => {
            if let Some(end_only) = end_only {
                end_only();
            }
        }
    }
}

/// The panic key's acting thread (Windows): each report from `rx`, stamped
/// on the hook's thread where it was made, made into presses through
/// [`Pairing`] and done ([`act`]) with `pressed` and what `end_only` gives,
/// until every sender is gone. A report waits in `rx` while `pressed` runs
/// (a second press writes the store), so it is paired at its stamp, never
/// at the time it is taken: taken late, the hot key's report of a press the
/// hook already made would end sessions once more.
#[cfg(any(windows, test))]
fn deliver(
    rx: &std::sync::mpsc::Receiver<(Source, Instant)>,
    pressed: &Pressed,
    end_only: impl Fn() -> Option<Pressed>,
) {
    use std::sync::mpsc::RecvTimeoutError;
    let mut pairing = Pairing::default();
    loop {
        let got = match pairing.due() {
            Some(due) => rx.recv_timeout(due.saturating_duration_since(Instant::now())),
            None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        let acts: Vec<Act> = match got {
            Ok((source, made)) => pairing.feed(source, made),
            Err(RecvTimeoutError::Timeout) => pairing.tick(Instant::now()).into_iter().collect(),
            Err(RecvTimeoutError::Disconnected) => return,
        };
        for a in acts {
            act(a, pressed, end_only().as_ref());
        }
    }
}

/// What ends every session for the system hot key ([`act`]); set by the
/// host before its panic key is bound, or the hot key is not registered.
static END_ONLY: std::sync::Mutex<Option<Pressed>> = std::sync::Mutex::new(None);

/// Let the system hot key end every session with `end` (Windows), and
/// nothing more: set before [`bind`], which registers the hot key only when
/// this was set.
pub fn set_end_only(end: Pressed) {
    *END_ONLY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(end);
}

/// Whether [`set_end_only`] was called: [`bind`] registers the system hot
/// key only then.
#[must_use]
pub fn end_only_set() -> bool {
    end_only().is_some()
}

/// What [`set_end_only`] set.
fn end_only() -> Option<Pressed> {
    END_ONLY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// The panic key's second path, the system hot key (Windows).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotKey {
    /// This system has no second path (not Windows), or none was tried yet.
    NotApplicable,
    /// Not registered: nothing ends sessions for it in this host.
    NotUsed,
    /// Registered: a second path, the chord and the chord with each set of
    /// the modifiers it lacks held as well.
    Registered,
    /// Registered, but Windows refused the chord with some of the modifiers
    /// it lacks held as well, so holding those keeps the hot key from
    /// firing: bit `m` set for the extra modifiers `m` (as `RegisterHotKey`
    /// names them: Alt 1, Ctrl 2, Shift 4, Win 8).
    Partly(u16),
    /// Another program holds the chord as its own hot key.
    Taken,
    /// Windows refused it for another reason.
    Failed,
}

/// This process's system hot key: its kind in the low byte, the refused
/// modifiers of [`HotKey::Partly`] above it.
static HOT_KEY: AtomicU32 = AtomicU32::new(0);

#[cfg_attr(not(windows), allow(dead_code))]
fn set_hot_key(hot_key: HotKey) {
    HOT_KEY.store(
        match hot_key {
            HotKey::NotApplicable => 0,
            HotKey::NotUsed => 1,
            HotKey::Registered => 2,
            HotKey::Taken => 3,
            HotKey::Failed => 4,
            HotKey::Partly(refused) => 5 | (u32::from(refused) << 8),
        },
        Ordering::SeqCst,
    );
}

/// What became of this process's system hot key.
#[must_use]
pub fn hot_key() -> HotKey {
    let value = HOT_KEY.load(Ordering::SeqCst);
    match value & 0xff {
        1 => HotKey::NotUsed,
        2 => HotKey::Registered,
        3 => HotKey::Taken,
        4 => HotKey::Failed,
        5 => HotKey::Partly(u16::try_from(value >> 8).unwrap_or(u16::MAX)),
        _ => HotKey::NotApplicable,
    }
}

/// `RegisterHotKey`'s modifier flags (`fsModifiers`; windows-sys 0.61.2
/// `MOD_ALT`, `MOD_CONTROL`, `MOD_SHIFT`, `MOD_WIN`, and the Windows module
/// checks that they agree; no registration uses `MOD_NOREPEAT`), here so
/// that the registrations are built and tested on every system.
pub(crate) mod hot_key_mods {
    /// Alt, either side.
    pub(crate) const ALT: u32 = 0x0001;
    /// Ctrl, either side.
    pub(crate) const CONTROL: u32 = 0x0002;
    /// Shift, either side.
    pub(crate) const SHIFT: u32 = 0x0004;
    /// The Windows key, either side.
    pub(crate) const WIN: u32 = 0x0008;
    /// Each modifier with its name, in the order a row names them.
    pub(crate) const NAMED: [(u32, &str); 4] = [
        (CONTROL, "Ctrl"),
        (ALT, "Alt"),
        (SHIFT, "Shift"),
        (WIN, "Win"),
    ];
}

/// The system hot keys that stand for `chord`, as `(id, fsModifiers)`: the
/// chord itself first, then the chord with each set of the modifiers it
/// lacks held as well (Shift, Win and Shift+Win for Ctrl+Alt+End; Ctrl or
/// Alt too where the chord lacks them). Windows posts `WM_HOTKEY` only for
/// a hot key whose modifiers are exactly those down, and a key a Control
/// session's viewer injects stays down for as long as the viewer sends no
/// key-up (`tornect_input::Tracked`): with the chord alone, a viewer that
/// held an injected Shift or Windows key made the owner's Ctrl+Alt+End
/// another chord to Windows, and the hot key, the only path left behind a
/// window that runs as administrator, never fired (integration review,
/// hot-key-jammed-by-held-injected-key; that Windows matches exactly, and
/// that injected keys move the state it matches against, is
/// NEEDS-DEVICE(windows)). Each is reported as [`Source::HotKey`], so each
/// only ends sessions. None lacks one of the chord's own modifiers, so the
/// owner's Ctrl+End or bare End never matches. The cost: while it hosts,
/// Tornect holds every one of them from other programs, four for a chord
/// of two modifiers (Ctrl+Alt+End and its kind), eight for one of one, two
/// for one of three. Ids count from 1, inside the documented
/// 0x0000..=0xBFFF.
///
/// The sets with the Windows key go against the research note's advice
/// (`docs/research/windows-beta-fixes.md`, part B, item 8: "Do not use
/// MOD_WIN chords", after Microsoft's word that shortcuts with the Windows
/// key are reserved for the system), knowingly: without them a viewer's
/// injected Windows key, held down, keeps the hot key from firing as a held
/// Shift did. A refusal only makes the row name those keys
/// ([`HotKey::Partly`]); but a registration Windows accepts whose keys the
/// shell takes first would leave the row reading registered while a held
/// Windows key still stops the hot key, which only a device can tell
/// (NEEDS-DEVICE(windows): the sessions must end with the viewer holding
/// the Windows key, not just the registration succeed).
///
/// For a chord of one modifier the sets include common shortcuts, which
/// then end every session and are taken from every program while Tornect
/// hosts: with Ctrl+End or Ctrl+Home, Ctrl+Shift+End or Ctrl+Shift+Home
/// (select to the end or the start), and Ctrl+Alt+End or Ctrl+Alt+Home;
/// with Ctrl+F4, Win+Ctrl+F4 (close the virtual desktop). A viewer gains
/// nothing by them, as the chord itself already ends sessions: the cost
/// falls on honest sessions and on other programs, and the release notes
/// must say so.
///
/// None has `MOD_NOREPEAT` (part (b) of the same finding; this amends
/// decision M1-119 (1)): while a viewer holds an injected End down, the
/// owner's End is a repeat to Windows (NEEDS-DEVICE(windows)), which
/// `MOD_NOREPEAT` drops, so the hot key never fired either. Without it, a
/// chord held down posts a `WM_HOTKEY` at each auto-repeat (some 30 a
/// second, after a delay), each one more end-only report: [`Pairing`] drops
/// those within [`PAIR_WITHIN`] of a hook's report and makes at most one
/// end of every [`PAIR_WITHIN`] of the rest, and ending sessions already
/// ended ends nothing (the kill switch ends only armed sessions). A viewer
/// gains nothing by it: it could always send the chord's key-down as often
/// as it liked.
#[cfg(any(windows, test))]
pub(crate) fn hot_key_registrations(chord: Chord) -> Vec<(i32, u32)> {
    use hot_key_mods::{ALT, CONTROL, SHIFT, WIN};
    let own = (if chord.ctrl { CONTROL } else { 0 })
        | (if chord.alt { ALT } else { 0 })
        | (if chord.shift { SHIFT } else { 0 });
    let lacking = (CONTROL | ALT | SHIFT | WIN) & !own;
    std::iter::once(0)
        .chain((1..=lacking).filter(|extra| extra & !lacking == 0))
        .zip(1..)
        .map(|(extra, id)| (id, own | extra))
        .collect()
}

/// Whether a `WM_HOTKEY` whose id (its `wParam`) is `id` is one of the
/// panic key's live registrations `ids` (Windows' own have negative ids).
#[cfg(any(windows, test))]
fn is_ours(id: usize, ids: &[i32]) -> bool {
    ids.iter()
        .any(|&ours| usize::try_from(ours).is_ok_and(|ours| ours == id))
}

/// Windows' error for a hot key another program holds
/// (`ERROR_HOTKEY_ALREADY_REGISTERED`).
#[cfg(any(windows, test))]
const HOT_KEY_TAKEN: u32 = 1409;

/// Register `chord`'s hot keys ([`hot_key_registrations`]) with `register`
/// (`RegisterHotKey` on the hook's thread: `Ok`, or Windows' error code):
/// what the hot key became, and the ids that live. The chord itself comes
/// first; where Windows refuses it the hot key is not used at all
/// ([`HotKey::Taken`], [`HotKey::Failed`]) and nothing more is registered,
/// as the others only stand in for it while a key is held. Any other one
/// refused takes nothing from the rest ([`HotKey::Partly`]).
#[cfg(any(windows, test))]
fn register_all(
    chord: Chord,
    mut register: impl FnMut(i32, u32) -> Result<(), u32>,
) -> (HotKey, Vec<i32>) {
    let mut wanted = hot_key_registrations(chord).into_iter();
    let Some((id, own)) = wanted.next() else {
        return (HotKey::Failed, Vec::new());
    };
    if let Err(error) = register(id, own) {
        tracing::warn!(
            error = %std::io::Error::from_raw_os_error(error as i32),
            "the panic key is not a system hot key: it relies on the keyboard hook alone"
        );
        let hot_key = if error == HOT_KEY_TAKEN {
            HotKey::Taken
        } else {
            HotKey::Failed
        };
        return (hot_key, Vec::new());
    }
    let mut ids = vec![id];
    let mut refused = 0u16;
    for (id, modifiers) in wanted {
        match register(id, modifiers) {
            Ok(()) => ids.push(id),
            Err(_) => refused |= 1 << ((modifiers & !own) & 0xf),
        }
    }
    if refused == 0 {
        return (HotKey::Registered, ids);
    }
    tracing::warn!(
        held = %refused_names(refused),
        "the panic key's system hot key is not registered with these keys held as well"
    );
    (HotKey::Partly(refused), ids)
}

/// The extra modifiers of each refused registration ([`HotKey::Partly`]),
/// as a row names them: "Win, Shift+Win".
fn refused_names(refused: u16) -> String {
    (1..16u32)
        .filter(|extra| refused & (1 << extra) != 0)
        .map(|extra| {
            hot_key_mods::NAMED
                .iter()
                .filter(|(bit, _)| extra & bit != 0)
                .map(|(_, name)| *name)
                .collect::<Vec<_>>()
                .join("+")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The readiness row "Panic key" (§B.8.7.4) from the key's `state` and its
/// system `hot_key`: bound where this system has one path (Linux) is green.
/// Bound on Windows warns in every case (a badge, never a failure), in words
/// that say which path is live and what it misses: with the system hot key,
/// that behind a window that runs as administrator only the hot key may see
/// the keys, and that it only ends sessions and is not yet tried on Windows,
/// so the row never presents it as a full second path (integration review,
/// hot-key-jammed-by-held-injected-key); with the keyboard hook alone, what
/// ends sessions in either host (the terminal host has no Stop button).
/// Not bound, or no longer watched (a thread of the watch ended), fails, as
/// before (badge only).
#[must_use]
pub fn probe(state: KeyState, hot_key: HotKey) -> tornect_core::unattended::readiness::Probe {
    use tornect_core::unattended::readiness::Probe;
    const MISSES: &str = "so it may do nothing while a window that runs as administrator is in \
         front (the Stop button, `tornect panic` and a terminal host's Ctrl-C still end sessions)";
    match (state, hot_key) {
        (KeyState::Bound, HotKey::NotApplicable) => Probe::Ok,
        (KeyState::Bound, HotKey::Registered) => Probe::Warn(
            "bound; behind a window that runs as administrator only its system shortcut may see \
             the keys, and that only ends sessions, as Stop does, without suspending unattended \
             access (not yet tried on Windows)"
                .to_owned(),
        ),
        (KeyState::Bound, HotKey::NotUsed) => {
            Probe::Warn(format!("bound to the keyboard hook only, {MISSES}"))
        }
        (KeyState::Bound, HotKey::Taken) => Probe::Warn(format!(
            "bound to the keyboard hook only: another program holds its keys as a shortcut, \
             {MISSES}"
        )),
        (KeyState::Bound, HotKey::Failed) => Probe::Warn(format!(
            "bound to the keyboard hook only: Windows refused it as a system hot key, {MISSES}"
        )),
        (KeyState::Bound, HotKey::Partly(refused)) => Probe::Warn(format!(
            "bound; its system shortcut, which only ends sessions (not yet tried on Windows), was \
             refused with {} held, so holding one of those can stop it behind a window that runs \
             as administrator",
            refused_names(refused)
        )),
        (KeyState::NotTried | KeyState::Unavailable, _) => Probe::Fail(state.row().to_owned()),
    }
}

/// The two paths of the panic key, tested on every system (premortem-windows-4).
#[cfg(test)]
mod hot_key_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use tornect_core::unattended::readiness::{MAX_PROBE_MESSAGE, Probe};

    use super::*;

    /// A callback that counts its calls.
    fn counter() -> (Pressed, Arc<AtomicUsize>) {
        let n = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&n);
        (
            Arc::new(move || {
                counted.fetch_add(1, Ordering::SeqCst);
            }),
            n,
        )
    }

    /// The reports at `ms` milliseconds from a start, through [`Pairing`]
    /// as the watcher's thread runs it (a tick when one is due, before the
    /// next report and at the end); the presses and ends made.
    fn run(reports: &[(Source, u64)]) -> (usize, usize) {
        let (pressed, presses) = counter();
        let (end, ends) = counter();
        let start = Instant::now();
        let mut pairing = Pairing::default();
        for (source, ms) in reports {
            let now = start + Duration::from_millis(*ms);
            if let Some(due) = pairing.due().filter(|due| *due <= now)
                && let Some(a) = pairing.tick(due)
            {
                act(a, &pressed, Some(&end));
            }
            for a in pairing.feed(*source, now) {
                act(a, &pressed, Some(&end));
            }
        }
        if let Some(due) = pairing.due()
            && let Some(a) = pairing.tick(due)
        {
            act(a, &pressed, Some(&end));
        }
        (presses.load(Ordering::SeqCst), ends.load(Ordering::SeqCst))
    }

    /// The hot key only ever ends sessions: it never makes a press, whose
    /// second within two seconds turns unattended access off; the hook
    /// always does. One physical press both report is one press, in either
    /// order.
    #[test]
    fn the_hot_key_only_ends_sessions_and_the_hook_counts() {
        use Source::{Hook, HotKey};
        for (reports, want) in [
            (&[(HotKey, 0), (HotKey, 700)][..], (0, 2)),
            (&[(Hook, 0), (Hook, 700)][..], (2, 0)),
            (&[(Hook, 0), (HotKey, 3)][..], (1, 0)),
            (&[(HotKey, 0), (Hook, 3)][..], (1, 0)),
            (
                &[(HotKey, 0), (Hook, 3), (Hook, 700), (HotKey, 702)][..],
                (2, 0),
            ),
            (&[(Hook, 0), (HotKey, 2), (HotKey, 700)][..], (1, 1)),
            (&[(HotKey, 0), (HotKey, 300), (HotKey, 600)][..], (0, 3)),
            (&[][..], (0, 0)),
        ] {
            assert_eq!(run(reports), want, "{reports:?}");
        }
    }

    /// A report is paired at the time it was made, not when the acting
    /// thread takes it: while a press runs slowly (a second press writes the
    /// store), the hot key's report of that same press waits in the channel,
    /// and must not become an end of its own (one press, one action).
    #[test]
    fn a_report_is_paired_when_it_was_made_not_when_it_is_taken() {
        let (tx, rx) = std::sync::mpsc::channel();
        let presses = Arc::new(AtomicUsize::new(0));
        let pressed: Pressed = {
            let presses = Arc::clone(&presses);
            Arc::new(move || {
                presses.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(PAIR_WITHIN * 3);
            })
        };
        let (end, ends) = counter();
        let made = Instant::now();
        tx.send((Source::Hook, made)).unwrap();
        tx.send((Source::HotKey, made + Duration::from_millis(2)))
            .unwrap();
        let acting =
            std::thread::spawn(move || deliver(&rx, &pressed, move || Some(Arc::clone(&end))));
        std::thread::sleep(PAIR_WITHIN * 6);
        drop(tx);
        acting.join().unwrap();
        assert_eq!(
            (presses.load(Ordering::SeqCst), ends.load(Ordering::SeqCst)),
            (1, 0),
            "(presses, ends)"
        );
    }

    /// The hot key's report waits [`PAIR_WITHIN`] for the hook's, no
    /// longer; without anything to end sessions with it does nothing.
    #[test]
    fn a_lone_hot_key_ends_sessions_after_the_pairing_wait() {
        let start = Instant::now();
        let mut pairing = Pairing::default();
        assert_eq!(pairing.feed(Source::HotKey, start), []);
        assert_eq!(pairing.due(), Some(start + PAIR_WITHIN));
        assert_eq!(pairing.tick(start + Duration::from_millis(99)), None);
        assert_eq!(pairing.tick(start + PAIR_WITHIN), Some(Act::EndOnly));
        assert_eq!(pairing.due(), None);
        assert_eq!(pairing.tick(start + Duration::from_secs(1)), None);
        let (pressed, presses) = counter();
        act(Act::EndOnly, &pressed, None);
        assert_eq!(presses.load(Ordering::SeqCst), 0);
    }

    /// The readiness row says which paths are live: the one this system has
    /// (Linux) is green; on Windows both, or the hook alone, warn and say
    /// why; unbound fails as before. No message is cut by the IPC decoder.
    #[test]
    fn the_row_says_which_paths_are_live() {
        assert_eq!(probe(KeyState::Bound, HotKey::NotApplicable), Probe::Ok);
        for (hot_key, says) in [
            (HotKey::Registered, "only its system shortcut"),
            (HotKey::NotUsed, "keyboard hook only, so"),
            (HotKey::Taken, "another program holds its keys"),
            (HotKey::Failed, "Windows refused it"),
        ] {
            let Probe::Warn(text) = probe(KeyState::Bound, hot_key) else {
                panic!("{hot_key:?} does not warn");
            };
            assert!(text.contains(says), "{text}");
            assert!(text.contains("administrator"), "{text}");
            assert!(text.chars().count() <= MAX_PROBE_MESSAGE, "{text}");
        }
        for state in [KeyState::NotTried, KeyState::Unavailable] {
            assert_eq!(
                probe(state, HotKey::Registered),
                Probe::Fail("Panic key: unavailable".to_owned())
            );
        }
    }

    /// `MOD_NOREPEAT` (windows-sys 0.61.2): auto-repeat yields no further
    /// `WM_HOTKEY`.
    const NOREPEAT: u32 = 0x4000;

    /// What Windows does at a key-down of the chord's key, as these tests
    /// model it (NEEDS-DEVICE(windows)): it posts `WM_HOTKEY` for the
    /// registration whose modifiers are exactly those the system's key
    /// state has `down`, physical and injected alike, unless that
    /// registration has `MOD_NOREPEAT` and the key was down already
    /// (`repeat`: auto-repeat, or the owner's key-down over the same key a
    /// viewer injected and still holds). The id it posts.
    fn windows_posts(registrations: &[(i32, u32)], down: u32, repeat: bool) -> Option<i32> {
        registrations
            .iter()
            .find(|(_, mods)| mods & !NOREPEAT == down && !(repeat && mods & NOREPEAT != 0))
            .map(|(id, _)| *id)
    }

    /// The chords a setting can name: two modifiers (the default), one,
    /// three, and one with Shift.
    const CHORDS: [&str; 5] = [
        "Ctrl+Alt+End",
        "Ctrl+End",
        "Alt+F4",
        "Ctrl+Shift+F12",
        "Ctrl+Alt+Shift+Pause",
    ];

    /// The chord's own modifiers, as `RegisterHotKey` names them.
    fn own_mods(chord: &Chord) -> u32 {
        use super::hot_key_mods::{ALT, CONTROL, SHIFT};
        (if chord.ctrl { CONTROL } else { 0 })
            | (if chord.alt { ALT } else { 0 })
            | (if chord.shift { SHIFT } else { 0 })
    }

    /// hot-key-jammed-by-held-injected-key (a): a Control session's viewer
    /// holds an injected modifier (Shift, Win, or Ctrl or Alt where the
    /// chord lacks it; either side, and AltGr, are the same flags to
    /// Windows) and never lets go. The owner's physical chord must still
    /// reach a registration, end-only; with nothing held, the chord's own.
    /// A key-down missing one of the chord's modifiers reaches none.
    #[test]
    fn a_held_injected_modifier_cannot_keep_the_hot_key_from_firing() {
        use super::hot_key_mods::{ALT, CONTROL, SHIFT, WIN};
        for text in CHORDS {
            let chord = Chord::parse(text).unwrap();
            let registrations = hot_key_registrations(chord);
            let ids: Vec<i32> = registrations.iter().map(|(id, _)| *id).collect();
            let own = own_mods(&chord);
            for held in 0..=(CONTROL | ALT | SHIFT | WIN) {
                let posted = windows_posts(&registrations, own | held, false);
                assert!(
                    posted.is_some_and(|id| is_ours(usize::try_from(id).unwrap(), &ids)),
                    "{text} with {held:#x} held as well: no WM_HOTKEY ({registrations:?})"
                );
                if held & !own == 0 {
                    assert_eq!(posted, Some(1), "{text}: the chord's own registration");
                }
            }
            for missing in [CONTROL, ALT, SHIFT] {
                if own & missing != 0 {
                    assert_eq!(
                        windows_posts(&registrations, own & !missing, false),
                        None,
                        "{text} without {missing:#x} matched"
                    );
                }
            }
        }
    }

    /// hot-key-jammed-by-held-injected-key (b): the viewer holds an
    /// injected End down (alone or with modifiers) and never lets go; to
    /// Windows the owner's End is then a repeat (NEEDS-DEVICE(windows)).
    /// The owner's chord must still reach a registration: none drops a
    /// repeat.
    #[test]
    fn a_held_injected_end_cannot_swallow_the_owners_end() {
        use super::hot_key_mods::{ALT, CONTROL, SHIFT, WIN};
        for text in CHORDS {
            let chord = Chord::parse(text).unwrap();
            let registrations = hot_key_registrations(chord);
            let ids: Vec<i32> = registrations.iter().map(|(id, _)| *id).collect();
            let own = own_mods(&chord);
            for held in 0..=(CONTROL | ALT | SHIFT | WIN) {
                let posted = windows_posts(&registrations, own | held, true);
                assert!(
                    posted.is_some_and(|id| is_ours(usize::try_from(id).unwrap(), &ids)),
                    "{text}, its key held down, {held:#x} held as well: no WM_HOTKEY \
                     ({registrations:?})"
                );
            }
            assert!(
                registrations.iter().all(|(_, mods)| mods & NOREPEAT == 0),
                "{text}: {registrations:?}"
            );
        }
    }

    /// Without `MOD_NOREPEAT` a chord held down reports at each
    /// auto-repeat (after some 500 ms, then every 33 ms). Where the hook
    /// sees it too, in either order, only the hook's reports count and the
    /// hot key's add no end; where the hook is blind (a window that runs as
    /// administrator in front), the reports never press and end sessions
    /// at most once every [`PAIR_WITHIN`].
    #[test]
    fn a_held_chords_repeats_stay_end_only_and_paired() {
        use Source::{Hook, HotKey};
        let repeats: Vec<u64> = std::iter::once(0).chain((500..=2000).step_by(33)).collect();
        let mut both = Vec::new();
        for (i, &ms) in repeats.iter().enumerate() {
            if i % 2 == 0 {
                both.extend([(Hook, ms), (HotKey, ms + 1)]);
            } else {
                both.extend([(HotKey, ms), (Hook, ms + 1)]);
            }
        }
        assert_eq!(run(&both), (repeats.len(), 0), "hook and hot key");

        let blind: Vec<(Source, u64)> = repeats.iter().map(|&ms| (HotKey, ms)).collect();
        let (presses, ends) = run(&blind);
        assert_eq!(presses, 0, "the hot key pressed");
        let most = usize::try_from(2000 / PAIR_WITHIN.as_millis() + 1).unwrap();
        assert!((1..=most).contains(&ends), "{ends} ends");
    }

    /// A flood of the hot key's reports through the acting thread (a chord
    /// held for seconds, or a viewer's chords): the hook's press among them
    /// still acts, once; the ends stay at most one every [`PAIR_WITHIN`] of
    /// the reports' stamps; the thread ends with its senders.
    #[test]
    fn a_flood_of_hot_key_reports_neither_starves_the_hook_nor_multiplies_ends() {
        let (tx, rx) = std::sync::mpsc::channel();
        let (pressed, presses) = counter();
        let (end, ends) = counter();
        let start = Instant::now();
        for ms in 0..2000 {
            tx.send((Source::HotKey, start + Duration::from_millis(ms)))
                .unwrap();
            if ms == 1000 {
                tx.send((Source::Hook, start + Duration::from_millis(ms)))
                    .unwrap();
            }
        }
        drop(tx);
        let acting =
            std::thread::spawn(move || deliver(&rx, &pressed, move || Some(Arc::clone(&end))));
        acting.join().unwrap();
        assert_eq!(presses.load(Ordering::SeqCst), 1, "the hook's press");
        let ends = ends.load(Ordering::SeqCst);
        let most = usize::try_from(2000 / PAIR_WITHIN.as_millis() + 1).unwrap();
        assert!((1..=most).contains(&ends), "{ends} ends");
    }

    /// The registrations: the chord first, under id 1, then each superset
    /// of it by the modifiers it lacks, once, with distinct ids in
    /// Windows' range: four for Ctrl+Alt+End, eight for a chord of one
    /// modifier, two for one of three.
    #[test]
    fn the_chord_is_registered_with_each_set_of_the_modifiers_it_lacks() {
        use super::hot_key_mods::{ALT, CONTROL, SHIFT, WIN};
        let default = hot_key_registrations(Chord::parse("Ctrl+Alt+End").unwrap());
        let mods: Vec<u32> = default.iter().map(|(_, m)| m & !NOREPEAT).collect();
        assert_eq!(
            mods,
            [
                CONTROL | ALT,
                CONTROL | ALT | SHIFT,
                CONTROL | ALT | WIN,
                CONTROL | ALT | SHIFT | WIN
            ]
        );
        for (text, count) in CHORDS.iter().zip([4, 8, 8, 4, 2]) {
            let chord = Chord::parse(text).unwrap();
            let registrations = hot_key_registrations(chord);
            assert_eq!(registrations.len(), count, "{text}");
            let own = own_mods(&chord);
            let mut seen = std::collections::BTreeSet::new();
            for (i, (id, mods)) in registrations.iter().enumerate() {
                assert_eq!(*id, i32::try_from(i + 1).unwrap(), "{text}");
                assert!((0..=0xBFFF).contains(id));
                assert_eq!(mods & own, own, "{text}: {mods:#x} lacks its own");
                assert!(seen.insert(mods & !NOREPEAT), "{text}: {mods:#x} twice");
            }
        }
    }

    /// A `WM_HOTKEY` counts when its id is one of the live registrations;
    /// one Windows refused, Windows' own (negative ids) and any other do
    /// not. A refused registration takes nothing from the others; the
    /// chord itself refused registers nothing more.
    #[test]
    fn a_refused_registration_takes_nothing_from_the_others() {
        use super::hot_key_mods::WIN;
        let chord = Chord::parse("Ctrl+Alt+End").unwrap();
        let mut asked = Vec::new();
        let (hot_key, ids) = register_all(chord, |id, mods| {
            asked.push(id);
            if mods & WIN != 0 { Err(1408) } else { Ok(()) }
        });
        assert_eq!(asked, [1, 2, 3, 4]);
        assert_eq!(ids, [1, 2]);
        let HotKey::Partly(refused) = hot_key else {
            panic!("{hot_key:?}");
        };
        assert_eq!(refused_names(refused), "Win, Shift+Win");
        for id in [1, 2] {
            assert!(is_ours(id, &ids));
        }
        for id in [0, 3, 4, 5, usize::MAX, usize::MAX - 1] {
            assert!(!is_ours(id, &ids), "{id}");
        }

        let (hot_key, ids) = register_all(chord, |_, _| Ok(()));
        assert_eq!((hot_key, ids), (HotKey::Registered, vec![1, 2, 3, 4]));

        for (error, want) in [(HOT_KEY_TAKEN, HotKey::Taken), (5, HotKey::Failed)] {
            let mut asked = 0;
            let (hot_key, ids) = register_all(chord, |id, _| {
                asked += 1;
                if id == 1 { Err(error) } else { Ok(()) }
            });
            assert_eq!((hot_key, ids, asked), (want, Vec::new(), 1));
        }

        // The state keeps which ones were refused.
        set_hot_key(HotKey::Partly(refused));
        assert_eq!(super::hot_key(), HotKey::Partly(refused));
        set_hot_key(HotKey::NotApplicable);
    }

    /// The row of a hot key registered only in part warns and names what
    /// Windows refused, for every chord and every set refused, within what
    /// IPC keeps.
    #[test]
    fn the_row_names_the_keys_the_hot_key_was_refused_with() {
        for text in CHORDS {
            let chord = Chord::parse(text).unwrap();
            let count = hot_key_registrations(chord).len() - 1;
            // Without a set of modifiers beside the chord the loop below
            // checks nothing.
            assert!(count > 0, "{text}: nothing but the chord is registered");
            for failing in 1..(1u32 << count) {
                let (hot_key, _) = register_all(chord, |id, _| {
                    // The chord itself (id 1) registers; the others by `failing`.
                    let nth = u32::try_from(id).unwrap().saturating_sub(2);
                    if id > 1 && failing & (1 << nth) != 0 {
                        Err(1408)
                    } else {
                        Ok(())
                    }
                });
                let HotKey::Partly(refused) = hot_key else {
                    panic!("{text} {failing:#b}: {hot_key:?}");
                };
                let Probe::Warn(row) = probe(KeyState::Bound, hot_key) else {
                    panic!("{text} {failing:#b}: no warning");
                };
                assert!(row.contains(&refused_names(refused)), "{row}");
                assert!(row.contains("only ends sessions"), "{row}");
                assert!(row.chars().count() <= MAX_PROBE_MESSAGE, "{row}");
            }
        }
    }

    /// The integration review (hot-key-jammed-by-held-injected-key): the
    /// row never presents the system hot key as a full second path. Where
    /// it is registered, wholly or in part, the row warns (never fails)
    /// and says that it only ends sessions and is not yet tried on Windows.
    #[test]
    fn the_row_never_shows_the_hot_key_as_a_full_second_path() {
        for hot_key in [HotKey::Registered, HotKey::Partly(1 << hot_key_mods::WIN)] {
            let row = probe(KeyState::Bound, hot_key);
            let Probe::Warn(text) = &row else {
                panic!("{hot_key:?}: {row:?}");
            };
            for says in ["only ends sessions", "not yet tried on Windows"] {
                assert!(
                    text.contains(says),
                    "{hot_key:?} does not say {says}: {text}"
                );
            }
            assert!(text.chars().count() <= MAX_PROBE_MESSAGE, "{text}");
        }
    }

    /// The integration review (dead-hook-thread-keeps-row-green): when a
    /// thread of the watch ends, by returning or by a panic, the key is no
    /// longer bound, and the binding's own report, if it comes later, does
    /// not make it bound again; the row fails.
    #[test]
    fn a_watch_thread_that_ends_leaves_the_key_unavailable() {
        static RETURNS: AtomicU8 = AtomicU8::new(0);
        static PANICS: AtomicU8 = AtomicU8::new(0);
        for (cell, panics) in [(&RETURNS, false), (&PANICS, true)] {
            store_state(cell, KeyState::Bound);
            assert_eq!(load_state(cell), KeyState::Bound);
            let thread = std::thread::spawn(move || {
                let _stopped = Stopped {
                    thread: "test",
                    cell,
                };
                assert!(!panics, "a press panicked");
            });
            assert_eq!(thread.join().is_err(), panics);
            assert_eq!(load_state(cell), KeyState::Unavailable, "panics: {panics}");
            store_state(cell, KeyState::Bound);
            assert_eq!(load_state(cell), KeyState::Unavailable, "bound again");
            assert_eq!(
                probe(load_state(cell), HotKey::Registered),
                Probe::Fail("Panic key: unavailable".to_owned())
            );
        }
    }

    /// Both hosts show this row (the terminal host through `tornect
    /// unattended readiness`), and the terminal host has no Stop button: a
    /// warning names what ends sessions in either.
    #[test]
    fn the_hook_only_row_names_what_ends_sessions_in_both_hosts() {
        for hot_key in [HotKey::NotUsed, HotKey::Taken, HotKey::Failed] {
            let Probe::Warn(text) = probe(KeyState::Bound, hot_key) else {
                panic!("{hot_key:?} does not warn");
            };
            for way in ["Stop button", "`tornect panic`", "Ctrl-C"] {
                assert!(
                    text.contains(way),
                    "{hot_key:?} does not name {way}: {text}"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `security.panic_key` as the setting writes it: the default and its kind,
    /// any case and spacing; a chord without Ctrl or Alt, an unknown key or two
    /// keys are refused (the key is then not bound).
    #[test]
    fn the_chord_is_read_from_the_setting() {
        let chord = Chord::parse("Ctrl+Alt+End").unwrap();
        assert_eq!(
            chord,
            Chord {
                ctrl: true,
                alt: true,
                shift: false,
                key: Key::End
            }
        );
        assert_eq!(chord.portal_trigger(), "CTRL+ALT+End");
        assert_eq!(
            Chord::parse(" ctrl + shift + f12 ")
                .unwrap()
                .portal_trigger(),
            "CTRL+SHIFT+F12"
        );
        for bad in [
            "End",
            "Shift+End",
            "Ctrl+Alt+Q",
            "Ctrl+End+Home",
            "Ctrl+Alt",
            "Ctrl+F25",
        ] {
            assert!(Chord::parse(bad).is_err(), "{bad}");
        }
    }

    /// The chord's modifiers as the hook compares them.
    #[test]
    fn the_chord_names_its_modifier_bits() {
        let bits = |text: &str| Chord::parse(text).unwrap().modifier_bits();
        assert_eq!(bits("Ctrl+Alt+End"), Modifiers::CTRL | Modifiers::ALT);
        assert_eq!(bits("Ctrl+Shift+F12"), Modifiers::CTRL | Modifiers::SHIFT);
        assert_eq!(
            bits("Alt+Shift+Ctrl+Pause"),
            Modifiers::CTRL | Modifiers::ALT | Modifiers::SHIFT
        );
    }

    /// Audit B08: Ctrl+Alt+Del's key-ups happen on the secure desktop, which
    /// the hook never sees; afterwards the system has both keys up. A later
    /// Ctrl+End, or a bare End, is not the panic chord: the modifiers the
    /// system has up are forgotten. What the hook saw alone (the old rule)
    /// would have held Ctrl and Alt and pressed the panic key, twice for a
    /// double press, which turns unattended access off.
    #[test]
    fn a_modifier_let_go_on_the_secure_desktop_does_not_linger() {
        const WANT: u8 = Modifiers::CTRL | Modifiers::ALT;
        let mut mods = Modifiers::NONE;
        // Ctrl and Alt go down; Del switches to the secure desktop.
        mods.key(Modifiers::CTRL, true, false);
        mods.key(Modifiers::ALT, true, false);
        // Back on the desktop, Ctrl+End: the system has only Ctrl down.
        mods.key(Modifiers::CTRL, true, false);
        assert_ne!(mods.held(Modifiers::CTRL), WANT);
        assert_eq!(mods.held(Modifiers::CTRL), Modifiers::CTRL, "Alt forgotten");
        mods.key(Modifiers::CTRL, false, false);
        // A bare End, twice.
        assert_eq!(mods.held(0), 0);
        assert_eq!(mods.held(0), 0);

        // The same, nothing pressed between: a bare End is no chord.
        let mut mods = Modifiers::NONE;
        mods.key(Modifiers::CTRL, true, false);
        mods.key(Modifiers::ALT, true, false);
        assert_eq!(mods.held(0), 0);

        // The real chord still presses it, afterwards and before.
        mods.key(Modifiers::CTRL, true, false);
        mods.key(Modifiers::ALT, true, false);
        assert_eq!(mods.held(WANT), WANT);
        assert_eq!(mods.held(WANT), WANT, "held for a second press");
        let mut fresh = Modifiers::default();
        fresh.key(Modifiers::ALT, true, false);
        fresh.key(Modifiers::CTRL, true, false);
        assert_eq!(fresh.held(WANT | Modifiers::SHIFT), WANT);
        fresh.key(Modifiers::ALT, false, false);
        assert_eq!(fresh.held(WANT), Modifiers::CTRL, "a key-up the hook saw");
    }

    /// Only physical keys press the panic key, and injected input never holds
    /// it off: injected modifiers count for nothing, even with the system's
    /// key state down; injected key-ups, which put the system's state up,
    /// leave a physically held modifier counted until its next physical
    /// event.
    #[test]
    fn injected_modifiers_neither_press_nor_hold_off_the_panic_key() {
        const WANT: u8 = Modifiers::CTRL | Modifiers::ALT;
        let mut mods = Modifiers::NONE;
        mods.key(Modifiers::CTRL, true, true);
        mods.key(Modifiers::ALT, true, true);
        assert_eq!(mods.held(WANT), 0, "injected keys pressed it");

        let mut mods = Modifiers::NONE;
        mods.key(Modifiers::CTRL, true, false);
        mods.key(Modifiers::ALT, true, false);
        mods.key(Modifiers::CTRL, false, true);
        mods.key(Modifiers::ALT, false, true);
        assert_eq!(mods.held(0), WANT, "injected key-ups held it off");
        // Down again, injected, and up: still held physically.
        mods.key(Modifiers::ALT, true, true);
        mods.key(Modifiers::ALT, false, true);
        assert_eq!(mods.held(Modifiers::CTRL), WANT);
        // The next physical events decide again.
        mods.key(Modifiers::ALT, false, false);
        assert_eq!(mods.held(0), Modifiers::CTRL);
        mods.key(Modifiers::CTRL, true, false);
        assert_eq!(mods.held(0), 0, "the system has Ctrl up");
    }

    /// Audit B08, the case the system's key state cannot settle: Ctrl+Alt+Del
    /// leaves Ctrl and Alt stale, then a viewer's Ctrl+C and Alt+Tab
    /// (injected) put both out of the system state's reach. A bare End at the
    /// host would match the chord, and a double press turns unattended access
    /// off. The desktop switches of Ctrl+Alt+Del forget them first, so it
    /// does not; the chord pressed afresh still does, and injected input
    /// still never makes a modifier count.
    #[test]
    fn a_desktop_switch_forgets_modifiers_injected_input_kept_stale() {
        const WANT: u8 = Modifiers::CTRL | Modifiers::ALT;
        let viewer_copies_and_switches = |mods: &mut Modifiers| {
            for bit in [Modifiers::CTRL, Modifiers::ALT] {
                mods.key(bit, true, true);
                mods.key(bit, false, true);
            }
        };

        // Without the switches the hook would miss: what the reset fixes.
        let mut mods = Modifiers::NONE;
        mods.key(Modifiers::CTRL, true, false);
        mods.key(Modifiers::ALT, true, false);
        viewer_copies_and_switches(&mut mods);
        assert_eq!(mods.held(0), WANT, "the stale case the reset is for");

        // Ctrl and Alt go down; Del switches to the secure desktop, Cancel
        // switches back; the key-ups happened there.
        let mut mods = Modifiers::NONE;
        mods.key(Modifiers::CTRL, true, false);
        mods.key(Modifiers::ALT, true, false);
        mods.desktop_switched();
        mods.desktop_switched();
        viewer_copies_and_switches(&mut mods);
        assert_eq!(mods.held(0), 0, "a bare End pressed the panic key");
        assert_eq!(mods.held(0), 0, "a second bare End pressed it");
        mods.key(Modifiers::CTRL, true, false);
        assert_eq!(mods.held(Modifiers::CTRL), Modifiers::CTRL, "Ctrl+End");

        // Injected modifiers after a switch count for nothing.
        let mut mods = Modifiers::NONE;
        mods.desktop_switched();
        mods.key(Modifiers::CTRL, true, true);
        mods.key(Modifiers::ALT, true, true);
        assert_eq!(mods.held(WANT), 0);

        // The real chord, pressed after the switch, still presses it.
        let mut mods = Modifiers::NONE;
        mods.key(Modifiers::CTRL, true, false);
        mods.key(Modifiers::ALT, true, false);
        mods.desktop_switched();
        mods.key(Modifiers::CTRL, true, false);
        mods.key(Modifiers::ALT, true, false);
        assert_eq!(mods.held(WANT), WANT);
    }

    /// Without the portal (or a portal that does not list the shortcut back), the
    /// key is not bound and the readiness row says "Panic key: unavailable".
    #[test]
    fn unavailable_without_the_portal() {
        assert_eq!(
            portal_state(Err(
                "org.freedesktop.portal.GlobalShortcuts: no such interface".into()
            )),
            KeyState::Unavailable
        );
        assert_eq!(portal_state(Ok(false)), KeyState::Unavailable);
        assert_eq!(portal_state(Ok(true)), KeyState::Bound);
        assert_eq!(KeyState::Unavailable.row(), "Panic key: unavailable");
        assert_eq!(KeyState::NotTried.row(), "Panic key: unavailable");
        assert_eq!(KeyState::Bound.row(), "Panic key: bound");
    }
}
