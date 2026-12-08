//! A fake desktop portal on a D-Bus of its own (a private `dbus-daemon`),
//! for the tests that check, through ashpd and zbus as a session uses them,
//! which calls a portal session makes in which order, and the clipboard's
//! signals and pipes end to end. It answers `RemoteDesktop`, `ScreenCast`,
//! `Session` and (unless told not to) `Clipboard`, and records every method
//! call; on request also GNOME's `org.gnome.ScreenSaver`, whose lock screen
//! the tests put up and take down. The tests using it run with every `cargo test` (and so with `cargo
//! xtask verify`) wherever `dbus-daemon` is on the `PATH`, and pass without
//! checking anything where it is not ([`FakeBus::start`] gives `None`);
//! with `TORNECT_FAKE_BUS=1` set, a missing `dbus-daemon` fails them
//! instead, so a run that must prove them cannot skip them:
//!
//! ```text
//! TORNECT_FAKE_BUS=1 cargo test -p tornect-capture fake_bus
//! ```

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use ashpd::zbus::{
    self, ObjectPath, OwnedObjectPath, OwnedVariant, Variant, interface, message::Header,
};

const DESKTOP: &str = "/org/freedesktop/portal/desktop";
const CLIPBOARD: &str = "org.freedesktop.portal.Clipboard";
/// The restore token a `Start` returns when `SelectDevices` asked for
/// persistence, as a real portal does.
pub(super) const FRESH_TOKEN: &str = "fresh-token";

/// How the fake answers.
#[derive(Debug, Clone)]
pub(super) struct Script {
    /// Serve the `Clipboard` interface at all.
    pub(super) has_clipboard: bool,
    /// Answer `clipboard_enabled: true` to a `Start` after `RequestClipboard`.
    pub(super) clipboard_enabled: bool,
    /// How long `Start` takes to answer (a restore, or a person at the
    /// dialog).
    pub(super) start_delay: Duration,
    /// `Start`'s response code: 0 started, 1 declined at the dialog, 2
    /// failed. Only 0 carries results.
    pub(super) start_response: u32,
    /// Answer `Start` with results the caller cannot read (`devices` as a
    /// string): started at the desktop, an error here.
    pub(super) start_garbled: bool,
    /// Serve GNOME's `org.gnome.ScreenSaver` (its `GetActive` answers
    /// [`FakeBus::lock_screen`]'s last word, unlocked at first), as
    /// gnome-shell does; without it the name is not on the bus at all, as
    /// on a desktop that is not GNOME.
    pub(super) screen_saver: bool,
    /// `CreateSession` puts the lock screen up and fails (response 2), as
    /// GNOME's portal does when the screen locks while it is asked.
    pub(super) create_locks: bool,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            has_clipboard: true,
            clipboard_enabled: true,
            start_delay: Duration::ZERO,
            start_response: 0,
            start_garbled: false,
            screen_saver: false,
            create_locks: false,
        }
    }
}

/// What the fake saw.
#[derive(Debug, Default)]
struct Record {
    /// Method calls in order, as `Interface.Method` and what tells them apart.
    calls: Vec<String>,
    /// A `Clipboard` proxy read the interface's version (ashpd does at
    /// creation).
    clipboard_proxy: bool,
    requested_clipboard: bool,
    /// The path of the session `CreateSession` made.
    session: Option<String>,
    /// What `SelectionRead` answers.
    selection: Vec<u8>,
    /// What each paste got, by serial.
    pasted: Vec<(u32, Vec<u8>)>,
    /// The device types and the persistence `SelectDevices` asked for:
    /// `Start` grants those devices, and returns a restore token only with
    /// persistence.
    devices: Option<u32>,
    persist: Option<u32>,
    /// What `org.gnome.ScreenSaver.GetActive` answers.
    locked: bool,
    /// How often it was asked.
    lock_queries: usize,
}

type Shared = Arc<Mutex<Record>>;

fn lock(shared: &Shared) -> MutexGuard<'_, Record> {
    shared.lock().unwrap()
}

fn note(shared: &Shared, call: impl Into<String>) {
    lock(shared).calls.push(call.into());
}

/// The fake portal and its bus. Dropping it stops both.
pub(super) struct FakeBus {
    /// The bus address a [`super::portal::Setup`] connects to.
    pub(super) address: String,
    shared: Shared,
    connection: zbus::Connection,
    runtime: Option<tokio::runtime::Runtime>,
    daemon: Child,
    _dir: tempfile::TempDir,
}

impl FakeBus {
    /// Start a `dbus-daemon` and the fake portal on it; `None` where no
    /// `dbus-daemon` is on the `PATH` (the caller's test then checks
    /// nothing), unless `TORNECT_FAKE_BUS` is set, which makes that a
    /// failure.
    pub(super) fn start(script: Script) -> Option<Self> {
        let dir = tempfile::tempdir().unwrap();
        let listen = format!("unix:path={}", dir.path().join("bus").display());
        let spawned = Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address=1"])
            .arg(format!("--address={listen}"))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        let mut daemon = match spawned {
            Ok(daemon) => daemon,
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && std::env::var_os("TORNECT_FAKE_BUS").is_none() =>
            {
                return None;
            }
            Err(e) => panic!("dbus-daemon runs (the fake portal's tests need it on the PATH): {e}"),
        };
        let mut line = String::new();
        BufReader::new(daemon.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let address = line.trim().to_owned();
        assert!(address.starts_with("unix:"), "{address:?}");
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let shared = Shared::default();
        let connection = runtime
            .block_on(async {
                let mut builder = zbus::connection::Builder::address(address.as_str())
                    .name("org.freedesktop.portal.Desktop")
                    .serve_at(
                        DESKTOP,
                        Remote {
                            shared: Arc::clone(&shared),
                            script: script.clone(),
                        },
                    )
                    .serve_at(
                        DESKTOP,
                        Cast {
                            shared: Arc::clone(&shared),
                        },
                    );
                if script.has_clipboard {
                    builder = builder.serve_at(
                        DESKTOP,
                        Clip {
                            shared: Arc::clone(&shared),
                        },
                    );
                }
                if script.screen_saver {
                    builder = builder.name("org.gnome.ScreenSaver").serve_at(
                        "/org/gnome/ScreenSaver",
                        Saver {
                            shared: Arc::clone(&shared),
                        },
                    );
                }
                builder.build().await
            })
            .unwrap();
        Some(Self {
            address,
            shared,
            connection,
            runtime: Some(runtime),
            daemon,
            _dir: dir,
        })
    }

    /// The method calls so far.
    pub(super) fn calls(&self) -> Vec<String> {
        lock(&self.shared).calls.clone()
    }

    /// Whether a `Clipboard` proxy was made.
    pub(super) fn clipboard_proxy(&self) -> bool {
        lock(&self.shared).clipboard_proxy
    }

    /// The path of the session the portal made.
    pub(super) fn session(&self) -> String {
        lock(&self.shared).session.clone().expect("a session")
    }

    /// Put the lock screen up (`true`) or take it down, as
    /// `org.gnome.ScreenSaver.GetActive` reports it from now on.
    pub(super) fn lock_screen(&self, locked: bool) {
        lock(&self.shared).locked = locked;
    }

    /// How often the lock screen's state was asked for.
    pub(super) fn lock_queries(&self) -> usize {
        lock(&self.shared).lock_queries
    }

    /// What `SelectionRead` answers from now on.
    pub(super) fn select(&self, text: &str) {
        lock(&self.shared).selection = text.as_bytes().to_vec();
    }

    /// What the paste of `serial` got, once it has.
    pub(super) fn pasted(&self, serial: u32) -> Option<Vec<u8>> {
        lock(&self.shared)
            .pasted
            .iter()
            .find(|(s, _)| *s == serial)
            .map(|(_, bytes)| bytes.clone())
    }

    /// Announce a new owner of the clipboard to `session`.
    pub(super) fn owner_changed(&self, session: &str, mime_types: &[&str], session_is_owner: bool) {
        let mut options: HashMap<&str, Variant<'_>> = HashMap::new();
        options.insert("mime_types", Variant::from(mime_types.to_vec()));
        options.insert("session_is_owner", Variant::from(session_is_owner));
        let body = (ObjectPath::try_from(session).unwrap(), options);
        self.runtime()
            .block_on(self.connection.emit_signal(
                None::<&str>,
                DESKTOP,
                CLIPBOARD,
                "SelectionOwnerChanged",
                &body,
            ))
            .unwrap();
    }

    /// The desktop ends `session` itself (`Session.Closed`).
    pub(super) fn close_session(&self, session: &str) {
        let details: HashMap<&str, Variant<'_>> = HashMap::new();
        self.runtime()
            .block_on(self.connection.emit_signal(
                None::<&str>,
                session,
                "org.freedesktop.portal.Session",
                "Closed",
                &details,
            ))
            .unwrap();
    }

    /// Someone pastes what `session` set.
    pub(super) fn transfer(&self, session: &str, mime_type: &str, serial: u32) {
        let body = (ObjectPath::try_from(session).unwrap(), mime_type, serial);
        self.runtime()
            .block_on(self.connection.emit_signal(
                None::<&str>,
                DESKTOP,
                CLIPBOARD,
                "SelectionTransfer",
                &body,
            ))
            .unwrap();
    }

    fn runtime(&self) -> &tokio::runtime::Runtime {
        self.runtime.as_ref().unwrap()
    }

    /// Wait up to 5 s for `done`, checking every 10 ms.
    pub(super) fn wait_for(&self, what: &str, mut done: impl FnMut(&Self) -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !done(self) {
            assert!(
                std::time::Instant::now() < deadline,
                "{what}: not within 5 s; calls {:?}",
                self.calls()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for FakeBus {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
    }
}

/// `sender`'s unique name as portal paths spell it (`:1.42` is `1_42`).
fn sender_id(header: &Header<'_>) -> String {
    header
        .sender()
        .map(|s| s.trim_start_matches(':').replace('.', "_"))
        .unwrap_or_default()
}

/// A `u` option: ashpd's bitflags (`types`, `cursor_mode`) must reach the
/// portal as plain `u32`s, the signature the portal's XML gives them.
fn number(options: &HashMap<String, OwnedVariant>, key: &str) -> Option<u32> {
    match options.get(key).map(|v| &**v) {
        Some(Variant::U32(n)) => Some(*n),
        _ => None,
    }
}

/// A `b` option.
fn flag(options: &HashMap<String, OwnedVariant>, key: &str) -> Option<bool> {
    match options.get(key).map(|v| &**v) {
        Some(Variant::Bool(b)) => Some(*b),
        _ => None,
    }
}

fn text(options: &HashMap<String, OwnedVariant>, key: &str) -> Option<String> {
    match options.get(key).map(|v| &**v) {
        Some(Variant::Str(s)) => Some(s.as_str().to_owned()),
        _ => None,
    }
}

/// The path of the `Request` object a request-style call answers on.
fn request_path(
    header: &Header<'_>,
    options: &HashMap<String, OwnedVariant>,
) -> zbus::fdo::Result<OwnedObjectPath> {
    let token = text(options, "handle_token").unwrap_or_default();
    OwnedObjectPath::try_from(format!("{DESKTOP}/request/{}/{token}", sender_id(header)))
        .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
}

/// Answer a request-style call: the `Response` of its `Request` object
/// (`results`), sent before the method's reply, which is that object's path.
async fn respond(
    connection: &zbus::Connection,
    header: &Header<'_>,
    options: &HashMap<String, OwnedVariant>,
    results: HashMap<&str, Variant<'_>>,
) -> zbus::fdo::Result<OwnedObjectPath> {
    let path = request_path(header, options)?;
    emit_response(
        connection,
        header.sender().map(|s| s.to_string()),
        &path,
        0,
        results,
    )
    .await
    .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
    Ok(path)
}

/// Emit `Response(code, results)` on the request object `path`.
async fn emit_response(
    connection: &zbus::Connection,
    to: Option<String>,
    path: &OwnedObjectPath,
    code: u32,
    results: HashMap<&str, Variant<'_>>,
) -> zbus::Result<()> {
    connection
        .emit_signal(
            to,
            path,
            "org.freedesktop.portal.Request",
            "Response",
            &(code, results),
        )
        .await
}

fn null_fd() -> zbus::OwnedFd {
    OwnedFd::from(std::fs::File::open("/dev/null").unwrap()).into()
}

struct Remote {
    shared: Shared,
    script: Script,
}

#[interface(name = "org.freedesktop.portal.RemoteDesktop", crate = "ashpd::zbus")]
impl Remote {
    #[zbus(property, name = "version")]
    fn version(&self) -> u32 {
        2
    }

    #[zbus(property)]
    fn available_device_types(&self) -> u32 {
        3
    }

    async fn create_session(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
        options: HashMap<String, OwnedVariant>,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        note(&self.shared, "RemoteDesktop.CreateSession");
        if self.script.create_locks {
            lock(&self.shared).locked = true;
            let path = request_path(&header, &options)?;
            emit_response(
                connection,
                header.sender().map(|s| s.to_string()),
                &path,
                2,
                HashMap::new(),
            )
            .await
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
            return Ok(path);
        }
        let token = text(&options, "session_handle_token").unwrap_or_default();
        let session = format!("{DESKTOP}/session/{}/{token}", sender_id(&header));
        connection
            .object_server()
            .at(
                session.as_str(),
                PortalSession {
                    shared: Arc::clone(&self.shared),
                },
            )
            .await?;
        lock(&self.shared).session = Some(session.clone());
        let results = HashMap::from([("session_handle", Variant::from(session))]);
        respond(connection, &header, &options, results).await
    }

    async fn select_devices(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
        _session: OwnedObjectPath,
        options: HashMap<String, OwnedVariant>,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        let restore = text(&options, "restore_token");
        let types = number(&options, "types");
        let persist = number(&options, "persist_mode");
        note(
            &self.shared,
            format!(
                "RemoteDesktop.SelectDevices types={types:?} persist_mode={persist:?} \
                 restore={restore:?}"
            ),
        );
        {
            let mut record = lock(&self.shared);
            record.devices = types;
            record.persist = persist;
        }
        respond(connection, &header, &options, HashMap::new()).await
    }

    async fn start(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
        _session: OwnedObjectPath,
        _parent_window: String,
        options: HashMap<String, OwnedVariant>,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        note(&self.shared, "RemoteDesktop.Start");
        let code = self.script.start_response;
        let mut results = HashMap::new();
        if code == 0 {
            // The keys GNOME's portal sends for a monitor (xdg-desktop-portal
            // ScreenCast.xml, `streams`); ashpd 0.14 decodes them all.
            let stream = HashMap::from([
                ("id", Variant::from("0")),
                ("position", Variant::from((0i32, 0i32))),
                ("size", Variant::from((1280i32, 800i32))),
                ("source_type", Variant::from(1u32)),
            ]);
            let (devices, persist) = {
                let record = lock(&self.shared);
                (record.devices, record.persist)
            };
            results = HashMap::from([
                ("devices", Variant::from(devices.unwrap_or(0))),
                ("streams", Variant::from(vec![(42u32, stream)])),
            ]);
            if matches!(persist, Some(1 | 2)) {
                results.insert("restore_token", Variant::from(FRESH_TOKEN));
            }
            if lock(&self.shared).requested_clipboard {
                results.insert(
                    "clipboard_enabled",
                    Variant::from(self.script.clipboard_enabled),
                );
            }
            if self.script.start_garbled {
                results.insert("devices", Variant::from("three"));
            }
        }
        let path = request_path(&header, &options)?;
        let to = header.sender().map(|s| s.to_string());
        if self.script.start_delay.is_zero() {
            emit_response(connection, to, &path, code, results)
                .await
                .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
        } else {
            // As a desktop that restores, or shows its dialog: the reply
            // (the request's path) at once, the response later, unless the
            // session was closed meanwhile.
            let (connection, shared, delay) = (
                connection.clone(),
                Arc::clone(&self.shared),
                self.script.start_delay,
            );
            let reply_path = path.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                if lock(&shared).calls.iter().any(|c| c == "Session.Close") {
                    return;
                }
                lock(&shared)
                    .calls
                    .push("RemoteDesktop.Start answered".to_owned());
                let _ = emit_response(&connection, to, &reply_path, code, results).await;
            });
        }
        Ok(path)
    }

    fn notify_keyboard_keycode(
        &self,
        _session: OwnedObjectPath,
        _options: HashMap<String, OwnedVariant>,
        keycode: i32,
        state: u32,
    ) {
        note(
            &self.shared,
            format!("RemoteDesktop.NotifyKeyboardKeycode {keycode} {state}"),
        );
    }
}

struct Cast {
    shared: Shared,
}

#[interface(name = "org.freedesktop.portal.ScreenCast", crate = "ashpd::zbus")]
impl Cast {
    #[zbus(property, name = "version")]
    fn version(&self) -> u32 {
        4
    }

    async fn select_sources(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
        _session: OwnedObjectPath,
        options: HashMap<String, OwnedVariant>,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        let types = number(&options, "types");
        let cursor = number(&options, "cursor_mode");
        let multiple = flag(&options, "multiple");
        let persist = number(&options, "persist_mode");
        note(
            &self.shared,
            format!(
                "ScreenCast.SelectSources types={types:?} cursor_mode={cursor:?} \
                 multiple={multiple:?} persist_mode={persist:?}"
            ),
        );
        respond(connection, &header, &options, HashMap::new()).await
    }

    fn open_pipe_wire_remote(
        &self,
        _session: OwnedObjectPath,
        _options: HashMap<String, OwnedVariant>,
    ) -> zbus::OwnedFd {
        note(&self.shared, "ScreenCast.OpenPipeWireRemote");
        null_fd()
    }
}

struct PortalSession {
    shared: Shared,
}

#[interface(name = "org.freedesktop.portal.Session", crate = "ashpd::zbus")]
impl PortalSession {
    #[zbus(property, name = "version")]
    fn version(&self) -> u32 {
        1
    }

    fn close(&self) {
        note(&self.shared, "Session.Close");
    }
}

struct Saver {
    shared: Shared,
}

#[interface(name = "org.gnome.ScreenSaver", crate = "ashpd::zbus")]
impl Saver {
    fn get_active(&self) -> bool {
        let mut record = lock(&self.shared);
        record.lock_queries += 1;
        record.locked
    }
}

struct Clip {
    shared: Shared,
}

#[interface(name = "org.freedesktop.portal.Clipboard", crate = "ashpd::zbus")]
impl Clip {
    #[zbus(property, name = "version")]
    fn version(&self) -> u32 {
        lock(&self.shared).clipboard_proxy = true;
        1
    }

    fn request_clipboard(
        &self,
        _session: OwnedObjectPath,
        _options: HashMap<String, OwnedVariant>,
    ) {
        note(&self.shared, "Clipboard.RequestClipboard");
        lock(&self.shared).requested_clipboard = true;
    }

    fn set_selection(&self, _session: OwnedObjectPath, options: HashMap<String, OwnedVariant>) {
        let types = match options.get("mime_types").map(|v| &**v) {
            Some(Variant::Array(types)) => types
                .iter()
                .filter_map(|t| match t {
                    Variant::Str(s) => Some(s.as_str().to_owned()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join(","),
            _ => String::new(),
        };
        note(&self.shared, format!("Clipboard.SetSelection {types}"));
    }

    fn selection_read(&self, _session: OwnedObjectPath, mime_type: String) -> zbus::OwnedFd {
        note(&self.shared, format!("Clipboard.SelectionRead {mime_type}"));
        let (reader, mut writer) = std::io::pipe().unwrap();
        writer.write_all(&lock(&self.shared).selection).unwrap();
        OwnedFd::from(reader).into()
    }

    fn selection_write(&self, _session: OwnedObjectPath, serial: u32) -> zbus::OwnedFd {
        note(&self.shared, format!("Clipboard.SelectionWrite {serial}"));
        let (mut reader, writer) = std::io::pipe().unwrap();
        let shared = Arc::clone(&self.shared);
        std::thread::spawn(move || {
            let mut got = Vec::new();
            let _ = reader.read_to_end(&mut got);
            lock(&shared).pasted.push((serial, got));
        });
        OwnedFd::from(writer).into()
    }

    fn selection_write_done(&self, _session: OwnedObjectPath, serial: u32, success: bool) {
        note(
            &self.shared,
            format!("Clipboard.SelectionWriteDone {serial} {success}"),
        );
    }
}
