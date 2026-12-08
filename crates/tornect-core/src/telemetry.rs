//! `tracing` setup shared by the CLI, the app and the test harnesses.
//!
//! There is no telemetry in the product sense (`docs/PLAN.md` §B.6: "No
//! telemetry"); this module only configures local logging.

use std::io::IsTerminal as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use tracing_appender::non_blocking::NonBlocking;
use tracing_subscriber::{
    EnvFilter, Layer as _, layer::SubscriberExt as _, util::SubscriberInitExt as _,
};

use crate::error::Result;

mod daily;

/// The development filter: the default of a debug build when neither
/// `TORNECT_LOG`, `RUST_LOG` nor `--log` names one ([`default_filter`]).
///
/// `zbus::proxy=error`: zbus warns five times at every Wayland portal start
/// that it could not cache the properties of the portal's request objects,
/// which is harmless and lands on the host's consent terminal.
pub const DEFAULT_FILTER: &str = "info,tornect=debug,tornect_core=debug,tornect_signal=debug,\
tornect_net=debug,tornect_proto=debug,tornect_session=debug,arti=warn,tor=warn,zbus::proxy=error";

/// The default of a release build: warnings and errors only, so the lines
/// `tornect host`, `connect` and `tor-check` print, and the questions they
/// ask on the same terminal, are not lost among timestamped debug lines.
/// `--log debug` brings the development detail back for a bug report.
/// `zbus::proxy=error` as in [`DEFAULT_FILTER`].
pub const RELEASE_DEFAULT_FILTER: &str = "warn,zbus::proxy=error";

/// The log file's filter when neither `TORNECT_LOG` nor `--log` names one
/// (audit core-storage-6), in every build: Tornect's own lines from `INFO`
/// up, every other crate's warnings and errors, so the file says what a
/// session did without the third-party detail. `zbus::proxy=error` as in
/// [`DEFAULT_FILTER`]. The file layer is filtered on its own, so this holds
/// under a quieter stderr filter (a release build's default included).
pub const FILE_DEFAULT_FILTER: &str = "warn,tornect=info,tornect_core=info,tornect_signal=info,\
tornect_net=info,tornect_proto=info,tornect_session=info,tornect_capture=info,tornect_codec=info,\
tornect_audio=info,tornect_input=info,tornect_platform=info,zbus::proxy=error";

/// The log files are named `tornect.<YYYY-MM-DD>.log` (the date in UTC).
pub const LOG_FILE_PREFIX: &str = "tornect";

/// See [`LOG_FILE_PREFIX`].
pub const LOG_FILE_SUFFIX: &str = "log";

/// How many daily log files are kept: one a day, and when a new one is
/// opened the oldest beyond this many are deleted (at the start, and at
/// each day's rotation).
pub const LOG_FILES_KEPT: usize = 7;

/// How many bytes of lines of every kind a day's log file takes (the
/// security review of 2026-12-06, finding C). The line that reaches it is
/// cut short there and followed by one line that says the file is full until
/// the day ends (00:00 UTC); from then on only Tornect's own warnings and
/// errors are written, into [`LOG_FILE_RESERVE`].
///
/// 20 MiB is about 130 000 lines: a day at the default filter writes a few
/// hundred kilobytes, and a day of `--log debug` for a bug report fits, while
/// a peer that can cause a line per attempt fills it and no more. With
/// [`LOG_FILES_KEPT`] files the folder holds at most
/// `7 × (20 + 2) MiB = 154 MiB` of log files.
pub const LOG_FILE_DAY_CAP: u64 = 20 * 1024 * 1024;

/// How many bytes a day's log file may take beyond [`LOG_FILE_DAY_CAP`] for
/// Tornect's own `WARN` and `ERROR` lines and the "full" line, so that the
/// reason for a later failure (the error at the next start after a flood)
/// still reaches the file: warnings may use all but the last
/// [`LOG_FILE_ERROR_RESERVE`], which only errors use.
pub const LOG_FILE_RESERVE: u64 = 2 * 1024 * 1024;

/// The part of [`LOG_FILE_RESERVE`] that only Tornect's own `ERROR` lines
/// use, so that a flood of warnings cannot take the last of it.
pub const LOG_FILE_ERROR_RESERVE: u64 = 512 * 1024;

/// The environment variable that, set to `1` (anything but `0`, `false`,
/// `no`, `off`, `n` or `f`), keeps no log file, as `--no-log-file` does.
pub const NO_LOG_FILE_ENV: &str = "TORNECT_NO_LOG_FILE";

/// Set once [`init`] installed a subscriber that writes a log file.
static FILE_LOG_ON: AtomicBool = AtomicBool::new(false);

/// Whether this process writes a log file: [`init`] was given a
/// [`LogOptions::file_dir`] and the file could be opened.
#[must_use]
pub fn file_log_on() -> bool {
    FILE_LOG_ON.load(Ordering::Relaxed)
}

/// The filter used when neither `TORNECT_LOG`, `RUST_LOG` nor `--log` names
/// one: [`DEFAULT_FILTER`] in a debug build, [`RELEASE_DEFAULT_FILTER`] in a
/// release build.
#[must_use]
pub fn default_filter() -> &'static str {
    if cfg!(debug_assertions) {
        DEFAULT_FILTER
    } else {
        RELEASE_DEFAULT_FILTER
    }
}

/// The fields whose values name a person, a device or a computer: a peer's
/// fingerprint or key, a pinned label or declared name, a Tornect ID or its
/// prefix, an onion address, a keystore nickname, a file or directory path
/// (under the home directory it names the account; a keystore path holds a
/// Tornect ID's prefix, FR2R-I6). The log writes `<redacted>` in their place
/// under every filter (`docs/PLAN.md` §B.6: no identifier in logs by
/// default; U3-L3: a filter set for more detail, `TORNECT_LOG`, `RUST_LOG`
/// or `--log`, keeps it); only the explicit opt-in
/// ([`LogOptions::identifiers`], [`IDENTIFIERS_ENV`]) writes them as they
/// are.
pub const SENSITIVE_FIELDS: [&str; 12] = [
    "peer",
    "device",
    "fingerprint",
    "label",
    "name",
    "host_name",
    "declared",
    "host",
    "address",
    "nickname",
    "path",
    "state_dir",
];

/// The environment variable that writes identifiers into the log when it is
/// `1`, as `--log-identifiers` does (U3-L3).
pub const IDENTIFIERS_ENV: &str = "TORNECT_LOG_IDENTIFIERS";

/// The log targets of the third-party network crates, whose own lines carry
/// IP addresses, ports, connection IDs or certificates (decision M1-83,
/// design `direct` §5.5): quinn-udp writes a failed send's destination
/// and source at `WARN`; quinn-proto remote addresses and connection IDs at
/// `DEBUG`/`TRACE`; rustls both certificates at `TRACE`, which with raw public
/// keys are the two device keys; the netlink crates, igd-next, crab_nat, the
/// HTTP stack and the XML parsers of the router protocols the same kind of
/// detail. Without the identifier opt-in every layer drops their events,
/// whatever the filter (`--log trace` included); fields cannot be redacted
/// inside a message text, so the events go whole.
///
/// `log`-crate events (rustls, the netlink crates, igd-next) reach tracing
/// through the `tracing-log` bridge that `init` installs, under their own
/// target, so the same rule drops them. A crate that touches the network
/// joins this list in the change that pins it (`docs/DEPENDENCIES.md`, the
/// "Logs addresses or keys?" column).
pub const QUIET_TARGETS: [&str; 13] = [
    "quinn",
    "quinn_proto",
    "quinn_udp",
    "rustls",
    "netdev",
    "netlink_",
    "igd_next",
    "crab_nat",
    "hyper",
    "hyper_util",
    "h2",
    "xmltree",
    "xml",
];

/// Whether `target` belongs to one of [`QUIET_TARGETS`]: the target itself,
/// a module below it (`rustls::client::tls13`), or, for the one entry that
/// ends in `_`, any target that starts with it (`netlink_sys`,
/// `netlink_packet_route`). `rustlsx` or `h2o` are not quiet.
#[must_use]
pub fn is_quiet_target(target: &str) -> bool {
    QUIET_TARGETS.iter().any(|quiet| {
        if quiet.ends_with('_') {
            target.starts_with(quiet)
        } else {
            target
                .strip_prefix(quiet)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"))
        }
    })
}

/// [`is_quiet_target`] of an event's or a span's target.
fn quiet(meta: &tracing::Metadata<'_>) -> bool {
    is_quiet_target(meta.target())
}

/// How the log writes an event's fields without the identifier opt-in: as
/// the default formatter does, but with the value of every field of
/// [`SENSITIVE_FIELDS`] replaced by `<redacted>`.
#[must_use]
pub fn redacting_fields()
-> impl for<'w> tracing_subscriber::fmt::FormatFields<'w> + Send + Sync + 'static {
    use tracing_subscriber::field::MakeExt as _;
    tracing_subscriber::fmt::format::debug_fn(|writer, field, value| {
        let name = field.name();
        if name == "message" {
            write!(writer, "{value:?}")
        } else if SENSITIVE_FIELDS.contains(&name) {
            write!(writer, "{name}=<redacted>")
        } else {
            write!(writer, "{name}={value:?}")
        }
    })
    .delimited(" ")
}

/// Whether an event may be written in full without the identifier opt-in
/// where fields cannot be redacted (the JSON lines): not when it carries a
/// field of [`SENSITIVE_FIELDS`] below `WARN`.
fn names_nobody(meta: &tracing::Metadata<'_>) -> bool {
    *meta.level() <= tracing::Level::WARN
        || !meta
            .fields()
            .iter()
            .any(|f| SENSITIVE_FIELDS.contains(&f.name()))
}

/// Logging options.
#[derive(Debug, Clone, Default)]
pub struct LogOptions {
    /// Filter directive (same syntax as `RUST_LOG`); `None` = env or
    /// [`default_filter`].
    pub filter: Option<String>,
    /// If set, also write a daily log file, `tornect.<date>.log`, into this
    /// directory (created private), keeping the last [`LOG_FILES_KEPT`], each
    /// at most [`LOG_FILE_DAY_CAP`] plus [`LOG_FILE_RESERVE`] bytes. Its
    /// filter is `TORNECT_LOG` or [`LogOptions::filter`], else
    /// [`FILE_DEFAULT_FILTER`]; its fields are always redacted and the
    /// [`QUIET_TARGETS`] always dropped, whatever
    /// [`LogOptions::identifiers`] says. A file that cannot be opened stops
    /// nothing: [`init`] warns on stderr and goes on without it.
    pub file_dir: Option<PathBuf>,
    /// Emit JSON lines on stderr instead of human-readable text.
    pub json: bool,
    /// Write the fields of [`SENSITIVE_FIELDS`] as they are
    /// (`--log-identifiers`; [`IDENTIFIERS_ENV`] = `1` does the same). Off,
    /// they are redacted whatever the filter.
    pub identifiers: bool,
}

/// Keeps the background log writer alive; drop it at the very end of `main`.
#[derive(Debug, Default)]
pub struct LogGuard {
    _file: Option<tracing_appender::non_blocking::WorkerGuard>,
    /// The log file's directory and why it could not be opened.
    file_failed: Option<(PathBuf, String)>,
}

impl LogGuard {
    /// Whether the subscriber this guard belongs to writes a log file.
    #[must_use]
    pub fn writes_a_file(&self) -> bool {
        self._file.is_some()
    }
}

/// Install the global subscriber. Calling it twice is harmless (the second call
/// is a no-op that still returns a guard).
pub fn init(opts: LogOptions) -> Result<LogGuard> {
    let ansi = std::io::stderr().is_terminal();
    let (subscriber, mut guard) = subscriber(
        opts,
        &|name| std::env::var(name).ok(),
        std::io::stderr,
        ansi,
    )?;
    // A second init (e.g. from tests) fails harmlessly.
    if subscriber.try_init().is_ok() && guard.writes_a_file() {
        FILE_LOG_ON.store(true, Ordering::Relaxed);
    }
    if let Some((dir, why)) = guard.file_failed.take() {
        tracing::warn!(path = %dir.display(), "no log file is kept this run: {why}");
    }
    Ok(guard)
}

/// What [`purge_log_files`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PurgedLogs {
    /// Daily log files deleted, or emptied (today's).
    pub purged: usize,
    /// Daily log files that could not be deleted or emptied (one an
    /// antivirus holds on Windows, a folder this account may not change):
    /// they are still there. A file another process deleted first, between
    /// the listing and the removal, is in neither count; one whose folder
    /// went away in that instant (the target of a folder link moved or
    /// unmounted, a drive or share no longer reachable) is counted here,
    /// since it is still there.
    pub failed: usize,
}

/// Delete this home's daily log files in `dir`, its log folder
/// ([`LogOptions::file_dir`]), and empty today's: Rotate ID calls it, since a
/// library's warning in them can name the start of the old Tornect ID (the
/// security review of 2026-12-06, note 3). How many files were deleted or
/// emptied, and how many could not be.
///
/// Only regular files directly in `dir` whose names are exactly a day's
/// (`tornect.<YYYY-MM-DD>.log`) are touched: never `sessions.log` or its
/// rotations, never a link in a file's place (nor what it points to). A
/// `dir` that is itself a link to a folder (the user moved the folder to
/// another disk) is gone through, since the writer writes through it (the
/// security review of followups-b2, note 4). Today's file (the UTC date, as
/// the writer names it) is emptied in place under its lock rather than
/// deleted, so a writer of this process or another that has it open goes on
/// writing into it. Lines already queued for the file when this runs are
/// written after it.
pub fn purge_log_files(dir: &std::path::Path) -> PurgedLogs {
    let mut purged = PurgedLogs::default();
    if !std::fs::metadata(dir).is_ok_and(|m| m.is_dir()) {
        return purged;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return purged;
    };
    let today = daily::file_name(time::OffsetDateTime::now_utc().date());
    let gone = |path: &std::path::Path| {
        std::fs::metadata(dir).is_ok_and(|m| m.is_dir())
            && std::fs::symlink_metadata(path)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    };
    for entry in entries.filter_map(std::result::Result::ok) {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !daily::is_daily_name(&name) || !entry.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let path = entry.path();
        #[cfg(test)]
        if let Some(hook) = BEFORE_REMOVAL.with(std::cell::Cell::get) {
            hook(&path);
        }
        let done = if name == today {
            daily::empty(&path)
        } else {
            std::fs::remove_file(&path)
        };
        match done {
            Ok(()) => purged.purged += 1,
            // Another process deleted it first (its prune at a change of
            // day): gone, as wanted, but not by this call. NotFound also
            // comes back when the folder itself went away in that instant
            // (the target of its link moved or unmounted; on Windows a drive
            // or share no longer reachable), and then the file is still
            // there: that is counted as failed.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && gone(&path) => {}
            Err(_) => purged.failed += 1,
        }
    }
    purged
}

#[cfg(test)]
thread_local! {
    /// Run by [`purge_log_files`] on a file's path just before it deletes or
    /// empties it: where a test plays another process that got there first.
    static BEFORE_REMOVAL: std::cell::Cell<Option<fn(&std::path::Path)>> =
        const { std::cell::Cell::new(None) };
}

/// The daily log file in `dir` ([`LogOptions::file_dir`]), or why it could
/// not be opened: an I/O error's kind only, since its text can quote the
/// path, which names the account.
fn log_file(dir: &std::path::Path) -> std::result::Result<daily::DailyFile, String> {
    crate::keystore::create_private_dir(dir).map_err(|e| match e {
        crate::error::CoreError::Io(e) => {
            format!("its directory could not be created ({})", e.kind())
        }
        _ => "its directory could not be created".to_owned(),
    })?;
    daily::DailyFile::open(
        dir,
        LOG_FILES_KEPT,
        daily::Limits::DEFAULT,
        Box::new(std::time::SystemTime::now),
    )
    .map_err(|e| format!("it could not be opened ({})", e.kind()))
}

/// The file layer's writer: each line goes to the background writer
/// ([`daily::DailyFile`]) behind one byte that says whether it may use the
/// day's reserve ([`daily::class_of`]).
#[derive(Clone)]
struct ClassifyingWriter(NonBlocking);

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for ClassifyingWriter {
    type Writer = Classified;

    fn make_writer(&'a self) -> Classified {
        Classified(self.0.clone(), daily::OTHER)
    }

    fn make_writer_for(&'a self, meta: &tracing::Metadata<'_>) -> Classified {
        Classified(self.0.clone(), daily::class_of(meta))
    }
}

/// One line's writer: the class byte, then the line, in one message (the
/// file layer writes each line with one `write_all`).
struct Classified(NonBlocking, u8);

impl std::io::Write for Classified {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut line = Vec::with_capacity(buf.len() + 1);
        line.push(self.1);
        line.extend_from_slice(buf);
        self.0.write_all(&line)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// What [`init`] installs, its lines written through `stderr` and the
/// environment read through `env`: the filter (`TORNECT_LOG`, else
/// `RUST_LOG`, else [`LogOptions::filter`], else [`default_filter`]; an
/// invalid one counts as unset) decides which events the stderr layer
/// writes, never whether they name anyone: that takes
/// [`LogOptions::identifiers`] or [`IDENTIFIERS_ENV`] = `1` (U3-L3). It is
/// that layer's own filter, not the subscriber's, so the file layer keeps
/// its own: `TORNECT_LOG`, else [`LogOptions::filter`], else
/// [`FILE_DEFAULT_FILTER`] (`RUST_LOG`, which other programs' users set,
/// does not make the kept file verbose). Without the opt-in, every stderr
/// layer also drops the events and spans of [`QUIET_TARGETS`]; the file
/// layer, which redacts its fields even with the opt-in, always drops them.
/// A log file that cannot be opened is left out and recorded in the guard.
fn subscriber<W>(
    opts: LogOptions,
    env: &dyn Fn(&str) -> Option<String>,
    stderr: W,
    ansi: bool,
) -> Result<(impl tracing::Subscriber + Send + Sync + 'static, LogGuard)>
where
    W: for<'w> tracing_subscriber::fmt::MakeWriter<'w> + Clone + Send + Sync + 'static,
{
    let valid = |f: &String| EnvFilter::try_new(f).is_ok();
    let file_directive = env("TORNECT_LOG")
        .filter(valid)
        .or_else(|| opts.filter.clone().filter(valid))
        .unwrap_or_else(|| FILE_DEFAULT_FILTER.to_owned());
    let chosen = env("TORNECT_LOG")
        .or_else(|| env("RUST_LOG"))
        .or(opts.filter)
        .filter(valid);
    let redact = !(opts.identifiers || env(IDENTIFIERS_ENV).as_deref() == Some("1"));
    let directive = chosen.unwrap_or_else(|| default_filter().to_owned());
    // The stderr layer's own filter (one of the three below is built): a
    // filter given to the subscriber would gate the file layer too.
    let filter = || EnvFilter::new(&directive);

    let text_layer = (!opts.json && !redact).then(|| {
        tracing_subscriber::fmt::layer()
            .with_writer(stderr.clone())
            .with_ansi(ansi)
            .with_target(true)
            .with_filter(filter())
    });
    let redacted_text_layer = (!opts.json && redact).then(|| {
        tracing_subscriber::fmt::layer()
            .fmt_fields(redacting_fields())
            .with_writer(stderr.clone())
            .with_ansi(ansi)
            .with_target(true)
            .with_filter(filter())
            .with_filter(tracing_subscriber::filter::filter_fn(|meta| !quiet(meta)))
    });
    let json_layer = opts.json.then(|| {
        tracing_subscriber::fmt::layer()
            .json()
            .with_writer(stderr)
            .with_target(true)
            .with_filter(filter())
            .with_filter(tracing_subscriber::filter::filter_fn(move |meta| {
                !redact || (names_nobody(meta) && !quiet(meta))
            }))
    });

    let mut guard = LogGuard::default();
    let appender = opts.file_dir.and_then(|dir| match log_file(&dir) {
        Ok(appender) => Some(appender),
        Err(why) => {
            guard.file_failed = Some((dir, why));
            None
        }
    });
    let file_layer = appender.map(|appender| {
        let (writer, g) = tracing_appender::non_blocking(appender);
        guard._file = Some(g);
        tracing_subscriber::fmt::layer()
            .fmt_fields(redacting_fields())
            .with_writer(ClassifyingWriter(writer))
            .with_ansi(false)
            .with_target(true)
            .with_filter(EnvFilter::new(&file_directive))
            .with_filter(tracing_subscriber::filter::filter_fn(|meta| !quiet(meta)))
    });

    let subscriber = tracing_subscriber::registry()
        .with(text_layer)
        .with(redacted_text_layer)
        .with(json_layer)
        .with(file_layer);
    Ok((subscriber, guard))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_twice_does_not_panic() {
        let dir = tempfile::tempdir().unwrap();
        let _g1 = init(LogOptions {
            filter: Some("debug".to_owned()),
            file_dir: Some(dir.path().join("logs")),
            json: false,
            identifiers: false,
        })
        .unwrap();
        let _g2 = init(LogOptions::default()).unwrap();
        tracing::info!("hello from the telemetry test");
        assert!(dir.path().join("logs").is_dir());
    }

    /// A writer that keeps what it is given.
    #[derive(Clone, Default)]
    struct Buffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Buffer {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    /// Every log file in `dir`, after the guard that flushes them is gone.
    fn files_in(dir: &std::path::Path, guard: LogGuard) -> String {
        drop(guard);
        let mut text = String::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if name.starts_with("tornect.") {
                text.push_str(&std::fs::read_to_string(path).unwrap());
            }
        }
        text
    }

    /// Audit core-storage-6: without a chosen filter the log file holds
    /// Tornect's own lines from `INFO` up and every other crate's warnings,
    /// under any stderr filter (a release build's default given here; a test
    /// build's default is the development one), and only the stderr layer
    /// follows `RUST_LOG`. `--log` or `TORNECT_LOG` set the file's filter
    /// too. (The security review of the final pass: each layer keeps its
    /// own filter; before, the stderr filter gated every layer: here
    /// `RUST_LOG` quieter than the file.)
    #[test]
    fn the_file_holds_our_info_and_every_warning_unless_a_filter_is_chosen() {
        let emit = || {
            tracing::callsite::rebuild_interest_cache();
            tracing::debug!(target: "tornect_session::host", "a debug line");
            tracing::info!(target: "tornect_signal::tor::node", "an info line");
            tracing::info!(target: "tornect::ui", "the app's info line");
            tracing::warn!(target: "tornect_signal::tor::node", "a warning");
            tracing::info!(target: "arti_client", "another crate's info line");
            tracing::warn!(target: "arti_client", "another crate's warning");
            tracing::warn!(target: "zbus::proxy", "Failed to populate properties cache");
        };
        let run = |filter: Option<&str>, env: &[(&str, &str)]| {
            let dir = tempfile::tempdir().unwrap();
            let logs = dir.path().join("logs");
            let stderr = Buffer::default();
            let writer = stderr.clone();
            let lookup = |name: &str| {
                env.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| (*v).to_owned())
            };
            let (subscriber, guard) = subscriber(
                LogOptions {
                    filter: filter.map(str::to_owned),
                    file_dir: Some(logs.clone()),
                    json: false,
                    identifiers: false,
                },
                &lookup,
                move || writer.clone(),
                false,
            )
            .unwrap();
            tracing::subscriber::with_default(subscriber, emit);
            (files_in(&logs, guard), stderr.text())
        };
        for (filter, env, stderr_info) in [
            (None, vec![], true),
            (None, vec![("RUST_LOG", RELEASE_DEFAULT_FILTER)], false),
            (None, vec![("RUST_LOG", "trace")], true),
            (None, vec![("TORNECT_LOG", "tornect=loud")], true),
        ] {
            let (file, said) = run(filter, &env);
            for line in [
                "an info line",
                "the app's info line",
                "a warning",
                "another crate's warning",
            ] {
                assert!(
                    file.contains(line),
                    "{filter:?} {env:?}: \"{line}\" missing:\n{file}"
                );
            }
            for line in [
                "a debug line",
                "another crate's info line",
                "Failed to populate",
            ] {
                assert!(
                    !file.contains(line),
                    "{filter:?} {env:?}: \"{line}\" kept:\n{file}"
                );
            }
            assert!(said.contains("a warning"), "{said}");
            assert_eq!(
                said.contains("an info line"),
                stderr_info,
                "{filter:?} {env:?}: {said}"
            );
        }
        for (filter, env) in [
            (Some("debug"), vec![]),
            (None, vec![("TORNECT_LOG", "debug")]),
            (Some("warn"), vec![("TORNECT_LOG", "debug")]),
        ] {
            let (file, _) = run(filter, &env);
            for line in ["a debug line", "an info line", "another crate's info line"] {
                assert!(
                    file.contains(line),
                    "{filter:?} {env:?}: \"{line}\" missing:\n{file}"
                );
            }
        }
        let (quiet, _) = run(Some("warn"), &[]);
        assert!(quiet.contains("a warning"), "{quiet}");
        assert!(!quiet.contains("an info line"), "{quiet}");
    }

    /// Audit core-storage-6: retention is bounded. Opening the log keeps at
    /// most seven daily files (today's included) and deletes the oldest;
    /// nothing else in the directory (the session log and its rotations)
    /// is touched.
    #[test]
    fn the_log_file_keeps_seven_days() {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        std::fs::create_dir(&logs).unwrap();
        for day in 1..=10 {
            let name = format!("tornect.2026-11-{day:02}.log");
            std::fs::write(logs.join(name), format!("day {day}\n")).unwrap();
            // Distinct creation times, oldest first.
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        for other in ["sessions.log", "sessions.log.1", "tornect-notes.txt"] {
            std::fs::write(logs.join(other), "kept\n").unwrap();
        }
        let (subscriber, guard) = subscriber(
            LogOptions {
                file_dir: Some(logs.clone()),
                ..LogOptions::default()
            },
            &|_| None,
            std::io::sink,
            false,
        )
        .unwrap();
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(target: "tornect_core::telemetry", "today's line");
        });
        let text = files_in(&logs, guard);
        assert!(text.contains("today's line"), "{text}");
        let mut kept: Vec<String> = std::fs::read_dir(&logs)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        kept.sort();
        let daily: Vec<&String> = kept
            .iter()
            .filter(|n| n.starts_with("tornect.") && n.ends_with(".log"))
            .collect();
        assert_eq!(daily.len(), 7, "{kept:?}");
        for gone in ["tornect.2026-11-01.log", "tornect.2026-11-04.log"] {
            assert!(!kept.iter().any(|n| n == gone), "{gone} kept: {kept:?}");
        }
        assert!(
            kept.iter().any(|n| n == "tornect.2026-11-10.log"),
            "{kept:?}"
        );
        for other in ["sessions.log", "sessions.log.1", "tornect-notes.txt"] {
            assert!(kept.iter().any(|n| n == other), "{other} deleted: {kept:?}");
        }
    }

    /// The security review of 2026-12-06, finding C: a flood of lines (here
    /// another crate's warnings, which the default filter keeps, 2 KiB each,
    /// 24 MiB in all) fills the day's file to [`LOG_FILE_DAY_CAP`] and no
    /// further; one line says it is full; a warning and an error of ours
    /// written afterwards are still kept, in the reserve; a flood of our own
    /// warnings cannot take the errors' part of the reserve, and a flood of
    /// our errors cannot take more than the reserve.
    #[test]
    fn a_flooded_log_file_stays_under_its_cap() {
        const MIB: u64 = 1024 * 1024;
        let payload = "x".repeat(2000);
        let run = || {
            let dir = tempfile::tempdir().unwrap();
            let logs = dir.path().join("logs");
            let (subscriber, guard) = subscriber(
                LogOptions {
                    file_dir: Some(logs.clone()),
                    ..LogOptions::default()
                },
                &|_| None,
                std::io::sink,
                false,
            )
            .unwrap();
            tracing::subscriber::with_default(subscriber, || {
                tracing::callsite::rebuild_interest_cache();
                for _ in 0..(24 * MIB / 2048) {
                    tracing::warn!(target: "arti_client", "flood {payload}");
                }
                tracing::warn!(target: "arti_client", "another crate's warning after the flood");
                tracing::info!(target: "tornect_signal::tor::listener", "our info after the flood");
                tracing::warn!(target: "tornect_signal::tor::listener", "our warning after the flood");
                tracing::error!(target: "tornect::host", "our error after the flood");
                for _ in 0..(2 * MIB / 2048) {
                    tracing::warn!(target: "tornect_signal::fsm::host", "our flood {payload}");
                }
                tracing::error!(target: "tornect_core::unattended", "our error after our warnings");
                for _ in 0..(MIB / 2048) {
                    tracing::error!(target: "tornect_session::host", "our errors {payload}");
                }
            });
            drop(guard);
            let mut files = Vec::new();
            for entry in std::fs::read_dir(&logs).unwrap() {
                let path = entry.unwrap().path();
                files.push(std::fs::read(path).unwrap());
            }
            files
        };
        let day = || time::OffsetDateTime::now_utc().date();
        let before = day();
        let mut files = run();
        if day() != before {
            // The run crossed midnight (UTC) and wrote two files: once more.
            files = run();
        }
        assert_eq!(files.len(), 1, "one day, one file");
        let file = String::from_utf8_lossy(&files[0]).into_owned();
        let size = files[0].len() as u64;
        assert!(
            size >= LOG_FILE_DAY_CAP,
            "{size} bytes: the flood did not fill the file"
        );
        assert!(
            size <= LOG_FILE_DAY_CAP + LOG_FILE_RESERVE,
            "{size} bytes, more than {} + {}",
            LOG_FILE_DAY_CAP,
            LOG_FILE_RESERVE
        );
        assert_eq!(
            file.matches("log file full for today").count(),
            1,
            "one line says the file is full"
        );
        for kept in [
            "our warning after the flood",
            "our error after the flood",
            "our error after our warnings",
        ] {
            assert!(file.contains(kept), "\"{kept}\" missing");
        }
        for left_out in [
            "another crate's warning after the flood",
            "our info after the flood",
        ] {
            assert!(!file.contains(left_out), "\"{left_out}\" kept past the cap");
        }
        let warnings_end = file.find("our error after our warnings").unwrap() as u64;
        assert!(
            warnings_end <= LOG_FILE_DAY_CAP + LOG_FILE_RESERVE - LOG_FILE_ERROR_RESERVE,
            "our warnings took the errors' reserve: they end at {warnings_end}"
        );
        assert!(
            file.contains("our errors"),
            "no error in the errors' reserve"
        );
    }

    /// The security review of 2026-12-06, note 3: Rotate ID's purge deletes
    /// the earlier days' files and empties today's, which the writer goes on
    /// writing into; `sessions.log`, other files and a link of a daily file's
    /// name (and what it points to) stay.
    #[test]
    fn purging_deletes_the_days_and_the_writer_goes_on() {
        let run = || {
            let dir = tempfile::tempdir().unwrap();
            let logs = dir.path().join("logs");
            let (subscriber, guard) = subscriber(
                LogOptions {
                    file_dir: Some(logs.clone()),
                    ..LogOptions::default()
                },
                &|_| None,
                std::io::sink,
                false,
            )
            .unwrap();
            for name in ["tornect.2026-11-01.log", "tornect.2026-11-02.log"] {
                std::fs::write(logs.join(name), "an old day naming tornect-abcdefgh\n").unwrap();
            }
            for name in ["sessions.log", "sessions.log.1", "tornect-notes.log"] {
                std::fs::write(logs.join(name), "kept\n").unwrap();
            }
            #[cfg(unix)]
            let outside = {
                let outside = dir.path().join("outside.log");
                std::fs::write(&outside, "outside\n").unwrap();
                std::os::unix::fs::symlink(&outside, logs.join("tornect.2026-10-01.log")).unwrap();
                outside
            };
            let today = logs.join(daily::file_name(time::OffsetDateTime::now_utc().date()));
            let purged = tracing::subscriber::with_default(subscriber, || {
                tracing::callsite::rebuild_interest_cache();
                tracing::warn!(target: "tor_hsservice", "a library's line naming tornect-abcdefgh");
                // The line is written by the background thread: wait for it.
                let waited = std::time::Instant::now();
                while !std::fs::read_to_string(&today)
                    .unwrap_or_default()
                    .contains("tornect-abcdefgh")
                {
                    assert!(waited.elapsed() < std::time::Duration::from_secs(10));
                    std::thread::yield_now();
                }
                let purged = purge_log_files(&logs);
                tracing::warn!(target: "tornect_core::telemetry", "a line after the purge");
                purged
            });
            drop(guard);
            let mut names: Vec<String> = std::fs::read_dir(&logs)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            let text = std::fs::read_to_string(&today).unwrap();
            for name in ["sessions.log", "sessions.log.1", "tornect-notes.log"] {
                assert_eq!(std::fs::read_to_string(logs.join(name)).unwrap(), "kept\n");
            }
            #[cfg(unix)]
            assert_eq!(std::fs::read_to_string(outside).unwrap(), "outside\n");
            (purged, names, text)
        };
        let day = || time::OffsetDateTime::now_utc().date();
        let before = day();
        let mut found = run();
        if day() != before {
            found = run();
        }
        let (purged, names, text) = found;
        assert_eq!(
            purged,
            PurgedLogs {
                purged: 3,
                failed: 0
            },
            "two old days deleted, today's emptied: {names:?}"
        );
        assert!(!text.contains("tornect-abcdefgh"), "{text}");
        assert!(
            text.contains("a line after the purge"),
            "the writer stopped: {text}"
        );
        for gone in ["tornect.2026-11-01.log", "tornect.2026-11-02.log"] {
            assert!(!names.iter().any(|n| n == gone), "{gone}: {names:?}");
        }
        #[cfg(unix)]
        assert!(
            names.iter().any(|n| n == "tornect.2026-10-01.log"),
            "{names:?}"
        );
    }

    /// The security review of followups-b2, note 4: a log folder that is a
    /// link (the user moved it to another disk) is purged through the link,
    /// as the writer writes through it; a link in a day's file's place, what
    /// it points to and every other name in the folder stay.
    #[cfg(unix)]
    #[test]
    fn purging_goes_through_a_log_folder_that_is_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("elsewhere");
        std::fs::create_dir(&real).unwrap();
        let logs = dir.path().join("logs");
        std::os::unix::fs::symlink(&real, &logs).unwrap();
        let old = ["tornect.2026-11-01.log", "tornect.2026-11-02.log"];
        for name in old {
            std::fs::write(real.join(name), "an old day naming tornect-abcdefgh\n").unwrap();
        }
        std::fs::write(real.join("sessions.log"), "kept\n").unwrap();
        let outside = dir.path().join("outside.log");
        std::fs::write(&outside, "outside\n").unwrap();
        std::os::unix::fs::symlink(&outside, real.join("tornect.2026-10-01.log")).unwrap();
        let purged = purge_log_files(&logs);
        assert_eq!(
            purged,
            PurgedLogs {
                purged: 2,
                failed: 0
            }
        );
        for name in old {
            assert!(!real.join(name).exists(), "{name} stayed");
        }
        assert!(real.join("tornect.2026-10-01.log").is_symlink());
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "outside\n");
        assert_eq!(
            std::fs::read_to_string(real.join("sessions.log")).unwrap(),
            "kept\n"
        );
        assert!(logs.is_symlink(), "the folder's link itself was touched");
    }

    /// The security review of followups-b2, note 4: a day's file that could
    /// not be deleted (here the folder may not be changed) is counted, so
    /// Rotate ID can say so.
    #[cfg(unix)]
    #[test]
    fn a_log_file_that_could_not_be_deleted_is_counted() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        std::fs::create_dir(&logs).unwrap();
        for name in ["tornect.2026-11-01.log", "tornect.2026-11-02.log"] {
            std::fs::write(logs.join(name), "an old day\n").unwrap();
        }
        std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o500)).unwrap();
        // An account that may change any folder (root) cannot run this.
        let probe = logs.join("probe");
        let refused = std::fs::write(&probe, "").is_err();
        let purged = refused.then(|| purge_log_files(&logs));
        std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o700)).unwrap();
        let Some(purged) = purged else {
            return;
        };
        assert_eq!(
            purged,
            PurgedLogs {
                purged: 0,
                failed: 2
            }
        );
    }

    /// The security review of followups-b3, note 6: a day's file another
    /// process deleted first (its prune at a change of day) between the
    /// listing and the removal is gone, as Rotate ID wants it, and is not
    /// counted as one the user must delete by hand; nor as one this call
    /// deleted. Today's file, which is emptied rather than deleted, the same.
    #[test]
    fn a_log_file_another_process_deleted_first_is_not_counted_as_failed() {
        struct Clear;
        impl Drop for Clear {
            fn drop(&mut self) {
                BEFORE_REMOVAL.with(|hook| hook.set(None));
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        std::fs::create_dir(&logs).unwrap();
        let today = daily::file_name(time::OffsetDateTime::now_utc().date());
        for name in ["tornect.2026-11-01.log", today.as_str()] {
            std::fs::write(logs.join(name), "a day\n").unwrap();
        }
        BEFORE_REMOVAL.with(|hook| {
            hook.set(Some(|path| std::fs::remove_file(path).unwrap()));
        });
        let _clear = Clear;
        assert_eq!(
            purge_log_files(&logs),
            PurgedLogs {
                purged: 0,
                failed: 0
            }
        );
        assert_eq!(std::fs::read_dir(&logs).unwrap().count(), 0);
    }

    /// The security review of followups-b4, note 3: a removal also fails
    /// with NotFound when the log folder itself goes away in the middle of
    /// the purge (here the target of the folder's link is moved away; on
    /// Windows, a drive or share no longer reachable). The files are still
    /// there, where the folder went, and are counted as left behind.
    #[cfg(unix)]
    #[test]
    fn a_log_folder_that_went_away_in_the_middle_of_the_purge_is_counted() {
        struct Clear;
        impl Drop for Clear {
            fn drop(&mut self) {
                BEFORE_REMOVAL.with(|hook| hook.set(None));
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("elsewhere");
        std::fs::create_dir(&real).unwrap();
        let today = daily::file_name(time::OffsetDateTime::now_utc().date());
        for name in ["tornect.2026-11-01.log", today.as_str()] {
            std::fs::write(real.join(name), "a day\n").unwrap();
        }
        let logs = dir.path().join("logs");
        std::os::unix::fs::symlink(&real, &logs).unwrap();
        BEFORE_REMOVAL.with(|hook| {
            hook.set(Some(|path| {
                let link = path.parent().unwrap();
                if let Ok(target) = std::fs::read_link(link) {
                    // Only the first call finds the target; the second's
                    // rename fails, as it should.
                    let _ = std::fs::rename(&target, target.with_file_name("moved"));
                }
            }));
        });
        let _clear = Clear;
        assert_eq!(
            purge_log_files(&logs),
            PurgedLogs {
                purged: 0,
                failed: 2
            }
        );
        assert_eq!(
            std::fs::read_dir(dir.path().join("moved")).unwrap().count(),
            2
        );
    }

    /// Audit core-storage-6 (g): a log file that cannot be opened (here its
    /// directory's place is taken by a file) stops nothing: the subscriber is
    /// built, the stderr lines are written, and the guard says no file is
    /// written.
    #[test]
    fn a_log_file_that_cannot_be_opened_stops_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let taken = dir.path().join("logs");
        std::fs::write(&taken, "not a directory").unwrap();
        let stderr = Buffer::default();
        let writer = stderr.clone();
        let built = subscriber(
            LogOptions {
                file_dir: Some(taken.join("inner")),
                ..LogOptions::default()
            },
            &|_| None,
            move || writer.clone(),
            false,
        );
        let (subscriber, guard) = built.expect("a log file that cannot be opened stops nothing");
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(target: "tornect_core::telemetry", "still said");
        });
        assert!(stderr.text().contains("still said"), "{}", stderr.text());
        assert!(format!("{guard:?}").contains("_file: None"), "{guard:?}");
    }

    /// Audit core-storage-6 (d): the log file names nobody, at the default
    /// filter, at `info` and at `debug`, with or without the identifier
    /// opt-in (which only the stderr lines follow): the fields of
    /// [`SENSITIVE_FIELDS`] read `<redacted>` whatever they hold, a Tornect
    /// ID, a device key, a fingerprint, a label, an IP address or a bridge
    /// line. The calls are the shapes our crates' `INFO` lines have
    /// (`every_info_line_of_ours_names_nobody` holds them to these).
    #[test]
    fn the_log_file_names_nobody_at_info_and_debug() {
        const ONION: &str = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwd";
        const KEY: &str = "3f2a91c077de0b14aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55aa55";
        const FINGERPRINT: &str = "3F2A-91C0-77DE";
        const BRIDGE: &str = "obfs4 192.0.2.7:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=x";
        let emit = || {
            tracing::callsite::rebuild_interest_cache();
            let device = format!("DeviceId({KEY})");
            tracing::info!(target: "tornect_signal::fsm::host", peer = ?device, label = %"Laptop of Wren", session = %"5e55", "session accepted");
            tracing::info!(target: "tornect_signal::fsm::host", peer = ?device, label = %"Laptop of Wren", "device paired");
            tracing::info!(target: "tornect_signal::fsm::host", peer = ?device, until = 99u64, "pairing refused: temp-banned");
            tracing::info!(target: "tornect_signal::fsm::client", host = %&ONION[..16], host_name = %"Office of Wren", "host paired");
            tracing::info!(target: "tornect_signal::tor::node", host = %&ONION[..16], port = 1, "connecting to host over Tor");
            tracing::info!(target: "tornect_signal::tor::node", address = %format!("{ONION}.onion"), nickname = %format!("tornect-{}", &ONION[..8]), "onion service launched");
            tracing::info!(target: "tornect_signal::tor::node", state_dir = %"/home/wren/.local/state/tornect/arti", "Tor client created");
            tracing::info!(target: "tornect::unattended", path = %"/home/wren/.local/state/tornect/ipc", "IPC endpoint listening");
            tracing::debug!(target: "tornect_signal::fsm::host", peer = ?device, fingerprint = %FINGERPRINT, declared = %"Laptop of Wren", name = %"Wren", "HELLO verified");
            tracing::debug!(target: "tornect_net::link", address = %"203.0.113.77:50417", device = %KEY, "direct candidate");
            tracing::debug!(target: "tornect_signal::tor::bridges", path = %BRIDGE, "bridge line read");
        };
        for identifiers in [false, true] {
            for filter in [None, Some("info"), Some("debug")] {
                let dir = tempfile::tempdir().unwrap();
                let logs = dir.path().join("logs");
                let (subscriber, guard) = subscriber(
                    LogOptions {
                        filter: filter.map(str::to_owned),
                        file_dir: Some(logs.clone()),
                        json: false,
                        identifiers,
                    },
                    &|_| None,
                    std::io::sink,
                    false,
                )
                .unwrap();
                tracing::subscriber::with_default(subscriber, emit);
                let file = files_in(&logs, guard);
                for said in [
                    "session accepted",
                    "device paired",
                    "host paired",
                    "onion service launched",
                    "IPC endpoint listening",
                    "peer=<redacted>",
                    "label=<redacted>",
                    "address=<redacted>",
                ] {
                    assert!(
                        file.contains(said),
                        "{filter:?} {identifiers}: \"{said}\" missing:\n{file}"
                    );
                }
                assert_eq!(
                    file.contains("HELLO verified"),
                    filter == Some("debug"),
                    "{filter:?} {identifiers}:\n{file}"
                );
                for secret in [
                    &ONION[..8],
                    &KEY[..8],
                    FINGERPRINT,
                    "Wren",
                    "203.0.113.77",
                    "192.0.2.7",
                    "obfs4",
                    "/home/",
                ] {
                    assert!(
                        !file.contains(secret),
                        "{filter:?} {identifiers}: \"{secret}\" in the file:\n{file}"
                    );
                }
            }
        }
    }

    /// Audit core-storage-6 (d): every `INFO` line our crates write reaches
    /// the log file now, so each one is held to what may be in it. A call's
    /// fields are named by [`SENSITIVE_FIELDS`] (redacted) or by this list
    /// of fields that hold no identifier (numbers, states, reasons, error
    /// texts the console writes as well); a message that interpolates a
    /// value is one of the few read and listed here. A new `info!` that
    /// names a field otherwise, or interpolates something new, fails here
    /// until it is read and added (or its value goes in a redacted field).
    #[test]
    fn every_info_line_of_ours_names_nobody() {
        const HARMLESS_FIELDS: &[&str] = &[
            "action_id",
            "admission",
            "after_ms",
            "budget",
            "bytes",
            "bytes_in",
            "bytes_out",
            "caps",
            "chat_in",
            "chat_out",
            "clip_in",
            "clip_out",
            "clipboard_refused",
            "code",
            "decoded",
            "dismissed",
            "dropped",
            "error",
            "files_in",
            "files_out",
            "height",
            "input",
            "keys_removed",
            "left_out",
            "locked",
            "logical",
            "skipped",
            "max_framerate",
            "max_handshakes",
            "max_live_circuits",
            "node",
            "ok",
            "op",
            "outcome",
            "paused",
            "popup",
            "port",
            "problem",
            "reachable",
            "reason",
            "remembered",
            // The keystore's sweep at its open: how many temporary files.
            "removed",
            "restore",
            "retired",
            "row",
            "rung",
            "session",
            "shared",
            "state",
            "state_removed",
            "unrecognized_files_removed",
            "until",
            "why",
            "width",
            // The direct path's give-up line (findings net-direct-5 and
            // net-direct-4): which side, and the link's counts and flags.
            "side",
            "os_errors",
            "os_too_large",
            "inner_errors",
            "v4_mapped_sends",
            "no_source",
            "send_gated",
            "gated",
            "quic_received",
            "requests_sent",
            "requests_received",
            "validated",
            "nominated",
            "dialled",
            "handshakes_refused",
            "established",
            "vpn_mode",
            "stun_no_name",
            // The viewer's punch timing in it (finding premortem-e2e-10).
            "tor_trip_ms",
            "host_candidates_ms",
            "srflx_in",
            "late_candidates",
        ];
        // `(file, message)`: messages with `{…}`, each read: a monitor's
        // number and count, a refused bind's length, a fixed notice.
        const READ_MESSAGES: &[(&str, &str)] = &[
            ("monitors.rs", "monitor shown {what} of={n} ({why})"),
            ("monitors.rs", "monitor shown {what} of={n}"),
            (
                "host.rs",
                "a media bind of {len} bytes: the viewer may run a different Tornect version",
            ),
            // `secure_screen::on_change`: one of two fixed notices.
            ("backend.rs", "{line}"),
        ];
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut sources = Vec::new();
        for top in ["crates", "apps"] {
            collect_sources(&root.join(top), &mut sources);
        }
        assert!(sources.len() > 50, "the workspace's sources were not found");
        let mut calls = 0;
        let mut problems = Vec::new();
        for path in sources {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let text = std::fs::read_to_string(&path).unwrap();
            // The tests of a file follow its code; test lines are not shipped.
            let code = text.split("\n#[cfg(test)]\nmod tests").next().unwrap();
            for args in info_calls(code) {
                calls += 1;
                let parts = split_args(&args);
                let Some(message_at) = parts.iter().position(|p| p.starts_with('"')) else {
                    problems.push(format!("{name}: no message in info!({args})"));
                    continue;
                };
                for field in &parts[..message_at] {
                    if field.starts_with("target:") || field.starts_with("parent:") {
                        problems.push(format!("{name}: a target of its own: {field}"));
                        continue;
                    }
                    let field_name = field
                        .split('=')
                        .next()
                        .unwrap()
                        .trim()
                        .trim_start_matches(['%', '?']);
                    if !SENSITIVE_FIELDS.contains(&field_name)
                        && !HARMLESS_FIELDS.contains(&field_name)
                    {
                        problems.push(format!("{name}: field `{field_name}` in info!({args})"));
                    }
                }
                let message = parts[message_at].trim_matches('"');
                let message = message
                    .replace("\\\n", "")
                    .replace("{{", "")
                    .replace("}}", "");
                let message: String = message.split_whitespace().collect::<Vec<_>>().join(" ");
                if message.contains('{')
                    && !READ_MESSAGES.contains(&(name.as_str(), message.as_str()))
                {
                    problems.push(format!("{name}: interpolated message \"{message}\""));
                }
            }
        }
        assert!(calls > 60, "only {calls} info! calls found");
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    /// Every `.rs` file under `dir`, skipping `tests` directories and
    /// `tests.rs` files.
    fn collect_sources(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir() {
                if name != "tests" && name != "target" {
                    collect_sources(&path, out);
                }
            } else if name.ends_with(".rs") && name != "tests.rs" && name != "test_support.rs" {
                out.push(path);
            }
        }
    }

    /// The argument text of every `info!(…)` in `code`.
    fn info_calls(code: &str) -> Vec<String> {
        let mut calls = Vec::new();
        let mut rest = code;
        while let Some(at) = rest.find("info!(") {
            let before = &rest[..at];
            rest = &rest[at + "info!(".len()..];
            // `info_span!` and identifiers ending in `info` are not calls.
            if before.ends_with(|c: char| c.is_alphanumeric() || c == '_') {
                continue;
            }
            let mut depth = 1;
            let mut in_string = false;
            let mut escaped = false;
            let mut end = rest.len();
            for (i, c) in rest.char_indices() {
                if in_string {
                    match (escaped, c) {
                        (true, _) => escaped = false,
                        (false, '\\') => escaped = true,
                        (false, '"') => in_string = false,
                        _ => {}
                    }
                    continue;
                }
                match c {
                    '"' => in_string = true,
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' => {
                        depth -= 1;
                        if depth == 0 {
                            end = i;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            calls.push(rest[..end].to_owned());
        }
        calls
    }

    /// `args` split at its top-level commas, each part trimmed.
    fn split_args(args: &str) -> Vec<String> {
        let mut parts = Vec::new();
        let mut current = String::new();
        let (mut depth, mut in_string, mut escaped) = (0, false, false);
        for c in args.chars() {
            if in_string {
                current.push(c);
                match (escaped, c) {
                    (true, _) => escaped = false,
                    (false, '\\') => escaped = true,
                    (false, '"') => in_string = false,
                    _ => {}
                }
                continue;
            }
            match c {
                '"' => in_string = true,
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth -= 1,
                ',' if depth == 0 => {
                    parts.push(current.trim().to_owned());
                    current.clear();
                    continue;
                }
                _ => {}
            }
            current.push(c);
        }
        if !current.trim().is_empty() {
            parts.push(current.trim().to_owned());
        }
        parts
    }

    /// The Wayland portal's zbus proxies print "Failed to populate properties
    /// cache via GetAll" (zbus 5.19, `src/proxy/mod.rs`, the only `warn!` of
    /// target `zbus::proxy`) five times at every portal start, onto the host's
    /// consent terminal. Both defaults drop that target's warnings and keep
    /// every other zbus warning; the development filter also keeps our own
    /// debug lines, the release one (final audit before the release) only
    /// our warnings, so the CLI's own lines and questions are not lost among
    /// log lines.
    #[test]
    fn the_default_filter_drops_only_the_zbus_proxy_cache_warning() {
        use std::sync::{Arc, Mutex};

        struct Seen(Arc<Mutex<Vec<String>>>);

        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Seen {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                let target = event.metadata().target().to_owned();
                self.0.lock().unwrap().push(target);
            }
        }

        for (filter, kept) in [
            (
                DEFAULT_FILTER,
                &[
                    "zbus::connection",
                    "tornect_session::host",
                    "tornect_signal::tor::node",
                    "tornect_signal::tor::node",
                ][..],
            ),
            (
                RELEASE_DEFAULT_FILTER,
                &["zbus::connection", "tornect_signal::tor::node"][..],
            ),
        ] {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let subscriber = tracing_subscriber::registry()
                .with(EnvFilter::new(filter))
                .with(Seen(Arc::clone(&seen)));
            tracing::subscriber::with_default(subscriber, || {
                tracing::warn!(target: "zbus::proxy", "Failed to populate properties cache via GetAll");
                tracing::warn!(target: "zbus::connection", "a connection warning");
                tracing::debug!(target: "tornect_session::host", "ours");
                tracing::info!(target: "tornect_signal::tor::node", "Tor client created");
                tracing::warn!(target: "tornect_signal::tor::node", "a warning of ours");
            });
            assert_eq!(*seen.lock().unwrap(), kept, "{filter}");
        }
        // Tests build with debug assertions: the development filter.
        assert_eq!(
            default_filter(),
            if cfg!(debug_assertions) {
                DEFAULT_FILTER
            } else {
                RELEASE_DEFAULT_FILTER
            }
        );
    }

    /// Under the default filter the log names nobody: the lines that carry a
    /// peer's fingerprint, a pinned label, a declared name, a Tornect ID's
    /// prefix, an onion address or a keystore nickname (the host's accepted
    /// session and pairing, the client's pairing and session, the Tor
    /// stream, the onion service's stop) are written with those values
    /// redacted, and still say what happened.
    #[test]
    fn the_default_log_names_nobody() {
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct Buffer(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let buffer = Buffer(Arc::new(Mutex::new(Vec::new())));
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::registry()
            .with(EnvFilter::new(DEFAULT_FILTER))
            .with(
                tracing_subscriber::fmt::layer()
                    .fmt_fields(redacting_fields())
                    .with_writer(move || writer.clone())
                    .with_ansi(false),
            );
        tracing::subscriber::with_default(subscriber, || {
            let device = "DeviceId(3f2a91c077de0b14)";
            tracing::info!(target: "tornect_signal::fsm::host", peer = ?device, label = %"Laptop", session = %"5e55", "session accepted");
            tracing::info!(target: "tornect_signal::fsm::host", peer = ?device, label = %"Laptop", "device paired");
            tracing::debug!(target: "tornect_signal::fsm::host", peer = ?device, paired = true, "HELLO verified");
            tracing::info!(target: "tornect_signal::fsm::client", host = %"abcdefgh", host_name = %"Office PC", "host paired");
            tracing::info!(target: "tornect_signal::fsm::client", host = %"abcdefgh", session = %"5e55", "session accepted");
            tracing::info!(target: "tornect_signal::tor::node", host = %"abcdefgh", port = 1, "connecting to host over Tor");
            tracing::info!(target: "tornect_signal::tor::listener", address = %"abcdefghijklmnop.onion", "onion service stopped");
            tracing::info!(target: "tornect_signal::tor::identity", nickname = %"tornect-host-abcdefgh", "installing host identity into Arti keystore");
        });
        let text = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        for said in [
            "session accepted",
            "device paired",
            "HELLO verified",
            "host paired",
            "connecting to host over Tor",
            "label=<redacted>",
            "peer=<redacted>",
            "session=5e55",
            "port=1",
        ] {
            assert!(text.contains(said), "\"{said}\" missing:\n{text}");
        }
        for secret in ["3f2a91c0", "Laptop", "abcdefgh", "Office PC", ".onion"] {
            assert!(!text.contains(secret), "\"{secret}\" in the log:\n{text}");
        }
    }

    /// U3-L3: over the layers [`init`] installs, a filter chosen for more
    /// detail (`--log`, `TORNECT_LOG`, `RUST_LOG`, even `info`) keeps the
    /// redaction; only the identifier opt-in (`--log-identifiers`, or
    /// `TORNECT_LOG_IDENTIFIERS=1`) writes names and addresses.
    #[test]
    fn a_chosen_filter_still_names_nobody() {
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct Buffer(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let logged = |opts: LogOptions, env: &[(&str, &str)]| -> String {
            let buffer = Buffer::default();
            let writer = buffer.clone();
            let env: Vec<(String, String)> = env
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            let lookup = |name: &str| env.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());
            let (subscriber, _guard) =
                subscriber(opts, &lookup, move || writer.clone(), false).unwrap();
            tracing::subscriber::with_default(subscriber, || {
                tracing::callsite::rebuild_interest_cache();
                tracing::info!(target: "tornect_signal::fsm::host", peer = ?"DeviceId(3f2a91c077de0b14)", label = %"Laptop", "session accepted");
                tracing::info!(target: "tornect_signal::tor::listener", address = %"abcdefghijklmnop.onion", "onion service stopped");
            });
            String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap()
        };
        let filter = |f: &str| LogOptions {
            filter: Some(f.to_owned()),
            ..LogOptions::default()
        };
        for (opts, env) in [
            (filter("info"), vec![]),
            (filter("debug"), vec![]),
            (LogOptions::default(), vec![("TORNECT_LOG", "info")]),
            (LogOptions::default(), vec![("RUST_LOG", "trace")]),
            (filter("tornect_signal=trace"), vec![(IDENTIFIERS_ENV, "0")]),
            (LogOptions::default(), vec![]),
        ] {
            let text = logged(opts.clone(), &env);
            for said in [
                "session accepted",
                "label=<redacted>",
                "onion service stopped",
            ] {
                assert!(
                    text.contains(said),
                    "{opts:?} {env:?}: \"{said}\" missing:\n{text}"
                );
            }
            for secret in ["3f2a91c0", "Laptop", ".onion"] {
                assert!(
                    !text.contains(secret),
                    "{opts:?} {env:?}: \"{secret}\" in:\n{text}"
                );
            }
        }
        for (opts, env) in [
            (
                LogOptions {
                    identifiers: true,
                    ..filter("info")
                },
                vec![],
            ),
            (LogOptions::default(), vec![(IDENTIFIERS_ENV, "1")]),
        ] {
            let text = logged(opts.clone(), &env);
            for said in ["3f2a91c0", "Laptop", "abcdefghijklmnop.onion"] {
                assert!(
                    text.contains(said),
                    "{opts:?} {env:?}: \"{said}\" missing:\n{text}"
                );
            }
        }
    }

    /// FR2R-I6: a path in a log field (under the home directory it names the
    /// account; a keystore path holds a Tornect ID's prefix) reads
    /// `<redacted>` under the default and a chosen filter, as the other
    /// identifying fields do, and the line still says what happened; a JSON
    /// line below WARN that carries one is left out. Only the identifier
    /// opt-in writes it as it is.
    #[test]
    fn a_path_field_is_redacted_without_the_opt_in() {
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct Buffer(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        const HOME: &str = "/home/account";
        let logged = |opts: LogOptions, env: &[(&str, &str)]| -> String {
            let buffer = Buffer::default();
            let writer = buffer.clone();
            let lookup = |name: &str| {
                env.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| (*v).to_owned())
            };
            let (subscriber, _guard) =
                subscriber(opts, &lookup, move || writer.clone(), false).unwrap();
            tracing::subscriber::with_default(subscriber, || {
                tracing::callsite::rebuild_interest_cache();
                tracing::info!(target: "tornect_core::session_log", path = %"/home/account/.local/state/tornect/sessions.log", "rotated sessions.log");
                tracing::debug!(target: "tornect_signal::tor::identity", path = %"/home/account/.local/state/tornect/arti/keystore/hss/tornect-abcdefgh/ks_hs_id.ed25519_expanded_private", "removing unrecognized keystore file");
                tracing::info!(target: "tornect_signal::tor::node", state_dir = %"/home/account/.local/state/tornect/arti", "Tor client created");
            });
            String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap()
        };
        for (opts, env) in [
            (LogOptions::default(), vec![]),
            (
                LogOptions {
                    filter: Some("trace".to_owned()),
                    ..LogOptions::default()
                },
                vec![],
            ),
            (LogOptions::default(), vec![("TORNECT_LOG", "debug")]),
        ] {
            let text = logged(opts.clone(), &env);
            for said in [
                "rotated sessions.log",
                "removing unrecognized keystore file",
                "Tor client created",
                "path=<redacted>",
                "state_dir=<redacted>",
            ] {
                assert!(
                    text.contains(said),
                    "{opts:?} {env:?}: \"{said}\" missing:\n{text}"
                );
            }
            for secret in [HOME, "abcdefgh"] {
                assert!(
                    !text.contains(secret),
                    "{opts:?} {env:?}: \"{secret}\" in:\n{text}"
                );
            }
        }
        let json = logged(
            LogOptions {
                json: true,
                ..LogOptions::default()
            },
            &[],
        );
        assert!(!json.contains(HOME), "{json}");
        for (opts, env) in [
            (
                LogOptions {
                    identifiers: true,
                    ..LogOptions::default()
                },
                vec![],
            ),
            (LogOptions::default(), vec![(IDENTIFIERS_ENV, "1")]),
            (
                LogOptions {
                    json: true,
                    identifiers: true,
                    ..LogOptions::default()
                },
                vec![],
            ),
        ] {
            let text = logged(opts.clone(), &env);
            for said in [
                "/home/account/.local/state/tornect/sessions.log",
                "tornect-abcdefgh",
                "/home/account/.local/state/tornect/arti",
            ] {
                assert!(
                    text.contains(said),
                    "{opts:?} {env:?}: \"{said}\" missing:\n{text}"
                );
            }
        }
    }

    #[test]
    fn quiet_targets_are_the_crates_and_their_modules() {
        for target in [
            "quinn",
            "quinn::endpoint",
            "quinn_proto::connection",
            "quinn_udp",
            "rustls::client::tls13",
            "rustls::server::tls13",
            "netdev",
            "netlink_sys",
            "netlink_packet_route::link",
            "netlink_packet_core",
            "igd_next::search",
            "crab_nat",
            "hyper::proto::h1",
            "hyper_util::client::legacy",
            "h2::codec",
            "xmltree",
            "xml::reader",
        ] {
            assert!(is_quiet_target(target), "{target} must be quiet");
        }
        for target in [
            "tornect_net::link",
            "tornect_signal::tor::node",
            "rustlsx",
            "quinnx::a",
            "h2o",
            "xmlsec",
            "netlink",
            "tor_proto::channel",
            "arti_client",
            "log",
            "",
        ] {
            assert!(!is_quiet_target(target), "{target} must not be quiet");
        }
    }

    /// Decision M1-83 (design `direct` §12.1 "Telemetry"): under `--log
    /// trace` and every other filter, without the identifier opt-in, the
    /// stderr layers (text and JSON) drop every event of [`QUIET_TARGETS`],
    /// `log`-crate records of rustls and igd-next sent through the
    /// `tracing-log` bridge included; Tornect's own lines still pass. With
    /// the opt-in they are kept.
    #[test]
    fn third_party_network_lines_are_dropped_without_the_opt_in() {
        use std::sync::{Arc, Mutex};
        use tracing_log::log::{self, Log as _};

        #[derive(Clone, Default)]
        struct Buffer(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        const PEER: &str = "203.0.113.77:50417";
        const KEY: &str = "3f2a91c077de0b14";
        let logged = |opts: LogOptions, env: &[(&str, &str)]| -> String {
            let buffer = Buffer::default();
            let writer = buffer.clone();
            let lookup = |name: &str| {
                env.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| (*v).to_owned())
            };
            let (subscriber, _guard) =
                subscriber(opts, &lookup, move || writer.clone(), false).unwrap();
            tracing::subscriber::with_default(subscriber, || {
                tracing::callsite::rebuild_interest_cache();
                tracing::warn!(target: "quinn_udp", "sendmsg error: Transmit: {{ destination: {PEER} }}");
                tracing::trace!(target: "quinn_proto::connection", "remote {PEER} cid {KEY}");
                tracing::debug!(target: "quinn::endpoint", "incoming from {PEER}");
                tracing::warn!(target: "netlink_packet_route::link", "unknown attribute of {PEER}");
                tracing::info!(target: "h2::codec", "frame from {PEER}");
                tracing::info!(target: "xml::reader", "element {PEER}");
                // The span's own fields never reach a line of ours either.
                let span = tracing::info_span!(target: "quinn", "connection", remote = %PEER);
                span.in_scope(|| tracing::info!(target: "tornect_net::link", "ours inside"));
                let bridge = tracing_log::LogTracer::new();
                for target in ["rustls::client::tls13", "igd_next::search"] {
                    bridge.log(
                        &log::Record::builder()
                            .target(target)
                            .level(log::Level::Trace)
                            .args(format_args!("certificate {KEY} from {PEER}"))
                            .build(),
                    );
                }
                bridge.log(
                    &log::Record::builder()
                        .target("tornect_net::bridged")
                        .level(log::Level::Info)
                        .args(format_args!("a bridged line of ours"))
                        .build(),
                );
                tracing::info!(target: "tornect_net::link", "direct path ready");
            });
            String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap()
        };
        let filter = |f: &str| LogOptions {
            filter: Some(f.to_owned()),
            ..LogOptions::default()
        };
        for (opts, env) in [
            (filter("trace"), vec![]),
            (LogOptions::default(), vec![("RUST_LOG", "trace")]),
            (
                LogOptions::default(),
                vec![("TORNECT_LOG", "quinn=trace,rustls=trace,trace")],
            ),
            (filter("trace"), vec![(IDENTIFIERS_ENV, "0")]),
            (LogOptions::default(), vec![]),
            (
                LogOptions {
                    json: true,
                    ..filter("trace")
                },
                vec![],
            ),
        ] {
            let text = logged(opts.clone(), &env);
            for said in ["direct path ready", "ours inside", "a bridged line of ours"] {
                assert!(
                    text.contains(said),
                    "{opts:?} {env:?}: \"{said}\" missing:\n{text}"
                );
            }
            for secret in ["203.0.113.77", "50417", KEY, "certificate", "sendmsg"] {
                assert!(
                    !text.contains(secret),
                    "{opts:?} {env:?}: \"{secret}\" in:\n{text}"
                );
            }
        }
        for (opts, env) in [
            (
                LogOptions {
                    identifiers: true,
                    ..filter("trace")
                },
                vec![],
            ),
            (filter("trace"), vec![(IDENTIFIERS_ENV, "1")]),
            (
                LogOptions {
                    identifiers: true,
                    json: true,
                    ..filter("trace")
                },
                vec![],
            ),
        ] {
            let text = logged(opts.clone(), &env);
            for said in [
                "sendmsg error",
                "cid 3f2a91c077de0b14",
                "incoming from",
                "unknown attribute",
                "frame from",
                "element",
                "direct path ready",
            ] {
                assert!(
                    text.contains(said),
                    "{opts:?} {env:?}: \"{said}\" missing:\n{text}"
                );
            }
            assert_eq!(
                text.matches("certificate 3f2a91c077de0b14 from").count(),
                2,
                "{opts:?} {env:?}: both bridged records kept:\n{text}"
            );
        }
    }

    /// The file log redacts its fields even with the identifier opt-in, so
    /// it drops the [`QUIET_TARGETS`] lines with and without it: a `WARN` of
    /// `quinn_udp` passes its `info` filter and would otherwise name the
    /// peer in the message text.
    #[test]
    fn the_file_log_never_keeps_third_party_network_lines() {
        for identifiers in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let logs = dir.path().join("logs");
            let (subscriber, guard) = subscriber(
                LogOptions {
                    filter: Some("trace".to_owned()),
                    file_dir: Some(logs.clone()),
                    json: false,
                    identifiers,
                },
                &|_| None,
                std::io::sink,
                false,
            )
            .unwrap();
            tracing::subscriber::with_default(subscriber, || {
                tracing::callsite::rebuild_interest_cache();
                tracing::warn!(target: "quinn_udp", "sendmsg error to 203.0.113.77:50417");
                tracing::warn!(target: "netlink_sys", "socket error near 203.0.113.77");
                tracing::warn!(target: "tornect_net::link", "a warning of ours");
            });
            drop(guard);
            let mut text = String::new();
            for entry in std::fs::read_dir(&logs).unwrap() {
                text.push_str(&std::fs::read_to_string(entry.unwrap().path()).unwrap());
            }
            assert!(text.contains("a warning of ours"), "{identifiers}: {text}");
            assert!(!text.contains("203.0.113.77"), "{identifiers}: {text}");
        }
    }
}
