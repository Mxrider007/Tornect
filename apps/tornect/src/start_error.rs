//! What a run that ends with an error says where no console shows it (audit
//! premortem-windows-1), and the log line a panic leaves.
//!
//! `tornect.exe` is a window-subsystem program on Windows: started by a
//! double-click, the Start menu or the start at sign-in, it has no console,
//! and the error `main` returns would be printed nowhere. There the error
//! goes, once, into the log file as one ERROR line and into one message box
//! titled [`TITLE`] (`tornect_platform::show_error_box`, which shows nothing
//! where no one could see it). With a console, or an output redirected to a
//! file or a pipe, the error is printed as before and no box opens. A run
//! that ends normally never shows one.
//!
//! What the box shows is this computer's own error only where nothing a
//! remote peer chose can be in it: the window's start (paths, keystore,
//! identities, `config.toml`, the graphics device). Another command's error
//! (`host`, `connect`, `open-link` with a link someone sent) may quote what
//! a peer or a link said, so its box gives the fixed sentence, how to read
//! the error (from a command prompt: it is written nowhere else) and the log
//! folder only. `config.toml`'s errors never quote the file's text, which
//! can hold a private bridge line (`tornect_core::error::TomlError`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use tornect_core::telemetry::LogGuard;

/// The message box's title.
pub const TITLE: &str = "Tornect could not start";

/// The box's first sentence, whatever failed.
pub const FIRST: &str = "Tornect stopped before it could start.";

/// At most this many characters of the error are shown (the rest is cut and
/// marked with "…"): the box has no documented limit, and a long chain would
/// push the log folder off the screen.
pub const MAX_DETAIL_CHARS: usize = 1000;

/// At most this many panics of one run are written to the log file: a
/// panic a remote peer could provoke over and over (in a task that does not
/// end the program) must not fill it.
pub const PANIC_LINES_KEPT: usize = 3;

/// At most this many characters of a panic's message reach the log line.
pub const MAX_PANIC_CHARS: usize = 300;

/// What `main` keeps while the run goes: the log's guard (dropped after the
/// error line was written), the log folder once the log file is kept, and
/// whether an error may be shown in full.
#[derive(Debug)]
pub struct Start {
    /// The log's background writer; dropped last.
    pub log: Option<LogGuard>,
    /// The folder of the log file, when this run keeps one.
    pub log_dir: Option<PathBuf>,
    /// Whether the error is this computer's own and may be shown: the window.
    pub detail: bool,
}

impl Default for Start {
    fn default() -> Self {
        // Before the command line is read, only this computer's own calls can
        // fail (the DLL search restriction).
        Self {
            log: None,
            log_dir: None,
            detail: true,
        }
    }
}

impl Start {
    /// Say how `result` ended where no console shows it: the log line, then
    /// the box (Windows). Nothing for a normal end or with a console.
    pub fn report(&self, result: &anyhow::Result<()>) {
        let Some(text) = box_text(result, error_output(), self.detail, self.log_dir.as_deref())
        else {
            return;
        };
        tracing::error!("{TITLE}: {}", log_line(&text));
        #[cfg(windows)]
        tornect_platform::show_error_box(TITLE, &text);
    }
}

/// Whether this process's error output reaches anyone (Windows: a console,
/// or a redirected file or pipe; elsewhere always).
fn error_output() -> bool {
    #[cfg(windows)]
    {
        tornect_platform::error_output()
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// The box's text for a run that ended with `result`: `None` for a normal
/// end, or where `error_output` reaches someone (the error is printed there).
/// With `detail`, the error chain, cleaned and cut ([`clean`]); without, the
/// fixed sentence and how to read the error (a command prompt): such an
/// error is written nowhere else, the log file included. Then the log
/// folder, as `tornect doctor` prints it.
#[must_use]
pub fn box_text(
    result: &anyhow::Result<()>,
    error_output: bool,
    detail: bool,
    log_dir: Option<&Path>,
) -> Option<String> {
    let error = result.as_ref().err()?;
    if error_output {
        return None;
    }
    let mut text = FIRST.to_owned();
    if detail {
        text.push_str("\n\nWhat went wrong:\n");
        text.push_str(&clean(&format!("{error:#}"), MAX_DETAIL_CHARS));
    } else {
        text.push_str(
            "\n\nStart tornect.exe from a command prompt, with the same arguments, to read what \
             went wrong there.",
        );
    }
    if let Some(dir) = log_dir {
        text.push_str("\n\n");
        text.push_str(FOLDER);
        text.push('\n');
        text.push_str(&clean(&dir.display().to_string(), MAX_DETAIL_CHARS));
    }
    Some(text)
}

/// The first line of the box's last paragraph, which names the log folder.
const FOLDER: &str = "The log files are in this folder:";

/// `text` with every control character (line breaks and tabs included)
/// made a space, cut to `max` characters with "…" at the cut.
#[must_use]
pub fn clean(text: &str, max: usize) -> String {
    let mut out: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max)
        .collect();
    if text.chars().nth(max).is_some() {
        out.push('…');
    }
    out
}

/// The box's text as one log line: its lines joined, without the paragraph
/// that names the log folder. The line is written into that folder, and the
/// folder is a path under the home, which names the account (the log
/// redacts such paths elsewhere, §B.6). The error, [`clean`]ed, has no line
/// break, so it cannot begin a paragraph of its own.
fn log_line(text: &str) -> String {
    text.split("\n\n")
        .filter(|paragraph| !paragraph.starts_with(FOLDER))
        .flat_map(|paragraph| paragraph.split('\n'))
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// How many panics this run has written to the log.
static PANICS_LOGGED: AtomicUsize = AtomicUsize::new(0);

/// Write each of the run's first [`PANIC_LINES_KEPT`] panics to the log as
/// one ERROR line ([`panic_line`]), then hand it to the hook that was there
/// (which prints it on the standard error, as before). No dialog for a
/// panic.
pub fn log_panics() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if PANICS_LOGGED.fetch_add(1, Ordering::Relaxed) < PANIC_LINES_KEPT {
            let at = info
                .location()
                .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()));
            tracing::error!("{}", panic_line(info.payload_as_str(), at.as_deref()));
        }
        previous(info);
    }));
}

/// A panic's log line: where, and its message, cleaned and cut to
/// [`MAX_PANIC_CHARS`]; nothing else.
#[must_use]
pub fn panic_line(message: Option<&str>, at: Option<&str>) -> String {
    format!(
        "panicked at {}: {}",
        at.unwrap_or("an unknown place"),
        clean(message.unwrap_or("(no message)"), MAX_PANIC_CHARS)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The window's start with `direct_port = 80` in `config.toml`, run
    /// through `ui::run` on a home of its own: it fails before any window
    /// or device is touched.
    fn bad_config_start() -> (tempfile::TempDir, tornect_core::Paths, anyhow::Result<()>) {
        let home = tempfile::tempdir().unwrap();
        let paths = tornect_core::Paths::from_home(home.path());
        std::fs::create_dir_all(paths.config_file().parent().unwrap()).unwrap();
        std::fs::write(paths.config_file(), "[network]\ndirect_port = 80\n").unwrap();
        let result = crate::ui::run(
            &paths,
            crate::ui::GuiOpts {
                source: tornect_session::Source::TestCard,
                host: true,
                bridges: None,
                preview: false,
                page: None,
                empty: false,
                sheet: None,
                theme: egui::Theme::Dark,
                link: None,
            },
            false,
        );
        (home, paths, result)
    }

    /// premortem-windows-1: the window refused by `config.toml` with no
    /// console says so in a box: the fixed sentence, the setting and why, and
    /// the log folder.
    #[test]
    fn a_config_error_without_a_console_is_shown_with_the_log_folder() {
        let (_home, paths, result) = bad_config_start();
        assert!(result.is_err(), "the window started with direct_port = 80");
        let text = box_text(&result, false, true, Some(&paths.log_dir)).expect("no box");
        assert!(text.starts_with(FIRST), "{text}");
        assert!(text.contains("network.direct_port (80) must be"), "{text}");
        assert!(
            text.ends_with(&format!(
                "The log files are in this folder:\n{}",
                paths.log_dir.display()
            )),
            "{text}"
        );
    }

    /// With a console (or a redirected output) the error is printed there,
    /// and a normal end never shows a box.
    #[test]
    fn a_console_or_a_normal_end_shows_no_box() {
        let (_home, paths, result) = bad_config_start();
        assert_eq!(box_text(&result, true, true, Some(&paths.log_dir)), None);
        for (output, detail) in [(false, true), (false, false), (true, true)] {
            assert_eq!(
                box_text(&Ok(()), output, detail, Some(&paths.log_dir)),
                None
            );
        }
    }

    /// Another command's error may quote what a peer or a link said: its box
    /// gives the fixed sentence, the way to read the error (a command
    /// prompt) and the log folder, never the error. Nothing writes that
    /// error to the log file either ([`Start::report`] logs the box's text),
    /// so the box never sends anyone there for it.
    #[test]
    fn an_error_that_may_quote_a_peer_is_not_shown() {
        let result: anyhow::Result<()> =
            Err(anyhow::anyhow!("the host said: <a peer's own words>"));
        let dir = Path::new("C:/Users/someone/AppData/Local/Tornect/logs");
        let text = box_text(&result, false, false, Some(dir)).unwrap();
        assert!(!text.contains("peer's own words"), "{text}");
        assert_eq!(
            text,
            format!(
                "{FIRST}\n\nStart tornect.exe from a command prompt, with the same arguments, to \
                 read what went wrong there.\n\nThe log files are in this folder:\n{}",
                dir.display()
            )
        );
        let text = box_text(&result, false, false, None).unwrap();
        assert!(!text.contains("peer's own words"), "{text}");
        assert!(text.contains("from a command prompt"), "{text}");
    }

    /// The error's control characters become spaces and a long chain is cut
    /// at [`MAX_DETAIL_CHARS`], so the log folder stays on the screen.
    #[test]
    fn the_shown_error_is_cleaned_and_cut() {
        let result: anyhow::Result<()> = Err(anyhow::anyhow!(
            "line one\r\nline\ttwo\u{1b}[31m\u{7}{}",
            "x".repeat(5000)
        ));
        let text = box_text(&result, false, true, None).unwrap();
        let shown = text.split("What went wrong:\n").nth(1).unwrap();
        assert!(shown.starts_with("line one  line two [31m "), "{shown:?}");
        assert!(!shown.chars().any(char::is_control), "{shown:?}");
        assert_eq!(
            shown.chars().count(),
            MAX_DETAIL_CHARS + 1,
            "cut, with the mark"
        );
        assert!(shown.ends_with('…'));
        assert_eq!(clean("short", 10), "short");
        assert_eq!(clean("0123456789", 10), "0123456789");
        assert_eq!(clean("0123456789A", 10), "0123456789…");
    }

    /// The log line is the box's text on one line, without the log folder:
    /// the line is written into that folder, and the folder names the
    /// account (a path under the home, which the log redacts elsewhere).
    #[test]
    fn the_log_line_is_the_box_on_one_line_without_the_folder() {
        let dir = Path::new("C:/Users/alice/AppData/Local/Tornect/logs");
        let result: anyhow::Result<()> = Err(anyhow::anyhow!("no keystore"));
        let text = box_text(&result, false, true, Some(dir)).unwrap();
        assert!(text.ends_with(&dir.display().to_string()), "{text}");
        let line = log_line(&text);
        assert!(
            !line.contains("alice"),
            "the log line names the account's folder: {line}"
        );
        assert_eq!(line, format!("{FIRST} What went wrong: no keystore"));
        let text = box_text(&result, false, false, Some(dir)).unwrap();
        assert_eq!(
            log_line(&text),
            format!(
                "{FIRST} Start tornect.exe from a command prompt, with the same arguments, to \
                 read what went wrong there."
            )
        );
    }

    /// A panic's line says where and what, cleaned and cut.
    #[test]
    fn a_panic_line_says_where_and_what() {
        assert_eq!(
            panic_line(Some("index out of bounds\nnext"), Some("src/x.rs:3:9")),
            "panicked at src/x.rs:3:9: index out of bounds next"
        );
        assert_eq!(
            panic_line(None, None),
            "panicked at an unknown place: (no message)"
        );
        let long = panic_line(Some(&"y".repeat(1000)), Some("a:1:1"));
        assert_eq!(
            long.chars().count(),
            "panicked at a:1:1: ".len() + MAX_PANIC_CHARS + 1
        );
    }
}
