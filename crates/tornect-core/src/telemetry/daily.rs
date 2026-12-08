//! The daily log file behind [`super::LogOptions::file_dir`]: one file a day,
//! `tornect.<YYYY-MM-DD>.log` (the date in UTC), the last
//! [`super::LOG_FILES_KEPT`] kept, and a byte cap per day (the security
//! review of 2026-12-06, finding C): lines of every kind up to
//! [`super::LOG_FILE_DAY_CAP`], then one line that says the file is full,
//! then only Tornect's own warnings and errors, up to
//! [`super::LOG_FILE_RESERVE`] more.
//!
//! The count is the file's own size, read just before each line is written,
//! under an exclusive lock on the file, and one clock read per line picks
//! both the day's file and so the size that is counted. Hence:
//!
//! * a restart on the same day counts the file that is already there;
//! * at midnight a line is counted against the file it is written into,
//!   never against yesterday's (the old appender rolled by its own clock read
//!   at write time, which nothing here could share);
//! * two processes of one home (the window and a terminal host) writing the
//!   same file each count the other's lines, and the lock makes reading the
//!   size and writing one step, so the bound below holds for any number of
//!   processes. Where the file system refuses the lock, or another process
//!   holds it longer than [`LOCK_WAIT`] (one stopped in the middle of a
//!   line), each further process can pass the bound by one line per race.
//!
//! Bound: this writer never makes a day's file larger than
//! `LOG_FILE_DAY_CAP + LOG_FILE_RESERVE` (22 MiB); a file that is already
//! larger (an earlier build's) takes no more lines that day.

use std::borrow::Cow;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use time::{Date, OffsetDateTime};

/// The class byte a line carries from the file layer to [`DailyFile`]: a
/// line that may not use the reserve.
pub(super) const OTHER: u8 = 0;
/// A `WARN` line of Tornect's own crates.
pub(super) const OUR_WARN: u8 = 1;
/// An `ERROR` line of Tornect's own crates.
pub(super) const OUR_ERROR: u8 = 2;

/// The class of an event's line ([`OTHER`], [`OUR_WARN`], [`OUR_ERROR`]):
/// only Tornect's own crates' warnings and errors may use the reserve.
pub(super) fn class_of(meta: &tracing::Metadata<'_>) -> u8 {
    let target = meta.target();
    let ours =
        target == "tornect" || target.starts_with("tornect::") || target.starts_with("tornect_");
    match *meta.level() {
        tracing::Level::ERROR if ours => OUR_ERROR,
        tracing::Level::WARN if ours => OUR_WARN,
        _ => OTHER,
    }
}

/// The byte bounds of a day's file.
#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    /// Lines of every kind until the file reaches this size.
    pub(super) cap: u64,
    /// Beyond `cap`, room for the "full" line and the reserved classes.
    pub(super) reserve: u64,
    /// The last part of `reserve`, which only [`OUR_ERROR`] lines use.
    pub(super) error_reserve: u64,
}

impl Limits {
    /// What [`super::init`] uses.
    pub(super) const DEFAULT: Self = Self {
        cap: super::LOG_FILE_DAY_CAP,
        reserve: super::LOG_FILE_RESERVE,
        error_reserve: super::LOG_FILE_ERROR_RESERVE,
    };

    /// The size a line of `class` may bring the file to.
    fn ceiling(&self, class: u8) -> u64 {
        match class {
            OUR_ERROR => self.cap + self.reserve,
            OUR_WARN => self.cap + self.reserve - self.error_reserve,
            _ => self.cap,
        }
    }
}

/// Where [`DailyFile`] reads the time: the system clock, or a test's.
pub(super) type Clock = Box<dyn Fn() -> SystemTime + Send>;

/// How long a day's file that could not be opened (a full disk, no file
/// handle left, an antivirus holding it) stays closed before the next line
/// tries it again.
pub(super) const REOPEN_AFTER: Duration = Duration::from_secs(60);

/// How long a writer, or [`empty`], waits for the lock on a day's file that
/// another handle holds (another process's writer holds it for one line)
/// before it goes on without it, as where the file system refuses locks: a
/// process of this home stopped while it held the lock (a terminal host
/// suspended with Ctrl+Z in the middle of a line) must not stop every other
/// process's log thread, nor Rotate ID's purge (the security review of
/// followups-b2, note 6). A writer whose wait ran out tries the lock without
/// waiting at its next lines, until it takes it again. Each line is one
/// append, so lines written without the lock do not mix with another
/// process's; on Windows, where the lock is mandatory, a line or an emptying
/// tried without it fails while the holder keeps it.
pub(super) const LOCK_WAIT: Duration = Duration::from_millis(100);

/// The writer behind the file layer's background thread: each `write` is one
/// line, behind its class byte.
pub(super) struct DailyFile {
    dir: PathBuf,
    kept: usize,
    limits: Limits,
    clock: Clock,
    /// The day `file` belongs to.
    day: Date,
    /// `None` when the day's file could not be opened: its lines are dropped
    /// until it opens, tried again at most once each [`REOPEN_AFTER`].
    file: Option<File>,
    /// When `file` was last tried and could not be opened.
    tried: Option<SystemTime>,
    /// The last line's wait for the lock ran out: the next one does not wait.
    contended: bool,
}

impl DailyFile {
    /// Today's file in `dir` (which exists), opened for appending, after the
    /// older ones beyond the last `kept` were deleted.
    pub(super) fn open(dir: &Path, kept: usize, limits: Limits, clock: Clock) -> io::Result<Self> {
        let day = OffsetDateTime::from(clock()).date();
        let file = open_day(dir, kept, day)?;
        Ok(Self {
            dir: dir.to_owned(),
            kept,
            limits,
            clock,
            day,
            file: Some(file),
            tried: None,
            contended: false,
        })
    }

    /// Append `line` of `class` to the day's file, if its bounds let it.
    fn write_line(&mut self, class: u8, line: &[u8]) -> io::Result<()> {
        let read = (self.clock)();
        let now = OffsetDateTime::from(read);
        if now.date() != self.day {
            self.day = now.date();
            self.file = None;
            self.tried = None;
        }
        // A clock set back counts as time gone by.
        let due = self.tried.is_none_or(|at| {
            !read
                .duration_since(at)
                .is_ok_and(|gone| gone < REOPEN_AFTER)
        });
        if self.file.is_none() && due {
            self.file = open_day(&self.dir, self.kept, self.day).ok();
            self.tried = self.file.is_none().then_some(read);
        }
        let Some(file) = self.file.as_mut() else {
            return Ok(());
        };
        let wait = if self.contended {
            Duration::ZERO
        } else {
            LOCK_WAIT
        };
        let locked = lock_within(file, wait);
        self.contended = !locked;
        let written = append(file, class, line, &self.limits, now);
        if locked {
            let _ = file.unlock();
        }
        written
    }
}

impl Write for DailyFile {
    /// One line behind its class byte; a byte that is no class is read as
    /// the start of a line of [`OTHER`]. Always takes the whole buffer: a
    /// line the bounds refuse, or one that could not be written, is dropped
    /// (the background thread has nowhere to report it).
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let (class, line) = match buf.split_first() {
            Some((&class, line)) if class <= OUR_ERROR => (class, line),
            _ => (OTHER, buf),
        };
        let _ = self.write_line(class, line);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.file.as_mut() {
            Some(file) => file.flush(),
            None => Ok(()),
        }
    }
}

/// Take `file`'s exclusive lock, trying again for up to `wait` while another
/// handle holds it: whether it was taken. A file system that refuses locks
/// is not waited for.
fn lock_within(file: &File, wait: Duration) -> bool {
    let started = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return true,
            Err(std::fs::TryLockError::WouldBlock) if started.elapsed() < wait => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(_) => return false,
        }
    }
}

/// Append to `file` what [`admit`] makes of `line`, the size read now.
fn append(
    file: &mut File,
    class: u8,
    line: &[u8],
    limits: &Limits,
    now: OffsetDateTime,
) -> io::Result<()> {
    let len = file.metadata()?.len();
    match admit(len, class, line, limits, || full_line(now, limits.cap)) {
        Some(bytes) => file.write_all(&bytes),
        None => Ok(()),
    }
}

/// What to append for `line` of `class` to a file of `len` bytes, or nothing.
///
/// Below the cap a line is written whole while the file stays below it. The
/// line that would reach it fills the file: a reserved line (when the reserve
/// takes it) is written whole after the "full" line; any other is cut short
/// to what is left (at a character boundary) and followed by the "full"
/// line. Either way the file is then at or past the cap, so its size alone
/// says it is full: a restart, or another process, writes no second "full"
/// line. Past the cap only a reserved line is written, whole, while the file
/// stays within its class's ceiling.
fn admit<'a>(
    len: u64,
    class: u8,
    line: &'a [u8],
    limits: &Limits,
    full: impl FnOnce() -> Vec<u8>,
) -> Option<Cow<'a, [u8]>> {
    let size = line.len() as u64;
    if len >= limits.cap {
        return (class != OTHER && len.saturating_add(size) <= limits.ceiling(class))
            .then_some(Cow::Borrowed(line));
    }
    if len + size < limits.cap {
        return Some(Cow::Borrowed(line));
    }
    let full = full();
    let mut fill = Vec::with_capacity(full.len() + line.len() + 1);
    if class != OTHER && len + (full.len() + line.len()) as u64 <= limits.ceiling(class) {
        fill.extend_from_slice(&full);
        fill.extend_from_slice(line);
    } else {
        // `len < cap`, so at least one byte is left; the newline takes one.
        let room = usize::try_from(limits.cap - len).unwrap_or(usize::MAX);
        let head = cut(line, room - 1);
        if !head.is_empty() {
            fill.extend_from_slice(head);
            fill.push(b'\n');
        }
        fill.extend_from_slice(&full);
    }
    Some(Cow::Owned(fill))
}

/// The longest start of `line` of at most `max` bytes that ends at a
/// character boundary (at most three bytes shorter: a UTF-8 character has
/// at most three continuation bytes).
fn cut(line: &[u8], max: usize) -> &[u8] {
    let mut end = max.min(line.len());
    for _ in 0..3 {
        if end > 0 && end < line.len() && line[end] & 0xC0 == 0x80 {
            end -= 1;
        }
    }
    &line[..end]
}

/// The line that says the file is full, as the file layer writes a warning
/// of this module (its length does not depend on the time).
fn full_line(now: OffsetDateTime, cap: u64) -> Vec<u8> {
    const MIB: u64 = 1024 * 1024;
    let cap = if cap.is_multiple_of(MIB) {
        format!("{} MiB", cap / MIB)
    } else {
        format!("{cap} bytes")
    };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}Z  WARN tornect_core::telemetry: log file full \
         for today at {cap}: until 00:00 UTC only Tornect's own warnings and errors are written \
         to it; other lines, and the rest of a line cut short just above, are left out\n",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        now.microsecond(),
    )
    .into_bytes()
}

/// Empty the daily file at `path` in place, under its lock, so that a writer
/// that has it open (this process's or another's) goes on appending to it
/// from its new end. Only a regular file is emptied ([`open_regular`]): a
/// symbolic link or junction in its place is refused, and on Unix so is one
/// swapped in between that check and the open, before anything is emptied.
/// On Windows one swapped in in that instant is followed and what it points
/// to is emptied, and on every system a hard link to another file, which is
/// a regular file itself, is emptied with that file; only the account that
/// owns the folder can put either there.
pub(super) fn empty(path: &Path) -> io::Result<()> {
    std::fs::symlink_metadata(path)?;
    let file = open_regular(path, |path| OpenOptions::new().write(true).open(path))?;
    let locked = lock_within(&file, LOCK_WAIT);
    let emptied = file.set_len(0);
    if locked {
        let _ = file.unlock();
    }
    emptied
}

/// The name of `day`'s file: `tornect.<YYYY-MM-DD>.log`.
pub(super) fn file_name(day: Date) -> String {
    format!(
        "{}.{:04}-{:02}-{:02}.{}",
        super::LOG_FILE_PREFIX,
        day.year(),
        u8::from(day.month()),
        day.day(),
        super::LOG_FILE_SUFFIX
    )
}

/// Whether `name` is a daily log file's, exactly `tornect.<YYYY-MM-DD>.log`
/// (`sessions.log`, its rotations and anything else are not).
pub(super) fn is_daily_name(name: &str) -> bool {
    let Some(date) = name
        .strip_prefix(super::LOG_FILE_PREFIX)
        .and_then(|rest| rest.strip_prefix('.'))
        .and_then(|rest| rest.strip_suffix(super::LOG_FILE_SUFFIX))
        .and_then(|rest| rest.strip_suffix('.'))
    else {
        return false;
    };
    date.len() == 10
        && date.bytes().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                c == b'-'
            } else {
                c.is_ascii_digit()
            }
        })
}

/// Delete the daily files in `dir` other than `today`'s beyond the newest
/// `kept - 1` (by the date in their names), so that with today's `kept`
/// remain. Only regular files of the exact name are touched; a link or a
/// folder of that name is not followed and not deleted.
fn prune(dir: &Path, kept: usize, today: &str) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut older: Vec<(String, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let file = entry.file_type().ok()?.is_file();
            (file && name != today && is_daily_name(&name)).then(|| (name, entry.path()))
        })
        .collect();
    older.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, path) in older.into_iter().skip(kept.saturating_sub(1)) {
        let _ = std::fs::remove_file(path);
    }
}

/// `day`'s file in `dir`, for appending, after [`prune`]. On Unix it is
/// owner-only (`0600`), whatever the umask: created so, and made so when an
/// earlier build left it readable by others (the security review of
/// 2026-12-06, note 3); on Windows it takes the ACL of the log folder, which
/// is the account's own (`%LOCALAPPDATA%`). A link or anything else that is
/// not a regular file in its place is refused, never followed. Opened for
/// reading too: Windows grants its file lock only to a handle that may read
/// or write the whole file, and an appending handle may not.
fn open_day(dir: &Path, kept: usize, day: Date) -> io::Result<File> {
    let name = file_name(day);
    prune(dir, kept, &name);
    let path = dir.join(name);
    let mut options = OpenOptions::new();
    options.read(true).append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = open_regular(&path, |path| options.open(path))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if file.metadata()?.permissions().mode() & 0o777 != 0o600 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(file)
}

/// `open` of `path`, refused when something other than a regular file has
/// its name (the second check of followups-b2, note 4): before the open, a
/// link, a folder or a pipe in its place; after it, a handle that is not a
/// regular file, or (on Unix) not the file the name holds now, which is how
/// a link swapped in between the check and the open shows, since the open
/// follows it. `O_NOFOLLOW` would refuse the link in the open itself, but
/// its value differs between systems and processors and this crate does
/// not depend on `libc`; the open with `create` can then leave an empty
/// file where such a link pointed, and writes nothing into it. On Windows a
/// link swapped in between the check and the open is followed; only the
/// account that owns the folder can put one there. On Unix a name that is
/// gone by the check after the open is NotFound.
fn open_regular(path: &Path, open: impl FnOnce(&Path) -> io::Result<File>) -> io::Result<File> {
    let not_regular = || io::Error::new(io::ErrorKind::InvalidInput, "not a regular file");
    if std::fs::symlink_metadata(path).is_ok_and(|m| !m.is_file()) {
        return Err(not_regular());
    }
    let file = open(path)?;
    let opened = file.metadata()?;
    #[cfg(unix)]
    let same = {
        use std::os::unix::fs::MetadataExt as _;
        match std::fs::symlink_metadata(path) {
            Ok(named) => {
                named.is_file() && (named.dev(), named.ino()) == (opened.dev(), opened.ino())
            }
            // Deleted since the open (the QA check of followups-b4): gone,
            // which a purge does not count as left behind.
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(e),
            Err(_) => false,
        }
    };
    #[cfg(not(unix))]
    let same = true;
    if !opened.is_file() || !same {
        return Err(not_regular());
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, UNIX_EPOCH};

    use proptest::prelude::*;

    use super::*;

    const SMALL: Limits = Limits {
        cap: 4096,
        reserve: 1024,
        error_reserve: 256,
    };

    /// 2026-12-07 12:00:00 UTC.
    const NOON: u64 = 1_796_644_800;

    /// A clock a test sets.
    fn clock() -> (Arc<Mutex<SystemTime>>, Clock) {
        let now = Arc::new(Mutex::new(UNIX_EPOCH + Duration::from_secs(NOON)));
        let read = Arc::clone(&now);
        (now, Box::new(move || *read.lock().unwrap()))
    }

    fn line(class: u8, text: &str) -> Vec<u8> {
        let mut bytes = vec![class];
        bytes.extend_from_slice(text.as_bytes());
        bytes.push(b'\n');
        bytes
    }

    fn day_file(dir: &Path, secs: u64) -> PathBuf {
        let day = OffsetDateTime::from(UNIX_EPOCH + Duration::from_secs(secs)).date();
        dir.join(file_name(day))
    }

    fn read(path: &Path) -> String {
        String::from_utf8(std::fs::read(path).unwrap()).unwrap()
    }

    fn fulls(text: &str) -> usize {
        text.matches("log file full for today").count()
    }

    #[test]
    fn the_names_are_the_dates_and_nothing_else_is_one() {
        let day = OffsetDateTime::from(UNIX_EPOCH + Duration::from_secs(NOON)).date();
        assert_eq!(file_name(day), "tornect.2026-12-07.log");
        for name in ["tornect.2026-12-07.log", "tornect.1999-01-31.log"] {
            assert!(is_daily_name(name), "{name}");
        }
        for name in [
            "sessions.log",
            "sessions.log.1",
            "tornect.log",
            "tornect-notes.log",
            "tornect.2026-12-07.log.1",
            "tornect.2026-12-07.txt",
            "tornect.2026_12_07.log",
            "tornect.2026-12-7.log",
            "xtornect.2026-12-07.log",
            "tornect.2026-12-07.logx",
        ] {
            assert!(!is_daily_name(name), "{name}");
        }
    }

    /// Finding C: a flood fills the day's file to the cap and no further; one
    /// line says it is full; our warnings use the reserve but not its errors'
    /// part, and our errors the rest of it.
    #[test]
    fn a_flood_fills_the_day_to_its_cap_and_says_so_once() {
        let dir = tempfile::tempdir().unwrap();
        let (_, clock) = clock();
        let mut file = DailyFile::open(dir.path(), 7, SMALL, clock).unwrap();
        let path = day_file(dir.path(), NOON);
        for i in 0..200 {
            file.write_all(&line(
                OTHER,
                &format!("another crate's line {i:04} ........"),
            ))
            .unwrap();
        }
        let size = std::fs::metadata(&path).unwrap().len();
        assert!(
            (SMALL.cap..=SMALL.ceiling(OUR_WARN)).contains(&size),
            "{size}"
        );
        file.write_all(&line(OUR_WARN, "our warning")).unwrap();
        file.write_all(&line(OTHER, "a line past the cap")).unwrap();
        for i in 0..200 {
            file.write_all(&line(OUR_WARN, &format!("our warning {i:04} ........")))
                .unwrap();
        }
        let size = std::fs::metadata(&path).unwrap().len();
        assert!(size <= SMALL.ceiling(OUR_WARN), "{size}");
        file.write_all(&line(OUR_ERROR, "our error")).unwrap();
        for i in 0..200 {
            file.write_all(&line(OUR_ERROR, &format!("our error {i:04} ........")))
                .unwrap();
        }
        let text = read(&path);
        assert!(
            text.len() as u64 <= SMALL.cap + SMALL.reserve,
            "{}",
            text.len()
        );
        assert!(
            text.len() as u64 > SMALL.ceiling(OUR_WARN),
            "{}",
            text.len()
        );
        assert_eq!(fulls(&text), 1, "{text}");
        assert!(text.contains("our warning\n"), "{text}");
        assert!(text.contains("our error\n"), "{text}");
        assert!(!text.contains("a line past the cap"), "{text}");
        // The "full" line starts where the line that reached the cap was cut,
        // at most at the cap.
        let full_at = text.find("log file full").unwrap();
        let line_at = text[..full_at].rfind('\n').map_or(0, |at| at + 1);
        assert!(line_at as u64 <= SMALL.cap, "{line_at}: {text}");
    }

    /// Finding C: a restart on the same day counts the file already there.
    /// One opened past the cap writes no second "full" line and takes no
    /// line of another crate; one opened just below it fills it once.
    #[test]
    fn a_restart_counts_the_file_that_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let path = day_file(dir.path(), NOON);
        let (_, first) = clock();
        let mut file = DailyFile::open(dir.path(), 7, SMALL, first).unwrap();
        for _ in 0..200 {
            file.write_all(&line(OTHER, "a line of the first run ............"))
                .unwrap();
        }
        drop(file);
        let after_first = read(&path);
        assert_eq!(fulls(&after_first), 1);
        let (_, second) = clock();
        let mut file = DailyFile::open(dir.path(), 7, SMALL, second).unwrap();
        file.write_all(&line(OTHER, "a line of the second run"))
            .unwrap();
        file.write_all(&line(OUR_ERROR, "the second run's error"))
            .unwrap();
        drop(file);
        let text = read(&path);
        assert_eq!(fulls(&text), 1, "{text}");
        assert!(!text.contains("second run\n"), "{text}");
        assert!(text.contains("the second run's error"), "{text}");

        let below = tempfile::tempdir().unwrap();
        let path = day_file(below.path(), NOON);
        std::fs::write(&path, vec![b'.'; (SMALL.cap - 10) as usize]).unwrap();
        let (_, third) = clock();
        let mut file = DailyFile::open(below.path(), 7, SMALL, third).unwrap();
        file.write_all(&line(OTHER, "this line does not fit in ten bytes"))
            .unwrap();
        file.write_all(&line(OTHER, "nor does this one")).unwrap();
        let text = read(&path);
        assert_eq!(fulls(&text), 1, "{text}");
        assert!(text.contains(".this line\n"), "the start that fits: {text}");
        assert!(!text.contains("nor does"), "{text}");
        assert!(text.len() as u64 <= SMALL.cap + SMALL.reserve);
    }

    /// Finding C: at midnight the next line goes to the new day's file, whose
    /// count starts from its own size; yesterday's full file takes nothing
    /// more, not even in the last instant of its day once the clock has
    /// moved on.
    #[test]
    fn the_change_of_day_starts_a_new_count_in_a_new_file() {
        let dir = tempfile::tempdir().unwrap();
        let (now, clock) = clock();
        let midnight = NOON + 12 * 3600;
        *now.lock().unwrap() =
            UNIX_EPOCH + Duration::from_secs(midnight) - Duration::from_millis(1);
        let mut file = DailyFile::open(dir.path(), 7, SMALL, clock).unwrap();
        for _ in 0..200 {
            file.write_all(&line(OTHER, "a line of the old day .........."))
                .unwrap();
        }
        let yesterday = day_file(dir.path(), NOON);
        let full = std::fs::metadata(&yesterday).unwrap().len();
        *now.lock().unwrap() = UNIX_EPOCH + Duration::from_secs(midnight);
        file.write_all(&line(OTHER, "the first line of the new day"))
            .unwrap();
        file.write_all(&line(OUR_WARN, "a warning of the new day"))
            .unwrap();
        assert_eq!(std::fs::metadata(&yesterday).unwrap().len(), full);
        let today = read(&day_file(dir.path(), midnight));
        assert!(today.contains("the first line of the new day"), "{today}");
        assert!(today.contains("a warning of the new day"), "{today}");
        assert_eq!(fulls(&today), 0, "{today}");
    }

    /// Finding C: two processes of one home write one file (here two
    /// writers on two handles, as two processes have, each on its own
    /// thread): the bound holds and one line says the file is full.
    #[test]
    fn two_writers_of_one_file_keep_its_bound() {
        let dir = tempfile::tempdir().unwrap();
        let writers: Vec<_> = (0..2)
            .map(|w| {
                let (_, clock) = clock();
                let mut file = DailyFile::open(dir.path(), 7, SMALL, clock).unwrap();
                std::thread::spawn(move || {
                    for i in 0..400 {
                        let class = [OTHER, OUR_WARN, OUR_ERROR][i % 3];
                        file.write_all(&line(class, &format!("writer {w} line {i:04} ......")))
                            .unwrap();
                    }
                })
            })
            .collect();
        for writer in writers {
            writer.join().unwrap();
        }
        let text = read(&day_file(dir.path(), NOON));
        assert!(
            text.len() as u64 <= SMALL.cap + SMALL.reserve,
            "{}",
            text.len()
        );
        assert_eq!(fulls(&text), 1, "{text}");
    }

    /// Finding C: a line longer than what is left is cut at a character
    /// boundary, never inside one, and the "full" line follows it.
    #[test]
    fn a_line_longer_than_what_is_left_is_cut_at_a_character() {
        for left in 1..=12u64 {
            let dir = tempfile::tempdir().unwrap();
            let path = day_file(dir.path(), NOON);
            std::fs::write(&path, vec![b'.'; (SMALL.cap - left) as usize]).unwrap();
            let (_, clock) = clock();
            let mut file = DailyFile::open(dir.path(), 7, SMALL, clock).unwrap();
            file.write_all(&line(OTHER, "ÄÖÜ€€€𝄞𝄞 a long line"))
                .unwrap();
            let bytes = std::fs::read(&path).unwrap();
            let text = String::from_utf8(bytes).expect("cut at a character boundary");
            assert_eq!(fulls(&text), 1, "{left}: {text}");
            assert!(text.len() as u64 >= SMALL.cap, "{left}: {}", text.len());
            assert!(text.len() as u64 <= SMALL.ceiling(OUR_WARN), "{left}");
        }
    }

    /// The security review of followups-b2, note 5: a day's file that cannot
    /// be opened at the change of day (here a folder takes its name, as a
    /// full disk or an antivirus would refuse it) is tried again, at most
    /// once each [`REOPEN_AFTER`], rather than left closed until the next day.
    #[test]
    fn a_days_file_that_could_not_be_opened_is_tried_again_each_minute() {
        let dir = tempfile::tempdir().unwrap();
        let (now, clock) = clock();
        let mut file = DailyFile::open(dir.path(), 7, SMALL, clock).unwrap();
        let next = day_file(dir.path(), NOON + 86_400);
        std::fs::create_dir(&next).unwrap();
        let at = |secs: u64| UNIX_EPOCH + Duration::from_secs(NOON + 86_400 + secs);
        *now.lock().unwrap() = at(0);
        file.write_all(&line(OTHER, "a line nowhere")).unwrap();
        std::fs::remove_dir(&next).unwrap();
        *now.lock().unwrap() = at(30);
        file.write_all(&line(OTHER, "a line within the minute"))
            .unwrap();
        assert!(!next.exists(), "tried again within the minute");
        *now.lock().unwrap() = at(61);
        file.write_all(&line(OTHER, "a line a minute later"))
            .unwrap();
        let text = std::fs::read_to_string(&next).unwrap_or_default();
        assert_eq!(text, "a line a minute later\n");
    }

    /// The security review of followups-b2, note 6: another process of this
    /// home that holds the day's file's lock and does not let go (a terminal
    /// host stopped with Ctrl+Z in the middle of a line; here another handle
    /// of this process) holds a writer up for [`LOCK_WAIT`] once, not for
    /// each line, and Rotate ID's [`empty`] goes on as well.
    #[test]
    fn a_lock_that_is_never_let_go_holds_nothing_up() {
        let dir = tempfile::tempdir().unwrap();
        let (_, clock) = clock();
        let mut file = DailyFile::open(dir.path(), 7, SMALL, clock).unwrap();
        let path = day_file(dir.path(), NOON);
        let holder = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        holder.lock().unwrap();
        let (done, finished) = std::sync::mpsc::channel();
        let emptied = path.clone();
        std::thread::spawn(move || {
            let started = Instant::now();
            for i in 0..20 {
                file.write_all(&line(OTHER, &format!("line {i:02}")))
                    .unwrap();
            }
            let wrote = started.elapsed();
            let lines = std::fs::read_to_string(&emptied).unwrap_or_default();
            let started = Instant::now();
            let empty = empty(&emptied).is_ok();
            let _ = done.send((wrote, lines, started.elapsed(), empty));
        });
        // Without a bound the writer never ends; the holder lets go when
        // this test fails, so its thread ends too.
        let (wrote, lines, emptying, empty) = finished
            .recv_timeout(Duration::from_secs(20))
            .expect("a writer waited for a lock that is never let go");
        assert!(wrote < Duration::from_secs(1), "{wrote:?} for 20 lines");
        assert!(emptying < Duration::from_secs(1), "{emptying:?}");
        // On Windows the lock is mandatory: the lines, the read and the
        // emptying tried without it fail while the holder keeps it.
        #[cfg(unix)]
        {
            assert_eq!(lines.lines().count(), 20, "{lines}");
            assert!(empty);
            assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        }
        #[cfg(not(unix))]
        let _ = (lines, empty);
        drop(holder);
    }

    /// Old files beyond the last seven are deleted at the open and at each
    /// change of day, by the date in their names; a link or a folder with a
    /// daily file's name, and every other file, are left alone.
    #[test]
    fn pruning_keeps_seven_days_and_touches_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        for day in 1..=9 {
            std::fs::write(
                dir.path().join(format!("tornect.2026-11-{day:02}.log")),
                "x",
            )
            .unwrap();
        }
        std::fs::create_dir(dir.path().join("tornect.2026-10-01.log")).unwrap();
        for other in ["sessions.log", "sessions.log.1", "tornect.log", "notes.txt"] {
            std::fs::write(dir.path().join(other), "kept").unwrap();
        }
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            let target = outside.path().join("tornect.2026-09-01.log");
            std::fs::write(&target, "outside").unwrap();
            std::os::unix::fs::symlink(&target, dir.path().join("tornect.2026-09-01.log")).unwrap();
            let (_, clock) = clock();
            drop(DailyFile::open(dir.path(), 7, SMALL, clock).unwrap());
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "outside");
        }
        #[cfg(not(unix))]
        {
            let (_, clock) = clock();
            drop(DailyFile::open(dir.path(), 7, SMALL, clock).unwrap());
        }
        let mut names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        let daily: Vec<&String> = names
            .iter()
            .filter(|n| is_daily_name(n) && dir.path().join(n).is_file())
            .filter(|n| !dir.path().join(n).is_symlink())
            .collect();
        assert_eq!(
            daily,
            [
                "tornect.2026-11-04.log",
                "tornect.2026-11-05.log",
                "tornect.2026-11-06.log",
                "tornect.2026-11-07.log",
                "tornect.2026-11-08.log",
                "tornect.2026-11-09.log",
                "tornect.2026-12-07.log",
            ],
            "{names:?}"
        );
        for kept in [
            "sessions.log",
            "sessions.log.1",
            "tornect.log",
            "notes.txt",
            "tornect.2026-10-01.log",
        ] {
            assert!(names.iter().any(|n| n == kept), "{kept} gone: {names:?}");
        }
    }

    /// The security review of 2026-12-06, note 3: the day's file is
    /// owner-only (`0600`) whatever the umask, at the open and at the change
    /// of day; one an earlier build left readable by others is made so; a
    /// link in its place is refused, and what it points to is left alone.
    #[cfg(unix)]
    #[test]
    fn the_days_files_are_owner_only_and_never_a_link() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let dir = tempfile::tempdir().unwrap();
        let (now, first) = clock();
        let mut file = DailyFile::open(dir.path(), 7, SMALL, first).unwrap();
        file.write_all(&line(OTHER, "a line")).unwrap();
        assert_eq!(mode(&day_file(dir.path(), NOON)), 0o600);
        *now.lock().unwrap() += Duration::from_secs(86_400);
        file.write_all(&line(OTHER, "the next day's line")).unwrap();
        let next = day_file(dir.path(), NOON + 86_400);
        assert!(read(&next).contains("the next day's line"));
        assert_eq!(mode(&next), 0o600);

        let earlier = tempfile::tempdir().unwrap();
        let path = day_file(earlier.path(), NOON);
        std::fs::write(&path, "an earlier build's line\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (_, second) = clock();
        drop(DailyFile::open(earlier.path(), 7, SMALL, second).unwrap());
        assert_eq!(mode(&path), 0o600);

        let linked = tempfile::tempdir().unwrap();
        let target = linked.path().join("elsewhere.txt");
        std::fs::write(&target, "not a log\n").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink(&target, day_file(linked.path(), NOON)).unwrap();
        let (_, third) = clock();
        assert!(DailyFile::open(linked.path(), 7, SMALL, third).is_err());
        assert_eq!(read(&target), "not a log\n");
        assert_eq!(mode(&target), 0o644);
    }

    /// The second check of followups-b2, note 4: a link put in a day's
    /// file's place between the check of its name and the open (here by the
    /// open itself, which follows it) is refused, and so is a handle of
    /// another file than the one the name holds when the open returns; what
    /// the link points to is not touched. `empty` and the writer's open both
    /// go through [`open_regular`].
    #[cfg(unix)]
    #[test]
    fn a_link_swapped_in_after_the_check_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tornect.2026-12-07.log");
        std::fs::write(&path, "ours\n").unwrap();
        let target = dir.path().join("elsewhere.txt");
        std::fs::write(&target, "not a log\n").unwrap();
        let swap = |path: &Path| {
            std::fs::remove_file(path)?;
            std::os::unix::fs::symlink(&target, path)?;
            OpenOptions::new().read(true).append(true).open(path)
        };
        assert!(open_regular(&path, swap).is_err(), "the link was followed");
        assert_eq!(read(&target), "not a log\n");

        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, "ours\n").unwrap();
        let replaced = |path: &Path| {
            let file = OpenOptions::new().read(true).append(true).open(path)?;
            std::fs::remove_file(path)?;
            std::fs::write(path, "a newer file\n")?;
            Ok(file)
        };
        assert!(open_regular(&path, replaced).is_err(), "another file");
        let same = |path: &Path| OpenOptions::new().read(true).append(true).open(path);
        assert!(open_regular(&path, same).is_ok());
    }

    /// The QA check of followups-b4: a day's file deleted between the open
    /// and the check after it (by hand, during a purge that empties it) is
    /// reported as not found, which it is, not as something other than a
    /// regular file; the purge then counts it as gone, not as a file the
    /// user must delete by hand.
    #[cfg(unix)]
    #[test]
    fn a_file_deleted_between_the_open_and_the_check_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tornect.2026-12-07.log");
        std::fs::write(&path, "ours\n").unwrap();
        let deleted = |path: &Path| {
            let file = OpenOptions::new().write(true).open(path)?;
            std::fs::remove_file(path)?;
            Ok(file)
        };
        let refused = open_regular(&path, deleted).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::NotFound, "{refused}");
    }

    /// The class byte: only Tornect's own warnings and errors are reserved.
    #[test]
    fn only_our_warnings_and_errors_are_reserved() {
        use tracing::Level;
        use tracing_subscriber::layer::SubscriberExt as _;

        struct Classes(Arc<Mutex<Vec<(String, Level, u8)>>>);
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Classes {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                let meta = event.metadata();
                self.0.lock().unwrap().push((
                    meta.target().to_owned(),
                    *meta.level(),
                    class_of(meta),
                ));
            }
        }
        let seen = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry().with(Classes(Arc::clone(&seen)));
        tracing::subscriber::with_default(subscriber, || {
            tracing::error!(target: "tornect", "x");
            tracing::warn!(target: "tornect::ui", "x");
            tracing::warn!(target: "tornect_signal::tor::listener", "x");
            tracing::info!(target: "tornect_core", "x");
            tracing::error!(target: "arti_client", "x");
            tracing::warn!(target: "tornectx", "x");
        });
        let classes: Vec<u8> = seen.lock().unwrap().iter().map(|(_, _, c)| *c).collect();
        assert_eq!(
            classes,
            [OUR_ERROR, OUR_WARN, OUR_WARN, OTHER, OTHER, OTHER]
        );
    }

    proptest! {
        /// Whatever the lines, their classes and sizes and the size the file
        /// starts at (a restart): the file never passes its class's ceiling
        /// through this writer, the "full" line is written at most once and
        /// only where the file crosses the cap, and past the cap no line of
        /// another crate is written.
        #[test]
        fn the_bounds_hold_for_any_lines(
            start in 0u64..5200,
            lines in proptest::collection::vec((0u8..3, 1usize..700), 1..80),
        ) {
            let mut len = start;
            let mut fulls = 0;
            for (class, size) in lines {
                let line = vec![b'a'; size];
                let full = || b"FULL\n".to_vec();
                let before = len;
                if let Some(bytes) = admit(len, class, &line, &SMALL, full) {
                    len += bytes.len() as u64;
                    if bytes.ends_with(b"FULL\n") || bytes.starts_with(b"FULL\n") {
                        fulls += 1;
                        prop_assert!(before < SMALL.cap && len >= SMALL.cap);
                    } else {
                        prop_assert!(before >= SMALL.cap || len < SMALL.cap);
                        prop_assert!(before < SMALL.cap || class != OTHER);
                    }
                    prop_assert!(len <= SMALL.ceiling(class).max(SMALL.cap + 5));
                }
                prop_assert!(len <= (SMALL.cap + SMALL.reserve).max(start));
            }
            prop_assert!(fulls <= 1);
        }
    }
}
