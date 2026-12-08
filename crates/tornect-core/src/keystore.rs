//! Secret storage.
//!
//! [`SecretStore`] is the abstraction; [`FileSecretStore`] keeps each secret in
//! its own `0600` file inside a `0700` directory (`docs/PLAN.md` §A.3 D13). An OS
//! keychain backend (via the `keyring` crate) is planned behind a feature flag and
//! will implement the same trait.
//!
//! This store is not the only copy of the host seed: publishing the onion service
//! installs the expanded key into Arti's own keystore under the Tornect state
//! directory (`tornect-signal`, decision M1-1), so "Rotate ID" must remove that
//! copy too — `tornect_signal::forget_identity`, which `tornect rotate-id` calls
//! before [`rotate_host_identity`].

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::keys::{DeviceIdentity, HostIdentity};

/// Keystore entry holding the host identity seed.
pub const HOST_IDENTITY_SEED: &str = "host-identity.ed25519-seed";
/// Keystore entry holding this machine's client-device identity seed.
pub const DEVICE_IDENTITY_SEED: &str = "device-identity.ed25519-seed";

/// Which backend holds the secrets (`docs/PLAN.md` §B.8.9; `StatusReport.keystore_kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeystoreKind {
    /// An OS keychain (`keyring-core` backend).
    OsKeychain,
    /// The `0600` file store — the "weaker keystore" of §B.8.9 (expiry capped at 90 d,
    /// zxcvbn ≥ 4 required).
    File,
}

impl KeystoreKind {
    /// Wire byte of `StatusReport.keystore_kind` (`0` os_keychain · `1` file).
    #[must_use]
    pub fn wire(self) -> u8 {
        match self {
            Self::OsKeychain => 0,
            Self::File => 1,
        }
    }

    /// Whether this is the file store.
    #[must_use]
    pub fn is_file(self) -> bool {
        self == Self::File
    }
}

/// A place to keep small secrets by name.
pub trait SecretStore: Send + Sync {
    /// Fetch a secret, or `None` if absent.
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>>;
    /// Store (or overwrite) a secret.
    fn put(&self, name: &str, secret: &[u8]) -> Result<()>;
    /// Store a secret only if none is stored under `name` yet; whether it
    /// was stored. The file store makes this atomic between processes, so
    /// two first starts at once keep one identity (audit core-storage-4);
    /// the default checks first, then puts.
    fn put_new(&self, name: &str, secret: &[u8]) -> Result<bool> {
        if self.contains(name)? {
            return Ok(false);
        }
        self.put(name, secret)?;
        Ok(true)
    }
    /// Delete a secret; returns whether it existed.
    fn delete(&self, name: &str) -> Result<bool>;
    /// Whether a secret exists.
    fn contains(&self, name: &str) -> Result<bool> {
        Ok(self.get(name)?.is_some())
    }
    /// Which backend this is (readiness and `StatusReport.keystore_kind`).
    fn kind(&self) -> KeystoreKind {
        KeystoreKind::File
    }
    /// Remove what interrupted writes left behind, each holding a secret, and
    /// say how many: the file store's temporary files
    /// ([`FileSecretStore::sweep_temporaries`]). Rotate ID calls it, so that
    /// no copy of the old host seed outlives the rotation in one. A store
    /// that leaves nothing behind has nothing to do.
    fn sweep_temporaries(&self) -> usize {
        0
    }
}

/// File-based secret store: one private file per entry.
#[derive(Debug, Clone)]
pub struct FileSecretStore {
    dir: PathBuf,
}

impl FileSecretStore {
    /// Open (creating if needed, with private permissions) the store
    /// directory, and remove the temporary files interrupted writes left in it
    /// ([`Self::sweep_temporaries`]).
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        create_private_dir(&dir)?;
        let store = Self { dir };
        let removed = store.sweep_temporaries();
        if removed > 0 {
            tracing::info!(
                removed,
                "removed temporary secret files that an interrupted write left behind"
            );
        }
        Ok(store)
    }

    /// The directory backing this store.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path_for(&self, name: &str) -> Result<PathBuf> {
        if !valid_name(name) {
            return Err(CoreError::InvalidKeyName(name.to_owned()));
        }
        Ok(self.dir.join(format!("{name}.secret")))
    }

    /// A temporary file beside `path` that no other write uses: this
    /// process's id and a counter, so two processes (or threads) writing
    /// the same secret at once never write into one file.
    fn temporary_for(path: &Path) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut name = path.file_name().map(ToOwned::to_owned).unwrap_or_default();
        name.push(format!(".{}-{n}.tmp", std::process::id()));
        path.with_file_name(name)
    }

    /// [`staged`] through a temporary file beside `path`
    /// ([`Self::temporary_for`]) that this write creates: a name a file
    /// already has (one a crashed process with this process's id left) is
    /// passed over for the next, a few times at most. A writer that took
    /// such a file over would carry the old time a sweep in another process
    /// may have just read, and on Windows a write's new time is certain to
    /// show only once its handle closes (the security review of
    /// followups-b4, note 1). The temporary file's path, and `place`'s
    /// outcome.
    fn staged_beside<T>(
        path: &Path,
        secret: &[u8],
        place: impl Fn(&Path) -> std::io::Result<T>,
    ) -> Result<(PathBuf, std::io::Result<T>)> {
        const PASSES: usize = 16;
        let mut passed = 0;
        loop {
            let tmp = Self::temporary_for(path);
            match staged(&tmp, secret, &place) {
                Err(CoreError::Io(e))
                    if e.kind() == std::io::ErrorKind::AlreadyExists && passed < PASSES =>
                {
                    passed += 1;
                }
                outcome => return outcome.map(|placed| (tmp, placed)),
            }
        }
    }

    /// Remove the temporary files that interrupted writes left in this
    /// store's folder (a crash between a write and its rename or link, or a
    /// removal that failed, as when an antivirus holds the file on Windows):
    /// each holds a secret, a seed among them, and nothing else removes them.
    /// How many were removed.
    ///
    /// Only regular files directly in the folder whose names are exactly a
    /// temporary's (`is_temporary_name`) are touched; a link is neither
    /// followed nor removed. A writer in another process (two first starts at
    /// once, audit core-storage-4) holds an exclusive lock on its temporary
    /// file from just after creating it until it has written and synced it,
    /// so a file is removed only when its lock can be taken, and only when it
    /// was last written more than [`TEMPORARY_AGE`] ago, as read before the
    /// lock is taken and again after it, from the locked file and from the
    /// name; the age covers the instants between a writer's create and its
    /// lock and between its unlock and its rename or link (the lock goes
    /// first: on Windows it would stay on the secret and keep other
    /// processes from reading it), since a writer creates its file and never
    /// writes into one a crashed process left. On Unix the name must also
    /// still hold the file whose lock was taken (the same device and inode):
    /// another process's sweep may have removed that one, and a writer given
    /// its name to a new file. Windows is not compared so, and the name's
    /// age stands in for it there. The removal itself goes by the name, so a
    /// file given the name in the instant between these checks and the
    /// removal would still be removed.
    /// The lock is `flock` on Linux and `LockFileEx` on Windows, both
    /// released by the system when their process ends, so a crashed writer's
    /// file is free; a file whose time lies in the future is kept.
    pub fn sweep_temporaries(&self) -> usize {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return 0;
        };
        let old = |metadata: std::io::Result<std::fs::Metadata>| {
            metadata
                .and_then(|m| m.modified())
                .ok()
                .and_then(|at| std::time::SystemTime::now().duration_since(at).ok())
                .is_some_and(|age| age > TEMPORARY_AGE)
        };
        let mut removed = 0;
        for entry in entries.filter_map(std::result::Result::ok) {
            let is_temporary = entry.file_name().to_str().is_some_and(is_temporary_name);
            let is_file = entry.file_type().is_ok_and(|t| t.is_file());
            if !(is_temporary && is_file) {
                continue;
            }
            let path = entry.path();
            if !old(std::fs::symlink_metadata(&path)) {
                continue;
            }
            let Ok(file) = std::fs::File::options().read(true).open(&path) else {
                continue;
            };
            #[cfg(test)]
            seam::at(seam::Point::SweepBeforeLock, &path);
            if file.try_lock().is_err() {
                continue;
            }
            // The time read above may be the old one of a crashed process's
            // file that a writer has since written into and let go (this
            // build's writers create theirs new; v0.1.0-slice.2's `put`
            // writes into `<name>.secret.tmp` with no lock): read it again
            // from the locked file (the security review of followups-b3,
            // note 3). And the name may hold another file by now, whose lock
            // was never taken: another process's sweep removed the opened
            // one, and a writer gave its name to a new file (the QA check of
            // followups-b4).
            let swept = old(file.metadata())
                && holds(&path, &file)
                && old(std::fs::symlink_metadata(&path))
                && std::fs::remove_file(&path).is_ok();
            // Unlocked before the close, as `staged` does: a file kept here
            // can be a writer's that is about to be renamed or linked into
            // place, and on Windows a lock left to the close stays on the
            // file, under its new name too, for a time that "depends upon
            // available system resources" (`LockFileEx`), during which every
            // other handle, this process's included, is refused (the
            // security review of followups-b4, note 2).
            let _ = file.unlock();
            #[cfg(test)]
            seam::at(seam::Point::SweepBeforeClose, &path);
            drop(file);
            removed += usize::from(swept);
        }
        removed
    }
}

/// Whether the name `path` holds the file `file` was opened from: on Unix,
/// the same device and inode. Elsewhere this crate cannot compare the two
/// (the standard library's file index is not stable) and says yes;
/// [`FileSecretStore::sweep_temporaries`] reads the name's own age as well,
/// which a writer's new file does not pass.
fn holds(path: &Path, file: &std::fs::File) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        match (file.metadata(), std::fs::symlink_metadata(path)) {
            (Ok(opened), Ok(named)) => (opened.dev(), opened.ino()) == (named.dev(), named.ino()),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, file);
        true
    }
}

/// How long ago a temporary file must have been last written before
/// [`FileSecretStore::sweep_temporaries`] removes it (when no writer holds
/// its lock): far longer than the instant between a writer's create and its
/// lock, or between its unlock and its rename or link.
pub const TEMPORARY_AGE: std::time::Duration = std::time::Duration::from_secs(60);

/// Whether `name` is a valid secret name: what [`FileSecretStore`] accepts.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && !name.starts_with('.')
}

/// Whether `name` is a secret's temporary file: `<name>.secret.<pid>-<n>.tmp`,
/// what this build's `put` and `put_new` write, or `<name>.secret.tmp`, what
/// `v0.1.0-slice.2`'s `put` wrote; `<name>` a valid secret name.
fn is_temporary_name(name: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());
    let Some((secret, tail)) = name
        .strip_suffix(".tmp")
        .and_then(|rest| rest.rsplit_once(".secret"))
    else {
        return false;
    };
    valid_name(secret)
        && (tail.is_empty()
            || tail
                .strip_prefix('.')
                .and_then(|t| t.split_once('-'))
                .is_some_and(|(pid, n)| digits(pid) && digits(n)))
}

impl SecretStore for FileSecretStore {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let path = self.path_for(name)?;
        match fs_err::read(&path) {
            Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn put(&self, name: &str, secret: &[u8]) -> Result<()> {
        let path = self.path_for(name)?;
        create_private_dir(&self.dir)?;
        let (tmp, placed) = Self::staged_beside(&path, secret, |tmp| {
            #[cfg(test)]
            seam::at(seam::Point::Placing, tmp);
            fs_err::rename(tmp, &path)
        })?;
        if let Err(e) = placed {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        sync_parent(&path);
        Ok(())
    }

    /// The secret is written whole to a temporary file first, then linked
    /// under its name, which fails if the name is taken: a reader never
    /// sees half a secret, and of two writers exactly one stores it. Where
    /// the file system has no hard links, the check and the rename are two
    /// steps, as [`SecretStore::put_new`]'s default.
    ///
    /// A temporary file gone before its link (another process's sweep took
    /// it) is staged and linked once more, never put in place by that
    /// fallback's rename, which would replace a secret another first start
    /// linked in between (the security review of followups-b3, note 3); if
    /// it is gone again, that is the error.
    fn put_new(&self, name: &str, secret: &[u8]) -> Result<bool> {
        let path = self.path_for(name)?;
        create_private_dir(&self.dir)?;
        let link = || -> Result<std::io::Result<()>> {
            let (tmp, linked) = Self::staged_beside(&path, secret, |tmp| {
                #[cfg(test)]
                seam::at(seam::Point::Placing, tmp);
                std::fs::hard_link(tmp, &path)
            })?;
            let _ = std::fs::remove_file(&tmp);
            Ok(linked)
        };
        let vanished = |linked: &std::io::Result<()>| {
            linked
                .as_ref()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                && !path.exists()
        };
        let mut linked = link()?;
        if vanished(&linked) {
            linked = link()?;
        }
        match linked {
            Ok(()) => {
                sync_parent(&path);
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(_) if path.exists() => Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(e.into()),
            Err(_) => {
                self.put(name, secret)?;
                Ok(true)
            }
        }
    }

    fn delete(&self, name: &str) -> Result<bool> {
        let path = self.path_for(name)?;
        match fs_err::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    fn sweep_temporaries(&self) -> usize {
        Self::sweep_temporaries(self)
    }
}

/// Create `dir` (and parents) if missing and make it private (`0700` on Unix).
pub fn create_private_dir(dir: &Path) -> Result<()> {
    fs_err::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs_err::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Write `bytes` to `path`, creating it with `0600` on Unix (the mode is enforced
/// even if the file already existed) and syncing to disk.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;
    let mut opts = fs_err::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use fs_err::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Write `bytes` to the temporary file `tmp` as [`write_private_file`] does,
/// holding an exclusive lock on it from just after it is created; the lock
/// lasts as long as the returned file, so that
/// [`FileSecretStore::sweep_temporaries`] in another process leaves the file
/// alone while it is written and synced (a slow `sync_all` can take longer
/// than [`TEMPORARY_AGE`]). [`staged`] unlocks and closes it before the
/// rename or link.
///
/// The file is created here, never one already at `tmp` written into: that
/// fails with `AlreadyExists`, and `FileSecretStore::staged_beside` takes
/// the next name.
fn write_temporary(tmp: &Path, bytes: &[u8]) -> Result<fs_err::File> {
    use std::io::Write as _;
    let mut opts = fs_err::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use fs_err::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts.open(tmp)?;
    f.file().lock()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(f)
}

/// Write `bytes` to the temporary file `tmp` ([`write_temporary`]), then put
/// it in place with `place` (a rename or a link), whose outcome this returns.
///
/// The temporary file's lock is let go, and the file closed, before `place`
/// runs: on Windows a `LockFileEx` lock is mandatory and belongs to the
/// file, not the name, so a lock still held after the rename or the link
/// made every read of the secret in another process fail with error 33
/// (the second of two first starts reads the seed the first one linked).
/// Between the unlock and the rename or link the file is protected from
/// [`FileSecretStore::sweep_temporaries`] by its age: it was created a
/// moment ago, far less than [`TEMPORARY_AGE`], and [`write_temporary`]
/// never writes into an older file, so no time older than its creation can
/// be read from it.
fn staged<T>(
    tmp: &Path,
    bytes: &[u8],
    place: impl FnOnce(&Path) -> std::io::Result<T>,
) -> Result<std::io::Result<T>> {
    #[cfg(test)]
    seam::at(seam::Point::Creating, tmp);
    let file = write_temporary(tmp, bytes)?;
    #[cfg(test)]
    seam::at(seam::Point::Written, tmp);
    // Unlocked explicitly, not left to the close: Microsoft's page on
    // `LockFileEx` says the locks a closed handle still holds are unlocked
    // by the system, but "the time it takes for the operating system to
    // unlock these locks depends upon available system resources", and
    // recommends unlocking explicitly. A failed unlock leaves the lock to
    // the close, as before.
    let _ = file.file().unlock();
    #[cfg(test)]
    seam::at(seam::Point::BeforeClose, tmp);
    drop(file);
    Ok(place(tmp))
}

/// Replace `path` with `bytes` so that a crash or a kill leaves either the old file
/// or the new one, never a truncated mix: the bytes go to `<name>.tmp` beside it
/// through [`write_private_file`] (`0600` on Unix, synced), which is then renamed
/// over `path`; on Unix the directory is synced too, so the rename itself survives a
/// power loss. A stale `.tmp` from an earlier crash is overwritten.
pub fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut name = path.file_name().map(ToOwned::to_owned).ok_or_else(|| {
        CoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} names no file", path.display()),
        ))
    })?;
    name.push(".tmp");
    replace_via(path, &path.with_file_name(name), bytes)
}

/// [`write_private_file_atomic`] through the temporary file `tmp`.
fn replace_via(path: &Path, tmp: &Path, bytes: &[u8]) -> Result<()> {
    write_private_file(tmp, bytes)?;
    fs_err::rename(tmp, path)?;
    sync_parent(path);
    Ok(())
}

/// On Unix, sync the directory holding `path`, so a rename or a link into
/// it survives a power loss.
fn sync_parent(path: &Path) {
    #[cfg(unix)]
    if let Some(dir) = path.parent()
        && let Ok(d) = std::fs::File::open(if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        })
    {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn seed_from(store: &dyn SecretStore, name: &str) -> Result<Option<Zeroizing<[u8; 32]>>> {
    let Some(bytes) = store.get(name)? else {
        return Ok(None);
    };
    if bytes.len() != 32 {
        return Err(CoreError::CorruptKey {
            name: name.to_owned(),
            reason: format!("expected 32 bytes, found {}", bytes.len()),
        });
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&bytes);
    Ok(Some(seed))
}

/// Load the host identity, generating and persisting one on first run.
///
/// Returns the identity and whether it was freshly created.
///
/// Two first starts at once keep one identity: the new seed is stored only
/// if none is yet ([`SecretStore::put_new`]); the start that comes second
/// loads the first one's (audit core-storage-4).
pub fn load_or_create_host_identity(store: &dyn SecretStore) -> Result<(HostIdentity, bool)> {
    if let Some(seed) = seed_from(store, HOST_IDENTITY_SEED)? {
        return Ok((HostIdentity::from_seed(&seed), false));
    }
    let host = HostIdentity::generate()?;
    if store.put_new(HOST_IDENTITY_SEED, host.seed().as_slice())? {
        return Ok((host, true));
    }
    let seed = seed_from(store, HOST_IDENTITY_SEED)?.ok_or_else(|| lost(HOST_IDENTITY_SEED))?;
    Ok((HostIdentity::from_seed(&seed), false))
}

/// Load this machine's device identity, generating and persisting one on first run
/// (once, as [`load_or_create_host_identity`]).
pub fn load_or_create_device_identity(store: &dyn SecretStore) -> Result<(DeviceIdentity, bool)> {
    if let Some(seed) = seed_from(store, DEVICE_IDENTITY_SEED)? {
        return Ok((DeviceIdentity::from_seed(&seed), false));
    }
    let dev = DeviceIdentity::generate()?;
    if store.put_new(DEVICE_IDENTITY_SEED, dev.seed().as_slice())? {
        return Ok((dev, true));
    }
    let seed = seed_from(store, DEVICE_IDENTITY_SEED)?.ok_or_else(|| lost(DEVICE_IDENTITY_SEED))?;
    Ok((DeviceIdentity::from_seed(&seed), false))
}

/// A seed another start stored and then was gone before it could be read.
fn lost(name: &str) -> CoreError {
    CoreError::CorruptKey {
        name: name.to_owned(),
        reason: "stored by another start, then removed before it could be read".to_owned(),
    }
}

/// Replace the host identity with a fresh one ("Rotate ID", `docs/PLAN.md` §B.6).
///
/// Callers must also drop all pairings and unattended grants — they are bound to
/// the old ID by design — and remove Arti's copy of the old key first
/// (`tornect_signal::forget_identity`; see the module docs).
pub fn rotate_host_identity(store: &dyn SecretStore) -> Result<HostIdentity> {
    let host = HostIdentity::generate()?;
    store.put(HOST_IDENTITY_SEED, host.seed().as_slice())?;
    // A temporary file an interrupted write left behind may hold the old seed
    // (the security review of 2026-12-06, note 5).
    store.sweep_temporaries();
    Ok(host)
}

/// Where a test of this module steps in between two file-system steps
/// that another process can come between; only built for tests.
#[cfg(test)]
mod seam {
    use std::cell::RefCell;
    use std::path::Path;

    /// The step a hook runs before.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum Point {
        /// The sweep has judged a temporary file old and opened it, and is
        /// about to take its lock.
        SweepBeforeLock,
        /// The sweep has taken a temporary file's lock and removed the file
        /// or kept it, and is about to close its handle.
        SweepBeforeClose,
        /// `staged` is about to create the temporary file (the path the hook
        /// gets).
        Creating,
        /// `staged` has written and synced the temporary file (the path the
        /// hook gets) and is about to let its lock go.
        Written,
        /// `put` or `put_new` has written its temporary file (the path the
        /// hook gets) and is about to rename or link it into place.
        Placing,
        /// `staged` has written and synced the temporary file (the path the
        /// hook gets), and is about to close its handle.
        BeforeClose,
    }

    type Hook = Box<dyn FnMut(Point, &Path)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Runs `hook` at every point this thread reaches until the guard drops.
    pub(super) fn set(hook: impl FnMut(Point, &Path) + 'static) -> Guard {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
        Guard
    }

    /// Clears the hook when dropped.
    pub(super) struct Guard;

    impl Drop for Guard {
        fn drop(&mut self) {
            HOOK.with(|h| *h.borrow_mut() = None);
        }
    }

    pub(super) fn at(point: Point, path: &Path) {
        let hook = HOOK.with(|h| h.borrow_mut().take());
        if let Some(mut hook) = hook {
            hook(point, path);
            HOOK.with(|h| {
                let mut h = h.borrow_mut();
                if h.is_none() {
                    *h = Some(hook);
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_get_delete_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSecretStore::open(dir.path().join("keys")).unwrap();
        assert!(!store.contains("a").unwrap());
        store.put("a", b"secret").unwrap();
        assert_eq!(store.get("a").unwrap().unwrap().as_slice(), b"secret");
        store.put("a", b"changed").unwrap();
        assert_eq!(store.get("a").unwrap().unwrap().as_slice(), b"changed");
        assert!(store.delete("a").unwrap());
        assert!(!store.delete("a").unwrap());
        assert!(store.get("a").unwrap().is_none());
    }

    #[test]
    fn rejects_unsafe_names() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSecretStore::open(dir.path()).unwrap();
        for bad in ["", "../x", "a/b", ".hidden", "a b", "x\0"] {
            assert!(
                matches!(store.put(bad, b"x"), Err(CoreError::InvalidKeyName(_))),
                "{bad:?} should be rejected"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn files_and_dirs_are_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        let store = FileSecretStore::open(&keys).unwrap();
        store.put("k", b"v").unwrap();
        let dmode = std::fs::metadata(&keys).unwrap().permissions().mode() & 0o777;
        let fmode = std::fs::metadata(keys.join("k.secret"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dmode, 0o700);
        assert_eq!(fmode, 0o600);
    }

    #[test]
    fn identities_persist_across_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSecretStore::open(dir.path()).unwrap();
        let (h1, created) = load_or_create_host_identity(&store).unwrap();
        assert!(created);
        let (h2, created) = load_or_create_host_identity(&store).unwrap();
        assert!(!created);
        assert_eq!(h1.id(), h2.id());

        let (d1, _) = load_or_create_device_identity(&store).unwrap();
        let (d2, _) = load_or_create_device_identity(&store).unwrap();
        assert_eq!(d1.id(), d2.id());

        let h3 = rotate_host_identity(&store).unwrap();
        assert_ne!(h3.id(), h1.id());
        let (h4, _) = load_or_create_host_identity(&store).unwrap();
        assert_eq!(h4.id(), h3.id());
    }

    /// Audit core-storage-4: two first starts at once (a double-click
    /// Explorer registered twice) each find no seed. Both must end with the
    /// one identity on disk, and only one of them says it created it. Before,
    /// both generated a seed and wrote the same `<name>.secret.tmp`: one
    /// rename failed (NotFound), or a process kept and published a seed the
    /// file no longer held.
    #[test]
    fn first_run_identity_is_created_once_under_contention() {
        use std::sync::{Arc, Barrier};
        const RACERS: usize = 8;
        for round in 0..50 {
            let dir = tempfile::tempdir().unwrap();
            let keys = dir.path().join("keys");
            let barrier = Arc::new(Barrier::new(RACERS));
            let racers: Vec<_> = (0..RACERS)
                .map(|_| {
                    let (keys, barrier) = (keys.clone(), Arc::clone(&barrier));
                    std::thread::spawn(move || {
                        let store = FileSecretStore::open(&keys).unwrap();
                        barrier.wait();
                        let host = load_or_create_host_identity(&store)
                            .map(|(h, created)| (h.id(), created))
                            .map_err(|e| e.to_string());
                        let device = load_or_create_device_identity(&store)
                            .map(|(d, created)| (d.id(), created))
                            .map_err(|e| e.to_string());
                        (host, device)
                    })
                })
                .collect();
            let results: Vec<_> = racers.into_iter().map(|t| t.join().unwrap()).collect();
            let store = FileSecretStore::open(&keys).unwrap();
            let (on_disk, _) = load_or_create_host_identity(&store).unwrap();
            let (device_on_disk, _) = load_or_create_device_identity(&store).unwrap();
            let mut host_created = 0;
            let mut device_created = 0;
            for (host, device) in results {
                let (id, created) = host.unwrap_or_else(|e| panic!("round {round}: {e}"));
                assert_eq!(id, on_disk.id(), "round {round}: a host ID not on disk");
                host_created += usize::from(created);
                let (id, created) = device.unwrap_or_else(|e| panic!("round {round}: {e}"));
                assert_eq!(
                    id,
                    device_on_disk.id(),
                    "round {round}: a device not on disk"
                );
                device_created += usize::from(created);
            }
            assert_eq!(host_created, 1, "round {round}");
            assert_eq!(device_created, 1, "round {round}");
            let left: Vec<_> = std::fs::read_dir(&keys)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|n| !n.ends_with(".secret"))
                .collect();
            assert!(left.is_empty(), "round {round}: left behind {left:?}");
        }
    }

    /// Audit core-storage-4, the review's note on `put`: a stale temporary
    /// file of an earlier crash under the old fixed name is not in the way,
    /// and a put leaves no temporary file behind.
    #[test]
    fn put_writes_through_a_unique_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSecretStore::open(dir.path()).unwrap();
        // The old fixed name, taken by a directory: a write through it fails.
        std::fs::create_dir(dir.path().join("a.secret.tmp")).unwrap();
        store.put("a", b"secret").unwrap();
        assert_eq!(store.get("a").unwrap().unwrap().as_slice(), b"secret");
        store.put("a", b"changed").unwrap();
        assert_eq!(store.get("a").unwrap().unwrap().as_slice(), b"changed");
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 2, "{names:?}");
    }

    /// An `age`-old file `name` in `dir` holding a stand-in seed.
    fn aged(dir: &Path, name: &str, age: std::time::Duration) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, [7u8; 32]).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - age)
            .unwrap();
        path
    }

    /// Whether another handle can take `path`'s lock now; a lock it takes is
    /// let go at once, not left to the close (on Windows a lock left so can
    /// outlast the handle, `LockFileEx`).
    fn unlocked(path: &Path) -> bool {
        let other = std::fs::File::options().read(true).open(path).unwrap();
        let free = other.try_lock().is_ok();
        if free {
            let _ = other.unlock();
        }
        free
    }

    /// The security review of 2026-12-06, note 5: the temporary files an
    /// interrupted write left behind (each holds a seed) are removed when the
    /// store opens, this build's and `v0.1.0-slice.2`'s. A file a writer still
    /// holds (another process's first start, inside `put`), one written less
    /// than a minute ago, a link of a temporary's name (not followed), a
    /// folder, the secrets themselves and every other name stay.
    #[test]
    fn leftover_temporary_files_are_swept_and_a_live_writers_file_stays() {
        const HOUR: std::time::Duration = std::time::Duration::from_secs(3600);
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        std::fs::create_dir(&keys).unwrap();
        let crashed = aged(&keys, "host-identity.ed25519-seed.secret.4242-0.tmp", HOUR);
        let legacy = aged(&keys, "device-identity.ed25519-seed.secret.tmp", HOUR);
        let held = aged(
            &keys,
            "device-identity.ed25519-seed.secret.4243-1.tmp",
            HOUR,
        );
        let writer = std::fs::File::options()
            .read(true)
            .write(true)
            .open(&held)
            .unwrap();
        writer.lock().unwrap();
        let fresh = aged(
            &keys,
            "host-identity.ed25519-seed.secret.4244-2.tmp",
            std::time::Duration::from_secs(5),
        );
        let mut stays = vec![fresh.clone()];
        for name in [
            "host-identity.ed25519-seed.secret",
            "notes.tmp",
            "x.secret.12-a.tmp",
            "x.secret.-1.tmp",
            "x.secret.1-.tmp",
            ".hidden.secret.1-1.tmp",
            "x.secret.1-1.tmp.bak",
            "a b.secret.1-1.tmp",
        ] {
            stays.push(aged(&keys, name, HOUR));
        }
        std::fs::create_dir(keys.join("y.secret.1-1.tmp")).unwrap();
        stays.push(keys.join("y.secret.1-1.tmp"));
        #[cfg(unix)]
        let outside = {
            let outside = aged(dir.path(), "outside.secret.9-9.tmp", HOUR);
            std::os::unix::fs::symlink(&outside, keys.join("z.secret.9-9.tmp")).unwrap();
            outside
        };

        let store = FileSecretStore::open(&keys).unwrap();
        assert!(!crashed.exists(), "a crashed write's file stayed");
        assert!(!legacy.exists(), "slice.2's temporary file stayed");
        assert!(held.exists(), "a live writer's file was removed");
        for path in &stays {
            assert!(path.exists(), "{} was removed", path.display());
        }
        #[cfg(unix)]
        {
            assert!(
                keys.join("z.secret.9-9.tmp").is_symlink(),
                "the link was removed"
            );
            assert_eq!(std::fs::read(&outside).unwrap(), [7u8; 32]);
        }

        // The writer lets go and is gone: the next sweep takes the file.
        let _ = writer.unlock();
        drop(writer);
        assert_eq!(store.sweep_temporaries(), 1);
        assert!(!held.exists());
        assert!(fresh.exists());
    }

    /// The security review of 2026-12-06, note 5: Rotate ID leaves no
    /// temporary file of an earlier interrupted write behind, which may hold
    /// the old host seed.
    #[test]
    fn rotate_id_sweeps_a_leftover_copy_of_the_old_seed() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSecretStore::open(dir.path()).unwrap();
        let (old, _) = load_or_create_host_identity(&store).unwrap();
        let leftover = aged(
            dir.path(),
            "host-identity.ed25519-seed.secret.4242-0.tmp",
            std::time::Duration::from_secs(120),
        );
        std::fs::write(&leftover, old.seed().as_slice()).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&leftover)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(120))
            .unwrap();
        let new = rotate_host_identity(&store).unwrap();
        assert_ne!(new.id(), old.id());
        assert!(
            !leftover.exists(),
            "a copy of the old seed outlived Rotate ID"
        );
    }

    /// The security review of followups-b2, note 2: the temporary file's lock
    /// is let go before the rename or the link gives the secret its name. On
    /// Windows a `LockFileEx` lock is mandatory and stays on the file under
    /// its new name, so a reader of the secret in another process (the
    /// second of two first starts, which reads the seed the first one
    /// linked) failed with error 33 while it was held.
    #[test]
    fn the_temporary_files_lock_is_let_go_before_it_is_put_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join("k.secret.4242-8.tmp");
        let free = staged(&tmp, b"v", |tmp| Ok(unlocked(tmp)))
            .unwrap()
            .unwrap();
        assert!(
            free,
            "the lock was still held when the secret took its name"
        );
    }

    /// The second check of followups-b3, note 2: `put` and `put_new`
    /// themselves let the temporary file's lock go before they rename or
    /// link it (the test above calls `staged` alone). A lock held across the
    /// place step stays on the secret on Windows, where every read of it in
    /// another process then fails with error 33.
    #[test]
    fn put_and_put_new_let_the_lock_go_before_the_secret_takes_its_name() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSecretStore::open(dir.path()).unwrap();
        let free = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let _hook = seam::set({
            let free = std::rc::Rc::clone(&free);
            move |point, tmp: &Path| {
                if point == seam::Point::Placing {
                    free.borrow_mut().push(unlocked(tmp));
                }
            }
        });
        store.put("a", b"secret").unwrap();
        assert_eq!(*free.borrow(), [true], "put held the lock");
        assert!(store.put_new("b", b"secret").unwrap());
        assert_eq!(*free.borrow(), [true, true], "put_new held the lock");
        assert_eq!(store.get("a").unwrap().unwrap().as_slice(), b"secret");
        assert_eq!(store.get("b").unwrap().unwrap().as_slice(), b"secret");
    }

    /// The security review of followups-b3, note 3 (point 4): the lock is
    /// let go explicitly while the handle is still open, not left to the
    /// close, which on Windows frees it only in a time that "depends upon
    /// available system resources" (`LockFileEx`).
    #[test]
    fn the_temporary_files_lock_is_let_go_before_its_handle_is_closed() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join("k.secret.4242-9.tmp");
        let free = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let _hook = seam::set({
            let free = std::rc::Rc::clone(&free);
            move |point, tmp: &Path| {
                if point == seam::Point::BeforeClose {
                    free.borrow_mut().push(unlocked(tmp));
                }
            }
        });
        staged(&tmp, b"v", |_| Ok(())).unwrap().unwrap();
        assert_eq!(
            *free.borrow(),
            [true],
            "the lock was held until the handle closed"
        );
    }

    /// The second check of followups-b2, note 2: the temporary file a writer
    /// is filling is locked, so a sweep leaves it alone however old it looks
    /// (a writer stalled in a slow `sync_all`), and takes it once the writer
    /// let it go.
    #[test]
    fn a_writers_temporary_file_is_locked_against_the_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSecretStore::open(dir.path()).unwrap();
        let tmp = dir
            .path()
            .join("host-identity.ed25519-seed.secret.4242-7.tmp");
        let held = write_temporary(&tmp, &[7u8; 32]).unwrap();
        held.file()
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
            .unwrap();
        assert_eq!(store.sweep_temporaries(), 0);
        assert!(tmp.exists(), "a live writer's file was swept");
        let _ = held.file().unlock();
        drop(held);
        assert_eq!(store.sweep_temporaries(), 1);
        assert!(!tmp.exists());
    }

    /// The security review of followups-b4, note 6: `put` and `put_new`
    /// themselves hold the temporary file's lock while it is written and
    /// synced (the test above calls `write_temporary` alone), so a sweep in
    /// another process leaves it alone however long a slow `sync_all` takes.
    #[test]
    fn put_and_put_new_hold_the_lock_while_the_file_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSecretStore::open(dir.path()).unwrap();
        let held = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let _hook = seam::set({
            let held = std::rc::Rc::clone(&held);
            move |point, tmp: &Path| {
                if point == seam::Point::Written {
                    held.borrow_mut().push(!unlocked(tmp));
                }
            }
        });
        store.put("a", b"secret").unwrap();
        assert_eq!(*held.borrow(), [true], "put wrote without the lock");
        assert!(store.put_new("b", b"secret").unwrap());
        assert_eq!(
            *held.borrow(),
            [true, true],
            "put_new wrote without the lock"
        );
    }

    /// The security review of followups-b4, note 1: a file a crashed process
    /// with this process's id left under the temporary name a write picks is
    /// passed over for the next name, never truncated and written into.
    /// Taken over, its old time could be what a sweep in another process had
    /// just read, and on Windows the sweep's second reading, once the writer
    /// let go, may still show it (a write's time is certain only when its
    /// handle closes): the sweep would remove the file before its rename or
    /// link.
    #[test]
    fn a_file_a_crashed_writer_left_under_the_same_name_is_passed_over() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSecretStore::open(dir.path()).unwrap();
        let left = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let hook = {
            let left = std::rc::Rc::clone(&left);
            let mut creating = 0;
            move |point, tmp: &Path| {
                if point == seam::Point::Creating {
                    creating += 1;
                    if creating % 2 == 1 {
                        let name = tmp.file_name().unwrap().to_str().unwrap();
                        let crashed = aged(
                            tmp.parent().unwrap(),
                            name,
                            std::time::Duration::from_secs(3600),
                        );
                        left.borrow_mut().push(crashed);
                    }
                }
            }
        };
        let guard = seam::set(hook);
        store.put("a", b"secret").unwrap();
        assert!(store.put_new("b", b"secret").unwrap());
        drop(guard);
        for crashed in left.borrow().iter() {
            assert_eq!(
                std::fs::read(crashed).ok(),
                Some(vec![7u8; 32]),
                "a crashed writer's file was written into: {}",
                crashed.display()
            );
        }
        assert_eq!(left.borrow().len(), 2, "{:?}", left.borrow());
        assert_eq!(store.get("a").unwrap().unwrap().as_slice(), b"secret");
        assert_eq!(store.get("b").unwrap().unwrap().as_slice(), b"secret");
    }

    /// The security review of followups-b3, note 3 (a): a writer wrote into
    /// a crashed process's temporary file of the same name just after the
    /// sweep read its old time. This build's writers create theirs new and
    /// pass such a file over (the test above); `v0.1.0-slice.2`'s `put`,
    /// run on the same folder, still writes into `<name>.secret.tmp`, with
    /// no lock. The sweep takes the lock, reads the time again, and leaves
    /// the fresh file alone.
    #[test]
    fn a_file_written_between_the_sweeps_age_check_and_its_lock_stays() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSecretStore::open(dir.path()).unwrap();
        let tmp = aged(
            dir.path(),
            "host-identity.ed25519-seed.secret.tmp",
            std::time::Duration::from_secs(3600),
        );
        let mut reached = 0;
        let _hook = seam::set(move |point, path| {
            if point == seam::Point::SweepBeforeLock {
                reached += 1;
                assert_eq!(reached, 1, "the sweep went back to the file");
                // slice.2's put: truncate, write and sync, no lock.
                write_private_file(path, &[9u8; 32]).unwrap();
            }
        });
        assert_eq!(store.sweep_temporaries(), 0);
        assert_eq!(
            std::fs::read(&tmp).unwrap(),
            [9u8; 32],
            "a writer's fresh file was swept"
        );
    }

    /// The QA check of followups-b4: between the sweep's open and its lock,
    /// another process's sweep removed the old file, and a writer of the
    /// same name created, wrote and let go of its own. The sweep's handle
    /// is still the old, unlinked file, whose lock is free and whose time is
    /// old; the writer's file at the name must stay.
    #[cfg(unix)]
    #[test]
    fn a_fresh_file_that_took_the_opened_ones_name_stays() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSecretStore::open(dir.path()).unwrap();
        let tmp = aged(
            dir.path(),
            "host-identity.ed25519-seed.secret.4242-0.tmp",
            std::time::Duration::from_secs(3600),
        );
        let _hook = seam::set(move |point, path| {
            if point == seam::Point::SweepBeforeLock {
                std::fs::remove_file(path).unwrap();
                let writer = write_temporary(path, &[9u8; 32]).unwrap();
                let _ = writer.file().unlock();
            }
        });
        let removed = store.sweep_temporaries();
        assert_eq!(
            std::fs::read(&tmp).ok(),
            Some(vec![9u8; 32]),
            "a writer's fresh file was swept (removed = {removed})"
        );
    }

    /// The QA check of followups-b4, on its own: the file the name holds
    /// when the sweep has its lock is not the one it locked, and its time
    /// is old too (a writer whose clock went back, here a file that holds
    /// its lock): it stays, since its own lock was never taken.
    #[cfg(unix)]
    #[test]
    fn a_file_whose_lock_the_sweep_never_took_stays() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSecretStore::open(dir.path()).unwrap();
        let name = "host-identity.ed25519-seed.secret.4242-0.tmp";
        let tmp = aged(dir.path(), name, std::time::Duration::from_secs(3600));
        let held = std::rc::Rc::new(std::cell::RefCell::new(None));
        let _hook = seam::set({
            let held = std::rc::Rc::clone(&held);
            move |point, path: &Path| {
                if point == seam::Point::SweepBeforeLock {
                    std::fs::remove_file(path).unwrap();
                    let dir = path.parent().unwrap();
                    let name = path.file_name().unwrap().to_str().unwrap();
                    let writer = std::fs::File::options()
                        .read(true)
                        .write(true)
                        .open(aged(dir, name, std::time::Duration::from_secs(3600)))
                        .unwrap();
                    writer.lock().unwrap();
                    *held.borrow_mut() = Some(writer);
                }
            }
        });
        assert_eq!(store.sweep_temporaries(), 0);
        assert!(tmp.exists(), "a file another process holds was swept");
        if let Some(writer) = held.borrow_mut().take() {
            let _ = writer.unlock();
        }
    }

    /// The security review of followups-b4, note 2: a file whose lock the
    /// sweep took and which it then keeps (here a writer wrote it between
    /// the sweep's first age check and its lock, and is about to rename or
    /// link it into place) is let go before the sweep's handle closes. On
    /// Windows a lock left to the close stays on the file, under its new
    /// name too, and every read of the secret is refused meanwhile, even by
    /// the sweeping process's own next handle.
    #[test]
    fn a_file_the_sweep_keeps_is_let_go_before_its_handle_is_closed() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSecretStore::open(dir.path()).unwrap();
        let tmp = aged(
            dir.path(),
            "host-identity.ed25519-seed.secret.4242-0.tmp",
            std::time::Duration::from_secs(3600),
        );
        let free = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let _hook = seam::set({
            let free = std::rc::Rc::clone(&free);
            move |point, path: &Path| match point {
                seam::Point::SweepBeforeLock => std::fs::File::options()
                    .write(true)
                    .open(path)
                    .unwrap()
                    .set_modified(std::time::SystemTime::now())
                    .unwrap(),
                seam::Point::SweepBeforeClose => free.borrow_mut().push(unlocked(path)),
                _ => {}
            }
        });
        assert_eq!(store.sweep_temporaries(), 0);
        assert!(tmp.exists());
        assert_eq!(
            *free.borrow(),
            [true],
            "the sweep's lock was held until its handle closed"
        );
    }

    /// The security review of followups-b3, note 3 (point 2): `put_new`'s
    /// temporary file vanished before its link (a sweep in another process
    /// took it), and before the store could act on that, another first start
    /// linked its own seed under the name. `put_new` must not rename over
    /// that seed, as its fallback to `put` did: it stages and links once
    /// more, which finds the name taken. A second vanished file is an error.
    #[test]
    fn a_vanished_temporary_file_never_lets_put_new_overwrite_another_seed() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSecretStore::open(dir.path()).unwrap();
        let secret = dir.path().join("k.secret");
        let mut placing = 0;
        let hook = {
            let secret = secret.clone();
            move |point, tmp: &Path| {
                if point != seam::Point::Placing {
                    return;
                }
                placing += 1;
                if placing == 1 {
                    std::fs::remove_file(tmp).unwrap();
                } else {
                    std::fs::write(&secret, [5u8; 32]).unwrap();
                }
            }
        };
        let guard = seam::set(hook);
        let stored = store.put_new("k", &[1u8; 32]).unwrap();
        drop(guard);
        assert_eq!(
            std::fs::read(&secret).unwrap(),
            [5u8; 32],
            "the other start's seed was overwritten"
        );
        assert!(!stored, "put_new says it stored its secret");

        let _guard = seam::set(|point, tmp: &Path| {
            if point == seam::Point::Placing {
                std::fs::remove_file(tmp).unwrap();
            }
        });
        assert!(store.put_new("j", &[1u8; 32]).is_err());
        assert!(!dir.path().join("j.secret").exists());
    }

    #[test]
    fn corrupt_seed_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSecretStore::open(dir.path()).unwrap();
        store.put(HOST_IDENTITY_SEED, b"short").unwrap();
        assert!(matches!(
            load_or_create_host_identity(&store),
            Err(CoreError::CorruptKey { .. })
        ));
    }
}
