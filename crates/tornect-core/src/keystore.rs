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
}

/// File-based secret store: one private file per entry.
#[derive(Debug, Clone)]
pub struct FileSecretStore {
    dir: PathBuf,
}

impl FileSecretStore {
    /// Open (creating if needed, with private permissions) the store directory.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        create_private_dir(&dir)?;
        Ok(Self { dir })
    }

    /// The directory backing this store.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path_for(&self, name: &str) -> Result<PathBuf> {
        let ok = !name.is_empty()
            && name.len() <= 128
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            && !name.starts_with('.');
        if !ok {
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
        replace_via(&path, &Self::temporary_for(&path), secret)
    }

    /// The secret is written whole to a temporary file first, then linked
    /// under its name, which fails if the name is taken: a reader never
    /// sees half a secret, and of two writers exactly one stores it. Where
    /// the file system has no hard links, the check and the rename are two
    /// steps, as [`SecretStore::put_new`]'s default.
    fn put_new(&self, name: &str, secret: &[u8]) -> Result<bool> {
        let path = self.path_for(name)?;
        create_private_dir(&self.dir)?;
        let tmp = Self::temporary_for(&path);
        write_private_file(&tmp, secret)?;
        let linked = std::fs::hard_link(&tmp, &path);
        let _ = std::fs::remove_file(&tmp);
        match linked {
            Ok(()) => {
                sync_parent(&path);
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(_) if path.exists() => Ok(false),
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
    Ok(host)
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
