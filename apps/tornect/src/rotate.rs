//! Rotate ID (`docs/PLAN.md` §B.8.9, §B.8.12): a new Tornect ID. Everything
//! unattended is wiped first, by the guard's rotate operation
//! (deny-direction, no re-authentication), which logs `HostIdRotated`; then
//! the old ID's Tor keys and service state go, a new identity seed is
//! written, and the unattended passwords this device remembers for other
//! computers go with the old ID. The command line and the window run this
//! one function; neither logs `HostIdRotated` of its own.

use anyhow::Context as _;
use tornect_core::keystore::{self, load_or_create_host_identity};
use tornect_core::session_log::Actor;
use tornect_core::unattended::credentials::SavedPasswords;
use tornect_core::unattended::guard::MutationGuard;
use tornect_core::{Paths, SecretStore, TornectId};

use crate::ua_client;

/// What a rotation did.
#[derive(Debug)]
pub(crate) struct Rotated {
    /// How many grants the guard wiped.
    pub grants: usize,
    /// The new Tornect ID.
    pub id: TornectId,
    /// The old ID's Tor keys and service state that were removed.
    pub forgotten: tornect_signal::ForgottenIdentity,
    /// How many remembered passwords were deleted, or why not all were.
    pub passwords: anyhow::Result<usize>,
    /// How many of this home's daily log files were deleted or emptied, and
    /// how many could not be: a library's warning in them can name the start
    /// of the old ID.
    pub logs: tornect_core::telemetry::PurgedLogs,
}

/// A rotation that stopped after the guard's wipe: unattended access was
/// removed, but the identity step failed, so this home keeps its old ID. It
/// reads as its `error` does, so the command line says what it said before.
#[derive(Debug)]
pub(crate) struct PartialRotation {
    /// Why the identity step failed.
    pub error: anyhow::Error,
}

impl std::fmt::Display for PartialRotation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.error, f)
    }
}

impl std::error::Error for PartialRotation {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.error.source()
    }
}

/// Rotate the ID of the home `paths` as `by`: `guard`'s rotate operation
/// first, then the identity in `store`; `saved` are this device's remembered
/// passwords (the keychain's, a test's own vault), when it has a device key.
/// The Tor keys are removed before the new seed is written, so a failure
/// there leaves the old identity whole rather than half rotated. A failure
/// after the guard's wipe is a [`PartialRotation`]: every grant is gone, and
/// the ID is the old one.
pub(crate) fn rotate_id(
    paths: &Paths,
    guard: &MutationGuard,
    by: Actor,
    store: &dyn SecretStore,
    saved: Option<&SavedPasswords>,
) -> anyhow::Result<Rotated> {
    let grants = guard.rotate_id(by)?;
    let (id, forgotten) = new_identity(paths, store)
        .map_err(|error| anyhow::Error::new(PartialRotation { error }))?;
    let passwords = saved.map_or(Ok(0), |saved| ua_client::forget_all(paths, saved));
    let logs = tornect_core::telemetry::purge_log_files(&paths.log_dir);
    Ok(Rotated {
        grants,
        id,
        forgotten,
        passwords,
        logs,
    })
}

/// The identity step of a rotation: the old ID's Tor keys and service state
/// go, then a new identity seed is written into `store`.
fn new_identity(
    paths: &Paths,
    store: &dyn SecretStore,
) -> anyhow::Result<(TornectId, tornect_signal::ForgottenIdentity)> {
    let mut forgotten = tornect_signal::ForgottenIdentity::default();
    if store.contains(keystore::HOST_IDENTITY_SEED)? {
        let (old, _) = load_or_create_host_identity(store)?;
        forgotten = tornect_signal::forget_identity(paths, &old.id())
            .context("removing the old Tornect ID from the Tor keystore and state")?;
    }
    let host = keystore::rotate_host_identity(store)?;
    Ok((host.id(), forgotten))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tornect_core::keystore::FileSecretStore;
    use tornect_core::session_log::{SessionEvent, SessionLog};
    use tornect_core::unattended::clock::SystemClock;
    use tornect_core::unattended::grant::Preset;
    use tornect_core::unattended::guard::{
        AllowAllPaired, AllowAllReAuth, NoSessionActivity, RandomServerSetupSource,
    };
    use tornect_core::unattended::ipc::GrantOptions;
    use tornect_core::unattended::store::GrantStore;

    use super::*;

    /// §B.8.9, §B.8.12: Rotate ID wipes every grant through the guard, which
    /// logs the one `HostIdRotated` line (by the actor), then gives this home
    /// a new ID and deletes the passwords this device remembers for others,
    /// in a vault of the test's own.
    #[test]
    fn rotate_id_wipes_the_grants_through_the_guard() {
        use tornect_core::unattended::credentials::PasswordVault as _;
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(tmp.path());
        paths.ensure().unwrap();
        let secrets = Arc::new(FileSecretStore::open(paths.keys_dir()).unwrap());
        let (old, _) = load_or_create_host_identity(&*secrets).unwrap();
        let log = SessionLog::new(paths.sessions_log());
        let store = GrantStore::open(
            &paths,
            Arc::clone(&secrets) as Arc<dyn SecretStore>,
            Arc::new(SystemClock::default()),
            log.clone(),
        )
        .unwrap();
        let guard = MutationGuard::new(
            store,
            Arc::new(AllowAllReAuth::default()),
            Arc::new(NoSessionActivity),
            Arc::new(tornect_core::levels::FixedFacts::linux()),
        )
        .with_paired_devices(Arc::new(AllowAllPaired))
        .with_server_setup_source(Arc::new(RandomServerSetupSource));
        guard.master_on(Actor::Cli, &[0x42; 32]).unwrap();
        for i in [1u8, 2] {
            guard
                .create_grant(
                    Actor::Cli,
                    &tornect_core::DeviceId::from_bytes([i; 32]),
                    Preset::HeadlessBox,
                    &GrantOptions::default(),
                    &[0u8; 192],
                    false,
                )
                .unwrap();
        }
        let vault = Arc::new(tornect_core::unattended::credentials::MemoryVault::new());
        let saved = SavedPasswords::new(Some(vault.clone()), [1; 32]);
        let elsewhere = TornectId::from_bytes([5; 32]);
        vault.put(&saved.entry(&elsewhere), "remembered").unwrap();
        let mut known = tornect_core::trusted::KnownHosts::default();
        known.pin(elsewhere, "Desk", [9; 32], 1);
        known
            .save(&tornect_core::trusted::known_hosts_file(&paths))
            .unwrap();

        let rotated = rotate_id(&paths, &guard, Actor::Ui, &*secrets, Some(&saved)).unwrap();
        assert_eq!(rotated.grants, 2);
        assert!(guard.store().grants().is_empty(), "every grant wiped");
        assert_ne!(rotated.id, old.id(), "a new ID");
        let (now, created) = load_or_create_host_identity(&*secrets).unwrap();
        assert!(!created);
        assert_eq!(now.id(), rotated.id, "the new seed is what starts next");
        assert_eq!(rotated.passwords.unwrap(), 1);
        assert!(vault.names().is_empty());
        let rotations: Vec<_> = log
            .read_all()
            .unwrap()
            .into_iter()
            .filter(|r| r.event == SessionEvent::HostIdRotated)
            .collect();
        assert_eq!(rotations.len(), 1, "one line, the guard's");
        assert_eq!(rotations[0].by, Some(Actor::Ui));
    }

    /// The security review of 2026-12-06, note 3: Rotate ID deletes this
    /// home's daily log files (a library's warning in them can name the start
    /// of the old ID); `sessions.log`, which records the rotation, and every
    /// other file stay. (Today's file, emptied in place, is the telemetry
    /// test's.)
    #[test]
    fn rotate_id_purges_the_daily_log_files() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(tmp.path());
        paths.ensure().unwrap();
        let secrets = Arc::new(FileSecretStore::open(paths.keys_dir()).unwrap());
        let (old, _) = load_or_create_host_identity(&*secrets).unwrap();
        let short = &old.id().onion_address()[..8];
        std::fs::create_dir_all(&paths.log_dir).unwrap();
        let older = paths.log_dir.join("tornect.2026-11-30.log");
        std::fs::write(&older, format!("a warning naming tornect-{short}\n")).unwrap();
        let other = paths.log_dir.join("notes.txt");
        std::fs::write(&other, "kept\n").unwrap();
        let log = SessionLog::new(paths.sessions_log());
        let store = GrantStore::open(
            &paths,
            Arc::clone(&secrets) as Arc<dyn SecretStore>,
            Arc::new(SystemClock::default()),
            log.clone(),
        )
        .unwrap();
        let guard = MutationGuard::new(
            store,
            Arc::new(AllowAllReAuth::default()),
            Arc::new(NoSessionActivity),
            Arc::new(tornect_core::levels::FixedFacts::linux()),
        );
        let rotated = rotate_id(&paths, &guard, Actor::Cli, &*secrets, None).unwrap();
        assert_eq!(rotated.logs.purged, 1);
        assert_eq!(rotated.logs.failed, 0);
        assert!(!older.exists(), "an earlier day's file stayed");
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "kept\n");
        assert!(
            log.read_all()
                .unwrap()
                .iter()
                .any(|r| r.event == SessionEvent::HostIdRotated),
            "sessions.log lost its rotation line"
        );
    }

    /// As the operator ruled: `tornect rotate-id` refuses while a host
    /// holds the unattended store (it opens the store as the command line's
    /// offline route does), and changes nothing.
    #[test]
    fn the_command_line_rotate_id_refuses_while_a_host_holds_the_store() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(tmp.path());
        paths.ensure().unwrap();
        let secrets = Arc::new(FileSecretStore::open(paths.keys_dir()).unwrap());
        let (before, _) = load_or_create_host_identity(&*secrets).unwrap();
        let held = GrantStore::open(
            &paths,
            Arc::clone(&secrets) as Arc<dyn SecretStore>,
            Arc::new(SystemClock::default()),
            SessionLog::new(paths.sessions_log()),
        )
        .unwrap();
        let refused = crate::cmd_rotate_id(&paths, true).unwrap_err();
        assert!(
            format!("{refused:#}").contains(crate::ROTATE_NEEDS_TORNECT_CLOSED),
            "{refused:#}"
        );
        let (after, _) = load_or_create_host_identity(&*secrets).unwrap();
        assert_eq!(after.id(), before.id(), "the ID is unchanged");
        drop(held);
    }

    /// The ID `paths` holds now.
    fn current_id(paths: &Paths) -> TornectId {
        let secrets = FileSecretStore::open(paths.keys_dir()).unwrap();
        load_or_create_host_identity(&secrets).unwrap().0.id()
    }

    /// app-cli-host-7: a host that runs without the unattended store (one
    /// started while another command held it, M1-46) holds only the host
    /// lock. `tornect rotate-id --yes` refused only on the store's lock, so it
    /// rotated under that host; it now refuses while any host holds the host
    /// lock, and changes nothing.
    #[test]
    fn the_command_line_rotate_id_refuses_beside_a_host_without_its_store() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(tmp.path());
        let before = current_id(&paths);
        let host = crate::host::HostLock::acquire(&paths).unwrap();
        let refused = crate::cmd_rotate_id(&paths, true).unwrap_err();
        assert!(
            format!("{refused:#}").contains(crate::ROTATE_NEEDS_TORNECT_CLOSED),
            "{refused:#}"
        );
        assert_eq!(current_id(&paths), before, "the ID is unchanged");
        drop(host);
    }

    /// app-cli-host-7: a host that starts while `tornect rotate-id --yes`
    /// runs, after its check and right before the rotation, cannot take the
    /// host lock (the command holds it to the end), so no host serves the ID
    /// being replaced; the rotation goes through and gives the lock back, and
    /// a host started afterwards runs.
    #[test]
    fn a_host_cannot_start_between_the_check_and_the_rotation() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(tmp.path());
        let before = current_id(&paths);
        let mut started = None;
        let rotated = crate::rotate_id_unless_hosting(&paths, || {
            started = Some(crate::host::HostLock::acquire(&paths));
        })
        .expect("rotated");
        let started = started.expect("the hook ran");
        assert!(
            started.is_err(),
            "a host started between the check and the rotation"
        );
        assert_ne!(rotated.id, before);
        assert_eq!(current_id(&paths), rotated.id);
        assert_eq!(crate::host::HostLock::holder(&paths), None, "given back");
        drop(crate::host::HostLock::acquire(&paths).expect("a host starts after"));
    }
}
