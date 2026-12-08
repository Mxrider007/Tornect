//! `tornect devices --clear-refusals` (finding premortem-e2e-6): lift the
//! temporary refusal of pairing that a device earned when the person here
//! refused its pairing requests again and again (`docs/PLAN.md` §B.3, decision
//! M1-9), for one device or for all, and forget their count of refusals.
//!
//! It grants nothing: a device let go of here still pairs only through the
//! code comparison and a person's answer. It runs only while no host serves
//! this home, and holds the host lock while it works, so no host can start
//! (and keep, then write back, the refusals it had in memory) in between.
//! Each record it removes leaves a `pair_rejected` line with the detail
//! [`REFUSALS_CLEARED`] in `sessions.log` (an event kind the published
//! v0.1.0-slice.2 reader knows; a kind it does not know would make it skip
//! the line), written before the file changes and tagged with the home's
//! log key where one exists ([`KeyedLog`]).

use anyhow::Context as _;
use tornect_core::Paths;
use tornect_core::id::DeviceId;
use tornect_core::session_log::{Actor, SessionEvent, SessionLog, SessionRecord};
use tornect_core::trusted::{self, PeerBan, TrustedDevices};

use crate::host::HostLock;

/// The `detail` of the `pair_rejected` line `tornect devices
/// --clear-refusals` writes for each device it let go of. Not a wire code.
pub(crate) const REFUSALS_CLEARED: &str = "REFUSALS_CLEARED";

/// The word that names every device.
pub(crate) const ALL: &str = "all";

/// What the command says when no device has refusals here.
const NOTHING_TO_CLEAR: &str =
    "No device is refused or has refusals counted here: nothing to clear.";

/// `tornect devices --clear-refusals <which>`: print what was done.
pub fn clear_refusals(paths: &Paths, which: &str) -> anyhow::Result<()> {
    for line in clear(paths, which, trusted::unix_now())? {
        println!("{line}");
    }
    Ok(())
}

/// Lift the refusals `which` names (a device's fingerprint or ID, or
/// [`ALL`]) at `now`, and say what was done, one line each.
pub(crate) fn clear(paths: &Paths, which: &str, now: u64) -> anyhow::Result<Vec<String>> {
    if let Some(holder) = HostLock::holder(paths) {
        anyhow::bail!(host_running(paths, &holder));
    }
    let file = paths.trusted_devices_file();
    // A home never used: no refusal was ever counted, and nothing is created.
    if !file.exists() {
        return Ok(vec![NOTHING_TO_CLEAR.to_owned()]);
    }
    // Only a lock some host holds is a running host.
    let _lock = HostLock::acquire(paths).map_err(|e| match HostLock::holder(paths) {
        Some(holder) => anyhow::anyhow!("{}", host_running(paths, &holder)),
        None => anyhow::anyhow!(
            "could not take the host lock of {} ({e:#}), so nothing was cleared",
            paths.state_dir.display()
        ),
    })?;
    let mut devices = TrustedDevices::load(&file)?;
    let target = if which.trim().eq_ignore_ascii_case(ALL) {
        None
    } else {
        match find(&devices.bans, which) {
            Some(device) => Some(device),
            None => anyhow::bail!(no_such_refusal(which, &devices.bans, now)),
        }
    };
    let gone = devices.clear_refusals(target.as_ref());
    if gone.is_empty() {
        return Ok(vec![NOTHING_TO_CLEAR.to_owned()]);
    }
    // The lines, then the file (as the unattended store logs a change
    // before it saves it): a refusal is never lifted without its line.
    let log = KeyedLog::open(paths)?;
    for ban in &gone {
        log.append(
            &SessionRecord::now(SessionEvent::PairRejected)
                .device(ban.device)
                .detail(REFUSALS_CLEARED)
                .by(Actor::Cli),
        )?;
    }
    devices.coarsen(now);
    devices
        .save(&file)
        .context("sessions.log says the refusals were cleared, but the file was not saved")?;
    let mut lines: Vec<String> = gone.iter().map(|ban| row(ban, now)).collect();
    lines.insert(
        0,
        format!(
            "Cleared the pairing refusals of {} device(s); each may ask to pair again, and is \
             paired only if the codes match and someone here says yes:",
            gone.len()
        ),
    );
    Ok(lines)
}

/// This home's `sessions.log`, keyed as the host's unattended store keys its
/// own lines (§B.8.13), as `crate::ua_client`'s own appends are: with the
/// `K_log` of `keys/` where a `K_master` exists, since every line past the
/// key's epoch must carry its tag or each later host start reads the log as
/// modified there (and checks no line after it); untagged where none exists
/// or its entry does not parse, as the store appends then. Each append reads
/// the key once it holds the log's lock ([`SessionLog::append_keyed_by`]), so
/// a key the window's host creates while the append waits for that lock tags
/// the line. Where it exists but cannot be read the append is an error and
/// writes nothing, and the caller changes nothing: an untagged line would
/// break the chain, and this process cannot hold it back until the key can
/// be read, as the host's store does.
struct KeyedLog {
    log: SessionLog,
    keys: tornect_core::keystore::FileSecretStore,
    keys_dir: std::path::PathBuf,
}

impl KeyedLog {
    fn open(paths: &Paths) -> anyhow::Result<Self> {
        Ok(Self {
            log: SessionLog::new(paths.sessions_log()),
            keys: tornect_core::keystore::FileSecretStore::open(paths.keys_dir())?,
            keys_dir: paths.keys_dir(),
        })
    }

    fn append(&self, record: &SessionRecord) -> anyhow::Result<()> {
        match self
            .log
            .append_keyed_by(record, &|| crate::ua_client::log_key(&self.keys))
        {
            Ok(_) => Ok(()),
            Err(e) if SessionLog::withheld(&e) => anyhow::bail!(
                "this home's log key could not be read, so nothing was cleared: sessions.log \
                 must record the change with it. Check that {} is readable, then run this again",
                self.keys_dir.display()
            ),
            Err(e) => Err(e).context("sessions.log could not record it, so nothing was cleared"),
        }
    }
}

/// The record `which` names: a fingerprint (with or without its dashes, in
/// any case) or a whole device ID.
fn find(bans: &[PeerBan], which: &str) -> Option<DeviceId> {
    let wanted: String = which
        .trim()
        .chars()
        .filter(|c| *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let by_id = which.trim().parse::<DeviceId>().ok();
    bans.iter().map(|b| b.device).find(|d| {
        Some(*d) == by_id || (!wanted.is_empty() && d.fingerprint().replace('-', "") == wanted)
    })
}

/// One record as the command shows it: the fingerprint, the refusals
/// counted and whether pairing is refused now.
fn row(ban: &PeerBan, now: u64) -> String {
    let state = match ban.temp_ban_until.filter(|&until| until > now) {
        Some(until) => format!(
            "refused for about {} more min",
            until.saturating_sub(now).div_ceil(60)
        ),
        None => "not refused now".to_owned(),
    };
    format!(
        "  {}  ({} refusal(s) counted; {state})",
        ban.device.fingerprint(),
        ban.reject_count
    )
}

/// What the command says when `which` names no record.
fn no_such_refusal(which: &str, bans: &[PeerBan], now: u64) -> String {
    if bans.is_empty() {
        return format!(
            "no device has pairing refusals counted here, so there is nothing to clear for \
             {which:?}"
        );
    }
    let rows: Vec<String> = bans.iter().map(|ban| row(ban, now)).collect();
    format!(
        "no device with pairing refusals here matches {which:?}; give one of these \
         fingerprints, or `{ALL}`:\n{}",
        rows.join("\n")
    )
}

/// What the command says while a host serves the home.
fn host_running(paths: &Paths, holder: &str) -> String {
    format!(
        "a Tornect host is running for {} ({holder}); it keeps the refusals in memory and \
         would write them back. Quit Tornect's window, or stop `tornect host` (Ctrl-C), then \
         run this again",
        paths.state_dir.display()
    )
}

#[cfg(test)]
mod tests {
    use tornect_core::trusted::BanPolicy;

    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn dev(b: u8) -> DeviceId {
        DeviceId::from_bytes([b; 32])
    }

    /// A home whose trusted-devices file pins one device and holds the
    /// refusals of two others: one refused now, one with a refusal counted.
    fn home() -> (tempfile::TempDir, Paths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(dir.path());
        paths.ensure().unwrap();
        let mut devices = TrustedDevices::default();
        devices.pin(dev(1), "Laptop", NOW - 100);
        let policy = BanPolicy::default();
        for _ in 0..3 {
            devices.record_reject(dev(2), NOW - 60, &policy);
        }
        devices.record_reject(dev(3), NOW - 60, &policy);
        devices.save(&paths.trusted_devices_file()).unwrap();
        (dir, paths)
    }

    fn records(paths: &Paths) -> Vec<SessionRecord> {
        SessionLog::new(paths.sessions_log()).read_all().unwrap()
    }

    /// Finding premortem-e2e-6: one device's refusals are lifted by its
    /// fingerprint, in any case and without dashes, and only its own: its
    /// ban and its count go, the pairing of another device and the other
    /// refused device stay, and `sessions.log` says so with a line the
    /// published reader knows (`pair_rejected`, detail `REFUSALS_CLEARED`,
    /// by the command line). Nothing is pinned.
    #[test]
    fn one_devices_refusals_are_cleared_and_logged() {
        let (_dir, paths) = home();
        let banned = dev(2);
        assert!(
            TrustedDevices::load(&paths.trusted_devices_file())
                .unwrap()
                .banned_until(&banned, NOW)
                .is_some()
        );
        let which = banned.fingerprint().replace('-', "").to_ascii_uppercase();
        let said = clear(&paths, &which, NOW).unwrap();
        assert!(said[0].contains("1 device(s)"), "{said:?}");
        assert!(said[1].contains(&banned.fingerprint()), "{said:?}");
        let after = TrustedDevices::load(&paths.trusted_devices_file()).unwrap();
        assert_eq!(after.banned_until(&banned, NOW), None);
        assert!(
            after.bans.iter().all(|b| b.device != banned),
            "the count is gone"
        );
        assert_eq!(after.bans.len(), 1, "the other device's count stays");
        assert!(after.is_trusted(&dev(1)));
        assert!(!after.is_trusted(&banned), "nothing is pinned");
        let log = records(&paths);
        assert_eq!(log.len(), 1, "{log:?}");
        assert_eq!(log[0].event, SessionEvent::PairRejected);
        assert_eq!(log[0].detail.as_deref(), Some(REFUSALS_CLEARED));
        assert_eq!(log[0].peer_device, Some(banned));
        assert_eq!(log[0].by, Some(Actor::Cli));
    }

    /// `all` lifts every record, a line each; a name that matches nothing
    /// changes nothing and lists the fingerprints there are; a second `all`
    /// has nothing left to do and writes no line.
    #[test]
    fn all_clears_every_record_and_a_wrong_name_changes_nothing() {
        let (_dir, paths) = home();
        let wrong = clear(&paths, "0000-0000-0000-0000", NOW)
            .unwrap_err()
            .to_string();
        assert!(wrong.contains(&dev(2).fingerprint()), "{wrong}");
        assert!(wrong.contains(&dev(3).fingerprint()), "{wrong}");
        assert_eq!(
            TrustedDevices::load(&paths.trusted_devices_file())
                .unwrap()
                .bans
                .len(),
            2
        );
        assert!(records(&paths).is_empty());

        let said = clear(&paths, "ALL", NOW).unwrap();
        assert_eq!(said.len(), 3, "{said:?}");
        let after = TrustedDevices::load(&paths.trusted_devices_file()).unwrap();
        assert!(after.bans.is_empty());
        assert!(after.is_trusted(&dev(1)));
        assert_eq!(records(&paths).len(), 2);

        let again = clear(&paths, "all", NOW).unwrap();
        assert!(again[0].contains("nothing to clear"), "{again:?}");
        assert_eq!(records(&paths).len(), 2, "no line for nothing done");
    }

    /// While a host holds the home's lock (the terminal host or the window),
    /// the command refuses and changes nothing: that host keeps the refusals
    /// in memory and would write them back.
    #[test]
    fn a_running_host_keeps_its_refusals() {
        let (_dir, paths) = home();
        let host = HostLock::acquire(&paths).unwrap();
        let refused = clear(&paths, ALL, NOW).unwrap_err().to_string();
        assert!(refused.contains("host is running"), "{refused}");
        assert_eq!(
            TrustedDevices::load(&paths.trusted_devices_file())
                .unwrap()
                .bans
                .len(),
            2
        );
        assert!(records(&paths).is_empty());
        drop(host);
        assert_eq!(clear(&paths, ALL, NOW).unwrap().len(), 3);
    }

    /// The unattended store of `paths`, loaded as a host loads it.
    fn host_store(paths: &Paths) -> tornect_core::unattended::store::GrantStore {
        use std::sync::Arc;
        use tornect_core::keystore::FileSecretStore;
        use tornect_core::unattended::clock::SystemClock;
        use tornect_core::unattended::store::GrantStore;
        let secrets = Arc::new(FileSecretStore::open(paths.keys_dir()).unwrap());
        GrantStore::open(
            paths,
            secrets,
            Arc::new(SystemClock::default()),
            SessionLog::new(paths.sessions_log()),
        )
        .unwrap()
    }

    /// [`home`] where unattended access was once set up: the store holds
    /// `K_master`, every `sessions.log` line from then on carries its tag
    /// (§B.8.13), and the store keeps the chain's head.
    fn keyed_home() -> (tempfile::TempDir, Paths) {
        use std::sync::Arc;
        use tornect_core::unattended::guard::{
            AllowAllReAuth, MutationGuard, NoSessionActivity, RandomServerSetupSource,
        };
        let (dir, paths) = home();
        let guard = MutationGuard::new(
            host_store(&paths),
            Arc::new(AllowAllReAuth::default()),
            Arc::new(NoSessionActivity),
            Arc::new(tornect_core::levels::FixedFacts::linux()),
        )
        .with_server_setup_source(Arc::new(RandomServerSetupSource));
        guard.master_on(Actor::Cli, &[0x42; 32]).unwrap();
        (dir, paths)
    }

    /// The tamper check the next host start runs on `sessions.log`: what its
    /// load found, then the check that moves the head.
    fn host_start_check(
        paths: &Paths,
    ) -> (
        tornect_core::session_log::ChainReport,
        tornect_core::session_log::ChainReport,
    ) {
        let store = host_store(paths);
        let found = store.take_found_log().unwrap().unwrap();
        (found, store.verify_log().unwrap())
    }

    /// Review of group r2-host-cli-1 (blocking, §B.8.13): in a home whose
    /// `sessions.log` is keyed, the command's lines carry the `K_log` tag
    /// as the host's own do, so the next host start finds the log intact
    /// past the stored head. An untagged line there read as "log modified
    /// or truncated" at every start, and no later line was checked again.
    #[test]
    fn a_keyed_log_stays_intact_after_clearing() {
        use tornect_core::session_log::ChainStatus;
        let (_dir, paths) = keyed_home();
        let (found, _) = host_start_check(&paths);
        assert_eq!(found.status, ChainStatus::Valid, "{found:?}");

        clear(&paths, &dev(2).fingerprint(), NOW).unwrap();
        let (found, checked) = host_start_check(&paths);
        assert_eq!(
            (&found.status, found.tagged_beyond_head),
            (&ChainStatus::Valid, 1),
            "{found:?}"
        );
        assert_eq!(checked.status, ChainStatus::Valid, "{checked:?}");

        clear(&paths, ALL, NOW).unwrap();
        let (found, _) = host_start_check(&paths);
        assert_eq!(
            (&found.status, found.tagged_beyond_head),
            (&ChainStatus::Valid, 1),
            "{found:?}"
        );
        let log = records(&paths);
        let cleared: Vec<_> = log
            .iter()
            .filter(|r| r.detail.as_deref() == Some(REFUSALS_CLEARED))
            .map(|r| r.peer_device)
            .collect();
        assert_eq!(cleared, [Some(dev(2)), Some(dev(3))]);
    }

    /// Integration review, files and locks (low): each of the command's lines
    /// reads the home's log key once its append holds the log's lock, so a key
    /// that appears while it waits for that lock (the window's host turning
    /// unattended access on, whose first tagged line waits for the same lock)
    /// tags it. Read once before the first append, the key was none, and the
    /// lines went in untagged after that host's first tagged one, which every
    /// later start read as "untagged line after the chain started".
    #[test]
    fn lines_that_wait_for_the_lock_are_keyed_with_a_key_made_meanwhile() {
        use tornect_core::keystore::{FileSecretStore, SecretStore as _};
        use tornect_core::session_log::{line_tag, parse_line_chain};
        use tornect_core::unattended::codec::{MASTER_KEY_ENTRY, MasterKey};

        let (_dir, paths) = home();
        // Another writer's append holds the log's lock.
        std::fs::create_dir_all(&paths.log_dir).unwrap();
        let held = std::fs::File::create(paths.sessions_log().with_file_name("sessions.log.lock"))
            .unwrap();
        held.lock().unwrap();
        let clearing = {
            let paths = paths.clone();
            std::thread::spawn(move || clear(&paths, ALL, NOW))
        };
        std::thread::sleep(std::time::Duration::from_millis(300));
        let master = MasterKey::generate().unwrap();
        FileSecretStore::open(paths.keys_dir())
            .unwrap()
            .put(MASTER_KEY_ENTRY, &master.to_entry())
            .unwrap();
        // Let go by name: Windows lets a lock go when its handle closes only
        // as soon as "available system resources" allow.
        held.unlock().unwrap();
        drop(held);
        assert_eq!(clearing.join().unwrap().unwrap().len(), 3);

        let log = std::fs::read_to_string(paths.sessions_log()).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 2, "{log}");
        for line in lines {
            let chain = parse_line_chain(line).unwrap();
            assert_eq!(
                chain.tag,
                Some(line_tag(&master.k_log(), &chain.without_tag)),
                "{line}"
            );
        }
    }

    /// Where the home's log key exists but cannot be read (here: its file
    /// unreadable), the command refuses and changes nothing, neither the
    /// refusals nor the log: an untagged line would break the chain, and a
    /// change without its line would go unrecorded.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_log_key_clears_nothing() {
        use std::os::unix::fs::PermissionsExt as _;
        use tornect_core::unattended::codec::MASTER_KEY_ENTRY;
        let (_dir, paths) = keyed_home();
        let log_before = std::fs::read(paths.sessions_log()).unwrap();
        let key = paths.keys_dir().join(format!("{MASTER_KEY_ENTRY}.secret"));
        assert!(key.is_file(), "the file keystore's entry");
        let mode = std::fs::metadata(&key).unwrap().permissions();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o000)).unwrap();
        let refused = clear(&paths, ALL, NOW);
        std::fs::set_permissions(&key, mode).unwrap();
        let refused = refused.unwrap_err().to_string();
        assert!(refused.contains("nothing was cleared"), "{refused}");
        assert_eq!(
            TrustedDevices::load(&paths.trusted_devices_file())
                .unwrap()
                .bans
                .len(),
            2
        );
        assert_eq!(std::fs::read(paths.sessions_log()).unwrap(), log_before);
        assert_eq!(clear(&paths, ALL, NOW).unwrap().len(), 3);
    }

    /// QA note of the review of group r2-host-cli-1: only a host that holds
    /// the lock is named as running. A home never used has nothing to clear,
    /// and a lock that cannot be taken for another reason says so, without
    /// blaming a host that is not there; nothing is cleared either way.
    #[test]
    fn a_lock_error_does_not_blame_a_host() {
        let dir = tempfile::tempdir().unwrap();
        let never = Paths::from_home(dir.path().join("never"));
        let said = clear(&never, ALL, NOW).unwrap();
        assert!(said[0].contains("nothing to clear"), "{said:?}");
        assert!(!never.state_dir.exists(), "nothing created");

        let (_dir, paths) = home();
        std::fs::create_dir(paths.host_lock()).unwrap();
        let refused = clear(&paths, ALL, NOW).unwrap_err().to_string();
        assert!(!refused.contains("running"), "{refused}");
        assert!(refused.contains("could not take"), "{refused}");
        assert_eq!(
            TrustedDevices::load(&paths.trusted_devices_file())
                .unwrap()
                .bans
                .len(),
            2
        );
    }
}
