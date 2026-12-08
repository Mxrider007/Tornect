//! Cross-module tests of the unattended store, limiter and guard, named by their
//! `docs/PLAN.md` §B.8.15 matrix ids (U1, U4, U5, U7, A6, A8, A14, A15).

use std::sync::Arc;
use std::time::{Duration, Instant};

use proptest::prelude::*;
use zeroize::Zeroizing;

use crate::id::DeviceId;
use crate::keystore::{FileSecretStore, KeystoreKind, SecretStore};
use crate::levels::{AccountFacts, Elevation, FixedFacts, HelperPresence};
use crate::paths::Paths;
use crate::session_log::{
    Actor, ChainStatus, SessionEvent, SessionLog, SessionMode, SessionRecord, TransportKind,
};

use super::codec::{self, MASTER_KEY_ENTRY, MasterKey, StoreLoadError};
use super::grant::{
    AuthRecord, FailState, GrantState, LastUsed, Preset, SuspendReason, TransportPolicy,
    UnattendedGrant, UnattendedStore, Window,
};
use super::grant::{LIFETIME_BUDGET, TransportConflict};
use super::guard::{
    AdminEffect, AdminError, AdminOp, AllowAllPaired, AllowAllReAuth, DenyAllReAuth, ExternalOp,
    GuardError, MutationGuard, NoSessionActivity, RandomServerSetupSource, ReAuth, ReAuthError,
    ScriptedActivity, SuspendOutcome, stop_token,
};
use super::ipc::{GrantOptions, codes};
use super::limiter::{
    AttemptLimiter, FailKind, HostTransport, LimiterError, PostF2Reject, Reject, Settle,
    ladder_lock_secs, post_f2,
};
use super::reach::{self, ReachRead, ReachRefusal};
use super::readiness::ReadinessSnapshot;
use super::schedule::FixedOffset;
use super::store::{GrantStore, LoadMode, StoreError, StoreStatus, WriteClass};
use super::{Clock, FakeClock};
use crate::trusted::TrustedDevices;

/// 2026-08-29T00:00:00Z (a Saturday).
const T0: u64 = 1_787_961_600;
const H: u64 = 3600;
const D: u64 = 86_400;
const HOST_PK: [u8; 32] = [0x77; 32];

/// A `SecretStore` whose `put` can be switched off (an unwritable keychain).
struct FlakySecrets {
    inner: FileSecretStore,
    put_fails: parking_lot::Mutex<bool>,
    get_fails: parking_lot::Mutex<bool>,
}

impl SecretStore for FlakySecrets {
    fn get(&self, name: &str) -> crate::error::Result<Option<Zeroizing<Vec<u8>>>> {
        if *self.get_fails.lock() {
            return Err(crate::error::CoreError::KeychainLocked(
                "collection locked".into(),
            ));
        }
        self.inner.get(name)
    }

    fn put(&self, name: &str, secret: &[u8]) -> crate::error::Result<()> {
        if *self.put_fails.lock() {
            return Err(crate::error::CoreError::KeychainLocked(
                "collection locked".into(),
            ));
        }
        self.inner.put(name, secret)
    }

    fn delete(&self, name: &str) -> crate::error::Result<bool> {
        self.inner.delete(name)
    }

    fn kind(&self) -> KeystoreKind {
        KeystoreKind::OsKeychain
    }
}

struct Env {
    _dir: tempfile::TempDir,
    paths: Paths,
    secrets: Arc<FlakySecrets>,
    clock: Arc<FakeClock>,
    machine_id: Option<Vec<u8>>,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(dir.path().join("home"));
        paths.ensure().unwrap();
        let secrets = Arc::new(FlakySecrets {
            inner: FileSecretStore::open(paths.keys_dir()).unwrap(),
            put_fails: parking_lot::Mutex::new(false),
            get_fails: parking_lot::Mutex::new(false),
        });
        Self {
            _dir: dir,
            paths,
            secrets,
            clock: Arc::new(FakeClock::at(T0)),
            machine_id: Some(b"machine-A".to_vec()),
        }
    }

    fn open(&self) -> GrantStore {
        self.try_open().unwrap()
    }

    fn try_open(&self) -> Result<GrantStore, StoreError> {
        GrantStore::open_with_machine_id(
            &self.paths,
            self.secrets.clone(),
            self.clock.clone(),
            SessionLog::new(self.paths.sessions_log()),
            self.machine_id.clone(),
        )
    }

    fn guard(&self, store: &GrantStore) -> MutationGuard {
        MutationGuard::new(
            store.clone(),
            Arc::new(AllowAllReAuth::default()),
            Arc::new(NoSessionActivity),
            Arc::new(FixedFacts::linux()),
        )
        .with_server_setup_source(Arc::new(RandomServerSetupSource))
        .with_paired_devices(Arc::new(AllowAllPaired))
    }

    fn open_offline(&self) -> GrantStore {
        GrantStore::open_offline(
            &self.paths,
            self.secrets.clone(),
            self.clock.clone(),
            SessionLog::new(self.paths.sessions_log()),
        )
        .unwrap()
    }

    fn advance(&self, secs: u64) {
        self.clock.advance(Duration::from_secs(secs));
    }

    fn log_events(&self) -> Vec<SessionRecord> {
        SessionLog::new(self.paths.sessions_log())
            .read_all()
            .unwrap()
    }

    fn has_event(&self, ev: SessionEvent) -> bool {
        self.log_events().iter().any(|r| r.event == ev)
    }

    fn file_bytes(&self) -> Vec<u8> {
        std::fs::read(self.paths.unattended_store()).unwrap()
    }

    fn anchor(&self) -> u64 {
        let entry = self.secrets.inner.get(MASTER_KEY_ENTRY).unwrap().unwrap();
        MasterKey::parse(&entry).unwrap().anchor()
    }
}

fn dev(b: u8) -> DeviceId {
    DeviceId::from_bytes([b; 32])
}

fn upload() -> [u8; 192] {
    [0xAB; 192]
}

fn waived() -> GrantOptions {
    GrantOptions {
        waive_attended_precondition: true,
        ..GrantOptions::default()
    }
}

/// Master on + one grant; returns the guard.
fn enable(env: &Env, store: &GrantStore, device: DeviceId, preset: Preset) -> MutationGuard {
    let guard = env.guard(store);
    guard.master_on(Actor::Ui, &HOST_PK).unwrap();
    guard
        .create_grant(Actor::Ui, &device, preset, &waived(), &upload(), false)
        .unwrap();
    guard
}

fn fail_once(env: &Env, lim: &AttemptLimiter, device: &DeviceId) {
    let c = lim.charge(device).unwrap();
    lim.settle(device, Settle::Fail(FailKind::BadKe3)).unwrap();
    env.advance(u64::from(c.lock_secs) + 1);
}

fn fail_n(env: &Env, lim: &AttemptLimiter, device: &DeviceId, n: usize) {
    for _ in 0..n {
        fail_once(env, lim, device);
    }
}

fn fail_of(store: &GrantStore, device: &DeviceId) -> FailState {
    store.grant(device).unwrap().fail
}

fn gate(lim: &AttemptLimiter, device: &DeviceId) -> Result<(), Reject> {
    lim.gate(device, 1, &[1]).map(|_| ())
}

// ------------------------------------------------------------------ U7 / U1

#[test]
fn u7_charge_settle_semantics() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let _g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    assert_eq!(gate(&lim, &d), Ok(()));

    let c = lim.charge(&d).unwrap();
    assert_eq!((c.consecutive, c.since_unlock, c.lock_secs), (1, 1, 0));
    let f = fail_of(&store, &d);
    assert!(f.pending);
    assert!(env.has_event(SessionEvent::UnattendedChallengeIssued));
    // success: own charge reverted, zero prior failures ⇒ None
    assert_eq!(lim.settle(&d, Settle::Ok).unwrap(), None);
    let f = fail_of(&store, &d);
    assert_eq!((f.consecutive, f.since_unlock, f.pending), (0, 0, false));
    assert!(store.grant(&d).unwrap().last_used.is_some());
    assert!(env.has_event(SessionEvent::UnattendedAuthSucceeded));

    // two failures keep both counters
    fail_n(&env, &lim, &d, 2);
    let f = fail_of(&store, &d);
    assert_eq!((f.consecutive, f.since_unlock), (2, 2));
    assert!(f.last_fail_at.is_some());
    // the third charge arms the 10 s lock; settle(fail) keeps it
    let c = lim.charge(&d).unwrap();
    assert_eq!((c.consecutive, c.lock_secs), (3, 10));
    lim.settle(&d, Settle::Fail(FailKind::Timeout)).unwrap();
    assert_eq!(gate(&lim, &d), Err(Reject::LockedOut { retry_after_s: 10 }));
    assert!(matches!(lim.charge(&d), Err(LimiterError::Locked(_))));
    env.clock.advance_mono(Duration::from_secs(4));
    assert_eq!(
        gate(&lim, &d),
        Err(Reject::LockedOut { retry_after_s: 10 }),
        "rounded up"
    );
    env.clock.advance_mono(Duration::from_secs(6));
    assert_eq!(gate(&lim, &d), Ok(()));
    // a success after three failures reports them
    lim.charge(&d).unwrap();
    let s = lim.settle(&d, Settle::Ok).unwrap().unwrap();
    assert_eq!(s.since_success, 3);
    assert!(s.last_fail_at.is_some());
    assert_eq!(fail_of(&store, &d).consecutive, 0);
    assert_eq!(
        fail_of(&store, &d).since_unlock,
        3,
        "lifetime counter is never reset by success"
    );
    assert!(env.has_event(SessionEvent::UnattendedAuthFailed));
}

#[test]
fn u7_at_most_one_charge_per_stream() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let _g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    assert!(matches!(
        lim.settle(&d, Settle::Ok),
        Err(LimiterError::NotPending)
    ));
    lim.charge(&d).unwrap();
    assert!(matches!(lim.charge(&d), Err(LimiterError::AlreadyPending)));
    lim.settle(&d, Settle::Fail(FailKind::Preempted)).unwrap();
    assert!(matches!(
        lim.settle(&d, Settle::Fail(FailKind::Timeout)),
        Err(LimiterError::NotPending)
    ));
    assert_eq!(fail_of(&store, &d).consecutive, 1);
    assert!(matches!(lim.charge(&dev(9)), Err(LimiterError::NoGrant)));
}

/// unattended-auth-1: a settle whose store write fails is still a settle. It used to
/// put the pre-settle state back, the charge pending, so every later request of the
/// device was refused as "a charge is already pending" (`UA_BUSY`) until the host
/// restarted or someone ran Unlock, and a success later persisted by another write
/// counted as a failure at the next load. The settlement stays in memory and its write
/// is owed: the next write, or housekeeping, makes it; a crash before that settles the
/// charge as a failure at the next load, the conservative side.
#[test]
fn u7_a_settle_that_cannot_be_written_is_kept_and_its_write_owed() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());

    // A failure: the counter it charged stays, the charge does not.
    lim.charge(&d).unwrap();
    store.fail_next_write(WriteClass::Runtime);
    assert!(matches!(
        lim.settle(&d, Settle::Fail(FailKind::BadKe3)),
        Err(LimiterError::Store(_))
    ));
    let f = fail_of(&store, &d);
    assert_eq!((f.pending, f.consecutive), (false, 1));

    // A success: the next request of the device is charged, not refused.
    lim.charge(&d)
        .expect("the failed write left no charge pending");
    store.fail_next_write(WriteClass::Runtime);
    assert!(matches!(
        lim.settle(&d, Settle::Ok),
        Err(LimiterError::Store(_))
    ));
    let f = fail_of(&store, &d);
    assert_eq!((f.pending, f.consecutive), (false, 0));
    lim.charge(&d).expect("charged again");
    lim.settle(&d, Settle::Ok).unwrap();

    // One more success whose write fails, then only housekeeping: it makes the owed
    // write, and a host started again finds the charge settled, not a failure.
    lim.charge(&d).unwrap();
    store.fail_next_write(WriteClass::Runtime);
    assert!(lim.settle(&d, Settle::Ok).is_err());
    let generation = store.generation();
    store.housekeeping().unwrap();
    assert!(store.generation() > generation, "the owed write was made");
    drop(lim);
    drop(g);
    drop(store);
    let store = env.open();
    let f = fail_of(&store, &d);
    assert_eq!((f.pending, f.consecutive), (false, 0));
}

/// Every append to `sessions.log` fails while this lives: a directory stands where the
/// file was, so no byte of a line is written, as with a full disk or a rotation whose
/// rename failed. [`BrokenLog::restore`] puts the file back.
struct BrokenLog {
    path: std::path::PathBuf,
    held: std::path::PathBuf,
}

impl BrokenLog {
    fn new(env: &Env) -> Self {
        let path = env.paths.sessions_log();
        let held = path.with_file_name("sessions.log.held-by-test");
        std::fs::rename(&path, &held).unwrap();
        std::fs::create_dir(&path).unwrap();
        Self { path, held }
    }

    fn restore(self) {
        std::fs::remove_dir(&self.path).unwrap();
        std::fs::rename(&self.held, &self.path).unwrap();
    }
}

/// The outcome lines (`unattended_auth_succeeded` / `unattended_auth_failed`) of
/// `device`'s last charge: those after its last `unattended_challenge_issued` line.
fn outcomes_of_last_charge(env: &Env, device: &DeviceId) -> Vec<SessionRecord> {
    let mine: Vec<SessionRecord> = env
        .log_events()
        .into_iter()
        .filter(|r| r.peer_device == Some(*device))
        .collect();
    let from = mine
        .iter()
        .rposition(|r| r.event == SessionEvent::UnattendedChallengeIssued)
        .expect("the device was charged");
    mine[from..]
        .iter()
        .filter(|r| {
            matches!(
                r.event,
                SessionEvent::UnattendedAuthSucceeded | SessionEvent::UnattendedAuthFailed
            )
        })
        .cloned()
        .collect()
}

/// Finding B of the review of the first fix round: since unattended-auth-1 a settle
/// whose `sessions.log` append failed kept its result in memory and dropped its line,
/// and the next store write of any kind (housekeeping, a session's start, another
/// device's charge) then wrote the grant settled. The attempt had no outcome line, and
/// a reload no longer wrote "abandoned" for it either. The line is owed now: no store
/// write lands before it, it goes ahead of every later line, and it is written once.
#[test]
fn b_a_settle_whose_line_cannot_be_appended_owes_it_ahead_of_every_store_write() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let other = dev(2);
    let g = enable(&env, &store, d, Preset::MyMachines);
    g.create_grant(
        Actor::Ui,
        &other,
        Preset::MyMachines,
        &waived(),
        &upload(),
        false,
    )
    .unwrap();
    let lim = AttemptLimiter::new(store.clone());
    lim.charge(&d).unwrap();
    let on_disk = env.file_bytes();

    let broken = BrokenLog::new(&env);
    assert!(lim.settle(&d, Settle::Fail(FailKind::BadKe3)).is_err());
    let f = fail_of(&store, &d);
    assert_eq!(
        (f.pending, f.consecutive),
        (false, 1),
        "the settlement stands in memory"
    );
    assert!(
        store.housekeeping().is_err(),
        "housekeeping wrote the store before the attempt's line"
    );
    assert!(
        store
            .record_session_start(&other, TransportKind::TorRelay)
            .is_err(),
        "a session start wrote the store before the attempt's line"
    );
    assert!(lim.charge(&other).is_err(), "another device was charged");
    assert!(lim.charge(&d).is_err(), "the device was charged again");
    assert!(env.file_bytes() == on_disk, "a store write landed");
    broken.restore();
    assert!(
        outcomes_of_last_charge(&env, &d).is_empty(),
        "not appended yet"
    );

    // The next line through the store is the owed one, then the new one.
    lim.charge(&other).unwrap();
    let events = env.log_events();
    let owed_at = events
        .iter()
        .position(|r| r.event == SessionEvent::UnattendedAuthFailed && r.peer_device == Some(d))
        .expect("the owed line was appended");
    let charged_at = events
        .iter()
        .rposition(|r| {
            r.event == SessionEvent::UnattendedChallengeIssued && r.peer_device == Some(other)
        })
        .unwrap();
    assert!(owed_at < charged_at, "the owed line came after a newer one");
    lim.settle(&other, Settle::Ok).unwrap();
    store.housekeeping().unwrap();
    let lines = outcomes_of_last_charge(&env, &d);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].reason.as_deref(), Some("bad_ke3"));
    assert_eq!(lines[0].failures, Some(1));
    let report = store.verify_log().unwrap();
    assert_eq!(report.status, ChainStatus::Valid, "{report:?}");

    drop((lim, g, store));
    let store = env.open();
    assert_eq!(
        outcomes_of_last_charge(&env, &d).len(),
        1,
        "a reload added one"
    );
    let f = fail_of(&store, &d);
    assert_eq!((f.pending, f.consecutive, f.since_unlock), (false, 1, 1));
}

/// Finding B, a crash at each step: the attempt whose line was owed ends with exactly one
/// outcome line, and with the counters an append that worked would have left at the same
/// point. The last point is that baseline itself (the line appended, the store write
/// failed, then the crash), which used to get a second, "abandoned" line at the reload.
#[test]
fn b_a_crash_at_any_step_leaves_one_outcome_line_and_the_counters_of_a_working_append() {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Crash {
        /// Right after the settle whose append failed.
        AfterTheFailedAppend,
        /// The owed line appended by the next write, whose store write failed.
        AfterTheOwedLine,
        /// The owed line appended, then the store written.
        AfterTheWrite,
        /// The baseline: the settle's line appended, its store write failed.
        AppendedNotWritten,
    }
    let mut wrong = Vec::new();
    for outcome in [Settle::Ok, Settle::Fail(FailKind::BadKe3)] {
        for crash in [
            Crash::AfterTheFailedAppend,
            Crash::AfterTheOwedLine,
            Crash::AfterTheWrite,
            Crash::AppendedNotWritten,
        ] {
            let env = Env::new();
            let store = env.open();
            let d = dev(1);
            let g = enable(&env, &store, d, Preset::MyMachines);
            let lim = AttemptLimiter::new(store.clone());
            fail_once(&env, &lim, &d);
            lim.charge(&d).unwrap();
            if crash == Crash::AppendedNotWritten {
                store.fail_next_write(WriteClass::Runtime);
                assert!(lim.settle(&d, outcome).is_err());
            } else {
                let broken = BrokenLog::new(&env);
                assert!(lim.settle(&d, outcome).is_err());
                broken.restore();
            }
            match crash {
                Crash::AfterTheOwedLine => {
                    store.fail_next_write(WriteClass::Runtime);
                    assert!(store.housekeeping().is_err());
                }
                Crash::AfterTheWrite => store.housekeeping().unwrap(),
                Crash::AfterTheFailedAppend | Crash::AppendedNotWritten => {}
            }
            drop((lim, g, store));
            let store = env.open();
            let lines: Vec<String> = outcomes_of_last_charge(&env, &d)
                .into_iter()
                .map(|r| format!("{:?} {:?}", r.event, r.reason))
                .collect();
            if lines.len() != 1 {
                wrong.push(format!("{outcome:?} {crash:?}: outcome lines {lines:?}"));
            }
            let f = fail_of(&store, &d);
            // A charge still pending on disk is settled as a failure at the load
            // (§B.8.5.1), whether or not its line was appended before the crash.
            let expected = match (crash, outcome) {
                (Crash::AfterTheWrite, Settle::Ok) => (false, 0, 1),
                _ => (false, 2, 2),
            };
            let found = (f.pending, f.consecutive, f.since_unlock);
            if found != expected {
                wrong.push(format!(
                    "{outcome:?} {crash:?}: (pending, consecutive, since_unlock) {found:?}, \
                     expected {expected:?}"
                ));
            }
            let report = store.verify_log().unwrap();
            if report.status != ChainStatus::Valid {
                wrong.push(format!("{outcome:?} {crash:?}: {:?}", report.status));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Finding B at the load: a charge found pending is settled as a failure and gets its
/// "abandoned" line before the load's store write. When that line could not be
/// appended, the load still wrote the grant settled, and the attempt had no line.
#[test]
fn b_an_abandoned_charge_found_at_load_keeps_its_line_ahead_of_the_store_write() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    lim.charge(&d).unwrap();
    drop((lim, g, store)); // kill -9 before the settle
    let on_disk = env.file_bytes();

    let broken = BrokenLog::new(&env);
    let store = env.open();
    assert!(!fail_of(&store, &d).pending, "settled in memory");
    assert!(
        env.file_bytes() == on_disk,
        "the load wrote the store before the abandoned line"
    );
    broken.restore();
    store.housekeeping().unwrap();
    let lines = outcomes_of_last_charge(&env, &d);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].reason.as_deref(), Some("abandoned"));

    drop(store);
    let store = env.open();
    assert_eq!(outcomes_of_last_charge(&env, &d).len(), 1);
    let f = fail_of(&store, &d);
    assert_eq!((f.pending, f.consecutive, f.since_unlock), (false, 1, 1));
}

/// Finding B: the load counts an outcome line beyond the stored head as the pending
/// charge's own only when its tag verifies under `K_log`. A line forged by someone who
/// can write the file but holds no `K_master` does not stand in for the "abandoned"
/// line, which is still written.
#[test]
fn b_a_forged_outcome_line_beyond_the_head_does_not_replace_the_abandoned_line() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let id = store.grant(&d).unwrap().id;
    let lim = AttemptLimiter::new(store.clone());
    lim.charge(&d).unwrap();
    drop((lim, g, store)); // kill -9 before the settle

    let forger = SessionLog::new(env.paths.sessions_log());
    forger.set_log_key(Some(Zeroizing::new([0x5A; 32])));
    forger
        .append(
            &SessionRecord::at(T0, SessionEvent::UnattendedAuthSucceeded)
                .device(d)
                .grant(&id)
                .unattended(true),
        )
        .unwrap();

    let store = env.open();
    let reasons: Vec<Option<String>> = outcomes_of_last_charge(&env, &d)
        .into_iter()
        .map(|r| r.reason)
        .collect();
    assert_eq!(reasons, [None, Some("abandoned".to_owned())]);
    let f = fail_of(&store, &d);
    assert_eq!((f.pending, f.consecutive, f.since_unlock), (false, 1, 1));
}

/// The review of finding B's fix, note 3 (and its second check's first finding): the
/// load counted any validly tagged outcome line beyond the head, its `prev` unchecked,
/// so a copy of an earlier genuine line of the device put at the end of the file (by
/// someone who can write it but holds no `K_master`) stood in for a pending charge's
/// line, and no "abandoned" line was written. Only the chain from the head counts now.
#[test]
fn b_a_replayed_genuine_outcome_line_does_not_replace_the_abandoned_line() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    lim.charge(&d).unwrap();
    lim.settle(&d, Settle::Ok).unwrap();
    let text = std::fs::read_to_string(env.paths.sessions_log()).unwrap();
    let old = text
        .lines()
        .rfind(|l| l.contains("unattended_auth_succeeded"))
        .expect("an earlier success line")
        .to_owned();
    lim.charge(&d).unwrap();
    drop((lim, g, store)); // kill -9 with the second charge pending
    {
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(env.paths.sessions_log())
            .unwrap();
        writeln!(f, "{old}").unwrap();
    }
    let store = env.open();
    let report = store.verify_log().unwrap();
    let reasons: Vec<Option<String>> = outcomes_of_last_charge(&env, &d)
        .into_iter()
        .map(|r| r.reason)
        .collect();
    assert_eq!(
        reasons,
        [None, Some("abandoned".to_owned())],
        "chain status after the replay: {:?}",
        report.status
    );
    let f = fail_of(&store, &d);
    assert_eq!((f.pending, f.consecutive, f.since_unlock), (false, 1, 1));
}

/// Finding B, Rotate ID: a line still owed when the store is wiped is not lost with it;
/// it goes ahead of the `host_id_rotated` line.
#[test]
fn b_a_line_owed_at_rotate_id_is_appended_before_the_rotation_line() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    lim.charge(&d).unwrap();
    let broken = BrokenLog::new(&env);
    assert!(lim.settle(&d, Settle::Ok).is_err());
    broken.restore();
    g.rotate_id(Actor::Ui).unwrap();
    let events = env.log_events();
    let succeeded = events
        .iter()
        .filter(|r| r.event == SessionEvent::UnattendedAuthSucceeded)
        .count();
    assert_eq!(succeeded, 1, "{events:?}");
    let at = |ev| events.iter().position(|r| r.event == ev).unwrap();
    assert!(at(SessionEvent::UnattendedAuthSucceeded) < at(SessionEvent::HostIdRotated));
}

/// The review of finding B's fix, note 1: Rotate ID deleted the store (the pending
/// charge a reload would have written "abandoned" for) and the log key before the owed
/// outcome line was appended; the line then went out after the wipe, untagged, or, when
/// the rotation's own line could not be appended either, not before the process ended.
/// It is appended first now, tagged under the key the chain head belongs to.
#[test]
fn b_a_line_owed_at_rotate_id_is_appended_tagged_before_the_wipe() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    lim.charge(&d).unwrap();
    let broken = BrokenLog::new(&env);
    assert!(lim.settle(&d, Settle::Ok).is_err());
    broken.restore();
    g.rotate_id(Actor::Ui).unwrap();
    let text = std::fs::read_to_string(env.paths.sessions_log()).unwrap();
    let owed = text
        .lines()
        .find(|l| l.contains("unattended_auth_succeeded"))
        .expect("the owed line was appended");
    let chain = crate::session_log::parse_line_chain(owed).unwrap();
    assert!(
        chain.tag.is_some(),
        "appended after the wipe, untagged: {owed}"
    );
    let events = env.log_events();
    let at = |ev| events.iter().position(|r| r.event == ev).unwrap();
    assert!(at(SessionEvent::UnattendedAuthSucceeded) < at(SessionEvent::HostIdRotated));
}

#[test]
fn u1_ladder_timings_per_n() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let _g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    for n in 1..=12u32 {
        let c = lim.charge(&d).unwrap();
        assert_eq!(c.consecutive, n);
        assert_eq!(c.lock_secs, ladder_lock_secs(n), "n = {n}");
        lim.settle(&d, Settle::Fail(FailKind::BadKe3)).unwrap();
        if c.lock_secs > 0 {
            let expected = c.lock_secs.div_ceil(10) * 10;
            assert_eq!(
                gate(&lim, &d),
                Err(Reject::LockedOut {
                    retry_after_s: expected
                })
            );
            env.clock
                .advance_mono(Duration::from_secs(u64::from(c.lock_secs) - 1));
            assert!(matches!(gate(&lim, &d), Err(Reject::LockedOut { .. })));
            env.clock.advance_mono(Duration::from_secs(1));
        }
        assert_eq!(gate(&lim, &d), Ok(()), "n = {n}");
    }
    let f = fail_of(&store, &d);
    assert_eq!(
        (f.consecutive, f.since_unlock, f.hard_locked),
        (12, 12, false)
    );
}

#[test]
fn u1_lifetime_budget_60_successes_no_lock() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let _g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    for _ in 0..60 {
        let c = lim.charge(&d).unwrap();
        assert_eq!(c.lock_secs, 0);
        assert_eq!(lim.settle(&d, Settle::Ok).unwrap(), None);
    }
    let f = fail_of(&store, &d);
    assert_eq!(
        (f.consecutive, f.since_unlock, f.hard_locked),
        (0, 0, false)
    );
    assert_eq!(gate(&lim, &d), Ok(()));
}

#[test]
fn u1_abandon_after_charge_and_kill_settles_fail_on_load() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    lim.charge(&d).unwrap();
    assert!(fail_of(&store, &d).pending);
    drop((lim, g, store)); // simulated kill -9: no settle
    env.advance(5);
    let store = env.open();
    let f = fail_of(&store, &d);
    assert!(!f.pending);
    assert_eq!((f.consecutive, f.since_unlock), (1, 1));
    assert_eq!(f.last_fail_at, Some(T0 + 5));
    assert_eq!(f.decay_anchor, T0 + 5);
    assert_eq!(f.lifetime_decay_anchor, T0 + 5);
    // the abandoned attempt gets its per-attempt outcome line (§B.8.13), tagged and
    // accepted by the verifier with the head advanced by the load-time write
    let abandoned: Vec<_> = env
        .log_events()
        .into_iter()
        .filter(|r| r.event == SessionEvent::UnattendedAuthFailed)
        .collect();
    assert_eq!(abandoned.len(), 1, "{abandoned:?}");
    let line = &abandoned[0];
    assert_eq!(line.reason.as_deref(), Some("abandoned"));
    assert_eq!(line.failures, Some(1));
    assert_eq!(line.peer_device, Some(d));
    assert!(line.unattended);
    assert_eq!(line.grant, Some(hex::encode(store.grant(&d).unwrap().id)));
    let report = store.verify_log().unwrap();
    assert_eq!(report.status, ChainStatus::Valid, "{report:?}");
    assert_eq!(
        report.tagged_beyond_head, 0,
        "the load-time write carried the head"
    );
}

#[test]
fn u1_success_on_60th_since_unlock_charge_clears_hard_lock_and_reports_59() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let _g = enable(&env, &store, d, Preset::MyMachines); // hard_lock_after = 20
    let lim = AttemptLimiter::new(store.clone());
    // 59 settled failures with successes in between (as A4), never 20 consecutive
    while fail_of(&store, &d).since_unlock < LIFETIME_BUDGET - 2 {
        for _ in 0..18 {
            if fail_of(&store, &d).since_unlock >= LIFETIME_BUDGET - 2 {
                break;
            }
            fail_once(&env, &lim, &d);
        }
        lim.charge(&d).unwrap();
        lim.settle(&d, Settle::Ok).unwrap();
    }
    fail_once(&env, &lim, &d);
    let before = fail_of(&store, &d);
    assert_eq!(before.since_unlock, LIFETIME_BUDGET - 1);
    assert!(!before.hard_locked);
    // the 60th charge arms the lifetime hard lock …
    let c = lim.charge(&d).unwrap();
    assert_eq!(c.since_unlock, LIFETIME_BUDGET);
    assert!(c.hard_lock_armed);
    assert!(c.consecutive < 20);
    assert!(fail_of(&store, &d).hard_locked);
    assert!(env.log_events().iter().any(|r| {
        r.event == SessionEvent::UnattendedHardLock && r.reason.as_deref() == Some("lifetime")
    }));
    // … and its own success reverts the charge: hard lock cleared, since_unlock back at 59
    let summary = lim.settle(&d, Settle::Ok).unwrap();
    assert_eq!(
        summary.map_or(0, |s| s.since_success),
        before.consecutive,
        "the own charge is excluded from the summary"
    );
    if before.consecutive > 0 {
        assert!(summary.unwrap().last_fail_at.is_some());
    }
    let f = fail_of(&store, &d);
    assert_eq!(
        (f.hard_locked, f.since_unlock, f.consecutive, f.pending),
        (false, LIFETIME_BUDGET - 1, 0, false)
    );
    assert_eq!(gate(&lim, &d), Ok(()));
    assert!(env.log_events().iter().any(|r| {
        r.event == SessionEvent::UnattendedAuthSucceeded
            && r.detail
                .as_deref()
                .is_some_and(|s| s.contains("hard lock cleared"))
    }));
    // the next settled failure is the 60th again and re-arms it for good
    let c = lim.charge(&d).unwrap();
    assert_eq!(c.since_unlock, LIFETIME_BUDGET);
    assert!(c.hard_lock_armed);
    lim.settle(&d, Settle::Fail(FailKind::BadKe3)).unwrap();
    assert!(fail_of(&store, &d).hard_locked);
    assert_eq!(gate(&lim, &d), Err(Reject::HardLocked));
    assert!(matches!(
        lim.charge(&d),
        Err(LimiterError::Locked(Reject::HardLocked))
    ));
}

#[test]
fn u1_success_on_20th_charge_clears_hard_lock_and_reports_19() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let _g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    fail_n(&env, &lim, &d, 19);
    assert!(!fail_of(&store, &d).hard_locked);
    let c = lim.charge(&d).unwrap();
    assert_eq!(c.consecutive, 20);
    assert!(c.hard_lock_armed);
    assert!(fail_of(&store, &d).hard_locked);
    assert!(env.has_event(SessionEvent::UnattendedHardLock));
    let s = lim.settle(&d, Settle::Ok).unwrap().unwrap();
    assert_eq!(s.since_success, 19);
    assert!(s.last_fail_at.is_some());
    let f = fail_of(&store, &d);
    assert_eq!(
        (f.consecutive, f.since_unlock, f.hard_locked, f.pending),
        (0, 19, false, false)
    );
    assert_eq!(gate(&lim, &d), Ok(()));
}

#[test]
fn u1_hard_lock_on_20th_failure_stays_until_unlock() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    fail_n(&env, &lim, &d, 19);
    let c = lim.charge(&d).unwrap();
    assert!(c.hard_lock_armed);
    lim.settle(&d, Settle::Fail(FailKind::BadKe3)).unwrap();
    assert_eq!(gate(&lim, &d), Err(Reject::HardLocked));
    assert!(matches!(
        lim.charge(&d),
        Err(LimiterError::Locked(Reject::HardLocked))
    ));
    // decay never clears it (30 days across a restart)
    drop(lim);
    drop(g);
    drop(store);
    env.advance(30 * D);
    let store = env.open();
    let lim = AttemptLimiter::new(store.clone());
    let f = fail_of(&store, &d);
    assert!(f.hard_locked);
    assert_eq!(f.consecutive, 0, "counters decayed");
    assert_eq!(gate(&lim, &d), Err(Reject::HardLocked));
    // a local unlock clears it
    let g = env.guard(&store);
    g.unlock(Actor::Ui, &d).unwrap();
    let f = fail_of(&store, &d);
    assert_eq!(
        (f.consecutive, f.since_unlock, f.hard_locked),
        (0, 0, false)
    );
    assert_eq!(gate(&lim, &d), Ok(()));
    assert!(env.has_event(SessionEvent::UnattendedUnlock));
}

/// A `set_options` that changes nothing (a level `none` asked of a grant without the
/// level) logs no `GrantChanged` line and writes nothing: the log, the store's file and
/// its generation stay as they were; a change that does change the grant still logs and
/// writes. A device without a grant and a store that is not loaded are still refused.
#[test]
fn set_options_that_change_nothing_log_and_write_nothing() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let level_none = GrantOptions {
        elevation: Some(Elevation::None),
        ..GrantOptions::default()
    };
    let (lines, generation, bytes) = (env.log_events().len(), store.generation(), env.file_bytes());
    g.set_options(Actor::Cli, &d, &level_none).unwrap();
    assert_eq!(env.log_events().len(), lines, "no line");
    assert_eq!(store.generation(), generation, "no write");
    assert_eq!(env.file_bytes(), bytes, "the file as it was");
    g.set_options(
        Actor::Cli,
        &d,
        &GrantOptions {
            ask_before_start: Some(true),
            ..GrantOptions::default()
        },
    )
    .unwrap();
    assert_eq!(env.log_events().len(), lines + 1, "a change is logged");
    assert!(store.generation() > generation, "and written");
    assert!(g.set_options(Actor::Cli, &dev(9), &level_none).is_err());
    drop((g, store));
    *env.secrets.get_fails.lock() = true;
    let store = env.open();
    assert!(matches!(store.status(), StoreStatus::FailedClosed(_)));
    assert!(
        env.guard(&store)
            .set_options(Actor::Cli, &d, &level_none)
            .is_err()
    );
}

#[test]
fn u1_hard_lock_after_zero_disables_consecutive_only_and_lifetime_60_hard_locks() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    g.set_options(
        Actor::Ui,
        &d,
        &GrantOptions {
            hard_lock_after: Some(0),
            ..GrantOptions::default()
        },
    )
    .unwrap();
    let lim = AttemptLimiter::new(store.clone());
    // 25 consecutive failures: locks of 60 min each from n ≥ 10, no hard lock
    fail_n(&env, &lim, &d, 25);
    let f = fail_of(&store, &d);
    assert!(!f.hard_locked);
    assert!(
        f.consecutive >= 24,
        "at most one 24 h decay step across 25 hour-long locks"
    );
    // reach the lifetime budget: 60 settled failures since the unlock
    while fail_of(&store, &d).since_unlock < 59 {
        fail_once(&env, &lim, &d);
    }
    let c = lim.charge(&d).unwrap();
    assert_eq!(c.since_unlock, 60);
    assert!(c.hard_lock_armed);
    lim.settle(&d, Settle::Fail(FailKind::BadKe3)).unwrap();
    assert!(fail_of(&store, &d).hard_locked);
    assert_eq!(gate(&lim, &d), Err(Reject::HardLocked));
}

#[test]
fn u1_pending_settled_before_decay_two_day_gap() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    fail_n(&env, &lim, &d, 2);
    let c = lim.charge(&d).unwrap();
    assert_eq!(c.consecutive, 3);
    drop((lim, g, store));
    env.advance(2 * D);
    let store = env.open();
    let f = fail_of(&store, &d);
    // settlement moved both anchors to now first, so no step applied
    assert_eq!((f.consecutive, f.since_unlock, f.pending), (3, 3, false));
    assert_eq!(f.decay_anchor, T0 + 2 * D + 2);
    assert_eq!(f.lifetime_decay_anchor, T0 + 2 * D + 2);
}

#[test]
fn u1_21d_uptime_decays_since_unlock_by_3_at_runtime_but_a_restart_by_1() {
    // (a) runtime: full steps on both counters
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let _g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    fail_n(&env, &lim, &d, 3);
    let before = fail_of(&store, &d);
    env.advance(21 * D);
    let c = lim.charge(&d).unwrap();
    assert_eq!(
        c.since_unlock, 1,
        "3 failures − 3 lifetime steps + this charge"
    );
    assert_eq!(c.consecutive, 1);
    let f = fail_of(&store, &d);
    assert_eq!(
        f.lifetime_decay_anchor,
        before.lifetime_decay_anchor + 21 * D
    );
    lim.settle(&d, Settle::Fail(FailKind::BadKe3)).unwrap();

    // (b) across a restart: the lifetime counter takes at most one step per load
    let env = Env::new();
    let store = env.open();
    let g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    fail_n(&env, &lim, &d, 3);
    let before = fail_of(&store, &d);
    drop((lim, g, store));
    env.advance(21 * D);
    let store = env.open();
    let f = fail_of(&store, &d);
    assert_eq!(f.since_unlock, 2, "min(steps, 1)");
    assert_eq!(f.consecutive, 0, "full steps");
    assert_eq!(
        f.lifetime_decay_anchor,
        before.lifetime_decay_anchor + 21 * D,
        "anchor advanced by the full steps"
    );
    assert_eq!(f.decay_anchor, before.decay_anchor + 21 * D);
}

#[test]
fn u1_anchors_advance_by_whole_periods_and_credit_carries_the_residual() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    fail_n(&env, &lim, &d, 2);
    let before = fail_of(&store, &d);
    // 36 h at runtime: one step, 12 h residual
    env.advance(36 * H);
    let c = lim.charge(&d).unwrap();
    assert_eq!(c.consecutive, 2 - 1 + 1);
    let f = fail_of(&store, &d);
    // the charge then sets decay_anchor := now (clamped monotone); fail_once advanced 1 s
    assert_eq!(f.decay_anchor, before.decay_anchor + 36 * H + 1);
    lim.settle(&d, Settle::Ok).unwrap();
    // across a restart: 36 h ⇒ anchor + 24 h, residual 12 h kept for the next runtime step
    fail_n(&env, &lim, &d, 2);
    let before = fail_of(&store, &d);
    drop((lim, g, store));
    env.advance(36 * H);
    let store = env.open();
    let f = fail_of(&store, &d);
    assert_eq!(f.consecutive, 1);
    assert_eq!(
        f.decay_anchor,
        before.decay_anchor + D,
        "whole periods only"
    );
    // 12 h more at runtime completes the second step
    let lim = AttemptLimiter::new(store.clone());
    env.advance(12 * H);
    let c = lim.charge(&d).unwrap();
    assert_eq!(
        c.consecutive, 1,
        "credit (12 h) + 12 h = one more step before the charge"
    );
    // the step advanced the anchor to before + 48 h, then the charge stamped it := now
    assert_eq!(
        fail_of(&store, &d).decay_anchor,
        before.decay_anchor + 2 * D + 1
    );
}

// ------------------------------------------------------------------ U4

#[test]
fn u4_generation_and_anchor_follow_the_write_classes() {
    let env = Env::new();
    let store = env.open();
    assert_eq!(store.status(), StoreStatus::AttendedOnly);
    assert!(!env.paths.unattended_store().exists());
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    assert_eq!(store.status(), StoreStatus::Loaded);
    // bootstrap (1) → master_on (2) → create_grant (3, the anchor) → PasswordSet log line (4, runtime)
    let anchor_after_create = env.anchor();
    assert_eq!(anchor_after_create, 3, "policy writes raise the anchor");
    assert_eq!(store.generation(), 4);
    let lim = AttemptLimiter::new(store.clone());
    lim.charge(&d).unwrap();
    lim.settle(&d, Settle::Ok).unwrap();
    assert_eq!(store.generation(), 6);
    assert_eq!(
        env.anchor(),
        anchor_after_create,
        "runtime writes never touch the anchor"
    );
    g.revoke(Actor::Ui, &d).unwrap();
    assert_eq!(env.anchor(), store.generation());
    assert!(store.grant(&d).is_none());
    assert!(store.read(|s| s.tombstones.len()).unwrap() == 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(env.paths.unattended_store())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let lmode = std::fs::metadata(env.paths.unattended_lock())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(lmode, 0o600);
    }
}

/// A second writer is refused while the store is open, and the refusal names
/// the holder where another handle can read the lock file: Unix locks are
/// advisory. Windows' are mandatory and `File::try_lock` takes the whole file
/// (`LockFileEx`), so no other handle reads the pid there and the holder is
/// "unknown holder" (`take_lock`; CI's second run on Windows, 2026-12-01).
#[test]
fn u4_store_lock_refuses_a_second_writer() {
    let env = Env::new();
    let store = env.open();
    let err = env.try_open().unwrap_err();
    let holder = if cfg!(windows) {
        "unknown holder".to_owned()
    } else {
        format!("pid {}", std::process::id())
    };
    assert!(
        matches!(err, StoreError::Locked(ref who) if *who == holder),
        "{err} (expected the holder `{holder}`)"
    );
    assert_eq!(GuardError::from(err).code(), codes::G_STORE_LOCKED);
    drop(store);
    let _again = env.open();
}

#[test]
fn u4_older_generation_than_anchor_fails_closed() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let snapshot = env.file_bytes();
    g.disable(Actor::Ui, &d).unwrap(); // a policy write
    drop((g, store));
    std::fs::write(env.paths.unattended_store(), &snapshot).unwrap();
    let store = env.open();
    assert!(
        matches!(
            store.status(),
            StoreStatus::FailedClosed(StoreLoadError::OlderThanAnchor { .. })
        ),
        "{:?}",
        store.status()
    );
    assert!(env.has_event(SessionEvent::StoreLoadFailed));
    let lim = AttemptLimiter::new(store.clone());
    assert_eq!(gate(&lim, &d), Err(Reject::NotGranted));
    assert!(matches!(
        env.guard(&store).master_on(Actor::Ui, &HOST_PK),
        Err(GuardError::Precondition(_))
    ));
}

#[test]
fn u4_revoke_then_restore_pre_revoke_file_fails_closed_but_failstate_only_rollback_loads() {
    // revoke → restore the pre-revoke file ⇒ fail closed
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let pre_revoke = env.file_bytes();
    g.revoke(Actor::Ui, &d).unwrap();
    drop((g, store));
    std::fs::write(env.paths.unattended_store(), &pre_revoke).unwrap();
    let store = env.open();
    assert!(matches!(
        store.status(),
        StoreStatus::FailedClosed(StoreLoadError::OlderThanAnchor { .. })
    ));
    assert!(env.has_event(SessionEvent::StoreLoadFailed));
    drop(store);

    // a restored file that differs only in FailState (runtime writes) loads
    let env = Env::new();
    let store = env.open();
    let g = enable(&env, &store, d, Preset::MyMachines);
    let pre_failures = env.file_bytes();
    let lim = AttemptLimiter::new(store.clone());
    fail_n(&env, &lim, &d, 3);
    assert_eq!(fail_of(&store, &d).consecutive, 3);
    drop((lim, g, store));
    std::fs::write(env.paths.unattended_store(), &pre_failures).unwrap();
    let store = env.open();
    assert_eq!(store.status(), StoreStatus::Loaded);
    assert_eq!(
        fail_of(&store, &d).consecutive,
        0,
        "runtime-state rollback accepted (bounded by the ladder)"
    );
}

#[test]
fn u4_tampered_file_newer_schema_missing_key_and_anchor_without_file_fail_closed() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let _g = enable(&env, &store, d, Preset::MyMachines);
    drop(_g);
    drop(store);
    let good = env.file_bytes();

    // tamper one ciphertext byte
    let mut bad = good.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    std::fs::write(env.paths.unattended_store(), &bad).unwrap();
    let store = env.open();
    assert_eq!(
        store.status(),
        StoreStatus::FailedClosed(StoreLoadError::BadTag)
    );
    drop(store);

    // a newer schema sealed under the real key
    let entry = env.secrets.inner.get(MASTER_KEY_ENTRY).unwrap().unwrap();
    let master = MasterKey::parse(&entry).unwrap();
    let (generation, mut plain) = codec::open(&master.k_unatt(), &good).unwrap();
    plain.schema_version += 1;
    let newer = codec::seal(&master.k_unatt(), generation + 1, &plain).unwrap();
    std::fs::write(env.paths.unattended_store(), &newer).unwrap();
    let store = env.open();
    assert!(matches!(
        store.status(),
        StoreStatus::FailedClosed(StoreLoadError::NewerSchema(2))
    ));
    drop(store);

    // missing key
    std::fs::write(env.paths.unattended_store(), &good).unwrap();
    assert!(env.secrets.inner.delete(MASTER_KEY_ENTRY).unwrap());
    let store = env.open();
    assert_eq!(
        store.status(),
        StoreStatus::FailedClosed(StoreLoadError::MissingKey)
    );
    drop(store);

    // anchor without a file
    env.secrets.inner.put(MASTER_KEY_ENTRY, &entry).unwrap();
    std::fs::remove_file(env.paths.unattended_store()).unwrap();
    let store = env.open();
    assert!(matches!(
        store.status(),
        StoreStatus::FailedClosed(StoreLoadError::AnchorWithoutFile(_))
    ));
    drop(store);

    // keystore locked at start ⇒ fail closed; recovery load when it becomes readable
    std::fs::write(env.paths.unattended_store(), &good).unwrap();
    *env.secrets.get_fails.lock() = true;
    let store = env.open();
    assert!(matches!(
        store.status(),
        StoreStatus::FailedClosed(StoreLoadError::KeystoreLocked(_))
    ));
    assert_eq!(
        GuardError::from(StoreError::NotLoaded(store.status())).code(),
        codes::G_KEYSTORE_LOCKED
    );
    *env.secrets.get_fails.lock() = false;
    assert_eq!(store.retry_load(), StoreStatus::Loaded);
    assert!(store.grant(&d).is_some());
}

/// §B.8.13 + §B.8.9: `K_master` provably exists while the keychain is locked, so no line
/// written in that window may be untagged — an untagged line after the key epoch and past
/// `log_chain_head` makes `verify_chain` report `Broken` forever, a standing tamper badge
/// on a host where nothing was tampered with. The lines are buffered and flushed tagged by
/// the `keystore_locked -> readable` recovery load.
#[test]
fn a6_log_chain_stays_valid_across_a_keystore_locked_window_and_its_recovery_load() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    drop((g, store));

    // Autostart with the collection still locked: fail closed, unattended off.
    *env.secrets.get_fails.lock() = true;
    let store = env.open();
    assert!(matches!(
        store.status(),
        StoreStatus::FailedClosed(StoreLoadError::KeystoreLocked(_))
    ));

    // The host keeps running attended-only and keeps logging.
    for i in 0..3u64 {
        let rec = SessionRecord::at(1_800_000_000 + i, SessionEvent::SessionStarted);
        store.log_event(&rec).unwrap();
    }

    // The user unlocks; the 10-min readiness re-run performs the recovery load.
    *env.secrets.get_fails.lock() = false;
    assert_eq!(store.retry_load(), StoreStatus::Loaded);

    // The §B.8.13 startup verifier must still accept the chain.
    let report = store.verify_log().unwrap();
    assert_eq!(
        report.status,
        ChainStatus::Valid,
        "log chain broken by the locked window: {:?}",
        report.status
    );
}

/// Slice-F F2-4: while `K_master` exists but cannot be read, a line cannot
/// be tagged and is only buffered (lost if the process ends first), so a
/// start-at-login change or a backup export could leave no trace in
/// `sessions.log`. `authorize` refuses the operations it must log, before the
/// dialog.
#[test]
fn f2_4_logged_external_changes_wait_for_a_readable_log_key() {
    let env = Env::new();
    let store = env.open();
    let g = enable(&env, &store, dev(1), Preset::MyMachines);
    drop((g, store));
    *env.secrets.get_fails.lock() = true;
    let store = env.open();
    assert!(matches!(
        store.status(),
        StoreStatus::FailedClosed(StoreLoadError::KeystoreLocked(_))
    ));
    let reauth = Arc::new(AllowAllReAuth::default());
    let guard = MutationGuard::new(
        store.clone(),
        Arc::clone(&reauth) as Arc<dyn ReAuth>,
        Arc::new(NoSessionActivity),
        Arc::new(FixedFacts::linux()),
    );
    for op in [
        ExternalOp::ServiceInstall { elevated: false },
        ExternalOp::ServiceInstall { elevated: true },
        ExternalOp::ServiceUninstall,
        ExternalOp::BackupExport {
            path: "/tmp/backup.bin".to_owned(),
        },
    ] {
        match guard.authorize(Actor::Cli, &op) {
            Err(e) => assert_eq!(e.code(), codes::G_KEYSTORE_LOCKED, "{op:?}: {e}"),
            Ok(()) => panic!("{op:?} authorised while its log line could only be buffered"),
        }
    }
    assert!(reauth.calls().is_empty(), "a dialog: {:?}", reauth.calls());
    // Once the keystore reads again, the same change goes through.
    *env.secrets.get_fails.lock() = false;
    assert_eq!(store.retry_load(), StoreStatus::Loaded);
    guard
        .authorize(Actor::Cli, &ExternalOp::ServiceUninstall)
        .unwrap();
}

#[test]
fn u4_machine_id_mismatch_disables_every_grant_by_restore() {
    let mut env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    unmark_all(&store);
    drop((g, store));
    env.machine_id = Some(b"machine-B".to_vec());
    let store = env.open();
    assert_eq!(store.status(), StoreStatus::Loaded);
    let grant = store.grant(&d).unwrap();
    assert!(matches!(
        grant.state,
        GrantState::Disabled {
            by: Actor::Restore,
            ..
        }
    ));
    assert!(grant.marked(), "a restore marks the grant (M1-67, D9)");
    assert_eq!(
        store.read(|s| s.machine_id_hash).unwrap(),
        Some(codec::machine_id_hash(b"machine-B"))
    );
    let lim = AttemptLimiter::new(store.clone());
    assert_eq!(gate(&lim, &d), Err(Reject::NotGranted));
    assert!(
        env.log_events()
            .iter()
            .any(|r| r.event == SessionEvent::GrantDisabled && r.by == Some(Actor::Restore))
    );
    // enable needs re-auth and returns the grant to Active
    env.guard(&store).enable(Actor::Ui, &d).unwrap();
    assert_eq!(gate(&lim, &d), Ok(()));
    drop(lim);
    drop(store);
    // an unavailable id skips the check
    env.machine_id = None;
    let store = env.open();
    assert_eq!(store.grant(&d).unwrap().state, GrantState::Active);
}

#[test]
fn u4_owed_anchor_bump_is_applied_at_the_next_load() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let anchor_before = env.anchor();
    *env.secrets.put_fails.lock() = true;
    g.disable(Actor::Ui, &d).unwrap();
    assert!(store.anchor_owed());
    assert_eq!(
        env.anchor(),
        anchor_before,
        "keychain unwritable: bump owed"
    );
    let pending = store.read(|s| s.pending_anchor).unwrap();
    assert!(pending > anchor_before);
    drop((g, store));
    *env.secrets.put_fails.lock() = false;
    let store = env.open();
    assert_eq!(store.status(), StoreStatus::Loaded);
    assert!(!store.anchor_owed());
    assert_eq!(env.anchor(), pending, "owed bump applied first at load");
}

#[test]
fn u4_housekeeping_logs_expiry_and_prunes_auth_records() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::HelpingSomeone);
    let lim = AttemptLimiter::new(store.clone());
    env.advance(13 * H);
    assert_eq!(gate(&lim, &d), Ok(()));
    env.advance(7 * D);
    assert_eq!(gate(&lim, &d), Err(Reject::NotGranted), "expired");
    store.housekeeping().unwrap();
    assert!(env.has_event(SessionEvent::GrantExpired));
    assert_ne!(store.grant(&d).unwrap().auth, AuthRecord::Pruned);
    env.advance(30 * D);
    store.housekeeping().unwrap();
    assert_eq!(store.grant(&d).unwrap().auth, AuthRecord::Pruned);
    assert!(env.has_event(SessionEvent::GrantPruned));
    assert!(
        matches!(
            g.admin(&d, &digest_of(&store, &d), AdminOp::EndSession),
            Err(AdminError::Refused(ReachRefusal::NotEligible))
        ),
        "an expired grant cannot act: no answer (M1-67)"
    );
}

// ------------------------------------------------------------------ U5

#[test]
fn u5_runtime_wall_jump_forward_decays_nothing_and_shortens_no_lock() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let _g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    fail_n(&env, &lim, &d, 2);
    let c = lim.charge(&d).unwrap();
    assert_eq!(c.lock_secs, 10);
    lim.settle(&d, Settle::Fail(FailKind::BadKe3)).unwrap();
    // a suspend / NTP step: wall +2 days, monotonic untouched
    env.clock.advance_wall(2 * D);
    assert_eq!(
        gate(&lim, &d),
        Err(Reject::LockedOut { retry_after_s: 10 }),
        "lock not shortened"
    );
    env.clock.advance_mono(Duration::from_secs(10));
    let c = lim.charge(&d).unwrap();
    assert_eq!(c.consecutive, 4, "nothing decayed");
    assert_eq!(c.since_unlock, 4);
    lim.settle(&d, Settle::Fail(FailKind::BadKe3)).unwrap();
    let f = fail_of(&store, &d);
    assert!(
        f.decay_anchor >= T0 + 2 * D,
        ":= now writes are clamped to max(stored, now)"
    );
    assert!(store.last_seen().unwrap() >= T0 + 2 * D);
}

#[test]
fn u5_runtime_rollback_fails_closed_with_not_yet_active_and_clock_anomaly() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let _g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    env.advance(H);
    lim.charge(&d).unwrap();
    lim.settle(&d, Settle::Ok).unwrap();
    let last_seen = store.last_seen().unwrap();
    assert_eq!(last_seen, T0 + H);
    env.clock.set_wall(T0 + H - 600);
    assert_eq!(
        gate(&lim, &d),
        Err(Reject::NotYetActive {
            next_open_in_s: 600
        })
    );
    assert!(env.has_event(SessionEvent::ClockAnomaly));
    assert_eq!(
        lim.post_f2(&d, &FixedOffset::utc(), HostTransport::default()),
        Err(PostF2Reject::NotYetActive {
            next_open_in_s: 600
        })
    );
    // the clock passes last_seen again ⇒ open
    env.clock.set_wall(T0 + H);
    assert_eq!(gate(&lim, &d), Ok(()));
    assert!(
        lim.post_f2(&d, &FixedOffset::utc(), HostTransport::default())
            .is_ok()
    );
    // nothing written during the rollback lowered a persisted field
    assert_eq!(store.last_seen().unwrap(), last_seen);
}

#[test]
fn u5_restart_forward_jump_shortens_only_the_persisted_lock_and_decays_lifetime_at_most_one() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    fail_n(&env, &lim, &d, 9);
    let c = lim.charge(&d).unwrap();
    assert_eq!(c.lock_secs, 3600);
    lim.settle(&d, Settle::Fail(FailKind::BadKe3)).unwrap();
    assert_eq!(
        gate(&lim, &d),
        Err(Reject::LockedOut {
            retry_after_s: 3600
        })
    );
    drop((lim, g, store));
    env.clock.advance_wall(30 * D);
    let store = env.open();
    let lim = AttemptLimiter::new(store.clone());
    let f = fail_of(&store, &d);
    assert_eq!(f.consecutive, 0, "one step per 24 h of jump, uncapped");
    assert_eq!(f.since_unlock, 9, "≤ 1 lifetime step per load");
    assert_eq!(f.lock_remaining_s, 0);
    assert_eq!(
        gate(&lim, &d),
        Ok(()),
        "persisted lock shortened across the load"
    );
}

#[test]
fn u5_rollback_at_load_rearms_locks_in_full_and_skips_decay() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    fail_n(&env, &lim, &d, 4);
    let c = lim.charge(&d).unwrap();
    assert_eq!(c.lock_secs, 60);
    lim.settle(&d, Settle::Fail(FailKind::BadKe3)).unwrap();
    let before = fail_of(&store, &d);
    let file_before = env.file_bytes();
    env.advance(40);
    drop((lim, g, store));
    // normal restart: 20 s remain
    let store = env.open();
    let lim = AttemptLimiter::new(store.clone());
    assert_eq!(gate(&lim, &d), Err(Reject::LockedOut { retry_after_s: 20 }));
    drop((lim, store));
    // rollback restart on the same file: the lock is re-armed in full, no decay
    std::fs::write(env.paths.unattended_store(), &file_before).unwrap();
    env.clock.set_wall(T0 - 3 * D);
    let store = env.open();
    let lim = AttemptLimiter::new(store.clone());
    // before active_from the cooling-off answer comes first (table order) …
    assert_eq!(
        gate(&lim, &d),
        Err(Reject::NotYetActive {
            next_open_in_s: u32::try_from(3 * D).unwrap()
        })
    );
    // … after it, the rollback answer: last_seen − now
    env.clock.set_wall(T0 + 10);
    assert_eq!(store.last_seen().unwrap(), T0 + 44);
    assert_eq!(
        gate(&lim, &d),
        Err(Reject::NotYetActive { next_open_in_s: 34 })
    );
    env.clock.set_wall(store.last_seen().unwrap());
    assert_eq!(gate(&lim, &d), Err(Reject::LockedOut { retry_after_s: 60 }));
    let f = fail_of(&store, &d);
    assert_eq!(f.consecutive, before.consecutive);
    assert_eq!(
        f.decay_anchor, before.decay_anchor,
        "anchors never decrease"
    );
    assert!(env.has_event(SessionEvent::ClockAnomaly));
}

// ------------------------------------------------------------------ A6

#[test]
fn a6_kill_between_charge_and_reject_persists_the_counter() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    let before = env.file_bytes();
    let gen_before = store.generation();
    lim.charge(&d).unwrap();
    assert_ne!(
        env.file_bytes(),
        before,
        "the charge is on disk before charge() returns"
    );
    assert_eq!(store.generation(), gen_before + 1);
    drop((lim, g, store)); // kill -9 before the reject / settle
    let store = env.open();
    let f = fail_of(&store, &d);
    assert_eq!((f.consecutive, f.since_unlock, f.pending), (1, 1, false));
}

#[test]
fn a6_tagged_line_beyond_the_head_is_accepted_and_the_head_advanced() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let report = store.verify_log().unwrap();
    assert_eq!(report.status, ChainStatus::Valid, "{report:?}");
    assert_eq!(report.tagged_beyond_head, 0);
    let head_before = store.read(UnattendedStore::chain_head).unwrap().unwrap();
    // a line appended and fsynced, then a kill -9 before the head write
    let hash = store
        .log()
        .append_chained(&SessionRecord::now(SessionEvent::UnattendedChallengeIssued).device(d))
        .unwrap();
    drop((g, store));
    let store = env.open();
    assert_eq!(
        store.read(UnattendedStore::chain_head).unwrap(),
        Some(head_before)
    );
    let report = store.verify_log().unwrap();
    assert_eq!(report.status, ChainStatus::Valid);
    assert_eq!(report.tagged_beyond_head, 1);
    assert_eq!(
        store.read(UnattendedStore::chain_head).unwrap(),
        Some(hash),
        "head advanced"
    );
    // an untagged line appended without K_master is refused
    std::fs::OpenOptions::new()
        .append(true)
        .open(env.paths.sessions_log())
        .unwrap()
        .write_all(
            format!(
                "{{\"ts\":\"x\",\"event\":\"grant_revoked\",\"prev\":\"{}\",\"tag\":null}}\n",
                hex::encode(hash)
            )
            .as_bytes(),
        )
        .unwrap();
    let report = store.verify_log().unwrap();
    assert!(matches!(report.status, ChainStatus::Broken { .. }));
}

#[test]
fn a6_log_verifier_survives_rotate_id_and_a_store_reset_and_still_detects_tampering() {
    // Rotate ID: the old K_log is gone with K_master; the lines it tagged stay
    // prev-linked, the new store records the boundary as its key epoch.
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let guard = enable(&env, &store, d, Preset::MyMachines);
    assert_eq!(store.verify_log().unwrap().status, ChainStatus::Valid);
    let old_lines = env.log_events().len();
    assert_eq!(guard.rotate_id(Actor::Ui).unwrap(), 1);
    assert_eq!(store.status(), StoreStatus::AttendedOnly);
    assert!(!store.log().has_log_key());
    assert!(env.log_events().iter().any(|r| {
        r.event == SessionEvent::HostIdRotated
            && r.by == Some(Actor::Ui)
            && r.detail.as_deref().is_some_and(|s| s.contains("1 grant"))
    }));
    drop((guard, store));
    let store = env.open();
    let guard = env.guard(&store);
    let on = guard.master_on(Actor::Ui, &HOST_PK).unwrap();
    assert_eq!(on.stop_code.len(), 16);
    assert!(store.grant(&d).is_none());
    let epoch = store.read(|s| s.log_chain_epoch).unwrap();
    assert!(
        epoch.is_some(),
        "the tail at bootstrap is the epoch boundary"
    );
    let report = store.verify_log().unwrap();
    assert_eq!(report.status, ChainStatus::Valid, "{report:?}");
    assert_eq!(report.previous_epoch_lines, old_lines);
    // still valid after a restart, and after more lines under the new key
    drop((guard, store));
    let store = env.open();
    assert_eq!(store.status(), StoreStatus::Loaded);
    let report = store.verify_log().unwrap();
    assert_eq!(report.status, ChainStatus::Valid, "{report:?}");
    let guard = env.guard(&store);
    guard
        .create_grant(
            Actor::Ui,
            &d,
            Preset::MyMachines,
            &waived(),
            &upload(),
            false,
        )
        .unwrap();
    assert_eq!(store.verify_log().unwrap().status, ChainStatus::Valid);
    // tampering before the boundary breaks a prev link (the boundary line's hash sits
    // inside the first current-epoch line, whose tag covers it)
    let text = std::fs::read_to_string(env.paths.sessions_log()).unwrap();
    let tampered = text.replacen("unattended_enabled", "unattended_paused", 1);
    assert_ne!(text, tampered);
    std::fs::write(env.paths.sessions_log(), tampered).unwrap();
    let report = store.verify_log().unwrap();
    assert!(
        matches!(&report.status, ChainStatus::Broken { line: 2, reason, .. } if reason.contains("prev")),
        "{report:?}"
    );
    std::fs::write(env.paths.sessions_log(), &text).unwrap();
    assert_eq!(store.verify_log().unwrap().status, ChainStatus::Valid);
    drop((guard, store));

    // The store reset of §B.8.12 wipes the key the same way.
    let env = Env::new();
    let store = env.open();
    let g = enable(&env, &store, d, Preset::MyMachines);
    let snapshot = env.file_bytes();
    g.disable(Actor::Ui, &d).unwrap();
    drop((g, store));
    std::fs::write(env.paths.unattended_store(), &snapshot).unwrap();
    let store = env.open();
    assert!(matches!(store.status(), StoreStatus::FailedClosed(_)));
    let guard = env.guard(&store);
    guard.reset_store(Actor::Ui).unwrap();
    guard.master_on(Actor::Ui, &HOST_PK).unwrap();
    let report = store.verify_log().unwrap();
    assert_eq!(report.status, ChainStatus::Valid, "{report:?}");
    assert!(report.previous_epoch_lines > 0);
    drop((guard, store));
    let store = env.open();
    assert_eq!(store.status(), StoreStatus::Loaded);
    let report = store.verify_log().unwrap();
    assert_eq!(report.status, ChainStatus::Valid, "{report:?}");
}

/// B13 review: a store that failed closed for a reason other than its keystore (here a
/// file older than the anchor) still installs `K_log` from the readable `K_master`, but
/// gives no head and no key epoch. Its log, which spans a *Rotate ID*, is then checked
/// for its links only: checking its tags against the current key without the epoch read
/// the first line of the wiped key's epoch as "tag does not verify". A broken link still
/// fails.
#[test]
fn b13_a_store_that_failed_closed_checks_the_links_of_a_log_across_key_epochs() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let guard = enable(&env, &store, d, Preset::MyMachines);
    guard.rotate_id(Actor::Ui).unwrap();
    drop((guard, store));
    let store = env.open();
    let guard = env.guard(&store);
    guard.master_on(Actor::Ui, &HOST_PK).unwrap();
    guard
        .create_grant(
            Actor::Ui,
            &d,
            Preset::MyMachines,
            &waived(),
            &upload(),
            false,
        )
        .unwrap();
    let report = store.verify_log().unwrap();
    assert_eq!(report.status, ChainStatus::Valid, "{report:?}");
    assert!(report.previous_epoch_lines > 0, "{report:?}");
    let snapshot = env.file_bytes();
    guard.disable(Actor::Ui, &d).unwrap();
    drop((guard, store));
    std::fs::write(env.paths.unattended_store(), &snapshot).unwrap();

    let store = env.open();
    assert!(
        matches!(
            store.status(),
            StoreStatus::FailedClosed(StoreLoadError::OlderThanAnchor { .. })
        ),
        "{:?}",
        store.status()
    );
    assert!(store.log().has_log_key(), "K_master can be read");
    assert!(store.take_found_log().is_none(), "no store was decoded");
    let report = store.verify_log().unwrap();
    assert_eq!(report.status, ChainStatus::MissingHead, "{report:?}");
    assert_eq!(report.previous_epoch_lines, 0, "no tag was looked at");

    let text = std::fs::read_to_string(env.paths.sessions_log()).unwrap();
    let tampered = text.replacen("unattended_enabled", "unattended_paused", 1);
    assert_ne!(text, tampered);
    std::fs::write(env.paths.sessions_log(), tampered).unwrap();
    let report = store.verify_log().unwrap();
    assert!(
        matches!(&report.status, ChainStatus::Broken { reason, .. } if reason.contains("prev")),
        "{report:?}"
    );
}

/// B13 review: the host load verifies the log against the head it decoded before it
/// appends its first line. A tail cut while no host ran, the stored head with it, is
/// found there, although the load's own line (an abandoned charge settled) links to the
/// cut tail and becomes the head, after which the chain reads whole again.
#[test]
fn b13_the_host_load_judges_the_log_before_its_own_lines() {
    let env = Env::new();
    let store = env.open();
    assert!(store.take_found_log().is_none(), "no store to decode yet");
    let d = dev(1);
    drop(enable(&env, &store, d, Preset::MyMachines));
    drop(store);
    let store = env.open();
    let found = store.take_found_log();
    assert!(
        matches!(&found, Some(Ok(r)) if r.status == ChainStatus::Valid),
        "{found:?}"
    );
    assert!(store.take_found_log().is_none(), "taken once");
    let lim = AttemptLimiter::new(store.clone());
    lim.charge(&d).unwrap();
    let head = store.read(UnattendedStore::chain_head).unwrap().unwrap();
    drop((lim, store)); // kill -9 before the settle

    // The tail is cut, the line the stored head names with it.
    let text = std::fs::read_to_string(env.paths.sessions_log()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        crate::session_log::line_hash(lines.last().unwrap().as_bytes()),
        head,
        "the head is the last line"
    );
    let cut = lines[..lines.len() - 1].join("\n") + "\n";
    std::fs::write(env.paths.sessions_log(), cut).unwrap();

    let store = env.open();
    assert!(
        env.has_event(SessionEvent::UnattendedAuthFailed),
        "the load's own line"
    );
    match store.take_found_log() {
        Some(Ok(crate::session_log::ChainReport {
            status: ChainStatus::Broken { reason, .. },
            ..
        })) => assert!(reason.contains("stored head matches no line"), "{reason}"),
        other => panic!("the cut tail was not found: {other:?}"),
    }
    assert_eq!(
        store.verify_log().unwrap().status,
        ChainStatus::Valid,
        "what the load's line hides from a later walk"
    );

    // An offline load appends nothing at load and judges nothing.
    drop(store);
    assert!(env.open_offline().take_found_log().is_none());
}

use std::io::Write as _;

// ------------------------------------------------------------------ A8

#[test]
fn a8_guard_refuses_access_increasing_ops_without_reauth() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let allow = enable(&env, &store, d, Preset::MyMachines);
    drop(allow);
    let deny = MutationGuard::new(
        store.clone(),
        Arc::new(DenyAllReAuth),
        Arc::new(NoSessionActivity),
        Arc::new(FixedFacts::linux()),
    )
    .with_server_setup_source(Arc::new(RandomServerSetupSource))
    .with_paired_devices(Arc::new(AllowAllPaired));
    let err = deny.master_on(Actor::Cli, &HOST_PK).unwrap_err();
    assert_eq!(err.code(), codes::G_REAUTH_FAILED);
    assert_eq!(
        deny.enable(Actor::Cli, &d).unwrap_err().code(),
        codes::G_REAUTH_FAILED
    );
    assert_eq!(
        deny.unlock(Actor::Cli, &d).unwrap_err().code(),
        codes::G_REAUTH_FAILED
    );
    assert_eq!(
        deny.resume(Actor::Cli, &d).unwrap_err().code(),
        codes::G_REAUTH_FAILED
    );
    assert_eq!(
        deny.reg_start(Actor::Cli, &d, false, false)
            .unwrap_err()
            .code(),
        codes::G_REAUTH_FAILED
    );
    assert_eq!(
        deny.set_password(Actor::Cli, &d, &upload(), &GrantOptions::default(), false)
            .unwrap_err()
            .code(),
        codes::G_REAUTH_FAILED
    );
    assert_eq!(
        deny.authorize(Actor::Cli, &ExternalOp::ServiceInstall { elevated: false })
            .unwrap_err()
            .code(),
        codes::G_REAUTH_FAILED
    );
    assert_eq!(
        deny.authorize(Actor::Cli, &ExternalOp::BackupExport { path: "/x".into() })
            .unwrap_err()
            .code(),
        codes::G_REAUTH_FAILED
    );
    // widening needs re-auth, narrowing does not
    let widen = GrantOptions {
        block_window_s: Some(1),
        ..GrantOptions::default()
    };
    assert_eq!(
        deny.set_options(Actor::Cli, &d, &widen).unwrap_err().code(),
        codes::G_REAUTH_FAILED
    );
    assert_eq!(store.grant(&d).unwrap().block_window_s, 3);
    let narrow = GrantOptions {
        block_window_s: Some(10),
        ..GrantOptions::default()
    };
    deny.set_options(Actor::Cli, &d, &narrow).unwrap();
    assert_eq!(store.grant(&d).unwrap().block_window_s, 10);
    // deny-direction never needs re-auth
    assert_eq!(
        deny.suspend(Actor::Cli, &d).unwrap(),
        SuspendOutcome::Suspended
    );
    deny.disable(Actor::Cli, &d).unwrap();
    deny.pause(Actor::Cli, T0 + 12 * H).unwrap();
    deny.master_off(Actor::Cli).unwrap();
    deny.revoke(Actor::Cli, &d).unwrap();
    let refused: Vec<_> = env
        .log_events()
        .into_iter()
        .filter(|r| r.event == SessionEvent::GrantMutationRefused)
        .collect();
    assert!(refused.len() >= 8, "{}", refused.len());
    assert!(
        refused
            .iter()
            .all(|r| r.code == Some(codes::G_REAUTH_FAILED) && r.by == Some(Actor::Cli))
    );
    assert!(env.has_event(SessionEvent::UnattendedPaused));
    assert!(env.has_event(SessionEvent::UnattendedDisabled));
    assert!(env.has_event(SessionEvent::GrantRevoked));
}

#[test]
fn a8_pause_cannot_be_shortened_or_cleared_without_reauth() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    drop(enable(&env, &store, d, Preset::MyMachines));
    let deny = MutationGuard::new(
        store.clone(),
        Arc::new(DenyAllReAuth),
        Arc::new(NoSessionActivity),
        Arc::new(FixedFacts::linux()),
    )
    .with_paired_devices(Arc::new(AllowAllPaired));
    // starting and extending a pause are deny-direction
    deny.pause(Actor::Cli, T0 + 12 * H).unwrap();
    deny.pause(Actor::Cli, T0 + 24 * H).unwrap();
    let paused_until = || store.read(|s| s.paused_until).unwrap();
    assert_eq!(paused_until(), Some(T0 + 24 * H));
    assert!(!store.enabled_at(T0 + 23 * H));
    // shortening or clearing it is access-increasing: refused without re-auth
    for until in [T0 + H, T0, 0] {
        let err = deny.pause(Actor::Cli, until).unwrap_err();
        assert_eq!(err.code(), codes::G_REAUTH_FAILED, "until {until}: {err}");
        assert_eq!(paused_until(), Some(T0 + 24 * H), "unchanged");
    }
    assert!(!store.enabled_at(T0 + 23 * H));
    let refused: Vec<_> = env
        .log_events()
        .into_iter()
        .filter(|r| {
            r.event == SessionEvent::GrantMutationRefused && r.op.as_deref() == Some("pause")
        })
        .collect();
    assert_eq!(refused.len(), 3, "{refused:?}");
    assert!(
        refused
            .iter()
            .all(|r| r.code == Some(codes::G_REAUTH_FAILED) && r.by == Some(Actor::Cli))
    );
    // with re-auth the pause ends early
    let reauth = Arc::new(AllowAllReAuth::default());
    let allow = MutationGuard::new(
        store.clone(),
        reauth.clone(),
        Arc::new(NoSessionActivity),
        Arc::new(FixedFacts::linux()),
    )
    .with_paired_devices(Arc::new(AllowAllPaired));
    allow.pause(Actor::Ui, T0 + H).unwrap();
    assert_eq!(paused_until(), Some(T0 + H));
    assert_eq!(reauth.calls(), vec!["pause".to_owned()]);
    assert!(store.enabled_at(T0 + H));
    assert!(env.log_events().iter().any(|r| {
        r.event == SessionEvent::UnattendedPaused
            && r.detail.as_deref().is_some_and(|s| s.contains("shortened"))
    }));
    // a pause that would end in the past while none is running is refused
    env.advance(2 * H);
    let err = allow.pause(Actor::Ui, T0 + H).unwrap_err();
    assert_eq!(err.code(), codes::G_PRECONDITION);
    assert_eq!(reauth.calls().len(), 1, "no dialog for a refused request");
    // during a remote session even a re-authenticated caller cannot un-pause
    allow.pause(Actor::Ui, env.clock.wall() + 12 * H).unwrap();
    let activity = Arc::new(ScriptedActivity::default());
    activity.set_live(true);
    let busy = MutationGuard::new(
        store.clone(),
        reauth.clone(),
        activity,
        Arc::new(FixedFacts::linux()),
    )
    .with_paired_devices(Arc::new(AllowAllPaired));
    assert_eq!(
        busy.pause(Actor::Ui, 0).unwrap_err().code(),
        codes::G_REMOTE_SESSION_ACTIVE
    );
    assert_eq!(paused_until(), Some(env.clock.wall() + 12 * H));
}

/// A guard without a re-auth backend, as a second local caller (CLI) would hold.
fn deny_guard(store: &GrantStore) -> MutationGuard {
    MutationGuard::new(
        store.clone(),
        Arc::new(DenyAllReAuth),
        Arc::new(NoSessionActivity),
        Arc::new(FixedFacts::linux()),
    )
    .with_paired_devices(Arc::new(AllowAllPaired))
}

/// A dialog during which another local caller extends the running pause.
struct ExtendPauseReAuth {
    store: GrantStore,
    until: u64,
}

impl ReAuth for ExtendPauseReAuth {
    fn reauthenticate(&self, _op: &str) -> Result<(), ReAuthError> {
        deny_guard(&self.store)
            .pause(Actor::Cli, self.until)
            .unwrap();
        Ok(())
    }
}

/// A dialog during which another local caller narrows the grant.
struct NarrowDuringDialog {
    store: GrantStore,
    device: DeviceId,
}

impl ReAuth for NarrowDuringDialog {
    fn reauthenticate(&self, _op: &str) -> Result<(), ReAuthError> {
        deny_guard(&self.store)
            .set_options(
                Actor::Cli,
                &self.device,
                &GrantOptions {
                    block_window_s: Some(10),
                    hard_lock_after: Some(10),
                    ..GrantOptions::default()
                },
            )
            .unwrap();
        Ok(())
    }
}

#[test]
fn a8_set_options_and_pause_are_classified_again_under_the_lock_after_the_dialog() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    drop(enable(&env, &store, d, Preset::MyMachines)); // block 3 s, hard_lock_after 20
    let other = deny_guard(&store);
    // a narrowing request never opens a dialog and lands in one critical section
    other
        .set_options(
            Actor::Cli,
            &d,
            &GrantOptions {
                hard_lock_after: Some(15),
                ..GrantOptions::default()
            },
        )
        .unwrap();
    assert_eq!(store.grant(&d).unwrap().hard_lock_after, 15);
    // a widening request: the concurrent narrowing during the dialog is seen by the
    // second classification — the log line names what really widened
    let guard = MutationGuard::new(
        store.clone(),
        Arc::new(NarrowDuringDialog {
            store: store.clone(),
            device: d,
        }),
        Arc::new(NoSessionActivity),
        Arc::new(FixedFacts::linux()),
    )
    .with_paired_devices(Arc::new(AllowAllPaired));
    guard
        .set_options(
            Actor::Ui,
            &d,
            &GrantOptions {
                block_window_s: Some(1),
                hard_lock_after: Some(15),
                ..GrantOptions::default()
            },
        )
        .unwrap();
    let g = store.grant(&d).unwrap();
    assert_eq!((g.block_window_s, g.hard_lock_after), (1, 15));
    let changes: Vec<_> = env
        .log_events()
        .into_iter()
        .filter(|r| r.event == SessionEvent::GrantChanged && r.by == Some(Actor::Ui))
        .collect();
    assert_eq!(
        changes.last().and_then(|r| r.detail.clone()).as_deref(),
        Some("widened: block_window_s,hard_lock_after"),
        "classified against the grant as it was at the write, not the pre-dialog probe: {changes:?}"
    );
    // a pause extended while the shortening dialog was up: the re-authenticated
    // shortening still lands (the caller re-authenticated for exactly this)
    other.pause(Actor::Cli, T0 + 12 * H).unwrap();
    let guard = MutationGuard::new(
        store.clone(),
        Arc::new(ExtendPauseReAuth {
            store: store.clone(),
            until: T0 + 48 * H,
        }),
        Arc::new(NoSessionActivity),
        Arc::new(FixedFacts::linux()),
    )
    .with_paired_devices(Arc::new(AllowAllPaired));
    guard.pause(Actor::Ui, T0 + H).unwrap();
    assert_eq!(store.read(|s| s.paused_until).unwrap(), Some(T0 + H));
}

#[test]
fn a15_admin_requests_fail_closed_on_a_clock_rollback() {
    let (env, store, guard, admin, target, _) = admin_env();
    let lim = AttemptLimiter::new(store.clone());
    assert_eq!(gate(&lim, &admin), Ok(()), "raises the in-memory mark");
    let mark = env.clock.wall();
    env.clock.set_wall(mark - 60);
    let out = guard
        .admin(&admin, &digest_of(&store, &admin), AdminOp::Unlock(target))
        .unwrap()
        .outcome;
    assert!(!out.ok);
    assert_eq!(out.detail.as_deref(), Some("clock rollback"));
    assert_eq!(out.effect, AdminEffect::None);
    assert!(env.has_event(SessionEvent::ClockAnomaly));
    assert!(env.log_events().iter().any(|r| {
        r.event == SessionEvent::AdminRequest
            && r.ok == Some(false)
            && r.detail.as_deref() == Some("clock rollback")
    }));
    // once the clock passes the mark the same request is in scope again
    env.clock.set_wall(mark);
    assert!(
        guard
            .admin(&admin, &digest_of(&store, &admin), AdminOp::Unlock(target))
            .unwrap()
            .outcome
            .ok
    );
}

#[test]
fn u4_interrupted_bootstrap_key_with_anchor_zero_and_no_file_is_attended_only() {
    // decision M1-26 addendum: `K_master` written, the store file never (a crash inside
    // the first enable) — no policy write can have completed at anchor 0, so there was
    // never a grant to protect and the host starts attended-only instead of failed closed
    let env = Env::new();
    let entry = MasterKey::from_parts([7u8; 32], 0).to_entry();
    env.secrets.inner.put(MASTER_KEY_ENTRY, &entry).unwrap();
    let store = env.open();
    assert_eq!(store.status(), StoreStatus::AttendedOnly);
    assert!(!env.has_event(SessionEvent::StoreLoadFailed));
    let guard = env.guard(&store);
    guard.master_on(Actor::Ui, &HOST_PK).unwrap();
    assert_eq!(store.status(), StoreStatus::Loaded);
    assert!(
        env.anchor() >= 1,
        "the bootstrap issued a fresh key and anchor"
    );
    assert!(store.grants().is_empty());
    // the same entry with any higher anchor is the §B.8.9 "anchor without a file"
    drop((guard, store));
    std::fs::remove_file(env.paths.unattended_store()).unwrap();
    let store = env.open();
    assert!(matches!(
        store.status(),
        StoreStatus::FailedClosed(StoreLoadError::AnchorWithoutFile(_))
    ));
}

#[test]
fn u4_offline_handle_sees_the_persisted_lock_and_logs_a_rollback_anomaly() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    fail_n(&env, &lim, &d, 3);
    let c = lim.charge(&d).unwrap();
    assert_eq!(c.lock_secs, 30);
    lim.settle(&d, Settle::Fail(FailKind::BadKe3)).unwrap();
    let last_write = env.clock.wall();
    drop((lim, g, store));
    env.advance(5);
    // the offline CLI reports the same lock picture as `status_report`
    let offline = env.open_offline();
    let lim = AttemptLimiter::new(offline.clone());
    assert_eq!(offline.lock_remaining_s(&d), 25);
    assert_eq!(gate(&lim, &d), Err(Reject::LockedOut { retry_after_s: 30 }));
    assert!(matches!(lim.charge(&d), Err(LimiterError::Offline)));
    assert!(!env.has_event(SessionEvent::ClockAnomaly));
    drop((lim, offline));
    // a rollback at an offline load is logged like at a host load (nothing written)
    let file_before = env.file_bytes();
    env.clock.set_wall(last_write - 1);
    let offline = env.open_offline();
    assert_eq!(offline.status(), StoreStatus::Loaded);
    assert!(env.has_event(SessionEvent::ClockAnomaly));
    assert_eq!(env.file_bytes(), file_before, "no load-time write offline");
    assert_eq!(
        offline.lock_remaining_s(&d),
        30,
        "the persisted lock is read in full behind a rollback"
    );
}

#[test]
fn a8_attended_precondition_counts_sessions_in_rotated_files() {
    let env = Env::new();
    let store = env.open();
    let guard = env.guard(&store);
    guard.master_on(Actor::Ui, &HOST_PK).unwrap();
    let h = dev(4);
    store
        .log_event(
            &SessionRecord::now(SessionEvent::SessionEnded)
                .peer(h, "Relative")
                .unattended(false),
        )
        .unwrap();
    // grow the live file past the rotation threshold: the next append rotates it
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(env.paths.sessions_log())
            .unwrap();
        f.write_all(&vec![
            b'x';
            usize::try_from(crate::session_log::ROTATE_AT_BYTES)
                .unwrap()
        ])
        .unwrap();
        f.write_all(b"\n").unwrap();
    }
    store
        .log_event(&SessionRecord::now(SessionEvent::PairAccepted).peer(h, "Relative"))
        .unwrap();
    assert!(store.log().rotated_path(1).exists());
    assert!(
        env.log_events()
            .iter()
            .all(|r| r.event != SessionEvent::SessionEnded),
        "the live file no longer holds the attended session"
    );
    guard
        .create_grant(
            Actor::Ui,
            &h,
            Preset::HelpingSomeone,
            &GrantOptions::default(),
            &upload(),
            false,
        )
        .unwrap();
    assert!(store.grant(&h).is_some());
}

#[test]
fn a8_guard_refuses_during_and_within_60s_after_a_remote_session() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    drop(enable(&env, &store, d, Preset::MyMachines));
    let reauth = Arc::new(AllowAllReAuth::default());
    let activity = Arc::new(ScriptedActivity::default());
    let guard = MutationGuard::new(
        store.clone(),
        reauth.clone(),
        activity.clone(),
        Arc::new(FixedFacts::linux()),
    )
    .with_server_setup_source(Arc::new(RandomServerSetupSource))
    .with_paired_devices(Arc::new(AllowAllPaired));
    activity.set_live(true);
    let err = guard.unlock(Actor::Ui, &d).unwrap_err();
    assert_eq!(err.code(), codes::G_REMOTE_SESSION_ACTIVE);
    assert!(
        reauth.calls().is_empty(),
        "no dialog while a session is live"
    );
    activity.set_live(false);
    activity.set_ended_at(Some(Instant::now()));
    assert_eq!(
        guard.unlock(Actor::Ui, &d).unwrap_err().code(),
        codes::G_REMOTE_SESSION_ACTIVE
    );
    assert_eq!(
        guard
            .authorize(Actor::Ui, &ExternalOp::BackupExport { path: "/b".into() })
            .unwrap_err()
            .code(),
        codes::G_REMOTE_SESSION_ACTIVE
    );
    activity.set_ended_at(Some(Instant::now() - Duration::from_secs(61)));
    guard.unlock(Actor::Ui, &d).unwrap();
    assert_eq!(reauth.calls(), vec!["unlock".to_owned()]);
    let refused: Vec<_> = env
        .log_events()
        .into_iter()
        .filter(|r| r.event == SessionEvent::GrantMutationRefused)
        .collect();
    assert!(
        refused
            .iter()
            .all(|r| r.during_remote_session == Some(true))
    );
}

/// Review note 7 of the first fix round: the check that an upload is a registration
/// record sat in the IPC dispatch only, so the window's creation and password change
/// stored any 192 bytes and a refused upload left no line. The guard asks its
/// `UploadCheck` on every path that registers, before any dialog and before `RegFinish`
/// takes its transaction, and logs the refusal as its others, without the bytes.
#[test]
fn a8_the_guard_checks_every_registration_upload_and_logs_the_refusal() {
    struct NoFfUploads;
    impl super::guard::UploadCheck for NoFfUploads {
        fn accepts(&self, upload: &[u8]) -> bool {
            upload.iter().any(|b| *b != 0xFF)
        }
    }
    let env = Env::new();
    let store = env.open();
    let reauth = Arc::new(AllowAllReAuth::default());
    let guard = MutationGuard::new(
        store.clone(),
        reauth.clone(),
        Arc::new(NoSessionActivity),
        Arc::new(FixedFacts::linux()),
    )
    .with_server_setup_source(Arc::new(RandomServerSetupSource))
    .with_paired_devices(Arc::new(AllowAllPaired))
    .with_upload_check(Arc::new(NoFfUploads));
    guard.master_on(Actor::Ui, &HOST_PK).unwrap();
    let d = dev(1);
    let bad = [0xFF; 192];

    let asked = reauth.calls().len();
    let err = guard
        .create_grant(Actor::Ui, &d, Preset::MyMachines, &waived(), &bad, false)
        .unwrap_err();
    assert_eq!(err.code(), codes::G_PRECONDITION);
    assert!(store.grant(&d).is_none());
    assert_eq!(reauth.calls().len(), asked, "a dialog for a broken upload");

    let start = guard.reg_start(Actor::Cli, &d, false, false).unwrap();
    let finish = |upload: &[u8]| {
        guard.reg_finish(
            Actor::Cli,
            &d,
            &start.reg_txn,
            upload,
            Preset::MyMachines,
            &waived(),
            false,
        )
    };
    assert_eq!(finish(&bad).unwrap_err().code(), codes::G_PRECONDITION);
    assert_eq!(
        finish(&[0xAB; 100]).unwrap_err().code(),
        codes::G_PRECONDITION
    );
    assert!(store.grant(&d).is_none());
    finish(&upload()).expect("the transaction outlived the refused uploads");

    let asked = reauth.calls().len();
    let err = guard
        .set_password(Actor::Ui, &d, &bad, &GrantOptions::default(), false)
        .unwrap_err();
    assert_eq!(err.code(), codes::G_PRECONDITION);
    assert_eq!(reauth.calls().len(), asked, "a dialog for a broken upload");
    match &store.grant(&d).unwrap().auth {
        AuthRecord::Opaque { record } => assert_eq!(record.as_slice(), &upload()[..]),
        other => panic!("{other:?}"),
    }

    let refused: Vec<(String, Option<String>)> = env
        .log_events()
        .into_iter()
        .filter(|r| {
            r.event == SessionEvent::GrantMutationRefused && r.code == Some(codes::G_PRECONDITION)
        })
        .map(|r| (r.op.unwrap_or_default(), r.detail))
        .collect();
    let not_a_record = Some(format!(
        "precondition failed: {}",
        super::guard::UPLOAD_NOT_A_RECORD
    ));
    assert_eq!(
        refused,
        [
            ("create_grant".to_owned(), not_a_record.clone()),
            ("reg_finish".to_owned(), not_a_record.clone()),
            (
                "reg_finish".to_owned(),
                Some("precondition failed: upload must be 192 bytes".to_owned())
            ),
            ("set_password".to_owned(), not_a_record),
        ]
    );
    let text = std::fs::read_to_string(env.paths.sessions_log()).unwrap();
    assert!(
        !text.to_ascii_lowercase().contains("ffffffff"),
        "the upload's bytes reached the log"
    );
}

#[test]
fn a8_reg_finish_without_a_live_txn_is_g_no_txn() {
    let env = Env::new();
    let store = env.open();
    let (a, b) = (dev(1), dev(2));
    let reauth = Arc::new(AllowAllReAuth::default());
    let activity = Arc::new(ScriptedActivity::default());
    let guard = MutationGuard::new(
        store.clone(),
        reauth.clone(),
        activity.clone(),
        Arc::new(FixedFacts::linux()),
    )
    .with_server_setup_source(Arc::new(RandomServerSetupSource))
    .with_paired_devices(Arc::new(AllowAllPaired));
    // no txn at all
    let err = guard
        .reg_finish(
            Actor::Cli,
            &a,
            &[9; 16],
            &upload(),
            Preset::MyMachines,
            &waived(),
            false,
        )
        .unwrap_err();
    assert_eq!(err.code(), codes::G_NO_TXN);
    assert!(
        env.log_events()
            .iter()
            .any(|r| r.event == SessionEvent::GrantMutationRefused
                && r.code == Some(codes::G_NO_TXN))
    );
    // RegStart re-auths and bootstraps the store lazily
    assert_eq!(store.status(), StoreStatus::AttendedOnly);
    let start = guard.reg_start(Actor::Cli, &a, false, false).unwrap();
    assert_eq!(store.status(), StoreStatus::Loaded);
    assert_eq!(start.server_setup.len(), 128);
    assert_eq!(reauth.calls(), vec!["reg_start".to_owned()]);
    // bound to the device
    assert_eq!(
        guard
            .reg_finish(
                Actor::Cli,
                &b,
                &start.reg_txn,
                &upload(),
                Preset::MyMachines,
                &waived(),
                false
            )
            .unwrap_err()
            .code(),
        codes::G_NO_TXN
    );
    // RegFinish re-checks activity: refused, txn consumed
    activity.set_live(true);
    assert_eq!(
        guard
            .reg_finish(
                Actor::Cli,
                &a,
                &start.reg_txn,
                &upload(),
                Preset::MyMachines,
                &waived(),
                false
            )
            .unwrap_err()
            .code(),
        codes::G_REMOTE_SESSION_ACTIVE
    );
    activity.set_live(false);
    assert_eq!(
        guard
            .reg_finish(
                Actor::Cli,
                &a,
                &start.reg_txn,
                &upload(),
                Preset::MyMachines,
                &waived(),
                false
            )
            .unwrap_err()
            .code(),
        codes::G_NO_TXN
    );
    // a fresh txn works once; the attended precondition is enforced unless waived
    let start = guard.reg_start(Actor::Cli, &a, false, false).unwrap();
    let err = guard
        .reg_finish(
            Actor::Cli,
            &a,
            &start.reg_txn,
            &upload(),
            Preset::MyMachines,
            &GrantOptions::default(),
            false,
        )
        .unwrap_err();
    assert_eq!(err.code(), codes::G_PRECONDITION);
    let start = guard.reg_start(Actor::Cli, &a, false, false).unwrap();
    let outcome = guard
        .reg_finish(
            Actor::Cli,
            &a,
            &start.reg_txn,
            &upload(),
            Preset::MyMachines,
            &waived(),
            false,
        )
        .unwrap();
    assert!(matches!(
        outcome,
        super::guard::RegFinishOutcome::Created(_)
    ));
    assert!(env.has_event(SessionEvent::GrantCreated));
    assert!(env.has_event(SessionEvent::PasswordSet));
    // set-password for the existing grant: replaces the record, refuses widening
    let start = guard.reg_start(Actor::Cli, &a, false, false).unwrap();
    let err = guard
        .reg_finish(
            Actor::Cli,
            &a,
            &start.reg_txn,
            &[0xCD; 192],
            Preset::MyMachines,
            &GrantOptions {
                block_window_s: Some(0),
                ..GrantOptions::default()
            },
            false,
        )
        .unwrap_err();
    assert_eq!(err.code(), codes::G_PRECONDITION);
    let start = guard.reg_start(Actor::Cli, &a, false, false).unwrap();
    let outcome = guard
        .reg_finish(
            Actor::Cli,
            &a,
            &start.reg_txn,
            &[0xCD; 192],
            Preset::MyMachines,
            &GrantOptions::default(),
            false,
        )
        .unwrap();
    assert!(matches!(
        outcome,
        super::guard::RegFinishOutcome::PasswordSet(_)
    ));
    match store.grant(&a).unwrap().auth {
        AuthRecord::Opaque { record } => assert_eq!(record.as_slice(), &[0xCD; 192]),
        other => panic!("{other:?}"),
    }
    // a headless box waives the precondition by itself; a helper needs it
    let c = dev(3);
    guard
        .create_grant(
            Actor::Ui,
            &c,
            Preset::HeadlessBox,
            &GrantOptions::default(),
            &upload(),
            false,
        )
        .unwrap();
    assert!(store.read(|s| s.keep_awake).unwrap());
    let h = dev(4);
    assert_eq!(
        guard
            .create_grant(
                Actor::Ui,
                &h,
                Preset::HelpingSomeone,
                &GrantOptions::default(),
                &upload(),
                false
            )
            .unwrap_err()
            .code(),
        codes::G_PRECONDITION
    );
    // a completed attended session satisfies it
    store
        .log_event(
            &SessionRecord::now(SessionEvent::SessionEnded)
                .peer(h, "Relative")
                .unattended(false),
        )
        .unwrap();
    guard
        .create_grant(
            Actor::Ui,
            &h,
            Preset::HelpingSomeone,
            &GrantOptions::default(),
            &upload(),
            false,
        )
        .unwrap();
    assert_eq!(store.grant(&h).unwrap().mode, SessionMode::ViewOnly);
}

#[test]
fn a8_master_on_issues_a_stop_code_and_emergency_stop_is_single_use() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let guard = env.guard(&store);
    let on = guard.master_on(Actor::Ui, &HOST_PK).unwrap();
    let dbg = format!("{on:?}");
    let code = on.stop_code;
    let token = stop_token(&HOST_PK, &code);
    assert!(store.stop_token_matches(&token));
    assert!(
        !store.stop_token_matches(&stop_token(&[1; 32], &code)),
        "pk-bound"
    );
    assert!(!dbg.contains(&hex::encode(*code)));
    assert!(dbg.contains("<redacted>"));
    guard
        .create_grant(
            Actor::Ui,
            &d,
            Preset::MyMachines,
            &waived(),
            &upload(),
            false,
        )
        .unwrap();
    assert!(store.enabled_at(T0));
    assert_eq!(guard.emergency_stop().unwrap(), 1);
    assert!(!store.enabled_at(T0));
    assert!(store.grant(&d).is_none());
    assert!(!store.stop_token_matches(&token), "single use");
    assert!(env.has_event(SessionEvent::EmergencyStop));
    let on = guard.master_on(Actor::Ui, &HOST_PK).unwrap();
    assert_ne!(*on.stop_code, *code, "a new card at re-enable");
    assert!(store.stop_token_matches(&stop_token(&HOST_PK, &on.stop_code)));
}

// ------------------------------------------------------------------ A14

#[test]
fn a14_debug_output_redacts_secrets_and_the_disk_never_holds_plaintext() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let guard = env.guard(&store);
    guard.master_on(Actor::Ui, &HOST_PK).unwrap();
    let start = guard.reg_start(Actor::Ui, &d, false, false).unwrap();
    let setup_hex = hex::encode(start.server_setup.as_slice());
    assert!(!format!("{start:?}").contains(&setup_hex));
    guard
        .reg_finish(
            Actor::Ui,
            &d,
            &start.reg_txn,
            &upload(),
            Preset::MyMachines,
            &waived(),
            false,
        )
        .unwrap();
    let upload_hex = hex::encode(upload());
    let dbg_store = store.read(|s| format!("{s:?}")).unwrap();
    assert!(!dbg_store.contains(&setup_hex));
    assert!(!dbg_store.contains(&upload_hex));
    assert!(!dbg_store.contains("171, 171"));
    let dbg_grant = format!("{:?}", store.grant(&d).unwrap());
    // The record's bytes (0xAB = 171), in list or hex form; not a bare "171", which the
    // grant's random id, printed in hex, holds in about 1 run in 300.
    assert!(!dbg_grant.contains("171, 171"));
    assert!(!dbg_grant.contains(&upload_hex));
    assert!(dbg_grant.contains("<192 bytes>"));
    assert!(!format!("{store:?}").contains(&setup_hex));
    assert!(!format!("{guard:?}").contains(&setup_hex));
    // the store file is ciphertext: neither the setup nor the record appears in clear
    let file = env.file_bytes();
    let setup = start.server_setup.as_slice();
    assert!(!file.windows(setup.len()).any(|w| w == setup));
    assert!(!file.windows(192).any(|w| w == upload()));
    let log = std::fs::read_to_string(env.paths.sessions_log()).unwrap();
    assert!(!log.contains(&setup_hex));
    assert!(!log.contains(&upload_hex));
    // the master key entry never appears in the log or the store file
    let entry = env.secrets.inner.get(MASTER_KEY_ENTRY).unwrap().unwrap();
    assert!(!file.windows(32).any(|w| w == &entry[..32]));
    assert!(!log.contains(&hex::encode(&entry[..32])));
    let mk = MasterKey::parse(&entry).unwrap();
    assert!(!format!("{mk:?}").contains(&hex::encode(&entry[..32])));
    // IPC traces: the registration messages never print the txn or the OPAQUE bytes
    let txn_hex = hex::encode(*start.reg_txn);
    let req = super::ipc::IpcRequest {
        id: 1,
        op: super::ipc::IpcOp::RegFinish {
            device: d,
            reg_txn: *start.reg_txn,
            upload: upload(),
            preset: 0,
            options: waived(),
            generated: false,
        },
    };
    let dbg_req = format!("{req:?}");
    assert!(!dbg_req.contains(&txn_hex) && !dbg_req.contains(&upload_hex));
    assert!(!dbg_req.contains("171"), "{dbg_req}");
    assert!(dbg_req.contains("reg_txn: <redacted>") && dbg_req.contains("<192 bytes>"));
    let payload = super::ipc::RegStartPayload {
        reg_response: [0x44; 64],
        reg_txn: *start.reg_txn,
    };
    let dbg_payload = format!("{payload:?}");
    assert!(!dbg_payload.contains(&txn_hex) && !dbg_payload.contains("68"));
    assert!(dbg_payload.contains("<redacted>"));
}

// ------------------------------------------------------------------ A15

fn admin_env() -> (Env, GrantStore, MutationGuard, DeviceId, DeviceId, DeviceId) {
    let env = Env::new();
    let store = env.open();
    let (admin, target, helper) = (dev(1), dev(2), dev(3));
    let guard = enable(&env, &store, admin, Preset::MyMachines);
    guard
        .create_grant(
            Actor::Ui,
            &target,
            Preset::MyMachines,
            &waived(),
            &upload(),
            false,
        )
        .unwrap();
    guard
        .create_grant(
            Actor::Ui,
            &helper,
            Preset::HelpingSomeone,
            &waived(),
            &upload(),
            false,
        )
        .unwrap();
    // helpers are active 12 h after creation
    env.advance(13 * H);
    (env, store, guard, admin, target, helper)
}

/// Run one in-scope admin command whose only failing write is the per-event log
/// line that follows its committed mutation (ENOSPC right after the store write, a
/// log that just became unwritable).
fn admin_with_a_failing_log_line(
    op_for: impl Fn(DeviceId) -> AdminOp,
) -> (super::guard::AdminOutcome, Env, GrantStore, DeviceId) {
    let (env, store, guard, admin, target, _) = admin_env();
    store.fail_next_write(WriteClass::Runtime);
    let out = guard
        .admin(&admin, &digest_of(&store, &admin), op_for(target))
        .expect("a committed admin command must not be reported as failed")
        .outcome;
    (out, env, store, target)
}

/// Track D S3/S10: `master_off`, `revoke_all` and `revoke` stay successes — with the
/// effect that ends live sessions — when only the log line written after the commit
/// fails. Before the fix each returned `Err`, which the host answered as
/// `ADMIN_RESULT{ok: false}` with `AdminEffect::None`, leaving live sessions running
/// against a store that had already turned access off.
#[test]
fn a15_a_failed_log_line_after_the_commit_keeps_the_command_and_its_effect() {
    let (out, env, store, _) = admin_with_a_failing_log_line(|_| AdminOp::MasterOff);
    assert!(out.ok);
    assert_eq!(out.effect, AdminEffect::MasterOff);
    assert!(
        !store.enabled_at(env.clock.wall()),
        "the store change stands"
    );

    let (out, _env, store, _) = admin_with_a_failing_log_line(|_| AdminOp::RevokeAll);
    assert!(out.ok);
    assert_eq!(out.effect, AdminEffect::RevokedAll(3));
    assert!(store.grants().is_empty());

    let (out, _env, store, target) = admin_with_a_failing_log_line(AdminOp::Revoke);
    assert!(out.ok);
    assert_eq!(out.effect, AdminEffect::Revoked(target));
    assert!(store.grant(&target).is_none());
}

/// A command that did *not* commit is still an `Err` — nothing changed, so there is
/// no effect to lose — and it leaves an `AdminRequest{ok: false}` line. (The comment
/// in `GuardAdmin` used to say the guard had logged these; it had not.)
#[test]
fn a15_an_admin_command_that_fails_to_commit_is_an_error_and_is_logged() {
    let (env, store, guard, admin, _, _) = admin_env();
    let failed_lines = |env: &Env| {
        env.log_events()
            .into_iter()
            .filter(|r| r.event == SessionEvent::AdminRequest && r.ok == Some(false))
            .count()
    };
    let before = failed_lines(&env);
    store.fail_next_write(WriteClass::Policy);
    assert!(
        guard
            .admin(&admin, &digest_of(&store, &admin), AdminOp::MasterOff)
            .is_err()
    );
    assert!(store.enabled_at(env.clock.wall()), "nothing committed");
    assert_eq!(failed_lines(&env), before + 1);
}

#[test]
fn a15_out_of_scope_admin_requests_are_refused_without_state_change() {
    let (env, store, guard, admin, target, helper) = admin_env();
    for op in [
        AdminOp::Unlock(target),
        AdminOp::RevokeAll,
        AdminOp::MasterOff,
        AdminOp::Suspend(target),
        AdminOp::Revoke(target),
    ] {
        let out = guard
            .admin(&helper, &digest_of(&store, &helper), op)
            .unwrap()
            .outcome;
        assert!(!out.ok, "{op:?}");
        assert_eq!(out.effect, AdminEffect::None);
    }
    assert!(store.grant(&target).is_some());
    assert!(store.enabled_at(env.clock.wall()));
    // a helper may end its own session and revoke itself
    assert!(
        guard
            .admin(&helper, &digest_of(&store, &helper), AdminOp::EndSession)
            .unwrap()
            .outcome
            .ok
    );
    let out = guard
        .admin(
            &helper,
            &digest_of(&store, &helper),
            AdminOp::Revoke(helper),
        )
        .unwrap()
        .outcome;
    assert_eq!(out.effect, AdminEffect::Revoked(helper));
    assert!(store.grant(&helper).is_none());
    // a suspended admin cannot act
    assert_eq!(
        guard.suspend(Actor::Ui, &admin).unwrap(),
        SuspendOutcome::Suspended
    );
    // a suspended admin cannot act: no answer, so no line (M1-67)
    assert!(matches!(
        guard.admin(&admin, &digest_of(&store, &admin), AdminOp::Unlock(target)),
        Err(AdminError::Refused(ReachRefusal::NotEligible))
    ));
    let refused = env
        .log_events()
        .into_iter()
        .filter(|r| r.event == SessionEvent::AdminRequest && r.ok == Some(false))
        .count();
    assert_eq!(refused, 5);
}

#[test]
fn a15_remote_unlock_resets_failstate_but_never_clears_a_local_block() {
    let (env, store, guard, admin, target, _) = admin_env();
    let lim = AttemptLimiter::new(store.clone());
    fail_n(&env, &lim, &target, 3);
    assert_eq!(guard.block(&target).unwrap(), SuspendOutcome::Suspended);
    assert!(matches!(
        store.grant(&target).unwrap().state,
        GrantState::Suspended {
            reason: SuspendReason::LocalBlock,
            ..
        }
    ));
    assert_eq!(gate(&lim, &target), Err(Reject::Suspended { cause: 1 }));
    let out = guard
        .admin(&admin, &digest_of(&store, &admin), AdminOp::Unlock(target))
        .unwrap()
        .outcome;
    assert!(out.ok);
    assert_eq!(out.effect, AdminEffect::Unlocked(target));
    let g = store.grant(&target).unwrap();
    assert_eq!((g.fail.consecutive, g.fail.since_unlock), (0, 0));
    assert!(
        matches!(
            g.state,
            GrantState::Suspended {
                reason: SuspendReason::LocalBlock,
                ..
            }
        ),
        "still blocked"
    );
    assert_eq!(gate(&lim, &target), Err(Reject::Suspended { cause: 1 }));
    assert!(env.has_event(SessionEvent::UnattendedBlockedByLocalUser));
    // only a local Resume clears it
    guard.resume(Actor::Ui, &target).unwrap();
    assert_eq!(gate(&lim, &target), Ok(()));
    assert!(env.has_event(SessionEvent::UnattendedResumed));
}

#[test]
fn a15_remote_unlock_clears_an_admin_suspension() {
    let (env, store, guard, admin, target, _) = admin_env();
    let lim = AttemptLimiter::new(store.clone());
    let out = guard
        .admin(&admin, &digest_of(&store, &admin), AdminOp::Suspend(target))
        .unwrap()
        .outcome;
    assert_eq!(out.effect, AdminEffect::Suspended(target));
    assert_eq!(gate(&lim, &target), Err(Reject::Suspended { cause: 2 }));
    fail_n(&env, &lim, &admin, 2);
    let out = guard
        .admin(&admin, &digest_of(&store, &admin), AdminOp::Unlock(target))
        .unwrap()
        .outcome;
    assert!(out.ok);
    assert_eq!(store.grant(&target).unwrap().state, GrantState::Active);
    assert_eq!(gate(&lim, &target), Ok(()));
    assert!(
        env.log_events()
            .iter()
            .any(|r| r.event == SessionEvent::UnattendedSuspended
                && r.reason.as_deref() == Some("admin"))
    );
}

#[test]
fn a15_remote_unlock_keeps_a_local_cli_suspension() {
    let (_env, store, guard, admin, target, _) = admin_env();
    let lim = AttemptLimiter::new(store.clone());
    assert_eq!(
        guard.suspend(Actor::Cli, &target).unwrap(),
        SuspendOutcome::Suspended
    );
    assert!(matches!(
        store.grant(&target).unwrap().state,
        GrantState::Suspended {
            reason: SuspendReason::Local { by: Actor::Cli },
            ..
        }
    ));
    let out = guard
        .admin(&admin, &digest_of(&store, &admin), AdminOp::Unlock(target))
        .unwrap()
        .outcome;
    assert!(out.ok);
    assert!(matches!(
        store.grant(&target).unwrap().state,
        GrantState::Suspended {
            reason: SuspendReason::Local { by: Actor::Cli },
            ..
        }
    ));
    assert_eq!(gate(&lim, &target), Err(Reject::Suspended { cause: 1 }));
}

#[test]
fn a15_suspend_then_unlock_against_a_local_block_changes_nothing_but_failstate() {
    let (env, store, guard, admin, target, _) = admin_env();
    let lim = AttemptLimiter::new(store.clone());
    fail_n(&env, &lim, &target, 2);
    guard.block(&target).unwrap();
    let out = guard
        .admin(&admin, &digest_of(&store, &admin), AdminOp::Suspend(target))
        .unwrap()
        .outcome;
    assert!(out.ok, "reported ok");
    assert_eq!(out.effect, AdminEffect::None, "state untouched");
    assert!(matches!(
        store.grant(&target).unwrap().state,
        GrantState::Suspended {
            reason: SuspendReason::LocalBlock,
            ..
        }
    ));
    let out = guard
        .admin(&admin, &digest_of(&store, &admin), AdminOp::Unlock(target))
        .unwrap()
        .outcome;
    assert!(out.ok);
    let g = store.grant(&target).unwrap();
    assert_eq!(g.fail.consecutive, 0);
    assert!(matches!(
        g.state,
        GrantState::Suspended {
            reason: SuspendReason::LocalBlock,
            ..
        }
    ));
    // precedence of local reasons: a local Suspend replaces Admin, is a no-op on LocalBlock / Panic
    assert_eq!(
        guard.suspend(Actor::Ui, &target).unwrap(),
        SuspendOutcome::NoOp
    );
    guard.resume(Actor::Ui, &target).unwrap();
    guard
        .admin(&admin, &digest_of(&store, &admin), AdminOp::Suspend(target))
        .unwrap();
    assert_eq!(
        guard.suspend(Actor::Ui, &target).unwrap(),
        SuspendOutcome::Suspended
    );
    assert!(matches!(
        store.grant(&target).unwrap().state,
        GrantState::Suspended {
            reason: SuspendReason::Local { by: Actor::Ui },
            ..
        }
    ));
    assert_eq!(guard.panic(&target).unwrap(), SuspendOutcome::NoOp);
    guard.resume(Actor::Ui, &target).unwrap();
    assert_eq!(guard.panic(&target).unwrap(), SuspendOutcome::Suspended);
    assert!(matches!(
        store.grant(&target).unwrap().state,
        GrantState::Suspended {
            reason: SuspendReason::Panic,
            ..
        }
    ));
    // disable is allowed from any suspended state, enable returns to Active
    guard.disable(Actor::Ui, &target).unwrap();
    assert_eq!(gate(&lim, &target), Err(Reject::NotGranted));
    guard.enable(Actor::Ui, &target).unwrap();
    assert_eq!(gate(&lim, &target), Ok(()));
    // revoke_all / master_off from the admin grant
    let out = guard
        .admin(&admin, &digest_of(&store, &admin), AdminOp::MasterOff)
        .unwrap()
        .outcome;
    assert_eq!(out.effect, AdminEffect::MasterOff);
    assert_eq!(gate(&lim, &target), Err(Reject::NotGranted));
    assert!(
        matches!(
            guard.admin(&admin, &digest_of(&store, &admin), AdminOp::RevokeAll),
            Err(AdminError::Refused(ReachRefusal::NotEligible))
        ),
        "master off: the requester is refused pre-PAKE, and the guard requires an active grant"
    );
}

// ------------------------------------------------------------------ gate order and post-F2

#[test]
fn gate_order_matches_the_table() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let guard = enable(&env, &store, d, Preset::HelpingSomeone);
    let lim = AttemptLimiter::new(store.clone());
    // cooling-off first
    assert_eq!(
        gate(&lim, &d),
        Err(Reject::NotYetActive {
            next_open_in_s: 12 * 3600
        })
    );
    // suite before active_from
    assert_eq!(lim.gate(&d, 2, &[1]), Err(Reject::UnsupportedSuite));
    assert_eq!(lim.gate(&d, 1, &[2]), Err(Reject::UnsupportedSuite));
    env.advance(12 * H);
    assert_eq!(gate(&lim, &d), Ok(()));
    // paused / master off / unknown device ⇒ NOT_GRANTED before anything else
    guard.pause(Actor::Ui, env.clock.wall() + 100).unwrap();
    assert_eq!(gate(&lim, &d), Err(Reject::NotGranted));
    env.advance(100);
    assert_eq!(gate(&lim, &d), Ok(()));
    assert_eq!(gate(&lim, &dev(9)), Err(Reject::NotGranted));
    guard.master_off(Actor::Ui).unwrap();
    assert_eq!(gate(&lim, &d), Err(Reject::NotGranted));
    guard.master_on(Actor::Ui, &HOST_PK).unwrap();
    // suspended before locks
    fail_n(&env, &lim, &d, 2);
    lim.charge(&d).unwrap();
    lim.settle(&d, Settle::Fail(FailKind::BadKe3)).unwrap();
    guard.suspend(Actor::Ui, &d).unwrap();
    assert_eq!(gate(&lim, &d), Err(Reject::Suspended { cause: 1 }));
    guard.resume(Actor::Ui, &d).unwrap();
    assert_eq!(gate(&lim, &d), Err(Reject::LockedOut { retry_after_s: 10 }));
}

#[test]
fn post_f2_helpers_compute_schedule_cooldown_and_ends_at() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let guard = enable(&env, &store, d, Preset::HelpingSomeone);
    let utc = FixedOffset::utc();
    let lim = AttemptLimiter::new(store.clone());
    // the master switch and a pause are re-read post-F2 (a deny-direction change that
    // landed during the PAKE window is answered NOT_GRANTED, not only by the session kill)
    guard.pause(Actor::Ui, env.clock.wall() + 100).unwrap();
    assert_eq!(
        lim.post_f2(&d, &utc, HostTransport::default()),
        Err(PostF2Reject::NotGranted)
    );
    env.advance(100);
    assert!(lim.post_f2(&d, &utc, HostTransport::default()).is_ok());
    guard.master_off(Actor::Ui).unwrap();
    assert_eq!(
        lim.post_f2(&d, &utc, HostTransport::default()),
        Err(PostF2Reject::NotGranted)
    );
    guard.master_on(Actor::Ui, &HOST_PK).unwrap();
    env.advance(13 * H - 100); // Saturday 2026-08-29 13:00Z
    let ok = lim.post_f2(&d, &utc, HostTransport::default()).unwrap();
    assert_eq!(
        ok.ends_at,
        Some(env.clock.wall() + 4 * 3600),
        "max_session bounds ends_at"
    );
    // a Sunday-only schedule (bit 6) closes Saturday
    guard
        .set_options(
            Actor::Ui,
            &d,
            &GrantOptions {
                schedule: Some(vec![Window {
                    days: 1 << 6,
                    start_min: 9 * 60,
                    end_min: 17 * 60,
                    tz: "UTC".into(),
                }]),
                ..GrantOptions::default()
            },
        )
        .unwrap();
    assert_eq!(
        lim.post_f2(&d, &utc, HostTransport::default()),
        Err(PostF2Reject::OutsideSchedule {
            next_open_in_s: Some(20 * 3600)
        })
    );
    env.advance(20 * H + 60);
    let ok = lim.post_f2(&d, &utc, HostTransport::default()).unwrap();
    // max_session (4 h) ends before the window (17:00)
    assert_eq!(ok.ends_at, Some(env.clock.wall() + 4 * 3600));
    // without a session cap the window end bounds it
    guard
        .set_options(
            Actor::Ui,
            &d,
            &GrantOptions {
                max_session_secs: Some(0),
                ..GrantOptions::default()
            },
        )
        .unwrap();
    let ok = lim.post_f2(&d, &utc, HostTransport::default()).unwrap();
    assert_eq!(ok.ends_at, Some(env.clock.wall() - 60 + 8 * 3600));
    // reconnect cooldown after a full-length session (pure helper on a grant snapshot)
    lim.charge(&d).unwrap();
    lim.settle(&d, Settle::Ok).unwrap();
    store
        .record_session_end(&d, TransportKind::Direct, 4 * 3600)
        .unwrap();
    let now = env.clock.wall();
    let mut g = store.grant(&d).unwrap();
    assert_eq!(
        g.last_used.map(|l| (l.at, l.duration_secs, l.transport)),
        Some((now, 4 * 3600, TransportKind::Direct))
    );
    g.max_session_secs = Some(4 * 3600);
    let cooldown = super::limiter::reconnect_cooldown(&g, now + 4 * 3600 + 100);
    assert_eq!(cooldown, Some(500));
    assert_eq!(
        super::limiter::reconnect_cooldown(&g, now + 4 * 3600 + 600),
        None
    );
    let mut short = g.clone();
    short.last_used = Some(LastUsed {
        at: now,
        transport: TransportKind::Lan,
        duration_secs: 100,
    });
    assert_eq!(
        super::limiter::reconnect_cooldown(&short, now + 200),
        None,
        "only after a full-length session"
    );
    assert_eq!(g.transport_policy(false, false), Ok(TransportPolicy::Any));
    assert_eq!(
        g.transport_policy(true, false),
        Ok(TransportPolicy::TorOnly)
    );
    assert_eq!(
        g.transport_policy(false, true),
        Ok(TransportPolicy::LanOnly)
    );
    assert_eq!(g.transport_policy(true, true), Err(TransportConflict));
}

/// B12: the reconnect cooldown of §B.8.6.4 on the real sequence of calls — charge,
/// settle(Ok), the session's start and end on the grant, then the next charge,
/// settle(Ok) and the limiter's own `post_f2`. `settle(Ok)` used to rewrite
/// `last_used` with a zero duration before `post_f2` read it, so the cooldown could
/// never refuse; a short session still leaves no cooldown.
#[test]
fn b12_a_full_length_session_is_followed_by_the_reconnect_cooldown() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let _guard = enable(&env, &store, d, Preset::HelpingSomeone);
    let utc = FixedOffset::utc();
    let lim = AttemptLimiter::new(store.clone());
    let g = store.grant(&d).unwrap();
    assert_eq!(
        (g.max_session_secs, g.reconnect_cooldown_s),
        (Some(4 * 3600), 600)
    );
    env.advance(13 * H); // past the 12 h cooling-off
    let connect = || {
        lim.charge(&d).unwrap();
        lim.settle(&d, Settle::Ok).unwrap();
        lim.post_f2(&d, &utc, HostTransport::default())
    };

    // A session that runs the full four hours.
    assert!(connect().is_ok());
    let started = env.clock.wall();
    store
        .record_session_start(&d, TransportKind::TorRelay)
        .unwrap();
    env.advance(4 * H);
    store
        .record_session_end(&d, TransportKind::TorRelay, 4 * 3600)
        .unwrap();
    let last = store.grant(&d).unwrap().last_used.unwrap();
    assert_eq!((last.at, last.duration_secs), (started, 4 * 3600));

    // At once, and halfway through: refused, with the time left.
    assert_eq!(
        connect(),
        Err(PostF2Reject::Cooldown { retry_after_s: 600 })
    );
    env.advance(300);
    assert_eq!(
        connect(),
        Err(PostF2Reject::Cooldown { retry_after_s: 300 })
    );
    assert_eq!(
        store.grant(&d).unwrap().last_used,
        Some(last),
        "a success refused by the cooldown leaves the session it was refused for"
    );
    assert_eq!(fail_of(&store, &d).consecutive, 0, "the password was right");

    // Once it has run out, the next session goes through and is the one recorded.
    env.advance(300);
    assert!(connect().is_ok());
    let resumed = env.clock.wall();
    assert_eq!(
        store.grant(&d).unwrap().last_used.map(|l| l.at),
        Some(resumed)
    );
    store
        .record_session_start(&d, TransportKind::TorRelay)
        .unwrap();
    env.advance(H);
    store
        .record_session_end(&d, TransportKind::TorRelay, 3600)
        .unwrap();
    assert!(connect().is_ok(), "a one-hour session leaves no cooldown");
}

#[test]
fn status_report_and_wipe_all() {
    let env = Env::new();
    let store = env.open();
    let empty = store.status_report(ReadinessSnapshot::unknown());
    assert!(!empty.enabled && empty.grants.is_empty());
    assert_eq!(
        empty.keystore_kind, 0,
        "FlakySecrets reports an OS keychain"
    );
    let d = dev(1);
    let guard = enable(&env, &store, d, Preset::HelpingSomeone);
    let rep = store.status_report(ReadinessSnapshot::unknown());
    assert!(rep.enabled);
    assert_eq!(rep.grants.len(), 1);
    assert_eq!(rep.grants[0].state, "not_yet_active");
    assert_eq!(rep.grants[0].preset, 2);
    assert_eq!(rep.grants[0].mode, 1);
    env.advance(13 * H);
    let lim = AttemptLimiter::new(store.clone());
    fail_n(&env, &lim, &d, 2);
    lim.charge(&d).unwrap();
    lim.settle(&d, Settle::Fail(FailKind::BadKe3)).unwrap();
    let rep = store.status_report(ReadinessSnapshot::unknown());
    assert_eq!(rep.grants[0].state, "locked:10");
    assert_eq!(rep.grants[0].failures_since_unlock, 3);
    guard.suspend(Actor::Cli, &d).unwrap();
    let rep = store.status_report(ReadinessSnapshot::unknown());
    assert_eq!(rep.grants[0].state, "suspended:local");
    guard.disable(Actor::Ui, &d).unwrap();
    assert_eq!(
        store.status_report(ReadinessSnapshot::unknown()).grants[0].state,
        "disabled:ui"
    );
    let bytes = super::ipc::encode_payload(&rep).unwrap();
    assert_eq!(
        super::ipc::decode_payload::<super::ipc::StatusReport>(&bytes).unwrap(),
        rep
    );
    // Rotate ID (through the guard, deny-direction) wipes everything and returns to
    // attended-only; the untagged HostIdRotated line closes the key epoch
    let deny = deny_guard(&store);
    assert_eq!(deny.rotate_id(Actor::Cli).unwrap(), 1);
    assert_eq!(store.status(), StoreStatus::AttendedOnly);
    assert!(!env.paths.unattended_store().exists());
    assert!(env.secrets.inner.get(MASTER_KEY_ENTRY).unwrap().is_none());
    assert!(!store.log().has_log_key());
    let lines = store.log().read_lines().unwrap();
    let last = crate::session_log::parse_line_chain(lines.last().unwrap()).unwrap();
    assert!(last.tag.is_none(), "written after the wipe: untagged");
    assert!(lines.last().unwrap().contains("host_id_rotated"));
    assert_eq!(
        store
            .status_report(ReadinessSnapshot::unknown())
            .grants
            .len(),
        0
    );
    assert_eq!(deny.rotate_id(Actor::Cli).unwrap(), 0, "idempotent");
    drop((lim, guard, deny, store));
    let store = env.open();
    assert_eq!(store.status(), StoreStatus::AttendedOnly);
    assert!(store.grant(&d).is_none());
}

// ------------------------------------------------------------------ CBOR round-trips

fn arb_actor() -> impl Strategy<Value = Actor> {
    prop_oneof![
        Just(Actor::Ui),
        Just(Actor::Cli),
        Just(Actor::Import),
        Just(Actor::Restore)
    ]
}

fn arb_state() -> impl Strategy<Value = GrantState> {
    prop_oneof![
        Just(GrantState::Active),
        (
            prop_oneof![
                Just(SuspendReason::LocalBlock),
                Just(SuspendReason::Panic),
                Just(SuspendReason::Admin),
                arb_actor().prop_map(|by| SuspendReason::Local { by })
            ],
            any::<u64>()
        )
            .prop_map(|(reason, since)| GrantState::Suspended { reason, since }),
        (any::<u64>(), arb_actor()).prop_map(|(since, by)| GrantState::Disabled { since, by }),
    ]
}

fn arb_auth() -> impl Strategy<Value = AuthRecord> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..200).prop_map(|v| AuthRecord::Opaque {
            record: Zeroizing::new(v)
        }),
        (
            any::<[u8; 16]>(),
            proptest::collection::vec(any::<u8>(), 0..40)
        )
            .prop_map(|(salt, w)| AuthRecord::Spake2 {
                salt,
                wrapped_w: Zeroizing::new(w)
            }),
        Just(AuthRecord::Pruned),
    ]
}

fn arb_fail() -> impl Strategy<Value = FailState> {
    (
        any::<u32>(),
        any::<u32>(),
        any::<bool>(),
        proptest::option::of(any::<u64>()),
        any::<u32>(),
        any::<u64>(),
        any::<bool>(),
        any::<u64>(),
        any::<u64>(),
    )
        .prop_map(
            |(
                consecutive,
                since_unlock,
                pending,
                last_fail_at,
                lock_remaining_s,
                flushed_at,
                hard_locked,
                decay_anchor,
                lifetime_decay_anchor,
            )| FailState {
                consecutive,
                since_unlock,
                pending,
                last_fail_at,
                lock_remaining_s,
                flushed_at,
                hard_locked,
                decay_anchor,
                lifetime_decay_anchor,
            },
        )
}

fn arb_grant() -> impl Strategy<Value = UnattendedGrant> {
    (
        any::<[u8; 8]>(),
        any::<[u8; 32]>(),
        "[a-zA-Z0-9 ]{1,32}",
        arb_actor(),
        any::<u64>(),
        prop_oneof![
            Just(Preset::MyMachines),
            Just(Preset::HeadlessBox),
            Just(Preset::HelpingSomeone)
        ],
        arb_auth(),
        prop_oneof![Just(SessionMode::Control), Just(SessionMode::ViewOnly)],
        proptest::option::of(proptest::collection::vec(
            (0u8..=0x7f, 0u16..1440, 0u16..=1440, "[A-Za-z/+:0-9]{1,16}").prop_map(
                |(days, s, e, tz)| Window {
                    days,
                    start_min: s,
                    end_min: e,
                    tz,
                },
            ),
            0..4,
        )),
        arb_state(),
        arb_fail(),
        proptest::option::of(
            (any::<u64>(), any::<u32>()).prop_map(|(at, duration_secs)| LastUsed {
                at,
                transport: TransportKind::TorRelay,
                duration_secs,
            }),
        ),
    )
        .prop_map(
            |(
                id,
                device,
                label,
                created_by,
                created_at,
                preset,
                auth,
                mode,
                schedule,
                state,
                fail,
                last_used,
            )| UnattendedGrant {
                id,
                device: DeviceId::from_bytes(device),
                label,
                created_by,
                created_at,
                active_from: created_at.saturating_add(7),
                preset,
                suite: auth.suite(),
                auth,
                mode,
                schedule,
                expires_at: Some(created_at.saturating_add(90)),
                auto_renew: created_at % 2 == 0,
                max_session_secs: Some(u32::try_from(created_at % 4000).unwrap_or(0)),
                reconnect_cooldown_s: 600,
                block_window_s: u8::try_from(created_at % 31).unwrap_or(0),
                ask_before_start: created_at % 3 == 0,
                require_absent: created_at % 5 == 0,
                require_tor_only: created_at % 7 == 0,
                lock_on_disconnect: created_at % 11 == 0,
                hard_lock_after: u32::try_from(created_at % 21).unwrap_or(20),
                state,
                last_used,
                fail,
                elevation: if (created_at / 2) % 2 == 0 {
                    Elevation::Admin
                } else {
                    Elevation::None
                },
                unmarked: (created_at / 4) % 2 == 0,
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn grant_cbor_roundtrip(g in arb_grant()) {
        let bytes = minicbor::to_vec(&g).unwrap();
        let back: UnattendedGrant = minicbor::decode(&bytes).unwrap();
        prop_assert_eq!(back, g);
    }

    #[test]
    fn store_cbor_and_aead_roundtrip(grants in proptest::collection::vec(arb_grant(), 0..3),
                                     setup in proptest::collection::vec(any::<u8>(), 0..130),
                                     enabled in any::<bool>(), generation in any::<u64>(),
                                     head in any::<[u8; 32]>(), key in any::<[u8; 32]>()) {
        let mut store = UnattendedStore::bootstrap(Zeroizing::new(setup), Some([1; 32]), 5);
        store.grants = grants;
        store.enabled = enabled;
        store.log_chain_head = head;
        store.stop_token = Some([9; 32]);
        store.tombstones = vec![(DeviceId::from_bytes([2; 32]), 7)];
        let bytes = minicbor::to_vec(&store).unwrap();
        let back: UnattendedStore = minicbor::decode(&bytes).unwrap();
        prop_assert_eq!(&back, &store);
        let sealed = codec::seal(&key, generation, &store).unwrap();
        let (g, opened) = codec::open(&key, &sealed).unwrap();
        prop_assert_eq!(g, generation);
        prop_assert_eq!(opened, store);
    }

    #[test]
    fn store_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let _ = minicbor::decode::<UnattendedStore>(&bytes);
        let _ = minicbor::decode::<UnattendedGrant>(&bytes);
        let _ = codec::open(&[0; 32], &bytes);
    }
}

#[test]
fn unknown_cbor_keys_in_the_store_are_skipped() {
    // a future field under key 99 inside a FailState map and a Window map
    let mut e = minicbor::Encoder::new(Vec::new());
    e.map(10).unwrap();
    e.u32(99).unwrap().str("future").unwrap();
    for (k, v) in [(0u32, 3u64), (1, 4), (4, 10), (5, 77), (7, 88), (8, 99)] {
        e.u32(k).unwrap().u64(v).unwrap();
    }
    e.u32(2).unwrap().bool(true).unwrap();
    e.u32(3).unwrap().u64(5).unwrap();
    e.u32(6).unwrap().bool(false).unwrap();
    let back: FailState = minicbor::decode(&e.into_writer()).unwrap();
    assert_eq!(
        back,
        FailState {
            consecutive: 3,
            since_unlock: 4,
            pending: true,
            last_fail_at: Some(5),
            lock_remaining_s: 10,
            flushed_at: 77,
            hard_locked: false,
            decay_anchor: 88,
            lifetime_decay_anchor: 99,
        }
    );
    let mut e = minicbor::Encoder::new(Vec::new());
    e.map(5).unwrap();
    e.u32(0).unwrap().u8(1).unwrap();
    e.u32(1).unwrap().u16(60).unwrap();
    e.u32(42)
        .unwrap()
        .array(2)
        .unwrap()
        .u8(1)
        .unwrap()
        .u8(2)
        .unwrap();
    e.u32(2).unwrap().u16(120).unwrap();
    e.u32(3).unwrap().str("UTC").unwrap();
    let back: Window = minicbor::decode(&e.into_writer()).unwrap();
    assert_eq!(
        back,
        Window {
            days: 1,
            start_min: 60,
            end_min: 120,
            tz: "UTC".into()
        }
    );
    // a missing mandatory field is an error, not a silent default
    let mut e = minicbor::Encoder::new(Vec::new());
    e.map(1).unwrap().u32(0).unwrap().u16(1).unwrap();
    assert!(minicbor::decode::<UnattendedStore>(&e.into_writer()).is_err());
}

#[test]
fn write_class_runtime_never_raises_the_anchor_even_when_owed_is_false() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let _g = enable(&env, &store, d, Preset::MyMachines);
    let anchor = env.anchor();
    for _ in 0..5 {
        store
            .mutate(WriteClass::Runtime, None, |s, now| {
                s.last_seen_unix = s.last_seen_unix.max(now);
                Ok(())
            })
            .unwrap();
    }
    assert_eq!(env.anchor(), anchor);
    assert!(store.generation() > anchor);
    let _ = env.clock.mono();
}

// ------------------------------------------------------------------ offline load (§B.8.5.1 / §B.8.6.2)

#[test]
fn u4_offline_open_decodes_but_never_settles_decays_or_rearms() {
    let env = Env::new();
    let store = env.open();
    let (a, b) = (dev(1), dev(2));
    let g = enable(&env, &store, a, Preset::MyMachines);
    g.create_grant(
        Actor::Ui,
        &b,
        Preset::MyMachines,
        &waived(),
        &upload(),
        false,
    )
    .unwrap();
    let lim = AttemptLimiter::new(store.clone());
    // b: a running 10 s lock persisted; a: a pending (abandoned) charge
    fail_n(&env, &lim, &a, 2);
    fail_n(&env, &lim, &b, 2);
    let c = lim.charge(&b).unwrap();
    assert_eq!(c.lock_secs, 10);
    lim.settle(&b, Settle::Fail(FailKind::BadKe3)).unwrap();
    let c = lim.charge(&a).unwrap();
    assert_eq!((c.consecutive, c.lock_secs), (3, 10));
    let (before_a, before_b) = (fail_of(&store, &a), fail_of(&store, &b));
    assert!(before_a.pending);
    assert_eq!(before_b.lock_remaining_s, 10);
    let file_before = env.file_bytes();
    let gen_before = store.generation();
    drop((lim, g, store));
    env.advance(30 * D);

    // the offline CLI: everything byte-identical, nothing written, no limiter
    let offline = env.open_offline();
    assert_eq!(offline.mode(), LoadMode::Offline);
    assert_eq!(offline.status(), StoreStatus::Loaded);
    assert_eq!(
        fail_of(&offline, &a),
        before_a,
        "pending, counters, anchors untouched"
    );
    assert_eq!(fail_of(&offline, &b), before_b, "lock picture untouched");
    assert_eq!(env.file_bytes(), file_before, "no load-time write");
    assert_eq!(offline.generation(), gen_before);
    assert_eq!(
        offline.lock_remaining_s(&b),
        0,
        "the persisted lock is reported read-only: 10 s armed 30 d ago has run out"
    );
    let rep = offline.status_report(ReadinessSnapshot::unknown());
    assert_eq!(rep.grants.len(), 2);
    let lim = AttemptLimiter::new(offline.clone());
    assert!(matches!(lim.charge(&a), Err(LimiterError::Offline)));
    assert!(matches!(lim.charge(&b), Err(LimiterError::Offline)));
    assert!(matches!(
        lim.settle(&a, Settle::Ok),
        Err(LimiterError::Offline)
    ));
    assert_eq!(LimiterError::Offline.reject(), Some(Reject::NotGranted));
    offline.housekeeping().unwrap();
    assert_eq!(
        env.file_bytes(),
        file_before,
        "housekeeping is the host's job"
    );
    // a deny-direction mutation offline rewrites nothing of the other grant's FailState
    let guard = env.guard(&offline);
    guard.disable(Actor::Cli, &a).unwrap();
    assert_eq!(
        fail_of(&offline, &b),
        before_b,
        "b's bytes as the host left them"
    );
    assert_eq!(
        fail_of(&offline, &a),
        before_a,
        "a policy write does not settle the pending charge"
    );
    // the only FailState write the CLI performs: a local Unlock
    guard.unlock(Actor::Cli, &b).unwrap();
    let f = fail_of(&offline, &b);
    assert_eq!(
        (
            f.consecutive,
            f.since_unlock,
            f.pending,
            f.hard_locked,
            f.lock_remaining_s
        ),
        (0, 0, false, false, 0)
    );
    assert_eq!(f.decay_anchor, env.clock.wall());
    assert_eq!(f.lifetime_decay_anchor, env.clock.wall());
    assert_eq!(fail_of(&offline, &a), before_a, "still untouched");
    drop((guard, lim, offline));

    // the host load, by contrast, settles a's pending charge as fail (anchors to now
    // first, so no decay step) — the plan's load accounting applies to the host only
    let store = env.open();
    assert_eq!(store.mode(), LoadMode::Host);
    let f = fail_of(&store, &a);
    assert_eq!((f.consecutive, f.since_unlock, f.pending), (3, 3, false));
    assert_eq!(f.last_fail_at, Some(env.clock.wall()));
    assert!(matches!(
        store.grant(&a).unwrap().state,
        GrantState::Disabled { by: Actor::Cli, .. }
    ));
}

// ------------------------------------------------------------------ charge re-check (§B.8.16)

#[test]
fn u7_charge_rechecks_the_gate_under_the_store_lock() {
    for mutation in 0..6u8 {
        let env = Env::new();
        let store = env.open();
        let d = dev(1);
        let guard = enable(&env, &store, d, Preset::MyMachines);
        let lim = AttemptLimiter::new(store.clone());
        assert_eq!(gate(&lim, &d), Ok(()), "the FSM's gate passed");
        let before = fail_of(&store, &d);
        // … then a deny-direction change lands before the charge
        let expected = match mutation {
            0 => {
                guard.suspend(Actor::Ui, &d).unwrap();
                Reject::Suspended { cause: 1 }
            }
            1 => {
                guard.disable(Actor::Ui, &d).unwrap();
                Reject::NotGranted
            }
            2 => {
                guard.pause(Actor::Ui, env.clock.wall() + 600).unwrap();
                Reject::NotGranted
            }
            3 => {
                guard.master_off(Actor::Ui).unwrap();
                Reject::NotGranted
            }
            4 => {
                env.clock.set_wall(T0 - 100);
                Reject::NotYetActive {
                    next_open_in_s: 100,
                }
            }
            _ => {
                guard.revoke(Actor::Ui, &d).unwrap();
                Reject::NotGranted
            }
        };
        let err = lim.charge(&d).unwrap_err();
        assert_eq!(err.reject(), Some(expected), "mutation {mutation}: {err}");
        if mutation < 5 {
            assert!(matches!(err, LimiterError::Refused(_)), "{err:?}");
            assert_eq!(fail_of(&store, &d), before, "nothing charged");
        } else {
            assert!(matches!(err, LimiterError::NoGrant));
        }
        assert!(
            !env.has_event(SessionEvent::UnattendedChallengeIssued),
            "no KE2 line for mutation {mutation}"
        );
    }
}

// ------------------------------------------------------------------ TOCTOU (§B.8.6.2 / §B.8.7.4)

/// A dialog during which an unattended session starts.
struct FlipLiveReAuth {
    activity: Arc<ScriptedActivity>,
    calls: parking_lot::Mutex<u32>,
}

impl ReAuth for FlipLiveReAuth {
    fn reauthenticate(&self, _op: &str) -> Result<(), ReAuthError> {
        self.activity.set_live(true);
        *self.calls.lock() += 1;
        Ok(())
    }
}

#[test]
fn a8_access_increasing_rechecks_the_remote_session_after_the_dialog() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    drop(enable(&env, &store, d, Preset::MyMachines));
    let lim = AttemptLimiter::new(store.clone());
    fail_n(&env, &lim, &d, 3);
    let activity = Arc::new(ScriptedActivity::default());
    let reauth = Arc::new(FlipLiveReAuth {
        activity: activity.clone(),
        calls: parking_lot::Mutex::new(0),
    });
    let guard = MutationGuard::new(
        store.clone(),
        reauth.clone(),
        activity.clone(),
        Arc::new(FixedFacts::linux()),
    )
    .with_server_setup_source(Arc::new(RandomServerSetupSource))
    .with_paired_devices(Arc::new(AllowAllPaired));
    let token_before = store.read(|s| s.stop_token).unwrap();
    let mut refused = 0;
    let mut check = |r: Result<(), GuardError>| {
        let err = r.unwrap_err();
        assert_eq!(err.code(), codes::G_REMOTE_SESSION_ACTIVE, "{err}");
        refused += 1;
        activity.set_live(false);
    };
    check(guard.unlock(Actor::Ui, &d));
    assert_eq!(fail_of(&store, &d).consecutive, 3, "not unlocked");
    check(guard.master_on(Actor::Ui, &HOST_PK).map(|_| ()));
    assert_eq!(store.read(|s| s.stop_token).unwrap(), token_before);
    check(
        guard
            .create_grant(
                Actor::Ui,
                &dev(2),
                Preset::HeadlessBox,
                &GrantOptions::default(),
                &upload(),
                false,
            )
            .map(|_| ()),
    );
    assert!(store.grant(&dev(2)).is_none());
    check(
        guard
            .reg_start(Actor::Ui, &dev(2), false, false)
            .map(|_| ()),
    );
    assert_eq!(
        guard
            .reg_finish(
                Actor::Ui,
                &dev(2),
                &[0; 16],
                &upload(),
                Preset::HeadlessBox,
                &GrantOptions::default(),
                false
            )
            .unwrap_err()
            .code(),
        codes::G_NO_TXN,
        "no txn was issued"
    );
    guard.disable(Actor::Ui, &d).unwrap();
    check(guard.enable(Actor::Ui, &d));
    assert!(matches!(
        store.grant(&d).unwrap().state,
        GrantState::Disabled { .. }
    ));
    check(guard.set_options(
        Actor::Ui,
        &d,
        &GrantOptions {
            block_window_s: Some(0),
            ..GrantOptions::default()
        },
    ));
    assert_eq!(store.grant(&d).unwrap().block_window_s, 3);
    check(guard.set_settings(
        Actor::Ui,
        super::guard::HostSettings {
            notify: Some(false),
            ..Default::default()
        },
    ));
    assert!(store.read(|s| s.notify).unwrap());
    check(guard.authorize(Actor::Ui, &ExternalOp::BackupExport { path: "/b".into() }));
    assert!(!env.has_event(SessionEvent::BackupExported));
    assert_eq!(
        *reauth.calls.lock(),
        refused,
        "every op ran its dialog first"
    );
    let lines: Vec<_> = env
        .log_events()
        .into_iter()
        .filter(|r| r.event == SessionEvent::GrantMutationRefused)
        .collect();
    assert_eq!(
        lines.len(),
        usize::try_from(refused).unwrap() + 1,
        "{lines:#?}"
    ); // + the G_NO_TXN line
    assert!(
        lines
            .iter()
            .filter(|r| r.code == Some(codes::G_REMOTE_SESSION_ACTIVE))
            .all(|r| r.during_remote_session == Some(true))
    );
}

// ------------------------------------------------------------------ the check inside the commit (M1-67: A25 (k), D8.4)

/// A session reserved between an operation's last unlocked check and its commit
/// (A25 (k)): free whenever the store lock is free, reserved while it is held, so only
/// a check made inside the committing store operation can see it.
struct ReservedAtTheCommit {
    store: GrantStore,
}

impl super::guard::RemoteSessionActivity for ReservedAtTheCommit {
    fn last_session_ended_at(&self) -> Option<Instant> {
        None
    }

    fn session_live(&self) -> bool {
        self.store.lock_is_held()
    }
}

/// One access-increasing operation of A25 (k), run on its own thread.
type GuardOp = Box<dyn FnOnce(&MutationGuard) -> Result<(), GuardError> + Send>;

/// A store with two grants (`dev(1)` *My machines*, `dev(2)` *Headless box*), `dev(1)`
/// disabled and `dev(2)` suspended, so that every one of the eight operations has
/// something to change.
fn commit_env() -> (Env, GrantStore) {
    let env = Env::new();
    let store = env.open();
    let guard = enable(&env, &store, dev(1), Preset::MyMachines);
    guard
        .create_grant(
            Actor::Ui,
            &dev(2),
            Preset::HeadlessBox,
            &waived(),
            &upload(),
            false,
        )
        .unwrap();
    guard.disable(Actor::Ui, &dev(1)).unwrap();
    assert_eq!(
        guard.suspend(Actor::Ui, &dev(2)).unwrap(),
        SuspendOutcome::Suspended
    );
    (env, store)
}

/// The eight access-increasing guard operations of A25 (k), each a change the store
/// would accept without the session.
fn the_eight_operations() -> Vec<(&'static str, GuardOp)> {
    let set_password: GuardOp = Box::new(|g: &MutationGuard| {
        g.set_password(
            Actor::Ui,
            &dev(2),
            &[0xCD; 192],
            &GrantOptions::default(),
            false,
        )
        .map(|_| ())
    });
    let create_grant: GuardOp = Box::new(|g: &MutationGuard| {
        g.create_grant(
            Actor::Ui,
            &dev(3),
            Preset::HeadlessBox,
            &waived(),
            &upload(),
            false,
        )
        .map(|_| ())
    });
    let reg_finish: GuardOp = Box::new(|g: &MutationGuard| {
        let start = g.reg_start(Actor::Cli, &dev(2), false, false)?;
        g.reg_finish(
            Actor::Cli,
            &dev(2),
            &start.reg_txn,
            &[0xEF; 192],
            Preset::HeadlessBox,
            &GrantOptions::default(),
            false,
        )
        .map(|_| ())
    });
    let set_options: GuardOp = Box::new(|g: &MutationGuard| {
        g.set_options(
            Actor::Ui,
            &dev(1),
            &GrantOptions {
                block_window_s: Some(1),
                ..GrantOptions::default()
            },
        )
    });
    let enable: GuardOp = Box::new(|g: &MutationGuard| g.enable(Actor::Ui, &dev(1)));
    let resume: GuardOp = Box::new(|g: &MutationGuard| g.resume(Actor::Ui, &dev(2)));
    let unlock: GuardOp = Box::new(|g: &MutationGuard| g.unlock(Actor::Ui, &dev(2)));
    let set_settings: GuardOp = Box::new(|g: &MutationGuard| {
        g.set_settings(
            Actor::Ui,
            super::guard::HostSettings {
                notify: Some(false),
                ..Default::default()
            },
        )
    });
    vec![
        ("create_grant", create_grant),
        ("set_password", set_password),
        ("reg_finish", reg_finish),
        ("set_options", set_options),
        ("enable", enable),
        ("resume", resume),
        ("unlock", unlock),
        ("set_settings", set_settings),
    ]
}

/// What a refused commit must leave as it was: the grants, the host-wide settings and
/// the keychain anchor (raised by every policy write, never by the refusal's line).
fn policy_picture(env: &Env, store: &GrantStore) -> (Vec<UnattendedGrant>, [bool; 3], u64) {
    let grants = store.read(|s| s.grants.clone()).unwrap();
    let settings = store
        .read(|s| [s.notify, s.keep_awake, s.prevent_idle_lock])
        .unwrap();
    (grants, settings, env.anchor())
}

fn refusal_lines(env: &Env) -> Vec<SessionRecord> {
    env.log_events()
        .into_iter()
        .filter(|r| r.event == SessionEvent::GrantMutationRefused)
        .collect()
}

/// Run `ops` on one thread against a guard whose activity is reserved only inside the
/// commit; a bounded wait stands for "no deadlock". Returns each operation's result.
fn run_reserved_at_the_commit(
    store: &GrantStore,
    ops: Vec<(&'static str, GuardOp)>,
) -> Vec<(&'static str, Result<(), GuardError>)> {
    let guard = MutationGuard::new(
        store.clone(),
        Arc::new(AllowAllReAuth::default()),
        Arc::new(ReservedAtTheCommit {
            store: store.clone(),
        }),
        Arc::new(FixedFacts::linux()),
    )
    .with_server_setup_source(Arc::new(RandomServerSetupSource))
    .with_paired_devices(Arc::new(AllowAllPaired));
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let results: Vec<_> = ops.into_iter().map(|(n, op)| (n, op(&guard))).collect();
        let _ = tx.send(results);
    });
    rx.recv_timeout(Duration::from_secs(60))
        .expect("the operations returned within the bound: no deadlock")
}

/// A25 (k) for the operation named `name`: refused with `G_REMOTE_SESSION_ACTIVE`,
/// nothing committed, the refusal logged once, the chain verifier passes.
fn a25_k_case(name: &str) {
    let (env, store) = commit_env();
    let op = the_eight_operations()
        .into_iter()
        .find(|(n, _)| *n == name)
        .unwrap();
    let before = policy_picture(&env, &store);
    let lines_before = refusal_lines(&env).len();
    let results = run_reserved_at_the_commit(&store, vec![op]);
    let (_, result) = results.into_iter().next().unwrap();
    let err = result.expect_err(name);
    assert_eq!(err.code(), codes::G_REMOTE_SESSION_ACTIVE, "{name}: {err}");
    assert_eq!(
        policy_picture(&env, &store),
        before,
        "{name}: nothing committed"
    );
    let lines = refusal_lines(&env);
    assert_eq!(
        lines.len(),
        lines_before + 1,
        "{name}: logged once: {lines:#?}"
    );
    assert_eq!(
        lines.last().and_then(|r| r.code),
        Some(codes::G_REMOTE_SESSION_ACTIVE),
        "{name}"
    );
    assert_eq!(
        store.verify_log().unwrap().status,
        ChainStatus::Valid,
        "{name}"
    );
}

#[test]
fn a25_k_create_grant_with_a_session_reserved_before_its_commit_is_refused() {
    a25_k_case("create_grant");
}

#[test]
fn a25_k_set_password_with_a_session_reserved_before_its_commit_is_refused() {
    a25_k_case("set_password");
}

#[test]
fn a25_k_reg_finish_with_a_session_reserved_before_its_commit_is_refused() {
    a25_k_case("reg_finish");
}

#[test]
fn a25_k_set_options_with_a_session_reserved_before_its_commit_is_refused() {
    a25_k_case("set_options");
}

#[test]
fn a25_k_enable_with_a_session_reserved_before_its_commit_is_refused() {
    a25_k_case("enable");
}

#[test]
fn a25_k_resume_with_a_session_reserved_before_its_commit_is_refused() {
    a25_k_case("resume");
}

#[test]
fn a25_k_local_unlock_with_a_session_reserved_before_its_commit_is_refused() {
    a25_k_case("unlock");
}

#[test]
fn a25_k_set_settings_with_a_session_reserved_before_its_commit_is_refused() {
    a25_k_case("set_settings");
}

/// D8.4 for `op`, named `name`, an access-increasing operation beside the eight, on
/// `store` as `env` left it: refused with `G_REMOTE_SESSION_ACTIVE`, the host-wide state
/// and the anchor as they were, the refusal logged once, no deadlock, the chain verifier
/// passes.
fn refused_at_its_commit(env: &Env, store: &GrantStore, name: &'static str, op: GuardOp) {
    let state = || {
        store
            .read(|s| (s.enabled, s.paused_until, s.stop_token))
            .unwrap()
    };
    let before = (state(), env.anchor());
    let lines_before = refusal_lines(env).len();
    let results = run_reserved_at_the_commit(store, vec![(name, op)]);
    let (_, result) = results.into_iter().next().unwrap();
    let err = result.expect_err(name);
    assert_eq!(err.code(), codes::G_REMOTE_SESSION_ACTIVE, "{name}: {err}");
    assert_eq!((state(), env.anchor()), before, "{name}: nothing committed");
    let lines = refusal_lines(env);
    assert_eq!(
        lines.len(),
        lines_before + 1,
        "{name}: logged once: {lines:#?}"
    );
    assert_eq!(
        lines.last().and_then(|r| r.code),
        Some(codes::G_REMOTE_SESSION_ACTIVE),
        "{name}"
    );
    assert_eq!(
        store.verify_log().unwrap().status,
        ChainStatus::Valid,
        "{name}"
    );
}

#[test]
fn d8_4_master_on_with_a_session_reserved_before_its_commit_is_refused() {
    // D8.4, row 7's "every" (§B.8.6.2: master on is access-increasing): turning
    // unattended access on checks for a session under the lock that commits it.
    let (env, store) = commit_env();
    env.guard(&store).master_off(Actor::Ui).unwrap();
    let op: GuardOp = Box::new(|g: &MutationGuard| g.master_on(Actor::Ui, &[7; 32]).map(|_| ()));
    refused_at_its_commit(&env, &store, "master_on", op);
    assert!(!store.read(|s| s.enabled).unwrap());
    // the session gone, the same change commits
    env.guard(&store).master_on(Actor::Ui, &[7; 32]).unwrap();
    assert!(store.read(|s| s.enabled).unwrap());
}

#[test]
fn d8_4_a_shortened_pause_with_a_session_reserved_before_its_commit_is_refused() {
    // D8.4, row 7's "every" (§B.8.6.2: ending a pause early is master on's half):
    // shortening a running pause checks for a session under the lock that commits it;
    // lengthening it stays deny-direction.
    let (env, store) = commit_env();
    env.guard(&store).pause(Actor::Ui, T0 + 3600).unwrap();
    let op: GuardOp = Box::new(|g: &MutationGuard| g.pause(Actor::Ui, T0 + 60));
    refused_at_its_commit(&env, &store, "pause", op);
    assert_eq!(store.read(|s| s.paused_until).unwrap(), Some(T0 + 3600));
    let longer: GuardOp = Box::new(|g: &MutationGuard| g.pause(Actor::Ui, T0 + 7200));
    let results = run_reserved_at_the_commit(&store, vec![("pause", longer)]);
    assert!(results[0].1.is_ok(), "{:?}", results[0].1);
    assert_eq!(store.read(|s| s.paused_until).unwrap(), Some(T0 + 7200));
    // the session gone, the shortening commits
    env.guard(&store).pause(Actor::Ui, T0 + 60).unwrap();
    assert_eq!(store.read(|s| s.paused_until).unwrap(), Some(T0 + 60));
}

#[test]
fn d8_4_refused_once_without_a_deadlock() {
    // D8.4 (first half): every access-increasing operation tried while a session is
    // reserved is refused and logged once, without a deadlock, and the §B.8.13 chain
    // verifier passes afterwards. All eight on one thread, one after the other, under
    // one bounded wait: a refusal logged under the store lock would hang the thread.
    let (env, store) = commit_env();
    let before = policy_picture(&env, &store);
    let lines_before = refusal_lines(&env).len();
    let results = run_reserved_at_the_commit(&store, the_eight_operations());
    assert_eq!(results.len(), 8);
    for (name, result) in results {
        assert_eq!(
            result.expect_err(name).code(),
            codes::G_REMOTE_SESSION_ACTIVE,
            "{name}"
        );
    }
    assert_eq!(policy_picture(&env, &store), before, "nothing committed");
    let lines = refusal_lines(&env);
    assert_eq!(lines.len(), lines_before + 8, "one line each: {lines:#?}");
    assert!(
        lines[lines_before..]
            .iter()
            .all(|r| r.code == Some(codes::G_REMOTE_SESSION_ACTIVE))
    );
    assert_eq!(store.verify_log().unwrap().status, ChainStatus::Valid);
    assert!(!store.lock_is_held(), "the store lock is free afterwards");
    // the session gone, the same change commits
    env.guard(&store).unlock(Actor::Ui, &dev(2)).unwrap();
}

// ------------------------------------------------------------------ pairing precondition (§B.8 rule 2, §B.8.6.1, §B.8.9)

#[test]
fn a8_grant_requires_a_sas_paired_device_and_unpair_cascades() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let reauth = Arc::new(AllowAllReAuth::default());
    // the normative constructor: pairing is read from trusted-devices.toml
    let guard = MutationGuard::new(
        store.clone(),
        reauth.clone(),
        Arc::new(NoSessionActivity),
        Arc::new(FixedFacts::linux()),
    )
    .with_server_setup_source(Arc::new(RandomServerSetupSource));
    guard.master_on(Actor::Ui, &HOST_PK).unwrap();
    assert_eq!(reauth.calls().len(), 1);
    // unpaired ⇒ refused before any dialog, whatever the preset / waiver says
    let err = guard
        .create_grant(
            Actor::Ui,
            &d,
            Preset::HeadlessBox,
            &waived(),
            &upload(),
            false,
        )
        .unwrap_err();
    assert_eq!(err.code(), codes::G_PRECONDITION);
    assert!(err.to_string().contains("not paired"), "{err}");
    assert_eq!(
        guard
            .reg_start(Actor::Ui, &d, false, false)
            .unwrap_err()
            .code(),
        codes::G_PRECONDITION
    );
    assert_eq!(reauth.calls().len(), 1, "no dialog for an unpaired device");
    assert!(store.grant(&d).is_none());
    assert!(env.log_events().iter().any(|r| {
        r.event == SessionEvent::GrantMutationRefused
            && r.code == Some(codes::G_PRECONDITION)
            && r.detail
                .as_deref()
                .is_some_and(|s| s.contains("not paired"))
    }));
    // pair it (as the pairing track does) ⇒ the grant carries the pinned label
    let trusted_path = env.paths.trusted_devices_file();
    let mut trusted = TrustedDevices::load(&trusted_path).unwrap();
    trusted.pin(d, "Ana's Laptop", T0);
    trusted.save(&trusted_path).unwrap();
    let pinned = trusted.get(&d).unwrap().label.clone();
    let id = guard
        .create_grant(
            Actor::Ui,
            &d,
            Preset::HeadlessBox,
            &GrantOptions::default(),
            &upload(),
            false,
        )
        .unwrap();
    let g = store.grant(&d).unwrap();
    assert_eq!(g.id, id);
    assert_eq!(
        g.label, pinned,
        "the pinned pairing label, never the HELLO name"
    );
    // an explicit label option overrides it (sanitized)
    guard
        .set_options(
            Actor::Ui,
            &d,
            &GrantOptions {
                label: Some(" Media\u{202e} box ".into()),
                ..GrantOptions::default()
            },
        )
        .unwrap();
    assert_eq!(store.grant(&d).unwrap().label, "Media box");
    // a device unpaired without the cascade: set-password is refused, the gate stays as is
    trusted.remove(&d);
    trusted.save(&trusted_path).unwrap();
    assert_eq!(
        guard
            .set_password(Actor::Ui, &d, &[0xCD; 192], &GrantOptions::default(), false)
            .unwrap_err()
            .code(),
        codes::G_PRECONDITION
    );
    // Remove device = unpair + revoke: the cascade revokes with a tombstone
    assert!(guard.unpair(Actor::Ui, &d).unwrap());
    assert!(store.grant(&d).is_none());
    assert_eq!(
        store
            .read(|s| s.tombstones.iter().filter(|t| t.0 == d).count())
            .unwrap(),
        1
    );
    assert!(env.log_events().iter().any(|r| {
        r.event == SessionEvent::GrantRevoked && r.detail.as_deref() == Some("unpair")
    }));
    assert!(!guard.unpair(Actor::Ui, &d).unwrap(), "idempotent");
    // re-pairing the same key later has no grant
    trusted.pin(d, "Ana's Laptop", T0 + 10);
    trusted.save(&trusted_path).unwrap();
    assert!(store.grant(&d).is_none());
    let lim = AttemptLimiter::new(store.clone());
    assert_eq!(gate(&lim, &d), Err(Reject::NotGranted));
    // unpair on an attended-only host is a harmless no-op
    let env2 = Env::new();
    let store2 = env2.open();
    assert!(!env2.guard(&store2).unpair(Actor::Ui, &d).unwrap());
}

// ------------------------------------------------------------------ recovery (§B.8.12)

#[test]
fn u4_failed_closed_store_is_recovered_by_reset_store_behind_reauth() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let snapshot = env.file_bytes();
    g.disable(Actor::Ui, &d).unwrap();
    drop((g, store));
    std::fs::write(env.paths.unattended_store(), &snapshot).unwrap();
    let store = env.open();
    assert!(matches!(
        store.status(),
        StoreStatus::FailedClosed(StoreLoadError::OlderThanAnchor { .. })
    ));
    // the reset needs re-auth …
    let deny = MutationGuard::new(
        store.clone(),
        Arc::new(DenyAllReAuth),
        Arc::new(NoSessionActivity),
        Arc::new(FixedFacts::linux()),
    );
    assert_eq!(
        deny.reset_store(Actor::Ui).unwrap_err().code(),
        codes::G_REAUTH_FAILED
    );
    assert!(matches!(store.status(), StoreStatus::FailedClosed(_)));
    // … and no remote session
    let activity = Arc::new(ScriptedActivity::default());
    activity.set_live(true);
    let guard = MutationGuard::new(
        store.clone(),
        Arc::new(AllowAllReAuth::default()),
        activity.clone(),
        Arc::new(FixedFacts::linux()),
    )
    .with_server_setup_source(Arc::new(RandomServerSetupSource))
    .with_paired_devices(Arc::new(AllowAllPaired));
    assert_eq!(
        guard.reset_store(Actor::Ui).unwrap_err().code(),
        codes::G_REMOTE_SESSION_ACTIVE
    );
    activity.set_live(false);
    guard.reset_store(Actor::Ui).unwrap();
    assert_eq!(store.status(), StoreStatus::AttendedOnly);
    assert!(!env.paths.unattended_store().exists());
    assert!(env.secrets.inner.get(MASTER_KEY_ENTRY).unwrap().is_none());
    assert!(env.log_events().iter().any(|r| {
        r.event == SessionEvent::UnattendedDisabled
            && r.detail
                .as_deref()
                .is_some_and(|s| s.contains("store reset"))
    }));
    // re-enable bootstraps a fresh store; grants are recreated locally
    let on = guard.master_on(Actor::Ui, &HOST_PK).unwrap();
    assert_eq!(on.stop_code.len(), 16);
    assert_eq!(store.status(), StoreStatus::Loaded);
    assert!(store.grant(&d).is_none());
    // a loaded store cannot be reset
    assert_eq!(
        guard.reset_store(Actor::Ui).unwrap_err().code(),
        codes::G_PRECONDITION
    );
    assert_eq!(store.status(), StoreStatus::Loaded);
}

// ------------------------------------------------------------------ U5: runtime rollback above the last write

#[test]
fn u5_runtime_step_back_above_the_last_write_fails_closed() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let _g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    let last_seen = store.last_seen().unwrap();
    assert_eq!(last_seen, T0);
    // hours of idle without a write: the readings raise the in-memory mark only
    env.advance(6 * H);
    assert_eq!(gate(&lim, &d), Ok(()));
    assert_eq!(store.last_seen().unwrap(), last_seen, "no write happened");
    // an NTP step back by 30 min: above last_seen on disk, below the last reading
    env.clock.set_wall(T0 + 6 * H - 1800);
    assert_eq!(
        gate(&lim, &d),
        Err(Reject::NotYetActive {
            next_open_in_s: 1800
        })
    );
    assert_eq!(
        lim.post_f2(&d, &FixedOffset::utc(), HostTransport::default()),
        Err(PostF2Reject::NotYetActive {
            next_open_in_s: 1800
        })
    );
    assert!(matches!(
        lim.charge(&d),
        Err(LimiterError::Refused(Reject::NotYetActive {
            next_open_in_s: 1800
        }))
    ));
    assert!(env.has_event(SessionEvent::ClockAnomaly));
    assert!(
        store.last_seen().unwrap() >= T0 + 6 * H,
        "the anomaly line's write persisted the high-water mark"
    );
    // once the clock passes the mark the grant opens again
    env.clock.set_wall(T0 + 6 * H);
    assert_eq!(gate(&lim, &d), Ok(()));
    assert!(
        lim.post_f2(&d, &FixedOffset::utc(), HostTransport::default())
            .is_ok()
    );
}

// ------------------------------------------------------------------ machine-id adoption (§B.8.12)

#[test]
fn u4_missing_machine_id_is_adopted_and_a_later_mismatch_disables() {
    let mut env = Env::new();
    env.machine_id = None;
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    assert_eq!(store.read(|s| s.machine_id_hash).unwrap(), None);
    unmark_all(&store);
    drop((g, store));
    env.machine_id = Some(b"machine-A".to_vec());
    let store = env.open();
    assert_eq!(
        store.grant(&d).unwrap().state,
        GrantState::Active,
        "nothing to compare against: no disable"
    );
    assert!(
        store.grant(&d).unwrap().marked(),
        "the adoption marks (M1-67, D9)"
    );
    assert_eq!(
        store.read(|s| s.machine_id_hash).unwrap(),
        Some(codec::machine_id_hash(b"machine-A")),
        "adopted"
    );
    drop(store);
    // persisted by the load-time write: a fresh load on the same machine still passes …
    let store = env.open();
    assert_eq!(store.grant(&d).unwrap().state, GrantState::Active);
    drop(store);
    // … and a move to another machine is now detected
    env.machine_id = Some(b"machine-B".to_vec());
    let store = env.open();
    assert!(matches!(
        store.grant(&d).unwrap().state,
        GrantState::Disabled {
            by: Actor::Restore,
            ..
        }
    ));
}

// ------------------------------------------------------------------ expiry during downtime (§B.8.13)

#[test]
fn u4_expiry_during_downtime_is_logged_once_by_the_next_housekeeping() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::HelpingSomeone); // 7 d expiry
    store.housekeeping().unwrap();
    assert!(!env.has_event(SessionEvent::GrantExpired));
    drop((g, store));
    env.advance(8 * D); // the host is off while the grant expires
    let expired = |env: &Env| {
        env.log_events()
            .iter()
            .filter(|r| r.event == SessionEvent::GrantExpired)
            .count()
    };
    let store = env.open();
    assert_eq!(expired(&env), 0);
    store.housekeeping().unwrap();
    assert_eq!(expired(&env), 1);
    store.housekeeping().unwrap();
    assert_eq!(expired(&env), 1, "logged once");
    drop(store);
    let store = env.open();
    store.housekeeping().unwrap();
    assert_eq!(expired(&env), 1, "not again after a restart");
}

// ------------------------------------------------------------------ A4: lifetime budget with successes in between

#[test]
fn a4_lifetime_budget_hard_locks_despite_successes_in_between() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let _g = enable(&env, &store, d, Preset::MyMachines); // hard_lock_after = 20
    let lim = AttemptLimiter::new(store.clone());
    let mut max_consecutive = 0;
    while fail_of(&store, &d).since_unlock < LIFETIME_BUDGET - 2 {
        // ≤ 18 failures plus the success's own charge never reach the consecutive
        // threshold of 20 …
        for _ in 0..18 {
            if fail_of(&store, &d).since_unlock >= LIFETIME_BUDGET - 2 {
                break;
            }
            fail_once(&env, &lim, &d);
            max_consecutive = max_consecutive.max(fail_of(&store, &d).consecutive);
        }
        // … and a success resets the consecutive counter (reset-on-success farming)
        lim.charge(&d).unwrap();
        lim.settle(&d, Settle::Ok).unwrap();
        let f = fail_of(&store, &d);
        assert_eq!(f.consecutive, 0);
        assert!(!f.hard_locked);
    }
    assert!(max_consecutive < 20);
    assert!(!env.has_event(SessionEvent::UnattendedHardLock));
    fail_once(&env, &lim, &d);
    assert_eq!(fail_of(&store, &d).since_unlock, LIFETIME_BUDGET - 1);
    // the 60th settled failure since the unlock hard-locks whatever the consecutive count
    let c = lim.charge(&d).unwrap();
    assert_eq!(c.since_unlock, LIFETIME_BUDGET);
    assert!(c.hard_lock_armed);
    assert!(c.consecutive < 20);
    lim.settle(&d, Settle::Fail(FailKind::BadKe3)).unwrap();
    assert!(fail_of(&store, &d).hard_locked);
    assert!(env.log_events().iter().any(|r| {
        r.event == SessionEvent::UnattendedHardLock && r.reason.as_deref() == Some("lifetime")
    }));
    assert_eq!(gate(&lim, &d), Err(Reject::HardLocked));
    assert!(
        matches!(
            lim.charge(&d),
            Err(LimiterError::Locked(Reject::HardLocked))
        ),
        "no KE2 afterwards"
    );
    // only a local unlock (or admin unlock) clears it
    env.guard(&store).unlock(Actor::Ui, &d).unwrap();
    assert_eq!(gate(&lim, &d), Ok(()));
}

// ------------------------------------------------------------------ U1: credit / twin invariant (§B.8.5.1)

#[derive(Debug, Clone, Copy)]
enum ClockStep {
    Both(u64),
    WallOnly(u64),
    Back(u64),
    Attempt(bool),
}

fn arb_step() -> impl Strategy<Value = ClockStep> {
    prop_oneof![
        (1u64..3 * D).prop_map(ClockStep::Both),
        (1u64..3 * D).prop_map(ClockStep::WallOnly),
        (1u64..2 * H).prop_map(ClockStep::Back),
        any::<bool>().prop_map(ClockStep::Attempt),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// `credit + twin.elapsed() ≤ wall time since the persisted anchor`, with equality
    /// whenever the wall and the monotonic clock advanced together since that anchor
    /// was written (§B.8.5.1); a rollback or a clamped `:= now` write only defers decay.
    #[test]
    fn u1_credit_plus_twin_elapsed_never_exceeds_wall_since_the_anchor(
        steps in proptest::collection::vec(arb_step(), 1..24),
    ) {
        let env = Env::new();
        let store = env.open();
        let d = dev(1);
        let _g = enable(&env, &store, d, Preset::MyMachines);
        let lim = AttemptLimiter::new(store.clone());
        // per anchor: (a backward step happened, a wall-only step happened) since written
        let (mut decay_flags, mut lifetime_flags) = ((false, false), (false, false));
        for step in steps {
            match step {
                ClockStep::Both(s) => env.advance(s),
                ClockStep::WallOnly(s) => {
                    env.clock.advance_wall(s);
                    decay_flags.1 = true;
                    lifetime_flags.1 = true;
                }
                ClockStep::Back(s) => {
                    env.clock.set_wall(env.clock.wall().saturating_sub(s));
                    decay_flags.0 = true;
                    lifetime_flags.0 = true;
                }
                ClockStep::Attempt(ok) => {
                    if lim.charge(&d).is_ok() {
                        let now = env.clock.wall();
                        let f = fail_of(&store, &d);
                        // charge: decay_anchor := max(stored, now); a clamped write keeps the deficit
                        if f.decay_anchor <= now {
                            decay_flags = (false, false);
                        }
                        lim.settle(&d, if ok { Settle::Ok } else { Settle::Fail(FailKind::BadKe3) }).unwrap();
                        if !ok {
                            let f = fail_of(&store, &d);
                            if f.decay_anchor <= now {
                                decay_flags = (false, false);
                            }
                            if f.lifetime_decay_anchor <= now {
                                lifetime_flags = (false, false);
                            }
                        }
                    }
                }
            }
            let f = fail_of(&store, &d);
            prop_assert!(!f.hard_locked || f.since_unlock > 0 || f.consecutive > 0);
            let st = store.state();
            let Some(rt) = st.runtime.get(&d).copied() else { continue };
            drop(st);
            let (wall, mono) = (env.clock.wall(), env.clock.mono());
            for (anchor, credit, twin, flags) in [
                (f.decay_anchor, rt.decay_credit, rt.decay_twin, decay_flags),
                (f.lifetime_decay_anchor, rt.lifetime_credit, rt.lifetime_twin, lifetime_flags),
            ] {
                let elapsed = credit + mono.saturating_sub(twin).as_secs();
                let since_anchor = wall.saturating_sub(anchor);
                if !flags.0 {
                    prop_assert!(
                        elapsed <= since_anchor,
                        "elapsed {} > since anchor {} after {:?}",
                        elapsed,
                        since_anchor,
                        step
                    );
                    if !flags.1 {
                        prop_assert_eq!(
                            elapsed,
                            since_anchor,
                            "equality without wall-only steps after {:?}",
                            step
                        );
                    }
                }
            }
        }
        // decay never clears a hard lock and counters never go negative: trivially by type;
        // the persisted anchors never decreased across the run
        let f = fail_of(&store, &d);
        prop_assert!(f.decay_anchor >= T0 && f.lifetime_decay_anchor >= T0);
    }
}

// ------------------------------------------------------------------ enable / disable semantics, admin lines

#[test]
fn enable_only_leaves_disabled_and_disable_is_idempotent() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let guard = enable(&env, &store, d, Preset::MyMachines);
    let g0 = store.generation();
    guard.enable(Actor::Ui, &d).unwrap();
    assert_eq!(store.generation(), g0, "enable on Active: no write");
    guard.suspend(Actor::Ui, &d).unwrap();
    let err = guard.enable(Actor::Ui, &d).unwrap_err();
    assert_eq!(err.code(), codes::G_PRECONDITION);
    assert!(err.to_string().contains("resume"), "{err}");
    assert!(matches!(
        store.grant(&d).unwrap().state,
        GrantState::Suspended { .. }
    ));
    guard.resume(Actor::Ui, &d).unwrap();
    guard.disable(Actor::Ui, &d).unwrap();
    let g1 = store.generation();
    let disabled = |env: &Env| {
        env.log_events()
            .iter()
            .filter(|r| r.event == SessionEvent::GrantDisabled)
            .count()
    };
    let n = disabled(&env);
    guard.disable(Actor::Ui, &d).unwrap();
    assert_eq!(store.generation(), g1, "disable on Disabled: no write");
    assert_eq!(disabled(&env), n, "and no line");
    guard.enable(Actor::Ui, &d).unwrap();
    assert_eq!(store.grant(&d).unwrap().state, GrantState::Active);
    assert!(env.has_event(SessionEvent::GrantEnabled));
    assert_eq!(
        guard.enable(Actor::Ui, &dev(9)).unwrap_err().code(),
        codes::G_PRECONDITION
    );
}

#[test]
fn a15_remote_master_off_and_revoke_write_the_per_event_lines() {
    let (env, store, guard, admin, target, _) = admin_env();
    guard
        .admin(&admin, &digest_of(&store, &admin), AdminOp::Revoke(target))
        .unwrap();
    assert!(env.log_events().iter().any(|r| {
        r.event == SessionEvent::GrantRevoked
            && r.peer_device == Some(target)
            && r.reason.as_deref() == Some("admin")
    }));
    let out = guard
        .admin(&admin, &digest_of(&store, &admin), AdminOp::MasterOff)
        .unwrap()
        .outcome;
    assert_eq!(out.effect, AdminEffect::MasterOff);
    assert!(env.log_events().iter().any(|r| {
        r.event == SessionEvent::UnattendedDisabled && r.reason.as_deref() == Some("admin")
    }));
    guard.master_on(Actor::Ui, &HOST_PK).unwrap();
    let out = guard
        .admin(&admin, &digest_of(&store, &admin), AdminOp::RevokeAll)
        .unwrap()
        .outcome;
    assert_eq!(out.effect, AdminEffect::RevokedAll(2));
    assert!(env.log_events().iter().any(|r| {
        r.event == SessionEvent::GrantRevoked
            && r.reason.as_deref() == Some("admin")
            && r.detail
                .as_deref()
                .is_some_and(|s| s.contains("revoke all (2)"))
    }));
    assert!(store.grants().is_empty());
}

// ------------------------------------------------------------------ TRANSPORT_UNAVAILABLE (§B.8.4.6, §B.8.11)

#[test]
fn post_f2_tor_only_grant_on_a_lan_only_host_is_transport_unavailable() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let guard = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    let utc = FixedOffset::utc();
    let ok = lim.post_f2(&d, &utc, HostTransport::default()).unwrap();
    assert_eq!(ok.transport, TransportPolicy::Any);
    let lan = HostTransport {
        paranoid: false,
        lan_only: true,
    };
    assert_eq!(
        lim.post_f2(&d, &utc, lan).unwrap().transport,
        TransportPolicy::LanOnly
    );
    let paranoid = HostTransport {
        paranoid: true,
        lan_only: false,
    };
    assert_eq!(
        lim.post_f2(&d, &utc, paranoid).unwrap().transport,
        TransportPolicy::TorOnly
    );
    // turning require_tor_only on narrows (no re-auth) …
    guard
        .set_options(
            Actor::Ui,
            &d,
            &GrantOptions {
                require_tor_only: Some(true),
                ..GrantOptions::default()
            },
        )
        .unwrap();
    assert_eq!(
        lim.post_f2(&d, &utc, HostTransport::default())
            .unwrap()
            .transport,
        TransportPolicy::TorOnly
    );
    // … and on a LAN-only host the conflict is the 0x0027 reject, never a downgrade
    assert_eq!(
        lim.post_f2(&d, &utc, lan),
        Err(PostF2Reject::TransportUnavailable)
    );
    assert_eq!(PostF2Reject::TransportUnavailable.code(), 0x0027);
    let g = store.grant(&d).unwrap();
    assert_eq!(g.transport_policy(false, true), Err(TransportConflict));
    assert_eq!(
        g.transport_policy(true, true),
        Err(TransportConflict),
        "paranoid + LAN-only is the same contradiction"
    );
    // the conflict is answered before the reconnect cooldown (code order)
    let mut cooled = g.clone();
    cooled.max_session_secs = Some(100);
    cooled.reconnect_cooldown_s = 600;
    cooled.last_used = Some(LastUsed {
        at: env.clock.wall(),
        transport: TransportKind::Lan,
        duration_secs: 100,
    });
    assert_eq!(
        post_f2(&cooled, env.clock.wall() + 150, 0, &utc, lan),
        Err(PostF2Reject::TransportUnavailable)
    );
    assert!(matches!(
        post_f2(
            &cooled,
            env.clock.wall() + 150,
            0,
            &utc,
            HostTransport::default()
        ),
        Err(PostF2Reject::Cooldown { .. })
    ));
}

// ------------------------------------------------------------------ store keys 24 and 25 (M1-67, D9)

/// A grant built the same way every time.
fn fixed_grant() -> UnattendedGrant {
    UnattendedGrant::from_preset(
        [7; 8],
        dev(1),
        "Laptop",
        Actor::Ui,
        Preset::MyMachines,
        1,
        AuthRecord::Opaque {
            record: Zeroizing::new(vec![0xAB; 192]),
        },
        T0,
    )
    .unwrap()
}

/// The top-level keys of a CBOR map, in order.
fn map_keys(bytes: &[u8]) -> Vec<u32> {
    let mut d = minicbor::Decoder::new(bytes);
    let n = d.map().unwrap().unwrap();
    (0..n)
        .map(|_| {
            let k = d.u32().unwrap();
            d.skip().unwrap();
            k
        })
        .collect()
}

/// `bytes`, a definite CBOR map, with `count` entries that `extra` writes appended.
fn map_plus(
    bytes: &[u8],
    count: u64,
    extra: impl FnOnce(&mut minicbor::Encoder<Vec<u8>>),
) -> Vec<u8> {
    let mut d = minicbor::Decoder::new(bytes);
    let n = d.map().unwrap().unwrap();
    let body = &bytes[d.position()..];
    let mut e = minicbor::Encoder::new(Vec::new());
    e.map(n + count).unwrap();
    e.writer_mut().extend_from_slice(body);
    extra(&mut e);
    e.into_writer()
}

/// The fixed grant as a build before decision M1-67 encoded it (captured from that
/// build): a grant at none and marked must keep exactly these bytes.
const FIXED_GRANT_BEFORE_M1_67: &str = "b500480707070707070707015820010101010101010101010101010101010101010101010101010101010101010102664c6170746f700300041a6a922100051a6a92210006000701088200a10058c0abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab09000b1a6b08c8000cf50e000f0310f411f412f413f41414158200a017a80000010002f40400051a6a92210006f4071a6a922100081a6a922100";

#[test]
fn store_keys_24_and_25_decode_and_an_older_rewrite_drops_them() {
    let plain = minicbor::to_vec(fixed_grant()).unwrap();
    assert_eq!(
        hex::encode(&plain),
        FIXED_GRANT_BEFORE_M1_67,
        "a grant at none and marked writes neither key 24 nor key 25"
    );
    // keys 24 (the level, 1 = administrator) and 25 (unmarked), and a key no build knows
    let added = map_plus(&plain, 3, |e| {
        e.u32(24).unwrap().u8(1).unwrap();
        e.u32(25).unwrap().bool(true).unwrap();
        e.u32(99).unwrap().str("future").unwrap();
    });
    let back: UnattendedGrant = minicbor::decode(&added).unwrap();
    assert_eq!(back.elevation, Elevation::Admin);
    assert!(back.holds_level() && !back.marked());
    let rewritten = minicbor::to_vec(&back).unwrap();
    let mut expected = map_keys(&plain);
    expected.extend([24, 25]);
    assert_eq!(
        map_keys(&rewritten),
        expected,
        "keys 24 and 25 survive a rewrite by this build, the unknown key does not; the grant \
         without them: {}",
        hex::encode(&plain)
    );
    // An older build decodes the same bytes skipping both keys and rewrites the store
    // with what it knows (`store.rs` re-encodes the whole store): the plain bytes, which
    // read as level none and marked. The safe direction.
    let older: UnattendedGrant = minicbor::decode(&plain).unwrap();
    assert_eq!(older.elevation, Elevation::None);
    assert!(older.marked() && !older.holds_level());
    // Key 25 written as false reads as marked; a level code this build does not know
    // reads as none.
    let falsy = map_plus(&plain, 1, |e| {
        e.u32(25).unwrap().bool(false).unwrap();
    });
    assert!(
        minicbor::decode::<UnattendedGrant>(&falsy)
            .unwrap()
            .marked()
    );
    let unknown_level = map_plus(&plain, 1, |e| {
        e.u32(24).unwrap().u8(7).unwrap();
    });
    let read = minicbor::decode::<UnattendedGrant>(&unknown_level).unwrap();
    assert_eq!(read.elevation, Elevation::None);
    // Unmarked at none writes key 25 alone; marked at the level writes key 24 alone.
    let mut g = fixed_grant();
    g.unmarked = true;
    let mut keys = map_keys(&plain);
    keys.push(25);
    assert_eq!(map_keys(&minicbor::to_vec(&g).unwrap()), keys);
    let mut g = fixed_grant();
    g.elevation = Elevation::Admin;
    let mut keys = map_keys(&plain);
    keys.push(24);
    assert_eq!(map_keys(&minicbor::to_vec(&g).unwrap()), keys);
}

#[test]
fn a25_g_backup_grant_without_key_25_is_marked() {
    // A25 (g): backup import lands at M8 (D9); what can be shown now is the decode side:
    // a grant written without key 25, as a backup taken before the mark holds it, arrives
    // marked, at the level it holds.
    let mut g = fixed_grant();
    g.elevation = Elevation::Admin;
    let bytes = minicbor::to_vec(&g).unwrap();
    assert!(!map_keys(&bytes).contains(&25));
    let back: UnattendedGrant = minicbor::decode(&bytes).unwrap();
    assert!(back.marked());
    assert!(back.holds_level());
}

/// Clear every grant's mark, as only a registration sent as generated may (no path of
/// this build does yet).
fn unmark_all(store: &GrantStore) {
    store
        .mutate(WriteClass::Policy, None, |s, _| {
            for g in &mut s.grants {
                g.unmarked = true;
            }
            Ok(())
        })
        .unwrap();
}

fn all_marked(store: &GrantStore) -> bool {
    store.grants().iter().all(UnattendedGrant::marked)
}

#[test]
fn a25_o_a_store_that_adopts_a_machine_id_marks_every_grant() {
    // D9: a load that adopts a machine id, and the machine-id write of a restore, clear
    // `unmarked` on every grant, disabled ones included.
    let mut env = Env::new();
    env.machine_id = None;
    let store = env.open();
    let guard = enable(&env, &store, dev(1), Preset::MyMachines);
    guard
        .create_grant(
            Actor::Ui,
            &dev(2),
            Preset::HeadlessBox,
            &waived(),
            &upload(),
            false,
        )
        .unwrap();
    guard.disable(Actor::Ui, &dev(2)).unwrap();
    unmark_all(&store);
    assert!(store.grants().iter().all(|g| !g.marked()));
    drop((guard, store));
    // the first load with a machine id adopts it, and marks
    env.machine_id = Some(b"machine-A".to_vec());
    let store = env.open();
    assert_eq!(
        store.read(|s| s.machine_id_hash).unwrap(),
        Some(codec::machine_id_hash(b"machine-A"))
    );
    assert!(all_marked(&store), "adopted: every grant marked");
    drop(store);
    // persisted by the load-time write
    let store = env.open();
    assert!(all_marked(&store), "still marked at the next load");
    // the same machine again: no adoption, no restore, the marks as stored
    unmark_all(&store);
    drop(store);
    let store = env.open();
    assert!(store.grants().iter().all(|g| !g.marked()));
    drop(store);
    // another machine: a restore, every grant marked, the disabled one included
    env.machine_id = Some(b"machine-B".to_vec());
    let store = env.open();
    assert!(all_marked(&store), "restored: every grant marked");
    assert!(
        store
            .grants()
            .iter()
            .all(|g| matches!(g.state, GrantState::Disabled { .. }))
    );
    drop(store);
    // a host that cannot read its machine id detects nothing: the marks as stored (R12)
    let store = env.open();
    unmark_all(&store);
    drop(store);
    env.machine_id = None;
    let store = env.open();
    assert!(store.grants().iter().all(|g| !g.marked()));
}

// ------------------------------------------------------------------ the read after the reservation (M1-67: B, D2, D11)

/// Windows facts of an administrator account (UAC on, no trigger), with `change` applied.
fn windows(change: impl FnOnce(&mut crate::levels::WindowsFacts)) -> AccountFacts {
    let mut facts = crate::levels::WindowsFacts {
        installed: true,
        administrator: true,
        ..crate::levels::WindowsFacts::default()
    };
    change(&mut facts);
    AccountFacts::Windows(facts)
}

/// A store with P (`dev(1)`, *My machines*, control) and Q (`dev(2)`, *Headless box*).
fn reach_env() -> (Env, GrantStore, MutationGuard) {
    let env = Env::new();
    let store = env.open();
    let guard = enable(&env, &store, dev(1), Preset::MyMachines);
    guard
        .create_grant(
            Actor::Ui,
            &dev(2),
            Preset::HeadlessBox,
            &waived(),
            &upload(),
            false,
        )
        .unwrap();
    (env, store, guard)
}

/// Change a grant as only the guard's raise rules and a generated registration will (no
/// path of this build sets the level or clears the mark yet).
fn set_grant(store: &GrantStore, device: &DeviceId, change: impl FnOnce(&mut UnattendedGrant)) {
    store
        .mutate(WriteClass::Policy, None, |s, _| {
            change(s.grant_mut(device).ok_or(StoreError::NoGrant)?);
            Ok(())
        })
        .unwrap();
}

/// The digest the gate's receipt keeps for `device`'s grant as stored now.
fn digest_of(store: &GrantStore, device: &DeviceId) -> [u8; 32] {
    reach::auth_digest(&store.grant(device).unwrap().auth)
}

/// The read for P on `account` and `helper`, with the digest of P's record as stored.
fn read_p(
    store: &GrantStore,
    account: AccountFacts,
    helper: HelperPresence,
) -> Result<ReachRead, ReachRefusal> {
    reach::read_after_reservation(store, &dev(1), &digest_of(store, &dev(1)), account, helper)
}

#[test]
fn host_value_matrix() {
    // B: `grant_reach` from clause (i) (the grant holds the level), clause (ii) (control,
    // and some grant holds the level, the helper task counts, or control is administrator
    // access here) and the mark (iii): 2 for (i) without (iii), else 1 for (ii) or (i)
    // with (iii), else 0; Linux 0. The clamp's grant level is the grant's own, none while
    // marked. The read takes nothing of the request (want_mode, want_elevation) and
    // nothing of the helper's start, so neither can lower the value.
    let (_env, store, _guard) = reach_env();
    let accounts = [
        ("Linux", AccountFacts::Linux, false),
        ("UAC on", windows(|_| {}), false),
        ("UAC off", windows(|f| f.enable_lua = Some(0)), true),
        (
            "CPBA 0, standalone",
            windows(|f| {
                f.consent_prompt_behavior_admin = Some(0);
                f.installed = false;
            }),
            true,
        ),
        ("unreadable", AccountFacts::Unreadable, true),
    ];
    let helpers = [
        HelperPresence::Absent,
        HelperPresence::Registered,
        HelperPresence::Unreadable,
    ];
    let mut cases = 0;
    for (name, account, control_is_admin) in accounts {
        for helper in helpers {
            for mode in [SessionMode::Control, SessionMode::ViewOnly] {
                for holds in [false, true] {
                    for marked in [false, true] {
                        for other_holds in [false, true] {
                            let level = |h: bool| {
                                if h { Elevation::Admin } else { Elevation::None }
                            };
                            set_grant(&store, &dev(1), |g| {
                                g.mode = mode;
                                g.elevation = level(holds);
                                g.unmarked = !marked;
                            });
                            set_grant(&store, &dev(2), |g| g.elevation = level(other_holds));
                            let linux = account == AccountFacts::Linux;
                            let i = !linux && holds;
                            let ii = !linux
                                && mode == SessionMode::Control
                                && (holds
                                    || other_holds
                                    || helper != HelperPresence::Absent
                                    || control_is_admin);
                            let expected = if i && !marked {
                                2
                            } else if ii || i {
                                1
                            } else {
                                0
                            };
                            let case = format!(
                                "{name} {helper:?} {mode:?} holds {holds} marked {marked} \
                                 other {other_holds}"
                            );
                            let read = read_p(&store, account, helper).expect(&case);
                            assert_eq!(read.grant_reach, expected, "{case}");
                            assert_eq!(read.clause_ii, ii, "{case}");
                            assert_eq!(read.grant_level, level(i && !marked), "{case}");
                            // an answer of 0 is signed only with the password marked
                            let now_marked = store.grant(&dev(1)).unwrap().marked();
                            assert_eq!(now_marked, marked || expected == 0, "{case}");
                            assert_eq!(read.marked, now_marked, "{case}");
                            cases += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(cases, 240);
}

#[test]
fn a21_values_follow_the_three_clauses() {
    // A21: 1 in (a)-(h) for a plain control grant (marked, as every password of this
    // build), 2 for an unmarked view-only grant at the level, 0 for a view-only grant at
    // none, Linux always 0.
    let none = HelperPresence::Absent;
    let read =
        |store: &GrantStore, account, helper| read_p(store, account, helper).unwrap().grant_reach;
    // (a) another grant holds the level: Active, then Disabled, Suspended, expired
    let (env, store, guard) = reach_env();
    set_grant(&store, &dev(2), |g| g.elevation = Elevation::Admin);
    assert_eq!(read(&store, windows(|_| {}), none), 1, "(a) active");
    guard.disable(Actor::Ui, &dev(2)).unwrap();
    assert_eq!(read(&store, windows(|_| {}), none), 1, "(a) disabled");
    set_grant(&store, &dev(2), |g| {
        g.state = GrantState::Suspended {
            reason: SuspendReason::Admin,
            since: T0,
        };
    });
    assert_eq!(read(&store, windows(|_| {}), none), 1, "(a) suspended");
    set_grant(&store, &dev(2), |g| {
        g.state = GrantState::Active;
        g.expires_at = Some(T0 - 1);
    });
    assert_eq!(read(&store, windows(|_| {}), none), 1, "(a) expired");
    // a view-only grant at none in (a): 0; at the level, unmarked: 2
    set_grant(&store, &dev(1), |g| g.mode = SessionMode::ViewOnly);
    assert_eq!(read(&store, windows(|_| {}), none), 0, "view only at none");
    set_grant(&store, &dev(1), |g| {
        g.elevation = Elevation::Admin;
        g.unmarked = true;
    });
    assert_eq!(
        read(&store, windows(|_| {}), none),
        2,
        "view only at the level"
    );
    drop((guard, store, env));
    // (b) to (h), and Linux, on a plain control grant
    let (_env, store, guard) = reach_env();
    for (case, account, helper) in [
        (
            "(b) helper task registered",
            windows(|_| {}),
            HelperPresence::Registered,
        ),
        (
            "(b) its query failing",
            windows(|_| {}),
            HelperPresence::Unreadable,
        ),
        (
            "(c) UAC off, installed",
            windows(|f| f.enable_lua = Some(0)),
            none,
        ),
        (
            "(d) UAC off, standalone",
            windows(|f| {
                f.enable_lua = Some(0);
                f.installed = false;
            }),
            none,
        ),
        (
            "(e) CPBA 0, installed",
            windows(|f| f.consent_prompt_behavior_admin = Some(0)),
            none,
        ),
        (
            "(f) CPBA 0, standalone",
            windows(|f| {
                f.consent_prompt_behavior_admin = Some(0);
                f.installed = false;
            }),
            none,
        ),
        (
            "(g) CPBA set to 0 after start",
            windows(|f| f.consent_prompt_behavior_admin = Some(0)),
            none,
        ),
        ("(h) unreadable", AccountFacts::Unreadable, none),
    ] {
        assert_eq!(read(&store, account, helper), 1, "{case}");
    }
    // (b) after the last admin grant was deleted, the task still registered
    set_grant(&store, &dev(2), |g| g.elevation = Elevation::Admin);
    guard.revoke(Actor::Ui, &dev(2)).unwrap();
    assert_eq!(
        read(&store, windows(|_| {}), HelperPresence::Registered),
        1,
        "(b) after the last admin grant"
    );
    assert_eq!(read(&store, windows(|_| {}), none), 0, "nothing reaches");
    for helper in [HelperPresence::Registered, HelperPresence::Unreadable] {
        assert_eq!(read(&store, AccountFacts::Linux, helper), 0, "Linux");
    }
}

#[test]
fn a25_a_and_b_a_marked_password_is_view_only_where_control_reaches_the_level() {
    // A25 (a)(b): P answered 0 (marked), then another grant raised to the level or the
    // helper task registered: P's sessions are View only and answered 1; a password that
    // is not marked keeps control with reach 1.
    let (_env, store, _guard) = reach_env();
    let account = windows(|_| {});
    set_grant(&store, &dev(1), |g| g.unmarked = true);
    let first = read_p(&store, account, HelperPresence::Absent).unwrap();
    assert_eq!(first.grant_reach, 0);
    assert!(store.grant(&dev(1)).unwrap().marked(), "answered 0: marked");
    let served = |read: ReachRead| {
        crate::levels::served_mode(
            crate::levels::Level::CONTROL,
            read.marked,
            read.clause_ii,
            account,
        )
    };
    for (case, helper, other) in [
        (
            "(a) another grant raised",
            HelperPresence::Absent,
            Elevation::Admin,
        ),
        (
            "(b) the helper task registered",
            HelperPresence::Registered,
            Elevation::None,
        ),
    ] {
        set_grant(&store, &dev(2), |g| g.elevation = other);
        let read = read_p(&store, account, helper).unwrap();
        assert_eq!(read.grant_reach, 1, "{case}");
        assert_eq!(served(read), SessionMode::ViewOnly, "{case}");
        // a new generated password clears the mark: control again, still answered 1
        set_grant(&store, &dev(1), |g| g.unmarked = true);
        let read = read_p(&store, account, helper).unwrap();
        assert_eq!(read.grant_reach, 1, "{case}");
        assert_eq!(served(read), SessionMode::Control, "{case}");
        set_grant(&store, &dev(1), |g| g.unmarked = false);
    }
}

#[test]
fn the_read_gives_the_grant_mode_as_stored() {
    // B ("a grant lowered since the gate is clamped there"), D11: the read returns P's
    // mode as stored under its lock, which the session is lowered to, and judges clause
    // (ii) on it: P narrowed to View only since the gate reaches nothing through the host.
    let (_env, store, _guard) = reach_env();
    let account = windows(|f| f.enable_lua = Some(0));
    let control = read_p(&store, account, HelperPresence::Absent).unwrap();
    assert_eq!(control.grant_mode, SessionMode::Control);
    assert!(
        control.clause_ii,
        "control is administrator access on these facts"
    );
    assert_eq!(control.grant_reach, 1);
    set_grant(&store, &dev(1), |g| g.mode = SessionMode::ViewOnly);
    let view = read_p(&store, account, HelperPresence::Absent).unwrap();
    assert_eq!(view.grant_mode, SessionMode::ViewOnly);
    assert!(
        !view.clause_ii,
        "View only reaches nothing through the host"
    );
    assert_eq!(view.grant_reach, 0);
    assert!(view.marked && store.grant(&dev(1)).unwrap().marked());
}

#[test]
fn a25_e_a_store_rolled_back_to_before_the_mark_fails_closed() {
    // A25 (e): the mark is a policy write. A store file rolled back to before it fails
    // closed once the anchor was written, and loads while the bump is owed (R12).
    for owed in [false, true] {
        let env = Env::new();
        let store = env.open();
        let guard = enable(&env, &store, dev(1), Preset::MyMachines);
        set_grant(&store, &dev(1), |g| g.unmarked = true);
        let before_the_mark = env.file_bytes();
        *env.secrets.put_fails.lock() = owed;
        let read = read_p(&store, windows(|_| {}), HelperPresence::Absent).unwrap();
        assert_eq!(read.grant_reach, 0);
        assert!(store.grant(&dev(1)).unwrap().marked());
        assert_eq!(store.anchor_owed(), owed);
        drop((guard, store));
        *env.secrets.put_fails.lock() = false;
        std::fs::write(env.paths.unattended_store(), &before_the_mark).unwrap();
        let store = env.open();
        if owed {
            assert_eq!(store.status(), StoreStatus::Loaded, "the bump was owed");
        } else {
            assert!(
                matches!(store.status(), StoreStatus::FailedClosed(_)),
                "{:?}",
                store.status()
            );
        }
    }
}

#[test]
fn a25_f_mark_write_failure_signs_nothing() {
    // A25 (f) (D11): the mark cannot be written before an answer of 0: the request is
    // refused NOT_GRANTED, nothing is signed at 0, and the password stays unmarked.
    let (_env, store, _guard) = reach_env();
    set_grant(&store, &dev(1), |g| g.unmarked = true);
    store.fail_next_write(WriteClass::Policy);
    assert_eq!(
        read_p(&store, windows(|_| {}), HelperPresence::Absent),
        Err(ReachRefusal::MarkNotWritten)
    );
    assert!(!store.grant(&dev(1)).unwrap().marked(), "nothing marked");
    // the write working again, the same read marks and answers 0
    let read = read_p(&store, windows(|_| {}), HelperPresence::Absent).unwrap();
    assert_eq!(read.grant_reach, 0);
    assert!(store.grant(&dev(1)).unwrap().marked());
}

#[test]
fn a25_h_a_replaced_password_fails_auth_and_marks_nothing() {
    // A25 (h), D8.4 (a built set_password between the PAKE and the reservation): the read
    // finds another `auth` record than the one the stream proved: AUTH_FAILED, nothing
    // marked.
    let (_env, store, guard) = reach_env();
    set_grant(&store, &dev(1), |g| g.unmarked = true);
    let proven = digest_of(&store, &dev(1));
    // a generated Change password: the new password is unmarked (A25 (h))
    guard
        .set_password(
            Actor::Ui,
            &dev(1),
            &[0xCD; 192],
            &GrantOptions::default(),
            true,
        )
        .unwrap();
    assert_eq!(
        reach::read_after_reservation(
            &store,
            &dev(1),
            &proven,
            windows(|_| {}),
            HelperPresence::Absent
        ),
        Err(ReachRefusal::AuthReplaced)
    );
    assert!(!store.grant(&dev(1)).unwrap().marked(), "nothing marked");
}

#[test]
fn a25_i_a_store_of_an_older_build_reads_marked_at_none() {
    // A25 (i): a store an M-FEAT-4 build wrote has neither key: every grant reads as
    // marked and at none, so P is View only wherever clause (ii) holds.
    let (_env, store, _guard) = reach_env();
    assert!(all_marked(&store));
    assert!(store.grants().iter().all(|g| !g.holds_level()));
    let read = read_p(&store, windows(|_| {}), HelperPresence::Registered).unwrap();
    assert_eq!((read.grant_reach, read.grant_level), (1, Elevation::None));
    assert!(read.marked && read.clause_ii);
}

#[test]
fn a25_m_a_grant_no_longer_eligible_is_refused_and_nothing_marked() {
    // A25 (m) (B step 1): suspended, expired, hard-locked, Pruned, unattended access off
    // or paused since the gate: NOT_GRANTED, nothing marked. A grant gone: the same.
    type Change = Box<dyn Fn(&GrantStore, &MutationGuard)>;
    let cases: Vec<(&str, Change)> = vec![
        (
            "suspended",
            Box::new(|_, g| {
                g.suspend(Actor::Ui, &dev(1)).unwrap();
            }),
        ),
        (
            "expired",
            Box::new(|s, _| set_grant(s, &dev(1), |g| g.expires_at = Some(T0 - 1))),
        ),
        (
            "hard-locked",
            Box::new(|s, _| set_grant(s, &dev(1), |g| g.fail.hard_locked = true)),
        ),
        (
            "Pruned",
            Box::new(|s, _| set_grant(s, &dev(1), |g| g.auth = AuthRecord::Pruned)),
        ),
        ("off", Box::new(|_, g| g.master_off(Actor::Ui).unwrap())),
        (
            "paused",
            Box::new(|_, g| g.pause(Actor::Ui, T0 + 12 * H).unwrap()),
        ),
        (
            "gone",
            Box::new(|_, g| g.revoke(Actor::Ui, &dev(1)).unwrap()),
        ),
    ];
    for (case, change) in cases {
        let (_env, store, guard) = reach_env();
        set_grant(&store, &dev(1), |g| g.unmarked = true);
        let proven = digest_of(&store, &dev(1));
        change(&store, &guard);
        assert_eq!(
            reach::read_after_reservation(
                &store,
                &dev(1),
                &proven,
                windows(|_| {}),
                HelperPresence::Absent
            ),
            Err(ReachRefusal::NotEligible),
            "{case}"
        );
        if let Some(p) = store.grant(&dev(1)) {
            assert!(!p.marked(), "{case}: nothing marked");
        }
    }
}

#[test]
fn d8_2_a_marked_password_never_reaches_the_level() {
    // D8.2 (D11): a grant that holds the level gets it only while its password is not
    // marked; marked, the clamp's grant level is none and the answer 1.
    let (_env, store, _guard) = reach_env();
    set_grant(&store, &dev(1), |g| g.elevation = Elevation::Admin);
    let read = read_p(&store, windows(|_| {}), HelperPresence::Absent).unwrap();
    assert_eq!((read.grant_reach, read.grant_level), (1, Elevation::None));
    set_grant(&store, &dev(1), |g| g.unmarked = true);
    let read = read_p(&store, windows(|_| {}), HelperPresence::Absent).unwrap();
    assert_eq!((read.grant_reach, read.grant_level), (2, Elevation::Admin));
    // Linux: no level, whatever is stored
    let read = read_p(&store, AccountFacts::Linux, HelperPresence::Absent).unwrap();
    assert_eq!((read.grant_reach, read.grant_level), (0, Elevation::None));
}

#[test]
fn the_read_after_the_reservation_marks_without_a_deadlock() {
    // The mark's policy write runs under the store lock and writes no log line there:
    // the read returns within a bounded wait, the store lock is free after it, and the
    // §B.8.13 chain verifier passes.
    let (_env, store, _guard) = reach_env();
    set_grant(&store, &dev(1), |g| g.unmarked = true);
    let digest = digest_of(&store, &dev(1));
    let (tx, rx) = std::sync::mpsc::channel();
    let in_thread = store.clone();
    std::thread::spawn(move || {
        let _ = tx.send(reach::read_after_reservation(
            &in_thread,
            &dev(1),
            &digest,
            windows(|_| {}),
            HelperPresence::Absent,
        ));
    });
    let read = rx
        .recv_timeout(Duration::from_secs(60))
        .expect("returned within the bound: no deadlock")
        .unwrap();
    assert_eq!(read.grant_reach, 0);
    assert!(!store.lock_is_held());
    assert_eq!(store.verify_log().unwrap().status, ChainStatus::Valid);
}

// ------------------------------------------------------------------ the admin path under the lock (M1-67: B, D1)

/// A guard over `store` whose account facts and helper task are `account` and `helper`.
fn guard_on(store: &GrantStore, account: AccountFacts, helper: HelperPresence) -> MutationGuard {
    MutationGuard::new(
        store.clone(),
        Arc::new(AllowAllReAuth::default()),
        Arc::new(NoSessionActivity),
        Arc::new(FixedFacts::new(account, helper)),
    )
    .with_paired_devices(Arc::new(AllowAllPaired))
}

fn admin_lines(env: &Env) -> Vec<SessionRecord> {
    env.log_events()
        .into_iter()
        .filter(|r| r.event == SessionEvent::AdminRequest)
        .collect()
}

#[test]
fn a20_d_e_every_admin_answer_carries_the_requesters_reach() {
    // A20 (d)(e), host side: a command run and one refused (out of scope, and an unknown
    // command) carry the requester's `grant_reach` as its grant was loaded before the
    // command: 2 for a grant at the level not marked (whatever its mode), 0 at none on a
    // host without admin grants; each answer writes its `AdminRequest` line, the unknown
    // one with op `unknown`.
    for (at_the_level, account, reach) in
        [(true, windows(|_| {}), 2), (false, AccountFacts::Linux, 0)]
    {
        let (env, store, _guard, _admin, _target, helper) = admin_env();
        if at_the_level {
            set_grant(&store, &helper, |g| {
                g.elevation = Elevation::Admin;
                g.unmarked = true;
            });
        }
        let guard = guard_on(&store, account, HelperPresence::Absent);
        let digest = digest_of(&store, &helper);
        let lines = admin_lines(&env).len();
        let ran = guard.admin(&helper, &digest, AdminOp::EndSession).unwrap();
        assert!(ran.outcome.ok);
        assert_eq!(ran.grant_reach, reach);
        let refused = guard.admin(&helper, &digest, AdminOp::MasterOff).unwrap();
        assert!(!refused.outcome.ok);
        assert_eq!(refused.grant_reach, reach);
        assert!(store.enabled_at(env.clock.wall()), "nothing ran");
        let unknown = guard
            .admin_refused_early(&helper, &digest, "unknown admin command")
            .unwrap();
        assert_eq!((unknown.outcome.ok, unknown.grant_reach), (false, reach));
        let new_lines = admin_lines(&env);
        assert_eq!(new_lines.len(), lines + 3);
        assert_eq!(new_lines.last().unwrap().op.as_deref(), Some("unknown"));
    }
}

#[test]
fn a25_j_an_admin_command_after_a_raise_fails_auth() {
    // A25 (j) (B): the requester's password was replaced since its PAKE (a raise
    // replaces `auth`): AUTH_FAILED, no ADMIN_RESULT, the command does not run.
    let (env, store, guard, admin, _target, _helper) = admin_env();
    let proven = digest_of(&store, &admin);
    guard
        .set_password(
            Actor::Ui,
            &admin,
            &[0xCD; 192],
            &GrantOptions::default(),
            false,
        )
        .unwrap();
    let lines = admin_lines(&env).len();
    assert!(matches!(
        guard.admin(&admin, &proven, AdminOp::MasterOff),
        Err(AdminError::Refused(ReachRefusal::AuthReplaced))
    ));
    assert!(matches!(
        guard.admin_refused_early(&admin, &proven, "unknown admin command"),
        Err(AdminError::Refused(ReachRefusal::AuthReplaced))
    ));
    assert!(
        store.enabled_at(env.clock.wall()),
        "the command did not run"
    );
    assert_eq!(admin_lines(&env).len(), lines, "no answer, no line");
}

#[test]
fn an_admin_requester_no_longer_eligible_gets_no_answer() {
    // B (step 1's set, under the lock of the command): gone, disabled, suspended,
    // expired, hard-locked, Pruned, unattended access off or paused: NOT_GRANTED, no
    // ADMIN_RESULT, nothing runs.
    type Change = Box<dyn Fn(&GrantStore, &MutationGuard, &DeviceId)>;
    let cases: Vec<(&str, Change)> = vec![
        ("gone", Box::new(|_, g, d| g.revoke(Actor::Ui, d).unwrap())),
        (
            "disabled",
            Box::new(|_, g, d| g.disable(Actor::Ui, d).unwrap()),
        ),
        (
            "suspended",
            Box::new(|_, g, d| {
                g.suspend(Actor::Ui, d).unwrap();
            }),
        ),
        (
            "expired",
            Box::new(|s, _, d| set_grant(s, d, |g| g.expires_at = Some(T0))),
        ),
        (
            "hard-locked",
            Box::new(|s, _, d| set_grant(s, d, |g| g.fail.hard_locked = true)),
        ),
        (
            "Pruned",
            Box::new(|s, _, d| set_grant(s, d, |g| g.auth = AuthRecord::Pruned)),
        ),
        ("off", Box::new(|_, g, _| g.master_off(Actor::Ui).unwrap())),
        (
            "paused",
            Box::new(|_, g, _| g.pause(Actor::Ui, T0 + 48 * H).unwrap()),
        ),
    ];
    for (case, change) in cases {
        let (env, store, guard, admin, target, _helper) = admin_env();
        let proven = digest_of(&store, &admin);
        change(&store, &guard, &admin);
        let lines = admin_lines(&env).len();
        assert!(
            matches!(
                guard.admin(&admin, &proven, AdminOp::Revoke(target)),
                Err(AdminError::Refused(ReachRefusal::NotEligible))
            ),
            "{case}"
        );
        assert!(store.grant(&target).is_some(), "{case}: nothing ran");
        assert_eq!(admin_lines(&env).len(), lines, "{case}: no answer, no line");
    }
}

#[test]
fn a_rolled_back_clock_refuses_an_ineligible_or_replaced_requester_first() {
    // S5B-1 (B: a gone, ineligible or replaced grant is refused as in step 1, no
    // ADMIN_RESULT): on a clock behind `last_seen`, what that clock can still decide is
    // checked before the rollback is answered. Gone, disabled, suspended, expired,
    // hard-locked, Pruned, unattended access off: NOT_GRANTED; the password replaced:
    // AUTH_FAILED; for a command and for an early refusal alike, with no line and nothing
    // run. An eligible, proven requester still gets the rollback answer
    // (`a15_admin_requests_fail_closed_on_a_clock_rollback`).
    type Change = Box<dyn Fn(&GrantStore, &MutationGuard, &DeviceId)>;
    let cases: Vec<(&str, Change, ReachRefusal)> = vec![
        (
            "gone",
            Box::new(|_, g, d| g.revoke(Actor::Ui, d).unwrap()),
            ReachRefusal::NotEligible,
        ),
        (
            "disabled",
            Box::new(|_, g, d| g.disable(Actor::Ui, d).unwrap()),
            ReachRefusal::NotEligible,
        ),
        (
            "suspended",
            Box::new(|_, g, d| {
                g.suspend(Actor::Ui, d).unwrap();
            }),
            ReachRefusal::NotEligible,
        ),
        (
            "expired",
            Box::new(|s, _, d| set_grant(s, d, |g| g.expires_at = Some(T0))),
            ReachRefusal::NotEligible,
        ),
        (
            "hard-locked",
            Box::new(|s, _, d| set_grant(s, d, |g| g.fail.hard_locked = true)),
            ReachRefusal::NotEligible,
        ),
        (
            "Pruned",
            Box::new(|s, _, d| set_grant(s, d, |g| g.auth = AuthRecord::Pruned)),
            ReachRefusal::NotEligible,
        ),
        (
            "off",
            Box::new(|_, g, _| g.master_off(Actor::Ui).unwrap()),
            ReachRefusal::NotEligible,
        ),
        (
            "replaced",
            Box::new(|_, g, d| {
                g.set_password(Actor::Ui, d, &[0xCD; 192], &GrantOptions::default(), false)
                    .unwrap();
            }),
            ReachRefusal::AuthReplaced,
        ),
    ];
    for (case, change, refusal) in cases {
        let (env, store, guard, admin, target, _helper) = admin_env();
        let lim = AttemptLimiter::new(store.clone());
        assert_eq!(
            gate(&lim, &admin),
            Ok(()),
            "{case}: raises the in-memory mark"
        );
        let proven = digest_of(&store, &admin);
        change(&store, &guard, &admin);
        env.clock.set_wall(env.clock.wall() - 60);
        let lines = admin_lines(&env).len();
        let answer = guard.admin(&admin, &proven, AdminOp::Revoke(target));
        assert!(
            matches!(&answer, Err(AdminError::Refused(r)) if *r == refusal),
            "{case}: {answer:?}"
        );
        let early = guard.admin_refused_early(&admin, &proven, "unknown admin command");
        assert!(
            matches!(&early, Err(AdminError::Refused(r)) if *r == refusal),
            "{case}: {early:?}"
        );
        assert!(store.grant(&target).is_some(), "{case}: nothing ran");
        assert_eq!(admin_lines(&env).len(), lines, "{case}: no answer, no line");
    }
}

#[test]
fn a25_l_each_admin_refusal_under_the_lock_is_answered_and_logged() {
    // A25 (l): each refusal decided under the lock of the command (a clock rollback, out
    // of scope, a target without a grant, the two early refusals) is answered with the
    // requester's `grant_reach`, logged once after the lock, without a deadlock (bounded
    // wait), and the §B.8.13 chain verifier passes.
    let (env, store, guard, admin, _target, helper) = admin_env();
    let guard = Arc::new(guard);
    let lines = admin_lines(&env).len();
    let lim = AttemptLimiter::new(store.clone());
    assert_eq!(gate(&lim, &admin), Ok(()), "raises the in-memory mark");
    let mark = env.clock.wall();
    let (tx, rx) = std::sync::mpsc::channel();
    let in_thread = Arc::clone(&guard);
    let (admin_digest, helper_digest) = (digest_of(&store, &admin), digest_of(&store, &helper));
    let clock = env.clock.clone();
    std::thread::spawn(move || {
        let g = &in_thread;
        let mut answers = vec![
            g.admin(&helper, &helper_digest, AdminOp::RevokeAll),
            g.admin(&admin, &admin_digest, AdminOp::Revoke(dev(9))),
            g.admin_refused_early(&admin, &admin_digest, "admin command missing"),
            g.admin_refused_early(&admin, &admin_digest, "unknown admin command"),
        ];
        clock.set_wall(mark - 60);
        answers.push(g.admin(&admin, &admin_digest, AdminOp::MasterOff));
        let _ = tx.send(answers);
    });
    let answers = rx
        .recv_timeout(Duration::from_secs(60))
        .expect("answered within the bound: no deadlock");
    let details: Vec<Option<String>> = answers
        .into_iter()
        .map(|a| {
            let a = a.unwrap();
            assert!(!a.outcome.ok);
            assert_eq!(a.grant_reach, 0, "Linux");
            a.outcome.detail
        })
        .collect();
    assert_eq!(
        details,
        [
            "out of scope for this grant",
            "target has no grant",
            "admin command missing",
            "unknown admin command",
            "clock rollback",
        ]
        .map(|d| Some(d.to_owned()))
    );
    let new_lines = admin_lines(&env);
    assert_eq!(new_lines.len(), lines + 5, "one line each: {new_lines:#?}");
    assert!(new_lines[lines..].iter().all(|r| r.ok == Some(false)));
    assert!(store.enabled_at(mark), "nothing ran");
    assert!(!store.lock_is_held());
    env.clock.set_wall(mark);
    assert_eq!(store.verify_log().unwrap().status, ChainStatus::Valid);
}

// ------------------------------------------------------------------ the raise rules (M1-67: D3, D4, D8.1, D9)

/// Options that ask for the administrator level.
fn the_level() -> GrantOptions {
    GrantOptions {
        elevation: Some(Elevation::Admin),
        ..GrantOptions::default()
    }
}

fn refused_with(env: &Env, code: u16) -> usize {
    env.log_events()
        .iter()
        .filter(|r| r.event == SessionEvent::GrantMutationRefused && r.code == Some(code))
        .count()
}

#[test]
fn a22_set_options_raise() {
    // A22 (D3): `set_options` never raises a grant's own reach (the level, or control
    // where control reaches the level): `G_NEEDS_PASSWORD`, logged, nothing changed.
    // Where control reaches nothing, control is an ordinary widening; lowering the level
    // is deny-direction.
    let (env, store, _guard) = reach_env();
    let guard = guard_on(&store, windows(|_| {}), HelperPresence::Absent);
    let err = guard
        .set_options(Actor::Ui, &dev(1), &the_level())
        .unwrap_err();
    assert_eq!(err.code(), codes::G_NEEDS_PASSWORD, "{err}");
    assert!(!store.grant(&dev(1)).unwrap().holds_level());
    // control where the helper task makes control reach the level
    set_grant(&store, &dev(1), |g| g.mode = SessionMode::ViewOnly);
    let with_task = guard_on(&store, windows(|_| {}), HelperPresence::Registered);
    let control = GrantOptions {
        mode: Some(SessionMode::Control),
        ..GrantOptions::default()
    };
    let err = with_task
        .set_options(Actor::Ui, &dev(1), &control)
        .unwrap_err();
    assert_eq!(err.code(), codes::G_NEEDS_PASSWORD, "{err}");
    assert_eq!(store.grant(&dev(1)).unwrap().mode, SessionMode::ViewOnly);
    assert_eq!(refused_with(&env, codes::G_NEEDS_PASSWORD), 2);
    // control reaching nothing: an ordinary widening
    guard.set_options(Actor::Ui, &dev(1), &control).unwrap();
    assert_eq!(store.grant(&dev(1)).unwrap().mode, SessionMode::Control);
    // lowering the level: deny-direction, no dialog
    set_grant(&store, &dev(2), |g| g.elevation = Elevation::Admin);
    let deny = MutationGuard::new(
        store.clone(),
        Arc::new(DenyAllReAuth),
        Arc::new(NoSessionActivity),
        Arc::new(FixedFacts::new(windows(|_| {}), HelperPresence::Absent)),
    )
    .with_paired_devices(Arc::new(AllowAllPaired));
    deny.set_options(
        Actor::Cli,
        &dev(2),
        &GrantOptions {
            elevation: Some(Elevation::None),
            ..GrantOptions::default()
        },
    )
    .unwrap();
    assert!(!store.grant(&dev(2)).unwrap().holds_level());
}

#[test]
fn g_unsupported_on_linux() {
    // §B.8.7.4, D7: the level is refused where this host cannot give it, before any
    // dialog, and the detail says why: Linux, a copy outside Program Files, a standard
    // account, facts that could not be read, a grant for helping someone.
    use crate::levels::{
        REFUSAL_ADMIN_HELPING_SOMEONE, REFUSAL_ADMIN_LINUX, REFUSAL_ADMIN_STANDALONE,
        REFUSAL_ADMIN_STANDARD_ACCOUNT, REFUSAL_ADMIN_UNREADABLE,
    };
    let (_env, store, guard) = reach_env();
    guard
        .create_grant(
            Actor::Ui,
            &dev(3),
            Preset::HelpingSomeone,
            &waived(),
            &upload(),
            false,
        )
        .unwrap();
    for (case, account, device, why) in [
        ("Linux", AccountFacts::Linux, dev(1), REFUSAL_ADMIN_LINUX),
        (
            "standalone",
            windows(|f| f.installed = false),
            dev(1),
            REFUSAL_ADMIN_STANDALONE,
        ),
        (
            "standard account",
            windows(|f| f.administrator = false),
            dev(1),
            REFUSAL_ADMIN_STANDARD_ACCOUNT,
        ),
        (
            "unreadable",
            AccountFacts::Unreadable,
            dev(1),
            REFUSAL_ADMIN_UNREADABLE,
        ),
        (
            "helping someone",
            windows(|_| {}),
            dev(3),
            REFUSAL_ADMIN_HELPING_SOMEONE,
        ),
    ] {
        let reauth = Arc::new(AllowAllReAuth::default());
        let on = MutationGuard::new(
            store.clone(),
            reauth.clone(),
            Arc::new(NoSessionActivity),
            Arc::new(FixedFacts::new(account, HelperPresence::Absent)),
        )
        .with_paired_devices(Arc::new(AllowAllPaired));
        let err = on
            .set_options(Actor::Ui, &device, &the_level())
            .unwrap_err();
        assert_eq!(err.code(), codes::G_UNSUPPORTED, "{case}");
        assert_eq!(err.to_string(), why, "{case}");
        let err = on
            .set_password(Actor::Ui, &device, &upload(), &the_level(), true)
            .unwrap_err();
        assert_eq!(err.code(), codes::G_UNSUPPORTED, "{case}");
        assert!(reauth.calls().is_empty(), "{case}: no dialog");
        assert!(!store.grant(&device).unwrap().holds_level(), "{case}");
    }
    // a RegStart that declares a raise, on Linux: refused before any dialog
    let reauth = Arc::new(AllowAllReAuth::default());
    let linux = MutationGuard::new(
        store.clone(),
        reauth.clone(),
        Arc::new(NoSessionActivity),
        Arc::new(FixedFacts::linux()),
    )
    .with_paired_devices(Arc::new(AllowAllPaired));
    let err = linux
        .reg_start(Actor::Cli, &dev(1), true, true)
        .unwrap_err();
    assert_eq!(err.code(), codes::G_UNSUPPORTED);
    assert!(reauth.calls().is_empty());
}

#[test]
fn a22_a_raise_and_a_creation_with_reach_need_a_generated_password() {
    // A22 (D3, D4, D9; DA-18, ND-2): a raise through set-password, and a creation with
    // reach, need `generated`: without it `G_NEEDS_PASSWORD`, nothing written; with it the
    // level and the new `auth` land in one write and the password is unmarked; a chosen
    // password leaves the grant marked; a `RegFinish` must match its `RegStart`; a raising
    // `RegStart` and the window's raise ask with the raising wording.
    let (_env, store, _guard) = reach_env();
    let reauth = Arc::new(AllowAllReAuth::default());
    let guard = MutationGuard::new(
        store.clone(),
        reauth.clone(),
        Arc::new(NoSessionActivity),
        Arc::new(FixedFacts::new(windows(|_| {}), HelperPresence::Absent)),
    )
    .with_paired_devices(Arc::new(AllowAllPaired));
    // the window's set_password carrying the level, a chosen password: refused
    let before = store.grant(&dev(1)).unwrap();
    let err = guard
        .set_password(Actor::Ui, &dev(1), &[0xC1; 192], &the_level(), false)
        .unwrap_err();
    assert_eq!(err.code(), codes::G_NEEDS_PASSWORD, "{err}");
    assert_eq!(store.grant(&dev(1)).unwrap(), before, "nothing written");
    // generated: one write, the level with the new auth, unmarked; the raising wording
    guard
        .set_password(Actor::Ui, &dev(1), &[0xC2; 192], &the_level(), true)
        .unwrap();
    let p = store.grant(&dev(1)).unwrap();
    assert!(p.holds_level() && !p.marked());
    assert_ne!(p.auth, before.auth);
    assert_eq!(reauth.calls().last().map(String::as_str), Some("raise"));
    // a chosen Change password, the level kept: marked again (D9, D11)
    guard
        .set_password(
            Actor::Ui,
            &dev(1),
            &[0xC3; 192],
            &GrantOptions::default(),
            false,
        )
        .unwrap();
    let p = store.grant(&dev(1)).unwrap();
    assert!(p.holds_level() && p.marked());
    // creating a grant with the level, or a control grant now that control reaches the
    // level (dev(1) holds it), without `generated`: refused, nothing written
    for (device, options) in [(dev(4), the_level()), (dev(5), GrantOptions::default())] {
        let err = guard
            .create_grant(
                Actor::Ui,
                &device,
                Preset::HeadlessBox,
                &options,
                &upload(),
                false,
            )
            .unwrap_err();
        assert_eq!(err.code(), codes::G_NEEDS_PASSWORD, "{err}");
        assert!(store.grant(&device).is_none());
    }
    guard
        .create_grant(
            Actor::Ui,
            &dev(4),
            Preset::HeadlessBox,
            &the_level(),
            &upload(),
            true,
        )
        .unwrap();
    let created = store.grant(&dev(4)).unwrap();
    assert!(created.holds_level() && !created.marked());
    // RegFinish against its RegStart
    let start = guard.reg_start(Actor::Cli, &dev(2), false, false).unwrap();
    let err = guard
        .reg_finish(
            Actor::Cli,
            &dev(2),
            &start.reg_txn,
            &upload(),
            Preset::HeadlessBox,
            &GrantOptions::default(),
            true,
        )
        .unwrap_err();
    assert_eq!(
        err.code(),
        codes::G_NEEDS_PASSWORD,
        "generated differs: {err}"
    );
    let start = guard.reg_start(Actor::Cli, &dev(2), false, true).unwrap();
    let err = guard
        .reg_finish(
            Actor::Cli,
            &dev(2),
            &start.reg_txn,
            &upload(),
            Preset::HeadlessBox,
            &the_level(),
            true,
        )
        .unwrap_err();
    assert_eq!(
        err.code(),
        codes::G_NEEDS_PASSWORD,
        "a raise not declared: {err}"
    );
    assert!(!store.grant(&dev(2)).unwrap().holds_level());
    let start = guard.reg_start(Actor::Cli, &dev(2), true, true).unwrap();
    assert_eq!(reauth.calls().last().map(String::as_str), Some("raise"));
    guard
        .reg_finish(
            Actor::Cli,
            &dev(2),
            &start.reg_txn,
            &upload(),
            Preset::HeadlessBox,
            &the_level(),
            true,
        )
        .unwrap();
    let q = store.grant(&dev(2)).unwrap();
    assert!(q.holds_level() && !q.marked());
}

#[test]
fn d8_1_no_marked_grant_at_the_level_is_enabled_without_a_new_password() {
    // D8.1, A22 (an imported or restored admin grant, and one `Disabled{Ui}` before the
    // restore): *enable* is refused while the grant at the level is marked, whatever
    // disabled it; a generated *Change password* clears the mark, then *enable* applies.
    // *Resume* brings back a state the same password had: allowed, the mark kept (ND-9).
    let (env, store, _guard) = reach_env();
    let guard = guard_on(&store, windows(|_| {}), HelperPresence::Absent);
    for by in [Actor::Restore, Actor::Ui] {
        set_grant(&store, &dev(1), |g| {
            g.elevation = Elevation::Admin;
            g.unmarked = false;
            g.state = GrantState::Disabled { since: T0, by };
        });
        let err = guard.enable(Actor::Ui, &dev(1)).unwrap_err();
        assert_eq!(err.code(), codes::G_NEEDS_PASSWORD, "{by:?}");
        assert!(matches!(
            store.grant(&dev(1)).unwrap().state,
            GrantState::Disabled { .. }
        ));
    }
    assert_eq!(refused_with(&env, codes::G_NEEDS_PASSWORD), 2);
    guard
        .set_password(
            Actor::Ui,
            &dev(1),
            &[0xC4; 192],
            &GrantOptions::default(),
            true,
        )
        .unwrap();
    assert!(!store.grant(&dev(1)).unwrap().marked());
    guard.enable(Actor::Ui, &dev(1)).unwrap();
    assert_eq!(store.grant(&dev(1)).unwrap().state, GrantState::Active);
    set_grant(&store, &dev(1), |g| {
        g.unmarked = false;
        g.state = GrantState::Suspended {
            reason: SuspendReason::Local { by: Actor::Ui },
            since: T0,
        };
    });
    guard.resume(Actor::Ui, &dev(1)).unwrap();
    let p = store.grant(&dev(1)).unwrap();
    assert!(p.state == GrantState::Active && p.marked());
}

#[test]
fn d8_4_raise_between_pake_and_reservation_fails_auth() {
    // D8.4 (second half), A25 (c): a raise with a new generated password committed
    // between P's PAKE and its reservation ends that request with AUTH_FAILED; nothing is
    // marked, and the new password is unmarked.
    let (_env, store, _guard) = reach_env();
    let guard = guard_on(&store, windows(|_| {}), HelperPresence::Absent);
    let proven = digest_of(&store, &dev(1));
    guard
        .set_password(Actor::Ui, &dev(1), &[0xC5; 192], &the_level(), true)
        .unwrap();
    assert_eq!(
        reach::read_after_reservation(
            &store,
            &dev(1),
            &proven,
            windows(|_| {}),
            HelperPresence::Absent
        ),
        Err(ReachRefusal::AuthReplaced)
    );
    let p = store.grant(&dev(1)).unwrap();
    assert!(p.holds_level() && !p.marked(), "the new password unmarked");
}

#[test]
fn a25_c_a_raise_during_the_request_fails_auth_and_the_admin_command_too() {
    // A25 (c): P's grant raised with a new password while P's request waits (its PAKE
    // done): the reservation's read and an admin command of P both refuse AUTH_FAILED;
    // nothing ran, nothing marked, the new password unmarked.
    let (env, store, guard, admin, target, _helper) = admin_env();
    let on = guard_on(&store, windows(|_| {}), HelperPresence::Absent);
    let proven = digest_of(&store, &admin);
    on.set_password(Actor::Ui, &admin, &[0xC6; 192], &the_level(), true)
        .unwrap();
    assert!(matches!(
        on.admin(&admin, &proven, AdminOp::Revoke(target)),
        Err(AdminError::Refused(ReachRefusal::AuthReplaced))
    ));
    assert!(store.grant(&target).is_some(), "nothing ran");
    assert_eq!(
        reach::read_after_reservation(
            &store,
            &admin,
            &proven,
            windows(|_| {}),
            HelperPresence::Absent
        ),
        Err(ReachRefusal::AuthReplaced)
    );
    assert!(!store.grant(&admin).unwrap().marked());
    drop((env, guard));
}

// ------------------------------------------------------------------ the per-device end (M1-67: D6)

/// Records every device whose sessions the guard ends, with the scope of the end.
#[derive(Default)]
struct RecordingEnd {
    ended: parking_lot::Mutex<Vec<(DeviceId, super::guard::EndScope)>>,
}

impl super::guard::DeviceSessionEnd for RecordingEnd {
    fn end_device(&self, device: &DeviceId, scope: super::guard::EndScope) {
        self.ended.lock().push((*device, scope));
    }
}

#[test]
fn a25_p_each_local_deny_direction_change_ends_that_devices_sessions() {
    // A25 (p), D6, the guard's half: a local revoke, disable and suspend each end every
    // session of that device once committed, a lowering (by set_options, or with a new
    // password) only its sessions at the level, and only that device's; a change that
    // ends nothing (a narrowing, a no-op suspend, a refusal) ends nothing.
    use super::guard::EndScope::{AtTheLevel, Every};
    let (_env, store, _guard) = reach_env();
    let end = Arc::new(RecordingEnd::default());
    let guard =
        guard_on(&store, windows(|_| {}), HelperPresence::Absent).with_device_end(end.clone());
    let ended = || std::mem::take(&mut *end.ended.lock());
    let lower = GrantOptions {
        elevation: Some(Elevation::None),
        ..GrantOptions::default()
    };
    // a lowering of a grant at the level
    set_grant(&store, &dev(1), |g| g.elevation = Elevation::Admin);
    guard.set_options(Actor::Ui, &dev(1), &lower).unwrap();
    assert_eq!(ended(), vec![(dev(1), AtTheLevel)], "lowering");
    // the same options again: nothing left to lower
    guard.set_options(Actor::Ui, &dev(1), &lower).unwrap();
    assert!(ended().is_empty(), "already at none");
    // a narrowing that lowers nothing
    guard
        .set_options(
            Actor::Ui,
            &dev(1),
            &GrantOptions {
                block_window_s: Some(10),
                ..GrantOptions::default()
            },
        )
        .unwrap();
    assert!(ended().is_empty(), "no lowering");
    // a lowering that comes with a new password
    set_grant(&store, &dev(2), |g| g.elevation = Elevation::Admin);
    guard
        .set_password(Actor::Ui, &dev(2), &upload(), &lower, true)
        .unwrap();
    assert_eq!(
        ended(),
        vec![(dev(2), AtTheLevel)],
        "lowering with a password"
    );
    assert_eq!(
        guard.suspend(Actor::Ui, &dev(1)).unwrap(),
        SuspendOutcome::Suspended
    );
    assert_eq!(ended(), vec![(dev(1), Every)], "suspend");
    assert_eq!(
        guard.suspend(Actor::Ui, &dev(1)).unwrap(),
        SuspendOutcome::NoOp
    );
    assert!(ended().is_empty(), "already suspended");
    guard.disable(Actor::Ui, &dev(2)).unwrap();
    assert_eq!(ended(), vec![(dev(2), Every)], "disable");
    guard.revoke(Actor::Ui, &dev(1)).unwrap();
    assert_eq!(ended(), vec![(dev(1), Every)], "revoke");
    assert!(guard.revoke(Actor::Ui, &dev(1)).is_err());
    assert!(ended().is_empty(), "a refused revoke ends nothing");
}

/// A dialog during which the helper task gets registered, so that a control grant's
/// password starts to reach the level (clause (ii)); it records what was asked.
struct TaskRegisteredDuringDialog {
    facts: Arc<FixedFacts>,
    asked: std::sync::Mutex<Vec<String>>,
}

impl ReAuth for TaskRegisteredDuringDialog {
    fn reauthenticate(&self, op: &str) -> Result<(), ReAuthError> {
        self.asked.lock().unwrap().push(op.to_owned());
        self.facts.set_helper_task(HelperPresence::Registered);
        Ok(())
    }
}

#[test]
fn a_raise_that_appears_during_the_window_dialog_does_not_commit() {
    // S5B-2 (D3, AP-1): the window's create and Change password pass what their dialog
    // said. A registration that raises only once that dialog is answered (the helper
    // task registered meanwhile, so control now reaches the level) is refused with
    // G_NEEDS_PASSWORD and writes nothing, even with a generated password; asked again,
    // the dialog names the raise and the registration lands.
    let (env, store, _guard) = reach_env();
    let facts = Arc::new(FixedFacts::new(windows(|_| {}), HelperPresence::Absent));
    let reauth = Arc::new(TaskRegisteredDuringDialog {
        facts: facts.clone(),
        asked: std::sync::Mutex::new(Vec::new()),
    });
    let guard = MutationGuard::new(
        store.clone(),
        reauth.clone(),
        Arc::new(NoSessionActivity),
        facts.clone(),
    )
    .with_paired_devices(Arc::new(AllowAllPaired));
    let refused = refused_with(&env, codes::G_NEEDS_PASSWORD);
    let err = guard
        .create_grant(
            Actor::Ui,
            &dev(4),
            Preset::HeadlessBox,
            &GrantOptions::default(),
            &upload(),
            true,
        )
        .unwrap_err();
    assert_eq!(err.code(), codes::G_NEEDS_PASSWORD, "{err}");
    assert!(store.grant(&dev(4)).is_none(), "nothing written");
    facts.set_helper_task(HelperPresence::Absent);
    set_grant(&store, &dev(1), |g| g.mode = SessionMode::ViewOnly);
    let before = store.grant(&dev(1)).unwrap();
    let control = GrantOptions {
        mode: Some(SessionMode::Control),
        ..GrantOptions::default()
    };
    let err = guard
        .set_password(Actor::Ui, &dev(1), &[0xC5; 192], &control, true)
        .unwrap_err();
    assert_eq!(err.code(), codes::G_NEEDS_PASSWORD, "{err}");
    assert_eq!(store.grant(&dev(1)).unwrap(), before, "nothing written");
    assert_eq!(refused_with(&env, codes::G_NEEDS_PASSWORD), refused + 2);
    guard
        .create_grant(
            Actor::Ui,
            &dev(4),
            Preset::HeadlessBox,
            &GrantOptions::default(),
            &upload(),
            true,
        )
        .unwrap();
    assert!(store.grant(&dev(4)).is_some());
    assert_eq!(
        *reauth.asked.lock().unwrap(),
        ["create_grant", "set_password", "raise"]
    );
}

// ------------------------------------------------------------ tornect install (§B.1.1)

/// A guard over `store` asking `reauth` and told about remote sessions by
/// `activity`, as the offline route builds it.
fn install_guard(
    store: &GrantStore,
    reauth: Arc<dyn ReAuth>,
    activity: Arc<dyn super::guard::RemoteSessionActivity>,
) -> MutationGuard {
    MutationGuard::new(
        store.clone(),
        reauth,
        activity,
        Arc::new(FixedFacts::linux()),
    )
}

/// The `installed` and `uninstalled` lines in `sessions.log`, as (event, by).
fn install_lines(env: &Env) -> Vec<(SessionEvent, Option<Actor>)> {
    env.log_events()
        .into_iter()
        .filter(|r| matches!(r.event, SessionEvent::Installed | SessionEvent::Uninstalled))
        .map(|r| (r.event, r.by))
        .collect()
}

/// §B.1.1: `tornect install` and `uninstall` are access-increasing guard
/// operations (§B.8.6.2): a fresh OS re-authentication comes first, and a
/// refused one authorises nothing, logs the refusal and no install line.
#[test]
fn install_needs_reauth_first() {
    let env = Env::new();
    let store = env.open();
    let deny = install_guard(&store, Arc::new(DenyAllReAuth), Arc::new(NoSessionActivity));
    for op in [ExternalOp::Install, ExternalOp::Uninstall] {
        match deny.authorize(Actor::Cli, &op) {
            Err(e) => assert_eq!(e.code(), codes::G_REAUTH_FAILED, "{op:?}: {e}"),
            Ok(()) => panic!("{op:?} authorised without re-authentication"),
        }
    }
    assert!(install_lines(&env).is_empty(), "{:?}", install_lines(&env));
    let refused: Vec<String> = env
        .log_events()
        .into_iter()
        .filter(|r| r.event == SessionEvent::GrantMutationRefused)
        .filter_map(|r| r.op)
        .collect();
    assert_eq!(refused, ["install", "uninstall"]);
    let reauth = Arc::new(AllowAllReAuth::default());
    let allow = install_guard(
        &store,
        Arc::clone(&reauth) as Arc<dyn ReAuth>,
        Arc::new(NoSessionActivity),
    );
    allow.authorize(Actor::Cli, &ExternalOp::Install).unwrap();
    allow.authorize(Actor::Cli, &ExternalOp::Uninstall).unwrap();
    assert_eq!(reauth.calls(), ["install", "uninstall"]);
}

/// §B.1.1 and §B.8.6.2: no install or uninstall during a remote session or
/// within 60 s after one, and no dialog then. The offline route, the one
/// `tornect install` takes, knows no last session end (its activity source
/// answers `None`), so this clause is proven here, with an injected activity
/// source, only.
#[test]
fn install_is_refused_within_60_s_of_a_session() {
    let env = Env::new();
    let store = env.open();
    let reauth = Arc::new(AllowAllReAuth::default());
    let activity = Arc::new(ScriptedActivity::default());
    let guard = install_guard(
        &store,
        Arc::clone(&reauth) as Arc<dyn ReAuth>,
        Arc::clone(&activity) as Arc<dyn super::guard::RemoteSessionActivity>,
    );
    for ago in [0, 59] {
        activity.set_ended_at(Some(Instant::now() - Duration::from_secs(ago)));
        for op in [ExternalOp::Install, ExternalOp::Uninstall] {
            match guard.authorize(Actor::Cli, &op) {
                Err(e) => assert_eq!(e.code(), codes::G_REMOTE_SESSION_ACTIVE, "{op:?}: {e}"),
                Ok(()) => panic!("{op:?} authorised {ago} s after a session"),
            }
        }
    }
    assert!(reauth.calls().is_empty(), "a dialog: {:?}", reauth.calls());
    assert!(install_lines(&env).is_empty(), "{:?}", install_lines(&env));
    activity.set_ended_at(Some(Instant::now() - Duration::from_secs(61)));
    guard.authorize(Actor::Cli, &ExternalOp::Install).unwrap();
    assert_eq!(reauth.calls(), ["install"]);
}

/// A dialog during which a Tornect host starts.
struct HostStartsDuringTheDialog(Arc<ScriptedActivity>);

impl ReAuth for HostStartsDuringTheDialog {
    fn reauthenticate(&self, _op: &str) -> Result<(), ReAuthError> {
        self.0.set_live(true);
        Ok(())
    }
}

/// §B.1.1 and §B.8.6.2: `tornect install` and `uninstall` run offline only,
/// and the offline route counts a Tornect host that holds this home's host
/// lock as a live session (it cannot see that host's sessions). So the guard
/// refuses both while a host runs, before any dialog, and also when a host
/// starts while the dialog is open.
#[test]
fn install_is_refused_while_a_host_runs() {
    let env = Env::new();
    let store = env.open();
    let reauth = Arc::new(AllowAllReAuth::default());
    let host = Arc::new(ScriptedActivity::default());
    host.set_live(true);
    let guard = install_guard(
        &store,
        Arc::clone(&reauth) as Arc<dyn ReAuth>,
        Arc::clone(&host) as Arc<dyn super::guard::RemoteSessionActivity>,
    );
    for op in [ExternalOp::Install, ExternalOp::Uninstall] {
        match guard.authorize(Actor::Cli, &op) {
            Err(e) => assert_eq!(e.code(), codes::G_REMOTE_SESSION_ACTIVE, "{op:?}: {e}"),
            Ok(()) => panic!("{op:?} authorised while a host runs"),
        }
    }
    assert!(reauth.calls().is_empty(), "a dialog: {:?}", reauth.calls());
    let starting = Arc::new(ScriptedActivity::default());
    let guard = install_guard(
        &store,
        Arc::new(HostStartsDuringTheDialog(Arc::clone(&starting))),
        Arc::clone(&starting) as Arc<dyn super::guard::RemoteSessionActivity>,
    );
    for op in [ExternalOp::Install, ExternalOp::Uninstall] {
        starting.set_live(false);
        match guard.authorize(Actor::Cli, &op) {
            Err(e) => assert_eq!(e.code(), codes::G_REMOTE_SESSION_ACTIVE, "{op:?}: {e}"),
            Ok(()) => panic!("{op:?} authorised though a host started during its dialog"),
        }
    }
    assert!(install_lines(&env).is_empty(), "{:?}", install_lines(&env));
}

/// §B.1.1 ("logged"): an authorised install or uninstall writes its line,
/// `installed` or `uninstalled` with `by`, before the caller's first file;
/// and while the keystore cannot be read neither is authorised, before any
/// dialog, since its line could only be buffered (slice-F F2-4).
#[test]
fn install_is_logged() {
    let env = Env::new();
    let store = env.open();
    let g = enable(&env, &store, dev(1), Preset::MyMachines);
    let reauth = Arc::new(AllowAllReAuth::default());
    let guard = install_guard(
        &store,
        Arc::clone(&reauth) as Arc<dyn ReAuth>,
        Arc::new(NoSessionActivity),
    );
    guard.authorize(Actor::Cli, &ExternalOp::Install).unwrap();
    guard.authorize(Actor::Ui, &ExternalOp::Uninstall).unwrap();
    assert_eq!(
        install_lines(&env),
        [
            (SessionEvent::Installed, Some(Actor::Cli)),
            (SessionEvent::Uninstalled, Some(Actor::Ui)),
        ]
    );
    drop((g, guard, store));
    *env.secrets.get_fails.lock() = true;
    let store = env.open();
    assert!(matches!(
        store.status(),
        StoreStatus::FailedClosed(StoreLoadError::KeystoreLocked(_))
    ));
    let reauth = Arc::new(AllowAllReAuth::default());
    let guard = install_guard(
        &store,
        Arc::clone(&reauth) as Arc<dyn ReAuth>,
        Arc::new(NoSessionActivity),
    );
    for op in [ExternalOp::Install, ExternalOp::Uninstall] {
        match guard.authorize(Actor::Cli, &op) {
            Err(e) => assert_eq!(e.code(), codes::G_KEYSTORE_LOCKED, "{op:?}: {e}"),
            Ok(()) => panic!("{op:?} authorised while its line could only be buffered"),
        }
    }
    assert!(reauth.calls().is_empty(), "a dialog: {:?}", reauth.calls());
}

// ------------------------------------------------------------------ the reach preview (M1-67, §B.8.7.1 ④)

/// A registration of `device` through `RegStart` / `RegFinish` as the window runs it,
/// declaring `raise` and `generated`: the code of a refusal.
fn register_as_ui(
    guard: &MutationGuard,
    device: &DeviceId,
    preset: Preset,
    options: &GrantOptions,
    raise: bool,
    generated: bool,
) -> Result<(), u16> {
    let started = guard
        .reg_start(Actor::Ui, device, raise, generated)
        .map_err(|e| e.code())?;
    guard
        .reg_finish(
            Actor::Ui,
            device,
            &started.reg_txn,
            &[0xA5; 192],
            preset,
            options,
            generated,
        )
        .map(|_| ())
        .map_err(|e| e.code())
}

#[test]
fn the_preview_matches_what_the_commit_decides() {
    // §B.8.7.1 ④, decision M1-67: what the preview says is what the commit decides. A
    // creation, a new password or an options change it calls a raise commits only with a
    // raising RegStart and a generated password (`G_NEEDS_PASSWORD` otherwise, nothing
    // written); one it calls no raise commits a chosen password; the level where this host
    // cannot give it is `G_UNSUPPORTED` in both. On Linux, on a Windows administrator
    // account with and without another grant at the level, and on the account settings
    // that make control administrator access; with the other grants a raise makes reach
    // the level, each with its pinned label and its mark.
    let new = dev(3);
    for (case, account, other_at_level, raises, reach) in [
        ("Linux", AccountFacts::Linux, false, false, 0),
        ("Windows", windows(|_| {}), false, false, 0),
        (
            "Windows, another at the level",
            windows(|_| {}),
            true,
            true,
            1,
        ),
        (
            "UAC off",
            windows(|f| f.enable_lua = Some(0)),
            false,
            true,
            1,
        ),
    ] {
        let (_env, store, _guard) = reach_env();
        if other_at_level {
            set_grant(&store, &dev(2), |g| {
                g.elevation = Elevation::Admin;
                g.unmarked = true;
            });
        }
        let guard = guard_on(&store, account, HelperPresence::Absent);
        // A new control grant (My machines).
        let p = guard.preview(&new, Preset::MyMachines, &waived()).unwrap();
        assert_eq!(
            (p.raises, p.reach_before, p.reach_after),
            (raises, 0, reach),
            "{case}"
        );
        assert_eq!(p.generated_only(), raises, "{case}");
        assert!(
            p.newly_reaching.is_empty(),
            "{case}: control at none adds none"
        );
        let chosen = register_as_ui(&guard, &new, Preset::MyMachines, &waived(), false, false);
        if raises {
            assert_eq!(chosen, Err(codes::G_NEEDS_PASSWORD), "{case}");
            assert!(store.grant(&new).is_none(), "{case}: nothing written");
            register_as_ui(&guard, &new, Preset::MyMachines, &waived(), true, true).unwrap();
            assert!(!store.grant(&new).unwrap().marked(), "{case}");
        } else {
            assert_eq!(chosen, Ok(()), "{case}");
            assert!(store.grant(&new).unwrap().marked(), "{case}");
        }
        // The level for P (`dev(1)`): an options change and a new password.
        let level = guard.preview(&dev(1), Preset::MyMachines, &the_level());
        let by_options = guard.set_options(Actor::Ui, &dev(1), &the_level());
        if account == AccountFacts::Linux {
            assert_eq!(level.unwrap_err().code(), codes::G_UNSUPPORTED, "{case}");
            assert_eq!(
                by_options.unwrap_err().code(),
                codes::G_UNSUPPORTED,
                "{case}"
            );
            continue;
        }
        let level = level.unwrap();
        assert_eq!(
            (level.raises, level.reach_before, level.reach_after),
            (true, reach, 2),
            "{case}"
        );
        let expected: Vec<(DeviceId, String, bool)> = if raises {
            // Every other control grant reaches the level already.
            Vec::new()
        } else {
            [dev(2), new]
                .iter()
                .map(|d| {
                    let g = store.grant(d).unwrap();
                    (*d, g.label.clone(), g.marked())
                })
                .collect()
        };
        let listed: Vec<(DeviceId, String, bool)> = level
            .newly_reaching
            .iter()
            .map(|n| (n.device, n.label.clone(), n.marked))
            .collect();
        assert_eq!(listed, expected, "{case}");
        assert_eq!(
            by_options.unwrap_err().code(),
            codes::G_NEEDS_PASSWORD,
            "{case}"
        );
        let chosen = guard.set_password(Actor::Ui, &dev(1), &[0xC1; 192], &the_level(), false);
        assert_eq!(
            chosen.unwrap_err().code(),
            codes::G_NEEDS_PASSWORD,
            "{case}"
        );
        assert!(!store.grant(&dev(1)).unwrap().holds_level(), "{case}");
        guard
            .set_password(Actor::Ui, &dev(1), &[0xC2; 192], &the_level(), true)
            .unwrap();
        assert!(store.grant(&dev(1)).unwrap().holds_level(), "{case}");
        // A new password with no change: no raise, a chosen one commits.
        let same = guard
            .preview(&dev(1), Preset::MyMachines, &GrantOptions::default())
            .unwrap();
        assert_eq!(
            (same.raises, same.reach_before, same.reach_after),
            (false, 2, 2),
            "{case}"
        );
        assert!(same.generated_only(), "{case}: the reach is non-zero");
    }
}

#[test]
fn the_preview_writes_and_logs_nothing() {
    // The preview only reads: no dialog, no sessions.log line (its refusals included), no
    // store write (the file and the keychain anchor unchanged); and a store not created
    // yet is judged as the first enable creates it (empty), without creating it.
    let (env, store, _guard) = reach_env();
    let reauth = Arc::new(AllowAllReAuth::default());
    let guard = MutationGuard::new(
        store.clone(),
        reauth.clone(),
        Arc::new(NoSessionActivity),
        Arc::new(FixedFacts::new(windows(|_| {}), HelperPresence::Absent)),
    )
    .with_paired_devices(Arc::new(AllowAllPaired));
    let (lines, bytes, anchor) = (env.log_events().len(), env.file_bytes(), env.anchor());
    assert!(
        guard
            .preview(&dev(1), Preset::MyMachines, &the_level())
            .unwrap()
            .raises
    );
    guard
        .preview(&dev(9), Preset::HeadlessBox, &waived())
        .unwrap();
    let linux = guard_on(&store, AccountFacts::Linux, HelperPresence::Absent);
    let refused = linux.preview(&dev(1), Preset::MyMachines, &the_level());
    assert_eq!(refused.unwrap_err().code(), codes::G_UNSUPPORTED);
    let helping = guard.preview(&dev(9), Preset::HelpingSomeone, &the_level());
    assert_eq!(helping.unwrap_err().code(), codes::G_UNSUPPORTED);
    assert!(reauth.calls().is_empty(), "no dialog");
    assert_eq!(env.log_events().len(), lines, "no line");
    assert_eq!(env.file_bytes(), bytes, "no write");
    assert_eq!(env.anchor(), anchor, "no policy write");
    // Not created yet: judged empty, and still not created.
    let fresh = Env::new();
    let fresh_store = fresh.open();
    let log_before = std::fs::read(fresh.paths.sessions_log()).ok();
    let uac_off = guard_on(
        &fresh_store,
        windows(|f| f.enable_lua = Some(0)),
        HelperPresence::Absent,
    );
    let p = uac_off
        .preview(&dev(1), Preset::MyMachines, &waived())
        .unwrap();
    assert_eq!((p.raises, p.reach_before, p.reach_after), (true, 0, 1));
    assert!(!fresh.paths.unattended_store().exists(), "nothing created");
    assert_eq!(std::fs::read(fresh.paths.sessions_log()).ok(), log_before);
}

// ------------------------------------------------------------------ the level in the log

/// The session log names administrator access: a grant created at the level
/// says so in the detail of its `GrantCreated` and `PasswordSet` lines, and
/// so does the `PasswordSet` line of a raise; a grant created without the
/// level says nothing of it.
#[test]
fn the_log_names_administrator_access() {
    let env = Env::new();
    let store = env.open();
    let guard = guard_on(&store, windows(|_| {}), HelperPresence::Absent)
        .with_server_setup_source(Arc::new(RandomServerSetupSource));
    guard.master_on(Actor::Ui, &HOST_PK).unwrap();
    for d in [dev(2), dev(3)] {
        guard
            .create_grant(
                Actor::Ui,
                &d,
                Preset::MyMachines,
                &waived(),
                &upload(),
                false,
            )
            .unwrap();
    }
    guard
        .create_grant(
            Actor::Ui,
            &dev(1),
            Preset::MyMachines,
            &GrantOptions {
                elevation: Some(Elevation::Admin),
                ..waived()
            },
            &upload(),
            true,
        )
        .unwrap();
    guard
        .set_password(Actor::Ui, &dev(3), &[0xCD; 192], &the_level(), true)
        .unwrap();
    assert!(store.grant(&dev(1)).unwrap().holds_level());
    assert!(store.grant(&dev(3)).unwrap().holds_level());
    let lines = env.log_events();
    let names_it = |event: SessionEvent, d: DeviceId| {
        lines
            .iter()
            .filter(|r| r.event == event && r.peer_device == Some(d))
            .any(|r| {
                r.detail
                    .as_deref()
                    .is_some_and(|t| t.contains("administrator access"))
            })
    };
    assert!(
        names_it(SessionEvent::GrantCreated, dev(1)),
        "created at the level"
    );
    assert!(names_it(SessionEvent::PasswordSet, dev(1)), "its password");
    assert!(names_it(SessionEvent::PasswordSet, dev(3)), "the raise");
    for d in [dev(2), dev(3)] {
        assert!(
            !names_it(SessionEvent::GrantCreated, d),
            "{d:?}: created without it"
        );
    }
    assert!(
        !names_it(SessionEvent::PasswordSet, dev(2)),
        "without the level"
    );
}

// ------------------------------------------------------------------ Rotate ID beside a dialog

/// A dialog during which Rotate ID runs on the same guard, as the window's
/// Rotate ID would while another operation waits at its re-authentication.
#[derive(Default)]
struct RotateDuringDialog {
    guard: std::sync::OnceLock<std::sync::Weak<MutationGuard>>,
}

impl ReAuth for RotateDuringDialog {
    fn reauthenticate(&self, _op: &str) -> Result<(), ReAuthError> {
        if let Some(guard) = self.guard.get().and_then(std::sync::Weak::upgrade) {
            guard.rotate_id(Actor::Ui).unwrap();
        }
        Ok(())
    }
}

/// A guard over `store` whose every dialog runs Rotate ID on it first.
fn rotating_guard(store: &GrantStore) -> Arc<MutationGuard> {
    let reauth = Arc::new(RotateDuringDialog::default());
    let guard = Arc::new(
        MutationGuard::new(
            store.clone(),
            reauth.clone(),
            Arc::new(NoSessionActivity),
            Arc::new(FixedFacts::linux()),
        )
        .with_server_setup_source(Arc::new(RandomServerSetupSource))
        .with_paired_devices(Arc::new(AllowAllPaired)),
    );
    reauth.guard.set(Arc::downgrade(&guard)).expect("set once");
    guard
}

/// The refusal of an operation once Rotate ID ran.
fn refused_after_rotate_id(e: &GuardError) -> bool {
    e.code() == codes::G_PRECONDITION && e.to_string().contains("Rotate ID ran; restart Tornect")
}

/// §B.8.12: Rotate ID runs while Turn on waits at its dialog. When the dialog
/// returns, the wiped store is not bootstrapped again: master on is refused,
/// the store stays attended-only and holds no grant.
#[test]
fn master_on_whose_dialog_outlives_rotate_id_is_refused() {
    let env = Env::new();
    let store = env.open();
    let first = enable(&env, &store, dev(1), Preset::MyMachines);
    first.master_off(Actor::Ui).unwrap();
    drop(first);
    let guard = rotating_guard(&store);
    let refused = guard.master_on(Actor::Ui, &HOST_PK).unwrap_err();
    assert!(refused_after_rotate_id(&refused), "{refused}");
    assert_eq!(store.status(), StoreStatus::AttendedOnly);
    assert!(store.grants().is_empty(), "no grant");
}

/// §B.8.12: Rotate ID runs while the wizard's registration waits at its
/// dialog, on a home whose store is not bootstrapped yet. When the dialog
/// returns, `reg_start` is refused: nothing is bootstrapped and no grant can
/// follow.
#[test]
fn reg_start_whose_dialog_outlives_rotate_id_is_refused() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let guard = rotating_guard(&store);
    let Err(refused) = guard.reg_start(Actor::Ui, &d, false, true) else {
        panic!("reg_start ran after Rotate ID");
    };
    assert!(refused_after_rotate_id(&refused), "{refused}");
    assert_eq!(store.status(), StoreStatus::AttendedOnly);
    assert!(store.grant(&d).is_none(), "no grant");
}

/// An operation that reaches the guard after Rotate ID (from a connection
/// accepted before it, say) is refused: the registration started before it
/// cannot be finished, and neither master on, a new registration nor a grant
/// is possible until the next start.
#[test]
fn an_operation_after_rotate_id_is_refused() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let guard = env.guard(&store);
    guard.master_on(Actor::Cli, &HOST_PK).unwrap();
    let started = guard.reg_start(Actor::Cli, &d, false, true).unwrap();
    guard.rotate_id(Actor::Ui).unwrap();
    let finished = guard.reg_finish(
        Actor::Cli,
        &d,
        &started.reg_txn,
        &upload(),
        Preset::MyMachines,
        &waived(),
        true,
    );
    assert!(finished.is_err(), "the registration cannot be finished");
    let on = guard.master_on(Actor::Cli, &HOST_PK).unwrap_err();
    assert!(refused_after_rotate_id(&on), "{on}");
    let Err(again) = guard.reg_start(Actor::Cli, &d, false, true) else {
        panic!("reg_start ran after Rotate ID");
    };
    assert!(refused_after_rotate_id(&again), "{again}");
    let created = guard
        .create_grant(
            Actor::Cli,
            &d,
            Preset::MyMachines,
            &waived(),
            &upload(),
            false,
        )
        .unwrap_err();
    assert!(refused_after_rotate_id(&created), "{created}");
    assert_eq!(store.status(), StoreStatus::AttendedOnly);
    assert!(store.grants().is_empty(), "no grant");
}

// ------------------------------------------------------------------ a password change whose grant went

/// A dialog during which the device's grant is revoked on the same guard, as
/// another window or the command line would while a password change waits at
/// its re-authentication.
struct RevokeDuringDialog {
    guard: std::sync::OnceLock<std::sync::Weak<MutationGuard>>,
    device: DeviceId,
}

impl ReAuth for RevokeDuringDialog {
    fn reauthenticate(&self, _op: &str) -> Result<(), ReAuthError> {
        if let Some(guard) = self.guard.get().and_then(std::sync::Weak::upgrade) {
            guard.revoke(Actor::Cli, &self.device).unwrap();
        }
        Ok(())
    }
}

/// §B.8.7.3: a password change commits only to the grant it was asked for.
/// Its grant revoked while the change waits at its dialog, the change is
/// refused (no grant), and none is created in its place, even for a preset
/// that waives the attended precondition.
#[test]
fn a_password_change_whose_grant_went_creates_none() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    drop(enable(&env, &store, d, Preset::HeadlessBox));
    let reauth = Arc::new(RevokeDuringDialog {
        guard: std::sync::OnceLock::new(),
        device: d,
    });
    let guard = Arc::new(
        MutationGuard::new(
            store.clone(),
            reauth.clone(),
            Arc::new(NoSessionActivity),
            Arc::new(FixedFacts::linux()),
        )
        .with_server_setup_source(Arc::new(RandomServerSetupSource))
        .with_paired_devices(Arc::new(AllowAllPaired)),
    );
    reauth.guard.set(Arc::downgrade(&guard)).expect("set once");
    let created = |env: &Env| {
        env.log_events()
            .iter()
            .filter(|r| r.event == SessionEvent::GrantCreated)
            .count()
    };
    let before = created(&env);
    let refused = guard
        .set_password(Actor::Ui, &d, &[0xCD; 192], &GrantOptions::default(), false)
        .unwrap_err();
    assert_eq!(
        refused.to_string(),
        GuardError::from(StoreError::NoGrant).to_string()
    );
    assert!(store.grant(&d).is_none(), "no grant for the device");
    assert_eq!(created(&env), before, "no grant created after");
}

// ------------------------------------------- the outcome lines' walk at load

/// The second check of followups-b2, note 3: a fragment torn by a crash in
/// the middle of an append lies between the head and the genuine outcome line
/// (the next append linked to it): the outcome line still counts at the load,
/// and no "abandoned" line is added for the charge.
#[test]
fn qa_a_torn_line_before_a_genuine_outcome_line_still_counts() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    lim.charge(&d).unwrap();
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(env.paths.sessions_log())
            .unwrap();
        write!(f, "{{\"ts\":\"2026-12-07T").unwrap();
    }
    store.fail_next_write(WriteClass::Runtime);
    assert!(lim.settle(&d, Settle::Ok).is_err());
    drop((lim, g, store));
    let _store = env.open();
    let lines: Vec<_> = outcomes_of_last_charge(&env, &d)
        .into_iter()
        .map(|r| (r.event, r.reason))
        .collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
}

/// The second check of followups-b2, note 3: blank lines between the head
/// and the genuine outcome line are skipped by the walk.
#[test]
fn qa_blank_lines_before_a_genuine_outcome_line_still_count() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    lim.charge(&d).unwrap();
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(env.paths.sessions_log())
            .unwrap();
        write!(f, "\n\r\n\n").unwrap();
    }
    store.fail_next_write(WriteClass::Runtime);
    assert!(lim.settle(&d, Settle::Ok).is_err());
    drop((lim, g, store));
    let _store = env.open();
    let lines: Vec<_> = outcomes_of_last_charge(&env, &d)
        .into_iter()
        .map(|r| (r.event, r.reason))
        .collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
}
