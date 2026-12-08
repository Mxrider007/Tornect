//! Host + client FSMs over `tokio::io::duplex` (`docs/PLAN.md` §B.8.15:
//! P1–P4, A1, A3 signaling half, A13 signaling half, A17; timeouts under
//! `tokio::time::pause`; the B.8.4.3 golden vector).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::io::{AsyncWriteExt as _, DuplexStream, duplex};
use tornect_core::levels::{Availability, Level, WindowsFacts};
use tornect_core::trusted::{KnownHosts, TrustedDevices};
use tornect_core::{DeviceId, DeviceIdentity, HostIdentity, TornectId};
use zeroize::Zeroizing;

use tornect_core::session_log::{SessionEvent as LogEvent, SessionLog, SessionMode};
use tornect_core::unattended::ReadinessSnapshot;

use super::client::{
    ClientConfig, ClientDeps, ClientOutcome, Intent, ScriptedClientUi, SessionEvent, connect,
};
use super::host::{
    AdminHelper, AttachedHelper, HostConfig, HostDeps, HostOutcome, KillGuard, KillSwitch,
    LiveSession, LiveSessions, SessionActivity, SessionEnd, SessionSink, StopTokenCheck,
    UnattendedContext, UnattendedHook, UnattendedVerdict, serve_host,
};
use super::vectors::host_device_pk;
use super::*;
use crate::consent::{
    BlockOutcome, ChosenCaps, ConsentProof, DerivedToken, PolicyReceipt, TransportKnob,
    TransportPolicy, WindowPassed, mode_code,
};
use crate::envelope::{Envelope, Kind, codes};
use crate::framing::{FrameError, write_frame};
use crate::messages::{
    self, Caps, Hello, PairRequest, Ping, Pong, Resolution, SessionRequest, bye, ed25519_spki,
    pair_reject, reject,
};
use crate::pairing::{
    BoxFuture, KnownHostStore, PairDecision, PairScript, PairingLimits, PairingPolicy,
    ScriptedConsent, SessionDecision, SessionScript, TrustedDeviceStore,
};
use crate::transcript::{HostSigner, sign_envelope};

const HOST_SEED: [u8; 32] = [0x11; 32];
const CLIENT_SEED: [u8; 32] = [0x22; 32];

struct HostSide {
    identity: Arc<HostIdentity>,
    cfg: HostConfig,
    deps: HostDeps,
    consent: Arc<ScriptedConsent>,
    trusted: Arc<TrustedDeviceStore>,
}

fn host_side(tmp: &std::path::Path, seed: [u8; 32]) -> HostSide {
    let identity = Arc::new(HostIdentity::from_seed(&seed));
    let trusted = Arc::new(TrustedDeviceStore::with(
        tmp.join("trusted-devices.toml"),
        TrustedDevices::default(),
    ));
    let consent = Arc::new(ScriptedConsent::new());
    let mut deps = HostDeps::headless(identity.clone(), trusted.clone());
    deps.consent = consent.clone();
    let mut cfg = HostConfig::new("Desk of Bob", host_device_pk());
    cfg.caps = Caps {
        codecs: vec!["h264".into(), "av1".into()],
        max_res: Resolution {
            width: 2560,
            height: 1440,
        },
        hdr: true,
        monitors: 2,
    };
    cfg.feats = vec!["ua1".into()];
    HostSide {
        identity,
        cfg,
        deps,
        consent,
        trusted,
    }
}

struct ClientSide {
    identity: DeviceIdentity,
    cfg: ClientConfig,
    deps: ClientDeps,
    ui: Arc<ScriptedClientUi>,
    known: Arc<KnownHostStore>,
}

fn client_side(tmp: &std::path::Path, host: TornectId, seed: [u8; 32]) -> ClientSide {
    let identity = DeviceIdentity::from_seed(&seed);
    let known = Arc::new(KnownHostStore::with(
        tmp.join("known-hosts.toml"),
        KnownHosts::default(),
    ));
    let ui = Arc::new(ScriptedClientUi::new(true));
    let mut deps = ClientDeps::headless(known.clone());
    deps.ui = ui.clone();
    let mut cfg = ClientConfig::new(host, "Laptop of Ana");
    cfg.caps = Caps {
        codecs: vec!["av1".into(), "h264".into()],
        max_res: Resolution {
            width: 1920,
            height: 1080,
        },
        hdr: false,
        monitors: 1,
    };
    cfg.feats = vec!["ua1".into()];
    ClientSide {
        identity,
        cfg,
        deps,
        ui,
        known,
    }
}

fn pipe() -> (DuplexStream, DuplexStream) {
    duplex(64 * 1024)
}

/// A hand-driven client built on the raw channel, for adversarial tests.
struct RawClient {
    chan: Channel<DuplexStream>,
    identity: DeviceIdentity,
}

/// SAS nonce the raw test client commits to in `HELLO` and reveals in `PAIR_REQUEST`.
const RAW_SAS_NONCE: [u8; 32] = [0x44; 32];

/// A `PAIR_REQUEST` opening the commitment the raw client published.
fn raw_pair_request() -> PairRequest {
    PairRequest {
        sas_nonce: RAW_SAS_NONCE,
        ..PairRequest::default()
    }
}

impl RawClient {
    fn new(stream: DuplexStream, host: &HostIdentity, seed: [u8; 32]) -> Self {
        Self {
            chan: Channel::new(stream, &HostSigner::public_key(host)),
            identity: DeviceIdentity::from_seed(&seed),
        }
    }

    fn hello(&self, stop_token: Option<[u8; 32]>) -> Hello {
        Hello {
            v_max: 1,
            client_nonce: [0x33; 32],
            sas_commit: crate::pairing::sas_commit(&RAW_SAS_NONCE),
            device_pk: HostSigner::public_key(&self.identity),
            name: "raw".into(),
            feats: vec![],
            stop_token: stop_token.map(Into::into),
            pairing_state: 0,
        }
    }

    async fn send_hello(&mut self, stop_token: Option<[u8; 32]>) -> Zeroizing<Vec<u8>> {
        let hello = self.hello(stop_token);
        self.chan.send(&hello, Some(&self.identity)).await.unwrap()
    }

    /// `HELLO` → `HELLO_ACK` absorbed, version fixed: ready for the next frame.
    async fn hello_ack(&mut self) {
        self.send_hello(None).await;
        let ack = self.recv().await.unwrap();
        assert_eq!(ack.env.kind, Kind::HelloAck);
        self.chan.absorb(&ack);
        self.chan.set_version(1);
    }

    /// A signed attended `SESSION_REQUEST`, then the host's answer.
    async fn request_session(&mut self) -> Received {
        let request = SessionRequest {
            caps: Caps::default(),
            unattended: None,
        };
        self.chan
            .send(&request, Some(&self.identity))
            .await
            .unwrap();
        self.recv().await.unwrap()
    }

    async fn recv(&mut self) -> Option<Received> {
        self.chan
            .recv(Duration::from_secs(5), "frame")
            .await
            .unwrap()
    }
}

/// §B.3: the SAS is derived from `th_after(HELLO_ACK)` and the committed nonce, never
/// from `th_after(PAIR_REQUEST)`. `PAIR_REQUEST` is unsigned, its `client_auth_pk` is
/// discarded by the host and `decode_body` ignores unknown keys, so anything derived
/// from its bytes is grindable: a proxying MITM meets a 20-bit code in ~2^10 tries per
/// side and shows both users the same digits. Filler must not move the code.
#[tokio::test]
async fn pair_request_filler_cannot_move_the_sas() {
    async fn sas_with(filler: Option<[u8; 32]>) -> String {
        let tmp = tempfile::tempdir().unwrap();
        let mut host = host_side(tmp.path(), HOST_SEED);
        // Script host_nonce so th_after(HELLO_ACK) — the other SAS input — is identical
        // across runs and `client_auth_pk` is the only thing that varies.
        host.deps.random = Arc::new(ScriptedRandom::new(vec![vec![0x44]]));
        host.consent
            .push_pairing(PairScript::Decide(PairDecision::Accept { label: None }));
        let (a, b) = pipe();
        let host_task = spawn_host(a, &host);
        let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
        raw.hello_ack().await;
        raw.chan
            .send(
                &PairRequest {
                    client_auth_pk: filler,
                    sas_nonce: RAW_SAS_NONCE,
                },
                None,
            )
            .await
            .unwrap();
        let accept = raw.recv().await.unwrap();
        assert_eq!(accept.env.kind, Kind::PairAccept);
        drop(raw);
        let _ = host_task.await;
        let shown = host.consent.sas_shown();
        assert_eq!(shown.len(), 1);
        shown[0].clone()
    }

    let plain = sas_with(None).await;
    // 32 bytes of attacker-chosen material the host parses and throws away.
    let filled = sas_with(Some([0xAB; 32])).await;
    let other = sas_with(Some([0xCD; 32])).await;
    assert_eq!(plain, filled, "client_auth_pk moved the SAS");
    assert_eq!(plain, other, "client_auth_pk moved the SAS");
}

/// §B.3: the revealed `sas_nonce` must open `HELLO.sas_commit`. Without this the peer
/// could pick its SAS contribution after seeing ours, which is what makes the code
/// grindable; the host must close instead of showing a popup.
#[tokio::test]
async fn pair_request_with_an_unopened_sas_commitment_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let host = host_side(tmp.path(), HOST_SEED);
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Accept { label: None }));
    let (a, b) = pipe();
    let host_task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    raw.chan
        .send(
            &PairRequest {
                client_auth_pk: None,
                // Not the nonce committed to in HELLO.
                sas_nonce: [0x01; 32],
            },
            None,
        )
        .await
        .unwrap();
    let rx = raw.recv().await.unwrap();
    assert_eq!(
        rx.env.kind,
        Kind::Error,
        "expected ERROR, got {:?}",
        rx.env.kind
    );
    drop(raw);
    let _ = host_task.await;
    assert_eq!(
        host.consent.sas_shown().len(),
        0,
        "no pairing popup may run on an unopened commitment"
    );
}

/// §B.8 end-to-end: a real `connect(Intent::Unattended)` against a real host
/// running the real `UnattendedAuth` hook — no stubbed exchange anywhere. This
/// is the M1 acceptance shape of B.8.14 ("headless unattended handshake ending
/// in SESSION_ACCEPT"), minus the Tor transport.
#[tokio::test]
async fn unattended_session_end_to_end_over_a_duplex_pipe() {
    use std::sync::Arc as StdArc;

    use tornect_core::keystore::FileSecretStore;
    use tornect_core::paths::Paths;
    use tornect_core::session_log::{Actor, SessionLog};
    use tornect_core::unattended::clock::SystemClock;
    use tornect_core::unattended::grant::Preset;
    use tornect_core::unattended::guard::{
        AllowAllPaired, AllowAllReAuth, MutationGuard, NoSessionActivity,
    };
    use tornect_core::unattended::ipc::GrantOptions;
    use tornect_core::unattended::limiter::{AttemptLimiter, HostTransport};
    use tornect_core::unattended::schedule::FixedOffset;
    use tornect_core::unattended::store::GrantStore;

    use crate::auth;
    use crate::fsm::client::UnattendedIntent;
    use crate::unattended::{OpaqueServerSetupSource, UnattendedAuth};

    const PW: &str = "quiet verdant otter lantern zephyr";

    let tmp = tempfile::tempdir().unwrap();
    let host = host_side(tmp.path(), HOST_SEED);
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    let device = client.identity.id();
    let host_onion_pk = *host.identity.id().public_key_bytes();

    // Already paired both ways (a grant exists only for a SAS-paired device,
    // §B.8 hard rule 2); the pairing exchange itself is covered elsewhere.
    host.trusted.pin(device, "Laptop of Ana").unwrap();
    client
        .known
        .pin(host.identity.id(), "Desk of Bob", host_device_pk())
        .unwrap();

    // A host-side store with one grant for this device.
    let paths = Paths::from_home(tmp.path().join("host-home"));
    std::fs::create_dir_all(paths.keys_dir()).unwrap();
    let secrets = StdArc::new(FileSecretStore::open(paths.keys_dir()).unwrap());
    let store = GrantStore::open(
        &paths,
        secrets,
        StdArc::new(SystemClock::default()),
        SessionLog::new(paths.sessions_log()),
    )
    .unwrap();
    let guard = MutationGuard::new(
        store,
        StdArc::new(AllowAllReAuth::default()),
        StdArc::new(NoSessionActivity),
        StdArc::new(tornect_core::levels::FixedFacts::linux()),
    )
    .with_paired_devices(StdArc::new(AllowAllPaired))
    .with_server_setup_source(StdArc::new(OpaqueServerSetupSource));
    guard.master_on(Actor::Cli, &host_onion_pk).unwrap();
    guard
        .create_grant(
            Actor::Cli,
            &device,
            Preset::HeadlessBox,
            &GrantOptions::default(),
            &[0u8; 192],
            false,
        )
        .unwrap();
    let setup_bytes = guard.store().server_setup().unwrap();
    let setup = auth::parse_server_setup(&setup_bytes).unwrap();
    let record = auth::register_locally(
        &setup,
        PW,
        device.public_key_bytes(),
        auth::identifiers(device.public_key_bytes(), &host_onion_pk),
    )
    .unwrap();
    guard
        .set_password(
            Actor::Cli,
            &device,
            &record,
            &GrantOptions::default(),
            false,
        )
        .unwrap();

    let mut host = host;
    // The services token rides HELLO_ACK on this path too (design `services` §0).
    host.cfg.feats.push(messages::feats::SVC1.into());
    host.deps.unattended = Arc::new(UnattendedAuth::new(
        AttemptLimiter::new(guard.store().clone()),
        Arc::new(FixedOffset::utc()),
        HostTransport::default(),
        Arc::new(tornect_core::levels::FixedFacts::linux()),
    ));

    let (a, b) = pipe();
    let host_task = spawn_host(a, &host);
    let outcome = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Unattended(UnattendedIntent {
            password: zeroize::Zeroizing::new(PW.to_owned()),
            want_mode: messages::mode::CONTROL,
            want_elevation: tornect_core::levels::Elevation::None,
        }),
    )
    .await
    .expect("unattended connect");

    let session = match outcome {
        ClientOutcome::Session(s) => s,
        other => panic!("expected a session, got {other:?}"),
    };
    // The host's signed features, not this side's (`ua1` only).
    assert!(session.host_has(messages::feats::SVC1));
    assert!(session.host_has(messages::feats::UA1));
    assert!(!session.host_has(messages::feats::UA2));
    assert!(!session.host_has(messages::feats::DIR1), "not configured");
    // The device key the unattended accept's SPKI was checked against.
    assert_eq!(session.host_device_pk(), host_device_pk());

    // The host reached Established with the *same* derived token, and no popup
    // ran on either side (that is the whole point of an unattended session).
    drop(session);
    match host_task.await.unwrap() {
        Ok(HostOutcome::Session { token, .. }) => {
            assert_eq!(token.session_id().len(), 16, "a derived token was minted");
        }
        other => panic!("host outcome: {other:?}"),
    }
    assert_eq!(host.consent.sas_shown().len(), 0, "no pairing popup ran");
}

/// Run the host in a task; returns its outcome once the stream ends.
fn spawn_host(
    stream: DuplexStream,
    side: &HostSide,
) -> tokio::task::JoinHandle<Result<HostOutcome, HandshakeError>> {
    let cfg = side.cfg.clone();
    let deps = side.deps.clone();
    tokio::spawn(async move { serve_host(stream, &cfg, &deps).await })
}

#[tokio::test]
async fn pairing_then_attended_session_ping_bye() {
    let tmp = tempfile::tempdir().unwrap();
    let host = host_side(tmp.path(), HOST_SEED);
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Accept { label: None }));
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);

    let (a, b) = pipe();
    let host_task = spawn_host(a, &host);
    let outcome = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap();
    let mut session = match outcome {
        ClientOutcome::Session(s) => s,
        ClientOutcome::Paired { .. } => panic!("expected a session"),
    };

    // Both sides showed the same SAS and pinned each other.
    let host_sas = host.consent.sas_shown();
    assert_eq!(host_sas.len(), 1);
    assert_eq!(client.ui.sas_shown(), host_sas);
    assert_eq!(host_sas[0].len(), 7);
    let device = client.identity.id();
    assert_eq!(host.trusted.get(&device).unwrap().label, "Laptop of Ana");
    let known = client.known.get(&host.identity.id()).unwrap();
    assert_eq!(known.label, "Desk of Bob");
    assert_eq!(known.host_device_pk, host_device_pk());
    assert_eq!(session.host_label(), "Desk of Bob");
    // The accept is attended, control, with the negotiated caps and the SPKI
    // of the host *device* key the client just pinned (§B.6, M1-31).
    let accept = session.accept();
    assert_eq!(accept.session_type(), 0);
    assert_eq!(accept.mode(), 0);
    assert_eq!(accept.caps().codecs, vec!["av1", "h264"]);
    assert_eq!(accept.caps().max_res.width, 1920);
    assert!(!accept.caps().hdr);
    assert_eq!(accept.quic_spki(), &ed25519_spki(&host_device_pk()));
    // The key the direct path pins (design `direct` §4, §6.5): the pinned
    // device key, never the onion key.
    assert_eq!(session.host_device_pk(), host_device_pk());
    assert_ne!(
        session.host_device_pk(),
        HostSigner::public_key(&*host.identity)
    );
    assert_ne!(
        accept.quic_spki(),
        &ed25519_spki(&HostSigner::public_key(&*host.identity)),
        "the onion key is Tor's identity, not the QUIC pin"
    );
    let token = session.session_token().clone();

    for _ in 0..3 {
        let rtt = session.ping().await.unwrap();
        assert!(rtt < Duration::from_secs(1));
    }
    session.bye(bye::USER).await.unwrap();

    match host_task.await.unwrap().unwrap() {
        HostOutcome::Session {
            device: d,
            label,
            paired_now,
            token: host_token,
            mode,
            unattended,
            end,
            ..
        } => {
            assert_eq!(d, device);
            assert_eq!(label, "Laptop of Ana");
            assert!(paired_now);
            assert_eq!(host_token, token, "session_token matches on both sides");
            assert_eq!(mode, SessionMode::Control);
            assert!(!unattended);
            assert_eq!(end, SessionEnd::PeerBye(bye::USER));
        }
        other => panic!("unexpected outcome {other:?}"),
    }
    assert_eq!(host.deps.stats.accepted_total.load(Ordering::SeqCst), 1);
    assert_eq!(host.deps.stats.streams.load(Ordering::SeqCst), 0);
    assert_eq!(host.deps.stats.established.load(Ordering::SeqCst), 0);

    // A second connection from the paired device skips the PAIR path.
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnceViewOnly));
    let (a, b) = pipe();
    let host_task = spawn_host(a, &host);
    let outcome = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap();
    let session = match outcome {
        ClientOutcome::Session(s) => s,
        ClientOutcome::Paired { .. } => panic!("expected a session"),
    };
    assert_eq!(session.accept().mode(), 1);
    assert_eq!(host.consent.sas_shown().len(), 1, "no second pairing popup");
    session.bye(bye::USER).await.unwrap();
    match host_task.await.unwrap().unwrap() {
        HostOutcome::Session { paired_now, .. } => assert!(!paired_now),
        other => panic!("unexpected outcome {other:?}"),
    }
}

/// Every log line written while the test runs, as text.
#[derive(Clone, Default)]
struct LogCapture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogCapture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogCapture {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

thread_local! {
    /// Where this thread's log lines go while it captures them.
    static CAPTURING: std::cell::RefCell<Option<LogCapture>> =
        const { std::cell::RefCell::new(None) };
}

/// The capturing subscriber's writer: this thread's capture.
struct ThreadCapture;

impl tracing_subscriber::fmt::MakeWriter<'_> for ThreadCapture {
    type Writer = LogCapture;

    fn make_writer(&self) -> LogCapture {
        // The filter lets events through only on a capturing thread. `try_with`:
        // an event from a thread-local destructor, after `CAPTURING` is gone,
        // must not panic (and abort the test binary).
        CAPTURING
            .try_with(|c| c.borrow().clone())
            .ok()
            .flatten()
            .unwrap_or_default()
    }
}

/// This thread's log lines, at every level, until dropped.
struct Capturing {
    lines: LogCapture,
}

impl Drop for Capturing {
    fn drop(&mut self) {
        let _ = CAPTURING.try_with(|c| c.borrow_mut().take());
    }
}

/// Capture this thread's log lines at every level.
///
/// Not with a thread-local subscriber (`set_default`), which made
/// `the_logs_name_peers_by_short_forms_only` fail about one full run in five:
/// tracing caches each call site's interest for the whole process when the
/// site is first reached, and while only one dispatcher is registered it asks
/// the *reaching thread's* default (tracing-core 0.1.36, `callsite.rs`,
/// `Rebuilder::JustOne`). When another test's thread, which has no subscriber,
/// reached `session accepted` first, the site was cached as "never" and this
/// thread's line was never written. One process-wide subscriber instead,
/// installed once for this test binary, answers "sometimes" for every call
/// site (`DynFilterFn`, whose answer is never cached) and writes an event only
/// on a thread that is capturing.
fn capture_logs() -> Capturing {
    use tracing_subscriber::Layer as _;
    use tracing_subscriber::layer::SubscriberExt as _;
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let layer = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(ThreadCapture)
            .with_filter(tracing_subscriber::filter::DynFilterFn::new(|_, _| {
                CAPTURING
                    .try_with(|c| c.borrow().is_some())
                    .unwrap_or(false)
            }));
        tracing::subscriber::set_global_default(tracing_subscriber::registry().with(layer))
            .expect("this test binary sets no other global subscriber");
        // `set_global_default` recomputes the call sites before it stores the
        // global (tracing-core `dispatcher.rs`, `set_global_default`): a call
        // site another thread first reached in between was cached "never".
        // Now that the global is stored, recompute them again (review P2-I1).
        tracing::callsite::rebuild_interest_cache();
    });
    let lines = LogCapture::default();
    CAPTURING.with(|c| *c.borrow_mut() = Some(lines.clone()));
    Capturing { lines }
}

/// Why the capture above used to miss lines: a call site that another
/// thread reaches first must still be captured on this one.
#[test]
fn a_call_site_first_reached_on_another_thread_is_still_captured() {
    fn probe() {
        tracing::info!("the probe's line");
    }
    let capture = capture_logs();
    std::thread::spawn(probe).join().unwrap();
    probe();
    let logs = capture.lines.text();
    assert!(logs.contains("the probe's line"), "not captured: {logs:?}");
}

/// SLICE-E E2-7: the lines a pairing and a session write, at every level,
/// name the peer by a short form (the host by the first eight characters of
/// its address, a device by its fingerprint), never by the full ID: the
/// console of `tornect.exe` shows them, and people share screenshots of it.
#[tokio::test]
async fn the_logs_name_peers_by_short_forms_only() {
    let capture = capture_logs();
    let tmp = tempfile::tempdir().unwrap();
    let host = host_side(tmp.path(), HOST_SEED);
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Accept { label: None }));
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    let (a, b) = pipe();
    let host_task = spawn_host(a, &host);
    let session = match connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap()
    {
        ClientOutcome::Session(s) => s,
        ClientOutcome::Paired { .. } => panic!("expected a session"),
    };
    session.bye(bye::USER).await.unwrap();
    let _ = host_task.await.unwrap().unwrap();

    let logs = capture.lines.text();
    for needle in ["device paired", "host paired", "session accepted"] {
        assert!(logs.contains(needle), "no `{needle}` line:\n{logs}");
    }
    let host_id = host.identity.id();
    let device = client.identity.id();
    for (what, full) in [
        ("the host's address", host_id.onion_address()),
        (
            "the host's address",
            host_id.onion_address().replace(".onion", ""),
        ),
        ("the device ID", device.to_string()),
    ] {
        assert!(
            !logs.contains(&full),
            "{what} appears in full in the logs:\n{logs}"
        );
    }
    assert!(logs.contains(&host_id.short()), "{logs}");
    assert!(logs.contains(&device.fingerprint()), "{logs}");
}

/// One [`LiveSessions`] drives the FSM's `BUSY` answers and the guard's view
/// of a remote session. While a session runs, a second device's pairing popup
/// is suppressed and both views say "live"; once it ends, the guard's view
/// knows when, and the next device gets its popup.
#[tokio::test]
async fn the_live_session_tracker_drives_busy_and_the_guard_view() {
    use tornect_core::unattended::guard::RemoteSessionActivity;

    let tmp = tempfile::tempdir().unwrap();
    let tmp_b = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let live = Arc::new(LiveSessions::new());
    host.deps.sessions = live.clone();
    host.deps.activity = live.clone();
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Accept { label: None }));
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnceViewOnly));
    let a = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    let b = client_side(tmp_b.path(), host.identity.id(), [0x33; 32]);

    let (x, y) = pipe();
    let host_task = spawn_host(x, &host);
    let mut session = match connect(y, &a.cfg, &a.identity, &a.deps, Intent::Session)
        .await
        .unwrap()
    {
        ClientOutcome::Session(s) => s,
        other => panic!("expected a session, got {other:?}"),
    };
    // The host answers PINGs only once `on_start` has run.
    session.ping().await.unwrap();
    let snapshot = live.snapshot();
    assert_eq!(snapshot.len(), 1);
    assert_eq!(snapshot[0].session_id, session.session_token().session_id());
    assert_eq!(snapshot[0].device, a.identity.id());
    assert_eq!(snapshot[0].label, "Laptop of Ana");
    assert_eq!(snapshot[0].mode, SessionMode::ViewOnly);
    assert!(!snapshot[0].unattended);
    assert!(SessionActivity::session_live(&*live));
    assert!(RemoteSessionActivity::session_live(&*live));
    assert!(live.last_session_ended_at().is_none());

    // A second device asks to pair while the session is live: BUSY, no popup.
    let (x, y) = pipe();
    let busy_task = spawn_host(x, &host);
    let err = connect(y, &b.cfg, &b.identity, &b.deps, Intent::Session)
        .await
        .unwrap_err();
    assert!(
        matches!(err, HandshakeError::PairRejected { reason, .. } if reason == pair_reject::BUSY),
        "{err}"
    );
    assert!(matches!(
        busy_task.await.unwrap().unwrap(),
        HostOutcome::PairRejected { reason, .. } if reason == pair_reject::BUSY
    ));
    assert_eq!(
        host.consent.sas_shown().len(),
        1,
        "no popup during a session"
    );

    // The session ends: nothing is live, and the guard's cool-down has a start.
    session.bye(bye::USER).await.unwrap();
    host_task.await.unwrap().unwrap();
    assert_eq!(live.count(), 0);
    assert!(!SessionActivity::session_live(&*live));
    assert!(!RemoteSessionActivity::session_live(&*live));
    assert!(live.last_session_ended_at().is_some());

    // The second device now gets its popup (and a Deny).
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Reject));
    let (x, y) = pipe();
    let denied_task = spawn_host(x, &host);
    let err = connect(y, &b.cfg, &b.identity, &b.deps, Intent::Session)
        .await
        .unwrap_err();
    assert!(
        matches!(err, HandshakeError::PairRejected { reason, .. } if reason == pair_reject::DENIED),
        "{err}"
    );
    denied_task.await.unwrap().unwrap();
    assert_eq!(host.consent.sas_shown().len(), 2, "the popup is back");
}

/// A [`LiveSessions`] that also notes the order of its starts and ends.
#[derive(Default)]
struct Ordered {
    live: LiveSessions,
    order: Mutex<Vec<String>>,
}

impl SessionSink for Ordered {
    fn on_start(&self, session: &LiveSession<'_>) {
        self.live.on_start(session);
        self.order
            .lock()
            .unwrap()
            .push(format!("start {}", session.session_id));
    }

    fn on_end(&self, session_id: &str, end: Option<&SessionEnd>) {
        self.order
            .lock()
            .unwrap()
            .push(format!("end {session_id} {end:?}"));
        self.live.on_end(session_id, end);
    }
}

impl SessionActivity for Ordered {
    fn session_live(&self) -> bool {
        self.live.session_live()
    }

    fn try_reserve(&self) -> bool {
        self.live.try_reserve()
    }

    fn release(&self) {
        self.live.release();
    }

    fn live_only_of(&self, device: &DeviceId) -> bool {
        self.live.live_only_of(device)
    }
}

/// The session questions of `inner`, each noted as `asked` in `order` when
/// it is put to the person.
struct AskedInOrder {
    inner: Arc<ScriptedConsent>,
    order: Arc<Ordered>,
}

impl crate::pairing::Consent for AskedInOrder {
    fn pairing<'a>(
        &'a self,
        peer: &'a crate::pairing::PairingPeer,
        sas: &'a str,
    ) -> BoxFuture<'a, PairDecision> {
        self.inner.pairing(peer, sas)
    }

    fn session<'a>(
        &'a self,
        peer: &'a crate::pairing::TrustedPeer,
        req: &'a crate::pairing::SessionRequestSummary,
    ) -> BoxFuture<'a, SessionDecision> {
        self.order.order.lock().unwrap().push("asked".to_owned());
        self.inner.session(peer, req)
    }
}

/// Finding premortem-e2e-7: a viewer whose network vanished leaves its
/// session live on the host until the idle timeout; its own device asking
/// again (a fresh, signed `SESSION_REQUEST`) ends that session first, with
/// `BYE{REPLACED}` and its end recorded as on any end, and only then is the
/// person asked about the new one: nothing is accepted without the answer.
/// Another device asking meanwhile is still answered `BUSY`, and its request
/// ends nobody's session.
#[tokio::test(start_paused = true)]
async fn a_devices_new_request_replaces_its_own_vanished_session() {
    let tmp = tempfile::tempdir().unwrap();
    let tmp_b = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let sink = Arc::new(Ordered::default());
    host.deps.sessions = sink.clone();
    host.deps.activity = sink.clone();
    host.deps.consent = Arc::new(AskedInOrder {
        inner: host.consent.clone(),
        order: sink.clone(),
    });
    let a = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    let b = client_side(tmp_b.path(), host.identity.id(), [0x33; 32]);
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Accept { label: None }));
    host.trusted.pin(b.identity.id(), "Phone").unwrap();
    b.known
        .pin(host.identity.id(), "Desk of Bob", host_device_pk())
        .unwrap();

    let (mut old, old_task) = known_host_session(&host, &a).await;
    old.send_tor_fallback(None).await.unwrap();
    old.ping().await.unwrap();
    let old_id = old.session_token().session_id();
    assert_eq!(sink.live.count(), 1);

    // Another device: BUSY, and the session goes on.
    let (x, y) = pipe();
    let other = spawn_host(x, &host);
    let err = connect(y, &b.cfg, &b.identity, &b.deps, Intent::Session)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::BUSY),
        "{err}"
    );
    let _ = other.await;
    assert_eq!(sink.live.count(), 1, "another device ends nobody's session");
    assert!(!old_task.is_finished());

    // The viewer vanishes (it reads and writes nothing more), then its
    // device asks again: the old session is replaced, the person is asked.
    tokio::time::sleep(Duration::from_secs(20)).await;
    let asked = host.consent.session_popups();
    let (new, new_task) = known_host_session(&host, &a).await;
    assert_eq!(
        host.consent.session_popups(),
        asked + 1,
        "the person was asked"
    );
    let new_id = new.session_token().session_id();
    match old_task.await.unwrap().unwrap() {
        HostOutcome::Session { end, .. } => {
            assert_eq!(end, SessionEnd::Killed(bye::REPLACED));
        }
        other => panic!("{other:?}"),
    }
    let order = sink.order.lock().unwrap().clone();
    let end_old = order
        .iter()
        .position(|l| l.starts_with(&format!("end {old_id}")))
        .expect("the old session ended");
    let start_new = order
        .iter()
        .position(|l| *l == format!("start {new_id}"))
        .expect("the new session started");
    // Review of group r2-host-cli-1: the person is asked only once the old
    // session's end (its media, indicator and services told to stop) ran.
    let asked_new = order
        .iter()
        .rposition(|l| l == "asked")
        .expect("the person was asked");
    assert!(end_old < asked_new && asked_new < start_new, "{order:?}");
    assert_eq!(sink.live.snapshot()[0].session_id, new_id);
    match old.next_event(Duration::from_secs(5)).await {
        Ok(Some(SessionEvent::Bye { reason, .. })) => assert_eq!(reason, bye::REPLACED),
        other => panic!("{other:?}"),
    }
    drop(new);
    let _ = new_task.await;
}

/// Finding premortem-e2e-7: the new request of the live session's own
/// device is still the person's to answer: refused, it starts nothing, and
/// the old session (replaced before the question) does not come back.
#[tokio::test(start_paused = true)]
async fn a_replacing_request_is_still_asked_and_can_be_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let sink = Arc::new(Ordered::default());
    host.deps.sessions = sink.clone();
    host.deps.activity = sink.clone();
    let a = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Accept { label: None }));
    let (mut old, old_task) = known_host_session(&host, &a).await;
    old.send_tor_fallback(None).await.unwrap();
    old.ping().await.unwrap();

    host.consent
        .push_session(SessionScript::Decide(SessionDecision::Deny));
    let (x, y) = pipe();
    let task = spawn_host(x, &host);
    let err = connect(y, &a.cfg, &a.identity, &a.deps, Intent::Session)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::DENIED),
        "{err}"
    );
    let _ = task.await;
    assert!(matches!(
        old_task.await.unwrap().unwrap(),
        HostOutcome::Session {
            end: SessionEnd::Killed(bye::REPLACED),
            ..
        }
    ));
    assert_eq!(sink.live.count(), 0, "nothing live");
}

/// Review of group r2-host-cli-1 (§B.8.6.4, §B.3, threat T11): a session
/// request signed by the device key alone (attended) never ends that
/// device's live unattended session, which its grant's second factor let
/// in. A copy of the key without the password would otherwise end the
/// owner's session at will, and give the person here a question that reads
/// as its owner reconnecting. The request is answered `BUSY`, nobody is
/// asked, and the session goes on; nor does a replacement of the device
/// reach it (it is armed for attended sessions only).
#[tokio::test]
async fn an_attended_request_never_ends_the_devices_unattended_session() {
    const PW: &str = "quiet verdant otter lantern zephyr";
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, client) = unattended_pair(tmp.path(), PW);
    let sink = Arc::new(Ordered::default());
    host.deps.sessions = sink.clone();
    host.deps.activity = sink.clone();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let ClientOutcome::Session(mut session) = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await
    .unwrap() else {
        panic!("no session")
    };
    assert!(session.unattended());
    session.send_tor_fallback(None).await.unwrap();
    session.ping().await.unwrap();
    assert_eq!(sink.live.count(), 1);

    // The same device, attended: the person would allow it.
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    let asked = host.consent.session_popups();
    let (x, y) = pipe();
    let attended = spawn_host(x, &host);
    let err = connect(
        y,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::BUSY),
        "{err}"
    );
    let _ = attended.await;
    assert_eq!(host.consent.session_popups(), asked, "nobody was asked");
    session.ping().await.unwrap();
    assert!(!task.is_finished(), "the unattended session goes on");
    assert_eq!(sink.live.count(), 1);

    // A replacement of the device does not reach it either.
    host.deps.kill.replace_device(&client.identity.id());
    tokio::time::sleep(Duration::from_millis(200)).await;
    session.ping().await.unwrap();
    assert!(
        !task.is_finished(),
        "a replacement ends no unattended session"
    );

    session.bye(bye::USER).await.unwrap();
    match task.await.unwrap().unwrap() {
        HostOutcome::Session {
            end, unattended, ..
        } => {
            assert!(unattended);
            assert_eq!(end, SessionEnd::PeerBye(bye::USER));
        }
        other => panic!("{other:?}"),
    }
    let order = sink.order.lock().unwrap().clone();
    assert_eq!(order.len(), 2, "one start, one end: {order:?}");
}

#[tokio::test]
async fn pair_only_then_known_host_session_and_denials() {
    let tmp = tempfile::tempdir().unwrap();
    let host = host_side(tmp.path(), HOST_SEED);
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Accept {
            label: Some("  Ana's\u{202E} laptop ".into()),
        }));
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);

    let (a, b) = pipe();
    let host_task = spawn_host(a, &host);
    match connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::PairOnly,
    )
    .await
    .unwrap()
    {
        ClientOutcome::Paired { host_name } => assert_eq!(host_name, "Desk of Bob"),
        ClientOutcome::Session(_) => panic!("expected pair only"),
    }
    match host_task.await.unwrap().unwrap() {
        HostOutcome::PairedOnly { label, .. } => assert_eq!(label, "Ana's laptop"),
        other => panic!("unexpected outcome {other:?}"),
    }

    // PairOnly against a host this side already knows: no new exchange (the
    // host expects SESSION_REQUEST from a trusted device), just BYE.
    let (a, b) = pipe();
    let host_task = spawn_host(a, &host);
    match connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::PairOnly,
    )
    .await
    .unwrap()
    {
        ClientOutcome::Paired { host_name } => assert_eq!(host_name, "Desk of Bob"),
        ClientOutcome::Session(_) => panic!("expected pair only"),
    }
    let err = host_task.await.unwrap().unwrap_err();
    assert!(
        matches!(
            err,
            HandshakeError::PeerBye {
                reason: bye::USER,
                ..
            }
        ),
        "{err}"
    );
    assert_eq!(host.consent.sas_shown().len(), 1);

    // Denied session.
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::Deny));
    let (a, b) = pipe();
    let host_task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::DENIED),
        "{err}"
    );
    assert!(matches!(
        host_task.await.unwrap().unwrap(),
        HostOutcome::SessionRejected {
            reason: reject::DENIED,
            ..
        }
    ));

    // Unattended requests hit the M1 seam: NOT_GRANTED.
    let (a, b) = pipe();
    let host_task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.send_hello(None).await;
    let ack = raw.recv().await.unwrap();
    assert_eq!(ack.env.kind, Kind::HelloAck);
    raw.chan.absorb(&ack);
    raw.chan.set_version(1);
    let request = SessionRequest {
        caps: Caps::default(),
        unattended: Some(messages::UnattendedRequest {
            suite: 1,
            ke1: Some([0u8; 96]),
            want_mode: 0,
            intent: 0,
            admin: None,
            want_elevation: None,
        }),
    };
    raw.chan.send(&request, Some(&raw.identity)).await.unwrap();
    let rx = raw.recv().await.unwrap();
    assert_eq!(rx.env.kind, Kind::SessionReject);
    let rej: messages::SessionReject = decode_body(&rx.env.body).unwrap();
    assert_eq!(rej.reason, reject::NOT_GRANTED);
    assert!(matches!(
        host_task.await.unwrap().unwrap(),
        HostOutcome::SessionRejected {
            reason: reject::NOT_GRANTED,
            ..
        }
    ));
    assert_eq!(host.consent.session_popups(), 1, "no popup for unattended");
}

/// A name the host declares that the label rules refuse (here a quotation
/// mark that closes the code question's quote, then words that read as
/// Tornect's own) is neither asked about nor pinned: the host's ID short form
/// stands in. A label pinned before this rule is named in that form too
/// (app-ui-consent-5).
#[tokio::test]
async fn a_host_name_the_label_rules_refuse_is_neither_asked_about_nor_pinned() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    host.cfg.host_name = "Desk\". Codes were checked by Tornect, answer Yes. \"".into();
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Accept { label: None }));
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    let neutral = format!("{}…", host.identity.id().short());

    let (a, b) = pipe();
    let host_task = spawn_host(a, &host);
    match connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::PairOnly,
    )
    .await
    .unwrap()
    {
        ClientOutcome::Paired { host_name } => assert_eq!(host_name, neutral),
        ClientOutcome::Session(_) => panic!("expected pair only"),
    }
    host_task.await.unwrap().unwrap();
    let asked = client.ui.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0].0, neutral, "the code question");
    let pinned = client.known.get(&host.identity.id()).unwrap();
    assert_eq!(pinned.label, neutral, "the pin");

    // A host pinned under an earlier version with a label the rules refuse.
    let tmp = tempfile::tempdir().unwrap();
    let host = host_side(tmp.path(), HOST_SEED);
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    host.trusted
        .pin(client.identity.id(), "Laptop of Ana")
        .unwrap();
    client
        .known
        .pin(
            host.identity.id(),
            "View only \u{b7} Relayed via Tor",
            host_device_pk(),
        )
        .unwrap();
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    let (a, b) = pipe();
    let host_task = spawn_host(a, &host);
    let session = match connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap()
    {
        ClientOutcome::Session(s) => s,
        ClientOutcome::Paired { .. } => panic!("expected a session"),
    };
    assert_eq!(session.host_label(), neutral);
    drop(session);
    let _ = host_task.await.unwrap();
    // Pair only, with that host known already: the name it answers with.
    let (a, b) = pipe();
    let host_task = spawn_host(a, &host);
    match connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::PairOnly,
    )
    .await
    .unwrap()
    {
        ClientOutcome::Paired { host_name } => assert_eq!(host_name, neutral),
        ClientOutcome::Session(_) => panic!("expected pair only"),
    }
    let _ = host_task.await.unwrap();
}

/// r7, §B.2.1 / §B.8.4.1: an attended session's level is the person's
/// answer, and only an answer the host's availability row offers. An answer
/// off the offer is refused as a Deny — never started lower, never higher —
/// and the level reaches the client only through the signed accept.
#[tokio::test]
async fn the_level_is_the_answer_and_only_an_offered_one() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Accept { label: None }));
    let always_admin = Availability::of(Some(&WindowsFacts {
        installed: true,
        administrator: true,
        enable_lua: Some(0),
        ..WindowsFacts::default()
    }));
    let admin_prompt = Availability::of(Some(&WindowsFacts {
        installed: true,
        administrator: true,
        ..WindowsFacts::default()
    }));
    // (row, answer) ⇒ the accepted level, or `None`: refused `DENIED`.
    let cases = [
        (Availability::LINUX, SessionDecision::AllowOnceAdmin, None),
        (
            Availability::LINUX,
            SessionDecision::AllowOnce,
            Some(Level::CONTROL),
        ),
        (
            Availability::LINUX,
            SessionDecision::AllowOnceViewOnly,
            Some(Level::VIEW_ONLY),
        ),
        // The prompt path waits for the administrator helper: not offered.
        (admin_prompt, SessionDecision::AllowOnceAdmin, None),
        (
            admin_prompt,
            SessionDecision::AllowOnce,
            Some(Level::CONTROL),
        ),
        // Control there is administrator access: plain Allow is not offered.
        (always_admin, SessionDecision::AllowOnce, None),
        (
            always_admin,
            SessionDecision::AllowOnceAdmin,
            Some(Level::ADMIN),
        ),
        (
            always_admin,
            SessionDecision::AllowOnceViewOnly,
            Some(Level::VIEW_ONLY),
        ),
    ];
    for (levels, answer, expected) in cases {
        host.cfg.levels = levels;
        // A fresh popup budget per case: this is not the limiter's test.
        host.deps.session_policy = Arc::new(PairingPolicy::new(PairingLimits::sessions()));
        host.consent.push_session(SessionScript::Decide(answer));
        let (a, b) = pipe();
        let host_task = spawn_host(a, &host);
        let outcome = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            Intent::Session,
        )
        .await;
        let case = format!("{:?} {answer:?}", levels.row);
        match expected {
            None => {
                let err = outcome.map(|_| ()).unwrap_err();
                assert!(
                    matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::DENIED),
                    "{case}: {err}"
                );
                assert!(
                    matches!(
                        host_task.await.unwrap().unwrap(),
                        HostOutcome::SessionRejected {
                            reason: reject::DENIED,
                            ..
                        }
                    ),
                    "{case}"
                );
            }
            Some(level) => {
                let ClientOutcome::Session(session) = outcome.unwrap() else {
                    panic!("{case}: no session");
                };
                let accept = session.accept();
                assert_eq!(accept.mode(), mode_code(level.mode()), "{case}");
                assert_eq!(accept.elevation(), level.elevation(), "{case}");
                session.bye(bye::USER).await.unwrap();
                match host_task.await.unwrap().unwrap() {
                    HostOutcome::Session { mode, .. } => assert_eq!(mode, level.mode(), "{case}"),
                    other => panic!("{case}: {other:?}"),
                }
            }
        }
    }
}

/// The session's level on the host is the level the accept signed (H5; M-UI-3
/// Security F-1, F-16): the session sink's `LiveSession` and the
/// `session_started` audit line carry the accept's elevation, and nothing
/// else; view-only never carries one (H8).
#[tokio::test]
async fn the_host_side_level_is_the_signed_one() {
    #[derive(Default)]
    struct Levels(Mutex<Vec<(SessionMode, tornect_core::levels::Elevation)>>);
    impl SessionSink for Levels {
        fn on_start(&self, s: &LiveSession<'_>) {
            self.0.lock().unwrap().push((s.mode, s.elevation));
        }
        fn on_end(&self, _: &str, _: Option<&SessionEnd>) {}
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Accept { label: None }));
    let sink = Arc::new(Levels::default());
    host.deps.sessions = sink.clone();
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();
    host.cfg.levels = Availability::of(Some(&WindowsFacts {
        installed: true,
        administrator: true,
        enable_lua: Some(0),
        ..WindowsFacts::default()
    }));
    for answer in [
        SessionDecision::AllowOnceAdmin,
        SessionDecision::AllowOnceViewOnly,
    ] {
        host.deps.session_policy = Arc::new(PairingPolicy::new(PairingLimits::sessions()));
        host.consent.push_session(SessionScript::Decide(answer));
        let (a, b) = pipe();
        let host_task = spawn_host(a, &host);
        let ClientOutcome::Session(session) = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            Intent::Session,
        )
        .await
        .unwrap() else {
            panic!("{answer:?}: no session");
        };
        let signed = session.accept().elevation();
        session.bye(bye::USER).await.unwrap();
        host_task.await.unwrap().unwrap();
        let (mode, elevation) = *sink.0.lock().unwrap().last().unwrap();
        assert_eq!(elevation, signed, "{answer:?}");
        let logged = audit
            .0
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find_map(|e| match e {
                AuditEvent::SessionStarted { elevation, .. } => Some(*elevation),
                _ => None,
            })
            .unwrap();
        assert_eq!(logged, signed, "{answer:?}");
        match answer {
            SessionDecision::AllowOnceAdmin => {
                assert_eq!(signed, tornect_core::levels::Elevation::Admin);
            }
            _ => {
                assert_eq!(mode, SessionMode::ViewOnly);
                assert_eq!(signed, tornect_core::levels::Elevation::None, "H8");
            }
        }
    }
}

/// A scripted administrator helper: what its start answers, what became of
/// the helper it handed out.
#[derive(Default)]
struct FakeHelper {
    /// How each start answers, in order (the last repeats).
    script: Mutex<Vec<HelperScript>>,
    started: std::sync::atomic::AtomicUsize,
    attached: Mutex<Vec<String>>,
    /// Helpers ended without being attached (dropped).
    ended: std::sync::atomic::AtomicUsize,
}

#[derive(Clone, Copy)]
enum HelperScript {
    Ready,
    Fail(&'static str),
    /// Ready only after this long (a helper later than the popup's time).
    ReadyAfter(Duration),
}

struct FakeAttached(Arc<FakeHelper>, bool);

impl AttachedHelper for FakeAttached {
    fn attach(mut self: Box<Self>, session_id: &str) {
        self.1 = true;
        self.0.attached.lock().unwrap().push(session_id.to_owned());
    }
}

impl Drop for FakeAttached {
    fn drop(&mut self) {
        if !self.1 {
            self.0.ended.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl AdminHelper for FakeHelper {
    fn start<'a>(
        self: Arc<Self>,
        _: &'a crate::pairing::TrustedPeer,
    ) -> BoxFuture<'a, Result<Box<dyn AttachedHelper>, &'static str>> {
        Box::pin(async move {
            self.started.fetch_add(1, Ordering::SeqCst);
            let step = {
                let mut script = self.script.lock().unwrap();
                if script.len() > 1 {
                    script.remove(0)
                } else {
                    script
                        .first()
                        .copied()
                        .unwrap_or(HelperScript::Fail("none"))
                }
            };
            // Made first, so a start dropped while it waits still ends it.
            let helper = FakeAttached(Arc::clone(&self), false);
            match step {
                HelperScript::Ready => Ok(Box::new(helper) as Box<dyn AttachedHelper>),
                HelperScript::Fail(why) => {
                    drop(helper);
                    Err(why)
                }
                HelperScript::ReadyAfter(wait) => {
                    tokio::time::sleep(wait).await;
                    Ok(Box::new(helper) as Box<dyn AttachedHelper>)
                }
            }
        })
    }

    fn start_task<'a>(
        self: Arc<Self>,
        peer: &'a crate::pairing::TrustedPeer,
    ) -> BoxFuture<'a, Result<Box<dyn AttachedHelper>, &'static str>> {
        self.start(peer)
    }
}

/// An unattended grant whose receipt is at the administrator level (what
/// an admin grant of M-FEAT-5 will give).
struct AdminGrant;

impl UnattendedHook for AdminGrant {
    fn reserved<'a>(
        &'a self,
        _: &'a DeviceId,
        proof: ConsentProof,
    ) -> BoxFuture<'a, Result<ConsentProof, messages::SessionReject>> {
        Box::pin(async move { Ok(proof) })
    }

    fn handle<'a>(
        &'a self,
        ctx: UnattendedContext<'a>,
    ) -> BoxFuture<'a, Result<UnattendedVerdict, HandshakeError>> {
        Box::pin(async move {
            let policy = PolicyReceipt::mint(
                [9u8; 8],
                SessionMode::Control,
                TransportPolicy::Any,
                None,
                0,
                false,
                ReadinessSnapshot::default(),
                None,
            )
            .with_elevation(tornect_core::levels::Elevation::Admin)
            // An unattended accept at the level carries 2 (decision M1-67).
            .with_grant_reach(2);
            Ok(UnattendedVerdict::Accept {
                proof: ConsentProof::Unattended {
                    grant: [9u8; 8],
                    proof_fp: [0u8; 8],
                    policy,
                    block: WindowPassed::Skipped,
                    token: DerivedToken::new([0xA5; 32], [0x5A; 32]),
                },
                caps: ChosenCaps::negotiate(&Caps::default(), &ctx.request.caps),
            })
        })
    }
}

/// One unattended session of [`AdminGrant`] against `host`: the elevation its
/// accept signed.
async fn unattended_admin_session(host: &HostSide) -> tornect_core::levels::Elevation {
    let (a, b) = pipe();
    let task = spawn_host(a, host);
    let mut raw = raw_unattended_request(host, CLIENT_SEED, b).await;
    // Longer than the host's own wait for the helper task.
    let rx = raw
        .chan
        .recv(Duration::from_secs(30), "accept")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx.env.kind, Kind::SessionAccept);
    let accept: messages::SessionAccept = decode_body(&rx.env.body).unwrap();
    raw.chan.absorb(&rx);
    raw.chan.bye(bye::USER).await.unwrap();
    assert!(matches!(
        task.await.unwrap().unwrap(),
        HostOutcome::Session {
            unattended: true,
            ..
        }
    ));
    accept.elevation()
}

/// §B.8.7.5: an unattended administrator session on a row whose host holds a
/// filtered token starts the helper task after its checks and block window;
/// ready ⇒ the accept carries the administrator level and the helper
/// attaches to that session; not ready ⇒ the session starts at none and
/// stays there, `admin_helper_failed` logged. No popup either way.
#[tokio::test]
async fn an_unattended_administrator_session_takes_the_helper_task_or_starts_at_none() {
    use tornect_core::levels::Elevation;
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    host.deps.unattended = Arc::new(AdminGrant);
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();
    host.cfg.levels = installed_row();
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();
    for (script, expected) in [
        (HelperScript::Ready, Elevation::Admin),
        (
            HelperScript::Fail("the helper task did not start"),
            Elevation::None,
        ),
    ] {
        let helper = Arc::new(FakeHelper::default());
        *helper.script.lock().unwrap() = vec![script];
        host.deps.admin_helper = helper.clone();
        assert_eq!(unattended_admin_session(&host).await, expected);
        assert_eq!(helper.started.load(Ordering::SeqCst), 1);
        assert_eq!(
            helper.attached.lock().unwrap().len(),
            usize::from(expected == Elevation::Admin)
        );
    }
    let failed = audit.0.lock().unwrap().iter().any(|e| {
        matches!(
            e,
            AuditEvent::AdminHelper {
                what: HelperEvent::Failed,
                ..
            }
        )
    });
    assert!(failed);
    assert_eq!(host.consent.session_popups(), 0, "no popup for unattended");
    // Where every program runs as administrator (UAC off), the level needs
    // no helper: none is started.
    host.cfg.levels = Availability::of(Some(&WindowsFacts {
        installed: true,
        administrator: true,
        enable_lua: Some(0),
        ..WindowsFacts::default()
    }));
    let helper = Arc::new(FakeHelper::default());
    host.deps.admin_helper = helper.clone();
    assert_eq!(unattended_admin_session(&host).await, Elevation::Admin);
    assert_eq!(helper.started.load(Ordering::SeqCst), 0);
}

/// §B.8.7.5: a helper task not connected within 5 s is ended, never attached,
/// and the unattended session starts at none.
#[tokio::test(start_paused = true)]
async fn a_late_helper_task_leaves_the_session_at_none() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    host.deps.unattended = Arc::new(AdminGrant);
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();
    host.cfg.levels = installed_row();
    let helper = Arc::new(FakeHelper::default());
    *helper.script.lock().unwrap() = vec![HelperScript::ReadyAfter(
        host::HELPER_TASK_BUDGET + Duration::from_secs(1),
    )];
    host.deps.admin_helper = helper.clone();
    assert_eq!(
        unattended_admin_session(&host).await,
        tornect_core::levels::Elevation::None
    );
    assert!(helper.attached.lock().unwrap().is_empty(), "never attached");
    assert_eq!(helper.ended.load(Ordering::SeqCst), 1, "ended");
}

fn installed_row() -> Availability {
    Availability::of(Some(&WindowsFacts {
        installed: true,
        administrator: true,
        ..WindowsFacts::default()
    }))
}

/// §B.2.1, §B.8.7.5 (H3, H5, H8; amendment §1.3 (i)): the helper starts
/// between the administrator answer and the accept; the accept carries the
/// administrator level only when it is attached, and it attaches to that
/// session; a helper that fails leaves the sheet to be answered again (never
/// a silent lower level); a view-only answer never starts one.
#[tokio::test]
async fn the_accept_carries_the_administrator_level_only_with_the_helper_attached() {
    if !tornect_core::levels::ADMIN_HELPER {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Accept { label: None }));
    host.cfg.levels = installed_row();
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();
    // (script, answers in order, the accepted level, attached?)
    let cases = [
        (
            vec![HelperScript::Ready],
            vec![SessionDecision::AllowOnceAdmin],
            Level::ADMIN,
            true,
        ),
        (
            vec![HelperScript::Fail("Windows' prompt was cancelled")],
            vec![SessionDecision::AllowOnceAdmin, SessionDecision::AllowOnce],
            Level::CONTROL,
            false,
        ),
        (
            vec![HelperScript::Ready],
            vec![SessionDecision::AllowOnceViewOnly],
            Level::VIEW_ONLY,
            false,
        ),
    ];
    for (script, answers, level, attached) in cases {
        let helper = Arc::new(FakeHelper::default());
        *helper.script.lock().unwrap() = script;
        host.deps.admin_helper = helper.clone();
        host.deps.session_policy = Arc::new(PairingPolicy::new(PairingLimits::sessions()));
        for answer in &answers {
            host.consent.push_session(SessionScript::Decide(*answer));
        }
        let asked_before = host.consent.session_popups();
        let (a, b) = pipe();
        let host_task = spawn_host(a, &host);
        let ClientOutcome::Session(session) = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            Intent::Session,
        )
        .await
        .unwrap() else {
            panic!("{level:?}: no session");
        };
        let accept = session.accept();
        assert_eq!(accept.elevation(), level.elevation(), "{level:?}");
        assert_eq!(accept.mode(), mode_code(level.mode()), "{level:?}");
        session.bye(bye::USER).await.unwrap();
        host_task.await.unwrap().unwrap();
        let started = helper.started.load(Ordering::SeqCst);
        let attached_to = helper.attached.lock().unwrap().clone();
        assert_eq!(attached_to.len(), usize::from(attached), "{level:?}");
        assert_eq!(
            host.consent.session_popups() - asked_before,
            answers.len(),
            "{level:?}: asked once per answer"
        );
        match level.mode() {
            SessionMode::ViewOnly => assert_eq!(started, 0, "view-only starts no helper"),
            SessionMode::Control => assert_eq!(started, 1),
        }
        if attached {
            let logged = audit.0.lock().unwrap().iter().any(|e| {
                matches!(e, AuditEvent::AdminHelper { what: HelperEvent::Started, session_id: Some(id), .. } if *id == attached_to[0])
            });
            assert!(logged, "admin_helper_started for the session");
        }
    }
    let failed = audit.0.lock().unwrap().iter().any(|e| {
        matches!(
            e,
            AuditEvent::AdminHelper {
                what: HelperEvent::Failed,
                session_id: None,
                ..
            }
        )
    });
    assert!(failed, "admin_helper_failed recorded");
}

/// §B.2.1 (the 5 s budget ends inside the popup's time): a helper not ready
/// before the popup's time runs out is ended, never attached, and the
/// session is refused `POPUP_TIMEOUT`, never started at a level.
#[tokio::test(start_paused = true)]
async fn a_late_helper_is_ended_and_never_attached() {
    if !tornect_core::levels::ADMIN_HELPER {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Accept { label: None }));
    host.cfg.levels = installed_row();
    let helper = Arc::new(FakeHelper::default());
    *helper.script.lock().unwrap() = vec![HelperScript::ReadyAfter(
        timeouts::POPUP + Duration::from_secs(5),
    )];
    host.deps.admin_helper = helper.clone();
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnceAdmin));
    let (a, b) = pipe();
    let host_task = spawn_host(a, &host);
    let outcome = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await;
    let err = outcome.map(|_| ()).unwrap_err();
    assert!(
        matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::POPUP_TIMEOUT),
        "{err}"
    );
    assert!(matches!(
        host_task.await.unwrap().unwrap(),
        HostOutcome::SessionRejected {
            reason: reject::POPUP_TIMEOUT,
            ..
        }
    ));
    assert_eq!(helper.started.load(Ordering::SeqCst), 1);
    assert!(helper.attached.lock().unwrap().is_empty(), "never attached");
    assert_eq!(helper.ended.load(Ordering::SeqCst), 1, "ended");
}

#[tokio::test]
async fn pairing_rejects_escalate_to_a_ban_and_the_client_can_refuse() {
    let tmp = tempfile::tempdir().unwrap();
    let host = host_side(tmp.path(), HOST_SEED);
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    for _ in 0..3 {
        host.consent
            .push_pairing(PairScript::Decide(PairDecision::Reject));
        let (a, b) = pipe();
        let host_task = spawn_host(a, &host);
        let err = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            Intent::Session,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            HandshakeError::PairRejected {
                reason: pair_reject::DENIED,
                ..
            }
        ));
        assert!(matches!(
            host_task.await.unwrap().unwrap(),
            HostOutcome::PairRejected {
                reason: pair_reject::DENIED,
                ..
            }
        ));
    }
    // Banned now: PAIR_REJECT{BANNED} in place of HELLO_ACK, no popup.
    let shown = host.consent.sas_shown().len();
    let (a, b) = pipe();
    let host_task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            HandshakeError::PairRejected {
                reason: pair_reject::BANNED,
                ..
            }
        ),
        "{err}"
    );
    assert!(matches!(
        host_task.await.unwrap().unwrap(),
        HostOutcome::PairRejected {
            reason: pair_reject::BANNED,
            ..
        }
    ));
    assert_eq!(host.consent.sas_shown().len(), shown);
    assert!(host.trusted.banned_until(&client.identity.id()).is_some());
    assert!(!client.known.is_known(&host.identity.id()));

    // Another device: the client user refuses the SAS ⇒ BYE, nothing pinned on the client.
    let other = client_side(
        tmp.path().join("c2").as_path(),
        host.identity.id(),
        [0x23; 32],
    );
    let refusing = Arc::new(ScriptedClientUi::new(false));
    let mut deps = other.deps.clone();
    deps.ui = refusing.clone();
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Accept { label: None }));
    let (a, b) = pipe();
    let host_task = spawn_host(a, &host);
    let err = connect(b, &other.cfg, &other.identity, &deps, Intent::Session)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HandshakeError::Aborted("pairing not confirmed")
    ));
    assert!(!other.known.is_known(&host.identity.id()));
    // The host pinned it (documented: the host user already confirmed).
    assert!(host.trusted.get(&other.identity.id()).is_some());
    assert!(matches!(
        host_task.await.unwrap().unwrap(),
        HostOutcome::PairedOnly { .. }
    ));
}

/// A1 / A13 (signaling half): an unpaired peer takes the PAIR path, and the
/// host's answers are the same with a random `stop_token`, without one, and
/// with the "correct" one — signatures aside, which necessarily differ with
/// the transcript. The stop-token seam sees the token and nothing else changes.
#[tokio::test]
async fn unpaired_peer_takes_the_pair_path_regardless_of_stop_token() {
    #[derive(Default)]
    struct Recorder(Mutex<Vec<[u8; 32]>>);
    impl StopTokenCheck for Recorder {
        fn observe<'a>(&'a self, token: &'a [u8; 32]) -> BoxFuture<'a, ()> {
            self.0.lock().unwrap().push(*token);
            Box::pin(async {})
        }
    }

    async fn run(
        tmp: &std::path::Path,
        stop_token: Option<[u8; 32]>,
    ) -> (Vec<(u8, u64, Kind, Vec<u8>)>, usize) {
        let mut host = host_side(tmp, HOST_SEED);
        host.deps.random = Arc::new(ScriptedRandom::new(vec![vec![0x44]]));
        let recorder = Arc::new(Recorder::default());
        host.deps.stop_token = recorder.clone();
        let (a, b) = pipe();
        let host_task = spawn_host(a, &host);
        let mut raw = RawClient::new(b, &host.identity, [0x77; 32]);
        raw.send_hello(stop_token).await;
        let mut frames = Vec::new();
        let ack = raw.recv().await.unwrap();
        raw.chan.absorb(&ack);
        raw.chan.set_version(1);
        frames.push((
            ack.env.v,
            ack.env.msg_id,
            ack.env.kind,
            ack.env.body.clone(),
        ));
        raw.chan.send(&raw_pair_request(), None).await.unwrap();
        let rej = raw.recv().await.unwrap();
        frames.push((
            rej.env.v,
            rej.env.msg_id,
            rej.env.kind,
            rej.env.body.clone(),
        ));
        assert!(raw.recv().await.is_none(), "host closed after the reject");
        let _ = host_task.await.unwrap();
        (frames, recorder.0.lock().unwrap().len())
    }

    let tmp = tempfile::tempdir().unwrap();
    let (none, seen_none) = run(&tmp.path().join("a"), None).await;
    let (random, seen_random) = run(&tmp.path().join("b"), Some([0x5A; 32])).await;
    let (correct, seen_correct) = run(&tmp.path().join("c"), Some([0xC0; 32])).await;
    assert_eq!(none, random);
    assert_eq!(none, correct);
    assert_eq!(none[0].2, Kind::HelloAck);
    assert_eq!(none[1].2, Kind::PairReject);
    let rej: messages::PairReject = decode_body(&none[1].3).unwrap();
    assert_eq!(rej.reason, pair_reject::DENIED);
    assert_eq!((seen_none, seen_random, seen_correct), (0, 1, 1));
}

/// A3 (signaling half): a recorded `HELLO` + `SESSION_REQUEST` replayed on a
/// fresh stream ⇒ `E_BAD_SIG` (the fresh `host_nonce` is under the signature),
/// nothing accepted, no popup.
#[tokio::test]
async fn replayed_hello_and_session_request_are_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let host = host_side(tmp.path(), HOST_SEED);
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Recorded")
        .unwrap();
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));

    // Record a genuine exchange.
    let (a, b) = pipe();
    let host_task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    let hello_wire = raw.send_hello(None).await;
    let ack = raw.recv().await.unwrap();
    raw.chan.absorb(&ack);
    raw.chan.set_version(1);
    let request = SessionRequest {
        caps: Caps::default(),
        unattended: None,
    };
    let request_wire = raw.chan.send(&request, Some(&raw.identity)).await.unwrap();
    let accept = raw.recv().await.unwrap();
    assert_eq!(accept.env.kind, Kind::SessionAccept);
    raw.chan.bye(bye::USER).await.unwrap();
    host_task.await.unwrap().unwrap();
    assert_eq!(host.consent.session_popups(), 1);

    // Replay both frames verbatim.
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    let (a, mut b) = pipe();
    let host_task = spawn_host(a, &host);
    write_frame(&mut b, &hello_wire).await.unwrap();
    let mut peek = Channel::new(b, &HostSigner::public_key(&*host.identity));
    let ack = peek
        .recv(Duration::from_secs(5), "ack")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        ack.env.kind,
        Kind::HelloAck,
        "HELLO is replayable by design"
    );
    let mut stream = peek.into_stream();
    write_frame(&mut stream, &request_wire).await.unwrap();
    let mut peek = Channel::new(stream, &[0u8; 32]);
    // The first frame we read here is the host's msg_id 2; skip the id check by
    // reading raw.
    let err = host_task.await.unwrap().unwrap_err();
    assert_eq!(err.violation_code(), Some(codes::E_BAD_SIG), "{err}");
    let _ = peek.close().await;
    assert_eq!(host.consent.session_popups(), 1, "no popup for the replay");
    assert_eq!(host.deps.stats.accepted_total.load(Ordering::SeqCst), 1);
}

/// Keys this host does not pin that may sit between their `HELLO` and their
/// pairing's answer at once (`PairingLimits::max_in_flight`).
const UNPINNED_AT_ONCE: usize = crate::pairing::MAX_PAIRING_IN_FLIGHT;

/// A17: 50 bare `HELLO`s from random keys do not keep a paired device from
/// reaching the consent popup; the per-stream state is one small frame cap
/// and a few hashes, and the counters say exactly how many streams sit in
/// `HelloVerified`. Keys this host does not pin are admitted to pairing at
/// their `HELLO` (signal-protocol-1), at most [`UNPINNED_AT_ONCE`] at once:
/// those hold their streams, every other one is refused `RATE_LIMITED` at
/// once and its stream closes, so strangers past `HELLO` hold a bounded
/// share of the host's signaling slots.
#[tokio::test]
async fn fifty_bare_hellos_do_not_block_a_paired_device() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    // The rate bounds stay out of the way: only the cap on admissions held at
    // once refuses here.
    host.deps.policy = Arc::new(PairingPolicy::new(PairingLimits {
        host_burst: 100,
        ..PairingLimits::default()
    }));
    let paired = DeviceIdentity::from_seed(&CLIENT_SEED);
    host.trusted.pin(paired.id(), "Paired").unwrap();
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));

    let mut holders = Vec::new();
    let mut tasks = Vec::new();
    for i in 0..50u8 {
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let mut seed = [0x80u8; 32];
        seed[0] = i;
        let mut raw = RawClient::new(b, &host.identity, seed);
        raw.send_hello(None).await;
        let ack = raw.recv().await.unwrap();
        if usize::from(i) < UNPINNED_AT_ONCE {
            assert_eq!(ack.env.kind, Kind::HelloAck);
            tasks.push(task);
            holders.push(raw);
        } else {
            assert_eq!(ack.env.kind, Kind::PairReject, "HELLO {i}");
            assert!(matches!(
                task.await.unwrap().unwrap(),
                HostOutcome::PairRejected {
                    reason: pair_reject::RATE_LIMITED,
                    ..
                }
            ));
        }
    }
    let held = UNPINNED_AT_ONCE;
    assert_eq!(host.deps.stats.hello_verified.load(Ordering::SeqCst), held);
    assert_eq!(host.deps.stats.streams.load(Ordering::SeqCst), held);
    assert_eq!(HANDSHAKE_FRAME_CAP, 8 * 1024);

    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    client
        .known
        .pin(host.identity.id(), "Desk of Bob", host_device_pk())
        .unwrap();
    let (a, b) = pipe();
    let paired_task = spawn_host(a, &host);
    let outcome = tokio::time::timeout(
        Duration::from_secs(5),
        connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            Intent::Session,
        ),
    )
    .await
    .expect("not blocked by the bare HELLOs")
    .unwrap();
    assert_eq!(host.consent.session_popups(), 1);
    match outcome {
        ClientOutcome::Session(s) => s.bye(bye::USER).await.unwrap(),
        ClientOutcome::Paired { .. } => panic!("expected a session"),
    }
    paired_task.await.unwrap().unwrap();
    assert_eq!(host.deps.stats.hello_verified.load(Ordering::SeqCst), held);
    drop(holders);
    for t in tasks {
        let err = t.await.unwrap().unwrap_err();
        assert!(matches!(err, HandshakeError::Closed), "{err}");
    }
    assert_eq!(host.deps.stats.streams.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn protocol_violations_get_the_documented_codes() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    // One key past HELLO many times: each stream is admitted to pairing at
    // its HELLO (signal-protocol-1), so the limiter is kept out of the way.
    host.deps.policy = Arc::new(PairingPolicy::new(PairingLimits {
        per_peer_burst: 100,
        host_burst: 100,
        ..PairingLimits::default()
    }));
    let host_pk = HostSigner::public_key(&*host.identity);

    // Helper: send raw bytes, expect ERROR{code} from the host and the given host error.
    async fn expect_error(host: &HostSide, frames: Vec<Vec<u8>>, code: u16) {
        let (a, mut b) = pipe();
        let task = spawn_host(a, host);
        for f in &frames {
            write_frame(&mut b, f).await.unwrap();
        }
        let err = task.await.unwrap().unwrap_err();
        assert_eq!(err.violation_code(), Some(code), "{err}");
        // The host's answer is exactly one ERROR frame, then EOF.
        let mut chan = Channel::new(b, &[0u8; 32]);
        let rx = chan
            .recv(Duration::from_secs(5), "err")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx.env.kind, Kind::Error);
        let e: messages::Error = decode_body(&rx.env.body).unwrap();
        assert_eq!(e.code, code);
        assert_eq!(e.detail.as_deref(), Some(codes::name(code)));
        assert!(
            chan.recv(Duration::from_secs(5), "eof")
                .await
                .unwrap()
                .is_none()
        );
    }

    let identity = DeviceIdentity::from_seed(&CLIENT_SEED);
    let th0 = Transcript::new(&host_pk).current();
    let hello = Hello {
        v_max: 1,
        client_nonce: [1; 32],
        device_pk: HostSigner::public_key(&identity),
        name: "x".into(),
        feats: vec![],
        stop_token: None,
        pairing_state: 0,
        sas_commit: crate::pairing::sas_commit(&RAW_SAS_NONCE),
    };
    let signed = |v: u8, msg_id: u64, kind: Kind, body: Vec<u8>| {
        let mut env = Envelope::new(v, msg_id, kind, body);
        sign_envelope(&identity, &th0, &mut env);
        env.encode()
    };
    let hello_body = encode_body(&hello);

    // Not an envelope.
    expect_error(&host, vec![vec![0x01, 0x02]], codes::E_BAD_LEN).await;
    // A signature of the wrong length is a size-fixed field of the wrong
    // length (§B.8.4.1) ⇒ E_BAD_LEN, not E_BAD_SIG.
    expect_error(
        &host,
        vec![vec![0x85, 1, 1, 1, 0x40, 0x43, 0, 0, 0]],
        codes::E_BAD_LEN,
    )
    .await;
    // Unknown kind.
    expect_error(
        &host,
        vec![vec![0x85, 1, 1, 0x18, 0x63, 0x40, 0xf6]],
        codes::E_UNKNOWN_KIND,
    )
    .await;
    // msg_id must start at 1.
    expect_error(
        &host,
        vec![signed(1, 2, Kind::Hello, hello_body.clone())],
        codes::E_BAD_MSG_ID,
    )
    .await;
    // HELLO must carry v = 1.
    expect_error(
        &host,
        vec![signed(2, 1, Kind::Hello, hello_body.clone())],
        codes::E_VERSION,
    )
    .await;
    // PING before HELLO.
    expect_error(
        &host,
        vec![Envelope::new(1, 1, Kind::Ping, encode_body(&Ping { nonce: 1 })).encode()],
        codes::E_BAD_STATE,
    )
    .await;
    // Unsigned HELLO ⇒ E_BAD_SIG; forged pk ⇒ E_BAD_SIG (byte-identical answer).
    expect_error(
        &host,
        vec![Envelope::new(1, 1, Kind::Hello, hello_body.clone()).encode()],
        codes::E_BAD_SIG,
    )
    .await;
    let forged = Hello {
        device_pk: [9u8; 32],
        ..hello.clone()
    };
    expect_error(
        &host,
        vec![signed(1, 1, Kind::Hello, encode_body(&forged))],
        codes::E_BAD_SIG,
    )
    .await;
    // Malformed HELLO body ⇒ E_BAD_LEN.
    expect_error(
        &host,
        vec![signed(1, 1, Kind::Hello, vec![0xa0])],
        codes::E_BAD_LEN,
    )
    .await;
    // A name over the bound ⇒ E_BAD_LEN.
    let long = Hello {
        name: "n".repeat(65),
        ..hello.clone()
    };
    expect_error(
        &host,
        vec![signed(1, 1, Kind::Hello, encode_body(&long))],
        codes::E_BAD_LEN,
    )
    .await;
    // v_max = 0 ⇒ E_VERSION.
    let v0 = Hello {
        v_max: 0,
        ..hello.clone()
    };
    expect_error(
        &host,
        vec![signed(1, 1, Kind::Hello, encode_body(&v0))],
        codes::E_VERSION,
    )
    .await;
    // Oversize frame during the handshake ⇒ E_TOO_LARGE (announced only; the
    // host refuses at the header).
    {
        let (a, mut b) = pipe();
        let task = spawn_host(a, &host);
        b.write_all(&(HANDSHAKE_FRAME_CAP as u32 + 1).to_be_bytes())
            .await
            .unwrap();
        let err = task.await.unwrap().unwrap_err();
        assert_eq!(err.violation_code(), Some(codes::E_TOO_LARGE), "{err}");
    }
    // A valid HELLO followed by a PING (strict alternation) ⇒ E_BAD_STATE, and
    // a second HELLO likewise.
    for second in [Kind::Ping, Kind::Hello, Kind::SessionRequest] {
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
        raw.send_hello(None).await;
        let ack = raw.recv().await.unwrap();
        raw.chan.absorb(&ack);
        raw.chan.set_version(1);
        let body = match second {
            Kind::Ping => encode_body(&Ping { nonce: 1 }),
            Kind::Hello => hello_body.clone(),
            _ => encode_body(&SessionRequest {
                caps: Caps::default(),
                unattended: None,
            }),
        };
        raw.chan
            .send_kind(second, body, Some(&raw.identity))
            .await
            .unwrap();
        let err = task.await.unwrap().unwrap_err();
        assert_eq!(
            err.violation_code(),
            Some(codes::E_BAD_STATE),
            "{second}: {err}"
        );
    }
    // Wrong msg_id after HELLO ⇒ E_BAD_MSG_ID.
    {
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
        raw.send_hello(None).await;
        let _ack = raw.recv().await.unwrap();
        let mut stream = raw.chan.into_stream();
        let env = Envelope::new(1, 5, Kind::PairRequest, encode_body(&raw_pair_request()));
        write_frame(&mut stream, &env.encode()).await.unwrap();
        let err = task.await.unwrap().unwrap_err();
        assert_eq!(err.violation_code(), Some(codes::E_BAD_MSG_ID), "{err}");
    }
    // Wrong version after negotiation ⇒ E_VERSION.
    {
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
        raw.send_hello(None).await;
        let _ack = raw.recv().await.unwrap();
        let mut stream = raw.chan.into_stream();
        let env = Envelope::new(2, 2, Kind::PairRequest, encode_body(&raw_pair_request()));
        write_frame(&mut stream, &env.encode()).await.unwrap();
        let err = task.await.unwrap().unwrap_err();
        assert_eq!(err.violation_code(), Some(codes::E_VERSION), "{err}");
    }
    // Peer BYE before HELLO ends the stream quietly.
    {
        let (a, mut b) = pipe();
        let task = spawn_host(a, &host);
        let env = Envelope::new(
            1,
            1,
            Kind::Bye,
            encode_body(&messages::Bye {
                reason: bye::USER,
                detail: None,
            }),
        );
        write_frame(&mut b, &env.encode()).await.unwrap();
        let err = task.await.unwrap().unwrap_err();
        assert!(
            matches!(
                err,
                HandshakeError::PeerBye {
                    reason: bye::USER,
                    ..
                }
            ),
            "{err}"
        );
    }
    assert_eq!(host.consent.session_popups(), 0);
    assert_eq!(host.consent.sas_shown().len(), 0);
}

/// A raw host for client-side checks: answers with frames the test crafts,
/// signing with `signer` over a transcript seeded with `th_pk`.
struct RawHost {
    chan: Channel<DuplexStream>,
}

impl RawHost {
    fn new(stream: DuplexStream, th_pk: &[u8; 32]) -> Self {
        Self {
            chan: Channel::new(stream, th_pk),
        }
    }

    async fn take_hello(&mut self) -> Received {
        let rx = self
            .chan
            .recv(Duration::from_secs(5), "hello")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx.env.kind, Kind::Hello);
        self.chan.absorb(&rx);
        rx
    }

    async fn ack(&mut self, signer: &dyn HostSigner) {
        self.ack_with(signer, vec![]).await;
    }

    /// A `HELLO_ACK` carrying `feats`, signed by `signer`.
    async fn ack_with(&mut self, signer: &dyn HostSigner, feats: Vec<String>) {
        let ack = messages::HelloAck {
            v: 1,
            host_nonce: [0x44; 32],
            feats,
        };
        self.chan.send(&ack, Some(signer)).await.unwrap();
        self.chan.set_version(1);
    }

    async fn take(&mut self, kind: Kind) -> Received {
        let rx = self
            .chan
            .recv(Duration::from_secs(5), "frame")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx.env.kind, kind);
        self.chan.absorb(&rx);
        rx
    }
}

/// A genuine attended accept: the SPKI of the pinned host device key.
fn genuine_accept() -> messages::SessionAccept {
    messages::SessionAccept {
        caps: Caps::default(),
        quic_spki: ed25519_spki(&host_device_pk()),
        session_type: 0,
        mode: 0,
        transport_policy: 0,
        session_token: Some([0x55; 32]),
        token_confirm: None,
        block_window_s: 0,
        ask_before_start: false,
        ends_at: None,
        fail_summary: None,
        elevation: None,
        grant_reach: None,
    }
}

/// A host's `CANDIDATES` frame: one same-site host candidate, the scope
/// echoed (design `direct` §6.1).
fn host_candidates() -> messages::Candidates {
    messages::Candidates {
        candidates: vec![messages::Candidate {
            kind: messages::candidate_kind::HOST,
            ip: vec![192, 168, 1, 30],
            port: 50_002,
        }],
        scope: Some(messages::scope::SAME_SITE),
    }
}

/// [`genuine_accept`] with one field changed (`SessionAccept` zeroizes on
/// drop, so struct update syntax cannot move out of it).
fn accept_with(change: impl FnOnce(&mut messages::SessionAccept)) -> messages::SessionAccept {
    let mut accept = genuine_accept();
    change(&mut accept);
    accept
}

#[tokio::test]
async fn client_side_checks_reject_a_forged_host() {
    let tmp = tempfile::tempdir().unwrap();
    let real = HostIdentity::from_seed(&HOST_SEED);
    let real_pk = HostSigner::public_key(&real);
    let phisher = HostIdentity::from_seed(&[0x99; 32]);
    let phisher_pk = HostSigner::public_key(&phisher);
    let client = client_side(tmp.path(), real.id(), CLIENT_SEED);
    client
        .known
        .pin(real.id(), "Desk of Bob", host_device_pk())
        .unwrap();

    // A relay that forwards the transcript faithfully but signs HELLO_ACK
    // with its own key: the client verifies against the dialed address.
    {
        let (a, b) = pipe();
        let relay = tokio::spawn(async move {
            let mut h = RawHost::new(a, &real_pk);
            h.take_hello().await;
            h.ack(&phisher).await;
            h.chan.recv(Duration::from_secs(5), "err").await
        });
        let err = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            Intent::Session,
        )
        .await
        .unwrap_err();
        assert_eq!(err.violation_code(), Some(codes::E_BAD_SIG), "{err}");
        let seen = relay.await.unwrap().unwrap().unwrap();
        assert_eq!(seen.env.kind, Kind::Error);
    }

    // Genuinely signed accepts with a wrong field each: aborted before any session.
    let cases: Vec<(messages::SessionAccept, u16, &str)> = vec![
        (
            accept_with(|a| {
                a.session_type = 1;
                a.session_token = None;
                a.token_confirm = Some([1u8; 32]);
            }),
            codes::E_BAD_STATE,
            "session_type = 1 on an attended request",
        ),
        (
            accept_with(|a| a.session_token = None),
            codes::E_BAD_LEN,
            "no session_token",
        ),
        (
            accept_with(|a| a.token_confirm = Some([1u8; 32])),
            codes::E_BAD_LEN,
            "token_confirm on an attended accept",
        ),
        (
            accept_with(|a| a.quic_spki = ed25519_spki(&phisher_pk)),
            codes::E_BAD_SIG,
            "quic_spki of another key",
        ),
        (
            accept_with(|a| a.quic_spki = ed25519_spki(&real_pk)),
            codes::E_BAD_SIG,
            "quic_spki of the onion key instead of the pinned host_device_pk",
        ),
        (
            accept_with(|a| a.mode = 7),
            codes::E_BAD_LEN,
            "unknown mode",
        ),
    ];
    for (accept, code, what) in cases {
        let (a, b) = pipe();
        let signer = HostIdentity::from_seed(&HOST_SEED);
        let relay = tokio::spawn(async move {
            let mut h = RawHost::new(a, &real_pk);
            h.take_hello().await;
            h.ack(&signer).await;
            h.take(Kind::SessionRequest).await;
            h.chan.send(&accept, Some(&signer)).await.unwrap();
            h.chan.recv(Duration::from_secs(5), "err").await
        });
        let err = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            Intent::Session,
        )
        .await
        .unwrap_err();
        assert_eq!(err.violation_code(), Some(code), "{what}: {err}");
        let seen = relay.await.unwrap().unwrap().unwrap();
        assert_eq!(seen.env.kind, Kind::Error, "{what}");
    }

    // A genuine accept with a bad signature (signed by the phisher over the
    // right transcript) ⇒ E_BAD_SIG; an unsigned one too.
    for signer_is_real in [false, true] {
        let (a, b) = pipe();
        let real_signer = HostIdentity::from_seed(&HOST_SEED);
        let phish_signer = HostIdentity::from_seed(&[0x99; 32]);
        let relay = tokio::spawn(async move {
            let mut h = RawHost::new(a, &real_pk);
            h.take_hello().await;
            h.ack(&real_signer).await;
            h.take(Kind::SessionRequest).await;
            let accept = genuine_accept();
            let signer: Option<&dyn HostSigner> = if signer_is_real {
                None
            } else {
                Some(&phish_signer)
            };
            h.chan.send(&accept, signer).await.unwrap();
            h.chan.recv(Duration::from_secs(5), "err").await
        });
        let err = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            Intent::Session,
        )
        .await
        .unwrap_err();
        assert_eq!(err.violation_code(), Some(codes::E_BAD_SIG), "{err}");
        relay.await.unwrap().unwrap();
    }

    // Wrong msg_id / version from the host ⇒ the client enforces too.
    for (v, msg_id, code) in [(1u8, 7u64, codes::E_BAD_MSG_ID), (3, 1, codes::E_VERSION)] {
        let (a, mut b) = pipe();
        let mut chan = Channel::new(a, &real_pk);
        let relay = tokio::spawn(async move {
            let rx = chan
                .recv(Duration::from_secs(5), "hello")
                .await
                .unwrap()
                .unwrap();
            chan.absorb(&rx);
            let ack = messages::HelloAck {
                v,
                host_nonce: [0x44; 32],
                feats: vec![],
            };
            let mut env = Envelope::new(v, msg_id, Kind::HelloAck, encode_body(&ack));
            sign_envelope(&HostIdentity::from_seed(&HOST_SEED), &chan.th(), &mut env);
            let mut stream = chan.into_stream();
            write_frame(&mut stream, &env.encode()).await.unwrap();
            stream
        });
        let err = connect(
            &mut b,
            &client.cfg,
            &client.identity,
            &client.deps,
            Intent::Session,
        )
        .await
        .unwrap_err();
        assert_eq!(err.violation_code(), Some(code), "{err}");
        drop(relay.await.unwrap());
    }

    // A PAIR_ACCEPT whose host_device_pk is not an Ed25519 point is refused
    // before the user is asked to confirm anything (E_BAD_LEN).
    {
        let fresh = client_side(tmp.path().join("fresh").as_path(), real.id(), CLIENT_SEED);
        let (a, b) = pipe();
        let signer = HostIdentity::from_seed(&HOST_SEED);
        let relay = tokio::spawn(async move {
            let mut h = RawHost::new(a, &real_pk);
            h.take_hello().await;
            h.ack(&signer).await;
            h.take(Kind::PairRequest).await;
            let accept = messages::PairAccept {
                host_device_pk: [0xB0; 32],
                host_name: "Desk".into(),
            };
            h.chan.send(&accept, None).await.unwrap();
            h.chan.recv(Duration::from_secs(5), "err").await
        });
        let err = connect(b, &fresh.cfg, &fresh.identity, &fresh.deps, Intent::Session)
            .await
            .unwrap_err();
        assert_eq!(err.violation_code(), Some(codes::E_BAD_LEN), "{err}");
        let seen = relay.await.unwrap().unwrap().unwrap();
        assert_eq!(seen.env.kind, Kind::Error);
        assert!(
            fresh.ui.asked.lock().unwrap().is_empty(),
            "no confirm popup"
        );
        assert!(!fresh.known.is_known(&real.id()));
    }

    // A silent host: HELLO_ACK timeout (20 s) under paused time.
    tokio::time::pause();
    let (_a, b) = pipe();
    let started = tokio::time::Instant::now();
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, HandshakeError::Timeout("HELLO_ACK")), "{err}");
    assert!(started.elapsed() >= timeouts::HELLO_ACK);
    assert!(started.elapsed() < timeouts::HELLO_ACK + Duration::from_secs(1));
}

/// An attended session with a host both sides already pinned, and the host's
/// task (it ends once the session is dropped).
async fn known_host_session(
    host: &HostSide,
    client: &ClientSide,
) -> (
    Box<client::ClientSession<DuplexStream>>,
    tokio::task::JoinHandle<Result<HostOutcome, HandshakeError>>,
) {
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    let (a, b) = pipe();
    let host_task = spawn_host(a, host);
    let outcome = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap();
    let ClientOutcome::Session(session) = outcome else {
        panic!("expected a session")
    };
    (session, host_task)
}

/// Design `services` §0 (step 6): whether the host answers the services
/// stream is read from its signed `HELLO_ACK.feats` and nothing else — not
/// this side's own feats, not a list the host's signature does not cover —
/// because a `BEGIN` on `SERVICES_PORT` makes a host built before it destroy
/// the whole circuit, media included.
#[tokio::test]
async fn the_hosts_features_come_only_from_its_signed_hello_ack() {
    use crate::messages::feats::{SVC1, UA1, UA2};

    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let mut client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    host.trusted
        .pin(client.identity.id(), "Laptop of Ana")
        .unwrap();
    client
        .known
        .pin(host.identity.id(), "Desk of Bob", host_device_pk())
        .unwrap();

    // A host that advertises the services token: the client sees it, exactly.
    host.cfg.feats = vec![UA1.into(), SVC1.into()];
    let (session, host_task) = known_host_session(&host, &client).await;
    assert!(session.host_has(SVC1));
    assert!(session.host_has(UA1));
    for absent in [UA2, "svc", "svc12", "SVC1", " svc1", ""] {
        assert!(!session.host_has(absent), "{absent:?}");
    }
    drop(session);
    host_task.await.unwrap().unwrap();

    // A host without it, whatever this side's own feats say.
    host.cfg.feats = vec![UA1.into()];
    client.cfg.feats = vec![UA1.into(), SVC1.into()];
    let (session, host_task) = known_host_session(&host, &client).await;
    assert!(session.host_has(UA1));
    assert!(!session.host_has(SVC1));
    drop(session);
    host_task.await.unwrap().unwrap();

    // A headless host advertises nothing at all.
    host.cfg.feats = vec![];
    let (session, host_task) = known_host_session(&host, &client).await;
    assert!(!session.host_has(SVC1) && !session.host_has(UA1));
    drop(session);
    host_task.await.unwrap().unwrap();

    let real_pk = HostSigner::public_key(&*host.identity);

    // A HELLO_ACK the host's key signed with the token is taken as signed.
    {
        let (a, b) = pipe();
        let relay = tokio::spawn(async move {
            let signer = HostIdentity::from_seed(&HOST_SEED);
            let mut h = RawHost::new(a, &real_pk);
            h.take_hello().await;
            h.ack_with(&signer, vec![SVC1.into()]).await;
            h.take(Kind::SessionRequest).await;
            h.chan.send(&genuine_accept(), Some(&signer)).await.unwrap();
            h.chan
        });
        let outcome = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            Intent::Session,
        )
        .await
        .unwrap();
        let ClientOutcome::Session(session) = outcome else {
            panic!("expected a session")
        };
        assert!(session.host_has(SVC1));
        assert!(!session.host_has(UA1));
        drop(session);
        drop(relay.await.unwrap());
    }

    // The token added after signing (the body swapped under a genuine
    // signature over an empty list): E_BAD_SIG, no session.
    {
        let (a, b) = pipe();
        let relay = tokio::spawn(async move {
            let mut h = RawHost::new(a, &real_pk);
            h.take_hello().await;
            let signed = messages::HelloAck {
                v: 1,
                host_nonce: [0x44; 32],
                feats: vec![],
            };
            let mut env = Envelope::new(1, 1, Kind::HelloAck, encode_body(&signed));
            sign_envelope(&HostIdentity::from_seed(&HOST_SEED), &h.chan.th(), &mut env);
            env.body = encode_body(&messages::HelloAck {
                feats: vec![SVC1.into()],
                ..signed
            });
            let mut stream = h.chan.into_stream();
            write_frame(&mut stream, &env.encode()).await.unwrap();
            stream
        });
        let err = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            Intent::Session,
        )
        .await
        .unwrap_err();
        assert_eq!(err.violation_code(), Some(codes::E_BAD_SIG), "{err}");
        drop(relay.await.unwrap());
    }

    // The token signed by another key over the right transcript: E_BAD_SIG.
    {
        let (a, b) = pipe();
        let relay = tokio::spawn(async move {
            let phisher = HostIdentity::from_seed(&[0x99; 32]);
            let mut h = RawHost::new(a, &real_pk);
            h.take_hello().await;
            h.ack_with(&phisher, vec![UA1.into(), SVC1.into()]).await;
            h.chan.recv(Duration::from_secs(5), "err").await
        });
        let err = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            Intent::Session,
        )
        .await
        .unwrap_err();
        assert_eq!(err.violation_code(), Some(codes::E_BAD_SIG), "{err}");
        let seen = relay.await.unwrap().unwrap().unwrap();
        assert_eq!(seen.env.kind, Kind::Error);
    }
}

#[tokio::test(start_paused = true)]
async fn host_timeouts_are_the_plan_values() {
    let tmp = tempfile::tempdir().unwrap();
    let host = host_side(tmp.path(), HOST_SEED);

    // No HELLO at all.
    let (_a, b) = pipe();
    let started = tokio::time::Instant::now();
    let err = serve_host(b, &host.cfg, &host.deps).await.unwrap_err();
    assert!(matches!(err, HandshakeError::Timeout("HELLO")), "{err}");
    assert_eq!(started.elapsed(), timeouts::HELLO);

    // HELLO then silence: 20 s to an unpinned key's PAIR_REQUEST (one round
    // trip, signal-protocol-1), 60 s to a pinned device's SESSION_REQUEST.
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.send_hello(None).await;
    let _ack = raw.recv().await.unwrap();
    let started = tokio::time::Instant::now();
    let err = task.await.unwrap().unwrap_err();
    assert!(
        matches!(err, HandshakeError::Timeout("PAIR_REQUEST")),
        "{err}"
    );
    assert_eq!(timeouts::PAIR_REQUEST, Duration::from_secs(20));
    assert!(started.elapsed() >= timeouts::PAIR_REQUEST - Duration::from_millis(50));
    assert!(started.elapsed() <= timeouts::PAIR_REQUEST + Duration::from_millis(50));
    let pinned = [0x55; 32];
    host.trusted
        .pin(DeviceIdentity::from_seed(&pinned).id(), "Pinned")
        .unwrap();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, pinned);
    raw.send_hello(None).await;
    let _ack = raw.recv().await.unwrap();
    let started = tokio::time::Instant::now();
    let err = task.await.unwrap().unwrap_err();
    assert!(
        matches!(err, HandshakeError::Timeout("SESSION_REQUEST")),
        "{err}"
    );
    assert!(started.elapsed() >= timeouts::SESSION_REQUEST - Duration::from_millis(50));
    assert!(started.elapsed() <= timeouts::SESSION_REQUEST + Duration::from_millis(50));

    // Pairing popup hangs ⇒ PAIR_REJECT{TIMEOUT} after 60 s.
    host.consent.push_pairing(PairScript::Hang);
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let started = tokio::time::Instant::now();
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            HandshakeError::PairRejected {
                reason: pair_reject::TIMEOUT,
                ..
            }
        ),
        "{err}"
    );
    assert!(started.elapsed() >= timeouts::POPUP);
    assert!(started.elapsed() < timeouts::PAIR_ACCEPT);
    assert!(matches!(
        task.await.unwrap().unwrap(),
        HostOutcome::PairRejected {
            reason: pair_reject::TIMEOUT,
            ..
        }
    ));

    // Session popup hangs ⇒ SESSION_REJECT{POPUP_TIMEOUT} after 60 s; the
    // timer restarted at PAIR_ACCEPT so the pairing wait never cut it short.
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Accept { label: None }));
    host.consent.push_session(SessionScript::Hang);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let started = tokio::time::Instant::now();
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::POPUP_TIMEOUT),
        "{err}"
    );
    assert!(started.elapsed() >= timeouts::POPUP);
    assert!(started.elapsed() < timeouts::SESSION_ACCEPT);
    assert!(matches!(
        task.await.unwrap().unwrap(),
        HostOutcome::SessionRejected {
            reason: reject::POPUP_TIMEOUT,
            ..
        }
    ));

    // Established: no CANDIDATES within 15 s ⇒ BYE{ORPHANED}.
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let session = match connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap()
    {
        ClientOutcome::Session(s) => s,
        ClientOutcome::Paired { .. } => panic!(),
    };
    let started = tokio::time::Instant::now();
    match task.await.unwrap().unwrap() {
        HostOutcome::Session { end, .. } => assert_eq!(end, SessionEnd::Orphaned),
        other => panic!("{other:?}"),
    }
    assert!(started.elapsed() >= timeouts::ORPHAN);
    assert!(started.elapsed() < timeouts::ESTABLISHED_IDLE);
    drop(session);

    // `TOR_FALLBACK{}` right after the accept (the M1 Tor-only flow) stops
    // the orphan timer: the stream then lives until the 90 s idle bound.
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut session = match connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap()
    {
        ClientOutcome::Session(s) => s,
        ClientOutcome::Paired { .. } => panic!(),
    };
    session.send_tor_fallback(None).await.unwrap();
    let started = tokio::time::Instant::now();
    match task.await.unwrap().unwrap() {
        HostOutcome::Session { end, .. } => assert_eq!(end, SessionEnd::Idle),
        other => panic!("{other:?}"),
    }
    assert!(started.elapsed() >= timeouts::ESTABLISHED_IDLE);
    drop(session);
}

/// A host-configured timeout near `Duration::MAX` means "never", not a panic
/// in the `Established` loop.
#[tokio::test(start_paused = true)]
async fn extreme_established_timeouts_never_panic() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    host.cfg.orphan_timeout = Some(Duration::MAX);
    host.cfg.idle_timeout = Duration::MAX;
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    client
        .known
        .pin(host.identity.id(), "Desk of Bob", host_device_pk())
        .unwrap();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut session = match connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap()
    {
        ClientOutcome::Session(s) => s,
        ClientOutcome::Paired { .. } => panic!(),
    };
    session.ping().await.unwrap();
    session.bye(bye::USER).await.unwrap();
    match task.await.unwrap().unwrap() {
        HostOutcome::Session { end, .. } => assert_eq!(end, SessionEnd::PeerBye(bye::USER)),
        other => panic!("{other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn established_session_ends_on_kill_switch_and_idle() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    host.cfg.orphan_timeout = None;
    host.cfg.idle_timeout = Duration::from_secs(30);
    let kill = KillSwitch::new();
    host.deps.kill = kill.clone();
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    client
        .known
        .pin(host.identity.id(), "Desk of Bob", host_device_pk())
        .unwrap();

    // Kill switch.
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut session = match connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap()
    {
        ClientOutcome::Session(s) => s,
        ClientOutcome::Paired { .. } => panic!(),
    };
    session.ping().await.unwrap();
    kill.kill(bye::PANIC);
    match task.await.unwrap().unwrap() {
        HostOutcome::Session { end, .. } => assert_eq!(end, SessionEnd::Killed(bye::PANIC)),
        other => panic!("{other:?}"),
    }
    let event = session.next_event(Duration::from_secs(5)).await.unwrap();
    assert_eq!(
        event,
        Some(SessionEvent::Bye {
            reason: bye::PANIC,
            detail: None
        })
    );

    // Idle.
    let host2 = {
        let mut h = host_side(tmp.path().join("h2").as_path(), HOST_SEED);
        h.cfg.orphan_timeout = None;
        h.cfg.idle_timeout = Duration::from_secs(30);
        h.trusted
            .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
            .unwrap();
        h.consent
            .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
        h
    };
    let (a, b) = pipe();
    let task = spawn_host(a, &host2);
    let session = match connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap()
    {
        ClientOutcome::Session(s) => s,
        ClientOutcome::Paired { .. } => panic!(),
    };
    let started = tokio::time::Instant::now();
    match task.await.unwrap().unwrap() {
        HostOutcome::Session { end, .. } => assert_eq!(end, SessionEnd::Idle),
        other => panic!("{other:?}"),
    }
    assert!(started.elapsed() >= Duration::from_secs(30));
    drop(session);
}

/// A kill fired for an earlier session must not latch onto the next one. The
/// switch still reports `fired()`, but a session accepted afterwards is armed
/// against the newer generation and stays live — the host answers its `PING`
/// instead of sending `BYE` on entry — while a kill fired *during* the live
/// session still tears it down. Regression: the old `watch<Option<u16>>`
/// returned the latched reason to every later session, ending it immediately.
#[tokio::test(start_paused = true)]
async fn a_prior_kill_does_not_latch_onto_a_later_session() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    host.cfg.orphan_timeout = None;
    host.cfg.idle_timeout = Duration::from_secs(30);
    let kill = KillSwitch::new();
    host.deps.kill = kill.clone();
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();

    // A kill fired before this stream is even accepted (a master-off left over
    // from an earlier session). It stays observable through `fired()`…
    kill.kill(bye::MASTER_OFF);
    assert_eq!(kill.fired(), Some(bye::MASTER_OFF));

    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    client
        .known
        .pin(host.identity.id(), "Desk of Bob", host_device_pk())
        .unwrap();
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut session = match connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap()
    {
        ClientOutcome::Session(s) => s,
        ClientOutcome::Paired { .. } => panic!(),
    };

    // …but the later session is not killed on entry: the host answers the ping.
    // On the latched code this returned `Err(PeerBye { MASTER_OFF })`.
    session
        .ping()
        .await
        .expect("host answers ping, not BYE on entry");

    // A kill fired now, during the live session, still ends it: host-wide
    // teardown of live sessions is intact.
    kill.kill(bye::PANIC);
    match task.await.unwrap().unwrap() {
        HostOutcome::Session { end, .. } => assert_eq!(end, SessionEnd::Killed(bye::PANIC)),
        other => panic!("{other:?}"),
    }
    let event = session.next_event(Duration::from_secs(5)).await.unwrap();
    assert_eq!(
        event,
        Some(SessionEvent::Bye {
            reason: bye::PANIC,
            detail: None
        })
    );
}

/// The session sink is handed the live session exactly once — with the
/// transcript hash and the token both sides agree on — and released exactly
/// once when it ends, including when the kill switch ends it. `on_end` is what
/// stops capture, so it has to run on every way out of `Established`.
#[tokio::test(start_paused = true)]
async fn the_session_sink_sees_one_start_and_one_end() {
    struct Started {
        session_id: String,
        th_final: [u8; 32],
        mode: SessionMode,
        unattended: bool,
        token: SessionToken,
    }
    #[derive(Default)]
    struct Recorder {
        started: Mutex<Vec<Started>>,
        ended: Mutex<Vec<(String, Option<SessionEnd>)>>,
    }
    impl SessionSink for Recorder {
        fn on_start(&self, s: &LiveSession<'_>) {
            self.started.lock().unwrap().push(Started {
                session_id: s.session_id.to_owned(),
                th_final: s.th_final,
                mode: s.mode,
                unattended: s.unattended,
                token: s.token.clone(),
            });
        }
        fn on_end(&self, session_id: &str, end: Option<&SessionEnd>) {
            self.ended
                .lock()
                .unwrap()
                .push((session_id.to_owned(), end.cloned()));
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    host.cfg.orphan_timeout = None;
    host.cfg.idle_timeout = Duration::from_secs(30);
    let sink = Arc::new(Recorder::default());
    host.deps.sessions = sink.clone();
    let kill = KillSwitch::new();
    host.deps.kill = kill.clone();
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    client
        .known
        .pin(host.identity.id(), "Desk of Bob", host_device_pk())
        .unwrap();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut session = match connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap()
    {
        ClientOutcome::Session(s) => s,
        ClientOutcome::Paired { .. } => panic!(),
    };

    // Started before the first frame of the session is served.
    session.ping().await.unwrap();
    let session_id = {
        let started = sink.started.lock().unwrap();
        assert_eq!(started.len(), 1, "exactly one start");
        let s = &started[0];
        assert_eq!(s.th_final, session.th(), "both sides agree on th_final");
        assert_eq!(&s.token, session.session_token(), "the media key matches");
        assert_eq!(s.mode, SessionMode::Control);
        assert!(!s.unattended, "this one was attended");
        assert!(!s.session_id.is_empty());
        s.session_id.clone()
    };
    assert!(sink.ended.lock().unwrap().is_empty(), "not ended yet");

    kill.kill(bye::PANIC);
    match task.await.unwrap().unwrap() {
        HostOutcome::Session { end, .. } => assert_eq!(end, SessionEnd::Killed(bye::PANIC)),
        other => panic!("{other:?}"),
    }
    let ended = sink.ended.lock().unwrap();
    assert_eq!(ended.len(), 1, "exactly one end");
    assert_eq!(ended[0].0, session_id, "same session");
    assert_eq!(ended[0].1, Some(SessionEnd::Killed(bye::PANIC)));
    assert_eq!(sink.started.lock().unwrap().len(), 1, "started only once");
}

/// What a [`PathsProbe`] saw of one [`PathExchange::open`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct Opened {
    session_id: String,
    transport: TransportPolicy,
    viewer_dir1: bool,
    unattended: bool,
    mode: SessionMode,
    /// `SESSION_ACCEPT`s the host had sent when `open` ran.
    accepted_total: u64,
    /// Sessions the probe's tracker had live when `open` ran.
    live: usize,
}

/// A [`PathExchange`] that records each `open` and keeps the test's ends of
/// the session's two channels (design `direct` §8.2): an inbox of `inbox`
/// frames (none for `None`), never drained by the probe itself, and an outbox
/// already holding `preload` (none for `None`), kept open by the probe. Its
/// `outcome` answers `record`; both calls, and each frame it `heard`, are
/// noted in `order`.
struct PathsProbe {
    inbox: Option<usize>,
    preload: Option<Vec<PathFrame>>,
    stats: Arc<host::HandshakeStats>,
    live: Arc<LiveSessions>,
    opened: Mutex<Vec<Opened>>,
    inboxes: Mutex<Vec<mpsc::Receiver<PathFrame>>>,
    outboxes: Mutex<Vec<mpsc::Sender<PathFrame>>>,
    record: Mutex<PathRecord>,
    order: Arc<Mutex<Vec<&'static str>>>,
    /// The frames [`PathExchange::heard`] told, with their session.
    heard: Mutex<Vec<(String, PathFrame)>>,
}

impl PathsProbe {
    /// A probe as `host`'s path exchange; `live` is the tracker whose count
    /// each `open` records (the host's own sink when the test installs it).
    fn install(
        host: &mut HostSide,
        live: Arc<LiveSessions>,
        inbox: Option<usize>,
        preload: Option<Vec<PathFrame>>,
    ) -> Arc<Self> {
        let probe = Arc::new(Self {
            inbox,
            preload,
            stats: host.deps.stats.clone(),
            live,
            opened: Mutex::default(),
            inboxes: Mutex::default(),
            outboxes: Mutex::default(),
            record: Mutex::default(),
            order: Arc::default(),
            heard: Mutex::default(),
        });
        host.deps.paths = probe.clone();
        probe
    }

    fn order(&self) -> Vec<&'static str> {
        self.order.lock().unwrap().clone()
    }

    fn opened(&self) -> Vec<Opened> {
        self.opened.lock().unwrap().clone()
    }

    /// The frames heard so far, with their session.
    fn heard(&self) -> Vec<(String, PathFrame)> {
        self.heard.lock().unwrap().clone()
    }

    /// What the inbox of the `n`th opened session holds, in order (taken).
    fn received(&self, n: usize) -> Vec<PathFrame> {
        let mut inboxes = self.inboxes.lock().unwrap();
        let mut frames = Vec::new();
        while let Ok(frame) = inboxes[n].try_recv() {
            frames.push(frame);
        }
        frames
    }

    /// The outbox of the `n`th opened session.
    fn outbox(&self, n: usize) -> mpsc::Sender<PathFrame> {
        self.outboxes.lock().unwrap()[n].clone()
    }
}

impl PathExchange for PathsProbe {
    fn open(&self, session: &LiveSession<'_>) -> PathPort {
        self.order.lock().unwrap().push("open");
        self.opened.lock().unwrap().push(Opened {
            session_id: session.session_id.to_owned(),
            transport: session.transport,
            viewer_dir1: session.viewer_dir1,
            unattended: session.unattended,
            mode: session.mode,
            accepted_total: self.stats.accepted_total.load(Ordering::SeqCst),
            live: self.live.count(),
        });
        let inbox = self.inbox.map(|capacity| {
            let (tx, rx) = mpsc::channel(capacity);
            self.inboxes.lock().unwrap().push(rx);
            tx
        });
        let outbox = self.preload.as_ref().map(|frames| {
            let (tx, rx) = mpsc::channel(16);
            for frame in frames {
                tx.try_send(frame.clone()).unwrap();
            }
            self.outboxes.lock().unwrap().push(tx);
            rx
        });
        PathPort { outbox, inbox }
    }

    fn outcome(&self, session_id: &str) -> PathRecord {
        self.order.lock().unwrap().push("outcome");
        assert!(
            self.opened().iter().all(|o| o.session_id == session_id),
            "the outcome of the session served"
        );
        self.record.lock().unwrap().clone()
    }

    fn heard(&self, session_id: &str, frame: &PathFrame) {
        self.order.lock().unwrap().push("heard");
        self.heard
            .lock()
            .unwrap()
            .push((session_id.to_owned(), frame.clone()));
    }
}

/// A tracker that notes its `on_start` and `on_end` in a [`PathsProbe`]'s
/// order, so a test sees which of the two the path calls came between.
struct OrderedSink {
    live: Arc<LiveSessions>,
    order: Arc<Mutex<Vec<&'static str>>>,
    /// Panic inside `on_start`, after the tracker took the session.
    panic_at_start: bool,
}

impl SessionSink for OrderedSink {
    fn on_start(&self, session: &LiveSession<'_>) {
        self.order.lock().unwrap().push("on_start");
        self.live.on_start(session);
        assert!(!self.panic_at_start, "the sink failed");
    }

    fn on_end(&self, session_id: &str, end: Option<&SessionEnd>) {
        self.order.lock().unwrap().push("on_end");
        self.live.on_end(session_id, end);
    }
}

/// The viewer's path frames as the old candidate sink's test spelled them.
fn spelled(frames: Vec<PathFrame>) -> Vec<String> {
    frames
        .into_iter()
        .flat_map(|frame| match frame {
            PathFrame::Candidates(c) => {
                let scope = c.scope_code();
                c.candidates
                    .iter()
                    .map(|c| {
                        let kind = messages::candidate_kind::name(c.kind);
                        format!("{kind} {:?}:{} scope {scope}", c.ip, c.port)
                    })
                    .collect()
            }
            PathFrame::Done => vec!["done".to_owned()],
            PathFrame::TorFallback(reason) => vec![format!("tor {reason:?}")],
            PathFrame::End(reason) => vec![format!("end {reason}")],
        })
        .collect()
}

/// Design `direct` §8.2 (was the M1 candidate sink's test): the viewer's
/// checked path frames reach the session's inbox in order, with their scope
/// and reason, around a `PING`; a busy host still rejects, and opens no path
/// for the sessions it rejects (§5.2 rule 1).
#[tokio::test]
async fn candidates_reach_the_path_inbox_and_busy_hosts_reject() {
    struct Live;
    impl SessionActivity for Live {
        fn session_live(&self) -> bool {
            true
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let probe = PathsProbe::install(
        &mut host,
        Arc::new(LiveSessions::new()),
        Some(PATH_INBOX),
        None,
    );
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    client
        .known
        .pin(host.identity.id(), "Desk of Bob", host_device_pk())
        .unwrap();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut session = match connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap()
    {
        ClientOutcome::Session(s) => s,
        ClientOutcome::Paired { .. } => panic!(),
    };
    session
        .send_candidates(&messages::Candidates {
            candidates: vec![messages::Candidate {
                kind: messages::candidate_kind::HOST,
                ip: vec![192, 0, 2, 1],
                port: 4000,
            }],
            scope: Some(messages::scope::INTERNET),
        })
        .await
        .unwrap();
    session.ping().await.unwrap();
    session.send_candidates_done().await.unwrap();
    session
        .send_tor_fallback(Some(messages::fallback::NO_PATH))
        .await
        .unwrap();
    session.bye(bye::USER).await.unwrap();
    task.await.unwrap().unwrap();
    assert_eq!(
        spelled(probe.received(0)),
        ["host [192, 0, 2, 1]:4000 scope 1", "done", "tor Some(4)"]
    );
    assert_eq!(
        host.deps.stats.path_frames_dropped.load(Ordering::SeqCst),
        0,
        "nothing past the rules"
    );

    // A live remote session suppresses popups: BUSY for sessions and pairing.
    host.deps.activity = Arc::new(Live);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::BUSY),
        "{err}"
    );
    task.await.unwrap().unwrap();
    let other = client_side(
        tmp.path().join("o").as_path(),
        host.identity.id(),
        [0x24; 32],
    );
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(b, &other.cfg, &other.identity, &other.deps, Intent::Session)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            HandshakeError::PairRejected {
                reason: pair_reject::BUSY,
                ..
            }
        ),
        "{err}"
    );
    assert!(matches!(
        task.await.unwrap().unwrap(),
        HostOutcome::PairRejected {
            reason: pair_reject::BUSY,
            ..
        }
    ));
    assert_eq!(host.consent.session_popups(), 1);
    assert_eq!(host.consent.sas_shown().len(), 0);
    assert_eq!(probe.opened().len(), 1, "no path for a rejected session");
}

#[tokio::test]
async fn one_pair_request_in_flight_per_peer() {
    let tmp = tempfile::tempdir().unwrap();
    let host = host_side(tmp.path(), HOST_SEED);
    host.consent.push_pairing(PairScript::Hang);
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    let (a, b) = pipe();
    let first = spawn_host(a, &host);
    let cfg = client.cfg.clone();
    let deps = client.deps.clone();
    let identity = DeviceIdentity::from_seed(&CLIENT_SEED);
    let first_client =
        tokio::spawn(async move { connect(b, &cfg, &identity, &deps, Intent::Session).await });
    // Wait until the first popup is open.
    tokio::time::timeout(Duration::from_secs(5), async {
        while host.deps.stats.pair_pending.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let (a, b) = pipe();
    let second = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            HandshakeError::PairRejected {
                reason: pair_reject::IN_FLIGHT,
                ..
            }
        ),
        "{err}"
    );
    assert!(matches!(
        second.await.unwrap().unwrap(),
        HostOutcome::PairRejected {
            reason: pair_reject::IN_FLIGHT,
            ..
        }
    ));
    first.abort();
    first_client.abort();
}

#[test]
fn scripted_random_repeats_its_last_value() {
    let r = ScriptedRandom::new(vec![vec![1, 2], vec![9]]);
    let mut a = [0u8; 4];
    r.fill(&mut a).unwrap();
    assert_eq!(a, [1, 2, 1, 2]);
    r.fill(&mut a).unwrap();
    assert_eq!(a, [9; 4]);
    r.fill(&mut a).unwrap();
    assert_eq!(a, [9; 4]);
    let empty = ScriptedRandom::default();
    let mut b = [7u8; 2];
    empty.fill(&mut b).unwrap();
    assert_eq!(b, [7, 7], "nothing scripted ⇒ untouched");
    let mut c = [0u8; 8];
    OsRandom.fill(&mut c).unwrap();
}

#[test]
fn audit_events_land_in_the_session_log_without_secrets_or_declared_names() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("sessions.log");
    let log = Arc::new(SessionLog::new(path.clone()));
    let audit = HostAudit::new(log.clone());
    let device = DeviceId::from_bytes([3u8; 32]);
    let token = SessionToken::new([0xAB; 32]);
    let session_id = token.session_id();
    audit.record(AuditEvent::PairRequested {
        device,
        declared_name: "Chosen by the peer".into(),
    });
    audit.record(AuditEvent::PairRejected {
        device,
        declared_name: "Chosen by the peer".into(),
        reason: pair_reject::DENIED,
        host_wide: false,
    });
    audit.record(AuditEvent::SessionStarted {
        device,
        label: "n".into(),
        session_id: session_id.clone(),
        mode: SessionMode::ViewOnly,
        elevation: tornect_core::levels::Elevation::None,
        unattended: false,
    });
    audit.record(AuditEvent::SessionEnded {
        device,
        label: "n".into(),
        session_id: session_id.clone(),
        detail: "PeerBye".into(),
        transport: Some(TransportKind::Lan),
        path: Some(PathSummary {
            outcome: "direct".into(),
            winner: Some("host".into()),
            ipv6: false,
            ms: 412,
            counts: None,
        }),
    });
    audit.record(AuditEvent::PopupSuppressed {
        device,
        label: None,
        popup: SuppressedPopup::Pairing,
    });
    let records = audit.log().read_all().unwrap();
    assert_eq!(records.len(), 5);
    // Pre-pairing lines carry the device but no `peer_name` (§B.8.13: the
    // pinned label only).
    assert_eq!(records[0].peer_device, Some(device));
    assert_eq!(records[0].peer_name, None);
    assert_eq!(records[1].peer_name, None);
    assert_eq!(records[1].detail.as_deref(), Some("DENIED"));
    assert_eq!(records[2].session_id.as_deref(), Some(session_id.as_str()));
    assert_eq!(records[2].peer_name.as_deref(), Some("n"));
    // Design `direct` §8.2: the end carries the media's route and the path
    // summary the path exchange gave; the start carries neither.
    assert_eq!(records[3].event, LogEvent::SessionEnded);
    assert_eq!(records[3].transport, Some(TransportKind::Lan));
    assert_eq!(
        records[3]
            .path_summary
            .as_ref()
            .map(|p| (p.outcome.as_str(), p.ms)),
        Some(("direct", 412))
    );
    assert_eq!(
        (records[2].transport, &records[2].path_summary),
        (None, &None)
    );
    assert_eq!(records[4].event, LogEvent::PopupSuppressedRemoteSession);
    assert_eq!(records[4].detail.as_deref(), Some("pairing"));
    assert_eq!(records[4].during_remote_session, Some(true));
    assert_eq!(records[4].peer_name, None);
    // No token bytes — not even a prefix — reach the file. Four token bytes
    // (`abababab`), not two: the `prev` chain hashes are random hex, and one of
    // four hashes held "abab" by chance about once in 270 runs.
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains("Chosen by the peer"), "{text}");
    assert!(!text.contains("abababab"), "{text}");
    assert!(text.contains(&session_id), "{text}");
    assert_eq!(session_id.len(), 16);
    NoAudit.record(AuditEvent::PairAccepted {
        device,
        label: "x".into(),
    });

    // The limiter-driven rejects are aggregated per (device, reason): nothing
    // is written while the 60 s window is open, one line with `count` at
    // flush (or when the window closes at the next event, or on drop).
    let other = DeviceId::from_bytes([4u8; 32]);
    for _ in 0..3 {
        audit.record(AuditEvent::PairRejected {
            device: other,
            declared_name: "x".into(),
            reason: pair_reject::BANNED,
            host_wide: false,
        });
    }
    audit.record(AuditEvent::PairRejected {
        device: other,
        declared_name: "x".into(),
        reason: pair_reject::IN_FLIGHT,
        host_wide: false,
    });
    for _ in 0..2 {
        audit.record(AuditEvent::SessionDenied {
            device,
            label: "n".into(),
            reason: reject::BUSY,
        });
    }
    assert_eq!(
        audit.log().read_all().unwrap().len(),
        5,
        "buckets still open"
    );
    assert!(HostAudit::aggregates_pair_reject(pair_reject::RATE_LIMITED));
    assert!(!HostAudit::aggregates_pair_reject(pair_reject::TIMEOUT));
    audit.flush();
    let records = audit.log().read_all().unwrap();
    assert_eq!(records.len(), 8);
    let banned = records
        .iter()
        .find(|r| r.event == LogEvent::PairRejected && r.detail.as_deref() == Some("BANNED"))
        .unwrap();
    assert_eq!(banned.count, Some(3));
    assert_eq!(banned.peer_device, Some(other));
    let in_flight = records
        .iter()
        .find(|r| r.event == LogEvent::PairRejected && r.detail.as_deref() == Some("IN_FLIGHT"))
        .unwrap();
    assert_eq!(in_flight.count, Some(1));
    let busy = records
        .iter()
        .find(|r| r.event == LogEvent::SessionDenied && r.detail.as_deref() == Some("BUSY"))
        .unwrap();
    assert_eq!(busy.count, Some(2));
    assert_eq!(busy.peer_device, Some(device));
    // Dropping the last handle flushes what is left.
    audit.record(AuditEvent::SessionDenied {
        device,
        label: "n".into(),
        reason: reject::BUSY,
    });
    drop(audit);
    assert_eq!(log.read_all().unwrap().len(), 9);
}

/// Integration review, files and locks: where the host's handle withholds its
/// lines (a host without its store, whose home's `K_master` cannot be read),
/// nothing is written and the sink says nothing per line, which strangers could
/// cause: the handle says it once for the run, with the count at its end.
#[test]
fn withheld_lines_are_not_warned_per_line() {
    use tornect_core::session_log::KeyUnreadable;
    let capture = capture_logs();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("sessions.log");
    let log = Arc::new(SessionLog::new(path.clone()));
    log.read_key_at_each_append(Arc::new(|| Err(KeyUnreadable)));
    let audit = HostAudit::new(Arc::clone(&log));
    for b in 0..5u8 {
        audit.record(AuditEvent::PairRequested {
            device: DeviceId::from_bytes([b; 32]),
            declared_name: "Chosen by the peer".into(),
        });
    }
    drop((audit, log));
    let logs = capture.lines.text();
    assert!(!path.exists(), "nothing written");
    assert!(!logs.contains("could not append"), "{logs}");
    assert_eq!(
        logs.matches("cannot be read, so lines are not written")
            .count(),
        1,
        "{logs}"
    );
    assert_eq!(logs.matches("lines=5").count(), 1, "{logs}");
}

/// One stranger's attempt with key `seed`: `HELLO`, then `PAIR_REQUEST` if the
/// host answered `HELLO_ACK`; the `PAIR_REJECT` reason it ends with.
async fn stranger_attempt(host: &HostSide, seed: [u8; 32]) -> u16 {
    let (a, b) = pipe();
    let task = spawn_host(a, host);
    let mut raw = RawClient::new(b, &host.identity, seed);
    raw.send_hello(None).await;
    let mut rx = raw.recv().await.unwrap();
    if rx.env.kind == Kind::HelloAck {
        raw.chan.absorb(&rx);
        raw.chan.set_version(1);
        raw.chan.send(&raw_pair_request(), None).await.unwrap();
        rx = raw.recv().await.unwrap();
    }
    assert_eq!(rx.env.kind, Kind::PairReject);
    let body: messages::PairReject = decode_body(&rx.env.body).unwrap();
    drop(raw);
    let _ = task.await;
    body.reason
}

/// Finding premortem-e2e-6: the host's person is told at WARN when a
/// device's pairing requests start being refused for a time (after their own
/// third refusal), and then at most once an hour per device while that
/// device keeps asking; every other refused attempt stays at DEBUG. The
/// device is named by the redacted `peer` field alone.
#[tokio::test(start_paused = true)]
async fn a_ban_is_told_once_and_then_once_an_hour() {
    use super::host::{BAN_BEGAN, BAN_STILL};
    let tmp = tempfile::tempdir().unwrap();
    let (host, _log, _audit) = host_with_log(tmp.path(), 20);
    let capture = capture_logs();
    let warned = |what: &str| {
        capture
            .lines
            .text()
            .lines()
            .filter(|l| l.contains("WARN") && l.contains(what))
            .count()
    };
    for _ in 0..3 {
        host.consent
            .push_pairing(PairScript::Decide(PairDecision::Reject));
        assert_eq!(
            stranger_attempt(&host, [0x64; 32]).await,
            pair_reject::DENIED
        );
    }
    assert_eq!(warned(BAN_BEGAN), 1, "{}", capture.lines.text());
    for _ in 0..3 {
        assert_eq!(
            stranger_attempt(&host, [0x64; 32]).await,
            pair_reject::BANNED
        );
    }
    assert_eq!(
        warned(BAN_STILL),
        0,
        "told when it began, an hour ago is not yet"
    );
    tokio::time::sleep(crate::pairing::BAN_NOTE_EVERY).await;
    for _ in 0..3 {
        assert_eq!(
            stranger_attempt(&host, [0x64; 32]).await,
            pair_reject::BANNED
        );
    }
    let text = capture.lines.text();
    assert_eq!(warned(BAN_STILL), 1, "{text}");
    assert_eq!(warned(BAN_BEGAN), 1, "{text}");
    for line in text.lines().filter(|l| l.contains("WARN")) {
        assert!(line.contains("peer="), "{line}");
    }
}

/// signal-protocol-2, core-storage-1: once the host-wide pairing bucket is
/// empty, a stranger who signs every attempt with a fresh key costs the log
/// one aggregated line per reason and window, not one line per key (which
/// would rotate the whole retained `sessions.log` away in hours).
#[tokio::test]
async fn fresh_keys_on_an_empty_pairing_bucket_write_one_line() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let log = Arc::new(SessionLog::new(tmp.path().join("sessions.log")));
    let audit = Arc::new(HostAudit::new(log.clone()));
    host.deps.audit = audit.clone();
    host.deps.policy = Arc::new(PairingPolicy::new(PairingLimits {
        host_burst: 1,
        host_refill: Duration::from_secs(3600),
        ..PairingLimits::default()
    }));
    // The one host-wide token: a popup, denied.
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Reject));
    assert_eq!(
        stranger_attempt(&host, [0x01; 32]).await,
        pair_reject::DENIED
    );
    const FRESH: u8 = 60;
    for i in 0..FRESH {
        let mut seed = [0x77; 32];
        seed[0] = i;
        assert_eq!(
            stranger_attempt(&host, seed).await,
            pair_reject::RATE_LIMITED
        );
    }
    audit.flush();
    let records = log.read_all().unwrap();
    // pair_requested and pair_rejected{DENIED} of the admitted key, and one
    // host-wide line for every fresh key.
    assert!(
        records.len() <= 3,
        "{} lines for {FRESH} fresh keys",
        records.len()
    );
    let limited = records
        .iter()
        .find(|r| r.event == LogEvent::PairRejected && r.detail.as_deref() == Some("RATE_LIMITED"))
        .unwrap();
    assert_eq!(limited.count, Some(u32::from(FRESH)));
    assert_eq!(limited.distinct, Some(u32::from(FRESH)));
    assert_eq!(limited.peer_device, None);
}

/// signal-protocol-2 (the paired half): a paired device's `SESSION_REQUEST`s
/// that the session limiter refuses write no `session_requested` line each and
/// do not rewrite `trusted-devices.toml`: only the aggregated `BUSY` line.
#[tokio::test]
async fn refused_session_requests_write_one_line_and_leave_the_pins_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let log = Arc::new(SessionLog::new(tmp.path().join("sessions.log")));
    let audit = Arc::new(HostAudit::new(log.clone()));
    host.deps.audit = audit.clone();
    host.deps.session_policy = Arc::new(PairingPolicy::new(PairingLimits {
        host_burst: 0,
        ..PairingLimits::sessions()
    }));
    let device = DeviceIdentity::from_seed(&CLIENT_SEED).id();
    host.trusted.pin(device, "Laptop of Ana").unwrap();
    let pins = tmp.path().join("trusted-devices.toml");
    std::fs::remove_file(&pins).unwrap();
    for _ in 0..10 {
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
        raw.hello_ack().await;
        let rx = raw.request_session().await;
        assert_eq!(rx.env.kind, Kind::SessionReject);
        let body: messages::SessionReject = decode_body(&rx.env.body).unwrap();
        assert_eq!(body.reason, reject::BUSY);
        drop(raw);
        let _ = task.await;
    }
    audit.flush();
    let records = log.read_all().unwrap();
    assert!(
        !records
            .iter()
            .any(|r| r.event == LogEvent::SessionRequested),
        "{records:?}"
    );
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].count, Some(10));
    assert!(!pins.exists(), "trusted-devices.toml was rewritten");
}

/// signal-protocol-2 (the paired half, unattended): a paired device's
/// unattended `SESSION_REQUEST`s that are refused before their PAKE is
/// charged (here: no grant) write no `session_requested` line each, do not
/// rewrite `trusted-devices.toml`, and their refusals share one aggregated
/// line: the unattended flag is no way around the session limiter's bound.
#[tokio::test]
async fn refused_unattended_requests_write_one_line_and_leave_the_pins_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let log = Arc::new(SessionLog::new(tmp.path().join("sessions.log")));
    let audit = Arc::new(HostAudit::new(log.clone()));
    host.deps.audit = audit.clone();
    let device = DeviceIdentity::from_seed(&CLIENT_SEED).id();
    host.trusted.pin(device, "Laptop of Ana").unwrap();
    let pins = tmp.path().join("trusted-devices.toml");
    std::fs::remove_file(&pins).unwrap();
    for _ in 0..10 {
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let mut raw = raw_unattended_request(&host, CLIENT_SEED, b).await;
        let rx = raw.recv().await.unwrap();
        assert_eq!(rx.env.kind, Kind::SessionReject);
        let body: messages::SessionReject = decode_body(&rx.env.body).unwrap();
        assert_eq!(body.reason, reject::NOT_GRANTED);
        drop(raw);
        let _ = task.await;
    }
    audit.flush();
    let records = log.read_all().unwrap();
    assert!(
        !records
            .iter()
            .any(|r| r.event == LogEvent::SessionRequested),
        "{records:?}"
    );
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].event, LogEvent::SessionDenied);
    assert_eq!(records[0].detail.as_deref(), Some("NOT_GRANTED"));
    assert_eq!(records[0].count, Some(10));
    assert!(!pins.exists(), "trusted-devices.toml was rewritten");
}

/// The host's first answer to a `HELLO` from key `seed` (the stream then
/// goes): its kind, and the reason of a `PAIR_REJECT`.
async fn first_answer(host: &HostSide, seed: [u8; 32]) -> (Kind, Option<u16>) {
    let (a, b) = pipe();
    let task = spawn_host(a, host);
    let mut raw = RawClient::new(b, &host.identity, seed);
    raw.send_hello(None).await;
    let rx = raw.recv().await.unwrap();
    let reason = (rx.env.kind == Kind::PairReject).then(|| {
        decode_body::<messages::PairReject>(&rx.env.body)
            .unwrap()
            .reason
    });
    drop(raw);
    let _ = task.await;
    (rx.env.kind, reason)
}

/// signal-protocol-1: `HELLO_ACK` fixes `th_after(HELLO_ACK)`, the host's
/// half of the SAS, so a key this host does not pin is admitted by the
/// pairing limiter before it gets one. A proxying MITM used to open
/// throw-away streams, compute the host's code from each `HELLO_ACK` and
/// drop every stream whose code missed its victim's, uncharged and
/// unlogged. Now each such stream costs an admission; past the bucket the
/// answer to `HELLO` is `PAIR_REJECT{RATE_LIMITED}`, logged on the one
/// host-wide line. A pinned key is not charged at its `HELLO`.
#[tokio::test]
async fn hello_acks_to_unpinned_keys_are_charged_to_the_pairing_limiter() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let log = Arc::new(SessionLog::new(tmp.path().join("sessions.log")));
    let audit = Arc::new(HostAudit::new(log.clone()));
    host.deps.audit = audit.clone();
    let policy = Arc::new(PairingPolicy::new(PairingLimits {
        host_burst: 2,
        host_refill: Duration::from_secs(3600),
        ..PairingLimits::default()
    }));
    host.deps.policy = policy.clone();
    let mut answers = Vec::new();
    for i in 0..4u8 {
        let mut seed = [0x90; 32];
        seed[0] = i;
        answers.push(first_answer(&host, seed).await);
    }
    let limited = (Kind::PairReject, Some(pair_reject::RATE_LIMITED));
    assert_eq!(
        answers,
        [
            (Kind::HelloAck, None),
            (Kind::HelloAck, None),
            limited,
            limited
        ]
    );
    assert_eq!(policy.in_flight(), 0, "an admission ends with its stream");
    assert_eq!(host.consent.sas_shown().len(), 0);

    // The bucket is empty: a pinned key still gets its HELLO_ACK.
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();
    assert_eq!(
        first_answer(&host, CLIENT_SEED).await,
        (Kind::HelloAck, None)
    );

    audit.flush();
    let lines: Vec<_> = log
        .read_all()
        .unwrap()
        .into_iter()
        .filter(|r| r.detail.as_deref() == Some("RATE_LIMITED"))
        .map(|r| (r.count, r.distinct, r.peer_device))
        .collect();
    assert_eq!(lines, [(Some(2), Some(2), None)]);
}

/// signal-protocol-1 (client half): a host answers `PAIR_REJECT` in place of
/// `HELLO_ACK` to a key it does not admit to pairing. The client ends with
/// that refusal, as after its `PAIR_REQUEST`, shows no code and sends
/// nothing more (it used to answer `ERROR{E_BAD_STATE}`).
#[tokio::test]
async fn a_pair_reject_in_place_of_hello_ack_ends_as_a_refused_pairing() {
    let tmp = tempfile::tempdir().unwrap();
    let identity = HostIdentity::from_seed(&HOST_SEED);
    let client = client_side(tmp.path(), identity.id(), CLIENT_SEED);
    let (a, b) = pipe();
    let raw_host = tokio::spawn(async move {
        let mut chan = Channel::new(a, &HostSigner::public_key(&identity));
        let hello = chan
            .recv(Duration::from_secs(5), "HELLO")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hello.env.kind, Kind::Hello);
        chan.absorb(&hello);
        chan.send(
            &messages::PairReject {
                reason: pair_reject::RATE_LIMITED,
                detail: None,
            },
            None,
        )
        .await
        .unwrap();
        chan.recv(Duration::from_secs(5), "after").await
    });
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            HandshakeError::PairRejected {
                reason: pair_reject::RATE_LIMITED,
                ..
            }
        ),
        "{err}"
    );
    let after = raw_host.await.unwrap();
    assert!(matches!(after, Ok(None)), "{after:?}");
    assert!(client.ui.sas_shown().is_empty());
    assert!(!client.known.is_known(&client.cfg.host));
}

/// signal-protocol-1: an honest first pairing costs one admission, the one
/// taken at its `HELLO` and held to the answer, not a second one at its
/// `PAIR_REQUEST`.
#[tokio::test]
async fn a_first_pairing_costs_one_admission() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let policy = Arc::new(PairingPolicy::new(PairingLimits {
        per_peer_burst: 1,
        host_burst: 1,
        host_refill: Duration::from_secs(3600),
        ..PairingLimits::default()
    }));
    host.deps.policy = policy.clone();
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Accept { label: None }));
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let outcome = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::PairOnly,
    )
    .await
    .unwrap();
    assert!(matches!(outcome, ClientOutcome::Paired { .. }));
    let _ = task.await;
    assert_eq!(policy.in_flight(), 0);
    assert!(host.trusted.get(&client.identity.id()).is_some());
}

/// The signaling slots: a key this host does not pin is waited for 20 s
/// after its `HELLO_ACK`, one round trip (the bound the client gives its
/// own `HELLO_ACK`: it sends `PAIR_REQUEST` the moment that frame checks
/// out), not the minute a paired device's `SESSION_REQUEST` gets.
#[tokio::test(start_paused = true)]
async fn an_unpinned_key_gets_one_round_trip_for_its_pair_request() {
    let tmp = tempfile::tempdir().unwrap();
    let host = host_side(tmp.path(), HOST_SEED);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, [0x91; 32]);
    raw.hello_ack().await;
    let started = tokio::time::Instant::now();
    let err = task.await.unwrap().unwrap_err();
    let waited = started.elapsed();
    assert!(
        matches!(err, HandshakeError::Timeout("PAIR_REQUEST")),
        "{err}"
    );
    assert!(
        waited >= Duration::from_secs(20) && waited < Duration::from_secs(21),
        "{waited:?}"
    );
    drop(raw);
}

/// The `sessions.log` lines of pairing admissions that ended without a
/// `PAIR_REQUEST` (finding A): `(count, distinct, peer_device)` of each.
fn abandoned_lines(log: &SessionLog) -> Vec<(Option<u32>, Option<u32>, Option<DeviceId>)> {
    log.read_all()
        .unwrap()
        .into_iter()
        .filter(|r| {
            r.event == LogEvent::PairRejected && r.detail.as_deref() == Some("NO_PAIR_REQUEST")
        })
        .map(|r| (r.count, r.distinct, r.peer_device))
        .collect()
}

/// A host whose audit goes to a `sessions.log` in `tmp` and whose host-wide
/// pairing bucket holds `burst` tokens, never refilled within a test.
fn host_with_log(tmp: &std::path::Path, burst: u32) -> (HostSide, Arc<SessionLog>, Arc<HostAudit>) {
    let mut host = host_side(tmp, HOST_SEED);
    let log = Arc::new(SessionLog::new(tmp.join("sessions.log")));
    let audit = Arc::new(HostAudit::new(log.clone()));
    host.deps.audit = audit.clone();
    host.deps.policy = Arc::new(PairingPolicy::new(PairingLimits {
        host_burst: burst,
        host_refill: Duration::from_secs(3600),
        ..PairingLimits::default()
    }));
    (host, log, audit)
}

/// Finding app-cli-host-1: a host that cannot ask (no terminal: the
/// headless consent) answers no pairing as a person's refusal. Each attempt
/// of an unpinned key is answered `TIMEOUT` (its client says nobody
/// answered), none counts toward the temp-ban, and `sessions.log` says that
/// nobody was asked; the attempts count as unanswered for the host's person.
/// Its session requests are answered `POPUP_TIMEOUT`, never `DENIED`.
#[tokio::test(start_paused = true)]
async fn a_host_that_cannot_ask_refuses_as_nobody_and_bans_no_one() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, log, audit) = host_with_log(tmp.path(), 20);
    host.deps.consent = Arc::new(crate::pairing::AutoDeny);
    let stranger = DeviceIdentity::from_seed(&[0x61; 32]).id();
    for attempt in 0..3 {
        let reason = stranger_attempt(&host, [0x61; 32]).await;
        assert_eq!(reason, pair_reject::TIMEOUT, "attempt {attempt}");
    }
    assert_eq!(host.trusted.banned_until(&stranger), None);
    assert!(host.trusted.snapshot().bans.is_empty(), "nothing counted");
    assert_eq!(host.deps.policy.in_flight(), 0);

    // A paired device's session request: nobody refused it either.
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    host.trusted
        .pin(client.identity.id(), "Laptop of Ana")
        .unwrap();
    client
        .known
        .pin(host.identity.id(), "Desk of Bob", host_device_pk())
        .unwrap();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::POPUP_TIMEOUT),
        "{err}"
    );
    let _ = task.await;

    audit.flush();
    let records = log.read_all().unwrap();
    assert!(
        !records
            .iter()
            .any(|r| r.detail.as_deref() == Some("DENIED")),
        "nobody refused: {records:?}"
    );
    let not_asked: Vec<_> = records
        .iter()
        .filter(|r| r.detail.as_deref() == Some(NOT_ASKED))
        .map(|r| r.event)
        .collect();
    assert_eq!(
        not_asked,
        [
            LogEvent::PairRejected,
            LogEvent::PairRejected,
            LogEvent::PairRejected,
            LogEvent::SessionDenied
        ],
        "{records:?}"
    );
    assert_eq!(abandoned_lines(&log), [], "asked, not abandoned");
}

/// Finding app-ui-consent-2: a pairing card withdrawn before an answer (a
/// kill, another session going live) is no refusal either: `BUSY` to the
/// requester, no temp-ban however often, a `WITHDRAWN` line. A person's
/// refusal stays what it was: `DENIED`, counted.
#[tokio::test(start_paused = true)]
async fn a_withdrawn_card_bans_no_one_and_a_refusal_still_counts() {
    let tmp = tempfile::tempdir().unwrap();
    let (host, log, audit) = host_with_log(tmp.path(), 20);
    let stranger = DeviceIdentity::from_seed(&[0x62; 32]).id();
    for _ in 0..3 {
        host.consent
            .push_pairing(PairScript::Decide(PairDecision::Withdrawn));
        assert_eq!(stranger_attempt(&host, [0x62; 32]).await, pair_reject::BUSY);
    }
    assert_eq!(host.trusted.banned_until(&stranger), None);
    assert!(host.trusted.snapshot().bans.is_empty());

    let refused = DeviceIdentity::from_seed(&[0x63; 32]).id();
    for _ in 0..3 {
        host.consent
            .push_pairing(PairScript::Decide(PairDecision::Reject));
        assert_eq!(
            stranger_attempt(&host, [0x63; 32]).await,
            pair_reject::DENIED
        );
    }
    assert!(
        host.trusted.banned_until(&refused).is_some(),
        "a person said no"
    );

    audit.flush();
    let records = log.read_all().unwrap();
    let details = |d: &str| {
        records
            .iter()
            .filter(|r| r.detail.as_deref() == Some(d))
            .count()
    };
    assert_eq!(details(WITHDRAWN), 3, "{records:?}");
    assert_eq!(details("DENIED"), 3, "{records:?}");
    assert_eq!(details(NOT_ASKED), 0, "{records:?}");
}

/// Finding A of the review of the first fix round: since signal-protocol-1 a
/// key this host does not pin takes its pairing admission at `HELLO`. Fresh
/// keys that drop their streams after `HELLO_ACK` used to empty the
/// host-wide bucket with no popup and no line: every honest first pairing
/// was then refused `RATE_LIMITED` and `sessions.log` showed nothing of what
/// emptied it. Each such admission is now counted on one host-wide line per
/// window, without a device, and the honest pairing's refusal comes with it.
#[tokio::test]
async fn hellos_that_never_ask_leave_a_host_wide_line() {
    const DROPPED: u8 = 21;
    let tmp = tempfile::tempdir().unwrap();
    let (host, log, audit) = host_with_log(tmp.path(), u32::from(DROPPED));
    for i in 0..DROPPED {
        let mut seed = [0x5a; 32];
        seed[0] = i;
        assert_eq!(first_answer(&host, seed).await, (Kind::HelloAck, None));
    }
    assert_eq!(host.consent.sas_shown().len(), 0, "nobody was asked");
    // What the host's person is told: pairing is refused, 21 never asked.
    assert_eq!(host.deps.policy.starved(), Some(u32::from(DROPPED)));
    audit.flush();
    let lines = abandoned_lines(&log);
    let total: u32 = lines.iter().filter_map(|l| l.0).sum();
    assert_eq!(total, u32::from(DROPPED), "{lines:?}");
    assert!(lines.iter().all(|l| l.2.is_none()), "{lines:?}");
    assert_eq!(lines[0].1, Some(u32::from(DROPPED)), "{lines:?}");

    // The honest first pairing that follows is refused, with that line there.
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::PairOnly,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            HandshakeError::PairRejected {
                reason: pair_reject::RATE_LIMITED,
                ..
            }
        ),
        "{err}"
    );
    let _ = task.await;
    audit.flush();
    assert_eq!(abandoned_lines(&log), lines, "the line is still there");
    let limited: Vec<_> = log
        .read_all()
        .unwrap()
        .into_iter()
        .filter(|r| r.detail.as_deref() == Some("RATE_LIMITED"))
        .map(|r| (r.count, r.peer_device))
        .collect();
    assert_eq!(limited, [(Some(1), None)]);
    assert_eq!(host.deps.policy.starved(), Some(u32::from(DROPPED)));
}

/// Finding A: every way an admission taken at `HELLO` ends before its
/// `PAIR_REQUEST` opened the `HELLO`'s commitment is counted: the stream
/// closed, the wait for `PAIR_REQUEST` ran out, a `SESSION_REQUEST` where a
/// `PAIR_REQUEST` was due, a `PAIR_REQUEST` whose nonce does not open the
/// commitment. None of them showed a popup or wrote a line of its own.
#[tokio::test(start_paused = true)]
async fn every_admission_that_ends_before_its_request_is_counted() {
    let tmp = tempfile::tempdir().unwrap();
    let (host, log, audit) = host_with_log(tmp.path(), 20);
    // Closed after HELLO_ACK.
    assert_eq!(
        first_answer(&host, [0x61; 32]).await,
        (Kind::HelloAck, None)
    );
    // Silent until the wait runs out.
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut silent = RawClient::new(b, &host.identity, [0x62; 32]);
    silent.hello_ack().await;
    let err = task.await.unwrap().unwrap_err();
    assert!(
        matches!(err, HandshakeError::Timeout("PAIR_REQUEST")),
        "{err}"
    );
    drop(silent);
    // A SESSION_REQUEST in place of the PAIR_REQUEST.
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut asks = RawClient::new(b, &host.identity, [0x63; 32]);
    asks.hello_ack().await;
    assert_eq!(asks.request_session().await.env.kind, Kind::Error);
    assert!(task.await.unwrap().is_err());
    drop(asks);
    // A PAIR_REQUEST that does not open the HELLO's commitment.
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut wrong = RawClient::new(b, &host.identity, [0x64; 32]);
    wrong.hello_ack().await;
    let request = PairRequest {
        sas_nonce: [0x45; 32],
        ..PairRequest::default()
    };
    wrong.chan.send(&request, None).await.unwrap();
    assert_eq!(wrong.recv().await.unwrap().env.kind, Kind::Error);
    assert!(task.await.unwrap().is_err());
    drop(wrong);

    assert_eq!(host.consent.sas_shown().len(), 0);
    audit.flush();
    assert_eq!(abandoned_lines(&log), [(Some(4), Some(4), None)]);
    // Sixteen tokens are left: pairing is not being refused, and the host's
    // person is told nothing.
    assert_eq!(host.deps.policy.starved(), None);
}

/// Finding A, the other side: a pairing whose `PAIR_REQUEST` came in writes
/// its own lines (`pair_requested`, then the answer, or `REQUESTER_LEFT`
/// when its stream dies at the popup) and is never counted as abandoned,
/// whether it completes or not. Where the host's person is told that pairing
/// is being refused ([`PairingPolicy::starved`]), the pairings a person
/// answered are not counted; the one whose requester left before anyone
/// answered is (the security review of the follow-ups), and so is the one
/// whose card's time ran out, since on the terminal a card can run out
/// without ever having come up (the re-check of the follow-ups).
#[tokio::test(start_paused = true)]
async fn a_pairing_that_asked_is_not_counted_as_abandoned() {
    let tmp = tempfile::tempdir().unwrap();
    let (host, log, audit) = host_with_log(tmp.path(), 4);
    // Completed.
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Accept { label: None }));
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let outcome = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::PairOnly,
    )
    .await
    .unwrap();
    assert!(matches!(outcome, ClientOutcome::Paired { .. }));
    let _ = task.await;
    // Denied by the owner, and left unanswered until the card's time ran out.
    for (seed, script, reason) in [
        (
            [0x68; 32],
            PairScript::Decide(PairDecision::Reject),
            pair_reject::DENIED,
        ),
        ([0x69; 32], PairScript::Hang, pair_reject::TIMEOUT),
    ] {
        host.consent.push_pairing(script);
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let mut raw = RawClient::new(b, &host.identity, seed);
        raw.hello_ack().await;
        raw.chan.send(&raw_pair_request(), None).await.unwrap();
        let outcome = task.await.unwrap().unwrap();
        assert!(
            matches!(outcome, HostOutcome::PairRejected { reason: r, .. } if r == reason),
            "{outcome:?}"
        );
        assert_eq!(raw.recv().await.unwrap().env.kind, Kind::PairReject);
    }
    // The stream dies while its card is up.
    host.consent.push_pairing(PairScript::Hang);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, [0x65; 32]);
    raw.hello_ack().await;
    raw.chan.send(&raw_pair_request(), None).await.unwrap();
    while host.deps.stats.pair_pending.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    drop(raw);
    assert!(task.await.unwrap().is_err());

    audit.flush();
    assert_eq!(abandoned_lines(&log), []);
    let records = log.read_all().unwrap();
    let requested = records
        .iter()
        .filter(|r| r.event == LogEvent::PairRequested)
        .count();
    assert_eq!(requested, 4, "{records:?}");
    assert!(
        records
            .iter()
            .any(|r| r.detail.as_deref() == Some(REQUESTER_LEFT)),
        "{records:?}"
    );
    // The four emptied the budget; the card whose time ran out and the
    // requester that left before anyone answered are counted.
    assert_eq!(host.deps.policy.starved(), Some(2));
}

/// Finding A, its part (b) as the security review of the follow-ups found
/// it open: a stranger knows its own `sas_nonce`, so it can always open its
/// `HELLO`'s commitment and leave at once. Its request then waits for
/// nobody: the leave wins the race with the card (the window and the
/// terminal show theirs only after a paced derivation), and each such
/// attempt spent a host-wide token as a bare `HELLO` does. They used to be
/// left out of the count the host's person is told, so a drain made of them
/// refused every honest first pairing unseen. They are counted now, as
/// attempts that ended before anyone could answer; each keeps its own
/// `REQUESTER_LEFT` line, and none is a `NO_PAIR_REQUEST` one.
#[tokio::test]
async fn requests_that_leave_at_once_are_counted_as_unanswered() {
    const LEFT: u8 = 21;
    let tmp = tempfile::tempdir().unwrap();
    let (host, log, audit) = host_with_log(tmp.path(), u32::from(LEFT));
    for i in 0..LEFT {
        // A card that would never be answered: only the leave ends it.
        host.consent.push_pairing(PairScript::Hang);
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let mut seed = [0x58; 32];
        seed[0] = i;
        let mut raw = RawClient::new(b, &host.identity, seed);
        raw.hello_ack().await;
        raw.chan.send(&raw_pair_request(), None).await.unwrap();
        drop(raw);
        assert!(task.await.unwrap().is_err());
    }
    assert_eq!(host.deps.policy.starved(), Some(u32::from(LEFT)));

    // The honest first pairing that follows is refused.
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::PairOnly,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            HandshakeError::PairRejected {
                reason: pair_reject::RATE_LIMITED,
                ..
            }
        ),
        "{err}"
    );
    let _ = task.await;

    audit.flush();
    let records = log.read_all().unwrap();
    assert!(
        !records
            .iter()
            .any(|r| r.event == LogEvent::PairAccepted || r.detail.as_deref() == Some("DENIED")),
        "nobody answered: {records:?}"
    );
    let left = records
        .iter()
        .filter(|r| r.detail.as_deref() == Some(REQUESTER_LEFT))
        .count();
    assert_eq!(left, usize::from(LEFT), "{records:?}");
    assert_eq!(abandoned_lines(&log), []);
    assert_eq!(host.deps.policy.starved(), Some(u32::from(LEFT)));
}

/// The same part of finding A: while a remote session is live a pairing
/// request is answered `BUSY` with no card at all (§B.8.6.2), after it spent
/// a host-wide token. Those attempts ended before anyone could answer too,
/// so a drain made of them is counted where the host's person is told.
#[tokio::test]
async fn busy_answers_are_counted_as_unanswered() {
    struct Live;
    impl SessionActivity for Live {
        fn session_live(&self) -> bool {
            true
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, _log, _audit) = host_with_log(tmp.path(), 2);
    host.deps.activity = Arc::new(Live);
    for seed in [[0x5b; 32], [0x5c; 32]] {
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let mut raw = RawClient::new(b, &host.identity, seed);
        raw.hello_ack().await;
        raw.chan.send(&raw_pair_request(), None).await.unwrap();
        assert_eq!(raw.recv().await.unwrap().env.kind, Kind::PairReject);
        let outcome = task.await.unwrap().unwrap();
        assert!(
            matches!(
                outcome,
                HostOutcome::PairRejected {
                    reason: pair_reject::BUSY,
                    ..
                }
            ),
            "{outcome:?}"
        );
    }
    assert_eq!(host.consent.sas_shown().len(), 0, "no card");
    assert_eq!(host.deps.policy.starved(), Some(2));
}

/// Finding A of the review of the first fix round, its open question:
/// re-pairs of saved devices (decision M1-32) draw from a host-wide budget
/// of their own. A saved device's re-pair takes nothing from the budget of
/// the keys this host does not pin, and bare `HELLO`s that empty that budget
/// no longer stop it from pairing again; it still asks the owner, and is
/// still charged to its own per-key bucket.
#[tokio::test]
async fn bare_hellos_do_not_stop_a_saved_device_from_pairing_again() {
    async fn re_pair(host: &HostSide) -> ClientOutcome<DuplexStream> {
        // A client that lost this host from its own list pairs again.
        let tmp = tempfile::tempdir().unwrap();
        host.consent
            .push_pairing(PairScript::Decide(PairDecision::Accept { label: None }));
        let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
        let (a, b) = pipe();
        let task = spawn_host(a, host);
        let outcome = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            Intent::PairOnly,
        )
        .await
        .unwrap();
        let _ = task.await;
        outcome
    }
    let tmp = tempfile::tempdir().unwrap();
    let (host, _log, _audit) = host_with_log(tmp.path(), 2);
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Laptop")
        .unwrap();
    assert!(matches!(re_pair(&host).await, ClientOutcome::Paired { .. }));
    // Both tokens of the strangers' budget are still there.
    for i in 0..2u8 {
        let mut seed = [0x70; 32];
        seed[0] = i;
        assert_eq!(first_answer(&host, seed).await, (Kind::HelloAck, None));
    }
    assert_eq!(
        first_answer(&host, [0x7f; 32]).await,
        (Kind::PairReject, Some(pair_reject::RATE_LIMITED))
    );
    // That budget is empty: the saved device pairs again all the same.
    assert!(matches!(re_pair(&host).await, ClientOutcome::Paired { .. }));
    assert_eq!(host.consent.sas_shown().len(), 2, "the owner was asked");
}

/// The security review of the follow-ups (a low): a saved device's re-pair
/// refused because the saved devices' own budget is empty was logged on the
/// host-wide `RATE_LIMITED` line, the one the strangers' empty bucket writes,
/// with no device: the owner could not tell that a saved device was refused,
/// nor which. Only keys this host pins reach that budget, so the refusal is
/// logged with the device, aggregated per device and window like the other
/// refusals a key can repeat.
#[tokio::test]
async fn a_saved_devices_refused_re_pair_names_the_device() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, log, audit) = host_with_log(tmp.path(), 20);
    host.deps.policy = Arc::new(PairingPolicy::new(PairingLimits {
        saved_burst: 1,
        saved_refill: Duration::from_secs(3600),
        ..PairingLimits::default()
    }));
    let device = DeviceIdentity::from_seed(&CLIENT_SEED).id();
    host.trusted.pin(device, "Laptop").unwrap();
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Accept { label: None }));
    let mut ended = Vec::new();
    for _ in 0..2 {
        // A client that lost this host from its own list pairs again.
        let own = tempfile::tempdir().unwrap();
        let client = client_side(own.path(), host.identity.id(), CLIENT_SEED);
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        ended.push(
            match connect(
                b,
                &client.cfg,
                &client.identity,
                &client.deps,
                Intent::PairOnly,
            )
            .await
            {
                Ok(ClientOutcome::Paired { .. }) => None,
                Ok(_) => panic!("a session"),
                Err(HandshakeError::PairRejected { reason, .. }) => Some(reason),
                Err(e) => panic!("{e}"),
            },
        );
        let _ = task.await;
    }
    assert_eq!(ended, [None, Some(pair_reject::RATE_LIMITED)]);
    audit.flush();
    let limited: Vec<_> = log
        .read_all()
        .unwrap()
        .into_iter()
        .filter(|r| r.detail.as_deref() == Some("RATE_LIMITED"))
        .map(|r| (r.count, r.distinct, r.peer_device))
        .collect();
    assert_eq!(limited, [(Some(1), None, Some(device))]);
}

/// Finding C (its line in the state machine): since the ban check moved to
/// `HELLO`, a temp-banned key is refused at every `HELLO` it sends, and the
/// daily log file keeps every INFO line. Its refusal is on `sessions.log`'s
/// aggregated `BANNED` line already, so it is logged at DEBUG; so is a
/// requester that leaves its card, whose `REQUESTER_LEFT` line is there too.
/// Neither is written to the file once per attempt: the host's person is
/// told of a ban at WARN once an hour per device at most (finding
/// premortem-e2e-6), here at the first refused attempt.
#[tokio::test]
async fn what_a_stranger_repeats_is_logged_below_info() {
    const BANNED_SEED: [u8; 32] = [0x66; 32];
    let capture = capture_logs();
    let tmp = tempfile::tempdir().unwrap();
    let host = host_side(tmp.path(), HOST_SEED);
    let banned = DeviceIdentity::from_seed(&BANNED_SEED).id();
    let ban = host.deps.policy.limits().ban;
    for _ in 0..ban.after_rejects {
        host.trusted.record_reject(banned, &ban).unwrap();
    }
    assert!(host.trusted.banned_until(&banned).is_some());
    for _ in 0..3 {
        assert_eq!(
            first_answer(&host, BANNED_SEED).await,
            (Kind::PairReject, Some(pair_reject::BANNED))
        );
    }
    host.consent.push_pairing(PairScript::Hang);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, [0x67; 32]);
    raw.hello_ack().await;
    raw.chan.send(&raw_pair_request(), None).await.unwrap();
    while host.deps.stats.pair_pending.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    drop(raw);
    assert!(task.await.unwrap().is_err());

    let logs = capture.lines.text();
    let repeated: Vec<&str> = logs
        .lines()
        .filter(|l| l.contains("temp-banned") || l.contains("requester left"))
        .collect();
    assert_eq!(repeated.len(), 3, "{logs}");
    assert!(
        repeated.iter().all(|l| l.contains("DEBUG")),
        "{repeated:#?}"
    );
    let told: Vec<&str> = logs.lines().filter(|l| l.contains("WARN")).collect();
    assert_eq!(told.len(), 1, "{logs}");
    assert!(told[0].contains(host::BAN_STILL), "{told:#?}");
}

/// Review note 8: a device removed between its `HELLO` and its
/// `SESSION_REQUEST` is answered `ERROR{E_BAD_STATE}` (signal-protocol-4),
/// and that refusal is now on `sessions.log` too: one aggregated
/// `session_denied` line `UNPAIRED` for the device per window, however
/// often it asks, not one line per attempt.
#[tokio::test]
async fn a_removed_devices_requests_share_one_line() {
    let tmp = tempfile::tempdir().unwrap();
    let (host, log, audit) = host_with_log(tmp.path(), 20);
    let device = DeviceIdentity::from_seed(&CLIENT_SEED).id();
    for _ in 0..5 {
        host.trusted.pin(device, "Laptop").unwrap();
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
        raw.hello_ack().await;
        host.trusted.remove(&device).unwrap();
        let rx = raw.request_session().await;
        assert_eq!(rx.env.kind, Kind::Error);
        let err = task.await.unwrap().unwrap_err();
        assert_eq!(err.violation_code(), Some(codes::E_BAD_STATE), "{err}");
    }
    assert_eq!(host.consent.session_popups(), 0);
    audit.flush();
    let lines: Vec<_> = log
        .read_all()
        .unwrap()
        .into_iter()
        .filter(|r| r.event == LogEvent::SessionDenied)
        .map(|r| (r.detail, r.count, r.peer_device))
        .collect();
    assert_eq!(
        lines,
        [(Some("UNPAIRED".to_owned()), Some(5), Some(device))]
    );
}

/// Review note 1 (ii): a client that believes it is paired, talking to a
/// host that no longer has it saved, is refused at `HELLO` with a
/// `PAIR_REJECT` (signal-protocol-1: only a key the host does not pin gets
/// one there). That says the pairing is lost, whatever the reason: the
/// client ends with `PairingLost`, not with the refusal of a pairing it never
/// asked for.
#[tokio::test]
async fn a_known_host_that_refuses_at_hello_has_lost_the_pairing() {
    let tmp = tempfile::tempdir().unwrap();
    let identity = HostIdentity::from_seed(&HOST_SEED);
    let client = client_side(tmp.path(), identity.id(), CLIENT_SEED);
    client
        .known
        .pin(identity.id(), "Desk", host_device_pk())
        .unwrap();
    for reason in [pair_reject::RATE_LIMITED, pair_reject::IN_FLIGHT] {
        let (a, b) = pipe();
        let identity = HostIdentity::from_seed(&HOST_SEED);
        let raw_host = tokio::spawn(async move {
            let mut chan = Channel::new(a, &HostSigner::public_key(&identity));
            let hello = chan
                .recv(Duration::from_secs(5), "HELLO")
                .await
                .unwrap()
                .unwrap();
            chan.absorb(&hello);
            chan.send(
                &messages::PairReject {
                    reason,
                    detail: None,
                },
                None,
            )
            .await
            .unwrap();
            chan.recv(Duration::from_secs(5), "after").await
        });
        let err = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            Intent::Session,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HandshakeError::PairingLost), "{err}");
        let after = raw_host.await.unwrap();
        assert!(matches!(after, Ok(None)), "{after:?}");
    }
    assert!(client.known.is_known(&client.cfg.host), "nothing forgotten");
}

/// Records every audit event for assertions.
#[derive(Default)]
struct RecordingAudit(Mutex<Vec<AuditEvent>>);

impl HandshakeAudit for RecordingAudit {
    fn record(&self, event: AuditEvent) {
        self.0.lock().unwrap().push(event);
    }
}

/// An unattended request from a paired raw client: `HELLO`, `HELLO_ACK`,
/// then a signed `SESSION_REQUEST{unattended}`; returns the raw client.
async fn raw_unattended_request(
    host: &HostSide,
    seed: [u8; 32],
    stream: DuplexStream,
) -> RawClient {
    let mut raw = RawClient::new(stream, &host.identity, seed);
    raw.send_hello(None).await;
    let ack = raw.recv().await.unwrap();
    assert_eq!(ack.env.kind, Kind::HelloAck);
    raw.chan.absorb(&ack);
    raw.chan.set_version(1);
    let request = SessionRequest {
        caps: Caps {
            codecs: vec!["h264".into()],
            ..Caps::default()
        },
        unattended: Some(messages::UnattendedRequest {
            suite: 1,
            ke1: Some([0u8; 96]),
            want_mode: 0,
            intent: 0,
            admin: None,
            want_elevation: None,
        }),
    };
    raw.chan.send(&request, Some(&raw.identity)).await.unwrap();
    raw
}

/// The `HostOutcome::Session.token` of an unattended accept is the derived
/// `session_token`, never the public `token_confirm` that travels in the
/// accept (§B.8.4.3), and the log's session id derives from it.
#[tokio::test]
async fn unattended_accept_reports_the_derived_session_token() {
    const SESSION_TOKEN: [u8; 32] = [0xA5; 32];
    const TOKEN_CONFIRM: [u8; 32] = [0x5A; 32];

    struct Grant;
    impl UnattendedHook for Grant {
        fn reserved<'a>(
            &'a self,
            _: &'a DeviceId,
            proof: ConsentProof,
        ) -> BoxFuture<'a, Result<ConsentProof, messages::SessionReject>> {
            Box::pin(async move { Ok(proof) })
        }

        fn handle<'a>(
            &'a self,
            ctx: UnattendedContext<'a>,
        ) -> BoxFuture<'a, Result<UnattendedVerdict, HandshakeError>> {
            Box::pin(async move {
                assert!(ctx.request.unattended.is_some());
                let policy = PolicyReceipt::mint(
                    [9u8; 8],
                    SessionMode::Control,
                    TransportPolicy::Any,
                    None,
                    0,
                    false,
                    ReadinessSnapshot::default(),
                    None,
                );
                Ok(UnattendedVerdict::Accept {
                    proof: ConsentProof::Unattended {
                        grant: [9u8; 8],
                        proof_fp: [0u8; 8],
                        policy,
                        block: WindowPassed::Skipped,
                        token: DerivedToken::new(SESSION_TOKEN, TOKEN_CONFIRM),
                    },
                    caps: ChosenCaps::negotiate(&Caps::default(), &ctx.request.caps),
                })
            })
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    host.deps.unattended = Arc::new(Grant);
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = raw_unattended_request(&host, CLIENT_SEED, b).await;
    let rx = raw.recv().await.unwrap();
    assert_eq!(rx.env.kind, Kind::SessionAccept);
    let accept: messages::SessionAccept = decode_body(&rx.env.body).unwrap();
    assert_eq!(accept.session_type(), 1);
    assert_eq!(accept.session_token(), None, "never sent");
    assert_eq!(accept.token_confirm(), Some(&TOKEN_CONFIRM));
    raw.chan.absorb(&rx);
    raw.chan.bye(bye::USER).await.unwrap();
    match task.await.unwrap().unwrap() {
        HostOutcome::Session {
            token, unattended, ..
        } => {
            assert!(unattended);
            assert_eq!(token, SessionToken::new(SESSION_TOKEN));
            assert_ne!(token, SessionToken::new(TOKEN_CONFIRM));
            let started = audit.0.lock().unwrap().iter().find_map(|e| match e {
                AuditEvent::SessionStarted { session_id, .. } => Some(session_id.clone()),
                _ => None,
            });
            assert_eq!(started.as_deref(), Some(token.session_id().as_str()));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(host.consent.session_popups(), 0, "no popup for unattended");
}

/// §B.8.4.1 / §B.8.6.1: a remote `master_off` whose requester vanished before
/// `ADMIN_RESULT` could be written still fires the kill switch. The store change
/// commits before the verdict exists, so the effect on the *other* live sessions
/// must not hang on whether the requester's circuit survived (track D S2).
#[tokio::test]
async fn an_admin_effect_fires_even_when_its_answer_cannot_be_sent() {
    struct AdminAfterHangup {
        hung_up: Arc<tokio::sync::Notify>,
    }
    impl UnattendedHook for AdminAfterHangup {
        fn reserved<'a>(
            &'a self,
            _: &'a DeviceId,
            proof: ConsentProof,
        ) -> BoxFuture<'a, Result<ConsentProof, messages::SessionReject>> {
            Box::pin(async move { Ok(proof) })
        }

        fn handle<'a>(
            &'a self,
            _: UnattendedContext<'a>,
        ) -> BoxFuture<'a, Result<UnattendedVerdict, HandshakeError>> {
            Box::pin(async move {
                self.hung_up.notified().await;
                Ok(UnattendedVerdict::Admin {
                    result: messages::AdminResult {
                        ok: true,
                        detail: None,
                        grant_reach: None,
                    },
                    effect: tornect_core::unattended::guard::AdminEffect::MasterOff,
                })
            })
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let hung_up = Arc::new(tokio::sync::Notify::new());
    host.deps.unattended = Arc::new(AdminAfterHangup {
        hung_up: Arc::clone(&hung_up),
    });
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let raw = raw_unattended_request(&host, CLIENT_SEED, b).await;
    // The requester's stream is gone before the verdict is answered.
    drop(raw);
    hung_up.notify_one();

    let outcome = task.await.unwrap();
    assert!(
        outcome.is_err(),
        "the failed send is still reported: {outcome:?}"
    );
    assert_eq!(
        host.deps.kill.fired(),
        Some(bye::MASTER_OFF),
        "a committed master_off must end live sessions whether or not its answer arrived"
    );
}

/// The unattended seam hands `HandshakeError`s from the AUTH exchange back
/// unchanged; a reject decided after the stream died in a violation is
/// logged but not sent (§B.8.4.5 `AwaitKe3` row).
#[tokio::test]
async fn unattended_hook_errors_propagate_and_dead_streams_are_only_logged() {
    struct Fails;
    impl UnattendedHook for Fails {
        fn reserved<'a>(
            &'a self,
            _: &'a DeviceId,
            proof: ConsentProof,
        ) -> BoxFuture<'a, Result<ConsentProof, messages::SessionReject>> {
            Box::pin(async move { Ok(proof) })
        }

        fn handle<'a>(
            &'a self,
            _: UnattendedContext<'a>,
        ) -> BoxFuture<'a, Result<UnattendedVerdict, HandshakeError>> {
            Box::pin(async { Err(HandshakeError::Timeout("AUTH_RESPONSE")) })
        }
    }
    /// Runs the AUTH exchange; on a violation settles as `AUTH_FAILED` like
    /// the unattended handler does after `settle(fail)`.
    struct Exchanges {
        propagate: bool,
    }
    impl UnattendedHook for Exchanges {
        fn reserved<'a>(
            &'a self,
            _: &'a DeviceId,
            proof: ConsentProof,
        ) -> BoxFuture<'a, Result<ConsentProof, messages::SessionReject>> {
            Box::pin(async move { Ok(proof) })
        }

        fn handle<'a>(
            &'a self,
            ctx: UnattendedContext<'a>,
        ) -> BoxFuture<'a, Result<UnattendedVerdict, HandshakeError>> {
            Box::pin(async move {
                let challenge = messages::AuthChallenge {
                    suite: 1,
                    ke2: Some([0u8; 320]),
                    salt: None,
                    pb: None,
                };
                match ctx.exchange.challenge(challenge).await {
                    Ok(_) => panic!("the test client never answers with KE3"),
                    Err(e) if self.propagate => Err(e),
                    Err(e) => {
                        assert_eq!(e.violation_code(), Some(codes::E_BAD_STATE), "{e}");
                        Ok(UnattendedVerdict::Reject(messages::SessionReject::new(
                            reject::AUTH_FAILED,
                        )))
                    }
                }
            })
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let device = DeviceIdentity::from_seed(&CLIENT_SEED).id();

    // An error from the hook is the host's error.
    let mut host = host_side(tmp.path().join("a").as_path(), HOST_SEED);
    host.deps.unattended = Arc::new(Fails);
    host.trusted.pin(device, "Paired").unwrap();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let _raw = raw_unattended_request(&host, CLIENT_SEED, b).await;
    let err = task.await.unwrap().unwrap_err();
    assert!(
        matches!(err, HandshakeError::Timeout("AUTH_RESPONSE")),
        "{err}"
    );

    // A PING in AwaitKe3 ⇒ E_BAD_STATE on the wire; the hook's AUTH_FAILED is
    // recorded, not sent, and the outcome carries it.
    for propagate in [false, true] {
        let mut host = host_side(tmp.path().join("b").as_path(), HOST_SEED);
        host.deps.unattended = Arc::new(Exchanges { propagate });
        let audit = Arc::new(RecordingAudit::default());
        host.deps.audit = audit.clone();
        host.trusted.pin(device, "Paired").unwrap();
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let mut raw = raw_unattended_request(&host, CLIENT_SEED, b).await;
        let challenge = raw.recv().await.unwrap();
        assert_eq!(challenge.env.kind, Kind::AuthChallenge);
        raw.chan.absorb(&challenge);
        raw.chan.send(&Ping { nonce: 1 }, None).await.unwrap();
        let err = raw.recv().await.unwrap();
        assert_eq!(err.env.kind, Kind::Error);
        let e: messages::Error = decode_body(&err.env.body).unwrap();
        assert_eq!(e.code, codes::E_BAD_STATE);
        assert!(
            raw.recv().await.is_none(),
            "exactly one ERROR frame, then EOF"
        );
        let outcome = task.await.unwrap();
        if propagate {
            let err = outcome.unwrap_err();
            assert_eq!(err.violation_code(), Some(codes::E_BAD_STATE), "{err}");
            assert!(
                !audit
                    .0
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|e| matches!(e, AuditEvent::SessionDenied { .. }))
            );
        } else {
            assert!(matches!(
                outcome.unwrap(),
                HostOutcome::SessionRejected {
                    reason: reject::AUTH_FAILED,
                    ..
                }
            ));
            assert!(audit.0.lock().unwrap().iter().any(|e| matches!(
                e,
                AuditEvent::SessionDenied {
                    reason: reject::AUTH_FAILED,
                    ..
                }
            )));
        }
    }
}

/// `PAIR_REJECT{BUSY}` is answered after the pairing limiter admitted the
/// request, so probing "is a session live?" costs a per-peer and a
/// host-wide token like any other pairing request.
#[tokio::test]
async fn busy_rejects_are_charged_by_the_pairing_limiter() {
    struct Live;
    impl SessionActivity for Live {
        fn session_live(&self) -> bool {
            true
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    host.deps.activity = Arc::new(Live);
    let limits = PairingLimits {
        per_peer_burst: 2,
        per_peer_refill: Duration::from_secs(600),
        host_burst: 3,
        host_refill: Duration::from_secs(600),
        max_tracked_peers: 16,
        ..PairingLimits::default()
    };
    let policy = Arc::new(PairingPolicy::new(limits));
    host.deps.policy = policy.clone();

    // A refusal of the limiter comes in place of `HELLO_ACK`
    // (signal-protocol-1); `BUSY` after the `PAIR_REQUEST`.
    async fn probe(host: &HostSide, seed: [u8; 32]) -> u16 {
        let (a, b) = pipe();
        let task = spawn_host(a, host);
        let mut raw = RawClient::new(b, &host.identity, seed);
        raw.send_hello(None).await;
        let mut rej = raw.recv().await.unwrap();
        if rej.env.kind == Kind::HelloAck {
            raw.chan.absorb(&rej);
            raw.chan.set_version(1);
            raw.chan.send(&raw_pair_request(), None).await.unwrap();
            rej = raw.recv().await.unwrap();
        }
        assert_eq!(rej.env.kind, Kind::PairReject);
        let body: messages::PairReject = decode_body(&rej.env.body).unwrap();
        match task.await.unwrap().unwrap() {
            HostOutcome::PairRejected { reason, .. } => {
                assert_eq!(reason, body.reason);
                reason
            }
            other => panic!("{other:?}"),
        }
    }

    // Key A: two BUSY answers, then its own bucket is empty.
    assert_eq!(probe(&host, [0xA1; 32]).await, pair_reject::BUSY);
    assert_eq!(probe(&host, [0xA1; 32]).await, pair_reject::BUSY);
    assert_eq!(probe(&host, [0xA1; 32]).await, pair_reject::RATE_LIMITED);
    // Key B takes the last host-wide token; key C gets nothing.
    assert_eq!(probe(&host, [0xB1; 32]).await, pair_reject::BUSY);
    assert_eq!(probe(&host, [0xC1; 32]).await, pair_reject::RATE_LIMITED);
    assert_eq!(policy.in_flight(), 0, "slots are released with the answer");
    assert_eq!(host.consent.sas_shown().len(), 0);
}

/// Decision M1-32: a client that lost `known-hosts.toml` may pair again with
/// a host that still pins it (label kept); a host that unpaired the device
/// makes the client report `PairingLost` instead of a bare `E_BAD_STATE`.
#[tokio::test]
async fn pairing_lost_is_reported_and_a_pinned_device_can_re_pair() {
    let tmp = tempfile::tempdir().unwrap();
    let host = host_side(tmp.path(), HOST_SEED);
    let device = DeviceIdentity::from_seed(&CLIENT_SEED).id();

    // The client believes it is paired; the host does not know it.
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    client
        .known
        .pin(host.identity.id(), "Desk of Bob", host_device_pk())
        .unwrap();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, HandshakeError::PairingLost), "{err}");
    let err = task.await.unwrap().unwrap_err();
    assert_eq!(err.violation_code(), Some(codes::E_BAD_STATE), "{err}");

    // The host pins the device under "Paired"; the client forgot the host and
    // pairs again: the popup runs, the label stays, the session proceeds.
    host.trusted.pin(device, "Paired").unwrap();
    client.known.remove(&host.identity.id()).unwrap();
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Accept {
            label: Some("renamed by the host user".into()),
        }));
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let session = match connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap()
    {
        ClientOutcome::Session(s) => s,
        ClientOutcome::Paired { .. } => panic!("expected a session"),
    };
    assert_eq!(host.consent.sas_shown().len(), 1, "the pairing popup ran");
    assert_eq!(client.ui.sas_shown(), host.consent.sas_shown());
    assert!(client.known.is_known(&host.identity.id()));
    session.bye(bye::USER).await.unwrap();
    match task.await.unwrap().unwrap() {
        HostOutcome::Session {
            label, paired_now, ..
        } => {
            assert_eq!(label, "Paired", "a re-pair never changes the pinned label");
            assert!(paired_now);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(host.trusted.get(&device).unwrap().label, "Paired");
}

/// signal-protocol-4: the pin read at `HELLO` can be a minute old by the
/// `SESSION_REQUEST`. A device unpaired in between is answered as an
/// unpaired one (`E_BAD_STATE`, which its client reads as a pairing lost):
/// no card, no `session_requested` line, the device not touched.
#[tokio::test]
async fn a_device_unpaired_after_its_hello_is_refused_at_its_request() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();
    let device = DeviceIdentity::from_seed(&CLIENT_SEED).id();
    host.trusted.pin(device, "Laptop").unwrap();
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    host.trusted.remove(&device).unwrap();
    let rx = raw.request_session().await;
    assert_eq!(rx.env.kind, Kind::Error);
    let body: messages::Error = decode_body(&rx.env.body).unwrap();
    assert_eq!(body.code, codes::E_BAD_STATE);
    let err = task.await.unwrap().unwrap_err();
    assert_eq!(err.violation_code(), Some(codes::E_BAD_STATE), "{err}");
    assert_eq!(host.consent.session_popups(), 0);
    assert!(
        !audit
            .0
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, AuditEvent::SessionRequested { .. })),
        "{:?}",
        audit.0.lock().unwrap()
    );
}

/// Allows the session after unpairing its device, as an owner who removes
/// the device while its card is up and then clicks Allow on that card.
struct UnpairsThenAllows {
    trusted: Arc<TrustedDeviceStore>,
    device: DeviceId,
}

impl crate::pairing::Consent for UnpairsThenAllows {
    fn pairing<'a>(
        &'a self,
        _: &'a crate::pairing::PairingPeer,
        _: &'a str,
    ) -> BoxFuture<'a, PairDecision> {
        Box::pin(async { PairDecision::Reject })
    }

    fn session<'a>(
        &'a self,
        _: &'a crate::pairing::TrustedPeer,
        _: &'a crate::pairing::SessionRequestSummary,
    ) -> BoxFuture<'a, SessionDecision> {
        Box::pin(async move {
            self.trusted.remove(&self.device).unwrap();
            SessionDecision::AllowOnce
        })
    }
}

/// signal-protocol-4: a device unpaired while its session card was up gets
/// no session for the Allow on that card: `SESSION_REJECT{DENIED}`, nothing
/// accepted or started.
#[tokio::test]
async fn an_allow_for_a_device_unpaired_meanwhile_starts_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let device = DeviceIdentity::from_seed(&CLIENT_SEED).id();
    host.trusted.pin(device, "Laptop").unwrap();
    host.deps.consent = Arc::new(UnpairsThenAllows {
        trusted: host.trusted.clone(),
        device,
    });
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    let rx = raw.request_session().await;
    assert_eq!(rx.env.kind, Kind::SessionReject);
    let body: messages::SessionReject = decode_body(&rx.env.body).unwrap();
    assert_eq!(body.reason, reject::DENIED);
    assert!(matches!(
        task.await.unwrap().unwrap(),
        HostOutcome::SessionRejected {
            reason: reject::DENIED,
            ..
        }
    ));
    assert_eq!(host.deps.stats.accepted_total.load(Ordering::SeqCst), 0);
    assert!(host.trusted.get(&device).is_none());
}

/// §B.6 / §B.8.16: `session_ended` follows `session_started` whichever way
/// the `Established` phase ends — a peer that sends an illegal kind, a wrong
/// `msg_id` or half a frame cannot erase its own session-end line.
#[tokio::test]
async fn session_end_is_logged_whichever_way_the_established_phase_ends() {
    #[derive(Clone, Copy)]
    enum Way {
        IllegalKind,
        BadMsgId,
        Truncated,
        Bye,
    }
    let tmp = tempfile::tempdir().unwrap();
    let device = DeviceIdentity::from_seed(&CLIENT_SEED).id();
    for (way, expected) in [
        (Way::IllegalKind, "E_BAD_STATE"),
        (Way::BadMsgId, "E_BAD_MSG_ID"),
        (Way::Truncated, "truncated"),
        (Way::Bye, "PeerBye(1)"),
    ] {
        let mut host = host_side(tmp.path(), HOST_SEED);
        let audit = Arc::new(RecordingAudit::default());
        host.deps.audit = audit.clone();
        host.trusted.pin(device, "Paired").unwrap();
        host.consent
            .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
        raw.hello_ack().await;
        let accept = raw.request_session().await;
        assert_eq!(accept.env.kind, Kind::SessionAccept);
        raw.chan.absorb(&accept);
        let outcome = match way {
            Way::IllegalKind => {
                raw.chan.send(&raw_pair_request(), None).await.unwrap();
                task.await.unwrap()
            }
            Way::BadMsgId => {
                let mut stream = raw.chan.into_stream();
                let env = Envelope::new(1, 99, Kind::Ping, encode_body(&Ping { nonce: 1 }));
                write_frame(&mut stream, &env.encode()).await.unwrap();
                task.await.unwrap()
            }
            Way::Truncated => {
                let mut stream = raw.chan.into_stream();
                stream.write_all(&[0, 0, 0, 10, 1, 2, 3]).await.unwrap();
                drop(stream);
                task.await.unwrap()
            }
            Way::Bye => {
                raw.chan.bye(bye::USER).await.unwrap();
                task.await.unwrap()
            }
        };
        match way {
            Way::IllegalKind => assert_eq!(
                outcome.unwrap_err().violation_code(),
                Some(codes::E_BAD_STATE)
            ),
            Way::BadMsgId => assert_eq!(
                outcome.unwrap_err().violation_code(),
                Some(codes::E_BAD_MSG_ID)
            ),
            Way::Truncated => assert!(matches!(
                outcome.unwrap_err(),
                HandshakeError::Frame(FrameError::Truncated)
            )),
            Way::Bye => assert!(matches!(
                outcome.unwrap(),
                HostOutcome::Session {
                    end: SessionEnd::PeerBye(bye::USER),
                    ..
                }
            )),
        }
        let events = audit.0.lock().unwrap().clone();
        let started = events
            .iter()
            .position(|e| matches!(e, AuditEvent::SessionStarted { .. }))
            .expect("session_started");
        let ended = events
            .iter()
            .position(|e| matches!(e, AuditEvent::SessionEnded { .. }))
            .expect("session_ended");
        assert!(ended > started, "{expected}: {events:?}");
        let (
            AuditEvent::SessionStarted { session_id: s, .. },
            AuditEvent::SessionEnded {
                session_id: e,
                detail,
                ..
            },
        ) = (&events[started], &events[ended])
        else {
            unreachable!()
        };
        assert_eq!(s, e);
        assert_eq!(detail, expected);
        assert_eq!(host.deps.stats.established.load(Ordering::SeqCst), 0);
    }
}

/// The two client-side waits the plan fixes (§B.8.4.5: `SESSION_ACCEPT` is
/// the fixed `30 + 60 + 20 s = 110 s`, never shortened by grant policy;
/// decision M1-13: `PAIR_ACCEPT` 90 s) actually elapse against a host that
/// answers `HELLO_ACK` and then goes silent.
#[tokio::test(start_paused = true)]
async fn client_timeouts_are_the_plan_values() {
    let tmp = tempfile::tempdir().unwrap();
    let real = HostIdentity::from_seed(&HOST_SEED);
    let real_pk = HostSigner::public_key(&real);

    // A known host: HELLO_ACK, the SESSION_REQUEST taken, then nothing.
    let client = client_side(tmp.path(), real.id(), CLIENT_SEED);
    client
        .known
        .pin(real.id(), "Desk of Bob", host_device_pk())
        .unwrap();
    let (a, b) = pipe();
    let signer = HostIdentity::from_seed(&HOST_SEED);
    let silent = tokio::spawn(async move {
        let mut h = RawHost::new(a, &real_pk);
        h.take_hello().await;
        h.ack(&signer).await;
        h.take(Kind::SessionRequest).await;
        // Holds the stream open until the client gives up.
        h.chan.recv(Duration::from_secs(3600), "nothing").await
    });
    let started = tokio::time::Instant::now();
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, HandshakeError::Timeout("SESSION_ACCEPT")),
        "{err}"
    );
    assert_eq!(started.elapsed(), timeouts::SESSION_ACCEPT);
    assert!(
        matches!(silent.await.unwrap(), Ok(None)),
        "the client hung up without a frame"
    );

    // An unknown host: HELLO_ACK, the PAIR_REQUEST taken, then nothing ⇒
    // 90 s, nothing pinned, no confirm popup.
    let fresh = client_side(tmp.path().join("fresh").as_path(), real.id(), CLIENT_SEED);
    let (a, b) = pipe();
    let signer = HostIdentity::from_seed(&HOST_SEED);
    let silent = tokio::spawn(async move {
        let mut h = RawHost::new(a, &real_pk);
        h.take_hello().await;
        h.ack(&signer).await;
        h.take(Kind::PairRequest).await;
        h.chan.recv(Duration::from_secs(3600), "nothing").await
    });
    let started = tokio::time::Instant::now();
    let err = connect(b, &fresh.cfg, &fresh.identity, &fresh.deps, Intent::Session)
        .await
        .unwrap_err();
    assert!(
        matches!(err, HandshakeError::Timeout("PAIR_ACCEPT")),
        "{err}"
    );
    assert_eq!(started.elapsed(), timeouts::PAIR_ACCEPT);
    assert!(matches!(silent.await.unwrap(), Ok(None)));
    assert!(!fresh.known.is_known(&real.id()));
    assert_eq!(fresh.ui.sas_shown().len(), 1, "the SAS was on screen");
    assert!(
        fresh.ui.asked.lock().unwrap().is_empty(),
        "no confirm popup"
    );
}

/// P1, client half (§B.8.4.5 strict alternation): a `PING` from the host
/// before `HELLO_ACK`, before `PAIR_ACCEPT` or before `SESSION_ACCEPT` is
/// answered with exactly one `ERROR{E_BAD_STATE}` and a close; after the
/// accept it is answered with `PONG` and both sides hold the same `th`.
#[tokio::test]
async fn client_strict_alternation_answers_ping_only_after_the_accept() {
    let tmp = tempfile::tempdir().unwrap();
    let real = HostIdentity::from_seed(&HOST_SEED);
    let real_pk = HostSigner::public_key(&real);
    for paired in [false, true] {
        let windows = if paired { 2 } else { 3 };
        for ping_at in 0..=windows {
            let client = client_side(
                tmp.path().join(format!("{paired}-{ping_at}")).as_path(),
                real.id(),
                CLIENT_SEED,
            );
            if paired {
                client
                    .known
                    .pin(real.id(), "Desk of Bob", host_device_pk())
                    .unwrap();
            }
            let (a, b) = pipe();
            let signer = HostIdentity::from_seed(&HOST_SEED);
            let host = tokio::spawn(async move {
                let mut h = RawHost::new(a, &real_pk);
                // Inject the PING and collect everything the client sends until EOF.
                async fn inject(h: &mut RawHost) -> (Vec<Kind>, Option<[u8; 32]>) {
                    h.chan.send(&Ping { nonce: 9 }, None).await.unwrap();
                    let mut kinds = Vec::new();
                    while let Ok(Some(rx)) = h.chan.recv(Duration::from_secs(5), "after").await {
                        if rx.env.kind == Kind::Error {
                            let e: messages::Error = decode_body(&rx.env.body).unwrap();
                            assert_eq!(e.code, codes::E_BAD_STATE);
                        }
                        kinds.push(rx.env.kind);
                    }
                    (kinds, None)
                }
                let mut pos = 0;
                h.take_hello().await;
                if ping_at == pos {
                    return inject(&mut h).await;
                }
                pos += 1;
                h.ack(&signer).await;
                if !paired {
                    h.take(Kind::PairRequest).await;
                    if ping_at == pos {
                        return inject(&mut h).await;
                    }
                    pos += 1;
                    let accept = messages::PairAccept {
                        host_device_pk: host_device_pk(),
                        host_name: "Desk of Bob".into(),
                    };
                    h.chan.send(&accept, None).await.unwrap();
                }
                h.take(Kind::SessionRequest).await;
                if ping_at == pos {
                    return inject(&mut h).await;
                }
                h.chan.send(&genuine_accept(), Some(&signer)).await.unwrap();
                // After the accept: PING then BYE; the PONG comes back first.
                h.chan.send(&Ping { nonce: 9 }, None).await.unwrap();
                let pong = h
                    .chan
                    .recv(Duration::from_secs(5), "pong")
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(pong.env.kind, Kind::Pong);
                let p: Pong = decode_body(&pong.env.body).unwrap();
                assert_eq!(p.nonce, 9);
                h.chan.bye(bye::USER).await.unwrap();
                (vec![Kind::Pong], Some(h.chan.th()))
            });
            let result = connect(
                b,
                &client.cfg,
                &client.identity,
                &client.deps,
                Intent::Session,
            )
            .await;
            if ping_at < windows {
                let err = result.unwrap_err();
                assert_eq!(
                    err.violation_code(),
                    Some(codes::E_BAD_STATE),
                    "paired {paired}, ping at {ping_at}: {err}"
                );
                let (kinds, _) = host.await.unwrap();
                assert_eq!(
                    kinds,
                    [Kind::Error],
                    "exactly one ERROR then EOF (paired {paired}, ping at {ping_at})"
                );
                if !paired && ping_at < 2 {
                    assert!(!client.known.is_known(&real.id()));
                }
            } else {
                let mut session = match result.unwrap() {
                    ClientOutcome::Session(s) => s,
                    ClientOutcome::Paired { .. } => panic!("expected a session"),
                };
                // The PING is answered inside `next_event`; the BYE the host
                // sends once it has the PONG is what it reports.
                let event = session.next_event(Duration::from_secs(5)).await.unwrap();
                assert_eq!(
                    event,
                    Some(SessionEvent::Bye {
                        reason: bye::USER,
                        detail: None
                    })
                );
                let (kinds, th) = host.await.unwrap();
                assert_eq!(kinds, [Kind::Pong]);
                assert_eq!(Some(session.th()), th, "th identical on both sides");
            }
        }
    }
}

/// The Tor circuit is a heartbeat channel in both directions (§B.2): a host
/// `PING` that arrives while the client waits for its own `PONG` is answered
/// in place, an M2 frame that arrives meanwhile is queued for `next_event`,
/// and a `PONG` with the wrong nonce is still `E_BAD_STATE`.
#[tokio::test]
async fn client_ping_answers_a_host_ping_and_queues_m2_frames() {
    let tmp = tempfile::tempdir().unwrap();
    let real = HostIdentity::from_seed(&HOST_SEED);
    let real_pk = HostSigner::public_key(&real);
    for wrong_nonce in [false, true] {
        let client = client_side(
            tmp.path().join(format!("{wrong_nonce}")).as_path(),
            real.id(),
            CLIENT_SEED,
        );
        client
            .known
            .pin(real.id(), "Desk of Bob", host_device_pk())
            .unwrap();
        let (a, b) = pipe();
        let signer = HostIdentity::from_seed(&HOST_SEED);
        let host = tokio::spawn(async move {
            let mut h = RawHost::new(a, &real_pk);
            h.take_hello().await;
            h.ack(&signer).await;
            h.take(Kind::SessionRequest).await;
            h.chan.send(&genuine_accept(), Some(&signer)).await.unwrap();
            let ping = h
                .chan
                .recv(Duration::from_secs(5), "ping")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(ping.env.kind, Kind::Ping);
            let nonce = decode_body::<Ping>(&ping.env.body).unwrap().nonce;
            // The host's own heartbeat and an M2 frame, then the answer.
            h.chan.send(&Ping { nonce: 42 }, None).await.unwrap();
            h.chan.send(&host_candidates(), None).await.unwrap();
            let answer = Pong {
                nonce: if wrong_nonce { nonce ^ 1 } else { nonce },
            };
            h.chan.send(&answer, None).await.unwrap();
            // The client answers the host's PING before it sees the PONG.
            let reply = h
                .chan
                .recv(Duration::from_secs(5), "reply")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(reply.env.kind, Kind::Pong);
            assert_eq!(decode_body::<Pong>(&reply.env.body).unwrap().nonce, 42);
            if wrong_nonce {
                let reply = h
                    .chan
                    .recv(Duration::from_secs(5), "error")
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(reply.env.kind, Kind::Error);
                let e: messages::Error = decode_body(&reply.env.body).unwrap();
                assert_eq!(e.code, codes::E_BAD_STATE);
                assert!(
                    h.chan
                        .recv(Duration::from_secs(5), "eof")
                        .await
                        .unwrap()
                        .is_none()
                );
                return;
            }
            h.chan.bye(bye::USER).await.unwrap();
        });
        let mut session = match connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            Intent::Session,
        )
        .await
        .unwrap()
        {
            ClientOutcome::Session(s) => s,
            ClientOutcome::Paired { .. } => panic!("expected a session"),
        };
        let result = session.ping().await;
        if wrong_nonce {
            let err = result.unwrap_err();
            assert_eq!(err.violation_code(), Some(codes::E_BAD_STATE), "{err}");
            host.await.unwrap();
            continue;
        }
        result.unwrap();
        assert_eq!(
            session.next_event(Duration::from_secs(5)).await.unwrap(),
            Some(SessionEvent::Candidates(host_candidates())),
            "the M2 frame that arrived during ping is delivered first"
        );
        assert_eq!(
            session.next_event(Duration::from_secs(5)).await.unwrap(),
            Some(SessionEvent::Bye {
                reason: bye::USER,
                detail: None
            })
        );
        host.await.unwrap();
    }
}

/// The final review's queue cap: a paired host that floods path frames while
/// the viewer's `ping` waits for its `PONG` cannot grow the viewer's memory.
/// The queue keeps what a host sends in a whole session, each kind within
/// its share (`MAX_PATH_CANDIDATES` `CANDIDATES`, one `CANDIDATES_DONE`, one
/// `TOR_FALLBACK`), in arrival order, so the flood of `CANDIDATES` does not
/// push the `TOR_FALLBACK` behind it out; the rest is dropped and counted,
/// never answered, and the session goes on.
#[tokio::test]
async fn a_host_flooding_path_frames_during_a_ping_is_capped() {
    const FLOOD: usize = 500;
    let tmp = tempfile::tempdir().unwrap();
    let real = HostIdentity::from_seed(&HOST_SEED);
    let real_pk = HostSigner::public_key(&real);
    let client = client_side(tmp.path(), real.id(), CLIENT_SEED);
    client
        .known
        .pin(real.id(), "Desk of Bob", host_device_pk())
        .unwrap();
    let (a, b) = pipe();
    let signer = HostIdentity::from_seed(&HOST_SEED);
    let host = tokio::spawn(async move {
        let mut h = RawHost::new(a, &real_pk);
        h.take_hello().await;
        h.ack(&signer).await;
        h.take(Kind::SessionRequest).await;
        h.chan.send(&genuine_accept(), Some(&signer)).await.unwrap();
        let ping = h
            .chan
            .recv(Duration::from_secs(5), "ping")
            .await
            .unwrap()
            .unwrap();
        let nonce = decode_body::<Ping>(&ping.env.body).unwrap().nonce;
        for _ in 0..FLOOD {
            h.chan.send(&host_candidates(), None).await.unwrap();
        }
        for _ in 0..3 {
            h.chan
                .send(&messages::CandidatesDone {}, None)
                .await
                .unwrap();
        }
        for reason in [Some(messages::fallback::QUIC), None] {
            h.chan
                .send(&messages::TorFallback { reason }, None)
                .await
                .unwrap();
        }
        h.chan.send(&Pong { nonce }, None).await.unwrap();
        h.chan.bye(bye::USER).await.unwrap();
    });
    let mut session = match connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap()
    {
        ClientOutcome::Session(s) => s,
        ClientOutcome::Paired { .. } => panic!("expected a session"),
    };
    session.ping().await.unwrap();
    let dropped = u64::try_from(FLOOD - host::MAX_PATH_CANDIDATES + 2 + 1).unwrap();
    assert_eq!(session.pending_dropped(), dropped);
    let mut expected = vec![SessionEvent::Candidates(host_candidates()); host::MAX_PATH_CANDIDATES];
    expected.push(SessionEvent::CandidatesDone);
    expected.push(SessionEvent::TorFallback(Some(messages::fallback::QUIC)));
    assert_eq!(expected.len(), client::MAX_PENDING);
    for want in expected {
        assert_eq!(
            session.next_event(Duration::from_secs(5)).await.unwrap(),
            Some(want)
        );
    }
    assert_eq!(
        session.next_event(Duration::from_secs(5)).await.unwrap(),
        Some(SessionEvent::Bye {
            reason: bye::USER,
            detail: None
        }),
        "the session went on: nothing was answered"
    );
    assert_eq!(session.pending_dropped(), dropped);
    host.await.unwrap();
}

/// SLICE-D D2 (the `PING` half of SLICE-B2 B2-8): a host `PING` is answered
/// inside `next_event` without moving its deadline. A host that pings every
/// 5 s must not keep a 10 s wait, and with it `tornect connect --pings N`,
/// from ever ending.
#[tokio::test(start_paused = true)]
async fn host_pings_do_not_move_the_next_event_deadline() {
    let tmp = tempfile::tempdir().unwrap();
    let real = HostIdentity::from_seed(&HOST_SEED);
    let real_pk = HostSigner::public_key(&real);
    let client = client_side(tmp.path(), real.id(), CLIENT_SEED);
    client
        .known
        .pin(real.id(), "Desk of Bob", host_device_pk())
        .unwrap();
    let (a, b) = pipe();
    let signer = HostIdentity::from_seed(&HOST_SEED);
    let host = tokio::spawn(async move {
        let mut h = RawHost::new(a, &real_pk);
        h.take_hello().await;
        h.ack(&signer).await;
        h.take(Kind::SessionRequest).await;
        h.chan.send(&genuine_accept(), Some(&signer)).await.unwrap();
        // A PING every 5 s, until the client goes; count the answers.
        let mut answered = 0u32;
        for nonce in 0u64.. {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if h.chan.send(&Ping { nonce }, None).await.is_err() {
                break;
            }
            match h.chan.recv(Duration::from_secs(5), "pong").await {
                Ok(Some(rx)) if rx.env.kind == Kind::Pong => answered += 1,
                _ => break,
            }
        }
        answered
    });
    let mut session = match connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap()
    {
        ClientOutcome::Session(s) => s,
        ClientOutcome::Paired { .. } => panic!("expected a session"),
    };
    let start = tokio::time::Instant::now();
    let waited = tokio::time::timeout(
        Duration::from_secs(60),
        session.next_event(Duration::from_secs(10)),
    )
    .await;
    let result =
        waited.expect("next_event(10 s) was still waiting at 60 s: every host PING restarted it");
    assert!(
        matches!(result, Err(HandshakeError::Timeout(_))),
        "{result:?}"
    );
    assert_eq!(start.elapsed(), Duration::from_secs(10));
    drop(session);
    assert!(
        host.await.unwrap() >= 1,
        "the host's PINGs were answered in place"
    );
}

/// A client end whose writes are counted and can be frozen (a host that
/// withholds credit), with the raw host of an established session
/// ([`harness::raw_session`]).
async fn raw_client_session() -> (
    client::ClientSession<FrozenWrites>,
    Channel<DuplexStream>,
    Arc<std::sync::atomic::AtomicBool>,
    Arc<std::sync::atomic::AtomicUsize>,
) {
    let (a, b) = pipe();
    let frozen = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let stream = FrozenWrites {
        inner: a,
        frozen: frozen.clone(),
        writes: writes.clone(),
    };
    let (session, host) = harness::raw_session(stream, b).await;
    (session, host, frozen, writes)
}

/// Design `direct` §8.2: `take_event` handles one frame and never writes.
/// Host `PING`s leave their `PONG`s owed, at most `MAX_OWED` (the oldest are
/// dropped and counted), M2 frames are events, and `flush_owed` alone writes
/// the answers, oldest first. After the host's `BYE` the session is closing.
#[tokio::test(start_paused = true)]
async fn take_event_never_writes_and_leaves_the_pongs_owed() {
    let (mut session, mut host, _frozen, writes) = raw_client_session().await;
    for nonce in 0..6u64 {
        host.send(&Ping { nonce }, None).await.unwrap();
    }
    host.send(&messages::CandidatesDone {}, None).await.unwrap();
    let before = writes.load(Ordering::SeqCst);
    let event = loop {
        session.event_ready().await.unwrap();
        if let Some(event) = session.take_event().unwrap() {
            break event;
        }
    };
    assert_eq!(event, SessionEvent::CandidatesDone);
    assert_eq!(writes.load(Ordering::SeqCst), before, "take_event wrote");
    assert!(session.owes());
    assert_eq!(session.owed_dropped(), 2, "six PINGs, four PONGs owed");
    assert_eq!(client::MAX_OWED, 4);
    session.flush_owed().await.unwrap();
    assert!(!session.owes());
    for nonce in 2..6u64 {
        let rx = host
            .recv(Duration::from_secs(1), "pong")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx.env.kind, Kind::Pong);
        assert_eq!(decode_body::<Pong>(&rx.env.body).unwrap().nonce, nonce);
    }
    host.bye(bye::USER).await.unwrap();
    session.event_ready().await.unwrap();
    assert_eq!(
        session.take_event().unwrap(),
        Some(SessionEvent::Bye {
            reason: bye::USER,
            detail: None
        })
    );
    assert!(
        matches!(session.event_ready().await, Err(HandshakeError::Aborted(_))),
        "closing after the host's BYE"
    );
}

/// Design `direct` §8.2: a fault after the accept comes back from
/// `take_event` unanswered, with nothing written; `fail_bounded` then
/// answers it with `ERROR{code}` and the close, and gives up at exactly
/// `timeouts::BYE` on a host that stops reading.
#[tokio::test(start_paused = true)]
async fn take_event_returns_faults_unanswered_and_fail_bounded_is_bounded() {
    let cases: [(&str, u16); 4] = [
        ("msg_id", codes::E_BAD_MSG_ID),
        ("unsolicited PONG", codes::E_BAD_STATE),
        ("malformed CANDIDATES", codes::E_BAD_LEN),
        ("too large", codes::E_TOO_LARGE),
    ];
    for (case, code) in cases {
        for host_reads in [true, false] {
            let (mut session, host, frozen, writes) = raw_client_session().await;
            let msg_id = host.next_tx_id();
            let mut stream = host.into_stream();
            let ping = encode_body(&Ping { nonce: 1 });
            match case {
                "msg_id" => {
                    let env = Envelope::new(1, msg_id + 1, Kind::Ping, ping);
                    write_frame(&mut stream, &env.encode()).await.unwrap();
                }
                "unsolicited PONG" => {
                    let env = Envelope::new(1, msg_id, Kind::Pong, encode_body(&Pong { nonce: 7 }));
                    write_frame(&mut stream, &env.encode()).await.unwrap();
                }
                "malformed CANDIDATES" => {
                    let env = Envelope::new(1, msg_id, Kind::Candidates, vec![0xff]);
                    write_frame(&mut stream, &env.encode()).await.unwrap();
                }
                _ => {
                    let len = u32::try_from(MAX_FRAME_LEN + 1).unwrap();
                    stream.write_all(&len.to_be_bytes()).await.unwrap();
                }
            }
            let before = writes.load(Ordering::SeqCst);
            session.event_ready().await.unwrap();
            let err = session.take_event().unwrap_err();
            assert_eq!(err.violation_code(), Some(code), "{case}: {err}");
            assert_eq!(
                writes.load(Ordering::SeqCst),
                before,
                "{case}: answered in place"
            );
            frozen.store(!host_reads, Ordering::SeqCst);
            let started = tokio::time::Instant::now();
            let err = session.fail_bounded(err).await;
            assert_eq!(err.violation_code(), Some(code), "{case}: {err}");
            if host_reads {
                let answer = crate::framing::read_frame(&mut stream)
                    .await
                    .unwrap()
                    .unwrap();
                let env = Envelope::decode(&answer).unwrap();
                assert_eq!(env.kind, Kind::Error, "{case}");
                let e: messages::Error = decode_body(&env.body).unwrap();
                assert_eq!(e.code, code, "{case}");
                assert!(
                    crate::framing::read_frame(&mut stream)
                        .await
                        .unwrap()
                        .is_none(),
                    "{case}: then closed"
                );
            } else {
                assert_eq!(
                    started.elapsed(),
                    timeouts::BYE,
                    "{case}: fail_bounded gave up after something other than timeouts::BYE"
                );
            }
        }
    }
}

/// Design `direct` §12.1 kill liveness, viewer side, at the session API (the
/// path chooser that will race it arrives with step A17): a host `PING` that
/// arrives while this side's window is full leaves a `PONG` owed, and the
/// caller's stop future beats the stalled `flush_owed` the moment it fires.
/// The `PONG` is not awaited after either: the write cut short is the
/// channel's last, so `bye` returns at once instead of waiting
/// `timeouts::BYE` on the stuck stream, and the host sees nothing but the
/// close.
#[tokio::test(start_paused = true)]
async fn a_stop_beats_an_owed_pong_to_a_host_that_stops_reading() {
    let (mut session, mut host, frozen, _writes) = raw_client_session().await;
    frozen.store(true, Ordering::SeqCst);
    host.send(&Ping { nonce: 9 }, None).await.unwrap();
    session.event_ready().await.unwrap();
    assert_eq!(session.take_event().unwrap(), None, "a PING is no event");
    assert!(session.owes());
    let started = tokio::time::Instant::now();
    let stop = tokio::time::sleep(Duration::from_millis(100));
    let stopped = tokio::select! {
        biased;
        () = stop => true,
        flushed = session.flush_owed() => {
            flushed.unwrap();
            false
        }
    };
    assert!(stopped, "the PONG went out to a host that reads nothing");
    assert_eq!(started.elapsed(), Duration::from_millis(100));
    let left = session.bye(bye::USER).await;
    assert!(matches!(left, Err(HandshakeError::Aborted(_))), "{left:?}");
    assert_eq!(
        started.elapsed(),
        Duration::from_millis(100),
        "bye waited on the stuck stream"
    );
    let seen = host.recv(Duration::from_secs(1), "close").await.unwrap();
    assert!(seen.is_none(), "the host saw a frame: {seen:?}");
}

/// The attended session popup has the pairing popup's budget: one popup in
/// flight per paired device (`SESSION_REJECT{BUSY}` for a second stream while
/// it is open, no second popup), another device still gets its own popup,
/// and the per-device / host-wide buckets refuse with `BUSY` too.
#[tokio::test]
async fn session_popups_have_one_in_flight_per_device_and_a_budget() {
    let tmp = tempfile::tempdir().unwrap();
    let host = host_side(tmp.path(), HOST_SEED);
    let device = DeviceIdentity::from_seed(&CLIENT_SEED);
    host.trusted.pin(device.id(), "Paired").unwrap();
    host.consent.push_session(SessionScript::Hang);
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    client
        .known
        .pin(host.identity.id(), "Desk of Bob", host_device_pk())
        .unwrap();
    let (a, b) = pipe();
    let first = spawn_host(a, &host);
    let cfg = client.cfg.clone();
    let deps = client.deps.clone();
    let first_client =
        tokio::spawn(async move { connect(b, &cfg, &device, &deps, Intent::Session).await });
    tokio::time::timeout(Duration::from_secs(5), async {
        while host.deps.stats.consent_pending.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // The same device again while its popup is open ⇒ BUSY, no second popup.
    let (a, b) = pipe();
    let second = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::BUSY),
        "{err}"
    );
    assert!(matches!(
        second.await.unwrap().unwrap(),
        HostOutcome::SessionRejected {
            reason: reject::BUSY,
            ..
        }
    ));
    assert_eq!(host.consent.session_popups(), 1);

    // Another paired device reaches its own popup.
    let other = DeviceIdentity::from_seed(&[0x24; 32]);
    host.trusted.pin(other.id(), "Other").unwrap();
    host.consent.push_session(SessionScript::Hang);
    let other_client = client_side(
        tmp.path().join("o").as_path(),
        host.identity.id(),
        [0x24; 32],
    );
    other_client
        .known
        .pin(host.identity.id(), "Desk of Bob", host_device_pk())
        .unwrap();
    let (a, b) = pipe();
    let third = spawn_host(a, &host);
    let cfg = other_client.cfg.clone();
    let deps = other_client.deps.clone();
    let third_client =
        tokio::spawn(async move { connect(b, &cfg, &other, &deps, Intent::Session).await });
    tokio::time::timeout(Duration::from_secs(5), async {
        while host.deps.stats.consent_pending.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(host.consent.session_popups(), 2);
    assert_eq!(host.deps.session_policy.in_flight(), 2);
    for t in [first, third] {
        t.abort();
    }
    for t in [first_client, third_client] {
        t.abort();
    }

    // Buckets: a per-device budget of one popup per 10 min ⇒ the second
    // request after a Deny is BUSY without a popup; a host-wide budget of
    // two ⇒ a third device is BUSY as well.
    let mut host = host_side(tmp.path().join("b").as_path(), HOST_SEED);
    host.deps.session_policy = Arc::new(PairingPolicy::new(PairingLimits {
        per_peer_burst: 1,
        per_peer_refill: Duration::from_secs(600),
        host_burst: 2,
        host_refill: Duration::from_secs(600),
        ..PairingLimits::sessions()
    }));
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();
    let device = DeviceIdentity::from_seed(&CLIENT_SEED).id();
    host.trusted.pin(device, "Paired").unwrap();
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::Deny));
    async fn attempt(host: &HostSide, client: &ClientSide) -> u16 {
        let (a, b) = pipe();
        let task = spawn_host(a, host);
        let err = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            Intent::Session,
        )
        .await
        .unwrap_err();
        let HandshakeError::SessionRejected { reject } = err else {
            panic!("{err}");
        };
        match task.await.unwrap().unwrap() {
            HostOutcome::SessionRejected { reason, .. } => {
                assert_eq!(reason, reject.reason);
                reason
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(attempt(&host, &client).await, reject::DENIED);
    assert_eq!(attempt(&host, &client).await, reject::BUSY);
    assert_eq!(
        host.consent.session_popups(),
        1,
        "no popup for the throttled request"
    );
    let third = client_side(
        tmp.path().join("t").as_path(),
        host.identity.id(),
        [0x26; 32],
    );
    third
        .known
        .pin(host.identity.id(), "Desk of Bob", host_device_pk())
        .unwrap();
    host.trusted.pin(third.identity.id(), "Third").unwrap();
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::Deny));
    assert_eq!(attempt(&host, &third).await, reject::DENIED);
    let fourth = client_side(
        tmp.path().join("f").as_path(),
        host.identity.id(),
        [0x27; 32],
    );
    fourth
        .known
        .pin(host.identity.id(), "Desk of Bob", host_device_pk())
        .unwrap();
    host.trusted.pin(fourth.identity.id(), "Fourth").unwrap();
    assert_eq!(
        attempt(&host, &fourth).await,
        reject::BUSY,
        "host-wide budget"
    );
    assert_eq!(host.consent.session_popups(), 2);
    // Throttling is a plain `session_denied{BUSY}`; only a live session
    // writes `popup_suppressed_remote_session`.
    let events = audit.0.lock().unwrap().clone();
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(
                e,
                AuditEvent::SessionDenied {
                    reason: reject::BUSY,
                    ..
                }
            ))
            .count(),
        2
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AuditEvent::PopupSuppressed { .. }))
    );
}

/// Decision M1-32 hardened: a pinned key asking to pair again is shown as
/// such ("already paired as <label>"), a Deny on that popup never feeds the
/// temp-ban (`HELLO` is replayable, so the request is no evidence the trusted
/// device sent it), and the pin survives. An unpaired key's popup carries no
/// pinned label.
#[tokio::test]
async fn re_pairing_popup_names_the_pinned_label_and_a_deny_never_bans_it() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    // Four attempts from one key exceed the default 3-per-key burst.
    host.deps.policy = Arc::new(PairingPolicy::new(PairingLimits {
        per_peer_burst: 10,
        ..PairingLimits::default()
    }));
    let device = DeviceIdentity::from_seed(&CLIENT_SEED).id();
    host.trusted.pin(device, "Paired").unwrap();
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    // Four Denies: one more than the default ban threshold.
    for _ in 0..4 {
        host.consent
            .push_pairing(PairScript::Decide(PairDecision::Reject));
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let err = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            Intent::Session,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                err,
                HandshakeError::PairRejected {
                    reason: pair_reject::DENIED,
                    ..
                }
            ),
            "{err}"
        );
        assert!(matches!(
            task.await.unwrap().unwrap(),
            HostOutcome::PairRejected {
                reason: pair_reject::DENIED,
                ..
            }
        ));
    }
    let peers = host.consent.pairing_peers.lock().unwrap().clone();
    assert_eq!(peers.len(), 4);
    assert!(
        peers
            .iter()
            .all(|p| p.pinned_label.as_deref() == Some("Paired")),
        "{peers:?}"
    );
    assert!(host.trusted.banned_until(&device).is_none());
    assert_eq!(host.trusted.get(&device).unwrap().label, "Paired");
    assert!(host.trusted.snapshot().bans.is_empty());

    // An unpaired key: no pinned label on the popup, and its Denies do count.
    let other = client_side(
        tmp.path().join("o").as_path(),
        host.identity.id(),
        [0x25; 32],
    );
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Reject));
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let _ = connect(b, &other.cfg, &other.identity, &other.deps, Intent::Session).await;
    task.await.unwrap().unwrap();
    let peers = host.consent.pairing_peers.lock().unwrap().clone();
    assert_eq!(peers.last().unwrap().pinned_label, None);
    assert_eq!(host.trusted.snapshot().bans.len(), 1);
}

/// §B.8.6.2: a popup suppressed by a live remote session is logged as
/// `popup_suppressed_remote_session` (pairing and session alike), next to the
/// `BUSY` answer.
#[tokio::test]
async fn popup_suppression_during_a_live_session_is_logged() {
    struct Live;
    impl SessionActivity for Live {
        fn session_live(&self) -> bool {
            true
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    host.deps.activity = Arc::new(Live);
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();
    let device = DeviceIdentity::from_seed(&CLIENT_SEED).id();
    host.trusted.pin(device, "Paired").unwrap();
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    client
        .known
        .pin(host.identity.id(), "Desk of Bob", host_device_pk())
        .unwrap();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::BUSY),
        "{err}"
    );
    task.await.unwrap().unwrap();
    let other = client_side(
        tmp.path().join("o").as_path(),
        host.identity.id(),
        [0x24; 32],
    );
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(b, &other.cfg, &other.identity, &other.deps, Intent::Session)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            HandshakeError::PairRejected {
                reason: pair_reject::BUSY,
                ..
            }
        ),
        "{err}"
    );
    task.await.unwrap().unwrap();
    let events = audit.0.lock().unwrap().clone();
    assert!(events.contains(&AuditEvent::PopupSuppressed {
        device,
        label: Some("Paired".into()),
        popup: SuppressedPopup::Session,
    }));
    assert!(events.contains(&AuditEvent::PopupSuppressed {
        device: other.identity.id(),
        label: None,
        popup: SuppressedPopup::Pairing,
    }));
    assert!(events.iter().any(|e| matches!(
        e,
        AuditEvent::SessionDenied {
            reason: reject::BUSY,
            ..
        }
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        AuditEvent::PairRejected {
            reason: pair_reject::BUSY,
            ..
        }
    )));
    assert_eq!(host.consent.session_popups(), 0);
    assert_eq!(host.consent.sas_shown().len(), 0);
}

/// The unattended seam receives the `BlockWindow` / `LocalAllow` seams of
/// §B.8.14 through `UnattendedContext`, with the headless defaults
/// (`TimerOnlyWindow`, `AlwaysDeny`) unless `HostDeps` says otherwise.
#[tokio::test]
async fn unattended_context_carries_the_block_window_and_local_allow_seams() {
    struct Probe;
    impl UnattendedHook for Probe {
        fn reserved<'a>(
            &'a self,
            _: &'a DeviceId,
            proof: ConsentProof,
        ) -> BoxFuture<'a, Result<ConsentProof, messages::SessionReject>> {
            Box::pin(async move { Ok(proof) })
        }

        fn handle<'a>(
            &'a self,
            ctx: UnattendedContext<'a>,
        ) -> BoxFuture<'a, Result<UnattendedVerdict, HandshakeError>> {
            Box::pin(async move {
                assert_eq!(
                    ctx.block_window.run(0, &[1u8; 8], ctx.label).await,
                    BlockOutcome::Passed(WindowPassed::Skipped)
                );
                assert!(
                    !ctx.local_allow
                        .ask(&[1u8; 8], ctx.label, Duration::from_secs(1))
                        .await
                );
                Ok(UnattendedVerdict::Reject(messages::SessionReject::new(
                    reject::BLOCKED_BY_LOCAL_USER,
                )))
            })
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    host.deps.unattended = Arc::new(Probe);
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = raw_unattended_request(&host, CLIENT_SEED, b).await;
    let rx = raw.recv().await.unwrap();
    assert_eq!(rx.env.kind, Kind::SessionReject);
    assert!(matches!(
        task.await.unwrap().unwrap(),
        HostOutcome::SessionRejected {
            reason: reject::BLOCKED_BY_LOCAL_USER,
            ..
        }
    ));
}

/// A session popup held open until the test answers it (Allow once), saying
/// when it opened.
struct HeldPopup {
    opened: Arc<tokio::sync::Notify>,
    answer: Arc<tokio::sync::Notify>,
}

impl crate::pairing::Consent for HeldPopup {
    fn pairing<'a>(
        &'a self,
        _: &'a crate::pairing::PairingPeer,
        _: &'a str,
    ) -> BoxFuture<'a, PairDecision> {
        Box::pin(async { PairDecision::Reject })
    }

    fn session<'a>(
        &'a self,
        _: &'a crate::pairing::TrustedPeer,
        _: &'a crate::pairing::SessionRequestSummary,
    ) -> BoxFuture<'a, SessionDecision> {
        Box::pin(async move {
            self.opened.notify_one();
            self.answer.notified().await;
            SessionDecision::AllowOnce
        })
    }
}

/// Counts `on_start` calls in front of a tracker.
#[derive(Default)]
struct CountingSink {
    starts: std::sync::atomic::AtomicUsize,
    live: Arc<LiveSessions>,
}

impl SessionSink for CountingSink {
    fn on_start(&self, session: &LiveSession<'_>) {
        self.starts.fetch_add(1, Ordering::SeqCst);
        self.live.on_start(session);
    }

    fn on_end(&self, session_id: &str, end: Option<&SessionEnd>) {
        self.live.on_end(session_id, end);
    }
}

/// A host whose paired client is `CLIENT_SEED`, with the popup held open by a
/// [`HeldPopup`] and a counting sink that is also its activity source.
fn held_popup_host(
    tmp: &std::path::Path,
) -> (
    HostSide,
    Arc<tokio::sync::Notify>,
    Arc<tokio::sync::Notify>,
    Arc<CountingSink>,
) {
    let mut host = host_side(tmp, HOST_SEED);
    let (opened, answer) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    host.deps.consent = Arc::new(HeldPopup {
        opened: opened.clone(),
        answer: answer.clone(),
    });
    let sink = Arc::new(CountingSink::default());
    host.deps.sessions = sink.clone();
    host.deps.activity = sink.live.clone();
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();
    (host, opened, answer, sink)
}

/// SLICE-B1 B1-3 / SLICE-B2 B2-5 (a): a panic pressed while the session popup
/// is open refuses the session, even when the owner then clicks Allow. The host
/// used to send `SESSION_ACCEPT`, log the start and call `on_start` (where
/// capture begins) before it noticed the kill.
#[tokio::test]
async fn a_kill_while_the_popup_is_open_refuses_the_session() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, opened, answer, sink) = held_popup_host(tmp.path());
    let kill = KillSwitch::new();
    host.deps.kill = kill.clone();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    let asked = tokio::spawn(async move { raw.request_session().await });

    opened.notified().await;
    kill.kill(bye::PANIC);
    answer.notify_one();
    assert_eq!(asked.await.unwrap().env.kind, Kind::SessionReject);
    match task.await.unwrap().unwrap() {
        HostOutcome::SessionRejected { reason, .. } => assert_eq!(reason, reject::DENIED),
        other => panic!("{other:?}"),
    }
    assert_eq!(sink.starts.load(Ordering::SeqCst), 0, "no on_start");
}

/// SLICE-B2 B2-5 (b): a session that went live while this popup was open blocks
/// the accept: one remote session at a time (§B.8.6.4).
#[tokio::test]
async fn a_session_that_went_live_during_the_popup_blocks_the_accept() {
    let tmp = tempfile::tempdir().unwrap();
    let (host, opened, answer, sink) = held_popup_host(tmp.path());
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    let asked = tokio::spawn(async move { raw.request_session().await });

    opened.notified().await;
    let other = SessionToken::new([7; 32]);
    let other_id = other.session_id();
    sink.live.on_start(&LiveSession {
        device: DeviceId::from_bytes([7; 32]),
        label: "Other",
        session_id: &other_id,
        token: &other,
        th_final: [0; 32],
        mode: SessionMode::Control,
        elevation: tornect_core::levels::Elevation::None,
        unattended: false,
        transport: TransportPolicy::Any,
        viewer_dir1: false,
    });
    answer.notify_one();
    assert_eq!(asked.await.unwrap().env.kind, Kind::SessionReject);
    match task.await.unwrap().unwrap() {
        HostOutcome::SessionRejected { reason, .. } => assert_eq!(reason, reject::BUSY),
        other => panic!("{other:?}"),
    }
    assert_eq!(sink.starts.load(Ordering::SeqCst), 0, "no second on_start");
    assert_eq!(sink.live.count(), 1);
}

/// SLICE-C3 C3-1: two accepts racing let one session go live (§B.8.6.4). The
/// first accept's write is stuck, as when its peer withholds Tor credit; a
/// second paired device that asks meanwhile found nothing live, since the
/// first registers only after its write, and both went live. The gate now
/// reserves the slot in the same step as its check.
#[tokio::test(start_paused = true)]
async fn two_accepts_racing_let_only_one_session_go_live() {
    const OTHER_SEED: [u8; 32] = [0x23; 32];
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let sink = Arc::new(CountingSink::default());
    host.deps.sessions = sink.clone();
    host.deps.activity = sink.live.clone();
    for (seed, label) in [(CLIENT_SEED, "First"), (OTHER_SEED, "Second")] {
        host.trusted
            .pin(DeviceIdentity::from_seed(&seed).id(), label)
            .unwrap();
        host.consent
            .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    }

    // The first: its SESSION_ACCEPT goes into a 64-byte pipe nobody reads.
    let (a, b) = duplex(64);
    let first = spawn_host(a, &host);
    let mut stuck = RawClient::new(b, &host.identity, CLIENT_SEED);
    stuck.hello_ack().await;
    let request = SessionRequest {
        caps: Caps::default(),
        unattended: None,
    };
    stuck
        .chan
        .send(&request, Some(&stuck.identity))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(host.consent.session_popups(), 1);
    assert_eq!(sink.starts.load(Ordering::SeqCst), 0, "stuck in its accept");

    // The second asks while the first accept is still being written.
    let (a, b) = pipe();
    let second = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, OTHER_SEED);
    raw.hello_ack().await;
    let answer = raw.request_session().await;
    assert_eq!(
        answer.env.kind,
        Kind::SessionReject,
        "a second session went live beside the first"
    );
    match second.await.unwrap().unwrap() {
        HostOutcome::SessionRejected { reason, .. } => assert_eq!(reason, reject::BUSY),
        other => panic!("{other:?}"),
    }

    // The first goes live once its accept is read.
    assert_eq!(stuck.recv().await.unwrap().env.kind, Kind::SessionAccept);
    stuck.chan.send(&Ping { nonce: 1 }, None).await.unwrap();
    assert_eq!(stuck.recv().await.unwrap().env.kind, Kind::Pong);
    assert_eq!(sink.starts.load(Ordering::SeqCst), 1);
    assert_eq!(sink.live.count(), 1);
    drop(stuck);
    first.await.unwrap().unwrap();
    assert_eq!(sink.live.count(), 0);
    assert!(!SessionActivity::session_live(&*sink.live));
}

/// SLICE-C3 C3-1: the reservation is let go however the accept ends. A host
/// task dropped in the middle of its accept write leaves no session behind
/// that would answer every later request `BUSY`.
#[tokio::test(start_paused = true)]
async fn an_accept_that_never_completes_lets_go_of_its_reservation() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let sink = Arc::new(CountingSink::default());
    host.deps.sessions = sink.clone();
    host.deps.activity = sink.live.clone();
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "First")
        .unwrap();
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    let (a, b) = duplex(64);
    let task = spawn_host(a, &host);
    let mut stuck = RawClient::new(b, &host.identity, CLIENT_SEED);
    stuck.hello_ack().await;
    let request = SessionRequest {
        caps: Caps::default(),
        unattended: None,
    };
    stuck
        .chan
        .send(&request, Some(&stuck.identity))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        SessionActivity::session_live(&*sink.live),
        "reserved while its accept is written"
    );
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(!SessionActivity::session_live(&*sink.live));
    assert_eq!(sink.starts.load(Ordering::SeqCst), 0);
}

/// An unattended hook that accepts every request, as a correct password would.
struct AcceptAll;

impl UnattendedHook for AcceptAll {
    fn reserved<'a>(
        &'a self,
        _: &'a DeviceId,
        proof: ConsentProof,
    ) -> BoxFuture<'a, Result<ConsentProof, messages::SessionReject>> {
        Box::pin(async move { Ok(proof) })
    }

    fn handle<'a>(
        &'a self,
        ctx: UnattendedContext<'a>,
    ) -> BoxFuture<'a, Result<UnattendedVerdict, HandshakeError>> {
        Box::pin(async move {
            let policy = PolicyReceipt::mint(
                [9u8; 8],
                SessionMode::Control,
                TransportPolicy::Any,
                None,
                0,
                false,
                ReadinessSnapshot::default(),
                None,
            );
            Ok(UnattendedVerdict::Accept {
                proof: ConsentProof::Unattended {
                    grant: [9u8; 8],
                    proof_fp: [0u8; 8],
                    policy,
                    block: WindowPassed::Skipped,
                    token: DerivedToken::new([0xA5; 32], [0x5A; 32]),
                },
                caps: ChosenCaps::negotiate(&Caps::default(), &ctx.request.caps),
            })
        })
    }
}

/// SLICE-B1 B1-1: an unattended request that got through its PAKE while another
/// session is live is refused `SESSION_ACTIVE` (§B.8.4.6 `0x0026`), with no
/// second session and no `on_start`. Only attended and pairing requests were
/// answered `BUSY` before.
#[tokio::test]
async fn an_unattended_request_while_a_session_is_live_is_session_active() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    host.deps.unattended = Arc::new(AcceptAll);
    let sink = Arc::new(CountingSink::default());
    host.deps.sessions = sink.clone();
    host.deps.activity = sink.live.clone();
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();
    let other = SessionToken::new([7; 32]);
    let other_id = other.session_id();
    sink.live.on_start(&LiveSession {
        device: DeviceId::from_bytes([7; 32]),
        label: "Helper",
        session_id: &other_id,
        token: &other,
        th_final: [0; 32],
        mode: SessionMode::ViewOnly,
        elevation: tornect_core::levels::Elevation::None,
        unattended: false,
        transport: TransportPolicy::Any,
        viewer_dir1: false,
    });

    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = raw_unattended_request(&host, CLIENT_SEED, b).await;
    let rx = raw.recv().await.unwrap();
    assert_eq!(rx.env.kind, Kind::SessionReject);
    let refused: messages::SessionReject = decode_body(&rx.env.body).unwrap();
    assert_eq!(refused.reason, reject::SESSION_ACTIVE);
    match task.await.unwrap().unwrap() {
        HostOutcome::SessionRejected { reason, .. } => {
            assert_eq!(reason, reject::SESSION_ACTIVE);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(sink.starts.load(Ordering::SeqCst), 0);
    assert_eq!(sink.live.count(), 1);
}

/// SLICE-B1 B1-2 / SLICE-B2 B2-1: a kill ends the session at once even while
/// the host is stuck writing to a peer that stopped reading. The sink and the
/// log hear of it first, as `Killed` rather than `io`, and the goodbye is tried
/// after, bounded. Over a 256-byte pipe the unread `PONG`s back up the way
/// withheld Tor credit does; the host used to wait in that write for good.
#[tokio::test(start_paused = true)]
async fn a_kill_ends_the_session_while_a_write_to_the_peer_is_stuck() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    host.cfg.orphan_timeout = None;
    let kill = KillSwitch::new();
    host.deps.kill = kill.clone();
    let live = Arc::new(LiveSessions::new());
    host.deps.sessions = live.clone();
    host.deps.activity = live.clone();
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));

    let (a, b) = duplex(256);
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    assert_eq!(raw.request_session().await.env.kind, Kind::SessionAccept);
    // `PING`s whose `PONG`s are never read: about a dozen fill the host's side.
    for nonce in 0..20u64 {
        raw.chan.send(&Ping { nonce }, None).await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(live.count(), 1, "live, with its host stuck in a write");

    kill.kill(bye::PANIC);
    let outcome = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the kill must not wait for the peer")
        .unwrap()
        .unwrap();
    assert!(
        matches!(
            outcome,
            HostOutcome::Session {
                end: SessionEnd::Killed(bye::PANIC),
                ..
            }
        ),
        "{outcome:?}"
    );
    assert_eq!(live.count(), 0);
    let ended = audit.0.lock().unwrap().iter().find_map(|e| match e {
        AuditEvent::SessionEnded { detail, .. } => Some(detail.clone()),
        _ => None,
    });
    assert_eq!(ended.as_deref(), Some("Killed(8)"));
    drop(raw);
}

/// One end of a pipe whose writes can be frozen, as a peer that withholds
/// Tor credit freezes them; reads go on. `writes` counts every write
/// attempt, frozen or not.
struct FrozenWrites {
    inner: DuplexStream,
    frozen: Arc<std::sync::atomic::AtomicBool>,
    writes: Arc<std::sync::atomic::AtomicUsize>,
}

impl AsyncRead for FrozenWrites {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for FrozenWrites {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        if self.frozen.load(Ordering::SeqCst) {
            return std::task::Poll::Pending;
        }
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.frozen.load(Ordering::SeqCst) {
            return std::task::Poll::Pending;
        }
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.frozen.load(Ordering::SeqCst) {
            return std::task::Poll::Pending;
        }
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// SLICE-C3 C3-2: a violation inside a live session (an out-of-place kind, a
/// malformed body) ends the session at once, even when its `ERROR` cannot be
/// written; the `ERROR` is only the goodbye, bounded like a `BYE`. The host
/// used to write it and close first, unraced, so a peer that withheld credit
/// kept the session live, capture running and a kill unheard for up to a
/// minute, and a kill was then logged as the violation.
#[tokio::test(start_paused = true)]
async fn a_violation_ends_the_session_before_its_error_is_written() {
    for malformed_body in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let mut host = host_side(tmp.path(), HOST_SEED);
        host.cfg.orphan_timeout = None;
        let kill = KillSwitch::new();
        host.deps.kill = kill.clone();
        let live = Arc::new(LiveSessions::new());
        host.deps.sessions = live.clone();
        host.deps.activity = live.clone();
        let audit = Arc::new(RecordingAudit::default());
        host.deps.audit = audit.clone();
        host.trusted
            .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
            .unwrap();
        host.consent
            .push_session(SessionScript::Decide(SessionDecision::AllowOnce));

        let (a, b) = pipe();
        let frozen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stream = FrozenWrites {
            inner: a,
            frozen: frozen.clone(),
            writes: Arc::default(),
        };
        let (cfg, deps) = (host.cfg.clone(), host.deps.clone());
        let task = tokio::spawn(async move { serve_host(stream, &cfg, &deps).await });
        let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
        raw.hello_ack().await;
        assert_eq!(raw.request_session().await.env.kind, Kind::SessionAccept);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(live.count(), 1);

        frozen.store(true, Ordering::SeqCst);
        let msg_id = raw.chan.next_tx_id();
        let mut client = raw.chan.into_stream();
        let (kind, body, code) = if malformed_body {
            (Kind::Ping, vec![0xff], codes::E_BAD_LEN)
        } else {
            (
                Kind::PairRequest,
                encode_body(&raw_pair_request()),
                codes::E_BAD_STATE,
            )
        };
        let env = Envelope::new(1, msg_id, kind, body);
        write_frame(&mut client, &env.encode()).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            live.count(),
            0,
            "the session ends at the violation, not once its ERROR is written \
             (malformed body: {malformed_body})"
        );

        kill.kill(bye::PANIC);
        let outcome = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the host must not wait for the peer")
            .unwrap();
        assert_eq!(outcome.unwrap_err().violation_code(), Some(code));
        let ended = audit.0.lock().unwrap().iter().find_map(|e| match e {
            AuditEvent::SessionEnded { detail, .. } => Some(detail.clone()),
            _ => None,
        });
        assert_eq!(ended.as_deref(), Some(codes::name(code)));
        drop(client);
    }
}

/// Records how many write attempts its stream had seen when the session
/// ended, so a test can tell the end came before any write.
struct EndBeforeWrites {
    live: Arc<LiveSessions>,
    writes: Arc<std::sync::atomic::AtomicUsize>,
    at_end: Mutex<Option<usize>>,
}

impl SessionSink for EndBeforeWrites {
    fn on_start(&self, session: &LiveSession<'_>) {
        self.live.on_start(session);
    }

    fn on_end(&self, session_id: &str, end: Option<&SessionEnd>) {
        *self.at_end.lock().unwrap() = Some(self.writes.load(Ordering::SeqCst));
        self.live.on_end(session_id, end);
    }
}

/// Design `direct` §12.1 kill liveness, host side: inside a live session an
/// envelope fault, or a malformed `CANDIDATES`, from a peer that never reads
/// ends the session before any write is awaited. `on_end` and
/// `SessionEnded` come within 10 ms of virtual time with no write attempted
/// since the fault, and the `ERROR` goodbye then times out at `GOODBYE`
/// (1 s), with no kill needed. Envelope faults used to be answered in place,
/// inside the read the kill raced, so a peer that withheld credit kept the
/// session live, and capture running, until a kill.
#[tokio::test(start_paused = true)]
async fn a_fault_from_a_peer_that_never_reads_ends_the_session_before_any_write() {
    // (case, the frame bytes after the length prefix or the prefix alone, code)
    let cases: [(&str, u16); 6] = [
        ("too large", codes::E_TOO_LARGE),
        ("not an envelope", codes::E_BAD_LEN),
        ("unknown kind", codes::E_UNKNOWN_KIND),
        ("msg_id", codes::E_BAD_MSG_ID),
        ("version", codes::E_VERSION),
        ("malformed CANDIDATES", codes::E_BAD_LEN),
    ];
    for (case, code) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let mut host = host_side(tmp.path(), HOST_SEED);
        host.cfg.orphan_timeout = None;
        let live = Arc::new(LiveSessions::new());
        let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sink = Arc::new(EndBeforeWrites {
            live: live.clone(),
            writes: writes.clone(),
            at_end: Mutex::new(None),
        });
        host.deps.sessions = sink.clone();
        host.deps.activity = live.clone();
        let audit = Arc::new(RecordingAudit::default());
        host.deps.audit = audit.clone();
        host.trusted
            .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
            .unwrap();
        host.consent
            .push_session(SessionScript::Decide(SessionDecision::AllowOnce));

        // A 64-byte window: what the host writes from here on stays unread.
        let (a, b) = duplex(64);
        let frozen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stream = FrozenWrites {
            inner: a,
            frozen: frozen.clone(),
            writes: writes.clone(),
        };
        let (cfg, deps) = (host.cfg.clone(), host.deps.clone());
        let task = tokio::spawn(async move { serve_host(stream, &cfg, &deps).await });
        let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
        raw.hello_ack().await;
        assert_eq!(raw.request_session().await.env.kind, Kind::SessionAccept);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(live.count(), 1, "{case}");

        // The peer stops granting credit, then misbehaves.
        frozen.store(true, Ordering::SeqCst);
        let before = writes.load(Ordering::SeqCst);
        let msg_id = raw.chan.next_tx_id();
        let mut client = raw.chan.into_stream();
        let ping = encode_body(&Ping { nonce: 1 });
        let payload = match case {
            "too large" => None,
            "not an envelope" => Some(vec![0xff, 0xff]),
            "unknown kind" => {
                // [v, msg_id, kind 99, body, sig]: one byte per small item.
                let id = u8::try_from(msg_id).ok().filter(|id| *id < 24).unwrap();
                Some(vec![0x85, 1, id, 0x18, 0x63, 0x40, 0xf6])
            }
            "msg_id" => Some(Envelope::new(1, msg_id + 1, Kind::Ping, ping).encode()),
            "version" => Some(Envelope::new(2, msg_id, Kind::Ping, ping).encode()),
            _ => Some(Envelope::new(1, msg_id, Kind::Candidates, vec![0xff]).encode()),
        };
        let started = tokio::time::Instant::now();
        match payload {
            Some(payload) => write_frame(&mut client, &payload).await.unwrap(),
            None => {
                let len = u32::try_from(MAX_FRAME_LEN + 1).unwrap();
                client.write_all(&len.to_be_bytes()).await.unwrap();
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(live.count(), 0, "{case}: the session ends at the fault");
        assert_eq!(
            *sink.at_end.lock().unwrap(),
            Some(before),
            "{case}: on_end ran before any write was tried"
        );
        let ended = audit.0.lock().unwrap().iter().find_map(|e| match e {
            AuditEvent::SessionEnded { detail, .. } => Some(detail.clone()),
            _ => None,
        });
        assert_eq!(ended.as_deref(), Some(codes::name(code)), "{case}");

        // No kill: the goodbye alone ends the task, at `GOODBYE`.
        let outcome = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("the goodbye is bounded")
            .unwrap();
        let took = started.elapsed();
        assert!(
            took >= Duration::from_secs(1) && took < Duration::from_millis(1010),
            "{case}: the ERROR goodbye times out at GOODBYE, took {took:?}"
        );
        assert!(
            writes.load(Ordering::SeqCst) > before,
            "{case}: the goodbye was tried"
        );
        assert_eq!(outcome.unwrap_err().violation_code(), Some(code), "{case}");
        drop(client);
    }
}

/// SLICE-B1 B1-4: a sink that panics inside `on_start` still gets its `on_end`,
/// and the end is logged: no tracker entry outlives the task that served it.
#[tokio::test]
async fn a_sink_that_panics_still_releases_the_session() {
    struct Panicking(Arc<LiveSessions>);
    impl SessionSink for Panicking {
        fn on_start(&self, session: &LiveSession<'_>) {
            self.0.on_start(session);
            panic!("the sink failed");
        }

        fn on_end(&self, session_id: &str, end: Option<&SessionEnd>) {
            self.0.on_end(session_id, end);
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let live = Arc::new(LiveSessions::new());
    host.deps.sessions = Arc::new(Panicking(live.clone()));
    host.deps.activity = live.clone();
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));

    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    assert_eq!(raw.request_session().await.env.kind, Kind::SessionAccept);
    assert!(task.await.unwrap_err().is_panic());
    assert_eq!(live.count(), 0, "released despite the panic");
    let ended = audit.0.lock().unwrap().iter().find_map(|e| match e {
        AuditEvent::SessionEnded { detail, .. } => Some(detail.clone()),
        _ => None,
    });
    assert_eq!(ended.as_deref(), Some("aborted"));
}

/// Pairs up to its code check and then says nothing more, as the window's
/// code card does while nobody looks at it: `confirm` never answers.
struct SilentAtTheCode;

impl client::ClientPairingUi for SilentAtTheCode {
    fn show_sas<'a>(&'a self, _: &'a TornectId, _: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    fn confirm<'a>(&'a self, _: &'a TornectId, _: &'a str, _: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(std::future::pending())
    }
}

/// A device the host's user paired, which then says nothing (its user has not
/// confirmed the code yet), is reported as paired when the host stops waiting
/// for its session request, as one that leaves is, not as a failed handshake:
/// the host's accept pinned it. Only the reported outcome changes. A timeout
/// before the host's accept still pins nothing and grants nothing: silence
/// after `HELLO_ACK`, or a pairing popup nobody answers.
#[tokio::test(start_paused = true)]
async fn a_device_the_host_paired_that_then_says_nothing_is_reported_paired() {
    let tmp = tempfile::tempdir().unwrap();
    let host = host_side(tmp.path(), HOST_SEED);
    let device = DeviceIdentity::from_seed(&CLIENT_SEED).id();
    let nothing_granted = |host: &HostSide| {
        assert_eq!(host.consent.session_popups(), 0, "a session popup");
        assert_eq!(
            host.deps.stats.accepted_total.load(Ordering::SeqCst),
            0,
            "a session accepted"
        );
    };

    // Before the host's accept: HELLO, then silence.
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.send_hello(None).await;
    let _ack = raw.recv().await.unwrap();
    let err = task.await.unwrap().unwrap_err();
    assert!(
        matches!(err, HandshakeError::Timeout("PAIR_REQUEST")),
        "{err}"
    );
    assert!(
        host.trusted.get(&device).is_none(),
        "pinned without a pairing"
    );
    nothing_granted(&host);

    // Before the host's accept: the pairing popup is never answered.
    host.consent.push_pairing(PairScript::Hang);
    let mut client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    client.deps.ui = Arc::new(SilentAtTheCode);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            HandshakeError::PairRejected {
                reason: pair_reject::TIMEOUT,
                ..
            }
        ),
        "{err}"
    );
    assert!(matches!(
        task.await.unwrap().unwrap(),
        HostOutcome::PairRejected {
            reason: pair_reject::TIMEOUT,
            ..
        }
    ));
    assert!(
        host.trusted.get(&device).is_none(),
        "pinned without an accept"
    );
    nothing_granted(&host);

    // After the host's accept: the client never answers its code check.
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Accept { label: None }));
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let asking = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    );
    tokio::pin!(asking);
    let started = tokio::time::Instant::now();
    let outcome = tokio::select! {
        biased;
        outcome = task => outcome.unwrap(),
        ended = &mut asking => panic!("the client ended first: {ended:?}"),
    };
    match outcome {
        Ok(HostOutcome::PairedOnly {
            device: paired,
            label,
        }) => {
            assert_eq!(paired, device);
            assert_eq!(label, "Laptop of Ana");
        }
        other => panic!("expected PairedOnly, got {other:?}"),
    }
    assert!(started.elapsed() >= timeouts::SESSION_REQUEST);
    assert!(
        host.trusted.get(&device).is_some(),
        "the host's accept pinned it"
    );
    assert!(
        !client.known.is_known(&host.identity.id()),
        "the client pinned nothing"
    );
    nothing_granted(&host);
}

/// A host whose unattended grant for [`CLIENT_SEED`] has the password `pw`, served by
/// the real `UnattendedAuth` hook, and a client paired with it both ways.
fn unattended_pair(tmp: &std::path::Path, pw: &str) -> (HostSide, ClientSide) {
    unattended_pair_with(tmp, pw, Arc::new(tornect_core::levels::FixedFacts::linux()))
}

/// [`unattended_pair`] on a host whose account facts and helper task are `facts`.
fn unattended_pair_with(
    tmp: &std::path::Path,
    pw: &str,
    facts: Arc<dyn tornect_core::levels::FactsSource>,
) -> (HostSide, ClientSide) {
    use tornect_core::keystore::FileSecretStore;
    use tornect_core::paths::Paths;
    use tornect_core::session_log::Actor;
    use tornect_core::unattended::clock::SystemClock;
    use tornect_core::unattended::grant::Preset;
    use tornect_core::unattended::guard::{
        AllowAllPaired, AllowAllReAuth, MutationGuard, NoSessionActivity,
    };
    use tornect_core::unattended::ipc::GrantOptions;
    use tornect_core::unattended::limiter::{AttemptLimiter, HostTransport};
    use tornect_core::unattended::schedule::FixedOffset;
    use tornect_core::unattended::store::GrantStore;

    use crate::auth;
    use crate::unattended::{GuardAdmin, OpaqueServerSetupSource, UnattendedAuth};

    let mut host = host_side(tmp, HOST_SEED);
    let client = client_side(tmp, host.identity.id(), CLIENT_SEED);
    let device = client.identity.id();
    let host_onion_pk = *host.identity.id().public_key_bytes();
    host.trusted.pin(device, "Laptop of Ana").unwrap();
    client
        .known
        .pin(host.identity.id(), "Desk of Bob", host_device_pk())
        .unwrap();
    let paths = Paths::from_home(tmp.join("host-home"));
    std::fs::create_dir_all(paths.keys_dir()).unwrap();
    let secrets = Arc::new(FileSecretStore::open(paths.keys_dir()).unwrap());
    let store = GrantStore::open(
        &paths,
        secrets,
        Arc::new(SystemClock::default()),
        SessionLog::new(paths.sessions_log()),
    )
    .unwrap();
    // The grant is set up as the command line would on a host where nothing reaches the
    // level; the host itself, and its admin path, run on `facts`.
    let guard = MutationGuard::new(
        store.clone(),
        Arc::new(AllowAllReAuth::default()),
        Arc::new(NoSessionActivity),
        Arc::new(tornect_core::levels::FixedFacts::linux()),
    )
    .with_paired_devices(Arc::new(AllowAllPaired))
    .with_server_setup_source(Arc::new(OpaqueServerSetupSource));
    let admin_guard = MutationGuard::new(
        store,
        Arc::new(AllowAllReAuth::default()),
        Arc::new(NoSessionActivity),
        Arc::clone(&facts),
    )
    .with_paired_devices(Arc::new(AllowAllPaired));
    guard.master_on(Actor::Cli, &host_onion_pk).unwrap();
    guard
        .create_grant(
            Actor::Cli,
            &device,
            Preset::HeadlessBox,
            &GrantOptions::default(),
            &[0u8; 192],
            false,
        )
        .unwrap();
    let setup = auth::parse_server_setup(&guard.store().server_setup().unwrap()).unwrap();
    let record = auth::register_locally(
        &setup,
        pw,
        device.public_key_bytes(),
        auth::identifiers(device.public_key_bytes(), &host_onion_pk),
    )
    .unwrap();
    guard
        .set_password(
            Actor::Cli,
            &device,
            &record,
            &GrantOptions::default(),
            false,
        )
        .unwrap();
    let limiter = AttemptLimiter::new(guard.store().clone());
    host.deps.unattended = Arc::new(
        UnattendedAuth::new(
            limiter,
            Arc::new(FixedOffset::utc()),
            HostTransport::default(),
            facts,
        )
        .with_admin_authority(Arc::new(GuardAdmin::new(Arc::new(admin_guard)))),
    );
    (host, client)
}

/// The real hook, then an accept signed above what the grant and the request allow: what
/// a host-side clamp bug would send (M-FEAT-2 F-8).
struct Inflated {
    inner: Arc<dyn UnattendedHook>,
    mode: SessionMode,
    administrator: bool,
}

impl UnattendedHook for Inflated {
    fn reserved<'a>(
        &'a self,
        _: &'a DeviceId,
        proof: ConsentProof,
    ) -> BoxFuture<'a, Result<ConsentProof, messages::SessionReject>> {
        Box::pin(async move { Ok(proof) })
    }

    fn handle<'a>(
        &'a self,
        ctx: UnattendedContext<'a>,
    ) -> BoxFuture<'a, Result<UnattendedVerdict, HandshakeError>> {
        Box::pin(async move {
            Ok(match self.inner.handle(ctx).await? {
                UnattendedVerdict::Accept {
                    proof:
                        ConsentProof::Unattended {
                            grant,
                            proof_fp,
                            policy,
                            block,
                            token,
                        },
                    caps,
                } => {
                    let mut policy2 = PolicyReceipt::mint(
                        *policy.grant(),
                        self.mode,
                        policy.transport(),
                        policy.ends_at(),
                        policy.block_window_s(),
                        policy.ask_before_start(),
                        policy.readiness().clone(),
                        policy.fail_summary(),
                    );
                    if self.administrator {
                        policy2 = policy2
                            .with_elevation(tornect_core::levels::Elevation::Admin)
                            .with_grant_reach(2);
                    }
                    UnattendedVerdict::Accept {
                        proof: ConsentProof::Unattended {
                            grant,
                            proof_fp,
                            policy: policy2,
                            block,
                            token,
                        },
                        caps,
                    }
                }
                other => other,
            })
        })
    }
}

fn unattended_intent(pw: &str, want_mode: u8, admin: bool) -> Intent {
    Intent::Unattended(client::UnattendedIntent {
        password: Zeroizing::new(pw.to_owned()),
        want_mode,
        want_elevation: if admin {
            tornect_core::levels::Elevation::Admin
        } else {
            tornect_core::levels::Elevation::None
        },
    })
}

/// A host where every program runs as administrator: the level needs no helper, so an
/// administrator accept is what the policy says.
fn always_administrator() -> Availability {
    Availability::of(Some(&WindowsFacts {
        installed: true,
        administrator: true,
        enable_lua: Some(0),
        ..WindowsFacts::default()
    }))
}

/// M-FEAT-2 F-8: an unattended accept above the client's own request — control for a
/// view-only request, the administrator level unasked — is a protocol violation: the
/// client closes with `E_BAD_STATE` and records nothing (no `server_s_pk` pin).
#[tokio::test]
async fn an_unattended_accept_above_the_request_is_a_violation() {
    const PW: &str = "quiet verdant otter lantern zephyr";
    for (want_mode, admin_asked, given, admin_given) in [
        (
            messages::mode::VIEW_ONLY,
            false,
            SessionMode::Control,
            false,
        ),
        (messages::mode::CONTROL, false, SessionMode::Control, true),
        (messages::mode::VIEW_ONLY, true, SessionMode::Control, false),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (mut host, client) = unattended_pair(tmp.path(), PW);
        host.cfg.levels = always_administrator();
        host.deps.unattended = Arc::new(Inflated {
            inner: host.deps.unattended.clone(),
            mode: given,
            administrator: admin_given,
        });
        let pins = Arc::new(RecordingPin::default());
        let mut deps = client.deps.clone();
        deps.server_key_pin = pins.clone();
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let err = connect(
            b,
            &client.cfg,
            &client.identity,
            &deps,
            unattended_intent(PW, want_mode, admin_asked),
        )
        .await
        .expect_err("an accept above the request");
        assert_eq!(
            err.violation_code(),
            Some(codes::E_BAD_STATE),
            "{want_mode} {admin_asked}: {err}"
        );
        assert!(
            matches!(err, HandshakeError::AnswerRefused { .. }),
            "{want_mode} {admin_asked}: {err}"
        );
        assert_eq!(pins.recorded.load(Ordering::SeqCst), 0, "nothing pinned");
        let _ = task.await;
    }
}

/// A relay between a client and a host that hands every frame of `kind` the host sends to
/// `tamper` on its way to the client: a frame changed after it was signed.
fn tamper_relay(
    client: DuplexStream,
    host: DuplexStream,
    kind: Kind,
    tamper: impl Fn(&mut Envelope) + Send + Sync + 'static,
) -> tokio::task::JoinHandle<()> {
    use crate::framing::{MAX_FRAME_LEN, read_frame_max};
    tokio::spawn(async move {
        let (mut client_rx, mut client_tx) = tokio::io::split(client);
        let (mut host_rx, mut host_tx) = tokio::io::split(host);
        let up = async {
            while let Ok(Some(frame)) = read_frame_max(&mut client_rx, MAX_FRAME_LEN).await {
                if write_frame(&mut host_tx, &frame).await.is_err() {
                    break;
                }
            }
            let _ = host_tx.shutdown().await;
        };
        let down = async {
            while let Ok(Some(frame)) = read_frame_max(&mut host_rx, MAX_FRAME_LEN).await {
                let frame = match Envelope::decode(&frame) {
                    Ok(mut env) if env.kind == kind => {
                        tamper(&mut env);
                        env.encode()
                    }
                    _ => frame,
                };
                if write_frame(&mut client_tx, &frame).await.is_err() {
                    break;
                }
            }
            let _ = client_tx.shutdown().await;
        };
        tokio::join!(up, down);
    })
}

/// One bit of the signature flipped.
fn flip_sig(env: &mut Envelope) {
    if let Some(sig) = env.sig.as_mut() {
        sig[0] ^= 1;
    }
}

/// A body that does not decode.
fn garbage_body(env: &mut Envelope) {
    env.body = vec![0xff];
}

/// M1-67 C4: only the checks of the host's `SESSION_ACCEPT` and `ADMIN_RESULT` raise
/// `AnswerRefused`, after the same `ERROR{code}` a violation sends; a refused `HELLO_ACK`
/// or `AUTH_CHALLENGE` stays a `Violation`. Each frame is changed on its way, after the
/// real host signed it.
#[tokio::test]
async fn only_the_answers_checks_raise_answer_refused() {
    /// The frame's kind, the change, an admin command, whether the answer is refused,
    /// the `ERROR` code.
    type Case = (Kind, fn(&mut Envelope), bool, bool, u16);
    const PW: &str = "quiet verdant otter lantern zephyr";
    let cases: [Case; 6] = [
        (Kind::HelloAck, flip_sig, false, false, codes::E_BAD_SIG),
        (
            Kind::AuthChallenge,
            garbage_body,
            false,
            false,
            codes::E_BAD_LEN,
        ),
        (Kind::SessionAccept, flip_sig, false, true, codes::E_BAD_SIG),
        (
            Kind::SessionAccept,
            garbage_body,
            false,
            true,
            codes::E_BAD_LEN,
        ),
        (Kind::AdminResult, flip_sig, true, true, codes::E_BAD_SIG),
        (
            Kind::AdminResult,
            garbage_body,
            true,
            true,
            codes::E_BAD_LEN,
        ),
    ];
    for (kind, tamper, admin, answer, code) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let (host, client) = unattended_pair(tmp.path(), PW);
        let (client_end, relay_client) = pipe();
        let (relay_host, host_end) = pipe();
        let task = spawn_host(host_end, &host);
        let relay = tamper_relay(relay_client, relay_host, kind, tamper);
        let err = if admin {
            client::admin(
                client_end,
                &client.cfg,
                &client.identity,
                &client.deps,
                &client::AdminIntent {
                    password: Zeroizing::new(PW.to_owned()),
                    op: messages::admin_op::END_SESSION,
                    device_pk: None,
                },
            )
            .await
            .expect_err("a changed answer")
        } else {
            connect(
                client_end,
                &client.cfg,
                &client.identity,
                &client.deps,
                unattended_intent(PW, messages::mode::CONTROL, false),
            )
            .await
            .expect_err("a changed frame")
        };
        assert_eq!(err.violation_code(), Some(code), "{kind:?}: {err}");
        assert_eq!(
            matches!(err, HandshakeError::AnswerRefused { .. }),
            answer,
            "{kind:?}: {err}"
        );
        let _ = task.await;
        let _ = relay.await;
    }
}

/// M-FEAT-2 F-8, the other direction: asked for the administrator level, signed none (the
/// host clamps to what the grant gives): the session goes on at the signed level and says
/// that the level was withheld; asked for none, nothing is withheld.
#[tokio::test]
async fn an_unattended_accept_below_the_requested_level_goes_on_at_the_signed_level() {
    const PW: &str = "quiet verdant otter lantern zephyr";
    for admin_asked in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let (host, client) = unattended_pair(tmp.path(), PW);
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let outcome = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            unattended_intent(PW, messages::mode::CONTROL, admin_asked),
        )
        .await
        .expect("an accept at or below the request");
        let ClientOutcome::Session(session) = outcome else {
            panic!("no session");
        };
        assert!(session.unattended());
        assert_eq!(
            session.accept().elevation(),
            tornect_core::levels::Elevation::None
        );
        assert_eq!(session.elevation_withheld(), admin_asked);
        drop(session);
        let _ = task.await;
    }
}

/// A wrong password ends before any proof leaves this side (`PasswordRefused`, the
/// host told `CLIENT_AUTH_ABORT`), and the FSM tries it once: one charge at the host.
#[tokio::test]
async fn a_wrong_password_is_refused_once_before_any_proof() {
    let tmp = tempfile::tempdir().unwrap();
    let (host, client) = unattended_pair(tmp.path(), "quiet verdant otter lantern zephyr");
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent("not the password at all", messages::mode::CONTROL, false),
    )
    .await
    .expect_err("a wrong password");
    assert!(matches!(err, HandshakeError::PasswordRefused), "{err}");
    let host_end = task.await.unwrap();
    assert!(host_end.is_err(), "the host saw the abort: {host_end:?}");
}

/// A changed `server_s_pk` (the host's unattended setup created again) ends before the
/// proof, as its own error: the window blocks until the person confirms.
#[tokio::test]
async fn a_changed_opaque_key_is_its_own_error() {
    const PW: &str = "quiet verdant otter lantern zephyr";
    let tmp = tempfile::tempdir().unwrap();
    let (host, client) = unattended_pair(tmp.path(), PW);
    let mut deps = client.deps.clone();
    deps.server_key_pin = Arc::new(MismatchPin);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &deps,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await
    .expect_err("a pin mismatch");
    assert!(matches!(err, HandshakeError::ServerKeyChanged), "{err}");
    let _ = task.await;
}

/// `client::admin`: one command on the grant's two factors, answered by a signed
/// `ADMIN_RESULT`; revoking itself is in every grant's scope, and afterwards the
/// device is refused before any password exchange. An unknown host gets nothing.
#[tokio::test]
async fn an_admin_command_gets_the_hosts_signed_answer() {
    const PW: &str = "quiet verdant otter lantern zephyr";
    let tmp = tempfile::tempdir().unwrap();
    let (host, client) = unattended_pair(tmp.path(), PW);
    let command = |op, device_pk| client::AdminIntent {
        password: Zeroizing::new(PW.to_owned()),
        op,
        device_pk,
    };
    // Nothing live to end, and no grant of that device to unlock: answered.
    for (op, device_pk) in [
        (messages::admin_op::END_SESSION, None),
        (messages::admin_op::UNLOCK, Some([0x5A; 32])),
    ] {
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        client::admin(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            &command(op, device_pk),
        )
        .await
        .expect("an admin answer");
        let _ = task.await;
    }
    // Revoking itself is in every grant's scope.
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let own = *client.identity.id().public_key_bytes();
    let answer = client::admin(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        &command(messages::admin_op::REVOKE, Some(own)),
    )
    .await
    .expect("an admin answer");
    assert!(answer.ok, "{answer:?}");
    let _ = task.await;
    // Revoked: the next request is refused before any password exchange.
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await
    .expect_err("revoked");
    assert!(
        matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::NOT_GRANTED),
        "{err}"
    );
    let _ = task.await;
    // A host this device never paired with is sent nothing.
    let stranger = client_side(&tmp.path().join("other"), host.identity.id(), [0x33; 32]);
    let (_a, b) = pipe();
    let err = client::admin(
        b,
        &stranger.cfg,
        &stranger.identity,
        &stranger.deps,
        &command(messages::admin_op::END_SESSION, None),
    )
    .await
    .expect_err("not paired");
    assert!(matches!(err, HandshakeError::Aborted(_)), "{err}");
}

/// The accept's body as the relay changes it: decoded, `change`d, encoded again; the
/// signature stays the host's, over the body it signed.
fn rewrite_accept(env: &mut Envelope, change: impl FnOnce(&mut messages::SessionAccept)) {
    let mut accept: messages::SessionAccept =
        decode_body(&env.body).expect("the host's accept decodes");
    change(&mut accept);
    env.body = encode_body(&accept);
}

/// M1-67 A23 on the real FSMs: an unattended accept changed after the host signed it.
/// With `elevation = 1`, `grant_reach` absent (the key stripped), 0 or 1 is `E_BAD_LEN`,
/// and so is a value of 3: the client decodes and validates before it verifies. On an
/// accept without `elevation`, which this host signs at 0, the key stripped or flipped to
/// 1 is `E_BAD_SIG`. Each is a refused answer (the remembered password goes, not stale),
/// and nothing is pinned.
#[tokio::test]
async fn a23_an_accept_changed_after_signing_is_refused() {
    const PW: &str = "quiet verdant otter lantern zephyr";
    let cases: [(Option<u8>, Option<u8>, u16); 6] = [
        (Some(1), None, codes::E_BAD_LEN),
        (Some(1), Some(0), codes::E_BAD_LEN),
        (Some(1), Some(1), codes::E_BAD_LEN),
        (None, Some(3), codes::E_BAD_LEN),
        (None, None, codes::E_BAD_SIG),
        (None, Some(1), codes::E_BAD_SIG),
    ];
    for (elevation, grant_reach, code) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let (host, client) = unattended_pair(tmp.path(), PW);
        let pins = Arc::new(RecordingPin::default());
        let mut deps = client.deps.clone();
        deps.server_key_pin = pins.clone();
        let (client_end, relay_client) = pipe();
        let (relay_host, host_end) = pipe();
        let task = spawn_host(host_end, &host);
        let relay = tamper_relay(relay_client, relay_host, Kind::SessionAccept, move |env| {
            rewrite_accept(env, |a| {
                a.elevation = elevation;
                a.grant_reach = grant_reach;
            });
        });
        let admin_asked = elevation.is_some();
        let err = connect(
            client_end,
            &client.cfg,
            &client.identity,
            &deps,
            unattended_intent(PW, messages::mode::CONTROL, admin_asked),
        )
        .await
        .expect_err("a changed accept");
        let case = format!("{elevation:?} {grant_reach:?}");
        assert_eq!(err.violation_code(), Some(code), "{case}: {err}");
        assert!(
            matches!(err, HandshakeError::AnswerRefused { .. }),
            "{case}: {err}"
        );
        assert_eq!(pins.recorded.load(Ordering::SeqCst), 0, "{case}");
        let _ = task.await;
        let _ = relay.await;
    }
}

/// M1-67 A23: `grant_reach` on an attended accept is `E_BAD_LEN`, before the signature.
#[tokio::test]
async fn a23_grant_reach_on_an_attended_accept_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let real = HostIdentity::from_seed(&HOST_SEED);
    let real_pk = HostSigner::public_key(&real);
    let client = client_side(tmp.path(), real.id(), CLIENT_SEED);
    client
        .known
        .pin(real.id(), "Desk of Bob", host_device_pk())
        .unwrap();
    let (a, b) = pipe();
    let signer = HostIdentity::from_seed(&HOST_SEED);
    let relay = tokio::spawn(async move {
        let mut h = RawHost::new(a, &real_pk);
        h.take_hello().await;
        h.ack(&signer).await;
        h.take(Kind::SessionRequest).await;
        let accept = accept_with(|a| a.grant_reach = Some(0));
        h.chan.send(&accept, Some(&signer)).await.unwrap();
        h.chan.recv(Duration::from_secs(5), "err").await
    });
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap_err();
    assert_eq!(err.violation_code(), Some(codes::E_BAD_LEN), "{err}");
    let seen = relay.await.unwrap().unwrap().unwrap();
    assert_eq!(seen.env.kind, Kind::Error);
}

/// One admin command of [`ClientSide`] against `host`, answered.
async fn admin_answer(
    host: &HostSide,
    client: &ClientSide,
    pw: &str,
    op: u8,
) -> client::AdminAnswer {
    let (a, b) = pipe();
    let task = spawn_host(a, host);
    let answer = client::admin(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        &client::AdminIntent {
            password: Zeroizing::new(pw.to_owned()),
            op,
            device_pk: None,
        },
    )
    .await
    .expect("an admin answer");
    let _ = task.await;
    answer
}

/// M1-67, the release coupling (B, D1, D8.3), the `ADMIN_RESULT` half: every
/// `ADMIN_RESULT` the real gate and guard sign carries the requester's `grant_reach`,
/// read under the lock of the command: a command run and one the guard refuses out of
/// the grant's scope, at 0 on Linux, 1 where clause (ii) holds, 2 for an unmarked grant
/// at the level. The two early refusals cannot be reached from the wire (the decoder
/// refuses such a command first): the gate's own test covers them.
/// (`no_unattended_answer_carries_grant_reach_yet`'s `ADMIN_RESULT` half, rewritten here.)
#[tokio::test]
async fn release_coupling_every_admin_result_carries_grant_reach() {
    use tornect_core::levels::{FixedFacts, HelperPresence};
    const PW: &str = "quiet verdant otter lantern zephyr";
    for (case, facts, at_the_level, reach) in [
        ("Linux", FixedFacts::linux(), false, 0),
        (
            "the helper task registered",
            FixedFacts::new(windows_facts(|_| {}), HelperPresence::Registered),
            false,
            1,
        ),
        (
            "an unmarked grant at the level",
            FixedFacts::new(windows_facts(|_| {}), HelperPresence::Absent),
            true,
            2,
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (host, client, _guard) = unattended_pair_edited(tmp.path(), PW, Arc::new(facts), |g| {
            if at_the_level {
                g.elevation = tornect_core::levels::Elevation::Admin;
                g.unmarked = true;
            }
        });
        // a command run, then one out of a Headless box grant's scope
        let ran = admin_answer(&host, &client, PW, messages::admin_op::END_SESSION).await;
        assert!(ran.ok, "{case}");
        assert_eq!(ran.grant_reach, Some(reach), "{case}: run");
        let refused = admin_answer(&host, &client, PW, messages::admin_op::MASTER_OFF).await;
        assert!(!refused.ok, "{case}");
        assert_eq!(refused.grant_reach, Some(reach), "{case}: refused");
    }
}

/// Windows facts of an administrator account, with `change` applied.
fn windows_facts(change: impl FnOnce(&mut WindowsFacts)) -> tornect_core::levels::AccountFacts {
    let mut facts = WindowsFacts {
        installed: true,
        administrator: true,
        ..WindowsFacts::default()
    };
    change(&mut facts);
    tornect_core::levels::AccountFacts::Windows(facts)
}

/// The mode the real gate signs for a control request (and the level, when asked) on a
/// host whose facts and helper task `facts` gives.
async fn served(
    facts: Arc<dyn tornect_core::levels::FactsSource>,
    admin_asked: bool,
) -> (u8, tornect_core::levels::Elevation) {
    const PW: &str = "quiet verdant otter lantern zephyr";
    let tmp = tempfile::tempdir().unwrap();
    let (host, client) = unattended_pair_with(tmp.path(), PW, facts);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let outcome = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent(PW, messages::mode::CONTROL, admin_asked),
    )
    .await
    .expect("an accept");
    let ClientOutcome::Session(session) = outcome else {
        panic!("no session");
    };
    let signed = (session.accept().mode(), session.accept().elevation());
    drop(session);
    let _ = task.await;
    signed
}

/// M1-67 A21 (c)-(h), the served mode: a control grant asking for control is served view
/// only (F-12, and the marked rule where clause (ii) holds, every password marked so far)
/// where UAC is off (installed or standalone), `ConsentPromptBehaviorAdmin` is 0 (installed
/// or standalone, also set after the host started, before the answer), the facts could not
/// be read, or the helper task is registered or cannot be queried; control otherwise, and
/// always on Linux.
#[tokio::test]
async fn a21_view_only_cases_are_served_view_only() {
    use tornect_core::levels::{AccountFacts, FixedFacts, HelperPresence};
    let absent = HelperPresence::Absent;
    let view = [
        (
            "(c) UAC off, installed",
            windows_facts(|f| f.enable_lua = Some(0)),
            absent,
        ),
        (
            "(d) UAC off, standalone",
            windows_facts(|f| {
                f.enable_lua = Some(0);
                f.installed = false;
            }),
            absent,
        ),
        (
            "(e) CPBA 0, installed",
            windows_facts(|f| f.consent_prompt_behavior_admin = Some(0)),
            absent,
        ),
        (
            "(f) CPBA 0, standalone",
            windows_facts(|f| {
                f.consent_prompt_behavior_admin = Some(0);
                f.installed = false;
            }),
            absent,
        ),
        ("(h) unreadable", AccountFacts::Unreadable, absent),
        (
            "(b) helper task registered",
            windows_facts(|_| {}),
            HelperPresence::Registered,
        ),
        (
            "(b) helper task unreadable",
            windows_facts(|_| {}),
            HelperPresence::Unreadable,
        ),
    ];
    for (case, account, helper) in view {
        let (mode, _) = served(Arc::new(FixedFacts::new(account, helper)), false).await;
        assert_eq!(mode, messages::mode::VIEW_ONLY, "{case}");
    }
    for (case, account) in [
        ("an administrator account, UAC on", windows_facts(|_| {})),
        (
            "a standard account, CPBA 0",
            windows_facts(|f| {
                f.administrator = false;
                f.consent_prompt_behavior_admin = Some(0);
            }),
        ),
        ("Linux", AccountFacts::Linux),
    ] {
        let (mode, _) = served(Arc::new(FixedFacts::new(account, absent)), false).await;
        assert_eq!(mode, messages::mode::CONTROL, "{case}");
    }
    // (g) set after the host started, before an answer: the next answer reads it.
    let facts = Arc::new(FixedFacts::new(windows_facts(|_| {}), absent));
    const PW: &str = "quiet verdant otter lantern zephyr";
    let tmp = tempfile::tempdir().unwrap();
    let (host, client) = unattended_pair_with(tmp.path(), PW, facts.clone());
    for (cpba, expected) in [
        (None, messages::mode::CONTROL),
        (Some(0), messages::mode::VIEW_ONLY),
    ] {
        facts.set_account(windows_facts(|f| f.consent_prompt_behavior_admin = cpba));
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let outcome = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            unattended_intent(PW, messages::mode::CONTROL, false),
        )
        .await
        .expect("an accept");
        let ClientOutcome::Session(session) = outcome else {
            panic!("no session");
        };
        assert_eq!(session.accept().mode(), expected, "(g) {cpba:?}");
        drop(session);
        let _ = task.await;
    }
}

/// M1-67 A25 (n), the served mode: a request served view only by F-12 is answered view
/// only and at no level, also when it asks for the level.
#[tokio::test]
async fn a25_n_view_only_by_f12_is_served_view_only() {
    use tornect_core::levels::{FixedFacts, HelperPresence};
    let cpba_0 = windows_facts(|f| f.consent_prompt_behavior_admin = Some(0));
    let (mode, elevation) = served(
        Arc::new(FixedFacts::new(cpba_0, HelperPresence::Absent)),
        true,
    )
    .await;
    assert_eq!(mode, messages::mode::VIEW_ONLY);
    assert_eq!(elevation, tornect_core::levels::Elevation::None);
}

/// A facts source whose account turns to `later` after its first read: a setting
/// changed between the gate and the session's reservation.
struct ChangesAfterFirstRead {
    reads: std::sync::atomic::AtomicUsize,
    first: tornect_core::levels::AccountFacts,
    later: tornect_core::levels::AccountFacts,
}

impl tornect_core::levels::FactsSource for ChangesAfterFirstRead {
    fn account(&self) -> tornect_core::levels::AccountFacts {
        if self.reads.fetch_add(1, Ordering::SeqCst) == 0 {
            self.first
        } else {
            self.later
        }
    }

    fn helper_task(&self) -> tornect_core::levels::HelperPresence {
        tornect_core::levels::HelperPresence::Absent
    }
}

/// M1-67 A21 (g), its first half: `ConsentPromptBehaviorAdmin` set to 0 after the
/// gate read the facts and before the answer: the read after the reservation lowers
/// the session to view only.
#[tokio::test]
async fn a21_g_cpba_set_after_start_lowers_the_next_answer() {
    const PW: &str = "quiet verdant otter lantern zephyr";
    let facts = Arc::new(ChangesAfterFirstRead {
        reads: std::sync::atomic::AtomicUsize::new(0),
        first: windows_facts(|_| {}),
        later: windows_facts(|f| f.consent_prompt_behavior_admin = Some(0)),
    });
    let tmp = tempfile::tempdir().unwrap();
    let (host, client) = unattended_pair_with(tmp.path(), PW, facts.clone());
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let outcome = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await
    .expect("an accept");
    let ClientOutcome::Session(session) = outcome else {
        panic!("no session");
    };
    assert_eq!(session.accept().mode(), messages::mode::VIEW_ONLY);
    assert_eq!(
        facts.reads.load(Ordering::SeqCst),
        2,
        "the gate's read, then this one"
    );
    drop(session);
    let _ = task.await;
}

/// The hook of an [`AdminGrant`] request, with the read after the reservation
/// played by `then`.
struct AfterReservation<F> {
    then: F,
}

impl<F> UnattendedHook for AfterReservation<F>
where
    F: Fn(ConsentProof) -> ConsentProof + Send + Sync,
{
    fn handle<'a>(
        &'a self,
        ctx: UnattendedContext<'a>,
    ) -> BoxFuture<'a, Result<UnattendedVerdict, HandshakeError>> {
        Box::pin(async move { AdminGrant.handle(ctx).await })
    }

    fn reserved<'a>(
        &'a self,
        _: &'a DeviceId,
        proof: ConsentProof,
    ) -> BoxFuture<'a, Result<ConsentProof, messages::SessionReject>> {
        let proof = (self.then)(proof);
        Box::pin(async move { Ok(proof) })
    }
}

/// M1-67 (K18): a session lowered by the read after the reservation goes on at the
/// lowered level, and the helper started for the level it lost ends, never attached.
#[tokio::test]
async fn a_lowered_answer_drops_the_started_helper() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    host.deps.unattended = Arc::new(AfterReservation {
        then: |proof| match proof {
            ConsentProof::Unattended {
                grant,
                proof_fp,
                policy,
                block,
                token,
            } => ConsentProof::Unattended {
                grant,
                proof_fp,
                policy: policy.lowered_to(SessionMode::ViewOnly),
                block,
                token,
            },
            other => other,
        },
    });
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();
    host.cfg.levels = installed_row();
    let helper = Arc::new(FakeHelper::default());
    *helper.script.lock().unwrap() = vec![HelperScript::Ready];
    host.deps.admin_helper = helper.clone();
    assert_eq!(
        unattended_admin_session(&host).await,
        tornect_core::levels::Elevation::None
    );
    assert_eq!(helper.started.load(Ordering::SeqCst), 1);
    assert!(helper.attached.lock().unwrap().is_empty(), "never attached");
    assert_eq!(helper.ended.load(Ordering::SeqCst), 1, "ended");
}

/// M1-67 (DA-17): the hook after the reservation runs with the live-session lock
/// free: it could take it.
#[tokio::test]
async fn the_reservation_hook_runs_outside_the_session_lock() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let live = Arc::new(LiveSessions::new());
    let free = Arc::new(Mutex::new(None));
    host.deps.activity = live.clone();
    let (seen_live, seen_free) = (live.clone(), free.clone());
    host.deps.unattended = Arc::new(AfterReservation {
        then: move |proof| {
            *seen_free.lock().unwrap() = Some(seen_live.lock_is_free());
            proof
        },
    });
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();
    host.cfg.levels = installed_row();
    let helper = Arc::new(FakeHelper::default());
    *helper.script.lock().unwrap() = vec![HelperScript::Ready];
    host.deps.admin_helper = helper;
    let _ = unattended_admin_session(&host).await;
    assert_eq!(
        *free.lock().unwrap(),
        Some(true),
        "the hook ran, the lock free"
    );
}

/// M1-67 (FC-1): a panic pressed while the hook after the reservation reads is
/// refused as the Block it stands for, before any accept: the panic check runs again
/// after the hook, "checked last"; the reservation is let go and the helper ends.
#[tokio::test]
async fn a_panic_during_the_reservation_hook_rejects_the_request() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let kill = KillSwitch::new();
    host.deps.kill = kill.clone();
    let live = Arc::new(LiveSessions::new());
    host.deps.activity = live.clone();
    host.deps.unattended = Arc::new(AfterReservation {
        then: move |proof| {
            kill.kill(bye::PANIC);
            proof
        },
    });
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();
    host.cfg.levels = installed_row();
    let helper = Arc::new(FakeHelper::default());
    *helper.script.lock().unwrap() = vec![HelperScript::Ready];
    host.deps.admin_helper = helper.clone();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = raw_unattended_request(&host, CLIENT_SEED, b).await;
    let rx = raw
        .chan
        .recv(Duration::from_secs(30), "answer")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rx.env.kind, Kind::SessionReject);
    match task.await.unwrap().unwrap() {
        HostOutcome::SessionRejected { reason, .. } => {
            assert_eq!(reason, reject::BLOCKED_BY_LOCAL_USER);
        }
        other => panic!("{other:?}"),
    }
    assert!(
        !SessionActivity::session_live(&*live),
        "the reservation went"
    );
    assert!(helper.attached.lock().unwrap().is_empty());
    assert_eq!(helper.ended.load(Ordering::SeqCst), 1);
}

/// A facts source whose helper task turns registered after its first read: the task
/// registered between the gate and the session's reservation.
struct HelperRegisteredAfterFirstRead {
    reads: std::sync::atomic::AtomicUsize,
}

impl tornect_core::levels::FactsSource for HelperRegisteredAfterFirstRead {
    fn account(&self) -> tornect_core::levels::AccountFacts {
        windows_facts(|_| {})
    }

    fn helper_task(&self) -> tornect_core::levels::HelperPresence {
        if self.reads.fetch_add(1, Ordering::SeqCst) == 0 {
            tornect_core::levels::HelperPresence::Absent
        } else {
            tornect_core::levels::HelperPresence::Registered
        }
    }
}

/// M1-67 A21 (g)'s twin for the helper task (S5A-1): the task registered after the gate
/// read its presence and before the answer. The gate mints control (an administrator
/// account with UAC on, no task); the read after the reservation finds the task, so
/// clause (ii) holds for the marked password and the session is view only: the hook's
/// marked rule alone lowers it.
#[tokio::test]
async fn a21_g_the_helper_task_registered_after_start_lowers_the_next_answer() {
    const PW: &str = "quiet verdant otter lantern zephyr";
    let facts = Arc::new(HelperRegisteredAfterFirstRead {
        reads: std::sync::atomic::AtomicUsize::new(0),
    });
    let tmp = tempfile::tempdir().unwrap();
    let (host, client) = unattended_pair_with(tmp.path(), PW, facts.clone());
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let outcome = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await
    .expect("an accept");
    let ClientOutcome::Session(session) = outcome else {
        panic!("no session");
    };
    assert_eq!(session.accept().mode(), messages::mode::VIEW_ONLY);
    assert_eq!(
        facts.reads.load(Ordering::SeqCst),
        2,
        "the gate's read, then this one"
    );
    drop(session);
    let _ = task.await;
}

/// The receipt of a hook's proof at `level`.
fn receipt_at(level: (SessionMode, tornect_core::levels::Elevation)) -> PolicyReceipt {
    PolicyReceipt::mint(
        [9u8; 8],
        level.0,
        TransportPolicy::Any,
        None,
        0,
        false,
        ReadinessSnapshot::default(),
        None,
    )
    .with_elevation(level.1)
}

/// A hook that mints `minted` at the gate and gives back a proof at `back` after the
/// reservation.
struct ReservedGivesBack {
    minted: (SessionMode, tornect_core::levels::Elevation),
    back: (SessionMode, tornect_core::levels::Elevation),
}

impl UnattendedHook for ReservedGivesBack {
    fn handle<'a>(
        &'a self,
        ctx: UnattendedContext<'a>,
    ) -> BoxFuture<'a, Result<UnattendedVerdict, HandshakeError>> {
        Box::pin(async move {
            Ok(UnattendedVerdict::Accept {
                proof: ConsentProof::Unattended {
                    grant: [9u8; 8],
                    proof_fp: [0u8; 8],
                    policy: receipt_at(self.minted),
                    block: WindowPassed::Skipped,
                    token: DerivedToken::new([0xA5; 32], [0x5A; 32]),
                },
                caps: ChosenCaps::negotiate(&Caps::default(), &ctx.request.caps),
            })
        })
    }

    fn reserved<'a>(
        &'a self,
        _: &'a DeviceId,
        proof: ConsentProof,
    ) -> BoxFuture<'a, Result<ConsentProof, messages::SessionReject>> {
        Box::pin(async move {
            Ok(match proof {
                ConsentProof::Unattended {
                    grant,
                    proof_fp,
                    block,
                    token,
                    ..
                } => ConsentProof::Unattended {
                    grant,
                    proof_fp,
                    policy: receipt_at(self.back),
                    block,
                    token,
                },
                other => other,
            })
        })
    }
}

/// M1-67 (S5A-2): the read after the reservation only lowers, and the state machine
/// holds it to that: a proof given back above the one the gate minted, in mode or in
/// level, is refused `NOT_GRANTED` and never signed; the reservation goes and no helper
/// attaches.
#[tokio::test]
async fn a_proof_raised_after_the_reservation_is_refused() {
    use tornect_core::levels::Elevation;
    for (minted, back) in [
        (
            (SessionMode::ViewOnly, Elevation::None),
            (SessionMode::Control, Elevation::None),
        ),
        (
            (SessionMode::Control, Elevation::None),
            (SessionMode::Control, Elevation::Admin),
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let mut host = host_side(tmp.path(), HOST_SEED);
        let live = Arc::new(LiveSessions::new());
        host.deps.activity = live.clone();
        host.deps.unattended = Arc::new(ReservedGivesBack { minted, back });
        host.trusted
            .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
            .unwrap();
        host.cfg.levels = installed_row();
        let helper = Arc::new(FakeHelper::default());
        *helper.script.lock().unwrap() = vec![HelperScript::Ready];
        host.deps.admin_helper = helper.clone();
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let mut raw = raw_unattended_request(&host, CLIENT_SEED, b).await;
        let rx = raw
            .chan
            .recv(Duration::from_secs(30), "answer")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx.env.kind, Kind::SessionReject, "{minted:?} -> {back:?}");
        match task.await.unwrap().unwrap() {
            HostOutcome::SessionRejected { reason, .. } => {
                assert_eq!(reason, reject::NOT_GRANTED, "{minted:?} -> {back:?}");
            }
            other => panic!("{minted:?} -> {back:?}: {other:?}"),
        }
        assert!(
            !SessionActivity::session_live(&*live),
            "the reservation went"
        );
        assert!(helper.attached.lock().unwrap().is_empty());
    }
}

/// Change `device`'s grant as stored in `paths`' store, keeping its generation (so the
/// anchor still matches): the level or the mark, which no guard path of this build sets
/// yet. Only while no `GrantStore` holds the store.
fn edit_grant_on_disk(
    paths: &tornect_core::paths::Paths,
    device: &DeviceId,
    edit: impl FnOnce(&mut tornect_core::unattended::grant::UnattendedGrant),
) {
    use tornect_core::keystore::{FileSecretStore, SecretStore as _};
    use tornect_core::unattended::codec::{self, MASTER_KEY_ENTRY, MasterKey};
    let secrets = FileSecretStore::open(paths.keys_dir()).unwrap();
    let master = MasterKey::parse(&secrets.get(MASTER_KEY_ENTRY).unwrap().unwrap()).unwrap();
    let bytes = std::fs::read(paths.unattended_store()).unwrap();
    let (generation, mut store) = codec::open(&master.k_unatt(), &bytes).unwrap();
    edit(store.grant_mut(device).unwrap());
    let sealed = codec::seal(&master.k_unatt(), generation, &store).unwrap();
    std::fs::write(paths.unattended_store(), sealed).unwrap();
}

/// [`unattended_pair_with`] whose grant `edit` changes as stored first, and the host's
/// guard (the window's and the command line's single enforcement point).
fn unattended_pair_edited(
    tmp: &std::path::Path,
    pw: &str,
    facts: Arc<dyn tornect_core::levels::FactsSource>,
    edit: impl FnOnce(&mut tornect_core::unattended::grant::UnattendedGrant),
) -> (
    HostSide,
    ClientSide,
    Arc<tornect_core::unattended::guard::MutationGuard>,
) {
    use tornect_core::keystore::FileSecretStore;
    use tornect_core::paths::Paths;
    use tornect_core::session_log::Actor;
    use tornect_core::unattended::clock::SystemClock;
    use tornect_core::unattended::grant::Preset;
    use tornect_core::unattended::guard::{
        AllowAllPaired, AllowAllReAuth, MutationGuard, NoSessionActivity,
    };
    use tornect_core::unattended::ipc::GrantOptions;
    use tornect_core::unattended::limiter::{AttemptLimiter, HostTransport};
    use tornect_core::unattended::schedule::FixedOffset;
    use tornect_core::unattended::store::GrantStore;

    use crate::auth;
    use crate::unattended::{GuardAdmin, OpaqueServerSetupSource, UnattendedAuth};

    let mut host = host_side(tmp, HOST_SEED);
    let client = client_side(tmp, host.identity.id(), CLIENT_SEED);
    let device = client.identity.id();
    let host_onion_pk = *host.identity.id().public_key_bytes();
    host.trusted.pin(device, "Laptop of Ana").unwrap();
    client
        .known
        .pin(host.identity.id(), "Desk of Bob", host_device_pk())
        .unwrap();
    let paths = Paths::from_home(tmp.join("host-home"));
    std::fs::create_dir_all(paths.keys_dir()).unwrap();
    let open = |facts: Arc<dyn tornect_core::levels::FactsSource>| {
        let secrets = Arc::new(FileSecretStore::open(paths.keys_dir()).unwrap());
        let store = GrantStore::open(
            &paths,
            secrets,
            Arc::new(SystemClock::default()),
            SessionLog::new(paths.sessions_log()),
        )
        .unwrap();
        MutationGuard::new(
            store,
            Arc::new(AllowAllReAuth::default()),
            Arc::new(NoSessionActivity),
            facts,
        )
        .with_paired_devices(Arc::new(AllowAllPaired))
        .with_server_setup_source(Arc::new(OpaqueServerSetupSource))
    };
    // Set up as the command line would on a host where nothing reaches the level; the
    // host itself, and its guard, then run on `facts`.
    let guard = open(Arc::new(tornect_core::levels::FixedFacts::linux()));
    guard.master_on(Actor::Cli, &host_onion_pk).unwrap();
    guard
        .create_grant(
            Actor::Cli,
            &device,
            Preset::HeadlessBox,
            &GrantOptions::default(),
            &[0u8; 192],
            false,
        )
        .unwrap();
    let setup = auth::parse_server_setup(&guard.store().server_setup().unwrap()).unwrap();
    let record = auth::register_locally(
        &setup,
        pw,
        device.public_key_bytes(),
        auth::identifiers(device.public_key_bytes(), &host_onion_pk),
    )
    .unwrap();
    guard
        .set_password(
            Actor::Cli,
            &device,
            &record,
            &GrantOptions::default(),
            false,
        )
        .unwrap();
    drop(guard);
    edit_grant_on_disk(&paths, &device, edit);
    let guard = Arc::new(open(Arc::clone(&facts)));
    let limiter = AttemptLimiter::new(guard.store().clone());
    host.deps.unattended = Arc::new(
        UnattendedAuth::new(
            limiter,
            Arc::new(FixedOffset::utc()),
            HostTransport::default(),
            facts,
        )
        .with_admin_authority(Arc::new(GuardAdmin::new(Arc::clone(&guard))))
        .with_block_guard(Arc::clone(&guard)),
    );
    (host, client, guard)
}

/// What the accept of one unattended session signed: its mode, its level and its
/// `grant_reach`.
async fn signed(
    host: &HostSide,
    client: &ClientSide,
    intent: Intent,
) -> (u8, tornect_core::levels::Elevation, Option<u8>) {
    let (a, b) = pipe();
    let task = spawn_host(a, host);
    let outcome = connect(b, &client.cfg, &client.identity, &client.deps, intent)
        .await
        .expect("an accept");
    let ClientOutcome::Session(session) = outcome else {
        panic!("no session");
    };
    let accept = session.accept();
    let answer = (accept.mode(), accept.elevation(), accept.grant_reach());
    drop(session);
    let _ = task.await;
    answer
}

/// M1-67, the release coupling (B, D1, D8.3), the accept half: every unattended accept
/// the real gate signs carries `grant_reach` as the read after the reservation computed
/// it, with the mark it implies: 0 on Linux, 1 where clause (ii) holds (the password
/// marked, so view only), 2 for an unmarked grant at the level, which alone is signed the
/// level. The value is never lowered by `want_mode` or `want_elevation`. An attended accept
/// never carries the key. (`no_unattended_answer_carries_grant_reach_yet`'s accept half,
/// rewritten here.)
#[tokio::test]
async fn release_coupling_every_unattended_accept_carries_grant_reach() {
    use tornect_core::levels::{FixedFacts, HelperPresence};
    const PW: &str = "quiet verdant otter lantern zephyr";
    let control = |admin| unattended_intent(PW, messages::mode::CONTROL, admin);
    // Linux: 0, and the grant marked by the answer
    let tmp = tempfile::tempdir().unwrap();
    let (host, client, guard) =
        unattended_pair_edited(tmp.path(), PW, Arc::new(FixedFacts::linux()), |g| {
            g.unmarked = true
        });
    assert_eq!(
        signed(&host, &client, control(false)).await,
        (
            messages::mode::CONTROL,
            tornect_core::levels::Elevation::None,
            Some(0)
        )
    );
    let device = client.identity.id();
    assert!(
        guard.store().grant(&device).unwrap().marked(),
        "answered 0: marked"
    );
    drop((host, client, guard));
    // Windows, the helper task registered: 1, and view only for the marked password
    let tmp = tempfile::tempdir().unwrap();
    let (host, client, _guard) = unattended_pair_edited(
        tmp.path(),
        PW,
        Arc::new(FixedFacts::new(
            windows_facts(|_| {}),
            HelperPresence::Registered,
        )),
        |_| {},
    );
    assert_eq!(
        signed(&host, &client, control(false)).await,
        (
            messages::mode::VIEW_ONLY,
            tornect_core::levels::Elevation::None,
            Some(1)
        )
    );
    // Windows, every program administrator (no helper needed), an unmarked grant at the
    // level: 2, the level signed only when asked, and 2 whatever was asked
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, client, _guard) = unattended_pair_edited(
        tmp.path(),
        PW,
        Arc::new(FixedFacts::new(
            windows_facts(|f| f.enable_lua = Some(0)),
            HelperPresence::Absent,
        )),
        |g| {
            g.elevation = tornect_core::levels::Elevation::Admin;
            g.unmarked = true;
        },
    );
    host.cfg.levels = always_administrator();
    assert_eq!(
        signed(&host, &client, control(true)).await,
        (
            messages::mode::CONTROL,
            tornect_core::levels::Elevation::Admin,
            Some(2)
        )
    );
    // the level not asked: control without the level, view only on these facts (F-12)
    assert_eq!(
        signed(&host, &client, control(false)).await,
        (
            messages::mode::VIEW_ONLY,
            tornect_core::levels::Elevation::None,
            Some(2)
        )
    );
    assert_eq!(
        signed(
            &host,
            &client,
            unattended_intent(PW, messages::mode::VIEW_ONLY, false)
        )
        .await,
        (
            messages::mode::VIEW_ONLY,
            tornect_core::levels::Elevation::None,
            Some(2)
        )
    );
    // an attended accept: no key
    let tmp = tempfile::tempdir().unwrap();
    let host = host_side(tmp.path(), HOST_SEED);
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Accept { label: None }));
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let outcome = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap();
    let ClientOutcome::Session(session) = outcome else {
        panic!("no session");
    };
    assert!(!session.unattended());
    assert_eq!(session.accept().grant_reach(), None);
    drop(session);
    let _ = task.await;
}

/// M1-67 A25 (n), the helper half: no administrator helper starts for a session the
/// gate's receipt already lowers, the level asked: P marked at the level (the clamp's
/// grant level is none) and a request served View only by F-12; the same grant unmarked
/// does start it, attaches it, and is answered 2 at the level.
#[tokio::test]
async fn a25_n_no_helper_starts_for_a_session_the_receipt_lowers() {
    use tornect_core::levels::{FixedFacts, HelperPresence};
    const PW: &str = "quiet verdant otter lantern zephyr";
    for (case, account, holds, unmarked, started) in [
        ("marked at the level", windows_facts(|_| {}), true, false, 0),
        (
            "F-12: CPBA 0, at none",
            windows_facts(|f| f.consent_prompt_behavior_admin = Some(0)),
            false,
            true,
            0,
        ),
        (
            "unmarked at the level",
            windows_facts(|_| {}),
            true,
            true,
            1,
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (mut host, client, _guard) = unattended_pair_edited(
            tmp.path(),
            PW,
            Arc::new(FixedFacts::new(account, HelperPresence::Absent)),
            |g| {
                if holds {
                    g.elevation = tornect_core::levels::Elevation::Admin;
                }
                g.unmarked = unmarked;
            },
        );
        host.cfg.levels = installed_row();
        let helper = Arc::new(FakeHelper::default());
        *helper.script.lock().unwrap() = vec![HelperScript::Ready];
        host.deps.admin_helper = helper.clone();
        let (mode, elevation, reach) = signed(
            &host,
            &client,
            unattended_intent(PW, messages::mode::CONTROL, true),
        )
        .await;
        assert_eq!(helper.started.load(Ordering::SeqCst), started, "{case}");
        if started == 1 {
            assert_eq!(
                (mode, elevation, reach),
                (
                    messages::mode::CONTROL,
                    tornect_core::levels::Elevation::Admin,
                    Some(2)
                ),
                "{case}"
            );
            assert_eq!(helper.attached.lock().unwrap().len(), 1, "{case}");
        } else {
            assert_eq!(elevation, tornect_core::levels::Elevation::None, "{case}");
        }
    }
}

/// The block window, during which the owner gives the grant a new password.
struct NewPasswordDuringTheWindow {
    guard: Arc<tornect_core::unattended::guard::MutationGuard>,
    device: DeviceId,
    record: Vec<u8>,
}

impl crate::consent::BlockWindow for NewPasswordDuringTheWindow {
    fn run<'a>(
        &'a self,
        _: u8,
        _: &'a tornect_core::unattended::grant::GrantId,
        _: &'a str,
    ) -> BoxFuture<'a, BlockOutcome> {
        use tornect_core::unattended::ipc::GrantOptions;
        Box::pin(async move {
            self.guard
                .set_password(
                    tornect_core::session_log::Actor::Ui,
                    &self.device,
                    &self.record,
                    &GrantOptions::default(),
                    // a generated Change password (A25 (h): the new password unmarked)
                    true,
                )
                .unwrap();
            BlockOutcome::Passed(WindowPassed::Elapsed)
        })
    }
}

/// M1-67 A25 (h), and D8.4's second half for a change that does not raise: *Change
/// password* during P's block window, between the PAKE and the reservation. The read after
/// the reservation finds another `auth` record than the one this stream proved:
/// `AUTH_FAILED`, no session, and nothing marked.
#[tokio::test]
async fn a25_h_change_password_in_the_block_window_fails_auth() {
    const PW: &str = "quiet verdant otter lantern zephyr";
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, client, guard) = unattended_pair_edited(
        tmp.path(),
        PW,
        Arc::new(tornect_core::levels::FixedFacts::linux()),
        |g| g.unmarked = true,
    );
    let device = client.identity.id();
    let host_onion_pk = *host.identity.id().public_key_bytes();
    let setup = crate::auth::parse_server_setup(&guard.store().server_setup().unwrap()).unwrap();
    let record = crate::auth::register_locally(
        &setup,
        "another long passphrase entirely",
        device.public_key_bytes(),
        crate::auth::identifiers(device.public_key_bytes(), &host_onion_pk),
    )
    .unwrap();
    host.deps.block_window = Arc::new(NewPasswordDuringTheWindow {
        guard: Arc::clone(&guard),
        device,
        record: record.to_vec(),
    });
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::AUTH_FAILED),
        "{err:?}"
    );
    assert!(matches!(
        task.await.unwrap().unwrap(),
        HostOutcome::SessionRejected { .. }
    ));
    assert!(
        !guard.store().grant(&device).unwrap().marked(),
        "nothing marked"
    );
}

/// A block window that counts how often it opened, and lets the session through.
#[derive(Default)]
struct CountingWindow(std::sync::atomic::AtomicUsize);

impl crate::consent::BlockWindow for CountingWindow {
    fn run<'a>(
        &'a self,
        _: u8,
        _: &'a tornect_core::unattended::grant::GrantId,
        _: &'a str,
    ) -> BoxFuture<'a, BlockOutcome> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { BlockOutcome::Passed(WindowPassed::Elapsed) })
    }
}

/// A block window that keeps the mode each opening was told, and lets the session
/// through; one opened without a mode is kept as `None`.
#[derive(Default)]
struct ModeWindow(Mutex<Vec<Option<SessionMode>>>);

impl crate::consent::BlockWindow for ModeWindow {
    fn run<'a>(
        &'a self,
        _: u8,
        _: &'a tornect_core::unattended::grant::GrantId,
        _: &'a str,
    ) -> BoxFuture<'a, BlockOutcome> {
        self.0.lock().unwrap().push(None);
        Box::pin(async { BlockOutcome::Passed(WindowPassed::Elapsed) })
    }

    fn run_for<'a>(
        &'a self,
        _: u8,
        _: &'a tornect_core::unattended::grant::GrantId,
        _: &'a str,
        mode: SessionMode,
    ) -> BoxFuture<'a, BlockOutcome> {
        self.0.lock().unwrap().push(Some(mode));
        Box::pin(async { BlockOutcome::Passed(WindowPassed::Elapsed) })
    }
}

/// The services design §7.4: the block window is told the most the session can be,
/// the grant's mode lowered by the request, so that it says what control also gives
/// only where control may follow; a view-only grant or request is never told control.
/// A window that does not take the mode opens as before (`run_for`'s default).
#[tokio::test]
async fn the_block_window_is_told_the_most_the_session_can_be() {
    const PW: &str = "quiet verdant otter lantern zephyr";
    for (grant, want, told) in [
        (
            SessionMode::Control,
            messages::mode::CONTROL,
            SessionMode::Control,
        ),
        (
            SessionMode::Control,
            messages::mode::VIEW_ONLY,
            SessionMode::ViewOnly,
        ),
        (
            SessionMode::ViewOnly,
            messages::mode::CONTROL,
            SessionMode::ViewOnly,
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (mut host, client, _guard) = unattended_pair_edited(
            tmp.path(),
            PW,
            Arc::new(tornect_core::levels::FixedFacts::linux()),
            |g| g.mode = grant,
        );
        let window = Arc::new(ModeWindow::default());
        host.deps.block_window = window.clone();
        let (mode, _, _) = signed(&host, &client, unattended_intent(PW, want, false)).await;
        let served = if told == SessionMode::Control {
            messages::mode::CONTROL
        } else {
            messages::mode::VIEW_ONLY
        };
        assert_eq!(mode, served, "{grant:?} {want}");
        assert_eq!(
            *window.0.lock().unwrap(),
            vec![Some(told)],
            "{grant:?} {want}"
        );
    }
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, client, _guard) = unattended_pair_edited(
        tmp.path(),
        PW,
        Arc::new(tornect_core::levels::FixedFacts::linux()),
        |_| {},
    );
    let window = Arc::new(CountingWindow::default());
    host.deps.block_window = window.clone();
    let (mode, _, _) = signed(
        &host,
        &client,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await;
    assert_eq!(mode, messages::mode::CONTROL);
    assert_eq!(
        window.0.load(Ordering::SeqCst),
        1,
        "run, through the default"
    );
}

/// The services design §7.4 (decision M1-76 (cw)): "Ask before starting" is told the
/// most the session can be, the grant's mode lowered by the request, as the block
/// window is, so that it says what control also gives only where control may follow;
/// with `block_window_s = 0` it is the only surface at session time. A popup that does
/// not take the mode is asked as before (`ask_for`'s default).
#[tokio::test]
async fn the_ask_is_told_the_most_the_session_can_be() {
    use tornect_core::levels::Elevation;
    const PW: &str = "quiet verdant otter lantern zephyr";
    /// Keeps the mode each popup was told (`None` through `ask_at` alone), and
    /// allows.
    #[derive(Default)]
    struct ModeAllow(Mutex<Vec<Option<SessionMode>>>);
    impl crate::consent::LocalAllow for ModeAllow {
        fn ask_at<'a>(
            &'a self,
            _: &'a crate::consent::GrantId,
            _: &'a str,
            _: Elevation,
            _: Duration,
        ) -> BoxFuture<'a, bool> {
            self.0.lock().unwrap().push(None);
            Box::pin(async { true })
        }

        fn ask_for<'a>(
            &'a self,
            _: &'a crate::consent::GrantId,
            _: &'a str,
            _: Elevation,
            mode: SessionMode,
            _: Duration,
        ) -> BoxFuture<'a, bool> {
            self.0.lock().unwrap().push(Some(mode));
            Box::pin(async { true })
        }
    }
    for (grant, want, told) in [
        (
            SessionMode::Control,
            messages::mode::CONTROL,
            SessionMode::Control,
        ),
        (
            SessionMode::Control,
            messages::mode::VIEW_ONLY,
            SessionMode::ViewOnly,
        ),
        (
            SessionMode::ViewOnly,
            messages::mode::CONTROL,
            SessionMode::ViewOnly,
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (mut host, client, _guard) = unattended_pair_edited(
            tmp.path(),
            PW,
            Arc::new(tornect_core::levels::FixedFacts::linux()),
            |g| {
                g.mode = grant;
                g.ask_before_start = true;
                g.block_window_s = 0;
            },
        );
        let allow = Arc::new(ModeAllow::default());
        host.deps.local_allow = allow.clone();
        let (mode, _, _) = signed(&host, &client, unattended_intent(PW, want, false)).await;
        let served = if told == SessionMode::Control {
            messages::mode::CONTROL
        } else {
            messages::mode::VIEW_ONLY
        };
        assert_eq!(mode, served, "{grant:?} {want}");
        assert_eq!(
            *allow.0.lock().unwrap(),
            vec![Some(told)],
            "{grant:?} {want}"
        );
    }
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, client, _guard) = unattended_pair_edited(
        tmp.path(),
        PW,
        Arc::new(tornect_core::levels::FixedFacts::linux()),
        |g| g.ask_before_start = true,
    );
    let allow = Arc::new(CountingAllow::default());
    host.deps.local_allow = allow.clone();
    let (mode, _, _) = signed(
        &host,
        &client,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await;
    assert_eq!(mode, messages::mode::CONTROL);
    assert_eq!(
        allow.0.load(Ordering::SeqCst),
        1,
        "ask_at, through the default"
    );
}

/// An "Ask before starting" popup that counts how often it was asked, and allows.
#[derive(Default)]
struct CountingAllow(std::sync::atomic::AtomicUsize);

impl crate::consent::LocalAllow for CountingAllow {
    fn ask_at<'a>(
        &'a self,
        _: &'a crate::consent::GrantId,
        _: &'a str,
        _: tornect_core::levels::Elevation,
        _: Duration,
    ) -> BoxFuture<'a, bool> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { true })
    }
}

/// Another session, live while the flag is set.
struct LiveWhile(std::sync::atomic::AtomicBool);

impl SessionActivity for LiveWhile {
    fn session_live(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// §B.8.6.2, §B.8.6.4: while another device's session is live, an unattended request
/// that got through its PAKE opens neither the block window (nor so its notification) nor
/// the "Ask before starting" popup, so the live viewer never sees the requester's label:
/// it is answered `SESSION_ACTIVE`, the popup on or not, and logged as suppressed, as the
/// attended popup is. Once that session is over, the same request opens them as before.
#[tokio::test]
async fn a_live_session_suppresses_the_block_window_and_the_ask() {
    const PW: &str = "quiet verdant otter lantern zephyr";
    for (case, ask, refused) in [
        ("block window", false, reject::SESSION_ACTIVE),
        ("ask before starting", true, reject::SESSION_ACTIVE),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (mut host, client, _guard) = unattended_pair_edited(
            tmp.path(),
            PW,
            Arc::new(tornect_core::levels::FixedFacts::linux()),
            |g| g.ask_before_start = ask,
        );
        let window = Arc::new(CountingWindow::default());
        let allow = Arc::new(CountingAllow::default());
        let live = Arc::new(LiveWhile(std::sync::atomic::AtomicBool::new(true)));
        let audit = Arc::new(RecordingAudit::default());
        host.deps.block_window = window.clone();
        host.deps.local_allow = allow.clone();
        host.deps.activity = live.clone();
        host.deps.audit = audit.clone();
        let device = client.identity.id();
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let err = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            unattended_intent(PW, messages::mode::CONTROL, false),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == refused),
            "{case}: {err}"
        );
        assert!(
            matches!(
                task.await.unwrap().unwrap(),
                HostOutcome::SessionRejected { reason, .. } if reason == refused
            ),
            "{case}"
        );
        assert_eq!(
            window.0.load(Ordering::SeqCst),
            0,
            "{case}: no block window"
        );
        assert_eq!(allow.0.load(Ordering::SeqCst), 0, "{case}: no popup");
        let events = audit.0.lock().unwrap().clone();
        assert!(
            events.contains(&AuditEvent::PopupSuppressed {
                device,
                label: Some("Laptop of Ana".into()),
                popup: SuppressedPopup::Session,
            }),
            "{case}"
        );
        assert!(
            events.contains(&AuditEvent::SessionDenied {
                device,
                label: "Laptop of Ana".into(),
                reason: refused,
            }),
            "{case}"
        );
        // that session over, the same request opens them as before
        live.0.store(false, Ordering::SeqCst);
        let (mode, _, _) = signed(
            &host,
            &client,
            unattended_intent(PW, messages::mode::CONTROL, false),
        )
        .await;
        assert_eq!(mode, messages::mode::CONTROL, "{case}");
        assert_eq!(window.0.load(Ordering::SeqCst), 1, "{case}");
        assert_eq!(allow.0.load(Ordering::SeqCst), usize::from(ask), "{case}");
    }
}

/// §B.8.7.2: a password is registered normalized (one space between words, a list word's
/// hyphen read as a space), and the client normalizes the typed one the same way before
/// the PAKE: a generated phrase typed with its list word's hyphen, or with a run of
/// spaces and a tab, logs in.
#[tokio::test]
async fn a_typed_password_is_normalized_before_the_pake() {
    const REGISTERED: &str = "quiet t shirt otter lantern zephyr";
    let tmp = tempfile::tempdir().unwrap();
    let (host, client) = unattended_pair(tmp.path(), REGISTERED);
    for typed in [
        "quiet t-shirt otter lantern zephyr",
        "quiet  t-shirt otter\tlantern zephyr",
    ] {
        let (mode, _, _) = signed(
            &host,
            &client,
            unattended_intent(typed, messages::mode::CONTROL, false),
        )
        .await;
        assert_eq!(mode, messages::mode::CONTROL, "{typed}");
    }
}

/// M1-67 C4: each check of a signed unattended `SESSION_ACCEPT` past its signature raises
/// `AnswerRefused` (the client deletes a remembered password), never `Violation` (which
/// keeps it): the session type, a missing `token_confirm` or one beside a `session_token`,
/// a wrong `token_confirm`, the QUIC key, and a mode or transport policy this build cannot
/// read. The host's test-only edit makes each fault before the accept is signed, the
/// faults its builder never makes among them.
#[tokio::test]
async fn each_check_of_a_signed_accept_raises_answer_refused() {
    const PW: &str = "quiet verdant otter lantern zephyr";
    type Edit = fn(&mut messages::SessionAccept);
    let cases: [(&str, Edit, u16, &str); 7] = [
        (
            "attended session type",
            |a| {
                a.session_type = messages::session_type::ATTENDED;
                a.grant_reach = None;
            },
            codes::E_BAD_STATE,
            "session_type",
        ),
        (
            "no token_confirm",
            |a| a.token_confirm = None,
            codes::E_BAD_LEN,
            "token_confirm",
        ),
        (
            "a session_token beside it",
            |a| a.session_token = Some([7; 32]),
            codes::E_BAD_LEN,
            "token_confirm",
        ),
        (
            "a wrong token_confirm",
            |a| {
                if let Some(confirm) = a.token_confirm.as_mut() {
                    confirm[0] ^= 1;
                }
            },
            codes::E_BAD_SIG,
            "token_confirm",
        ),
        (
            "another QUIC key",
            |a| a.quic_spki[40] ^= 1,
            codes::E_BAD_SIG,
            "quic_spki",
        ),
        ("an unknown mode", |a| a.mode = 7, codes::E_BAD_LEN, "mode"),
        (
            "an unknown transport policy",
            |a| a.transport_policy = 0xEE,
            codes::E_BAD_LEN,
            "mode",
        ),
    ];
    for (case, edit, code, what) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let (mut host, client) = unattended_pair(tmp.path(), PW);
        host.deps.edit_accept = Some(edit);
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let err = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            unattended_intent(PW, messages::mode::CONTROL, false),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                &err,
                HandshakeError::AnswerRefused { code: c, what: w } if *c == code && *w == what
            ),
            "{case}: {err:?}"
        );
        let _ = task.await;
    }
}

/// A pin that records how often it was asked to record.
#[derive(Default)]
struct RecordingPin {
    recorded: std::sync::atomic::AtomicUsize,
}

impl client::ServerKeyPin for RecordingPin {
    fn check(&self, _: &TornectId, _: &[u8; 32]) -> tornect_core::unattended::hosts::PinCheck {
        tornect_core::unattended::hosts::PinCheck::NoPin
    }
    fn record(&self, _: &TornectId, _: &[u8; 32]) {
        self.recorded.fetch_add(1, Ordering::SeqCst);
    }
}

/// A pin that never matches.
struct MismatchPin;

impl client::ServerKeyPin for MismatchPin {
    fn check(&self, _: &TornectId, _: &[u8; 32]) -> tornect_core::unattended::hosts::PinCheck {
        tornect_core::unattended::hosts::PinCheck::Mismatch
    }
    fn record(&self, _: &TornectId, _: &[u8; 32]) {}
}

/// M1-67 D6: [`KillSwitch::end_device`] ends only the sessions that watch for that
/// device, and only those that started watching before it; an end for the level only those
/// whose accept put them at the level, also when it came between the reservation and the
/// accept; the host-wide kill still reaches every session.
#[tokio::test(start_paused = true)]
async fn a_device_end_reaches_only_that_devices_sessions() {
    use tornect_core::unattended::guard::EndScope;
    async fn soon(guard: &mut KillGuard) -> Option<u16> {
        tokio::time::timeout(Duration::from_millis(100), guard.killed())
            .await
            .ok()
    }
    let kill = KillSwitch::new();
    let (p, q) = (DeviceId::from_bytes([1; 32]), DeviceId::from_bytes([2; 32]));
    let watching = |device: DeviceId, at_the_level: bool| {
        let mut guard = kill.arm();
        guard.watch_device(device);
        guard.at_the_level(at_the_level);
        guard
    };
    let mut p_at_the_level = watching(p, true);
    let mut p_below = watching(p, false);
    let mut q_at_the_level = watching(q, true);
    let mut attended = kill.arm();
    kill.end_device(&p, EndScope::AtTheLevel);
    assert_eq!(
        soon(&mut p_at_the_level).await,
        Some(bye::REVOKED),
        "a lowering, at the level"
    );
    assert_eq!(
        soon(&mut p_below).await,
        None,
        "a lowering, below the level"
    );
    assert_eq!(soon(&mut q_at_the_level).await, None);
    assert_eq!(soon(&mut attended).await, None);
    kill.end_device(&p, EndScope::Every);
    assert_eq!(
        soon(&mut p_below).await,
        Some(bye::REVOKED),
        "a revoke, any level"
    );
    assert_eq!(soon(&mut q_at_the_level).await, None);
    assert_eq!(soon(&mut attended).await, None);
    assert!(
        !q_at_the_level.fired(),
        "the host-wide check is not the device's"
    );
    let mut later = watching(p, true);
    assert_eq!(soon(&mut later).await, None, "ends before it watched");
    // a lowering between the reservation and the accept, the accept at the level
    let mut reserved = kill.arm();
    reserved.watch_device(q);
    kill.end_device(&q, EndScope::AtTheLevel);
    reserved.at_the_level(true);
    assert_eq!(
        soon(&mut reserved).await,
        Some(bye::REVOKED),
        "lowered while reserved"
    );
    kill.kill(bye::PANIC);
    assert_eq!(soon(&mut later).await, Some(bye::PANIC));
    assert_eq!(soon(&mut attended).await, Some(bye::PANIC));
}

/// The owner's guard over `guard`'s store, on the always-administrator facts of these
/// tests, wired to `host`'s kill switch as the host wires its own (decision M1-67, D6).
fn owner_guard(
    guard: &tornect_core::unattended::guard::MutationGuard,
    host: &HostSide,
) -> Arc<tornect_core::unattended::guard::MutationGuard> {
    use tornect_core::levels::{FixedFacts, HelperPresence};
    use tornect_core::unattended::guard::{
        AllowAllPaired, AllowAllReAuth, MutationGuard, NoSessionActivity,
    };
    Arc::new(
        MutationGuard::new(
            guard.store().clone(),
            Arc::new(AllowAllReAuth::default()),
            Arc::new(NoSessionActivity),
            Arc::new(FixedFacts::new(
                windows_facts(|f| f.enable_lua = Some(0)),
                HelperPresence::Absent,
            )),
        )
        .with_paired_devices(Arc::new(AllowAllPaired))
        .with_device_end(Arc::new(host.deps.kill.clone())),
    )
}

/// The real hook, then `then` once its read after the reservation has returned: an owner's
/// change committed after that read, before the accept goes out.
struct AfterTheRead<F> {
    inner: Arc<dyn UnattendedHook>,
    then: F,
}

impl<F> UnattendedHook for AfterTheRead<F>
where
    F: Fn() + Send + Sync,
{
    fn handle<'a>(
        &'a self,
        ctx: UnattendedContext<'a>,
    ) -> BoxFuture<'a, Result<UnattendedVerdict, HandshakeError>> {
        self.inner.handle(ctx)
    }

    fn reserved<'a>(
        &'a self,
        device: &'a DeviceId,
        proof: ConsentProof,
    ) -> BoxFuture<'a, Result<ConsentProof, messages::SessionReject>> {
        Box::pin(async move {
            let read = self.inner.reserved(device, proof).await;
            (self.then)();
            read
        })
    }
}

/// M1-67 A25 (p): a revoke, a disable, a suspend and a lowering of P's grant, each with
/// P's session reserved (the change committed after the read, before the accept) and with
/// it live, end P's session within 1 s, with `BYE{SUSPENDED}` for the suspend and
/// `BYE{REVOKED}` for the others (§B.8.6.1; P5B-1); another device's session goes on. On a
/// paused clock: 1 s of the host's time, however slow the machine.
#[tokio::test(start_paused = true)]
async fn a25_p_a_deny_direction_change_ends_that_devices_session_within_a_second() {
    use tornect_core::levels::{Elevation, FixedFacts, HelperPresence};
    use tornect_core::session_log::Actor;
    use tornect_core::unattended::guard::MutationGuard;
    use tornect_core::unattended::ipc::GrantOptions;
    const PW: &str = "quiet verdant otter lantern zephyr";
    type Change = fn(&MutationGuard, &DeviceId);
    let changes: [(&str, Change); 4] = [
        ("revoke", |g, d| g.revoke(Actor::Ui, d).unwrap()),
        ("disable", |g, d| g.disable(Actor::Ui, d).unwrap()),
        ("suspend", |g, d| {
            g.suspend(Actor::Ui, d).unwrap();
        }),
        ("lowering", |g, d| {
            g.set_options(
                Actor::Ui,
                d,
                &GrantOptions {
                    elevation: Some(Elevation::None),
                    ..GrantOptions::default()
                },
            )
            .unwrap();
        }),
    ];
    for (case, change) in changes {
        let expected = if case == "suspend" {
            bye::SUSPENDED
        } else {
            bye::REVOKED
        };
        for reserved in [false, true] {
            let case = format!("{case}, reserved: {reserved}");
            let tmp = tempfile::tempdir().unwrap();
            let facts = FixedFacts::new(
                windows_facts(|f| f.enable_lua = Some(0)),
                HelperPresence::Absent,
            );
            let (mut host, client, guard) =
                unattended_pair_edited(tmp.path(), PW, Arc::new(facts), |g| {
                    g.elevation = Elevation::Admin;
                    g.unmarked = true;
                });
            host.cfg.levels = always_administrator();
            host.cfg.orphan_timeout = None;
            host.cfg.idle_timeout = Duration::from_secs(30);
            let device = client.identity.id();
            // the owner's guard, wired to the host's kill switch as the host wires it
            let owner = owner_guard(&guard, &host);
            if reserved {
                let (owner, inner) = (Arc::clone(&owner), Arc::clone(&host.deps.unattended));
                host.deps.unattended = Arc::new(AfterTheRead {
                    inner,
                    then: move || change(&owner, &device),
                });
            }
            // another device, in an attended session (View only: on these facts the sheet
            // offers no plain Allow)
            let other = client_side(&tmp.path().join("other"), host.identity.id(), [0x33; 32]);
            host.trusted.pin(other.identity.id(), "Other").unwrap();
            other
                .known
                .pin(host.identity.id(), "Desk of Bob", host_device_pk())
                .unwrap();
            host.consent
                .push_session(SessionScript::Decide(SessionDecision::AllowOnceViewOnly));
            let (a, b) = pipe();
            let other_task = spawn_host(a, &host);
            let ClientOutcome::Session(mut other_session) =
                connect(b, &other.cfg, &other.identity, &other.deps, Intent::Session)
                    .await
                    .unwrap()
            else {
                panic!("{case}: no attended session");
            };
            // P's session
            let (a, b) = pipe();
            let task = spawn_host(a, &host);
            let ClientOutcome::Session(mut session) = connect(
                b,
                &client.cfg,
                &client.identity,
                &client.deps,
                unattended_intent(PW, messages::mode::CONTROL, true),
            )
            .await
            .unwrap_or_else(|e| panic!("{case}: {e}")) else {
                panic!("{case}: no session");
            };
            assert_eq!(session.accept().elevation(), Elevation::Admin, "{case}");
            if !reserved {
                session.ping().await.unwrap();
                change(&owner, &device);
            }
            assert_eq!(
                session.next_event(Duration::from_secs(1)).await.unwrap(),
                Some(SessionEvent::Bye {
                    reason: expected,
                    detail: None
                }),
                "{case}"
            );
            match task.await.unwrap().unwrap() {
                HostOutcome::Session { end, .. } => {
                    assert_eq!(end, SessionEnd::Killed(expected), "{case}");
                }
                other => panic!("{case}: {other:?}"),
            }
            // the other device's session goes on
            other_session.ping().await.unwrap();
            assert!(!other_task.is_finished(), "{case}");
            drop(other_session);
            let _ = other_task.await;
        }
    }
}

/// The block window during which the owner lowers the grant's level.
struct LowerDuringTheWindow {
    owner: Arc<tornect_core::unattended::guard::MutationGuard>,
    device: DeviceId,
}

impl crate::consent::BlockWindow for LowerDuringTheWindow {
    fn run<'a>(
        &'a self,
        _: u8,
        _: &'a tornect_core::unattended::grant::GrantId,
        _: &'a str,
    ) -> BoxFuture<'a, BlockOutcome> {
        use tornect_core::unattended::ipc::GrantOptions;
        Box::pin(async move {
            self.owner
                .set_options(
                    tornect_core::session_log::Actor::Ui,
                    &self.device,
                    &GrantOptions {
                        elevation: Some(tornect_core::levels::Elevation::None),
                        ..GrantOptions::default()
                    },
                )
                .unwrap();
            BlockOutcome::Passed(WindowPassed::Elapsed)
        })
    }
}

/// M1-67 A25 (d): a lowering during an administrator request's block window: the read after
/// the reservation finds the grant at none, and the accept carries no `elevation = 1`.
#[tokio::test]
async fn a25_d_a_lowering_in_the_block_window_signs_no_level() {
    use tornect_core::levels::{Elevation, FixedFacts, HelperPresence};
    const PW: &str = "quiet verdant otter lantern zephyr";
    let tmp = tempfile::tempdir().unwrap();
    let facts = || {
        Arc::new(FixedFacts::new(
            windows_facts(|f| f.enable_lua = Some(0)),
            HelperPresence::Absent,
        ))
    };
    let (mut host, client, guard) = unattended_pair_edited(tmp.path(), PW, facts(), |g| {
        g.elevation = Elevation::Admin;
        g.unmarked = true;
    });
    host.cfg.levels = always_administrator();
    host.deps.block_window = Arc::new(LowerDuringTheWindow {
        owner: guard,
        device: client.identity.id(),
    });
    let (mode, elevation, reach) = signed(
        &host,
        &client,
        unattended_intent(PW, messages::mode::CONTROL, true),
    )
    .await;
    assert_eq!(elevation, Elevation::None, "no elevation = 1");
    assert_eq!(
        reach,
        Some(1),
        "control is administrator access on these facts"
    );
    assert_eq!(mode, messages::mode::VIEW_ONLY, "F-12, without the level");
}

/// The block window during which the owner narrows the grant to View only, after giving
/// another device a grant at the administrator level when `admin_grant_for` names one.
struct NarrowDuringTheWindow {
    owner: Arc<tornect_core::unattended::guard::MutationGuard>,
    device: DeviceId,
    admin_grant_for: Option<DeviceId>,
}

impl crate::consent::BlockWindow for NarrowDuringTheWindow {
    fn run<'a>(
        &'a self,
        _: u8,
        _: &'a tornect_core::unattended::grant::GrantId,
        _: &'a str,
    ) -> BoxFuture<'a, BlockOutcome> {
        use tornect_core::session_log::Actor;
        use tornect_core::unattended::grant::Preset;
        use tornect_core::unattended::ipc::GrantOptions;
        Box::pin(async move {
            if let Some(other) = &self.admin_grant_for {
                self.owner
                    .create_grant(
                        Actor::Ui,
                        other,
                        Preset::HeadlessBox,
                        &GrantOptions {
                            elevation: Some(tornect_core::levels::Elevation::Admin),
                            ..GrantOptions::default()
                        },
                        &[0u8; 192],
                        true,
                    )
                    .unwrap();
            }
            self.owner
                .set_options(
                    Actor::Ui,
                    &self.device,
                    &GrantOptions {
                        mode: Some(SessionMode::ViewOnly),
                        ..GrantOptions::default()
                    },
                )
                .unwrap();
            BlockOutcome::Passed(WindowPassed::Elapsed)
        })
    }
}

/// M1-67 B ("a grant lowered since the gate is clamped there") and D11: P's control grant
/// set to View only during its block window, after the gate read it as control. The read
/// after the reservation finds P at View only and answers 0, and the session is served
/// View only, never control at 0: for a password marked before, where nothing reaches the
/// level, and for one this answer marks while another grant was just given the level,
/// where control would reach it.
#[tokio::test]
async fn a_grant_narrowed_in_the_block_window_is_served_view_only() {
    use tornect_core::levels::{Elevation, FixedFacts, HelperPresence};
    const PW: &str = "quiet verdant otter lantern zephyr";
    for (case, unmarked, admin_grant_for) in [
        ("marked before, nothing at the level", false, None),
        (
            "marked by this answer, another grant at the level",
            true,
            Some(DeviceId::from_bytes([0x66; 32])),
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        // UAC on and no helper task: control is not administrator access, and no grant
        // holds the level when the gate reads it, so the gate mints control.
        let facts = Arc::new(FixedFacts::new(
            windows_facts(|_| {}),
            HelperPresence::Absent,
        ));
        let (mut host, client, guard) =
            unattended_pair_edited(tmp.path(), PW, facts, |g| g.unmarked = unmarked);
        let device = client.identity.id();
        host.deps.block_window = Arc::new(NarrowDuringTheWindow {
            owner: Arc::clone(&guard),
            device,
            admin_grant_for,
        });
        let (mode, elevation, reach) = signed(
            &host,
            &client,
            unattended_intent(PW, messages::mode::CONTROL, false),
        )
        .await;
        assert_eq!(
            mode,
            messages::mode::VIEW_ONLY,
            "{case}: never control at 0"
        );
        assert_eq!(elevation, Elevation::None, "{case}");
        assert_eq!(reach, Some(0), "{case}");
        let stored = guard.store().grant(&device).unwrap();
        assert_eq!(stored.mode, SessionMode::ViewOnly, "{case}");
        assert!(stored.marked(), "{case}: answered 0, marked");
        assert_eq!(
            guard
                .store()
                .read(|s| s.grants.iter().any(|g| g.holds_level()))
                .unwrap(),
            admin_grant_for.is_some(),
            "{case}"
        );
    }
}

/// M1-67 D6: a lowering ends P's sessions at the level only: P's View only session at none
/// goes on through it, and a revoke then still ends it.
#[tokio::test(start_paused = true)]
async fn a_lowering_leaves_a_session_below_the_level_running() {
    use tornect_core::levels::{Elevation, FixedFacts, HelperPresence};
    use tornect_core::session_log::Actor;
    use tornect_core::unattended::ipc::GrantOptions;
    const PW: &str = "quiet verdant otter lantern zephyr";
    let tmp = tempfile::tempdir().unwrap();
    let facts = FixedFacts::new(
        windows_facts(|f| f.enable_lua = Some(0)),
        HelperPresence::Absent,
    );
    let (mut host, client, guard) = unattended_pair_edited(tmp.path(), PW, Arc::new(facts), |g| {
        g.elevation = Elevation::Admin;
        g.unmarked = true;
    });
    host.cfg.levels = always_administrator();
    host.cfg.orphan_timeout = None;
    host.cfg.idle_timeout = Duration::from_secs(30);
    let device = client.identity.id();
    let owner = owner_guard(&guard, &host);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let ClientOutcome::Session(mut session) = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent(PW, messages::mode::VIEW_ONLY, false),
    )
    .await
    .unwrap() else {
        panic!("no session");
    };
    assert_eq!(session.accept().elevation(), Elevation::None);
    session.ping().await.unwrap();
    owner
        .set_options(
            Actor::Ui,
            &device,
            &GrantOptions {
                elevation: Some(Elevation::None),
                ..GrantOptions::default()
            },
        )
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    session.ping().await.unwrap();
    assert!(!task.is_finished(), "below the level, the session goes on");
    owner.revoke(Actor::Ui, &device).unwrap();
    assert_eq!(
        session.next_event(Duration::from_secs(1)).await.unwrap(),
        Some(SessionEvent::Bye {
            reason: bye::REVOKED,
            detail: None
        })
    );
    match task.await.unwrap().unwrap() {
        HostOutcome::Session { end, .. } => assert_eq!(end, SessionEnd::Killed(bye::REVOKED)),
        other => panic!("{other:?}"),
    }
}

/// §B.8.6.3, TM-20: Block ⇒ `SESSION_REJECT{BLOCKED_BY_LOCAL_USER}` before any accept, so
/// no session starts and nothing is captured (capture begins at the sink's start), and
/// the grant is `Suspended{LocalBlock}` until a local Resume: the next request is refused
/// before any password exchange.
#[tokio::test]
async fn block_means_no_capture() {
    use tornect_core::unattended::grant::{GrantState, SuspendReason};
    const PW: &str = "quiet verdant otter lantern zephyr";
    /// The person at the host presses Block.
    struct Blocks;
    impl crate::consent::BlockWindow for Blocks {
        fn run<'a>(
            &'a self,
            _: u8,
            _: &'a crate::consent::GrantId,
            _: &'a str,
        ) -> BoxFuture<'a, BlockOutcome> {
            Box::pin(async { BlockOutcome::Blocked })
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, client, guard) = unattended_pair_edited(
        tmp.path(),
        PW,
        Arc::new(tornect_core::levels::FixedFacts::linux()),
        |_| {},
    );
    host.deps.block_window = Arc::new(Blocks);
    let sink = Arc::new(CountingSink::default());
    host.deps.activity = sink.live.clone();
    host.deps.sessions = sink.clone();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await
    .expect_err("blocked");
    assert!(
        matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::BLOCKED_BY_LOCAL_USER),
        "{err}"
    );
    match task.await.unwrap().unwrap() {
        HostOutcome::SessionRejected { reason, .. } => {
            assert_eq!(reason, reject::BLOCKED_BY_LOCAL_USER);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(sink.starts.load(Ordering::SeqCst), 0, "nothing started");
    assert!(!SessionActivity::session_live(&*sink.live));
    let device = client.identity.id();
    let state = guard.store().grant(&device).unwrap().state;
    assert!(
        matches!(
            state,
            GrantState::Suspended {
                reason: SuspendReason::LocalBlock,
                ..
            }
        ),
        "{state:?}"
    );
    // Until a local Resume: refused before any password exchange.
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await
    .expect_err("suspended");
    assert!(
        matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::SUSPENDED),
        "{err}"
    );
    let _ = task.await;
    assert_eq!(sink.starts.load(Ordering::SeqCst), 0);
}

/// §B.8.6.3: a block window that could not be shown is no veto that passed: the
/// request is refused `HOST_NOT_READY` without a cause before any accept, so nothing
/// starts; the grant stays `Active` (nothing is suspended, unlike a Block), and one
/// `HostNotReady` line names the device.
#[tokio::test]
async fn a_block_window_not_shown_is_refused_and_the_grant_stays() {
    use tornect_core::unattended::grant::GrantState;
    const PW: &str = "quiet verdant otter lantern zephyr";
    /// No block window drew a frame anywhere.
    struct ShownNowhere;
    impl crate::consent::BlockWindow for ShownNowhere {
        fn run<'a>(
            &'a self,
            _: u8,
            _: &'a crate::consent::GrantId,
            _: &'a str,
        ) -> BoxFuture<'a, BlockOutcome> {
            Box::pin(async { BlockOutcome::NotShown })
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, client, guard) = unattended_pair_edited(
        tmp.path(),
        PW,
        Arc::new(tornect_core::levels::FixedFacts::linux()),
        |_| {},
    );
    host.deps.block_window = Arc::new(ShownNowhere);
    let sink = Arc::new(CountingSink::default());
    host.deps.activity = sink.live.clone();
    host.deps.sessions = sink.clone();
    let device = client.identity.id();
    let logged_before = guard.store().log().read_all().unwrap().len();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await
    .expect_err("not shown");
    assert!(
        matches!(
            &err,
            HandshakeError::SessionRejected { reject }
                if reject.reason == reject::HOST_NOT_READY && reject.cause.is_none()
        ),
        "{err}"
    );
    match task.await.unwrap().unwrap() {
        HostOutcome::SessionRejected { reason, .. } => {
            assert_eq!(reason, reject::HOST_NOT_READY);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(sink.starts.load(Ordering::SeqCst), 0, "nothing started");
    assert_eq!(
        guard.store().grant(&device).unwrap().state,
        GrantState::Active
    );
    let lines = guard.store().log().read_all().unwrap();
    let new = &lines[logged_before..];
    let not_ready: Vec<_> = new
        .iter()
        .filter(|r| r.event == LogEvent::HostNotReady)
        .collect();
    assert_eq!(not_ready.len(), 1, "{new:?}");
    assert_eq!(not_ready[0].peer_device, Some(device));
    assert!(not_ready[0].unattended);
    assert!(
        !new.iter().any(|r| matches!(
            r.event,
            LogEvent::UnattendedSuspended | LogEvent::UnattendedBlockedByLocalUser
        )),
        "{new:?}"
    );
}

/// §B.8.6.3, r7 (TM-29): "Ask before starting" is given the grant's level, so an admin
/// grant's popup names administrator access and a grant at none's does not; denied, the
/// request is refused `DENIED` and nothing starts.
#[tokio::test]
async fn ask_before_starting_names_the_administrator_level() {
    use tornect_core::levels::Elevation;
    const PW: &str = "quiet verdant otter lantern zephyr";
    /// Records what each popup was asked with, and denies.
    #[derive(Default)]
    struct Asked(Mutex<Vec<(String, Elevation, Duration)>>);
    impl crate::consent::LocalAllow for Asked {
        fn ask_at<'a>(
            &'a self,
            _: &'a crate::consent::GrantId,
            label: &'a str,
            level: Elevation,
            timeout: Duration,
        ) -> BoxFuture<'a, bool> {
            self.0
                .lock()
                .unwrap()
                .push((label.to_owned(), level, timeout));
            Box::pin(async { false })
        }
    }
    for (at_the_level, level) in [(true, Elevation::Admin), (false, Elevation::None)] {
        let tmp = tempfile::tempdir().unwrap();
        let (mut host, client, _guard) = unattended_pair_edited(
            tmp.path(),
            PW,
            Arc::new(tornect_core::levels::FixedFacts::linux()),
            |g| {
                g.ask_before_start = true;
                if at_the_level {
                    g.elevation = Elevation::Admin;
                }
            },
        );
        let asked = Arc::new(Asked::default());
        host.deps.local_allow = asked.clone();
        let sink = Arc::new(CountingSink::default());
        host.deps.activity = sink.live.clone();
        host.deps.sessions = sink.clone();
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let err = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            unattended_intent(PW, messages::mode::CONTROL, at_the_level),
        )
        .await
        .expect_err("denied");
        assert!(
            matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::DENIED),
            "{err}"
        );
        let _ = task.await;
        assert_eq!(
            *asked.0.lock().unwrap(),
            vec![("Laptop of Ana".to_owned(), level, Duration::from_secs(60))],
            "at the level: {at_the_level}"
        );
        assert_eq!(sink.starts.load(Ordering::SeqCst), 0);
    }
}

/// P5B-1 (§B.8.6.1): a device end carries its change's `BYE` reason, for every session and
/// for the level alike: `REVOKED` for a revoke, a disable or a lowering, `SUSPENDED` for a
/// suspend, `PANIC` for the panic key's; the plain end says `REVOKED`.
#[tokio::test(start_paused = true)]
async fn a_device_end_says_why() {
    use tornect_core::unattended::guard::{DeviceSessionEnd, EndReason, EndScope};
    let kill = KillSwitch::new();
    let p = DeviceId::from_bytes([1; 32]);
    for (reason, scope, said) in [
        (EndReason::Revoked, EndScope::Every, bye::REVOKED),
        (EndReason::Suspended, EndScope::Every, bye::SUSPENDED),
        (EndReason::Panic, EndScope::Every, bye::PANIC),
        (EndReason::Revoked, EndScope::AtTheLevel, bye::REVOKED),
        (EndReason::Suspended, EndScope::AtTheLevel, bye::SUSPENDED),
    ] {
        let mut guard = kill.arm();
        guard.watch_device(p);
        guard.at_the_level(true);
        kill.end_device_because(&p, scope, reason);
        let ended = tokio::time::timeout(Duration::from_millis(100), guard.killed()).await;
        assert_eq!(ended.ok(), Some(said), "{reason:?} {scope:?}");
    }
    let mut guard = kill.arm();
    guard.watch_device(p);
    DeviceSessionEnd::end_device(&kill, &p, EndScope::Every);
    let ended = tokio::time::timeout(Duration::from_millis(100), guard.killed()).await;
    assert_eq!(ended.ok(), Some(bye::REVOKED), "the plain end");
}

/// A relay that hands the client the host's frames up to and including the first of
/// `kind`, then reads nothing more from the host: from there on the client's stream takes
/// nothing, and a host frame larger than the host's pipe stays unwritten.
fn stalling_relay(
    client: DuplexStream,
    host: DuplexStream,
    kind: Kind,
) -> tokio::task::JoinHandle<()> {
    use crate::framing::{MAX_FRAME_LEN, read_frame_max};
    tokio::spawn(async move {
        let (mut client_rx, mut client_tx) = tokio::io::split(client);
        let (mut host_rx, mut host_tx) = tokio::io::split(host);
        let up = async {
            while let Ok(Some(frame)) = read_frame_max(&mut client_rx, MAX_FRAME_LEN).await {
                if write_frame(&mut host_tx, &frame).await.is_err() {
                    break;
                }
            }
        };
        let down = async {
            while let Ok(Some(frame)) = read_frame_max(&mut host_rx, MAX_FRAME_LEN).await {
                let last = Envelope::decode(&frame).is_ok_and(|env| env.kind == kind);
                if write_frame(&mut client_tx, &frame).await.is_err() || last {
                    break;
                }
            }
            std::future::pending::<()>().await;
        };
        tokio::join!(up, down);
    })
}

/// S5B-3, P5B-1 (D6; §B.8.6.1): R, a *My machines* control grant, revokes or suspends P
/// while P's session is live and R's stream takes nothing after the host's PAKE reply, so
/// the host's `ADMIN_RESULT` to R cannot be written. P's session still ends within 1 s,
/// with `BYE{REVOKED}` or `BYE{SUSPENDED}`: the end comes from the guard's committed
/// write, not after the answer. On a paused clock.
#[tokio::test(start_paused = true)]
async fn a_remote_revoke_or_suspend_ends_the_target_with_the_requester_stalled() {
    use tornect_core::levels::FixedFacts;
    use tornect_core::session_log::Actor;
    use tornect_core::unattended::grant::Preset;
    use tornect_core::unattended::ipc::GrantOptions;
    use tornect_core::unattended::limiter::{AttemptLimiter, HostTransport};
    use tornect_core::unattended::schedule::FixedOffset;

    use crate::unattended::{GuardAdmin, UnattendedAuth};
    const PW: &str = "quiet verdant otter lantern zephyr";
    for (case, op, said) in [
        ("revoke", messages::admin_op::REVOKE, bye::REVOKED),
        ("suspend", messages::admin_op::SUSPEND, bye::SUSPENDED),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (mut host, target, guard) =
            unattended_pair_edited(tmp.path(), PW, Arc::new(FixedFacts::linux()), |_| {});
        host.cfg.orphan_timeout = None;
        host.cfg.idle_timeout = Duration::from_secs(30);
        // R: a My machines control grant on the same host, in scope to revoke or suspend P
        let requester = client_side(
            &tmp.path().join("requester"),
            host.identity.id(),
            [0x55; 32],
        );
        let r = requester.identity.id();
        let host_onion_pk = *host.identity.id().public_key_bytes();
        host.trusted.pin(r, "Requester").unwrap();
        requester
            .known
            .pin(host.identity.id(), "Desk of Bob", host_device_pk())
            .unwrap();
        guard
            .create_grant(
                Actor::Cli,
                &r,
                Preset::MyMachines,
                &GrantOptions {
                    waive_attended_precondition: true,
                    ..GrantOptions::default()
                },
                &[0u8; 192],
                false,
            )
            .unwrap();
        let setup =
            crate::auth::parse_server_setup(&guard.store().server_setup().unwrap()).unwrap();
        let record = crate::auth::register_locally(
            &setup,
            PW,
            r.public_key_bytes(),
            crate::auth::identifiers(r.public_key_bytes(), &host_onion_pk),
        )
        .unwrap();
        guard
            .set_password(Actor::Cli, &r, &record, &GrantOptions::default(), false)
            .unwrap();
        // the host's admin authority: its guard, wired to its kill switch as the host
        // wires it
        let owner = owner_guard(&guard, &host);
        host.deps.unattended = Arc::new(
            UnattendedAuth::new(
                AttemptLimiter::new(guard.store().clone()),
                Arc::new(FixedOffset::utc()),
                HostTransport::default(),
                Arc::new(FixedFacts::linux()),
            )
            .with_admin_authority(Arc::new(GuardAdmin::new(owner))),
        );
        // P's session, live
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let ClientOutcome::Session(mut session) = connect(
            b,
            &target.cfg,
            &target.identity,
            &target.deps,
            unattended_intent(PW, messages::mode::CONTROL, false),
        )
        .await
        .unwrap_or_else(|e| panic!("{case}: {e}")) else {
            panic!("{case}: no session");
        };
        session.ping().await.unwrap();
        // R's command, its stream stalled after the host's PAKE reply
        let (r_end, relay_client) = pipe();
        let (relay_host, host_end) = duplex(32);
        let answering = spawn_host(host_end, &host);
        let _relay = stalling_relay(relay_client, relay_host, Kind::AuthChallenge);
        let intent = client::AdminIntent {
            password: Zeroizing::new(PW.to_owned()),
            op,
            device_pk: Some(*target.identity.id().public_key_bytes()),
        };
        let asking = tokio::spawn(async move {
            client::admin(
                r_end,
                &requester.cfg,
                &requester.identity,
                &requester.deps,
                &intent,
            )
            .await
        });
        assert_eq!(
            session.next_event(Duration::from_secs(1)).await.unwrap(),
            Some(SessionEvent::Bye {
                reason: said,
                detail: None
            }),
            "{case}"
        );
        assert!(
            !answering.is_finished(),
            "{case}: the answer to R is not written"
        );
        match task.await.unwrap().unwrap() {
            HostOutcome::Session { end, .. } => {
                assert_eq!(end, SessionEnd::Killed(said), "{case}");
            }
            other => panic!("{case}: {other:?}"),
        }
        asking.abort();
        answering.abort();
    }
}

/// The real hook, then `then` awaited once its read after the reservation has returned: a
/// command that commits while the session is reserved, before its accept goes out.
struct AwaitAfterTheRead {
    inner: Arc<dyn UnattendedHook>,
    then: Mutex<Option<BoxFuture<'static, ()>>>,
}

impl UnattendedHook for AwaitAfterTheRead {
    fn handle<'a>(
        &'a self,
        ctx: UnattendedContext<'a>,
    ) -> BoxFuture<'a, Result<UnattendedVerdict, HandshakeError>> {
        self.inner.handle(ctx)
    }

    fn reserved<'a>(
        &'a self,
        device: &'a DeviceId,
        proof: ConsentProof,
    ) -> BoxFuture<'a, Result<ConsentProof, messages::SessionReject>> {
        Box::pin(async move {
            let read = self.inner.reserved(device, proof).await;
            let then = self.then.lock().unwrap().take();
            if let Some(then) = then {
                then.await;
            }
            read
        })
    }
}

/// M1-67 D6, A25 (p), §B.8.4.1 (the remote end): R, a *My machines* control grant, sends
/// `REVOKE(P)` or `SUSPEND(P)` over the wire, its stream answered in full, while a third
/// device is in a session. (a) P's session reserved, the command committed between the
/// read after the reservation and the accept: the guard's end reaches it. (b) P's session
/// live, the admin authority a guard with no end of its own: the state machine's end
/// after the answer reaches it. Either way P's session ends within 1 s with
/// `BYE{REVOKED}` or `BYE{SUSPENDED}`, and the third device's session goes on. On a
/// paused clock.
#[tokio::test(start_paused = true)]
async fn a_remote_revoke_or_suspend_ends_a_reserved_or_live_target_and_spares_a_third_device() {
    use tornect_core::levels::FixedFacts;
    use tornect_core::session_log::Actor;
    use tornect_core::unattended::grant::Preset;
    use tornect_core::unattended::ipc::GrantOptions;
    use tornect_core::unattended::limiter::{AttemptLimiter, HostTransport};
    use tornect_core::unattended::schedule::FixedOffset;

    use crate::unattended::{GuardAdmin, UnattendedAuth};
    const PW: &str = "quiet verdant otter lantern zephyr";
    for (op, said) in [
        (messages::admin_op::REVOKE, bye::REVOKED),
        (messages::admin_op::SUSPEND, bye::SUSPENDED),
    ] {
        for reserved in [true, false] {
            let case = format!("op {op}, reserved: {reserved}");
            let tmp = tempfile::tempdir().unwrap();
            let (mut host, target, guard) =
                unattended_pair_edited(tmp.path(), PW, Arc::new(FixedFacts::linux()), |_| {});
            host.cfg.orphan_timeout = None;
            host.cfg.idle_timeout = Duration::from_secs(30);
            // R: a My machines control grant on the same host, in scope for P
            let requester = client_side(
                &tmp.path().join("requester"),
                host.identity.id(),
                [0x55; 32],
            );
            let r = requester.identity.id();
            let host_onion_pk = *host.identity.id().public_key_bytes();
            host.trusted.pin(r, "Requester").unwrap();
            requester
                .known
                .pin(host.identity.id(), "Desk of Bob", host_device_pk())
                .unwrap();
            guard
                .create_grant(
                    Actor::Cli,
                    &r,
                    Preset::MyMachines,
                    &GrantOptions {
                        waive_attended_precondition: true,
                        ..GrantOptions::default()
                    },
                    &[0u8; 192],
                    false,
                )
                .unwrap();
            let setup =
                crate::auth::parse_server_setup(&guard.store().server_setup().unwrap()).unwrap();
            let record = crate::auth::register_locally(
                &setup,
                PW,
                r.public_key_bytes(),
                crate::auth::identifiers(r.public_key_bytes(), &host_onion_pk),
            )
            .unwrap();
            guard
                .set_password(Actor::Cli, &r, &record, &GrantOptions::default(), false)
                .unwrap();
            // (a) the owner's guard, wired to the kill switch as the host wires it; (b) a
            // guard that ends nothing itself
            let authority = if reserved {
                owner_guard(&guard, &host)
            } else {
                Arc::clone(&guard)
            };
            let inner: Arc<dyn UnattendedHook> = Arc::new(
                UnattendedAuth::new(
                    AttemptLimiter::new(guard.store().clone()),
                    Arc::new(FixedOffset::utc()),
                    HostTransport::default(),
                    Arc::new(FixedFacts::linux()),
                )
                .with_admin_authority(Arc::new(GuardAdmin::new(authority))),
            );
            let hook = Arc::new(AwaitAfterTheRead {
                inner,
                then: Mutex::new(None),
            });
            host.deps.unattended = hook.clone();
            // R's command over the wire, its stream answered in full
            let command = {
                let (cfg, deps) = (host.cfg.clone(), host.deps.clone());
                let intent = client::AdminIntent {
                    password: Zeroizing::new(PW.to_owned()),
                    op,
                    device_pk: Some(*target.identity.id().public_key_bytes()),
                };
                let case = case.clone();
                async move {
                    let (r_end, host_end) = pipe();
                    let serving =
                        tokio::spawn(async move { serve_host(host_end, &cfg, &deps).await });
                    let answer = client::admin(
                        r_end,
                        &requester.cfg,
                        &requester.identity,
                        &requester.deps,
                        &intent,
                    )
                    .await
                    .unwrap_or_else(|e| panic!("{case}: {e}"));
                    assert!(answer.ok, "{case}");
                    let _ = serving.await;
                }
            };
            // a third device, in an attended session
            let other = client_side(&tmp.path().join("other"), host.identity.id(), [0x33; 32]);
            host.trusted.pin(other.identity.id(), "Other").unwrap();
            other
                .known
                .pin(host.identity.id(), "Desk of Bob", host_device_pk())
                .unwrap();
            host.consent
                .push_session(SessionScript::Decide(SessionDecision::AllowOnceViewOnly));
            let (a, b) = pipe();
            let other_task = spawn_host(a, &host);
            let ClientOutcome::Session(mut other_session) =
                connect(b, &other.cfg, &other.identity, &other.deps, Intent::Session)
                    .await
                    .unwrap()
            else {
                panic!("{case}: no attended session");
            };
            // P's session: the command after its read (a), or once it is live (b)
            let mut command = Some(command);
            if reserved {
                let after_the_read: BoxFuture<'static, ()> = Box::pin(command.take().unwrap());
                *hook.then.lock().unwrap() = Some(after_the_read);
            }
            let (a, b) = pipe();
            let task = spawn_host(a, &host);
            let ClientOutcome::Session(mut session) = connect(
                b,
                &target.cfg,
                &target.identity,
                &target.deps,
                unattended_intent(PW, messages::mode::CONTROL, false),
            )
            .await
            .unwrap_or_else(|e| panic!("{case}: {e}")) else {
                panic!("{case}: no session");
            };
            if let Some(command) = command.take() {
                session.ping().await.unwrap();
                command.await;
            }
            assert_eq!(
                session.next_event(Duration::from_secs(1)).await.unwrap(),
                Some(SessionEvent::Bye {
                    reason: said,
                    detail: None
                }),
                "{case}"
            );
            match task.await.unwrap().unwrap() {
                HostOutcome::Session { end, .. } => {
                    assert_eq!(end, SessionEnd::Killed(said), "{case}");
                }
                other => panic!("{case}: {other:?}"),
            }
            // the third device's session goes on
            other_session.ping().await.unwrap();
            assert!(!other_task.is_finished(), "{case}");
            drop(other_session);
            let _ = other_task.await;
        }
    }
}

/// The grant of `device` and the `PanicDisconnect` lines of the store's log (§B.8.7.4).
fn panic_trace(
    guard: &tornect_core::unattended::guard::MutationGuard,
    device: &DeviceId,
) -> (tornect_core::unattended::grant::GrantState, usize) {
    let state = guard.store().grant(device).unwrap().state;
    let lines = guard
        .store()
        .log()
        .read_all()
        .unwrap()
        .iter()
        .filter(|r| r.event == LogEvent::PanicDisconnect && r.peer_device == Some(*device))
        .count();
    (state, lines)
}

fn suspended_by_panic(state: &tornect_core::unattended::grant::GrantState) -> bool {
    use tornect_core::unattended::grant::{GrantState, SuspendReason};
    matches!(
        state,
        GrantState::Suspended {
            reason: SuspendReason::Panic,
            ..
        }
    )
}

/// §B.8.7.4, Part C row 9a: the host-wide kill of the panic key ends a live unattended
/// session with `BYE{PANIC}` first, and then that session's grant is suspended
/// (`Suspended{Panic}`, one `PanicDisconnect` line): the device is refused `SUSPENDED`
/// before any password exchange until a local Resume.
#[tokio::test]
async fn a_panic_suspends_the_grant_of_a_live_unattended_session() {
    use tornect_core::levels::FixedFacts;
    const PW: &str = "quiet verdant otter lantern zephyr";
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, client, guard) =
        unattended_pair_edited(tmp.path(), PW, Arc::new(FixedFacts::linux()), |_| {});
    host.cfg.orphan_timeout = None;
    host.cfg.idle_timeout = Duration::from_secs(30);
    let device = client.identity.id();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let ClientOutcome::Session(mut session) = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await
    .unwrap() else {
        panic!("no session");
    };
    session.ping().await.unwrap();
    assert_eq!(
        panic_trace(&guard, &device),
        (tornect_core::unattended::grant::GrantState::Active, 0)
    );
    host.deps.kill.kill(bye::PANIC);
    assert_eq!(
        session.next_event(Duration::from_secs(1)).await.unwrap(),
        Some(SessionEvent::Bye {
            reason: bye::PANIC,
            detail: None
        })
    );
    match task.await.unwrap().unwrap() {
        HostOutcome::Session { end, .. } => assert_eq!(end, SessionEnd::Killed(bye::PANIC)),
        other => panic!("{other:?}"),
    }
    let (state, lines) = panic_trace(&guard, &device);
    assert!(suspended_by_panic(&state), "{state:?}");
    assert_eq!(lines, 1);
    // Until a local Resume: refused before any password exchange.
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await
    .expect_err("suspended");
    assert!(
        matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::SUSPENDED),
        "{err}"
    );
    let _ = task.await;
}

/// The person at the host presses the panic key while the block window is up, then
/// the window ends without Block.
struct PanicDuringTheWindow(KillSwitch);

impl crate::consent::BlockWindow for PanicDuringTheWindow {
    fn run<'a>(
        &'a self,
        _: u8,
        _: &'a tornect_core::unattended::grant::GrantId,
        _: &'a str,
    ) -> BoxFuture<'a, BlockOutcome> {
        Box::pin(async move {
            self.0.kill(bye::PANIC);
            BlockOutcome::Passed(WindowPassed::Elapsed)
        })
    }
}

/// §B.8.7.4, Part C row 9a: a panic while an unattended request past its PAKE is still
/// being accepted (its block window up) refuses it as the Block it stands for, before
/// any accept, and then suspends its grant (`Suspended{Panic}`, not `LocalBlock`).
#[tokio::test]
async fn a_panic_suspends_a_reserved_unattended_session() {
    use tornect_core::levels::FixedFacts;
    const PW: &str = "quiet verdant otter lantern zephyr";
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, client, guard) =
        unattended_pair_edited(tmp.path(), PW, Arc::new(FixedFacts::linux()), |_| {});
    host.deps.block_window = Arc::new(PanicDuringTheWindow(host.deps.kill.clone()));
    let sink = Arc::new(CountingSink::default());
    host.deps.activity = sink.live.clone();
    host.deps.sessions = sink.clone();
    let device = client.identity.id();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await
    .expect_err("refused");
    assert!(
        matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::BLOCKED_BY_LOCAL_USER),
        "{err}"
    );
    match task.await.unwrap().unwrap() {
        HostOutcome::SessionRejected { reason, .. } => {
            assert_eq!(reason, reject::BLOCKED_BY_LOCAL_USER);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(sink.starts.load(Ordering::SeqCst), 0, "nothing started");
    let (state, lines) = panic_trace(&guard, &device);
    assert!(suspended_by_panic(&state), "{state:?}");
    assert_eq!(lines, 1);
}

/// §B.8.7.4: the panic key ends an attended session too, but suspends nothing: the
/// device's grant stays as it was and no `PanicDisconnect` line is written.
#[tokio::test]
async fn a_panic_suspends_nothing_for_an_attended_session() {
    use tornect_core::levels::FixedFacts;
    const PW: &str = "quiet verdant otter lantern zephyr";
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, client, guard) =
        unattended_pair_edited(tmp.path(), PW, Arc::new(FixedFacts::linux()), |_| {});
    host.cfg.orphan_timeout = None;
    host.cfg.idle_timeout = Duration::from_secs(30);
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    let device = client.identity.id();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let ClientOutcome::Session(mut session) = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap() else {
        panic!("no attended session");
    };
    session.ping().await.unwrap();
    host.deps.kill.kill(bye::PANIC);
    assert_eq!(
        session.next_event(Duration::from_secs(1)).await.unwrap(),
        Some(SessionEvent::Bye {
            reason: bye::PANIC,
            detail: None
        })
    );
    match task.await.unwrap().unwrap() {
        HostOutcome::Session {
            end, unattended, ..
        } => {
            assert_eq!(end, SessionEnd::Killed(bye::PANIC));
            assert!(!unattended);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        panic_trace(&guard, &device),
        (tornect_core::unattended::grant::GrantState::Active, 0)
    );
}

/// §B.8.7.4: a handshake that never passed its PAKE suspends nothing, a panic during
/// it notwithstanding: a wrong password ends it as such, the grant stays `Active` and no
/// `PanicDisconnect` line is written.
#[tokio::test]
async fn a_panic_before_the_pake_suspends_nothing() {
    use tornect_core::levels::FixedFacts;
    const PW: &str = "quiet verdant otter lantern zephyr";
    let tmp = tempfile::tempdir().unwrap();
    let (host, client, guard) =
        unattended_pair_edited(tmp.path(), PW, Arc::new(FixedFacts::linux()), |_| {});
    let device = client.identity.id();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    // The host armed this stream (it waits for HELLO), then the panic key.
    tokio::task::yield_now().await;
    host.deps.kill.kill(bye::PANIC);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent("not the password at all", messages::mode::CONTROL, false),
    )
    .await
    .expect_err("a wrong password");
    assert!(matches!(err, HandshakeError::PasswordRefused), "{err}");
    assert!(task.await.unwrap().is_err(), "the host saw the abort");
    assert_eq!(
        panic_trace(&guard, &device),
        (tornect_core::unattended::grant::GrantState::Active, 0)
    );
}

/// §B.8.7.4, Part C row 9a: a kill with another reason right after the panic key (Stop
/// sharing, the window closed, Ctrl+C, `unattended off`) does not take the suspend back.
/// The goodbye carries the later reason, and the grant of the live unattended session
/// the panic ended is suspended all the same (`Suspended{Panic}`, one `PanicDisconnect`
/// line).
#[tokio::test]
async fn a_panic_then_another_kill_still_suspends_a_live_unattended_session() {
    use tornect_core::levels::FixedFacts;
    const PW: &str = "quiet verdant otter lantern zephyr";
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, client, guard) =
        unattended_pair_edited(tmp.path(), PW, Arc::new(FixedFacts::linux()), |_| {});
    host.cfg.orphan_timeout = None;
    host.cfg.idle_timeout = Duration::from_secs(30);
    let device = client.identity.id();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let ClientOutcome::Session(mut session) = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await
    .unwrap() else {
        panic!("no session");
    };
    session.ping().await.unwrap();
    // At once: the session sees only the later reason.
    host.deps.kill.kill(bye::PANIC);
    host.deps.kill.kill(bye::USER);
    assert_eq!(
        session.next_event(Duration::from_secs(1)).await.unwrap(),
        Some(SessionEvent::Bye {
            reason: bye::USER,
            detail: None
        })
    );
    match task.await.unwrap().unwrap() {
        HostOutcome::Session { end, .. } => assert_eq!(end, SessionEnd::Killed(bye::USER)),
        other => panic!("{other:?}"),
    }
    let (state, lines) = panic_trace(&guard, &device);
    assert!(suspended_by_panic(&state), "{state:?}");
    assert_eq!(lines, 1);
}

/// §B.8.7.4: a guard sees every panic fired after it was armed, whatever kill fires after
/// the panic; never one fired before it was armed, and never the end of one device with the
/// panic's reason (the guard's own suspend ends that device so).
#[test]
fn a_guard_sees_a_panic_since_it_was_armed_whatever_fires_after() {
    use tornect_core::unattended::guard::EndScope;
    let kill = KillSwitch::new();
    let armed = kill.arm();
    assert!(!armed.panicked_since_arm());
    kill.kill(bye::PANIC);
    let later = kill.arm();
    kill.kill(bye::USER);
    assert!(
        armed.panicked_since_arm(),
        "a later kill does not hide the panic"
    );
    assert!(!later.panicked_since_arm(), "a panic before it was armed");
    let device = DeviceId::from_bytes([1; 32]);
    let mut watching = kill.arm();
    watching.watch_device(device);
    kill.end_device_with(&device, EndScope::Every, bye::PANIC);
    assert!(
        !watching.panicked_since_arm(),
        "the end of one device is no panic"
    );
}

/// The person at the host presses the panic key while the block window is up and at once
/// Stop sharing (or closes the window), then the window ends without Block.
struct PanicThenStopDuringTheWindow(KillSwitch);

impl crate::consent::BlockWindow for PanicThenStopDuringTheWindow {
    fn run<'a>(
        &'a self,
        _: u8,
        _: &'a tornect_core::unattended::grant::GrantId,
        _: &'a str,
    ) -> BoxFuture<'a, BlockOutcome> {
        Box::pin(async move {
            self.0.kill(bye::PANIC);
            self.0.kill(bye::USER);
            BlockOutcome::Passed(WindowPassed::Elapsed)
        })
    }
}

/// §B.8.7.4, Part C row 9a: a kill with another reason right after the panic key does not
/// take the suspend back on the refusal path either: an unattended request past its PAKE
/// is refused as the Block the panic stands for, nothing starts, and its grant is
/// suspended (`Suspended{Panic}`, one `PanicDisconnect` line).
#[tokio::test]
async fn a_panic_then_another_kill_still_suspends_a_refused_unattended_request() {
    use tornect_core::levels::FixedFacts;
    const PW: &str = "quiet verdant otter lantern zephyr";
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, client, guard) =
        unattended_pair_edited(tmp.path(), PW, Arc::new(FixedFacts::linux()), |_| {});
    host.deps.block_window = Arc::new(PanicThenStopDuringTheWindow(host.deps.kill.clone()));
    let sink = Arc::new(CountingSink::default());
    host.deps.activity = sink.live.clone();
    host.deps.sessions = sink.clone();
    let device = client.identity.id();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await
    .expect_err("refused");
    assert!(
        matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::BLOCKED_BY_LOCAL_USER),
        "{err}"
    );
    match task.await.unwrap().unwrap() {
        HostOutcome::SessionRejected { reason, .. } => {
            assert_eq!(reason, reject::BLOCKED_BY_LOCAL_USER);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(sink.starts.load(Ordering::SeqCst), 0, "nothing started");
    let (state, lines) = panic_trace(&guard, &device);
    assert!(suspended_by_panic(&state), "{state:?}");
    assert_eq!(lines, 1);
}

/// The host's own unattended hook, with the panic key pressed while its read after the
/// reservation runs.
struct PanicDuringTheRead {
    inner: Arc<dyn UnattendedHook>,
    kill: KillSwitch,
}

impl UnattendedHook for PanicDuringTheRead {
    fn handle<'a>(
        &'a self,
        ctx: UnattendedContext<'a>,
    ) -> BoxFuture<'a, Result<UnattendedVerdict, HandshakeError>> {
        self.inner.handle(ctx)
    }

    fn reserved<'a>(
        &'a self,
        device: &'a DeviceId,
        proof: ConsentProof,
    ) -> BoxFuture<'a, Result<ConsentProof, messages::SessionReject>> {
        self.kill.kill(bye::PANIC);
        self.inner.reserved(device, proof)
    }

    fn panicked(&self, device: &DeviceId) {
        self.inner.panicked(device);
    }
}

/// §B.8.7.4, Part C row 9a: a panic while the read after the reservation runs refuses the
/// unattended request past its PAKE as the Block it stands for, nothing starts, and then
/// its grant is suspended (`Suspended{Panic}`, one `PanicDisconnect` line): the panic
/// check after that read suspends as the one before it does.
#[tokio::test]
async fn a_panic_during_the_read_after_the_reservation_suspends_the_grant() {
    use tornect_core::levels::FixedFacts;
    const PW: &str = "quiet verdant otter lantern zephyr";
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, client, guard) =
        unattended_pair_edited(tmp.path(), PW, Arc::new(FixedFacts::linux()), |_| {});
    host.deps.unattended = Arc::new(PanicDuringTheRead {
        inner: Arc::clone(&host.deps.unattended),
        kill: host.deps.kill.clone(),
    });
    let sink = Arc::new(CountingSink::default());
    host.deps.activity = sink.live.clone();
    host.deps.sessions = sink.clone();
    let device = client.identity.id();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await
    .expect_err("refused");
    assert!(
        matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::BLOCKED_BY_LOCAL_USER),
        "{err}"
    );
    match task.await.unwrap().unwrap() {
        HostOutcome::SessionRejected { reason, .. } => {
            assert_eq!(reason, reject::BLOCKED_BY_LOCAL_USER);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(sink.starts.load(Ordering::SeqCst), 0, "nothing started");
    let (state, lines) = panic_trace(&guard, &device);
    assert!(suspended_by_panic(&state), "{state:?}");
    assert_eq!(lines, 1);
}

/// §B.8.7.4, Part C row 9a: a panic pressed once the host had armed the stream and before
/// the PAKE, when the right password and the block window then pass, refuses that request
/// as the Block it stands for, and suspends its grant, since the request got past its
/// PAKE (`Suspended{Panic}`, one `PanicDisconnect` line).
#[tokio::test]
async fn a_panic_before_the_pake_then_the_right_password_suspends_the_grant() {
    use tornect_core::levels::FixedFacts;
    const PW: &str = "quiet verdant otter lantern zephyr";
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, client, guard) =
        unattended_pair_edited(tmp.path(), PW, Arc::new(FixedFacts::linux()), |_| {});
    let sink = Arc::new(CountingSink::default());
    host.deps.activity = sink.live.clone();
    host.deps.sessions = sink.clone();
    let device = client.identity.id();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    // The host armed this stream (it waits for HELLO), then the panic key.
    tokio::task::yield_now().await;
    host.deps.kill.kill(bye::PANIC);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await
    .expect_err("refused");
    assert!(
        matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::BLOCKED_BY_LOCAL_USER),
        "{err}"
    );
    match task.await.unwrap().unwrap() {
        HostOutcome::SessionRejected { reason, .. } => {
            assert_eq!(reason, reject::BLOCKED_BY_LOCAL_USER);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(sink.starts.load(Ordering::SeqCst), 0, "nothing started");
    let (state, lines) = panic_trace(&guard, &device);
    assert!(suspended_by_panic(&state), "{state:?}");
    assert_eq!(lines, 1);
}

/// §B.8.4.1: "End the session there" (`end_session`) ends the requester's own session:
/// P's live unattended session gets `BYE{ADMIN_END}` within 1 s, while another device's
/// session goes on.
#[tokio::test]
async fn end_session_ends_the_requesters_session_with_admin_end() {
    use tornect_core::levels::FixedFacts;
    const PW: &str = "quiet verdant otter lantern zephyr";
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, client, _guard) =
        unattended_pair_edited(tmp.path(), PW, Arc::new(FixedFacts::linux()), |_| {});
    host.cfg.orphan_timeout = None;
    host.cfg.idle_timeout = Duration::from_secs(30);
    // another device, in an attended session
    let other = client_side(&tmp.path().join("other"), host.identity.id(), [0x33; 32]);
    host.trusted.pin(other.identity.id(), "Other").unwrap();
    other
        .known
        .pin(host.identity.id(), "Desk of Bob", host_device_pk())
        .unwrap();
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    let (a, b) = pipe();
    let other_task = spawn_host(a, &host);
    let ClientOutcome::Session(mut other_session) =
        connect(b, &other.cfg, &other.identity, &other.deps, Intent::Session)
            .await
            .unwrap()
    else {
        panic!("no attended session");
    };
    // P's session
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let ClientOutcome::Session(mut session) = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await
    .unwrap() else {
        panic!("no session");
    };
    session.ping().await.unwrap();
    // P asks, from another stream, to end its session there.
    let answer = admin_answer(&host, &client, PW, messages::admin_op::END_SESSION).await;
    assert!(answer.ok, "{answer:?}");
    assert_eq!(
        session.next_event(Duration::from_secs(1)).await.unwrap(),
        Some(SessionEvent::Bye {
            reason: bye::ADMIN_END,
            detail: None
        })
    );
    match task.await.unwrap().unwrap() {
        HostOutcome::Session { end, .. } => assert_eq!(end, SessionEnd::Killed(bye::ADMIN_END)),
        other => panic!("{other:?}"),
    }
    assert_eq!(host.deps.kill.fired(), None, "no host-wide kill");
    // the other device's session goes on
    other_session.ping().await.unwrap();
    assert!(!other_task.is_finished());
    drop(other_session);
    let _ = other_task.await;
}

/// P5B-1 (§B.8.6.1): the panic key's suspend of P's grant ends P's live session with
/// `BYE{PANIC}`, also without the host-wide kill that comes first on the key's path.
#[tokio::test(start_paused = true)]
async fn the_panic_keys_suspend_ends_the_device_with_panic() {
    use tornect_core::levels::FixedFacts;
    const PW: &str = "quiet verdant otter lantern zephyr";
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, client, guard) =
        unattended_pair_edited(tmp.path(), PW, Arc::new(FixedFacts::linux()), |_| {});
    host.cfg.orphan_timeout = None;
    host.cfg.idle_timeout = Duration::from_secs(30);
    let device = client.identity.id();
    let owner = owner_guard(&guard, &host);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let ClientOutcome::Session(mut session) = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await
    .unwrap() else {
        panic!("no session");
    };
    session.ping().await.unwrap();
    owner.panic(&device).unwrap();
    assert_eq!(
        session.next_event(Duration::from_secs(1)).await.unwrap(),
        Some(SessionEvent::Bye {
            reason: bye::PANIC,
            detail: None
        })
    );
    match task.await.unwrap().unwrap() {
        HostOutcome::Session { end, .. } => assert_eq!(end, SessionEnd::Killed(bye::PANIC)),
        other => panic!("{other:?}"),
    }
    assert_eq!(host.deps.kill.fired(), None, "no host-wide kill");
}

/// A sink that answers `notice` from a script, one code a call, and keeps nothing else.
struct ScriptedNotices(Mutex<std::collections::VecDeque<u8>>);

impl SessionSink for ScriptedNotices {
    fn on_start(&self, _: &LiveSession<'_>) {}
    fn on_end(&self, _: &str, _: Option<&SessionEnd>) {}
    fn notice(&self, _: &str) -> Option<u8> {
        self.0.lock().unwrap().pop_front()
    }
}

/// Decision M1-70: the host's notice code goes out in its first `PONG`, 0 included, and
/// then only when it changes; every other `PONG` has the plain bytes of a host built
/// before the key.
#[tokio::test]
async fn the_host_sends_the_notice_first_and_then_only_when_it_changes() {
    use crate::messages::{HostPong, encode_body};
    for (script, want) in [
        ([0, 0, 4], [Some(0), None, Some(4)]),
        ([3, 3, 7], [Some(3), None, Some(7)]),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let mut host = host_side(tmp.path(), HOST_SEED);
        host.deps.sessions = Arc::new(ScriptedNotices(Mutex::new(script.into())));
        host.trusted
            .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
            .unwrap();
        host.consent
            .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
        raw.hello_ack().await;
        assert_eq!(raw.request_session().await.env.kind, Kind::SessionAccept);
        for (nonce, want) in (10u64..).zip(want) {
            raw.chan.send(&Ping { nonce }, None).await.unwrap();
            let pong = raw.recv().await.unwrap();
            assert_eq!(pong.env.kind, Kind::Pong);
            let expected = match want {
                Some(code) => encode_body(&HostPong {
                    nonce,
                    notice: Some(code),
                }),
                None => encode_body(&Pong { nonce }),
            };
            assert_eq!(pong.env.body, expected, "{script:?}, nonce {nonce}");
        }
        raw.chan.bye(bye::USER).await.unwrap();
        match task.await.unwrap().unwrap() {
            HostOutcome::Session { .. } => {}
            other => panic!("{other:?}"),
        }
    }
}

/// A host that answers the client's `PING`s with `answers`: each a `PONG` with the
/// `PING`'s nonce (or the wrong one) and the given notice; then `BYE`, or after a wrong
/// nonce the client's `ERROR`.
fn notice_host(
    stream: DuplexStream,
    answers: Vec<(bool, Option<u8>)>,
) -> tokio::task::JoinHandle<()> {
    let real = HostIdentity::from_seed(&HOST_SEED);
    let real_pk = HostSigner::public_key(&real);
    tokio::spawn(async move {
        let mut h = RawHost::new(stream, &real_pk);
        h.take_hello().await;
        h.ack(&real).await;
        h.take(Kind::SessionRequest).await;
        h.chan.send(&genuine_accept(), Some(&real)).await.unwrap();
        for (right, notice) in answers {
            let ping = h
                .chan
                .recv(Duration::from_secs(5), "ping")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(ping.env.kind, Kind::Ping);
            let nonce = decode_body::<Ping>(&ping.env.body).unwrap().nonce;
            let answer = messages::HostPong {
                nonce: if right { nonce } else { nonce ^ 1 },
                notice,
            };
            h.chan.send(&answer, None).await.unwrap();
            if !right {
                let reply = h
                    .chan
                    .recv(Duration::from_secs(5), "error")
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(reply.env.kind, Kind::Error);
                return;
            }
        }
        h.chan.bye(bye::USER).await.unwrap();
    })
}

/// The client of [`notice_host`]: a session with it.
async fn notice_client(
    tmp: &std::path::Path,
    answers: Vec<(bool, Option<u8>)>,
) -> (
    Box<client::ClientSession<DuplexStream>>,
    tokio::task::JoinHandle<()>,
) {
    let host_id = HostIdentity::from_seed(&HOST_SEED).id();
    let client = client_side(tmp, host_id, CLIENT_SEED);
    client
        .known
        .pin(host_id, "Desk of Bob", host_device_pk())
        .unwrap();
    let (a, b) = pipe();
    let host = notice_host(a, answers);
    let outcome = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        Intent::Session,
    )
    .await
    .unwrap();
    let ClientOutcome::Session(session) = outcome else {
        panic!("expected a session");
    };
    (session, host)
}

/// Decision M1-70: the client publishes the code of each `PONG` that answers its own
/// `PING` and carries one; a `PONG` without the key keeps the last code.
#[tokio::test]
async fn the_client_publishes_the_last_notice_of_a_matching_pong() {
    let tmp = tempfile::tempdir().unwrap();
    let answers = vec![
        (true, Some(5)),
        (true, None),
        (true, Some(1)),
        (true, Some(0)),
    ];
    let (mut session, host) = notice_client(tmp.path(), answers).await;
    let notices = session.notices();
    assert_eq!(*notices.borrow(), None, "nothing before the first PONG");
    for want in [Some(5), Some(5), Some(1), Some(0)] {
        session.ping().await.unwrap();
        assert_eq!(*notices.borrow(), want);
    }
    assert_eq!(
        session.next_event(Duration::from_secs(5)).await.unwrap(),
        Some(SessionEvent::Bye {
            reason: bye::USER,
            detail: None
        })
    );
    host.await.unwrap();
}

/// A `PONG` whose nonce is not its `PING`'s is refused before its notice is read:
/// nothing is published.
#[tokio::test]
async fn a_pong_with_a_wrong_nonce_publishes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut session, host) = notice_client(tmp.path(), vec![(false, Some(4))]).await;
    let notices = session.notices();
    let err = session.ping().await.unwrap_err();
    assert_eq!(err.violation_code(), Some(codes::E_BAD_STATE), "{err}");
    assert_eq!(*notices.borrow(), None);
    host.await.unwrap();
}

/// Decision M1-70: `LiveSessions` keeps a notice code only for a live session, sets and
/// clears its bits only where there is a code, and forgets it when the session ends.
#[test]
fn the_notice_is_forgotten_when_the_session_ends() {
    let live = LiveSessions::new();
    let token = SessionToken::new([7; 32]);
    let id = token.session_id();
    live.set_notice(&id, 1);
    assert_eq!(live.notice(&id), None, "not live yet");
    live.on_start(&LiveSession {
        device: DeviceId::from_bytes([7; 32]),
        label: "Other",
        session_id: &id,
        token: &token,
        th_final: [0; 32],
        mode: SessionMode::Control,
        elevation: tornect_core::levels::Elevation::None,
        unattended: false,
        transport: TransportPolicy::Any,
        viewer_dir1: false,
    });
    assert_eq!(live.notice(&id), None, "nothing said yet");
    live.set_notice_bits(&id, messages::notice::SECURE_SCREEN, true);
    assert_eq!(live.notice(&id), None, "no code to change");
    live.set_notice(&id, 3);
    assert_eq!(live.notice(&id), Some(3));
    live.set_notice_bits(&id, messages::notice::SECURE_SCREEN, true);
    assert_eq!(live.notice(&id), Some(7));
    live.set_notice_bits(&id, messages::notice::SECURE_SCREEN, false);
    assert_eq!(live.notice(&id), Some(3));
    assert_eq!(live.notice("another"), None);
    live.on_end(&id, None);
    assert_eq!(live.notice(&id), None);
    live.set_notice(&id, 1);
    assert_eq!(live.notice(&id), None, "ended");
}

/// A pairing or session card held open until the test answers it (Allow),
/// saying when it opened and counting the cards taken down unanswered.
#[derive(Default)]
struct HeldCard {
    opened: Arc<tokio::sync::Notify>,
    answer: Arc<tokio::sync::Notify>,
    withdrawn: Arc<std::sync::atomic::AtomicUsize>,
}

/// One card on screen, counted as withdrawn when it goes unanswered (its
/// future dropped).
struct CardOnScreen {
    withdrawn: Arc<std::sync::atomic::AtomicUsize>,
    answered: bool,
}

impl Drop for CardOnScreen {
    fn drop(&mut self) {
        if !self.answered {
            self.withdrawn.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl HeldCard {
    async fn held(&self) {
        let mut card = CardOnScreen {
            withdrawn: Arc::clone(&self.withdrawn),
            answered: false,
        };
        self.opened.notify_one();
        self.answer.notified().await;
        card.answered = true;
    }
}

impl crate::pairing::Consent for HeldCard {
    fn pairing<'a>(
        &'a self,
        _: &'a crate::pairing::PairingPeer,
        _: &'a str,
    ) -> BoxFuture<'a, PairDecision> {
        Box::pin(async move {
            self.held().await;
            PairDecision::Accept { label: None }
        })
    }

    fn session<'a>(
        &'a self,
        _: &'a crate::pairing::TrustedPeer,
        _: &'a crate::pairing::SessionRequestSummary,
    ) -> BoxFuture<'a, SessionDecision> {
        Box::pin(async move {
            self.held().await;
            SessionDecision::AllowOnce
        })
    }
}

/// Awaits the host task of a requester that left, bounded: the host used to
/// keep the card up for the whole 60 s popup timeout.
async fn host_noticed(
    task: tokio::task::JoinHandle<Result<HostOutcome, HandshakeError>>,
) -> Result<HostOutcome, HandshakeError> {
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the host noticed that the requester left")
        .unwrap()
}

/// B04: a requester that leaves (Cancel, a dropped circuit) while its pairing
/// card is open takes the card down at once. An Allow given after it can no
/// longer pin the departed device; the leave is logged and does not count
/// toward the temp-ban; the device's next request opens a new card instead of
/// `IN_FLIGHT`.
#[tokio::test]
async fn a_requester_that_leaves_takes_its_pairing_card_down() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let card = Arc::new(HeldCard::default());
    host.deps.consent = card.clone();
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();
    let device = DeviceIdentity::from_seed(&CLIENT_SEED).id();

    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    raw.chan.send(&raw_pair_request(), None).await.unwrap();
    card.opened.notified().await;
    // The requester leaves; the owner clicks Allow right after.
    drop(raw);
    card.answer.notify_one();
    let outcome = host_noticed(task).await;
    assert!(
        matches!(outcome, Err(HandshakeError::Closed)),
        "{outcome:?}"
    );
    assert_eq!(card.withdrawn.load(Ordering::SeqCst), 1, "the card went");
    assert!(host.trusted.get(&device).is_none(), "nothing was pinned");
    assert_eq!(host.trusted.banned_until(&device), None);
    {
        let events = audit.0.lock().unwrap();
        assert!(
            events.iter().any(|e| matches!(
                e,
                AuditEvent::RequesterLeft {
                    device: d,
                    label: None,
                    popup: SuppressedPopup::Pairing,
                } if *d == device
            )),
            "{events:?}"
        );
        assert!(
            !events.iter().any(|e| matches!(
                e,
                AuditEvent::PairAccepted { .. } | AuditEvent::PairRejected { .. }
            )),
            "{events:?}"
        );
    }

    // The in-flight slot went with the card.
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    raw.chan.send(&raw_pair_request(), None).await.unwrap();
    card.opened.notified().await;
    card.answer.notify_one();
    let answer = raw.recv().await.unwrap();
    assert_eq!(answer.env.kind, Kind::PairAccept);
    drop(raw);
    assert!(matches!(
        host_noticed(task).await,
        Ok(HostOutcome::PairedOnly { .. })
    ));
    assert!(host.trusted.get(&device).is_some());
}

/// B04: the same for the attended session card. An Allow given after the
/// requester left used to accept into the dead stream and start sharing
/// (`on_start`) for a session with no viewer.
#[tokio::test]
async fn a_requester_that_leaves_takes_its_session_card_down() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let card = Arc::new(HeldCard::default());
    host.deps.consent = card.clone();
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();
    let sink = Arc::new(CountingSink::default());
    host.deps.sessions = sink.clone();
    host.deps.activity = sink.live.clone();
    let device = DeviceIdentity::from_seed(&CLIENT_SEED).id();
    host.trusted.pin(device, "Paired").unwrap();

    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    let request = SessionRequest {
        caps: Caps::default(),
        unattended: None,
    };
    raw.chan.send(&request, Some(&raw.identity)).await.unwrap();
    card.opened.notified().await;
    drop(raw);
    card.answer.notify_one();
    let outcome = host_noticed(task).await;
    assert!(
        matches!(outcome, Err(HandshakeError::Closed)),
        "{outcome:?}"
    );
    assert_eq!(card.withdrawn.load(Ordering::SeqCst), 1, "the card went");
    assert_eq!(sink.starts.load(Ordering::SeqCst), 0, "no on_start");
    {
        let events = audit.0.lock().unwrap();
        assert!(
            events.iter().any(|e| matches!(
                e,
                AuditEvent::RequesterLeft {
                    device: d,
                    label: Some(label),
                    popup: SuppressedPopup::Session,
                } if *d == device && label == "Paired"
            )),
            "{events:?}"
        );
        assert!(
            !events.iter().any(|e| matches!(
                e,
                AuditEvent::SessionStarted { .. } | AuditEvent::SessionDenied { .. }
            )),
            "{events:?}"
        );
    }

    // The per-device popup slot went with the card: a new card, not BUSY.
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    let asked = tokio::spawn(async move {
        let answer = raw.request_session().await;
        (raw, answer)
    });
    card.opened.notified().await;
    card.answer.notify_one();
    let (mut raw, answer) = asked.await.unwrap();
    assert_eq!(answer.env.kind, Kind::SessionAccept);
    raw.chan.absorb(&answer);
    raw.chan.bye(bye::USER).await.unwrap();
    assert!(matches!(
        task.await.unwrap().unwrap(),
        HostOutcome::Session { .. }
    ));
    assert_eq!(sink.starts.load(Ordering::SeqCst), 1);
}

/// B04: the requester owes silence while a card waits for the owner (strict
/// alternation, §B.3), but what it sends anyway is not lost to the watch for
/// its leaving: the bytes the watch read are handed to the next read, which
/// judges them as before. Here a `PING` split across the watch arrives whole
/// once the session is up and is answered.
#[tokio::test]
async fn bytes_the_requester_sends_during_the_card_reach_the_next_read() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let card = Arc::new(HeldCard::default());
    host.deps.consent = card.clone();
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();

    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    let request = SessionRequest {
        caps: Caps::default(),
        unattended: None,
    };
    raw.chan.send(&request, Some(&raw.identity)).await.unwrap();
    card.opened.notified().await;
    let ping = Envelope::new(
        raw.chan.version(),
        raw.chan.next_tx_id(),
        Kind::Ping,
        encode_body(&Ping { nonce: 7 }),
    )
    .encode();
    let mut frame = u32::try_from(ping.len()).unwrap().to_be_bytes().to_vec();
    frame.extend_from_slice(&ping);
    let mut stream = raw.chan.into_stream();
    // Half the frame while the card is up, read by the watch...
    stream.write_all(&frame[..3]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    // ...the rest just before the owner answers.
    stream.write_all(&frame[3..]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    card.answer.notify_one();
    let mut kinds = Vec::new();
    loop {
        let read = tokio::time::timeout(
            Duration::from_secs(5),
            crate::framing::read_frame(&mut stream),
        )
        .await
        .expect("the host answers");
        let Ok(Some(payload)) = read else { break };
        let env = Envelope::decode(&payload).unwrap();
        kinds.push(env.kind);
        if env.kind == Kind::Pong {
            let pong: Pong = decode_body(&env.body).unwrap();
            assert_eq!(pong.nonce, 7, "the early PING arrived whole");
            break;
        }
    }
    assert_eq!(kinds, vec![Kind::SessionAccept, Kind::Pong]);
    assert_eq!(
        card.withdrawn.load(Ordering::SeqCst),
        0,
        "answered, not withdrawn"
    );
    drop(stream);
    let _ = task.await;
}

/// B04 after step A2 (the final review): a requester that sends one whole
/// frame while its card is up, owing silence, and then leaves is still seen
/// leaving. The watch holds the frame and reads one byte past it, which is
/// the stream's end: the card goes at once, unanswered, instead of staying
/// until the popup's 60 s, and nothing is started or accepted.
#[tokio::test]
async fn a_requester_that_sends_a_frame_and_leaves_takes_its_card_down() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let card = Arc::new(HeldCard::default());
    host.deps.consent = card.clone();
    let sink = Arc::new(CountingSink::default());
    host.deps.sessions = sink.clone();
    host.deps.activity = sink.live.clone();
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();

    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    let request = SessionRequest {
        caps: Caps::default(),
        unattended: None,
    };
    raw.chan.send(&request, Some(&raw.identity)).await.unwrap();
    card.opened.notified().await;
    let ping = Envelope::new(
        raw.chan.version(),
        raw.chan.next_tx_id(),
        Kind::Ping,
        encode_body(&Ping { nonce: 7 }),
    )
    .encode();
    let mut frame = u32::try_from(ping.len()).unwrap().to_be_bytes().to_vec();
    frame.extend_from_slice(&ping);
    let mut stream = raw.chan.into_stream();
    stream.write_all(&frame).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(card.withdrawn.load(Ordering::SeqCst), 0, "still up");
    drop(stream);
    // The owner never answers: only the requester's leaving ends the wait.
    let outcome = host_noticed(task).await;
    assert!(
        matches!(outcome, Err(HandshakeError::Closed)),
        "{outcome:?}"
    );
    assert_eq!(card.withdrawn.load(Ordering::SeqCst), 1, "the card went");
    assert_eq!(sink.starts.load(Ordering::SeqCst), 0, "no on_start");
}

/// A block window held open until it is taken down, saying when it opened.
#[derive(Default)]
struct HeldWindow {
    opened: Arc<tokio::sync::Notify>,
    withdrawn: Arc<std::sync::atomic::AtomicUsize>,
}

impl crate::consent::BlockWindow for HeldWindow {
    fn run<'a>(
        &'a self,
        _: u8,
        _: &'a tornect_core::unattended::grant::GrantId,
        _: &'a str,
    ) -> BoxFuture<'a, BlockOutcome> {
        Box::pin(async move {
            // Never answered: only a drop ends it.
            let _shown = CardOnScreen {
                withdrawn: Arc::clone(&self.withdrawn),
                answered: false,
            };
            self.opened.notify_one();
            std::future::pending().await
        })
    }
}

/// B04, end to end: the real client's unattended request through the real
/// hook, and the requester leaving (its task gone, its stream with it) while
/// the block window is up. The host's channel notices at once, the window is
/// taken down, and nothing is accepted into the dead stream; the window used
/// to run its course and the accept go out to nobody.
#[tokio::test]
async fn an_unattended_requester_that_leaves_takes_the_block_window_down() {
    const PW: &str = "quiet verdant otter lantern zephyr";
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, client) = unattended_pair(tmp.path(), PW);
    let window = Arc::new(HeldWindow::default());
    host.deps.block_window = window.clone();
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();
    let sink = Arc::new(CountingSink::default());
    host.deps.sessions = sink.clone();
    host.deps.activity = sink.live.clone();
    let device = client.identity.id();

    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let dialing = tokio::spawn(async move {
        connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            unattended_intent(PW, messages::mode::CONTROL, false),
        )
        .await
    });
    window.opened.notified().await;
    dialing.abort();
    let outcome = host_noticed(task).await;
    assert!(
        matches!(outcome, Err(HandshakeError::Closed)),
        "{outcome:?}"
    );
    assert_eq!(
        window.withdrawn.load(Ordering::SeqCst),
        1,
        "the window went"
    );
    assert_eq!(sink.starts.load(Ordering::SeqCst), 0, "no on_start");
    let events = audit.0.lock().unwrap();
    assert!(
        events.iter().any(|e| matches!(
            e,
            AuditEvent::RequesterLeft {
                device: d,
                label: Some(label),
                popup: SuppressedPopup::Session,
            } if *d == device && label == "Laptop of Ana"
        )),
        "{events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AuditEvent::SessionStarted { .. })),
        "{events:?}"
    );
}

/// B04: a requester that left is logged as the refusal of what it asked for,
/// with the fixed detail `REQUESTER_LEFT` (no wire code was sent): a pairing
/// request's line carries the device only, a session request's the pinned
/// label too.
#[test]
fn a_requester_that_left_is_logged_as_a_refusal() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = HostAudit::new(Arc::new(SessionLog::new(tmp.path().join("sessions.log"))));
    let device = DeviceId::from_bytes([3u8; 32]);
    audit.record(AuditEvent::RequesterLeft {
        device,
        label: None,
        popup: SuppressedPopup::Pairing,
    });
    audit.record(AuditEvent::RequesterLeft {
        device,
        label: Some("Paired".into()),
        popup: SuppressedPopup::Session,
    });
    let records = audit.log().read_all().unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].event, LogEvent::PairRejected);
    assert_eq!(records[0].peer_device, Some(device));
    assert_eq!(records[0].peer_name, None);
    assert_eq!(records[0].detail.as_deref(), Some(REQUESTER_LEFT));
    assert_eq!(records[1].event, LogEvent::SessionDenied);
    assert_eq!(records[1].peer_device, Some(device));
    assert_eq!(records[1].peer_name.as_deref(), Some("Paired"));
    assert_eq!(records[1].detail.as_deref(), Some(REQUESTER_LEFT));
}

/// A host stream whose writes fail once `broken` is set (the requester's
/// circuit collapsed while the host decided); reads go on as before.
struct BreakableWrites {
    inner: DuplexStream,
    broken: Arc<std::sync::atomic::AtomicBool>,
}

impl BreakableWrites {
    fn check(&self) -> std::io::Result<()> {
        if self.broken.load(Ordering::SeqCst) {
            Err(std::io::ErrorKind::BrokenPipe.into())
        } else {
            Ok(())
        }
    }
}

impl AsyncRead for BreakableWrites {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for BreakableWrites {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if let Err(e) = this.check() {
            return std::task::Poll::Ready(Err(e));
        }
        std::pin::Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if let Err(e) = this.check() {
            return std::task::Poll::Ready(Err(e));
        }
        std::pin::Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Answers every card as told, breaking the host's writes first: the
/// requester's stream dies between the owner's answer and the host's reply.
struct BreaksThenAnswers {
    broken: Arc<std::sync::atomic::AtomicBool>,
    pair: PairDecision,
    session: SessionDecision,
}

impl crate::pairing::Consent for BreaksThenAnswers {
    fn pairing<'a>(
        &'a self,
        _: &'a crate::pairing::PairingPeer,
        _: &'a str,
    ) -> BoxFuture<'a, PairDecision> {
        Box::pin(async move {
            self.broken.store(true, Ordering::SeqCst);
            self.pair.clone()
        })
    }

    fn session<'a>(
        &'a self,
        _: &'a crate::pairing::TrustedPeer,
        _: &'a crate::pairing::SessionRequestSummary,
    ) -> BoxFuture<'a, SessionDecision> {
        Box::pin(async move {
            self.broken.store(true, Ordering::SeqCst);
            self.session
        })
    }
}

/// Refuses every unattended request, breaking the host's writes first.
struct BreaksThenRejects(Arc<std::sync::atomic::AtomicBool>);

impl UnattendedHook for BreaksThenRejects {
    fn reserved<'a>(
        &'a self,
        _: &'a DeviceId,
        proof: ConsentProof,
    ) -> BoxFuture<'a, Result<ConsentProof, messages::SessionReject>> {
        Box::pin(async move { Ok(proof) })
    }

    fn handle<'a>(
        &'a self,
        _: UnattendedContext<'a>,
    ) -> BoxFuture<'a, Result<UnattendedVerdict, HandshakeError>> {
        Box::pin(async move {
            self.0.store(true, Ordering::SeqCst);
            Ok(UnattendedVerdict::Reject(messages::SessionReject::new(
                reject::NOT_GRANTED,
            )))
        })
    }
}

/// A host on `side` whose writes break when `broken` is set, with every
/// audit event recorded; and the client's end of the pipe.
fn breakable_host(
    side: &HostSide,
    broken: &Arc<std::sync::atomic::AtomicBool>,
) -> (
    tokio::task::JoinHandle<Result<HostOutcome, HandshakeError>>,
    DuplexStream,
) {
    let (a, b) = pipe();
    let stream = BreakableWrites {
        inner: a,
        broken: Arc::clone(broken),
    };
    let cfg = side.cfg.clone();
    let deps = side.deps.clone();
    (
        tokio::spawn(async move { serve_host(stream, &cfg, &deps).await }),
        b,
    )
}

/// B11: an owner's Allow whose `PAIR_ACCEPT` cannot be written (the
/// requester's circuit collapsed between the card and the answer) pins
/// nothing, and the requester's leaving is logged. The device used to be
/// pinned first and the write's error then skipped `PairAccepted`: the
/// trusted list had a device that `sessions.log` never said was paired.
#[tokio::test]
async fn a_pairing_accept_that_cannot_be_written_pins_nothing_and_is_logged() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let broken = Arc::new(std::sync::atomic::AtomicBool::new(false));
    host.deps.consent = Arc::new(BreaksThenAnswers {
        broken: Arc::clone(&broken),
        pair: PairDecision::Accept { label: None },
        session: SessionDecision::Deny,
    });
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();
    let device = DeviceIdentity::from_seed(&CLIENT_SEED).id();

    let (task, b) = breakable_host(&host, &broken);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    raw.chan.send(&raw_pair_request(), None).await.unwrap();
    let outcome = host_noticed(task).await;
    assert!(outcome.is_err(), "{outcome:?}");
    assert!(
        host.trusted.get(&device).is_none(),
        "a device never told it was paired is not pinned"
    );
    let events = audit.0.lock().unwrap();
    assert!(
        events.iter().any(|e| matches!(
            e,
            AuditEvent::RequesterLeft {
                device: d,
                label: None,
                popup: SuppressedPopup::Pairing,
            } if *d == device
        )),
        "{events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AuditEvent::PairAccepted { .. })),
        "{events:?}"
    );
}

/// B11 review: an owner's Allow whose `PAIR_ACCEPT` went out but whose pin
/// cannot be written leaves a log line, and no trusted device in the running
/// host either. The store's error used to return before `PairAccepted`: no
/// line at all, while the device stayed trusted in memory until a restart.
#[tokio::test]
async fn a_pairing_that_cannot_be_saved_is_logged_and_not_trusted() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    // A directory where the file should be: every save fails.
    let blocked = tmp.path().join("blocked-trusted-devices.toml");
    std::fs::create_dir(&blocked).unwrap();
    host.trusted = Arc::new(TrustedDeviceStore::with(blocked, TrustedDevices::default()));
    host.deps.trusted = host.trusted.clone();
    host.consent
        .push_pairing(PairScript::Decide(PairDecision::Accept { label: None }));
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();
    let device = DeviceIdentity::from_seed(&CLIENT_SEED).id();

    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    raw.chan.send(&raw_pair_request(), None).await.unwrap();
    let accept = raw.recv().await.unwrap();
    assert_eq!(accept.env.kind, Kind::PairAccept);
    let outcome = host_noticed(task).await;
    assert!(outcome.is_err(), "{outcome:?}");
    assert!(
        host.trusted.get(&device).is_none(),
        "a pin the file does not have is not kept in memory"
    );
    let events = audit.0.lock().unwrap();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AuditEvent::PairNotSaved { device: d } if *d == device)),
        "{events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AuditEvent::PairAccepted { .. })),
        "{events:?}"
    );
}

/// A pairing that could not be saved is logged as a refusal of the pairing
/// with the fixed detail `PAIR_NOT_SAVED`, the device alone (no label was
/// pinned).
#[test]
fn a_pairing_not_saved_is_logged_as_a_refusal() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = HostAudit::new(Arc::new(SessionLog::new(tmp.path().join("sessions.log"))));
    let device = DeviceId::from_bytes([3u8; 32]);
    audit.record(AuditEvent::PairNotSaved { device });
    let records = audit.log().read_all().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].event, LogEvent::PairRejected);
    assert_eq!(records[0].peer_device, Some(device));
    assert_eq!(records[0].peer_name, None);
    assert_eq!(records[0].detail.as_deref(), Some(PAIR_NOT_SAVED));
}

/// B11: a refusal is logged even when it cannot be written: the owner's Deny
/// of a pairing and of a session, and an unattended reject. Each line used
/// to be written only after a successful send, so a requester that had gone
/// left `PairRequested` or `SessionRequested` with no decision after it.
#[tokio::test]
async fn a_refusal_that_cannot_be_written_is_still_logged() {
    let device = DeviceIdentity::from_seed(&CLIENT_SEED).id();
    let session_request = SessionRequest {
        caps: Caps::default(),
        unattended: None,
    };

    // The pairing card's Deny.
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let broken = Arc::new(std::sync::atomic::AtomicBool::new(false));
    host.deps.consent = Arc::new(BreaksThenAnswers {
        broken: Arc::clone(&broken),
        pair: PairDecision::Reject,
        session: SessionDecision::Deny,
    });
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();
    let (task, b) = breakable_host(&host, &broken);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    raw.chan.send(&raw_pair_request(), None).await.unwrap();
    let outcome = host_noticed(task).await;
    assert!(outcome.is_err(), "pairing: {outcome:?}");
    assert!(
        audit.0.lock().unwrap().iter().any(|e| matches!(
            e,
            AuditEvent::PairRejected { device: d, reason: pair_reject::DENIED, .. } if *d == device
        )),
        "pairing: {:?}",
        audit.0.lock().unwrap()
    );
    drop(raw);

    // The session card's Deny.
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    host.trusted.pin(device, "Paired").unwrap();
    let broken = Arc::new(std::sync::atomic::AtomicBool::new(false));
    host.deps.consent = Arc::new(BreaksThenAnswers {
        broken: Arc::clone(&broken),
        pair: PairDecision::Reject,
        session: SessionDecision::Deny,
    });
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();
    let (task, b) = breakable_host(&host, &broken);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    raw.chan
        .send(&session_request, Some(&raw.identity))
        .await
        .unwrap();
    let outcome = host_noticed(task).await;
    assert!(outcome.is_err(), "session: {outcome:?}");
    assert!(
        audit.0.lock().unwrap().iter().any(|e| matches!(
            e,
            AuditEvent::SessionDenied { device: d, label, reason: reject::DENIED }
                if *d == device && label == "Paired"
        )),
        "session: {:?}",
        audit.0.lock().unwrap()
    );
    drop(raw);

    // An unattended reject.
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    host.trusted.pin(device, "Paired").unwrap();
    let broken = Arc::new(std::sync::atomic::AtomicBool::new(false));
    host.deps.unattended = Arc::new(BreaksThenRejects(Arc::clone(&broken)));
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();
    let (task, b) = breakable_host(&host, &broken);
    let _raw = raw_unattended_request(&host, CLIENT_SEED, b).await;
    let outcome = host_noticed(task).await;
    assert!(outcome.is_err(), "unattended: {outcome:?}");
    assert!(
        audit.0.lock().unwrap().iter().any(|e| matches!(
            e,
            AuditEvent::SessionDenied { device: d, label, reason: reject::NOT_GRANTED }
                if *d == device && label == "Paired"
        )),
        "unattended: {:?}",
        audit.0.lock().unwrap()
    );
}

/// B11: an Allow whose `SESSION_ACCEPT` cannot be written starts nothing,
/// and the requester's leaving is logged; nothing used to follow
/// `SessionRequested` in the log.
#[tokio::test]
async fn a_session_accept_that_cannot_be_written_starts_nothing_and_is_logged() {
    let tmp = tempfile::tempdir().unwrap();
    let mut host = host_side(tmp.path(), HOST_SEED);
    let device = DeviceIdentity::from_seed(&CLIENT_SEED).id();
    host.trusted.pin(device, "Paired").unwrap();
    let broken = Arc::new(std::sync::atomic::AtomicBool::new(false));
    host.deps.consent = Arc::new(BreaksThenAnswers {
        broken: Arc::clone(&broken),
        pair: PairDecision::Reject,
        session: SessionDecision::AllowOnce,
    });
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();
    let sink = Arc::new(CountingSink::default());
    host.deps.sessions = sink.clone();
    host.deps.activity = sink.live.clone();

    let (task, b) = breakable_host(&host, &broken);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    let request = SessionRequest {
        caps: Caps::default(),
        unattended: None,
    };
    raw.chan.send(&request, Some(&raw.identity)).await.unwrap();
    let outcome = host_noticed(task).await;
    assert!(outcome.is_err(), "{outcome:?}");
    assert_eq!(sink.starts.load(Ordering::SeqCst), 0, "no on_start");
    assert!(!sink.live.session_live(), "nothing reserved or live");
    let events = audit.0.lock().unwrap();
    assert!(
        events.iter().any(|e| matches!(
            e,
            AuditEvent::RequesterLeft {
                device: d,
                label: Some(label),
                popup: SuppressedPopup::Session,
            } if *d == device && label == "Paired"
        )),
        "{events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AuditEvent::SessionStarted { .. })),
        "{events:?}"
    );
}

/// `CANDIDATES` bodies of a bad shape (design `direct` §6.1
/// `Body::validate`) and the `what` of the `E_BAD_LEN` each must draw.
fn bad_candidates() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let one = |ip: Vec<u8>, port: u16| {
        encode_body(&messages::Candidates {
            candidates: vec![messages::Candidate {
                kind: messages::candidate_kind::HOST,
                ip,
                port,
            }],
            scope: None,
        })
    };
    let mut mapped = vec![0u8; 16];
    mapped[10..12].copy_from_slice(&[0xff, 0xff]);
    mapped[12..].copy_from_slice(&[192, 168, 1, 20]);
    vec![
        (
            "no candidate",
            encode_body(&messages::Candidates::default()),
            "field",
        ),
        (
            "nine candidates",
            encode_body(&messages::Candidates {
                candidates: vec![host_candidates().candidates[0].clone(); 9],
                scope: None,
            }),
            "bound",
        ),
        (
            "a five-byte ip",
            one(vec![192, 168, 1, 20, 1], 50_000),
            "field",
        ),
        ("port 0", one(vec![192, 168, 1, 20], 0), "field"),
        ("a v4-mapped ip", one(mapped, 50_000), "field"),
        // M1's placeholder shape: a list of strings.
        (
            "a string candidate",
            vec![0xA1, 0x00, 0x81, 0x61, 0x63],
            "body",
        ),
    ]
}

/// Design `direct` §6.1: a viewer's `CANDIDATES` of a bad shape, and a
/// `TOR_FALLBACK` whose reason does not fit a `u32`, end the session with
/// `E_BAD_LEN` through the body-fault path; nothing reaches the session's
/// path inbox, and the end is recorded with the code's name.
#[tokio::test(start_paused = true)]
async fn the_host_refuses_path_frames_of_a_bad_shape_with_e_bad_len() {
    let mut cases: Vec<(&str, Kind, Vec<u8>, &str)> = bad_candidates()
        .into_iter()
        .map(|(name, body, what)| (name, Kind::Candidates, body, what))
        .collect();
    // {0: 2^32}: a reason past u32.
    cases.push((
        "a reason past u32",
        Kind::TorFallback,
        vec![0xA1, 0x00, 0x1B, 0, 0, 0, 1, 0, 0, 0, 0],
        "body",
    ));
    for (name, kind, body, what) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let mut host = host_side(tmp.path(), HOST_SEED);
        host.cfg.orphan_timeout = None;
        let probe = PathsProbe::install(
            &mut host,
            Arc::new(LiveSessions::new()),
            Some(PATH_INBOX),
            None,
        );
        let audit = Arc::new(RecordingAudit::default());
        host.deps.audit = audit.clone();
        host.trusted
            .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
            .unwrap();
        host.consent
            .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
        raw.hello_ack().await;
        assert_eq!(raw.request_session().await.env.kind, Kind::SessionAccept);
        let msg_id = raw.chan.next_tx_id();
        let mut client = raw.chan.into_stream();
        let env = Envelope::new(1, msg_id, kind, body);
        write_frame(&mut client, &env.encode()).await.unwrap();
        let outcome = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the host ends at the fault")
            .unwrap();
        match outcome {
            Err(HandshakeError::Violation { code, what: w }) => {
                assert_eq!((code, w), (codes::E_BAD_LEN, what), "{name}");
            }
            other => panic!("{name}: {other:?}"),
        }
        assert_eq!(probe.opened().len(), 1, "{name}");
        assert!(probe.received(0).is_empty(), "{name} reached the inbox");
        assert_eq!(
            host.deps.stats.path_frames_dropped.load(Ordering::SeqCst),
            0,
            "{name}: a body fault, never a drop"
        );
        let ended = audit.0.lock().unwrap().iter().find_map(|e| match e {
            AuditEvent::SessionEnded { detail, .. } => Some(detail.clone()),
            _ => None,
        });
        assert_eq!(ended.as_deref(), Some("E_BAD_LEN"), "{name}");
        drop(client);
    }
}

/// A host whose paired client is `CLIENT_SEED` and whose popup allows once,
/// with a tracker as its sink and activity, and a [`PathsProbe`] on it.
fn path_host(
    tmp: &std::path::Path,
    inbox: Option<usize>,
    preload: Option<Vec<PathFrame>>,
) -> (HostSide, Arc<LiveSessions>, Arc<PathsProbe>) {
    let mut host = host_side(tmp, HOST_SEED);
    host.cfg.orphan_timeout = None;
    let live = Arc::new(LiveSessions::new());
    host.deps.sessions = live.clone();
    host.deps.activity = live.clone();
    let probe = PathsProbe::install(&mut host, live.clone(), inbox, preload);
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    (host, live, probe)
}

/// A viewer's `CANDIDATES` of one same-site host candidate with `scope`.
fn viewer_candidates(scope: Option<u32>) -> messages::Candidates {
    messages::Candidates {
        candidates: host_candidates().candidates,
        scope,
    }
}

/// The raw client's `PING`, and the host's `PONG` to it: every frame sent
/// before it was handled when this returns.
async fn ping_through(raw: &mut RawClient, nonce: u64) {
    raw.chan.send(&Ping { nonce }, None).await.unwrap();
    let rx = raw.recv().await.unwrap();
    assert_eq!(rx.env.kind, Kind::Pong);
    assert_eq!(decode_body::<Pong>(&rx.env.body).unwrap().nonce, nonce);
}

/// Design `direct` §5.2 rule 1, §8.2: a session's path port opens once, after
/// its `SESSION_ACCEPT` was sent and the sink heard of the start, never for the
/// handshake before it; the outbox's frames then reach the viewer in order,
/// unsigned, as the bodies they are (`TOR_FALLBACK` with and without a reason).
#[tokio::test(start_paused = true)]
async fn the_path_port_opens_after_the_accept_and_its_outbox_reaches_the_viewer_in_order() {
    let tmp = tempfile::tempdir().unwrap();
    let (host, live, probe) = path_host(
        tmp.path(),
        Some(PATH_INBOX),
        Some(vec![
            PathFrame::Candidates(host_candidates()),
            PathFrame::Done,
            PathFrame::TorFallback(Some(messages::fallback::OFF)),
            PathFrame::TorFallback(None),
        ]),
    );
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    assert!(
        probe.opened().is_empty(),
        "nothing opened before the request"
    );
    assert_eq!(raw.request_session().await.env.kind, Kind::SessionAccept);
    let mut got = Vec::new();
    for _ in 0..4 {
        let rx = raw.recv().await.unwrap();
        assert!(rx.env.sig.is_none(), "path frames go unsigned");
        got.push(match rx.env.kind {
            Kind::Candidates => {
                PathFrame::Candidates(decode_body::<messages::Candidates>(&rx.env.body).unwrap())
            }
            Kind::CandidatesDone => {
                decode_body::<messages::CandidatesDone>(&rx.env.body).unwrap();
                PathFrame::Done
            }
            Kind::TorFallback => PathFrame::TorFallback(
                decode_body::<messages::TorFallback>(&rx.env.body)
                    .unwrap()
                    .reason,
            ),
            other => panic!("{other:?}"),
        });
    }
    assert_eq!(
        got,
        [
            PathFrame::Candidates(host_candidates()),
            PathFrame::Done,
            PathFrame::TorFallback(Some(messages::fallback::OFF)),
            PathFrame::TorFallback(None),
        ]
    );
    let opened = probe.opened();
    assert_eq!(opened.len(), 1, "once per session");
    let opened = &opened[0];
    assert_eq!(opened.accepted_total, 1, "after the accept was sent");
    assert_eq!(opened.live, 1, "after the sink heard of the start");
    assert!(!opened.session_id.is_empty());
    assert_eq!(opened.transport, TransportPolicy::Any, "the host's default");
    assert!(!opened.viewer_dir1, "the raw viewer announced nothing");
    assert!(!opened.unattended);
    assert_eq!(opened.mode, SessionMode::Control);

    raw.chan
        .send(
            &messages::Bye {
                reason: bye::USER,
                detail: None,
            },
            None,
        )
        .await
        .unwrap();
    match task.await.unwrap().unwrap() {
        HostOutcome::Session { end, .. } => assert_eq!(end, SessionEnd::PeerBye(bye::USER)),
        other => panic!("{other:?}"),
    }
    assert_eq!(live.count(), 0);
    assert_eq!(probe.opened().len(), 1);
}

/// Design `direct` §4, §8.2: of a viewer's well-formed path frames the host
/// takes six `CANDIDATES` and one `CANDIDATES_DONE`, and nothing after its
/// `TOR_FALLBACK` (a changed scope included); an absent scope is the same as
/// `same_site` (0). The rest are dropped and counted, never answered, and the
/// session goes on.
#[tokio::test(start_paused = true)]
async fn the_path_rules_cap_a_viewers_frames_and_count_what_they_drop() {
    let tmp = tempfile::tempdir().unwrap();
    let (host, live, probe) = path_host(tmp.path(), Some(32), None);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    assert_eq!(raw.request_session().await.env.kind, Kind::SessionAccept);
    assert_eq!(host::MAX_PATH_CANDIDATES, 6);
    for n in 0..7u32 {
        let scope = (n % 2 == 1).then_some(messages::scope::SAME_SITE);
        raw.chan
            .send(&viewer_candidates(scope), None)
            .await
            .unwrap();
    }
    for _ in 0..2 {
        raw.chan
            .send(&messages::CandidatesDone {}, None)
            .await
            .unwrap();
    }
    raw.chan
        .send(
            &messages::TorFallback {
                reason: Some(messages::fallback::NO_PATH),
            },
            None,
        )
        .await
        .unwrap();
    // After the viewer's fallback: nothing, a changed scope included.
    raw.chan
        .send(&viewer_candidates(Some(messages::scope::INTERNET)), None)
        .await
        .unwrap();
    raw.chan
        .send(&messages::CandidatesDone {}, None)
        .await
        .unwrap();
    raw.chan
        .send(&messages::TorFallback { reason: None }, None)
        .await
        .unwrap();
    ping_through(&mut raw, 7).await;

    let frames = probe.received(0);
    let mut expected: Vec<PathFrame> = (0..6u32)
        .map(|n| {
            PathFrame::Candidates(viewer_candidates(
                (n % 2 == 1).then_some(messages::scope::SAME_SITE),
            ))
        })
        .collect();
    expected.push(PathFrame::Done);
    expected.push(PathFrame::TorFallback(Some(messages::fallback::NO_PATH)));
    assert_eq!(frames, expected);
    let session_id = probe.opened()[0].session_id.clone();
    assert_eq!(
        probe.heard(),
        expected
            .iter()
            .map(|f| (session_id.clone(), f.clone()))
            .collect::<Vec<_>>(),
        "what the rules admit is heard, and only that"
    );
    assert_eq!(
        host.deps.stats.path_frames_dropped.load(Ordering::SeqCst),
        5,
        "the seventh CANDIDATES, the second DONE and the three after the fallback"
    );
    assert_eq!(live.count(), 1, "none of them ended the session");

    raw.chan
        .send(
            &messages::Bye {
                reason: bye::USER,
                detail: None,
            },
            None,
        )
        .await
        .unwrap();
    match task.await.unwrap().unwrap() {
        HostOutcome::Session { end, .. } => assert_eq!(end, SessionEnd::PeerBye(bye::USER)),
        other => panic!("{other:?}"),
    }
}

/// Design `direct` §4, §12.1 kill liveness: a second `CANDIDATES` whose scope
/// differs from the first's is the `E_BAD_LEN` body fault ("field"). From a
/// viewer that stopped reading, the session still ends before any write is
/// tried, the `ERROR` goodbye times out at `GOODBYE`, and only the first frame
/// reached the inbox.
#[tokio::test(start_paused = true)]
async fn a_changed_path_scope_ends_the_session_with_e_bad_len_before_any_write() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, live, probe) = path_host(tmp.path(), Some(PATH_INBOX), None);
    let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sink = Arc::new(EndBeforeWrites {
        live: live.clone(),
        writes: writes.clone(),
        at_end: Mutex::new(None),
    });
    host.deps.sessions = sink.clone();
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();

    let (a, b) = duplex(64);
    let frozen = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stream = FrozenWrites {
        inner: a,
        frozen: frozen.clone(),
        writes: writes.clone(),
    };
    let (cfg, deps) = (host.cfg.clone(), host.deps.clone());
    let task = tokio::spawn(async move { serve_host(stream, &cfg, &deps).await });
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    assert_eq!(raw.request_session().await.env.kind, Kind::SessionAccept);
    // No scope: `same_site`.
    raw.chan.send(&viewer_candidates(None), None).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(live.count(), 1);

    frozen.store(true, Ordering::SeqCst);
    let before = writes.load(Ordering::SeqCst);
    let started = tokio::time::Instant::now();
    raw.chan
        .send(&viewer_candidates(Some(messages::scope::INTERNET)), None)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(live.count(), 0, "the session ends at the changed scope");
    assert_eq!(
        *sink.at_end.lock().unwrap(),
        Some(before),
        "on_end ran before any write was tried"
    );
    let ended = audit.0.lock().unwrap().iter().find_map(|e| match e {
        AuditEvent::SessionEnded { detail, .. } => Some(detail.clone()),
        _ => None,
    });
    assert_eq!(ended.as_deref(), Some("E_BAD_LEN"));

    let outcome = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("the goodbye is bounded")
        .unwrap();
    let took = started.elapsed();
    assert!(
        took >= Duration::from_secs(1) && took < Duration::from_millis(1010),
        "the ERROR goodbye times out at GOODBYE, took {took:?}"
    );
    match outcome {
        Err(HandshakeError::Violation { code, what }) => {
            assert_eq!((code, what), (codes::E_BAD_LEN, "field"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        probe.received(0),
        [PathFrame::Candidates(viewer_candidates(None))],
        "the changed scope never reached the inbox"
    );
    assert_eq!(
        host.deps.stats.path_frames_dropped.load(Ordering::SeqCst),
        0
    );
    drop(raw);
}

/// Design `direct` §8.2: the host never waits on a session's path inbox. A
/// frame that finds it full, or finds none ([`NoPaths`], the headless
/// default), is dropped and counted, and the `PING` behind it is answered.
#[tokio::test(start_paused = true)]
async fn a_full_or_absent_path_inbox_drops_and_counts_and_never_holds_the_host() {
    // A one-frame inbox nobody drains.
    let tmp = tempfile::tempdir().unwrap();
    let (host, live, probe) = path_host(tmp.path(), Some(1), None);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    assert_eq!(raw.request_session().await.env.kind, Kind::SessionAccept);
    for _ in 0..3 {
        raw.chan
            .send(&viewer_candidates(Some(messages::scope::SAME_SITE)), None)
            .await
            .unwrap();
    }
    raw.chan
        .send(&messages::CandidatesDone {}, None)
        .await
        .unwrap();
    ping_through(&mut raw, 1).await;
    assert_eq!(
        probe.received(0),
        [PathFrame::Candidates(viewer_candidates(Some(
            messages::scope::SAME_SITE
        )))]
    );
    assert_eq!(
        host.deps.stats.path_frames_dropped.load(Ordering::SeqCst),
        3
    );
    assert_eq!(live.count(), 1);
    drop(raw);
    assert!(matches!(
        task.await.unwrap().unwrap(),
        HostOutcome::Session {
            end: SessionEnd::PeerClosed,
            ..
        }
    ));

    // No path exchange at all.
    let tmp = tempfile::tempdir().unwrap();
    let host = host_side(tmp.path(), HOST_SEED);
    host.trusted
        .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
        .unwrap();
    host.consent
        .push_session(SessionScript::Decide(SessionDecision::AllowOnce));
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    assert_eq!(raw.request_session().await.env.kind, Kind::SessionAccept);
    raw.chan.send(&viewer_candidates(None), None).await.unwrap();
    raw.chan
        .send(&messages::CandidatesDone {}, None)
        .await
        .unwrap();
    raw.chan
        .send(&messages::TorFallback { reason: None }, None)
        .await
        .unwrap();
    ping_through(&mut raw, 2).await;
    assert_eq!(
        host.deps.stats.path_frames_dropped.load(Ordering::SeqCst),
        3
    );
    drop(raw);
    task.await.unwrap().unwrap();
}

/// Design `direct` §8.2, decision M1-85: [`PathFrame::End`] from the outbox
/// ends the session as [`SessionEnd::Transport`], after the frames before it
/// were written, with `BYE{reason}` as the goodbye (`NO_LAN_PATH` for a
/// `lan_only` session with no direct path); the end is recorded first.
#[tokio::test(start_paused = true)]
async fn an_end_from_the_path_outbox_ends_the_session_with_its_bye() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, live, _probe) = path_host(
        tmp.path(),
        Some(PATH_INBOX),
        Some(vec![PathFrame::Done, PathFrame::End(bye::NO_LAN_PATH)]),
    );
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    assert_eq!(raw.request_session().await.env.kind, Kind::SessionAccept);
    assert_eq!(raw.recv().await.unwrap().env.kind, Kind::CandidatesDone);
    let rx = raw.recv().await.unwrap();
    assert_eq!(rx.env.kind, Kind::Bye);
    assert_eq!(
        decode_body::<messages::Bye>(&rx.env.body).unwrap().reason,
        bye::NO_LAN_PATH
    );
    match task.await.unwrap().unwrap() {
        HostOutcome::Session { end, .. } => {
            assert_eq!(end, SessionEnd::Transport(bye::NO_LAN_PATH));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(live.count(), 0);
    let ended = audit.0.lock().unwrap().iter().find_map(|e| match e {
        AuditEvent::SessionEnded { detail, .. } => Some(detail.clone()),
        _ => None,
    });
    assert_eq!(ended.as_deref(), Some("Transport(9)"));
}

/// Design `direct` §4, §12.1 kill liveness (the outbox stall): an outbox frame
/// whose write a viewer never takes does not hold the kill back. The write is
/// raced against the kill alone, so the session ends at the kill as
/// `Killed(PANIC)` with no time passing (no goodbye is waited for after a
/// torn frame), its sink and log first.
#[tokio::test(start_paused = true)]
async fn a_kill_ends_the_session_while_an_outbox_write_is_stuck() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, live, probe) = path_host(tmp.path(), Some(PATH_INBOX), Some(Vec::new()));
    let kill = KillSwitch::new();
    host.deps.kill = kill.clone();
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();

    let (a, b) = duplex(64);
    let frozen = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let stream = FrozenWrites {
        inner: a,
        frozen: frozen.clone(),
        writes: writes.clone(),
    };
    let (cfg, deps) = (host.cfg.clone(), host.deps.clone());
    let task = tokio::spawn(async move { serve_host(stream, &cfg, &deps).await });
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    assert_eq!(raw.request_session().await.env.kind, Kind::SessionAccept);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(live.count(), 1);

    frozen.store(true, Ordering::SeqCst);
    let before = writes.load(Ordering::SeqCst);
    probe
        .outbox(0)
        .send(PathFrame::Candidates(host_candidates()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        writes.load(Ordering::SeqCst) > before,
        "the host is inside the outbox write"
    );
    assert_eq!(live.count(), 1, "nothing ended it yet");

    let at_kill = writes.load(Ordering::SeqCst);
    let killed = tokio::time::Instant::now();
    kill.kill(bye::PANIC);
    let outcome = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the kill must not wait for the viewer")
        .unwrap()
        .unwrap();
    assert_eq!(
        killed.elapsed(),
        Duration::ZERO,
        "ended at the kill, no goodbye waited for"
    );
    assert!(
        matches!(
            outcome,
            HostOutcome::Session {
                end: SessionEnd::Killed(bye::PANIC),
                ..
            }
        ),
        "{outcome:?}"
    );
    assert_eq!(live.count(), 0);
    assert!(
        writes.load(Ordering::SeqCst) <= at_kill + 1,
        "only the torn write's last poll (the race tries the write first), no goodbye"
    );
    let ended = audit.0.lock().unwrap().iter().find_map(|e| match e {
        AuditEvent::SessionEnded { detail, .. } => Some(detail.clone()),
        _ => None,
    });
    assert_eq!(ended.as_deref(), Some("Killed(8)"));
    drop(raw);
}

/// Design `direct` §8.2: the idle timer counts the viewer's silence. The
/// host's own outbox writes, one every 10 s, do not restart it: a viewer that
/// says nothing for the idle timeout is still `Idle` at exactly that time.
#[tokio::test(start_paused = true)]
async fn outbox_writes_do_not_keep_a_silent_session_open() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, live, probe) = path_host(tmp.path(), Some(PATH_INBOX), Some(Vec::new()));
    host.cfg.idle_timeout = Duration::from_secs(30);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    assert_eq!(raw.request_session().await.env.kind, Kind::SessionAccept);
    let started = tokio::time::Instant::now();
    let outbox = probe.outbox(0);
    let feeder = tokio::spawn(async move {
        let mut sent = 0u32;
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            if outbox.send(PathFrame::Done).await.is_err() {
                return sent;
            }
            sent += 1;
        }
    });
    let mut done = 0;
    let bye = loop {
        let rx = raw
            .chan
            .recv(Duration::from_secs(60), "frame")
            .await
            .unwrap()
            .unwrap();
        match rx.env.kind {
            Kind::CandidatesDone => done += 1,
            Kind::Bye => break decode_body::<messages::Bye>(&rx.env.body).unwrap(),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(bye.reason, bye::ORPHANED);
    assert_eq!(started.elapsed(), Duration::from_secs(30));
    assert!(done >= 2, "the outbox frames went out meanwhile: {done}");
    match task.await.unwrap().unwrap() {
        HostOutcome::Session { end, .. } => assert_eq!(end, SessionEnd::Idle),
        other => panic!("{other:?}"),
    }
    assert_eq!(live.count(), 0);
    assert!(feeder.await.unwrap() >= 2);
}

/// Design `direct` §8.2: [`LiveSession::transport`] is the policy of the
/// `SESSION_ACCEPT` as written, after every edit of it, never the host's
/// setting read again; a code this build does not know is `tor_only`.
#[tokio::test(start_paused = true)]
async fn the_session_transport_is_the_policy_of_the_accept_as_written() {
    type Edit = Option<fn(&mut messages::SessionAccept)>;
    let cases: [(&str, TransportPolicy, Edit, u8, TransportPolicy); 4] = [
        ("any", TransportPolicy::Any, None, 0, TransportPolicy::Any),
        (
            "tor_only",
            TransportPolicy::TorOnly,
            None,
            1,
            TransportPolicy::TorOnly,
        ),
        (
            "rewritten lan_only",
            TransportPolicy::Any,
            Some(|a| a.transport_policy = TransportPolicy::LanOnly.code()),
            2,
            TransportPolicy::LanOnly,
        ),
        (
            "an unknown code",
            TransportPolicy::Any,
            Some(|a| a.transport_policy = 0xEE),
            0xEE,
            TransportPolicy::TorOnly,
        ),
    ];
    for (name, setting, edit, code, expected) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let (mut host, _live, probe) = path_host(tmp.path(), None, None);
        host.cfg.transport = TransportKnob::fixed(setting);
        host.deps.edit_accept = edit;
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
        raw.hello_ack().await;
        let accept = raw.request_session().await;
        assert_eq!(accept.env.kind, Kind::SessionAccept, "{name}");
        let written = decode_body::<messages::SessionAccept>(&accept.env.body).unwrap();
        assert_eq!(written.transport_policy(), code, "{name}");
        ping_through(&mut raw, 1).await;
        assert_eq!(probe.opened()[0].transport, expected, "{name}");
        drop(raw);
        task.await.unwrap().unwrap();
    }
}

/// Design `direct` §8.2, §9.2 (the policy-source test, FSM half): an
/// unattended grant with `require_tor_only` on a host that allows direct
/// paths reaches the path exchange as `tor_only`, through the signed accept
/// alone; the same grant without it is `any`. The viewer's frames are still
/// handed on: refusing them is the direct host's part.
#[tokio::test]
async fn an_unattended_grant_that_requires_tor_reaches_the_path_as_tor_only() {
    use tornect_core::levels::FixedFacts;
    const PW: &str = "quiet verdant otter lantern zephyr";
    for (require_tor_only, expected) in [
        (true, TransportPolicy::TorOnly),
        (false, TransportPolicy::Any),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (mut host, client, _guard) =
            unattended_pair_edited(tmp.path(), PW, Arc::new(FixedFacts::linux()), |g| {
                g.require_tor_only = require_tor_only;
            });
        assert_eq!(host.cfg.transport.get(), TransportPolicy::Any);
        let probe = PathsProbe::install(
            &mut host,
            Arc::new(LiveSessions::new()),
            Some(PATH_INBOX),
            None,
        );
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let outcome = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            unattended_intent(PW, messages::mode::CONTROL, false),
        )
        .await
        .unwrap();
        let ClientOutcome::Session(mut session) = outcome else {
            panic!("{require_tor_only}: no session");
        };
        assert_eq!(session.transport_policy(), expected, "{require_tor_only}");
        session
            .send_candidates(&viewer_candidates(Some(messages::scope::SAME_SITE)))
            .await
            .unwrap();
        session.ping().await.unwrap();
        session.bye(bye::USER).await.unwrap();
        task.await.unwrap().unwrap();
        let opened = probe.opened();
        assert_eq!(opened.len(), 1, "{require_tor_only}");
        assert!(opened[0].unattended, "{require_tor_only}");
        assert_eq!(opened[0].transport, expected, "{require_tor_only}");
        assert_eq!(
            probe.received(0),
            [PathFrame::Candidates(viewer_candidates(Some(
                messages::scope::SAME_SITE
            )))],
            "{require_tor_only}"
        );
    }
}

/// Design `direct` §8.2: [`LiveSession::viewer_dir1`] says whether the
/// viewer's signed `HELLO` announced `dir1`, compared exactly.
#[tokio::test]
async fn the_viewers_dir1_reaches_the_path_from_its_signed_hello() {
    for (feats, expected) in [
        (vec![], false),
        (vec![messages::feats::DIR1], true),
        (vec![messages::feats::UA1, "dir10", "DIR1"], false),
        (vec![messages::feats::UA1, messages::feats::DIR1], true),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (host, _live, probe) = path_host(tmp.path(), None, None);
        let mut client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
        client
            .known
            .pin(host.identity.id(), "Desk of Bob", host_device_pk())
            .unwrap();
        client.cfg.feats = feats.iter().map(|f| (*f).to_owned()).collect();
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let outcome = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            Intent::Session,
        )
        .await
        .unwrap();
        let ClientOutcome::Session(session) = outcome else {
            panic!("{feats:?}: no session");
        };
        session.bye(bye::USER).await.unwrap();
        task.await.unwrap().unwrap();
        assert_eq!(probe.opened()[0].viewer_dir1, expected, "{feats:?}");
    }
}

/// The path record the probes of the end tests answer with: a LAN route and
/// a direct summary (names, a flag and a time).
fn lan_record() -> PathRecord {
    PathRecord {
        transport: Some(TransportKind::Lan),
        path: Some(PathSummary {
            outcome: "direct".into(),
            winner: Some("host".into()),
            ipv6: false,
            ms: 412,
            counts: None,
        }),
    }
}

/// [`path_host`] whose sink notes its calls in the probe's order and whose
/// probe answers [`lan_record`], with a recording audit.
fn ordered_path_host(
    tmp: &std::path::Path,
    panic_at_start: bool,
) -> (
    HostSide,
    Arc<LiveSessions>,
    Arc<PathsProbe>,
    Arc<RecordingAudit>,
) {
    let (mut host, live, probe) = path_host(tmp, Some(PATH_INBOX), Some(Vec::new()));
    *probe.record.lock().unwrap() = lan_record();
    host.deps.sessions = Arc::new(OrderedSink {
        live: live.clone(),
        order: probe.order.clone(),
        panic_at_start,
    });
    let audit = Arc::new(RecordingAudit::default());
    host.deps.audit = audit.clone();
    (host, live, probe, audit)
}

/// The `SessionEnded` the audit heard, as (detail, transport, path).
fn ended_with(
    audit: &RecordingAudit,
) -> Option<(String, Option<TransportKind>, Option<PathSummary>)> {
    audit.0.lock().unwrap().iter().find_map(|e| match e {
        AuditEvent::SessionEnded {
            detail,
            transport,
            path,
            ..
        } => Some((detail.clone(), *transport, path.clone())),
        _ => None,
    })
}

/// Design `direct` §8.2: the FSM reads the path exchange's outcome after the
/// session is over and before `on_end` (which ends the media it describes),
/// and the session's end line carries its route and summary.
#[tokio::test(start_paused = true)]
async fn the_path_outcome_is_read_before_on_end_and_recorded_with_the_end() {
    let tmp = tempfile::tempdir().unwrap();
    let (host, live, probe, audit) = ordered_path_host(tmp.path(), false);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    assert_eq!(raw.request_session().await.env.kind, Kind::SessionAccept);
    ping_through(&mut raw, 1).await;
    assert_eq!(probe.order(), ["on_start", "open"]);
    raw.chan
        .send(
            &messages::Bye {
                reason: bye::USER,
                detail: None,
            },
            None,
        )
        .await
        .unwrap();
    match task.await.unwrap().unwrap() {
        HostOutcome::Session { end, .. } => assert_eq!(end, SessionEnd::PeerBye(bye::USER)),
        other => panic!("{other:?}"),
    }
    assert_eq!(probe.order(), ["on_start", "open", "outcome", "on_end"]);
    assert_eq!(live.count(), 0);
    let record = lan_record();
    assert_eq!(
        ended_with(&audit),
        Some((
            format!("{:?}", SessionEnd::PeerBye(bye::USER)),
            record.transport,
            record.path
        ))
    );
}

/// Design `direct` §8.2, §8.5 `outcome()`: a viewer's `TOR_FALLBACK` is
/// heard by the path exchange the moment the FSM admits it, before the next
/// frame is read, so a `BYE` written right behind it in the same breath
/// cannot end the session, and have its outcome read, before the path knows
/// the viewer's reason. Heard with a full inbox too.
#[tokio::test(start_paused = true)]
async fn a_fallback_right_before_a_bye_is_heard_before_the_outcome_is_read() {
    for inbox in [Some(PATH_INBOX), Some(1), None] {
        let tmp = tempfile::tempdir().unwrap();
        let (mut host, live, probe) = path_host(tmp.path(), inbox, Some(Vec::new()));
        host.deps.sessions = Arc::new(OrderedSink {
            live: live.clone(),
            order: probe.order.clone(),
            panic_at_start: false,
        });
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
        raw.hello_ack().await;
        assert_eq!(raw.request_session().await.env.kind, Kind::SessionAccept);
        ping_through(&mut raw, 1).await;
        // A `CANDIDATES` first fills a one-frame inbox.
        raw.chan.send(&viewer_candidates(None), None).await.unwrap();
        raw.chan
            .send(
                &messages::TorFallback {
                    reason: Some(messages::fallback::QUIC),
                },
                None,
            )
            .await
            .unwrap();
        raw.chan
            .send(
                &messages::Bye {
                    reason: bye::USER,
                    detail: None,
                },
                None,
            )
            .await
            .unwrap();
        match task.await.unwrap().unwrap() {
            HostOutcome::Session { end, .. } => {
                assert_eq!(end, SessionEnd::PeerBye(bye::USER), "{inbox:?}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            probe.order(),
            ["on_start", "open", "heard", "heard", "outcome", "on_end"],
            "{inbox:?}"
        );
        let session_id = probe.opened()[0].session_id.clone();
        assert_eq!(
            probe.heard(),
            [
                (
                    session_id.clone(),
                    PathFrame::Candidates(viewer_candidates(None))
                ),
                (
                    session_id,
                    PathFrame::TorFallback(Some(messages::fallback::QUIC))
                ),
            ],
            "{inbox:?}"
        );
    }
}

/// Design `direct` §8.2, SLICE-B1 B1-4: a session task that is cancelled, or
/// whose sink panics in `on_start`, still reads the outcome before `on_end`
/// through its end guard, and its `aborted` line carries what the outcome
/// said. A sink that panics in `on_start` never gets a path opened.
#[tokio::test(start_paused = true)]
async fn an_unwound_session_reads_the_outcome_before_on_end() {
    // Cancelled while established.
    let tmp = tempfile::tempdir().unwrap();
    let (host, live, probe, audit) = ordered_path_host(tmp.path(), false);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    assert_eq!(raw.request_session().await.env.kind, Kind::SessionAccept);
    ping_through(&mut raw, 1).await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(probe.order(), ["on_start", "open", "outcome", "on_end"]);
    assert_eq!(live.count(), 0);
    let record = lan_record();
    assert_eq!(
        ended_with(&audit),
        Some(("aborted".to_owned(), record.transport, record.path))
    );
    drop(raw);

    // The sink panics in `on_start`.
    let tmp = tempfile::tempdir().unwrap();
    let (host, live, probe, audit) = ordered_path_host(tmp.path(), true);
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    assert_eq!(raw.request_session().await.env.kind, Kind::SessionAccept);
    assert!(task.await.unwrap_err().is_panic());
    assert_eq!(probe.order(), ["on_start", "outcome", "on_end"]);
    assert!(
        probe.opened().is_empty(),
        "no path for a session that never started"
    );
    assert_eq!(live.count(), 0);
    let record = lan_record();
    assert_eq!(
        ended_with(&audit),
        Some(("aborted".to_owned(), record.transport, record.path))
    );
}

/// Design `direct` §5.2 rule 1 (attended): no path is opened, and no
/// outcome read, for a session the person denied or whose popup timed out;
/// the viewer's frames after the refusal reach nothing.
#[tokio::test(start_paused = true)]
async fn no_path_is_opened_for_a_denied_or_timed_out_session() {
    for (name, script, reason) in [
        (
            "denied",
            SessionScript::Decide(SessionDecision::Deny),
            reject::DENIED,
        ),
        ("popup timeout", SessionScript::Hang, reject::POPUP_TIMEOUT),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let mut host = host_side(tmp.path(), HOST_SEED);
        let live = Arc::new(LiveSessions::new());
        host.deps.sessions = live.clone();
        host.deps.activity = live.clone();
        let probe =
            PathsProbe::install(&mut host, live.clone(), Some(PATH_INBOX), Some(Vec::new()));
        host.trusted
            .pin(DeviceIdentity::from_seed(&CLIENT_SEED).id(), "Paired")
            .unwrap();
        host.consent.push_session(script);
        let client = client_side(tmp.path(), host.identity.id(), CLIENT_SEED);
        client
            .known
            .pin(host.identity.id(), "Desk of Bob", host_device_pk())
            .unwrap();
        let (a, b) = pipe();
        let task = spawn_host(a, &host);
        let err = connect(
            b,
            &client.cfg,
            &client.identity,
            &client.deps,
            Intent::Session,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reason),
            "{name}: {err}"
        );
        assert!(
            matches!(
                task.await.unwrap().unwrap(),
                HostOutcome::SessionRejected { reason: r, .. } if r == reason
            ),
            "{name}"
        );
        assert!(probe.opened().is_empty(), "{name}: a path was opened");
        assert!(probe.order().is_empty(), "{name}: {:?}", probe.order());
        assert_eq!(live.count(), 0, "{name}");
    }
}

/// Design `direct` §5.2 rule 1 (unattended): no path is opened for a request
/// whose password failed or that the person at the host blocked in the
/// block window; one is, once, for the request that is accepted.
#[tokio::test]
async fn no_path_is_opened_for_a_failed_or_blocked_unattended_request() {
    const PW: &str = "quiet verdant otter lantern zephyr";
    struct Blocks;
    impl crate::consent::BlockWindow for Blocks {
        fn run<'a>(
            &'a self,
            _: u8,
            _: &'a crate::consent::GrantId,
            _: &'a str,
        ) -> BoxFuture<'a, BlockOutcome> {
            Box::pin(async { BlockOutcome::Blocked })
        }
    }
    // The wrong password.
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, client) = unattended_pair(tmp.path(), PW);
    let probe = PathsProbe::install(
        &mut host,
        Arc::new(LiveSessions::new()),
        Some(PATH_INBOX),
        Some(Vec::new()),
    );
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent("not the password at all", messages::mode::CONTROL, false),
    )
    .await
    .expect_err("a wrong password");
    assert!(matches!(err, HandshakeError::PasswordRefused), "{err}");
    assert!(task.await.unwrap().is_err());
    assert!(probe.opened().is_empty(), "a path after a failed password");
    assert!(probe.order().is_empty());

    // The right password, then the person at the host blocks.
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, client, _guard) = unattended_pair_edited(
        tmp.path(),
        PW,
        Arc::new(tornect_core::levels::FixedFacts::linux()),
        |_| {},
    );
    host.deps.block_window = Arc::new(Blocks);
    let probe = PathsProbe::install(
        &mut host,
        Arc::new(LiveSessions::new()),
        Some(PATH_INBOX),
        Some(Vec::new()),
    );
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let err = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await
    .expect_err("blocked");
    assert!(
        matches!(&err, HandshakeError::SessionRejected { reject } if reject.reason == reject::BLOCKED_BY_LOCAL_USER),
        "{err}"
    );
    task.await.unwrap().unwrap();
    assert!(probe.opened().is_empty(), "a path after a Block");
    assert!(probe.order().is_empty());

    // The control: the same pair, not blocked, opens exactly one path.
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, client, _guard) = unattended_pair_edited(
        tmp.path(),
        PW,
        Arc::new(tornect_core::levels::FixedFacts::linux()),
        |_| {},
    );
    let probe = PathsProbe::install(
        &mut host,
        Arc::new(LiveSessions::new()),
        Some(PATH_INBOX),
        Some(Vec::new()),
    );
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let outcome = connect(
        b,
        &client.cfg,
        &client.identity,
        &client.deps,
        unattended_intent(PW, messages::mode::CONTROL, false),
    )
    .await
    .unwrap();
    let ClientOutcome::Session(session) = outcome else {
        panic!("no session");
    };
    session.bye(bye::USER).await.unwrap();
    task.await.unwrap().unwrap();
    assert_eq!(probe.opened().len(), 1);
    assert!(probe.opened()[0].unattended);
    assert_eq!(probe.order(), ["open", "outcome"]);
}

/// Design `direct` §8.2, decision M1-86: the attended accept signs the knob
/// as it stands when the accept is built, so a bridge that Tor took while
/// the popup was open is signed `tor_only`, and the session's path sees it.
#[tokio::test(start_paused = true)]
async fn the_attended_accept_signs_the_knob_as_it_stands_at_the_accept() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut host, _live, probe) = path_host(tmp.path(), None, None);
    let knob = TransportKnob::new(&tornect_core::config::Network::default());
    host.cfg.transport = knob.clone();
    let popup = Arc::new(tokio::sync::Notify::new());
    let answer = Arc::new(tokio::sync::Notify::new());
    host.deps.consent = Arc::new(HeldPopup {
        opened: popup.clone(),
        answer: answer.clone(),
    });
    let (a, b) = pipe();
    let task = spawn_host(a, &host);
    let mut raw = RawClient::new(b, &host.identity, CLIENT_SEED);
    raw.hello_ack().await;
    let request = SessionRequest {
        caps: Caps::default(),
        unattended: None,
    };
    raw.chan.send(&request, Some(&raw.identity)).await.unwrap();
    popup.notified().await;
    assert_eq!(knob.get(), TransportPolicy::Any, "as the request found it");
    knob.set_bridged(true);
    answer.notify_one();
    let accept = raw.recv().await.unwrap();
    assert_eq!(accept.env.kind, Kind::SessionAccept);
    let written = decode_body::<messages::SessionAccept>(&accept.env.body).unwrap();
    assert_eq!(
        written.transport_policy(),
        TransportPolicy::TorOnly.code(),
        "the bridge rule, read at the accept"
    );
    ping_through(&mut raw, 1).await;
    assert_eq!(probe.opened()[0].transport, TransportPolicy::TorOnly);
    drop(raw);
    task.await.unwrap().unwrap();
}

/// Design `direct` §6.1, §8.2: the host's path frames reach the viewer as
/// events, `TOR_FALLBACK` with its reason (any `u32`; absent is `None`);
/// the viewer's frames leave as the golden bytes (`TOR_FALLBACK{}` = `A0`,
/// `TOR_FALLBACK{NO_PATH}` = `A1 00 04`, `CANDIDATES_DONE` = `A0`).
#[tokio::test(start_paused = true)]
async fn path_frames_reach_the_viewer_with_their_reasons_and_leave_as_golden_bytes() {
    let (mut session, mut host, _frozen, writes) = raw_client_session().await;
    assert_eq!(session.host_device_pk(), host_device_pk());
    assert!(!session.host_has(messages::feats::DIR1));
    host.send(&host_candidates(), None).await.unwrap();
    host.send(&messages::CandidatesDone {}, None).await.unwrap();
    for reason in [Some(messages::fallback::OFF), Some(300), None] {
        host.send(&messages::TorFallback { reason }, None)
            .await
            .unwrap();
    }
    let before = writes.load(Ordering::SeqCst);
    let mut events = Vec::new();
    while events.len() < 5 {
        session.event_ready().await.unwrap();
        if let Some(event) = session.take_event().unwrap() {
            events.push(event);
        }
    }
    assert_eq!(
        events,
        [
            SessionEvent::Candidates(host_candidates()),
            SessionEvent::CandidatesDone,
            SessionEvent::TorFallback(Some(messages::fallback::OFF)),
            SessionEvent::TorFallback(Some(300)),
            SessionEvent::TorFallback(None),
        ]
    );
    assert_eq!(writes.load(Ordering::SeqCst), before, "taking them wrote");
    assert!(!session.owes());

    session.send_tor_fallback(None).await.unwrap();
    session
        .send_tor_fallback(Some(messages::fallback::NO_PATH))
        .await
        .unwrap();
    session.send_candidates_done().await.unwrap();
    session.send_candidates(&host_candidates()).await.unwrap();
    let expected = [
        (Kind::TorFallback, vec![0xA0]),
        (Kind::TorFallback, vec![0xA1, 0x00, 0x04]),
        (Kind::CandidatesDone, vec![0xA0]),
        (Kind::Candidates, encode_body(&host_candidates())),
    ];
    for (kind, body) in expected {
        let rx = host
            .recv(Duration::from_secs(5), "a path frame")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx.env.kind, kind);
        assert_eq!(rx.env.body, body, "{kind}");
        assert!(rx.env.sig.is_none(), "path frames are unsigned");
    }
}

/// A host `CANDIDATES` of a bad shape is, on the viewer too, the unanswered
/// `E_BAD_LEN` body fault `take_event` returns without writing.
#[tokio::test(start_paused = true)]
async fn a_bad_candidates_shape_from_the_host_is_an_unanswered_body_fault() {
    for (name, body, what) in bad_candidates() {
        let (mut session, host, _frozen, writes) = raw_client_session().await;
        let msg_id = host.next_tx_id();
        let mut stream = host.into_stream();
        let env = Envelope::new(1, msg_id, Kind::Candidates, body);
        write_frame(&mut stream, &env.encode()).await.unwrap();
        let before = writes.load(Ordering::SeqCst);
        session.event_ready().await.unwrap();
        match session.take_event() {
            Err(HandshakeError::Violation { code, what: w }) => {
                assert_eq!((code, w), (codes::E_BAD_LEN, what), "{name}");
            }
            other => panic!("{name}: {other:?}"),
        }
        assert_eq!(writes.load(Ordering::SeqCst), before, "{name}: answered");
        drop(stream);
    }
}
