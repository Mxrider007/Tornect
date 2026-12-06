# Update check: Arti 0.45.0 to 0.49.0 (2026-12-05)

Research note for the "update the built-in Tor" task. Sections 1 to 10 were written before
the tree was changed; the update was then applied and checked on 2026-12-05 (section 11 has
what was run and what it printed). The answers below come from the crates.io API, the downloaded crate sources (0.45.0 and 0.49.0
side by side under `target/research-src/arti/src/`), Arti's CHANGELOG, the RustSec database
on disk, and a real `cargo` resolution of a scratch copy of every workspace manifest
(`target/research-src/arti/resolve/`, stub sources, the live `Cargo.lock` as the start).
No compiler was run (another agent holds the build): everything about "compiles" below
is read from source and is marked as such.

Sources used throughout (fetched 2026-12-05, client name `dependency-version-check/1.0`):

- crates.io API: `https://crates.io/api/v1/crates/<name>` for arti-client, tor-hsservice,
  tor-hscrypto, tor-cell, tor-proto, tor-persist, tor-llcrypto, tor-keymgr, tor-rtcompat,
  tor-dirmgr, tor-config, tor-ptmgr, safelog, fs-mistrust, arti, rusqlite, libsqlite3-sys,
  rustls, quinn, quinn-proto, humantime, curve25519-dalek, x25519-dalek, ed25519-dalek, rand;
  `https://crates.io/api/v1/crates/{futures-rustls/0.26.0,quinn/0.11.12,quinn-proto/0.11.19}/dependencies`.
- Crate sources: `https://static.crates.io/crates/<name>/<name>-<version>.crate` for every
  crate named above at 0.45.0 and 0.49.0, plus tor-key-forge, tor-guardmgr, tor-config-path,
  tor-error (0.45.0 and 0.49.0), safelog 0.9.1 / 0.10.2, fs-mistrust 0.15.1 / 0.16.2,
  libsqlite3-sys 0.40.0, rusqlite 0.42.0; metrics 0.24.6 and fslock-guard 0.9.2 from the
  cargo cache that the scratch `cargo fetch` filled.
- Arti CHANGELOG: `https://gitlab.torproject.org/api/v4/projects/tpo%2Fcore%2Farti/repository/files/CHANGELOG.md/raw?ref=main`
  (the `-/raw/main/CHANGELOG.md` URL answers 403 to automated clients; the API path serves
  the same file). The crate tarballs carry no CHANGELOG (only `tor-cell`/`tor-proto`/
  `tor-config` carry a `semver.md`). Release mapping, from crates.io `arti`: Arti 2.6.0 =
  arti-client 0.46.0, 2.7.0 = 0.47.0, 2.8.0 = 0.48.0, 2.9.0 = 0.49.0.
- RustSec: `~/.cargo/advisory-dbs/advisory-db-3157b0e258782691/` at commit
  `7720381ba9643c278c87f0a39c94c5e129d1522d` (2026-12-05 00:15 +0100), scanned with a
  read-only script against the live lock and the scratch locks (section 6).

## 1. Versions, dates, yanks, MSRV

| crate | live pin | latest stable (crates.io) | published | yanked (any version) | rust-version |
|---|---|---|---|---|---|
| arti-client | =0.45.0 | **0.49.0** | 2026-12-01 | none | 1.92 |
| tor-hsservice, tor-hscrypto, tor-cell, tor-proto, tor-persist, tor-llcrypto, tor-keymgr, tor-rtcompat (and tor-dirmgr, tor-config, tor-ptmgr) | =0.45.0 | **0.49.0** | 2026-12-01 | none | 1.92 |
| safelog | "0.9" (0.9.1 locked) | **0.10.2** | 2026-12-01 | none | 1.92 |
| fs-mistrust (transitive) | 0.15.1 | 0.16.2 | 2026-12-01 | none | 1.92 |

Intermediate releases: 0.46.0 2026-09-02 (MSRV 1.91), 0.47.0 2026-10-01, 0.48.0
2026-11-04 (both 1.92). Nothing newer than 0.49.0 exists (`max_stable_version` =
`newest_version` = 0.49.0 for every crate above). MSRV of 0.49: **1.92** (CHANGELOG 2.7.0
"The minimum supported Rust version (MSRV) has been increased to 1.92. (!4387)"); the
workspace declares 1.95 and the toolchain is 1.96, so no constraint. cargo's MSRV-aware
resolver reported "Locking ... to latest Rust 1.95 compatible versions" for every step below.

## 2. What the pins must become (resolved by cargo in the scratch copy)

Starting from the live manifests and lock, only `=0.45.0` to `=0.49.0`:

```
package `tornect-signal` depends on `arti-client` with feature `flowctl-cc` but `arti-client` does not have that feature.
```

The `flowctl-cc` and `counter-galois-onion` features were removed in 0.46 ("the
corresponding code is now always-on", CHANGELOG 2.6.0, #2667 / !4341; confirmed by the
`[features]` diff of `arti-client-0.49.0/Cargo.toml`). With `flowctl-cc` dropped from the
feature list the graph resolves. Required manifest changes:

| place | now | must be |
|---|---|---|
| `Cargo.toml` 83-86 `arti-client` | `=0.45.0`, features incl. `"flowctl-cc"` | `=0.49.0`, features `tokio, rustls, compression, static-sqlite, onion-service-service, onion-service-client, vanguards, pt-client` (drop `flowctl-cc`) |
| `Cargo.toml` 87-98 tor-hsservice, tor-hscrypto, tor-cell, tor-proto, tor-persist (`state-dir`), tor-llcrypto, tor-keymgr (`keymgr`), tor-rtcompat (`tokio`, `rustls`) | `=0.45.0` | `=0.49.0`, same features (all still exist: feature diffs of the 0.49 manifests) |
| `Cargo.toml` 99 `safelog` | `"0.9"` | `"0.10"` (0.10.2 resolves). Every 0.49 crate requires `safelog ^0.10.1`; left at 0.9, `HsId::display_unredacted()` (identity.rs 91, trait imported at identity.rs 26) would name the 0.9 trait, which tor-hscrypto 0.49 does not implement. Cargo itself keeps both copies, so this shows only at compile time |
| `crates/tornect-signal/Cargo.toml` 17 `tor-pow` | `arti-client/hs-pow-full`, `tor-hsservice/hs-pow-full` | unchanged (both features exist in 0.49; `hs-pow-full` is still `__is_experimental` at the arti-client level, so the exact pin stays mandatory) |
| comments `Cargo.toml` 80 ("tor-ptmgr 0.45.0"), `crates/tornect-signal/Cargo.toml` 14 ("=0.45.0") | | refresh |

Lock: `cargo update -p arti-client --precise 0.49.0` alone moves every tor-* crate to 0.49.0
but **keeps rusqlite 0.39.0 / libsqlite3-sys 0.37.0** (0.39 is inside tor-dirmgr 0.49's
`>=0.36.0, <0.43.0`). A second, explicit `cargo update -p rusqlite` is needed; it resolved
to rusqlite **0.42.0** with libsqlite3-sys **0.40.0** (plus hashlink 0.12.2, rsqlite-vfs
0.2.0, sqlite-wasm-rs 0.6.3, the last two wasm-only). rusqlite 0.43.0 (2026-11-15) exists
but is outside tor-dirmgr's range.

Resulting lock diff against the live lock (rusqlite step included): 837 to 846 packages.
New crate names: `metrics` 0.24.6 and `rapidhash` 4.5.1 (tor-proto), `polyval` 0.7.3
(tor-proto, the always-on CGO relay crypto), `shake` 0.1.0 and `sponge-cursor` 0.1.0
(tor-llcrypto, k12, sha3), `strobe-rs` 0.13.0 (ed25519-dalek 3's `batch`, which
tor-llcrypto enables). Removed: `merlin`, `tor-rtmock`, `tracing-test(-macro)`,
`assert_matches`, `priority-queue`. Licences: all MIT and/or Apache-2.0, x25519-dalek 3.0.0
BSD-3-Clause, libsqlite3-sys/rusqlite MIT, all on `deny.toml`'s allow list. Notable
moves: x25519-dalek 2.0.1 to 3.0.0, sha2 0.11.0 to 0.11.3, rand 0.10.2 to 0.10.4,
fs-mistrust 0.15.1 to 0.16.2, equix 0.7.1 to 0.8.2, hashx 0.9.1 to 0.10.1, tokio stays
1.54.1 (tor-rtcompat 0.49 requires `^1.54.1`; the workspace's `"1.53.1"` is a caret
requirement, satisfied). No `aws-lc-rs`/`aws-lc-sys` anywhere in the lock (`grep -c` 0);
`ring` 0.17.14 unchanged.

`metrics` is a facade: tor-proto 0.49 registers circuit counters
(`tor-proto-0.49.0/src/circuit/metrics.rs` 58-66, relay code), and with no recorder
installed every macro goes to `NoopRecorder` (`metrics-0.24.6/src/recorder/mod.rs` 223-238).
Tornect installs none, so nothing is collected or exported (no-telemetry rule holds).

Workspace pin to fix on the side: `rand = "=0.10.2"` (Cargo.toml) is used by no member
(grep of every member manifest), which is why it did not conflict; every 0.49 tor-* crate
requires `rand ^0.10.3`, so a member that ever took `rand.workspace = true` would fail to
resolve. Bump it to `=0.10.4` (2026-11-15, not yanked, rust-version 1.85) or delete it.

## 3. Breaking changes that touch symbols Tornect uses

Every Arti symbol Tornect names was grepped (`arti_client::`, `tor_hsservice::`,
`tor_hscrypto::`, `tor_cell::`, `tor_proto::`, `tor_persist::`, `tor_llcrypto::`,
`tor_keymgr::`, `tor_rtcompat::`, `safelog::`, `fs_mistrust`; files:
`crates/tornect-signal/src/tor/{mod,config,bridges,node,identity,listener}.rs`,
`src/transcript.rs` test, `tornect-core/src/telemetry.rs` target names) and checked against
the 0.49.0 source. **One real API break** (tor-cell `Begin`, 0.49, !4421; CHANGELOG 2.9.0
"Breaking changes": "This will affect `arti-client` users who implement onion services via
`TorClient`"), plus the two manifest breaks of section 2.

### 3.1 `tor_cell::relaycell::msg::Begin` (0.49)

New source, `tor-cell-0.49.0/src/relaycell/msg.rs`:

```rust
// 226
pub fn new<F>(addr: EncodedBeginAddr, port: NonZero<u16>, flags: F) -> Self
where
    F: Into<BeginFlags>,
// 248
pub fn port(&self) -> NonZero<u16> {
// 243
pub fn addr(&self) -> &EncodedBeginAddr {
// 411-422 (BeginAddr): pub fn empty() -> Self ; pub fn encode(&self) -> EncodedBeginAddr
```

`tor-cell-0.49.0/semver.md`: "`Begin::new()` takes a non-zero port", "`Begin::port()`
returns a non-zero port", "takes an `EncodedBeginAddr` rather than a `&str`", "returns
`Self` rather than `Result<Self>`". Decoding now rejects port 0 itself
(`BeginAddrPort::take_from`, msg.rs 285-326: `"port in begin cell is zero"`).

| our code | breaks how | change |
|---|---|---|
| `listener.rs` 742 `SERVED_PORTS.contains(&begin.port())` | `&NonZero<u16>` vs `[u16; 3]` | `SERVED_PORTS.contains(&begin.port().get())` |
| `listener.rs` 743 `Some(begin.port())` | returns `Option<u16>` | `Some(begin.port().get())` |
| `listener.rs` 1137 (test) `Begin::new("", port, flags).unwrap()` | `&str` arg, `Result` gone | `Begin::new(BeginAddr::empty().encode(), NonZero::new(port).expect("non-zero"), flags)` with `tor_cell::relaycell::msg::BeginAddr` and `std::num::NonZero` |
| `listener.rs` 1151 (test) `for port in 0..=u16::MAX` | `begin(0)` cannot be built | `1..=u16::MAX`; port 0 is now refused inside Arti's cell decoder before it reaches `admitted_port` (what tor-proto then does with the circuit is NOT verified here) |

`BeginFlags::from(u32)` (1136), `BeginDir::default()` (1159; `empty_body!` still derives
`Default`, msg.rs 1583), `Resolve::new(&str)` (1162; msg.rs 1307) are unchanged.

### 3.2 Checked and unchanged (0.45 to 0.49 source diff empty or additive)

- `tor_proto::stream::IncomingStreamRequest::{Begin, BeginDir, Resolve}` (`tor-proto-0.49.0/src/stream/incoming.rs` 197-204);
  `tor_proto::Error::{EndReceived(EndReason), CircuitClosed}` and `impl From<Error> for std::io::Error`
  (`src/util/err.rs` 124, 156, 264; file identical to 0.45). `peer_closed` (listener.rs 935-938) and its test (985-988) unaffected.
- `arti_client::DataStream` (re-export `lib.rs` 74), tokio `AsyncRead`/`AsyncWrite` impls
  (`tor-proto-0.49.0/src/client/stream/data.rs` 735); only `trace!(onionperf = true, ...)` events added.
- `tor_hsservice`: `RendRequest::accept`, `StreamRequest::{request, accept, reject, shutdown_circuit}` (`req.rs` byte-identical),
  `status::{OnionServiceStatus, Problem, State}` (`status.rs` differs by one `cfg` line), `config.rs` identical
  (`OnionServiceConfigBuilder::{nickname, num_intro_points, rate_limit_at_intro, max_concurrent_streams_per_circuit, pow_rend_queue_depth, enable_pow}`,
  `TokenBucketConfig::new`), `HsNickname`, `HsIdKeypairSpecifier`, `HsIdPublicKeySpecifier`,
  `RunningOnionService::{onion_address, status, status_events}`. Removed in 0.48: the deprecated
  `onion_name()` (Tornect uses `onion_address()`, node.rs 525).
- `tor_hscrypto::pk::{HsId, HsIdKey, HsIdKeypair}`: `pk.rs` differs only in a test line.
- `tor_llcrypto::pk::ed25519::ExpandedKeypair::{from_secret_key_bytes, public, sign}`
  (`pk/ed25519.rs` 213, 177, 186), `Signature::{to_bytes, from_bytes}` (116-122): bodies identical; underneath, dalek moved
  (section 5).
- `tor_keymgr::{ArtiNativeKeystore::from_path_and_mistrust, KeyMgrBuilder, KeyMgr::{get, insert, list_matching, remove_entry}, KeyPathPattern, KeystoreSelector}`
  (`mgr.rs` 168, 350, 405, 435; `keystore/arti.rs` 73): `keystore/arti.rs` identical; only `get_or_insert_default` refactors and the removed `ctor-keystore` feature (unused here).
- `tor_persist::state_dir::{StateDirectory::new, acquire_instance, InstanceStateHandle::purge, InstanceIdentity, LockFileGuard}`,
  `tor_persist::{Error, ErrorSource::AlreadyLocked}`: `state_dir.rs` differs in two doc lines; `LockFileGuard` is `fslock_guard::LockFileGuard` 0.9.2 (`try_lock` signature unchanged, fslock-guard 0.9.2 `src/lib.rs` 122).
- `tor_rtcompat::tokio::TokioRustlsRuntime::current()` (`tokio.rs` 207). Still "The application is responsible for calling `CryptoProvider::install_default()`" (`impls/rustls.rs` 34), so `install_crypto_provider` stays. `Runtime` now also requires `JoinSetProvider` (CHANGELOG 2.8.0), implemented by Arti's runtimes; no Tornect impact.
- `arti_client`: `TorClient::with_runtime(..).config(..).bootstrap_behavior(..).create_unbootstrapped_async()`, `bootstrap`, `bootstrap_status`, `bootstrap_events`,
  `launch_onion_service`, `connect_with_prefs`, `StreamPrefs::{new, connect_to_onion_services, set_isolation}`, `IsolationToken::new`, `status::{BootstrapStatus, BlockageKind}` (`status.rs` identical),
  `config::{TorClientConfigBuilder, BoolOrAuto, BridgeConfigBuilder, CfgPath, pt::TransportConfigBuilder, onion_service::*}`, `TorClientConfig::{fs_mistrust, keystore}`:
  the source diff (`address.rs`, `client.rs`, `config.rs`, `err.rs`, `lib.rs`) only adds `StreamPrefs::{connect_to_local_addrs, resolve_local_addrs}`, `allow_resolving_local_addrs`, `ErrorDetail::NoRoutableAddress`.
  Bridge-line parsing (`tor-guardmgr` `bridge/`) and `tor-ptmgr` config are unchanged (only `guard.rs`, `sample.rs`, `lib.rs` of tor-guardmgr and a TODO in tor-ptmgr differ).
- `ErrorKind` variants matched in `tor/mod.rs` 74-104: all 19 present in `tor-error-0.49.0/src/lib.rs`; the enum only gained `Hash` and `strum::IntoStaticStr` derives.
- `safelog::DisplayRedacted` / `display_unredacted`: same API in 0.10.2 (diff adds one forwarding `debug_redacted` impl); the change is the major version only (section 2).
- Telemetry targets `tor_proto::channel`, `arti_client` (`tornect-core/src/telemetry.rs` 723-724) still exist.

Doc comments that cite 0.45 file:line and need refreshing when the update is made:
`identity.rs` 46, 140, 215; `listener.rs` 15, 20, 37, 50-70, 104, 110, 117-120, 180. In
particular `pow/v1.rs` changed in 0.49 (#2746, !4575): the queue now inserts first and then
drops `pop_first()` when `len > pow_rend_queue_depth` (`tor-hsservice-0.49.0/src/pow/v1.rs`
1182-1192), so a full queue drops the minimum of queue-plus-newcomer (previously it evicted
before inserting, which could evict a low-effort request for an even lower one).
`node.rs` 688-698 (muted teardown panic) still applies: the PoW manager still runs
`spawn_blocking` threads that `reenter_block_on(runtime.sleep(..))` (`pow/v1.rs` 948, 965, 1251).

## 4. On-disk state, cache and keystore (the onion identity key is the Tornect ID)

Read from source; **not executed** (no 0.49 binary was built against an existing
`TORNECT_HOME`).

- **Keystore** (`<state>/arti/keystore/hss/<nickname>/ks_hs_id.ed25519_expanded_private`):
  the writer and reader are unchanged. `tor-keymgr` `keystore/arti.rs` is identical between
  0.45.0 and 0.49.0; `tor-key-forge` src differs only by an added `public_raw()` accessor
  (`macros.rs` 288-300) and a test; its OpenSSH codec dependency stays `ssh-key-fork-arti`
  `0.6.7`; `ExpandedKeypair::{to,from}_secret_key_bytes` are byte-identical (0.49
  `pk/ed25519.rs` 200-224). The stored 64 bytes therefore decode to the same scalar and
  nonce prefix, and the public key (scalar times the base point, now computed by
  curve25519-dalek 5.1.0 instead of 4.1.3) is the same point.
- Tornect does not trust that blindly: `install_identity_key` (identity.rs 142-175)
  compares the stored key's `HsId` with the one derived from tornect-core's seed and refuses
  a mismatch, and `publish_with_limits` (node.rs 525-534) refuses to run if Arti's published
  address differs from `identity.id()` (`SignalError::IdentityMismatch`). The Tornect ID's
  source of truth is tornect-core's own seed file, which this update does not touch; Arti
  holds a copy. Worst case of an Arti format change is a refusal to host, never a changed or
  lost ID.
- **No migration**: the CHANGELOG sections 2.6.0-2.9.0 contain no keystore, state-dir or
  schema migration (searched for keystore, state dir, migrat, schema). The directory cache's
  SQLite schema is untouched (`tor-dirmgr` `storage/sqlite.rs` diff is only saturating time
  arithmetic; `SCHEMA_VERSION` / `readable_by` logic unchanged). tor-persist `state_dir.rs`
  differs in doc lines only; guard state (`tor-guardmgr` `sample.rs`) changes logging and
  inconsistency handling, not the serialized form.
- **New on-disk paths/behaviour**:
  - 0.48 (#2065, !4486): at launch, if the keystore has no identity key for the nickname,
    Arti now deletes that nickname's leftover blinded/descriptor-signing keys before
    generating a new identity (`tor-hsservice-0.49.0/src/lib.rs` 602-627, 757-771). Tornect
    always installs its key before launch, so this does not fire; it matches what
    `forget_identity` already does.
  - 0.48 (#2760, !4478): `hss/<nickname>/bad_hsdescs/` is created at every launch
    (`lib.rs` 369-371), and a descriptor an HsDir rejects with HTTP 400 is written to
    `bad_hsdescs/current` (`publish/reactor.rs` 1835-1843, 1935-1972). That is the public,
    already-uploaded descriptor. `forget_identity` purges the whole `hss/<nickname>/`
    instance directory, so it is covered.
  - 0.49 (#2792, !4541): PoW replay logs are deleted as their seed expires
    (`replay.rs` `ReplayLog::delete`, `pow/v1.rs` `remove_verifier`); file format unchanged.
- **Downgrade**: not studied. A tree that went to 0.49 and back to 0.45 is not a supported path.

## 5. Crypto alignment (RUSTSEC-2026-0620)

tor-llcrypto 0.49.0 `Cargo.toml`: `curve25519-dalek "5.0"`, `ed25519-dalek "3.0"` (features
`batch`, `hazmat`), `x25519-dalek "3.0.0"` (`static_secrets`), `sha2 "0.11.1"`,
`digest "0.11.3"`, `rand "0.10.3"`, `rand_core "0.10.1"`, `signature "3"`. Resolved:
curve25519-dalek **5.1.0** (patched), ed25519-dalek **3.0.0** (the same copy tornect-core
uses), x25519-dalek **3.0.0**. `cargo tree -e normal --target all -i curve25519-dalek@4.1.3`
now shows only **opaque-ke 4.0.1 and voprf 0.5.0**. ed25519-dalek 2.2.0 remains as a lock
entry under opaque-ke 4.0.1, but `cargo tree -e all --target all -i ed25519-dalek@2.2.0`
prints nothing (no compiled edge). The `RUSTSEC-2026-0620` ignore and the xtask nightly
guards therefore stay, for opaque-ke/voprf only. `deny.toml`'s `[bans]` preconditions still
hold in the new graph: elliptic-curve is reached only from opaque-ke and voprf,
crypto-bigint only from elliptic-curve.

## 6. SQLite (RUSTSEC-2026-0459) and the other advisories

- tor-dirmgr 0.49.0: `rusqlite ">=0.36.0, <0.43.0"` (features `time`); `static` =
  `rusqlite/bundled` (`tor-dirmgr-0.49.0/Cargo.toml` features 65-68); arti-client
  `static-sqlite` = `tor-dirmgr/static`. CHANGELOG 2.9.0: "Allow use of rusqlite 0.42, for
  projects affected by CVE-2026-119375. (!4678)".
- With `cargo update -p rusqlite`: rusqlite **0.42.0** (2026-11-11, rust-version 1.89.0),
  libsqlite3-sys **0.40.0** (2026-11-11, rust-version 1.88.0) with feature `bundled`
  (`cargo tree -i libsqlite3-sys -e features`: bundled via rusqlite/bundled via
  tor-dirmgr/static via arti-client/static-sqlite). Bundled SQLite **3.54.1**
  (`libsqlite3-sys-0.40.0/sqlite3/sqlite3.h` 149: `#define SQLITE_VERSION "3.54.1"`,
  source id 2026-10-16). RUSTSEC-2026-0459 lists `patched = [">= 0.39.0"]`
  (`crates/libsqlite3-sys/RUSTSEC-2026-0459.md`), so it is **cleared**, and the `deny.toml`
  ignore can go. Build requirement unchanged: `bundled` = `cc` + prebuilt bindings, no
  bindgen/libclang (libsqlite3-sys 0.40.0 `[features]`; build deps `cc`, `pkg-config`, `vcpkg`).
- Without the explicit rusqlite step the lock keeps libsqlite3-sys 0.37.0 (SQLite 3.51.3)
  and the advisory stays (verified: scan of `resolve/Cargo.lock.minimal`).

Advisory scan (every locked package against every non-withdrawn advisory in the database):

| lock | hits |
|---|---|
| live (Arti 0.45) | RUSTSEC-2023-0071 rsa 0.9.10; -2024-0436 paste; -2025-0141 bincode; -2026-0192 ttf-parser; -0370/-0371/-0372 zvariant, zbus_names, zvariant_derive; -0387 crypto-bigint; **-0459 libsqlite3-sys 0.37.0**; -0542 humantime; -0543 chrono; -0620 curve25519-dalek 4.1.3 |
| Arti 0.49, rusqlite left at 0.39 | identical to the live lock |
| Arti 0.49 + rusqlite 0.42 | the same **minus RUSTSEC-2026-0459**. Nothing new opened |

RUSTSEC-2023-0071 (rsa 0.9.10, still a dependency of tor-llcrypto/tor-key-forge 0.49 via
`rsa "0.9.10"`), -0542 (humantime) and -0620 (opaque-ke/voprf copy) stay. bincode and chrono
are not Arti's (chrono comes via zxcvbn; bincode has no compiled edge) and are unchanged.

**humantime is still required**: `humantime "2"` in arti-client, tor-dirmgr, tor-hsservice,
tor-keymgr, tor-hscrypto 0.49.0, and `humantime-serde "1.1.1"` in arti-client and
tor-dirmgr. Tornect's own code does not use it (grep). The RUSTSEC-2026-0542 ignore stays.

Security fixes Arti shipped between 0.45 and 0.49 (from the CHANGELOG; TROVE ids as
published): 2.7.0: half-stream memory and "dropped cells" side channel (high, TROVE-2026-047),
consensus and consensus-diff decompression memory (medium, -028, -029), over-strict
consensus parser (medium, -048), no timeout on directory HTTP headers (medium, -046),
local addresses in RESOLVED (medium, -044), PoW control-loop panic on huge effort (low,
-068), onion-service integer underflow (low, -063), LZMA dictionary cap 16 MiB (low, -045).
2.8.0: panic on bridges with conflicting IDs (low, -070), PoW services uploading
descriptors excessively (low, -069), hs_ntor defence-in-depth, rustls 0.23.46 /
rustls-webpki / constant-time RUSTSECs in Arti's own lock (the CHANGELOG prints "0.23.64",
a transposition: crates.io has no rustls 0.23.64, and the advisories that entry cites,
RUSTSEC-2026-0346 to -0349, are patched in `>= 0.23.46`, the release of 2026-10-14).
2.9.0: dirmgr panic on consensus validity times (-073), curve25519-dalek RUSTSEC-2026-0620, secmem-proc RUSTSEC-2026-0591
(the `arti` binary's dependency; `secmem-proc` is in neither Tornect lock).

## 7. rustls range

- tor-rtcompat 0.49.0, feature `rustls`: `rustls-dont-use` = package `rustls`
  `"0.23.46"`, `default-features = false` (`Cargo.toml` 187-191), `futures-rustls "0.26.0"`
  (features `tls12`, `logging`, no defaults), `rustls-webpki "0.103.16"`.
  futures-rustls 0.26.0 requires `rustls ^0.23` (no defaults, `std`).
- quinn 0.11.12 and quinn-proto 0.11.19: `rustls ^0.23.5` (no defaults, `std`); quinn-proto's
  `aws-lc-rs` is optional and not enabled (`rustls-ring`).
- Common range: **`>=0.23.46, <0.24.0`**. Latest 0.23.x: **0.23.48** (2026-12-03;
  0.23.47 2026-12-02; neither yanked; rust-version 1.71). Resolved in the scratch copy with
  the workspace pin at `=0.23.48`: `Updating rustls v0.23.46 -> v0.23.48`, no other package
  moved, no aws-lc in the lock, no rustls advisory (`resolve/Cargo.lock.rustls-0.23.48`).
  The rustls features in the graph are `ring`, `std`, `tls12`, `logging`, `log` (no
  `aws_lc_rs`), so ring stays the only provider.
- The current pin `=0.23.46` is exactly Arti 0.49's floor, so it must not go lower; it
  clears every rustls advisory in the database (RUSTSEC-2026-0346..0349 patched `>= 0.23.46`).

## 8. New defaults and network behaviour, 0.45 to 0.49

- Congestion control (`flowctl-cc`) and Counter Galois Onion relay crypto are always on
  (0.46, #2667). Previously Tornect enabled `flowctl-cc` explicitly; CGO is new to the
  build (`polyval`, `aes`/`ctr` in tor-proto). Clients now close a circuit when congestion
  control was requested and the reply lacks it (#2670).
- Directory: authority `bastet` removed, `sekhmet` added, `maatuska` address changed,
  fallback list refreshed (2.9.0); legacy family lists no longer parsed; client network
  documents go through the new `parse2` parsers (#2848, !4648); longer timeout for directory
  downloads (#2838); timeout on directory HTTP headers (2.7.0).
- Guards: "pathbias-lite" thresholds relaxed (2.7.0, !4426); in 0.49 `DISABLE_THRESHOLD`
  is 2.0, i.e. path bias never disables a guard, and the warn threshold is 0.91
  (`tor-guardmgr-0.49.0/src/guard.rs` 768-790).
- Exit connections: `localhost`, private, link-local, CGNAT, unspecified, broadcast and
  multicast targets are refused unless the new `StreamPrefs::connect_to_local_addrs`
  allows it (`arti-client-0.49.0/src/address.rs` 304-327, 462-544); `.onion` targets count
  as reachable (`Host::Onion(_) => true`), so Tornect's onion-only connects are unaffected.
- Onion service: PoW queue eviction fix (section 3.2), replay logs deleted on expiry,
  rejected-descriptor dump directory, key clean-up on identity removal (section 4).
- Pluggable transports / bridges: no change to bridge-line parsing or the transport config;
  tor-ptmgr has a new TODO that its reactor does not update the running list on
  reconfigure (#2634; Tornect never reconfigures a running client, each ladder rung is a
  fresh client). Vanguards, conflux: no entries in 0.46-0.49.
- `arti` binary only: `keymgr` and `ctor-keystore` features deprecated, `flowctl-cc` no
  longer default; arti-client removed `ctor-keystore` and `accel-sha1-asm`, tor-llcrypto
  `with-sha1-asm` (none used here). CTor keystores are now compiled in with
  `onion-service-service` but only used when configured (`client.rs` 349-363); Tornect
  configures none.

## 9. Recommendation

| crate | from | to | take | why |
|---|---|---|---|---|
| arti-client (features minus `flowctl-cc`) | =0.45.0 | =0.49.0 | yes | Security fixes of 2.7-2.9; first release allowing the fixed SQLite; Arti's dalek 5.1.0 |
| tor-hsservice, tor-hscrypto, tor-cell, tor-proto, tor-persist (`state-dir`), tor-llcrypto, tor-keymgr (`keymgr`), tor-rtcompat (`tokio`, `rustls`) | =0.45.0 | =0.49.0 | yes | must equal arti-client's version |
| safelog | 0.9 | 0.10 (0.10.2) | yes | required by every 0.49 crate; else `display_unredacted` does not compile |
| rusqlite / libsqlite3-sys (lock only) | 0.39.0 / 0.37.0 | 0.42.0 / 0.40.0 (SQLite 3.54.1) | yes | clears RUSTSEC-2026-0459; needs its own `cargo update -p rusqlite` |
| rustls | =0.23.46 | =0.23.48 possible | no (not with this update) | 0.23.46 is Arti's floor and advisory-free; 0.23.48 is 2 days old; resolution proven, take separately if wanted |
| rand (workspace pin, unused) | =0.10.2 | =0.10.4 | yes (hygiene) | the graph needs >= 0.10.3 |

Overall: **take**. The code change is four lines in `listener.rs` (two in `admitted_port`,
two in its test) plus manifests, lock and comment/citation refreshes; then remove the
RUSTSEC-2026-0459 ignore in `deny.toml` and update its RUSTSEC-2026-0620 comment (Arti no
longer holds 4.1.3).

## 10. Risks and what was NOT verified

- NOT compiled: no `cargo check`/`test` of the updated tree was run (the build is held by
  another agent). The break list comes from reading the 0.49 source; a compile may surface
  inference or lint fallout not seen here (for example new `#[non_exhaustive]` passthrough in
  tor-config derived builders, 2.8.0, which affects struct literals Tornect does not use).
- NOT executed: loading an existing 0.45 state/keystore with 0.49 and publishing the same
  address. Recipe: with a `TORNECT_HOME` that hosted under 0.45 (e.g.
  `target/tornect-test/h1`), run `tornect id`, then `tornect host` on the 0.49 build and
  check that the "onion service launched" line shows the same address and no
  `IdentityMismatch`/keystore error; then `connect` from `h2`; then
  `cargo test -p tornect-signal --test live -- --ignored`.
- NOT verified: that tor-dirmgr 0.49 builds and runs against rusqlite 0.42 (Arti declares it,
  !4678; not exercised here).
- NOT verified: what tor-proto does with a decode failure of an incoming BEGIN (port 0) on a
  rendezvous circuit.
- Behaviour risk: the always-on CGO and congestion-control paths and the new `parse2`
  directory parsers are new code on Tornect's critical path; the live Tor test and the
  slice demo must be rerun before tagging.
- `hs-pow-full` stays experimental at the arti-client level; any future update must again be
  an exact pin.
- The Windows/macOS behaviour of the new code is NEEDS-DEVICE as before (only Linux runs here).
- The upstream CHANGELOG had to be read through GitLab's API URL; the raw URL returns 403.

## 11. Applied and checked (2026-12-05)

The recommendation of section 9 was taken as written, except rustls (left at `=0.23.46`,
as recommended). Commits on `release/v0.1.0-slice.3`: `92d124ec` (pins, lock, the
`Begin` port, citations, `deny.toml`, xtask's ignore list), `5d44dbe3` (pin-project-lite
0.2.19: 0.2.14 to 0.2.18 were yanked on 2026-12-02 and cargo-deny's `yanked = "deny"`
failed the gate on 0.2.17; not Arti's, but the gate is red without it), `25ecb121` (the
live test fix below), `d5b68365` (`fuzz/Cargo.lock` re-seeded from the workspace lock),
then the documents. Nothing compiled differently from section 3: the four `listener.rs`
lines were the only code change for the new API; `safelog` 0.10 needed none.

Checks, all on this VM (outputs in `target/tmp/logs/upg-*.log`):

- `cargo clippy --workspace --all-targets -- -D warnings`: finished, no warning (after the
  Arti commit and again after pin-project-lite). `cargo fmt --all -- --check`: clean.
- `cargo clippy --target x86_64-pc-windows-gnullvm --workspace --all-targets -- -D warnings`
  (llvm-mingw 20260908): finished, no warning; `libsqlite3-sys` 0.40.0 built for the target.
- `cargo xtask verify`: `verify: all gates green` (cargo deny with the database
  `7720381ba964` of 2026-12-04 23:15 UTC: `advisories ok, bans ok, licenses ok, sources ok`;
  tests: `tornect` 937, `tornect_signal` 341, `xtask` 87 passed, none failed, the live
  tests ignored; `cargo doc` with `-D warnings` ok).
- `cargo test --workspace -- tor::`: 17 + 46 passed (the app's and tornect-signal's).
- cargo-deny without the RUSTSEC-2026-0459 ignore: passes; `cargo tree -i libsqlite3-sys`:
  `libsqlite3-sys v0.40.0 <- rusqlite v0.42.0 <- tor-dirmgr v0.49.0 <- arti-client v0.49.0`;
  `~/.cargo/registry/src/*/libsqlite3-sys-0.40.0/sqlite3/sqlite3.h` 149:
  `#define SQLITE_VERSION "3.54.1"`. No ignore went unmatched (no `advisory-not-detected`).
- The upgrade (the check that matters): a fresh home made by the slice.2 release binary
  (`target/dist/stage/tornect-0.1.0-linux-x86_64/tornect`, SHA-256 `fa51e7d6…628f`, the one
  in the published zip): `id` printed `xysgchhgolydk2uqmzoeamfjjfujlmjwhsnl4paa4rh7as253bimr4id.onion`;
  its `host --capture test-card` became reachable, answered a ping from a second 0.45 home
  (`PING OK n=3 min/avg/max=661.1/663.1/665.9 ms`) and was stopped with Ctrl-C. Then the
  0.49 build on the same home: `id` printed the same ID and the same device ID; `host`
  bootstrapped from 0.45's directory cache in about 1.5 s and printed
  `Tornect ID: xysgchhg…r4id.onion` / `REACHABLE` about 9 s after launch (no
  `IdentityMismatch`, no keystore error); a ping from the second home, now also on 0.49,
  `PING OK n=3 min/avg/max=525.4/646.8/868.3 ms`; a ping from a third home with the
  slice.2 binary (old client, new host) `PING OK n=3 min/avg/max=728.2/730.2/731.4 ms`.
  The identity key file and both seeds have the same SHA-256 before and after; the only
  new paths are one consensus blob and the empty `state/arti/hss/<nickname>/bad_hsdescs/`
  (section 4). The live test's own homes (`target/tornect-test/live/`, written by 0.45
  in August) also published the same address under 0.49.
- Fresh homes on 0.49: `host --capture test-card` printed
  `Tornect ID: r67f4bpbv5dwekanekvw3dew4hvmsdlj5div4mzlx3vn4y26jhtnotad.onion` and
  `REACHABLE` 40 s after launch (cold bootstrap 28 s); `ping --count 3` from a second fresh
  home: `connected in 9.0 s`, `PING OK n=3 min/avg/max=828.2/854.3/888.6 ms`.
- Live tests (`cargo test --workspace -- --ignored --exact live_tor_roundtrip
  live_session_ports live_rendezvous_backpressure --nocapture --test-threads=1`; the
  broader filter `--ignored live` would also start the polkit, portal and systemd tests
  that wait for a person, and the three share one pair of homes, hence one thread):
  the first run failed `live_rendezvous_backpressure` (`Error: Stream not connected` for
  the last client) and passed the other two; a rerun of that test passed. Cause, from
  `tor-proto-0.49.0/src/stream/raw.rs` 64-75 and `client/stream/data.rs` 1193: a stream
  whose circuit goes away before its END arrives reads `NotConnected`, and the test's host
  task dropped the listener (aborting every circuit task) right after dropping the last
  stream. The test now keeps the listener until every client has read its EOF; after
  that, all three passed (`test result: ok. 3 passed; 0 failed`, 85 s). Tornect's own
  sessions are not affected the same way: a running host keeps its listener and lets a
  circuit idle out after its streams close; on host shutdown a viewer may read the
  teardown as an error rather than EOF, as with 0.45.

Still not verified: Windows and macOS at run time (NEEDS-DEVICE as before); the bridge
ladder with `lyrebird` (the dev build has no `lyrebird` beside it, so only the direct rung
ran); a cold client under a PoW flood (the M1-4 open item, unchanged); the fuzz campaigns
(nightly) were not run. The re-seeded fuzz lock was checked with
`CARGO_TARGET_DIR=target cargo clippy --manifest-path fuzz/Cargo.toml --locked` (stable):
finished, no warning, so `tornect-signal` without `tor-pow` also builds on 0.49.
