# Dependency update 2026-12, track "misc": the remaining workspace pins

Verified 2026-12-05 against crates.io, the downloaded crate sources, upstream changelogs, the RustSec
database on disk (advisory-db commit `7720381b`, 2026-12-05 00:15 +0100) and differential probes built
and run on this VM. Nothing here changes a pin: the note is the evidence and the recommendation. The live
tree was only read (`cargo update --dry-run` writes nothing; `Cargo.lock` md5 `8f942ca2...` before and after).

How the claims were checked (everything is scratch, in `target/research-src/misc/`, untrusted data, nothing
executed from the downloaded crates except as ordinary dependencies of the probe crates):

- `api/`, and a fresh pass of the crates.io API at 2026-12-05 (`curl -sS -A 'dependency-version-check/1.0'`,
  one request per second): versions, `yanked`, `rust_version`, `created_at`.
- `src/<crate>-<version>/`: the `.crate` files from `https://static.crates.io/crates/<name>/<name>-<version>.crate`,
  extracted; every "new signature" below is copied from there.
- `resolve/`: the live manifests (all members, empty sources) and live `Cargo.lock`, resolved with
  `cargo update`, `cargo tree`, and a second pass with every target of this track bumped. Files:
  `Cargo.lock.live`, `Cargo.lock.cargo-update-only`, `Cargo.lock.bumped`, `Cargo.toml.bumped`.
- `probe/`: old/new pairs of tiny crates that are compiled twice (old pins / new pins) and diffed:
  `probe/common/run.rs` (toml, sha2/sha3, unicode-normalization, zxcvbn, minicbor, zeroize),
  `pt_common/run.rs` (proptest), `oh_common/run.rs` (OpenH264), `arb_common/run.rs` (arbitrary).
  Outputs in `probe/out/`.

## 1. Verdict

Take everything in the task list except the four that must not move. No step changes a byte on the wire or on
disk for anything the application writes today; the one input-dependent difference is the Unicode 18 table of
`unicode-normalization` (section 4.1: only newly assigned characters), and `zxcvbn`'s guess counts, which are
not stable between runs of the same build (the score, the only thing gated on, is). Three steps need a decision or a follow-up
(section 9): `parking_lot` 0.13 (second `parking_lot` line in the lock, MSRV 1.95 = the workspace
`rust-version`), `proptest` 1.12 (new RNG/`rand` 0.10 stack, dev-only) and `openh264` 0.9.10 (the C++
source moves from a mid-2026 master snapshot to the v2.7.0 tag, and our comments cite C++ line numbers
that shifted by +2).

| crate | pin now (date) | target (date) | MSRV of target | yanked | recommendation |
|---|---|---|---|---|---|
| anyhow | 1.0.104 (2026-07-18) | 1.0.105 (2026-11-23) | 1.68 | no | take |
| thiserror | 2.0.20 (2026-08-08) | 2.0.21 (2026-09-23) | 1.77 | no | take |
| serde_json | 1.0.151 (2026-07-20) | 1.0.154 (2026-10-11) | 1.71 | no | take |
| toml | 1.1.4 (2026-07-28) | 1.2.3 (2026-11-25) | 1.85 | no | take |
| clap | 4.6.6 (2026-08-06) | 4.6.10 (2026-11-24) | 1.85 | no | take |
| tokio | 1.53.1 (2026-07-20) | 1.54.1 (2026-10-21) | 1.85 | no (1.54.0 IS yanked) | take, floor `1.54.1` |
| bytes | 1.12.1 (2026-07-08) | 1.12.2 (2026-11-17) | 1.57 | no | take |
| zeroize | 1.9.0 (2026-06-12) | 1.9.2 (2026-11-17) | 1.85 | no | take |
| sha2 | 0.11.0 (2026-03-25) | 0.11.3 (2026-11-30) | 1.88 | no (0.11.2 IS yanked) | take, floor `0.11.3` |
| sha3 | 0.11.0 (2026-04-02) | 0.12.0 (2026-05-15) | 1.85 | no | take |
| parking_lot | 0.12.5 (2025-10-03) | 0.13.0 (2026-10-21) | 1.95 | no | take if the duplicate line is acceptable (3.3, 9.1) |
| proptest | 1.11.0 (2026-03-24) | 1.12.0 (2026-10-10) | 1.88 | no | take (dev-only) |
| fs-err | 3.3.1 (2026-07-03) | 3.3.2 (2026-10-04) | none declared | no | take |
| minicbor | =2.3.0 (2026-07-23) | =2.3.1 (2026-10-18) | none declared (edition 2024, so 1.85) | no | take |
| minicbor-derive | 0.19.5 (2026-07-20) | 0.19.5 (latest) | none declared | no | unchanged, no action |
| rand | =0.10.2 in HEAD, =0.10.4 already in the live Cargo.toml (2026-11-15) | 0.10.4 | 1.85 | no | keep =0.10.4 |
| unicode-normalization | =0.1.25 (2025-10-30) | =0.1.26 (2026-10-16) | 1.36 | no | take |
| zxcvbn | =3.1.1 (2026-04-24) | =3.1.2 (2026-11-29) | 1.66 | no | take |
| openh264 | =0.9.8 (2026-08-08) | =0.9.10 (2026-11-10) | 1.85 | no | take |
| openh264-sys2 | 0.9.8 (lock) | 0.9.10 (2026-11-10) | 1.85 | no (0.9.5 IS yanked, long gone) | follows `openh264` |
| arbitrary | =1.4.2 (2025-08-14) | =1.5.0 (2026-10-06) | 1.71.0 | no | take (workspace pin AND `fuzz/Cargo.toml:23`, see 3.5) |

All twenty-one are the newest non-yanked, non-pre-release version on crates.io on 2026-12-05 (re-queried
today; `max_stable_version` equals the target in every row). The release dates above are `created_at` of
each version. Source: `https://crates.io/api/v1/crates/<name>` and `/<name>/<version>`.

### Already the latest on crates.io (confirmed 2026-12-05, no step)

serde 1.0.229 (2026-07-18), tracing 0.1.44 (2025-12-18), tracing-subscriber 0.3.23 (2026-03-13),
tracing-appender 0.2.5 (2026-04-17), tracing-log 0.2.0, time 0.3.55 (2026-08-01), futures 0.3.34
(2026-08-11), tempfile 3.27.0 (2026-03-11), data-encoding 2.11.1 (2026-08-03), hex 0.4.3 (2021-03-03),
subtle 2.6.1 (2024-06-24), directories 6.0.0 (2025-01-12), ed25519-dalek 3.0.0 (2026-07-06),
chacha20poly1305 0.11.0 (2026-06-28), hmac 0.13.0 (2026-03-29), hkdf 0.13.0 (2026-03-30), getrandom 0.4.3
(2026-06-17), rustix 1.1.6 (2026-10-27), rand_core 0.10.1 (2026-04-13). `tracing-subscriber` 0.3.21,
`tracing` 0.1.42, `hex` 0.4.1 are yanked old versions only; none of our pins is yanked.

## 2. What must NOT move (confirmed)

- `opaque-ke =4.0.1` is the newest stable (2025-11-03). crates.io has only pre-releases above it:
  `4.1.0-pre.0/1/2` and `5.0.0-pre.0` (2026-11-13, MSRV 1.88, not yanked). There is no stable 5.x.
  Alignment, from `https://crates.io/api/v1/crates/opaque-ke/4.0.1/dependencies` and `/5.0.0-pre.0/dependencies`:
  4.0.1 needs `digest ^0.10`, `rand ^0.8`, `hkdf ^0.12`, `hmac ^0.12`, `elliptic-curve ^0.13`,
  `curve25519-dalek ^4`, `argon2 ^0.5` (optional, `alloc`), `voprf ^0.5`. 5.0.0-pre.0 needs `digest ^0.11`,
  `rand ^0.10`, `hkdf/hmac ^0.13`, `elliptic-curve ^0.14.3`, `curve25519-dalek ^5`, `argon2 ^0.6`,
  `voprf ^0.6.0-pre.2`, `ed25519-dalek ^3`. So the old-stack aliases stay until a stable 5.x exists:
  `sha2_010` (`sha2` 0.10.9, the last 0.10, 2025-04-30), `rand_core_06` (`rand_core` 0.6.4, the last 0.6,
  2022-09-15) and `rand` 0.8.8 inside opaque-ke. (`rand_core_06`, `rand`, `rand_core`, `bytes`, `arbitrary`
  are workspace pins that no member crate inherits: `grep` of every `Cargo.toml` finds no
  `<name>.workspace = true`; they only constrain the resolver. `rand_core_06` is not used by any member
  either.)
- `argon2 =0.5.3` (2024-01-20) stays with opaque-ke 4 (`argon2 ^0.5`; the KSF type must be
  `opaque_ke::argon2::Argon2`). A stable `argon2 0.6.0` exists (2026-08-27, MSRV 1.85; deps `password-hash ^0.6`,
  `blake2 ^0.11`, `kdf ^0.1`); taking it would only add a second argon2 for the device words and change nothing
  for OPAQUE. Do not take it before opaque-ke 5 is stable.
- `cargo update --dry-run --verbose` in the live tree lists them as "Unchanged": `argon2 v0.5.3 (available: v0.6.0)`,
  `sha2 v0.10.9 (available: v0.11.3)` (that is the `sha2_010` alias, correct), and nothing for opaque-ke.

## 3. Changes that touch our code (symbols we call, checked against the new source)

### 3.1 toml 1.1.4 -> 1.2.3 (also toml_edit 0.25.13 -> 0.25.21, toml_parser 1.1.3 -> 1.1.7, toml_writer 1.1.2 -> 1.2.0, serde_spanned 1.1.1 -> 1.1.3, toml_datetime 1.1.1 -> 1.1.3, winnow 1.0.4 -> 1.0.5)

Changelog (`https://github.com/toml-rs/toml/blob/main/crates/toml/CHANGELOG.md`, saved as `changelog/toml.md`),
1.1.5 to 1.2.3: 1.1.6 fewer allocations when parsing; 1.1.7 "when deserializing to a `Table`, be sure to check
for duplicate keys"; 1.1.8 "(ser) ensure keys are always encoded"; 1.2.0 a rewrite of the serializer for speed
("pre-allocate serialization buffer", "speed up writing of syntax/strings/keys"); 1.2.1 `size_hint`; 1.2.2 and
1.2.3 "error, rather than stack overflow, for many dotted keys". MSRV 1.85 (1.1.0 raised it). Default features
unchanged (`std`, `serde`, `parse`, `display`); we use the defaults.

Our symbols, all unchanged in 1.2.3 (`toml-1.2.3/src/de/mod.rs:72`, `src/de/error.rs:64,69`, `src/value.rs:125`,
`src/table.rs:14`):

| our call | where | 1.2.3 signature |
|---|---|---|
| `toml::from_str::<T>` / `toml::from_str::<toml::Table>` | `trusted.rs:302,460`, `address_book.rs:817`, `hosts.rs:96`, `config.rs:667,716` | `pub fn from_str<'de, T>(s: &'de str) -> Result<T, Error> where T: serde_core::de::Deserialize<'de>` |
| `toml::to_string`, `toml::to_string_pretty` | `trusted.rs:526`, `address_book.rs:830`, `hosts.rs:107`, `config.rs:759` | `to_string<T: ?Sized + Serialize>(&T) -> Result<String, ser::Error>` (and `_pretty`) |
| `toml::ser::Error` | `error.rs:31` (`#[from]`) | unchanged type |
| `toml::de::Error::span()` / `.message()` | `error.rs:110,120` | `pub fn span(&self) -> Option<core::ops::Range<usize>>`, `pub fn message(&self) -> &str` |
| `toml::Value` (as `Kept(BTreeMap<String, toml::Value>)`), `Value::as_bool`, `toml::Table` | `address_book.rs:279`, `config.rs:667-677` | `Table = Map<String, Value>`, `as_bool(&self) -> Option<bool>` |

Bytes on disk (config.toml, trusted.toml, hosts.toml, the address book): compared, not assumed. The probe
(`probe/common/run.rs`, `toml_hand` and `toml_diff`) serializes with both versions and hashes every output:
100,000 random documents (struct-, map- and `serialize_key`/`serialize_value`-driven tables with 26 awkward
keys such as `with space`, `dotted.key`, `quo"te`, `ünï`, 27 awkward strings with quotes, control characters,
CRLF, `'''`, `"""`, `Option`, arrays of tables, nested tables, floats incl. NaN/inf/-0.0, integers across
the i64/u64 range), each through `to_string` and `to_string_pretty`, each result re-parsed, and each result
mutated twice (byte flips/insertions) and re-parsed: 670,006 output lines, 0 differences between 1.1.4 and
1.2.3; plus a hand-written document in the exact shape of our files (`[general]`, `[network]` with
`Option<bool>` and `Vec<String>`, `[hosts.<56 chars>]` tables, `[[peers]]`, a `#[serde(flatten)]` map of kept
unknown keys): `to_string` and `to_string_pretty` byte-identical. So files written by the old version are
byte-for-byte what the new one writes, and old files parse identically.

The three error tests in `error.rs` (`parse_errors_keep_their_display_debug_and_source_text`, lines 301-345,
which pin the line/column, the key and the serde message) were reproduced in the probe (`typed` mode, 20
documents and 5 nesting depths: wrong types, out-of-range integers, missing commas, duplicate keys, unterminated tables,
`deny_unknown_fields`): messages and spans are identical in 1.1.4 and 1.2.3.

The one visible difference: nesting deeper than the parser's recursion limit. 1.1.4 reported
`recursion limit` for ~99+ dotted-key segments; 1.2.3 reports `cannot recurse further; max recursion depth met`
for them (and for deeply nested arrays/inline tables, as before). Nothing in the repo matches that text
(`grep -rn recursion crates` finds no test on it); `TomlError::message` would carry it to the user, which is
fine. Duplicate keys (1.1.7) behave the same in both for every case in the probe (`a = 1` twice,
`[t]` twice, `a.b` twice, `a = 1` then `[a]`, `[[x]]` then `[x]`: errors identical).

### 3.2 sha3 0.11.0 -> 0.12.0

Changelog (`sha3-0.12.0/CHANGELOG.md`, `https://github.com/RustCrypto/hashes`): "Internal implementation by
removing unnecessary buffering (#849)", "Serialization format used by `SerializableState` trait
implementations (#849)", "Removed: `Shake`, `Shake128`, `Shake256` (moved to the `shake` crate, #869)".
Features: `default = ["alloc", "oid"]`, `alloc`, `oid`, `zeroize`. New dependency `sponge-cursor 0.1`;
`digest` stays `0.11` (the same `digest 0.11.3` as `sha2 0.11.3`, `hmac 0.13`, `hkdf 0.13`).

Our only use: `crates/tornect-core/src/id.rs:17` `use sha3::Sha3_256;` and `:89-95`
(`Sha3_256::new()`, `update`, `finalize`, the `.onion` checksum of rend-spec-v3, with `Digest` imported
from `sha2` at `:16`). `Sha3_256` is still defined (`sha3-0.12.0/src/lib.rs:149`: `Sha3_256(U136, U32, SHA3_PAD);`)
and `pub use digest::{self, Digest}` is at `:12`. We never use SHAKE or `SerializableState`.

Output: 12,609 random messages of every length 0..4199 plus 65535, 65536 and 100,000 bytes, three each, hashed
with `Sha3_256`, `Sha3_512`, `Sha2_256`, `Sha2_512`: all 12,609 lines identical between (sha3 0.11.0, sha2 0.11.0)
and (sha3 0.12.0, sha2 0.11.3). Anchors computed independently with Python `hashlib`: SHA3-256("abc") =
`3a985da7...1532` and the onion checksum hash for a key of 32x`0x07` = `61782c85...e157`; both builds print
exactly these. The probe uses the same `Digest as _` import as `id.rs`, so it also compiles the API we call.

Effect on the lock: arti 0.49 already pulls `sha3 0.12.0` (`tor-llcrypto 0.49.0` depends on it), so the live
`Cargo.lock` has both `sha3 0.11.0` and `0.12.0` today (both in the resolved graph, `cargo tree --target all`); taking
ours to 0.12 REMOVES the duplicate.

### 3.3 parking_lot 0.12.5 -> 0.13.0 (with lock_api 0.4.14 -> 0.5.0 and parking_lot_core 0.9.12 -> 0.10.0)

Changelog (`parking_lot-0.13.0/CHANGELOG.md`, `https://github.com/Amanieu/parking_lot`), 2026-10-21: faster
`Mutex`/`RwLock` under contention (waking deferred until after unlock); `lock_api` raw locks gain per-acquisition
state (`RawMutex::Guard` replaces `GuardMarker`); MSRV raised to **Rust 1.95**, edition 2024; the
`hardware-lock-elision` feature removed; automatic eventual fairness removed (`UnparkResult::be_fair` gone;
fair unlock stays explicit); the no-op `lock_api/nightly` feature, the legacy `const_new`/`const_mutex`-style
constructors and the recursive read methods of `RwLock` (now `RecursiveRwLock`) removed; additions: `Once`
queries, `lock_api::Condvar`. Features: `default = []`, `arc_lock`, `owning_ref`, `nightly`,
`deadlock_detection`, `serde`, `send_guard`; we enable none.

Our symbols (only `tornect-core` depends on it): `Mutex`, `MutexGuard`, `Mutex::new`, `.lock()`, `.try_lock()`.
Sites: `unattended/clock.rs:12,64`, `unattended/store.rs:21,188,193,213,322,340,367,448` (`self.inner.state.try_lock().is_none()`,
`pub(crate) fn state(&self) -> MutexGuard<'_, State>`), `session_log.rs:20`, `unattended/guard.rs:25`,
`unattended/credentials.rs:211`, plus the test files. Checked in the new source: `parking_lot-0.13.0/src/mutex.rs:64`
`pub type Mutex<T> = lock_api::Mutex<RawMutex, T>;`, `:71` `pub type MutexGuard<'a, T> = lock_api::MutexGuard<'a, RawMutex, T>;`,
and `lock_api-0.5.0/src/mutex.rs:179` `pub const fn new(val: T) -> Mutex<R, T>`, `:252` `pub fn lock(&self) -> MutexGuard<'_, R, T>`,
`:267` `pub fn try_lock(&self) -> Option<MutexGuard<'_, R, T>>`. We use none of the removed items (no `const_mutex`,
no `RwLock`, no `Condvar`, no `hardware-lock-elision`, no `be_fair`), so no source change.

Two things to know. (a) MSRV 1.95 equals `workspace.package.rust-version = "1.95"` and the pinned toolchain 1.96.0:
fine now, but `parking_lot` becomes the crate that fixes the floor of the workspace at 1.95 and edition 2024
(`rust-toolchain.toml` comment: "arti-client 0.49 needs 1.92, egui 0.36 needs 1.95"). (b) wgpu 30, epaint 0.36,
arboard 3.6.1 and postage 0.5 keep `parking_lot 0.12.5`, so the lock gets a second `parking_lot` line
(`parking_lot 0.12.5 + 0.13.0`, `lock_api 0.4.14 + 0.5.0`, `parking_lot_core 0.9.12 + 0.10.0`); `deny.toml` has
`multiple-versions = "warn"`, so it warns and does not fail. Alternative if the duplicate is unwanted: keep
`parking_lot = "0.12.5"` and take nothing; the only benefit of 0.13 for us is contention performance on
mutexes that are not contended. Recommendation: take it only if nobody minds three more small duplicate crates;
it is low value. (There is no behaviour in our code that depended on eventual fairness: every guarded section
is short and the mutexes are not under sustained contention.)

### 3.4 proptest 1.11.0 -> 1.12.0 (dev-dependency of every member)

Changelog (`proptest-1.12.0/CHANGELOG.md`): breaking: MSRV 1.88; `rand` 0.9 -> 0.10 and `rand_xorshift` 0.4 -> 0.5
("Code using `TestRng` with rand traits or distributions must use rand 0.10; RNG extension methods now require
`RngExt`"); `bit-set` 0.8 -> 0.11, `bit-vec` 0.8 -> 0.10. Fixes: `Duration` generation near the maximum,
single-point float range, forked-test persistence, RDRAND soundness. "Replaced `rand_chacha` with
`chacha20::ChaCha20Rng`, preserving seed formats and seeded RNG output (#664)". Features unchanged apart from
`std = ["rand/std", "rand/sys_rng", ...]` (was `rand/os_rng`); new deps `chacha20`, `core_detect 1.0.0`.

Our code: no member touches `TestRng`, `TestRunner`, `rand::` or any rand trait (`grep` finds nothing outside
the opaque-ke RNG adapter in `tornect-signal/src/auth.rs`); we only use `proptest!`, `any::<T>()`, ranges,
`collection::vec`, regex strategies and `prop_assert!`. Those are source compatible.

Persisted regression seeds: `crates/{core,proto,net,signal,codec}/proptest-regressions/**/*.txt` replay seeds
(`cc <hex>`). "Seeded output preserved" was tested rather than trusted: `pt_common/run.rs` drives 18 strategies
(`any::<u64>/i8/bool/char/String/Duration`, integer and float ranges, `vec`, `array::uniform32`, `btree_map`,
`option::of`, `prop_oneof!`, `select`, `subsequence`, regex `"[a-z0-9 -]{1,24}"`) from fixed ChaCha and XorShift
seeds in both versions, plus a 200-case shrink trajectory: 37 hashed streams, 0 differences between proptest
1.11.0 (rand 0.9.5, rand_chacha 0.9) and 1.12.0 (rand 0.10.4, chacha20). So the stored seeds still reproduce the
same inputs.

Lock effect: removes `rand 0.9.5`, `rand_chacha 0.9.0`, `rand_core 0.9.5`; moves `rand_xorshift 0.4 -> 0.5`;
adds `bit-set 0.11`, `bit-vec 0.10`, `core_detect 1.0.0` (`chacha20` is already in the lock through rand 0.10). All dev-only
(`cargo tree -i bit-set@0.11.1`: proptest -> our `[dev-dependencies]`). Note `Cargo.lock` already contains
`proptest` only as a dev dependency, so it never reaches a release binary.

### 3.5 arbitrary 1.4.2 -> 1.5.0

Changelog (`arbitrary-1.5.0/CHANGELOG.md`, 1.5.0 released 2026-10-05): added derive for raw identifiers; MSRV
1.63 -> 1.71 (derive moved to `syn 3`); fixed soundness of array generation (`foreign/core/array.rs` rewritten
around `ptr::write`/`assume_init`), nonzero-integer generation (`foreign/core/num.rs:96-100`: returns
`Ok(NonZero::MAX)` instead of `Err(IncorrectFormat)` for a zero input), fully qualified paths in the derive.
Features: `derive = ["derive_arbitrary"]`.

Where we use it: only the fuzz crate (`fuzz/Cargo.toml:23` `arbitrary = "=1.4.2"`, workspace-excluded, own
`fuzz/Cargo.lock`; `fuzz/fuzz_targets/store.rs`, `ipc.rs`): `Unstructured::new`, `u.arbitrary()` (bool, u64,
`Duration` secs, arrays), `u.int_in_range`, `u.ratio`, `arbitrary::Result`. The workspace pin `arbitrary =
"=1.4.2"` in the root `Cargo.toml` is not inherited by any member, so bumping it changes no lock; the real pin
to move is `fuzz/Cargo.toml`. Compatibility proof (`arb_common/run.rs`): a derived struct with u8/u64/Option/
`[u8;5]`/Vec/String/(i32, char)/raw-identifier field, plus `int_in_range`, `ratio`, `u32`, `[u32;3]`, over 50,000
pseudo-random inputs: identical output hash in 1.4.2 and 1.5.0 (`a9b97378e04042c2` both). The corpus under
`fuzz/corpus` therefore keeps mapping bytes to the same values. The only divergence is `NonZero*` types
(an input that gave an error now gives `MAX`); the fuzz targets use none (`grep NonZero fuzz/` is empty). Not
done: building the fuzz crate itself (it needs nightly + libFuzzer; see section 8).

### 3.6 tokio 1.53.1 -> 1.54.1

Changelog (`https://github.com/tokio-rs/tokio/blob/master/tokio/CHANGELOG.md`, saved as `changelog/tokio.md`):
1.54.0 (2026-10-19, YANKED) includes all changes up to 1.53.3 and raises the MSRV to 1.85 (#8514); it removed the
runtime handle from timers (#8458), which introduced a use-after-free race in `tokio::time::Interval` on the
multi-thread runtime: **RUSTSEC-2026-0384** (affects exactly 1.54.0; patched `>= 1.54.1`). 1.54.1 (2026-10-21)
reverts that change (#8692) and is the first safe 1.54. 1.53.3 deprecates `AsyncFd::{new, with_interest, try_new,
try_with_interest}` in favour of `register`/`register_with_interest` (**RUSTSEC-2026-0386**, unsound, patched
`>= 1.53.3` and `>= 1.51.6, < 1.52.0`). Other 1.54 changes that panic or reject zero where it used to be
accepted: `BufReader`/`BufStream` with zero capacity, in-memory pipe/`duplex` with zero capacity,
`copy_bidirectional_with_sizes` with a zero size, `File::set_max_buf_size(0)`, `max_io_events_per_tick == 0`.
Dependencies: `tokio-util` dev-dependency dropped, `tempfile` dev-dependency moved; runtime dependencies and our
feature set (`rt-multi-thread`, `macros`, `sync`, `time`, `net`, `io-util`, `fs`, `signal`) unchanged.

Our code against it: no `AsyncFd` anywhere in `crates apps xtask fuzz`; `tokio::io::duplex(..)` is only called with
`1 << 20`, `64`, `4096` (`tornect-proto/src/lib.rs:1308,1321,1326,1366`, `services.rs:2178`), never 0; no
`BufReader::with_capacity`, `copy_bidirectional`, `set_max_buf_size` or `max_io_events_per_tick`. `UnixStream::pair`
(`tornect-input/src/helper.rs:755,814`) now starts the sockets writable (#8444), harmless. Watch: the time-pause
tests (`#[tokio::test(start_paused = true)]` in `tornect-capture/src/wayland/clip.rs` x15 and `tornect-platform/src/lock.rs:177`,
`tokio` with `test-util` in `tornect-capture/Cargo.toml:45`) sit on the 1.53.3 fix "paused time auto-advancing when
I/O wakes a task on `current_thread`" (#8595); the live lock already resolves tokio 1.54.1 (arti 0.49), so the
other agent's `cargo test --workspace --no-run` is already building against it. I could not run those tests.

Because the manifest says `tokio = "1.53.1"` the resolver may still pick 1.53.1 or 1.53.2 on a fresh lock (below
the 1.53.3 fix for RUSTSEC-2026-0386) or, worse, 1.54.0 (yanked, so cargo refuses it unless locked); set the floor to
`1.54.1`.

### 3.7 minicbor 2.3.0 -> 2.3.1 (minicbor-derive stays 0.19.5)

Changelog (`minicbor-gh.md`, `https://github.com/twittner/minicbor`): "2.3.1: fixes potential overflow panic
when decoding `std::time::Duration` (pull request 75); adds support for `Box<[T]>` (pull request 69)." The whole
source diff 2.3.0 -> 2.3.1 is three hunks (`minicbor-2.3.1/src/decode.rs`: `impl Decode for Box<[T]>`;
`Duration::decode` now `checked_add(...).ok_or_else(|| Error::message("duration value overflow").at(p))`;
`src/bytes.rs`: `Box<ByteSlice>`/`Box<[u8]>` conversions and `Decode`/`EncodeBytes`/`DecodeBytes`/`CborLenBytes`
impls). Features unchanged (`alloc`, `std`, `derive`, `half`, `full`); `minicbor-derive` requirement `0.19.5`.

Our use: `#[derive(Encode, Decode)]` with `#[cbor(map)]` (61 uses), `#[cbor(with = "minicbor::bytes")]` (39),
`index_only`, `default`, `skip_if`, `decode_with`, `array`; `minicbor::to_vec`, `minicbor::decode`, `Encoder::new`,
`Decoder::new`, `decode::Error::message`, `bytes::ByteVec`, `data::Type` (files `tornect-signal/src/messages.rs`,
`envelope.rs`, `tornect-core/src/unattended/{grant,ipc,codec}.rs`, `id.rs`, `session_log.rs`, `tornect-proto/src/services.rs`,
`tornect-net/src/mapping/ledger.rs`). We have no `Duration` or `Box<[T]>` field, so both changes are inert for us.

Wire bytes: `probe/common/run.rs` (`cbor` mode) feeds 600,000 random byte strings (CBOR-shaped: random heads,
indefinite-length markers, breaks, nulls, floats) to a token walk (`datatype`/`skip` position trace) and to 13
typed decodes (`u64`, `i64`, `String`, `Vec<u8>`, `Vec<u32>`, `Option<u16>`, `(u8, String)`, `u128`,
`BTreeMap<u8, String>`, `ByteVec`, `[u8; 4]`, `bool`, `f64`) and hashes the `Debug` of every result (value or error
with position and message): 0 differences between 2.3.0 and 2.3.1; an encode of u64::MAX, i64::MIN, text, bytes,
a map and null is the same 35 bytes. The only observable change is the documented one: decoding the CBOR array
`[u64::MAX, u32::MAX]` as a `Duration` PANICKED in 2.3.0 and returns `Err("duration value overflow")` in 2.3.1.
So golden vectors and stored files stay valid, and the new version is strictly safer for untrusted input.

## 4. Behaviour and byte changes in the patch-level steps

### 4.1 zxcvbn 3.1.1 -> 3.1.2 (gates passwords) and unicode-normalization 0.1.25 -> 0.1.26

zxcvbn 3.1.2 (`zxcvbn-3.1.2/CHANGELOG.md`): bump all dependencies (`fancy-regex 0.18 -> 0.20`,
`itertools 0.14 -> 0.15`); drop `chrono` on wasm32 (RUSTSEC-2026-0543); "preserve unsaturated guess magnitude past
`u64` limits"; "saturate guess arithmetic in scoring instead of overflowing". Public API we call is unchanged:
`pub fn zxcvbn(password: &str, user_inputs: &[&str]) -> Entropy` (`lib.rs:165`), `Entropy::score() -> Score`
(`:142`), `Entropy::feedback() -> Option<&Feedback>` (`:147`), `Feedback::warning() -> Option<Warning>`
(`feedback.rs:147`), `impl From<Score> for u8` (`scoring.rs:24`); `password.rs:157-171` compiles as is (the probe
makes the same calls).

Behaviour, measured: 15,014 passwords (12,000 random 1-5 word phrases from a list that includes "password",
"qwerty", host names and years, joined with `" "`, `-`, `_`, `9` or nothing, with an optional digit suffix and
optional upper-casing; 3,000 random 12-51 character printable-ASCII strings; ten fixed ones including
`Tr0ub4dor&3x!` and `correct horse battery staple`; repeats such as `baa` x28, `aZ` x17/x50 and `a` x128),
`user_inputs = ["build-vm", "tornect"]`, four runs (old, old, new, new): **0 score differences and 0 warning-text
differences between any two runs**; the score distribution of the sample is 0: 699, 1: 1,245, 2: 666, 3: 1,448,
4: 10,956. `guesses()` is not stable across runs of the SAME binary (ties in a `HashMap` iteration in
`scoring.rs`; old vs old: 71 of 15,014 passwords differ in `guesses`, new vs new: 53, old vs new: 50-65), always
inside score 4 (guesses above 1e12), so the guess count must never be pinned in a test or a golden; only the score
is. Where 3.1.1 saturated, `guesses_log10()` differs by design (3.1.1 reported `log10(u64::MAX) = 19.27`, 3.1.2 the
true magnitude, e.g. 27.77; 6,302 of the 15,014). `password.rs` gates only on `score` (>= 3, or >= 4 on a
file-keystore host), so no password changes status. The unit-test candidates are unchanged: `amber9-thicket`
scores 3 in all runs, `quiet verdant otter lantern zephyr` scores 4. Side effect: `chrono` (RUSTSEC-2026-0543,
unmaintained, informational) and `iana-time-zone` leave the dependency graph; `cargo tree -i chrono --target all`
on the live lock shows `chrono v0.4.45 <- zxcvbn v3.1.1`, on the bumped lock nothing.

unicode-normalization 0.1.26: `UNICODE_VERSION` 17.0.0 -> **18.0.0** (`unicode-normalization-0.1.26/src/tables.rs:18`); 1 source
file changed (the tables). Measured over every scalar value U+0000..U+10FFFF (1,112,064), each alone and in the
context `a<c>é<c>`, NFC, NFD, NFKC, NFKD, canonical combining class and `is_combining_mark`: 105 code
points differ in at least one of NFC/NFD/NFKC/NFKD and 37 of them in NFC/NFD/combining class; every one of them is
a character first assigned in Unicode 18.0 (checked against `https://www.unicode.org/Public/18.0.0/ucd/DerivedAge.txt`:
105 of 105 have age 18.0, 37 of 37 for the canonical subset; ranges U+0558, U+058B-C, U+05C8-9, U+0B53-4,
U+1ADE-F, U+1AEC-F0, U+209D-F, U+107BB-F, U+10ECB-F, U+10EF0-9, U+11DF0, U+1B123-6, U+1D127-8, U+1D250-2,
U+1D25B-C, U+1D25F, U+1D280-1, U+1D6A6, U+1DF95, U+1DFCD-FF). No character that existed in Unicode 17
normalizes differently. Consequence: a password or device label containing one of those brand-new characters
(U+05C8/9, U+0B53/4, U+1ADE.., the new combining marks) is normalized differently by a client on 0.1.25 and one on
0.1.26. Our NFC is applied client-side to the grant password (`password.rs:108`; the host never sees it) and
NFKC to peer-declared labels (`pairing.rs:106`, `grant.rs:813`, display only), the EFF word list is ASCII. For
every password that is not built from those characters the stored PAKE record keeps working. Accept; mention in
the release notes only if a user reports a password with a Unicode 18 symbol.

### 4.2 zeroize 1.9.0 -> 1.9.2

`zeroize-1.9.2/CHANGELOG.md`: 1.9.1 "Replace `Zeroizing`'s derived `Debug` with opaque impl (#1497)" (the probe:
`Debug of Zeroizing<String>` printed `Zeroizing("hunter2")` in 1.9.0 and prints `Zeroizing { .. }` in 1.9.2:
a strict improvement for our "redacted Debug impls" rule; no test in the repo asserts the old `Debug` text,
`grep 'Zeroizing('` finds none), "avoid double-zeroizing `Vec`'s initialized elements", "potential uninitialized
memory read in fallback code used by `optimization_barrier`"; 1.9.2 optimized slice zeroization, `zeroize_bytes`,
`optimization_barrier` via `core::hint::black_box` on targets without stable `asm!`. Features unchanged
(`alloc`, `std`, `derive = ["zeroize_derive"]`, `aarch64`/`simd` vestigial); we use `derive`. Probe: `Vec<u8>` of 1000
with spare capacity 500 -> after `zeroize()` the whole allocation is zero; `String` emptied; `[u8; 64]` zero.

### 4.3 sha2 0.11.0 -> 0.11.3

MSRV 1.88 (since 0.11.1). 0.11.1 (2026-10-12): riscv-zknh backend changes; **0.11.2 (2026-11-25) is YANKED**
(`sha2-0.11.3/CHANGELOG.md`: refactored riscv and soft backends, AVX2 SHA-512 speed-ups); 0.11.3 (2026-11-30)
fixes big-endian `aarch64_sha2`/`aarch64_sha3` backends, the explicit `aarch64-sha2` compile error, and the
32-bit riscv unroll backend. Features unchanged (`default = ["alloc", "oid"]`, `alloc`, `zeroize`, `oid`); no
dependency change. We use `Sha256`/`Sha512` (`Digest`, `Hkdf<Sha256>`, `Hmac<Sha256>`) in core, proto, net,
session, platform, input, signal. The 12,609-vector probe of section 3.2 includes SHA-256 and SHA-512 across all
those lengths: 0 differences (SHA-512("abc") is `ddaf35a1...a54ca49f`, the FIPS value). The live lock already
resolves `sha2 0.11.3` (arti 0.49 requires it); the manifest floor `0.11.0` should become `0.11.3` so that a
fresh resolve can never land on the yanked 0.11.2 or an older refactor.

### 4.4 serde_json 1.0.151 -> 1.0.154

Source diff (`de.rs`, `lexical/math.rs`, `lib.rs`, `map.rs`, `number.rs`, `read.rs`; `ser.rs` is untouched, so what
`to_string` writes is unchanged): (1) `de.rs:945`: a token `-0` is no longer parsed as `i64 0`
(`else if buf != "-0"`): it now falls to the float path, so `serde_json::from_str::<i64>("-0")` and
`Number::as_i64()` of `-0` change (`-0` is now `-0.0`); (2) `number.rs`: `as_f32` returns `None` for a value that
overflows to infinity; (3) `map.rs`: with `preserve_order` the hasher is explicit (`foldhash` without `std`; we do
not enable `preserve_order`, `arbitrary_precision`, `raw_value`, `float_roundtrip`); (4) `raw_value` position
tracking. Our JSON is the `sessions.log` records (`session_log.rs:859,1058,1178`, written by
`serde_json::to_string`, hashed as text) and `id.rs:436`: no record carries a negative zero (all integers are
unsigned timestamps/counters). Stored logs stay valid, the hash chain hashes the stored text, not a re-serialization.
Features: `default = ["std"]`; the manifest feature `preserve_order` no longer implies `std`. Take.

### 4.5 anyhow 1.0.105, thiserror 2.0.21, clap 4.6.10, bytes 1.12.2, fs-err 3.3.2

- anyhow 1.0.105 (src diff): `ensure!` expands to `$crate::__private::Err(..)` (hygiene), `Error::from(Box<dyn Error>)`
  reallocation returns the already boxed error instead of a `Box<BoxedError>` (`boxed_reallocate_boxed`),
  `Own::new` via `Box::leak`. No API change. (RUSTSEC-2026-0190 `downcast_mut` unsoundness is patched `>= 1.0.103`;
  we were already past it.)
- thiserror 2.0.21: the only source change is `html_root_url`; `thiserror-impl =2.0.21` lock-steps. No change.
- clap 4.6.10 (`CHANGELOG.md`, `changelog/clap.md`): 4.6.7 `#[command(defer = <bool>)]` (opt-in lazy subcommand
  init), 4.6.6 `Command::get_overridden_usage`, 4.6.8 less stack in the `dev` profile for derive, 4.6.9 derive
  avoids `unused_result`, 4.6.10 "reduce per-argument parse overhead". `clap_builder 4.6.10` and `clap_derive 4.6.9`
  diffs are `Self`-for-type refactors plus the `defer` plumbing (`augment_args` now takes `mut app`); the 5.0.0
  section in the changelog is behind the `unstable-v5` feature. Features unchanged (`derive`, `env`).
- bytes 1.12.2: `Buf::try_get_int`/`try_get_int_le` now `sign_extend(try_get_uint(..)?, nbytes)` with a debug
  assertion for `nbytes > 8`, `Chain::chunks_vectored` no longer emits `b`'s chunks before all of `a` is covered
  (previously out-of-order bytes), `Writer::write_all` and `BufMut for Vec<u8>` `put_u8`/`put_i8` fast paths. No member
  crate depends on `bytes` directly (workspace pin only), it comes through tokio/quinn/h2/hyper; RUSTSEC-2026-0007
  (`BytesMut::reserve` overflow) is patched `>= 1.11.1`, already satisfied.
- fs-err 3.3.2: ONLY `Display` text changes (`fs-err-3.3.2/src/errors.rs`): paths of two-path errors are now
  backtick-quoted (`failed to rename file from \`a\` to \`b\``, same for copy, hardlink, softlink, symlink), the
  `metadata` message reads `failed to query resolved metadata \`path\`` and `symlink_metadata` `failed to query raw
  metadata \`path\``. We call `fs_err::{rename x8, remove_file x5, read_to_string x5, metadata x5, File::open x5,
  OpenOptions x4, set_permissions x2, read x2, create_dir_all x2, write}` (43 uses in `tornect-core` and
  `tornect-platform`); no test or code matches those messages (`grep -rnE "failed to (rename|copy|query metadata)"`
  finds nothing outside docs). The messages reach the user only through `doctor`/error output.

### 4.6 rand =0.10.4 (already in the live Cargo.toml)

`rand-0.10.4` (2026-11-15): fixes a panic when sampling a deserialized `Uniform<Duration>`; 0.10.3 `WeightedIndex`
and `Uniform::new_inclusive` fixes; 0.10.2 a memory-safety fix in deserialized `UniformChar`; 0.10.1 patched
RUSTSEC-2026-0097 (unsound with a custom logger using `rand::rng()`, patched `>= 0.10.1`). `rand_core` stays
`=0.10.1` (the newest `0.10.x`). No member crate imports `rand` (only the workspace pin and transitive users
arti, quinn, proptest); the lock holds `rand 0.8.8` (opaque-ke), `rand 0.10.4`.

## 5. openh264 =0.9.8 -> =0.9.10 and openh264-sys2: what source it builds, and what carries a security fix

Which OpenH264 each release compiles (`openh264-sys2-<v>/upstream/VERSION` and `codec/api/wels/codec_ver.h`):

| openh264-sys2 | released | upstream commit | what that commit is |
|---|---|---|---|
| 0.9.8 | 2026-08-08 | `4a2615fa` (2026-07-24) | a master snapshot after v2.6.0 (`OPENH264_MINOR 6`, `RESERVED 2502`): "decoder: bounds-check CAVLC I_PCM copy before reading bitstream (#3968)" |
| 0.9.9 | 2026-10-15 | `1bca6231` (2026-10-12) | the tag `v2.7.0` (`OPENH264_MINOR 7`, `RESERVED 2610`) |
| 0.9.10 | 2026-11-10 | `1bca6231` | the tag `v2.7.0`: byte-identical `upstream/codec` to a fresh download of `https://github.com/cisco/openh264/archive/refs/tags/v2.7.0.tar.gz` (`git/ref/tags/v2.7.0` -> commit `1bca6231`); 0.9.9 -> 0.9.10 differs only in CRLF -> LF line endings, a `riscv64` target in `build.rs`, `**/*.so` excluded from the package, and `hashes-2.7.0.txt` for the libloading mode |

`openh264 0.9.8` and `0.9.10` (the Rust wrapper) have byte-identical `src/` (`diff -r --strip-trailing-cr` is
empty; the diff is the version string, the `riscv64gc` row of the README and tests). The only `openh264-sys2`
Rust-side differences are in the libloading hash table (we use `source`, not `libloading`) and `build.rs` gains
`Riscv64`. So no API change for `tornect-codec`: `OpenH264API::from_source()`, `Encoder::with_api_config`,
`EncoderConfig` builder (`bitrate`, `max_frame_rate`, `usage_type`, `rate_control_mode`, `skip_frames`,
`intra_frame_period`, `adaptive_quantization`, `background_detection`, `complexity`, `vui`, `qp`, `num_threads`,
`max_slice_len`), `YUVBuffer::read_bgra8`, `Decoder::new`, `Decoder::decode`, `write_rgba8` are the same source.
Every `openh264 0.9.8 src` citation in our comments (`encoder.rs:366-367`, `:1024`, `yuv2rgb.rs`) still points
at the same lines in 0.9.10.

Does 0.9.8 -> 0.9.10 carry a security fix in the decoder? Yes, in substance, though no CVE/RUSTSEC/GHSA was issued
for it. The 39 upstream commits between `4a2615fa` and `v2.7.0` (GitHub compare API, saved as
`changelog/oh264-compare.json`; release notes of v2.7.0 at `https://github.com/cisco/openh264/releases/tag/v2.7.0`)
include 21 commits whose title mentions the decoder and one titled `security:`: "security: fix ExpandBsBuffer queued retarget UAF
(SPARK-838034) (#3985)", "decoder: guard sRawData wrap against queued slice overwrite (#3993)", "retarget parse-only
pNalPos after saved-buffer growth (#3992)", "harden bitstream tail reads without OOB (#3989)", "validate EC
copy source/destination compatibility (#3990)", "validate GMP BufferLength32 lengths before rewrite (#3971)",
"guard ResetCurrentAccessUnit against AU list counter overflow (#4000)", "bound AVCC SPS/PPS walk against
codec-specific data size (#3991)", "guard GetColocatedMb null colocPic (#3978)", "validate FMO slice-group run
length before building allocation map (#3967)", "initialize iPicBuffIdx and validate before picture buffer
indexing (#3965)", "bounds-check CAVLC I_PCM copy (#3968, already in 0.9.8)", and threaded-decoder race/deadlock
fixes (#3983, #3984, #3994, #3995, #3998, #3999, #4002 re-landed as #4019). Encoder side: signed-overflow fixes in
rate control (#3982) and `CVpFrameWork::CheckValid` (#4047), chroma stride and geometry validation (#3961, #3976,
#3977). The published advisory stays the 2025 one: GHSA-m99q-5j7x-7m9x / CVE-2025-27091 (decoder heap overflow,
fixed in v2.6.0 `63db555e`, 2.5.1 note); RUSTSEC-2025-0008 for `openh264-sys2` is patched `>= 0.8.0`, so 0.9.8 is
already outside it. Conclusion: 0.9.10 is the first release carrying v2.7.0's decoder hardening; our decoder reads
a peer's H.264 stream (the host is the encoder; a malicious or compromised host is the threat), so take it. The
decoder runs without decoder threads (`tornect-codec/src/lib.rs:341`), which avoids the threaded-decoder races.

Proved on this VM (gcc/g++ 15.2.0, nasm 3.01, no system OpenH264): `openh264 =0.9.10` with `source` builds from C++
in 1 min 54 s with 2 jobs (and 0.9.8 in 1 min 25 s); `openh264-sys2` needs `cc` (lock moves 1.4.4 -> 1.13.0, see
section 6) and `nasm` (optional: if `nasm` cannot assemble, `build.rs` prints "not using any assembly" and builds the C++ paths only, which are slower). Behaviour with
OUR configuration (`probe/oh_common/run.rs` replicates `config()` of `tornect-codec`: `ScreenContentRealTime`,
`RateControlMode::Bitrate`, `skip_frames(false)`, `intra_frame_period(0)`, no AQ, no background detection,
`Complexity::Low`, `VuiConfig::bt601()`, with 1 thread, with 4 threads + `max_slice_len(1400)`, with a QP range):
three streams of 40 scrolling-text BGRA frames (640x360, 1280x720, 320x240): the access units are **byte
identical** between the 0.9.8 and the 0.9.10 build (504,341 bytes each, 120 of 120 AU hashes equal), and each
decoder (0.9.8, 0.9.10) decodes both streams to identical RGBA for every picture (4 combinations, 0 errors). A
mutation run (27,000 corrupted streams: 1-6 random bit flips, byte replacements, byte insertions and truncations
in the first 12 access units of the 640x360 stream, seeds 12345 (3,000 streams) and 7, 99991, 424242 (8,000
each); each stream decoded by a fresh decoder of each version, 0.9.8 and 0.9.10) shows neither decoder crashing
or hanging in any case, and an identical per-stream result hash (pictures and errors) in all 27,000. That is evidence of interoperability (host 0.9.10 <->
viewer 0.9.8 and the reverse), not a proof of the security fixes.

Re-cite on adoption: the C++ line numbers in `tornect-codec/src/lib.rs:189-198` moved by +2 in v2.7.0
(`encoder_ext.cpp:2058` -> `:2060` `iMultipleThreadIdc = WELS_MIN (kiCpuCores, iMaxSliceCount)`, `:2059-2061` ->
`:2061-2063` loop-filter idc, `:2417-2418` -> `:2419` `iMultipleThreadIdc > 1` in `PicPartitionNumDecision`,
`:626` -> `:628` `uiMaxNalSize < NAL_HEADER_ADD_0X30BYTES + MAX_MACROBLOCK_SIZE_IN_BYTE`, `ratectl.cpp:1199-1202` ->
`:1200` "turn off GOM QP when slicenum is larger 1", `svc_enc_slice_segment.h:62` unchanged `MAX_SLICES_NUM`,
`wels_const.h:69` `MAX_THREADS_NUM 4`). The text of every cited statement is still present, only the line numbers
and the "0.9.8" in the comments (`lib.rs:28,144,189,378`, `rgba.rs:122`, `quality.rs:67`, tests) are stale.

## 6. The lock: `cargo update --dry-run` in the live tree (2026-12-05 16:4x)

Command: `cargo update --dry-run` (in the repository root) -> "Locking 156 packages to latest Rust 1.95 compatible
versions" (the MSRV-aware resolver; nothing is held back by MSRV): 146 `Updating`, 10 `Adding` and 9 `Removing` lines (the two `objc2` lines count in both);
`Cargo.lock` unchanged afterwards (md5 identical). The full text was saved
in a scratch file outside the repository (not kept); the equivalent real `cargo update` in the scratch copy
(`resolve/`) gives 846 -> 847 packages, and 848 with this track's manifest bumps.

"Unchanged ... (available)", i.e. held by an exact pin or an incompatible requirement:
`arboard 3.6.1 (3.7.0)`, `argon2 0.5.3 (0.6.0)`, `ashpd 0.13.13 (0.14.3)`, `egui/egui-winit/egui-wgpu 0.36.2 (0.38.0)`,
`generic-array 0.14.7 (0.14.9)`, `keyring-core 1.0.0 (1.1.0)`, `libloading 0.8.9 (0.9.1)`, `netdev 0.46.3 (0.48.1)`,
`pollster 1.0.1 (1.0.3)`, `qrcode 0.14.1 (0.15.0)`, `rustls 0.23.46 (0.23.48)`, `sha2 0.10.9 (0.11.3)` (the alias),
`wgpu 30.0.1 (30.0.2)`, `windows-sys 0.61.2 (0.101.0)`, `x11rb 0.13.2 (0.14.0)`, `zbus 5.19.0 (6.6.0)`, and, for
this track, `minicbor`, `openh264`, `parking_lot`, `sha3`, `unicode-normalization`, `zxcvbn`.

Notable transitive updates it would apply:

- Our direct crates inside their ranges: anyhow 1.0.104 -> .105, bytes 1.12.1 -> .12.2, clap 4.6.6 -> 4.6.10
  (clap_builder 4.6.10, clap_derive 4.6.4 -> 4.6.9, clap_lex 1.1.0 -> 1.1.2), fs-err 3.3.1 -> 3.3.2,
  openh264-sys2 0.9.8 -> **0.9.10 (the dry run takes this one although `openh264 =0.9.8` stays)**, proptest 1.11.0 ->
  1.12.0, thiserror 2.0.20 -> .21, zeroize 1.9.0 -> 1.9.2, toml_edit 0.25.13 -> 0.25.21, winnow 1.0.4 -> 1.0.5.
- Build tools: `cc 1.4.4 -> 1.13.0` (released 2026-12-04, one day old; it compiles `openh264-sys2`, `zstd-sys`, `ring`,
  `libsqlite3-sys`... on every build), `zstd-sys 2.1.2 -> 2.2.0+zstd.1.6.0` (bundled zstd 1.6.0), `find-msvc-tools
  0.1.11 -> 0.1.17`, `syn 3.0.4 -> 3.0.10`. `cc` and `zstd-sys` are the two to watch given the "Disk quota exceeded" tmp
  note in CLAUDE.md.
- TLS/network: `rustls-webpki 0.103.16 -> 0.103.17` (2026-11-12), `rustls-pki-types 1.15.1 -> 1.16.0`, `h2 0.4.20 ->
  0.4.21`, `hyper 1.12.0 -> 1.13.0`, `http 1.5.0 -> 1.6.0`, `mio 1.2.2 -> 1.2.5`, `jiff 0.2.35 -> 0.2.46` (lock only),
  `flate2 1.1.10 -> 1.1.11`, `zlib-rs 0.6.7 -> 0.6.9`, `libc 0.2.189 -> 0.2.191`, `wgpu-core/hal/naga/types 30.0.1 ->
  30.0.2` (with `wgpu` itself pinned `=30.0.1`: a patch-skewed wgpu stack, untested), `zvariant/zbus_names 5.15.0 /
  4.3.4 -> 5.15.1 / 4.3.5`, `uuid 1.26.0 -> 1.29.3`, `zerocopy 0.8.56 -> 0.8.66`.
- Added: `bit-set 0.11.1`, `bit-vec 0.10.2` (proptest 1.12), `core_detect 1.0.0` (proptest 1.12), `utf_types 1.0.0`
  (`utf8_iter 1.1.0`), `borsh 1.8.1` + `borsh-derive` (lock only, optional feature of another crate, not in the build
  graph: `cargo tree -i borsh` prints nothing), `windows-link 0.101.0` and `windows-sys 0.101.0`.
- Removed: `rand 0.9.5`, `rand_chacha 0.9.0`, `rand_core 0.9.5` (proptest 1.12 moves to rand 0.10, and
  `rand_xorshift 0.4.0 -> 0.5.0` is an update), `defmt`, `defmt-macros`, `defmt-parser` 1.x, `tinyvec_macros`, the old
  `objc2 0.5.2/0.6.4` (replaced by `0.5.3/0.6.5`).

New duplicate semver lines. Two views, both from the scratch copy (`resolve/`): the lock file lists optional
dependencies that no enabled feature compiles (`jiff`, `borsh`), so the build graph is what counts. Graph =
`cargo tree --workspace --target all -e normal,build,dev --prefix none`, unique `(crate, version)` per
`Cargo.lock.live` (798 packages), `Cargo.lock.cargo-update-only` (800) and `Cargo.lock.bumped` (798, with every
bump of this track); "line" = `1.x`, or `0.minor` below 1.0 (`graph.*.txt`).

- `cargo update` only (what `--dry-run` shows), new lines in the graph: **`windows-sys 0.101.0` and `windows-link
  0.101.0`** (next to `windows-sys 0.52/0.59/0.60/0.61` and `windows-link 0.2`; pulled by `anstyle-query 1.1.6` and
  `anstyle-wincon 3.0.12` under clap's `anstream`, `dirs-sys 0.5.0` under `directories 6.0.0`, and `polling 3.12.0`;
  Windows-only code; our own `windows-sys =0.61.2` pin is unaffected and stays), and the dev-only proptest set
  (`bit-set 0.11`, `bit-vec 0.10`, `core_detect 1`, `rand_xorshift 0.5`), `utf_types 1` (`utf8_iter 1.1.0`).
  Gone: `rand 0.9`, `rand_chacha 0.9`, `rand_core 0.9`, `rand_xorshift 0.4`, `tinyvec_macros`.
- With this track's manifest bumps as well, in addition: **`parking_lot 0.13`, `lock_api 0.5`, `parking_lot_core 0.10`**
  join `0.12.5 / 0.4.14 / 0.9.12` (wgpu, wgpu-core, wgpu-hal, epaint, arboard, postage still need 0.12.5);
  `fancy-regex 0.20` replaces `0.18`; gone from the graph: `sha3 0.11` (so `sha3` is no longer duplicated),
  `itertools 0.14`, `chrono 0.4`, `iana-time-zone`, `iana-time-zone-haiku`.
- `jiff 1.x` (`jiff 1.1.0` and `jiff-core/-static/-tzdb 1.x`) and `jiff 0.2.x` are lock entries only: neither is in
  the resolved graph (`cargo tree -i jiff@0.2.35` and `jiff@1.1.0` print "nothing to print" with `--target all`); the
  dry run merely moves the unused `jiff 0.2.35` entry to `0.2.46`. `borsh 1.8.1` is the same (lock only).
  `sha3 0.12.0` is already in the live graph beside `0.11.0` (arti 0.49).
- `deny.toml` has `multiple-versions = "warn"` and `wildcards = "deny"`: none of the above fails `cargo deny`.

## 7. Advisories (RustSec database on disk, 2026-12-05)

Method: every `[advisory]` of `~/.cargo/advisory-dbs/advisory-db-3157b0e258782691/crates/<name>/*.md` evaluated
against every `(name, version)` in `Cargo.lock.live`, `Cargo.lock.cargo-update-only` and `Cargo.lock.bumped`
(script in the scratchpad; withdrawn ones skipped; `patched`/`unaffected` ranges applied).

Closed by this track or by the lock refresh: **none of the vulnerability advisories** (lock-level evaluation) (the set of
affected `(crate, advisory)` pairs is identical before and after, apart from versions of the three `zbus*`
unmaintained notices). What changes:

- RUSTSEC-2026-0543 (`chrono` unmaintained, informational): `chrono 0.4.45` is in the live graph only through
  `zxcvbn 3.1.1` (wasm32 target dependency, `cargo tree -i chrono --target all`); zxcvbn 3.1.2 drops it, so the
  warning disappears from `cargo deny`/`audit` runs that consider all targets. `deny.toml` has no ignore for it.
- tokio: the floor, not the lock. RUSTSEC-2026-0384 (1.54.0 only; patched >= 1.54.1; yanked) and RUSTSEC-2026-0386
  (`AsyncFd::new`, unsound, patched >= 1.53.3); the live lock is at 1.54.1 already, so we are outside both; raise the
  manifest floor so a re-resolve cannot regress.
- Already outside, by pin: anyhow RUSTSEC-2026-0190 (>= 1.0.103), bytes RUSTSEC-2026-0007 (>= 1.11.1), rand
  RUSTSEC-2026-0097 (>= 0.10.1, and 0.8.6+ for the opaque-ke copy 0.8.8), rustix RUSTSEC-2026-0486 (>= 1.1.6),
  tracing-subscriber RUSTSEC-2025-0055 (>= 0.3.20), time RUSTSEC-2026-0009 (>= 0.3.47), openh264-sys2 RUSTSEC-2025-0008
  (>= 0.8.0), ed25519-dalek RUSTSEC-2022-0093 (>= 2), directories RUSTSEC-2020-0054 (a different, ancient crate line).
- Still open and unchanged (all already handled in `deny.toml` or informational): `crypto-bigint 0.5.5`
  RUSTSEC-2026-0387, `curve25519-dalek 4.1.3` RUSTSEC-2026-0620, `rsa 0.9.10` RUSTSEC-2023-0071 (arti),
  `bincode 2.0.1` RUSTSEC-2025-0141, `humantime 2.4.0` RUSTSEC-2026-0542, `paste 1.0.15` RUSTSEC-2024-0436,
  `ttf-parser 0.25.1` RUSTSEC-2026-0192, `zbus_names`/`zvariant`/`zvariant_derive` RUSTSEC-2026-0371/0370/0372.
  Of these, `curve25519-dalek 4.1.3` and `crypto-bigint 0.5` are exactly the opaque-ke 4 / voprf 0.5 stack that
  must not move (section 2), and are the reason a stable opaque-ke 5 is worth watching.
- Opened: none. Yanked in the resolved set: none (tokio 1.54.0, sha2 0.11.2 are avoided by the floors above).

## 8. Where the evidence is thin (not verified)

- No test of ours was run: the tree is read-only for this track and another agent holds the build. Differential
  probes reproduce the calls our code makes (listed per crate), not our test suite. In particular unrun: the `start_paused`
  tests against tokio 1.54.1, `parse_errors_keep_their_display_debug_and_source_text` and the config/address-book golden tests
  against toml 1.2.3 (the probe reproduces their inputs and outputs), the proptest-regressions replay itself, and the
  password tests with zxcvbn 3.1.2 (the probe reproduces `check`'s call).
- OpenH264: bitstream equality was measured on three synthetic screen-like streams only; it says nothing about real
  desktop content, B/P-frame behaviour under rate-control pressure, or hardware. 0.9.10 on Windows (MSVC/gnullvm)
  and macOS was not built (only `cargo check --target` is possible there and `source` compiles C++ with `cc`); the new
  `riscv64` build.rs arm is irrelevant to us. The security statement is "carries the upstream v2.7.0 hardening",
  not "closes a published CVE".
- `fuzz/` (nightly, libFuzzer, `fuzz/Cargo.lock`) was not rebuilt with `arbitrary 1.5.0`/`syn 3`; only the
  Unstructured API and derive were compiled and diffed in a probe crate.
- unicode-normalization: the normalization of the 105 Unicode 18 additions is shown to differ; I did not check
  whether a real user's password contains one.
- parking_lot 0.13 under contention (its main change) was not benchmarked.
- `rustls 0.23.48`, `wgpu 30.0.2`, `egui 0.38`, `zbus 6`, `netdev 0.48`, `ashpd 0.14` etc. are other tracks; the
  patch-skewed `wgpu-core 30.0.2` under `wgpu 30.0.1` in the dry run is untested.

## 9. Decisions to take when the pins are edited

1. `parking_lot`: take 0.13.0 only if the extra `parking_lot 0.12` line (wgpu/egui/arboard/postage) is acceptable and
   `rust-version = 1.95` stays; otherwise keep `0.12.5`. Nothing else in this track depends on it.
2. Manifest floors, all in the root `Cargo.toml`: `tokio = "1.54.1"`, `sha2 = "0.11.3"` (never the yanked 0.11.2),
   `anyhow "1.0.105"`, `thiserror "2.0.21"`, `serde_json "1.0.154"`, `toml "1.2.3"`, `clap "4.6.10"`, `bytes "1.12.2"`
   (unused by members; may be dropped), `zeroize "1.9.2"`, `sha3 "0.12.0"`, `fs-err "3.3.2"`, `proptest "1.12.0"`,
   `minicbor "=2.3.1"`, `unicode-normalization "=0.1.26"`, `zxcvbn "=3.1.2"`, `openh264 "=0.9.10"`, `arbitrary "=1.5.0"`
   (and `fuzz/Cargo.toml:23`). Keep `opaque-ke =4.0.1`, `argon2 =0.5.3`, `sha2_010 "0.10"`, `rand_core_06 "0.6"`,
   `rand =0.10.4`, `rand_core =0.10.1`, `rustix =1.1.6`, and every "already latest" pin.
3. After taking `openh264 =0.9.10`: re-cite the C++ lines (section 5) and replace "0.9.8" in the comments; `docs/DEPENDENCIES.md`
   rows for `openh264` should say it builds OpenH264 v2.7.0 (`1bca6231`), nasm optional, C++ compiler required.
4. `docs/DEPENDENCIES.md`: record toml/sha3/parking_lot/proptest/arbitrary/tokio/minicbor changes with the same
   verified-on date (2026-12-05); no new row (no new direct crate), and no new feature.
5. After the edit, the gate to run is the normal `cargo xtask verify` plus `cargo test -p tornect-core -p tornect-signal`
   (toml, minicbor, zxcvbn, unicode, sha3 call sites) and `cargo test -p tornect-codec` (OpenH264 round trips).

## 10. Sources

- crates.io API: `https://crates.io/api/v1/crates/<name>`, `.../<name>/<version>`, `.../<name>/<version>/dependencies`
  for every crate named above (queried 2026-12-05).
- Crate sources: `https://static.crates.io/crates/<name>/<name>-<version>.crate` for the old and new version of every
  crate in the verdict table, plus `lock_api-0.5.0`, `parking_lot_core-0.10.0`, `clap_builder-4.6.6/4.6.10`,
  `clap_derive-4.6.4/4.6.9`.
- Changelogs: `https://github.com/toml-rs/toml/blob/main/crates/toml/CHANGELOG.md`;
  `https://github.com/tokio-rs/tokio/blob/master/tokio/CHANGELOG.md`; `https://github.com/twittner/minicbor`
  (CHANGELOG, 2.3.1); `https://github.com/rust-random/rand/blob/master/CHANGELOG.md`; the `CHANGELOG.md` inside each
  crate archive (`sha2`, `sha3`, `zeroize`, `parking_lot`, `proptest`, `arbitrary`, `zxcvbn`, `clap`).
- OpenH264: `https://github.com/cisco/openh264/releases` (v2.7.0, 2.6.0, 2.5.1), the security advisory
  `https://github.com/cisco/openh264/security/advisories/GHSA-m99q-5j7x-7m9x`, the GitHub API
  `https://api.github.com/repos/cisco/openh264/git/ref/tags/v2.7.0` (`1bca6231`), `.../commits/4a2615fa...`,
  `.../compare/4a2615fa...1bca6231`, and the tag archive `https://github.com/cisco/openh264/archive/refs/tags/v2.7.0.tar.gz`.
- Unicode: `https://www.unicode.org/Public/18.0.0/ucd/DerivedAge.txt`.
- RustSec: `~/.cargo/advisory-dbs/advisory-db-3157b0e258782691/crates/{tokio,anyhow,bytes,rand,rustix,openh264-sys2,chrono,...}/`.
