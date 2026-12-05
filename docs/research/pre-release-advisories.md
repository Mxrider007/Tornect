# Research: the pre-release's advisory check (2026-11-30)

The RustSec database fetched on 2026-11-30 (`8cfccd2c2091`, commit of 2026-11-30 14:01:19 +0100) holds five advisories
that the lockfile of `d10b35f` reached, so `cargo deny --offline check` failed (advisories FAILED; bans, licenses and
sources ok). Everything below was read on 2026-11-30 from the advisory texts in
`~/.cargo/advisory-dbs/advisory-db-3157b0e258782691/crates/<crate>/<ID>.md`, from the crate sources in
`~/.cargo/registry/src/` and from the crates.io API (`https://crates.io/api/v1/crates/<name>[/<version>/dependencies]`).
Nothing here was run on an AVX-512 machine; the dev VM's CPU was not tested for it.

Outcome: three lockfile updates (`curve25519-dalek` 5.0.0 to 5.1.0, `rustix` 1.1.4 to 1.1.6, `url` 2.5.8 to 2.5.9),
three ignores in `deny.toml` (RUSTSEC-2026-0620 for the 4.1.3 copy, -0459, -0542), and two guards so that an ignore
cannot hide an affected configuration.

## 1. The lock diff, line by line

`cargo update -p curve25519-dalek@5.0.0 --precise 5.1.0`, `-p rustix@1.1.4 --precise 1.1.6`,
`-p url@2.5.8 --precise 2.5.9`, online (an `--offline` run resolved `tempfile`'s `getrandom` to 0.3.4 behind the
resolver's back and was discarded). The workspace's own pin `rustix = "=1.1.4"` (root `Cargo.toml`) became `=1.1.6`:
`cargo update --precise` cannot pass an exact requirement.

| Lock change | Why |
|---|---|
| `curve25519-dalek` 5.0.0 to 5.1.0 (checksum), and `ed25519-dalek` 3.0.0's dependency line | the fix of RUSTSEC-2026-0620 |
| `rustix` 1.1.4 to 1.1.6 (checksum) and the `rustix 1.1.4` to `rustix 1.1.6` dependency lines of its dependents (14 lines: calloop, calloop-wayland-source, gethostname, polling, smithay-client-toolkit, tempfile, tornect, tornect-platform, tornect-signal, wayland-backend, wayland-client, wayland-cursor, x11rb, zbus) | the fix of RUSTSEC-2026-0486 |
| `url` 2.5.8 to 2.5.9 (checksum) | the fix of RUSTSEC-2026-0592 |
| `form_urlencoded` 1.2.2 to 1.2.3 (checksum) | url 2.5.9 requires `form_urlencoded` `1.2.3` (`url-2.5.9/Cargo.toml`) |

No dependency was added or removed: the dependency lists of the four crates are unchanged in the lock.

Changelogs and sources read:

- `curve25519-dalek-5.1.0/CHANGELOG.md`: "5.1.0 - 2026-11-29. Security: Fix the AVX-512 IFMA backend returning invalid
  points for certain valid inputs (issue 934)". Also new, additive: `CompressedEdwardsY::{decompress_rfc8032,
  decompress_nist_full}`, `EdwardsPoint::vartime_triple_scalar_mul_basepoint`, `HalfWidthScalar`, a faster
  `FieldElement51` square, Lean verification. `rust-version = "1.85.0"` (same as 5.0.0; the pin is 1.96.0). Its
  dependency requirements in `Cargo.toml` are the 5.x ones (`digest` 0.11, `rand_core` 0.10, `sha2` 0.11).
- `rustix-1.1.6`: `rust-version` 1.63 to 1.65 (`Cargo.toml`); `libc` requirement 0.2.171 to 0.2.182, `bitflags`
  2.4.0 to 2.9.2 (the lock already held newer versions of both, so nothing else moved). `diff -r rustix-1.1.4/src
  rustix-1.1.6/src` touches the libc and linux_raw backends widely (56 changed lines mention `unsafe`); the advisory
  (RUSTSEC-2026-0486, `https://github.com/bytecodealliance/rustix/commit/8e6aaa6713d2bb64b1fdd8c472e3a32a10a76d70`)
  is that the six xattr functions marked unwritten bytes initialized for a zero-length buffer. The crate has no
  per-version changelog (`CHANGES.md` covers 0.38 to 1.x). Tornect calls no xattr function (`grep -rn xattr crates
  apps xtask`: nothing); its uses are `termios`, `fs::open`, `statvfs`, `mknodat` and `process` (DEPENDENCIES.md).
- `url-2.5.9/src/origin.rs`: the `blob:` inner URL's origin is taken only for `http`, `https` and `file`, otherwise
  opaque (the fix of RUSTSEC-2026-0592, `https://github.com/servo/rust-url/pull/1186`); a behaviour change only for
  `blob:` URLs with another inner scheme. Tornect calls no `Url::origin` (grep: nothing); `igd-next` and
  `tor-chanmgr` use `Url` for HTTP and proxy addresses. `rust-version` 1.63, dependencies unchanged.
- `form_urlencoded-1.2.3`: only the `percent-encoding` requirement (2.3.0 to 2.3.2) differs from 1.2.2.

## 2. RUSTSEC-2026-0620, curve25519-dalek: the 4.1.3 copy that stays

Advisory text: `crates/curve25519-dalek/RUSTSEC-2026-0620.md` (2026-11-29; patched `>= 5.1.0`; `unaffected < 1.1.0`;
arch x86_64). Only the AVX-512 backend returns wrong results ("No other backends are affected: serial, fiat, and simd
(AVX2) are all fine"). How it is enabled, per the advisory's table:

| Version | How the AVX-512 backend is enabled |
|---|---|
| 5.0.0 | `--cfg curve25519_dalek_backend="avx512"`, or `target_feature=+avx512ifma,+avx512vl` (or `-C target-cpu=native` on an AVX-512 target) on rustc 1.89 or later; and the CPU must have the features |
| 4.0.0 to 4.1.3 | compiled with nightly, and the CPU must have `avx512ifma` and `avx512vl` |

Source check of 4.1.3 (`curve25519-dalek-4.1.3`): `build.rs` lines 38 to 45 print `cargo:rustc-cfg=nightly` only when
`rustc_version::version_meta().channel == Nightly`; `src/backend/mod.rs` lines 49, 56, 91, 103 and 123 gate every
AVX-512 item on `#[cfg(all(curve25519_dalek_backend = "simd", nightly))]`.

Who depends on 4.1.3 (`cargo tree --offline -i curve25519-dalek@4.1.3`): ed25519-dalek 2.2.0 and x25519-dalek 2.0.1
(through tor-llcrypto 0.45), opaque-ke 4.0.1 and voprf 0.5.0 (the unattended PAKE). Why it cannot move:

- crates.io (2026-11-30): no 4.x after 4.1.3 is usable; 4.2.0 is yanked. The 5.x line is incompatible with those
  crates' `^4` requirements.
- opaque-ke: 4.0.1 (2025-11-03) is the newest stable; `5.0.0-pre.0` (2026-11-13) requires `voprf ^0.6.0-pre.2`,
  `curve25519-dalek ^5` (optional) and `elliptic-curve ^0.14.3`, so it would clear this ignore and RUSTSEC-2026-0387,
  but it is a pre-release of the PAKE and changes its wire and key formats; not taken. `4.1.0-pre.2` still needs
  `curve25519-dalek ^4`. voprf: 0.5.0 stable; `0.6.0-pre.2` (2026-11-05) requires `curve25519-dalek ^5`.
- Arti: tor-llcrypto 0.48.0 and 0.49.0 need `curve25519-dalek ^5.0` (crates.io dependencies, local index cache), so an Arti update takes Arti's share off 4.1.3, but opaque-ke and voprf would keep it.

Why the ignore is safe for Tornect: its builds use stable rustc 1.96.0 (`rust-toolchain.toml`), so `cfg(nightly)` is
never set and no AVX-512 code is compiled into 4.1.3. Nightly is used only by `cargo +nightly fuzz` (fuzz/ is
outside the workspace, ships nothing). Guards:

1. `deny.toml` `[bans]`: `{ crate = "curve25519-dalek:>=5.0.0, <5.1.0" }` (version-range syntax from
   `https://embarkstudios.github.io/cargo-deny/checks/bans/cfg.html`, cargo-deny 0.20.2) refuses the vulnerable 5.0.x.
   Proven to fire on a scratch copy of the workspace with the old lock: `error[banned]: crate 'curve25519-dalek =
   5.0.0' is explicitly banned`, `bans FAILED`.
2. `xtask/src/avx512.rs`, run first by `cargo xtask verify` and `cargo xtask dist`: refuses a `rustc -vV` release that
   is not plain stable (nightly, beta, dev), `RUSTC_BOOTSTRAP`, a nightly `RUSTUP_TOOLCHAIN`, and any `target-cpu=`,
   `avx512` or `curve25519_dalek_backend` in `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`,
   `CARGO_TARGET_*_RUSTFLAGS`, `rust-toolchain.toml`, `.cargo/config.toml` and `$CARGO_HOME/config.toml`.
   Any `target-cpu=` is refused, not only `native`: named AVX-512 CPUs (icelake, x86-64-v4) enable the same features.
   Also refused (round 2): `--cfg nightly` in any rustflags source (with RUSTC_BOOTSTRAP, a stable compiler then compiles
   4.1.3's `feature(...)` lines and its IFMA backend), a `RUSTC_BOOTSTRAP` key in any configuration file (cargo's `[env]`
   table), the compiler keys as dotted keys or inline tables, an `include` key (the guard cannot follow it), and
   CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER. `dist` alone also refuses `RUSTC` and `RUSTC_WRAPPER`, because BUILD-INFO.txt
   records the compiler of `rustc` on PATH.
3. After the build, `dist` runs `cargo build` with `--message-format=json-render-diagnostics` and reads that build's own
   messages (`check_cargo_messages`): for every curve25519-dalek `build-script-executed` message it refuses a `nightly`
   or avx512-backend cfg, and for every `compiler-artifact` library unit it reads the dep-info file beside the hashed
   rlib/rmeta and refuses one that lists `backend/vector/ifma`. It refuses a build that reports no build script or
   no library unit of the crate. Fresh units are reported by cargo too, so stale target directories cannot satisfy it.
   Checked against cargo's real output for 4.1.3 (`"cfgs":[...]`, `"filenames":[...]`, dep-info `deps/curve25519_dalek-<hash>.d`
   next to the hashed `.rmeta`; the uplifted `libcurve25519_dalek.rlib` has none). Reference: a stable dist build lists only
   `vector/avx2/` and `vector/scalar_mul/`.
   Limits: `verify` has no post-build check (it relies on the pre-checks above); a `RUSTC_WRAPPER` (allowed in `verify`)
   that injects `--cfg nightly` and RUSTC_BOOTSTRAP for this crate alone is caught in `dist` only by the dep-info check,
   which a wrapper that also rewrites the compiler's file output could defeat; parent-directory cargo configs and
   `$CARGO_HOME` are read as text, so TOML escapes are not decoded.
   The release's CI workflows set no rustflags (`grep` of `.github` at `d10b35f`: nothing).

## 3. RUSTSEC-2026-0459, libsqlite3-sys 0.37.0 (bundled SQLite below 3.54.0)

Advisory text: `crates/libsqlite3-sys/RUSTSEC-2026-0459.md` (CVE-2026-119375): SQLite before 3.54.0 can return
uninitialized page-cache memory when a database file is opened with a sibling `-wal` file whose page size differs; "the
attack vector is local and needs the victim to open the files"; fixed in libsqlite3-sys 0.39.0 (rusqlite 0.41).

Why it is not taken (corrected 2026-12-01, review SR1-L2): crates.io dependency requirements: tor-dirmgr 0.46.0 needs
`rusqlite >=0.36.0, <0.40.0`; 0.47.0 and 0.48.0 need `<0.41.0`; rusqlite 0.41.0 is the first with libsqlite3-sys 0.39.
**tor-dirmgr 0.49.0 (published 2026-12-01 13:01 UTC) needs `>=0.36.0, <0.43.0`**, so since today Arti 0.49 (arti-client
0.49.0, rust-version 1.92) allows the fixed rusqlite; the earlier statement that no Arti release does is out of date.
Tornect stays on Arti 0.45 for slice.2: a four-minor update touches every `tor-*` crate and the onion service code, and is
a task of its own. It would also take Arti off curve25519-dalek 4.1.3 (tor-llcrypto 0.48.0 needs curve25519-dalek `^5.0`,
ed25519-dalek `^3.0`, x25519-dalek `^3.0.0`), leaving opaque-ke and voprf. `tor-dirmgr` is rusqlite's only dependent
(`cargo tree --offline -i rusqlite`). The bundled SQLite is 3.51.3 (`libsqlite3-sys-0.37.0/sqlite3/sqlite3.h` line 149),
still below 3.54.0.

Reach in Tornect: tor-dirmgr opens `<cache>/dir.sqlite3` (`tor-dirmgr-0.45.0/src/storage/sqlite.rs` 194 to 238),
Arti's cache of public network documents. Tornect passes the cache to Arti itself
(`crates/tornect-signal/src/tor/config.rs`, `tor_client_config`: `TorClientConfigBuilder::from_directories(state,
cache)` with `Paths::arti_cache_dir()`, `crates/tornect-core/src/paths.rs`):

| OS | Cache directory | Protection |
|---|---|---|
| Linux | `$XDG_CACHE_HOME/tornect/arti` (`~/.cache/tornect/arti`), or `$TORNECT_HOME/cache/arti` | created `0700` by `create_private_dir` (a unit test asserts it); Arti's fs-mistrust checks the blob directory with `check_content()` and the `dir.lock` and `dir.sqlite3` files before opening, and refuses anything another user can write (`sqlite.rs` 198 to 212) |
| macOS | `~/Library/Caches/Tornect/arti` | the same `0700` and fs-mistrust; not run here |
| Windows | `%LOCALAPPDATA%\Tornect\cache\arti` | not created `0700` (`create_private_dir` in `crates/tornect-core/src/keystore.rs` sets a mode under `cfg(unix)` only): the user profile's inherited ACL; fs-mistrust's permission checks are written for Unix (`fs-mistrust-0.15.1/src/lib.rs` gates its ownership and mode logic on `target_family = "unix"`), so on Windows nothing beyond the ACL is checked (not verified on a device) |

An attacker would have to write a crafted `dir.sqlite3` and `dir.sqlite3-wal` pair into the user's private cache
directory, which already means code running as that user, or administrative access. Tornect never opens a database
file a peer wrote; the cache is filled by Arti's own parsing of directory documents, not by copying files. Residual
effect: an uninitialized-memory read in the process that opened it, local only. The ignore holds until Tornect adopts Arti 0.49 or later (open task); re-check it at every Arti update.

**Update 2026-12-05: closed.** Tornect moved to Arti 0.49.0 and an explicit `cargo update -p rusqlite` took rusqlite
0.42.0 with libsqlite3-sys 0.40.0, which bundles SQLite 3.54.1 (`libsqlite3-sys-0.40.0/sqlite3/sqlite3.h` line 149);
`deny.toml`'s ignore is removed and `cargo deny --offline --locked check` passes without it. The same update took
Arti off curve25519-dalek 4.1.3: it is now reached through opaque-ke 4.0.1 and voprf 0.5.0 only, so the
RUSTSEC-2026-0620 ignore and its xtask guard stay for those two (`update-2026-12-arti.md` §5, §6).

## 3a. Review round 1 (2026-12-01): the guard after the build, and the fuzz lock

- SR1-L1: `xtask/src/avx512.rs` `check` now also probes `$RUSTC_WRAPPER $RUSTC -vV` (as `rustc_version` does), refuses
  CARGO_BUILD_RUSTC, CARGO_BUILD_RUSTC_WRAPPER, RUSTC_WORKSPACE_WRAPPER and the config keys `rustc`, `rustc-wrapper`,
  `rustc-workspace-wrapper`, reads the root `.cargo/config` and the configuration of every parent directory, and matches
  flags with `_` read as `-`. `check_build_scripts` (reading `<target-dir>/<triple>/release/build/curve25519-dalek-*/output`) ran at the end of dist's `build`; round 2 found it checked directories rather than this build (stale outputs satisfied it) and replaced it with the message check of guard 3 (section 3b).
- SR1-L3: `fuzz/Cargo.lock` took curve25519-dalek 5.1.0, url 2.5.9 (form_urlencoded 1.2.3) and rustix 1.1.6
  (`cargo update --precise`; `cargo metadata --locked` passes). Its 4.1.3 copy still builds the IFMA backend under
  `cargo +nightly fuzz`: run it with `RUSTFLAGS='--cfg curve25519_dalek_backend="serial"'` (docs/DEPENDENCIES.md). cargo-deny
  on `fuzz/` (`--manifest-path fuzz/Cargo.toml`, deny.toml of the root) still reports seven advisories there (ctutils,
  rustls-webpki, tokio, zstd, zstd-safe, zstd-sys: RUSTSEC-2026-0385, -0382, -0386, -0391, -0398, -0403, and -0410, the wasm32 shim of zstd-sys 2.0.16): the fuzz lock is stale beyond the
  three advisories of this round; nothing of it ships.
  Update 2026-12-05: with the move to Arti 0.49 the fuzz lock was re-seeded from the workspace lock (every shared crate at
  the workspace's version); cargo-deny on `fuzz/` now reports no advisory. The `--cfg curve25519_dalek_backend="serial"`
  rule for nightly fuzz runs stays: opaque-ke and voprf still bring 4.1.3.

## 3b. Review round 2 (2026-12-01)

- SR2-L1 (a `--cfg nightly` in rustflags plus RUSTC_BOOTSTRAP from cargo's `[env]` table compiles 4.1.3's IFMA backend on
  stable, invisible to the pre-checks): confirmed in `curve25519-dalek-4.1.3/src/lib.rs` 13 to 24 and
  `src/backend/vector/mod.rs` 19. Fixed by the guard-2 additions and the dep-info check of guard 3.
- SR2-L2 (`check_build_scripts` read directories, so stale outputs satisfied it, and dotted compiler keys, inline tables
  and `include` passed the line scan): fixed by binding the check to this build's cargo messages, and by refusing dotted
  and inline compiler keys and `include`. Relocated build-dirs no longer matter: the check follows the paths cargo reports.
- SR2-L3 (BUILD-INFO.txt probes `rustc` from PATH while cargo may build with `$RUSTC` and `$RUSTC_WRAPPER`): `dist`
  refuses both variables (`release_env_hazards`); `verify` keeps them allowed.
- SR2-L4: the ledger, this note, deny.toml's comments and decision M1-93 (Arti >= 0.49 deferred) corrected.

## 4. RUSTSEC-2026-0542, humantime 2.4.0 (unmaintained, informational)

`crates/humantime/RUSTSEC-2026-0542.md`: unmaintained, no vulnerability. Dependents (`cargo tree --offline -i
humantime`): arti-client, humantime-serde, retry-error, tor-checkable, tor-dircommon, tor-dirmgr, tor-guardmgr and
more. crates.io: arti-client 0.46.0, 0.47.0, 0.48.0 and 0.49.0 each require `humantime ^2` and `humantime-serde ^1.1.1`, so
no Arti release drops it, the Arti >= 0.49 update included. Ignored with that reason; drop it when Arti does.

## 5. The check after the changes

`/home/mx/Tornect/target/tools/cargo-deny-0.20.2-x86_64-unknown-linux-musl/cargo-deny --offline check`: `advisories ok,
bans ok, licenses ok, sources ok` against database commit `8cfccd2c2091` (2026-11-30 14:01:19 +0100).

## Not verified

- Behaviour on an AVX-512 CPU: no test machine; the guards rest on the advisory and on reading 4.1.3's `build.rs`.
- Windows: that the profile's ACL keeps other users out of `%LOCALAPPDATA%\Tornect\cache` (the Windows default;
  not tested here) and that nothing else writes there.
- Arti 0.49's behaviour: only its crates.io requirements were read (tor-dirmgr 0.49.0 allows rusqlite `<0.43.0`;
  tor-llcrypto 0.48.0 and 0.49.0 need curve25519-dalek `^5.0`), nothing was built with it.
- The round-2 guards on a nightly toolchain, with `--cfg nightly` and RUSTC_BOOTSTRAP, and on an AVX-512 CPU: unit tests
  and a run against cargo's real messages for 4.1.3 only; a dist build with the new message check was not run end to end.
