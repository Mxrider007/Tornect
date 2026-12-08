# Group release-tooling-2 (lane E): the compiler pin is enforced, and CI says what it ran

On 2026-12-07 a security reviewer read the compiler pin (commit `d60ba747`, decision M1-98: Rust
1.96.1 now, 1.100.1 after the beta) and the other dependency work that nobody had reviewed. The
pin itself stands. What does not hold is in this brief. The beta is built with this code within
hours, so a mistake here stops the release: keep each change exact, and test every refusal and
every acceptance. One commit per item, each with a test that fails before the fix.

Your lane is new and starts from the head of the group `release-tooling` (`git log --oneline
687a90cd..HEAD -- xtask .github`), which gave `cargo xtask dist` one tested function for its refusals before a build
(`preflight` / `release_preflight` in `xtask/src/dist.rs`), which runs before anything is fetched
and again before each platform's build. Build on it. Read first: that range, `xtask/src/dist.rs`,
`xtask/src/avx512.rs`, `xtask/src/main.rs` (the gate), `rust-toolchain.toml`,
`.github/workflows/ci.yml`, `docs/RELEASING.md`, the "Rust toolchain" table of
`docs/DEPENDENCIES.md`, and `docs/research/update-2026-12-toolchain.md`.

## 1. The release build and the gate accept any stable compiler (the finding)

Today the only compiler check is `avx512::hazards`: it refuses a `release:` line that is empty or
holds a `-` (nightly, beta, dev), and a `RUSTUP_TOOLCHAIN` that contains "nightly".
`release_env_hazards` refuses `RUSTC` and `RUSTC_WRAPPER`. `Tools::probe` writes `rustc -vV` into
`BUILD-INFO.txt` and compares it with nothing, while llvm-mingw's clang must match its pin
exactly. So `RUSTUP_TOOLCHAIN=1.96.0 cargo xtask dist` or `cargo +stable xtask dist` builds the
zips with a compiler no gate ran (this machine has 1.92.0, 1.96.0, 1.96.1 and a `stable` that is
1.99.1), and Rust 1.94 to 1.96.0 carry the miscompilation that 1.96.1 exists to fix
(rust-lang/rust issue 158206). `cargo xtask verify` says "all gates green" on such a compiler
too. The first reader rated this medium, the second low (it needs the release builder's own
mistake, and `BUILD-INFO.txt` shows it); both ask for the same fix:

- `dist` (in the preflight, so before anything is fetched and again before each platform's
  build) and `verify` (at its start, beside the AVX-512 guard) read `[toolchain] channel` from
  `rust-toolchain.toml` and refuse unless the compiler that cargo will use reports exactly that
  `release:`. Probe the compiler the way `avx512::check` already resolves it, not a bare `rustc`
  from `PATH`. The refusal names the compiler found, the pin, and what to do (`rustup` reads
  `rust-toolchain.toml` by itself: unset `RUSTUP_TOOLCHAIN`, drop the `+toolchain` argument).
- A non-empty `RUSTUP_TOOLCHAIN` that does not name the pinned release is refused by itself, with
  its own sentence (the channel, or a full toolchain name that begins with the channel and a `-`,
  such as `1.96.1-x86_64-unknown-linux-gnu`, is the pin).
- If, and only if, `docs/DEPENDENCIES.md` already states the compiler's commit hash in a form a
  test can tie a constant to (as `the_llvm_mingw_pin_matches_the_docs` does for llvm-mingw), also
  compare `commit-hash:`; otherwise leave the hash out and say so.
- Unit tests of the comparison, through its seam: `release: 1.96.0` and `release: 1.99.1` are
  refused when the file pins 1.96.1, `1.96.1` passes, each `RUSTUP_TOOLCHAIN` form does what the
  rule says, and the channel really comes from the repository's `rust-toolchain.toml` (a test
  that fails if someone hard-codes the version in xtask instead).
- Correct the doc comments that claim more than the code did (`avx512.rs` near
  `release_env_hazards`; the sentence in `deny.toml` about "the toolchain pinned in
  rust-toolchain.toml" may stay if it is now true: say which).

Make sure the documented ways to run the gate and dist still pass: on this machine every heavy
command runs as `env CARGO_BUILD_JOBS=8 CARGO_INCREMENTAL=0 RUST_TEST_THREADS=4 TMPDIR=… cargo …`
through `target/tools/cg`, in a tree whose `rust-toolchain.toml` selects 1.96.1; CI installs the
toolchain from the same file. Show the refusal live once, cheaply and without building anything:
`RUSTUP_TOOLCHAIN=1.96.0 target/tools/cg xtask verify` must stop at the new check within
seconds (it stops before any gate step; if it does not stop, kill it at once and say so). That
one run of `cargo xtask verify` is allowed for this; a full gate run is not.

## 2. `BUILD-INFO.txt` names an llvm-mingw hash that dist never checks

`dist` writes the pinned release asset's SHA-256 into `BUILD-INFO.txt`, but `LlvmMingw::find`
checks only clang's version line and hashes the five files of `LLVM_MINGW_LINKED`;
compiler-rt's builtins archive (`lib/clang/<n>/lib/windows/libclang_rt.builtins-x86_64.a`), which
is linked into `tornect.exe` as well, is not hashed. Make the file say only what is true: either
add the builtins archive to what is hashed and recorded (if its path is stable for the pinned
release: look in `~/.local/opt/llvm-mingw-20260908-ucrt-ubuntu-22.04-x86_64`), or word the line so
that a reader sees which hash was checked here and which is only the pin's name. Read first what
reads these lines (`.github/workflows/release-smoke.yml`, `docs/RELEASING.md`, the xtask tests):
nothing that parses `BUILD-INFO.txt` may break. Test the wording or the list through a unit
test.

## 3. The compiler versions a reader is told

`Cargo.toml` says `rust-version = "1.95"` and the README tells people who build from source
"Rust 1.95 or newer", but only 1.96.1 is ever gated, and 1.95 and 1.96.0 carry the miscompilation
above. Try `rust-version = "1.96.1"` for the workspace (and `fuzz/Cargo.toml`, if it sets one):
`Cargo.toml` is yours for this one line. Then run clippy for both targets (`cg clippy --workspace
--all-targets -- -D warnings` and `winlint`) and the lock check (`cg metadata --locked
--format-version 1 >/dev/null`; `Cargo.lock` must not change). If everything stays clean with no
other change, keep it, in its own commit. If clippy now asks for code changes anywhere, do NOT
make them (three other lanes are editing those files): put the line back, and say what clippy
asked for. Either way give, in `doc_changes_needed`, the README sentence and the correction for
`CLAUDE.md`'s "Coding conventions" line (it still says `rust-version = 1.90`).

## 4. CI says which compiler it ran, and runs the fake desktop bus for real

In `.github/workflows/ci.yml` (follow its conventions and `docs/research/ci.md`; add no action):

- every job prints `rustup --version` and `rustc -vV` before it builds (today only the gate job
  prints a version), and a job that does not go through `cargo xtask verify` fails when
  `rustc -vV`'s `release:` differs from `rust-toolchain.toml`'s channel (a short shell step; on
  the Windows runner mind the shell);
- the Gate job sets `TORNECT_FAKE_BUS: 1` for its `cargo xtask verify` step and installs
  `dbus-daemon` with the `apt-get install` line that is already there (on Ubuntu 26.04 the
  package that owns `/usr/bin/dbus-daemon` is `dbus-daemon`). Without that switch the fake
  portal's tests return early when no `dbus-daemon` is on the `PATH`
  (`crates/tornect-capture/src/wayland/fake_bus.rs`, `FakeBus::start`), so the wire assertions of
  commit `3d7c721d` may never have run in CI. Read which tests use `FakeBus` and say whether any
  of them could fail on a runner for a reason that is not a defect (no session, no display):
  if one can, say which, and leave the switch out rather than turn CI red before a release.

Check the file as far as it can be checked here (YAML that parses; actionlint, if the group
before yours left it under `target/tmp/`), and say that it has not run on GitHub.

## What you may not do here

Do not run `cargo xtask dist` or `cargo xtask pt-fetch`, and no `cargo xtask verify` beyond the
one refused run of item 1: test through unit tests and through the functions' seams
(`cg test --workspace -- <filter>`).

In `doc_changes_needed`: the lines `docs/RELEASING.md` needs (step 3 compares the `rustc` line of
both `BUILD-INFO.txt` files with the pin; what dist and the gate now refuse), the rows
`docs/DEPENDENCIES.md` and `docs/VERIFICATION.md` need, the README and `CLAUDE.md` sentences of
item 3, and what `docs/research/ci.md` needs for item 4.

## Files the other lanes are changing right now

Stay out of them:

- lane A (the terminal host and the command line): `apps/tornect/src/host.rs`,
  `apps/tornect/src/tor_cmd.rs`, `apps/tornect/src/direct.rs`, `apps/tornect/src/prompt.rs`,
  `crates/tornect-net/`, `crates/tornect-session/`, `crates/tornect-signal/src/fsm/`,
  `crates/tornect-signal/src/pairing.rs`, `crates/tornect-core/src/session_log.rs`,
  `crates/tornect-core/src/config.rs`;
- lane B (the log file's follow-ups, then the Tor embedding): `crates/tornect-core/src/telemetry.rs`,
  `crates/tornect-core/src/keystore.rs`, `crates/tornect-core/src/unattended/`,
  `crates/tornect-signal/src/tor/`;
- lane C (the Wayland desktop grant, then the Linux host): `crates/tornect-capture/src/wayland/`,
  `crates/tornect-platform/src/logind.rs`, `polkit.rs`, `reauth.rs`, `hotkey.rs`;
- lane D (the Windows host, then the window): the Windows modules of
  `crates/tornect-platform/src/`, `apps/tornect/src/main.rs`, `apps/tornect/src/ui/`.

Your own files, which the other lanes leave alone: `xtask/`, `.github/workflows/`,
`rust-toolchain.toml`, and the one `rust-version` line of `Cargo.toml` (and of
`fuzz/Cargo.toml`).

## What the reviewers will weigh

Whether a release can still be built, or a gate still pass, with a compiler other than the pinned
one (an environment variable, a `+toolchain` argument, a rustup override, a `rustc` earlier on
the `PATH`, a toolchain file in a parent directory); whether the new refusals can fire on the
documented way to run the gate or dist, here or in CI (a false refusal stops the release);
whether `BUILD-INFO.txt` now says only what was checked, and nothing that reads it broke;
whether the CI changes can turn a green run red for a reason that is not a defect; and whether
every new test fails without its fix.
