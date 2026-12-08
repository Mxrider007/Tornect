# Group release-tooling (lane C): how a release is built and watched

Three findings of the pre-beta audit, all in `docs/audit/2026-12-05/audit2.json`:
supply-chain-release-5, supply-chain-release-2, supply-chain-release-7. They harden how a release
is built and watched. The next release is built from this code within hours, so a mistake here
stops the release: keep the changes exact, and test each refusal and each acceptance. One commit
per finding, each with a test that fails before the fix.

Read first: the three findings and their verdicts (print them with python3 or jq), then
`docs/RELEASING.md`, `xtask/src/dist.rs`, `xtask/src/pt.rs`, `xtask/src/avx512.rs`,
`.github/workflows/ci.yml`, `.github/workflows/release-smoke.yml` and `docs/research/ci.md`.

## 1. supply-chain-release-5: a release zip with an unchecked lyrebird signature

`cargo xtask dist` must refuse to package when lyrebird's signature was not checked (gpg or gpgv
missing), unless the trial switch `--allow-dirty` is given, as the second reviewer describes;
`pt-fetch` itself stays as it is. On this machine gpg and gpgv are installed and the signature
checks good, so the normal path must keep working: test both, through the functions' seams.

## 2. supply-chain-release-2: a release profile changed from outside the repository

`dist` looks for a release-profile override in every cargo configuration file that cargo merges
(the repository's, every ancestor directory's and `CARGO_HOME`'s), not only in the repository's
own, and refuses with the file's name and the offending line. And it refuses a non-empty
`RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS` or `CARGO_TARGET_<triple>_RUSTFLAGS`
in the environment (dist owns the flags that `BUILD-INFO.txt` states). Before you add the second
refusal, read how dist itself and this project's documented build commands set flags (the Windows
cross build, the AVX-512 guard, `docs/RELEASING.md`, the repository's `.cargo/config.toml`) and
make sure the refusal cannot fire on the documented way to run dist; say what you read. On this
build machine every heavy command runs as
`env CARGO_BUILD_JOBS=8 CARGO_INCREMENTAL=0 TMPDIR=<repo>/target/tmp cargo …`: none of those may
be refused, and say whether `CARGO_INCREMENTAL=0` changes a release build (the release profile's
own setting decides; read it). The reviewer's optional output check (the built executable must
not contain the string `TORNECT_DEV_REAUTH`): add it only if you can show from the code that a
true release build cannot contain that string for another reason (a help text, a log message);
otherwise leave it out and say why.

## 3. supply-chain-release-7: nobody notices a new advisory while main is quiet

A small new workflow `.github/workflows/advisories.yml`: a daily cron and `workflow_dispatch`,
permissions `contents: read` only, the checkout action pinned by the same commit SHA `ci.yml`
uses, the same pinned cargo-deny download and SHA-256 check as `ci.yml` (copy it exactly; add no
action), then `cargo-deny --locked fetch` and the advisory check (take the exact sub-command and
flags from how `ci.yml` and xtask call cargo-deny 0.20.2). Follow the conventions of `ci.yml` and
`docs/research/ci.md` (comments, naming, concurrency, timeouts). Do not add a cargo entry to
`dependabot.yml` (the exact `=` pins would churn). Check the file as far as it can be checked
here (YAML that parses; the cron expression; every `uses:` pinned by SHA), and say that it has
not run on GitHub.

## What you may not do here

Do not run `cargo xtask dist` or `cargo xtask pt-fetch` (dist takes an hour and writes the release
directory; the orchestrator runs it at the release): test through unit tests and through the
functions' seams. Do not run `cargo xtask verify` either (the gate runs on main after the merge);
run xtask's own tests with `cg test --workspace -- <filter>`.

In `doc_changes_needed`: the lines `docs/RELEASING.md` and `docs/research/ci.md` need.

## Files the other lanes are changing right now

Stay out of them:

- lane A: `crates/tornect-signal/src/fsm/`, `crates/tornect-signal/src/pairing.rs`,
  `crates/tornect-signal/src/messages.rs`, `crates/tornect-core/src/session_log.rs`,
  `crates/tornect-session/`, `apps/tornect/src/host.rs`, `apps/tornect/src/tor_cmd.rs`,
  `apps/tornect/src/ui/`;
- lane B: `crates/tornect-core/src/unattended/`, `crates/tornect-core/src/telemetry.rs`,
  `crates/tornect-core/src/keystore.rs`, `crates/tornect-signal/src/tor/`,
  `apps/tornect/src/unattended.rs`, and the `doctor` text in `apps/tornect/src/main.rs`.

Your own files, which the other lanes leave alone: `xtask/`, `.github/workflows/`.

## What the reviewers will weigh

Whether each new refusal can be bypassed (an override that dist still does not see: a
`config.toml` versus a `config` file without extension, `CARGO_HOME` unset, an `include` key, a
`[profile.release.package.*]` or `[profile.release.build-override]` table, a `--config` argument,
`RUSTC_WRAPPER`, `RUSTC`); whether a refusal can stop a legitimate release on this machine or on a
fresh clone; whether the unchecked-signature refusal also covers a signature that was checked and
is bad; whether the scheduled workflow has any write permission, runs code from an unpinned
source or can be triggered from a fork; and whether every new test fails without its fix.
