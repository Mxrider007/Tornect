# CLAUDE.md — Tornect operating manual

Tornect is a decentralized remote-desktop and game-streaming app: Tor onion v3 for
identity + rendezvous, direct hole-punched QUIC for media, Tor itself as the
always-works fallback. No servers, no accounts, no port forwarding. Rust, one
binary, Linux/Wayland + Windows + macOS.

**`docs/PLAN.md` is the single source of truth** (research → architecture →
milestones → execution kit). This file is the always-in-context digest of the
rules; when in doubt, open the plan section cited.

## Repository map

```
Cargo.toml                  workspace: pins + lints for every crate (docs/DEPENDENCIES.md explains each)
crates/tornect-core         ids (onion v3), ed25519 identities, file keystore, config, paths, tracing, sessions.log; encrypted unattended grant store + MutationGuard/ReAuth entry point + ReadinessSnapshot (§B.8.9, §B.8.6.2, §B.8.14) + the IPC message types/CBOR codec (unattended::ipc, no I/O; §B.8.7.4)
crates/tornect-signal       Arti onion service + CBOR envelope protocol + pairing/SAS + unattended PAKE auth + attempt limiter + the HELLO…ACCEPT host FSM behind BlockWindow/LocalAllow traits (§B.8.4–B.8.5, §B.8.14)   (M1)
crates/tornect-net          candidates, UPnP/NAT-PMP/PCP, STUN, hole punch, key-pinned quinn, Tor tunnel  (M2)
crates/tornect-proto        media wire format, packetizer, FEC, jitter buffer, pacer, ABR, stats            (M3)
crates/tornect-capture      VideoSource + wayland (portal + PipeWire via dlopen) | x11 | gdi backends + test card; later wgc | sckit   (M3/M6)
crates/tornect-codec        Encoder/Decoder + ffmpeg hw backends + software fallback                        (M3)
crates/tornect-audio        capture, Opus, playback                                                          (M5)
crates/tornect-input        16-byte input events, client capture, host inject backends                      (M5)
crates/tornect-platform     OS session services (§B.8.8): presence, lock, keep-awake, autostart, OS re-auth backends, hotkeys, readiness, owner-only IPC endpoint   (M1 scaffold / M6)
crates/tornect-session      the Tor media session (MediaHost/MediaViewer, decision M1-43; the slice); later the host/client state machines, the UI-backed BlockWindow/LocalAllow impls + Candidates onward (§B.8.14)   (M4)
apps/tornect                CLI + the egui window (src/ui/: manual winit loop, egui-winit + egui-wgpu, no eframe; decision M1-50) + host-role IPC server loop dispatching to the MutationGuard (§B.8.7.4); the Iced shell later   (M4/M8)
xtask                       cargo xtask verify | lint-all | pt-fetch | dist | ffmpeg-fetch | soak
tests/integration           loopback e2e, signaling-over-localhost-tor mocks, unattended adversarial suite (§B.8.15)   (M1)
tests/netem                 scripted latency/loss/jitter harness (linux netns; runs in CI)
docs/PLAN.md                the plan (verbatim copy of TORNECT_PLAN.md at repo root)
docs/UI_PLAN.md             the UI plan (verbatim copy of TORNECT_UI_PLAN.md; Iced shell + egui HUD, U0–U5 — reconciled in PLAN.md Part G)
docs/DEPENDENCIES.md        dependency → version → why → build requirements → verified-on
docs/VERIFICATION.md        acceptance ledger: VERIFIED / CI / NEEDS-DEVICE(os) / OPEN
docs/RELEASING.md           how a slice pre-release is made: advisory fetch, gate, `cargo xtask dist`, checks, tag, notes (packaging/release/)
docs/research/*.md          sourced API notes the implementers code from
docs/notes/m<N>-state.md    per-milestone hand-off notes (write before /clear)
.claude/agents/*.md         subagent roster (§D.3); .claude/commands/{milestone,verify,research}.md
.githooks/pre-commit        fmt + clippy gate (enable: git config core.hooksPath .githooks)
```

Dependency direction: `core → {signal, net, proto, capture, codec, audio, input, platform} → session → app`.
Never upward. Only `tornect-signal` imports Arti; only `tornect-net` touches sockets/quinn;
`tornect-platform` implements traits that `tornect-core::unattended` defines (`ReAuth`, `Presence`), never the reverse.

## Commands

```bash
cargo xtask verify                 # fmt --check, clippy -D warnings (all targets), test, doc (-D warnings)
cargo xtask lint-all               # fmt + clippy only
cargo run -p tornect -- id         # M0 acceptance: prints this machine's Tornect ID (56-char .onion)
cargo run -p tornect -- doctor     # environment report
TORNECT_HOME=$PWD/target/tornect-test/g1 cargo run -p tornect   # the window (no subcommand = `gui`); `gui --no-host` only connects, `gui --capture test-card` shares the test card
cargo xtask pt-fetch               # lyrebird for both OSes, pinned and signature-checked (packaging/pt/SOURCES.md)
cargo xtask dist                   # both release zips + SHA256SUMS in target/dist/ (fetches lyrebird itself); the process: docs/RELEASING.md
TORNECT_HOME=$PWD/target/tornect-test/h1 cargo run -p tornect -- host          # M1: publish onion service; answer pings, pairing and sessions (asked on this terminal)
TORNECT_HOME=$PWD/target/tornect-test/h2 cargo run -p tornect -- ping <id> --count 5   # M1: second isolated instance, pairing-free liveness check
TORNECT_HOME=$PWD/target/tornect-test/h1 cargo run -p tornect -- host --capture test-card   # slice: share the synthetic test card (`--capture desktop` shares this VM's Wayland desktop through the portal; the desktop asks once)
TORNECT_HOME=$PWD/target/tornect-test/h2 cargo run -p tornect -- connect <id>          # M1: pair (compare the code) → host accepts → session + media stream (MEDIA lines); --pings N, --pair-only, --forget, --no-video
TORNECT_HOME=$PWD/target/tornect-test/h1 cargo run -p tornect -- panic                 # ends every session the running host serves
cargo test -p tornect-signal --test live -- --ignored --nocapture              # M1: host+client roundtrip over live Tor
cargo +nightly fuzz run framing -- -max_total_time=600                          # M1: 10-min fuzz of the frame parser (fuzz/ is outside the workspace)
cargo check --target x86_64-pc-windows-msvc -p tornect-core   # cross-check (targets installed on the dev VM)
cargo check --target aarch64-apple-darwin -p tornect-core
```

Milestone workflow: `/milestone <n>` (plan mode → task DAG → implement → gates →
Accept demo → VERIFICATION.md → security review → `docs/notes/m<n>-state.md` → tag `m<n>`).

## Ground rules (docs/PLAN.md §D.1 — non-negotiable)

1. **Milestones are sacred.** Never start M(n+1) with M(n) red. Tags `m0`…`m8`.
2. **Plan mode first** for every milestone; produce the task DAG; identify parallel tracks (§D.4).
3. **Verify like hostile QA.** Every task ends with `cargo xtask verify` **and** the
   milestone's runtime demo actually executed. Media code additionally runs
   `tornect demo --loopback --headless-stats` and reads the numbers against §B.7.
   Never report a failure as a pass; paste real output.
4. **Reality beats memory.** New dependency / OS API / FFmpeg detail ⇒ `research-verifier`
   first (`/research <topic>`); pin exact versions; row in `docs/DEPENDENCIES.md`.
5. **Platform code needs platform machines.** This dev machine can run only Linux/Wayland.
   Windows/macOS code: write + `cargo check --target`, mark runtime checks
   `NEEDS-DEVICE(<os>)` in `docs/VERIFICATION.md` with an exact recipe. CI keeps everyone honest.
6. **Small PRs, real commits.** Conventional commits (`feat(signal): …`, `fix(core): …`,
   `docs: …`, `chore(ci): …`); every commit compiles; parallel tracks use
   `git worktree add ../tornect-<track> m<N>-<track>`.

## Dev machine facts (the build VM)

The second build VM (since 2026-12-06): Ubuntu 26.04.1 LTS with glibc 2.43, GNOME 50 on **Wayland**
(`XDG_SESSION_TYPE=wayland`), a VMware guest with a virtual GPU (no hardware encoder; lavapipe
Vulkan + Mesa GL available for wgpu), 16 vCPU, 15 GiB of memory with 4 GiB of swap, about 70 GB of
free disk, Rust stable 1.96.1 through rustup, gcc/g++ 15.2, cmake 4.2, pkg-config, nasm 3.01,
llvm-mingw 20260908 (the Windows cross-build, in `~/.local/opt/`), cargo-deny 0.20.2 (in
`target/tools/`), gpg + gpgv, zip/unzip, binutils, Wine 10.0 and Xvfb. **`sudo` asks for a
password, so a session cannot install a system package.** Missing dev headers: FFmpeg (libav*),
PipeWire, ALSA, libei, GTK, X11, xkbcommon, Wayland. Consequences:

- FFmpeg / cpal / tray backends live behind cargo features and are compiled + tested in the
  **Linux CI job** (which apt-installs everything). Locally they are `NEEDS-DEVICE`. PipeWire needs
  no headers: `tornect-capture` `dlopen`s `libpipewire-0.3.so.0` at run time (decision M1-48), so
  the Wayland backend builds and is tested here.
- The pure-Rust stack (Arti, quinn, ashpd, reis, egui/wgpu, the `openh264` software codec
  built from source with `cc`) builds and runs here — that is the default feature set.
- No root ⇒ no netns/tc netem locally; `tests/netem/run.sh` runs in CI. No root ⇒ polkit's
  `org.tornect.policy` is not installed, so a host on this VM cannot grant unattended access until
  the owner installs it (`NEEDS-DEVICE`).
- Wine and Xvfb without root: the distribution's packages (`apt-get download wine wine64 libwine
  wine-common libz-mingw-w64 xvfb`) unpacked with `dpkg-deb -x` into `~/.local/opt/userspace-debs`,
  with launchers in `~/.local/bin` (`wine`, `wineserver`, `Xvfb`, `xvfb-run`). Wine needed two
  things beyond the unpacking: a link `usr/share/wine/wine -> .` (the data folder its loader
  computes), and `zlib1.dll` from `usr/x86_64-w64-mingw32/lib` copied into the prefix's
  `windows/system32`. The prefix is `~/.local/share/wine-tornect`; it is created without a display
  (`env -u DISPLAY -u WAYLAND_DISPLAY wine cmd /c ver`).
- Outbound Tor works from this VM (checked 2026-12-07 with `live_tor_roundtrip`: client
  bootstrapped after 8 s, connected to the test's own onion service after 16 s, ping RTT ≈ 0.5 s).
- `/tmp` is a tmpfs with a user quota (7.6 GiB): build with `TMPDIR=$PWD/target/tmp` and keep Tor
  state under `target/tornect-test/<name>`, never `/tmp`. systemd-oomd is active and kills a whole
  scope under memory pressure, so every heavy cargo command runs in its own scope:
  `flock target/.build.lock systemd-run --user --scope --quiet -- env CARGO_BUILD_JOBS=8 CARGO_INCREMENTAL=0 RUST_TEST_THREADS=4 TMPDIR=$PWD/target/tmp cargo …`
  (a cold `cargo clippy --workspace --all-targets` takes 16 minutes with 8 jobs; the gate on a
  built tree takes 13 minutes, 10 of them the tests, and stays under 6 GiB).
- **`RUST_TEST_THREADS=4` is part of the gate here.** libtest runs one test thread per core, and
  with 16 of them the timing tests of the app's test binary starve one another: of three runs of
  `cargo xtask verify` on 2026-12-06, the two with 16 threads each failed one test, a different
  one each time (`ui::recognize::tests::the_default_log_names_nobody_over_a_first_connection`,
  `demo_cmd::tests::a_short_run_prints_its_lines_and_loses_nothing`), and the one with 4 threads,
  which is what the CI runners and the first build VM have, was green (3007 passed, 23 ignored).
- The VM can stop without warning (it did on 2026-12-06, in the middle of a test run, with
  nothing in the journal, and stayed down for five hours): commit each finished piece at once,
  keep notes and logs on disk under `target/tmp/`, and after a stop run `git fsck` and look at
  `git status` in every worktree before going on.
- Disk is the tight resource: every extra worktree needs its own target directory
  (`CARGO_TARGET_DIR`), and `CARGO_INCREMENTAL=0` keeps a target directory from growing without
  bound (the first build VM's reached 34 GB in five hours).
- The GitHub remote uses HTTPS with the `gh` credential helper (`gh auth setup-git`). The commit
  identity lives in this clone's own configuration (`git config --local user.name` / `user.email`,
  `docs/notes/CONTINUATION.md`); the account-wide git configuration names another address, so a
  new clone must set both before its first commit.

## Coding conventions

- Edition 2024, `rust-version = 1.95` (the dependencies' floor, decision M1-98); the toolchain is
  1.96.1, pinned by `rust-toolchain.toml` and enforced by `cargo xtask verify` and `dist`
  (`xtask/src/toolchain.rs`, decision M1-118). Workspace lints: `clippy::all` warn (CI runs `-D warnings`),
  `clippy::undocumented_unsafe_blocks` **deny**, `unsafe_code` warn (FFI crates opt in per module
  with `#![allow(unsafe_code)]` and a `// SAFETY:` comment on every block; `core`, `signal`,
  `net`, `proto`, `session` are `#![forbid(unsafe_code)]`).
- Libraries: `thiserror` errors, no `println!`/`eprintln!` (clippy `print_stdout` warns), `tracing`
  for logs, `#![warn(missing_docs)]` on `tornect-core` (extend as crates mature). Binaries: `anyhow`.
- Secrets: `zeroize` on drop, redacted `Debug` impls, never in logs or error strings.
- Tests live next to the code; property tests with `proptest` for anything parsed from the wire;
  fuzz targets (`cargo-fuzz`, nightly) for envelope parsing, datagram reassembly, input decode, auth messages,
  the unattended store + limiter loaders, IPC messages (§D.5).
- Wire formats: CBOR (`docs/PLAN.md` §B.3) for control, hand-packed fixed headers (§B.4) for media
  datagrams and input events. Every format has round-trip tests.
- Timestamps on every media frame; every pipeline stage reports into stats (§B.7 instrumentation).
- Comments state constraints the code cannot show (invariants, spec references), not narration.

## Security invariants (docs/PLAN.md §B.6, §B.8 — requirements, not options)

- Consent popup precedes capture for attended sessions; an unattended session needs the §B.8 two
  factors and block window instead; capture starts only after SESSION_ACCEPT.
- Persistent "screen is being shared" indicator + tray state + one-click kill, always — including
  unattended sessions. Panic key (default Ctrl+Alt+End) always works host-side.
- Unattended access: opt-in **per device**, granted only locally on the host, requires prior SAS
  pairing, authenticated with an augmented PAKE (OPAQUE, Argon2id KSF) bound to the signed
  transcript; `session_token` is derived from the PAKE session key; there is no password-less
  auto-accept. Lockouts persist.
- All pairing/session/auth events appended to `sessions.log`. No telemetry. Crash dumps opt-in.
- QUIC TLS 1.3 with both certificates pinned to the peers' Tornect keys; no CAs.

## Decisions taken at M0 (docs/PLAN.md Part F)

1. License: **GPL-3.0-or-later** (`LICENSE`).
2. Primary dev OS for M3–M5: **Linux/Wayland (GNOME)** — this machine.
3. Unattended access: **in v1**, opt-in, per §B.8.
4. Minimum targets: Windows 10 20H1+, macOS 13+, xdg-desktop-portal ≥ 1.17 distros.
5. Branding/trademark check: research-verifier task scheduled for M8.

## Agents (`.claude/agents/`)

`architect` · `research-verifier` · `net-engineer` · `media-engineer` ·
`platform-windows` · `platform-macos` · `platform-wayland` · `ui-engineer` ·
`security-reviewer` · `qa-engineer` — charters in the files; roster in docs/PLAN.md §D.3.
`security-reviewer` runs at every milestone close and on any diff touching
signal / net / pairing / consent / unattended / key storage.
