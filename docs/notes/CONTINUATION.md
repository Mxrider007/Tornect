# Tornect — continuation report (2026-12-06, the work moves to another build machine)

Paste the block under **HAND-OFF** into a new session, in a fresh clone on the new machine.

---

## Interim state, 2026-12-08 17:00 UTC (the session on the second build VM is still running)

This section is replaced by a new hand-off when that session ends. Until then, the block below
describes the state of 2026-12-06 and is out of date in these points:

- **NEXT 1, NEXT 2 and NEXT 4 are done and on `main`.** The release documents exist:
  `packaging/release/NOTES-v0.1.0-slice.3.md` (a template whose `@@NAME@@` markers are filled when
  the release is made), `packaging/release/README-release.md` (the two-computer test in 13 steps)
  and `docs/RELEASING.md`.
- **NEXT 3, the fix groups:** every group that had never run was written, read by two reviewers
  who tried to refute it, corrected and merged, with three exceptions. `r2-host-cli-2` and
  `linux-host-2` are held back until the beta is out (their briefs are in
  `docs/audit/2026-12-05/next/second-machine/`). `followups-b4` (the keystore between its unlock
  and its place step) is in its reviews and enters the beta only if it is through them in time.
  The record of each group is `docs/audit/2026-12-05/results/second-round.json`; the decisions are
  M1-118 to M1-140 in `docs/notes/decisions.md` (the next free number is M1-141); the ledger's
  section "The second build VM's fix groups" says what ran on which commit.
- **NEXT 3, the one security review over everything** (`results/integration-review.json`): six
  themes read the merged tree; nothing critical or high, two findings of medium severity, both
  confirmed by a second reader, and 31 low ones. **The beta waits for the two groups that fix the
  medium findings:** `integration-1` (a host started while another command holds the unattended
  store writes untagged lines into a keyed `sessions.log`) and `integration-2` (a Control viewer
  that holds an injected key down defeats the Windows panic key's system hot key). Both are in
  work on the build VM; their briefs are in `next/second-machine/`. A last part of the review
  (the Linux host as merged, the hand-resolved merge `7bd8af2f`, the plan and decision changes)
  is running; after the two groups are merged, their merges are read as well.
- **The gate:** `cargo xtask verify` was green on the build VM at `9a2aa8cb` (3209 passed, 0
  failed, 26 ignored) and has not been run there on a later commit; CI was green on `main` at
  `8715d8d9`. The merge of the Linux host's group (`7bd8af2f`) failed clippy in CI on a trial
  branch (a `std::time::Duration` that the merged file imports already), which `4c74489c`
  corrected; the ledger's rows name the runs. `main` is pushed only after CI has passed on a trial
  branch (`ci/main-next`) or the gate has passed here.
- **What is on GitHub and what is not.** A lane's branch (`fix/slice3-a` to `-f`) is pushed only
  when a group on it is finished and reviewed. Today `-b`, `-c` and `-e` equal what was merged;
  `-a`, `-d` and `-f` on GitHub hold the groups merged earlier, and the three groups in work
  (`integration-1` on `-a`, `integration-2` on `-d`, `followups-b4` on `-f`) exist only on the
  build VM. If that machine is lost: take `main`, run the three groups again from their briefs
  with `next/second-machine/fix-group.workflow.js`, then go on with the list below.
- **Still to do before the tag, in this order:** merge the two groups (and run clippy and the
  Windows cross-lint on each merge before anything else); the gate on the merged head; the
  review's last part read and its findings dealt with; a last documentation pass (the two groups,
  the review's last part, decisions from M1-141); then `docs/RELEASING.md` from its step 1.
  `next/second-machine/release-checks.workflow.js` runs the checks of the built zips on the build
  VM (never run so far).
- **Not done:** the release (NEXT 5) and the two-machine test (NEXT 6).
- **Told to the owner on 2026-12-08, not answered so far:** the beta is to be published without
  the three runs that blocker 3 asked for (two machines on one network; the window on a real
  desktop; the background mode), as decision M1-123 records. Decisions M1-118 to M1-140 are the
  orchestrator's calls and stand unless the owner says otherwise.
- The block below still names a command `tornect devices remove`, which does not exist:
  `tornect devices` lists the saved devices and, with `--clear-refusals`, lifts a ban. A device
  is removed on the host in the window (*Remove device…*); a viewer forgets a host with *Forget
  this computer* in the window or with `tornect connect <id> --forget`.

---

## HAND-OFF

Continue building Tornect from this repository (https://github.com/Mxrider007/Tornect, public; branch
`main`). On 2026-12-06 the work moved from the old build VM to this machine in the middle of preparing the
pre-release `v0.1.0-slice.3`, the first beta meant for a test between two machines. **Everything the old
machine knew is in git; nothing else carries over:** no build directory, no session memory, no local branch,
no test homes. **Push state when this was written:** `origin/main` is the commit that brought this version
of the file: the merge `f338c112` with documentation commits and one corrected test (`e122a7af`) on top. The
pull request 2 (`release/v0.1.0-slice.3`) landed as a fast-forward and shows as merged; the branch of that
name on GitHub is kept at the same commit as `main` and is no longer needed. Nothing was left unpushed.
Check `git status -sb` and `git log --oneline -5` first.

The owner's goal for this run (2026-12-05, in the owner's words): "please compile and do a beta release on
github so I can start testing with you we will use this linux vm and another remote machine on a different
location running windows, you will guide me through the testing, make sure to push the release with compiled
binaries so I can use it for downloading the binaries for testing [...] if there is things to fix or
improvments to make lets do it too, update the dependecies fix cves, do a full audit, improvements and fixes
as needed", then "keep the latest and best code on main and up to date too please". On 2026-12-06: "when
agents finish running, push all code to main, update readme, also on the docs folder add a continuation
report of the next work to and save the findings there, we will use another vm to continue the work and we
will grab everything from git".

### Rules that lived outside the repository

The old machine kept these in its session memory; they bind here too.

- **Commits:** conventional (`fix(net): …`, `docs: …`), small, each one compiling, `git add` by path. **No
  trailer of any kind** (no `Co-Authored-By`, no `Signed-off-by`, no "Generated with") and no tool, vendor or
  model name in a commit message or a pull-request text.
- **The author of every commit is `Mxrider007 <34582896+Mxrider007@users.noreply.github.com>`.** Set
  `user.name` and `user.email` in this clone before the first commit, and check `git log -1 --format='%an
  <%ae>'` after it. The owner's personal e-mail must never reach a commit. (The old machine held a local
  branch `dev` with the history from before that rule; it is not on GitHub and must never be.)
- **Privacy:** never write this machine's host name, the owner's name or the owner's e-mail into a file, a
  commit, a test or a request (the documents say "the build VM"; test data uses `build-vm`). Requests to
  outside services carry a generic client name (`curl -A 'dependency-version-check/1.0'`).
- **How the owner works:** long autonomous sessions, decisions taken from `docs/PLAN.md` rather than asked;
  ask only for what only the owner can decide or do. Report like hostile QA: what was verified, what is
  NEEDS-DEVICE, never a failure as a pass.
- **How the work is run:** substantive work goes through multi-agent workflows: an implementer, then
  reviewers whose task is to refute it; one writer per tree at a time; the roster is `.claude/agents/`. The
  owner's instruction for this run: the strongest model orchestrates and hands tasks to Opus and Sonnet
  agents, choosing their effort.
- **How a session ends (the owner's routine):** let running agents finish, start no new phase, commit and
  push what is verified, bring the ledger, the decisions, the plan and the notes up to date, and rewrite this
  file with a paste-ready HAND-OFF.

### Set this machine up first

`CLAUDE.md`'s section "Dev machine facts" describes the **old** VM (4 cores, 15 GiB by the end, no `sudo`,
GNOME on Wayland, a virtual GPU): find out the same facts here and replace that section in the first commit.

1. `git config core.hooksPath .githooks`, the git identity above, `gh auth login` and `gh auth setup-git`.
2. Rust through rustup: `rust-toolchain.toml` pins 1.96.1 with its components and three targets, and rustup
   installs them on the first `cargo` call. A C and C++ compiler, `cmake`, `pkg-config`, `nasm`, `zip`,
   `unzip`, binutils, `gpg` with `gpgv`, `curl`, `python3`; Wine for the Windows smoke test; Xvfb for the X11
   tests.
3. cargo-deny **0.20.2** into `target/tools/cargo-deny-0.20.2-x86_64-unknown-linux-musl/`, and llvm-mingw
   **20260908** into `~/.local/opt/llvm-mingw-20260908-ucrt-ubuntu-22.04-x86_64` (or `$LLVM_MINGW`): the
   jobs `gate` and `windows-lint` of `.github/workflows/ci.yml` hold the exact download commands with their
   SHA-256. Then `target/tools/cargo-deny-0.20.2-x86_64-unknown-linux-musl/cargo-deny --locked fetch`.
4. The gate: `cargo xtask verify`. On the old VM, at the merge of the fix branch: **3007 passed, 0 failed, 23 ignored**, `verify: all gates green`. The 23
   ignored tests need a person, the network or the user's systemd. If this machine is small, run heavy cargo
   commands one at a time, each in its own scope: `flock target/.build.lock systemd-run --user --scope --quiet
   -- env CARGO_BUILD_JOBS=<n> TMPDIR=$PWD/target/tmp cargo …` (systemd-oomd killed whole terminal sessions on
   the old VM otherwise).
5. The Windows lint: `cargo clippy --target x86_64-pc-windows-gnullvm --workspace --all-targets -- -D
   warnings` with llvm-mingw's `bin` first on `PATH`.
6. `cargo xtask dist` refuses a Linux build whose newest `GLIBC_` version is not the floor the READMEs state
   (glibc 2.43, the old VM's Ubuntu 26.04). On another distribution release it stops until those texts are
   corrected by hand (`docs/RELEASING.md`, step 2): find out early which glibc this machine has.

### Read in this order before changing anything

1. `CLAUDE.md`
2. this file
3. `docs/audit/2026-12-05/README.md` (every audit finding and where it stands) and
   `docs/audit/2026-12-05/next/README.md` (the briefs and scripts of the work not done)
4. `docs/VERIFICATION.md`: its last section, "The pre-beta work of December 2026"
5. `docs/notes/decisions.md`: M1-97 onward (this run's decisions), and M1-95 and M1-96 (the waivers that held
   for `v0.1.0-slice.2` only)
6. `docs/RELEASING.md` and `packaging/release/NOTES-v0.1.0-slice.2.md` (the model for the next notes)
7. `docs/notes/m2-state.md`, section *Blockers*

### STATE (2026-12-06)

- **Published:** `v0.1.0-slice.2` (2026-12-01, tag on `4ea8a837`). Nothing newer is released or tagged.
- **`main`** (the merge `f338c112` and the documentation commits after it) holds, on top of that release:
  - **The dependency updates** (decisions M1-97 to M1-99 and the later rows): Arti 0.45.0 → 0.49.0 (the
    bundled SQLite fix closes RUSTSEC-2026-0459), lyrebird 0.8.1 → 0.10.0 (Tor Browser 16.0.3), Rust 1.96.0 →
    1.96.1, ashpd 0.14.3 with zbus 6.6.0 (three advisory ignores gone), wgpu 30.0.2, netdev 0.48.1, the other
    pins and a refreshed lock. **The lock holds `polling` at 3.11.0 and ten `windows-sys` edges were set back
    to 0.61.2 by hand**, to keep a fifth `windows-sys` line (0.101) out of the Windows build: a plain `cargo
    update` undoes that. Put off until after the beta, each with its reason in `docs/DEPENDENCIES.md`: Rust
    1.100.1 (it changes how the Windows gnullvm build links; `docs/research/update-2026-12-toolchain.md`),
    egui 0.38, windows-sys 0.101, parking_lot 0.13, x11rb 0.14, libloading 0.9.
  - **The first round of audit fixes** (19 commits, `a141b29d..021e52e9`, merged with `f338c112`, the first
    merge commit of this history; decisions M1-100 to M1-102 and the later rows): a daily log file for the
    window, `host`, `connect` and `open-link`; a warning for configuration keys no setting reads; the
    look-alike alarm in the second pairing direction; one identity under a first-start race; the pairing
    limiter and the ban check before `HELLO_ACK` for keys the host does not pin (a stop-gap: the complete fix
    is a wire change for protocol v2); refusals any key can provoke aggregated in the session log; the pin
    read again at the session request; the unattended limiter's owed write; the registration record parsed
    before it is stored; the stop token out of `Debug`; a triggered re-check for a spent hole-punch target;
    counts left behind when the direct path is given up; a VPN-mode diagnosis; the viewer's bind wait (90 s)
    paired with the Wayland dialog (75 s); honest reasons when a file or folder is refused.
  - **The records:** the audit and what its agents returned (`docs/audit/2026-12-05/`), the ledger's December
    section, decisions M1-97 onward, the plan's corrections, the zipped README's new texts, and
    `tests/live/` (a pseudo-terminal driver and the upgrade and mixed-version check).
- **Gate on the merge:** green on `f338c112` at the first run, with no change needed: `verify: all gates green`, 3007 passed, 0 failed,
  23 ignored; cargo-deny `advisories ok, bans ok, licenses ok, sources ok` (advisory database `7720381ba964` of
  2026-12-04 23:15 UTC); the Windows gnullvm lint without a warning; `cargo fetch --locked` and a clean tree.
  The known flaky clipboard test did not fail (0 of 6 runs, none of them under load).
- **CI:** three runs on the dependency work were green (Gate on Linux, the Windows gnullvm lint, the native
  Windows tests; on `c8517999`, `e3224776` and `6bf4659f`). The first run of the merged code that finished
  (run 47615094754 on `8c2ea10e`, the head of the pull request 2): Gate on Linux passed, the Windows gnullvm
  lint passed, and **the native Windows tests failed in one test** (2805 passed, 1 failed, 12 ignored):
  `unattended::tests::set_level_none_sends_only_the_elevation` compared a whole grant across a store write,
  and the store moves a grant's flush time when a second turns between two writes. The fault was the
  test's, older than this work; it was reproduced on the old VM with a second forced between the writes and
  corrected in `e122a7af` (the test only, no product code). `main` was moved to `8c2ea10e` on 2026-12-06 at
  the owner's word, and the correction was pushed after it: **no CI run with the corrected test had
  finished when this was written**, so read the latest one (`gh run list --branch main --limit 3`) before
  relying on it. The macOS job may fail without failing the run (it is not a target yet); its known band is
  43 to 46 failing tests, all loopback addresses, timing or the missing GPU backend (46 in that run).
- **Security review:** the two Tor tracks were reviewed (Arti: one blocking finding, answered in part by the
  upgrade check; lyrebird: pass). The first round of fixes was reviewed on the merge on 2026-12-06, statically, by a hostile
  reviewer: **changes requested: three medium findings, no critical or high, none of them fixed** (NEXT 2).
  No reviewer has read the portal update (`7493329c`, `3d7c721d`), the dependency refresh (`99ef27ad` to
  `48811fac`, with the lock edges set by hand) or the compiler patch.
- **The live upgrade and mixed-version check** between the published slice.2 binary and a debug build after
  the Arti move: 19 PASS, 2 SKIPPED (unattended access: no polkit policy on the old VM), 0 FAIL
  (`docs/audit/2026-12-05/results/upgrade-check-2026-12-05.md`). It ran before the fix branch was merged:
  **run it again with the release build** (`tests/live/upgrade-check.sh`), since the fixes changed the
  pairing handshake's refusals.

### NEXT, in order

1. **Set the machine up and get the gate green here** (above). Record this machine's facts in `CLAUDE.md`.
2. **The security review of the first round asks for changes: do them first.** The brief is
   `docs/audit/2026-12-05/next/review-round1-followups.md`; the review's full text is in
   `docs/audit/2026-12-05/results/integration.json`. Three medium findings block a beta, each a side effect
   of a fix: (A) since `7da5c32e`, bare HELLOs from fresh keys drain the host-wide pairing budget with no
   popup and no log line, so a stranger can stop every first pairing unseen; (B) since `32f113d2`, an
   unattended attempt whose session-log append fails never gets its outcome line; (C) the log file of
   `b403efa4` is bounded in files, not in bytes, and a banned or unknown peer can write a line per stream.
   Seven lows come with them. Then the reviewer reads the follow-ups.
3. **The fix groups that never ran.** Their briefs are in `docs/audit/2026-12-05/next/`; read its README for
   what to adapt (paths, one branch now, the build lock). Suggested order, one writer at a time or one
   worktree each with its own `CARGO_TARGET_DIR`:
   - `round2-r2-windows.md`: a message box when the Windows window cannot start, Remote Desktop detection and
     the right notice, a second path for the panic key (`RegisterHotKey`), the indicator's corners.
   - `round2-r2-host-cli.md`: the STUN-name cache, the punch window (default 4 s → 8 s), a vanished viewer's
     reconnect, "nobody was asked" told apart from "refused", the ban's wording and a command to lift it, the
     terminal host's signals, prints and exit status, the remaining signaling-slot exhaustion, three small
     items.
   - `round2-r2-ui.md`: the escape chord on non-Latin layouts, host-declared names on the viewer's side,
     padded file extensions, the window's "republishing" state.
   - `main-tree-groups.workflow.js` (briefs inside): `tor` (a rendezvous slot a stranger can hold for ever; a
     bridge made sticky by one transient failure, which silently turns direct connections off),
     `portal-token` (the Wayland desktop grant deleted by a session that ends during a restored start),
     `release-tooling` (dist refuses an unchecked lyrebird signature and release-profile overrides in any
     cargo configuration; a scheduled advisory check).
   - `round2-linux-host.md`: a locked GNOME host reported only as "capture failed", the polkit revocation
     aimed at the wrong session, the panic key's bind without a time limit, a cut error message, a test that
     fails under load. After `portal-token` (same file).
   Then one hostile security review over everything not yet reviewed, its follow-ups, and the full gate.
   Several of these briefs carry calls the orchestrator made and the owner has not seen (*Pending owner
   actions* below): they stand unless the owner says otherwise.
4. **The release documents for `v0.1.0-slice.3`.**
   - `packaging/release/NOTES-v0.1.0-slice.3.md`: the template with its `@@` markers, modelled on slice.2's;
     add it to the xtask tests that list the notes files (`xtask/src/main.rs` and `xtask/src/dist.rs`: grep
     for `NOTES-v0.1.0-slice.2.md`), and move the "next pre-release" pointers in `README.md` and
     `docs/RELEASING.md`.
   - `packaging/release/README-release.md` still owes the tester: SmartScreen and Smart App Control on an
     unsigned program (premortem-windows-5), a Windows host that sleeps or locks (premortem-windows-6), the
     Remote Desktop rules once `r2-windows` is in (the host must sit in the console session, or the Remote
     Desktop window must stay connected and visible; Ctrl+Alt+End belongs to the Remote Desktop client), a
     console window titled `lyrebird.exe` when bridges are used on Windows (premortem-windows-3, not fixed), a
     GNOME host that must stay unlocked (until `linux-host` item 1), and that granting unattended access on
     Linux needs polkit's policy file, which only root can install.
   - Known limitations the notes must carry: the pairing-code stop-gap (decision M1-101), unattended-auth-2,
     GHSA-qpgj-64qg-5m4r in lyrebird 0.10.0's DTLS library (fixed in 0.10.1, which no Tor Browser ships yet),
     onion use through the public obfs4 bridges NOT PROVEN on 2026-12-05 (Snowflake works end to end), every
     audit finding marked "to disclose" or "put off" in `docs/audit/2026-12-05/README.md`, and the commits no
     security review has read.
   - The blockers of `docs/RELEASING.md`, item 9: the live STUN check (`cargo test -p tornect-net --test
     live_stun -- --ignored --nocapture`, four lines `srflx` or `no-nat`, pasted into the ledger) must run on
     this machine; the two-machine Accept demo is what this beta is published for, so it needs the owner's
     waiver for this one release, as a decision the notes repeat. The owner's instruction of 2026-12-05,
     quoted above, asks for exactly that publication: record it as the waiver, and tell the owner that it was
     read that way.
5. **The release** (`docs/RELEASING.md`): fetch the advisory database, the gate, `cargo xtask dist`, the smoke
   tests on both zips (Linux, and Windows under Wine), `tests/live/upgrade-check.sh` with the published
   slice.2 binary (download the zip from the release page and check it against its `SHA256SUMS`) against the
   new Linux binary, the notes filled outside the repository, the tag `v0.1.0-slice.3`, `gh release create …
   --prerelease` with both zips and `SHA256SUMS` (say "beta" in the title; the tag keeps its form), the three
   assets downloaded again and checked, and the `release-smoke` run read. While testing the built binaries,
   time a host's exit after Ctrl-C a few times against slice.2: one of four runs on the old VM took 18 s, with
   no baseline.
6. **The two-machine test with the owner**, who asked to be guided through it. The order that was planned:
   - at the Linux machine's screen first: `tornect host --capture desktop` on one home and a viewer on a
     second home of the same machine; the owner answers the desktop's sharing dialog once. This is the live
     check that the portal update (ashpd 0.14.3) still shares a GNOME desktop: nobody has run it;
   - `tornect doctor` on both machines: `last-worked=none` or `direct`, and `direct connections: on`. A
     machine whose Tor needed a bridge once stays on bridges until the `tor` group's fix is in, and a session
     over a bridge never goes direct;
   - reachability (`ping`), then the first pairing with the codes compared by voice, then a session with the
     test card, then the real desktop, in both directions; the route line (`direct` or `tor`, and why) and
     the Windows firewall's question on the first direct session;
   - control, clipboard, chat and files from the window (the command-line viewer opens none of them); Stop,
     the panic key and View only; unattended access last, with the Windows machine as host (a Linux host
     needs the polkit policy);
   - on Windows, start Tornect at the machine itself or keep the Remote Desktop window open and visible; three
     refusals by a person ban that device for an hour (it doubles, to 24 h), and a device gets 3 pairing
     attempts in 5 minutes; the log file is in `%LOCALAPPDATA%\Tornect\logs\` and in
     `~/.local/share/tornect/logs/` (`tornect doctor` prints the folder).
7. **After the beta:** Rust 1.100.1, egui 0.38, protocol v2's host commitment in `HELLO_ACK`, and the audit's
   "put off" rows.

### STILL OPEN / UNTESTED (do not mark these done)

- **Nothing of this run has been on a Windows desktop.** The Windows lint and GitHub's native Windows tests
  pass; the moved libraries' run time there (Arti 0.49, netdev 0.48.1's interface listing, arboard, wgpu 30.0.2
  on DX12, keyring-core), the dual-stack socket's IPv4 source change (`3858db49`), `lyrebird.exe` 0.10.0 and
  the log file in `%LOCALAPPDATA%` are NEEDS-DEVICE(windows).
- **The GNOME portal session on ashpd 0.14.3** has only run against the fake portal. The first-run dialog with
  the new 75 s wait, the 5 s slow-open warning and a restored grant are unchecked live.
- **obfs4:** Tor starts through it, but a host never became reachable and a client could not fetch a
  descriptor in 15 to 20 minutes on 2026-12-05, the same with lyrebird 0.8.1 and with the published binary.
- **Unattended access across versions**, and anything unattended on a Linux host without the polkit policy.
- **The services stream** (clipboard, chat, files) between versions: it opens only from the window.
- **The Arti review's blocking finding** asked for more than the upgrade check could show: no version wrote
  `hosts.toml` or `address-book.toml`, and no grant existed. Its requested checks that did not run: fuzz
  campaigns on the re-seeded fuzz lock (the `probe` target was edited and never built), stop-hosting and the
  panic key with a viewer connected on Arti 0.49, a port-0 probe live, a downgrade of a home with Arti 0.49's
  directory cache.
- **The host's shutdown drain** (`edfd25f2`, 500 ms): unit tests and pings only; no attended session was ended
  by the host on a build that has it.
- **Tests that fail under load:** `wayland::clip::tests::text_of_exactly_the_cap_crosses` (2 of 5 runs), two
  services tests once (`a_session_takes_a_thousand_files_at_most`,
  `an_open_past_its_timeout_holds_its_place`); several window-test helpers still take the first accessibility
  node in hash order (the refresh result lists them).
- **Left as they are by decision or for lack of time:** `net-direct-3` (the UPnP release), `unattended-auth-2`,
  a `tornect devices remove` from another process does not reach a running terminal host's memory, the ROUTE
  line's VPN hint is missing when the viewer's link cannot start, a viewer's `sessions.log` holds only its
  router-port records.
- **macOS:** not a target; its CI job reports and does not fail the run.
- Earlier lists that stay valid: `docs/notes/m2-state.md` (blockers and items), and the STILL OPEN list of
  this file's previous version (2026-09-24, in git history).

### GOTCHAS

- **Disk.** Five hours of builds grew `target/debug/incremental` to 34 GB and a second target directory to
  another 34 GB; test executables are about 1 GB each and every rebuild leaves the old one behind. Delete
  `incremental` only while no cargo runs (take the build lock), or build with `CARGO_INCREMENTAL=0`.
- **Power loss or a crash.** `/tmp` is a tmpfs on Ubuntu: keep anything worth keeping under `target/`
  (`target/tmp/logs/`, test homes under `target/tornect-test/<name>`). After an unclean stop, run `git fsck`,
  then delete the build artifacts written in the last minutes before it (a truncated `.rmeta` breaks the next
  build in confusing ways) before resuming.
- **`cargo test -p <crate>` rebuilds the Tor stack with other features.** Run filtered tests as `cargo test
  --workspace -- <filter>` and ignored ones with `-- --ignored <filter>`.
- **The live Tor tests by name:** `cargo test --workspace -- --ignored live_tor_roundtrip live_session_ports
  live_rendezvous_backpressure --nocapture --test-threads=1`. The bare filter `live` also matches tests that
  open portal and polkit dialogs, and the three share one pair of homes.
- **X11 tests only under Xvfb, never against the live display:** `xvfb-run -a -s "-screen 0 2304x768x24" env
  XDG_SESSION_TYPE=x11 cargo test --workspace -- x11::` (the RandR test needs that size).
- **A worktree that shares `target/` makes `target/debug/xtask` verify the wrong tree:** give each worktree
  its own `CARGO_TARGET_DIR`.
- **The pre-commit hook** runs fmt and clippy when a `.rs` or `.toml` file is staged, on the working tree, not
  the staged snapshot.
- **`tornect host` asks on its terminal** and ignores an answer typed less than a second after its question;
  with stdin or stderr redirected it cannot ask and refuses everything (until `r2-host-cli` item 4).
  `tests/live/ptydrive.py` gives it a terminal; `--evidence` prints the lines scripts read.
- **A `cargo update` must hold `polling` at 3.11.0 again** and leave the `windows-sys` edges where they are
  (`docs/DEPENDENCIES.md`, the lock refresh note).
- **The audit files quote line numbers of `a141b29d`.** The code has moved: read it as it is.
- **GitHub:** Dependabot alerts and secret scanning are switched off on the repository; `gh pr checks <n>`
  shows the macOS job as failed while the run is green.

### PENDING OWNER ACTIONS

- **Calls the orchestrator made in this run, which stand unless the owner says otherwise:** Rust 1.96.1 now
  and 1.100.1 after the beta; egui 0.38, windows-sys 0.101 and parking_lot 0.13 after the beta; `open-link`
  keeps a log file too; the two branches joined by a merge commit; and, in the briefs of work not yet done:
  the punch window's default from 4 s to 8 s, a same-device request replacing its own vanished session, a
  command that lifts temporary bans, a square sharing indicator on Windows, `RegisterHotKey` beside the
  keyboard hook.
- **A decision only the owner can take:** unattended-auth-2 (a per-device share of the host-wide challenge
  budget changes the plan's §B.8.5.2).
- **The waiver** for the two-machine blocker of `docs/RELEASING.md`, for `v0.1.0-slice.3` only: the
  instruction of 2026-12-05 is read as that waiver (NEXT 4); say so if it is not.
- **The audit is public.** At the owner's request the findings are in this public repository, the unfixed
  ones included (`docs/audit/2026-12-05/`).
- **On GitHub:** switch on Dependabot alerts and secret scanning (Settings › Code security).
- **For the test:** be at the Linux machine's screen for the sharing dialog; decide whether the Windows
  machine is reached over Remote Desktop (then its window must stay open and visible) or someone sits at it;
  `sudo` on a Linux host if unattended access is to be tried there (the polkit policy file).

Work autonomously per the `CLAUDE.md` ground rules. End the session with this same kind of report.

---

## What the session of 2026-12-05/06 did

- **A baseline** of the published slice.2 on the old VM: two homes, pairing, a session on the direct path.
- **The audit:** fifteen areas, 87 findings, each checked by a second reviewer (0 critical, 0 high, 17 medium).
- **The dependency updates,** one track at a time with research against live sources first: Arti, lyrebird,
  the compiler patch, the portal stack, then everything else in one pass ending in a green gate; security
  reviews of the two Tor tracks and their follow-ups.
- **The first round of fixes** in a side worktree (three groups, 19 commits), merged at the end.
- **The live upgrade and mixed-version check,** and the scripts for it.
- **Two documentation passes,** each checked by two independent readers against the agents' results before
  its corrections went in.
- **Two power losses** (15:33 and 19:47 on 2026-12-05) cost about three hours; nothing committed was lost.
  The move to another machine came before the second round of fixes, their review and the release.

**Honest limits:**
- The beta is not built, not tagged and not published. The two-machine test has not happened.
- The security review of the first round of fixes asked for changes: three medium findings stand unfixed on
  `main`. The portal update, the dependency refresh and the compiler patch have had no security review.
- Nothing of this run has been on a Windows desktop, and nobody has clicked the GNOME sharing dialog since the
  portal update.
- 38 of the audit's 87 findings are still planned work, 16 are put off, and 2 that were tried are not fixed
  (`docs/audit/2026-12-05/README.md`).
