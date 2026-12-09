<!-- The release notes of v0.1.0-slice.3, the beta, as published on 2026-12-09
     (https://github.com/Mxrider007/Tornect/releases/tag/v0.1.0-slice.3), from the tag on c3370f83: the release run
     filled the markers below in a copy outside the repository as this comment describes (docs/RELEASING.md step
     4a), and the published copy made three additions under *Known limitations* that the release run found itself (a
     host that stays at "publishing"; a host through obfs4 in this run; libxkbcommon-x11 on an X11 session), which
     are in this file since d05d8cbd. This file keeps the markers and is from now on the record of that release, as
     the notes of slice.2 are of theirs; the checklist below is left as the release run used it (docs/VERIFICATION.md,
     *The release run of v0.1.0-slice.3*).
     Template: the release run fills the marked fields in a copy outside the repository; this committed file keeps the markers.
     The notes of v0.1.0-slice.3, the beta (docs/RELEASING.md step 4a; the title on the release page says "beta", the tag
     keeps its form). Written 2026-12-08 for the tree of main at 5b863474, and brought up to date the same day for
     groups followups-b3 and tor and the serde_json update (merged by 7a81c31a, 73857aed and 5f39ce7b), for
     ee887049, for groups r2-host-cli-1 and r2-ui (merged by 130f77a9 and 9a2aa8cb), and for group linux-host-1
     (merged by 7bd8af2f, whose one conflict was resolved by hand) and the first two parts of the integration security
     review, and then for group integration-1 (merged by 751f1e1f, without a conflict), the third part of the integration
     security review (on a snapshot of main at ff91ed42) and the trial runs of 2026-12-08 of the release tooling and of
     the upgrade check on the build VM (not the release's evidence), and then for groups followups-b4 and integration-2
     (merged by a8cf6428 and a9d37af9, without a conflict) and the last part of the integration security review (on a
     snapshot of main at a9d37af9), and then, in the last documentation pass, for group integration-3 (merged by
     cb17c392, without a conflict), which rewords three sentences of the program that the review's last part found
     misleading (the help and the answer of `tornect panic`, the unattended wizard's tick, the note for an end by the
     Windows hot key alone). Every fix group of the beta is in, and nothing is pending for the beta; groups
     r2-host-cli-2 and linux-host-2 were not started and come after it.
     Before publishing (each is a row of docs/VERIFICATION.md, docs/notes/m2-state.md or docs/notes/decisions.md):
     - the greps of docs/RELEASING.md step 2 print nothing on the release commit: no @@ in README-release.md, which
       the zips carry as committed, no TODO-GROUPS comment in this file, and no @@ in
       packaging/release/NOTES-v0.1.0-slice.3-changes.md, which is published as committed (the xtask test
       the_release_documents_hold_no_marker_a_release_would_ship fails on any of the three); the notes
       describe the groups the release commit holds;
     - the m2-state blockers: the owner's call on the STUN servers' terms (carried over, decision M1-123), the live STUN
       check on the release commit, and the Accept demo's runs, of which decision M1-123 waives the three named in it;
       part (1), checkpoint A22's demo of 2026-10-31, runs again in its four one-VM parts (ROUTE tor no-path or direct
       internet, tor here-off with --tor-only, tor policy with network.paranoid, none with --no-video) with the
       release's own Linux binary, beside step B12's parts, into @@LIVE_B12@@ (decision M1-123 as amended);
     - the gate on the release commit (docs/RELEASING.md item 1, step 1), green, and CI's run of that same commit read
       (Gate, Windows lint, the native Windows tests, macOS allowed to fail): the Windows test
       keystore::tests::first_run_identity_is_created_once_under_contention, which failed since d8dada4b, has its fix
       merged (7a81c31a, group followups-b3) and passed in CI run 48044083470 of the trial branch ci/main-next and in
       the runs of main since (48057413884 at 560f4666, 48075253815 at 9a2aa8cb, 48082158417 at 8715d8d9); the
       trial run 48093573633 on 7bd8af2f (main with group linux-host-1) failed at clippy in the Linux gate and the
       Windows lint (the merged hotkey.rs; corrected by 4c74489c, whose trial run 48104177602 succeeded), with the
       native Windows tests passing; the trial runs 48134192871 on a8cf6428 and 48135284754 on a9d37af9 (main with
       groups integration-1, followups-b4 and integration-2) succeeded, the Windows tests the three groups' authors named
       among them (the ledger's row "The trial CI run on main with the last groups merged"); CI's push runs of main at
       a9d37af9 (48143094200) and fb45c112 (48153600624) succeeded; the trial run on cb17c392 (main with group
       integration-3) is the ledger's row of that name; if the release commit fails a job, the notes say so where
       @@CI_RUN@@ stands, and in *Known limitations*;
     - the integration security review: its four parts (four themes on a snapshot of main at 41caaaf8, two at
       9a2aa8cb, two at ff91ed42, four at a9d37af9) are recorded in *Security reviews* and *Known limitations*; of its
       six medium findings none is open: the two in the code are closed by the merges 751f1e1f (group integration-1) and
       a9d37af9 (group integration-2; the hot key not tried on Windows), the one in the documents is corrected, and the
       three in the program's words are answered by group integration-3 (merged by cb17c392; read by that group's own
       reviews only, the hot key's note never seen on Windows); the release run fills @@INTEGRATION_REVIEW@@ and
       @@NOT_REVIEWED_LATER@@ (below); add every later documentation-only commit, once merged, to the appendix of
       packaging/release/NOTES-v0.1.0-slice.3-changes.md (the list that *Security reviews*' paragraph "Not reviewed"
       refers to), and name in that paragraph any that changes the plan or the decisions beside 685e8211, 4da8bb1e,
       84d854af, 21b940e6, 5943d9f4, 21fc2752, 9dce2f7f and 76a03cc5 (if a merge changed these hashes, name the new
       ones);
     - `cargo xtask dist` at that commit, both platforms, clean tree (the trial run of 2026-12-08 at 759c023e does not
       count), with the smoke tests of docs/RELEASING.md step 4
       (Linux natively, Windows under Wine);
     - the live checks with the release's own Linux binary before the tag: the live STUN check, the parts of step B12
       and of the review of step B11 that the build VM can run, checkpoint A22's four one-VM parts, and tests/live/upgrade-check.sh with the published
       v0.1.0-slice.2 binary (its zip checked against its SHA256SUMS) against the new one;
     - decision M1-123: the owner was told in the session's conversation on 2026-12-08 that the instruction of
       2026-12-05 is read as its waiver (recorded in M1-123's row), and had not answered when this was written; the
       release is not published over an objection, and the release run records the owner's answer in M1-123's row;
     - every @@…@@ marker below filled from that run:
       @@COMMIT@@ (the commit BUILD-INFO.txt names), @@SIZE_LINUX@@ / @@SIZE_WINDOWS@@ and @@SHA256_LINUX@@ /
       @@SHA256_WINDOWS@@ (each zip's bytes and SHA-256), @@NEWEST_VERSIONS_LINUX@@ (the Linux BUILD-INFO.txt's
       "newest versions" line), @@ADVISORY_DB_LINE@@ (dist's "advisory check" line; say so if --allow-old-advisory-db
       was used) and @@IGNORED_ADVISORIES@@ (dist's "ignored by deny.toml" lines), as docs/RELEASING.md step 4a says;
       and the markers of this release:
       @@GATE_RESULT@@ (cargo xtask verify on the release commit on the build VM: its "toolchain:" line, the cargo deny
       line with the database, the test counts and the last line, or where it stopped),
       @@CI_RUN@@ (the CI run of the release commit: its number, and per job the result and counts: Gate (Linux),
       Lint (Windows gnullvm), Test (Windows, native msvc) with every failing test named, Test (macOS); the sentences
       before it name the runs before the release commit),
       @@SMOKE_LINUX@@ (step 4's Linux lines from the unpacked zip: --version, id, doctor's tor: and direct-connection
       lines, the polkit file present),
       @@SMOKE_WINE@@ (step 4's Windows lines under Wine: --version, id, doctor, the --home refusal outside the
       profile folder),
       @@LIVE_STUN@@ (cargo test -p tornect-net --test live_stun -- --ignored --nocapture on the release commit: its
       four lines and its result line),
       @@LIVE_B12@@ (the rows "Step B12: the live checks of design §12.5 Phase B on the dev VM", parts (1) and (2),
       "Review of step B11: the live checks after step B12", part (1), and "Checkpoint A22: the live Phase A demo on the
       dev VM", parts (1) to (4), with the release's Linux binary: the lines they ask for, or what did not run),
       @@UPGRADE_CHECK@@ (tests/live/upgrade-check.sh <slice.2's tornect> <this release's tornect>: PASS, SKIPPED and
       FAIL counts and the report's path),
       @@INTEGRATION_REVIEW@@ (anything about the integration review or group integration-3 that the text before it
       does not hold, such as a review of the merge cb17c392; or "none"),
       @@NOT_REVIEWED_LATER@@ (what no review read up to the release commit and the text before it does not name: the
       commits of the last documentation pass by hash, those that change the plan or the decisions named as such, the
       orchestrator's ledger commit, and any later commit (code by hash, a merge resolved by hand); or "none";
       documentation-only commits that the appendix of packaging/release/NOTES-v0.1.0-slice.3-changes.md does not
       list named as such),
       @@RELEASE_SMOKE_RUN@@ (before publishing: "not yet run: it runs when this page is published"; after its run,
       its number and per job what it printed, put in with gh release edit --notes-file, as was done for slice.2);
       grep '@@' <notes.md> prints nothing before the copy is published;
     - the filled copy holds fewer than 125,000 characters ("LC_ALL=C.UTF-8 wc -m <notes.md>", before publishing and
       before each gh release edit --notes-file): GitHub's limit for a release page, as other projects report the
       Releases API's answer, not tried by this project; the xtask test
       the_beta_notes_fit_a_release_page keeps this file's body (from its first line that starts with "# ") at or
       under 108,000 characters. "What is new since slice.2" is a summary whose full text is
       packaging/release/NOTES-v0.1.0-slice.3-changes.md, published as committed (no marker) and linked at the tag
       (decision M1-141): a later documentation pass puts what a tester meets of a new change into the summary in one
       sentence and its full text into that file, and adds later documentation-only commits to that file's appendix.
       That file is final at the release commit: step 5 tags the commit BUILD-INFO.txt names, so the release run
       cannot change it; if step 4a finds its full text behind the release commit, the correction is committed and the
       release runs again from step 1, and documentation-only commits its appendix does not list go under
       @@NOT_REVIEWED_LATER@@ (above);
     - after publishing: README.md's feature line "A log file for bug reports (on `main`, not yet in a release)" no
       longer holds once this release is out, and is corrected in a documentation commit. -->
# Tornect 0.1.0: the pre-release `v0.1.0-slice.3` (the beta)

**A pre-release, for testing between two machines you control, one Linux and one Windows.** It is not a
milestone release: `m1` (signaling over Tor) and `m2` (direct connections) are not tagged, and their acceptance
runs are open. Three runs that the release rules require before any zip goes to users were **not performed** for
`v0.1.0-slice.3`, as they were not for `v0.1.0-slice.2`: a direct connection between two machines on one local
network; the window's check on a real desktop over real Tor with a person at the screen; and the check that a host
in background mode keeps an unattended connect on Tor until the window's notice is answered (see *Not verified*).
Decision M1-123 publishes this pre-release without them. The owner's instruction of 2026-12-05 asks for a beta for
a test between a Linux machine and a Windows machine at another location, and the waiver is read from that
instruction, not given in these words; the owner was told of this reading on 2026-12-08. That test can cover the window's check on a real desktop, but not a direct
connection on one local network, which stays NOT PERFORMED. **Since `v0.1.0-slice.2` (2026-12-01)
nothing has run between two machines or on a Windows desktop:** the Windows evidence of this work is GitHub's
Windows Server runner, which ran the workspace's tests (built for msvc, with no one at its screen), and Wine, which
is not Windows; *What works live* says which. No one outside the project has audited Tornect: do not rely on it to
protect anything yet. It collects no telemetry. Read `README-release.md` in the zip first, and its section "Testing
between two computers". Before you accept a session, read *Things to know first*: direct connections, on by default,
show the other computer your IP address, and a viewer with control can copy your files by default. To report a
security problem privately, use the repository's **Security** tab, **Report a vulnerability**.

## What Tornect is

Tornect lets you see and control another computer, like AnyDesk, without any server of its own. A computer's
Tornect ID is its Tor onion v3 address (Arti, embedded in the program): **Tor finds the other computer and checks
that it is the one you paired with**, so there is no account, no server to trust and nothing to set up on the
router. After the other side accepts, **the two computers connect directly when they can reach each other** (QUIC
with both keys pinned, on the same local network or across the internet), and otherwise the session stays on Tor.

- **Pairing** shows the same 6-digit code on both screens; the two people compare it. The sharing side then answers
  each session with **Deny**, **View only** or **Allow control**, and nothing is captured before that answer.
- **While a screen is shared**, a banner and a small "Tornect: sharing" window show it, each with Stop;
  `tornect panic` ends every session, and so does the panic key (Ctrl+Alt+End) where the desktop lets Tornect
  bind it: on Windows through a keyboard hook and, since this pre-release, a system hot key (neither yet tried on
  Windows), and on Linux through the desktop's global-shortcuts portal, which did not bind it on the build VM's
  GNOME (*Known limitations*).
- **Invitations:** Copy invitation, a QR code and `tornect://` links; a link fills the Connect field and never
  connects by itself.
- **Direct connections** on the same network or across the internet (STUN, UPnP/NAT-PMP/PCP, UDP hole punching),
  with Tor as the fallback within 8 seconds.
- **Quality presets** (Best quality, Balanced, Best performance), a large desktop scaled whole, and **switching
  screens** on Windows and X11 hosts.
- **Chat, clipboard text and files** in the session window, each switchable on the shared computer.
- **Unattended access**, opt-in per device, with a password the host never stores (OPAQUE) and an emergency stop
  code.
- **Where Tor is blocked**, obfs4 bridges, then Snowflake, through the bundled lyrebird 0.10.0 (unmodified from
  Tor Browser 16.0.3), or private bridge lines pasted in Settings › Connection; Tornect checks lyrebird against a
  compiled-in SHA-256 before Tor starts, not on its restarts.
- **Rotate ID** (Settings › Security, or `tornect rotate-id`) makes a new Tornect ID, ending every pairing and
  unattended grant.
- **A daily log file** for bug reports (new): the window, `tornect host`, `tornect connect` and `tornect open-link`
  keep one a day for 7 days; `tornect doctor` names the folder.
- **The command line** hosts and connects (without a picture, and its host offers no chat, clipboard or files),
  and `tornect install`, `service install` and the `unattended` commands set Tornect up.

## What is new since slice.2

This section is a summary. The full text, with every change a tester can meet, the dependency updates, the audit
and what happens when one computer still runs slice.2, is
https://github.com/Mxrider007/Tornect/blob/v0.1.0-slice.3/packaging/release/NOTES-v0.1.0-slice.3-changes.md.
Nothing in it has been run between two machines, by a person at a real desktop, or on a Windows desktop, and a fix
for Windows has run on Windows at most in CI's tests.

### What you will meet

Unmarked items have not necessarily run live: the full text gives each one's status.

- A daily log file, the last 7 kept, in a folder `tornect doctor` names (`--no-log-file` keeps none); a library's
  warning in it can name your Tornect folder and the first characters of this computer's Tornect ID.
- A session that cannot connect directly goes over Tor after up to 8 s instead of 4 s, and a `config.toml` that
  slice.2 wrote with `punch_timeout_ms = 4000` is read as the new 8 s default.
- A device the host has not paired meets pairing limits (at most 8 pairings in progress on a host, 3 attempts per
  device, then one every 100 s), and the client says which refusal it met, for example "The host is refusing
  pairings for now: too many attempts reached it, from this device or from others. Wait a few minutes, then try
  again.".
- `tornect host` with stdin or stderr not a terminal says so at start and answers every request as unanswered
  (not run live); only a person's No counts toward a ban, and `tornect devices --clear-refusals all` lifts bans
  (stop the host first).
- On Windows, if Tornect stops before its window opens and no console shows it, a box titled "Tornect could not
  start" appears once.
- On Windows, the window and `tornect host` also register Ctrl+Alt+End (or your `panic_key`), and the same keys with
  Shift, the Windows key or both, as a system hot key, held while Tornect hosts (with a `panic_key` of one modifier up
  to eight, such as Ctrl+Shift+End for Ctrl+End); a press only it sees ends sessions as Stop does and never suspends unattended
  access. The readiness row "Panic key" there is a yellow warning whenever the key is bound.
- `tornect panic --help` and its answer, the Windows hot key's note and the unattended wizard's tick "Enable anyway"
  now say what each does: `tornect panic` never turns unattended access off, and only four red readiness rows
  refuse unattended sessions (the zipped README's step 12).
- On Windows, `tornect doctor`'s `windows session:` line says whether this is the console or a Remote Desktop
  session.
- On Linux, `tornect host` says at start that it asks the desktop to let Tornect watch the panic key; each answer
  is waited for at most 60 s, then the key stays unbound ("Panic key: unavailable") until Tornect is started again.
- A GNOME host whose screen is locked or blanked when asked shows no dialog and refuses the picture, and this
  version's viewer says "the host's screen is locked or asleep; someone must wake or unlock it at that computer
  (reason 9)"; a session already sharing when the screen locks or blanks still ends as "screen capture failed"
  (NEEDS-DEVICE(gnome-wayland)).
- The desktop's screen-sharing dialog has 75 s, and one nobody answered ends with "nobody answered the
  screen-sharing question at the host; someone there must answer it (reason 10)".
- Without polkit's policy file, `tornect unattended` shows the whole instruction: copy `org.tornect.policy`
  (`polkit/` in the Linux release zip) to `/usr/share/polkit-1/actions/` and restart polkit.
- In the window, Ctrl+Alt+Shift+M also fires with a keyboard layout of another script and on AZERTY, and a name
  the other computer declares that the label rules refuse shows as the first 8 characters of its ID and "…".
- `tornect rotate-id --yes` refuses while a host runs for the home (not run live).
- With "Automatic", one start of Tor that needed a bridge no longer turns direct connections off; after two in a
  row the bridge goes first and direct connections stay off, and `tornect doctor` names the reset, `tornect
  --bridges off tor-check` (not run live).

### Dependency updates and the advisories they answer

Arti 0.49.0 closes RUSTSEC-2026-0459; the ashpd and zbus update drops the crates of RUSTSEC-2026-0370, -0371 and
-0372 from the build; serde_json 1.0.157 fixes RUSTSEC-2026-0659, -0649 and -0650; Rust 1.96.1 patches cargo's
libssh2 for CVE-2025-15661, CVE-2026-55199 and CVE-2026-55200; GHSA-qpgj-64qg-5m4r stays open with lyrebird 0.10.0
(*Known limitations*). `deny.toml` still ignores six advisories, each with a reason. The details are in the full
text.

### The audit of 2026-12-05

Fifteen areas of the program were read at `a141b29d` (slice.2's code), each finding given to a second reviewer to
refute: **87 findings: 0 critical, 0 high, 17 medium, 54 low and 16 informational**. On 2026-12-08, counted from
the "Where it stands" column of `docs/audit/2026-12-05/README.md`: **39 fixed, 9 partly fixed, 6 done, 10 planned,
16 put off, 4 to disclose, 2 not fixed, 1 refuted**. "Fixed" means its author reported a test that failed before
the change and passes after it, on the build VM, not that it ran on the platform the finding is about.

### When one computer still runs slice.2

- A slice.2 viewer keeps its own 4 s punch window, but in a home that both versions use it gets the 8 s window
  once this build has saved its settings.
- A slice.2 computer that this pre-release refuses at its first pairing message stops at once with "protocol
  violation E_BAD_STATE: kind" instead of saying it was refused; it does not hang, and nothing is saved or changed.
- A slice.2 viewer shows the new picture refusals as "the host refused the media stream: unknown reason (reason
  9)" or "(reason 10)" (read from slice.2's code, not run against the old binary).
- A slice.2 viewer is told nothing when no one is connected to the host's Windows session.
- A slice.2 process writing to the same home takes no lock and can fork the chain of `sessions.log`: update every
  Tornect on the machine.
- A bridge slice.2 remembered stays first, and direct connections off, until `tornect --bridges off tor-check`.
- To move a copy slice.2's `tornect install` installed, run `tornect uninstall`, then `tornect install` from the
  new folder; an install over slice.2's has not been run.
- The upgrade check of 2026-12-05 kept a slice.2 home's Tornect ID and device ID with a debug build; it ran before
  the fixes were merged, so the release run repeats it with the release's binary.

## What works live, and how it was checked

All live runs so far were made on one machine at a time, the build VM: until 2026-12-06 the first build VM, since
then a second one (both Ubuntu 26.04 with GNOME on Wayland and a VMware virtual GPU). Sessions ran between two
Tornect homes on one machine, over the real Tor network; no second machine was used, and nobody sat at a Windows
desktop.

**Linux (x86_64), before this work** (on the code of that time; `v0.1.0-slice.2`'s notes give the details)

| What | Evidence |
|---|---|
| Tor directly, through obfs4 bridges and through Snowflake; pairing, an attended session and `tornect panic` from the command line; the test card and the real Wayland desktop over Tor (2.7–3.1 pictures a second for 3538×1918); Wayland capture and pointer injection through the RemoteDesktop portal; a pairing request from one window to another, accepted by the host (the requesting window's code check ran out unanswered, so it pinned nothing; a pairing completed on both sides and a session between the windows: not yet performed) | live, 2026-09-21 to 2026-09-24 |
| Sessions with direct connections on but STUN and router port mapping off (`ROUTE tor no-path`, `here-off`, `policy`, `none`: checkpoint A22's demo on a debug build of `ef4ea16a`, part (1) of the release rules' third blocker; its four one-VM parts are to be run again with this release's binary, and the row *The live checks of step B12, of the review of step B11 and checkpoint A22's four one-VM parts* below says whether they were (decision M1-123)); each of the four default STUN servers answering (`srflx`, at `3bad7b18`) | live, 2026-10-31 |
| With slice.2's own Linux binary: the host's `NOTICE` line, the question's `note:` line and `ROUTE direct internet` through the VM's router; through obfs4 bridges no `NOTICE`, `ROUTE tor policy`; no STUN name looked up before Tor was ready, none through obfs4, none from the window at its first-run question | live, 2026-12-01 (`docs/VERIFICATION.md`, *The release `v0.1.0-slice.2`*) |

**Linux (x86_64), this work**

| What | Evidence |
|---|---|
| Arti 0.49: the three live Tor tests passed (host and client in one process; the round trip's pings 1304, 1012 and 835 ms); fresh homes `REACHABLE` (cold bootstrap 28 s) and pinged; a home made by the published slice.2 binary kept its Tornect ID and device ID with the new build, was reachable about 9.5 s after start, and was pinged by both binaries | live over Tor, 2026-12-05, the first build VM |
| lyrebird 0.10.0: `TOR OK via obfs4 in 38.5 s`, `TOR OK via snowflake in 34.7 s`; a host on Snowflake reachable and pinged from a second home over Snowflake (`connected in 9.7 s`, about 0.85 s per ping). **Not proven:** an onion service through the public obfs4 bridges: an obfs4 host never became reachable (14.5 and about 20 minutes) and an obfs4 client could not fetch an onion descriptor, the same with lyrebird 0.8.1 and with the published slice.2 binary that day | live over Tor, 2026-12-05, the first build VM |
| The upgrade and mixed-version check (`tests/live/upgrade-check.sh`): the published slice.2 binary against a debug build after the Arti move, before the audit fixes were merged: **19 PASS, 2 SKIPPED** (unattended access: polkit's policy is not installed on the build VM), **0 FAIL**: sessions old to new and new to old, all `ROUTE direct internet` through the VM's own router, a first pairing across versions both ways, the host's Ctrl-C ending both viewers | live over Tor, 2026-12-05, the first build VM (`docs/audit/2026-12-05/results/upgrade-check-2026-12-05.md`) |
| The daily log file: a host's file at the default level held no Tornect ID, fingerprint or home path; `--no-log-file` kept none; under `umask 0002` the file was still mode 600; `tornect rotate-id --yes` printed "deleted this computer's daily log files, which could name the old ID (2 file(s))" and left today's file empty | live on test homes, 2026-12-05 (the first build VM) and 2026-12-07 (the second build VM) |
| The window after the dependency refresh (`gui --no-host`, 25 s on Wayland, the GL backend on the VMware adapter); the loopback demo (149 pictures in 10 s, end-to-end 19.2 ms median; the software encoder misses §B.7's hardware target, as before) | live, 2026-12-06, the first build VM |
| The four default STUN servers, each `srflx` (`every_default_stun_server_answers`), at `a7230105`; four tests against the real system bus under zbus 6.6.0 (polkit's own answer "polkit action `org.tornect.grant` is not registered on this host", the polkit revocation, the logind lock hint, the logind fake through a real bus) | live, 2026-12-07, the second build VM |
| The three live Tor tests with group tor's fixes, on its own branch: `3 passed; 0 failed`, every client of the backpressure test served (`0 Tor-side connect failure(s) retried`), port 4003 destroying the circuit and its streams, pings 382, 382 and 402 ms; again on the head of its follow-ups (`3 passed; 0 failed`) | live over Tor, 2026-12-08, the second build VM (not on a merge) |
| The gate's refusal of another compiler: `RUSTUP_TOOLCHAIN=1.96.0 cargo xtask verify` stopped before any step, naming Rust 1.96.0 and issue 158206 | live, 2026-12-08, the second build VM |
| `tornect devices --clear-refusals` on a test home with two hand-written ban records, with the build of group r2-host-cli-1's lane before its review's fixes (a home without unattended access, so its lines carry no tag): a fingerprint it did not know listed the two devices with refusals counted (one refused, one not) and exited 1; `all` printed "Cleared the pairing refusals of 2 device(s); …" and wrote two chained `pair_rejected` lines with `REFUSALS_CLEARED`; a second `all` printed "No device is refused or has refusals counted here: nothing to clear." | live, 2026-12-08, the second build VM (not on a merge) |
| Group linux-host-1's checks against the build VM's own desktop and polkit: `org.gnome.ScreenSaver` `GetActive` answered "b false" on the unlocked GNOME 50.1 session, and `org.freedesktop.ScreenSaver` refused that call; the gjs helper that owns `org.gnome.ScreenSaver` was started at login, 5 s after gnome-shell, at the request of gsd-usb-protection; `live_polkit_revocation` passed against the real polkit (on `007ebb12`, before the group's last change to the revocation; it raises no dialog); the gate's polkit test printed "polkit reported: polkit action `org.tornect.grant` is not registered: copy org.tornect.policy (polkit/ in the Linux release zip, packaging/polkit/ in the source) to /usr/share/polkit-1/actions/ and restart polkit" | live, 2026-12-08, the second build VM (not on a merge; nobody locked the screen or answered a dialog) |
| Trial runs, not the release's evidence: `cargo xtask dist` at `759c023e` ("dist: done" after 1:04:31, lyrebird "signature good"; its `tornect.exe` ran `--version`, `id` and `doctor` under Wine); the upgrade check, slice.2's binary against that build's, five runs: two of 18 PASS, 3 SKIPPED, 0 FAIL, the first with 3 FAIL lines of the script's own (corrected by `0bc9b117`), two with a session that ended before any picture (*Known limitations*); pairings across versions, the IDs and pairings kept, sessions both ways over Tor, the log's chain unbroken | live, 2026-12-08, the second build VM |
| This release's Linux zip, unpacked: @@SMOKE_LINUX@@ | the release run (`docs/RELEASING.md` step 4) |
| The live STUN check on this release's commit: @@LIVE_STUN@@ | the release run, on the build VM |
| The live checks of step B12, of the review of step B11 and checkpoint A22's four one-VM parts with this release's Linux binary, two homes on the build VM: @@LIVE_B12@@ | the release run, on the build VM |
| The upgrade and mixed-version check, the published slice.2 binary against this release's Linux binary: @@UPGRADE_CHECK@@ | the release run, on the build VM |

**Windows (x86_64)**

| What | Evidence |
|---|---|
| Cross-built with llvm-mingw 20260908; `tornect.exe` imports only DLLs Windows ships (dist reads its import table) | the release run's `cargo xtask dist` |
| This zip's `tornect.exe` under Wine, which is not Windows: @@SMOKE_WINE@@ | the release run (`docs/RELEASING.md` step 4) |
| This zip's `tornect.exe` on GitHub's Windows Server 2025 runner (`--version`, `id`, `doctor`): @@RELEASE_SMOKE_RUN@@ | the release smoke test, when this page is published |
| tornect-core's Windows test binary (built from Linux for `x86_64-pc-windows-gnullvm`) under Wine: the keystore's first-start contention test passed 7 times of 7 at `b0116371` (the test that failed on GitHub's Windows runner until group followups-b3's fix, below; Wine does not reproduce that failure) | the build VM, recorded 2026-12-08 |
| The workspace's tests built natively (msvc) on GitHub's Windows runner | not live: no Windows desktop and no session; which ran and which passed: *CI* below |
| The window, GDI capture, `SendInput`, Arti 0.49 and the onion service, `lyrebird.exe` 0.10.0, the log file in `%LOCALAPPDATA%`, the start-up box, the Remote Desktop readings, the panic key's hook and hot key, the named pipe, the "Tornect: sharing" window, the firewall's question, SmartScreen and Smart App Control, the install in Program Files, Task Scheduler, the secure credential prompt, UAC, the restricted DLL search | NEEDS-DEVICE: **never run on a Windows desktop** |

**CI.** `.github/workflows/ci.yml` (not in the zips) builds and tests the workspace on GitHub's hosted runners: the
Linux gate (`cargo xtask verify`, ubuntu-26.04), the Windows code linted from Linux (gnullvm), and the workspace's
tests built natively for Windows (msvc, windows-2025, its built-in Administrator account) and macOS (arm64, allowed
to fail: macOS is not a target). A runner is not a person's desktop: nobody sees or answers its windows, and nothing
it runs holds a session over Tor or with a second machine. Since slice.2 (`docs/VERIFICATION.md`): runs 47582807439,
47587057742 and 47597637465, on the dependency work (`c8517999`, `e3224776`, `6bf4659f`), passed the Linux gate,
the Windows lint and the native Windows tests. Run 47615094754 on `8c2ea10e` (the merged first round of fixes)
passed the gate and the lint and failed one native Windows test (2805 passed, 1 failed, 12 ignored:
`unattended::tests::set_level_none_sends_only_the_elevation`, whose comparison was the test's own fault, corrected
in `e122a7af`); run 47721184545 on `a7230105` succeeded. Run 47776879282 on `b0116371` (the follow-up groups of
2026-12-07 merged): the Linux gate green as a whole (`verify: all gates green`, 3067 passed, 0 failed, 23 ignored),
the Windows lint passed, and **the native Windows tests failed in one test** (2863 passed, 1 failed, 12 ignored):
`keystore::tests::first_run_identity_is_created_once_under_contention`, "The process cannot access the file because
another process has locked a portion of the file. (os error 33)": since `d8dada4b` the keystore held the lock on
its temporary file while it renamed or linked that file into place, and on Windows the lock follows the file. The same
job ran the named-pipe endpoint's tests natively (the ten `ipc::pipe_rules` tests and
`host::tests::ipc_panic_ends_a_live_session`), which passed. A trial branch with that lock let go before the rename
and the link passed every job but macOS (which may fail), the native Windows tests included (run 47783158521); the
reviewed fix, `3a89d6cd` of group followups-b3, is in the tree these notes describe (merged by `7a81c31a`). The merges
of 2026-12-08 ran in CI on a trial branch, `ci/main-next`, which carried `main`'s state (`main` itself was not
pushed until `560f4666`, below). Run 48030430038 on `5b863474` (the merges `11260ae1`, `0dcade00` and `f695fc93`): the Linux gate stopped at
the advisory check, on the three advisories of that day against serde_json 1.0.154 (fixed since, *Dependency
updates*), so its tests did not run there; the Windows lint passed; the native Windows tests: 2913 passed, 1 failed
(the keystore test above, whose fix that commit did not hold), 12 ignored, and every test that group r2-windows
added passed; macOS 2911 passed, 46 failed (the 44 failures known before and two timing tests in files that did
not change), 11 ignored. Run 48044083470 on `7a81c31a` (with group followups-b3): **the native Windows tests passed**,
2920 passed, 0 failed, 12 ignored, the keystore's contention test among them; the Windows lint passed; the Linux gate
stopped at the advisory check again; macOS 2920 passed, 46 failed (the same 46), 11 ignored. Runs 48051278786 (`ee887049`, a trial), 48057413884 (`main` pushed at `560f4666`), 48064099552 (`9a2aa8cb`, a
trial), 48075253815 and 48082158417 (`main` at `9a2aa8cb` and `8715d8d9`) succeeded: the Linux gate green (3168 to
3210 passed), the Windows lint and the native Windows tests passed (2943 to 2984 passed), 0 failed in each; macOS
failed 44 to 47; so `main` on GitHub is green on Windows again. The trial run 48061245383 on `41caaaf8` was cancelled
by the next after its Linux gate and Windows lint had passed. Group linux-host-1 is in none of these. The trial run 48093573633 on
`7bd8af2f` (`main` with that group) **failed**: clippy stopped the Linux gate and the Windows lint on the merged
`crates/tornect-platform/src/hotkey.rs` (six times "unnecessary qualification", on five lines that only the merge
made wrong), so the gate's
tests did not run there; the native Windows tests passed (2990 passed, 0 failed, 12 ignored); macOS 2991 passed, 46
failed, 11 ignored. `main` on GitHub was not moved to that commit. `4c74489c` corrects the five places, with no
change of behaviour; its trial run 48104177602 succeeded (Linux gate 3228 passed, 0 failed, 26 ignored; native
Windows 2990 passed, 0 failed, 12 ignored), and so did the runs of `main` at `759c023e` (48111646663) and `b8b278dc`
(48121236941; Linux gate 3229 passed, 0 failed, 26 ignored; native Windows 2991 passed, 0 failed, 12 ignored); macOS
failed 45 or 46 tests in each. The trial runs 48134192871 on `a8cf6428` (with groups integration-1 and followups-b4)
and 48135284754 on `a9d37af9` (with group integration-2 too) succeeded: the Linux gate green (3255 and 3268 passed, 0
failed, 26 ignored), the Windows lint passed, the native Windows tests passed (3011 and 3024 passed, 0 failed, 12
ignored), with the Windows tests the three groups named; macOS failed 45 and 46. CI's push runs of `main`
48143094200 at `a9d37af9` and 48153600624 at `fb45c112` (with the documentation merge `dde443fd`) succeeded too: the
Linux gate 3268 and 3269 passed, native Windows 3024 and 3025, 0 failed; macOS failed 46 and 45.
The trial run on `cb17c392` (`main` with group integration-3) and CI's run of this release's commit:
@@CI_RUN@@

**The gate.** `cargo xtask verify` passed on the build VM on `9a2aa8cb` (2026-12-08; 3209 passed, 0 failed, 26
ignored) and on `a9d37af9` (2026-12-08; every fix group of the beta but integration-3): 3268 passed, 0 failed, 26
ignored, `verify: all gates green` (`docs/VERIFICATION.md`). It ran on no commit between them, and on none after
`a9d37af9` when these notes were written; each group's lane ran its own suite on its own head. On `cb17c392` (`main`
with group integration-3) and on this release's commit:
@@GATE_RESULT@@

## Not verified

- **Two machines on one local network: NOT PERFORMED**, and decision M1-123 publishes this pre-release without it,
  as decision M1-95 published slice.2. The Accept demo's run between two machines of one LAN, where a session takes
  the direct path on the local network (`ROUTE direct lan`), was not made: no second machine was at hand. Two
  Tornect homes on one machine never take that path (each refuses the other's addresses as its own).
- **The window over real Tor with a person at the screen: NOT PERFORMED** (decision M1-123, as M1-95 for slice.2):
  the window's one-time notice that direct connections are on, Settings › Connection's switches, and the request's
  line that accepting lets the other computer learn this computer's internet address, checked on a real desktop. No
  input has crossed Tor in a live run, and no key has been injected live.
- **A direct path that fails during a session:** a viewer that has taken a direct path does not fall back to Tor;
  if the path fails, the session's media ends about 10 s later (decision M1-79). Not run between two machines.
- **The background-mode check: NOT PERFORMED** (decision M1-123, as M1-96 for slice.2): that a host started with
  `tornect --background` keeps an unattended connect on Tor until the window's notice is answered. It needs a
  device granted unattended access, which needs polkit's policy file installed as root, and a person to answer
  the notice.
- **Anything on a Windows desktop** (Windows 10 or 11, at a person's screen), and any session between a Linux and a
  Windows machine. Everything this work changed for Windows has run at most as CI's tests on GitHub's Windows
  Server runner (*CI*, this release's run included), never on a Windows desktop: the start-up box, the Remote Desktop readings and the
  viewer's line, the panic key's system hot key (also with keys a viewer holds) and its note, the square indicator, the log file and its lock (a lock held
  by another process, the purge through a junction), the keystore's lock (whose native test passed in CI run
  48044083470, *CI* above; two first starts on a Windows machine not run), `sessions.log.lock` through `LockFileEx`, the dual-stack socket's IPv4 source, Arti 0.49
  and `lyrebird.exe` 0.10.0, netdev 0.48.1's interface list, arboard 3.7.0, wgpu 30.0.2 on DX12, keyring-core 1.1.0
  with the Credential Manager, and mio 1.2.5's rewritten named pipes under `tornect panic` (their unit tests passed
  on the runner). Each has a NEEDS-DEVICE(windows) row and a recipe in `docs/VERIFICATION.md`.
- **The GNOME desktop with a person at it:** the screen-sharing dialog since the portal update to ashpd 0.14.3 (the
  75 s wait, the 5 s notice, a grant restored without the dialog, the recipe of capture-input-ffi-1), the
  global-shortcuts portal (the panic key), the notification's Block, and polkit's dialog. NEEDS-DEVICE(gnome-wayland).
  So are group linux-host-1's checks: a host locked before the start, and one blanked for idleness with automatic lock off, refusing
  with reason 9 and keeping its grant; a dialog left unanswered for 75 s (reason 10); the panic key's dialog left
  unanswered for 60 s, and whether GNOME then takes it down; the polkit revocation for a host started over SSH or
  from a text console (each with its recipe in `docs/VERIFICATION.md`, *Group linux-host-1*); whether
  `org.gnome.ScreenSaver` runs from login on other GNOME setups (seen on the build VM only). The lock on KDE,
  wlroots or Hyprland, which Tornect does not detect, has not been tried.
- **polkit's dialog** (`install`, `service install`, `unattended on`, `grant`) and the start at sign-in at a real
  login; a real X11 desktop and KDE; the bridge fallback on a network that really blocks Tor; the quality presets'
  rates over Tor, switching screens on a real desktop, `tornect://` links from a browser, and `tornect install` at a
  real desktop.
- **Between two machines:** direct connections on one local network or across real routers, CGNAT, IPv6 or a VPN;
  pairing in the second direction without the look-alike alarm; a refusal at the first pairing message between the
  VM and a Windows machine; a files session with a slice.2 computer.
- **Unattended access live:** never run over Tor, not even between two homes on one machine (the upgrade check
  skipped it: no polkit policy), and never across versions.
- **Chat, clipboard and files over Tor**, and between versions (they open only from the window).
- **The host's shutdown drain** (500 ms) with an attended session ended by the host; stop-hosting and the panic key
  with a viewer connected on Arti 0.49, and a live port-0 probe (a stream to port 0 of a host's onion service, which
  since Arti 0.49 only Arti refuses): the review of the Arti update asked for these two.
- **Finding A's fix live** (pairing attempts that never ask, over real Tor): it needs a client that sends bare
  first messages; unit and state-machine tests only.
- **The fuzz campaigns:** none ran in this work (the build VM has no nightly compiler); the fuzz targets have not
  been built on the fuzz lock re-seeded on 2026-12-06, nor since its serde_json entry moved to 1.0.157 (`ee887049`),
  and the `probe` target, edited on 2026-12-05, has never been built; the `ipc` target was not run after group
  linux-host-1 changed how an error detail is cut (its review asked for a 10-minute run).
- **The Tor fixes live, as their reviews asked:** a session on Tor's path of 5 minutes or more over real Tor, one with
  a first pairing whose viewer waits at its code check, `tornect --bridges off tor-check` as a live reset of a
  remembered bridge, and a start with Tor directly blocked once: not run. The three live Tor tests ran on the group's
  own branch, not on a merge.
- **The log file's lock live:** a host and `tornect rotate-id --yes` of one home while another process holds the
  day's file (Linux and Windows), and on Windows Rotate ID's count in a window started from the Start menu: not run.
- **A build with a compiler newer than 1.96.1** (the review of the compiler pin asked for one with 1.100.1).
- **The plan's §B.8.16 checklist:** settled clause by clause by reading, not by a run (*Security reviews*).
- **Group integration-1 beyond its tests:** a window opened while `tornect install` holds the unattended store, live:
  NOT RUN; its tests passed in CI's native Windows job (trial run 48134192871), except its two host tests of an
  unreadable key, which are Unix-only.
- **The daily Advisories workflow** has run once on GitHub, dispatched by hand (run 48057427608 on `main` at
  `560f4666`, 2026-12-08: "advisories ok"); no scheduled run has happened yet. Of the CI changes of `4cdc1ff9` (each
  job prints its toolchain, the jobs without the gate compare it with the pin, the gate runs the fake-portal tests
  for real), the ledger records from GitHub only the gate's toolchain line (run 48051278786, *CI*).
- **The fixes of groups r2-host-cli-1 and r2-ui beyond their tests:** the 8 s window between two machines; a
  vanished viewer's reconnect over real Tor (the review's check with a viewer stopped by SIGSTOP); a host without a
  terminal, live; `tornect devices --clear-refusals` on a home with unattended access, and on Windows; the escape
  chord on a real keyboard with a Russian, Greek, Hebrew or AZERTY layout, on Linux and on Windows (and AltGr there);
  the republishing state at a real flip of Tor's state; the banner at the default width on a real Windows host in an
  administrator session; a padded file name downloaded on a Windows viewer. Each is NOT RUN or NEEDS-DEVICE, with a
  row in `docs/VERIFICATION.md`.
- The fixes of this work ran live on the build VM only where *What works live*, or a row of the full text of *What
  is new since slice.2* (linked in that section), says live;
  every other "VERIFIED" there is a test on the build VM (unit, state-machine harness, egui harness, fake portal or
  pings, as its row says).

## Requirements

- **Linux:** x86_64 with **glibc 2.43 or newer** (`ldd --version`): Ubuntu 26.04 has it; Ubuntu 24.04 and
  Debian 13 do not, and there the program stops at once with ``version `GLIBC_2.43' not found``. The window needs
  a Vulkan or OpenGL driver. To share the desktop: a Wayland session with xdg-desktop-portal 1.17 or newer and
  PipeWire (GNOME is the tested one), or an X11 session. Changes that widen access, unattended access among them,
  need polkit's policy file, `polkit/org.tornect.policy` in the Linux zip, installed once by an administrator (the
  zipped README's "The password dialog on Linux").
- **Windows:** Windows 10 (20H1 or later) or 11, 64-bit (x64); Windows 10 is out of Microsoft's support since
  2025-10-14. The programs are not signed: SmartScreen may warn
  before the first start, and where Windows 11's Smart App Control is On it blocks them, with no way to allow one
  program (the zipped README's *Windows*). Windows in S mode runs only Microsoft Store apps, and Windows 10 on Arm
  cannot run x64 programs (Microsoft's documentation; not tried).

**How the glibc floor was measured.** A Linux executable needs every glibc version its version-needs table names
(`objdump -p`, "Version References"; `cargo xtask dist` reads the floor there and refuses a build whose floor is not
the one the READMEs state), and it links against the glibc of the machine that builds it: the build VM's Ubuntu
26.04 has glibc 2.43. This release's `BUILD-INFO.txt` says:

    @@NEWEST_VERSIONS_LINUX@@


## Files and checks

Download Tornect only from https://github.com/Mxrider007/Tornect/releases, the one place its zips and
`SHA256SUMS` are published, and the one an invitation names. A copy offered anywhere else, or a download link
someone sends with a Tornect ID, may not be Tornect.

| File | Bytes | SHA-256 |
|---|---|---|
| `tornect-0.1.0-linux-x86_64.zip` | @@SIZE_LINUX@@ | `@@SHA256_LINUX@@` |
| `tornect-0.1.0-windows-x86_64.zip` | @@SIZE_WINDOWS@@ | `@@SHA256_WINDOWS@@` |

With both zips and `SHA256SUMS` in one folder, `sha256sum -c SHA256SUMS` must print `OK` twice (with one zip:
`sha256sum --ignore-missing -c SHA256SUMS`; on Windows, `Get-FileHash <zip>` in PowerShell, compared with the
line in `SHA256SUMS`). Inside each zip, `BUILD-INFO.txt` names the commit, the toolchain, the build flags and
the checks run before the build, and lists the SHA-256 of every other file; lyrebird's equals the pin compiled
into Tornect. Nothing is signed: not the zips, not `SHA256SUMS`, not the programs (Windows may warn).

Built by `cargo xtask dist` at commit `@@COMMIT@@`, with rustc 1.96.1 (`rust-toolchain.toml`; `dist` refuses any
other release), llvm-mingw 20260908 for Windows, and the build machine's C compiler and nasm (`BUILD-INFO.txt` names
each version; the Windows one also records the SHA-256 of the nine static llvm-mingw files the link names, recorded,
not compared with known values). In September 2026 two builds from scratch at one commit on the build VM gave
bit-identical programs and byte-identical zips; this commit's build has not been repeated, and no second machine has
tried. This release is the first that `cargo xtask dist` builds with the refusals added since slice.2 (the compiler
pin, release-profile and rustflags settings in any cargo configuration or the environment, an unchecked lyrebird
signature, an llvm-mingw `bin` holding a Rust tool).

**The advisory check,** cargo-deny 0.20.2, offline, run by `dist` before the build. On 2026-12-08 CI's gate of a
trial branch stopped at three advisories against serde_json 1.0.154, RUSTSEC-2026-0659, RUSTSEC-2026-0649 and
RUSTSEC-2026-0650; the last two need serde_json's `raw_value` feature, which cargo's feature resolution shows enabled
nowhere in Tornect's build. This release carries serde_json 1.0.157, which fixes all three (*Dependency updates*).
The line `dist` printed:

@@ADVISORY_DB_LINE@@

Advisories that `deny.toml` ignores, each with its reason:

@@IGNORED_ADVISORIES@@

**Licences:** each zip carries `THIRD_PARTY_LICENSES.txt`, generated offline from the locally pinned sources:
every crate built into the program with its version, licence and licence texts, the C libraries, the fonts, the
Rust standard library's notices, and on Windows llvm-mingw's runtime. It carries the texts; nobody has reviewed
it legally. Tornect itself is GPL-3.0-or-later (`LICENSE`); lyrebird's licences are in `pt/lyrebird.txt`
(`lyrebird.txt` in the Windows zip). The notices that came with lyrebird 0.10.0 have not been read against the
summary in `THIRD_PARTY_NOTICES.md`.

## Things to know first

**Direct connections show your IP address.** After you accept a session, the other computer (a view-only one
included) learns this computer's local and public IP addresses, and so does a computer you connect to; a device
with unattended access learns them in its sessions too, with no one accepting (the window keeps those sessions on
Tor until its one-time notice about direct connections is answered). One public STUN server per session (a second
only when the first does not answer; by default from Cloudflare, Google, Twilio or Nextcloud) sees this
computer's IP address and when the session starts, never with whom when both computers use the same list.
Tornect looks these servers' names up once Tor is connected and every 10 minutes (while none has answered, every 30
to 60 s and at the start of each session), so the DNS resolver this computer uses can tell that Tornect runs with
direct connections on, session or not. The router is asked to open
one UDP port for the session; the internet provider may recognise the traffic as Tornect. The window's question
says so before you decide. "Allow direct connections" in Settings › Connection, `paranoid = true` under
`[network]`, `tornect connect --tor-only` or a grant's "Pictures and input through Tor only" keeps sessions on
Tor; direct connections are off while Tor uses a bridge, unless `direct_with_bridges = true` is set under
`[network]`.

**A viewer with control can copy your files by default.** Settings › Sharing's four switches are on by default,
and "Let them see and copy files" lets a session with control see and copy any file you can open on this computer
(Tornect's own folders excepted). Turn off what you do not want before you accept.

**The log files and `sessions.log` name things.** `sessions.log` names the devices you paired with and when each
session ran; the daily log file's messages can quote file paths, and a library's warning can name your Tornect
folder and the start of this computer's Tornect ID; with `--log debug` the libraries' own lines are written in
their own words. Read them before you send them with a bug report.

**Sharing a Wayland desktop: the grant.** On Wayland, the desktop, not Tornect, decides what may be shared. The
first time, GNOME shows its screen-sharing dialog: pick the screen and turn on **Allow Remote Interaction** (it
starts off; without it the other side can watch but not use the mouse and keyboard), then Share. Do it ahead, in
the window's **Grant screen sharing**; otherwise someone at this screen must answer the dialog within 75 s. On
GNOME, keep the host unlocked and awake while it shares (*Known limitations*).

**Windows: an unsigned program.** The first start of `tornect.exe` may show SmartScreen's "Windows protected your
PC", which "Run anyway" passes; Smart App Control, where it is On (Windows 11), blocks the program with no way to
allow it. The zipped README's *Windows* says what Microsoft documents about both, and what it does not.

**Windows: the window, the console and Ctrl-C.** Double-clicking `tornect.exe` opens the window, with no console
window. From `cmd`, start each command with `start /wait` (`start /wait tornect.exe host`). Ctrl-C in that
console ends a `tornect.exe host` with a goodbye to the other side; Ctrl-Break, or closing the console window,
ends it at once, without one. `start /wait tornect.exe panic` in a second console ends every session through the
host's named pipe (none of this yet tried on Windows). Before another computer pairs with a `tornect.exe host`,
check that its console shows `Tornect ID: …` and not "warning: stdin is not a terminal, so this host answers pings
only: …": a host that cannot ask answers every pairing and session request as unanswered, so nothing can pair with
it (the zipped README's step 5).

**Windows: Remote Desktop.** Run Tornect at the Windows computer's own screen if you can. Over Remote Desktop,
sharing may stop when the Remote Desktop window is closed or minimised (not yet tried): keep it open and not
minimised. Inside a Remote Desktop window, Ctrl+Alt+End belongs to Remote Desktop (it opens the remote computer's
Windows Security screen): end sessions there with Stop, `tornect panic`, or another `panic_key`.

**Linux: polkit's policy file.** `tornect install`, `service install`, `unattended on`, `grant` and the other
changes that widen access are refused until the zip's `polkit/org.tornect.policy` is installed once as root,
from the unpacked folder: `sudo install -m 0644 polkit/org.tornect.policy /usr/share/polkit-1/actions/`, then
`sudo systemctl restart polkit`. So granting unattended access on a Linux host needs an administrator.

## Known limitations

- **No sound:** the other computer's audio is not sent (planned, M5).
- **No macOS version yet** (planned, M6).
- A Wayland host shares the one screen picked in its dialog (no Screens menu), and no clipboard (`[services]
  wayland_clipboard`, off until checked on GNOME).
- **On an X11 session the window needs the library libxkbcommon-x11** (the package `libxkbcommon-x11-0` on Debian and
  Ubuntu). Without it the window stops at start with "Library libxkbcommon-x11.so could not be loaded.": seen in this
  release's run under Xvfb on the build VM, which lacks it (so the window's check of the review of step B11 was not
  performed; with it installed: not tried). A Wayland session and the command line do not use it.
- **A GNOME host shares nothing while its screen is locked or blanked.** GNOME puts its lock screen up when the
  screen blanks for idleness even with automatic lock off, and refuses screen sharing until someone at the computer
  wakes or unlocks it. A session that is already sharing ends at that moment; its viewer is told only "screen
  capture failed" (reason 2). A new start on a locked or blanked host is refused with "the host's screen is locked
  or asleep; someone must wake or unlock it at that computer (reason 9)". A host that was already locked when asked
  keeps its grant; one that locks or blanks while a start is under way loses it, and the next start shows the dialog
  again. A session the desktop closes while its dialog is up still leaves the start waiting up to 75 s. For a test
  with nobody at the Linux host, it must not blank: in the host's desktop session run `gsettings set
  org.gnome.desktop.session idle-delay 0` (Power › Screen Blank = Never), the step the test needs; `gsettings set
  org.gnome.desktop.screensaver lock-enabled false` (Automatic Screen Lock off) is an optional extra, since by GNOME's
  sources (read, not tried) the idle lock comes up only with the blank. Note each old value with `gsettings get`
  first and set it back afterwards. A viewer of v0.1.0-slice.2 shows
  reason 9, and "nobody answered the screen-sharing question" (reason 10), as "unknown reason". The lock check uses
  GNOME's `org.gnome.ScreenSaver`; on KDE, wlroots and Hyprland the lock is not detected, and a start on a locked
  screen fails as the desktop decides (unverified). An unattended grant holder is accepted on a locked or blanked
  GNOME host (`SESSION_ACCEPT`) and is refused only at the media bind, with reason 9: the readiness gate does not
  yet read the lock before the accept. A screen-sharing dialog declined at the host and followed at once by a lock
  is reported to the viewer as reason 9 (locked or asleep), not as a failed capture. The terminal host describes a
  reason-9 refusal with the viewer's sentence ("at that computer"); the window host shows nothing of reason 9 or 10,
  and its banner stays up until the viewer leaves; `sessions.log` records nothing of it, so an unattended session
  refused at the media bind reads there as one that took place (lows of the integration security review).
  (capture-input-ffi-2, fixed; read from the code and from GNOME's sources, not yet seen at a GNOME desktop.)
- **The panic key on GNOME:** when tried on the build VM (2026-10-31), the desktop's global-shortcuts portal did
  not bind it (it answered "An app id is required"), as the window's "Panic key: unavailable" and the terminal
  host's warning said. Where it is not bound, use Stop, the "Tornect: sharing" window's Stop or `tornect panic`.
  After the global-shortcuts dialog has gone 60 s unanswered, the panic key stays unbound for the host's lifetime
  (no retry): the readiness row says "Panic key: unavailable" and the terminal host warns; restart the host to be
  asked again. Stop and `tornect panic` still work (platform-linux-ipc-3, fixed: the wait is bounded and told). On a
  desktop whose portal binds it (not GNOME today), the key counts as bound whatever key the desktop bound, and the
  portal cannot tell a Control viewer's keys from yours (lows of the integration security review).
- **`tornect panic` never turns unattended access off.** The README in the `v0.1.0-slice.2` zip says that `tornect
  panic` pressed twice within 2 s does; it never did. It ends every session and suspends the grant of each device
  whose unattended session it ended; `tornect unattended off` (or Turn off in Settings › Security) turns access off,
  and so does the panic key pressed twice where it is bound and both presses reach its keyboard watcher; on Windows
  a press only the system shortcut sees never counts (a medium finding of the integration security review, corrected
  in this zip's README).
- On Linux, a panic-key or notification-action signal that cannot be decoded is dropped without a warning (ashpd
  drops it before Tornect sees it). The block window's Block button in the desktop's notification (older code)
  takes its signal from any program on the session bus that guesses the notification's number, the flaw that group
  linux-host-1's second check found and the group fixed for the end of a screen-sharing session; a forged Block
  refuses the unattended session it answers.
- **Software H.264 only** (OpenH264): no hardware encoding yet (planned, M3); a large desktop over Tor gets a few
  pictures a second. The presets' sizes and rates are provisional until measured over real Tor and real direct
  paths.
- Unless the two computers can reach each other directly, the picture and input go over Tor: at most about 16
  pictures a second, and files and clipboard text at about 200 KB/s. Across the internet, a direct connection has
  run live only between two homes on the build VM, through a router that sends the VM's own traffic back to it;
  never between two machines.
- **A session over Tor can end at once, before any picture,** when the Tor connection of that moment is very slow:
  the viewer says "MEDIA FAILED: binding the media stream over Tor: the host closed the media stream without
  answering" (in the window, `No picture from "…":` and the same words), the host's terminal "media stream closed: it
  did not prove a live session" (the host waits 10 s for the bind). Nothing is wrong with the pairing: connect again.
  It ended 2 of 33 sessions of the trial runs on 2026-12-08, both with a slice.2 viewer (whose line lacks "over
  Tor"); not new; a clearer sentence and one more try are planned after the beta (group r2-host-cli-2).
- **A host can stay at "publishing" for many minutes and never print `REACHABLE`,** until its address is on every
  directory relay that should hold it. Seen on the build VM on 2026-12-08: in a trial run (19:44 to 20:05 UTC, every
  host, slice.2's binary and a trial build alike) and in this release's run (22:49 UTC, a fresh slice.2 host, 13 of
  16 relays; 23:05 to 23:26 UTC, four starts in a row on one home, this release's and slice.2's binary alike, 15 of
  16 each; the other uploads failed, at debug level with `could not build circuit to HsDir`, and in one start also 25
  times with `HTTP status code 400: "Invalid HS descriptor. Rejected."`); the upgrade check's runs 1 and 2 failed so
  (*What works live*). The Tor library still reported the service as bootstrapping (Tornect prints `REACHABLE` once
  it says running). Each such host was stopped after five minutes; hosts on fresh homes started in that time were
  reachable (one after 40 s), and the upgrade check passed on fresh homes from 00:03 UTC. If `REACHABLE` does not
  come within five minutes, try the connection from the other computer anyway (not tried); if that fails, stop the
  host, wait ten minutes and start it again (not tried on a home that stayed at publishing). The 400 answers'
  cause is not established; the rest is not new in this version.
- **No session has been held between two machines,** and none on a Windows desktop (*Not verified*).
- **The keep-awake switches do nothing yet:** "Keep this computer awake" and "Prevent idle lock while unattended
  access is on" (Settings › Security) are saved, but this build has no code that acts on them (keep-awake lands at
  M6, `crates/tornect-platform`). A Windows host left alone sleeps or locks as its power settings say; a sleeping
  computer cannot be reached (the zipped README's *Windows*).
- An unattended session has never run live over Tor, not even between two homes on one machine (only in tests,
  the real host answering over a pipe). **The Windows command line cannot ask for an unattended password**: give
  grants in the window there, and `connect --unattended` uses only a password remembered in the window
  (unattended-auth-5, to disclose). **On Linux, granting needs polkit's policy file**, which only an administrator
  can install, so a Linux host without one cannot grant unattended access or install (unattended-auth-6,
  platform-linux-ipc-4, to disclose); the window then says only "Not done: this computer's password was not
  confirmed." (no password was asked), while `tornect unattended` prints the instruction (a low of the integration
  security review).
- **Windows accounts without a password:** an account that signs in only with Windows Hello (a PIN, a face or a
  fingerprint), or a passwordless Microsoft account, has no password to type in the secure prompt, so it cannot
  make any change that widens access, unattended grants included: Tornect refuses them (unattended-auth-7, to
  disclose; Default 3 of an earlier review).
- **B01:** a Windows host that locks keeps its sessions, the picture standing still, for up to a minute before
  capture ends, instead of ending them at once (not yet tried on Windows).
- A `config.toml` setting whose value this build does not know (a later version's value, or a typo) stops
  Tornect from starting, with "cannot parse configuration" and the file, line and setting (on Windows, for a
  window opened without a console, in the "Tornect could not start" box; not yet tried on Windows). Correct that
  line or delete it: a deleted setting takes its default.
- Seen on the build VM on 2026-10-31 and not yet explained: after a computer's onion service had become
  reachable, it went from running back to bootstrapping. The window then says "Tor is republishing this ID;
  connections usually still arrive" ("Republishing…"); it says the same when Arti reports the service degraded and
  unreachable after it was reachable, where that promise is less sure. The terminal host's last word still stays
  "onion service: Bootstrapping" while connections do arrive (premortem-e2e-5, partly fixed: the terminal's half
  waits for group r2-host-cli-2, after the beta).
- **A host whose Tor goes in through a bridge can take long to become reachable,** and an onion service through
  the public obfs4 bridges was not proven on 2026-12-05 (*What works live*); Snowflake worked end to end that day.
  Seen on 2026-12-01 with slice.2's binary: a host through obfs4 not reachable within 30 minutes (Arti: "Too many
  preemptive onion service circuits failed"), then reachable after a restart.
  In this release's run a host through obfs4 again did not become reachable: not in 300 s, twice, and not in 25
  minutes nor in 14.5 more after a restart; no connect through an obfs4 bridge was made, and a connect's Tor made no
  progress through obfs4 for 60 s and went in through Snowflake.
- **Two starts in a row that needed a bridge put the bridge first:** with "Automatic", one slow start no longer
  does this (tor-embedding-2, fixed), but after two starts in a row on which Tor directly failed and a bridge worked,
  for example a host started at login before the network is up on two boots, or with a bridge an earlier version
  remembered, Tornect tries that bridge first and Tor directly last on every later start, with no expiry and no
  periodic retry; while Tor uses a bridge, direct connections are off, so every session stays on Tor
  (premortem-e2e-2, partly fixed). Only `tornect doctor` says so, not the terminal host or the window. After the
  first start, run `tornect doctor`. If its `direct connections:` line says off while Tor uses a bridge, the line
  under it says how many starts in a row needed a bridge, or, for a bridge an earlier version remembered, that an
  earlier start did. If your network does not block Tor, `tornect --bridges off
  tor-check` checks direct Tor (the network can see that attempt) and, if it works, forgets the bridge; it prints
  only `TOR OK via direct in … s` and does not say that it forgot it (the reset has run in tests only).
- **While none of the STUN servers' names has answered,** Tornect asks again every 30 to 60 s, and each session
  looks the names up at its own start, so on a network that drops these lookups the DNS resolver sees one at each
  accepted session; the `direct path given up` line counts the names a session could not resolve (premortem-e2e-8,
  fixed; decision M1-128).
- **The punch window is 8 s** (`network.punch_timeout_ms`; 4 s in slice.2): a session that cannot connect directly
  waits up to 8 s before it goes over Tor. A `config.toml` written by slice.2 holds `punch_timeout_ms = 4000`; this
  version reads exactly 4000 as the new 8 s default, and writes 8000 the next time it saves its settings; to keep a
  short window on purpose, set another value (for example 3999). The give-up line says when the host's candidates
  came, but cannot mark a fallback where they never came within the window (premortem-e2e-10, fixed; decision
  M1-129).

**Pairing and the host**
- **The pairing code holds against a relaying attacker only through a stop-gap** (decision M1-101): the host now
  charges its pairing limit before its first answer, so an attacker who relays a pairing sees at most about 23 of
  the host's codes within a client's 90 s wait, a chance of about 2·10⁻⁵ per pairing attempt (it was 0.2 to 1 %).
  The complete fix, a commitment to the host's half of the code in its first answer, is a wire change left for
  protocol v2.
- **Anyone who knows a host's ID can use up its first-pairing limit** (20, then one every 30 s) without a popup;
  restarting the host refills it, and the host says when it happens ("pairing is being refused for now …"). An
  honest first pairing is not protected against that. Devices the host already has saved re-pair from their own
  limit.
- **Three pairings refused by a person ban a device for an hour,** doubling with each further refusal up to 24
  hours, and the ban persists across restarts; a request nobody was asked about, or one taken down before an answer,
  never counts (app-cli-host-1, app-ui-consent-2, fixed). The device is told "… the host refuses this device for an
  hour or more. Ask the person there: they can lift it." To lift a ban, stop the host (quit the window, or stop
  `tornect host`), then run `tornect devices --clear-refusals all`, or give the device's fingerprint in place of
  `all` (a name it does not know makes it list the fingerprints of the devices that have refusals counted): the
  device may then ask again, and is paired only if the codes match and someone says yes. In a home with unattended
  access the command needs the home's log key to be readable; otherwise it refuses and changes nothing
  (premortem-e2e-6, fixed; decision M1-132).
  A host that cannot ask (no terminal, or its error output redirected) answers every request as unanswered, so
  nothing can pair with it.
- The window's Sessions page shows a request nobody was asked about, or one taken down before an answer
  (`NOT_ASKED`, `WITHDRAWN` in `sessions.log`), as "refused", and a peer's name as it was logged. The terminal host
  too says "refused" for a question nobody was asked or one taken down. A session ended by its own device's new
  request (a vanished viewer's reconnect) reads "ended here" in Recent activity and on the Sessions page, and "ended
  here (REPLACED)" on the terminal (lows of the integration security review of 2026-12-08).
- A panic or Stop during the up to 3 s that a replacing request waits does not stop its question: the question is
  put anyway, and an Allow on it is refused and logged as the person's `DENIED` (a low of the integration security
  review).
- `tornect devices --clear-refusals` holds the host lock while it runs, as `rotate-id` does: a host started then
  says another host is running, a sign-in `--background` start exits silently, and a window that starts while the
  command holds the lock for more than a second does not host until it is restarted (lows of the integration
  security review).
- On the window host, the notice that pairing is being refused because attempts "ended before you could answer"
  also counts pairing requests the person saw and let run out (a low of the integration security review).
- A removed device that is also rate-limited or banned is first told to pair again, and sees the "too many
  attempts" or "banned" words only after it has forgotten the host.
- **A viewer that vanished from an unattended session keeps the host "in a session" for up to 90 s,** and an
  unattended reconnect of that device is refused meanwhile (premortem-e2e-7, partly fixed). An attended request from
  the same device ends that device's own attended session and asks again, and the question does not say that a
  session of this device was just ended; an attended request never ends the device's unattended session, and is then
  answered "The host is busy: another session is live or starting there, the request was taken down there before
  anyone answered, or it was asked too often; try again later." (decision M1-130).
- **A stranger who knows the ID can hold a rendezvous slot for minutes,** no longer for the host's whole life: a
  circuit closes 30 s after its last signaling stream, and at its third signaling stream or ninth stream
  (tor-embedding-1, fixed), so one rendezvous holds a slot at most 460 s when its streams are answered at once (480 s
  if each answer could be slowed to its 10 s limit, which nobody has shown), and keeping all 64 slots full takes
  about 0.14 rendezvous a second. The terminal host's and the window's lines about a stranger's refused or unproven
  streams are capped only by that budget, 8 per rendezvous, not per hour. A stranger can also hold signaling slots
  before the first message, by opening streams that send nothing for 30 s each (app-cli-host-4, partly fixed: after
  HELLO at most 8 pairing attempts are held at once, but pings and repeated streams still let a stranger keep all 64
  slots busy at about 0.14 rendezvous a second, see above).
- **The terminal host (`tornect host`),** planned (group r2-host-cli-2, not started before the beta): it handles
  only Ctrl-C (SIGINT), so `kill`, a logout or closing the terminal tab ends it with no goodbye, no session-end
  record and its router mapping left open (app-cli-host-3); run as a background job (`&`) it is stopped whole at
  the first question any peer triggers (app-cli-host-2, platform-linux-ipc-2); it prints a line on its error
  output for every stream a stranger opens and drops, and one for every refused pairing attempt (app-cli-host-5); a
  print that fails can end it (app-cli-host-6); and it exits with status 0 when its onion listener dies, as after Ctrl-C (app-cli-host-8,
  tor-embedding-6). It never republishes a broken onion service, which no group plans yet (tor-embedding-6).
- Aggregated `sessions.log` lines lose detail, and their 16-bucket cap can hide other devices (note 2 of the review
  of the first fix round, not fixed); a host killed before it writes an aggregated line (written at the next event
  after its minute, or at shutdown) loses that line.

**Unattended access and the session log**
- **unattended-auth-2 (not fixed):** one granted device can use the host-wide budget of 10 password challenges a
  minute alone, and its pre-empting streams skip both host-wide caps; a per-device share changes the plan
  (§B.8.5.2) and needs the owner's decision. Availability only, by a device that already has the password; its
  grant can be revoked.
- While the host cannot write its session log (a full disk, or the file held open by another program on Windows),
  unattended logins are answered "busy" (not run on Windows). An unattended attempt refused before its password was
  checked, while the log could not be written, leaves no line in `sessions.log`, then or later; the daily log file
  has a warning for it. An attempt whose password was already checked has its line written as soon as the log can
  be written, before anything else. An offline command run between a host crash and its
  next start can leave two outcome lines for one attempt; if a capped unattended session ends while the log cannot
  be written, its reconnect cooldown is not kept afterwards; a grant disabled at start because the machine changed,
  while the log cannot be written, is recorded later without its log lines; when the start found a line it had to
  hold back, the readiness row "Session log intact" says "could not be checked" until the host restarts; a session
  request answered "busy" because an unlock settled its attempt has no outcome line in `sessions.log`.
- Lines the unattended store held back (its key unreadable) are lost if Rotate ID runs before it loads (a low).
- Someone who can write to `sessions.log` can copy a broken line together with the line that followed it to the
  file's end: an unattended attempt cut short by a crash then gets no "abandoned" line, and the log's check still
  reads the file as intact (note 3 of the review of finding B, partly fixed; reasoned by the reviewer, not run).
- **unattended-auth-8 (put off):** the check that a copied state folder runs on another machine does nothing on
  Windows and macOS.
- The wizard's tick "Enable anyway — …" describes the red rows as last read: its words can change under a tick
  already given when the rows are read again, and of a red row that does not refuse sessions it says only that,
  not what it costs later (a keystore that is not persistent makes the store fail closed after a restart) (lows of
  group integration-3's reviews).
- `tornect panic` answers that a device whose unattended session it ended "is suspended" before that is written
  (after the session's goodbye, which waits up to 1 s; a write that fails then is only logged as a warning): read
  `tornect unattended status` a few seconds later (a low of group integration-3's review).
- **Where this home's unattended key file exists but cannot be read** (its permissions changed by a restore, a disk
  error), the host writes none of its own `sessions.log` lines until it can be read again: your attended pairings and
  sessions, refused pairings, Remove-device, router and services lines (untagged, they would make the log read as
  tampered with). It says so once on its error output and in the daily log file, then how many (not when the program
  ends without closing its log; the turn-off and Remove-device lines are warned of one by one); the window does not
  show it. A window
  opened during `tornect install`'s question now tags its lines (a medium finding of the integration security review,
  fixed by group integration-1; not run on Windows); a log that already holds such an untagged line
  (from slice.2) still reads as modified at every start until Rotate ID (read, not run). Left open: `--clear-refusals` can log a clearing that did not
  happen if the key becomes unreadable between two lines, and a line whose key an offline reset and `unattended on`
  replace during its append reads as a bad tag.
- A `sessions.log` rotation that Windows refuses fails the append itself, and every line is lost while the refusal
  lasts (a low of the integration security review; reasoned, not run on Windows). An unattended "Ask before
  starting" question that is withdrawn, times out or cannot be put is logged as the person's `DENIED` (a low of the
  same review).
- On Linux, a Control session clears polkit's remembered approvals in the host's own login session and in the
  user's display session (platform-linux-ipc-1, fixed; from an SSH or text-console login not run). That revocation
  has no time limit: a system bus, logind or polkit that never answers leaves the approvals in place, and nobody is
  told (a low of the integration security review).
- While `sessions.log` cannot be appended (a full disk, a Windows sharing violation, a line still owed, or another
  local Tornect process stopped while it holds the log's lock, after a 3 s wait), changes that need a log line fail
  and leave unattended access as it was. The panic key and `tornect panic` still end every session first, but the
  grant's suspension and the double press's turning off fail. `tornect unattended off`, Turn off and `tornect
  unattended revoke` are refused and end no session, since they end sessions only once their line is written: use
  Stop, the panic key or `tornect panic` to end them (a low of the integration security review). A
  `sessions.log.lock` the owner cannot write stops every append until it is fixed. The lock has not
  been run on Windows.

**The log file and the keystore**
- The Tor listener's lines that a stranger can provoke are written at most once per 10 minutes per kind, with a
  count of those left out; all nine kinds firing all day take about a fifth of the warnings' part of the log file's
  daily reserve (once that part is used up, Tornect's own warnings are dropped until midnight UTC; its errors still
  have room). Within one kind, the error text of a left-out line is lost.
- Rotate ID deletes the log files also through a log folder that is a link, and `tornect rotate-id` says how many it
  could not delete; the window's Rotate ID writes that count only to standard output, which a window started from
  Explorer or the Start menu on Windows does not have, so there it is never seen. A folder link whose target cannot be
  reached when the purge starts (an unplugged disk) is passed over without a word.
- A day's log file that cannot be opened at midnight UTC is tried again at most once a minute; one that cannot be
  opened when Tornect starts is not tried again during that run.
- A Tornect process of the same home that stops while it holds the log file's lock costs the others one wait of at
  most 100 ms: on Linux they then write without the lock, and the day's cap can be passed by a line per race; on
  Windows their lines are dropped while it holds the lock, and so are lines that meet a slow but live holder (an I/O
  stall, an antivirus filter) for more than 100 ms, and, after one such wait, also a line that meets another
  process's ordinary short hold, until this writer takes the lock once more (not run on Windows). On Windows, a link swapped into the daily log file's place between Tornect's check and its
  open would be followed; only the account that owns the log folder can do that.
- Lines still waiting to be written when Rotate ID purges the log files are written after it; a leftover temporary
  secret file younger than a minute survives Rotate ID until the next start. A window that was already open when
  `tornect rotate-id --yes` ran, and starts hosting after it, serves the old ID until it is restarted; when another
  Tornect command (not a host) is changing unattended access, the command's refusal still says "a running Tornect
  is hosting from this home".
- **Two Tornect starts at the same moment on a new home:** on Windows they could fail with "another process has
  locked a portion of the file" (os error 33) until the keystore let its temporary file's lock go before the rename
  or link (group followups-b3); CI's native Windows test of that race passed since (*CI*), and the case itself has
  not been run on a Windows machine. Between that unlock and the rename only a 60 s age rule keeps another Tornect's
  cleanup off the file: a writer or sync stopped longer, a clock jump or a network drive's lagging clock can still
  lose it; a first start then tries once more (reasoned, not run).
- Windows: the store's and host's locks go only when their files close; a window reopened at once may lack its store.
- The log file's limits and locks, and the keystore's sweep, have run on Windows at most as CI's tests (*CI*). The
  window's start-up error can still name your Windows account's folder in the log line, through the path of a file
  error.

**The Wayland desktop grant**
- Tornect's Revoke deletes the token files and their `portal-restore-token.tmp` under the lock of the process that
  revokes (group linux-host-1); it does not remove the grant from the desktop's own store, which only the desktop's
  settings do. A window that is not the host (another Tornect process hosts for the same home) still offers Grant
  screen sharing and Revoke, and changes the token file outside the hosting process's lock (a low of the integration
  security review).
- A restored start that fails after the desktop took the grant but before it was asked to start keeps the dead
  token until the next start, and readiness reads OK until then. The first dialog after a grant is lost can outlive
  its session by about 5 s, and a Share clicked then keeps a grant. A viewer that reconnects while an ended
  session's restore is still under way can meet a dialog: wait a few seconds before reconnecting (an end does not
wait for that restore: a low of the integration security review). A token file
  edited by hand to hold something the portal does not take for a token makes every start fail until the file is
  removed. None of this has run at the GNOME desktop.
- **app-ui-consent-1 (put off):** on Wayland, clipboard reads on the window's thread have no time limit, so a
  program that stalls its clipboard freezes the banner's Stop, the indicator and every question while sessions go
  on.

By the identifiers of the security reviews and the audit that found them:

**Windows**
- **premortem-windows-3 and tor-embedding-4 (put off):** when Tornect uses bridges, Windows opens a console window
  titled `lyrebird.exe` for each lyrebird Arti starts; closing it kills the bridge, so leave it open (not yet seen
  on Windows: found by reading the code).
- **premortem-windows-2 (partly fixed):** nothing notices a picture that stops changing in a disconnected or
  minimised Remote Desktop session while the screen grab keeps succeeding, and a view-only session's viewer is told
  nothing when no one is connected to the host's Windows session. What capture and input do while the Remote
  Desktop window is disconnected or minimised has not been tested. A commonly described way to move such a session
  to the computer's own screen is `tscon <session id> /dest:console` (as administrator); Microsoft's page for tscon
  does not describe this use, and says "You can't connect to the console session." This project has not tried it.
- **premortem-windows-4 (partly fixed):** while a window that runs as administrator is in front, Ctrl+Alt+End may
  only end the session as Stop does, through the system hot key; a press only that shortcut sees suspends no
  unattended access. `tornect panic` suspends a device only while its unattended session has not ended yet, so run it
  instead of the key while such a window is in front; once the shortcut has ended the session, keep the device out
  with `tornect unattended suspend <device>` or `tornect unattended off` (or, where Tornect's window is the host, Suspend
  on the device's row or Turn off in its Settings › Security). Whether the hot key fires while such a window is in
  front, and for keys injected with `SendInput`, no source confirms (NEEDS-DEVICE(windows)). Until tried on Windows, a
  Control viewer may keep the hot key from firing (keys held, or Ctrl or Alt released over and over); Stop and
  `tornect panic` always end sessions. Use the dedicated End key, not the keypad's.
- A second host on one Windows desktop gets no hot key if its chord is one the first holds (a low; not run).
- After an end by the system hot key alone, text selected in a Windows terminal host's console holds up later panic
  presses, which may then count as a double press and turn unattended access off (a low; reasoned, not run).
- **platform-windows-elevation-2 (partly fixed):** a keyboard hook that Windows removes silently is not set again
  (only the hot key remains then).
- The keys the Windows hot key holds while Tornect hosts (*What is new since slice.2*), such as Ctrl+Shift+Home or
  Win+Ctrl+F4 for a one-modifier `panic_key`, may no longer reach programs that use them (Hyper-V's Virtual Machine Connection, a Remote
  Desktop client started on that computer); set another `panic_key` under `[security]` if you need them there.
- A start without a console whose command line Tornect rejects (a broken shortcut argument, for one) still ends
  without a box.
- **platform-windows-elevation-1, -4, -5, -6, -7 (put off):** findings in the separate administrator helper, which
  this build keeps switched off (F-13 below).
- **premortem-windows-8 (put off):** a fixed `direct_port` inside a Windows excluded port range fails (WSAEACCES)
  and is not retried; leave `direct_port` unset.
- **session-services-2 (put off):** on Windows the Downloads › Tornect folder is used without an owner check and
  created with the inherited permissions.
- **tor-embedding-5 (put off):** lyrebird's SHA-256 is checked once, on a path that Arti starts later, and starts
  again whenever lyrebird exits, without a new check; the owners of the file and its folder are not checked, and
  Windows has no permission check at all. Keep the unpacked folder where only you can write.
- **E2-4, the DLL search:** `tornect.exe` restricts the DLLs it loads while it runs to Windows' system folder.
  The DLLs it imports at start are marked in the executable to be taken from the system folder too, but whether
  Windows honours that mark has not been checked on a Windows machine. Until it is, **keep `tornect.exe` in the
  folder the zip unpacks to, never in a folder other accounts can write to**, and never copy it alone into
  Downloads or onto the Desktop.
- **E2-2:** Tornect gives its directories no access list of its own on Windows yet (M6), so it takes a
  `--home` or `TORNECT_HOME` directory only inside your user folder.
- **E2-5:** the "Tornect: sharing" window can be minimised (also by a viewer with control) and is not brought
  back.
- **E2-6:** closing the console window of a command-line `tornect.exe host` (started with `start /wait`),
  Ctrl-Break in it, logging off or shutting down ends Tornect at once: keys the viewer held may stay pressed, and
  `sessions.log` gets no end record. Use Stop, the window's close button, or Ctrl-C.
- **E2-8:** a `tornect.exe` that runs elevated while User Account Control is on refuses to accept connections,
  except on the built-in Administrator account without Admin Approval Mode: started as administrator, as SYSTEM or
  by a service or a scheduled task as an administrator. None of these refusals has been seen with a real Windows
  token: each case was checked with simulated tokens only (CIFIX-M2), and the only real token read so far, on
  CI's runner, was the built-in Administrator's, which is served; NEEDS-DEVICE(windows). Start it normally. The
  refusal's message, "Start Tornect normally; administrator access is given per session", is wrong in its second
  half for this build, whose administrator helper is off (F-13). Where User Account Control is off, and on the
  built-in Administrator account without Admin Approval Mode, every program runs as administrator, so a session
  with control is administrator access: Tornect offers it only as "Allow as administrator", after its own
  confirmation (a copy run from outside Program Files offers View only there).
- **F-13:** administrator access for a session comes from a separate helper that Windows starts with its own
  prompt, and this build keeps the helper switched off. On an administrator account set to elevate without
  prompting, a session with control could make itself administrator unasked, so this build shares View only
  there.
- **F1-1, F1-2, F1-5, F1-6:** the start-at-sign-in task `\Tornect` is one per PC, never elevated, read back after
  registering; Task Scheduler, the secure credential prompt and UAC are untested on a Windows machine. If `service
  status` or `uninstall` seems wrong, check in an administrator console with `schtasks /Query /TN Tornect` and
  remove the task with `schtasks /Delete /TN Tornect /F`.
- **P-1:** Control Flow Guard is effectively off in `tornect.exe`, and it is not marked CET-compatible.

**Both**
- Every other low of the integration security review of 2026-12-08 is recorded one by one in `docs/VERIFICATION.md`
  (*The integration security review of 2026-12-08*), among them the release build's inputs, the direct path's onion
  pre-open thrown away at every fallback, the STUN names looked up while Tor is down, a declared name in Tornect's
  own short form, a requester's name the terminal host pins without the label rules, a device's end that stops an
  attended direct session's media but not the session, and the terminal client's quoting of a host name slice.2
  pinned (group integration-1 fixed two: the log key read before its lock, warnings written under it); the
  release build's inputs are also in `docs/RELEASING.md` step 2.
- **net-direct-2 (put off):** across the internet, a peer can aim the direct path's probes at any private
  (RFC 1918 or unique-local) address on any port from 1024 up, Docker, libvirt and VPN-reachable networks included.
- **net-direct-3 (not fixed):** the UPnP release has 1 s to find Tornect's entry in the router's table, so on a busy
  or slow router the port often stays open until its 10-minute lease ends.
- When the viewer's direct link cannot start in VPN mode, the `ROUTE` line has no VPN hint (`tornect doctor` names
  it); a viewer's `sessions.log` holds only its router-port lines.
- **signal-protocol-5 (put off):** a public harness module of the signaling library can build a session accept
  directly; the program never reaches it.
- **supply-chain-release-3 (put off):** the fuzz target for the unattended branch of the protocol is missing.
- **N-2:** the location checks of `service install` read owners, permission bits and folder names, not access
  lists or junctions. Run it from a folder only you can change.
- **G2-3:** when a viewer with control says nothing for 3 s (a Tor stall counts), or keeps sending for 6 s while
  this computer cannot get a picture through to it, this computer lets go of the keys and buttons it holds; a drag
  then ends where the pointer last was.
- On GNOME the "Tornect: sharing" window cannot stay above other windows (Wayland does not let it); GNOME shows
  its own screen-sharing icon. A screen locker that does not tell logind (xscreensaver, swaylock) does not pause
  files and the clipboard.
- **LOW-1 (invitations):** another program's machine-wide registration of `tornect:` links on Windows
  (`HKLM\Software\Classes\tornect`) is not looked at, and the per-user one `tornect install` writes takes priority
  for this user (the owner's decision, open).
- **SR1-2, SR2-3 (the review of the window's keyboard):** after a `tornect://` link fills the Connect field, an
  Enter typed into the field once its row has been on screen for a second dials the filled ID (decision M1-73), so
  keys typed for another program into a window a link brought up can dial it, which sends this computer's device
  key and name to the computer the link names (with a computer not paired yet,
  comparing the code still needs a click here); an Enter typed right after Escape or Tab took the keyboard away
  from a field still counts as typed into it (the code field of a pairing request whose name looks like a saved
  device's, and the chat field), which cannot be used from another computer. Whether to narrow the first is the
  owner's ruling, open.

**The window**
- **The escape chord** (Ctrl+Alt+Shift+M; app-ui-consent-4, fixed: the physical M key with a layout of another
  script) has not been tried on a real keyboard with such a layout or with AZERTY. On Windows, AltGr is Ctrl+Alt to Tornect, so
  AltGr+Shift+M, now also with a Russian or Greek layout, is taken as the chord and does not reach the other
  computer.
- **Names a computer declares** (app-ui-consent-5, fixed on the viewer's side): the command line's unattended notes
  still quote a name a host was pinned under as stored; on the host, the pairing sheet's "looks like your saved
  device" line quotes a paired device's name as stored, so a device paired through `tornect host` under a name the
  label rules refuse can have it quoted there; the rules' list of quotation marks lacks some look-alikes (‟, ″ and
  others; whether to add them is open); a refused name is replaced by the ID's short form with no word on why, the
  code question then says the host "calls itself" that short form, and Settings does not say when this computer's
  own name is one the rules refuse, which viewers then see as its short form.
- **File names** (session-services-3, fixed): the list of the other computer's files can show a name differently
  from the name a download is stored under, in the characters Windows does not allow and in how a long name is cut;
  not tried on Windows.
- **The sharing banner's first line** still cuts its mode at the window's default width with the UNATTENDED
  headline, control and two screens ("… sees and controls this computer's screen…"), and the viewer's name in an
  unattended view-only session with two screens; "as administrator" is drawn whole at the start of its second line
  since this pre-release, and the always-on "Tornect: sharing" window shows the mode whole.
- **app-ui-consent-3 (put off):** the picture window passes pointer moves, wheel turns and the click that focuses
  it to the other computer while it does not have the focus.

**The build process** (nothing here changes the shipped bytes today)
- **E3-2 (partly closed):** `dist` now refuses `RUSTFLAGS` and `CARGO_ENCODED_RUSTFLAGS` (even empty), a non-empty
  `CARGO_BUILD_RUSTFLAGS` or `CARGO_TARGET_<triple>_RUSTFLAGS`, a non-empty `RUSTC` or `RUSTC_WRAPPER`, and, in every
  cargo configuration file cargo merges (parent directories' and `CARGO_HOME`'s), a profile, an `include` table or
  rustflags (supply-chain-release-2); it checks again before each platform's build. Still neither refused nor
  recorded: a configuration file's `[env]` (`CC`, `CFLAGS`, `CXXFLAGS` for the C code built with `cc`),
  `[target.<triple>]` `linker`/`ar` and build-script overrides, `[source]` replacement (`[patch]` is mostly stopped
  by `--locked`), the variables `CC`, `CFLAGS`, `CXXFLAGS` and `CARGO_TARGET_<triple>_LINKER`, and the host
  compiler's defaults. A `\u`-escaped key, or unstable configuration enabled through cargo's internal channel
  override, is not read either; both need a deliberate act on the build machine.
- **The compiler pin:** only the gate and `dist` check the compiler: a plain `cargo build` with Rust 1.95 or 1.96.0
  still proceeds without a word (`rust-version` stays 1.95; decision M1-118).
- **E3-4:** since 2026-10-26, when the Tor Browser signing subkey expired, the lyrebird check accepts an
  expired-key signature only when it is dated before the expiry. That date is the signer's own claim; the
  SHA-256 pins still decide what ships.
- **E3-5:** `BUILD-INFO.txt`'s Windows lines rest on a deny-list of three name prefixes and a clang version line;
  the nine llvm-mingw hashes are recorded, not compared with known values, and the list of files comes from the
  link line of a small program, not from `tornect.exe`'s own link.
- **P3-I1, P3-I2, P3-I3:** the `deny.toml` checks read line prefixes; `--allow-old-advisory-db` leaves no mark in
  the zip; three xtask tests use predictable folder names in the shared temporary directory (since this work, also
  `every_cargo_config_file_cargo_merges_is_read`, whose folder is named from the process id and the clock; it stops
  if one of that name is there).
- **supply-chain-release-6 (partly fixed):** there is no freshness check of the bundled lyrebird before a release.
- **supply-chain-release-7 (partly fixed):** a daily workflow checks `main`'s `Cargo.lock`, not the published tag's,
  against the RustSec database (`docs/RELEASING.md` step 8); it has run once on GitHub, dispatched by hand, and not
  yet on its schedule.
- **GHSA-qpgj-64qg-5m4r** in lyrebird 0.10.0's DTLS library (pion/dtls before 3.1.13; the Snowflake client takes
  the DTLS server role): a peer of a Snowflake connection can make lyrebird spend CPU (availability only). It is
  fixed in lyrebird 0.10.1, which no Tor Browser stable ships yet, and the pin follows Tor Browser's signed builds.

## Not in this version

- Sound: the other computer's audio is not sent.
- Session recording: not available (Save a screenshot saves single pictures).
- Remote printing: not available.
- Wake-on-LAN: a sleeping or switched-off computer cannot be woken from Tornect.
- Remote restart and automatic reconnect: not available; after a dropped session press Try again.
- TCP tunnelling, VPN and remote shell: not available.
- Phones and tablets: no Android or iOS app yet (Android is on the roadmap).
- macOS: not supported in this version.
- Privacy mode (black screen) and blocking the remote person's keyboard and mouse: not available.
- Whiteboard (drawing on the other screen): not available.
- Switch sides: not available; the other person connects to you instead.
- Short IDs and aliases: the Tornect ID is 56 characters; share it with Copy invitation, a `tornect://` link or
  the QR code.
- Connection speed: finding the other computer over Tor takes 5–30 seconds (up to a minute), and a computer that
  just started Tornect is usually reachable after one to a few minutes; through a bridge it can take far longer
  (*Known limitations*).
- Before sign-in: Tornect cannot show the Windows sign-in or lock screen, UAC prompts or Ctrl+Alt+Del, and after
  a restart a computer is unreachable until someone signs in.
- Keeping the computer awake: Tornect does not stop a computer from sleeping or locking yet.
- Several screens on a Wayland (GNOME) computer: only the screen chosen in the desktop's sharing dialog is shown;
  switching needs a Windows or X11 host.
- Clipboard: plain text only, in control sessions; a GNOME/Wayland computer shares none unless `[services]
  wayland_clipboard` is turned on.
- File transfer: files one by one, never a folder (up to two each way at once, the rest queued), into Downloads ›
  Tornect, started from the viewing computer in control sessions; drag and drop not on Wayland.
- Address book: no online status, no groups or tags, kept on this computer only (use Check if reachable to see
  whether a computer answers).
- One session at a time: you view one computer at a time, and a computer being viewed refuses other requests
  until that session ends.
- Tray icon: none; closing the window stops Tornect (minimise it to stay reachable).
- Updates: Tornect does not update itself; download new versions from the releases page.
- Video: software H.264 only (no GPU encoding); over Tor about 16 pictures a second at most.
- Linux: needs glibc 2.43 or newer (Ubuntu 26.04); Ubuntu 24.04, Debian 13 and older are not supported by this
  build.
- Signing: the programs are not code-signed; Windows SmartScreen may warn before the first start, and Smart App
  Control, where it is On, blocks them.
- Local network discovery: not available; every computer is reached by its Tornect ID.
- Lock on session end: the computer is not locked automatically when a session ends.
- Installing: no installer yet; unzip, then run `tornect install` in a terminal to add the menu entry and
  `tornect://` links.

## Security reviews

**No external audit has been done.** Every review below was made within the project: reviewers reading the code
and its tests against the plan's threat model (`docs/PLAN.md` §B.6, §B.8), not an outside firm. Their full results
are in `docs/audit/2026-12-05/results/`, and what each checked is in `docs/VERIFICATION.md`.

To report a security problem, use the repository's **Security** tab, **Report a vulnerability**, which only you and
the maintainers see (`SECURITY.md`); please put no details in a public issue.

**Up to slice.2:** the reviews `v0.1.0-slice.2`'s notes list, which stand as they were.

**The reviews of this work** (the security reviewers read the code and built nothing; the second checks of the fix
groups ran the tests):

- **The Arti update** (2026-12-05, `a141b29d..dcf85998`): changes requested, one medium finding (the first upgrade
  check skipped Tornect's own state files and never connected across versions), answered by the upgrade and
  mixed-version check except for unattended access, the services stream, `hosts.toml` and `address-book.toml`;
  its lows fixed or recorded (`85941659`, `edfd25f2`, `2b1c7d9f`).
- **The lyrebird update** (2026-12-05, `628bf0d6`, `c8517999`, `bef6f12e`): pass, no blocking finding; its lows
  include GHSA-qpgj-64qg-5m4r (*Known limitations*).
- **The first round of audit fixes** (2026-12-06, `a141b29d..021e52e9`, the merge `f338c112`, `edfd25f2` and
  `85941659`): changes requested, three medium findings (A, B, C), fixed by the three follow-up groups below; notes
  2 and 10 not taken.
- **The dependency work no reviewer had read** (2026-12-07; `dependency-review.json`): the compiler pin
  (`d60ba747`): changes requested, one finding (the release build and the gate accepted any stable compiler; rated
  medium by its first reader, low by its second), fixed by group release-tooling-2; the portal update (`7493329c`,
  `3d7c721d`, `6bf4659f`): approve; the refresh's code (`99ef27ad..48811fac`): approve; the lock file: approve.
  Most of their requested checks have not run (*Not verified*).
- **Group followups-a** (`687a90cd..556a94ea`, merged by `4a244bc7`): the review asked for changes (one medium: the
  new notice could be skipped by a request that leaves at once); the second check found nothing blocking; the
  second reading of the follow-ups closed the medium, nothing blocks, one new low (open).
- **Group followups-b1** (`687a90cd..6040576c`, merged by `98868900`): no blocking finding; the second check found
  nothing blocking.
- **Group followups-b2** (`6040576c..dae4d00b`, merged by `98868900`): no blocking finding, on two conditions: the
  document changes (made) and the native Windows CI job passing on this code, which is met on `7a81c31a`, with group
  followups-b3's fix, in CI run 48044083470 of a trial branch; for this release's commit, *CI*.
- **Group release-tooling** (`687a90cd..52c6644c`, merged by `20630ae9`): the review approved; the second check
  blocked (a cargo configuration behind a byte-order mark was not read), closed by the follow-ups at the second
  reading.
- **Group release-tooling-2** (`52c6644c..2fb42658`, merged by `11260ae1`): no blocking finding; the second check
  blocked (the gate's call of the compiler check had no test), closed by the follow-ups; the second reading passed.
- **Group r2-windows** (`a7230105..12334554`, merged by `0dcade00`): the review blocked on two items, the second
  check on one; the code's blocking findings are closed at the second reading; its one remaining blocking finding,
  that the plan and the decisions did not record the panic key's end-only hot key and `PONG` bit 0x20, is answered
  by documentation commits (`feb2b9b7`, `ae6a03f8`: decisions M1-119 and M1-120 and the plan's amendments). The
  integration security review's theme of the Windows host read those texts as they stand at `9a2aa8cb` and found
  them in the tree; its medium finding is about the hot key they describe (below).
- **Group portal-token** (`52c6644c..25da0e76`, merged by `f695fc93`): the review blocked on one medium finding (a
  restored start that timed out kept a token the portal no longer held), closed by the follow-ups; the second
  reading passed.
- **Group r2-host-cli-3** (`19ad66f2..a07f5efe`, merged by `11260ae1`): no blocking finding; the second check found
  nothing blocking.
- **Group followups-b3** (`20630ae9..df314d3f`, merged by `7a81c31a`): the review (static, at `df314d3f`) found no
  blocking finding: each item closes its case on Linux and nothing is reachable by a remote peer; its lows are under
  *Known limitations*; the second check found nothing blocking, saw every fix's test fail without it, and noted that
  nothing of the group had run on Windows (CI's native Windows job passed later, in run 48044083470 of a trial
  branch).
- **Group tor** (`dae4d00b..ca9f6302`, its follow-ups `ca9f6302..7e75ced5`, merged by `73857aed`): the review
  passed with no blocking finding (lows: the decision on the accepted differences from a stock Arti service was not
  amended, the slot bound left out the rendezvous handshake, the reset's advice had no caveat for a censored user;
  and one rated low-medium, not blocking: premortem-e2e-2 only partly closed; the documents and the follow-ups
  answer the lows, the partial closing stays); the second check blocked on one item, `doctor`'s use of the
  remembered bridge, which had no test, closed by the follow-ups; the second reading of the follow-ups passed, with
  two lows: the stated bound assumes prompt answers, and a pre-existing one on the idle clock (a signaling stream
  opened and closed between two looks at it does not restart it, which only shortens a circuit's life).
- **The serde_json update** (`62f1e1ba`, `c6f18435`, merged by `5f39ce7b`): the supply-chain review found nothing
  blocking (the lock's one changed entry, its checksum, the crate against its tag, the source diff, the feature
  tree); the second reader could not refute it (a side-by-side run of both versions over 68,679 inputs). Neither
  ran the gate, CI or the fuzz build.
- **Group r2-host-cli-1** (`556a94ea..201ebdec`, merged by `130f77a9`): the review blocked on three findings, a high
  one (the new `tornect devices --clear-refusals` appended an untagged line to the keyed `sessions.log` chain, which
  would have made the log's tamper check report a break at every later start) and two of medium severity (an
  attended request signed by the device key alone ended that device's live unattended session; the new 8 s punch
  window did not reach an install whose `config.toml` the earlier version had written, which the second check found
  too and blocked on); all fixed, and the second reading passed, with lows (*Known limitations*).
- **Group r2-ui** (`00c849a3..d1fa4c59`, merged by `9a2aa8cb`): the review approved, nothing blocking. Of its lows,
  the follow-ups fixed the host's name where the picture window says where the keyboard goes and in its toolbar (now
  quoted and cut), a lossy file row's extension and `sanitize_name`'s out-of-date example, and in part two others:
  of the four places where a name a host was pinned under by slice.2 and that the label rules refuse still showed
  unfiltered, the connect field's look-alike warning and the window's unattended and admin lines now show the ID's
  short form (the Forget note too), while the command line's unattended notes still quote it as stored and a code
  comment is left; and the new blank rule of file names has a property test, while one test assertion that cannot
  fail stays. Still open: the code question's "calls itself" for a short form the host never declared, and no word
  in Settings when this computer's own name is refused; the banner's first line with the UNATTENDED headline,
  control and two screens; AltGr on Windows (accepted) (*Known limitations*). The second check blocked on three (the look-alike warning still quoted a pinned host label that the label rules refuse;
  three changes without a test; the `was_reachable` wiring without a test), all fixed; the second reading passed,
  with lows (*Known limitations*). Two of its follow-up commits, `0e4e26b4` and `a01c5f97`, are typed as tests but
  change behaviour too: the Forget note's form of a refused name, the label the window's unattended connect writes
  to `sessions.log` (the pinned one, as stored), and the reachability watcher's argument.
- **Group linux-host-1** (`c7c59d70..cc73a2a8`, merged by `7bd8af2f`): the review (static, `5739217c`) blocked on
  one medium finding: GNOME's lock screen also comes up when the screen blanks for idleness with automatic lock off,
  so the advice first proposed for these notes (turn the automatic lock off) would not have worked, and the research
  note was wrong; the follow-ups reworded reason 9 ("locked or asleep"), and its second reading made the texts of
  these notes, the research note and the ledger the condition of closing it (applied: *Known limitations*). The
  second check blocked on three: a forged screen-sharing "closed" signal from any program on the session bus ended
  the session (a regression of the group's own commit), and the panic key's bound and the host's Revoke had no test
  that failed without them; all fixed. The second reading (static, `cc73a2a8`) found nothing new blocking, with lows
  (*Known limitations*). Its merge had one conflict resolved by hand, which the integration review's third part read
  and found correct (below).
- **Group integration-1** (`9a2aa8cb..7459a32c`, merged by `751f1e1f` without a conflict): the review (static,
  `d1da43fa`) found its three fixes closing their findings and blocked on one medium finding of the same kind, which
  the author had named: a host whose store failed closed on an unreadable key still wrote untagged lines beside it.
  The second check (each fix's test failed without it) blocked on the same case, shown by a test. The follow-ups
  (`3ddea14b`, `7459a32c`) fixed it; the second reading (static, `7459a32c`) found nothing at medium or above, with
  lows (*Known limitations*). The integration review's last part read the merged tree (below).
- **Group followups-b4** (`7a81c31a..ff187349`, merged by `a8cf6428`): the review (static, `10aaad27`) found nothing
  blocking; the second check blocked on a sweep that removed a writer's fresh file through an old handle; the
  follow-ups fixed it and three of the review's lows; the second reading (static) found it closed, with lows.
- **Group integration-2** (`9a2aa8cb..b4c95ec3`, merged by `a9d37af9`): the review (static, `df703ac7`) found the code
  sound and blocked only on the documents, which described the old hot key; the second check found nothing blocking;
  the second reading (static) accepted the new texts, which decision M1-144, the ledger and the second file carry.
- **Group integration-3** (`a9d37af9..931dab96`, merged by `cb17c392` without a conflict): the review (static,
  `c11cccbc`) found no code defect and asked for changes for one omission in the documents (this page's copy of the
  false remedy, corrected); the second check took each of the first three fixes away and saw its tests fail; three
  follow-up commits, the two fixes each with a test that failed without it; the second reading closed it with nothing
  blocking, on condition that the documents take its three texts (they do).
- **The integration security review** (2026-12-08, `integration-review.json`): the one review that read the fix
  groups together, theme by theme, for defects where separately reviewed groups meet, one security reviewer per
  theme and a second reader for each finding of medium severity or higher. Its first part read four themes on a
  snapshot of `main` at `41caaaf8` (files and locks; the host from `HELLO` to `SESSION_ACCEPT`; the Linux host, the
  direct path and Tor; the release path and the commits no review had read), its second part two themes at
  `9a2aa8cb` (the Windows host; the window's consent sheets and labels), its third part two at `ff91ed42`, statically: group linux-host-1's merged code, with the hand-resolved merge `7bd8af2f` and `4c74489c` read line for line
  and found correct; and the plan's diff since slice.2 and decisions M1-97 to M1-140 against the code, without running
  the plan's §B.8.16 checklist as such, reading parts of these notes and of the zipped README, and taking some plan
  claims from the groups' own reviews. No critical and no high finding. Three of medium severity, each confirmed by
  its second reader: a host without its unattended store wrote untagged `sessions.log` lines (fixed by group
  integration-1); a viewer with control can keep the Windows hot key from firing (fixed in code by group integration-2,
  not tried on Windows); the zipped README said that `tornect panic` pressed twice turns unattended access off
  (corrected in the documents). 40 of low severity. Its last part read four themes at `a9d37af9`, statically: the three merges (clean), files and locks, the
  Windows host, the plan's §B.8.16 checklist (run clause by clause and finished) and the release documents' remaining
  lines. Nothing of medium severity in what the code does; three in the program's own words, each confirmed by its
  second reader (the help of `tornect panic`, the unattended wizard's tick, the hot key's note), answered by group
  integration-3, merged by `cb17c392`; 14 lows. Of the six of medium severity none is open: two closed in the code
  (the hot key's not tried on Windows), one corrected in the documents, three in the program's words (read by that
  group's own reviews only; the hot key's note never seen on Windows). Of the 54 lows in all, those
  a tester can meet are under *Known limitations*, and every one is in `docs/VERIFICATION.md`. @@INTEGRATION_REVIEW@@

No review in this list found a critical issue, and one found a high one, in a change of group r2-host-cli-1 that its
follow-ups fixed before the merge (above); their lows and informational findings that stay open are in
*Known limitations* and in `docs/VERIFICATION.md`.

**Not reviewed:** the integration security review read every commit of `v0.1.0-slice.2..a9d37af9` that changes more
than documents and that no group's review had covered: nine up to `41caaaf8` (`docs/VERIFICATION.md` names them), all
found sound, and in its last part `bf7d9f44`, `7b451860`, `6154ce8d` (xtask's tests of the release documents) and
`0bc9b117` (`tests/live/upgrade-check.py`), none in the zips: sound, but for one low. It read the hand-resolved merge
`7bd8af2f` and `4c74489c`, the merges `751f1e1f`, `a8cf6428` and `a9d37af9`, the plan's and the decisions' commits
since slice.2 up to `6dbfb840`, and decision M1-141 (`5a4c3a5b`, `9934d574`); every other code commit of that range
was read by its own group's reviews. No review has read: the xtask test `f8409463`; `fb45c112`, a correction of the
upgrade check's script (`tests/live/upgrade-check.py`, not in the zips) made after the review's last part; group
integration-3's commits `20f561eb`, `b33f470b`, `c11cccbc`, `96df5a90`, `ec6f4204` and `931dab96`, read only by that
group's own reviews, and its automatic merge `cb17c392`; and the documentation commits that change the plan or the decisions, `685e8211`, `4da8bb1e`, `84d854af`
and `21b940e6` (group integration-1, and corrections) and `5943d9f4`, `21fc2752`, `9dce2f7f` and `76a03cc5`
(groups integration-2 and followups-b4, and corrections); and @@NOT_REVIEWED_LATER@@ The commits since `v0.1.0-slice.2` that change only documentation and
records need no security review: the commits listed by hash, with what counts as such, in the appendix of
`packaging/release/NOTES-v0.1.0-slice.3-changes.md` (linked in *What is new since slice.2*); and the merge commits, which brought their branches in
without a change of their own (the hand-resolved `7bd8af2f` is named above). The code commits that slice.2's notes
named as read by no review (`c7455ca9`, `c2b10532`, `2c1e1e27`, `33266a87`, `182f7034`, `5895ad9b`, `3ca8b378`,
`4737bcdf`) have had no review of their own since; the audit of 2026-12-05 read the program as it stood at
`a141b29d`, by area, which is not a review of those commits. This release is the commit `@@COMMIT@@`.
