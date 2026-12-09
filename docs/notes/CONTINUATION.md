# Tornect — continuation report (2026-12-09: the beta `v0.1.0-slice.3` is published; the two-machine test is next)

Paste the block under **HAND-OFF** into a new session, in this clone on the second build VM (or in
a fresh clone on another machine: then read "If the work moves to another machine" first).

---

## HAND-OFF

Continue building Tornect from this repository (https://github.com/Mxrider007/Tornect, public; branch
`main`). The pre-release **`v0.1.0-slice.3`, the beta, was published on 2026-12-09 at 00:22 UTC** from the commit
`c3370f83` (the tag names it), with the Linux and Windows zips and `SHA256SUMS`. What comes next is
what the beta was made for: **the owner's test between this Linux machine and a Windows machine at
another place, which the owner asked to be guided through** (NEXT 1). Check `git status -sb`, `git
log --oneline -5` and `gh release view v0.1.0-slice.3` first.

The owner's goal for this run (2026-12-05, in the owner's words): "please compile and do a beta release on
github so I can start testing with you we will use this linux vm and another remote machine on a different
location running windows, you will guide me through the testing, make sure to push the release with compiled
binaries so I can use it for downloading the binaries for testing [...] if there is things to fix or
improvments to make lets do it too, update the dependecies fix cves, do a full audit, improvements and fixes
as needed", then "keep the latest and best code on main and up to date too please".

### Rules that lived outside the repository

They bind every session.

- **Commits:** conventional (`fix(net): …`, `docs: …`), small, each one compiling, `git add` by path. **No
  trailer of any kind** (no `Co-Authored-By`, no `Signed-off-by`, no "Generated with") and no tool, vendor or
  model name in a commit message or a pull-request text, whatever a tool's own defaults suggest.
- **The author of every commit is `Mxrider007 <34582896+Mxrider007@users.noreply.github.com>`.** It is set in
  this clone's own configuration; a new clone must set `user.name` and `user.email` before its first commit
  and check `git log -1 --format='%an <%ae>'` after it. The owner's personal e-mail must never reach a commit.
  A local branch `dev` (the first build VM's, with the history from before that rule) must never go to
  GitHub.
- **Privacy:** never write this machine's host name, the owner's name or the owner's e-mail into a file, a
  commit, a test or a request (the documents say "the build VM"; test data uses `build-vm`). Requests to
  outside services carry a generic client name (`curl -A 'dependency-version-check/1.0'`).
- **How the owner works:** long autonomous sessions, decisions taken from `docs/PLAN.md` rather than asked;
  ask only for what only the owner can decide or do, and tell the owner early about calls made for them
  (*Pending owner actions*). Report like hostile QA: what was verified, what is NEEDS-DEVICE, never a failure
  as a pass.
- **How the work is run:** the session orchestrates. Substantive work goes through multi-agent workflows:
  one writer per tree at a time, then independent reviewers whose task is to refute it, then corrections and
  a second reading; the roster is `.claude/agents/`, the scripts that ran are
  `docs/audit/2026-12-05/next/second-machine/*.workflow.js`. The owner's instruction: the strongest model
  orchestrates and hands tasks to Opus and Sonnet agents, choosing their effort, always on the latest models.
- **How a session ends (the owner's routine):** let running agents finish, start no new phase, commit and
  push what is verified, bring the ledger, the decisions, the plan and the notes up to date, and rewrite this
  file with a paste-ready HAND-OFF.

### The machine

`CLAUDE.md`'s section "Dev machine facts" describes the second build VM and is current: 16 cores, 15 GiB,
`sudo` asks for a password, GNOME on Wayland, a virtual GPU, a `/tmp` with a quota, an out-of-memory killer
that takes a whole scope, and a machine that can stop without warning (it restarted twice during the run
of 2026-12-06 to 2026-12-09; nothing committed was lost).

- **The helper scripts** this run used live outside git, in `target/tools/`; copies are in
  `docs/audit/2026-12-05/next/second-machine/tools/` (they name the checkout's path in their first lines:
  adapt it). `locked` and `cg` run a heavy cargo command under a three-slot build lock, each in its own
  systemd scope, with the VM's environment (`TORNECT_LOCK_EXCLUSIVE=1` takes every slot); `winlint` is the
  Windows cross-lint as CI runs it; `gate` fetches the advisory database and runs the exclusive `cargo xtask
  verify`; `dist-run` runs the exclusive `cargo xtask dist` into an empty `target/dist`; `mainlint` runs
  clippy, the Windows lint, the documentation step and xtask's tests; `ci-watch <run>` waits for a CI run and
  prints each job's result and test counts; `prepush-check <git dir> <range>` checks authors, messages and
  privacy before a push; `fill-notes` fills a notes template's markers and refuses a page over GitHub's
  limit; `extract-results`, `doc-changes` and `add-results` move a workflow's results into the records.
- **The orchestration log** of the run is `target/tmp/ORCHESTRATION.md` on the build VM (not in git): read
  its tail first after an interruption there.
- **Worktrees:** the lanes `target/wt/lane-a` to `-f` (branches `fix/slice3-a` to `-f`, all merged into
  `main`) are still there for the next groups; fast-forward a lane to `main` before a group starts in it
  (`git -C target/wt/<lane> merge --ff-only main`). Their build folders were deleted to free disk, except
  lane a's, so a lane's first build is a cold one.

**If the work moves to another machine:** the version of this file of 2026-12-06 (in git history:
`git log --follow docs/notes/CONTINUATION.md`) has the full list "Set this machine up first" (the hooks,
the identity, rustup with the pinned 1.96.1, cargo-deny 0.20.2, llvm-mingw 20260908, Wine and Xvfb, and
the glibc floor that `cargo xtask dist` checks: the zips are built on Ubuntu 26.04, glibc 2.43). Replace
`CLAUDE.md`'s "Dev machine facts" in the first commit there.

### Read in this order before changing anything

1. `CLAUDE.md`
2. this file
3. `packaging/release/README-release.md`, section "Testing between two computers": the 13 steps the owner
   follows; and the release page (`gh release view v0.1.0-slice.3`), sections *Not verified* and *Known
   limitations*
4. `docs/VERIFICATION.md`: the sections of 2026-12-08 and the release run's rows at its end
5. `docs/notes/decisions.md`: M1-116 to M1-146 (this run's decisions; the next free number is M1-147)
6. `docs/audit/2026-12-05/README.md` (every audit finding and where it stands) and
   `docs/audit/2026-12-05/next/second-machine/` (the briefs of the two groups held back, and
   `after-beta-additions.md`)
7. `docs/RELEASING.md`

### STATE (2026-12-09)

- **Published:** `v0.1.0-slice.3`, the beta, on 2026-12-09 at 00:22 UTC, as a pre-release:
  https://github.com/Mxrider007/Tornect/releases/tag/v0.1.0-slice.3 (the tag is on `c3370f83`), with
  `tornect-0.1.0-linux-x86_64.zip` (31,807,509 bytes), `tornect-0.1.0-windows-x86_64.zip` (27,921,547 bytes)
  and `SHA256SUMS`. The three assets were downloaded again and checked, and GitHub's release smoke test (run
  48195366378) passed on Ubuntu 26.04 and on Windows Server 2025 (`--version`, `id`, `doctor`).
  `v0.1.0-slice.2` (2026-12-01) stays published beside it.
- **`main`** is the release commit plus documentation and records only: the release run's rows in the ledger
  (its last section), the notes template brought to the published text, the briefs and scripts of the last
  work, and this file. One sentence of the published page was corrected after publication (the ledger's
  last row says which).
- **What the beta holds beyond slice.2:** the dependency updates (Arti 0.49.0, lyrebird 0.10.0, Rust 1.96.1, the
  portal stack, serde_json 1.0.157 for three advisories of 2026-12-08), the first round of audit fixes and the
  follow-ups its security review asked for, and the fix groups that had never run: followups-a, -b1, -b2, -b3
  and -b4, release-tooling and release-tooling-2, r2-windows, portal-token, tor, r2-host-cli-1 and -3, r2-ui,
  linux-host-1, and integration-1, -2 and -3, which answer the integration review.
  `packaging/release/NOTES-v0.1.0-slice.3-changes.md` is the full list, each change with how it was checked.
- **The gate** was green on the release commit on the build VM (`verify: all gates green`; 3275 passed, 0
  failed, 26 ignored), and CI's run of that commit was green: the Linux gate, the Windows cross-lint and the
  native Windows tests (3031 passed, 0 failed); the macOS job failed 45 tests, as it may.
- **Security reviews:** every fix group had a security review and a second check that took each fix away, before
  its merge. One review then read the merged whole in four parts (`results/integration-review.json`): nothing
  critical or high, six findings of medium severity, none open. What no review has read is named in the release
  page's paragraph "Not reviewed".
- **The release run's live checks** (2026-12-08 and 09, the build VM, the release's own binaries; the reports
  and their verifier's verdict are `results/release-checks.json`):
  - passed: the smoke tests (Linux natively, Windows under Wine, which is not Windows); the live STUN check
    (four servers, each `srflx`); a session over Tor between two homes (`ROUTE tor no-path`), on the third
    connect; the Tor-only, policy and no-video routes; no STUN name looked up before Tor is ready, on plain Tor;
  - the upgrade and mixed-version check against the published slice.2 **failed twice** while the other checks
    ran (a host's address did not reach every directory relay, and no host printed `REACHABLE`: slice.2's
    binary and the new one alike), **then passed** when run alone: 18 PASS, 3 SKIPPED, 0 FAIL;
  - **failed or not made:** an onion service through an obfs4 bridge (not reachable in 25 and 14.5 minutes; no
    connect through it was tried); the window's first-run check of the review of step B11 (under Xvfb the
    window needs libxkbcommon-x11, which this VM lacks); **a direct connection, which two homes on this VM
    never get**;
  - the release's window was started once on this VM's own Wayland session for 15 s and stayed up (nobody
    looked at it).
- **Three things the release run found** are in the page's *Known limitations* and in
  `next/second-machine/after-beta-additions.md` (items 19 to 21 and 10): a host can stay at "publishing" for
  many minutes while its address has not reached every directory relay; an onion service through obfs4 was
  again not reachable; on an X11 session the window needs libxkbcommon-x11.

### NEXT, in order

1. **The two-machine test with the owner**, who asked to be guided through it. The guide the owner follows
   is the zipped `README-release.md`, "Testing between two computers", 13 steps; nothing in that list has
   been run between two computers. How to guide:
   - Ask first: who sits at the Windows computer (its own screen, Remote Desktop, or another remote-control
     program), which Windows version it runs, whether Smart App Control is on (then the build cannot start
     there), and whether the account there has a password (unattended access needs one).
   - The Linux side is this VM. From a session here the command-line steps can be run for the owner in the
     unpacked zip (`doctor`, `id`, `ping`, a host with the test card through `tests/live/ptydrive.py`), but
     the window, GNOME's sharing dialog and every question a person must answer need the owner at the VM's
     screen. Use the owner's real home for the test, never a test home under `target/`.
   - Go step by step, take each output the owner pastes, compare it with the README's words, and write what
     happened into `docs/VERIFICATION.md` as it comes (a new section "The two-machine test of the beta"),
     each NEEDS-DEVICE row it settles marked with the date and what was seen. A step that shows something
     else is a finding: note the words, go on as the README says (step 8 for the command line on Windows,
     else step 13), and collect what step 13 lists.
   - What the owner will meet, so that it is not taken for a new fault: on GNOME the row "Panic key:
     unavailable" (the desktop's global-shortcuts portal did not bind it on the build VM); the Linux window
     words a missing polkit policy as "this computer's password was not confirmed", while `tornect
     unattended on` prints what to install (unattended access with Linux sharing needs
     `polkit/org.tornect.policy` installed as root, so try it with Windows sharing, as step 12 says); a
     session over Tor can end at once with "MEDIA FAILED: binding the media stream over Tor: the host closed
     the media stream without answering" when the Tor connection of that moment is very slow (connect
     again; item 18 of `after-beta-additions.md`); a host can stay at "publishing" for many minutes
     without printing `REACHABLE` while its address has not reached every directory relay (seen three
     times on 2026-12-08, old and new binary alike: try the connection from the other computer anyway,
     and if that fails stop the host, wait ten minutes and start it again; item 19); a GNOME host
     shares nothing while its screen is locked or blanked; on Windows the row "Panic key" is a yellow
     warning by design, Tornect holds four key combinations while it hosts, and the first direct session
     may raise Windows' firewall question (an administrator must allow it); **a direct connection has
     never been shown for this version** (two homes on this VM find no direct path: every session here
     read `ROUTE tor no-path`), so the first `ROUTE direct internet` between the two machines is news either
     way; three refusals by a person ban a device for an hour, and `tornect devices --clear-refusals all`
     (host stopped) lifts it.
   - Afterwards: every finding becomes an item for a fix group (a brief in
     `docs/audit/2026-12-05/next/second-machine/`), fixed the usual way, and the next pre-release is
     `v0.1.0-slice.4`.
2. **The two fix groups held back until after the beta:** `r2-host-cli-2` (the terminal host and `tornect
   connect`) and `linux-host-2` (the Linux host), from their briefs in
   `docs/audit/2026-12-05/next/second-machine/`, each together with its items in
   `after-beta-additions.md` (what the integration review, the trial runs and the last groups' reviews found
   after the briefs were written: the media bind lost to a slow Tor circuit, the window host that does not
   say why nothing was shared, the window's wording of a re-authentication that could not be asked, the
   lows of groups integration-1 to integration-3, and others). One lane each, `fix-group.workflow.js`, then
   the gate, CI on a trial branch, and a documentation pass (`docs-pass-b.workflow.js`, decisions from
   M1-147). **Both were started on 2026-12-09 at 00:40 UTC**, `r2-host-cli-2` in lane A (`fix/slice3-a`) and
   `linux-host-2` in lane B (`fix/slice3-b`), from `main` at `52957c2c`, with the briefs
   `r2-host-cli-2-after-beta.md` and `linux-host-2-after-beta.md` (on the build VM, `target/tmp/briefs/`).
   Until a lane's branch is pushed its work exists only on the build VM: look at `git -C target/wt/lane-a
   log --oneline main..HEAD` and the same for lane B first, and at the tail of the orchestration log. Not
   in either group: item 20 of `after-beta-additions.md` (the directory relays' "400" answers), which needs
   research before a fix is designed.
3. **Watch the published release** (`docs/RELEASING.md`, step 8): the daily Advisories workflow checks
   `main`'s lock; once `main`'s `Cargo.lock` moves on from the tag, check the tag's lock by hand.
4. **After the test:** Rust 1.100.1 (it changes how the Windows gnullvm build links), egui 0.38, protocol
   v2's host commitment in `HELLO_ACK`, the audit's "put off" rows, and the fuzz campaigns that have not
   run since the fuzz lock was re-seeded (this VM has no nightly compiler).

### STILL OPEN / UNTESTED (do not mark these done)

The release page's sections *Not verified* and *Known limitations* are the full lists; every row has its
recipe in `docs/VERIFICATION.md`. The main points:

- **Nothing of this version has been on a Windows desktop**, and no session has run between a Linux and a
  Windows machine. GitHub's Windows Server runner passed the native tests and, when the beta was published,
  the release's smoke test (`--version`, `id`, `doctor`); Wine ran the same three. Everything else on
  Windows is NEEDS-DEVICE(windows): the start-up box, Remote Desktop, the panic key's hook and system hot
  key with its note, the indicator, the log file and the keystore under their locks, Arti 0.49 and
  `lyrebird.exe` 0.10.0, the firewall's question, unattended access.
- **A direct connection was not shown for this version.** The release run's sessions on the build VM all
  went over Tor (`ROUTE tor no-path`); two machines on one local network were not tried (decision M1-123).
- **The GNOME desktop with a person at it:** the sharing dialog since the portal update (ashpd 0.14.3), the
  panic key through the global-shortcuts portal, a locked or blanked host, polkit's dialog.
- **Unattended access live:** never run over Tor, not between two homes on one machine either (the build VM
  has no polkit policy installed), and never across versions.
- **Chat, clipboard and files over Tor,** and between versions (they open only from the window).
- **obfs4:** Tor starts through it, but a host behind it was again not reachable in the release run (300 s
  twice; 25 and 14.5 minutes), as on 2026-12-05, and no connect through an obfs4 bridge was made. Snowflake
  worked end to end on 2026-12-05.
- **The fuzz campaigns:** none ran in this work (no nightly compiler on the build VM).
- **What no security review has read** is named in the release page's paragraph "Not reviewed": among it the
  commits of group integration-3 as a merged whole (its own reviews read them), the documentation commits
  that change the plan or the decisions since the integration review's last part, and the earlier commits
  that slice.2's notes already named.
- **Lows left open by the reviews** (the ledger's rows of each group, and `after-beta-additions.md` for
  those that are code): none blocks a test; several are worth a decision (*Pending owner actions*).
- **macOS:** not a target; its CI job reports and does not fail the run.

### GOTCHAS

- **Always start a shell command with `cd <the main checkout> &&`.** A `cd` into a worktree carries over to
  the next command, and a release, a merge or a gate must run from the main checkout.
- **A release page holds at most 125,000 characters** (GitHub answers 422 beyond; not tried here). The
  beta's page is a template of about 106,000 characters plus the release run's markers; `fill-notes`
  refuses a page over 124,500, and the xtask test `the_beta_notes_fit_a_release_page` keeps the template's
  body at or under 108,000. The full text of what is new is a second committed file, linked at the tag
  (decision M1-141).
- **A documentation pass cannot list its own commits** in the notes' appendix: they are named when the notes
  are filled (`@@NOT_REVIEWED_LATER@@`), and the second notes file is final at the release commit.
- **Trial runs of CI:** `git push origin <commit>:refs/heads/ci/trial-<hash>`, then `gh workflow run ci.yml
  --ref ci/trial-<hash>` (a branch of its own per trial, so that a later push does not cancel the run; the
  dispatch sometimes answers HTTP 500: repeat it). A push to `main` cancels the run of the push before it.
- **After merging a lane, run clippy and the Windows cross-lint before anything else** (a merge that git
  made without a conflict failed both once: `7bd8af2f`, corrected by `4c74489c`). A lane's merge is made
  with `git merge --no-ff --no-commit` and then `git commit`, so that the pre-commit hook's fmt and clippy
  run on it; `git show --remerge-diff <merge>` shows what was resolved by hand.
- **`RUST_TEST_THREADS=4` and one gate at a time** (`TORNECT_LOCK_EXCLUSIVE=1`): the app's timing tests
  starve one another otherwise. A gate on a built tree takes 6 to 12 minutes, a cold one 40.
- **Tor is not always there.** A host that does not print `REACHABLE` within five minutes, with debug lines
  "could not build circuit to HsDir", is Tor's side, not the build: wait ten minutes and try once more. A
  session whose media bind is lost ("the host closed the media stream without answering") is the 10 s bind
  limit against a slow circuit: connect again.
- **Two homes on this VM never connect directly** (`ROUTE tor no-path` after about 4 s): the first build VM's
  router sent the machine's own traffic back, this one's does not.
- **Disk:** every worktree needs its own target directory (about 4 GB each after a suite); delete a finished
  lane's `target/wt-target/<lane>` while no cargo runs there. `CARGO_INCREMENTAL=0` always.
- **`cargo test -p <crate>` rebuilds the Tor stack with other features.** Run filtered tests as `cargo test
  --workspace -- <filter>` and ignored ones with `-- --ignored <filter>`.
- **The live Tor tests by name:** `cargo test --workspace -- --ignored live_tor_roundtrip live_session_ports
  live_rendezvous_backpressure --nocapture --test-threads=1`. The bare filter `live` also matches tests that
  open portal and polkit dialogs, and the three share one pair of homes.
- **X11 tests only under Xvfb, never against the live display:** `xvfb-run -a -s "-screen 0 2304x768x24" env
  XDG_SESSION_TYPE=x11 cargo test --workspace -- x11::` (the RandR test needs that size).
- **`tornect host` asks on its terminal** and ignores an answer typed less than a second after its question;
  with stdin or stderr redirected it says so and answers every request as unanswered.
  `tests/live/ptydrive.py` gives it a terminal; `tests/live/upgrade-check.sh <old> <new>` is the upgrade and
  mixed-version check (18 PASS, 3 SKIPPED, 0 FAIL on this VM when nothing goes wrong: the two unattended
  steps need polkit's policy, and a viewer's log holds no record here).
- **A `cargo update` must hold `polling` at 3.11.0 again** and leave the `windows-sys` edges where they are
  (`docs/DEPENDENCIES.md`, the lock refresh note).
- **The audit files quote line numbers of `a141b29d`.** The code has moved: read it as it is.
- **GitHub:** Dependabot alerts and secret scanning are switched off on the repository; `gh pr checks <n>`
  shows the macOS job as failed while the run is green (macOS is not a target; its job fails 43 to 47 tests,
  all loopback addresses, timing or the missing GPU backend).

### PENDING OWNER ACTIONS

- **The waiver (decision M1-123).** The beta was published without the three runs that the release rules
  ask for (two machines on one local network; the window on a real desktop; the background mode): the
  owner's instruction of 2026-12-05, to publish a beta for a test between this Linux machine and a Windows
  machine elsewhere, was read as the waiver for this one release. The owner was told on 2026-12-08, several
  times and again right before publishing, and had not answered when the beta was published. Say so if it
  was not meant that way.
- **Calls the session made for the owner, which stand unless the owner says otherwise** (each is a row of
  `docs/notes/decisions.md`; the list is the integration review's, of what each changed for a user):
  - M1-116, M1-117: process only. Two timing tests still depend on load.
  - M1-118: only the gate and `dist` refuse another compiler. A plain cargo build is not checked, and the
    llvm-mingw file hashes are recorded, not compared.
  - M1-119, as amended by M1-144: on Windows, Ctrl+Alt+End sent by a viewer with control can end every
    session (as Stop does). A press that only the system hot key sees (likely behind an administrator
    window) ends sessions but suspends no grant and never turns unattended access off. While a host runs it
    keeps the chord, and the chord with Shift or the Windows key added, from other programs.
  - M1-120: a Windows host accepts unattended sessions into a disconnected Remote Desktop session. The
    picture may freeze there and nothing notices.
  - M1-121: a dialog answered after its session ended is not kept. GNOME's sharing icon can flash for an
    ended restored start. A hand-edited token blocks every start until the file is removed.
  - M1-122, as amended by M1-142: if a local holder of `sessions.log.lock` stalls for more than 3 s, log
    appends fail, and with them the panic key's grant suspension and other deny-direction writes; the kill
    itself still happens first. A host that cannot read its log key writes no line while that lasts. A
    slice.2 process on the same home can still fork the log chain.
  - M1-124, as amended by M1-145: on Windows, a stalled holder of the log file's lock drops lines.
  - M1-125: honest Tor sessions are kept (unit tests only). A stranger can still fill all 64 slots at about
    0.14 rendezvous a second.
  - M1-126: a censored user's second start shows the network one more direct Tor attempt. After two failed
    starts the bridge goes first for good and direct connections stay off; only `doctor` says so.
  - M1-127: the error text of throttled lines is lost.
  - M1-128: while no STUN name has answered, the DNS resolver sees a lookup at each session start.
  - M1-129: the fallback to Tor now takes up to 8 s. A `4000` that slice.2 wrote in `config.toml` is
    silently changed to `8000`.
  - M1-130: someone with a copied device key can end that device's live attended session (up to 6 per 5
    minutes, never banned). The new question does not say "already connected from this device". A vanished
    unattended viewer still blocks its own reconnect for up to 90 s.
  - M1-131: unanswered or withdrawn questions never lead to a ban. The Sessions page shows them as
    "refused".
  - M1-132: `tornect devices --clear-refusals` needs no OS password, so any program running as the user can
    lift bans (it could already edit the file).
  - M1-133: on a non-Latin Windows layout, AltGr+Shift+M never reaches the host.
  - M1-134: refused host names show as an ID short form. The terminal still quotes some pinned labels as
    stored.
  - M1-135: file names with padding are stored with one space per run of blanks.
  - M1-136: an unattended grant holder is accepted on a locked GNOME host and refused only at the media
    bind. A lock during a live session reads as "capture failed". Only GNOME's lock is detected.
  - M1-137: polkit's approvals are revoked more widely, and the revocation has no time limit.
  - M1-138: on Linux, a global-shortcuts dialog not answered within 60 s leaves the panic key unbound for
    the host's life, and a late answer no longer binds it.
  - M1-139: the end of a sharing session is taken only from the portal. Any program on the session bus that
    guesses the notification id can still press the notification's Block.
  - M1-140: error texts only.
  - M1-141, M1-143: the release page of the beta summarises what is new, and the full text is a second
    committed file that the page links at the tag (a release page's length limit).
  - M1-146: the words of `tornect panic`'s help and answer, of the Windows hot key's note and of the
    wizard's tick "Enable anyway". Still open there, each needing a decision: the tick's words can change
    under a tick already given; `tornect panic`'s answer says "is suspended" a moment before that is
    written.
  - Decisions that name no decider, made by the session of their date for the owner: M1-100 (the daily log
    file, on by default, kept 7 days), M1-101 (8 pairings at once, 20 s for the pairing request), M1-102
    (refusals aggregated host-wide), M1-103 (500 ms drain at shutdown), M1-106, M1-107 (a 75 s dialog and a
    90 s bind wait), M1-111 to M1-115; with less weight M1-98, M1-99, M1-105 and M1-108.
- **A decision only the owner can take:** unattended-auth-2 (a per-device share of the host-wide challenge
  budget changes the plan's §B.8.5.2). And the plan's Part C, milestone M2: its Accept line still says a
  fallback "within 4 s", while the punch window's default is 8 s since M1-129.
- **The audit is public.** At the owner's request the findings are in this public repository, the unfixed
  ones included (`docs/audit/2026-12-05/`).
- **On GitHub:** switch on Dependabot alerts and secret scanning (Settings › Code security). Branches that
  are merged and no longer needed, which only the owner should delete or allow to be deleted:
  `fix/slice3-a` to `-f`, `fix/audit-slice3`, `release/v0.1.0-slice.3`, `ci/main-next` and the `ci/trial-*`
  branches.
- **On the build VM:** the account-wide git configuration names a personal address (this clone's own
  configuration overrides it; a new clone must set both values first); `~/.cache/tracker3` holds about
  32 GB that can be deleted; why the VM stops without warning is not known.
- **For the test:** be at the Linux machine's screen for GNOME's sharing dialog; decide who sits at the
  Windows machine (at its own screen is safest; over Remote Desktop its window must stay connected and
  visible); on Windows, Smart App Control must be off, the account that hosts needs a password for
  unattended access and administrator rights for the firewall's question, and the machine must not sleep;
  `sudo` on this VM only if unattended access is to be tried with Linux sharing (the polkit policy file).

Work autonomously per the `CLAUDE.md` ground rules. End the session with this same kind of report.

---

## What the session of 2026-12-06 to 2026-12-09 did (the second build VM)

- **Set the machine up** and got the gate green on it (`CLAUDE.md`, "Dev machine facts").
- **The follow-ups of the first round's security review** (three medium findings) and **every fix group
  that had never run:** seventeen groups in all, each by one writer in its own worktree, then a security
  review and a second check that took each fix away to see its test fail, then corrections and a second
  reading. Their record is `docs/audit/2026-12-05/results/second-round.json`; the decisions are M1-116 to
  M1-146.
- **One security review over everything** (`results/integration-review.json`): four parts, twelve themes on
  the merged tree, a second reader for each finding of medium severity. Nothing critical or high; six of
  medium severity, all answered before the release (two in the code, one in the documents, three in the
  program's own words); 54 low ones, recorded.
- **The dependency work that no reviewer had read** was reviewed, and the three advisories of 2026-12-08
  against serde_json were closed the day they appeared (1.0.157).
- **The release documents:** the notes of the beta as a template with markers, a second file for the full
  list of what is new (a release page's length limit, found before publishing), the zipped README with the
  two-computer test in 13 steps, `docs/RELEASING.md`; a documentation pass after each batch of merges, each
  read by two independent readers before its corrections went in.
- **Trial runs before the real ones:** a trial release build, and seven runs of the upgrade and
  mixed-version check against the published slice.2, which found two faults of the check's own script
  (corrected), one limit of the program (a media bind lost to a slow Tor circuit, in the notes) and one
  interruption on Tor's side.
- **The release:** the gate and CI on the release commit, `cargo xtask dist`, the smoke tests, the live
  checks with the release's own binary, the notes, the tag, the publication, and the assets downloaded
  again and checked (`v0.1.0-slice.3`, published on 2026-12-09 at 00:22 UTC).

**Honest limits:**
- The two-machine test has not happened. Nothing of this version has run on a Windows desktop, and nobody
  has answered GNOME's sharing dialog since the portal update.
- The beta was published under the waiver of decision M1-123, read from the owner's instruction and not
  confirmed by the owner.
- A direct connection was not shown for this version; unattended access was never run live; no fuzz
  campaign ran.
- Group integration-3's merge, the last documentation commits that change the plan or the decisions, and
  the commits slice.2's notes already named have had no security review of the merged whole.
- Of the audit's 87 findings, 39 are fixed and 9 partly fixed; 10 are still planned, 16 put off, 4 to
  disclose and 2 not fixed (`docs/audit/2026-12-05/README.md`).
