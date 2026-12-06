export const meta = {
  name: 'tornect-audit-fixes-round1',
  description: 'Fix the verified findings of the first audit half in a side worktree (one writer at a time), then a security review of the fixes and its follow-ups',
  phases: [
    { title: 'Fix', detail: 'three writers in sequence: diagnostics and core, signaling abuse, direct path and session', model: 'opus' },
    { title: 'Review', detail: 'security review of the whole fix range, then follow-up fixes', model: 'opus' },
  ],
}

const WT = '/home/mx/Tornect/target/fix-wt'
const WRAP = `cd ${WT} && flock /home/mx/Tornect/target/.build.lock systemd-run --user --scope --quiet -- env CARGO_TARGET_DIR=/home/mx/Tornect/target/fix-target CARGO_BUILD_JOBS=3 TMPDIR=/home/mx/Tornect/target/tmp`
const WINWRAP = `cd ${WT} && flock /home/mx/Tornect/target/.build.lock systemd-run --user --scope --quiet -- env PATH=/home/mx/.local/opt/llvm-mingw-20260908-ucrt-ubuntu-22.04-x86_64/bin:$PATH CARGO_TARGET_DIR=/home/mx/Tornect/target/fix-target CARGO_BUILD_JOBS=3 TMPDIR=/home/mx/Tornect/target/tmp`
const AUDIT = '/home/mx/Tornect/target/audit/audit1.json'

const HOUSE = `WHERE AND HOW YOU WORK (binding; this overrides any "own worktree" line of your charter):
- Your tree is the git worktree ${WT} (branch fix/audit-slice3). Every file you read, search, edit or build is under that directory: use absolute paths that start with ${WT}/, give Grep and Glob that directory as their path, and start every shell command with "cd ${WT} &&".
- The main checkout (everything under /home/mx/Tornect that is NOT under target/fix-wt) is being changed by another agent for a dependency update. Never read code from it and never edit it. Your branch is rebased onto that work later, so keep each change small and local: do not reformat or move code you are not fixing, add no dependency, and do not touch Cargo.toml, Cargo.lock, deny.toml, rust-toolchain.toml, .github/ or anything under crates/tornect-signal/src/tor/ (the Tor embedding is being ported to a new Arti there).
- You are the only agent writing in this worktree. FIRST run "git status --porcelain" in it: if tracked files are modified, an earlier agent died in mid-work; look at git diff --stat, restore with git checkout -- <paths>, and say so in your result.
- Every heavy cargo command goes through the shared build lock, in its own scope, with this worktree's own target directory:
  ${WRAP} cargo <args>
  The first build there is cold (the whole workspace with the Tor stack: 20 to 40 minutes), and another agent's builds queue on the same lock. That is longer than a foreground command may run: start long commands in the background with their output in /home/mx/Tornect/target/tmp/logs/fix-<name>.log and wait for them; read the log's tail. Never start a second cargo while one of yours runs. Do not run "cargo xtask" here: the full gate runs after the rebase.
- Filtered tests: "cargo test --workspace -- <filter>" (a "-p <crate>" run rebuilds the Tor stack with other features). Ignored live tests are not run here.
- Before each commit: "cargo clippy --workspace --all-targets -- -D warnings" and "cargo fmt --all -- --check" (through the wrapper). If you touch code under cfg(windows), or code that compiles differently for Windows, also: ${WINWRAP} cargo clippy --target x86_64-pc-windows-gnullvm --workspace --all-targets -- -D warnings
- Commits: small conventional commits ("fix(signal): ...", "feat(core): ...", "test(net): ..."), each compiling, one finding or one closely related group per commit, the finding's id in the body. NO trailer of any kind (no Co-Authored-By, no Signed-off-by, no "Generated with"), no tool, vendor or model name. "git add" by path only. The pre-commit hook runs fmt and clippy, so commit through the wrapper: ${WRAP} git commit -m "<message>"
- Never push, tag, switch branches, "git clean", "git stash", change git config or pass --author.
- Do NOT edit docs/VERIFICATION.md, docs/notes/, docs/RELEASING.md, packaging/release/, docs/PLAN.md, TORNECT_PLAN.md or README.md: write the exact text changes they need into doc_changes_needed and the orchestrator applies them. Code comments and rustdoc are yours.
- Every fix comes with a test that fails without it: write the test first, run it and see it fail (keep the failing line for your result), then fix, then see it pass. If, reading the code, a finding or part of it turns out wrong, do not "fix" it: say why, with file and function.
- Security invariants of CLAUDE.md hold for every change: nothing weakens consent, pairing, the limiter, redaction or key handling; secrets never reach logs or error strings.
- Test homes go under /home/mx/Tornect/target/tornect-test/<a new name>; X11 tests only under Xvfb; never write the machine's host name or the owner's name anywhere.
- The machine lost power once today: commit each finding's fix as soon as it compiles, its lint passes and its test is green; do not hold an hour of work uncommitted. If a build fails in a way that looks like a damaged artifact (invalid or truncated metadata or rlib, an internal compiler error while loading a crate), run "cargo clean -p <that crate>" through the wrapper and build again, and say so.
- Report only what you ran, with the real last lines of each check. A failure is reported as a failure.`

const FIXRESULT = {
  type: 'object',
  properties: {
    head: { type: 'string', description: 'git rev-parse HEAD of the worktree when you finished' },
    outcomes: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          id: { type: 'string' },
          outcome: { type: 'string', enum: ['fixed', 'partly', 'not-fixed', 'refuted'] },
          commits: { type: 'array', items: { type: 'string' } },
          test: { type: 'string', description: 'the test(s) added, and the line that showed it failing before the fix' },
          notes: { type: 'string' },
        },
        required: ['id', 'outcome', 'commits', 'test', 'notes'],
      },
    },
    doc_changes_needed: { type: 'array', items: { type: 'object', properties: { file: { type: 'string' }, change: { type: 'string' } }, required: ['file', 'change'] } },
    behaviour_changes: { type: 'string', description: 'what a user, a peer or a file on disk sees differently; "none" if nothing' },
    checks: { type: 'array', items: { type: 'object', properties: { command: { type: 'string' }, result: { type: 'string' } }, required: ['command', 'result'] } },
    open_items: { type: 'array', items: { type: 'string' } },
  },
  required: ['head', 'outcomes', 'doc_changes_needed', 'behaviour_changes', 'checks', 'open_items'],
}

const REVIEW = {
  type: 'object',
  properties: {
    verdict: { type: 'string' },
    blocking: { type: 'array', items: { type: 'object', properties: { title: { type: 'string' }, file: { type: 'string' }, detail: { type: 'string' }, fix: { type: 'string' } }, required: ['title', 'file', 'detail', 'fix'] } },
    nonblocking: { type: 'array', items: { type: 'object', properties: { title: { type: 'string' }, detail: { type: 'string' } }, required: ['title', 'detail'] } },
    requested_checks: { type: 'array', items: { type: 'string' } },
  },
  required: ['verdict', 'blocking', 'nonblocking', 'requested_checks'],
}

const GROUPS = [
  {
    key: 'diagnostics-core', agent: 'qa-engineer', effort: 'high',
    ids: ['core-storage-6', 'core-storage-2', 'core-storage-5', 'core-storage-4'],
    brief: `1. core-storage-6, the log file (the most important fix for the beta: the Windows window has no console, so today a failure there leaves nothing to read). Turn on the daily file log that tornect_core::telemetry already implements, for the long-running commands: the window (no subcommand, gui, --background), host and connect. One-shot commands keep none. Requirements: (a) the directory is the home's log directory (Paths::log_dir, where sessions.log lives), created private as today; (b) retention is bounded: at most 7 daily files (tracing-appender's builder with max_log_files), since nothing bounds it today; (c) the file's filter: what --log / TORNECT_LOG ask for when given, otherwise INFO for Tornect's own crates and WARN for everything else (the console default stays as it is); (d) the file never holds more identity than the console would: the redaction of SENSITIVE_FIELDS and the dropping of the QUIET_TARGETS stay exactly as the existing file layer has them, also at info and debug, and --log-identifiers keeps meaning what it means today (check what the existing file layer does with it and keep that); extend the existing redaction tests to the file layer at info and debug, and prove with a test that no Tornect ID, device key, fingerprint, label, IP address or bridge line reaches the file through an INFO line of our own crates (read every info!-level call our crates make and fix any that would); (e) a global switch to keep no file: --no-log-file (env TORNECT_NO_LOG_FILE=1); (f) "tornect doctor" names the log file directory, the retention and how to get a debug log (--log debug, or TORNECT_LOG=debug in the environment for a double-clicked window), and the window's diagnostics report says that a log file exists and how long it is kept; (g) a failure to open the log file must never stop Tornect: warn on the console and go on. Paths are resolved after telemetry::init today (apps/tornect/src/main.rs): reorder or add the layer afterwards, whichever keeps the Windows --home check and its error message working. Give the exact sentences the release README needs in doc_changes_needed (where the log is on Linux and on Windows, how long it is kept, how to make it verbose, how to send it).
2. core-storage-2, the look-alike alarm in the second direction: implement the verifier's fix plan (the candidate's own pinned host entry is left out of the comparison when its pinned host_device_pk equals the key that proved itself in HELLO), and the verifier's note about this computer's own default name: two computers that both still carry the default device name must not raise "looks like your saved device" against the entry that is this computer itself; decide the narrowest rule that keeps the alarm for a real look-alike of a saved device, and test both.
3. core-storage-5, unknown configuration keys: a misplaced or misspelled key (a privacy switch such as paranoid, lan_only or direct_with_bridges above all) must not pass silently. No new dependency: walk the parsed toml::Table against the keys Config knows, warn once naming the key path only (never its value), and make "tornect doctor" and "tornect config show" list the unknown keys. Do not refuse to start.
4. core-storage-4 with the verifier's note on FileSecretStore::put: make put write through the existing atomic private-file writer with a unique temporary name and a directory sync, and close the first-start race if the fix is small; if it is not small, leave the race and say what it would take.`,
  },
  {
    key: 'signal-abuse', agent: 'net-engineer', effort: 'xhigh',
    ids: ['signal-protocol-1', 'signal-protocol-2', 'core-storage-1', 'signal-protocol-4', 'signal-protocol-3', 'unattended-auth-1', 'unattended-auth-3', 'unattended-auth-2'],
    brief: `1. signal-protocol-2 and core-storage-1 (one defect, two reports): a stranger with a fresh key per attempt gets one sessions.log line per attempt and can rotate the whole retained log. Do this first, because fix 2 makes the refusal cheaper to reach. Implement the host-wide bucket per reason with a bounded distinct-key count and a hard cap on per-device buckets, as the two verifiers describe (their plans agree in substance; take core-storage-1's shape: device is optional on an aggregated reject, old lines keep their bytes, the hash chain and the reader accept the new optional field). Also the verifier's second half: a paired device's repeated SESSION_REQUESTs must not write an unaggregated line and rewrite trusted-devices.toml each time before the session limiter.
2. signal-protocol-1, the pairing code can be ground from the host side on throw-away streams. Implement the verifier's stop-gap: for a key that is not pinned, the ban check and the pairing limiter's admit run before HELLO_ACK is built, the admission is held until the pairing ends, and a refused or banned key gets PAIR_REJECT with the reason instead of HELLO_ACK, with the aggregated audit line. The client treats PAIR_REJECT while it waits for HELLO_ACK as the same outcome as after PAIR_REQUEST. Think it through before coding: (a) "tornect ping" and "Check if reachable" from an unpaired computer must keep working when the pairing bucket is empty: find how ping travels (ping.rs, the HELLO path) and make sure a ping is not charged as a pairing attempt or refused by an empty pairing bucket; if the code cannot tell a ping from a pairing at HELLO, say so and choose the design that keeps ping working while still bounding how many HELLO_ACKs (each one reveals a host-side code) a stranger can collect per unit of time, for example a separate small host-wide HELLO_ACK budget for unpinned keys that only pairing consumes fully; (b) a pinned key is never charged at HELLO; (c) an honest first pairing costs exactly one admission, not two; (d) an old client (the published slice.2) that gets PAIR_REJECT instead of HELLO_ACK must fail cleanly with a message, not hang: check what its code does with an unexpected frame, from the fsm client in this tree; (e) the golden vectors of the normal path must not change. Then the verifier's missed point 1: an unpaired stranger can hold all 64 signaling slots (HELLO wait 30 s, then 60 s for the request) and lock the owner out. Bound it without hurting an honest pairing over slow Tor: reserve part of the slots for pinned keys once HELLO has verified, and give unpinned keys a short post-HELLO_ACK wait or a host-wide cap on concurrent unpinned handshakes; choose numbers from the timeouts in the code and say why. The proper fix (a host commitment in HELLO_ACK, a wire-format change) is NOT for this round: describe it in open_items.
3. signal-protocol-4: re-read the pin at SESSION_REQUEST and again after the consent answer, as the verifier describes.
4. unattended-auth-1 with the verifier's notes 1 to 3 of that domain: a failed settle write must not leave the charge pending for ever; the per-minute budget counts only admissions that were charged; settle errors are logged (without identifiers below WARN rules).
5. unattended-auth-3: parse the uploaded registration record as an OPAQUE record before storing it, and refuse a bad one at upload time.
6. signal-protocol-3: the emergency stop token must not print in Debug output and is zeroized on drop.
7. unattended-auth-2: only if the fix is small after 4; otherwise leave it and say so.
For every protocol change write the exact corrections docs/PLAN.md §B.3 and decisions M1-36 / M1-37 need into doc_changes_needed.`,
  },
  {
    key: 'direct-session', agent: 'net-engineer', effort: 'high',
    ids: ['net-direct-5', 'net-direct-1', 'net-direct-4', 'session-media-1', 'session-services-1', 'net-direct-3'],
    brief: `The beta is the first run of the direct path between two real machines behind two real NATs (a Linux VM behind VMware NAT plus a router, and a Windows machine behind its own router), so these fixes are about that path working and about being able to tell why when it does not.
1. net-direct-5 and the verifier's missed point 1 of that domain: (a) when the direct path is given up, write one INFO line with counts only (the socket's error counters, v4-mapped sends, gated datagrams, punch validated / nominated / dialled / handshakes refused / established, and the fallback reason): no address, no port, no identifier; put the same counts into the host's path summary in sessions.log as optional fields that old readers ignore; (b) the fallback reason "quic" is given for any validation at all: gate it on dialled, nominated or a refused handshake, so a one-sided validation reads as a NAT outcome and not as a TLS/QUIC failure; (c) on Windows only, do not pass quinn's IPv4 source address through to the send on the dual-stack socket (treat IPv4 like the raw sends), as the verifier proposes, unless reading quinn-udp's Windows send path in ~/.cargo/registry shows that this is wrong: say what you read.
2. net-direct-1: a target that used up its scheduled probes is never re-checked when the peer's authenticated request arrives from it, so validation can end one-sided across two port-restricted NATs. Reproduce it first in the in-memory NAT harness (two port-restricted NATs, the two sides starting at different times, as the finding describes). If it reproduces, implement the bounded triggered re-check the verifier describes (authenticated requests only, a small cap per target, no amplification, the 4-request budget for unsolicited probing unchanged) and show the session now goes direct; the existing NAT matrix and property tests must stay green. If it does not reproduce, change nothing and report what you saw.
3. net-direct-4: keep the VPN-mode rule; add the diagnosis the verifier describes (the route line and doctor say that VPN mode is why, and which of the two causes it is).
4. session-media-1 with the verifier's notes: the viewer's media-bind wait and the Wayland dialog wait become one derived pair (bind wait 90 s; the host's dialog wait ends before it), the viewer's timeout text says what a person can do, the host warns once when the open is slow, and the message says whether the direct or the Tor path was in use. Do not edit files under crates/tornect-capture/src/wayland/ beyond the one constant and its doc comment (that directory is being ported in the other tree).
5. session-services-1 with the verifier's note 1: a folder or file the account cannot read, or a path outside the shared places, must not be reported as "Tornect does not share its own files"; add the reason codes the verifier describes in a way an older peer still handles (check what an unknown reason code does on the receiving side in this tree and keep that graceful), and stop listing folders that can never be opened, or mark them. The window's texts are in apps/tornect/src/ui/pages/viewer/panels.rs: change only the strings and their mapping there (the UI is being ported in the other tree).
6. net-direct-3: only if small: let the UPnP release finish its own mapping first and bound the sweep separately.`,
  },
]

const SECOND = `- Build artifacts written in the minutes before that outage were removed from the build directories; if a build fails in a way that looks like a damaged artifact, run "cargo clean -p <that crate>" through the wrapper and build again.
- Economy: run the whole-workspace test suite once, at the end of your group, on your last commit; after each item run the tests of what you touched with a filter (a module or test name). The other workflow's builds queue on the same lock, and some of them are cold builds of 20 to 40 minutes: a "flock" that waits that long is normal; do not kill a waiting command and never run cargo without the lock.
- A command that ends with "Killed" or with signal 9 ran out of memory: run it again by itself and say so in your result.`

GROUPS[1].extra = `NOTE FROM THE ORCHESTRATOR (the machine went down a second time at about 19:47 today and came back at 20:04; an earlier agent of this group was at work then):
- That agent had committed one fix: 2643bdf8 "fix(signal): log refusals any key gets on one host-wide line, cap per-device lines" (item 1: signal-protocol-2 and core-storage-1). The worktree is clean. Read that commit first (git show 2643bdf8) and check it against item 1 as a reviewer would, its second half included (a paired device's repeated SESSION_REQUESTs must not write an unaggregated line and rewrite trusted-devices.toml each time before the session limiter). Complete what is missing in a new commit, then go on with items 2 to 7. Its before and after test logs are /home/mx/Tornect/target/tmp/logs/fix-sigabuse-t1-before.log and fix-sigabuse-t1-after.log.
- Its whole-suite run after that commit (log: /home/mx/Tornect/target/tmp/logs/fix-sigabuse-full1.log) ended with two failures in the app's tests. Deal with both before item 2:
  (a) tests::the_help_says_the_log_names_nobody_without_the_opt_in (apps/tornect/src/main.rs, about line 2007) still expects the sentence "Without one, a release build writes warnings and errors only; for a bug report, run with --log debug" (with backquotes around the flag), which commit b403efa4 of the previous group reworded in the help of --log. That is the previous group's oversight, not yours: fix it in a commit of its own. Read the test first and keep what it is there to check (the help says that the log names nobody without the opt-in, and how to get a log for a bug report); make the test follow the new wording, or the wording follow the test, whichever leaves the help text correct and clear.
  (b) ui::backend::tests::no_request_reaches_the_window_while_a_session_is_live (apps/tornect/src/ui/backend.rs, about line 6701, "the watch saw the sheets"). Find out whether a commit of this branch causes it (2643bdf8 changed what is written for refusals, and the test reads the audit log afterwards) or whether it also fails at a141b29d: run it alone 20 times on HEAD (cargo test --workspace -- no_request_reaches_the_window_while_a_session_is_live). A test that fails only sometimes is a finding: report the rate, find the race, and fix it where it really is (in the test or in the code).
${SECOND}`

GROUPS[2].extra = `NOTE FROM THE ORCHESTRATOR (the machine went down a second time at about 19:47 today and came back at 20:04):
- Your worktree holds the fixes of the two groups before yours (git log --oneline a141b29d..HEAD): the audit texts were written against a141b29d, so line numbers may have moved; read the code as it is now.
- One rule above is relaxed: the window's code (apps/tornect/src/ui) is no longer being ported in the other tree (the egui update was put off until after the beta), so in item 5 you may change what the fix needs there, still small and local. The rule about crates/tornect-capture/src/wayland/ stays (that directory is being ported to a new portal library in the other tree).
${SECOND}`

const ROUND2 = [
  { key: 'r2-windows', agent: 'platform-windows', effort: 'high' },
  { key: 'r2-host-cli', agent: 'net-engineer', effort: 'high' },
  { key: 'r2-ui', agent: 'ui-engineer', effort: 'high' },
]

function fixPrompt2(g) {
  return `You fix verified audit findings in Tornect ahead of a public beta that its owner will test between a Linux VM and a remote Windows machine. The work started on 2026-12-05 and may run past midnight.

YOUR GROUP: "${g.key}" (second round of fixes).
Your brief is the file /home/mx/Tornect/target/audit/round2-${g.key}.md, written by the orchestrator: read it first. It lists the findings of your group in the order to take them, with what to do for each and what to leave alone. Where the brief allows a file or a directory that the rules below forbid, the brief wins.
The audit's full text for each finding is in /home/mx/Tornect/target/audit/audit2.json or /home/mx/Tornect/target/audit/audit1.json (JSON objects: findings.<id> has the scenario and the quoted code, verdicts.<id> has the second reviewer's reasoning, fix_plan and test_plan; "missed" holds the reviewers' extra notes per domain; an id is in one file or the other: look in both). Those texts were written against commit a141b29d. Your worktree is that commit plus the fixes made since (git log --oneline a141b29d..HEAD), so line numbers may have moved and a finding may already be partly fixed: read the code as it is now, and read the second reviewer's verdict before you change anything.
If the brief file does not exist, do not guess: return at once with an empty outcomes list and one open_items entry that says the brief was missing.

${HOUSE}
NOTE FROM THE ORCHESTRATOR (the machine went down twice on 2026-12-05, the second time at about 19:47):
${SECOND}

Return the structured result: one outcome per finding id of your brief (and one per extra note you acted on, with an id of your own such as "${g.key}-note-1"), the commits, the tests with their before-the-fix failure, every text change the documents need, every behaviour change, each check with its real result, and what stays open.`
}

function fixPrompt(g) {
  return `You fix verified audit findings in Tornect ahead of a public beta that its owner will test between a Linux VM and a remote Windows machine. Today is 2026-12-05.

YOUR GROUP: "${g.key}". Findings: ${g.ids.join(', ')}.
The audit's full text for each finding is in ${AUDIT} (a JSON object: findings.<id> has the scenario and the quoted code, verdicts.<id> has the second reviewer's reasoning, fix_plan and test_plan; "missed" holds the reviewers' extra notes per domain). Read those entries first; they were written against commit a141b29d, which is exactly where your worktree starts. The second reviewer already tried to refute each one; still read the code yourself before changing it.

WHAT TO DO:
${g.brief}${g.extra ? '\n\n' + g.extra : ''}

${HOUSE}

Return the structured result: one outcome per finding id (and one per extra note you acted on, with an id of your own such as "${g.key}-note-1"), the commits, the tests with their before-the-fix failure, every text change the documents need, every behaviour change, each check with its real result, and what stays open.`
}

function reviewPrompt(base, head, results) {
  return `Hostile security review of a set of audit fixes in Tornect, committed on branch fix/audit-slice3 in the git worktree ${WT} as the range ${base}..${head}. No writer is active in that worktree now: read the diff with git (cd ${WT} && git log --stat ${base}..${head}; git show <commit>) and read the files there; you may run the tests that cover the changes through the build lock:
  ${WRAP} cargo test --workspace -- <filter>
Do not edit anything. Do not read code from the main checkout outside ${WT} (it is mid-change for a dependency update).
The findings these commits claim to fix are in ${AUDIT} and in /home/mx/Tornect/target/audit/audit2.json (findings.<id>, verdicts.<id>, missed; an id is in one file or the other). The second-round groups (r2-*) worked from briefs in /home/mx/Tornect/target/audit/round2-<group>.md: read those too. What the authors report:
${JSON.stringify(results, null, 1)}

For each fix: does it close the scenario the finding describes, completely; does it open anything new (a new way to lock the owner out, a refusal an attacker can trigger more cheaply than before, a log line that names someone, a check moved to where it no longer covers a path, a race, an old peer that now hangs); does its test really fail without the fix; did anything unrelated change. Give special weight to: the pairing change that moves the limiter before HELLO_ACK (can a stranger now block every honest first pairing or every ping more cheaply than before; is an honest pairing charged once; does the published older client fail cleanly), the sessions.log aggregation (can any stranger-reachable line still be written per attempt; do the hash chain and the reader accept the new record), the log file (does any INFO or DEBUG line of our crates write an ID, a key, a fingerprint, a label, an address or a bridge line to the file; is retention really bounded; is the file private), the reservation of signaling slots (can a stranger still take them all), and the Windows-only send change.
For the second-round fixes give special weight to: anything that changes when or how a consent, pairing or session request is answered without a person (a host without a terminal, a locked screen, a remote-desktop session), anything that changes the panic key or the sharing indicator, any new dialog or message box (can a remote peer make it appear, fill it with its own text, or stack many of them), any new text that shows a peer-chosen string, and every change to what counts toward a limiter or a ban.
Blocking means: must be fixed before the beta is published.`
}

function fixupPrompt(blocking) {
  return `A security review of the audit fixes on branch fix/audit-slice3 (git worktree ${WT}) returned blocking findings. Fix each one with a test, or, if after reading the code a finding is wrong, say exactly why and leave the code alone. Then run the lint and the tests that cover what you touched, and commit.

THE FINDINGS:
${JSON.stringify(blocking, null, 1)}

${HOUSE}

Return the structured result, one outcome per finding (use its title as the id).`
}

const BASE = 'a141b29d'
const results = []
for (const g of GROUPS) {
  let r = null
  try {
    r = await agent(fixPrompt(g), { label: `fix:${g.key}`, phase: 'Fix', schema: FIXRESULT, agentType: g.agent, model: 'opus', effort: g.effort })
  } catch (e) {
    r = null
  }
  results.push({ group: g.key, ids: g.ids, result: r })
  const done = r ? r.outcomes.filter(o => o.outcome === 'fixed').length : 0
  log(`${g.key}: ${r ? `${done}/${r.outcomes.length} fixed, head ${r.head}` : 'NO RESULT'}`)
}

for (const g of ROUND2) {
  let r = null
  try {
    r = await agent(fixPrompt2(g), { label: `fix:${g.key}`, phase: 'Fix', schema: FIXRESULT, agentType: g.agent, model: 'opus', effort: g.effort })
  } catch (e) {
    r = null
  }
  results.push({ group: g.key, ids: r ? r.outcomes.map(o => o.id) : [], result: r })
  const done = r ? r.outcomes.filter(o => o.outcome === 'fixed').length : 0
  log(`${g.key}: ${r ? `${done}/${r.outcomes.length} fixed, head ${r.head}` : 'NO RESULT'}`)
}

const last = results.map(x => x.result).filter(Boolean).pop()
const head = last ? last.head : BASE
let review = null
let fixup = null
if (last) {
  try {
    review = await agent(reviewPrompt(BASE, head, results), { label: 'review:audit-fixes', phase: 'Review', schema: REVIEW, agentType: 'security-reviewer', model: 'opus', effort: 'xhigh' })
  } catch (e) {
    review = null
  }
  if (review && review.blocking.length) {
    log(`review: ${review.blocking.length} blocking finding(s); fixing`)
    try {
      fixup = await agent(fixupPrompt(review.blocking), { label: 'fix:review-findings', phase: 'Review', schema: FIXRESULT, agentType: 'net-engineer', model: 'opus', effort: 'xhigh' })
    } catch (e) {
      fixup = null
    }
  }
}
return { base: BASE, head: fixup ? fixup.head : head, results, review, fixup }
