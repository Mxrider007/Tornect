export const meta = {
  name: 'tornect-audit-fixes-main-tree',
  description: 'Fix the audit findings that live in the Tor embedding, the portal token and the release tooling on the release branch (one writer at a time), then a security review and its follow-ups',
  phases: [
    { title: 'Fix', detail: 'three writers in sequence: Tor embedding, portal token, release tooling', model: 'opus' },
    { title: 'Review', detail: 'security review of the range, then follow-up fixes', model: 'opus' },
  ],
}

const WRAP = 'flock /home/mx/Tornect/target/.build.lock systemd-run --user --scope --quiet -- env CARGO_BUILD_JOBS=3 TMPDIR=/home/mx/Tornect/target/tmp'
const WINWRAP = 'flock /home/mx/Tornect/target/.build.lock systemd-run --user --scope --quiet -- env PATH=/home/mx/.local/opt/llvm-mingw-20260908-ucrt-ubuntu-22.04-x86_64/bin:$PATH CARGO_BUILD_JOBS=3 TMPDIR=/home/mx/Tornect/target/tmp'
const AUDIT1 = '/home/mx/Tornect/target/audit/audit1.json'
const AUDIT2 = '/home/mx/Tornect/target/audit/audit2.json'

const HOUSE = `WHERE AND HOW YOU WORK (binding; this overrides any "own worktree" line of your charter):
- Tree: /home/mx/Tornect, branch release/v0.1.0-slice.3, already checked out. Never switch branches, never push, never tag, never touch the branch "dev", never run "cargo xtask dist", never "git clean", never "git stash", never change git config, never pass --author. Do not create a worktree.
- You are the only agent writing to this tree. A second workflow fixes other audit findings in the worktree target/fix-wt (branch fix/audit-slice3, its own target directory): never read code from it and never edit it. Its branch is rebased onto yours later, and it changes these places: apps/tornect/src (the terminal host in tor_cmd.rs and host.rs, main.rs, the window), crates/tornect-signal/src/fsm and pairing, crates/tornect-session, crates/tornect-net, crates/tornect-core (config, session log, keystore, telemetry), crates/tornect-platform's Windows modules. So keep each change small and local, do not reformat or move code you are not fixing, and stay out of those places unless your task names a file there; when it does, change the fewest lines that do the job.
- FIRST run "git status --porcelain". If tracked files are modified, an earlier agent died in mid-work: look at "git diff --stat", restore those paths with "git checkout -- <paths>", and say so in your result. Record START=$(git rev-parse HEAD).
- Every heavy cargo command (build, check, clippy, test, doc, xtask) goes through the build lock in its own scope, exactly like this:
  ${WRAP} cargo <args>
  The machine has 4 vCPUs and 15 GiB, and the other workflow's builds queue on the same lock: a "flock" that waits for many minutes is normal; do not kill a waiting command and never run cargo without the lock. Start long commands in the background with their output in /home/mx/Tornect/target/tmp/logs/r2b-<name>.log and wait for them; read the log's tail. Never start a second cargo while one of yours runs.
- Filtered tests: "cargo test --workspace -- <filter>" (a "-p <crate>" run rebuilds the Tor stack with other features); ignored ones: "cargo test --workspace -- --ignored <filter>". Run the whole-workspace test suite once, at the end of your group, on your last commit; before that use filters.
- Before each commit: "cargo clippy --workspace --all-targets -- -D warnings" and "cargo fmt --all -- --check" (through the wrapper). If you touch code that compiles differently for Windows, also: ${WINWRAP} cargo clippy --target x86_64-pc-windows-gnullvm --workspace --all-targets -- -D warnings
- Commits: small conventional commits ("fix(signal): ...", "fix(capture): ...", "chore(ci): ..."), each compiling, one finding per commit, the finding's id in the body. NO trailer of any kind (no Co-Authored-By, no Signed-off-by, no "Generated with"), no tool, vendor or model name. "git add" by path only (never "git add -A" or "git add ."). The pre-commit hook runs fmt and clippy, so commit through the wrapper: ${WRAP} git commit -m "<message>". For a commit that touches only .md or .yml files: TORNECT_SKIP_HOOKS=1 git commit ...
- The machine lost power twice on 2026-12-05: commit each finding's fix as soon as it compiles, its lint passes and its test is green; do not hold an hour of work uncommitted. If a build fails in a way that looks like a damaged artifact (invalid or truncated metadata or rlib, an internal compiler error while loading a crate), run "cargo clean -p <that crate>" through the wrapper and build again, and say so. A command that ends with "Killed" or signal 9 ran out of memory: run it again by itself.
- Do NOT edit docs/VERIFICATION.md, docs/notes/, docs/RELEASING.md, packaging/release/, docs/PLAN.md, TORNECT_PLAN.md or README.md: write the exact text changes they need into doc_changes_needed and the orchestrator applies them. Code comments and rustdoc are yours.
- Every fix comes with a test that fails without it: write the test first, run it and see it fail (keep the failing line for your result), then fix, then see it pass. If, reading the code, a finding or part of it turns out wrong, do not "fix" it: say why, with file and function.
- Security invariants of CLAUDE.md hold for every change: nothing weakens consent, pairing, the limiter, redaction or key handling; secrets never reach logs or error strings.
- Test homes go under /home/mx/Tornect/target/tornect-test/<a new name>, never /tmp; X11 tests only under Xvfb; requests to outside services use a generic client name (curl -A 'dependency-version-check/1.0'); never write the machine's host name or the owner's name anywhere.
- Report only what you ran, with the real last lines of each check. A failure is reported as a failure.`

const FIXRESULT = {
  type: 'object',
  properties: {
    start: { type: 'string', description: 'git rev-parse HEAD when you started' },
    head: { type: 'string', description: 'git rev-parse HEAD when you finished' },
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
  required: ['start', 'head', 'outcomes', 'doc_changes_needed', 'behaviour_changes', 'checks', 'open_items'],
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
    key: 'tor', agent: 'net-engineer', effort: 'xhigh',
    ids: ['tor-embedding-1', 'tor-embedding-2'],
    brief: `Both findings are in ${AUDIT1}. The Tor embedding was moved to Arti 0.49 on this branch today (commits 92d124ec onward; "git log --oneline a141b29d..HEAD -- crates/tornect-signal/src/tor" shows what changed in these files, a follow-up to the Arti review included): the audit texts were written against a141b29d, so read the code as it is now.
1. tor-embedding-1 (crates/tornect-signal/src/tor/listener.rs): a stranger who only knows the Tornect ID can hold a rendezvous circuit slot for the host's whole life, because every accepted stream, on any port and before any authentication, pauses the circuit's idle clock; 64 such circuits lock everyone out. The rule to implement: a stream that has proved nothing never pauses the idle clock. Work out the honest topology first, from the code: which streams a session opens on which circuit (the client opens its signaling stream in a fresh isolation group; where do the media and the services streams of a session go: the same circuit or others), on the Tor path and on the direct path, and how long each stays open. Then choose the mechanism the second reviewer describes that fits what you found: only signaling-port streams pause the clock, and if an honest session's media or services stream can live on a circuit without a signaling stream, such a stream pauses the clock only once it is bound to a live session (after a successful, authenticated Bind), through a hook the session layer calls. A long honest session over the Tor path (media on port 4001 for hours) must never be cut by the idle timer: prove it with a test. Add the per-circuit lifetime budget of admitted BEGINs the reviewer describes (separate, small numbers for signaling and for all ports; choose them from what an honest client really opens, reconnects included, and say why), ending the circuit when it is exceeded. Also look at the signaling stream itself: a stranger's signaling stream that never completes HELLO is bounded by the handshake timeouts of the state machine (the other workflow tightens those): check that such a stream cannot pause the clock for longer than those timeouts allow, and say what bound holds. Correct the module documentation and the CIRCUIT_IDLE_TIMEOUT doc, and give the correction decision M1-4 needs in doc_changes_needed. Run the listener's unit tests, and the live tests over real Tor (cargo test --workspace -- --ignored live, with --nocapture --test-threads=1; outbound Tor works here; they take a few minutes): all three must pass; paste their last lines.
2. tor-embedding-2 (crates/tornect-signal/src/tor/bridges.rs and node.rs): one transient failure of the direct rung makes a bridge sticky, direct Tor is then tried last on every later start, and a session over a bridge is Tor-only by design (decision M1-86), so the direct connection is silently off from then on. Implement the reviewer's plan: persist the count of consecutive direct failures with the remembered rung (the old one-word file still parses; decide what count an old file stands for and say why: the owner's two test machines may hold such a file from an earlier transient failure, and a real censored user must not lose a working bridge order), demote the direct rung only from the second consecutive failure on, reset on a direct success, and make a forced "--bridges off" run that reaches the network forget the remembered rung, so that "tornect --bridges off tor-check" is the documented reset. "tornect doctor" says, where it reports that direct connections are off because of a bridge, how many starts needed a bridge and how to reset it (doctor's code is in apps/tornect: change only the lines this needs). Private bridge lines from the configuration keep skipping the direct rung. Test the order function for each count and for an old file, the persistence round trip, and the reset. Give the README sentence and the correction decision M1-86 or its neighbours need in doc_changes_needed.`,
  },
  {
    key: 'portal-token', agent: 'platform-wayland', effort: 'high',
    ids: ['capture-input-ffi-1'],
    brief: `The finding is in ${AUDIT2}. crates/tornect-capture/src/wayland/ was ported to ashpd 0.14 and zbus 6 on this branch today ("git log --oneline a141b29d..HEAD -- crates/tornect-capture" shows the port): read the code as it is now.
capture-input-ffi-1 (crates/tornect-capture/src/wayland/portal.rs): a session that ends while a restored portal Start is under way deletes the host's standing desktop grant (the restore token), so every later remote session to this GNOME host waits for a dialog that nobody is there to answer. Implement the second reviewer's plan: when the start presented a saved token (the grant already existed), the token the portal returns is always remembered, whether or not the session was cancelled meanwhile, and a timed-out, cancelled or failed restored start leaves the token file alone; a first-run dialog keeps today's rule (a session that ends during the dialog keeps no grant: the existing test a_session_that_ends_during_the_dialog_keeps_no_grant must still hold for that case). The token file stays private (0600, written atomically as today). Test with the fake portal the existing tests use: a restored start cancelled after Start returned keeps the new token; a restored start that times out keeps the old file; the first-run case is unchanged. Correct the doc comments that state the old rule, and give the corrections that the rows of docs/VERIFICATION.md about the restore token need (the finding's verdict names rows 257 and 415) in doc_changes_needed. The live portal test needs a person at the screen: do not run it; say that it was not run, and give a recipe the owner can follow at the screen in a NEEDS-DEVICE row.`,
  },
  {
    key: 'release-tooling', agent: 'qa-engineer', effort: 'high',
    ids: ['supply-chain-release-5', 'supply-chain-release-2', 'supply-chain-release-7'],
    brief: `All three are in ${AUDIT2}. They harden how a release is built and watched; the next release is built from this branch within hours, so a mistake here stops the release: keep the changes exact and test each refusal and each acceptance.
1. supply-chain-release-5 (xtask/src/dist.rs, xtask/src/pt.rs): "cargo xtask dist" must refuse to package when lyrebird's signature was not checked (gpg or gpgv missing), unless the trial switch --allow-dirty is given, as the second reviewer describes; "pt-fetch" itself stays as it is. On this machine gpg and gpgv are installed and the signature checks good, so the normal path must keep working: test both.
2. supply-chain-release-2 (xtask/src/dist.rs, xtask/src/avx512.rs): dist looks for a release-profile override in every cargo configuration file that cargo merges (the repository's, every ancestor directory's and CARGO_HOME's), not only in the repository's own, and refuses with the file's name and the offending line; and it refuses a non-empty RUSTFLAGS, CARGO_ENCODED_RUSTFLAGS, CARGO_BUILD_RUSTFLAGS or CARGO_TARGET_<triple>_RUSTFLAGS in the environment (dist owns the flags that BUILD-INFO.txt states). Before you add the second refusal, read how dist itself and this project's documented build commands set flags (the Windows cross build, the AVX-512 guard, docs/RELEASING.md) and make sure the refusal cannot fire on the documented way to run dist; say what you read. The reviewer's optional output check (the built executable must not contain the string TORNECT_DEV_REAUTH): add it only if you can show from the code that a true release build cannot contain that string for another reason (for example in a help text or a log message); otherwise leave it out and say why. You may not run "cargo xtask dist" (it takes an hour and writes the release directory): test through unit tests and through the functions' seams.
3. supply-chain-release-7 (.github/workflows/): a scheduled advisory check, so that a new RustSec advisory against the published lock is noticed while main is quiet: a small new workflow advisories.yml with a daily cron and workflow_dispatch, permissions "contents: read" only, the checkout action pinned by the same commit SHA ci.yml uses, the same pinned cargo-deny download and sha256 check as ci.yml (copy it exactly; do not add an action), then "cargo-deny --locked fetch" and "cargo-deny --locked check advisories" (check the exact sub-commands and flags against how ci.yml and xtask call cargo-deny 0.20.2). Read .github/workflows/ci.yml and docs/research/ci.md first and follow their conventions (comments, naming, concurrency, timeouts). Do not add a cargo entry to dependabot.yml (the exact "=" pins would churn). Give the lines docs/RELEASING.md and docs/research/ci.md need in doc_changes_needed.`,
  },
]

function fixPrompt(g) {
  return `You fix verified audit findings in Tornect ahead of a public beta that its owner will test between a Linux VM and a remote Windows machine. The work started on 2026-12-05 and may run past midnight.

YOUR GROUP: "${g.key}". Findings: ${g.ids.join(', ')}.
The audit's full text is in ${AUDIT1} and ${AUDIT2} (JSON objects: findings.<id> has the scenario and the quoted code, verdicts.<id> has the second reviewer's reasoning, fix_plan and test_plan; "missed" holds the reviewers' extra notes per domain; an id is in one file or the other). Read your findings' entries first. They were written against commit a141b29d; this branch has moved on since (dependency updates), so line numbers may differ. The second reviewer already tried to refute each finding; still read the code yourself before changing it.

WHAT TO DO:
${g.brief}

${HOUSE}

Return the structured result: one outcome per finding id (and one per extra note you acted on, with an id of your own such as "${g.key}-note-1"), the commits, the tests with their before-the-fix failure, every text change the documents need, every behaviour change, each check with its real result, and what stays open.`
}

function reviewPrompt(base, head, results) {
  return `Hostile security review of a set of audit fixes in Tornect, committed on branch release/v0.1.0-slice.3 in /home/mx/Tornect as the range ${base}..${head}. No writer is active in that tree now: read the diff with git (git log --stat ${base}..${head}; git show <commit>) and read the files; you may run the tests that cover the changes through the build lock:
  ${WRAP} cargo test --workspace -- <filter>
Do not edit anything. Do not read code from the worktree target/fix-wt (another workflow's unfinished work).
The findings these commits claim to fix are in ${AUDIT1} and ${AUDIT2} (findings.<id>, verdicts.<id>, missed). What the authors report:
${JSON.stringify(results, null, 1)}

For each fix: does it close the scenario the finding describes, completely; does it open anything new (a new way to lock the owner out or to cut an honest session, a refusal a stranger can trigger more cheaply than before, a log line that names someone, a check moved to where it no longer covers a path, a race, an old peer that now hangs); does its test really fail without the fix; did anything unrelated change. Give special weight to: the rendezvous-circuit change (can an honest long session over the Tor path now be cut by the idle timer or by the per-circuit budget; can a stranger still hold a slot, and for how long; do reconnects of an honest client fit the budget), the bridge memory (can a stranger or a flaky network push a censored user off a working bridge order and onto direct Tor, which reveals Tor use to the network; does the reset do only what it says), the restore token (can a remote peer now mint or keep a desktop grant that the person at the host never gave; is the token file still private), and the release tooling (can the new refusals be bypassed; can they stop a legitimate release; does the scheduled workflow have any write permission or run code from an unpinned source).
Blocking means: must be fixed before the beta is published.`
}

function fixupPrompt(blocking) {
  return `A security review of the audit fixes on branch release/v0.1.0-slice.3 in /home/mx/Tornect returned blocking findings. Fix each one with a test, or, if after reading the code a finding is wrong, say exactly why and leave the code alone. Then run the lints and the tests that cover what you touched (the live Tor tests too if you changed the Tor path), and commit.

THE FINDINGS:
${JSON.stringify(blocking, null, 1)}

${HOUSE}

Return the structured result, one outcome per finding (use its title as the id).`
}

phase('Fix')
const results = []
let base = null
for (const g of GROUPS) {
  let r = null
  try {
    r = await agent(fixPrompt(g), { label: `fix:${g.key}`, phase: 'Fix', schema: FIXRESULT, agentType: g.agent, model: 'opus', effort: g.effort })
  } catch (e) {
    r = null
  }
  if (r && !base) base = r.start
  results.push({ group: g.key, ids: g.ids, result: r })
  const done = r ? r.outcomes.filter(o => o.outcome === 'fixed').length : 0
  log(`${g.key}: ${r ? `${done}/${r.outcomes.length} fixed, head ${r.head}` : 'NO RESULT'}`)
}

phase('Review')
const last = results.map(x => x.result).filter(Boolean).pop()
let review = null
let fixup = null
if (last && base) {
  try {
    review = await agent(reviewPrompt(base, last.head, results), { label: 'review:main-tree-fixes', phase: 'Review', schema: REVIEW, agentType: 'security-reviewer', model: 'opus', effort: 'xhigh' })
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
return { base, head: fixup ? fixup.head : (last ? last.head : null), results, review, fixup }
