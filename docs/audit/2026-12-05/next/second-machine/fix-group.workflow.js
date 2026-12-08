export const meta = {
  name: 'tornect-fix-group',
  description: 'One audit fix group in its lane worktree: a writer, then a hostile security review and a QA refuter in parallel, then follow-up fixes and a re-check',
  phases: [
    { title: 'Fix', detail: 'one writer in the lane worktree', model: 'opus' },
    { title: 'Review', detail: 'a static hostile security review, and a QA refuter that takes each fix away to see its test fail', model: 'opus' },
    { title: 'Fixup', detail: 'follow-up fixes for what the reviewers block, then a re-check', model: 'opus' },
  ],
}

const A = args
const MAIN = '/home/mx/Tornect'
const WT = `${MAIN}/target/wt/${A.lane}`
const SNAP = `${MAIN}/target/wt/review-${A.key}`
const T = `${MAIN}/target/tools`
const LOGS = `${MAIN}/target/tmp/logs`
const TODAY = A.today || '2026-12-06'

const TEXTS = `Where the texts are (all inside your tree): your brief is ${A.brief} (outside the tree; read it first, all of it). The audit is docs/audit/2026-12-05/audit1.json and audit2.json (JSON objects: findings.<id> has the scenario and the quoted code, verdicts.<id> has the second reviewer's reasoning, fix_plan and test_plan; "missed" holds the reviewers' extra notes per domain; an id is in one file or the other: look in both). docs/audit/2026-12-05/README.md says where every finding stands, docs/audit/2026-12-05/next/ holds the briefs written on the first build machine (they speak of two trees and of paths under target/audit/: read those sentences as history; the audit files are where this paragraph says), and docs/audit/2026-12-05/results/ holds what earlier agents reported (audit-fixes.json, dependency-updates.json) and the security review of the first fix round (integration.json, results."review:audit-fixes-round1"). These files are large: print only the entries you need, with python3 or jq. The audit's texts and the older briefs quote line numbers of older commits; the code has moved: read it as it is now.`

const HOUSE = `WHERE AND HOW YOU WORK (binding; this overrides any "own worktree", "main checkout" or "cargo xtask" line of your charter and of the older briefs):
- Your tree is the git worktree ${WT} (branch ${A.branch}), one of several lanes that fix audit findings at the same time. Every file you read, search, edit or build is under that directory: use absolute paths that start with ${WT}/, give Grep and Glob that directory as their path, and start every shell command with "cd ${WT} &&". Never read code from and never write to the main checkout (${MAIN} outside target/) or another lane's worktree (${MAIN}/target/wt/<other name>): they hold other states of the code. The orchestrator merges the lanes later, so keep each change small and local: do not reformat, rename or move code you are not fixing, add no dependency, and do not touch Cargo.toml, Cargo.lock, deny.toml, rust-toolchain.toml or .github/ unless your brief names them. Your brief lists the files the other lanes are changing: stay out of them unless the brief names the file, and then change the fewest lines that do the job.
- You are the only agent writing in this worktree. FIRST run "git status --porcelain": if tracked files are modified, an earlier agent died in mid-work; look at "git diff --stat", restore those paths with "git checkout -- <paths>", and say so in your result. Record START=$(git rev-parse HEAD) for your result.
- Never push, tag, switch or create branches, merge, rebase, "git clean", "git stash", "git reset" to another commit, change git config or pass --author. Do not create a worktree. The commit identity is already set: after your first commit, "git log -1 --format='%an <%ae>'" must print "Mxrider007 <34582896+Mxrider007@users.noreply.github.com>"; if it prints anything else, stop and say so.
- The machine has 16 cores, 15 GiB of memory and no root. Every heavy command (cargo build, check, clippy, test, doc; and git commit, whose hook runs fmt and clippy) goes through the build lock, in its own scope, with this worktree's own target directory. The wrappers do all of that: never call cargo without them, and do not set CARGO_TARGET_DIR, CARGO_BUILD_JOBS, CARGO_INCREMENTAL, TMPDIR or a CARGO_PROFILE_ variable yourself:
    ${T}/cg <cargo arguments>            for example: ${T}/cg test --workspace -- <filter>
    ${T}/locked git commit -m "<subject>" -m "<body>"
    ${T}/winlint                          the Windows lint (clippy for x86_64-pc-windows-gnullvm, -D warnings), as CI runs it
  Three heavy commands run at once on this machine and the others wait, so a command that prints nothing for many minutes ("Blocking waiting for file lock on build directory", or no output at all) is normal: never kill a waiting command. This worktree's target directory was built once before you started, so your builds recompile the workspace's own crates (some minutes), not the Tor stack; if a first build does compile the whole dependency tree, it takes 20 to 40 minutes and that is normal too. A foreground shell command is cut off after 10 minutes: start anything that can take longer in the background with its output in ${LOGS}/${A.key}-<name>.log, wait for it, and read the log's tail. Never start a second cargo while one of yours runs. Do not run "cargo xtask" in a lane: the full gate runs on main after the merge.
- Filtered tests: "${T}/cg test --workspace -- <filter>" (a "-p <crate>" run rebuilds the Tor stack with other features: do not use -p). Ignored tests: "-- --ignored <filter>". The live Tor tests, only when your brief asks for them: "${T}/cg test --workspace -- --ignored live_tor_roundtrip live_session_ports live_rendezvous_backpressure --nocapture --test-threads=1" (the bare filter "live" also matches tests that open desktop dialogs: never run those). X11 tests only under Xvfb, never against the live display: xvfb-run -a -s "-screen 0 2304x768x24" env XDG_SESSION_TYPE=x11 ${T}/cg test --workspace -- x11::
- Economy: after each item run the tests of what you touched, with a filter. Run the whole-workspace test suite ("${T}/cg test --workspace", in the background with its output in ${LOGS}/${A.key}-full.log; 15 to 30 minutes) once, at the end, on your last commit, and ${T}/winlint once at the end as well (earlier too if you touch code under cfg(windows)). Once at the end as well, the gate's documentation step, which the lint does not cover: RUSTDOCFLAGS="-D warnings" ${T}/cg doc --workspace --no-deps (it refuses, among other things, a public item whose comment links to a private one: on 2026-12-07 exactly that failed the gate on main after a merge). "${T}/sumtests <log>" totals a log's "test result" lines. A test that fails in the whole run and passes alone is a finding: say which, and how often over several runs.
- Before each commit: "${T}/cg clippy --workspace --all-targets -- -D warnings" and "${T}/cg fmt --all -- --check".
- Commits: small conventional commits ("fix(signal): ...", "feat(core): ...", "test(net): ...", "chore(ci): ..."), each compiling, one finding or one closely related group per commit, the finding's id in the body, the body in plain words (what was wrong, what the code does now). NO trailer of any kind (no Co-Authored-By, no Signed-off-by, no "Generated with") and no tool, vendor or model name anywhere in a message. "git add" by path only (never "git add -A" or "git add ."). For a commit that touches only .md or .yml files: TORNECT_SKIP_HOOKS=1 git commit ...
- This machine stopped without warning once today and lost everything that was not committed. Commit each item as soon as it compiles, its lint passes and its test is green; do not hold an hour of work uncommitted. If a build fails in a way that looks like a damaged artifact (invalid or truncated metadata or rlib, an internal compiler error while loading a crate), run "${T}/cg clean -p <that crate>" and build again, and say so. A command that ends with "Killed" or signal 9 ran out of memory: run it again by itself and say so.
- Do NOT edit docs/VERIFICATION.md, docs/notes/, docs/RELEASING.md, docs/DEPENDENCIES.md, docs/research/, docs/audit/, packaging/release/, docs/PLAN.md, TORNECT_PLAN.md, CLAUDE.md or README.md: write the exact text changes they need into doc_changes_needed and the orchestrator applies them. Code comments and rustdoc are yours.
- Every fix comes with a test that fails without it: write the test first, run it and see it fail (keep the failing line for your result), then fix, then see it pass. A second agent will afterwards take each fix away again and check that its test fails for the right reason, so a test that passes either way will be found. If, reading the code, a finding or a part of it turns out wrong, do not "fix" it: say why, with file and function.
- Anything that travels to a peer or is stored on disk must stay compatible with the published v0.1.0-slice.2 (the code at commit a141b29d: "git show a141b29d:<path>"). Before you add a value, a field or a kind, read what that older code does with one it does not know, and keep it graceful.
- The security invariants of CLAUDE.md hold for every change: nothing weakens consent, pairing, the limiters, redaction or key handling; secrets never reach logs or error strings; and nothing a remote peer can provoke is written once per attempt to a log, a file, the terminal or the window.
- Test homes go under ${MAIN}/target/tornect-test/${A.key}-<a new name>, never /tmp; scratch files under ${MAIN}/target/tmp/${A.key}/. Requests to outside services use a generic client name (curl -A 'dependency-version-check/1.0'). Never write this machine's host name, the owner's name or an e-mail address into a file, a test, a commit or a request (documents say "the build VM").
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

const FINDING = { type: 'object', properties: { title: { type: 'string' }, file: { type: 'string' }, detail: { type: 'string' }, fix: { type: 'string' } }, required: ['title', 'file', 'detail', 'fix'] }
const NOTE = { type: 'object', properties: { title: { type: 'string' }, detail: { type: 'string' } }, required: ['title', 'detail'] }

const REVIEW = {
  type: 'object',
  properties: {
    verdict: { type: 'string' },
    blocking: { type: 'array', items: FINDING },
    nonblocking: { type: 'array', items: NOTE },
    requested_checks: { type: 'array', items: { type: 'string' } },
  },
  required: ['verdict', 'blocking', 'nonblocking', 'requested_checks'],
}

const QARESULT = {
  type: 'object',
  properties: {
    verdict: { type: 'string' },
    commits: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          commit: { type: 'string' },
          tests: { type: 'string', description: 'the tests that are meant to cover this commit' },
          passes_with_fix: { type: 'string', description: 'the result of running them on the unchanged tree' },
          fails_without_fix: { type: 'string', enum: ['yes', 'no', 'does-not-compile-without-fix', 'no-test', 'not-product-code'] },
          evidence: { type: 'string', description: 'the failing assertion line seen with the fix taken away, or why there is none' },
          notes: { type: 'string' },
        },
        required: ['commit', 'tests', 'passes_with_fix', 'fails_without_fix', 'evidence', 'notes'],
      },
    },
    blocking: { type: 'array', items: FINDING },
    nonblocking: { type: 'array', items: NOTE },
    checks: { type: 'array', items: { type: 'object', properties: { command: { type: 'string' }, result: { type: 'string' } }, required: ['command', 'result'] } },
    tree_clean: { type: 'boolean', description: 'git status --porcelain printed nothing and HEAD was unchanged when you finished' },
  },
  required: ['verdict', 'commits', 'blocking', 'nonblocking', 'checks', 'tree_clean'],
}

function fixPrompt() {
  return `You fix findings in Tornect (a remote-desktop program in Rust; read CLAUDE.md in your tree first) ahead of a public beta, v0.1.0-slice.3, which its owner will test between a Linux VM and a remote Windows machine. Today is ${TODAY}.

YOUR GROUP: "${A.key}". Your brief is the file ${A.brief}: read it first, all of it. It lists the items in the order to take them, what to do for each, the files the other lanes are changing, and what the reviewers will weigh afterwards. If the brief file does not exist, do not guess: return at once with an empty outcomes list and one open_items entry that says so. If you run out of room, stop after a finished item and list the rest in open_items: an item half done is worse than an item not started.
${A.note ? '\nNOTE FROM THE ORCHESTRATOR (where it differs from the rules below, the note wins):\n' + A.note + '\n' : ''}
${TEXTS}

${HOUSE}

Return the structured result: one outcome per item of your brief (the finding's id, or an id of your own such as "${A.key}-note-1" for an extra note you acted on), the commits, the tests with their before-the-fix failure, every text change the documents need (the exact sentences), every behaviour change a user, a peer or a file on disk sees, each check with its real result, and what stays open.`
}

function secPrompt(start, head, report, what) {
  return `Hostile security review of ${what} in Tornect: group "${A.key}", the commits ${start}..${head} on branch ${A.branch} (lane worktree ${WT}). Today is ${TODAY}; the beta v0.1.0-slice.3 is published once these fixes are in.

Read-only and static. Another agent is running tests in that worktree right now and changes its files while it does, so do NOT read working files under ${WT}. Make yourself a snapshot first and read everything there:
  git -C ${WT} worktree remove --force ${SNAP} 2>/dev/null; git -C ${WT} worktree add --detach ${SNAP} ${head}
Read the range with git (git -C ${SNAP} log --stat ${start}..${head}; git -C ${SNAP} show <commit>) and the files in the snapshot with Read and Grep (absolute paths under ${SNAP}/). Do not build and do not run cargo there (the QA agent runs the tests; put what you want run or tried live into requested_checks). Edit nothing. When you are done: git -C ${WT} worktree remove --force ${SNAP}

The group's brief is the file ${A.brief}: read it, including its last section, which says what to weigh. The audit and the earlier reviews are in the snapshot under docs/audit/2026-12-05/ (audit1.json, audit2.json: findings.<id>, verdicts.<id>, missed; results/integration.json: the security review of the first fix round; next/: the older briefs). The published v0.1.0-slice.2 is the code at commit a141b29d (git -C ${SNAP} show a141b29d:<path>).

What the author reports:
${JSON.stringify(report, null, 1)}

For each fix: does it close the scenario its finding describes, completely; does it open anything new (a new way to lock the owner out or to cut an honest session, a refusal a stranger can now trigger more cheaply than before, a line a remote peer can cause once per attempt in a log, a file, the terminal or the window, a line that names someone, a check moved to where it no longer covers a path, a race, an older peer that now hangs or misreads); can its test fail at all; did anything unrelated change. Your task is to refute the author's claims: treat each "fixed" as wrong until the code shows otherwise, follow every changed function to its callers, and read the code around the diff, not only the diff. Check the plan too (docs/PLAN.md §B.3, §B.6, §B.8 and docs/notes/decisions.md): a change that contradicts a decision without saying so is a finding.

Blocking means: must be fixed before the beta is published. Everything else is nonblocking. For each blocking finding give the file and function, the scenario step by step, and the fix you would accept. Report only what you read; say what you did not read.`
}

function qaPrompt(start, head, report) {
  return `You are the second, independent check of one group of fixes in Tornect: group "${A.key}", the commits ${start}..${head} on branch ${A.branch} in the lane worktree ${WT}. Its author has finished, and no writer is active in that tree until you are done; a security reviewer reads the same range from a separate snapshot at the same time. Your task is to refute two claims of the author: that every fix is covered by a test that fails without it, and that nothing else broke. You change nothing for good: you never commit, and you leave the tree exactly as you found it.

The group's brief is the file ${A.brief}: read it first.

What the author reports:
${JSON.stringify(report, null, 1)}

Steps:
0. cd ${WT}. "git status --porcelain" must print nothing and "git rev-parse HEAD" must be ${head}. If not, stop and report that as a blocking finding (do not repair it).
1. For each commit of the range that changes product code (git log --reverse --stat ${start}..${head}):
   a. Read it (git show <commit>). Name the tests meant to cover it (the author's list above; look for tests it forgot to name, and for a fix that has no test at all).
   b. Run those tests as they are, three times: they must pass each time. A test that fails once is a finding.
   c. Take the fix away and keep the test. When the test lives in other files than the fix: "git checkout <commit>^ -- <the product files>". When they share a file: reverse only the product hunks (save "git show <commit> -- <file>" as a patch under ${MAIN}/target/tmp/${A.key}-qa/, delete the test hunks from it, "git apply -R" it), or edit the fix out by hand. When a later commit of the range builds on this one, take away the smallest part the test is about. Build and run the test: it must FAIL, in the assertion that states the finding, not somewhere unrelated. If the test does not compile without the fix, that proves nothing by itself: say so, and try a minimal stub so that the assertion itself is reached; if that is not reasonable, report the fix as covered only by a test that cannot fail on its own.
   d. Restore the tree: "git checkout HEAD -- ." and delete files you created; "git status --porcelain" must print nothing before you go on.
   Order the work so that each rebuild is small. Never run two cargo commands at once.
2. What broke: if the author's result does not show the whole-workspace test suite ("cargo test --workspace"), the Windows lint and the gate's documentation step (RUSTDOCFLAGS="-D warnings" ${T}/cg doc --workspace --no-deps) run on exactly ${head}, with their last lines and a log file you can read, run what is missing (the suite in the background with its output in ${LOGS}/${A.key}-qa-full.log; "${T}/sumtests <log>" totals it). A test that fails in the whole run but passes alone is a finding: give its rate over 10 runs alone and 3 runs of its whole test binary.
3. Hostile cases the author's tests do not try: for each item, think of the two inputs or moments most likely to break the new code (a count of zero or an enormous one, a clock that jumps, a write that fails at the worst moment, two streams at once, an older peer, a full disk), write them as throw-away tests in the tree, run them, and DELETE them again. Report one as a finding only if it shows a real defect, and put the test's text into the finding so that the author can keep it.
4. Finish with the tree clean at ${head}: "git status --porcelain" prints nothing, "git rev-parse HEAD" is ${head}.

HOW YOU WORK (binding; this overrides your charter where they differ):
- Everything you read, edit or build is under ${WT}: absolute paths that start with ${WT}/, and every shell command starts with "cd ${WT} &&". Never touch the main checkout (${MAIN} outside target/) or another lane.
- Never commit, push, tag, stash, "git clean", switch branches, merge, rebase or change git config. Do not edit any document under docs/, packaging/ or the READMEs.
- Every cargo command goes through the build lock with this worktree's own target directory: ${T}/cg <cargo arguments> (for example ${T}/cg test --workspace -- <filter>; never "-p <crate>", which rebuilds the Tor stack); the Windows lint is ${T}/winlint. Do not set CARGO_ variables or TMPDIR yourself. Three heavy commands run at once on this machine and the others wait: a command that prints nothing for many minutes is normal, never kill a waiting command. A foreground shell command is cut off after 10 minutes: run anything longer in the background with its output under ${LOGS}/ and wait for it.
- Never run the tests that open desktop dialogs (the bare filter "live" matches them), X11 tests only under Xvfb (xvfb-run -a -s "-screen 0 2304x768x24" env XDG_SESSION_TYPE=x11 ${T}/cg test --workspace -- x11::), test homes under ${MAIN}/target/tornect-test/${A.key}-qa-<name>, never /tmp. Never write this machine's host name, the owner's name or an e-mail address anywhere.
- Report only what you ran, with the real last lines. A failure is reported as a failure; "not run" is said as "not run".

Blocking means: must be fixed before the beta is published (a fix whose test cannot fail, a test that fails some of the time, a regression, a defect one of your hostile cases showed). For each blocking finding give the file, what you ran and saw, and the fix you would accept.`
}

function fixupPrompt(start, head, blocking, notes) {
  return `Two independent reviews of the fixes of group "${A.key}" in Tornect (branch ${A.branch}, the commits ${start}..${head}, lane worktree ${WT}) returned findings that block the beta v0.1.0-slice.3. Fix each one, with a test that fails without the fix; or, if after reading the code a finding is wrong, say exactly why, with file and function, and leave the code alone. Then run the lints and the tests that cover what you touched, the whole-workspace suite once at the end, and commit. Today is ${TODAY}.

The group's brief is the file ${A.brief}: read it first, for what the fixes were meant to do.
${A.fixupNote ? '\nNOTE FROM THE ORCHESTRATOR (where it differs from the rules below, the note wins):\n' + A.fixupNote + '\n' : ''}
${blocking ? `THE BLOCKING FINDINGS:
${JSON.stringify(blocking, null, 1)}

ALSO REPORTED, NOT BLOCKING (take those that are small and clearly right in the same pass, each in its own commit; leave the others and say which and why):
${JSON.stringify(notes, null, 1)}` : `THE BLOCKING FINDINGS AND THE NOTES are in the JSON file ${A.resume.findings} (outside your tree; reading that one file is allowed). Read all of it, with python3 or jq: "blocking" is the list that must be answered (each entry: who reported it, its title, the file, the scenario in detail, and the fix its reviewer would accept); "notes" is the list that does not block: take those that are small and clearly right in the same pass, each in its own commit, and leave the others, saying which and why.`}

${TEXTS}

${HOUSE}

Return the structured result: one outcome per blocking finding (use its title as the id) and one per note you acted on.`
}

function recheckPrompt(start, head, fixHead, blocking, fixup) {
  return `Re-check of follow-up fixes in Tornect: group "${A.key}" on branch ${A.branch} (lane worktree ${WT}). Reviewers blocked the range ${start}..${fixHead}; an author answered with the commits ${fixHead}..${head}. No writer is active now, but read from a snapshot all the same:
  git -C ${WT} worktree remove --force ${SNAP} 2>/dev/null; git -C ${WT} worktree add --detach ${SNAP} ${head}
Read with git (git -C ${SNAP} log --stat ${fixHead}..${head}; git -C ${SNAP} show <commit>) and the files under ${SNAP}/. Static: do not build, do not run cargo, edit nothing. When you are done: git -C ${WT} worktree remove --force ${SNAP}

The group's brief: ${A.brief}. The published v0.1.0-slice.2 is commit a141b29d.

${blocking ? `THE FINDINGS THAT BLOCKED:
${JSON.stringify(blocking, null, 1)}` : `THE FINDINGS THAT BLOCKED are the "blocking" list of the JSON file ${A.resume.findings} (read it with python3 or jq; its "notes" list did not block). The machine stopped in the middle of the follow-ups once: the range ${fixHead}..${head} can hold commits of two authors, and the report below is the second author's, who answers for all of them.`}

WHAT THE AUTHOR OF THE FOLLOW-UPS REPORTS:
${JSON.stringify(fixup, null, 1)}

For each blocking finding: is it closed, completely, by the new commits (or correctly shown to be wrong); can the new test fail; and did the follow-ups open anything new (the same questions as a first review: a refusal a stranger can trigger more cheaply, a line a peer can cause once per attempt, a name in a log, a race, an older peer that hangs, an unrelated change). Try to refute each "fixed". Blocking means: must be fixed before the beta is published. Report only what you read.`
}

async function run(prompt, opts) {
  try {
    return await agent(prompt, opts)
  } catch (e) {
    log(`${opts.label}: ${String(e).slice(0, 300)}`)
    return null
  }
}

if (A.resume) {
  // An earlier run of this group was cut off after its two reviews: go on at the follow-up fixes.
  const R = A.resume
  log(`${A.key}: resuming at the follow-up fixes, ${R.blockingCount} blocking finding(s) recorded by run ${R.run}`)
  phase('Fixup')
  const fx = await run(fixupPrompt(A.base, R.fixHead, null, null), { label: `fixup:${A.key}`, phase: 'Fixup', schema: FIXRESULT, agentType: A.agent, model: 'opus', effort: 'xhigh' })
  let rc = null
  if (fx && fx.head !== R.fixHead) {
    rc = await run(recheckPrompt(A.base, fx.head, R.fixHead, null, fx), { label: `recheck:${A.key}`, phase: 'Fixup', schema: REVIEW, agentType: 'security-reviewer', model: 'opus', effort: 'high' })
  }
  const cutr = (s, n) => (s && s.length > n ? s.slice(0, n) + ' […]' : s)
  return {
    key: A.key,
    lane: A.lane,
    branch: A.branch,
    start: A.base,
    fix_head: R.fixHead,
    head: fx && fx.head ? fx.head : R.fixHead,
    resumed_from: R.run,
    fixup: fx ? { head: fx.head, outcomes: fx.outcomes.map(o => ({ id: cutr(o.id, 160), outcome: o.outcome, commits: o.commits, notes: cutr(o.notes, 400) })), open_items: fx.open_items.map(x => cutr(x, 400)), doc_changes: fx.doc_changes_needed.length } : 'MISSING: no follow-up result',
    recheck: rc ? { verdict: cutr(rc.verdict, 1500), blocking: rc.blocking, nonblocking: rc.nonblocking.map(n => n.title) } : null,
    unresolved: R.blockingCount > 0 && (!fx || !rc || rc.blocking.length > 0),
  }
}

phase('Fix')
const fix = await run(fixPrompt(), { label: `fix:${A.key}`, phase: 'Fix', schema: FIXRESULT, agentType: A.agent, model: 'opus', effort: A.effort || 'high' })
if (!fix) {
  return { key: A.key, lane: A.lane, error: 'the writer returned no result: look at the worktree (git status, git log) before anything else' }
}
const fixedCount = fix.outcomes.filter(o => o.outcome === 'fixed').length
log(`${A.key}: ${fixedCount}/${fix.outcomes.length} fixed, ${fix.start.slice(0, 8)}..${fix.head.slice(0, 8)}`)
if (fix.head === (A.base || fix.start)) {
  return { key: A.key, lane: A.lane, start: fix.start, head: fix.head, note: 'the writer committed nothing', outcomes: fix.outcomes, open_items: fix.open_items }
}

const base = A.base || fix.start
phase('Review')
const reviews = await parallel([
  () => run(secPrompt(base, fix.head, fix, 'one group of audit fixes'), { label: `review:${A.key}`, phase: 'Review', schema: REVIEW, agentType: 'security-reviewer', model: 'opus', effort: 'xhigh' }),
  () => run(qaPrompt(base, fix.head, fix), { label: `refute:${A.key}`, phase: 'Review', schema: QARESULT, agentType: 'qa-engineer', model: 'opus', effort: 'high' }),
])
const sec = reviews[0]
const qa = reviews[1]
const blocking = []
const notes = []
if (sec) {
  for (const b of sec.blocking) blocking.push({ from: 'security review', title: b.title, file: b.file, detail: b.detail, fix: b.fix })
  for (const n of sec.nonblocking) notes.push({ from: 'security review', title: n.title, detail: n.detail })
}
if (qa) {
  for (const b of qa.blocking) blocking.push({ from: 'QA refuter', title: b.title, file: b.file, detail: b.detail, fix: b.fix })
  for (const n of qa.nonblocking) notes.push({ from: 'QA refuter', title: n.title, detail: n.detail })
}
log(`${A.key}: security review ${sec ? sec.blocking.length + ' blocking' : 'MISSING'}, QA refuter ${qa ? qa.blocking.length + ' blocking' : 'MISSING'}`)

let fixup = null
let recheck = null
if (blocking.length) {
  phase('Fixup')
  fixup = await run(fixupPrompt(base, fix.head, blocking, notes), { label: `fixup:${A.key}`, phase: 'Fixup', schema: FIXRESULT, agentType: A.agent, model: 'opus', effort: 'xhigh' })
  if (fixup && fixup.head !== fix.head) {
    recheck = await run(recheckPrompt(base, fixup.head, fix.head, blocking, fixup), { label: `recheck:${A.key}`, phase: 'Fixup', schema: REVIEW, agentType: 'security-reviewer', model: 'opus', effort: 'high' })
  }
}

const head = fixup && fixup.head ? fixup.head : fix.head
const cut = (s, n) => (s && s.length > n ? s.slice(0, n) + ' […]' : s)
return {
  key: A.key,
  lane: A.lane,
  branch: A.branch,
  start: base,
  fix_head: fix.head,
  head,
  outcomes: fix.outcomes.map(o => ({ id: o.id, outcome: o.outcome, commits: o.commits, notes: cut(o.notes, 700) })),
  behaviour_changes: cut(fix.behaviour_changes, 2500),
  open_items: fix.open_items.map(s => cut(s, 500)),
  doc_changes: fix.doc_changes_needed.length,
  security_review: sec ? { verdict: cut(sec.verdict, 1800), blocking: sec.blocking.map(b => ({ title: b.title, file: b.file })), nonblocking: sec.nonblocking.map(n => n.title), requested_checks: sec.requested_checks.map(s => cut(s, 300)) } : 'MISSING: the reviewer returned nothing',
  qa: qa ? { verdict: cut(qa.verdict, 1200), not_proven: qa.commits.filter(c => c.fails_without_fix !== 'yes' && c.fails_without_fix !== 'not-product-code').map(c => `${c.commit.slice(0, 8)}: ${c.fails_without_fix}: ${cut(c.notes, 200)}`), blocking: qa.blocking.map(b => ({ title: b.title, file: b.file })), nonblocking: qa.nonblocking.map(n => n.title), tree_clean: qa.tree_clean } : 'MISSING: the refuter returned nothing',
  fixup: fixup ? { head: fixup.head, outcomes: fixup.outcomes.map(o => ({ id: cut(o.id, 160), outcome: o.outcome, commits: o.commits, notes: cut(o.notes, 400) })), open_items: fixup.open_items.map(s => cut(s, 400)), doc_changes: fixup.doc_changes_needed.length } : (blocking.length ? 'MISSING: blocking findings and no follow-up result' : null),
  recheck: recheck ? { verdict: cut(recheck.verdict, 1500), blocking: recheck.blocking, nonblocking: recheck.nonblocking.map(n => n.title) } : null,
  unresolved: blocking.length > 0 && (!fixup || !recheck || recheck.blocking.length > 0),
}
