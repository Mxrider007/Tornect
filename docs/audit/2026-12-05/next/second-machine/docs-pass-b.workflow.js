export const meta = {
  name: 'tornect-docs-pass-b',
  description: 'Bring the project documents and the release documents of v0.1.0-slice.3 up to date for fix groups that were merged: one writer in a documentation worktree, then two independent readers who try to refute what was written, then corrections',
  phases: [
    { title: 'Write', detail: 'one writer applies the document changes the groups asked for', model: 'opus' },
    { title: 'Check', detail: 'an evidence reader and a consistency reader, at the same time', model: 'opus' },
    { title: 'Correct', detail: 'the writer answers what the readers block', model: 'opus' },
  ],
}

const A = args
const MAIN = '/home/mx/Tornect'
const WT = A.worktree
const T = `${MAIN}/target/tools`
const TODAY = A.today
const GROUPS = A.groups.join(', ')
const CHANGES = A.groups.map(g => `${MAIN}/target/tmp/doc-changes/${g}.md`).join('\n  ')

const RULES = `WHERE AND HOW YOU WORK (binding; this overrides your charter where they differ):
- Your tree is the git worktree ${WT} (branch ${A.branch}), which starts at commit ${A.base} of main. Everything you read or edit is under that directory: absolute paths that start with ${WT}/, and every shell command starts with "cd ${WT} &&". Never read code from and never write to the main checkout (${MAIN} outside target/) or a lane worktree (${MAIN}/target/wt/lane-*): other states of the code live there, and writers are changing them right now. The only places outside your tree you may read are named in this prompt; the only one you may write is ${MAIN}/target/tmp/doc-changes/release-docs-open.md.
- You change documents only: docs/, packaging/release/README-release.md, packaging/release/NOTES-v0.1.0-slice.3.md (the template of the beta's notes), packaging/pt/SOURCES.md, TORNECT_PLAN.md, and README.md only where a group's change or a comment of the release documents names a sentence of it. Never code, never Cargo files, never .github/, never CLAUDE.md or docs/notes/CONTINUATION.md (the orchestrator writes those), and never the notes of slice.1 or slice.2 (they are the record of those releases).${A.xtaskTest ? ' One exception to "never code": ' + A.xtaskTest : ''}
- The first rule of this project's documents: they say what was done and seen, and nothing more. "VERIFIED" means somebody ran it and the output is on record; a thing that was read but not run is "read", a thing nobody ran is "NOT RUN" or stays NEEDS-DEVICE(<os>) with an exact recipe; a finding its author reports as "partly" or "not-fixed" is written as that. Never upgrade anything, never round a count, never write a result you cannot point to in the result file. Where an author's proposed text claims more than that author's own checks show, write the smaller claim and say so in your result.
- Write as the documents around your change are written: plain words, full sentences, dates as ${TODAY}, the build machine as "the build VM" (never its host name; never the owner's name or an e-mail address), no tool, vendor or model names. Keep each document's own conventions (the decisions table's columns and its "amends"/"follows" wording, the ledger's row form and its VERIFIED / CI / NEEDS-DEVICE(os) / OPEN words, the audit README's "Where it stands" wording). Read the last rows of a table before you add one.
- docs/PLAN.md and TORNECT_PLAN.md are the same file kept twice: make every plan change in both, identically. "cmp ${WT}/docs/PLAN.md ${WT}/TORNECT_PLAN.md" must print nothing when you finish (the gate checks it).
- New decisions are numbered from ${A.decisionsFrom} upward, in the order of the groups below, one row per decision that was really made (a change of a limit, a default, a rule, a wire or on-disk meaning, something that amends an earlier decision or a plan section). Where a row amends an earlier decision, say so in the new row's title and add the short "Amended ${TODAY}: see M1-<n>" note to the earlier row, the way existing rows do it. A call that the orchestrator made for the owner and that the owner has not confirmed is written as that: "stands unless the owner says otherwise".
- Commits: small conventional documentation commits ("docs: ...", "docs(plan): ...", "docs(audit): ..."), one per document family, each leaving the tree consistent (the two plan files always in one commit). NO trailer of any kind and no tool, vendor or model name in a message. "git add" by path only. Commit with: TORNECT_SKIP_HOOKS=1 git commit -m "<subject>" -m "<body>". After your first commit "git log -1 --format='%an <%ae>'" must print "Mxrider007 <34582896+Mxrider007@users.noreply.github.com>"; if not, stop and say so. Never push, tag, merge, rebase, switch branches, stash, or change git config.
- The check that the documents still pass the project's own tests: "cd ${WT} && ${T}/cg test -p xtask" (xtask's tests read the documents: the plan's two copies, the release documents' download location, the notes files; this tree's target directory is empty, so the first run builds xtask, a few minutes; a command that prints nothing for minutes is waiting for a build slot: never kill it). Run it once at the end and give its last lines. Do not run "cargo xtask" or any other build.${A.xtaskTest ? ' If you changed a test of xtask, also run "cd ' + WT + ' && ' + T + '/cg clippy -p xtask --all-targets -- -D warnings" and "cd ' + WT + ' && cargo fmt --all -- --check", and give their last lines.' : ''}
- Report only what you did. A change you did not make is listed with its reason.`

const SOURCES = `WHAT THIS PASS COVERS: the fix groups ${GROUPS}, which are merged on main (${A.mergeNote}).
- What each author asked the documents to say, word for word, one file per group (outside your tree; reading them is allowed):
  ${CHANGES}
- Every agent's full result for these groups, in your tree: docs/audit/2026-12-05/results/second-round.json (a JSON object; results."fix:<group>" is the author: outcomes, behaviour_changes, checks with their real output, open_items; "review:<group>" the security reviewer; "refute:<group>" the second check that took each fix away; "fixup:<group>" and "recheck:<group>" where the reviews blocked something). It is large: print the entries you need with python3 or jq. The reviewers' notes also name document changes the authors forgot (search their nonblocking notes for "doc", "PLAN", "decision", "DEPENDENCIES", "VERIFICATION"): those count too.
- The code as merged is in your tree: check a sentence against it before you write it (git -C ${WT} log --oneline ${A.rangeNote}).
${A.extra ? '\nFROM THE ORCHESTRATOR:\n' + A.extra + '\n' : ''}`

const WRITERESULT = {
  type: 'object',
  properties: {
    head: { type: 'string', description: 'git rev-parse HEAD of the documentation branch when you finished' },
    commits: { type: 'array', items: { type: 'string' } },
    documents: { type: 'array', items: { type: 'object', properties: { file: { type: 'string' }, what_changed: { type: 'string' } }, required: ['file', 'what_changed'] } },
    decisions: { type: 'array', items: { type: 'object', properties: { number: { type: 'string' }, title: { type: 'string' }, amends: { type: 'string' } }, required: ['number', 'title', 'amends'] } },
    not_applied: { type: 'array', items: { type: 'object', properties: { change: { type: 'string' }, why: { type: 'string' } }, required: ['change', 'why'] } },
    smaller_claims: { type: 'array', items: { type: 'string' }, description: 'where you wrote less than an author proposed, and why' },
    checks: { type: 'array', items: { type: 'object', properties: { command: { type: 'string' }, result: { type: 'string' } }, required: ['command', 'result'] } },
    open_questions: { type: 'array', items: { type: 'string' } },
  },
  required: ['head', 'commits', 'documents', 'decisions', 'not_applied', 'smaller_claims', 'checks', 'open_questions'],
}
const CORRECTION = { type: 'object', properties: { file: { type: 'string' }, where: { type: 'string' }, wrong: { type: 'string' }, evidence: { type: 'string' }, correct: { type: 'string' } }, required: ['file', 'where', 'wrong', 'evidence', 'correct'] }
const CHECKRESULT = {
  type: 'object',
  properties: {
    verdict: { type: 'string' },
    blocking: { type: 'array', items: CORRECTION },
    notes: { type: 'array', items: CORRECTION },
    read: { type: 'string' },
    not_read: { type: 'string' },
  },
  required: ['verdict', 'blocking', 'notes', 'read', 'not_read'],
}

function writePrompt() {
  return `You bring the documents of Tornect (a remote-desktop program in Rust; read CLAUDE.md in your tree first, its repository map names every document) up to date for fix groups that were merged today, ${TODAY}, ahead of the beta v0.1.0-slice.3. Two independent readers will afterwards try to refute every sentence you add against the agents' results and the code, so write nothing you cannot point to.

${SOURCES}
THE DOCUMENTS, and what each needs:
1. docs/PLAN.md and TORNECT_PLAN.md (both, identically): every plan change the authors and reviewers name (the sections are named in the doc-changes files: §B.3, §B.8.4.6, §B.8.13, §B.8.16 and others).
2. docs/notes/decisions.md: the new rows and the amendments of earlier rows.
3. docs/VERIFICATION.md: read how the section for 2026-12-05/06 is built, then add this work to it in the same form: per group, what was fixed and the test that failed before the fix (by name), the whole-suite count and the Windows lint as each lane ran them on its own head (they are in the results' checks: quote them exactly, with the commit they ran on), what the security review and the second check concluded, every NEEDS-DEVICE row the authors give (with its recipe, exactly), and what was not run. Leave a row "The gate on the merge (${A.base})" with the words "TO BE FILLED BY THE ORCHESTRATOR" as its result: the gate is running while you write.
4. docs/audit/2026-12-05/README.md: the paragraph and the rows that say where findings stand (the security review's three medium findings and its lows; supply-chain-release-5, -2 and -7; any other finding these groups closed or partly closed), the "In short" counts recounted from the table itself (say how you counted), and the table "What is in this folder" (the results folder now also holds second-round.json and dependency-review.json; next/second-machine/ exists).
5. docs/RELEASING.md, docs/research/ci.md, packaging/pt/SOURCES.md, docs/DEPENDENCIES.md (the tracing-appender row, which a reviewer found stale), packaging/release/README-release.md: what the doc-changes files and the reviewers' notes name. Where two authors give text for the same place (the first author of release-tooling and the author of its follow-ups both wrote a sentence for step 2 of docs/RELEASING.md), write one text that says what the code does now.
6. The release documents of the beta exist now: packaging/release/NOTES-v0.1.0-slice.3.md (the template of the release notes, with @@…@@ markers that the release run fills: leave every such marker as it is) and packaging/release/README-release.md (the guide inside both zips, with its section "Testing between two computers"). Both were written for main at ${A.notesBase}, before your groups were merged. Read both in full first. Every sentence that one of your groups changes carries, right after it, an HTML comment "<!-- @@TODO-GROUPS@@ <group>, item <n>: <what changes> -->"; the list of all of them is ${MAIN}/target/tmp/doc-changes/release-docs-open.md (outside your tree), and "grep -n '<!-- @@TODO-GROUPS@@' packaging/release/*.md" finds them. For each comment that names one of YOUR groups (${GROUPS}): rewrite the sentence before it so that it says what the merged code does (open the code; the comment is a hint written before the group was finished, not a source), then remove the comment. Leave the comments of groups that are not in this pass exactly as they are. Then bring the notes up to these groups everywhere else: "What is new since slice.2" (what a tester will meet; files on disk and the wire where one side still runs slice.2), "What works live" and "Not verified" (only what was run, where; every NEEDS-DEVICE row a group adds), "Known limitations" (every limit the groups' reviewers left open, and every finding a group closed only partly, said as partly), "Security reviews" (one line per group: what its review and its second check covered and concluded; take out of "Not reviewed" what these reviews read), the audit counts if a finding's status changed (recount from the audit README's table and say how), and the template comment's first lines (which groups are still pending). Every sentence an author or reviewer of your groups wants in the notes is in the doc-changes files and the results: each ends up in the notes, or in your not_applied list with the reason. Keep ${MAIN}/target/tmp/doc-changes/release-docs-open.md in step: take out the rows of the comments you removed, and say at its top which groups are still pending.

${RULES}

Return the structured result.`
}

function evidencePrompt(w) {
  return `You are an independent reader of documentation that was just written for Tornect (a remote-desktop program in Rust), in the git worktree ${WT} (branch ${A.branch}): the commits ${A.docBase}..${w.head}. Your task is to REFUTE it on evidence: find every sentence in that diff that claims more than was done. Today is ${TODAY}; these documents are what the project's owner and the testers of the beta v0.1.0-slice.3 will rely on, and the project's rule is that a failure is never reported as a pass.

${SOURCES}
What the writer reports:
${JSON.stringify(w, null, 1)}

How: read the diff (git -C ${WT} diff ${A.docBase} ${w.head} -- docs packaging TORNECT_PLAN.md README.md; file by file for the large ones). The release documents (packaging/release/NOTES-v0.1.0-slice.3.md and README-release.md) go to the public release page and into the zips: every sentence the writer changed there, and every @@TODO-GROUPS@@ comment it removed, is checked against the merged code (does the program print these words, take this option, apply this limit?); a comment of a group in this pass that is still there, or a comment of another group that is gone, is a finding; so is a @@…@@ release marker that was filled or removed. For each added or changed claim, find its source in second-round.json (the author's checks and outcomes, the reviewers' verdicts and notes) or in the code of the tree, and compare: a "VERIFIED" for something no agent ran; a test name that does not exist in the tree (grep for it); a count or a commit hash that differs from the result; a finding written as fixed whose outcome is "partly" or "not-fixed" or whose reviewer left it open; a limit, a default or a behaviour stated differently from the code (open the code); something a reviewer listed as open or not run that the documents now pass over; a NEEDS-DEVICE recipe that names a command, an option or a file that does not exist (check the command line's definitions in apps/tornect/src/main.rs); a sentence from a doc-changes file that the code has since outgrown (the follow-up fixes changed what the first authors described). Also the other way round: a doc change an author or reviewer asked for that is neither in the diff nor in the writer's not_applied list.

Read-only: change nothing in the tree, run no build. Blocking means: the sentence is wrong or unsupported and must be corrected before these documents are published; give the file, the place, what is wrong, your evidence (the result entry or file and line) and the text you would accept. Everything else is a note. Say what you read and what you did not.

Never read the main checkout (${MAIN} outside target/) or the lane worktrees; never write this machine's host name, the owner's name or an e-mail address anywhere.`
}

function consistencyPrompt(w) {
  return `You are an independent reader of documentation that was just written for Tornect (a remote-desktop program in Rust), in the git worktree ${WT} (branch ${A.branch}): the commits ${A.docBase}..${w.head}. Your task is to REFUTE that the documents are consistent: with one another, with the plan, and with the code. Today is ${TODAY}.

${SOURCES}
What the writer reports:
${JSON.stringify(w, null, 1)}

Check, at least: (1) "cmp ${WT}/docs/PLAN.md ${WT}/TORNECT_PLAN.md" prints nothing. (2) The decisions: the new numbers start at ${A.decisionsFrom}, are unique and in order; each row has every column filled in the table's form; each "amends" points at a row or plan section that says what the new row claims it says, and the amended row carries its note; no new row contradicts an earlier decision without saying that it amends it; a call the owner has not confirmed is marked as such. (3) Each plan change says what the code in the tree does (open the code for every changed plan sentence: limits, codes, the order of steps) and does not leave a neighbouring sentence of the plan saying the opposite (read the whole subsection around each change). (4) The same fact is told the same way everywhere it is told: the ledger, the audit README, the decisions, RELEASING.md, the README of the release zip (numbers, names of tests, names of commands, dates). (5) Every path, file name, section and step number the new text refers to exists (ls, grep). (6) The audit README's counts add up to its table. (7) The release documents: the notes and the zipped README tell each changed fact the same way as the ledger and the decisions; ${MAIN}/target/tmp/doc-changes/release-docs-open.md lists exactly the @@TODO-GROUPS@@ comments that are still in the two files (compare with grep); the template comment at the top of the notes names the groups still pending; xtask's tests that read the release documents still hold (read them in xtask/src). Nothing names the build machine's host name, the owner or an e-mail address; the build machine is "the build VM"; no tool, vendor or model is named. (8) The documents' own tests: the writer's "cg test -p xtask" result; do not run builds yourself. (9) Step numbering and cross-references in docs/RELEASING.md still hold after the insertions.

Read-only: change nothing in the tree. Blocking means: a contradiction or a broken reference that must be corrected before these documents are published; give the file, the place, what is wrong, your evidence and the text you would accept. Everything else is a note. Say what you read and what you did not.

Never read the main checkout (${MAIN} outside target/) or the lane worktrees; never write this machine's host name, the owner's name or an e-mail address anywhere.`
}

function correctPrompt(w, blocking, notes) {
  return `Two independent readers went through the documentation you or a colleague just wrote for Tornect in the git worktree ${WT} (branch ${A.branch}, the commits ${A.docBase}..${w.head}) and found sentences that are wrong, unsupported or inconsistent. Correct each one, or, where a reader is wrong, say exactly why with the evidence and leave the text. Today is ${TODAY}.

${SOURCES}
WHAT MUST BE CORRECTED:
${JSON.stringify(blocking, null, 1)}

ALSO NOTED (take those that are clearly right; leave the others and say which and why):
${JSON.stringify(notes, null, 1)}

${RULES}

Make the corrections as one or a few new commits ("docs: ..."), never by amending or rebasing. In the structured result: "documents" lists each correction made, "not_applied" each finding you did not act on and why.`
}

async function run(prompt, opts) {
  try { return await agent(prompt, opts) } catch (e) { log(`${opts.label}: ${String(e).slice(0, 300)}`); return null }
}

phase('Write')
const w = await run(writePrompt(), { label: `write:${A.pass}`, phase: 'Write', schema: WRITERESULT, agentType: 'qa-engineer', model: 'opus', effort: 'high' })
if (!w) return { pass: A.pass, error: 'the writer returned nothing: look at the worktree (git status, git log) first' }
log(`${A.pass}: ${w.commits.length} commit(s), ${w.decisions.length} decision row(s), ${w.not_applied.length} change(s) not applied`)

phase('Check')
const checks = await parallel([
  () => run(evidencePrompt(w), { label: `evidence:${A.pass}`, phase: 'Check', schema: CHECKRESULT, agentType: 'security-reviewer', model: 'opus', effort: 'high' }),
  () => run(consistencyPrompt(w), { label: `consistency:${A.pass}`, phase: 'Check', schema: CHECKRESULT, agentType: 'architect', model: 'opus', effort: 'high' }),
])
const blocking = []
const notes = []
const names = ['the evidence reader', 'the consistency reader']
checks.forEach((c, i) => {
  if (!c) return
  for (const b of c.blocking) blocking.push({ from: names[i], ...b })
  for (const n of c.notes) notes.push({ from: names[i], ...n })
})
log(`${A.pass}: evidence reader ${checks[0] ? checks[0].blocking.length + ' blocking' : 'MISSING'}, consistency reader ${checks[1] ? checks[1].blocking.length + ' blocking' : 'MISSING'}`)

let fix = null
if (blocking.length || notes.length) {
  phase('Correct')
  fix = await run(correctPrompt(w, blocking, notes), { label: `correct:${A.pass}`, phase: 'Correct', schema: WRITERESULT, agentType: 'qa-engineer', model: 'opus', effort: 'high' })
}

const cut = (s, n) => (s && s.length > n ? s.slice(0, n) + ' […]' : s)
return {
  pass: A.pass,
  head: fix && fix.head ? fix.head : w.head,
  written: { head: w.head, commits: w.commits, documents: w.documents.map(d => `${d.file}: ${cut(d.what_changed, 300)}`), decisions: w.decisions, not_applied: w.not_applied.map(n => `${cut(n.change, 200)} — ${cut(n.why, 200)}`), smaller_claims: w.smaller_claims.map(s => cut(s, 300)), checks: w.checks.map(c => `${cut(c.command, 120)} -> ${cut(c.result, 200)}`), open_questions: w.open_questions.map(s => cut(s, 300)) },
  evidence: checks[0] ? { verdict: cut(checks[0].verdict, 900), blocking: checks[0].blocking.map(b => `${b.file} (${cut(b.where, 80)}): ${cut(b.wrong, 300)}`), notes: checks[0].notes.length, not_read: cut(checks[0].not_read, 400) } : 'MISSING',
  consistency: checks[1] ? { verdict: cut(checks[1].verdict, 900), blocking: checks[1].blocking.map(b => `${b.file} (${cut(b.where, 80)}): ${cut(b.wrong, 300)}`), notes: checks[1].notes.length, not_read: cut(checks[1].not_read, 400) } : 'MISSING',
  corrections: fix ? { head: fix.head, commits: fix.commits, made: fix.documents.map(d => `${d.file}: ${cut(d.what_changed, 250)}`), not_applied: fix.not_applied.map(n => `${cut(n.change, 200)} — ${cut(n.why, 250)}`) } : (blocking.length ? 'MISSING: blocking corrections and no result' : null),
}
