export const meta = {
  name: 'tornect-notes-page-limit',
  description: 'Make the notes of v0.1.0-slice.3 fit a GitHub release page (125,000 characters): move the long section into a committed file, leave a summary that says nothing more, add the size test; then two readers try to refute it; then corrections',
  phases: [
    { title: 'Write', detail: 'one writer moves the text and writes the summary and the test', model: 'opus' },
    { title: 'Check', detail: 'an evidence reader and a consistency reader, at the same time', model: 'opus' },
    { title: 'Correct', detail: 'the writer answers what the readers block', model: 'opus' },
    { title: 'Recheck', detail: 'one reader checks the corrections', model: 'opus' },
  ],
}

const A = args
const MAIN = '/home/mx/Tornect'
const WT = A.worktree
const T = `${MAIN}/target/tools`
const TODAY = A.today
const NOTES = 'packaging/release/NOTES-v0.1.0-slice.3.md'
const CHANGES = 'packaging/release/NOTES-v0.1.0-slice.3-changes.md'
const LINK = 'https://github.com/Mxrider007/Tornect/blob/v0.1.0-slice.3/packaging/release/NOTES-v0.1.0-slice.3-changes.md'

const RULES = `WHERE AND HOW YOU WORK (binding; this overrides your charter where they differ):
- Your tree is the git worktree ${WT} (branch ${A.branch}), which starts at commit ${A.base} of main. Everything you read or edit is under that directory: absolute paths that start with ${WT}/, and every shell command starts with "cd ${WT} &&". Never read code from and never write to the main checkout (${MAIN} outside target/) or a lane worktree (${MAIN}/target/wt/lane-*): other states of the code live there, and writers are changing them right now. Outside your tree you may read only ${MAIN}/target/tmp/notes-whats-new-before.txt and ${MAIN}/target/tmp/notes-doc-commits-before.txt (the two passages as they stood before this pass, saved for comparison).
- You change documents, and the tests of xtask named below; nothing else. Never other code, never Cargo files, never .github/, never CLAUDE.md or docs/notes/CONTINUATION.md, never the notes of slice.1 or slice.2, never packaging/release/README-release.md except a reference that this pass makes wrong.
- The first rule of this project's documents: they say what was done and seen, and nothing more. A summary may say less than the text it summarises, never more and never differently: no new claim, no stronger word ("always", "never", "fixed", "verified") than the full text has for that fact, no count that the full text does not hold.
- Write as the documents around your change are written: plain words, full sentences, dates as ${TODAY}, the build machine as "the build VM" (never its host name; never the owner's name or an e-mail address), no tool, vendor or model names (GitHub is named: it is where the release is published).
- Commits: small conventional documentation commits ("docs(release): ...", "docs: ...", "test(xtask): ..."), each leaving the tree consistent and compiling. NO trailer of any kind and no tool, vendor or model name in a message. "git add" by path only. Commit with: TORNECT_SKIP_HOOKS=1 git commit -m "<subject>" -m "<body>". After your first commit "git log -1 --format='%an <%ae>'" must print "Mxrider007 <34582896+Mxrider007@users.noreply.github.com>"; if not, stop and say so. Never push, tag, merge, rebase, switch branches, stash, or change git config.
- Builds only through the wrapper, in your tree: "cd ${WT} && ${T}/cg test -p xtask", "cd ${WT} && ${T}/cg clippy -p xtask --all-targets -- -D warnings", and "cd ${WT} && cargo fmt --all -- --check". This tree's target directory is empty, so the first run builds xtask (a few minutes), and build slots are shared: a command that prints nothing for minutes is building or waiting for a slot; never kill it. No "cargo xtask", no other build.
- Report only what you did. A change you did not make is listed with its reason.`

const WHY = `WHY THIS PASS EXISTS. The release run publishes a filled copy of ${NOTES} as the release page of v0.1.0-slice.3 (docs/RELEASING.md steps 4a and 6). GitHub rejects a release body longer than 125,000 characters: other projects report the Releases API's answer 422 "body is too long (maximum is 125000 characters)"; this project has not tried it, and the notes of slice.2, as published, hold 63,697 characters. The body of the slice.3 template (everything after its leading template comment) holds 130,697 characters at ${A.base}, BEFORE its 18 kinds of @@NAME@@ markers are filled (about 11,000 characters more, by the orchestrator's estimate) and before the last documentation pass adds the last fix groups (about 4,000 more). So the page cannot be published as it is. Nobody noticed until today, ${TODAY}.

THE DECISION (the orchestrator's call for the owner; it stands unless the owner says otherwise): the release page keeps every section in full except "What is new since slice.2" (35,334 characters), which moves, word for word, into a second committed file, ${CHANGES}; the page keeps a summary of it with a link to that file at the release's tag (${LINK}). The list of documentation-only commit hashes inside the page's "Not reviewed" paragraph (2,412 characters) moves into the same file as an appendix. Nothing is deleted anywhere: every sentence that leaves the page is in the second file, which belongs to the release notes and follows the same rules. The file's name starts with "NOTES-" so that xtask's tests that read every release notes file read it too.`

const WRITE_TASK = `WHAT TO DO, in this order:
1. Create ${CHANGES}. First line: "# Tornect 0.1.0, the pre-release \`v0.1.0-slice.3\` (the beta): what is new since slice.2, in full". Then one short paragraph: this file is part of the release notes of v0.1.0-slice.3; the release page summarises it, because a release page on GitHub holds at most 125,000 characters; like the notes it says what was done and seen and nothing more; the page it belongs to is https://github.com/Mxrider007/Tornect/releases/tag/v0.1.0-slice.3. Then the section "What is new since slice.2" of the notes, moved BYTE FOR BYTE: from its line "## What is new since slice.2" up to, not including, the next line that starts with "## " (the text is saved in ${MAIN}/target/tmp/notes-whats-new-before.txt: your file must contain exactly that text; headings and their levels unchanged). Then an appendix "## The commits since \`v0.1.0-slice.2\` that change only documentation and records", with one sentence saying what the list is and that the page's section "Security reviews" refers to it, and the list moved byte for byte from the notes' paragraph "**Not reviewed:**" (saved in ${MAIN}/target/tmp/notes-doc-commits-before.txt: it starts at "need no security review: \`a141b29d\`" and ends right before "; and the merge commits, which brought their branches in"; your appendix must contain exactly that text). The file holds no @@ marker (the release publishes it as committed).
2. In ${NOTES}, replace the body of "## What is new since slice.2" with a summary of AT MOST 6,000 characters (count it), under the same heading: (a) first, one or two sentences: this section is a summary; the full text, with every change a tester can meet, the dependency updates, the audit and what happens when one computer still runs slice.2, is ${LINK} (write the link out; it works once the tag exists, which is before the page is published); (b) "What you will meet": a list of one-sentence items chosen for the person who runs the two-computer test (one Linux computer, one Windows computer): what that person sees or must do differently from slice.2 (new commands and options, changed defaults and limits such as the punch window, new refusals and their words, what the window and the panic key do now, what a locked Linux host says); (c) the dependency updates and advisories in one short paragraph: which advisories were answered, by id, and that the details are in the full text; (d) the audit of 2026-12-05 in two or three sentences, with its counts exactly as the full text gives them; (e) "When one computer still runs slice.2": the facts a tester needs, each from the full text (what fails or reads differently across versions, what works). Every sentence of the summary must rest on a sentence of the full text that says the same or more; in your result, "summary_sources" lists each summary sentence with the first words of the passage of the full text it rests on. If the full text's own wording is careful about a fact ("partly", "not run", "read, not run", "NEEDS-DEVICE", "on the build VM only"), the summary keeps that care or leaves the fact out.
3. In the notes' paragraph "**Not reviewed:**", replace the moved list (and only it) by a short pointer: the commits since v0.1.0-slice.2 that change only documentation and records need no security review and are listed by hash in the appendix of the second file (${LINK}); keep the words around it so that the sentence still reads, and keep everything else of that paragraph byte for byte: the code commits no review read, the hand-resolved merge 7bd8af2f, bf7d9f44, the commits that change the plan or the decisions (they are NOT part of the moved list and stay on the page), "@@NOT_REVIEWED_LATER@@" and "@@COMMIT@@".
4. Every @@NAME@@ marker of the notes' body stays exactly as it is: before and after your change the body must hold the same markers the same number of times (19 occurrences of 18 names at ${A.base}). The leading template comment: add, in its "Before publishing" list, an item saying that the filled copy must hold fewer than 125,000 characters ("wc -m <notes.md>"; GitHub's limit for a release page, as other projects report it, not tried by this project), that "What is new since slice.2" is a summary whose full text is ${CHANGES}, that a later documentation pass puts what a tester meets into the summary in one sentence and the full text into the second file, and adds later documentation-only commits to the second file's appendix; and correct every line of that comment that this pass makes wrong (it names sections that later passes must bring up to date).
5. xtask's tests, in ${WT}/xtask/src/dist.rs, beside the existing tests of the release documents (read them first: the_release_documents_hold_no_marker_a_release_would_ship, release_notes(), no_release_notes_say_what_this_build_no_longer_does, the_documents_of_this_build_do_not_claim_no_port_forwarding): (i) a new test "the_beta_notes_fit_a_release_page": the body of ${NOTES} after its leading comment (from the first line that starts with "# ") holds at most 108,000 characters (chars().count(), not bytes), so that at least 17,000 remain under GitHub's 125,000 for the filled markers; its message names the count, the budget and the second file; its doc comment says where the limit comes from and that it was not tried here; (ii) the same test, or a second one, checks that the notes contain the link ${LINK} and that ${CHANGES} exists; (iii) extend the_release_documents_hold_no_marker_a_release_would_ship so that ${CHANGES} holds no "@@" at all; (iv) add ${CHANGES} to the explicit file list of the_documents_of_this_build_do_not_claim_no_port_forwarding. release_notes() already reads every NOTES-*.md, so no_release_notes_say_what_this_build_no_longer_does reads the new file: confirm it by reading the code, change nothing there. xtask/src/main.rs's the_release_docs_name_the_download_location keeps its list: the second file does not need the download sentence.
6. docs/RELEASING.md: in step 4a, say that the page holds at most 125,000 characters (GitHub's limit as other projects report the API's answer; not tried here), that "wc -m <notes.md>" must print fewer before step 6, that the template's body is kept at or under 108,000 by the xtask test (name it), and that the section "What is new since slice.2" is a summary whose full text is the committed file ${CHANGES}, linked at the tag; and wherever else that document describes the notes' sections or what step 4a brings up to date, make it true for both files. Keep the step numbers.
7. Every other place in the repository's documents that refers to text which has moved: grep (docs/, packaging/, README.md, TORNECT_PLAN.md stays in step with docs/PLAN.md) for the notes' section and subsection names ("What is new since slice.2", "What you will meet", "Dependency updates and the advisories they answer", "The audit of 2026-12-05" where it means the notes' subsection, "When one computer still runs slice.2") and for phrases such as "the notes' documentation-only list"; where a reference sends a reader to the notes for something that is now only in the second file, name the second file. Do not rewrite history: a ledger row that records what an earlier pass wrote into the notes stays as it is, with at most a short dated addition "(since ${TODAY} in ${CHANGES})" where a reader would otherwise look in the wrong file.
8. docs/VERIFICATION.md: one row for this pass in the section that holds the release documents' rows (read the last rows there first and keep their form): what moved, the counts (the template body before: 130,697 characters; after: your count, with the command that printed it; the summary's count), that the limit was read from other projects' reports of the API's answer and not tried, the names of the xtask tests and their result on your last commit ("cargo test -p xtask" run in the documentation worktree: give the numbers in your result, and write in the row that the documentation pass's report holds them, as the earlier rows of this kind do).
9. docs/notes/decisions.md: one row, ${A.decision}: the release page of v0.1.0-slice.3 summarises what is new and the full text is a committed file beside the template (why; the limit; the budget of 108,000 for the template's body; the orchestrator's call, which stands unless the owner says otherwise; read decision M1-52 and say in the new row's title whether it amends M1-52's item about the notes, with the short "Amended ${TODAY}: see ${A.decision}" note on that row if so).
10. At the end run, and give the real last lines of: "cd ${WT} && ${T}/cg test -p xtask"; "cd ${WT} && ${T}/cg clippy -p xtask --all-targets -- -D warnings"; "cd ${WT} && cargo fmt --all -- --check"; "cmp ${WT}/docs/PLAN.md ${WT}/TORNECT_PLAN.md"; and python3 one-liners that print: the character count of the notes' body after the leading comment; the character count of the new summary section; whether ${CHANGES} contains the saved text of notes-whats-new-before.txt exactly (True/False) and the saved list of notes-doc-commits-before.txt exactly (True/False); the multiset of @@NAME@@ markers of the notes' body before (git show ${A.base}:${NOTES}) and after (they must be equal); and "grep -c '@@' ${CHANGES}" (0).`

const WRITERESULT = {
  type: 'object',
  properties: {
    head: { type: 'string', description: 'git rev-parse HEAD of the documentation branch when you finished' },
    commits: { type: 'array', items: { type: 'string' } },
    documents: { type: 'array', items: { type: 'object', properties: { file: { type: 'string' }, what_changed: { type: 'string' } }, required: ['file', 'what_changed'] } },
    counts: { type: 'object', properties: { notes_body_before: { type: 'string' }, notes_body_after: { type: 'string' }, summary_section: { type: 'string' }, changes_file: { type: 'string' } }, required: ['notes_body_before', 'notes_body_after', 'summary_section', 'changes_file'] },
    summary_sources: { type: 'array', items: { type: 'object', properties: { sentence: { type: 'string' }, rests_on: { type: 'string' } }, required: ['sentence', 'rests_on'] } },
    decisions: { type: 'array', items: { type: 'object', properties: { number: { type: 'string' }, title: { type: 'string' }, amends: { type: 'string' } }, required: ['number', 'title', 'amends'] } },
    not_applied: { type: 'array', items: { type: 'object', properties: { change: { type: 'string' }, why: { type: 'string' } }, required: ['change', 'why'] } },
    checks: { type: 'array', items: { type: 'object', properties: { command: { type: 'string' }, result: { type: 'string' } }, required: ['command', 'result'] } },
    open_questions: { type: 'array', items: { type: 'string' } },
  },
  required: ['head', 'commits', 'documents', 'counts', 'summary_sources', 'decisions', 'not_applied', 'checks', 'open_questions'],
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
  return `You change the release documents of Tornect (a remote-desktop program in Rust; read CLAUDE.md in your tree first, and docs/RELEASING.md in full) so that the notes of the beta v0.1.0-slice.3 fit a release page on GitHub. Today is ${TODAY}. Two independent readers will afterwards try to refute your summary sentence by sentence and check that not one word was lost, so write nothing you cannot point to.

${WHY}

${WRITE_TASK}

${RULES}

Return the structured result.`
}

function evidencePrompt(w) {
  return `You are an independent reader of a change to the release documents of Tornect (a remote-desktop program in Rust), made in the git worktree ${WT} (branch ${A.branch}): the commits ${A.base}..${w.head}. Your task is to REFUTE it on evidence. Today is ${TODAY}. The changed file ${NOTES} becomes the public release page of the beta v0.1.0-slice.3, which the project's owner and testers rely on; the project's rule is that its documents say what was done and seen and nothing more.

${WHY}

What the writer was asked to do:
${WRITE_TASK}

What the writer reports:
${JSON.stringify(w, null, 1)}

Check, with your own commands: (1) Nothing was lost: ${WT}/${CHANGES} contains exactly the text saved in ${MAIN}/target/tmp/notes-whats-new-before.txt and exactly the list saved in ${MAIN}/target/tmp/notes-doc-commits-before.txt (python3: "in"); and "git -C ${WT} diff ${A.base} ${w.head} -- ${NOTES}" removes nothing but the section's old body and that list (read the whole diff of that file: every other removed line is a finding unless it is the template comment's own update). (2) The summary, sentence by sentence, against the full text in ${CHANGES} and, where a sentence states what the program does (a command, an option, a default, a limit, a refusal's words), against the code in the tree (apps/tornect/src/main.rs for the command line; grep for the words): a sentence that says more, or says it more strongly, or differently, than the full text is blocking; so is a count or an advisory id that differs. (3) Omissions: read the full text and decide what a person who runs the two-computer test (one Linux and one Windows computer, both on this version, the Linux one a GNOME desktop) must know from it to stay safe and to succeed; if the summary leaves such a fact out and no other section of the page (read "Things to know first", "Known limitations", "Requirements", "Not verified") carries it, that is blocking; name the fact and where the full text has it. (4) The paragraph "**Not reviewed:**" still names, on the page itself, every commit that changes code and that no review has read, the hand-resolved merge, the commits that change the plan or the decisions, and both markers; the pointer to the appendix says what the appendix holds and no more. (5) The markers: the body of the notes holds the same @@NAME@@ markers the same number of times as at ${A.base}; ${CHANGES} holds none. (6) The character counts the writer reports, counted by you (python3 len() of the text after the leading comment; of the summary section): the budget is 108,000 for the body and 6,000 for the summary. (7) The claim about GitHub's limit is worded as read from other projects' reports and not tried by this project, everywhere it appears (the notes' comment, docs/RELEASING.md, the ledger row, the decision, the test's doc comment). (8) The ledger row and the decision row say what was done, with the right counts and names.

Read-only: change nothing in the tree, run no build. Blocking means: wrong, unsupported, lost or missing in a way that must be corrected before the page is published; give the file, the place, what is wrong, your evidence and the text you would accept. Everything else is a note. Say what you read and what you did not.

Never read the main checkout (${MAIN} outside target/) or the lane worktrees; never write this machine's host name, the owner's name or an e-mail address anywhere.`
}

function consistencyPrompt(w) {
  return `You are an independent reader of a change to the release documents of Tornect (a remote-desktop program in Rust), made in the git worktree ${WT} (branch ${A.branch}): the commits ${A.base}..${w.head}. Your task is to REFUTE that the documents and the tests are consistent with one another after it. Today is ${TODAY}.

${WHY}

What the writer was asked to do:
${WRITE_TASK}

What the writer reports:
${JSON.stringify(w, null, 1)}

Check, at least: (1) The tests in ${WT}/xtask/src/dist.rs: read the new and the changed ones as code: do they test what their names and doc comments say (the body is taken from the right place, characters are counted and not bytes, the budget in the code is the 108,000 the documents name, the link is the exact one, a missing second file fails the test and does not panic with an unhelpful message, the marker check on the second file is "@@" and on the notes still only "@@TODO-GROUPS@@"); would each fail if the thing it guards were broken (say how you know: reason from the code; you run no build); nothing else in xtask/src changed (git diff --stat). The writer's reported results of "cg test -p xtask", clippy and fmt: are they pasted, and green. (2) The link ${LINK}: the path in it is the committed path of the second file; the tag name is the one docs/RELEASING.md's tag form gives; every place that names the file or the link names it identically. (3) The numbers 125,000, 108,000 and 17,000 and the counts are the same everywhere they appear (the test, its message, the notes' comment, docs/RELEASING.md, the ledger row, the decision). (4) docs/RELEASING.md: the step numbers and every cross-reference still hold; step 4a now describes both files; no sentence there still says that the notes hold something that has moved. (5) References across the documents: grep the tree's documents for the moved section and subsection names and for "documentation-only list": does any reference still send a reader to the notes for text that is now only in the second file; did the writer rewrite a historical ledger row beyond a short dated addition. (6) The decision row: its number is ${A.decision}, unique, every column filled in the table's form; if it says it amends an earlier decision, that row says what the new row claims and carries its note; it is marked as the orchestrator's call that stands unless the owner says otherwise. (7) "cmp ${WT}/docs/PLAN.md ${WT}/TORNECT_PLAN.md" prints nothing; the plan was not changed unless a reference required it (then in both copies). (8) The second file reads as a document of its own: its first paragraph says what it is and where the page is; its headings are the moved ones; Markdown that depended on its old surroundings (a "see above", "below", a link to a heading of the notes) is named as a note, with the place, not rewritten by you. (9) Nothing names the build machine's host name, the owner or an e-mail address; no tool, vendor or model is named (GitHub is allowed).

Read-only: change nothing in the tree, run no build. Blocking means: a contradiction, a broken reference or a test that does not test what it says, which must be corrected before these documents are published; give the file, the place, what is wrong, your evidence and the text you would accept. Everything else is a note. Say what you read and what you did not.

Never read the main checkout (${MAIN} outside target/) or the lane worktrees; never write this machine's host name, the owner's name or an e-mail address anywhere.`
}

function correctPrompt(w, blocking, notes) {
  return `Two independent readers went through the change you or a colleague just made to Tornect's release documents in the git worktree ${WT} (branch ${A.branch}, the commits ${A.base}..${w.head}) and found things that are wrong, unsupported, lost or inconsistent. Correct each one, or, where a reader is wrong, say exactly why with the evidence and leave the text. Today is ${TODAY}.

${WHY}

What the pass was asked to do:
${WRITE_TASK}

WHAT MUST BE CORRECTED:
${JSON.stringify(blocking, null, 1)}

ALSO NOTED (take those that are clearly right; leave the others and say which and why):
${JSON.stringify(notes, null, 1)}

${RULES}

Make the corrections as one or a few new commits, never by amending or rebasing. The text moved into ${CHANGES} stays byte for byte as it was moved: a reader's note about a "see above" in it is answered by one added sentence in that file's first paragraph, not by editing the moved text. Run the checks of item 10 again at the end and give their real last lines. In the structured result: "documents" lists each correction made, "not_applied" each finding you did not act on and why; "counts" are the counts after your corrections.`
}

function recheckPrompt(w, c, blocking) {
  return `You are an independent reader for Tornect's release documents (a remote-desktop program in Rust). In the git worktree ${WT} (branch ${A.branch}) a writer changed the notes of the beta v0.1.0-slice.3 so that they fit a release page (commits ${A.base}..${w.head}); two readers blocked the findings below, and the writer answered them in the commits ${w.head}..${c.head}. Your task is to REFUTE that the corrections are right and complete. Today is ${TODAY}.

${WHY}

THE BLOCKING FINDINGS:
${JSON.stringify(blocking, null, 1)}

WHAT THE CORRECTING WRITER REPORTS:
${JSON.stringify(c, null, 1)}

For each finding: read the corrected place in the tree and decide whether it is now right (against the full text in ${CHANGES}, the code where it states behaviour, and the other documents); a finding the writer declined: is the writer's reason sound. Then the invariants again, with your own commands: ${CHANGES} contains exactly the saved text of ${MAIN}/target/tmp/notes-whats-new-before.txt and of ${MAIN}/target/tmp/notes-doc-commits-before.txt; the notes' body holds the same @@NAME@@ markers the same number of times as at ${A.base} (git show ${A.base}:${NOTES}); the body's character count is at most 108,000 and the summary's at most 6,000; "git -C ${WT} diff --stat ${w.head} ${c.head}" touches nothing outside the documents and xtask/src/dist.rs; the writer's last "cg test -p xtask", clippy and fmt results are pasted and green; "cmp ${WT}/docs/PLAN.md ${WT}/TORNECT_PLAN.md" prints nothing. Read-only: change nothing, run no build.

Blocking means it must still be corrected before the page is published. Never read the main checkout (${MAIN} outside target/) or the lane worktrees; never write this machine's host name, the owner's name or an e-mail address anywhere.`
}

async function run(prompt, opts) {
  try { return await agent(prompt, opts) } catch (e) { log(`${opts.label}: ${String(e).slice(0, 300)}`); return null }
}

phase('Write')
const w = await run(writePrompt(), { label: 'write:notes-page-limit', phase: 'Write', schema: WRITERESULT, agentType: 'qa-engineer', model: 'opus', effort: 'high' })
if (!w) return { error: 'the writer returned nothing: look at the worktree (git status, git log) first' }
log(`written: ${w.commits.length} commit(s); body ${w.counts.notes_body_before} -> ${w.counts.notes_body_after}; summary ${w.counts.summary_section}`)

phase('Check')
const checks = await parallel([
  () => run(evidencePrompt(w), { label: 'evidence:notes-page-limit', phase: 'Check', schema: CHECKRESULT, agentType: 'security-reviewer', model: 'opus', effort: 'high' }),
  () => run(consistencyPrompt(w), { label: 'consistency:notes-page-limit', phase: 'Check', schema: CHECKRESULT, agentType: 'architect', model: 'opus', effort: 'high' }),
])
const names = ['the evidence reader', 'the consistency reader']
const blocking = []
const notes = []
const missing = []
checks.forEach((c, i) => {
  if (!c) { missing.push(names[i]); return }
  for (const b of c.blocking) blocking.push({ from: names[i], ...b })
  for (const n of c.notes) notes.push({ from: names[i], ...n })
})
log(`readers: ${blocking.length} blocking, ${notes.length} note(s)${missing.length ? '; MISSING: ' + missing.join(', ') : ''}`)

let c = null
let recheck = null
if (blocking.length || notes.length) {
  phase('Correct')
  c = await run(correctPrompt(w, blocking, notes), { label: 'correct:notes-page-limit', phase: 'Correct', schema: WRITERESULT, agentType: 'qa-engineer', model: 'opus', effort: 'high' })
  if (c && blocking.length) {
    phase('Recheck')
    recheck = await run(recheckPrompt(w, c, blocking), { label: 'recheck:notes-page-limit', phase: 'Recheck', schema: CHECKRESULT, agentType: 'security-reviewer', model: 'opus', effort: 'high' })
  }
}
return { write: w, readers: { evidence: checks[0] || 'MISSING', consistency: checks[1] || 'MISSING' }, blocking, notes, correct: c, recheck, head: (c && c.head) || w.head }
