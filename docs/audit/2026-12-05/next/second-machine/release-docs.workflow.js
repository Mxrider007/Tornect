export const meta = {
  name: 'tornect-release-docs',
  description: 'Write the release documents of the beta v0.1.0-slice.3 (the notes template, the README inside the zips, the pointers, the waiver decision) in a documentation worktree; three independent readers try to refute them; the writer corrects; one reader checks the corrections',
  phases: [
    { title: 'Write', detail: 'one writer: notes template, zipped README, pointers, xtask lists, the waiver decision', model: 'opus' },
    { title: 'Check', detail: 'an evidence reader, a consistency reader and a tester who follows the documents step by step', model: 'opus' },
    { title: 'Correct', detail: 'the writer answers what the readers block', model: 'opus' },
    { title: 'Recheck', detail: 'the evidence reader reads the corrections', model: 'opus' },
  ],
}

const A = args
const MAIN = '/home/mx/Tornect'
const WT = A.worktree
const T = `${MAIN}/target/tools`
const TODAY = A.today
const PENDING = A.pending.join(', ')
const LATER = A.later.join(', ')

const RULES = `WHERE AND HOW YOU WORK (binding; this overrides your charter where they differ):
- Your tree is the git worktree ${WT} (branch ${A.branch}), which starts at commit ${A.base} of main. Everything you read or edit is under that directory: absolute paths that start with ${WT}/, and every shell command starts with "cd ${WT} &&". Never read code from and never write to the main checkout (${MAIN} outside target/) or a lane worktree (${MAIN}/target/wt/lane-*): other states of the code live there, and writers are changing them right now. The only places outside your tree you may read are named in this prompt; the only one you may write is ${MAIN}/target/tmp/doc-changes/release-docs-open.md.
- What you may change: packaging/release/NOTES-v0.1.0-slice.3.md (new), packaging/release/README-release.md, README.md (only the status block at its top and the paragraph that points to the notes), docs/RELEASING.md, docs/notes/decisions.md, docs/notes/m2-state.md (only the note under blocker 3), docs/VERIFICATION.md, docs/audit/2026-12-05/README.md (only if a sentence there about the release documents becomes wrong), and in xtask/src/main.rs and xtask/src/dist.rs only the tests that list or read the release documents. No other code, no Cargo files, never .github/, never CLAUDE.md or docs/notes/CONTINUATION.md, never the notes of slice.1 or slice.2 (they are the record of those releases). docs/PLAN.md and TORNECT_PLAN.md are the same file kept twice: if you must change the plan, change both identically ("cmp ${WT}/docs/PLAN.md ${WT}/TORNECT_PLAN.md" prints nothing).
- The first rule of this project's documents: they say what was done and seen, and nothing more. "VERIFIED" means somebody ran it and the output is on record; a thing that was read but not run is "read", a thing nobody ran is "NOT RUN" or "not performed" or stays NEEDS-DEVICE(<os>); a finding recorded as "partly" or "not fixed" is written as that. Never upgrade anything, never round a count, never write a result you cannot point to in the ledger (docs/VERIFICATION.md), a result file (docs/audit/2026-12-05/results/*.json) or the code of your tree. A release note that claims a fix names what was checked and where; a fix nobody has run on Windows says so.
- Write for the tester: a person who will download two zips and try Tornect between a Linux computer and a remote Windows computer. Plain words, full sentences, the exact words the program shows (copy them from the code), dates as ${TODAY}, the build machine as "the build VM" (never its host name; never the owner's name or an e-mail address), no tool, vendor or model names for how the work was done (reviews are "an internal security review", agents are "reviewers"). Keep each document's own conventions: read slice.2's notes and the README of the zip in full before you write.
- Commits: small conventional commits ("docs(release): ...", "docs: ...", "test(xtask): ..."), each leaving the tree consistent and compiling (a test that lists a notes file is committed together with or after that file). NO trailer of any kind and no tool, vendor or model name in a message. "git add" by path only. Commit with: TORNECT_SKIP_HOOKS=1 git commit -m "<subject>" -m "<body>". After your first commit "git log -1 --format='%an <%ae>'" must print "Mxrider007 <34582896+Mxrider007@users.noreply.github.com>"; if not, stop and say so. Never push, tag, merge, rebase, switch branches, stash, or change git config.
- Builds: only through the wrapper, and only these: "cd ${WT} && ${T}/cg test -p xtask" (xtask's tests read the documents; the first run builds xtask, a few minutes; a command that prints nothing for minutes is waiting for a build slot: never kill it), "cd ${WT} && ${T}/cg clippy -p xtask --all-targets -- -D warnings" and "cd ${WT} && cargo fmt --all -- --check". Run all three at the end and give their last lines. Never run a bare "cargo build/test/check/clippy" (it would build into your tree and take memory the other builds need), never "cargo xtask" (dist, verify), never anything that talks to the network.
- Report only what you did. A change you did not make is listed with its reason.`

const SOURCES = `THE STATE: main is at ${A.base}. Since the published pre-release v0.1.0-slice.2 (tag v0.1.0-slice.2, 2026-12-01) main holds: the dependency updates and CVE work of 2026-12-05/06, the first round of fixes of the internal audit of 2026-12-05 (docs/audit/2026-12-05/), the three follow-up groups of that round's security review, and the fix groups release-tooling, release-tooling-2, r2-windows, portal-token and r2-host-cli-3, each written, then read by a hostile security reviewer and a second reviewer who took every fix away to see its test fail, then corrected. The beta v0.1.0-slice.3 will be built from main after more groups are merged:
- STILL IN WORK, expected in the beta, NOT in your tree: ${PENDING}. A later documentation pass adds them to the documents you write. Their briefs say what they will change (readable, outside your tree): ${MAIN}/target/tmp/briefs/<group>.md.
- NOT STARTED, expected after the beta: ${LATER} (briefs in the same folder). What they would fix stays a known limitation of the beta.
YOUR SOURCES (read before writing; all in your tree unless a full path is given):
- docs/RELEASING.md: the rules a release must meet (items 3, 4, 8 and 9 bind the notes) and step 4a, which names the markers the release run fills.
- packaging/release/NOTES-v0.1.0-slice.2.md: the published notes of the last pre-release, the model for the new ones (structure, tone, how evidence and limits are told).
- packaging/release/README-release.md: the guide inside both zips, as it stands.
- docs/notes/CONTINUATION.md, section "NEXT, in order", items 4 to 6, and the sections "STILL OPEN / UNTESTED" and "PENDING OWNER ACTIONS": what the release documents owe the tester, and the plan of the two-machine test the tester will follow.
- ${MAIN}/target/tmp/doc-changes/release-notes-pending.md: every sentence the authors and reviewers of the merged fix groups asked the notes to carry, grouped by group, with sources. Each must end up in the notes, or in your list of what you left out and why.
- docs/audit/2026-12-05/README.md: every audit finding and where it stands; the notes must carry every finding marked "to disclose" or "put off", and say of the fixed ones what kind of evidence there is.
- docs/audit/2026-12-05/results/*.json (dependency-updates.json, audit-fixes.json, integration.json, second-round.json, dependency-review.json): what each agent did, ran and left open (large: print the entries you need with python3 or jq).
- docs/VERIFICATION.md: the ledger. The section for 2026-12-05 and later is the evidence for everything since slice.2; earlier sections for what slice.2's notes already told.
- docs/notes/decisions.md: M1-95 and M1-96 (the waivers slice.2 was published under), M1-97 onward (this work's decisions).
- docs/DEPENDENCIES.md and deny.toml: the dependency versions and the advisories that are ignored, with reasons.
- docs/research/windows-unsigned-download.md and docs/research/windows-beta-fixes.md: sourced notes on what Windows does with an unsigned downloaded program (SmartScreen, Smart App Control, the zip's mark of the web), on sleep and lock, on Remote Desktop sessions. Windows facts come from these notes, never from memory; where a note says "not verified", say so or leave the claim out.
- The code in your tree is the truth about what the program does and says: the command line in apps/tornect/src/main.rs, the window's words under apps/tornect/src/ui/, doctor's lines, the limits in crates/tornect-signal and crates/tornect-core. Check a sentence against it before you write it.
${A.extra ? '\nFROM THE ORCHESTRATOR (facts that are in no file of your tree):\n' + A.extra + '\n' : ''}`

const WRITERESULT = {
  type: 'object',
  properties: {
    head: { type: 'string', description: 'git rev-parse HEAD of the documentation branch when you finished' },
    commits: { type: 'array', items: { type: 'string' } },
    documents: { type: 'array', items: { type: 'object', properties: { file: { type: 'string' }, what_changed: { type: 'string' } }, required: ['file', 'what_changed'] } },
    markers: { type: 'array', items: { type: 'object', properties: { marker: { type: 'string' }, filled_with: { type: 'string' } }, required: ['marker', 'filled_with'] }, description: 'every @@…@@ marker of the notes template and what the release run fills it with' },
    todo_groups: { type: 'array', items: { type: 'object', properties: { group: { type: 'string' }, where: { type: 'string' }, what_changes: { type: 'string' } }, required: ['group', 'where', 'what_changes'] }, description: 'every place a pending group will change, as also written to release-docs-open.md' },
    decisions: { type: 'array', items: { type: 'object', properties: { number: { type: 'string' }, title: { type: 'string' }, amends: { type: 'string' } }, required: ['number', 'title', 'amends'] } },
    left_out: { type: 'array', items: { type: 'object', properties: { what: { type: 'string' }, why: { type: 'string' } }, required: ['what', 'why'] }, description: 'pending sentences, audit findings or owed items you did not put into a document, and why' },
    smaller_claims: { type: 'array', items: { type: 'string' }, description: 'where you wrote less than a source proposed, and why' },
    checks: { type: 'array', items: { type: 'object', properties: { command: { type: 'string' }, result: { type: 'string' } }, required: ['command', 'result'] } },
    open_questions: { type: 'array', items: { type: 'string' }, description: 'what only the owner or the orchestrator can settle' },
  },
  required: ['head', 'commits', 'documents', 'markers', 'todo_groups', 'decisions', 'left_out', 'smaller_claims', 'checks', 'open_questions'],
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
  return `You write the release documents of Tornect's beta, the pre-release v0.1.0-slice.3 (Tornect is a remote-desktop program in Rust; read CLAUDE.md in your tree first, its repository map names every document). Today is ${TODAY}. The project's owner will download the two zips from GitHub and test Tornect between a Linux computer and a remote Windows computer, guided by these documents; nobody has yet run this program on a Windows desktop or between two machines. Three independent readers will afterwards try to refute every sentence you write, against the ledger, the result files and the code, and one of them will follow your instructions step by step as the tester would. Write nothing you cannot point to.

${SOURCES}
WHAT TO WRITE:
1. packaging/release/NOTES-v0.1.0-slice.3.md, the template of the release notes, modelled on slice.2's (same sections, in the same order, unless a section has nothing to say: What Tornect is; What is new since slice.2; What works live, and how it was checked; Not verified; Requirements; Files and checks; Things to know first; Known limitations; Not in this version; Security reviews).
   - Its first lines are a template comment as slice.2's file has one, with a checklist for the release run. It keeps the markers of docs/RELEASING.md step 4a (@@COMMIT@@, @@SIZE_LINUX@@, @@SIZE_WINDOWS@@, @@SHA256_LINUX@@, @@SHA256_WINDOWS@@, @@NEWEST_VERSIONS_LINUX@@, @@ADVISORY_DB_LINE@@, @@IGNORED_ADVISORIES@@). Everything else that only the release run can know is a marker too, never a guess: the gate's result on the release commit, the continuous-integration run of that commit (Linux, Windows native, the release smoke run), the live checks run with the release's own Linux binary before the tag (the live STUN check; the parts of step B12 the build VM can run; the upgrade check against slice.2's binary; the smoke tests of both zips), the Wine smoke test. Give each new marker a clear name, list it in the template comment with what fills it, and add it to docs/RELEASING.md step 4a.
   - "What is new since slice.2": for the tester first (what they will meet: new refusal sentences, limits, the Windows start-error box, the Remote Desktop notices, the panic key's system hot key, the log file, the Wayland desktop grant, Rotate ID, ...), then the dependency updates and the security advisories they answer (versions from docs/DEPENDENCIES.md and dependency-updates.json; the compiler pin 1.96.1 and why; what deny.toml still ignores and why), then the audit: how many findings, how many fixed, partly fixed, put off, to disclose (count them from the audit README's table and say how you counted), then changes of files on disk and of the wire that matter when one side still runs slice.2 (every "Known issues with older versions" item of the pending file).
   - "What works live" and "Not verified": only what the ledger records, with dates and where it ran. Since slice.2 nothing was run between two machines or on a Windows desktop; the Windows evidence is GitHub's Windows runner (tests) and Wine (start). Say exactly which Windows tests ran where: FROM THE ORCHESTRATOR below has the continuous-integration history. Every NEEDS-DEVICE row that touches what the tester will do belongs in "Not verified", in plain words.
   - The three runs that docs/RELEASING.md item 9 requires and that were not performed (two machines of one local network; the window's check on a real desktop over real Tor with a person at the screen; the background-mode check): the beta is published without them, under the decision you record (point 4). Say so at the top, as slice.2's notes do, and in "Not verified".
   - "Known limitations": slice.2's list brought up to this tree (drop what was fixed, with care: a fix nobody ran on the platform it is for stays a limitation "fixed in code, not yet run on ..."), plus every "Known limits" item of the pending file, plus from CONTINUATION.md NEXT 4: the pairing-code stop-gap (decision M1-101), unattended-auth-2, GHSA-qpgj-64qg-5m4r in lyrebird 0.10.0's DTLS library, onion use through the public obfs4 bridges not proven on 2026-12-05 (Snowflake works end to end), every audit finding "to disclose" or "put off", and what the groups in "NOT STARTED" would have fixed.
   - "Security reviews": what RELEASING.md item 4 asks. The latest reviews are the per-group reviews in second-round.json and dependency-review.json (name what each covered and its verdict in one line), an integration review over the merged whole is planned before the tag (a marker: its verdict and the commits it covered), and the commits no review has read are named by range or hash (documentation-only commits are named as such). Find them with git log on your tree; do not guess.
   - Keep the download-location sentence that xtask's test the_release_docs_name_the_download_location checks, word for word as in slice.2's notes.
   - Wherever a sentence will change when a pending group (${PENDING}) is merged, write it for the tree you have and put an HTML comment right after it: <!-- @@TODO-GROUPS@@ <group>, item <n>: <what changes> -->. The next documentation pass removes every one of them; list each also in ${MAIN}/target/tmp/doc-changes/release-docs-open.md (create it), with the file, the place and what the group changes.
2. packaging/release/README-release.md, the guide inside both zips. Read it in full as the tester would, then bring it up to this tree. It owes the tester (CONTINUATION.md NEXT 4): what Windows does with an unsigned downloaded program and how to start Tornect anyway (SmartScreen, Smart App Control, the mark of the web on the zip and Unblock; only what docs/research/windows-unsigned-download.md supports, with its limits); the Windows firewall's question on the first direct session; a Windows host that sleeps or locks; the Remote Desktop rules (the paragraph a pass already added: check it reads well where it is); the console window titled lyrebird.exe when bridges are used on Windows (premortem-windows-3, not fixed); a GNOME host that must stay unlocked while it shares (until the pending group linux-host-1; mark it with the TODO comment); that granting unattended access on Linux needs polkit's policy file, which only an administrator can install (the exact command, from the zip's polkit/ folder, as the README or the plan gives it); where the log files are on both systems. Its section "What has been tried, and where" stops at September 2026 (slice.2's notes say so): bring it up to the ledger or point to the notes, so that the two documents no longer disagree. Add a short section near the top, "Testing between two computers", that gives the order of a first test in numbered steps with the exact commands and the exact words to expect, from CONTINUATION.md NEXT 6 and the code: check the download; start; tornect doctor on both; the Tornect IDs; ping; the first pairing with the code compared by voice; a session with the test card; the real desktop; the route line and what it means; control, clipboard, chat and files from the window; Stop, the panic key, View only; unattended access last; what to send back when something fails (the log folder, sessions.log, the doctor output, with the warning that these name the other device and addresses).
3. The pointers: README.md's status block and the paragraph that names the notes of the published pre-release and the one being prepared (slice.2 stays the published one until the tag: word it so that it is true both before and after the release is published, or say what the release run must change and add that to the checklist in the template comment); docs/RELEASING.md step 6 ("The next one is ...") and item 9's last sentences (slice.3's waiver); xtask's tests that list the notes files (xtask/src/main.rs and xtask/src/dist.rs: grep for NOTES-v0.1.0-slice.2.md) so that the new notes are held to the same checks.
4. docs/notes/decisions.md: one new row, ${A.decision}: v0.1.0-slice.3 is published with the runs of blocker 3 that need two machines or a person at a real desktop not performed (the same three runs as decisions M1-95 and M1-96 name, to be listed exactly), for this one pre-release, because that publication is what the owner's instruction of 2026-12-05 asks for: the beta is published so that the owner can make exactly that two-machine test. The row says plainly that the instruction is READ as the waiver by the session that prepares the release, that the owner was told, and that it stands unless the owner says otherwise; the m2a and m2 tags and later pre-releases still wait for the runs. The owner's call of 2026-10-31 on the default STUN servers' terms (blocker 1) is carried over because the list is unchanged: say that too, as read, not as newly decided. Add the short dated note under blocker 3 in docs/notes/m2-state.md, as the earlier waivers have one.
5. docs/VERIFICATION.md: rows for the release documents in the form of the rows for slice.2's documents (what was written, checked by which test; the markers OPEN until the release run).

${RULES}

Return the structured result.`
}

function evidencePrompt(w) {
  return `You are an independent reader of the release documents that were just written for Tornect's beta v0.1.0-slice.3 (a remote-desktop program in Rust), in the git worktree ${WT} (branch ${A.branch}): the commits ${A.base}..${w.head}. Your task is to REFUTE them on evidence: find every sentence in that diff that claims more than was done, or that tells the tester something the program does not do. Today is ${TODAY}. These documents go to the public release page and into the zips; the project's rule is that a failure is never reported as a pass and that nothing is upgraded.

${SOURCES}
What the writer reports:
${JSON.stringify(w, null, 1)}

How: read the diff (git -C ${WT} diff ${A.base} ${w.head} --stat, then file by file; the new notes file in full). For each claim find its source and compare: a "works", "verified", "checked" or "fixed" for something the ledger records as NEEDS-DEVICE, OPEN, read-only or not run; a claim about Windows that rests only on Wine or on the cross-lint; a test count, run number, date, version or commit hash that differs from the ledger or the result files; a finding told as fixed whose row in the audit README says partly, put off or to disclose; a limit, a default, a sentence the program is said to print, a command or an option that differs from the code (open the code: the command line's definitions in apps/tornect/src/main.rs, the window's words, the limits); a Windows fact that docs/research/windows-unsigned-download.md or windows-beta-fixes.md does not support or marks unverified; a dependency version or advisory that differs from Cargo.lock, deny.toml or docs/DEPENDENCIES.md; a "security review" described as more than it was, or commits passed over in "the commits no review has read" (check with git log ${'v0.1.0-slice.2'}..${w.head} against the ranges the result files say were reviewed); a marker missing where the text states something only the release run can know. Also the other way round: an item of ${MAIN}/target/tmp/doc-changes/release-notes-pending.md, an audit finding "to disclose" or "put off", or an item CONTINUATION.md NEXT 4 owes, that is neither in the documents nor in the writer's left_out list; a known limitation of slice.2's notes that was dropped although nothing shows it fixed.

Read-only: change nothing in the tree, run no build. Blocking means: the sentence is wrong, unsupported or would mislead the tester and must be corrected before these documents are published; give the file, the place, what is wrong, your evidence (the ledger row, result entry or file and line) and the text you would accept. Everything else is a note. Say what you read and what you did not.

Never read the main checkout (${MAIN} outside target/) or the lane worktrees; never write this machine's host name, the owner's name or an e-mail address anywhere.`
}

function consistencyPrompt(w) {
  return `You are an independent reader of the release documents that were just written for Tornect's beta v0.1.0-slice.3 (a remote-desktop program in Rust), in the git worktree ${WT} (branch ${A.branch}): the commits ${A.base}..${w.head}. Your task is to REFUTE that they are consistent: with the release rules, with one another, with the decisions and the plan, and with the code. Today is ${TODAY}.

${SOURCES}
What the writer reports:
${JSON.stringify(w, null, 1)}

Check, at least: (1) docs/RELEASING.md's rules against the new notes template: item 3 (per platform, what was verified live and what is NEEDS-DEVICE, nothing upgraded), item 4 (the latest security review and the commits no review has read), item 8 (the download-location sentence, word for word; the xtask test covers the new file), item 9 (the three blockers: which is decided, which is run by the release run and has a marker, which is waived by the new decision, and that the notes repeat the waiver). (2) The markers: every @@…@@ in the template is listed in its template comment and in RELEASING.md step 4a with what fills it, and the other way round; no sentence states as fact what a marker should carry; "grep -c '@@TODO-GROUPS@@'" equals the writer's count and each has an entry in ${MAIN}/target/tmp/doc-changes/release-docs-open.md. (3) The new decision row: its number is the next free one, every column is filled in the table's form, it names the three runs exactly as M1-95 and M1-96 do, it says that the owner's instruction is read as the waiver and stands unless the owner says otherwise, and docs/notes/m2-state.md and RELEASING.md item 9 tell the same. (4) The same fact is told the same way in the notes, the zipped README, README.md, the ledger and the decisions (versions, limits, counts, names of commands, the glibc floor, which Windows versions, dates). xtask's tests the_readmes_name_one_glibc_floor, the_release_docs_name_the_download_location and the_documents_of_this_build_do_not_claim_no_port_forwarding must hold for the new file: read them in xtask/src and check by hand that the new notes pass and are listed. (5) Every path, file name, section, step number, command and option the new text refers to exists (ls, grep; the command line in apps/tornect/src/main.rs). (6) The structure follows slice.2's notes, and nothing slice.2's notes told the reader is silently gone: for each bullet of slice.2's "Known limitations", "Not verified" and "Things to know first", find where it went (kept, changed with a reason, or dropped because of a named fix). (7) README.md's pointers are true today, while slice.2 is the published pre-release, and the checklist says what changes at publication. (8) Nothing names the build machine's host name, the owner or an e-mail address; no tool, vendor or model is named as having done the work. (9) cmp ${WT}/docs/PLAN.md ${WT}/TORNECT_PLAN.md prints nothing.

Read-only: change nothing in the tree, run no build. Blocking means: a contradiction, a broken reference or a release rule not met, which must be corrected before these documents are published; give the file, the place, what is wrong, your evidence and the text you would accept. Everything else is a note. Say what you read and what you did not.

Never read the main checkout (${MAIN} outside target/) or the lane worktrees; never write this machine's host name, the owner's name or an e-mail address anywhere.`
}

function testerPrompt(w) {
  return `You are the tester these documents were written for. Tornect (a remote-desktop program in Rust) is about to publish its beta, the pre-release v0.1.0-slice.3, as two zips on GitHub; its owner will test it between a Linux computer (Ubuntu with GNOME on Wayland) and a remote Windows 11 computer that they may reach over Remote Desktop, and has never run it on Windows or between two machines. The documents the tester will follow were just written in the git worktree ${WT} (branch ${A.branch}, the commits ${A.base}..${w.head}): packaging/release/README-release.md (inside both zips) and packaging/release/NOTES-v0.1.0-slice.3.md (the release page). Today is ${TODAY}. Your task is to follow them step by step in your head, on both systems, and find every place where the tester would be stopped, misled or left without the next step.

${SOURCES}
What the writer reports:
${JSON.stringify(w, null, 1)}

How: read README-release.md from its first line to its last, as a person who has just unpacked the zip, first as the Linux user, then as the Windows user; then the notes. At every instruction, check it against the program in your tree: does the command exist with exactly these options (apps/tornect/src/main.rs, the clap definitions and their help texts)? Is the file where the text says it is in the zip (xtask/src/dist.rs stages the zips: read which files go where, per platform)? Are the words the tester is told to expect the words the program prints or shows (grep the code for them)? Is the order possible (nothing used before it was set up; the host started before the viewer connects; pairing before a session; the unattended password set at the host)? What happens at each step if it fails, and does the text say what to look at (doctor, the log folder, sessions.log)? For Windows: unpacking a downloaded zip, the first start of an unsigned program (compare with docs/research/windows-unsigned-download.md: is each sentence supported there, is a needed step missing, is something promised that the note marks unverified?), the firewall's question, starting from Explorer against starting from a command prompt (the program is a window-subsystem program: what does a command print when started from cmd or PowerShell? read apps/tornect/src/main.rs and start_error.rs before you judge), Remote Desktop, sleep and lock, where the logs are. For Linux: the executable bit after unzip, the glibc floor, the desktop's sharing dialog on GNOME, the global-shortcuts portal, polkit's policy file for unattended access. For the two-machine test: is the numbered order complete from the download to "what to send back", and does each step say on which computer it is done?

Also judge length and order: what must the tester read before the first start, and is it at the top?

Read-only: change nothing in the tree, run no build and no program. Blocking means: an instruction that is wrong (a command, option, path or expected text that does not match the code or the zip), a step without which the tester cannot go on, or advice that could harm (for example telling the tester to switch a Windows protection off for good where a narrower step exists). Give the file, the place, what is wrong, your evidence (file and line) and the text you would accept. Everything else (clarity, order, length) is a note. Say what you read and what you did not.

Never read the main checkout (${MAIN} outside target/) or the lane worktrees; never write this machine's host name, the owner's name or an e-mail address anywhere.`
}

function correctPrompt(w, blocking, notes) {
  return `Three independent readers went through the release documents you or a colleague just wrote for Tornect's beta v0.1.0-slice.3 in the git worktree ${WT} (branch ${A.branch}, the commits ${A.base}..${w.head}) and found sentences that are wrong, unsupported, inconsistent, or that would stop the tester. Correct each one, or, where a reader is wrong, say exactly why with the evidence and leave the text. Today is ${TODAY}.

${SOURCES}
WHAT MUST BE CORRECTED:
${JSON.stringify(blocking, null, 1)}

ALSO NOTED (take those that are clearly right; leave the others and say which and why):
${JSON.stringify(notes, null, 1)}

${RULES}

Make the corrections as one or a few new commits, never by amending or rebasing. Keep ${MAIN}/target/tmp/doc-changes/release-docs-open.md in step with the @@TODO-GROUPS@@ comments. In the structured result: "documents" lists each correction made, "left_out" each finding you did not act on and why; "markers" and "todo_groups" give the full lists as they stand now.`
}

function recheckPrompt(w, fix, blocking) {
  return `You are an independent reader. Release documents were written for Tornect's beta v0.1.0-slice.3 in the git worktree ${WT} (branch ${A.branch}); three readers found the problems listed below, and the writer made corrections in the commits ${w.head}..${fix.head}. Your task: for each blocking finding, decide from the tree as it stands at ${fix.head} whether it is closed, and read the correction diff (git -C ${WT} diff ${w.head} ${fix.head}) for anything new that is wrong or unsupported. Today is ${TODAY}.

${SOURCES}
THE BLOCKING FINDINGS:
${JSON.stringify(blocking, null, 1)}

WHAT THE WRITER SAYS IT CORRECTED AND WHAT IT LEFT:
${JSON.stringify({ documents: fix.documents, left_out: fix.left_out }, null, 1)}

Read-only: change nothing, run no build. "blocking" in your result lists only what is still wrong at ${fix.head} (a finding not closed, a finding the writer declined without good evidence, or a new error in the corrections), each with file, place, evidence and the text you would accept. "notes" for the rest. Never read the main checkout (${MAIN} outside target/) or the lane worktrees.`
}

async function run(prompt, opts) {
  try { return await agent(prompt, opts) } catch (e) { log(`${opts.label}: ${String(e).slice(0, 300)}`); return null }
}

phase('Write')
const w = await run(writePrompt(), { label: 'write:release-docs', phase: 'Write', schema: WRITERESULT, agentType: 'qa-engineer', model: 'opus', effort: 'xhigh' })
if (!w) return { error: 'the writer returned nothing: look at the worktree (git status, git log) first' }
log(`release-docs: ${w.commits.length} commit(s), ${w.markers.length} marker(s), ${w.todo_groups.length} place(s) waiting for pending groups, ${w.left_out.length} left out`)

phase('Check')
const checks = await parallel([
  () => run(evidencePrompt(w), { label: 'evidence:release-docs', phase: 'Check', schema: CHECKRESULT, agentType: 'security-reviewer', model: 'opus', effort: 'high' }),
  () => run(consistencyPrompt(w), { label: 'consistency:release-docs', phase: 'Check', schema: CHECKRESULT, agentType: 'architect', model: 'opus', effort: 'high' }),
  () => run(testerPrompt(w), { label: 'tester:release-docs', phase: 'Check', schema: CHECKRESULT, agentType: 'qa-engineer', model: 'opus', effort: 'high' }),
])
const blocking = []
const notes = []
const names = ['the evidence reader', 'the consistency reader', 'the tester']
checks.forEach((c, i) => {
  if (!c) return
  for (const b of c.blocking) blocking.push({ from: names[i], ...b })
  for (const n of c.notes) notes.push({ from: names[i], ...n })
})
log(`release-docs: ${checks.map((c, i) => `${names[i]} ${c ? c.blocking.length + ' blocking' : 'MISSING'}`).join(', ')}`)

let fix = null
let recheck = null
if (blocking.length || notes.length) {
  phase('Correct')
  fix = await run(correctPrompt(w, blocking, notes), { label: 'correct:release-docs', phase: 'Correct', schema: WRITERESULT, agentType: 'qa-engineer', model: 'opus', effort: 'xhigh' })
  if (fix && blocking.length) {
    phase('Recheck')
    recheck = await run(recheckPrompt(w, fix, blocking), { label: 'recheck:release-docs', phase: 'Recheck', schema: CHECKRESULT, agentType: 'security-reviewer', model: 'opus', effort: 'high' })
  }
}

const cut = (s, n) => (s && s.length > n ? s.slice(0, n) + ' […]' : s)
const brief = c => c ? { verdict: cut(c.verdict, 900), blocking: c.blocking.map(b => `${b.file} (${cut(b.where, 80)}): ${cut(b.wrong, 300)}`), notes: c.notes.length, not_read: cut(c.not_read, 400) } : 'MISSING'
const last = fix || w
return {
  head: last.head,
  written: { head: w.head, commits: w.commits, documents: w.documents.map(d => `${d.file}: ${cut(d.what_changed, 300)}`), decisions: w.decisions, checks: w.checks.map(c => `${cut(c.command, 120)} -> ${cut(c.result, 200)}`) },
  markers: last.markers,
  todo_groups: last.todo_groups.map(t => `${t.group}: ${cut(t.where, 100)}: ${cut(t.what_changes, 200)}`),
  left_out: last.left_out.map(n => `${cut(n.what, 200)} — ${cut(n.why, 200)}`),
  smaller_claims: w.smaller_claims.map(s => cut(s, 300)),
  open_questions: (fix ? fix.open_questions : w.open_questions).map(s => cut(s, 400)),
  evidence: brief(checks[0]),
  consistency: brief(checks[1]),
  tester: brief(checks[2]),
  corrections: fix ? { head: fix.head, commits: fix.commits, made: fix.documents.map(d => `${d.file}: ${cut(d.what_changed, 250)}`), left: fix.left_out.map(n => `${cut(n.what, 200)} — ${cut(n.why, 250)}`), checks: fix.checks.map(c => `${cut(c.command, 120)} -> ${cut(c.result, 200)}`) } : (blocking.length ? 'MISSING: blocking corrections and no result' : null),
  recheck: recheck ? { verdict: cut(recheck.verdict, 900), still_blocking: recheck.blocking.map(b => `${b.file} (${cut(b.where, 80)}): ${cut(b.wrong, 400)} => ${cut(b.correct, 300)}`), notes: recheck.notes.length } : (fix && blocking.length ? 'MISSING' : null),
}