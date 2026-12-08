export const meta = {
  name: 'tornect-advisory-bump',
  description: 'Answer a new RustSec advisory against a locked crate: verify it against live sources, update the crate in a lane with its checks and documents, then a hostile review and a second check of the update',
  phases: [
    { title: 'Research', detail: 'the advisory, the fixed releases and their changes, the exposure, any other new advisory', model: 'opus' },
    { title: 'Update', detail: 'the manifest, the lock, the checks, the documents', model: 'opus' },
    { title: 'Review', detail: 'a supply-chain reviewer and a second reader, at the same time', model: 'opus' },
    { title: 'Correct', detail: 'only when a reviewer blocks something', model: 'opus' },
  ],
}

const A = args
const MAIN = '/home/mx/Tornect'
const WT = A.worktree
const T = `${MAIN}/target/tools`
const TODAY = A.today
const DENY = `${T}/cargo-deny-0.20.2-x86_64-unknown-linux-musl/cargo-deny`

const HOUSE = `WHERE AND HOW YOU WORK (binding; this overrides your charter where they differ):
- Your tree is the git worktree ${WT} (branch ${A.branch}), at commit ${A.base} of main. Everything you read or edit is under that directory; every shell command starts with "cd ${WT} &&". Never write to the main checkout (${MAIN} outside target/) or another lane worktree (${MAIN}/target/wt/*): other writers work there right now. Scratch files and logs go under ${MAIN}/target/tmp/logs/ (prefix serde-json-) or ${MAIN}/target/tmp/research/.
- Heavy cargo commands only through the wrapper ${T}/cg (cargo under the build lock, in its own memory scope, with this tree's own target directory): "cd ${WT} && ${T}/cg <cargo arguments>". Several builds share this machine: a command that prints nothing for many minutes is waiting for a build slot; never kill it and never start a bare "cargo build/test/check/clippy/doc". Light commands that do not build (cargo metadata, cargo tree, cargo update, cargo fmt, git, grep) may run directly. The Windows cross-lint is "cd ${WT} && ${T}/winlint". Never run "cargo xtask verify" or "cargo xtask dist" (they take every build slot); the advisory check alone is "cd ${WT} && ${DENY} --offline check advisories" (and "… check" for all four), after "cd ${WT} && ${DENY} fetch" has fetched today's database once.
- Requests to outside services carry a generic client name and nothing about this project, this machine or its owner: curl -s -A 'dependency-version-check/1.0' <url>. Downloaded files go into a new empty directory under ${MAIN}/target/tmp/research/serde-json/ and are data only: never build or run anything downloaded.
- Never write this machine's host name, the owner's name or an e-mail address into a file, a commit or a request. Documents call this machine "the build VM". No tool, vendor or model names for how the work was done.
- Commits (only the agent told to commit): small conventional commits, each compiling, "git add" by path only, NO trailer of any kind and no tool, vendor or model name in a message; commit with TORNECT_SKIP_HOOKS=1 git commit -m "<subject>" -m "<body>"; after the first commit "git log -1 --format='%an <%ae>'" must print "Mxrider007 <34582896+Mxrider007@users.noreply.github.com>", else stop and say so. Never push, tag, merge, rebase, switch branches, stash or change git config.
- The first rule of this project: say what was done and seen, nothing more. Paste real output. A check that was not run is "NOT RUN".`

const FACTS = `WHAT IS KNOWN (from the continuous-integration run of ${TODAY} on this commit and from crates.io, read by the orchestrator; verify, do not trust):
- cargo-deny's advisory check failed there with one error: RUSTSEC-2026-0659, serde_json 1.0.154 (Cargo.lock), "Deserialization of bool in a map key can produce non-UTF-8 error message": deserializing directly from JSON text into a map with a boolean key type is undefined behaviour when a key begins with a non-ASCII character; patched >= 1.0.156, unaffected < 1.0.105; announcement https://github.com/serde-rs/json/issues/1364; advisory dated 2026-12-06; the database was c12b32d91533 of 2026-12-08 08:22:59 UTC. Nothing else was reported.
- crates.io lists serde_json 1.0.155 (2026-12-06 18:51Z), 1.0.156 (2026-12-06 19:34Z) and 1.0.157 (2026-12-07 03:08Z), none yanked, each rust-version 1.71. The workspace pins serde_json = "1.0.154" (Cargo.toml) and locks 1.0.154; its dependents in the lock are tor-dirmgr and tor-persist 0.49.0, tracing-subscriber 0.3.23, tornect-core and the app.
- The database on the build VM's disk is still the one of 2026-12-04, so the local check does not see the advisory until the database is fetched.
- Rust is pinned to 1.96.1 (rust-toolchain.toml), rust-version 1.95. docs/DEPENDENCIES.md has the row for serde / serde_json; docs/research/update-2026-12-*.md are the notes of the dependency updates of 2026-12-05, the model for a research note; docs/notes/decisions.md M1-97 onward and docs/VERIFICATION.md's section for 2026-12-05 and later show how a dependency update is recorded.`

const RESEARCH = {
  type: 'object',
  properties: {
    advisory: { type: 'string', description: 'what the advisory says, from its source, with the URL and the date read' },
    other_new_advisories: { type: 'array', items: { type: 'string' }, description: 'every other advisory or yanked crate that the fresh database reports against this lock; empty if none' },
    deny_output: { type: 'string', description: 'the real last lines of the advisory check against the fresh database, before any change' },
    releases: { type: 'array', items: { type: 'object', properties: { version: { type: 'string' }, published: { type: 'string' }, checksum: { type: 'string' }, yanked: { type: 'boolean' }, changes: { type: 'string' } }, required: ['version', 'published', 'checksum', 'yanked', 'changes'] } },
    recommended: { type: 'string', description: 'the version to take and why (the newest that is not yanked unless its changes carry a risk)' },
    behaviour_changes: { type: 'string', description: 'what changes for Tornect between 1.0.154 and the recommended version: parsing, serializing, error texts, features, MSRV; or "none found", with what was read' },
    exposure: { type: 'string', description: 'whether Tornect or a crate in its graph deserializes JSON text into a map with a bool key: what was searched and found' },
    note_file: { type: 'string', description: 'path of the research note you wrote (uncommitted)' },
    sources: { type: 'array', items: { type: 'string' } },
    not_verified: { type: 'array', items: { type: 'string' } },
  },
  required: ['advisory', 'other_new_advisories', 'deny_output', 'releases', 'recommended', 'behaviour_changes', 'exposure', 'note_file', 'sources', 'not_verified'],
}
const UPDATE = {
  type: 'object',
  properties: {
    head: { type: 'string' },
    commits: { type: 'array', items: { type: 'string' } },
    lock_diff: { type: 'string', description: 'git diff --stat and the changed package entries of Cargo.lock, exactly' },
    checks: { type: 'array', items: { type: 'object', properties: { command: { type: 'string' }, result: { type: 'string' } }, required: ['command', 'result'] } },
    documents: { type: 'array', items: { type: 'object', properties: { file: { type: 'string' }, what_changed: { type: 'string' } }, required: ['file', 'what_changed'] } },
    release_note: { type: 'string', description: 'the sentences the release notes of v0.1.0-slice.3 should carry about this advisory' },
    open_items: { type: 'array', items: { type: 'string' } },
  },
  required: ['head', 'commits', 'lock_diff', 'checks', 'documents', 'release_note', 'open_items'],
}
const FINDING = { type: 'object', properties: { title: { type: 'string' }, detail: { type: 'string' }, evidence: { type: 'string' }, fix: { type: 'string' } }, required: ['title', 'detail', 'evidence', 'fix'] }
const REVIEW = {
  type: 'object',
  properties: {
    verdict: { type: 'string' },
    blocking: { type: 'array', items: FINDING },
    nonblocking: { type: 'array', items: FINDING },
    checks: { type: 'array', items: { type: 'object', properties: { command: { type: 'string' }, result: { type: 'string' } }, required: ['command', 'result'] } },
    read: { type: 'string' },
    not_read: { type: 'string' },
  },
  required: ['verdict', 'blocking', 'nonblocking', 'checks', 'read', 'not_read'],
}

async function run(prompt, opts) {
  try { return await agent(prompt, opts) } catch (e) { log(`${opts.label}: ${String(e).slice(0, 300)}`); return null }
}

phase('Research')
const r = await run(`You verify a new security advisory against one of Tornect's locked dependencies before anything is changed (Tornect is a remote-desktop program in Rust; read CLAUDE.md in your tree first: ground rule 4, "Reality beats memory"). Today is ${TODAY}.

${FACTS}

YOUR TASK, against live sources only (the advisory database, crates.io's API, the crate's repository and its release pages, the published crate files), never from memory:
1. Fetch today's advisory database ("cd ${WT} && ${DENY} fetch") and run the advisory check and then the whole check before any change; give the real output's last lines. Name EVERY advisory, yanked crate or other error it reports against this lock, not only the known one.
2. Read the advisory at its source (https://rustsec.org/advisories/RUSTSEC-2026-0659 or the advisory-db file crates/serde_json/RUSTSEC-2026-0659.md on GitHub) and the announcement issue: what exactly is undefined behaviour, since which version, what input triggers it, what the fix is.
3. For serde_json 1.0.155, 1.0.156 and 1.0.157: the publication time, the checksum crates.io gives, yanked or not, and what changed (the repository's release notes and the comparison of the tags v1.0.154...v1.0.157; read the commits). Recommend the version to take. Download the recommended version's crate file and 1.0.154's from crates.io (https://crates.io/api/v1/crates/serde_json/<version>/download, into new empty directories), check each file's SHA-256 against crates.io's checksum, unpack them and diff the sources: say what the diff contains and whether it matches what the repository's commits describe (anything in the published crate that the repository does not explain is a finding).
4. What changes for Tornect: its own uses of serde_json (grep the workspace: config, sessions.log, the command line's JSON output, tests), the features it enables, and its dependents' uses (tor-dirmgr, tor-persist, tracing-subscriber in ~/.cargo/registry/src): any behaviour change between the versions that touches them (number parsing, map keys, error texts that a test compares, the serializer's output that sessions.log depends on).
5. The exposure: does Tornect, or one of those dependents, deserialize JSON TEXT into a map whose key type is bool? Say what you searched and what you found; "not exposed" needs the search behind it.
6. Write the research note ${WT}/docs/research/update-2026-12-serde-json.md in the form of docs/research/update-2026-12-*.md (sources with URLs and the date read, what was verified and what was not). Do not commit it and change no other file: the next agent commits it with the update.

${HOUSE}

Return the structured result.`, { label: 'research:serde-json', phase: 'Research', schema: RESEARCH, agentType: 'research-verifier', model: 'opus', effort: 'high' })
if (!r) return { error: 'the research agent returned nothing' }
log(`research: recommended ${r.recommended.slice(0, 120)}; other advisories: ${r.other_new_advisories.length}`)

phase('Update')
const u = await run(`You update one dependency of Tornect (a remote-desktop program in Rust; read CLAUDE.md in your tree first) to answer a security advisory, with its checks and its documents. Today is ${TODAY}. A hostile supply-chain reviewer and a second reader will afterwards try to refute the update and every sentence you write about it.

${FACTS}

WHAT THE RESEARCH FOUND (a research agent verified it against live sources just now; its note is in your tree, uncommitted, at the path it names):
${JSON.stringify(r, null, 1)}

YOUR TASK:
1. Update serde_json to the recommended version: the workspace pin in Cargo.toml (keep the pin's form), then the lock with "cd ${WT} && cargo update -p serde_json --precise <version>". The lock's diff must be the serde_json entry alone, unless cargo had to move another package: then name each and why. Check the lock's new checksum against the one crates.io gives (the research result has it).
2. If the fresh database reports other advisories against the lock (the research result lists them), do NOT widen this change on your own: report them in open_items with what each would need. If it lists none, say so.
3. Checks, each with its real last lines: "${DENY} --offline check" (all four, against today's database: the advisories line must be ok and name no serde_json); "${T}/cg test -p tornect-core"; "${T}/cg test -p tornect" (the app's tests, about ten minutes); "${T}/cg clippy --workspace --all-targets -- -D warnings"; "${T}/winlint"; 'RUSTDOCFLAGS="-D warnings" ${T}/cg doc --workspace --no-deps'; "cargo fmt --all -- --check"; "cargo tree -i serde_json" (one version in the graph). A test that fails is reported as failed with its output: do not change code to make it pass without saying why the new version makes it fail.
4. Documents, in the forms the neighbouring rows use (read them first): docs/DEPENDENCIES.md (the serde / serde_json row: the new version, the date, the advisory, the exposure as the research found it, said as searched, not as proven); docs/VERIFICATION.md (a row in the section for the dependency work: what was run on which commit, with the counts); docs/notes/decisions.md only if a rule changes (a patch update that follows an advisory under the existing update decision needs no new row: say which decision covers it; if you think one is needed, do not add it, put its text in open_items); the research note (commit it as it is, correcting only what your own checks contradict, and say what you corrected); docs/audit/2026-12-05/README.md only if a sentence there about advisories becomes wrong.
5. Commits: "fix(deps): ..." for Cargo.toml and Cargo.lock together (the message names the advisory and both versions), then "docs: ..." for the documents.
6. release_note: two or three plain sentences for the release notes of v0.1.0-slice.3 (what the advisory is, that the crate was updated, what is known about exposure), claiming nothing that was not checked.

${HOUSE}

Return the structured result.`, { label: 'update:serde-json', phase: 'Update', schema: UPDATE, agentType: 'qa-engineer', model: 'opus', effort: 'high' })
if (!u) return { research: r, error: 'the update agent returned nothing: look at the lane (git status, git log) first' }
log(`update: head ${u.head.slice(0, 8)}, ${u.commits.length} commit(s)`)

phase('Review')
const reviews = await parallel([
  () => run(`You are a hostile supply-chain reviewer for Tornect (a remote-desktop program in Rust; read CLAUDE.md in the tree first). Today is ${TODAY}. A dependency was just updated to answer a security advisory, in the git worktree ${WT} (branch ${A.branch}): the commits ${A.base}..${u.head}. Your task is to REFUTE that this update is what it says it is and nothing more.

${FACTS}

WHAT THE RESEARCH REPORTS:
${JSON.stringify(r, null, 1)}

WHAT THE UPDATE'S AUTHOR REPORTS:
${JSON.stringify(u, null, 1)}

Check for yourself, from live sources and the tree (read-only: change nothing in the tree; you may download into new empty directories under ${MAIN}/target/tmp/research/serde-json/review/): the diff of Cargo.toml and Cargo.lock (git -C ${WT} diff ${A.base} ${u.head} -- Cargo.toml Cargo.lock): exactly which packages changed, and nothing else in the lock (no other version moved, no source changed, no checksum of another package altered); the new checksum in the lock against crates.io's API for that version, fetched by you now; the version is not yanked now; the crate file from crates.io has that SHA-256, and its unpacked sources against the copy cargo unpacked in ~/.cargo/registry/src/*/serde_json-<version>/ (identical?) and against the repository at the release's tag (the src/ files: fetch the tag's archive from GitHub and compare; explain every difference, the usual ones being Cargo.toml's normalisation and files left out of the package); the diff from 1.0.154 contains the advisory's fix and what the release notes describe, and nothing that reaches the network, the file system, a build script or unsafe code in a way the notes do not explain (serde_json has no build script in recent versions: check); "cargo tree -i serde_json" in the tree shows one version; the advisory check against today's database passes in the tree (run "${DENY} --offline check advisories" yourself and give the last lines; if the database on disk is not today's, say so); deny.toml gained no new ignore; no file outside Cargo.toml, Cargo.lock and documents changed. Then the documents the author wrote: every sentence about the advisory, the versions and the exposure against what you found (an "is not affected" that rests on a search must say so).

Blocking: anything that makes the update unsafe or untrue (a moved package nobody named, a checksum that differs, a published file the repository does not explain, a document that claims more than was checked). Everything else is nonblocking. Say what you read and what you did not.

${HOUSE}`, { label: 'review:serde-json', phase: 'Review', schema: REVIEW, agentType: 'security-reviewer', model: 'opus', effort: 'high' }),
  () => run(`You are a second, independent reader for Tornect (a remote-desktop program in Rust; read CLAUDE.md in the tree first). Today is ${TODAY}. A dependency (serde_json) was just updated to answer a security advisory, in the git worktree ${WT} (branch ${A.branch}): the commits ${A.base}..${u.head}. The author says the program behaves as before. Your task is to REFUTE that: find a behaviour of Tornect that the new version changes.

${FACTS}

WHAT THE RESEARCH REPORTS ABOUT THE CHANGES:
${JSON.stringify({ releases: r.releases, behaviour_changes: r.behaviour_changes, exposure: r.exposure }, null, 1)}

WHAT THE UPDATE'S AUTHOR REPORTS:
${JSON.stringify(u, null, 1)}

How (read-only: change no tracked file; you may add a scratch test file only under ${MAIN}/target/tmp/research/serde-json/refute/ and must not leave anything in the tree): read the source diff between serde_json 1.0.154 and the new version in ~/.cargo/registry/src/*/ (both are unpacked there if the lock ever held them; otherwise the research note says where the crate files are); list every Tornect use of serde_json (grep -rn "serde_json" --include=*.rs in the tree): for each, could the diff change what it parses, what it writes or an error text that a test, a log reader or sessions.log's reader depends on? sessions.log lines written by the old version must still be read, and the other way round (a v0.1.0-slice.2 program reads this version's lines). Run the tests that would show it: "cd ${WT} && ${T}/cg test -p tornect-core session_log" and the others you find relevant, and say what each proves. Check the author's checks: are the counts plausible against the logs under ${MAIN}/target/tmp/logs/ (the author names them), did every listed check really run on the final commit? Check the exposure claim: search the workspace and the dependents (tor-dirmgr, tor-persist, tracing-subscriber) for maps keyed by bool that are deserialized from JSON text.

Blocking: a real behaviour change nobody named, a check reported that did not run or did not pass, an exposure claim the code contradicts. Everything else is nonblocking. Say what you read and what you did not.

${HOUSE}`, { label: 'refute:serde-json', phase: 'Review', schema: REVIEW, agentType: 'qa-engineer', model: 'opus', effort: 'high' }),
])
const blocking = []
const names = ['the supply-chain reviewer', 'the second reader']
reviews.forEach((c, i) => { if (c) for (const b of c.blocking) blocking.push({ from: names[i], ...b }) })
log(`review: ${reviews.map((c, i) => `${names[i]} ${c ? c.blocking.length + ' blocking' : 'MISSING'}`).join(', ')}`)

let fix = null
if (blocking.length) {
  phase('Correct')
  fix = await run(`Two independent reviewers read a dependency update you or a colleague made for Tornect (serde_json, to answer RUSTSEC-2026-0659) in the git worktree ${WT} (branch ${A.branch}, the commits ${A.base}..${u.head}) and block the points below. Correct each, or, where a reviewer is wrong, say exactly why with the evidence and leave it. Today is ${TODAY}.

${FACTS}

WHAT MUST BE CORRECTED:
${JSON.stringify(blocking, null, 1)}

THE AUTHOR'S REPORT:
${JSON.stringify(u, null, 1)}

Make the corrections as new commits, never by amending or rebasing, and run again every check a correction touches (the list is in the author's report; give the real last lines).

${HOUSE}

Return the structured result for the tree as it stands when you finish.`, { label: 'fixup:serde-json', phase: 'Correct', schema: UPDATE, agentType: 'qa-engineer', model: 'opus', effort: 'high' })
}

return { research: r, update: u, review: reviews[0] || 'MISSING', refute: reviews[1] || 'MISSING', fixup: fix, head: fix && fix.head ? fix.head : u.head, blocking: blocking.length }