export const meta = {
  name: 'tornect-unreviewed-tracks',
  description: 'Hostile security review of the dependency work on main that no reviewer has read (portal stack, refresh code, lock file, compiler pin); every blocking finding is re-checked by a second reviewer who tries to refute it',
  phases: [
    { title: 'Review', detail: 'four static reviews of main at a7230105, one per track', model: 'opus' },
    { title: 'Verify', detail: 'one independent refuter per blocking finding', model: 'opus' },
  ],
}

const MAIN = '/home/mx/Tornect'
const SNAP = `${MAIN}/target/wt/review-unreviewed`
const SCRATCH = `${MAIN}/target/tmp/review-unreviewed`
const DENY = `${MAIN}/target/tools/cargo-deny-0.20.2-x86_64-unknown-linux-musl/cargo-deny`
const TODAY = (args && args.today) || '2026-12-07'

const COMMON = `HOW YOU WORK (binding; this overrides your charter where they differ):
- Read-only and static. The code to read is a snapshot of the main branch at commit a7230105 (the published head), the git worktree ${SNAP}. It exists already: do not create, move or remove a worktree, and change nothing in it. Read commits with git (git -C ${SNAP} show <commit>, git -C ${SNAP} log --stat <range>) and files with Read and Grep under ${SNAP}/ (absolute paths). Do not read the main checkout (${MAIN} outside target/) and never the worktrees ${MAIN}/target/wt/lane-a, lane-b, lane-c: three writers are changing code there right now, and what they change is reviewed elsewhere.
- Never build: no cargo build, check, clippy, test, doc or run, and no "cargo xtask". Allowed, because they only resolve: "cd ${SNAP} && cargo tree --locked --offline ..." and "cd ${SNAP} && cargo metadata --locked --offline --format-version 1", and the pinned cargo-deny: "cd ${SNAP} && ${DENY} --offline check" (its advisory database was fetched today, ${TODAY}: RustSec's head 7720381 of 2026-12-04 23:15 UTC, which is still upstream's newest commit).
- The sources of every dependency in the lock file are unpacked under ~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/<name>-<version>/ (read-only: read them, their build.rs and their changelogs). An older version for comparison is not there: download it as data into your scratch folder (curl -sS -L -A 'dependency-version-check/1.0' -o <file> https://static.crates.io/crates/<name>/<name>-<version>.crate, then tar -xzf in the scratch folder) and only read it; never build or run anything you downloaded.
- Your scratch folder is ${SCRATCH}/<your track>/ (create it); never write under /tmp or anywhere else.
- You may use WebSearch and WebFetch for advisories, changelogs, release notes and upstream issues. A request to an outside service carries nothing about this project, its owner or this machine, and a generic client name (curl -A 'dependency-version-check/1.0'). Never write this machine's host name, the owner's name or an e-mail address into a file or a request.
- Context you can read in the snapshot: CLAUDE.md (the security invariants), docs/PLAN.md §B.6 and §B.8, docs/notes/decisions.md (M1-97 to M1-99 and M1-105 are the decisions behind this work), docs/DEPENDENCIES.md (every pin and why; the paragraph "Lock refresh of 2026-12-06"), docs/research/update-2026-12-*.md (the research each update was made from), docs/audit/2026-12-05/results/dependency-updates.json (what the agents that did the work reported: results."apply:<track>", "research:<track>"; and the two security reviews that were made, "review:arti" and "review:lyrebird"), and the pre-beta audit (docs/audit/2026-12-05/audit1.json and audit2.json: findings.<id>, verdicts.<id>; README.md says where each finding stands). These files are large: print only the entries you need, with python3 or jq.
- The audit was written against the published v0.1.0-slice.2 (commit a141b29d), before these updates. A defect the audit already lists is not news: name it by its id in a note and go on. Your task is what the audit could not see: what these commits changed, broke or brought in.
- Your task is to refute the claim that these commits are safe to publish in a beta that strangers on the internet can reach (the host is an onion service; its ID is public to whoever the owner gives it to). Treat every "no behaviour change" in a commit message or a research note as wrong until the code shows otherwise; follow each changed function to its callers; read the code around the diff, not only the diff.
- Blocking means: must be fixed, held back or reverted before the beta v0.1.0-slice.3 is published. Everything else is nonblocking. For each blocking finding give its severity, the file and function (or the crate and version), the scenario step by step, and the fix you would accept. Report only what you read or ran; say plainly what you did not read. A check you want run that needs a build, a desktop or a Windows machine goes into requested_checks, as an exact command or recipe.`

const FINDING = { type: 'object', properties: { title: { type: 'string' }, severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low'] }, file: { type: 'string' }, detail: { type: 'string' }, fix: { type: 'string' } }, required: ['title', 'severity', 'file', 'detail', 'fix'] }
const NOTE = { type: 'object', properties: { title: { type: 'string' }, detail: { type: 'string' } }, required: ['title', 'detail'] }
const REVIEW = {
  type: 'object',
  properties: {
    verdict: { type: 'string', description: 'approve, or changes requested, with the reasons in a few sentences' },
    read: { type: 'string', description: 'what you read and ran, in a few lines' },
    not_read: { type: 'string', description: 'what you did not read or could not check' },
    blocking: { type: 'array', items: FINDING },
    nonblocking: { type: 'array', items: NOTE },
    requested_checks: { type: 'array', items: { type: 'string' } },
  },
  required: ['verdict', 'read', 'not_read', 'blocking', 'nonblocking', 'requested_checks'],
}
const VERDICT = {
  type: 'object',
  properties: {
    verdict: { type: 'string', enum: ['confirmed', 'partly', 'refuted', 'uncertain'] },
    severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low', 'none'] },
    blocks_the_beta: { type: 'boolean' },
    reasoning: { type: 'string' },
    evidence: { type: 'string', description: 'file and line, or the command and its output' },
    fix: { type: 'string', description: 'the smallest change you would accept, or "none"' },
  },
  required: ['verdict', 'severity', 'blocks_the_beta', 'reasoning', 'evidence', 'fix'],
}

const TRACKS = [
  {
    key: 'portal',
    effort: 'xhigh',
    prompt: `Hostile security review of the desktop-portal update in Tornect (a remote-desktop program in Rust: Tor onion service for signaling, QUIC for media). Today is ${TODAY}.

THE COMMITS: 7493329c "chore(deps): move ashpd to 0.14.3 and zbus to 6.6.0" and 3d7c721d "test(capture): check the portal options ashpd's bitflags put on the wire". They changed crates/tornect-capture/src/wayland/{portal.rs,clip.rs,fake_bus.rs}, crates/tornect-platform/src/{polkit.rs,reauth.rs,logind.rs,lock.rs,notify.rs,hotkey.rs}, crates/tornect-platform/Cargo.toml, deny.toml (9 lines removed), xtask/src/main.rs (3 lines removed), Cargo.toml and Cargo.lock. Decision M1-99; research note docs/research/update-2026-12-portal.md; the author's report is results."apply:portal" in docs/audit/2026-12-05/results/dependency-updates.json. Nobody has run this code against a real GNOME portal or a real polkit since the update: everything was tested against the fake bus of the tests.

What to weigh, at least:
- polkit.rs and reauth.rs are the operating system's re-authentication for granting unattended access (docs/PLAN.md §B.8.6, §B.8.14). Under zbus 6 and the new call shapes: is the subject still the right one (kind, pid, start time, uid) and can another local process or a recycled pid stand in for it; are the flags, the action id and the details the same on the wire; does every reply that is not a clear "authorized" (a challenge, a dismissal, an error, a reply of an unexpected type, a time-out, a dropped connection) still end in a refusal; did any time limit or cancellation change.
- logind.rs and lock.rs feed "is the screen locked" and "is someone present" into the unattended rules and the block window: with zbus 6's typing, can a property or signal that fails to parse now read as "unlocked" or "absent" where it read as an error before, and does every failure still fail closed; is the session the code asks about still the caller's own.
- notify.rs: does text that a remote peer chose reach a desktop notification, and did the update change how markup, length or actions are handled.
- hotkey.rs: the panic key's binding through the portal.
- portal.rs, clip.rs and fake_bus.rs: the ScreenCast, RemoteDesktop and Clipboard sessions. Compare the options that go on the wire before and after (source types, cursor mode, multiple, persist mode, the restore token, the device types): is anything now asked of the desktop that was not asked before (a wider grant, a persistent one), is the handling of the request and response objects still race-free (a response that arrives before the subscription, a session closed by the desktop), and does the fake bus still behave as a real portal does where the tests rely on it. A test double that drifted from the wire hides defects: say where it differs.
- zbus 6.6.0 and ashpd 0.14.3 themselves: the features Tornect turns on, the executor they run on, whether Tornect owns a bus name or exports an object (a local process could then call into it), and the limits on what is read from the bus.
- deny.toml and xtask/src/main.rs: what the removed lines guarded and whether removing them was right.
The groups "portal-token" (audit finding capture-input-ffi-1) and "linux-host" (capture-input-ffi-2, platform-linux-ipc-1, platform-linux-ipc-3) are being fixed in other worktrees right now: do not report those findings again.

${COMMON}`,
  },
  {
    key: 'refresh-code',
    effort: 'xhigh',
    prompt: `Hostile security review of the last dependency refresh before the beta in Tornect (a remote-desktop program in Rust: Tor onion service for signaling, QUIC for media): the code side and the direct dependencies. Today is ${TODAY}. (Another reviewer reads the lock file itself, package by package; a third reads the desktop-portal update; a fourth the compiler pin. Arti and lyrebird were reviewed before: not yours.)

THE COMMITS: 99ef27ad (wgpu 30.0.2, pollster 1.0.3, qrcode 0.15.0, arboard 3.7.0), d0256be2 (netdev 0.48.1, keyring-core 1.1.0), ae17e0d6 (the remaining workspace pins and the lock refresh), 0c14034e (the fuzz pins and its re-seeded lock), 48811fac (a window test). Range: git -C ${SNAP} log --stat 99ef27ad^..48811fac. Decision M1-105; research notes docs/research/update-2026-12-{ui,windows,misc}.md; the author's report is results."apply:refresh" in docs/audit/2026-12-05/results/dependency-updates.json; docs/DEPENDENCIES.md has a row per pin.

What to do:
1. List every direct dependency whose pin or feature set changed in Cargo.toml and the crates' Cargo.toml files over the range (git -C ${SNAP} diff 99ef27ad^ 48811fac -- Cargo.toml '*/Cargo.toml' 'crates/*/Cargo.toml' 'apps/*/Cargo.toml' fuzz/Cargo.toml). A feature that was switched on, or a default feature that came back, is attack surface: say what each one adds.
2. For each moved direct dependency that sits on a security boundary, read what changed between the old and the new version (its changelog, and its source where the changelog is thin) and then how Tornect uses it. At least: keyring-core 1.1.0 (where does a secret go now, with what access rights, and does anything fall back to a weaker store without saying so; Tornect's keys are in crates/tornect-core: keystore, the unattended store's wrapping key); netdev 0.48.1 (the interface and address listing behind the candidate gathering in crates/tornect-net and the route diagnosis in crates/tornect-platform/src/route.rs: which addresses are now offered to a peer that were not before: link-local, temporary, VPN, loopback, down interfaces; any new unsafe or parsing of kernel replies); arboard 3.7.0 (the clipboard a remote peer can read and write during a session with control: size limits, formats, what a hostile clipboard owner on the host can do to Tornect); qrcode 0.15.0 and wgpu 30.0.2 (inputs a peer controls: a host name, a frame size); and every other moved pin of ae17e0d6 that parses bytes from a peer or handles a secret (CBOR, TLS, QUIC, crypto, zeroize, rand, time, tokio and its relatives): name each and say what you checked.
3. Read the code changes of the range (apps/tornect/src/ui/pages/mod.rs, apps/tornect/src/ui/view.rs, crates/tornect-codec/src/lib.rs and rgba.rs, crates/tornect-platform/src/route.rs, crates/tornect-session/src/quality.rs and whatever else the range touches): is each a pure adaptation, or did behaviour change (a bound, an error path, a default).
4. 48811fac changed how a window test reads the accessibility tree: check that no consent or pairing test was weakened by it (a test that now passes for the wrong reason).
5. The fuzz crate (fuzz/Cargo.toml, fuzz/Cargo.lock): do the fuzz targets still build against the same versions the product uses for what they fuzz; the author says one target was edited and never built: say which and what that leaves unchecked.

${COMMON}`,
  },
  {
    key: 'lock',
    effort: 'xhigh',
    prompt: `Hostile supply-chain review of the lock file of Tornect (a remote-desktop program in Rust: Tor onion service for signaling, QUIC for media) as it will be released in the beta. Today is ${TODAY}. (Other reviewers read the code side of the same commits; yours is Cargo.lock, package by package.)

THE CHANGES NOBODY HAS REVIEWED: the lock changes of 7493329c (ashpd 0.14.3, zbus 6.6.0), of 99ef27ad^..48811fac (the refresh: wgpu, pollster, qrcode, arboard, netdev, keyring-core, the remaining pins, and a full lock refresh in ae17e0d6 with some edges set by hand), and fuzz/Cargo.lock (re-seeded in 0c14034e). The Arti 0.49 and lyrebird moves before them were reviewed (results."review:arti" and "review:lyrebird" in docs/audit/2026-12-05/results/dependency-updates.json): their own crates are not yours, but everything else the lock holds today is. Decision M1-105 and the paragraph "Lock refresh of 2026-12-06" in docs/DEPENDENCIES.md say what was held back and why (polling stays at 3.11.0; several windows-sys edges were chosen by hand); the published v0.1.0-slice.2 is commit a141b29d.

What to do:
1. Compute, with a script, the packages added, removed and changed between "git -C ${SNAP} show a141b29d:Cargo.lock" and "git -C ${SNAP} show a7230105:Cargo.lock", and the same between 7493329c^ and a7230105 (the part nobody reviewed). Every package must come from crates.io with a checksum: list any that does not (a git source, a path outside the workspace, a missing checksum).
2. Every package NAME that is new since a141b29d and is not one of Arti's own tor-* crates: what pulls it in (cargo tree --locked --offline -i <name>@<version>, with --target all where it is a Windows or macOS edge), who publishes it, whether it has a build script or is a procedural macro (read its build.rs and Cargo.toml in the registry sources), and whether anything about it looks wrong (a name close to a well-known crate's, a first release days old, a build script that reads the network or the environment beyond the usual, a binary blob). Decide for each: fine, or a finding.
3. Every package whose VERSION changed in the unreviewed part: is the new version yanked (the crates.io API: curl -sS -A 'dependency-version-check/1.0' https://crates.io/api/v1/crates/<name>/<version>, field "yanked"; pace the requests, one a second), and does RustSec or GitHub's advisory database hold an advisory for it or for the version it replaced that the database copy on this machine might not (search the web for the security-relevant ones: TLS, QUIC, crypto, parsers, compression, image and font code, D-Bus, anything with unsafe that reads peer bytes). Run "${DENY} --offline check" in the snapshot and read its warnings as well as its verdict, and read deny.toml: each ignored advisory, whether its reason still holds for the versions now locked, and whether the bans and the sources section still say what the project means.
4. The edges set by hand: is the lock one that cargo accepts unchanged (cargo metadata --locked --offline succeeds; cargo tree --locked --offline -d lists the duplicated versions): which security-relevant crates are now present in two versions (ring, rustls, the curve and hash crates, rand, getrandom, zeroize, subtle, windows-sys), does any hand-set edge pin a crate to a version with a known defect, and what does holding polling at 3.11.0 leave unfixed.
5. fuzz/Cargo.lock: the same checks in short (sources, yanked, advisories), and whether it locks the same versions as the workspace for the crates the fuzz targets exercise.
6. The Windows side of the graph is never built on this machine's own architecture: read the lock's Windows-only packages (cargo tree --locked --offline --target x86_64-pc-windows-gnullvm, and x86_64-pc-windows-msvc) with the same care as the rest.
Give the counts (added, removed, changed, checked for yanking, checked by reading) so that the reader can see what was covered; a package you did not get to is listed in not_read, not passed over.

${COMMON}`,
  },
  {
    key: 'toolchain',
    effort: 'high',
    prompt: `Hostile security review of the compiler pin of Tornect (a remote-desktop program in Rust) ahead of its beta. Today is ${TODAY}.

THE COMMIT: d60ba747 "chore(toolchain): pin Rust 1.96.1, the 1.96 point release" (rust-toolchain.toml, .github/workflows/ci.yml, README.md, CLAUDE.md, docs/DEPENDENCIES.md). Decision M1-98: Rust 1.96.1 now, 1.100.1 after the beta, because the newer compiler changes how the Windows build (x86_64-pc-windows-gnullvm with llvm-mingw 20260908 and +crt-static) links; research note docs/research/update-2026-12-toolchain.md; the author's reports are results."apply:toolchain" and "apply:toolchain-patch" in docs/audit/2026-12-05/results/dependency-updates.json.

What to weigh:
- What staying on 1.96.1 leaves unfixed: read the release notes and the security advisories of the Rust project (the compiler, the standard library, cargo, rustup) for every release after 1.96.1 up to the newest stable today, from the project's own pages, and list each security fix or soundness fix that 1.96.1 does not have. For each: does Tornect, or the way its release is built (cargo fetching crates, build scripts, the standard library's networking, file, process, path and time code on Linux and Windows), reach the affected code? Say which of them, if any, must be answered before a beta is published (by moving the pin, or by a mitigation), and which are irrelevant and why.
- Is the pin real everywhere: rust-toolchain.toml (channel, components, targets), the CI workflows under .github/workflows/ (every job, the Windows and macOS ones too), the release build (cargo xtask dist in xtask/src/dist.rs: which compiler builds the release, is its version recorded in BUILD-INFO.txt, can an environment variable or a rustup override silently build with another), and the fuzz crate (nightly: which, pinned or not).
- The Windows toolchain beside it: llvm-mingw 20260908 (how it is fetched and checked in ci.yml; whether a newer release fixes anything security-relevant in the linker, the C runtime it links statically, or compiler-rt), and the static C runtime itself (+crt-static with UCRT under gnullvm): what that means for a Windows security update of the runtime.
- The minimum supported version (rust-version = 1.90 in Cargo.toml) against the pin: can the project be built by a compiler the gate never tested, and does that matter for a released binary.

${COMMON}`,
  },
]

function verifyPrompt(track, f) {
  return `A security reviewer of Tornect (a remote-desktop program in Rust) reported the finding below about the main branch at commit a7230105, in the review track "${track.key}" (dependency work that reaches the public beta v0.1.0-slice.3). It would block the beta. You are the second, independent reader: your task is to REFUTE it. Read the code, the lock file or the dependency's sources yourself and look for the reason the finding is wrong, cannot be reached, is already handled somewhere the reviewer did not look, is already known (the pre-beta audit, a decision, a documented limitation) or is less severe than claimed. Do not take the reviewer's quotations on trust: open the files. If, after an honest attempt, the finding stands, say "confirmed"; if only a part stands, "partly", and say which part; if you cannot decide by reading, "uncertain", and say what would decide it. Today is ${TODAY}.

THE FINDING:
${JSON.stringify(f, null, 1)}

${COMMON}`
}

const results = await pipeline(
  TRACKS,
  async (t) => {
    const r = await agent(t.prompt, { label: `review:${t.key}`, phase: 'Review', schema: REVIEW, agentType: 'security-reviewer', model: 'opus', effort: t.effort })
    if (r) log(`${t.key}: ${r.blocking.length} blocking, ${r.nonblocking.length} notes`)
    else log(`${t.key}: the reviewer returned nothing`)
    return r
  },
  async (r, t) => {
    if (!r) return { key: t.key, review: null, verdicts: [] }
    const verdicts = await parallel(r.blocking.map((f, i) => () =>
      agent(verifyPrompt(t, f), { label: `verify:${t.key}:${i + 1}`, phase: 'Verify', schema: VERDICT, agentType: 'security-reviewer', model: 'opus', effort: 'high' })))
    return { key: t.key, review: r, verdicts }
  },
)

const cut = (s, n) => (s && s.length > n ? s.slice(0, n) + ' […]' : s)
return results.map((x, i) => {
  if (!x) return { key: TRACKS[i].key, error: 'this track returned nothing: read the journal' }
  if (!x.review) return { key: x.key, error: 'the reviewer returned nothing' }
  return {
    key: x.key,
    verdict: cut(x.review.verdict, 1500),
    not_read: cut(x.review.not_read, 800),
    blocking: x.review.blocking.map((f, j) => {
      const v = x.verdicts[j]
      return { title: f.title, severity: f.severity, file: f.file, detail: cut(f.detail, 900), fix: cut(f.fix, 400), second_reader: v ? { verdict: v.verdict, severity: v.severity, blocks_the_beta: v.blocks_the_beta, reasoning: cut(v.reasoning, 700), fix: cut(v.fix, 300) } : 'MISSING' }
    }),
    nonblocking: x.review.nonblocking.map(n => cut(n.title + ': ' + n.detail, 400)),
    requested_checks: x.review.requested_checks.map(s => cut(s, 300)),
  }
})
