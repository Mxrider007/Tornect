export const meta = {
  name: 'tornect-release-checks',
  description: 'The checks docs/RELEASING.md asks for between cargo xtask dist and the tag: the zips and their smoke tests, the live STUN check, the live checks of steps B12, A22 and B11 with the release binary, the upgrade check against the published pre-release; then an independent reader checks every claimed line against the transcripts',
  phases: [
    { title: 'Run', detail: 'five checks at once, each with its own homes and logs', model: 'opus' },
    { title: 'Verify', detail: 'a second reader compares every reported line with the transcripts', model: 'opus' },
  ],
}

const A = args
const MAIN = '/home/mx/Tornect'
const T = `${MAIN}/target/tools`
const TODAY = A.today
const COMMIT = A.commit
const DIST = `${MAIN}/target/dist`
const EV = `${MAIN}/target/tornect-test/live-s3-evidence`
const LOGS = `${MAIN}/target/tmp/logs`

const HOUSE = `WHERE AND HOW YOU WORK (binding; this overrides your charter where they differ):
- The release candidate is commit ${COMMIT} of main, checked out clean in the main checkout ${MAIN}. "cargo xtask dist" has run there: ${DIST}/ holds tornect-${A.version}-linux-x86_64.zip, tornect-${A.version}-windows-x86_64.zip and SHA256SUMS. You change NOTHING that git tracks, and you never run git commands that change state (no commit, checkout, stash, reset, tag, push). You build nothing except where your task names a test to run through the wrapper.
- Your own folder for unpacked zips, transcripts and notes: ${EV}/${'${task}'}/ (create it; replace ${'${task}'} with your task's key). Test homes go under ${MAIN}/target/tornect-test/rel3-${'${task}'}-<name>, never /tmp and never your real home's Tornect folders. Logs under ${LOGS}/rel3-${'${task}'}-*.log. Unpack the Linux zip into your own folder and use THAT tornect (the release's own binary, the one testers will run), never target/debug or target/release.
- Live checks talk to the real Tor network and, where the task says so, to the four public STUN servers of the default list, exactly as the program does for a user: that is their purpose. Nothing else may leave this machine: no other request to an outside service except what the task names (a download from the project's own release page, with: gh release download, or curl -s -L -A 'dependency-version-check/1.0').
- Two processes of one test must use two different homes. Several checks run at the same time as yours with their own homes; never stop a process you did not start (find yours by its --home path, never by name alone), and stop every process you started before you finish (check with pgrep -af on your home paths).
- tornect host and tornect connect ask their questions on a terminal: drive them with python3 -I ${MAIN}/tests/live/ptydrive.py (read ${MAIN}/tests/live/README.md first; its rules answer the pairing and session questions for test homes on one machine; compare the two pairing codes in the transcripts and report them).
- Never write this machine's host name, the owner's name, an e-mail address or an IP address into your result: where a transcript shows an address, say "an address" and note that the transcript holds one. Say for each transcript whether it holds an IPv4 or IPv6 address or this machine's host name (grep it), because the lines you report go into public release notes.
- The marker texts you propose go into the public release page, which GitHub limits in length, and most of them into a table cell: write each marker text as ONE line (no line break) without the character '|' (write "or" for it, or leave the column out), quote what the program printed in backticks, separate quoted lines with "; ", and keep to the length your task gives. Never put a path of this machine into a marker text: write "<home>" for a test home's folder and %USERPROFILE% for Wine's profile folder (Wine's doctor lines show that folder's path with the account's name: leave such a line out or cut the path), and "<56-character ID>" for a Tornect ID.
- Tor can fail for a while: on 2026-12-08 from 19:44 to 20:05 UTC no host on this machine could publish its onion service, with the published v0.1.0-slice.2 binary and a trial build alike (a host stayed at "publishing onion service" and never printed REACHABLE; at debug level "failed to upload a hidden service descriptor: could not build circuit to HsDir"), while Tor still bootstrapped; it cleared by itself. If a host of yours does not print REACHABLE within 5 minutes, or a connect cannot reach a host that is REACHABLE, report it as it happened, wait ten minutes, and try that step once more, saying so; if it fails again, report both and go on.
- The first rule: report what ran and what it printed, nothing more. Paste real lines. A step that did not run, timed out or failed is reported as that, with its output; never repair, retry silently or leave it out. If a step fails, go on with the next and say what failed. Time limits are in your task: when one runs out, stop that step and report how far it got.`

const RESULT = {
  type: 'object',
  properties: {
    summary: { type: 'string', description: 'two or three sentences: what ran, what passed, what did not' },
    steps: { type: 'array', items: { type: 'object', properties: { step: { type: 'string' }, status: { type: 'string', enum: ['pass', 'fail', 'not-run', 'partly'] }, lines: { type: 'string', description: 'the real lines that show it, exactly as printed' }, transcript: { type: 'string', description: 'path of the file that holds them' } }, required: ['step', 'status', 'lines', 'transcript'] } },
    marker_text: { type: 'string', description: 'the text you propose for the release notes marker(s) named in your task, in the style of the published notes of v0.1.0-slice.2 (packaging/release/NOTES-v0.1.0-slice.2.md): plain sentences with the real lines quoted, saying NOT PERFORMED or FAILED where that is the case' },
    values: { type: 'array', items: { type: 'object', properties: { name: { type: 'string' }, value: { type: 'string' } }, required: ['name', 'value'] }, description: 'single values your task asks for (sizes, hashes, lines), by marker name' },
    addresses_in_transcripts: { type: 'string', description: 'which of your transcripts hold an IP address or the host name, or "none found" with the grep you ran' },
    left_running: { type: 'string', description: 'the output of your final pgrep for your homes; must be empty' },
    not_done: { type: 'array', items: { type: 'string' } },
  },
  required: ['summary', 'steps', 'marker_text', 'values', 'addresses_in_transcripts', 'left_running', 'not_done'],
}

const TASKS = [
  {
    key: 'smoke',
    agent: 'qa-engineer',
    title: 'The zips, their BUILD-INFO and the smoke tests (docs/RELEASING.md steps 3 and 4)',
    what: `Read docs/RELEASING.md steps 3 and 4 in ${MAIN} first; do exactly what they say, on copies in your own folder.
1. Step 3: in a copy of ${DIST} (the two zips and SHA256SUMS), "sha256sum -c SHA256SUMS"; each zip's size in bytes (stat -c %s) and SHA-256; unpack both zips; read both BUILD-INFO.txt in full and report: the commit line (it must name ${COMMIT}'s full hash and must not say "WITH UNCOMMITTED CHANGES"), the rustc line and the commit-hash line under Toolchain (must be rustc 1.96.1 (31fca3adb 2026-06-26) and 31fca3adb283cc9dfd56b49cdee9a96eb9c96ffd), the advisories line (the database and its age), every "ignored" line, the lyrebird signature line (must say "good"), the Linux file's "newest versions" line; in the Windows one, the llvm-mingw lines and the nine hashed static files. The first lines of both THIRD_PARTY_LICENSES.txt. Which files each zip holds (unzip -l), against the table "What is in this zip" of the zipped README-release.md.
2. Step 4, Linux, from the unpacked zip, each in a fresh --home under target/tornect-test/rel3-smoke-*: ./tornect --version; ./tornect --home <dir> id; ./tornect --home <dir> doctor (its tor: line must name the zip's pt/lyrebird; the lines "direct connections: on (local network and internet)", "public STUN servers: on, 4 in the list, one asked per session", "router port mapping: UPnP on, NAT-PMP on, PCP on"; the network: line names kinds of address only, never an address); polkit/org.tornect.policy is in the zip.
3. Step 4, Windows under Wine (wine is on PATH; the prefix is ~/.local/share/wine-tornect; run without a display: env -u DISPLAY -u WAYLAND_DISPLAY). From the unpacked Windows zip, through Wine's cmd exactly as step 4 gives it: wine cmd /v:on /c 'tornect.exe --version & echo exit !ERRORLEVEL!'; the same for "--home %USERPROFILE%\\tornect-rel3-smoke-h1 id" and "... doctor"; and once with a --home outside the profile folder (it must refuse, and say why). Wine is not Windows: say so in your marker text.
4. The zipped README-release.md and the notes template must not hold "@@TODO-GROUPS@@": grep the zipped README for "@@" (it must print nothing).
Markers: @@SMOKE_LINUX@@ and @@SMOKE_WINE@@ (marker_text: both, each under its name on a line of its own, each one line of at most 900 characters). values: @@COMMIT@@ (the full hash BUILD-INFO names), @@SIZE_LINUX@@, @@SIZE_WINDOWS@@, @@SHA256_LINUX@@, @@SHA256_WINDOWS@@, @@NEWEST_VERSIONS_LINUX@@ (the line), @@ADVISORY_DB_LINE@@ (BUILD-INFO's advisories line), @@IGNORED_ADVISORIES@@ (the ignored lines, one per line).
Time limit: 40 minutes.`,
  },
  {
    key: 'stun',
    agent: 'net-engineer',
    title: 'The live STUN check (blocker 2 of docs/notes/m2-state.md; ledger row "Step B12: the live STUN check")',
    what: `Run, in ${MAIN}: "cd ${MAIN} && ${T}/cg test -p tornect-net --test live_stun -- --ignored --nocapture" (the wrapper waits for a build slot; the test binary may have to be built first; never kill a waiting command). The rule: four lines, one per default STUN server, each "srflx" or "no-nat", and "test result: ok. 1 passed". Report the four lines WITHOUT the addresses they show (replace each address with "<address>") and say that the log holds them; keep the server names, "requests" and "errors" counts. Read the ledger row first (grep -n "Step B12: the live STUN check" ${MAIN}/docs/VERIFICATION.md) to report in its form. Log: ${LOGS}/rel3-stun-live.log.
Marker: @@LIVE_STUN@@ (one line, at most 700 characters). Time limit: 30 minutes.`,
  },
  {
    key: 'b12',
    agent: 'net-engineer',
    title: 'The live checks of step B12 (parts 1 and 2) and of checkpoint A22 (its four one-VM parts) with the release binary',
    what: `Read the two ledger rows first, in full, with their recipes and the run of 2026-12-01 they record: grep -n "Step B12: the live checks of design" and "Checkpoint A22: the live Phase A demo on the dev VM" in ${MAIN}/docs/VERIFICATION.md, and the row "Step A15" for the texts of parts (2) to (4). Then, with the release's own Linux binary from the unpacked zip and fresh homes (a host home and a viewer home, each given a name with the first-run default or as the recipe says; pair them once with "connect --pair-only" and report the two codes):
1. B12 part (1): the host "tornect host --capture test-card": after "tor: ready" its NOTICE line about direct connections; the viewer's connect; the host's session question with its "note:" line (answer view only); the viewer's ROUTE line (the ledger's run of 2026-12-01 was on the first build VM, whose router sent the machine's own traffic back, so it read "ROUTE direct internet" with "PATH srflx <ms> ms"; on THIS build VM two homes found no direct path in five trial runs on 2026-12-08: every session read "ROUTE tor no-path" with a PATH line of about 4 s, which is the checklist's own early failure once both sides' candidates are done, not the 8 s window; report what comes, and say plainly that a direct connection was then NOT shown by this release run; never "ROUTE direct lan"), the MEDIA BOUND line, "MEDIA ENDED (by you)" after Ctrl-C at the viewer after about 40 s; the host's "SESSION ROUTE <session> ..." line; from the host's sessions.log the session_ended line's "transport" and "path_summary" (jq). The default punch window is now 8 s (it was 4 s): report the PATH line's milliseconds.
2. A22's parts, same homes: (2) viewer "connect <id> --tor-only" gives "ROUTE tor here-off"; (3) "network.paranoid = true" in the host's config.toml, host restarted, connect gives "ROUTE tor policy"; (4) "connect <id> --no-video" gives "ROUTE none" and no PATH line. Remove the paranoid setting afterwards.
3. B12 part (2), the bridge: [tor] bridges = "obfs4" in the host's config.toml, host restarted: its "tor: ready (via obfs4 bridges)" line and NO "NOTICE" line; "tornect doctor" in the host's home says "direct connections: off while Tor uses a bridge (network.direct_with_bridges to override)" and, new in this version, may add an indented line about the remembered bridge: report every line under it; a connect from the viewer gives "ROUTE tor policy". On 2026-12-01 the onion service behind obfs4 took between 81 s and more than 20 minutes to become REACHABLE: wait up to 25 minutes for REACHABLE, try the connect at REACHABLE and then every 4 minutes, and report what happened with times; "not reachable in 25 minutes" is a result. Put the host's configuration back afterwards and run "tornect --home <host home> --bridges off tor-check" once: report its lines (it should say TOR OK via direct ...) and what doctor says after it.
4. For every transcript and both homes' logs/ folders: does any line hold an IPv4 or IPv6 address (grep)? The row of 2026-12-01 states "No IPv4 address in the transcripts or either logs/ folder": check the same.
If a session ends at once with the viewer's "MEDIA FAILED: binding the media stream over Tor: the host closed the media stream without answering" (the host: "media stream closed: it did not prove a live session"), that is the known limit of a very slow Tor circuit (the host closes a media stream that has not bound within 10 s; seen in 2 of 33 sessions of trial runs on 2026-12-08): report it as it happened, then make that connection once more and report both.
Marker: your part of @@LIVE_B12@@ (B12 parts (1) and (2), A22's parts; one line, at most 2,200 characters). Time limit: 75 minutes in all.`,
  },
  {
    key: 'b11',
    agent: 'net-engineer',
    title: 'The live checks of the review of step B11, part (1): no STUN name is looked up before Tor is up, with the release binary',
    what: `Read the ledger row first, in full, with its recipe and the run of 2026-12-01: grep -n "Review of step B11: the live checks after step B12" ${MAIN}/docs/VERIFICATION.md. Repeat part (1) with the release's own Linux binary from the unpacked zip, each run under "strace -f -tt -s 256 -e trace=network,write -o <file>" (strace is installed; traces go into your folder; they are large):
1. Through obfs4: a fresh home with bridges = "auto" in config.toml and "state/tor-transport" holding "obfs4" (mkdir -p <home>/state; printf obfs4 > <home>/state/tor-transport); "tornect doctor" there (report its tor: and direct connections: lines and every line under them: this version may add a line about the remembered bridge); "tornect host" for 300 s: its "tor: ready (via ...)" line and whether REACHABLE came; the trace must hold no STUN name (the DNS label "\\4stun" or one of stun.cloudflare.com, stun.l.google.com, global.stun.twilio.com, stun.nextcloud.com) and no syscall to port 53. NOTE: this version changed when a bridge goes first (a slice.2-style tor-transport file counts as two failed starts, so the bridge still goes first): say which rung the start used, from the tor: ready line.
2. "tornect connect <that host's id>" from the same home for 240 s after the host is stopped: no STUN name in the trace.
3. On plain Tor: a fresh home, "tornect host" for 300 s: the line number of "tor: ready (via direct Tor)" in the trace, no STUN name before it, and how many lines with a STUN name after it (the first one's delay after it); then a fresh home with "tornect connect <id of a host that is down>" for 240 s: the same.
4. The window: a fresh home, the release's tornect with no subcommand under xvfb-run with WAYLAND_DISPLAY unset (xvfb-run -a env -u WAYLAND_DISPLAY ...), its first-run question up and unanswered, for 200 s: no STUN name and no syscall to port 53 in the trace.
A case-insensitive grep for "stun" also matches EHOSTUNREACH: count with the DNS label and the names. Part (2) of that row (background mode) is NOT PERFORMED for this release (decision M1-123): do not try it; say so.
Marker: your part of @@LIVE_B12@@ (the review of step B11, part (1); one line, at most 1,300 characters). Time limit: 60 minutes.`,
  },
  {
    key: 'upgrade',
    agent: 'qa-engineer',
    title: 'The upgrade and mixed-version check against the published v0.1.0-slice.2, and the time a host takes to exit',
    what: `1. The published pre-release: download its three assets into a new empty folder of yours with "gh release download v0.1.0-slice.2 --repo Mxrider007/Tornect --dir <folder>"; "sha256sum -c SHA256SUMS" there; unpack its Linux zip; report its BUILD-INFO.txt commit line and the SHA-256 of its tornect (the ledger records fa51e7d6cf66967a6f579be90cffc32874b2bb2a71f882bff5ecb0a2eb09628f for it: compare).
2. Read ${MAIN}/tests/live/README.md and the head of ${MAIN}/tests/live/upgrade-check.sh, then run: cd ${MAIN} && tests/live/upgrade-check.sh <slice.2's tornect> <this release's tornect from your unpacked zip> > ${LOGS}/rel3-upgrade-check.log 2>&1 (10 to 40 minutes; Tor decides; it prints one PASS/FAIL/SKIPPED line per step and a summary; it exits 1 if a step failed). Report every step line and the summary exactly, the counts of PASS, SKIPPED and FAIL, and the path of its report. Run it with UPG3_LOG_FILTER=debug in the environment, so that a failure can be explained from the logs. Trial runs of this script on 2026-12-08 against a trial build gave 18 PASS, 3 SKIPPED (the two unattended steps, because polkit's policy file is not installed on this machine, and log-chain-V, because a viewer writes only its router-port lines and no router maps a port here) and 0 FAIL when nothing went wrong. If a step FAILS, read its log under ${LOGS}/upg3-* and say what the two programs printed; do not run the script a second time unless the failure was Tor not answering or the known limit of a very slow Tor circuit, which looks like this: the viewer prints "MEDIA FAILED: binding the media stream over Tor: the host closed the media stream without answering" (the slice.2 viewer prints it without the words "over Tor") and the host "media stream closed: it did not prove a live session" (at debug level "media stream sent no bind in time"; it happened in 2 of 33 sessions of the trial runs, once between two slice.2 programs). In those two cases run it once more, say so, and report both runs; the marker then names both.
3. After that, the time a host takes to exit after Ctrl-C, for both binaries, four runs each, in fresh homes: start "tornect host --capture test-card" under ptydrive, wait for REACHABLE (or 3 minutes), send Ctrl-C, and measure the seconds until the process is gone (one of four runs of the earlier version took 18 s on the first build VM, with no baseline). Report the eight times.
Marker: @@UPGRADE_CHECK@@ (the counts, which steps were SKIPPED and why, and the summary log's file name without its folder; one sentence on the exit times; one line, at most 900 characters). Time limit: 80 minutes.`,
  },
]

function runPrompt(t) {
  return `You run one of the checks that Tornect's release process asks for before a pre-release is tagged (Tornect is a remote-desktop program in Rust; read ${MAIN}/CLAUDE.md and ${MAIN}/docs/RELEASING.md first). Today is ${TODAY}. The pre-release is v${A.version}-slice.3, the beta; its notes are public and will quote the lines you report, and an independent reader will afterwards compare every line you report with your transcripts.

YOUR TASK (key: ${t.key}): ${t.title}
${t.what}

${A.note ? 'FROM THE ORCHESTRATOR:\n' + A.note + '\n\n' : ''}${HOUSE.split('${task}').join(t.key)}

Return the structured result.`
}

function verifyPrompt(results) {
  return `You are an independent reader for Tornect's release process (a remote-desktop program in Rust; read ${MAIN}/CLAUDE.md and ${MAIN}/docs/RELEASING.md first). Today is ${TODAY}. Five checks were run on the release candidate ${COMMIT} (the zips in ${DIST}) before the tag v${A.version}-slice.3, and each reports lines that will be quoted in the public release notes and in the ledger. Your task is to REFUTE the reports: find every line that is not in the transcript it names, every "pass" that its transcript does not show, every step the task asked for that the report passes over, and every text proposed for the notes that says more than was seen.

THE REPORTS:
${JSON.stringify(results, null, 1)}

How: for each step, open the transcript or log it names (they are under ${EV}/ and ${LOGS}/rel3-*; read-only) and find the quoted lines (grep -F); compare counts, times and hashes; check the smoke test's values against ${DIST}/SHA256SUMS and the unpacked BUILD-INFO.txt yourself (sha256sum, stat -c %s; the commit BUILD-INFO names must be ${COMMIT}'s full hash: git -C ${MAIN} rev-parse ${COMMIT}); check that the live checks used the release's own binary (the transcripts' command lines; its SHA-256 against BUILD-INFO.txt's line for tornect) and not a debug build; grep every transcript the marker texts quote from for IPv4 and IPv6 addresses and for this machine's host name (hostname), and check that no proposed marker text holds one; check with pgrep -af 'rel3-' that no test process is still running. Compare each proposed marker text with the same section of the published notes of v0.1.0-slice.2 (${MAIN}/packaging/release/NOTES-v0.1.0-slice.2.md): does it say NOT PERFORMED, FAILED or "not reachable" where that is what happened? A check that failed is not your failure to hide: report it as the release's result.

Read-only: change nothing, start no Tornect process, run no build. In your result: "blocking" lists every reported line or proposed sentence that is wrong or unsupported (file, place, what is wrong, your evidence, the text you would accept); "notes" the rest; the verdict says, check by check, what the release notes may state.

Never write this machine's host name, the owner's name, an e-mail address or an IP address into your result.`
}

const CORRECTION = { type: 'object', properties: { file: { type: 'string' }, where: { type: 'string' }, wrong: { type: 'string' }, evidence: { type: 'string' }, correct: { type: 'string' } }, required: ['file', 'where', 'wrong', 'evidence', 'correct'] }
const CHECKRESULT = {
  type: 'object',
  properties: { verdict: { type: 'string' }, blocking: { type: 'array', items: CORRECTION }, notes: { type: 'array', items: CORRECTION }, read: { type: 'string' }, not_read: { type: 'string' } },
  required: ['verdict', 'blocking', 'notes', 'read', 'not_read'],
}

async function run(prompt, opts) {
  try { return await agent(prompt, opts) } catch (e) { log(`${opts.label}: ${String(e).slice(0, 300)}`); return null }
}

phase('Run')
const tasks = A.only ? TASKS.filter(t => A.only.includes(t.key)) : TASKS
const done = await parallel(tasks.map(t => () =>
  run(runPrompt(t), { label: `check:${t.key}`, phase: 'Run', schema: RESULT, agentType: t.agent, model: 'opus', effort: 'high' }).then(r => ({ key: t.key, title: t.title, result: r || 'MISSING' }))))
const results = {}
for (const d of done.filter(Boolean)) results[d.key] = d.result
log(`release checks: ${Object.entries(results).map(([k, r]) => `${k}: ${r === 'MISSING' ? 'MISSING' : r.steps.filter(s => s.status === 'pass').length + '/' + r.steps.length + ' pass'}`).join(', ')}`)

phase('Verify')
const v = await run(verifyPrompt(results), { label: 'verify:release-checks', phase: 'Verify', schema: CHECKRESULT, agentType: 'security-reviewer', model: 'opus', effort: 'high' })
return { commit: COMMIT, results, verify: v || 'MISSING' }
