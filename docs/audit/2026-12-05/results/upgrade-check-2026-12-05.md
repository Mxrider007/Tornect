## Upgrade and mixed-version check: OLD (slice.2) vs NEW (Arti 0.49 debug build)

Every step that could be run passed, in two full live runs over real Tor. The unattended steps were SKIPPED because granting needs a polkit re-authentication that cannot be done on this machine. No step failed. No retries were needed. No tornect processes are left running.

### Script
- `/home/mx/Tornect/target/tools/upgrade-check.sh OLD_BIN NEW_BIN`. It is a wrapper that checks its inputs and then runs `python3 -I` on `/home/mx/Tornect/target/tools/upgrade-check.py`, which drives `/home/mx/Tornect/target/tools/ptydrive.py`.
- Example: `/home/mx/Tornect/target/tools/upgrade-check.sh /home/mx/Tornect/target/dist/stage/tornect-0.1.0-linux-x86_64/tornect /home/mx/Tornect/target/tools/tornect-arti049-debug`
- Exit 0 if no step failed (SKIPPED does not count as a failure), 1 if any step failed, 2 on a usage error or if a tornect is already running on an `upg3-` home.
- A run takes about 10 minutes. Optional environment settings: `UPG3_MEDIA_SECS` (default 20), `UPG3_LOG_FILTER` (default warn; both binaries get `--log warn`), `UPG3_TEST_DIR`, `UPG3_LOG_DIR`.
- Each run creates fresh homes `target/tornect-test/upg3-<run>-{h,v,v2,h2,v3}` and logs `target/tmp/logs/upg3-<run>-*`. That includes `-summary.log`, `-snap/<tag>/` (text copies of state files; key files are only hashed) and `-diff-<a>-<b>.txt`.
- **How the codes are compared:** ptydrive gets no answer rules. The script reads both logs and types every answer itself through the FIFOs, 1.6 s after each question.
  - It answers `yes` on the host only if the host's `code: NNN NNN` equals the viewer's `It must be exactly NNN NNN.`.
  - It answers `yes` on the viewer only if the code in `Did it show NNN NNN?` equals the host's code.
  - Otherwise it types `no` and records a FAIL. An unexpected pairing question on either side is also refused and recorded as a FAIL.
  - The session question (`SESSION REQUEST` … `refuses (60 s):`) is answered `a`.
- **Retry rule:** if a viewer ends before the host's user saw any request, the script waits 60 s and retries once, and reports it. This never happened.

### Runs
- **Run 1:** did not start (exit 2). My own check for running processes matched the calling shell; I fixed the pattern.
- **Run 2:** `20261205-203550`, 17 PASS, 2 SKIPPED, 0 FAIL, exit 0.
- **Run 3** (final script, plus the sessions.log chain check): `20261205-204559`, 19 PASS, 2 SKIPPED, 0 FAIL, exit 0. Console output: `/home/mx/Tornect/target/tmp/logs/upg3-console-run3.txt`.
- After run 3 I changed one pattern in the error search (`identity` became `\bidentity\b`) to fix a false hit described below. I re-checked it against run 3's logs (0 hits) but did not do another live run.

The lines below are from run 3. Log names drop the `upg3-20261205-204559-` prefix.

### Step 1: PASS (OLD host H, OLD viewer V)
- `id`: H tornect zum4qrjp, device qavxhras; V tornect ao766a2x, device yrmc4wex.
- The OLD host was reachable after 45 s (78 s in run 2).
- Host printed `code: 513 318   <- must match the code on that device` and `Pair? Type \`yes\`…`.
- Viewer printed `It must be exactly 513 318.` and `Did it show 513 318? Type \`yes\` only if the codes matched (50 s):`.
- Result: `ROUTE direct internet`, `PATH prflx 1030 ms`, `MEDIA OK pictures=305 units=305 keyframes=1 errors=0 size=1280x720 fps=15.0 kbps=6`, host `SESSION ROUTE bace202be0de478e direct`, viewer ended with `SESSION ENDED (by you)`.
- Logs: s1-host-old.log, s1-viewer-old.log.

### Step 2: SKIPPED (unattended grant with OLD)
- `unattended status` printed `Unattended access: OFF | Keystore: file`.
- `unattended grant <V device> --preset my-machines` asked for the password twice (a test-only password) and then printed, with exit 1:
  `Error: re-authentication: re-authentication unavailable: polkit action \`org.tornect.grant\` is not registered on this host — install org.tornect.policy (polkit/ in the Linux release zip, packaging/polkit/ in the source) into /usr/share/polkit-1/actions/ and restar (0x0100)` followed by `This operation increases access, so it needs OS re-authentication (§B.8.6.2).`
- The policy is not installed in /usr/share/polkit-1/actions, so no dialog appeared. I did not work around it (the `TORNECT_DEV_REAUTH` escape was not used, and the script removes all `TORNECT_*` variables).
- The refusal added a `grant_mutation_refused` record to H's sessions.log.
- Log: s2-ua-grant-old.log.

### Step 3: NEW on the homes OLD created and paired
- **id:** PASS. H and V show the same Tornect IDs and device IDs, `created=false` (logs s3-id-h-new.log, s3-id-v-new.log).
- **doctor (H and V):** PASS, exit 0, `host identity: present`, `device identity: present`, sessions.log 8 and 2 records. One note: `lyrebird=UNAVAILABLE` because the debug binary has no `pt/` folder beside it.
- **devices:** PASS. NEW's `devices --json` output on H is identical to OLD's.
- **config show (H and V):** PASS. NEW's effective config differs from OLD's in 0 lines.
- **unattended status:** PASS, exit 0.
- **Host reachable:** PASS, after 10 s under the same ID zum4qrjp.
- **Session without a new pairing:** PASS. No pairing question on either side. Host showed `SESSION REQUEST: "upg3 viewer A" …`, answered `a`. Viewer: `ROUTE direct internet`, `PATH srflx 1474 ms`, `MEDIA OK pictures=306 … errors=0 size=1280x720 fps=15.1`. Logs s3-host-new.log, s3-viewer-new.log.
- **Unattended after upgrade:** SKIPPED, because no grant exists.
- **Error search:** PASS, 0 hits for ConfigParse, IdentityMismatch, "could not read", "invalid", "corrupt", or parse/store/keystore/identity on a warning or error line, across 10 logs.
- **State-file changes, s2 to s3:**
  - sessions.log: H got 5 lines and V got 2, nothing removed.
  - host.lock and unattended.lock: the stored PID changed.
  - Not touched by NEW: trusted-devices.toml, known-hosts.toml, config.toml, tor-transport and both key files. There was no rewrite and no reordering.

### Step 4: mixed versions, paired homes, no new pairing
- **4b OLD viewer to NEW host:** PASS. V had already been used by NEW. `ROUTE direct internet`, `MEDIA OK pictures=306 … errors=0`, host `SESSION ROUTE c04103bcf505ae4f direct` (s4b-viewer-old.log, s4-host-new.log).
- **4a NEW viewer to OLD host:** PASS. This is OLD rolled back onto an H that NEW had used 3 times. The OLD host was reachable after 43 s. `MEDIA OK pictures=304 … errors=0`, `PATH srflx 1425 ms` (s4a-viewer-new.log, s4a-host-old.log).
- **Services stream (clipboard, chat, files):** not carried by the command-line viewer. `connect` has no switch for it; the source says "the terminal viewer opens none" (`WatchOptions.services`), so it was not exercised in either direction.

### Step 5: the host ends mid-session
The script sent Ctrl-C to the host 20 s after the viewer's `ROUTE` line.
- **5a NEW viewer:** PASS. The viewer ended by itself 0.9 s later with exit status 0 and printed:
  - `MEDIA OK pictures=306 units=306 keyframes=1 errors=0 size=1280x720 fps=14.7 kbps=6`
  - `MEDIA CARD first=0 last=305 in-order`
  - `MEDIA QUALITY …`
  - `MEDIA ENDED by the host (ended by the host)`
  - `SESSION ENDED by the host (USER)`
  - The host printed `session ended: ended here (USER)` and `screen sharing stopped (session over, ended by the host)`. Logs s5a-viewer-new.log, s4-host-new.log.
- **5b OLD viewer, NEW host:** PASS. The viewer ended 0.6 s later, exit 0, with the same five lines (`MEDIA OK pictures=303 … errors=0`, then `MEDIA ENDED by the host (ended by the host)`, then `SESSION ENDED by the host (USER)`). Logs s5b-viewer-old.log, s5b-host-new.log.
- In neither case did the viewer try to connect again, and neither hung.

### Step 6: first pairing across versions
- **6a fresh OLD viewer V2 to NEW host H:** PASS. Host showed `code: 600 027`; viewer showed `It must be exactly 600 027.` and `Did it show 600 027?`. Then `MEDIA OK pictures=307 … errors=0` (s6a-viewer-old-fresh.log).
- **6b fresh NEW viewer V3 to fresh OLD host H2:** PASS. Codes `271 749` on both sides. `PATH prflx 1177 ms`, `MEDIA OK pictures=306 … errors=0` (s6b-viewer-new-fresh.log, s6b-host-old-fresh.log).
- Run 2 gave the same results (codes 243 473 and 831 748).

### sessions.log chain: PASS
H has 38 records and V has 12, written in turn by OLD, NEW, then OLD again. Every `prev` field equals the sha256 of the previous line, with no break.

### State files (run 3, sha256 first 16 hex: s1 / s2 / s3 / end)
"(same)" means the hash did not change at any point.

| File | s1 | s2 | s3 | end |
|---|---|---|---|---|
| H config.toml | 365770c09eac8008 | (same) | (same) | (same) |
| H logs/sessions.log | 00cf51629a77ac46 | bc2e144f11277ac1 | 0ae38ceef5bd9ab8 | e44388a90a430cad |
| H state/trusted-devices.toml | 477af19210df9e9a | (same) | (same) | 21a988f6a059b077 |
| H state/keys/host-identity.ed25519-seed.secret | ae047df1fdf5c3ea | (same) | (same) | (same) |
| H state/keys/device-identity.ed25519-seed.secret | 9d959c4253862dcb | (same) | (same) | (same) |
| H state/tor-transport | d15690f08a575024 | (same) | (same) | (same) |
| H state/host.lock (PID only) | f4de68cb222025ce | f4de68cb222025ce | d21a22f8bc45f484 | a4b03f1e2a9195eb |
| H state/unattended.lock (PID only) | f4de68cb222025ce | 95bad55c5cf309a7 | d21a22f8bc45f484 | a4b03f1e2a9195eb |
| V config.toml | 35e49bdc8b45fb27 | (same) | (same) | (same) |
| V logs/sessions.log | 789886ebd337998f | 789886ebd337998f | eaecd436098d6528 | fba5994fd6fac2ed |
| V state/known-hosts.toml | e495564bd54964e1 | (same) | (same) | (same) |
| V state/keys/host-identity.ed25519-seed.secret | 427c3e15f5dbb3c2 | (same) | (same) | (same) |
| V state/keys/device-identity.ed25519-seed.secret | d499dc045897ec0d | (same) | (same) | (same) |
| V state/tor-transport | d15690f08a575024 | (same) | (same) | (same) |

- trusted-devices.toml changed only at the end: V2's pairing (made by NEW) appended `[[devices]] device=r5kaiovg… label="upg3 viewer B" paired_at/last_seen`.
- Both homes also contain empty `.tornect-private` markers (e3b0c442…, in the home root, cache/, logs/ and state/). H also keeps `state/ipc.sock`, a socket file left after the host exits, in both versions.
- No `hosts.toml`, `address-book.toml` or unattended store exists in either version.
- `config.toml` was written by OLD's `config init`; the script then set `device_name` to a neutral test name before taking the first hashes.

### Unexpected or worth knowing
- **The OLD grant error is cut off mid-word** ("and restar (0x0100)"). I did not check whether NEW does the same.
- **NEW reached REACHABLE in 9–22 s, OLD fresh homes in 43–78 s.** This is not a fair speed comparison: H's descriptor had been published minutes earlier. OLD on H after NEW took 12 s in run 2 and 43 s in run 3.
- **The debug NEW has no lyrebird beside it,** so it printed `tor: obfs4 bridges unavailable` and `Snowflake unavailable` and connected via `direct Tor (1/1)`, where OLD uses `(1/3)`. This comes from where the binary sits, not from the code.
- **Warnings seen in both OLD and NEW:**
  - two `WARN zbus::proxy: Failed to populate properties cache … /org/freedesktop/portal/desktop/{request,session}/…` lines and `warning: the panic key is not bound…` at every host start;
  - `WARN tornect_signal::tor::node: muted a tokio teardown panic (Arti PoW-manager blocking thread; tor-hsservice pow/v1.rs) during runtime shutdown` at every host stop;
  - `control session with no injector` on every session (expected with the test card).
- **Tor-side warnings:** `tor_circmgr::hspool: Too many preemptive onion service circuits failed` (OLD host in step 1, NEW viewer in 5a), `tor_dirmgr::bootstrap: error while downloading` (OLD viewer, run 2), and `tor_guardmgr::guard: Questionable guard: 52.2% of circuits died…` (OLD host in 4a, run 3). The guard warning was a false hit of my `identity` pattern (it names `ed_identity`), which is the pattern I fixed after run 3.
- **Viewer exit status is 0 even when the host ended the session,** and the reason printed is `(USER)`.
- **A viewer's sessions.log holds only `router_port opened/closed upnp` records,** in both versions, with no pairing or session events. In both runs the fresh NEW viewer V3 wrote no sessions.log at all, while every other viewer session (OLD and NEW, on V and V2) logged the UPnP pair. I did not investigate why.
- **Prompt wording is identical in OLD and NEW** (pairing, confirmation and session questions).
- **The test grant password appears in plain text** in the s2-ua-grant-old logs, because ptydrive logs what it types.
- **This machine's host name** appears 0 times in either run's logs. Test device names are "upg3 host A/B" and "upg3 viewer A/B/C".

### Not checked
- **Unattended access across versions** (grant, PAKE authentication, lockouts): not possible here without the polkit policy and someone to answer the dialog. The script's `--unattended` branch is written but has never run.
- **The services stream** (clipboard, chat, files): not reachable from the command line.
- **Tor-relayed media:** every session went `direct internet`; `--tor-only` was not run.
- **Bridges** (obfs4 / Snowflake) with NEW.
- **Desktop capture:** the test card only.
- **Windows and macOS.**
- **The real NEW release binary:** this was a debug build; re-run the script with the release binary.

### Clean-up
- `pgrep -af 'tornect[^ ]* --home [^ ]*/upg3-'` finds nothing.
- No `.ctl` FIFOs are left.
- The homes `/home/mx/Tornect/target/tornect-test/upg3-20261205-203550-*` and `upg3-20261205-204559-*` are kept as evidence.
- Nothing was built, no tracked file was edited, no git command was run, and base-h / base-v were only listed, never touched.

### Files
- `/home/mx/Tornect/target/tools/upgrade-check.sh`
- `/home/mx/Tornect/target/tools/upgrade-check.py`
- `/home/mx/Tornect/target/tmp/logs/upg3-20261205-204559-summary.log` (also `upg3-20261205-203550-summary.log` for run 2)
- `/home/mx/Tornect/target/tmp/logs/upg3-console-run2.txt`, `/home/mx/Tornect/target/tmp/logs/upg3-console-run3.txt`
- `/home/mx/Tornect/target/tmp/logs/upg3-20261205-204559-diff-s1-s2.txt`, `-diff-s2-s3.txt`, `-diff-s3-end.txt`
- `/home/mx/Tornect/target/tmp/logs/upg3-20261205-204559-snap/`
