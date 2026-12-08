# Integration review, theme "files and locks": the findings this group answers, word for word

Source: target/tmp/results/integration-review-run1.json (review:files-locks = the security reviewer who read the merged tree at 41caaaf8; verify:files-locks:storeless-host-untagged-log = the second reader who tried to refute the medium finding and could not).

## MEDIUM: A host that started without the unattended store writes untagged lines into a keyed sessions.log, and the tamper check stays broken from then on (`storeless-host-untagged-log`)

**Scenario.** 1. Unattended access was turned on once in this home. K_master is in keys/, every sessions.log line since then is tagged, and the store keeps the chain head.
2. The owner closes Tornect and runs `tornect install`. It refuses while a host runs, then holds the unattended store for its whole run (install_cmd.rs:456-458 on Linux, 473-475 on Windows). At the question "Start Tornect when I sign in?" the owner opens Tornect from the menu entry the install has just written. This is the designed case B21 (install_cmd.rs:378-385, the `OpenedWhileAsking` tests). Other ways in: `tornect unattended grant ...` waiting at its OS password dialog, or any offline `tornect unattended`/`devices`/`backup` command that runs at the moment a host starts.
3. The window's host_role takes the host lock. wire_window calls host_context, GrantStore::open calls take_lock, and take_lock returns StoreError::Locked (store.rs:262-272). The host runs store-less (M1-46). Its one log handle is `SessionLog::new(paths.sessions_log())`, with no K_log (host.rs:775-778). The router-mapping lines are switched onto that handle (host.rs:881-883); before this, they went keyed through append_keyed. The services lines use the same handle (ui/backend.rs:2254-2257).
4. Every line this host writes is untagged. That covers the owner's own attended sessions. It also covers lines the owner does nothing for: a stranger who knows the ID sends bare HELLOs, and followups-a's host-wide `pair_rejected` line is written. Or r2-host-cli-1's NOT_ASKED/WITHDRAWN line is written.
5. The next start with the store runs load_locked, then verify_chain. The walk reaches the untagged line and stops with "untagged line after the chain started" (session_log.rs:1678-1685). That check applies wherever the stored head is. check_log prints "warning: sessions.log: log modified or truncated at line N", and the readiness row "Session log intact" turns red (host.rs:614-629, readiness.rs:302-307). verify_log advances the head only on Valid or MissingHead (store.rs:1505-1508). walk returns at the first break, so no later line's tag is ever checked.
This repeats at every start until Rotate ID, or until about 100 MiB of later log rotates the line out. The owner learns to ignore the red row, and §B.8.13's tamper evidence is off for everything written after that point.

**Where.** apps/tornect/src/host.rs:752-778 (the Err arm of host_context and the unkeyed fallback handle), host.rs:875-883 (router lines switched onto it), apps/tornect/src/ui/backend.rs:2254-2257 (services lines), crates/tornect-core/src/session_log.rs:1678-1700 (the verifier), crates/tornect-core/src/unattended/store.rs:252-272, 1495-1520, apps/tornect/src/install_cmd.rs:378-385, 456-458, 473-475

**Groups.** M1-46's store-less host (in slice.2: f6d19142 router lines, 81829047 B21) meets three groups. followups-a: bare HELLOs and other stranger-caused refusals now write host-wide lines, so a stranger can produce the untagged line. r2-host-cli-1: its HIGH finding and fix 2c72d3d7 set the rule that every sessions.log writer outside the store takes K_log, and its reviewer wrote "everywhere else, a sessions.log writer outside the host takes the log key first". The store-less host is the one writer that does not. r2-host-cli-3: its brief listed every writer, and its review checked that each takes the sidecar lock, not that each is keyed.

**Evidence.** From reading; no run (a new test would have to be added to the snapshot, which this review may not change). Code: host.rs:775-778 `let log = ctx.as_ref().map_or_else(|_| SessionLog::new(paths.sessions_log()), |ctx| ctx.log.clone());`. The only places that key a handle are the store itself, refusals.rs:118-128, ua_client.rs:779-787 and two tests in direct.rs (grep for set_log_key/current_log_key). No store-less code path keys one. The verifier's verdict on an untagged line beyond the head of a keyed chain was measured by r2-host-cli-1's fix author on the identical case (results/r2-host-cli-1.json, fixup outcome 1): `refusals.rs:330:9 assertion left == right failed, left: (Broken { file: "sessions.log", line: 2, reason: "untagged line after the chain started" }, 0), right: (Valid, 1)`. Why no test catches it: the store-less tests (unattended.rs `the_storeless_host_refuses_show`, `a_storeless_host_refuses_set_level_none`, install_cmd's OpenedWhileAsking tests) never create K_master and then check the chain. `a_keyed_log_stays_intact_after_clearing` covers only clear().

**Fix.** In wire_window's Err arm, key the fallback handle the way refusals::keyed_log and ua_client::append_own do: `GrantStore::current_log_key(&FileSecretStore::open(paths.keys_dir())?)`, then `set_log_key`. Where K_master exists but cannot be read (KeystoreLocked), write nothing through the handle and warn once with a count, as append_own does, rather than write untagged lines.
Reading the key once at wire time is enough. While this host holds the host lock, no process can create or wipe K_master: offline access-increasing operations refuse through HostLockActivity, and rotate-id and clear-refusals need the host lock. Reading it at each append is the simplest correct choice.
Test: bootstrap a store (MutationGuard::master_on), hold `unattended.lock` with GrantStore::open_offline, call host::wire (store-less), write one audit line, drop everything, reopen the store as a host. Assert `take_found_log()` is Valid with tagged_beyond_head >= 1. Today it is Broken, "untagged line after the chain started".

## LOW: Writers outside the store read the log key before they take the sidecar lock, so an untagged line can land after the first tagged one (`log-key-read-outside-the-sidecar-lock`)

**Scenario.** 1. A `tornect connect` process (ua_client::append_own), or `tornect devices --clear-refusals` (keyed_log, read once for N lines), reads `current_log_key`. It gets None, because K_master does not exist yet.
2. Its append waits for sessions.log.lock, which another append holds. The wait can last up to 3 s (r2-host-cli-3).
3. Meanwhile the window host bootstraps (master_on): it writes K_master, the store write, then the tagged UnattendedEnabled line.
4. The waiting append then goes in untagged, after the first tagged line. verify_chain reports "untagged line after the chain started", with the same permanent consequence as the medium finding.
The timing is narrow. It needs a bootstrap during another process's lock wait. clear-refusals cannot race an offline bootstrap, because it holds the host lock. It can only happen against the window's own bootstrap, from a viewer process.

**Where.** apps/tornect/src/ua_client.rs:778-788; apps/tornect/src/refusals.rs:78-86, 113-129; crates/tornect-core/src/session_log.rs:1332-1339 (the sidecar lock is taken only inside append_chained); crates/tornect-core/src/unattended/store.rs:1142-1171

**Groups.** r2-host-cli-3 (sidecar lock with a 3 s wait) meets r2-host-cli-1 (keyed_log) and the keyed append_own of the first round

**Evidence.** From reading. The key is fixed on the handle (`log.set_log_key(key)`) before `log.append(record)`. lock_for_append runs inside append_chained, after the key was read. walk breaks on an untagged line once tagged_started is set (session_log.rs:1678-1685).

**Fix.** Read the key under the sidecar lock. For example, add a SessionLog append that takes a key provider and calls it after lock_for_append and before it builds the tag. Route append_own and keyed_log through that append.

## LOW: A sessions.log rotation that Windows refuses fails the append itself, so every line is lost for as long as the refusal lasts (`rotation-failure-drops-the-line`)

**Scenario.** 1. On Windows, sessions.log has reached 10 MiB.
2. The owner watches it with a tool that opens files without FILE_SHARE_DELETE, for example PowerShell `Get-Content -Wait`.
3. The next append calls rotate_if_needed. The rename of sessions.log to sessions.log.1 fails with a sharing violation. rename_unless_gone tolerates only NotFound, so append_chained returns Err and writes nothing.
4. Every later append retries the rotation and fails the same way, until the tool closes. Attended lines are dropped with a warning (fsm/mod.rs:630-632). The store owes its outcome lines, and so unattended requests are answered UA_BUSY. That fails closed, but it leaves gaps in the evidence.

**Where.** crates/tornect-core/src/session_log.rs:941-953, 1258-1282, 1340

**Groups.** r2-host-cli-3 (rotation now inside the sidecar lock) meets followups-b1 (owed outcome lines make a failed append block unattended access) and Windows share-mode rules. Rust's own readers open with share-delete; I did not check this against std's Windows code.

**Evidence.** From reading: `self.rotate_if_needed()?;` sits before the write in append_chained, and any rename error other than NotFound returns Err.

**Fix.** When rotation fails with anything but NotFound, warn once and append to the live file anyway, then retry the rotation at the next append. A file a little over 10 MiB is better than a lost line.

## LOW: append_chained writes its warnings to stderr while it holds sessions.log.lock, so a blocked terminal makes other processes' appends fail (`warnings-written-under-the-sidecar-lock`)

**Scenario.** 1. A terminal `tornect host` runs, and a `tornect connect` from the same home has appended a line, so the host's cached tail no longer matches.
2. The host's terminal output is paused (Ctrl+S, XOFF) or its stderr pipe is full.
3. The host's next append takes the sidecar lock, then calls `tracing::warn!("sessions.log was appended to by another writer...")` (or the torn-line warning). The stderr layer writes synchronously, so the host blocks while it holds the lock.
4. Every other process's append (the offline CLI, `tornect connect`, clear-refusals) fails after 3 s, then after 100 ms each time. A refused clear-refusals or unattended change says that sessions.log could not record it.

**Where.** crates/tornect-core/src/session_log.rs:1339-1360; crates/tornect-core/src/telemetry.rs:429-444 (the stderr layer writes synchronously)

**Groups.** r2-host-cli-3 (the sidecar lock across the tail read and the append) meets the telemetry layers (the stderr layer that every process installs)

**Evidence.** From reading: both warnings are emitted after `let _lock = self.lock_for_append()?;` and before the write and fsync.

**Fix.** Record the two conditions in local flags and emit the warnings after the AppendLock has been dropped.

## LOW: `tornect devices --clear-refusals` is a second holder of the host lock that is not a host (rotate-id is the first, already known): a sign-in start during it exits silently (`non-host-holders-of-the-host-lock`)

**Scenario.** 1. clear() holds the host lock while it opens the keystore (with its sweep), appends one line per device (each append can wait 3 s on a stalled sidecar lock, then 100 ms each), and saves the file.
2. A sign-in start (`tornect --background`) during that time finds a holder in background_already_running, exits with code 0, and nothing hosts until the next start.
3. `tornect panic` says a host runs with no control channel.
4. A `tornect host` started at that moment refuses with "another `tornect host` is already running (pid of the clear command)".

**Where.** apps/tornect/src/refusals.rs:55-91; apps/tornect/src/main.rs:960-962; apps/tornect/src/unattended.rs:2579-2584

**Groups.** r2-host-cli-1 (clear-refusals holds the host lock) meets r2-host-cli-3 (the sidecar wait inside that hold). This is the same class as the known note on rotate-id in the review of r2-host-cli-3.

**Evidence.** From reading. holder() is Some for any holder, and background_already_running returns Ok(()) on it.

**Fix.** Write a marker into host.lock (for example "clear-refusals <pid>" or "rotate-id <pid>"). Let background_already_running and probe tell a host from a command: a background start that finds a command waits for the lock rather than exiting. Say this in the release notes.

## The second reader on the medium finding

Holds: True; severity: medium.

**Reasoning.** I checked that the snapshot is at 41caaaf8 and followed the scenario through the code. I found no guard that stops it.

1. A host can start without its store while K_master exists. install_cmd.rs:456-458 (Linux) and 473-475 (Windows) check that no host holds the host lock, then call `unattended::offline_context(paths)`. That takes `unattended.lock` through `GrantStore::open_offline` → `take_lock` (store.rs:331), and the install holds it until it returns. `offer_sign_in` (install_cmd.rs:378-385) is written for a host that starts during that time (B21). The window's host role takes `HostLock::acquire` (ui/backend.rs:2162), then `wire_window` → `unattended::host_context` → `context` → `GrantStore::open` → `take_lock`. That returns `StoreError::Locked` before any key is read (store.rs:252-272). Nothing retries or waits. Decision M1-46 deliberately keeps this host running without its store and rejects refusing it a start. The CLI host (`wire_cli` → `wire` → `wire_window`) behaves the same way.

2. Every line that host writes is untagged. In the Err arm, host.rs:775-778 builds `SessionLog::new(paths.sessions_log())`. `SessionLog::new` has no key, and the only ways to key a handle are `set_log_key` calls in store.rs, refusals.rs:118-128, ua_client.rs:779-787 and the tests in direct.rs. None of them is on this path. `HostAudit` wraps that handle. Router lines go onto it through `router.hosting(audit.log())` (host.rs:881-883), and the services observer uses it too (ui/backend.rs:2254-2257). The comment at host.rs:875 says the handle is "keyed by the store", which is false in this arm. A stranger can trigger a line: `refuse_pairing` records `AuditEvent::PairRejected { host_wide }` (fsm/host.rs:2409-2423) for any key. The owner's own attended pairings and sessions are logged there as well.

3. The next host start that has its store finds the chain broken. `verify_chain` (session_log.rs:1683-1690) returns `Broken "untagged line after the chain started"` for `(Some(key), None)` once `epoch_passed && tagged_started`, wherever the stored head is. `verify_log` (store.rs:1495-1520) moves the head forward only on `Valid | MissingHead`, and the walk stops at the first break. So the readiness row stays red at every start, and no line after that point has its tag checked. It stays that way until something resets the key epoch (Rotate ID, or probably turning unattended access off and on, which I did not trace) or until log rotation drops the line.

4. The project's own documents call this a defect. VERIFICATION.md:101 says that once K_master exists every sessions.log writer must use a keyed handle. VERIFICATION.md:2021 (f6d19142) measured exactly this failure when a router writer used an unkeyed handle. A19 fixed the same symptom for a locked keystore. m1-state.md:652 has listed "O1 (a store-less host's untagged sessions.log lines)" as UNVERIFIED since M1, and no later group closed it. r2-host-cli-1 keyed the offline writers (refusals.rs, ua_client.rs) but not this in-process host fallback. Its fix author measured the same verifier result on the same kind of line: `Broken { line: 2, reason: "untagged line after the chain started" }` (tmp/results/r2-host-cli-1.json).

Things I checked for and did not find: a guard that refuses or delays the host while the store lock is held (M1-46 rejects that explicitly), a store-less path that keys the handle, and any reconciliation in `start_upkeep`, `check_log` or `verify_log` that re-anchors after a break. The window opens only through the owner's own actions, but it is a designed path (B21). Once open, lines from strangers or from the owner break tamper evidence permanently. That is persistent loss of evidence in sessions.log, so medium is right. It is not high, because no secret is read and no limit is defeated.

**Evidence.** I ran nothing. Reading settled the question, and the verifier's verdict on this kind of line has already been measured twice in the project's records. No new test could be added to the snapshot.

Code I read in the snapshot:
- host.rs:752-778 (the Err arm, then `map_or_else(|_| SessionLog::new(paths.sessions_log()), |ctx| ctx.log.clone())`) and 875-883
- unattended.rs:1005-1080 (`host_context` → `context` → `GrantStore::open(...)?`)
- store.rs:252-280 (`take_lock` returns `Locked`), 331 (`take_lock` runs before the load), 558-562 (`current_log_key`) and 1495-1520 (`verify_log`)
- session_log.rs:1140-1163 (handles start with no key) and 1683-1700 (the break on an untagged line, then the check beyond the head)
- install_cmd.rs:378-385 and 456-477
- ui/backend.rs:2162 and 2254-2257
- fsm/host.rs:2409-2423 (host-wide `PairRejected`)
- refusals.rs:105-129 and ua_client.rs:770-788 (the keyed writers)

Records I read:
- VERIFICATION.md:101 (the rule that every writer is keyed), :2021 (an unkeyed router handle measured at `Broken "untagged line after the chain started"`) and :58 (A19)
- m1-state.md:652 ("O1 (a store-less host's untagged `sessions.log` lines)", UNVERIFIED and never closed)
- decisions.md M1-46 (refusing to start on `Locked` is rejected) and M1-122
- tmp/results/r2-host-cli-1.json (the measured result: `left: (Broken { file: "sessions.log", line: 2, reason: "untagged line after the chain started" }, 0), right: (Valid, 1)`)

I did not trace whether turning unattended access off and on resets the epoch, and I did not run the finding's proposed test.

**On the proposed fix.** Mostly yes. Keying the fallback handle in `wire_window`'s Err arm with `GrantStore::current_log_key(&FileSecretStore::open(paths.keys_dir())?)` and `set_log_key` closes the common case. Refusing to write untagged lines on `KeystoreLocked` matches refusals.rs and ua_client.rs.

There is one gap if the key is read only once, at wire time. An offline command already in flight (the one holding `unattended.lock`) runs `HostLockActivity`'s last check before its write. If that check passes just before the host takes the host lock, the command can still create K_master and the epoch line after the host has read `None`. The host's lines then land untagged past the new epoch. Reading the key at each append, the finding's own "simplest correct" option, closes that race. A key read before a wipe is harmless: lines tagged under a wiped key come before the next bootstrap's epoch and are only checked by their links.

What the fix costs:
- On `KeystoreLocked`, writing nothing drops the store-less host's audit lines (attended pairings and sessions) for that run. That is itself lost evidence, so a count warning on stderr is the least it should leave. Holding the lines back as the store does (A19) would be better, but the store-less host has nowhere to hold them.
- One keystore read per append, or one per start.
- The comment at host.rs:875 ("keyed by the store") should be corrected as well.

I know of no existing test that asserts the store-less host's lines are untagged, so nothing should break. The proposed test (bootstrap the store, hold `unattended.lock` offline, wire without the store, append, reopen as a host, expect `Valid` with tagged_beyond_head >= 1) fails today with `Broken "untagged line after the chain started"`, judging by the verifier code above.

## What the reviewer found sound (do not break it)

- Lock order between processes: tornect host, the window's host_role/wire_window and rotate-id take the host lock (1 s bounded) before the store lock (try only) and then sessions.log.lock (3 s, then 100 ms). The offline CLI and install take the store lock, then the sidecar lock. clear-refusals takes the host lock, then the sidecar lock. A viewer takes the sidecar lock only. The daily file waits 100 ms. No cycle exists, and every wait between processes is a try or bounded, so two processes cannot deadlock.
- Lock order inside a process: the guard or store state mutex comes before the SessionLog chain mutex, which comes before the sidecar lock. No path holds the chain mutex or the sidecar lock and then takes the store mutex. The window's manager operations and Rotate ID run in spawn_blocking (backend.rs:3289-3647).
- Lockouts persist when an append is refused: charge rolls back and returns Store, so no KE2 is sent (limiter.rs:552-567). settle owes its line, and every later store write fails until the line is written (limiter.rs:684-691, store.rs:641-650, 1003-1004). A pending charge on disk is settled as a failure at the next load, with its abandoned line or the line owed.
- Rotate ID with owed lines: wipe_locked appends the owed lines first, best effort. The remaining loss when that fails is the known open item of followups-b1.
- The daily file: writes go through tracing_appender's lossy non-blocking channel, so no caller blocks on the file. The cap is counted under the file lock. A writer whose wait ran out tries without waiting until it gets the lock again. The file is reopened once a minute after a failed open, and prune touches only regular files with the exact daily name.
- Rotate ID's purge (CLI and window): only exact daily names are touched, sessions.log, its rotations and sessions.log.lock never. Today's file is emptied in place under its lock (100 ms). The window rotates only after Tor has stopped (backend.rs:3581-3586). The CLI holds the host lock and the store lock throughout.
- New log lines and remote-chosen bytes: sessions.log records are serialized by serde_json (escaped). The labels and details in the new lines are pinned labels or fixed names. The start-error line and the panic lines (r2-windows) are cleaned of control characters and capped (start_error.rs:140-195; at most 3 panic lines a run), so no forged line reaches the daily file through them. The daily byte cap applies to every tracing line, Arti's and lyrebird's included.
- Windows mandatory locks: sessions.log.lock is a separate empty file that nobody reads, so readers and the rotation of sessions.log never meet a byte-range lock. The keystore closes its temporary before the rename or link. The sweep takes try_lock before deleting. Byte-range locks do not block DeleteFile, and Rust's std opens with FILE_SHARE_DELETE (from memory, not checked against std's Windows code).
- Keystore sweep against live writers: a temporary is locked while it is written and synced, protected by the 60 s age rule after its unlock, and links are never followed. The per-line FileSecretStore::open in append_keyed and keyed_log sweeps under the same rules.
- Leftovers after a crash: a leftover sessions.log.lock is harmless (flock and LockFileEx are released when the process dies). A torn last line is healed by the next append and tolerated by the verifier. Keystore temporaries are swept after 60 s. A crash in the middle of a rotation loses at most one more old file and raises no chain alarm (traced through rotate_if_needed's loop).
- clear-refusals (r2-host-cli-1): holds the host lock, reads the key before writing, writes its lines before the file, refuses on KeystoreLocked or when an append fails, so a ban is never lifted without its line.
- uninstall does not delete the home, logs or locks, so no rename or delete of a locked file arises there.
