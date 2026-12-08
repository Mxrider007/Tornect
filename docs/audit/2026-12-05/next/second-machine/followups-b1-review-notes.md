# Notes the two reviews of group followups-b1 left (none of them blocking)
The group before yours in this lane (`git log --oneline 687a90cd..HEAD`: `8e843a44`, `761627a1`,
`6040576c`) fixed finding B. Its security review and its second check found nothing blocking and
left the notes below, word for word. File and line numbers are those of commit `6040576c`.

## The security review

### 1. Low: Rotate ID deletes the store before the owed lines are appended, so an owed line can still be lost for good

Where: MutationGuard::rotate_id (crates/tornect-core/src/unattended/guard.rs:1367-1376) calls GrantStore::wipe_all, then wipe_locked (store.rs:1447-1464). wipe_locked deletes the store file and K_master; it keeps owed_lines and resets runtime_write_owed. Only afterwards does log_event(HostIdRotated) go through append_or_buffer, which appends the owed lines first (store.rs:633).

Scenario: appends are failing, so settle owes D's unattended_auth_succeeded line. The owner runs Rotate ID: the store file, with D's pending charge (the fallback that makes a later load write 'abandoned'), is deleted. The HostIdRotated append fails and is only warned about (guard.rs:1374-1376). The host exits or restarts, and the attempt never gets an outcome line. The 'line before store write' order is broken on this path; the wipe is the store write.

The test b_a_line_owed_at_rotate_id_is_appended_before_the_rotation_line repairs the log before rotate_id, so it never reaches this case. This is no regression: before the fix the line was dropped at settle anyway. Rotate ID is a local, re-authenticated, deny-direction action and must not be blocked.

Fix I would accept: in wipe_locked, call append_owed_locked best-effort before removing the file, and keep the lines owed if that fails. Add a test that fails the append at Rotate ID and then reopens the store.

### 2. Low: a non-host store write between a crash and the next host load still gives two outcome lines

Where: GrantStore::outcomes_beyond (store.rs:665-728) looks only beyond the decoded head, and load_locked uses it (:831-845).

Scenario: the host settles D's charge and appends its line; the store write fails or the host is killed before it (the A6 window). With no host running, the owner runs an offline mutation, for example `tornect unattended disable <other>` or anything that goes through refuse() or log_event. The offline route goes through mutate, then log_locked, then write_locked, and that write lands with log_chain_head moved past D's line. D's pending=true is untouched, because offline loads settle nothing. At the next host load, D's line is before the head, so it is not found, and an 'abandoned' line is appended too: two lines for one attempt.

This is conservative and was always the case before this fix, but the brief asked for 'never two'.

Fix I would accept: for each pending (device, grant), look for an outcome line after that grant's last unattended_challenge_issued line, rather than after the head. Add a test with an offline guard write between the crash and the reload.

### 3. Low: outcomes_beyond trusts the tag but not the chain, so a replayed genuine line suppresses the abandoned line

Where: store.rs:698-724. A line counts when its tag verifies under K_log; its `prev` is never checked against the line before it.

Scenario: someone who can write sessions.log but holds no K_master copies an earlier, genuinely tagged unattended_auth_failed line of device D to the end of the file while D's charge is pending (for example after a kill -9 between charge and settle). The load counts it as the attempt's line and writes no 'abandoned' line. The counters are still settled as a failure. found_log reports Broken (prev mismatch), so the tampering is visible, and this is within §B.8.9's stated guarantee. The forged-tag test (6040576c) does not cover replay.

Fix I would accept: walk the prev links from the head and stop counting at the first line whose prev is not the previous line's hash.

### 4. Low: session start/end recording now fails while a line is owed, and a lost session length disables the reconnect cooldown

Where: record_session_end (store.rs:1307-1323) goes through mutate, then write_locked, then append_owed_locked. On failure, mutate puts back `before` (:1095-1098), so the new last_used is dropped in memory as well as on disk. The host only warns (host.rs:1470-1475). reconnect_cooldown (limiter.rs:850-859) applies only when last_used.duration_secs >= max_session_secs, so with duration still 0 the cooldown is skipped.

Scenario: a grant with max_session_secs and reconnect_cooldown_s set. A line is owed and appends fail at the moment the capped session ends. Appends then recover, and the device reconnects at once: the cooldown is not enforced.

Before this fix, record_session_end did not depend on appends. This needs a fault at the right moment, so it is not attacker-controlled.

Fix I would accept: on a failed write, keep the in-memory last_used change and set runtime_write_owed (as settle does), so the cooldown holds in memory and is persisted with the owed line.

### 5. Low: when an abandoned line is owed at load, the machine-id disable is persisted by a runtime write with no anchor bump and no GrantDisabled lines

Where: load_locked owes the abandoned line (store.rs:853-858). The GrantDisabled lines are then dropped (`let _ = self.log_locked`, :897), because append_owed fails first, and the Policy write fails (:899). Later, housekeeping persists the disabled grants with WriteClass::Runtime because runtime_write_owed is set (:1377-1378). So pending_anchor is not bumped, the keystore anchor is not raised, and no GrantDisabled line is ever written.

§B.8.16 says every policy write bumps the anchor, deny-direction ones included. This path is new: before the fix, the Policy write landed even though the lines failed. It is deny-direction, and rolling the file back is harmless because the next load finds the machine-id mismatch again. It overlaps the author's open item 4.

Fix I would accept: record a policy-write-owed flag at load and have housekeeping make a Policy write; owe the GrantDisabled lines as well.

### 6. Low (pre-existing): a session still starts with no success line when settle returns NotPending

Where: crates/tornect-signal/src/unattended.rs:1100 (`Err(_) => None`) lets every settle error except LineOwed through to post_f2.

Scenario: a local Unlock, or a remote admin unlock(pk) from an admin-scoped grantee, reaches reset_fail_locked (store.rs:1252-1284) during D's 30 s AwaitKe3. That sets pending=false, so settle(Ok) returns NotPending and writes no unattended_auth_succeeded line, yet the session is accepted. Only the FSM's session lines show the session.

This predates the range (the old code was `.unwrap_or(None)`), but the invariant this fix states, 'no session starts that the log does not show', has this second gap.

Fix I would accept: for SESSION intent, answer UA_BUSY on any settle error except LimiterError::Store; or have an unlock of a pending grant write that charge's outcome line.

### 7. Low: with an owed success line, admin intent still runs, and EndSession and refusals proceed with best-effort lines

Where: signal unattended.rs:1093-1094 says an admin command's 'own line and write append the owed one first, or fail'. That holds for Revoke, RevokeAll, MasterOff, Suspend and Unlock, which go through mutate_locked or log_locked, then write_locked, in guard.rs:2663-2775. It does not hold for EndSession or the out-of-scope and rollback refusals: their AdminRequest lines are in `after` and written best-effort (guard.rs:2595-2599). So the effect runs and the answer goes back with no line.

All of these are deny-direction or no-op.

Fix: correct the comment, or have answer_admin fail when the requester's success line is owed.

### 8. Low: the plan and decision log do not yet say that UA_BUSY can come after F2

§B.8.4.6 (PLAN.md:1407-1412) lists UA_BUSY among the pre-PAKE codes. The code now also sends it after F2 (signal unattended.rs:1095-1099), and adds owed lines and the load-time check (§B.8.13, §B.8.16). The author lists these edits under doc_changes_needed, but none of them is in the range.

The project records code-semantics changes as decision rows (for example M1-108, which amends M1-76), and none is proposed here. Add a decision row that amends §B.8.4.6 and §B.8.13, apply the PLAN.md and TORNECT_PLAN.md edits, and add the VERIFICATION and release-note lines before tagging slice.3.

### 9. Info: corrections to the author's report and to test coverage

Open item 2 is wrong. The host runs housekeeping every 10 minutes (host.rs:525-550, periodic_upkeep with REPROBE_EVERY 600 s, readiness.rs:15), not only at start and reload. An owed line is therefore appended at most 10 minutes after appends work again. Correct the hand-off notes.

Cosmetic: if the load owed an abandoned line, check_log's verify_log fails at start (it advances the head with write_locked). The 'Session log intact' row then stays Warn ('could not be checked') for the life of the process, because periodic_upkeep re-runs check_log only after a keystore recovery (host.rs:582-588, 600-615).

Test gaps: nothing isolates apply_registration's second check (the author says so); no test crashes after the load's abandoned line is appended but before the load's write; no fuzz target or proptest covers outcomes_beyond, a new parser of on-disk log bytes (§D.5 asks for fuzzing of the store and limiter loaders).

AnyUpload (guard.rs:276-282) is the permissive default. A future production guard built without with_upload_check would quietly store anything; the result is a grant no login can open, never one that admits anyone. Consider making the check a constructor argument.

### 10. Checklist (charter items 1-11 and §B.8.16, as far as this diff reaches)

1 Consent gating: PASS on the changed path. The post-F2 UA_BUSY returns before the block window and before the proof mint (signal unattended.rs:1095-1099 vs :1219).
2 Envelope: N/A. The existing SESSION_REJECT kind is used; the slice.2 client handles it after KE3 (a141b29d fsm/client.rs:1025-1037).
3 Pairing: N/A. create_grant still calls require_paired before check_upload (guard.rs:2107-2108).
4 Unattended: PASS. No KE2 without a charge whose lines landed (limiter.rs:552-568). Counters survive a crash at each step (tests.rs crash test). Every attempt gets its line, except the residuals above (Rotate ID; NotPending; an offline write in between gives two lines). No new oracle: UA_BUSY after F2 needs a correct password.
5 Key material: PASS. K_log is used only for the comparison in outcomes_beyond and never logged. Upload bytes are never logged (fixed detail, guard.rs check_upload).
6 Transport: N/A.
7 Unsafe: N/A (core and signal forbid unsafe code).
8 Abuse/UX: indicator, panic and view-only N/A. Auth events reaching sessions.log is improved.
9 Fuzz: not run (static review); see the test gaps.
10 Dependencies: PASS. No Cargo or DEPENDENCIES change in the range; subtle was already used in core (guard.rs:2543).
11 §B.8.16: charge and fsync before KE2 PASS. One guard for UI, IPC and CLI PASS for the upload check. RegFinish needs a live reg_txn PASS (guard.rs:2066). Logs, append and fsync before the head write PASS (store.rs:977-990, limiter.rs:684-691). Store, every policy write bumps the anchor: low deviation at load (see the machine-id finding). Indicator, panic, fallback and client items: N/A.

## The second check (it took each fix away and ran hostile cases)

### 1. A copy of an earlier genuine outcome line beyond the head stands in for the abandoned line

outcomes_beyond (crates/tornect-core/src/unattended/store.rs) counts any line beyond the head whose tag verifies under K_log. It never checks that the line's prev continues the chain from the head. Someone who can write sessions.log but holds no K_master can copy an earlier genuine unattended_auth_succeeded line of the same device and grant to the end of the file. The load then writes no 'abandoned' line for the pending charge. The charge is still settled as a failure, so the counters are right. The startup verifier reports the copy as Broken { file: "sessions.log", line: 7, reason: "prev link does not match the previous line" }. The tampering is therefore detected, just as deleting the abandoned line afterwards would be, which is why I rate this nonblocking. Still, it defeats the property 6040576c claims for any line the attacker did not write themselves. Throw-away test, run and then deleted; it failed with left: [None] right: [None, Some("abandoned")]:

#[test]
fn qa_h1_a_replayed_genuine_outcome_line_does_not_replace_the_abandoned_line() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    lim.charge(&d).unwrap();
    lim.settle(&d, Settle::Ok).unwrap();
    let text = std::fs::read_to_string(env.paths.sessions_log()).unwrap();
    let old = text.lines().rfind(|l| l.contains("unattended_auth_succeeded")).expect("an earlier success line").to_owned();
    lim.charge(&d).unwrap();
    drop((lim, g, store)); // kill -9 with the second charge pending
    {
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new().append(true).open(env.paths.sessions_log()).unwrap();
        writeln!(f, "{old}").unwrap();
    }
    let store = env.open();
    let report = store.verify_log().unwrap();
    let reasons: Vec<Option<String>> = outcomes_of_last_charge(&env, &d).into_iter().map(|r| r.reason).collect();
    assert_eq!(reasons, [None, Some("abandoned".to_owned())], "chain status after the replay: {:?}", report.status);
}

Fix I would accept: in outcomes_beyond, keep the hash of the previous line and count a line only while its parsed prev equals that hash, starting from the head. Stop at the first break.

### 2. apply_registration's own upload check has no test

With only that check switched off, all 11 tests of the group still pass. Every current entry (create_grant, set_password, reg_finish) checks first, so this is defense in depth. The author already disclosed it.

### 3. Hostile cases that held

These throw-away tests all passed; I ran them and then deleted them. (a) Two devices whose lines are owed at once: housekeeping appends both, in order, one line each; the counters survive a reload (A 0, B 1); the chain is Valid. (b) The head line in sessions.log.1 after a simulated rotation, with the outcome line in the new file: one line, no abandoned line, Valid. (c) An owed line appended by a log_event whose store write then failed, followed by a crash: one outcome line, consecutive 1, Valid. (d) 20 grants pending at a load that cannot log, then the log restored: one abandoned line per grant, none pending, Valid. (e) reg_finish with a 0-byte upload and a 4 MiB upload: both G_PRECONDITION, the transaction survives for a good upload, no bytes in the log.
