# Notes the two reviews of group followups-b2 left (none of them blocking)
The group `followups-b2` (commits `bf7b5fc0` to `dae4d00b`, merged on main with `98868900`) capped the
daily log file in bytes, made it owner-only, emptied it at Rotate ID, throttled the Tor listener's
per-request warnings, swept leftover temporary seed files, and took four notes of the review
before it. Its security review and its second check found nothing blocking and left the notes
below, word for word. File and line numbers are those of commit `dae4d00b`.

## The security review

### 1. 1. Low: outcomes_beyond still counts a replayed pair of a torn fragment and its genuine successor line, and the verifier reports Valid

Where: crates/tornect-core/src/unattended/store.rs, outcomes_beyond, lines 708-717. A line that does not parse, whether non-UTF-8, a foreign JSON object or a fragment, sets `prev = hash` and the walk goes on, with no check of where that line sits in the chain. session_log.rs walk (lines 1382-1398) does the same: a fragment is accepted when the next line links to it.

Scenario, for someone who can write sessions.log but holds no K_master:
1. During an earlier attempt of device D (between unattended_challenge_issued and settle, up to 30 s), append the line "x\n". The host links D's outcome line L to the file's real tail, so L.prev = hash("x") (append_chained, line 1099).
2. Later, kill the host while D's next charge is pending, and append "x\nL\n" to the end of the file.
3. At the next load the walk reaches the copied "x" as a torn link, then L matches its prev and its tag verifies. L is counted, and no "abandoned" line is written.
4. verify_chain does not report Broken but Valid: the copied "x" is counted as a torn line vouched for by L.

The counters are still settled as a failure, so the impact is one missing outcome line. The reviewer's single-line replay is closed. This variant is not, and it is no longer even detected.

Fix for this group: in outcomes_beyond, do not count an outcome line whose predecessor on the walk is a torn fragment, or stop the walk at the first fragment. That is conservative: at worst two lines. Add the pair replay to the test.

For whoever owns session_log.rs (lane A): a fragment is never tied to the line before it. When appending after a tail line that does not parse, append_chained should write a tagged member (for example `torn_after` = hash of the last complete line), and the verifier should accept a fragment only when the next line's `torn_after` equals the line before the fragment.

### 2. 2. Low: on Windows the keystore lock is held across the rename or link, so a concurrent reader of the new secret fails with os error 33

Where: crates/tornect-core/src/keystore.rs, put (lines 236-241) and put_new (lines 255-258). write_temporary locks the temporary file (line 335), and `held` is dropped only after fs_err::rename or hard_link. LockFileEx is mandatory on Windows and covers the file, not the name. apps/tornect/src/host.rs:125-126 already notes that Windows locks keep other processes from reading a locked file.

Scenario: the two-first-starts race that b2533193 fixed.
1. Process A's put_new links the seed, then calls remove_file on the temporary while still holding the lock.
2. Process B's hard_link fails with AlreadyExists, and B reads the seed at once (seed_from, then get, then fs_err::read).
3. B's ReadFile fails with ERROR_LOCK_VIOLATION, so B's start fails with an I/O error where slice.2 would have succeeded.

The same happens to any `get` that runs during a Rotate ID `put`. The window is small and the failure goes away on a retry, so this is low, but it is a Windows regression of the fix for audit core-storage-4.

Fix I would accept: unlock (drop `held`) after sync_all and before the rename or link, and rely on the fresh mtime for the remaining microseconds (TEMPORARY_AGE is 60 s). Or have FileSecretStore::get retry a few times on raw_os_error 33. Run the race on a Windows machine (requested check).

### 3. 3. Low: a remote peer can use up the 1.5 MiB warnings part of the reserve with the throttled listener lines

All nine listener kinds keep the target tornect_signal::tor::listener, so they are OUR_WARN and draw on the reserve (daily.rs:45-54). Eight of them are WARN; `rendezvous budget full` is INFO.

If a peer keeps those eight firing all day: 8 × 1440 lines × about 170 bytes is about 1.96 MB, which is more than the 1.5 MiB warnings part. The author's own estimate is about 13,000 lines a day.

After the daily cap and roughly 18 hours of flood, Tornect's own warnings are dropped for the rest of the UTC day, including fsm/mod.rs:546 'could not append to sessions.log' and host.rs:611/619. The 512 KiB errors part survives.

The author discloses this. The fix is cheap: classify the listener's per-request lines as OTHER, for example by giving them a target outside `tornect_*`, so a peer cannot touch the reserve. Or size the warnings part so that 9 × 1440 throttled lines fit with room to spare.

### 4. 4. Low: when the log folder is a link, Rotate ID's purge silently does nothing, while doctor says "Rotate ID deletes it"

purge_log_files (telemetry.rs:293) returns 0 when log_dir is not a real folder. The writer does write through such a link: create_private_dir and DailyFile::open follow it.

cmd_rotate_id (main.rs) prints its log line only when `rotated.logs > 0`. So a user who moved ~/.local/share/tornect/logs to another disk with a link is told nothing, and the files that can name the start of the old ID stay. A delete that fails (for example an antivirus holding the file on Windows) is not reported either.

Fix: purge through a folder link, since the user chose that folder, while still refusing links in place of the files. Or print a line saying the log files were not deleted and why. Count the failures as well.

### 5. 5. Low: if the day's file cannot be opened at the change of day, nothing is logged until the next day

DailyFile::write_line (daily.rs:121-128) sets `file = open_day(...).ok()` and does not retry while the date stays the same. A transient failure at 00:00 UTC, such as a full disk, EMFILE or an antivirus lock, silences the file for 24 hours. tracing-appender kept the old writer and reported the error.

Fix: when `file` is None, retry open_day at most once a minute.

### 6. 6. Low: the writer and the purge wait on the file lock with no time limit

write_line (daily.rs:129) and empty (daily.rs:266) use the blocking File::lock.

If another process of the same home stops while holding the lock, for example a terminal `tornect host` suspended with Ctrl+Z in the middle of a write:
- every other process's log thread blocks, and its non-blocking channel drops lines;
- Rotate ID's purge hangs, in the window and on the command line.

Only a process of the same user can cause this, and the timing is very unlikely. Use try_lock with a short retry and then fall back to the unlocked path, which the code already supports where the lock is refused.

### 7. 7. Low: a session answered UA_BUSY after NotPending leaves its attempt with no outcome line

unattended.rs:1099-1105: the attempt has its unattended_challenge_issued line but neither unattended_auth_succeeded nor failed. §B.8.13 keeps those two as the per-attempt post-PAKE lines. This is no regression: before, a session started without a line.

The reviewer's other fix would close it: have an unlock or reset of a grant with a pending charge write that charge's outcome line, or write an UnattendedAuthFailed line with reason 'superseded' at NotPending.

An admin request with NotPending still runs without a success line. All admin commands are deny-direction.

### 8. 8. Low: documentation that is stale, missing or inaccurate

(a) docs/DEPENDENCIES.md:42, the tracing-appender row, still describes RollingFileAppender, Rotation::DAILY, max_log_files(7) and the tornect*log prune. It is not in doc_changes_needed. Rewrite it: only tracing_appender::non_blocking is used now, and the file writer is telemetry::daily.

(b) The decision row amending M1-100, the PLAN.md and TORNECT_PLAN.md edits to §B.8.4.6 and §B.8.13, and the VERIFICATION rows are all proposed but not in the range. The earlier review's note 8 asked for them before the slice.3 tag. Check that M1-111 is not also being taken by another lane.

(c) The doc comment of LOG_FILE_RESERVE (telemetry.rs:69-73) says the reserve keeps 'the error at the next start after a flood'. That fatal error goes to stderr through main's anyhow return and never reaches the file.

(d) The doc comment of LOG_FILE_DAY_CAP and the proposed decision row say a day of `--log debug` fits in 20 MiB. That is unmeasured; Arti at debug can write far more.

(e) The doc comment of daily::empty says the file 'is opened without following a link'. It checks symlink_metadata and then opens, which does follow a link. There is no harm, since only the same user can swap it, but the comment is wrong.

### 9. 9. Info: test gaps

- No test checks that put and put_new themselves hold the lock. The sweep test simulates a writer with its own lock, so if write_temporary stopped locking, every test would still pass.
- a_flood_of_dropped_requests_is_counted_not_written_each reads a process-wide static Throttle. If another test's line of the same kind fell exactly 60 s before this flood, admission would reset mid-flood and the test would fail with fewer than 19 left out. Use a per-test throttle, or assert on the difference.
- Rotate ID with the append still failing, followed by reopening the store (the reviewer's requested test for note 1), is not covered; the author discloses it.
- There is no fuzz target or proptest for the outcomes_beyond walk (§D.5).
- Notes 2, 4, 5 and 9 were left as known limits, with reasons I accept; their release-note lines must exist.

## The second check (it took each fix away and ran hostile cases)

### 1. 8 of the 9 listener throttle sites have no test that fails without them

I reverse-applied the site hunks of cef84ffa (/home/mx/Tornect/target/tmp/followups-b2-qa/listener-sites.patch), so all nine kinds went back to one line per request. In tor::listener only a_flood_of_dropped_requests_is_counted_not_written_each failed ('0 left out'). Budget full, rendezvous failed or timed out, stream refused, refusing timed out, queue filled, and accept failed or timed out could each lose their throttle with nothing turning red. The sites are mechanical copies of the tested one, so the risk is a later edit, such as the next group's idle-clock change in this file. A fix I would accept: one test per kind, or one test that drives the Harness through a refused-stream flood and a rendezvous-failure flood and asserts each static's left_out(), as the dropped-request test does.

### 2. The temporary-file lock in put/put_new has no test

I removed `f.file().lock()?` from keystore::write_temporary, and every keystore test still passed. The sweep test locks its 'held' file by hand, so it shows that the sweep respects a lock, not that put takes one. The 60 s age check still protects a normal live writer, but the lock is what protects a writer stalled past 60 s (for example, a slow sync_all). A fix I would accept: a test that calls write_temporary (it is private, so the test goes in the same module), keeps the returned handle, sets the file's mtime an hour back, runs sweep_temporaries and asserts the file is still there and the count is 0.

### 3. outcomes_beyond's torn-line link and blank-line skip are untested; keep my two tests

With either piece taken away on its own, all of the author's unattended::tests passed, while the matching test of mine failed with two outcome lines (success plus abandoned) instead of one. Both of my tests pass on dae4d00b. The error is on the safe side (an extra 'abandoned' line), so this is not blocking. The tests to keep, appended to crates/tornect-core/src/unattended/tests.rs:

#[test]
fn qa_a_torn_line_before_a_genuine_outcome_line_still_counts() {
    let env = Env::new();
    let store = env.open();
    let d = dev(1);
    let g = enable(&env, &store, d, Preset::MyMachines);
    let lim = AttemptLimiter::new(store.clone());
    lim.charge(&d).unwrap();
    {
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new().append(true).open(env.paths.sessions_log()).unwrap();
        write!(f, "{{\"ts\":\"2026-12-07T").unwrap();
    }
    store.fail_next_write(WriteClass::Runtime);
    assert!(lim.settle(&d, Settle::Ok).is_err());
    drop((lim, g, store));
    let _store = env.open();
    let lines: Vec<_> = outcomes_of_last_charge(&env, &d).into_iter().map(|r| (r.event, r.reason)).collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
}

The blank-line test is the same with `write!(f, "\n\r\n\n")` in place of the fragment. Both tests, plus the rotation-between-head-and-outcome case, are in /home/mx/Tornect/target/tmp/followups-b2-qa/hostile-store.rs.

### 4. Check-then-open link race in open_day and daily::empty, and an inaccurate doc line

Both functions call symlink_metadata and then open the path with a call that follows links. daily::empty's doc says 'The file is opened without following a link'. The folder is 0700 and owned by the account, so only the owner could swap a link in between; this is low risk. A fix I would accept: open with custom_flags(O_NOFOLLOW) on Unix (and check is_file on the opened handle's metadata), or correct the doc line.

### 5. A theoretical pid-reuse race between put and the sweep (reasoned, not reproduced)

Suppose a crashed process left `<name>.secret.<P>-<n>.tmp`, older than 60 s. A new process that gets pid P and the same counter n opens that same name with truncate. A sweeper that read the old mtime and takes try_lock before the writer's lock() can unlink the name; the writer's rename (or hard_link) then fails with ENOENT and put returns an error. No secret is lost and no wrong file is removed. My non-racing version of this case (qa_leftovers_under_the_names_put_will_use) passed. I did not reproduce the interleaving.

### 6. The sweep runs on every FileSecretStore::open, including read-only commands

diagnostics.rs (doctor), direct.rs and ua_client.rs open the store, so `tornect doctor` can now remove leftover temporary files and log an INFO line. This looks harmless and intended, but it is a behaviour change the author did not list.

### 7. The author's checks had no log files for the full suite and the Windows lint, so I ran both

Full suite on dae4d00b: '3038 passed, 0 failed, 23 ignored (24 test binaries and doc-test sets)', test-exit=0, in /home/mx/Tornect/target/tmp/logs/followups-b2-qa-full.log. This matches the author's numbers, and no test failed in the whole run, so there is no whole-run-only failure to chase. Windows lint: 'Finished `dev` profile [optimized] target(s) in 2.60s', winlint-exit=0, in /home/mx/Tornect/target/tmp/logs/followups-b2-qa-winlint.log. The Windows runtime behaviour (LockFileEx on the log file's read+append handle, set_len while another handle appends, the keystore lock and sweep) remains NEEDS-DEVICE(windows), as the author says.
