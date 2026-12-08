# followups-b3: every note its two reviewers left (nothing blocking), word for word

Source: target/tmp/results/followups-b3.json (review:followups-b3 = the security reviewer, refute:followups-b3 = the second check).

## The security reviewer

Verdict: No blocking findings for followups-b3 (20630ae9..df314d3f). Read statically from a detached snapshot at df314d3f, which has since been removed. Each of the six items closes the scenario in its finding on Linux/Unix, with one gap: the Windows window does not show the purge-failure report (nonblocking 1). Each new test fails when its piece is taken away. I checked the author's logs i5a, i1c, i2a, i3a, i4a, i6-nolock, i6-noblank and i6-notorn: each shows the named test FAILED at the cited line. followups-b3-full.log sums to 3076 passed, 0 failed, 23 ignored. Nothing unrelated changed: 7 .rs files, no Cargo.toml or Cargo.lock change. The b2533193 contention test is unchanged (keystore.rs:551-591). Nothing is reachable by a remote peer: no wire change, no new per-attempt line, and the new terminal and window lines are triggered only by a local Rotate ID and name no path.

Per item:
- (5) Keystore, 3a89d6cd. staged() (keystore.rs:356-363) drops the locked handle before rename/hard_link. put (238-241) and put_new (255-268) both go through it. Between the unlock and the place step, only the sweep's age rule guards the file (170-177). Slice.2 also closed the file before its rename, so this is no regression against the published build.
- (1) Reopen, b9e9f038. write_line (daily.rs:144-161) retries at most once per REOPEN_AFTER = 60 s. tried is reset to the latest read, so a clock set back costs one extra try, not one per line.
- (2) Lock wait, 87f3dec2. lock_within (205-216) is bounded at 100 ms plus one 2 ms sleep. The contended flag (165-171) limits the wait to once while a holder never lets go. empty() (320) uses the same bound. write() swallows errors (190-191), so the test's unwrap holds on Windows.
- (3) Purge, 68693a2b. telemetry.rs:308 now uses metadata, which follows a folder link. Entries are still filtered by entry.file_type().is_file() and is_daily_name (319), with no recursion, so only exact daily names are removed.
- (4) Swapped link, f8634edb. open_regular (daily.rs:421-441) checks before the open, and on Unix checks again after it: the handle's dev/ino must match the name's lstat. chmod and writes happen only after that check. Before, open_day's fchmod could reach a swapped link's target.
- (6) Tests, df314d3f. They are meaningful.

Checklist:
1. Consent gating: N/A (no session or capture code touched).
2. Envelope: N/A.
3. Pairing: N/A.
4. §B.8 unattended: N/A for code. unattended/store.rs is unchanged; only tests were added (tests.rs:7201-7260).
5. Key material: PASS. The temporary file is still created 0600 under lock and synced before the place step (keystore.rs:324-343). No secret reaches an error or log text; the new texts are counts only.
6. Transport: N/A.
7. Unsafe: N/A (tornect-core forbids unsafe; none added).
8. Abuse/UX: N/A. Indicator, panic and view-only are untouched, and sessions.log writing is unchanged.
9. Fuzz: N/A (no new parser; the note-9 fuzz gap for outcomes_beyond stays open).
10. Dependencies: PASS by diff (no manifest change). cargo deny was not run, since the review was static.
11. §B.8.16: the Store bullet ("atomic writes, single writer, 0600/ACL") is PASS for FileSecretStore, since write, sync, then rename/link is kept. The Logs bullet is N/A, as sessions.log is untouched. The other bullets are N/A.

Files read in full or in part: keystore.rs 1-460 plus the test diffs; daily.rs 1-470 plus all test diffs; telemetry.rs 200-489 plus the test diffs; rotate.rs 40-89; main.rs 1180-1330; ui/backend.rs 3600-3690; host.rs 1673-1684; unattended/store.rs outcomes_beyond 670-730; tests.rs head and 370-390; PLAN §B.8.16; decisions M1-100 to M1-110; the brief; and the followups-b2 notes. Not read: session_log.rs (append_chained), the rest of store.rs, the trial branch 51c02dd0 and CI run 47783158521, hostile-store.rs, and the other lanes' files.

### Note 1: Low: the Windows window never shows the purge-failure count, so the proposed release note overclaims

Detail: apps/tornect/src/ui/backend.rs:3657-3663 reports logs.failed only through say(), which writes to stdout (host.rs:1676). The release binary is windows_subsystem = "windows" (main.rs:16). A window started from Explorer or the Start menu, which is how the beta's Windows tester starts it, has no stdout. The finding's named case (an antivirus holding a file on Windows) therefore stays unreported where the beta runs, and the window still never says how many files were deleted, which the brief asked for. The proposed release note says Rotate ID 'says how many it could not delete', which is true only for the command line or a window started from a terminal. Accept either: correct the release note and known limits to say so, or also write a pathless tracing::warn with the count (it reaches the daily log the tester attaches), or show a card before closing.

### Note 2: Low: on Windows the bounded wait turns a slow but live holder into dropped log lines

Detail: daily.rs:165-176 and 205-216. Before this change, a writer on Windows waited until the holder released and then wrote the line. Now any hold over 100 ms (an I/O stall, an antivirus filter) sends the line down the unlocked path, where the mandatory LockFileEx makes the write fail, so the line is dropped. After one timeout, the contended flag makes the next line try at zero wait, so a line that meets another process's normal microsecond-long hold is also dropped until this writer takes the lock once. Only the stopped-holder case is disclosed. Only the diagnostic daily file is affected; sessions.log is not. Suggested: in contended mode on Windows, still wait a few ms; or add the slow-holder case to the behaviour notes and the pending decision row.

### Note 3: Low: the keystore drops the lock before the rename/link on Unix too, which leaves a narrow path back to two identities

Detail: keystore.rs:356-363 plus the put_new fallback at 263-266. Only Windows needed the early unlock; on Unix flock is advisory and blocks no reader. Between the unlock and the hard_link, only the age read before try_lock (170-181) guards the file. If a sweep in another process judges the temporary file old, it removes it. Two ways it can: (a) a crashed earlier process with the same pid left a temporary file of the same name with counter 0, and the sweep read its mtime before this writer truncated it (the second check's note 5, now with a wider window); (b) the home is on a network file system whose server clock lags the local one by more than 60 s, so every fresh temporary file looks old. Then hard_link fails with NotFound, path.exists() is false, and put_new falls back to the non-atomic put. If a concurrent first start linked its seed in between, our rename overwrites it, giving two identities (the core-storage-4 case), within microseconds. Hardening I would accept, cheapest first: (1) in sweep_temporaries, after try_lock succeeds, re-read the age from the locked handle (file.metadata()?.modified()) and skip the file if it is fresh; (2) in put_new, on a NotFound link error retry staged plus link once instead of falling back to put; (3) keep the lock across place() under cfg(not(windows)); (4) on Windows call f.file().unlock() explicitly before the drop. The LockFileEx documentation says locks released at close are freed in a time that 'depends upon available system resources' and recommends an explicit unlock.

### Note 4: Low: the comment on daily::empty overclaims on Windows, and a dependency-free fix for the Windows residual exists

Detail: daily.rs:313-316 says empty() never empties 'what a link in its place points to'. On Windows, open_regular has no check after the open (435-436), so a link swapped in between the check and the open is still followed and its target truncated. The open_regular comment (418-420) states this correctly. The second check's note 4 was itself about an inaccurate comment here. The Windows race can be closed on stable Rust with no dependency: std::os::windows::fs::OpenOptionsExt::custom_flags(0x0020_0000) (FILE_FLAG_OPEN_REPARSE_POINT, the same value on every Windows architecture, unlike O_NOFOLLOW on Unix) in both open_day and empty. The handle is then the link itself, and opened.is_file() refuses it. Accept either that change or rewording the comment on empty().

### Note 5: Low: qa_a_torn_line_before_a_genuine_outcome_line_still_counts pins the behaviour that security note 1 asks to change

Detail: unattended/tests.rs:7208-7231 asserts one outcome line when a torn fragment sits before the genuine outcome line. Note 1's suggested fix ('do not count an outcome line whose predecessor on the walk is a torn fragment, or stop the walk at the first fragment') makes this test return two lines (success plus 'abandoned'), which the note's reviewer called the conservative outcome. The test therefore guards the code shape that note 1 calls exploitable (the replayed pair 'x\nL\n'). Add a comment to the test, and a line to the note-1 row of the audit README, saying its expected count flips when note 1 is fixed.

### Note 6: Low: a file removed by another process in mid-purge is reported as one the user must delete by hand

Detail: telemetry.rs:322-332 counts every remove_file or empty error as failed, including ErrorKind::NotFound. If another process's prune or purge (for example, at the change of day) removes the file between read_dir and remove_file, Rotate ID prints 'N ... could not be deleted ... delete them by hand' for a file that is already gone. Treat NotFound as purged, or count it as neither.

### Note 7: Low: a log folder link whose target cannot be reached is still purged silently

Detail: telemetry.rs:308-313. A folder link whose target is unavailable (the other disk unplugged, or a junction to a missing drive) or that cannot be listed returns PurgedLogs {0, 0}. Rotate ID then says nothing, and the old files come back with the disk. The author disclosed this. A fix: when the folder's name exists (symlink_metadata is Ok) but metadata or read_dir fails, report it (for example failed = 1, or a separate flag) and print the same line.

### Note 8: Low: proposed verification and decision text claims CI evidence this branch does not have, and omits the decision row

Detail: The proposed VERIFICATION row for item 1 says 'VERIFIED (...; CI on Windows and macOS)', and the row for item 2 says CI runs it on native Windows. No CI run of fix/slice3-f is reported; only the trial run 47783158521 for item 5 is. Mark these CI rows pending until the push's run is green. Also, the orchestrator-owned amendment row for M1-100 (followups-b2 note 8(b)) must now record: LOCK_WAIT = 100 ms with the weakened cap (one line per race once a wait runs out); REOPEN_AFTER = 60 s, with a prune at each retry; the purge through a folder link and the PurgedLogs report; the check after the open in open_regular; and the keystore's unlock before the place step, with the age rule as the only guard in that window. The author's doc_changes_needed has no decisions.md entry.

### Note 9: Info: the branch's doc gate is red until main is merged

Detail: keystore.rs:145 (the public sweep_temporaries comment links to the private is_temporary_name) fails RUSTDOCFLAGS=-D warnings. The fix, cbfa5118, is not an ancestor of df314d3f; I checked with merge-base. That line is two unchanged lines away from 3a89d6cd's hunk (148-156), so a 3-way merge should be clean. The gate must still be run on the merge commit, not taken from this branch.

### Note 10: Info: edge case where the post-open check refuses an honest log file

Detail: open_regular compares the handle's (dev, ino) with lstat(name) (daily.rs:428-434). On overlayfs before Linux 4.19, an open file referred to the real upper inode, so fstat and lstat disagreed and every open would be refused. The effect is no daily log for the run: init warns and Tornect goes on, retrying once a minute after a day change. Edge case only; worth one line in the known limits if containers on old kernels matter.

### Requested checks

- Native Windows, on this branch's own CI push, not only the trial run: run keystore::tests:: (including first_run_identity_is_created_once_under_contention, the_temporary_files_lock_is_let_go_before_it_is_put_in_place, a_writers_temporary_file_is_locked_against_the_sweep) and telemetry::daily::tests::; on a Windows 10/11 device, run the author's recipe of two `tornect id` at once on an empty TORNECT_HOME (both print one ID, no os error 33).
- Take-away the author did not run: force `contended` to stay false in DailyFile::write_line (always wait LOCK_WAIT) and run telemetry::daily::tests::a_lock_that_is_never_let_go_holds_nothing_up; it must fail (about 2 s for 20 lines, above the 1 s bound).
- Take-away for item 1's lower bound: make `due` always true (retry on every line) and run a_days_file_that_could_not_be_opened_is_tried_again_each_minute; the at(30) assertion 'tried again within the minute' must fail.
- Live Linux, two processes of one home: while `tornect host` runs with a log file, hold the day's lock with `flock -x <log_dir>/tornect.<UTC date>.log sleep 600` (flock(1) uses flock(2), as the writer does), then run `tornect rotate-id --yes` in the same home. Expect rotate-id to finish within about 1 s, today's file emptied, and the host's later lines still appended. Repeat with `kill -STOP` on a second host process instead of flock.
- Native Windows: in PowerShell take a byte-range lock on today's file from another handle (`$f=[IO.File]::Open($p,'Open','ReadWrite','ReadWrite'); $f.Lock(0,[long]::MaxValue)`), then run `tornect rotate-id --yes`. Expect no hang. Record whether SetEndOfFile succeeds under another handle's lock, which decides whether the 'could not be deleted' line appears. Then run the author's junction recipe for the purge through a folder link with a FileShare.None handle.
- Native Windows, window started from the Start menu (not a terminal): Rotate ID at close with one daily file held open by FileShare.None. Confirm that no surface shows the failure count, and correct the slice.3 release note accordingly.
- macOS CI job: confirm the three new #[cfg(unix)] tests pass there (purging_goes_through_a_log_folder_that_is_a_link, a_log_file_that_could_not_be_deleted_is_counted, a_link_swapped_in_after_the_check_is_refused); macOS temporary folders sit under /var -> /private/var.
- Gate on the merge of fix/slice3-f into main: `cargo xtask verify` including the -D warnings doc step (cbfa5118 present), the Windows lint, and a check that keystore.rs lines 142-156 merged without conflict.
- Audit README: record that qa_a_torn_line_before_a_genuine_outcome_line_still_counts must flip to expecting two lines when security note 1 (the replayed torn pair) is fixed.

## The second check

Verdict: The author's two claims hold for followups-b3 (20630ae9..df314d3f). Every product fix has a test that passed three times as-is and failed, at the assertion that states its finding, when its fix was taken away. Nothing else broke: my own whole-workspace run on df314d3f gave 3076 passed, 0 failed, 23 ignored, exit 0, the same count as the author's. Seven throw-away hostile tests all passed, so none showed a defect. No blocking findings. Four limits remain. (1) The gate's doc step is red on this branch. The cause is base commit d8dada4b, outside this range; main fixed it in cbfa5118, and `git merge-tree` merges main and HEAD with no conflict. (2) The item 5 test calls `staged()` directly, so on Linux no test fails if `put` or `put_new` stop using it. (3) The new caller lines that report files Rotate ID could not delete have no test, and on Windows the window's line goes to stdout, which a GUI-subsystem build does not show. (4) None of this ran on Windows. I did not re-run the Windows lint: the author's log `/home/mx/Tornect/target/tmp/logs/followups-b3-winlint.log` was written after df314d3f was committed and ends `winlint-exit=0`. The tree is clean at df314d3f.

### Note 1: The gate's doc step is red on this branch (inherited from the base)

Detail: I ran `RUSTDOCFLAGS="-D warnings" cg doc --workspace --no-deps` on df314d3f and it ended: "error: public documentation for `sweep_temporaries` links to private item `is_temporary_name` --> crates/tornect-core/src/keystore.rs:145:24 ... doc-exit=101" (log /home/mx/Tornect/target/tmp/logs/followups-b3-qa-doc.log). `git blame` puts line 145 on d8dada4b, which is an ancestor of 20630ae9, so it is outside this range. Main fixed it in cbfa5118, which the lane does not carry. `git merge-tree --write-tree main HEAD` gave tree 3f584ff1 with no conflicts, and in that tree line 145 already reads (`is_temporary_name`) without a link. The lane must not be released alone; it must go through the merge onto main.

### Note 2: The item 5 test does not guard put or put_new on Linux

Detail: the_temporary_files_lock_is_let_go_before_it_is_put_in_place calls `staged()` directly. If put or put_new went back to holding the lock across the rename or link, no Linux test would fail, because flock is advisory and get takes no lock. Only the native Windows CI job's first_run_identity_is_created_once_under_contention guards put_new, and nothing guards put (Rotate ID's put during a concurrent get). I did not run that variant; this is from reading the code. Possible fix: a cfg(unix) test that, from inside the place step, opens the destination path after the rename or link and checks that try_lock succeeds, run through put and put_new by injecting place.

### Note 3: The two callers' new 'could not be deleted' lines have no test, and the window's line is invisible on Windows

Detail: apps/tornect/src/main.rs cmd_rotate_id (eprintln when logs.failed > 0) and apps/tornect/src/ui/backend.rs rotate_at_close (say() when logs.failed > 0) are not referenced by any test (grep). The window's line goes to stdout through host::say. main.rs line 16 sets `windows_subsystem = "windows"` for non-test Windows builds, so a window user on Windows, where an antivirus holding the file is the named cause, never sees it. Rotate ID runs as the window closes, so there is no card to show it on either. The release notes or a later UI item should say so.

### Note 4: purge_log_files counts a file another process deleted first as 'could not be deleted'

Detail: remove_file failing with NotFound adds to `failed`. A concurrent prune by another process's writer (at its change of day, or on a once-a-minute retry, which is new in b9e9f038) between read_dir and remove_file would then print the false line "N of this computer's daily log files could not be deleted". This is a narrow race and reasoned only: there is no hook to inject it, so I did not run it. Fix: treat ErrorKind::NotFound as purged, or skip it.

### Note 5: A log file that fails to open at process start is never tried again

Detail: The retry in b9e9f038 covers only a DailyFile that already exists. telemetry::log_file at init returns Err when DailyFile::open fails at start, and file logging is then off for the life of the process (with a stderr line). This predates the range and is outside the brief's item 1. It is the same failure class as security note 5, so it could be listed as an open item.

### Note 6: The keystore's residual window between unlock and rename depends on the wall clock

Detail: Between staged()'s drop and its rename or link, only TEMPORARY_AGE protects the temporary file. A wall-clock step forward of over 60 s at that instant (an NTP step at boot, when two first starts happen) together with a concurrent sweep would remove the file. put would then return an error, and put_new would fall back to put. The commit message names only the stalled-writer case; this is the same outcome by a different trigger. No secret is lost. Reasoned, not run.

### Note 7: Nothing in the group ran on Windows

Detail: Items 2, 4 and 5 behave differently on Windows: a mandatory lock, no dev/ino check, LockFileEx. Only the native Windows CI job can exercise them. The author's NEEDS-DEVICE recipes in doc_changes_needed are the only plan for this.
