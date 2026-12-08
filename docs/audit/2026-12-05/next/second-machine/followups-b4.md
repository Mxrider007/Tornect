# Group followups-b4 (lane F): the keystore between the unlock and the place step, and three small notes

The group `followups-b3` is merged on main (`7a81c31a`; `git log --oneline 20630ae9..df314d3f`
shows its six commits), and your lane starts from main with it. Its first commit, `3a89d6cd`,
lets the keystore's temporary file go (the handle is dropped, which releases its lock) before the
file is renamed (`put`) or linked (`put_new`) into place: on Windows a lock is mandatory and
follows the file, and the native Windows tests failed with os error 33 while the lock was held
across that step. Its security review and its second check found nothing that blocks the beta,
and left notes. The file `/home/mx/Tornect/target/tmp/briefs/followups-b3-review-notes.md`
(outside your tree; reading that one file is allowed) holds every note word for word, with the
scenarios and the fixes the reviewers would accept: read it first, all of it.

This group takes only the notes that are small, clearly right, and about the keystore (it holds
the computer's identity: two first starts that each keep their own seed are the audit's finding
core-storage-4) or a wrong count. None of this code has ever run on a Windows desktop; on Windows
it is compiled, cross-linted and run by the hosted Windows runner's tests only. Keep each change
small, and prefer leaving a note open over a change you cannot test. One commit per item, each
with a test that fails before the fix (say for each how you saw it fail).

## Yours, in this order

1. **The sweep can take a temporary file that a writer has just let go** (security review,
   note 3; `crates/tornect-core/src/keystore.rs`, `sweep_temporaries`). The sweep reads a
   temporary file's age, then tries its lock; since `3a89d6cd` a writer holds no lock between its
   unlock and its rename or link, so the age read before `try_lock` is all that guards a fresh
   file. After `try_lock` succeeds, read the age again from the locked handle and leave a fresh
   file alone. (The reviewer's scenario (a): a crashed process with the same pid left a temporary
   file of the same name, and the sweep read its old time before this writer truncated it.)
2. **`put_new` falls back to the non-atomic `put` when its temporary file vanished** (the same
   note): if the link step fails with NotFound and the secret does not exist, stage and link once
   more instead of renaming over whatever a concurrent first start may have linked in between;
   only then report the error. A second first start must never overwrite the first one's seed.
3. **On Windows, unlock before the handle is closed** (the same note, its point (4)). The
   documentation of `LockFileEx` says that locks left to be released by closing the handle are
   freed at a time that "depends upon available system resources", and recommends an explicit
   unlock. `staged()` relies on the close. Unlock explicitly, then drop, on every system (the
   standard library's `File::unlock`), and say in the comment why. Verify the quotation against
   Microsoft's page before you cite it (fetch it with
   `curl -s -A 'dependency-version-check/1.0' <url>`; if you cannot reach it, say "as the review
   quotes it" in the comment's place in your result, and write the comment without the
   quotation).
4. **The item 5 test of followups-b3 calls `staged()` directly, so no test on Linux fails if
   `put` or `put_new` stop using it** (second check, note 2). Add a test that goes through `put`
   and `put_new` themselves and fails when either holds its lock across the place step (a test
   seam that observes the lock at the moment of placing is acceptable if it is `cfg(test)` only
   and changes nothing in a release build).
5. **`purge_log_files` counts a file that another process deleted first as one the user must
   delete by hand** (security review, note 6; second check, note 4;
   `crates/tornect-core/src/telemetry.rs`). A file that is gone when the removal runs is not a
   failure: do not count it in `failed` (and say whether you count it in `purged`).
6. **The comment on `daily::empty` claims more than Windows does** (security review, note 4):
   correct the comment. If the dependency-free fix the reviewer names for the Windows residual
   is small and you can test it here, make it as its own commit; if not, leave it and say so.

## Not yours

- The window's line about files Rotate ID could not delete, which a Windows window never shows
  (security review, note 1; second check, note 3): `apps/tornect/src/ui/backend.rs` is another
  lane's file today. The release notes will say that the window does not report it on Windows.
- The other notes (a slow but live lock holder on Windows drops log lines; a log file that fails
  to open at process start; a link whose target cannot be reached; the wall clock in the sweep's
  age rule; the torn-line test that pins today's behaviour): they stay open and are disclosed.
  If one of them turns out to be closed by your items, say so.
- No change to anything sent to a peer, to the format of a stored file, or to a Cargo file.

## What your result must say

For each item: fixed, partly or not, the commit, the test and how it failed without the fix. Then
the whole suite, the Windows cross-lint and the documentation step on your last commit, each with
its real last lines. Windows: say plainly that nothing here ran on Windows, and give the exact
test names the hosted Windows runner must show green (`keystore::tests::…`).
