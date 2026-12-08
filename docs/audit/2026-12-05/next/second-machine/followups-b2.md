# Group followups-b2 (lane B): the log file's size and mode, the Tor listener's warnings, leftover seed files

The security review of the first fix round (2026-12-06, on the merge `f338c112`) asked for changes:
three medium findings, each a side effect of a fix, and several lows. The group before yours in
this lane took finding B (read `git log --oneline` for its commits before you start). This group
takes finding C and the lows that live in the same files. Read first:

- `docs/audit/2026-12-05/next/review-round1-followups.md` (the brief the review left);
- the review itself: `docs/audit/2026-12-05/results/integration.json`, entry
  `results."review:audit-fixes-round1"`: `blocking[2]` is finding C, `nonblocking[2]` ("what the
  log file claims to hide, and its permissions") and `nonblocking[4]` ("temporary seed files are
  never cleaned up") are the lows below (print only those entries with python3 or jq);
- what the first round's author reported for `b403efa4` (the log file) and `b2533193` (the seed
  files): `docs/audit/2026-12-05/results/audit-fixes.json` (`fix:diagnostics-core`), and decision
  M1-100 in `docs/notes/decisions.md`.

Take the items in this order, one commit each, each with a test that fails before the fix.

## 1. Finding C (medium, blocks the beta): the log file is bounded in files, not in bytes (since `b403efa4`)

The daily file (`crates/tornect-core/src/telemetry.rs`) keeps every INFO line of Tornect's crates
and every warning of all crates, seven files, no size cap; tracing-appender's non-blocking writer
drops lines only when its queue is full. Lines a remote peer can cause once per stream reach the
disk. The reviewer estimates up to about a gigabyte a day; a full disk then makes `sessions.log`
appends and unattended store writes fail. Do all of this:

a. **A byte cap per day in the writer.** Wrap what the file layer writes to in a writer that
   counts the bytes of the day's file (about 20 MiB a day: choose the number and say why; with
   seven files the whole directory then has a bound you can state). Past the cap it writes one
   line that says the file is full until the next day, and drops the rest, with a small reserve
   kept for WARN and ERROR lines of Tornect's own crates so that the reason for a later failure
   still reaches the file (the reserve is bounded too). Think about, and test: a restart on the
   same day (the count starts from the size of the file that is already there, not from zero);
   the change of day (the count starts again; decide by the same clock the appender rolls by, so
   that the two cannot disagree for a second and write past the cap into yesterday's file);
   concurrent writers (the window and a terminal host of the same home write to the same file:
   say what bound then holds); a line longer than what is left.
b. **The Tor listener's per-request warnings** (`crates/tornect-signal/src/tor/listener.rs`: the
   dropped rendezvous request, the failed or timed-out rendezvous, the refused stream; lines
   621-626, 652, 677-684 and 845-848 at `f338c112`, read the code as it is now) are written once
   a minute at most, each kind with a count of what was suppressed, as Arti's own rate-limited
   logging does. The group after yours changes this file for another finding (the rendezvous
   circuit's idle clock): keep your change small and local there.
c. **A test that floods the file layer** and asserts that the day's file stays under the cap, the
   "full" line appears once, a WARN of ours written afterwards is still there, and the reserve is
   not exceeded either.

One line of finding C is not yours: "pairing refused: temp-banned" in
`crates/tornect-signal/src/fsm/host.rs` goes to DEBUG in lane A.

## 2. Review note 3: the file's mode, and what `doctor` says the file hides

- The daily files are created with the process umask (0664 on this machine) inside their 0700
  directory. Create them owner-only (0600), at the first open and at each change of day, and test
  it. Say what holds on Windows (the directory's ACL; nothing to change there unless you find
  otherwise).
- `doctor`'s sentence about the log file (`apps/tornect/src/main.rs`, about line 1307) says that
  names, IDs and addresses read `<redacted>`. That overstates it: the redaction covers the fields
  named in `SENSITIVE_FIELDS`; error texts carry paths; a third-party crate's warning can carry
  the home path and the short ID; and `--log debug` or `TORNECT_LOG` turn every third-party crate
  to debug with its own message texts. Make the sentence say what is true, and give the matching
  sentence for the zipped README in `doc_changes_needed`.
- Rotate ID and forgetting the identity leave the daily files, which can hold the old ID's short
  form in a third-party line. Purge them there if that is small and safe (only this home's own
  log files, by their exact name pattern, never following a link; the file that is open for
  writing is truncated or replaced in a way the writer survives), with a test; otherwise leave
  them and make the text of Rotate ID say that they are kept. Say which you chose.

## 3. Review note 5: temporary seed files are never swept

Since `b2533193`, `put` and `put_new` (`crates/tornect-core/src/keystore.rs`, about lines 118 and
148-166) write `<name>.secret.<pid>-<n>.tmp`, which holds the seed. A crash between the write and
the rename, or a failed removal (an antivirus holding the file on Windows), leaves one behind, and
nothing sweeps them: they survive Rotate ID. Sweep them when the store opens and at Rotate ID:
only files in the keystore's own directory whose names match the exact pattern, never following a
link. A second process of the same home may be inside `put` at that moment (the first-start race
`b2533193` fixed): choose a rule that cannot remove a live writer's file (for example: the pid in
the name is not a running process of this user, or the file is older than a bound that `put`
never reaches), say why it is safe on Linux and on Windows, and test both the sweep and the file
that must survive it.

## Last: the notes the reviews of the group before yours left

`/home/mx/Tornect/target/tmp/briefs/followups-b1-review-notes.md` (outside your tree; reading this
one file is allowed) holds, word for word, the notes that the security review and the second check
of finding B's fix left. None blocks the beta, and the unattended store is the most delicate code
of this program, so the rule is: after your own items, take the notes that are small and clearly
right, each in its own commit with a test that fails without it, and leave the others, saying
which and why in your result (they go into the release notes as known limits). My reading of
them, which the code may correct:

- Take: "a session still starts with no success line when settle returns NotPending" (a session
  request whose line cannot be shown is answered busy, like the owed case; the invariant is "no
  session starts that the log does not show"); "Rotate ID deletes the store before the owed lines
  are appended" (append what is owed before the wipe, or keep it until it can be written); the
  comment that claims more than the code does for admin commands (correct the comment); and
  "outcomes_beyond trusts the tag but not the chain", if walking the chain from the head is a
  small change.
- Weigh, and leave if it is not small: the reconnect cooldown lost when a session's end cannot be
  recorded; the machine-id disable written without its anchor bump and lines; the second outcome
  line after an offline write between a crash and the next host load; the readiness row that
  stays at "could not be checked".
- Not code: the plan's and the decision log's texts (give them in `doc_changes_needed`).

## Files the other lanes are changing right now

Stay out of them unless an item above names the file:

- lane A: `crates/tornect-signal/src/fsm/`, `crates/tornect-signal/src/pairing.rs`,
  `crates/tornect-signal/src/messages.rs`, `crates/tornect-core/src/session_log.rs`,
  `crates/tornect-session/`, `apps/tornect/src/host.rs`, `apps/tornect/src/tor_cmd.rs`,
  `apps/tornect/src/ui/`;
- lane C: `crates/tornect-capture/src/wayland/`, `xtask/`;
- lane D: the Windows modules of `crates/tornect-platform/src/`, the start-up error path of
  `apps/tornect/src/main.rs`, `apps/tornect/src/ui/`.

Your own files, which the other lanes leave alone: `crates/tornect-core/src/telemetry.rs`,
`crates/tornect-core/src/keystore.rs`, `crates/tornect-core/src/unattended/`,
`crates/tornect-signal/src/tor/`, and the `doctor` text and the Rotate ID path in
`apps/tornect/src/` (`main.rs` and the files those two live in: change only the lines the items
need).

## What the reviewers will weigh

Whether a remote peer can still grow the day's file past the cap (the count across a restart and
across midnight, two processes writing to one file, the reserve, the "full" line written more
than once); whether the cap silences what an owner needs most (the error at the next start after
a flood); whether a peer can use a rate limit to hide a line about someone else's request;
whether the 0600 mode holds on every path that creates a file, the change of day included;
whether the sweep can delete a live process's file or follow a link out of the keystore; whether
the purge at Rotate ID can remove anything that is not this home's log file; and whether every
new test fails without its fix.
