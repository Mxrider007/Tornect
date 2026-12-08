# Group followups-b3 (lane F): the reviewers' notes on the log file and the keystore

The group `followups-b2` gave the daily log file a byte cap, an owner-only mode and a purge at
Rotate ID, and the keystore a sweep of leftover temporary files with a lock on each temporary
file. It is merged on main (`98868900`; `git log --oneline 6040576c..dae4d00b` shows its nine
commits), and your lane starts from main with it. Its security review and its second check found
nothing that blocks the beta, and left notes. This group takes the ones that are small and
clearly right. The file
`/home/mx/Tornect/target/tmp/briefs/followups-b2-review-notes.md` (outside your tree; reading that
one file is allowed) holds every note word for word, with the reviewers' scenarios and the fixes
they would accept: read it first, all of it.

The log writer and the keystore are code that every start of the program runs, on Linux and on
Windows, and none of this has ever run on Windows: keep each change small, and prefer leaving a
note open over a change you cannot test. One commit per item, each with a test that fails before
the fix.

## Yours, in this order

1. **A day's file that cannot be opened at the change of day stays closed for 24 hours**
   (security review, note 5; `crates/tornect-core/src/telemetry/daily.rs`, `write_line`). When
   the file is not open, try `open_day` again, at most once a minute.
2. **The writer and the purge wait on the file lock with no time limit** (note 6; `write_line`
   and `empty`): a process of the same home that stops while it holds the lock (a terminal host
   suspended with Ctrl+Z in mid-write) blocks every other process's log thread, and Rotate ID's
   purge hangs. Use `try_lock` with a short bounded retry and then the path the code already has
   for a refused lock. Say the bound.
3. **When the log folder is a link, Rotate ID's purge does nothing and says nothing, while
   `doctor` says "Rotate ID deletes it"** (note 4; `telemetry::purge_log_files`, and the callers
   that print the count). The writer follows such a link, so the purge must too: go through a
   folder that is a link (the user chose it), keep refusing a link in a day FILE's place, and
   report a file that could not be deleted (the caller says how many were deleted and how many
   could not be; read both callers, the command line's and the window's, and change only the
   lines this needs: `apps/tornect/src/main.rs` and `apps/tornect/src/ui/backend.rs` are files
   other lanes work in).
4. **The check-then-open race on a link** (second check: "Check-then-open link race in open_day
   and daily::empty, and an inaccurate doc line"). Open with `O_NOFOLLOW` on Unix and check the
   opened handle's metadata, or, if that does not fit the code, correct the doc line that claims
   it. Say which.
5. **On Windows the keystore's lock is held across the rename or the link, so a concurrent
   reader of the new secret fails with error 33** (security review, note 2;
   `crates/tornect-core/src/keystore.rs`, `put` and `put_new`). Read the note's scenario (two
   first starts at once, the case commit `b2533193` fixed). Decide from the code what is right on
   both systems: release the lock before the rename or link (what then protects the temporary
   file from the sweep for those microseconds: its age rule), or make the reader's side retry a
   sharing violation briefly. It cannot be run here: reason it through in the commit message,
   keep it minimal, and give the `NEEDS-DEVICE(windows)` recipe in `doc_changes_needed`.
6. **Tests the second check asked for or wrote**: a test that `put` and `put_new` really hold the
   lock on their temporary file (today removing the lock fails no test); the second check's two
   tests for `outcomes_beyond` (a torn line kept as a link; blank lines skipped), whose text is
   in its note: add them as written if they pass on your tree and fail without the piece they
   guard (take that piece away to see).

## Not yours (they stay open, and the release notes will say so)

The security review's note 1 (a replayed pair of a torn fragment and its genuine successor is
still counted by `outcomes_beyond`, and the verifier calls the chain valid), note 7 (a session
answered busy after `NotPending` leaves its attempt without an outcome line) and what stayed
open from the review before it (the reconnect cooldown lost when a session's end cannot be
recorded; the machine-id disable at load without its anchor bump and lines; two outcome lines
after an offline write between a crash and the next host load): each changes what the unattended
store writes or when, and none is small. Note 3 (the warnings' reserve against the throttled
listener lines) and the throttle tests are being taken in lane B, in
`crates/tornect-signal/src/tor/listener.rs`: stay out of that file. Note 8 is documentation: the
orchestrator has it.

If, reading the code, one of "yours" turns out not to be small, leave it and say why; if one of
"not yours" turns out to be a two-line change with an obvious test, say so in `open_items` and
still leave it.

## Files the other lanes are changing right now

Stay out of them unless an item above names the file, and then change the fewest lines that do
the job:

- lane A (the terminal host and the command line): `apps/tornect/src/host.rs`,
  `apps/tornect/src/tor_cmd.rs`, `apps/tornect/src/direct.rs`, `apps/tornect/src/prompt.rs`,
  `crates/tornect-net/`, `crates/tornect-session/`, `crates/tornect-signal/src/fsm/`,
  `crates/tornect-signal/src/pairing.rs`, `crates/tornect-core/src/session_log.rs`,
  `crates/tornect-core/src/config.rs`;
- lane B (the Tor embedding): `crates/tornect-signal/src/tor/`, and the bridge lines of `doctor`;
- lane C (the Linux host): `crates/tornect-capture/src/wayland/`,
  `crates/tornect-platform/src/logind.rs`, `polkit.rs`, `reauth.rs`, `hotkey.rs`,
  `crates/tornect-core/src/unattended/ipc.rs`;
- lane D (the Windows host, then the window): the Windows modules of
  `crates/tornect-platform/src/`, `apps/tornect/src/main.rs`, `apps/tornect/src/ui/`;
- lane E (release tooling, then tests that fail under load): `xtask/`, `.github/workflows/`,
  tests in `apps/tornect/src/ui/recognize.rs`, `apps/tornect/src/demo_cmd.rs`,
  `crates/tornect-capture/src/wayland/clip.rs` and `crates/tornect-platform/src/logind.rs`.

Your own files, which the other lanes leave alone: `crates/tornect-core/src/telemetry.rs`,
`crates/tornect-core/src/telemetry/`, `crates/tornect-core/src/keystore.rs`, and the tests of
`crates/tornect-core/src/unattended/` (the store's code itself you leave as it is).

## What the reviewers will weigh

Whether the log writer can now lose lines it kept before, write past the day's cap, or write to
a file that is not this home's log file (a link in a file's place; a folder link that leads
somewhere the user did not choose); whether a bounded wait for the lock can let two processes
interleave half lines; whether the purge through a folder link can delete anything that is not a
file with the exact daily name; whether the keystore change can let the sweep remove a file a
live writer is about to rename, or let two first starts end with two identities (the case
`b2533193` fixed: its tests must pass unchanged); what each change does on Windows, where none of
it can be run here; and whether every new test fails without its fix.
