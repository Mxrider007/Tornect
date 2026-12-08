# Group r2-host-cli-3 (lane E): three small items of the command line and the session log

Your brief has two parts. The first is the one written on the first build machine,
`docs/audit/2026-12-05/next/round2-r2-host-cli.md` in your tree: read it first, all of it. The
second is this file: which of its items are yours, and what has changed since it was written.
Where the two differ, this file wins.

**Your items are 8, 9 and 10 of that brief, in its order**: 8 (app-cli-host-7, `rotate-id --yes`
under a running host), 9 (platform-linux-ipc-5, the IPC response's Debug output), 10
(core-storage-3, two writers can fork the session log's chain). Items 1 to 7a are lane A's (two
groups, one running now and one after it): leave them. One commit per item, each with a test
that fails before the fix.

The ids are in `docs/audit/2026-12-05/audit2.json`, except core-storage-3
(`docs/audit/2026-12-05/audit1.json`); print each finding and its verdict before you start on it.

## What has changed since the old brief was written

- **Your tree is main as merged on 2026-12-07** (`git log --oneline -8`): the first round of
  fixes, the security review's follow-ups (three groups) and the release tooling are in it. Read
  what they changed in a file before you touch it (`git log --oneline a141b29d..HEAD -- <file>`).
- **Item 9** is in `crates/tornect-core/src/unattended/ipc.rs`. Lane C changes the same file for
  another reason (the cap an IPC error's detail is cut to): change only the `Debug`
  implementations.
- **Item 10 and the aggregated records.** `sessions.log` got host-wide aggregated records in the
  first round and one more in the follow-ups; the unattended store appends owed lines before its
  writes (lane B, the follow-ups). The sidecar lock must hold across the tail read and the
  append for every writer, those included: read who appends (grep for the append function) and
  say in your result that each one goes through the lock.
- No live Tor test is needed for these three items.

## Files the other lanes are changing right now

Stay out of them unless the brief names the file, and then change the fewest lines that do the
job:

- lane A (the terminal host and the command line): `apps/tornect/src/host.rs`,
  `apps/tornect/src/tor_cmd.rs`, `apps/tornect/src/direct.rs`, `apps/tornect/src/prompt.rs`,
  `crates/tornect-net/`, `crates/tornect-session/`, `crates/tornect-signal/src/fsm/`,
  `crates/tornect-signal/src/pairing.rs`, `crates/tornect-core/src/config.rs`, and in
  `apps/tornect/src/main.rs` a new command and the terminal host's exit status;
- lane B (the Tor embedding): `crates/tornect-signal/src/tor/`, the bridge lines of `doctor`;
- lane C (the Linux host): `crates/tornect-capture/src/wayland/`,
  `crates/tornect-platform/src/logind.rs`, `polkit.rs`, `reauth.rs`, `hotkey.rs`, and in
  `crates/tornect-core/src/unattended/ipc.rs` the cap an IPC error's detail is cut to (item 9
  changes only the `Debug` implementations there);
- lane D (the Windows host, then the window): the Windows modules of
  `crates/tornect-platform/src/`, the start-up error path of `apps/tornect/src/main.rs`,
  `apps/tornect/src/ui/`;
- lane F (the log file and the keystore): `crates/tornect-core/src/telemetry.rs`,
  `crates/tornect-core/src/telemetry/`, `crates/tornect-core/src/keystore.rs`, tests of
  `crates/tornect-core/src/unattended/`, and the lines of `rotate-id` that print how many log
  files were deleted (item 8 is the check before the rotation: leave those lines).

`apps/tornect/src/main.rs` is touched by every lane: keep your change there to `rotate-id`'s
check.

Your own files, which the other lanes leave alone: `crates/tornect-core/src/session_log.rs`, the
`Debug` implementations of `crates/tornect-core/src/unattended/ipc.rs`, and the code that
decides whether `rotate-id` may run.

## What the reviewers will weigh

Item 8: the check again right before the rotation; what a host that starts between the check
and the rotation sees; that `--yes` cannot rotate under a running host by any order of events a
test can make. Item 9: no secret, password, upload or token in any `Debug` output of the IPC
types, and the tests of every type, not of one. Item 10: the lock is held across read and append
by every writer (the state machine's audit sink, the aggregated records, the unattended store's
owed lines and its other appends, the viewer's records), a crashed holder does not block the
next one for ever, a holder that is stopped (Ctrl+Z) cannot hang the host's serving loop for
ever (bound the wait and say what happens when it runs out), readers stay lock-free, the lock
file is created owner-only and is never followed through a link, and the published slice.2
reader still verifies a chain that this build wrote. And whether every new test fails without
its fix.
