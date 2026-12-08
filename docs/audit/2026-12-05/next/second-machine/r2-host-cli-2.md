# Group r2-host-cli-2 (lane A): the terminal host's robustness, and the small items

Your brief has two parts. The first is the one written on the first build machine,
`docs/audit/2026-12-05/next/round2-r2-host-cli.md` in your tree: read it first, all of it. The
second is this file: which of its items are yours, and what has changed since it was written.
Where the two differ, this file wins.

**Your items are 6 to 10 of that brief, in its order**: 6 (premortem-e2e-5, the terminal host's
last word after a status flip), 7 (the terminal host's robustness: app-cli-host-3, -6, -5, -8 and
-2), 7a (app-cli-host-4, silent streams fill the signaling slots), 8 (app-cli-host-7, `rotate-id
--yes` under a running host), 9 (platform-linux-ipc-5, the IPC response's Debug output), 10
(core-storage-3, two writers can fork the session log's chain). Items 1 to 5 were the group
before yours in this lane (`git log --oneline 687a90cd..HEAD` shows its commits and those of the
security review's follow-ups before it): read what they changed in a file before you touch it.
One commit per item (the five parts of item 7 one commit each), each with a test that fails
before the fix.

The ids are in `docs/audit/2026-12-05/audit2.json`, except core-storage-3
(`docs/audit/2026-12-05/audit1.json`); print each finding and its verdict before you start on it.

## What has changed since the old brief was written

- **Item 7, app-cli-host-5 (the line budget) now carries more.** Since the security review, the
  rule for this release is: nothing a remote peer can provoke is written once per attempt to the
  terminal, the log file or the window. The groups before yours already moved "pairing refused:
  temp-banned" to DEBUG, added a state line for "pairing is being refused" (at most once a
  minute) and a notice for a ban (at most once per device per hour). Put those and every other
  line a stranger, a removed or a banned device can provoke on the terminal host behind the one
  shared budget you build, with its "N lines suppressed" summary, and list in your result every
  such line you found and what bounds it now. Lines of bound sessions stay as they are.
- **Item 7, app-cli-host-2 (a host started as a background job)** uses item 4's behaviour from
  the group before yours ("nobody was asked" is its own outcome: no ban, a true reason for the
  requester): read how that group did it and reuse it; do not build a second mechanism.
- **Item 7a** changes the two accept loops through one shared helper; the window's loop is in
  `apps/tornect/src/ui/backend.rs`, which lane D is otherwise changing: touch only the accept
  loop there.
- **Item 9** is in `crates/tornect-core/src/unattended/ipc.rs`. Lane B changes the same file for
  another reason (the cap an IPC error's detail is cut to): change only the `Debug`
  implementations.
- **Item 10 and the aggregated records.** `sessions.log` got host-wide aggregated records in the
  first round and one more in the follow-ups; the unattended store appends owed lines before its
  writes (lane B, the follow-ups). The sidecar lock must hold across the tail read and the
  append for every writer, those included: read who appends (grep for the append function) and
  say in your result that each one goes through the lock.
- The live Tor tests: run the three named in the rules of your prompt once at the end, because
  items 6, 7 and 7a change the terminal host's serving loop; paste their last lines. They need
  outbound Tor, which works on this machine; if they cannot reach the network, say so and do not
  count that as a failure of your change.

## Files the other lanes are changing right now

Stay out of them unless the brief names the file, and then change the fewest lines that do the
job:

- lanes B and C (the Tor embedding in one, the Linux host in the other): `crates/tornect-signal/src/tor/`,
  `crates/tornect-capture/src/wayland/`, `crates/tornect-platform/src/logind.rs`, `polkit.rs` and
  `reauth.rs`, `crates/tornect-core/src/unattended/` (except the `Debug` implementations of item
  9), and the bridge lines of `doctor`;
- lane D (the Windows host, then the window): the Windows modules of
  `crates/tornect-platform/src/`, the start-up error path of `apps/tornect/src/main.rs`, and
  `apps/tornect/src/ui/` except the accept loop of `backend.rs`.

`apps/tornect/src/main.rs` is touched by every lane: keep your change there to `rotate-id`
and to what the terminal host's exit status needs.

Your own files, which the other lanes leave alone: `apps/tornect/src/host.rs`,
`apps/tornect/src/tor_cmd.rs`, `apps/tornect/src/prompt.rs`,
`crates/tornect-core/src/session_log.rs`, `crates/tornect-signal/src/fsm/`.

## What the reviewers will weigh

The terminal host must end sessions and say BYE on every signal it now handles, and must never
hang in its tail: bound it and say the bound. A print that fails must not end the host, and the
lints that keep it so must really be denied for those modules. The line budget: can a stranger
still print once per attempt; can a stranger use the budget to hide a line the owner needs (a
session that started, the panic key's state, an error); are lines of bound sessions outside it.
Item 7a: can the eviction rule be used to throw out an honest client (one that sends its first
frame at once must never be the victim), a handshake in progress or a session; what a stranger
can still do afterwards and what it costs them. Item 8: the check again right before the
rotation. Item 10: the lock is held across read and append by every writer, a crashed holder
does not block the next one for ever, readers stay lock-free, and the published slice.2 reader
still verifies the chain. A background host (item 7, the last part): it must never be answered
for by anything but a person; "cannot ask" must refuse without a ban. And whether every new test
fails without its fix.
