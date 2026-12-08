# Group r2-host-cli-2 (lane A): the terminal host's robustness

Your brief has two parts. The first is the one written on the first build machine,
`docs/audit/2026-12-05/next/round2-r2-host-cli.md` in your tree: read it first, all of it. The
second is this file: which of its items are yours, and what has changed since it was written.
Where the two differ, this file wins.

**Your items are 6, 7 and 7a of that brief, in its order**: 6 (premortem-e2e-5, the terminal
host's last word after a status flip), 7 (the terminal host's robustness: app-cli-host-3, -6, -5,
-8 and -2), 7a (app-cli-host-4, silent streams fill the signaling slots). Items 8, 9 and 10
(`rotate-id --yes` under a running host, the IPC response's Debug output, the session log's
sidecar lock) are another lane's now (the group `r2-host-cli-3`, at the same time as you): leave
them, and stay out of `crates/tornect-core/src/session_log.rs`,
`crates/tornect-core/src/unattended/ipc.rs` and the `rotate-id` code. Items 1 to 5 were the group
before yours in this lane (`git log --oneline 687a90cd..HEAD` shows its commits and those of the
security review's follow-ups before it): read what they changed in a file before you touch it.
One commit per item (the five parts of item 7 one commit each), each with a test that fails
before the fix.

The ids are in `docs/audit/2026-12-05/audit2.json`; print each finding and its verdict before you
start on it.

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

`apps/tornect/src/main.rs` is touched by every lane: keep your change there to what the terminal
host's exit status needs.

Your own files, which the other lanes leave alone: `apps/tornect/src/host.rs`,
`apps/tornect/src/tor_cmd.rs`, `apps/tornect/src/prompt.rs`,
`crates/tornect-signal/src/fsm/`.

## Two small items added on 2026-12-08 (after the groups `tor` and `r2-host-cli-3` were merged)

Take them last, each as its own commit with a test, and only if the items above are done.

- **11. `tornect --bridges off tor-check` forgets a remembered bridge without saying so** (open
  item of group `tor`; `apps/tornect/src/tor_cmd.rs`). Since the group `tor`, `tornect doctor`
  tells the user to run that command to make Tor try direct Tor first again, and the command then
  prints only `TOR OK via direct`. When the run deleted `<state>/tor-transport` or
  `<state>/tor-transport-failures`, say so in one more line (what was forgotten, and that the next
  start tries direct Tor first); when there was nothing to forget, print nothing more. Read how
  `crates/tornect-signal/src/tor/bridges.rs` reports the forgetting before you choose where the
  line comes from: do not change that module's rules.
- **12. A window that loaded its identity before or during `tornect rotate-id --yes` hosts the old
  ID afterwards** (the security review of `r2-host-cli-3`, its first note; the comment on
  `rotate_id_unless_hosting` in `apps/tornect/src/main.rs` describes it as open).
  `apps/tornect/src/ui/mod.rs` `start()` reads the host identity when the window opens;
  `apps/tornect/src/ui/backend.rs` `host_role()` takes the host lock later, and then serves and
  re-installs the identity it read. Fix the reviewer would accept: in `host_role`, right after
  `HostLock::acquire`, load the host identity from the keystore again; if its ID differs from the
  one the window read, let the lock go and do not host, with the reason "this home's Tornect ID
  changed after this window opened (Rotate ID); close Tornect and open it again". The test must
  model a window that read its identity BEFORE the rotation took the lock (the existing test
  `a_host_cannot_start_between_the_check_and_the_rotation` acquires inside the hold and cannot).
  `ui/backend.rs` is the window lane's file: change only `host_role` and what its test needs.

## Low findings of the integration review of 2026-12-08 that fall in your files

The integration security review (after every group was merged) left these low findings in the
terminal host and client; their full texts, with scenarios and the fixes the reviewers would
accept, are in `/home/mx/Tornect/target/tmp/doc-changes/integration-review-run1.md` and
`integration-review-run2.md` (outside your tree; reading those two files is allowed). Take them
after item 12, each as its own commit with a test, and leave any that is not small:

- **13. `cli-client-raw-host-label`**: `tornect connect`'s lines (`apps/tornect/src/tor_cmd.rs`,
  the unattended notes and the admin command's confirmation) still quote a host label pinned by
  an earlier version raw; the window uses `tornect_core::trusted::host_label` since the group
  r2-ui. Use it there too.
- **14. `terminal-pinned-label-raw-on-window-sheets`**: the terminal host pins a requester's
  declared name without the label rules, and a window on the same home then shows that pin raw.
  Apply the label rules where the terminal host pins.
- **15. `refused-and-ended-here-wording`, `replaced-end-reads-ended-here`**: the terminal says
  "refused" for a question nobody was asked or that was withdrawn, and "ended here (REPLACED)"
  for a session ended by the same device's new request. Say what happened.
- **16. `ask-before-start-not-asked-is-denied`**: an unattended "Ask before starting" question
  that is withdrawn, times out or cannot be put is still answered and logged DENIED; use the
  NOT_ASKED / WITHDRAWN outcomes of the group r2-host-cli-1 there as well.
- **17. `kill-then-question-after-replacement`, `kill-during-replacement-wait-asks-anyway`**: a
  kill or a panic during the up-to-3 s wait of a replacing request is followed by a question
  whose Allow is refused and logged as the person's DENIED: do not put the question after a kill.

## What the reviewers will weigh

The terminal host must end sessions and say BYE on every signal it now handles, and must never
hang in its tail: bound it and say the bound. A print that fails must not end the host, and the
lints that keep it so must really be denied for those modules. The line budget: can a stranger
still print once per attempt; can a stranger use the budget to hide a line the owner needs (a
session that started, the panic key's state, an error); are lines of bound sessions outside it.
Item 7a: can the eviction rule be used to throw out an honest client (one that sends its first
frame at once must never be the victim), a handshake in progress or a session; what a stranger
can still do afterwards and what it costs them. A background host (item 7, the last part): it must never be answered
for by anything but a person; "cannot ask" must refuse without a ban. And whether every new test
fails without its fix.
