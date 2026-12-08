# Group portal-token (lane C): a session that ends during a restored start deletes the desktop grant

One finding of the pre-beta audit: capture-input-ffi-1, in `docs/audit/2026-12-05/audit2.json`
(print its finding and verdict with python3 or jq, and the `missed` notes of its domain).
`crates/tornect-capture/src/wayland/` was ported to ashpd 0.14.3 and zbus 6.6.0 on 2026-12-05
(`git log --oneline a141b29d..HEAD -- crates/tornect-capture` shows the port; decision M1-99 in
`docs/notes/decisions.md`; `docs/research/update-2026-12-portal.md`), after the audit's text was
written: read the code as it is now.

## capture-input-ffi-1 (medium, marked "fix before the beta")

`crates/tornect-capture/src/wayland/portal.rs`: a session that ends while a restored portal Start
is under way deletes the host's standing desktop grant (the restore token), so every later remote
session to this GNOME host waits for a dialog that nobody is there to answer. That is the Linux
machine of the owner's two-machine test.

Implement the second reviewer's plan:

- when the start presented a saved token (the grant already existed), the token the portal
  returns is always remembered, whether or not the session was cancelled meanwhile, and a
  timed-out, cancelled or failed restored start leaves the token file alone;
- a first-run dialog keeps today's rule: a session that ends during the dialog keeps no grant
  (the existing test `a_session_that_ends_during_the_dialog_keeps_no_grant` must still hold for
  that case);
- the token file stays private (0600, written atomically as today).

Test with the fake portal that the existing tests use: a restored start cancelled after Start
returned keeps the new token; a restored start that times out keeps the old file; a restored
start that the portal refuses keeps the old file unless the refusal means the token is no longer
valid (read what the portal returns in that case and what the code does with it today, and say
what you decided and why); the first-run case is unchanged.

Think like the reviewer who will read this afterwards: can a remote peer now mint, renew or keep
a desktop grant that the person at the host never gave? The answer must be no: a token is only
ever kept when the person at the host answered the desktop's own dialog, in this run or in an
earlier one. Say in your result why that holds on each path.

Correct the doc comments that state the old rule. In `doc_changes_needed`: the corrections that
the rows of `docs/VERIFICATION.md` about the restore token need (the finding's verdict names rows
257 and 415; find them by their text, the numbers have moved), the correction decision M1-48
needs if its text states the old rule, and a `NEEDS-DEVICE(gnome-wayland)` row with an exact
recipe the owner can follow at the screen (what to start, what to click, what must appear, what
the token file must look like before and after). The live portal test needs a person at the
screen: do not run it, and say that it was not run.

The group `linux-host` comes after this one in another lane and changes the same file for other
findings (a locked screen and an unanswered dialog get their own errors): keep your change small
and local.

## Files the other lanes are changing right now

Stay out of them:

- lane A: `crates/tornect-signal/src/fsm/`, `crates/tornect-signal/src/pairing.rs`,
  `crates/tornect-signal/src/messages.rs`, `crates/tornect-core/src/session_log.rs`,
  `crates/tornect-session/`, `apps/tornect/src/host.rs`, `apps/tornect/src/tor_cmd.rs`,
  `apps/tornect/src/ui/`;
- lane B: `crates/tornect-core/src/unattended/`, `crates/tornect-core/src/telemetry.rs`,
  `crates/tornect-core/src/keystore.rs`, `crates/tornect-signal/src/tor/`,
  `apps/tornect/src/unattended.rs`, and the `doctor` text in `apps/tornect/src/main.rs`.

Your own files, which the other lanes leave alone: `crates/tornect-capture/src/wayland/`.

## What the reviewers will weigh

Whether a remote peer can now mint, renew or keep a desktop grant that the person at the host
never gave; whether a failed or refused restored start can leave a token that no longer works in
place for ever (so that every later session fails instead of asking again); whether the token
file is still private and written atomically on every path; whether the first-run rule is
unchanged; and whether every new test fails without its fix.
