# Round 2, group linux-host: the Linux host in the first real two-machine test

Three findings and two small defects on the Linux side, all in code that the dependency update
of 2026-12-05 ported to ashpd 0.14.3 and zbus 6.6.0 (`git log --oneline a141b29d..HEAD --
crates/tornect-capture crates/tornect-platform` shows the port): the audit texts were written
against `a141b29d`, so read the code as it is now. One commit per item, each with a test that
fails before the fix. The live portal and polkit dialogs need a person at the screen: do not
run those; give a `NEEDS-DEVICE(gnome-wayland)` recipe for each instead.

The ids are in `docs/audit/2026-12-05/audit2.json`. Do the main-tree group `portal-token`
(capture-input-ffi-1, `main-tree-groups.workflow.js`) before this group: both change
`crates/tornect-capture/src/wayland/portal.rs`.

## 1. capture-input-ffi-2: a locked GNOME host fails as a bare "capture failed"

gnome-shell refuses remote access while the screen is locked ("Session creation inhibited",
`docs/research/wayland.md` §7), and an unanswered sharing dialog times out; both reach the viewer
as `CAPTURE_FAILED` with nothing to act on. Do what the second reviewer describes: a distinct
capture error for "the host's screen is locked" and one for "nobody answered the sharing
question on the host"; the session layer maps them to their own reason codes and the viewer says
what a person can do (unlock the other computer; answer the dialog there). Before adding a value
to anything that travels or is stored, check what the published viewer (the code at `a141b29d`)
does with a reason it does not know, and keep that graceful. The first round changed the same
messages for the bind wait and the dialog wait (commit 85a34918, session-media-1): build on it.
The reviewer's third step (the unattended gate refusing with HOST_NOT_READY before any portal
call when the screen is locked) is wanted too if the lock hint is already read where the gate
decides; if it needs new plumbing, leave it and say what it would take.

## 2. platform-linux-ipc-1: the polkit revocation clears the wrong session

When the host process runs in an SSH or TTY session and shares the graphical desktop, the
temporary polkit authorisations it revokes at the start of a control session are those of its
own session, not of the desktop the remote controller drives. Implement the reviewer's plan in
`crates/tornect-platform/src/logind.rs` and `polkit.rs`: the subject follows the desktop that is
shared (the user's display session, together with the process's own session when that one is
graphical), revocation and enumeration cover every such session, the session is resolved again
at each session start instead of once per host, and a host with no graphical session fails as
today so that the "not cleared" notice is told. Test with the fake bus the existing tests use.

## 3. platform-linux-ipc-3: binding the panic key can wait for ever, silently

The GlobalShortcuts portal shows a dialog; until someone answers it, the terminal host prints
nothing and the panic key does nothing. Bound the bind (about 60 s, then the existing "not bound"
warning), and have the terminal host say that it is asking and that the key does nothing until
the dialog is answered. The rule (CLAUDE.md): the panic key always works host-side, or the host
says that it does not.

## 4. A re-authentication error that is cut in mid-word

Seen in the upgrade check of 2026-12-05 (`../results/upgrade-check-2026-12-05.md`, step 2): the
message for a missing polkit policy ("polkit action ... is not registered on this host — install
org.tornect.policy ... and restart polkit (...)", `crates/tornect-platform/src/reauth.rs`,
`call_error`) is longer than the cap an IPC error detail is cut to
(`crates/tornect-core/src/unattended/ipc.rs`), so the user reads "... and restar (0x0100)". Make
the text fit the cap, or cut at a word with an ellipsis, with a test that the whole instruction
survives.

## 5. A test that fails under load

`wayland::clip::tests::text_of_exactly_the_cap_crosses` (crates/tornect-capture) failed in 2 of 5
whole-filter runs on 2026-12-05 and never alone: the test cancels the clipboard task every 20 ms
while a 256 KiB pipe read is in progress. Fix the test's timing (not the product code, unless
reading it shows a real race), and report the failure rate before and after over 20 runs under
load.
