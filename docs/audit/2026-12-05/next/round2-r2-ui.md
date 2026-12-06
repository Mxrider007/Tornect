# Round 2, group r2-ui: the window, in the first real two-machine test

Four small findings in the window and in what it shows. One commit per item, each with a test
that fails before the fix. The consent sheets' pointer-only accepts, their arming delay, the
focus rules and the sharing indicator are security controls: nothing here may change how they
behave, and every existing test of them must pass unchanged.

The window's code is no longer being ported in the other tree (the egui update was put off until
after the beta), so `apps/tornect/src/ui` is yours for these items. The groups before yours
changed files you will touch (the file panels' texts in `pages/viewer/panels.rs`, the consent
decisions in `ui/consent.rs` and in tornect-signal's `fsm/`): read `git log --oneline
a141b29d..HEAD -- <file>` before you change a file.

The ids are in `docs/audit/2026-12-05/audit2.json` except session-services-3 (`docs/audit/2026-12-05/audit1.json`).

## 1. app-ui-consent-4: the keyboard escape chord with a non-Latin layout

Ctrl+Alt+Shift+M takes the keyboard back from the host in a control session; with a Russian,
Greek, Hebrew or Arabic layout it never fires. Implement the reviewer's rule as a pure function
with a test: the layout's own M matches as today; when the key gives no ASCII letter at all, the
physical M key matches; a Latin layout whose M sits elsewhere keeps using its own M. Check the
other chords the window matches by character for the same defect and say what you found.

## 2. app-ui-consent-5: names a host declares, on the viewer's side

A host chooses its own name, and the viewer shows it in the code question, pins it as the label
of that host and quotes it in later prompts, without the rules the host side applies to names a
requester declares. Apply the same rules on the viewer's side, as the reviewer describes: a
declared name that the label rules refuse is replaced by a neutral label for the question and
for the pin; where a pinned host label is quoted (the code question, the password prompt, the
stream toolbar, end notes, chat) it goes through the same quote-free, cut form the host's banner
uses, and in the toolbar it comes after the badge and the mode chip. A name the user typed
locally (a rename) stays as typed. Test with a name that imitates Tornect's own wording and one
that carries quotation marks.

## 3. session-services-3: spaces that hide a file's real extension

Do what the reviewer describes: runs of white space and blank look-alikes inside a peer-chosen
file name collapse to one space in `sanitize_name` (the result stays idempotent; device-name and
length handling stay as they are), and the rows that cut a long name keep its extension visible
(head, ellipsis, extension), in the viewer's listing, in the transfer lines and in the host's
incoming rows. The name on disk after a download is the sanitized one: check that what is shown
and what is written are the same string.

## 4. premortem-e2e-5, the window's half: "Publishing…" after the ID was already reachable

The group before yours changed the terminal host's status lines for this finding; do the
window's half as the reviewer describes: once this run has been reachable, a later
not-yet-running status reads as republishing (connections usually still arrive), not as the
first-run text that says connections will not arrive. The broken state stays as it is.

## Not in this group

app-ui-consent-1 (clipboard reads without a time limit) and app-ui-consent-3 (pointer events
forwarded while the stream window has no focus) are not fixed before the beta. app-ui-consent-2
was done by the group before yours.
