# Group r2-ui (lane D): the window, in the first real two-machine test

Your brief has two parts. The first is the one written on the first build machine,
`docs/audit/2026-12-05/next/round2-r2-ui.md` in your tree: read it first, all of it. The second
is this file: what has changed since it was written. Where the two differ, this file wins.

Items, in that brief's order (and a fifth, below): 1 (app-ui-consent-4, the keyboard escape chord with a non-Latin
layout), 2 (app-ui-consent-5, names a host declares, on the viewer's side), 3
(session-services-3, spaces that hide a file's real extension), 4 (premortem-e2e-5, the window's
half: "Publishing…" after the ID was already reachable). The ids are in
`docs/audit/2026-12-05/audit2.json`, except session-services-3
(`docs/audit/2026-12-05/audit1.json`); print each finding and its verdict before you start on
it. One commit per item, each with a test that fails before the fix.

**And a fifth item, which no audit file holds** (it comes from the security review of the
dependency refresh, 2026-12-07; low, but it is the sharing banner):

5. **The sharing banner cuts "as administrator" short.** The banner's line is one label that is
   cut to the width left beside the clock and the "Stop sharing" button
   (`apps/tornect/src/ui/view.rs`: `sharing_banner`, the `.truncate()` label; the rule above it,
   SLICE-E E1-2, says the mode is never cut, only the name). The reviewer's arithmetic from the
   embedded font: at the default window width (560 px) about 371 px are left for the line; an
   administrator session with one screen needs about 431 px, so what is drawn is roughly
   "SHARING · sees and controls this screen as administrato…", and with two or more screens
   "as administrator" is cut away entirely. Commit `48811fac` then changed the test helper
   (`Harness::text`) to read the accessibility label, which holds the whole text, so
   `the_banner_says_an_administrator_session` now checks words the person at the host does not
   see. The always-on indicator window draws the level as its own label that is never cut, so
   the level is still on screen; the banner is wrong all the same. Fix: on the banner, the level
   ("as administrator", and whatever else states what the peer may do) is drawn so that it is
   never cut (its own label, as the indicator does, or a second row: read how the indicator does
   it and follow that), and the test asserts what is DRAWN (the `TextRun` rows) at 560×720, with
   one screen and with two (`CaptureNote { screens: 2, .. }`), for an administrator session and
   for a plain one. First write that test and see it fail on today's code: if it does not fail,
   the arithmetic above is wrong; say so and change nothing. The banner's "Stop sharing" button,
   its clock and its place must not change, and no other test of the banner may be weakened.

## What has changed since the old brief was written

- **The order of the groups changed.** The old brief says the group before yours changed the
  terminal host's status lines and the consent decisions (`ui/consent.rs`). That group
  (`r2-host-cli`) now runs in lane A at the same time as you, not before you: its changes are not
  in your tree. So for item 4 do the window's half on its own, from the audit's text, without
  waiting for the terminal half; and stay out of `apps/tornect/src/ui/consent.rs` and of the
  accept loop in `apps/tornect/src/ui/backend.rs`, which lane A is changing.
- **The group before yours in this lane was `r2-windows`** (`git log --oneline a7230105..HEAD`
  shows its commits): it added a readiness row and made the
  sharing indicator square on Windows. Read what it changed in a file before you touch it.
- **Item 3** changes `sanitize_name` (find it: the session services' file-name code) and the rows
  that show a peer-chosen file name. The first fix round changed the file panels' texts
  (`apps/tornect/src/ui/pages/viewer/panels.rs`, commit `bef4e254`): read it first.
- **Item 2** shows and pins a host-declared name on the viewer's side. The rules for a name a
  requester declares already exist on the host side (the label rules and the quote-free, cut
  form the host's banner uses): reuse those functions; do not write a second set of rules.

## Files the other lanes are changing right now

Stay out of them unless the brief names the file, and then change the fewest lines that do the
job:

- lane A (the terminal host and the command line): `apps/tornect/src/host.rs`,
  `apps/tornect/src/tor_cmd.rs`, `apps/tornect/src/direct.rs`, `apps/tornect/src/prompt.rs`,
  `crates/tornect-net/`, `crates/tornect-session/` (except the services' file-name code of item
  3), `crates/tornect-signal/src/fsm/`, `crates/tornect-signal/src/pairing.rs`,
  `crates/tornect-core/src/session_log.rs`, `crates/tornect-core/src/config.rs`, and in the
  window `apps/tornect/src/ui/consent.rs` and the accept loop of `apps/tornect/src/ui/backend.rs`;
- lane B (the Tor embedding): `crates/tornect-signal/src/tor/`, `crates/tornect-core/src/telemetry.rs`;
- lane C (the Linux host): `crates/tornect-capture/src/wayland/`, `crates/tornect-platform/src/logind.rs`, `polkit.rs` and
  `reauth.rs`, `crates/tornect-core/src/unattended/`; and one test and its helper in
  `apps/tornect/src/ui/recognize.rs` (`the_default_log_names_nobody_over_a_first_connection`,
  `shown`), which lane C is repairing: leave those two alone.

Your own files, which the other lanes leave alone: `apps/tornect/src/ui/` apart from the places
named above.

## What the reviewers will weigh

The consent sheets' pointer-only accepts, their arming delay, the focus rules and the sharing
indicator are security controls: nothing here may change how they behave, and every existing
test of them must pass unchanged. Item 1: can the new rule make the chord fire on a key press
that is not the chord (a layout whose physical M types another Latin letter), and does the host
still never see the chord. Item 2: every place that shows a host-chosen string, whether it can
still imitate Tornect's own wording, carry quotation marks or control characters, or push the
badge and the mode chip out of view; a name the user typed locally stays as typed. Item 3: is
`sanitize_name` still idempotent, are the shown name and the name written to disk the same
string, can a look-alike blank survive (list the code points you treat as blank and why), and is
the extension always visible in a cut row. Item 4: the broken state stays as it is. Item 5: the level is
drawn whole at the default width for one screen and for several, the "Stop sharing" button is
where it was, and the test reads what is drawn. And whether every new test fails without its
fix.
