# Group linux-host-2, as it runs after the beta (lane B)

The beta `v0.1.0-slice.3` was published on 2026-12-09 from `c3370f83`; `main` has moved on from it
only by documents. This group was held back until now. Its brief has three parts; where they
differ, the later one wins:

1. `docs/audit/2026-12-05/next/second-machine/linux-host.md` in your tree (the same text as
   `/home/mx/Tornect/target/tmp/briefs/linux-host.md`) and, through it, the older brief it names
   (`docs/audit/2026-12-05/next/round2-linux-host.md`): read both first.
2. `docs/audit/2026-12-05/next/second-machine/linux-host-2.md` in your tree: which part is yours
   (item 5, the three tests that fail under load, and note b, the logind fake through a real bus),
   and how to measure.
3. This file: what has changed since, and six more items.

## What no longer holds in part 2

- Its last paragraph and its "Not yours" list name lanes that worked at the same time then. Every
  group it names is merged and in your tree (`linux-host-1` among them: read what it changed in
  `crates/tornect-capture/src/wayland/portal.rs`, `fake_bus.rs`, `crates/tornect-platform/src/
  logind.rs`, `polkit.rs`, `reauth.rs` and `hotkey.rs` before you touch them; these files are yours
  now). ONE other group works at the same time as you: `r2-host-cli-2` in lane A. Its files:
  `apps/tornect/src/host.rs`, `tor_cmd.rs`, `prompt.rs`, `crates/tornect-signal/src/fsm/`,
  `tests/live/upgrade-check.py`, and in `apps/tornect/src/ui/backend.rs` the accept loop and the
  function `host_role`. In `ui/backend.rs` you touch only what items 5 and 6 below name (the media
  outcome's lines reaching the model; `refusal()` and `sign_in_refusal`) and what their tests need;
  say in your result exactly which functions you changed there, because the two branches are merged
  one after the other. `apps/tornect/src/host.rs` is lane A's: where item 5 or 7 needs a line there,
  change the fewest lines and name them.
- "This machine now runs three heavy commands at once": at most two lanes build now; say what was
  running when you measured.

## Six more items, after the tests and note b, in this order (each its own commit with a test that fails without it)

5. **The window host says why nothing was shared** (`window-host-silent-on-reason-9-10`): for the
   media close reasons 9 (locked or asleep) and 10 (nobody answered the desktop's dialog) the
   window shows nothing; `describe_media` goes only to stderr (`crate::host::note`). Pass a
   `tell` to the media outcome lines, as `PolkitRevocation::tell_through` does, for the onion
   outcome (`apps/tornect/src/ui/backend.rs`) and the `DirectHost` callback; a backend test in
   which `MediaOutcome::NotStarted(MediaEnd::Pipeline(reason::HOST_LOCKED))` reaches the model.
6. **The window words a re-authentication that could not be asked as what it is**
   (`window-reauth-unavailable-reads-as-password-not-confirmed`): `refusal()` and
   `sign_in_refusal` in `apps/tornect/src/ui/backend.rs` word every `GuardError::ReauthFailed`,
   including `ReAuthError::Unavailable` (polkit's policy file not installed, polkit not running),
   as "Not done: this computer's password was not confirmed." A fixed sentence of its own for
   `Unavailable` (never the detail: the window's rule), a test per path.
7. **A session whose capture never started leaves a line** (`no-log-line-for-capture-never-started`):
   when an accepted session's media ends `NotStarted(MediaEnd::Pipeline(HOST_LOCKED |
   NOT_ANSWERED))`, `sessions.log` holds `SessionStarted` and `SessionEnded` as for any session.
   Either one `HostNotReady` line with the cause through the host's `HostAudit` handle, or the
   readiness row `lock_state` set from `org.gnome.ScreenSaver` so that a locked host is refused
   (and logged) before the PAKE (the plan's §B.8.14 cause 3).
8. **The Linux panic key's bound trigger is read** (`linux-panic-key-bound-without-reading-its-trigger`):
   keep the bound shortcut's `trigger_description()`, show it in the readiness row and in the
   terminal host's line, and warn when it does not describe the configured chord.

9. **The Linux panic key cannot tell injected keys from physical ones**
   (`linux-portal-panic-press-not-physical-only`): on a desktop whose GlobalShortcuts portal
   binds the key (not GNOME today), a Control viewer's chord sent through the RemoteDesktop portal
   may be a full press (suspending its grant; twice within 2 s turning unattended access off for
   everyone), and a held injected modifier may keep the key from firing. Code option: treat
   Linux activations as end-only, as the Windows hot key, until a physical-only source exists
   (a decision). A NEEDS-DEVICE(kde) recipe.

Item 9 changes what a key press does on some desktops: it needs a decision. Read `docs/PLAN.md`
§B.8.7.4 and decision M1-119 with its amendment M1-144 (the Windows hot key is end-only): if the
plan's physical-input rule decides it, make Linux activations end-only the same way and say which
sentence decides; if it does not, leave the code, give the NEEDS-DEVICE(kde) recipe and say what
the decision is.

10. **The window on an X11 session without libxkbcommon-x11 stops with a panic** ("Library
    libxkbcommon-x11.so could not be loaded.", from the windowing library's keyboard code; seen
    under Xvfb on the second build VM, which lacks the library). Wanted: the requirement in the
    zipped README's *Linux* section, and a plain message naming the missing library and its
    package instead of a panic (check before the event loop starts whether the library loads,
    when the session is X11).

For item 10, the message must come before the windowing library is asked for an X11 window (a
check that the library can be loaded when the session is X11), must name the library and the
package (`libxkbcommon-x11-0` on Debian and Ubuntu), and must not appear on a Wayland session or
for the command line. This VM has no libxkbcommon-x11, so the failing start can be reproduced
under `xvfb-run -a env -u WAYLAND_DISPLAY` with a throwaway `--home` under
`/home/mx/Tornect/target/tornect-test/`; the passing start with the library present cannot be
tried here: say so. The README's sentence is a document change: give it in doc_changes_needed.

## Not yours

Documents (the notes, the zipped README, the ledger, the plan, the decisions): never edited by
this group; what they must say goes into doc_changes_needed, word for word. The Windows modules.
The three sentences group integration-3 reworded (`tornect panic`'s help and answer, the hot
key's note, the wizard's tick).
