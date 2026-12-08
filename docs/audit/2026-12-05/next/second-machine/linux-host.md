# Group linux-host (lane C): the Linux host in the first real two-machine test

Your brief has two parts. The first is the one written on the first build machine,
`docs/audit/2026-12-05/next/round2-linux-host.md` in your tree: read it first, all of it. The
second is this file: what has changed since it was written. Where the two differ, this file
wins.

Items, in that brief's order: 1 (capture-input-ffi-2, a locked GNOME host fails as a bare
"capture failed"), 2 (platform-linux-ipc-1, the polkit revocation clears the wrong session), 3
(platform-linux-ipc-3, binding the panic key can wait for ever, silently), 4 (a
re-authentication error that is cut in mid-word), 5 (a test that fails under load). The ids are
in `docs/audit/2026-12-05/audit2.json`; print each finding and its verdict before you start on
it. One commit per item, each with a test that fails before the fix.

## What has changed since the old brief was written

- **The group `portal-token` is done and is in your tree** (capture-input-ffi-1: `git log
  --oneline a141b29d..HEAD -- crates/tornect-capture/src/wayland/portal.rs` shows it, after the
  port to ashpd 0.14.3). It changed what happens to the restore token when a restored start is
  cancelled, times out or fails. Item 1 adds distinct errors for "the screen is locked" and
  "nobody answered the sharing question" in the same file: build on that commit and keep its
  token rules exactly as they are (a new error path must not delete or keep a token differently
  from what that commit decided: check each path you add against its tests).
- **Item 1's new reason codes travel to the viewer.** Read what the published slice.2 viewer
  (commit `a141b29d`) does with a reason it does not know, and keep it graceful, as the old brief
  says. The viewer's texts are in lane A's and lane D's files (`apps/tornect/src/tor_cmd.rs`, the
  window under `apps/tornect/src/ui/`): add only the mapping of the new reasons to their
  sentences there, the fewest lines that do it.
- **Item 3's message** is printed by the terminal host (`apps/tornect/src/host.rs` or
  `tor_cmd.rs`, lane A's files, where lane A is building a shared line budget): add the one line
  that says the host is asking and that the key does nothing until the dialog is answered, and
  nothing else there.
- **Item 4** is in `crates/tornect-platform/src/reauth.rs` and
  `crates/tornect-core/src/unattended/ipc.rs`. Lane A changes the `Debug` implementations in the
  same `ipc.rs`: change only what the cap or the text needs.
- **Item 5 has two more tests now.** This machine has 16 cores, and libtest's default of one test
  thread per core starves the timing tests of the app's test binary (`apps/tornect`, 946 tests):
  the gate was run three times on 2026-12-06, and each of the two runs with 16 test threads
  failed one test, a different one each time; the run with `RUST_TEST_THREADS=4` (what the CI
  runners and the first build VM have, and what the wrappers of this machine now set) was green.
  Besides `wayland::clip::tests::text_of_exactly_the_cap_crosses` (crates/tornect-capture):
  - `ui::recognize::tests::the_default_log_names_nobody_over_a_first_connection`
    (apps/tornect/src/ui/recognize.rs): "no popup shown" (its helper `shown` gives up after 2000
    polls of 5 ms); it passes alone in 2 s, 5 of 5.
  - `demo_cmd::tests::a_short_run_prints_its_lines_and_loses_nothing`
    (apps/tornect/src/demo_cmd.rs, about line 938): its 3 s run produced one frame
    (`Summary { frames: 1, span_us: 3017748, e2e_p50_us: Some(12453325), …, encode_us:
    Some(8296338), decode_us: Some(2948566) }`: one frame took 8.3 s to encode).
  For each of the three: find out what it waits for and what starves it, and make the test hold
  on a loaded machine without weakening what it checks (a wait that depends on the event and not
  on a fixed number of polls; a run that ends on a frame count and not on wall-clock time; or the
  heavy tests of that binary taking turns through a shared lock, if that is what it takes). Do
  not change product code unless reading it shows a real race. Report the failure rate before
  and after over 20 runs of each test under load, and one whole run of the app's test binary with
  `RUST_TEST_THREADS=16` before and after (`RUST_TEST_THREADS=16 cg test --workspace -- <filter>`
  overrides the wrapper's 4); say what load you used. `apps/tornect/src/ui/recognize.rs` is in
  lane D's area and `apps/tornect/src/demo_cmd.rs` in nobody's: change only those tests and their
  helpers.
- The live portal and polkit dialogs need a person at the screen: do not run those; give a
  `NEEDS-DEVICE(gnome-wayland)` recipe for each in `doc_changes_needed`, as the old brief says.
  This machine has no polkit policy installed and no root.

## Last: notes of the security review of the portal update (2026-12-07)

The update to ashpd 0.14.3 and zbus 6.6.0 (`7493329c`, `3d7c721d`) was reviewed and approved with
no blocking finding; the reviewer left notes about how little of it has ever met a real desktop.
On this machine, on 2026-12-07, these ran against the real system bus and passed:
`an_unregistered_action_is_unavailable_not_denied` (polkit answered "is not registered"),
`live_polkit_revocation`, `live_locked_hint` (20 readings of `Some(false)`), and
`fake_bus_the_lookups_and_the_hint_through_a_real_bus`. After your own items, take the notes
below that are small and clearly right, each in its own commit with a test that fails without
it; leave the others and say which and why (they go into the release notes as known limits).

a. **The one gate test that reaches the real polkit cannot tell "polkit answered" from "no
   connection"** (`crates/tornect-platform/src/reauth.rs`,
   `an_unregistered_action_is_unavailable_not_denied`: it accepts a message that contains "not
   registered" OR "D-Bus"). When `/run/dbus/system_bus_socket` exists, require "is not
   registered" (a machine with a bus and no polkit at all must still not fail the gate for a
   reason that is not a defect: read what that case reports and keep it passing, and say what
   you decided).
b. **The logind fake through a real bus is `#[ignore]`d** (`crates/tornect-platform/src/logind.rs`,
   `fake_bus_the_lookups_and_the_hint_through_a_real_bus`), so no gate run decodes logind's
   replies through a bus. Let it run in the gate the way the fake portal's tests do (skip when
   no `dbus-daemon` is on the `PATH` unless `TORNECT_FAKE_BUS` is set; lane C's CI change sets
   that switch for the gate job and installs `dbus-daemon`).
c. **The desktop's `Session.Closed` is subscribed only after `Start` returns**
   (`crates/tornect-capture/src/wayland/portal.rs`): a close by the desktop in that window (a
   lock, "Stop sharing" right after the dialog) is missed, and the session is not seen as ended
   until its handles go. The reviewer's fix: subscribe to `Closed` right after `CreateSession`,
   before `SelectDevices`. This is older than the update and in the file of your item 1: take
   it only if it stays small and the fake portal can show the missed close before the fix.
d. **The fake portal has drifted from a real one** (`fake_bus.rs`): it does not record
   `persist_mode` or `multiple`; `Start` always returns a restore token and all devices,
   whatever was asked; the stream carries only `size` (a real GNOME portal also sends `id`,
   `position`, `source_type` and perhaps `pipewire-serial`, the very keys whose decoding changed
   in ashpd 0.14); it serves no GlobalShortcuts. Record `persist_mode` and `multiple`, return a
   token only when persistence was asked for, and add the stream keys, with assertions that
   would have caught a wider grant. The group before yours changed the token rules: keep its
   tests green and build on them. A GlobalShortcuts interface in the fake (so that an
   `Activated` signal is decoded over a bus at least once, for the panic key) is worth having if
   your item 3 touches that code anyway; otherwise leave it and say so.
e. **A panic-key `Activated` or a notification's `ActionInvoked` that fails to decode is dropped
   silently** while readiness says "bound" (`hotkey.rs`, `notify.rs`). Do not rebuild those
   paths now; if a warning for an undecodable signal of those two members is a few lines where
   the stream is consumed, add it (at most once a minute: a local program can send signals), and
   otherwise leave it.

f. **Revoke deletes the desktop-grant token files outside the token lock, and leaves a spare
   file** (note of the re-check of the group before yours in lane C, `portal-token`; low).
   `host::revoke_portal_grants` (`apps/tornect/src/host.rs`) calls `std::fs::remove_file` on the
   token files itself: it does not take the lock that every other change of a token file now
   takes in `crates/tornect-capture/src/wayland/portal.rs` (`TOKEN_FILES`), so a Revoke that
   lands between a restored start's read and its rename is undone and the grant comes back; and
   it does not remove `<token>.tmp`, which a crash can leave. Add a small public function to
   tornect-capture's Wayland module that forgets a token file under that lock and removes its
   spare file, and call it from `revoke_portal_grants` for both files (`host.rs` is lane A's
   file: change only that function's body). Test: a Revoke between the read and the rename
   leaves no grant (the fake portal can hold the restored start at that point), and a spare file
   is gone after Revoke.
g. **Three comments in `crates/tornect-session` still state the old restore-token rule** (lane
   A's files `src/backend.rs`, `SystemBackend::open_source`, and `src/host.rs`,
   `MediaBackend::open_source` and `struct EndsTheOpen`): the group before yours wrote their
   replacement texts, which are in `/home/mx/Tornect/target/tmp/doc-changes/portal-token.md`
   (outside your tree; reading that one file is allowed) under the two headings that name those
   files. Check each text against the code as it is now, and change the comments, and nothing
   else in those files, in one commit.

## Files the other lanes are changing right now

Stay out of them unless the brief names the file, and then change the fewest lines that do the
job:

- lane A (the terminal host and the command line): `apps/tornect/src/host.rs`,
  `apps/tornect/src/tor_cmd.rs`, `apps/tornect/src/direct.rs`, `apps/tornect/src/prompt.rs`,
  `crates/tornect-net/`, `crates/tornect-session/` (item 1 maps capture errors to reason codes
  there: keep it to that mapping), `crates/tornect-signal/src/fsm/`,
  `crates/tornect-signal/src/pairing.rs`, `crates/tornect-core/src/session_log.rs`,
  `crates/tornect-core/src/config.rs`;
- lane B (the log file's follow-ups, then the Tor embedding): `crates/tornect-signal/src/tor/`,
  `crates/tornect-core/src/telemetry.rs`, and the store of `crates/tornect-core/src/unattended/`
  (item 4 changes only `ipc.rs` there);
- lane D (the Windows host, then the window): the Windows modules of
  `crates/tornect-platform/src/`, the start-up error path of `apps/tornect/src/main.rs`,
  `apps/tornect/src/ui/`.

Your own files, which the other lanes leave alone: `crates/tornect-capture/src/wayland/`,
`crates/tornect-platform/src/logind.rs`, `polkit.rs`, `reauth.rs` and the Linux panic-key
binding.

`crates/tornect-platform/src/hotkey.rs` holds both halves of the panic key, and lane D is adding
a second path to the Windows half at the same time. Change only the Linux half there (and what
both halves share, if you must), and do not append your tests to the end of its shared `tests`
module: put them in a new module of your own (`mod bind_wait_tests`) directly after the Linux
binding's code, so that the two lanes' changes merge without a conflict.

## What the reviewers will weigh

Item 1: can a remote peer learn more about the host than before from the new reasons (that the
screen is locked is told to a paired device that was accepted or holds a grant: check who can
get the reason, and that an unpaired or refused peer cannot); does a new error path change what
happens to the restore token; does the unattended gate refuse before any portal call when it
can. Item 2: can the revocation now clear, or fail to clear, another user's session; does a host
with no graphical session still tell the viewer "not cleared". Item 3: the panic key always
works, or the host says that it does not: is the bound real, and is the "not bound" state shown
after it. Item 4: the whole instruction survives the cap. Item 5: is the product code really
innocent. The notes of the last section: does the gate still pass on a machine without a system
bus, without polkit or without `dbus-daemon`; does an earlier `Closed` subscription change what
happens to the restore token or to a session that is closed during the dialog; does the fake
portal still accept everything the existing tests send. What the published slice.2 viewer does with each new value. And whether every new test
fails without its fix.
