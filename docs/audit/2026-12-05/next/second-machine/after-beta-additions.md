# Items found on 2026-12-08 after the briefs of r2-host-cli-2 and linux-host-2 were written

These came from the integration review's third part (`results/integration-review.json`, run 3a,
snapshot `ff91ed42`) and from trial runs of the upgrade check with a trial build of `759c023e`.
None is in the beta `v0.1.0-slice.3`; each is in its notes' *Known limitations*. Give each to the
group named, with the group's own brief.

## For r2-host-cli-2 (the terminal host and `tornect connect`)

18. **A media bind lost to a slow Tor circuit is told as what it is, and tried once more.** Seen
    twice in about forty sessions on 2026-12-08 (trial runs 20261208-121602, step 1, and
    20261208-122951, step 4b, of `tests/live/upgrade-check.sh`): the viewer prints "MEDIA FAILED:
    binding the media stream: the host closed the media stream without answering" and "SESSION
    ENDED (no picture)", the host "media stream closed: it did not prove a live session" and, at
    debug level, "media stream sent no bind in time". In run 20261208-122951 the host accepted
    the session at 17:34:20.117, the viewer learned it 3.4 s later and started its early Tor
    media stream at once, that stream was open at the viewer 11.9 s after its start, and the
    host closed it 10 s after its own accept (`MediaLimits::bind_deadline`). The `Bind` reaches
    the host one round trip after the host's accept (`Preopen::take` in
    `apps/tornect/src/tor_cmd.rs`: an early stream still opening is awaited and used; one older
    than `ONION_PREOPEN_MAX` is replaced by a fresh stream, whose `Bind` follows its accept by a
    round trip as well), so a round trip of more than 10 s on the session's circuit ends the
    session, for a slice.2 viewer and for this version's alike. Wanted: (a) the viewer's and the
    host's lines say that the Tor connection was too slow and that connecting again is the
    remedy, in the terminal and in the window; (b) decide, with the plan's limits on unbound
    streams (`MediaLimits::bind_deadline`, `max_waiting`, the per-circuit stream budget), whether
    the viewer tries one fresh stream after such a close, or the host's deadline takes the
    measured delay of the session's own signaling stream into account; a stranger must gain no
    longer hold on a circuit from it; (c) `tests/live/upgrade-check.py` tells this failure apart
    (the pair of lines) and says so in its FAIL line.

## For linux-host-2 (the Linux host)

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

## For a follow-up group on the unattended store

- **Deny-direction writes when the log cannot be appended**
  (`deny-writes-roll-back-on-unwritable-log`): `store.update_grant`/`mutate` restore the previous
  store when the log append fails (`crates/tornect-core/src/unattended/store.rs`), so the panic
  key's grant suspension, a double press's turning off and `tornect unattended revoke` roll back
  when `sessions.log` cannot be appended (a full disk, a Windows sharing violation, a line still
  owed, another process holding `sessions.log.lock` for more than 3 s); the kill itself still
  ends the sessions. Let a deny-direction write land with its line owed; the plan's §B.8.7.4 and
  §B.8.16 then need no condition.

# Items of the integration review's last part (run 3b, snapshot `a9d37af9`), 2026-12-08

Full texts: `docs/audit/2026-12-05/results/integration-review.json`, the findings of
`review:files-locks-after-fixes`, `review:windows-host-after-fix` and `review:b816-checklist`.

## For a follow-up group on the keystore and the unattended store (tornect-core)

- **The sweep's age rule and a slow sync** (`sweep-age-rule-misses-a-slow-sync`): in
  `write_temporary`, after `sync_all`, set the file's modified time to now before returning, so
  that the 60 s age counts from the end of the write and its sync; a test with the seam (at
  `Point::Written` set the time an hour back; at `Point::Placing` run the sweep from a second
  store on the same folder; `put` and `put_new` must still place the secret).
- **Lines the store held back are lost at Rotate ID** (`held-back-store-lines-lost-at-rotate-id`,
  pre-existing): in `wipe_locked`, after `set_log_key(None)`, append the buffered records and the
  dropped count untagged before returning (they then come before the next key epoch, which the
  verifier accepts).
- **The store's and the host's locks are left to the close on Windows**
  (`store-and-host-locks-left-to-the-close`): an explicit unlock in `Drop` for the store's
  `Inner` and for `HostLock`, and after a successful `try_lock` in `HostLock::holder`; a test
  that drops and reopens a `GrantStore` 200 times on the hosted Windows runner.

## For the Windows group (after the first test on a Windows desktop)

- **The hot key's note is written on the panic key's acting thread**
  (`hot-key-note-blocks-panic-acting-thread`): a paused console (QuickEdit selection) stalls
  every later press, and the queued presses, delivered back to back, can count as two within
  2 s. Hand the note to a writer thread; judge the double press by when the keys were pressed
  (pass the report's instant through), not by when they were delivered.
- **NumLock and the keypad's End** (`numlock-turns-the-numpad-end-off-for-both-paths`): a Control
  viewer can switch NumLock on, after which Ctrl+Alt+End typed with the keypad's End is
  Ctrl+Alt+Num1 for both paths. Code option: the hook also accepts scan code 0x4F without
  LLKHF_EXTENDED when the chord's key is End (registering Ctrl+Alt+VK_NUMPAD1 as a hot key too
  needs a decision). A device recipe step: the viewer sends NumLock, the owner presses the chord
  on the keypad.
- **Larger alternatives the reviewers named and no group took** (each needs a decision): the
  hot key's end records the unattended devices it ended so that a `tornect panic` or a hook press
  shortly after suspends them; `tornect panic` counting as a press.

## For linux-host-2

9. **The Linux panic key cannot tell injected keys from physical ones**
   (`linux-portal-panic-press-not-physical-only`): on a desktop whose GlobalShortcuts portal
   binds the key (not GNOME today), a Control viewer's chord sent through the RemoteDesktop portal
   may be a full press (suspending its grant; twice within 2 s turning unattended access off for
   everyone), and a held injected modifier may keep the key from firing. Code option: treat
   Linux activations as end-only, as the Windows hot key, until a physical-only source exists
   (a decision). A NEEDS-DEVICE(kde) recipe.

## Found by the release run of v0.1.0-slice.3 (2026-12-08/09)

These come from the live checks made with the release's own binaries (their record:
`docs/VERIFICATION.md`, the release run's rows; the release page's *What works live* and *Known
limitations*). No fix for any of them is in the beta. Whether item 20 is new in this version is
not established (its cause may be an upgrade defect; item 20).

### For r2-host-cli-2

19. **A host that stays at "publishing" while most of its directory relays have its address.**
    Twice on 2026-12-08 (a trial run from 19:44 to 20:05 UTC, and the release run from 23:06 to
    23:28 UTC) every host started on one home printed no `REACHABLE` within 300 s, slice.2's
    binary and the new one alike: 15 of the 16 directory relays (HSDirs) had taken the descriptor,
    one could not be reached (`could not build circuit to HsDir`, 20 to 39 times per host), and
    the Tor library's status stayed `Bootstrapping` the whole time (the hosts' debug logs
    `upg3-20261208-180439-{s3-host-new,s4-host-new,s4a-host-old,s5b-host-new}.log` on the build
    VM). Tornect prints `REACHABLE`, and the window leaves "publishing", only on `Running` or
    `DegradedReachable` (`OnionPhase::of` in `crates/tornect-signal/src/tor/listener.rs`). Wanted:
    (a) find out from the Tor library's code when its status leaves `Bootstrapping` while an
    upload is still being retried, and whether a client can reach such a host (a live check: a
    `ping` to a host in that state); (b) the terminal host and the window say what is known
    ("published to 15 of 16 directories; connections usually arrive") instead of nothing for
    minutes, without claiming reachability that was not shown; (c) the zipped README's step 5
    says what to do when `REACHABLE` does not come.
20. **`HTTP status code 400: "Invalid HS descriptor. Rejected."`** 25 answers in the first start
    of the new binary on a home that slice.2 had published from a minute before
    (`upg3-20261208-180439-s3-host-new.log`: one upload `directory timed out` at attempt 1, then
    400 at every retry, in two retry series), none in the three later starts on that home. Cause
    not established: a relay answers 400 when it refuses to store a descriptor, for one when it
    holds one with the same or a higher revision counter, which a timed-out upload that did land
    would explain; a difference between the two Arti versions' revision counters is the other
    reading and would be an upgrade defect. Run 3 of the release run (alone on the machine)
    showed the same step passing in 6 s. Needs research-verifier (the Tor library's publisher and
    its revision counter in 0.45 and 0.49) before a fix is designed.
21. **`tests/live/upgrade-check.py`:** `wait_reachable` gives each host a deadline of its start
    plus 300 s, and steps 4a/6b wait for two hosts one after the other: when the first times out,
    the second is never checked (6b reported FAIL although its host was `REACHABLE` after 40 s);
    the script also never tries a connection to a host that has not printed `REACHABLE`. Record
    the binaries' paths in the exit-time transcripts.

### For linux-host-2

10. **The window on an X11 session without libxkbcommon-x11 stops with a panic** ("Library
    libxkbcommon-x11.so could not be loaded.", from the windowing library's keyboard code; seen
    under Xvfb on the second build VM, which lacks the library). Wanted: the requirement in the
    zipped README's *Linux* section, and a plain message naming the missing library and its
    package instead of a panic (check before the event loop starts whether the library loads,
    when the session is X11).

### Checks the release run could not make, for the next release run

- Run the five release checks one at a time, or at least the live ones (they ran together on one
  VM; the verifier asked that the page say so, and it does).
- A connect through an obfs4 bridge at `REACHABLE` or every 4 minutes (the bridge host was never
  reachable in 25 + 14.5 minutes; no connect was tried).
- The window's first-run check of step B11 needs a display with libxkbcommon-x11, or the real
  Wayland session with a person at it.
- `docs/RELEASING.md`, step 6: its general `gh release create` command lacks the `--verify-tag` that both
  published releases used (it makes GitHub refuse to create a tag that step 5 did not push). And the release
  page's sentence "Not new in this version" about a host that stays at publishing was corrected after
  publication: until item 20 is settled, no notes say that the 400 answers are not new.
