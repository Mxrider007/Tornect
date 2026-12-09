# Group r2-host-cli-2, as it runs after the beta (lane A)

The beta `v0.1.0-slice.3` was published on 2026-12-09 from `c3370f83`; `main` has moved on from it
only by documents. This group was held back until now. Its brief has three parts; where they
differ, the later one wins:

1. `docs/audit/2026-12-05/next/round2-r2-host-cli.md` in your tree (the first build machine's
   brief): read it first, all of it.
2. `docs/audit/2026-12-05/next/second-machine/r2-host-cli-2.md` in your tree (the same text as
   `/home/mx/Tornect/target/tmp/briefs/r2-host-cli-2.md`): which items are yours (6, 7 in its five
   parts, 7a, then 11 to 17), and what had changed when it was written.
3. This file: what has changed since, and four more items.

## What no longer holds in part 2

- Its section "Files the other lanes are changing right now" is out of date. Every group it names
  is merged. ONE other group works at the same time as you: `linux-host-2` in lane B. Its files:
  `crates/tornect-capture/src/wayland/`, `crates/tornect-platform/src/` (the Linux modules:
  `logind.rs`, `polkit.rs`, `reauth.rs`, `hotkey.rs`' Linux half), the tests it makes independent of
  load (`wayland::clip`, `ui::recognize`, `demo_cmd`), and in `apps/tornect/src/ui/backend.rs` the
  media outcome's lines for the window (`describe_media` reaching the model) and the functions
  `refusal()` and `sign_in_refusal`. In `ui/backend.rs` you touch only the accept loop (item 7a)
  and `host_role` (item 12) and what their tests need; say in your result exactly which functions
  you changed there, because the two branches are merged one after the other.
- The groups `tor`, `r2-host-cli-1`, `r2-host-cli-3`, `r2-ui`, `linux-host-1`, `integration-1`,
  `integration-2`, `integration-3`, `followups-b3` and `followups-b4` are all in your tree: read what
  they changed in a file before you touch it (`git log --oneline v0.1.0-slice.2..HEAD -- <file>`).
  The low findings 13 to 17 name `/home/mx/Tornect/target/tmp/doc-changes/integration-review-run1.md`
  and `integration-review-run2.md`: those files still exist and may be read; the same findings are in
  `docs/audit/2026-12-05/results/integration-review.json` in your tree.
- Item 15's wording and item 16 touch sentences that group integration-3 has since reworded
  (`tornect panic`'s help and answer, the hot key's note): do not change those three texts.

## Four more items, after item 17, in this order (each its own commit with a test that fails without it)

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

For (b): take the smallest change the plan's limits allow, or none: if no change to the retry or
the deadline can be made without a decision the plan does not give, do (a) and (c) only and say
what the decision is.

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

For this group: (a) read the Tor library's source in `~/.cargo/registry/src/` (`tor-hsservice`,
its publisher and status) and report when the status leaves `Bootstrapping`; do NOT run a live
experiment against the Tor network for it beyond the three live tests the rules name. (b) is
yours as words and a timer only: when a host has been at publishing for a stated time (choose it
and say why), the terminal host prints ONE line, and the window's status says the same in its own
words, that Tor has not confirmed every upload yet, that connections may already arrive, and what
to try (`tornect ping <ID>` from the other computer); it must not claim the host is reachable,
must not repeat, and must not appear on a host that becomes reachable in the usual time. (c) is a
document change: give its text in doc_changes_needed (the zipped README's step 5), do not edit
documents.

21. **`tests/live/upgrade-check.py`:** `wait_reachable` gives each host a deadline of its start
    plus 300 s, and steps 4a/6b wait for two hosts one after the other: when the first times out,
    the second is never checked (6b reported FAIL although its host was `REACHABLE` after 40 s);
    the script also never tries a connection to a host that has not printed `REACHABLE`. Record
    the binaries' paths in the exit-time transcripts.

`tests/live/` is not in the workspace and has no unit tests: show each change by running the
script's own self-checks if it has any, or by a dry run of the changed functions with python3 -I,
and say what was not run. Do not run the whole upgrade check (it needs 10 to 40 minutes of live
Tor and the published binaries).

## Not yours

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

This one needs research before any fix is designed: leave it; if what you read for item 19 (a)
bears on it, say so in your result.

Documents (the notes, the zipped README, the ledger, the plan, the decisions): never edited by
this group; what they must say goes into doc_changes_needed, word for word.
