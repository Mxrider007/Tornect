# Group followups-a (lane A): the security review's follow-ups in the signaling state machine and the host application

The security review of the first fix round (2026-12-06, on the merge `f338c112`) asked for changes:
three medium findings, each a side effect of a fix, and several lows. This group takes finding A
and the lows that live in the same files. Read first:

- `docs/audit/2026-12-05/next/review-round1-followups.md` (the brief the review left);
- the review itself: `docs/audit/2026-12-05/results/integration.json`, entry
  `results."review:audit-fixes-round1"`: `blocking[0]` is finding A, `nonblocking` 1, 4, 6 and 8 are
  the lows below (print only those entries with python3 or jq: the file is large);
- what the first round's authors reported: `docs/audit/2026-12-05/results/audit-fixes.json`
  (`fix:signal-abuse`).

Take the items in this order, one commit each, each with a test that fails before the fix.

## 1. Finding A (medium, blocks the beta): bare HELLOs drain the pairing budget unseen

Since `7da5c32e` a key the host does not pin takes its pairing admission at HELLO
(`crates/tornect-signal/src/fsm/host.rs`, `serve_host`; `crates/tornect-signal/src/pairing.rs`,
`PairingPolicy::admit`). A stream dropped after HELLO_ACK, or one that stays silent until the
PAIR_REQUEST wait runs out, ends with no audit event and no popup: 20 such HELLOs from fresh keys,
then one every 30 s, and every honest first pairing and every re-pair of a saved device is refused
RATE_LIMITED, while `sessions.log` shows nothing about who emptied the bucket. Do all of this:

a. **The record.** Every admission that ends without a PAIR_REQUEST (the stream closed, the wait
   ran out, a violation) is written to `sessions.log` as a host-wide aggregated line: count and
   distinct keys per minute, no device. Build on the reject aggregation of `2643bdf8` and
   `f1ad1dd3` (`RejectAggregator::note_host_wide` in `crates/tornect-core/src/session_log.rs` and
   how `fsm/host.rs` feeds it). The line must be one the published slice.2 reader accepts with a
   valid chain: read how the code at `a141b29d` treats a kind, a reason or a field it does not
   know, and choose accordingly.
b. **What the owner sees.** While pairing is being refused for everyone because abandoned
   admissions emptied the budget, the window and the terminal host say so in plain words (for
   example "pairing is being refused: N attempts in the last 10 minutes never asked you"), with
   what a person can do about it, and only what is true. No identifier in that text. It must not
   become a line or a redraw that a stranger can cause once per attempt: a state with a count,
   printed on the terminal when it begins and at most once a minute while it lasts, and shown in
   the window through the routes by which the host already tells the window about its state and
   its warnings (find them; do not invent a new surface). The consent sheets, the sharing
   indicator and the panic paths stay exactly as they are.
c. **Tests** in the fsm harness: 21 HELLO-then-drop streams from fresh keys produce the aggregated
   record or records with a total count of 21, and the owner-facing state; an honest first pairing
   that follows is refused RATE_LIMITED with that record present; a pairing that completes is not
   counted as abandoned; a stream that dies after its PAIR_REQUEST is not counted as abandoned.
d. **The question the review left open: should the host-wide bucket be split?** The
   orchestrator's analysis, to check against the code and not to take on trust: every HELLO_ACK
   handed to a key the host does not pin reveals one host-side code, so their number per unit of
   time must stay bounded, and whoever sends such HELLOs can use that bound up; no split protects
   an honest *first* pairing short of protocol v2's host commitment. What a split can protect is
   the re-pair of a key the host already pins: it is not charged at HELLO, but `pair()` admits it
   from the same host-wide bucket, so today a stranger's bare HELLOs also stop every saved device
   from re-pairing. Decide whether saved devices' re-pairs get a host-wide budget of their own
   (they are already bounded by their per-device bucket and by the number of saved devices).
   Implement it if it is small and gives nobody anything they do not have today (no extra
   HELLO_ACK for a key that is not pinned, no more popups per device than today's per-device
   limit, no new way for a saved device to keep the owner's screen busy), test it, and say in
   your result what you chose and why.
e. **The documents.** In `doc_changes_needed`: the exact sentences `docs/PLAN.md` §B.3 and
   decisions M1-101 and M1-9 (`docs/notes/decisions.md`) need: this stop-gap lets anyone who knows
   the ID empty the first-pairing budget (20, then one per 30 s) without a popup, until protocol
   v2's host commitment in HELLO_ACK lands; the bucket is in memory, so restarting the host
   refills it; what is logged and what the owner now sees.

## 2. Finding C, the one line of it that is in your files

"pairing refused: temp-banned" is logged at INFO on every HELLO from a banned key
(`crates/tornect-signal/src/fsm/host.rs`, about line 2077); since the ban check moved to HELLO a
banned key can write it once per stream into the daily log file. It goes to DEBUG: the aggregated
BANNED line in `sessions.log` already records it. While you are there, read every other tracing
call at INFO or above that the host state machine and `apps/tornect/src/host.rs` make on a path
that an unpaired, removed or banned key can reach, fix those that can be written once per attempt,
and list what you found in your result. The rest of finding C (the log file's byte cap, the Tor
listener's warnings) is lane B's: do not touch `crates/tornect-core/src/telemetry.rs` or
`crates/tornect-signal/src/tor/`.

## 3. Review note 8: a removed device's session request leaves no line

Since `c398b679` a removed device's SESSION_REQUEST is answered with ERROR E_BAD_STATE and nothing
is written to `sessions.log`. Write a line for it, through the aggregation: a removed device still
holds its key and can repeat the request, so not one line per attempt.

## 4. Review note 6: `StopToken` compares in variable time

`StopToken` derives `PartialEq` (`crates/tornect-signal/src/messages.rs`, about line 554). Remove
the derive, or make the comparison constant-time with what the workspace already uses for that, so
that a later `==` cannot leak timing. The wire form and the golden vectors do not change.

## 5. Review note 1: the client's words for two refusals at HELLO

(i) An honest retry right after an abandoned attempt gets IN_FLIGHT for up to 20 s and is told to
"wait a few minutes". (ii) A client that believes it is paired, talking to a host that no longer
has it saved, gets PAIR_REJECT at HELLO and the same sentence. Make the terminal client's and the
window's texts true for each case, as far as the client can tell them apart without a wire change
(`apps/tornect/src/tor_cmd.rs`, about line 2758, and the window's text for the same outcomes). In
`doc_changes_needed`: the release-note sentence for what a slice.2 client shows when it is refused
at HELLO ("protocol violation E_BAD_STATE: kind").

## 6. Review note 4: the slow-open warning's field is always blanked

The slow-open warning (`crates/tornect-session/src/host.rs`, about line 1352) logs its route in a
field named `path`, which the log redaction always blanks. Rename the field (for example `route`)
and keep the audit of INFO lines (`telemetry::tests::every_info_line_of_ours_names_nobody` and its
neighbours) passing.

## Files the other lanes are changing right now

Stay out of them unless an item above names the file:

- lane B: `crates/tornect-core/src/unattended/`, `crates/tornect-core/src/telemetry.rs`,
  `crates/tornect-core/src/keystore.rs`, `crates/tornect-signal/src/tor/`,
  `apps/tornect/src/unattended.rs`, and the `doctor` text in `apps/tornect/src/main.rs`;
- lane C: `xtask/`, `.github/workflows/`, `crates/tornect-capture/src/wayland/`.

Your own files, which the other lanes leave alone: `crates/tornect-signal/src/fsm/`,
`crates/tornect-signal/src/pairing.rs`, `crates/tornect-signal/src/messages.rs`,
`crates/tornect-core/src/session_log.rs`, `crates/tornect-session/`, `apps/tornect/src/host.rs`,
`apps/tornect/src/tor_cmd.rs`, `apps/tornect/src/ui/`.

## What the reviewers will weigh

Whether a stranger can now make the owner's window redraw or the terminal print once per attempt
(the new "pairing is being refused" state); whether the aggregated record of abandoned admissions
can be suppressed, split across records so that it looks small, or inflated by the stranger;
whether the count can be made to blame an honest device or to hide a grind aimed at one victim;
whether any change to the buckets lets a stranger, or a saved device, collect more HELLO_ACKs per
unit of time than before (each one reveals a host-side code) or open more popups; whether an
honest pairing is still charged exactly once and a saved device's re-pair is charged correctly;
what the published slice.2 client and its `sessions.log` reader do with everything that is new on
the wire or on disk; and whether every new test fails without its fix.
