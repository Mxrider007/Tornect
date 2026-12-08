# Group followups-b1 (lane B): an unattended attempt must never lose its outcome line

The security review of the first fix round (2026-12-06, on the merge `f338c112`) asked for changes:
three medium findings, each a side effect of a fix, and several lows. This group takes finding B
and the low that lives beside it. Read first:

- `docs/audit/2026-12-05/next/review-round1-followups.md` (the brief the review left);
- the review itself: `docs/audit/2026-12-05/results/integration.json`, entry
  `results."review:audit-fixes-round1"`: `blocking[1]` is finding B, `nonblocking[6]` ("the
  RegFinish upload check sits outside the mutation guard") is item 2 below (print only those
  entries with python3 or jq: the file is large);
- what the first round's author reported for `32f113d2` and `356282e6`:
  `docs/audit/2026-12-05/results/audit-fixes.json` (`fix:signal-abuse`, the outcomes
  unattended-auth-1 and unattended-auth-3);
- `docs/PLAN.md` §B.8.13 (what is logged, and in which order with the store write), §B.8.5 (the
  limiter), §B.8.9 (the store) and §B.8.16 (the checklist a review of unattended access runs).

Take the items in this order, one commit each, each with a test that fails before the fix.

## 1. Finding B (medium, blocks the beta): a failed append loses the attempt's line (since `32f113d2`)

`settle` (`crates/tornect-core/src/unattended/limiter.rs`, about lines 670-677) runs the append to
`sessions.log` and then the store write, and since `32f113d2` it keeps its in-memory result when
either fails and marks the store write as owed. That fixed the lock-out the audit found
(unattended-auth-1). But when the step that fails is the append (a full disk, a Windows sharing
violation, a failed rotation rename), the `unattended_auth_succeeded` or `unattended_auth_failed`
record is simply dropped, and the next store write of any kind (`record_session_start`, another
device's charge, housekeeping: `crates/tornect-core/src/unattended/store.rs`, about lines 713-727
and 1241) then persists the grant as settled. Before the change the grant stayed pending on disk
and a reload wrote the "abandoned" line; now that attempt never gets an outcome line. The plan
wants every attempt logged, and the line before the store write. A session that was accepted can
then run with no line that says so, and a client that guesses passwords while appends fail is
charged toward the lock-out but never logged.

Do what the review asks, choosing between its two shapes after reading the code:

- keep the in-memory settle (that keeps the availability fix), queue the record as an owed line
  (bounded: say what the bound is and what happens when it is reached; an attempt must not be
  admitted when its line could not be owed), and make every store write, housekeeping included,
  append the owed lines first; a write that still cannot append them fails, and the lines stay
  owed; or
- keep the persisted grant pending until its line has been appended, so that a reload still
  writes the "abandoned" line.

Whichever you choose, these must hold, each with a test:

- no store write lands before the attempt's outcome line (inject an append failure inside
  `settle`; the existing test `u7_a_settle_that_cannot_be_written_is_kept_and_its_write_owed`
  only fails the store write and never reaches this branch);
- the next successful write, or a reload, produces exactly one outcome line for that attempt:
  never none, never two;
- the lock-out counters are the same as if the append had worked (an attempt is neither lost nor
  counted twice), across a crash between any two steps (simulate it by dropping the store and
  loading it again at each point);
- a device is never answered `UA_BUSY` for ever because of a line that cannot be appended: say
  what a grantee sees while appends keep failing, and why that is the right answer (the plan
  prefers refusing unattended access to running a session that leaves no record: check §B.8.13
  and say what you read);
- the order of the records in `sessions.log` and its hash chain stay valid, and the published
  slice.2 reader (the code at `a141b29d`) still reads the log.

Say in your result what happens to an accepted session (`Settle::Ok`) whose line could not be
appended at that moment: does it go ahead, and what makes sure its line is written.

## 2. Review note 7: the check of the registration upload sits outside the mutation guard

`356282e6` parses the uploaded registration record as an OPAQUE record in the IPC dispatch only.
The guard itself (`crates/tornect-core/src/unattended/guard.rs`) still stores any 192 bytes, the
window's in-process path is not checked, and the refusal does not go through
`MutationGuard::refuse`, so it is not logged. §B.8.16 asks for one guard that every path
consults. Move the check behind the guard (the core crate must not import the OPAQUE library if
it does not already: an injected validator is what the review suggests; read how the guard
already takes its other collaborators), so that the IPC path and the window's path are both
covered and a refused upload is logged like the guard's other refusals, without the upload's
bytes. Keep the IPC reply an older client understands.

## Files the other lanes are changing right now

Stay out of them unless an item above names the file:

- lane A: `crates/tornect-signal/src/fsm/`, `crates/tornect-signal/src/pairing.rs`,
  `crates/tornect-signal/src/messages.rs`, `crates/tornect-core/src/session_log.rs` (lane A adds
  an aggregated record there: if finding B needs something from that file, add the smallest
  thing and say so in your result), `crates/tornect-session/`, `apps/tornect/src/host.rs`,
  `apps/tornect/src/tor_cmd.rs`, `apps/tornect/src/ui/`;
- lane C: `xtask/`, `.github/workflows/`, `crates/tornect-capture/src/wayland/`.

The group after yours in this lane takes the rest of the review's list (the log file's byte cap
and mode, the Tor listener's warnings, the temporary seed files): leave
`crates/tornect-core/src/telemetry.rs`, `crates/tornect-core/src/keystore.rs` and
`crates/tornect-signal/src/tor/` to it.

## What the reviewers will weigh

The order "line before store write" on every path (a settle that succeeds, one that fails, a
lock-out, an abandon found at load); whether someone who can make appends fail (a full disk is
within a remote peer's reach until the log file gets its byte cap) can get attempts that are
counted but never logged, or logged but not counted; whether the owed lines are bounded and what
happens at the bound; whether the counters survive a crash between any two steps; whether a
grantee can be locked out for ever by a line that can never be appended; whether the guard-side
check of the upload covers every path and logs its refusals without the upload's bytes; and
whether every new test fails without its fix.
