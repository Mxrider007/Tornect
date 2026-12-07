# Group r2-host-cli-1 (lane A): the things a two-machine test trips over, first half

Your brief has two parts. The first is the one written on the first build machine,
`docs/audit/2026-12-05/next/round2-r2-host-cli.md` in your tree: read it first, all of it. The
second is this file: which of its items are yours, and what has changed since it was written.
Where the two differ, this file wins.

**Your items are 1 to 5 of that brief, in its order**: 1 (premortem-e2e-8, the STUN-name cache),
2 (premortem-e2e-10, the punch window and its diagnostics), 3 (premortem-e2e-7, a vanished
viewer's reconnect), 4 (app-cli-host-1 and app-ui-consent-2, "nobody was asked" is not "the
person said no"), 5 (premortem-e2e-6, the ban's wording and a way to lift it). Items 6 to 10 are
the next group's: leave them. One commit per item, each with a test that fails before the fix.

The ids are in `docs/audit/2026-12-05/audit2.json` (print each finding and its verdict with
python3 or jq before you start on it).

## What has changed since the old brief was written

- **One branch, and more fixes in your files.** Besides the first round (`a141b29d..021e52e9`),
  the group before yours in this lane (the security review's follow-ups: `git log --oneline
  687a90cd..HEAD`) changed `crates/tornect-signal/src/fsm/host.rs`,
  `crates/tornect-signal/src/pairing.rs`, `crates/tornect-core/src/session_log.rs`,
  `apps/tornect/src/host.rs`, `apps/tornect/src/tor_cmd.rs` and the window: abandoned pairing
  admissions are now recorded host-wide and shown to the owner, and a removed device's session
  request is logged through the aggregation. Read those commits before you touch the same code,
  and build on them.
- **Item 5 and the log file.** The security review found that a line written once per attempt
  from a banned key can fill the daily log file, so the per-attempt line "pairing refused:
  temp-banned" is now at DEBUG, and it stays there. What item 5 asks for ("the host's line for a
  request refused because of a temporary ban is written at WARN") therefore becomes: the owner is
  told about a ban once when it begins and at most once per device per hour while refused
  requests keep coming, at WARN, with the device named only through the fields the log redacts,
  and on the terminal through the line budget rule of the next group (a line any stranger or
  banned device can provoke must never be printed once per attempt). The aggregated BANNED record
  in `sessions.log` is unchanged.
- **Item 4 and the abandoned-admission record.** The follow-ups group added a host-wide record
  for pairing admissions that end without a request. A host that cannot ask, or a sheet that was
  withdrawn, is a third outcome ("nobody was asked"): keep the three apart in the audit log, and
  check that none of them is counted twice.
- **Item 4 has one more case, found by the re-check of the group before yours (low).** On the
  terminal host a pairing question waits for the prompter's lock (`apps/tornect/src/prompt.rs`,
  `ask_then`): of eight requests held open at once, one is printed and seven are never shown, and
  all eight run into the state machine's 60 s time-out. A time-out is counted as "answered"
  (`crates/tornect-signal/src/fsm/host.rs`, `HelloAdmission`: `answered()` runs on the time-out
  too), so none of them reaches the "pairing is being refused" state the group before yours
  built, and `PairingPolicy::starved()` looks only at the empty bucket, never at the full
  in-flight cap (`crates/tornect-signal/src/pairing.rs`). A stranger who repeats this every
  minute keeps all eight slots and the budget taken while the terminal shows one question a
  minute and never says that pairing is being refused. This is your third outcome again: a card
  nobody could see is "nobody was asked". Decide, from the code, which of the re-check's
  proposals fits what you build for item 4 (count a time-out of a key the host does not pin as
  unanswered, since it "ended before you could answer"; or have the consent say whether a card
  was really shown, and count only those that were not; and tell the state when the in-flight
  cap is full while such attempts are recent), and add its test: eight concurrent requests held
  to their time-out against the scripted terminal consent, at most one question shown, and
  `starved()` saying so. The window host is not affected (its sheets come up within seconds):
  show that with a test or say why. The sentence decision M1-9 gets about time-outs must match
  what you did.
- **Item 2's default (4000 ms to 8000 ms) and item 3's rule (a request from the same
  signature-verified device replaces its own vanished session) are calls the orchestrator made
  for the owner; they stand.** Record them in `doc_changes_needed` as what decisions M1-79 and
  M1-13 (or the decision that owns the BUSY rule: find it) need.
- **Item 5's command** that lifts temporary refusals: choose its name to fit the existing
  commands (`tornect devices …`: read `apps/tornect/src/main.rs` for what exists), and say in your
  result what you named it and why.
- The live Tor tests are not needed for these items unless you change what travels: if you do,
  run the three named in the rules of your prompt and paste their last lines.

## Files the other lanes are changing right now

Stay out of them unless the brief names the file, and then change the fewest lines that do the
job:

- lanes B and C (the Tor embedding in one, the Linux host in the other): `crates/tornect-signal/src/tor/`,
  `crates/tornect-capture/src/wayland/`, `crates/tornect-platform/src/logind.rs`, `polkit.rs` and
  `reauth.rs`, `crates/tornect-core/src/unattended/`, and the bridge lines of `doctor`;
- lane D (the Windows host, then the window): the Windows modules of
  `crates/tornect-platform/src/`, the start-up error path of `apps/tornect/src/main.rs`, and
  `apps/tornect/src/ui/` except the two places named below.

`apps/tornect/src/main.rs` is touched by every lane (`doctor`, new commands, the start-up
path): keep your change there to the command you add and its dispatch.

Your own files, which the other lanes leave alone: `crates/tornect-net/`,
`crates/tornect-session/` (except the services' file-name code, which lane D changes),
`crates/tornect-signal/src/fsm/`, `crates/tornect-signal/src/pairing.rs`,
`crates/tornect-core/src/session_log.rs`, `crates/tornect-core/src/config.rs`,
`apps/tornect/src/host.rs`, `apps/tornect/src/tor_cmd.rs`, `apps/tornect/src/direct.rs`,
`apps/tornect/src/prompt.rs`, and in the window only `apps/tornect/src/ui/consent.rs` (item 4)
and what item 4 needs in the code that withdraws a sheet.

## What the reviewers will weigh

Anything that changes when or how a consent, pairing or session request is answered without a
person (a host without a terminal, a withdrawn sheet): no path may accept anything automatically,
and a real refusal by a person must stay exactly as it is (DENIED, counted). Item 3: can the
supersede rule be used to drop someone else's session, to turn an unattended session into an
attended one or the reverse without the new request's own checks, to skip the limiter or the
aggregation, or to start the new session before the old one's capture, input, indicator and
services are released. Item 5: does the new command grant anything beyond clearing a ban and a
refusal count, can it run under a live host, is it logged, and does the published slice.2 reader
still accept the log. Item 2: does anything else derive from the old 4 s, and can a peer make the
host wait longer than the configured bound. Item 1: can a peer or a network that drops DNS keep
the host retrying faster than the jittered delay allows. Every new value on the wire or on disk
against what the published slice.2 (commit `a141b29d`) does with one it does not know; every line
a remote peer can provoke, for whether it can be written once per attempt; and whether every new
test fails without its fix.
