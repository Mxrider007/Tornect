# Group tor (lane B): a rendezvous slot held for ever, and a bridge made sticky by one failure

Two findings of the pre-beta audit, both in `docs/audit/2026-12-05/audit1.json`: tor-embedding-1
and tor-embedding-2 (print each finding, its verdict and the `missed` notes of the domain with
python3 or jq before you start). Both are marked "fix before the beta". The Tor embedding moved
to Arti 0.49 on 2026-12-05 (`git log --oneline a141b29d..HEAD -- crates/tornect-signal/src/tor`
shows what changed, a follow-up to the Arti review included, and the group before yours in this
lane rate-limited the listener's per-request warnings): the audit's texts were written against
`a141b29d`, so read the code as it is now. One commit per finding, each with a test that fails
before the fix. (And a third, small item at the end, from a review.)

Read also: decisions M1-4, M1-86 and M1-97 in `docs/notes/decisions.md`, and
`docs/audit/2026-12-05/results/dependency-updates.json` (`apply:arti`, `review:arti`,
`fix:review-followups`) for what the Arti move changed and what its review asked for.

## 1. tor-embedding-1 (`crates/tornect-signal/src/tor/listener.rs`)

A stranger who only knows the Tornect ID can hold a rendezvous circuit slot for the host's whole
life, because every accepted stream, on any port and before any authentication, pauses the
circuit's idle clock; 64 such circuits lock everyone out. The rule to implement: **a stream that
has proved nothing never pauses the idle clock.**

- Work out the honest topology first, from the code: which streams a session opens on which
  circuit (the client opens its signaling stream in a fresh isolation group; where do the media
  and the services streams of a session go: the same circuit or others), on the Tor path and on
  the direct path, and how long each stays open. Write it into the module documentation.
- Then choose the mechanism the second reviewer describes that fits what you found: only
  signaling-port streams pause the clock, and if an honest session's media or services stream
  can live on a circuit that has no signaling stream, such a stream pauses the clock only once it
  is bound to a live session (after a successful, authenticated Bind), through a hook the session
  layer calls. A long honest session over the Tor path (media on port 4001 for hours) must never
  be cut by the idle timer: prove it with a test.
- Add the per-circuit lifetime budget of admitted BEGINs the reviewer describes (separate, small
  numbers for the signaling port and for all ports; choose them from what an honest client really
  opens, reconnects and the three live tests included, and say why), ending the circuit when it
  is exceeded.
- Look at the signaling stream itself: a stranger's signaling stream that never completes HELLO
  is bounded by the state machine's timeouts (the first frame within 30 s; since the first fix
  round, 20 s for the pairing request of a key the host does not pin). Check that such a stream
  cannot pause the clock for longer than those timeouts allow, and say what bound holds. Lane A
  is, at the same time, making the two accept loops evict the oldest stream that has sent no
  first frame when the signaling slots are full (`apps/tornect/src/tor_cmd.rs`,
  `apps/tornect/src/ui/backend.rs`): that is above your layer; do not depend on it and do not
  touch those files.
- Correct the module documentation and the `CIRCUIT_IDLE_TIMEOUT` doc, and give the correction
  decision M1-4 needs in `doc_changes_needed`.
- Run the listener's unit tests, and the three live tests over real Tor (the command is in the
  rules of your prompt; outbound Tor is expected to work on this machine, and your run is the
  first one here: they take a few minutes). All three must pass; paste their last lines. If the
  network cannot be reached at all, say so, and do not count that as your change's failure, but
  do not report the live tests as passed either.

## 2. tor-embedding-2 (`crates/tornect-signal/src/tor/bridges.rs` and `node.rs`)

One transient failure of the direct rung makes a bridge sticky; direct Tor is then tried last on
every later start, and a session over a bridge is Tor-only by design (decision M1-86), so the
direct connection is silently off from then on. This is the same defect as premortem-e2e-2: on
the owner's two test machines it would turn every session into a Tor-only one after one slow
start.

Implement the reviewer's plan:

- persist the count of consecutive direct failures with the remembered rung; the old one-word
  file still parses (decide what count an old file stands for and say why: the owner's two test
  machines may hold such a file from an earlier transient failure, and a real censored user must
  not lose a working bridge order);
- demote the direct rung only from the second consecutive failure on, and reset on a direct
  success;
- a forced `--bridges off` run that reaches the network forgets the remembered rung, so that
  `tornect --bridges off tor-check` is the documented reset;
- `tornect doctor` says, where it reports that direct connections are off because of a bridge,
  how many starts needed a bridge and how to reset it (`doctor`'s code is in `apps/tornect/src/`:
  change only the lines this needs);
- private bridge lines from the configuration keep skipping the direct rung.

Test the order function for each count and for an old file, the persistence round trip, and the
reset. Give the README sentence and the correction decision M1-86 or its neighbours need in
`doc_changes_needed`.

## 3. A note of the review of the group before yours (low; `listener.rs`)

The group before yours in this lane (`git log --oneline -12`: `cef84ffa` and its neighbours)
gave nine kinds of per-request line in `listener.rs` a throttle each (one line a minute per kind,
with a `left_out` count), and gave the daily log file a byte cap with a reserve that only
Tornect's own warnings and errors may use (`crates/tornect-core/src/telemetry/daily.rs`: 20 MiB
a day, then 1.5 MiB for warnings and 512 KiB for errors). Its security review did the
arithmetic: a peer who keeps the eight WARN kinds firing all day writes 8 x 1440 lines of about
170 bytes, about 1.96 MB, which is more than the warnings' part of the reserve; so after the
daily cap and some 18 hours of flood, Tornect's own warnings (a session log that cannot be
appended to, for one) are dropped for the rest of that day. Close it in `listener.rs`, where
your item 1 works anyway: choose the interval (or the level of the kinds an owner never needs
at WARN) so that all nine kinds firing all day stay well under half of the warnings' reserve,
say the arithmetic in the commit, and keep the first line of a kind immediate. Do not touch
`telemetry/daily.rs` (another group is changing it). The second check also found that only one
of the nine throttle sites has a test that fails without its throttle: add a test per kind
where the site can be reached in a unit test, and say which sites cannot.

## Files the other lanes are changing right now

Stay out of them unless an item above names the file, and then change the fewest lines that do
the job:

- lane A (the terminal host and the command line): `apps/tornect/src/host.rs`,
  `apps/tornect/src/tor_cmd.rs`, `apps/tornect/src/direct.rs`, `apps/tornect/src/prompt.rs`,
  `crates/tornect-net/`, `crates/tornect-session/` (if the idle clock's hook needs a call from
  the session layer, add the smallest call there and say so in your result),
  `crates/tornect-signal/src/fsm/`, `crates/tornect-signal/src/pairing.rs`,
  `crates/tornect-core/src/session_log.rs`, `crates/tornect-core/src/config.rs`;
- lane C (the Linux host): `crates/tornect-capture/src/wayland/`,
  `crates/tornect-platform/src/logind.rs`, `polkit.rs` and `reauth.rs`, the Linux half of
  `crates/tornect-platform/src/hotkey.rs`, `crates/tornect-core/src/unattended/ipc.rs`;
- lane D (the Windows host, then the window): the Windows modules of
  `crates/tornect-platform/src/`, the start-up error path of `apps/tornect/src/main.rs`,
  `apps/tornect/src/ui/`.

`apps/tornect/src/main.rs` is touched by every lane: keep your change there to the bridge
lines of `doctor`.

Your own files, which the other lanes leave alone: `crates/tornect-signal/src/tor/`.

## What the reviewers will weigh

The rendezvous change: can an honest long session over the Tor path now be cut by the idle timer
or by the per-circuit budget; can a stranger still hold a slot, and for how long; do the
reconnects of an honest client fit the budget; can a stranger make the host end a circuit that
an honest session is using. The bridge memory: can a stranger or a flaky network push a censored
user off a working bridge order and onto direct Tor, which reveals Tor use to the network; does
the reset do only what it says; does an old file read as intended. Whether the live tests really
ran and passed here. And whether every new test fails without its fix.
