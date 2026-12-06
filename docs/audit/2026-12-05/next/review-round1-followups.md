# The security review of the first round: what it asks for

On 2026-12-06 a hostile reviewer read the first round of audit fixes on the merge `f338c112`
(the commits `a141b29d..021e52e9`, with `edfd25f2` and `85941659`), statically, from git objects.
Its verdict: **changes requested, three medium findings, no critical or high.** Most fixes close
their finding; the three blocking findings are side effects of three of them. The full text, with
file and line for each, is in `../results/integration.json` (entry `review:audit-fixes-round1`:
`blocking`, `nonblocking`, `requested_checks`). Nothing below has been fixed.

Take the three blocking findings in this order, one commit each, each with a test that fails
before the fix, then the lows listed at the end, then give the range back to the reviewer.

## A. Bare HELLOs drain the pairing budget unseen (since `7da5c32e`)

For a key the host does not pin, the pairing admission is now taken at HELLO. A stream that is
dropped after HELLO_ACK, or stays silent, ends without an audit event and without a popup: 20
HELLOs from fresh keys, then one every 30 s, and every honest first pairing (and every re-pair of
a known device) is refused `RATE_LIMITED`, while `sessions.log` shows only host-wide lines and
nothing about who emptied the bucket. Before the change the same drain cost one visible pairing
request per token. The reviewer's plan: write every admission that ends without a pairing
request (stream closed, time-out, violation) as a host-wide aggregated line (count and distinct
keys per minute, no device); show the state where the owner looks ("pairing is being refused: N
attempts in the last 10 minutes never asked you") in the window and on the terminal; a test with
21 HELLO-then-drop streams; and say in the plan (§B.3) and in decision M1-101 that this stop-gap
lets a stranger empty the budget until protocol v2's host commitment lands, and that the bucket
is in memory. Think also about whether the host-wide bucket should be split, so that abandoned
admissions cannot starve pairings that reach the request: say what you chose and why.

## B. An unattended attempt can lose its outcome line (since `32f113d2`)

`settle` keeps its in-memory result when writing fails, which fixed the lock-out. But when the
step that fails is the append to `sessions.log`, the attempt's line is dropped, and the next
store write of any kind then persists the grant as settled: the "abandoned" line that a reload
used to write never comes. PLAN §B.8.13 wants every attempt logged, and the line before the
store write. The reviewer's plan: keep the in-memory settle, queue the record as an owed line,
and make the store's writes append owed lines first (a write that cannot append them fails and
the lines stay owed); or keep the persisted grant pending until its line is appended. The
existing test only injects a store-write failure: add one that fails the append.

## C. The log file is bounded in files, not in bytes (since `b403efa4`)

The daily file keeps every INFO line of Tornect's crates and every warning, seven files, no size
cap. Lines a remote peer can cause once per stream now reach the disk: "pairing refused:
temp-banned" at INFO on every HELLO from a banned key (the ban check moved to HELLO), and the
listener's per-request warnings. The reviewer estimates up to about a gigabyte a day while a ban
lasts; a full disk then makes `sessions.log` appends and unattended store writes fail (finding
B's trigger). The plan: a byte cap per day in the writer (a line that says the file is full,
then drop, with a small reserve for warnings and errors); the temp-banned line to DEBUG (the
aggregated line in `sessions.log` already records it); the listener's per-request warnings
rate-limited to one a minute with a count; a test that floods the file layer.

## Lows worth taking in the same round

- The log file is created with the process umask inside its private directory: create it
  owner-only. And `doctor`'s sentence about what the file hides overstates it (error texts carry
  paths; `--log debug` turns third-party crates to debug): say what is true.
- The slow-open warning logs its route in a field named `path`, which the redaction always
  blanks: rename the field.
- Temporary seed files (`<name>.secret.<pid>-<n>.tmp`) left by a crash are never swept: sweep
  them when the store opens and at Rotate ID.
- `StopToken` derives `PartialEq` (variable time): remove the derive or compare in constant time.
- The check of the registration upload sits in the IPC dispatch, outside the mutation guard, and
  its refusal is not logged: move it behind the guard.
- A removed device's session request now gets an error and no `sessions.log` line: write one.
- Wording: an honest retry right after an abandoned attempt gets `IN_FLIGHT` for up to 20 s; a
  slice.2 client refused at HELLO reports a protocol violation (a release note).

## Checks the review could not make

Its `requested_checks` list fourteen, among them: the three findings shown live, the log file's
contents and permissions under `--log debug`, retention on NTFS, the old reader opening a
`sessions.log` written by this build, the fuzz targets (the `probe` target was edited and never
built), the panic key while the Wayland dialog is pending (it can now wait 75 s), a host stopped
with a session live, and the Windows checks of the dual-stack socket.
