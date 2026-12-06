# Round 2, group r2-host-cli: the things a two-machine test trips over

The owner tests between a Linux VM (behind VMware NAT and a router) and a remote Windows machine
behind its own router, with the orchestrator driving the Linux side from a terminal. The fixes
below are ordered by how likely the test is to hit them. Take them in this order, one commit per
item (closely related items may share one), each with a test that fails before the fix. If you
run out of room, stop after a finished item and list the rest in `open_items`: an item half done
is worse than an item not started.

The ids are in `docs/audit/2026-12-05/audit2.json` except core-storage-3 (`docs/audit/2026-12-05/audit1.json`). The first-round
groups already changed code near several of these (the pairing limiter and the reject
aggregation in tornect-signal `fsm/host.rs`, the direct path's fallback evidence in
tornect-session and tornect-net, the session log): read `git log --oneline a141b29d..HEAD` and
the commits that touch a file before you change it, and build on what is there.

## 1. premortem-e2e-8: a failed first STUN-name lookup disables the direct path for ten minutes

Do what the second reviewer describes: the cache counts as refreshed only when a name answered
(or the list holds no names); a round that answered nothing is retried after a short, jittered
delay instead of the full refresh delay; a session-time lookup still runs, bounded by its
timeout, while the cache is cold. Count the names that were skipped because they were not
resolved, and carry that count into the direct path's fallback evidence that the first round
added (counts only: no name, no address), so that "no path, because no STUN name resolved" can
be told from "no path".

## 2. premortem-e2e-10: the punch window is short for real Tor latencies

Decision for the beta: the default `network.punch_timeout_ms` goes from 4000 to 8000 (its bounds
stay). Update the default's test and every text that states the old default, and give the
correction that decision M1-79 and the README need in `doc_changes_needed` (a session that
cannot connect directly now falls back to Tor after up to 8 s instead of 4 s). Check that
nothing else is derived from the old value in a way that breaks (the host's linger, the viewer's
bind wait that the first round changed). Then the diagnostics the reviewer describes: record
when the first host CANDIDATES arrived and whether a server-reflexive candidate was among them,
and add the trip time, the candidates' arrival time and that flag to the fallback evidence
(durations and booleans only). A fallback caused by candidates that came too late must be
readable as such (the reviewer suggests `late-candidates`): check what the published viewer and
host do with a reason they do not know before you add a value to anything that travels or is
stored, and keep it graceful.

## 3. premortem-e2e-7: a viewer that vanished blocks its own reconnect for 90 s

Implement the reviewer's preferred fix: when a session request arrives from the same
signature-verified device that holds the live session, end the old session (with its kill, its
BYE and its audit line), wait for its release with a short bound, and then go on to the normal
answer for the new request: the consent question for an attended session, the unattended checks
for an unattended one. Never accept anything automatically because of this. A different device
keeps getting BUSY. Think about and test: the old session is really gone before the new one
starts (capture, input, the indicator and the services stream are released exactly as on a
normal end); the path is not a way to make the host drop someone else's session; the limiter
and the reject aggregation of the first round still see every request; an unattended session
cannot be superseded into an attended one or the reverse without the checks of the new request.
Also correct the client's wording for BUSY, as the reviewer proposes.

## 4. app-cli-host-1 and app-ui-consent-2: "nobody was asked" is not "the person said no"

One design for both. Today a host that cannot ask (no terminal, or stderr redirected) and a
pairing sheet that was withdrawn (a kill, another session going live, a failed derivation) both
answer as if a person had refused: the requester is told so, and the refusal counts toward a
temporary ban that persists. Give the pairing consent a way to say that no person answered
(the reviewers suggest a `PairDecision` variant; `AutoDeny` and the window's withdrawn arms
return it), and in the host state machine: such an outcome never calls `record_reject`, is
still written to the audit log as what it was, and answers the requester with a reason whose
client text is true. Prefer an existing reason code that fits (the one for "nobody answered in
time", or BUSY for a withdrawn sheet) over a new one; if only a new code is honest, check what
the published client (the code at a141b29d) does with an unknown code and keep that graceful.
A real refusal by a person stays exactly as it is: DENIED, counted. Check the session-request
path of a host that cannot ask in the same way (it must not claim that a person declined), and
make the line the terminal host prints at start name the stream that is not a terminal (stdin
or stderr). Golden vectors of the normal paths must not change; update the harness or fuzz
model if it enumerates decisions.

## 5. premortem-e2e-6: the ban's wording, and a way to lift it

The client's text for BANNED says what is true (the reviewer's wording is fine); RATE_LIMITED
and IN_FLIGHT keep theirs. The host's line for a request refused because of a temporary ban is
written at WARN, with the device named only through the fields that the log redacts. Add a
command that lifts the temporary refusals (for one device or for all) on a home whose host is
not running; it refuses with a clear message while a host holds that home. It clears only the
ban and the refusal count: it grants nothing, pairing still needs the code comparison and a
person's answer, and the action is written to sessions.log (use an existing event kind with a
detail text if a new kind would make the published build's reader reject the log; check how the
reader treats a kind it does not know). Give the README sentence in `doc_changes_needed`.

## 6. premortem-e2e-5, the terminal half: the host's last word after a status flip

In the terminal host's status reporter: print on every change of reachability after the first
announcement, as the reviewer describes (`REACHABLE` stays on stdout exactly once, for scripts).
The window's half of this finding belongs to the next group: do not touch `apps/tornect/src/ui`
for it.

## 7. The terminal host's robustness: app-cli-host-3, -6, -5, -8, -2

- app-cli-host-3: SIGTERM and SIGHUP end the terminal host through the same graceful tail as
  Ctrl-C (BYE, session-end records, the flush of the aggregated lines, router mappings
  released). Share the waiting with the window's existing helper if that is clean.
- app-cli-host-6: no `eprintln!` or `println!` that can panic on a closed or full stderr or
  stdout in the host's loops and per-stream tasks: route them through the existing helpers that
  ignore write errors, and deny the two print lints for those modules so that it stays so.
- app-cli-host-5: the lines any stranger can provoke go through one shared line budget with a
  "N lines suppressed" summary; lines of bound sessions stay as they are.
- app-cli-host-8: when the onion listener ends by itself, the host says why as far as it knows
  (the last status), suggests `tornect doctor` and a restart, and exits with a failure status.
- app-cli-host-2: a host started as a background job must not be stopped by the terminal at its
  first question: detect that it is not the terminal's foreground process group and treat it as
  a host that cannot ask (item 4's behaviour), with a line that says so.

## 7a. app-cli-host-4, the part the first round left open: silent streams fill the signaling slots

The first round bounded what a stranger can hold after HELLO (its result: at most 8 pairing
admissions at once, and a 20 s wait for the pairing request). Before HELLO the host cannot tell
keys apart, so a stranger can still take all 64 signaling slots with streams that send nothing
for the first-frame deadline (30 s) each, and the owner's own stream is then closed at accept.
Fix it where the first round's author proposes, in the two accept loops (the terminal host's in
`apps/tornect/src/tor_cmd.rs` and the window's in `apps/tornect/src/ui/backend.rs`): when the
pool is full, the oldest stream that has not yet sent its first frame gives up its slot to the
new one, instead of the new one being refused. An honest client sends its first frame at once,
so it is never the one evicted; a stream that has sent a first frame is never evicted by this
rule. Put the rule in one shared helper that both loops use (this is the one change this group
may make in the window's accept loop), keep the existing limits and their audit lines, and test:
64 silent streams and then an honest one (the honest one is served); 64 streams past their first
frame and then a new one (the new one is refused as today); eviction never touches a stream that
is in a handshake or a session. Say in your result what a stranger can still do after this and
what it costs them.

## 8. app-cli-host-7: `rotate-id --yes` under a running host

Refuse while a host holds the home's host lock, as the installer already does, and check again
right before the rotation.

## 9. platform-linux-ipc-5: the IPC response's Debug output

A manual `Debug` that prints the payload as a length only, as the reviewer describes.

## 10. core-storage-3: two writers can fork the session log's chain

Hold an exclusive OS lock on a sidecar file across the tail read and the append, as the reviewer
describes; readers stay lock-free; a rename that another writer already did is not an error.
Test with two handles and with two processes. Give the correction that decision M1-29 needs in
`doc_changes_needed`. The first round added an aggregated record to this log: keep both changes
consistent.

## Not in this group

The Tor embedding (`crates/tornect-signal/src/tor/`), the Wayland capture directory and the
manifests stay untouched. The window's code is the next group's, except the small consent change
of item 4 in `apps/tornect/src/ui/consent.rs`.
