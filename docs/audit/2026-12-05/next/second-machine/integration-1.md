# Group integration-1 (lane A): a host without its store writes untagged lines into a keyed sessions.log

On 2026-12-08 an integration security review read main with every fix group merged, theme by
theme, for defects that exist only where separately reviewed groups meet. Its theme "files and
locks" found one problem of medium severity, and a second reader who tried to refute it could not.
The file `/home/mx/Tornect/target/tmp/briefs/integration-1-review-notes.md` (outside your tree;
reading that one file is allowed) holds the finding, the second reader's reasoning, the four low
findings of the same theme and the list of what the reviewer found sound, all word for word: read
it first, all of it. The beta v0.1.0-slice.3 waits for this group.

## The finding

Once unattended access was turned on in a home, K_master exists, every `sessions.log` line is
tagged with the log key, and the tamper check (`verify_chain`) reports "untagged line after the
chain started" for any untagged line after that, at every later start, and checks no tag after
that line: the readiness row "Session log intact" stays red until Rotate ID. A host that starts
while another command holds the unattended store's lock runs without its store (decision M1-46;
`tornect install` holds the store while it asks "Start Tornect when I sign in?", and the window
opened from the new menu entry at that moment is the designed case B21). That host's one log
handle is `SessionLog::new(paths.sessions_log())`, with no key
(`apps/tornect/src/host.rs`, the `Err` arm in `wire_window`, about line 775), so every line it
writes is untagged: the owner's own attended pairings and sessions, the router-mapping lines, the
services lines, and lines a stranger can cause (a bare HELLO's host-wide `pair_rejected` line
since the group followups-a; the NOT_ASKED and WITHDRAWN lines since r2-host-cli-1). The group
r2-host-cli-1 keyed the writers outside the host (`refusals.rs`, `ua_client.rs`) after its own
review found the same break for `tornect devices --clear-refusals`; the store-less host is the
one writer left.

## Yours, in this order

1. **The store-less host's lines are tagged whenever a log key exists** (the medium finding).
   Read how the keyed writers outside the store do it (`refusals::keyed_log`,
   `ua_client::append_own`: `GrantStore::current_log_key(&FileSecretStore::open(...))`, then
   `set_log_key`) and how the store itself keys and tags. The second reader names a race when the
   key is read once at wire time (an offline command already in flight can create K_master after
   the host read "no key"), so read the key at each append, under the sidecar lock: see item 2 for
   the shape. Where K_master exists and cannot be read (`KeystoreLocked`), write nothing through
   the handle rather than an untagged line, count what was not written and say so once on the
   host's terminal or Recent activity and in the log file, without a line per event (the same
   choice `append_own` makes; say in your result that those lines are lost for that run and why
   that is the smaller harm). A home that never had unattended access has no key and keeps its
   untagged lines exactly as today. Correct the comment near `host.rs:875` that calls the handle
   "keyed by the store". The test the reviewer describes: bootstrap a store
   (`MutationGuard::master_on`), hold `unattended.lock` with `GrantStore::open_offline`, wire a
   host without its store, write one audit line, drop everything, reopen the store as a host, and
   expect the found log to be valid with at least one tagged line beyond the head; today it is
   broken with "untagged line after the chain started". Also test the router-mapping lines and
   the services lines of that host, since they share the handle, and the no-key home.
2. **Writers outside the store read the log key under the sidecar lock** (the first low finding:
   `log-key-read-outside-the-sidecar-lock`). Today `ua_client::append_own` and
   `refusals::keyed_log` read the key and only then wait up to 3 s for `sessions.log.lock`; a
   window host that turns unattended access on during that wait leaves their line untagged after
   the first tagged one, with the same lasting break. Give `SessionLog` one append that takes a
   key provider and calls it after the sidecar lock is held and before the tag is built, and
   route the store-less host (item 1), `append_own` and `keyed_log` through it. Keep the lock
   order the reviewer found sound (the notes file lists it): nothing may take the store's mutex
   or the store's lock while it holds the sidecar lock, and the keystore read under the sidecar
   lock must not be able to block on another process for longer than the keystore's own bounded
   waits (say what bounds it).
3. Only if items 1 and 2 are done and it is small: **`append_chained` writes its warnings to
   stderr while it holds `sessions.log.lock`** (the low finding
   `warnings-written-under-the-sidecar-lock`): collect the warning and print it after the lock is
   let go. If it is not small, leave it and say so.

## Not yours

- The other two low findings (`rotation-failure-drops-the-line`, `non-host-holders-of-the-host-lock`)
  and the low findings of the review's other themes: they are recorded and disclosed.
- M1-46 itself: a host that cannot have its store still starts. Do not make it refuse or wait.
- No change to the format of a `sessions.log` line, to the chain's rules or to `verify_chain`:
  the published v0.1.0-slice.2 and this version must read each other's files as before.
- Files of other lanes that are in work right now: `crates/tornect-core/src/keystore.rs` and
  `crates/tornect-core/src/telemetry*` (lane F), `crates/tornect-capture/`,
  `crates/tornect-platform/` and `crates/tornect-session/` (lane C). Read them, do not change them.

## What the reviewers will weigh

Can any writer of `sessions.log`, in any process, still put an untagged line after the chain
started (list every writer you checked, with file and line)? Does the new append keep every
earlier guarantee: one line per append, the sidecar lock across the tail read and the append, the
3 s and 100 ms waits, lines never mixed, a refused append still refusing an unattended attempt?
Does the key provider run with the sidecar lock held and nothing else, and can a remote peer make
it slow? On `KeystoreLocked`, is nothing written, and is the owner told once? Does a home without
unattended access behave byte for byte as before? Does each new test fail without its fix?
Windows: none of this runs on Windows here; say which tests the hosted Windows runner must show
green.
