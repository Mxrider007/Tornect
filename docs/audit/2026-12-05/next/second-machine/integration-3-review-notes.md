# Review notes for group integration-3: the three medium findings of the integration review's last part (2026-12-08, snapshot of main at a9d37af9), word for word

Each finding was reported by a security reviewer of one theme and then given to a second reader whose task was to refute it; none could be refuted. Paths are those of the review's snapshot (the same files exist in your tree). After the three findings: the low findings of the same reviewers that touch the same sentences.


## Finding 1: `hot-key-note-points-to-a-suspend-that-no-longer-applies` (medium, confirmed)

**title:** After an end by the hot key alone, the owner's note says `tornect panic` or the panic key 'also suspends it', but once that end has happened neither suspends anything, and `tornect panic`'s reply reads as if it had

**scenario:** 1. A Windows host (the window or `tornect host`) runs on an administrator account with default UAC. A paired device with an unattended Control grant connects; the device, or its password, may be in hostile hands.
2. The viewer sends Ctrl+Shift+Esc. Task Manager (elevated) comes to the front, and the host's keyboard hook is presumed blind there (M1-119 (2)).
3. The owner, at the keyboard, presses Ctrl+Alt+End. Only the hot key reports it, so `Act::EndOnly` runs `kill.kill(bye::USER)`. The session's end path checks `suspend_after_panic` once, after its goodbye (bounded by GOODBYE = 1 s). It finds no PANIC since the session was armed, so the grant stays Active.
4. The terminal or Recent activity shows: "... which ends sessions only as Stop does: no unattended access was suspended. `tornect panic`, or the panic key alone with no such window in front, also suspends it."
5. The owner does as told. Either they run `tornect panic`, which answers PANIC_DONE: "Every handshake and session was ended; a device whose unattended session was ended is suspended until you resume it." Or they close Task Manager and press Ctrl+Alt+End once.
6. No session is armed by then, so nothing is suspended, and nothing says so. A single hook press does only kill(PANIC); only a second press within 2 s turns access off.
7. The owner believes the device is suspended and leaves. The device reconnects with its password. After the grant's block window (0 to 30 s), with nobody there to press Block, it has Control again.

On a host without its store (integration-1's case), the same sentence offers to suspend unattended access that does not exist.

In the owner's first two-machine test this appears only if someone presses the chord at the Windows keyboard behind an elevated window. It does not appear in a viewer-only session.

**where:** apps/tornect/src/panic_hot_key.rs:27-31 (HOT_KEY_END_NOTE), :45-60 (end_only); apps/tornect/src/host.rs:328-335 (PanicPresses::hot_key_end), :296-326 (press: kill, plus master_off only on a second press); crates/tornect-signal/src/fsm/host.rs:687-699 (suspend_after_panic: only `panicked_since_arm` of the session being ended), :1883-1897 (checked once, after the goodbye), :598 (GOODBYE = 1 s); apps/tornect/src/unattended.rs:430-449 (IpcOp::Panic: kill(PANIC) only), :762-763 (PANIC_DONE); /home/mx/Tornect/target/tmp/doc-changes/integration-2.md line 8, M1-1xx (4), which quotes the note into the decision record

**groups:** integration-2 (f99cdc5c, then 6e74af64 and 186daf0b: the note and its wording, after the run-2 reviewer's suggested fix 'point to `tornect panic` or a press with no administrator window in front') meets the panic's grant suspension (95afc143, `suspend_after_panic`: a grant is suspended only behind a session that a PANIC kill ended, checked once at that session's end) and `IpcOp::Panic`/PANIC_DONE. The store-less variant meets integration-1 (751f1e1f).

**evidence:** Read, not run.
- panic_hot_key.rs:27-31 ends with "`tornect panic`, or the panic key alone with no such window in front, also suspends it."
- fsm/host.rs:695-699 `fn suspend_after_panic(deps, kill, device) { if kill.panicked_since_arm() { deps.unattended.panicked(device); } }` is called at :1661, :1735 and :1896, all on the ending session's own path. At :1896 it runs after `tokio::time::timeout(GOODBYE, chan.bye(reason))`. Nothing reconsiders an ended session later.
- unattended.rs:436-440: IpcOp::Panic is `k.kill(PANIC)` plus PANIC_DONE, with no list of recently ended devices.
- host.rs:296-326: one hook press is kill(PANIC) and sets `last`.
- Tests check substrings of the note only: `the_hot_keys_note_names_a_viewer_with_control_as_a_cause`, `the_hot_keys_note_claims_no_end_it_cannot_know` and `an_end_by_the_hot_key_alone_says_so_once` ("system shortcut", "Stop", "no unattended access was suspended").
- Suspension is tested only for a live session: `fsm::tests::a_panic_suspends_the_grant_of_a_live_unattended_session` and `host::tests::tornect_panic_suspends_the_grant_behind_an_unattended_session`. No test runs `tornect panic`, or a second key press, after a hot-key end, so no test can see that the advice does nothing.
- integration-2's recheck said 'Nothing new was opened' about the note, without testing its advice.

**fix:** Smallest change: replace the note's last sentence with what still works after the end. For example: "To keep a device out now, suspend it or turn unattended access off (Settings › Security, or `tornect unattended suspend <device>` / `tornect unattended off`); `tornect panic` and the panic key suspend only a session that is still live."
- In `PanicPresses::hot_key_end`, choose a variant without the unattended sentences when `self.guard` is None (a host without its store).
- Add a test asserting that the note names `tornect unattended` and does not offer `tornect panic` as a remedy after the fact.
- Have the integration-2 documentation pass quote the new text in M1-1xx (4).
- Larger alternative: have end_only record the unattended devices its kill ended, and let a `tornect panic` or a hook press within a short time suspend them. That would need a decision.


### The second reader (holds: True, severity: medium)

**reasoning:** I could not refute it. I followed each step at a9d37af9 in /home/mx/Tornect/target/wt/review-int4 (checked: rev-parse prints a9d37af9).

1. The hot key alone runs `kill.kill(bye::USER)` (apps/tornect/src/panic_hot_key.rs:48), never PANIC. In the switch, `KillSwitch::kill` (crates/tornect-signal/src/fsm/host.rs:389-399) increments `panics` only when the reason is PANIC. So `panicked_since_arm()` (:553) is false for the ended session, and `suspend_after_panic` (:695-699) does nothing. A USER end has no other path to suspension. The only grant suspensions are the guard's `suspend` / `block` / `panicked` (crates/tornect-core/src/unattended/guard.rs:1262-1303), and the `panicked` hook is reached only from `suspend_after_panic`. The grant stays Active, as the note's first sentence correctly says.

2. Then the note: "`tornect panic`, or the panic key alone with no such window in front, also suspends it." Its antecedent is "unattended access". An owner who just read "no unattended access was suspended" will take this as the remedy.

3. The remedy does nothing once the end has happened:
   - `IpcOp::Panic` (apps/tornect/src/unattended.rs:430-441) is only `k.kill(PANIC)` plus PANIC_DONE. With no session armed, no KillGuard sees the panics change, so no grant is touched.
   - `KillSwitch::arm` (:454-466) records the current `panics` count as the base, so the count does not carry over to the device's next session either. A panic after the end can never reach that device's grant.
   - One hook press (`PanicPresses::press`, apps/tornect/src/host.rs:296-326) is kill(PANIC) plus recording the time. Only a second press within PANIC_TWICE_WITHIN (2 s, :244) calls `master_off`.
   - PANIC_DONE (unattended.rs:762-763), "a device whose unattended session was ended is suspended until you resume it", is true only conditionally. Answering the owner's follow-up, it reads as a confirmation.

4. The only window where the advice works is the gap between the USER kill and that session's single `suspend_after_panic` check, which runs after the goodbye of up to 1 s (GOODBYE, fsm/host.rs:598). The check runs once and is never repeated. A person reading the note and then acting will not land inside that gap.

5. I looked for a guard the reviewer missed and found none. The device's reconnection hits only the limiter's normal checks (crates/tornect-core/src/unattended/limiter.rs:224, Suspended only) and the block window.

6. History: integration-2's results (/home/mx/Tornect/target/tmp/results/integration-2.json) show the wording went through three revisions, each keeping "`tornect panic` ... also suspends it". No review asked whether that advice still works after the end. This is the meeting point of integration-2's note (f99cdc5c / 6e74af64 / 186daf0b) with the per-session suspension of 95afc143, which is checked once at the session's own end. Each group's own tests are right in isolation.

7. Tests: in panic_hot_key.rs, `an_end_by_the_hot_key_alone_says_so_once`, `the_hot_keys_note_names_a_viewer_with_control_as_a_cause` and `the_hot_keys_note_claims_no_end_it_cannot_know` assert substrings only. The suspension tests run on a live session. Nothing runs a panic after a hot-key end.

8. Store-less variant: `PanicPresses::hot_key_end` (host.rs:328-335) uses the same note even when `guard` is None. `dispatch_without_store` (unattended.rs:767-773) already drops the suspension sentence from its own reply, so the note is inconsistent with it. That host serves no unattended session, so this part is low.

Severity: medium fits the rubric's "a consent or indicator sentence that misleads". The owner is told a remedy is available that is not, and leaves believing the device is suspended. A paired device with a known password then gets Control back after its block window. It is not high: no limit is defeated in code, and the note does truthfully say nothing was suspended. Preconditions: a Windows host with an unattended Control grant, the owner pressing the chord while an elevated window is in front, and the hook blind there. M1-119 (2) presumes that blindness; it has not been tried on a device.

**evidence:** Read, not run. Reading settled every step, so I ran no test.
- panic_hot_key.rs:27-31 HOT_KEY_END_NOTE ends "`tornect panic`, or the panic key alone with no such window in front, also suspends it."; :48 `kill.kill(bye::USER)`.
- fsm/host.rs:389-399 `if reason == messages::bye::PANIC { state.panics = state.panics.wrapping_add(1); }`; :454-466 arm() captures `panic_base` = current panics; :553-555 `panicked_since_arm` = `panics != panic_base`; :695-699 suspend_after_panic is the only caller of `deps.unattended.panicked` (grep: fsm/host.rs:697 is the sole call site outside the trait definitions at :287 and signal/unattended.rs:822).
- unattended.rs:430-441 IpcOp::Panic = kill(PANIC) + PANIC_DONE; :762-763 PANIC_DONE text; :767-773 the store-less dispatch already answers just "every handshake and session was ended".
- host.rs:244 PANIC_TWICE_WITHIN = 2 s; :296-326 a single press = kill(PANIC) + `last = Some(now)`; master_off only when `twice`.
- guard.rs:1262-1303: the only suspend paths are Local, LocalBlock and Panic; nothing suspends on a USER end.
- /home/mx/Tornect/target/tmp/results/integration-2.json: three successive versions of the note all keep the "`tornect panic` ... also suspends it" clause. None of its reviews tested the advice after an end.
- Tests: panic_hot_key.rs tests (lines ~212-282) assert `contains` on causes and on "ends sessions only as Stop does" / "no unattended access was suspended". No test runs a panic after a hot-key end.

**on the proposed fix:** The proposed text fix closes the misleading part. It can be checked: `tornect unattended suspend <device>` and `tornect unattended off` exist (UnattendedCmd::Suspend / Off, apps/tornect/src/unattended.rs around :800-870), and the settings page has a "Security" section (ui/pages/settings/mod.rs:76).

It breaks nothing at run time, because the note is text only. Things to adjust:
- The substring tests in panic_hot_key.rs keep passing as long as "ends sessions only as Stop does" and "no unattended access was suspended" stay in the text.
- A new test should assert that the note names `tornect unattended` and no longer offers `tornect panic` as a remedy.
- The integration-2 documents that quote the note (decision record M1-1xx (4), and VERIFICATION/README text if any quotes it) must be updated in the same pass. Otherwise the documents disagree with the binary.
- Choosing a variant without the unattended sentences when `guard` is None closes the store-less part. Because end_only builds a const string, this needs a second const or a parameter passed into end_only. Either is small.

Optionally, PANIC_DONE could say "no unattended session was live, so nothing was suspended" when it ended nothing. The kill switch cannot tell today, so that needs new state; the text fix does not depend on it.

The larger alternative (end_only remembers the unattended devices it ended, so a later panic suspends them) changes what can suspend a grant and when. It needs a decision and a security review. It is not needed to close this finding.


## Finding 2: `panic-help-claims-twice-turns-off` (medium, confirmed)

**title:** `tornect --help` / `tornect panic --help` says a second `tornect panic` within 2 s turns unattended access off; it never does, and the correction list does not name this place

**scenario:** 1. The owner sets up unattended access on the Windows host (step 12).
2. Following README-release.md:635 ("`./tornect --help` lists everything"), they read `tornect --help`: "panic  End every session now and, on a second press within 2 s, turn unattended access off host-wide (§B.8.7.4)".
3. Away from the screen, or after a suspected misuse, they run `start /wait tornect.exe panic` twice within 2 s, believing access is now off.
4. Each run sends one `IpcOp::Panic`, which only fires the kill switch and suspends the grant of a device whose unattended session was live. Unattended access stays ON, and every other grant stays Active.
5. Any other granted device, or the same device after a local Resume, connects unattended again, while the owner believes access is off.

**where:** apps/tornect/src/main.rs:236-237 (the clap doc comment of `Command::Panic`, shown by `tornect --help` and `tornect panic --help`); apps/tornect/src/unattended.rs:430-449 and 769-774 (`IpcOp::Panic`: kill plus PANIC_DONE, no counter, no master_off) and 2577-2602 (`panic_now`: one request per run); apps/tornect/src/host.rs:242-330 (the double press exists only in `PanicPresses`, fed by the key watcher)

**groups:** e8018a68 (the help text, 2026-09-05) meets the integration review's medium panic-twice-claimed-for-cli: /home/mx/Tornect/target/tmp/doc-changes/integration-review-run3a.md names README-release.md, the notes and README.md, not the program's help

**evidence:** Read: main.rs:236 `/// End every session now and, on a second press within 2 s, turn unattended` / 237 `/// access off host-wide (§B.8.7.4).` / 238 `Panic,`. `git log -L236,237:apps/tornect/src/main.rs` shows it dates from e8018a68. The IPC dispatch has no second-press logic (quoted in the third part's result, re-read here at unattended.rs:430-449). `grep -i twice` over apps/tornect/src/main.rs, ui/ and unattended.rs finds no other such text; in the documents only README-release.md:859 (already reported).

**fix:** Replace the doc comment with: "End every session now; a device whose unattended session this ended is suspended until you resume it. Unattended access stays on: `tornect unattended off` turns it off (so does the panic key pressed twice within 2 s, where it is bound)." Add a unit test that the `panic` subcommand's about and long_about (`Cli::command()`) do not contain "second press" or "twice". Add main.rs:236 to the correction list's grep targets.


### The second reader (holds: True, severity: medium)

**reasoning:** I checked the worktree first: `git rev-parse --short HEAD` printed a9d37af9. Then I traced the scenario through the code.

1. The help text. apps/tornect/src/main.rs:236-238 is the clap doc comment on `Command::Panic`: "End every session now and, on a second press within 2 s, turn unattended access off host-wide (§B.8.7.4)." `tornect --help` and `tornect panic --help` print it. It sits on the `panic` subcommand, so a reader takes "a second press" to mean running `tornect panic` again. README-release.md:859 says the same thing outright ("`tornect panic` pressed twice within 2 s turns it off too"), and README-release.md:635 sends the owner to `./tornect --help`. `git log -L236,237:apps/tornect/src/main.rs` shows only e8018a68 (2026-09-05), so the text has not changed since then.

2. What the command does. `panic_now` (apps/tornect/src/unattended.rs:2577-2602) checks for a host and sends one `IpcOp::Panic` per run. The host has one dispatch, `unattended::dispatch` (unattended.rs:320), shared by both routes. Its `IpcOp::Panic` branch (unattended.rs:430-449) fires `ctx.kill.kill(bye::PANIC)` and answers with `PANIC_DONE`. It keeps no timestamp or counter and never calls `master_off`. The no-store variant (`dispatch_without_store`, unattended.rs:767-774) is the same: kill and answer, nothing else. I found no wrapper between the IPC server and dispatch that intercepts Panic. The host.rs hits for `IpcOp::Panic` (3851, 3929, 5380) are tests that call dispatch directly.

3. Where the double press does exist. Only `PanicPresses::press` (apps/tornect/src/host.rs:296-330) checks for a second press within `PANIC_TWICE_WITHIN` and calls `guard.master_off`. Its only caller is the closure built by `PanicPresses::pressed()` (host.rs:339-345), which is handed to the platform key watcher (host.rs:387). Even the Windows system hot key does not count toward the second press (apps/tornect/src/panic_hot_key.rs:1-10). The IPC path cannot reach this code.

4. The result. Running `tornect panic` twice within 2 s ends every session twice. Each unattended session that the kill ended after its PAKE suspends its own grant. Unattended access stays on, and every other grant stays Active. The owner was told access is now off. Any other granted device, or the same device after a local Resume, can connect unattended again. The plan (§B.8.7.4) gives the double press to the panic key only. The code follows the plan; the help text is wrong.

5. Why nothing caught it. No test checks the clap help text. The only Rust file containing "End every session now" is main.rs:236, and no test reads it. The panic tests (unattended.rs:2875, 3420; host.rs:3847, 6061-6081) check the kill and `PanicPresses` timing, not what `--help` claims. The earlier integration review's medium finding `panic-twice-claimed-for-cli` (/home/mx/Tornect/target/tmp/doc-changes/integration-review-run3a.md:39-79) caught the same false claim in README-release.md and the release notes. Its sweep list covers README.md, README-release.md, the slice.3 notes and PLAN.md, with "grep the documents ... for panic near off and twice". The grep also misses this place: the help text says "second press", not "twice", and it is in main.rs, not a document. So the correction pass in progress would leave the program's own help still making the claim.

6. Severity. This is a security sentence that misleads the owner about turning off unattended access. It is a twin of the README sentence that was already rated medium. It is not high: no limit or panic path is actually bypassed in code (the kill still fires and the live session's grant is still suspended), and `tornect panic` prints `PANIC_DONE`, which never says access is off. That reply limits the damage a little, but an owner who read the help will not see the gap. Medium is right.

7. The two changes that meet here. e8018a68 wrote this help text and the IPC Panic arm that never had a double press. The double press was then confined to `PanicPresses` and the key watcher (the hot-key and hook groups, M1-119/M1-138), and the documentation correction pass for `panic-twice-claimed-for-cli` was scoped only to the documents.

What I did not do: I ran no build or test. Reading settled the question, and the help text comes straight from the doc comment.

**evidence:** Commands run (read-only, in /home/mx/Tornect/target/wt/review-int4):
- `git rev-parse --short HEAD` → `a9d37af9`
- `sed -n 225,245p apps/tornect/src/main.rs` → line 236 `/// End every session now and, on a second press within 2 s, turn unattended`, line 237 `/// access off host-wide (§B.8.7.4).`, line 238 `Panic,`
- `git log -L236,237:apps/tornect/src/main.rs` → only `e8018a68 2026-09-05 feat(app): the unattended CLI and the host-role IPC dispatch loop`
- unattended.rs:430-449, the `IpcOp::Panic` branch of `dispatch`: `k.kill(tornect_signal::messages::bye::PANIC); let mut r = IpcResponse::ok(id); r.detail = Some(PANIC_DONE.to_owned());`. No counter, no master_off.
- unattended.rs:767-774, `dispatch_without_store`: kill plus the "every handshake and session was ended" reply, nothing more.
- unattended.rs:2590: `send(paths, &Route::Host, IpcOp::Panic)`, one request per run.
- host.rs:296-330: `PanicPresses::press` is the only code with `PANIC_TWICE_WITHIN` and `guard.master_off(...)`. Its only caller is the `pressed()` closure (host.rs:339-345) given to the key watcher (host.rs:387).
- `grep -rn "End every session now"` over the .rs and .md files: only main.rs:236. No test checks it.
- `grep -rn "second press\|pressed twice"` over README.md, packaging and the notes: only packaging/release/README-release.md:859 ("`tornect panic` pressed twice within 2 s turns it off too.").
- packaging/release/README-release.md:635: "`./tornect --help` lists everything".
- /home/mx/Tornect/target/tmp/doc-changes/integration-review-run3a.md:56-72: the correction list names README-release.md, the slice.3 notes, README.md and PLAN.md, with a grep for "panic" near "off" and "twice". main.rs and the clap help are not named, and the help text's wording ("second press") would not match "twice".

**on the proposed fix:** The fix closes the finding if the wording is tightened. The proposed help text is correct about `tornect panic`. Its last clause, "so does the panic key pressed twice within 2 s, where it is bound", overclaims slightly on Windows: a press seen only by the system hot key never counts toward the second press (panic_hot_key.rs:1-10, decision M1-119), so only presses the keyboard watcher or hook sees turn access off. Use the correction list's qualifier ("where the key is bound and the press is seen by the keyboard watcher; see the readiness row Panic key"), or leave the key out of the CLI help and just name `tornect unattended off`. A clap doc comment's first line becomes the short `about` shown in `tornect --help`, so keep line one short, for example "End every session now (unattended access stays on)", and put the rest in the long help. The proposed unit test on `Cli::command()` (find_subcommand("panic"), check that neither about nor long_about contains "second press" or "twice") is cheap and prevents a regression. Adding main.rs to the correction list's grep targets, and adding "second press" as a search term, closes the gap in the sweep. Nothing breaks: no test or document quotes the current help text (the only occurrence is main.rs:236), and the change is doc-comment text only, with no behavior change.


## Finding 3: `enable-anyway-says-wont-work-for-non-gating-rows` (medium, confirmed)

**title:** The wizard's "Enable anyway — it will not work until fixed", which README step 12 tells the tester to press, is false for every red row except capture, input, lock state and console owner: unattended sessions start at once, including with "Panic key: unavailable"

**scenario:** Linux (GNOME) host, with polkit's policy installed as README 'Unattended access' step 2 asks:
1. The owner opens Settings › Security › Turn on for a device….
2. At ⑥ the row "Panic key: unavailable" is red: GNOME never binds the key (README:549-551), and after an unanswered dialog it stays unbound for the host's life (M1-138).
3. The checkbox reads "Enable anyway — it will not work until fixed". The owner ticks it, believing nothing can connect until the panic key works, and presses Turn on.
4. The paired device connects unattended at once. The post-F2 gate refuses only on Fail of capture, input, lock_state or console_owner (readiness.rs:221-236), so the session runs with no panic key; only Stop and `tornect panic` remain.

Windows host, the owner's step 12: after integration-2 the row is red once the key's watch has stopped (520599d3). README step 12 says to note the row and press Enable anyway, which gives working unattended access on a host whose panic key is dead, while the box says it will not work. The same holds for a red "Session log intact", "Keystore…", "Tor self-connect" and the other badge-only rows.

**where:** apps/tornect/src/ui/pages/settings/wizard.rs:308 (ENABLE_ANYWAY) and 1898-1937 (`check`: any red row shows the same tick); crates/tornect-core/src/unattended/readiness.rs:221-236 (`host_not_ready_cause`: only capture, input, lock_state, console_owner gate); crates/tornect-platform/src/hotkey.rs, `probe` (the Unavailable key is Fail; on Windows also once a watch thread ends, `Stopped`); packaging/release/README-release.md:234-236 (step 12); docs/PLAN.md:1824 (the same wording)

**groups:** group linux-host-1 (M1-138: the Linux key is unbound for the host's life, so the row is red) and group integration-2 (520599d3: the Windows row fails when the watch stops) meet the wizard's generic ⑥ text (§B.8.7.1) and the release-docs pass that added the instruction to step 12. No group's test covers it: `wizard::tests::a_red_row_needs_enable_anyway` checks only that the tick is required, not what it says about a non-gating row.

**evidence:** Read: wizard.rs:308 `pub(in super::super) const ENABLE_ANYWAY: &str = "Enable anyway — it will not work until fixed";`. In `check`, `red |= tone == Tone::Danger` for every row, then `ui.checkbox(&mut w.enable_anyway, ENABLE_ANYWAY)`. readiness.rs:221-236: `[(&self.capture, 1u8), (&self.input, 2), (&self.lock_state, 3), (&self.console_owner, 4)]...find(Fail)`, and every other row "raises the badge only". platform readiness test (readiness.rs:240-290): "Every combination: none of these rows refuses a session". hotkey.rs: `probe(KeyState::Unavailable, _) == Probe::Fail("Panic key: unavailable")`. `grep` in /home/mx/Tornect/target/tmp/doc-changes and the audit README finds no record of this; release-docs.json only asked to mention the button.

**fix:** Make ⑥ say what each red row does, in two groups:
- a red gating row (capture, input, lock state, console owner): "Enable anyway: unattended sessions are refused until this is fixed";
- any other red row: a tick worded for its consequence, e.g. for Panic key: "Enable anyway: unattended sessions WILL start, and the panic key will not end them (use Stop or `tornect panic`)".

Add an egui-harness test that a red panic_key row never shows "will not work". Change README step 12 to say which rows stop unattended sessions, and PLAN §B.8.7.1 ⑥ to match.


### The second reader (holds: True, severity: medium)

**reasoning:** I checked that `git rev-parse --short HEAD` in the snapshot prints a9d37af9. Then I traced the scenario in the code to look for a check the reviewer might have missed. I found none, so the finding holds.

1. The tick says the same thing for every red row. wizard.rs:308 defines `ENABLE_ANYWAY = "Enable anyway — it will not work until fixed"`. In wizard.rs:1903-1942, `check` sets `red |= tone == Tone::Danger` for every row in `manager.readiness`, shows that one checkbox when any row is red, and enables Continue when `!red || w.enable_anyway`. Nothing in it depends on which row is red.

2. A panic key that is not bound shows as a red row. security.rs:832-833 maps `("panic_key", Probe::Fail(_) | Probe::Unknown)` to `Tone::Danger, "Panic key: unavailable"`, so even an Unknown panic key is red. hotkey.rs:1321 maps `KeyState::NotTried | Unavailable` to `Probe::Fail`. After M1-138 (decisions.md:156), a Linux bind that is refused or not answered stays Unavailable until the host restarts. README-release.md:549-551 records that on GNOME the build machine got "Panic key: unavailable", so on GNOME this red row, and the tick with it, is the expected case.

3. The host's live refusal does not look at that row. The check that matters is in the signal crate, not `ReadinessSnapshot::host_not_ready_cause` (that function is only called from tests). In crates/tornect-signal/src/unattended.rs:1147-1152, after post_f2, the host calls `readiness_reject()` (lines 715-731), which refuses only on a Fail of capture, input, lock_state or console_owner. It then calls `ready_gate_reject()` (733-740), which host.rs:957-958 installs only in background mode and which checks only that the indicator was shown. Neither looks at panic_key, session_log, keystore, tor_self_connect, os_password, autostart, idle_lock, admin_helper or consent_indicator. The next check, `session_live` (1159), does not either. PLAN §B.8.14 (lines 2448-2452 and 2468) makes this the normative rule: "every other Fail or Warn row raises the badge only". The platform tests (readiness.rs:304, 342, 370) and core's readiness.rs:367 ("non-gating rows badge only") confirm it.

4. So after the owner ticks the box and turns access on, the paired device that passes both factors gets a session. Before it starts there is still the block window, or the popup if the preset asks before starting. Once it runs, it can be ended by Stop, the indicator and `tornect panic`, but not by Ctrl+Alt+End. The box told the owner the opposite: that nothing would work until the row was fixed. The CLAUDE.md invariant says the panic key "always works host-side", and this sentence hides the one case where it does not.

5. No test catches this, and the existing test even enacts it. `wizard::tests::a_red_row_needs_enable_anyway` (wizard.rs:2771-2805) uses exactly a red `panic_key` row with `Fail("not bound")`, checks that ENABLE_ANYWAY appears, and walks through to Summary. It pins the misleading tick on a row that does not gate. VERIFICATION.md:1100 lists the same wording as VERIFIED. The wording comes from PLAN.md:1824 (§B.8.7.1 ⑥, "red rows need 'Enable anyway — it will not work until fixed'"), which contradicts the plan's own §B.8.14 gate rule. The release-docs pass (/home/mx/Tornect/target/tmp/results/release-docs.json) only asked step 12 to name the button, and README-release.md:234-236 now tells the tester to "note which one … before you press 'Enable anyway — it will not work until fixed'". I found no audit, decision or result entry that raises the mismatch.

Which groups meet here: group linux-host-1 (M1-138, the Linux key stays unavailable for the host's life) and integration-2 (520599d3, per the finding; I did not reread that commit) turn the panic_key row red in ordinary use. The §B.8.7.1 ⑥ wording, implemented by the wizard, then makes a claim about that row which the §B.8.14 gate in tornect-signal does not honour. The release-docs pass sends the tester straight to that claim.

Severity: no consent rule is bypassed. Pairing, the PAKE, the block window and popup, the indicator, Stop and `tornect panic` all still apply, so this is not high. It is a security sentence in the grant flow that misleads the owner about whether unattended access is live while the panic key is dead. The rubric names that case medium, so medium is right.

What I did not do: I did not read the 520599d3 Windows watch-stop change, so I did not confirm the Windows "Stopped → red" claim. The Linux/GNOME path alone is enough for the finding. I ran no tests.

**evidence:** I ran no tests; reading the code settled every point. Commands: `git rev-parse --short HEAD` printed a9d37af9. Then grep and read, all in the snapshot:
- wizard.rs:308 `pub(in super::super) const ENABLE_ANYWAY: &str = "Enable anyway — it will not work until fixed";`
- wizard.rs:1905-1917: `red |= tone == Tone::Danger;` … `ui.checkbox(&mut w.enable_anyway, ENABLE_ANYWAY);`
- security.rs:832-833: `("panic_key", Probe::Fail(_) | Probe::Unknown) => (Tone::Danger, format!("{title}: unavailable"))`
- hotkey.rs:1321: `(KeyState::NotTried | KeyState::Unavailable, _) => Probe::Fail(state.row().to_owned())`
- tornect-signal/src/unattended.rs:715-731, `readiness_reject`: refuses only on capture, input, lock_state or console_owner Fail. Lines 1147-1152 are the only readiness checks before the session goes ahead. host.rs:957-958 is the background-only indicator gate.
- grep shows `host_not_ready_cause` is called only in tests (core readiness.rs:359-377, 510, 533; platform readiness.rs:304, 342, 370; autostart.rs:3584).
- PLAN.md:1824 (the same wording) against PLAN.md:2451-2452 and 2468 ("every other Fail or Warn row raises the badge only").
- README-release.md:234-236 (step 12) and 549-551 ("On GNOME it was not bound … 'Panic key: unavailable'").
- wizard.rs:2771-2805: the existing test asserts ENABLE_ANYWAY is shown for `("panic_key", Probe::Fail("not bound"))`.
- VERIFICATION.md:1100 lists that wording as VERIFIED.
- grep of docs/notes/decisions.md, docs/audit/2026-12-05/README.md, target/tmp/results and target/tmp/briefs: the only hit is release-docs.json, which asked only to mention the button.

**on the proposed fix:** The proposed fix closes the finding: the wording changes to match the §B.8.14 gate (gating rows: "unattended sessions are refused until this is fixed"; other rows: "sessions WILL start…", and for the panic key "use Stop or `tornect panic`"), plus a harness test that a red panic_key row never shows "will not work". A smaller fix that also works is one honest sentence, for example "Enable anyway — a red permission, lock-state or console-owner row refuses unattended sessions until fixed; any other red row does not stop them". Writing it per row is better.

What the fix breaks or must also change:
(1) `a_red_row_needs_enable_anyway` matches the control by its exact ENABLE_ANYWAY text, so it has to be rewritten. It should assert the new panic_key text and add a gating-row case.
(2) VERIFICATION.md:1100, PLAN.md:1824 (§B.8.7.1 ⑥ wording) and README-release.md:235 quote the old sentence and must change together. Changing PLAN normative text needs a decision row.
(3) Rows are re-probed every 10 minutes, so the tick describes the state when the wizard ran. A gating row that turns red later still refuses, and a panic key that fails later gets no new warning. The badge already covers the second case.
(4) Do not "fix" this by making panic_key gate. That contradicts §B.8.14, and on GNOME, where the key is usually unavailable, it would turn unattended access off for good.
(5) The panic_key row is red for Unknown as well as Fail. The new wording must not claim the key is known to be dead when it is only Unknown.


## Low findings beside them (same reviewers)


### `hot-key-note-contradicts-the-helpers-panic` (low)

**title:** In an administrator-level session the elevated helper's hook makes a real panic and suspends the grant, while the host's hot key, firing on the same press, writes "no unattended access was suspended"

**scenario:** 1. An unattended session at the administrator level is live, so the elevated helper and its own Ctrl+Alt+End hook are running.
2. An elevated window is in front, and the owner presses Ctrl+Alt+End.
3. The helper's high-integrity hook sees the press: `Event::PanicChord` → `Exit::Panic` → `LinkEnd::Panic` → `kill(PANIC)`, so the grant is `Suspended{Panic}`. The suspension also happens if this arrives just after the hot key's end, as long as it lands within the ≤ 1 s goodbye window ('the reverse order suspends too').
4. The host's medium-integrity hook is blind, so the hot key's report is not paired. After 100 ms it becomes `EndOnly`, and `end_only` writes the note "... no unattended access was suspended ...".
5. The owner is told the opposite of what happened. The error points toward less access, so the harm is confusion: the owner may run `tornect panic` or `unattended off` for nothing, or distrust the Suspended row.

**where:** apps/tornect/src/panic_hot_key.rs:27-31, :45-60; crates/tornect-platform/src/win_helper.rs:603-664 (watch_panic_chord, chord_hook); apps/tornect/src/admin_helper.rs:511-516 (LinkEnd::Panic → kill(PANIC)); crates/tornect-platform/src/hotkey.rs:949-989 (Pairing knows only the host hook's reports)

**fix:** Word the note as a statement about the shortcut, not about the outcome: "this shortcut suspends no unattended access" instead of "no unattended access was suspended". This also fits the medium finding's text change. Alternatively, skip the note when a PANIC kill fired within the last second (expose the kill switch's panic count, or a timestamp, to end_only).


### `hot-key-note-blocks-panic-acting-thread` (low)

**title:** The hot key's note writes to stderr on the panic key's acting thread: a paused console stalls every later press, and the queued presses then turn unattended access off

**scenario:** Windows terminal host on conhost with QuickEdit on (the default on Windows 10).
1. Someone selects text in the host's console: the owner, or a Control viewer by clicking. Console output then blocks until the selection ends.
2. A hot-key-alone end happens: the viewer's injected chord, or the owner's press behind an elevated window. end_only runs kill(USER) and then, on the same `deliver` thread, tracing::warn! and host::note, both of which write to stderr and block.
3. Every later hook press (physical, full panic) waits in the mpsc channel and acts on nothing.
4. When the selection ends, the queued presses are delivered back to back. press() is called with Instant::now() at delivery (host.rs:345-350), not the report's stamp, so two presses made minutes apart read as 'twice within 2 s' and master_off runs.
New sessions on that terminal host also stall on their own terminal lines while the console is paused, so the window where the dead key matters is narrow, and the late effect errs toward less access. Before integration-2, a single hook press or hot-key end wrote nothing on this thread (only the double press did).

**where:** apps/tornect/src/panic_hot_key.rs:46-60 (tracing::warn!, crate::host::note, notes.send on the acting thread); apps/tornect/src/host.rs:1806-1808 (note = writeln!(stderr().lock())), :345-350 (press(Instant::now()) at delivery); crates/tornect-platform/src/hotkey.rs:1012-1032 (deliver acts synchronously)

**fix:** Hand the note to another thread: send it on the existing broadcast or an mpsc to a small writer thread, and write stderr and tracing there, never on the acting thread. Pass the report's `made` instant through `Pressed` (or a second callback) so that the double press is judged by when the keys were pressed, not by when they were delivered.


### `step12-two-prompts-and-partial-state` (low)

**title:** Step 12 says one Windows password prompt, but the wizard asks twice while access is off, and a cancelled second prompt leaves a grant with unattended access off, a state no document describes

**scenario:** 1. Windows, step 12, unattended access still off.
2. ⑦ shows "You are asked for your password once to give access, and once more to turn unattended access on." The first CredUI prompt runs `reg_start`, the second `master_on`.
3. The tester, told to expect one prompt, cancels or fails the second.
4. The grant exists, but unattended access is off, and `manager_note` shows the refusal.
5. Connect with password from Linux is then refused. README and notes do not say why, or that Settings › Security › Turn on (another prompt) is the remedy.

**where:** packaging/release/README-release.md:228-231; apps/tornect/src/ui/backend.rs:1813-1837 (`wizard_grant`: register, then `master_on` if off); apps/tornect/src/ui/pages/settings/wizard.rs:192-194 (ASKS_TWICE)

**fix:** Step 12: "confirm with your Windows password twice (once for the grant, once to turn unattended access on, which shows the emergency stop code); if the second is cancelled, press Turn on in Settings › Security."


### `summary-hot-key-line-drops-its-limit` (low)

**title:** The page's summary of the Windows hot key omits that it only ends sessions, and the combinations integration-2 now takes

**scenario:** A tester reads only the release page's summary: "On Windows, the window and `tornect host` also register Ctrl+Alt+End (or your `panic_key`) as a system hot key, and while Tornect hosts it holds those keys for itself." They take the hot key for a full panic key path. In fact:
- a press that only it sees never suspends a grant or turns access off;
- since integration-2 it also takes Ctrl+Alt+Shift+End, Win+Ctrl+Alt+End and Win+Ctrl+Alt+Shift+End;
- with a one-modifier `panic_key` it takes common shortcuts such as Ctrl+Shift+End.

Commit 9934d574 says the summary keeps the full text's limits. integration-2.md corrects only the full row (now in the second file) and the README, not this summary line.

**where:** packaging/release/NOTES-v0.1.0-slice.3.md:180-181 (summary) against NOTES-v0.1.0-slice.3-changes.md:42 (the full row)

**fix:** Summary: "…also register Ctrl+Alt+End (or your `panic_key`), and the same keys with Shift, the Windows key or both, as a system hot key; a press only it sees ends sessions as Stop does and never suspends unattended access; while Tornect hosts it holds all of those keys."
