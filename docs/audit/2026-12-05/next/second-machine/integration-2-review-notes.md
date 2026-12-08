# Integration review, theme "the Windows host": the findings this group answers, word for word

Source: target/tmp/results/integration-review-run2.json (review:windows-host = the security reviewer who read the merged tree at 9a2aa8cb; verify:windows-host:hot-key-jammed-by-held-injected-key = the second reader who tried to refute the medium finding and could not).

## MEDIUM: The panic key's system hot key, the only path left behind an elevated window, can be switched off by a Control viewer holding one injected key (`hot-key-jammed-by-held-injected-key`)

**Scenario.** 1. The owner runs the window host (or `tornect host`) on an administrator account with default UAC, and the hot key is registered, so the 'Panic key' readiness row is green. 2. A paired device gets a Control session. 3. The viewer sends Shift key-down (or End key-down) and never sends the key-up. Tracked keeps the key held for the life of the session, and Windows' async key state keeps it down. 4. The viewer sends Ctrl+Shift+Esc. Task Manager auto-elevates and comes to the front, which is the scenario of premortem-windows-4 and M1-119. 5. The owner physically presses Ctrl+Alt+End. The medium-integrity low-level hook is likely blind behind the elevated window; M1-119 relies on exactly that assumption. RegisterHotKey matches the modifier set exactly, so with an injected Shift still down the system sees Ctrl+Alt+Shift+End, which is not Ctrl+Alt+End. With an injected End still down, the physical End press is treated as an auto-repeat, which MOD_NOREPEAT drops. Either way no WM_HOTKEY arrives, nothing ends, and the session goes on while the row says the key is bound on both paths. The hook was built against this kind of jam (Modifiers::key/held count only physical modifiers, so an injected key cannot hold it off). The hot key has no such defence, and it only matters in the case where the hook does not see the press. An injected Shift is visible to the owner as capital letters, but an injected End held down shows nothing.

**Where.** crates/tornect-platform/src/hotkey.rs:574-597 (register_hot_key: one registration with the exact modifier set and MOD_NOREPEAT), :630-646 (the WM_HOTKEY loop), :893 (probe: Registered gives Probe::Ok); crates/tornect-input/src/lib.rs, Tracked::inject (~370-382: an injected key-down stays held until its key-up, ReleaseAll or the session's end; only SYSTEM_KEYS are refused); docs/notes/decisions.md M1-119 (2) and docs/PLAN.md §B.8.7.4 ~1831, which present the hot key as what covers an elevated window in front

**Groups.** r2-windows (ebeb0f15, 03b5efee: the system hot key, end-only) meets the hook's injected-modifier rules (hotkey.rs Modifiers, audit B08, earlier slices) and tornect-input's Tracked, which keeps any injected key held for as long as the viewer wants

**Evidence.** Static reading only; Windows behaviour cannot be run here. Tracked::inject inserts a pressed key into `keys` and releases it only on its key-up, ReleaseAll or drop. No timeout exists, and the Windows sink (crates/tornect-input/src/windows.rs) passes End and Shift through. register_hot_key registers only `MOD_NOREPEAT | MOD_CONTROL | MOD_ALT` (plus MOD_SHIFT if the chord has it) for vk(End) under HOT_KEY_ID 1. No superset is registered. The research note docs/research/windows-beta-fixes.md B.1 quotes MOD_NOREPEAT: 'keyboard auto-repeat does not yield multiple hotkey notifications'. That hot keys match on the exact modifiers, and that an injected key changes the async key state the matching reads, are not confirmed by the note: they are long-standing Win32 behaviour and NEEDS-DEVICE(windows). The groups' tests (hot_key_tests::*, panic_hot_key::tests::*) model the reports after Windows has made them. hotkey::tests::injected_modifiers_neither_press_nor_hold_off_the_panic_key covers only the hook. No test or recipe step holds an injected key before pressing the chord, and the premortem-windows-4 recipe does not include this step.

**Fix.** Smallest change: (a) on the hook thread, also register the chord with each superset of the modifiers it lacks (+Shift, and +Win where RegisterHotKey accepts it), under ids 2..=4. Each reports Source::HotKey, so they remain end-only. (b) In the Windows injection path (or Tracked on Windows), never keep the configured panic chord's key held: inject its key-down and key-up together. Alternatively, release an injected modifier or End that has been held for more than a few seconds with no other input event. (c) Add a NEEDS-DEVICE(windows) step to the premortem-windows-4 recipe: the viewer holds Shift, then End, opens Task Manager with Ctrl+Shift+Esc, and the owner presses the chord. Until that step has run, state in M1-119 and the release notes that a Control viewer can defeat the hot key. The readiness row should not show green for it while (a) and (b) are not done.

## LOW: On Windows, when the panic-key threads die the readiness row stays green; the Linux half reports Unavailable (`dead-hook-thread-keeps-row-green`)

**Scenario.** 1. A Windows host binds the panic key: the state is Bound and the hot key is Registered. 2. The 'panic-key-hook' thread leaves its loop. GetMessageW returns 0 on a WM_QUIT that any same-user process can post with PostThreadMessage, or returns -1. Or the 'panic-key' thread panics inside pressed() (for example in master_off). 3. Windows frees the hook and the hot key with the thread, or every later report goes to a channel nobody reads. STATE stays Bound and HOT_KEY stays Registered, so the 'Panic key' row and `tornect unattended readiness` are green while neither path does anything. The Linux half does call set_state(Unavailable) when its portal stream ends (hotkey.rs:378). register_hot_key's comment says the hot key 'lives as long as the thread, which ends with the process', but nothing makes the loop last that long.

**Where.** crates/tornect-platform/src/hotkey.rs:608-610 (the deliver thread; a panic goes unreported), :643-647 (the loop ends without a state change), :569-573 (the comment claims a lifetime the code does not ensure), compared with :378 (Linux)

**Groups.** r2-windows (the hot key now shares the hook thread's lifetime and the row now reports HOT_KEY) with the readiness rows that 12334554 extended to the terminal host

**Evidence.** Read: after `while unsafe { GetMessageW(..) } > 0 { .. }` the closure returns, with no set_state and no set_hot_key. deliver() returns on Disconnected, but a panic in act() kills the thread with no state change. start_error::log_panics now writes a panic line, so the evidence exists, but the row does not change.

**Fix.** After the GetMessageW loop: set_state(KeyState::Unavailable), set_hot_key(HotKey::Failed), and a tracing::warn line. In the deliver thread, wrap act() in catch_unwind, or set Unavailable when the thread ends abnormally.

## LOW: A session ended by the hot key is logged and shown exactly as a Stop click, and the owner is not told that the press did less than a panic (`hot-key-end-leaves-no-trace`)

**Scenario.** 1. With an elevated window in front, the owner presses the panic chord, twice within 2 s to turn unattended access off. Only the hot key sees it. 2. Each report becomes Act::EndOnly → kill(bye::USER). sessions.log records 'Killed(1)', the same as the indicator's Stop. The terminal and window say 'ended here (USER)'. Nothing records that the panic key fired, no grant is suspended, the second press does not turn master off, and no line tells the owner that. 3. The unattended device can reconnect at once, apart from the block window. The same lack of a trace hides a remote viewer that ends other viewers' sessions by injecting the chord.

**Where.** apps/tornect/src/panic_hot_key.rs:19-21 (end_only is kill(USER) and nothing else), apps/tornect/src/host.rs:1807 (the end's words), crates/tornect-signal/src/fsm/host.rs:1871-1882 (SessionEnded detail is the debug form of SessionEnd)

**Groups.** r2-windows (end-only hot key, M1-119) with the panic presses and the session-end logging of the earlier slices

**Evidence.** Read: the only effects of a hot-key report are kill.kill(bye::USER) and nothing on the daily log. PanicPresses::press writes a note only on the second press, and the end-only path never reaches it.

**Fix.** In end_only (or Act::EndOnly), write one tracing::warn line, 'the panic key's system hot key ended every session (as Stop; no grant suspended)', and send a note to the window's recent activity and the terminal. The note should say that unattended access was not paused and point to `tornect panic` or a press with no administrator window in front.

## LOW: Two hosts on one desktop: the second never gets the hot key, its row calls the first 'another program', and it never retries (`two-hosts-one-desktop-hot-key`)

**Scenario.** 1. A window host (home A) and `tornect host --home B` run on one desktop. 2. A registered Ctrl+Alt+End first, so B's registration fails with 1409 (Taken). B's row says 'another program holds its keys as a shortcut', though that program is Tornect itself. 3. Behind an elevated window, the owner's press ends only A's sessions. B's go on. 4. When A exits, the chord is free, but B never tries again and stays hook-only until it restarts. 5. A Control viewer of B who injects the chord ends A's sessions. This is end-only, as M1-119 accepts, but it crosses identities.

**Where.** crates/tornect-platform/src/hotkey.rs:574-597, :630-635 (one registration attempt at bind), :897-900 (the Taken wording)

**Groups.** r2-windows (hot key) with the HostLock rule that only prevents two hosts on one home

**Evidence.** Read: register_hot_key runs once on the hook thread, before its loop. No later retry exists.

**Fix.** Retry RegisterHotKey on the hook thread every minute while the hot key is Taken. Word the Taken row as 'another program (possibly another Tornect host) holds its keys'. Name this case in the premortem-windows-4 recipe.

## The second reader on the medium finding

Holds: True; severity: medium.

**Reasoning.** I could not refute it. The code path is there, and no guard further up the path stops it. The only open questions are about Windows behaviour, which the tree already marks NEEDS-DEVICE(windows).

The path, step by step (snapshot at 9a2aa8cb, confirmed with rev-parse):
1. Nothing filters Shift, Win or End on the way in. `Tracked::inject` (crates/tornect-input/src/lib.rs:375-422) refuses only `SYSTEM_KEYS` (Sleep, WakeUp, Power, Eject; :55-60). It inserts every other key-down into `keys` (:386-389) and lets it go only on its key-up, on `ReleaseAll`, on `release_all` or on drop (:326-334, :437-441). Neither tornect-session nor tornect-input knows the panic chord: a grep for `Chord`/`panic_key` in their src finds only tests and the admin helper's own `PanicChord`.
2. The one automatic release does not apply to a hostile viewer. The quiet release (crates/tornect-session/src/host.rs:2129-2198, `lapse` :2648-2657, `viewer_quiet` 3 s at :228) fires only after 3 s in which the reader read no frame at all from the viewer. A viewer that sends any frame (a ping, a pointer move) every 3 s keeps the key held for the whole session.
3. The Windows sink sends one `SendInput` scancode key-down and no key-up (crates/tornect-input/src/windows.rs:208-225). That puts Shift or End down in the system's async key state. The viewer's Ctrl+Shift+Esc fits this naturally, because the viewer simply never releases the Shift.
4. The hot key is registered once with the exact modifier set (crates/tornect-platform/src/hotkey.rs:574-597): `MOD_NOREPEAT|MOD_CONTROL|MOD_ALT[|MOD_SHIFT]`, `HOT_KEY_ID` 1. No superset is registered. The loop at :643-646 reports only that id.
5. Only the hook is protected. Injected modifiers cannot block it, because `Modifiers::held` (:246-248) counts only physically pressed modifiers, so `down & (system|injected)` still equals WANT when an injected Shift is held. An injected End is skipped too, because only a non-injected End can trigger (:499). The hot key has no equivalent protection.
6. Windows hot keys match the exact modifier set: Ctrl+Alt+End does not fire for Ctrl+Alt+Shift+End or Win+Ctrl+Alt+End. This is long-standing Win32 behaviour (ReactOS's `IsHotKey` compares the modifiers for equality against the async key state), but no research note in the repo confirms it, and neither does the claim that SendInput moves that state. The End variant relies on `MOD_NOREPEAT` treating a physical End-down over an injected held End as a repeat. That is plausible but less certain than the Shift or Win variant. An injected Win held down jams the hot key the same way.
7. The hot key matters only in the case M1-119 built it for: an elevated window in front, where the hook is presumed blind. The attacker in premortem-windows-4 is the same Control viewer who opens Task Manager by injection, so the viewer that sets the scenario up can also hold Shift and remove the second path. That puts the deliberate-attacker case back where it was before M1-119.

Meanwhile the readiness row shows green (`probe` :888-893: Bound+Registered gives `Probe::Ok`). VERIFICATION.md (the §B.8.7.4 row's TM-61, and recipe step (3) of the premortem-windows-4 row) says the chord is expected to end the session behind Task Manager. No recipe step holds an injected key first.

Which groups meet here: r2-windows (ebeb0f15, 03b5efee: the end-only `RegisterHotKey`), the hook's injected-modifier rules (audit B08), and tornect-input's `Tracked` together with the quiet release (SLICE-C1 C1-3), which leave an injected key held for as long as the viewer keeps talking. Each group's tests look only at their own part. `hot_key_tests::*` and `panic_hot_key::tests::*` start from WM_HOTKEY reports Windows has already made. `hotkey::tests::injected_modifiers_neither_press_nor_hold_off_the_panic_key` covers only the hook.

What limits the severity, and why I give medium, not high:
- (a) Whether WM_HOTKEY arrives behind an elevated window at all is unconfirmed (M1-119 (2)). If it does not, the hot key never helped there, and this finding only shows that the green row overstates things.
- (b) The owner can still end the session with a physical mouse click on the indicator's Stop button or the tray: UIPI does not block physical input to a medium-integrity window. Clicking any non-elevated window also gives the hook back.
- (c) It depends on Windows behaviour that needs a Windows machine.

It is a panic path defeated by a paired device, but only in a corner case, with other kill paths left, and it rests on unverified OS behaviour. So medium, as reported.

**Evidence.** What I read, all under /home/mx/Tornect/target/wt/review-int2:
- crates/tornect-platform/src/hotkey.rs, lines 180-262 (`Modifiers`), 389-675 (`win`: `chord_event`, `register_hot_key`, `watch`, `hook`), 677-740 (`Source`, `Pairing`) and 888-893 (`probe`).
- crates/tornect-input/src/lib.rs, lines 40-60 (`SYSTEM_KEYS`) and 285-441 (`Tracked`).
- crates/tornect-input/src/windows.rs, lines 150-259 (`inject_with`: a key goes out as a single scancode `SendInput`, nothing is filtered).
- crates/tornect-session/src/host.rs, lines 2110-2210 (`Quiet`: any frame read resets the deadline) and 2646-2657 (`lapse`).
- docs/notes/decisions.md line 137 (M1-119).
- docs/VERIFICATION.md lines 898 and 2557 (TM-61 and the premortem-windows-4 recipe: neither has an injected-key-held step; step (3) expects the chord to end the session behind Task Manager).
- A grep of docs/research/windows-beta-fixes.md: B1 confirms only MOD_NOREPEAT's auto-repeat wording and error 1409, not exact modifier matching.

I ran no tests. Reading settles the code path. Whether the hot key matches the exact modifier set, whether SendInput moves the async key state it reads, and whether WM_HOTKEY arrives behind an elevated window are all Windows runtime behaviour, which no test on this Linux VM can show: NEEDS-DEVICE(windows). I did not read the groups' results JSON or their briefs.

**On the proposed fix.** Part (a) of the proposed fix closes the modifier variants (an injected Shift or Win held down). It means registering the chord again with each modifier superset it lacks (+Shift, +Win, +Shift+Win; ids 2..=4), each reported as `Source::HotKey` so they stay end-only. Two costs: Tornect would then hold up to four chords against other programs (a cost M1-119 already accepts for one), and the WM_HOTKEY loop (:644) and `Pairing` must accept the new ids. It does nothing about a held End.

For the End variant, part (b) works: on the host, send the configured chord key's down and up together. The cost is that a viewer can no longer hold End down to get auto-repeat. A simpler alternative is to drop `MOD_NOREPEAT`: a repeat would then only produce extra end-only reports, and `Pairing` already keeps those end-only. But that changes M1-119 (1), so it needs a decision.

The other alternative in (b), releasing any key held for a few seconds, would break legitimate long holds (Shift-select, games). I advise against it.

Part (c), adding a recipe step to the premortem-windows-4 / TM-61 recipe (the viewer holds Shift, then End, then Win, opens Task Manager, and the owner presses the chord), is needed whatever is done in code. Until (a) and (b) are in and that step has been run, M1-119 and the release notes should say that a Control viewer can defeat the hot key. The 'Panic key' row should not claim both paths without that caveat.

## What the reviewer found sound (do not break it)

- Pairing and deliver (hotkey.rs:715-807): a hook report always gives Act::Press. A hot-key report is never a press and is dropped within 100 ms of a hook report in either order, stamped where it was made. A flood of injected hot-key reports cannot suppress or replace a physical press, and the second-press master-off counts hook presses only (host.rs PanicPresses::press). kill(bye::USER) does not latch (fsm/host.rs KillSwitch::kill ends only armed sessions).
- End-only wiring: start_control_channel (host.rs:191) calls set_end_only before start_panic_key, for both hosts (tor_cmd.rs:425, backend.rs:2348). PANIC_KEY is a OnceLock and host_role runs once per process (backend.rs:2970-2986). HostLock stops two hosts on one home, so the window and `tornect host` never both bind for the same identity.
- The hook's thread ownership: RegisterHotKey(NULL), the LL hook and the out-of-context WinEvent hook all live on the 'panic-key-hook' thread, which runs the GetMessageW loop that receives WM_HOTKEY. THREAD_PRIORITY_HIGHEST, not TIME_CRITICAL. The hook passes every event on with CallNextHookEx.
- The session-kind probe (session.rs classify, win.rs session_facts): only CONFIRMED facts are used. A disconnected session is called Remote Desktop only with protocol 2 or SM_REMOTESESSION. The Wts buffer is read for at most min(bytes, 8) bytes and freed once while the module is still loaded (struct field order). If wtsapi32 or the call is missing, the result is Unknown and nothing stops.
- DLL loading: wtsapi32 goes through SystemModule::load with LOAD_LIBRARY_SEARCH_SYSTEM32 (win.rs:321-331). restrict_dll_search runs first in run() (main.rs:713). .cargo/config.toml links with --dependent-load-flag=0x800. The new calls are kernel32, user32 and advapi32, so reading the code shows no new load-time import.
- Notice bit 0x20 against the real state: Away overrides Secure (secure_screen.rs:117-133), on_change never sets 0x04 and 0x20 together, and nothing is said at a session's end (2a6e6a76). The viewer's toast is skipped when DISCONNECTED is set (viewer.rs:717-724). All notice texts are fixed strings, with no peer data. View-only sessions get no code (documented).
- The start-up box (start_error.rs, win.rs show_error_box): a full error only for the window's own start (main.rs:1327). open-link, host and connect get the fixed sentence. The window's run errors come only from local start-up (paths, keystore, identity, config, event loop, graphics). Config errors quote no bridge line (TomlError elides values, and validate() names only numeric fields and STUN entries). clean() removes control characters before the NUL-terminated wide strings. It appears once per run, after run() returns and the runtime has shut down. The WSF_VISIBLE guard is there and MB_SERVICE_NOTIFICATION is never used. log_line drops the log-folder paragraph.
- The panic log lines: at most 3 per run, each cleaned and cut to 300 characters. They take the tornect target, so the followups-b2 ERROR reserve applies. followups-b3's 100 ms lock wait bounds how long the start-up ERROR line can hold up exit on Windows.
- Peer texts on these surfaces: requester labels and host-declared names go through sanitize_label (control, format and bidi characters dropped, 64-character cap), host_label is applied in the client FSM (client.rs:1018-1022, 1164) for both the CLI and the window, window titles are fixed (app.rs:1099/2024, indicator.rs:283), and Windows balloon notifications carry no names (notice.rs test the_notification_carries_no_words_or_name).
- Indicator corners (indicator.rs rounded_on): only the shape changes. With_transparent follows rounded, and the text, place, always-on-top and lifetime code paths are unchanged.
- Banner 'as administrator' (view.rs:1600-1616): drawn uncut on its own label at the start of the second line. Stop and the clock are untouched. It is shown only for a Control session the host signed at the administrator level.
- Documentation that r2-windows' recheck blocked on: M1-119 and M1-120 are in docs/notes/decisions.md:137-138, and PLAN §B.8.7.4 (~1828-1835), A9 (2465) and §B.8.16 (2492) now describe the end-only hot key.
- §B.8.16 items touched by this theme: indicator and panic key with physical-input-only presses: PASS for the hook (the injected-key jam of the hot key is the medium finding above). The grant is not suspended by the hot key: matches M1-119. Readiness 'Console owner' never gates HOST_NOT_READY: matches M1-120. Every session start and end reaches sessions.log: PASS (the hot-key end is logged as Killed(1)). Its attribution is the low finding above.
