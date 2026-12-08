# Group integration-2 (lane D): a Control viewer can switch the Windows panic key's hot key off by holding one injected key

On 2026-12-08 an integration security review read main with every fix group merged, theme by
theme, for defects that exist only where separately reviewed groups meet. Its theme "the Windows
host" found one problem of medium severity, and a second reader who tried to refute it could not.
The file `/home/mx/Tornect/target/tmp/briefs/integration-2-review-notes.md` (outside your tree;
reading that one file is allowed) holds the finding, the second reader's reasoning and comment on
the fix, the three low findings of the same theme and the list of what the reviewer found sound,
all word for word: read it first, all of it. Then read decision M1-119 in
`docs/notes/decisions.md`, `docs/research/windows-beta-fixes.md` part B, and the group
r2-windows's own result for the hot key (`docs/audit/2026-12-05/results/second-round.json`,
entries `fix:r2-windows`, `review:r2-windows`, `fixup:r2-windows`, `recheck:r2-windows`).

## The finding

The group r2-windows gave the Windows panic key (default Ctrl+Alt+End) a second path beside the
low-level keyboard hook: the same chord registered as a system hot key (`RegisterHotKey`), which
only ends sessions. It exists for one situation: a window that runs as administrator is in front
(a viewer with control can bring Task Manager up by injection), where the hook of a program that
does not run as administrator is presumed not to see the keys. The hook counts only physically
pressed modifiers, so injected keys cannot hold it off. The hot key has no such defence:
`RegisterHotKey` matches the modifier set exactly, so while an injected Shift or Win is held
down, the owner's physical Ctrl+Alt+End is Ctrl+Alt+Shift+End to Windows and no `WM_HOTKEY`
arrives; and with an injected End held down, the owner's End is an auto-repeat, which
`MOD_NOREPEAT` drops. `tornect-input`'s `Tracked` keeps an injected key held for as long as the
viewer sends no key-up, and nothing knows the panic chord there. So the viewer that sets the
scene up can also take the second path away, and the readiness row still says the key is bound.
Nothing of this has ever run on Windows: the hot key itself is NEEDS-DEVICE(windows), and so are
the two Windows behaviours the finding rests on (exact modifier matching against a state that
injected keys change; a physical key-down over an injected held key counting as a repeat). Build
as if both are true.

## Yours, in this order

1. **The chord also fires with extra modifiers held** (part (a) of the fix): on the hook thread,
   register the chord once more for each superset of modifiers it lacks (Shift, Win, Shift+Win;
   only those the configured chord does not already hold), each under its own id, each reported
   as the hot key's source so that it stays end-only, each unregistered where the first one is.
   A registration that Windows refuses (another program holds that combination) must not take the
   plain one away: say in the readiness row what is bound and what is not, in a few words. The
   `WM_HOTKEY` loop and the pairing of hook and hot-key reports must accept the new ids. The
   second reader notes the cost (Tornect then holds up to four chords against other programs
   while it hosts): say it in the comment and in your result.
2. **A held End must not swallow the owner's End** (part (b)). Choose one of the two the second
   reader names and say why: drop `MOD_NOREPEAT`, so that a repeat produces more end-only reports
   (they must stay harmless: ending sessions twice is ending them once; check the pairing and the
   100 ms rule with a flood of reports, and that a held chord cannot starve the hook's own press
   or busy-loop the thread); or have the Windows injection path never keep the configured panic
   chord's key held (its key-down and key-up go out together), which changes what a viewer's held
   End does in an ordinary session. The orchestrator's preference is the first, because it changes
   nothing for ordinary input; it amends point (1) of decision M1-119, which a later
   documentation pass records. Do not release held keys on a timer: it breaks long holds.
3. **The readiness row says what is true** (the low finding `dead-hook-thread-keeps-row-green`,
   and the finding's last sentence): when the panic-key thread has ended, the Windows row must
   not stay green (the Linux half already reports that state); and the row must not present the
   hot key as a full second path: say in its words that the hot key only ends sessions and that
   it has not yet been tried on Windows, without making the row fail.
4. Only if it is small: **a session ended by the hot key is told apart from a Stop click** (the
   low finding `hot-key-end-leaves-no-trace`): one line for the owner (the terminal or Recent
   activity, and the log file) that the panic key's system shortcut ended the sessions and that
   it does not suspend unattended access, which a press seen by the hook or `tornect panic` does.
   No new kind of line in `sessions.log` and nothing new on the wire. If it is not small, leave
   it and say so.

## Not yours

- The low finding `two-hosts-one-desktop-hot-key`, and every low finding of the review's other
  themes: recorded and disclosed.
- The rule of M1-119 that only the hook makes a press of the panic key (a full panic with the
  suspension of unattended access): the hot key stays end-only in every variant.
- Files of other lanes in work right now: lane C changes `crates/tornect-platform/src/logind.rs`,
  `polkit.rs`, `reauth.rs` and the LINUX half of the panic key's bind (the global-shortcuts
  portal); lane A changes `apps/tornect/src/host.rs`, `ua_client.rs`, `refusals.rs` and
  `crates/tornect-core/src/session_log.rs`; lane F changes `crates/tornect-core/src/keystore.rs`
  and `telemetry*`. If your work needs a line in `apps/tornect/src/host.rs`, change the fewest
  lines that do the job and say which. In `crates/tornect-platform/src/hotkey.rs` stay in the
  Windows module and the code both halves share.

## What your result must say

For each item: fixed, partly or not, the commit, the test and how it failed without the fix.
The tests can only model what Windows reports (as the existing `hot_key_tests` do): say exactly
which Windows behaviours your fix assumes, and give the NEEDS-DEVICE(windows) recipe steps that
would show it on a real desktop (the viewer holds an injected Shift, then Win, then End, opens
Task Manager with Ctrl+Shift+Esc, and the owner presses Ctrl+Alt+End at the keyboard: the
sessions must end each time; the same with nothing held). Then the whole suite, the Windows
cross-lint (`winlint`, which is the only compiler that sees your Windows code here) and the
documentation step on your last commit, each with its real last lines, and the names of the
tests the hosted Windows runner must show green.

## What the reviewers will weigh

Can a viewer with control still keep the hot key from firing by any key it can hold or send
(other modifiers Windows knows: the right-hand keys, AltGr, the Win key, a second End)? Can the
new registrations or the repeats make the hot key do more than end sessions, or make a viewer's
injected keys end sessions in a way they could not before (they already can with the plain
chord, by design: never more)? Does a refused registration leave the others, and is every
registration undone at exit? Does the hook's press still win over a hot-key report in both
orders? Is every unsafe block's SAFETY comment true? Does each new test fail without its fix?
