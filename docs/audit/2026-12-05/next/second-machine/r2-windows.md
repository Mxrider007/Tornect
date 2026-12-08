# Group r2-windows (lane D): the Windows host in the first real two-machine test

Your brief has two parts. The first is the one written on the first build machine,
`docs/audit/2026-12-05/next/round2-r2-windows.md` in your tree: read it first, all of it. The
second is this file: what has changed since it was written. Where the two differ, this file
wins.

Findings, in this order: premortem-windows-1, premortem-windows-2 (with
platform-windows-elevation-3), premortem-windows-4 (with platform-windows-elevation-2),
premortem-windows-7. All are in `docs/audit/2026-12-05/audit2.json`. One commit per item, each
with a test that fails before the fix (the logic as plain functions tested on Linux, the FFI
shell thin and linted for Windows with `winlint`).

## The research that was done for you, and what it corrects

Every Windows fact the old brief asks you to "check against Microsoft's documentation" was
checked on 2026-12-06 against Microsoft Learn and against the source of windows-sys 0.61.2 (the
version this workspace pins). The note is
`/home/mx/Tornect/target/tmp/research/windows-beta-fixes.md` (outside your tree; reading this one
file is allowed, and it will be committed as `docs/research/windows-beta-fixes.md`). Read it
before you write any Windows code: its section "What the code may rely on" gives the exact
windows-sys paths, signatures and DLLs, and its section D lists where Microsoft's documentation
contradicts the old brief. No cargo feature has to be added for any API it names. What it
corrects:

1. **`OpenInputDesktop` does not fail in a disconnected session.** Microsoft: "If the calling
   process is running in a disconnected session, the function returns a handle to the desktop
   that becomes active when the user restores the connection." So item 2 of the old brief cannot
   be built on a failed `OpenInputDesktop`, and `secure_desktop_shown()`
   (`crates/tornect-platform/src/win_helper.rs`) can say "no secure screen" while nobody is
   connected. The session's kind and connect state come from the session itself:
   `ProcessIdToSessionId` and `WTSGetActiveConsoleSessionId` (kernel32), `GetSystemMetrics
   (SM_REMOTESESSION)` with Microsoft's `GlassSessionId` registry check, and
   `WTSQuerySessionInformationW` with `WTSConnectState` and `WTSClientProtocolType` (wtsapi32).
2. **wtsapi32.dll is not imported today.** Load it at run time with the existing
   `SystemModule::load` / `export` pattern (`crates/tornect-platform/src/win.rs`, as done for
   `credui.dll`), which is also what Microsoft documents ("Run-time linking to Wtsapi32.dll"), so
   that `tornect.exe`'s load-time imports do not change; when the DLL or the call is not there,
   the reading is "unknown", never an error that stops anything. (`cargo xtask dist` has no
   allow-list of DLL names: it refuses `lib*`, `vcruntime*` and `msvcp*` only. Say in your result
   which DLLs your change adds to the load-time imports: the answer should be none.)
3. **"Disconnected" is not the same as "Remote Desktop".** `WTSDisconnected` also describes a
   console session that was switched away from. Words such as "the Remote Desktop window was
   closed" may only be shown when the session is a Remote Desktop one (`WTSClientProtocolType` 2,
   or `SM_REMOTESESSION`); for a disconnected session that is not one, say what is true ("nobody
   is signed in at this computer's screen"), or nothing new.
4. **What capture and input do in a disconnected session is not documented** for the capture path
   this slice uses (GDI) nor for `SendInput`: only DXGI Desktop Duplication is documented to
   fail. So the host must not conclude "capture works" or "capture cannot work" from the session
   state alone: the session state decides which *words* an outage gets (and the readiness row and
   `doctor`), and the existing outage detection decides whether there is an outage. If today
   nothing detects an outage in a disconnected session (read how the secure-screen outage is
   detected and what the GDI backend returns), say so in `open_items` and add the
   NEEDS-DEVICE(windows) step that will show it.
5. **`tscon <id> /dest:console` is not confirmed by Microsoft's page** (which says "You can't
   connect to the console session"), and that a minimised Remote Desktop window stops the session
   from being drawn is confirmed by third parties only. Tornect's own texts (`doctor`, the
   window, a notice to the viewer) therefore say only what is confirmed or harmless as advice:
   in a Remote Desktop session, sharing needs the Remote Desktop window to stay connected, and it
   is safest to keep it open and not minimised; Ctrl+Alt+End belongs to the Remote Desktop client
   there (confirmed), so use the Stop button or another `security.panic_key`. Leave `tscon` out of
   the program's texts; put it into `doc_changes_needed` as a sentence for the release notes that
   says it is a commonly described way that this project has not tested.
6. **The panic key.** `RegisterHotKey(NULL, id, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, VK_END)` on
   the hook thread, `WM_HOTKEY` in its `GetMessageW` loop, `UnregisterHotKey` from the same
   thread; error 1409 means another program holds the chord. Not confirmed by any document, so
   the design must be right either way: whether a hot key fires for keys injected with
   `SendInput` (assume it does: a `WM_HOTKEY` ends sessions and nothing more, exactly as the old
   brief says); in which order the hook and the hot key see one physical press, and whether a
   hook that eats the key suppresses `WM_HOTKEY` (assume either: one physical press must count
   once whichever arrives first, or alone). Use `THREAD_PRIORITY_HIGHEST` for the hook thread, not
   `TIME_CRITICAL` (Microsoft warns about base priorities above 11).
7. **The message box.** `MessageBoxW(NULL, text, caption, MB_OK | MB_ICONERROR | MB_TASKMODAL |
   MB_SETFOREGROUND)`; never `MB_SERVICE_NOTIFICATION`. Before it, check that the process's window
   station is visible (`GetProcessWindowStation` + `GetUserObjectInformationW(UOI_FLAGS)`,
   `WSF_VISIBLE`): in a session without one (a task that runs "whether the user is logged on or
   not") a box would freeze the process for ever, so there the error goes to the log file only.
   Console detection: the note's rule 13, and how `apps/tornect/src/main.rs` and
   `crates/tornect-platform/src/win.rs` (`attach_parent_console`) decide today (the note says
   where: it checks stdout only and ignores `AttachConsole`'s result; correct that if your box
   depends on it).

For each item give, in `doc_changes_needed`, a `docs/VERIFICATION.md` row marked
`NEEDS-DEVICE(windows)` with an exact recipe the owner can follow during the test; the note's
last section lists 13 open questions for that test: turn the ones that matter to your code into
steps of those recipes.

## What else has changed since the old brief was written

- There is one branch now, and your tree starts from the published main (`a7230105`), which
  holds the first round of fixes. Read `git log --oneline a141b29d..HEAD -- <file>` before you
  change a file. Four lanes work at the same time; what the others change is not in your tree.
- Commit `b403efa4` (the daily log file) is in your tree. Its follow-ups (a byte cap per day,
  files created owner-only) are being made in lane B right now, in
  `crates/tornect-core/src/telemetry.rs`: stay out of that file. The message box names the log
  folder as `doctor` prints it.
- The window's code (`apps/tornect/src/ui`) is no longer being ported anywhere: it is yours for
  the readiness row and the indicator, small and local.

## Files the other lanes are changing right now

Stay out of them unless the brief names the file, and then change the fewest lines that do the
job:

- lane A (the terminal host and the command line): `apps/tornect/src/host.rs`,
  `apps/tornect/src/tor_cmd.rs`, `apps/tornect/src/direct.rs`, `apps/tornect/src/prompt.rs`,
  `crates/tornect-net/`, `crates/tornect-session/`, `crates/tornect-signal/src/fsm/`,
  `crates/tornect-signal/src/pairing.rs`, `crates/tornect-core/src/session_log.rs`,
  `crates/tornect-core/src/config.rs`, and in the window only `apps/tornect/src/ui/consent.rs` and
  the accept loop of `apps/tornect/src/ui/backend.rs`;
- lane B (the log file's follow-ups, then the Tor embedding):
  `crates/tornect-core/src/telemetry.rs`, `crates/tornect-core/src/keystore.rs`,
  `crates/tornect-core/src/unattended/`, `crates/tornect-signal/src/tor/`, and the lines of
  `doctor` about the log folder and about bridges;
- lane C (the Wayland desktop grant, then the Linux host): `crates/tornect-capture/src/wayland/`,
  `crates/tornect-platform/src/logind.rs`, `polkit.rs` and `reauth.rs`, and the Linux half of the
  panic-key binding in `crates/tornect-platform/src/hotkey.rs`. That file holds both halves:
  change only the Windows half there (and what both halves share, if you must), and do not
  append your tests to the end of its shared `tests` module: put them in a new module of your
  own (`mod hot_key_tests`) directly after the Windows code, so that the two lanes' changes
  merge without a conflict.

`apps/tornect/src/main.rs` is touched by every lane (`doctor`, new commands, the start-up
path): keep your change there to the start-up error path and the `doctor` lines about the
Windows session.

Your own files, which the other lanes leave alone: the Windows modules of
`crates/tornect-platform/src/` (`win*.rs`, `hotkey.rs` and their neighbours), and in the window
the indicator and the readiness rows.

## What the reviewers will weigh

Anything that changes when or how a consent, pairing or session request is answered without a
person (a locked screen, a Remote Desktop session); anything that changes the panic key or the
sharing indicator (a `WM_HOTKEY` must never do more than end sessions; one press must never
count as two; the indicator's text, position, always-on-top behaviour and lifetime must not
change); the message box (can a remote peer make it appear, fill it with its own text, or stack
many of them; can it show a secret such as a bridge line; can it freeze a host that nobody sits
at); every new text that shows a peer-chosen string; whether an older viewer (the published
slice.2, commit `a141b29d`) handles any new notice value gracefully; whether the Windows code
follows the research note's confirmed rules and assumes nothing the note marks NOT CONFIRMED;
whether `unsafe` blocks carry their `// SAFETY:` comments and are right (buffer ownership of
`WTSQuerySessionInformationW`, handle lifetimes, the thread a hot key belongs to); and whether
every new test fails without its fix.
