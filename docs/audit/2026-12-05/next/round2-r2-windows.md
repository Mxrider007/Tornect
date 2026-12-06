# Round 2, group r2-windows: the Windows host in the first real two-machine test

The owner will run Tornect on a remote Windows machine at another location and on a Linux VM, and
will most likely reach that Windows machine over Remote Desktop to start things. Nobody can run
Windows code on the build machine (Wine only), so every fix here has two halves: logic that is
pulled out into plain functions and unit-tested on Linux, and a thin FFI shell that is linted for
Windows (`cargo clippy --target x86_64-pc-windows-gnullvm`, see the rules in your prompt) and
written so carefully that it is right the first time it runs. For each item give, in
`doc_changes_needed`, a `docs/VERIFICATION.md` row marked `NEEDS-DEVICE(windows)` with an exact
recipe the owner can follow during the test (what to click or press, what must appear).

Findings, in this order: premortem-windows-1, premortem-windows-2 (with
platform-windows-elevation-3), premortem-windows-4 (with platform-windows-elevation-2),
premortem-windows-7. All are in `docs/audit/2026-12-05/audit2.json`.

Manifests: you may add features to the existing `windows-sys` dependency lines (workspace
`Cargo.toml` and the crates' own `Cargo.toml`) when an API needs one. Change nothing else in any
manifest, and do not touch `Cargo.lock` (a feature needs no lock change; if cargo wants to rewrite
the lock, stop and say so). If a fix makes `tornect.exe` import from a DLL it does not import
today (for example `wtsapi32.dll`), find the import allow-list that `cargo xtask dist` checks
(search `xtask/src/` for the list of `.dll` names) and add the DLL there with a comment, and say so
in your result; prefer an API from a DLL that is already imported when it gives the same answer.

## 1. premortem-windows-1: a failure before the window opens is silent

Already done in this branch (commit b403efa4, read it): the paths are resolved before logging
starts and the window, `host`, `connect` and `open-link` keep a daily log file. What is still
missing is the part a person sees.

- When the window program fails on Windows and no console is attached (a double-click, the Start
  menu, the start at sign-in), show one message box: title "Tornect could not start", a fixed
  first sentence, then the error chain, then where the log file is (the folder, as `doctor`
  prints it). Reuse the existing `MessageBoxW` wrapper in tornect-platform (the installer has
  one) through a small public function; no new dependency.
- The text is this computer's own error (configuration, paths, the graphics device). Read what
  can reach that `Err` and make sure no string chosen by a remote peer can; if one can, the box
  shows only the fixed sentence and the log folder for that case. Cap the text (about 1,000
  characters), drop control characters, and never show a secret (keys, passwords, bridge lines:
  check what a `ConfigParse` error quotes from the file, since a config line can hold a bridge
  line).
- A box appears at most once per run, only for an error that ends the program, never for a
  normal end (for example `--background` finding Tornect already running), and never while a
  console is attached (then the error goes to the console as today).
- Whatever the box shows is also written to the log file as one ERROR line before the box opens,
  so that an unattended machine keeps the reason.
- Panics: find out what a panic leaves behind in the window build today. If nothing reaches the
  log file, install a panic hook that writes one ERROR line (the panic's message and location,
  nothing else) and then calls the previous hook. No dialog for a panic.
- Test on Linux through a seam: the decision "box or console, and with which text" is a plain
  function of (has console, the error); assert the text for a config error with a bad
  `direct_port`, the cap, the stripping, and that a normal end gives no box.

## 2. premortem-windows-2 and platform-windows-elevation-3: Remote Desktop

Facts to build on (check each against Microsoft's documentation before relying on it): a Windows
session that was opened over Remote Desktop and then disconnected has no input desktop, so
`OpenInputDesktop` fails and screen capture and `SendInput` cannot work until someone reconnects
or the session is moved to the console (`tscon <session> /dest:console`, as administrator); a
remote session whose client window is minimised stops being drawn; and inside an RDP client the
chord Ctrl+Alt+End is taken by the client (it sends Ctrl+Alt+Del to the remote computer), so
Tornect's default panic chord pressed on the RDP client's keyboard never reaches Tornect.

- Add a reading of the session's kind to tornect-platform: console, remote and connected, remote
  and disconnected, unknown. The classification is a pure function of what the FFI calls return
  (unit-tested); the FFI shell is thin.
- When `OpenInputDesktop` fails, tell a disconnected session from a secure screen (UAC, lock
  screen, Ctrl+Alt+Del). Keep the lock semantics exactly as they are: a disconnected session
  still counts as locked for everything that refuses while locked (the second reviewer of
  elevation-3 explains why that is the correct state).
- The host's own messages (its log line and its window) say which of the two it is. For the
  viewer: check what the published release's viewer (commit a141b29d is that code) does with a
  notice value it does not know. If it ignores it gracefully, add a distinct notice for "the
  other computer's Remote Desktop session is disconnected or hidden; someone must reconnect to
  it or move it to the console", and make the capture-outage warning stop blaming a secure
  screen in that case. If an unknown value would break an older viewer, keep the existing notice
  on the wire and only correct the texts so that they name both causes.
- `tornect doctor` on Windows prints the session's kind. In a remote session it adds: sharing
  works only while the Remote Desktop window stays connected and visible; how to hand the
  session to the console instead (`tscon`), and that Ctrl+Alt+End belongs to the Remote Desktop
  client there, so use the Stop button or another `security.panic_key`. The window shows the
  same warning once where its other readiness rows are (find how readiness rows are built and
  add one; do not invent a new surface).
- Give the exact README sentences in `doc_changes_needed`.

## 3. premortem-windows-4 and platform-windows-elevation-2: the panic key

The rule (CLAUDE.md, security invariants): the panic key always works host-side.

- Beside the low-level keyboard hook, register the same chord with `RegisterHotKey` on the hook
  thread and handle `WM_HOTKEY` in its message loop, as the second reviewer describes. A
  `WM_HOTKEY` ends sessions and nothing more: `RegisterHotKey` cannot tell an injected key from
  a physical one, so it must never count toward the second press that turns unattended access
  off, and a remote peer in a Control session must not be able to do anything with it beyond
  ending sessions. Carry the source (hook or hotkey) through to the press handling and test the
  state machine on Linux: hotkey twice within 2 s ends sessions twice and leaves unattended
  access on; hook twice still turns it off; a hook press and a hotkey press for the same
  physical key press count once (both paths will usually fire together: make sure the pair is
  not read as a double press, and say how).
- If `RegisterHotKey` fails (another program owns the chord), keep the hook, log once, and let
  the readiness row say which paths are live, in words a user understands.
- Raise the hook thread's priority (it only blocks in `GetMessageW`), so that the hook is less
  likely to miss the low-level hook timeout, after which Windows removes a hook silently.
- The periodic re-arm of the hook that elevation-2's reviewer proposes: do it only if you can
  make it without a gap and without double delivery (install the new hook before removing the
  old one, and de-duplicate); otherwise leave it out and say so in `open_items`. With the
  system hotkey as a second path the remaining risk is smaller.
- platform-windows-elevation-5 (the elevated helper ignores a configured chord) is latent while
  `ADMIN_HELPER` is false: leave it, and list it in `open_items`.

## 4. premortem-windows-7: the sharing indicator shows black corners

Take the simple fix: on Windows the indicator is the square one, like on X11
(`indicator::rounded_here`), with its test. The "sharing" indicator is a security control: its
text, position, always-on-top behaviour and lifetime must not change.

## Not in this group

premortem-windows-3 (a console window appears for lyrebird.exe when bridges are used) is not
fixed before the beta: the release notes will say so. premortem-windows-5 and -6 are README
texts the orchestrator writes. Do not start the administrator helper work
(platform-windows-elevation-1, -4, -6, -7).
