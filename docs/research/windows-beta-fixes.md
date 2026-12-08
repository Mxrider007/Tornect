# Windows facts for the beta fixes: session kind, panic key, start-up message box

Research note, read 2026-12-06. Every Microsoft Learn page below was fetched on 2026-12-06.
`WS` = `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/windows-sys-0.61.2/`
(paths below are relative to `WS/src/Windows/Win32/` unless they start with `WS/`).

## 0. What the workspace locks and links

- `Cargo.lock` lines 8790-8811: three `windows-sys` versions are locked: 0.52.0, 0.59.0 (both
  through `windows-targets`, pulled in by third-party crates) and **0.61.2** (through `windows-link`).
- `Cargo.toml` line 218: the workspace pins `windows-sys = { version = "=0.61.2", features = [...] }`
  with: `Win32_Foundation`, `Win32_Graphics_Gdi`, `Win32_UI_WindowsAndMessaging`,
  `Win32_UI_Input_KeyboardAndMouse`, `Win32_UI_HiDpi`, `Win32_Security`, `Win32_Security_Authorization`,
  `Win32_Security_Credentials`, `Win32_System_Com`, `Win32_System_Console`, `Win32_System_DataExchange`,
  `Win32_System_IO`, `Win32_System_LibraryLoader`, `Win32_System_Memory`, `Win32_System_Pipes`,
  `Win32_System_Registry`, `Win32_System_RemoteDesktop`, `Win32_System_StationsAndDesktops`,
  `Win32_System_SystemInformation`, `Win32_System_Threading`, `Win32_Storage_FileSystem`,
  `Win32_UI_Shell`, `Win32_UI_Accessibility`, `Win32_NetworkManagement_IpHelper`,
  `Win32_NetworkManagement_Ndis`, `Win32_Networking_WinSock`.
- `crates/tornect-platform/Cargo.toml` lines 41-42: `[target.'cfg(windows)'.dependencies] windows-sys.workspace = true`.
- `apps/tornect/Cargo.toml` line 54-55: its `cfg(windows)` section has only `wgpu` (dx12); the app has
  **no direct** `windows-sys` dependency (it is `#![forbid(unsafe_code)]`, `apps/tornect/src/main.rs:10`)
  and reaches Win32 through `tornect-platform`.
- Feature gating in 0.61.2 is **per module only**: `System/mod.rs:15` `#[cfg(feature = "Win32_System_Console")]`,
  `:87` `Win32_System_Registry`, `:89` `Win32_System_RemoteDesktop`, `:109` `Win32_System_StationsAndDesktops`,
  `:117` `Win32_System_Threading`; `UI/mod.rs:9` `Win32_UI_Input`, `:21` `Win32_UI_WindowsAndMessaging`;
  `UI/Input/mod.rs:3` `Win32_UI_Input_KeyboardAndMouse`; `Storage/mod.rs:11` `Win32_Storage_FileSystem`.
  None of the functions listed below carries an item-level `#[cfg(feature)]` (checked with
  `grep -B1` on each declaration). Feature definitions: `WS/Cargo.toml` lines 163, 189, 234, 235, 246,
  250, 266, 277.
- **Consequence: every API in this note is already reachable with the features the workspace enables.
  No feature has to be added.**
- Every function is declared through `windows_link::link!`, which on Windows expands to
  `#[link(name = $library, kind = "raw-dylib", modifiers = "+verbatim")]`
  (`~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/windows-link-0.2.1/src/lib.rs`, the
  `not(target_arch = "x86")` arm). So calling any of them adds a **load-time import** of the named DLL
  to `tornect.exe`; there is no import lib or delay-load involved.

### The "import allow-list" does not exist as a list

`xtask/src/dist.rs` `windows_facts` (lines 1219-1258) reads `objdump -p tornect.exe`, collects
`DLL Name:` lines and **refuses only** names starting with `lib`, `vcruntime` or `msvcp` (a deny-list for
toolchain DLLs), plus a non-zero PE timestamp. Any other Windows DLL passes; the gate prints the list
("imported DLLs N, all Windows' own"). The last recorded lists:
- `docs/VERIFICATION.md:346` (2026-09-23): 33 DLLs, "advapi32, the UCRT's `api-ms-win-crt-*`, bcrypt,
  combase, dwmapi, dxgi, gdi32, imm32, kernel32, ntdll, ole32, oleaut32, pdh, powrprof, psapi, setupapi,
  shell32, user32, uxtheme, ws2_32, …" (the row elides the rest).
- `docs/VERIFICATION.md:2403` (2026-12-01): "imported DLLs 34, all Windows' own" (no names).

What does constrain a new DLL is `.cargo/config.toml` lines 14-22: the exe is linked with
`--dependent-load-flag=0x800` (LOAD_LIBRARY_SEARCH_SYSTEM32) so non-KnownDLL load-time imports
(the comment lists bcrypt, bcryptprimitives, dwmapi, dxgi, pdh, powrprof, uxtheme) load from System32
only, and `crates/tornect-platform/src/win.rs:707-735` shows the precedent for a DLL that should not be
a load-time import: `credui.dll` is loaded at run time with `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)`
(`SystemModule::load`, `win.rs:86-106`) and its exports fetched with `GetProcAddress` (`win.rs:108`).

| API | DLL (windows-sys `link!`) | Already imported by the exe? |
|---|---|---|
| GetSystemMetrics, OpenInputDesktop, OpenDesktopW, GetUserObjectInformationW, CloseDesktop, GetProcessWindowStation, GetThreadDesktop, RegisterHotKey, UnregisterHotKey, SetWindowsHookExW, UnhookWindowsHookEx, CallNextHookEx, GetMessageW, PeekMessageW, PostThreadMessageW, MessageBoxW | user32.dll | yes (user32 listed, VERIFICATION.md:346) |
| ProcessIdToSessionId, WTSGetActiveConsoleSessionId, GetCurrentProcessId, GetCurrentThread, GetCurrentThreadId, SetThreadPriority, AttachConsole, FreeConsole, GetConsoleWindow, GetStdHandle, GetFileType, GetLastError | kernel32.dll | yes |
| RegGetValueW | advapi32.dll | yes |
| WTSQuerySessionInformationW, WTSFreeMemory, WTSRegisterSessionNotification, WTSSendMessageW | **wtsapi32.dll** | **NOT CONFIRMED, probably not**: no workspace crate calls a WTS* function of wtsapi32 (grep of `crates/`, `apps/`), and no crate in the cargo registry other than windows-sys/windows/winapi declares one (grep of `~/.cargo/registry/src/*/`); no built `tornect.exe` exists on this machine to run `objdump -p` on. |
| IDXGIOutput1::DuplicateOutput (only as a disconnect probe, see A.4) | dxgi.dll | yes (dxgi listed) |

## Summary table

| # | Fact | Status | Source |
|---|---|---|---|
| A1 | `GetSystemMetrics(SM_REMOTESESSION)` (0x1000) is nonzero when the calling process is in a "Terminal Services client session", 0 in the console session | CONFIRMED | GetSystemMetrics page |
| A1 | Microsoft warns SM_REMOTESESSION reports a RemoteFX-vGPU remote session as local on Windows 8+/Server 2012+; recommends comparing `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\GlassSessionId` with the current session id | CONFIRMED (quoted) | "Detecting the Remote Desktop Services environment" |
| A1 | What SM_REMOTESESSION returns in a *disconnected* RDP session | NOT CONFIRMED (no Microsoft text) | GetSystemMetrics page, Detecting page |
| A2 | `WTSGetActiveConsoleSessionId` (kernel32) returns 0xFFFFFFFF when no session is attached to the physical console (e.g. while attaching/detaching) | CONFIRMED | WTSGetActiveConsoleSessionId page |
| A2 | Its value while the former console session is connected over RDP | NOT CONFIRMED (docs say only "the session that is attached to the physical console") | same |
| A2 | `ProcessIdToSessionId` (kernel32) needs PROCESS_QUERY_INFORMATION on the target | CONFIRMED | ProcessIdToSessionId page |
| A3 | `WTSQuerySessionInformationW` (wtsapi32): buffer freed with `WTSFreeMemory`; WTSClientProtocolType USHORT 0 = console, 1 = legacy, 2 = RDP; "If ppBuffer is "0", the session is attached to the physical console" | CONFIRMED | WTSQuerySessionInformationW, WTS_INFO_CLASS pages |
| A3 | WTSConnectState values; `WTSDisconnected` = "The WinStation is active but the client is disconnected" | CONFIRMED | WTS_CONNECTSTATE_CLASS page |
| A3 | Microsoft recommends run-time linking (LoadLibrary/GetProcAddress) of Wtsapi32.dll for optional RDS features | CONFIRMED | "Run-Time linking to Wtsapi32.dll" |
| A4 | Console vs remote-connected vs remote-disconnected with kernel32/user32/advapi32 only | NOT POSSIBLE from documented APIs (see A.4); console-vs-not is possible | analysis of the pages above |
| A5 | **`OpenInputDesktop` in a disconnected session does NOT fail**: "returns a handle to the desktop that becomes active when the user restores the connection" | CONFIRMED - **contradicts the plan** | OpenInputDesktop page |
| A5 | DXGI `DuplicateOutput` fails with `DXGI_ERROR_SESSION_DISCONNECTED` (0x887A0028) "because the session is currently disconnected" | CONFIRMED | DuplicateOutput, DXGI_ERROR pages |
| A5 | GDI BitBlt, SendInput, Windows.Graphics.Capture in a disconnected session | NOT CONFIRMED (no Microsoft text found) | SendInput page (silent), searches |
| A5 | A minimised mstsc window sends the Suppress Output PDU, turning off the server's display updates *to the client* without ending the session | CONFIRMED (protocol spec) | MS-RDPBCGR "Client Suppress Output PDU" |
| A5 | A minimised RDP window puts the remote session into a "GUI-less mode" so UI automation/capture fails; client-side DWORD `RemoteDesktop_SuppressWhenMinimized = 2` under `HKCU\Software\Microsoft\Terminal Server Client` (or HKLM) avoids it | THIRD-PARTY only (SmartBear, Telerik, UiPath) | see A.5 |
| A6 | `tscon` syntax `tscon {<sessionID> \| <sessionname>} [/dest:<sessionname>] [/password:<pw> \| /password:*] [/v]`; needs Full Control or Connect special access | CONFIRMED | tscon page |
| A6 | `tscon <id> /dest:console` moves a session to the console; needs administrator rights | NOT CONFIRMED by Microsoft; the current page even says "You can't connect to the console session." | tscon page |
| A7 | The Winlogon desktop (logon, Ctrl+Alt+Del, UAC) is inaccessible to ordinary apps; the three desktops of WinSta0 are named `Default`, `ScreenSaver`, `Winlogon` | CONFIRMED | "Desktops" page |
| A7 | The error code OpenInputDesktop sets on the Winlogon desktop; that the lock screen is the Winlogon desktop | NOT CONFIRMED | OpenInputDesktop, Desktops pages |
| A7 | Secure desktop vs disconnected session cannot be told apart by OpenInputDesktop's error, because the disconnected case does not fail at all; use the connect state | CONFIRMED by A5's quote + A3 | |
| B1 | RegisterHotKey with hWnd NULL posts WM_HOTKEY (0x0312) to the calling thread's queue; MOD_NOREPEAT 0x4000; F12 reserved; Win-key shortcuts reserved for the OS; typically fails if the keys are registered already; ERROR_HOTKEY_ALREADY_REGISTERED = 1409 | CONFIRMED | RegisterHotKey, WM_HOTKEY, error-codes pages |
| B1 | That Ctrl+Alt+End specifically can be registered on a given machine | NOT CONFIRMED (nothing reserves it in the docs; must be tested) | RegisterHotKey page |
| B2 | UIPI: lower-integrity processes cannot install hooks into / send messages to higher-integrity ones; a **UIAccess** process "Has read input for all integrity levels using low-level hooks" (implying an ordinary medium-IL hook does not) | CONFIRMED as quoted; the implication is NOT stated outright | Windows Integrity Mechanism Design; UIAccess policy page |
| B2 | Whether WM_HOTKEY of a non-elevated registrant fires while an elevated window has focus | NOT CONFIRMED | searches found no Microsoft statement |
| B3 | LLKHF_INJECTED (0x10) / LLKHF_LOWER_IL_INJECTED (0x02) mark injected events for WH_KEYBOARD_LL | CONFIRMED | KBDLLHOOKSTRUCT page |
| B3 | RegisterHotKey fires for SendInput-injected keys; order of LL hook vs hotkey; whether a hook that returns nonzero suppresses WM_HOTKEY | NOT CONFIRMED | RegisterHotKey, LowLevelKeyboardProc pages (silent) |
| B4 | LowLevelHooksTimeout (`HKCU\Control Panel\Desktop`, ms); on Windows 7+ a timed-out hook "is silently removed"; Windows 10 1709+ max 1000 ms; run hooks on a dedicated thread that hands work off and returns | CONFIRMED | LowLevelKeyboardProc page |
| B4 | A thread base priority above 11 "interferes with the normal operation of the operating system"; NORMAL class + HIGHEST = 10, TIME_CRITICAL = 15 | CONFIRMED | SetThreadPriority page (+ Scheduling Priorities table referenced) |
| B5 | In a Remote Desktop client Ctrl+Alt+End "Brings up the Windows Security dialog box for the RD Session Host (provides the same functionality as pressing CTRL+ALT+DEL on the local computer)"; available in all RDC sessions even with Windows key combinations applied remotely | CONFIRMED | RDS Shortcut Keys page; Server 2003 shortcut page |
| B5 | That an application in the remote session can never receive the chord | NOT CONFIRMED (no statement either way) | same |
| C1 | MessageBoxW flags (MB_OK 0, MB_ICONERROR 0x10, MB_SETFOREGROUND 0x10000, MB_TASKMODAL 0x2000, MB_TOPMOST 0x40000, MB_SYSTEMMODAL 0x1000); MB_TASKMODAL is the documented choice "when the calling application ... does not have a window handle available" | CONFIRMED | MessageBoxW page |
| C1 | A MessageBox in Session 0 / a non-interactive window station is invisible and the caller hangs ("watch your service freeze"; "If a process/service tries to display a message box, the task will not complete"); "Run whether user is logged on or not" tasks run in Session 0 | CONFIRMED (Microsoft-authored archived blogs + KB 115825) | see C.1 |
| C1 | Detecting it beforehand: GetProcessWindowStation + GetUserObjectInformation(UOI_FLAGS) WSF_VISIBLE | CONFIRMED (documented for services) | Interactive Services page |
| C2 | GetConsoleWindow NULL = no console; AttachConsole errors ERROR_ACCESS_DENIED (already attached) / ERROR_INVALID_HANDLE (parent has no console) / ERROR_INVALID_PARAMETER (no such process); GetStdHandle NULL = no standard handle, INVALID_HANDLE_VALUE = failure; GetFileType CHAR/DISK/PIPE/UNKNOWN | CONFIRMED | Console docs, GetFileType page |
| C3 | MessageBoxW text length limit | NOT CONFIRMED (none documented); newlines: "carriage return and/or linefeed" separate lines | MessageBoxW page |

---

## A. Telling the kind of Windows session

### A.1 GetSystemMetrics(SM_REMOTESESSION)

Source: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getsystemmetrics (read 2026-12-06)
- "SM_REMOTESESSION 0x1000 — This system metric is used in a Terminal Services environment. If the calling
  process is associated with a Terminal Services client session, the return value is nonzero. If the calling
  process is associated with the Terminal Services console session, the return value is 0. **Windows Server
  2003 and Windows XP:** The console session is not necessarily the physical console."
- "SM_REMOTECONTROL 0x2001 — ... nonzero if the current session is remotely controlled" (shadowing).
- Return value: "If the function fails, the return value is 0. GetLastError does not provide extended error information." DLL User32.dll.
- **Disconnected session: the page says nothing.** NOT CONFIRMED whether a disconnected RDP session reports
  nonzero; the definition ("associated with a Terminal Services client session") is about the session, not
  the connection, but this is an inference.

Microsoft's caveat — https://learn.microsoft.com/en-us/windows/win32/termserv/detecting-the-terminal-services-environment (read 2026-12-06), quoted:
> "You should not use **GetSystemMetrics(SM_REMOTESESSION)** to determine if your application is running in a
> remote session in Windows 8 and later or Windows Server 2012 and later if the remote session may also be using
> the RemoteFX vGPU improvements to the Microsoft Remote Display Protocol (RDP). In this case,
> **GetSystemMetrics(SM_REMOTESESSION)** will identify the remote session as a local session."
>
> "Your application can check the following registry key to determine whether the session is a remote session
> that uses RemoteFX vGPU. If a local session exists, this registry key provides the ID of the local session.
> **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Terminal Server\GlassSessionId**
> If the ID of the current session in which the application is running is the same as in the registry key, the
> application is running in a local session. Sessions identified as remote session in this way include remote
> sessions that use RemoteFX vGPU."

Its sample `IsCurrentSessionRemoteable()`: if `GetSystemMetrics(SM_REMOTESESSION)` is nonzero → remote;
else open the key with `RegOpenKeyEx(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\", 0, KEY_READ)`,
read DWORD `GlassSessionId` with `RegQueryValueEx`, and `fIsRemoteable = (dwCurrentSessionId != dwGlassSessionId)`
with the current id from `ProcessIdToSessionId(GetCurrentProcessId(), ...)`. If the key/value is missing the
sample treats the session as local.

windows-sys 0.61.2:
- `windows_sys::Win32::UI::WindowsAndMessaging::GetSystemMetrics` — `UI/WindowsAndMessaging/mod.rs:202`:
  `windows_link::link!("user32.dll" "system" fn GetSystemMetrics(nindex : SYSTEM_METRICS_INDEX) -> i32);`
  `SYSTEM_METRICS_INDEX = i32` (`:3376`); `SM_REMOTESESSION: SYSTEM_METRICS_INDEX = 4096i32` (`:3007`);
  `SM_REMOTECONTROL = 8193i32` (`:3006`). Feature `Win32_UI_WindowsAndMessaging`.
- `windows_sys::Win32::System::Registry::RegGetValueW` — `System/Registry/mod.rs:45`:
  `link!("advapi32.dll" "system" fn RegGetValueW(hkey : HKEY, lpsubkey : PCWSTR, lpvalue : PCWSTR, dwflags : REG_ROUTINE_FLAGS, pdwtype : *mut REG_VALUE_TYPE, pvdata : *mut c_void, pcbdata : *mut u32) -> WIN32_ERROR);`
  `HKEY_LOCAL_MACHINE` (`:153`), `RRF_RT_REG_DWORD = 16u32` (`:1082`). Feature `Win32_System_Registry`.
  (RegGetValueW is my substitute for the sample's RegOpenKeyEx+RegQueryValueEx; its use for this value is
  not from the Microsoft page.)

### A.2 ProcessIdToSessionId and WTSGetActiveConsoleSessionId

https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-processidtosessionid (read 2026-12-06):
`BOOL ProcessIdToSessionId([in] DWORD dwProcessId, [out] DWORD *pSessionId);` nonzero on success, zero +
GetLastError on failure. "Callers must hold the **PROCESS_QUERY_INFORMATION** access right for the specified
process." DLL Kernel32.dll.

https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-wtsgetactiveconsolesessionid (read 2026-12-06):
`DWORD WTSGetActiveConsoleSessionId();` "Retrieves the session identifier of the console session. The console
session is the session that is currently attached to the physical console. Note that it is not necessary that
Remote Desktop Services be running for this function to succeed." Return: "The session identifier of the
session that is attached to the physical console. If there is no session attached to the physical console,
(for example, if the physical console session is in the process of being attached or detached), this function
returns 0xFFFFFFFF." DLL Kernel32.dll.
- **While someone is connected over RDP to the session that used to be on the console**: NOT CONFIRMED. The
  page only says the function returns whichever session is attached to the physical console; which session
  that is after the old console session was taken over by RDP is not documented here.

windows-sys 0.61.2 (both are in the **RemoteDesktop** module although they live in kernel32):
- `windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId` — `System/RemoteDesktop/mod.rs:1`:
  `link!("kernel32.dll" "system" fn ProcessIdToSessionId(dwprocessid : u32, psessionid : *mut u32) -> BOOL);`
- `windows_sys::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId` — `:26`:
  `link!("kernel32.dll" "system" fn WTSGetActiveConsoleSessionId() -> u32);`
- `windows_sys::Win32::System::Threading::GetCurrentProcessId` — `System/Threading/mod.rs:134`, kernel32, `-> u32`.
- Feature `Win32_System_RemoteDesktop` (+ `Win32_System_Threading`), both already on.
- Already used: `crates/tornect-platform/src/win_helper.rs:44` imports `ProcessIdToSessionId`; `session_of(pid)`
  at `win_helper.rs:367-371`.

### A.3 WTSQuerySessionInformationW

https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtsquerysessioninformationw (read 2026-12-06):
```
BOOL WTSQuerySessionInformationW(
  [in]  HANDLE hServer, [in] DWORD SessionId, [in] WTS_INFO_CLASS WTSInfoClass,
  [out] LPWSTR *ppBuffer, [out] DWORD *pBytesReturned);
```
- hServer: "specify **WTS_CURRENT_SERVER_HANDLE** to indicate the RD Session Host server on which your
  application is running."
- SessionId: "To indicate the session in which the calling application is running (or the current session)
  specify **WTS_CURRENT_SESSION**. Only specify WTS_CURRENT_SESSION when obtaining session information on the
  local server." "To query information for another user's session, you must have Query Information permission."
- ppBuffer: "receives a pointer to the requested information ... To free the returned buffer, call the
  WTSFreeMemory function." pBytesReturned: size in bytes.
- Remarks: "If Remote Desktop Services is not running, calls to WTSQuerySessionInformation fail. In this
  situation, you can retrieve the current session ID by calling the ProcessIdToSessionId function."
  "To determine whether your application is running on the physical console, you must specify
  **WTS_CURRENT_SESSION** for the SessionId parameter, and **WTSClientProtocolType** as the WTSInfoClass
  parameter. If ppBuffer is "0", the session is attached to the physical console."
- DLL Wtsapi32.dll; min client Windows Vista.

https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/ne-wtsapi32-wts_info_class (read 2026-12-06):
- `WTSConnectState`: "The session's current connection state. For more information, see WTS_CONNECTSTATE_CLASS."
  (The page does not name the buffer type; the enum is a C `int`, so 4 bytes is expected — verify with
  `pBytesReturned` on device.)
- `WTSClientProtocolType`: "A **USHORT** value ... 0 The console session. 1 This value is retained for legacy
  purposes. 2 The RDP protocol."
- `WTSIsRemoteSession`: "returns a value of **TRUE** to indicate that the current session is a remote session,
  and **FALSE** to indicate that the current session is a local session. This value can only be used for the
  local machine, so the hServer parameter ... must contain WTS_CURRENT_SERVER_HANDLE." (not on Vista/2008).

https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/ne-wtsapi32-wts_connectstate_class (read 2026-12-06):
WTSActive "A user is logged on to the WinStation. This state occurs when a user is signed in and actively
connected to the device." WTSConnected "The WinStation is connected to the client." WTSConnectQuery "in the
process of connecting". WTSShadow "shadowing another WinStation". **WTSDisconnected "The WinStation is active
but the client is disconnected. This state occurs when a user is signed in but not actively connected to the
device, such as when the user has chosen to exit to the lock screen."** WTSIdle, WTSListen, WTSReset, WTSDown,
WTSInit. Note the "exit to the lock screen" sentence: a *console* session left by fast user switching is also
WTSDisconnected, so WTSDisconnected alone does not mean "RDP".

https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtsfreememory (read 2026-12-06):
`VOID WTSFreeMemory([in] PVOID pMemory);` "Frees memory allocated by a Remote Desktop Services function." DLL Wtsapi32.dll.

https://learn.microsoft.com/en-us/windows/win32/termserv/run-time-linking-to-wtsapi32-dll (read 2026-12-06):
"your application should call the LoadLibrary function to load Wtsapi32.dll. If the LoadLibrary call fails,
your application can run using its basic functionality. If LoadLibrary succeeds, your application can call
the GetProcAddress function to retrieve pointers to the Remote Desktop Services functions".

windows-sys 0.61.2, feature `Win32_System_RemoteDesktop` (already on):
- `windows_sys::Win32::System::RemoteDesktop::WTSQuerySessionInformationW` — `System/RemoteDesktop/mod.rs:41`:
  `link!("wtsapi32.dll" "system" fn WTSQuerySessionInformationW(hserver : HANDLE, sessionid : u32, wtsinfoclass : WTS_INFO_CLASS, ppbuffer : *mut PWSTR, pbytesreturned : *mut u32) -> BOOL);`
- `...::WTSFreeMemory` — `:23`: `link!("wtsapi32.dll" "system" fn WTSFreeMemory(pmemory : *mut c_void));`
- `...::WTSRegisterSessionNotification` — `:45` (wtsapi32), `WTSUnRegisterSessionNotification` `:63`.
- Constants: `WTS_CURRENT_SERVER_HANDLE: HANDLE = 0i32 as _` (`:1549`), `WTS_CURRENT_SESSION: u32 = 4294967295u32`
  (`:1551`), `WTS_INFO_CLASS = i32` (`:1584`), `WTSConnectState = 8i32` (`:1001`), `WTSClientProtocolType = 16i32`
  (`:998`), `WTSIsRemoteSession = 29i32` (`:1156`), `WTS_CONNECTSTATE_CLASS = i32` (`:1547`),
  `WTSActive = 0` (`:892`), `WTSConnected = 1` (`:1002`), `WTSConnectQuery = 2` (`:1000`), `WTSShadow = 3` (`:1339`),
  `WTSDisconnected = 4` (`:1003`), `WTSIdle = 5` (`:1150`), `WTSListen = 6` (`:1237`), `WTSReset = 7` (`:1242`),
  `WTSDown = 8` (`:1005`), `WTSInit = 9` (`:1154`).
- Session-change messages (window-based): `WM_WTSSESSION_CHANGE = 689u32`, `WTS_CONSOLE_CONNECT = 1`,
  `WTS_CONSOLE_DISCONNECT = 2`, `WTS_REMOTE_CONNECT = 3`, `WTS_REMOTE_DISCONNECT = 4`, `WTS_SESSION_LOCK = 7`,
  `WTS_SESSION_UNLOCK = 8` — `UI/WindowsAndMessaging/mod.rs:3866, 4020-4030`.

Calling `WTSQuerySessionInformationW` through windows-sys makes **wtsapi32.dll a load-time import**
(`raw-dylib`, §0). Loading it at run time like `credui.dll` (`win.rs:86-120, 712-735`) avoids that and is the
pattern Microsoft documents above.

### A.4 The same answer with only DLLs already imported?

Honest evaluation from the documented semantics above:
1. **Console vs not console** — kernel32 only, documented: `ProcessIdToSessionId(GetCurrentProcessId())`
   compared with `WTSGetActiveConsoleSessionId()`. Equal → this process's session is attached to the
   physical console. Different (or console id 0xFFFFFFFF) → not on the console *right now*.
2. **Remote (RDP) vs local** — user32 `GetSystemMetrics(SM_REMOTESESSION)` plus the advapi32 GlassSessionId
   check Microsoft prescribes (A.1). This tells "a Terminal Services client session", not whether a client is
   currently connected.
3. **Connected vs disconnected** — **no documented kernel32/user32/advapi32 call answers it.**
   - SM_REMOTESESSION: behaviour when disconnected NOT CONFIRMED.
   - "not the console session" covers both a connected RDP session and any disconnected session (an RDP one
     *or* a former console session left by fast user switching / "exit to the lock screen", A.3).
   - `OpenInputDesktop` cannot tell: it *succeeds* in a disconnected session (A.5).
   - The only documented, already-imported signal is DXGI: `IDXGIOutput1::DuplicateOutput` returns
     `DXGI_ERROR_SESSION_DISCONNECTED` (0x887A0028) when "the session is currently disconnected" (A.5). dxgi.dll is
     already imported, but this needs a D3D11 device and an output, i.e. it is a capture-path probe, not a cheap check.
   - Undocumented `winsta.dll` exports exist in the wild; not considered (not documented by Microsoft).

**Minimal documented set for the three-way answer:** kernel32 `ProcessIdToSessionId` + `GetCurrentProcessId`
+ `WTSGetActiveConsoleSessionId` (console?), and wtsapi32 `WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE,
WTS_CURRENT_SESSION, WTSConnectState, ...)` + `WTSFreeMemory` (connected/disconnected), optionally
`WTSClientProtocolType` (0 console / 2 RDP) instead of the console-id comparison. So **wtsapi32.dll is
needed**, either as a new load-time import (allowed by dist.rs's deny-list gate, §0) or loaded at run time
from System32 like credui.dll (Microsoft's own recommendation, A.3).

### A.5 Disconnected RDP session, minimised RDP window

Microsoft:
- OpenInputDesktop — https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-openinputdesktop (read 2026-12-06), Remarks, verbatim:
  > "If the calling process is running in a disconnected session, the function returns a handle to the desktop
  > that becomes active when the user restores the connection."

  Also: "The calling process must have an associated window station ... The window station associated with the
  calling process must be capable of receiving input." **So OpenInputDesktop does not fail with any error in a
  disconnected session**; the plan's statement is contradicted (section D).
- DXGI Desktop Duplication — https://learn.microsoft.com/en-us/windows/win32/api/dxgi1_2/nf-dxgi1_2-idxgioutput1-duplicateoutput (read 2026-12-06):
  "DXGI_ERROR_SESSION_DISCONNECTED if **DuplicateOutput** failed because the session is currently disconnected."
  Also "E_ACCESSDENIED if the application does not have access privilege to the current desktop image. For
  example, only an application that runs at LOCAL_SYSTEM can access the secure desktop." and
  DXGI_ERROR_UNSUPPORTED "... the application can wait for system notification of desktop switches and mode
  changes and then call DuplicateOutput again".
  https://learn.microsoft.com/en-us/windows/win32/direct3ddxgi/dxgi-error (read 2026-12-06):
  "DXGI_ERROR_SESSION_DISCONNECTED 0x887A0028 The Remote Desktop Services session is currently disconnected."
  "DXGI_ERROR_ACCESS_LOST 0x887A0026 The desktop duplication interface is invalid..." "DXGI_ERROR_REMOTE_CLIENT_DISCONNECTED 0x887A0023 Reserved".
  AcquireNextFrame (https://learn.microsoft.com/en-us/windows/win32/api/dxgi1_2/nf-dxgi1_2-idxgioutputduplication-acquirenextframe, read 2026-12-06):
  DXGI_ERROR_ACCESS_LOST on "Desktop switch / Mode change / Switch from DWM on, DWM off, or other full-screen
  application"; the app "must release the IDXGIOutputDuplication interface and create a new" one.
- SendInput — https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-sendinput (read 2026-12-06):
  "If the function returns zero, the input was already blocked by another thread." "This function fails when it
  is blocked by UIPI. Note that neither GetLastError nor the return value will indicate the failure was caused by
  UIPI blocking." **Nothing about disconnected sessions** → NOT CONFIRMED whether SendInput works or fails there.
- GDI BitBlt and Windows.Graphics.Capture in a disconnected session: no Microsoft statement found → NOT CONFIRMED.
- Minimised client — [MS-RDPBCGR] "Client Suppress Output PDU",
  https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/79202daa-76b8-4a09-ac67-fc3cae7d895f (read 2026-12-06):
  > "The Suppress Output PDU is sent by the client to toggle all display updates from the server. This packet does
  > not end the session or socket connection. Typically, a client sends this packet when its window is either
  > minimized or restored."

  This confirms the *server stops sending display updates to the client*; it does **not** say what the session's
  own desktop, DWM, BitBlt, DXGI or WGC deliver to a local capturer meanwhile → that part NOT CONFIRMED by Microsoft.

Third-party (not Microsoft; mark as such):
- SmartBear TestComplete, https://support.smartbear.com/testcomplete/docs/testing-with/running/via-rdp/in-minimized-window.html (read 2026-12-06):
  "If you minimize the Remote Desktop window, Windows switches the remote session to the GUI-less mode and does not
  display windows and controls." Fix on the computer running the RDP client: DWORD
  `RemoteDesktop_SuppressWhenMinimized` = 2 under `HKEY_CURRENT_USER\Software\Microsoft\Terminal Server Client`
  (or `HKEY_LOCAL_MACHINE\Software\Microsoft\Terminal Server Client`; the page also names Wow6432 variants).
- Telerik Test Studio KB, https://www.telerik.com/teststudio/documentation/knowledge-base/test-execution-kb/minimized-rdc (read 2026-12-06):
  "It works correctly as long as the RDC window is active and/or maximized ... However the tests fail when the RDC
  window is minimized." Same DWORD, value 2, on the connecting computer.
- UiPath docs (seen in search results only, the fetched page was a 404/navigation stub): same value, set on the
  machines that connect, not the robot machine.

### A.6 tscon

https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/tscon (read 2026-12-06), verbatim:
- "Connects to another session on a Remote Desktop Session Host server."
- "Important: You must have **Full Control access** permission or **Connect special access** permission to connect to another session."
- Syntax: `tscon {<sessionID> | <sessionname>} [/dest:<sessionname>] [/password:<pw> | /password:*] [/v]`
- `/dest:<sessionname>`: "Specifies the name of the current session. This session will disconnect when you connect
  to the new session. You can also use this parameter to connect the session of another user to a different session."
- Remarks: "This command fails if you don't specify a password in the /password parameter, and the target session
  belongs to a user other than the current one." **"You can't connect to the console session."**

Not confirmed: the widely used `tscon <id> /dest:console` (move an RDP session back to the physical console) is
**not** documented on Microsoft's page; the page states administrator rights only as "Full Control or Connect
special access permission", not "run as administrator". Both NOT CONFIRMED; the page's "You can't connect to the
console session" reads as if it contradicts the idiom (it may refer to the *target* `<sessionID>`, not `/dest`).
Do not let product text promise it without a device test.

Related, tsdiscon (https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-xp/bb490805(v=technet.10), read 2026-12-06):
"Any applications that were running when you disconnected the session are automatically running when you reconnect
to that session with no loss of data." "The console session cannot be disconnected." (Windows XP-era page.)

### A.7 Secure desktop vs disconnected session; reading the input desktop's name

https://learn.microsoft.com/en-us/windows/win32/winstation/desktops (read 2026-12-06), verbatim:
- "By default, there are three desktops in the interactive window station: Default, ScreenSaver, and Winlogon."
  (Names: `Default`, `ScreenSaver`, `Winlogon` — not "Screen-saver".)
- "Whenever a secure screen saver activates, the system automatically switches to the ScreenSaver desktop ...
  Unsecured screen savers run on Winsta0\Default."
- "During the user's session, the system switches to the Winlogon desktop when the user presses the CTRL+ALT+DEL key
  sequence, or when the User Account Control (UAC) dialog box is open."
- "The Winlogon desktop's security descriptor allows access to a very restricted set of accounts, including the
  LocalSystem account. Applications generally do not carry any of these accounts' SIDs in their tokens and therefore
  cannot access the Winlogon desktop or switch to a different desktop while the Winlogon desktop is active."
- **Lock screen** is not named on this page → NOT CONFIRMED that the lock screen is the Winlogon desktop.
- **The GetLastError value** of OpenInputDesktop when the Winlogon desktop is the input desktop is not documented
  (OpenInputDesktop page: "If the function fails, the return value is NULL. To get extended error information, call
  GetLastError.") → NOT CONFIRMED (expected ERROR_ACCESS_DENIED = 5, test on device).
- **Telling the two apart**: by error code, no — the disconnected case does not fail at all (A.5); a non-elevated
  process therefore sees "a handle, name readable" in a disconnected session and "NULL" (or a non-`Default` name) on a
  secure desktop. Only the session connect state (A.3) identifies "disconnected". What name the returned desktop has
  in a disconnected session ("Default" or "Winlogon", given that a reconnect normally shows the lock screen) is NOT
  CONFIRMED.

GetUserObjectInformationW — https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getuserobjectinformationw (read 2026-12-06):
`BOOL GetUserObjectInformationW(HANDLE hObj, int nIndex, PVOID pvInfo, DWORD nLength, LPDWORD lpnLengthNeeded);`
UOI_FLAGS 1 (USEROBJECTFLAGS), UOI_NAME 2 ("The name of the object, as a string"), UOI_TYPE 3, UOI_USER_SID 4,
UOI_HEAPSIZE 5, **UOI_IO 6 "TRUE if the hObj parameter is a handle to the desktop object that is receiving input
from the user. FALSE otherwise."** If `*lpnLengthNeeded > nLength` the function returns FALSE and copies nothing.
DLL User32.dll. Note: `UOI_IO` on the process's *own* desktop (`GetThreadDesktop(GetCurrentThreadId())`) answers
"is my Default desktop the input desktop?" without opening the (possibly inaccessible) input desktop; its value in a
disconnected session is NOT CONFIRMED.

OpenDesktopW: windows-sys `System/StationsAndDesktops/mod.rs:30`:
`link!("user32.dll" "system" fn OpenDesktopW(lpszdesktop : PCWSTR, dwflags : DESKTOP_CONTROL_FLAGS, finherit : BOOL, dwdesiredaccess : u32) -> HDESK);`
Opening `Winlogon` by name from a non-elevated process: the Desktops page above says applications "cannot access the
Winlogon desktop" → expect failure; error code NOT CONFIRMED.

windows-sys 0.61.2, feature `Win32_System_StationsAndDesktops` (already on):
- `OpenInputDesktop` `:31`: `link!("user32.dll" "system" fn OpenInputDesktop(dwflags : DESKTOP_CONTROL_FLAGS, finherit : BOOL, dwdesiredaccess : DESKTOP_ACCESS_FLAGS) -> HDESK);`
- `GetUserObjectInformationW` `:28`: `link!("user32.dll" "system" fn GetUserObjectInformationW(hobj : HANDLE, nindex : USER_OBJECT_INFORMATION_INDEX, pvinfo : *mut c_void, nlength : u32, lpnlengthneeded : *mut u32) -> BOOL);`
- `CloseDesktop` `:5`; `GetProcessWindowStation` `:25` `-> HWINSTA`; `GetThreadDesktop(dwthreadid : u32) -> HDESK` `:26`.
- `DESKTOP_READOBJECTS = 1u32` (`:79`), `DESKTOP_SWITCHDESKTOP = 256u32` (`:81`), `UOI_FLAGS = 1i32` (`:89`),
  `UOI_NAME = 2i32` (`:92`), `UOI_IO = 6i32` (`:91`), `HDESK`/`HWINSTA = *mut c_void` (`:87`/`:88`),
  `USEROBJECTFLAGS { fInherit: BOOL, fReserved: BOOL, dwFlags: u32 }` (`:97-101`).
- Already used: `crates/tornect-platform/src/win_helper.rs:665-697` `secure_desktop_shown()`:
  `OpenInputDesktop(0, 0, DESKTOP_READOBJECTS)`; NULL → `Some(true)` ("Winlogon's desktops refuse a user-session
  process"); otherwise reads `UOI_NAME` into a 64-u16 buffer and returns `Some(name != "Default")`.
  **Consequence of A.5**: in a disconnected session this returns whatever the returned desktop is named, so it
  cannot be used as a "disconnected" detector, and it may report "not secure" while nobody is connected.
  Callers: `apps/tornect/src/secure_screen.rs:49-56` (`WindowsDesktop::secure`), `crates/tornect-platform/src/lock.rs:15-17`.

---

## B. The panic key

### B.1 RegisterHotKey / UnregisterHotKey / WM_HOTKEY

https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-registerhotkey (read 2026-12-06):
- `BOOL RegisterHotKey([in, optional] HWND hWnd, [in] int id, [in] UINT fsModifiers, [in] UINT vk);`
- hWnd: "If this parameter is **NULL**, **WM_HOTKEY** messages are posted to the message queue of the calling thread
  and must be processed in the message loop." id: "If the hWnd parameter is NULL, then the hot key is associated with
  the current thread rather than with a particular window."
- MOD_ALT 0x0001, MOD_CONTROL 0x0002, MOD_NOREPEAT 0x4000 ("keyboard auto-repeat does not yield multiple hotkey
  notifications"), MOD_SHIFT 0x0004, MOD_WIN 0x0008 ("Keyboard shortcuts that involve the WINDOWS key are reserved for
  use by the operating system").
- Return: "This function fails if you try to associate a hot key with a window created by another thread. Typically,
  **RegisterHotKey** also fails if the keystrokes specified for the hot key have already been registered for another
  hot key. However, some pre-existing, default hotkeys registered by the OS (such as PrintScreen, which launches the
  Snipping tool) may be overridden by another hot key registration when one of the app's windows is in the foreground."
- Remarks: "When a key is pressed, the system looks for a match against all hot keys. Upon finding a match, the system
  posts the WM_HOTKEY message ... If the hot key is not associated with a window, then the WM_HOTKEY message is posted
  to the thread associated with the hot key." "If a hot key already exists with the same hWnd and id parameters, it is
  maintained along with the new hot key." "The F12 key is reserved for use by the debugger at all times". "An
  application must specify an id value in the range 0x0000 through 0xBFFF."
- DLL User32.dll.

https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-unregisterhotkey (read 2026-12-06):
"Frees a hot key previously registered by the calling thread." `BOOL UnregisterHotKey(HWND hWnd, int id);` hWnd
"should be NULL if the hot key is not associated with a window."

https://learn.microsoft.com/en-us/windows/win32/inputdev/wm-hotkey (read 2026-12-06): `#define WM_HOTKEY 0x0312`;
"The message is placed at the top of the message queue associated with the thread that registered the hot key."
wParam = hot key id (IDHOT_SNAPDESKTOP -2, IDHOT_SNAPWINDOW -1 for system ones); lParam low word = modifiers, high
word = virtual-key code.

https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--1300-1699- (read 2026-12-06):
"ERROR_HOTKEY_ALREADY_REGISTERED 1409 (0x581) Hot key is already registered." "ERROR_HOTKEY_NOT_REGISTERED 1419 (0x58B)".

Ctrl+Alt+End (`MOD_CONTROL | MOD_ALT`, `VK_END` = 0x23): nothing on the page reserves it; **whether it registers on
real machines (other software may hold it) is NOT CONFIRMED** — handle 1409.

windows-sys 0.61.2:
- `windows_sys::Win32::UI::Input::KeyboardAndMouse::RegisterHotKey` — `UI/Input/KeyboardAndMouse/mod.rs:30`:
  `link!("user32.dll" "system" fn RegisterHotKey(hwnd : HWND, id : i32, fsmodifiers : HOT_KEY_MODIFIERS, vk : u32) -> BOOL);`
- `UnregisterHotKey` — `:45`: `link!("user32.dll" "system" fn UnregisterHotKey(hwnd : HWND, id : i32) -> BOOL);`
- `HOT_KEY_MODIFIERS = u32` (`:96`); `MOD_ALT = 1u32`, `MOD_CONTROL = 2u32`, `MOD_NOREPEAT = 16384u32`,
  `MOD_SHIFT = 4u32`, `MOD_WIN = 8u32` (`:352-356`); `VK_END: VIRTUAL_KEY = 35u16` (`:500`) — `vk` parameter is
  `u32`, so `u32::from(VK_END)`.
  Feature `Win32_UI_Input_KeyboardAndMouse` (already on).
- `windows_sys::Win32::UI::WindowsAndMessaging::WM_HOTKEY: u32 = 786u32` (`:3692`), `WM_QUIT = 18u32` (`:3817`).
- `windows_sys::Win32::Foundation::ERROR_HOTKEY_ALREADY_REGISTERED: WIN32_ERROR = 1409u32` (`Foundation/mod.rs:2542`).
- Not used anywhere in the repo yet (grep of `crates/tornect-platform/src`, `apps/tornect/src`).

### B.2 Elevated window in focus

- UIPI — "Windows Integrity Mechanism Design", https://learn.microsoft.com/en-us/previous-versions/dotnet/articles/bb625963(v=msdn.10)
  (archived, read 2026-12-06): "UIPI ... prevents lower-privilege applications from sending window messages or
  installing hooks in higher-privilege processes." A lower-privilege process cannot "Use SendMessage or PostMessage to
  application windows running with higher rights. These APIs return success but silently drop the window message.
  Use thread hooks to attach to a process running with higher rights. Use journal hooks to monitor a process running
  with higher rights." And: "A process that is launched with UIAccess rights: ... Has read input for all integrity
  levels using low-level hooks, raw input, GetKeyState, GetAsyncKeyState, and GetKeyboardInput."
- Same list, current page: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/user-account-control-only-elevate-uiaccess-applications-that-are-installed-in-secure-locations
  (read 2026-12-06): "Use read input for all integrity levels by using low-level hooks, raw input, GetKeyState,
  GetAsyncKeyState, and GetKeyboardInput."
- **What this does and does not say**: that UIAccess is what grants a low-level hook input of all integrity levels
  implies an ordinary medium-IL WH_KEYBOARD_LL hook does **not** see keys going to an elevated window. Microsoft does
  not state the negative outright → treat as NOT CONFIRMED-but-implied; the repo already acts on it
  (`win_helper.rs:604-612`: the chord hook is "run by the elevated helper so that it sees keys while an elevated window
  has focus").
- **RegisterHotKey + elevated foreground window**: no Microsoft statement found (searched RegisterHotKey docs, UIPI
  docs, Old New Thing) → NOT CONFIRMED. Must be tested (recipe below).

### B.3 Injected keys, ordering

- KBDLLHOOKSTRUCT — https://learn.microsoft.com/en-us/windows/win32/api/winuser/ns-winuser-kbdllhookstruct (read 2026-12-06):
  "Testing LLKHF_INJECTED (bit 4) will tell you whether the event was injected. If it was, then testing
  LLKHF_LOWER_IL_INJECTED (bit 1) will tell you whether or not the event was injected from a process running at lower
  integrity level." LLKHF_LOWER_IL_INJECTED 0x00000002, LLKHF_INJECTED 0x00000010; "bit 4 is also set whenever bit 1 is set".
  windows-sys: `LLKHF_INJECTED = 16u32` (`UI/WindowsAndMessaging/mod.rs:1874`), `LLKHF_LOWER_IL_INJECTED = 2u32` (`:1875`);
  already used in `crates/tornect-platform/src/hotkey.rs:401-402, 473`.
- LowLevelKeyboardProc — https://learn.microsoft.com/en-us/windows/win32/winmsg/lowlevelkeyboardproc (read 2026-12-06):
  "The system calls this function every time a new keyboard input event is about to be posted into a thread input
  queue." "If the hook procedure processed the message, it may return a nonzero value to prevent the system from passing
  the message to the rest of the hook chain or the target window procedure." "the callback function is called before the
  asynchronous state of the key is updated. Consequently, the asynchronous state of the key cannot be determined by
  calling GetAsyncKeyState from within the callback function."
  (The repo's `hotkey.rs:444-462` `system_modifiers()` reads `GetAsyncKeyState` for the *modifiers* inside the hook;
  per this note the state of the key being processed is stale, the already-held modifiers are not that key —
  consistent, but worth keeping in mind.)
- **Not confirmed**: (a) whether RegisterHotKey fires for SendInput-injected keys (RegisterHotKey's page does not
  distinguish), (b) the relative order of WH_KEYBOARD_LL and hot-key matching for one key press, (c) whether a hook
  returning nonzero suppresses WM_HOTKEY. Microsoft's game article
  (https://learn.microsoft.com/en-us/windows/win32/dxtecharts/disabling-shortcut-keys-in-games, read 2026-12-06) uses an LL
  hook returning 1 to stop the Windows key "from being processed" and notes "this will not block the Xbox Game Bar hotkeys
  (Win+G, Win+Alt+R, etc.)" — suggestive, not a statement about RegisterHotKey ordering.

### B.4 Hook timeout and the hook thread

LowLevelKeyboardProc page (above), verbatim:
> "This hook is called in the context of the thread that installed it. The call is made by sending a message to the
> thread that installed the hook. Therefore, the thread that installed the hook must have a message loop."
>
> "The hook procedure should process a message in less time than the data entry specified in the
> **LowLevelHooksTimeout** value in the following registry key: `HKEY_CURRENT_USER\Control Panel\Desktop`. The value is in
> milliseconds. If the hook procedure times out, the system passes the message to the next hook. However, on Windows 7 and
> later, the hook is silently removed without being called. There is no way for the application to know whether the hook
> is removed."
>
> "**Windows 10 version 1709 and later** The maximum timeout value the system allows is 1000 milliseconds (1 second). The
> system will default to using a 1000 millisecond timeout if the **LowLevelHooksTimeout** value is set to a value larger
> than 1000."
>
> "If the application must use low level hooks, it should run the hooks on a dedicated thread that passes the work off to a
> worker thread and then immediately returns. In most cases where the application needs to use low level hooks, it should
> monitor raw input instead."

SetWindowsHookExW — https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwindowshookexw (read 2026-12-06):
WH_KEYBOARD_LL is "Global only"; "Before terminating, an application must call the UnhookWindowsHookEx function";
"low-level hooks can be called on the thread that installed the hook rather than the thread processing the hook."

SetThreadPriority — https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setthreadpriority (read 2026-12-06):
`BOOL SetThreadPriority([in] HANDLE hThread, [in] int nPriority);` handle needs THREAD_SET_INFORMATION or
THREAD_SET_LIMITED_INFORMATION (the `GetCurrentThread()` pseudo-handle is the usual way for the calling thread — that the
pseudo-handle carries the right is not stated on this page). THREAD_PRIORITY_ABOVE_NORMAL 1, HIGHEST 2 ("2 points above the
priority class"), TIME_CRITICAL 15 ("Base priority of 15 for ... NORMAL_PRIORITY_CLASS ..."). "A thread with a base priority
level above 11 interferes with the normal operation of the operating system." "a thread that handles input for a window could
have a higher priority level than a thread that performs intensive calculations". Win Vista/2008: during start-up, for apps
started from the Startup folder or the `...\CurrentVersion\Run` key, SetThreadPriority "returns a success return value but does
not change thread priority" (~60 s). DLL Kernel32.dll.
→ For a NORMAL_PRIORITY_CLASS process, HIGHEST gives base 10 (under the 11 warning), TIME_CRITICAL gives 15 (over it). The
exact class+value→base table is on "Scheduling Priorities", which I did not fetch; the "10" figure is NOT CONFIRMED beyond the
"2 points above" wording.

windows-sys 0.61.2, feature `Win32_System_Threading` (already on):
- `windows_sys::Win32::System::Threading::SetThreadPriority` — `System/Threading/mod.rs:333`:
  `link!("kernel32.dll" "system" fn SetThreadPriority(hthread : HANDLE, npriority : THREAD_PRIORITY) -> BOOL);`
- `GetCurrentThread` `:138` `-> HANDLE`; `GetCurrentThreadId` `:139` `-> u32`; `THREAD_PRIORITY = i32` (`:1143`);
  `THREAD_PRIORITY_ABOVE_NORMAL = 1` (`:1144`), `THREAD_PRIORITY_HIGHEST = 2` (`:1146`), `THREAD_PRIORITY_NORMAL = 0` (`:1150`),
  `THREAD_PRIORITY_TIME_CRITICAL = 15` (`:1151`).
- Hooks (feature `Win32_UI_WindowsAndMessaging`): `SetWindowsHookExW` `UI/WindowsAndMessaging/mod.rs:429`
  `(idhook : WINDOWS_HOOK_ID, lpfn : HOOKPROC, hmod : HINSTANCE, dwthreadid : u32) -> HHOOK`; `UnhookWindowsHookEx` `:448`
  `(hhk : HHOOK) -> BOOL`; `CallNextHookEx` `:14`; `GetMessageW` `:186` `(lpmsg : *mut MSG, hwnd : HWND, wmsgfiltermin : u32, wmsgfiltermax : u32) -> BOOL`;
  `PeekMessageW` `:327`; `PostThreadMessageW` `:333` `(idthread : u32, msg : u32, wparam : WPARAM, lparam : LPARAM) -> BOOL`;
  `WH_KEYBOARD_LL = 13i32` (`:3536`). All user32.dll.
- Already in the repo: `hotkey.rs:538-580` (`watch`: hook thread `panic-key-hook`, 256 KiB stack, `GetMessageW` loop,
  signals through an mpsc channel to a second thread `panic-key` that calls `pressed` — matches Microsoft's "dedicated thread
  that passes the work off"); `win_helper.rs:612-641` (the elevated helper's `panic-chord` thread, same shape). Neither sets a
  thread priority; neither calls `UnhookWindowsHookEx` (the loop "ends with the process").

### B.5 Ctrl+Alt+End inside a Remote Desktop client

https://learn.microsoft.com/en-us/windows/win32/termserv/terminal-services-shortcut-keys (read 2026-12-06):
"CTRL+ALT+END — Brings up the **Windows Security** dialog box for the Remote Desktop Session Host (RD Session Host)
(provides the same functionality as pressing CTRL+ALT+DEL on the local computer)." Also: "Keyboard shortcuts and hotkeys will
not work in nested Remote Desktop or RemoteApp sessions."
https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc783425(v=ws.10) (read 2026-12-06):
"CTRL+ALT+BREAK and CTRL+ALT+END are available in all Remote Desktop Connection sessions, even if you choose to apply Windows key
combinations on the remote computer."
- So a person typing Ctrl+Alt+End **into an mstsc window** asks the remote computer for its secure attention screen; the plan's
  assumption is confirmed for the client side.
- Whether an application *inside the remote session* (its LL hook or hotkey) ever receives Ctrl+Alt+End: NOT CONFIRMED (no
  statement). Whether a Tornect host's LL hook on the *client* computer sees the chord before mstsc consumes it while mstsc has
  focus: NOT CONFIRMED.

---

## C. A message box from a GUI-subsystem program before it has a window

### C.1 MessageBoxW

https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-messageboxw (read 2026-12-06):
- `int MessageBoxW([in, optional] HWND hWnd, [in, optional] LPCWSTR lpText, [in, optional] LPCWSTR lpCaption, [in] UINT uType);`
  hWnd: "If this parameter is **NULL**, the message box has no owner window." lpCaption NULL → title "Error".
- MB_OK 0x0 ("This is the default"); MB_ICONERROR = MB_ICONSTOP = MB_ICONHAND 0x10 ("A stop-sign icon").
- MB_APPLMODAL 0x0 (default). **MB_TASKMODAL 0x2000: "Same as MB_APPLMODAL except that all the top-level windows belonging to the
  current thread are disabled if the hWnd parameter is NULL. Use this flag when the calling application or library does not have a
  window handle available but still needs to prevent input to other windows in the calling thread without suspending other threads."**
- MB_SYSTEMMODAL 0x1000: "Same as MB_APPLMODAL except that the message box has the WS_EX_TOPMOST style. Use system-modal message
  boxes to notify the user of serious, potentially damaging errors that require immediate attention (for example, running out of
  memory). This flag has no effect on the user's ability to interact with windows other than those associated with hWnd."
- MB_SETFOREGROUND 0x10000: "The message box becomes the foreground window. Internally, the system calls the SetForegroundWindow
  function for the message box." MB_TOPMOST 0x40000: "created with the WS_EX_TOPMOST window style."
- MB_DEFAULT_DESKTOP_ONLY 0x20000: "If the current input desktop is not the default desktop, MessageBox does not return until the
  user switches to the default desktop." MB_SERVICE_NOTIFICATION 0x200000: shows on the active desktop "even if there is no user
  logged on"; "this flag can produce interactive content on a locked desktop and should therefore be used for only a very limited
  set of scenarios" (not wanted).
- Return: 0 on failure (GetLastError); with only OK, ESC returns IDOK (1).
- DLL User32.dll.
- Documented combination for an owner-less box: **MB_TASKMODAL** (the only flag whose text addresses "no window handle available").
  MB_SETFOREGROUND / MB_TOPMOST are documented individually; Microsoft prescribes no specific owner-less combination beyond that.

Non-interactive session (Session 0 / "Run whether user is logged on or not"):
- Interactive Services, https://learn.microsoft.com/en-us/windows/win32/services/interactive-services (read 2026-12-06):
  "Services cannot directly interact with a user as of Windows Vista." "By default, services use a noninteractive window station
  and cannot interact with the user." "To determine whether a service is running as an interactive service, call the
  **GetProcessWindowStation** function to retrieve a handle to the window station, and the **GetUserObjectInformation** function to
  test whether the window station has the **WSF_VISIBLE** attribute." The MB_SERVICE_NOTIFICATION technique is listed only "for
  Windows Server 2003 and Windows XP".
- Microsoft-authored blog (archived), https://learn.microsoft.com/en-us/archive/blogs/yvesdolc/do-you-still-use-the-messagebox-api-in-your-windows-service
  (read 2026-12-06): "Starting with Windows Vista and above, user interfaces generated by Windows services can't be seen. And even
  worst, your service could be stuck waiting for some user input that the user cannot give as she does not see anything!" ... "change
  the event name ... to "Global\\SimpleService.HelloWithMessageBox" and watch your service freeze…"
- Microsoft AskPerf blog (archived), https://learn.microsoft.com/en-us/archive/blogs/supportingwindows/help-my-scheduled-task-does-not-run
  (read 2026-12-06): with "Run whether user is logged on or not" the task runs "aka Session 0 isolated"; "Session 0 is a
  non-interactive session, therefore you will not see your Action even if you are logged on as the running user account"; "If a
  process/service tries to display a message box, the task will not complete".
- KB 115825 (archived copy, third-party mirror of a Microsoft KB), https://ftp.zx.net.nz/pub/archive/ftp.microsoft.com/MISC/KB/en-us/115/825.HTM
  (read 2026-12-06): service-started applications "run on an invisible window station and desktop"; "There is no way to make these
  invisible desktops visible."
- So a plain MessageBoxW there **does not return** (the caller freezes) — confirmed by Microsoft-authored blogs, not by the
  MessageBoxW reference page. Whether it *eventually* returns (e.g. at logoff/shutdown) is NOT CONFIRMED.
- Guard: `GetProcessWindowStation()` + `GetUserObjectInformationW(hwinsta, UOI_FLAGS, &mut USEROBJECTFLAGS, ...)`, show the box only if
  `flags.dwFlags & WSF_VISIBLE as u32 != 0`. windows-sys: `GetProcessWindowStation` (`System/StationsAndDesktops/mod.rs:25`),
  `UOI_FLAGS` (`:89`), `USEROBJECTFLAGS` (`:97`), `WSF_VISIBLE: i32 = 1i32` (`UI/WindowsAndMessaging/mod.rs:3964`, note `i32` vs
  `dwFlags: u32`). Whether a Session-0 task's window station reports WSF_VISIBLE = 0 is the documented service check; for a task
  process it is NOT CONFIRMED by a page (expected; test).

windows-sys 0.61.2: `windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxW` — `UI/WindowsAndMessaging/mod.rs:292`:
`link!("user32.dll" "system" fn MessageBoxW(hwnd : HWND, lptext : PCWSTR, lpcaption : PCWSTR, utype : MESSAGEBOX_STYLE) -> MESSAGEBOX_RESULT);`
`MESSAGEBOX_STYLE = u32` (`:2185`), `MESSAGEBOX_RESULT = i32` (`:2184`), `MB_OK = 0` (`:1935`), `MB_ICONERROR = 16` (`:1924`),
`MB_SETFOREGROUND = 65536` (`:1942`), `MB_SYSTEMMODAL = 4096` (`:1943`), `MB_TASKMODAL = 8192` (`:1944`), `MB_TOPMOST = 262144`
(`:1945`), `MB_DEFAULT_DESKTOP_ONLY = 131072` (`:1916`), `MB_SERVICE_NOTIFICATION = 2097152` (`:1940`), `IDOK = 1` (`:1749`).
Already in the repo: `crates/tornect-platform/src/win_install.rs:998-1021` `show_message(text, warning)` calls
`MessageBoxW(null_mut(), text, "Tornect", MB_OK | icon | MB_SETFOREGROUND)` with MB_ICONWARNING/MB_ICONINFORMATION (no
MB_TASKMODAL, no visibility guard).

### C.2 Does a GUI-subsystem exe have a console?

- GetConsoleWindow — https://learn.microsoft.com/en-us/windows/console/getconsolewindow (read 2026-12-06): `HWND WINAPI GetConsoleWindow(void);`
  "a handle to the window used by the console associated with the calling process or **NULL** if there is no such associated console."
  Marked "not recommended" (classic console API) but supported. Kernel32.dll.
- AttachConsole — https://learn.microsoft.com/en-us/windows/console/attachconsole (read 2026-12-06): `BOOL WINAPI AttachConsole(_In_ DWORD dwProcessId);`
  ATTACH_PARENT_PROCESS = (DWORD)-1. "If the calling process is already attached to a console, the error code returned is
  **ERROR_ACCESS_DENIED**. If the specified process does not have a console, the error code returned is **ERROR_INVALID_HANDLE**. If the
  specified process does not exist, the error code returned is **ERROR_INVALID_PARAMETER**." "This function is primarily useful to
  applications that were linked with /SUBSYSTEM:WINDOWS ... the standard handles retrieved with GetStdHandle will likely be invalid on
  startup until AttachConsole is called. The exception to this is if the application is launched with handle inheritance by its parent
  process." Kernel32.dll.
- GetStdHandle — https://learn.microsoft.com/en-us/windows/console/getstdhandle (read 2026-12-06): "If the function fails, the return
  value is **INVALID_HANDLE_VALUE**." "If an application does not have associated standard handles, such as a service running on an
  interactive desktop, and has not redirected them, the return value is **NULL**." "Graphical user interface (GUI) applications can be
  started without the standard handles and they will not be automatically filled." "When attaching to a new console, standard handles are
  always replaced with console handles unless STARTF_USESTDHANDLES was specified during process creation. If the existing value of the
  standard handle is NULL, or the existing value of the standard handle looks like a console pseudohandle, the handle is replaced with a
  console handle." "Disambiguating the type between console, pipe, file, and others can be performed with GetFileType." Kernel32.dll.
- GetFileType — https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfiletype (read 2026-12-06): FILE_TYPE_CHAR 2
  ("typically an LPT device or a console"), FILE_TYPE_DISK 1, FILE_TYPE_PIPE 3 ("a socket, a named pipe, or an anonymous pipe"),
  FILE_TYPE_REMOTE 0x8000 "Unused", FILE_TYPE_UNKNOWN 0 ("unknown, or the function failed" — GetLastError NO_ERROR means a genuine
  unknown). Kernel32.dll.
- windows-sys 0.61.2: `System/Console/mod.rs:4` `AttachConsole(dwprocessid : u32) -> BOOL`; `:16` `FreeConsole() -> BOOL`; `:47`
  `GetConsoleWindow() -> HWND`; `:53` `GetStdHandle(nstdhandle : STD_HANDLE) -> HANDLE`; `ATTACH_PARENT_PROCESS: u32 = 4294967295u32`
  (`:98`); `STD_ERROR_HANDLE: STD_HANDLE = 4294967284u32` (`:424`); all kernel32, feature `Win32_System_Console`.
  `Storage/FileSystem/mod.rs:190` `GetFileType(hfile : HANDLE) -> FILE_TYPE`, `FILE_TYPE = u32` (`:1860`), `FILE_TYPE_CHAR = 2`
  (`:1861`), `DISK = 1` (`:1862`), `PIPE = 3` (`:1863`), `UNKNOWN = 0` (`:1865`); feature `Win32_Storage_FileSystem`.
  `Foundation/mod.rs`: `ERROR_ACCESS_DENIED = 5u32` (`:1008`), `ERROR_INVALID_HANDLE = 6u32` (`:2756`), `ERROR_INVALID_PARAMETER = 87u32`
  (`:2803`), `INVALID_HANDLE_VALUE: HANDLE = -1i32 as _` (`:5291`), `GetLastError` (`:6`, kernel32).

How the repo decides today:
- `apps/tornect/src/main.rs:16`: `#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]` (comment lines 12-15).
- `apps/tornect/src/main.rs:709-715`: on Windows, **only when there are command-line arguments** (`std::env::args_os().len() > 1`), it
  calls `tornect_platform::attach_parent_console()`; with no arguments (the window) no console is attached.
- `crates/tornect-platform/src/lib.rs:106-107` → `crates/tornect-platform/src/win.rs:50-65` `attach_parent_console()`: reads
  `GetStdHandle(STD_OUTPUT_HANDLE)`; if it is non-null and not INVALID_HANDLE_VALUE (a redirected/inherited stdout) it returns;
  otherwise calls `AttachConsole(ATTACH_PARENT_PROCESS)` and **ignores the result**. It looks at stdout only, not stderr.
- `crates/tornect-platform/src/win_install.rs:990-996` `has_output()`: the same stdout-handle test.
- No `FreeConsole` / `GetConsoleWindow` / `GetFileType` call exists in `crates/tornect-platform/src` or `apps/tornect/src` (grep).
- Consequence for a start-up error path: after `attach_parent_console()`, "there is somewhere to print" = stderr handle non-null and
  not INVALID_HANDLE_VALUE (re-read `GetStdHandle(STD_ERROR_HANDLE)` after the attach, since attaching replaces NULL handles with console
  handles per the GetStdHandle page); a double-clicked window start (no args, nothing attached, GUI app with no inherited handles) gets
  NULL → show the message box.

### C.3 Text length, newlines

- MessageBoxW page: "If the string consists of more than one line, you can separate the lines using a carriage return and/or linefeed
  character between each line." Two U+200F at the start switch to RTL reading order.
- Maximum length: **NOT CONFIRMED** — the reference page gives none; the only Microsoft figure found (1,023 characters) is for VBScript
  `MsgBox` (https://devblogs.microsoft.com/scripting/how-can-i-display-more-than-1023-characters-in-a-custom-message-box/, search result
  only, not fetched), not for the Win32 API. Treatment of other control characters (TAB, NUL inside) NOT CONFIRMED (a NUL terminates the
  PCWSTR by definition of a NUL-terminated string).

---

## D. Contradictions with the plan's assumptions

1. **"A disconnected RDP session has no input desktop, so OpenInputDesktop fails"** — **contradicted** by the OpenInputDesktop page:
   "If the calling process is running in a disconnected session, the function returns a handle to the desktop that becomes active when the
   user restores the connection." Code must not use OpenInputDesktop failure (or `secure_desktop_shown()`) as the disconnect signal; use
   `WTSQuerySessionInformationW(..., WTSConnectState, ...) == WTSDisconnected`.
2. **"... screen capture ... cannot work until someone reconnects"** — **confirmed for DXGI Desktop Duplication only**
   (`DXGI_ERROR_SESSION_DISCONNECTED`). For GDI BitBlt, Windows.Graphics.Capture and **SendInput**: NOT CONFIRMED either way.
3. **"... or the session is moved to the console"** — the `tscon ... /dest:console` mechanism is **not documented** by Microsoft's tscon
   page, which says "You can't connect to the console session."; NOT CONFIRMED.
4. **"A remote session whose client window is minimised stops being drawn"** — Microsoft confirms only that the client sends a Suppress
   Output PDU that turns off display updates *to the client*; the effect on in-session capture ("GUI-less mode") is third-party only.
5. **"Inside an RDP client the chord Ctrl+Alt+End is taken by the client"** — **confirmed**: it is mapped to the remote computer's
   Ctrl+Alt+Del equivalent and is available in all RDC sessions. Whether the in-session app can also see it: NOT CONFIRMED.
6. Additional nuance: **WTSDisconnected is not RDP-specific** — Microsoft's own description includes "when the user has chosen to exit to
   the lock screen" (a fast-user-switched console session). Wording such as "the Remote Desktop client disconnected" must be gated on
   WTSClientProtocolType == 2 (or SM_REMOTESESSION), not on WTSDisconnected alone.

---

## What the code may rely on (confirmed facts only)

All paths are `windows_sys::Win32::...` in **windows-sys =0.61.2** with the features the workspace already enables; **no feature to add**.

1. Session id of this process: `System::RemoteDesktop::ProcessIdToSessionId(GetCurrentProcessId(), &mut id) -> BOOL` (kernel32;
   nonzero = ok). Console session id: `System::RemoteDesktop::WTSGetActiveConsoleSessionId() -> u32` (kernel32); `0xFFFF_FFFF` = no
   session attached to the console right now (transient) — treat as "unknown", never as a session id.
2. "This session is on the physical console" ⇔ the two ids are equal. Not equal does not mean RDP.
3. "This session is a Remote Desktop client session" — `UI::WindowsAndMessaging::GetSystemMetrics(SM_REMOTESESSION) != 0` (user32),
   **plus** Microsoft's RemoteFX check: if 0, read DWORD `GlassSessionId` under `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server`
   (advapi32 `System::Registry::RegGetValueW` with `RRF_RT_REG_DWORD`) and treat the session as remote when the value exists and differs from
   this session's id. Or, with wtsapi32: `WTSClientProtocolType` USHORT `2` = RDP, `0` = console.
4. "A client is connected or not" needs wtsapi32: `System::RemoteDesktop::WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE,
   WTS_CURRENT_SESSION, WTSConnectState, &mut buf: PWSTR, &mut bytes: u32) -> BOOL`; read the value as `WTS_CONNECTSTATE_CLASS` (i32)
   from `buf` (check `bytes >= 4`); `WTSActive (0)` = connected and signed in, `WTSDisconnected (4)` = signed in, no client. **Always**
   `WTSFreeMemory(buf.cast())` after a successful call. If the call fails (e.g. RDS not running), fall back to rule 1-2.
   Either take wtsapi32.dll as a new load-time import (dist.rs's gate accepts it; update the KnownDLLs comment in `.cargo/config.toml`
   if it is not a KnownDLL — NOT CONFIRMED), or load it at run time with the existing `SystemModule::load("wtsapi32.dll")` +
   `export(c"WTSQuerySessionInformationW")`/`export(c"WTSFreeMemory")` pattern (Microsoft's "Run-time linking to Wtsapi32.dll").
5. Never infer "disconnected" from `OpenInputDesktop` returning NULL: in a disconnected session it returns a handle.
6. In the DXGI capture path, `DuplicateOutput` → `DXGI_ERROR_SESSION_DISCONNECTED` (HRESULT `0x887A0028u32 as i32`) means "disconnected,
   retry after reconnect"; `E_ACCESSDENIED` means e.g. the secure desktop; `AcquireNextFrame` → `DXGI_ERROR_ACCESS_LOST` (0x887A0026) means
   release and recreate the duplication.
7. The Winlogon desktop (Ctrl+Alt+Del, UAC; logon) cannot be opened by ordinary processes; WinSta0's desktops are named `Default`,
   `ScreenSaver`, `Winlogon`. `GetUserObjectInformationW(h, UOI_NAME, buf, bytes, &mut needed)` returns FALSE without copying if
   `needed > bytes`.
8. Hot key: `UI::Input::KeyboardAndMouse::RegisterHotKey(null_mut(), id /*0..=0xBFFF*/, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT,
   u32::from(VK_END)) -> BOOL` on a thread that then runs `GetMessageW(&mut msg, null_mut(), 0, 0)`; the press arrives as
   `msg.message == WM_HOTKEY` (0x0312) with `msg.wParam == id`. Failure with `GetLastError() == ERROR_HOTKEY_ALREADY_REGISTERED` (1409)
   means another program holds the chord. Unregister with `UnregisterHotKey(null_mut(), id)` **from the same thread**. Do not use MOD_WIN
   chords or F12. (Decision M1-144 registers the panic chord with MOD_WIN added as well, against this advice and on
   purpose: see there. It also drops MOD_NOREPEAT.)
9. Low-level hook: install with `SetWindowsHookExW(WH_KEYBOARD_LL, Some(proc), GetModuleHandleW(null()), 0)` on a dedicated thread that
   does nothing but pump `GetMessageW`; the procedure must return well under 1000 ms (Windows 10 1709+ cap) or Windows **silently removes**
   the hook with no notification; hand work to another thread (already done in `hotkey.rs`). Always `CallNextHookEx` unless deliberately
   eating the key. `KBDLLHOOKSTRUCT.flags & LLKHF_INJECTED (0x10)` marks injected events. Do not read the processed key's own state with
   `GetAsyncKeyState` inside the hook (it is updated after the hook).
10. Hook-thread priority: `System::Threading::SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST) -> BOOL` (kernel32) — HIGHEST
    keeps a normal-class process at "2 points above", TIME_CRITICAL (15) exceeds Microsoft's "above 11 interferes with the OS" warning.
    Failure is non-fatal (on Vista/2008 it may silently not apply at start-up).
11. Message box with no window: `UI::WindowsAndMessaging::MessageBoxW(null_mut(), text.as_ptr(), caption.as_ptr(), MB_OK | MB_ICONERROR |
    MB_TASKMODAL | MB_SETFOREGROUND)` — MB_TASKMODAL is the flag Microsoft documents for "no window handle available"; MB_SETFOREGROUND makes
    it the foreground window. Do **not** use MB_SERVICE_NOTIFICATION. Lines are separated with `\r\n` or `\n`.
12. Before calling it, check the window station is visible: `GetProcessWindowStation()` + `GetUserObjectInformationW(hwinsta, UOI_FLAGS,
    &mut USEROBJECTFLAGS, size_of, &mut needed)` and require `dwFlags & (WSF_VISIBLE as u32) != 0`; otherwise (Session 0, a task that runs
    "whether user is logged on or not") a MessageBox freezes the process — write the error to the log instead.
13. Console detection in the GUI-subsystem exe: `GetStdHandle(STD_ERROR_HANDLE)` NULL ⇒ no handle (GUI start with no inheritance);
    `INVALID_HANDLE_VALUE` ⇒ failure; otherwise usable (classify with `GetFileType`: CHAR = console, PIPE, DISK). `AttachConsole(ATTACH_PARENT_PROCESS)`
    fails with ERROR_ACCESS_DENIED (already attached), ERROR_INVALID_HANDLE (parent has no console), ERROR_INVALID_PARAMETER (no parent).
    `GetConsoleWindow()` NULL ⇔ no console attached. After a successful attach, NULL standard handles are replaced with console handles, so
    re-read them.

## Open questions for the NEEDS-DEVICE(windows) test

Machine: Windows 10 22H2 and Windows 11 24H2, a local admin account and a second machine with mstsc. Build a probe exe with the calls above
that logs every return value + `GetLastError()` once a second to a file.

1. Disconnected RDP session: RDP in, start the probe, close the mstsc window (disconnect, do not sign out). Record: `SM_REMOTESESSION`,
   `ProcessIdToSessionId` vs `WTSGetActiveConsoleSessionId`, `WTSConnectState` (expect 4), `WTSClientProtocolType`, `WTSIsRemoteSession`,
   `OpenInputDesktop(0,0,DESKTOP_READOBJECTS)` (expect non-NULL) and its `UOI_NAME`, `UOI_IO` of `GetThreadDesktop(GetCurrentThreadId())`,
   GDI `BitBlt` of the screen DC (all-black?), DXGI `DuplicateOutput` (expect 0x887A0028), WGC `CreateForMonitor` + a frame,
   `SendInput` of one mouse move (return value; does `GetCursorPos` change?).
2. Same with the session reconnected; and with a fast-user-switched console session (Win+L → "switch user"), to see WTSDisconnected
   with protocol type 0.
3. Minimised mstsc (default client registry): probe inside the session records BitBlt/DXGI/WGC frames for 30 s while minimised; repeat
   with client DWORD `HKCU\Software\Microsoft\Terminal Server Client\RemoteDesktop_SuppressWhenMinimized = 2`.
4. While RDP-connected to the console user's session: value of `WTSGetActiveConsoleSessionId()` (0xFFFFFFFF? a new logon-screen session id?).
5. `tscon <id> /dest:console` from an elevated and from a non-elevated prompt inside the RDP session: exit code, does the session appear
   on the physical monitor, does `WTSConnectState` become 0 with protocol type 0.
6. Secure desktop: with UAC prompt / Ctrl+Alt+Del / lock screen up, `OpenInputDesktop` result + `GetLastError()` (expect 5?) from a
   non-elevated and from an elevated process; `OpenDesktopW("Winlogon", ...)` likewise; `UOI_IO` of the own desktop.
7. Hot key: `RegisterHotKey(NULL, 1, MOD_CONTROL|MOD_ALT|MOD_NOREPEAT, VK_END)` result on a clean machine and with another program
   holding the chord (expect 1409). Does WM_HOTKEY arrive (a) with Notepad focused, (b) with an elevated `regedit` focused (non-elevated
   registrant), (c) for `SendInput`-injected Ctrl+Alt+End, (d) when a WH_KEYBOARD_LL hook in the same or another process returns 1 for
   VK_END, and in which order the hook and WM_HOTKEY are seen.
8. Non-elevated WH_KEYBOARD_LL hook: does it see keys while elevated `regedit` has focus?
9. Ctrl+Alt+End typed into mstsc: does a hook / hot key in the remote session see anything; does a hook on the client machine see it.
10. LL hook removal: a hook procedure that sleeps 1500 ms once; is it called afterwards (expect not, Windows 7+); does
    `LowLevelHooksTimeout` exist in `HKCU\Control Panel\Desktop`.
11. MessageBox from a task registered with "Run whether user is logged on or not": `GetUserObjectInformationW(UOI_FLAGS)` → WSF_VISIBLE
    value; confirm the guard skips the box and the process exits.
12. MessageBoxW with a 10,000-character text and with embedded `\t`: does it show, truncate, or fail.
13. `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`: is `wtsapi32` listed (decides whether `.cargo/config.toml`'s
    DependentLoadFlags comment must name it if it becomes a load-time import); and `objdump -p tornect.exe` of the current release to list
    the 34 imported DLLs by name.
