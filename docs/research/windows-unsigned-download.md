# What Windows shows a tester who starts an unsigned program from a downloaded zip

Research note, read on **2026-12-06** (every source below was fetched on that date unless stated
otherwise). Scope: an unsigned x86_64 GUI program (`tornect.exe`) and an unsigned console helper
(`lyrebird.exe`) that it starts with `CreateProcess`, shipped in a zip from GitHub Releases, opened
on Windows 10 22H2 or Windows 11 24H2/25H2 by someone who is not a Windows administrator.

Source classes: **[MS-Learn]** / **[MS-Support]** = official Microsoft documentation;
**[MS-Blog]** = blog written by Microsoft (Windows Insider blog, Old New Thing, Tech Community);
**[MS-employee personal]** = personal blog of a Microsoft employee (Eric Lawrence, who states his
words are his own); **[3rd]** = third party. "NOT CONFIRMED" means no Microsoft source said it.

Local fact checked on the build VM (2026-12-06): `lyrebird.exe` from
`tor-expert-bundle-windows-x86_64-16.0.3.tar.gz` (tarball sha256 `b70cabe2…a9f1`, member sha256
`a4db7e0d…417c`, both matching `packaging/pt/SOURCES.md`) is a PE32+ console program
(subsystem 3) whose security directory (IMAGE_DIRECTORY_ENTRY_SECURITY) has offset 0 and size 0:
**it carries no Authenticode signature**. The same holds for `tor.exe` in that bundle. Both
`tornect.exe` and `lyrebird.exe` are therefore unsigned.

## Summary table

| # | Fact | Status | Source |
|---|------|--------|--------|
| A1a | Windows adds the Mark of the Web (MOTW) to downloads from the Internet zone; it is the `Zone.Identifier` alternate data stream, ZoneId 3 = Internet | CONFIRMED | [MS-Learn] Office macros page; [MS-Learn] Unblock-File |
| A1b | Edge sets MOTW on files from the Internet zone | CONFIRMED | [MS-Learn] Office macros page |
| A1c | Chrome sets it | CONFIRMED (Microsoft blog) | [MS-Blog] Defender ATP hunting tip |
| A1d | Firefox sets it | NOT CONFIRMED by Microsoft; [MS-employee personal] says yes | textslashplain 2016 post |
| A1e | MOTW exists only on NTFS, not FAT32 | CONFIRMED | [MS-Learn] Office macros page |
| A1f | Explorer propagates the mark to files it extracts from a marked zip ("Extract all") | CONFIRMED in Microsoft blogs, not in Learn reference docs | [MS-Blog] Old New Thing 2011; [MS-Blog] Defender ATP hunting tip; [MS-employee personal] |
| A1g | `Expand-Archive` propagates the mark | NOT CONFIRMED (no source found either way) | — |
| A1h | `tar -xf` (Windows bsdtar) propagates the mark | NOT CONFIRMED (no source found either way) | — |
| A1i | 7-Zip propagates only when "Propagate Zone.Id stream" / `-snz` is set; off by default | Option CONFIRMED by 7-Zip's own history; "off by default" [3rd] only | 7-zip.org history.txt; SANS ISC |
| A2a | Unsigned file: SmartScreen shows "Windows protected your PC"; the user must choose "Run anyway" | CONFIRMED | [MS-Learn] SmartScreen reputation for developers |
| A2b | "Run anyway" is reached through "More info" | NOT CONFIRMED in Microsoft docs; [MS-employee personal] says so | textslashplain 2023 |
| A2c | Exact body text ("Microsoft Defender SmartScreen prevented an unrecognized app from starting…") | NOT CONFIRMED (only Q&A threads) | — |
| A2d | Policy can remove the bypass ("Warn and prevent bypass", `PreventOverrideForFilesInShell`) | CONFIRMED | [MS-Learn] SmartScreen available settings; [MS-Learn] SmartScreen reputation |
| A2e | Unsigned files restart at zero reputation with every new version | CONFIRMED | [MS-Learn] SmartScreen reputation |
| A2f | Check once per file vs every start | NOT CONFIRMED | — |
| A2g | Same dialog title on Windows 10 and 11 | NOT CONFIRMED per version (the Learn page names no version) | — |
| A3a | Properties > General > Unblock and `Unblock-File` remove the mark; they do the same thing | CONFIRMED | [MS-Learn] Unblock-File; [MS-Learn] Office macros page |
| A3b | Unblocking the zip before extracting leaves the extracted files unmarked | NOT CONFIRMED as a statement; follows from A1f (propagation copies the archive's mark) | inference |
| A4a | SmartScreen AppRep is wired into `ShellExecuteEx`, not `CreateProcess`; a marked child started with `CreateProcess` gets no SmartScreen prompt | NOT CONFIRMED by Microsoft documentation; [MS-employee personal] says so | textslashplain 2023 |
| A4b | SmartScreen protects against files from the internet, not network shares | CONFIRMED | [MS-Learn] SmartScreen overview |
| B1a | Smart App Control (SAC) blocks unknown unsigned code; modes Evaluation / On / Off; Windows 11 only | CONFIRMED | [MS-Learn] SAC overview; [MS-Support] SAC FAQ; [MS-Support] App & browser control |
| B1b | "There is currently no way to bypass Smart App Control protection for individual apps." | CONFIRMED | [MS-Support] SAC FAQ; [MS-Support] What is SAC |
| B1c | SAC applies to all executables, not only downloaded ones | CONFIRMED | [MS-Learn] SmartScreen reputation (Tip) |
| B1d | When SAC is on, SmartScreen AppRep is off as redundant | [MS-Learn] says SAC "may supersede"; "disabled" only [MS-employee personal] | both |
| B1e | Exact dialog text when SAC blocks an `.exe` | NOT CONFIRMED (only third-party sites) | — |
| B1f | "Smart App Control has blocked part of this app" when an app loads an unsigned driver, app or file | CONFIRMED | [MS-Support] that page |
| B1g | Clean-install-only availability "on new Windows 11 installs" | CONFIRMED for older builds; superseded on newer ones (B2) | [MS-Support] App & browser control |
| B1h | "22H2 and later" as the first version | NOT CONFIRMED (no Microsoft page read names 22H2) | — |
| B2a | Turning SAC off used to be one-way (back only by reset/reinstall) | CONFIRMED for evaluation mode; current FAQ says re-enabling no longer needs a clean install | [MS-Support] App & browser control; [MS-Support] SAC FAQ |
| B2b | On/off without a clean install shipped: announced in KB5074105 (Jan 2026), pulled from docs 2026-02-11, "now beginning to roll out" in KB5079391 (builds 26100.8116 / 26200.8116, 2026-03-26) | CONFIRMED (gradual rollout; exact device coverage NOT CONFIRMED) | [MS-Support] KB5074105, KB5079391; [MS-Blog] Insider blog |
| B2c | Still one-way if optional diagnostic data was off: "you'll need to reset this PC, or reinstall Windows" | CONFIRMED | [MS-Support] SAC FAQ |
| B3a | SAC still applies after `Unblock-File` | CONFIRMED (SAC checks "all executable files, not just those downloaded") | [MS-Learn] SmartScreen reputation |
| B3b | SAC checks a child executable an allowed app starts | CONFIRMED in substance: an app loading an improperly signed "app or other file" is blocked; the rest of the app may run | [MS-Support] "blocked part of this app"; [MS-employee personal] |
| C1a | First time an app without an allow rule listens/communicates, a dialog asks to allow or block | CONFIRMED | [MS-Learn] Windows Firewall rules |
| C1b | Admin who answers No or cancels → block rules (typically one TCP + one UDP) | CONFIRMED | [MS-Learn] Windows Firewall rules |
| C1c | Non-admin → block rules "No matter what he clicks" | CONFIRMED | [MS-Learn] Windows Firewall rules |
| C1d | Once rules exist the prompt does not come back until they are deleted | CONFIRMED | [MS-Learn] Windows Firewall rules |
| C1e | Change later: Windows Security > Firewall & network protection > Allow an app through firewall > Change settings (may need admin) | CONFIRMED | [MS-Support] Risks of allowing apps |
| C1f | Dialog title/text ("Windows Security Alert", "…has blocked some features of this app", "Allow access") and the newer Windows 11 "Do you want to allow public and private networks to access this app?" | NOT CONFIRMED (only Q&A threads and third-party sites) | — |
| C2a | Notification is raised "when an application is blocked from listening on a port" | CONFIRMED | [MS-Learn] Firewall CSP |
| C2b | Inbound default: "block all incoming traffic, unless solicited or matching a rule"; replies in an authorised UDP flow are permitted | CONFIRMED | [MS-Learn] Windows Firewall; [MS-Learn] ALE stateful filtering |
| C2c | A UDP flow is per remote (address, port); 60 s idle timeout by default | CONFIRMED | [MS-Learn] ALE stateful filtering |
| C2d | Whether a UDP `bind` that only receives replies raises the prompt | NOT CONFIRMED | — |
| C3 | Application rules use the program's full path (no wildcards) | CONFIRMED; that a copy in a new folder is asked again is an inference | [MS-Learn] Windows Firewall rules |
| D1a | Windows 11 default sleep when plugged in: Modern Standby 10 → 5 min, S3 30 → 15 min (newer defaults) | CONFIRMED (no version named) | [MS-Support] Power settings in Windows 11 |
| D1b | Windows 10 default sleep minutes | NOT CONFIRMED | — |
| D1c | Settings path: Start > Settings > System > Power & battery > Screen, sleep, & hibernate timeouts (Windows 11) | CONFIRMED | [MS-Support] |
| D1d | `powercfg /change standby-timeout-ac <minutes>` | CONFIRMED syntax; "0 = never" NOT CONFIRMED on that page | [MS-Learn] powercfg |
| D1e | In Modern Standby, network devices drop to a low-power mode; desktop apps resume only after screen-on | CONFIRMED | [MS-Learn] Modern Standby |
| D2 | `SetThreadExecutionState` "cannot be used to prevent the user from putting the computer to sleep"; "does not stop the screen saver" | CONFIRMED | [MS-Learn] SetThreadExecutionState |
| D2b | Machine inactivity limit policy locks the session also "when the display turns off because of power settings" | CONFIRMED | [MS-Learn] Interactive logon: Machine inactivity limit |
| D3a | Locked workstation shows a secure desktop; applications cannot access the Winlogon desktop | CONFIRMED (Winlogon States page is GINA-era) | [MS-Learn] Desktops; [MS-Learn] Winlogon States |
| D3b | What a GDI capture returns while the session is locked | NOT CONFIRMED | — |
| E1 | S mode: only Store apps; switching out is one-way | CONFIRMED | [MS-Support] S mode FAQ |
| E2 | Windows 11 on Arm emulates x64; Windows 10 on Arm only x86 | CONFIRMED | [MS-Learn] How emulation works on Arm |
| E3 | Controlled folder access is off by default; when on, it protects Documents, Pictures, Videos, Music, Favorites (not Downloads, not AppData) | CONFIRMED | [MS-Learn] Controlled folder access |
| E4 | "This app has been blocked by your system administrator" (AppLocker) | Text CONFIRMED only for Store apps on Windows 8; for a desktop `.exe` on 10/11 NOT CONFIRMED | [MS-Learn] troubleshoot KB 2750770 |
| E5 | Windows 10 reached end of support on 2025-10-14; 22H2 is the final version | CONFIRMED | [MS-Learn] Lifecycle |

---

## A. Mark of the Web and SmartScreen

### A1. What marks the zip, and what extraction does with the mark

- **What the mark is.** [MS-Learn] *Unblock-File* (PowerShell 7.6 reference, ms.date 2022-12-12,
  updated 2026-06-16), https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/unblock-file :
  "Internally, the `Unblock-File` cmdlet removes the **Zone.Identifier** alternate data stream,
  which has a value of `3` to indicate that it was downloaded from the internet."
- **Who adds it.** [MS-Learn] *Macros from the internet are blocked by default in Office*
  (ms.date 2026-07-17), https://learn.microsoft.com/en-us/microsoft-365-apps/security/internet-macros-blocked :
  "Mark of the Web is added by Windows to files from an untrusted location, such as the internet or
  Restricted Zone. For example, browser downloads or email attachments." — "Mark of the Web only
  applies to files saved on an NTFS file system, not files saved to FAT32 formatted devices." —
  "Microsoft Edge sets Mark of the Web on a file if it's from the Internet zone." — "By default,
  Mark of the Web is added to files only from the **Internet** or **Restricted sites** zones." — the
  page also gives the check `notepad {name of file}:Zone.Identifier` and the ZoneId list
  (0 My Computer … 3 Internet, 4 Restricted sites).
- **Chrome.** [MS-Blog] Tech Community, *Hunting tip of the month: Browser downloads* (Tomer Alpert,
  2018-07-31, updated 2021-06-16),
  https://techcommunity.microsoft.com/blog/microsoftdefenderatpblog/hunting-tip-of-the-month-browser-downloads/220454 :
  Microsoft "has enabled Edge to set this information," and "Google has updated the Chrome browser
  accordingly."
- **Firefox.** No Microsoft page found. [MS-employee personal] Eric Lawrence, *Downloads and the
  Mark-of-the-Web* (2016-04-04, last updated 2026-09-01),
  https://textslashplain.com/2016/04/04/downloads-and-the-mark-of-the-web/ : "Firefox writes the
  Alternate Data Stream [directly]" and "as of February 2021, it too includes the URL information".
- **Explorer "Extract all".** No Learn reference page states it. Microsoft-written blogs do:
  - [MS-Blog] Raymond Chen, *Why don't the file timestamps on an extracted file match the ones
    stored in the ZIP file?* (2011-05-04), https://devblogs.microsoft.com/oldnewthing/20110504-00/?p=10743 :
    "a zone identifier is being applied to the extracted file" (the ZIP came from an untrusted
    source); the post names the policy "Do not preserve zone information in file attachments" (Administrative Templates > Windows Components > Attachment Manager). The post does not name the extractor explicitly.
  - [MS-Blog] Defender ATP hunting tip (above): "When explorer.exe copies files with this
    information, it sets this information for the new copies as well." It lists unzipping among the
    events that set it, and "many file compression apps use the path of the archive as the
    FileOriginReferrerUrl of the extracted files."
  - [MS-employee personal] Lawrence 2016 (above): "Windows Explorer gets this right"; "many
    command-line extractors don't propagate MotW to extracted files".
- **`Expand-Archive`**: NOT CONFIRMED. Searched Microsoft Learn, the Unblock-File page, SANS ISC,
  textslashplain; none states the behaviour.
- **`tar -xf` (Windows' bsdtar)**: NOT CONFIRMED. No source found.
- **7-Zip**: 7-Zip's own change log, https://www.7-zip.org/history.txt (read 2026-12-06; latest entry
  26.06, 2026-11-06), version 22.00 (2022-06-15): "New -snz switch to propagate Zone.Identifier
  stream to extracted files (Windows)." and "New option "Propagate Zone.Id stream" in
  Tools/Options/7-Zip menu." The default is not stated there. [3rd] SANS ISC, *7-Zip & MoW*
  (Didier Stevens, 2022-07), https://isc.sans.edu/diary/28810 : "This is not done by default, it
  has to be configured." Whether the default changed in later 7-Zip versions: NOT CONFIRMED.

### A2. SmartScreen's prompt for an unsigned file

- [MS-Learn] *SmartScreen reputation for Windows app developers* (ms.date 2026-05-04, updated
  2026-08-17), https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation ,
  table row **No signature**: "Warning — "Windows protected your PC"; User must choose "Run anyway"
  before the app can run. Enterprise policy can prevent continuation entirely."
  - "When a file is not signed, SmartScreen reputation must build for each new version of your
    files, starting with zero reputation."
  - "There is no exact threshold, but it can take several weeks and hundreds of clean installs from
    a wide audience."
  - "Communicate with early adopters — for new apps, let beta users know they may see a SmartScreen
    prompt on first download, and that they should only proceed after verifying the publisher and
    confirming they trust the download source"
  - Tip: "On Windows 11 devices, the Smart App Control feature may supersede SmartScreen Application
    Reputation. Smart App Control will block execution of unsigned files unless the file has a
    positive reputation. Smart App Control signature checks apply to all executable files, not just
    those downloaded from the Internet."
- **"More info"**: not on any Microsoft documentation page read. [MS-employee personal] Lawrence,
  *SmartScreen Application Reputation, with Pictures* (2023-08-23, updated 2026-09-08),
  https://textslashplain.com/2023/08/23/smartscreen-application-reputation-in-pictures : the user
  may "click through" the warning by clicking "More Info" and then click "Run anyway."
- **Exact body text** ("Microsoft Defender SmartScreen prevented an unrecognized app from
  starting. Running this app might put your PC at risk.") and the **"Don't run"** button:
  NOT CONFIRMED — appears only in Microsoft Q&A threads (community) and third-party guides.
- **Windows 10 vs Windows 11**: the Learn page names no version; NOT CONFIRMED that the title is
  identical on both (the SmartScreen overview says it "is integrated into the Windows 10 operating
  system" and that Windows 11 has the enhancements "built in and enabled").
- **Once per file or every start**: NOT CONFIRMED. No Microsoft page read says whether "Run anyway"
  changes or removes the Zone.Identifier, nor whether SmartScreen asks again on the next start.
- **Policy removes "Run anyway"**: [MS-Learn] *Available Microsoft Defender SmartScreen settings*
  (ms.date 2026-05-27), https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-smartscreen/available-settings :
  "When enabling this feature, you must pick whether users may choose to ignore warnings and run an
  unknown or malicious program." Recommended: "**Enable with the Warn and prevent bypass option.**
  Stops users from ignoring warning messages about malicious files downloaded from the Internet."
  MDM: "SmartScreen/PreventOverrideForFilesInShell … Stops users from ignoring warning messages
  about malicious files downloaded from the Internet." And: "By default, Microsoft Defender
  SmartScreen allows users to bypass warnings".
- **Scope**: [MS-Learn] *Microsoft Defender SmartScreen* (ms.date 2026-11-03),
  https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-smartscreen/ :
  "It checks any files an app (including 3rd-party browsers and email clients) that attempts to
  download and run." — "SmartScreen protects against malicious files from the internet. It doesn't
  protect against malicious files on internal locations or network shares".
- **Browser download warning** (Edge "isn't commonly downloaded" / "Keep anyway"; Chrome's own
  download warning): NOT CONFIRMED in Microsoft documentation (Q&A threads only). The Edge policy
  "Prevent bypassing of Microsoft Defender SmartScreen warnings about downloads" exists ([MS-Learn]
  available settings), which shows Edge has a download-time SmartScreen warning, but its texts are
  not documented on the pages read.

### A3. Removing the mark deliberately

- [MS-Learn] Office macros page: "right-click on the file, choose **Properties**, and then select
  the **Unblock** checkbox on the **General** tab." — "Using the cmdlet does the same thing as
  selecting the **Unblock** checkbox on the **General** tab of the **Properties** dialog for the
  file."
- [MS-Learn] Unblock-File: "`Unblock-File` performs the same operation as the **Unblock** button on
  the **Properties** dialog box in File Explorer." — "If you use the `Unblock-File` cmdlet on a file
  that is not blocked, the command has no effect". Example 2 shows `dir C:\Downloads\*PowerShell* | Unblock-File`.
  The cmdlet "was introduced in Windows PowerShell 3.0", so it is present on Windows 10 and 11.
- **Unblock the zip first → extracted files unmarked**: NOT CONFIRMED as a Microsoft statement. It
  follows from A1f (Explorer copies the archive's mark to the extracted files; an archive without a
  mark has nothing to copy), but no page says it in so many words.

### A4. A child executable started with CreateProcess

- NOT CONFIRMED by Microsoft documentation. [MS-employee personal] Lawrence 2023 (above): the
  prompts "are integrated into the ShellExecuteEx API, and not into other APIs like CreateProcess",
  and MotW-tagged files "does NOT trigger security prompts or SmartScreen Web Service checks" when
  the invoker doesn't call ShellExecute; CreateProcess is "the launch mechanism used by cmd.exe and
  PowerShell". Lawrence, *Best Practices for SmartScreen AppRep* (2024-11-15, updated 2026-09-24),
  https://textslashplain.com/2024/11/15/best-practices-for-smartscreen-apprep/ : "SmartScreen only
  checks the reputation of the main file that the user executes."
- So, by those (non-official) statements: `lyrebird.exe` started by `tornect.exe` with
  CreateProcess gets **no SmartScreen dialog** even if marked. This is not the case for Smart App
  Control (B3).
- Corollary NOT CONFIRMED: a user who starts `tornect.exe` from `cmd` (`start /wait tornect.exe …`)
  — `start` uses ShellExecute per common knowledge, but no Microsoft source was read for that.

## B. Smart App Control (Windows 11)

### B1. What it is and what it does to an unsigned program

- [MS-Learn] *Smart App Control* (developer overview, ms.date 2026-09-30),
  https://learn.microsoft.com/en-us/windows/apps/develop/smart-app-control/overview : "If the app
  intelligence service is unable to make a prediction, then Smart App Control will still allow an
  app to run if it is signed with a certificate issued by a certificate authority (CA) within the
  Trusted Root Program." — "Malware, Potentially Unwanted Apps (PUA), and unknown, unsigned code are
  blocked by default." — "In *enforcement mode* … Apps cannot be run unless they are recognized by
  Microsoft's app intelligence services, or they are signed with a trusted certificate."
  - How to check: "Go to **Settings** > **Windows Security** > **App and Browser Control**. If
    Smart App Control is installed on your system, you will see a section called **Smart App
    Control**" — "If **On** is selected … enforcement mode. If **Evaluation** is selected …
    evaluation mode. If **Off** is selected, Smart App Control is not running on this device."
  - Evaluation: "If we detect that you're one of those users, we'll automatically turn Smart App
    Control off".
- [MS-Support] *Smart App Control Frequently Asked Questions* (Applies to Windows 11; no date
  shown), https://support.microsoft.com/en-us/windows/security/threat-malware-protection/smart-app-control-frequently-asked-questions :
  unsigned → "Smart App Control will consider it untrusted and block it for your protection." —
  "There is currently no way to bypass Smart App Control protection for individual apps." — S mode:
  "Your device is running Windows in S mode. You'll need to turn S mode off, then reset your PC."
- [MS-Support] *What is Smart App Control?*,
  https://support.microsoft.com/en-us/topic/what-is-smart-app-control-285ea03d-fa88-4d56-882e-6698afdb7003 :
  "If the app is unsigned, or the signature is invalid, Smart App Control will consider it untrusted
  and block it"; "There is currently no way to bypass Smart App Control protection for individual
  apps."; it suggests to "contact the developer of the app and encourage them to sign their app with
  a valid signature."
- [MS-Support] *App & browser control in the Windows Security app* (Applies to Windows 11,
  Windows 10), https://support.microsoft.com/en-us/windows/security/windows-security/app-browser-control-in-the-windows-security-app :
  "Smart App Control is not available in Windows 10."; it can be used only on "new Windows 11
  installs"; "Smart App Control won't block anything while it's in evaluation mode."; after
  evaluation or a manual switch, no return to evaluation "unless you reinstall or reset Windows."
  (This page still describes the clean-install-only rule; the FAQ (B2) is newer.)
- **Exact block dialog for an `.exe`**: NOT CONFIRMED. Third-party sites ([3rd] itechtics) give
  "Smart App Control blocked an app that may be unsafe" with no run-anyway button; no Microsoft page
  read shows the text.
- **"Smart App Control has blocked part of this app"**: [MS-Support]
  https://support.microsoft.com/en-us/topic/smart-app-control-has-blocked-part-of-this-app-0729fff1-48bf-4b25-aa97-632fe55ccca2
  (Applies to Windows 11): the message appears when an app, service or hardware tries to load "a
  driver, app, or other file" that is not properly signed; the dependent functionality fails "but
  the rest of the app may" keep working; blocked items are listed under **Windows Security > Virus &
  threat protection > Protection history**.
- **"22H2 and later"**: NOT CONFIRMED — the Microsoft pages read say "new Windows 11 installs" and
  name no version.
- Possibility that the app-intelligence service already knows `lyrebird.exe` (it ships in every Tor
  Browser for Windows) and lets it run although unsigned: NOT CONFIRMED; cannot be checked from
  here.

### B2. Turning it off, and turning it back on

- Old rule, still on [MS-Support] App & browser control: available only on new installs; can't go
  back to evaluation "unless you reinstall or reset Windows."
- Change, shipped as a gradual rollout:
  - [MS-Blog] Windows Insider blog, *Releasing Windows 11 Builds 26100.7701 and 26200.7701 to the
    Release Preview Channel* (2026-01-27),
    https://blogs.windows.com/windows-insider/2026/01/27/releasing-windows-11-builds-26100-7701-and-26200-7701-to-the-release-preview-channel/ :
    "You can turn Smart App Control (SAC) on or off without any clean install requirement." (listed
    under gradual rollout).
  - [MS-Support] *January 29, 2026—KB5074105 (OS Builds 26200.7705 and 26100.7705) Preview*,
    https://support.microsoft.com/en-us/help/5074105 , change log 2026-02-11: "This feature,
    originally documented in the January 2026 non‑security update … has been removed from the
    documentation and is planned for a future release."
  - [MS-Support] *March 26, 2026—KB5079391 (OS Builds 26200.8116 and 26100.8116) Preview*,
    https://support.microsoft.com/en-us/servicing/os/windows-11/2026/03/march-26-2026-kb5079391-os-builds-26200-8116-and-26100-8116-preview :
    "You can turn Smart App Control (SAC) on or off without needing a clean install." — "This
    feature was previously disclosed in January 2026 (KB5074105) and is now beginning to roll out."
    Path given: "Settings > Windows Security > App & Browser Control > Smart App Control settings."
  - [MS-Support] SAC FAQ (current): "Recent Windows updates allow Smart App Control to be re‑enabled
    without requiring a clean installation." Exception: with optional diagnostic data off, "If you
    want to turn Smart App Control on, you'll need to reset this PC, or reinstall Windows."
  - Which devices have received it by 2026-12-06, and whether Windows 11 23H2 (22631) gets it:
    NOT CONFIRMED. A search result mentioned KB5083806 (26H1, build 28000.1896, 2026-04-30) with
    the same text; not opened.

### B3. Files without MOTW; child processes

- [MS-Learn] SmartScreen reputation (Tip): "Smart App Control signature checks apply to all
  executable files, not just those downloaded from the Internet." ⇒ `Unblock-File` does **not**
  help against SAC.
- Child process: [MS-Support] "blocked part of this app" (B1) covers an app that tries to load
  an improperly signed "app". [MS-employee personal] Lawrence 2024: SAC "evaluates trust/signatures
  of all code (DLLs, scripts, etc)". ⇒ with SAC **On**, both `tornect.exe` (started by the user) and
  `lyrebird.exe` (started by `tornect.exe`) are subject to it. The exact UI for the child case is
  NOT CONFIRMED.

## C. Microsoft Defender Firewall on first network use

### C1. The prompt, its outcomes, and where to change it later

[MS-Learn] *Windows Firewall Rules* (ms.date 2025-06-06, updated 2026-10-08),
https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules :

- "If there's no active application or administrator-defined allow rule(s), a dialog box prompts
  the user to either allow or block an application's packets the first time the app is launched or
  tries to communicate in the network:"
- "If the user has admin permissions, they're prompted. If they respond *No* or cancel the prompt,
  block rules are created. Two rules are typically created, one each for TCP and UDP traffic."
- "If the user isn't a local admin and they are prompted, block rules are created. It doesn't
  matter what option is selected."
- "In either of these scenarios, once the rules are added, they must be deleted to generate the
  prompt again. If not, the traffic continues to be blocked."
- Known issues list: "3. A user lacks sufficient privileges and is prompted to allow the
  application to make the appropriate policy changes. No matter what he clicks, Block rules get
  created for the application." — "2. A user with sufficient privileges is **not** prompted because
  notifications are disabled. No Allow rules are created, the traffic is blocked by the default
  block rule."

[MS-Support] *Risks of allowing apps through Windows Firewall* (Applies to Windows 11, Windows 10),
https://support.microsoft.com/en-US/Windows/Security/Firewall/risks-of-allowing-apps-through-windows-firewall :
"Open the Windows Security app, then select Firewall & network protection." — "Select Allow an app
through firewall." — "Select Change settings." — "You might be asked for an administrator password
or to confirm your choice."

Dialog wording: NOT CONFIRMED. "Windows Security Alert", "Windows Defender Firewall has blocked
some features of this app", the "Allow access"/"Cancel" buttons, the Private/Public check boxes,
and the newer Windows 11 "Do you want to allow public and private networks to access this app?"
appear only in Microsoft Q&A threads and third-party guides; no Microsoft documentation page read
shows them. (The Learn page above carries a screenshot captioned as a UAC prompt for Teams, whose
text could not be read.)

### C2. When the prompt is raised; UDP replies

- [MS-Learn] *Firewall CSP*, `MdmStore/PrivateProfile/DisableInboundNotifications` (Windows 10 1709
  and later), https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp :
  "If this value is false, the firewall MAY display a notification to the user when an application
  is blocked from listening on a port." Default value: false.
- [MS-Learn] *Windows Firewall* overview (ms.date 2026-11-03),
  https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/ :
  default behaviour is to "block all incoming traffic, unless solicited or matching a *rule*" and
  "allow all outgoing traffic, unless matching a *rule*"; the public profile is "the default profile
  for unidentified networks."
- [MS-Learn] *ALE Stateful Filtering* (updated 2025-03-11),
  https://learn.microsoft.com/en-us/windows/win32/fwp/ale-stateful-filtering : "Once a connection is
  authorized (inbound connections are authorized at the FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V{4|6} layer
  and outbound connections at the FWPM_LAYER_ALE_AUTH_CONNECT_V{4|6} layer), an ALE flow is created
  such that, barring a policy change, all packets, inbound and outbound, that belong to the same ALE
  flow are permitted automatically." — "A UDP ALE flow … represents the remote peer that the
  application is communicating with. A remote peer is identified by a (Destination IP Address and
  Destination Port) tuple." — "UDP unicast ALE flows have a configurable idle timeout that defaults
  to 60 seconds."
- Consequence (inference from the quotes, not a Microsoft statement): a UDP packet from a peer
  address/port this socket has already sent to is a reply in an authorised flow and passes without
  a rule; a packet from an address/port it has **not** sent to (for example a peer behind a NAT that
  changes the port) is unsolicited and is dropped unless an allow rule exists.
- Whether **binding a UDP socket** (no `listen()`, which is TCP-only) or receiving such an
  unsolicited datagram raises the prompt: **NOT CONFIRMED**. The CSP text speaks only of "listening
  on a port"; the Rules page says "the first time the app is launched or tries to communicate".
- A block rule created by cancelling blocks inbound only for that program (outbound is allowed by
  default per the overview) — inference; whether hole-punched replies still pass under such a block
  rule: NOT CONFIRMED (explicit block rules "take precedence over any conflicting allow rules"
  — Rules page — but how they interact with an outbound-initiated ALE flow is not stated).

### C3. Tied to the full path

- [MS-Learn] Rules page: "The use of wildcard patterns, such as `C:\*\teams.exe` isn't supported in
  application rules. You can only create rules using the full path to the application(s)."
- That a new copy unpacked into another folder is therefore a different program and is asked again
  (and that an old block rule does not cover it): inference from that sentence, NOT CONFIRMED as a
  statement.

## D. An unattended Windows machine: sleep and lock

### D1. Default sleep and how to stop it

- [MS-Support] *Power settings in Windows 11* (Applies to Windows 11),
  https://support.microsoft.com/en-us/windows/experience/power-battery/power-settings-in-windows-11 :
  "Windows defaults for screen and sleep have been updated to reduce energy use when your device is
  idle." New defaults, plugged in: Modern Standby screen 10 → 5 min, sleep 10 → 5 min; S3 screen
  10 → 5 min, sleep 30 → 15 min. On battery: Modern Standby sleep 4 → 3, S3 sleep 15 → 10. The page
  names no Windows build for the change and does not distinguish desktop and laptop. Path: "Start >
  Settings > System > Power & battery > Screen, sleep, & hibernate timeouts". The word "Never" does
  not appear on the page.
- Windows 10 defaults: **NOT CONFIRMED** (no Microsoft page with minutes found). The Windows 10
  path (Settings > System > Power & sleep) appears only in a search-result summary of an older
  support article, not verified on a page.
- [MS-Learn] *Powercfg command-line options* (updated 2021-12-15),
  https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/powercfg-command-line-options :
  "/change *setting* *value*" with settings including `standby-timeout-ac`; value "Specifies the new
  value, in minutes." Example: `powercfg /change monitor-timeout-ac 5`. That **0 means never is
  NOT CONFIRMED** on this page; whether `/change` needs elevation is not stated (only some other
  options say "requires administrator privileges").
- [MS-Learn] *Modern Standby* (updated 2021-03-03),
  https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/modern-standby :
  "Modern Standby starts when the user causes the system to enter sleep (e.g user pressing the
  power button, closing the lid, idling out, or selecting Sleep …)". "When there are no system
  services or Microsoft Store app background tasks that require the network, the networking device
  is in the low-power, protocol offload, and WoL patterns mode." "After the display is turned on and
  the networking device returns to normal operating mode, desktop applications resume". "Switching
  the power model is not supported in Windows without a complete OS re-install." ⇒ a desktop
  program such as Tornect does not answer while the machine is in Modern Standby.

### D2. SetThreadExecutionState and its limits

[MS-Learn] *SetThreadExecutionState* (updated 2025-07-01),
https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-setthreadexecutionstate :

- `ES_SYSTEM_REQUIRED`: "Forces the system to be in the working state by resetting the system idle
  timer." `ES_CONTINUOUS`: "the state being set should remain in effect until the next call that
  uses **ES_CONTINUOUS** and one of the other state flags is cleared."
- "network management applications must use both **ES_SYSTEM_REQUIRED** and **ES_CONTINUOUS** when
  they process events."
- "The **SetThreadExecutionState** function cannot be used to prevent the user from putting the
  computer to sleep. Applications should respect that the user expects a certain behavior when they
  close the lid on their laptop or press the power button."
- "This function does not stop the screen saver from executing."

[MS-Learn] *Interactive logon: Machine inactivity limit* (Applies to Windows 11, Windows 10),
https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/interactive-logon-machine-inactivity-limit :
"If the amount of inactive time exceeds the inactivity limit set by this policy, then the user's
session locks by invoking the screen saver" — "the device locks not only when inactive time
exceeds the inactivity limit, but also when the screensaver activates or when the display turns
off because of power settings." Client default: "Disabled". ⇒ keeping the system awake does not
keep it unlocked.

### D3. Locking and the screen picture

- [MS-Learn] *Desktops* (ms.date 2018-05-31), https://learn.microsoft.com/en-us/windows/win32/winstation/desktops :
  "By default, there are three desktops in the interactive window station: Default, ScreenSaver,
  and Winlogon." — "During the user's session, the system switches to the Winlogon desktop when the
  user presses the CTRL+ALT+DEL key sequence, or when the User Account Control (UAC) dialog box is
  open." — "Whenever a secure screen saver activates, the system automatically switches to the
  ScreenSaver desktop, which protects the processes on the default desktop from unauthorized
  users." — "Applications generally do not carry any of these accounts' SIDs in their tokens and
  therefore cannot access the Winlogon desktop or switch to a different desktop while the Winlogon
  desktop is active." — the active desktop is "the *input desktop* … currently visible to the user
  and that receives user input".
- [MS-Learn] *Winlogon States* (GINA-era page, updated 2025-03-12),
  https://learn.microsoft.com/en-us/windows/win32/secauthn/winlogon-states : "When Winlogon is in the
  workstation-locked state, a secure desktop is displayed until the user unlocks the workstation".
- The page does not name which desktop the Windows 10/11 lock screen uses; that it is the Winlogon
  desktop is NOT CONFIRMED in the pages read (the Desktops page names Ctrl+Alt+Del and UAC only).
- What a GDI `BitBlt` from the Default desktop returns while locked (black frame, stale frame, or
  an error): **NOT CONFIRMED**. That the program cannot show the lock screen, the sign-in screen or
  UAC prompts follows from the "cannot access the Winlogon desktop" sentence (this matches what
  README.md already says).

## E. Other things a tester may meet

- **S mode.** [MS-Support] *Windows 10 and Windows 11 in S mode FAQ* (Applies to Windows 11,
  Windows 10, Windows 10 S),
  https://support.microsoft.com/en-us/windows/windows-10-and-windows-11-in-s-mode-faq-851057d6-1ee9-b9e5-c30b-93baebeebc85 :
  S mode "allows users to only install the apps from Microsoft Store"; "Switching out of S mode is
  one-way." ⇒ the zip cannot run on a machine in S mode.
- **Arm.** [MS-Learn] *How emulation works on Arm* (updated 2025-11-07),
  https://learn.microsoft.com/en-us/windows/arm/apps-on-arm-x86-emulation : "Windows 11 on Arm
  supports emulation of both x86 and x64 apps." — "Windows 10 on Arm also supports emulation, but
  only for x86 apps." — "emulation only supports user mode code and doesn't support drivers." ⇒ the
  x86_64 build runs emulated on Windows 11 on Arm and **cannot run on Windows 10 on Arm**.
- **Controlled folder access.** [MS-Learn] *Protect folders from ransomware with controlled folder
  access* (updated 2026-12-05), https://learn.microsoft.com/en-us/defender-endpoint/controlled-folders :
  "CFA is turned off by default." Default protected folders: `Documents`, `Favorites`, `Music`,
  `Pictures`, `Videos` (per user and Public) — not `Downloads`, not `AppData`. When on: "When an
  untrusted app tries to change a file in a protected folder, CFA blocks the attempt and notifies
  you." Defender "automatically trusts most apps based on their prevalence and reputation" — an
  unsigned new program has none. Allowed apps are per location: "If an app with the same name is in
  a different location, it isn't added to the allowed list". Relevant only if Tornect writes into
  those folders (its data goes to `%LOCALAPPDATA%`, received files to Downloads › Tornect).
- **AppLocker / App Control on managed machines.** [MS-Learn] KB 2750770,
  https://learn.microsoft.com/en-us/troubleshoot/windows-client/shell-experience/error-start-store-apps :
  "This app has been blocked by your system administrator." — documented for **Store apps on
  Windows 8** under an AppLocker policy. For a desktop `.exe` on Windows 10/11 the exact text is
  NOT CONFIRMED. SmartScreen "Warn and prevent bypass" (A2) is the documented way an organisation
  removes "Run anyway".
- **Windows 10 support.** [MS-Learn] *Windows 10 Home and Pro – Lifecycle*,
  https://learn.microsoft.com/en-us/lifecycle/products/windows-10-home-and-pro : "Windows 10 will
  reach end of support on October 14, 2025. The current version, 22H2, will be the final version of
  Windows 10". Version 2004 (20H1) ended 2021-12-15. (README-release.md asks for "Windows 10
  (version 20H1 or later)"; that is a build minimum, not a support statement — no contradiction,
  but a tester on Windows 10 is on an out-of-support system unless enrolled in ESU.)
- **Microsoft Defender Antivirus** quarantining an unknown unsigned program: nothing documented for
  this case was found; NOT CONFIRMED either way.

---

## What the README may say

Each sentence rests only on CONFIRMED rows above; anything else is flagged.

**Getting it to start**

1. The program is not signed. The first time you open `tornect.exe`, Windows may show a blue
   window titled "Windows protected your PC". To start it anyway, choose "Run anyway". (A2a)
   *[Only if the orchestrator accepts the Microsoft-employee blog: "Click "More info" first; the
   "Run anyway" button appears after that." — A2b is NOT CONFIRMED in official docs.]*
2. Every new version starts again from zero, so you may see this window again after an update.
   (A2e)
3. On a computer managed by an employer or school, the administrator can remove "Run anyway". Then
   this build cannot run there. (A2d)
4. To avoid the question, you can remove the "downloaded from the internet" mark before unpacking:
   right-click the zip, Properties, tick "Unblock", OK — or in PowerShell
   `Unblock-File .\tornect-<version>-windows-x86_64.zip`. Only do this for a zip whose SHA256 you
   checked. (A3a; that the unpacked files then carry no mark is an inference — A3b)
5. Windows 11 has a stricter protection, Smart App Control. If it is **On**, Windows blocks
   unsigned programs and offers no way to allow a single program; "Unblock" does not help. Check it
   in Windows Security › App & browser control › Smart App Control. (B1a, B1b, B3a)
6. If it says On, this build cannot run on that computer unless you turn Smart App Control off.
   On recent Windows 11 updates it can be turned on again later; on older ones turning it off is
   permanent until Windows is reset or reinstalled. If in doubt, use another computer.
   (B2a, B2b, B2c)
7. If Smart App Control blocks only the helper, Windows may say "Smart App Control has blocked
   part of this app"; Tornect then runs, but cannot use bridges. Blocked files are listed under
   Windows Security › Virus & threat protection › Protection history. (B1f, B3b; "cannot use
   bridges" is the project's own consequence, not Windows')
8. Windows in S mode runs only Microsoft Store apps: this build cannot run there. (E1)
9. On a Windows 11 PC with an Arm processor it runs under Windows' built-in emulation; on
   Windows 10 on Arm it cannot run. (E2)
10. Keep the files on the computer's own disk (NTFS), not a FAT32 USB stick — *optional; MOTW is
    absent on FAT32 (A1e), which only changes the warnings, so this sentence is not needed.*

**The firewall question**

11. The first time Tornect makes a direct connection, Windows may ask whether to allow it on your
    networks. Choosing allow needs an administrator. If you cancel, or your account is not an
    administrator, Windows blocks Tornect's incoming direct traffic whatever you click, and does not
    ask again. (C1a–C1d)
12. To change it later: Windows Security › Firewall & network protection › Allow an app through
    firewall › Change settings (an administrator password may be asked). (C1e)
13. Windows remembers the answer for the program's full path. A new version unpacked into another
    folder is a different program to the firewall and may ask again. (C3; the "ask again" half is
    an inference)
    *Do not quote the dialog's button names ("Allow access", Private/Public) — C1f is NOT CONFIRMED.*

**A computer left to be reached later**

14. A sleeping computer cannot be reached. Windows 11 puts a plugged-in PC to sleep after 5 to 15
    minutes by default. Set "Make my device sleep after" to a longer time under Settings › System ›
    Power & battery › Screen, sleep, & hibernate timeouts, or run `powercfg /change
    standby-timeout-ac <minutes>`. (D1a, D1c, D1d — say "Never" / `0` only after the Windows test
    confirms it.)
15. A program cannot stop someone from closing a laptop's lid or pressing the power button, and
    cannot stop the screen saver or a lock that the computer's settings ask for. (D2, D2b)
16. While the computer is locked, Windows shows its lock screen on a protected desktop that
    programs cannot see or control. (D3a; what the other side then sees is NOT CONFIRMED — the
    Windows test must find out)

---

## Checks for the Windows test

Ask the tester to record the Windows edition, version and build (`winver`), whether the account is
an administrator, the browser used, and screenshots of every dialog. Then:

1. **Mark on the zip**: in PowerShell, `Get-Item .\tornect-*.zip -Stream *` — is there a
   `Zone.Identifier` stream? `Get-Content .\tornect-*.zip -Stream Zone.Identifier` — the ZoneId and
   HostUrl lines. (A1a–A1d)
2. **Mark after extraction**, for each method used: `Get-Item .\tornect.exe,.\lyrebird.exe -Stream *`
   after Explorer "Extract All"; after `Expand-Archive`; after `tar -xf`; after 7-Zip (default
   settings). (A1f–A1i; three of these are NOT CONFIRMED)
3. **SmartScreen dialog**: exact title, body text and buttons; whether "Run anyway" needs "More
   info" first; Windows 10 and Windows 11 separately. (A2a–A2c, A2g)
4. **Once or every time**: start `tornect.exe` a second time (and after a reboot) — is the dialog
   shown again? Is the `Zone.Identifier` stream still on `tornect.exe` after "Run anyway"? (A2f)
5. **The helper**: with a marked `lyrebird.exe`, force a bridge connection — does any dialog appear,
   does `tornect.exe doctor` / the log show lyrebird starting? (A4a)
6. **Smart App Control state** (Windows 11): Windows Security › App & browser control › Smart App
   Control — On / Evaluation / Off / absent, and whether the page offers to turn it on again. If
   On: the exact block message for `tornect.exe`; and, if `tornect.exe` was allowed (e.g. Off),
   nothing to test for lyrebird. (B1a, B1e, B2b)
7. **Defender**: any entry for `tornect.exe` or `lyrebird.exe` in Windows Security › Virus & threat
   protection › Protection history. (E, Defender NOT CONFIRMED)
8. **Firewall prompt**: when it appears (at start, at `host`, only at the first direct session, or
   never), its exact title, text, buttons and check boxes (Private/Public), on Windows 10 and on
   Windows 11 24H2/25H2; then `Get-NetFirewallApplicationFilter -Program "<full path to tornect.exe>"
   | Get-NetFirewallRule | Format-Table DisplayName,Direction,Action,Profile,Enabled` to list the
   rules Windows created — after Allow, after Cancel, and as a standard user. (C1a–C1f, C2d)
9. **UDP without a prompt**: if no prompt appears, does a direct session still form (route line
   `ROUTE direct…` vs `ROUTE tor…`)? This answers C2d in practice.
10. **New folder**: unpack the same zip into a second folder, start it — does the firewall ask again?
    (C3)
11. **Sleep**: `powercfg /query SCHEME_CURRENT SUB_SLEEP` before and after `powercfg /change
    standby-timeout-ac 0`; does Settings then show "Never"; did the command need an elevated
    console; `powercfg /a` to see whether the PC uses Modern Standby or S3; `powercfg /requests`
    while a Tornect session runs (does Tornect hold a SYSTEM request?). (D1b, D1d, D2)
12. **Lock**: during a session, press Win+L on the host — what does the viewer see (black, frozen
    frame, error, session end)? After unlocking, does the picture come back by itself? (D3b)
13. **Arm / S mode**: if available, note whether it is Windows 11 on Arm (emulated run works?) or
    S mode (blocked message text). (E1, E2)
