# Tornect: a pre-release build

Tornect lets you see and control another computer, like AnyDesk or
TeamViewer, without any server of its own. A computer's Tornect ID is its Tor
onion address: Tor finds the other computer and checks that it is the one you
paired with, so there is no account, no server to trust and nothing to set
up on the router. After the other side accepts, the two computers connect
directly when they can reach each other (on the same local network or across
the internet), which is much faster; otherwise the session goes over Tor
("Direct connections" below).

This is a **pre-release** for testing between two machines you control, one
Linux and one Windows. No one outside the project has audited it: do not rely
on it to protect anything yet. It collects no telemetry. Much of it has not
yet run on a real desktop, between two real networks or on Windows at all
("What has been tried, and where" below; the release notes on the releases
page list every check and every known limitation).

## Testing between two computers

A first test between a Linux computer and a Windows computer, in this order.
Nothing in this list has yet been run between two computers. Where a step
shows something other than what is written here, note what you saw: if it was
on Windows' command line (steps 2 to 7), go on with step 8, in the window;
otherwise go on to step 13. On Linux, type the commands in a terminal in the
unpacked folder; on Windows, in `cmd`, in the folder that holds `tornect.exe`
(step 1 says where it is; in PowerShell, type `cmd` first). While you use the
command line on a computer, keep Tornect's window closed there: one Tornect at
a time uses a computer's Tor state and hosts for it.

**Who sits where.** It is safest when someone sits at the Windows computer's
own screen for its first start and whenever Tornect asks a question there
(the pairing code, the session question, Windows' own questions). If you reach
it over Remote Desktop instead, read "Remote Desktop" under *Windows* first.
With another remote-control program, nothing has been tried: step 3's
`windows session:` line says which kind of Windows session Tornect runs in;
say in your report which program you used.

**On Windows, before you download** (each is explained under *Windows*):

- In Windows Security › App & browser control › Smart App Control: if it is
  **On**, Windows blocks this build with no way to allow it; use another
  computer, or read *Windows* before you turn it off.
- A sleeping computer cannot be reached, and Tornect does not keep it awake:
  set a long sleep time first (on Windows 11, Settings › System › Power &
  battery › Screen, sleep, & hibernate timeouts).
- Decide who answers Tornect's and Windows' questions at the Windows screen
  (*Who sits where* above, and "Remote Desktop" under *Windows*).

1. **Check the download** on both computers (*Check the download first*).
   This build's zips have the same names as those of `v0.1.0-slice.2`
   (`tornect-0.1.0-…`): move any earlier Tornect zip or folder away first, so
   that the check, the unpacking and the commands meet only the new one. Close
   any Tornect that runs, and if an earlier version starts at sign-in, remove
   that first (*Start at logon*). On Windows, you may then unblock the zip
   (*Windows*), and Extract All. The zip holds one folder,
   `tornect-0.1.0-windows-x86_64`, with `tornect.exe` in it: when Extract All
   unpacks into a folder of that same name, `tornect.exe` is one folder
   further down. In `cmd`, `cd` into the folder that holds `tornect.exe`.
2. **Start.** Linux: `./tornect --version` prints `tornect 0.1.0`. Windows:
   `start /wait tornect.exe --version` should print the same (lines printed
   into `cmd` this way are not yet tried on Windows; if none appear, use
   `tornect.exe doctor > doctor.txt` as in step 3, wait until the prompt is
   back and a few seconds more, and open the file). Before that, Windows may
   show "Windows protected your PC", or block the program (*Windows*). Both
   builds print `tornect 0.1.0`; the `commit` line of `BUILD-INFO.txt` in the
   unpacked folder says which build you have.
3. **`doctor` on both.** `./tornect doctor` and
   `start /wait tornect.exe doctor`. Look for these lines:
   - `tor: bridges=Auto last-worked=none` (or `last-worked=direct`), then
     `lyrebird=` and the copy in the unpacked folder;
   - `direct connections: on (local network and internet)`,
     `public STUN servers: on, 4 in the list, one asked per session` and
     `router port mapping: UPnP on, NAT-PMP on, PCP on`;
   - on Windows, `windows session: at this computer's own screen (the
     console)`, or `windows session: Remote Desktop, connected` with a line
     of advice under it;
   - `log file:`, which names the log files' folder and their names,
     `tornect.<date>.log` (step 13).

   `last-worked=obfs4` or `last-worked=snowflake` means that a start needed a
   bridge. If it also says `direct connections: off while Tor uses a
   bridge`, every session will stay on Tor; with Automatic and no private
   bridge lines, the line under it says how many starts in a row needed a
   bridge (or that an earlier start did) and names the reset, `tornect --bridges off tor-check`: see *Where Tor is blocked*.
   Keep both outputs for your report: `./tornect doctor > doctor.txt`, and on
   Windows `tornect.exe doctor > doctor.txt` (`cmd` can give its prompt back
   before such a file is complete: wait a few seconds before you open it; not
   yet tried on Windows).
4. **Names and IDs.** Give each computer a name of its own first: open the
   window (`./tornect`; double-click `tornect.exe`), set Settings › General,
   "Name others see". On Linux, while the window is open, press **Grant
   screen sharing** on the card "Screen sharing on this desktop" now, while
   nobody waits at the other computer: GNOME asks which screen to share; pick
   it, switch on **Allow Remote Interaction** and press Share. Nobody has
   answered that dialog since the desktop-portal library was updated
   (2026-12-05): if it does not appear, or Tornect says the grant failed, note
   its words; that is a finding. Then **close the window on both computers**
   before step 5. `./tornect id` and `start /wait tornect.exe id` print each
   computer's Tornect ID, 56 characters; send them to each other over a
   channel you trust.

   To see the Linux desktop's picture too before the other computer is
   involved (optional): in one terminal `./tornect host --capture desktop`;
   in a second, `./tornect --home ~/tornect-second-home connect <ID>` with the
   ID the first one printed. Both questions of step 6 then appear on this
   screen: compare the codes, answer `yes` in both terminals and `v` in the
   host's, wait a minute, then press Ctrl-C in the second terminal: it prints
   `MEDIA OK pictures=…`. Press Ctrl-C in the first. The folder
   `~/tornect-second-home` can be deleted afterwards, and that second home
   then stays in the Address book's "Devices that can connect here" until you
   remove it there.
5. **Is it reachable?** Start with the Windows computer sharing:
   `start /wait tornect.exe host --capture test-card` shares a synthetic
   picture instead of the desktop. After Tor's `bootstrap` lines it prints
   `Tornect ID: …`, and `REACHABLE` once the ID is published, typically one to
   a few minutes later. **Before the Linux computer connects, look at the
   Windows console:** it must show `Tornect ID: …`, and it must not show
   `warning: stdin is not a terminal, so this host answers pings only: …`. If
   it shows that warning, or nothing at all, the host cannot ask its questions:
   it answers every pairing and session request as unanswered (the Linux
   computer reads "Nobody answered the pairing request on the host in time."),
   so nothing can pair with it, though nothing is counted toward a ban either.
   Press Ctrl-C there and do not run steps 6 and 7 on Windows' command line.
   Go on with step 8 and use the window instead (Home › **Copy ID** gives the
   Windows computer's ID).
   From now on Windows may ask whether Tornect may use your networks; when it
   asks has not yet been seen with Tornect. Allowing needs an administrator;
   do not cancel it (*Direct connections*, "Firewalls and routers"), and take
   a screenshot of it.

   On the Linux computer, `./tornect ping <ID>` prints
   `connected in … s`, three `ping 1/3: rtt … ms` lines and
   `PING OK n=3 min/avg/max=…`. Finding the other computer over Tor takes
   from a few seconds to a minute.
6. **The first pairing: compare the code by voice.** On the Linux computer,
   `./tornect connect <ID>`. It prints "PAIRING: the host now shows a code.
   It must be exactly 123 456." (with the real code). The Windows console
   prints "PAIRING REQUEST: a device calling itself "…" asks to pair", the
   line "code: 123 456   <- must match the code on that device" and "Pair?
   Type `yes`, or `yes <name>` to choose its label; anything else refuses
   (60 s):". Read the codes to each other, by phone or voice. Only if they
   match, type `yes` on the Windows computer; wait a second after a question
   appears, since an answer typed sooner is ignored. The Linux terminal then
   asks "Did it show 123 456? Type `yes` only if the codes matched (50 s):":
   type `yes` there too. If the codes differ, answer anything else on both
   sides and stop: that is a finding to report. If the Windows console shows
   no `PAIRING REQUEST` within a minute, do not try again: each try draws on
   the device's pairing limit. Stop the host with Ctrl-C, pair from
   the window instead (step 8), and report it. A device has 3 pairing
   attempts, then one every 100 s, and three pairings refused by a person ban
   it for an hour (the time doubles with each further refusal, up to 24
   hours), so do not refuse a device of your own three times; a request
   nobody was asked about never counts. To lift a ban, stop the host (Ctrl-C,
   or quit the window), then run on that computer
   `./tornect devices --clear-refusals all` or
   `start /wait tornect.exe devices --clear-refusals all`. The other computer
   can then ask again, and is paired only if the codes match and you say yes.
   In a home with unattended access the command needs the home's log key to
   be readable; otherwise it refuses and changes nothing.
7. **A session with the test card.** Right after the pairing, the Linux
   terminal prints `asking for a session; the host's user has to accept it
   (up to 110 s)...`, and the Windows console asks
   `SESSION REQUEST: "…" wants to connect to this computer`, with `v` (view
   only), `a` (allow control) and a `note:` line saying that accepting also
   lets the other computer learn this computer's internet address. Type `v`.
   The Linux terminal prints a `ROUTE …` line (step 9) and
   `MEDIA BOUND … (view-only) …`; the Windows console prints
   `SESSION ROUTE <session> lan`, `direct` or `tor`. After a minute, press
   Ctrl-C on the Linux side: it prints `MEDIA OK pictures=… errors=0 …` and
   `SESSION ENDED (by you)`. If the session ends at once instead, with
   `MEDIA FAILED: binding the media stream over Tor: the host closed the media
   stream without answering` and `SESSION ENDED (no picture)` (the host's
   console: `media stream closed: it did not prove a live session`), the Tor
   connection of that moment was very slow: the pairing is fine, connect
   again, and report it (*Known limitations of this build*). Then the other way round: Ctrl-C the Windows
   host, run `./tornect host --capture test-card` on Linux and
   `start /wait tornect.exe connect <ID>` on Windows. That is a second
   pairing, in this direction; it must not say "LOOKS LIKE YOUR SAVED
   DEVICE" (fixed for this case, not yet tried between two machines). If it
   does, the Linux terminal asks you to type the 6-digit code the Windows
   console shows: type that code there (not `yes`, which refuses), and report
   the alarm.
8. **The real desktop, in the window.** Stop the command-line hosts and open
   the window on both computers (`./tornect`; double-click `tornect.exe`).
   On Linux, if you did not in step 4, first press **Grant screen sharing** on
   the card "Screen sharing on this desktop": GNOME asks which screen to
   share; pick it, switch on **Allow Remote Interaction** and press Share.
   Nobody has answered that dialog since the desktop-portal library was
   updated (2026-12-05): if it does not appear, or no picture comes, that is a
   finding. Keep the Linux computer unlocked and awake while it shares:
   GNOME shares nothing while its screen is locked or blanked, even with
   automatic lock off ("Keep a GNOME host unlocked and awake while it
   shares" under *Linux* says how to keep it so). Then on each side in
   turn, paste the other computer's ID into the Connect field and press
   Connect; the sharing side answers Deny, View only or Allow control, and the
   picture opens in its own window.
9. **The route, and what it means.** The command-line viewer prints
   `ROUTE direct lan` (the same local network), `ROUTE direct internet`
   (across the internet; `ipv6` after it over IPv6) or `ROUTE tor <reason>`;
   the window says "Direct (local network)", "Direct (internet)", "Relayed by
   policy" or "Relayed through Tor" in the picture window's details. Among
   the reasons: `policy` (the sharing computer keeps sessions on Tor),
   `here-off` (this computer does), `bridge` (this computer's Tor uses a
   bridge), `no-path`
   (no direct path was found in time: a router or firewall is in the way),
   `no-path-firewall` (the other computer's probes arrived but none of this
   computer's was answered: its firewall may be blocking Tornect),
   `host-silent` (nothing came from the other computer in time), `quic`
   (an address was reached, then the encrypted connection failed),
   `here-no-addresses` or `host-no-addresses` (no address a direct
   connection can use, here or there). If Windows has not asked about your
   networks yet (step 5), it may ask now. After a session that tried a direct
   path and went over Tor instead, each computer that tried it has a line
   containing `direct path given up` in its log file, with counts only: send
   those lines.
10. **Control, clipboard, chat and files**, from the window only (the
    command-line viewer opens none of them). Answer a session with Allow
    control, then try the picture window's toolbar: **Chat**, **Files** (send
    a file each way; received files go to Downloads › Tornect) and the
    **Clipboard** switch. A GNOME host shares no clipboard by default
    (*Chat, clipboard and files*), so try the clipboard with Windows sharing.
11. **Stop, the panic key, View only.** End a session with Stop on the banner
    or on the "Tornect: sharing" window; then with the panic key,
    Ctrl+Alt+End, pressed on the sharing computer's own keyboard with the
    dedicated End key, not the keypad's (not inside a Remote Desktop window,
    where it belongs to Remote Desktop); then with
    `./tornect panic` from a second terminal (`start /wait tornect.exe panic`
    in a second console on Windows). On GNOME the panic key may be
    unavailable (*Using the window*). Then answer a session with View only:
    the viewer's pointer and keys must move nothing.
12. **Unattended access, last,** with Windows sharing (a Linux host needs
    polkit's policy file, which only an administrator can install: without
    it, the Linux window answers **Turn on for a device…** and "Start Tornect
    when I sign in" with "Not done: this computer's password was not
    confirmed." although it asked for no password, and
    `./tornect unattended on` prints what to install). On
    Windows: Settings › Security › Unattended access, **Turn on for a
    device…**, pick the Linux computer and a preset, and confirm with your
    Windows password in Windows' prompt: twice while unattended access is
    still off, once for the grant and once to turn unattended access on,
    which shows the emergency stop code (*Unattended access*). If the second
    prompt is cancelled, the grant is made but unattended access stays off:
    press **Turn on** in Settings › Security (a third prompt). This needs a
    Windows account with a password: an account that signs in only with
    Windows Hello (a PIN, a face or a fingerprint), or a passwordless
    Microsoft account, has no password for that prompt, and Tornect refuses
    the grant. If a readiness row is red, note which one, its words, and
    the words of the tick under the rows before you tick it: the tick
    begins "Enable anyway —" and its words say what the red rows do. A red
    "Screen capture permission", "Input permission", "Lock state" or
    "Console owner" row refuses unattended sessions while it stays red; any
    other red row does not stop them, and with "Panic key: unavailable"
    Ctrl+Alt+End may end none of them, while Stop and `tornect panic` do.
    Over Remote Desktop the row "Console owner" warns. Write down the device's
    password and the emergency stop code, each shown once. On Linux, press
    **Connect with password** on the Windows computer's card on Home, or run
    `./tornect connect --unattended <ID>`. An unattended session has never
    run between two machines before.
13. **What to send back** when something fails, from each computer: the
    output of step 3; the day's log file `tornect.<date>.log` (the date in
    UTC) and `sessions.log`, both in the log folder `tornect doctor` names
    (`~/.local/share/tornect/logs/` on Linux, `%LOCALAPPDATA%\Tornect\logs\`
    on Windows); the `commit` line of `BUILD-INFO.txt`; the words of any
    message, as they were; and screenshots of Windows' own dialogs, with what
    `winver` shows. On Windows also: whether your account is an
    administrator; the browser you downloaded with; whether
    `Get-Item .\tornect.exe -Stream *` in PowerShell lists a
    `Zone.Identifier` stream; after the first direct session, the output of
    `Get-NetFirewallApplicationFilter -Program "<full path of tornect.exe>" | Get-NetFirewallRule | Format-Table DisplayName,Direction,Action,Profile,Enabled`
    in PowerShell; and what the viewer showed if the Windows computer locked
    during a session. **Read them before you send them:** `sessions.log`
    names the other device and when each session ran, `doctor` and the log
    file name your account's folders, a library's warning can name the first
    characters of this computer's Tornect ID, and with `--log debug` every
    library Tornect uses adds its own lines, in its own words: look through
    them for anything you would not share, network addresses included. Send
    them privately (the repository's **Security** tab for anything about
    security).

## What is in this zip

| File | What it is |
|---|---|
| `tornect` (`tornect.exe` on Windows) | the program: the window, and the command line |
| `pt/lyrebird` (`lyrebird.exe` beside `tornect.exe` on Windows) | lyrebird 0.10.0, the Tor Project's pluggable transport for obfs4 and Snowflake bridges, unmodified from Tor Browser 16.0.3 |
| `pt/lyrebird.txt` (`lyrebird.txt` on Windows) | lyrebird's licences |
| `polkit/org.tornect.policy` (Linux only) | polkit's policy file, which the password dialog on Linux needs ("The password dialog on Linux" below) |
| `LICENSE` | Tornect's licence, GPL-3.0-or-later |
| `THIRD_PARTY_NOTICES.md` | what else Tornect's own source contains, and under which licences |
| `THIRD_PARTY_LICENSES.txt` | every third-party part built into the program (each crate with its version and licence, the C libraries, the fonts, the Rust standard library) and their licence texts |
| `BUILD-INFO.txt` | the commit, toolchain and flags of this build, the advisory database it was checked against, and each file's SHA-256 |
| `README-release.md` | this guide |

Keep `pt/` next to the program (on Windows, `lyrebird.exe` beside
`tornect.exe`). Tornect needs lyrebird only when Tor is blocked where you are.
It checks that copy's SHA-256 against the one compiled into Tornect when it
looks for lyrebird before Tor starts, not again when Tor starts or restarts
lyrebird later: keep the unpacked folder where only you can write, on Windows
above all.

## Check the download first

Download Tornect only from https://github.com/Mxrider007/Tornect/releases, the
one place its zips and `SHA256SUMS` are published, and the one an invitation
names. A copy offered anywhere else, or a download link someone sends with a
Tornect ID, may not be Tornect.

The release page lists each zip's SHA-256 in `SHA256SUMS`. With the zip and
`SHA256SUMS` in one folder:

    sha256sum --ignore-missing -c SHA256SUMS                  (Linux)
    Get-FileHash .\tornect-<version>-windows-x86_64.zip       (Windows PowerShell)

`sha256sum` must print `OK`; on Windows, compare the hash it prints with the
line in `SHA256SUMS`. Neither the zips nor the programs are signed.

## Linux

You need x86_64 Linux with **glibc 2.43 or newer**: `ldd --version` shows
yours. Ubuntu 26.04 has it; Ubuntu 24.04 and Debian 13 do not, and there this
build stops at once with "version `GLIBC_2.43' not found" (`BUILD-INFO.txt`
names the exact versions). The window needs a Vulkan or OpenGL driver. To
share this desktop you need either a Wayland session with xdg-desktop-portal
1.17 or newer and PipeWire (GNOME is the tested one), or an X11 session.

    unzip tornect-<version>-linux-x86_64.zip
    cd tornect-<version>-linux-x86_64
    ./tornect doctor

`tornect doctor` reports the session type, how this desktop would be shared,
Tornect's directories, whether direct connections are on, and on the `tor:`
line the lyrebird it found: that must be `…/pt/lyrebird`. If the line says
`UNAVAILABLE`, see the reason it gives. A tool that did not keep the file modes
needs `chmod 755 tornect pt/lyrebird`, and Tornect refuses a lyrebird that
other users can write to. `./tornect` with nothing after it opens the window
("Using the window" below).

**The password dialog on Linux.** Every change that widens access asks for
your password through polkit: `tornect install` and `uninstall`, `service
install` and `uninstall`, unattended access (`unattended on`, `grant`,
`set-password`, `enable`, `resume`, `unlock`, and the window's Unattended access
section, including the acknowledgement of its banner) and `backup export` and
`import`. polkit needs Tornect's policy file, `polkit/org.tornect.policy` in
this zip. Install it once as root, from the unpacked folder:

    sudo install -m 0644 polkit/org.tornect.policy /usr/share/polkit-1/actions/
    sudo systemctl restart polkit

Until it is installed, those changes are refused with "polkit action
`org.tornect.…` is not registered: copy org.tornect.policy (polkit/ in the
Linux release zip, …) to /usr/share/polkit-1/actions/ and restart polkit" on
the command line; the window says only "Not done: this computer's password was
not confirmed.", although it asked for no password.
Only an administrator can
install it: without it, this computer cannot give unattended access to any
device. Sharing, connecting and pairing do not need it. polkit's dialog has
not yet been tried with this build.

**Sharing a Wayland desktop: the grant.** On Wayland, the desktop, not
Tornect, decides what may be shared. The first time, GNOME shows its
screen-sharing dialog: pick the screen and turn on **Allow Remote Interaction**
(it starts off; without it the other side can watch but not use the mouse and
keyboard), then Share. Tornect keeps the grant, so later sessions start without
the dialog. Do it ahead, in the window's "Screen sharing on this desktop" card
(**Grant screen sharing**); otherwise the dialog appears when a viewer's picture
starts, and someone at this screen must answer it within 75 s. The viewer waits
90 s; after that it says that the other computer did not start its picture and
that someone there may need to answer its screen-sharing dialog, with remote
interaction switched on, or use Grant screen sharing first. `tornect doctor`
names the file that holds the grant; **Revoke** in the window, or deleting that
file, takes it back. A Wayland desktop shares the one screen picked in that
dialog. The real dialog was answered on the build machine in September 2026,
with earlier code; since the desktop-portal library was updated on
2026-12-05, it has been checked only against a stand-in for the desktop.

**Keep a GNOME host unlocked and awake while it shares.** GNOME shares
nothing while its screen is locked or blanked. It puts its lock screen up when
the screen blanks for idleness even with automatic lock off, and refuses screen
sharing until someone at the computer wakes or unlocks it. A session that is
already sharing ends at that moment; the other computer is told only "screen
capture failed". A new start on a locked or blanked host is refused, and the
other computer says "the host's screen is locked or asleep; someone must wake
or unlock it at that computer (reason 9)". A host that was already locked when
asked keeps its grant; one that locks or blanks while a start is under way
loses it, and the next start shows the dialog again. For a test with nobody at the
Linux computer, it must not blank, and that is the step the test needs. In its
desktop session, note the old value first (`gsettings get
org.gnome.desktop.session idle-delay`), then run:

    gsettings set org.gnome.desktop.session idle-delay 0

In Settings this is Power › Screen Blank = Never. Turning the automatic lock off
too (`gsettings set org.gnome.desktop.screensaver lock-enabled false`, or
Privacy & Security › Screen Lock › Automatic Screen Lock off) is an optional
extra: by GNOME's sources, read by this project and not tried, the lock screen
comes up by idleness only when the blank does, so the extra matters only if
blanking is turned back on. If you set it, note its old value first (`gsettings
get org.gnome.desktop.screensaver lock-enabled`). Set back afterwards what you
changed. When nobody
answers the screen-sharing dialog in time, the other computer says "nobody
answered the screen-sharing question at the host; someone there must answer it
(reason 10)". The Linux window shows nothing of reason 9 or 10 (a host started
in a terminal prints "screen sharing did not start: …" there), and its banner
stays up until the other computer leaves. Tornect reads the lock from GNOME only: on another desktop a
locked screen fails as that desktop decides. None of this has been seen at a
GNOME desktop yet (read from the code and from GNOME's sources).

## Windows

You need Windows 10 (version 20H1 or later) or 11, 64-bit; Windows 10 is out
of Microsoft's support since 2025-10-14. Right-click the zip, Extract All, and
keep `lyrebird.exe` beside `tornect.exe`. The zip holds one folder,
`tornect-<version>-windows-x86_64`: when Extract All unpacks into a folder of
that same name, `tornect.exe` is one folder further down. Windows in S mode
runs only Microsoft Store apps, and Windows 10 on Arm cannot run this x64
build (Microsoft's documentation; not tried).

**Starting an unsigned program.** Neither the zip nor `tornect.exe` and
`lyrebird.exe` are signed. What Windows then does, as far as the Microsoft
pages read on 2026-12-06 say (none of it yet tried with this build):

- A file downloaded from the internet carries a mark saying so, and
  Explorer's Extract All passes the zip's mark on to the files it unpacks
  (Microsoft's blogs say so; its reference pages do not). Once you have
  checked the zip's SHA-256, you may take the mark off the zip before you
  unpack it: right-click the zip, Properties, tick **Unblock** on the General
  tab, OK; or in PowerShell,
  `Unblock-File .\tornect-<version>-windows-x86_64.zip`. That the unpacked
  files then carry no mark follows from the above; no Microsoft page says it.
  Unblocking is optional: the SHA-256 check shows only that the zip is the
  one the releases page lists (nothing is signed), not who made it.
- **SmartScreen:** the first time you open a marked `tornect.exe`, Windows
  may show a window titled "Windows protected your PC". To start it anyway,
  choose "Run anyway" (a blog by a Microsoft employee, not Microsoft's own
  pages, says it appears after "More info"). Every new version starts again
  with no reputation, so you may see it again after an update. On a computer
  an organisation manages, its administrator can take "Run anyway" away; this
  build then cannot run there.
- **Smart App Control** (Windows 11 only): look in Windows Security › App &
  browser control › Smart App Control. If it is **On**, Windows blocks
  unsigned programs and offers no way to allow a single one, and Unblock does
  not help: this build cannot run there unless Smart App Control is turned
  off. On recent Windows 11 updates it can be turned on again later, unless
  the computer sends no optional diagnostic data; then, and on older
  updates, turning it off lasts until Windows is reset or reinstalled. If in
  doubt, use another computer. If it blocks only `lyrebird.exe`, Windows may
  say "Smart App Control has blocked part of this app": Tornect then runs but
  cannot use bridges, and Windows Security › Virus & threat protection ›
  Protection history lists what was blocked.

Double-clicking `tornect.exe` opens the window, with no console window
(`tornect.exe` is a window program). Its close button ends every session with a
goodbye to the other side. The window works as "Using the window" below says;
Windows asks for no grant.

From a console in the folder (`cmd`), start each command with `start /wait`.
Without it `cmd` gives its prompt back at once, and the questions of `tornect
host` then share the console with `cmd`:

    start /wait tornect.exe doctor
    start /wait tornect.exe host
    start /wait tornect.exe connect <ID>

In PowerShell, type `cmd` first and use the same lines. Ctrl-C in that console
ends a `tornect.exe host` with a goodbye to the other side. Ctrl-Break, or
closing the console window, ends it at once, without one (none of this yet
tried on Windows). `tornect.exe doctor > doctor.txt` writes the report to a
file (`cmd` can give its prompt back before the file is complete: wait a
few seconds before you open it); on its `tor:` line it names the lyrebird it
found, which must be the `lyrebird.exe` beside `tornect.exe`.

**Ending sessions on Windows.** `start /wait tornect.exe panic`, run in a
second console, ends every session of the Tornect running for this home (the
default one, or the one `--home` names). It goes through Tornect's control
channel, a named pipe that only this Windows account can open (not yet tried
on Windows). Stop on the banner or on the "Tornect: sharing" window, the
window's close button, and Ctrl-C in the console where `start /wait tornect.exe
host` runs end them too.

**If Tornect cannot start on Windows.** If Tornect stops before its window
opens and no console shows it, a box titled "Tornect could not start" appears
once. For the window it gives the reason and the log folder. For `host`,
`connect` and `open-link` it gives the log folder and asks you to run the same
command from a command prompt to read the reason, which is written nowhere else
(not yet tried on Windows).

**Remote Desktop.** Run Tornect at the Windows computer's own screen if you
can, or have someone there. If you reach the Windows computer over Remote
Desktop to start Tornect there, sharing may stop when the Remote Desktop
window is closed or minimised (not yet tried): keep it open, connected and
not minimised for as long as Tornect shares. `tornect doctor` says which kind
of Windows session Tornect runs in, on its `windows session:` line. When no
one is connected to that session any more, the viewer's window of this
version says so in a Control session ("No one is connected to the other
computer's Windows session …"); a View only session's viewer is told nothing,
and nothing notices a picture that stops changing while the screen grab goes
on. Inside a Remote Desktop window, Ctrl+Alt+End belongs to Remote Desktop
(it opens the remote computer's Windows Security screen), so end sessions
with the Stop button of the sharing indicator, `tornect panic`, or another
`panic_key` under `[security]`. This project has tried no way of moving a
Remote Desktop session to the computer's own screen: Microsoft's page for the
command often named for it, `tscon`, does not describe that use, and says
"You can't connect to the console session." With another remote-control
program, nothing has been tried.

**A Windows computer left alone: sleep and lock.** A sleeping computer cannot
be reached, and this build does not keep Windows awake: the switches "Keep
this computer awake" and "Prevent idle lock while unattended access is on"
in Settings › Security are saved, but nothing acts on them yet. On Windows
11, Microsoft's current page gives 5 to 15 minutes as the default sleep time
of a plugged-in PC; set a longer one under Settings › System › Power &
battery › Screen, sleep, & hibernate timeouts, or run
`powercfg /change standby-timeout-ac <minutes>` (whether 0 means "never" is
not written on Microsoft's page for `powercfg`). No program can stop someone
from closing a laptop's lid or pressing the power button, or stop a screen
saver or a lock that the computer's own settings ask for. While the computer
is locked, Windows shows its lock screen on a protected desktop that programs
cannot see or control: a session then keeps its last picture, standing
still, for up to a minute before its capture ends, and files and the
clipboard pause (not yet tried on Windows).

**Bridges on Windows.** When Tornect uses obfs4 or Snowflake bridges, a
console window titled `lyrebird.exe` may open for each lyrebird it starts
(found by reading the code; not yet seen on Windows). Leave it open: closing
it ends the bridge.

**Log files.** On Windows they are in `%LOCALAPPDATA%\Tornect\logs\`, beside
`sessions.log` (*The log file* below); `tornect.exe doctor` names the folder.

## Using the window

**Your ID and invitations.** Home shows this computer's Tornect ID, with
**Copy ID**, **Copy invitation** and **Show QR code**. Send the invitation (the
ID, a `tornect://` link and where to download Tornect) to the other person over
a channel you trust; `tornect id --invitation` prints it too. Home also says
whether Tor is connected and whether this ID is reachable, which takes from a
few seconds to a few minutes after Tornect starts.

**Connecting.** Paste the other computer's Tornect ID, its `tornect://` link or
its whole invitation into the Connect field and press Connect. A link only
fills the field: it never connects by itself. The first time, both screens show
the same code: compare them (by phone, say), then press "Yes, the codes match"
on the side that connects and "The codes match: pair" on the side that shares.
The sharing side then asks "Deny", "View only" or "Allow control". Only a mouse
click answers "Allow control", "View only" and the two "codes match" buttons,
and only once the question has been on screen for a second: keys typed for
another program never answer it. Deny also works from the keyboard. A computer
you paired with stays on Home: **Knock** asks for a session again (the person
there answers), and **Check if reachable** asks whether it answers.

**The session.** The picture opens in its own window, with a toolbar:
**Quality** (Best quality, Balanced, Best performance; Settings › Display and
quality sets the default), **Screens** where the other computer has several and
shares them (Windows and X11), **Chat**, **Files**, the **Clipboard** switch,
**Send keys** (key combinations, in a control session), Pause my input, Save a
screenshot, Fullscreen and **End session**. Closing that
window ends the session too. The window says whether the picture comes
directly (local network or internet) or is relayed through Tor.

**While your screen is shared**, a banner and a small "Tornect: sharing" window
show it, each with a Stop button. The panic key, Ctrl+Alt+End by default
(`panic_key` under `[security]`), ends every session where the desktop lets
Tornect bind it: on Windows through a keyboard hook and, in the window and in
`tornect host` alike, a system shortcut for the same keys (neither yet tried on
Windows). While a window that runs as administrator is in front, the hook may
not see the keys; the shortcut is expected then to end every session as Stop
does (not confirmed on Windows), and a press only the shortcut sees suspends
no unattended access. `tornect panic` suspends a device only while its
unattended session has not ended yet, so run it instead of the key while such
a window is in front; once the shortcut has ended the session, keep the device
out with `tornect unattended suspend <device>` or `tornect unattended off` (or,
where Tornect's window is the host, Suspend on the device's row or Turn off in
its Settings › Security: a window opened beside `tornect host` cannot change
grants, so there the two commands are the way). Tornect's note after such an
end says the same, at most once a minute. If Ctrl+Alt+End ends nothing there, use
Stop or `tornect panic`. Keys the other computer holds down in a Control
session may still keep the shortcut from firing there (not yet tried on
Windows), and so may presses and releases of Ctrl or Alt that it sends over
and over. Keys the other computer sends into a Control session can end
sessions the same way, never more. On Windows, press the chord with the
dedicated End key, not the one on the numeric keypad: the other computer can
switch NumLock on, and the keypad's End then ends nothing (read in the code;
not yet tried on Windows). On Windows the
readiness row "Panic key" (Settings › Security) is a warning, a yellow badge,
whenever the key is bound,
and it reads "Panic key: unavailable" once Tornect has stopped watching the
key. While Tornect hosts on Windows it holds Ctrl+Alt+End for itself, and the
same keys with Shift, the Windows key or both added (a `panic_key` with one
modifier takes up to eight combinations, such as Ctrl+Shift+End and
Ctrl+Shift+Home for Ctrl+End and Ctrl+Home, or Win+Ctrl+F4, which closes a
virtual desktop, for Ctrl+F4). Each of them ends every session. Pressed at the
keyboard where the keyboard hook sees it, the chord itself, alone or with only
the Windows key added (the hook does not count that key), is a press of the
panic key: it ends sessions as `tornect panic` does, suspending the unattended
access of each device whose unattended session it ends, and two such presses
within 2 s turn unattended access off
(*Unattended access*); every other press of these keys, and any the other
computer sends, ends every session as Stop does and nothing more (read in the
code; not yet tried on Windows). Programs that use these keys (Hyper-V's
Virtual Machine Connection, a Remote Desktop client started on that computer)
may no longer receive them; set another `panic_key` under `[security]` if you
need them there. A second Tornect host on the same Windows desktop gets no
system shortcut if its `panic_key` is one of the combinations the first
holds. On Linux it is bound
through the desktop's global-shortcuts portal (the desktop may ask you to
confirm the key; `tornect host` says at start that it asks). Tornect waits at
most a minute for each of the portal's answers: a question nobody answers
leaves the key unbound until Tornect is started again. On GNOME it was not bound when tried on the build
machine: the portal answered "An app id is required", and the window said
"Panic key: unavailable". Where it is not bound, use Stop or `tornect panic`.
`./tornect gui --no-host` only connects to
others, publishing no ID and answering no one. On Linux, Ctrl-C in the terminal
that started the window, or a `kill`, closes it the same way, ending every
session with a goodbye.

## Chat, clipboard and files

The picture window's toolbar has **Chat**, **Files** and a **Clipboard**
switch. What someone connected to *this* computer may use is set in Settings ›
Sharing, and every switch there is on by default:

- **Chat**: they can write to you, and you to them, in any session.
- **Clipboard**: when they control this computer, text copied here during the
  session can be pasted there, and the other way round. Text a password
  manager marks as private is not shared.
- **Receive files**: when they control this computer, they can send files.
  Files go to Downloads › Tornect and never replace a file there.
- **Let them see and copy files**: when they control this computer, they can
  see and copy **any file you can open here**. Tornect's own folders are never
  shown.

Turn off what you do not want before you accept: a change applies to sessions
that start afterwards. During a session, **Turn off clipboard and files** under
the session's line in the banner takes them away for the rest of that session
(chat stays). The clipboard and files need input that actually reaches this
desktop: a View only session gets chat only, and so does a control session
whose input reaches nothing here (on a Wayland desktop, a grant made without
**Allow Remote Interaction**). Files and the clipboard pause while this computer
is locked (on Linux only with a screen locker that tells the system, as GNOME's
and KDE's do; xscreensaver and swaylock do not pause them), and up to a second
of access can follow a lock.

Limits (`[services]` in `config.toml`): each file up to 2 GiB (`max_file_mib`);
up to 8 GiB (`session_quota_mib`) and 1,000 files received in one session; 1 GiB
of the disk always kept free (`keep_free_mib`). Files go one by one, never a
folder. Files you download from the other computer go to your Downloads ›
Tornect. A file dropped on the picture window is sent, on Windows and X11 (not
on Wayland).

When a folder or file cannot be shared, the window says why: the other
computer's account cannot open or read it, it is not in the places the other
computer shares, or it is Tornect's own. Folders that account cannot open are
not listed. Files can be sent only from this computer's shared places: on
Windows, its own drives, not removable or network drives. A computer on
`v0.1.0-slice.2` that views this one shows the first two reasons as "This
folder cannot be opened." or "it could not be copied.".

Your own clipboard goes to the computer you view only while **Share my
clipboard** (Settings › Sharing, `[viewer] clipboard_sync`, off by default) or
the picture window's Clipboard switch is on; in the first session with a
computer you just paired with, only the window's switch turns it on. In the
same way, text the viewer copies reaches this computer only while the viewer's
own switch is on.

On a Wayland desktop this computer shares no clipboard while `[services]
wayland_clipboard` is off, as it is by default. Turning it on makes the
desktop's screen-sharing dialog ask again (that grant is kept apart, in
`portal-restore-token-2`), and it is not yet tested on GNOME. Over Tor, files
and clipboard text move at about 200 KB/s. `tornect host` on the command line
offers none of these: its sessions carry the picture and input only.

## The command line

The command line can host and connect too, one role per terminal (on Windows,
`start /wait tornect.exe …` as above):

    ./tornect host              # share this desktop; answer pairing and session questions here
    ./tornect connect <ID>      # connect to a host; compare the code, then wait for its answer
    ./tornect ping <ID>         # is that host reachable over Tor? (no pairing needed)
    ./tornect panic             # end every session the running host serves
    ./tornect id --invitation   # print this computer's invitation

`connect` and `ping` also take a `tornect://` link, or a whole invitation in
quotes, in place of the ID. `tornect host` prints `Tornect ID: …` once Tor has
started (on a terminal, or with `--evidence`) and `REACHABLE` once the address
is published, typically one to a few minutes later. For a new device it shows the code and
asks you to type `yes` if it matches the other screen; for each session it asks
for `a` (allow control) or `v` (view only). Anything else, or no answer within
60 s, refuses. `tornect connect` shows no picture (use the window for that): it
pairs, asks for the session and reports what it receives until Ctrl-C;
`--quality best-quality|balanced|best-performance` picks the quality and
`--screen <1..16|all>` the other computer's screen. `--capture test-card` (for
`host` and `gui`) shares a synthetic picture instead of the desktop.
`./tornect --help` lists everything, including `--bridges`, `tor-check`,
`devices` and `paths`. For a bug report, add `--log debug`: without it the
terminal shows only warnings and errors, and the log file below holds the
detail too.

**The log file.** The window, `tornect host`, `tornect connect` and
`tornect open-link` write a log file, one a day, named `tornect.<date>.log`
(the date in UTC), and keep the last 7 of them: older ones are deleted when a
new one is opened. On Linux it is in
`~/.local/share/tornect/logs/`, on Windows in `%LOCALAPPDATA%\Tornect\logs\`
(with `--home` or `TORNECT_HOME`, in `logs` under that folder), beside
`sessions.log`; `tornect doctor` prints the folder. An empty `sessions.log.lock`
beside it is what keeps two Tornect processes from writing `sessions.log` at the
same moment; it holds nothing. The log file holds Tornect's own lines
from INFO up and every warning, at most 20 MiB a day: when a day's file reaches
that, a line says it is full, and until midnight (UTC) only Tornect's own
warnings and errors are added, up to 2 MiB more, so the seven files never take
more than about 154 MiB. On Linux the files can be read by your account only.
In the fields of Tornect's own lines, names, labels, Tornect IDs, device keys
and addresses read `<redacted>`, with or without `--log-identifiers`; but
message and error texts are written as they are and can name a file path, a
warning of a library Tornect uses (Tor's, for one) can name your Tornect folder
and the first characters of this computer's Tornect ID, and with `--log debug`
or `TORNECT_LOG` every library adds its own debug lines, in its own words.
Rotate ID deletes the log files (today's is emptied), also when the `logs`
folder is a link to another folder (a link whose target cannot be reached, an
unplugged disk for one, is passed over without a word); a file it cannot delete (one that another
program holds open, for one) stays, and `tornect rotate-id` says how many
stayed (Rotate ID in the window writes that count only to a terminal it was
started from, so on Windows it is not seen). To make it detailed, run `./tornect --log debug` (or
`./tornect host --log debug`); for a window you open by a double-click on
Windows, add a user environment variable `TORNECT_LOG` with the value `debug`
(Start menu: "Edit environment variables for your account"), open Tornect, and
delete the variable when you are done; on Linux, start it as
`TORNECT_LOG=debug ./tornect`. To keep no log file at all, add `--no-log-file`,
or set `TORNECT_NO_LOG_FILE=1`. To send it, attach that day's
`tornect.<date>.log` to your report after reading it: it can hold file paths,
error texts and the first characters of your Tornect ID. The window's diagnostics report (Settings, About) says whether
a log file is kept and for how long, not where. When a session that tried a
direct connection goes over Tor instead, the log file of each computer that tried
it gets a line starting `direct path given up`, with counts only (no address,
port or ID): send those lines from both computers with your report.

## Direct connections

After the sharing side accepts a session, the two computers try to connect
straight to each other, which is much faster than Tor: on the same local
network, or across the internet when their routers let them. The picture,
input, chat, clipboard text and files then go over that connection, which is
encrypted (QUIC, each computer checking the other's key). Tor still finds the
other computer, checks who it is and carries the question, and the two
computers exchange their addresses over Tor only after the accept. When no
direct path is ready within 8 seconds, the session goes over Tor as before.
A `config.toml` written by `v0.1.0-slice.2` holds `punch_timeout_ms = 4000`;
this version reads exactly 4000 as the new 8 s default, and writes 8000
the next time it saves its settings. To keep a short window on purpose, set
another value (for example 3999).
`tornect connect` prints which way the picture went: `ROUTE direct lan` or
`ROUTE direct internet` (each with `ipv6` after it over IPv6), or `ROUTE tor
<reason>`; `tornect host` prints `SESSION ROUTE <session> lan`, `direct` or
`tor`.

**What a direct connection reveals.** A computer you accept, a view-only one
included, learns this computer's IP addresses: its local-network address, its
public IPv4 address (the one your router shows the internet) and one global
IPv6 address (a temporary one where the system has one). A computer you
connect to learns yours in the same way. A computer that is refused, or never
paired, learns nothing. Two other parties take part:

- **A public STUN server.** To find this computer's public address, each
  computer asks one public STUN server per session (a second only when the
  first does not answer), by default from Cloudflare, Google, Twilio or
  Nextcloud; the list is `stun_servers` under `[network]` in `config.toml`.
  That server sees this computer's IP address and when a session starts, never
  which computer it connects to (when both computers use the same list, as with
  the default) and never the picture. Tornect looks these servers' names up
  once Tor is connected and every 10 minutes (while none has answered, every
  30 to 60 s and at the start of each session), so the DNS resolver this
  computer uses can tell that Tornect runs with direct connections on.
- **This network's router.** Each computer asks its router (PCP or NAT-PMP
  first, UPnP otherwise) to open one UDP port for the session. A UPnP opening
  shows as "Tornect" in the router's settings; Tornect's PCP and NAT-PMP
  requests carry no name, so the router lists those under its own label or
  none. The opening is closed when the session ends; if Tornect stops first, most
  routers drop it within 10 minutes, and Tornect removes it at its next start.

Your internet provider can see that the two computers exchange encrypted
traffic directly, and may recognise it as Tornect. The sharing side is told
before it decides: the window's question says that accepting also lets the
other computer learn this computer's internet address, and `tornect host`
adds a `note:` line saying so to its question; once Tor is connected it
also prints `NOTICE direct connections are on: …`. The window shows a one-time
notice with the switch; until you press OK there, it keeps unattended sessions
on Tor.

**Keeping sessions on Tor.** Switch off "Allow direct connections (faster;
the other computer learns your IP address)" in Settings › Connection, or set
`paranoid = true` under `[network]` in `config.toml`: every session then goes
over Tor, and computers you connect to never learn your IP address. `tornect
connect --tor-only` does the same for one session, and "Pictures and input
through Tor only" in an unattended grant for that device. Under the switch,
"Use public STUN servers" and "Ask this network's router to open a port (UPnP,
NAT-PMP, PCP)" turn those two off; the other computer then still learns this
computer's internet address from the direct connection itself. `lan_only =
true` under `[network]` keeps sessions on the local network in both
directions: no STUN server or router is asked, and a session that cannot
connect directly ends instead of going through Tor. A session without a
picture (`tornect connect --no-video`) is the exception: it is kept from any
network, over Tor, and carries no picture, input or files. Direct connections are off
while Tor reaches the network through a bridge, because they would show that
network that Tornect is in use (`direct_with_bridges = true` under `[network]`
allows them anyway). `tornect doctor` says whether direct connections are on,
whether STUN servers and the router are asked, and which kinds of address this
computer has, never the addresses themselves.

**Firewalls and routers.** A direct connection is UDP. On Windows, Windows may
ask whether Tornect may communicate on your networks (whether it asks at a
start, at `host` or at the first direct connection has not yet been seen with
Tornect): allow it.
Microsoft's pages say that allowing needs an administrator; that cancelling,
or answering from an account that is not an administrator whatever it clicks,
creates rules that block the program; and that Windows does not ask again
until those rules are deleted. To change the answer later: Windows
Security › Firewall & network protection › Allow an app through firewall ›
Change settings (an administrator password may be asked). The rule is for the
program's full path, so a copy unpacked into another folder may be asked
about again. The window's hint calls Windows' button "Allow access"; the
dialog's words are not confirmed by any Microsoft page read. When no direct
path forms, the session goes over Tor. When the other computer's probes
arrive but none of this computer's is answered, `tornect connect` prints
`ROUTE tor no-path-firewall` and the window says that the other computer's
firewall may be blocking Tornect. Tornect picks a new UDP port for each
session; `direct_port = <port>` under `[network]` (1024 or above) fixes it, for
a firewall rule or a port forwarded by hand. Behind some routers and
carrier-grade NATs no direct path can be found: the session then goes over
Tor.

**VPNs.** When a route of this computer goes through a VPN tunnel or virtual
adapter, or IPv4 and IPv6 leave by different network adapters, direct
connections over the internet use the tunnel only. `tornect doctor`'s
`network:` line then names the cause after `VPN mode:`, and when such a session
finds no direct path, `tornect connect` adds it to the route line: `ROUTE tor
no-path (VPN mode here: …; tornect doctor explains)`.

## Where Tor is blocked

Tornect finds its own way to Tor. By default (**Automatic** under "How to
reach Tor" in Settings › Connection, `bridges = "auto"` under `[tor]` in
`config.toml`) it tries Tor directly, then the built-in obfs4 bridges, then
Snowflake, both through the bundled lyrebird. After one start on which Tor
directly failed and a bridge worked, the next start still tries Tor directly
first and that bridge second; after two such starts in a row (or with a bridge
an earlier version remembered), that bridge is tried first and Tor directly
last. "Tor without
bridges", "obfs4 bridges" and "Snowflake" use that one way only, and
`--bridges auto|off|obfs4|snowflake` picks the way for one run. Where the
built-in bridges are blocked too, get private bridge lines (obfs4, webtunnel or
snowflake) from bridges.torproject.org and paste them under **Private
bridges** in Settings › Connection (`bridge_lines` under `[tor]`): they replace
the built-in bridges of their kind (obfs4 and webtunnel lines the obfs4 ones,
snowflake lines the Snowflake ones), and Automatic no longer tries Tor
directly. A line that does not parse is named by its line number only. Both
choices apply the next time Tornect starts; `tornect tor-check` reports which
way reached Tor. While Tor uses a bridge, direct connections are off ("Keeping
sessions on Tor" above). So with Automatic, two starts in a row that needed a
bridge (a host started at login before the network is up, on two boots, is
enough) keep every later session on Tor, with no expiry: `tornect doctor` then
shows `direct connections: off while Tor uses a bridge`, and under it how many
starts in a row needed a bridge. If this network does not block Tor, `tornect
--bridges off tor-check` checks Tor directly (the network can see that attempt)
and, if it works, forgets the bridge, so the next start tries Tor directly
first; it prints only `TOR OK via direct in … s` and does not say that it forgot the
bridge (this reset has run in tests only).
The built-in bridges have reached Tor on the build machine, each one forced,
but not yet on a network that really blocks Tor; on 2026-12-05 a computer
sharing through Snowflake was reached, and one sharing through the built-in
obfs4 bridges was not, in two tries of 14.5 and about 20 minutes. Private
bridge lines have been
tried only in tests. On Windows, see "Bridges on Windows" above.

## Unattended access

Unattended access lets a device you paired connect to this computer without
anyone here answering, for example to reach your own computer from elsewhere.
It is off until you turn it on, and you give it to each device yourself, with a
password, on this computer only.

1. Pair with the device you will connect from, and hold one ordinary session
   with it that you accept here. (The Headless box preset, or `tornect
   unattended grant --waive-attended-check`, skips that, and the waiver is
   logged.)
2. On Linux, install polkit's policy file first ("The password dialog on
   Linux" above). On Wayland, give the screen-sharing grant ahead (**Grant
   screen sharing**): nobody will be here to answer the desktop's dialog.
3. In the window, open Settings › Security › Unattended access, choose **Turn
   on for a device…**, pick the device and a preset (My machines: control, with
   3 s for someone here to press Block; Helping someone: view only, asks before
   starting; Headless box: control, with no block window), and confirm with
   your OS password. The window shows the device's password, five words, once:
   write it down.

On Linux the command line does the same: `tornect unattended on`, then
`tornect unattended grant <device> [--preset my-machines|headless-box|helping-someone]`,
which asks you to type the password twice; it is never taken from the command
line. On Windows, give access in the window: the Windows command line cannot ask
for a password yet. Turning unattended access on shows an **emergency stop
code** once: write it down and keep it away from this computer. Given from
another of your devices, it turns unattended access off here and removes every
grant.

From the other device, press **Connect with password** on that computer's card
on Home and type the password; once that has worked, the card's **Connect** does
it, and **Knock** asks for an ordinary session. Depending on the access's
setting ("Ask before starting", on for Helping someone), someone there is asked
first or can block the session. On Linux, `tornect connect
--unattended <ID>` does the same from a terminal, without a picture; on Windows
that command works only with a password remembered in the window. An unattended
session shows the sharing banner and the "Tornect: sharing" window like any
other, and Stop or `tornect panic` ends it. A Tornect started at sign-in serves
unattended sessions only once its sharing indicator has been shown.

`tornect unattended status` lists the grants and what is not ready, `tornect
unattended revoke <device>` removes one, and `tornect unattended off` (or Turn
off in Settings › Security) turns unattended access off and ends its sessions;
the grants are kept. That is the way to rely on, whatever the panic key can do
(like every change of unattended access, it is refused, with a message, while
`sessions.log` cannot be written: a full disk, for one; a refused `off` ends
no session either, so end them with Stop, the panic key or `tornect panic`,
which still work then). The panic key
pressed twice within 2 s turns it off too, where the key is bound (the
readiness row "Panic key" says whether it is) and both presses reach Tornect's
keyboard watcher: on Windows a press that only the system shortcut sees
(likely while a window that runs as administrator is in front) ends every
session and nothing else, and on Linux the key works only where the desktop's
global-shortcuts portal bound it, which GNOME did not on the build machine
(*Using the window*). `tornect panic` never turns it off, however often it
runs (the README of `v0.1.0-slice.2` said that two runs within 2 s did): it
ends every session and suspends the unattended access of each device whose
unattended session it ended, until you resume it, but leaves unattended access
on, and every other device's access with it.
An unattended session between two machines over Tor has not yet been run, only
tests.

## Installing (optional)

Tornect runs from the unpacked folder and needs no install. To keep a copy where
it stays, and to make `tornect://` links open Tornect, close Tornect, open a
terminal in the unpacked folder and run `./tornect install` (`start /wait
tornect.exe install` on Windows): the copy that is not installed is not on your
`PATH` yet. Like `service install`, it asks for your OS password first, and it is
refused while a remote session is live or ended less than a minute ago. At the
end it asks "Start Tornect when I sign in? [y/N]"; a yes asks for the password
again. `tornect uninstall` removes the start at sign-in, the link registration,
the menu entries and the copy; your pairings, grants and settings stay.

- **Linux:** the program goes to `~/.local/bin/tornect`, with a menu entry and
  the handler of `tornect://` links (`~/.config/mimeapps.list` is changed only
  where no other program handles those links, and the install says what it
  did), and lyrebird, checked against the SHA-256 compiled into Tornect, to
  `~/.local/bin/pt/lyrebird`, where the installed copy finds it. Install from
  the unpacked folder: a copy with no `pt/lyrebird` beside it installs without
  lyrebird, says so, and its installed copy cannot use obfs4 or Snowflake
  bridges. The password dialog needs polkit's policy file ("The password dialog
  on Linux" above).
- **Windows:** the program goes to `C:\Program Files\Tornect\tornect.exe`, with
  a Start-menu entry and an Apps-and-features entry: your password, then two
  Windows administrator prompts. The first copies `tornect.exe` and
  `lyrebird.exe` together; lyrebird is checked against the SHA-256 compiled into
  Tornect before that prompt and kept open, so that nothing can change it, until
  the install ends, and the copy in Program Files is checked again before
  anything points at it. Install from the unpacked folder: a copy with no
  `lyrebird.exe` beside it installs without lyrebird, says so, and its installed
  copy cannot use obfs4 or Snowflake bridges. It is refused with `--home` or
  `TORNECT_HOME`, and over an earlier install. `tornect uninstall` is refused
  while a device has administrator access; run from the installed copy, or from
  Apps and features, it leaves the folder to be removed at the next restart.

To upgrade, run `tornect uninstall`, then `./tornect install` from the new
release's folder (on Windows, after the restart the uninstall may ask for).
Without installing, `tornect://` links do not open Tornect: paste the invitation
into the Connect field instead. Not yet tried at a real Linux desktop or on
Windows.

## Start at logon

`tornect service install` registers Tornect (this executable) to start after
you log in; `tornect service status` shows what is registered; `tornect service
uninstall` removes it. Started at login, Tornect runs in the background with
its window minimised where the desktop allows it; a request raises the window.
Unattended sessions wait until its sharing indicator has been shown. Starting
at sign-in means a Tor connection at every sign-in: your local network and your
internet provider can see that this computer uses Tor. Installing and removing
ask for your OS password (the change widens access) and are refused while a
remote session is live or ended less than a minute ago. Nothing starts before a
login: Tornect never turns on automatic login, so after a reboot the computer
stays unreachable until someone logs in. Run `service install` from a folder
only you can change, and not from a folder you shared with other accounts, even
inside your home or user folder: the check reads owners, permission bits and
folder names, not access lists. A `tornect host` started without a terminal (by
a script, or by the systemd user unit an earlier version registered) is another
matter: the host answers pings only and refuses every session, because it has
no window or terminal to show one.

- **Linux:** an XDG autostart entry, `~/.config/autostart/tornect.desktop`,
  which your desktop runs when your graphical session starts
  (`tornect --background`). `service install` removes the systemd user unit an
  earlier version registered (`tornect-host.service`), and `service status`
  names one that is still there. `service install` is refused while a Tornect
  host runs for this home: close its window, or stop it with Ctrl-C in its
  terminal (`systemctl --user stop tornect-host` for a host that the older unit
  started), so that what is registered is the `tornect` you run. Keep `tornect`
  in a folder only you (or root) can change: `service install` refuses a
  `tornect` another account could replace (under `/tmp` or a shared folder, or
  owned by another account) and a path with `$`, quotes or backslashes. The
  password dialog is polkit's `org.tornect.autostart` action, so polkit's
  policy file must be installed first ("The password dialog on Linux" above).
  Remove it with `tornect service uninstall` (or by deleting the file). Whether
  GNOME or KDE minimise the window, and whether the entry runs inside your login
  session, is not yet checked.
- **Windows:** a Task Scheduler task `\Tornect` that runs
  `tornect.exe --background` when you log on: Tornect's window, minimised. The
  password dialog is Windows' secure credential prompt: choose your password,
  not a PIN. An account that signs in only with Windows Hello (a PIN, a face or
  a fingerprint) or a passwordless Microsoft account has no password to type
  there, so it cannot make any change that widens access (`service install` and
  `uninstall`, `unattended on`, `grant`): Tornect refuses them. `service
  install` refuses a `tornect.exe` outside your user folder or
  `C:\Program Files`, where another account could replace it. The task never
  runs elevated (one that an earlier version registered elevated is removed
  first, through Windows' prompt). Administrator access is given per session,
  by a separate helper that Windows starts with its own prompt, and this build
  keeps that helper switched off. On an administrator account set to elevate
  without prompting, a session with control could make itself administrator
  unasked, so this build shares View only there. Where User Account Control is
  off, every program runs as administrator: a session with control is then
  administrator access, offered only as "Allow as administrator" after
  Tornect's own confirmation (a copy not under `C:\Program Files` offers View
  only there). A `--home` or `TORNECT_HOME` directory is refused on Windows.
  Close a running Tornect (or press Ctrl-C in the console of a
  `start /wait tornect.exe host`) before `tornect service uninstall`; `schtasks /Delete /TN
  Tornect /F` also removes it. Not yet tried on Windows.

## Where Tornect keeps its state

`tornect paths` prints the directories: the keys of this machine's Tornect ID,
the paired devices, `config.toml` and `sessions.log` (every pairing and session,
kept on this machine). The settings this README names under `[network]`,
`[tor]`, `[services]` and the like go in `config.toml`: `tornect config path`
prints where it is, `tornect config init` writes one with every default where
there is none, and `tornect config show` prints the settings in effect. A key
`config.toml` holds that no setting reads, misspelled or in the wrong table
(for example `paranoid = true` above `[network]`), is ignored and named by its
path in a warning, by `tornect doctor` and at the top of `tornect config show`,
with the table it belongs in when there is one; fix it there, since the setting
it meant keeps its default. `--home <dir>` (or `TORNECT_HOME`) puts all of it
elsewhere, so two copies can run side by side on one machine. On Windows that
directory must be inside your user folder (`C:\Users\<you>`), and Tornect
refuses one elsewhere: it does not yet give its directories permissions of their
own, and anywhere else other accounts on the PC could read and change its keys.

## A new Tornect ID

Settings › Security › **Rotate ID…** gives this computer a new Tornect ID and
deletes the old one's keys. Every pairing stops working (each device pairs
again, with the new ID), unattended access is removed for every device, and
the unattended passwords this computer remembers for others are deleted, and so
are this computer's daily log files, which can name the old ID (today's is
emptied; see *The log file* for when they stay). The
dialog names the devices that lose access and asks you to type ROTATE; Tornect
then ends every session, closes, and shows the new ID when you start it again.
`tornect rotate-id --yes` does the same from a terminal while Tornect is
closed. The command line's rotation ran on the build machine in August, on
older code; Rotate ID in the window has run only in tests.

## What has been tried, and where

Everything in this build has unit and in-process tests (`docs/VERIFICATION.md`
in the source lists each one). What has run live, up to 2026-12-08, was run on
one machine at a time, the build machine (Ubuntu 26.04, GNOME on Wayland, a
virtual GPU), between two Tornect homes on it, over the real Tor network; the
release notes of this pre-release list each run with its date:

- **Linux:** Tor directly and through obfs4 and Snowflake bridges; pairing,
  attended sessions and `tornect panic` from the command line; the test card
  and the Wayland desktop's picture over Tor (about 3 pictures a second for a
  large desktop), and the desktop's pointer injection at the console; a
  pairing request from one window to another over Tor, which the host accepted
  (the requesting window's code check ran out unanswered, so that side kept
  nothing), and the first-run grant (September 2026); sessions whose picture
  took a direct path across the internet between the two homes, through the
  machine's own router (2026-12-01 and 2026-12-05); and, after the move to
  Arti 0.49 and lyrebird 0.10.0 (2026-12-05), the Tor tests, a computer
  reached through Snowflake, and the published `v0.1.0-slice.2` program and a
  newer build in sessions with each other in both directions.
  **Not yet:** a whole session in the window with a person at the screen, keys
  over Tor, the desktop's sharing dialog since its library was updated,
  polkit's dialog, `tornect install` and the start at sign-in at a real
  desktop, a real X11 desktop, KDE, invitations and `tornect://` links in a
  browser, the quality presets over Tor, switching screens, chat, clipboard
  and files over Tor, unattended access, a computer sharing through the
  built-in obfs4 bridges, and every direct connection between two machines (on
  one local network, through real routers, over IPv6 or through a VPN).
- **Windows:** **nothing has run on a Windows desktop yet.** GitHub's Windows
  Server runner ran the workspace's tests built for Windows, with no one at its
  screen, and the published `v0.1.0-slice.2`'s `tornect.exe --version`, `id`
  and `doctor`; Wine, which is not Windows, ran the program's start and part of
  the tests. The window, capture and input, the console behaviour, the control
  channel, the start-up box, the Remote Desktop notices, the panic key, the
  firewall prompt, SmartScreen, the install in Program Files, Task Scheduler
  and the secure credential prompt are untested.

## Known limitations of this build

- Unless the two computers can reach each other directly, everything travels
  over Tor: at most about 16 pictures a second, and a few a second for a large
  desktop. Either way, Tor takes from
  seconds to minutes to find the other computer.
- A direct connection across the internet has run live only between two
  Tornect homes on one machine, through a router that sends that machine's
  own traffic back to it: not yet between two real homes, through carrier
  NATs, over IPv6, through a VPN, or on Windows.
- No session has yet been held between two machines, and nothing has run on
  a Windows desktop.
- A GNOME host must stay unlocked and must not blank while it shares ("Keep a
  GNOME host unlocked and awake while it shares" above), and a Windows host
  must stay awake: this
  build does not keep a computer awake (*Windows*).
- With Automatic, two starts in a row of Tor that needed a bridge keep later
  sessions on Tor until `tornect --bridges off tor-check` (*Where Tor is
  blocked*).
- Three pairings refused by a person ban a device for an hour or more; a
  request nobody was asked about, or one the window takes away, never counts.
  `tornect devices --clear-refusals all` lifts bans while no host runs (step 6
  of *Testing between two computers*). A host that cannot ask (no terminal)
  answers every pairing as unanswered, so nothing can pair with it (step 5
  says how to tell, on Windows, whether the host can ask).
- On Windows, the program may be stopped by SmartScreen or Smart App Control,
  and a console window titled `lyrebird.exe` may open when bridges are used
  (*Windows*).
- The quality presets' sizes and rates are provisional until measured over
  real Tor and real direct paths. Video is software H.264 only (no GPU
  encoding), and there is no sound.
- A Wayland host shares the one screen picked in its dialog (no Screens menu),
  and no clipboard (`[services] wayland_clipboard`, off until checked on
  GNOME).
- Over Tor, files and clipboard text move at about 200 KB/s.
- A session over Tor can end at once, before any picture, when the Tor
  connection of that moment is very slow: the viewer says `MEDIA FAILED:
  binding the media stream over Tor: the host closed the media stream without
  answering` (the window: `No picture from "<name>": binding the media stream
  over Tor: the host closed the media stream without answering`), the host's
  terminal `media stream closed: it did not prove a live session`. Nothing is
  wrong with the pairing: connect again. It ended 2 of 33 sessions in trial
  runs on the build machine on 2026-12-08 (there with a `v0.1.0-slice.2`
  viewer, whose line lacks "over Tor").
- An unattended session has not yet been run between two machines over Tor
  (only in tests), and polkit's password dialog has not yet been tried.
- On GNOME, the "Tornect: sharing" window cannot stay above other windows
  (Wayland does not let it); GNOME shows its own screen-sharing icon.
- The zips and the programs are not signed.
- No tray icon: closing the window stops Tornect (minimise it to stay
  reachable). Tornect does not update itself.
- For a bug report, run with `--log debug`: without it the terminal shows only
  warnings and errors, and the log file (*The command line* above) holds
  Tornect's own INFO lines too. Fields that name someone stay redacted on the
  terminal unless `--log-identifiers` is given, and in the log file whatever
  that switch says; message and error texts and other libraries' lines are
  written as they are (*The log file* above).
- A computer on `v0.1.0-slice.2` that asks a computer on this build to pair
  while this one is refusing pairings (too many requests, a temp-ban, one
  already in flight) stops with a protocol error instead of "refused": update
  both computers. A new device now has 20 s after the host's first answer to
  send its pairing request (the client does so at once), and an attempt that
  broke off after that answer counts toward the limit per device (3, then
  one every 100 s).

## Licences and source

Tornect is free software under the GNU General Public License, version 3 or
later (`LICENSE`); `BUILD-INFO.txt` names the commit this build came from.
The program also contains other people's code under their own licences:
`THIRD_PARTY_LICENSES.txt` names every part, with its version and licence, and
holds their licence texts. lyrebird is BSD-2-Clause and contains
GPL-3.0-or-later code; its source is the tag `0.10.0` at
https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/-/tags/0.10.0
(`THIRD_PARTY_NOTICES.md`).
