# Tornect 0.1.0, the pre-release `v0.1.0-slice.3` (the beta): what is new since slice.2, in full

This file is part of the release notes of `v0.1.0-slice.3`. The release page,
https://github.com/Mxrider007/Tornect/releases/tag/v0.1.0-slice.3, summarises it, because a release page on GitHub
holds at most 125,000 characters (the limit other projects report from GitHub's Releases API; not tried by this
project). Like the notes on that page, it says what was done and seen and nothing more; a section named in italics,
such as *Known limitations*, is a section of that page.

## What is new since slice.2

`v0.1.0-slice.2` was published on 2026-12-01 at `4ea8a837`. Since then: the dependency updates of 2026-12-05/06
and the advisories they answer; an internal audit of the whole program (2026-12-05) and the fixes of its first
round; a security review of that round (2026-12-06), whose three medium findings were fixed by three follow-up
groups; the fix groups release-tooling, release-tooling-2, r2-windows, portal-token and r2-host-cli-3; group
followups-b3 (lows of the review of group followups-b2: the log file and the keystore's lock on Windows) and group tor
(a stranger's hold on the host's rendezvous slots, the remembered bridge, the Tor listener's lines); the update of
serde_json for three advisories of 2026-12-08; group r2-host-cli-1 (the STUN-name retry, the 8 s punch window, a
vanished viewer's attended reconnect, a question nobody was asked told apart from a refusal, and a command that lifts a pairing
ban); group r2-ui (the escape chord on other keyboard layouts, the names a host declares, padded file names, the
window's republishing state, the banner's level); and group linux-host-1 (a locked or blanked GNOME host and an
unanswered screen-sharing dialog told as such, the polkit revocation's sessions, the Linux panic key's bind bounded to
a minute, the re-authentication refusal told whole, the portal session's end and Revoke), whose merge into `main` had
one conflict resolved by hand, read since by the integration security review's third part (*Security reviews*); and
group integration-1 (the session log's key for a host without its unattended store or beside a store that failed
closed, and for the writers outside the store); group followups-b4 (the keystore's temporary files and the log purge's
count, after the review of group followups-b3); and group integration-2 (the Windows panic key's system hot key with
keys a viewer holds down, its readiness row, its stopped watch and a note for an end it alone made).
Each group of 2026-12-06 to 2026-12-08 was written by an author, then read by a security reviewer and by a second
reviewer who took each fix away to see its test fail, then corrected where they blocked something
(`docs/VERIFICATION.md`, sections *The second build VM's fix groups*, *The fix groups merged into `main` on
2026-12-08*, *The groups followups-b3 and tor, and the serde_json update*, *The groups r2-host-cli-1 and
r2-ui*, *Group linux-host-1*, *Group integration-1*, *Group followups-b4* and *Group integration-2*). "VERIFIED (unit)" below means unit, property and in-process tests on the build VM; **nothing in this
section has been run between two machines, by a person at a real desktop, or on a Windows desktop**, and a fix for
Windows has run on Windows at most in CI's tests (*What works live*).

### What you will meet

| What | How it was checked |
|---|---|
| **The log file.** The window, `tornect host`, `tornect connect` and `tornect open-link` write `tornect.<date>.log` (the date in UTC), one a day, and keep the last 7: on Linux in `~/.local/share/tornect/logs/`, on Windows in `%LOCALAPPDATA%\Tornect\logs\` (with `--home`, in `logs` under that folder), beside `sessions.log`; `tornect doctor` names the folder. At most 20 MiB a day, then only Tornect's own warnings and errors, up to 2 MiB more; on Linux readable by your account only. Fields that name a device, a person or a computer read `<redacted>`; message and error texts do not, and a warning of a library (Tor's, for one) can name your Tornect folder and the first characters of this computer's Tornect ID. `--no-log-file` or `TORNECT_NO_LOG_FILE=1` keeps none. Lines a stranger can provoke once per attempt (a banned key's refusal, a requester that left before the answer) are no longer written there at the default level (they are in `sessions.log`), and on every system the first 3 panics of a run each leave one ERROR line (audit findings core-storage-6, premortem-e2e-1; the security review's finding C; decisions M1-100, M1-114) | VERIFIED (unit) 2026-12-05/07, and live on the build VM with test homes (a host's file, its mode 600, no ID, fingerprint or home path in it at the default level); the panic lines' format VERIFIED (unit) 2026-12-07/08, their wiring and their cap of 3 covered by no test; on Windows NEEDS-DEVICE(windows) |
| **Unknown `config.toml` keys** are named in a warning, by `tornect doctor` and at the top of `tornect config show`, never with their value (`paranoid = true` above `[network]` reads "unknown key paranoid (ignored; it belongs under [network])"); nothing refuses to start (core-storage-5) | VERIFIED (unit, and live) 2026-12-05 |
| **Pairing limits, and what a refusal says.** A device the host has not paired meets the pairing limit at its first message: at most 8 pairings in progress at once on a host, 20 s to send its pairing request, 3 attempts per device, then one every 100 s, and 20 per host, then one every 30 s (decision M1-101). A device the host already has saved pairs again from a limit of its own (6, then one every 50 s, for all saved devices together); a refusal from that limit is logged with the device's name. The client says which refusal it met: "An earlier pairing attempt of this device is still open on the host …; try again in a minute.", "The host is refusing pairings for now: too many attempts reached it, from this device or from others. Wait a few minutes, then try again.", "The host's user refused this device's pairing requests too often; the host refuses this device for an hour or more. Ask the person there: they can lift it." and a device the host no longer has saved: "the host no longer trusts this device: forget it and pair again" (the window points to "Forget this computer" in the Address book). When attempts nobody could answer have used the limit up, the host says so at most once a minute, on its terminal and in Recent activity: "pairing is being refused for now (the pairing limit is used up): …"; counted are attempts that ended before their pairing request, requesters who left before the owner answered, requests answered "busy" during a live session, and requests of devices not saved that nobody answered in time; the notice also shows while all 8 pairing slots are held and such attempts came in the last 10 minutes, a host that cannot ask never shows it, and the window takes the line out once the state has been over for a minute (decisions M1-101, M1-111, M1-131) | VERIFIED (unit and state-machine harness) 2026-12-05/07; not shown live over Tor; between the Linux VM and a Windows machine NEEDS-DEVICE(windows) |
| **No look-alike alarm in the second direction.** Pairing the same two computers the other way round, or two computers that both keep their default name (unless a device is already saved under that default name), no longer shows "Looks like your saved device" (core-storage-2, premortem-e2e-4); a third case seen on 2026-10-31, between two other names, is not explained by this fix | VERIFIED (unit) 2026-12-05; between two machines NEEDS-DEVICE |
| **Windows: a start that fails says why.** If Tornect stops before its window opens and no console shows it, a box titled "Tornect could not start" appears once: for the window with the reason and the log folder; for `host`, `connect` and `open-link` with the log folder and "Start tornect.exe from a command prompt, with the same arguments, to read what went wrong there."; the day's log file gets one ERROR line "Tornect could not start: …", without the folder (premortem-windows-1) | VERIFIED (unit, Linux) 2026-12-07/08 for the text; the box NEEDS-DEVICE(windows) |
| **Windows: Remote Desktop.** `tornect doctor` prints a `windows session:` line ("at this computer's own screen (the console)", "Remote Desktop, connected", "Remote Desktop, no one connected to it", …); the unattended readiness row "Console owner" warns in such a session and never refuses one; in a session no one is connected to, files and the clipboard pause as on a locked screen; in a Control session, this version's viewer says "No one is connected to the other computer's Windows session (a closed Remote Desktop window, or another user at its screen): …"; on every system, the warning when capture keeps failing names both causes, a secure Windows screen or a Windows session no one is connected to (premortem-windows-2 partly fixed, platform-windows-elevation-3; decisions M1-119 (4), M1-120) | VERIFIED (unit, Linux) 2026-12-07/08; every reading NEEDS-DEVICE(windows) |
| **Windows: the panic key's system hot key.** Both the window and `tornect host` also register Ctrl+Alt+End (or your `panic_key`) as a system hot key. A press only that hot key sees (which includes keys a Control session's viewer sends) ends every session as Stop does: it never suspends a grant or turns unattended access off; a press the keyboard hook sees does both (twice within 2 s for turning it off), `tornect panic` ends sessions and suspends the grant of an unattended session it ended, and `tornect unattended off` turns access off. It is also registered with Shift, the Windows key, or both added (for a `panic_key` with one modifier, with the other of Ctrl and Alt too), and it takes a repeated key-down, so that keys a Control session's viewer holds down are meant not to keep it from firing (not yet tried on Windows). While Tornect hosts it holds every one of those combinations for itself, and each ends every session. The keyboard hook does not count the Windows key, so the chord with only the Windows key added, pressed at the keyboard where the hook sees it, is a press of the panic key as well (read in the code, not yet tried on Windows). For Ctrl+Alt+End these are also Ctrl+Alt+Shift+End, Win+Ctrl+Alt+End and Win+Ctrl+Alt+Shift+End. A `panic_key` with one modifier takes up to eight, among them common shortcuts: with Ctrl+End or Ctrl+Home, Ctrl+Shift+End or Ctrl+Shift+Home, which select to the end or the start of a document, and Ctrl+Alt+End or Ctrl+Alt+Home; with Ctrl+F4, Win+Ctrl+F4, which closes a virtual desktop. On Windows the readiness row "Panic key" now warns in every bound case, a yellow badge: with the hot key, that it only ends sessions and is not yet tried on Windows (and the keys held with which Windows refused it, if any); "bound to the keyboard hook only: …" where it could not be registered. It fails ("Panic key: unavailable") once the key's watch has stopped. An end by the hot key alone is reported, at most once a minute, in the terminal, the log file and Recent activity, by a note whose words are those of this release (the integration review's last part found the first words misleading, and group integration-3 rewords them). Until tried on Windows, a Control session's viewer may still keep the hot key from firing: Windows may match the keys otherwise than assumed, and a viewer that sends presses and releases of Ctrl or Alt over and over may still make the owner's press miss it. Press the chord with the dedicated End key: a Control viewer can switch NumLock on, and the numeric keypad's End is then another key for the hook and the hot key alike (a low of the integration review's last part). Two Tornect hosts on one Windows desktop (the window and a terminal host of another home): the one that starts second gets no system hot key when its `panic_key` is the first's or one of the first's added combinations (Ctrl+Alt+Shift+End beside Ctrl+Alt+End); its row then says another program holds the keys, and behind a window that runs as administrator its owner's press ends the first host's sessions, not its own (open). On a terminal host the note appears twice on the terminal, and a console paused by a selection holds up the presses after it, which can then count as a double press (a low of the integration review's last part) (premortem-windows-4 and platform-windows-elevation-2, both partly fixed; decisions M1-119, M1-144) | VERIFIED (unit, Linux) 2026-12-07/08; `RegisterHotKey`, the hook and the thread priority NEEDS-DEVICE(windows); integration review 2026-12-08 (group integration-2, decision M1-144): VERIFIED (unit, Linux) 2026-12-08, its tests `ok` in CI's native Windows job (trial run 48135284754), the Windows behaviour NEEDS-DEVICE(windows) with a recipe of fifteen steps in `docs/VERIFICATION.md` |
| **Windows: the sharing indicator** is a plain opaque rectangle (premortem-windows-7) | VERIFIED (unit) 2026-12-07; the picture NEEDS-DEVICE(windows) |
| **Linux/Wayland: the desktop grant.** The desktop's dialog now has 75 s to be answered and the viewer waits 90 s, then says that someone at the other computer may need to answer its screen-sharing dialog with remote interaction switched on, or use Grant screen sharing first; a host whose picture has not started after 5 s says so once (session-media-1, premortem-e2e-3; decision M1-107). A session that ends while the desktop restores an earlier grant no longer deletes that grant (the restore is waited for up to 3 s, GNOME may show its screen-sharing icon briefly, and no picture is taken); a session already over before the desktop is asked asks the desktop nothing and leaves the grant as it was; a grant the desktop no longer holds is forgotten, so Grant screen sharing is offered again; a Revoke, or a newer grant, made while a start is under way wins over that start (capture-input-ffi-1; decision M1-121) | VERIFIED (unit, and the fake portal on a private D-Bus) 2026-12-06/08; at the GNOME desktop NEEDS-DEVICE(gnome-wayland): nobody has answered the real dialog since the portal update of 2026-12-05 |
| **Rotate ID** deletes this computer's earlier daily log files and empties today's; `tornect rotate-id --yes` refuses while any host runs for the home: "a running Tornect is hosting from this home; close its window (or press Ctrl-C in its terminal) and run tornect rotate-id --yes again, or use Rotate ID in the window's Settings, Security"; with a host running, the refusal can take up to 1 s. While it rotates it holds the host lock, so a host started then does not host, a sign-in `--background` start exits without hosting, and commands that look for a host see one (app-cli-host-7; decisions M1-114, M1-122) | VERIFIED (unit, and the log purge live on a test home) 2026-12-07/08; the refusal beside a running host live NOT RUN, and what a host, a sign-in start or another command does during a rotation read from the code, not run |
| **`sessions.log.lock`**, a new empty file beside `sessions.log`, keeps two Tornect processes from writing the session log at the same moment (core-storage-3; decision M1-122) | VERIFIED (unit, Linux) 2026-12-08; Windows' `LockFileEx` path NEEDS-DEVICE(windows) |
| **Direct connections:** after a fallback to Tor, each side that tried writes a `direct path given up` line with counts only (no address, port or ID) to its log file; `tornect doctor` and the `ROUTE` line say when VPN mode is the cause (net-direct-4, net-direct-5); a spent probe target is checked again when the peer's request arrives from it (net-direct-1); on Windows the IPv4 source address of direct sends is left to the system (decision M1-106) | VERIFIED (unit) 2026-12-05/06; between two machines and on Windows NEEDS-DEVICE |
| **Files:** a folder or file that cannot be shared now says why ("The other computer's account cannot open this folder.", or that it is not in the places the other computer shares) instead of calling it Tornect's own (session-services-1; decision M1-108) | VERIFIED (unit) 2026-12-06; a files session with a slice.2 computer NEEDS-DEVICE |
| **Unattended access:** a password registration whose upload is not a valid record is refused; while the host cannot write its session log, unattended logins are answered "busy" and start nothing (an attempt whose password was already checked has its line written as soon as the log can be written; one refused before that leaves no line in `sessions.log`, only a warning in the daily log file); a session request whose attempt an unlock of the grant settled meanwhile is answered "busy" instead of starting a session; the emergency stop code never appears in a debug print (unattended-auth-1, -3, signal-protocol-3; the review's finding B; decisions M1-112, M1-113) | VERIFIED (unit) 2026-12-05/07; a live unattended session has never run |
| **Tor:** Arti 0.49.0 (congestion control always on); lyrebird 0.10.0 from Tor Browser 16.0.3, and a lyrebird 0.8.1 found beside the program is now refused; a host that stops gives Tor at most 500 ms to deliver what it already wrote; the Tor listener's per-request warnings appear at most once per 10 minutes per kind, with a count of those left out (decisions M1-97, M1-103, M1-114, M1-127) | Arti and lyrebird VERIFIED 2026-12-05 live on the build VM (*What works live*); the 500 ms drain VERIFIED (unit, and pings) 2026-12-05, a session ended by the host with it NOT RUN; the warnings' limit VERIFIED (unit) 2026-12-08, each of the nine kinds by a test of its own |
| **A stranger and the host's rendezvous slots.** A Tor circuit to the host is now kept only by its signaling stream: one with no open signaling stream is closed 30 s later, even while a picture or services stream is open on it, and one is closed at its third signaling stream or its ninth stream in all. A session from this version or from slice.2 opens one signaling stream and at most four streams, and keeps its circuit for as long as it lasts (tor-embedding-1; decision M1-125) | VERIFIED (unit) 2026-12-08; the three live Tor tests passed on the group's own branch (*What works live*); a long session on Tor's path over real Tor NOT RUN |
| **The remembered bridge.** With "Automatic", one start of Tor that needed a bridge no longer turns direct connections off: the next start still tries Tor directly first and that bridge second. Only after two starts in a row that needed a bridge (or with a bridge an earlier version remembered) does the bridge go first and direct connections stay off; `tornect doctor` then says so under its `direct connections:` line, with the count and the reset, `tornect --bridges off tor-check` (tor-embedding-2 fixed, premortem-e2e-2 partly; decision M1-126) | VERIFIED (unit) 2026-12-08; the reset and a start with Tor directly blocked once, live, NOT RUN |
| **The log file and the keystore, after their review.** A day's log file that could not be opened at midnight UTC is tried again at most once a minute, instead of staying closed for the day. A Tornect process stopped while it held the log file's lock (a terminal host suspended with Ctrl+Z) no longer stops the other processes' logging or Rotate ID: they wait at most 100 ms, then go on (on Windows those lines are dropped while the stopped process holds the lock). Rotate ID now deletes the daily log files when the log folder is a link to another folder, and `tornect rotate-id` says how many it could not delete. The keystore now lets its temporary file's lock go before it renames or links that file into place, so that on Windows a second Tornect started at the same moment as the first on a new home does not fail with "another process has locked a portion of the file" (os error 33) (decision M1-124) | VERIFIED (unit, Linux) 2026-12-08; CI's native Windows tests, that race's among them, passed in run 48044083470 (*CI*); on a Windows machine NEEDS-DEVICE(windows) |
| **Direct connections: the punch window and the STUN names.** A session that cannot connect directly now goes over Tor after up to **8 s** instead of 4 s (`network.punch_timeout_ms`). A `config.toml` written by slice.2 holds `punch_timeout_ms = 4000`; this version reads exactly 4000 as the new 8 s default, and writes 8000 the next time it saves its settings; to keep a short window on purpose, set another value (for example 3999). The viewer's `direct path given up` line now also says when the host's candidates came (`tor_trip_ms`, `host_candidates_ms`, `srflx_in`, `late_candidates`) and how many STUN server names could not be resolved (`stun_no_name`), still with no address. While none of those names has answered, Tornect asks again after 30 to 60 s instead of 10 minutes, and each session looks the names up itself until one answers (premortem-e2e-8, premortem-e2e-10; decisions M1-128, M1-129) | VERIFIED (unit) 2026-12-08; between two machines NEEDS-DEVICE |
| **The host: nobody asked is not a refusal, a ban can be lifted, a vanished viewer's device can reconnect.** `tornect host` with stdin or stderr not a terminal says at start which one ("warning: stdin is not a terminal, so this host answers pings only: nobody here can be asked, so every pairing and session request is refused as unanswered …"), answers every request as unanswered and counts none toward a ban; `tornect connect` on the other side reads "Nobody answered the pairing request on the host in time.". A request the window takes down (Stop, the panic key, another session going live) is answered "busy" and not counted either: only a person's No counts. The start of a ban is written to the host's log at WARN, then at most once an hour per device. `tornect devices --clear-refusals all` (or a device's fingerprint in place of `all`) lifts bans: stop the host first; in a home with unattended access the command needs the home's log key to be readable, otherwise it refuses and changes nothing. An attended request from a device whose live sessions on the host are all its own attended ones (a viewer that vanished), while no other session is being accepted, ends them, then asks as for any request; an attended request never ends the device's unattended session (app-cli-host-1, app-ui-consent-2, premortem-e2e-6 fixed, premortem-e2e-7 partly; decisions M1-130 to M1-132) | VERIFIED (unit and state-machine harness) 2026-12-08; `--clear-refusals` live on a test home without unattended access (*What works live*); a vanished viewer's reconnect over Tor and a host without a terminal live NOT RUN; on Windows NEEDS-DEVICE(windows) |
| **The window: the escape chord, names, file names, republishing, the banner.** Ctrl+Alt+Shift+M fires on the physical M key with a keyboard layout of another script (Russian, Greek, …), and on AZERTY on the key labelled M. A name the other computer declares is shown, and pinned, only if the label rules accept it (no quotation mark, no middle dot, not three device words); otherwise the first 8 characters of its ID and "…" stand in, also for a name that slice.2 pinned. The picture window's toolbar quotes the host's name after the route and the mode, cut to 24 characters, and so do its help line and pause note. A file name padded with blanks is stored with one space for each run, and Tornect's file rows keep its extension in sight. Once this computer's ID was reachable, Home says "Tor is republishing this ID; connections usually still arrive" where it said "Publishing…". The sharing banner draws "as administrator" whole, at the start of its second line (app-ui-consent-4, app-ui-consent-5, session-services-3 fixed, premortem-e2e-5 the window's half; decisions M1-133 to M1-135) | VERIFIED (unit, egui harness) 2026-12-08; a real keyboard, a real republishing and the banner on a Windows host NEEDS-DEVICE |
| **Linux (GNOME): a locked or blanked host, and a dialog nobody answers.** Before it asks the desktop for anything, the host asks GNOME whether its lock screen is up (`org.gnome.ScreenSaver`); GNOME puts it up when the screen blanks for idleness, even with automatic lock off. A host already locked or blanked when asked then shows no dialog, keeps its grant and refuses the picture: this version's viewer says "the host's screen is locked or asleep; someone must wake or unlock it at that computer (reason 9)", and the host's terminal says "screen sharing did not start: " with the same words (the window host shows nothing of it: *Known limitations*). A screen-sharing dialog nobody answered in its 75 s ends with "nobody answered the screen-sharing question at the host; someone there must answer it (reason 10)". A session already sharing when the screen locks or blanks still ends as "screen capture failed" (*Known limitations*). On other desktops no lock is detected, and the desktop decides (unverified) (capture-input-ffi-2; decision M1-136) | VERIFIED (unit, the fake portal on a private D-Bus) 2026-12-08; GNOME's answer read live on the build VM's unlocked desktop (*What works live*); a locked or blanked host at the GNOME desktop NEEDS-DEVICE(gnome-wayland) |
| **Linux: the panic key's question, polkit's remembered approvals, the missing policy file.** `tornect host` on Linux says at start "asking the desktop to let Tornect watch the panic key Ctrl+Alt+End; if it shows a dialog, answer it there: until then the key does nothing"; each of the desktop's answers is waited for at most 60 s, then the key stays unbound ("Panic key: unavailable", and the terminal's warning) until Tornect is started again (platform-linux-ipc-3; decision M1-138). A Control session clears polkit's remembered approvals in the host's own login session and in the user's display session, so a host started over SSH or from a text console clears the desktop's too (platform-linux-ipc-1; decision M1-137). Without polkit's policy file, `tornect unattended` now shows the whole instruction, "polkit action `org.tornect.…` is not registered: copy org.tornect.policy (polkit/ in the Linux release zip, packaging/polkit/ in the source) to /usr/share/polkit-1/actions/ and restart polkit", and a machine where polkit is not running says "polkit is not running on this host: …" (decision M1-140) | VERIFIED (unit) 2026-12-08; the missing-policy message also against the build VM's own polkit, and the revocation before its last change (*What works live*); the desktop's panic-key dialog and a host started over SSH or from a text console NEEDS-DEVICE(gnome-wayland) |
| **Linux: the desktop grant, after the review of the portal update.** Revoke also deletes a leftover `portal-restore-token.tmp`, and waits for a start that is settling the grant; a screen-sharing session that GNOME closes while it starts is seen as soon as the start returns; only the desktop's portal itself can end a sharing session, so a program on the session bus that sends the portal's "closed" signal is ignored (notes c, d and f of the security review of the portal update of 2026-12-07; decision M1-139) | VERIFIED (unit, the fake portal on a private D-Bus) 2026-12-08; at the GNOME desktop NEEDS-DEVICE(gnome-wayland) |
| **The session log's key for a host without its store, and beside a store that failed closed.** In a home where unattended access was turned on once, a Tornect window opened while `tornect install` or another `tornect unattended` command was running no longer writes untagged lines to `sessions.log`, which had made every later start report the log as modified (the readiness row "Session log intact" stayed red until Rotate ID); its lines now carry the log key's tag, also when that command creates the key while the window runs. The same holds for a host whose unattended store failed closed because its key file could not be read: its other writers' lines are tagged as soon as the key can be read, before the store's recovery load too. Where the key file exists but cannot be read (its permissions changed by a restore, a disk error), the host writes none of its own `sessions.log` lines until it can be read again: your attended pairings and sessions, refused pairings, Remove-device, router and services lines. The host says so once on its error output and in the daily log file ("this home's log key exists but cannot be read, so lines are not written to sessions.log until it can …"), and later how many lines were not written (not when the program ends without closing its log; the turn-off line and the Remove-device line are warned of one by one); the window's Recent activity does not show it, and those lines are lost. `tornect connect`'s own lines and `tornect devices --clear-refusals` read the key once they hold `sessions.log.lock`, and an append's two warnings (chain re-synced, a torn line ended) are said after it lets that lock go (the integration security review's finding `storeless-host-untagged-log` and two of its lows, and the review of their fix; decision M1-142). A `sessions.log` that already holds an untagged line past the chain's start, written by v0.1.0-slice.2 or an earlier build, still reads as modified at every start, and its later lines are not checked, until Rotate ID (or until about 90 MiB of later lines rotate the bad line out; the integration review's last part, read in the code, not run) | VERIFIED (unit, Linux) 2026-12-08, each fix's test failing without it; the lane's whole suite on `7459a32c`: 3223 passed, 0 failed, 26 ignored; the window opened during `tornect install`'s question, live, NOT RUN; on Windows the tests its author named ran `ok` in CI's native Windows job (trial run 48134192871); the two host tests of an unreadable key are Unix-only |
| **The keystore's temporary files and the log purge, after the review of group followups-b3.** The file keystore now creates each temporary file new (`<name>.secret.<pid>-<n>.tmp`), passes over a name a crashed process's file still holds, and unlocks it explicitly before it closes and renames or links it. The cleanup of leftover temporary files, at the keystore's open and at Rotate ID, removes one only when it holds the file's lock, the file is more than 60 s old as read before the lock, from the locked file and from the name, and, on Unix, the name still holds the file it locked; it unlocks before it closes. A first start whose temporary file vanished before its link writes and links once more and otherwise fails, rather than rename over another start's identity. Rotate ID's log purge counts a daily file another process deleted first as neither deleted nor left; one whose folder went away during the purge (a folder link's target moved or unmounted, on Windows a drive or share no longer reachable) as left, so `tornect rotate-id` says it could not be deleted. Left open: the 60 s rule is still a clock rule (a network drive whose clock lags, a wall-clock step forward, a sync or close slower than 60 s); on Windows the name's age stands in for the identity check, with no test; on Windows a link swapped into a daily file's place between the check and the open is still followed (only the folder's owner can put one there); and on Windows the unattended store's and the host's own locks still go only when their files close (a low of the integration review's last part) (core-storage-4; the security review of group followups-b3, notes 3, 4 and 6; decision M1-145) | VERIFIED (unit, Linux) 2026-12-08, each fix's test failing without it; the lane's whole suite on `ed4847fd`: 3157 passed, 0 failed, 26 ignored; the Windows tests the authors named `ok` in CI's native Windows job (trial run 48134192871); two first starts at once on a Windows machine NEEDS-DEVICE(windows) |

### Dependency updates and the advisories they answer

From `docs/DEPENDENCIES.md` and `docs/audit/2026-12-05/results/dependency-updates.json`:

- **Arti 0.45.0 → 0.49.0** (every `tor-*` crate with it; decision M1-97): its directory cache now bundles SQLite
  3.54.1 (`libsqlite3-sys` 0.40.0), which closes RUSTSEC-2026-0459; that ignore is gone from `deny.toml`. rustls
  stays 0.23.46 (Arti 0.49's minimum; no advisory). `pin-project-lite` moved to 0.2.19, because the 0.2.17 in the
  lock had been yanked.
- **lyrebird 0.8.1 → 0.10.0**, from the signed tor-expert-bundles of Tor Browser 16.0.3 (the built-in bridge lines
  unchanged). GHSA-qpgj-64qg-5m4r (pion/dtls before 3.1.13: a CPU denial of service in the DTLS server role, which
  the bundled Snowflake client takes; availability only, already present in 0.8.1) stays open until a Tor Browser
  stable ships lyrebird 0.10.1 or later (*Known limitations*).
- **Rust 1.96.0 → 1.96.1** (decision M1-98), pinned by `rust-toolchain.toml`: the 1.96 point release fixes a
  miscompilation in MIR optimisation that Rust 1.94 to 1.96.0 carry (rust-lang/rust issue 158206), and patches
  cargo's libssh2 for CVE-2025-15661, CVE-2026-55199 and CVE-2026-55200 (git over ssh; Tornect's build
  fetches from crates.io only). Since 2026-12-08 `cargo xtask verify` and `cargo xtask dist` refuse any other Rust
  release (decision M1-118). Rust 1.100.1 is deferred until after this beta: it changes how the Windows build links,
  on the platform this beta tests remotely.
- **ashpd 0.13.13 → 0.14.3 with zbus 5.19.0 → 6.6.0** (the desktop portal and D-Bus; decision M1-99): the three
  crates that carried RUSTSEC-2026-0370, -0371 and -0372 (unmaintained, informational) leave the build, and so do
  those three ignores.
- **The refresh of 2026-12-06** (decision M1-105): wgpu 30.0.2 (a use-after-free on device loss fixed), netdev
  0.48.1, keyring-core 1.1.0, openh264 0.9.10 (OpenH264 2.7.0), arboard 3.7.0, qrcode 0.15.0, pollster 1.0.3 and
  the other pins, with the lock refreshed. The security review of the lock file (2026-12-07) found that the
  dependency updates also take fixes the published slice.2 lacks, among them CVE-2026-124851 in zstd 1.5.7 and
  OpenH264's decoder hardening. `polling` is held at 3.11.0 in the lock. Deferred
  until after the beta, each with its reason in `docs/DEPENDENCIES.md`: egui 0.38, `windows-sys` 0.101,
  `parking_lot` 0.13, x11rb 0.14, libloading 0.9.
- **serde_json 1.0.154 → 1.0.157** (2026-12-08, under decision M1-105), for three advisories of that day's RustSec
  database, all fixed by 1.0.157: RUSTSEC-2026-0659 concerns deserializing JSON text directly into a map with a
  boolean key type, which is undefined behaviour when a key begins with a non-ASCII character; RUSTSEC-2026-0649 and
  RUSTSEC-2026-0650 affect only serde_json's `raw_value` feature. Cargo's feature resolution shows no crate in
  Tornect's build enabling `raw_value`; text searches found no code deserializing JSON into a boolean-keyed map (a
  search of this kind is not proof). Only that crate's entry in `Cargo.lock` changed; the fuzz crate's own lock
  moved too (`ee887049`; its targets were not built). The advisories first showed in a CI run of a trial branch,
  whose gate stopped at the advisory check (*CI*), not in the daily Advisories workflow, which had not run then (its
  first run, dispatched by hand later that day, printed "advisories ok": *Not verified*).
- **What `deny.toml` still ignores** (six advisories, each with a reason; the release run prints them under
  *Files and checks*): RUSTSEC-2023-0071 (rsa: Tornect only verifies RSA signatures, never the private-key
  operations the flaw needs; no fixed version), RUSTSEC-2024-0436 (paste, unmaintained, build time only),
  RUSTSEC-2026-0192 (ttf-parser, unmaintained: only GNOME's title bar drawing a local font), RUSTSEC-2026-0387
  (crypto-bigint: not called or linked with the OPAQUE suite in use; `[bans]` guards that), RUSTSEC-2026-0620
  (curve25519-dalek 4.1.3 under the OPAQUE crates: its flawed AVX-512 code needs a nightly compiler, which the gate
  and `dist` refuse; the 5.x copy that Tornect's keys and Arti use is the fixed 5.1.0) and RUSTSEC-2026-0542
  (humantime, unmaintained, required by Arti; no vulnerability).

### The audit of 2026-12-05

Fifteen areas of the program were read at `a141b29d` (slice.2's code), each by one reviewer, and every finding was
given to a second reviewer to refute (decision M1-104; `docs/audit/2026-12-05/README.md`, which is public). **87
findings: 0 critical, 0 high, 17 medium, 54 low and 16 informational**, one of which the second reviewer refuted;
26 were marked "fix before the beta". Where they stand on 2026-12-08, counted from the "Where it stands" column of
that README's 87 finding rows by the words each cell starts with (premortem-e2e-3, "the same defect as
session-media-1: **fixed**", counted as fixed): **39 fixed, 9 partly fixed, 6 done** (closed by the dependency
updates, or by the fix of the same defect under another id), **10 planned, 16 put off, 4 to disclose, 2 not fixed,
1 refuted** (counted again after group linux-host-1, the same way, by a script reading each row's last cell:
capture-input-ffi-2, platform-linux-ipc-1 and -3 fixed; after groups r2-host-cli-1 and r2-ui, premortem-e2e-8, -10
and -6, app-cli-host-1, app-ui-consent-2, -4 and -5 and session-services-3 fixed, premortem-e2e-7 and -5 partly
fixed). "Fixed" there means its author reported a test that failed before the change and passes after it,
on the build VM: it does not mean it ran on the platform the finding is about (a Windows fix is NEEDS-DEVICE until
a Windows desktop runs it). The 10 planned findings are not fixed in the tree these notes describe; two of them,
premortem-windows-5 and -6, ask for texts in the zipped README, which `README-release.md` of this pre-release
carries (its section *Windows*). Every finding marked "to disclose" or "put off", and the planned ones a tester can
meet, are under *Known limitations*.
core-storage-4's fix (one identity when two first starts race) had a Windows regression, os error 33 in a
concurrent first start, from the lock that the sweep of the review's note 5 (below) took; group followups-b3 fixed it
in code, and CI's native Windows test of that race passed (*CI*); it has not run on a Windows machine. Group
followups-b4 then made the cleanup take a temporary file only while its name still holds the file it locked (on Unix)
and its name is old, and made writers create the file new (decision M1-145; the 60 s rule stays a clock rule).

The security review of the first round of fixes (2026-12-06, `results/integration.json`) asked for changes: three
medium findings, each a side effect of a fix (A: pairing attempts that never asked could empty the host's pairing
budget unseen; B: an unattended attempt whose log line could not be written lost it; C: the log file had no byte
cap). All three are fixed (decisions M1-111, M1-112, M1-114), and group followups-b3 fixed four lows of the review
of the follow-up group followups-b2 (decision M1-124; what stays is under *Known limitations*), and group
r2-host-cli-1 the two lows that the second reading of finding A's fix had left (decision M1-131). Of its eleven notes, note 2 (aggregated log lines lose
detail, and their 16-bucket cap can hide other devices) was taken by no group, and note 10 (the plan and the
decisions against the code) was not checked again.

### When one computer still runs slice.2

- Nothing new travels between the computers with groups r2-host-cli-1 and r2-ui: the fallback reasons and the
  refusal codes are the ones slice.2 knows. A slice.2 viewer keeps its own 4 s punch window; this build reads the
  `punch_timeout_ms = 4000` that slice.2 wrote into `config.toml` as 8000 and saves 8000, which slice.2 also accepts
  (its range is the same), so a home that both versions use gets the 8 s window in slice.2 too once this build has
  saved its settings.
- A host on this pre-release answers a request nobody could be asked about with `TIMEOUT` or `POPUP_TIMEOUT`, and
  one taken down before an answer with `BUSY`. A slice.2 `tornect connect` then says "Nobody answered the pairing
  request on the host in time.", "Nobody answered on the host in time.", "The host is in a session; try again when
  it has ended." (a pairing taken down) or "The host is busy (in a session, or asked too often); try again later."
  (a session) (read from slice.2's code, not run against the old binary). The host decides the replacement of a
  vanished viewer's session, so a slice.2 viewer's attended request replaces its own vanished attended session too
  (read from this build's code).
- `sessions.log` gets new details (`NOT_ASKED` and `WITHDRAWN` on `pair_rejected` and `session_denied` lines,
  `REFUSALS_CLEARED` with `by: cli` on `pair_rejected` lines) and an optional count, `stun_no_name`, in a session's
  path counts; slice.2's reader takes a detail as free text, knows those event kinds and `cli`, and refuses no unknown
  field (read from its code, not run against the old binary).
- A host name that the label rules refuse is pinned in `known-hosts.toml` as the host ID's short form
  (`abcd2345…`), which slice.2 reads like any other name; a name slice.2 pinned stays as it is in the file, and this
  build shows it as that short form if the rules refuse it.
- A slice.2 computer that a computer on this pre-release refuses at its first pairing message (the pairing limit
  used up, an earlier attempt of the same device still open, or the device temporarily banned) stops at once with
  "protocol violation E_BAD_STATE: kind" instead of saying it was refused. It does not hang, and nothing is saved
  or changed; on this pre-release the same device says which refusal it was.
- `tor-transport-failures`, a new file beside `tor-transport` in the state folder, counts the starts in a row that
  needed a bridge. A slice.2 program on the same home reads `tor-transport` as before and ignores the new file. This
  build reads a `tor-transport` that names a bridge with no count of its own (as slice.2 writes it) as two such
  starts, so a bridge slice.2 remembered stays first, and direct connections off, until `tornect --bridges off
  tor-check` (*Known limitations*).
- A slice.2 viewer opens the same Tor streams as this version, within the host's new limit of 2 signaling and 8
  streams per circuit (read from slice.2's code, not run against the old binary).
- `sessions.log` gets two new lines (`pair_rejected` with the detail `NO_PAIR_REQUEST`, `session_denied` with
  `UNPAIRED`); slice.2's reader accepts them by its code (read, not run against the old binary).
- The lines a host without its unattended store, or beside a store that failed closed, now tags are in the format
  of the store's own tagged lines; no line format, chain rule or verifier changed, so slice.2's reader verifies
  them as its own (the group's reading of the code, not run against the old binary).
- Groups followups-b4 and integration-2 change nothing on the wire, in `sessions.log` or in a stored format: the
  temporary file names are as before. A slice.2 Tornect writing its keystore on the same Windows home while this
  build's cleanup runs can have its write fail (read in the code by the second reading of group followups-b4, not run).
- `sessions.log.lock`: a slice.2 process writing to the same home beside this build takes no lock and can still fork
  the log's chain, or break it at a rotation (a false "log modified"): update every Tornect on the machine.
- `PONG` notice bit 0x20 (no one is connected to the host's Windows session) is new on the wire; older viewers
  ignore it. A slice.2 viewer is told nothing when no one is connected there, and may show "The secure Windows
  screen closed" at that moment.
- File refusals with the new reasons 23 and 24 read, on a slice.2 viewer, as "This folder cannot be opened." or
  "it could not be copied.".
- The Wayland grant's token file keeps its name, contents and mode, so slice.2 reads it; it is now written as
  `portal-restore-token.tmp` and renamed, and a host killed between the two steps can leave the `.tmp`.
- A host on this pre-release refuses a picture with two new reasons, 9 (its screen is locked or asleep) and 10
  (nobody answered its screen-sharing question). A slice.2 viewer shows them as "the host refused the media stream:
  unknown reason (reason 9)" or "(reason 10)" (read from slice.2's code, not run against the old binary). Revoke on
  this build also deletes the `portal-restore-token.tmp` that a slice.2 host can leave.
- Leftover temporary secret files of an interrupted write (this build's and slice.2's) are removed when Tornect
  opens its keystore, `tornect doctor` included, once they are older than a minute.
- To move a copy that slice.2's `tornect install` installed to this build, run `tornect uninstall`, then
  `tornect install` from the new folder, as the zipped README says: this build refuses the lyrebird 0.8.1 that the
  old install put beside it. An install over slice.2's has not been run.
- A home that slice.2 made kept its Tornect ID and device ID with the debug build of the upgrade check of 2026-12-05,
  and that check also rolled the slice.2 binary back onto a home the new build had used. It ran before the fixes of
  2026-12-05 to 2026-12-08 were merged, so the release run repeats it with the release's binary (*What works
  live*).

## The commits since `v0.1.0-slice.2` that change only documentation and records

This is the list to which the paragraph **Not reviewed:** of the release page's section "Security reviews" refers:
the commits since `v0.1.0-slice.2` that change only documentation and records (files under `docs/` and Markdown
files; the audit's agent results and workflow scripts are kept under `docs/audit/2026-12-05/`), moved here unchanged
from that paragraph on 2026-12-08 and corrected the same day where it pointed to text the page no longer holds.

They need no security review: `a141b29d`, `dcf85998`, `c8517999`, `33e13cb8`, `e3224776`,
`bef6f12e`, `6bf4659f`, `2b1c7d9f`, `d9604031`, `069136a4`, `e46b88dc`, `2fee71cf`, `a3908095`, `f86ff8ce`,
`9ec3798d`, `9367eeda`, `ad0ef253`, `005d49a7`, `d12ebeb1`, `5d59a2bf`, `43b8a7d7`, `4acb0f55`, `21fb7bb8`,
`3830cc3b`, `ebab53b9`, `ca14217b`, `1eae1651`, `5536e94f`, `8b673ee7`, `dce2b03b`, `ccc0b6b2`, `922b2730`,
`a4132e8f`, `0eb3451b`, `3e6bc886`, `b627f4c9`, `0f0d6ad2`, `f95874e3`, `9bf518d3`, `8c2ea10e`, `a330d29a`,
`687a90cd`, `a7230105`, the documentation merged by `b0116371` (`e151402c`, `52dcfb46`, `9c0ca39f`, `4f58ebd0`,
`82fe9cbc`, `2dffbf0a`, `b0d65f63`, `7c7b6f7d`, `5184717d`, `bfc3f1e2`, `a81fbf46`, `a4171372`, `ac2ecf4b`,
`45482c30`, `af04452e`) and by `5b863474` (`45c852c9`, `90476d02`, `ec18fba3`, `194556d7`, `67618dd9`, `d9bc0152`,
`be16f350`, `648c7ded`, `d4821df8`, `e7770217`, `1dda0c02`, `866ecd9b`, `f85ff0b0`), `c6f18435` (the serde_json
update's documents, read by its supply-chain review), the release documents merged by `d889ab9e` (`ace4408e`,
`ffd6c26e`, `ebad70ba`, `de775950`, `5e08e054`, `64687c4d`, `c96dba40`, `40318f34`, `5cf48dfc`, `8b87da8a`,
`b92f70c3`, `2aba254c`, `bda829e3`, `4784e85a`, `5ae851fc`, `861dddfa`, `124ebda3`, `f1b0292c`), `5c6d1a65` (the
agents' results of groups followups-b3 and tor), the documentation merged by `2b5b8f0c` (`b267a909`, `c332e524`,
`14fb2858`, `cab0367c`, `a04d2ae0`, `5770c1e6`, `2252640a`, `fb9c88e0`, `2dab521a`, `d305b802`, `705f125d`,
`4ef5cf86`, `e1fb9011`; its `d5b32d7a` and `9be65b7d`, the plan's §B.3 amendment and decisions M1-124 to M1-127,
change the plan or the decisions and are not in this list: the integration security review's third part read them as part of the plan's and the decisions' diff over
`v0.1.0-slice.2..ff91ed42`, *Security reviews*), `560f4666`, `996058fd` (the agents' results of groups r2-host-cli-1 and
r2-ui), the documentation merged by `8715d8d9` (`4af7d074`, `0695a62b`, `a504e90d`, `e434f3f7`, `cb9f6210`,
`d62910b6`, `f0c376ea`, `20d15f4a`, `69aeae26`, `18c18c30`; its `00d02af4`, `b9ce3571`, `90ecb0c7` and `97c39ea6`
change the plan or the decisions and are not in this list: the integration security review's third part read them as part of the plan's and the decisions' diff over
`v0.1.0-slice.2..ff91ed42`, *Security reviews*), `451c0995` (the agents' results of group linux-host-1 and of the integration security review, and
the briefs and workflow scripts as they ran), and the documentation pass on branch `docs/slice3-p5` (`595b9a8f`,
`b3282e68`, `51aa20fc`, `761d22a3`, `856daf24`, `0846f387`, `a01b1996`, `47b90985`, `679ecdc1` and `4db654bf`; its
`22e71bed`, `f2cac9d1` and `6dbfb840` change the plan or the decisions and are not in this list: the integration security review's third part read them as part of the plan's and the decisions' diff over
`v0.1.0-slice.2..ff91ed42`, *Security reviews*), `759c023e` (the interim state of 2026-12-08 in
`docs/notes/CONTINUATION.md`), the pass that made the notes fit a release page on branch `docs/slice3-p6a`
(`92983fa7`, `5a4c3a5b`, `9934d574` and `d15e398d`; `5a4c3a5b` and `9934d574` also change decision M1-141, which the integration review's last part read (the
release page's paragraph "Not reviewed")), `a47356eb` (the agents' results of group integration-1 and of the integration
review's third part), and the first round of the documentation pass on branch `docs/slice3-p6b` (`98ca5dab`,
`a3b1fc78`, `398e0a19` and `5600d8a0`; its `685e8211` and `4da8bb1e`, which change the plan and the decisions, and
its `f8409463`, an xtask test, are named in the release page's paragraph "Not reviewed"), and the readers' corrections of that pass
(`13655942`, `5957ff97`, `bf8cf35e`, `be1fb4b6` and `67bb5a1c`; its `84d854af` and `21b940e6`, which change the plan
and the decisions, are named in that paragraph), `4a415afa` (the gate and the trial runs of CI in the ledger) and
`89fcad0d` (the agents' results of groups integration-2 and followups-b4 and of the integration review's last part).
