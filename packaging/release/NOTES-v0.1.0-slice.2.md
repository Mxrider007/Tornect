<!-- The release notes of v0.1.0-slice.2 as published on 2026-12-01
     (https://github.com/Mxrider007/Tornect/releases/tag/v0.1.0-slice.2), from a copy of this file that the release
     run filled (docs/RELEASING.md step 4a); this committed file keeps the markers that run filled. -->
# Tornect 0.1.0, slice pre-release 2 (`v0.1.0-slice.2`)

**A pre-release, for testing between two machines you control, one Linux and one Windows.** It is not a
milestone release: `m1` (signaling over Tor) and `m2` (direct connections) are not tagged, and their acceptance
runs are open. Three runs that the release rules require before any zip goes to users were **not performed**: a
direct connection between two machines on one local network; the window's check on a real desktop over real Tor
with a person at the screen; and the check that a host in background mode keeps an unattended connect on Tor
until the window's notice is answered (see *Not verified*). The owner's decisions M1-95 and M1-96 publish this pre-release without them. The
pre-release `v0.1.0-slice.1` was prepared in September 2026 and never published, so this is the first published
build. The zip's `tornect.exe` has run only under Wine, which is not Windows, and on GitHub's Windows Server
runner only its `--version`, `id` and `doctor` (the release smoke test; the same code, built for msvc, passed CI's
tests there, with no one at its screen), and no session has yet been made between two machines. No one has audited Tornect: do not rely on it to protect anything yet. It collects no telemetry.
Read `README-release.md` in the zip first: its list of live runs stops at September 2026, so where it says that
direct connections across the internet have run only in simulation, *What works live* below is newer. Before
you accept a session, read *Things to know first*: direct connections, on by default, show the other computer
your IP address, and a viewer with control can copy your files by default. To report a security problem
privately, use the repository's **Security** tab, **Report a vulnerability**.

## What Tornect is

Tornect lets you see and control another computer, like AnyDesk, without any server of its own. A computer's
Tornect ID is its Tor onion v3 address (Arti, embedded in the program): **Tor finds the other computer and checks
that it is the one you paired with**, so there is no account, no server to trust and nothing to set up on the
router. After the other side accepts, **the two computers connect directly when they can reach each other** (QUIC
with both keys pinned, on the same local network or across the internet), and otherwise the session stays on Tor.

- **Pairing** shows the same 6-digit code on both screens; the two people compare it. The sharing side then
  answers each session with **Deny**, **View only** or **Allow control**, and nothing is captured before that
  answer.
- **While a screen is shared**, a banner and a small "Tornect: sharing" window show it, each with Stop;
  `tornect panic` ends every session, and so does the panic key (Ctrl+Alt+End) where the desktop lets Tornect
  bind it: on Windows (not yet tried there), and on Linux through the desktop's global-shortcuts portal, which
  did not bind it on the build VM's GNOME (*Known limitations*).
- **Invitations:** Copy invitation, a QR code and `tornect://` links; a link fills the Connect field and never
  connects by itself.
- **Direct connections** on the same network or across the internet (STUN, UPnP/NAT-PMP/PCP, UDP hole punching),
  with Tor as the fallback within 4 seconds.
- **Quality presets** (Best quality, Balanced, Best performance), a large desktop scaled whole, and **switching
  screens** on Windows and X11 hosts.
- **Chat, clipboard text and files** in the session window, each switchable on the shared computer.
- **Unattended access**, opt-in per device, with a password the host never stores (OPAQUE) and an emergency stop
  code.
- **Where Tor is blocked**, obfs4 bridges, then Snowflake, through the bundled lyrebird 0.8.1 (unmodified from
  Tor Browser 15.0.23), or private bridge lines pasted in Settings › Connection; Tornect runs only the lyrebird
  whose SHA-256 it has compiled in.
- **Rotate ID** (Settings › Security, or `tornect rotate-id`) makes a new Tornect ID, ending every pairing and
  unattended grant.
- **The command line** hosts and connects (without a picture, and its host offers no chat, clipboard or files),
  and `tornect install`, `service install` and the `unattended` commands set Tornect up.

## What is new since slice.1

Each feature below was built after slice.1's preparation (2026-09-24) and checked in the ways its line says.
"VERIFIED (unit)" means unit, property and in-process tests (the window through an egui test harness, the direct
path through an in-memory network, Windows logic under Wine where it runs there). The live runs of this code were
made on one machine, the build VM, and are listed under *What works live* below; **nothing in this table has been
checked live between two machines, by a person at a real desktop, or on Windows**. Each NEEDS-DEVICE check has a
row and a recipe in `docs/VERIFICATION.md`.

| Feature | What it does | How it was checked |
|---|---|---|
| The redesigned window (M-UI-1 to M-UI-5) | Home with the ID, saved computers, Knock and Check if reachable; Settings (General, Connection, Security, Sharing, Display and quality, Privacy, About); past sessions; the picture window's toolbar; the list of recent connections off by default | VERIFIED (unit, egui harness) and drawn under Xvfb; NEEDS-DEVICE(linux console), NEEDS-DEVICE(windows) |
| The window's keyboard and display scales (the first part of M-UI-6, the polish; decisions M1-91, M1-92 and M1-94) | an open request keeps the keyboard (Tab, Shift+Tab and the arrows reach only the banner's Stop and the request's own controls, never an accept) and its answers stay inside the window at display scales from 100 % to 200 %; Ctrl+1 to Ctrl+4 open Home, the address book, Sessions and Settings, and Ctrl+L the Connect field; Escape cancels a page's dialog; the keyboard zoom (Ctrl+=, Ctrl+- and Ctrl+0) changes the size of nothing and Ctrl+Q closes no window; while this computer's ID is being published, Home says it cannot be reached yet. The rest of M-UI-6 (Reduce motion, a smaller window minimum, larger switches) is not built | VERIFIED (unit, egui harness) 2026-12-01; on real desktops at 125 %, 150 % and 200 %, from the keyboard and with an input method NEEDS-DEVICE(linux), NEEDS-DEVICE(windows) |
| Device words and session levels (M-FEAT-1, M-FEAT-2) | the names people read for a device; what each answer gives (view, control, administrator) | VERIFIED (unit); NEEDS-DEVICE(linux console, windows) |
| Invitations and `tornect://` links (decision M1-73) | Copy invitation, Show QR code, `tornect id --invitation`; an ID, link or whole invitation in the Connect field, `connect` and `ping`; links never act; `tornect install` registers the link handler | VERIFIED (unit, CLI run) 2026-10-24; links in Firefox, Chrome and Edge and the GNOME/KDE handler NEEDS-DEVICE |
| Quality presets (M1-74) | three presets per route (Tor and direct), host-side scaling above 3840×2160 instead of a crop, `connect --quality` | VERIFIED (unit) 2026-10-24 and the loopback demo in one process; the sizes and rates are provisional until measured over real Tor (QUAL-1 … QUAL-6, NEEDS-DEVICE) |
| Switching screens (M1-75, part 1) | the Screens menu and `connect --screen <1..16\|all>` on Windows (GDI) and X11 hosts; the default view is the primary screen | VERIFIED (unit) 2026-10-25, X11 under Xvfb, the Windows logic under Wine 10.0; NEEDS-DEVICE(x11), NEEDS-DEVICE(windows), and over live Tor. The Wayland part is deferred |
| Chat, clipboard text and files (M1-76) | four switches in Settings › Sharing (all on by default; "Let them see and copy files" gives a viewer with control read access to any file the user can open), the banner's "Turn off clipboard and files", files into Downloads › Tornect | VERIFIED (unit) 2026-10-25/26, the Wayland portal part on a fake portal over a private D-Bus; over Tor, on GNOME's portal and on Windows NEEDS-DEVICE (the step 29 live rows) |
| Direct connections (M1-77 to M1-87) | after the accept: candidates over Tor, STUN, router port mapping, hole punching, QUIC with both keys pinned; Tor within 4 s otherwise; `paranoid`, `--tor-only`, the grant's Tor-only switch, `lan_only`, off over a bridge | VERIFIED (unit) 2026-10-26 … 28: property tests, the in-memory NAT matrix, loopback sessions, the redaction end to end; 10-minute coverage-guided fuzz runs without ASan. Live on the build VM (*What works live*): on 2026-10-31, sessions between two homes on one machine on the routes that keep them on Tor (STUN and router port mapping off), and an answer from each of the four default STUN servers; the runs with the defaults and with a bridge are listed there too. Between two machines of one LAN NEEDS-DEVICE, **NOT PERFORMED** for this release (decision M1-95); through real routers, CGNAT, IPv6, a VPN and on Windows NEEDS-DEVICE |
| Unattended access end to end (M-FEAT-4, M-FEAT-5, M-UI-5) | the grant wizard in Settings › Security, the window's Connect with password, `tornect connect --unattended` (Linux), passwords remembered in the system keychain, the emergency stop code | VERIFIED (unit, and the real host over a pipe); a live unattended session over Tor is OPEN; polkit's dialog and Windows' secure prompt NEEDS-DEVICE |
| The Windows control channel (M-FEAT-5, `b1bf5888`) | `tornect panic` and the `unattended` commands reach a Windows host through a named pipe only this account can open | VERIFIED (unit) for the rules that need no Windows, type-checked for Windows; NEEDS-DEVICE(windows) |
| A Windows window without a console (`c7dd9671`) | double-clicking opens no console; command-line runs use `start /wait` | type-checked only; NEEDS-DEVICE(windows) |
| Install, uninstall and start at sign-in (M-FEAT-6, M1-58, M1-69, M1-88, M1-89) | `tornect install` into `~/.local/bin` (with the pinned lyrebird) or `C:\Program Files\Tornect`; the start at sign-in runs the window in the background; the Linux zip carries polkit's policy file (`polkit/org.tornect.policy`) | VERIFIED (unit); NEEDS-DEVICE(linux-desktop) with polkit's policy file, NEEDS-DEVICE(windows). The Windows install carries the pinned `lyrebird.exe` in the same elevated copy as `tornect.exe` (decision M1-88 (2), W4): VERIFIED (unit), NEEDS-DEVICE(windows) |
| The code audit of 2026-10-22 (findings B01 to B32) and the final audit before this release (F1 to F9) | each fixed with a test that fails without it, except the open items under *Known limitations* | VERIFIED (unit); the Windows and desktop halves NEEDS-DEVICE as their rows say |
| Dependency updates for security advisories (`ef4ea16a`; `75c486fa`, `52ba1276` and `5895ad9b`) | 2026-10-31: six advisories fixed by `Cargo.lock` updates (tokio, ctutils and the zstd crates), one ignored (RUSTSEC-2026-0387, crypto-bigint, whose code this build neither calls nor links), its precondition held by `[bans]` entries. 2026-11-30: `curve25519-dalek` 5.1.0, `rustix` 1.1.6 and `url` 2.5.9; three advisories ignored, RUSTSEC-2026-0620 (the older `curve25519-dalek` 4.1.3 that Arti and the OPAQUE crates still use, whose only flawed part, its AVX-512 code, is built only by a nightly compiler or by a stable one put in nightly mode (`--cfg nightly` with `RUSTC_BOOTSTRAP`)), -0459 (the SQLite of Arti's directory cache) and -0542 (humantime, unmaintained), with the reasons *Files and checks* prints, behind two build guards: `deny.toml` bans `curve25519-dalek` 5.0.x, and `cargo xtask verify` and `dist` refuse a compiler or flags that could build that AVX-512 code (`dist` also a build whose own cargo messages show it). Arti stays at 0.45 for this release (decision M1-93) | VERIFIED 2026-10-31 and 2026-11-30: `cargo deny --offline check` clean after each fix, and each `[bans]` guard shown to stop what it refuses; the AVX-512 guard by unit tests, two runs it stopped and its message check on cargo's real output (2026-11-30, 2026-12-01; not run: a nightly toolchain or an AVX-512 machine); `dist` ran end to end with its new check on 2026-12-01, at `4737bcdf`, `71eadbdb` and this release's `4ea8a837`, each time printing for both platforms `this build's 2 curve25519-dalek build script run(s) and 4 library unit(s) have no AVX-512 cfg and no IFMA source`; the full gate green on `ef4ea16a` (its third run), on `5895ad9b` and on `71eadbdb`, this release's code (on the build VM and in CI's third run); the security reviews below. This release's own advisory check: *Files and checks* |
| Logs | a release build writes warnings and errors only; `--log debug` for a bug report | VERIFIED (unit); a release binary NEEDS-DEVICE(the build VM) |
| Windows: no session for a host started as SYSTEM or by a service or task as an administrator (`b6b2e395`, review finding CIFIX-M2) | a `tornect.exe` whose token Windows says is elevated, also one started as SYSTEM or by a service or task as an administrator, refuses to accept connections while User Account Control is on, as E2-8 says (before, only the full half of a split administrator token counted); on the built-in Administrator account without Admin Approval Mode, where every program runs as administrator, it still serves, offering at most View only and "Allow as administrator" (E2-8; ELEV-L1 under *Security reviews*) | VERIFIED (unit, simulated tokens) 2026-12-01; CI's Windows runner read one real token, the built-in Administrator's without Admin Approval Mode, for which the probe gave a row that serves, View only (*CI*); the refusal on a real token NEEDS-DEVICE(windows) |

## What works live, and how it was checked

All live runs so far were made on one machine, the build VM (Ubuntu 26.04, GNOME on Wayland, a VMware virtual
GPU): in August and September 2026, up to slice.1's preparation, on the code of that time; on 2026-10-31 (and
once on 2026-12-01, *Known limitations*) on earlier commits of this release's branch; and with the program of this
release's own Linux zip only where a row below says so. Sessions ran between two Tornect homes on that machine,
over the real Tor network; no second machine was used.

**Linux (x86_64)**

| What | Evidence |
|---|---|
| Tor directly (14.3 s), through obfs4 bridges (47–78 s) and through Snowflake (16.2 s) | live, 2026-09-21 (bridges forced; no network that really blocks Tor) |
| A host reached over Tor: ping, pairing with matching codes, an attended session, `tornect panic` ending it on both ends | live over Tor, the command line, 2026-09-21 |
| Media over Tor: the test card at 1280×720 and 13 fps; the real Wayland desktop at 3538×1918 and 2.7–3.1 fps with 0 decode errors; `tornect panic` ending the media in about 100 ms | live over Tor, the command line, 2026-09-22 |
| Wayland capture and pointer injection through the desktop's RemoteDesktop portal (19 fps of capture) | live at the console, 2026-09-22 |
| A pairing request from one window to the other over Tor, accepted by the host (the viewer's code check ran out unanswered 50 s after that accept, so it pinned nothing; fixed since in `3e4716b4` and `1cd70686`, not yet run again), and the first-run screen-sharing grant | live, 2026-09-24 (the fifth console check); a pairing completed on both sides and a session between the windows are **not yet performed** |
| Sessions with direct connections on but STUN and router port mapping off, two homes on one machine: `ROUTE tor no-path` (the two share every address, and each refuses the other's as its own), `--tor-only` gives `ROUTE tor here-off`, `paranoid = true` gives `ROUTE tor policy` and `--no-video` gives `ROUTE none`; the test card's `MEDIA` lines at about 14–15 pictures a second over Tor, each session view only; no UDP socket of either program, and no IP address in their output or logs | live over Tor, the command line, 2026-10-31, a debug build of `ef4ea16a` (`docs/VERIFICATION.md`, row "Checkpoint A22: the live Phase A demo on the dev VM") |
| The four default STUN servers (Cloudflare, Google, Twilio, Nextcloud), each asked once as a session asks: each answered with this computer's public address (`srflx`; the test prints no address) | live, `cargo test -p tornect-net --test live_stun -- --ignored --nocapture`, 2026-10-31 at `3bad7b18` (row "Step B12: the live STUN check") |
| The runs with the program of this release's Linux zip, two homes on one machine: direct connections with the defaults (the host's `NOTICE` line, the prompt's `note:` line, the `ROUTE` line) and with obfs4 bridges (the `NOTICE` line, the `ROUTE` line; `doctor`'s direct-connections line in a home set to use a bridge), and, under `strace`, a host and a connect through obfs4 and on plain Tor, and the window at its first-run question | live over Tor on the build VM, 2026-12-01, with the program of this release's Linux zip (`tornect`, SHA-256 `fa51e7d6…`; the recipes are `docs/VERIFICATION.md`'s rows "Step B12: the live checks of design §12.5 Phase B on the dev VM" and "Review of step B11: the live checks after step B12", which at this release's commit still read NEEDS-DEVICE; this output is recorded in `docs/VERIFICATION.md`, section *The release `v0.1.0-slice.2`*, after this release's commit). With the defaults, the host printed `NOTICE direct connections are on: a computer you accept learns this computer's IP address (set network.paranoid = true to relay every session through Tor)`, its question carried `note: accepting also lets "Puffin" learn this computer's internet address (network.paranoid = true relays through Tor)`, and the session, view only, went `ROUTE direct internet`, `PATH srflx 1435 ms`, `SESSION ROUTE … direct`: this VM's router sends the VM's own traffic back to it, so the two homes met across the internet. With `bridges = "obfs4"` in its home, the host's Tor came up through the bridges in 2 s and the host printed no `NOTICE` line, but its onion service was not reachable within 30 minutes (Arti: "Too many preemptive onion service circuits failed"). Started again, its Tor came up through them in 5 s, again with no `NOTICE` line, and it was reachable 81 s later; a first connect from the other home ran out after a minute ("Tor did not answer in time"), the onion service went from running back to bootstrapping about four minutes after it was reachable, and a session from the other home then went `ROUTE tor policy`, its pictures over Tor: the second connect, five minutes after the first, showed 294 pictures at 13.7 a second, and the host printed `SESSION ROUTE … tor`. `doctor` was not run in that home once its bridges were set; in a third home, set to `bridges = "auto"` with obfs4 recorded as the way in that last worked, it said `direct connections: off while Tor uses a bridge (network.direct_with_bridges to override)`. Under `strace`, a host whose Tor went in through obfs4 (five minutes, its onion service reachable) and a connect whose Tor did (to the bridge host while it was stopped: it gave up after about a minute with "Tor did not answer in time") looked up no STUN server's name at all; on plain Tor, a host and a connect looked one up only after `tor: ready` (the host's first, `stun.l.google.com`, 11 ms after it); and the window, started on a fresh home under a virtual X display and left at its first-run question for 200 s, looked up none. Not performed: the background-mode check (*Not verified*) |
| X11 capture and XTEST input | under Xvfb only, not on a real X11 desktop |
| This zip, unpacked: `--version`, `id`, `doctor` (it accepts the bundled `pt/lyrebird`) | on the build VM, by the release run (`docs/RELEASING.md` step 4) |

**Windows (x86_64)**

| What | Evidence |
|---|---|
| Cross-built with llvm-mingw 20260908; `tornect.exe` imports only DLLs Windows ships | read from the import table by `dist` |
| This zip, unpacked: `tornect.exe --version`, `id` and `doctor` (it accepts the bundled `lyrebird.exe` beside `tornect.exe`); a `--home` outside the user folder refused | under Wine, which is not Windows: the release run (`docs/RELEASING.md` step 4); and `--version`, `id` and `doctor` of the published zip on GitHub's Windows Server 2025 runner, by the release smoke test right after publication (2026-12-01): `tornect 0.1.0`, a new Tornect ID, `doctor` with `capture: gdi (GDI and SendInput)`, the bundled `lyrebird.exe` accepted and the three direct-connection lines. Nothing else of the zip's `tornect.exe` has run on Windows |
| Parts of the workspace's tests (the Windows logic of capture, input, the session's services, monitor switching) | under Wine 9.0 and 10.0 |
| The workspace's tests and the M0 check (`tornect id`), built natively (msvc), on GitHub's hosted runner (windows-2025: Windows Server 2025, its built-in Administrator account, where every program runs as administrator) | not live: no Windows desktop and no session; which ran and which passed: *CI* below |
| The window, GDI capture, `SendInput`, Arti and the onion service, the named pipe, the "Tornect: sharing" window, the firewall prompt, the install in Program Files, Task Scheduler, the secure credential prompt, UAC, the restricted DLL search | NEEDS-DEVICE: **never run live on Windows** (GitHub's hosted runner has run only CI's tests and checks: the row above) |

**CI.** `.github/workflows/ci.yml` (not in the zips) builds and tests the workspace on GitHub's hosted runners: the
Linux gate (`cargo xtask verify`, ubuntu-26.04), the Windows code linted from Linux (gnullvm), and the workspace's
tests built natively for Windows (msvc, windows-2025) and macOS (arm64, macos-26; there is no macOS version yet);
the gate and the two native jobs then run the M0 check (`tornect id` twice: an ID is made, then kept). A runner is
not a person's desktop: nobody sees or answers its windows, and nothing it runs holds a session over Tor or with a
second machine, so none of the live rows above rests on it (the Windows row of the workspace's tests points here).
The first run (run 46696997487, 2026-12-01, on `d10b35fc` with the advisory fixes of 2026-11-30) failed in Tornect's
tests and in what the runners provide: the Windows lint passed; one Linux test (its folders under `/tmp`, which the
install rightly refuses), one macOS test's build (rustix has no `mknodat` for Apple targets) and 18 of the app's
tests on Windows (15 for the runner's account, the built-in Administrator, where every program runs as
administrator and Tornect offers View only (E2-8, F-13) and remembers no unattended password for a grant that
reaches administrator access; two for Windows' mandatory file locks; one for the checkout on `D:\`) failed, and
since `cargo test` stops at the first test binary that fails, no test binary but the app's ran on Linux and
Windows, and none on macOS. The tests were fixed in `304e7a63` to `3f88e1d9`, and since `4737bcdf` the Windows
and macOS jobs run every test binary. The second run (run 46742077217), on the tree of `4737bcdf`, ran every test
binary on Windows and macOS for the first time. The Windows lint passed.
The Linux gate's tests passed but one of xtask's (2957 passed, 1 failed: with `CARGO_TERM_COLOR=always`, which CI
sets, cargo coloured its output and the licence list read the colour codes; fixed in `a21444e7`), so its M0 check
did not run. The native Windows tests passed but three (2755 passed, 3 failed: the store lock's holder, which
Windows' mandatory locks keep unreadable, the colour codes, and a test's Unix path; fixed in `17008bab`, `a21444e7`
and `0d582a49`), and its M0 check passed. The native macOS tests had 45 failures (2749 passed): 40 tests whose
loopback sockets could not be opened (22 of them with "Can't assign requested address": macOS configures no loopback
address but `127.0.0.1`), two timing tests of the input helper, a control-channel test whose expected undo did not
run in time, a graphics test (this build enables no wgpu backend for macOS) and the colour codes; its M0 check
passed. Since `31ecb118` the macOS job runs with `continue-on-error` (macOS is not a target of this release). The
third run (run 46754687278), on `71eadbdb`, whose code is this release's (only documentation changed after it),
passed: the Linux gate (`cargo xtask verify`: 2962 passed, 0 failed) and its M0 check; the Windows lint; the
native Windows tests (2762 passed, 0 failed) and their M0 check. There the new
elevation check of E2-8 read a real token for the first time: the runner's built-in Administrator account (User
Account Control on, Admin Approval Mode off, administrators elevated without a prompt) holds an elevated token
without a linked one, so the probe gave it the row of an account whose every program runs as administrator,
standalone: a host there serves and offers View only, as before (the probe test's line; no host ran on the
runner). The macOS tests: 43 failures (2755 passed), the second run's less the colour codes and one timing test of
the input helper, which passed; its M0 check passed.

## Not verified

- **The window over real Tor with a person at the screen: NOT PERFORMED.** The console check (grant screen
  sharing, connect, compare the code, allow control, pointer and keys, Stop; then view only; then a keyboard answer
  that must end denied) was **NOT PERFORMED** four times in September; the fifth attempt verified the first-run
  grant and got a pairing request across Tor that the host accepted, but the viewer's code check ran out
  unanswered and it pinned nothing (fixed since, not yet run again), and the attempt stopped there. The check of
  this release's window on a real desktop over real Tor (the one-time notice that direct connections are on,
  Settings › Connection's switches, and the request's line that accepting lets the other computer learn this
  computer's internet address) was not performed either, and the owner publishes this pre-release without it
  (decision M1-95). No input has crossed Tor in a live run, and no key has been injected live.
- **Two machines on one local network: NOT PERFORMED**, and the owner publishes this pre-release without it
  (decision M1-95). The Accept demo's run between two machines of one LAN, where a session takes the direct path
  on the local network (`ROUTE direct lan`), was not made: no second machine was at hand. Two Tornect homes on one
  machine never take that path (each refuses the other's addresses as its own), so it has not run live. A viewer
  that has taken a direct path does not fall back to Tor: if the path fails, the session's media ends about 10 s
  later (decision M1-79).
- **Anything on a real Windows machine** (Windows 10 or 11, at a person's desktop), and any session between a
  Linux and a Windows machine. On Windows only CI's tests and checks have run, on GitHub's hosted runner (Windows
  Server 2025, its built-in Administrator account, where every program runs as administrator, nobody at its
  screen), built for msvc rather than with the llvm-mingw toolchain of the zip's `tornect.exe`; *CI* above says
  which ran and which passed. The zip's `tornect.exe` itself has run there only `--version`, `id` and `doctor`
  (the release smoke test, *What works live*).
- **The rest of what is new since slice.1, live** (the table above): direct connections between two machines (on
  one local network, or across real routers, CGNAT, IPv6 or a VPN), unattended access (never run live over Tor,
  even on one machine), chat, clipboard and files over Tor, the presets' rates over Tor, switching screens on a
  real desktop, links from a browser, the install at a real desktop. The four default STUN servers each answered
  on 2026-10-31 (*What works live*).
- **One of the live checks after step B12** (*What works live*): that a host in background mode keeps an unattended connect
  on Tor until the window's notice is answered. It needs a device granted unattended access, which needs polkit's
  policy file installed as root, and a person to answer the notice: **NOT PERFORMED**. The release rules require it before any zip goes to users;
  the owner's decision M1-96 (recorded in `docs/notes/decisions.md` after this release's commit) publishes this
  pre-release without it.
- **polkit's dialog** (`install`, `service install`, `unattended on`, `grant`) and the start at sign-in at a real
  login.
- A real X11 desktop, KDE, and the bridge fallback on a network that really blocks Tor.
- The 10-minute `cargo-fuzz` campaigns with ASan on this code. `framing`, `envelope`, `store` and `ipc` had
  theirs in August, on older code; since then `stun`, `candidates`, `probe`, `framing`, `envelope`, `media`,
  `services` and `ledger` had coverage-guided 10-minute runs without ASan, and `invite` has only been built.

## Requirements

- **Linux:** x86_64 with **glibc 2.43 or newer** (`ldd --version`): Ubuntu 26.04 has it; Ubuntu 24.04 and
  Debian 13 do not, and there the program stops at once with `version 'GLIBC_2.43' not found`. The window needs
  a Vulkan or OpenGL driver. To share the desktop: a Wayland session with xdg-desktop-portal 1.17 or newer and
  PipeWire (GNOME is the tested one), or an X11 session. Changes that widen access need polkit's policy file,
  `polkit/org.tornect.policy` in the Linux zip, installed once as root (the zipped README's "The password
  dialog on Linux").
- **Windows:** Windows 10 (20H1 or later) or 11, 64-bit (x64).

**How the glibc floor was measured.** A Linux executable needs every glibc version its version-needs table names
(`objdump -p`, "Version References"; `cargo xtask dist` reads the floor there), and it links against the glibc of
the machine that builds it. `objdump -T` on the release executable that `cargo xtask dist` built on the build VM
(Ubuntu 26.04, glibc 2.43) in September 2026 showed libm's `acosf`, `acoshf`, `asinf`, `atan2f`, `coshf` and `sinhf`
at `GLIBC_2.43` and the standard library's `pidfd_spawnp` and `pidfd_getpid` at `GLIBC_2.39`, all required
(`docs/VERIFICATION.md`, row "The Linux executable runs on older distributions"). On 2026-10-29 a debug build of
this branch, made in a container with glibc 2.39, needed at most `GLIBC_2.39` and took those libm functions at
`GLIBC_2.2.5`: so the floor follows the build machine, and the owner's `dist` run on the build VM decides it. Its
`BUILD-INFO.txt` says, for this release:

    @@NEWEST_VERSIONS_LINUX@@


## Files and checks

Download Tornect only from https://github.com/Mxrider007/Tornect/releases, the one place its zips and
`SHA256SUMS` are published, and the one an invitation names. A copy offered anywhere else, or a download link
someone sends with a Tornect ID, may not be Tornect.

| File | Bytes | SHA-256 |
|---|---|---|
| `tornect-0.1.0-linux-x86_64.zip` | @@SIZE_LINUX@@ | `@@SHA256_LINUX@@` |
| `tornect-0.1.0-windows-x86_64.zip` | @@SIZE_WINDOWS@@ | `@@SHA256_WINDOWS@@` |

With both zips and `SHA256SUMS` in one folder, `sha256sum -c SHA256SUMS` must print `OK` twice (with one zip:
`sha256sum --ignore-missing -c SHA256SUMS`; on Windows, `Get-FileHash <zip>` in PowerShell, compared with the
line in `SHA256SUMS`). Inside each zip, `BUILD-INFO.txt` names the commit, the toolchain, the build flags and
the checks run before the build, and lists the SHA-256 of every other file; lyrebird's equals the pin compiled
into Tornect. Nothing is signed: not the zips, not `SHA256SUMS`, not the programs (Windows may warn).

Built by `cargo xtask dist` at commit `@@COMMIT@@`, with rustc 1.96.0
(`rust-toolchain.toml`), llvm-mingw 20260908 for Windows, and the build machine's C compiler and nasm
(`BUILD-INFO.txt` names each version). In September two builds from scratch at one commit on the build VM gave
bit-identical programs and byte-identical zips; this commit's build has not been repeated, and no second machine
has tried.

**The advisory check,** cargo-deny 0.20.2, offline, run by `dist` before the build:

@@ADVISORY_DB_LINE@@

Advisories that `deny.toml` ignores, each with its reason:

@@IGNORED_ADVISORIES@@

**Licences:** each zip carries `THIRD_PARTY_LICENSES.txt`, generated offline from the locally pinned sources:
every crate built into the program with its version, licence and licence texts, the C libraries, the fonts, the
Rust standard library's notices, and on Windows llvm-mingw's runtime. It carries the texts; nobody has reviewed
it legally. Tornect itself is GPL-3.0-or-later (`LICENSE`); lyrebird's licences are in `pt/lyrebird.txt`
(`lyrebird.txt` in the Windows zip).

## Things to know first

**Direct connections show your IP address.** After you accept a session, the other computer (a view-only one
included) learns this computer's local and public IP addresses, and so does a computer you connect to; a device
with unattended access learns them in its sessions too, with no one accepting (the window keeps those sessions on
Tor until its one-time notice about direct connections is answered). One public STUN server per session (a second
only when the first does not answer; by default from Cloudflare, Google, Twilio or Nextcloud) sees this
computer's IP address and when the session starts, never with whom when both computers use the same list.
Tornect looks these servers' names up once Tor is connected and every 10 minutes, so the DNS resolver this
computer uses can tell that Tornect runs with direct connections on, session or not. The router is asked to open
one UDP port for the session; the internet provider may recognise the traffic as Tornect. The window's question
says so before you decide. "Allow direct connections" in Settings › Connection, `paranoid = true` under
`[network]`, `tornect connect --tor-only` or a grant's "Pictures and input through Tor only" keeps sessions on
Tor; direct connections are off while Tor uses a bridge, unless `direct_with_bridges = true` is set under
`[network]`.

**A viewer with control can copy your files by default.** Settings › Sharing's four switches are on by default,
and "Let them see and copy files" lets a session with control see and copy any file you can open on this computer
(Tornect's own folders excepted). Turn off what you do not want before you accept.

**Sharing a Wayland desktop: the grant.** On Wayland, the desktop, not Tornect, decides what may be shared. The
first time, GNOME shows its screen-sharing dialog: pick the screen and turn on **Allow Remote Interaction** (it
starts off; without it the other side can watch but not use the mouse and keyboard), then Share. Do it ahead, in
the window's **Grant screen sharing**; otherwise someone at this screen must answer the dialog within 30 s.

**Windows: the window, the console and Ctrl-C.** Double-clicking `tornect.exe` opens the window, with no console
window. From `cmd`, start each command with `start /wait` (`start /wait tornect.exe host`). Ctrl-C in that
console ends a `tornect.exe host` with a goodbye to the other side; Ctrl-Break, or closing the console window,
ends it at once, without one. `start /wait tornect.exe panic` in a second console ends every session through the
host's named pipe (none of this yet tried on Windows).

**Linux: polkit's policy file.** `tornect install`, `service install`, `unattended on`, `grant` and the other
changes that widen access are refused until the zip's `polkit/org.tornect.policy` is installed once as root,
from the unpacked folder: `sudo install -m 0644 polkit/org.tornect.policy /usr/share/polkit-1/actions/`, then
`sudo systemctl restart polkit`.

## Known limitations

- **No sound:** the other computer's audio is not sent (planned, M5).
- **No macOS version yet** (planned, M6).
- A Wayland host shares the one screen picked in its dialog (no Screens menu), and no clipboard (`[services]
  wayland_clipboard`, off until checked on GNOME).
- **The panic key on GNOME:** when tried on the build VM (2026-10-31), the desktop's global-shortcuts portal did
  not bind it (it answered "An app id is required"), as the window's "Panic key: unavailable" and the terminal
  host's warning said. Where it is not bound, use Stop, the "Tornect: sharing" window's Stop or `tornect panic`.
- **Software H.264 only** (OpenH264): no hardware encoding yet (planned, M3); a large desktop over Tor gets a few
  pictures a second. The presets' sizes and rates are provisional until measured over real Tor and real direct
  paths.
- Unless the two computers can reach each other directly, everything travels over Tor: at most about 16 pictures
  a second, and files and clipboard text at about 200 KB/s. Across the internet, a direct connection has run live
  only between two homes on the build VM, through a router that sends the VM's own traffic back to it (*What works
  live*); never between two machines.
- An unattended session has never run live over Tor, not even between two homes on one machine (only in tests,
  the real host answering over a pipe). The Windows command line cannot ask for an unattended password: give
  grants in the window there, and `connect --unattended` uses only a password remembered in the window.
- **B01:** a Windows host that locks keeps its sessions, the picture standing still, for up to a minute before
  capture ends, instead of ending them at once.
- A `config.toml` setting whose value this build does not know (a later version's value, or a typo) stops
  Tornect from starting, with "cannot parse configuration" and the file, line and setting. Correct that line or
  delete it: a deleted setting takes its default.
- Two computers that both keep the default name "Linux PC" raise the warning "Looks like your saved device" when
  they pair (seen on the build VM, 2026-10-31), and the computer asked to pair must then type the code the other
  one shows: give each computer its own name first (Settings › General, "Name others see").
- Seen on the build VM on 2026-10-31 and not yet explained: after a computer's onion service had become
  reachable, it went from running back to bootstrapping (52 s after it was reachable in one run; for 23 minutes in
  a window started on a fresh home).
- **A host whose Tor goes in through a bridge can take long to become reachable.** Seen on the build VM on
  2026-12-01 and not yet explained, with obfs4 bridges forced on a network that does not block Tor: a host started
  with this release's program was not reachable within 30 minutes (Arti: "Too many preemptive onion service
  circuits failed"); started again, it was reachable 81 s after its Tor was up, but a first connect ran out after a
  minute, and its onion service went from running back to bootstrapping within four minutes, as on 2026-10-31; the
  next connect made a session. An earlier build that day (`4737bcdf`) was reachable through the bridge after 20
  minutes. Without the bridge, the same hosts were reachable 15 s and 74 s after they started.

By the identifiers of the security reviews that found them:

**Windows**
- **E2-4, the DLL search:** `tornect.exe` restricts the DLLs it loads while it runs to Windows' system folder.
  The DLLs it imports at start are marked in the executable to be taken from the system folder too (the
  linker's dependent-load flag), but whether Windows honours that mark has not been checked on a Windows machine.
  Until it is, **keep `tornect.exe` in the folder the zip unpacks to, never in a folder other accounts can write
  to** (a shared Downloads folder, say), and never copy it alone into Downloads or onto the Desktop.
- **E2-2:** Tornect gives its directories no access list of its own on Windows yet (M6), so it takes a
  `--home` or `TORNECT_HOME` directory only inside your user folder.
- **E2-5:** the "Tornect: sharing" window can be minimised (also by a viewer with control) and is not brought
  back.
- **E2-6:** closing the console window of a command-line `tornect.exe host` (started with `start /wait`),
  Ctrl-Break in it, logging off or shutting down ends Tornect at once: keys the viewer held may stay pressed, and
  `sessions.log` gets no end record. Use Stop, the window's close button, or Ctrl-C. The double-clicked window has
  no console.
- **E2-8:** a `tornect.exe` that runs elevated while User Account Control is on refuses to accept connections,
  except on the built-in Administrator account without Admin Approval Mode (below): started as administrator, as
  SYSTEM (`psexec -s`, a management tool's "run as system") or by a service or a scheduled task as an
  administrator (these last two since `b6b2e395`, checked with simulated tokens only). Start it normally. The
  refusal's message, "Start Tornect normally; administrator access is given per session", is wrong in its second
  half for this build, whose administrator helper is off (F-13). Where User Account Control is off, and on the
  built-in Administrator account without Admin Approval Mode, every program runs as administrator, so a session
  with control is administrator access: Tornect offers it only as "Allow as administrator", after its own
  confirmation (a copy run from outside Program Files offers View only there).
- **F-13:** administrator access for a session comes from a separate helper that Windows starts with its own
  prompt, and this build keeps the helper switched off. On an administrator account set to elevate without
  prompting, a session with control could make itself administrator unasked, so this build shares View only
  there.
- **F1-1, F1-2, F1-5, F1-6:** the start-at-sign-in task `\Tornect` is one per PC, never elevated, read back
  after registering; Task Scheduler, the secure credential prompt and UAC are untested on a Windows machine. If
  `service status` or `uninstall` seems wrong, check in an administrator console with `schtasks /Query /TN
  Tornect` and remove the task with `schtasks /Delete /TN Tornect /F`.
- **Default 3:** an account that signs in only with Windows Hello (a PIN, a face or a fingerprint), or a
  passwordless Microsoft account, has no password to type in the secure prompt, so it cannot make any change
  that widens access: Tornect refuses them.
- **P-1 (review of the window and the Windows build):** Control Flow Guard is effectively off in `tornect.exe`,
  and it is not marked CET-compatible.

**Both**
- **N-2:** the location checks of `service install` read owners, permission bits and folder names, not access
  lists or junctions. Run it from a folder only you can change.
- **G2-3:** when a viewer with control says nothing for 3 s (a Tor stall counts), or keeps sending for 6 s while
  this computer cannot get a picture through to it, this computer lets go of the keys and buttons it holds; a drag
  then ends where the pointer last was.
- On GNOME the "Tornect: sharing" window cannot stay above other windows (Wayland does not let it); GNOME shows
  its own screen-sharing icon. A screen locker that does not tell logind (xscreensaver, swaylock) does not pause
  files and the clipboard.
- **LOW-1 (invitations):** another program's machine-wide registration of `tornect:` links on Windows
  (`HKLM\Software\Classes\tornect`) is not looked at, and the per-user one `tornect install` writes takes priority
  for this user (the owner's decision, open).
- **SR1-2 (the review of the window's keyboard, M-UI-6):** after a `tornect://` link fills the Connect field, the
  field stays in Home's Tab order, and once its row has been on screen for a second an Enter typed into it dials
  the filled ID, as the link rules allow (decision M1-73: "or Enter in the focused field"). So keys typed for
  another program into a window a link brought up (four Tabs, then Enter) can dial it, which sends this computer's
  device key and name to the computer the link names (with one not paired yet, comparing the code still needs a
  click here). Whether to narrow this is the owner's ruling, open.
- **SR2-3 (the same review's second round):** an Enter typed right after Escape or Tab took the keyboard away from a
  field still counts as typed into that field, in two places where it matters: the code field of a pairing request
  whose name looks like a saved device's, where with the whole code typed Escape and then Enter submits the code,
  and the chat field on either computer, where it sends the draft. It cannot be used from another computer; it is
  not fixed in this release.

**The build process** (nothing here changes the shipped bytes today)
- **E3-2:** inputs from outside the repository (a user cargo configuration, `CARGO_TARGET_*`, `CC`/`CFLAGS`, the
  host compiler's defaults) would reach the release build unrecorded. `verify` and `dist` refuse a compiler chosen
  through cargo's configuration or its `CARGO_BUILD_RUSTC*` variables (`52ba1276`, `5895ad9b`), and `dist` also a
  set `RUSTC` or `RUSTC_WRAPPER` (`5895ad9b`).
- **E3-4:** since 2026-10-26, when the Tor Browser signing subkey expired, the lyrebird check accepts an
  expired-key signature only when it is dated before the expiry. That date is the signer's own claim; the
  SHA-256 pins still decide what ships.
- **E3-5:** `BUILD-INFO.txt`'s Windows lines rest on a deny-list of three name prefixes and a clang version line.
- **P3-I1, P3-I2, P3-I3:** the `deny.toml` checks read line prefixes; `--allow-old-advisory-db` leaves no mark in
  the zip; two xtask tests use predictable folder names in the shared temporary directory.

## Not in this version

- Sound: the other computer's audio is not sent.
- Session recording: not available (Save a screenshot saves single pictures).
- Remote printing: not available.
- Wake-on-LAN: a sleeping or switched-off computer cannot be woken from Tornect.
- Remote restart and automatic reconnect: not available; after a dropped session press Try again.
- TCP tunnelling, VPN and remote shell: not available.
- Phones and tablets: no Android or iOS app yet (Android is on the roadmap).
- macOS: not supported in this version.
- Privacy mode (black screen) and blocking the remote person's keyboard and mouse: not available.
- Whiteboard (drawing on the other screen): not available.
- Switch sides: not available; the other person connects to you instead.
- Short IDs and aliases: the Tornect ID is 56 characters; share it with Copy invitation, a `tornect://` link or
  the QR code.
- Connection speed: finding the other computer over Tor takes 5–30 seconds (up to a minute), and a computer that
  just started Tornect is usually reachable after one to a few minutes; through a bridge it can take far longer
  (*Known limitations*).
- Before sign-in: Tornect cannot show the Windows sign-in or lock screen, UAC prompts or Ctrl+Alt+Del, and after
  a restart a computer is unreachable until someone signs in.
- Several screens on a Wayland (GNOME) computer: only the screen chosen in the desktop's sharing dialog is shown;
  switching needs a Windows or X11 host.
- Clipboard: plain text only, in control sessions; a GNOME/Wayland computer shares none unless `[services]
  wayland_clipboard` is turned on.
- File transfer: files one by one, never a folder (up to two each way at once, the rest queued), into Downloads ›
  Tornect, started from the viewing computer in control sessions; drag and drop not on Wayland.
- Address book: no online status, no groups or tags, kept on this computer only (use Check if reachable to see
  whether a computer answers).
- One session at a time: you view one computer at a time, and a computer being viewed refuses other requests
  until that session ends.
- Tray icon: none; closing the window stops Tornect (minimise it to stay reachable).
- Updates: Tornect does not update itself; download new versions from the releases page.
- Video: software H.264 only (no GPU encoding); over Tor about 16 pictures a second at most.
- Linux: needs glibc 2.43 or newer (Ubuntu 26.04); Ubuntu 24.04, Debian 13 and older are not supported by this
  build.
- Signing: the programs are not code-signed; Windows SmartScreen may warn before the first start.
- Local network discovery: not available; every computer is reached by its Tornect ID.
- Lock on session end: the computer is not locked automatically when a session ends.
- Installing: no installer yet; unzip, then run `tornect install` in a terminal to add the menu entry and
  `tornect://` links.

## Security reviews

**No external audit has been done.** Every review below was made within the project: reviewers reading the code
and its tests against the plan's threat model (`docs/PLAN.md` §B.6, §B.8), not an outside firm. No review found a
Critical or High issue; every Medium was fixed.

To report a security problem, use the repository's **Security** tab, **Report a vulnerability**, which only you and
the maintainers see (`SECURITY.md`); please put no details in a public issue.

- **Up to slice.1** (unchanged): the window, the viewer's input, the "Tornect: sharing" window, the Windows build,
  the packaging and start at login (`0c79e86..dbfd6f1`, `dbfd6f1..902bce8`), the Wayland backend
  (`122fa93..0c79e86`), the fix-closure checks and the release preparation up to `69ba7be`: three Mediums, all
  fixed; RUSTSEC-2026-0285 (rustls) fixed by rustls 0.23.45 (`e22a22d`).
- **The redesign and unattended access** (2026-09-27 to 2026-10-09): reviewed in rounds whose findings were fixed
  or recorded before the tag (`docs/VERIFICATION.md`, the sections *Before the tag: …*).
- **The code audit of 2026-10-22** (findings B01 to B32, *Audit fixes*): each fixed with a test, or open as listed
  above.
- **Invitations** (M1-73): a self-review (one Low open, LOW-1 above) and an independent security and correctness
  review of `aae7e1a3..3fa9b974` (0 blocker, 0 major, 11 minor; 10 fixed, one recorded). **The fixes after it
  (`3fa9b974..ef64b878`) have had no security review of their own** (OPEN).
- **Quality presets** (M1-74): a security reviewer's run per part, and final security and correctness reviews of
  `a31c1a8d..6f61942a` (security: 6 minor; correctness: 2 major, 5 minor), each finding fixed or answered.
- **Switching screens** (M1-75): a security review of the whole feature (`3285c9ee..b6702f81`) by a session that
  wrote none of it, and a final security and correctness review of `3285c9ee..a23df56c`: six minor findings, fixed.
- **Chat, clipboard and files** (M1-76): security reviews of its steps, a security review of the services diffs
  (`4a49fac5..833799f4`: one Medium, fixed in `833799f4`) and a final security and correctness review of
  `4a49fac5..acb7a16f`: five minor findings, fixed.
- **Direct connections** (M1-77 to M1-87): reviews of each step, a security review of the whole feature (step C2:
  no code defect, one coverage gap closed) and a final security and correctness review of `36f729f6..c658bdf4`:
  three minor findings, fixed in `cc985c3c`, `ce9fb274` and `cdc83520`.
- **The final audit before this release** (2026-10-28): two major and seven minor findings, fixed in `28d4d5ef`,
  `9ed69934`, `6cfac495`, `6af03d95` and `ef094cee`; the Windows half of F1/F4 was ruled W4 (decision M1-88 (2)):
  the install's one elevated copy carries the pinned `lyrebird.exe` beside `tornect.exe`.
- **The final pass's security review** (2026-10-29), of the final audit's fixes and the documentation up to
  `fdd5b551`: eight minor findings, fixed in `8ac80c84`, `1998a119`, `d72485a3`, `0ffdbfae`, `dfc7797c` and
  `c7ce2598`.
- **The reviews of the final pass's fixes** (2026-10-29): a security review of the documentation pass's code
  (`dd7d94fb`, `d954c291`, `73906909`, `f2aac947`, `36e607e3`, `1e6ca1c0`) and one of the review's fixes and W4
  (`f9d7fd91..9278f636`): one major finding (nothing read the polkit policy the Linux zip ships) and eleven minor
  ones, fixed in `906cd269` to `1af5ed22`. A review of those fixes (`a90ab067..d71a1da5`) found four minor ones,
  fixed in `c7455ca9` (the policy check reads the file's prolog as fixed text), `c2b10532` (a glibc version a few
  words after "glibc" in a README stops `dist`), `2c1e1e27` (the READMEs' last claims that nothing asks the router
  or a server) and `33266a87` (a Windows device recipe's expected message, with a test).
- **The advisory fix of 2026-10-31** (`ef4ea16a`: six advisories fixed by `Cargo.lock` updates, RUSTSEC-2026-0387
  ignored with a reason that `[bans]` entries enforce): a security review of the fix, no critical, high or medium
  finding; its lows fixed or recorded (`docs/VERIFICATION.md`, *The pre-release's advisory check (2026-10-31)*).
- **The window's keyboard and display scales** (the first part of M-UI-6, the polish; 2026-12-01): round 1, a
  security review and a correctness review of `d10b35fc..731688a5`. Their findings SR1-1 to SR1-3 and F1 to F5
  reached the fix round; the others, SR1-4 and F6 to F14 (three low and seven informational), never did. The
  fixes are `214cddf8` to `e7cdbf6c`: egui's keyboard zoom and its Ctrl+Q off in every window, Enter dials only
  from the focused Connect field, the window's page keys keep a link's one-second wait on Home's rows (decision
  M1-94), an administrator command's card closes once it is no longer drawn, an Escape in the chat field leaves
  the page's dialog alone, and the no-prompt administrator's two sheets added to the tests of every request.
  Round 2, the confirmation round, read those fixes: two low findings, both in the documentation (SR2-1: round 1's
  SR1-3 does not hold, since no other device's request is shown while a session is live; SR2-2: these notes),
  answered in round 2's own commits (`docs/VERIFICATION.md`, *Review round 2 of the port*), and one informational
  finding, SR2-3 (not fixed in this release), which that section, at this release's commit, does not list. Open:
  SR1-2's main path and SR2-3 (*Known limitations*); two lows of round 1 that never reached the fix round, F6 (the
  Tab orders written down for Home and Settings › Connection leave out "Try again now") and F8 (the test of the
  services strip and the chat card under a question cannot see a line marked read); and the owner's confirmation
  of decisions M1-92 (the services strip and the chat card wait under this computer's own code question) and
  M1-94 (a page picked in the sidebar with the keyboard still ends a link's wait).
- **The advisory fix of 2026-11-30** (`75c486fa`, with its research note and ledger rows in `b69666af`; reviewed
  2026-12-01): round 1, a security review of both commits, found no critical, high or medium issue: three low
  findings and six informational ones. Its fixes are `52ba1276`: the AVX-512 guard also checks or refuses a compiler
  or wrapper chosen through cargo's configuration or a variable, RUSTSEC-2026-0459's reason is corrected (Arti
  0.49.0, published 2026-12-01, allows the fixed SQLite), and the fuzz crate's lock file is updated. Round 2 read
  `52ba1276`: four low findings and one informational, no medium. Its fixes are `5895ad9b`: the guard also refuses
  `--cfg nightly` and any `RUSTC_BOOTSTRAP` in cargo's configuration, `dist` checks its own build's cargo messages
  instead of the build folders and refuses `RUSTC` and `RUSTC_WRAPPER`, and the ledger, the research note,
  `deny.toml`'s comments and its RUSTSEC-2026-0542 reason (which `dist` prints into both zips and these notes) are
  corrected (decision M1-93 records the Arti update deferred past this release). **No review has read `5895ad9b`**
  (OPEN).
- **The CI workflows** (2026-11-30; `.github/`, which the zips do not hold). Round 1 read them in the commit that is
  `b4eb2506` here, before one line of its research note was reworded: three medium findings (the Windows smoke test
  of a published release could never pass; the native Windows job would have checked files out with CRLF line ends
  and failed a test that hashes a word list; that line of the research note named a development tool's file, against
  the project's documentation rule), eight low and three informational. `4f558f4d` fixes two of the mediums and
  seven of the lows; the third medium's line is reworded in `b4eb2506` itself, and the eighth low, the missing
  `docs/DEPENDENCIES.md` rows, is fixed in `3ca8b378`. The smoke tests of the published zips have never run (they
  run when a release is published). Round 2 read `4f558f4d`: four low and three informational findings, no medium;
  `3ca8b378` fixes three of the lows (the lock file is checked before the advisory database's fetch, which no longer
  re-resolves it; the smoke tests require zips built at the tagged commit; the two actions' pins have rows in
  `docs/DEPENDENCIES.md`), and the fourth, round 1's line still in its first commit, is met by that rewording. **No
  review has read `3ca8b378` or `4737bcdf`** (`4737bcdf`: the Windows and macOS jobs run every test binary, and
  their M0 check after a failed test step).
- **The test fixes of CI's first run** (2026-12-01; `304e7a63` to `3f88e1d9`: eight commits that change tests; one,
  `ba176bd3`, also has the app read its levels probe and account facts through two functions that, in every build
  but the tests, read the platform as before): a security review of `304e7a63` to `ad9fdcaa` (2026-12-01) found
  two medium findings and four low ones. CIFIX-M1, in a new test: a test that drives this system's real
  start-at-login backend would have registered a real login item on the machine running it had the location rule
  ever regressed; fixed in `d01cb41a` (the backend's read-only check first, every dialog refused). CIFIX-M2, older
  than this work: on Windows a `tornect.exe` running with an elevated token that has no linked token (as SYSTEM,
  or started by a service or task as an administrator) served while User Account Control was on, against E2-8;
  fixed in `b6b2e395` (the probe also asks Windows whether the token is elevated). The lows were fixed in
  `01bbc3e8`, `030f004b`, `5e608604` and the ledger.
- **The final review of this release** (2026-12-01) read `4737bcdf..71eadbdb`: those fixes, and `a21444e7`,
  `17008bab`, `0d582a49` and `31ecb118`. Three reviewers: the Windows elevation fix against Microsoft's
  documentation of the token and User Account Control values; every combination of the facts it reads, which
  found none that is now offered more than before but one (ELEV-L1: a built-in Administrator account whose
  registry says Admin Approval Mode is off but whose token is split, started as administrator, is now served where
  `4737bcdf` refused it: an installed copy offers View only and "Allow as administrator" after Tornect's
  confirmation, one outside Program Files View only; never plain Allow); and the test seams, the test fixes and
  the tooling. No critical, high or medium finding. The ledger's citations of the branch the fixes were written on
  are corrected in `87246351`; the other low and informational findings stay open, among them: ELEV-L1; the real
  token read is checked only against itself (on a Windows machine NEEDS-DEVICE, with a `psexec -s` recipe in
  `docs/VERIFICATION.md`); on an account with UAC off, a token outside the Administrators group that holds
  administrator-equivalent rights is still offered plain Allow (older than this work); the refusal's sentence,
  "Start Tornect normally; administrator access is given per session", is wrong in its second half for this build,
  whose administrator helper is off (F-13), and no help to someone who cannot start it otherwise; Windows 11's
  Administrator protection is outside what the check reads; and a few test and ledger points.

**Not reviewed:** the code commits no security review has read: the fixes of the four findings of the review of
`a90ab067..d71a1da5` (`c7455ca9`, the policy file's prolog; `c2b10532`, dist's glibc check; `2c1e1e27`, the READMEs
and their drift test; `33266a87`, a test of the Windows uninstall), `182f7034` (a test, from the window's review
round 2, that no request reaches the window while a session is live), `5895ad9b` (round 2's fixes of the advisory
fix of 2026-11-30: the AVX-512 guard, dist's check of its own build, and one ignore's reason that `dist` publishes),
and `3ca8b378` and `4737bcdf` (the CI workflows, not in the zips). This release is the commit `4ea8a837`. Every
other code commit after `fdd5b551`, the last one the final pass's security review read, was read by one of the
reviews above: the code commits from `dd7d94fb` to `1af5ed22` by the reviews of the final pass's fixes
(2026-10-29), `ef4ea16a` by the review of the advisory fix of 2026-10-31, `07dfcfc8` to `a1827093` by the window's
round 1, `214cddf8` to `e7cdbf6c` by its round 2, `75c486fa` and `52ba1276` by rounds 1 and 2 of the advisory fix
of 2026-11-30, `b4eb2506` and `4f558f4d` by rounds 1 and 2 of the CI workflows, `304e7a63` to `3f88e1d9` by the
review of CI's test fixes, and `a21444e7` to `01bbc3e8` by the final review. The commits after `fdd5b551` that
change only documentation or comments need no security review: `0479618c`, `a7736691`, `126302ae`, `f9d7fd91`,
`c7ce2598` (`lan_only` in the plan and the zipped README), `189f9187` (decision M1-88 (2), W4) and `9278f636` (the
ledger rows of the final pass's security review and W4), `7f694a5e` (two doc comments), `a90ab067`, `d71a1da5` (the
ledger rows of the two security reviews of 2026-10-29), `132e5eda` (the closing gate's, which first wrote this
list), `c58b9c49` (the commits cited by their hashes after the author rewrite, two test comments among them),
`3bad7b18`, `d10b35fc`, `479cf26f`, `731688a5`, `9af14735`, `6c926dd9`, `1906f4fc`, `a21a8d86`, round 2's
`65502e0a`, `e910e2b4` and `7369b786`, `b69666af` (the research note, dependency rows and ledger section of the
advisory fix of 2026-11-30), `6a1865d7` (the gate on the integrated branch), `ad9fdcaa` (CI's first run),
`aa182dc8` (the owner's waiver, decision M1-95), `e2deeb73`, `21de51c1` and `71eadbdb` (the ledger of the review
of CI's test fixes), `87246351` (the ledger cites this branch's commits) and `4ea8a837` (the zipped README: where
the panic key was not bound, and what September's window pairing did).
