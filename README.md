# Tornect

**Remote desktop like AnyDesk, without a server of its own.** See and control another computer,
or let someone help you on yours, with no account, no server to run or trust and nothing to set
up on the router.

Each computer's Tornect ID is its Tor onion address, which is also its public key. **Tor finds
the other computer and checks that it is the one you paired with.** Once the person there
accepts, **the two computers connect directly when they can reach each other**, on the same
local network or across the internet (QUIC, both keys pinned), which is much faster. When they
cannot, the session stays on Tor: slower, but it connects. Linux and Windows.

> **Status: pre-release, with no external audit.** Do not rely on it to protect anything yet.
> Much of it has not yet run on a real desktop, between two real networks or on a Windows
> desktop: each pre-release's notes on the [releases page](https://github.com/Mxrider007/Tornect/releases)
> and [`docs/VERIFICATION.md`](docs/VERIFICATION.md) say what was checked, and how.
> `v0.1.0-slice.2` (2026-12-01) was the first published; `v0.1.0-slice.3`, the beta, published on
> 2026-12-09, is the one made for the owner's test between a Linux and a Windows machine, with the
> dependency updates and the fixes of an internal audit ([`docs/audit/2026-12-05/`](docs/audit/2026-12-05/README.md)
> lists every finding and where it stands). Its notes on the releases page are the filled copy of
> [`NOTES-v0.1.0-slice.3.md`](packaging/release/NOTES-v0.1.0-slice.3.md) (the template, which keeps
> the markers the release run filled), whose "What is new since slice.2" is a summary: the full
> text is [`NOTES-v0.1.0-slice.3-changes.md`](packaging/release/NOTES-v0.1.0-slice.3-changes.md).

## Features

- **Remote view and control:** the person at the other computer answers each session with Deny,
  View only or Allow control; Windows and Linux (Wayland and X11) computers can be shared.
- **Pairing by comparing a code:** the first connection shows the same 6-digit code on both
  screens, and each side keeps the other's key from then on.
- **Always visible, always stoppable:** a banner and a small "Tornect: sharing" window with Stop
  while your screen is shared, `tornect panic`, and the panic key (Ctrl+Alt+End) where the desktop
  lets Tornect bind it (Windows; Linux through the desktop's global-shortcuts portal). On Windows
  both the window and `tornect host` also register the panic key as a system hot key. Because
  that hot key cannot tell a key pressed at the computer from one a viewer sent, it only ends
  sessions, as Stop does, and never turns unattended access off. While Tornect hosts, it holds the
  same keys with Shift, the Windows key or both added as well (up to eight combinations for a
  `panic_key` of one modifier).
- **Easy to share:** Copy invitation, a QR code and `tornect://` links; a link fills the Connect
  field and never connects by itself.
- **Direct connections:** on the same network or across the internet (STUN, UPnP/NAT-PMP/PCP,
  UDP hole punching), with Tor as the fallback; off with one switch.
- **Quality presets:** Best quality, Balanced or Best performance; a large desktop is scaled to
  fit, never cropped.
- **Several screens:** pick the other computer's screen, or all of them (Windows and X11 hosts).
- **Chat, clipboard text and files:** in the session window, each one switchable on the shared
  computer.
- **Unattended access:** opt-in per device, with a password the host never stores (OPAQUE) and an
  emergency stop code.
- **Saved computers:** the computers you paired with stay on Home, with Knock and Check if
  reachable; the list of recent connections is off by default.
- **Works where Tor is blocked:** obfs4 and Snowflake bridges through the bundled lyrebird, or
  your own private bridge lines.
- **A new ID when you want one:** Rotate ID makes a new Tornect ID; every pairing and unattended
  grant ends with the old one.
- **Optional install and start at sign-in**, and a command line that hosts, connects (without a
  picture) and sets Tornect up.
- **No telemetry.** Every pairing and session is written to a log on your own computer only.
- **A log file for bug reports** (since `v0.1.0-slice.3`): the window, `tornect host`,
  `tornect connect` and `tornect open-link` keep one a day for 7 days beside the session log, with names, IDs, keys
  and addresses redacted in its fields; `--no-log-file` keeps none.

## Quick start

1. **Download** the zip for your system from https://github.com/Mxrider007/Tornect/releases and
   check it against `SHA256SUMS` (see *Download* below).
2. **Unzip and run it:** `./tornect` on Linux, or double-click `tornect.exe` on Windows. No
   install is needed.
3. **Share your ID:** Home shows your Tornect ID. Press **Copy invitation** (or **Show QR code**)
   and send it to the other person over a channel you trust.
4. **Connect:** paste the other computer's ID, `tornect://` link or whole invitation into the
   Connect field and press Connect. Finding the other computer over Tor takes from a few seconds
   to a minute.
5. **Pair:** the first time, both screens show the same code. Compare it (by phone, say) and
   confirm on both sides only if it matches.
6. **The session question:** the other side chooses Deny, View only or Allow control. The picture
   opens in its own window; End session there, or Stop on the shared side, ends it.

`README-release.md` in the zip covers the rest: the Wayland screen-sharing grant, polkit's policy
file (in the Linux zip) for the password dialog on Linux, the Windows command line (`start
/wait`), unattended access, installing, start at sign-in and the command line.

## Platforms and limits

| | |
|---|---|
| **Linux** | x86_64 with glibc 2.43 or newer (Ubuntu 26.04; not Ubuntu 24.04 or Debian 13). Wayland with xdg-desktop-portal 1.17+ and PipeWire (GNOME tested), or X11 |
| **Windows** | Windows 10 20H1 or newer, or 11, 64-bit. Its tests and its command line (`--version`, `id`, `doctor`) run on GitHub's Windows Server runners, and the program runs under Wine; the window and a session have not yet run on a real Windows desktop |
| **macOS, Android, iOS** | not yet (macOS is planned; Android is on the roadmap) |

This version has no sound, software H.264 only (no GPU encoding; over Tor about 16 pictures a
second at most, a few for a large desktop), no session recording, printing or Wake-on-LAN, no
tray icon and no self-update, and it cannot show the Windows sign-in screen, UAC prompts or
Ctrl+Alt+Del. A Wayland computer shares the one screen picked in its desktop's dialog and, by
default, no clipboard. The release notes list every limit.

On Windows, run Tornect at the computer's own screen if you can. If you reach the Windows
computer over Remote Desktop to start Tornect there, keep the Remote Desktop window open and not
minimised: the picture and the input may stop while it is closed (not yet tried on a Windows
computer). In a Control session the viewer's window of this version is then told that no one is
connected to the Windows session. Inside a Remote Desktop window, Ctrl+Alt+End belongs to Remote
Desktop (it opens the remote computer's Windows Security screen), so end sessions with the Stop
button of the sharing indicator, `tornect panic`, or another `security.panic_key`.
`tornect doctor` says which kind of Windows session Tornect runs in. If Tornect stops before its
window opens and no console shows it, a box titled "Tornect could not start" appears once. For
the window it gives the reason and the log folder. For `host`, `connect` and `open-link` it gives
the log folder and asks you to run the same command from a command prompt to read the reason,
which is written nowhere else.

## Privacy

- **No accounts, no telemetry.** Tornect has no server of its own; Tor's volunteer
  network finds the other computer. Settings, pairings and the session log stay on your
  computer, and the list of recent connections is off unless you switch it on.
- **What the other computer learns on a direct session:** a computer you accept, a view-only one
  included, learns your IP addresses (local, public IPv4 and one IPv6), and so does a computer you
  connect to. One public STUN server per session sees your IP address and when the session
  starts, never with whom; your router is asked to open one UDP port for the session; your
  internet provider may recognise the direct traffic as Tornect. You are told before you
  accept. A computer that is refused, or never paired, learns nothing.
- **Staying on Tor:** switch off "Allow direct connections" in Settings › Connection (or set
  `paranoid = true` under `[network]`): the computers you meet then never learn your IP
  address, and no STUN server or router is asked. Direct connections are also off while Tor
  uses a bridge, unless `direct_with_bridges = true` is set under `[network]`. With Automatic and no bridge
  lines of your own, Tornect puts a bridge first only after plain Tor failed on two starts in a row (or when an earlier version's start needed
  one); `tornect doctor` then says so, and if this network does not block Tor, `tornect --bridges
  off tor-check` checks direct Tor (the network can see that attempt) and, if it works, forgets
  the bridge.

## Security

The threat model, the consent rules and the unattended-access design are in
[`docs/PLAN.md`](docs/PLAN.md) §B.6 and §B.8. To report a vulnerability, use GitHub's private
vulnerability reporting, never a public issue: [`SECURITY.md`](SECURITY.md) says how, and what is
in scope. There is no bug bounty. The release notes name the security reviews each part has had;
no external audit has been done. The project's own audit of 2026-12-05, made before the first
beta, is kept in [`docs/audit/2026-12-05/`](docs/audit/2026-12-05/README.md) with the state of
each of its findings: fixed, planned or put off, and why.

## Download

Download Tornect only from https://github.com/Mxrider007/Tornect/releases, the one place
its release zips and their `SHA256SUMS` are published. A copy offered anywhere else, or a
download link someone sends with a Tornect ID, may not be Tornect.

Each release has its notes on that page. Under `packaging/release/` are the templates they are
made from, with the markers the release run fills: [`NOTES-v0.1.0-slice.2.md`](packaging/release/NOTES-v0.1.0-slice.2.md)
for `v0.1.0-slice.2`, published on 2026-12-01, and
[`NOTES-v0.1.0-slice.3.md`](packaging/release/NOTES-v0.1.0-slice.3.md) for `v0.1.0-slice.3`, the
beta, published on 2026-12-09, with the full text of its "What is new since slice.2" in
[`NOTES-v0.1.0-slice.3-changes.md`](packaging/release/NOTES-v0.1.0-slice.3-changes.md), which
holds no marker; the guide inside every zip is [`packaging/release/README-release.md`](packaging/release/README-release.md).
Which pre-releases are published, the releases page says;
[`docs/notes/CONTINUATION.md`](docs/notes/CONTINUATION.md) says where the work stands.

## How it works

```
Host                          Tor network                       Viewer
  ed25519 identity  ───►  publish onion service (the Tornect ID)
  show the ID, an invitation, a QR code
                                          ◄────  paste the ID, link or invitation
                        ◄── rendezvous ──────    open an onion stream
  HELLO · PAIR (6-digit code on both screens) · SESSION_REQUEST
  question on the host: Deny / View only / Allow control
  after the accept: CANDIDATES over Tor ── STUN, router port, UDP hole punch ── QUIC (TLS 1.3, both keys pinned)
        └─ no direct path within 8 s → the session stays on the Tor circuit
  video, input, chat, clipboard and files over the chosen path
```

- **Identity:** the onion v3 address is the host's ed25519 key. Each device has its own key,
  pinned at pairing. No certificate authorities, no registry.
- **Consent:** a question on the host precedes every attended session, nothing is captured
  before it, the sharing banner and the "Tornect: sharing" window show every session with Stop,
  and `tornect panic` and the panic key (where the desktop lets Tornect bind it) end them all.
  Unattended access is opt-in per device and protected by a password the host never stores
  (augmented PAKE).
- **Media:** software H.264 (OpenH264) with host-side scaling and three quality presets.
  Hardware encoding, audio and gaming mode are on the roadmap.

The full design (research, decision record, protocol, milestones) is in
[`docs/PLAN.md`](docs/PLAN.md).

## Why

| Tool | Discovery / NAT traversal | Pain |
|---|---|---|
| Sunshine + Moonlight | LAN only; WAN needs port-forward or VPN | Best streaming quality, worst remote setup |
| RustDesk | Central rendezvous + relay servers | Public servers or self-hosting |
| AnyDesk / TeamViewer / Parsec | Vendor cloud | Accounts, proprietary, metadata visible to vendor |
| Tailscale + anything | Coordination server + DERP relays | Another account and control plane |

Tornect's thesis: an onion address gives you identity, reachability and an encrypted
channel with zero infrastructure of your own.

## Building from source

Requirements: Rust 1.96.1 through rustup, which selects it in this directory from
`rust-toolchain.toml` (edition 2024), a C/C++ compiler, `cmake`, `pkg-config`. Do not build with
another release: Rust 1.94 to 1.96.0 carry a miscompilation that 1.96.1 fixes (rust-lang/rust
issue 158206), and `cargo xtask verify` and `cargo xtask dist` refuse any release but the pinned
one. The default feature set is
pure Rust plus vendored C sources and builds without any system media libraries. `nasm` is
optional for a plain build, where OpenH264 falls back to C++, and required by `cargo xtask dist`.

```bash
git clone https://github.com/Mxrider007/Tornect.git
cd Tornect
cargo run -p tornect              # the window
cargo run -p tornect -- id        # generates and prints this machine's Tornect ID
cargo run -p tornect -- doctor    # environment report
cargo xtask verify                # fmt + clippy + tests + docs
```

The default build is the whole program: there are no optional backends to turn on yet. On Linux
the Wayland capture is part of it: at run time it loads the system's `libpipewire-0.3.so.0` (with
xdg-desktop-portal) and needs no development headers. Hardware video encoding (through the
operating system's codec APIs on Windows, decision M1-56) and audio (M5) are planned; the feature
flags `tornect-codec/ffmpeg` and `tornect-audio/cpal` are reserved and empty, so they need no
packages.

State lives in `~/.config/tornect` + `~/.local/share/tornect` (Linux) and `%APPDATA%\Tornect` +
`%LOCALAPPDATA%\Tornect` (Windows). Set `TORNECT_HOME=<dir>` to keep everything in
one directory — handy for running a host and a client on the same machine.
Release zips are made with `cargo xtask dist` ([`docs/RELEASING.md`](docs/RELEASING.md)).

## Roadmap

| Milestone | Scope | Status |
|---|---|---|
| M0 | Workspace, identities, config, keystore, CI, the development kit | ✅ done |
| M1 | Signaling over Tor: embedded Arti onion service, pairing with SAS, unattended PAKE auth | in progress: built, acceptance runs open |
| M2 | Direct connectivity: candidates, UPnP/NAT-PMP/PCP, STUN, hole punch, key-pinned QUIC, Tor fallback | in progress: both halves built and the internet half on; the close done (final decisions, a security review of the whole feature); still to come: the dev-VM runs (checkpoint `m2a`), the owner's call on the default STUN servers and their live check, real networks and routers |
| M3 | Video pipeline on Linux/Wayland: capture, codecs, packetizer/FEC/jitter/pacer, wgpu render, loopback demo | |
| M4 | End-to-end streaming between two machines with the minimal GUI | |
| M5 | Input + audio: remote *control*, clipboard, gaming mode | |
| M6 | Windows and macOS parity | |
| M7 | Resilience & performance hardening (netem suite, ABR tuning, HDR) | |
| M8 | Product polish, unattended-access UI, packaging, v0.1 release | |

The vertical slice and the features after it built parts of M3–M5 ahead of their milestones
(capture, software video and its quality presets, the window, input, switching screens, chat,
clipboard text and files), so that two machines hold a real session first; only `m0` is tagged so
far.

## Development

[`docs/PLAN.md`](docs/PLAN.md) is the single source of truth: the research, the architecture, the
protocol and the milestones. [`docs/VERIFICATION.md`](docs/VERIFICATION.md) is the acceptance
ledger: each item there is verified (naming the tests or the live run that showed it), waiting for
a device (with the exact recipe to run on it) or open. Decisions are recorded in
[`docs/notes/decisions.md`](docs/notes/decisions.md), and `docs/notes/` keeps each milestone's
hand-off notes; [`docs/notes/CONTINUATION.md`](docs/notes/CONTINUATION.md) is the report a new
session starts from. [`tests/live/`](tests/live/README.md) holds the scripted checks that run
real `tornect` processes over Tor, among them the upgrade and mixed-version check against the
published release. Every change passes `cargo xtask verify` before it is committed (formatting,
clippy with warnings as errors, the tests, the docs and the dependency check). Enable the
pre-commit gate (formatting and clippy) once per clone:

```bash
git config core.hooksPath .githooks
```

## License

GPL-3.0-or-later — see [`LICENSE`](LICENSE).
