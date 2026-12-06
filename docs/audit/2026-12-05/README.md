# The pre-beta audit of 2026-12-05

Before the first pre-release meant for a test between two machines (`v0.1.0-slice.3`), the whole
program was audited on 2026-12-05, at commit `a141b29d` (the published `v0.1.0-slice.2` plus its
record). Fifteen areas were read, each by one reviewer; every finding was then given to a second
reviewer whose task was to refute it, and who wrote a fix plan and a test plan for what stood.
The last two areas were pre-mortems: what would break, or silently mislead, a first session
between a Linux VM and a remote Windows machine.

**87 findings: 0 critical, 0 high, 17 medium, 54 low and 16 informational, one of which the
second reviewer refuted.** 26 were marked "fix before the beta" by their second reviewer (the †
below). Nobody outside the project has audited Tornect.

## What is in this folder

| Path | What it is |
|---|---|
| `audit1.json`, `audit2.json` | The audit itself. `findings.<id>`: the scenario, the file and the quoted code; `verdicts.<id>`: the second reviewer's verdict, severity, reasoning, `fix_plan`, `test_plan`, effort and `fix_before_beta`; `missed`: what the second reviewers added per area; `coverage`: what each reviewer read. Line numbers are those of `a141b29d`. |
| `results/` | What the agents that acted on the audit returned: `dependency-updates.json` and `audit-fixes.json` (per agent: the commits, each check with its real output, behaviour changes, what stays open, and the text changes they asked of the documents), `integration.json` (the gate on the merge of the two, and the security review of the first round of fixes: three medium findings, not yet fixed), and the report of the upgrade and mixed-version check. |
| `next/` | The work that has not been done: the briefs written for the next fix groups and the workflow scripts that run them. `docs/notes/CONTINUATION.md` says in which order. |

## Every finding, and where it stands

State of 2026-12-06. "Planned" names the group that will take it (`next/`); "put off" means not before
the beta, with the reason; "to disclose" means the release notes must say it; "done" means closed
by the dependency updates, or by the fix of the same defect under another id. A finding counts as
fixed here when its author reported a test that failed before the change and passes after it; the
security review of these fixes (2026-12-06) asked for changes that are **not yet made**
(`next/review-round1-followups.md`).

In short: 38 planned, 17 fixed, 16 put off, 6 done, 4 to disclose, 3 partly fixed, 2 not fixed, 1 refuted.

### Core: storage, configuration, logs

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `core-storage-1` † | medium | confirmed | A stranger can flush the whole sessions.log audit window by using a fresh device key for each attempt: reject aggregation is per key, and rotation drops the oldest files by size | **fixed** (2643bdf8, f1ad1dd3) |
| `core-storage-2` † | low | confirmed | The look-alike alarm fires on every pairing in the second direction of a two-machine test: the other computer's pinned host label equals the name its client declares | **fixed** (9201c347) |
| `core-storage-3` | low | partly | Two processes, or two handles in one process, can fork the sessions.log hash chain: the tail read and the append are not atomic across them, contrary to decision M1-29 | planned: group r2-host-cli, item 10 |
| `core-storage-4` | low | partly | On a first start, two launches can both generate an identity: the window loads or creates it before taking the host lock, and the keystore uses one fixed temporary file name | **fixed** (b2533193) |
| `core-storage-5` | low | confirmed | Unknown or misplaced config.toml keys are silently ignored, including the privacy switches paranoid, lan_only and direct_with_bridges | **fixed** (a0fea574) |
| `core-storage-6` † | low | confirmed | A Windows window started from Explorer or the Start menu keeps no log anywhere: the file log layer exists but main never enables it | **fixed** (b403efa4) |

### Signaling protocol and pairing

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `signal-protocol-1` † | medium | confirmed | SAS commit-then-reveal is per stream only: a proxying MITM evaluates the host-side code on unlimited throw-away streams before sending PAIR_REQUEST | **fixed** (7da5c32e); a stop-gap: the complete fix is a wire change left for protocol v2 (decision M1-101) |
| `signal-protocol-2` † | medium | confirmed | Per-(device, reason) reject aggregation is defeated by fresh keys: an unpaired stranger can rotate the whole retained sessions.log | **fixed** (2643bdf8, f1ad1dd3) |
| `signal-protocol-3` | info | partly | The emergency stop token is printed in full by the derived Debug of Hello and ClientConfig and is never zeroized | **fixed** (75ce49a9) |
| `signal-protocol-4` | low | confirmed | A device's pinned status is read once at HELLO and trusted up to 60 s later at SESSION_REQUEST | **fixed** (c398b679) |
| `signal-protocol-5` | info | partly | The 'SessionAccept::build is the only constructor' invariant is not true of the shipped library: a pub harness module builds an accept directly | put off: informational: a public constructor in the library, not reachable from the program |

### Unattended access

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `unattended-auth-1` | low | confirmed | A failed settle write leaves the device's charge pending in memory; every later login of that device is answered UA_BUSY until the host restarts or someone runs Unlock | **fixed** (32f113d2) |
| `unattended-auth-2` | low | partly | One grantee can hold the host-wide per-minute challenge budget, and its pre-empting streams skip both host-wide caps | **not fixed**; a per-device share of the challenge budget changes PLAN §B.8.5.2 and needs a decision first |
| `unattended-auth-3` | low | partly | The RegFinish upload is stored without parsing it as an OPAQUE record, so a bad upload makes a grant that answers NOT_GRANTED to every login | **fixed** (356282e6) |
| `unattended-auth-4` | info | confirmed | VERIFICATION.md row 97 still says the host-wide budgets are OPEN and unimplemented; the per-minute cap and the hard-lock silence have no test | planned: a stale ledger row: correct docs/VERIFICATION.md |
| `unattended-auth-5` | info | confirmed | The Windows command line has no password prompt: on a Windows host, grant and set-password work only in the window; connect --unattended from Windows needs a password remembered in the window | to disclose: informational: the release notes say that a Windows host grants only from the window |
| `unattended-auth-6` | info | confirmed | A Linux release build cannot grant unattended access without root: polkit's policy file must be installed into /usr/share/polkit-1/actions | to disclose: informational: granting on Linux needs polkit's policy file, which only root can install |
| `unattended-auth-7` | info | confirmed | The Windows re-auth cannot pass for a passwordless Microsoft account or a Hello-only sign-in, so such a host cannot give grants | to disclose: informational: Windows re-authentication cannot pass for a password-less account |
| `unattended-auth-8` | info | confirmed | The machine-id check is inert on Windows and macOS: a copied state directory is not detected there | put off: informational: the machine-id check on Windows and macOS |

### The Tor embedding

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `tor-embedding-1` † | medium | confirmed | A rendezvous circuit slot can be held for the host's whole lifetime by opening a new stream every <30 s, so 64 rendezvous lock every client out | planned: main-tree group tor |
| `tor-embedding-2` † | medium | confirmed | One transient direct-Tor failure makes a bridge sticky: direct Tor goes last on every later start, so every session is silently tor_only | planned: main-tree group tor |
| `tor-embedding-3` † | medium | partly | The embedded Tor is 4 Arti releases behind (0.45.0 vs 0.49.0) and the bundled lyrebird/bridge lines date from Tor Browser 15.0.23 | **done**: by the dependency updates: Arti 0.49.0 (92d124ec) and lyrebird 0.10.0 (628bf0d6) |
| `tor-embedding-4` | low | confirmed | On Windows the window-subsystem tornect.exe starts the console program lyrebird.exe without CREATE_NO_WINDOW: a console window pops up, and closing it kills the bridge | put off: the same defect as premortem-windows-3; the release notes will say so |
| `tor-embedding-5` | low | partly | lyrebird pin is checked once on a path, but Arti execs that path later and relaunches it on every PT exit; the directory and file owner are never checked, and Windows has no permission check at all | put off: copying the checked lyrebird to a private path; after the beta |
| `tor-embedding-6` | low | confirmed | `tornect host` exits with status 0 when the onion service's request stream ends, and never republishes a Broken service | planned: its exit status with app-cli-host-8 (group r2-host-cli, item 7); republishing a broken service is not planned yet |

### The direct path

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `net-direct-1` | low | partly | A signalled target that used up its 4 scheduled probes is never re-checked when the peer's authenticated request arrives from it, so validation can end one-sided across two NATs | **fixed** (86011898) |
| `net-direct-2` | low | confirmed | In internet scope, a peer can aim probes at any RFC 1918 or ULA address on any port from 1024 up, including Docker, libvirt and VPN-reachable private networks | put off: a design question (which private addresses a peer may name in internet scope); not before the beta |
| `net-direct-3` | low | partly | The UPnP release walks up to 32 table entries over SOAP inside a 1 s release cap, so on busy or slow routers the port often stays forwarded until its 600 s lease ends | **not fixed**; left alone: the fix was not small (the router's table index would have to be kept during the session) |
| `net-direct-4` | low | partly | VPN mode triggers when IPv4 and IPv6 leave by two different physical interfaces, which silently disables every internet direct path, STUN and port mapping | **fixed** (a2803f89, 021e52e9) |
| `net-direct-5` † | low | confirmed | The beta is the first real-Windows run of the dual-stack session socket and QUIC send path (IPv4 v4-mapped sends with a quinn src_ip); the debug counters are the only evidence if it fails | **fixed** (3858db49, 021e52e9) |

### Session: media

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `session-media-1` † | low | confirmed | A Wayland host with no saved grant must answer the desktop's dialog within the viewer's fixed 30 s bind wait, and the viewer's error does not say why it failed | **fixed** (85a34918) |

### Session: chat, clipboard, files

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `session-services-1` † | low | confirmed | Every refusal that is not 'missing' (permission denied, outside the places, USB/network/gvfs paths) is reported to the person as 'Tornect does not share its own files/folders' | **fixed** (bef4e254) |
| `session-services-2` | low | partly | Windows: the inbox/downloads folder is used without an owner check and created with the inherited ACL, unlike Linux (owner check, 0700/0600) | put off: the Windows downloads folder's owner check and ACL; after the first Windows test |
| `session-services-3` | low | partly | Spaces padding a peer-chosen file name hide its real extension in every Tornect row (padded-extension spoof) | planned: group r2-ui, item 3 |

### The terminal host and the command line

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `app-cli-host-1` † | medium | confirmed | A host that cannot ask (headless, or with stderr redirected) auto-denies pairing as DENIED, and each denial counts toward a persistent temp-ban of up to 24 h that has no command to clear it | planned: group r2-host-cli, item 4 |
| `app-cli-host-2` | low | partly | A `tornect host` run as a background job (`&`) is stopped whole by SIGTTIN at the first pairing, session or block question, which any peer that knows the ID can trigger | planned: group r2-host-cli, item 7 |
| `app-cli-host-3` | low | confirmed | The terminal host handles only SIGINT: SIGTERM or SIGHUP (kill, logout, closing the terminal tab) ends it with no BYE, no session-end record, the buffered reject lines lost and router mappings not released | planned: group r2-host-cli, item 7 |
| `app-cli-host-4` | low | partly | One unauthenticated Tor client with 16 rendezvous circuits fills all 64 signaling slots, and every other stream, the owner's own viewer included, is closed at once | **partly fixed**: after HELLO a stranger holds at most 8 of the 64 slots (7da5c32e); silent streams before HELLO: group r2-host-cli, item 7a |
| `app-cli-host-5` | low | confirmed | The terminal host writes one stderr line for every unauthenticated media, services, ping or failed-handshake stream, with no budget; this bypasses the session crate's 20-lines-a-minute cap | planned: group r2-host-cli, item 7 |
| `app-cli-host-6` | low | partly | eprintln!/println! in the host's accept loop and per-stream tasks panic when stdout/stderr cannot be written; in the loop, a remotely reachable line then ends the whole host abruptly | planned: group r2-host-cli, item 7 |
| `app-cli-host-7` | low | confirmed | `tornect rotate-id --yes` checks only the unattended store's lock, not the host lock, so it rotates the ID under a running host that has no store | planned: group r2-host-cli, item 8 |
| `app-cli-host-8` | info | confirmed | When the onion listener dies, `tornect host` prints 'listener closed' and exits with status 0, the same as a clean Ctrl-C | planned: group r2-host-cli, item 7 |

### The window and its consent sheets

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `app-ui-consent-1` | low | partly | Clipboard reads on the window thread have no timeout (Wayland): a stalled selection owner freezes the banner Stop, the indicator and every sheet while sessions keep running | put off: clipboard reads off the window thread: a larger change, after the beta |
| `app-ui-consent-2` | low | confirmed | A withdrawn pairing sheet (kill, another session going live, live at open, failed derivation) is recorded as the owner's refusal: 'said no' to the requester and counted toward the temp-ban | planned: group r2-host-cli, item 4 |
| `app-ui-consent-3` | info | partly | The stream window forwards pointer moves, wheel turns and the focusing click to the host while it does not have the focus | put off: informational: pointer events while the stream window has no focus |
| `app-ui-consent-4` | low | confirmed | The keyboard escape chord (Ctrl+Alt+Shift+M) is matched on the layout's character, so it never fires with a non-Latin layout | planned: group r2-ui, item 1 |
| `app-ui-consent-5` | low | confirmed | Host-declared names are shown and pinned on the viewer side without the host side's rules (quotes, middle dots, device words), and appear first and uncut in the stream toolbar | planned: group r2-ui, item 2 |

### Capture and input (FFI)

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `capture-input-ffi-1` † | medium | partly | A session that ends during a restored portal Start deletes the host's standing desktop grant (restore token), so every later remote session to the GNOME host waits for a dialog nobody can answer | planned: main-tree group portal-token |
| `capture-input-ffi-2` † | medium | confirmed | A locked GNOME host (or an unanswered portal dialog) makes the remote session fail as a bare 'capture failed', with no hint to unlock the Linux machine | planned: the last Linux group (see docs/notes/CONTINUATION.md) |
| `capture-input-ffi-3` | info | refuted | The Wayland injector freezes the logical-per-pixel ratio when it is built, so a display-scale change mid-session sends pointer positions outside the stream's logical space | refuted: by the second reviewer |

### Linux platform services and IPC

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `platform-linux-ipc-1` † | medium | partly | The polkit revocation clears the host process's own logind session (an SSH or TTY one) instead of the graphical session the remote controller drives | planned: the last Linux group (see docs/notes/CONTINUATION.md) |
| `platform-linux-ipc-2` | low | confirmed | A terminal host run as a background job is stopped by SIGTTIN (control channel and panic key included) at the first question any peer triggers | planned: the same defect as app-cli-host-2 (group r2-host-cli, item 7) |
| `platform-linux-ipc-3` | low | partly | Binding the panic key through the GlobalShortcuts portal has no time limit, and the terminal host prints nothing while it waits | planned: the last Linux group (see docs/notes/CONTINUATION.md) |
| `platform-linux-ipc-4` | info | confirmed | Every access-increasing operation on Linux needs the polkit policy that only root can install, so the beta's Linux VM without sudo cannot grant unattended access or install | to disclose: informational: the same limit as unattended-auth-6 |
| `platform-linux-ipc-5` | info | confirmed | IpcResponse and Reply use derived Debug, which prints the payload holding the one-time stop code and the registration transaction | planned: group r2-host-cli, item 9 |

### Windows platform services and elevation

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `platform-windows-elevation-1` | low | partly | Helper task is registered elevated from an XML file that other programs of the same user can rewrite during the UAC prompt; the read-back runs too late | put off: the administrator helper is switched off in this build |
| `platform-windows-elevation-2` | low | partly | Windows panic-key hook can be removed silently by Windows; readiness keeps saying 'bound' | planned: group r2-windows, item 3 |
| `platform-windows-elevation-3` | info | partly | A failed OpenInputDesktop always reads as 'secure Windows screen' and 'locked' (e.g. a disconnected RDP session) | planned: group r2-windows, item 2 |
| `platform-windows-elevation-4` | low | partly | Helper task sync and register treat any schtasks /Query failure as 'no task': an unreadable helper task is never deleted and is left after a failed registration | put off: the administrator helper is switched off in this build |
| `platform-windows-elevation-5` | low | confirmed | The elevated helper watches only Ctrl+Alt+End and ignores the configured security.panic_key | put off: latent while the administrator helper is switched off |
| `platform-windows-elevation-6` | low | partly | Task read-back decodes schtasks /Query /XML as UTF-8 when it is not UTF-16, so non-ASCII paths or account names fail the compare | put off: the administrator helper is switched off in this build |
| `platform-windows-elevation-7` | info | partly | On a standard account the helper runs as another administrator and probably cannot open the host process, so administrator access can never be given there | put off: informational; the administrator helper is switched off in this build |

### Supply chain and release tooling

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `supply-chain-release-1` | low | partly | The embedded Tor (Arti 0.45.0) is four minor releases behind, and the decision to defer the update never checked Arti's own security advisories (TROVE) | **done**: by the dependency updates: Arti 0.49.0 (92d124ec) |
| `supply-chain-release-2` | low | partly | dist checks profiles only in the repository's .cargo/config.toml; a user-level or parent-directory profile can turn on debug assertions, which compiles the TORNECT_DEV_REAUTH escape into the release | planned: main-tree group release-tooling |
| `supply-chain-release-3` | low | confirmed | Plan fuzz target F2 is missing: the unattended branch (SESSION_REQUEST.unattended, AUTH_*, KE1/KE2/KE3 deserialization) is never fuzzed | put off: the missing fuzz target for the unattended branch |
| `supply-chain-release-4` | low | confirmed | Windows beta testers have no way to collect logs from the window: file logging is never enabled, and the README's '--log debug' has nowhere to go for a double-clicked tornect.exe | **done**: the same defect as core-storage-6 (b403efa4) |
| `supply-chain-release-5` | low | confirmed | dist builds release zips with the lyrebird signature NOT CHECKED when gpg/gpgv are missing; only a manual step and the post-publication smoke test catch it | planned: main-tree group release-tooling |
| `supply-chain-release-6` | info | confirmed | The bundled lyrebird is pinned to Tor Browser 15.0.23 (2026-09-15) with no freshness check before a release | **partly fixed**: the pin moved to lyrebird 0.10.0 (628bf0d6); no freshness check before a release yet |
| `supply-chain-release-7` | low | confirmed | No scheduled CI run, and Dependabot covers only GitHub Actions: a new advisory against the published Cargo.lock goes unnoticed until the next push | planned: main-tree group release-tooling |

### Pre-mortem: what would break the two-machine test

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `premortem-e2e-1` † | medium | confirmed | No log file is ever written; the Windows window has no stderr at all, so a failure on the Windows side cannot be diagnosed remotely | **done**: the same defect as core-storage-6 (b403efa4) |
| `premortem-e2e-2` † | medium | confirmed | One slow or stalled direct-Tor start makes the bridge rung sticky; every later start then uses obfs4 and every session is signed tor_only, so the direct path is off for good | planned: the same defect as tor-embedding-2 (main-tree group tor) |
| `premortem-e2e-3` † | medium | confirmed | The viewer's 30 s media-bind wait is shorter than the host's own 30 s GNOME dialog wait plus first-frame time, and a timeout does not say that a desktop dialog was waiting | the same defect as session-media-1: **fixed** (85a34918) |
| `premortem-e2e-4` † | low | confirmed | Pairing in the second direction between the same two computers fires the look-alike alarm, claiming "IT IS A DIFFERENT DEVICE" even though the key equals the pinned host_device_pk | **done**: the same defect as core-storage-2 (9201c347) |
| `premortem-e2e-5` † | low | confirmed | After the observed Running -> Bootstrapping flip, the CLI host's last word is "onion service: Bootstrapping" forever, and the window says connections "will not arrive yet", while connections do arrive | planned: group r2-host-cli, item 6, and group r2-ui, item 4 |
| `premortem-e2e-6` † | low | confirmed | A temp-banned device is told "wait a few minutes", though the ban is at least 1 h, doubles, persists, and cannot be lifted without stopping the host and editing trusted-devices.toml | planned: group r2-host-cli, item 5 |
| `premortem-e2e-7` | low | confirmed | A vanished viewer keeps the host "in a session" for up to 90 s; an immediate reconnect gets the ambiguous BUSY | planned: group r2-host-cli, item 3 |
| `premortem-e2e-8` | low | confirmed | A failed first STUN-name refresh marks the cache refreshed, so for about 10 minutes every session gets no server-reflexive candidate and falls back to Tor, with no log line | planned: group r2-host-cli, item 1 |
| `premortem-e2e-9` | info | partly | Bundled Tor (Arti pinned =0.45.0, lyrebird 0.8.1 from Tor Browser 15.0.23) carries the unexplained onion-service behaviours that matter most for this test; check upstream before the beta | **done**: informational; by the dependency updates (Arti 0.49.0, lyrebird 0.10.0) |
| `premortem-e2e-10` | low | partly | The 4 s punch window must hold two Tor one-way trips plus the host's STUN, and the internet direct path has never run between two machines; a fallback reason can be a timing artefact | planned: group r2-host-cli, item 2 |

### Pre-mortem: the Windows side of that test

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `premortem-windows-1` † | medium | confirmed | On Windows, every failure before the window opens is silent: no console, no log file, no dialog | **partly fixed**: the log file exists (b403efa4); the message box: group r2-windows, item 1 |
| `premortem-windows-2` † | medium | partly | A Windows host inside a Remote Desktop session goes stale or black when the RDP client is minimised or disconnected; the viewer is told a UAC or lock screen is showing | planned: group r2-windows, item 2 |
| `premortem-windows-3` | medium | confirmed | The window build pops a visible console window for every lyrebird.exe Arti starts | put off: lyrebird's console window when bridges are used; the release notes will say so |
| `premortem-windows-4` † | medium | confirmed | The panic key's low-level hook is likely blind while an elevated window has the focus (UIPI) | planned: group r2-windows, item 3 |
| `premortem-windows-5` † | low | confirmed | The README's Windows section does not prepare the tester for SmartScreen or Smart App Control on an unsigned exe | planned: a text for the zipped README (SmartScreen and Smart App Control) |
| `premortem-windows-6` † | low | confirmed | A Windows host left alone sleeps or locks, and the README does not tell the remote tester | planned: a text for the zipped README (sleep and lock on an unattended Windows host) |
| `premortem-windows-7` | low | partly | On Windows the indicator is made transparent, but a DX12 HWND swap chain is opaque: the pill shows black corners | planned: group r2-windows, item 4 |
| `premortem-windows-8` | low | confirmed | A fixed `direct_port` inside a Windows excluded port range fails with WSAEACCES, which is not retried | put off: a fixed direct_port inside a Windows excluded range |
