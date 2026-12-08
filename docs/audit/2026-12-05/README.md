# The pre-beta audit of 2026-12-05

Before the beta, `v0.1.0-slice.3` (the pre-release for a test between this Linux VM and a Windows
machine at another location; `v0.1.0-slice.2`, published on 2026-12-01, was already meant for
testing between two machines you control), the whole program was audited on 2026-12-05, at commit `a141b29d` (the published `v0.1.0-slice.2` plus its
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
| `results/` | What the agents that acted on the audit returned: `dependency-updates.json` and `audit-fixes.json` (per agent: the commits, each check with its real output, behaviour changes, what stays open, and the text changes they asked of the documents), `integration.json` (the gate on the merge of the two, and the security review of the first round of fixes: three medium findings, fixed since, as the section *The security review of the first round of fixes* below says), the report of the upgrade and mixed-version check, `second-round.json` (what the agents of the second build VM returned for the fix groups of 2026-12-06 to 2026-12-08, integration-1 the last added: per group the author, the security reviewer, the second check that took each fix away, and where they blocked something the follow-up fixes and a second reading; for release-tooling-2, r2-windows and portal-token, whose follow-ups the build VM's stop of 2026-12-07 interrupted, the follow-up entry is the author who went on from the commits made before it and answers for all of them; for the serde_json update of 2026-12-08, `serde-json`, the research agent, the update's author, the supply-chain reviewer and the second reader) and `dependency-review.json` (the security review of 2026-12-07 of the dependency work that no reviewer had read: the portal update, the refresh's code and lock file, the compiler pin; read statically, with no blocking finding in three tracks and one finding about the compiler pin: the release build and the gate accept any stable compiler, rated medium by its first reader and low by its second; its fix, group release-tooling-2, was merged into `main` on 2026-12-08, decision M1-118; most of its other notes are open, and most of its requested checks have not been run, `docs/VERIFICATION.md` says which; group linux-host-1 took its notes a, c, d, e, f and g on the portal update) and `integration-review.json` (the integration security review of 2026-12-08, its first three parts: per theme the reviewer's verdict, findings, what it found sound and what it read, and the second reader of each medium finding, `verify:<theme>:<finding>`; the third part's are `review:linux-host-merged`, `review:plan-decisions` and `verify:plan-decisions:panic-twice-claimed-for-cli`; the section at the end of this file). |
| `next/` | The briefs written on 2026-12-05/06 for the next fix groups, before the work moved to the second build VM, and the workflow scripts that would have run them (`next/README.md` lists them). `next/second-machine/` holds the briefs and workflow scripts the second build VM really ran, as they were given. Which groups have run is in the rows below; `docs/notes/CONTINUATION.md` says what is left and in which order. |

## Every finding, and where it stands

State of 2026-12-08. "Planned" names the group that will take it (`next/`); "put off" means not before
the beta, with the reason; "to disclose" means the release notes must say it; "done" means closed
by the dependency updates, or by the fix of the same defect under another id. A finding counts as
fixed here when its author reported a test that failed before the change and passes after it. The
security review of the first fixes (2026-12-06) asked for changes; the fix groups followups-a,
followups-b1 and followups-b2 made them, except for its notes 2 and 10, and with group release-tooling (supply-chain-release-2, -5
and -7) they were merged into `main` on 2026-12-07 (`4a244bc7`, `98868900`, `20630ae9`). Each of
these groups was read by a security reviewer and checked by a second agent that took each fix away
to see its test fail; where they stand is in the section after the tables, and the checks are in
`docs/VERIFICATION.md` (*The second build VM's fix groups*). On 2026-12-08 four more groups were
merged the same way: release-tooling-2 (the compiler pin; with r2-host-cli-3, `11260ae1`), r2-windows
(`0dcade00`) and portal-token (`f695fc93`); their rows below say so, and their checks are in
`docs/VERIFICATION.md` (*The fix groups merged into `main` on 2026-12-08*). Later that day group
followups-b3 (four lows of the review of group followups-b2 and note 9's first test gap, and three notes of its second check, `7a81c31a`), group tor (tor-embedding-1 and
-2, and so premortem-e2e-2 in part, `73857aed`) and the update of serde_json to 1.0.157 for three
advisories (`5f39ce7b`) were merged the same way; their checks are in `docs/VERIFICATION.md` (*The
groups followups-b3 and tor, and the serde_json update*). CI run 47776879282 on `b0116371`
(2026-12-07) failed the native Windows test
`keystore::tests::first_run_identity_is_created_once_under_contention` (os error 33), caused by
`d8dada4b` (note 5 below); the fix, `3a89d6cd` of group followups-b3, is merged, and the native Windows
job passed on `7a81c31a` in CI run 48044083470 of a trial branch, and on `main` itself in run 48057413884
(`560f4666`, pushed on 2026-12-08). Later on 2026-12-08 group r2-host-cli-1 (premortem-e2e-8, -10 and -6,
app-cli-host-1 and app-ui-consent-2 fixed, premortem-e2e-7 partly, `130f77a9`) and group r2-ui (app-ui-consent-4
and -5 and session-services-3 fixed, the window's half of premortem-e2e-5, `9a2aa8cb`) were merged the same way;
their checks are in `docs/VERIFICATION.md` (*The groups r2-host-cli-1 and r2-ui*). Then group linux-host-1
(capture-input-ffi-2, platform-linux-ipc-1 and -3 fixed, and notes of the security review of the portal update,
`7bd8af2f`) was merged the same way, except that one conflict in `apps/tornect/src/host.rs` was resolved by hand, a
resolution no reviewer has read; its checks are in `docs/VERIFICATION.md` (*Group linux-host-1*). The integration
security review of 2026-12-08 read the merged groups together; its first three parts are in the section at the end.
Group integration-1 (that review's first medium finding and two of its lows, `751f1e1f`, merged without a conflict)
closes no row of these tables; its checks are in `docs/VERIFICATION.md` (*Group integration-1*). When this was
written, groups integration-2 (that review's medium finding on the Windows hot key) and followups-b4 were in their
corrections, the review's last part had not run, and r2-host-cli-2 and linux-host-2 were not started. A trial run of
`cargo xtask dist` on the build VM on 2026-12-08 (at `759c023e`; not the release's evidence) passed the checks the
rows of supply-chain-release-2 and -5 name.

In short: 39 fixed, 10 planned, 16 put off, 6 done, 9 partly fixed, 4 to disclose, 2 not fixed, 1 refuted.
(Counted again on 2026-12-08, after group integration-1, which changed no row, from the "Where it stands" column of this section's 87 rows by the words it starts
with, a script reading each row's last cell; premortem-e2e-3, "the same defect as session-media-1:
**fixed**", counts as fixed, and a row that starts "planned: the same defect as …" as planned.)

### Core: storage, configuration, logs

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `core-storage-1` † | medium | confirmed | A stranger can flush the whole sessions.log audit window by using a fresh device key for each attempt: reject aggregation is per key, and rotation drops the oldest files by size | **fixed** (2643bdf8, f1ad1dd3) |
| `core-storage-2` † | low | confirmed | The look-alike alarm fires on every pairing in the second direction of a two-machine test: the other computer's pinned host label equals the name its client declares | **fixed** (9201c347) |
| `core-storage-3` | low | partly | Two processes, or two handles in one process, can fork the sessions.log hash chain: the tail read and the append are not atomic across them, contrary to decision M1-29 | **fixed** (45b5572a, a07f5efe; decision M1-122): every writer holds a lock on `sessions.log.lock` from the tail read to the fsync; the Windows `LockFileEx` path NEEDS-DEVICE(windows); a `v0.1.0-slice.2` process beside this build takes no lock; the lows of its review are open |
| `core-storage-4` | low | partly | On a first start, two launches can both generate an identity: the window loads or creates it before taking the host lock, and the keystore uses one fixed temporary file name | **fixed** (b2533193); the temporary files of interrupted writes are swept since d8dada4b (note 5 of the review of the fixes); a Windows regression of the fix (a concurrent first start reading the seed while `put` holds its lock, os error 33), reasoned by the review of group followups-b2, was seen on 2026-12-07 in CI's native Windows tests (`keystore::tests::first_run_identity_is_created_once_under_contention`, run 47776879282 on `b0116371`; the lock taken by d8dada4b was still held at the rename or link); that regression is fixed in code (3a89d6cd, group followups-b3, decision M1-124: the lock is let go before the rename or link), and the native Windows tests passed on `7a81c31a` (CI run 48044083470, a trial branch); two first starts on a Windows machine NEEDS-DEVICE(windows); between the unlock and the rename only the sweep's 60 s age rule guards the temporary file (a low of the review, open) |
| `core-storage-5` | low | confirmed | Unknown or misplaced config.toml keys are silently ignored, including the privacy switches paranoid, lan_only and direct_with_bridges | **fixed** (a0fea574) |
| `core-storage-6` † | low | confirmed | A Windows window started from Explorer or the Start menu keeps no log anywhere: the file log layer exists but main never enables it | **fixed** (b403efa4); its file had no byte cap (finding C of the review of the fixes): capped since bf7b5fc0, with cef84ffa and 8539abf8, and owner-only and purged at Rotate ID since 0b538fd5 and 81a4c8cd (decision M1-114) |

### Signaling protocol and pairing

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `signal-protocol-1` † | medium | confirmed | SAS commit-then-reveal is per stream only: a proxying MITM evaluates the host-side code on unlimited throw-away streams before sending PAIR_REQUEST | **fixed** (7da5c32e); a stop-gap: the complete fix is a wire change left for protocol v2 (decision M1-101); the drain of the pairing budget it allows (finding A of the review of the fixes) is logged and told to the host's person since 4d2c3b54 … 556a94ea (decision M1-111) |
| `signal-protocol-2` † | medium | confirmed | Per-(device, reason) reject aggregation is defeated by fresh keys: an unpaired stranger can rotate the whole retained sessions.log | **fixed** (2643bdf8, f1ad1dd3) |
| `signal-protocol-3` | info | partly | The emergency stop token is printed in full by the derived Debug of Hello and ClientConfig and is never zeroized | **fixed** (75ce49a9); the token also compares in constant time since 57e85729 (note 6 of the review of the fixes) |
| `signal-protocol-4` | low | confirmed | A device's pinned status is read once at HELLO and trusted up to 60 s later at SESSION_REQUEST | **fixed** (c398b679); such a refused request is logged since 321497f3 (note 8 of the review of the fixes) |
| `signal-protocol-5` | info | partly | The 'SessionAccept::build is the only constructor' invariant is not true of the shipped library: a pub harness module builds an accept directly | put off: informational: a public constructor in the library, not reachable from the program |

### Unattended access

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `unattended-auth-1` | low | confirmed | A failed settle write leaves the device's charge pending in memory; every later login of that device is answered UA_BUSY until the host restarts or someone runs Unlock | **fixed** (32f113d2); an attempt could then lose its outcome line (finding B of the review of the fixes): owed ahead of every store write since 8e843a44 … dae4d00b (decision M1-112) |
| `unattended-auth-2` | low | partly | One grantee can hold the host-wide per-minute challenge budget, and its pre-empting streams skip both host-wide caps | **not fixed**; a per-device share of the challenge budget changes PLAN §B.8.5.2 and needs a decision first |
| `unattended-auth-3` | low | partly | The RegFinish upload is stored without parsing it as an OPAQUE record, so a bad upload makes a grant that answers NOT_GRANTED to every login | **fixed** (356282e6); the check is inside the mutation guard, for the window's routes too, since 761627a1 (note 7 of the review of the fixes; decision M1-113) |
| `unattended-auth-4` | info | confirmed | VERIFICATION.md row 97 still says the host-wide budgets are OPEN and unimplemented; the per-minute cap and the hard-lock silence have no test | planned: a stale ledger row: correct docs/VERIFICATION.md |
| `unattended-auth-5` | info | confirmed | The Windows command line has no password prompt: on a Windows host, grant and set-password work only in the window; connect --unattended from Windows needs a password remembered in the window | to disclose: informational: the release notes say that a Windows host grants only from the window |
| `unattended-auth-6` | info | confirmed | A Linux release build cannot grant unattended access without root: polkit's policy file must be installed into /usr/share/polkit-1/actions | to disclose: informational: granting on Linux needs polkit's policy file, which only root can install |
| `unattended-auth-7` | info | confirmed | The Windows re-auth cannot pass for a passwordless Microsoft account or a Hello-only sign-in, so such a host cannot give grants | to disclose: informational: Windows re-authentication cannot pass for a password-less account |
| `unattended-auth-8` | info | confirmed | The machine-id check is inert on Windows and macOS: a copied state directory is not detected there | put off: informational: the machine-id check on Windows and macOS |

### The Tor embedding

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `tor-embedding-1` † | medium | confirmed | A rendezvous circuit slot can be held for the host's whole lifetime by opening a new stream every <30 s, so 64 rendezvous lock every client out | **fixed** (c53599fa, dac8aa02, defcb826; docs b421f9df; idle race 7e75ced5; decision M1-125): only signaling streams pause a circuit's idle clock; at most 2 signaling and 8 streams per circuit over its life; a stranger's rendezvous holds a slot at most 460 s when its streams are answered at once (480 s for the slot, 450 s for the circuit, if a peer could slow each answer to its 10 s limit, not shown); the live Tor tests passed on the lane on 2026-12-08 |
| `tor-embedding-2` † | medium | confirmed | One transient direct-Tor failure makes a bridge sticky: direct Tor goes last on every later start, so every session is silently tor_only | **fixed** (bf5966c3, ca9f6302; doctor wiring tested 3f7d27ae; note wording 4c0051d7; decision M1-126): a bridge goes first only after direct Tor failed on 2 starts in a row; an old one-word file keeps its bridge order; `tornect --bridges off tor-check` resets it; `tornect doctor` explains it; the reset not run live |
| `tor-embedding-3` † | medium | partly | The embedded Tor is 4 Arti releases behind (0.45.0 vs 0.49.0) and the bundled lyrebird/bridge lines date from Tor Browser 15.0.23 | **done**: by the dependency updates: Arti 0.49.0 (92d124ec) and lyrebird 0.10.0 (628bf0d6) |
| `tor-embedding-4` | low | confirmed | On Windows the window-subsystem tornect.exe starts the console program lyrebird.exe without CREATE_NO_WINDOW: a console window pops up, and closing it kills the bridge | put off: the same defect as premortem-windows-3; the release notes will say so |
| `tor-embedding-5` | low | partly | lyrebird pin is checked once on a path, but Arti execs that path later and relaunches it on every PT exit; the directory and file owner are never checked, and Windows has no permission check at all | put off: copying the checked lyrebird to a private path; after the beta |
| `tor-embedding-6` | low | confirmed | `tornect host` exits with status 0 when the onion service's request stream ends, and never republishes a Broken service | planned: its exit status with app-cli-host-8 (group r2-host-cli-2, item 7 of the brief `next/round2-r2-host-cli.md`; not started, after the beta); republishing a broken service is not planned yet |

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
| `session-services-3` | low | partly | Spaces padding a peer-chosen file name hide its real extension in every Tornect row (padded-extension spoof) | **fixed** (0a8322da; after the review f541eaf2, d1fa4c59; group r2-ui, decision M1-135): every run of blanks in a peer-chosen file name becomes one space, and cut rows keep the extension; on a Windows viewer NEEDS-DEVICE(windows) |

### The terminal host and the command line

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `app-cli-host-1` † | medium | confirmed | A host that cannot ask (headless, or with stderr redirected) auto-denies pairing as DENIED, and each denial counts toward a persistent temp-ban of up to 24 h that has no command to clear it | **fixed** (99407da9, 913d7958; after the review 201ebdec; group r2-host-cli-1, decision M1-131): a host that cannot ask answers that nobody answered (TIMEOUT, POPUP_TIMEOUT), logs NOT_ASKED and counts nothing toward the temp-ban; a command lifts a temp-ban since e2053872 (premortem-e2e-6) |
| `app-cli-host-2` | low | partly | A `tornect host` run as a background job (`&`) is stopped whole by SIGTTIN at the first pairing, session or block question, which any peer that knows the ID can trigger | planned: group r2-host-cli-2 (item 7 of the brief `next/round2-r2-host-cli.md`; not started, after the beta) |
| `app-cli-host-3` | low | confirmed | The terminal host handles only SIGINT: SIGTERM or SIGHUP (kill, logout, closing the terminal tab) ends it with no BYE, no session-end record, the buffered reject lines lost and router mappings not released | planned: group r2-host-cli-2 (item 7 of the brief `next/round2-r2-host-cli.md`; not started, after the beta) |
| `app-cli-host-4` | low | partly | One unauthenticated Tor client with 16 rendezvous circuits fills all 64 signaling slots, and every other stream, the owner's own viewer included, is closed at once | **partly fixed**: after HELLO at most 8 pairing attempts are held at once (7da5c32e), but pings and repeated streams still let a stranger keep all 64 slots busy at about 0.14 rendezvous a second (the integration security review's third part, a low finding); silent streams before HELLO: group r2-host-cli-2 (item 7a of the brief `next/round2-r2-host-cli.md`; not started, after the beta) |
| `app-cli-host-5` | low | confirmed | The terminal host writes one stderr line for every unauthenticated media, services, ping or failed-handshake stream, with no budget; this bypasses the session crate's 20-lines-a-minute cap | planned: group r2-host-cli-2 (item 7 of the brief `next/round2-r2-host-cli.md`; not started, after the beta) |
| `app-cli-host-6` | low | partly | eprintln!/println! in the host's accept loop and per-stream tasks panic when stdout/stderr cannot be written; in the loop, a remotely reachable line then ends the whole host abruptly | planned: group r2-host-cli-2 (item 7 of the brief `next/round2-r2-host-cli.md`; not started, after the beta) |
| `app-cli-host-7` | low | confirmed | `tornect rotate-id --yes` checks only the unattended store's lock, not the host lock, so it rotates the ID under a running host that has no store | **fixed** (d7aaa556; decision M1-122): the command takes the host lock and holds it through the rotation; a low of its review is open: a window that read its ID before the rotation and takes the host role after it serves the old ID until it restarts |
| `app-cli-host-8` | info | confirmed | When the onion listener dies, `tornect host` prints 'listener closed' and exits with status 0, the same as a clean Ctrl-C | planned: group r2-host-cli-2 (item 7 of the brief `next/round2-r2-host-cli.md`; not started, after the beta) |

### The window and its consent sheets

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `app-ui-consent-1` | low | partly | Clipboard reads on the window thread have no timeout (Wayland): a stalled selection owner freezes the banner Stop, the indicator and every sheet while sessions keep running | put off: clipboard reads off the window thread: a larger change, after the beta |
| `app-ui-consent-2` | low | confirmed | A withdrawn pairing sheet (kill, another session going live, live at open, failed derivation) is recorded as the owner's refusal: 'said no' to the requester and counted toward the temp-ban | **fixed** (99407da9; group r2-host-cli-1, decision M1-131): a withdrawn card answers BUSY and an unasked one TIMEOUT or POPUP_TIMEOUT, logged WITHDRAWN or NOT_ASKED, and never counts toward the temp-ban; the Sessions page still shows such lines as "refused" (UX, open) |
| `app-ui-consent-3` | info | partly | The stream window forwards pointer moves, wheel turns and the focusing click to the host while it does not have the focus | put off: informational: pointer events while the stream window has no focus |
| `app-ui-consent-4` | low | confirmed | The keyboard escape chord (Ctrl+Alt+Shift+M) is matched on the layout's character, so it never fires with a non-Latin layout | **fixed** (78da1aa9; group r2-ui, decision M1-133): with a layout of another script, the physical M key makes the chord; on a real keyboard NEEDS-DEVICE |
| `app-ui-consent-5` | low | confirmed | Host-declared names are shown and pinned on the viewer side without the host side's rules (quotes, middle dots, device words), and appear first and uncut in the stream toolbar | **fixed** (06b94f10; after its second check 68aad92d (the look-alike warnings), 0e4e26b4 (tests; the Forget note; the window's unattended `sessions.log` line keeps the pinned label as stored), 6563d5ac (the admin commands), ff9f90e2 (the help line, the pause note and the toolbar quote the label); group r2-ui, decision M1-134): `tornect_core::trusted::host_label` on the viewer's side; the command line's unattended notes (`tor_cmd.rs`) still quote a pinned label as stored |

### Capture and input (FFI)

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `capture-input-ffi-1` † | medium | partly | A session that ends during a restored portal Start deletes the host's standing desktop grant (restore token), so every later remote session to the GNOME host waits for a dialog nobody can answer | **fixed** (0be7ae0a, 04044c8f, 0987ee44; after its review 2ec59c2c, 2318d381, 74890f09, dc84e588, afeb4ab8, 8138d0d7, 5a7faead, f735e6c0, 07eacae0, 25da0e76; decision M1-121); the live check NEEDS-DEVICE(gnome-wayland). It departs from the verdict's plan in two places: a restored start whose session ends after SelectDevices is still awaited for 3 s and keeps the token it returns, while one over before SelectDevices presents nothing; and a restored start that is refused or not answered forgets its spent token (the security review's blocking finding), per the xdg-desktop-portal 1.21.1 source |
| `capture-input-ffi-2` † | medium | confirmed | A locked GNOME host (or an unanswered portal dialog) makes the remote session fail as a bare 'capture failed', with no hint to unlock the Linux machine | **fixed** (22252f78; after its review 4541f499, tests 6a87a8c5, documentation cc73a2a8; group linux-host-1, decision M1-136): a locked or blanked GNOME host refuses before any portal call with reason 9 ("locked or asleep"), keeping its grant when it is locked before the start, and an unanswered dialog ends with reason 10; a session already sharing when the screen locks or blanks still ends as 'screen capture failed' (reason 2); the live check NEEDS-DEVICE(gnome-wayland). It departs from the verdict's plan: no 'inhibited' text match, because xdg-desktop-portal-gnome never forwards that text; GNOME's `org.gnome.ScreenSaver` `GetActive` is asked instead, before any portal call. Step 3 (the unattended gate refusing before `SESSION_ACCEPT`) is not done, so a grant holder is refused only at the media bind; the lock is not detected outside GNOME |
| `capture-input-ffi-3` | info | refuted | The Wayland injector freezes the logical-per-pixel ratio when it is built, so a display-scale change mid-session sends pointer positions outside the stream's logical space | refuted: by the second reviewer |

### Linux platform services and IPC

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `platform-linux-ipc-1` † | medium | partly | The polkit revocation clears the host process's own logind session (an SSH or TTY one) instead of the graphical session the remote controller drives | **fixed** (4d8a946a; after its review 7ae8d487; group linux-host-1, decision M1-137): the revocation names the host's own logind session, whatever its type, and the user's display session; from an SSH or text-console host NEEDS-DEVICE(gnome-wayland); the revocation has no time limit (a low of the integration security review, below) |
| `platform-linux-ipc-2` | low | confirmed | A terminal host run as a background job is stopped by SIGTTIN (control channel and panic key included) at the first question any peer triggers | planned: the same defect as app-cli-host-2 (group r2-host-cli-2, item 7 of the brief `next/round2-r2-host-cli.md`; not started, after the beta) |
| `platform-linux-ipc-3` | low | partly | Binding the panic key through the GlobalShortcuts portal has no time limit, and the terminal host prints nothing while it waits | **fixed** (205fd9a6; after its second check c9baa32e; group linux-host-1, decision M1-138): each portal step waits at most 60 s, then the key reads unavailable, and the Linux terminal host says at start that it asks; the key is not bound again until the host restarts; the GNOME dialog NEEDS-DEVICE(gnome-wayland) |
| `platform-linux-ipc-4` | info | confirmed | Every access-increasing operation on Linux needs the polkit policy that only root can install, so the beta's Linux VM without sudo cannot grant unattended access or install | to disclose: informational: the same limit as unattended-auth-6 |
| `platform-linux-ipc-5` | info | confirmed | IpcResponse and Reply use derived Debug, which prints the payload holding the one-time stop code and the registration transaction | **fixed** (5f05c15c): the payload shows as its length; its bytes are still not zeroized (an info note of the review) |

### Windows platform services and elevation

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `platform-windows-elevation-1` | low | partly | Helper task is registered elevated from an XML file that other programs of the same user can rewrite during the UAC prompt; the read-back runs too late | put off: the administrator helper is switched off in this build |
| `platform-windows-elevation-2` | low | partly | Windows panic-key hook can be removed silently by Windows; readiness keeps saying 'bound' | **partly fixed** (ebeb0f15, with 03b5efee, 5f6b9f13, 12334554): both hook threads run at `THREAD_PRIORITY_HIGHEST`, the system hot key is a second path in both hosts, and the readiness row says which paths are live; the hook is not re-armed, and its silent removal is still not detected; NEEDS-DEVICE(windows) |
| `platform-windows-elevation-3` | info | partly | A failed OpenInputDesktop always reads as 'secure Windows screen' and 'locked' (e.g. a disconnected RDP session) | **fixed** (3b00134a): the session's kind is read from the session (WTS), not from a failed OpenInputDesktop, and a session no one is connected to still counts as locked; NEEDS-DEVICE(windows) |
| `platform-windows-elevation-4` | low | partly | Helper task sync and register treat any schtasks /Query failure as 'no task': an unreadable helper task is never deleted and is left after a failed registration | put off: the administrator helper is switched off in this build |
| `platform-windows-elevation-5` | low | confirmed | The elevated helper watches only Ctrl+Alt+End and ignores the configured security.panic_key | put off: latent while the administrator helper is switched off |
| `platform-windows-elevation-6` | low | partly | Task read-back decodes schtasks /Query /XML as UTF-8 when it is not UTF-16, so non-ASCII paths or account names fail the compare | put off: the administrator helper is switched off in this build |
| `platform-windows-elevation-7` | info | partly | On a standard account the helper runs as another administrator and probably cannot open the host process, so administrator access can never be given there | put off: informational; the administrator helper is switched off in this build |

### Supply chain and release tooling

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `supply-chain-release-1` | low | partly | The embedded Tor (Arti 0.45.0) is four minor releases behind, and the decision to defer the update never checked Arti's own security advisories (TROVE) | **done**: by the dependency updates: Arti 0.49.0 (92d124ec) |
| `supply-chain-release-2` | low | partly | dist checks profiles only in the repository's .cargo/config.toml; a user-level or parent-directory profile can turn on debug assertions, which compiles the TORNECT_DEV_REAUTH escape into the release | **fixed** (b0585581; after its review 2b42d3a9, 91bcf305, 878d8888, 15aaaf1a, 5c4e3a13, 52c6644c) for the routes to debug assertions; other inputs from outside the repository still reach the build unrecorded, among them a configuration file's `[env]`, `[target.<triple>]` `linker`/`ar` and build-script overrides and `[source]`, and the variables `CC`, `CFLAGS`, `CXXFLAGS` and `CARGO_TARGET_<triple>_LINKER` (E3-2; the full list in decision M1-115); since 2026-12-07 (merged by `11260ae1` on 2026-12-08) the gate and dist also refuse a compiler other than the pinned release, and dist an llvm-mingw `bin` that holds a Rust tool (0aab9ade, 2fb42658; decision M1-118) |
| `supply-chain-release-3` | low | confirmed | Plan fuzz target F2 is missing: the unattended branch (SESSION_REQUEST.unattended, AUTH_*, KE1/KE2/KE3 deserialization) is never fuzzed | put off: the missing fuzz target for the unattended branch |
| `supply-chain-release-4` | low | confirmed | Windows beta testers have no way to collect logs from the window: file logging is never enabled, and the README's '--log debug' has nowhere to go for a double-clicked tornect.exe | **done**: the same defect as core-storage-6 (b403efa4) |
| `supply-chain-release-5` | low | confirmed | dist builds release zips with the lyrebird signature NOT CHECKED when gpg/gpgv are missing; only a manual step and the post-publication smoke test catch it | **fixed** (16847ef2): dist refuses a lyrebird whose signature was not checked unless `--allow-dirty` makes the run a trial build |
| `supply-chain-release-6` | info | confirmed | The bundled lyrebird is pinned to Tor Browser 15.0.23 (2026-09-15) with no freshness check before a release | **partly fixed**: the pin moved to lyrebird 0.10.0 (628bf0d6); no freshness check before a release yet |
| `supply-chain-release-7` | low | confirmed | No scheduled CI run, and Dependabot covers only GitHub Actions: a new advisory against the published Cargo.lock goes unnoticed until the next push | **partly fixed**: a daily advisory check is written and was read by the security review (10ce5125); it has run once on GitHub, dispatched by hand (run 48057427608 on `main` at `560f4666`, 2026-12-08: "advisories ok"), and no scheduled run has happened yet; it checks `main`'s `Cargo.lock`, not the published tag's (`docs/RELEASING.md` step 8); on 2026-12-08 three advisories against serde_json 1.0.154 (RUSTSEC-2026-0659, -0649, -0650) were first seen in CI run 48030430038 of a trial branch, not by this workflow, which had no run then; the update to 1.0.157 closes them (62f1e1ba, merged by `5f39ce7b`) |

### Pre-mortem: what would break the two-machine test

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `premortem-e2e-1` † | medium | confirmed | No log file is ever written; the Windows window has no stderr at all, so a failure on the Windows side cannot be diagnosed remotely | **done**: the same defect as core-storage-6 (b403efa4) |
| `premortem-e2e-2` † | medium | confirmed | One slow or stalled direct-Tor start makes the bridge rung sticky; every later start then uses obfs4 and every session is signed tor_only, so the direct path is off for good | **partly fixed** by tor-embedding-2 (bf5966c3; decision M1-126): one slow start no longer demotes direct Tor; a boot race that repeats on two starts in a row still does, with no expiry and no periodic retry of direct Tor; only `tornect doctor` explains it (the host's notice line and the window's text the finding asks for are not done), and `tornect --bridges off tor-check` does not say that it forgot the bridge |
| `premortem-e2e-3` † | medium | confirmed | The viewer's 30 s media-bind wait is shorter than the host's own 30 s GNOME dialog wait plus first-frame time, and a timeout does not say that a desktop dialog was waiting | the same defect as session-media-1: **fixed** (85a34918) |
| `premortem-e2e-4` † | low | confirmed | Pairing in the second direction between the same two computers fires the look-alike alarm, claiming "IT IS A DIFFERENT DEVICE" even though the key equals the pinned host_device_pk | **done**: the same defect as core-storage-2 (9201c347) |
| `premortem-e2e-5` † | low | confirmed | After the observed Running -> Bootstrapping flip, the CLI host's last word is "onion service: Bootstrapping" forever, and the window says connections "will not arrive yet", while connections do arrive | **partly fixed**: the window's half (f31e1b15, test a01c5f97; group r2-ui): once the ID was reachable, Home says Tor is republishing it; the terminal's half is group r2-host-cli-2's (item 6 of the brief; not started, after the beta) |
| `premortem-e2e-6` † | low | confirmed | A temp-banned device is told "wait a few minutes", though the ban is at least 1 h, doubles, persists, and cannot be lifted without stopping the host and editing trusted-devices.toml | **fixed** (e2053872, 6e1a4739, 0418d5cf; after the review 2c72d3d7, 26fe1d37; group r2-host-cli-1, decision M1-132): `tornect devices --clear-refusals` lifts a temp-ban while no host runs, its `sessions.log` lines keyed and written before the file is saved, and lock errors no longer blame a host; the host says at WARN when a ban begins; the client's BANNED text says the person there can lift it |
| `premortem-e2e-7` | low | confirmed | A vanished viewer keeps the host "in a session" for up to 90 s; an immediate reconnect gets the ambiguous BUSY | **partly fixed** (f94d20d8, 50a69d84; after the review 98e785ed, 10236efa, a4c0fc3d; group r2-host-cli-1, decision M1-130): an attended request replaces the same device's live attended sessions, and never ends an unattended one; the unattended half (an unattended request after the PAKE still gets SESSION_ACTIVE for up to 90 s; M4, §B.8.15 A7) is open, and the replacing question has no "already connected from this device" notice (§B.8.6.4; open, low) |
| `premortem-e2e-8` | low | confirmed | A failed first STUN-name refresh marks the cache refreshed, so for about 10 minutes every session gets no server-reflexive candidate and falls back to Tor, with no log line | **fixed** (6b786574, comments 03f0c6b0; group r2-host-cli-1, decision M1-128): a round in which no name answered leaves the cache cold and is retried after 45 s ± 15 s; the names not resolved are counted; while it stays cold, each session looks the names up itself |
| `premortem-e2e-9` | info | partly | Bundled Tor (Arti pinned =0.45.0, lyrebird 0.8.1 from Tor Browser 15.0.23) carries the unexplained onion-service behaviours that matter most for this test; check upstream before the beta | **done**: informational; by the dependency updates (Arti 0.49.0, lyrebird 0.10.0) |
| `premortem-e2e-10` | low | partly | The 4 s punch window must hold two Tor one-way trips plus the host's STUN, and the internet direct path has never run between two machines; a fallback reason can be a timing artefact | **fixed** (aa7db050, ae3b8a1a, e658529c; after the review 8b418a8e; group r2-host-cli-1, decision M1-129): the punch window's default is 8 s, a `config.toml` holding slice.2's 4000 is read as 8000, and the viewer's give-up line says when the host's candidates came; not run between two machines |

### Pre-mortem: the Windows side of that test

| Finding | Severity | Second review | What it says | Where it stands |
|---|---|---|---|---|
| `premortem-windows-1` † | medium | confirmed | On Windows, every failure before the window opens is silent: no console, no log file, no dialog | **fixed** (b403efa4, 55cd9137, 1695cff2, d73d1163): the log file, and one message box titled "Tornect could not start" that gives the window's reason, or for `host`, `connect` and `open-link` says to run the same command from a command prompt; the box NEEDS-DEVICE(windows) |
| `premortem-windows-2` † | medium | partly | A Windows host inside a Remote Desktop session goes stale or black when the RDP client is minimised or disconnected; the viewer is told a UAC or lock screen is showing | **partly fixed** (3b00134a, 2a6e6a76, 95536f2b, 1fd766e9; decisions M1-119 (bit 0x20) and M1-120 (Console owner)): such a session is no longer called a secure screen, `doctor` and the readiness row name it, and a Control session's viewer is told no one is connected; nothing notices a picture that stops changing while the grab succeeds, and a view-only viewer is told nothing; NEEDS-DEVICE(windows) |
| `premortem-windows-3` | medium | confirmed | The window build pops a visible console window for every lyrebird.exe Arti starts | put off: lyrebird's console window when bridges are used; the release notes will say so |
| `premortem-windows-4` † | medium | confirmed | The panic key's low-level hook is likely blind while an elevated window has the focus (UIPI) | **partly fixed** (ebeb0f15, 03b5efee, 52d4c82f, 5f6b9f13, 12334554; decision M1-119; its author rated it partly): both hosts also register the chord as a system hot key that only ends sessions, as Stop does; whether it fires while a window that runs as administrator is in front, the case of this finding, is not confirmed: NEEDS-DEVICE(windows) |
| `premortem-windows-5` † | low | confirmed | The README's Windows section does not prepare the tester for SmartScreen or Smart App Control on an unsigned exe | planned: a text for the zipped README (SmartScreen and Smart App Control) |
| `premortem-windows-6` † | low | confirmed | A Windows host left alone sleeps or locks, and the README does not tell the remote tester | planned: a text for the zipped README (sleep and lock on an unattended Windows host) |
| `premortem-windows-7` | low | partly | On Windows the indicator is made transparent, but a DX12 HWND swap chain is opaque: the pill shows black corners | **fixed** (69a1614e): the square, opaque indicator; the picture NEEDS-DEVICE(windows) |
| `premortem-windows-8` | low | confirmed | A fixed `direct_port` inside a Windows excluded port range fails with WSAEACCES, which is not retried | put off: a fixed direct_port inside a Windows excluded range |

## The security review of the first round of fixes, and where it stands

The review of 2026-12-06 (`results/integration.json`, entry `review:audit-fixes-round1`) read the
first fixes on the merge `f338c112` and asked for changes: three medium findings, each a side
effect of a fix, and eleven notes (`nonblocking[0]` to `[10]`, called notes 1 to 11 by the briefs
and results). The fix groups of the second build VM took them, except notes 2 and 10 (the table says where each stands; `next/second-machine/`); their
results are `results/second-round.json`, and they were merged into `main` on 2026-12-07. State of
2026-12-08, in the words of the tables above:

| Finding | Severity | What it says | Where it stands |
|---|---|---|---|
| A | medium | Bare HELLOs empty the host-wide pairing bucket with no popup and no log line (since `7da5c32e`) | **fixed** (4d2c3b54, 04554738, 96a59f20, cbc3d5e7; after its own review, which found the notice could be skipped by a request that leaves at once, 29394356, 73ae7050, 67b7685a, 556a94ea; decision M1-111); the two open lows of the second reading (a card that timed out unseen on the terminal host counted as answered, and a full `max_in_flight` was not part of the notice) are fixed by group r2-host-cli-1 (99407da9; decision M1-131) |
| B | medium | An unattended attempt whose `sessions.log` append fails gets no outcome line (since `32f113d2`) | **fixed** (8e843a44, 6040576c; after its own review 20939dd7, 78cfa706, dae4d00b; decision M1-112); that review's notes 2, 4, 5 and 9 left as known limits, and its note 3 partly fixed: a torn fragment copied with the genuine line after it still counts (the test `qa_a_torn_line_before_a_genuine_outcome_line_still_counts`, df314d3f of group followups-b3, pins today's count, and its expected count flips when this is fixed) |
| C | medium | The daily log file is bounded in files, not in bytes, and peers can feed it once per stream (since `b403efa4`) | **fixed** (bf7b5fc0, cef84ffa, 8539abf8; decision M1-114); a peer could still use up the reserve's warnings part with the listener's lines (a low of its review); since 6d7deff3 (group tor, decision M1-127) those take at most about a fifth of it, once per 10 minutes per kind; the terminal host's per-stream stderr lines are not in the file and stay with app-cli-host-5 (its row above) |
| note 1 | low | Older clients and the new client's words when refused at HELLO | **fixed** (385d777c); a `v0.1.0-slice.2` client refused at HELLO still reports a protocol error: to disclose |
| note 2 | low | Aggregated lines lose detail, and the 16-bucket cap can hide other devices | **not fixed**; no group has taken it yet |
| note 3 | low | What the log file claims to hide, and its permissions | **fixed** (0b538fd5, 90142fb4, 81a4c8cd) |
| note 4 | low | The slow-open warning's field is always redacted | **fixed** (04fd517d) |
| note 5 | low | Temporary seed files are never cleaned up | **fixed** (d8dada4b); the lock it took on the temporary file was still held at the rename or link, which fails a native Windows test (`keystore::tests::first_run_identity_is_created_once_under_contention`, os error 33, CI run 47776879282 on `b0116371`; low 2 of the review of group followups-b2); fixed in code by 3a89d6cd (group followups-b3, decision M1-124), and the native Windows tests passed on `7a81c31a` (CI run 48044083470, a trial branch) |
| note 6 | low | StopToken's equality check is not constant-time | **fixed** (57e85729) |
| note 7 | low | The RegFinish upload check sits outside the mutation guard | **fixed** (761627a1; decision M1-113) |
| note 8 | low | Refusals of a removed device leave no sessions.log line | **fixed** (321497f3) for a device removed after its HELLO; one that reconnects is counted only on the anonymous host-wide line (left by the author) |
| note 9 | info | Findings still open | restates unattended-auth-2, the signaling slots held before HELLO (app-cli-host-4) and the v2 fix of signal-protocol-1: their rows above |
| note 10 | low | PLAN.md and the decisions no longer match the code | not checked again in this pass |
| note 11 | info | Confirmations for the direct path, `edfd25f2`, `85941659` and `9201c347` | nothing to fix |

The reviews of these groups and of release-tooling found further lows, none blocking; they are
listed, with what was not run, in `docs/VERIFICATION.md` (*The second build VM's fix groups*) and
in decisions M1-111 to M1-115; those of the groups merged on 2026-12-08 in the subsection *The fix
groups merged into `main` on 2026-12-08* and in decisions M1-118 to M1-122; those of groups followups-b3 and tor (the review of group followups-b2's notes 2, 4, 5 and 6 and its second check's notes 2, 3 and 4 fixed by followups-b3) in the subsection *The groups followups-b3 and tor, and the serde_json update* and in decisions M1-124 to M1-127. Those of groups r2-host-cli-1 and r2-ui (the second reading of group followups-a's two lows fixed by r2-host-cli-1, finding A's row above) are in the subsection *The groups r2-host-cli-1 and r2-ui, merged into `main` on 2026-12-08* and in decisions M1-128 to M1-135. Those of group linux-host-1 are in the subsection *Group linux-host-1, merged into `main` on 2026-12-08* and in decisions M1-136 to M1-140.

## The integration security review of 2026-12-08, and where it stands

The review that read the fix groups together, theme by theme, for defects that exist only where separately reviewed
groups meet (`results/integration-review.json`). It ran in two parts on snapshots of `main`: four themes at `41caaaf8`
(files and locks; the host from `HELLO` to `SESSION_ACCEPT`; the Linux host, the direct path and Tor; the release path
and the commits no review had read) and two at `9a2aa8cb` (the Windows host; the window's consent sheets and labels),
one security reviewer each; every finding of medium severity or higher went to a second reader who tried to refute it.
Group linux-host-1 was in neither snapshot. A third part read two themes on a snapshot of `main` at `ff91ed42`,
statically (no test, no build): group linux-host-1's merged code with what it meets, the hand-resolved merge `7bd8af2f`
and `4c74489c` read line for line and found correct; and the plan's diff over `v0.1.0-slice.2..ff91ed42` and decisions
M1-97 to M1-140 against the code. It did not run the plan's §B.8.16 checklist as such, read only some line ranges of
the slice.3 notes and the zipped README, and took some plan claims from the groups' own reviews. **No critical and no
high finding in the three parts; three of medium severity, each confirmed by its second reader: two in the code (the
first two parts) and one in the documents (the third); 40 of low severity** (4, 6, 5, 7, 3 and 6 by theme in the first
two parts, in the order above and then the Windows host and the window; 4 and 5 in the third). The theme of the release
path also read the nine commits since `v0.1.0-slice.2` up to `41caaaf8` that change more than documents and that no
group's review had covered, and found each sound. A last part of the review is to read the final merges before the
tag. State of 2026-12-08:

| Finding | Severity | What it says | Where it stands |
|---|---|---|---|
| `storeless-host-untagged-log` (files and locks) | medium | A host that starts while another Tornect command holds the unattended store (the window opened during `tornect install`'s question is the designed case) writes `sessions.log` lines without the log's key; the tamper check then reports a break at every later start and checks no later tag, until Rotate ID. Listed as O1, unverified, in `docs/notes/m1-state.md` since M1 | **fixed** (10aacd0f; after its review 3ddea14b, which also covers a host whose store failed closed on an unreadable key, and 7459a32c; merged by `751f1e1f`; decision M1-142): confirmed by its second reader; such a host's lines are tagged where the log key can be read and not written where it exists but cannot be (lost for the run, said once with the count, not shown in the window); not run on Windows, and the window opened during `tornect install`'s question not run live |
| `hot-key-jammed-by-held-injected-key` (the Windows host) | medium | The Windows panic key's system hot key (decision M1-119) matches the modifier set exactly, so a viewer with control that holds an injected Shift, Win or End keeps the owner's physical Ctrl+Alt+End from firing it; the keyboard hook is not affected | **open**: confirmed by its second reader; fix group integration-2 (lane D) in work; neither the hot key nor these Windows behaviours has run on a Windows desktop, NEEDS-DEVICE(windows) |
| `panic-twice-claimed-for-cli` (the third part, the plan and the decisions) | medium | The zipped README (in the `v0.1.0-slice.2` zip too) said that `tornect panic` pressed twice within 2 s turns unattended access off, and the slice.3 notes' row on the Windows hot key implied it; the code gives the double press to the panic key only (§B.8.7.4), and `tornect panic` ends sessions and suspends the grant behind an unattended session it ended, leaving unattended access on | **corrected in the documents** by the documentation pass of 2026-12-08 that recorded group integration-1 (the zipped README, the notes' row, *Known limitations*), with an xtask test that the README does not say it again; confirmed by its second reader; the code unchanged |
| 40 lows | low | One row each, with its id, in `docs/VERIFICATION.md` (*The integration security review of 2026-12-08*: 31 of the first two parts; *its third part*: 9) | open, except `log-key-read-outside-the-sidecar-lock` and `warnings-written-under-the-sidecar-lock` (for its two warnings; two INFO lines are still written under the lock), fixed by group integration-1; `undisclosed-trusted-inputs`, whose text is answered in `docs/RELEASING.md` step 2; `readme-markers-not-refused`, partly answered (the markers are gone and xtask's test fails on any; `dist` itself still does not refuse them); and the third part's five corrections of text (the plan's §B.3 notice, the "at most 8 of the 64" sentence, "no security review yet", the GNOME lock advice, the window host's reasons 9 and 10), made in the documents, of which the window host's silence stays open in the code; those a tester can meet are in the slice.3 notes' *Known limitations* |
