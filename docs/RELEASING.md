# Releasing

Until M8 brings installers (MSI/winget, a notarized `.dmg`, AppImage/Flatpak; `docs/PLAN.md`), a
release is a GitHub **pre-release** with two zips and `SHA256SUMS`, made by `cargo xtask dist` on
a Linux x86_64 machine, and release notes written by hand from the release's template under
`packaging/release/` (decision M1-52, item 8; step 4a).

## What must be true before a tag

1. `main` is clean and `cargo xtask verify` is green on it. The gate fails without cargo-deny
   (decision B3-6), and with any cargo-deny but the pinned 0.20.2 (it tries
   `target/tools/cargo-deny-0.20.2-x86_64-unknown-linux-musl/` first, then the other directories of
   `target/tools/` by name, then `PATH`, and runs the first whose `--version` says 0.20.2; audit
   finding B29), so "green" includes advisories, bans, licences and sources. The advisory check
   runs offline against the RustSec database on disk, so fetch that database first (step 1); the
   gate names its commit and date (review finding E3-3). The gate and `dist` refuse when
   `$CARGO_HOME/advisory-dbs/` holds more than one database copy, or one that is not RustSec's,
   since they could not say which one cargo-deny read (review finding L-2).
2. Nothing the release claims is red. A `-slice.N` tag claims the vertical slice only (item 9's
   blockers still apply to it); the `m<N>` milestone tags keep their own rule (`docs/PLAN.md`
   §D.1, ground rule 1).
3. `docs/VERIFICATION.md` says, per platform, what was verified live and what is still
   NEEDS-DEVICE, and the release notes repeat that without upgrading anything.
4. The notes name the latest security review and the commits after it that no review has read.
5. `cargo xtask dist` ran on that commit with a clean tree: each zip's `BUILD-INFO.txt` names the
   commit without "WITH UNCOMMITTED CHANGES", its `advisories` line names the database the gate
   used, and its lyrebird `signature` line says "good" (not "NOT CHECKED"). `--allow-dirty` makes
   a trial build and waives two things: uncommitted changes (`BUILD-INFO.txt`: "WITH UNCOMMITTED
   CHANGES") and a lyrebird whose signature was not checked because `gpg` or `gpgv` was missing
   (`BUILD-INFO.txt`: signature "NOT CHECKED"; without the switch dist stops right after fetching
   lyrebird). Neither zip is a release, so a release run does not use that switch. A bad signature
   stops dist either way (audit finding supply-chain-release-5).
6. The smoke tests below passed on the unpacked zips.
7. The zips carry the licence texts and notices that the bundled dependencies require of a binary
   distribution: `LICENSE`, `THIRD_PARTY_NOTICES.md`, lyrebird's notice (`pt/lyrebird.txt`;
   `lyrebird.txt` beside `tornect.exe` in the Windows zip) and
   `THIRD_PARTY_LICENSES.txt`, which `dist` generates per platform (step 2; met since `f392465`,
   `docs/VERIFICATION.md`, *Release tooling*).
8. The release notes and the zipped `README-release.md` name the one download location,
   `<repository>/releases` from the workspace `repository` field
   (https://github.com/Mxrider007/Tornect/releases), the location invitations name (decision
   M1-73; `docs/PLAN.md` Part E, "Fake or altered invitations"). The xtask test
   `the_release_docs_name_the_download_location` checks the committed files; a notes file written
   for a later release keeps the sentence (a second file that the release page links, such as
   `NOTES-v0.1.0-slice.3-changes.md`, need not; decision M1-141).
9. No release blocker recorded in a milestone's hand-off note (`docs/notes/m<N>-state.md`, section
   *Blockers*) is open. For any commit at or after `a4af339f` (`INTERNET_DIRECT = true`: every
   default-configured session asks a public STUN server), that means the three of
   `docs/notes/m2-state.md`:
   - the owner's call on the default STUN servers' published terms
     (`docs/research/nat-traversal.md` §2.7; ledger rows "Step B1: the default STUN servers'
     operators and published terms" and "Review of steps B12 and B13: the STUN list's checks block
     the zips and the tag");
   - `cargo test -p tornect-net --test live_stun -- --ignored --nocapture` run on the dev VM and
     its output pasted: four lines, each `srflx` or `no-nat` (row "Step B12: the live STUN check");
   - the Accept demo run on the dev VM and on two machines on one LAN, and its output pasted (row
     "C2: the Accept demo on the dev VM").

   While any is open, `cargo xtask dist` may run for checks, but steps 5 and 6 are not taken: no
   tag, and no zip goes to users. Only the owner can waive a run of a blocker, for one release, as a
   decision in `docs/notes/decisions.md` that the release notes repeat. `v0.1.0-slice.2` has two:
   decision M1-95 (the third blocker's two machines of one LAN and the window's check on a real
   desktop) and decision M1-96 (the background-mode check of the review of step B11); none of them
   was run, and its notes say so. `v0.1.0-slice.3` has one, decision M1-123, for the same three
   runs: the owner's instruction of 2026-12-05, to publish a beta for a test between this Linux
   machine and a Windows machine at another location, is read as the waiver by the session that
   prepares the release. That test can cover the window's check on a real desktop, not the two
   machines of one LAN, which stay NOT PERFORMED. The owner is to be told before publishing that
   the instruction was read as this waiver (asked in `docs/notes/CONTINUATION.md`, *PENDING OWNER
   ACTIONS*); the release is not published before the owner has been told in the conversation and
   has not objected. The owner was told on 2026-12-08, several times, and once more right before the
   tag on 2026-12-09, and had not answered; `v0.1.0-slice.3` was published on 2026-12-09 on that
   reading (decision M1-123 records it). Its notes say that none of the three was run. The rest of the blockers still
   holds for it: the owner's call on the STUN servers' terms (made 2026-10-31; the list is
   unchanged, carried over); the live STUN check, and step B12's parts (1) and (2) and the review of
   step B11's part (1), on the build VM with the release commit and the release's own Linux binary
   (markers `@@LIVE_STUN@@` and `@@LIVE_B12@@`, step 4a); and the third blocker's part (1),
   checkpoint A22's demo (run on 2026-10-31 on a debug build of `ef4ea16a`), whose four one-VM parts
   (`ROUTE tor no-path` or `direct internet`, `tor here-off` with `--tor-only`, `tor policy` with
   `network.paranoid`, `none` with `--no-video`) run again with the release's own Linux binary,
   together with step B12's parts, into `@@LIVE_B12@@` (decision M1-123, amended 2026-12-08: it
   first carried them over without running them again); if they do not run, that marker says so.
   In the release run of 2026-12-08 the live STUN check passed on the release commit; step B12's
   part (1) and checkpoint A22's four parts passed on Tor only (no direct connection was shown);
   step B12's part (2), the bridge, FAILED (the host never became reachable, and no connect through
   it was tried); the review of step B11's part (1) passed on plain Tor, FAILED through obfs4, and
   its window check was not performed (`docs/VERIFICATION.md`, *The release run of
   `v0.1.0-slice.3`*; the page says the same).

## Steps

1. `git status` (clean); the advisory database, over the network:
   `target/tools/cargo-deny-0.20.2-x86_64-unknown-linux-musl/cargo-deny fetch`; then the gate. The
   gate's first check refuses a `rustc` or `cargo` other than the release `rust-toolchain.toml` pins
   (1.96.1, its commit hash included) and a `RUSTUP_TOOLCHAIN` that names another toolchain; when it
   passes it prints `toolchain: rustc and cargo 1.96.1, the release rust-toolchain.toml pins`
   (decision M1-118). Run it without `+toolchain`, `RUSTUP_TOOLCHAIN` or a `rustup override`, with
   rustup's `rustc` first on `PATH`: rustup reads `rust-toolchain.toml` by itself. On
   the build VM every heavy cargo command runs in its own transient scope, so that systemd-oomd can kill
   only the build:
   `systemd-run --user --scope --quiet -- env CARGO_BUILD_JOBS=2 TMPDIR=$PWD/target/tmp cargo xtask verify`
2. The artifacts, with the same wrapper: `cargo xtask dist` (both platforms; `--linux` or
   `--windows` for one). First, on the release commit,
   `grep -rn '@@' packaging/release/README-release.md`,
   `grep -rn '<!-- @@TODO-GROUPS@@' packaging/release/` and
   `grep -n '@@' packaging/release/NOTES-v0.1.0-slice.3-changes.md` must print nothing: dist zips
   `README-release.md` exactly as committed and refuses no marker in it, a `TODO-GROUPS`
   comment left in the notes template marks a sentence that step 4a would publish unchecked, and
   the beta's second notes file is published as committed (step 4a). The
   xtask test `the_release_documents_hold_no_marker_a_release_would_ship` (in `xtask/src/dist.rs`, run by the gate) fails on an `@@` in
   `README-release.md`, on a `@@TODO-GROUPS@@` in `NOTES-v0.1.0-slice.3.md` and on an `@@` in
   `NOTES-v0.1.0-slice.3-changes.md`, which is published as committed (step 4a); the greps stay the
   check of the release commit, since dist itself refuses none of these. dist
   needs llvm-mingw 20260908 (`$LLVM_MINGW`, else
   `~/.local/opt/llvm-mingw-20260908-ucrt-ubuntu-22.04-x86_64`; its clang must be the pinned one),
   nasm, `zip`/`unzip`, binutils (`strip`, `readelf`, `objdump`), `gpg` + `gpgv`, cargo-deny with
   the fetched advisory database, the pinned rustup toolchain (its `rustc` component installs
   `share/doc/rust/COPYRIGHT-library.html`, the standard library's notices), and `curl` and the
   network the first time (the tor-expert-bundles). Before it fetches or builds anything, and
   again right before each platform's build, it refuses a compiler other than the pinned one,
   exactly as the gate does (decision M1-118): `rustc -vV` (`$RUSTC_WRAPPER $RUSTC`, else the
   `rustc` on `PATH`, run in the workspace) must report `rust-toolchain.toml`'s channel as
   `release:` and that release's `commit-hash:` (`PINNED_COMMIT` in `xtask/src/toolchain.rs`),
   `cargo -vV` the same release, and a set `RUSTUP_TOOLCHAIN` must be the channel or the channel
   followed by `-` (rustup's own full name, `1.96.1-x86_64-unknown-linux-gnu`). For Windows it also
   refuses an llvm-mingw `bin` that holds `rustc`, `rustdoc` or `cargo` (the Windows build puts that
   `bin` first on `PATH`), when it finds llvm-mingw and again right before the Windows build. The
   pin is checked before the refusals below, so a wrong compiler is named first. Then it runs the
   gate's `cargo deny --offline check` and refuses to go on without an advisory database, or with one more than 7
   days old (review note I-2; `--allow-old-advisory-db` overrides that, and the release notes
   must then say so); it prints the database's age. It refuses to run with a
   `CARGO_PROFILE_RELEASE_*` variable set: `BUILD-INFO.txt`'s profile line is read from
   `Cargo.toml`'s `[profile.release]`, and such a variable would change the build behind it (audit
   finding B30). That refusal and the following ones run first, before the advisory check and
   before anything is fetched or built, and again right before each platform's build (decision
   M1-115): `RUSTFLAGS` or `CARGO_ENCODED_RUSTFLAGS` when set, even empty (cargo would then drop
   every configured rustflags: `.cargo/config.toml`'s Windows flags and dist's own); a non-empty
   `CARGO_BUILD_RUSTFLAGS` or `CARGO_TARGET_<triple>_RUSTFLAGS`; a non-empty `RUSTC` or
   `RUSTC_WRAPPER`; a missing `.cargo/config.toml`; an extensionless `.cargo/config`; and any cargo
   configuration file cargo merges that sets a profile (any `[profile…]` table, even
   `[profile.dev]`), an `include` table, or `rustflags` outside the repository's own
   `.cargo/config.toml`. The files read are the repository's, every parent directory's (along the
   real path too) and `$CARGO_HOME`'s (by default `~/.cargo/`) `config.toml` and `config`, with a
   leading byte-order mark skipped as cargo skips it; a file that exists but cannot be read stops
   the run too. Each refusal names the file and the line (audit finding supply-chain-release-2).
   So run dist from a clone that is not inside another clone, such as the main checkout: under the
   main checkout's `target/wt/<lane>`, the main checkout's `.cargo/config.toml` is a parent's file
   whose rustflags cargo would merge a second time, and dist refuses. The build VM's
   `CARGO_BUILD_JOBS`, `CARGO_INCREMENTAL=0`, `TMPDIR` and `RUST_TEST_THREADS` are not refused;
   `CARGO_INCREMENTAL=0` leaves a release build as it is (`[profile.release]` sets no
   `incremental`, and cargo's release default is off). Still neither refused nor recorded: a
   configuration file's `[env]`, `[target.<triple>]` `linker`/`ar` and build-script overrides and
   `[source]` replacement, and the variables `CC`, `CFLAGS`, `CXXFLAGS` and
   `CARGO_TARGET_<triple>_LINKER` (E3-2, decision M1-52 (9)). Nor these, which the integration
   security review of 2026-12-08 found on the release path (lows, open; `docs/VERIFICATION.md`, *The
   integration security review of 2026-12-08*): a variable already set in the environment
   overrides the repository's own `[env]` entries while `BUILD-INFO.txt` still prints
   `.cargo/config.toml`'s (the Windows stack protector's); `OPENH264_NO_ASM` and `NASM` get around
   the nasm refusal, and `target/dist/cargo/` is kept between runs, so an earlier run's setting or
   assembler can carry into a later build; `LIBSQLITE3_SYS_USE_PKG_CONFIG` with `SQLITE3_LIB_DIR`
   or `SQLITE3_STATIC` can replace the bundled SQLite; the unpacked crate sources, the toolchain's
   files beyond `rustc -vV` and the wider families of C-compiler and `pkg-config` variables are
   trusted as they are; the clean-tree check and the commit `BUILD-INFO.txt` names are read once,
   before the builds; and a missing `readelf` or `objdump` stops dist only after the first
   platform's build. It refuses a release graph that enables `tornect-net`'s `test-support` feature
   (the in-memory and loopback test environments, which admit loopback addresses; decision M1-82):
   for each platform, `cargo tree -p tornect --target <triple> -e normal,build,features -i
   tornect-net` must not list it.
   Per platform it:
   - fetches or re-checks lyrebird (`cargo xtask pt-fetch`, `packaging/pt/SOURCES.md`), and stops
     when its signature could not be checked (no `gpg` or `gpgv` on `PATH`) unless `--allow-dirty`
     makes the run a trial build, whose `BUILD-INFO.txt` then says "NOT CHECKED" (audit finding
     supply-chain-release-5); a bad signature stops it either way;
   - runs `cargo build --locked --release --target <triple> -p tornect` into `target/dist/cargo/`
     with `LZMA_API_STATIC=1` and its own rustflags added to `.cargo/config.toml`'s:
     `--remap-path-prefix` for the workspace and `CARGO_HOME`, and on Windows
     `-C link-arg=-Wl,--no-insert-timestamp`;
   - refuses an executable that loads anything beyond glibc and the GCC runtime (Linux), or that
     imports a toolchain DLL (`lib*`, `vcruntime*`, `msvcp*`) or holds a link time in its PE header
     (Windows);
   - on Linux, refuses an executable whose newest `GLIBC_` version is not the floor that
     `packaging/release/README-release.md` and `README.md` state ("glibc X.Y or newer", "`GLIBC_X.Y'
     not found"; decision M1-89): the build host's glibc decides the floor, so a build on another
     host stops here until those texts, and the distributions they name, are corrected by hand.
     The floor comes from the executable's version-needs table (`objdump -p`, "Version
     References"), which the loader checks entry by entry: `GLIBC_ABI_DT_RELR` counts as 2.36, and
     `GLIBC_PRIVATE` or another `GLIBC_` entry that names no release stops the run. A "glibc"
     followed by a number in any other form in those READMEs stops it too, and so does one with a
     version within twenty characters after it ("glibc >= 2.39", "glibc version 2.39");
   - strips the debug info (symbols stay);
   - writes `THIRD_PARTY_LICENSES.txt` (`xtask/src/licences.rs`), offline: every crates.io package
     of `cargo tree -p tornect --target <triple> -e normal,build` with its version, licence expression
     and whether it is linked or only runs at build time; the licence files each crate publishes, in
     `~/.cargo/registry/src` (identical texts once); for a crate that publishes none, the canonical
     texts in `packaging/licenses/`; the licences of the C code and fonts inside crates, the Rust
     standard library's notices, and on Windows llvm-mingw's runtime;
   - stages the zip's files in `target/dist/stage/` (the Linux zip also carries polkit's policy
     file as `polkit/org.tornect.policy`, decision M1-89) with the commit's time and fixed modes, refuses
     any file that holds a path of the build machine (the workspace, `CARGO_HOME`, `RUSTUP_HOME`,
     llvm-mingw or the home directory; the home directory, a generic path such as `/root/`, is not
     looked for in the two lyrebird files pinned by SHA-256; audit finding B28), and writes
     `target/dist/tornect-<version>-<os>-x86_64.zip`, tested with `unzip -t`;
   - last, `target/dist/SHA256SUMS` over the zips of this run.
3. Check: `cd target/dist && sha256sum -c SHA256SUMS`; read both `BUILD-INFO.txt` (under
   *Toolchain*, the `rustc` line must read `rustc 1.96.1 (31fca3adb 2026-06-26)` and the
   `commit-hash:` line under it `31fca3adb283cc9dfd56b49cdee9a96eb9c96ffd`, the release
   `rust-toolchain.toml` pins: dist refused any other; in the Windows one, the llvm-mingw lines
   name the release asset's SHA-256 as the pin's name only, not checked by dist, which checks
   clang's version line, and list under "static files the link names, hashed by dist:" the SHA-256
   of the nine files `LLVM_MINGW_LINKED` names: `crt2.o`, `crtbegin.o`, `crtend.o`, `libc++.a`,
   `libmingw32.a`, `libmingwex.a`, `libmsvcrt.a`, `libunwind.a` and
   `lib/clang/23/lib/windows/libclang_rt.builtins-x86_64.a`, recorded, not compared with known
   values; the `advisories` line names the database the release was checked against, and its age; the
   `ignored` lines name each advisory `deny.toml` ignores, with its reason) and the first lines of
   both `THIRD_PARTY_LICENSES.txt`. dist's last lines repeat the database and the ignores for the
   release notes. The Linux `BUILD-INFO.txt`'s `newest versions` line names the oldest glibc the
   program runs on: its `GLIBC_` version is the floor the READMEs state (dist checked it), and the
   notes' *Requirements* must state the same ("glibc X.Y or newer" and `GLIBC_X.Y`), with
   distributions that have it.
4. Smoke tests, each in a fresh `--home` (under `target/tornect-test/` on Linux; under Wine, see
   below):
   - Linux, from the unpacked zip: `./tornect --version`, `./tornect --home <dir> id`,
     `./tornect --home <dir> doctor`, whose `tor:` line must name the zip's `pt/lyrebird`; the zip
     holds `polkit/org.tornect.policy`.
   - Windows: the same with `tornect.exe` under Wine (Wine is not Windows: this proves the
     executable starts, its imports resolve and it accepts the bundled `lyrebird.exe`, which the
     Windows zip holds beside `tornect.exe`, decision M1-88 (2)), and on a
     Windows machine when one is at hand. Under Wine the `--home` goes inside the Wine user's
     profile folder, `C:\users\<user>\…`, not under `target/tornect-test/` (which Wine sees as
     `Z:\…`): since `7f32009`, `tornect.exe` refuses a `--home` or `TORNECT_HOME` outside the profile
     folder that Windows names (review finding E2-2). From the unpacked zip, through Wine's `cmd`
     so that `%USERPROFILE%` names that folder:
     `wine cmd /v:on /c 'tornect.exe --home %USERPROFILE%\tornect-smoke-h1 id & echo exit !ERRORLEVEL!'`
     (`/v:on` and `!ERRORLEVEL!`: `%ERRORLEVEL%` would be read before `tornect.exe` runs; single quotes
     keep bash's `!` history expansion out). Checked this way on 2026-09-24 (`docs/VERIFICATION.md`,
     *Release tooling*).
   - Both `doctor` runs, on a fresh home's default config, also show
     `direct connections: on (local network and internet)`,
     `public STUN servers: on, 4 in the list, one asked per session`,
     `router port mapping: UPnP on, NAT-PMP on, PCP on` and a `network:` line that names kinds of
     address only, never an address (ledger row "Step B13: the release zips").
4a. The notes: copy the release's template, `packaging/release/NOTES-v<version>-slice.<N>.md`,
   outside the repository, and drop its first-line template comment once its checklist is done.
   Fill its markers from this run: `@@COMMIT@@` with the commit `BUILD-INFO.txt` names;
   `@@SIZE_LINUX@@`/`@@SIZE_WINDOWS@@` and `@@SHA256_LINUX@@`/`@@SHA256_WINDOWS@@` with each zip's
   bytes (`stat -c %s target/dist/*.zip`) and SHA-256 (they equal `SHA256SUMS`);
   `@@NEWEST_VERSIONS_LINUX@@` with the Linux `BUILD-INFO.txt`'s `newest versions` line (step 3);
   `@@ADVISORY_DB_LINE@@` with dist's "advisory check" line; `@@IGNORED_ADVISORIES@@` with its
   "ignored by deny.toml" lines. Say so if `--allow-old-advisory-db` was used. The notes of
   `v0.1.0-slice.3` carry more markers, each named in its template comment with what fills it:
   `@@GATE_RESULT@@` (the gate on the release commit, step 1), `@@CI_RUN@@` (CI's run of that
   commit, per job), `@@SMOKE_LINUX@@` and `@@SMOKE_WINE@@` (step 4), `@@LIVE_STUN@@` (item 9's
   live STUN check on the release commit), `@@LIVE_B12@@` (the parts of step B12 and of the review
   of step B11 the build VM runs with the release's Linux binary, and checkpoint A22's four one-VM
   parts), `@@UPGRADE_CHECK@@`
   (`tests/live/upgrade-check.sh` with the published slice.2 binary against the release's),
   `@@INTEGRATION_REVIEW@@` (the security review of the merged whole: its date, range and
   verdict), `@@NOT_REVIEWED_LATER@@` (what no review read after `7bd8af2f` up to
   the release commit, as the template comment says) and `@@RELEASE_SMOKE_RUN@@` (before publishing, "not yet run: it runs when this page is
   published"; after `.github/workflows/release-smoke.yml` has run, its result, put in with
   `gh release edit --notes-file`). The template of `v0.1.0-slice.3` and the zipped
   `README-release.md` hold no `<!-- @@TODO-GROUPS@@ … -->` comment any more (the documentation pass
   of 2026-12-08 removed the last; the groups merged after it were written in by later passes without
   such comments); a comment of
   that kind put back, or one in a later template, is found by step 2's grep, and for these two
   files by the xtask test `the_release_documents_hold_no_marker_a_release_would_ship`. Bring the
   body up to this commit (what works, the evidence and the known limitations) from the zipped
   `README-release.md`, `docs/PLAN.md` Part C and `docs/VERIFICATION.md`, upgrading nothing (items
   3 and 4), and keep the download-location sentence (item 8). `grep '@@' <notes.md>` must print
   nothing. Step 6 publishes this file; the committed template keeps the markers.
   A release page holds at most 125,000 characters: that is GitHub's limit as other projects report
   the Releases API's answer (422, "body is too long (maximum is 125000 characters)"); this project
   has not tried the limit itself, and does not know how GitHub counts (it took the page of
   `v0.1.0-slice.3` with a body of 119,799 characters, and of 120,752 after the edit for the
   release smoke test, both counted with `LC_ALL=C.UTF-8 wc -m`). So `LC_ALL=C.UTF-8 wc -m <notes.md>` (a
   UTF-8 locale, so that `wc -m` counts characters) must print fewer than 125,000 before step 6,
   and again before each `gh release edit --notes-file`. For
   `v0.1.0-slice.3` the template's body (from its first line that starts with `# `) is kept at or
   under 108,000 characters by the xtask test `the_beta_notes_fit_a_release_page`, and its section
   "What is new since slice.2" is a summary whose full text is the committed file
   `packaging/release/NOTES-v0.1.0-slice.3-changes.md`, linked at the tag
   (https://github.com/Mxrider007/Tornect/blob/v0.1.0-slice.3/packaging/release/NOTES-v0.1.0-slice.3-changes.md;
   decision M1-141). That file is part of the notes and follows their rules (items 3 and 4), holds
   no marker (`the_release_documents_hold_no_marker_a_release_would_ship` fails on an `@@` in it)
   and is published as committed, at the tag. Because step 5 tags the commit that `BUILD-INFO.txt`
   names, that file can change only before step 1: the documentation pass that brings the notes up
   to the release commit puts each change a tester meets into the summary in one sentence and its
   full text into that file, and adds the documentation-only commits to its appendix (the list
   that *Security reviews*' paragraph "Not reviewed" refers to). This step changes only the copy of
   the template, and the copy's summary says nothing that the file at the release commit does not
   say. If this step finds the full text behind the release commit, stop: commit the correction
   and run the release again from step 1. Documentation-only commits that the appendix does not
   list (the one that brings it up to date among them) are named under `@@NOT_REVIEWED_LATER@@`,
   as the template comment says.
5. Tag the commit that `BUILD-INFO.txt` names, then push the tag:
   `git tag -a v<version>-slice.<N> <commit> -m "Tornect <version>, slice pre-release <N>"`.
6. Publish (the owner, or someone the owner has approved to publish):
   `gh release create v<version>-slice.<N> --prerelease --title "Tornect <version> (slice <N>)"
   --notes-file <notes.md> target/dist/tornect-<version>-linux-x86_64.zip
   target/dist/tornect-<version>-windows-x86_64.zip target/dist/SHA256SUMS`. `<notes.md>` is the
   copy step 4a filled, outside the repository, of the release's template
   `packaging/release/NOTES-v<version>-slice.<N>.md`. `v0.1.0-slice.3`, the beta, was published on
   2026-12-09 (00:22 UTC, from the tag on `c3370f83`) from the filled copy (step 4a) of
   `packaging/release/NOTES-v0.1.0-slice.3.md`, with three additions under *Known limitations* that
   the template holds since `d05d8cbd`, with `gh release create v0.1.0-slice.3 --verify-tag --prerelease --title "Tornect 0.1.0 (slice 3,
   beta)"`: its title on the release page also says "beta" (the owner's wish), and the tag kept its
   form. Its second file, `packaging/release/NOTES-v0.1.0-slice.3-changes.md`, was neither filled
   nor attached: the page links it at the tag (step 4a). `v0.1.0-slice.2` was published on
   2026-12-01 from `NOTES-v0.1.0-slice.2.md`, and `v0.1.0-slice.1` was never published; the three
   notes stay in the tree as those releases' record only.
7. Download the three assets from the release page into an empty directory and run
   `sha256sum -c SHA256SUMS` there.
8. Watch `.github/workflows/advisories.yml` (Advisories). Every day at 06:17 UTC, and when
   dispatched by hand, it runs `cargo-deny --offline check advisories` against that day's RustSec
   database (audit finding supply-chain-release-7). It checks `main`'s `Cargo.lock`, which is the
   published one only while `main` is quiet: once `main` has moved on from the published tag, an
   advisory against a crate that only the published zips contain is not reported by it. Until the
   workflow also checks the latest `v*` tag, check that tag's lock by hand: in a worktree of the
   tag, `cargo-deny --locked fetch` then `cargo-deny --offline check advisories`. A red run in the
   check step (`cargo-deny check advisories`) means a new advisory against the lock it checked: read
   it, and say in a release-page note whether the release is affected. A red run in an earlier step
   (the checkout, the toolchain, `cargo fetch --locked`, the download of cargo-deny and its hash
   check, the database fetch) is the workflow's own failure, not an advisory: read its log. GitHub
   sends a scheduled run's failure to the user who last changed the workflow's `cron` line, and disables the scheduled workflows of a public repository after 60 days
   without activity in it; re-enable it from the Actions tab
   (https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows,
   `schedule`, read 2026-12-07). The workflow has run once on GitHub, dispatched by hand on
   2026-12-08 (run 48057427608 on `main` at `560f4666`; its check printed "advisories ok"), and no
   scheduled run has happened yet (`docs/VERIFICATION.md`). Before that run, the three advisories of
   2026-12-08 against serde_json 1.0.154 (RUSTSEC-2026-0659, -0649 and -0650) were first seen in a CI
   run of a trial branch (48030430038), whose gate stopped at the advisory check;
   serde_json 1.0.157 fixes all three, and `main` takes it since `5f39ce7b` (RUSTSEC-2026-0649 and
   -0650 need serde_json's `raw_value` feature, which cargo's feature resolution shows enabled
   nowhere in Tornect's build).

## Tag form

`v<version>-slice.<N>`: `<version>` is the workspace version in `Cargo.toml` (what `tornect
--version` prints), and `N` counts the slice pre-releases of that version from 1, for example
`v0.1.0-slice.1`. These are always published with the pre-release flag. Plain `v<version>` is kept
for the first full release; `m0` … `m8` stay milestone tags.

## Checksums

`SHA256SUMS` holds one line per zip, in the format `sha256sum -c` reads. Inside each zip,
`BUILD-INFO.txt` lists the SHA-256 of every other file, and lyrebird's also equals the pin
compiled into Tornect, which refuses to run any other lyrebird. Nothing is signed yet (no release
key exists), so the checksums prove only that a download matches what the release page lists.

## Reproducing a build

`git checkout <the commit in BUILD-INFO.txt>`, then `cargo xtask dist` with the toolchain that
BUILD-INFO.txt names: rustc from `rust-toolchain.toml`, llvm-mingw 20260908, and the same nasm,
binutils and Info-ZIP versions. Every file in a zip carries the commit's time and a fixed mode, the
zip has no owner ids, and the paths of the build machine are remapped, so the zip depends only on
its files. BUILD-INFO.txt also names the advisory database the check used: with another database on
disk, that line, and so the zip's bytes, differ, and nothing else does.

Checked on the build VM on 2026-09-23 (`docs/VERIFICATION.md`, *The zips reproduce*): two builds from scratch
at one commit gave bit-identical executables and byte-identical zips. No second machine has tried.
The Linux C compiler, nasm, binutils, glibc and Info-ZIP are the build host's own, so use the same
distribution release (Ubuntu 26.04 so far) with the versions `BUILD-INFO.txt` records.
