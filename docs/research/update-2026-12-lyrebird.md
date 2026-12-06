# Bundled lyrebird update check: Tor Browser 15.0.23 (lyrebird 0.8.1) -> 16.0.3 (lyrebird 0.10.0)

Track "lyrebird" of the December 2026 dependency review, verified 2026-12-05 against live
sources. Nothing was built (the live tree is held by another agent): no `cargo` command was
run, and **nothing downloaded was executed** (the two lyrebird binaries were only hashed,
listed, and read with `file`, `readelf` and `strings`). Downloads live in
`/home/mx/Tornect/target/research-src/lyrebird/` (tarballs in `tb16/`, extracted trees in
`x15-*` and `x16-*`, upstream metadata in `cl/`). The keys were handled in throwaway
`GNUPGHOME` directories (deleted afterwards), never the user's keyring.

## 1. Recommendation

**Take it: move the pin to Tor Browser 16.0.3 (lyrebird 0.10.0).** It is the current stable
release, every file we need exists, is signed by a key we already hold, and sits under the
archive URL scheme we already use. The bundle's bridge lines are byte-identical to
`BUILTIN_OBFS4` / `BUILTIN_SNOWFLAKE`, the member paths did not change, and the new binary
carries fixes that matter for us (section 6): the uTLS fingerprint advisories that hit 0.8.1's
`utls v1.6.7`, the Snowflake client-side WebRTC offer/answer validation fix, and the closed
`pion/dtls` AES-GCM nonce advisory.

Work to adopt (all outside this note, for the implementing agent): section 9.

Not recommended: waiting for lyrebird 0.10.1. It exists upstream (tag `0.10.1`, 2026-12-01,
"Update dependencies with security fixes") but no Tor Browser carries it yet:
tor-browser-build `projects/lyrebird/config` on `main` still says `version: 0.10.0` today
(section 6.3). Tornect ships only the Tor Project's signed build, so 0.10.0 inside 16.0.3 is
the newest we can take under our own policy (`packaging/pt/SOURCES.md`).

## 2. Versions and dates

| Fact | Value | Source |
|---|---|---|
| Current stable Tor Browser | **16.0.3**, released 2026-11-24 (tarballs and `sha256sums-signed-build.txt` signed 2026-11-24 14:53-14:56 UTC) | https://aus1.torproject.org/torbrowser/update_3/release/downloads.json (`"version" : "16.0.3"`); https://aus1.torproject.org/torbrowser/update_3/release/download-linux-x86_64.json (`git_tag tbb-16.0.3-build1`); https://dist.torproject.org/torbrowser/ (lists only `16.0.3/`); Tor Browser ChangeLog `Tor Browser 16.0.3 - November 24 2026` |
| Currently pinned | 15.0.23 (2026-09-15), lyrebird 0.8.1 | `/home/mx/Tornect/xtask/src/pt.rs:24,26`; `/home/mx/Tornect/packaging/pt/SOURCES.md:20` |
| Newer 15.x still in the archive | 15.0.24 (2026-09-29), 15.0.25 (2026-10-12), 15.0.26 (2026-10-21); 15.0.26 still carries lyrebird **0.8.1** | https://archive.torproject.org/tor-package-archive/torbrowser/ (directory dates); https://gitlab.torproject.org/api/v4/projects/tpo%2Fapplications%2Ftor-browser-build/repository/files/projects%2Flyrebird%2Fconfig/raw?ref=tbb-15.0.26-build1 (`version: 0.8.1`). Moving inside 15.x gains nothing; 16.0.3 is the target. |
| lyrebird inside the 16.0.3 bundle | **0.10.0** (not 0.9.x). Three independent proofs: tor-browser-build config at `tbb-16.0.3-build1` says `version: 0.10.0`, `git_hash: version`; the Linux binary's build info says `-ldflags="-X main.lyrebirdVersion=0.10.0 -s"`; upstream tag `0.10.0` (2026-11-04) | https://gitlab.torproject.org/api/v4/projects/tpo%2Fapplications%2Ftor-browser-build/repository/files/projects%2Flyrebird%2Fconfig/raw?ref=tbb-16.0.3-build1 ; `strings -a x16-linux/tor/pluggable_transports/lyrebird` ; https://gitlab.torproject.org/api/v4/projects/tpo%2Fanti-censorship%2Fpluggable-transports%2Flyrebird/repository/tags |
| What the binaries were built with | Go 1.26.11 (was 1.25.14); snowflake/v2 **v2.15.3** (was v2.11.0); utls v1.8.2 (was v1.6.7); pion/dtls v3.1.5 (was v3.0.4); pion/webrtc v4.2.18 (was v4.0.13); x/crypto v0.57.0 (was v0.33.0); x/net v0.59.0 (was v0.35.0) | `strings -a` of the two Linux binaries (Go build-info `dep` lines); Tor Browser ChangeLog 16.0.3 "Updated Go to 1.26.11" |
| Upstream lyrebird tags after 0.8.1 | `0.9.0` (2026-10-06, ChangeLog dated 2026-09-21), `0.10.0` (2026-11-04), `0.10.1` (2026-12-01). The tag naming changed: **no `lyrebird-` prefix any more** (0.8.1 and earlier were `lyrebird-0.8.1`). | https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/-/tags?format=atom ; API `.../repository/tags` |
| Yanked versions | Not applicable (Go binary, no registry yank). Nothing on the Tor side was withdrawn: 16.0.1 and 16.0.2 were replaced by 16.0.3 in the normal release cadence. | ChangeLog entries 16.0.1 / 16.0.2 / 16.0.3 |
| MSRV | Not applicable to the binary. Upstream's own build floor: `go 1.26.10` in lyrebird 0.10.0 `go.mod` (a `go-1.22.patch` exists for the macOS builds). The binary's runtime needs are unchanged: Linux dynamic against libresolv, libpthread, libc, glibc symbols up to `GLIBC_2.3.2` in both 0.8.1 and 0.10.0; Windows PE32+ console subsystem in both. | `readelf -d/-V` on both Linux binaries; `file` on both `lyrebird.exe`; lyrebird `go.mod` via the compare API |

## 3. Which files exist for 16.0.3, and under which base URL

All six were downloaded from the archive base we already pin, so it already has the version:

`https://archive.torproject.org/tor-package-archive/torbrowser/16.0.3/`
- `tor-expert-bundle-linux-x86_64-16.0.3.tar.gz` (33,776,202 bytes) + `.asc`
- `tor-expert-bundle-windows-x86_64-16.0.3.tar.gz` (23,806,019 bytes) + `.asc`
- `sha256sums-signed-build.txt` (dated 2026-11-24 14:53) + `.asc`

The same names are listed (identical sizes and dates) at `https://dist.torproject.org/torbrowser/16.0.3/`,
but dist drops old versions (it lists only `16.0.3/` today), so the archive URL stays the right base
(`xtask/src/pt.rs:27` `ARCHIVE` needs no change). Sources: directory listings of both bases, fetched
2026-12-05; the downloads themselves.

### Pins for the new release (computed from the verified downloads)

| Pin | New value |
|---|---|
| linux tarball sha256 | `a3fae0d3c263b81ba09e3446bd2af92bc9f8f6edf5bd8f16ab666c6140dc29f7` |
| windows tarball sha256 | `b70cabe2b93b5b1fd144466e42afaabe7a1a470228912657b3b5776e9cb7a9f1` |
| member `tor/pluggable_transports/lyrebird` sha256 | `129e6ed4b4a825b62bf9e3874743636b471440f2a161a5f453ae4045a6d1d711` |
| member `tor/pluggable_transports/lyrebird.exe` sha256 | `a4db7e0d98079297231b804dee9f530face815bc1127b19636a158eef77a417c` |
| `docs/lyrebird.txt` sha256 (the same file in both tarballs) | `93cc0affdffdaed8abca7e19b74fe31c3268d8117ddc45506872a300f77d166b` (was `2331e651...`; 282,585 -> 290,809 bytes) |

The tarball hashes equal the lines for these two files in the GPG-verified
`sha256sums-signed-build.txt` (`sha256sum -c` printed `OK` for both). As a sanity check of the
method, the cached 15.0.23 tarballs in `target/pt-fetch/15.0.23/` re-hash to the currently
committed pins, and their extracted members to `ee13ec15...`, `6e218e85...`, `2331e651...`.

## 4. Signatures and the signing key

Procedure: temporary `GNUPGHOME`, `gpg --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org`
(gpg 2.4.8), then `gpgv --status-fd 1 --keyring <exported key> <file>.asc <file>`.

| File | Result |
|---|---|
| `tor-expert-bundle-linux-x86_64-16.0.3.tar.gz` | `GOODSIG 316C1FACD62D07D9`, `VALIDSIG 022DA248432D2A0E0F54E65E316C1FACD62D07D9 2026-11-24 ... EF6E286DDA85EA2A4BA7DE684E2C6E8793298290` |
| `tor-expert-bundle-windows-x86_64-16.0.3.tar.gz` | same signer and primary, dated 2026-11-24 |
| `sha256sums-signed-build.txt` | same signer and primary, dated 2026-11-24 |

All three are **good** (not `EXPKEYSIG`) with **both** the key fresh from the WKD **and the key
file committed in the repo** (`packaging/pt/tor-browser-developers.asc`, dearmored the way
`xtask/src/pt.rs` does). So the pinned file verifies the new release with no change.

Did the key or a subkey change? **No new key material.** The WKD key today (primary
`EF6E286DDA85EA2A4BA7DE684E2C6E8793298290`, expires 2030-11-18, uid `Tor Browser Developers (signing key)
<torbrowser@torproject.org>`) has the same three signing subkeys as the committed file:

| Subkey | Created | Expires | State |
|---|---|---|---|
| `05FA 4425 3F6C 19A8 B7F5 18D4 2D00 0988 5898 39A3` | 2014-12-15 | n/a | revoked |
| `CAAE 408A EBE2 288E 96FC 5D5E 1574 32CF 78A6 5729` (signed 15.0.23) | 2024-07-15 | 2026-10-26 | expired |
| `022D A248 432D 2A0E 0F54 E65E 316C 1FAC D62D 07D9` (signs 16.0.3) | 2026-08-11 | 2028-11-28 | valid |

The committed file already contains `022D...` (SOURCES.md says so), which is why it verifies
16.0.3. The only byte difference between a fresh `--export-options export-minimal` export and the
committed file is that today's minimal export **omits the expired subkey `CAAE...`** (packet diff,
`gpg --list-packets`). Consequences: (a) no key refresh is required to adopt 16.0.3; (b) if the file is
re-exported anyway, the 15.0.23 signatures will stop verifying (NO_PUBKEY), which is harmless once
15.0.23 is no longer pinned; (c) the signing subkey is good for 2 more years, so the E3-4
`EXPKEYSIG` path in `pt-fetch` is not exercised by 16.0.3 (it stays as a safety net).

## 5. Layout of both tarballs (did it change?)

**No.** `tar -tzvf` of 16.0.3 against the cached 15.0.23 tarballs: identical member list, identical
modes (`rwx------` / `rw-------`, root/root, 1999-12-31 timestamps); only sizes differ.

- Linux x86_64: `data/{geoip,geoip6,torrc-defaults}`, `debug/{libcrypto.so.3,libevent-2.1.so.7,libssl.so.3,tor}`,
  `docs/{conjure,libevent,lyrebird,openssl,tor}.txt`, `tor/{libcrypto.so.3,libevent-2.1.so.7,libssl.so.3,tor}`,
  `tor/pluggable_transports/{README.CONJURE.md,conjure-client,lyrebird,pt_config.json}`.
- Windows x86_64: `data/...`, `docs/{conjure,libevent,lyrebird,openssl,tor,zlib}.txt`,
  `tor/{tor.exe,tor-gencert.exe}`, `tor/pluggable_transports/{README.CONJURE.md,conjure-client.exe,lyrebird.exe,pt_config.json}`.
- The two members `xtask/src/pt.rs` extracts keep their paths: `tor/pluggable_transports/lyrebird`,
  `tor/pluggable_transports/lyrebird.exe` (`pt.rs:54,62`) and `docs/lyrebird.txt` (`pt.rs:33`).
- lyrebird grew: Linux 17,621,284 -> 18,735,369 bytes, Windows 17,957,376 -> 19,087,360. Our run-time
  size cap is 64 MiB (`bridges.rs:662,669`), far above. `file`: Linux ELF 64-bit dynamic, Windows
  PE32+ **console** (subsystem 3, parsed from the header), as before.
- The licence file `docs/lyrebird.txt` changed content (new dependency licences: brotli/flate,
  aws v4a and signin, pion transport/v4 and turn/v5, theodorsm/covert-dtls, x/time; dropped:
  circl, templexxx/*, aws ini). The licence names in it are the same families (BSD/MIT/Apache) as
  before; I did not read every text. It is the same file in both tarballs (identical hash).

## 6. What changed in lyrebird since 0.8.1

### 6.1 Upstream ChangeLog (verbatim, https://gitlab.torproject.org/api/v4/projects/tpo%2Fanti-censorship%2Fpluggable-transports%2Flyrebird/repository/files/ChangeLog/raw?ref=main; the `-/raw/` route answers 403 to clients without a browser identity, the API route works)

```
Changes in version 0.10.1 - 2026-12-01:
- Update dependencies with security fixes

Changes in version 0.10.0 - 2026-11-04:
- Remove hardcoded port from Lyrebird test
- Update version of Snowflake to 2.15.3

Changes in version 0.9.0 - 2026-09-21:
- Build packages with goreleaser
- Fix proxy configuration in snowflake

Changes in version 0.8.1 - 2026-01-14:
- cherry-picked fix for chrome120 imitation profile fix
```

The compare 0.8.1..0.10.0 has 16 commits, 11 files (API `.../repository/compare?from=lyrebird-0.8.1&to=0.10.0`).
The only Go change in `cmd/lyrebird/lyrebird.go` is one line in `clientHandler`: after setting
`config.CommunicationProxy = proxyURI`, it now does `args = config`, which is the "fix proxy
configuration in snowflake" bug (the proxy was configured but never passed to `Dial`). Everything
else is dependency bumps (`go.mod`/`go.sum`), CI (SAST, goreleaser, debian packaging), a test and a
man-page typo fix. **There is no change to the command line, the environment variables (managed
PT, `TOR_PT_*`), the transports named, or the output protocol**; the managed-PT contract our Arti
integration uses (`bridges.rs:249-253`: one `TransportConfigBuilder` with the protocols and the
literal path, bridges.md section 1.6) is untouched by this diff. That is a reading of the diff; I
could not run the binary (rule: nothing downloaded is executed), so the live check is section 8.

### 6.2 What the dependency jump carries (Snowflake 2.11.0 -> 2.15.3, upstream ChangeLog https://gitlab.torproject.org/api/v4/projects/tpo%2Fanti-censorship%2Fpluggable-transports%2Fsnowflake/repository/files/ChangeLog/raw?ref=main)

Client-relevant entries (proxy/broker/server entries omitted):
- v2.12.0: pion stack "security fix and performance increase"; covert-dtls added to the client; utls
  updated with the chrome120 fix; minimum Go 1.23.
- v2.14.1: "Issue 40546: Check type assertions and validate WebRTC offers and answers" (reported by external researchers);
  adds a SOCKS5 interactive connectivity test.
- v2.15.0: "Issue 40561 Client: Proxy: Probetest: Revert to SDP munging"; "Issue 40077: Add 3 type interactive
  connectivity type support for broker, client, and proxy"; updated dependencies.
- v2.15.3 (bundled): broker answer-resource-exhaustion fix (broker side), proxy deadlock fix.
- v2.15.4 (2026-11-18, **not** in 16.0.3): server crash fix, bounded smux stream creation, "Updates to dependencies, includes security fixes".

Also lyrebird itself (0.7.0 and 0.8.0 were already in 0.8.1): webtunnel certificate-chain pinning and
multi-name support, meek multiple url/front pairs. Tornect does not set any of these options.

### 6.3 Security view

Advisories (GitHub Advisory Database via https://api.github.com/advisories?affects=<module>, queried 2026-12-05). The RustSec database on disk does not cover Go binaries, so it is not applicable to this track.

| Module in the binary | 15.0.23 / 0.8.1 | 16.0.3 / 0.10.0 | Advisory | Verdict |
|---|---|---|---|---|
| refraction-networking/utls | v1.6.7 | v1.8.2 | GHSA-pmc3-p9hx-jq96 (CVE-2026-26994, ServerHello TLS 1.3 downgrade canaries not checked; fixed 1.7.0), GHSA-7m29-f4hw-g2vx (GREASE ECH mismatch fingerprint; fixed 1.8.1), GHSA-rrxv-pmq9-x67r (missing padding extension fingerprint; fixed 1.8.2) | **closed**. The two fingerprint advisories matter for meek/webtunnel/snowflake uTLS imitation, the product's censorship-resistance purpose. |
| pion/dtls/v3 | v3.0.4 | v3.1.5 | GHSA-9f3f-wv7r-qc8r (CVE-2026-26014, random nonce with AES-GCM; fixed 3.0.11 and 3.1.1) | **closed** |
| pion/dtls/v3 | v3.0.4 | v3.1.5 | **GHSA-qpgj-64qg-5m4r** (CVE-2026-135393, medium, published 2026-12-02): "repeated client certificate verification allows excessive CPU consumption during DTLS handshakes"; affects `>= 3.0.0, < 3.1.13`; "pion/webrtc applications are affected when operating as the DTLS server" | **open in both 0.8.1 and 0.10.0** (fixed in dtls 3.1.13, which is in lyrebird 0.10.1, not yet in a Tor Browser). Risk: CPU denial of service on the Snowflake client by a malicious peer while it acts as DTLS *server*. Which DTLS role our Snowflake client plays I did not verify (WebRTC roles follow the SDP setup attribute); treat as a possible, medium, availability-only issue, not a data exposure. Taking 16.0.3 neither opens nor worsens it. |
| pion/stun/v3 | v3.0.0 | v3.1.6 | GHSA-34rh-wp3j-6cxc (CVE-2026-54909, remote DoS by a malformed STUN message; fixed 3.1.5) | **closed** |
| golang.org/x/net | v0.35.0 | v0.59.0 | GHSA-qxp5-gwg8-xv66 (fixed 0.36.0), GHSA-vvgc-356p-c3xw (fixed 0.38.0), GHSA-5cv4-jp36-h3mw (fixed 0.55.0) | closed (whether lyrebird reaches the affected packages (proxy IPv6 zone IDs, html parser) not checked) |
| golang.org/x/crypto | v0.33.0 | v0.57.0 | 13 advisories published 2026-06-25, all fixed in 0.52.0 (ssh, ssh/agent) | closed on paper; the binaries contain no `x/crypto/ssh` string (`strings -a`, 0 hits in both), so they were probably not reachable anyway |
| cloudflare/circl | v1.5.0 (a licence entry for it is in 0.8.1's `lyrebird.txt`) | not in the 0.10.0 licence list | GHSA-q9hv-hpm4-hj6x, CVE-2025-8556 (low) | closed (dependency dropped) |
| pion/webrtc, ice, sctp, turn | v4.0.13, v4.0.7, v1.8.37, v4.0.0 | v4.2.18, v4.4.1, v1.11.1, v5.0.12 | no advisory returned for these module names | n/a |
| Go standard library | go1.25.14 | go1.26.11 | not enumerated (I did not diff the Go release notes) | **not verified**; the newer toolchain is the safer side |

lyrebird 0.10.1's own "Update dependencies with security fixes" is concretely: pion/dtls 3.1.13
(commit title "[SECURITY]"), snowflake 2.15.4, x/crypto 0.57.0 -> 0.59.0, x/net 0.59.0 -> 0.62.0
(compare `0.10.0..0.10.1`: 5 commits, `go.mod`, `go.sum`, `go-1.22.patch`, ChangeLog).
tor-browser-build `main` is still at `version: 0.10.0`, so no Tor Browser builds it yet
(https://gitlab.torproject.org/api/v4/projects/tpo%2Fapplications%2Ftor-browser-build/repository/files/projects%2Flyrebird%2Fconfig/raw?ref=main).
Watch for the next Tor Browser stable (16.0.4 or later) whose `lyrebird` config says 0.10.1 or newer
and take it with the same procedure.

Tor Browser 16.0.3's own notes mention Tor 0.4.9.17 and Firefox 153.8.0esr; we ship neither, only
`lyrebird` and its notice, so those items do not apply.

## 7. Bridge lines: does the bundle's `pt_config.json` differ from `BUILTIN_OBFS4` / `BUILTIN_SNOWFLAKE`?

**No difference.** I parsed `tor/pluggable_transports/pt_config.json` of each bundle (python `json`,
isolated mode) and compared the sorted lines with the string literals extracted from
`/home/mx/Tornect/crates/tornect-signal/src/tor/bridges.rs:70-79` (`BUILTIN_OBFS4`, 7 lines) and
`:83-86` (`BUILTIN_SNOWFLAKE`, 2 lines) with `diff`:

| Bundle | obfs4 | snowflake | meek |
|---|---|---|---|
| 15.0.23 Linux | identical (7) | identical (2) | 1 line |
| 16.0.3 Linux | identical (7) | identical (2) | 1 line (unchanged) |
| 16.0.3 Windows | identical (7) | identical (2) | 1 line (unchanged) |

Lines added: none. Lines removed: none. The whole Linux `pt_config.json` of 16.0.3 is byte-identical
to 15.0.23's, and so is the Windows one; the Linux/Windows files differ from each other only in the
`${pt_path}lyrebird` versus `${pt_path}lyrebird.exe` command strings. `recommendedDefault` is still
`obfs4`. The unused meek line is `meek_lite 192.0.2.20:80 url=https://1603026938.rsc.cdn77.org front=www.phpmyadmin.net utls=HelloRandomizedALPN`
(Tornect does not use `meek_lite`; `LYREBIRD_PROTOCOLS` is `obfs4`, `webtunnel`, `snowflake`, `bridges.rs:89`).
So the doc comment at `bridges.rs:64-67` only needs its tag and version text updated, not the lines.
Caveat: this compares against the shipped file, not against tor-browser-build's git; "byte-identical
to 15.0.23" is the strong claim, and 15.0.23's lines were already cross-checked against git on 2026-09-21
(`docs/research/bridges.md`).

## 8. Our usage, call by call

There is no Rust API of lyrebird to break: it is an executable that Arti launches. The contract surface
is: the file name and member path in the tarball (unchanged, section 5), the SHA-256 compiled into
`LYREBIRD_SHA256`, and how Arti is told to run it. Checked usages:

| Our code | What it assumes | New bundle |
|---|---|---|
| `crates/tornect-signal/src/tor/bridges.rs:40-51` `LYREBIRD_SHA256` (Linux x86_64 `ee13ec15...`, Windows x86_64 `6e218e85...`) | the member hash | changes by design: `129e6ed4...` / `a4db7e0d...` (section 3) |
| `bridges.rs:249-253` `TransportConfigBuilder` ... `pt.protocols(names).path(CfgPath::new_literal(lyrebird))` | one process serves `obfs4`, `snowflake`, `webtunnel` and answers CMETHODS for each | lyrebird's PT surface is unchanged (the 0.10.0 diff touches nothing here); the bundle's own `torrc-defaults` and `pt_config.json` still declare `meek_lite,obfs2,obfs3,obfs4,scramblesuit,webtunnel` for lyrebird and `snowflake` for lyrebird |
| `bridges.rs:66-67`, `70-86` | bridge lines verbatim from the bundle | identical (section 7) |
| `bridges.rs:622,662,669` | file name `lyrebird` / `lyrebird.exe`, <= 64 MiB | unchanged names; 18.7 MB / 19.1 MB |
| `xtask/src/pt.rs:24,26,34,53-65` | `TOR_BROWSER`, `LYREBIRD_VERSION`, `NOTICE_SHA256`, both `Bundle`s | five values change (section 3); `member` paths and `os` strings stay |
| `xtask/src/pt.rs:625-653` `check_pins_in` | `SOURCES.md` rows `upstream` (twice: version strings must appear in the row), `linux sha256`, `windows sha256`, `member (linux)`, `member (windows)`, `licence notice`, `signing key` | all must be updated in the same change or the gate test and `pt-fetch` refuse to run |
| `xtask/src/licences.rs:801-806`, `xtask/src/dist.rs:1503-1504` | print `pt::LYREBIRD_VERSION` and `pt::TOR_BROWSER` | follow the constants |

Files that mention the old versions and need the text updated on adoption (found with grep, historic
release notes and decision logs excluded on purpose): `packaging/pt/SOURCES.md` (table, recipe `V=`, the
"subkey ... expires" paragraph, the licence/source-tag paragraph, the "7 obfs4 + 2 Snowflake" sentence),
`THIRD_PARTY_NOTICES.md:43-46` (version, bundle, and **tag**), `packaging/release/README-release.md:23,583`
(version and **tag**), `docs/DEPENDENCIES.md:140` (the bundled-binaries row), `docs/research/bridges.md:4,58-59,77-86`
(provenance), `crates/tornect-signal/src/tor/bridges.rs:35,65-67` (doc comments). `docs/VERIFICATION.md`
rows at lines 140-145, 340-341 name 0.8.1 / 15.0.23 and need new rows with the new live results rather
than edits of the old ones.

**Gotcha: the source tag changed form.** The licence obligation (lyrebird includes
GPL-3.0-or-later code, so the release must point to its source) names tag `lyrebird-0.8.1`. For the
new version the tag is `0.10.0` (no prefix) at
https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/-/tags/0.10.0 (tag
commit `59ac7e400c384773f5584dbe366516ad04a33d9f`, signed tag, 2026-11-04). A wrong tag name in
`THIRD_PARTY_NOTICES.md`, `README-release.md` and `SOURCES.md` would point to nothing.

### Live checks that remain (could not be done under the no-execute and no-build rules)

1. `cargo xtask pt-fetch` with the new pins: expect three good signatures from subkey `022D A248...`,
   the tarball and member hashes of section 3, and the `docs/lyrebird.txt` hash.
2. `tornect doctor` accepts the new `lyrebird` from `TORNECT_PT_DIR`.
3. The two ladder rungs on the build VM, as on 2026-09-21: `TOR OK via obfs4` and `TOR OK via snowflake`
   (`docs/VERIFICATION.md:140-141`). Snowflake 2.15.3 changed client code (validation of offers and
   answers, interactive connectivity types), so this is a behaviour check, not a formality.
4. `cargo xtask dist` for the Windows zip: `lyrebird.exe` is PE32+ console as before, but running it
   under Wine/Windows was not done: NEEDS-DEVICE(windows) as for 0.8.1.

## 9. Risks

- **Big version jump inside the binary, small jump in the interface.** lyrebird 0.8.1 -> 0.10.0 and
  Snowflake 2.11.0 -> 2.15.3 change the pion WebRTC stack by two minor versions (webrtc 4.0.13 ->
  4.2.18, dtls 3.0.4 -> 3.1.5, turn v4 -> v5) and uTLS 1.6.7 -> 1.8.2. Rendezvous with the broker and
  the proxies is the likelier place for a behaviour change, so the Snowflake live check (8.3) is
  mandatory before tagging, not optional.
- Residual open advisory GHSA-qpgj-64qg-5m4r (pion/dtls, DoS) until a Tor Browser ships lyrebird >= 0.10.1.
  Same exposure as today, not made worse.
- Subkey `022D...` expires 2028-11-28; the primary 2030-11-18. Not an issue for this change.
- The `-/raw/` URLs of gitlab.torproject.org return HTTP 403 to non-browser clients; the REST API
  (`/api/v4/...`) worked for ChangeLog, tags, compare and tor-browser-build files. Anyone repeating this
  check should use the API.
- `sha256sums-signed-build.txt` lists hashes for all bundles; only the two Tornect uses were checked.
- Not verified: the Go 1.25.14 -> 1.26.11 standard-library fixes; whether the x/net advisories reach
  code lyrebird links; the full text of the new third-party licences in `lyrebird.txt`.

## 10. Adoption checklist (for whoever edits the tree)

1. `xtask/src/pt.rs`: `TOR_BROWSER = "16.0.3"`, `LYREBIRD_VERSION = "0.10.0"`, `NOTICE_SHA256`, both
   `tarball_sha256`, both `member_sha256` (section 3). Leave `SIGNING_KEY` and `ARCHIVE`.
2. `crates/tornect-signal/src/tor/bridges.rs`: both `LYREBIRD_SHA256` constants; doc comments (tag
   `tbb-16.0.3-build1`, Tor Browser 16.0.3). Do not touch the bridge lines.
3. `packaging/pt/SOURCES.md`: every row of the table, `V=16.0.3` in the recipe, the "How the pins
   were established" date and the "three good signatures (subkey `022D A248...`)" comment, the
   "Result" sentence, the cache path `target/pt-fetch/16.0.3/`, the subkey paragraph (15.0.23's `CAAE`
   subkey is now expired, 16.0.3 is signed by `022D`), the licence paragraph (tag `0.10.0`, Tor Browser
   16.0.3). Key file: no change needed (optionally re-export; it would then lack the expired `CAAE`
   subkey).
4. `THIRD_PARTY_NOTICES.md`, `packaging/release/README-release.md`, `docs/DEPENDENCIES.md:140`,
   `docs/research/bridges.md`: version, bundle, tag text (section 8).
5. Run `cargo xtask pt-fetch`, then the live checks above; record results in `docs/VERIFICATION.md`.

## 11. Adoption results (2026-12-05, build VM, Rust 1.96.1, Arti 0.49.0)

The pins were adopted in `628bf0d6` and `c8517999`. Re-checked afterwards from the kept downloads:
three `GOODSIG` / `VALIDSIG 022DA248…` (primary `EF6E…8290`) with the committed key file in an empty
`GNUPGHOME`, both tarball hashes `OK` against the signed list, the member and notice hashes equal to
the pins. The bundles' `pt_config.json` differ between Linux and Windows only outside the bridge
lists; on both, the 7 obfs4 and 2 Snowflake lines equal `BUILTIN_OBFS4` / `BUILTIN_SNOWFLAKE` in
content and order (nothing added or removed). `cargo xtask pt-fetch` (both platforms): "signature
good: made 2026-11-24 by 022DA248…, whose primary key is the pinned Tor Browser Developers key".

Live, with the fetched lyrebird 0.10.0 through `TORNECT_PT_DIR` and fresh homes:

- `tornect doctor`: `tor: bridges=Auto last-worked=none lyrebird=…/target/pt/linux-x86_64/tor/pluggable_transports/lyrebird`
  (the pinned binary accepted). The `lyrebird` process Arti launched hashed to `129e6ed4…`.
- `tornect --bridges obfs4 tor-check`: `TOR OK via obfs4 in 38.5 s`.
- `tornect --bridges snowflake tor-check`: `TOR OK via snowflake in 34.7 s`.
- Snowflake end to end: a host on Snowflake was reachable about 90 s after start; `tornect --bridges
  snowflake ping <id> --count 3` from a second home: `connected in 9.7 s`, `PING OK n=3
  min/avg/max=828.0/849.3/868.0 ms`.
- obfs4 past bootstrap: **not proven**. Two hosts on obfs4 (15 and 20 minutes) never left
  `Bootstrapping` for their onion service, and an obfs4 client could not fetch the Snowflake host's
  descriptor ("Rejected … 7/7 as unsuitable to purpose" after channel timeouts to the bridges). The
  same failure happened, side by side, with the previous lyrebird 0.8.1 (hash `ee13ec15…`, through
  `tor.pt_path`) and with the published `v0.1.0-slice.2` binary (Arti 0.45, lyrebird 0.8.1), so it is
  not caused by lyrebird 0.10.0 or by Arti 0.49: the public obfs4 bridges did not carry circuits from
  this VM at the time. Repeat the obfs4 host + ping later before calling obfs4 verified.

## Sources

- https://aus1.torproject.org/torbrowser/update_3/release/downloads.json
- https://aus1.torproject.org/torbrowser/update_3/release/download-linux-x86_64.json
- https://dist.torproject.org/torbrowser/ and https://dist.torproject.org/torbrowser/16.0.3/
- https://archive.torproject.org/tor-package-archive/torbrowser/ and https://archive.torproject.org/tor-package-archive/torbrowser/16.0.3/
- Key from the WKD: `gpg --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org`
- https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/-/tags?format=atom
- https://gitlab.torproject.org/api/v4/projects/tpo%2Fanti-censorship%2Fpluggable-transports%2Flyrebird/repository/files/ChangeLog/raw?ref=main
- https://gitlab.torproject.org/api/v4/projects/tpo%2Fanti-censorship%2Fpluggable-transports%2Flyrebird/repository/compare?from=lyrebird-0.8.1&to=0.10.0 and `from=0.10.0&to=0.10.1`
- https://gitlab.torproject.org/api/v4/projects/tpo%2Fanti-censorship%2Fpluggable-transports%2Fsnowflake/repository/files/ChangeLog/raw?ref=main
- https://gitlab.torproject.org/api/v4/projects/tpo%2Fapplications%2Ftor-browser-build/repository/files/projects%2Flyrebird%2Fconfig/raw?ref=tbb-16.0.3-build1 (also `ref=main`, `ref=tbb-15.0.26-build1`)
- https://gitlab.torproject.org/api/v4/projects/tpo%2Fapplications%2Ftor-browser-build/repository/files/projects%2Fbrowser%2FBundle-Data%2FDocs-TBB%2FChangeLog.txt/raw?ref=tbb-16.0.3-build1
- https://api.github.com/advisories?affects=github.com/pion/dtls (GHSA-qpgj-64qg-5m4r, GHSA-9f3f-wv7r-qc8r), `affects=github.com/refraction-networking/utls`, `github.com/pion/stun`, `golang.org/x/net`, `golang.org/x/crypto`, `github.com/cloudflare/circl`; https://github.com/advisories/GHSA-qpgj-64qg-5m4r
- Local: `/home/mx/Tornect/target/research-src/lyrebird/` (tb16/, x15-*/, x16-*/, cl/, `*-obfs4.txt`, `*-snowflake.txt`, `list15-*.txt`, `list16-*.txt`), `/home/mx/Tornect/packaging/pt/SOURCES.md`, `/home/mx/Tornect/xtask/src/pt.rs`, `/home/mx/Tornect/crates/tornect-signal/src/tor/bridges.rs`
