# Bundled pluggable transport: lyrebird

Tornect reaches Tor through bridges when direct Tor is blocked (decision M1-38,
`docs/research/bridges.md`). One helper binary serves both bridge types it uses — **obfs4** and
**Snowflake** — and webtunnel: **lyrebird**, taken unmodified from the Tor Project's signed
tor-expert-bundle. It is not committed to git. `cargo xtask pt-fetch` downloads it and runs the
checks below (section *`cargo xtask pt-fetch`*); `cargo xtask dist` runs the same checks and ships
it as `pt/lyrebird` in the Linux zip and as `lyrebird.exe` beside `tornect.exe` in the Windows zip,
where the install's one elevated copy carries it (decision M1-88 (2); `docs/RELEASING.md`).

**Enforced at run time** (decision M1-40): Tornect hashes the `lyrebird` it is about to launch and
refuses one that does not match the member SHA-256 below, compiled into
`crates/tornect-signal/src/tor/bridges.rs` (`LYREBIRD_SHA256`). It looks next to the executable,
then in its `pt/` directory, then in `$TORNECT_PT_DIR`, and runs the first that passes the check, so
a stray copy earlier in that order does not hide the pinned one; never on `PATH`, never at a
relative path. Only an explicit `tor.pt_path` may run another build, and that is logged.

| field | value |
|---|---|
| upstream | Tor Browser **16.0.3** (stable, released 2026-11-24), lyrebird **0.10.0** |
| linux tarball | `https://archive.torproject.org/tor-package-archive/torbrowser/16.0.3/tor-expert-bundle-linux-x86_64-16.0.3.tar.gz` |
| linux sha256 | `a3fae0d3c263b81ba09e3446bd2af92bc9f8f6edf5bd8f16ab666c6140dc29f7` |
| windows tarball | `https://archive.torproject.org/tor-package-archive/torbrowser/16.0.3/tor-expert-bundle-windows-x86_64-16.0.3.tar.gz` |
| windows sha256 | `b70cabe2b93b5b1fd144466e42afaabe7a1a470228912657b3b5776e9cb7a9f1` |
| member (linux) | `tor/pluggable_transports/lyrebird` — sha256 `129e6ed4b4a825b62bf9e3874743636b471440f2a161a5f453ae4045a6d1d711` |
| member (windows) | `tor/pluggable_transports/lyrebird.exe` — sha256 `a4db7e0d98079297231b804dee9f530face815bc1127b19636a158eef77a417c` |
| licence notice | `docs/lyrebird.txt` from the same tarball (shipped alongside the binary: `pt/lyrebird.txt` in the Linux zip, `lyrebird.txt` in the Windows zip; the same file in both tarballs) — sha256 `93cc0affdffdaed8abca7e19b74fe31c3268d8117ddc45506872a300f77d166b` |
| signing key | Tor Browser Developers, primary `EF6E 286D DA85 EA2A 4BA7 DE68 4E2C 6E87 9329 8290`; the key is `packaging/pt/tor-browser-developers.asc` (from the WKD on 2026-09-21, `--export-options export-minimal`; it already holds the subkey that signs 16.0.3, so it was not refreshed on 2026-12-05) |

## How the pins were established (2026-12-05, the build VM; first done 2026-09-21 for 15.0.23)

```bash
V=16.0.3; B=https://archive.torproject.org/tor-package-archive/torbrowser/$V
for os in linux-x86_64 windows-x86_64; do
  curl -fLO "$B/tor-expert-bundle-$os-$V.tar.gz"; curl -fLO "$B/tor-expert-bundle-$os-$V.tar.gz.asc"; done
curl -fLO "$B/sha256sums-signed-build.txt"; curl -fLO "$B/sha256sums-signed-build.txt.asc"
export GNUPGHOME=$(mktemp -d)
gpg --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org
gpg --fingerprint EF6E286DDA85EA2A4BA7DE684E2C6E8793298290      # must match exactly
gpg --output tor.keyring --export EF6E286DDA85EA2A4BA7DE684E2C6E8793298290
for f in tor-expert-bundle-{linux,windows}-x86_64-$V.tar.gz sha256sums-signed-build.txt; do
  gpgv --keyring ./tor.keyring "$f.asc" "$f"; done              # "Good signature" ×3 (subkey 022DA248…)
grep -E "tor-expert-bundle-(linux|windows)-x86_64-$V\.tar\.gz$" sha256sums-signed-build.txt | sha256sum -c -
```

Result (2026-12-05): three good signatures (`GOODSIG`, `VALIDSIG 022DA248…` with primary
`EF6E…8290`), checked both with the committed key file and with the key fresh from the WKD;
both tarball hashes `OK` against the signed list, and the pins in the table. The 7 obfs4 + 2
Snowflake bridge lines inside the bundle's `pt_config.json` (Linux and Windows) and in
tor-browser-build's `projects/tor-expert-bundle/pt_config.json` at `tbb-16.0.3-build1` are
byte-identical, in the same order, to `tornect-signal`'s `BUILTIN_OBFS4` / `BUILTIN_SNOWFLAKE`;
nothing was added or removed since 15.0.23. The research behind the move:
`docs/research/update-2026-12-lyrebird.md`.

## `cargo xtask pt-fetch`

`cargo xtask pt-fetch [--linux] [--windows] [--offline]` (both platforms by default) repeats the
recipe below for one Tor Browser version, with every value above compiled into `xtask/src/pt.rs`:

1. It refuses to start unless its pins equal `LYREBIRD_SHA256` in
   `crates/tornect-signal/src/tor/bridges.rs` and the rows of this table (a gate test checks the
   same).
2. The tarball comes from `target/pt-fetch/16.0.3/` when its SHA-256 is the pin; otherwise it is
   downloaded with `curl --disable` (curl's default user agent, no `~/.curlrc`, https only) to a
   `.part` file and renamed into place only when it matches. A cached copy that does not match is
   deleted and fetched again.
3. The detached signature (`.asc`) is checked with the key file above alone: `gpg --dearmor`, then
   `gpgv --status-fd` in an empty home directory. Accepted: gpgv's success, a `VALIDSIG` whose
   primary key is `EF6E…8290`, and `GOODSIG`, or `EXPKEYSIG` for a signature made while the signing
   subkey was valid: gpgv says `EXPKEYSIG` for any signature by a key expired now, so pt-fetch reads
   each key's expiry from the key file (`gpg --show-keys --with-colons`) and accepts it only when
   the signature's creation time (`VALIDSIG`) is before the expiry of the signing subkey and of its
   primary key (review finding E3-4). That date is the signer's own claim, so a holder of the
   retired subkey can backdate a signature to before the expiry, and pt-fetch cannot tell; the
   SHA-256 pins still decide what is installed and shipped. `BADSIG`, `ERRSIG`, `NO_PUBKEY`,
   `REVKEYSIG` and `EXPSIG` refuse. Without `gpg` and `gpgv` on `PATH` the run prints "signature
   NOT CHECKED" and relies on the SHA-256 pins. `cargo xtask pt-fetch` still installs such a lyrebird, but `cargo
   xtask dist` refuses to package it unless given `--allow-dirty` (a trial build, whose
   `BUILD-INFO.txt` then says "signature NOT CHECKED"; audit finding supply-chain-release-5).
4. `tar` extracts only the two members into a scratch directory; each must match its pin, and the
   copy placed under `target/pt/<os>/` (at the member's path in the tarball, mode 0755 or 0644) is
   hashed again before it is renamed into place.

Any mismatch stops the run before anything is installed. 16.0.3 is signed by the subkey `022D A248
432D 2A0E 0F54 E65E 316C 1FAC D62D 07D9` (created 2026-08-11, valid to 2028-11-28). The subkey
that signed 15.0.23 (`CAAE 408A EBE2 288E 96FC 5D5E 1574 32CF 78A6 5729`) expired on 2026-10-26; the
key file still carries it, and a fresh `export-minimal` from the WKD leaves it out. Check that the
key file holds the signing subkey whenever `V` changes, and refresh it from the WKD when it does not.

## Licences

lyrebird is BSD-2-Clause and includes GPL-3.0-or-later code (`meeklite/transport.go`), so a
Tornect release that ships it also points to its source: tag `0.10.0` (from 0.9.0 on, upstream tags carry no `lyrebird-` prefix) at
https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/-/tags/0.10.0 (and
the Tor Browser 16.0.3 build that produced this binary). Snowflake's client code is BSD-3-Clause. Both
are compatible with Tornect's GPL-3.0-or-later.

## Updating

Bump `V` and re-run the recipe; replace every hash in the table, the pins in `xtask/src/pt.rs`
and `LYREBIRD_SHA256` in `crates/tornect-signal/src/tor/bridges.rs` together (a release whose
bundled binary does not match it refuses to run it; `cargo xtask pt-fetch` refuses to run while
they differ); make sure the key file holds the signing subkey (re-export it from the WKD if not); diff the bundle's `pt_config.json` bridge lines against
`BUILTIN_OBFS4` / `BUILTIN_SNOWFLAKE`.
