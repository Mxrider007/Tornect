# serde_json update check: 1.0.154 -> 1.0.157 (verified 2026-12-08)

Written before the update; for the update (`62f1e1ba`, merged into `main` by `5f39ce7b`) and its
checks, its supply-chain review and its second reader, see the serde_json rows of
`docs/VERIFICATION.md`. The tree described below (the resolve node `serde_json@1.0.154`, the pin
`serde_json = "1.0.154"`, "nothing was built") is the tree before the update; corrections the
reviewers asked for are marked "Added 2026-12-08".

Security-advisory check of 2026-12-08. Every claim below is backed by a URL (read on
2026-12-08) or a path on the build VM; nothing is from memory. Nothing was built: no
`cargo build/check/clippy/test/doc` was run, and no downloaded file was built or run.
What was run: `cargo-deny fetch`, `cargo-deny --offline check advisories` and `check`,
`cargo tree`, `cargo metadata`, `cargo update --dry-run`, `gh` reads of today's CI run,
`curl` reads of crates.io and GitHub, `sha256sum`, `tar`, `diff`, `patch` (on a scratch
copy), greps.

## 1. Recommendation

**Take serde_json 1.0.157** (`Cargo.toml` workspace pin `serde_json = "1.0.157"`, lock
1.0.157, checksum `debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc`).

- The fresh advisory database reports **three** advisories against the lock's
  serde_json 1.0.154, not one (section 2). RUSTSEC-2026-0659 is patched in >= 1.0.156,
  but RUSTSEC-2026-0649 and RUSTSEC-2026-0650 are patched only in >= 1.0.157. 1.0.156
  would leave `cargo deny check advisories` red.
- 1.0.157 is the newest release, not yanked (section 4). Its dependency requirements,
  feature list and `rust-version` (1.71) are the same as 1.0.154's (section 4.2).
- `cargo update -p serde_json --precise 1.0.157 --dry-run` moves only serde_json:
  `Updating serde_json v1.0.154 -> v1.0.157` (no other package moves).
- With the features Tornect's graph turns on (`default`, `std`, `alloc`; section 5.1),
  the code changes that are compiled are: the bool map-key fix, buffered `Display` for
  `Value` (same output), and the deletion of a branch the maintainer calls unreachable
  (section 6). Nothing in Tornect's or its dependents' JSON use changes (section 6).
- `fuzz/Cargo.lock` (outside the workspace, not read by `cargo deny`) also locks
  1.0.154 (`fuzz/Cargo.lock:3821-3824`); the updater decides whether to move it too.

## 2. What the advisory check reports today

Database fetched with `cargo-deny fetch` on 2026-12-08: `~/.cargo/advisory-dbs/advisory-db-3157b0e258782691`,
HEAD `c12b32d91533e8987f841fbe08cb8b77da0058fb 2026-12-08T09:22:59+01:00 Assigned RUSTSEC-2026-0659 to serde_json`
(the same revision the CI run used: its log prints `advisory DB c12b32d91533 of 2026-12-08 08:22:59 UTC`).
`crates/serde_json/` in it holds RUSTSEC-2026-0649, -0650 and -0659.

`cargo-deny --offline check advisories` in this tree, exit 1 (full log:
`target/tmp/logs/serde-json-advisories.log`); the three error headers and the last line:

```
error[vulnerability]: Deserializing RawValue from Map skips JSON validation
    ├ ID: RUSTSEC-2026-0649
    ├ Solution: Upgrade to >=1.0.157 (try `cargo update -p serde_json`)
error[vulnerability]: Parsing Value from untrusted input can overflow stack
    ├ ID: RUSTSEC-2026-0650
    ├ Solution: Upgrade to >=1.0.157 (try `cargo update -p serde_json`)
error[vulnerability]: Deserialization of `bool` in a map key can produce non-UTF-8 error message
    ├ ID: RUSTSEC-2026-0659
    ├ Solution: Upgrade to >=1.0.156 (try `cargo update -p serde_json`)
...
advisories FAILED
```

`cargo-deny --offline check` (all four), exit 1 (`target/tmp/logs/serde-json-check-all.log`):
the same three errors, the usual `warning[duplicate]` and `warning[license-not-encountered]`
lines, and last line `advisories FAILED, bans ok, licenses ok, sources ok`. No yanked
crate and no other advisory is reported.

Correction to the hand-over: today's CI run (run 48030430038, job "Gate (Linux, cargo
xtask verify)", commit 5b863474) also reported all three, not only RUSTSEC-2026-0659
(job log via `gh api .../actions/jobs/147353736993/logs`, lines 18372, 18481, 18576:
the three `error[vulnerability]` headers; line 18707: `advisories FAILED, bans ok,
licenses ok, sources ok`).

## 3. The advisories

### 3.1 RUSTSEC-2026-0659 (the one named in the hand-over)

Source: advisory-db file `crates/serde_json/RUSTSEC-2026-0659.md` (fetched copy above);
https://rustsec.org/advisories/RUSTSEC-2026-0659 (reported 2026-12-06, issued 2026-12-08,
keyword `undefined-behavior`, patched `>= 1.0.156`, unaffected `< 1.0.105`).

- What: "Code that deserializes directly from JSON text into a strongly typed Rust map
  with a boolean key type (such as `HashMap<bool, ...>`) will perform undefined behavior
  if one of the JSON object keys in the input data begins with a non-ASCII character."
  Going through `serde_json::Value` first is not affected (advisory text).
- Mechanism (https://github.com/serde-rs/json/issues/1364, opened 2026-10-29, closed
  2026-12-06 by PR #1371): `MapKey::deserialize_bool` consumed the key's first byte with
  `next_char()`; for a byte other than `t`/`f` it then called `parse_str` one byte late.
  For a multi-byte first character, the consumed byte is the lead byte of its UTF-8
  sequence, so `parse_str` starts inside that sequence; `StrRead` builds the `&str` with
  `from_utf8_unchecked`, so the error message holds invalid UTF-8
  (the issue reports a later panic "byte index ... is not a char boundary" when formatting
  it). Trigger: `{"éx": 1}` into `HashMap<bool, i32>`. Side effects for ASCII keys: the
  first character was dropped from the error text (`"yes"` reported as `"es"`), and an
  empty key gave "EOF while parsing a string".
- Fix: commit 54ccea4805 "Peek MapKey bool hints without consuming the key string":
  `self.de.next_char()` -> `self.de.peek()`, with `self.de.eat_char()` moved into the
  `b't'` and `b'f'` arms (`src/de.rs` around line 2364 of 1.0.157), plus
  `tests/regression/issue1364.rs`. Released in 1.0.156 (release notes, section 4).

### 3.2 RUSTSEC-2026-0649 (not in the hand-over)

Source: `crates/serde_json/RUSTSEC-2026-0649.md`; https://rustsec.org/advisories/RUSTSEC-2026-0649
(reported 2026-12-06, issued 2026-12-07, patched `>= 1.0.157`, unaffected `< 1.0.131`);
https://github.com/serde-rs/json/issues/1382.

Deserializing `serde_json::value::RawValue` from a `serde_json::Map<String, Value>` that
holds the key `"$serde_json::private::RawValue"` produced a `RawValue` holding text that
is not one valid JSON value (example: `"1,\"role\":\"admin\""` injects a field when
re-serialized). Deserializing `RawValue` from JSON text or from `Value` is not affected.
`RawValue` exists only with the `raw_value` feature (`src/lib.rs:447-448` of 1.0.157:
`#[cfg(feature = "raw_value")] mod raw;`). Fix (PR #1384, release 1.0.157):
`RawValue::from_borrowed`/`from_owned` now validate (reject leading/trailing whitespace,
then `ignore_raw_value` + `end`), `src/raw.rs`.

### 3.3 RUSTSEC-2026-0650 (not in the hand-over)

Source: `crates/serde_json/RUSTSEC-2026-0650.md`; https://rustsec.org/advisories/RUSTSEC-2026-0650
(reported 2026-12-06, issued 2026-12-07, category denial-of-service, patched `>= 1.0.157`,
unaffected `< 1.0.29`); https://github.com/serde-rs/json/issues/1383.

With `raw_value` on, parsing into `Value` treats an object keyed
`"$serde_json::private::RawValue"` as a raw value and re-parses its string with a fresh
recursion limit, so nested layers overflow the stack (the issue: 400 layers, 1.7 MB,
aborted an 8 MiB main thread). The path is `KeyClass::RawValue`, which is
`#[cfg(feature = "raw_value")]` in 1.0.154 (`src/value/de.rs:131-132, 1335-1336,
1364-1365, 1378-1379` of the 1.0.154 crate). Fix (PR #1384, 1.0.157): the new
`Deserializer::ignore_raw_value` returns `ErrorCode::NestedRawValue` ("unsupported
nesting of RawValue") when a raw value's text itself contains the token.

## 4. Releases

From `https://crates.io/api/v1/crates/serde_json/versions?per_page=8` and
`https://crates.io/api/v1/crates/serde_json` (`max_version` = `newest_version` = 1.0.157):

| Version | Published (crates.io) | Checksum (crates.io) | Yanked | rust-version | Release notes (https://github.com/serde-rs/json/releases) |
|---|---|---|---|---|---|
| 1.0.154 (locked) | 2026-10-11T15:31:46Z | `e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6` | no | 1.71 | "Support preserve_order in no_std builds" (#1333) |
| 1.0.155 | 2026-12-06T18:51:19Z | `55fc80767b026ad62432ef142936098b9297efbfe558536166115ac263415999` | no | 1.71 | "Preserve arbitrary precision during deserialization of Number from Value" (#1355); "Buffer small writes in Display for Value" (#1361) |
| 1.0.156 | 2026-12-06T19:34:09Z | `5ff6772e1658675ee7446b4443a9723add91340a1081c4e31432767c910f7cc3` | no | 1.71 | "Fix invalid UTF-8 in error message when deserializing bool in a map key" (#1371) |
| 1.0.157 | 2026-12-07T03:08:15Z | `debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc` | no | 1.71 | "Validate RawValue contents are valid JSON when deserializing from Map" (#1382, #1384); "Prevent stack overflow when deserializing nested RawValue" (#1383, #1384) |

All four were published by the maintainer account `dtolnay` (crates.io `published_by`).
The lock's checksum for 1.0.154 equals crates.io's.

### 4.1 Tags and commits v1.0.154...v1.0.157

Tags (GitHub API `repos/serde-rs/json/commits/<tag>`): v1.0.154 = `20572a6d06`, v1.0.155 =
`bd7f3a4d5b`, v1.0.156 = `bbb495a07e`, v1.0.157 = `fb0e0849a5` (each "Release 1.0.x").
`https://api.github.com/repos/serde-rs/json/compare/v1.0.154...v1.0.157`: 18 commits:

```
4db7fd645b Preserve arbitrary precision in Number deserialization
738afebc1a Merge pull request #1355
8c535a260c Move test-only API of Number to extension trait
ff28c35357 Buffer small writes in Display for Value
54ccea4805 Peek MapKey bool hints without consuming the key string
f51fa15a70 Pull in trybuild parallel frontend fix
1cdc6c6856 Merge pull request #1361
bd7f3a4d5b Release 1.0.155
779ce6ec35 Merge pull request #1371
bbb495a07e Release 1.0.156
4ad2f3d376 Delete unreachable code in ignore_value
99b4c2c581 Merge pull request #1381
c16e02c8c2 Add test of nested value containing RawValue token
d2876a8cda Add test of faked RawValue containing not valid JSON
4cfdc2837f Check RawValue during deserialization and prevent nesting
ae4a7dec34 Add regression test links
06c23ad306 Merge pull request #1384
fb0e0849a5 Release 1.0.157
```

Files: `Cargo.toml` (version; dev-dependency trybuild 1.0.108 -> 1.0.125), `build.rs`,
`src/de.rs`, `src/error.rs`, `src/lib.rs`, `src/number.rs`, `src/raw.rs`, `src/read.rs`,
`src/value/mod.rs`, `tests/regression/issue1364.rs` (new), `tests/test.rs`.

### 4.2 crates.io metadata, 1.0.154 vs 1.0.157

`/crates/serde_json/<v>/dependencies`: identical normal dependencies in both (`itoa ^1.0`,
`memchr ^2`, `serde ^1.0.220`, `serde_core ^1.0.220`, `zmij ^1.0`, optional `indexmap ^2.2.3`,
`foldhash ^0.2`). `/crates/serde_json/<v>`: identical features (`alloc`,
`arbitrary_precision`, `default`, `float_roundtrip`, `preserve_order`, `raw_value`, `std`,
`unbounded_depth`), `rust_version` 1.71 in both.

## 5. The published crate against the repository

Downloaded with `curl -A 'dependency-version-check/1.0'` from
`https://crates.io/api/v1/crates/serde_json/<v>/download` into new empty directories
`target/tmp/research/serde-json/crate-1.0.154/` and `crate-1.0.157/`; `sha256sum`:

```
e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6  serde_json-1.0.154.crate
debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc  serde_json-1.0.157.crate
```

Both equal crates.io's checksums (section 4). `.cargo_vcs_info.json`: 1.0.154 `sha1`
`20572a6d066958542d79cdd6cf1a7cd9f0c8e1f8`, 1.0.157 `fb0e0849a5f39efdf2847519d762fd130ec9f290`,
i.e. the two tag commits.

`diff -rq` of the unpacked crates: `build.rs`, `Cargo.lock`, `Cargo.toml`,
`Cargo.toml.orig`, `.cargo_vcs_info.json`, `src/{de,error,lib,number,raw,read}.rs`,
`src/value/mod.rs`, `tests/test.rs` differ; `tests/regression/issue1364.rs` is new.

Check that the published crate is exactly the repository's change: the tag diff
(`https://github.com/serde-rs/json/compare/v1.0.154...v1.0.157.diff`, 11 files) was
applied with `patch -p1` to a copy of the unpacked 1.0.154 (its `Cargo.toml.orig` taken
as the repository `Cargo.toml`), then compared with the unpacked 1.0.157:

```
SOURCES IDENTICAL to repository tag diff applied to 1.0.154
Cargo.toml.orig == repo Cargo.toml after patch
```

(`diff -r` excluding `Cargo.toml`, `Cargo.lock`, `.cargo_vcs_info.json`, `Cargo.toml.orig`.)
The remaining differences are cargo-generated: the normalized `Cargo.toml` differs only in
`version` and the trybuild dev-dependency (1.0.108 -> 1.0.125); the bundled `Cargo.lock`
(written by `cargo publish`; cargo ignores a dependency's lock file) moved several entries,
e.g. `libc 0.2.190 -> 0.2.191`, `syn 3.0.7 -> 3.0.10`, and the serde_json entry other
packages in it depend on (1.0.153 -> 1.0.154). Only the first 80 lines of that lock diff
were read. **Nothing in the published 1.0.157 is unexplained by
the repository's commits.**

Not done: the 1.0.155 and 1.0.156 crate files were not downloaded or diffed (their
checksums are from the crates.io API only).

## 6. What changes for Tornect

### 6.1 Features in the graph

`cargo tree -e features -i serde_json --target all --features tornect-core/keyring` and
with `--all-features`: only `serde_json feature "default"` and `"std"`;
`cargo metadata` resolve node: `serde_json@1.0.154 ['alloc', 'default', 'std']`. So
**`raw_value`, `arbitrary_precision`, `preserve_order`, `unbounded_depth` are off** on every
target. Workspace pin: `Cargo.toml:47` `serde_json = "1.0.154"` (no features); users
`crates/tornect-core/Cargo.toml:27`, `apps/tornect/Cargo.toml:30`. Direct dependents in the
lock: `tor-dirmgr` 0.49.0, `tor-persist` 0.49.0, `tracing-subscriber` 0.3.23 (feature
`json` on), `tornect-core`, `tornect`.

Consequence: RUSTSEC-2026-0649 and -0650 are in code that is not compiled in Tornect
(`mod raw` and `KeyClass::RawValue` are `cfg(feature = "raw_value")`). The update is still
required, because `cargo deny` matches the version.

### 6.2 Changes in 1.0.154 -> 1.0.157 that are compiled with these features

From the diff of section 5:

1. `src/de.rs` `MapKey::deserialize_bool`: peek instead of consume (3.1). Reached only
   when JSON text is deserialized into a bool-keyed map (section 7). Error text for a
   non-`true`/`false` key now names the whole key. Added 2026-12-08 (the second reader, a
   side-by-side run of both versions): the same inputs succeed and fail as before, but 261 error
   texts differ: the column of that error can move too (`{"":1}` gave "EOF while parsing a
   string at line 1 column 6" and now gives "invalid type: string \"\", expected a boolean at
   line 1 column 3"), and an escaped key is named as decoded (`"\u0074rue"` as `"true"`).
2. `src/value/mod.rs` `impl Display for Value`: writes go through a 128-byte buffer and
   are flushed at the end. The repository adds `test_value_display` asserting
   `value.to_string() == to_string(&value)` and `format!("{:#}") == to_string_pretty`
   for strings around the buffer size. Tornect uses `Value`'s `Display` in
   `apps/tornect/src/main.rs:1100` (`id_json(...).to_string()`, `tornect id --json`);
   the output is expected to be byte-identical (by that test; not run here). Added 2026-12-08
   (the supply-chain review): the `unsafe` `str::from_utf8_unchecked` of this `Display` no
   longer runs on each serializer write but on the 128-byte buffer of whole writes joined
   together (`write_str`, called from `flush` and for a write larger than the buffer); the
   reviewer read it and found it sound: valid UTF-8 slices joined together are valid UTF-8,
   and the serializer cuts strings only at ASCII escape bytes, which fall on character
   boundaries. The second reader's scratch program, built once against each version, printed
   the `tornect id --json` shape (with a short and a 300-byte non-ASCII keystore path)
   byte-identical under both; it is not the `tornect` binary itself.
3. `src/de.rs` `ignore_value`: the `self.scratch.pop()` fallback when `enclosing` is
   `None` is deleted (commit "Delete unreachable code in ignore_value"). Reading 1.0.157
   `src/de.rs:1102-1194`: `enclosing` is `None` only on the first loop pass, when
   `scratch` was just cleared, so the deleted `pop()` could only return `None`. No
   behaviour change (own reading, not tested).
4. `build.rs` now writes `private.rs` and `private_test.rs` into `OUT_DIR`, and
   `src/lib.rs` `include!`s a hidden `pub mod __private157` re-exporting `crate::private::*`
   (empty without `arbitrary_precision`). A build-script change, no API used by Tornect.
5. `src/read.rs` `starts_with_ascii_token`, `src/error.rs` `NestedRawValue` /
   `RawValueWhitespace`: `cfg(feature = "raw_value")`, not compiled.
6. `src/number.rs`: the `arbitrary_precision` `deserialize_any` drops the
   `|| f.to_string() == self.n` fallback, and the doc-hidden `Number::from_string_unchecked`
   moves to a `NumberTestingExt` trait. Both `cfg(feature = "arbitrary_precision")`, not
   compiled.

The serializer (`src/ser.rs`) is not in the diff: `sessions.log` lines (written with
`serde_json::to_string`, `crates/tornect-core/src/session_log.rs:1357`) are unchanged.
No number parsing change applies without `arbitrary_precision`.

### 6.3 Tornect's own uses (`git grep -n serde_json -- ':!Cargo.lock' ':!docs'`)

- `crates/tornect-core/src/session_log.rs`: `to_string(record)` (1357); `from_str::<Value>`
  (930, a JSON-object check); `from_str::<SessionRecord>` (1477); tests (2028-2616).
- `crates/tornect-core/src/unattended/store.rs:729`: `from_str::<SessionRecord>`.
- `crates/tornect-core/src/id.rs:436-438`: test round trip of `TornectId`.
- `apps/tornect/src/main.rs:1137-1138` (`id_json` via `json!`), 1100 (`Display`), tests
  2488-2527; `apps/tornect/src/services.rs:708-745` (tests); `apps/tornect/src/unattended.rs:419,
  2331-2483` (`to_string`, `to_string_pretty`, `json!`).

No `from_reader`/`from_slice`/`Deserializer` use. No test compares a serde_json error
text (`git grep` for `serde_json::Error`, `unwrap_err` on JSON, `line N column` found only
a TOML check, `crates/tornect-core/src/config.rs:1726`, and a CLI parse test). Config is
TOML; the wire is CBOR.

### 6.4 Dependents' uses (`~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/`)

- `tor-dirmgr-0.49.0/src/storage/sqlite.rs:1012, 1035`: `to_string` / `from_str` of
  `tor_netdoc::doc::netstatus::ProtoStatuses` (the protocol-status cache); tests 2004-2050.
- `tor-persist-0.49.0/src/load_store.rs:53, 76`: generic `from_str::<D>` /
  `to_string_pretty` of the state files; loaded types include `GuardSets`, `VanguardSets`
  (tor-guardmgr), the Pareto timeout state (tor-circmgr), the IPT state (tor-hsservice)
  (`create_handle`/`storage_handle` calls found by grep). `lib.rs:79` re-exports `Value`.
- `tracing-subscriber-0.3.23/src/fmt/format/json.rs:175, 410-411`: `from_str::<Value>` and
  `from_str::<BTreeMap<&str, Value>>` of its own field buffer; tests 832-889.

None uses `RawValue` or `arbitrary_precision`; none compares a serde_json error text; keys
are strings (section 7).

## 7. Exposure to RUSTSEC-2026-0659

Question: does Tornect or a crate in its graph deserialize JSON **text** into a map whose
key type is `bool` (or a type whose `Deserialize` calls `deserialize_bool` on the key)?

Searches (2026-12-08):

1. Tornect workspace: `git grep -nE '(HashMap|BTreeMap|IndexMap|Map|HashSet|BTreeSet)\s*<\s*bool'
   -- '*.rs'`: **no match**. The JSON-deserialized types are `SessionRecord`, `PathSummary`,
   `PathCounts`, `BlockEvidence`, `SessionEvent` (`session_log.rs`), `TornectId` (test) and
   `Value`; `grep` for `HashMap|BTreeMap|IndexMap|Map<` in `session_log.rs` finds none; the
   only map in `unattended/store.rs` is `runtime: HashMap<DeviceId, RuntimeFail>` (line 168),
   and the JSON parsed there is `SessionRecord` (line 729).
2. Every package of the resolved graph, all targets (`cargo metadata`, 825 package
   directories): grep for `(HashMap|BTreeMap|IndexMap|HashSet|BTreeSet|IndexSet|EnumMap|Map|Set)\s*<\s*bool\s*[,>]`
   in `*.rs`. Six hits, none a JSON deserialization path:
   `asn1-rs-0.7.2/src/debug.rs:232` (`BTreeSet<bool>::from_der`, DER, test),
   `rangemap-1.9.0/src/{map.rs:1237,inclusive_map.rs:1362}` (test code, no serde),
   `serde_with-3.25.0/tests/serde_as/lib.rs:929,943,964` (that crate's tests).
   The Linux-only pass (685 packages) found the same six.
3. Newtypes over `bool` (a transparent newtype key would not match search 2): grep for
   `struct X(bool)` in all `tor-*`/`arti-*` 0.49.0 crates and Tornect's `crates/`, `apps/`:
   `tor-netdoc-0.49.0/src/types/misc.rs:2591` `NumericBoolean(pub bool)` (derives
   `Deftly`/`Transparent`, no serde derive; fields of router descriptors parsed from
   netdoc text, `doc/routerdesc.rs:163,601`) and `tornect-session/src/tests.rs:544`
   `TwoScreens(bool)` (a test `VideoSource`). Neither is a map key.
4. Callers of `.deserialize_bool(` across the graph: `serde`/`serde_core` (`bool`'s own
   `Deserialize`), deserializers forwarding it (`quick-xml` 0.41/0.42 `de/key.rs`,
   `toml` `de/deserializer/key.rs`, `toml_edit` `de/key.rs`, `zbus` `wire/de.rs`,
   `serde_ignored`), and serde_json's own `raw.rs`. No user type that would act as a JSON
   map key.

**Result: not exposed.** No code in Tornect or in a crate of its graph deserializes JSON
text into a bool-keyed map, as far as these four text searches reach. Limits: a text
search does not see a bool key reached through a generic parameter or a type alias, and
macro-generated types; no such case was found in the JSON-deserialized types listed in
6.3 and 6.4, which were read.

Exposure to -0649/-0650: not exposed, because `raw_value` is not enabled anywhere in the
graph (6.1). That result is a reading of cargo's feature resolution (`cargo tree -e features`,
`cargo metadata`), not a text search; the supply-chain review reproduced it on the updated
tree (only `default` and `std`).

## 8. Not verified

- No build or test was run with 1.0.157 (`cargo check`, the gate, `session_log` tests,
  `tornect id --json` output): the claims of 6.2 about unchanged output rest on the source
  diff and the repository's own test, which was not run here. (Added 2026-12-08: the update's
  author and its second reader ran tests with 1.0.157 afterwards; `docs/VERIFICATION.md` lists
  them. The gate as one command, CI on the update's commits and the fuzz targets were not run.)
- 1.0.155 and 1.0.156 crate files were not downloaded or compared with the repository.
- The exposure result of section 7 for RUSTSEC-2026-0659 rests on text searches (limits
  stated there); no type-level analysis. The result for -0649/-0650 is cargo's feature
  resolution (section 7, last paragraph).
- The CI jobs "Test (macOS, native arm64)" and "Test (Windows, native msvc)" of run
  48030430038 were still in progress when read; only the Linux gate's log was read.
- The rustsec.org pages and GitHub issue pages were read through a page summarizer; the
  advisory texts quoted above are from the advisory-db files on disk and cargo-deny's
  output, and the code facts from the downloaded crates and the tag diff.

## 9. Sources (read 2026-12-08)

- Advisory database `https://github.com/rustsec/advisory-db` at `c12b32d91533` (local copy
  `~/.cargo/advisory-dbs/advisory-db-3157b0e258782691/crates/serde_json/`)
- https://rustsec.org/advisories/RUSTSEC-2026-0659
- https://rustsec.org/advisories/RUSTSEC-2026-0649
- https://rustsec.org/advisories/RUSTSEC-2026-0650
- https://github.com/serde-rs/json/issues/1364
- https://github.com/serde-rs/json/issues/1382
- https://github.com/serde-rs/json/issues/1383
- https://github.com/serde-rs/json/releases
- https://api.github.com/repos/serde-rs/json/compare/v1.0.154...v1.0.157 and
  https://github.com/serde-rs/json/compare/v1.0.154...v1.0.157.diff
- https://api.github.com/repos/serde-rs/json/commits/v1.0.154 (and v1.0.155, v1.0.156, v1.0.157)
- https://crates.io/api/v1/crates/serde_json, `/versions?per_page=8`, `/1.0.154`,
  `/1.0.157`, `/1.0.154/dependencies`, `/1.0.157/dependencies`
- https://crates.io/api/v1/crates/serde_json/1.0.154/download,
  https://crates.io/api/v1/crates/serde_json/1.0.157/download
- CI run 48030430038, job 147353736993 log (`gh api`)
- Logs on the build VM: `target/tmp/logs/serde-json-advisories.log`,
  `serde-json-check-all.log`, `serde-json-ci-gate.log`; downloads and diff in
  `target/tmp/research/serde-json/`
