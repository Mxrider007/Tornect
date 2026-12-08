# Toolchain update check: Rust 1.96.0 -> 1.100.1 (verified 2026-12-05)

Track "toolchain" of the December 2026 dependency review. Every claim below is
backed by a URL or a path on this machine; nothing is from memory. Nothing was
built: the live tree is held by another agent, so `cargo build/check/clippy/test/doc`
were not run (only `rustc --print`, one scratch `rustc` invocation on a two-line
file, `rustfmt --check`, file reads and greps).

Outcome (2026-12-05): for the v0.1.0-slice.3 beta the pin moved to **1.96.1** only (the
point-release fixes of section 5, no lint or linking change); the move to 1.100.1 and the
code changes of section 3 are deferred until after the beta (`docs/DEPENDENCIES.md`,
"Rust toolchain").

## 1. Recommendation

**Bump to 1.100.1, but not by changing `rust-toolchain.toml` alone.** One change in
our code is required first, or the Windows build and the `windows-lint` CI job
break (section 3.1). Keep `rust-version` and `clippy.toml` `msrv` at **1.95**
(section 7). Order of work:

1. Replace the `compile_error!` guard in `apps/tornect/src/main.rs:21` (section 3.1).
2. Change `rust-toolchain.toml` `channel` to `1.100.1` and update the places in section 6.
3. Run the whole gate under 1.100.1 (`cargo xtask verify`, the gnullvm clippy job,
   `cargo xtask dist`) once the other agent has released the build. The clippy and
   rustc lint results below are static reading only (section 4); the real answer is
   the first `cargo clippy` run.

Why bump rather than stay: 1.96.0 is missing four point-release fixes, three of them
miscompilation fixes in rustc/LLVM (section 5). Staying has a cheaper variant, 1.96.1,
which carries only the 1.96 fixes, but it does not move the pin out of a line that
the project stopped patching.

## 2. What exists, and what is installed

| Fact | Value | Source |
|---|---|---|
| Latest stable | rust 1.100.1 (20ddd0171 2026-11-25), manifest date 2026-11-27 | https://static.rust-lang.org/dist/channel-rust-stable.toml (`date`, `[pkg.rust] version`) |
| Its cargo / clippy / rustfmt | cargo 0.101.0 (3acc79c0c 2026-11-05), clippy 0.1.100, rustfmt 1.11.0 | same manifest; `rustc/cargo/clippy/rustfmt +1.100.1 -V` on this machine |
| Release dates | 1.96.0 2026-05-28 (rustc commit date 2026-05-25), 1.96.1 2026-06-30, 1.97.0 2026-07-09, 1.97.1 2026-07-16, 1.98.0 2026-08-20, 1.98.1 2026-09-03, 1.99.0 2026-10-01, 1.99.1 2026-10-15, 1.100.0 2026-11-12, 1.100.1 2026-11-27 | https://raw.githubusercontent.com/rust-lang/rust/master/RELEASES.md |
| Pinned today | `channel = "1.96.0"`, components rustfmt + clippy, targets x86_64-pc-windows-msvc, x86_64-pc-windows-gnullvm, aarch64-apple-darwin | `/home/mx/Tornect/rust-toolchain.toml:4-6` |
| Targets published for 1.100.1 | rust-std available for x86_64-unknown-linux-gnu, x86_64-pc-windows-msvc, x86_64-pc-windows-gnullvm, aarch64-apple-darwin; clippy-preview and rustfmt-preview available for all four | channel-rust-stable.toml, parsed |
| 1.100.1 point release content | one library fix: types with a valid `Iterator` impl were not seen as iterators (regression from a const-`Iterator` change) | RELEASES.md lines 1-9; https://blog.rust-lang.org/2026/11/27/Rust-1.100.1/ (title seen in https://blog.rust-lang.org/feed.xml) |
| LLVM | 1.100.1 uses LLVM 23.1.5, 1.96.0 uses 22.1.2; llvm-mingw 20260908 is clang 23.1.1 | `rustc +1.100.1 -vV`, `rustc +1.96.0 -vV`; `xtask/src/dist.rs:46-48` |

### 2.1 The 1.100.1 toolchain already on this machine

`~/.rustup/toolchains/` holds `1.100.1`, `1.96.0`, `1.95`, `1.92.0`, `nightly`
(rustc 1.100.0-nightly e457a7b0d 2026-08-27) and `stable`. **`stable` is still
1.96.0** (`rustc +stable -V`), so "stable" here is stale; do not read it as 1.100.1.

`rustup component list --toolchain 1.100.1 --installed` and `rustup target list
--toolchain 1.100.1 --installed`:

| | 1.96.0 | 1.100.1 |
|---|---|---|
| cargo, clippy, rustfmt, rustc, rust-std (host) | yes | yes |
| rust-docs | yes | no (not listed in rust-toolchain.toml; not needed) |
| x86_64-pc-windows-msvc | yes | **no** |
| x86_64-pc-windows-gnullvm | yes | **no** |
| aarch64-apple-darwin | yes | **no** |

So the installed 1.100.1 is a minimal host-only install. Switching the pin makes rustup
fetch the three `rust-std` components (the manifest above lists them as available);
that needs network, not a different toolchain.

`share/doc/rust/COPYRIGHT-library.html`, which `cargo xtask dist` reads
(`xtask/src/licences.rs:594-609`), **is present** in the 1.100.1 install, with no
`rust-docs` component: `~/.rustup/toolchains/1.100.1-x86_64-unknown-linux-gnu/share/doc/rust/COPYRIGHT-library.html`.
This confirms the claim of docs/VERIFICATION.md row B31 (the file comes with the
`rustc` component). The three SPDX texts the repo copies from the toolchain are
byte-identical in 1.100.1 (`sha256sum` of `licenses/BSD-2-Clause.txt`, `MIT.txt`,
`OFL-1.1.txt` equals the values in `packaging/licenses/SOURCES.md:17,20,22`:
`f32fb3b4...`, `b85dcd3e...`, `8eea8287...`), and the licence directory lists the same
12 files. Only their "Copied from" wording names 1.96.0.

## 3. Findings that change our files

### 3.1 BLOCKING: `+crt-static` no longer exists as a cfg on x86_64-pc-windows-gnullvm

`apps/tornect/src/main.rs:21-25`:

```rust
#[cfg(all(windows, target_env = "gnu", not(target_feature = "crt-static")))]
compile_error!( ... );
```

Release note 1.100.0: "windows-gnullvm: always link libunwind statically"
(https://github.com/rust-lang/rust/pull/160712, merged 2026-09-08; commits "gnullvm: stop
handling crt-static", "gnullvm: stop shipping libunwind import lib"). Measured on this
machine with the real compilers:

- `rustc +1.96.0 --print cfg --target x86_64-pc-windows-gnullvm -C target-feature=+crt-static`
  prints `target_feature="crt-static"`; `+1.100.1` does not (only `target_env="gnu"` matches).
- `rustc +1.100.1 -Zunstable-options --print target-spec-json --target x86_64-pc-windows-gnullvm`
  (RUSTC_BOOTSTRAP=1) no longer has `crt-static-respected` / `crt-static-allows-dylibs`;
  `pre-link-args` changed from `--unwindlib=none` to `--unwindlib=libunwind`, `-static-libgcc`;
  `late-link-args` gained `-l:libunwind.a`.
- A scratch `#![no_core]` file with `#[cfg(not(target_feature = "crt-static"))] pub mod <missing>;`
  compiled with `--target x86_64-pc-windows-gnullvm -C target-feature=+crt-static`
  reports `E0583 file not found` on 1.100.1 (the cfg is true, the feature is gone) and
  nothing on 1.96.0. No warning is printed for the now-inert flag.

Consequence: with 1.100.1, `cargo clippy --target x86_64-pc-windows-gnullvm`
(`.github/workflows/ci.yml:120-123`, job `windows-lint`) and `cargo xtask dist --windows`
fail with our own `compile_error!`. The Linux gate and the native msvc/macOS CI jobs are
not affected (`target_env = "gnu"` is false there).

What the guard protected: a `RUSTFLAGS` variable replacing `.cargo/config.toml`'s
`[target.x86_64-pc-windows-gnullvm] rustflags` (`.cargo/config.toml:18-22`), which also
carries `-l:libc++.a` and `--dependent-load-flag=0x800`. The libunwind half of that
protection is now done by rustc itself (static `-l:libunwind.a`, present in llvm-mingw:
`~/.local/opt/llvm-mingw-20260908-ucrt-ubuntu-22.04-x86_64/x86_64-w64-mingw32/lib/libunwind.a`,
and listed in `xtask/src/dist.rs:55`). The libc++ and load-flag half is not detectable by
that cfg any more. Options for the implementer (not decided here):

- delete the `compile_error!` and move the "RUSTFLAGS replaced the config" check to a place
  that sees the flags: `xtask/src/dist.rs` already refuses `RUSTC`/`RUSTC_WRAPPER` and builds
  its own `--config` rustflags (`dist.rs:940`, `1788-1799`), and `xtask/src/avx512.rs:97-100`
  already scans `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`; or
- a `build.rs` check of `CARGO_ENCODED_RUSTFLAGS` containing `-l:libc++.a` for
  `CARGO_CFG_TARGET_OS=windows` + `CARGO_CFG_TARGET_ENV=gnu`.

`.cargo/config.toml` may keep `target-feature=+crt-static` (harmless, no warning) but it is
dead for gnullvm on 1.100.1; its comments (`.cargo/config.toml:9-11`), `xtask/src/dist.rs:940,1789`
and `docs/research/slice.md:36` describe it as what links libunwind statically.

Side effects in dependencies (`~/.cargo/registry/src/*/cc-1.4.4/src/lib.rs:2462-2467`): `cc` 1.4.4
adds `-static` to every C/C++ compile command when `CARGO_CFG_TARGET_FEATURE` contains
`crt-static`. On 1.100.1 that cfg is gone for gnullvm, so OpenH264, ring, zstd, liblzma and SQLite
objects are compiled without that (compile-time-inert) flag: harmless, but object bytes and
BUILD-INFO hashes change. `libsqlite3-sys-0.37.0/build.rs:243` only uses it for MSVC.
Release-note risk 1.100.0 (same section) also says libunwind is now linked statically always
and the import library is not shipped: llvm-mingw ships both `libunwind.a` and `libunwind.dll.a`
(`ls .../x86_64-w64-mingw32/lib`), so the link should resolve; **not verified by a link**.

### 3.2 `cargo xtask dist`: the standard-library notices are 3.5 times bigger

`COPYRIGHT-library.html`: **1,512,515 bytes in 1.100.1 vs 425,651 in 1.96.0** (265 vs 69
`<details>` blocks; it now lists clap, env_logger, crossbeam, rustix and more, which the 1.96 file does
not). Tag-stripped text 1.48 MB vs 0.42 MB. Effects on our code:

- `xtask/src/licences.rs:594-609` `std_notices` uses `fs::read_to_string` with **no size cap**, so
  it does not refuse the file; the 1 MiB `MAX_TEXT` (`licences.rs:44`, applied at `:390`, `:486`)
  guards crate files and `read_text`, not this path. `THIRD_PARTY_LICENSES.txt` grows by roughly
  1 MB.
- The comment at `licences.rs:43` ("the standard library's notices are 0.4 MB") becomes false.
- The new file contains no `/home/` or `/rustc/` path (grep count 0 for both versions), so the
  `find_local_path` scan of the zip (`dist.rs:768-778`) has nothing new to catch from it.
- `html_to_text` (`licences.rs:890`) was not run on the new file (pure function, but cargo
  is off limits); its tag list covers `details`/`summary`. Check the produced text once.

### 3.3 `cargo xtask dist`: new build-dir layout (cargo 1.100)

Release note: "Cargo now uses a new directory layout for intermediate build artifacts"
(https://doc.rust-lang.org/stable/cargo/CHANGELOG.html, 1.100; PR https://github.com/rust-lang/cargo/pull/17354).
Source read at the cargo 0.101.0 commit 3acc79c0c841844675bc53a605922dbfc441e750:
`src/compiler/layout.rs` (new layout `build/<pkg>/<hash>/{out,fingerprint,run}`; `deps/` and
`.fingerprint/` are gone) and `src/workspace/features.rs:847` (new layout is on unless the
temporary env `__CARGO_TEMPORARY_BUILD_DIR_NEW_LAYOUT_OPT_OUT=1` is set; `build.build-dir-new-layout`
is "stabilized in 1.100", line 1409/1028). Impact on us:

- Final artifacts stay at `<target-dir>/<triple>/release/<exe>`: `layout.rs` documents the
  artifact-dir layout as public API. `xtask/src/dist.rs:932-936` relies on that and is fine.
- `xtask/src/avx512.rs:274-329` (`check_cargo_messages`) takes rlib paths from cargo's JSON
  `filenames` and derives the dep-info file as `<dir>/<name>-<hash>.d` beside the rlib. In the
  new layout library units still carry the hash in the file name (`compilation_files.rs`
  `use_extra_filename`: only dylib/cdylib/executable/build-script units drop it), and rustc
  writes the `.d` into the same `out/` directory, so the derivation should still hold. This is
  fail-closed (it `bail!`s on an unreadable dep-info or zero library units), so the worst case
  is a refused dist, not a missed AVX-512 check. **Not exercised with a real build.**
- No other code reads `deps/`, `.fingerprint/` or `build/<name>-<hash>/` (grep of `xtask/`,
  `.github/`, `apps/*/build.rs`, `crates/*/build.rs`: only test fixtures at `avx512.rs:475-486`
  and `dist.rs:1852` use such paths as strings). `dist.rs:1852` fixture shows the old
  `/w/target/dist/cargo/release/build/x/out/a.c` shape; the real remap is by prefix.
- Other 1.100 cargo changes: new cargo lints are warn by default (`unused_dependencies`,
  `unused_workspace_dependencies`, `missing_lints_inheritance`, `blanket_hint_mostly_unused`;
  https://doc.rust-lang.org/stable/cargo/reference/lints.html). They print cargo warnings, they are
  not rustc warnings, so `clippy -- -D warnings` and `RUSTDOCFLAGS=-D warnings` do not turn them
  into errors; expect new noise on every cargo command (our workspace pins transitive crates
  and may trigger false positives that page lists). `build.warnings` is not set anywhere in
  the repo (grep).

### 3.4 rustfmt: no change for the workspace (measured)

`rustfmt +1.100.1 --check --edition 2024` over the 250 workspace `.rs` files
(`git ls-files '*.rs'` minus `fuzz/`, repo `rustfmt.toml` applies): exit 0, no diff, the same as
`+1.96.0` (rustfmt 1.9.0). The two `fuzz/fuzz_targets/{ledger,media}.rs` diffs are identical under
both versions (fuzz is outside the gate). One 1.98 rustfmt change to watch: it now follows `mod`
declarations inside `cfg_select!` (PR 158372); the repo has no `cfg_select!`.

## 4. rustc and clippy lints between 1.96 and 1.100.1

Method: RELEASES.md lines 1-612 and the clippy CHANGELOG
(https://raw.githubusercontent.com/rust-lang/rust-clippy/master/CHANGELOG.md, sections 1.97-1.100)
read in full, then grepped against the 261 `.rs` files. **No lint was executed**, so this list
shows what could fire, not what does.

### 4.1 rustc: checked against our code, nothing found

| Change | Check | Result |
|---|---|---|
| 1.97 deprecates `std::char` constants/functions | grep `std::char::`/`core::char::` | none |
| 1.99 fully deprecates legacy integer modules (`std::u32::MAX`) | grep `(std\|core)::(u8..isize)` | none |
| 1.99 `no_mangle_generic_items` hard error; 1.98 `invalid_runtime_symbol_definitions` (deny), `suspicious_runtime_symbol_definitions`; 1.98 UNSAFE_CODE for all unsafe attributes | grep `#[no_mangle`, `#[unsafe(`, `export_name`, `link_section`, `extern "C" fn mem*` | none; no `extern "C" {}` blocks either (FFI is `dlopen`/function-pointer tables) |
| 1.98 `c_void_returns` warn | grep `-> c_void` | none |
| 1.100 `aligned_fields_in_packed` deny, repeated-`#[repr]` lint, 1.98 stricter `repr(transparent)` | grep `#[repr` | only `repr(C)` and `repr(u8)`, none repeated, no `packed`/`transparent` |
| 1.100 `dropping_references` family extended to `drop_in_place` | grep | none |
| 1.99 unused `#[path]` lint, `unreachable_cfg_select_predicates` | grep | none |
| 1.97 `pin!` no longer deref-coerces | `crates/tornect-platform/src/hotkey.rs:366`, `crates/tornect-signal/src/fsm/harness.rs:475` | arguments are a stream and a future by value, not `&mut T` |
| 1.100 `Infallible` is now an alias of `!`; "more code unreachable" | `crates/tornect-net/src/mapping.rs:271`, `gather.rs:1135`, `crates/tornect-capture/src/wayland/clip.rs:657,678` | `-> Infallible` async fns; the awaits are the last statement of their block, so no code follows them; still the first place to look if `unreachable_code` fires |
| 1.97 "warn on linker output by default" | https://github.com/rust-lang/rust/pull/153968: the `linker_messages` lint, with a new option so these warnings do **not** fail `-D warnings` | not an error source |
| 1.99 `semicolon_in_expressions_from_macros` now also for foreign macros | cannot check statically | possible new `-D warnings` failures from dependency macros; only a run shows it |
| 1.100 closures capture `if let` more precisely, `Box` impls generalised, orphan check uses the next solver, more ambiguous-glob cases | cannot check statically | possible new compile errors; only a run shows it |
| 1.98 `ambiguous_glob_imports` partly hard error | cannot check statically (we use `use super::*` in tests) | as above |
| 1.100 `str::escape_debug` always escapes grapheme extenders | `apps/tornect/src/tor_cmd.rs:856`, `xtask/src/licences.rs:225` | output only gets more escaped; no test pins it by grep |

### 4.2 clippy: new or moved lints in groups that `clippy::all` enables (warn, so `-D warnings` errors)

New in the default groups: 1.97 `manual_clear`, `useless_borrows_in_formatting` (perf);
1.98 `unnecessary_unwrap_unchecked`, `manual_isolate_lowest_one` (complexity), `chunks_exact_to_as_chunks`
(style), `by_ref_peekable_peek`, `for_unbounded_range` (suspicious); 1.99 `nonnull_unchecked_on_box_ptr`
(complexity), `block_scrutinee`, `mismatched_bit_width_type` (suspicious); 1.100 `option_zip_none`
(suspicious), `needless_nonzero_get` (complexity). Moved out of the default set (fewer
warnings): `nonminimal_bool` and `overly_complex_bool_expr` to pedantic (1.97), `empty_enums` to nursery
(1.98). `from_iter_instead_of_collect` is deprecated (1.98); our code allows 8 clippy lints
(`print_stderr`, `print_stdout`, `too_many_arguments`, `type_complexity`, `new_without_default`,
`large_enum_variant`, two `expect(cast_*)`), none of the moved or deprecated names, so no
`renamed_and_removed_lints` risk. Widened existing lints that may find more in a 250-file codebase:
`needless_bool`, `unnecessary_fold`, `unnecessary_map_or`, `needless_late_init`, `single_range_in_vec_init`,
`result_large_err`/`result_unit_err` (now also on async fns), `large_const_arrays`, `extra_unused_lifetimes`,
`manual_filter`, `collapsible_match`, `useless_conversion`. We have 1,533 `async fn` lines, so
`result_large_err` on async fns is the likeliest new finding. `clippy.toml` (`msrv = "1.95"`,
`trivial-copy-size-limit = 32`, `too-many-arguments-threshold = 8`) uses no key renamed in the changelog.

Expect a handful of mechanical clippy fixes; none is predictable without a run.

## 5. Advisories and fixes between 1.96.0 and 1.100.1

- **No new std/rustc CVE** is listed for 1.97-1.100.1: RELEASES.md names none, the Rust blog feed
  (https://blog.rust-lang.org/feed.xml) has no security post after the May ones, and the
  CVE-2026-5222 / CVE-2026-5223 posts (https://blog.rust-lang.org/2026/05/25/cve-2026-5222/,
  .../cve-2026-5223/) are fixed in 1.96.0, which we already have. The local RustSec database
  (`~/.cargo/advisory-dbs/advisory-db-3157b0e258782691`, HEAD `7720381b` of 2026-12-05) has no
  `std`, `cargo` or `rustc` directory. Not verifiable from here: the official Rust security
  advisories page (https://www.rust-lang.org/governance/security-advisories returned 404).
- **1.96.1 (2026-06-30), which 1.96.0 lacks:** cargo applies patches for CVE-2025-15661, CVE-2026-55199 and
  CVE-2026-55200 in its bundled libssh2 (git-over-ssh path; we only use crates.io and
  `cargo fetch`), a cargo timeout/retry fix, and "rustc: fix miscompilation in MIR optimization"
  (https://github.com/rust-lang/rust/pull/158214: `SimplifyComparisonIntegral` dropped an assignment
  whose result was still used in the same block; the PR does not say which versions or opt levels
  are affected; a reviewer called issue 158206 "high severity").
- **1.97.1 (2026-07-16):** miscompilation in LLVM optimisation
  (https://github.com/rust-lang/rust/issues/159035: a niche-encoded `Option<enum>` tag read wrongly
  at `-O`, a segfault; reproduced on 1.97.0 and 1.96.1; the report does not list 1.96.0).
- **1.98.1 (2026-09-03):** miscompilation generating vtables
  (https://github.com/rust-lang/rust/issues/161441: a zero method slot, SIGSEGV on 1.98.0).
- **1.99.1 (2026-10-15):** miscompilation of FFI `bool` returns on x86_64 (rust issue 163911), a missing
  `wcslen` on UEFI/embedded, a macOS rust-lld rpath. 1.100.0 is a later release, so it should contain the 1.99.1
  fixes (inferred: RELEASES.md lists them under 1.99.1 only and the 1.100 notes do not repeat them).
- yanked: Rust toolchains are not yanked; 1.100.1 exists to repair a 1.100.0 regression, so do not pin 1.100.0.

## 6. Every place that names the toolchain version (live tree, 2026-12-05)

Must change with the pin:

| File:line | Text |
|---|---|
| `rust-toolchain.toml:4` | `channel = "1.96.0"` (line 1 comment names arti/egui MSRVs; keep) |
| `.github/workflows/ci.yml:38` | comment "pins 1.96.0" (the install steps at 40, 102, 139, 181 read the file; no version typed) |
| `README.md:158` | "Rust 1.95 or newer ... pins 1.96.0" |
| `CLAUDE.md:90` | "Rust stable 1.96" (dev-machine facts; the rest of the file says nothing else) |
| `docs/VERIFICATION.md:10` | "Rust stable 1.96" (header; the other 1.96 mentions at 312, 1334, 1483, 1521, 1574, 2275 are dated ledger rows: leave) |
| `docs/DEPENDENCIES.md:50` ("stable 1.96.0"), `:183` ("Rust 1.96.0", the notices row) | update the version and the notices size note |
| `packaging/licenses/SOURCES.md:17,20,22` | "Rust 1.96.0's ..." (hashes unchanged, verified section 2.1) |
| `xtask/src/licences.rs:43` | stale "0.4 MB" comment |
| `apps/tornect/src/main.rs:18-25` and `.cargo/config.toml:9-11,18-22`, `xtask/src/dist.rs:940,1789`, `docs/research/slice.md:36` | crt-static reasoning (section 3.1) |
| `xtask/src/toolchain.rs` `PINNED_COMMIT` (added 2026-12-07, decision M1-118) | the new release and its full `commit-hash:` from its `rustc -vV`; the `docs/DEPENDENCIES.md` toolchain row must name `rustc <release> (<first nine hex digits> `, or `the_pinned_commit_matches_the_file_and_the_docs` fails, and the gate and dist refuse until the pair moves with the file |
| `xtask/src/dist.rs` `LLVM_MINGW_LINKED` and the `BUILD-INFO.txt` lines made from it (added 2026-12-07) | derive the list again from a `-###` link line of the gnullvm link under the new rustc: 1.100.0 links libunwind itself (`-l:libunwind.a` in its `late-link-args`, section 3.1), so the reason for the `libunwind.a` entry changes and the list must be checked again |

Correct as they are or historic: `Cargo.toml:24` and `clippy.toml:1` (MSRV 1.95, section 7),
`xtask/src/avx512.rs:90,370` (comment and a test fixture string; `hazards` accepts any release without `-`; the exact release is enforced by `xtask/src/toolchain.rs` since 2026-12-07),
`packaging/release/NOTES-v0.1.0-slice.1.md:111`, `...slice.2.md:230` (published release notes; the
next notes need "1.100.1 (LLVM 23.1.5)"), `docs/notes/*.md`, `docs/research/*.md` (about 55 historic
mentions), `docs/PLAN.md`. `deny.toml:63` says "the stable toolchain pinned in rust-toolchain.toml"
without a number.

## 7. MSRV: leave `rust-version` and clippy `msrv` at 1.95

The highest `rust-version` among the 614 locked registry crates that declare one (read from
`~/.cargo/registry/src/*/<name>-<version>/Cargo.toml` for every `Cargo.lock` entry): **1.95**
(egui 0.36.2, egui-wgpu, egui-winit, emath, epaint, ecolor); next is 1.91 (arti-client 0.45.0). So 1.95
is exactly the floor the dependency set needs; raising it would only exclude 1.95-1.99 users for no
gain. Cost of keeping it: no CI job builds with 1.95, so the MSRV is asserted by `clippy.toml` only (clippy
then avoids suggesting newer APIs) and not by a compile. A `1.95` toolchain is installed on this
machine (`rustc +1.95 -V`: 1.95.0 59807616e 2026-04-14), so a one-off `cargo +1.95 check` is possible when
cargo is free. Cargo 1.99 changed workspace-member `default-features` overrides for edition 2024
(https://doc.rust-lang.org/stable/cargo/CHANGELOG.html): no member of ours uses
`workspace = true` with `default-features` (grep), so nothing changes.

## 8. Risks

1. The Windows gnullvm build is the one place the 1.100 line changes link behaviour (static libunwind,
   new `pre-link-args`/`late-link-args`); only `cargo xtask dist --windows` plus a run on Windows
   (`NEEDS-DEVICE(windows)`) proves the exe still imports only the DLLs `dist.rs` allows.
2. Unmeasured compile and lint outcomes (section 4): possible new `-D warnings` failures from dependency macros
   and new clippy lints; possible new errors from closure-capture, `Box` impl and glob-ambiguity changes.
3. `cargo doc -D warnings`: rustdoc gained `invalid_markdown_table` (1.100) and `unused_footnote_definition`
   (1.99), and 1.99 makes "attributes not applying to anything" in doc-comment code blocks an error;
   no run was possible.
4. Cold CI caches on the first run (Swatinem/rust-cache keys include the rustc version).
5. v0 symbol mangling is the default since 1.97 (RELEASES.md 1.97 compat notes): backtrace text and
   symbol names change; no code in the repo parses symbols (grep `mangl`, `backtrace`).
6. Windows thread-local destructors moved to Fiber Local Storage (1.98): runtime behaviour, covered
   only by the native `windows` CI job.

## 9. Could not verify

- Any rustc/clippy/rustdoc result on our code (the build was off limits).
- That the gnullvm link succeeds with llvm-mingw 20260908 and that the zip's DLL-import allow-list still
  holds (needs `cargo xtask dist --windows`, then Windows).
- That `avx512::check_cargo_messages` finds dep-info files in a real 1.100.1 `--message-format=json` run
  (derived from cargo source only).
- The rendered `THIRD_PARTY_LICENSES.txt` from the 1.5 MB notices file.
- The official Rust security advisories index (404); the blog feed shows only the latest 10 posts, so the
  1.97-1.99 announcement posts and any security post between them were not seen directly (RELEASES.md and
  the Cargo changelog list no CVE for 1.97-1.100.1).
- Whether the 1.96.1 MIR miscompilation (PR 158214) or the 1.97.0 LLVM one (issue 159035) can hit
  1.96.0 code: the reports do not give the introduction version.

## 10. Sources

- https://static.rust-lang.org/dist/channel-rust-stable.toml
- https://raw.githubusercontent.com/rust-lang/rust/master/RELEASES.md
- https://raw.githubusercontent.com/rust-lang/rust-clippy/master/CHANGELOG.md
- https://doc.rust-lang.org/stable/cargo/CHANGELOG.html and https://doc.rust-lang.org/stable/cargo/reference/lints.html
- https://blog.rust-lang.org/2026/11/12/Rust-1.100.0/ , https://blog.rust-lang.org/feed.xml
- https://github.com/rust-lang/rust/pull/160712 (gnullvm libunwind), /pull/153968 (linker messages), /pull/158214, /issues/159035, /issues/161441
- https://github.com/rust-lang/cargo/pull/17354 ; cargo source at commit 3acc79c0c841844675bc53a605922dbfc441e750 (`src/compiler/layout.rs`, `src/compiler/build_runner/compilation_files.rs`, `src/workspace/features.rs`)
- Local: `~/.rustup/toolchains/{1.96.0,1.100.1}-x86_64-unknown-linux-gnu`, `~/.cargo/registry/src/*/cc-1.4.4`, `~/.cargo/advisory-dbs/advisory-db-3157b0e258782691`; downloads kept under `/home/mx/Tornect/target/research-src/toolchain/`.
