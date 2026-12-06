# Dependency update check 2026-12-05: track "portal" (Linux desktop stack)

Scope: `ashpd`, `zbus` (and the standalone `zvariant` / `zbus_names` / `zvariant_derive`
it used to pull in), `x11rb`, `libloading`, and any other Linux-only crate in `Cargo.lock`
that is behind. `arboard` is out of scope (UI track). This track does **not** touch the
bundled Tor (Arti / lyrebird); that is `docs/research/update-2026-12-arti.md`.

Method: crates.io API (`/api/v1/crates/<name>`, `/<version>`, `/<version>/dependencies`), the
crate sources downloaded from `https://static.crates.io/crates/<name>/<name>-<version>.crate`
into `target/research-src/portal/src-<name>-<version>/` (read, never built or run), the upstream
changelogs, and the RustSec database on disk (`~/.cargo/advisory-dbs/advisory-db-3157b0e258782691`,
HEAD `7720381b`, 2026-12-05). Resolution was tried in a scratch copy of the workspace manifests
(`target/research-src/portal/resolve/`, `cargo update`, `cargo tree`). **Nothing was compiled**:
the live tree's build is held by another agent, so every "breaks" / "compiles" below is read from
the new source, not proved by `cargo check`.

## 1. Versions (crates.io, 2026-12-05)

| crate | pinned | latest | released (crates.io `created_at`) | MSRV (`rust_version`) | yanked in range | license |
|---|---|---|---|---|---|---|
| ashpd | =0.13.13 (2026-07-17) | **0.14.3** | 0.14.0 2026-11-05, 0.14.1 2026-11-19, 0.14.2 2026-11-21, 0.14.3 2026-11-21 | 1.89 (0.13.13: 1.87) | none | MIT |
| zbus | =5.19.0 (2026-08-09) | **6.6.0** | 6.0.0 2026-10-16 … 6.5.0 2026-11-20, 6.6.0 2026-11-30 | 1.89 (5.19.0: 1.87) | none | MIT |
| zbus_macros | 5.19.0 | 6.6.0 | 2026-11-30 | 1.89 | none | MIT |
| x11rb / x11rb-protocol | =0.13.2 (2025-08-29) | **0.14.0** | 2026-07-16 | 1.68 (0.13.2: 1.64) | none | MIT OR Apache-2.0 |
| libloading | =0.8.9 (2025-09-21) | **0.9.1** | 0.9.0 2025-11-05, 0.9.1 2026-11-13 | 1.88.0 (0.8.9: 1.71.0) | none | ISC |
| reis | not in the lock | 0.7.1 | 2026-07-30 | 1.71.1 | 0.4.1 yanked (irrelevant) | — |
| zvariant / zvariant_derive | 5.15.0 (transitive) | 5.15.1 | 2026-10-16 | 1.87 | none | MIT |
| zbus_names | 4.3.4 (transitive) | 4.3.5 | 2026-10-16 | 1.87 | none | MIT |

New crates zbus 6 brings: `zruntime` 0.2.4 (2026-11-20, MIT, MSRV 1.88), `zbus_utils` 6.2.0
(2026-11-30, MIT, MSRV 1.89), `zcheapstr` 1.4.0 (2026-11-20, MIT, MSRV 1.87; 1.1.0 is already in
the lock). All MIT: already allowed by `deny.toml`. The workspace `rust-version` is 1.95, so no
MSRV is a problem.

Sources: https://crates.io/api/v1/crates/ashpd, https://crates.io/api/v1/crates/zbus,
https://crates.io/api/v1/crates/x11rb, https://crates.io/api/v1/crates/libloading,
https://crates.io/api/v1/crates/reis, https://crates.io/api/v1/crates/zvariant,
https://crates.io/api/v1/crates/zbus_names, https://crates.io/api/v1/crates/zvariant_derive,
https://crates.io/api/v1/crates/zruntime/0.2.4, https://crates.io/api/v1/crates/zbus_utils/6.2.0,
https://crates.io/api/v1/crates/zcheapstr/1.4.0.

## 2. Which versions fit together

* `ashpd 0.14.3` requires `zbus ^6.0.0`, `default-features = false`, features
  `proxy`, `service`, `object-manager`; its `tokio` feature = `zbus/tokio` + `dep:tokio`
  (`tokio ^1.54.1`, the lock has 1.54.1). It drops `enumflags2` for `bitflags ^2.13`.
  (https://crates.io/api/v1/crates/ashpd/0.14.3/dependencies; `ashpd-0.14.3/Cargo.toml`)
* `ashpd 0.13.13` requires `zbus ^5.13` (https://crates.io/api/v1/crates/ashpd/0.13.13/dependencies).
  So **ashpd and zbus must move together**: ashpd 0.14 + zbus 5 does not resolve, and ashpd 0.13 +
  zbus 6 leaves two zbus copies (and `tornect-platform` could no longer share `ashpd::zbus` types).
* Pair to pin: **`ashpd =0.14.3` + `zbus =6.6.0`** (zbus_macros 6.6.0 follows; zbus 6.6.0 requires
  `tokio ^1.53.3`, `zbus_macros ^6.6.0`, `zbus_utils ^6.2.0`, `zcheapstr ^1.3.0`, `zruntime ^0.2.0`:
  https://crates.io/api/v1/crates/zbus/6.6.0/dependencies).
* Our features carry over by name: ashpd `tokio`, `screencast`, `remote_desktop`,
  `global_shortcuts`, `clipboard` all exist in 0.14.3 (`ashpd-0.14.3/Cargo.toml` `[features]`).
  zbus 6 keeps a `tokio` feature (`tokio = ["comms", "dep:tokio"]`); `async-io` and
  `blocking-api` no longer exist (replaced by `default-rt`; blocking API removed), so
  `default-features = false, features = ["tokio"]` stays valid and means the same thing
  (`zbus-6.6.0/Cargo.toml` `[features]`). ashpd turns on `proxy`, `service`, `object-manager` in the
  unified build; `tornect-platform`'s test-only `#[interface]` (logind fake) needs `service`, which
  it gets from ashpd on Linux. If the workspace wants to say so itself, add `service` to the
  workspace `zbus` features (no extra crate).
* zbus 6's `tracing` is now an **optional feature, off** with `default-features = false`
  (changelog 6.0.0 "Make `tracing` an optional feature. #331"). Result: zbus logs nothing in our
  build. `tornect_core::telemetry` filters on `zbus::proxy` / `zbus::connection`
  (`crates/tornect-core/src/telemetry.rs:24`, `:31`, `:396–413`) become dead but harmless.

### Scratch resolve (`target/research-src/portal/resolve/`, `cargo update -p ashpd -p zbus`)

```
Updating ashpd v0.13.13 -> v0.14.3
Removing async-broadcast v0.7.2
Removing async-recursion v1.1.1
Updating bitflags v2.13.1 -> v2.13.2
Removing enumflags2 v0.7.12
Removing enumflags2_derive v0.7.12
Removing event-listener-strategy v0.5.4
Removing futures-lite v2.6.1
Updating zbus v5.19.0 -> v6.6.0
Updating zbus_macros v5.19.0 -> v6.6.0
Removing zbus_names v4.3.4
  Adding zbus_utils v6.2.0
Updating zcheapstr v1.1.0 -> v1.4.0
  Adding zruntime v0.2.4
Removing zvariant v5.15.0
Removing zvariant_derive v5.15.0
Removing zvariant_utils v4.2.0
```

After it, the lock holds **one** zbus (6.6.0) and no `zvariant`, `zbus_names`,
`zvariant_derive`, `zvariant_utils` or `enumflags2` package at all. Before the change the only
dependents of zbus 5 in the lock were `ashpd` and `tornect-platform` (reverse-dependency scan of
`Cargo.lock`; the lock covers every optional feature of every member), so **no other crate keeps
zbus 5 alive**. `deny.toml:37–45` (the three `RUSTSEC-2026-0370/0371/0372` ignores) can be
deleted in the same commit. (`cargo tree -d` lists `zbus_utils 6.2.0` twice: the same version as a
normal and a proc-macro host dependency, not a duplicate package.)

## 3. ashpd 0.13.13 → 0.14.3: breaking changes on symbols we use

Upstream notes (https://github.com/bilelmoussaoui/ashpd/releases): 0.14.0 "Ported `ashpd` to
`zbus` 6" (#491), caller authentication for portal *backends* (#482, the `backend` feature, which we
do not use), "Don't require tokens when deserializing sessions" (#415), `pipewire_serial` on
ScreenCast streams (#481). 0.14.1–0.14.3 fix print/secret portals and one ScreenCast property name
("desktop/screencast: correct prop name", 0.14.2). The release page claims an MSRV of 1.87; the
published manifest says `rust-version = 1.89` (crates.io) — the manifest is what Cargo enforces.

Read from the diff of `ashpd-0.13.13/src` against `ashpd-0.14.3/src`:

| our use | change | new signature (ashpd-0.14.3) |
|---|---|---|
| `crates/tornect-capture/src/wayland/portal.rs:43` `use ashpd::enumflags2::BitFlags;` | **removed**: `lib.rs:63` is now `pub use zbus::{self, wire};` (0.13.13 had `pub use enumflags2;` and `pub use zbus::{self, zvariant};`) | — delete the import |
| `portal.rs:794` `.set_devices(DeviceType::Keyboard \| DeviceType::Pointer)` | `DeviceType` is now a `bitflags` newtype; variants became constants | `src/desktop/remote_desktop.rs:125` `pub struct DeviceType(u32);` with `const KEYBOARD = 1; const POINTER = 2; const TOUCHSCREEN = 4;` (`:128–138`); `:235` `pub fn set_devices(mut self, types: impl Into<Option<DeviceType>>) -> Self` → `DeviceType::KEYBOARD \| DeviceType::POINTER` |
| `portal.rs:882` `started.devices().contains(DeviceType::Keyboard \| DeviceType::Pointer)` | return type `BitFlags<DeviceType>` → `DeviceType` (bitflags `contains` keeps the meaning) | `remote_desktop.rs:277` `pub fn devices(&self) -> DeviceType` → `.contains(DeviceType::KEYBOARD \| DeviceType::POINTER)` |
| `portal.rs:809` `.set_sources(BitFlags::from(SourceType::Monitor))` | `SourceType` is a bitflags newtype | `src/desktop/screencast.rs:61` `pub struct SourceType(u32);` (`MONITOR = 1, WINDOW = 2, VIRTUAL = 4`); `:156` `pub fn set_sources(mut self, types: impl Into<Option<SourceType>>) -> Self` → `.set_sources(SourceType::MONITOR)` |
| `portal.rs:810` `.set_cursor_mode(CursorMode::Embedded)` | `CursorMode` is a bitflags newtype | `screencast.rs:80` `pub struct CursorMode(u32);` (`HIDDEN = 1, EMBEDDED = 2, METADATA = 4`); `:143` `pub fn set_cursor_mode(mut self, cursor_mode: impl Into<Option<CursorMode>>) -> Self` → `CursorMode::EMBEDDED` |
| `crates/tornect-capture/src/wayland/clip.rs:51`, `fake_bus.rs:23` `ashpd::zbus::zvariant::…` | ashpd no longer re-exports `zvariant`; `ashpd::zbus::zvariant` still resolves through zbus 6's deprecated alias module (see §4) | use `ashpd::zbus::{…}` root items or `ashpd::wire` |

Unchanged (signatures identical in the 0.14.3 source): `RemoteDesktop::with_connection`
(`remote_desktop.rs:317`), `create_session` (`:338`), `select_devices` (`:366`), `start` (`:392`),
`notify_keyboard_keycode` (`:424`), `notify_pointer_motion_absolute` (`:574`),
`notify_pointer_button` (`:635`), `notify_pointer_axis_discrete` (`:662`), `version` (`:325`),
`set_persist_mode` (`:241`), `set_restore_token` (`:247`), `streams` (`:282`), `restore_token`
(`:287`), `is_clipboard_enabled` (`:292`); `Screencast::with_connection` (`screencast.rs:478`),
`open_pipe_wire_remote` (`:529`, still returns `std::os::fd::OwnedFd`), `select_sources` (`:561`),
`set_multiple` (`:130`), `Stream::pipe_wire_node_id` (`:304`), `Stream::size` (`:323`);
`Clipboard::with_connection` (`clipboard.rs:74`), `request` (`:90`), `set_selection` (`:105`),
`selection_write` (`:121`), `selection_write_done` (`:137`), `selection_read` (`:152`; returns
`zbus::wire::OwnedFd`, which still converts with `std::os::fd::OwnedFd::from`, zbus
`wire/fd.rs:229`), `Deref<Target = zbus::Proxy<'static>>` (`:212`, so
`receive_all_signals` at `clip.rs:179` still works: zbus `proxy/mod.rs:962`);
`GlobalShortcuts::new`/`create_session`/`bind_shortcuts`/`receive_activated`
(`global_shortcuts.rs:239/265/287/346`, used at `crates/tornect-platform/src/hotkey.rs:332–359`);
`Session::close` (`session.rs:83`), `receive_closed` (`:70`), `impl Serialize for Session`
(`:92`, which `clip.rs:217–221` relies on); `ashpd::Error::Response(ResponseError::Cancelled)`
(`portal.rs:860`; `error.rs` only lost `From<zvariant::Error>`). The process-wide connection
`static SESSION: OnceLock<zbus::Connection>` is still in `src/proxy.rs:27`, so the reason the
capture opens a connection of its own still holds.

Wire format: the bitflags newtypes derive `Serialize, Deserialize, Type`; zbus 6's `Type` derive
gives a one-field tuple struct its field's signature (`zbus_utils-6.2.0/src/derive/type.rs:87`),
so `devices`/`types`/`cursor_mode` stay `u` on the wire. The fake portal's `("devices",
Value::from(3u32))` (`fake_bus.rs:373`) still matches. Not proved by a build or a live run.

## 4. zbus 5.19.0 → 6.6.0: breaking changes on symbols we use

Authoritative list: the book chapter "Upgrading to zbus 6.0",
https://z-galaxy.github.io/zbus/upgrading-to-6.html, referenced from `zbus-6.6.0/CHANGELOG.md`
§6.0.0. Relevant points, each checked in `zbus-6.6.0/src`:

1. **zvariant and zbus_names merged into zbus.** Types at the crate root (`zbus::Variant`,
   `OwnedVariant`, `ObjectPath`, `OwnedObjectPath`, `Type`, `Str`, `Structure`, `OwnedFd`: `src/lib.rs:72–79`),
   codecs in `zbus::wire`, names in `zbus::names`. `zbus::zvariant` survives as a **deprecated** alias
   module "removed in zbus 7.0" (`src/zvariant.rs:1–12`); "Importing the module, or naming any of the
   aliases, produces a deprecation warning" (`:14`). With the workspace's `-D warnings` gate every
   `zbus::zvariant::…` / `ashpd::zbus::zvariant::…` name below must be ported, not just recompiled.
   `Value` → `Variant`, `OwnedValue` → `OwnedVariant`.
   Our sites: `crates/tornect-platform/src/logind.rs:23, 206, 407` (+ the uses of `Value`/`OwnedValue`
   through the file), `lock.rs:67, 181, 185–189, 220`, `polkit.rs:179, 190, 193, 217, 224`,
   `reauth.rs:523, 667, 670, 673, 689–690`, `notify.rs:74, 76, 78, 342, 345, 387`;
   `crates/tornect-capture/src/wayland/clip.rs:51`, `fake_bus.rs:23` (+ `192–194, 209, 271–273,
   283–284, 303, 328, 343, 352, 368–380, 389, 416, 425–426, 460–487`).
2. **`Value::Value(inner)` patterns are a hard error**: the variant is now `Variant::Variant`
   (`src/wire/variant.rs:95` `pub enum Variant<'a>`, `:122` `Variant(Box<Variant<'a>>)`); the guide:
   "patterns must use `Variant::Variant`". Ours: `logind.rs:117, 128, 138`; `logind.rs:381`
   builds one with `Value::Value(Box::new(…))` (a deprecated function: warning → error under
   `-D warnings`).
3. **Builder errors deferred to `build()`** ("Builder setters and constructors that take `TryInto`
   arguments return `Self` … Remove the `?` after these calls"; "`match_rule::Builder::build()` now
   returns a `Result`"). New signatures:
   * `connection/builder.rs:231` `pub fn address<A>(address: A) -> Self where A: TryInto<Address>, A::Error: Into<Error>`
   * `connection/builder.rs:557` `pub fn name<W>(mut self, well_known_name: W) -> Self`
   * `connection/builder.rs:509` `pub fn serve_at<P, I>(self, path: P, iface: I) -> Self`
   * `match_rule/builder.rs:40` `pub fn sender<B>(mut self, sender: B) -> Self`, `:63 interface`, `:79 member`, `:98 path` (all `-> Self`), `:30` `pub fn build(self) -> Result<MatchRule<'m>>`

   Hard errors at: `crates/tornect-capture/src/wayland/portal.rs:718` (`Builder::address(…)?`),
   `fake_bus.rs:125, 126, 133, 139, 146` (`?` after `address`/`name`/`serve_at`),
   `crates/tornect-platform/src/logind.rs:494–521` and `:523–527` (`.unwrap()` after
   `address`/`name`/`serve_at`), `polkit.rs:250–257` and `notify.rs:193–200`
   (`.sender(…).and_then(|b| b.path(…))…map_err(…)?.build()` becomes
   `.sender(…).path(…).interface(…).member(…).build().map_err(…)?`).
4. **Queue sizes are `NonZeroUsize`**: `message_stream.rs:170`
   `pub async fn for_match_rule<R>(rule: R, conn: &Connection, max_queued: Option<NonZeroUsize>) -> Result<Self>`.
   Ours: `polkit.rs:258` `Some(16)`, `notify.rs:201` `Some(8)`.
5. **Serialization context**: `wire/serialized/context.rs:38` `pub fn new(endian: Endian, position: usize) -> Self`;
   `new_dbus` (`:50`) is `#[deprecated(since = "6.0.0")]`. `wire/ser.rs:119`
   `pub fn to_bytes<T>(ctxt: Context, value: &T) -> Result<Data<'static, 'static>>`; `LE` comes from
   `pub use endi::*` (`wire/mod.rs:299`). Ours: `clip.rs:218–219` →
   `zbus::wire::serialized::Context::new(zbus::wire::LE, 0)` + `zbus::wire::to_bytes`.
6. **`zbus::export` is `#[doc(hidden)]` "Macro support module, not part of the public API"**
   (`src/lib.rs:183–191`, gated on the `comms` feature). It still contains `futures_core`, so
   `hotkey.rs:329`, `polkit.rs:277, 445`, `notify.rs:262` compile, but should name
   `futures::Stream` / `futures_core::Stream` directly instead of relying on it.
7. **Errors unified**: one `zbus::Error`; replies whose name is an `fdo::Error` arrive as
   `Error::FDO`, others stay `Error::MethodError(name, detail, msg)` whose `Display` is
   `"{name}: {detail}"` (`src/error.rs:256–261`, `:409–435`). `reauth.rs:565–575`
   (`call_error`, matches `"is not registered"` in the text of polkit's
   `org.freedesktop.PolicyKit1.Error.Failed`) keeps working because that name is not an fdo name
   and the detail is still printed. `zbus::fdo::Error::Failed(String)` is unchanged
   (`fdo/error.rs:17`; ours `logind.rs:426, 436`, `fake_bus.rs:289, 299`).
8. **Macros no longer detect a re-exported zbus**: "Pass `crate = "my_zbus"` on `#[proxy]`,
   `#[interface]`". `fake_bus.rs:312, 404, 436, 452` already pass `crate = "ashpd::zbus"`
   (zbus_macros 6.6.0 `src/iface.rs:29`, `src/utils.rs:15–29` emit `::ashpd::zbus`). The
   `#[zbus(header)]`, `#[zbus(connection)]`, `#[zbus(property)]`, `#[zbus(name = …)]` attributes
   we use still exist (`zbus_macros-6.6.0/src/iface.rs:68–72`). Interface properties now go through
   Serde + `Type`; ours return `String`, `bool`, `u32`, `(String, OwnedObjectPath)`: fine.
9. **Unchanged**: `Connection::session()`/`system()` (`connection/mod.rs:1577, 1582`),
   `call_method` (`:504`, same arguments), `emit_signal` (`:641`), `unique_name()` (`:1112`),
   `message::Type::Signal` (`message/mod.rs:33`), `Header::sender/member` (`message/header.rs:393, 373`),
   `Body::deserialize` (`message/body.rs:28`), `Structure::fields` (`wire/structure.rs:195`),
   `OwnedVariant: TryFrom<Variant>` (`wire/owned_variant.rs:202`). Behaviour: "`MessageStream`s end
   once the connection closes" — the `forward_*` loops in `polkit.rs`/`notify.rs` already stop on
   `None`.

`zbus::zvariant::Type` derives (`polkit.rs:190, 217`, `reauth.rs:523, 670`) resolve silently
through the alias (`src/zvariant.rs:23–29`), but should become `zbus::Type`.

## 5. x11rb 0.13.2 → 0.14.0

Changelog (https://github.com/psychon/x11rb/blob/master/doc/changelog.md, 0.14.0 of 2026-07-16):
"Allow building with libloading 0.9"; fix of `CUT_BUFFER0..7` atom names (were `CUT_BUFFE_R0..7`);
breaking: "Drop abstract unix socket support, following a change in libxcb", "MSRV increased to
Rust 1.68", "Update to raw-window-handle 0.6". Confirmed by `diff -r` of the sources: in `x11rb`
only `src/rust_connection/stream.rs` (abstract-socket connect removed) and `src/xcb_ffi/mod.rs`
differ; in `x11rb-protocol` only `protocol/xproto.rs` (the `CUT_BUFFER` rename) and
`parse_display/connect_instruction.rs`. Features `xtest`, `xfixes`, `randr` unchanged.

Our uses (`crates/tornect-capture/src/x11.rs:21–25, 116, 250, 384, 496, 564`,
`crates/tornect-input/src/x11.rs:17–20, 37, 94`, `crates/tornect-input/src/clipboard/x11.rs:45–55,
118, 459, 534, 794`) touch none of the changed items: **no source change needed**. Runtime: the
X11 connection now uses only the filesystem socket `/tmp/.X11-unix/X<n>`, which Xorg and Xwayland
also listen on.

But it does **not** replace 0.13: `winit 0.30.13` (`x11rb = "0.13.0"`) and `arboard 3.6.1`
(`x11rb = "0.13"`) keep 0.13.2 (scratch resolve: `x11rb v0.13.2` ← `arboard`, `winit`;
`x11rb v0.14.0` ← `tornect-capture`, `tornect-input`). winit's latest stable is still 0.30.13
(0.31.0-beta.4 is newest). Taking 0.14.0 adds `x11rb` + `x11rb-protocol` as duplicates and gains
nothing we use.

## 6. libloading 0.8.9 → 0.9.1

Changelog (`libloading-0.9.1/src/changelog.rs`, https://docs.rs/libloading/0.9.1/libloading/changelog/):
0.9.0 — MSRV 1.88.0; a new default `std` feature; "functions that previously using
`AsRef<OsStr>` to describe the library path now require an implementor of `AsFilename`"; "The
`Error` enum's variants changed in incompatible ways"; `Library::get` accepts more string types
(`&CStr`, `c"…"`). 0.9.1 — QNX fixes only.

Our only use, `crates/tornect-capture/src/wayland/pipewire.rs:272`
`libloading::Library::new(name)` with `name: &str` and `:279` `library.get(concat!($symbol, "\0").as_bytes())`
with `&[u8]`: new `src/safe.rs:84` `pub unsafe fn new(filename: impl AsFilename) -> Result<Library, Error>`
(`impl AsFilename for &str`, `as_filename.rs:27`) and `:148`
`pub unsafe fn get<T>(&self, symbol: impl AsSymbolName) -> Result<Symbol<'_, T>, Error>`
(`impl AsSymbolName for &[u8]`, `as_symbol_name.rs:85`). We never match on `Error` variants, only
format it. **No source change needed** (could optionally switch to `c"pw_init"` literals).

But 0.8 stays in the tree regardless: `dlib 0.5.3` (`>=0.7, <0.9`), `khronos-egl 6.0.0` (`^0.8`),
`ash 0.38.0+1.3.281` (`0.8`), `wgpu-hal 30.0.1` (`0.8`), `x11rb 0.13.2` (`0.8.0`) — each is its
crate's latest stable except wgpu-hal (31.0.1 exists; UI track). Taking 0.9.1 adds a duplicate and
gains nothing we use.

## 7. Other Linux-only crates behind (`cargo update --dry-run --verbose` on a copy of the current lock)

Semver-compatible, lock-only bumps available: `calloop 0.14.4 → 0.14.5`, `polling 3.11.0 → 3.12.0`,
`memmap2 0.9.11 → 0.9.12`, `xcursor 0.3.11 → 0.3.12`, `linux-keyutils 0.2.5 → 0.2.6`,
`bitflags 2.13.1 → 2.13.2`, `futures-lite 2.6.1 → 2.7.0`, `zcheapstr 1.1.0 → 1.4.0`, and (moot
once zbus 6 lands) `zvariant`/`zvariant_derive 5.15.0 → 5.15.1`, `zbus_names 4.3.4 → 4.3.5`. The
only incompatible ones flagged are the four of this note. `reis` is not in the lock (ashpd 0.14
names it only as a dev-dependency, `^0.7`); nothing to do. calloop/polling/memmap2/xcursor reach us
through winit (UI track); none has a RustSec entry on disk.

## 8. Advisories (RustSec DB on disk, HEAD 2026-12-05)

* Closed by ashpd 0.14.3 + zbus 6.6.0: **RUSTSEC-2026-0370** (`zvariant` unmaintained),
  **RUSTSEC-2026-0371** (`zbus_names`), **RUSTSEC-2026-0372** (`zvariant_derive`), all dated
  2026-10-16, `informational = "unmaintained"`, `patched = []`, pointing at
  https://github.com/z-galaxy/zbus/issues/2043 (`crates/{zvariant,zbus_names,zvariant_derive}/RUSTSEC-2026-037*.md`).
  The three crates leave the graph (§2), so the three `deny.toml` ignores go.
  (`enumflags2` also leaves; its only entry, RUSTSEC-2023-0035, is patched since 0.7.7.)
* No entry for `ashpd`, `zbus`, `zbus_macros`, `zbus_utils`, `zruntime`, `zcheapstr`, `x11rb`,
  `x11rb-protocol`, `libloading`, `reis` in the DB. Nothing new is opened.
* zbus 6.6.0's changelog lists its own hardening fixes (stack overflow on a Variant string a peer
  sets, header field type checks, 64 MiB array limits; `CHANGELOG.md` §6.6.0 "Security") — these
  harden a client that parses replies and signals from the session bus, which we do.

## 9. Recommendation

| crate | take? | pin | why |
|---|---|---|---|
| ashpd | **take** (together with zbus) | `=0.14.3` | Only way to drop zbus 5 and the three ignored advisories; code changes are small and listed in §3. |
| zbus | **take** (together with ashpd) | `=6.6.0`, `default-features = false`, `["tokio"]` (optionally + `"service"` for the platform tests' `#[interface]`) | Must move with ashpd; mechanical port listed in §4 (≈ 10 files, all Linux-only). Removes 10 packages, adds 2. |
| x11rb | **defer** | stay `=0.13.2` | No fix we need; winit 0.30.13 and arboard 3.6.1 pin 0.13, so 0.14 only duplicates. Revisit with winit 0.31. |
| libloading | **defer** | stay `=0.8.9` | No fix we need; dlib/ash/khronos-egl/wgpu-hal 30 hold 0.8, so 0.9 only duplicates. |
| reis | n/a | — | Not a dependency. |

After the change: drop `deny.toml:37–45` (the three ignores), update the `zbus`, `ashpd` rows in
`docs/DEPENDENCIES.md` (MSRV 1.89, zbus 6 crate merge, `tracing` now off in zbus too) and run the
fake-bus tests (`dbus-daemon` needed) plus the live portal session (`--capture desktop`) on the VM.

## 10. Not verified

* **Nothing was compiled.** The port list in §3/§4 is read from the new sources and the upgrade
  guide; a `cargo check`/`clippy -D warnings` of `tornect-capture` and `tornect-platform` against
  ashpd 0.14.3 + zbus 6.6.0 is still owed (the build was held by another agent).
* The bitflags wire format against a live xdg-desktop-portal (GNOME) was reasoned from the derive
  source, not exercised.
* The exact ScreenCast property ashpd 0.14.2 renamed ("correct prop name") was not traced.
* Windows/macOS are unaffected (zbus, ashpd, x11rb, libloading are Linux-only in our manifests).

## 11. Outcome (2026-12-05, applied on the build VM)

Taken: `ashpd =0.14.3` + `zbus =6.6.0` (commit `7493329c`). Deferred: `x11rb` 0.14.0 and
`libloading` 0.9.1, for the reasons in §5 and §6. The lock changed exactly as the scratch resolve
of §2 predicted (one zbus, no `zvariant`/`zbus_names`/`zvariant_derive`/`zvariant_utils`/
`enumflags2`), and the three `deny.toml` ignores RUSTSEC-2026-0370/0371/0372 were deleted;
`cargo deny --offline --locked check` then ends `advisories ok, bans ok, licenses ok, sources ok`.
The xtask test that lists the ignores was updated with them.

The port matched §3 and §4 with two additions found while doing it: the fake portal's
`zvariant::OwnedFd` became `zbus::OwnedFd`, and `tornect-platform` names `futures::Stream`
(a new direct, Linux-only dependency on the workspace's `futures`, already in the tree) in place
of zbus's hidden `export::futures_core`. No `#[allow(deprecated)]` was needed; nothing names
`zbus::zvariant` any more.

Checks run: Linux `cargo clippy --workspace --all-targets -- -D warnings` and the Windows gnullvm
one clean; `cargo test --workspace -- wayland portal pipewire x11 polkit logind ipc notify clip`
passes (the fake-portal tests on a private `dbus-daemon`; since this update the fake portal also
records the `types` and `cursor_mode` options it receives, and the tests assert that they arrive as
plain `u` values, `SelectDevices` types 3, `SelectSources` types 1 and cursor_mode 2, and that
`Start`'s `devices` = 3 is read back as keyboard and pointer), and the `#[ignore]`d
`logind::tests::fake_bus::fake_bus_the_lookups_and_the_hint_through_a_real_bus` passes too. The X11
tests under Xvfb pass at 2304x768 (the size the RandR test asks for; at 1280x720 that one test
refuses the screen size by design). Not run: the live portal session (it needs a person at the
dialog) and the live polkit tests. One unrelated intermittent failure was seen:
`wayland::clip::tests::text_of_exactly_the_cap_crosses` (no zbus on its path; a fake portal and a
pipe) failed in 2 of 5 `cargo test -- wayland::` runs and passed in 18 direct runs of the test
binary: the test cancels `Clip::run` every 20 ms while a 256 KiB pipe read is under way, so on a
loaded machine the owner change can be consumed and its read dropped. Still open from §10: which ScreenCast property 0.14.2
renamed; the live GNOME portal run of the bitflags values.
