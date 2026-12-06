# Update check: Windows-facing and network crates (2026-12-05)

Track "windows" of the December dependency check (the user's request was "update builtin/bundled
tor if needed"; this track checks the Windows and network crates next to it). Nothing in the
tree was changed. The facts come from the crates.io API, the downloaded crate sources, the
upstream release pages, the RustSec database on disk, a scratch `cargo` resolution of copies of
every workspace manifest, and one compile probe. None of the probe or resolve work used the live
tree's build.

**The Tor update depends on none of these crates.** The Arti 0.49.0 scratch resolve
(`target/research-src/arti/resolve/Cargo.lock`, see `update-2026-12-arti.md`) has the same four
windows-sys copies as today (0.52.0, 0.59.0, 0.60.2, 0.61.2). Arti 0.49's new `fslock-guard 0.9.2`
asks for `windows-sys ^0.61` (https://crates.io/api/v1/crates/fslock-guard/0.9.2/dependencies).

## Sources

All fetched on 2026-12-05 with the client name `dependency-version-check/1.0`, at most one request per second.

- crates.io API `https://crates.io/api/v1/crates/<name>` and `/<name>/<version>/dependencies`
  for windows-sys, windows-link, netdev, keyring-core, linux-keyutils-keyring-store,
  windows-native-keyring-store, socket2, igd-next, crab_nat, quinn, quinn-proto, quinn-udp,
  and for the latest version of every crate that depends on windows-sys in our lock (mio, tokio,
  socket2, quinn-udp, rustix, netdev, windows-native-keyring-store, tempfile, errno, dirs-sys,
  zbus, polling, winit, arboard, ring, wgpu-hal, notify, rand_jitter, fslock-guard, uds_windows,
  winapi-util, anstyle-query, anstyle-wincon, nu-ansi-term, sysinfo, gpu-allocator).
- Crate sources, from `https://static.crates.io/crates/<name>/<name>-<version>.crate`, extracted under
  `target/research-src/windows/`: windows-sys 0.61.2 and 0.101.0 (`ws-*`), windows-link
  0.2.1 and 0.101.0 (`wl-*`), netdev 0.46.3 and 0.48.1 (`nd-*`), keyring-core 1.0.0 and 1.1.0 (`kc-*`).
- Release notes:
  https://github.com/microsoft/windows-rs/releases (release "101", 30 Nov),
  https://github.com/shellrow/netdev/releases (v0.47.0 25 Oct, v0.48.0 22 Nov, v0.48.1 28 Nov),
  https://github.com/open-source-cooperative/keyring-core/releases (v1.0.1 13 Oct, v1.1.0 20 Nov).
- RustSec: `~/.cargo/advisory-dbs/advisory-db-3157b0e258782691/`, HEAD
  `7720381ba9643c278c87f0a39c94c5e129d1522d` (2026-12-05T00:15:37+01:00).
- Our usage: a grep of `windows_sys::`, `netdev::`, `keyring_core`, `*_keyring_store` in `crates/` and `apps/`.
  The full list of the 341 windows-sys symbols we import, extracted by script, is in the comparison below.
- Scratch resolution: `target/research-src/windows/resolve/` (the live manifests and the live
  `Cargo.lock` with stub sources) and `target/research-src/windows/resolve-after/` (the same
  with the bumps applied, then `cargo update -w`).
- Compile probe: `target/research-src/windows/probe/v{0.101.0,0.61.2}/` (see §1.4).

## Summary table

| crate | locked / pinned | latest (date) | MSRV (latest) | yanked | RustSec | recommendation |
|---|---|---|---|---|---|---|
| windows-sys | =0.61.2 (2025-10-06) | 0.101.0 (2026-11-30) | 1.85 | none of ours (0.60.1 is yanked) | none | **defer** |
| netdev | =0.46.3 (2026-09-13) | 0.48.1 (2026-11-28) | none declared, edition 2024 (so ≥ 1.85) | none | none | **take** (before the Windows beta, so the beta tests it) |
| keyring-core | =1.0.0 (2026-04-21) | 1.1.0 (2026-11-20) | 1.85 | none | none | **take** (low risk, adds APIs only) |
| linux-keyutils-keyring-store | =1.0.0 | 1.0.0 (latest) | 1.85 | none | none | keep |
| windows-native-keyring-store | =1.1.0 (2026-05-24) | 1.1.0 (latest) | 1.88 | none | none | keep |
| socket2 | =0.6.5 (2026-07-13) | 0.6.5 (latest) | 1.70 | none | RUSTSEC-2020-0079 (patched ≥ 0.3.16), not open | keep |
| igd-next | =0.18.0 (2026-10-04) | 0.18.0 (latest) | 1.88.0 | none | none | keep |
| crab_nat | =0.8.1 (2026-07-06) | 0.8.1 (latest) | none declared | none | none | keep |
| quinn | =0.11.12 (2026-09-14) | 0.11.12 (latest) | 1.85 | none | RUSTSEC-2021-0035 (patched), not open | keep |
| quinn-proto | 0.11.19 (lock, 2026-09-30) | 0.11.19 (latest) | 1.85 | none | 12 advisories, newest patched at ≥ 0.11.19, **none open** | keep |
| quinn-udp | 0.5.16 (lock, 2026-09-30) | 0.5.16 is the newest 0.5.x; 0.6.3 is a semver-incompatible line | 1.85 | none | RUSTSEC-2026-0538 patched `>= 0.5.16, < 0.6.0`, **not open** | keep |

Our workspace `rust-version` is 1.95 (`Cargo.toml` line 24), so no MSRV here is a problem.

## 1. windows-sys 0.61.2 → 0.101.0

### 1.1 What the 0.101 line is

- crates.io: 0.101.0 was published on 2026-11-30 and is not yanked; `rust_version = "1.85"`, `edition = "2024"`
  (`ws-0.101.0/windows-sys-0.101.0/Cargo.toml`). Its only dependency is `windows-link ^0.101.0`. 0.61.2
  depended on `windows-link ^0.2.1` (https://crates.io/api/v1/crates/windows-sys/0.101.0/dependencies).
  No windows-sys 0.62 to 0.100 exists. windows-link has a 0.100.0 (2026-09-03) and a 0.101.0 (2026-11-30).
- windows-rs release "101" (30 Nov, https://github.com/microsoft/windows-rs/releases):
  "All crates now share the same version." "Both umbrella crates now require Rust 1.85."
  windows-sys: "Regenerated raw bindings with updated linking support and Rust 2024."
  windows-link: "Adds DLL imports by ordinal." No change is marked breaking. The one stated behaviour
  change, that `VARIANT`/`PROPVARIANT` no longer clear themselves on drop, is in the `windows` crate, which we don't use.
- **It keeps the same raw-binding style.** The readme still says "Raw Windows function declarations, constants, and
  ABI types. This crate does not add resource ownership, COM wrappers, or automatic error conversion."
  The feature list is identical: all 247 feature names match by name, and all 26 features we enable exist.
  The source is still 19 MB across the same namespace modules.
- **The `link!` macro changed** (`wl-0.101.0/windows-link-0.101.0/src/lib.rs` compared with `wl-0.2.1/.../src/lib.rs`):
  it now emits `unsafe extern $abi { pub fn $name(..) }` and **also a type alias of the same name**:
  ```rust
  #[allow(non_camel_case_types)]
  pub type $name = unsafe extern $abi fn($($params)*) $(-> $ret)?;
  ```
  It also gained an `ordinal(N)` form. Every imported function name therefore now lives in the
  type namespace too. I checked for collisions: no `type`/`struct`/`enum`/`trait`/`union`/`fn` in
  tornect-platform, tornect-input or tornect-capture has the name of a windows-sys symbol we import,
  and we have no glob imports from windows_sys.

### 1.2 Every symbol we use, compared old against new

The script lists every `use windows_sys::…` item in `crates/` and `apps/`: 341 symbols in 26 modules plus
`core::{BOOL, GUID, PWSTR}`. For each one it extracts the definition (`link!` line, `pub const`, `pub type`, `struct`/`union`
block with its attributes, `impl Default`) from both versions. It then compares them after removing whitespace and
literal type suffixes (0.101 writes `32u32` as `32`).

- **No path changed, and no function signature changed.** All 341 symbols are defined in the same module in both versions,
  and every function's parameter and return types are identical.
- **One type changed: `Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2`.** Its four `BOOLEAN` fields went
  from `bool` to `u8`. New form, copied from
  `ws-0.101.0/windows-sys-0.101.0/src/Windows/Win32/NetworkManagement/IpHelper/mod.rs`:
  ```rust
  #[repr(C)]
  #[cfg(all(feature = "Win32_NetworkManagement_Ndis", feature = "Win32_Networking_WinSock"))]
  #[derive(Clone, Copy)]
  pub struct MIB_IPFORWARD_ROW2 {
      pub InterfaceLuid: super::Ndis::NET_LUID_LH,
      pub InterfaceIndex: u32,
      pub DestinationPrefix: IP_ADDRESS_PREFIX,
      pub NextHop: super::super::Networking::WinSock::SOCKADDR_INET,
      pub SitePrefixLength: u8,
      pub ValidLifetime: u32,
      pub PreferredLifetime: u32,
      pub Metric: u32,
      pub Protocol: super::super::Networking::WinSock::NL_ROUTE_PROTOCOL,
      pub Loopback: u8,             // was bool
      pub AutoconfigureAddress: u8, // was bool
      pub Publish: u8,              // was bool
      pub Immortal: u8,             // was bool
      pub Age: u32,
      pub Origin: super::super::Networking::WinSock::NL_ROUTE_ORIGIN,
  }
  ```
  Our code: `crates/tornect-platform/src/route_windows.rs:12` (import), `:41`
  (`MIB_IPFORWARD_ROW2::default()`), `:52-66` (`GetBestRoute2(.., &mut route, ..)`, then reads only
  `route.NextHop.si_family` and `route.NextHop.Ipv4.sin_addr.S_un.S_addr`). We never read the four
  changed fields, so no code change is needed. The new type is also a small soundness gain: the OS
  writes a C `BOOLEAN` there, which a Rust `bool` cannot hold if it is ever anything but 0 or 1.
- **Gating only (no effect for us):** the following structs gained an extra `#[cfg(feature = "Win32_Foundation")]` or had `Win32_Foundation` added to their existing `cfg(all(..))`. We enable
  `Win32_Foundation`, so they stay available:
  `MONITORINFO`, `MONITORINFOEXW` (`tornect-capture/src/gdi.rs:40,167-185,498`), `CURSORINFO`
  (`gdi.rs:44,376`), `TOKEN_LINKED_TOKEN` (`tornect-platform/src/win.rs:27,284,294`), `CREDUI_INFOW`
  (`win.rs:20,683,782`), `SHELLEXECUTEINFOW` (`win.rs:44,584`; `win_helper.rs:55`),
  `BY_HANDLE_FILE_INFORMATION` (`win_helper.rs:29,452`), `OVERLAPPED` (`win_helper.rs:37,99,289`),
  `MSG` (`win_helper.rs:58,633`; `win_notify.rs:28,243`), `WNDCLASSEXW` (`win_notify.rs:29,137`),
  `NOTIFYICONDATAW` (`win_notify.rs:24,255`).
- **Literal spelling only (the same value):** `INVALID_HANDLE_VALUE` (`-1i32 as _` → `-1 as _`),
  `HKEY_CURRENT_USER`, `HKEY_LOCAL_MACHINE`, `DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2`,
  `IDI_APPLICATION` (`32512u32 as _` → `32512 as _`). An unsuffixed integer literal in a cast falls back to `i32`,
  so the pointer values are bit-identical. 223 more symbols differ only in whitespace or literal suffixes, and 101 are byte-identical.
- **Callback types:** I also diffed every definition in the 26 modules we use.
  `WNDPROC`, `HOOKPROC`, `MONITORENUMPROC` and `WINEVENTPROC` are unchanged. In those modules the
  changed definitions are ones we don't use: TCP_ESTATS/IP_ADAPTER_* structs (more `bool` → `u8`), `TRUSTEE_*`, etc.
- **Moved:** `NTSTATUS` and `RPC_STATUS` are now `windows_sys::core::{NTSTATUS, RPC_STATUS}`, and
  `NTSTATUS` is gone from `Win32::Foundation`. We use neither (grep for `NTSTATUS` returns nothing).

### 1.3 Copies of windows-sys in the graph (`cargo tree --target x86_64-pc-windows-msvc -e normal,build -i windows-sys@<v> --depth 1`)

Before (the live lock, copied to `resolve/`): **4 copies on the Windows target**:

- 0.52.0 ← winit 0.30.13
- 0.59.0 ← rand_jitter 0.6.1
- 0.60.2 ← arboard 3.6.1, notify 8.2.0
- 0.61.2 ← 16 dependents: anstyle-query, anstyle-wincon, dirs-sys, fslock-guard, mio, netdev, nu-ansi-term,
  quinn-udp, socket2, tempfile, tokio, winapi-util, windows-native-keyring-store, plus our
  tornect-capture, tornect-input and tornect-platform

The x86_64-pc-windows-gnullvm target has the same counts. The lock file also lists ring 0.17.14 → 0.52, rustix 0.38.44 → 0.59,
and rustix 1.1.6/errno/polling/zbus/uds_windows → 0.61. Those aren't built on the Windows target.
wgpu-hal 30.0.1, gpu-allocator 0.28.0 and sysinfo 0.38.4 use the `windows` crate 0.62.2, not windows-sys.

After pinning `=0.101.0` (`resolve-after/`, `cargo update -w`: "Adding windows-link v0.101.0, Adding
windows-sys v0.101.0"): **5 copies on the Windows target, plus a second windows-link**. 0.101.0 would be used
only by our three crates, and 0.61.2 keeps 13 dependents.

Which windows-sys the **latest** versions of the other crates accept (crates.io dependencies endpoint):

| crate (latest) | windows-sys requirement |
|---|---|
| mio 1.2.5 | `^0.61` |
| tokio 1.54.1 | `^0.61` |
| socket2 0.6.5 | `>=0.60, <0.62` |
| quinn-udp 0.5.16 / 0.6.3 | `>=0.52, <=0.61` |
| rustix 1.1.6 | `>=0.52, <0.62` |
| netdev 0.48.1 | `^0.61` |
| windows-native-keyring-store 1.1.0 | `^0.61.2` |
| winit 0.30.13 | `^0.52.0` |
| arboard 3.7.0 | `>=0.52.0, <0.62.0` |
| ring 0.17.14 | `^0.52` |
| tempfile 3.27.0, errno 0.3.15, uds_windows 1.2.1 | `<0.62` |
| winapi-util 0.1.11, nu-ansi-term 0.50.3 | `<=0.61` |
| notify 9.0.0, zbus 6.6.0, fslock-guard 0.9.2 | `^0.61` |
| rand_jitter 0.6.1 | `^0.59` |
| dirs-sys 0.5.0 | `>=0.59.0` |
| anstyle-query 1.1.6, anstyle-wincon 3.0.12 | `>=0.59, <0.102` |
| **polling 3.12.0 (2026-12-03)** | **`^0.101`** |
| wgpu-hal 31.0.1 | `windows ^0.62` (not windows-sys) |

So almost the whole tree is capped below 0.62. One side note: a broad `cargo update` in the
unchanged tree already adds windows-sys 0.101.0 and windows-link 0.101.0 to `Cargo.lock`, through polling 3.11.0 → 3.12.0
(`cargo update --dry-run` in `resolve/`). polling is not in the Windows-target graph (zbus is
Linux-only), so nothing would compile it.

### 1.4 Compile probe (import check, Windows target)

`target/research-src/windows/probe/v0.101.0/` is a standalone crate whose only dependency is
`windows-sys = "=0.101.0"`, with the same 26 features. Its `lib.rs` re-exports all 341 symbols we use,
reads `MIB_IPFORWARD_ROW2::Loopback` and uses `INVALID_HANDLE_VALUE` as a const. I ran
`cargo check --target x86_64-pc-windows-msvc` with its own `CARGO_TARGET_DIR`, outside the live tree. windows-sys and
windows-link have no build script or proc-macro, so nothing downloaded was executed.
Result: `Checking windows-link v0.101.0 / Checking windows-sys v0.101.0 / Checking probe-ws ... Finished`.
The same probe against `=0.61.2` (`probe/v0.61.2/`) also finishes. This proves that every name and path
resolves. It does **not** compile our crates, because that is not allowed in the live tree while another agent holds the build.

### 1.5 Recommendation: **defer**

- Benefit to us: almost none. No signature we call changed. The one type change touches fields
  we never read. The new features (ordinal imports, function type aliases) are things we don't need.
- Cost and risk: a fifth windows-sys copy and a second windows-link in the Windows build, more compile time
  and binary size, and every Win32 call site would get a re-link it can't be run-tested for here (Wine only).
  This would all land right before the Windows beta test.
- Revisit when tokio/mio/socket2/quinn-udp/windows-native-keyring-store move to 0.101. That would
  make our bump reduce the number of copies instead of adding one. When we do take it, the code needs no source change:
  only the pin in `Cargo.toml` line 215 changes, plus a `cargo check --target x86_64-pc-windows-msvc` / gnullvm of
  tornect-platform, tornect-input and tornect-capture, and the existing Windows runtime recipes.

## 2. netdev 0.46.3 → 0.48.1

- crates.io: 0.47.0 (2026-10-25), 0.48.0 (2026-11-22), 0.48.1 (2026-11-28). None is yanked, and no
  `rust_version` is declared. `edition = "2024"` (`nd-0.48.1/netdev-0.48.1/Cargo.toml:13`).
  The feature set is unchanged (`gateway`, `serde`, `android-extra`, `apple-system-configuration-extra`, `apple-wifi-extra`,
  `default = ["gateway", "apple-system-configuration-extra", "android-extra"]`, and `gateway = []`).
  The dependencies are the same except for new tvOS target entries, and it still uses `windows-sys ^0.61`.
  https://crates.io/api/v1/crates/netdev/0.48.1/dependencies
- Scratch resolve: `Updating netdev v0.46.3 -> v0.48.1`, with no package added or removed.
- **Our API surface is unchanged in 0.48.1** (checked in source):
  - `netdev::get_interfaces` (`src/lib.rs:33`) and `netdev::Interface` (`src/lib.rs:34`); `pub use ipnet` (`src/lib.rs:31`).
  - Fields of `Interface` (`src/interface/interface.rs`): `index: u32` (:24), `name: String` (:29),
    `friendly_name: Option<String>` (:34), `description: Option<String>` (:39), `if_type: InterfaceType` (:44),
    `ipv4: Vec<Ipv4Net>` (:53), `ipv6: Vec<Ipv6Net>` (:57), `ipv6_addr_flags: Vec<Ipv6AddrFlags>` (:65),
    `flags: u32` (:69), `gateway: Option<NetworkDevice>` (:114, `gateway` feature).
    Methods: `dummy()` (:140), `is_up` (:170), `is_loopback` (:174), `is_point_to_point` (:178), `is_running` (:199).
  - `Ipv6AddrFlags { deprecated, temporary, tentative, duplicated, permanent }`, all `bool`.
  - `InterfaceType` still has every variant we name (Bridge, Ethernet, Ethernet3Megabit, FastEthernetFx,
    FastEthernetT, GigabitEthernet, Loopback, PeerToPeerWireless, Ppp, ProprietaryVirtual, Tunnel, Unknown,
    UnknownWithValue, Wireless80211, Wwan, Wwanpp, Wwanpp2). The `types.rs` diff only adds illumos to a cfg.
  - `netdev::interface::flags::{IFF_UP, IFF_RUNNING, IFF_POINTOPOINT}`: unix still re-exports them from `libc`.
    On Windows, `IFF_UP` and `IFF_POINTOPOINT` are `u32` (`src/os/windows/flags.rs:5,8`).
  - The only API addition is `Interface::ip_addrs_with_prefix()`. Our call sites (`crates/tornect-net/src/local.rs:21-22,126-168,309-368,400-407,500`;
    `local/tests.rs:5-246,914-918`; `addr.rs:20`; `mem.rs:51`; `quic/tests.rs:10`) need no change.
- **Windows behaviour (the `gateway` feature is off there, per `crates/tornect-net/Cargo.toml:41-47`):**
  `src/os/windows/interface.rs` in 0.48.1:
  - `GetAdaptersAddresses` now goes into a `Vec<MaybeUninit<IP_ADAPTER_ADDRESSES_LH>>`, which is aligned for the
    struct. 0.46.3 used a `Vec<u8>` cast to the struct pointer.
  - Null `FriendlyName`/`Description` now become `None`. 0.46.3 called `from_wide_string` on them without a null check.
  - Adapters with a null `AdapterName` are skipped.
  - `index` falls back to `Ipv6IfIndex` when `IfIndex == 0` (IPv6-only adapters).
  - With the gateway feature off, flags are `0` instead of `GAA_FLAG_INCLUDE_GATEWAYS`.
  - `SendARP` and `get_local_ipaddr` stay behind `#[cfg(feature = "gateway")]` in both versions, so no
    packet is sent, and the comments in `crates/tornect-platform/src/route.rs:5-6` remain true. Their
    path citation `netdev-0.46.3/src/os/windows/interface.rs` would need its version updated.
  Release notes: v0.47.0 "Windows: API buffers were aligned and false default interfaces are avoided";
  v0.48.0 "Windows: missing adapter names are handled safely, and the IPv6 interface index is used when the IPv4 index is unavailable"
  (https://github.com/shellrow/netdev/releases).
- **Linux and macOS behaviour (`gateway` on):** the netlink code was rewritten (`src/os/linux/netlink.rs`: 242
  changed lines; new `netlink_data.rs`; it detects interrupted dumps and uses 64-bit counters). Default-interface and gateway selection
  changed (split-VPN handling, and an error when only destination-specific routes exist). On Darwin, `route.rs` changed 387 lines (inactive, reject and blackhole routes are
  excluded), and v0.48.1 adds "macOS: interfaces are returned instead of crashing when file descriptors run out".
  This changes how `iface.gateway` is filled, which `local.rs:361-363` reads.
- Upstream CI (`.github/workflows/ci.yml:19,30-32` in the crate) runs `cargo test`, `--all-features` and
  `--no-default-features` on ubuntu, macos and windows. I did not look at the actual run results.
- `build.rs` only emits `framework=SystemConfiguration` for macOS (previously for macOS and iOS).
- **Recommendation: take 0.48.1.** The Windows changes fix memory-safety and robustness problems in exactly
  the enumeration path we run (gateway off). It is better for the beta test to exercise the fixed code than for
  testers to hit a null-name crash in 0.46.3. The API we use is unchanged, so this is a pin change only.
  The Linux side can be verified here: `cargo test -p tornect-net`, plus a live `connect` that prints candidates and gateway.
  For Windows: `cargo check --target x86_64-pc-windows-msvc` and gnullvm, an optional Wine smoke run of the interface listing
  (Wine implements `GetAdaptersAddresses`), and a NEEDS-DEVICE(windows) row. macOS: NEEDS-DEVICE(macos) for the gateway read.

## 3. keyring-core 1.0.0 → 1.1.0, and its stores

- keyring-core 1.0.1 (2026-10-13): "This release has no functional changes" (tests only).
  1.1.0 (2026-11-20): "add named stores and store-specific entry creation"
  (https://github.com/open-source-cooperative/keyring-core/releases). `rust_version 1.85`; dependency
  `dashmap ^6.2` (was ^6.1), optional and only for the `sample` feature, which we don't enable.
- Source diff (`kc-1.0.0` compared with `kc-1.1.0`): it is additive. It adds `add_named_store`, `drop_named_store`, `get_named_store`,
  `Entry::new_in_store`, `new_in_named_store`, `new_in_store_with_modifiers`,
  `new_in_named_store_with_modifiers`, `search_in_store` and `search_in_named_store`. Internally the default store is now
  entry `"default"` of a `HashMap` (`NAMED_STORES`), which only matters for `set_default_store`/`get_default_store`, and we call
  neither. `api.rs`, `error.rs` and `mock.rs` changed only in docs and moved tests.
- What we use, which is unchanged: `CredentialStore::build(service, user, Option<&HashMap<&str,&str>>)`, `persistence()`,
  `CredentialPersistence::UntilDelete`, `Entry`, `Error::{NoStorageAccess, NoEntry}`, `mock::Store::new()`,
  `as_any().downcast_ref::<linux_keyutils_keyring_store::Cred>()`
  (`crates/tornect-core/src/unattended/keyring.rs:18,93,101,107-121`; `credentials.rs:669,731-785`).
- Versions that work together: linux-keyutils-keyring-store 1.0.0 needs `keyring-core ^1`, and windows-native-keyring-store 1.1.0
  needs `keyring-core ^1` and `windows-sys ^0.61.2`. Both are the latest versions. Scratch resolve:
  `Updating keyring-core v1.0.0 -> v1.1.0`, and `cargo tree -i keyring-core` shows one copy shared by
  tornect-core and windows-native-keyring-store.
- **Recommendation: take 1.1.0** (`Cargo.toml` line 125, `=1.1.0`). The code is platform-neutral, our use of it is
  unchanged, and the tornect-core keyring tests (mock and keyutils) cover it here. Keep the two stores where they are.
  windows-native-keyring-store 1.1.0 is also what keeps windows-sys 0.61 in the graph.

## 4. socket2, igd-next, crab_nat, quinn / quinn-proto / quinn-udp

These are all at their latest versions (crates.io, 2026-12-05). quinn 0.11.12 needs `quinn-proto ^0.11.18`, `quinn-udp ^0.5`, `socket2 >=0.5, <0.7`
and `rustls ^0.23.5`. quinn-udp 0.6.x is a separate line that quinn 0.11 does not accept, and 0.5.16 is the
newest 0.5.x. igd-next 0.18.0 needs `hyper ^1`, `tokio ^1`. crab_nat 0.8.1 needs `tokio ^1.52.3`. None is yanked.

RustSec (on-disk DB at the commit above):

- quinn-proto 0.11.19 is outside every affected range. The newest are RUSTSEC-2026-0523 and -0524, both
  patched `>= 0.11.19`. RUSTSEC-2026-0338/-0340/-0343 are patched at ≥ 0.11.18, -0339/-0341/-0342 at ≥ 0.11.17,
  -0185 at ≥ 0.11.15, -0037 at ≥ 0.11.14, 2024-0373 at ≥ 0.11.7, and 2023-0063 at ≥ 0.10.5.
- quinn-udp 0.5.16: RUSTSEC-2026-0538 is patched `>= 0.5.16, < 0.6.0` or `>= 0.6.3`. Not open.
- quinn 0.11.12: only RUSTSEC-2021-0035, patched long ago. socket2 0.6.5: only RUSTSEC-2020-0079, patched ≥ 0.3.16.
- No advisory directory exists for windows-sys, windows-link, netdev, keyring-core,
  linux-keyutils(-keyring-store), windows-native-keyring-store, igd-next or crab_nat. 15 files carry a `package =` field for these
  crates, and all of them are listed above.

**Recommendation: keep all of them.** There is nothing newer and no open advisory.

## 5. What I could NOT verify

- I did not compile our own crates against windows-sys 0.101.0 or netdev 0.48.1 (the live tree's build is held by another agent).
  The windows-sys probe proves only that every imported name and path resolves on x86_64-pc-windows-msvc.
  For netdev, I did not compile or run 0.48.1 at all here, because its `build.rs` would execute downloaded code. The "API unchanged" claim comes from reading the source.
- I did not run anything on Windows or macOS, or in Wine. netdev's Windows enumeration and macOS gateway changes are NEEDS-DEVICE.
- I did not look at upstream CI run results for netdev, only its workflow file.
- The windows-rs release page gives no reason for the jump from 0.61 to 0.101 beyond "All crates now share the same version".
- I did not update `docs/DEPENDENCIES.md`, because this task allows editing only this note. The rows for netdev and keyring-core need
  their versions and verified-on dates changed when the bumps land.
