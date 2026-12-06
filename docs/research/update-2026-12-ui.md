# UI stack update check — 2026-12-05

Track "ui" of the December dependency review: egui / egui-winit / egui-wgpu, wgpu,
winit, pollster, qrcode, arboard, png. Everything below was read from crates.io, the
published `.crate` files (extracted under `target/research-src/ui/src/`), the upstream
changelogs and issue trackers, and the RustSec database on disk. Nothing was compiled.
The only resolution runs were in scratch copies of the manifests
(`target/research-src/ui/resolve*`). The live tree was not built and its manifests
were not touched.

> Scope note: this run was started by the request "update builtin/bundled tor if
> needed". None of these crates touch Tor (Arti, lyrebird). This note is input for a
> later UI decision. It does not belong to the Tor update.

## 1. Versions and recommendation per crate

| crate | pinned now | latest (date) | target | take? | why |
|---|---|---|---|---|---|
| `egui` | =0.36.2 (2026-09-08) | 0.38.0 (2026-12-01) | stay 0.36.2 for now; 0.38.x in a UI milestone | **defer** | 0.38.0 is 4 days old. Compile breaks in ~12 files (§3), changes to clipboard behaviour (§4), an open DX12/FXC startup regression and a +60 % text-tessellation regression (§6) |
| `egui-winit` | =0.36.2 | 0.38.0 (2026-12-01) | with egui | **defer** | locked to egui's version; 0.38 forces `arboard/wayland-data-control` (§4) |
| `egui-wgpu` | =0.36.2 | 0.38.0 (2026-12-01) | with egui | **defer** | locked to egui's version; still `wgpu ^30.0` |
| `wgpu` | =30.0.1 (2026-08-22) | 31.0.1 (2026-12-05); 30.x latest 30.0.2 (2026-11-12) | **=30.0.2** | **take** | patch release; fixes a use-after-free of a mapped buffer on device loss and a texture-ID leak on failed acquire; no API change in the `wgpu` crate. 31.x cannot be used: egui-wgpu 0.38.0 requires `wgpu ^30.0` |
| `wgpu-core`, `wgpu-hal`, `wgpu-types`, `naga`, `wgpu-core-deps-*` (lockfile only) | 30.0.1 | 30.0.2 (2026-11-12) | 30.0.2 | **take** | the 30.0.2 fixes are in wgpu-core. `cargo update -p wgpu` alone leaves them at 30.0.1 (seen in the scratch resolve), so update them explicitly |
| `winit` | =0.30.13 (2026-03-02) | 0.30.13 (0.31.0-beta.4, 2026-10-24) | stay | n/a | egui-winit 0.36.2 and 0.38.0 both require `winit ^0.30.13`; 0.31 has only betas |
| `pollster` | =1.0.1 (2026-07-10) | 1.0.3 (2026-11-18) | =1.0.3 | **take** (low value) | 1.0.2 fixes a deadlock when `block_on` re-enters; 1.0.3 is a speed-up. No API change. `block_on` was rewritten with new `unsafe` (see §5) |
| `qrcode` | =0.14.1 (2024-07-05) | 0.15.0 (2026-11-19) | =0.15.0 | **take** | the 5 symbols we call are unchanged. With `default-features = false` the crate is now `no_std` + `alloc` (new `std` feature); we use nothing that `std` gates |
| `arboard` | =3.6.1 (2025-08-23) | 3.7.0 (2026-10-15) | =3.7.0 | **take** (on its own, with egui 0.36.2) | additive only. egui-winit 0.36.2 requires `arboard ^3.6`, so 3.7.0 satisfies it. One arboard either way |
| `png` | =0.18.1 (2026-02-14) | 0.18.1 | stay | n/a | already latest |
| `accesskit` (lockfile, via egui) | 0.24.1 | 0.25.2 (2026-10-25) | only with egui 0.38 | follows egui | see §3.9 |

No version in the table is yanked (crates.io `versions[].yanked` = false for every row).

**Overall: take-partially.** Take wgpu 30.0.2 (with the whole wgpu-core family at
30.0.2), pollster 1.0.3, qrcode 0.15.0 and arboard 3.7.0 now. Defer
egui/egui-winit/egui-wgpu 0.38 to a dedicated UI task, ideally after a 0.38.x patch
release. The patch-only set resolves cleanly in a scratch copy
(`target/research-src/ui/resolve-patch/`). It adds no new packages, and wl-clipboard-rs
is absent.

Sources: `https://crates.io/api/v1/crates/{egui,egui-winit,egui-wgpu,wgpu,winit,pollster,qrcode,arboard,png,epaint_default_fonts,wgpu-core,wgpu-hal,wgpu-types,naga,wgpu-core-deps-windows-linux-android}`;
`https://crates.io/api/v1/crates/egui-wgpu/0.38.0/dependencies` (wgpu `^30.0`, features `std, wgsl, web`; winit `^0.30.13`);
`https://crates.io/api/v1/crates/egui-winit/0.38.0/dependencies` (winit `^0.30.13`, arboard `^3.7` with `image-data`);
`https://crates.io/api/v1/crates/egui-winit/0.36.2/dependencies` (arboard `^3.6`).

## 2. MSRV

| crate | `rust-version` |
|---|---|
| egui / egui-winit / egui-wgpu / epaint / emath / ecolor / epaint_default_fonts 0.38.0 | 1.95 (unchanged from 0.36.2) |
| wgpu 30.0.2 / 31.0.1 | 1.87.0 |
| accesskit 0.25.2 | 1.87 |
| fearless_simd 1.3.0, vello_cpu/vello_common 0.4.0, glifo 0.5.0 (epaint 0.38 deps) | 1.89 |
| qrcode 0.15.0 | 1.85.0 (edition 2024) |
| arboard 3.7.0 | 1.71.0 |
| pollster 1.0.3 | 1.69 |

The workspace declares `rust-version = "1.95"` (`Cargo.toml:24`; CLAUDE.md's "1.90" is
stale) and the VM has 1.96, so every target fits. Cargo's resolver reported "Locking …
to latest Rust 1.95 compatible versions".

## 3. Breaking changes that touch our code (egui 0.36.2 → 0.38.0)

Method: the upstream changelogs (`CHANGELOG.md`, `crates/egui-wgpu/CHANGELOG.md`,
`crates/egui-winit/CHANGELOG.md`, `crates/epaint/CHANGELOG.md` at
https://github.com/emilk/egui), plus a mechanical diff of every `pub fn` signature,
public struct field and enum variant of egui/epaint/emath/egui-winit/egui-wgpu between
0.36.2 and 0.38.0 (`target/research-src/ui/sig/`). Every symbol that changed was then
grepped in `apps/tornect/src/ui`. Several breaks below are **not** in the changelogs
(`code_bg_color`, `From<&str> for Id`, `State::offset`).

Our build runs clippy with `-D warnings`, so a deprecation is a build break too.

### 3.1 Hard compile errors

| # | change (release) | our code | new API (copied from 0.38.0 source) |
|---|---|---|---|
| 1 | `Visuals::code_bg_color` removed; replaced by `Visuals::code: CodeVisuals` (0.38, "Make inline code prettier") | `apps/tornect/src/ui/theme.rs:357` `v.code_bg_color = t.surface_raised;` | `egui-0.38.0/src/style/visuals.rs:92` `pub code: CodeVisuals,`; `style/text_style.rs:177-190` `pub struct CodeVisuals { pub bg_color: Color32, pub stroke: Stroke, pub text_color: Option<Color32>, pub corner_radius: CornerRadius, … }` → `v.code.bg_color = …` |
| 2 | `impl From<&'static str> for Id` and `impl From<String> for Id` removed (0.37; present at `egui-0.36.2/src/id.rs:143,150`, absent in 0.37.0 and 0.38.0) | `apps/tornect/src/ui/view.rs:1177` `.id(PASSWORD_FIELD.into())` | `TextEdit<'t>::id(mut self, id: Id) -> Self` → `.id(egui::Id::unique(PASSWORD_FIELD))` |
| 3 | `scroll_area::State::offset` field made private (0.37) | `apps/tornect/src/ui/pages/viewer.rs:1621` `scrolled.state.offset` | `egui-0.38.0/src/containers/scroll_area.rs:121` `pub fn clamped_offset(&self) -> Vec2`, `:134` `pub fn unclamped_offset(&self) -> Vec2` ("where the content is actually drawn", it can overshoot while rubber-banding). The picture placement wants `unclamped_offset()` if it must follow the drawn content |
| 4 | `Event::MouseWheel` gained `source: MouseWheelSource` (0.37, #8665) | `apps/tornect/src/ui/pages/mod.rs:720-725` (test helper, struct literal) | `data/input/event.rs:171-197` `MouseWheel { unit, delta, phase, source: MouseWheelSource, modifiers }`; variants `Unknown, Wheel, Trackpad, Momentum` → add `source: egui::MouseWheelSource::Unknown` |
| 5 | `WidgetType` is now a deprecated alias of `accesskit::Role` (0.37, #8555); renamed variants no longer exist | `WidgetType::TextEdit` ×7: `view.rs:1183`, `pages/address_book.rs:232,680,778,911,921`, `pages/settings/wizard.rs:1156`; `WidgetType::Checkbox` ×3: `widgets.rs:311`, `pages/viewer.rs:2319,2347`; `WidgetType::SelectableLabel` ×3: `widgets.rs:357,410`, `pages/address_book.rs:367` | `lib.rs:666` `pub type WidgetType = Role;` with the table: `TextEdit → Role::TextInput`, `SelectableLabel → Role::Button`, (`Checkbox` → `Role::CheckBox`, accesskit's spelling). `WidgetInfo::labeled(role: Role, enabled: bool, label: impl ToString) -> Self`, `WidgetInfo::selected(role: Role, enabled: bool, selected: bool, label: impl ToString) -> Self`. 0.36.2 already mapped these to the same accesskit roles (`egui-0.36.2/src/response.rs:936-943`), so the a11y tree is unchanged by this rename |

### 3.2 Deprecations (errors under `-D warnings`)

| change | our code | replacement |
|---|---|---|
| `Id::new` deprecated (0.37, #8534) | 28 calls: `theme.rs:435`; `view.rs:799,1059,1394,1690`; `view/strip.rs:381`; `pages/gallery.rs:21`; `pages/home.rs:157`; `pages/mod.rs:164,166,176,183,538,2286`; `pages/viewer.rs:1566,1677,1806,2018,2067,2091,2131,2230`; `pages/viewer/panels.rs:207,306`; `pages/settings/wizard.rs:1150,2942,3429,3455` | `pub fn unique(source: impl core::hash::Hash + core::fmt::Debug) -> Self` (`id.rs:91`). 0.38's `Id::new` is literally `Self::unique(source)`, and both hash with `ahash::RandomState::with_seeds(1, 2, 3, 4)`, as 0.36.2's `Id::new` did (`egui-0.36.2/src/id.rs:68`), so every ID stays bit-identical |
| `WidgetType` alias deprecated | the 23 uses above, plus the imports at `widgets.rs:10` and `pages/address_book.rs:8`, and `pages/viewer.rs:1519,1612,1942,1993,2375`, `widgets.rs:126,274,569` (Button/Label/Image keep their names in `Role`) | `egui::Role::{Button, Label, Image, CheckBox, TextInput}` |

Checked and **not used** by us (no action): `Ui::id` → `Ui::scope_id`, `UiBuilder::id`
→ `scope_id`, `AtomLayout*` → `WidgetAtom*`, `ScrollArea State::offset()` (method),
`TextEdit::horizontal_align/vertical_align`, `Visuals::striped`, `global_theme_preference_switch`,
`Style::compact_menu_style` (removed), `Options::dark_style/light_style` (removed),
`ViewportCommand::Screenshot` (now a callback), `Event::Screenshot` (removed),
`ColorImage` internals (private in 0.38; we never build a `ColorImage`), `ComboBox`,
`CollapsingHeader`, `Ui::collapsing`, `Memory::area_rect`, `Slider::prefix/suffix`.

### 3.3 The manual winit loop, egui_winit::State, clipboard calls — unchanged signatures

`egui-winit-0.38.0/src/lib.rs`:
`State::new(egui_ctx: egui::Context, viewport_id: ViewportId, display_target: &dyn HasDisplayHandle, native_pixels_per_point: Option<f32>, theme: Option<winit::window::Theme>, max_texture_side: Option<usize>) -> Self` (l.155);
`on_window_event` (l.354), `take_egui_input(&mut self, window: &Window) -> egui::RawInput` (l.323),
`handle_platform_output` (l.1207), `clipboard_text(&mut self) -> Option<String>` (l.245),
`set_clipboard_text(&mut self, text: String)` (l.256): all identical to 0.36.2. Our uses:
`app.rs:409-416, 434, 449-452, 478-490`.
`egui_winit::clipboard::Clipboard::new` became `unsafe fn` (0.37, #7826), but we never call
it: `State::new` wraps it.

New and optional: `State::set_clipboard_shortcuts(&mut self, enabled: bool)` (l.290)
turns off egui-winit's Ctrl+X/C/V → Cut/Copy/Paste translation. It may be useful for the
stream window.

### 3.4 egui-wgpu Painter / Renderer / setup — unchanged on our paths

From `egui-wgpu-0.38.0/src/winit.rs`, `renderer.rs`, `setup.rs`:
`Painter::new(context: Context, config: WgpuConfiguration, support_transparent_backbuffer: bool, options: RendererOptions) -> Self` (async, l.91);
`set_window(&mut self, viewport_id, window: Option<Arc<winit::window::Window>>) -> Result<(), WgpuError>` (l.334);
`on_window_resized(&mut self, viewport_id, width_in_pixels: NonZeroU32, height_in_pixels: NonZeroU32)` (l.568);
`max_texture_side(&self) -> Option<usize>` (l.458);
`render_state(&self) -> Option<RenderState>` (l.118);
`Renderer::new(device: &wgpu::Device, output_color_format: wgpu::TextureFormat, options: RendererOptions) -> Self` (l.278);
`register_native_texture(&mut self, device, texture: &wgpu::TextureView, texture_filter: wgpu::FilterMode) -> epaint::TextureId` (l.870);
`update_egui_texture_from_wgpu_texture(&mut self, device, texture: &wgpu::TextureView, texture_filter: wgpu::FilterMode, id: epaint::TextureId)` (l.891);
`WgpuSetupCreateNew::from_display_handle(display_handle: impl EguiDisplayHandle) -> Self`, `pub instance_descriptor: wgpu::InstanceDescriptor` (setup.rs l.221, 182);
`WgpuSetupExisting { instance, adapter, device, queue }` (setup.rs l.326).
Our uses: `app.rs:17-19, 331-344, 397-416, 442, 455-463, 1140-1155, 1519-1527`;
`stream.rs:329-382, 1678-1682`.

One signature changed: `paint_and_update_textures(…, capture_data: Vec<egui::ScreenshotCallback>, window: &Arc<winit::window::Window>) -> f32` (was `Vec<UserData>`). We pass `Vec::new()` (`app.rs:461`), so type inference absorbs it.
Removed: `RenderState::surface_config` (pub field) and `Painter::handle_screenshots`. We use neither.
The transparent-surface alpha-mode choice moved into `Painter::alpha_mode` (`winit.rs:210-230`) with the same logic (PreMultiplied, else PostMultiplied, else Auto), so the indicator's see-through window behaves as before.
egui-wgpu's feature table is unchanged (`winit`, `wayland`, `x11`).

### 3.5 Video-frame texture upload, wgpu instance/adapter/device/surface

`wgpu` 30.0.1 → 30.0.2 changes only `src/lib.rs` (drops `#![recursion_limit = "256"]`)
and `src/backend/webgpu.rs`; no public signature changed (`diff -r` of both `src/`).
Our `queue.write_texture`, `InstanceDescriptor::new_without_display_handle`,
`request_adapter`, `request_device`, `Dx12BackendOptions { shader_compiler: Dx12Compiler::Fxc, .. }`
(`app.rs:331-336`, `stream.rs:356-382, 1732-1763`) are untouched.
wgpu 31 (not reachable now) removes the `parking_lot` feature, which our
`Cargo.toml:181` names. Drop it when egui-wgpu moves to 31 (egui issue #9017, opened
2026-12-05).

### 3.6 Fonts and FontDefinitions — **a silent change that needs a Cargo feature**

* `default_fonts` is no longer a default feature of egui (0.37, #8583;
  `egui-0.38.0/Cargo.toml.orig` `default = []`). Our `egui = "=0.36.2"` relies on the
  default. Under 0.38 `FontDefinitions::default()` would be `Self::empty()`
  (`epaint-0.38.0/src/text/font_definitions.rs:111-117`). Then our
  `theme::font_definitions()` (`theme.rs:268-312`) would chain Manrope/JetBrains Mono
  behind *nothing*, and every pass before our fonts are installed (`theme.rs:14-19`)
  would have no fonts at all. **Must pin `egui = { version = "=0.38.0", features = ["default_fonts"] }`.**
* Even with `default_fonts`, Noto Emoji and emoji-icon-font are now behind the new
  `monochrome_emoji_fonts` feature (`epaint_default_fonts-0.38.0/src/lib.rs`;
  `font_definitions.rs:146-171`). Without it the fallback tail is only `egui-icons`, a
  5-glyph subset of emoji-icon-font. Our own symbols are safe: "✓"/"✕" are drawn in
  JetBrains Mono (`pages/home.rs:1189`, `pages/viewer.rs:2041`), which has U+2713 and
  U+2715 (cmap checked). Manrope, Ubuntu-Light and Hack lack them. Peer-supplied text
  (device names) with emoji would render as tofu. To keep today's coverage, add
  `"monochrome_emoji_fonts"` too.
* `Context::fonts<R>(&self, reader: impl FnOnce(&FontsView<'_>) -> R) -> R`,
  `fonts_mut`, `FontsView::definitions(&self) -> &FontDefinitions`,
  `FontsView::has_glyph(&mut self, font_id: &FontId, c: char) -> bool`,
  `Painter::layout_no_wrap(&self, text: String, font_id: FontId, color: Color32) -> Arc<Galley>`,
  `FontData::from_static`, `FontDefinitions { font_data: BTreeMap<String, Arc<FontData>>, families }`:
  unchanged. Our uses are `theme.rs:316,594`, `icons.rs:146`, `widgets.rs:112,270,331`.
  `Galley.rows: Vec<PlacedRow>`, `PlacedRow.row: Arc<Row>`, `Row.glyphs`, `Glyph.chr`
  (`indicator.rs:675`) are unchanged.

### 3.7 epaint_default_fonts and its licences (deny.toml exception)

* `license = "(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0"`: unchanged
  (`epaint_default_fonts-0.38.0/Cargo.toml.orig:9`). The `deny.toml:139` exception
  (`OFL-1.1`, `Ubuntu-font-1.0` for this crate) stays valid.
* Every 0.36.2 font and licence file is byte-identical in 0.38.0 (sha256, e.g.
  `UFL.txt` `2f0015108d…f9002`, which matches `packaging/licenses/SOURCES.md:23`).
* New file: `fonts/egui-icons.ttf` (3.5 kB subset of emoji-icon-font, MIT, per
  `fonts/egui-icons.txt`). It is compiled in whenever `default_fonts` is on.
  `xtask/src/licences.rs:96-104` already ships `emoji-icon-font-mit-license.txt`, which
  covers it. If `monochrome_emoji_fonts` is **not** enabled, the text at
  `xtask/src/licences.rs:97-99` (it names Noto Emoji) overclaims and should be edited.

### 3.8 Input events and physical keys

* `egui::Key` gains 30 variants (0.37, #8373: `CapsLock, NumLock, ScrollLock, PrintScreen,
  Pause, Menu, Fn, Help, Power, Sleep, Eject, Clear, AudioVolume*, Media*, Browser*,
  LaunchApp1/2, LaunchMail`). All our matches over `egui::Key` / `egui::Event` /
  `egui::Shape` / `egui::OutputCommand` have `_ =>` arms (`view.rs:941-949`,
  `indicator.rs:477-483,670-680`, `pages/mod.rs:4203-4206`, `pages/settings/wizard.rs:2186`),
  so nothing breaks. Behaviour: egui-winit now names these keys, where before it dropped
  them. The stream window reads `WindowEvent::KeyboardInput` itself before egui
  (`app.rs:1-9`), so injection is unaffected. Re-check anything that inspects
  `Event::Key` in the main window.
* New events `Event::PasteImage(Arc<ColorImage>)` and `Event::MiddleClickPaste { pos, text }`.
  New output command `OutputCommand::TextSelectionSettled(String)`. See §4.
* On Windows, egui-winit 0.38 now filters IME-processed key presses/releases
  (`lib.rs:670-720`, winit issue #4508). Only egui's own events are affected.

### 3.9 Widgets and the accessibility tree (pages/, widgets.rs, the view tests)

* Unchanged and used: `Panel::top/left/bottom(id_salt: impl AsIdSalt)` (was
  `impl Into<Id>`; our string salts compile; `view.rs:681,748`, `pages/viewer.rs:1456`),
  `CentralPanel::default()/no_frame()`, `Grid::new(id_salt: impl AsIdSalt)`,
  `.striped(self, bool)`, `.spacing(self, impl Into<Vec2>)` (`pages/sessions.rs:164-167`,
  `pages/viewer.rs:2241`), `ScrollArea::id_salt`, `TextEdit::hint_text(impl IntoAtoms<'static>)`,
  `TextEdit::password`, `TextEditState::load/store/clear_undoer`,
  `Popup::is_any_open(ctx)`, `Tooltip::for_enabled(&Response)`, `Slider::new`,
  `Context::run_ui`, `tessellate`, `set_style_of`, `set_theme`, `options_mut`
  (`zoom_with_keyboard`, `quit_shortcuts`), `ScrollStyle::solid()`, the `Visuals`
  fields `theme.rs:345-393` sets (except `code_bg_color`, §3.1), and `WidgetVisuals`'s
  six fields (`theme.rs:364-371`).
* `TextEditOutput.response` is now `WidgetAtomResponse` (was `AtomLayoutResponse`).
  Both `Deref` to `Response`, and we don't name the type.
* accesskit 0.24.1 → 0.25.2 (pulled by egui 0.38): `Node::bounds`, `Role`, `Toggled`,
  `TreeUpdate { nodes, tree, tree_id, focus }` are unchanged for our test helpers
  (`view.rs:2511-2576, 4573-4672, 5201-5430`; `pages/viewer.rs:4138`;
  `pages/viewer/panels.rs:755`). 0.25.2 also stops disclosing the content of password
  inputs (accesskit CHANGELOG, #841), which is a plus for `view.rs:1173-1183`.
* **Expected test churn (behavioural, not compile):** default `Spacing` changed
  (`interact_size` 40×18 → 40×20, `item_spacing` 8×3 → 8×4, `button_padding` 4×1 → 8×2).
  We override `item_spacing` and `button_padding` (`theme.rs:414-415`) but **not**
  `interact_size`. Also: `Grid` striped by default with `TableStyle::cell_margin`
  padding (0.38, #8987/#8981); single-line `TextEdit` text vertically centred and
  pixel-snapped (#8993, #9000); invisible widgets dropped from the a11y tree (#8621);
  `Ui`/`Area`/`Popup`/`Tooltip` named in the a11y tree (#8607); larger default corner
  radius (#8617, we override `corner_radius` on all widget states). The geometry and
  a11y-node assertions in `view.rs`/`pages/*` tests should be expected to move. How
  many will fail is **unknown without running them**.

### 3.10 The indicator / second window

The indicator and block windows build their own `WindowAttributes` (`indicator.rs:42-43,
288-298`). egui-winit's `create_winit_window_attributes` is not used, so the Windows
undecorated-shadow problem (egui #8750, open, since 0.35) does not reach us. The new
DWM code `refresh_windows_non_client_activation` runs only from
`process_viewport_command` (`egui-winit-0.38.0/src/lib.rs:2151`), which we don't call.
Each window still creates its own egui-wgpu `Renderer`, which matters for §6.

## 4. Clipboard: behaviour changes that need a security/platform look before 0.38

1. **arboard's Wayland data-control backend gets switched on.** egui-winit 0.38's
   `wayland` feature is now `["winit/wayland", "bytemuck", "arboard?/wayland-data-control"]`
   (`egui-winit-0.38.0/Cargo.toml.orig`). Cargo unifies features, so **tornect-input's
   arboard** gets it as well. In arboard 3.7.0, `Clipboard::new()` then prefers Wayland
   whenever `WAYLAND_DISPLAY` is set (`src/platform/linux/mod.rs:132-149`) and falls back
   to X11 only if that fails. `crates/tornect-input/src/clipboard/x11.rs` relies on
   arboard being an X11 client: it sets the text through arboard and watches and
   releases the X11 selection through its own x11rb connection (`x11.rs:31-39, 108-122,
   379-412`). `arboard_link` opens only when `XDG_SESSION_TYPE=x11`
   (`clipboard/mod.rs:349-364`). An X11 session normally has no `WAYLAND_DISPLAY`, but
   the ignored Xvfb tests (`x11.rs:628,724,784`) run on this Wayland VM would go through
   data-control. The scratch resolve also adds `wl-clipboard-rs 0.9.5`, `os_pipe`,
   `tree_magic_mini 3.2.2` (MIT; its GPL `with-gpl-data` feature stays off), `petgraph
   0.8.3`, `fixedbitset`, and `nom 8` next to nom 7 (Linux only). All their licences are
   in `deny.toml`'s allow list. No new system library is needed (`wayland-backend` is
   already `client_system` + `dlopen`).
2. **egui-winit falls back to arboard on Wayland** when smithay-clipboard finds no text
   (0.37, #8624). With data-control on, `clipboard_text()` / `clipboard_image()` can then
   read the clipboard through the data-control protocol (`egui-winit-0.38.0/src/clipboard.rs:64-170`).
   `clipboard_image()` is new in 0.37.
3. **PRIMARY selection (0.37, #8428).** Every middle-button press reads PRIMARY
   (`lib.rs:899-908`) and becomes `Event::MiddleClickPaste`. A mutable `TextEdit` under
   the pointer inserts it (`text_edit/builder.rs:914-935`). Text selected in a
   **non-password** `TextEdit` or a selectable label is exported to PRIMARY through
   `OutputCommand::TextSelectionSettled` (`builder.rs:1097-1107`, `label_text_selection.rs:328`,
   egui-winit `lib.rs:1257`). Password fields are excluded (`if !password`). Any field
   that holds a secret without `.password(true)` would now leak into PRIMARY on
   selection. The security review must check that, plus any middle-click in the stream
   window that reaches `State::on_window_event`.
4. **Paste of images** (`Event::PasteImage`, 0.37): on Ctrl+V with no text, egui-winit
   reads an image from the clipboard (`lib.rs:1154-1161`).

## 5. pollster 1.0.3

`block_on` (`pollster-1.0.3/src/lib.rs`) drops the thread-local waker for a per-call
`Arc<Signal>`. The signal uses `UnsafeCell<MaybeUninit<thread::Thread>>` plus two
`AtomicBool`s, with `unsafe impl Send/Sync`, and first does a speculative poll without
`thread::current()`. Changelog: 1.0.2 (2026-11-17) "Deadlock when `block_on` is used in a
reentrant manner"; 1.0.3 (2026-11-18) "Significant performance improvements when polling
futures that are already ready". The API is unchanged; we call
`pollster::block_on(Painter::new(..))`, `set_window`, `request_adapter`, `request_device`
(`app.rs:401,407`, `stream.rs:1735,1743`). Licence is unchanged, now written as SPDX
`MIT OR Apache-2.0`.

## 6. Upstream trackers: regressions that matter to us

egui (https://github.com/emilk/egui/issues), searched 2026-12-05:
* **#8736** (open, 2026-10-17): "egui-wgpu 0.37: wrap_texel_coord makes the egui
  pipeline ~4× slower to compile on DX12 (FXC), +40 ms startup". 57 ms vs 14 ms per
  `Renderer::new` on Intel/Win11/wgpu 30.0.1. **We force FXC** (`app.rs:331-336`) and
  create one Renderer per window (main, stream, indicator, block), so each new window
  costs about +40 ms on Windows. The indicator window must appear promptly. The shader
  in 0.38.0 still has `wrap_texel_coord` (`egui-wgpu-0.38.0/src/egui.wgsl`).
* **#8731** (open, 2026-10-17): text tessellation +61 % in 0.37 (the per-vertex
  colour-glyph branch). This hurts on CPU-bound software rendering (this VM: lavapipe;
  Windows WARP).
* **#8763** (open, 2026-10-22): `TextEdit` loses its selection before the clicked widget
  runs (regression in 0.37).
* #8917 (open): screen-reader actions can target the wrong widget when IDs shift.
* #8695 (open, 2026-10-11): software rasterizers repaint on every pointer move.
* #8776 (open, eframe): hidden viewports never paint on Wayland. That is eframe; our loop
  paints itself.
* Wayland fixes in 0.38: continuous repaint while a TextEdit is focused (#8906), no
  repaint on window move (#8947).
* No issue mentions 0.38.0 itself yet (search `created:>=2026-12-01`; newest #9017
  "Upgrade egui-wgpu to wgpu 31.0.1").

wgpu (https://github.com/gfx-rs/wgpu/issues):
* #11111 (open): `Surface::configure` can drop `map_async` callbacks in 30.0.1/30.0.2.
  We have no `map_async` (egui-wgpu uses it only for screenshots, which we don't
  request).
* #11150 (open): a Suboptimal-frame test issue on Intel Arc/Vulkan. Not a runtime
  regression for us.
* #11159 (open): DX12/WARP access violation with 3+ devices drawing concurrently. Our
  extra windows share the main window's device (`app.rs:1140-1155`), so they don't hit
  it.
* No lavapipe or Wayland regression was filed against 30.0.2.

## 7. Advisories

RustSec database on disk (`~/.cargo/advisory-dbs/advisory-db-3157b0e258782691`, commit
`7720381ba964`, 2026-12-05 00:15 +0100): no advisory for egui, egui-winit, egui-wgpu,
epaint, emath, ecolor, epaint_default_fonts, wgpu, wgpu-core, wgpu-hal, wgpu-types,
naga, winit, pollster, qrcode, arboard, png, accesskit, wl-clipboard-rs, os_pipe,
tree_magic_mini, petgraph, fixedbitset, nom, fearless_simd, glifo, vello_cpu,
vello_common, harfrust, skrifa, read-fonts, font-types, unicode-properties, log, objc2.
`smallvec` has five old advisories (RUSTSEC-2018-0003, -2018-0018, -2019-0009,
-2019-0012, -2021-0003), all patched before 1.6.1; 1.16.6 is unaffected. None opened,
none closed. The wgpu 30.0.2 use-after-free fix (#10593) has no RustSec entry.

## 8. Backend features per target (scratch resolve, egui 0.38 set)

`cargo tree -e features -i wgpu-core --target …`:
* `x86_64-unknown-linux-gnu`: `vulkan`, `gles`, `std`, `wgsl`, `renderdoc`, `portable-atomic`
  (from `apps/tornect/Cargo.toml:52`).
* `x86_64-pc-windows-msvc`: `dx12`, `std`, `wgsl`, `renderdoc`, `portable-atomic`
  (`apps/tornect/Cargo.toml:55`).
* `aarch64-apple-darwin`: no backend (as today).
egui-wgpu 0.38 adds wgpu's `web` feature. Its `wasm-bindgen`/`js-sys`/`web-sys`
dependencies are gated to `cfg(all(target_arch = "wasm32", not(target_os = "emscripten")))`
(`wgpu-30.0.2/Cargo.toml:212-231`), and none appear in the native trees.

## 9. Migration size if egui 0.38 is taken later

* Manifests: `Cargo.toml` (8 pins plus egui `features = ["default_fonts", "monochrome_emoji_fonts"]`),
  `Cargo.lock`. Also run `cargo update -p wgpu-core -p wgpu-hal -p wgpu-types -p naga
  -p wgpu-core-deps-windows-linux-android -p wgpu-core-deps-emscripten --precise 30.0.2`.
* Code: about 12 files and about 65 mechanical lines in `apps/tornect/src/ui/`:
  `theme.rs` (2), `view.rs` (~7), `view/strip.rs` (1), `widgets.rs` (~7),
  `pages/viewer.rs` (~16), `pages/mod.rs` (~7), `pages/address_book.rs` (~7),
  `pages/settings/wizard.rs` (~5), `pages/home.rs` (1), `pages/gallery.rs` (1),
  `pages/viewer/panels.rs` (2).
* Plus an unknown amount of test-expectation churn (§3.9) and the clipboard review (§4).
* Docs: `docs/DEPENDENCIES.md` rows (egui row says "defaults (`default_fonts`)", which
  no longer holds), `deny.toml` comment, possibly `xtask/src/licences.rs:97-99`.
* Platform: `cargo check --target x86_64-pc-windows-msvc` / `aarch64-apple-darwin`; the
  DX12 startup timing (#8736) is NEEDS-DEVICE(windows).

## 10. What I could NOT verify

* Nothing was compiled. The breaks in §3 come from source reading and a signature diff,
  so a full `cargo xtask verify` against 0.38 may surface more (macro-generated APIs,
  trait-bound changes the diff can't see).
* How many UI tests fail from the new default spacing, grid striping and a11y-tree
  changes.
* Whether GNOME Mutter on this VM offers a data-control protocol (ext/wlr) that
  wl-clipboard-rs would use. That decides whether §4.1/§4.2 actually change behaviour
  here.
* The DX12/FXC startup cost on real Windows hardware (#8736 numbers are upstream's).
* pollster 1.0.2's own source (only 1.0.1 and 1.0.3 were downloaded).
* `docs/DEPENDENCIES.md` was not updated: this task allowed editing this note only.

## Sources

* crates.io API: https://crates.io/api/v1/crates/egui (and `/egui-winit`, `/egui-wgpu`,
  `/epaint_default_fonts`, `/wgpu`, `/wgpu-core`, `/wgpu-hal`, `/wgpu-types`, `/naga`,
  `/wgpu-core-deps-windows-linux-android`, `/winit`, `/pollster`, `/qrcode`, `/arboard`,
  `/png`, `/tree_magic_mini/3.2.2`), `/egui-wgpu/0.38.0/dependencies`,
  `/egui-winit/0.38.0/dependencies`, `/egui-winit/0.36.2/dependencies`,
  `/egui/0.38.0/dependencies`, `/epaint/0.38.0/dependencies`.
* Crate sources: `https://static.crates.io/crates/<name>/<name>-<version>.crate` for
  egui 0.36.2/0.37.0/0.38.0, egui-winit and egui-wgpu 0.36.2/0.38.0, epaint, emath,
  ecolor, epaint_default_fonts 0.36.2/0.38.0, wgpu 30.0.1/30.0.2/31.0.1, pollster
  1.0.1/1.0.3, qrcode 0.14.1/0.15.0, arboard 3.6.1/3.7.0, accesskit 0.24.1/0.25.2.
  Extracted in `target/research-src/ui/src/`.
* Changelogs: https://github.com/emilk/egui/blob/main/CHANGELOG.md,
  https://github.com/emilk/egui/blob/main/crates/egui-wgpu/CHANGELOG.md,
  https://github.com/emilk/egui/blob/main/crates/egui-winit/CHANGELOG.md,
  https://github.com/emilk/egui/blob/main/crates/epaint/CHANGELOG.md,
  https://github.com/emilk/egui/blob/main/crates/epaint_default_fonts/CHANGELOG.md,
  https://github.com/gfx-rs/wgpu/blob/trunk/CHANGELOG.md, `pollster-1.0.3/CHANGELOG.md`,
  `accesskit-0.25.2/CHANGELOG.md`.
* Issues: https://github.com/emilk/egui/issues/8736, /8731, /8763, /8750, /8917, /8695,
  /8776, /8835, /9017; https://github.com/gfx-rs/wgpu/issues/11111, /11150, /11159.
* RustSec: local clone `~/.cargo/advisory-dbs/advisory-db-3157b0e258782691` @ `7720381ba964`.
* Scratch resolves: `target/research-src/ui/resolve/` (egui 0.38 set),
  `target/research-src/ui/resolve-patch/` (patch-only set),
  `target/research-src/ui/resolve-base/` (current pins).
