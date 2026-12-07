//! The precondition of deny.toml's RUSTSEC-2026-0620 ignore (docs/research/pre-release-advisories.md).
//!
//! curve25519-dalek 4.1.3 (opaque-ke, voprf, Arti's ed25519-dalek 2 and x25519-dalek 2) has no fixed
//! release. Its AVX-512 IFMA backend, the flawed code, is compiled there only under a nightly
//! rustc. So the gate and release builds must use a stable compiler, and must not ask for
//! AVX-512 codegen or a backend override either (5.0.x: `-C target-cpu=native` on an AVX-512
//! machine, `--cfg curve25519_dalek_backend`, `--cfg nightly` with RUSTC_BOOTSTRAP). `verify` and
//! `dist` call [`check`] before they build, after [`crate::toolchain::check`] (which holds the
//! compiler to the one release `rust-toolchain.toml` pins; this guard asks only that it be
//! stable); `dist` also reads what this build compiled ([`check_cargo_messages`]).

use std::path::Path;
use std::process::Command;

use anyhow::{Context as _, bail};

/// What in rustc flags, or a cargo configuration file, reaches the AVX-512 backend.
/// Matched after [`normal`], so `target_cpu` (which rustc accepts) is `target-cpu`.
const FLAG_HAZARDS: [&str; 3] = ["target-cpu=", "avx512", "curve25519-dalek-backend"];

/// Cargo settings and variables that pick the compiler or wrap it. The guard reads the
/// compiler through `$RUSTC_WRAPPER $RUSTC` only; these would send the build elsewhere.
const COMPILER_KEYS: [&str; 3] = ["rustc", "rustc-wrapper", "rustc-workspace-wrapper"];
const COMPILER_VARS: [&str; 4] = [
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
];

/// A `--cfg nightly` in rustflags turns the 4.1.3 backend's `cfg(nightly)` on for a stable
/// compiler too (with RUSTC_BOOTSTRAP for its `feature(...)` lines).
fn sets_nightly_cfg(text: &str) -> bool {
    let flat: String = text
        .chars()
        .map(|c| {
            if matches!(c, '"' | '\'' | ',' | '[' | ']' | '\x1f') {
                ' '
            } else {
                c
            }
        })
        .collect();
    let tokens: Vec<&str> = flat.split_whitespace().collect();
    tokens.contains(&"--cfg=nightly") || tokens.windows(2).any(|w| w == ["--cfg", "nightly"])
}

/// A cargo configuration file's text without the one UTF-8 byte-order mark an editor may write
/// first: cargo's TOML parser skips it (toml_parser's lexer), and `str::trim` keeps U+FEFF, so a
/// line check that did not drop it would miss a key or table on the first line.
pub(crate) fn without_bom(text: &str) -> &str {
    text.strip_prefix('\u{feff}').unwrap_or(text)
}

/// `key` (or a dotted `a.b.key`) is assigned on this line, or an inline table on it assigns it.
pub(crate) fn assigns_key(line: &str, wanted: &[&str]) -> Option<String> {
    let (lhs, rhs) = line.split_once('=')?;
    let unq = |k: &str| k.trim().trim_matches(|c| c == '"' || c == '\'').to_owned();
    let last = unq(lhs.rsplit('.').next().unwrap_or(lhs));
    if wanted.contains(&last.as_str()) {
        return Some(last);
    }
    // `build = { rustc = "..." }`: an inline table; look for `key =` inside its text.
    for key in wanted {
        let mut from = 0;
        while let Some(at) = rhs[from..].find(key) {
            let (start, end) = (from + at, from + at + key.len());
            let before_ok = rhs[..start]
                .chars()
                .next_back()
                .is_none_or(|c| !(c.is_alphanumeric() || c == '-' || c == '_'));
            if before_ok && rhs[end..].trim_start().starts_with('=') {
                return Some((*key).to_owned());
            }
            from = end;
        }
    }
    None
}

/// Flag text as it is compared: `_` and `-` are the same to rustc's option parser.
fn normal(text: &str) -> String {
    text.replace('_', "-")
}

/// The problems with this build's compiler, environment and cargo configuration; empty when
/// the build is the one the ignore assumes. Pure: [`check`] gathers the inputs.
///
/// * `rustc_vv`: the output of `rustc -vV`.
/// * `env`: the process environment.
/// * `files`: `(name, text)` of each cargo configuration and toolchain file that exists.
fn hazards(rustc_vv: &str, env: &[(String, String)], files: &[(&str, &str)]) -> Vec<String> {
    let mut found = Vec::new();
    let release = rustc_vv
        .lines()
        .find_map(|l| l.strip_prefix("release:"))
        .map_or("", str::trim);
    if release.is_empty() || release.contains('-') {
        // `1.96.0` is stable; `1.97.0-nightly`, `-beta.1` and `-dev` are not.
        found.push(format!(
            "rustc release `{release}` is not a stable release: curve25519-dalek 4.1.3 compiles its \
             AVX-512 backend (RUSTSEC-2026-0620) only for a nightly compiler"
        ));
    }
    for (name, value) in env {
        let rustflags = name == "RUSTFLAGS"
            || name == "CARGO_ENCODED_RUSTFLAGS"
            || name == "CARGO_BUILD_RUSTFLAGS"
            || (name.starts_with("CARGO_TARGET_") && name.ends_with("_RUSTFLAGS"));
        if rustflags {
            let value = normal(value);
            for hazard in FLAG_HAZARDS.iter().filter(|h| value.contains(**h)) {
                found.push(format!("{name} contains `{hazard}`"));
            }
            if sets_nightly_cfg(&value) {
                found.push(format!("{name} sets `--cfg nightly`"));
            }
        }
        if COMPILER_VARS.contains(&name.as_str()) && !value.is_empty() {
            found.push(format!(
                "{name} is set: the compiler it selects is not the one the guard probed"
            ));
        }
        // RUSTC_BOOTSTRAP lets a stable compiler use nightly features; a toolchain override
        // or a different RUSTC can swap the compiler under the file that pins it.
        if name == "RUSTC_BOOTSTRAP" && !value.is_empty() && value != "0" {
            found.push("RUSTC_BOOTSTRAP is set".to_owned());
        }
        if name == "RUSTUP_TOOLCHAIN" && value.contains("nightly") {
            found.push(format!("RUSTUP_TOOLCHAIN={value} is a nightly toolchain"));
        }
    }
    for (name, text) in files {
        let lines: Vec<&str> = without_bom(text)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        // A multi-line array puts `"--cfg",` and `"nightly"` on different lines.
        if sets_nightly_cfg(&lines.join(" ")) {
            found.push(format!("{name} sets `--cfg nightly`"));
        }
        for line in lines {
            let flat = normal(line);
            for hazard in FLAG_HAZARDS.iter().filter(|h| flat.contains(**h)) {
                found.push(format!("{name} contains `{hazard}`: {line}"));
            }
            if let Some(key) = assigns_key(line, &COMPILER_KEYS) {
                found.push(format!("{name} selects the compiler (`{key}`): {line}"));
            }
            // Cargo's `[env]` table sets variables for every rustc run; `include` pulls in a
            // file this guard does not read.
            if line.contains("RUSTC_BOOTSTRAP") {
                found.push(format!("{name} mentions RUSTC_BOOTSTRAP: {line}"));
            }
            if assigns_key(line, &["include"]).is_some() && !line.starts_with('[') {
                found.push(format!(
                    "{name} includes another file the guard cannot read: {line}"
                ));
            }
            if line.contains("channel") && line.contains("nightly") {
                found.push(format!("{name} pins a nightly channel: {line}"));
            }
        }
    }
    found
}

/// `(name, path)` of every cargo configuration file a cargo run in `root` may merge, whether it
/// exists or not: `root`'s `.cargo/config.toml` and `.cargo/config`, the same two in every
/// ancestor directory, and `config.toml` and `config` in `cargo_home` (`$CARGO_HOME`, else
/// `~/.cargo`). cargo reads `config` in place of `config.toml` where both exist; both are listed.
pub(crate) fn cargo_config_files(
    root: &Path,
    cargo_home: Option<&Path>,
) -> Vec<(String, std::path::PathBuf)> {
    let mut candidates = vec![
        (
            ".cargo/config.toml".to_owned(),
            root.join(".cargo/config.toml"),
        ),
        (".cargo/config".to_owned(), root.join(".cargo/config")),
    ];
    // Cargo merges the configuration of every parent directory too.
    for dir in root.ancestors().skip(1) {
        for file in ["config.toml", "config"] {
            candidates.push((
                format!("{}/.cargo/{file}", dir.display()),
                dir.join(".cargo").join(file),
            ));
        }
    }
    if let Some(home) = cargo_home {
        candidates.push((
            "$CARGO_HOME/config.toml".to_owned(),
            home.join("config.toml"),
        ));
        candidates.push(("$CARGO_HOME/config".to_owned(), home.join("config")));
    }
    candidates
}

/// Refuse a build whose compiler, environment or configuration could reach curve25519-dalek's
/// AVX-512 backend. Reads the rustc `root`'s toolchain selects, `root/rust-toolchain.toml` and
/// every cargo configuration file [`cargo_config_files`] lists for `root` (its own and every
/// ancestor's `.cargo/config.toml` and `.cargo/config`, and `$CARGO_HOME`'s two), skipping one
/// that cannot be read (`dist` refuses that first).
pub fn check(root: &Path) -> anyhow::Result<()> {
    let rustc_vv = rustc_vv(root)?;
    let env: Vec<(String, String)> = std::env::vars().collect();
    let cargo_home = std::env::var_os("CARGO_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| Path::new(&h).join(".cargo")));
    let mut candidates = vec![(
        "rust-toolchain.toml".to_owned(),
        root.join("rust-toolchain.toml"),
    )];
    candidates.extend(cargo_config_files(root, cargo_home.as_deref()));
    let texts: Vec<(String, String)> = candidates
        .into_iter()
        .filter_map(|(name, path)| Some((name, std::fs::read_to_string(path).ok()?)))
        .collect();
    let files: Vec<(&str, &str)> = texts
        .iter()
        .map(|(n, t)| (n.as_str(), t.as_str()))
        .collect();
    let found = hazards(&rustc_vv, &env, &files);
    if !found.is_empty() {
        bail!(
            "the build could reach curve25519-dalek's AVX-512 backend, which deny.toml's \
             RUSTSEC-2026-0620 ignore rules out:\n  {}\nuse the stable toolchain of \
             rust-toolchain.toml, without target-cpu, avx512 or curve25519_dalek_backend flags",
            found.join("\n  ")
        );
    }
    println!("avx512 guard: stable rustc, no target-cpu / avx512 / backend flags");
    Ok(())
}

/// `rustc -vV` of the compiler a cargo run in `root` uses, resolved as curve25519-dalek's build
/// script (rustc_version) resolves it: `$RUSTC_WRAPPER $RUSTC -vV`, `RUSTC` defaulting to the
/// `rustc` on `PATH`, run in `root` so that rustup applies the toolchain it selects there
/// (`RUSTUP_TOOLCHAIN`, a directory override, `rust-toolchain.toml`). [`check`] and
/// [`crate::toolchain::check`] read the same output.
pub(crate) fn rustc_vv(root: &Path) -> anyhow::Result<String> {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
    let wrapper = std::env::var("RUSTC_WRAPPER")
        .ok()
        .filter(|w| !w.is_empty());
    let mut probe = match &wrapper {
        Some(w) => {
            let mut c = Command::new(w);
            c.arg(&rustc);
            c
        }
        None => Command::new(&rustc),
    };
    let out = probe
        .arg("-vV")
        .current_dir(root)
        .output()
        .with_context(|| format!("running `{} {rustc} -vV`", wrapper.unwrap_or_default()))?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The value of the JSON string `"key":"..."` in one cargo message line (`\\` and `\"` undone).
fn json_str(line: &str, key: &str) -> Option<String> {
    let rest = &line[line.find(&format!("\"{key}\":\""))? + key.len() + 4..];
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => out.push(chars.next()?),
            c => out.push(c),
        }
    }
    None
}

/// The strings of the JSON array `"key":["a","b"]` (no `]` outside a string, which holds for
/// cargo's `filenames` and `cfgs`; a `]` inside an element is handled).
fn json_str_array(line: &str, key: &str) -> Option<Vec<String>> {
    let rest = &line[line.find(&format!("\"{key}\":["))? + key.len() + 4..];
    let mut items = Vec::new();
    let mut chars = rest.chars();
    loop {
        match chars.next()? {
            ']' => return Some(items),
            '"' => {
                let mut item = String::new();
                loop {
                    match chars.next()? {
                        '"' => break,
                        '\\' => item.push(chars.next()?),
                        c => item.push(c),
                    }
                }
                items.push(item);
            }
            _ => {}
        }
    }
}

/// What this build compiled of curve25519-dalek, read from cargo's
/// `--message-format=json-render-diagnostics` stdout of the dist build (one JSON object per line;
/// fresh units are reported too, so this describes the build, not stale directories). Refuses when
/// a curve25519-dalek build script ran with an AVX-512 cfg, or a library unit's dep-info
/// (`read` maps its path to the text, `None` when unreadable) lists the IFMA backend's sources,
/// and when no build script or no library unit was reported. Returns `(scripts, libraries)`.
pub fn check_cargo_messages(
    messages: &str,
    read: impl Fn(&Path) -> Option<String>,
) -> anyhow::Result<(usize, usize)> {
    let (mut scripts, mut libs) = (0, 0);
    for line in messages.lines().filter(|l| {
        l.contains("curve25519-dalek") && l.starts_with('{') && l.contains("\"package_id\"")
    }) {
        let id = json_str(line, "package_id").unwrap_or_default();
        if !id.contains("curve25519-dalek") || id.contains("curve25519-dalek-derive") {
            continue;
        }
        match json_str(line, "reason").as_deref() {
            Some("build-script-executed") => {
                scripts += 1;
                let cfgs = json_str_array(line, "cfgs").unwrap_or_default();
                let bad: Vec<String> = cfgs
                    .iter()
                    .filter(|c| {
                        c.as_str() == "nightly" || (c.contains("backend") && c.contains("avx512"))
                    })
                    .cloned()
                    .collect();
                if !bad.is_empty() {
                    bail!(
                        "the build ran {id}'s build script with the cfg(s) `{}`, which turn its \
                         AVX-512 backend on; deny.toml's RUSTSEC-2026-0620 ignore rules that out",
                        bad.join("`, `")
                    );
                }
            }
            Some("compiler-artifact") => {
                for file in json_str_array(line, "filenames").unwrap_or_default() {
                    let path = Path::new(&file);
                    // The uplifted `target/release/lib<name>.rlib` has no hash, no dep-info beside it.
                    let hashed = path
                        .file_stem()
                        .is_some_and(|s| s.to_string_lossy().contains('-'));
                    if !hashed || path.extension().is_none_or(|e| e != "rlib" && e != "rmeta") {
                        continue;
                    }
                    libs += 1;
                    // deps/libcurve25519_dalek-<hash>.rlib -> deps/curve25519_dalek-<hash>.d
                    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                    let dep_info = path
                        .with_file_name(format!("{}.d", stem.strip_prefix("lib").unwrap_or(stem)));
                    let Some(text) = read(&dep_info) else {
                        bail!("cannot read {}, {id}'s dep-info", dep_info.display());
                    };
                    if text.replace('\\', "/").contains("backend/vector/ifma") {
                        bail!(
                            "{id} was compiled with its AVX-512 IFMA backend ({} lists \
                             backend/vector/ifma); deny.toml's RUSTSEC-2026-0620 ignore rules that out",
                            dep_info.display()
                        );
                    }
                }
            }
            _ => {}
        }
    }
    if scripts == 0 || libs == 0 {
        bail!(
            "cargo's build messages reported {scripts} curve25519-dalek build script run(s) and \
             {libs} library unit(s); the AVX-512 check needs at least one of each"
        );
    }
    println!(
        "avx512 guard: this build's {scripts} curve25519-dalek build script run(s) and {libs} \
         library unit(s) have no AVX-512 cfg and no IFMA source"
    );
    Ok((scripts, libs))
}

/// `dist` builds with the `rustc` on `PATH` (rustup's proxy, which reads `rust-toolchain.toml`),
/// the compiler [`crate::toolchain::check`] holds to that file's release and BUILD-INFO.txt
/// records (`rustc -vV` from `PATH`): `RUSTC` and `RUSTC_WRAPPER` would build with another one.
pub fn release_env_hazards(env: &[(String, String)]) -> Vec<String> {
    env.iter()
        .filter(|(n, v)| (n == "RUSTC" || n == "RUSTC_WRAPPER") && !v.is_empty())
        .map(|(n, v)| format!("{n}={v} would build with a compiler BUILD-INFO.txt does not record"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const STABLE: &str =
        "rustc 1.96.0 (abc 2026-01-01)\nbinary: rustc\nrelease: 1.96.0\nLLVM version: 22.1.0\n";
    const NIGHTLY: &str = "rustc 1.99.0-nightly (abc 2026-11-01)\nrelease: 1.99.0-nightly\n";

    fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect()
    }

    #[test]
    fn a_stable_compiler_with_the_repo_configuration_passes() {
        let root = crate::workspace_root().unwrap();
        let read = |p: &str| std::fs::read_to_string(root.join(p)).unwrap();
        let (toolchain, config) = (read("rust-toolchain.toml"), read(".cargo/config.toml"));
        let files = [
            ("rust-toolchain.toml", toolchain.as_str()),
            (".cargo/config.toml", config.as_str()),
        ];
        assert_eq!(
            hazards(STABLE, &env(&[("RUSTFLAGS", "-C debuginfo=0")]), &files),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_nightly_or_beta_or_dev_compiler_is_refused() {
        assert_eq!(hazards(NIGHTLY, &[], &[]).len(), 1);
        assert_eq!(hazards("release: 1.97.0-beta.2\n", &[], &[]).len(), 1);
        assert_eq!(hazards("release: 1.97.0-dev\n", &[], &[]).len(), 1);
        assert_eq!(hazards("no release line", &[], &[]).len(), 1);
    }

    #[test]
    fn avx512_flags_in_the_environment_are_refused() {
        for (name, value) in [
            ("RUSTFLAGS", "-C target-cpu=native"),
            (
                "CARGO_ENCODED_RUSTFLAGS",
                "-C\x1ftarget-feature=+avx512ifma,+avx512vl",
            ),
            (
                "CARGO_BUILD_RUSTFLAGS",
                "--cfg curve25519_dalek_backend=\"avx512\"",
            ),
            (
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
                "-Ctarget-cpu=icelake-server",
            ),
        ] {
            assert!(
                !hazards(STABLE, &env(&[(name, value)]), &[]).is_empty(),
                "{name}"
            );
        }
        assert_eq!(
            hazards(STABLE, &env(&[("RUSTC_BOOTSTRAP", "1")]), &[]).len(),
            1
        );
        assert!(hazards(STABLE, &env(&[("RUSTC_BOOTSTRAP", "0")]), &[]).is_empty());
        assert_eq!(
            hazards(
                STABLE,
                &env(&[("RUSTUP_TOOLCHAIN", "nightly-x86_64-unknown-linux-gnu")]),
                &[]
            )
            .len(),
            1
        );
        // The same text in a variable that is not a rustflags one is not this guard's business.
        assert!(hazards(STABLE, &env(&[("NOTES", "target-cpu=native")]), &[]).is_empty());
    }

    #[test]
    fn compiler_selection_and_underscored_flags_are_refused() {
        for (name, value) in [
            ("CARGO_BUILD_RUSTC", "/x/nightly/bin/rustc"),
            ("CARGO_BUILD_RUSTC_WRAPPER", "sccache"),
            ("RUSTFLAGS", "-C target_cpu=native"),
            ("RUSTFLAGS", "--cfg curve25519_dalek_backend=\"avx512\""),
        ] {
            assert!(
                !hazards(STABLE, &env(&[(name, value)]), &[]).is_empty(),
                "{name}={value}"
            );
        }
        for config in [
            "[build]\nrustc = \"/x/nightly/bin/rustc\"\n",
            "[build]\nrustc-wrapper = \"w\"\n",
            "[build]\nrustflags = [\"-C\", \"target_cpu=native\"]\n",
        ] {
            assert_eq!(
                hazards(STABLE, &[], &[("$CARGO_HOME/config.toml", config)]).len(),
                1,
                "{config}"
            );
        }
        // `rustflags` and `rustdoc` are not the compiler key.
        let ok = "[build]\nrustflags = [\"-C\", \"debuginfo=0\"]\nrustdoc = \"rustdoc\"\n";
        assert!(hazards(STABLE, &[], &[("config.toml", ok)]).is_empty());
    }

    fn messages(cfgs: &str, ifma: bool) -> (String, std::collections::HashMap<String, String>) {
        let id = "registry+https://github.com/rust-lang/crates.io-index#curve25519-dalek@4.1.3";
        let msgs = format!(
            "{{\"reason\":\"compiler-artifact\",\"package_id\":\"{id}\",\"filenames\":[\"/t/libcurve25519_dalek.rlib\",\"/t/deps/libcurve25519_dalek-ab.rlib\",\"/t/deps/libcurve25519_dalek-ab.rmeta\"]}}\n\
             {{\"reason\":\"build-script-executed\",\"package_id\":\"{id}\",\"cfgs\":[{cfgs}],\"out_dir\":\"/t/build/x/out\"}}\n\
             {{\"reason\":\"build-script-executed\",\"package_id\":\"other#foo@1.0.0\",\"cfgs\":[\"nightly\"]}}\n"
        );
        let dep = if ifma {
            "deps: src/backend/vector/ifma/mod.rs src/lib.rs"
        } else {
            "deps: src/backend/vector/avx2/mod.rs src/lib.rs"
        };
        (
            msgs,
            [("/t/deps/curve25519_dalek-ab.d".to_owned(), dep.to_owned())].into(),
        )
    }

    /// Reads the fixture's dep-info files by path, as the checker names them:
    /// on Windows `with_file_name` joins with `\`, and `Path` equality takes
    /// `/` and `\` alike there.
    fn reader(
        files: &std::collections::HashMap<String, String>,
    ) -> impl Fn(&Path) -> Option<String> + '_ {
        move |p: &Path| {
            files
                .iter()
                .find(|(name, _)| Path::new(name.as_str()) == p)
                .map(|(_, text)| text.clone())
        }
    }

    #[test]
    fn the_cargo_messages_of_this_build_are_checked() {
        let ok_cfgs = r#""curve25519_dalek_bits=\"64\"","curve25519_dalek_backend=\"simd\"""#;
        let (m, files) = messages(ok_cfgs, false);
        let read = reader(&files);
        assert_eq!(check_cargo_messages(&m, read).unwrap(), (1, 2));
        let (m, files) = messages(&format!("{ok_cfgs},\"nightly\""), false);
        let read = reader(&files);
        assert!(
            check_cargo_messages(&m, read)
                .unwrap_err()
                .to_string()
                .contains("nightly")
        );
        // Nightly forced through flags and RUSTC_BOOTSTRAP: no cfg from the script, but the IFMA sources.
        let (m, files) = messages(ok_cfgs, true);
        let read = reader(&files);
        assert!(
            check_cargo_messages(&m, read)
                .unwrap_err()
                .to_string()
                .contains("IFMA")
        );
        // Unreadable dep-info, and a build that reported nothing, are refused.
        let (m, _) = messages(ok_cfgs, false);
        assert!(check_cargo_messages(&m, |_| None).is_err());
        assert!(check_cargo_messages("", |_| None).is_err());
        let (only_other, _) = messages(ok_cfgs, false);
        let only_other: String = only_other.lines().skip(2).collect::<Vec<_>>().join("\n");
        assert!(check_cargo_messages(&only_other, |_| None).is_err());
    }

    #[test]
    fn the_json_helpers_read_escaped_strings() {
        let line = r#"{"reason":"x","cfgs":["a=\"b\"","nightly"],"out_dir":"C:\\o"}"#;
        assert_eq!(json_str(line, "out_dir").unwrap(), "C:\\o");
        assert_eq!(
            json_str_array(line, "cfgs").unwrap(),
            ["a=\"b\"", "nightly"]
        );
        assert_eq!(json_str_array(r#"{"cfgs":[]}"#, "cfgs").unwrap().len(), 0);
    }

    #[test]
    fn a_nightly_cfg_and_hidden_compiler_settings_are_refused() {
        for (name, value) in [
            ("RUSTFLAGS", "--cfg nightly"),
            ("RUSTFLAGS", "--cfg=nightly"),
            ("CARGO_ENCODED_RUSTFLAGS", "--cfg\x1fnightly"),
            ("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER", "w"),
        ] {
            assert!(
                !hazards(STABLE, &env(&[(name, value)]), &[]).is_empty(),
                "{name}"
            );
        }
        assert!(hazards(STABLE, &env(&[("RUSTFLAGS", "--cfg nightly_x")]), &[]).is_empty());
        for config in [
            "[target.'cfg(all())']\nrustflags = [\"--cfg\", \"nightly\"]\n",
            "[build]\nrustflags = [\n  \"--cfg\",\n  \"nightly\",\n]\n",
            "[env]\nRUSTC_BOOTSTRAP = \"1\"\n",
            "build.rustc = \"/x/nightly/bin/rustc\"\n",
            "build = { rustc = \"/x/nightly/bin/rustc\" }\n",
            "[build]\nrustc-workspace-wrapper = \"w\"\n",
            "include = [\"x.toml\"]\n",
        ] {
            assert!(
                !hazards(STABLE, &[], &[("$CARGO_HOME/config.toml", config)]).is_empty(),
                "{config}"
            );
        }
        // Harmless neighbours.
        let ok = "build.rustdoc = \"rustdoc\"\n[build]\nrustflags = [\"--cfg\", \"tokio_unstable\"]\nexclude = 1\n";
        assert_eq!(
            hazards(STABLE, &[], &[("config.toml", ok)]),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_release_refuses_rustc_and_a_wrapper() {
        assert!(release_env_hazards(&env(&[("PATH", "/bin"), ("RUSTC", "")])).is_empty());
        assert_eq!(release_env_hazards(&env(&[("RUSTC", "/o/rustc")])).len(), 1);
        assert_eq!(
            release_env_hazards(&env(&[("RUSTC_WRAPPER", "sccache")])).len(),
            1
        );
    }

    /// cargo's TOML parser skips a UTF-8 byte-order mark at the start of a configuration file,
    /// so a key on the first line behind one counts (supply-chain-release-2, review).
    #[test]
    fn a_byte_order_mark_hides_nothing() {
        for config in [
            "\u{feff}include = [\"x.toml\"]\n",
            "\u{feff}\"include\" = \"x.toml\"\n",
            "\u{feff}[build]\nrustc-wrapper = \"w\"\n",
        ] {
            assert_eq!(
                hazards(STABLE, &[], &[("$CARGO_HOME/config.toml", config)]).len(),
                1,
                "{config:?}"
            );
        }
        let ok = "\u{feff}[build]\nrustflags = [\"-C\", \"debuginfo=0\"]\n";
        assert!(hazards(STABLE, &[], &[("config.toml", ok)]).is_empty());
    }

    #[test]
    fn avx512_flags_in_a_configuration_file_are_refused_but_comments_are_not() {
        let config = "# never -C target-cpu=native\n[build]\nrustflags = [\"-C\", \"target-feature=+avx512vl\"]\n";
        let found = hazards(STABLE, &[], &[(".cargo/config.toml", config)]);
        assert_eq!(found.len(), 1, "{found:?}");
        let toolchain = "[toolchain]\nchannel = \"nightly-2026-11-01\"\n";
        assert_eq!(
            hazards(STABLE, &[], &[("rust-toolchain.toml", toolchain)]).len(),
            1
        );
    }
}
