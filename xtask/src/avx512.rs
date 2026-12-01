//! The precondition of deny.toml's RUSTSEC-2026-0620 ignore (docs/research/pre-release-advisories.md).
//!
//! curve25519-dalek 4.1.3 (opaque-ke, voprf, Arti's ed25519-dalek 2 and x25519-dalek 2) has no fixed
//! release. Its AVX-512 IFMA backend, the flawed code, is compiled there only under a nightly
//! rustc. So the gate and release builds must use a stable compiler, and must not ask for
//! AVX-512 codegen or a backend override either (5.0.x: `-C target-cpu=native` on an AVX-512
//! machine, `--cfg curve25519_dalek_backend`). `verify` and `dist` call [`check`] first.

use std::path::Path;
use std::process::Command;

use anyhow::{Context as _, bail};

/// What in rustc flags, or a cargo configuration file, reaches the AVX-512 backend.
/// Matched after [`normal`], so `target_cpu` (which rustc accepts) is `target-cpu`.
const FLAG_HAZARDS: [&str; 3] = ["target-cpu=", "avx512", "curve25519-dalek-backend"];

/// Cargo settings and variables that pick the compiler or wrap it. The guard reads the
/// compiler through `$RUSTC_WRAPPER $RUSTC` only; these would send the build elsewhere.
const COMPILER_KEYS: [&str; 3] = ["rustc", "rustc-wrapper", "rustc-workspace-wrapper"];
const COMPILER_VARS: [&str; 3] = [
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
];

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
        for line in text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            let flat = normal(line);
            for hazard in FLAG_HAZARDS.iter().filter(|h| flat.contains(**h)) {
                found.push(format!("{name} contains `{hazard}`: {line}"));
            }
            let key = line
                .split('=')
                .next()
                .map_or("", |k| k.trim().trim_matches(|c| c == '"' || c == '\''));
            if line.contains('=') && COMPILER_KEYS.contains(&key) {
                found.push(format!("{name} selects the compiler (`{key}`): {line}"));
            }
            if line.contains("channel") && line.contains("nightly") {
                found.push(format!("{name} pins a nightly channel: {line}"));
            }
        }
    }
    found
}

/// Refuse a build whose compiler, environment or configuration could reach curve25519-dalek's
/// AVX-512 backend. Reads the rustc `root`'s toolchain selects, `root/.cargo/config.toml`,
/// `root/rust-toolchain.toml` and `$CARGO_HOME/config.toml`.
pub fn check(root: &Path) -> anyhow::Result<()> {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
    // As curve25519-dalek's build script (rustc_version) asks: `$RUSTC_WRAPPER $RUSTC -vV`.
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
    let rustc_vv = String::from_utf8_lossy(&out.stdout).into_owned();
    let env: Vec<(String, String)> = std::env::vars().collect();
    let cargo_home = std::env::var_os("CARGO_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| Path::new(&h).join(".cargo")));
    let mut candidates = vec![
        (
            "rust-toolchain.toml".to_owned(),
            root.join("rust-toolchain.toml"),
        ),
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

/// Lines of a curve25519-dalek build script's `output` file that turn its AVX-512 backend on:
/// `cargo:rustc-cfg=nightly` (4.x, set for a nightly rustc) or a backend cfg naming avx512.
/// Independent of how the compiler was chosen, so it catches what [`check`] cannot see.
fn avx512_build_output_lines(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|l| {
            let cfg = l
                .strip_prefix("cargo::")
                .or_else(|| l.strip_prefix("cargo:"));
            cfg.and_then(|c| c.strip_prefix("rustc-cfg="))
                .is_some_and(|c| c == "nightly" || (c.contains("backend") && c.contains("avx512")))
        })
        .map(str::to_owned)
        .collect()
}

/// After a build into `target_dir` (the per-target directory, `<target-dir>/<triple>`): refuse when any curve25519-dalek build script ran with
/// the AVX-512 cfgs, whatever compiler or configuration the build used.
pub fn check_build_scripts(target_dir: &Path) -> anyhow::Result<()> {
    let build = target_dir.join("release").join("build");
    let mut seen = 0;
    for entry in
        std::fs::read_dir(&build).with_context(|| format!("reading {}", build.display()))?
    {
        let entry = entry?;
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with("curve25519-dalek-")
        {
            continue;
        }
        let Ok(output) = std::fs::read_to_string(entry.path().join("output")) else {
            continue; // the directory of the compiled build script has no `output`
        };
        seen += 1;
        let bad = avx512_build_output_lines(&output);
        if !bad.is_empty() {
            bail!(
                "curve25519-dalek's build script in {} turned its AVX-512 backend on (`{}`), \
                 which deny.toml's RUSTSEC-2026-0620 ignore rules out: the build used a nightly \
                 compiler or AVX-512 flags the pre-build guard did not see",
                entry.path().display(),
                bad.join("`, `")
            );
        }
    }
    if seen == 0 {
        bail!(
            "no curve25519-dalek build script output under {}",
            build.display()
        );
    }
    println!("avx512 guard: {seen} curve25519-dalek build script output(s) without AVX-512 cfgs");
    Ok(())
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

    #[test]
    fn a_build_script_output_with_the_avx512_cfgs_is_found() {
        let stable = "cargo:rustc-cfg=curve25519_dalek_bits=\"64\"\ncargo:rustc-cfg=curve25519_dalek_backend=\"simd\"\n";
        assert!(avx512_build_output_lines(stable).is_empty());
        let nightly = format!("{stable}cargo:rustc-cfg=nightly\n");
        assert_eq!(
            avx512_build_output_lines(&nightly),
            ["cargo:rustc-cfg=nightly"]
        );
        let forced = "cargo::rustc-cfg=curve25519_dalek_backend=\"avx512\"\n";
        assert_eq!(avx512_build_output_lines(forced).len(), 1);
    }

    #[test]
    fn the_build_script_check_reads_the_output_files() {
        let dir = std::env::temp_dir().join(format!("tornect-avx512-{}", std::process::id()));
        let script = dir.join("release/build/curve25519-dalek-abc");
        std::fs::create_dir_all(&script).unwrap();
        assert!(check_build_scripts(&dir).is_err(), "no output at all");
        std::fs::write(
            script.join("output"),
            "cargo:rustc-cfg=curve25519_dalek_backend=\"simd\"\n",
        )
        .unwrap();
        check_build_scripts(&dir).unwrap();
        std::fs::write(script.join("output"), "cargo:rustc-cfg=nightly\n").unwrap();
        assert!(check_build_scripts(&dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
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
