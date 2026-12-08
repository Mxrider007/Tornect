//! The compiler pin: `cargo xtask verify` and `cargo xtask dist` run only with the Rust release
//! that `rust-toolchain.toml`'s `[toolchain] channel` names (decision M1-98). Rust 1.94 to
//! 1.96.0 carry a miscompilation that 1.96.1 fixes (rust-lang/rust issue 158206), and a stable
//! compiler other than the pinned one is one no gate ran: a `+toolchain` argument, a
//! `RUSTUP_TOOLCHAIN`, a `rustup override` or a `rustc` earlier on `PATH` would otherwise build
//! the release, or pass the gate, with it.
//!
//! The channel is read from the repository's file at run time. What is written here is the
//! commit hash of the release the file pins, beside that release's number ([`PINNED_COMMIT`]),
//! which `docs/DEPENDENCIES.md` names in its "Rust toolchain" row: a change of the file without a
//! change of the hash is refused rather than passed.

use std::path::Path;

use anyhow::{Context as _, bail};

/// The release `rust-toolchain.toml` pins and its `rustc -vV` `commit-hash:`, as rustup installs
/// it from `static.rust-lang.org` (`rustc 1.96.1 (31fca3adb 2026-06-26)`). A move to another
/// release changes this pair, the file's channel and the docs row together; the test
/// `the_pinned_commit_matches_the_file_and_the_docs` holds them to one another.
pub(crate) const PINNED_COMMIT: (&str, &str) =
    ("1.96.1", "31fca3adb283cc9dfd56b49cdee9a96eb9c96ffd");

/// The `[toolchain] channel` of a `rust-toolchain.toml` text, which must be one exact release
/// (`1.96.1`): a channel such as `stable` or `nightly`, or a date, pins nothing this check can
/// compare a `release:` line with.
pub(crate) fn channel(toolchain_toml: &str) -> anyhow::Result<String> {
    let mut in_toolchain = false;
    let mut found = None;
    for line in crate::avx512::without_bom(toolchain_toml).lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.starts_with('[') {
            in_toolchain = line == "[toolchain]";
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().trim_matches(|c| c == '"' || c == '\'');
        let dotted = key == "toolchain.channel" && !in_toolchain;
        if (in_toolchain && key == "channel") || dotted {
            let value = value.trim();
            let unquoted = value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
                .with_context(|| {
                    format!("rust-toolchain.toml: `channel = {value}` is not a string")
                })?;
            if found.replace(unquoted.to_owned()).is_some() {
                bail!("rust-toolchain.toml sets `channel` twice");
            }
        }
    }
    let channel = found.context("rust-toolchain.toml has no `[toolchain] channel`")?;
    let parts: Vec<&str> = channel.split('.').collect();
    let numbered = parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    if !numbered {
        bail!(
            "rust-toolchain.toml pins the channel `{channel}`, not one exact release such as \
             `1.96.1`: the gate and dist compare the compiler's `release:` line with it"
        );
    }
    Ok(channel)
}

/// The value of the `key:` line of a `rustc -vV` or `cargo -vV` output, empty when it has none.
fn field<'a>(vv: &'a str, key: &str) -> &'a str {
    vv.lines()
        .find_map(|l| l.trim().strip_prefix(key)?.strip_prefix(':'))
        .map_or("", str::trim)
}

/// A `RUSTUP_TOOLCHAIN` names the pinned release when it is the channel itself or a full
/// toolchain name that begins with it and a `-` (`1.96.1-x86_64-unknown-linux-gnu`, which is
/// what rustup itself sets for the commands it starts from a `rust-toolchain.toml`).
fn rustup_names_the_pin(value: &str, channel: &str) -> bool {
    value == channel
        || value
            .strip_prefix(channel)
            .is_some_and(|rest| rest.starts_with('-'))
}

/// The refusal of a non-empty `RUSTUP_TOOLCHAIN` (`value`) that does not name `channel`
/// ([`rustup_names_the_pin`]); `None` when it is unset, empty or the pin. `dist`'s preflight
/// reads it from the environment it checks, [`problems`] for the gate.
pub(crate) fn rustup_problem(channel: &str, value: Option<&str>) -> Option<String> {
    let value = value.filter(|v| !v.is_empty())?;
    (!rustup_names_the_pin(value, channel)).then(|| {
        format!(
            "RUSTUP_TOOLCHAIN={value} selects a toolchain other than the pinned {channel}: unset \
             it (rustup reads rust-toolchain.toml by itself), and drop a `+toolchain` argument \
             or a `rustup override` for this directory"
        )
    })
}

/// The channel of `root/rust-toolchain.toml` ([`channel`]).
pub(crate) fn pinned_channel(root: &Path) -> anyhow::Result<String> {
    let path = root.join("rust-toolchain.toml");
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    channel(&text)
}

/// What differs from the pin: `channel` is the file's, `rustc_vv` the output of `rustc -vV` as
/// [`crate::avx512::rustc_vv`] runs it, `cargo_vv` that of the cargo this run spawns (`$CARGO
/// -vV`), `rustup_toolchain` the value of `RUSTUP_TOOLCHAIN`. Empty when everything is the pin.
/// Pure: [`check`] gathers the inputs.
pub(crate) fn problems(
    channel: &str,
    rustc_vv: &str,
    cargo_vv: &str,
    rustup_toolchain: Option<&str>,
) -> Vec<String> {
    let mut found: Vec<String> = rustup_problem(channel, rustup_toolchain)
        .into_iter()
        .collect();
    let release = field(rustc_vv, "release");
    let first = rustc_vv.lines().next().unwrap_or_default().trim();
    if release != channel {
        found.push(format!(
            "rustc reports release `{release}` (`{first}`), but rust-toolchain.toml pins \
             {channel}: run cargo without RUSTUP_TOOLCHAIN, a `+toolchain` argument, a `rustup \
             override` or RUSTC, and with rustup's `rustc` first on PATH, so that rustup reads \
             rust-toolchain.toml (`rustup toolchain install` installs it)"
        ));
    } else {
        let (pinned_release, pinned_commit) = PINNED_COMMIT;
        let commit = field(rustc_vv, "commit-hash");
        if channel != pinned_release {
            found.push(format!(
                "rust-toolchain.toml pins {channel}, but xtask knows the commit of {pinned_release} \
                 only: set PINNED_COMMIT in xtask/src/toolchain.rs to {channel}'s `commit-hash:` \
                 and update the Rust toolchain row of docs/DEPENDENCIES.md"
            ));
        } else if commit != pinned_commit {
            found.push(format!(
                "rustc {release} reports commit `{commit}`, not the {pinned_release} release's \
                 `{pinned_commit}` (`{first}`): install the toolchain with rustup from \
                 rust-toolchain.toml"
            ));
        }
    }
    let cargo_release = field(cargo_vv, "release");
    if cargo_release != channel {
        let first = cargo_vv.lines().next().unwrap_or_default().trim();
        found.push(format!(
            "cargo reports release `{cargo_release}` (`{first}`), but rust-toolchain.toml pins \
             {channel}: run the pinned toolchain's cargo through rustup, without `+toolchain`"
        ));
    }
    found
}

/// Refuses a run whose compiler or cargo is not the release `root/rust-toolchain.toml` pins
/// (see the module comment). `verify` calls it first; `dist` before it fetches anything and again
/// before each platform's build.
pub fn check(root: &Path) -> anyhow::Result<()> {
    let rustc_vv = crate::avx512::rustc_vv(root)?;
    let cargo_vv = String::from_utf8_lossy(
        &crate::cargo()
            .arg("-vV")
            .current_dir(root)
            .output()
            .context("running `cargo -vV`")?
            .stdout,
    )
    .into_owned();
    let rustup = std::env::var("RUSTUP_TOOLCHAIN").ok();
    let channel = check_with(root, &rustc_vv, &cargo_vv, rustup.as_deref())?;
    println!("toolchain: rustc and cargo {channel}, the release rust-toolchain.toml pins");
    Ok(())
}

/// [`check`] with the probes' outputs given: reads `root/rust-toolchain.toml` and compares.
/// Returns the pinned channel.
fn check_with(
    root: &Path,
    rustc_vv: &str,
    cargo_vv: &str,
    rustup_toolchain: Option<&str>,
) -> anyhow::Result<String> {
    let channel = pinned_channel(root)?;
    let found = problems(&channel, rustc_vv, cargo_vv, rustup_toolchain);
    if !found.is_empty() {
        bail!(
            "this run's Rust toolchain is not the one rust-toolchain.toml pins ({channel}; Rust \
             1.94 to 1.96.0 miscompile, rust-lang/rust issue 158206, and no gate ran with another \
             release):\n  {}",
            found.join("\n  ")
        );
    }
    Ok(channel)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rustc(release: &str, commit: &str) -> String {
        format!(
            "rustc {release} ({} 2026-06-26)\nbinary: rustc\ncommit-hash: {commit}\n\
             commit-date: 2026-06-26\nhost: x86_64-unknown-linux-gnu\nrelease: {release}\n\
             LLVM version: 22.1.2\n",
            &commit[..9]
        )
    }

    fn cargo(release: &str) -> String {
        format!(
            "cargo {release} (abcdef012 2026-06-01)\nrelease: {release}\ncommit-hash: x\n\
             host: x86_64-unknown-linux-gnu\n"
        )
    }

    const PIN_COMMIT: &str = PINNED_COMMIT.1;

    #[test]
    fn only_the_pinned_release_passes() {
        let ok = rustc("1.96.1", PIN_COMMIT);
        assert_eq!(
            problems("1.96.1", &ok, &cargo("1.96.1"), None),
            Vec::<String>::new()
        );
        for release in [
            "1.96.0",
            "1.99.1",
            "1.92.0",
            "1.96.10",
            "1.97.0-nightly",
            "",
        ] {
            let found = problems("1.96.1", &rustc_with(release), &cargo("1.96.1"), None);
            assert_eq!(found.len(), 1, "{release}: {found:?}");
            assert!(
                found[0].contains(&format!("release `{release}`")),
                "{found:?}"
            );
            assert!(found[0].contains("pins 1.96.1"), "{found:?}");
        }
        // A compiler with no -vV output at all (a broken RUSTC) is refused too.
        assert_eq!(problems("1.96.1", "", &cargo("1.96.1"), None).len(), 1);
    }

    fn rustc_with(release: &str) -> String {
        rustc(release, "ac68faa20c58cbccd01ee7208bf3b6e93a7d7f96")
    }

    #[test]
    fn the_pinned_release_with_another_commit_is_refused() {
        let other = rustc("1.96.1", "0000000000000000000000000000000000000000");
        let found = problems("1.96.1", &other, &cargo("1.96.1"), None);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("commit"), "{found:?}");
    }

    #[test]
    fn a_cargo_of_another_release_is_refused() {
        let ok = rustc("1.96.1", PIN_COMMIT);
        for release in ["1.96.0", "1.99.1", ""] {
            let found = problems("1.96.1", &ok, &cargo(release), None);
            assert_eq!(found.len(), 1, "{release}: {found:?}");
            assert!(found[0].starts_with("cargo reports"), "{found:?}");
        }
    }

    #[test]
    fn rustup_toolchain_must_name_the_pin() {
        let ok = rustc("1.96.1", PIN_COMMIT);
        let cargo = cargo("1.96.1");
        for pass in [
            "",
            "1.96.1",
            "1.96.1-x86_64-unknown-linux-gnu",
            "1.96.1-x86_64-pc-windows-msvc",
        ] {
            assert_eq!(
                problems("1.96.1", &ok, &cargo, Some(pass)),
                Vec::<String>::new(),
                "{pass}"
            );
        }
        for refuse in [
            "1.96.0",
            "1.96.0-x86_64-unknown-linux-gnu",
            "stable",
            "stable-x86_64-unknown-linux-gnu",
            "1.99.1",
            "1.96.10",
            "1.96.1x",
            "1.96",
            "nightly-2026-11-01",
            "/opt/rust-custom",
        ] {
            let found = problems("1.96.1", &ok, &cargo, Some(refuse));
            assert_eq!(found.len(), 1, "{refuse}: {found:?}");
            assert!(
                found[0].starts_with(&format!("RUSTUP_TOOLCHAIN={refuse} ")),
                "{found:?}"
            );
        }
    }

    #[test]
    fn the_channel_is_read_from_a_toolchain_file() {
        let read = |t: &str| channel(t).unwrap();
        assert_eq!(read("[toolchain]\nchannel = \"1.96.1\"\n"), "1.96.1");
        assert_eq!(
            read(
                "\u{feff}# c\n[toolchain]\n# channel = \"1.90.0\"\nchannel = '1.97.2' # x\ncomponents = [\"clippy\"]\n"
            ),
            "1.97.2"
        );
        assert_eq!(read("toolchain.channel = \"1.96.1\"\n"), "1.96.1");
        for bad in [
            "[toolchain]\nchannel = \"stable\"\n",
            "[toolchain]\nchannel = \"nightly-2026-11-01\"\n",
            "[toolchain]\nchannel = \"1.96\"\n",
            "[toolchain]\nchannel = \"1.96.1-x86_64-unknown-linux-gnu\"\n",
            "[toolchain]\ncomponents = [\"clippy\"]\n",
            "[other]\nchannel = \"1.96.1\"\n",
            "[toolchain]\nchannel = 1.96\n",
            "[toolchain]\nchannel = \"1.96.1\"\nchannel = \"1.96.0\"\n",
        ] {
            assert!(channel(bad).is_err(), "{bad}");
        }
    }

    /// The pin the checks compare with is the repository's own `rust-toolchain.toml`, so a move
    /// of the file moves the gate (and the hash beside it must move too). A version written into
    /// xtask in place of the file would pass the first assertion only by chance and fail the
    /// second, which pins the file and not a literal.
    #[test]
    fn the_pin_comes_from_the_repositorys_toolchain_file() {
        let root = crate::workspace_root().unwrap();
        let text = std::fs::read_to_string(root.join("rust-toolchain.toml")).unwrap();
        let pinned = channel(&text).unwrap();
        let ok = rustc(&pinned, PIN_COMMIT);
        let rustup = format!("{pinned}-x86_64-unknown-linux-gnu");
        assert_eq!(
            check_with(&root, &ok, &cargo(&pinned), Some(&rustup)).unwrap(),
            pinned
        );
        // The same compiler in a tree whose file pins another release is refused: the file
        // decides, not a version written into xtask.
        // A new directory (never one that is already there), removed when the test ends.
        let tree = crate::dist::tests::TempTree::new("toolchain");
        let dir = tree.0.as_path();
        let moved = text.replace(&format!("\"{pinned}\""), "\"1.95.0\"");
        std::fs::write(dir.join("rust-toolchain.toml"), &moved).unwrap();
        // A cargo of the file's release, so that only rustc's line can name the pinned release.
        let refused = check_with(dir, &ok, &cargo("1.95.0"), None);
        let older = check_with(dir, &rustc("1.95.0", PIN_COMMIT), &cargo("1.95.0"), None);
        let refused = format!("{:#}", refused.unwrap_err());
        assert!(
            refused.contains(&format!("rustc reports release `{pinned}`"))
                && refused.contains("pins 1.95.0"),
            "{refused}"
        );
        // A matching 1.95.0 gets as far as the commit, which xtask knows for its own pin only.
        assert!(format!("{:#}", older.unwrap_err()).contains("PINNED_COMMIT"));
    }

    /// [`check`] with its real probes, as the gate runs it (security review of release-tooling-2):
    /// under rustup with this repository's rust-toolchain.toml, here and in CI, this run's rustc
    /// and cargo are the pin, so it passes; with any other compiler this test fails and says why.
    /// Linux only, the platform of the gate and of dist.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_real_rustc_and_cargo_of_this_run_pass() {
        if let Err(e) = check(&crate::workspace_root().unwrap()) {
            panic!("{e:#}");
        }
    }

    /// A rustup that installed the file's channel reports [`PINNED_COMMIT`]; docs/DEPENDENCIES.md
    /// names the same release and the commit's first nine digits (`rustc 1.96.1 (31fca3adb …)`).
    #[test]
    fn the_pinned_commit_matches_the_file_and_the_docs() {
        let root = crate::workspace_root().unwrap();
        let text = std::fs::read_to_string(root.join("rust-toolchain.toml")).unwrap();
        let (release, commit) = PINNED_COMMIT;
        assert_eq!(channel(&text).unwrap(), release);
        assert_eq!(commit.len(), 40);
        assert!(commit.bytes().all(|b| b.is_ascii_hexdigit()));
        let docs = std::fs::read_to_string(root.join("docs/DEPENDENCIES.md")).unwrap();
        let named = format!("rustc {release} ({} ", &commit[..9]);
        assert!(
            docs.contains(&named),
            "docs/DEPENDENCIES.md does not name `{named}`"
        );
    }

    /// The release on the docs row is the file's, but a file moved without PINNED_COMMIT is refused
    /// with a sentence that says what to change.
    #[test]
    fn a_channel_without_its_commit_is_refused() {
        let found = problems(
            "1.99.1",
            &rustc("1.99.1", PIN_COMMIT),
            &cargo("1.99.1"),
            None,
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("PINNED_COMMIT"), "{found:?}");
    }
}
