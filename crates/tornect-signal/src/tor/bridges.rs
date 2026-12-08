//! Reaching Tor where it is blocked (decision M1-38, `docs/research/bridges.md`):
//! the direct → obfs4 → Snowflake ladder, Tor Browser's built-in bridge lines,
//! and finding the `lyrebird` pluggable transport that serves both.
//!
//! One rung is one fresh Arti client on its own tokio runtime
//! ([`super::TorNode::start_auto`]): a failed rung is torn down completely
//! before the next starts, because a bridged client that cannot take the state
//! lock a lingering direct client still holds fails for good with
//! `NoLock("bridges configured")` (bridges.md §1.11). The rung that reached
//! `ready_for_traffic` is remembered and tried first next time, a bridge
//! before direct Tor only once direct Tor has failed on
//! [`DEMOTE_DIRECT_AFTER`] starts in a row ([`Remembered`]).

use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use arti_client::config::pt::TransportConfigBuilder;
use arti_client::config::{BoolOrAuto, BridgeConfigBuilder, CfgPath, TorClientConfigBuilder};
use tornect_core::Paths;
use tornect_core::config::{BridgeMode, Tor};

use crate::error::{Result, SignalError};

/// Environment variable naming a directory that holds `lyrebird`.
pub const PT_DIR_ENV: &str = "TORNECT_PT_DIR";

/// File name of the pluggable-transport binary on this platform.
pub const LYREBIRD: &str = if cfg!(windows) {
    "lyrebird.exe"
} else {
    "lyrebird"
};

/// SHA-256 of the `lyrebird` this build runs: lyrebird 0.10.0 from the
/// GPG-verified tor-expert-bundle 16.0.3 (`packaging/pt/SOURCES.md`, decision
/// M1-38). A bundled or `$TORNECT_PT_DIR` binary that does not match is refused,
/// so a planted or swapped file is never launched; only an explicit
/// `tor.pt_path` may run another build, and that is logged.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub const LYREBIRD_SHA256: Option<&str> =
    Some("129e6ed4b4a825b62bf9e3874743636b471440f2a161a5f453ae4045a6d1d711");
/// See the Linux x86_64 definition.
#[cfg(all(windows, target_arch = "x86_64"))]
pub const LYREBIRD_SHA256: Option<&str> =
    Some("a4db7e0d98079297231b804dee9f530face815bc1127b19636a158eef77a417c");
/// No `lyrebird` is pinned for this platform; only an explicit `tor.pt_path` runs one.
#[cfg(not(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(windows, target_arch = "x86_64")
)))]
pub const LYREBIRD_SHA256: Option<&str> = None;

/// Where a `lyrebird` binary came from, which decides what a hash mismatch means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtSource {
    /// `tor.pt_path`: the owner chose this binary, so another build may run (logged).
    Configured,
    /// Next to the executable, or in its `pt/` directory: what a release ships.
    Bundled,
    /// `$TORNECT_PT_DIR`: the developer override.
    DevOverride,
}

/// Tor Browser's built-in obfs4 bridges, verbatim from tor-browser-build
/// `projects/tor-expert-bundle/pt_config.json` at tag `tbb-16.0.3-build1`
/// (Tor Browser 16.0.3), cross-checked byte for byte against the
/// `pt_config.json` inside the GPG-verified tor-expert-bundle 16.0.3
/// (unchanged since 15.0.23).
/// They are public, so censors can list them; private bridges go in
/// `tor.bridge_lines` and replace these (see [`Ladder`]).
pub const BUILTIN_OBFS4: &[&str] = &[
    "obfs4 37.218.245.14:38224 D9A82D2F9C2F65A18407B1D2B764F130847F8B5D cert=bjRaMrr1BRiAW8IE9U5z27fQaYgOhX1UCmOpg2pFpoMvo6ZgQMzLsaTzzQNTlm7hNcb+Sg iat-mode=0",
    "obfs4 209.148.46.65:443 74FAD13168806246602538555B5521A0383A1875 cert=ssH+9rP8dG2NLDN2XuFw63hIO/9MNNinLmxQDpVa+7kTOa9/m+tGWT1SmSYpQ9uTBGa6Hw iat-mode=0",
    "obfs4 146.57.248.225:22 10A6CD36A537FCE513A322361547444B393989F0 cert=K1gDtDAIcUfeLqbstggjIw2rtgIKqdIhUlHp82XRqNSq/mtAjp1BIC9vHKJ2FAEpGssTPw iat-mode=0",
    "obfs4 45.145.95.6:27015 C5B7CD6946FF10C5B3E89691A7D3F2C122D2117C cert=TD7PbUO0/0k6xYHMPW3vJxICfkMZNdkRrb63Zhl5j9dW3iRGiCx0A7mPhe5T2EDzQ35+Zw iat-mode=0",
    "obfs4 51.222.13.177:80 5EDAC3B810E12B01F6FD8050D2FD3E277B289A08 cert=2uplIpLQ0q9+0qMFrK5pkaYRDOe460LL9WHBvatgkuRr/SL31wBOEupaMMJ6koRE6Ld0ew iat-mode=0",
    "obfs4 212.83.43.95:443 BFE712113A72899AD685764B211FACD30FF52C31 cert=ayq0XzCwhpdysn5o0EyDUbmSOx3X/oTEbzDMvczHOdBJKlvIdHHLJGkZARtT4dcBFArPPg iat-mode=1",
    "obfs4 212.83.43.74:443 39562501228A4D5E27FCA4C0C81A01EE23AE3EE4 cert=PBwr+S8JTVZo6MPdHnkTwXJPILWADLqfMGoVvhZClMq/Urndyd42BwX9YFJHZnBB3H0XCw iat-mode=1",
];

/// Tor Browser's built-in Snowflake bridge lines, same source as
/// [`BUILTIN_OBFS4`]. The addresses are placeholders by design: Snowflake
/// reaches the bridge through a domain-fronted broker and WebRTC proxies.
pub const BUILTIN_SNOWFLAKE: &[&str] = &[
    "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=app.datapacket.com,www.datapacket.com ice=stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.telnyx.com:3478,stun:stun.hot-chilli.net:3478,stun:stun.fitauto.ru:3478,stun:stun.m-online.net:3478 utls-imitate=hellorandomizedalpn",
    "snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://1098762253.rsc.cdn77.org/ fronts=app.datapacket.com,www.datapacket.com ice=stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.telnyx.com:3478,stun:stun.hot-chilli.net:3478,stun:stun.fitauto.ru:3478,stun:stun.m-online.net:3478 utls-imitate=hellorandomizedalpn",
];

/// Transports `lyrebird` serves that a user bridge line may name.
const LYREBIRD_PROTOCOLS: &[&str] = &["obfs4", "webtunnel", "snowflake"];

/// One way of reaching the Tor network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rung {
    /// Plain Tor: guards reached directly.
    Direct,
    /// obfs4 bridges (and any user `webtunnel` bridges) through `lyrebird`.
    Obfs4,
    /// Snowflake through `lyrebird`.
    Snowflake,
}

impl Rung {
    /// Every rung, in ladder order.
    pub const ALL: [Rung; 3] = [Rung::Direct, Rung::Obfs4, Rung::Snowflake];

    /// The persisted / CLI name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Obfs4 => "obfs4",
            Self::Snowflake => "snowflake",
        }
    }

    /// Human wording for progress lines.
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Direct => "direct Tor",
            Self::Obfs4 => "obfs4 bridges",
            Self::Snowflake => "Snowflake",
        }
    }

    /// Whether this rung needs the pluggable-transport binary.
    #[must_use]
    pub const fn needs_pt(self) -> bool {
        !matches!(self, Self::Direct)
    }

    /// How long one attempt may take in a multi-rung ladder, and how long it
    /// may go without bootstrap progress before the next rung is tried.
    ///
    /// Not measured under censorship (bridges.md §3.4): Arti cannot report a
    /// blockage before 60 s and six attempts, and a warm directory cache shows
    /// ≈ 85 % even when the network is blocked, so the stall timer is what
    /// ends a blocked rung early; the cap bounds a slow-but-moving one.
    #[must_use]
    pub const fn policy(self) -> RungPolicy {
        match self {
            Self::Direct => RungPolicy {
                cap: Duration::from_secs(75),
                stall: Some(Duration::from_secs(40)),
            },
            Self::Obfs4 => RungPolicy {
                cap: Duration::from_secs(120),
                stall: Some(Duration::from_secs(60)),
            },
            Self::Snowflake => RungPolicy {
                cap: Duration::from_secs(180),
                stall: Some(Duration::from_secs(90)),
            },
        }
    }
}

impl fmt::Display for Rung {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Rung {
    type Err = SignalError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim() {
            "direct" => Ok(Self::Direct),
            "obfs4" => Ok(Self::Obfs4),
            "snowflake" => Ok(Self::Snowflake),
            other => Err(SignalError::Config(format!(
                "unknown Tor transport {other:?} (expected direct, obfs4 or snowflake)"
            ))),
        }
    }
}

/// Time limits for one rung (see [`Rung::policy`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RungPolicy {
    /// Give up after this long.
    pub cap: Duration,
    /// Give up after this long without bootstrap progress; `None` waits for the cap.
    pub stall: Option<Duration>,
}

/// A rung ready to apply to an Arti configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transport {
    /// Which rung.
    pub rung: Rung,
    /// Bridge lines (empty for [`Rung::Direct`]).
    pub bridges: Vec<String>,
    /// The `lyrebird` binary (`None` for [`Rung::Direct`]).
    pub lyrebird: Option<PathBuf>,
}

impl Transport {
    /// Plain Tor, no bridges.
    #[must_use]
    pub const fn direct() -> Self {
        Self {
            rung: Rung::Direct,
            bridges: Vec::new(),
            lyrebird: None,
        }
    }

    /// Configure `builder` for this transport.
    pub(crate) fn apply(&self, builder: &mut TorClientConfigBuilder) -> Result<()> {
        if self.rung == Rung::Direct {
            builder.bridges().enabled(BoolOrAuto::Explicit(false));
            return Ok(());
        }
        let lyrebird = self.lyrebird.as_ref().ok_or_else(|| {
            SignalError::Config(format!(
                "{} need the `{LYREBIRD}` pluggable transport, which was not found",
                self.rung.describe()
            ))
        })?;
        if self.bridges.is_empty() {
            return Err(SignalError::Config(format!(
                "no bridge lines for {}",
                self.rung.describe()
            )));
        }
        let mut protocols: Vec<&str> = Vec::new();
        for line in &self.bridges {
            // Arti's parse error quotes the offending token, which can be part of a
            // private bridge; `Ladder` has already dropped lines that do not parse.
            let bridge: BridgeConfigBuilder = line.parse().map_err(|_| {
                SignalError::Config("a bridge line could not be parsed (not shown)".to_owned())
            })?;
            builder.bridges().bridges().push(bridge);
            if let Some(protocol) = transport_of(line)
                && !protocols.contains(&protocol)
            {
                protocols.push(protocol);
            }
        }
        // One lyrebird process serves every protocol of the rung; Arti then
        // requires a CMETHOD for each before `CMETHODS DONE` (bridges.md §1.6).
        let names = protocols
            .iter()
            .map(|p| {
                p.parse()
                    .map_err(|e| SignalError::Config(format!("transport {p:?}: {e}")))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut pt = TransportConfigBuilder::default();
        // `new_literal`: an absolute path, no `~` or `${…}` expansion.
        pt.protocols(names).path(CfgPath::new_literal(lyrebird));
        builder.bridges().transports().push(pt);
        builder.bridges().enabled(BoolOrAuto::Explicit(true));
        Ok(())
    }
}

/// The first token of a bridge line when it names a transport `lyrebird`
/// serves (`obfs4 …`, `webtunnel …`, `snowflake …`; a leading `Bridge` is skipped).
fn transport_of(line: &str) -> Option<&'static str> {
    let mut words = line.split_whitespace();
    let mut first = words.next()?;
    if first.eq_ignore_ascii_case("bridge") {
        first = words.next()?;
    }
    LYREBIRD_PROTOCOLS
        .iter()
        .copied()
        .find(|p| first.eq_ignore_ascii_case(p))
}

/// Why a non-blank bridge line is not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineFault {
    /// Its transport is not one `lyrebird` serves.
    NotLyrebird,
    /// A line of this transport that does not parse.
    Unparsed(&'static str),
}

/// A trimmed, non-blank bridge line's transport, or why it is not used: the
/// one check that the ladder and [`Ladder::rejected_lines`] both make.
fn check_line(line: &str) -> std::result::Result<&'static str, LineFault> {
    let kind = transport_of(line).ok_or(LineFault::NotLyrebird)?;
    // Parsed here rather than first in `Transport::apply`, so a bad line
    // costs only itself, not its whole rung.
    let parses = line
        .parse::<BridgeConfigBuilder>()
        .ok()
        .and_then(|b| b.build().ok())
        .is_some();
    if parses {
        Ok(kind)
    } else {
        Err(LineFault::Unparsed(kind))
    }
}

/// The ordered transports one start will try, plus what was left out and why.
#[derive(Debug, Clone)]
pub struct Ladder {
    /// Rungs to try, in order.
    pub rungs: Vec<Transport>,
    /// Rungs left out (no `lyrebird`, no usable bridge lines), with the reason.
    pub skipped: Vec<(Rung, String)>,
    /// User bridge lines that were ignored, with the reason.
    pub rejected_lines: Vec<String>,
    /// Timeout for a ladder of one rung (`tor.bootstrap_timeout_secs`), which
    /// has nowhere to fall back to and so is not cut short by the stall timer.
    single_rung_timeout: Duration,
    /// Whether the rung that works is remembered: only in `auto` mode. A forced
    /// run (`--bridges obfs4 tor-check`) must not rewrite what `auto` starts from.
    learns: bool,
    /// What `auto` remembered when this ladder was built (`None` in the
    /// forced modes): the order came from it, and the next record follows it.
    remembered: Option<Remembered>,
    /// Whether reaching the network forgets what `auto` remembered: in
    /// `off` mode, which tries direct Tor alone, so that it working is the
    /// reset (`tornect --bridges off tor-check`, [`FORGET_COMMAND`]).
    forgets: bool,
}

impl Ladder {
    /// The ladder for `tor.bridges`, starting from the last rung that worked
    /// when the mode is `auto`.
    #[must_use]
    pub fn from_config(paths: &Paths, tor: &Tor) -> Self {
        Self::build(
            paths,
            tor,
            tor.bridges,
            find_lyrebird(tor.pt_path.as_deref()),
        )
    }

    /// The numbers (from 1) of the lines of `lines` that a ladder would leave
    /// out: a transport `lyrebird` does not serve, or a line that does not
    /// parse; a blank line is never among them. A bad line is named by this
    /// number only, never by its content: a private bridge is useful only
    /// while a censor does not know it.
    #[must_use]
    pub fn rejected_lines(lines: &[String]) -> Vec<usize> {
        lines
            .iter()
            .map(|l| l.trim())
            .enumerate()
            .filter(|(_, line)| !line.is_empty() && check_line(line).is_err())
            .map(|(i, _)| i + 1)
            .collect()
    }

    /// As [`Ladder::from_config`] with `mode` instead of `tor.bridges`
    /// (the CLI's `--bridges` override).
    #[must_use]
    pub fn with_mode(paths: &Paths, tor: &Tor, mode: BridgeMode) -> Self {
        Self::build(paths, tor, mode, find_lyrebird(tor.pt_path.as_deref()))
    }

    fn build(
        paths: &Paths,
        tor: &Tor,
        mode: BridgeMode,
        lyrebird: std::result::Result<PathBuf, String>,
    ) -> Self {
        let mut rejected_lines = Vec::new();
        let mut user_obfs4 = Vec::new();
        let mut user_snowflake = Vec::new();
        // Set even when every line of the transport is dropped: the owner asked
        // for private bridges there, so its public built-ins must not stand in.
        let (mut private_obfs4, mut private_snowflake) = (false, false);
        for (i, line) in tor.bridge_lines.iter().map(|l| l.trim()).enumerate() {
            if line.is_empty() {
                continue;
            }
            let n = i + 1;
            // Lines are named by their position only: a private bridge is useful
            // only while the censor does not know it, and for a vanilla line the
            // first token *is* its address (SLICE-A1 A1-5).
            let (kind, parses) = match check_line(line) {
                Ok(kind) => (kind, true),
                Err(LineFault::Unparsed(kind)) => (kind, false),
                Err(LineFault::NotLyrebird) => {
                    rejected_lines.push(format!(
                        "bridge line {n}: not an obfs4, webtunnel or snowflake bridge line"
                    ));
                    continue;
                }
            };
            if kind == "snowflake" {
                private_snowflake = true;
            } else {
                private_obfs4 = true;
            }
            if !parses {
                rejected_lines.push(format!("bridge line {n} ({kind}): could not be parsed"));
                continue;
            }
            if kind == "snowflake" {
                user_snowflake.push(line.to_owned());
            } else {
                user_obfs4.push(line.to_owned());
            }
        }
        let remembered = (mode == BridgeMode::Auto)
            .then(|| remembered(paths))
            .flatten();
        let order: Vec<Rung> = match mode {
            BridgeMode::Off => vec![Rung::Direct],
            BridgeMode::Obfs4 => vec![Rung::Obfs4],
            BridgeMode::Snowflake => vec![Rung::Snowflake],
            BridgeMode::Auto => auto_order(private_obfs4 || private_snowflake, remembered),
        };
        let mut rungs = Vec::new();
        let mut skipped = Vec::new();
        for rung in order {
            let pt = match (&lyrebird, rung.needs_pt()) {
                (_, false) => None,
                (Ok(path), true) => Some(path.clone()),
                (Err(reason), true) => {
                    skipped.push((rung, reason.clone()));
                    continue;
                }
            };
            // Private lines *replace* the public built-ins of their transport, as
            // in Tor Browser. Mixed, Arti contacts the public bridges too, and a
            // censor that lists them can find the private one by correlation
            // (SLICE-A1 A1-1).
            let bridges: Vec<String> = match rung {
                Rung::Direct => Vec::new(),
                Rung::Obfs4 if private_obfs4 => user_obfs4.clone(),
                Rung::Obfs4 => BUILTIN_OBFS4.iter().map(|l| (*l).to_owned()).collect(),
                Rung::Snowflake if private_snowflake => user_snowflake.clone(),
                Rung::Snowflake => BUILTIN_SNOWFLAKE.iter().map(|l| (*l).to_owned()).collect(),
            };
            if rung != Rung::Direct && bridges.is_empty() {
                skipped.push((
                    rung,
                    "none of the configured private bridge lines could be used".to_owned(),
                ));
                continue;
            }
            rungs.push(Transport {
                rung,
                bridges,
                lyrebird: pt,
            });
        }
        Self {
            rungs,
            skipped,
            rejected_lines,
            single_rung_timeout: Duration::from_secs(u64::from(tor.bootstrap_timeout_secs)),
            learns: mode == BridgeMode::Auto,
            remembered,
            forgets: mode == BridgeMode::Off,
        }
    }

    /// Whether the rung that works should be remembered (`auto` mode only).
    #[must_use]
    pub fn learns(&self) -> bool {
        self.learns
    }

    /// Settle the memory after a start of this ladder reached the network
    /// through `rung`, every rung before it having failed (the rungs are
    /// tried in order, `TorNode::start_auto`): `auto` remembers the rung
    /// and the run of starts on which direct Tor failed
    /// ([`Remembered::after`]), `off` forgets what `auto` remembered (direct
    /// Tor works from here), a forced bridge leaves it.
    pub(crate) fn reached(&self, paths: &Paths, rung: Rung) {
        if self.learns {
            let direct_failed = self
                .rungs
                .iter()
                .map(|t| t.rung)
                .take_while(|r| *r != rung)
                .any(|r| r == Rung::Direct);
            remember(
                paths,
                Remembered::after(self.remembered, rung, direct_failed),
            );
        } else if self.forgets {
            forget(paths);
        }
    }

    /// The time limits for `rung` in this ladder.
    #[must_use]
    pub fn policy(&self, rung: Rung) -> RungPolicy {
        if self.rungs.len() <= 1 {
            RungPolicy {
                cap: self.single_rung_timeout,
                stall: None,
            }
        } else {
            rung.policy()
        }
    }
}

/// The `auto` order (decision M1-38, amended after SLICE-A1 A1-2): direct Tor,
/// obfs4, Snowflake — except that
/// - with private bridge lines configured, direct Tor is not tried at all: the
///   owner has said Tor is blocked here, and a direct attempt would show the
///   network Tor handshakes from this address;
/// - the rung that worked last goes first, and once direct Tor has failed on
///   [`DEMOTE_DIRECT_AFTER`] starts in a row that a bridge then completed
///   ([`Remembered::demotes_direct`]), direct Tor goes last, so a newly
///   blocked bridge falls back to the other bridge before revealing Tor use;
/// - after fewer such failures direct Tor stays first and the bridge that
///   worked comes right after it (audit tor-embedding-2): one failure is no
///   evidence of censorship (a start before the network is up looks the
///   same), and a bridged start turns direct connections off (decision
///   M1-86), so one slow start must not turn them off for good.
fn auto_order(private_lines: bool, last: Option<Remembered>) -> Vec<Rung> {
    let mut order: Vec<Rung> = Rung::ALL
        .iter()
        .copied()
        .filter(|r| !(private_lines && *r == Rung::Direct))
        .collect();
    if let Some(last) = last
        && order.contains(&last.rung)
    {
        order.retain(|r| *r != last.rung);
        let direct_first = order.first() == Some(&Rung::Direct);
        if direct_first && !last.demotes_direct() {
            order.insert(1, last.rung);
        } else {
            order.insert(0, last.rung);
        }
        if last.demotes_direct()
            && let Some(i) = order.iter().position(|r| *r == Rung::Direct)
        {
            let direct = order.remove(i);
            order.push(direct);
        }
    }
    order
}

/// From how many starts in a row on which direct Tor failed and a bridge
/// then reached the network the `auto` ladder tries that bridge first and
/// direct Tor last (audit tor-embedding-2). Arti cannot tell a censored
/// network from one that is not up yet (bridges.md §3), so one failure, a
/// start right after boot or on a link that came back a minute later, only
/// moves the bridge to second place; a second in a row, on another start,
/// is what a censored network looks like.
pub const DEMOTE_DIRECT_AFTER: u32 = 2;

/// The command that checks direct Tor and, when it reaches the network,
/// forgets the bridge `auto` remembered: a start in `off` mode that reaches
/// the network does (`Ladder::reached`).
pub const FORGET_COMMAND: &str = "tornect --bridges off tor-check";

/// What the `auto` ladder remembers of its last start that reached the
/// network: `<state>/tor-transport` holds the rung, one word as every
/// version wrote it, and `<state>/tor-transport-failures` the run of direct
/// failures with the rung it belongs to (`obfs4 1`), a file of its own so
/// that v0.1.0-slice.2 and earlier, which read the first file whole, still
/// read the rung.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Remembered {
    /// The rung that reached the network.
    pub rung: Rung,
    /// For a bridge rung: on how many starts in a row direct Tor was tried,
    /// failed, and a bridge then reached the network. `None` when no count
    /// belongs to the rung: a file an earlier version wrote (or one whose
    /// rung an earlier version has rewritten since), or a bridge reached
    /// with private bridge lines, which never try direct Tor. `None` counts
    /// as [`DEMOTE_DIRECT_AFTER`]: such a file can be a censored user's,
    /// whose bridge order must hold.
    pub direct_failures: Option<u32>,
}

impl Remembered {
    /// Whether the next `auto` start tries this rung first and direct Tor
    /// last.
    #[must_use]
    pub fn demotes_direct(&self) -> bool {
        self.rung != Rung::Direct
            && self
                .direct_failures
                .is_none_or(|n| n >= DEMOTE_DIRECT_AFTER)
    }

    /// The rung the next `auto` start without private bridge lines tries
    /// first because of this memory: this rung when it is direct Tor or
    /// demotes it, `None` when direct Tor goes first anyway.
    #[must_use]
    pub fn leading(&self) -> Option<Rung> {
        (self.rung == Rung::Direct || self.demotes_direct()).then_some(self.rung)
    }

    /// What a start leaves after it reached the network through `rung`,
    /// remembering `prev` before it; `direct_failed`: direct Tor was tried
    /// on this start and failed. Direct Tor resets the run; a bridge after
    /// a direct failure extends the run of the bridge before it (any
    /// bridge: the failures are direct Tor's), or starts one; a bridge with
    /// direct Tor not tried (it went last, or private lines leave it out)
    /// keeps what was counted.
    #[must_use]
    pub fn after(prev: Option<Self>, rung: Rung, direct_failed: bool) -> Self {
        let counted = prev
            .filter(|prev| prev.rung != Rung::Direct)
            .map(|prev| prev.direct_failures);
        let direct_failures = match (rung, direct_failed, counted) {
            (Rung::Direct, ..) => Some(0),
            (_, true, Some(n)) => Some(n.unwrap_or(DEMOTE_DIRECT_AFTER).saturating_add(1)),
            (_, true, None) => Some(1),
            (_, false, Some(n)) => n,
            (_, false, None) => None,
        };
        Self {
            rung,
            direct_failures,
        }
    }

    /// For `doctor`, when the next `auto` start tries a bridge first: why,
    /// and how to undo it. The reset tries direct Tor, a Tor handshake a
    /// censoring network sees (decision M1-40), so the note says that before
    /// it recommends it to someone who may be censored.
    #[must_use]
    pub fn bridge_note(&self) -> Option<String> {
        if !self.demotes_direct() {
            return None;
        }
        let bridge = self.rung.describe();
        let why = match self.direct_failures {
            Some(n) => format!("{n} starts in a row needed a bridge (direct Tor failed)"),
            None => "an earlier start needed a bridge".to_owned(),
        };
        Some(format!(
            "{why}, so Tor tries {bridge} first and direct Tor last; if this network \
             does not block Tor, `{FORGET_COMMAND}` checks direct Tor (the network can \
             see that attempt) and, if it works, forgets the bridge"
        ))
    }
}

/// Find and check the `lyrebird` binary (decision M1-38; SLICE-A1 A1-3/A1-4).
///
/// `tor.pt_path` if set (and nothing else); otherwise the copy bundled next to
/// the executable or in its `pt/` directory; otherwise `$TORNECT_PT_DIR`. Never
/// `PATH`, and never a relative path: either would let the current directory or
/// any user-writable `PATH` entry choose what runs. A bundled or override binary
/// must match [`LYREBIRD_SHA256`] and, on Unix, must not be writable by group or
/// others; one that fails those checks is passed over for the next candidate,
/// each checked the same way (an installed copy's `~/.local/bin` may hold the
/// user's own unpinned `lyrebird` beside the pinned `pt/lyrebird` its install
/// wrote). `Err` carries the reason the bridged rungs are unavailable: every
/// candidate's reason, or that none was found.
pub fn find_lyrebird(explicit: Option<&Path>) -> std::result::Result<PathBuf, String> {
    let env_dir = std::env::var_os(PT_DIR_ENV)
        .filter(|d| !d.is_empty())
        .map(PathBuf::from);
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    find_lyrebird_in(
        explicit,
        exe_dir.as_deref(),
        env_dir.as_deref(),
        LYREBIRD_SHA256,
    )
}

fn find_lyrebird_in(
    explicit: Option<&Path>,
    exe_dir: Option<&Path>,
    env_dir: Option<&Path>,
    pin: Option<&str>,
) -> std::result::Result<PathBuf, String> {
    let (path, source) = match explicit {
        Some(path) => {
            if !path.is_absolute() {
                return Err(format!(
                    "tor.pt_path must be an absolute path to `{LYREBIRD}`"
                ));
            }
            if !path.is_file() {
                return Err(format!("tor.pt_path names no `{LYREBIRD}` file"));
            }
            (path.to_path_buf(), PtSource::Configured)
        }
        None => {
            let mut candidates: Vec<(PathBuf, PtSource)> = Vec::new();
            if let Some(dir) = exe_dir {
                candidates.push((dir.join(LYREBIRD), PtSource::Bundled));
                candidates.push((dir.join("pt").join(LYREBIRD), PtSource::Bundled));
            }
            if let Some(dir) = env_dir {
                candidates.push((dir.join(LYREBIRD), PtSource::DevOverride));
            }
            let mut refused: Vec<String> = Vec::new();
            for (path, source) in candidates
                .into_iter()
                .filter(|(p, _)| p.is_absolute() && p.is_file())
            {
                match check_lyrebird(&path, source, pin) {
                    Ok(()) => return Ok(path),
                    Err(why) => {
                        tracing::debug!(%why, "passing over a lyrebird candidate");
                        if !refused.contains(&why) {
                            refused.push(why);
                        }
                    }
                }
            }
            return Err(if refused.is_empty() {
                lyrebird_not_found()
            } else {
                refused.join("; ")
            });
        }
    };
    check_lyrebird(&path, source, pin)?;
    Ok(path)
}

/// Why no `lyrebird` runs when none was found.
fn lyrebird_not_found() -> String {
    format!(
        "`{LYREBIRD}` not found (put it next to the tornect executable, or set tor.pt_path; \
         developers: {PT_DIR_ENV})"
    )
}

/// The largest `lyrebird` [`bundled_lyrebird`] reads (lyrebird 0.10.0 is
/// about 19 MB on either platform).
const LYREBIRD_MAX: u64 = 64 * 1024 * 1024;

/// The running copy's own bundled `lyrebird`, for `tornect install` to put
/// beside the installed copy (the final audit before the release): where
/// [`find_lyrebird`] finds it with no `tor.pt_path` (beside the executable,
/// then its `pt/` folder, a candidate that fails a check passed over for
/// the next as there), never `$TORNECT_PT_DIR` or a configured path, and
/// only while this build pins one. Each candidate is opened once, on Unix
/// without waiting (`O_NONBLOCK`: a FIFO put at the name opens at once and
/// is refused by its type); every check is made on that handle (a regular
/// file, on Unix not writable by group or others, at most 64 MiB by its
/// size before anything is read), at most 64 MiB and one byte are read from
/// it, and those bytes must have the pinned SHA-256. Its path and bytes, or
/// why there is none to install.
pub fn bundled_lyrebird() -> std::result::Result<(PathBuf, Vec<u8>), String> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    bundled_lyrebird_in(exe_dir.as_deref(), LYREBIRD_SHA256)
}

/// [`bundled_lyrebird`] for the executable's folder `exe_dir` and the pin
/// `pin`.
pub fn bundled_lyrebird_in(
    exe_dir: Option<&Path>,
    pin: Option<&str>,
) -> std::result::Result<(PathBuf, Vec<u8>), String> {
    let Some(pin) = pin else {
        return Err(format!("this build pins no `{LYREBIRD}` for this platform"));
    };
    let Some(dir) = exe_dir.filter(|dir| dir.is_absolute()) else {
        return Err(lyrebird_not_found());
    };
    let mut refused: Vec<String> = Vec::new();
    for path in [dir.join(LYREBIRD), dir.join("pt").join(LYREBIRD)] {
        match read_pinned(&path, pin) {
            Ok(Some(bytes)) => return Ok((path, bytes)),
            Ok(None) => {}
            Err(why) => refused.push(why),
        }
    }
    Err(if refused.is_empty() {
        lyrebird_not_found()
    } else {
        refused.join("; ")
    })
}

/// The bytes of the `lyrebird` at `path`, read as [`bundled_lyrebird`]
/// reads a candidate: `None` when nothing is there, `Err` with the reason
/// when what is there fails a check.
fn read_pinned(path: &Path, pin: &str) -> std::result::Result<Option<Vec<u8>>, String> {
    use sha2::{Digest as _, Sha256};
    use std::io::Read as _;
    let at = path.display();
    let file = match open_no_wait(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot open `{LYREBIRD}` at {at}: {e}")),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot inspect `{LYREBIRD}` at {at}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("`{LYREBIRD}` at {at} is not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if meta.permissions().mode() & 0o022 != 0 {
            return Err(format!("`{LYREBIRD}` at {at} is writable by other users"));
        }
    }
    if meta.len() > LYREBIRD_MAX {
        return Err(format!("`{LYREBIRD}` at {at} is larger than 64 MiB"));
    }
    let mut bytes = Vec::new();
    file.take(LYREBIRD_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read `{LYREBIRD}` at {at}: {e}"))?;
    if bytes.len() as u64 > LYREBIRD_MAX {
        return Err(format!("`{LYREBIRD}` at {at} is larger than 64 MiB"));
    }
    if hex::encode(Sha256::digest(&bytes)) != pin {
        return Err(format!(
            "`{LYREBIRD}` at {at} is not the pinned lyrebird 0.10.0 (SHA-256 mismatch)"
        ));
    }
    Ok(Some(bytes))
}

/// Open `path` for reading, on Unix without waiting (`O_NONBLOCK`: a FIFO
/// opens at once instead of waiting for a writer, and is then refused by
/// its type) and never as a controlling terminal. A link at `path` is
/// followed, as the bridges' lookup follows it: every check is made on the
/// handle, so it is what was opened that is checked. Reads of a regular
/// file are not changed by `O_NONBLOCK`.
fn open_no_wait(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags};
        Ok(std::fs::File::from(rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        )?))
    }
    #[cfg(not(unix))]
    {
        std::fs::File::open(path)
    }
}

/// The integrity checks of [`find_lyrebird`].
fn check_lyrebird(
    path: &Path,
    source: PtSource,
    pin: Option<&str>,
) -> std::result::Result<(), String> {
    #[cfg(unix)]
    if source != PtSource::Configured {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(path)
            .map_err(|e| format!("cannot inspect `{LYREBIRD}`: {e}"))?
            .permissions()
            .mode();
        if mode & 0o022 != 0 {
            return Err(format!(
                "`{LYREBIRD}` at {} is writable by other users; refusing to run it",
                path.display()
            ));
        }
    }
    let digest = sha256_file(path).map_err(|e| format!("cannot read `{LYREBIRD}`: {e}"))?;
    match (pin, source) {
        (Some(pin), _) if digest == pin => Ok(()),
        (_, PtSource::Configured) => {
            tracing::warn!(
                path = %path.display(),
                sha256 = %digest,
                "tor.pt_path names a lyrebird this build does not pin; running it because \
                 it was configured explicitly"
            );
            Ok(())
        }
        (Some(_), _) => Err(format!(
            "`{LYREBIRD}` at {} is not the pinned lyrebird 0.10.0 (SHA-256 mismatch); \
             refusing to run it",
            path.display()
        )),
        (None, _) => Err(format!(
            "this build pins no `{LYREBIRD}` for this platform; set tor.pt_path to use one"
        )),
    }
}

/// Lowercase hex SHA-256 of a file.
fn sha256_file(path: &Path) -> std::io::Result<String> {
    use sha2::{Digest as _, Sha256};
    use std::io::Read as _;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// The rung that last reached `ready_for_traffic`, if one was recorded.
#[must_use]
pub fn last_good(paths: &Paths) -> Option<Rung> {
    std::fs::read_to_string(paths.tor_transport_file())
        .ok()
        .and_then(|s| s.parse().ok())
}

/// The file beside `<state>/tor-transport` that holds the run of direct
/// failures with its rung ([`Remembered`]).
fn failures_file(paths: &Paths) -> PathBuf {
    let file = paths.tor_transport_file();
    file.with_file_name("tor-transport-failures")
}

/// What the `auto` ladder remembers, if anything: [`last_good`] with the run
/// of direct failures that belongs to it.
#[must_use]
pub fn remembered(paths: &Paths) -> Option<Remembered> {
    let rung = last_good(paths)?;
    let direct_failures = match rung {
        Rung::Direct => Some(0),
        _ => std::fs::read_to_string(failures_file(paths))
            .ok()
            .and_then(|text| {
                let mut words = text.split_whitespace();
                let of: Rung = words.next()?.parse().ok()?;
                let n: u32 = words.next()?.parse().ok()?;
                (of == rung && words.next().is_none()).then_some(n)
            }),
    };
    Some(Remembered {
        rung,
        direct_failures,
    })
}

/// Write `contents` to `file` through a temporary file beside it.
fn write_replacing(file: &Path, contents: &str) -> std::io::Result<()> {
    let tmp = file.with_extension("tmp");
    std::fs::write(&tmp, contents).and_then(|()| std::fs::rename(&tmp, file))
}

/// Remove `file`; one that is not there is removed.
fn remove_if_present(file: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Record `memory` for the next `auto` start. The count first, the rung
/// last: a write cut short between the two leaves the old rung with a count
/// of another rung, which reads as no count, the side that keeps a bridge
/// order. Best effort: failing to write only costs the next start its
/// shortcut.
pub(crate) fn remember(paths: &Paths, memory: Remembered) {
    let count = failures_file(paths);
    let counted = match memory.direct_failures {
        Some(n) if memory.rung != Rung::Direct => {
            write_replacing(&count, &format!("{} {n}\n", memory.rung))
        }
        _ => remove_if_present(&count),
    };
    let written =
        counted.and_then(|()| write_replacing(&paths.tor_transport_file(), memory.rung.as_str()));
    if let Err(e) = written {
        tracing::debug!(error = %e, "could not record the Tor transport that worked");
    }
}

/// Forget what the `auto` ladder remembered, the rung first: the next `auto`
/// start tries direct Tor first (the reset, [`FORGET_COMMAND`]).
pub(crate) fn forget(paths: &Paths) {
    let forgotten = remove_if_present(&paths.tor_transport_file())
        .and_then(|()| remove_if_present(&failures_file(paths)));
    match forgotten {
        Ok(()) => tracing::debug!("forgot the Tor transport that worked last"),
        Err(e) => tracing::warn!(error = %e, "could not forget the Tor transport that worked last"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths() -> (tempfile::TempDir, Paths) {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(tmp.path().join("home"));
        paths.ensure().unwrap();
        (tmp, paths)
    }

    /// A stand-in binary, owner-only, with known contents.
    fn fake_lyrebird(dir: &Path) -> PathBuf {
        let path = dir.join(LYREBIRD);
        std::fs::write(&path, b"not really lyrebird").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        path
    }

    fn pin_of(path: &Path) -> String {
        sha256_file(path).unwrap()
    }

    const PRIVATE_OBFS4: &str =
        "obfs4 198.51.100.7:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=AAAA iat-mode=0";

    #[test]
    fn every_builtin_line_parses_as_an_arti_bridge() {
        for line in BUILTIN_OBFS4.iter().chain(BUILTIN_SNOWFLAKE) {
            let parsed: std::result::Result<BridgeConfigBuilder, _> = line.parse();
            assert!(parsed.is_ok(), "{line}: {:?}", parsed.err());
        }
        assert_eq!(BUILTIN_OBFS4.len(), 7);
        assert_eq!(BUILTIN_SNOWFLAKE.len(), 2);
        assert!(
            BUILTIN_OBFS4
                .iter()
                .all(|l| transport_of(l) == Some("obfs4"))
        );
        assert!(
            BUILTIN_SNOWFLAKE
                .iter()
                .all(|l| transport_of(l) == Some("snowflake"))
        );
    }

    #[test]
    fn auto_ladder_is_direct_then_obfs4_then_snowflake() {
        let (tmp, paths) = paths();
        let lyrebird = fake_lyrebird(tmp.path());
        let ladder = Ladder::build(&paths, &Tor::default(), BridgeMode::Auto, Ok(lyrebird));
        let order: Vec<Rung> = ladder.rungs.iter().map(|t| t.rung).collect();
        assert_eq!(order, vec![Rung::Direct, Rung::Obfs4, Rung::Snowflake]);
        assert!(ladder.skipped.is_empty());
        assert_eq!(ladder.rungs[1].bridges.len(), BUILTIN_OBFS4.len());
        assert_eq!(ladder.rungs[2].bridges.len(), BUILTIN_SNOWFLAKE.len());
        // A multi-rung ladder uses the per-rung policy, stall timer included.
        assert_eq!(ladder.policy(Rung::Direct), Rung::Direct.policy());
        assert!(ladder.learns());
    }

    fn order_of(ladder: &Ladder) -> Vec<Rung> {
        ladder.rungs.iter().map(|t| t.rung).collect()
    }

    fn memory(rung: Rung, direct_failures: Option<u32>) -> Remembered {
        Remembered {
            rung,
            direct_failures,
        }
    }

    /// SLICE-A1 A1-2: the rung that worked goes first, and once direct Tor
    /// failed on two starts in a row (audit tor-embedding-2), direct Tor
    /// goes last rather than second.
    #[test]
    fn the_last_rung_that_worked_goes_first_and_direct_goes_last() {
        let (tmp, paths) = paths();
        let lyrebird = fake_lyrebird(tmp.path());
        remember(&paths, memory(Rung::Snowflake, Some(2)));
        assert_eq!(last_good(&paths), Some(Rung::Snowflake));
        let ladder = Ladder::build(&paths, &Tor::default(), BridgeMode::Auto, Ok(lyrebird));
        assert_eq!(
            order_of(&ladder),
            vec![Rung::Snowflake, Rung::Obfs4, Rung::Direct]
        );
    }

    /// SLICE-A1 A1-2 and audit tor-embedding-2: the `auto` order rules in
    /// one place, for each count of direct failures and for a file an
    /// earlier version wrote (no count: as many as demote direct Tor).
    #[test]
    fn auto_order_rules() {
        use Rung::{Direct as D, Obfs4 as O, Snowflake as S};
        assert_eq!(auto_order(false, None), vec![D, O, S]);
        assert_eq!(auto_order(false, Some(memory(D, Some(0)))), vec![D, O, S]);
        // One failure: direct Tor stays first, the bridge that worked second.
        assert_eq!(auto_order(false, Some(memory(O, Some(1)))), vec![D, O, S]);
        assert_eq!(auto_order(false, Some(memory(S, Some(1)))), vec![D, S, O]);
        assert_eq!(auto_order(false, Some(memory(O, Some(0)))), vec![D, O, S]);
        // From the second in a row on, and for an old file: direct Tor last.
        for n in [Some(DEMOTE_DIRECT_AFTER), Some(3), Some(u32::MAX), None] {
            assert_eq!(
                auto_order(false, Some(memory(O, n))),
                vec![O, S, D],
                "{n:?}"
            );
            assert_eq!(
                auto_order(false, Some(memory(S, n))),
                vec![S, O, D],
                "{n:?}"
            );
        }
        // Private lines: the owner said Tor is blocked, so no direct probe at
        // all, whatever the count.
        assert_eq!(auto_order(true, None), vec![O, S]);
        assert_eq!(auto_order(true, Some(memory(D, Some(0)))), vec![O, S]);
        for n in [Some(0), Some(1), Some(2), None] {
            assert_eq!(auto_order(true, Some(memory(S, n))), vec![S, O], "{n:?}");
            assert_eq!(auto_order(true, Some(memory(O, n))), vec![O, S], "{n:?}");
        }
        assert_eq!(DEMOTE_DIRECT_AFTER, 2);
    }

    /// Audit tor-embedding-2: what a start leaves for the next. A direct
    /// failure before a bridge extends the run, a direct success resets
    /// it, and a bridged start that did not try direct Tor keeps it.
    #[test]
    fn the_run_of_direct_failures_grows_resets_and_carries() {
        use Rung::{Direct as D, Obfs4 as O, Snowflake as S};
        // A first transient failure: one, so direct Tor stays first.
        let one = Remembered::after(None, O, true);
        assert_eq!(one, memory(O, Some(1)));
        assert!(!one.demotes_direct());
        assert_eq!(one.leading(), None);
        // A second in a row, through either bridge: direct Tor goes last.
        let two = Remembered::after(Some(one), S, true);
        assert_eq!(two, memory(S, Some(2)));
        assert!(two.demotes_direct());
        assert_eq!(two.leading(), Some(S));
        // Bridged starts that left direct Tor last keep the run.
        assert_eq!(Remembered::after(Some(two), O, false), memory(O, Some(2)));
        // Direct Tor working ends it.
        let direct = Remembered::after(Some(two), D, false);
        assert_eq!(direct, memory(D, Some(0)));
        assert_eq!(direct.leading(), Some(D));
        assert_eq!(Remembered::after(Some(two), D, true), memory(D, Some(0)));
        // A failure after a direct success starts again at one.
        assert_eq!(Remembered::after(Some(direct), O, true), memory(O, Some(1)));
        // An old file's bridge with no count stays demoting, and one more
        // failure gives it a count above the threshold.
        assert_eq!(
            Remembered::after(Some(memory(O, None)), O, false),
            memory(O, None)
        );
        assert_eq!(
            Remembered::after(Some(memory(O, None)), S, true),
            memory(S, Some(DEMOTE_DIRECT_AFTER + 1))
        );
        // A bridge reached without trying direct Tor (private lines) after a
        // direct start or none: no count, which keeps a bridge order.
        assert_eq!(Remembered::after(Some(direct), O, false), memory(O, None));
        assert_eq!(Remembered::after(None, S, false), memory(S, None));
    }

    /// Audit tor-embedding-2: the count is persisted with its rung, in a
    /// file of its own; the one-word file an earlier version wrote still
    /// reads, as a bridge whose order holds.
    #[test]
    fn the_memory_round_trips_and_an_old_file_still_reads() {
        let (_tmp, paths) = paths();
        assert_eq!(remembered(&paths), None);
        for written in [
            memory(Rung::Obfs4, Some(1)),
            memory(Rung::Snowflake, Some(7)),
            memory(Rung::Obfs4, None),
            memory(Rung::Direct, Some(0)),
        ] {
            remember(&paths, written);
            assert_eq!(remembered(&paths), Some(written));
        }
        // The rung's file keeps the one word every version reads.
        remember(&paths, memory(Rung::Obfs4, Some(1)));
        assert_eq!(
            std::fs::read_to_string(paths.tor_transport_file()).unwrap(),
            "obfs4"
        );
        assert_eq!(
            std::fs::read_to_string(failures_file(&paths)).unwrap(),
            "obfs4 1\n"
        );
        // A file v0.1.0-slice.2 wrote: the word alone.
        std::fs::remove_file(failures_file(&paths)).unwrap();
        for old in ["obfs4", "snowflake\n", "direct"] {
            std::fs::write(paths.tor_transport_file(), old).unwrap();
            let read = remembered(&paths).unwrap();
            assert_eq!(read.rung.as_str(), old.trim());
            assert_eq!(read.demotes_direct(), read.rung != Rung::Direct, "{old:?}");
        }
        // An earlier version rewrote the rung since: the count is not its.
        remember(&paths, memory(Rung::Obfs4, Some(1)));
        std::fs::write(paths.tor_transport_file(), "snowflake").unwrap();
        assert_eq!(remembered(&paths), Some(memory(Rung::Snowflake, None)));
        // A count that does not parse is no count.
        for bad in [
            "snowflake",
            "snowflake x",
            "snowflake 1 2",
            "",
            "snowflake -1",
        ] {
            std::fs::write(failures_file(&paths), bad).unwrap();
            assert_eq!(
                remembered(&paths),
                Some(memory(Rung::Snowflake, None)),
                "{bad:?}"
            );
        }
    }

    /// Audit tor-embedding-2: a ladder that reaches the network settles the
    /// memory: `auto` counts the starts on which direct Tor, tried before
    /// the rung that worked, failed, `off` forgets (the documented reset,
    /// after which `auto` starts with direct Tor again), a forced bridge
    /// leaves it as it was.
    #[test]
    fn auto_counts_off_forgets_and_a_forced_bridge_keeps_the_memory() {
        use Rung::{Direct as D, Obfs4 as O, Snowflake as S};
        let (tmp, paths) = paths();
        let lyrebird = fake_lyrebird(tmp.path());
        let ladder = |mode| Ladder::build(&paths, &Tor::default(), mode, Ok(lyrebird.clone()));
        // A slow start: direct Tor failed, obfs4 worked. Direct Tor stays
        // first, obfs4 next.
        ladder(BridgeMode::Auto).reached(&paths, O);
        assert_eq!(remembered(&paths), Some(memory(O, Some(1))));
        assert_eq!(order_of(&ladder(BridgeMode::Auto)), [D, O, S]);
        // A second in a row (direct Tor and obfs4 failed, Snowflake worked):
        // now the bridge goes first and direct Tor last.
        ladder(BridgeMode::Auto).reached(&paths, S);
        assert_eq!(remembered(&paths), Some(memory(S, Some(2))));
        assert_eq!(order_of(&ladder(BridgeMode::Auto)), [S, O, D]);
        // Bridged starts that do not reach direct Tor keep the run.
        ladder(BridgeMode::Auto).reached(&paths, S);
        assert_eq!(remembered(&paths), Some(memory(S, Some(2))));
        ladder(BridgeMode::Auto).reached(&paths, O);
        assert_eq!(remembered(&paths), Some(memory(O, Some(2))));
        // A forced bridge changes nothing.
        ladder(BridgeMode::Snowflake).reached(&paths, S);
        ladder(BridgeMode::Obfs4).reached(&paths, O);
        assert_eq!(remembered(&paths), Some(memory(O, Some(2))));
        // `--bridges off` reaching the network forgets it.
        ladder(BridgeMode::Off).reached(&paths, D);
        assert_eq!(remembered(&paths), None);
        assert!(!paths.tor_transport_file().exists());
        assert!(!failures_file(&paths).exists());
        assert_eq!(order_of(&ladder(BridgeMode::Auto)), [D, O, S]);
        // Forgetting nothing is no error.
        ladder(BridgeMode::Off).reached(&paths, D);
        assert_eq!(remembered(&paths), None);
        // An old file's bridge holds its order until direct Tor works.
        std::fs::write(paths.tor_transport_file(), "obfs4").unwrap();
        assert_eq!(order_of(&ladder(BridgeMode::Auto)), [O, S, D]);
        ladder(BridgeMode::Auto).reached(&paths, O);
        assert_eq!(remembered(&paths), Some(memory(O, None)));
        ladder(BridgeMode::Auto).reached(&paths, D);
        assert_eq!(remembered(&paths), Some(memory(D, Some(0))));
        assert_eq!(order_of(&ladder(BridgeMode::Auto)), [D, O, S]);
    }

    /// Audit tor-embedding-2: private bridge lines keep direct Tor out of
    /// the ladder whatever the memory says, and their bridged starts never
    /// make a count that would let direct Tor go first once they are gone.
    #[test]
    fn private_lines_skip_direct_tor_whatever_the_memory() {
        let (tmp, paths) = paths();
        let lyrebird = fake_lyrebird(tmp.path());
        let tor = Tor {
            bridge_lines: vec![PRIVATE_OBFS4.to_owned()],
            ..Tor::default()
        };
        for memo in [
            memory(Rung::Direct, Some(0)),
            memory(Rung::Obfs4, Some(1)),
            memory(Rung::Snowflake, None),
        ] {
            remember(&paths, memo);
            let ladder = Ladder::build(&paths, &tor, BridgeMode::Auto, Ok(lyrebird.clone()));
            assert!(!order_of(&ladder).contains(&Rung::Direct), "{memo:?}");
        }
        remember(&paths, memory(Rung::Direct, Some(0)));
        Ladder::build(&paths, &tor, BridgeMode::Auto, Ok(lyrebird.clone()))
            .reached(&paths, Rung::Obfs4);
        let left = remembered(&paths).unwrap();
        assert!(left.demotes_direct(), "{left:?}");
    }

    /// Audit tor-embedding-2: `doctor`'s note says how many starts needed a
    /// bridge and how to reset it, only while the bridge goes first.
    #[test]
    fn the_bridge_note_counts_the_starts_and_names_the_reset() {
        let note = memory(Rung::Obfs4, Some(3)).bridge_note().unwrap();
        assert!(
            note.starts_with("3 starts in a row needed a bridge"),
            "{note}"
        );
        assert!(note.contains("obfs4 bridges first"), "{note}");
        assert!(note.contains("`tornect --bridges off tor-check`"), "{note}");
        let old = memory(Rung::Snowflake, None).bridge_note().unwrap();
        assert!(old.starts_with("an earlier start needed a bridge"), "{old}");
        assert!(old.contains(FORGET_COMMAND), "{old}");
        // The reset tries direct Tor, which a censoring network sees (decision
        // M1-40): the note says so before it recommends it.
        for note in [note, old] {
            let reset = note.find(FORGET_COMMAND).unwrap();
            assert!(
                note[..reset].ends_with("if this network does not block Tor, `"),
                "{note}"
            );
            assert!(
                note[reset..].contains("(the network can see that attempt)"),
                "{note}"
            );
        }
        assert_eq!(memory(Rung::Obfs4, Some(1)).bridge_note(), None);
        assert_eq!(memory(Rung::Direct, Some(0)).bridge_note(), None);
    }

    #[test]
    fn without_lyrebird_only_direct_remains_and_the_gap_is_reported() {
        let (_tmp, paths) = paths();
        let ladder = Ladder::build(
            &paths,
            &Tor::default(),
            BridgeMode::Auto,
            Err("`lyrebird` not found".to_owned()),
        );
        assert_eq!(ladder.rungs.len(), 1);
        assert_eq!(ladder.rungs[0].rung, Rung::Direct);
        let skipped: Vec<Rung> = ladder.skipped.iter().map(|(r, _)| *r).collect();
        assert_eq!(skipped, vec![Rung::Obfs4, Rung::Snowflake]);
        assert!(ladder.skipped[0].1.contains("not found"));
        // One rung left: nowhere to fall back to, so no stall cut-off.
        assert_eq!(ladder.policy(Rung::Direct).stall, None);
    }

    /// Forced modes have one rung and, SLICE-A1 A1-2, never rewrite the rung
    /// `auto` starts from.
    #[test]
    fn forced_modes_have_one_rung_and_do_not_learn() {
        let (tmp, paths) = paths();
        let lyrebird = fake_lyrebird(tmp.path());
        for (mode, rung) in [
            (BridgeMode::Off, Rung::Direct),
            (BridgeMode::Obfs4, Rung::Obfs4),
            (BridgeMode::Snowflake, Rung::Snowflake),
        ] {
            let ladder = Ladder::build(&paths, &Tor::default(), mode, Ok(lyrebird.clone()));
            assert_eq!(ladder.rungs.len(), 1, "{mode:?}");
            assert_eq!(ladder.rungs[0].rung, rung);
            let policy = ladder.policy(rung);
            assert_eq!(policy.stall, None);
            assert_eq!(policy.cap, Duration::from_secs(180));
            assert!(!ladder.learns(), "{mode:?}");
        }
    }

    /// SLICE-A1 A1-1: private lines *replace* the built-ins of their transport
    /// (and only of their transport), and a line that is not a bridge line is
    /// named by its position, never by its content (A1-5).
    #[test]
    fn private_lines_replace_the_builtins_of_their_transport() {
        let (tmp, paths) = paths();
        let lyrebird = fake_lyrebird(tmp.path());
        let tor = Tor {
            bridge_lines: vec![
                PRIVATE_OBFS4.to_owned(),
                "meek_lite 192.0.2.20:80 url=https://example.invalid".to_owned(),
                "   ".to_owned(),
                "198.51.100.9:443 4352E58420E68F5E40BF7C74FADDCCD9D1349413".to_owned(),
            ],
            ..Tor::default()
        };
        let ladder = Ladder::build(&paths, &tor, BridgeMode::Auto, Ok(lyrebird));
        let order: Vec<Rung> = ladder.rungs.iter().map(|t| t.rung).collect();
        assert_eq!(order, vec![Rung::Obfs4, Rung::Snowflake], "no direct probe");
        assert_eq!(ladder.rungs[0].bridges, vec![PRIVATE_OBFS4.to_owned()]);
        assert_eq!(ladder.rungs[1].bridges.len(), BUILTIN_SNOWFLAKE.len());
        assert_eq!(ladder.rejected_lines.len(), 2);
        for line in &ladder.rejected_lines {
            assert!(
                !line.contains("192.0.2.20") && !line.contains("198.51"),
                "{line}"
            );
        }
        assert!(ladder.rejected_lines[1].starts_with("bridge line 4:"));
    }

    /// SLICE-A1 A1-6: a line that does not parse costs only itself and is not
    /// quoted; if it was the only private line of its transport, that rung is
    /// skipped rather than silently falling back to the public built-ins.
    #[test]
    fn an_unparsable_private_line_is_dropped_without_quoting_it() {
        let (tmp, paths) = paths();
        let lyrebird = fake_lyrebird(tmp.path());
        let secretish = "obfs4 198.51.100.7:443 NOTAFINGERPRINT cert=SECRETCERT iat-mode=0";
        let tor = Tor {
            bridge_lines: vec![secretish.to_owned()],
            ..Tor::default()
        };
        let ladder = Ladder::build(&paths, &tor, BridgeMode::Auto, Ok(lyrebird));
        assert_eq!(ladder.rejected_lines.len(), 1);
        let msg = &ladder.rejected_lines[0];
        assert!(msg.contains("could not be parsed"), "{msg}");
        assert!(
            !msg.contains("SECRETCERT") && !msg.contains("198.51"),
            "{msg}"
        );
        let order: Vec<Rung> = ladder.rungs.iter().map(|t| t.rung).collect();
        assert_eq!(order, vec![Rung::Snowflake]);
        assert!(ladder.skipped.iter().any(|(r, _)| *r == Rung::Obfs4));
    }

    /// SLICE-A1 A1-3: a bundled binary runs only if it matches the pin, and is
    /// preferred over the developer override.
    #[test]
    fn a_bundled_lyrebird_runs_only_if_it_matches_the_pin() {
        let exe = tempfile::tempdir().unwrap();
        let dev = tempfile::tempdir().unwrap();
        let bundled = fake_lyrebird(exe.path());
        fake_lyrebird(dev.path());
        let pin = pin_of(&bundled);
        assert_eq!(
            find_lyrebird_in(None, Some(exe.path()), Some(dev.path()), Some(&pin)),
            Ok(bundled.clone())
        );
        let wrong = "0".repeat(64);
        let err = find_lyrebird_in(None, Some(exe.path()), None, Some(&wrong)).unwrap_err();
        assert!(err.contains("not the pinned lyrebird"), "{err}");
        let err = find_lyrebird_in(None, Some(exe.path()), None, None).unwrap_err();
        assert!(err.contains("pins no"), "{err}");
    }

    /// The final audit before the release: what `tornect install` copies is
    /// the running copy's own pinned lyrebird (beside it, or in its `pt/`
    /// folder), read from one handle: never the developers' folder, never
    /// one that is not the pin, never one others can write to, and none
    /// from a build that pins none.
    #[test]
    fn the_lyrebird_to_install_is_the_running_copys_pinned_one() {
        let exe = tempfile::tempdir().unwrap();
        let pt = exe.path().join("pt");
        std::fs::create_dir(&pt).unwrap();
        let bundled = fake_lyrebird(&pt);
        let pin = pin_of(&bundled);
        assert_eq!(
            bundled_lyrebird_in(Some(exe.path()), Some(&pin)),
            Ok((bundled.clone(), b"not really lyrebird".to_vec()))
        );
        let wrong = "0".repeat(64);
        let err = bundled_lyrebird_in(Some(exe.path()), Some(&wrong)).unwrap_err();
        assert!(err.contains("not the pinned lyrebird"), "{err}");
        let err = bundled_lyrebird_in(Some(exe.path()), None).unwrap_err();
        assert!(err.contains("pins no"), "{err}");
        // A developers' copy is not the running copy's: nothing to install.
        let bare = tempfile::tempdir().unwrap();
        let err = bundled_lyrebird_in(Some(bare.path()), Some(&pin)).unwrap_err();
        assert!(err.contains("not found"), "{err}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&bundled, std::fs::Permissions::from_mode(0o770)).unwrap();
            let err = bundled_lyrebird_in(Some(exe.path()), Some(&pin)).unwrap_err();
            assert!(err.contains("writable by other users"), "{err}");
        }
    }

    /// The security review of the final pass: a bundled candidate that fails
    /// its checks is passed over for the next, each checked the same way, by
    /// the bridges' lookup and by what `tornect install` carries alike: an
    /// installed copy's `~/.local/bin` may hold the user's own unpinned
    /// `lyrebird` beside the pinned `pt/lyrebird` its install wrote, which
    /// before was shadowed and every bridged rung refused. With no candidate
    /// passing, each reason is given.
    #[test]
    fn a_bundled_lyrebird_that_fails_is_passed_over_for_the_next() {
        let exe = tempfile::tempdir().unwrap();
        let pt = exe.path().join("pt");
        std::fs::create_dir(&pt).unwrap();
        let pinned = fake_lyrebird(&pt);
        let pin = pin_of(&pinned);
        let own = exe.path().join(LYREBIRD);
        std::fs::write(&own, b"the user's own build").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert_eq!(
            find_lyrebird_in(None, Some(exe.path()), None, Some(&pin)),
            Ok(pinned.clone())
        );
        assert_eq!(
            bundled_lyrebird_in(Some(exe.path()), Some(&pin)),
            Ok((pinned.clone(), b"not really lyrebird".to_vec()))
        );
        let wrong = "0".repeat(64);
        for err in [
            find_lyrebird_in(None, Some(exe.path()), None, Some(&wrong)).unwrap_err(),
            bundled_lyrebird_in(Some(exe.path()), Some(&wrong)).unwrap_err(),
        ] {
            assert!(err.contains(&own.display().to_string()), "{err}");
            assert!(err.contains(&pinned.display().to_string()), "{err}");
        }
        // A build that pins none says so once, not once per candidate.
        let err = find_lyrebird_in(None, Some(exe.path()), None, None).unwrap_err();
        assert_eq!(err.matches("pins no").count(), 1, "{err}");
    }

    /// The security review of the final pass: what `tornect install` reads
    /// is opened once and checked on that handle, its size before anything
    /// is read (before, the whole file was hashed by path first, with no
    /// cap), and a FIFO at the name is opened without waiting and passed
    /// over, never waited on.
    #[cfg(unix)]
    #[test]
    fn the_lyrebird_to_install_is_size_checked_before_it_is_read_and_never_waited_on() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::sync::mpsc;
        fn in_time<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || tx.send(f()));
            rx.recv_timeout(Duration::from_secs(10))
                .expect("it waited on a FIFO")
        }
        let exe = tempfile::tempdir().unwrap();
        let huge = exe.path().join(LYREBIRD);
        let file = std::fs::File::create(&huge).unwrap();
        file.set_len(LYREBIRD_MAX + 1).unwrap();
        drop(file);
        std::fs::set_permissions(&huge, std::fs::Permissions::from_mode(0o755)).unwrap();
        let pin = "0".repeat(64);
        let err = bundled_lyrebird_in(Some(exe.path()), Some(&pin)).unwrap_err();
        assert!(err.contains("larger than 64 MiB"), "{err}");

        std::fs::remove_file(&huge).unwrap();
        // POSIX's `mkfifo` utility, on every Unix: rustix has no `mknodat` or
        // `mkfifoat` for Apple targets (macOS CI's first build, 2026-12-01),
        // and this crate forbids unsafe code.
        let made = std::process::Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(&huge)
            .status()
            .unwrap();
        assert!(made.success(), "mkfifo: {made}");
        let dir = exe.path().to_path_buf();
        let err =
            in_time(move || bundled_lyrebird_in(Some(&dir), Some(&"0".repeat(64)))).unwrap_err();
        assert!(err.contains("is not a regular file"), "{err}");
        let pt = exe.path().join("pt");
        std::fs::create_dir(&pt).unwrap();
        let pinned = fake_lyrebird(&pt);
        let pin = pin_of(&pinned);
        let dir = exe.path().to_path_buf();
        assert_eq!(
            in_time(move || bundled_lyrebird_in(Some(&dir), Some(&pin))),
            Ok((pinned, b"not really lyrebird".to_vec()))
        );
    }

    /// SLICE-A1 A1-4: relative candidates are never used — they would resolve
    /// against whatever directory Tornect was started from.
    #[test]
    fn relative_lyrebird_paths_are_never_used() {
        let err = find_lyrebird_in(Some(Path::new("lyrebird")), None, None, None).unwrap_err();
        assert!(err.contains("absolute"), "{err}");
        let err = find_lyrebird_in(None, None, Some(Path::new("relative/dir")), None).unwrap_err();
        assert!(err.contains("not found"), "{err}");
    }

    /// SLICE-A1 A1-3: a binary other users can modify is refused.
    #[cfg(unix)]
    #[test]
    fn a_lyrebird_writable_by_others_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let exe = tempfile::tempdir().unwrap();
        let bundled = fake_lyrebird(exe.path());
        let pin = pin_of(&bundled);
        std::fs::set_permissions(&bundled, std::fs::Permissions::from_mode(0o775)).unwrap();
        let err = find_lyrebird_in(None, Some(exe.path()), None, Some(&pin)).unwrap_err();
        assert!(err.contains("writable by other users"), "{err}");
    }

    /// An explicit `tor.pt_path` is used alone, and may run a build this
    /// binary does not pin (the owner chose it; the mismatch is logged).
    #[test]
    fn explicit_pt_path_is_used_alone_and_may_be_unpinned() {
        let tmp = tempfile::tempdir().unwrap();
        let exe = tempfile::tempdir().unwrap();
        let present = fake_lyrebird(tmp.path());
        let bundled = fake_lyrebird(exe.path());
        let wrong = "0".repeat(64);
        assert_eq!(
            find_lyrebird_in(Some(&present), Some(exe.path()), None, Some(&wrong)),
            Ok(present.clone())
        );
        assert_ne!(present, bundled);
        let missing = tmp.path().join("nope").join(LYREBIRD);
        assert!(find_lyrebird_in(Some(&missing), Some(exe.path()), None, None).is_err());
    }

    #[test]
    fn rung_names_round_trip() {
        for rung in Rung::ALL {
            assert_eq!(rung.as_str().parse::<Rung>().unwrap(), rung);
        }
        assert!("meek".parse::<Rung>().is_err());
    }

    #[test]
    fn transports_apply_to_an_arti_config() {
        let tmp = tempfile::tempdir().unwrap();
        let lyrebird = fake_lyrebird(tmp.path());
        for rung in Rung::ALL {
            let mut builder = TorClientConfigBuilder::from_directories(
                tmp.path().join("s"),
                tmp.path().join("c"),
            );
            let transport = match rung {
                Rung::Direct => Transport::direct(),
                Rung::Obfs4 => Transport {
                    rung,
                    bridges: BUILTIN_OBFS4.iter().map(|l| (*l).to_owned()).collect(),
                    lyrebird: Some(lyrebird.clone()),
                },
                Rung::Snowflake => Transport {
                    rung,
                    bridges: BUILTIN_SNOWFLAKE.iter().map(|l| (*l).to_owned()).collect(),
                    lyrebird: Some(lyrebird.clone()),
                },
            };
            transport.apply(&mut builder).unwrap();
            builder.build().unwrap_or_else(|e| panic!("{rung}: {e}"));
        }
        // A bridged rung without the binary is a config error, not a silent direct fallback.
        let mut builder =
            TorClientConfigBuilder::from_directories(tmp.path().join("s"), tmp.path().join("c"));
        let err = Transport {
            rung: Rung::Obfs4,
            bridges: vec![BUILTIN_OBFS4[0].to_owned()],
            lyrebird: None,
        }
        .apply(&mut builder)
        .unwrap_err();
        assert!(matches!(err, SignalError::Config(_)), "{err}");
    }

    /// The settings page's check is the builder's: the numbers it gives are
    /// exactly the lines the ladder leaves out, by position (a transport
    /// `lyrebird` does not serve, a line that does not parse), blank lines
    /// never among them.
    #[test]
    fn rejected_lines_agrees_with_the_builder() {
        let (tmp, paths) = paths();
        let lyrebird = fake_lyrebird(tmp.path());
        let lines = vec![
            PRIVATE_OBFS4.to_owned(),
            "meek_lite 192.0.2.20:80 url=https://example.invalid".to_owned(),
            "   ".to_owned(),
            "obfs4 198.51.100.7:443 NOTAFINGERPRINT cert=SECRETCERT iat-mode=0".to_owned(),
            "198.51.100.9:443 4352E58420E68F5E40BF7C74FADDCCD9D1349413".to_owned(),
            BUILTIN_SNOWFLAKE[0].to_owned(),
        ];
        let tor = Tor {
            bridge_lines: lines.clone(),
            ..Tor::default()
        };
        let ladder = Ladder::build(&paths, &tor, BridgeMode::Auto, Ok(lyrebird));
        let built: Vec<usize> = ladder
            .rejected_lines
            .iter()
            .map(|message| {
                let rest = message.strip_prefix("bridge line ").expect(message);
                let digits = rest.split(|c: char| !c.is_ascii_digit()).next().unwrap();
                digits.parse().unwrap()
            })
            .collect();
        assert_eq!(built, [2, 4, 5]);
        assert_eq!(Ladder::rejected_lines(&lines), built);
        assert!(Ladder::rejected_lines(&[]).is_empty());
        assert!(Ladder::rejected_lines(&["  ".to_owned()]).is_empty());
    }
}
