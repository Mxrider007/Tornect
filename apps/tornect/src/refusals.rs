//! `tornect devices --clear-refusals` (finding premortem-e2e-6): lift the
//! temporary refusal of pairing that a device earned when the person here
//! refused its pairing requests again and again (`docs/PLAN.md` §B.3, decision
//! M1-9), for one device or for all, and forget their count of refusals.
//!
//! It grants nothing: a device let go of here still pairs only through the
//! code comparison and a person's answer. It runs only while no host serves
//! this home, and holds the host lock while it works, so no host can start
//! (and keep, then write back, the refusals it had in memory) in between.
//! Each record it removes leaves a `pair_rejected` line with the detail
//! [`REFUSALS_CLEARED`] in `sessions.log` (an event kind the published
//! v0.1.0-slice.2 reader knows; a kind it does not know would make it skip
//! the line).

use anyhow::Context as _;
use tornect_core::Paths;
use tornect_core::id::DeviceId;
use tornect_core::session_log::{Actor, SessionEvent, SessionLog, SessionRecord};
use tornect_core::trusted::{self, PeerBan, TrustedDevices};

use crate::host::HostLock;

/// The `detail` of the `pair_rejected` line `tornect devices
/// --clear-refusals` writes for each device it let go of. Not a wire code.
pub(crate) const REFUSALS_CLEARED: &str = "REFUSALS_CLEARED";

/// The word that names every device.
pub(crate) const ALL: &str = "all";

/// `tornect devices --clear-refusals <which>`: print what was done.
pub fn clear_refusals(paths: &Paths, which: &str) -> anyhow::Result<()> {
    for line in clear(paths, which, trusted::unix_now())? {
        println!("{line}");
    }
    Ok(())
}

/// Lift the refusals `which` names (a device's fingerprint or ID, or
/// [`ALL`]) at `now`, and say what was done, one line each.
pub(crate) fn clear(paths: &Paths, which: &str, now: u64) -> anyhow::Result<Vec<String>> {
    if let Some(holder) = HostLock::holder(paths) {
        anyhow::bail!(host_running(paths, &holder));
    }
    let _lock = HostLock::acquire(paths)
        .map_err(|e| anyhow::anyhow!("{}", host_running(paths, &format!("{e:#}"))))?;
    let file = paths.trusted_devices_file();
    let mut devices = TrustedDevices::load(&file)?;
    let target = if which.trim().eq_ignore_ascii_case(ALL) {
        None
    } else {
        match find(&devices.bans, which) {
            Some(device) => Some(device),
            None => anyhow::bail!(no_such_refusal(which, &devices.bans, now)),
        }
    };
    let gone = devices.clear_refusals(target.as_ref());
    if gone.is_empty() {
        return Ok(vec![
            "No device is refused or has refusals counted here: nothing to clear.".to_owned(),
        ]);
    }
    devices.coarsen(now);
    devices.save(&file)?;
    let log = SessionLog::new(paths.sessions_log());
    for ban in &gone {
        log.append(
            &SessionRecord::now(SessionEvent::PairRejected)
                .device(ban.device)
                .detail(REFUSALS_CLEARED)
                .by(Actor::Cli),
        )
        .context("the refusals were cleared, but sessions.log could not record it")?;
    }
    let mut lines: Vec<String> = gone.iter().map(|ban| row(ban, now)).collect();
    lines.insert(
        0,
        format!(
            "Cleared the pairing refusals of {} device(s); each may ask to pair again, and is \
             paired only if the codes match and someone here says yes:",
            gone.len()
        ),
    );
    Ok(lines)
}

/// The record `which` names: a fingerprint (with or without its dashes, in
/// any case) or a whole device ID.
fn find(bans: &[PeerBan], which: &str) -> Option<DeviceId> {
    let wanted: String = which
        .trim()
        .chars()
        .filter(|c| *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let by_id = which.trim().parse::<DeviceId>().ok();
    bans.iter().map(|b| b.device).find(|d| {
        Some(*d) == by_id || (!wanted.is_empty() && d.fingerprint().replace('-', "") == wanted)
    })
}

/// One record as the command shows it: the fingerprint, the refusals
/// counted and whether pairing is refused now.
fn row(ban: &PeerBan, now: u64) -> String {
    let state = match ban.temp_ban_until.filter(|&until| until > now) {
        Some(until) => format!(
            "refused for about {} more min",
            until.saturating_sub(now).div_ceil(60)
        ),
        None => "not refused now".to_owned(),
    };
    format!(
        "  {}  ({} refusal(s) counted; {state})",
        ban.device.fingerprint(),
        ban.reject_count
    )
}

/// What the command says when `which` names no record.
fn no_such_refusal(which: &str, bans: &[PeerBan], now: u64) -> String {
    if bans.is_empty() {
        return format!(
            "no device has pairing refusals counted here, so there is nothing to clear for \
             {which:?}"
        );
    }
    let rows: Vec<String> = bans.iter().map(|ban| row(ban, now)).collect();
    format!(
        "no device with pairing refusals here matches {which:?}; give one of these \
         fingerprints, or `{ALL}`:\n{}",
        rows.join("\n")
    )
}

/// What the command says while a host serves the home.
fn host_running(paths: &Paths, holder: &str) -> String {
    format!(
        "a Tornect host is running for {} ({holder}); it keeps the refusals in memory and \
         would write them back. Quit Tornect's window, or stop `tornect host` (Ctrl-C), then \
         run this again",
        paths.state_dir.display()
    )
}

#[cfg(test)]
mod tests {
    use tornect_core::trusted::BanPolicy;

    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn dev(b: u8) -> DeviceId {
        DeviceId::from_bytes([b; 32])
    }

    /// A home whose trusted-devices file pins one device and holds the
    /// refusals of two others: one refused now, one with a refusal counted.
    fn home() -> (tempfile::TempDir, Paths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::from_home(dir.path());
        paths.ensure().unwrap();
        let mut devices = TrustedDevices::default();
        devices.pin(dev(1), "Laptop", NOW - 100);
        let policy = BanPolicy::default();
        for _ in 0..3 {
            devices.record_reject(dev(2), NOW - 60, &policy);
        }
        devices.record_reject(dev(3), NOW - 60, &policy);
        devices.save(&paths.trusted_devices_file()).unwrap();
        (dir, paths)
    }

    fn records(paths: &Paths) -> Vec<SessionRecord> {
        SessionLog::new(paths.sessions_log()).read_all().unwrap()
    }

    /// Finding premortem-e2e-6: one device's refusals are lifted by its
    /// fingerprint, in any case and without dashes, and only its own: its
    /// ban and its count go, the pairing of another device and the other
    /// refused device stay, and `sessions.log` says so with a line the
    /// published reader knows (`pair_rejected`, detail `REFUSALS_CLEARED`,
    /// by the command line). Nothing is pinned.
    #[test]
    fn one_devices_refusals_are_cleared_and_logged() {
        let (_dir, paths) = home();
        let banned = dev(2);
        assert!(
            TrustedDevices::load(&paths.trusted_devices_file())
                .unwrap()
                .banned_until(&banned, NOW)
                .is_some()
        );
        let which = banned.fingerprint().replace('-', "").to_ascii_uppercase();
        let said = clear(&paths, &which, NOW).unwrap();
        assert!(said[0].contains("1 device(s)"), "{said:?}");
        assert!(said[1].contains(&banned.fingerprint()), "{said:?}");
        let after = TrustedDevices::load(&paths.trusted_devices_file()).unwrap();
        assert_eq!(after.banned_until(&banned, NOW), None);
        assert!(
            after.bans.iter().all(|b| b.device != banned),
            "the count is gone"
        );
        assert_eq!(after.bans.len(), 1, "the other device's count stays");
        assert!(after.is_trusted(&dev(1)));
        assert!(!after.is_trusted(&banned), "nothing is pinned");
        let log = records(&paths);
        assert_eq!(log.len(), 1, "{log:?}");
        assert_eq!(log[0].event, SessionEvent::PairRejected);
        assert_eq!(log[0].detail.as_deref(), Some(REFUSALS_CLEARED));
        assert_eq!(log[0].peer_device, Some(banned));
        assert_eq!(log[0].by, Some(Actor::Cli));
    }

    /// `all` lifts every record, a line each; a name that matches nothing
    /// changes nothing and lists the fingerprints there are; a second `all`
    /// has nothing left to do and writes no line.
    #[test]
    fn all_clears_every_record_and_a_wrong_name_changes_nothing() {
        let (_dir, paths) = home();
        let wrong = clear(&paths, "0000-0000-0000-0000", NOW)
            .unwrap_err()
            .to_string();
        assert!(wrong.contains(&dev(2).fingerprint()), "{wrong}");
        assert!(wrong.contains(&dev(3).fingerprint()), "{wrong}");
        assert_eq!(
            TrustedDevices::load(&paths.trusted_devices_file())
                .unwrap()
                .bans
                .len(),
            2
        );
        assert!(records(&paths).is_empty());

        let said = clear(&paths, "ALL", NOW).unwrap();
        assert_eq!(said.len(), 3, "{said:?}");
        let after = TrustedDevices::load(&paths.trusted_devices_file()).unwrap();
        assert!(after.bans.is_empty());
        assert!(after.is_trusted(&dev(1)));
        assert_eq!(records(&paths).len(), 2);

        let again = clear(&paths, "all", NOW).unwrap();
        assert!(again[0].contains("nothing to clear"), "{again:?}");
        assert_eq!(records(&paths).len(), 2, "no line for nothing done");
    }

    /// While a host holds the home's lock (the terminal host or the window),
    /// the command refuses and changes nothing: that host keeps the refusals
    /// in memory and would write them back.
    #[test]
    fn a_running_host_keeps_its_refusals() {
        let (_dir, paths) = home();
        let host = HostLock::acquire(&paths).unwrap();
        let refused = clear(&paths, ALL, NOW).unwrap_err().to_string();
        assert!(refused.contains("host is running"), "{refused}");
        assert_eq!(
            TrustedDevices::load(&paths.trusted_devices_file())
                .unwrap()
                .bans
                .len(),
            2
        );
        assert!(records(&paths).is_empty());
        drop(host);
        assert_eq!(clear(&paths, ALL, NOW).unwrap().len(), 3);
    }
}
