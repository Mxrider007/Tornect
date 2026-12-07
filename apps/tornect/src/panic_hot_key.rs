//! The panic key's second path on Windows, the system hot key (audit
//! premortem-windows-4): it may see the chord while a window that runs as
//! administrator is in front, where the keyboard hook may not, but it cannot
//! tell a key a remote viewer injected from one pressed at the computer. So
//! a hot key's report the hook did not also make ends every session and
//! nothing more (`tornect_platform::hotkey::Pairing`): it is never a press
//! of the panic key, never counts toward the second press that turns
//! unattended access off, and ends sessions as the indicator's Stop does
//! (`bye::USER`), not with the panic's reason, after which each unattended
//! session's grant suspends itself until a local Resume.

use tornect_platform::hotkey::Pressed;
use tornect_signal::fsm::host::KillSwitch;
use tornect_signal::messages::bye;

/// What the system hot key does alone: every session ends, as the
/// indicator's Stop ends them.
#[must_use]
pub fn end_only(kill: KillSwitch) -> Pressed {
    std::sync::Arc::new(move || kill.kill(bye::USER))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use tornect_platform::hotkey::{Pairing, Source, act};

    use super::*;
    use crate::host::PanicPresses;

    /// One host's panic key: its kill switch, its presses (no store: a
    /// second press says so in a note), the hot key's end, and the notes.
    struct Host {
        kill: KillSwitch,
        pressed: Pressed,
        end: Pressed,
        notes: tokio::sync::broadcast::Receiver<String>,
    }

    impl Host {
        fn new() -> Self {
            let kill = KillSwitch::new();
            let presses = Arc::new(PanicPresses::new(kill.clone(), None));
            Self {
                notes: presses.notes(),
                pressed: presses.pressed(),
                end: end_only(kill.clone()),
                kill,
            }
        }

        /// The reports at their milliseconds, as the watcher's thread runs
        /// them (ticks included); whether a second press was said.
        fn run(&mut self, reports: &[(Source, u64)]) -> bool {
            let start = Instant::now();
            let mut pairing = Pairing::default();
            for (source, ms) in reports {
                let now = start + Duration::from_millis(*ms);
                if let Some(due) = pairing.due().filter(|due| *due <= now)
                    && let Some(a) = pairing.tick(due)
                {
                    act(a, &self.pressed, Some(&self.end));
                }
                for a in pairing.feed(*source, now) {
                    act(a, &self.pressed, Some(&self.end));
                }
            }
            if let Some(due) = pairing.due()
                && let Some(a) = pairing.tick(due)
            {
                act(a, &self.pressed, Some(&self.end));
            }
            self.notes.try_recv().is_ok()
        }
    }

    /// premortem-windows-4, through the host's own press handling: the hot
    /// key alone, twice within two seconds, ends sessions (as Stop does)
    /// and turns nothing off; the hook twice still does; a hook report and
    /// a hot-key report of one physical press, in either order, are one
    /// press with the panic's reason.
    #[test]
    fn the_hot_key_ends_sessions_and_never_makes_a_second_press() {
        use Source::{Hook, HotKey};
        let mut host = Host::new();
        assert!(!host.run(&[(HotKey, 0), (HotKey, 600)]), "a second press");
        assert_eq!(host.kill.fired(), Some(bye::USER), "ended as Stop ends");

        for reports in [[(Hook, 0), (HotKey, 2)], [(HotKey, 0), (Hook, 2)]] {
            let mut host = Host::new();
            assert!(!host.run(&reports), "one press counted twice: {reports:?}");
            assert_eq!(host.kill.fired(), Some(bye::PANIC), "{reports:?}");
        }

        let mut host = Host::new();
        assert!(host.run(&[(Hook, 0), (HotKey, 1), (Hook, 600), (HotKey, 603)]));
        assert_eq!(host.kill.fired(), Some(bye::PANIC));
    }
}
