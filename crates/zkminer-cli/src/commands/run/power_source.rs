//! A laptop on battery (Windows).
//!
//! On battery Windows runs the miner and its workers at their most efficient CPU speed (and a
//! laptop's GPU at a lower power limit), while admission still prices jobs on the benchmark taken on
//! mains: a job admitted at mains rates overruns, is released at the penalty and marks its
//! submitter. And a Modern Standby laptop on battery sleeps five minutes after its sleep timer
//! whatever the miner asks. So while the power source is the battery no new job is claimed
//! (`PAGE: ON-BATTERY`, once per spell); the locks held are still driven. `ZKMINER_MINE_ON_BATTERY=1`
//! claims on battery anyway. Read with `GetSystemPowerStatus` at each look (a brain pass); a reading
//! that fails, or a PC with no battery, is mains.

use std::sync::atomic::{AtomicBool, Ordering};

/// The environment switch that claims on battery anyway.
pub(crate) const MINE_ON_BATTERY_ENV: &str = "ZKMINER_MINE_ON_BATTERY";

/// The claim hold's text.
pub(crate) const ON_BATTERY_HOLD: &str =
    "on battery: no new claims (Windows slows the provers on battery); held locks are driven";

/// Whether the last look found the battery providing power (for the once-per-spell page).
static ON_BATTERY: AtomicBool = AtomicBool::new(false);

/// What a look at the power source does: `on_battery` now, `was` at the last look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Look {
    /// On mains, as before.
    Mains,
    /// Back on mains after a spell on battery: say so.
    BackOnMains,
    /// The battery's spell begins: page.
    BatteryBegins,
    /// Still on battery.
    Battery,
}

pub(crate) fn look(on_battery: bool, was: bool) -> Look {
    match (on_battery, was) {
        (false, false) => Look::Mains,
        (false, true) => Look::BackOnMains,
        (true, false) => Look::BatteryBegins,
        (true, true) => Look::Battery,
    }
}

/// The power source now: the battery (`true`), or mains, unknown, or not Windows (`false`).
pub(crate) fn on_battery_now() -> bool {
    #[cfg(windows)]
    {
        zkminer_prover_protocol::types::windows_power_state()
            .and_then(|p| p.on_battery)
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Why no new job is claimed now, from the power source: [`ON_BATTERY_HOLD`] on battery (unless
/// [`MINE_ON_BATTERY_ENV`] is set), paged as the spell begins.
pub(crate) fn claim_hold() -> Option<&'static str> {
    let now = on_battery_now();
    let was = ON_BATTERY.swap(now, Ordering::SeqCst);
    let anyway = zkminer_config::env::flag(MINE_ON_BATTERY_ENV, false);
    match look(now, was) {
        Look::Mains => None,
        Look::BackOnMains => {
            tracing::info!("on mains power again: claiming again");
            None
        }
        Look::BatteryBegins if anyway => {
            tracing::warn!(
                "on battery: claiming anyway ({MINE_ON_BATTERY_ENV}); Windows slows the provers \
                 on battery, so a job admitted at the benchmark's rates can overrun"
            );
            None
        }
        Look::BatteryBegins => {
            let page = "PAGE: ON-BATTERY — this PC runs on its battery: no new claims until it is \
                        on mains again; held locks are still driven. On battery Windows slows the \
                        provers and lets a Modern Standby laptop sleep five minutes after its \
                        sleep timer, and a lock whose deadline passes asleep is slashed in full. \
                        ZKMINER_MINE_ON_BATTERY=1 claims on battery anyway"
                .to_string();
            tracing::error!("{page}");
            super::note_page(page);
            Some(ON_BATTERY_HOLD)
        }
        Look::Battery if anyway => None,
        Look::Battery => Some(ON_BATTERY_HOLD),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The page comes once, as a spell on battery begins; claims are held through it.
    #[test]
    fn on_battery_claims_are_held_and_paged_once() {
        assert_eq!(look(false, false), Look::Mains);
        assert_eq!(look(true, false), Look::BatteryBegins);
        assert_eq!(look(true, true), Look::Battery);
        assert_eq!(look(false, true), Look::BackOnMains);
        // The reading answers.
        let _ = on_battery_now();
        // The brain and the witness runtime both ask.
        let run = include_str!("../run.rs");
        assert!(run.contains("power_source::claim_hold()"));
        let witness = include_str!("witness/runtime.rs");
        assert!(witness.contains("run::power_source::claim_hold()"));
    }
}
