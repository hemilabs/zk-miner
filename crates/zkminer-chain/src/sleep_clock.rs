//! A start time whose elapsed time counts a system sleep.
//!
//! `std::time::Instant` stops while the machine sleeps (macOS: `CLOCK_UPTIME_RAW`; Linux:
//! `CLOCK_MONOTONIC`), so a budget measured with it alone runs on after a wake for as long as the
//! sleep lasted: a fulfil loop whose budget ends at its job's release margin would keep trying past
//! it. The wall clock keeps counting through a sleep. [`SleepAwareStart::elapsed`] is the larger of
//! the two: never less than the monotonic time, so a wall clock set back changes nothing, and a
//! wall clock set forward only ends a budget early, the safe direction for a deadline.

use std::time::{Duration, Instant, SystemTime};

/// When something started, on both clocks.
#[derive(Debug, Clone, Copy)]
pub struct SleepAwareStart {
    mono: Instant,
    wall: SystemTime,
}

impl SleepAwareStart {
    pub fn now() -> Self {
        Self {
            mono: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    /// Time since [`Self::now`], a sleep included.
    pub fn elapsed(&self) -> Duration {
        let wall = self.wall.elapsed().unwrap_or_default();
        self.mono.elapsed().max(wall)
    }

    /// The `Instant` at which `budget` from the start is used up, as far as can be told now: a sleep
    /// that comes later moves it, so callers check [`Self::elapsed`] again after each wait.
    pub fn deadline(&self, budget: Duration) -> Instant {
        Instant::now() + budget.saturating_sub(self.elapsed())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wall clock's lead (as after a sleep) counts; a wall clock behind does not.
    #[test]
    fn elapsed_is_the_larger_of_the_two_clocks() {
        let slept = SleepAwareStart {
            mono: Instant::now(),
            wall: SystemTime::now() - Duration::from_secs(600),
        };
        assert!(slept.elapsed() >= Duration::from_secs(600));
        assert!(slept.deadline(Duration::from_secs(300)) <= Instant::now());
        let set_back = SleepAwareStart {
            mono: Instant::now() - Duration::from_secs(5),
            wall: SystemTime::now() + Duration::from_secs(600),
        };
        assert!(set_back.elapsed() >= Duration::from_secs(5));
        assert!(set_back.elapsed() < Duration::from_secs(60));
    }

    /// Why every long-lived interval of the miner is set to `Delay` or `Skip`: after a stall of a
    /// thousand periods (a night's sleep of the PC, which Windows' clock counts) tokio's default
    /// (`Burst`) fires every missed tick back to back, while `Delay` fires once and then waits a
    /// whole period again.
    #[tokio::test(start_paused = true)]
    async fn after_a_long_stall_a_delayed_interval_fires_once() {
        use tokio::time::{interval, MissedTickBehavior};
        let period = Duration::from_secs(10);
        let mut burst = interval(period);
        let mut delay = interval(period);
        delay.set_missed_tick_behavior(MissedTickBehavior::Delay);
        burst.tick().await;
        delay.tick().await;
        tokio::time::advance(period * 1_000).await;
        let mut back_to_back = 0;
        while tokio::time::timeout(Duration::ZERO, burst.tick())
            .await
            .is_ok()
        {
            back_to_back += 1;
            if back_to_back > 50 {
                break;
            }
        }
        assert!(back_to_back > 50, "Burst replays the missed ticks");
        delay.tick().await;
        assert!(
            tokio::time::timeout(period - Duration::from_secs(1), delay.tick())
                .await
                .is_err(),
            "Delay waits a whole period after the one tick"
        );
    }

    /// Every interval the miner keeps for its life has its missed-tick behaviour set (see the test
    /// above): a new `tokio::time::interval` in the miner's crates without one fails here.
    #[test]
    fn every_long_lived_interval_of_the_miner_says_what_a_missed_tick_does() {
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut sites = 0;
        let mut missing = Vec::new();
        for krate in [
            "zkminer-cli",
            "zkminer-chain",
            "zkminer-prover",
            "zkminer-witness-host",
            "zkminer-tui",
        ] {
            let mut dirs = vec![crates.join(krate).join("src")];
            while let Some(dir) = dirs.pop() {
                for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        dirs.push(path);
                        continue;
                    }
                    if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                        continue;
                    }
                    let text = std::fs::read_to_string(&path).unwrap();
                    // Test modules (wherever they sit in a file) are not the miner's: their
                    // lines are left out, by brace depth from `#[cfg(test)]` + `mod ... {`.
                    let all: Vec<&str> = text.lines().collect();
                    let mut lines: Vec<&str> = Vec::with_capacity(all.len());
                    let mut skip_depth: Option<i64> = None;
                    for (j, line) in all.iter().enumerate() {
                        if let Some(depth) = skip_depth.as_mut() {
                            *depth += line.matches('{').count() as i64;
                            *depth -= line.matches('}').count() as i64;
                            if *depth <= 0 {
                                skip_depth = None;
                            }
                            lines.push("");
                            continue;
                        }
                        let opens_test_mod = j > 0
                            && all[j - 1].trim() == "#[cfg(test)]"
                            && line.trim_start().starts_with("mod ")
                            && line.trim_end().ends_with('{');
                        if opens_test_mod {
                            skip_depth = Some(1);
                            lines.push("");
                            continue;
                        }
                        lines.push(line);
                    }
                    for (i, line) in lines.iter().enumerate() {
                        let creates = line.contains("tokio::time::interval(")
                            || line.contains("tokio::time::interval_at(")
                            || line.contains("= interval(");
                        if !creates || line.trim_start().starts_with("//") {
                            continue;
                        }
                        sites += 1;
                        let after = lines[i..lines.len().min(i + 8)].join("\n");
                        if !after.contains("set_missed_tick_behavior(") {
                            missing.push(format!("{}:{}", path.display(), i + 1));
                        }
                    }
                }
            }
        }
        assert!(sites >= 10, "found {sites}: has the search gone stale?");
        assert!(missing.is_empty(), "intervals in Burst mode: {missing:?}");
    }
}
