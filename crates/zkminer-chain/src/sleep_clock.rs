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
}
