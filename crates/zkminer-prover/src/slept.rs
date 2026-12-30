//! How long this machine has slept, for deadlines kept on `Instant`.
//!
//! `std::time::Instant` stops while the machine sleeps (macOS: `CLOCK_UPTIME_RAW`; Linux:
//! `CLOCK_MONOTONIC`). A deadline set as `Instant::now() + budget` therefore moves later by however
//! long the machine sleeps: a laptop whose lid closes mid-proof wakes with its proof's watchdog still
//! counting from where it stopped, and the proof runs on past its job's release margin, to a slash.
//! The kernel counts the sleep itself: [`since_boot`] is the clock that keeps counting
//! (`CLOCK_MONOTONIC_RAW` on macOS, `CLOCK_BOOTTIME` on Linux) less the one `Instant` uses. A
//! [`SleepMark`] taken when a deadline is set says how much of the sleep since then to count.
//! Elsewhere (Windows, whose `Instant` counts a sleep already) it reads zero.
//!
//! The opposite is wanted for a time-out that a sleep must NOT use up, such as a wedged worker's (a
//! proof paused by a sleep is not wedged): [`AwakeMark`] counts awake time only. That is `Instant`
//! on Linux and macOS; on Windows, whose `Instant` counts a sleep, it is the unbiased interrupt time
//! (`QueryUnbiasedInterruptTime`), which leaves sleep and hibernation out (documented).

use std::time::{Duration, Instant};

/// How much sleep a [`Stretch`] must see before it counts as having slept: scheduling alone keeps
/// two readings of the clocks milliseconds apart.
const SLEEP_SEEN: Duration = Duration::from_secs(2);

/// A stretch of time a budget is judged on, from [`Stretch::now`]: the time the machine was awake
/// since ([`AwakeMark`]), and whether it slept meanwhile, on every OS. Windows sees a sleep as
/// `Instant` running ahead of [`AwakeMark`] (its `Instant` counts one); Linux and macOS, whose
/// `Instant` stops in a suspend, see it on [`SleepMark`] (the clock that keeps counting).
#[derive(Debug, Clone, Copy)]
pub struct Stretch {
    awake: AwakeMark,
    sleep: SleepMark,
}

impl Stretch {
    pub fn now() -> Self {
        Self {
            awake: AwakeMark::now(),
            sleep: SleepMark::now(),
        }
    }

    /// Time awake since the start.
    pub fn awake(&self) -> Duration {
        self.awake.elapsed()
    }

    /// Whether the machine slept since the start ([`SLEEP_SEEN`] or more).
    pub fn slept(&self) -> bool {
        self.awake.slept().max(self.sleep.slept()) >= SLEEP_SEEN
    }
}

/// Whether a time budget of `budget` that ran out in a stretch that `slept`, with only `awake` of it
/// awake, ran out for the sleep: a deadline kept on a clock that counts a sleep (a sandboxed
/// process's own, on Windows) fired at the wake, before the work had its time.
pub fn spent_asleep(budget: Duration, awake: Duration, slept: bool) -> bool {
    slept && awake < budget
}

/// Time this machine has spent asleep since it booted; zero where it cannot be read.
pub fn since_boot() -> Duration {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        #[cfg(target_os = "macos")]
        let (awake, counting) = (libc::CLOCK_UPTIME_RAW, libc::CLOCK_MONOTONIC_RAW);
        #[cfg(target_os = "linux")]
        let (awake, counting) = (libc::CLOCK_MONOTONIC, libc::CLOCK_BOOTTIME);
        // The awake clock first: read the other way round, the second reading could run ahead of
        // the first and show a sleep that never happened.
        // Whole milliseconds: the two readings are taken nanoseconds apart, so on a machine that has
        // not slept their difference jitters about zero.
        match (read(awake), read(counting)) {
            (Some(awake), Some(counting)) => {
                Duration::from_millis(counting.saturating_sub(awake).as_millis() as u64)
            }
            _ => Duration::ZERO,
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Duration::ZERO
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn read(clock: libc::clockid_t) -> Option<Duration> {
    // SAFETY: plain old data, filled by the call.
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    // SAFETY: `ts` is valid for writes; the clock id is a constant this platform defines.
    if unsafe { libc::clock_gettime(clock, &mut ts) } != 0 {
        return None;
    }
    Some(Duration::new(
        u64::try_from(ts.tv_sec).ok()?,
        u32::try_from(ts.tv_nsec).ok()?,
    ))
}

/// A point to count sleep from: taken where a deadline on `Instant` is set.
#[derive(Debug, Clone, Copy)]
pub struct SleepMark(Duration);

impl SleepMark {
    pub fn now() -> Self {
        Self(since_boot())
    }

    /// How long the machine has slept since this mark.
    pub fn slept(&self) -> Duration {
        since_boot().saturating_sub(self.0)
    }

    /// `Instant::now()` moved on by the sleep since this mark: what to compare a deadline set at the
    /// mark with.
    pub fn now_counting_sleep(&self) -> Instant {
        Instant::now() + self.slept()
    }
}

/// A point to count awake time from (see the module docs): `elapsed` leaves out any time the machine
/// spent asleep since, on every OS.
#[derive(Debug, Clone, Copy)]
pub struct AwakeMark {
    at: Instant,
    /// Windows: the unbiased interrupt time at `at`, `None` where it could not be read.
    #[cfg(windows)]
    unbiased: Option<Duration>,
}

impl AwakeMark {
    pub fn now() -> Self {
        Self {
            at: Instant::now(),
            #[cfg(windows)]
            unbiased: unbiased_interrupt_time(),
        }
    }

    /// Time awake since this mark.
    pub fn elapsed(&self) -> Duration {
        #[cfg(windows)]
        {
            awake_part(self.at.elapsed(), self.unbiased, unbiased_interrupt_time())
        }
        #[cfg(not(windows))]
        {
            self.at.elapsed()
        }
    }

    /// Time asleep since this mark, as far as `Instant` counted it (Windows); zero elsewhere, where
    /// `Instant` stops during a sleep.
    pub fn slept(&self) -> Duration {
        self.at.elapsed().saturating_sub(self.elapsed())
    }
}

/// Of `counted`, an `Instant` elapsed time (on Windows a sleep is in it), the part the machine was
/// awake, from an awake clock read at both ends (`then`, `now`): that clock's own advance, never
/// more than `counted`; `counted` itself when a reading is missing (as before there was one).
pub fn awake_part(counted: Duration, then: Option<Duration>, now: Option<Duration>) -> Duration {
    match (then, now) {
        (Some(then), Some(now)) => now.saturating_sub(then).min(counted),
        _ => counted,
    }
}

/// Windows: the unbiased interrupt time, this boot's time awake (`QueryUnbiasedInterruptTime`, in
/// 100 ns units, without the time spent in sleep or hibernation); `None` if the call fails.
#[cfg(windows)]
fn unbiased_interrupt_time() -> Option<Duration> {
    extern "system" {
        fn QueryUnbiasedInterruptTime(unbiased_time: *mut u64) -> i32;
    }
    let mut ticks = 0u64;
    // SAFETY: writes one u64 through a pointer to a local.
    (unsafe { QueryUnbiasedInterruptTime(&mut ticks) } != 0)
        .then(|| Duration::from_nanos(ticks.saturating_mul(100)))
}

/// A deadline `budget` from when it was made, a sleep of the machine counting against it.
#[derive(Debug, Clone, Copy)]
pub struct Deadline {
    at: Instant,
    mark: SleepMark,
}

impl Deadline {
    pub fn after(budget: Duration) -> Self {
        Self {
            at: Instant::now() + budget,
            mark: SleepMark::now(),
        }
    }

    /// Time left, a sleep since it was made spent.
    pub fn remaining(&self) -> Duration {
        self.at
            .saturating_duration_since(self.mark.now_counting_sleep())
    }

    pub fn passed(&self) -> bool {
        self.remaining().is_zero()
    }

    /// Sleeps (async) until the deadline, looking again at least every `TICK`, so a sleep of the
    /// machine meanwhile ends the wait at the wake rather than as long after it as the sleep lasted.
    pub async fn reached(&self) {
        const TICK: Duration = Duration::from_secs(5);
        loop {
            let left = self.remaining();
            if left.is_zero() {
                return;
            }
            tokio::time::sleep(left.min(TICK)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reading is sane on this machine (no sleep while the test runs) and never goes backwards.
    #[test]
    fn a_mark_counts_no_sleep_while_awake() {
        let mark = SleepMark::now();
        let first = since_boot();
        std::thread::sleep(Duration::from_millis(20));
        assert!(since_boot() + Duration::from_millis(1) >= first);
        assert!(mark.slept() < Duration::from_secs(1));
        assert!(mark.now_counting_sleep() >= Instant::now() - Duration::from_millis(1));
    }

    /// A stretch with no sleep reads as none, and its awake time runs with the time that passed.
    #[test]
    fn a_stretch_awake_has_not_slept() {
        let stretch = Stretch::now();
        std::thread::sleep(Duration::from_millis(30));
        assert!(!stretch.slept());
        assert!(stretch.awake() >= Duration::from_millis(10));
        assert!(stretch.awake() < Duration::from_secs(5));
    }

    /// A budget that ran out across a sleep, with less of it spent awake than the budget, ran out
    /// for the sleep; one spent awake, or with no sleep, did not.
    #[test]
    fn a_budget_spent_asleep_is_told_apart() {
        let s = Duration::from_secs;
        assert!(spent_asleep(s(120), s(30), true));
        assert!(!spent_asleep(s(120), s(121), true), "spent awake");
        assert!(!spent_asleep(s(120), s(30), false), "no sleep");
    }

    /// Awake time leaves a sleep out: of 10 minutes on `Instant` across which the awake clock moved
    /// one minute, one counts (a wedge time-out of 5 minutes has not run out); without a reading of
    /// the awake clock, all ten (as before); and it never counts more than `Instant` did.
    #[test]
    fn awake_time_leaves_a_sleep_out() {
        let ten = Duration::from_secs(600);
        let at = Some(Duration::from_secs(3_600));
        let one_later = Some(Duration::from_secs(3_660));
        assert_eq!(awake_part(ten, at, one_later), Duration::from_secs(60));
        assert!(awake_part(ten, at, one_later) < Duration::from_secs(300));
        assert_eq!(awake_part(ten, None, one_later), ten);
        assert_eq!(awake_part(ten, at, None), ten);
        // The awake clock's tick is coarse: it never reads more than `Instant` did.
        assert_eq!(
            awake_part(
                Duration::from_millis(10),
                at,
                Some(Duration::from_secs(3_601))
            ),
            Duration::from_millis(10)
        );
        // Read live, with no sleep while the test runs: about the time that passed.
        let mark = AwakeMark::now();
        std::thread::sleep(Duration::from_millis(60));
        assert!(
            mark.elapsed() >= Duration::from_millis(20),
            "{:?}",
            mark.elapsed()
        );
        assert!(mark.slept() < Duration::from_secs(1), "{:?}", mark.slept());
    }

    /// Windows: the unbiased interrupt time reads (no privilege needed) and moves with time awake.
    #[cfg(windows)]
    #[test]
    fn the_unbiased_interrupt_time_reads_and_moves() {
        let a = unbiased_interrupt_time().expect("it reads");
        std::thread::sleep(Duration::from_millis(100));
        let b = unbiased_interrupt_time().expect("it reads");
        assert!(b > a && b - a < Duration::from_secs(5), "{a:?} {b:?}");
    }

    /// A deadline counts down, and a passed one has nothing left.
    #[test]
    fn a_deadline_counts_down() {
        let d = Deadline::after(Duration::from_secs(60));
        assert!(d.remaining() <= Duration::from_secs(60));
        assert!(d.remaining() > Duration::from_secs(59));
        assert!(!d.passed());
        assert!(Deadline::after(Duration::ZERO).passed());
    }
}
