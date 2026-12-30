//! Proving time estimation from benchmark results.

use std::time::Duration;
pub use zkminer_prover::benchmark::BenchmarkSuite;

/// Sentinel duration representing "infeasible" — 100 years.
/// Small enough to never overflow when multiplied by safety_margin,
/// large enough to always exceed any real proving deadline.
pub(crate) const INFEASIBLE: Duration = Duration::from_secs(100 * 365 * 24 * 3600); // ~3.15 billion seconds

/// `secs` as a duration, or [`INFEASIBLE`] when it is no time a proof can take: not a number,
/// negative, or [`INFEASIBLE`] and longer.
///
/// `Duration::from_secs_f64` panics on the first two and on anything past what a `Duration`
/// holds, and the rates these seconds are made from are measured figures: a benchmark row, a rate
/// learned from a proof. One such figure (a rate of 1e-12 cycles a second) ended the task that
/// decides every claim, on each start.
pub(crate) fn secs_or_infeasible(secs: f64) -> Duration {
    match Duration::try_from_secs_f64(secs) {
        Ok(d) if d < INFEASIBLE => d,
        _ => INFEASIBLE,
    }
}

/// Whether `throughput` (cycles per second) is a rate to estimate with: a number above zero.
pub(crate) fn usable_rate(throughput: f64) -> bool {
    throughput.is_finite() && throughput > 0.0
}

/// Predict proving duration for a given cycle count based on benchmark results.
pub fn estimate_proving_time(benchmarks: &BenchmarkSuite, estimated_cycles: u64) -> Duration {
    let throughput = benchmarks.average_throughput();
    if !usable_rate(throughput) || estimated_cycles == 0 {
        return INFEASIBLE;
    }

    secs_or_infeasible(estimated_cycles as f64 / throughput)
}

/// Check if proving can finish before a deadline with safety margin.
pub fn can_finish_before_deadline(
    benchmarks: &BenchmarkSuite,
    estimated_cycles: u64,
    deadline_secs_remaining: u64,
    safety_margin: f64,
) -> (bool, Duration) {
    let estimated_duration = estimate_proving_time(benchmarks, estimated_cycles);
    if estimated_duration >= INFEASIBLE {
        return (false, estimated_duration);
    }
    let safe_duration = secs_or_infeasible(estimated_duration.as_secs_f64() * safety_margin);
    let deadline = Duration::from_secs(deadline_secs_remaining);

    (safe_duration < deadline, estimated_duration)
}

/// Predict proving duration for a given cycle count at a specific throughput.
///
/// Use this when you already know the device-specific throughput (e.g. from
/// [`BenchmarkSuite::throughput_for`]).
pub fn estimate_proving_time_at_throughput(throughput: f64, estimated_cycles: u64) -> Duration {
    if !usable_rate(throughput) || estimated_cycles == 0 {
        return INFEASIBLE;
    }
    secs_or_infeasible(estimated_cycles as f64 / throughput)
}

/// Check if proving can finish before a deadline at a specific throughput.
pub fn can_finish_at_throughput(
    throughput: f64,
    estimated_cycles: u64,
    deadline_secs_remaining: u64,
    safety_margin: f64,
) -> (bool, Duration) {
    let estimated = estimate_proving_time_at_throughput(throughput, estimated_cycles);
    if estimated >= INFEASIBLE {
        return (false, estimated);
    }
    let safe = secs_or_infeasible(estimated.as_secs_f64() * safety_margin);
    let deadline = Duration::from_secs(deadline_secs_remaining);
    (safe < deadline, estimated)
}

/// Predict proving duration using po2 calibration data.
///
/// When a `Po2Profile` is available, uses the measured throughput at the
/// optimal po2 for the given cycle count. Falls back to flat throughput
/// estimation when no calibration data exists.
pub fn estimate_proving_time_with_po2(
    profile: &zkminer_prover::benchmark::Po2Profile,
    estimated_cycles: u64,
) -> Duration {
    if estimated_cycles == 0 {
        return INFEASIBLE;
    }
    let optimal_po2 = profile.optimal_po2_for_job(estimated_cycles);
    let secs = profile.total_time_at_po2(estimated_cycles, optimal_po2);
    if secs <= 0.0 {
        return INFEASIBLE;
    }
    secs_or_infeasible(secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rates no card proves at, as a saved benchmark or a proof's own figures may carry them, are
    /// estimates that fit no deadline. They used to panic the conversion.
    #[test]
    fn a_rate_that_is_no_rate_is_infeasible_and_panics_nothing() {
        for rate in [1e-12, 0.0, -5.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(
                estimate_proving_time_at_throughput(rate, 50_000_000),
                INFEASIBLE,
                "{rate}"
            );
            assert_eq!(
                can_finish_at_throughput(rate, 50_000_000, 3600, 1.2),
                (false, INFEASIBLE),
                "{rate}"
            );
        }
        // And one that is: 50 s for 50 M cycles at 1 M a second.
        assert_eq!(
            can_finish_at_throughput(1e6, 50_000_000, 3600, 1.2),
            (true, Duration::from_secs(50))
        );
        // A margin that is no margin cannot make a job fit.
        for margin in [f64::NAN, -1.0, f64::INFINITY, 1e300] {
            assert!(
                !can_finish_at_throughput(1e6, 50_000_000, 3600, margin).0,
                "{margin}"
            );
        }
    }

    #[test]
    fn seconds_that_are_no_time_are_infeasible() {
        assert_eq!(secs_or_infeasible(2.5), Duration::from_secs_f64(2.5));
        for secs in [
            f64::NAN,
            -1.0,
            f64::INFINITY,
            1e30,
            INFEASIBLE.as_secs_f64(),
        ] {
            assert_eq!(secs_or_infeasible(secs), INFEASIBLE, "{secs}");
        }
    }
}
