//! Job profitability evaluation and strategy.

use crate::cost_model::{estimate_proving_cost, CostParams};
use crate::timing::{can_finish_at_throughput, can_finish_before_deadline, BenchmarkSuite};

/// Recommendation for how to handle a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recommendation {
    /// Claim the job (profitable and feasible).
    Claim,
    /// Skip (not profitable or too risky).
    Skip { reason: String },
    /// Watch the job and claim later when price is higher.
    WatchAndWait,
    /// Use atomic claimAndFulfill if proof is already available.
    AtomicFastPath,
}

/// Full evaluation of a job's profitability and feasibility.
#[derive(Debug, Clone)]
pub struct JobEvaluation {
    pub recommendation: Recommendation,
    pub estimated_reward_usd: f64,
    pub estimated_cost_usd: f64,
    pub estimated_profit_usd: f64,
    /// Net profit rate in HEMI/day (profit_hemi / proving_days).
    pub estimated_profit_hemi_per_day: f64,
    pub estimated_proving_time_secs: f64,
    pub deadline_feasible: bool,
    pub collateral_sufficient: bool,
    pub risk_level: RiskLevel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

/// Parameters for evaluating a specific job.
#[derive(Debug, Clone)]
pub struct JobParams {
    /// Current auction price in token units.
    pub current_price: u128,
    /// Bonus amount accumulated.
    pub bonus_amount: u128,
    /// Speed premium available.
    pub speed_premium: u128,
    /// `getPremiumCap(jobId)`: the most of the speed premium a fulfil can still earn. Each release
    /// lowers it and a slash zeroes it; the router pays `max(0, earned - (speed_premium - cap))`.
    /// `None` = the full premium (a job never reopened).
    pub premium_cap: Option<u128>,
    /// Fulfillment timeout in seconds.
    pub fulfillment_timeout: u64,
    /// Seconds remaining until deadline (after claim).
    pub time_remaining: u64,
    /// Estimated cycle count for this job.
    pub estimated_cycles: u64,
    /// Collateral required for this job.
    pub required_collateral: u128,
    /// Available free collateral for the prover.
    pub available_collateral: u128,
    /// Token price in USD (for reward estimation).
    pub token_price_usd: f64,
    /// Protocol fee rate in bps.
    pub fee_rate_bps: u16,
    /// Device-specific throughput in cycles/sec.
    ///
    /// When > 0 the evaluator uses this instead of the benchmark suite average.
    /// Set to 0.0 to fall back to `BenchmarkSuite::average_throughput()`.
    pub throughput: f64,
    /// Maximum auction price for this job (for WatchAndWait decisions).
    pub max_price: u128,
    /// Measured draw of the card this evaluation assumes, in watts.
    ///
    /// Pairs with `throughput`: a caller that names a device must name its power too, so the
    /// duration and the electricity charged describe the same card. `None` means "the suite
    /// average card", matching `throughput: 0.0`.
    pub device_watts: Option<f64>,
    /// The job's on-chain costs beyond the flat `CostParams::gas_cost_usd`, in token units (wei of
    /// the reward token): a proof system whose fulfil needs transactions of its own prices them here,
    /// already converted. 0 for every other job.
    pub onchain_cost: u128,
}

/// Default job params for testing.
#[cfg(test)]
impl Default for JobParams {
    fn default() -> Self {
        Self {
            current_price: 10_000_000_000_000_000_000, // 10 HEMI (1e19)
            bonus_amount: 0,
            speed_premium: 0,
            premium_cap: None,
            fulfillment_timeout: 3600,
            time_remaining: 3600,                              // 1 hour
            estimated_cycles: 10_000_000,                      // 10M cycles
            required_collateral: 1_000_000_000_000_000_000,    // 1 HEMI
            available_collateral: 100_000_000_000_000_000_000, // 100 HEMI
            token_price_usd: 0.80,
            fee_rate_bps: 500, // 5%
            throughput: 0.0,
            device_watts: None,
            max_price: 20_000_000_000_000_000_000, // 20 HEMI
            onchain_cost: 0,
        }
    }
}

/// Evaluate a job for profitability and feasibility.
///
/// When `job.throughput > 0.0`, the evaluator uses that device-specific throughput
/// instead of the benchmark suite's average.  This lets callers evaluate the same
/// job on different devices (CPU vs GPU) and pick the best one.
pub fn evaluate_job(
    benchmarks: &BenchmarkSuite,
    cost_params: &CostParams,
    job: &JobParams,
    min_profit_threshold: f64,
    safety_margin: f64,
) -> JobEvaluation {
    // Check collateral sufficiency
    let collateral_sufficient = job.available_collateral >= job.required_collateral;

    // Check deadline feasibility — use device-specific throughput when available
    let (deadline_feasible, estimated_duration) = if job.throughput > 0.0 {
        can_finish_at_throughput(
            job.throughput,
            job.estimated_cycles,
            job.time_remaining,
            safety_margin,
        )
    } else {
        can_finish_before_deadline(
            benchmarks,
            job.estimated_cycles,
            job.time_remaining,
            safety_margin,
        )
    };

    // Estimate proving cost.
    //
    // The composition happens HERE, not at the call site, because a caller that forgets it
    // gets a silently wrong answer rather than a compile error. That is exactly what happened:
    // `cost_params.system_power_watts` carries config's `prover.system_power_watts`, which its
    // own documentation defines as a COMPONENT ("base system power overhead … added to
    // measured CPU and GPU power"), and the production path passed it through as the TOTAL.
    // Every claim decision on a two-GPU box was therefore costed at 75 W of electricity
    // against ~872 W measured at the wall. Mock mode composed it correctly all along, which is
    // why the bug survived: two paths disagreed and only the unused one was right.
    let composed = CostParams {
        base_overhead_watts: crate::cost_model::system_watts_for_suite(
            benchmarks,
            cost_params.base_overhead_watts,
            job.device_watts,
        ),
        ..cost_params.clone()
    };

    // Energy is P·t, so `t` has to describe the same machine as `P`.
    //
    // When the caller names a device, `estimated_duration` already came from that device's
    // throughput and the pairing is exact. When it does not, the duration comes from
    // `average_throughput()` — a flat mean over per-(slot, program) rows — while the power comes
    // from the mean of distinct CARDS. On a two-card rig those differ by ~1.6x, so the charge was
    // "the mean card's watts for the time a faster mix would take", understating energy by that
    // factor. Recompute the duration for the COST on the same basis as the power, and leave
    // `estimated_duration` (and therefore the deadline verdict) exactly as it was: feasibility is
    // a different question, decided by other evidence, and changing it here would silently alter
    // which jobs are considered claimable.
    // `estimate_proving_time_at_throughput` rather than a hand-rolled division: it carries the
    // `throughput <= 0` / `cycles == 0` guards and the INFEASIBLE sentinel, and
    // `Duration::from_secs_f64` PANICS on overflow — reachable from a hand-edited or corrupt
    // `benchmarks.json` with a near-zero throughput, and `evaluate_job` runs inline in the brain
    // task, so a panic there stops claiming AND fulfil-driving.
    let card_duration = crate::cost_model::mean_proving_card_throughput(benchmarks)
        .map(|cps| crate::timing::estimate_proving_time_at_throughput(cps, job.estimated_cycles))
        .filter(|d| d.as_secs_f64().is_finite() && *d != crate::timing::INFEASIBLE);

    // Naming WATTS without a throughput is the harmful asymmetry: `cost_duration` then falls
    // through to `estimated_duration`, which came from the suite average, so the named card's
    // watts are charged for the time a different (faster) machine would take — the bug this
    // pairing exists to remove, reached through the path the comment above calls exact. Mock
    // supplies both from one `DeviceChoice`; production supplies neither.
    //
    // The converse (throughput without watts) is tolerated and used: the duration is then that
    // device's own and the power is the suite's mean card, which errs high on a slow card rather
    // than low.
    debug_assert!(
        job.device_watts.is_none() || job.throughput > 0.0,
        "naming device_watts ({:?}) without a throughput charges that card for the suite \
         average's duration",
        job.device_watts
    );

    let cost_duration = match (job.device_watts, card_duration) {
        (None, Some(d)) => d,
        _ => estimated_duration,
    };
    // The on-chain costs the caller priced in tokens join the cost (in USD at the token's price,
    // and in HEMI as they are).
    let onchain_hemi = job.onchain_cost as f64 / 1e18;
    let cost_usd =
        estimate_proving_cost(&composed, cost_duration) + onchain_hemi * job.token_price_usd;

    // Estimate reward
    let gross_reward = job.current_price + job.bonus_amount;
    let speed_bonus = if job.speed_premium > 0 && job.fulfillment_timeout > 0 {
        // Estimate speed bonus based on estimated proving time
        let time_left_after_proving = job
            .time_remaining
            .saturating_sub(estimated_duration.as_secs());
        // Use checked_mul to prevent u128 overflow
        let earned = job
            .speed_premium
            .checked_mul(time_left_after_proving as u128)
            .map(|v| v / job.fulfillment_timeout as u128)
            .unwrap_or(0);
        // A reopened job's premium is capped (HemiProveBase._cappedSpeedBonus).
        let forfeited = job
            .premium_cap
            .map_or(0, |cap| job.speed_premium.saturating_sub(cap));
        earned.saturating_sub(forfeited)
    } else {
        0
    };

    let total_gross = gross_reward + speed_bonus;
    // The router's fee is on the settled price plus the speed bonus (HemiProveFulfill).
    let protocol_fee = (job.current_price + speed_bonus) * job.fee_rate_bps as u128 / 10000;
    let net_reward_tokens = total_gross - protocol_fee;

    // Convert to USD
    let reward_usd = net_reward_tokens as f64 * job.token_price_usd / 1e18;
    let profit_usd = reward_usd - cost_usd;

    // Compute profit rate in HEMI/day:
    // profit_hemi = net_reward_hemi - cost_in_hemi
    // A proof taking T hours must net at least (threshold × T/24) HEMI.
    let net_reward_hemi = net_reward_tokens as f64 / 1e18;
    let cost_hemi = if job.token_price_usd > 0.0 {
        cost_usd / job.token_price_usd
    } else {
        onchain_hemi
    };
    let profit_hemi = net_reward_hemi - cost_hemi;
    // Divide by the SAME duration the cost was computed over, not by `estimated_duration`.
    //
    // This is the number `min_profit_threshold` gates on, so an optimistic denominator claims
    // jobs. Production passes no device, so `estimated_duration` comes from
    // `average_throughput()` — which this crate's own comment measures at 1.6x the card mean on
    // this rig (3.03M c/s against 1.90M). Correcting the cost numerator while leaving the
    // denominator optimistic inflated the reported rate by that factor: a job honestly worth
    // ~60 HEMI/day reported ~95 and passed a threshold of 75.
    //
    // `deadline_feasible` and the returned `estimated_duration` deliberately keep using
    // `estimated_duration`: feasibility is a different question, decided on other evidence, and
    // changing it here would silently alter which jobs are considered claimable at all.
    let proving_days = cost_duration.as_secs_f64() / 86400.0;
    let profit_hemi_per_day = if proving_days > 0.0 {
        profit_hemi / proving_days
    } else {
        0.0
    };

    // Risk assessment — guard against time_remaining == 0 (would divide-by-zero
    // and produce NaN/Inf). A job with zero time remaining is always High risk.
    let time_ratio = if job.time_remaining > 0 {
        estimated_duration.as_secs_f64() / job.time_remaining as f64
    } else {
        f64::INFINITY
    };
    let risk_level = if time_ratio < 0.3 {
        RiskLevel::Low
    } else if time_ratio < 0.6 {
        RiskLevel::Medium
    } else {
        RiskLevel::High
    };

    // Decision — min_profit_threshold is in HEMI/day
    //
    // Simulated benchmarks produce fictional throughput numbers that do not
    // reflect real proving performance. Never auto-claim based on simulated data.
    let recommendation = if benchmarks.is_simulated() && job.throughput <= 0.0 {
        Recommendation::Skip {
            reason: "Benchmarks are simulated — cannot reliably estimate proving time".to_string(),
        }
    } else if !collateral_sufficient {
        Recommendation::Skip {
            reason: "Insufficient collateral".to_string(),
        }
    } else if !deadline_feasible {
        Recommendation::Skip {
            reason: "Cannot finish before deadline".to_string(),
        }
    } else if risk_level == RiskLevel::High {
        Recommendation::Skip {
            reason: "Risk level too high".to_string(),
        }
    } else if job.onchain_cost > net_reward_tokens {
        // Whatever the threshold: the job would pay less than its own transactions cost.
        if job.current_price < job.max_price {
            Recommendation::WatchAndWait
        } else {
            Recommendation::Skip {
                reason: format!(
                    "On-chain cost {:.4} HEMI exceeds the reward {:.4} HEMI",
                    onchain_hemi,
                    net_reward_tokens as f64 / 1e18
                ),
            }
        }
    } else if profit_hemi_per_day.is_nan() || min_profit_threshold.is_nan() {
        // Every comparison with a NaN is false, so the check below alone would pass such a job
        // on to a claim. Not WatchAndWait: no later price makes it a number.
        Recommendation::Skip {
            reason: "Profit rate is not a number: check the [prover] cost settings and profit \
                     threshold, and the saved benchmark's power figures"
                .to_string(),
        }
    } else if profit_hemi_per_day < min_profit_threshold {
        if job.current_price < job.max_price {
            Recommendation::WatchAndWait
        } else {
            Recommendation::Skip {
                reason: format!(
                    "Profit rate {:.1} HEMI/day below threshold {:.1} HEMI/day",
                    profit_hemi_per_day, min_profit_threshold
                ),
            }
        }
    } else {
        Recommendation::Claim
    };

    JobEvaluation {
        recommendation,
        estimated_reward_usd: reward_usd,
        estimated_cost_usd: cost_usd,
        estimated_profit_usd: profit_usd,
        estimated_profit_hemi_per_day: profit_hemi_per_day,
        estimated_proving_time_secs: estimated_duration.as_secs_f64(),
        deadline_feasible,
        collateral_sufficient,
        risk_level,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use zkminer_prover::benchmark::{BenchmarkResult, BenchmarkSuite};

    fn make_result(backend: &str, throughput: f64) -> BenchmarkResult {
        BenchmarkResult {
            program_name: "test".to_string(),
            prover_backend: backend.to_string(),
            cycles: 1_000_000,
            duration: Duration::from_secs_f64(1_000_000.0 / throughput),
            throughput,
            weight: 0.20,
            precompile: false,
        }
    }

    fn simulated_suite() -> BenchmarkSuite {
        BenchmarkSuite {
            results: vec![
                make_result("simulated", 500_000.0),
                make_result("simulated", 300_000.0),
            ],
            ..Default::default()
        }
    }

    fn real_suite(throughput: f64) -> BenchmarkSuite {
        BenchmarkSuite {
            results: vec![
                make_result("risc0", throughput),
                make_result("risc0", throughput),
            ],
            ..Default::default()
        }
    }

    // ---- Simulated benchmark guard ----

    #[test]
    fn skips_on_simulated_benchmarks() {
        let suite = simulated_suite();
        let cost = CostParams::default();
        let job = JobParams {
            throughput: 0.0,
            ..Default::default()
        };

        let eval = evaluate_job(&suite, &cost, &job, 10.0, 1.5);
        assert!(
            matches!(&eval.recommendation, Recommendation::Skip { reason } if reason.contains("simulated")),
            "expected Skip(simulated), got {:?}",
            eval.recommendation
        );
    }

    #[test]
    fn allows_simulated_when_device_throughput_set() {
        let suite = simulated_suite();
        let cost = CostParams::default();
        let job = JobParams {
            throughput: 1_000_000.0,
            ..Default::default()
        };

        let eval = evaluate_job(&suite, &cost, &job, 10.0, 1.5);
        if let Recommendation::Skip { ref reason } = eval.recommendation {
            assert!(
                !reason.contains("simulated"),
                "should not skip for simulated when device throughput is set: {reason}"
            );
        }
    }

    // ---- Core evaluation ----

    #[test]
    fn claims_profitable_job() {
        let suite = real_suite(10_000_000.0);
        let cost = CostParams::default();
        let job = JobParams {
            throughput: 10_000_000.0,
            estimated_cycles: 10_000_000,
            time_remaining: 3600,
            current_price: 50_000_000_000_000_000_000, // 50 HEMI
            ..Default::default()
        };

        let eval = evaluate_job(&suite, &cost, &job, 0.1, 1.5);
        assert_eq!(eval.recommendation, Recommendation::Claim);
        assert!(eval.deadline_feasible);
        assert!(eval.collateral_sufficient);
        assert_eq!(eval.risk_level, RiskLevel::Low);
    }

    /// A cost or a threshold that is not a number (`gas_cost_usd = nan` in a config) makes the
    /// profit rate, or its comparison, not a number: such a job is skipped, never claimed.
    #[test]
    fn a_profit_rate_that_is_not_a_number_is_never_claimed() {
        let suite = real_suite(10_000_000.0);
        let job = JobParams {
            throughput: 10_000_000.0,
            estimated_cycles: 10_000_000,
            time_remaining: 3600,
            current_price: 50_000_000_000_000_000_000, // 50 HEMI
            ..Default::default()
        };
        let skipped = |cost: &CostParams, threshold: f64| {
            let eval = evaluate_job(&suite, cost, &job, threshold, 1.5);
            assert!(
                matches!(&eval.recommendation, Recommendation::Skip { reason } if reason.contains("not a number")),
                "expected Skip(not a number), got {:?}",
                eval.recommendation
            );
        };
        // The job is claimed with honest settings.
        let honest = CostParams::default();
        assert_eq!(
            evaluate_job(&suite, &honest, &job, 0.1, 1.5).recommendation,
            Recommendation::Claim
        );
        for cost in [
            CostParams {
                gas_cost_usd: f64::NAN,
                ..CostParams::default()
            },
            CostParams {
                electricity_cost_kwh: f64::NAN,
                ..CostParams::default()
            },
            CostParams {
                base_overhead_watts: f64::NAN,
                ..CostParams::default()
            },
        ] {
            skipped(&cost, 0.1);
        }
        skipped(&honest, f64::NAN);
        // An infinite threshold or cost claims nothing either, as before.
        for (cost, threshold) in [
            (honest.clone(), f64::INFINITY),
            (
                CostParams {
                    gas_cost_usd: f64::INFINITY,
                    ..CostParams::default()
                },
                0.1,
            ),
        ] {
            let eval = evaluate_job(&suite, &cost, &job, threshold, 1.5);
            assert_ne!(eval.recommendation, Recommendation::Claim);
        }
    }

    #[test]
    fn skips_insufficient_collateral() {
        let suite = real_suite(10_000_000.0);
        let cost = CostParams::default();
        let job = JobParams {
            throughput: 10_000_000.0,
            required_collateral: 1_000_000_000_000_000_000_000,
            available_collateral: 1_000_000_000_000_000_000,
            ..Default::default()
        };

        let eval = evaluate_job(&suite, &cost, &job, 10.0, 1.5);
        assert!(
            matches!(&eval.recommendation, Recommendation::Skip { reason } if reason.contains("collateral")),
            "expected Skip(collateral), got {:?}",
            eval.recommendation
        );
        assert!(!eval.collateral_sufficient);
    }

    #[test]
    fn skips_infeasible_deadline() {
        let suite = real_suite(100.0);
        let cost = CostParams::default();
        let job = JobParams {
            throughput: 100.0,
            estimated_cycles: 1_000_000_000,
            time_remaining: 60,
            ..Default::default()
        };

        let eval = evaluate_job(&suite, &cost, &job, 10.0, 1.5);
        assert!(!eval.deadline_feasible);
    }

    #[test]
    fn watch_and_wait_when_price_can_rise() {
        // Very low current price but high max price = WatchAndWait
        // Use slow throughput so proving cost is high relative to reward
        let suite = real_suite(100_000.0);
        let cost = CostParams::default();
        let job = JobParams {
            throughput: 100_000.0, // 100K c/s = 100s proving
            estimated_cycles: 10_000_000,
            current_price: 10_000_000_000_000_000, // 0.01 HEMI (very cheap)
            max_price: 50_000_000_000_000_000_000, // 50 HEMI (room to grow)
            time_remaining: 3600,
            ..Default::default()
        };

        let eval = evaluate_job(&suite, &cost, &job, 100.0, 1.5);
        assert_eq!(
            eval.recommendation,
            Recommendation::WatchAndWait,
            "expected WatchAndWait, got {:?} (profit_hemi_per_day={:.2})",
            eval.recommendation,
            eval.estimated_profit_hemi_per_day
        );
    }

    #[test]
    fn skips_unprofitable_at_max_price() {
        let suite = real_suite(100_000.0);
        let cost = CostParams::default();
        let job = JobParams {
            throughput: 100_000.0,
            estimated_cycles: 10_000_000,
            current_price: 10_000_000_000_000_000, // 0.01 HEMI
            max_price: 10_000_000_000_000_000,     // already at max
            time_remaining: 3600,
            ..Default::default()
        };

        let eval = evaluate_job(&suite, &cost, &job, 100.0, 1.5);
        assert!(
            matches!(&eval.recommendation, Recommendation::Skip { reason } if reason.contains("Profit rate")),
            "expected Skip(profit), got {:?}",
            eval.recommendation
        );
    }

    #[test]
    fn a_reopened_jobs_premium_is_capped_and_the_fee_covers_the_bonus() {
        let suite = real_suite(1_000_000.0);
        let cost = CostParams::default();
        let hemi = 1_000_000_000_000_000_000u128;
        let job = JobParams {
            throughput: 1_000_000.0,
            estimated_cycles: 10_000_000,
            current_price: 10 * hemi,
            speed_premium: 10 * hemi,
            fee_rate_bps: 1000,
            ..Default::default()
        };
        let profit = |premium_cap| {
            evaluate_job(
                &suite,
                &cost,
                &JobParams {
                    premium_cap,
                    ..job.clone()
                },
                0.0,
                1.5,
            )
            .estimated_profit_hemi_per_day
        };
        let full = profit(None);
        assert_eq!(
            profit(Some(10 * hemi)),
            full,
            "a cap at the premium forfeits nothing"
        );
        assert!(
            profit(Some(5 * hemi)) < full,
            "a lowered cap forfeits part of the bonus"
        );
        assert!(
            profit(Some(0)) < profit(Some(5 * hemi)),
            "a slashed job's premium is gone"
        );
        // The fee is charged on the bonus too: with no cost, 10% of price + bonus.
        let bonus_only = evaluate_job(&suite, &cost, &job, 0.0, 1.5).estimated_profit_hemi_per_day
            - evaluate_job(
                &suite,
                &cost,
                &JobParams {
                    speed_premium: 0,
                    ..job.clone()
                },
                0.0,
                1.5,
            )
            .estimated_profit_hemi_per_day;
        let no_fee = evaluate_job(
            &suite,
            &cost,
            &JobParams {
                fee_rate_bps: 0,
                ..job.clone()
            },
            0.0,
            1.5,
        )
        .estimated_profit_hemi_per_day
            - evaluate_job(
                &suite,
                &cost,
                &JobParams {
                    speed_premium: 0,
                    fee_rate_bps: 0,
                    ..job.clone()
                },
                0.0,
                1.5,
            )
            .estimated_profit_hemi_per_day;
        assert!((bonus_only - no_fee * 0.9).abs() < 1e-6 * no_fee.abs().max(1.0));
    }

    #[test]
    fn empty_benchmarks_not_simulated() {
        let suite = BenchmarkSuite::default();
        assert!(!suite.is_simulated());
    }

    /// `zkminer run` shows each declined job's reason by matching these words in `Skip.reason`
    /// (`decline_reason` in zkminer-cli). Rewording a reason without them turns that into a bare
    /// "not recommended" on the operator's screen.
    #[test]
    fn skip_reasons_keep_the_words_the_dashboard_matches() {
        let reason = |suite: &BenchmarkSuite, job: JobParams, threshold: f64, margin: f64| {
            match evaluate_job(suite, &CostParams::default(), &job, threshold, margin)
                .recommendation
            {
                Recommendation::Skip { reason } => reason,
                other => panic!("expected a Skip, got {other:?}"),
            }
        };
        let real = real_suite(10_000_000.0);
        let simulated = reason(&simulated_suite(), JobParams::default(), 0.0, 1.5);
        assert!(simulated.contains("simulated"), "{simulated}");
        let poor = JobParams {
            available_collateral: 0,
            ..Default::default()
        };
        assert!(reason(&real, poor, 0.0, 1.5).contains("collateral"));
        let huge = JobParams {
            estimated_cycles: u64::MAX / 4,
            throughput: 1_000.0,
            ..Default::default()
        };
        assert!(reason(&real, huge, 0.0, 1.5).contains("deadline"));
        // 70% of the window at margin 1.0: feasible, but high risk.
        let tight = JobParams {
            estimated_cycles: 7_000_000,
            throughput: 1_000.0,
            time_remaining: 10_000,
            ..Default::default()
        };
        assert!(reason(&real, tight, 0.0, 1.0).contains("Risk"));
        let at_max = JobParams {
            current_price: 20_000_000_000_000_000_000,
            ..Default::default()
        };
        assert!(reason(&real, at_max, f64::MAX, 1.5).contains("Profit"));
    }

    /// A job's on-chain cost (a Keccak STARK session, priced in tokens by the caller) comes off its
    /// reward: above the reward it is never claimed, whatever the threshold; below, it lowers the
    /// profit rate by exactly that many tokens.
    #[test]
    fn the_onchain_cost_comes_off_the_reward() {
        let real = real_suite(10_000_000.0);
        let eval = |job: &JobParams, threshold: f64| {
            evaluate_job(&real, &CostParams::default(), job, threshold, 1.5)
        };
        let plain = JobParams::default();
        let base = eval(&plain, 0.0);
        assert_eq!(base.recommendation, Recommendation::Claim);
        // 1 HEMI of on-chain cost: still claimed, 1 HEMI less profit.
        let costed = JobParams {
            onchain_cost: 1_000_000_000_000_000_000,
            ..plain.clone()
        };
        let e = eval(&costed, 0.0);
        assert_eq!(e.recommendation, Recommendation::Claim);
        let days = e.estimated_proving_time_secs / 86_400.0;
        let lost = (base.estimated_profit_hemi_per_day - e.estimated_profit_hemi_per_day) * days;
        assert!((lost - 1.0).abs() < 1e-3, "{lost}");
        assert!((base.estimated_profit_usd - e.estimated_profit_usd - 0.8).abs() < 1e-6);
        // More than the 9.5 HEMI the job nets: waits for a higher price, or is skipped at its max.
        let over = JobParams {
            onchain_cost: 10_000_000_000_000_000_000,
            ..plain.clone()
        };
        assert_eq!(
            eval(&over, f64::MIN).recommendation,
            Recommendation::WatchAndWait
        );
        let at_max = JobParams {
            max_price: over.current_price,
            ..over
        };
        match eval(&at_max, f64::MIN).recommendation {
            Recommendation::Skip { reason } => {
                assert!(reason.contains("On-chain cost"), "{reason}")
            }
            other => panic!("expected a Skip, got {other:?}"),
        }
        // Without a token price the on-chain cost still counts, in HEMI.
        let free = JobParams {
            token_price_usd: 0.0,
            onchain_cost: 1_000_000_000_000_000_000,
            ..plain
        };
        let e = eval(&free, 0.0);
        assert!(e.estimated_profit_hemi_per_day < base.estimated_profit_hemi_per_day);
    }
}
