//! `[prover.sp1_preclaim]` and `[prover.strangers]`: the gating policy of SP1's pre-claim
//! provability check, and the collateral caps on submitters with no paid history.
//!
//! Every key has a default, and neither table is written by `zkminer init`: an operator sets only
//! what they mean to change.

use serde::{Deserialize, Serialize};

/// Which precompile codes the precompile layer of the check covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PrecompileCodes {
    /// The field-arithmetic codes (Fp, Fp2, the curves, Edwards, U256).
    #[default]
    Field,
    /// Every code, the hashes (SHA-256, Keccak, Poseidon2) too.
    All,
}

/// When the full check (every shard of the job traced on the CPU and checked against the whole
/// circuit) runs before a claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FullCheck {
    /// Never.
    Off,
    /// When its predicted cost is within the submitter's band
    /// (`full_check_free_cpu_secs`, `full_check_trust_cpu_secs`).
    #[default]
    Auto,
}

/// What a job gets whose full check would cost more than its band.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AboveCap {
    /// Proven before its claim once the miner can; until then, a listed or paying submitter's
    /// job is claimed with at most `unchecked_collateral_fraction` of the stake locked, and a
    /// stranger's is not claimed.
    #[default]
    ProveFirst,
    /// Not claimed.
    Refuse,
}

/// `[prover.sp1_preclaim]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Sp1PreclaimConfig {
    /// The precompile codes the precompile layer checks (`field` or `all`).
    pub precompile_codes: PrecompileCodes,
    /// CPU-seconds the precompile layer may spend on one job (about 1.7 CPU-ms an event of the
    /// checked codes, as the measurement counts them). It runs in a deep check after the
    /// measurement, when the full check does not; a job with more events is not refused for it
    /// (`above_cap`).
    pub precompile_check_cpu_secs: u32,
    /// The most precompile events a job may make for the precompile layer to run, whatever its CPU
    /// allows (0: none).
    pub precompile_event_cap: u64,
    /// The shape pass's cap on core shards per tier.
    pub shape_shard_cap: u32,
    /// When the full check runs (`off`, `auto`).
    pub full_check: FullCheck,
    /// The full check's CPU-seconds band for a listed or paying submitter's job.
    pub full_check_free_cpu_secs: u32,
    /// The full check's CPU-seconds band for a stranger's job, on a host with at least
    /// `full_check_trust_min_threads` logical CPUs (else the free band).
    pub full_check_trust_cpu_secs: u32,
    /// The logical CPUs a host needs for the stranger band.
    pub full_check_trust_min_threads: u32,
    /// The most shard records the full check holds at once (memory against wall time, 1-4). A deep
    /// check is reserved what its records take (about 1.5 GB and up to 4.8 GB a record at 402M,
    /// from the job's shape plan): it tries this many, then fewer down to one when the memory is
    /// not free, each only when its wall time (fewer records are slower) fits
    /// `check_wall_secs_max`.
    pub full_check_records: u8,
    /// The ceiling on any job's check, CPU-seconds.
    pub check_cpu_secs_max: u32,
    /// The longest a deep check may hold a job before its claim, seconds, its worker's set-up and
    /// the job's execution again included: a full check runs only when it fits in it on this
    /// host's threads (half of them while a proof runs here).
    pub check_wall_secs_max: u32,
    /// Threads a check runs on (0: every logical CPU). The check runs below the proofs' priority,
    /// so a running proof keeps the CPU it asks for.
    pub check_threads: u32,
    /// The share of the check pool's CPU that all submitters with no paid history together may
    /// take in a rolling hour.
    pub unpaid_check_cpu_share: f64,
    /// CPU-seconds of checks one submitter with no paid history may take in a rolling hour.
    pub unpaid_submitter_check_cpu_secs: u32,
    /// CPU-seconds of checks one paying submitter may take in a rolling hour, at least.
    pub paid_submitter_check_cpu_secs: u32,
    /// More CPU-seconds an hour per HEMI the submitter paid this miner in 90 days.
    pub paid_check_cpu_secs_per_hemi: u32,
    /// What an hour of one CPU's checking costs, in HEMI: charged against the job's price in the
    /// claim decision, as its gas is.
    pub check_cpu_hemi_per_hour: f64,
    /// The share of the stake a listed or paying submitter's job may lock when its full check did
    /// not fit its band.
    pub unchecked_collateral_fraction: f64,
    /// What a job whose full check does not fit its band gets (`prove_first` or `refuse`).
    pub above_cap: AboveCap,
    /// Check verdicts kept.
    pub verdict_cache_entries: u32,
    /// Pause claims when a job that passed every check fails its proof for a reason of its own:
    /// one such stranger's job pauses strangers' SP1 jobs for 7 days; two in 7 days, from anyone,
    /// pause every SP1 job until `zkminer resume-claims`.
    pub miss_breaker: bool,
}

impl Default for Sp1PreclaimConfig {
    fn default() -> Self {
        Self {
            precompile_codes: PrecompileCodes::Field,
            precompile_check_cpu_secs: 300,
            precompile_event_cap: 300_000,
            shape_shard_cap: 20_000,
            full_check: FullCheck::Auto,
            full_check_free_cpu_secs: 150,
            full_check_trust_cpu_secs: 1_200,
            full_check_trust_min_threads: 12,
            full_check_records: 2,
            check_cpu_secs_max: 1_200,
            check_wall_secs_max: 90,
            check_threads: 0,
            unpaid_check_cpu_share: 0.25,
            unpaid_submitter_check_cpu_secs: 600,
            paid_submitter_check_cpu_secs: 3_600,
            paid_check_cpu_secs_per_hemi: 300,
            check_cpu_hemi_per_hour: 3.6,
            unchecked_collateral_fraction: 0.01,
            above_cap: AboveCap::ProveFirst,
            verdict_cache_entries: 4_096,
            miss_breaker: true,
        }
    }
}

impl Sp1PreclaimConfig {
    /// Whether it is the default (not written then).
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Why it cannot be used, if it cannot.
    pub fn validate(&self) -> anyhow::Result<()> {
        let frac = |name: &str, v: f64| -> anyhow::Result<()> {
            anyhow::ensure!(
                v.is_finite() && (0.0..=1.0).contains(&v),
                "prover.sp1_preclaim.{name} must be from 0 to 1 (got {v})"
            );
            Ok(())
        };
        frac("unpaid_check_cpu_share", self.unpaid_check_cpu_share)?;
        frac(
            "unchecked_collateral_fraction",
            self.unchecked_collateral_fraction,
        )?;
        anyhow::ensure!(
            self.check_cpu_hemi_per_hour.is_finite() && self.check_cpu_hemi_per_hour >= 0.0,
            "prover.sp1_preclaim.check_cpu_hemi_per_hour must be 0 or more (got {})",
            self.check_cpu_hemi_per_hour
        );
        anyhow::ensure!(
            self.full_check_free_cpu_secs <= self.full_check_trust_cpu_secs
                && self.full_check_trust_cpu_secs <= self.check_cpu_secs_max,
            "prover.sp1_preclaim: full_check_free_cpu_secs <= full_check_trust_cpu_secs <= \
             check_cpu_secs_max must hold"
        );
        anyhow::ensure!(
            (1..=4).contains(&self.full_check_records),
            "prover.sp1_preclaim.full_check_records must be from 1 to 4 (got {})",
            self.full_check_records
        );
        anyhow::ensure!(
            self.shape_shard_cap >= 1,
            "prover.sp1_preclaim.shape_shard_cap must be at least 1"
        );
        anyhow::ensure!(
            self.precompile_check_cpu_secs >= 1,
            "prover.sp1_preclaim.precompile_check_cpu_secs must be at least 1"
        );
        anyhow::ensure!(
            self.check_wall_secs_max >= 10,
            "prover.sp1_preclaim.check_wall_secs_max must be at least 10"
        );
        anyhow::ensure!(
            self.verdict_cache_entries >= 1,
            "prover.sp1_preclaim.verdict_cache_entries must be at least 1"
        );
        Ok(())
    }
}

/// `[prover.strangers]`: what jobs of submitters with no paid history (no fulfil of theirs by this
/// miner in 90 days, and not listed in `[chain] assigned_job_callers`) may lock and cost, on every
/// backend. A job whose proof fails for a reason of its own is released after one attempt, in
/// seconds, so these, not proving time, bound how fast a stranger's releases can come.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StrangerConfig {
    /// One stranger job's collateral: at most `max(floor, this × stake)`.
    pub job_collateral_fraction: f64,
    /// Every stranger lock held at once: at most `max(2 × floor, this × stake)`.
    pub locks_fraction: f64,
    /// Release penalties on strangers' jobs in a rolling `pool_days`: at most
    /// `max(2 × floor penalty, this × stake)`; past it no stranger job is claimed (other
    /// submitters' are).
    pub pool_fraction: f64,
    /// The stranger pool's window, days.
    pub pool_days: u32,
    /// A paying submitter's release penalties in 90 days may come to this share of what they paid
    /// this miner in that time; past it their jobs are held to the strangers' caps.
    pub payer_penalty_ledger_fraction: f64,
    /// A paying submitter's job may lock at most this many times what they paid this miner in 90
    /// days (or a stranger job's cap, if that is more).
    pub payer_collateral_multiple: f64,
}

impl Default for StrangerConfig {
    fn default() -> Self {
        Self {
            job_collateral_fraction: 0.02,
            locks_fraction: 0.05,
            pool_fraction: 0.01,
            pool_days: 7,
            payer_penalty_ledger_fraction: 0.25,
            payer_collateral_multiple: 4.0,
        }
    }
}

impl StrangerConfig {
    /// Whether it is the default (not written then).
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Why it cannot be used, if it cannot.
    pub fn validate(&self) -> anyhow::Result<()> {
        for (name, v) in [
            ("job_collateral_fraction", self.job_collateral_fraction),
            ("locks_fraction", self.locks_fraction),
            ("pool_fraction", self.pool_fraction),
            (
                "payer_penalty_ledger_fraction",
                self.payer_penalty_ledger_fraction,
            ),
        ] {
            anyhow::ensure!(
                v.is_finite() && (0.0..=1.0).contains(&v),
                "prover.strangers.{name} must be from 0 to 1 (got {v})"
            );
        }
        anyhow::ensure!(
            self.payer_collateral_multiple.is_finite() && self.payer_collateral_multiple >= 0.0,
            "prover.strangers.payer_collateral_multiple must be 0 or more (got {})",
            self.payer_collateral_multiple
        );
        anyhow::ensure!(
            (1..=90).contains(&self.pool_days),
            "prover.strangers.pool_days must be from 1 to 90 (got {})",
            self.pool_days
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        let c = Sp1PreclaimConfig::default();
        c.validate().unwrap();
        assert_eq!(c.full_check, FullCheck::Auto);
        assert_eq!(c.full_check_free_cpu_secs, 150);
        assert_eq!(c.full_check_trust_cpu_secs, 1_200);
        assert_eq!(c.check_wall_secs_max, 90);
        assert_eq!(c.check_threads, 0, "every logical CPU");
        assert_eq!(c.unpaid_check_cpu_share, 0.25);
        let s = StrangerConfig::default();
        s.validate().unwrap();
        assert_eq!(s.job_collateral_fraction, 0.02);
        assert_eq!(s.payer_collateral_multiple, 4.0);
    }

    #[test]
    fn a_table_reads_with_its_defaults_and_refuses_unknown_keys() {
        let c: Sp1PreclaimConfig =
            toml::from_str("full_check = \"off\"\nprecompile_codes = \"all\"\n").unwrap();
        assert_eq!(c.full_check, FullCheck::Off);
        assert_eq!(c.precompile_codes, PrecompileCodes::All);
        assert_eq!(c.check_wall_secs_max, 90);
        assert!(toml::from_str::<Sp1PreclaimConfig>("full_checks = \"off\"").is_err());
        assert!(toml::from_str::<Sp1PreclaimConfig>("full_check = \"always\"").is_err());
        let s: StrangerConfig = toml::from_str("pool_days = 3").unwrap();
        assert_eq!(s.pool_days, 3);
        assert_eq!(s.locks_fraction, 0.05);
    }

    #[test]
    fn out_of_range_values_are_refused() {
        for bad in [
            Sp1PreclaimConfig {
                unpaid_check_cpu_share: 1.5,
                ..Default::default()
            },
            Sp1PreclaimConfig {
                full_check_free_cpu_secs: 2_000,
                ..Default::default()
            },
            Sp1PreclaimConfig {
                full_check_records: 0,
                ..Default::default()
            },
            Sp1PreclaimConfig {
                check_cpu_hemi_per_hour: f64::NAN,
                ..Default::default()
            },
            Sp1PreclaimConfig {
                check_wall_secs_max: 1,
                ..Default::default()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        for bad in [
            StrangerConfig {
                pool_days: 0,
                ..Default::default()
            },
            StrangerConfig {
                payer_penalty_ledger_fraction: 2.0,
                ..Default::default()
            },
            StrangerConfig {
                payer_collateral_multiple: -1.0,
                ..Default::default()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }
}
