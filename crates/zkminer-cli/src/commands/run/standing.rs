//! Who a submitter is to this miner: **listed** (`[chain] assigned_job_callers`), **paying** (this
//! miner was paid for a job of theirs in the last 90 days), or a **stranger** (neither). And what
//! their jobs may cost: the strangers' penalty pool, and each payer's penalty ledger.
//!
//! - The paid ledger comes from this miner's own fulfils (`note_paid`, at a fulfil's success with
//!   its payout) and is kept in `paid-history.json` in the miner's home, so a restart does not make
//!   every payer a stranger. A file that cannot be read fails closed: everyone is a stranger until
//!   paid again. A fresh home starts with no payers.
//! - The stranger pool counts release penalties on strangers' jobs over a rolling window
//!   (`[prover.strangers] pool_days`); when it reaches `max(2 × floor penalty, pool_fraction ×
//!   stake)` no stranger job is claimed (`collateral`'s `StrangerPoolSpent`), and other submitters'
//!   jobs are claimed as before. It never feeds the global penalty stop, and the weekly penalty
//!   budget leaves those releases out (`is_stranger_job`).
//! - A payer's release penalties over 90 days may come to `payer_penalty_ledger_fraction` of what
//!   they paid in that time; past it their jobs are held to the strangers' caps. One job of theirs
//!   may lock at most `payer_collateral_multiple` times what they paid (or a stranger job's cap):
//!   to burn a HEMI of this miner's, a submitter must first have paid it several.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};

use alloy::primitives::{Address, B256};
use serde::{Deserialize, Serialize};

/// How long a payment keeps its submitter paying, and a payer's penalty counts against them.
pub(crate) const PAID_WINDOW_SECS: u64 = 90 * 24 * 3600;

/// Most submitters the ledger keeps (the one paid longest ago goes first).
const MAX_SUBMITTERS: usize = 4096;

/// Most payments (and penalties) kept per submitter (older ones fold into the oldest kept).
const MAX_PAYMENTS: usize = 64;

/// Most strangers' jobs remembered as such, for the weekly penalty budget.
const MAX_STRANGER_JOBS: usize = 4096;

/// A submitter's standing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Standing {
    /// The operator listed them (`assigned_job_callers`).
    Listed,
    /// Paid this miner `paid_wei` in the last 90 days.
    Paying { paid_wei: u128 },
    /// No paid history and not listed, or a payer whose releases spent their ledger.
    Stranger,
}

impl Standing {
    /// Whether the miner trusts them with unbound (NONE) jobs and with checks above a stranger's:
    /// listed or paying.
    pub(crate) fn trusted(&self) -> bool {
        !matches!(self, Standing::Stranger)
    }
}

/// Appends `(now, wei)` to `p`, folding the two oldest past [`MAX_PAYMENTS`] (the sum is kept, at
/// the newer time of the two: it expires later, never sooner than it would have).
fn push_bounded(p: &mut Vec<(u64, u128)>, now: u64, wei: u128) {
    p.push((now, wei));
    if p.len() > MAX_PAYMENTS {
        let (t1, w1) = p.remove(0);
        let (t0, w0) = p[0];
        p[0] = (t0.max(t1), w0.saturating_add(w1));
    }
}

/// `p`'s sum over the `window` ending at `now`.
fn sum_in(p: &[(u64, u128)], now: u64, window: u64) -> u128 {
    p.iter()
        .filter(|(t, _)| now.saturating_sub(*t) < window)
        .fold(0u128, |s, (_, w)| s.saturating_add(*w))
}

/// The persisted state.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Ledger {
    /// Payments by submitter: (unix seconds, wei).
    paid: HashMap<Address, Vec<(u64, u128)>>,
    /// Release penalties on strangers' jobs: (unix seconds, wei).
    stranger_releases: Vec<(u64, u128)>,
    /// Release penalties on paying submitters' jobs, by submitter: (unix seconds, wei).
    #[serde(default)]
    payer_penalties: HashMap<Address, Vec<(u64, u128)>>,
    /// Strangers' jobs released here: (unix seconds, job id).
    #[serde(default)]
    stranger_jobs: Vec<(u64, B256)>,
}

impl Ledger {
    /// Records a payout of `wei` for a job of `submitter` at `now`.
    pub(crate) fn note_paid(&mut self, submitter: Address, wei: u128, now: u64) {
        if wei == 0 {
            return;
        }
        self.prune(now);
        if self.paid.len() >= MAX_SUBMITTERS && !self.paid.contains_key(&submitter) {
            if let Some(oldest) = self
                .paid
                .iter()
                .min_by_key(|(_, p)| p.iter().map(|(t, _)| *t).max().unwrap_or(0))
                .map(|(a, _)| *a)
            {
                self.paid.remove(&oldest);
                self.payer_penalties.remove(&oldest);
            }
        }
        push_bounded(self.paid.entry(submitter).or_default(), now, wei);
    }

    /// What `submitter` paid in the window ending at `now`.
    pub(crate) fn paid_90d(&self, submitter: Address, now: u64) -> u128 {
        self.paid
            .get(&submitter)
            .map_or(0, |p| sum_in(p, now, PAID_WINDOW_SECS))
    }

    /// What every submitter paid this miner in the `window` ending at `now`.
    pub(crate) fn paid_in(&self, now: u64, window: u64) -> u128 {
        self.paid
            .values()
            .fold(0u128, |s, p| s.saturating_add(sum_in(p, now, window)))
    }

    /// `submitter`'s standing at `now`: a payer whose release penalties of the last 90 days came
    /// to more than `ledger_fraction` of what they paid counts as a stranger.
    pub(crate) fn standing(
        &self,
        submitter: Address,
        listed: &[Address],
        ledger_fraction: f64,
        now: u64,
    ) -> Standing {
        if listed.contains(&submitter) {
            return Standing::Listed;
        }
        match self.paid_90d(submitter, now) {
            0 => Standing::Stranger,
            paid_wei => {
                let burned = self
                    .payer_penalties
                    .get(&submitter)
                    .map_or(0, |p| sum_in(p, now, PAID_WINDOW_SECS));
                let ledger = ((paid_wei as f64) * ledger_fraction.clamp(0.0, 1.0)) as u128;
                if burned > ledger {
                    Standing::Stranger
                } else {
                    Standing::Paying { paid_wei }
                }
            }
        }
    }

    /// Records a release penalty of `wei` on a stranger's job `job` at `now`.
    pub(crate) fn note_stranger_release(&mut self, job: Option<B256>, wei: u128, now: u64) {
        self.stranger_releases.push((now, wei));
        if self.stranger_releases.len() > MAX_SUBMITTERS {
            self.stranger_releases.remove(0);
        }
        if let Some(job) = job {
            self.stranger_jobs.push((now, job));
            if self.stranger_jobs.len() > MAX_STRANGER_JOBS {
                self.stranger_jobs.remove(0);
            }
        }
    }

    /// Records a release penalty of `wei` on a job of the paying `submitter` at `now`.
    pub(crate) fn note_payer_release(&mut self, submitter: Address, wei: u128, now: u64) {
        push_bounded(self.payer_penalties.entry(submitter).or_default(), now, wei);
    }

    /// Whether `job` was a stranger's job released here.
    pub(crate) fn is_stranger_job(&self, job: B256) -> bool {
        self.stranger_jobs.iter().any(|(_, j)| *j == job)
    }

    /// Release penalties on strangers' jobs in the `window_secs` ending at `now`.
    pub(crate) fn stranger_pool_spent(&self, now: u64, window_secs: u64) -> u128 {
        sum_in(&self.stranger_releases, now, window_secs)
    }

    fn prune(&mut self, now: u64) {
        let keep = |p: &mut Vec<(u64, u128)>| {
            p.retain(|(t, _)| now.saturating_sub(*t) < PAID_WINDOW_SECS);
            !p.is_empty()
        };
        self.paid.retain(|_, p| keep(p));
        self.payer_penalties.retain(|_, p| keep(p));
        // The longest pool window the config allows.
        self.stranger_releases
            .retain(|(t, _)| now.saturating_sub(*t) < 90 * 24 * 3600);
        self.stranger_jobs
            .retain(|(t, _)| now.saturating_sub(*t) < 90 * 24 * 3600);
    }
}

/// The stranger pool's cap at a stake of `total_staked` wei: `max(2 × floor penalty,
/// pool_fraction × stake)`, where the floor penalty is `penalty_bps` of the deployment's per-job
/// floor collateral.
pub(crate) fn stranger_pool_cap(
    total_staked: u128,
    floor: u128,
    penalty_bps: u128,
    pool_fraction: f64,
) -> u128 {
    let floor_penalty = floor.saturating_mul(penalty_bps) / 10_000;
    floor_penalty
        .saturating_mul(2)
        .max(((total_staked as f64) * pool_fraction) as u128)
}

/// The release penalty the contract takes at least (`MIN_RELEASE_PENALTY_BPS`, 5%), for the
/// pool's and the ledgers' estimate of a release whose exact penalty is not read.
pub(crate) const RELEASE_PENALTY_BPS: u128 = 500;

struct Store {
    ledger: Ledger,
    path: Option<PathBuf>,
    listed: Vec<Address>,
    config: zkminer_config::preclaim::StrangerConfig,
}

static STORE: LazyLock<Mutex<Store>> = LazyLock::new(|| {
    Mutex::new(Store {
        ledger: Ledger::default(),
        path: None,
        listed: Vec::new(),
        config: Default::default(),
    })
});

fn store() -> std::sync::MutexGuard<'static, Store> {
    STORE.lock().unwrap_or_else(|p| p.into_inner())
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The ledger's file in the miner's home.
pub(crate) fn path() -> PathBuf {
    super::zkminer_home().join("paid-history.json")
}

/// At start: the listed submitters, the strangers' settings, and the ledger from `file` (or an
/// empty one, failing closed, when it cannot be read).
pub(crate) fn load(
    file: PathBuf,
    listed: Vec<Address>,
    config: zkminer_config::preclaim::StrangerConfig,
) {
    let ledger = match std::fs::read(&file) {
        Ok(bytes) => serde_json::from_slice::<Ledger>(&bytes).unwrap_or_else(|e| {
            tracing::warn!(
                "{} cannot be read ({e}): every submitter counts as one with no paid history \
                 until paid again",
                file.display()
            );
            Ledger::default()
        }),
        Err(_) => Ledger::default(),
    };
    let mut s = store();
    s.ledger = ledger;
    s.path = Some(file);
    s.listed = listed;
    s.config = config;
}

fn persist(s: &Store) {
    let Some(path) = &s.path else {
        return;
    };
    match serde_json::to_vec(&s.ledger) {
        Ok(bytes) => {
            let tmp = path.with_extension("json.tmp");
            if let Err(e) = std::fs::write(&tmp, &bytes).and_then(|()| std::fs::rename(&tmp, path))
            {
                tracing::warn!("could not save {}: {e}", path.display());
            }
        }
        Err(e) => tracing::warn!("could not encode the paid ledger: {e}"),
    }
}

/// A fulfil of `submitter`'s job paid this miner `wei`.
pub(crate) fn note_paid(submitter: Address, wei: u128) {
    let mut s = store();
    s.ledger.note_paid(submitter, wei, now_secs());
    persist(&s);
}

fn standing_in(s: &Store, submitter: Address, now: u64) -> Standing {
    s.ledger.standing(
        submitter,
        &s.listed,
        s.config.payer_penalty_ledger_fraction,
        now,
    )
}

/// `submitter`'s standing now.
pub(crate) fn standing(submitter: Address) -> Standing {
    let s = store();
    standing_in(&s, submitter, now_secs())
}

/// Whether `submitter` counts as a stranger (no paid history and not listed, or a payer whose
/// releases spent their ledger).
pub(crate) fn is_stranger(submitter: Address) -> bool {
    standing(submitter) == Standing::Stranger
}

/// What every submitter paid this miner in the last 7 days (the penalty budgets' payout term).
pub(crate) fn payouts_7d() -> u128 {
    store().ledger.paid_in(now_secs(), 7 * 24 * 3600)
}

/// Whether `job` was a stranger's job released here (left out of the weekly penalty budget).
pub(crate) fn is_stranger_job(job: B256) -> bool {
    store().ledger.is_stranger_job(job)
}

/// A release of job `job` of `submitter` that locked `collateral` wei, at the contract's least
/// penalty rate: counted in the stranger pool when they are a stranger, against their ledger when
/// they pay, and not at all when they are listed.
pub(crate) fn note_release(job: B256, submitter: Address, collateral: u128) {
    let mut s = store();
    let now = now_secs();
    let wei = collateral.saturating_mul(RELEASE_PENALTY_BPS) / 10_000;
    match standing_in(&s, submitter, now) {
        Standing::Listed => return,
        Standing::Stranger => s.ledger.note_stranger_release(Some(job), wei, now),
        Standing::Paying { .. } => s.ledger.note_payer_release(submitter, wei, now),
    }
    persist(&s);
}

/// The caps on submitters' jobs at a stake of `total_staked` wei with the per-job `floor`
/// (`None`: the stake is not known, so none applies yet; the other caps still do).
pub(crate) fn stranger_caps(
    total_staked: u128,
    floor: u128,
) -> Option<super::collateral::StrangerCaps> {
    if total_staked == 0 {
        return None;
    }
    let s = store();
    let c = &s.config;
    let pool_cap = stranger_pool_cap(total_staked, floor, RELEASE_PENALTY_BPS, c.pool_fraction);
    let spent = s
        .ledger
        .stranger_pool_spent(now_secs(), u64::from(c.pool_days) * 24 * 3600);
    Some(super::collateral::StrangerCaps {
        job: (((total_staked as f64) * c.job_collateral_fraction) as u128).max(floor),
        all: (((total_staked as f64) * c.locks_fraction) as u128).max(floor.saturating_mul(2)),
        pool_spent: spent >= pool_cap,
        payer_multiple: c.payer_collateral_multiple,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(b: u8) -> Address {
        Address::repeat_byte(b)
    }

    #[test]
    fn standing_follows_the_90_day_payments_and_the_list() {
        let mut l = Ledger::default();
        let now = 1_000_000_000;
        assert_eq!(l.standing(a(1), &[], 0.25, now), Standing::Stranger);
        assert_eq!(l.standing(a(1), &[a(1)], 0.25, now), Standing::Listed);
        l.note_paid(a(1), 0, now);
        assert_eq!(
            l.standing(a(1), &[], 0.25, now),
            Standing::Stranger,
            "0 is no payment"
        );
        l.note_paid(a(1), 5, now);
        l.note_paid(a(1), 7, now + 10);
        assert_eq!(
            l.standing(a(1), &[], 0.25, now + 10),
            Standing::Paying { paid_wei: 12 }
        );
        // 90 days on, the first lapses; then the second.
        assert_eq!(l.paid_90d(a(1), now + PAID_WINDOW_SECS), 7);
        assert_eq!(
            l.standing(a(1), &[], 0.25, now + PAID_WINDOW_SECS + 10),
            Standing::Stranger
        );
        assert!(Standing::Listed.trusted() && !Standing::Stranger.trusted());
        assert_eq!(l.paid_in(now + 10, 7 * 24 * 3600), 12);
    }

    #[test]
    fn a_payer_whose_releases_spend_their_ledger_counts_as_a_stranger() {
        let mut l = Ledger::default();
        let now = 2_000_000_000;
        l.note_paid(a(3), 100, now);
        l.note_payer_release(a(3), 25, now + 1);
        assert_eq!(
            l.standing(a(3), &[], 0.25, now + 2),
            Standing::Paying { paid_wei: 100 },
            "a quarter of what they paid: still within"
        );
        l.note_payer_release(a(3), 1, now + 3);
        assert_eq!(l.standing(a(3), &[], 0.25, now + 4), Standing::Stranger);
        // Paying more restores them.
        l.note_paid(a(3), 100, now + 5);
        assert!(matches!(
            l.standing(a(3), &[], 0.25, now + 6),
            Standing::Paying { .. }
        ));
    }

    #[test]
    fn the_ledger_is_bounded_and_keeps_sums() {
        let mut l = Ledger::default();
        for i in 0..(MAX_PAYMENTS as u64 + 10) {
            l.note_paid(a(2), 1, 100 + i);
        }
        assert_eq!(l.paid.get(&a(2)).unwrap().len(), MAX_PAYMENTS);
        assert_eq!(l.paid_90d(a(2), 200), MAX_PAYMENTS as u128 + 10);
        l.note_stranger_release(Some(B256::repeat_byte(9)), 5, 150);
        let round: Ledger = serde_json::from_slice(&serde_json::to_vec(&l).unwrap()).unwrap();
        assert_eq!(round, l);
        assert!(round.is_stranger_job(B256::repeat_byte(9)));
        assert!(!round.is_stranger_job(B256::repeat_byte(8)));
        // A file of the earlier layout (no penalties, no jobs) still reads.
        let old: Ledger =
            serde_json::from_str(r#"{"paid":{},"stranger_releases":[[1,2]]}"#).unwrap();
        assert_eq!(old.stranger_pool_spent(1, 10), 2);
    }

    #[test]
    fn the_stranger_pool_rolls_and_its_cap_has_a_floor() {
        let mut l = Ledger::default();
        let day = 24 * 3600;
        l.note_stranger_release(None, 5, 0);
        l.note_stranger_release(None, 7, 3 * day);
        assert_eq!(l.stranger_pool_spent(3 * day, 7 * day), 12);
        assert_eq!(l.stranger_pool_spent(8 * day, 7 * day), 7);
        let hemi: u128 = 1_000_000_000_000_000_000;
        // 100 HEMI floor at 5%: 10 HEMI floor, over 1% of a 500 HEMI stake.
        assert_eq!(
            stranger_pool_cap(500 * hemi, 100 * hemi, 500, 0.01),
            10 * hemi
        );
        // 1% of 10,000 HEMI is 100 HEMI.
        assert_eq!(
            stranger_pool_cap(10_000 * hemi, 100 * hemi, 500, 0.01),
            100 * hemi
        );
    }
}
