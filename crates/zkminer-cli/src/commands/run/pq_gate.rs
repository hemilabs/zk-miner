//! The Keccak STARK ids' claim gate, pricing and time reserve (plan risc0-full §7.5, App. E.3,
//! App. E.4; simplified for a testnet). A hash job pays for a Facts session (≈6.4M gas over 3–4
//! transactions, measured on 743111) besides its claim and fulfil, and between its proof and its
//! fulfil it needs the CPU unit's Keccak stage and the upload. So, for these ids only:
//!
//! - **Holds.** No hash claim while `[witness] hemi_per_eth` is unset or expired (costs are in ETH,
//!   rewards in HEMI), while the L2 base fee is above `max(10 × its median, 10⁷ wei)`, while the
//!   L1 fee oracle cannot be read, or while the DA backlog is above `[prover] pq_claim_hold_bytes`
//!   (or unreadable) or the safe head lags by more than 600 s.
//! - **Price.** `cost = l1_headroom × Σ getL1FeeUpperBound(len_i) + gas_headroom × gas × P_L2` over
//!   the claim, the session and the fulfil (uploader gas at the staked key's P_L2, as until the
//!   cheaper uploader tip is shown to land, or at the uploader's own tip where that is higher), in
//!   HEMI at `hemi_per_eth`. It replaces the flat `gas_cost_usd` for these jobs. A job whose claim
//!   already has a fact pays no session.
//! - **Time.** The claim gate needs proving + the post-proof reserve + one more upload budget in the
//!   window, and the window to hold the upload-capacity term; the prove path's attempt budget gives
//!   up the reserve (never the watchdog or the fulfil's budget). The reserve: `pq_wrap_secs` (the
//!   stage with the CPU grinder's p99, as cards grind only while idle) for this job and for each
//!   claim ahead of it on the CPU unit, one simulation pass, the upload budget and two blocks.
//! - **The fulfil's DA.** A job whose fulfil is estimated above `[prover] pq_fulfil_da_cap_bytes` is
//!   skipped before it is claimed.
//! - **The uploader keys.** No hash claim that needs a session while no uploader key holds one
//!   worst-case session at the live fees (the keys' balances, read and topped up by the staked key
//!   in the background); the upload capacity counts the uploader's keys, and the upload budget
//!   uses its transactions' p95 latency.
//!
//! Simplified: the DA split's transactions are estimated (the deployed registry has no DA split;
//! the uploader waits instead, so a deep band is priced and timed from above), the base-fee median
//! covers this run's samples (not 7 persisted days), there is no origin-timing wait, a job's binding is not known before its claim (it is planned unbound, the longer plan), its
//! submitter-set fulfil bytes are not known to the brain (the DA cap is checked with the descriptor
//! right before the claim), and the stage is not benchmarked at startup (the model and this run's
//! stages are used).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

use alloy::primitives::{Address, B256, U256};
use alloy::providers::Provider;
use zkminer_chain::client::ChainClient;
use zkminer_chain::da::{
    batcher_view, da_bytes_upper_bound, live_tx_cap, Backlog, BacklogReading, BacklogSource,
    FULFIL_DA_WAIT,
};
use zkminer_contracts::bindings::{IGasPriceOracle, GAS_PRICE_ORACLE};

// ── measured figures (743111, both ids; rounded up) ──────────────────────────────────────────

/// `openSession`: 2,944,024–2,945,209 gas, 14,584 signed bytes.
pub(super) const OPEN_GAS: u64 = 2_950_000;
pub(super) const OPEN_BYTES: usize = 14_584;
/// A chunk of `q` queries: `CHUNK_BASE + q × PER_QUERY` (1-query 327,182–330,418 gas / 4,248 B;
/// 8-query 1,519,829–1,573,806 / 30,168–31,608 B; 9-query 1,687,285–1,729,116 / 33,816–35,128 B).
pub(super) const CHUNK_BASE_GAS: u64 = 157_000;
pub(super) const PER_QUERY_GAS: u64 = 178_000;
pub(super) const CHUNK_BASE_BYTES: usize = 360;
pub(super) const PER_QUERY_BYTES: usize = 3_910;
/// The DA split's opening (estimated): two pieces of half the opening each, then `finalizeOpen`.
pub(super) const SPLIT_PIECE_EXTRA_GAS: u64 = 100_000;
pub(super) const SPLIT_PIECE_EXTRA_BYTES: usize = 200;
pub(super) const FINALIZE_GAS: u64 = 200_000;
pub(super) const FINALIZE_BYTES: usize = 300;
/// `claimJob`: 156,624–159,045 gas.
pub(super) const CLAIM_GAS: u64 = 160_000;
pub(super) const CLAIM_BYTES: usize = 400;
/// The fulfil with an 8-byte journal and no extras: 314,480–413,780 gas (single leg; its proof is
/// the 4-byte selector; the most for a FULL-bound job), 546,190–585,234 (hybrid; the 260-byte
/// Groth16 seal).
pub(super) const FULFIL_GAS_SINGLE: u64 = 420_000;
pub(super) const FULFIL_GAS_HYBRID: u64 = 590_000;
pub(super) const FULFIL_BYTES_SINGLE: usize = 1_100;
pub(super) const FULFIL_BYTES_HYBRID: usize = 1_400;
/// Gas per further fulfil byte (calldata at the EIP-7623 floor, and the journal's hashing).
pub(super) const FULFIL_GAS_PER_BYTE: u64 = 48;

/// Queries a seal opens.
const QUERIES: u32 = 17;
/// One block.
pub(super) const BLOCK_SECS: u64 = 12;
/// One simulation pass of a session's transactions.
pub(super) const SIMULATION_SECS: u64 = 30;
/// The stage without its proof of work when none was measured (3.8–7.7 s measured on 16+ cores).
const STAGE_DEFAULT_SECS: f64 = 10.0;
/// The CPU grinder's p99 for the 32-bit query proof of work, in core-seconds (206 s on 16 cores).
const CPU_GRIND_P99_CORE_SECS: f64 = 3_300.0;
/// The safe-head lag above which no hash job is claimed (the `SAFE-LAG` page level).
const SAFE_LAG_HOLD_SECS: u64 = 600;
/// The base-fee hold's floor (wei) and multiple of the median.
const BASE_FEE_FLOOR_WEI: u128 = 10_000_000;
const BASE_FEE_MEDIAN_MULTIPLE: u128 = 10;
/// Base-fee samples kept (7 days at one a minute).
const BASE_FEE_SAMPLES: usize = 7 * 24 * 60;
/// The chain readings' refresh period, and the age past which an L1 fee reading is not used.
const REFRESH: Duration = Duration::from_secs(60);
const L1_FEE_MAX_AGE: Duration = Duration::from_secs(600);
/// Last session transactions and stages remembered for the p95 latency and the stage time.
const LAST_N: usize = 20;
/// `RATE-EXPIRING` is paged daily from this far out.
const RATE_WARN_SECS: i64 = 7 * 86_400;

// ── the plan's transactions ───────────────────────────────────────────────────────────────

/// The throttle band a session is planned at (App. E.3): below the hold, 8-query chunks; above it,
/// chunks of at most 4, then 3 queries, then the DA split's opening with 3- and then 2-query chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Band {
    BelowHold,
    Four,
    Three,
    SplitThree,
    SplitTwo,
}

impl Band {
    const ABOVE_HOLD: [Band; 4] = [Band::Four, Band::Three, Band::SplitThree, Band::SplitTwo];

    /// The next deeper band (the deepest is its own); below the hold stays below it.
    pub(super) fn deeper(self) -> Band {
        match self {
            Band::BelowHold => Band::BelowHold,
            Band::Four => Band::Three,
            Band::Three => Band::SplitThree,
            Band::SplitThree | Band::SplitTwo => Band::SplitTwo,
        }
    }

    fn per_chunk(self, bound: bool) -> u32 {
        match self {
            Band::BelowHold if bound => 9,
            Band::BelowHold => 8,
            Band::Four => 4,
            Band::Three | Band::SplitThree => 3,
            Band::SplitTwo => 2,
        }
    }

    fn split(self) -> bool {
        matches!(self, Band::SplitThree | Band::SplitTwo)
    }
}

/// One planned transaction: its gas and its (signed) bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Tx {
    pub gas: u64,
    pub bytes: usize,
    /// Sent from an uploader key (the withheld final chunk goes from the staked key).
    pub uploader: bool,
}

fn chunk(q: u32, uploader: bool) -> Tx {
    Tx {
        gas: CHUNK_BASE_GAS + u64::from(q) * PER_QUERY_GAS,
        bytes: CHUNK_BASE_BYTES + q as usize * PER_QUERY_BYTES,
        uploader,
    }
}

/// A session's transactions at `band`: the opening (or the DA split's two pieces and
/// `finalizeOpen`), the chunks, and for an unbound job the withheld 1-query chunk last.
pub(super) fn session_txs(band: Band, bound: bool) -> Vec<Tx> {
    let mut txs = Vec::new();
    if band.split() {
        let piece = Tx {
            gas: OPEN_GAS / 2 + SPLIT_PIECE_EXTRA_GAS,
            bytes: OPEN_BYTES / 2 + SPLIT_PIECE_EXTRA_BYTES,
            uploader: true,
        };
        txs.extend([
            piece,
            piece,
            Tx {
                gas: FINALIZE_GAS,
                bytes: FINALIZE_BYTES,
                uploader: true,
            },
        ]);
    } else {
        txs.push(Tx {
            gas: OPEN_GAS,
            bytes: OPEN_BYTES,
            uploader: true,
        });
    }
    let mut left = if bound { QUERIES } else { QUERIES - 1 };
    let per = band.per_chunk(bound);
    while left > 0 {
        let q = left.min(per);
        txs.push(chunk(q, true));
        left -= q;
    }
    if !bound {
        txs.push(chunk(1, false));
    }
    txs
}

/// The most gas a job's callback can be given: `callbackGasLimit` is fixed at submit, 0 meaning
/// 200k, else 50k–500k (the router's F4).
pub(super) const CALLBACK_GAS_CEILING: u64 = 500_000;

/// The gas a fulfil's callback may burn on the prover's account, from the job's `callbackGasLimit`
/// (0 meaning 200k), as `fulfill_gas_formula` counts it.
#[cfg(any(target_os = "linux", windows, test))]
pub(super) fn callback_gas(callback_gas_limit: u32) -> u64 {
    if callback_gas_limit == 0 {
        200_000
    } else {
        u64::from(callback_gas_limit)
    }
}

/// The fulfil of a hash job whose journal and submitter-set bytes (input, extras) come to
/// `payload_bytes` besides the measured fulfil's eight.
pub(super) fn fulfil_tx(hybrid: bool, payload_bytes: usize) -> Tx {
    let extra = payload_bytes.saturating_sub(8);
    let (gas, bytes) = if hybrid {
        (FULFIL_GAS_HYBRID, FULFIL_BYTES_HYBRID)
    } else {
        (FULFIL_GAS_SINGLE, FULFIL_BYTES_SINGLE)
    };
    Tx {
        gas: gas.saturating_add(extra as u64 * FULFIL_GAS_PER_BYTE),
        bytes: bytes + extra.next_multiple_of(32),
        uploader: false,
    }
}

/// The live band at a backlog reading: below the hold (1.5 MB measured, the level sessions are
/// planned below), else the shallowest band whose largest transaction the live cap admits (at
/// 1.159 × the measured backlog, as the batcher may count it); `None` when even the deepest does
/// not fit, or the reading is not a known one.
pub(super) fn live_band(backlog: Backlog) -> Option<Band> {
    let Backlog::Known(b) = backlog else {
        return None;
    };
    if b <= HOLD_BYTES {
        return Some(Band::BelowHold);
    }
    let cap = live_tx_cap(batcher_view(b));
    Band::ABOVE_HOLD.into_iter().find(|band| {
        cap.is_none_or(|cap| {
            session_txs(*band, true)
                .iter()
                .chain(session_txs(*band, false).iter())
                .all(|t| da_bytes_upper_bound(t.bytes) <= cap)
        })
    })
}

/// The fixed DA level sessions are planned below (raising `pq_claim_hold_bytes` moves only the
/// claim stop).
pub(super) const HOLD_BYTES: u64 = 1_500_000;

// ── time ─────────────────────────────────────────────────────────────────────────────────────

/// How long one of this run's stage samples counts: a sample that holds back the claims whose
/// stages would bring new ones must not stand for good.
const SAMPLE_MAX_AGE: Duration = Duration::from_secs(6 * 3600);

/// The samples of `q` younger than [`SAMPLE_MAX_AGE`].
fn fresh(q: &VecDeque<(Instant, f64)>) -> Vec<f64> {
    q.iter()
        .filter(|(at, x)| at.elapsed() <= SAMPLE_MAX_AGE && x.is_finite())
        .map(|(_, x)| *x)
        .collect()
}

/// The slow end of `xs` that one sample does not decide: the second largest, or the only one.
fn second_slowest(xs: &[f64]) -> Option<f64> {
    let mut v = xs.to_vec();
    v.sort_by(|a, b| b.total_cmp(a));
    v.get(1).or(v.first()).copied()
}

/// App. E.3's upload budget for `t` sequential transactions: `max(t × 24 s + 300 s, t × p95)`.
pub(super) fn upload_budget_secs(t: usize, p95_latency: Option<f64>) -> u64 {
    // The uploader's own rule (`UploaderPool::upload_budget_secs`, at its latency).
    zkminer_chain::pq_session::rules::upload_budget_secs(
        u32::try_from(t).unwrap_or(u32::MAX),
        p95_latency.map(|p| p.max(0.0)),
    )
}

/// One uploader key's time for one session: its transactions × max(2 blocks, p95 latency).
pub(super) fn key_time_secs(uploader_txs: usize, p95_latency: Option<f64>) -> u64 {
    let per = p95_latency
        .unwrap_or(0.0)
        .max((2 * BLOCK_SECS) as f64)
        .ceil() as u64;
    uploader_txs as u64 * per
}

/// `pq_wrap_secs`: the stage with the CPU grinder's p99 on `cores` (a card grinds only while
/// idle), or this run's slow end of its stages when that is longer ([`Seen::slowest_wall`]).
pub(super) fn pq_wrap_secs(
    cores: usize,
    stage_secs: Option<f64>,
    slowest_wall: Option<f64>,
) -> u64 {
    let modelled = modelled_wrap_secs(cores, stage_secs);
    let seen = slowest_wall.filter(|s| s.is_finite()).unwrap_or(0.0);
    modelled.max(seen).ceil() as u64
}

/// The Rewrap as modelled: the stage (at least [`STAGE_DEFAULT_SECS`]) and the CPU grinder's p99
/// on `cores`.
fn modelled_wrap_secs(cores: usize, stage_secs: Option<f64>) -> f64 {
    let stage = stage_secs
        .filter(|s| s.is_finite() && *s > 0.0)
        .unwrap_or(STAGE_DEFAULT_SECS)
        .max(STAGE_DEFAULT_SECS);
    stage + CPU_GRIND_P99_CORE_SECS / cores.max(1) as f64
}

/// The post-proof reserve: this job's stage and those of the `ahead` claims before it on the CPU
/// unit, one simulation pass, the upload budget and two blocks.
pub(super) fn post_proof_reserve_secs(wrap: u64, ahead: usize, upload_budget: u64) -> u64 {
    wrap.saturating_mul(1 + ahead as u64)
        .saturating_add(SIMULATION_SECS)
        .saturating_add(upload_budget)
        .saturating_add(2 * BLOCK_SECS)
}

// ── price ────────────────────────────────────────────────────────────────────────────────────

/// `getL1FeeUpperBound` read at two sizes; the oracle's bound is affine in the size above its
/// minimum, so any size is interpolated (and below the smaller one, that one's fee).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct L1FeeLine {
    pub small: (usize, u128),
    pub large: (usize, u128),
}

impl L1FeeLine {
    pub(super) const SMALL: usize = 1_000;
    pub(super) const LARGE: usize = 40_000;

    /// The L1 fee upper bound of a `bytes`-byte transaction, rounded up.
    pub(super) fn fee(&self, bytes: usize) -> u128 {
        let (s, fs) = self.small;
        let (l, fl) = self.large;
        if bytes <= s || l <= s {
            return fs.max(if bytes > s { fl } else { 0 });
        }
        let slope_num = fl.saturating_sub(fs);
        let span = (l - s) as u128;
        let extra = (bytes - s) as u128;
        fs.saturating_add(slope_num.saturating_mul(extra).div_ceil(span))
    }
}

/// A hash job's modelled on-chain cost, in ETH wei and in HEMI wei.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Cost {
    pub gas: u64,
    pub l1_fee_wei: u128,
    pub eth_wei: u128,
    pub hemi_wei: u128,
}

/// `l1_headroom × Σ L1 fee + gas_headroom × Σ gas × p`, in ETH wei, and that × `hemi_per_eth`, with
/// `p` = `p_upload_wei` for a transaction an uploader key sends, else `p_l2_wei`.
pub(super) fn cost(
    txs: &[Tx],
    l1: &L1FeeLine,
    p_l2_wei: u128,
    p_upload_wei: u128,
    gas_headroom: f64,
    l1_headroom: f64,
    hemi_per_eth: f64,
) -> Cost {
    let gas: u64 = txs.iter().map(|t| t.gas).sum();
    let l1_fee_wei: u128 = txs.iter().map(|t| l1.fee(t.bytes)).sum();
    let gas_wei: f64 = txs
        .iter()
        .map(|t| t.gas as f64 * if t.uploader { p_upload_wei } else { p_l2_wei } as f64)
        .sum();
    let eth = l1_headroom * l1_fee_wei as f64 + gas_headroom * gas_wei;
    let sat = |v: f64| {
        if !v.is_finite() || v <= 0.0 {
            0
        } else if v >= u128::MAX as f64 {
            u128::MAX
        } else {
            v.ceil() as u128
        }
    };
    Cost {
        gas,
        l1_fee_wei,
        eth_wei: sat(eth),
        hemi_wei: sat(eth * hemi_per_eth),
    }
}

/// The base-fee hold's level: `max(10 × median, 10⁷ wei)`.
pub(super) fn max_base_fee(samples: &VecDeque<u128>) -> u128 {
    let median = if samples.is_empty() {
        0
    } else {
        let mut v: Vec<u128> = samples.iter().copied().collect();
        v.sort_unstable();
        v[v.len() / 2]
    };
    median
        .saturating_mul(BASE_FEE_MEDIAN_MULTIPLE)
        .max(BASE_FEE_FLOOR_WEI)
}

// ── the miner's state ────────────────────────────────────────────────────────────────────────

/// What the gate reads from the configuration (`[witness] hemi_per_eth`, `[prover] pq_*`).
#[derive(Debug, Clone)]
pub(super) struct GateConfig {
    pub hemi_per_eth: Option<f64>,
    pub rate_expires: Option<i64>,
    /// Why the configured rate pair cannot price hash jobs (`zkminer_config::witness::rate_pair`,
    /// checked at start): every hash claim is held with it.
    pub rate_error: Option<String>,
    /// The tip the session's transactions go out at (wei): `[prover] pq_upload_tip_wei` or
    /// `pq_upload_fixed_tip_wei`, whichever is more, held to the fee ceiling as the uploader holds
    /// it. A session is priced at no less than it.
    pub upload_tip_wei: u128,
    pub gas_headroom: f64,
    pub l1_headroom: f64,
    pub claim_hold_bytes: u64,
    pub fulfil_da_cap_bytes: u64,
    /// `[witness] fulfil_da_cap_bytes`, for `fulfil::inline_fulfil_da_cap`: the cap an ordinary
    /// (inline) job's fulfil would be held to at the claim. The claim gate does not apply it yet.
    pub inline_fulfil_da_cap_bytes: u64,
    /// `[dev] da_backlog_bytes`: a fixed reading for a node that cannot serve one.
    pub dev_backlog: Option<u64>,
    /// `[prover] pq_final_chunk_margin_secs` (0: the default margin).
    pub final_chunk_margin_secs: u64,
    /// Why sessions cannot go out at the configured starting tip ([`tip_error`]): every hash claim
    /// is held with it.
    pub tip_error: Option<String>,
}

impl GateConfig {
    pub(super) fn from_config(c: &zkminer_config::ZkMinerConfig) -> Self {
        Self::from_config_at(c, chrono::Utc::now().timestamp())
    }

    /// [`Self::from_config`] with the rate pair checked at `now_unix`.
    pub(super) fn from_config_at(c: &zkminer_config::ZkMinerConfig, now_unix: i64) -> Self {
        let (hemi_per_eth, rate_expires, rate_error) =
            match zkminer_config::witness::rate_pair(&c.witness, now_unix) {
                Ok(Some((rate, expires))) => (Some(rate), Some(expires), None),
                Ok(None) => (None, None, None),
                Err(e) => (None, None, Some(e)),
            };
        // The ceiling as the chain client computes it (`ChainClient::fee_ceiling`), from the same
        // two settings.
        let ceiling = zkminer_chain::client::fee_ceiling_wei(
            c.chain.fee_ceiling_gwei,
            c.chain.gas_price_gwei.map(|g| (g * 1e9).round() as u128),
        );
        let pq = &c.prover.pq;
        Self {
            hemi_per_eth,
            rate_expires,
            rate_error,
            upload_tip_wei: u128::from(pq.upload_tip_wei().max(pq.upload_fixed_tip_wei()))
                .min(ceiling),
            gas_headroom: c.prover.pq.gas_headroom(),
            l1_headroom: c.prover.pq.l1_fee_headroom(),
            claim_hold_bytes: c.prover.pq.claim_hold_bytes(),
            fulfil_da_cap_bytes: c.prover.pq.fulfil_da_cap_bytes(),
            inline_fulfil_da_cap_bytes: c.witness.fulfil_da_cap_bytes,
            dev_backlog: c.dev_da_backlog_bytes(),
            final_chunk_margin_secs: pq.final_chunk_margin_secs(),
            tip_error: tip_error(u128::from(pq.upload_tip_wei()), ceiling),
        }
    }
}

static CONFIG: OnceLock<GateConfig> = OnceLock::new();

/// Set the gate's configuration (once, at startup). A rate pair that cannot price hash jobs is
/// paged now, not only at the first hash job it holds.
pub(super) fn configure(c: GateConfig) {
    if let Some(e) = &c.rate_error {
        tracing::error!(
            "PAGE: RATE-INVALID — {e}. No Keccak STARK job is claimed until it is fixed; the rate is \
             read when the miner starts"
        );
    }
    if let Some(e) = &c.tip_error {
        tracing::error!(
            "PAGE: PQ-TIP-ABOVE-CEILING — {e}. No Keccak STARK job is claimed until it is fixed"
        );
    }
    if let Some(rate) = c.hemi_per_eth {
        // Said in figures, so that a rate typed on the wrong scale shows.
        let p_wei = BASE_FEE_FLOOR_WEI.saturating_add(c.upload_tip_wei);
        let (gas, hemi) = implied_job_cost(rate, p_wei, c.gas_headroom);
        tracing::info!(
            "Keccak STARK: priced at 1 ETH = {rate} HEMI ([witness] hemi_per_eth; 1 HEMI = {:.3e} \
             ETH): a hash job's modelled {gas} gas (claim, session, fulfil; {}x headroom) at {:.2} \
             gwei comes to about {hemi:.2} HEMI before its L1 data fee. If that is not the scale you \
             meant, check the rate",
            1.0 / rate,
            c.gas_headroom,
            p_wei as f64 / 1e9,
        );
    }
    let _ = CONFIG.set(c);
}

/// Why a session cannot start at `start_tip` (`[prover] pq_upload_tip_wei`, by default the testnet
/// RPC's floor) under the fee ceiling `ceiling`: the uploader holds every tip to the ceiling, so a
/// ceiling below the starting tip sends each session transaction under it, where the node refuses
/// it as underpriced and the lock is released at the penalty. Claims are held instead.
fn tip_error(start_tip: u128, ceiling: u128) -> Option<String> {
    (start_tip > ceiling).then(|| {
        format!(
            "[chain] fee_ceiling_gwei ({} gwei) is below the session's starting tip \
             ([prover] pq_upload_tip_wei, {} gwei; the default {} gwei is the lowest tip the Hemi \
             testnet's public RPC accepts): its transactions would be refused as underpriced. \
             Raise the ceiling, or lower pq_upload_tip_wei on a node that accepts less",
            ceiling as f64 / 1e9,
            start_tip as f64 / 1e9,
            zkminer_config::pq::TESTNET_RPC_MIN_TIP_WEI as f64 / 1e9,
        )
    })
}

/// A hash job's modelled gas (its claim, a session below the hold, its fulfil with the default
/// callback) and what it comes to in HEMI at `rate`, `p_wei` per gas and `gas_headroom`, without
/// the L1 data fee: the start log's figure, in which a rate off by 1,000x shows.
fn implied_job_cost(rate: f64, p_wei: u128, gas_headroom: f64) -> (u64, f64) {
    /// The callback gas of a job that set none.
    const DEFAULT_CALLBACK_GAS: u64 = 200_000;
    let gas = CLAIM_GAS
        + fulfil_tx(false, 8).gas
        + DEFAULT_CALLBACK_GAS
        + session_txs(Band::BelowHold, false)
            .iter()
            .map(|t| t.gas)
            .sum::<u64>();
    let eth = gas_headroom * gas as f64 * p_wei as f64 / 1e18;
    (gas, eth * rate)
}

/// What this run observed.
#[derive(Default)]
struct Observed {
    /// The unit's stage seconds without the grind, and the host's awake seconds, of each of the
    /// last `Rewrap`s the machine did not sleep through, with when each was noted.
    stage_secs: VecDeque<(Instant, f64)>,
    rewrap_wall: VecDeque<(Instant, f64)>,
    base_fees: VecDeque<u128>,
}

fn push<T>(q: &mut VecDeque<T>, v: T, cap: usize) {
    if q.len() == cap {
        q.pop_front();
    }
    q.push_back(v);
}

static OBSERVED: LazyLock<Mutex<Observed>> = LazyLock::new(Default::default);

fn observed() -> std::sync::MutexGuard<'static, Observed> {
    OBSERVED.lock().unwrap_or_else(|p| p.into_inner())
}

/// Record a finished stage: each of its `Rewrap`s' unit and awake seconds, each held to three
/// times the modelled Rewrap (more is no Rewrap of this machine's: a stall). Its session
/// transactions' latencies are the uploader's own record ([`super::pq::uploader_latency_p95`]).
pub(super) fn note_stage(report: &super::pq::StageReport) {
    note_rewraps(
        &mut observed(),
        &report.rewrap_samples,
        cores(),
        Instant::now(),
    );
}

fn note_rewraps(o: &mut Observed, samples: &[(f64, f64)], cores: usize, at: Instant) {
    let most = 3.0 * modelled_wrap_secs(cores, None);
    for (stage, wall) in samples {
        push(&mut o.stage_secs, (at, stage.min(most)), LAST_N);
        push(&mut o.rewrap_wall, (at, wall.min(most)), LAST_N);
    }
}

/// This run's observations, as the gate uses them.
#[derive(Debug, Clone, Copy)]
pub(super) struct Seen {
    /// The p95 latency of the last session transactions.
    pub p95_tx: Option<f64>,
    /// The p95 of the last stages without their grind (`rules::p95`: none until there are a few),
    /// and the second-slowest of the last `Rewrap`s (the slowest while there is one): the slow end
    /// that one stage does not decide. Each from the last six hours.
    pub stage: Option<f64>,
    pub slowest_wall: Option<f64>,
    /// The base-fee hold's level.
    pub max_base_fee: u128,
}

impl Default for Seen {
    fn default() -> Self {
        Self {
            p95_tx: None,
            stage: None,
            slowest_wall: None,
            max_base_fee: BASE_FEE_FLOOR_WEI,
        }
    }
}

/// This run's observations now.
pub(super) fn seen() -> Seen {
    let o = observed();
    Seen {
        // The uploader's own record of its transactions: chain blocks, aged, and robust.
        p95_tx: super::pq::uploader_latency_p95(),
        stage: zkminer_chain::pq_session::rules::p95(&fresh(&o.stage_secs)),
        slowest_wall: second_slowest(&fresh(&o.rewrap_wall)),
        max_base_fee: max_base_fee(&o.base_fees),
    }
}

/// The hash locks this host holds, each with its claim (Facts registry, claim digest) when known,
/// and whether its fact was read back (`Verified`).
#[derive(Default)]
struct Locks {
    held: HashMap<B256, (Option<(Address, B256)>, bool)>,
}

static LOCKS: LazyLock<Mutex<Locks>> = LazyLock::new(Default::default);

fn locks() -> std::sync::MutexGuard<'static, Locks> {
    LOCKS.lock().unwrap_or_else(|p| p.into_inner())
}

/// A hash job was admitted for a claim (its claim digest when its journal was measured).
#[cfg(any(target_os = "linux", windows, test))]
pub(super) fn note_lock(job: B256, claim: Option<(Address, B256)>) {
    locks().held.insert(job, (claim, false));
}

/// [`note_lock`], in one step with the check that the terms its admission was priced on still hold:
/// no more sessions ahead of `claim` than `ahead`, and its own claim still staged by a lock when it
/// was priced as such (`own_claim_in_flight`). `false` (nothing noted) when they no longer hold: a
/// lock noted since (another claim gate's, inline or witness) changed what the job must plan for,
/// and its terms are to be priced again. Two admissions priced on the same table cannot both note.
pub(super) fn note_lock_if_terms_hold(
    job: B256,
    claim: Option<(Address, B256)>,
    ahead: usize,
    own_claim_in_flight: bool,
) -> bool {
    locks().note_if_terms_hold(job, claim, ahead, own_claim_in_flight)
}

impl Locks {
    /// See [`note_lock_if_terms_hold`].
    fn note_if_terms_hold(
        &mut self,
        job: B256,
        claim: Option<(Address, B256)>,
        ahead: usize,
        own_claim_in_flight: bool,
    ) -> bool {
        let now_ahead = unverified_claims_besides_in(self, claim, None);
        let now_own = claim.is_some_and(|c| claim_in_flight_in(self, c, None));
        if now_ahead > ahead || (own_claim_in_flight && !now_own) {
            return false;
        }
        self.held.insert(job, (claim, false));
        true
    }
}

/// A lock noted for an admission that did not claim after all.
#[cfg(any(target_os = "linux", windows))]
pub(super) fn forget_lock(job: B256) {
    locks().held.remove(&job);
}

/// A hash lock this host proves (a recovered one included), if it was not noted at its admission.
pub(super) fn note_lock_if_absent(job: B256) {
    locks().held.entry(job).or_insert((None, false));
}

/// A hash job's fact was read back.
pub(super) fn note_verified(job: B256) {
    if let Some(e) = locks().held.get_mut(&job) {
        e.1 = true;
    }
}

/// Forget the locks `keep` says are no longer held.
pub(super) fn retain_locks(keep: impl Fn(&B256) -> bool) {
    locks().held.retain(|j, _| keep(j));
}

/// The distinct claims of the hash locks not yet `Verified`, besides `claim` (a lock of unknown
/// claim counts as its own): the sessions ahead of a job of `claim`.
pub(super) fn unverified_claims_besides(claim: Option<(Address, B256)>) -> usize {
    unverified_claims_besides_in(&locks(), claim, None)
}

/// [`unverified_claims_besides`] without `job`'s own entry: a lock pricing a new claim of its own
/// (a re-versioned journal) while the table still holds it under its old one, which is not a
/// session ahead of it.
#[cfg(any(target_os = "linux", windows))]
pub(super) fn unverified_claims_besides_job(claim: Option<(Address, B256)>, job: B256) -> usize {
    unverified_claims_besides_in(&locks(), claim, Some(job))
}

fn unverified_claims_besides_in(
    l: &Locks,
    claim: Option<(Address, B256)>,
    skip_job: Option<B256>,
) -> usize {
    let mut known = HashSet::new();
    let mut unknown = 0;
    for (j, (c, verified)) in &l.held {
        if *verified || Some(*j) == skip_job {
            continue;
        }
        match c {
            Some(c) if Some(*c) == claim => {}
            Some(c) => {
                known.insert(*c);
            }
            None => unknown += 1,
        }
    }
    known.len() + unknown
}

/// Whether a lock of ours already stages `claim` (a job of it pays no session of its own once
/// that lock's fact is written; until then it is priced as if it did).
pub(super) fn claim_in_flight(claim: (Address, B256)) -> bool {
    claim_in_flight_in(&locks(), claim, None)
}

/// [`claim_in_flight`] by a lock other than `job`.
#[cfg(any(target_os = "linux", windows))]
pub(super) fn claim_in_flight_besides_job(claim: (Address, B256), job: B256) -> bool {
    claim_in_flight_in(&locks(), claim, Some(job))
}

fn claim_in_flight_in(l: &Locks, claim: (Address, B256), skip_job: Option<B256>) -> bool {
    l.held
        .iter()
        .any(|(j, (c, verified))| Some(*j) != skip_job && !verified && *c == Some(claim))
}

/// Per (Facts registry, claim): `None` once a registry read found its fact (facts are never
/// removed), else when a read last found none.
type FactsSeen = HashMap<(Address, B256), Option<Instant>>;

static FACTS_SEEN: LazyLock<Mutex<FactsSeen>> = LazyLock::new(Default::default);

/// Whether `claim` has a fact on `facts`: a found fact is remembered; a missing one is read again
/// after a minute. `false` when the read fails.
pub(super) async fn fact_exists(client: &ChainClient, facts: Address, claim: B256) -> bool {
    {
        let seen = FACTS_SEEN.lock().unwrap_or_else(|p| p.into_inner());
        match seen.get(&(facts, claim)) {
            Some(None) => return true,
            Some(Some(at)) if at.elapsed() < REFRESH => return false,
            _ => {}
        }
    }
    let found = zkminer_chain::pq_session::verified_at(client, facts, claim, None)
        .await
        .is_ok_and(|b| b != 0);
    FACTS_SEEN
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert((facts, claim), (!found).then(Instant::now));
    found
}

/// The chain readings the gate works from.
#[derive(Debug, Clone, Default)]
pub(super) struct Readings {
    /// Latest base fee and the tip the miner pays (wei).
    pub base_fee: Option<u128>,
    pub tip: u128,
    pub l1: Option<(L1FeeLine, Instant)>,
    pub backlog: Option<BacklogReading>,
    /// What the uploader keys hold (`None`: not read yet).
    pub uploaders: Option<zkminer_chain::pq_session::Funding>,
}

struct Cache {
    at: Option<Instant>,
    readings: Readings,
}

static CACHE: LazyLock<tokio::sync::Mutex<Cache>> = LazyLock::new(|| {
    tokio::sync::Mutex::new(Cache {
        at: None,
        readings: Readings::default(),
    })
});

/// The gate's readings: the chain's (read again at most once a minute) and the uploader keys'
/// balances as the uploader last read them.
pub(super) async fn readings(client: &ChainClient) -> Readings {
    let mut r = chain_readings(client).await;
    r.uploaders = super::pq::uploader_funding();
    r
}

async fn chain_readings(client: &ChainClient) -> Readings {
    let mut cache = CACHE.lock().await;
    if cache.at.is_some_and(|t| t.elapsed() < REFRESH) {
        return cache.readings.clone();
    }
    let r = &mut cache.readings;
    if let Ok(Some(b)) = client
        .provider
        .get_block_by_number(alloy::eips::BlockNumberOrTag::Latest)
        .await
    {
        if let Some(base) = b.header.base_fee_per_gas.map(u128::from) {
            r.base_fee = Some(base);
            push(&mut observed().base_fees, base, BASE_FEE_SAMPLES);
        }
    }
    let (tip, _) = client.base_fees().await;
    r.tip = tip;
    let gpo = IGasPriceOracle::new(GAS_PRICE_ORACLE, &*client.provider);
    let small = gpo
        .getL1FeeUpperBound(U256::from(L1FeeLine::SMALL))
        .call()
        .await;
    let large = gpo
        .getL1FeeUpperBound(U256::from(L1FeeLine::LARGE))
        .call()
        .await;
    match (small, large) {
        (Ok(s), Ok(l)) => {
            r.l1 = Some((
                L1FeeLine {
                    small: (L1FeeLine::SMALL, s.saturating_to()),
                    large: (L1FeeLine::LARGE, l.saturating_to()),
                },
                Instant::now(),
            ))
        }
        (s, l) => tracing::debug!(
            "Keccak STARK pricing: GasPriceOracle.getL1FeeUpperBound unreadable ({:?} / {:?})",
            s.err(),
            l.err()
        ),
    }
    let dev = CONFIG.get().and_then(|c| c.dev_backlog);
    r.backlog = Some(match dev {
        Some(b) => BacklogReading::fixed(Backlog::Known(b), Some(0)),
        // The miner's one reader (the witness runtime's, the uploader's and every fulfil's), read
        // for planning: in the default lane whatever the caller's (the brain's tick, a witness
        // candidate's pre-claim gate at one request a second, a held lock), and a few seconds at
        // most, since each of them waits for this. A reading cut off gives way to the reader's
        // latest complete one (the background reading's too) while that is recent, else it is
        // unknown (claims held until the next refresh).
        None => {
            BacklogSource::Reader(client.backlog_reader())
                .read_for_planning(client, FULFIL_DA_WAIT)
                .await
        }
    });
    cache.at = Some(Instant::now());
    cache.readings.clone()
}

/// What one hash job's claim needs (see the module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ClaimTerms {
    /// The modelled on-chain cost, HEMI wei (the evaluator's on-chain cost).
    pub cost: Cost,
    /// Seconds the provable window gives up: the post-proof reserve and one more upload budget.
    pub window_secs: u64,
    /// Seconds the window must hold for the sessions ahead (upload capacity).
    pub capacity_secs: u64,
    pub band: Band,
}

/// A hash job as the claim gate sees it.
#[derive(Debug, Clone, Copy)]
pub(super) struct HashJob {
    pub hybrid: bool,
    /// Its journal and submitter-set fulfil bytes (`None`: not measured yet).
    pub payload_bytes: Option<usize>,
    /// Its claim has a fact already: no stage, no session.
    pub fact_exists: bool,
    /// Claims ahead of it (unverified, besides its own) and whether its own is staged by a lock.
    pub ahead: usize,
    pub own_claim_in_flight: bool,
    /// The gas its callback may burn on the fulfil ([`callback_gas`]; [`CALLBACK_GAS_CEILING`]
    /// where its limit is not read), priced on the fulfil: the requester sets it, and a callback that
    /// burns it all is paid by the prover.
    pub callback_gas: u64,
}

/// Why a hash job is not claimed now: a short kind (the decline tally's reason) and the detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Hold {
    pub kind: &'static str,
    pub detail: String,
}

impl std::fmt::Display for Hold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.detail)
    }
}

fn hold(kind: &'static str, detail: impl Into<String>) -> Hold {
    Hold {
        kind,
        detail: detail.into(),
    }
}

/// The decline reason of a fulfil over the DA cap (plan risc0-full §7.5 `FulfilDaTooLarge`).
pub(super) const FULFIL_DA_TOO_LARGE: &str = "Keccak STARK fulfil over its DA cap";
/// The decline reason of every other hold.
pub(super) const CLAIMS_HELD: &str = "Keccak STARK claims held (rate, fees or DA)";

/// The claim terms of `job` at `readings`, or why no hash job may be claimed now. `keys`: the
/// uploader keys sessions share.
pub(super) fn claim_terms(
    job: HashJob,
    readings: &Readings,
    cfg: &GateConfig,
    seen: &Seen,
    now_unix: i64,
    cores: usize,
    keys: usize,
) -> Result<ClaimTerms, Hold> {
    if let Some(e) = &cfg.rate_error {
        return Err(hold(CLAIMS_HELD, format!("Keccak STARK: {e}")));
    }
    if let Some(e) = &cfg.tip_error {
        return Err(hold(CLAIMS_HELD, format!("Keccak STARK: {e}")));
    }
    let (rate, expires) =
        match (cfg.hemi_per_eth, cfg.rate_expires) {
            (Some(r), Some(e)) if r.is_finite() && r > 0.0 => (r, e),
            _ => return Err(hold(
                CLAIMS_HELD,
                "Keccak STARK: [witness] hemi_per_eth and hemi_per_eth_expires are unset (hash \
                 jobs are priced in ETH)",
            )),
        };
    if expires <= now_unix {
        return Err(hold(
            CLAIMS_HELD,
            format!(
                "Keccak STARK: [witness] hemi_per_eth expired at {}: set both keys again (an \
                 expiry at most 31 days ahead) and restart the miner",
                chrono::DateTime::from_timestamp(expires, 0)
                    .map_or_else(|| expires.to_string(), |t| t.to_rfc3339())
            ),
        ));
    }
    let base = readings
        .base_fee
        .ok_or_else(|| hold(CLAIMS_HELD, "Keccak STARK: the L2 base fee is unread"))?;
    let max_base = seen.max_base_fee;
    if base > max_base {
        return Err(hold(
            CLAIMS_HELD,
            format!("Keccak STARK: the L2 base fee {base} wei is above {max_base} wei"),
        ));
    }
    let l1 = match readings.l1 {
        Some((l, at)) if at.elapsed() < L1_FEE_MAX_AGE => l,
        _ => {
            return Err(hold(
                CLAIMS_HELD,
                "Keccak STARK: the L1 fee oracle cannot be read",
            ))
        }
    };
    let reading = readings
        .backlog
        .as_ref()
        .ok_or_else(|| hold(CLAIMS_HELD, "Keccak STARK: the DA backlog is unread"))?;
    if let Some(lag) = reading.safe_lag_secs.filter(|l| *l > SAFE_LAG_HOLD_SECS) {
        return Err(hold(
            CLAIMS_HELD,
            format!("Keccak STARK: the safe head lags {lag} s (above {SAFE_LAG_HOLD_SECS} s)"),
        ));
    }
    let measured = match reading.backlog {
        Backlog::Known(b) => b,
        _ => {
            return Err(hold(
                CLAIMS_HELD,
                format!(
                    "Keccak STARK: the DA backlog cannot be read ({})",
                    reading.note.as_deref().unwrap_or("unknown")
                ),
            ))
        }
    };
    if measured > cfg.claim_hold_bytes {
        return Err(hold(
            CLAIMS_HELD,
            format!(
                "Keccak STARK: the DA backlog {measured} B is above the claim hold {} B",
                cfg.claim_hold_bytes
            ),
        ));
    }
    let live = live_band(reading.backlog)
        .ok_or_else(|| hold(CLAIMS_HELD, "Keccak STARK: no session fits the live DA cap"))?;
    // The backlog can rise after a claim: the claim gate plans one band deeper above the hold.
    let band = live.deeper();
    if let Some(why) = job
        .payload_bytes
        .and_then(|p| fulfil_da_too_large(job.hybrid, p, cfg.fulfil_da_cap_bytes))
    {
        return Err(hold(FULFIL_DA_TOO_LARGE, why));
    }
    // Not measured yet: it cannot be claimed before it is, and whether it is measured rides on
    // this price, so the smallest fulfil; it is priced again on its measured journal.
    let payload = job.payload_bytes.unwrap_or(0);
    // Planned unbound (its binding is read only after the claim): the longer plan.
    let session = session_txs(band, false);
    let mut txs = vec![
        Tx {
            gas: CLAIM_GAS,
            bytes: CLAIM_BYTES,
            uploader: false,
        },
        {
            let mut fulfil = fulfil_tx(job.hybrid, payload);
            fulfil.gas = fulfil.gas.saturating_add(job.callback_gas);
            fulfil
        },
    ];
    if !job.fact_exists {
        // Every session transaction goes from an uploader key (the withheld final chunk too), at
        // its tip.
        txs.extend(session.iter().map(|t| Tx {
            uploader: true,
            ..*t
        }));
    }
    let p_l2 = base.saturating_add(readings.tip);
    // The uploader's tip where it is above the staked key's: what the session pays.
    let p_upload = base.saturating_add(readings.tip.max(cfg.upload_tip_wei));
    let cost = cost(
        &txs,
        &l1,
        p_l2,
        p_upload,
        cfg.gas_headroom,
        cfg.l1_headroom,
        rate,
    );
    if job.fact_exists {
        return Ok(ClaimTerms {
            cost,
            window_secs: 0,
            capacity_secs: 0,
            band,
        });
    }
    // A session needs an uploader key that can pay for it (plan App. E.2 *Uploader keys*).
    match readings.uploaders {
        Some(f) if f.ready > 0 => {}
        // The staked key refills none of them now: said, as waiting changes nothing.
        Some(f) if f.stopped == f.keys => {
            return Err(hold(
                CLAIMS_HELD,
                format!(
                    "Keccak STARK: no uploader key can pay for a session ({} wei; the least \
                     holds {} wei) and the staked key's top-ups are stopped: see the PQ-TOPUP \
                     page for what to do",
                    f.session_wei, f.least_wei
                ),
            ))
        }
        Some(f) => {
            return Err(hold(
                CLAIMS_HELD,
                format!(
                    "Keccak STARK: no uploader key holds a session's worth ({} wei; the least \
                     holds {} wei): waiting for the staked key's top-ups",
                    f.session_wei, f.least_wei
                ),
            ))
        }
        None => {
            return Err(hold(
                CLAIMS_HELD,
                "Keccak STARK: the uploader keys' balances are not read yet",
            ))
        }
    }
    let wrap = pq_wrap_secs(cores, seen.stage, seen.slowest_wall);
    let budget = upload_budget_secs(session.len(), seen.p95_tx);
    let reserve = post_proof_reserve_secs(wrap, job.ahead, budget);
    let uploader_txs = session.iter().filter(|t| t.uploader).count();
    let sessions = job.ahead + usize::from(!job.own_claim_in_flight);
    let capacity_secs = (sessions.div_ceil(keys.max(1)) as u64)
        .saturating_mul(key_time_secs(uploader_txs, seen.p95_tx));
    // A margin set above the default holds the final chunk back from that much more of the
    // window: the spare upload budget covers the default's only.
    let margin =
        |configured| zkminer_chain::pq_session::rules::final_chunk_margin(configured, seen.p95_tx);
    let extra_margin = margin(cfg.final_chunk_margin_secs).saturating_sub(margin(0));
    Ok(ClaimTerms {
        cost,
        window_secs: reserve.saturating_add(budget).saturating_add(extra_margin),
        capacity_secs,
        band,
    })
}

/// `FulfilDaTooLarge`: why a hash job's fulfil, with `payload_bytes` of journal and submitter-set
/// bytes, is estimated above `cap` DA bytes (`None`: it fits).
pub(super) fn fulfil_da_too_large(hybrid: bool, payload_bytes: usize, cap: u64) -> Option<String> {
    let est = da_bytes_upper_bound(fulfil_tx(hybrid, payload_bytes).bytes);
    (est > cap).then(|| {
        format!(
            "FulfilDaTooLarge: its fulfil is estimated at {est} DA bytes, above \
             [prover] pq_fulfil_da_cap_bytes = {cap}"
        )
    })
}

/// Log a hold of hash claims when its kind of reason changes, and every ten minutes while it lasts.
pub(super) fn log_hold(h: &Hold) {
    static LAST: Mutex<Option<(String, Instant)>> = Mutex::new(None);
    let key: String = h
        .detail
        .chars()
        .take_while(|c| !c.is_ascii_digit())
        .collect();
    let mut last = LAST.lock().unwrap_or_else(|p| p.into_inner());
    if last
        .as_ref()
        .is_some_and(|(k, at)| *k == key && at.elapsed() < Duration::from_secs(600))
    {
        return;
    }
    *last = Some((key, Instant::now()));
    tracing::info!("not claiming Keccak STARK jobs now: {}", h.detail);
}

/// The post-proof reserve of a hash job being proven now (`bound`: nothing withheld), with
/// `ahead` stages running on the CPU unit, at the last backlog reading's band ([`reserve_band`]).
pub(super) fn prove_reserve_secs(bound: bool, ahead: usize, cores: usize) -> u64 {
    let band = reserve_band_now();
    let seen = seen();
    let wrap = pq_wrap_secs(cores, seen.stage, seen.slowest_wall);
    let budget = upload_budget_secs(session_txs(band, bound).len(), seen.p95_tx);
    post_proof_reserve_secs(wrap, ahead, budget)
}

/// The upload budget of the session a hash job would send now ([`reserve_band_now`]'s band).
pub(super) fn session_budget_secs(bound: bool) -> u64 {
    upload_budget_secs(session_txs(reserve_band_now(), bound).len(), seen().p95_tx)
}

/// How long the last band read stands for when there is none to go by now.
const LAST_BAND_MAX_AGE: Duration = Duration::from_secs(600);

/// [`reserve_band`] at the readings now, the last band read remembered.
fn reserve_band_now() -> Band {
    static LAST: Mutex<Option<(Band, Instant)>> = Mutex::new(None);
    let read = CACHE.try_lock().ok().map(|c| {
        c.readings
            .backlog
            .as_ref()
            .and_then(|r| live_band(r.backlog))
    });
    let mut last = LAST.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(Some(b)) = read {
        *last = Some((b, Instant::now()));
    }
    reserve_band(read, last.map(|(b, at)| (b, at.elapsed())))
}

/// The band the post-proof reserve plans the upload at: `read` is the live band at the last
/// backlog reading (`Some(None)`: none to go by), `None` while a refresh holds the readings;
/// `last` is the last band read and its age. With no live band (a refresh under way, no reading,
/// an unknown one, a backlog above every band's) the last band stands while it is under
/// [`LAST_BAND_MAX_AGE`] old; after that, or with none, it is the deepest band, the longest
/// session: a proof's budget then leaves room for the upload the DA may come to need, and a proof
/// that runs long is given up while its release is on time, not after the proof with too little
/// left to upload it.
fn reserve_band(read: Option<Option<Band>>, last: Option<(Band, Duration)>) -> Band {
    match read {
        Some(Some(band)) => band,
        _ => last
            .filter(|(_, age)| *age <= LAST_BAND_MAX_AGE)
            .map_or(Band::SplitTwo, |(band, _)| band),
    }
}

/// The cores the CPU unit grinds on (this process's, which it inherits).
pub(super) fn cores() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get())
}

/// Page `RATE-EXPIRING` once a day from 7 days before `hemi_per_eth` expires.
pub(super) fn warn_rate_expiring(now_unix: i64) {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    let Some(expires) = CONFIG.get().and_then(|c| c.rate_expires) else {
        return;
    };
    let left = expires - now_unix;
    if left <= 0 || left > RATE_WARN_SECS {
        return;
    }
    let mut last = LAST.lock().unwrap_or_else(|p| p.into_inner());
    if last.is_some_and(|t| t.elapsed() < Duration::from_secs(86_400)) {
        return;
    }
    *last = Some(Instant::now());
    tracing::warn!(
        "PAGE: RATE-EXPIRING — [witness] hemi_per_eth expires in {:.1} days; Keccak STARK jobs are \
         not claimed once it has",
        left as f64 / 86_400.0
    );
}

/// The gate's configuration, if set.
pub(super) fn config() -> Option<&'static GateConfig> {
    CONFIG.get()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two admissions priced on the same lock table: the first to note its lock wins, and the
    /// second, now with one more session ahead of it than it was priced for, notes nothing (its
    /// terms are priced again). One priced as riding a staged claim notes nothing once that claim is
    /// no longer staged.
    #[test]
    fn a_lock_is_noted_only_while_its_terms_hold() {
        let claim = |n: u8| Some((Address::repeat_byte(1), B256::repeat_byte(n)));
        let job = B256::repeat_byte;
        let mut l = Locks::default();
        assert!(l.note_if_terms_hold(job(1), claim(1), 0, false));
        assert!(!l.note_if_terms_hold(job(2), claim(2), 0, false));
        assert!(l.note_if_terms_hold(job(2), claim(2), 1, false));
        // A job of claim 1 rides job 1's session while it is staged.
        assert!(l.note_if_terms_hold(job(3), claim(1), 1, true));
        l.held.remove(&job(1));
        l.held.remove(&job(3));
        assert!(!l.note_if_terms_hold(job(4), claim(1), 1, true));
        assert!(l.note_if_terms_hold(job(4), claim(1), 1, false));
    }

    /// A lock re-pricing a new claim of its own (a re-versioned journal) does not count its own
    /// entry, still under the old claim, as a session ahead, nor as staging the claim.
    #[test]
    fn a_lock_pricing_its_new_claim_skips_its_own_entry() {
        let claim = |n: u8| Some((Address::repeat_byte(1), B256::repeat_byte(n)));
        let job = B256::repeat_byte;
        let mut l = Locks::default();
        l.held.insert(job(1), (claim(1), false));
        l.held.insert(job(2), (claim(2), false));
        assert_eq!(unverified_claims_besides_in(&l, claim(3), None), 2);
        assert_eq!(unverified_claims_besides_in(&l, claim(3), Some(job(1))), 1);
        assert!(claim_in_flight_in(&l, claim(1).unwrap(), None));
        assert!(!claim_in_flight_in(&l, claim(1).unwrap(), Some(job(1))));
        assert!(claim_in_flight_in(&l, claim(2).unwrap(), Some(job(1))));
    }

    #[test]
    fn the_session_plans_are_the_plans_transaction_counts() {
        // App. E.3: T = 4 (bound 3) below the hold; 6, 8, 10, 12 above it (bound 6, 7, 9, 12).
        let t = |band, bound| session_txs(band, bound).len();
        assert_eq!(t(Band::BelowHold, false), 4);
        assert_eq!(t(Band::BelowHold, true), 3);
        assert_eq!(
            [Band::Four, Band::Three, Band::SplitThree, Band::SplitTwo].map(|b| t(b, false)),
            [6, 8, 10, 12]
        );
        assert_eq!(
            [Band::Four, Band::Three, Band::SplitThree, Band::SplitTwo].map(|b| t(b, true)),
            [6, 7, 9, 12]
        );
        // Uploader transactions (the key time's): 3 below the hold, unbound 5/7/9/11 above it,
        // bound 6/7/9/12.
        let u = |band, bound| {
            session_txs(band, bound)
                .iter()
                .filter(|t| t.uploader)
                .count()
        };
        assert_eq!(u(Band::BelowHold, false), 3);
        assert_eq!(u(Band::BelowHold, true), 3);
        assert_eq!(
            [Band::Four, Band::Three, Band::SplitThree, Band::SplitTwo].map(|b| u(b, false)),
            [5, 7, 9, 11]
        );
        // Every query is sent once, the withheld one last.
        for band in [Band::BelowHold, Band::Four, Band::SplitTwo] {
            let txs = session_txs(band, false);
            assert_eq!(
                txs.last().unwrap().bytes,
                CHUNK_BASE_BYTES + PER_QUERY_BYTES
            );
            assert!(!txs.last().unwrap().uploader);
        }
    }

    #[test]
    fn the_model_covers_every_measured_session_and_fulfil() {
        // 743111: unbound sessions 6,353,263 / 6,370,482 gas, bound 6,206,300 / 6,222,484.
        let gas = |bound| -> u64 {
            session_txs(Band::BelowHold, bound)
                .iter()
                .map(|t| t.gas)
                .sum()
        };
        assert!(
            gas(false) >= 6_370_482 && gas(false) < 6_600_000,
            "{}",
            gas(false)
        );
        assert!(
            gas(true) >= 6_222_484 && gas(true) < 6_450_000,
            "{}",
            gas(true)
        );
        // Per transaction: the opening, 8- and 9-query chunks, the 1-query chunk.
        assert!(chunk(8, true).gas >= 1_573_806 && chunk(8, true).bytes >= 31_608);
        assert!(chunk(9, true).gas >= 1_729_116 && chunk(9, true).bytes >= 35_128);
        assert!(chunk(1, false).gas >= 330_418 && chunk(1, false).bytes >= 4_248);
        assert!(fulfil_tx(false, 8).gas >= 413_780);
        assert!(fulfil_tx(true, 8).gas >= 585_234);
        // A larger journal costs more gas and bytes.
        let big = fulfil_tx(false, 1_000);
        assert!(big.gas > fulfil_tx(false, 8).gas && big.bytes > FULFIL_BYTES_SINGLE);
    }

    #[test]
    fn upload_budget_key_time_and_reserve() {
        // App. E.3: max(T × 24 s + 300 s, T × p95): 396 s for 4 transactions.
        assert_eq!(upload_budget_secs(4, None), 396);
        assert_eq!(upload_budget_secs(3, Some(10.0)), 372);
        assert_eq!(upload_budget_secs(4, Some(200.0)), 800);
        assert_eq!(upload_budget_secs(12, None), 588);
        // Key time: transactions × max(2 blocks, p95).
        assert_eq!(key_time_secs(3, None), 72);
        assert_eq!(key_time_secs(3, Some(40.0)), 120);
        // The reserve: (1 + ahead) stages, a simulation pass, the budget, two blocks.
        assert_eq!(post_proof_reserve_secs(100, 0, 396), 100 + 30 + 396 + 24);
        assert_eq!(post_proof_reserve_secs(100, 2, 396), 300 + 30 + 396 + 24);
    }

    #[test]
    fn the_wrap_allows_the_cpu_grinders_p99() {
        // 206 s on 16 cores, 412 s on 8, plus the stage.
        assert_eq!(pq_wrap_secs(16, None, None), 217);
        assert_eq!(pq_wrap_secs(8, Some(4.2), None), 423);
        // A slower stage measured this run.
        assert_eq!(pq_wrap_secs(16, Some(30.0), None), 237);
        // A Rewrap seen slower than the model.
        assert_eq!(pq_wrap_secs(16, None, Some(500.0)), 500);
        assert_eq!(pq_wrap_secs(0, None, None), 3_310);
    }

    #[test]
    fn the_live_band_follows_the_cap() {
        assert_eq!(live_band(Backlog::Unknown), None);
        assert_eq!(live_band(Backlog::AtLeast(0)), None);
        assert_eq!(live_band(Backlog::Known(0)), Some(Band::BelowHold));
        assert_eq!(live_band(Backlog::Known(HOLD_BYTES)), Some(Band::BelowHold));
        // Above the hold and below the throttle: 4-query chunks.
        assert_eq!(live_band(Backlog::Known(2_000_000)), Some(Band::Four));
        // The plan's views (batcher view, so measured = view / 1.159): 8.8 MB → 3-query chunks,
        // 9.5 → the DA split, 10.0 and 10.8 → 2-query chunks, and nothing fits near 12.8.
        let at = |view: u64| live_band(Backlog::Known(view * 1_000 / 1_159));
        assert_eq!(at(8_800_000), Some(Band::Three));
        assert_eq!(at(9_500_000), Some(Band::SplitThree));
        assert_eq!(at(10_000_000), Some(Band::SplitTwo));
        assert_eq!(at(10_800_000), Some(Band::SplitTwo));
        assert_eq!(at(12_800_000), None);
        // The claim gate plans one band deeper above the hold.
        assert_eq!(Band::BelowHold.deeper(), Band::BelowHold);
        assert_eq!(Band::Four.deeper(), Band::Three);
        assert_eq!(Band::SplitTwo.deeper(), Band::SplitTwo);
    }

    #[test]
    fn the_l1_fee_line_interpolates_up() {
        let l = L1FeeLine {
            small: (1_000, 1_000),
            large: (40_000, 40_000),
        };
        assert_eq!(l.fee(10), 1_000);
        assert_eq!(l.fee(1_000), 1_000);
        assert_eq!(l.fee(20_500), 20_500);
        assert_eq!(l.fee(80_000), 80_000);
        let odd = L1FeeLine {
            small: (1_000, 10),
            large: (40_000, 13),
        };
        assert_eq!(odd.fee(1_001), 11, "rounded up");
    }

    #[test]
    fn the_price_is_headroom_times_gas_and_l1_fee_in_hemi() {
        let txs = [
            Tx {
                gas: 1_000_000,
                bytes: 1_000,
                uploader: true,
            },
            Tx {
                gas: 2_000_000,
                bytes: 1_000,
                uploader: true,
            },
        ];
        let l1 = L1FeeLine {
            small: (1_000, 5_000),
            large: (40_000, 50_000),
        };
        let c = cost(&txs, &l1, 100, 100, 3.0, 2.0, 30_000.0);
        assert_eq!(c.gas, 3_000_000);
        assert_eq!(c.l1_fee_wei, 10_000);
        assert_eq!(c.eth_wei, 2 * 10_000 + 3 * 3_000_000 * 100);
        assert_eq!(c.hemi_wei, c.eth_wei * 30_000);
        // The plan's miner-default claim price: a session, a fulfil and a claim at 743111's
        // 0.1-gwei price, ×3: ≈ 0.002 ETH.
        let mut all = session_txs(Band::BelowHold, false);
        all.push(fulfil_tx(true, 8));
        all.push(Tx {
            gas: CLAIM_GAS,
            bytes: CLAIM_BYTES,
            uploader: false,
        });
        let zero = L1FeeLine {
            small: (1_000, 0),
            large: (40_000, 0),
        };
        let c = cost(&all, &zero, 100_000_000, 100_000_000, 3.0, 3.0, 1.0);
        assert!(
            (2.1e15..2.3e15).contains(&(c.eth_wei as f64)),
            "{}",
            c.eth_wei
        );
    }

    #[test]
    fn the_base_fee_hold_is_ten_medians_above_a_floor() {
        let mut s = VecDeque::new();
        assert_eq!(max_base_fee(&s), BASE_FEE_FLOOR_WEI);
        s.extend([250u128, 260, 240]);
        assert_eq!(max_base_fee(&s), BASE_FEE_FLOOR_WEI);
        s.clear();
        s.extend([5_000_000u128, 1, 9_000_000]);
        assert_eq!(max_base_fee(&s), 50_000_000);
    }

    fn cfg() -> GateConfig {
        GateConfig {
            hemi_per_eth: Some(10.0),
            rate_expires: Some(2_000_000_000),
            rate_error: None,
            // At or under the staked key's quote (`readings`): the session is priced at that.
            upload_tip_wei: 0,
            gas_headroom: 3.0,
            l1_headroom: 3.0,
            claim_hold_bytes: 1_500_000,
            fulfil_da_cap_bytes: 7_113,
            inline_fulfil_da_cap_bytes: 2_048,
            dev_backlog: None,
            final_chunk_margin_secs: 0,
            tip_error: None,
        }
    }

    fn readings(backlog: Backlog) -> Readings {
        Readings {
            base_fee: Some(250),
            tip: 10_000_000,
            l1: Some((
                L1FeeLine {
                    small: (1_000, 1_000_000),
                    large: (40_000, 30_000_000),
                },
                Instant::now(),
            )),
            backlog: Some(BacklogReading::fixed(backlog, Some(30))),
            uploaders: Some(funded(1)),
        }
    }

    fn funded(ready: usize) -> zkminer_chain::pq_session::Funding {
        zkminer_chain::pq_session::Funding {
            keys: 2,
            ready,
            session_wei: 1_600_000_000_000_000,
            floor_wei: 3_200_000_000_000_000,
            least_wei: if ready == 0 {
                0
            } else {
                10_000_000_000_000_000
            },
            stopped: 0,
        }
    }

    fn job() -> HashJob {
        HashJob {
            hybrid: false,
            payload_bytes: Some(8),
            fact_exists: false,
            ahead: 0,
            own_claim_in_flight: false,
            callback_gas: callback_gas(0),
        }
    }

    /// The Rewrap's slow end is the second-slowest of the last six hours' (the slowest while there
    /// is one), each held to three times the model: one stage, or a stall or sleep the measure
    /// missed, does not set the reserve for good, as the slowest of the run used to.
    #[test]
    fn one_slow_rewrap_does_not_decide_the_reserve() {
        let mut o = Observed::default();
        let now = Instant::now();
        let model = modelled_wrap_secs(16, None);
        let slow_end = |o: &Observed| second_slowest(&fresh(&o.rewrap_wall));
        note_rewraps(&mut o, &[(5.0, 36_000.0)], 16, now);
        assert_eq!(slow_end(&o), Some(3.0 * model), "alone it counts, held");
        note_rewraps(&mut o, &[(5.0, 200.0)], 16, now);
        assert_eq!(slow_end(&o), Some(200.0));
        assert_eq!(pq_wrap_secs(16, None, slow_end(&o)), model.ceil() as u64);
        // Two slow ones are this machine's, and count.
        note_rewraps(&mut o, &[(5.0, 400.0), (5.0, 450.0)], 16, now);
        assert_eq!(slow_end(&o), Some(450.0));
        // The stage time without the grind: no figure from four.
        assert_eq!(
            zkminer_chain::pq_session::rules::p95(&fresh(&o.stage_secs)),
            None
        );
        // Over six hours old, a sample no longer counts.
        if let Some(then) = now.checked_sub(SAMPLE_MAX_AGE + Duration::from_secs(1)) {
            let mut old = Observed::default();
            note_rewraps(&mut old, &[(5.0, 600.0)], 16, then);
            assert_eq!(slow_end(&old), None);
        }
    }

    /// The reserve a proof's budget gives up plans the upload at the live band; with none to go by
    /// at the band last read while it is under ten minutes old, then at the deepest band, the
    /// longest session (it used to plan the shortest).
    #[test]
    fn the_reserve_plans_the_longest_session_when_the_band_is_not_known() {
        let fresh = Some((Band::Four, Duration::from_secs(120)));
        let stale = Some((Band::Four, LAST_BAND_MAX_AGE + Duration::from_secs(1)));
        assert_eq!(reserve_band(Some(Some(Band::Three)), stale), Band::Three);
        // No live band: the last one while it is recent (right after a short cut-off reading, or
        // a restart's first look), else the deepest.
        assert_eq!(reserve_band(Some(None), fresh), Band::Four);
        assert_eq!(reserve_band(None, fresh), Band::Four);
        assert_eq!(reserve_band(Some(None), stale), Band::SplitTwo);
        assert_eq!(reserve_band(None, None), Band::SplitTwo);
        assert_eq!(live_band(Backlog::Unknown), None);
        // The deepest band is the longest session, and its budget the largest.
        for bound in [false, true] {
            let len = |b: Band| session_txs(b, bound).len();
            for b in [Band::BelowHold, Band::Four, Band::Three, Band::SplitThree] {
                assert!(len(b) <= len(Band::SplitTwo), "{b:?}");
            }
            assert!(
                upload_budget_secs(len(Band::SplitTwo), None)
                    > upload_budget_secs(len(Band::BelowHold), None)
            );
        }
    }

    /// The rate pair is checked at start with witness serving off (the default), as the hash ids
    /// price with it: an expiry more than 31 days ahead, or one that does not parse, holds every
    /// hash claim with a message naming the key (not "unset"); a passed one names the expiry.
    #[test]
    fn the_rate_pair_is_checked_at_start_with_witness_serving_off() {
        let now = 1_900_000_000;
        let gate = |rate: Option<f64>, expires: Option<&str>| {
            let mut c = zkminer_config::ZkMinerConfig::default();
            assert!(!c.witness.enabled);
            c.witness.hemi_per_eth = rate;
            c.witness.hemi_per_eth_expires = expires.map(str::to_string);
            GateConfig::from_config_at(&c, now)
        };
        let rfc = |secs: i64| {
            chrono::DateTime::from_timestamp(now + secs, 0)
                .unwrap()
                .to_rfc3339()
        };
        let held = |g: &GateConfig, at: i64| {
            claim_terms(
                job(),
                &readings(Backlog::Known(0)),
                g,
                &Seen::default(),
                at,
                16,
                1,
            )
            .expect_err("held")
            .detail
        };
        let fine = gate(Some(30_000.0), Some(&rfc(7 * 86_400)));
        assert!(fine.rate_error.is_none());
        assert!(claim_terms(
            job(),
            &readings(Backlog::Known(0)),
            &fine,
            &Seen::default(),
            now,
            16,
            1
        )
        .is_ok());
        let far = gate(Some(30_000.0), Some(&rfc(60 * 86_400)));
        assert!(held(&far, now).contains("more than 31 days ahead"));
        let bad = gate(Some(30_000.0), Some("2027-01-31"));
        let why = held(&bad, now);
        assert!(why.contains("not an RFC 3339 timestamp"), "{why}");
        assert!(!why.contains("unset"), "{why}");
        // Passed since the start: held, naming when.
        let why = held(&fine, now + 8 * 86_400);
        assert!(why.contains("expired at 2030-03-24"), "{why}");
        assert!(held(&gate(None, None), now).contains("unset"));
    }

    /// A session is priced at the uploader's own tip where it is above the staked key's quote (it
    /// was always priced at the staked key's), held to the fee ceiling as the uploader holds it;
    /// at or under the quote nothing changes.
    #[test]
    fn a_session_is_priced_at_the_tip_it_goes_out_at() {
        let now = 1_900_000_000;
        let price = |c: &GateConfig| {
            claim_terms(
                job(),
                &readings(Backlog::Known(0)),
                c,
                &Seen::default(),
                now,
                16,
                1,
            )
            .unwrap()
            .cost
        };
        let quoted = price(&cfg());
        let same = price(&GateConfig {
            upload_tip_wei: readings(Backlog::Known(0)).tip,
            ..cfg()
        });
        assert_eq!(same, quoted);
        // 100x the staked key's tip on the session's ~6.4M gas.
        let high = price(&GateConfig {
            upload_tip_wei: 100 * readings(Backlog::Known(0)).tip,
            ..cfg()
        });
        assert!(high.eth_wei > quoted.eth_wei + 3 * 6_000_000 * 99 * 10_000_000);
        // From the config: the larger of the two tips, never above the ceiling.
        let mut c = zkminer_config::ZkMinerConfig::default();
        c.prover.pq.pq_upload_tip_wei = Some(10_000_000_000);
        assert_eq!(
            GateConfig::from_config_at(&c, now).upload_tip_wei,
            4_000_000_000,
            "the default 4-gwei ceiling"
        );
        c.chain.fee_ceiling_gwei = Some(20.0);
        assert_eq!(
            GateConfig::from_config_at(&c, now).upload_tip_wei,
            10_000_000_000
        );
        c.prover.pq.pq_upload_tip_wei = None;
        assert_eq!(
            GateConfig::from_config_at(&c, now).upload_tip_wei,
            u128::from(zkminer_config::pq::DEFAULT_PQ_UPLOAD_TIP_WEI)
        );
    }

    /// The start log's figure for a hash job's gas at the configured rate: a rate written with a
    /// thousands separator (30.000 for thirty thousand) shows 1,000x too small. The pair itself is
    /// refused at that scale.
    #[test]
    fn the_implied_price_shows_the_rates_scale() {
        let (gas, right) = implied_job_cost(30_000.0, 110_000_000, 3.0);
        let (_, typed) = implied_job_cost(30.0, 110_000_000, 3.0);
        assert!(gas > 6_000_000 && gas < 9_000_000, "{gas}");
        assert!((right / typed - 1_000.0).abs() < 1e-6, "{right} {typed}");
        // 3 x the gas x 0.11 gwei, at 30,000 HEMI per ETH.
        let expected = 3.0 * gas as f64 * 110_000_000.0 / 1e18 * 30_000.0;
        assert!((right - expected).abs() < 1e-9, "{right} {expected}");
        let mut c = zkminer_config::ZkMinerConfig::default();
        c.witness.hemi_per_eth = Some(30.0);
        c.witness.hemi_per_eth_expires = Some(
            chrono::DateTime::from_timestamp(1_900_000_000 + 86_400, 0)
                .unwrap()
                .to_rfc3339(),
        );
        let g = GateConfig::from_config_at(&c, 1_900_000_000);
        assert!(g.hemi_per_eth.is_none());
        assert!(g.rate_error.unwrap().contains("thousands separator"));
    }

    /// A final-chunk margin set above the default lengthens the window a claim needs by as much:
    /// the gate used to budget the default's 240 s only, and a job claimed on that paid its session
    /// and then reached its deadline exit with the final chunk held back.
    #[test]
    fn a_raised_final_chunk_margin_is_in_the_window() {
        let now = 1_900_000_000;
        let window = |margin: u64| {
            claim_terms(
                job(),
                &readings(Backlog::Known(0)),
                &GateConfig {
                    final_chunk_margin_secs: margin,
                    ..cfg()
                },
                &Seen::default(),
                now,
                16,
                1,
            )
            .unwrap()
            .window_secs
        };
        let default = window(0);
        assert_eq!(window(900), default + 900 - 240);
        // At or below the default's own margin it adds nothing (the default is 240 s).
        assert_eq!(window(200), default);
    }

    /// A fee ceiling below the session's starting tip holds every hash claim: the uploader would
    /// send each session transaction under the tip the node accepts, and release the lock when it
    /// is refused.
    #[test]
    fn a_ceiling_below_the_session_tip_holds_hash_claims() {
        let now = 1_900_000_000;
        let mut c = zkminer_config::ZkMinerConfig::default();
        c.chain.fee_ceiling_gwei = Some(0.05);
        let g = GateConfig::from_config_at(&c, now);
        let e = g.tip_error.clone().expect("held");
        assert!(e.contains("0.05 gwei") && e.contains("0.1 gwei"), "{e}");
        let held = claim_terms(
            job(),
            &readings(Backlog::Known(0)),
            &GateConfig {
                tip_error: g.tip_error,
                ..cfg()
            },
            &Seen::default(),
            now,
            16,
            1,
        )
        .expect_err("held");
        assert!(held.detail.contains("fee_ceiling_gwei"), "{}", held.detail);
        // At the default ceiling, or with a lower starting tip, nothing is held.
        assert!(
            GateConfig::from_config_at(&zkminer_config::ZkMinerConfig::default(), now)
                .tip_error
                .is_none()
        );
        c.prover.pq.pq_upload_tip_wei = Some(10_000_000);
        assert!(GateConfig::from_config_at(&c, now).tip_error.is_none());
    }

    /// The callback gas the requester set is priced on the fulfil: a larger limit costs more.
    #[test]
    fn the_callback_gas_is_priced_on_the_fulfil() {
        let now = 1_900_000_000;
        let terms = |j: HashJob| {
            claim_terms(
                j,
                &readings(Backlog::Known(0)),
                &cfg(),
                &Seen::default(),
                now,
                16,
                1,
            )
            .unwrap()
            .cost
        };
        let default = terms(job());
        let most = terms(HashJob {
            callback_gas: callback_gas(500_000),
            ..job()
        });
        assert_eq!(most.gas, default.gas + 300_000);
        assert!(most.hemi_wei > default.hemi_wei);
        assert_eq!(callback_gas(0), 200_000);
        assert_eq!(callback_gas(50_000), 50_000);
        assert_eq!(callback_gas(500_000), CALLBACK_GAS_CEILING);
    }

    /// No hash claim that needs a session while no uploader key holds a session's worth, or while
    /// their balances are unread; a claim whose fact exists needs no key. The upload capacity
    /// counts the keys.
    #[test]
    fn no_hash_claim_while_no_uploader_key_can_fund_a_session() {
        let now = 1_900_000_000;
        let terms = |r: &Readings, j: HashJob, keys: usize| {
            claim_terms(j, r, &cfg(), &Seen::default(), now, 16, keys)
        };
        let mut r = readings(Backlog::Known(0));
        r.uploaders = Some(funded(0));
        let h = terms(&r, job(), 2).expect_err("held");
        assert_eq!(h.kind, CLAIMS_HELD);
        assert!(h.detail.contains("no uploader key"), "{}", h.detail);
        r.uploaders = None;
        assert!(terms(&r, job(), 2)
            .expect_err("held")
            .detail
            .contains("not read yet"));
        let fact = HashJob {
            fact_exists: true,
            ..job()
        };
        assert!(terms(&r, fact, 2).is_ok(), "no session, no key needed");
        // Three sessions (two ahead and its own) on one key, or on three.
        r.uploaders = Some(funded(1));
        let ahead = HashJob { ahead: 2, ..job() };
        let one = terms(&r, ahead, 1).unwrap().capacity_secs;
        let three = terms(&r, ahead, 3).unwrap().capacity_secs;
        assert_eq!(one, 3 * three);
    }

    #[test]
    fn the_claim_gate_holds_hash_claims_for_its_reasons() {
        let now = 1_900_000_000;
        let ok = claim_terms(
            job(),
            &readings(Backlog::Known(0)),
            &cfg(),
            &Seen::default(),
            now,
            16,
            1,
        )
        .unwrap();
        assert_eq!(ok.band, Band::BelowHold);
        assert!(ok.cost.hemi_wei > 0 && ok.cost.gas > 6_000_000);
        // Reserve (217 + 30 + 396 + 24) and one more budget (396); one session on one key.
        assert_eq!(ok.window_secs, 217 + 30 + 396 + 24 + 396);
        assert_eq!(ok.capacity_secs, 72);
        let held = |c: GateConfig, r: Readings| {
            claim_terms(job(), &r, &c, &Seen::default(), now, 16, 1)
                .expect_err("held")
                .detail
        };
        let mut c = cfg();
        c.hemi_per_eth = None;
        assert!(held(c, readings(Backlog::Known(0))).contains("hemi_per_eth"));
        let mut c = cfg();
        c.rate_expires = Some(now - 1);
        assert!(held(c, readings(Backlog::Known(0))).contains("expired"));
        let mut r = readings(Backlog::Known(0));
        r.base_fee = Some(BASE_FEE_FLOOR_WEI + 1);
        assert!(held(cfg(), r).contains("base fee"));
        // Under a higher median's hold it is claimable.
        let mut r = readings(Backlog::Known(0));
        r.base_fee = Some(BASE_FEE_FLOOR_WEI + 1);
        let high = Seen {
            max_base_fee: 10 * BASE_FEE_FLOOR_WEI,
            ..Seen::default()
        };
        assert!(claim_terms(job(), &r, &cfg(), &high, now, 16, 1).is_ok());
        let mut r = readings(Backlog::Known(0));
        r.l1 = None;
        assert!(held(cfg(), r).contains("L1 fee"));
        assert!(held(cfg(), readings(Backlog::Unknown)).contains("DA backlog"));
        assert!(held(cfg(), readings(Backlog::Known(1_500_001))).contains("claim hold"));
        let mut r = readings(Backlog::Known(0));
        r.backlog = Some(BacklogReading::fixed(Backlog::Known(0), Some(601)));
        assert!(held(cfg(), r).contains("safe head"));
        // A raised claim hold claims above the hold, one band deeper than the live one.
        let mut c = cfg();
        c.claim_hold_bytes = 9_000_000;
        let deep = claim_terms(
            job(),
            &readings(Backlog::Known(2_000_000)),
            &c,
            &Seen::default(),
            now,
            16,
            1,
        )
        .unwrap();
        assert_eq!(deep.band, Band::Three);
        assert!(deep.cost.gas > ok.cost.gas);
        assert!(deep.window_secs > ok.window_secs);
        // A fulfil too large for the DA cap.
        let mut j = job();
        j.payload_bytes = Some(20_000);
        let e = claim_terms(
            j,
            &readings(Backlog::Known(0)),
            &cfg(),
            &Seen::default(),
            now,
            16,
            1,
        )
        .unwrap_err();
        assert_eq!(e.kind, FULFIL_DA_TOO_LARGE);
        assert!(e.detail.starts_with("FulfilDaTooLarge"), "{e}");
        // The measured 8-byte fulfils fit the default cap; one near 6 KB of payload does not.
        assert!(fulfil_da_too_large(true, 8, 7_113).is_none());
        assert!(fulfil_da_too_large(false, 6_000, 7_113).is_none());
        assert!(fulfil_da_too_large(false, 8_000, 7_113).is_some());
        // Unmeasured: priced at the smallest fulfil (it is priced again once measured), never
        // refused for its size.
        let mut j = job();
        j.payload_bytes = None;
        let un = claim_terms(
            j,
            &readings(Backlog::Known(0)),
            &cfg(),
            &Seen::default(),
            now,
            16,
            1,
        )
        .unwrap();
        assert_eq!(un.cost, ok.cost);
    }

    #[test]
    fn a_claim_with_a_fact_pays_no_session_and_claims_ahead_queue() {
        let now = 1_900_000_000;
        let r = readings(Backlog::Known(0));
        let base = claim_terms(job(), &r, &cfg(), &Seen::default(), now, 16, 1).unwrap();
        let mut j = job();
        j.fact_exists = true;
        let fact = claim_terms(j, &r, &cfg(), &Seen::default(), now, 16, 1).unwrap();
        assert!(fact.cost.gas < 1_000_000 && fact.window_secs == 0 && fact.capacity_secs == 0);
        assert!(fact.cost.hemi_wei < base.cost.hemi_wei);
        // Two claims ahead: two more stages in the reserve, three sessions on one key.
        let mut j = job();
        j.ahead = 2;
        let q = claim_terms(j, &r, &cfg(), &Seen::default(), now, 16, 1).unwrap();
        assert_eq!(q.window_secs, base.window_secs + 2 * 217);
        assert_eq!(q.capacity_secs, 3 * 72);
        // Its own claim already staged by a lock: no session of its own to wait for.
        j.own_claim_in_flight = true;
        let q = claim_terms(j, &r, &cfg(), &Seen::default(), now, 16, 1).unwrap();
        assert_eq!(q.capacity_secs, 2 * 72);
        // More uploader keys share the sessions.
        let q2 = claim_terms(j, &r, &cfg(), &Seen::default(), now, 16, 2).unwrap();
        assert_eq!(q2.capacity_secs, 72);
        // Slower transactions seen this run lengthen the budget and the key time.
        let slow = Seen {
            p95_tx: Some(120.0),
            ..Seen::default()
        };
        let q3 = claim_terms(job(), &r, &cfg(), &slow, now, 16, 1).unwrap();
        assert_eq!(q3.capacity_secs, 3 * 120);
        assert_eq!(q3.window_secs, 217 + 30 + 2 * 480 + 24);
    }

    #[test]
    fn the_locks_count_distinct_unverified_claims() {
        let f = Address::repeat_byte(1);
        let a = (f, B256::repeat_byte(0xa));
        let b = (f, B256::repeat_byte(0xb));
        let jobs: Vec<B256> = (0..5u8).map(|i| B256::repeat_byte(0xe0 + i)).collect();
        note_lock(jobs[0], Some(a));
        note_lock(jobs[1], Some(a));
        note_lock(jobs[2], Some(b));
        note_lock(jobs[3], None);
        assert_eq!(unverified_claims_besides(None), 3);
        assert_eq!(unverified_claims_besides(Some(a)), 2);
        assert!(claim_in_flight(a));
        note_verified(jobs[2]);
        assert_eq!(unverified_claims_besides(Some(a)), 1);
        retain_locks(|j| !jobs.contains(j));
        assert_eq!(unverified_claims_besides(None), 0);
        assert!(!claim_in_flight(a));
    }
}
