//! Hemi's DA throttle, as a fulfil meets it (witness-construction-jobs §5.5, §13.5; the contracts'
//! `DEPLOY_RUNBOOK.md` residual 15 and `scripts/check-l2-lag.sh`).
//!
//! Hemi's sequencer leaves out of its blocks every transaction whose estimated DA size is above the
//! batcher's per-transaction cap, whatever it tips, and every later nonce of its sender with it. The
//! estimate is the Fjord one: `GasPriceOracle.getL1GasUsed(unsigned tx) / 16`, which is
//! `max(100, -42.5856 + 0.8365 x (FastLZ(unsigned tx) + 68))` bytes — the figure a mined receipt
//! carries as `l1GasUsed / 16`. This module holds:
//!
//! - the estimate ([`estimated_da_bytes`], [`estimate_fulfil_da_bytes`]);
//! - the throttle curve ([`live_tx_cap`]) and the claim gate's cap policy ([`DaCapPolicy`],
//!   [`DaCapPolicy::fulfil_fits`]);
//! - the backlog reading of §13.5 ([`BacklogReader`]), with its RPC cost bounded;
//! - the DA nonce rule's decisions ([`NonceRuleConfig`]) and the bookkeeping of this key's fulfils
//!   ([`DaSendBook`], held by [`ChainClient`]);
//! - the detector for pending-but-unmined transactions and the safe-head lag
//!   ([`ChainClient::observe_pending`], [`ChainClient::safe_head_lag`]).
//!
//! **The curve.** op-batcher's defaults (hemilabs/optimism 45182b8, `quadratic_strategy.go`), as the
//! contracts' runbook and `check-l2-lag.sh` state them: no per-transaction cap while the unposted
//! backlog `B` is at or below 3.2 MB; above it, with `i = min(1, (B - 3.2 MB) / 9.6 MB)^2`, the cap
//! is `20,000 - i x 19,850` (truncated to an integer), so 20,000 from the first throttled update,
//! 150 from 12.8 MB on. MB here is 10^6 bytes, as op-batcher's thresholds. §5.5's "20,000 estimated
//! bytes, falling to 150 at 12.8 MB" is this curve; the interpolation is QUADRATIC in the backlog,
//! not linear (at 8 MB the cap is 15,037, not 10,075).
//!
//! **The reading is a lower bound.** The batcher also counts channels it closed but L1 has not made
//! safe, in compressed bytes: up to 1.159 x this module's estimate for incompressible fill
//! (`check-l2-lag.sh`, `DA_BACKLOG_ACTION_BYTES`). Every cap decision here therefore evaluates the
//! curve at `1.159 x` the measured backlog ([`batcher_view`]).

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use alloy::consensus::{SignableTransaction, TxEip1559};
use alloy::eips::BlockNumberOrTag;
use alloy::primitives::{Address, Bytes, TxKind, B256, U256};
use alloy::providers::Provider;
use anyhow::{Context, Result};
use zkminer_contracts::bindings::{IGasPriceOracle, GAS_PRICE_ORACLE};

use crate::client::ChainClient;
use crate::jobs::HashedFulfil;

// ── constants ─────────────────────────────────────────────────────────────────

/// A fulfil above this many estimated DA bytes is LARGE for the DA nonce rule (§5.5: "the standard
/// size, about 600 estimated bytes"; standard risc0 and SP1 fulfils measure 455-583).
pub const STANDARD_FULFIL_DA_BYTES: u64 = 600;
/// The claim gate's default operator cap on the exact fulfil's estimated DA bytes (§19
/// `fulfil_da_cap_bytes`).
pub const DEFAULT_FULFIL_DA_CAP_BYTES: u64 = 2_048;
/// The most an operator may raise that cap to: the lower no-stall equilibrium cap the deploy runbook
/// derives (8,540 at a 10.49 MB equilibrium backlog), rounded down.
pub const MAX_FULFIL_DA_CAP_BYTES: u64 = 8_500;
/// Above this measured backlog the claim gate uses the live per-transaction cap or skips (§19
/// `da_backlog_hold_bytes`; the guardian pages at this level and pauses the router at 2.75 MB).
pub const DEFAULT_DA_BACKLOG_HOLD_BYTES: u64 = 2_500_000;
/// op-batcher's lower throttle threshold: no per-transaction cap at or below it.
pub const THROTTLE_LOWER_BYTES: u64 = 3_200_000;
/// op-batcher's upper throttle threshold: the cap is at its floor from here on.
pub const THROTTLE_UPPER_BYTES: u64 = 12_800_000;
/// The per-transaction cap at the first throttled update.
pub const THROTTLE_TX_CAP_HIGH: u64 = 20_000;
/// The per-transaction cap at full intensity.
pub const THROTTLE_TX_CAP_LOW: u64 = 150;
/// The batcher's view of the backlog is up to this much (per mille) of the receipts' estimate.
pub const BATCHER_OVERCOUNT_PERMILLE: u64 = 1_159;
/// The safe-head lag (`ts(latest) - ts(safe)`) above which an unmined large fulfil is replaced
/// (§5.5) — the reference daemons' `SAFE-LAG` page level.
pub const SAFE_LAG_REPLACE_SECS: u64 = 600;
/// Blocks an accepted large fulfil may stay unmined before it is replaced (the daemons'
/// `PENDING_PAGE_BLOCKS`).
pub const DEFAULT_UNMINED_BLOCKS: u64 = 10;
/// After a replacement, how many blocks to wait before re-sending when the throttle cannot be read
/// (or the lag stays high) — so ignorance never holds a fulfil to its deadline.
pub const DEFAULT_RESEND_BACKOFF_BLOCKS: u64 = 50;
/// The most unposted blocks a backlog reading scans (30 min of 12-s blocks, three times the
/// `SAFE-LAG` page). A longer lag reads as unknown, which every decision treats as above threshold.
pub const DEFAULT_BACKLOG_MAX_BLOCKS: u64 = 150;
/// The Fjord estimate's floor (`MIN_TRANSACTION_SIZE`).
pub const MIN_ESTIMATED_DA_BYTES: u64 = 100;
/// A RISC Zero Groth16 seal: the 4-byte verifier selector, then the 256-byte proof.
pub const RISC0_GROTH16_SEAL_LEN: usize = 260;
/// A Groth16 proof (eight BN254 field elements), the last bytes of every Groth16 seal: RISC Zero's
/// behind its selector, SP1's behind its verifier hash, exit code, vk root and proof nonce.
pub const GROTH16_PROOF_LEN: usize = 256;
/// The longest a fulfil waits before a send for its DA estimate and its backlog reading together.
/// The DA rules hold a fulfil only on a reading that proves the throttle would filter it, so what
/// is not read by then is unknown, which never holds a first send. About 17 receipt reads at the
/// default 4 requests a second, beside the estimate and the two headers: a window the miner's
/// other readings keep cached is read well within it.
pub const FULFIL_DA_WAIT: Duration = Duration::from_secs(5);
/// The longest one reading started by [`BacklogReader::read_in_background`] runs.
const BACKGROUND_READING_LIMIT: Duration = Duration::from_secs(120);
/// `FulfilFailure::error_name` of a fulfil held (or replaced) by the DA throttle rules: KEEP the lock
/// and call the fulfil again later; it re-sends once the throttle clears.
pub const DA_THROTTLE_HOLD_NAME: &str = "DaThrottleHold";

/// Receipt types with no DA footprint (op-geth `IsZeroDAFootprintTx`): deposits (0x7e), Hemi's PoP
/// payouts (0x7d) and BTC-attributes deposits (0x7c).
const SYSTEM_TX_TYPES: [u64; 3] = [0x7c, 0x7d, 0x7e];
/// Users' transaction types, which carry `l1GasUsed` on an OP Stack (Fjord) node.
const USER_TX_TYPES: [u64; 4] = [0x0, 0x1, 0x2, 0x4];

// ── the curve and the cap policy ──────────────────────────────────────────────

/// The per-transaction cap op-batcher's defaults push at a backlog of `backlog` bytes (as the
/// batcher counts it), or `None` (no cap) at or below 3.2 MB. See the module docs for the curve.
pub fn live_tx_cap(backlog: u64) -> Option<u64> {
    if backlog <= THROTTLE_LOWER_BYTES {
        return None;
    }
    let span = u128::from(THROTTLE_UPPER_BYTES - THROTTLE_LOWER_BYTES);
    let excess = u128::from(backlog - THROTTLE_LOWER_BYTES).min(span);
    let drop = u128::from(THROTTLE_TX_CAP_HIGH - THROTTLE_TX_CAP_LOW);
    // floor(HIGH - (excess / span)^2 x drop), exactly, in integers.
    let num = u128::from(THROTTLE_TX_CAP_HIGH) * span * span - excess * excess * drop;
    Some((num / (span * span)) as u64)
}

/// The batcher's possible view of a measured backlog (see the module docs).
pub fn batcher_view(measured: u64) -> u64 {
    measured.saturating_mul(BATCHER_OVERCOUNT_PERMILLE) / 1_000
}

/// A backlog reading's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backlog {
    /// The whole unposted window was read: this many estimated bytes (this key's unmined fulfils
    /// included).
    Known(u64),
    /// Only part of it was read: at least this many.
    AtLeast(u64),
    /// Unreadable: the lag exceeds the scan cap, the endpoint is not an OP Stack Fjord node, or a
    /// read failed.
    Unknown,
}

impl Backlog {
    /// Whether the throttle would filter a transaction of `estimated` bytes: `Some(true)` provably
    /// (a known reading, or a partial one whose lower bound already caps below it), `Some(false)`
    /// provably not (a known reading), `None` unknown.
    pub fn would_filter(self, estimated: u64) -> Option<bool> {
        match self {
            Backlog::Known(b) => Some(live_tx_cap(batcher_view(b)).is_some_and(|c| estimated > c)),
            // The cap only falls as the backlog grows: the cap at a lower bound bounds it from above.
            Backlog::AtLeast(b) => live_tx_cap(batcher_view(b))
                .is_some_and(|c| estimated > c)
                .then_some(true),
            Backlog::Unknown => None,
        }
    }
}

/// What the claim gate does above the hold level (§5.5 "uses the live per-transaction cap or skips").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AboveHold {
    /// Keep the fulfil under the smaller of the operator cap and the live cap.
    LiveCap,
    /// Skip every witness job while the backlog is above the hold level.
    Skip,
}

/// The claim gate's DA policy (§5.2 step 7, §5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaCapPolicy {
    cap_bytes: u64,
    /// Above this measured backlog, [`Self::above_hold`] applies.
    pub hold_backlog_bytes: u64,
    pub above_hold: AboveHold,
}

impl Default for DaCapPolicy {
    fn default() -> Self {
        Self {
            cap_bytes: DEFAULT_FULFIL_DA_CAP_BYTES,
            hold_backlog_bytes: DEFAULT_DA_BACKLOG_HOLD_BYTES,
            above_hold: AboveHold::LiveCap,
        }
    }
}

/// Why the claim gate's DA check refused a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// The exact fulfil is above the operator cap.
    OverOperatorCap { estimated: u64, cap: u64 },
    /// The backlog is above the hold level and the live cap (at the batcher's view) is below the
    /// fulfil.
    OverLiveCap {
        estimated: u64,
        live_cap: u64,
        backlog: u64,
    },
    /// The backlog is above the hold level and the policy skips there.
    AboveHold { backlog: u64 },
    /// The backlog could not be read: treated as above the hold level, at the worst-case cap.
    BacklogUnknown { estimated: u64, worst_case_cap: u64 },
}

/// [`DaCapPolicy::fulfil_fits`]'s answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The fulfil fits; `cap` is the effective cap it was held to.
    Fits {
        cap: u64,
    },
    Skip(SkipReason),
}

impl Decision {
    pub fn fits(&self) -> bool {
        matches!(self, Decision::Fits { .. })
    }
}

impl DaCapPolicy {
    /// A policy with operator cap `cap_bytes` (1 to [`MAX_FULFIL_DA_CAP_BYTES`]).
    pub fn new(cap_bytes: u64) -> Result<Self> {
        anyhow::ensure!(
            (1..=MAX_FULFIL_DA_CAP_BYTES).contains(&cap_bytes),
            "fulfil_da_cap_bytes {cap_bytes} is outside 1..={MAX_FULFIL_DA_CAP_BYTES} (the runbook's \
             lower no-stall equilibrium cap)"
        );
        Ok(Self {
            cap_bytes,
            ..Self::default()
        })
    }

    pub fn cap_bytes(&self) -> u64 {
        self.cap_bytes
    }

    /// The claim gate's DA check: whether a fulfil of `estimated_bytes` (the EXACT fulfil: real
    /// journal, `callbackExtraData`, `extraVerifierData`, seal) may be taken on at `backlog`.
    ///
    /// Always under the operator cap. While the backlog is above the hold level, also under the live
    /// cap at the batcher's view (or skipped, per [`AboveHold`]). An unknown or partial reading is
    /// "above threshold" at the worst case, the 150-byte floor: no proof-carrying fulfil fits then.
    pub fn fulfil_fits(&self, estimated_bytes: u64, backlog: Backlog) -> Decision {
        if estimated_bytes > self.cap_bytes {
            return Decision::Skip(SkipReason::OverOperatorCap {
                estimated: estimated_bytes,
                cap: self.cap_bytes,
            });
        }
        let measured = match backlog {
            Backlog::Known(b) => b,
            Backlog::AtLeast(_) | Backlog::Unknown => {
                if self.above_hold == AboveHold::Skip || estimated_bytes > THROTTLE_TX_CAP_LOW {
                    return Decision::Skip(SkipReason::BacklogUnknown {
                        estimated: estimated_bytes,
                        worst_case_cap: THROTTLE_TX_CAP_LOW,
                    });
                }
                return Decision::Fits {
                    cap: THROTTLE_TX_CAP_LOW,
                };
            }
        };
        if measured <= self.hold_backlog_bytes {
            return Decision::Fits {
                cap: self.cap_bytes,
            };
        }
        if self.above_hold == AboveHold::Skip {
            return Decision::Skip(SkipReason::AboveHold { backlog: measured });
        }
        match live_tx_cap(batcher_view(measured)) {
            Some(live) if estimated_bytes > live => Decision::Skip(SkipReason::OverLiveCap {
                estimated: estimated_bytes,
                live_cap: live,
                backlog: measured,
            }),
            Some(live) => Decision::Fits {
                cap: live.min(self.cap_bytes),
            },
            None => Decision::Fits {
                cap: self.cap_bytes,
            },
        }
    }
}

// ── the estimate ──────────────────────────────────────────────────────────────

/// The unsigned EIP-1559 transaction's RLP, as `GasPriceOracle.getL1GasUsed` takes it: the EIP-2718
/// signing payload `0x02 || rlp([chainId, nonce, tip, maxFee, gas, to, 0, input, []])`. The oracle
/// adds 68 bytes for the signature itself.
pub fn unsigned_eip1559_tx(
    chain_id: u64,
    nonce: u64,
    gas_limit: u64,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
    to: Address,
    input: Bytes,
) -> Vec<u8> {
    TxEip1559 {
        chain_id,
        nonce,
        gas_limit,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        to: TxKind::Call(to),
        value: U256::ZERO,
        access_list: Default::default(),
        input,
    }
    .encoded_for_signing()
}

/// The fulfil transaction for an estimate, with every field the miner may still change (nonce, gas
/// limit, the fee ladder's fields) at a value at least as long in RLP as any it will send: the
/// estimate never comes out below the transaction actually sent. The calldata is exact.
pub fn conservative_fulfil_tx(chain_id: u64, router: Address, calldata: Bytes) -> Vec<u8> {
    unsigned_eip1559_tx(
        chain_id,
        u64::from(u32::MAX),
        u64::from(u32::MAX),
        u128::from(u64::MAX),
        u128::from(u64::MAX),
        router,
        calldata,
    )
}

/// `GasPriceOracle.getL1GasUsed(unsigned_tx) / 16`: the estimated DA size the sequencer's cap
/// compares (Fjord; the oracle adds the 68-byte signature). `unsigned_tx` is
/// [`unsigned_eip1559_tx`]'s encoding. One `eth_call`, at the latest block.
pub async fn estimated_da_bytes(client: &ChainClient, unsigned_tx: &[u8]) -> Result<u64> {
    let gpo = IGasPriceOracle::new(GAS_PRICE_ORACLE, &*client.provider);
    let used: U256 = gpo
        .getL1GasUsed(Bytes::copy_from_slice(unsigned_tx))
        .call()
        .await
        .context("GasPriceOracle.getL1GasUsed")?;
    Ok((used / U256::from(16u8)).saturating_to::<u64>())
}

/// An upper bound on `getL1GasUsed / 16` for an unsigned transaction of `unsigned_tx_len` bytes,
/// with no RPC: FastLZ (level 1) emits incompressible input as literal runs of at most 32 bytes,
/// one header byte each, so its output is at most `len + ceil(len / 32)` (plus a few bytes of
/// slack); the Fjord regression is then applied to that plus the 68-byte signature allowance.
/// (The oracle's own `getL1FeeUpperBound` uses `len / 255`, a 99.99th-percentile bound for real
/// transactions, which a seal-heavy payload exceeds.) The fallback when the oracle cannot be read.
pub fn da_bytes_upper_bound(unsigned_tx_len: usize) -> u64 {
    let n = unsigned_tx_len as u128;
    let flz = n + n.div_ceil(32) + 16;
    let scaled = 836_500u128 * (flz + 68);
    let est = (scaled.saturating_sub(42_585_600) / 1_000_000) as u64;
    est.max(MIN_ESTIMATED_DA_BYTES)
}

/// The most a `fulfillJobHashed` transaction can be estimated at, from sizes alone: a journal of
/// `journal_len` bytes, the descriptor's `callbackExtraData` and `extraVerifierData`, and a seal of
/// `seal_len` bytes. No byte of `inputData` counts: the hashed form sends its hash. Every byte
/// counted is taken as incompressible ([`da_bytes_upper_bound`] of the conservative transaction),
/// so the oracle's estimate of the fulfil really sent ([`estimate_fulfil_da_bytes`]) is never above
/// it; a journal that compresses well is estimated lower there. No RPC, for a claim gate that
/// sizes every candidate.
pub fn hashed_fulfil_da_upper_bound(
    journal_len: usize,
    callback_extra_data_len: usize,
    extra_verifier_data_len: usize,
    seal_len: usize,
) -> u64 {
    // The router caps a journal at 32,768 bytes and the descriptor's byte fields at 65,536 together.
    // Sizes far past any transaction are not encoded to be measured.
    const MOST: usize = 1 << 24;
    let lens = [
        journal_len,
        callback_extra_data_len,
        extra_verifier_data_len,
        seal_len,
    ];
    if lens.iter().any(|l| *l > MOST) {
        return u64::MAX;
    }
    let filler = |len: usize| Bytes::from(vec![0u8; len]);
    let fulfil = HashedFulfil {
        hashed: zkminer_contracts::bindings::HashedDescriptor {
            programId: B256::ZERO,
            proofSystemId: B256::ZERO,
            callbackContract: Address::ZERO,
            assignedProver: Address::ZERO,
            tag: B256::ZERO,
            inputDataHash: B256::ZERO,
            expectedJournalHash: B256::ZERO,
            journalFields: B256::ZERO,
        },
        callback_extra_data: filler(callback_extra_data_len),
        extra_verifier_data: filler(extra_verifier_data_len),
    };
    let calldata = crate::jobs::fulfill_job_hashed_calldata(
        B256::ZERO,
        &fulfil,
        &filler(journal_len),
        &filler(seal_len),
    );
    // The longest chain id, like every other field the estimate does not know.
    da_bytes_upper_bound(conservative_fulfil_tx(u64::MAX, Address::ZERO, calldata).len())
}

/// What a fulfil is held to for the DA nonce rule when the oracle cannot be read for it: the
/// size-only bound ([`hashed_fulfil_da_upper_bound`]) of the longest fulfil of standard shape, an
/// SP1 Groth16 seal with a 32-byte journal and no extra data: 917 estimated bytes (913 on Hemi's
/// chain ids), where the oracle puts such fulfils at 527-645, depending on the descriptor's
/// fields. A fulfil whose own bound is above it is large then.
///
/// The bound counts every byte as incompressible, where the ABI's zero words compress: a standard
/// RISC Zero fulfil's is 830 against the oracle's 491-593, so held to the 600 of
/// [`STANDARD_FULFIL_DA_BYTES`] every fulfil would be large for that send. Held to this, a fulfil
/// no longer than an SP1 one of standard shape (any RISC Zero Groth16 fulfil with a journal of up
/// to 128 bytes and no extra data) is standard, which the oracle would put at most about 80 bytes
/// over the line; the throttle leaves such a fulfil out at the same backlog as a 600-byte one (the
/// live cap falls below 680 and below 600 within 0.02 MB of each other).
pub fn standard_fulfil_da_upper_bound() -> u64 {
    hashed_fulfil_da_upper_bound(32, 0, 0, crate::binding::SP1_GROTH16_SEAL_BYTES)
}

/// A fulfil that does not fit the operator's DA cap ([`hashed_fulfil_fits_da_cap`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FulfilOverDaCap {
    /// [`hashed_fulfil_da_upper_bound`] of the fulfil.
    pub estimated: u64,
    pub cap: u64,
}

impl std::fmt::Display for FulfilOverDaCap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FulfilDaTooLarge: its fulfil could be {} estimated DA bytes, above the cap of {}",
            self.estimated, self.cap
        )
    }
}

/// The claim gate's size check for a job fulfilled with `fulfillJobHashed`: whether its fulfil,
/// sized by [`hashed_fulfil_da_upper_bound`] from the measured journal's length, the descriptor's
/// `callbackExtraData` and `extraVerifierData` and the proof system's seal size, fits `cap_bytes`
/// (the operator's `fulfil_da_cap_bytes`: [`DEFAULT_FULFIL_DA_CAP_BYTES`], at most
/// [`MAX_FULFIL_DA_CAP_BYTES`]). `Ok` carries the bound.
///
/// A fulfil above the sequencer's per-transaction DA cap is left out of its blocks while the
/// batcher throttles, with every later nonce of the key behind it (§5.5): a job whose fulfil could
/// be that large is not one to lock collateral on.
pub fn hashed_fulfil_fits_da_cap(
    journal_len: usize,
    callback_extra_data_len: usize,
    extra_verifier_data_len: usize,
    seal_len: usize,
    cap_bytes: u64,
) -> std::result::Result<u64, FulfilOverDaCap> {
    let estimated = hashed_fulfil_da_upper_bound(
        journal_len,
        callback_extra_data_len,
        extra_verifier_data_len,
        seal_len,
    );
    if estimated > cap_bytes {
        return Err(FulfilOverDaCap {
            estimated,
            cap: cap_bytes,
        });
    }
    Ok(estimated)
}

/// The seal to estimate a fulfil with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealSpec {
    /// The real seal.
    Exact(Bytes),
    /// A seal not yet proven: `len` bytes of pseudo-random filler. A seal is incompressible, so the
    /// filler must be too — zeros would compress to almost nothing and under-estimate by about
    /// `len` bytes.
    Placeholder { len: usize },
    /// A proven seal before its fulfil is broadcast ([`SealSpec::proof_hidden`]): its bytes in
    /// front of the Groth16 proof as they are, the proof replaced by filler.
    ProofHidden(Bytes),
}

impl SealSpec {
    /// A RISC Zero Groth16 seal's placeholder.
    pub fn risc0_groth16() -> Self {
        SealSpec::Placeholder {
            len: RISC0_GROTH16_SEAL_LEN,
        }
    }

    /// The seal to size a proven `seal` with before it is broadcast: what is in front of its last
    /// [`GROTH16_PROOF_LEN`] bytes as it is (a verifier selector; SP1's exit code, vk root and
    /// proof nonce, words anyone can compute), the proof itself replaced by incompressible filler
    /// of its length. The estimate is that of the transaction sent, since a proof does not compress
    /// and the words in front of it compress the same, and the proof does not reach the endpoint
    /// before the fulfil does. (Filler for the whole seal would size an SP1 fulfil about 46 bytes
    /// high: its zero exit code and proof-nonce padding compress.)
    pub fn proof_hidden(seal: &[u8]) -> Self {
        let keep = seal.len().saturating_sub(GROTH16_PROOF_LEN);
        let mut out = seal[..keep].to_vec();
        out.extend_from_slice(&incompressible(
            seal.len() - keep,
            b"zkminer/da/seal-placeholder",
        ));
        SealSpec::ProofHidden(out.into())
    }

    pub fn bytes(&self) -> Bytes {
        match self {
            SealSpec::Exact(b) | SealSpec::ProofHidden(b) => b.clone(),
            SealSpec::Placeholder { len } => incompressible(*len, b"zkminer/da/seal-placeholder"),
        }
    }
}

/// `len` pseudo-random bytes (a keccak stream): FastLZ finds no match in them.
pub fn incompressible(len: usize, seed: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(len + 32);
    let mut state = alloy::primitives::keccak256(seed);
    while out.len() < len {
        state = alloy::primitives::keccak256(state);
        out.extend_from_slice(state.as_slice());
    }
    out.truncate(len);
    out.into()
}

/// An estimate of one exact fulfil.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FulfilDaEstimate {
    /// `getL1GasUsed / 16` of the conservative transaction.
    pub estimated_bytes: u64,
    /// The `fulfillJobHashed` calldata's length (selector included): the gas formula's input.
    pub calldata_len: usize,
    /// The unsigned transaction's length.
    pub unsigned_tx_len: usize,
}

impl FulfilDaEstimate {
    /// LARGE for the DA nonce rule (above [`STANDARD_FULFIL_DA_BYTES`]).
    pub fn is_large(&self) -> bool {
        self.estimated_bytes > STANDARD_FULFIL_DA_BYTES
    }
}

/// The estimated DA bytes of the exact `fulfillJobHashed` transaction the miner would send for
/// `job_id`: `fulfil`'s hashed descriptor, `callbackExtraData` and `extraVerifierData`, the real
/// `journal`, and `seal` (or a placeholder of its length). Fields the miner may still change are
/// taken at their longest ([`conservative_fulfil_tx`]). One `eth_call`.
pub async fn estimate_fulfil_da_bytes(
    client: &ChainClient,
    job_id: B256,
    fulfil: &HashedFulfil,
    journal: &[u8],
    seal: &SealSpec,
) -> Result<FulfilDaEstimate> {
    let calldata = crate::jobs::fulfill_job_hashed_calldata(job_id, fulfil, journal, &seal.bytes());
    let calldata_len = calldata.len();
    let tx = conservative_fulfil_tx(client.chain_id, client.hemi_prove, calldata);
    Ok(FulfilDaEstimate {
        estimated_bytes: estimated_da_bytes(client, &tx).await?,
        calldata_len,
        unsigned_tx_len: tx.len(),
    })
}

// ── the backlog reading (§13.5) ───────────────────────────────────────────────

/// The scan's bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BacklogConfig {
    /// Read at most this many unposted blocks; more reads as [`Backlog::Unknown`].
    pub max_blocks: u64,
}

impl Default for BacklogConfig {
    fn default() -> Self {
        Self {
            max_blocks: DEFAULT_BACKLOG_MAX_BLOCKS,
        }
    }
}

/// One backlog reading: §13.5's "sum of `l1GasUsed / 16` over user transactions in (safe head,
/// head]", plus this key's unmined fulfil estimates, with the safe-head lag of the same two headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BacklogReading {
    pub head: Option<u64>,
    pub head_timestamp: Option<u64>,
    pub safe: Option<u64>,
    pub safe_timestamp: Option<u64>,
    /// `ts(latest) - ts(safe)` (`None` if a header read failed).
    pub safe_lag_secs: Option<u64>,
    /// The chain part of the sum, when the whole window was read.
    pub chain_bytes: Option<u64>,
    /// This key's unmined fulfil estimates ([`DaSendBook::unmined_bytes`]).
    pub own_unmined_bytes: u64,
    pub backlog: Backlog,
    /// Blocks whose receipts this reading fetched (the rest came from the cache).
    pub blocks_fetched: u64,
    /// Why the backlog is not [`Backlog::Known`], if it is not.
    pub note: Option<String>,
    /// The caller's wait ran out before the reading finished ([`BacklogSource::read_within`]):
    /// [`Backlog::Unknown`] for want of time, not because the chain answered so (a lag past the
    /// scan cap, an endpoint that is not an OP Stack node, a failed read). It says nothing of the
    /// throttle; the rest of the window is being read in the background.
    pub cut_off: bool,
}

impl BacklogReading {
    /// A reading with a given verdict and lag, for an operator override or a test (see
    /// [`BacklogSource::Fixed`]).
    pub fn fixed(backlog: Backlog, safe_lag_secs: Option<u64>) -> Self {
        Self {
            head: None,
            head_timestamp: None,
            safe: None,
            safe_timestamp: None,
            safe_lag_secs,
            chain_bytes: match backlog {
                Backlog::Known(b) => Some(b),
                _ => None,
            },
            own_unmined_bytes: 0,
            backlog,
            blocks_fetched: 0,
            note: None,
            cut_off: false,
        }
    }
}

/// What one block contributes to the backlog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockDa {
    /// From the receipts' `blockHash` (`None` for a block without receipts).
    pub hash: Option<B256>,
    pub bytes: u64,
    /// Why this block cannot be counted, if it cannot.
    pub unreadable: Option<String>,
}

/// Reads the backlog, caching each unposted block's contribution by number and hash, so a reading
/// fetches only the blocks no reading has seen: two headers (head, safe), the receipts of each new
/// block, and one header to check that the new blocks extend the cached ones. A head whose hash
/// changed, or new blocks that do not extend the cache, drop the cache (a reorg).
///
/// One reader serves the whole miner ([`ChainClient::backlog_reader`]): the claim gates, the
/// session uploader and every fulfil read through the same cache, each in the pacer lane of its
/// own work (a planning reading in the default lane: [`BacklogSource::read_for_planning`]).
/// Readings in one lane take turns, so they never fetch the same block twice. Readings in
/// different lanes do not wait for one another (the cache is never locked across a request): a
/// held lock's reading is not held behind a candidate's scan, and at most fetches again a block
/// the other was fetching at that moment.
pub struct BacklogReader {
    cfg: BacklogConfig,
    cache: std::sync::Mutex<BlockCache>,
    /// One reading at a time in each pacer lane.
    turns: [tokio::sync::Mutex<()>; crate::rpc_meter::Lane::ALL.len()],
    /// A reading of [`Self::read_in_background`] is under way.
    background: AtomicBool,
    /// The latest reading that finished, any caller's (the background one's too), and when its
    /// turn began ([`Self::recent`]).
    last: std::sync::Mutex<Option<(std::time::Instant, BacklogReading)>>,
}

/// The unposted blocks read so far.
#[derive(Default)]
struct BlockCache {
    /// Raised each time the cache is dropped for a reorg: a reading that began before then holds
    /// blocks of the chain as it was, and writes none of them here.
    epoch: u64,
    blocks: BTreeMap<u64, BlockDa>,
}

impl BlockCache {
    /// Drop everything (a reorg), for the readings still running too. The new epoch.
    fn reset(&mut self) -> u64 {
        self.blocks.clear();
        self.epoch += 1;
        self.epoch
    }
}

impl Default for BacklogReader {
    fn default() -> Self {
        Self::new(BacklogConfig::default())
    }
}

impl BacklogReader {
    pub fn new(cfg: BacklogConfig) -> Self {
        Self {
            cfg,
            cache: std::sync::Mutex::new(BlockCache::default()),
            turns: Default::default(),
            background: AtomicBool::new(false),
            last: std::sync::Mutex::new(None),
        }
    }

    pub fn config(&self) -> BacklogConfig {
        self.cfg
    }

    /// The latest reading that finished, whoever made it (a background one included), if its turn
    /// began at most `max_age` ago.
    pub fn recent(&self, max_age: Duration) -> Option<BacklogReading> {
        let last = self.last.lock().unwrap_or_else(|p| p.into_inner());
        last.as_ref()
            .filter(|(began, _)| began.elapsed() <= max_age)
            .map(|(_, r)| r.clone())
    }

    /// Keep `r`, a reading whose turn began at `began`, unless one that began later finished first.
    fn remember(&self, began: std::time::Instant, r: &BacklogReading) {
        let mut last = self.last.lock().unwrap_or_else(|p| p.into_inner());
        if last.as_ref().map_or(true, |(at, _)| *at <= began) {
            *last = Some((began, r.clone()));
        }
    }

    /// Read the window in the background, for a reading that was cut off
    /// ([`BacklogSource::read_within`]): what it fetches is cached, so the next reading (the
    /// fulfil's next round, its stuck detector, a claim gate) finds the window read. In the pacer's
    /// default lane, behind every held lock's, lock and pre-claim request, so it holds none of
    /// them, and nothing waits for it; one at a time, and for at most two minutes.
    pub fn read_in_background(self: &Arc<Self>, client: &ChainClient) {
        if self.background.swap(true, Ordering::AcqRel) {
            return;
        }
        // Cleared however the task ends (also when the runtime drops it).
        struct Running(Arc<BacklogReader>);
        impl Drop for Running {
            fn drop(&mut self) {
                self.0.background.store(false, Ordering::Release);
            }
        }
        let running = Running(self.clone());
        let client = client.clone();
        tokio::spawn(crate::rpc_meter::with_lane(
            crate::rpc_meter::Lane::Default,
            async move {
                match tokio::time::timeout(BACKGROUND_READING_LIMIT, running.0.read(&client)).await
                {
                    Ok(r) => tracing::debug!(
                        "DA backlog read in the background: {:?} ({} blocks fetched)",
                        r.backlog,
                        r.blocks_fetched
                    ),
                    Err(_) => tracing::debug!(
                        "DA backlog background reading stopped after {} s; what it read is cached",
                        BACKGROUND_READING_LIMIT.as_secs()
                    ),
                }
                drop(running);
            },
        ));
    }

    /// The cache. Never held across an `.await`.
    fn cache(&self) -> std::sync::MutexGuard<'_, BlockCache> {
        self.cache.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// One reading. Never fails: whatever cannot be read leaves the backlog [`Backlog::Unknown`]
    /// (with a [`BacklogReading::note`]), and a failed header read leaves the lag `None`.
    ///
    /// It takes as long as the endpoint takes to serve every unposted block not cached yet (up to
    /// [`BacklogConfig::max_blocks`] receipt reads, one after the other). Dropped part-way, it
    /// leaves what it read cached. One that finishes is kept as the reader's latest
    /// ([`Self::recent`]).
    pub async fn read(&self, client: &ChainClient) -> BacklogReading {
        // Taken before the headers are read: a reading that waited here starts from the head as it
        // is once its turn comes, with the blocks the one before it fetched already cached.
        let _turn = self.turns[crate::rpc_meter::current_lane() as usize]
            .lock()
            .await;
        let began = std::time::Instant::now();
        let r = self.read_window(client).await;
        self.remember(began, &r);
        r
    }

    /// [`Self::read`] once its turn has come.
    async fn read_window(&self, client: &ChainClient) -> BacklogReading {
        let own = client.da_book().unmined_bytes();
        let mut r = BacklogReading::fixed(Backlog::Unknown, None);
        r.own_unmined_bytes = own;
        let unknown = |mut r: BacklogReading, why: String| {
            r.backlog = Backlog::Unknown;
            r.chain_bytes = None;
            r.note = Some(why);
            r
        };
        let lag = match client.safe_head_lag().await {
            Ok(l) => l,
            Err(e) => return unknown(r, format!("head/safe read failed: {e:#}")),
        };
        r.head = Some(lag.head);
        r.head_timestamp = Some(lag.head_timestamp);
        r.safe = Some(lag.safe);
        r.safe_timestamp = Some(lag.safe_timestamp);
        r.safe_lag_secs = Some(lag.lag_secs());
        if lag.safe > lag.head {
            return unknown(
                r,
                format!("safe block {} above the head {}", lag.safe, lag.head),
            );
        }
        let window = lag.head - lag.safe;
        if window > self.cfg.max_blocks {
            return unknown(
                r,
                format!(
                    "{window} unposted blocks exceed the scan cap of {}: above threshold",
                    self.cfg.max_blocks
                ),
            );
        }
        // The first unposted block. A safe head at the top of its range (no chain has one: a lying or
        // broken endpoint) has none: `safe + 1` would wrap to block 0, and the ranges below to every
        // block number there is.
        let Some(unposted_from) = lag.safe.checked_add(1) else {
            return unknown(r, format!("safe block {} is out of range", lag.safe));
        };
        let reorged = || "the unposted blocks changed during the reading (a reorg)".to_string();
        // This reading's own copy of its window: what is cached now, then what it fetches. Another
        // reading may drop posted blocks from the cache meanwhile; it cannot change these.
        let (mut epoch, mut have) = {
            let mut cache = self.cache();
            // Posted blocks no longer count; a changed head is a reorg.
            cache.blocks.retain(|n, _| *n > lag.safe);
            if cache
                .blocks
                .get(&lag.head)
                .and_then(|b| b.hash)
                .is_some_and(|h| h != lag.head_hash)
            {
                cache.reset();
            }
            let have: BTreeMap<u64, BlockDa> = cache
                .blocks
                .range(unposted_from..=lag.head)
                .map(|(n, b)| (*n, b.clone()))
                .collect();
            (cache.epoch, have)
        };
        let mut missing: Vec<u64> = (unposted_from..=lag.head)
            .filter(|n| !have.contains_key(n))
            .collect();
        // The new blocks must extend the cached ones.
        if let Some(&first) = missing.first() {
            let below = first
                .checked_sub(1)
                .and_then(|p| have.get(&p))
                .and_then(|b| b.hash);
            if let Some(cached) = below {
                match client
                    .provider
                    .get_block_by_number(BlockNumberOrTag::Number(first))
                    .await
                {
                    Ok(Some(b)) if b.header.parent_hash == cached => {}
                    Ok(Some(_)) => {
                        let mut cache = self.cache();
                        if cache.epoch != epoch {
                            return unknown(r, reorged());
                        }
                        epoch = cache.reset();
                        have.clear();
                        missing = (unposted_from..=lag.head).collect();
                    }
                    Ok(None) => return unknown(r, format!("block {first} not served")),
                    Err(e) => return unknown(r, format!("block {first} read failed: {e:#}")),
                }
            }
        }
        for n in missing {
            {
                let cache = self.cache();
                if cache.epoch != epoch {
                    return unknown(r, reorged());
                }
                // A reading in another lane fetched it meanwhile.
                if let Some(b) = cache.blocks.get(&n) {
                    have.insert(n, b.clone());
                    continue;
                }
            }
            let receipts: serde_json::Value = match client
                .provider
                .raw_request("eth_getBlockReceipts".into(), (format!("0x{n:x}"),))
                .await
            {
                Ok(v) => v,
                Err(e) => return unknown(r, format!("eth_getBlockReceipts({n}) failed: {e:#}")),
            };
            r.blocks_fetched += 1;
            let Some(list) = receipts.as_array() else {
                return unknown(r, format!("eth_getBlockReceipts({n}) returned no list"));
            };
            let block = block_da(list, n);
            {
                let mut cache = self.cache();
                if cache.epoch != epoch {
                    return unknown(r, reorged());
                }
                cache.blocks.insert(n, block.clone());
            }
            have.insert(n, block);
        }
        // A head that moved under the scan.
        if have
            .get(&lag.head)
            .and_then(|b| b.hash)
            .is_some_and(|h| h != lag.head_hash)
        {
            let mut cache = self.cache();
            if cache.epoch == epoch {
                cache.reset();
            }
            return unknown(
                r,
                format!("block {} changed during the scan (a reorg)", lag.head),
            );
        }
        let mut sum: u64 = 0;
        for n in unposted_from..=lag.head {
            match have.get(&n) {
                Some(b) => {
                    if let Some(why) = &b.unreadable {
                        return unknown(r, why.clone());
                    }
                    sum = sum.saturating_add(b.bytes);
                }
                None => return unknown(r, format!("block {n} missing from the scan")),
            }
        }
        r.chain_bytes = Some(sum);
        r.backlog = Backlog::Known(sum.saturating_add(own));
        r
    }
}

/// Parse a JSON-RPC quantity (`"0x..."`).
fn qty(v: &serde_json::Value) -> Option<u64> {
    let s = v.as_str()?.strip_prefix("0x")?;
    u64::from_str_radix(s, 16).ok()
}

/// One block's DA bytes from its receipts, as `check-l2-lag.sh` counts them: system types skipped
/// whatever their fields; a user type without `l1GasUsed` makes the block unreadable (the endpoint is
/// not an OP Stack Fjord node); another type counts when it carries `l1GasUsed`.
pub fn block_da(receipts: &[serde_json::Value], number: u64) -> BlockDa {
    let mut out = BlockDa {
        hash: None,
        bytes: 0,
        unreadable: None,
    };
    for rc in receipts {
        let hash = rc
            .get("blockHash")
            .and_then(|h| h.as_str())
            .and_then(|h| h.parse::<B256>().ok());
        if out.hash.is_none() {
            out.hash = hash;
        }
        if rc.get("blockNumber").and_then(qty) != Some(number)
            || (hash.is_some() && hash != out.hash)
        {
            out.unreadable = Some(format!("block {number}: a receipt of another block"));
            return out;
        }
        let ty = rc.get("type").map_or(Some(0), qty);
        let Some(ty) = ty else {
            out.unreadable = Some(format!("block {number}: a receipt with a malformed type"));
            return out;
        };
        if SYSTEM_TX_TYPES.contains(&ty) {
            continue;
        }
        match rc.get("l1GasUsed").filter(|v| !v.is_null()) {
            Some(g) => match qty(g) {
                Some(g) => out.bytes = out.bytes.saturating_add(g / 16),
                None => {
                    out.unreadable = Some(format!("block {number}: a malformed l1GasUsed"));
                    return out;
                }
            },
            None if USER_TX_TYPES.contains(&ty) => {
                out.unreadable = Some(format!(
                    "block {number}: a type-{ty:#x} receipt without l1GasUsed (not an OP Stack Fjord \
                     node: the backlog cannot be estimated)"
                ));
                return out;
            }
            None => {} // an unknown type without l1GasUsed: no DA footprint we can count
        }
    }
    out
}

/// How old a complete backlog reading may be to stand in for a planning reading that was cut off
/// ([`BacklogSource::read_for_planning`]): the backlog moves by blocks, not by seconds, and a
/// reading this old is closer to the truth than "unknown".
pub const STALE_READING: Duration = Duration::from_secs(120);

/// Where the fulfil path gets its backlog readings.
#[derive(Clone)]
pub enum BacklogSource {
    /// Read the chain (§13.5).
    Reader(Arc<BacklogReader>),
    /// A fixed reading: an operator override on a node that cannot serve the reading, or a test.
    Fixed(BacklogReading),
}

impl BacklogSource {
    pub async fn read(&self, client: &ChainClient) -> BacklogReading {
        match self {
            BacklogSource::Reader(r) => r.read(client).await,
            BacklogSource::Fixed(r) => r.clone(),
        }
    }

    /// [`Self::read`] for a caller that waits at most `wait` for it (see [`FULFIL_DA_WAIT`]): a
    /// chain reading not done by then is [`Backlog::Unknown`] and [`BacklogReading::cut_off`] (no
    /// lag, a note saying so). What it fetched stays cached, and the rest of the window is read in
    /// the background ([`BacklogReader::read_in_background`]). The cut-off part ran in the
    /// caller's pacer lane.
    pub async fn read_within(&self, client: &ChainClient, wait: Duration) -> BacklogReading {
        let reader = match self {
            BacklogSource::Reader(r) => r,
            BacklogSource::Fixed(r) => return r.clone(),
        };
        let unknown = |why: String| {
            let mut r = BacklogReading::fixed(Backlog::Unknown, None);
            r.own_unmined_bytes = client.da_book().unmined_bytes();
            r.note = Some(why);
            r.cut_off = true;
            r
        };
        if wait.is_zero() {
            return unknown("no time was left for a backlog reading".into());
        }
        match tokio::time::timeout(wait, reader.read(client)).await {
            Ok(r) => r,
            Err(_) => {
                reader.read_in_background(client);
                unknown(format!(
                    "the backlog reading did not finish within {} ms (it goes on in the \
                     background)",
                    wait.as_millis()
                ))
            }
        }
    }

    /// A reading for a caller that plans on it and waits at most `wait` for it (the session
    /// uploader's bands, the Keccak STARK claim gate; see [`FULFIL_DA_WAIT`]). It is made in the
    /// pacer's default lane, whatever the caller's: readings in one lane take turns, so in the
    /// held-lock lane it would take a fulfil's turn, and in the pre-claim lane (one request a
    /// second at the default rate) a refresh of a few new blocks would be cut off almost every
    /// time. One cut off gives way to the reader's latest complete reading
    /// ([`BacklogReader::recent`]: any caller's, the background reading's included) while that is
    /// at most [`STALE_READING`] old; else it stands ([`Backlog::Unknown`]).
    pub async fn read_for_planning(&self, client: &ChainClient, wait: Duration) -> BacklogReading {
        let fresh = crate::rpc_meter::with_lane(
            crate::rpc_meter::Lane::Default,
            self.read_within(client, wait),
        )
        .await;
        match self {
            BacklogSource::Reader(reader) if fresh.cut_off => {
                reader.recent(STALE_READING).unwrap_or(fresh)
            }
            _ => fresh,
        }
    }
}

// ── the DA nonce rule ─────────────────────────────────────────────────────────

/// The DA nonce rule (§5.5): a LARGE fulfil (above [`STANDARD_FULFIL_DA_BYTES`]) is sent only as
/// this key's highest pending nonce; if it stays unmined while the head advances, or the safe-head
/// lag passes 600 s, it is replaced at its nonce by a minimal self-transfer so later nonces proceed,
/// and re-sent when the throttle clears.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonceRuleConfig {
    /// Blocks an accepted large fulfil may stay unmined before it is replaced.
    pub unmined_blocks: u64,
    /// Above this safe-head lag, an unmined large fulfil that has missed a block is replaced at once.
    pub safe_lag_secs: u64,
    /// After a replacement, re-send once this many blocks passed even if the throttle cannot be read
    /// (or the lag stays high): ignorance must not hold a fulfil to its deadline.
    pub resend_backoff_blocks: u64,
    /// Replace on the head-advance trigger only if the throttle could be what holds the fulfil (the
    /// reading is unknown, or its live cap is below the fulfil). A fulfil held out by ordinary
    /// blockspace competition keeps its fee ladder: replacing it would restart the ladder at the
    /// bottom, and make holding it out cheap (INTERACTION_GUIDE §6).
    pub require_da_evidence: bool,
    /// The same for the safe-lag trigger, and after a replacement a reading that shows the fulfil
    /// fits re-sends it whatever the lag ([`Self::resend`]). Off in §5.5's rule (the witness
    /// path's): a high lag alone replaces there, and holds the re-send. On for inline fulfils
    /// ([`Self::inline`]).
    pub safe_lag_requires_da_evidence: bool,
}

impl Default for NonceRuleConfig {
    fn default() -> Self {
        Self {
            unmined_blocks: DEFAULT_UNMINED_BLOCKS,
            safe_lag_secs: SAFE_LAG_REPLACE_SECS,
            resend_backoff_blocks: DEFAULT_RESEND_BACKOFF_BLOCKS,
            require_da_evidence: true,
            safe_lag_requires_da_evidence: false,
        }
    }
}

impl NonceRuleConfig {
    /// The rule an inline fulfil is sent under: §5.5's, except that a high safe-head lag replaces
    /// it only with the head-advance trigger's evidence (a reading that does not show it fits),
    /// and does not hold the re-send of one a reading shows fits. A lag over 600 s is a batcher
    /// that has not posted for 10 minutes, which on a quiet chain leaves the backlog far below the
    /// throttle: replacing a fulfil that missed one block then held it for up to 50 blocks (10
    /// minutes) each time, where a reading that shows it fits now keeps it pooled on its fee
    /// ladder, or sends it again. A reading the chain answers as unknown (a lag past the 150-block
    /// scan cap, 30 minutes) still replaces it as before.
    pub fn inline() -> Self {
        Self {
            safe_lag_requires_da_evidence: true,
            ..Self::default()
        }
    }

    /// Whether [`Self::verdict`] reads its `filter` for a fulfil unmined for `blocks` blocks at a
    /// safe-head lag of `safe_lag_secs`, i.e. whether the detector needs a backlog reading for it.
    pub fn reads_backlog(&self, blocks: u64, safe_lag_secs: Option<u64>) -> bool {
        let head_advanced = self.require_da_evidence && blocks >= self.unmined_blocks.max(1);
        let lagging = self.safe_lag_requires_da_evidence
            && blocks >= 1
            && safe_lag_secs.is_some_and(|s| s > self.safe_lag_secs);
        head_advanced || lagging
    }
}

/// What the detector saw (see [`ChainClient::observe_pending`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingObservation {
    /// The head block number.
    pub head: u64,
    /// This key's MINED transaction count at the head: a nonce below it is consumed.
    pub mined_count: u64,
    /// `ts(latest) - ts(safe)`, if the safe header was read.
    pub safe_lag_secs: Option<u64>,
}

/// Why a large fulfil is replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StuckReason {
    /// Unmined while the head advanced this many blocks since its first acceptance.
    HeadAdvanced { blocks: u64 },
    /// Unmined across a block while the safe-head lag is this high.
    SafeLag { secs: u64, blocks: u64 },
}

impl std::fmt::Display for StuckReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StuckReason::HeadAdvanced { blocks } => {
                write!(f, "unmined while the head advanced {blocks} blocks")
            }
            StuckReason::SafeLag { secs, blocks } => write!(
                f,
                "unmined for {blocks} block(s) with the safe-head lag at {secs} s"
            ),
        }
    }
}

/// The detector's verdict on one accepted large fulfil.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StuckVerdict {
    /// Its nonce is consumed (by it, or by a replacement).
    Mined,
    /// Still unmined, not yet replaceable.
    Waiting { blocks_unmined: u64 },
    /// Replace it at its nonce.
    Replace(StuckReason),
}

/// A send gate's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gate {
    Send,
    Hold(String),
}

impl NonceRuleConfig {
    /// The verdict on the fulfil at `nonce`, first accepted at head `first_head`, given `obs` and
    /// `filter` — [`Backlog::would_filter`] of a fresh reading (`None`: unknown, which counts as
    /// evidence). The caller may pass anything for `filter` where [`Self::reads_backlog`] says it
    /// is not read.
    pub fn verdict(
        &self,
        nonce: u64,
        first_head: u64,
        obs: PendingObservation,
        filter: Option<bool>,
    ) -> StuckVerdict {
        if obs.mined_count > nonce {
            return StuckVerdict::Mined;
        }
        let blocks = obs.head.saturating_sub(first_head);
        if let Some(secs) = obs.safe_lag_secs {
            if blocks >= 1
                && secs > self.safe_lag_secs
                && (!self.safe_lag_requires_da_evidence || filter != Some(false))
            {
                return StuckVerdict::Replace(StuckReason::SafeLag { secs, blocks });
            }
        }
        if blocks >= self.unmined_blocks.max(1)
            && (!self.require_da_evidence || filter != Some(false))
        {
            return StuckVerdict::Replace(StuckReason::HeadAdvanced { blocks });
        }
        StuckVerdict::Waiting {
            blocks_unmined: blocks,
        }
    }

    /// Before the FIRST send of a large fulfil: hold only on positive evidence that the throttle
    /// would filter it. An unknown reading never holds a fulfil (the detector bounds what a filtered
    /// one costs; holding on ignorance could hold it to its deadline).
    pub fn presend(&self, estimated: u64, backlog: Backlog) -> Gate {
        match backlog.would_filter(estimated) {
            Some(true) => Gate::Hold(format!(
                "the live DA cap is below this fulfil's {estimated} estimated bytes ({backlog:?})"
            )),
            _ => Gate::Send,
        }
    }

    /// After a replacement at head `replaced_at`: re-send once the throttle provably clears (a known
    /// reading that fits and, unless [`Self::safe_lag_requires_da_evidence`], a safe-head lag at or
    /// under the limit); hold while it provably filters; otherwise re-send after
    /// [`Self::resend_backoff_blocks`].
    pub fn resend(
        &self,
        replaced_at: u64,
        head: u64,
        estimated: u64,
        backlog: Backlog,
        safe_lag_secs: Option<u64>,
    ) -> Gate {
        match backlog.would_filter(estimated) {
            Some(true) => {
                return Gate::Hold(format!(
                    "the live DA cap is still below this fulfil's {estimated} estimated bytes \
                     ({backlog:?})"
                ))
            }
            Some(false)
                if self.safe_lag_requires_da_evidence
                    || safe_lag_secs.is_some_and(|s| s <= self.safe_lag_secs) =>
            {
                return Gate::Send
            }
            _ => {}
        }
        let waited = head.saturating_sub(replaced_at);
        if waited >= self.resend_backoff_blocks {
            Gate::Send
        } else {
            Gate::Hold(format!(
                "throttle not provably clear ({backlog:?}, safe-head lag {safe_lag_secs:?} s): \
                 {waited}/{} blocks of back-off since the replacement",
                self.resend_backoff_blocks
            ))
        }
    }
}

// ── this key's fulfils ────────────────────────────────────────────────────────

/// One accepted fulfil at a nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaSend {
    pub job_id: B256,
    pub nonce: u64,
    pub estimated_bytes: u64,
    /// The head when the node first accepted a fulfil at this nonce (re-publishes keep it).
    pub first_accepted_head: u64,
    /// The stuck detector's backlog readings for this fulfil cut off in a row
    /// ([`DaSendBook::note_detector_cut_off`]). Kept with the fulfil, so a new send call for it
    /// (a published fulfil not mined yet is sent again by the next call) goes on counting.
    pub detector_cut_offs: u32,
}

impl DaSend {
    pub fn is_large(&self) -> bool {
        self.estimated_bytes > STANDARD_FULFIL_DA_BYTES
    }
}

/// A large fulfil replaced by a self-transfer, waiting to be re-sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Replaced {
    pub nonce: u64,
    /// The head the replacement was decided at.
    pub head: u64,
    pub estimated_bytes: u64,
}

/// This key's hashed fulfils as the DA rules track them (held by [`ChainClient`], shared across its
/// clones). Small: one entry per fulfil in flight.
#[derive(Debug, Default)]
pub struct DaSendBook {
    sends: BTreeMap<u64, DaSend>,
    replaced: HashMap<B256, Replaced>,
}

impl DaSendBook {
    /// Record an accepted fulfil at `nonce`, keeping the first acceptance's head across re-publishes.
    pub fn note_accepted(
        &mut self,
        job_id: B256,
        nonce: u64,
        estimated_bytes: u64,
        head: u64,
    ) -> DaSend {
        let e = self.sends.entry(nonce).or_insert(DaSend {
            job_id,
            nonce,
            estimated_bytes,
            first_accepted_head: head,
            detector_cut_offs: 0,
        });
        if e.job_id != job_id {
            // The nonce now carries another job's fulfil: a fresh acceptance.
            *e = DaSend {
                job_id,
                nonce,
                estimated_bytes,
                first_accepted_head: head,
                detector_cut_offs: 0,
            };
        }
        e.estimated_bytes = e.estimated_bytes.max(estimated_bytes);
        *e
    }

    /// Whether an accepted fulfil is recorded at `nonce`.
    pub fn get(&self, nonce: u64) -> Option<DaSend> {
        self.sends.get(&nonce).copied()
    }

    pub fn forget(&mut self, nonce: u64) {
        self.sends.remove(&nonce);
    }

    /// The stuck detector's backlog reading for the fulfil at `nonce` was cut off by its wait:
    /// how many in a row now, this one included (0: no fulfil is recorded there).
    pub fn note_detector_cut_off(&mut self, nonce: u64) -> u32 {
        self.sends.get_mut(&nonce).map_or(0, |s| {
            s.detector_cut_offs = s.detector_cut_offs.saturating_add(1);
            s.detector_cut_offs
        })
    }

    /// The stuck detector took a reading for the fulfil at `nonce` as evidence: the next cut-off
    /// is the first in a row again.
    pub fn clear_detector_cut_offs(&mut self, nonce: u64) {
        if let Some(s) = self.sends.get_mut(&nonce) {
            s.detector_cut_offs = 0;
        }
    }

    /// Forget every send of `job_id` (settled, or the lock is gone).
    pub fn forget_job(&mut self, job_id: B256) {
        self.sends.retain(|_, s| s.job_id != job_id);
        self.replaced.remove(&job_id);
    }

    /// Drop sends whose nonce is consumed (below the mined count).
    pub fn prune_mined(&mut self, mined_count: u64) {
        self.sends.retain(|n, _| *n >= mined_count);
    }

    /// This key's unmined fulfil estimates, for the backlog reading.
    pub fn unmined_bytes(&self) -> u64 {
        self.sends
            .values()
            .fold(0u64, |acc, s| acc.saturating_add(s.estimated_bytes))
    }

    /// The lowest large fulfil still unmined, if any — a claim gate may hold new claims behind it
    /// (they would queue behind a fulfil the throttle may be filtering).
    pub fn large_pending(&self) -> Option<DaSend> {
        self.sends.values().find(|s| s.is_large()).copied()
    }

    pub fn note_replaced(&mut self, job_id: B256, r: Replaced) {
        self.sends.remove(&r.nonce);
        self.replaced.insert(job_id, r);
    }

    pub fn replaced(&self, job_id: B256) -> Option<Replaced> {
        self.replaced.get(&job_id).copied()
    }

    pub fn clear_replaced(&mut self, job_id: B256) {
        self.replaced.remove(&job_id);
    }
}

// ── the detector ──────────────────────────────────────────────────────────────

/// The head and the safe head, read one after the other on the same endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SafeHeadLag {
    pub head: u64,
    pub head_timestamp: u64,
    pub head_hash: B256,
    pub safe: u64,
    pub safe_timestamp: u64,
}

impl SafeHeadLag {
    /// `ts(latest) - ts(safe)`: the reading `check-l2-lag.sh`, `check-lift-tx.sh` and the reference
    /// daemons share.
    pub fn lag_secs(&self) -> u64 {
        self.head_timestamp.saturating_sub(self.safe_timestamp)
    }
}

impl ChainClient {
    /// The safe-head lag (two header reads). Also records the head's chain time.
    pub async fn safe_head_lag(&self) -> Result<SafeHeadLag> {
        let head = self
            .provider
            .get_block_by_number(BlockNumberOrTag::Latest)
            .await
            .context("latest block")?
            .context("no latest block")?;
        crate::client::note_chain_time(head.header.timestamp);
        let safe = self
            .provider
            .get_block_by_number(BlockNumberOrTag::Safe)
            .await
            .context("safe block")?
            .context("the endpoint serves no safe block")?;
        Ok(SafeHeadLag {
            head: head.header.number,
            head_timestamp: head.header.timestamp,
            head_hash: head.header.hash,
            safe: safe.header.number,
            safe_timestamp: safe.header.timestamp,
        })
    }

    /// The detector's reading for pending-but-unmined transactions: the head, this key's mined count
    /// AT that head, and the safe-head lag. A nonce below `mined_count` is consumed; a nonce at or
    /// above it that was accepted at head `h` has been unmined for `head - h` blocks. Also prunes
    /// consumed nonces from the [`DaSendBook`]. Three reads.
    pub async fn observe_pending(&self) -> Result<PendingObservation> {
        let lag = self.safe_head_lag().await;
        let head = match &lag {
            Ok(l) => l.head,
            Err(_) => self
                .provider
                .get_block_number()
                .await
                .context("block number")?,
        };
        let mined_count = self
            .provider
            .get_transaction_count(self.address)
            .block_id(alloy::eips::BlockId::number(head))
            .await
            .context("mined transaction count")?;
        self.da_book().prune_mined(mined_count);
        Ok(PendingObservation {
            head,
            mined_count,
            safe_lag_secs: lag.ok().map(|l| l.lag_secs()),
        })
    }

    /// Whether the node holds `tx_hash` unmined: known (`eth_getTransactionByHash` answers) and in no
    /// block. `false` for a mined, dropped or replaced transaction.
    pub async fn tx_pending_in_pool(&self, tx_hash: B256) -> Result<bool> {
        let tx = self
            .provider
            .get_transaction_by_hash(tx_hash)
            .await
            .context("eth_getTransactionByHash")?;
        Ok(tx.is_some_and(|t| t.block_number.is_none()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_curve_matches_the_runbook() {
        // No cap at or below 3.2 MB.
        assert_eq!(live_tx_cap(0), None);
        assert_eq!(live_tx_cap(3_200_000), None);
        // 20,000 from the first throttled update.
        assert_eq!(live_tx_cap(3_200_001), Some(19_999));
        assert_eq!(live_tx_cap(3_210_000), Some(19_999));
        // Quadratic: a quarter of the drop at the midpoint, not half.
        assert_eq!(live_tx_cap(8_000_000), Some(20_000 - 19_850 / 4 - 1));
        // 150 from 12.8 MB on.
        assert_eq!(live_tx_cap(12_800_000), Some(150));
        assert_eq!(live_tx_cap(u64::MAX), Some(150));
        // The runbook's equilibrium points: 6.78 MB -> 17,240, 10.49 MB -> 8,540 (its rounding).
        let at = |b: u64| live_tx_cap(b).unwrap() as i64;
        assert!((at(6_780_000) - 17_240).abs() <= 2, "{}", at(6_780_000));
        assert!((at(10_490_000) - 8_540).abs() <= 25, "{}", at(10_490_000));
        // Non-increasing everywhere.
        let mut last = u64::MAX;
        for b in (3_200_001..13_000_000).step_by(37_013) {
            let c = live_tx_cap(b).unwrap();
            assert!(c <= last);
            last = c;
        }
        // The same figures check-l2-lag.sh prints (float arithmetic, int()).
        for b in [3_300_000u64, 5_000_000, 9_999_999, 12_000_000] {
            let lin = ((b - 3_200_000) as f64 / 9_600_000.0).min(1.0);
            let want = (20_000.0 - lin * lin * 19_850.0) as u64;
            let got = live_tx_cap(b).unwrap();
            assert!(got.abs_diff(want) <= 1, "{b}: {got} vs {want}");
        }
    }

    #[test]
    fn the_batcher_view_is_the_conservative_one() {
        assert_eq!(batcher_view(1_000_000), 1_159_000);
        // 2.75 MB measured is the 3.2 MB threshold as the batcher may count it.
        assert!(live_tx_cap(batcher_view(2_750_000)).is_none());
        assert!(live_tx_cap(batcher_view(2_770_000)).is_some());
        assert_eq!(batcher_view(u64::MAX), u64::MAX / 1_000);
    }

    #[test]
    fn the_cap_policy() {
        let p = DaCapPolicy::default();
        assert_eq!(p.cap_bytes(), 2_048);
        // Under the hold level: the operator cap only.
        assert_eq!(
            p.fulfil_fits(2_048, Backlog::Known(0)),
            Decision::Fits { cap: 2_048 }
        );
        assert_eq!(
            p.fulfil_fits(2_049, Backlog::Known(0)),
            Decision::Skip(SkipReason::OverOperatorCap {
                estimated: 2_049,
                cap: 2_048
            })
        );
        assert!(p.fulfil_fits(2_048, Backlog::Known(2_500_000)).fits());
        // Above it but below the throttle at the batcher's view: still the operator cap.
        assert_eq!(
            p.fulfil_fits(2_000, Backlog::Known(2_600_000)),
            Decision::Fits { cap: 2_048 }
        );
        // Deep in the throttle: the live cap.
        let b = 10_865_000; // batcher view 12.59 MB -> cap 998
        let live = live_tx_cap(batcher_view(b)).unwrap();
        assert!(live < 2_048 && live > 600, "{live}");
        assert_eq!(
            p.fulfil_fits(600, Backlog::Known(b)),
            Decision::Fits {
                cap: 2_048.min(live)
            }
        );
        let big = DaCapPolicy::new(8_500).unwrap();
        assert_eq!(
            big.fulfil_fits(live + 1, Backlog::Known(b)),
            Decision::Skip(SkipReason::OverLiveCap {
                estimated: live + 1,
                live_cap: live,
                backlog: b
            })
        );
        // Unknown or partial: above threshold at the worst case.
        for bl in [Backlog::Unknown, Backlog::AtLeast(0)] {
            assert_eq!(
                p.fulfil_fits(455, bl),
                Decision::Skip(SkipReason::BacklogUnknown {
                    estimated: 455,
                    worst_case_cap: 150
                })
            );
            assert!(p.fulfil_fits(150, bl).fits());
        }
        // The skip mode.
        let skip = DaCapPolicy {
            above_hold: AboveHold::Skip,
            ..DaCapPolicy::default()
        };
        assert_eq!(
            skip.fulfil_fits(455, Backlog::Known(2_600_000)),
            Decision::Skip(SkipReason::AboveHold { backlog: 2_600_000 })
        );
        assert!(skip.fulfil_fits(455, Backlog::Known(2_400_000)).fits());
        // Configuration bounds.
        assert!(DaCapPolicy::new(8_501).is_err());
        assert!(DaCapPolicy::new(0).is_err());
        assert_eq!(DaCapPolicy::new(8_500).unwrap().cap_bytes(), 8_500);
    }

    #[test]
    fn would_filter_only_on_proof() {
        assert_eq!(Backlog::Known(0).would_filter(50_000), Some(false));
        assert_eq!(Backlog::Known(12_000_000).would_filter(600), Some(true));
        assert_eq!(Backlog::Known(12_000_000).would_filter(150), Some(false));
        // A lower bound proves a filter, never its absence.
        assert_eq!(Backlog::AtLeast(12_000_000).would_filter(600), Some(true));
        assert_eq!(Backlog::AtLeast(0).would_filter(600), None);
        assert_eq!(Backlog::Unknown.would_filter(600), None);
    }

    fn obs(head: u64, mined: u64, lag: Option<u64>) -> PendingObservation {
        PendingObservation {
            head,
            mined_count: mined,
            safe_lag_secs: lag,
        }
    }

    #[test]
    fn the_stuck_verdict() {
        let c = NonceRuleConfig::default();
        // Mined (or replaced and mined): nothing to do.
        assert_eq!(
            c.verdict(7, 100, obs(200, 8, Some(9_999)), None),
            StuckVerdict::Mined
        );
        // Waiting under the block threshold.
        assert_eq!(
            c.verdict(7, 100, obs(109, 7, Some(30)), None),
            StuckVerdict::Waiting { blocks_unmined: 9 }
        );
        // The head advanced 10 blocks with the throttle possibly the cause.
        assert_eq!(
            c.verdict(7, 100, obs(110, 7, Some(30)), None),
            StuckVerdict::Replace(StuckReason::HeadAdvanced { blocks: 10 })
        );
        assert_eq!(
            c.verdict(7, 100, obs(110, 7, Some(30)), Some(true)),
            StuckVerdict::Replace(StuckReason::HeadAdvanced { blocks: 10 })
        );
        // ...but a known reading that cannot filter it: blockspace competition, keep the ladder.
        assert_eq!(
            c.verdict(7, 100, obs(140, 7, Some(30)), Some(false)),
            StuckVerdict::Waiting { blocks_unmined: 40 }
        );
        let literal = NonceRuleConfig {
            require_da_evidence: false,
            ..c
        };
        assert!(matches!(
            literal.verdict(7, 100, obs(110, 7, Some(30)), Some(false)),
            StuckVerdict::Replace(_)
        ));
        // The safe-head lag: at once, once the fulfil has missed a block.
        assert_eq!(
            c.verdict(7, 100, obs(100, 7, Some(601)), Some(false)),
            StuckVerdict::Waiting { blocks_unmined: 0 }
        );
        assert_eq!(
            c.verdict(7, 100, obs(101, 7, Some(601)), Some(false)),
            StuckVerdict::Replace(StuckReason::SafeLag {
                secs: 601,
                blocks: 1
            })
        );
        assert_eq!(
            c.verdict(7, 100, obs(101, 7, Some(600)), Some(false)),
            StuckVerdict::Waiting { blocks_unmined: 1 }
        );
        // A head read from a replica behind the acceptance never underflows.
        assert_eq!(
            c.verdict(7, 100, obs(90, 7, None), None),
            StuckVerdict::Waiting { blocks_unmined: 0 }
        );
    }

    /// Inline fulfils: a high safe-head lag replaces a fulfil only with the head-advance trigger's
    /// evidence. One a reading shows the throttle would let through stays on its fee ladder; an
    /// unknown reading, or one that shows it filtered, replaces it as §5.5's rule does.
    #[test]
    fn the_inline_safe_lag_trigger_needs_evidence() {
        let c = NonceRuleConfig::inline();
        assert_eq!(
            c.verdict(7, 100, obs(101, 7, Some(601)), Some(false)),
            StuckVerdict::Waiting { blocks_unmined: 1 }
        );
        for filter in [None, Some(true)] {
            assert_eq!(
                c.verdict(7, 100, obs(101, 7, Some(601)), filter),
                StuckVerdict::Replace(StuckReason::SafeLag {
                    secs: 601,
                    blocks: 1
                }),
                "{filter:?}"
            );
        }
        // Not before a missed block, nor at the limit.
        assert_eq!(
            c.verdict(7, 100, obs(100, 7, Some(9_999)), None),
            StuckVerdict::Waiting { blocks_unmined: 0 }
        );
        assert_eq!(
            c.verdict(7, 100, obs(101, 7, Some(600)), None),
            StuckVerdict::Waiting { blocks_unmined: 1 }
        );
        // The head-advance trigger is §5.5's.
        assert_eq!(
            c.verdict(7, 100, obs(140, 7, Some(9_999)), Some(false)),
            StuckVerdict::Waiting { blocks_unmined: 40 }
        );
        assert_eq!(
            c.verdict(7, 100, obs(110, 7, Some(30)), None),
            StuckVerdict::Replace(StuckReason::HeadAdvanced { blocks: 10 })
        );
        // The witness path keeps §5.5's: the lag alone replaces.
        assert!(!NonceRuleConfig::default().safe_lag_requires_da_evidence);
    }

    /// After a replacement, an inline fulfil a known reading shows fits is sent again whatever the
    /// lag; §5.5's rule waits for the lag to come down, or the back-off. Both hold on a reading
    /// that shows it filtered, and back off on an unknown one.
    #[test]
    fn an_inline_resend_follows_the_reading_not_the_lag() {
        let (inline, witness) = (NonceRuleConfig::inline(), NonceRuleConfig::default());
        for lag in [Some(30), Some(900), None] {
            assert_eq!(
                inline.resend(100, 101, 1_200, Backlog::Known(0), lag),
                Gate::Send,
                "{lag:?}"
            );
        }
        assert!(matches!(
            witness.resend(100, 101, 1_200, Backlog::Known(0), Some(900)),
            Gate::Hold(_)
        ));
        for c in [inline, witness] {
            assert!(matches!(
                c.resend(100, 10_000, 1_200, Backlog::Known(12_000_000), Some(30)),
                Gate::Hold(_)
            ));
            assert!(matches!(
                c.resend(100, 149, 1_200, Backlog::Unknown, Some(900)),
                Gate::Hold(_)
            ));
            assert_eq!(
                c.resend(100, 150, 1_200, Backlog::Unknown, Some(900)),
                Gate::Send
            );
        }
    }

    /// The reader keeps its latest complete reading, by when its turn began: one that began
    /// earlier and finished later does not replace it, a complete unknown (a lag past the scan
    /// cap) is an answer and does, and only one whose turn began within the age asked for is given.
    #[test]
    fn the_reader_keeps_its_latest_complete_reading() {
        let reader = BacklogReader::default();
        assert_eq!(reader.recent(STALE_READING), None);
        let t0 = std::time::Instant::now();
        let ms = |m: u64| t0 + Duration::from_millis(m);
        let (older, newer) = (
            BacklogReading::fixed(Backlog::Known(1_000), Some(60)),
            BacklogReading::fixed(Backlog::Known(1_234), Some(60)),
        );
        reader.remember(ms(2), &newer);
        reader.remember(ms(1), &older);
        assert_eq!(reader.recent(STALE_READING), Some(newer));
        let capped = BacklogReading::fixed(Backlog::Unknown, Some(3_000));
        reader.remember(ms(3), &capped);
        assert_eq!(reader.recent(STALE_READING), Some(capped));
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(reader.recent(Duration::from_millis(10)), None, "too old");
    }

    /// The stuck detector's cut-offs in a row are kept with the fulfil's entry: the next send call
    /// for the same fulfil (a re-publish) goes on counting. A reading taken as evidence, another
    /// job's fulfil at the nonce, or a replacement starts again.
    #[test]
    fn the_detectors_cut_offs_are_kept_with_the_fulfil() {
        let mut book = DaSendBook::default();
        let (job, other) = (B256::repeat_byte(1), B256::repeat_byte(2));
        assert_eq!(book.note_detector_cut_off(7), 0, "no fulfil there");
        book.note_accepted(job, 7, 1_200, 100);
        assert_eq!(book.note_detector_cut_off(7), 1);
        assert_eq!(book.note_detector_cut_off(7), 2);
        book.note_accepted(job, 7, 1_200, 130);
        assert_eq!(
            book.note_detector_cut_off(7),
            3,
            "a re-publish keeps the count"
        );
        book.clear_detector_cut_offs(7);
        assert_eq!(book.note_detector_cut_off(7), 1);
        book.note_accepted(other, 7, 1_200, 140);
        assert_eq!(book.note_detector_cut_off(7), 1, "another job's fulfil");
        book.note_replaced(
            other,
            Replaced {
                nonce: 7,
                head: 150,
                estimated_bytes: 1_200,
            },
        );
        book.note_accepted(other, 8, 1_200, 160);
        assert_eq!(
            book.note_detector_cut_off(8),
            1,
            "re-sent after a replacement"
        );
    }

    /// The detector reads the backlog exactly where a trigger needs the evidence.
    #[test]
    fn the_detector_reads_where_a_trigger_needs_evidence() {
        let witness = NonceRuleConfig::default();
        let inline = NonceRuleConfig::inline();
        for c in [witness, inline] {
            assert!(!c.reads_backlog(9, Some(30)));
            assert!(c.reads_backlog(10, Some(30)));
            assert!(c.reads_backlog(10, None));
            assert!(!c.reads_backlog(0, Some(9_999)));
        }
        // The lag trigger: evidence on the inline path only.
        assert!(!witness.reads_backlog(1, Some(601)));
        assert!(inline.reads_backlog(1, Some(601)));
        assert!(!inline.reads_backlog(1, Some(600)));
        assert!(!inline.reads_backlog(1, None));
        let literal = NonceRuleConfig {
            require_da_evidence: false,
            ..witness
        };
        assert!(!literal.reads_backlog(50, Some(30)));
    }

    /// Before a fulfil is broadcast its estimate carries no byte of its proof: the bytes in front
    /// of the Groth16 proof (a selector; SP1's exit code, vk root and proof nonce) as they are, the
    /// proof replaced by filler of its length.
    #[test]
    fn a_proven_seal_is_sized_with_its_proof_hidden() {
        let proof = incompressible(GROTH16_PROOF_LEN, b"the proof");
        let risc0 = [&[0x73, 0xc4, 0x57, 0xba][..], &proof[..]].concat();
        let sp1 = [
            &[0xa4, 0x59, 0x4c, 0x59][..],
            &[0u8; 32][..],
            &incompressible(32, b"vk root")[..],
            &[0u8; 32][..],
            &proof[..],
        ]
        .concat();
        assert_eq!(sp1.len(), crate::binding::SP1_GROTH16_SEAL_BYTES);
        for seal in [&risc0, &sp1] {
            let hidden = SealSpec::proof_hidden(seal).bytes();
            assert_eq!(hidden.len(), seal.len());
            let front = seal.len() - GROTH16_PROOF_LEN;
            assert_eq!(hidden[..front], seal[..front]);
            assert_ne!(hidden[front..], seal[front..]);
            // No run of the proof survives.
            let shown = hidden.windows(8).any(|w| proof.windows(8).any(|p| p == w));
            assert!(!shown, "a piece of the proof is in the spec");
            // ...and the filler is as incompressible as the proof was.
            let mut seen = std::collections::HashSet::new();
            assert!(hidden[front..].windows(8).all(|w| seen.insert(w.to_vec())));
        }
        // Shorter than a proof (a single-leg Keccak STARK selector): filler of its length.
        let short = SealSpec::proof_hidden(&[0x0b, 0xd8, 0xee, 0x7e]).bytes();
        assert_eq!(short.len(), 4);
        assert_ne!(short[..], [0x0b, 0xd8, 0xee, 0x7e]);
        assert!(SealSpec::proof_hidden(&[]).bytes().is_empty());
    }

    /// When the oracle cannot be read, a standard fulfil is not large: the size-only bound of the
    /// real calldata is held to the standard shapes' bound, not to the 600-byte line it always
    /// exceeds (a standard RISC Zero fulfil bounds at 830).
    #[test]
    fn a_failed_estimate_leaves_a_standard_fulfil_standard() {
        let standard = standard_fulfil_da_upper_bound();
        assert_eq!(standard, 917);
        let router = Address::repeat_byte(0xcc);
        // What the fulfil path computes for the calldata it is about to send.
        let bound = |journal: usize, callback: usize, seal: usize| {
            let d = sized_descriptor(4_096, callback, 0);
            let calldata = crate::jobs::fulfill_job_hashed_calldata(
                B256::repeat_byte(9),
                &HashedFulfil::from_descriptor(&d),
                &incompressible(journal, b"journal"),
                &incompressible(seal, b"seal"),
            );
            da_bytes_upper_bound(conservative_fulfil_tx(743111, router, calldata).len())
        };
        let sp1 = crate::binding::SP1_GROTH16_SEAL_BYTES;
        assert_eq!(bound(32, 0, RISC0_GROTH16_SEAL_LEN), 830);
        assert!(bound(32, 0, RISC0_GROTH16_SEAL_LEN) > STANDARD_FULFIL_DA_BYTES);
        for (journal, seal) in [
            (32, RISC0_GROTH16_SEAL_LEN),
            (0, RISC0_GROTH16_SEAL_LEN),
            (128, RISC0_GROTH16_SEAL_LEN),
            (32, sp1),
            (32, 4),
        ] {
            assert!(
                bound(journal, 0, seal) <= standard,
                "journal {journal}, seal {seal}: {}",
                bound(journal, 0, seal)
            );
        }
        // Past the standard shapes: large.
        for (journal, callback, seal) in [
            (160, 0, RISC0_GROTH16_SEAL_LEN),
            (64, 0, sp1),
            (32, 1_024, RISC0_GROTH16_SEAL_LEN),
            (1_024, 0, RISC0_GROTH16_SEAL_LEN),
        ] {
            assert!(
                bound(journal, callback, seal) > standard,
                "journal {journal}, callback {callback}, seal {seal}"
            );
        }
    }

    #[test]
    fn the_send_gates() {
        let c = NonceRuleConfig::default();
        // First send: hold only on proof.
        assert_eq!(c.presend(1_200, Backlog::Unknown), Gate::Send);
        assert_eq!(c.presend(1_200, Backlog::Known(0)), Gate::Send);
        assert!(matches!(
            c.presend(1_200, Backlog::Known(12_000_000)),
            Gate::Hold(_)
        ));
        assert!(matches!(
            c.presend(1_200, Backlog::AtLeast(12_000_000)),
            Gate::Hold(_)
        ));
        // Re-send: at once when provably clear...
        assert_eq!(
            c.resend(100, 101, 1_200, Backlog::Known(0), Some(30)),
            Gate::Send
        );
        // ...never while provably filtered, however long...
        assert!(matches!(
            c.resend(100, 10_000, 1_200, Backlog::Known(12_000_000), Some(30)),
            Gate::Hold(_)
        ));
        // ...and after the back-off when unknown or the lag is high.
        assert!(matches!(
            c.resend(100, 149, 1_200, Backlog::Unknown, Some(30)),
            Gate::Hold(_)
        ));
        assert_eq!(
            c.resend(100, 150, 1_200, Backlog::Unknown, Some(30)),
            Gate::Send
        );
        assert!(matches!(
            c.resend(100, 120, 1_200, Backlog::Known(0), Some(900)),
            Gate::Hold(_)
        ));
        assert!(matches!(
            c.resend(100, 120, 1_200, Backlog::Known(0), None),
            Gate::Hold(_)
        ));
        assert_eq!(
            c.resend(100, 150, 1_200, Backlog::Known(0), Some(900)),
            Gate::Send
        );
    }

    #[test]
    fn the_send_book() {
        let mut b = DaSendBook::default();
        let j1 = B256::repeat_byte(1);
        let j2 = B256::repeat_byte(2);
        let s = b.note_accepted(j1, 7, 1_200, 100);
        assert!(s.is_large());
        // A re-publish keeps the first acceptance.
        assert_eq!(b.note_accepted(j1, 7, 1_190, 105).first_accepted_head, 100);
        assert_eq!(b.get(7).unwrap().estimated_bytes, 1_200);
        b.note_accepted(j2, 8, 500, 106);
        assert_eq!(b.unmined_bytes(), 1_700);
        assert_eq!(b.large_pending().map(|s| s.nonce), Some(7));
        // Another job at the same nonce is a fresh acceptance.
        assert_eq!(b.note_accepted(j2, 7, 300, 110).first_accepted_head, 110);
        assert_eq!(b.large_pending(), None);
        b.note_accepted(j1, 9, 1_000, 111);
        b.prune_mined(8);
        assert_eq!(b.get(7), None);
        assert!(b.get(8).is_some() && b.get(9).is_some());
        b.note_replaced(
            j1,
            Replaced {
                nonce: 9,
                head: 120,
                estimated_bytes: 1_000,
            },
        );
        assert_eq!(b.get(9), None);
        assert_eq!(b.replaced(j1).map(|r| r.head), Some(120));
        b.forget_job(j1);
        assert_eq!(b.replaced(j1), None);
        b.forget_job(j2);
        assert_eq!(b.unmined_bytes(), 0);
    }

    #[test]
    fn block_da_counts_user_receipts_like_check_l2_lag() {
        let h = format!("{:#x}", B256::repeat_byte(0xab));
        let rc = |ty: &str, l1: Option<u64>| {
            let mut v = json!({"type": ty, "blockNumber": "0x10", "blockHash": h});
            if let Some(g) = l1 {
                v["l1GasUsed"] = json!(format!("0x{g:x}"));
            }
            v
        };
        // Deposits, PoP payouts and BTC-attributes deposits are skipped; users counted /16.
        let b = block_da(
            &[
                rc("0x7e", None),
                rc("0x7c", None),
                rc("0x7d", Some(9_999)),
                rc("0x2", Some(1_600)),
                rc("0x0", Some(3_215)),
            ],
            16,
        );
        assert_eq!(b.unreadable, None);
        assert_eq!(b.bytes, 100 + 200);
        assert_eq!(b.hash, Some(B256::repeat_byte(0xab)));
        // A user receipt without l1GasUsed: not an OP Stack Fjord node.
        let b = block_da(&[rc("0x7e", None), rc("0x2", None)], 16);
        assert!(b.unreadable.unwrap().contains("not an OP Stack"));
        // An unknown type counts when it carries l1GasUsed, and is ignored otherwise.
        assert_eq!(block_da(&[rc("0x63", Some(320))], 16).bytes, 20);
        assert_eq!(block_da(&[rc("0x63", None)], 16).bytes, 0);
        // A receipt of another block.
        assert!(block_da(&[rc("0x2", Some(1_600))], 17).unreadable.is_some());
        // An empty block.
        assert_eq!(
            block_da(&[], 16),
            BlockDa {
                hash: None,
                bytes: 0,
                unreadable: None
            }
        );
    }

    #[test]
    fn the_unsigned_tx_is_the_signing_payload() {
        let to = Address::repeat_byte(0x11);
        let tx = unsigned_eip1559_tx(743111, 5, 21_000, 2, 1, to, Bytes::from_static(&[0xaa]));
        assert_eq!(tx[0], 0x02, "EIP-2718 type byte");
        // It is what a signer hashes.
        let t = TxEip1559 {
            chain_id: 743111,
            nonce: 5,
            gas_limit: 21_000,
            max_fee_per_gas: 2,
            max_priority_fee_per_gas: 1,
            to: TxKind::Call(to),
            value: U256::ZERO,
            access_list: Default::default(),
            input: Bytes::from_static(&[0xaa]),
        };
        assert_eq!(alloy::primitives::keccak256(&tx), t.signature_hash());
        // The conservative fields are at least as long as any real ones.
        let cd = Bytes::from(vec![0x55; 300]);
        let real = unsigned_eip1559_tx(
            743111,
            70_000,
            12_000_000,
            4_000_000_000_000,
            4_000_000_000,
            to,
            cd.clone(),
        );
        assert!(conservative_fulfil_tx(743111, to, cd).len() >= real.len());
    }

    #[test]
    fn the_upper_bound_covers_the_oracles_figures() {
        // `cast call` on the 743111 fork: getL1GasUsed of 200 and 2,000 random bytes, and of empty
        // input (the 100-byte floor).
        assert!(da_bytes_upper_bound(200) >= 2_999 / 16);
        assert!(da_bytes_upper_bound(2_000) >= 27_839 / 16);
        assert_eq!(da_bytes_upper_bound(0), 100);
        // ...and it is not wildly loose: within 2% + 20 bytes of the 2,000-byte figure.
        assert!(da_bytes_upper_bound(2_000) <= 27_839 / 16 * 102 / 100 + 20);
    }

    #[test]
    fn placeholders_are_incompressible_and_sized() {
        let s = SealSpec::risc0_groth16().bytes();
        assert_eq!(s.len(), 260);
        // No long runs or repeats a compressor could use: every 8-byte window distinct.
        let mut seen = std::collections::HashSet::new();
        assert!(s.windows(8).all(|w| seen.insert(w.to_vec())));
        assert_eq!(
            SealSpec::Exact(Bytes::from_static(b"x")).bytes(),
            Bytes::from_static(b"x")
        );
        assert_eq!(incompressible(0, b"s").len(), 0);
        assert_eq!(incompressible(33, b"s").len(), 33);
    }

    /// A descriptor with these `inputData`, `callbackExtraData` and `extraVerifierData`.
    fn sized_descriptor(
        input: usize,
        callback: usize,
        verifier: usize,
    ) -> zkminer_contracts::bindings::JobDescriptor {
        zkminer_contracts::bindings::JobDescriptor {
            programId: B256::repeat_byte(0x11),
            proofSystemId: B256::repeat_byte(0x22),
            callbackContract: Address::repeat_byte(0x33),
            assignedProver: Address::repeat_byte(0x44),
            tag: B256::repeat_byte(0x55),
            inputData: incompressible(input, b"input"),
            callbackExtraData: incompressible(callback, b"callback"),
            extraVerifierData: incompressible(verifier, b"verifier"),
            expectedJournalHash: B256::repeat_byte(0x66),
            journalFields: B256::repeat_byte(0x77),
        }
    }

    /// The size-only bound is the upper bound of the very transaction the miner would send: the
    /// real calldata of that job (any content, any chain id) is never longer than what it sized.
    #[test]
    fn the_size_bound_covers_the_fulfil_that_is_sent() {
        for (journal, callback, verifier, seal) in [
            (0usize, 0usize, 0usize, 4usize),
            (32, 0, 0, 260),
            (8, 0, 0, 356),
            (1_000, 31, 33, 260),
            (32_768, 30_000, 35_536, 356),
        ] {
            let d = sized_descriptor(4_096, callback, verifier);
            let calldata = crate::jobs::fulfill_job_hashed_calldata(
                B256::repeat_byte(9),
                &HashedFulfil::from_descriptor(&d),
                &incompressible(journal, b"journal"),
                &incompressible(seal, b"seal"),
            );
            let sent = conservative_fulfil_tx(743111, Address::repeat_byte(0xcc), calldata);
            let bound = hashed_fulfil_da_upper_bound(journal, callback, verifier, seal);
            assert!(
                bound >= da_bytes_upper_bound(sent.len()),
                "{journal}/{callback}/{verifier}/{seal}: {bound}"
            );
            // ...and by no more than the longer chain id is worth.
            assert!(bound <= da_bytes_upper_bound(sent.len() + 8));
        }
        // Sizes no transaction has are over every cap, and are not allocated to be measured.
        assert_eq!(
            hashed_fulfil_da_upper_bound(usize::MAX, 0, 0, 260),
            u64::MAX
        );
        assert_eq!(hashed_fulfil_da_upper_bound(0, 0, 1 << 30, 260), u64::MAX);
    }

    /// What the cap admits and refuses at its default (2,048) and its ceiling (8,500): standard
    /// fulfils of every proof system fit; a journal or extra data of a few KB does not; and
    /// `inputData` does not count at all, since the hashed form does not send it.
    #[test]
    fn the_claim_gates_size_check() {
        let cap = DEFAULT_FULFIL_DA_CAP_BYTES;
        // risc0 (a 32-byte journal, the 260-byte seal), SP1 (356), a single-leg Keccak STARK id's
        // 4-byte selector, and a few hundred bytes of journal.
        for (journal, seal) in [
            (32usize, 260usize),
            (32, 356),
            (32, 4),
            (8, 260),
            (512, 260),
        ] {
            let est = hashed_fulfil_fits_da_cap(journal, 0, 0, seal, cap)
                .unwrap_or_else(|e| panic!("journal {journal}, seal {seal}: {e}"));
            assert!((MIN_ESTIMATED_DA_BYTES..=cap).contains(&est), "{est}");
        }
        // The same bytes cost the same wherever they are carried.
        let in_journal = hashed_fulfil_da_upper_bound(1_024, 0, 0, 260);
        assert_eq!(hashed_fulfil_da_upper_bound(0, 1_024, 0, 260), in_journal);
        assert_eq!(hashed_fulfil_da_upper_bound(0, 0, 1_024, 260), in_journal);

        // 4 KiB of journal, or of either extra, is over the default cap and under the ceiling.
        for (journal, callback, verifier) in
            [(4_096usize, 0usize, 0usize), (32, 4_096, 0), (32, 0, 4_096)]
        {
            let over = hashed_fulfil_fits_da_cap(journal, callback, verifier, 260, cap)
                .expect_err("over the default cap");
            assert_eq!(over.cap, cap);
            assert!(over.estimated > cap);
            assert!(over.to_string().starts_with("FulfilDaTooLarge"), "{over}");
            assert!(hashed_fulfil_fits_da_cap(
                journal,
                callback,
                verifier,
                260,
                MAX_FULFIL_DA_CAP_BYTES
            )
            .is_ok());
        }
        // The largest journal the router takes is over even the ceiling.
        assert!(hashed_fulfil_fits_da_cap(32_768, 0, 0, 260, MAX_FULFIL_DA_CAP_BYTES).is_err());
        // The cap is the bound's own figure: exactly at it fits, one below does not.
        let exact = hashed_fulfil_da_upper_bound(700, 10, 20, 260);
        assert_eq!(
            hashed_fulfil_fits_da_cap(700, 10, 20, 260, exact),
            Ok(exact)
        );
        assert!(hashed_fulfil_fits_da_cap(700, 10, 20, 260, exact - 1).is_err());
    }

    /// Why inline fulfils use the hashed form: the full form carries the requester's whole
    /// `inputData`, so 40 KB of it puts the fulfil above the sequencer's per-transaction cap from the
    /// first throttled block (20,000), whatever the journal; the hashed form of the same job is a
    /// standard-sized fulfil.
    #[test]
    fn a_large_input_is_not_in_the_hashed_fulfil() {
        use alloy::sol_types::SolCall;
        use zkminer_contracts::bindings::IHemiProveFulfill;
        let d = sized_descriptor(40_000, 0, 0);
        let (journal, seal) = (
            incompressible(32, b"journal"),
            SealSpec::risc0_groth16().bytes(),
        );
        let full: Bytes = IHemiProveFulfill::fulfillJobCall {
            jobId: B256::repeat_byte(9),
            descriptor: d.clone(),
            publicValues: journal.clone(),
            proofBytes: seal.clone(),
        }
        .abi_encode()
        .into();
        let router = Address::repeat_byte(0xcc);
        let full_bound = da_bytes_upper_bound(conservative_fulfil_tx(743111, router, full).len());
        assert!(full_bound > THROTTLE_TX_CAP_HIGH, "{full_bound}");

        let hashed = hashed_fulfil_da_upper_bound(journal.len(), 0, 0, seal.len());
        assert!(hashed <= DEFAULT_FULFIL_DA_CAP_BYTES, "{hashed}");
        // ...and of the same size for an empty input.
        let empty = sized_descriptor(0, 0, 0);
        assert_eq!(
            crate::jobs::fulfill_job_hashed_calldata(
                B256::repeat_byte(9),
                &HashedFulfil::from_descriptor(&d),
                &journal,
                &seal
            )
            .len(),
            crate::jobs::fulfill_job_hashed_calldata(
                B256::repeat_byte(9),
                &HashedFulfil::from_descriptor(&empty),
                &journal,
                &seal
            )
            .len()
        );
    }
}
