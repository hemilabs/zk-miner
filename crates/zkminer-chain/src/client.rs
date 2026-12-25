use alloy::{
    network::EthereumWallet,
    primitives::Address,
    providers::{
        fillers::{
            BlobGasFiller, ChainIdFiller, FillProvider, GasFiller, JoinFill, NonceFiller,
            WalletFiller,
        },
        Identity, Provider, ProviderBuilder, RootProvider,
    },
    signers::{local::PrivateKeySigner, Signer as _},
};
use anyhow::{Context, Result};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use zkminer_config::ZkMinerConfig;

/// Concrete provider type `connect` builds: alloy's recommended fillers (with the chain id set from
/// the config, never asked of the endpoint) and the wallet.
pub type HttpProvider = FillProvider<
    JoinFill<
        JoinFill<
            Identity,
            JoinFill<GasFiller, JoinFill<BlobGasFiller, JoinFill<NonceFiller, ChainIdFiller>>>,
        >,
        WalletFiller<EthereumWallet>,
    >,
    RootProvider,
>;

/// Default explicit gas limit for `fulfillJob` txs (INTERACTION_GUIDE §9). The
/// router's registry-adapter settlement preflight needs `gasleft() >= 4.6M`
/// (`CUSTOM_VERIFIER_GAS_LIMIT*2 + 500k + 100k`) INSIDE the diamond; the 63/64
/// rule across the router's delegatecall layers eats a 5M outer limit below
/// that (confirmed on Hemi testnet: 5M → InsufficientGasForFullSettlement).
/// 10M leaves ample headroom; unused gas is refunded, so this only sets a cap.
pub const DEFAULT_FULFILL_GAS_LIMIT: u64 = 10_000_000;

/// The main chain client wrapping alloy provider + signer.
#[derive(Clone)]
pub struct ChainClient {
    pub provider: Arc<HttpProvider>,
    pub signer: PrivateKeySigner,
    pub address: Address,
    pub chain_id: u64,
    pub hemi_prove: Address,
    pub hemi_prove_staking: Address,
    pub hemi_prove_registry: Address,
    pub hemi_token: Address,
    pub program_registry: Option<Address>,
    /// Legacy gas price (wei) forced on all txs, or None for automatic pricing.
    pub gas_price: Option<u128>,
    /// Explicit gas LIMIT for fulfillJob txs. The router's on-chain preflight
    /// (`gasleft() < CUSTOM_VERIFIER_GAS_LIMIT*2 + SETTLEMENT_GAS_BUFFER + 100k`
    /// ≈ 4.6M) reverts `InsufficientGasForFullSettlement()` if the tx is
    /// under-provisioned — and eth_estimateGas under-provisions this check.
    /// A FLOOR: every fulfil sends at least `jobs::fulfill_gas_formula` for the job.
    pub fulfill_gas_limit: u64,
    /// First block of every HemiProve log scan — the deployment's `fromBlock` (no HemiProve log
    /// exists below it). 0 = no floor.
    pub scan_from_block: u64,
    /// Key-wide fee ceiling (wei; config `chain.fee_ceiling_gwei`, handoff §10): the most
    /// `maxPriorityFeePerGas` any transaction this key signs carries, whatever the endpoint
    /// reports. A fixed `gas_price_gwei` above it raises it to itself ([`fee_ceiling_wei`]).
    pub fee_ceiling: u128,
    /// `[chain] assigned_job_callers`: the submitters whose unbound jobs assigned to this prover
    /// are claimed while journal-bound jobs are turned off (the claim gate reads it).
    pub assigned_job_callers: Arc<[Address]>,
    /// A watch-only client (see [`Self::new_watch_only`]): its transport refuses every send.
    watch_only: bool,
    /// Unix seconds of the last send the node refused for insufficient ETH (0 = none). Read by the
    /// brain's claim gate: a key that cannot fund a fulfil must not take on new locks.
    funds_short_at: Arc<AtomicU64>,
    /// The `maxFeePerGas` the last [`Self::base_fees`] quoted (wei, saturated to u64; 0 = none yet).
    /// Lets the claim gate size a fulfil's ETH need without an RPC of its own.
    last_max_fee: Arc<AtomicU64>,
    /// The base fee of the last header read for fees (wei, saturated; 0 = none yet): the fallback when
    /// a header read fails, instead of a fixed figure ~1e6 x the live base fee.
    last_base_fee: Arc<AtomicU64>,
    /// The key's ETH balance as this client last read it, and when (see
    /// [`Self::eth_balance_for_fees`]). Shared across clones.
    eth_balance_seen: Arc<std::sync::Mutex<Option<(u128, std::time::Instant)>>>,
    /// Serializes nonce assignment across concurrent tx submissions from this
    /// account, so two in-flight jobs never grab the same nonce. Held only around
    /// nonce-fetch + send (not the receipt wait), so proofs still run in parallel.
    pub tx_lock: Arc<tokio::sync::Mutex<()>>,
    /// Latest chain head, refreshed by the job monitor each poll (~5s). Shared
    /// across clones so other tasks read it instead of each making their own
    /// `eth_blockNumber` call. 0 = not yet populated.
    head_block: Arc<AtomicU64>,
    /// Single-signer nonce allocator: hands DISTINCT nonces to concurrent tx tasks (so a
    /// re-broadcast can only displace the task's OWN stuck tx, never a sibling's healthy
    /// one), recycles aborted-reservation gaps, and re-syncs on external nonce jumps. See
    /// [`crate::nonce`]. Shared across clones.
    nonce_mgr: Arc<crate::nonce::NonceManager>,
    /// Explicit fulfill→release nonce handoff (keyed by jobId). When `fulfill_job` gives
    /// up with its tx likely still pending at nonce N, it STASHES N here; `release_job`
    /// for the same job takes N and re-broadcasts `releaseJob` at that exact nonce to
    /// DISPLACE the stuck fulfill (with the distinct-nonce allocator, `release` would
    /// otherwise get a fresh nonce and queue behind the stuck fulfill → strand).
    abandoned_fulfill_nonces:
        Arc<std::sync::Mutex<std::collections::HashMap<alloy::primitives::B256, u64>>>,
    /// This key's hashed fulfils as the DA throttle rules track them (witness-construction-jobs
    /// §5.5): each accepted fulfil's estimated DA bytes and first-acceptance head, and the large
    /// fulfils replaced by a self-transfer awaiting a re-send. Shared across clones.
    da_book: Arc<std::sync::Mutex<crate::da::DaSendBook>>,
    /// The DA backlog reader of this client and its clones ([`Self::backlog_reader`]).
    backlog_reader: Arc<crate::da::BacklogReader>,
    /// Locks whose fulfil was mined without settling them (keyed by jobId): what bounds the sends
    /// made after such a revert (see [`crate::jobs::MAX_BLIND_FULFIL_RESENDS`]). Shared across
    /// clones.
    fulfil_reverts: Arc<
        std::sync::Mutex<
            std::collections::HashMap<alloy::primitives::B256, crate::jobs::FulfilReverts>,
        >,
    >,
    /// Short-TTL cache of ProgramRegistry metadata keyed by programId. Shared across clones.
    pub(crate) program_info_cache: Arc<std::sync::Mutex<ProgramInfoCache>>,
    /// Counts every JSON-RPC request sent to the endpoint (total + rolling minute).
    rpc_meter: Arc<crate::rpc_meter::RpcMeter>,
    /// The pacer every request of this client (and its clones) goes through.
    throttle: crate::rpc_meter::ThrottleLayer,
    /// jobId → submitting tx hash, written by the monitor as it parses
    /// JobSubmitted logs (the log already carries `transaction_hash`, so populating
    /// this costs ZERO extra requests). Read by the descriptor fast path
    /// ([`crate::descriptor::fetch_job_descriptor_checked`]) to replace the
    /// 500k-block `eth_getLogs` scan with one `eth_getTransactionByHash`. Sound
    /// because exactly ONE JobSubmitted is ever emitted per jobId (jobId is derived
    /// from a monotonic index and reopen does not re-emit), so the cached tx IS the
    /// tx the scan would find. FIFO-bounded; a miss just uses the scan fallback.
    submit_tx_cache: Arc<std::sync::Mutex<SubmitTxCache>>,
    /// Downloads programs' ELFs through the network guard, under the config's `[dev]` and
    /// `[egress]` settings (see [`crate::programs::ElfFetcher`]). Shared across clones.
    elf_fetcher: crate::programs::ElfFetcher,
    /// Gas this key's own transactions spent in this process ([`crate::gas::SpendBook`]). Shared
    /// across clones.
    spend: Arc<std::sync::Mutex<crate::gas::SpendBook>>,
    /// Where each fulfil and release this key signs is recorded before it is broadcast
    /// ([`SignedTxJournal`]); unset, nothing is. Shared across clones.
    signed_journal: Arc<std::sync::OnceLock<Arc<dyn SignedTxJournal>>>,
    /// The last fulfil and release of each lock the node took (or a previous run recorded and this
    /// one took back): `(job, kind) -> (nonce, signed bytes)`. What the journal is set back to when
    /// a later bid of the same kind is refused. Shared across clones.
    accepted_sends: Arc<std::sync::Mutex<AcceptedSends>>,
}

/// The last send of each kind the node took for each lock: `(job, kind) -> (nonce, signed bytes)`.
type AcceptedSends = std::collections::HashMap<
    (alloy::primitives::B256, SignedKind),
    (u64, alloy::primitives::Bytes),
>;

/// What the record of a lock's send at `nonce` becomes when the node refuses it outright: the
/// bytes of the same kind it last took at that nonce, which are still what it holds there, or
/// nothing (`None`: the record is withdrawn). A record left naming refused bytes would be sent
/// again at the next start, maybe over another lock's send that has the nonce by then.
pub(crate) fn record_after_refusal(
    before: Option<&(u64, alloy::primitives::Bytes)>,
    nonce: u64,
) -> Option<&alloy::primitives::Bytes> {
    before.filter(|(n, _)| *n == nonce).map(|(_, raw)| raw)
}

/// Which transaction of a lock this key signed (see [`SignedTxJournal`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignedKind {
    Fulfil,
    Release,
}

/// Where the fulfils and releases this key signs are recorded, each before it is broadcast (the
/// miner's job journal). A restart takes them back ([`ChainClient::adopt_recorded_send`]): it sends
/// them again and re-bids from them at their nonces, instead of proving the job again or letting
/// the nonce watchdog replace them as strangers. `raw` is the signed transaction (EIP-2718).
pub trait SignedTxJournal: Send + Sync {
    fn signed(&self, job: alloy::primitives::B256, kind: SignedKind, nonce: u64, raw: &[u8]);
    /// The send of `kind` recorded for `job` at `nonce` was refused and nothing of it is held:
    /// drop that record (one at another nonce stays).
    fn withdrawn(&self, job: alloy::primitives::B256, kind: SignedKind, nonce: u64);
}

/// FIFO-bounded programId → ProgramInfo cache (see `ChainClient::program_info_cache`) with a TTL:
/// registered metadata can change (URIs, build hashes, status), so entries are re-read after
/// `PROGRAM_INFO_TTL`. The bound stops a submitter who registers unboundedly many distinct programIds
/// from growing the long-lived client's heap without limit.
#[derive(Default)]
pub(crate) struct ProgramInfoCache {
    map: std::collections::HashMap<
        alloy::primitives::B256,
        (crate::programs::ProgramInfo, std::time::Instant),
    >,
    order: std::collections::VecDeque<alloy::primitives::B256>,
}

/// Bound on the program-info cache: comfortably covers the distinct programs a miner works with,
/// while capping heap growth under a flood of distinct submitter-chosen programIds.
const PROGRAM_INFO_CACHE_CAP: usize = 4096;
/// How long a cached program-info entry is trusted before it is re-read.
const PROGRAM_INFO_TTL: std::time::Duration = std::time::Duration::from_secs(600);

impl ProgramInfoCache {
    pub(crate) fn get(&self, id: &alloy::primitives::B256) -> Option<crate::programs::ProgramInfo> {
        self.map
            .get(id)
            .filter(|(_, at)| at.elapsed() < PROGRAM_INFO_TTL)
            .map(|(info, _)| info.clone())
    }

    pub(crate) fn insert(
        &mut self,
        id: alloy::primitives::B256,
        info: crate::programs::ProgramInfo,
    ) {
        if self
            .map
            .insert(id, (info, std::time::Instant::now()))
            .is_none()
        {
            self.order.push_back(id);
            while self.order.len() > PROGRAM_INFO_CACHE_CAP {
                if let Some(old) = self.order.pop_front() {
                    self.map.remove(&old);
                }
            }
        }
    }
}

/// FIFO-bounded jobId → submit-tx-hash map (see `ChainClient::submit_tx_cache`).
#[derive(Debug, Default)]
pub(crate) struct SubmitTxCache {
    map: std::collections::HashMap<alloy::primitives::B256, alloy::primitives::B256>,
    order: std::collections::VecDeque<alloy::primitives::B256>,
}

/// Bound on the submit-tx cache. Large enough to cover every job a long-running
/// miner could plausibly still need a descriptor for (open candidates + in-flight +
/// recovery window); old entries evict FIFO and simply fall back to the log scan.
const SUBMIT_TX_CACHE_CAP: usize = 2048;

impl SubmitTxCache {
    fn insert(&mut self, job_id: alloy::primitives::B256, tx_hash: alloy::primitives::B256) {
        if self.map.insert(job_id, tx_hash).is_none() {
            self.order.push_back(job_id);
            while self.order.len() > SUBMIT_TX_CACHE_CAP {
                if let Some(old) = self.order.pop_front() {
                    self.map.remove(&old);
                }
            }
        }
    }
}

/// Result of [`ChainClient::get_refresh_batch`]. Each field is `None` if its
/// sub-call in the multicall failed, so a single reverting read never discards the
/// other reads (they share one block snapshot). A total RPC failure is surfaced as
/// `Err` from `get_refresh_batch` instead.
#[derive(Debug, Default, Clone)]
pub struct RefreshData {
    pub head: Option<u64>,
    /// The two balances always fit a u128, which is what every caller keeps them in: a wider
    /// answer (no real balance is one) reads as `None`, so narrowing them cannot panic.
    pub eth_balance: Option<alloy::primitives::U256>,
    pub hemi_balance: Option<alloy::primitives::U256>,
    pub stake: Option<crate::staking::StakeInfo>,
    /// Prover lifetime stats. Included so startup hydration and the periodic refresh both
    /// get it in the SAME multicall (no separate getProverStats round-trip).
    pub stats: Option<crate::staking::ProverStatistics>,
}

/// How long an abort stays usable as wedge evidence. Must comfortably exceed the watchdog's
/// persistence gate (2 sightings ~60s apart) or the sticky signal would expire before it can
/// be acted on. Safe to be generous: `commit`/`resync` drop the record as soon as the nonce
/// mines, so it only survives while genuinely unmined.
const ABORT_MEMORY: std::time::Duration = std::time::Duration::from_secs(600);

/// Default confirmation wait for a gap fill, used by the live-process watchdog. The shutdown
/// path passes its own remaining budget instead — see `heal_claimed_gap_at`.
const HEAL_RECEIPT_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

/// Result of a heal on the VETTED (shutdown) path.
///
/// Three outcomes, not two. Collapsing `RefusedNotOurs` into "not confirmed" made the
/// shutdown loop stop walking: a refusal PROVES the nominated nonce has a live owner who will
/// plug it, so the hole ABOVE it is now the blocker and the loop should continue — whereas an
/// unconfirmed fill means retrying is pointless and the remaining budget is better left to
/// recovery on the next start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnedHealOutcome {
    /// The hole is plugged (mined, or in the mempool for an above-frontier fill).
    Filled,
    /// Sent but not confirmed. Stop; the next start re-drives it.
    Unconfirmed,
    /// A live owner took the nonce after the gate approved it. Keep walking.
    RefusedNotOurs,
}

/// How many of the latest header observations the chain clock is read from.
const CHAIN_CLOCK_WINDOW: usize = 5;

/// The chain's clock as the last few headers read imply it. Every on-chain window (fulfil <= D+G,
/// release < D+G) is judged by `block.timestamp`, not by this host's clock.
///
/// Each observation (a block timestamp, and when it was read) implies a chain time now: the
/// timestamp plus the time since. The estimate is the MEDIAN of the last [`CHAIN_CLOCK_WINDOW`]
/// (the lower of two middle ones; none from a single header), so that no one header decides it:
/// - a header from a lagging or load-balanced replica implies an EARLIER time; while the others are
///   fresh it cannot push the deadline guards late;
/// - a header stamped far AHEAD (a faulty endpoint, a party on the path) cannot push them early
///   either. The estimate used to be the highest ever implied: one such header made every guard
///   see no time left for the rest of the process, and held locks were released at the penalty
///   instead of proven;
/// - a host clock that really is behind the chain's is still corrected: every header says so, and
///   from the second one on the estimate follows them.
///
/// Wrong headers leave with the window. An endpoint that stamps every header wrong is not what
/// this guards against.
#[derive(Debug)]
struct ChainClock {
    seen: std::collections::VecDeque<(u64, std::time::Instant)>,
}

impl ChainClock {
    const fn new() -> Self {
        Self {
            seen: std::collections::VecDeque::new(),
        }
    }

    fn note(&mut self, block_timestamp: u64, at: std::time::Instant) {
        self.seen.push_back((block_timestamp, at));
        while self.seen.len() > CHAIN_CLOCK_WINDOW {
            self.seen.pop_front();
        }
    }

    /// The chain time at `now`, once two headers were read.
    fn implied(&self, now: std::time::Instant) -> Option<u64> {
        if self.seen.len() < 2 {
            return None;
        }
        let mut implied: Vec<u64> = self
            .seen
            .iter()
            .map(|(ts, at)| ts.saturating_add(now.saturating_duration_since(*at).as_secs()))
            .collect();
        implied.sort_unstable();
        Some(implied[(implied.len() - 1) / 2])
    }
}

static CHAIN_CLOCK: std::sync::Mutex<ChainClock> = std::sync::Mutex::new(ChainClock::new());

/// How many headers the chain clock holds (it reads from two on).
fn chain_clock_headers() -> usize {
    CHAIN_CLOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .seen
        .len()
}

/// The chain time the last headers imply, if any ([`ChainClock`]).
fn observed_chain_now() -> Option<u64> {
    CHAIN_CLOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .implied(std::time::Instant::now())
}

/// The latest header read (its timestamp, and when it was read), whatever it implies: the chain's
/// clock as the endpoint reports it now. Unlike [`CHAIN_CLOCK`] it can move back, so a chain that
/// falls behind (a stall, catch-up blocks with past timestamps) shows in [`chain_clock_skew_secs`].
static LAST_HEADER: std::sync::Mutex<Option<(u64, std::time::Instant)>> =
    std::sync::Mutex::new(None);

/// Record a freshly-read block timestamp ([`ChainClock`]).
pub fn note_chain_time(block_timestamp: u64) {
    let now = std::time::Instant::now();
    *LAST_HEADER.lock().unwrap_or_else(|p| p.into_inner()) = Some((block_timestamp, now));
    CHAIN_CLOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .note(block_timestamp, now);
}

fn wall_now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

/// The current chain time, estimated from ABOVE: `max(wall clock, what the last headers imply)`.
/// Use it for every decision to STOP or START something before an on-chain deadline (stop proving,
/// stop fulfilling, start releasing): over-estimating the time there only gives up a little early,
/// while under-estimating it lands a release after D+G (a 100% slash) or publishes a late seal.
pub fn chain_now() -> u64 {
    let wall = wall_now();
    observed_chain_now().map_or(wall, |c| c.max(wall))
}

/// The current chain time, estimated from BELOW: `min(wall clock, what the last headers imply)`.
/// Use it only to decide that a deadline has ALREADY passed (skip a release that "would revert",
/// drop a breadcrumb as dead): there an over-estimate abandons a lock that could still be saved.
pub fn chain_now_floor() -> u64 {
    let wall = wall_now();
    observed_chain_now().map_or(wall, |c| c.min(wall))
}

/// The chain's clock minus this host's, in seconds, from the latest header read (`None` before the
/// first): its timestamp, plus the time since it was read, against the wall clock. Negative: the
/// host clock runs ahead of the chain's. A header read before a host suspend reads as skewed by the
/// suspend's length (`Instant` does not count it), so re-read one before acting on a large value.
pub fn chain_clock_skew_secs() -> Option<i64> {
    let g = LAST_HEADER.lock().unwrap_or_else(|p| p.into_inner());
    g.map(|(ts, at)| ts.saturating_add(at.elapsed().as_secs()) as i64 - wall_now() as i64)
}

/// Default key-wide fee ceiling, the most tip per gas any transaction of the key carries (handoff
/// §10 example: 15-50 HEMI jobs with 100 HEMI collateral at 50,000 HEMI/ETH -> ~3.6-4.7 gwei).
pub const DEFAULT_FEE_CEILING_GWEI: f64 = 4.0;

/// How long one "insufficient funds" send refusal keeps the claim gate shut (re-armed by every
/// further refusal; cleared early once the balance covers a fulfil again).
pub const FUNDS_SHORT_HOLD_SECS: u64 = 600;

/// Hemi orders transactions by tip, and a 1-wei tip is accepted by the RPC but never mined (handoff
/// §1, §10). Every send states BOTH fee fields with at least this tip.
pub const MIN_PRIORITY_FEE_WEI: u128 = 10_000_000; // 0.01 gwei

/// The lowest fee ceiling in force: twice the minimum tip. Below it a fulfil at the minimum tip
/// would leave the release that replaces it no 12.5% step inside the ceiling. Config validation
/// refuses a lower `fee_ceiling_gwei`; this covers a config that was not validated.
pub const MIN_FEE_CEILING_WEI: u128 = 2 * MIN_PRIORITY_FEE_WEI;

/// The key-wide fee ceiling in wei: `[chain] fee_ceiling_gwei` (unset: the default), raised to a
/// fixed `gas_price_gwei` (here in wei) above it: an operator who fixed a price asked for it.
pub fn fee_ceiling_wei(fee_ceiling_gwei: Option<f64>, gas_price: Option<u128>) -> u128 {
    ((fee_ceiling_gwei.unwrap_or(DEFAULT_FEE_CEILING_GWEI) * 1e9)
        .round()
        .max(1.0) as u128)
        .max(gas_price.unwrap_or(0))
        .max(MIN_FEE_CEILING_WEI)
}

/// What a fixed `[chain] gas_price_gwei` does to a fulfil's fee ladder, if it leaves it no step.
/// A fixed price is every send's first tip, and a fulfil bids at most 64/81 of the ceiling (two
/// 12.5% rungs under it, so its release can always out-bid it; [`crate::jobs::tip_limit`]), so
/// from about 0.70 x the ceiling a fulfil can never be re-sent higher: from 0.79 x it is first
/// sent at that top. From about 0.89 x it claims and releases (which may use the whole ceiling)
/// have no step either, and a price at or above the ceiling also raises the ceiling to itself
/// ([`fee_ceiling_wei`]). Said once at start and
/// by `zkminer doctor`. Not refused: a miner that will not start leaves the locks it holds
/// undriven, which costs more than a fee ladder with no steps.
pub fn fixed_price_flat_ladder(
    gas_price_gwei: Option<f64>,
    fee_ceiling_gwei: Option<f64>,
) -> Option<String> {
    let price = gas_price_gwei?;
    // As the client converts it.
    let price_wei = (price * 1e9).round().max(0.0) as u128;
    let configured = fee_ceiling_wei(fee_ceiling_gwei, None);
    let ceiling = fee_ceiling_wei(fee_ceiling_gwei, Some(price_wei));
    let top = crate::jobs::tip_limit(ceiling, crate::jobs::RELEASE_DISPLACE_RUNGS);
    // A fulfil's first tip (the price, never under the tip floor), and whether the 12.5% more a
    // re-send needs still fits under its top.
    let first = price_wei.max(MIN_PRIORITY_FEE_WEI).min(top);
    if first.saturating_add((first / 8).max(1)) <= top {
        return None;
    }
    let gwei = |wei: u128| {
        let text = format!("{:.3}", wei as f64 / 1e9);
        text.trim_end_matches('0').trim_end_matches('.').to_string()
    };
    let set = match fee_ceiling_gwei {
        Some(c) => format!("{c}"),
        None => format!("unset: the default, {DEFAULT_FEE_CEILING_GWEI}"),
    };
    let raised = price_wei >= configured;
    // A claim's or a release's ladder: the same test under the ceiling itself.
    let claim_first = price_wei.max(MIN_PRIORITY_FEE_WEI).min(ceiling);
    let claims_flat = claim_first.saturating_add((claim_first / 8).max(1)) > ceiling;
    Some(format!(
        "[chain] gas_price_gwei ({price}) leaves a fulfil's fee ladder no step under [chain] \
         fee_ceiling_gwei ({set}{}): a fulfil bids at most {} gwei, 64/81 of the ceiling (so that \
         its release can always out-bid it), and is first sent at {} gwei, so it is never re-sent \
         higher, and one that higher tips keep out of blocks is never out-bid by its own ladder, \
         which can cost a lock.{} Remove gas_price_gwei (fees then follow the chain's base fee), or \
         set fee_ceiling_gwei to at least twice the price ({} gwei)",
        if raised { ", raised to the price" } else { "" },
        gwei(top),
        gwei(first),
        if claims_flat {
            format!(
                " Claims and releases have no step either: they are first sent at {} gwei{}, and \
                 an unmined claim is given up after its first rung (about 48 s).",
                gwei(claim_first),
                if raised { ", the ceiling itself" } else { "" }
            )
        } else {
            String::new()
        },
        gwei(price_wei.saturating_mul(2))
    ))
}

/// Say, once per process, what a fixed price that leaves a fulfil no fee step does
/// ([`fixed_price_flat_ladder`]).
fn warn_of_fixed_price_flat_ladder(gas_price_gwei: Option<f64>, fee_ceiling_gwei: Option<f64>) {
    static SAID: std::sync::Once = std::sync::Once::new();
    if let Some(warning) = fixed_price_flat_ladder(gas_price_gwei, fee_ceiling_gwei) {
        SAID.call_once(|| tracing::warn!("{warning}"));
    }
}

/// Say, once per process, what about the configured endpoint lets someone other than its operator
/// read or answer the miner's chain requests: a plain-http URL to another host, and a proxy (a
/// variable, or Windows' own setting) that carries the requests. Neither is refused (a node on the
/// LAN over http and a proxy are ordinary setups), but neither should be news. A node on this
/// machine is never proxied (`crate::rpc_path::proxy`).
fn warn_of_rpc_exposure(rpc_url: &str) {
    static SAID: std::sync::Once = std::sync::Once::new();
    SAID.call_once(|| {
        if let Some(host) = zkminer_config::rpc_plain_http_host(rpc_url) {
            tracing::warn!(
                "[chain] rpc_url is plain http to another host ({host}): anyone on the network \
                 path can read every request (the URL's key included) and answer in the \
                 endpoint's place, and the miner acts on those answers. Use an https:// endpoint, \
                 or a node on this machine."
            );
        }
        crate::rpc_path::proxy::warn_at_start("[chain] rpc_url", rpc_url);
    });
}

/// The environment variable whose proxy the HTTP client uses for `rpc_url`, if one is set
/// (`set(name)`): `HTTP_PROXY` for an http URL, `HTTPS_PROXY` for an https one (either also in
/// lower case), else `ALL_PROXY`. The name only: a proxy URL may carry a password. `NO_PROXY` may
/// still exempt the host. Windows' own setting, which comes before `ALL_PROXY`, is read in
/// `crate::rpc_path::proxy` (macOS's is followed by the client too, and not read).
pub(crate) fn proxy_variable_for(
    rpc_url: &str,
    set: impl Fn(&str) -> bool,
) -> Option<&'static str> {
    let url = rpc_url.trim_start().to_ascii_lowercase();
    let names: [&'static str; 4] = if url.starts_with("https://") {
        ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
    } else if url.starts_with("http://") {
        ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
    } else {
        return None;
    };
    names.into_iter().find(|name| set(name))
}

/// A 0-value self-transfer's gas.
const SELF_TRANSFER_GAS: u64 = 21_000;
/// The gap healer's lowest opening tip (see [`heal_bid`]).
const HEAL_MIN_TIP_WEI: u128 = 2_000_000_000;

/// The gap healer's bid at a nonce with recorded `state`, from a fresh quote: `(tip, max_fee,
/// seed_max_fee)`, or `None` when no bid inside the limits can displace what this process last
/// broadcast there.
///
/// It bids HIGH: the hole may be blocked by our own stuck low-fee transaction (an aborted send
/// during a base-fee spike), or by one a previous run left, which only a strictly higher fee
/// displaces: four times the quote, at least 2 gwei, and 12.5% over anything recorded at the nonce
/// (the uncapped figures: a bid over a capped floor was +8% over the resident, under the node's
/// +10% rule, and lost every time). Overpaying on a rare 21,000-gas recovery transaction is worth
/// unwedging the key.
///
/// But never past the limits of every other send ([`crate::jobs::job_path_bid`]): the tip stays
/// under the key's fee ceiling, the max fee under what the node admits. Each heal records its own
/// bid and the next one must lift over it, so without a fixed limit this is a ratchet compounding
/// 12.5% a minute for as long as the nonce stays unmined: over hours it put the key's whole
/// balance into the tip of one self-transfer.
pub(crate) fn heal_bid(
    state: Option<crate::nonce::FeeFloorState>,
    base_tip: u128,
    base_max_fee: u128,
    ceiling: u128,
    affordable: u128,
) -> Option<(u128, u128, u128)> {
    use crate::jobs::JobBid;
    let tip = base_tip.saturating_mul(4).max(HEAL_MIN_TIP_WEI);
    // The externally-priced bid, BEFORE the lift over the nonce's record: it anchors the nonce's
    // ratchet cap, and a floor-derived value there would let a bid raise its own cap.
    let seed_max_fee = base_max_fee.saturating_mul(4).max(tip);
    match crate::jobs::job_path_bid(state, tip, seed_max_fee, ceiling, 0, affordable) {
        JobBid::Send(tip, max_fee) => Some((tip, max_fee, seed_max_fee)),
        JobBid::Hold(..) | JobBid::Exhausted => None,
    }
}

/// The self-transfer's bid where the healer knows what it competes with: over a transaction of ours
/// recorded at the nonce (`state`), 12.5% over its fees at the going quote, which the node's
/// replacement rule takes and the quote's max fee (2 x the base fee + tip) keeps mineable; at a nonce
/// with nothing executable, the quote. No 2-gwei floor: that is [`heal_bid`]'s, for a resident this
/// process cannot price. `(tip, max_fee, seed_max_fee)`, or `None` when no bid inside the limits can
/// displace what is recorded.
pub(crate) fn fill_bid(
    state: Option<crate::nonce::FeeFloorState>,
    base_tip: u128,
    base_max_fee: u128,
    ceiling: u128,
    affordable: u128,
) -> Option<(u128, u128, u128)> {
    use crate::jobs::JobBid;
    match crate::jobs::job_path_bid(state, base_tip, base_max_fee, ceiling, 0, affordable) {
        JobBid::Send(tip, max_fee) => Some((tip, max_fee, base_max_fee)),
        JobBid::Hold(..) | JobBid::Exhausted => None,
    }
}

/// What a self-transfer at a nonce is for (see `ChainClient::heal_claimed_gap_at`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fill {
    /// Fill a gap: never over a live transaction of ours.
    Gap,
    /// Replace our own transaction on purpose (the DA nonce rule's large fulfil).
    ReplaceOwn,
}

/// A transaction of this key, signed here and handed to the endpoint ([`ChainClient::sign_and_send`]).
pub(crate) struct SignedSend {
    pub(crate) hash: alloy::primitives::B256,
    pub(crate) raw: alloy::primitives::Bytes,
    /// The endpoint's answer. An error can have come after the node took the bytes (a timeout, a
    /// reset connection, "already known"): see [`Self::refused`].
    pub(crate) answer: std::result::Result<(), alloy::transports::TransportError>,
}

impl SignedSend {
    /// Whether the node refused the transaction for a reason it names, or the endpoint turned the
    /// request away for load (a 429), so that it was not taken. Anything else (a timeout, a reset
    /// connection, "already known") may have come after the node took it: the transaction counts as
    /// sent.
    pub(crate) fn refused(&self) -> bool {
        matches!(&self.answer, Err(e) if crate::staking::send_error_is_refusal(e)
            || crate::rpc_meter::error_is_overload(e))
    }

    /// The node's refusal when it refused the transaction (see [`Self::refused`]); the send itself
    /// otherwise: taken, or perhaps taken, which counts as sent.
    pub(crate) fn unless_refused(
        self,
    ) -> std::result::Result<Self, alloy::transports::TransportError> {
        if self.refused() {
            return Err(self.answer.err().unwrap_or_else(|| {
                alloy::transports::TransportErrorKind::custom_str("the node refused it")
            }));
        }
        Ok(self)
    }
}

/// The fee rule every zkminer send starts from (the reference daemons'): tip =
/// `max(2 x eth_maxPriorityFeePerGas, 0.01 gwei)` and maxFee = `2 x baseFee + tip`. Per-attempt
/// escalation and the per-nonce replacement floor build on these.
pub fn hemi_fees(base_fee: u128, suggested_tip: u128) -> (u128, u128) {
    let tip = suggested_tip.saturating_mul(2).max(MIN_PRIORITY_FEE_WEI);
    let max_fee = base_fee.saturating_mul(2).saturating_add(tip);
    (tip, max_fee)
}

/// `ChainClient::foreign_pending` from the counts read: the account's `mined` and `pending`
/// transaction counts, and this process's first anchor (`None` before it has sent anything). What
/// is unmined below the lower of the anchor and the pending count; a transaction the mempool
/// dropped is in neither count, and stops counting.
pub fn foreign_pending_range(
    mined: u64,
    pending: u64,
    first_anchor: Option<u64>,
) -> Option<(u64, u64)> {
    let top = first_anchor.map_or(pending, |anchor| anchor.min(pending));
    (top > mined).then_some((mined, top))
}

/// The endpoint did not answer the one chain-id read [`ChainClient::new`] makes (no route, a name
/// that does not resolve yet, refused, timed out, a TLS, HTTP or JSON-RPC error): what waiting can
/// fix, as after a boot or a logon before the network is up. Every other error of
/// [`ChainClient::new`] is the configuration's (a URL or an address that does not parse, the network
/// guard), or a chain id that differs from the configured one, which waiting cannot fix.
#[derive(Debug)]
pub struct ChainUnreachableAtStart(pub alloy::transports::TransportError);

impl std::fmt::Display for ChainUnreachableAtStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Failed to query RPC chain_id at startup")
    }
}

impl std::error::Error for ChainUnreachableAtStart {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Whether `e` (from [`ChainClient::new`]) is [`ChainUnreachableAtStart`].
pub fn unreachable_at_start(e: &anyhow::Error) -> bool {
    e.downcast_ref::<ChainUnreachableAtStart>().is_some()
}

impl ChainClient {
    /// Create a new ChainClient from config + signer.
    pub async fn new(config: &ZkMinerConfig, signer: PrivateKeySigner) -> Result<Self> {
        let address = signer.address();
        Self::connect(config, signer, address, false).await
    }

    /// A client that reads the chain as `address` and can send nothing.
    ///
    /// It holds no key of the operator's: it signs with a throwaway key, and its transport refuses
    /// every request that would broadcast a transaction or have the node sign one (see
    /// [`crate::send_guard`]). Calls that depend on the sender (the claim quote) name `address`
    /// explicitly, so they answer as they would for that prover.
    pub async fn new_watch_only(config: &ZkMinerConfig, address: Address) -> Result<Self> {
        Self::connect(config, PrivateKeySigner::random(), address, true).await
    }

    /// The book of gas this key's transactions spent ([`crate::gas::SpendBook`]).
    pub(crate) fn spend_book(&self) -> std::sync::MutexGuard<'_, crate::gas::SpendBook> {
        self.spend.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// [`crate::tx::await_receipt`] for a transaction this key sent, counting the gas its receipt
    /// says it spent ([`crate::gas::SpendBook`]). The wait itself is the same.
    pub(crate) async fn await_own_receipt(
        &self,
        tx_hash: alloy::primitives::B256,
        budget: std::time::Duration,
    ) -> Option<alloy::rpc::types::TransactionReceipt> {
        let receipt = crate::tx::await_receipt(&*self.provider, tx_hash, budget).await?;
        self.spend_book().note(
            receipt.transaction_hash,
            receipt.gas_used,
            receipt.effective_gas_price,
        );
        Some(receipt)
    }

    /// Whether this client was built by [`Self::new_watch_only`].
    pub fn is_watch_only(&self) -> bool {
        self.watch_only
    }

    /// The guarded ELF downloader every program fetch goes through.
    pub fn elf_fetcher(&self) -> &crate::programs::ElfFetcher {
        &self.elf_fetcher
    }

    async fn connect(
        config: &ZkMinerConfig,
        signer: PrivateKeySigner,
        address: Address,
        watch_only: bool,
    ) -> Result<Self> {
        // First: a config that would let requesters reach this host's private network on a
        // production chain is refused before anything connects anywhere.
        config.validate_network()?;
        // The system proxy setting the HTTP client is built with, for the outage page.
        crate::rpc_path::proxy::note_start(&config.chain.rpc_url);
        warn_of_rpc_exposure(&config.chain.rpc_url);
        let elf_fetcher = crate::programs::ElfFetcher::from_config(config)?;
        // The chain every signature of this key is for is the CONFIGURED one, which the endpoint
        // confirms once below. Left unset, alloy asks the endpoint for the id when the first
        // transaction is sent and signs whatever it answers then: an endpoint that changes its
        // answer after the check (or anyone on the path of a plain-http one) would get every
        // transaction of the key signed for a chain of its choosing, where the same address may
        // hold funds. Bound in the signer (a transaction naming another chain is not signed) and
        // in the provider's chain-id filler below (no send asks).
        let signer = signer.with_chain_id(Some(config.chain.chain_id));
        let wallet = EthereumWallet::from(signer.clone());

        let rpc_url = config.chain.rpc_url.parse().context("Invalid RPC URL")?;

        // Install an RPC meter layer so we can report request volume (it counts
        // every JSON-RPC call, including alloy-internal receipt/gas/nonce calls).
        let rpc_meter = crate::rpc_meter::RpcMeter::new();
        // Transport-level timeouts so NO RPC await can hang forever. A
        // black-holing endpoint (TCP accepted, no HTTP response — the documented
        // flaky-testnet failure) would otherwise wedge any await indefinitely: the
        // post-claim lockDeadline read, the serial startup-recovery loop, the batch
        // reconcile read. Any of those hanging strands collateral past its deadline to
        // a keeper slash with no in-session recovery. A per-request ceiling bounds
        // every call at the transport layer, beneath every caller, so a stalled
        // endpoint fails fast (Err, handled by the existing retry/poll paths) instead
        // of blocking forever. 45s is well above a healthy call yet finite.
        // `localhost` is connected to as 127.0.0.1 (`crate::rpc_path`).
        let http_client = crate::rpc_path::client_builder(&config.chain.rpc_url)
            // An explicit User-Agent: the public Hemi RPC answers HTTP 403 to some client UAs (a
            // blocklist, e.g. Python-urllib); identify ourselves rather than ride a library default.
            .user_agent(concat!("zkminer/", env!("CARGO_PKG_VERSION")))
            .timeout(std::time::Duration::from_secs(45))
            .connect_timeout(std::time::Duration::from_secs(10))
            // No redirect is followed: one would send the request again, a signed transaction
            // included, to whatever host the answer names (the operator's own network included),
            // and over http for an https endpoint. An endpoint behind a redirect is configured by
            // its final URL.
            .redirect(alloy::transports::http::reqwest::redirect::Policy::none())
            .build()
            .context("Failed to build HTTP client with timeouts")?;
        let http = alloy::transports::http::Http::with_client(http_client, rpc_url);
        // Two burst-shaping measures against the public endpoint's ~5 req/s
        // per-second cap (which tripped at only ~70 req/min sustained because concurrent
        // lifecycles + the monitor/refresh loops fired in the same second):
        //  - ThrottleLayer (OUTERMOST, MeterLayer innermost so genuine 429s still reach
        //    the meter) paces dispatch to <=4/s, structurally preventing same-second
        //    spikes regardless of concurrency. Steady state (~1-2/s) is untouched.
        //    Queued requests are served by priority lane (design §17.6): held-lock reads and
        //    sends, then lock transactions, then pre-claim reads (capped at 25% of the rate),
        //    then everything else. A request takes the lane of its `rpc_meter::with_lane`
        //    scope; unscoped requests are all `Lane::Default`, i.e. the single FIFO limiter.
        //  - with_poll_interval(12s) widens alloy's watcher heartbeat cadence. NOTE: on
        //    the `run` path this is now DEFENSE-IN-DEPTH ONLY — no code registers the
        //    watcher anymore (every receipt wait goes through crate::tx::await_receipt,
        //    which polls eth_getTransactionReceipt directly and never unpauses the
        //    heartbeat). The interval still governs any future/one-off get_receipt()
        //    caller (e.g. the sp1_demo command). Do NOT reintroduce get_receipt() in the
        //    miner paths believing this interval makes it cheap — use await_receipt.
        // The send guard goes OUTERMOST, so a refused send is neither paced nor counted. For an
        // endpoint on this machine (Windows), who listens there is checked before each request
        // (`crate::rpc_path::listener`), under the pacer and over the meter: a request refused
        // there is paced like any other and never counted as sent.
        let listener_guard = crate::rpc_path::listener::ListenerGuard::for_url(
            "[chain] rpc_url",
            &config.chain.rpc_url,
            &config.chain.rpc_listener_accounts,
        )?;
        let throttle = crate::rpc_meter::ThrottleLayer::with_lanes(
            config
                .chain
                .max_requests_per_sec
                .unwrap_or(if watch_only { 1 } else { 4 }),
            // `with_lanes` holds the share to (0, 1] and ignores a non-finite one.
            crate::rpc_meter::LaneConfig {
                pre_claim_share: config
                    .chain
                    .preclaim_read_share
                    .unwrap_or(crate::rpc_meter::LaneConfig::default().pre_claim_share),
            },
        );
        let rpc_client = alloy::rpc::client::ClientBuilder::default()
            .layer(crate::send_guard::SendGuardLayer::new(watch_only))
            .layer(throttle.clone())
            .layer(crate::rpc_path::listener::ListenerGuardLayer::new(
                listener_guard,
            ))
            .layer(crate::rpc_meter::MeterLayer::new(rpc_meter.clone()))
            .transport(http, false)
            .with_poll_interval(std::time::Duration::from_secs(12));
        // alloy's recommended fillers (`ProviderBuilder::new()`), but for the chain id: filled from
        // the config, where the default filler would read it from the endpoint at the first send.
        let provider = ProviderBuilder::<_, _, alloy::network::Ethereum>::default()
            .filler(JoinFill::new(
                GasFiller,
                JoinFill::new(
                    BlobGasFiller::default(),
                    JoinFill::new(
                        NonceFiller::default(),
                        ChainIdFiller::new(Some(config.chain.chain_id)),
                    ),
                ),
            ))
            .wallet(wallet)
            .connect_client(rpc_client);

        let hemi_prove: Address = config
            .contracts
            .hemi_prove
            .parse()
            .context("Invalid hemi_prove address")?;
        let hemi_prove_staking: Address = config
            .contracts
            .hemi_prove_staking
            .parse()
            .context("Invalid hemi_prove_staking address")?;
        let hemi_prove_registry: Address = config
            .contracts
            .hemi_prove_registry
            .parse()
            .context("Invalid hemi_prove_registry address")?;
        let hemi_token: Address = config
            .contracts
            .hemi_token
            .parse()
            .context("Invalid hemi_token address")?;

        // Unset: the known deployment's for this chain (programs' ELF sources come only from it, and
        // the deployment check requires the live one), else none.
        let program_registry: Option<Address> = if config.contracts.program_registry.is_empty() {
            crate::deployment::known_deployment(config.chain.chain_id).map(|k| k.program_registry)
        } else {
            Some(
                config
                    .contracts
                    .program_registry
                    .parse()
                    .context("Invalid program_registry address")?,
            )
        };

        // Verify the RPC's chain_id matches what the config claims. Prevents
        // silent misconfiguration (e.g., testnet config pointed at mainnet RPC)
        // which would cause EIP-712 signatures to fail on-chain and wasted gas.
        // Only a check: what is signed is the configured id (above), not this answer.
        // Its failure is typed: a start with locks on record waits for the endpoint to answer
        // (`ChainUnreachableAtStart`), where every error above, and a chain id that differs, is
        // the configuration's and ends the start.
        let rpc_chain_id = provider.get_chain_id().await.map_err(|e| {
            // The note on `localhost` keeps the typed error below it (anyhow downcasts through
            // context), so a start with locks on record still waits for the endpoint.
            anyhow::Error::new(ChainUnreachableAtStart(e)).context(format!(
                "Failed to query RPC chain_id at startup{}",
                crate::rpc_path::localhost_note(&config.chain.rpc_url)
            ))
        })?;
        if rpc_chain_id != config.chain.chain_id {
            anyhow::bail!(
                "Chain ID mismatch: config says {}, RPC reports {}. \
                 Update config.chain.chain_id or point rpc_url at the correct network.",
                config.chain.chain_id,
                rpc_chain_id,
            );
        }

        let gas_price = config
            .chain
            .gas_price_gwei
            .map(|g| (g * 1e9).round() as u128);

        let fulfill_gas_limit = config
            .chain
            .fulfill_gas_limit
            .unwrap_or(DEFAULT_FULFILL_GAS_LIMIT);
        let scan_from_block = config.chain.scan_from_block.unwrap_or_else(|| {
            crate::deployment::known_deployment(config.chain.chain_id)
                .map(|k| k.scan_from_block)
                .unwrap_or(0)
        });
        // Never below a fixed gas price the operator configured.
        let fee_ceiling = fee_ceiling_wei(config.chain.fee_ceiling_gwei, gas_price);
        warn_of_fixed_price_flat_ladder(config.chain.gas_price_gwei, config.chain.fee_ceiling_gwei);

        Ok(Self {
            provider: Arc::new(provider),
            signer,
            address,
            chain_id: config.chain.chain_id,
            hemi_prove,
            hemi_prove_staking,
            hemi_prove_registry,
            hemi_token,
            program_registry,
            gas_price,
            fulfill_gas_limit,
            scan_from_block,
            fee_ceiling,
            assigned_job_callers: config.chain.assigned_job_callers.clone().into(),
            watch_only,
            funds_short_at: Arc::new(AtomicU64::new(0)),
            last_max_fee: Arc::new(AtomicU64::new(0)),
            last_base_fee: Arc::new(AtomicU64::new(0)),
            eth_balance_seen: Arc::new(std::sync::Mutex::new(None)),
            tx_lock: Arc::new(tokio::sync::Mutex::new(())),
            head_block: Arc::new(AtomicU64::new(0)),
            program_info_cache: Arc::new(std::sync::Mutex::new(ProgramInfoCache::default())),
            submit_tx_cache: Arc::new(std::sync::Mutex::new(SubmitTxCache::default())),
            elf_fetcher,
            nonce_mgr: Arc::new(crate::nonce::NonceManager::new()),
            abandoned_fulfill_nonces: Arc::new(std::sync::Mutex::new(Default::default())),
            da_book: Arc::new(std::sync::Mutex::new(Default::default())),
            backlog_reader: Arc::new(crate::da::BacklogReader::default()),
            fulfil_reverts: Arc::new(std::sync::Mutex::new(Default::default())),
            rpc_meter,
            throttle,
            spend: Arc::new(std::sync::Mutex::new(Default::default())),
            signed_journal: Arc::new(std::sync::OnceLock::new()),
            accepted_sends: Arc::new(std::sync::Mutex::new(AcceptedSends::new())),
        })
    }

    /// Shared RPC request meter (total + rolling-minute counts).
    pub fn rpc_meter(&self) -> Arc<crate::rpc_meter::RpcMeter> {
        self.rpc_meter.clone()
    }

    /// Record that the node refused one of our sends for insufficient ETH (see
    /// [`Self::funds_short`]). Pages once per hold window.
    pub fn note_funds_short(&self) {
        let now = wall_now();
        let prev = self.funds_short_at.swap(now, Ordering::Relaxed);
        if prev == 0 || now.saturating_sub(prev) >= FUNDS_SHORT_HOLD_SECS {
            tracing::error!(
                "PAGE: FUNDS-SHORT — the node refused a send from {} for insufficient ETH; no new \
                 claims until the balance covers a fulfil (fund the key for fulfil gas limit x fee \
                 ceiling per pending fulfil)",
                self.address
            );
        }
    }

    /// True while a recent send was refused for insufficient ETH.
    pub fn funds_short(&self) -> bool {
        let t = self.funds_short_at.load(Ordering::Relaxed);
        t != 0 && wall_now().saturating_sub(t) < FUNDS_SHORT_HOLD_SECS
    }

    /// Clear the funds-short hold (the brain re-read the balance and it covers a fulfil again).
    pub fn clear_funds_short(&self) {
        self.funds_short_at.store(0, Ordering::Relaxed);
    }

    /// After anchoring at the PENDING count on a fresh start: anything in `[mined, pending)` is a tx a
    /// previous run left in the mempool, with no owner in this process and no record here. If it is
    /// stuck (out-bid by a block-filler, under a raised base fee), every later fulfil and release
    /// queues behind it unmined, and nothing would ever bid at that nonce. Record the abandonment
    /// evidence the gap watchdog acts on: a tx that mines in the next block or two is pruned before the
    /// watchdog's persistence gate passes, and one that does not is displaced.
    ///
    /// The mined count is read a few times: one failed read (a 429 in the start-up burst) used to
    /// leave every such transaction unmarked for the whole run, a stuck one then holding every later
    /// transaction of the key with nothing to displace it. The anchor's count stays recorded as
    /// still to be marked ([`crate::nonce::NonceManager::sync_if_unsynced`]) until a read succeeds:
    /// still unread here (or this cut short), the marks are made at the gap watchdog's next look,
    /// which reads that count anyway.
    async fn note_inherited_pending(&self) {
        for attempt in 1..=3u32 {
            match self.provider.get_transaction_count(self.address).await {
                Ok(mined) => {
                    if let Some(pending) = self.nonce_mgr.take_deferred_inherited() {
                        self.mark_inherited(mined, pending);
                    }
                    return;
                }
                Err(e) => {
                    tracing::debug!("mined count for the inherited nonces failed ({e:#})");
                    if attempt < 3 {
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    }
                }
            }
        }
        tracing::warn!(
            "the transactions a previous run left pending could not be counted at the first send \
             (the endpoint did not answer); they are marked at the next nonce check"
        );
    }

    /// Mark the nonces `[mined, pending)` a previous run left pending (see
    /// [`Self::note_inherited_pending`]).
    fn mark_inherited(&self, mined: u64, pending: u64) {
        const MAX_INHERITED: u64 = 64;
        for n in mined..pending.min(mined.saturating_add(MAX_INHERITED)) {
            // A fulfil or release of ours the journal recorded (taken back at start): ours, live.
            if self.nonce_mgr.live_send(n).is_some() {
                continue;
            }
            tracing::warn!(
                "nonce {n} was left pending by a previous run — displaced if it stays stuck"
            );
            self.nonce_mgr.note_unresolved(n);
        }
    }

    /// Reserve a DISTINCT nonce for one tx operation. Each concurrent lifecycle task gets
    /// its own nonce (a recycled gap first, else the next fresh one), so no two tasks
    /// share a nonce and a re-broadcast can only displace the task's OWN stuck predecessor.
    /// The caller owns the returned nonce across its retry loop and must, on completion,
    /// call exactly one of [`commit_nonce`](Self::commit_nonce) (mined),
    /// [`abort_nonce`](Self::abort_nonce) (definitively did not land — recycle the gap),
    /// or hand it to `release_job` (fulfill→release displacement).
    ///
    /// Cancel-safe: the nonce is reserved by the last, synchronous step, so a caller whose future is
    /// dropped at an await here has reserved nothing (a reservation lost after it was taken would be
    /// a hole below every later send). The previous run's pending nonces are marked before it, and
    /// if that is cut short the gap watchdog marks them at its next look.
    pub async fn reserve_nonce(&self) -> Result<u64> {
        // Fast path: already synced.
        if let Some(n) = self.nonce_mgr.try_reserve() {
            return Ok(n);
        }
        // Unsynced → fetch the chain nonce and anchor. Loop to resolve a race where a
        // concurrent task anchors first (then our anchor returns false → retry try_reserve).
        loop {
            let chain = self.anchor_count().await?;
            if self.nonce_mgr.sync_if_unsynced(chain) {
                self.note_inherited_pending().await;
            }
            if let Some(n) = self.nonce_mgr.try_reserve() {
                return Ok(n);
            }
        }
    }

    /// The pending count the allocator anchors at: an answer the endpoint gives twice in a row.
    ///
    /// The allocator only ever moves up, so one wrong answer above the account's nonce (a faulty
    /// replica, a party on the path) would put every later transaction of the run at a nonce the
    /// chain never reaches, with nothing in the process to bring it back; one below it would aim
    /// the first send at a transaction a previous run left pending. Honest answers agree, but for
    /// the moment a transaction lands between two reads.
    async fn anchor_count(&self) -> Result<u64> {
        let read = || async {
            self.provider
                .get_transaction_count(self.address)
                .pending()
                .await
                .context("Failed to fetch nonce")
        };
        let mut last = read().await?;
        for _ in 0..3 {
            let again = read().await?;
            if again == last {
                return Ok(again);
            }
            last = again;
        }
        anyhow::bail!(
            "the endpoint's answers for {}'s pending nonce do not agree; not anchoring on one of them",
            self.address
        )
    }

    /// The nonces (`[from, to)`) of this account's transactions still unmined that this process
    /// did not send: below its first anchor ([`crate::nonce::NonceManager::first_anchor`]), or,
    /// before it has sent anything, every one the pending count shows. A previous run's (or another
    /// process's) transaction still in the mempool, a stake whose receipt a restart cut off among
    /// them. `None`: none. A lagging replica's low mined count reads as one more: fails closed, as
    /// does a count that cannot be read.
    ///
    /// Bounded by the pending count read now, not by the anchor alone: a transaction below the
    /// anchor that the mempool DROPPED is in neither count, and with the anchor as the bound the
    /// check stayed shut for the rest of the run, unless something was mined at that nonce.
    pub async fn foreign_pending(&self) -> Result<Option<(u64, u64)>> {
        let mined = self
            .provider
            .get_transaction_count(self.address)
            .await
            .context("Failed to read the mined nonce")?;
        let pending = self
            .provider
            .get_transaction_count(self.address)
            .pending()
            .await
            .context("Failed to read the pending nonce")?;
        Ok(foreign_pending_range(
            mined,
            pending,
            self.nonce_mgr.first_anchor(),
        ))
    }

    /// Whether `nonce` is currently a recycled gap. Exposed for tests that must assert an
    /// accepted-but-unconfirmed send did NOT recycle its nonce.
    pub fn nonce_is_freed(&self, nonce: u64) -> bool {
        self.nonce_mgr.is_freed(nonce)
    }

    /// The next FRESH nonce the allocator would hand out, if synced. Exposed for the
    /// nonce-gap tests, which must position the allocator relative to the chain frontier.
    pub fn peek_nonce(&self) -> Option<u64> {
        self.nonce_mgr.peek_next()
    }

    /// Record that `used` was accepted on-chain, so it is never reissued and the allocator
    /// stays ahead of it.
    pub fn commit_nonce(&self, used: u64) {
        self.nonce_mgr.commit(used);
    }

    /// Record a fee we successfully BROADCAST at `nonce`, so a later send at the same
    /// nonce is forced above it. See `NonceManager::note_broadcast` for the wedge this
    /// prevents. Call ONLY after the node accepted the tx.
    pub fn note_broadcast_fee(&self, nonce: u64, tip: u128, max_fee: u128, seed_max_fee: u128) {
        self.nonce_mgr
            .note_broadcast(nonce, tip, max_fee, seed_max_fee);
    }

    /// Mark `nonce` as legitimately in use by an accepted send that records no fee (the
    /// staking paths; alloy's gas filler owns their fee pair). See `NonceManager::note_sent`.
    pub fn note_nonce_in_use(&self, nonce: u64) {
        self.nonce_mgr.note_sent(nonce);
    }

    /// Highest `(tip, max_fee)` broadcast at `nonce`, if any (see `note_broadcast_fee`).
    pub fn nonce_fee_floor(&self, nonce: u64) -> Option<(u128, u128)> {
        self.nonce_mgr.fee_floor(nonce)
    }

    /// Leave abort evidence at `nonce` without offering it back to reservers.
    pub fn note_nonce_unresolved(&self, nonce: u64) {
        self.nonce_mgr.note_unresolved(nonce);
    }

    /// Record that we cannot outbid the tx resident at `nonce`.
    pub fn note_nonce_undisplaceable(&self, nonce: u64) {
        self.nonce_mgr.note_undisplaceable(nonce);
    }

    /// True while the signer is jammed by an undisplaceable nonce: nothing at or above
    /// it can mine, so taking on new collateral would bond work we cannot release.
    pub fn signer_is_jammed(&self) -> bool {
        self.nonce_mgr.is_jammed()
    }

    /// Drop a jam record once chain truth confirms the frontier has passed it.
    pub fn clear_jammed_nonce(&self, nonce: u64) {
        self.nonce_mgr.clear_undisplaceable(nonce);
    }

    /// Re-confirm a jam that chain truth says is still real, restarting its TTL.
    pub fn refresh_jammed_nonce(&self, nonce: u64) {
        self.nonce_mgr.refresh_undisplaceable(nonce);
    }

    /// Lowest nonce currently believed undisplaceable, for diagnostics.
    pub fn jammed_nonce(&self) -> Option<u64> {
        self.nonce_mgr.jammed_nonce()
    }

    /// Fee-floor state at `nonce`, including whether the ratchet cap leaves room for
    /// a strictly-higher replacement. See [`crate::nonce::NonceManager::fee_floor_state`].
    pub fn nonce_fee_floor_state(&self, nonce: u64) -> Option<crate::nonce::FeeFloorState> {
        self.nonce_mgr.fee_floor_state(nonce)
    }

    /// The max cost the node counts for our pending transactions other than the one at `nonce`
    /// (see [`crate::nonce::NonceManager::pending_max_cost`]).
    pub(crate) fn pending_max_cost_except(&self, nonce: u64) -> u128 {
        self.nonce_mgr.pending_max_cost(nonce)
    }

    /// Recycle a reserved nonce as a gap, so the next reservation refills it and the
    /// on-chain sequence stays gap-free.
    ///
    /// Prefer calling this only when the tx definitively did NOT land. The tx-layer give-up
    /// paths nonetheless abort even when it MIGHT still be pending, because for THEM a
    /// reserved-but-unresolved nonce is a gap nothing will refill.
    ///
    /// Be precise about what "self-heals" means, because it differs by state. If the tx has
    /// MINED, a reuser gets "nonce too low" and resyncs — harmless. If it is still POOLED,
    /// the reuser instead gets "replacement transaction underpriced"/"already known", which
    /// `is_same_nonce_pending` matches FIRST, so it keeps the nonce and escalates until it
    /// EVICTS our live tx. That is a real cost, not a self-heal, and it is why the exceptions
    /// below exist rather than being mere style.
    ///
    /// The exceptions are documented at their call sites: the staking receipt-timeout arms
    /// must NOT abort — leaving the nonce reserved-but-unresolved is safe there, because the
    /// gap detector finds such a hole off the node's pending count — and a stuck fulfill's
    /// nonce is HANDED to `release_job` via the stash rather than recycled, so the release
    /// can displace it at that exact nonce.
    ///
    /// Once a state read has shown the operation settled, use [`settle_nonce`](Self::settle_nonce)
    /// instead: our own transaction at the nonce may be what settled it.
    pub fn abort_nonce(&self, nonce: u64) {
        self.nonce_mgr.abort(nonce);
    }

    /// Resolve a reserved nonce once a STATE read has shown the operation settled — the job
    /// fulfilled, locked or released by us, or no longer ours — while the receipt of what we
    /// sent at `nonce` was never seen. Commits when our mined transaction count is past `nonce`,
    /// aborts otherwise; returns whether it committed.
    ///
    /// The state alone cannot say which of our transactions caused it, so it is no proof that
    /// `nonce` was consumed; the mined count is: on a single-signer account a count past `nonce`
    /// means a transaction of ours at `nonce` mined (this one, a same-nonce replacement or a
    /// filler). Recycling such a nonce hands the next reservation a guaranteed "nonce too low" —
    /// what a fulfil whose receipt wait ended inside the block that mined it used to do. Below the
    /// count, nothing at `nonce` has mined (yet), and the gap must be refilled: abort.
    ///
    /// `seen_at` is the block the state read was taken at. The count is read there first — the
    /// same view as the state, so one lagging replica answering "latest" cannot turn a mined nonce
    /// into a recycled one — then at the latest block. An unreadable count aborts, as before.
    pub async fn settle_nonce(&self, nonce: u64, seen_at: Option<u64>) -> bool {
        let at = seen_at
            .map(alloy::eips::BlockId::number)
            .into_iter()
            .chain(std::iter::once(alloy::eips::BlockId::latest()));
        for block in at {
            if let Ok(count) = self
                .provider
                .get_transaction_count(self.address)
                .block_id(block)
                .await
            {
                if count > nonce {
                    self.commit_nonce(nonce);
                    return true;
                }
            }
        }
        self.abort_nonce(nonce);
        false
    }

    /// Drain the fulfil nonce stashed for `job_id` (if any) on a path where no release will run
    /// for it — the job settled or the lock is gone — through [`Self::settle_nonce`]: the stashed
    /// fulfil may be the very transaction that settled it.
    pub async fn settle_abandoned_nonce(&self, job_id: alloy::primitives::B256) {
        if let Some(n) = self.take_abandoned_nonce(job_id) {
            self.settle_nonce(n, None).await;
        }
    }

    /// True if one of our txs is EXECUTABLE at the mined frontier, i.e. `pending > mined`.
    ///
    /// `nonce_gap_frontier`'s branch (B) (`is_freed` /
    /// `recently_aborted`) deliberately does NO pending check — it exists to DISPLACE a stuck
    /// low-fee tx of ours, which is right for the brain's watchdog but wrong for a caller
    /// that is about to exit: the tx-layer give-up paths abort a nonce whose tx they actually
    /// BROADCAST, so healing there replaces a still-mineable `releaseJob` with a 0-value
    /// self-transfer and nothing survives to re-send it. Callers that cannot re-send must
    /// gate on this: when something is executable at the frontier there is no wedge at all
    /// (the queue cascades once it mines).
    pub async fn frontier_has_executable_tx(&self) -> Result<bool> {
        let mined = self
            .provider
            .get_transaction_count(self.address)
            .await
            .context("frontier check: mined nonce")?;
        self.frontier_has_executable_tx_at(mined).await
    }

    /// As above, but against a frontier the caller already observed.
    ///
    /// `mined` MUST be the frontier the nomination was derived from. Re-reading it here
    /// recreates the two-frontier split `nonce_gap_frontier_with_mined` exists to eliminate —
    /// and only in the PERMISSIVE direction: a fresher `mined` can only flip `pending > mined`
    /// from true to false, which makes the sole guard on the destructive arm say "nothing
    /// executable" and return early, skipping the fall-through that would have found the
    /// genuine hole above. `hole_we_own` does not re-validate, and `is_freed` stays true for
    /// an already-mined nonce when its owner gave up (no commit, no resync on that path), so
    /// the healer signs at a consumed nonce, gets "nonce too low", and the walk breaks.
    async fn frontier_has_executable_tx_at(&self, mined: u64) -> Result<bool> {
        let pending = self
            .provider
            .get_transaction_count(self.address)
            .pending()
            .await
            .context("frontier check: pending nonce")?;
        // Fail CLOSED on an impossible read. `pending < mined` cannot happen on a coherent
        // node, so it means a lagging replica answered — and this is the SOLE guard on the
        // destructive `hole == mined` arm. Its sibling `pending_hole` clamps the identical
        // read; treating a stale read as "nothing executable" would let the healer evict our
        // own live releaseJob seconds before process::exit.
        if pending < mined {
            return Ok(true);
        }
        Ok(pending > mined)
    }

    /// After a "nonce too low"/"too high" (an external tx — e.g. a stake/mint that
    /// bypasses this allocator — advanced the account), re-fetch the chain nonce and
    /// advance the allocator past it. Only ever raises `next`; never reissues an in-flight
    /// nonce. Returns the (possibly-updated) chain nonce.
    pub async fn resync_nonce(&self) -> Result<u64> {
        // Use the MINED frontier (`.latest()`), NOT `.pending()`. resync
        // prunes recycled gaps below the frontier, and only a MINED nonce proves the gap
        // below it is truly consumed. `.pending()` counts still-in-mempool txs, so a
        // genuine recycled gap (abort() deliberately recycles a possibly-pending nonce)
        // could be pruned from `freed` while its tx is merely pending; if that tx is then
        // evicted, the nonce becomes a permanent on-chain gap `freed` no longer holds →
        // the whole signer wedges. The mined frontier can only advance monotonically as
        // txs actually mine, so pruning against it never forgets a live gap.
        let read_mined = || async {
            self.provider
                .get_transaction_count(self.address)
                .await
                .context("Failed to re-sync nonce")
        };
        let chain = read_mined().await?;
        // At or below everything this process handed out: the usual answer. It can only prune.
        let Some(next) = self.nonce_mgr.peek_next().filter(|next| chain > *next) else {
            self.nonce_mgr.resync(chain);
            return Ok(chain);
        };
        // Above it: transactions sent from elsewhere took those nonces (a stake from another
        // process), or the answer is wrong. The allocator never comes down, so one wrong answer
        // here put every later claim, fulfil and release at a nonce the chain never reaches, for
        // the rest of the run. Follow it only if the endpoint repeats it and its own pending
        // count agrees (a node's pending count is never below its mined one).
        let again = read_mined().await?;
        let pending = self
            .provider
            .get_transaction_count(self.address)
            .pending()
            .await
            .context("Failed to re-sync nonce (pending count)")?;
        if again >= chain && pending >= chain {
            self.nonce_mgr.resync(chain);
            return Ok(chain);
        }
        // Not repeated: only what every answer agrees on, and nothing above what was handed out.
        let agreed = chain.min(again).min(pending).min(next);
        tracing::warn!(
            "nonce re-sync: the endpoint answered a mined count of {chain} for {} (the allocator is \
             at {next}), then {again} with {pending} pending — not following an answer it does \
             not repeat",
            self.address
        );
        self.nonce_mgr.resync(agreed);
        Ok(agreed)
    }

    /// The lowest nonce with no EXECUTABLE tx, if we have handed out anything strictly above
    /// it. Shared by the detector's branch (A) and by `nonce_gap_safe_to_fill`'s fallback.
    ///
    /// `> pending + 1`: we must have reserved a nonce ABOVE the hole, which is what proves
    /// something is actually blocked behind it. Without it, one reserved-but-unsent nonce
    /// reads as a hole.
    async fn pending_hole(&self, mined: u64) -> Result<Option<u64>> {
        let next = match self.nonce_mgr.peek_next() {
            Some(n) => n,
            None => return Ok(None),
        };
        if next <= mined.saturating_add(1) {
            return Ok(None); // nothing handed out past the frontier: no pending read needed
        }
        // `.max(mined)` because pending can never legitimately trail mined; a load-balanced
        // RPC serving a stale pending read must not fabricate a low hole.
        let pending = self
            .provider
            .get_transaction_count(self.address)
            .pending()
            .await
            .context("gap-check: pending nonce")?
            .max(mined);
        Ok((next > pending.saturating_add(1)).then_some(pending))
    }

    /// Detect and heal a nonce GAP that has wedged the signer. A hole at the mined frontier
    /// — an evicted external tx (e.g. a stake/mint from another process or the alloy
    /// NonceFiller bypass), or a below-`next` abort-gap that no
    /// organic reserve has refilled — leaves our higher-nonce txs queued forever (the
    /// sequential-nonce rule) with NO error surfaced, and neither `resync` (only raises
    /// next) nor `reserve` (only hands out freed/next) can fill it. This sends a 0-value
    /// self-transfer at the mined-frontier nonce so the queued txs cascade and mine.
    ///
    /// Returns `Ok(true)` if it filled a gap. GUARD: the caller MUST only invoke this after
    /// confirming the wedge has PERSISTED (a freshly reserved-but-unsent nonce would else be
    /// mistaken for a gap and collided with); a legit unsent reservation is sent within a
    /// tick, so a wedge that survives ~90s is a real hole.
    /// Cheap wedge detector: returns `Some(mined)` (the hole to fill) if the signer is
    /// wedged behind a gap — we reserved beyond `mined+1` (so `mined` is a real hole, not a
    /// single unsent reservation) yet nothing is executable (`pending == mined`) — else
    /// `None`. The caller should require this to PERSIST (same gap across ≥2 checks) before
    /// healing, so a transient reserved-but-unsent nonce is never mistaken for a hole.
    pub async fn nonce_gap_frontier(&self) -> Result<Option<u64>> {
        Ok(self.nonce_gap_frontier_with_mined().await?.0)
    }

    /// As [`nonce_gap_frontier`], but also returns the mined frontier it observed.
    ///
    /// The gate used to take its own `getTransactionCount(latest)`, so it could decide against
    /// a DIFFERENT frontier than the one that produced the nomination. Both directions were
    /// live: if the chain advanced (`hole < mined`) the nomination is already consumed and
    /// bidding there is rejected "nonce too low", which returns Err and breaks the multi-hole
    /// walk before it reaches the real hole; if the read regressed (a lagging replica),
    /// `hole > mined` became spuriously true and skipped the frontier defence entirely.
    /// Sharing one read makes `hole >= mined` hold BY CONSTRUCTION — branch (B) yields
    /// `mined`, and `pending_hole` returns `pending.max(mined)` — so the unhandled case
    /// ceases to exist rather than being patched. It also removes an RPC from the gate.
    ///
    /// [`nonce_gap_frontier`]: ChainClient::nonce_gap_frontier
    async fn nonce_gap_frontier_with_mined(&self) -> Result<(Option<u64>, u64)> {
        let mined = self
            .provider
            .get_transaction_count(self.address)
            .await
            .context("gap-check: mined nonce")?;
        // The previous run's pending transactions, if the first send could not count them.
        if let Some(pending) = self.nonce_mgr.take_deferred_inherited() {
            self.mark_inherited(mined, pending);
        }
        let next = match self.nonce_mgr.peek_next() {
            Some(n) => n,
            None => return Ok((None, mined)),
        };
        // Reordered to avoid the second getTransactionCount(.pending())
        // whenever it can't change the answer — provably equivalent to the original
        // `(next > mined) && (external_hole || owned_stuck)` where
        // `external_hole = next > mined+1 && pending <= mined`, `owned_stuck = is_freed(mined)`.
        // No gap is possible unless we've reserved past the mined frontier.
        if next <= mined {
            return Ok((None, mined));
        }
        // (B) an ABORTED-but-stuck nonce we OWN (`freed` holds `mined`): our own tx there may
        //     be pending-but-unminable at a low fee, blocking a higher deadline-critical tx —
        //     safe to fill/displace because it's ours. Determinable from local state alone.
        //     `is_freed` alone FLICKERS: `reserve_locked` pops the nonce out of `freed` the
        //     moment it is re-handed-out, and a failing retry loop aborts/re-reserves the same
        //     nonce many times a second, so a once-a-minute sample nearly always misses it.
        //     A real one-nonce wedge can therefore stay invisible for many minutes.
        //     `recently_aborted` is the same evidence class (we abandoned a tx
        //     there) but sticky, and it is pruned the moment the nonce mines.
        // Only with something handed out above it: a lone recycled nonce at the frontier blocks
        // nothing, and the next reservation takes it first. Filling it would pay a self-transfer
        // (and the brain's receipt wait) for a signer that is not wedged.
        if next > mined.saturating_add(1)
            && (self.nonce_mgr.is_freed(mined)
                || self.nonce_mgr.recently_aborted(mined, ABORT_MEMORY))
        {
            return Ok((Some(mined), mined));
        }
        // (A) A hole ANYWHERE at or above the mined frontier — not just AT it.
        //
        // The node's pending count IS the lowest hole: `eth_getTransactionCount(pending)` is
        // the first nonce with no EXECUTABLE tx, and txs above a hole sit in the queued pool
        // without advancing it. So with mined=100, txs at 100 and 101, a hole at 102 and
        // queued txs at 103-104, `pending` is exactly 102.
        //
        // This branch used to demand `pending <= mined`, i.e. it could only ever nominate the
        // MINED frontier. A hole above it was structurally invisible: `pending > mined` failed
        // that test, and branch (B) looks for local evidence at `mined`, where a leaked
        // reservation leaves none. Detection was deferred until every nonce below the hole
        // mined — and never happened at all if one of them was itself stuck. Meanwhile every
        // tx above it is queued and unmineable, which for a releaseJob means its collateral
        // rides to the lock deadline and is lost.
        //
        // When `pending == mined` this is exactly the old `next > mined + 1` test, so the
        // previous behaviour is preserved verbatim.
        //
        // But the count is the answering node's own pool. Behind a load balancer whose replicas
        // do not share pools, or a provider that relays sends straight to the sequencer, a read
        // can answer `pending == mined` while our transactions at `mined` and above are live, and
        // the "hole" is then our own oldest transaction. A nonce that carries a live send of ours
        // is no hole: it is sent again, never replaced (`vouch_for_own_send`).
        if let Some(h) = self.pending_hole(mined).await? {
            if self.vouch_for_own_send(h).await {
                return Ok((None, mined));
            }
            return Ok((Some(h), mined));
        }
        Ok((None, mined))
    }

    /// The hole to heal, but ONLY if filling it cannot displace an executable transaction.
    ///
    /// For the shutdown/abandon path, which must never replace one of its own still-mineable
    /// `releaseJob` txs with a 0-value self-transfer: heal bids >= 4x base, the release ladder
    /// tops out far below that, and the process exits immediately afterwards with nothing
    /// alive to re-send — stranding exactly the nearest-deadline job it was trying to save.
    ///
    /// That path previously gated on `frontier_has_executable_tx()` alone, i.e. "if anything
    /// is executable at the mined frontier, do not heal". That is too coarse now that a
    /// hole ABOVE the frontier is detectable, and it excluded the very case the abandon path
    /// exists for: a skipped release leaves a hole BELOW the releaseJob txs it did broadcast,
    /// so the frontier IS busy (its own release is executable there) while the hole sits
    /// above it, queueing every release behind it until their lock deadlines pass.
    ///
    /// A hole strictly above the mined frontier is safe by construction: `pending` is the
    /// first nonce with no EXECUTABLE tx, so there is nothing there to displace.
    pub async fn nonce_gap_safe_to_fill(&self) -> Result<Option<u64>> {
        let (hole, mined) = match self.nonce_gap_frontier_with_mined().await? {
            (Some(h), m) => (h, m),
            (None, _) => return Ok(None),
        };
        if hole > mined {
            return Ok(self.hole_we_own(hole));
        }
        // hole == mined. "Nothing executable at the frontier" is NECESSARY but not
        // SUFFICIENT: during the abandon burst it is true BY CONSTRUCTION — every nonce is
        // pre-reserved before any task sends — so with the allocator level with chain
        // (mined=100, pending=100, next=103, all three still in pre-flight) this arm used to
        // return 100, the NEAREST-DEADLINE job's live nonce, and hand it a >=4x self-transfer
        // seconds before process::exit. Demand the same ownership evidence as the
        // above-frontier arm.
        // Guarded by TWO things, and deliberately not a third.
        //
        // (1) `frontier_has_executable_tx` — now fail-closed on an impossible read.
        // (2) `hole_we_own`'s `is_freed(hole)` — first-person proof we abandoned it AND that
        //     nobody has taken it since.
        //
        // An earlier version also demanded `fee_floor(mined).is_none()`, on the reasoning that
        // a broadcast at a not-yet-mined nonce means something of ours is live there. That is
        // a non-sequitur — not-mined does not imply still-pooled; a tx can be EVICTED, which
        // this file names as the canonical cause of a hole — and `fee_floor` is immortal at a
        // nonce that never mines (`commit` is its only pruner; `resync` skips it). As a
        // short-circuiting conjunct it was a permanent unilateral veto that skipped both
        // guards above.
        //
        // Relaxing it to `|| recently_aborted(..)` did not help either: `freed.insert` happens
        // ONLY inside `abort`, which writes the abort record in the same critical section, and
        // every acquisition path removes the nonce from `freed`. So `is_freed(N)` already
        // IMPLIES a matching abort record, and the disjunct could only ever change the answer
        // when that record had aged past ABORT_MEMORY or been TTL-swept — i.e. exactly when it
        // wrongly refused. It bought nothing and cost a clock artifact; it is gone.
        if !self.frontier_has_executable_tx_at(mined).await? {
            return Ok(self.hole_we_own(hole));
        }
        // Do NOT stop here. Branch (B) runs FIRST in the detector and its evidence
        // (`recently_aborted`) is sticky for 600s and survives re-reservation, so a stale
        // abort record at `mined` makes it nominate `mined` and mask a genuine hole above
        // — on precisely the shutdown path this function exists for. Fall through and ask
        // for the pending-based hole directly.
        match self.pending_hole(mined).await? {
            Some(h) if h > mined => Ok(self.hole_we_own(h)),
            _ => Ok(None),
        }
    }

    /// Ownership gate for filling ANY hole on the shutdown path.
    ///
    /// "Nothing executable at `pending`" does NOT mean "nobody owns it". The abandon
    /// path pre-reserves a nonce for EVERY doomed job in one burst (`run.rs`, before any task
    /// sends), and each task then makes several throttled RPCs at a 4 req/s global cap before
    /// its first broadcast; the join budget can expire with those tasks still live, since the
    /// timeout does not abort them. Such a nonce looks exactly like a hole.
    ///
    /// Filling it is not a harmless no-op — it is destructive. Heal bids >= 4x base, while
    /// the (pre-ceiling) release ladder topped out at attempt 10, i.e.
    /// 1.15^9 ~= 3.52x base. HISTORICALLY the release path called `escalated_fees` directly
    /// without `fees_over_floor`, so it could never lift over the heal's recorded fee: all 5
    /// attempts were rejected "replacement underpriced" and the releaseJob never reached the
    /// wire, silently. All four job paths now DO lift over the floor, so a heal-vs-release
    /// collision is recoverable rather than terminal — but the gate is still right, because
    /// recoverable is not free: it costs attempts from a deadline-critical budget, and the
    /// shutdown path exits with nothing alive to spend them.
    ///
    /// So require first-person evidence that the nonce is ours and ABANDONED: an abort record
    /// at the hole itself. Every skip arm in the abandon path recycles its nonce via
    /// `abort_nonce`, so this is true in that abandon scenario and false for a live
    /// unsent reservation.
    ///
    /// This is NOT the rejected "no recorded broadcast" heuristic: that inferred absence of a
    /// tx from absence of a fee record (unsound — the staking path records nothing). This is
    /// the PRESENCE of a first-person abort record, the same evidence class branch (B) uses.
    ///
    /// It does re-blind the shutdown path to a pure panic-leak, which is the right trade: the
    /// watchdog owns that shape (persistence-gated, process still alive), whereas here we exit
    /// immediately with nothing left to re-send a release we just destroyed.
    fn hole_we_own(&self, hole: u64) -> Option<u64> {
        // `is_freed` ONLY — deliberately NOT `recently_aborted`.
        //
        // `aborted_at` is designed to survive re-reservation (nonce.rs `or_insert`), and
        // `reserve_locked` reissues the LOWEST freed nonce FIRST. During the abandon burst
        // those two combine badly: the nonce carrying a fresh abort record is typically the
        // one just handed to the NEAREST-DEADLINE job, so the sticky arm reads a live
        // pre-flight release as "abandoned" and fills it — the exact destruction this gate
        // exists to prevent, via the evidence meant to authorise it.
        //
        // `is_freed` is the same evidence class but is invalidated by precisely the event
        // that makes filling destructive: a new owner taking the nonce.
        //
        // Branch (B) keeps `recently_aborted`: it needs the flicker-proofing (a periodic
        // sample can otherwise miss a one-nonce wedge) and it runs on the live watchdog,
        // where a wrong answer is re-sendable now that every send path reads and writes the
        // per-nonce fee floor.
        //
        // Branch (B) is NOT separately gated by `frontier_has_executable_tx`: that gate
        // exists only in THIS function, which the watchdog never calls. Branch (B) is
        // consumed ungated. What actually bounds it is
        // `note_broadcast` clearing `aborted_at` on an accepted send, so a re-reserved nonce
        // stops looking abandoned the moment it is legitimately in use.
        if self.nonce_mgr.is_freed(hole) {
            return Some(hole);
        }
        // Also ours, and provably unowned: a nonce left UNRESOLVED by a fee-cap give-up is
        // in neither `freed` nor reachable by `reserve_locked`, so unlike the sticky
        // `aborted_at` record it cannot name a live pre-flight release taken by a sibling.
        // Without this the bail arms are a skip arm that does not recycle, and this gate
        // declines the resulting hole as "not ours" -- stranding every queued releaseJob
        // above it during the drain.
        if self.nonce_mgr.is_unresolved(hole) {
            return Some(hole);
        }
        tracing::info!(
            "nonce {hole} looks like a hole but we hold neither a recycled-gap nor an \
             unresolved record for it — it may be a \
             live unsent reservation; not filling it during shutdown"
        );
        None
    }

    pub async fn heal_nonce_gap(&self) -> Result<bool> {
        match self.nonce_gap_frontier().await? {
            Some(h) => self.heal_nonce_gap_at(h).await,
            None => Ok(false),
        }
    }

    /// Fill/displace EXACTLY `hole`.
    ///
    /// Any caller that VETTED a nonce MUST use this rather than [`heal_nonce_gap`].
    ///
    /// This split is not cosmetic. `heal_nonce_gap` re-derives its target from the UNGATED
    /// `nonce_gap_frontier`, whose branch (B) is checked FIRST and nominates `mined` on a
    /// sticky `recently_aborted` record. `nonce_gap_safe_to_fill` deliberately DISAGREES
    /// with that — the fall-through is the whole point, and
    /// `a_stale_abort_record_at_the_frontier_does_not_mask_a_hole_above_it` pins a state
    /// where the two return different nonces. So a caller that gated and then called the
    /// argument-less form filled precisely the nonce its gate had refused: on the shutdown
    /// path, the executable `releaseJob` at the frontier, at >=4x base, with `process::exit`
    /// a few lines later and nothing alive to re-send it. Every safety property the gate
    /// reasons about was unenforced at the only place a transaction is signed.
    ///
    /// [`heal_nonce_gap`]: ChainClient::heal_nonce_gap
    /// Like [`heal_nonce_gap_at`], but ONLY if the nonce is still a gap we own at the moment
    /// of the claim.
    ///
    /// For the shutdown path, where the safety gate and the broadcast are separated by at
    /// least one throttled RPC round-trip (`base_fees`). In that window a sibling task can
    /// take the nonce — `reserve_locked` hands out the lowest freed first, which is precisely
    /// the nonce the gate approved — broadcast an immediately-executable releaseJob on it, and
    /// have its accepted send clear the abort record. The healer would then evict it and exit,
    /// stranding that job's collateral until its lock deadline. `claim_gap`'s return value is
    /// the atomic check-and-take that closes the window.
    ///
    /// The watchdog deliberately uses the unchecked form: branch (A) leak-holes and
    /// `note_unresolved` holes are legitimately NOT in `freed`.
    ///
    /// [`heal_nonce_gap_at`]: ChainClient::heal_nonce_gap_at
    pub async fn heal_owned_nonce_gap_at(
        &self,
        hole: u64,
        receipt_budget: std::time::Duration,
    ) -> Result<OwnedHealOutcome> {
        // `claim_gap` is `freed.remove()`, so it is FALSE for a nonce left UNRESOLVED by a
        // fee-cap give-up -- those are deliberately kept out of `freed` so no reserver can
        // take them. Treating that as "someone else owns it" would make the hole
        // permanently unfillable during the drain, which is the opposite of the truth: an
        // unresolved nonce provably has no second owner.
        let claimed = self.nonce_mgr.claim_gap(hole);
        if !claimed && !self.nonce_mgr.is_unresolved(hole) {
            tracing::info!(
                "nonce {hole} was re-reserved between the safety gate and the fill — not \
                 displacing; whoever took it owns it now"
            );
            return Ok(OwnedHealOutcome::RefusedNotOurs);
        }
        // Ours either way (taken out of `freed`, or unresolved: no second owner), but only a nonce
        // taken out of `freed` is recycled into it again if the fill is refused. An unresolved one
        // stays unresolved: recycled, a new owner could reserve it while the shutdown and release
        // gates still read it as abandoned, and fill it over that owner's send.
        Ok(
            match self
                .heal_claimed_gap_at(hole, claimed, receipt_budget, Fill::Gap)
                .await?
            {
                true => OwnedHealOutcome::Filled,
                false => OwnedHealOutcome::Unconfirmed,
            },
        )
    }

    pub async fn heal_nonce_gap_at(&self, hole: u64) -> Result<bool> {
        let owned = self.nonce_mgr.claim_gap(hole);
        // The watchdog runs in a live process with no deadline pressure, so it keeps the
        // original budget and this path is byte-for-byte unchanged.
        self.heal_claimed_gap_at(hole, owned, HEAL_RECEIPT_BUDGET, Fill::Gap)
            .await
    }

    /// Whether nothing executable sits at `hole` as the endpoint counts it (`pending <= hole`). An
    /// unreadable count is not "empty".
    async fn hole_reads_empty(&self, hole: u64) -> bool {
        self.provider
            .get_transaction_count(self.address)
            .pending()
            .await
            .is_ok_and(|p| p <= hole)
    }

    /// Whether the transaction this process last recorded at `nonce` is known to the endpoint by its
    /// hash (no record: nothing to ask).
    async fn recorded_resident_known(&self, nonce: u64) -> bool {
        match self.nonce_mgr.sent_tx(nonce) {
            Some(sent) => self.transaction_known(sent.hash).await,
            None => false,
        }
    }

    /// The fill itself. The caller has already claimed `hole` out of the allocator.
    ///
    /// `owned` is `claim_gap`'s verdict: whether the nonce was still a recycled gap of ours.
    /// It is routinely FALSE on the watchdog path — branch (A) holes are found off the node's
    /// pending count and are never in `freed`, and `note_unresolved` holes are deliberately
    /// kept out of it — so the send-error cleanup must not assume otherwise.
    /// `receipt_budget` bounds the confirmation wait. It is a PARAMETER because the shutdown
    /// caller has its own, smaller deadline: a hard-coded 30s inside that caller's 20s budget
    /// is not a race but an arithmetic certainty — the first frontier pass always overruns and
    /// always fails the next top-of-loop check, making the whole multi-hole walk single-shot
    /// in exactly the shape it was written for, and pushing the shutdown past the supervisor's
    /// kill so the worker reap and the exit-75 verdict never run.
    async fn heal_claimed_gap_at(
        &self,
        hole: u64,
        owned: bool,
        receipt_budget: std::time::Duration,
        fill: Fill,
    ) -> Result<bool> {
        // `hole` is the lowest nonce with no executable tx. It is USUALLY the MINED
        // frontier, but need not be: a hole above the frontier blocks everything above it
        // just as effectively, and is the case the detector was previously blind to.
        let next = self.nonce_mgr.peek_next().unwrap_or(hole);
        // A hole is a nonce this process handed out. One at or above `next` was read off a wrong
        // count: a self-transfer there would sit at a nonce the chain may never reach.
        if hole >= next && self.nonce_mgr.peek_next().is_some() {
            anyhow::bail!(
                "heal: nonce {hole} was never handed out (the allocator is at {next}); not filling it"
            );
        }
        // A live transaction of ours at the nonce is never replaced by a gap fill, whatever the
        // count that nominated it said: it is sent again instead (only the DA rule replaces its
        // own large fulfil on purpose).
        if fill == Fill::Gap && self.vouch_for_own_send(hole).await {
            tracing::info!("nonce {hole} carries a live transaction of ours — not filling it");
            return Ok(false);
        }
        tracing::warn!(
            "nonce {hole} wedging the signer (next={next}) — filling/displacing with a self-transfer"
        );
        let (base_tip, base_max_fee) = self.base_fees().await;
        // What the node will admit for the transfer: bounds its max fee, which follows the base fee
        // the endpoint reports.
        let affordable =
            crate::jobs::affordable_max_fee(self.eth_balance_for_fees().await, SELF_TRANSFER_GAS);
        let state = self.nonce_mgr.fee_floor_state(hole);
        // The bid. Over a transaction of ours recorded at the nonce, 12.5% over its fees at the
        // going quote displaces it; a nonce with nothing executable at it (as the endpoint counts)
        // takes the going fee. Only a resident this process has no record of, and so cannot price,
        // gets the high opening bid — and a nonce believed empty that turns out occupied (the
        // replacement is refused as underpriced) gets it at once.
        let mut open_high = state.is_none() && !self.hole_reads_empty(hole).await;
        let (signed, tip, max_fee, seed_max_fee) = loop {
            let bid = if open_high {
                heal_bid(state, base_tip, base_max_fee, self.fee_ceiling, affordable)
            } else {
                fill_bid(state, base_tip, base_max_fee, self.fee_ceiling, affordable)
            };
            let Some((tip, max_fee, seed_max_fee)) = bid else {
                // Before refusing, ASK THE CHAIN whether a resident still exists here.
                //
                // The refusal is derived from local memory only (the fees this process recorded at
                // the nonce), so once it is true it stays true. If our own transactions there were
                // accepted and then LOST from the mempool (eviction over a multi-hour wedge, an RPC
                // node restart, a load-balanced replica), the nonce is EMPTY and a plain bid would
                // be accepted instantly. Refusing there is terminal until a process restart, and
                // the operator message would say the exact opposite of the truth: eviction is what
                // makes it permanent, not what resolves it.
                let pending = self
                    .provider
                    .get_transaction_count(self.address)
                    .pending()
                    .await
                    .unwrap_or(u64::MAX);
                // The count is one replica's pool, which may not hold our transaction: a reset is
                // made only when the transaction recorded at the nonce is not known by its hash
                // either.
                if pending <= hole && !self.recorded_resident_known(hole).await {
                    // No executable tx at `hole`: the ladder is stale. Reset it so this heal starts
                    // from the quote again.
                    tracing::warn!(
                        "heal at nonce {hole}: ceiling reached but the chain shows NO resident \
                         (pending={pending}) — our earlier heal was evicted. Resetting the fee \
                         ladder and retrying at base."
                    );
                    self.nonce_mgr.reset_fee_floor(hole);
                    return Box::pin(self.heal_claimed_gap_at(hole, owned, receipt_budget, fill))
                        .await;
                }
                let st = self.nonce_fee_floor_state(hole);
                tracing::error!(
                    "HEAL_CEILING_REACHED at nonce {hole}: cannot out-bid the resident within \
                     the fee ceiling (broadcast={:?}, ceiling={} wei of tip, pending={pending}) — \
                     refusing to send rather than spending on a transaction the node will reject. \
                     Re-arming the claim gate; the resident must mine, or be replaced by an \
                     operator-sent transaction at this nonce with a higher fee ([chain] \
                     fee_ceiling_gwei sets how high this key bids).",
                    st.map(|s| s.broadcast),
                    self.fee_ceiling,
                );
                self.nonce_mgr.note_undisplaceable(hole);
                return Err(anyhow::anyhow!("heal: ceiling reached at nonce {hole}"));
            };
            tracing::warn!(
                "heal bid at nonce {hole}: tip={tip} max_fee={max_fee} \
                 (21k self-transfer costs ~{} wei)",
                max_fee.saturating_mul(21_000)
            );
            let tx = alloy::rpc::types::TransactionRequest::default()
                .to(self.address)
                .value(alloy::primitives::U256::ZERO)
                .nonce(hole)
                .gas_limit(21_000)
                .max_priority_fee_per_gas(tip)
                .max_fee_per_gas(max_fee);
            let send = {
                let _guard = self.tx_lock.lock().await;
                self.sign_and_send(tx).await
            };
            let e = match send {
                // Taken, or an answer that may have come after the node took it (a timeout,
                // "already known"): counted as sent, its nonce in use.
                Ok(s) if !s.refused() => {
                    if let Err(e) = &s.answer {
                        tracing::warn!(
                            "heal at nonce {hole}: the send did not answer cleanly ({}); it may \
                             have reached the node, so it is treated as sent (tx {:?})",
                            crate::programs::sanitize_log(&format!("{e:#}")),
                            s.hash
                        );
                    }
                    break (s, tip, max_fee, seed_max_fee);
                }
                Ok(s) => format!(
                    "{:#}",
                    s.answer
                        .err()
                        .map_or_else(|| anyhow::anyhow!("refused"), anyhow::Error::new)
                ),
                Err(e) => format!("{e:#}"),
            };
            if !open_high
                && state.is_none()
                && e.to_ascii_lowercase()
                    .contains("replacement transaction underpriced")
            {
                // Believed empty, but something is there: open high.
                open_high = true;
                continue;
            }
            // Not sent → the tx never entered the mempool, so the nonce would leak as
            // a hole. Recycle it ONLY if we actually took it out of `freed`.
            //
            // Unconditional `abort` here inserted into `freed` a nonce a sibling task may
            // own — `claim_gap` had already returned false — and `reserve_locked` hands the
            // lowest freed out FIRST, so the next reserver would be issued a nonce with a
            // live tx on it and `fees_over_floor` would let it out-bid and evict that tx.
            // That breaks the allocator's founding invariant (two tasks never share a
            // nonce), which is what makes same-nonce keep-and-escalate safe everywhere
            // else. `note_unresolved` keeps the gap VISIBLE to the detector next tick
            // without offering it to a reserver.
            if owned {
                self.nonce_mgr.abort(hole);
            } else {
                self.nonce_mgr.note_unresolved(hole);
            }
            return Err(anyhow::anyhow!(
                "heal: send self-transfer failed: {}",
                crate::programs::sanitize_log(&e)
            ));
        };
        // Successive heals must out-bid the previous heal at this nonce, not repeat it.
        self.nonce_mgr
            .note_broadcast(hole, tip, max_fee, seed_max_fee);
        self.note_signed_send(hole, &signed);
        // A self-transfer climbs its own ladder should it stay unmined (`rebid_stuck_transfers`).
        self.nonce_mgr.note_transfer(hole);
        let tx_hash = signed.hash;
        // A fill ABOVE the mined frontier CANNOT mine until every nonce below it does,
        // so waiting for its receipt is a guaranteed 30s burn for an answer we already know.
        // That matters on the shutdown path, where this now runs (it did not before) and the
        // budget is already 45s join + reap against a 90s supervisor kill — burning 30s here
        // can strand the worker reap and the exit-75 verdict. The hole is plugged the moment
        // the tx is in the mempool, which is exactly what the pending count reports.
        // A failed read must NOT default to "the hole is the frontier": `unwrap_or(hole)`
        // made `hole > mined_now` false for EVERY hole, hard-coding the one branch this
        // check exists to skip. One transient 429 — and this is roughly the ninth
        // getTransactionCount of a shutdown burst under a 4 req/s throttle — then cost a
        // 30s receipt wait for a tx that provably cannot mine, returned Ok(false), and broke
        // the multi-hole loop, after the hole had in fact been plugged.
        let above_frontier = match self.provider.get_transaction_count(self.address).await {
            Ok(m) => hole > m,
            Err(e) => {
                tracing::debug!(
                    "heal: post-send frontier read failed ({e:#}); using the mempool probe"
                );
                true
            }
        };
        if above_frontier {
            let plugged = self
                .provider
                .get_transaction_count(self.address)
                .pending()
                .await
                .is_ok_and(|p| p > hole);
            if plugged {
                tracing::info!(
                    "nonce hole at {hole} plugged in the mempool (tx {tx_hash:?}); it mines \
                     once the nonces below it clear"
                );
                return Ok(true);
            }
            self.nonce_mgr.note_unresolved(hole);
            tracing::warn!(
                "nonce gap-fill at {hole} (tx {tx_hash:?}) did not enter the mempool; will retry"
            );
            return Ok(false);
        }
        // Poll for the receipt (no heartbeat watcher). Some+status = unwedged;
        // anything else (no receipt within budget, or a mined revert) → retry next tick.
        // Budget capped at 30s, NOT TX_RECEIPT_TIMEOUT: heal is awaited directly
        // in the brain's 5s scheduler loop (unlike every other site, which runs in a
        // spawned lifecycle task), so a long wait here stalls claim dispatch. On None the
        // watchdog simply re-probes next tick — if the fill tx mined meanwhile the gap is
        // gone; if not, the retry re-sends at the same claimed nonce with a higher fee.
        match self.await_own_receipt(tx_hash, receipt_budget).await {
            Some(r) if r.status() => {
                tracing::info!(
                    "nonce gap at {hole} filled (tx {:?}) — signer unwedged",
                    r.transaction_hash
                );
                self.resync_nonce().await.ok(); // advance the allocator past the filled nonce
                Ok(true)
            }
            other => {
                // Reached only for a fill AT the mined frontier (the above-frontier case
                // returned early). Such a tx is immediately executable, so no receipt inside
                // the budget really is a failure to confirm.
                // Leave evidence so the next tick can still SEE the gap. `claim_gap` above
                // took it out of `freed`, and `next` is only `hole + 1`, so without this
                // neither detector branch fires and the promised retry never happens.
                // Deliberately NOT `abort` — the fill tx may still be live and recycling the
                // nonce into `freed` would let a sibling task collide with it.
                self.nonce_mgr.note_unresolved(hole);
                tracing::warn!("nonce gap-fill at {hole} (tx {tx_hash:?}) not confirmed ({other:?}); will retry");
                Ok(false)
            }
        }
    }

    /// Stash the abandoned fulfill nonce for `job_id` so `release_job` can displace the
    /// stuck fulfill at the SAME nonce. Called by `fulfill_job` on give-up.
    pub fn stash_abandoned_nonce(&self, job_id: alloy::primitives::B256, nonce: u64) {
        // A more urgent lock's release took the nonce: it is that release's now, neither this job's
        // to resume nor a gap to recycle.
        if self
            .nonce_mgr
            .taken_by(nonce)
            .is_some_and(|by| by != job_id)
        {
            return;
        }
        let displaced = self
            .abandoned_fulfill_nonces
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(job_id, nonce);
        // `insert` returns whatever it overwrote. `release_job_with_nonce` is the only
        // consumer, and it takes ONE nonce per job_id — so a silently discarded predecessor
        // would be in no set at all: not stashed, not in `freed`, no abort record. That is
        // precisely the invisible-hole shape the gap detector was rewritten to catch, and it
        // would wedge every higher nonce until the watchdog found it. Recycle it instead.
        if let Some(old) = displaced {
            if old != nonce {
                tracing::warn!(
                    "second abandoned-nonce stash for job {job_id:?} displaced nonce {old} \
                     (new {nonce}) — recycling the displaced one so it cannot become a hole"
                );
                self.abort_nonce(old);
            }
        }
    }

    /// Take (and clear) the abandoned fulfill nonce stashed for `job_id`, if any.
    pub fn take_abandoned_nonce(&self, job_id: alloy::primitives::B256) -> Option<u64> {
        self.abandoned_fulfill_nonces
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&job_id)
    }

    /// Whether a fulfil nonce is stashed for `job_id` (without taking it).
    pub fn has_abandoned_nonce(&self, job_id: alloy::primitives::B256) -> bool {
        self.abandoned_fulfill_nonces
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(&job_id)
    }

    /// Record that `nonce` carries a HELD fulfil of `job` (at its tip limit, or under a base fee its
    /// max fee cannot reach), whose own release is due at `release_point` (chain unix seconds).
    pub fn note_nonce_held(
        &self,
        nonce: u64,
        job: alloy::primitives::B256,
        release_point: Option<u64>,
    ) {
        self.nonce_mgr
            .note_held(nonce, crate::nonce::Held { job, release_point });
    }

    /// The fulfil at `nonce` is no longer held.
    pub fn clear_nonce_held(&self, nonce: u64) {
        self.nonce_mgr.clear_held(nonce);
    }

    /// The job whose release took `nonce` from a held fulfil, if one did.
    pub fn nonce_taken_by(&self, nonce: u64) -> Option<alloy::primitives::B256> {
        self.nonce_mgr.taken_by(nonce)
    }

    /// The nonce the release of `job`, out at `nonce` and unconfirmed, takes instead: the mined
    /// frontier, when it is below `nonce` and carries another lock's HELD fulfil whose own release
    /// point is later than this lock's (`release_point`, chain unix seconds). A sender's transactions
    /// mine in nonce order, so whatever this release bids it waits behind that fulfil, which (held)
    /// is not climbing and would be displaced only by its own release, at its own, later, release
    /// point: this lock would be slashed first. The lock nearest its cutoff goes first: release points
    /// sit the same margin before the cutoffs. The release out-bids the held fulfil there (a fulfil
    /// stops two 12.5% rungs under the fee ceiling, a release may use it all), and the fulfil's own
    /// loop sees its nonce taken and goes on at a fresh one (its stash, where it waits between
    /// rounds, is dropped: its next round starts at a fresh nonce too).
    pub async fn take_held_frontier(
        &self,
        job: alloy::primitives::B256,
        nonce: u64,
        release_point: u64,
    ) -> Option<u64> {
        let mined = self
            .provider
            .get_transaction_count(self.address)
            .await
            .ok()?;
        if mined >= nonce {
            return None;
        }
        let held = self.nonce_mgr.held_at(mined)?;
        if held.job == job || held.release_point.is_some_and(|p| p <= release_point) {
            return None;
        }
        if !self.nonce_mgr.take_held(mined, job) {
            return None;
        }
        {
            let mut stash = self
                .abandoned_fulfill_nonces
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if stash.get(&held.job) == Some(&mined) {
                stash.remove(&held.job);
            }
        }
        tracing::warn!(
            "the release of {job} at nonce {nonce} waits behind the held fulfil of {} at nonce \
             {mined}, whose lock's release is due later: the release takes that nonce (the nearest \
             cutoff goes first), and that fulfil goes on at a fresh nonce",
            held.job
        );
        Some(mined)
    }

    /// The base fee of the last header read for fees (wei, 0 before the first).
    pub(crate) fn last_base_fee(&self) -> u128 {
        self.last_base_fee.load(Ordering::Relaxed) as u128
    }

    /// Raise every self-transfer of ours (a DA filler, a gap fill) still unmined at a nonce below
    /// `below` a block after it was last sent: it carries nothing, but every later transaction of
    /// the key waits behind it, and sent once at the going fee it stayed there for as long as blocks
    /// were full at a higher tip. Each raise is 12.5% over what is out at the going quote, inside the
    /// fee ceiling (at the ceiling it stays as it is). Returns how many were sent again.
    pub async fn rebid_stuck_transfers(&self, below: u64) -> usize {
        /// About a block: a transfer is given one before it is raised.
        const UNMINED_FOR: std::time::Duration = std::time::Duration::from_secs(14);
        let Ok(mined) = self.provider.get_transaction_count(self.address).await else {
            return 0;
        };
        let mut raised = 0;
        for (nonce, at) in self.nonce_mgr.transfers_in(mined, below) {
            if at.elapsed() < UNMINED_FOR {
                continue;
            }
            match self.rebid_transfer(nonce).await {
                Ok(true) => raised += 1,
                Ok(false) => {}
                Err(e) => tracing::debug!("raising our self-transfer at nonce {nonce}: {e:#}"),
            }
        }
        raised
    }

    /// One step of a stuck self-transfer's own ladder (see [`Self::rebid_stuck_transfers`]).
    /// `Ok(false)`: no higher bid fits inside the ceiling.
    async fn rebid_transfer(&self, nonce: u64) -> Result<bool> {
        let (base_tip, base_max_fee) = self.base_fees().await;
        let affordable =
            crate::jobs::affordable_max_fee(self.eth_balance_for_fees().await, SELF_TRANSFER_GAS);
        let Some((tip, max_fee, seed_max_fee)) = fill_bid(
            self.nonce_mgr.fee_floor_state(nonce),
            base_tip,
            base_max_fee,
            self.fee_ceiling,
            affordable,
        ) else {
            return Ok(false);
        };
        let tx = alloy::rpc::types::TransactionRequest::default()
            .to(self.address)
            .value(alloy::primitives::U256::ZERO)
            .nonce(nonce)
            .gas_limit(SELF_TRANSFER_GAS)
            .max_priority_fee_per_gas(tip)
            .max_fee_per_gas(max_fee);
        let sent = {
            let _guard = self.tx_lock.lock().await;
            self.sign_and_send(tx).await
        };
        let s = sent?.unless_refused()?;
        tracing::info!(
            "our self-transfer at nonce {nonce} was still unmined after a block — raised it to \
             tip={tip} max_fee={max_fee} ({:?})",
            s.hash
        );
        self.nonce_mgr
            .note_broadcast(nonce, tip, max_fee, seed_max_fee);
        self.note_signed_send(nonce, &s);
        self.nonce_mgr.note_transfer(nonce);
        Ok(true)
    }

    // ── The DA nonce rule (witness-construction-jobs §5.5) ──────────────────────────────────
    //
    // Hemi's sequencer leaves a transaction above the batcher's per-transaction DA cap out of its
    // blocks, and every later nonce of its sender with it. So a LARGE fulfil goes out only as this
    // key's highest pending nonce, and one that stays unmined is replaced at its nonce by a minimal
    // self-transfer so later nonces proceed (`jobs::fulfill_job_hashed` drives this; `crate::da`
    // holds the decisions and the detector).

    /// This key's DA bookkeeping (see [`crate::da::DaSendBook`]). Never hold the guard across an
    /// `.await`.
    pub fn da_book(&self) -> std::sync::MutexGuard<'_, crate::da::DaSendBook> {
        self.da_book.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The one DA backlog reader of this client and its clones (see
    /// [`crate::da::BacklogReader`]). Everything that reads the backlog through this endpoint (the
    /// claim gates, the session uploader, every fulfil) takes it from here, so each unposted
    /// block's receipts are fetched once for all of them, and a fulfil that needs a reading finds
    /// the window the others already read.
    pub fn backlog_reader(&self) -> Arc<crate::da::BacklogReader> {
        self.backlog_reader.clone()
    }

    /// Requests dispatched and waiting in each lane of this client's pacer
    /// ([`crate::rpc_meter::Lane`]).
    pub fn rpc_lane_stats(&self) -> crate::rpc_meter::LaneStats {
        self.throttle.lane_stats()
    }

    /// This key's mined fulfil reverts by job (see [`crate::jobs::FulfilReverts`]). Never hold
    /// the guard across an `.await`.
    pub(crate) fn fulfil_reverts(
        &self,
    ) -> std::sync::MutexGuard<
        '_,
        std::collections::HashMap<alloy::primitives::B256, crate::jobs::FulfilReverts>,
    > {
        self.fulfil_reverts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// Whether `nonce` is the highest nonce this process has handed out: no transaction of ours can
    /// be pending above it. Call it under [`Self::tx_lock`] right before the send — a sibling that
    /// reserves later sends after us, behind the lock.
    pub fn nonce_is_highest_reserved(&self, nonce: u64) -> bool {
        self.nonce_mgr.peek_next() == Some(nonce.saturating_add(1))
    }

    /// Fill (a gas estimate when the request carries no limit), sign and broadcast `request` from
    /// this key. `Err`: nothing left the process (the fill failed — an estimate that reverted, say —
    /// or the transaction could not be signed). `Ok`: the signed bytes were handed to the endpoint,
    /// whatever it answered; the caller decides from [`SignedSend::answer`] what it means.
    pub(crate) async fn sign_and_send(
        &self,
        request: alloy::rpc::types::TransactionRequest,
    ) -> std::result::Result<SignedSend, alloy::contract::Error> {
        let (hash, raw) = self.sign(request).await?;
        let answer = self.provider.send_raw_transaction(&raw).await.map(|_| ());
        Ok(SignedSend { hash, raw, answer })
    }

    /// Record every fulfil and release this key signs, before it is broadcast (once per process).
    pub fn set_signed_journal(&self, journal: Arc<dyn SignedTxJournal>) {
        let _ = self.signed_journal.set(journal);
    }

    /// [`Self::send_call`] for a lock's fulfil or release: the signed transaction is recorded
    /// ([`SignedTxJournal`]) before it is broadcast, so that a restart finds it whatever the
    /// broadcast came to.
    pub(crate) async fn send_call_journaled(
        &self,
        nonce: u64,
        request: alloy::rpc::types::TransactionRequest,
        job: alloy::primitives::B256,
        kind: SignedKind,
    ) -> std::result::Result<alloy::primitives::B256, alloy::contract::Error> {
        let (hash, raw) = self.sign(request).await?;
        let journal = self.signed_journal.get();
        if let Some(j) = journal {
            j.signed(job, kind, nonce, &raw);
        }
        if let Err(e) = self.broadcast_recorded(nonce, hash, raw.clone()).await {
            // Refused outright: the record goes back to what the node took before at this nonce
            // for the lock, or goes. An ambiguous answer (a timeout) keeps it: the send may have
            // landed.
            if crate::staking::send_error_is_refusal(&e) {
                if let Some(j) = journal {
                    let before = self
                        .accepted_sends
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .get(&(job, kind))
                        .cloned();
                    match record_after_refusal(before.as_ref(), nonce) {
                        Some(prev) => j.signed(job, kind, nonce, prev),
                        None => j.withdrawn(job, kind, nonce),
                    }
                }
            }
            return Err(e.into());
        }
        self.accepted_sends
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert((job, kind), (nonce, raw));
        Ok(hash)
    }

    /// Take back, at start and before the first send, a fulfil or release of `job` a previous run
    /// of this miner signed at `nonce` (`raw`, from the job journal). It must be this key's, for
    /// this chain, to the router, at that nonce. It is sent again (the node may have dropped it
    /// while the miner was down); its fees are recorded at the nonce, so a re-bid lifts over them;
    /// it is kept as a live send of ours, so the nonce watchdog sends it again rather than replace
    /// it as a stranger's; and the allocator starts above it. With `resume`, the lock's next fulfil
    /// or release goes on at that nonce (it out-bids or re-publishes it there instead of queueing
    /// behind it). `Ok(false)`: it mined, or the node refuses it: nothing to take back.
    pub async fn adopt_recorded_send(
        &self,
        job: alloy::primitives::B256,
        kind: SignedKind,
        nonce: u64,
        raw: &[u8],
        resume: bool,
    ) -> Result<bool> {
        use alloy::consensus::transaction::SignerRecoverable as _;
        use alloy::consensus::Transaction as _;
        use alloy::eips::eip2718::Decodable2718 as _;
        let envelope = alloy::consensus::TxEnvelope::decode_2718(&mut &raw[..])
            .context("the recorded transaction does not decode")?;
        let signer = envelope
            .recover_signer()
            .context("the recorded transaction's signature does not recover")?;
        anyhow::ensure!(
            signer == self.address
                && envelope.nonce() == nonce
                && envelope.to() == Some(self.hemi_prove)
                && envelope.chain_id() == Some(self.chain_id),
            "the recorded transaction is not this key's to the router at nonce {nonce}"
        );
        // A lock that ended while the miner was down (fulfilled, released, slashed, reopened) needs
        // nothing more: sent again, its fulfil or release would only mine as a revert. An
        // unreadable record says nothing, and the bytes go again.
        if let Ok((rec, at)) = self.read_job_record(job, None).await {
            if rec.prover != self.address || rec.status != crate::jobs::JOB_STATUS_LOCKED {
                tracing::info!(
                    "the transaction recorded for {job} at nonce {nonce} is not sent again: the \
                     lock is no longer ours (status {} at block {at})",
                    rec.status
                );
                return Ok(false);
            }
        }
        let raw = alloy::primitives::Bytes::copy_from_slice(raw);
        if let Err(e) = self.provider.send_raw_transaction(&raw).await {
            let msg = format!("{e:#}").to_ascii_lowercase();
            let held = msg.contains("already known") || msg.contains("known transaction");
            if !held && (msg.contains("nonce too low") || crate::staking::send_error_is_refusal(&e))
            {
                tracing::info!(
                    "the transaction recorded for {job} at nonce {nonce} is not taken back: {}",
                    crate::programs::sanitize_log(&msg)
                );
                return Ok(false);
            }
        }
        let tip = envelope.max_priority_fee_per_gas().unwrap_or_default();
        let max_fee = envelope.max_fee_per_gas();
        self.nonce_mgr.note_broadcast(nonce, tip, max_fee, max_fee);
        self.nonce_mgr
            .note_signed(nonce, *envelope.tx_hash(), Some(raw.clone()));
        self.nonce_mgr.raise_next(nonce.saturating_add(1));
        self.nonce_mgr.note_adopted(nonce);
        self.accepted_sends
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert((job, kind), (nonce, raw.clone()));
        if resume {
            self.stash_abandoned_nonce(job, nonce);
        }
        tracing::info!(
            "took back the transaction a previous run sent for {job} at nonce {nonce} ({:?})",
            envelope.tx_hash()
        );
        Ok(true)
    }

    /// Fill (a gas estimate when the request carries no limit) and sign `request` from this key:
    /// its hash and its signed bytes. Nothing is sent.
    async fn sign(
        &self,
        mut request: alloy::rpc::types::TransactionRequest,
    ) -> std::result::Result<
        (alloy::primitives::B256, alloy::primitives::Bytes),
        alloy::contract::Error,
    > {
        use alloy::eips::eip2718::Encodable2718 as _;
        use alloy::network::TransactionBuilder as _;
        if request.from.is_none() {
            request.set_from(self.address);
        }
        let filled = self.provider.fill(request).await?;
        let envelope = filled.try_into_envelope().map_err(|e| {
            alloy::contract::Error::TransportError(
                alloy::transports::TransportErrorKind::custom_str(&format!(
                    "the transaction could not be signed ({e})"
                )),
            )
        })?;
        Ok((
            *envelope.tx_hash(),
            alloy::primitives::Bytes::from(envelope.encoded_2718()),
        ))
    }

    /// A job path's send at `nonce` through [`Self::sign_and_send`], answered as a contract call's
    /// send is: the hash when the node took the transaction (its signed bytes then recorded at the
    /// nonce, see [`Self::note_signed_send`]), the error otherwise, for the path to classify as it
    /// always has.
    pub(crate) async fn send_call(
        &self,
        nonce: u64,
        request: alloy::rpc::types::TransactionRequest,
    ) -> std::result::Result<alloy::primitives::B256, alloy::contract::Error> {
        let (hash, raw) = self.sign(request).await?;
        self.broadcast_recorded(nonce, hash, raw).await?;
        Ok(hash)
    }

    /// Broadcast our signed `raw` at `nonce`, its bytes recorded as our send there BEFORE it goes
    /// out: an answer that is lost (a timeout) may still have put it in the pool, and until the
    /// next rung the gap watchdog must find it ours, to send again, never to replace. A refusal
    /// puts back what was recorded at the nonce before (an earlier bid the node still holds), or
    /// nothing.
    async fn broadcast_recorded(
        &self,
        nonce: u64,
        hash: alloy::primitives::B256,
        raw: alloy::primitives::Bytes,
    ) -> std::result::Result<(), alloy::transports::TransportError> {
        let before = self.nonce_mgr.sent_tx(nonce);
        self.nonce_mgr.note_signed(nonce, hash, Some(raw.clone()));
        let answer = self.provider.send_raw_transaction(&raw).await.map(|_| ());
        if let Err(e) = &answer {
            if crate::staking::send_error_is_refusal(e) {
                match before {
                    Some(b) => self.nonce_mgr.note_signed(nonce, b.hash, b.raw),
                    None => self.nonce_mgr.forget_sent(nonce),
                }
            }
        }
        answer
    }

    /// Record a transaction of ours the node took at `nonce` (or may have): what the gap watchdog
    /// sends again, instead of replacing it, should a replica's pending count not show it.
    pub(crate) fn note_signed_send(&self, nonce: u64, sent: &SignedSend) {
        self.nonce_mgr
            .note_signed(nonce, sent.hash, Some(sent.raw.clone()));
    }

    /// [`Self::note_signed_send`] for bytes signed elsewhere.
    pub(crate) fn note_signed_raw(
        &self,
        nonce: u64,
        hash: alloy::primitives::B256,
        raw: alloy::primitives::Bytes,
    ) {
        self.nonce_mgr.note_signed(nonce, hash, Some(raw));
    }

    /// Record the hash of a transaction of ours at `nonce` whose signed bytes were not kept.
    pub fn note_sent_hash(&self, nonce: u64, hash: alloy::primitives::B256) {
        self.nonce_mgr.note_signed(nonce, hash, None);
    }

    /// The transaction this process last broadcast at `nonce` and has not given up (see
    /// [`crate::nonce::NonceManager::live_send`]).
    pub fn live_send(&self, nonce: u64) -> Option<crate::nonce::SentTx> {
        self.nonce_mgr.live_send(nonce)
    }

    /// Whether the endpoint knows the transaction `hash` (pooled or mined). Asked twice: behind a
    /// load balancer one replica may not have it while another does, and any that has it settles it.
    /// An unreadable answer counts as known: the question is whether there is evidence it is gone.
    async fn transaction_known(&self, hash: alloy::primitives::B256) -> bool {
        for _ in 0..2 {
            match self.provider.get_transaction_by_hash(hash).await {
                Ok(Some(_)) | Err(_) => return true,
                Ok(None) => {}
            }
        }
        false
    }

    /// Whether `nonce` holds a live transaction of ours though the endpoint's pending count shows
    /// nothing executable there (a replica that never saw it: behind a load balancer each replica
    /// pools what it was sent, and a relaying provider pools nothing). Such a nonce is no hole: its
    /// signed bytes are sent again (a node that has it answers "already known"; one that lost it
    /// takes it back), and it is never replaced. With only its hash kept, a replica that knows it
    /// settles it. `false` (healable) only on evidence about that transaction itself: the node
    /// refused it outright, or no replica knows its hash.
    async fn vouch_for_own_send(&self, nonce: u64) -> bool {
        let Some(sent) = self.nonce_mgr.live_send(nonce) else {
            return false;
        };
        let Some(raw) = sent.raw else {
            let known = self.transaction_known(sent.hash).await;
            if known {
                tracing::info!(
                    "nonce {nonce}: our transaction {:?} is known to the endpoint though its \
                     pending count does not show it — not replacing it",
                    sent.hash
                );
            }
            return known;
        };
        match self.provider.send_raw_transaction(&raw).await {
            Ok(_) => {
                tracing::info!(
                    "nonce {nonce}: the endpoint's pending count did not show our transaction {:?} \
                     — sent it again instead of replacing it",
                    sent.hash
                );
                true
            }
            Err(e) => {
                let msg = format!("{e:#}").to_ascii_lowercase();
                // Something at least as high sits at the nonce, or it mined: no hole either way.
                if msg.contains("replacement transaction underpriced")
                    || msg.contains("already known")
                    || msg.contains("known transaction")
                    || msg.contains("nonce too low")
                {
                    return true;
                }
                if crate::staking::send_error_is_refusal(&e) {
                    // The node will not hold it (funds, a base fee above its max fee): it fills
                    // nothing, and the nonce is a hole only a new transaction can fill.
                    tracing::warn!(
                        "nonce {nonce}: our transaction {:?} is refused when sent again ({}); the \
                         nonce may be filled",
                        sent.hash,
                        crate::programs::sanitize_log(&msg)
                    );
                    self.nonce_mgr.forget_sent(nonce);
                    return false;
                }
                // No answer: no evidence it is gone.
                true
            }
        }
    }

    /// Use up a nonce this task reserved but must not spend on a large fulfil (siblings already hold
    /// nonces above it, so a large fulfil there would not be the highest pending one): a 0-value,
    /// 21,000-gas self-transfer at the ordinary fees, lifted over anything already broadcast at it.
    /// About 100 estimated DA bytes, so the throttle never holds it, and the siblings above proceed.
    /// The nonce is spent on success; on a refused send it is recycled.
    pub async fn fill_reserved_nonce(&self, nonce: u64) -> Result<alloy::primitives::B256> {
        let (base_tip, base_max_fee) = self.base_fees().await;
        let (tip, max_fee) = match crate::jobs::job_path_bid(
            self.nonce_mgr.fee_floor_state(nonce),
            base_tip,
            base_max_fee,
            self.fee_ceiling,
            0,
            u128::MAX,
        ) {
            crate::jobs::JobBid::Send(tip, max_fee) => (tip, max_fee),
            // What this key last sent at the nonce (a recycled one) is within one step of the fee
            // ceiling: nothing can replace it, and it spends the nonce itself when it mines.
            crate::jobs::JobBid::Hold(..) | crate::jobs::JobBid::Exhausted => {
                self.nonce_mgr.note_undisplaceable(nonce);
                self.nonce_mgr.note_unresolved(nonce);
                anyhow::bail!(
                    "DA nonce rule: nonce {nonce} holds a transaction of this key at the fee \
                     ceiling; a filler cannot replace it"
                )
            }
        };
        let tx = alloy::rpc::types::TransactionRequest::default()
            .to(self.address)
            .value(alloy::primitives::U256::ZERO)
            .nonce(nonce)
            .gas_limit(21_000)
            .max_priority_fee_per_gas(tip)
            .max_fee_per_gas(max_fee);
        let sent = {
            let _guard = self.tx_lock.lock().await;
            self.sign_and_send(tx).await
        };
        match sent {
            // Taken, or an answer that may have come after the node took it ("already known", a
            // timeout): the nonce is in use. Recycling it would have the next reservation draw it
            // again and replace our own filler.
            Ok(s) if !s.refused() => {
                if let Err(e) = &s.answer {
                    tracing::warn!(
                        "DA nonce rule: the filler send at nonce {nonce} did not answer cleanly \
                         ({}); it may have reached the node, so it is treated as sent",
                        crate::programs::sanitize_log(&format!("{e:#}"))
                    );
                }
                self.nonce_mgr
                    .note_broadcast(nonce, tip, max_fee, base_max_fee);
                self.note_signed_send(nonce, &s);
                // Sent once at the going fee, it must still climb should blocks fill up at a
                // higher tip: every later nonce of the key waits behind it.
                self.nonce_mgr.note_transfer(nonce);
                tracing::info!(
                    "DA nonce rule: nonce {nonce} sits below other reserved nonces — spent it on a \
                     self-transfer ({:?}) so the large fulfil goes out as the highest pending nonce",
                    s.hash
                );
                Ok(s.hash)
            }
            Ok(s) => {
                self.nonce_mgr.abort(nonce);
                let e = s.answer.err().map(|e| format!("{e:#}")).unwrap_or_default();
                anyhow::bail!(
                    "DA nonce rule: filler self-transfer at nonce {nonce} refused: {}",
                    crate::programs::sanitize_log(&e)
                )
            }
            Err(e) => {
                self.nonce_mgr.abort(nonce);
                anyhow::bail!("DA nonce rule: filler self-transfer at nonce {nonce} refused: {e:#}")
            }
        }
    }

    /// Replace OUR pending transaction at `nonce` (a large fulfil the DA throttle may be filtering)
    /// by a minimal self-transfer at a bumped fee, so every later nonce of this key proceeds. This is
    /// the gap healer's fill ([`Self::heal_nonce_gap_at`]): a 21,000-gas self-transfer lifted 12.5%
    /// over the highest fee broadcast at the nonce, within the heal ceiling. `Ok(true)` once it is
    /// mined (or plugged in the mempool, above the frontier); `Ok(false)` if sent but unconfirmed
    /// (the nonce stays visible to the gap watchdog); `Err` if the send was refused (e.g. "nonce too
    /// low": the transaction mined first) or no out-bid is possible within the heal ceiling (the
    /// nonce is then marked undisplaceable, which shuts the claim gate via
    /// [`Self::signer_is_jammed`]).
    pub async fn replace_with_self_transfer(&self, nonce: u64) -> Result<bool> {
        tracing::warn!(
            "DA nonce rule: replacing our unmined transaction at nonce {nonce} with a self-transfer"
        );
        let owned = self.nonce_mgr.claim_gap(nonce);
        self.heal_claimed_gap_at(nonce, owned, HEAL_RECEIPT_BUDGET, Fill::ReplaceOwn)
            .await
    }

    /// Base EIP-1559 fees used to SEED per-attempt fee escalation on tx re-broadcasts.
    /// Returns `(base_priority_fee, base_max_fee)` in wei.
    ///
    /// This is the linchpin for replacing a stuck same-nonce tx: with default config
    /// (`gas_price` unset), the tx builders leave fees to the provider's auto-fill,
    /// which re-broadcasts at ~the same price and is rejected "replacement underpriced"
    /// forever. Callers escalate these per attempt so a re-broadcast reliably out-bids
    /// (and thus displaces) a stuck predecessor. A configured fixed `gas_price` takes
    /// precedence (legacy behavior).
    ///
    /// NEVER returns `(0, 0)` from estimation failure: a zero base
    /// disables every `base_max_fee > 0` escalation gate, so a stuck tx could never clear a
    /// node's replacement threshold. The fallback is the last header's base fee, else
    /// `eth_gasPrice`; `hemi_fees` keeps the tip at >= 0.01 gwei either way.
    /// (A configured `gas_price` of 0 would still short-circuit to `(0, 0)`; config
    /// validation rejects that.)
    pub async fn base_fees(&self) -> (u128, u128) {
        let (tip, max_fee, from_header) = self.base_fees_uncached().await;
        // Only a quote from a real header: the claim gate reads this figure, and a fallback quote (a
        // failed header read) must not be what it keeps closing on.
        if from_header {
            self.last_max_fee
                .store(max_fee.min(u64::MAX as u128) as u64, Ordering::Relaxed);
        }
        (tip, max_fee)
    }

    /// The `maxFeePerGas` the last [`Self::base_fees`] quoted (0 before the first quote).
    pub fn last_max_fee(&self) -> u128 {
        self.last_max_fee.load(Ordering::Relaxed) as u128
    }

    async fn base_fees_uncached(&self) -> (u128, u128, bool) {
        // The latest block's base fee (fallback: the last header's, else eth_gasPrice — see below).
        let mut from_header = true;
        let base = match self
            .provider
            .get_block_by_number(alloy::eips::BlockNumberOrTag::Latest)
            .await
        {
            Ok(Some(b)) => {
                note_chain_time(b.header.timestamp);
                let base = b.header.base_fee_per_gas.map(u128::from).unwrap_or(0);
                self.last_base_fee
                    .store(base.min(u64::MAX as u128) as u64, Ordering::Relaxed);
                base
            }
            other => {
                if let Err(e) = &other {
                    tracing::debug!(
                        "latest block read for fees failed: {e:#}; falling back to eth_gasPrice"
                    );
                }
                from_header = false;
                // The last header's base fee, else eth_gasPrice as quoted. Never a fixed 1-gwei floor:
                // that is ~1e6 x Hemi's live base fee, and a maxFee seeded from it froze the fulfil
                // ladder. `hemi_fees` keeps the pair non-zero (tip >= 0.01 gwei).
                match self.last_base_fee.load(Ordering::Relaxed) {
                    0 => self.provider.get_gas_price().await.unwrap_or(0),
                    b => b as u128,
                }
            }
        };
        if let Some(gp) = self.gas_price {
            // A configured fixed price is honoured, but never below the Hemi floors.
            let (tip, max_fee) = hemi_fees(base, 0);
            let tip = gp.max(tip);
            return (
                tip,
                gp.max(max_fee)
                    .max(base.saturating_mul(2).saturating_add(tip)),
                from_header,
            );
        }
        let suggested = match self.provider.get_max_priority_fee_per_gas().await {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!("eth_maxPriorityFeePerGas failed: {e:#}; using the tip floor");
                0
            }
        };
        // The suggestion is 1.1 x the median tip of the last block once it is near capacity, so a
        // block-filler can set it (up to op-geth's 500 gwei): never let it push the start price past
        // the key-wide ceiling.
        let (tip, max_fee) = hemi_fees(base, suggested.min(self.fee_ceiling / 2));
        (tip, max_fee, from_header)
    }

    /// The timestamp of block `number`: when a read made at that block was true on chain (a read at
    /// the head of a lagging replica is as old as that head, whatever the wall clock says).
    pub async fn block_timestamp(&self, number: u64) -> Result<u64> {
        self.provider
            .get_block_by_number(alloy::eips::BlockNumberOrTag::Number(number))
            .await
            .with_context(|| format!("block {number} header"))?
            .map(|b| b.header.timestamp)
            .ok_or_else(|| anyhow::anyhow!("the node has no block {number}"))
    }

    /// Read the latest block header and record its timestamp (see [`chain_now`]). Best-effort: a
    /// failed read keeps the previous skew.
    ///
    /// The chain clock takes no single header's word ([`ChainClock`]), so while it has fewer than
    /// two, this reads the header twice: a host clock that is behind the chain's is then corrected
    /// by the first refresh of a process, before its first deadline decision, as it was when one
    /// header was enough. (Two requests: a one-off wrong answer is not repeated.)
    pub async fn refresh_chain_time(&self) {
        let reads = if chain_clock_headers() < 2 { 2 } else { 1 };
        for _ in 0..reads {
            if let Ok(Some(b)) = self
                .provider
                .get_block_by_number(alloy::eips::BlockNumberOrTag::Latest)
                .await
            {
                note_chain_time(b.header.timestamp);
            }
        }
    }

    /// Force a full re-anchor to chain on the next reserve (last resort). Prefer
    /// [`resync_nonce`](Self::resync_nonce) / [`abort_nonce`](Self::abort_nonce), which
    /// keep concurrent in-flight reservations valid; a blunt invalidate clears the gap
    /// set and can wedge higher nonces behind an un-refilled gap.
    pub fn invalidate_nonce(&self) {
        self.nonce_mgr.invalidate();
    }

    /// Record the latest chain head (called by the monitor each poll).
    pub fn set_head_block(&self, block: u64) {
        self.head_block.store(block, Ordering::Relaxed);
    }

    /// Record the submitting tx hash for a job (from the monitor's
    /// JobSubmitted log — free, the log carries it). FIFO-bounded internally.
    pub fn note_submit_tx(
        &self,
        job_id: alloy::primitives::B256,
        tx_hash: alloy::primitives::B256,
    ) {
        self.submit_tx_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(job_id, tx_hash);
    }

    /// The cached submitting tx hash for a job, if the monitor saw its
    /// JobSubmitted log (live poll or startup backfill). `None` → use the scan path.
    pub fn submit_tx_for(
        &self,
        job_id: alloy::primitives::B256,
    ) -> Option<alloy::primitives::B256> {
        self.submit_tx_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .map
            .get(&job_id)
            .copied()
    }

    /// Latest known chain head without an RPC call, falling back to a live query
    /// only if the monitor hasn't populated it yet. At most ~one poll-interval
    /// stale, which is fine for lookback windows and display.
    pub async fn head_block_cached(&self) -> Result<u64> {
        let cached = self.head_block.load(Ordering::Relaxed);
        if cached != 0 {
            return Ok(cached);
        }
        let block = self.get_block_number().await?;
        self.head_block.store(block, Ordering::Relaxed);
        Ok(block)
    }

    /// Get ETH balance of the prover wallet.
    pub async fn get_eth_balance(&self) -> Result<alloy::primitives::U256> {
        let balance = self
            .provider
            .get_balance(self.address)
            .await
            .context("Failed to get ETH balance")?;
        self.note_eth_balance(balance);
        Ok(balance)
    }

    fn note_eth_balance(&self, wei: alloy::primitives::U256) {
        *self
            .eth_balance_seen
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((
            u128::try_from(wei).unwrap_or(u128::MAX),
            std::time::Instant::now(),
        ));
    }

    /// The key's ETH balance for sizing what the node will admit for a send
    /// ([`crate::jobs::affordable_max_fee`]): the last read when it is under a minute old (the
    /// miner's refresh reads it every 15 s, so a claim adds no request), else read now. `None`:
    /// unreadable.
    pub(crate) async fn eth_balance_for_fees(&self) -> Option<u128> {
        const MAX_AGE: std::time::Duration = std::time::Duration::from_secs(60);
        let seen = *self
            .eth_balance_seen
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        match seen {
            Some((wei, at)) if at.elapsed() < MAX_AGE => Some(wei),
            _ => self
                .get_eth_balance()
                .await
                .ok()
                .map(|b| u128::try_from(b).unwrap_or(u128::MAX)),
        }
    }

    /// Get current block number.
    pub async fn get_block_number(&self) -> Result<u64> {
        let block = self
            .provider
            .get_block_number()
            .await
            .context("Failed to get block number")?;
        Ok(block)
    }

    /// Fetch head block + ETH balance + HEMI balance + prover stake + available
    /// collateral in ONE RPC request via Multicall3 (all from one consistent block
    /// snapshot). Replaces 5 separate calls on every refresh tick. Also updates the
    /// shared head-block cache.
    pub async fn get_refresh_batch(&self) -> Result<RefreshData> {
        use alloy::providers::MulticallItem;
        use zkminer_contracts::bindings::{IHemiProveStaking, IERC20};
        let token = IERC20::new(self.hemi_token, &*self.provider);
        let staking = IHemiProveStaking::new(self.hemi_prove_staking, &*self.provider);
        // Each contract view is added with allowFailure=TRUE. alloy's
        // `.add()` builds a CallItem with `allow_failure: false` by DEFAULT, and aggregate3
        // reverts WHOLESALE if any allowFailure=false sub-call reverts — so without this the
        // per-field degrade below is a lie: one reverting view would sink block+balances+
        // stake+stats together, on EVERY tick. That is reachable today, not hypothetical:
        // getAvailableCollateral does a checked subtraction that reverts when
        // locked+unstake > total. With allowFailure=false that would make the whole refresh
        // Err forever → stake_info never hydrates → the collateral gate reads 0 → claiming
        // permanently blocked (and the "the refresh loop will re-hydrate" fail-safe fails too).
        // The two native helpers (block number / ETH balance) are Multicall3 built-ins and
        // cannot revert, so they stay as-is.
        let (blk, eth, hemi, stake, avail, stats) = self
            .provider
            .multicall()
            .get_block_number()
            .get_eth_balance(self.address)
            .add_call(token.balanceOf(self.address).into_call(true))
            .add_call(staking.getProverStake(self.address).into_call(true))
            .add_call(staking.getAvailableCollateral(self.address).into_call(true))
            .add_call(staking.getProverStats(self.address).into_call(true))
            .aggregate3()
            .await
            .context("refresh multicall")?;

        // Degrade per field: a reverting sub-call only drops its own value (guaranteed by the
        // allowFailure=true above), so the rest of the snapshot still applies (block/balances
        // survive a stake read failure, etc.). Only a total RPC failure (the `?`) skips the tick.
        // The endpoint's words are 256 bits wide: one that does not fit the field it is kept in
        // is a failed read of that field (`Uint::to` panics on it, which ended the refresh task
        // for the rest of the run).
        let head = blk.ok().and_then(|b| u64::try_from(b).ok());
        if let Some(h) = head {
            self.set_head_block(h);
        }
        // Stake needs BOTH the stake struct and available-collateral reads.
        let stake = match (stake, avail) {
            (Ok(s), Ok(avail)) => Some(crate::staking::StakeInfo {
                total_staked: s.totalStaked,
                locked_collateral: s.lockedCollateral,
                available_collateral: avail,
                unstake_amount: s.unstakeAmount,
                unstake_request_time: s.unstakeRequestTime.to::<u64>(),
                deposit_block: s.depositBlock.to::<u64>(),
                // aggregate3 runs every sub-call at one block, the head read beside them.
                read_block: head,
            }),
            _ => None,
        };
        // Prover stats degrade independently (a revert here never drops the rest).
        let stats = stats.ok().map(|st| crate::staking::ProverStatistics {
            jobs_fulfilled: st.jobsFulfilled,
            jobs_slashed: st.jobsSlashed,
            jobs_released: st.jobsReleased,
            total_earned: st.totalEarned.to::<u128>(),
            first_fulfillment_at: st.firstFulfillmentAt.to::<u64>(),
            last_fulfillment_at: st.lastFulfillmentAt.to::<u64>(),
        });
        // Both balances are kept as u128 by every caller.
        let fits_u128 = |v: &alloy::primitives::U256| u128::try_from(*v).is_ok();
        let (eth, hemi) = (eth.ok().filter(fits_u128), hemi.ok().filter(fits_u128));
        if let Some(wei) = eth {
            self.note_eth_balance(wei);
        }
        Ok(RefreshData {
            head,
            eth_balance: eth,
            hemi_balance: hemi,
            stake,
            stats,
        })
    }
}

#[cfg(test)]
mod fee_ceiling_tests {
    use super::*;

    const GWEI: u128 = 1_000_000_000;

    /// The ceiling is the configured one, a fixed gas price above it, and never under twice the
    /// minimum tip; the quoted tip every send starts from never passes it.
    #[test]
    fn the_fee_ceiling_follows_the_config_and_bounds_the_quoted_tip() {
        assert_eq!(fee_ceiling_wei(None, None), 4 * GWEI);
        assert_eq!(fee_ceiling_wei(Some(6.5), None), 6_500_000_000);
        assert_eq!(fee_ceiling_wei(Some(1.0), Some(5 * GWEI)), 5 * GWEI);
        assert_eq!(fee_ceiling_wei(Some(6.0), Some(GWEI)), 6 * GWEI);
        assert_eq!(fee_ceiling_wei(Some(0.001), None), MIN_FEE_CEILING_WEI);
        // A fixed price that leaves a fulfil no fee step is said, naming both settings. Under the
        // default 4-gwei ceiling a fulfil bids at most 64/81 of it (3.16 gwei), so from a price
        // 12.5% under that (about 2.81) a re-send would pass it.
        let top = crate::jobs::tip_limit(4 * GWEI, crate::jobs::RELEASE_DISPLACE_RUNGS);
        assert_eq!(top, 3_160_493_824);
        assert_eq!(fixed_price_flat_ladder(None, None), None);
        assert_eq!(fixed_price_flat_ladder(None, Some(1.0)), None);
        assert_eq!(fixed_price_flat_ladder(Some(1.0), None), None);
        assert_eq!(
            fixed_price_flat_ladder(Some(2.8), None),
            None,
            "a step left"
        );
        assert_eq!(fixed_price_flat_ladder(Some(5.0), Some(10.0)), None);
        for (price, ceiling) in [
            (Some(2.82), None),
            (Some(3.5), None),
            (Some(4.0), None),
            (Some(5.0), None),
            (Some(2.0), Some(2.0)),
            (Some(7.0), Some(8.0)),
        ] {
            let said = fixed_price_flat_ladder(price, ceiling).expect("said");
            assert!(
                said.contains("gas_price_gwei") && said.contains("fee_ceiling_gwei"),
                "{said}"
            );
        }
        // Under the ceiling: the fulfil is first sent at its top, 0.79 x the ceiling, not raised.
        let said = fixed_price_flat_ladder(Some(3.5), None).unwrap();
        assert!(
            said.contains("(3.5)") && said.contains("the default, 4"),
            "{said}"
        );
        assert!(said.contains("first sent at 3.16 gwei"), "{said}");
        assert!(
            !said.contains("raised") && !said.contains("Claims"),
            "{said}"
        );
        // Just under its top: first sent at the price itself, with no room for 12.5% more.
        let said = fixed_price_flat_ladder(Some(2.82), None).unwrap();
        assert!(said.contains("first sent at 2.82 gwei"), "{said}");
        assert!(!said.contains("Claims"), "{said}");
        // From 8/9 of the ceiling (3.56 gwei) a claim has no step either, also under it.
        let said = fixed_price_flat_ladder(Some(3.6), None).unwrap();
        assert!(
            said.contains("Claims and releases have no step either")
                && said.contains("they are first sent at 3.6 gwei, and"),
            "{said}"
        );
        assert!(!said.contains("raised"), "{said}");
        // At or above the ceiling: it is raised, a fulfil goes at 0.79 x the price, a claim at the
        // ceiling.
        let said = fixed_price_flat_ladder(Some(5.0), None).unwrap();
        assert!(
            said.contains("raised to the price") && said.contains("first sent at 3.951 gwei"),
            "{said}"
        );
        assert!(
            said.contains("Claims and releases") && said.contains("(10 gwei)"),
            "{said}"
        );
        let said = fixed_price_flat_ladder(Some(2.5), Some(1.0)).unwrap();
        assert!(
            said.contains("(2.5)") && said.contains("(1, raised"),
            "{said}"
        );
        for ceiling in [MIN_FEE_CEILING_WEI, 4 * GWEI] {
            for suggested in [0, 1, ceiling / 2, ceiling, u128::MAX] {
                // `base_fees`' clamp of the endpoint's suggestion.
                let (tip, max_fee) = hemi_fees(254, suggested.min(ceiling / 2));
                assert!(
                    tip <= ceiling && tip <= max_fee,
                    "{suggested} under {ceiling}"
                );
            }
        }
    }

    /// A heal opens at four times the quote and at least 2 gwei, inside the ceiling whatever the
    /// quote, with a max fee the node admits.
    #[test]
    fn a_heal_opens_high_but_inside_the_ceiling() {
        // A quiet chain: the 2-gwei opening.
        assert_eq!(
            heal_bid(None, 10_000_000, 10_000_500, 4 * GWEI, u128::MAX),
            Some((2 * GWEI, 2 * GWEI, 2 * GWEI))
        );
        // A high quote: the ceiling, and four times the quoted max fee.
        let (tip, max_fee, _) = heal_bid(None, 3 * GWEI, 50 * GWEI, 4 * GWEI, u128::MAX).unwrap();
        assert_eq!((tip, max_fee), (4 * GWEI, 200 * GWEI));
        // A ceiling under the 2-gwei opening is still the ceiling.
        let (tip, _, _) = heal_bid(None, 10_000_000, 10_000_500, GWEI, u128::MAX).unwrap();
        assert_eq!(tip, GWEI);
        // A reported base fee far above what the balance admits.
        let bid = heal_bid(None, 3 * GWEI, 50_000 * GWEI, 4 * GWEI, 40_000 * GWEI).unwrap();
        assert_eq!((bid.0, bid.1), (4 * GWEI, 40_000 * GWEI));
    }

    /// Each heal records its bid and the next one lifts over it. This feeds each bid back, as
    /// `heal_claimed_gap_at` does, under a base fee that rises 1.5 x a heal: every tip is inside
    /// the ceiling, every lift clears the node's replacement margin, and the series ends by
    /// refusing, not by bidding on. (It used to compound 12.5% a minute up to twice 8 x a seed
    /// the endpoint's base fee set.)
    #[test]
    fn repeated_heals_stop_at_the_ceiling() {
        let m = crate::nonce::NonceManager::new();
        m.anchor_if_unsynced(11_589);
        let ceiling = 4 * GWEI;
        let quote = |base_fee: u128| (MIN_PRIORITY_FEE_WEI, 2 * base_fee + MIN_PRIORITY_FEE_WEI);
        let (mut base_fee, mut sent, mut last_tip) = (1_000u128, 0u32, 0u128);
        for _ in 0..200 {
            let (base_tip, base_max_fee) = quote(base_fee);
            let Some((tip, max_fee, seed)) = heal_bid(
                m.fee_floor_state(11_589),
                base_tip,
                base_max_fee,
                ceiling,
                u128::MAX,
            ) else {
                break;
            };
            assert!(tip <= ceiling && max_fee >= tip, "{tip} against {ceiling}");
            assert!(tip >= last_tip + last_tip / 8, "{last_tip} -> {tip}");
            m.note_broadcast(11_589, tip, max_fee, seed);
            (last_tip, sent, base_fee) = (tip, sent + 1, base_fee * 3 / 2);
        }
        // 2 gwei, then 12.5% steps while they fit under 4 gwei.
        assert_eq!(sent, 6, "the series ends by refusing");
        let (base_tip, base_max_fee) = quote(base_fee);
        assert_eq!(
            heal_bid(
                m.fee_floor_state(11_589),
                base_tip,
                base_max_fee,
                ceiling,
                u128::MAX
            ),
            None
        );
        // The dearest heal: a 21,000-gas transfer at the ceiling is 0.000084 ETH of tip.
        assert!(last_tip * 21_000 <= 84_000 * GWEI);
    }

    /// Where the healer knows what it competes with, it pays what replacing it needs: 12.5% over a
    /// transaction of ours recorded at the nonce, at the going quote (no 2-gwei floor: a DA-rule
    /// replacement of a large fulfil paid ~155 times that), and the quote alone at an empty nonce.
    #[test]
    fn a_fill_over_a_recorded_send_or_into_an_empty_nonce_pays_the_going_fee() {
        let m = crate::nonce::NonceManager::new();
        m.anchor_if_unsynced(500);
        // Our large fulfil, out at a Hemi-typical 0.0115 gwei.
        m.note_broadcast(500, 11_500_000, 11_500_000, 11_500_000);
        let (tip, max_fee, _) = fill_bid(
            m.fee_floor_state(500),
            10_000_000,
            10_000_600,
            4 * GWEI,
            u128::MAX,
        )
        .unwrap();
        assert!(
            (11_500_000 + 11_500_000 / 8..20_000_000).contains(&tip),
            "{tip}: not just over the record"
        );
        assert!(max_fee >= 11_500_000 + 11_500_000 / 8 && max_fee >= tip);
        // An empty nonce: the quote.
        assert_eq!(
            fill_bid(None, 10_000_000, 10_000_600, 4 * GWEI, u128::MAX),
            Some((10_000_000, 10_000_600, 10_000_600))
        );
        // Still inside the ceiling and what the balance admits.
        let (tip, max_fee, _) = fill_bid(None, 9 * GWEI, 50 * GWEI, 4 * GWEI, 30 * GWEI).unwrap();
        assert_eq!((tip, max_fee), (4 * GWEI, 30 * GWEI));
        // And the high opening stays for a resident with no record of ours.
        assert_eq!(
            heal_bid(None, 10_000_000, 10_000_500, 4 * GWEI, u128::MAX).map(|b| b.0),
            Some(2 * GWEI)
        );
    }
}

#[cfg(test)]
mod rpc_exposure_tests {
    use super::proxy_variable_for;

    /// The proxy variable in force is named as the HTTP client picks it: by the URL's scheme, the
    /// scheme's own variable before `ALL_PROXY`, and none when none is set.
    #[test]
    fn the_proxy_variable_that_carries_the_rpc_traffic_is_named() {
        let with = |vars: &'static [&'static str]| move |name: &str| vars.contains(&name);
        let (http, https) = ("http://10.0.0.5:8545", "HTTPS://rpc.example.com/v1/KEY");
        assert_eq!(proxy_variable_for(http, with(&[])), None);
        assert_eq!(
            proxy_variable_for(http, with(&["HTTP_PROXY", "ALL_PROXY"])),
            Some("HTTP_PROXY")
        );
        assert_eq!(proxy_variable_for(http, with(&["HTTPS_PROXY"])), None);
        assert_eq!(
            proxy_variable_for(http, with(&["all_proxy"])),
            Some("all_proxy")
        );
        assert_eq!(
            proxy_variable_for(https, with(&["HTTP_PROXY", "https_proxy"])),
            Some("https_proxy")
        );
        assert_eq!(
            proxy_variable_for(https, with(&["ALL_PROXY"])),
            Some("ALL_PROXY")
        );
        assert_eq!(
            proxy_variable_for("ws://node:8546", with(&["ALL_PROXY"])),
            None
        );
    }
}

#[cfg(test)]
mod refused_record_tests {
    use super::record_after_refusal;
    use alloy::primitives::Bytes;

    /// A refused re-bid leaves the record at the bid the node took before at that nonce; a refused
    /// first send at a nonce (nothing taken there, or only at another nonce) withdraws it.
    #[test]
    fn a_refused_send_leaves_the_record_at_what_the_node_holds() {
        let taken = (100, Bytes::from_static(&[1, 2]));
        assert_eq!(
            record_after_refusal(Some(&taken), 100),
            Some(&Bytes::from_static(&[1, 2]))
        );
        assert_eq!(record_after_refusal(Some(&taken), 101), None);
        assert_eq!(record_after_refusal(None, 100), None);
    }
}

#[cfg(test)]
mod fee_rule_tests {
    use super::{hemi_fees, MIN_PRIORITY_FEE_WEI};

    #[test]
    fn tip_never_drops_below_the_hemi_floor() {
        // A quiet chain suggests a 1-wei (or zero) tip, which is accepted but never mined.
        assert_eq!(hemi_fees(254, 0).0, MIN_PRIORITY_FEE_WEI);
        assert_eq!(hemi_fees(254, 1).0, MIN_PRIORITY_FEE_WEI);
        // Above the floor, twice the node's suggestion.
        assert_eq!(hemi_fees(254, 1_000_000_000).0, 2_000_000_000);
    }

    #[test]
    fn max_fee_covers_two_base_fees_plus_the_tip() {
        let (tip, max_fee) = hemi_fees(254, 1_000_000);
        assert_eq!(max_fee, 2 * 254 + tip);
        assert!(max_fee >= tip, "maxFee >= tip, or the node refuses the tx");
        // Saturates instead of overflowing on absurd inputs.
        let (t, m) = hemi_fees(u128::MAX, u128::MAX);
        assert_eq!((t, m), (u128::MAX, u128::MAX));
    }
}

#[cfg(test)]
mod foreign_pending_tests {
    use super::foreign_pending_range;

    /// Unmined transactions this process did not send: below its first anchor, as far as the
    /// pending count still shows them. One the mempool dropped stops counting; before this process
    /// has sent anything, everything pending counts.
    #[test]
    fn a_dropped_transaction_below_the_anchor_stops_counting() {
        // Nothing sent yet: what is pending.
        assert_eq!(foreign_pending_range(10, 12, None), Some((10, 12)));
        assert_eq!(foreign_pending_range(10, 10, None), None);
        // Anchored at 12 with two of ours sent since (pending 14): 10 and 11 are not ours.
        assert_eq!(foreign_pending_range(10, 14, Some(12)), Some((10, 12)));
        // 11 mined.
        assert_eq!(foreign_pending_range(11, 14, Some(12)), Some((11, 12)));
        // 10 and 11 dropped: ours at 12 and 13 cannot be pending past the gap, and the count reads
        // the mined one.
        assert_eq!(foreign_pending_range(10, 10, Some(12)), None);
        // All mined, ours too.
        assert_eq!(foreign_pending_range(14, 14, Some(12)), None);
        // A lagging replica's mined count: still shut.
        assert_eq!(foreign_pending_range(9, 14, Some(12)), Some((9, 12)));
    }
}

#[cfg(test)]
mod chain_clock_tests {
    use super::*;

    /// One header stamped a day ahead (a faulty endpoint, a party on the path) does not move the
    /// clock the deadline guards read: before, every guard saw no time left for the rest of the
    /// run, and held locks were released at the penalty instead of proven. (On the process-wide
    /// clock: other tests only ever note headers at or behind the wall clock.)
    #[test]
    fn one_far_future_header_does_not_move_the_chain_clock() {
        note_chain_time(wall_now() + 86_400);
        assert!(
            chain_now() < wall_now() + 3_600,
            "one header moved the chain clock {} s ahead",
            chain_now() - wall_now()
        );
    }

    /// No one header decides the chain clock: not one stamped far ahead (nor two in a row), not a
    /// stale one from a lagging replica; a host clock that is really behind the chain's is still
    /// corrected, from the second header on.
    #[test]
    fn the_chain_clock_is_the_median_of_the_last_headers() {
        let t0 = std::time::Instant::now();
        let at = |secs: u64| t0 + std::time::Duration::from_secs(secs);
        let base = 1_800_000_000u64;
        let mut c = ChainClock::new();
        assert_eq!(c.implied(at(0)), None);
        // One header alone moves nothing, however it is stamped.
        c.note(base + 86_400, at(0));
        assert_eq!(c.implied(at(1)), None);
        // Honest headers follow (each stamped with the time it is read at): the far one never
        // decides, and neither does a second one after it.
        for secs in [12, 24, 36, 48] {
            c.note(base + secs, at(secs));
            assert_eq!(c.implied(at(secs)), Some(base + secs), "at {secs}");
        }
        c.note(base + 86_400, at(50));
        c.note(base + 90_000, at(52));
        assert_eq!(c.implied(at(52)), Some(base + 52));
        // Between headers the estimate runs on.
        assert_eq!(c.implied(at(100)), Some(base + 100));
        // Wrong headers leave with the window.
        for secs in [60, 72, 84, 96, 108] {
            c.note(base + secs, at(secs));
        }
        assert!(c.seen.iter().all(|(ts, _)| *ts < base + 1_000));

        // Stale headers (a replica five minutes behind) among fresh ones do not pull it back.
        let mut c = ChainClock::new();
        for (secs, behind) in [
            (1_000, 0),
            (1_012, 300),
            (1_024, 0),
            (1_036, 300),
            (1_048, 0),
        ] {
            c.note(base + secs - behind, at(secs));
        }
        assert_eq!(c.implied(at(1_048)), Some(base + 1_048));

        // A host clock five minutes behind the chain's: every header says so, and from the second
        // one the estimate is the chain's time.
        let mut c = ChainClock::new();
        c.note(base + 300, at(0));
        c.note(base + 312, at(12));
        assert_eq!(c.implied(at(20)), Some(base + 320));
    }

    /// The two estimates stay on their sides of the wall clock whatever headers were read.
    #[test]
    fn the_estimates_stay_on_their_sides_of_the_wall_clock() {
        let before = wall_now();
        assert!(
            chain_now() >= before,
            "the upper estimate is never below the wall clock"
        );
        assert!(
            chain_now_floor() <= wall_now(),
            "the lower one never above it"
        );
    }
}
