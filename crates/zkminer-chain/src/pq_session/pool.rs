//! The uploader keys and the session engine (plan risc0-full §7.4, App. E.2, E.3).
//!
//! - *Keys:* [`UploadPolicy::keys`] keys derived from the staked key ([`derive_uploader`]), each
//!   with its own nonces and one in-flight session at a time ([`UploaderPool::upload`] leases a
//!   free one), so a session held up by its tip or the DA filter holds only its own key's nonces,
//!   never another session's, nor the staked key's fulfils and releases.
//! - *Funding:* before a session, a key below the floor (the larger of
//!   [`UploadPolicy::floor_wei`] and twice a worst-case session's cost at the live fees) is topped
//!   up to [`UploadPolicy::top_up_wei`] by the staked key, only while none of the staked key's
//!   transactions waits in the pool. Nothing is swept back.
//! - *Crash safety:* every signed transaction is recorded ([`super::record`]) before its broadcast.
//!   Before a key sends anything new (at startup, [`UploaderPool::recover`], and at every lease) it
//!   settles each recorded nonce the chain has not consumed: the recorded bytes are broadcast again
//!   (replaced at higher fees, same payload, if they stay out), never a different session payload;
//!   a withheld final chunk goes again only while the lock is still this miner's, its clock runs and
//!   its margin is left; a chunk the DA cap now filters is not re-sent as the same bytes, and one
//!   whose lock is gone is not paid for again: each such nonce is filled by a zero-value
//!   self-transfer. A nonce something unrecorded holds is waited for, then filled.
//! - *Tips:* each transaction starts at [`UploadPolicy::start_tip_wei`] (max fee 2 × base fee +
//!   tip) and moves to [`UploadPolicy::fixed_tip_wei`], then by 12.5% replacements up to the cap,
//!   on the five triggers of [`rules::TipTrigger`]; two floor signals in a row put every key at the
//!   fixed rung for 24 h (`PQ-BG-TIP-FLOOR`). The withheld final chunk's ladder stops two rungs
//!   below the cap, so its displacement can always outbid it.
//! - *DA:* no key sends while the job's clock is stopped. A transaction goes once the backlog
//!   reading does not show the cap filtering it; chunk sizes follow the live cap (the codec's plan,
//!   then at most 4, 3, 2 queries); an unknown or partial reading plans at 2-query chunks. A pending
//!   chunk the cap filters for 2 blocks is replaced at its nonce by the first chunk of its queries
//!   re-split at the live band. If even the next smallest transaction is filtered the session
//!   waits (`PQ-UPLOAD-FILTERED-UNPAUSED` after 3 minutes without a pause).
//! - *Deadline exit:* a transaction goes only if it, the ones after it and the fulfil (2 blocks
//!   each) plus the fulfil loop's floor fit before the exit point ([`rules::exit_point`]); else
//!   [`UploadStop::DeadlineExit`], and the caller releases. The withheld final chunk also needs its
//!   margin ([`rules::final_chunk_margin`]); still pending 2 blocks before the exit point, it is
//!   displaced by a self-transfer, and if it landed anyway the session ends with its fact.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alloy::consensus::{SignableTransaction, Transaction as _, TxEip1559, TxEnvelope};
use alloy::eips::eip2718::Encodable2718;
use alloy::eips::{BlockId, BlockNumberOrTag};
use alloy::network::TxSignerSync;
use alloy::primitives::{keccak256, Address, Bytes, TxKind as To, B256, U256};
use alloy::providers::Provider;
use alloy::rpc::types::{TransactionReceipt, TransactionRequest};
use alloy::signers::local::PrivateKeySigner;
use alloy::sol_types::SolCall;
use anyhow::{anyhow, bail, Context, Result};
use futures::future::BoxFuture;

use super::record::{self, TxKind, TxRecord};
use super::rules::{self, BlockSeen, FloorStreak, RungWatch, TipLadder, TipTrigger};
use super::{
    chunk_gas_limit, derive_uploader, facts_revert_name, is_unknown_session, session_state, short,
    verified_at, IRiscZeroStarkFacts, SentTx, Session, Uploaded, ALL_QUERIES, FIXED_LEN,
    MAX_TX_GAS, OPEN_SESSION_GAS,
};
use crate::client::{chain_now, ChainClient};
use crate::da::{batcher_view, da_bytes_upper_bound, live_tx_cap, Backlog, BacklogSource};

/// The uploader's settings (see the module docs; `zkminer-config`'s `PqConfig` for the
/// operator's knobs).
#[derive(Clone)]
pub struct UploadPolicy {
    /// Uploader keys (at least 1).
    pub keys: u32,
    pub start_tip_wei: u128,
    pub fixed_tip_wei: u128,
    /// The replacement ladder's tip ceiling (the staked key's fulfil-ladder ceiling).
    pub tip_cap_wei: u128,
    pub floor_wei: u128,
    pub top_up_wei: u128,
    /// The final chunk's margin before the exit point; 0 = the rule's.
    pub final_chunk_margin_secs: u64,
    /// The release's inclusion budget before the cutoff (the lifecycle's release margin).
    pub release_margin_secs: u64,
    /// The fulfil loop's own floor after the last session transaction.
    pub fulfil_floor_secs: u64,
    pub backlog: BacklogSource,
    /// How long a key may take to settle one recorded nonce before another key is used.
    pub settle_timeout: Duration,
    /// How often a pending transaction is looked at.
    pub poll: Duration,
    /// How long a stopped clock is waited out in place before the lock is handed back.
    pub clock_wait: Duration,
    /// How long a DA hold lasts before it pages, unless the router pauses.
    pub filtered_page_after: Duration,
}

impl UploadPolicy {
    /// From the operator's `[prover]` knobs, for a host with `gpus` proving cards.
    pub fn from_config(
        c: &zkminer_config::pq::PqConfig,
        gpus: usize,
        tip_cap_wei: u128,
        release_margin_secs: u64,
        fulfil_floor_secs: u64,
        backlog: BacklogSource,
    ) -> Self {
        Self {
            keys: c.uploader_keys(gpus),
            start_tip_wei: u128::from(c.upload_tip_wei()),
            fixed_tip_wei: u128::from(c.upload_fixed_tip_wei()),
            tip_cap_wei,
            floor_wei: u128::from(c.uploader_floor_wei()),
            top_up_wei: u128::from(c.uploader_top_up_wei()),
            final_chunk_margin_secs: c.final_chunk_margin_secs(),
            release_margin_secs,
            fulfil_floor_secs,
            backlog,
            settle_timeout: Duration::from_secs(300),
            poll: Duration::from_secs(4),
            clock_wait: Duration::from_secs(300),
            filtered_page_after: Duration::from_secs(180),
        }
    }
}

/// The job's lock as the uploader acts on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockView {
    /// Locked to this miner.
    pub ours: bool,
    /// A governance hold (a router or Registry pause, a Disabled adapter): the job's clock is
    /// stopped and no session transaction goes (App. E.2 *DA*, as for fulfils). A resume grace
    /// after a lift is not a stop: transactions go, and the cutoff counts the grace.
    pub clock_stopped: bool,
    /// The effective cutoff (chain seconds): the pause-credited lock deadline, plus the resume grace
    /// still to run (job-local time stands still for it), plus the prover's grace; a release lands
    /// only before it. 0 when not locked.
    pub cutoff: u64,
    /// The block it was read at.
    pub block: u64,
}

/// Reads a job's [`LockView`] (the router's, in a miner: [`router_lock_probe`]).
pub type LockProbe = Arc<dyn Fn(B256) -> BoxFuture<'static, Result<LockView>> + Send + Sync>;

/// The router's view of a job's lock, as `client`'s prover holds it.
pub fn router_lock_probe(client: &ChainClient) -> LockProbe {
    let client = client.clone();
    Arc::new(move |job_id| {
        let client = client.clone();
        Box::pin(async move { read_lock_view(&client, job_id).await })
    })
}

/// `getJobStatusView` at the head, and the job's clock state.
pub async fn read_lock_view(client: &ChainClient, job_id: B256) -> Result<LockView> {
    let head = client
        .provider
        .get_block_number()
        .await
        .context("block number")?;
    let aux = zkminer_contracts::bindings::IHemiProveAux::new(client.hemi_prove, &*client.provider);
    let v = aux
        .getJobStatusView(job_id)
        .block(BlockId::number(head))
        .call()
        .await
        .context("getJobStatusView")?;
    let ours = v.status == crate::jobs::JOB_STATUS_LOCKED && v.prover == client.address;
    let clock = client.job_clock_state(v.proofSystemId).await?;
    Ok(lock_view(ours, v.lockDeadline.to::<u64>(), clock, head))
}

/// The uploader's view of a lock: `ours`, its pause-credited `lock_deadline` (0: not locked) and
/// its clock, read at `block`. A hold stops sends; a resume grace's tail only moves the cutoff,
/// as `lock_deadline` counts only the credit accrued so far.
pub fn lock_view(
    ours: bool,
    lock_deadline: u64,
    clock: crate::jobs::JobClockState,
    block: u64,
) -> LockView {
    let cutoff = match lock_deadline {
        0 => 0,
        d => d
            .saturating_add(clock.tail)
            .saturating_add(crate::auction::PROVER_GRACE_SECS),
    };
    LockView {
        ours,
        clock_stopped: clock.hold.is_some(),
        cutoff,
        block,
    }
}

/// Why an upload stopped without its fact.
#[derive(Debug)]
pub enum UploadStop {
    /// The deadline exit (App. E.2): release the lock.
    DeadlineExit(String),
    /// The lock is no longer this miner's.
    LockLost,
    /// The job's clock stayed stopped: keep the lock and drive it again after the lift.
    ClockStopped,
    /// The lock or the session could not be read (RPC): keep the lock.
    Unreadable(String),
    /// Facts refused a host-verified seal, or a complete session holds no fact (paged).
    Disagreement(String),
    /// No key could be funded or settled in time.
    NoKey(String),
}

impl std::fmt::Display for UploadStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UploadStop::DeadlineExit(w) => write!(f, "deadline exit: {w}"),
            UploadStop::LockLost => f.write_str("the lock is no longer ours"),
            UploadStop::ClockStopped => f.write_str("the job's clock stayed stopped"),
            UploadStop::Unreadable(w) => write!(f, "unreadable: {w}"),
            UploadStop::Disagreement(w) => write!(f, "verifier disagreement: {w}"),
            UploadStop::NoKey(w) => write!(f, "no uploader key: {w}"),
        }
    }
}

impl std::error::Error for UploadStop {}

/// One (Facts registry, claim)'s session lock.
type ClaimGate = Arc<tokio::sync::Mutex<()>>;

/// What the uploader keys hold (see [`UploaderPool::refresh_funding`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Funding {
    pub keys: usize,
    /// Keys holding at least one worst-case session at the live fees.
    pub ready: usize,
    /// One worst-case session's cost, and the floor keys are topped up below (wei).
    pub session_wei: u128,
    pub floor_wei: u128,
    /// The smallest key balance (wei).
    pub least_wei: u128,
}

/// One uploader key's state, behind its lease.
struct KeyState {
    index: u32,
    signer: PrivateKeySigner,
    /// The next nonce for a new transaction; `None` until settled against the chain.
    next: Option<u64>,
    /// A pending transaction the next send replaces at its nonce: `(nonce, tip, maxFee)`.
    replace: Option<(u64, u128, u128)>,
    /// Not leased again before this (it could not settle or be funded).
    cool_until: Option<Instant>,
}

/// A key held for one session.
struct Lease {
    guard: tokio::sync::OwnedMutexGuard<KeyState>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

#[derive(Default)]
struct Stats {
    latencies: VecDeque<f64>,
    streak: FloorStreak,
    escalated_until: Option<Instant>,
}

/// The uploader keys of one staked key.
pub struct UploaderPool {
    client: ChainClient,
    policy: UploadPolicy,
    root: Option<PathBuf>,
    probe: LockProbe,
    keys: Vec<Arc<tokio::sync::Mutex<KeyState>>>,
    addrs: Vec<Address>,
    free: Arc<tokio::sync::Semaphore>,
    records: Mutex<BTreeMap<(Address, u64), TxRecord>>,
    stats: Mutex<Stats>,
    funding: tokio::sync::Mutex<()>,
    reading: Mutex<Option<(Instant, Backlog)>>,
    /// One session per claim at a time: jobs sharing a claim (one statement) wait for the first
    /// one's fact instead of uploading a session each.
    claims: Mutex<HashMap<(Address, B256), ClaimGate>>,
    funded: Mutex<Option<Funding>>,
    /// Each key's balance as last read (wei), for the lease's order.
    balances_seen: Mutex<Vec<Option<U256>>>,
}

/// What to send.
#[derive(Debug, Clone)]
struct Payload {
    to: Address,
    value: U256,
    input: Bytes,
    gas: u64,
}

impl Payload {
    fn fill(key: Address) -> Self {
        Self {
            to: key,
            value: U256::ZERO,
            input: Bytes::new(),
            gas: 21_000,
        }
    }
}

struct DriveOpts {
    kind: TxKind,
    job: B256,
    what: String,
    mask: u64,
    sid: B256,
    /// Fees already broadcast at this nonce: a replacement outbids them.
    floor: Option<(u128, u128)>,
    /// A recorded transaction to broadcast first, as it is.
    prebuilt: Option<Bytes>,
    /// Stop waiting at this chain time (left pending).
    exit_at: Option<u64>,
    /// Stop waiting at this instant (left pending).
    give_up: Option<Instant>,
    /// The transaction's estimated DA bytes: while the cap filters it, room in a block says
    /// nothing of its tip (trigger (i)).
    est: u64,
    /// A chunk that can be re-split: replaced once the cap filters it for 2 blocks.
    resplit: bool,
    cap: u128,
    /// For trigger (iv): the exit point and the session transactions left, this one included.
    exit_point: Option<u64>,
    remaining: u32,
}

/// How a drive ended.
enum Drove {
    Mined {
        receipt: Box<TransactionReceipt>,
        secs: f64,
        bumps: u32,
        resends: u32,
    },
    /// The chain is past the nonce (at `mined`) and none of the transactions sent at it has a
    /// receipt, two rounds running: another transaction consumed it.
    Taken { mined: u64 },
    /// The DA cap filters it (left pending at these fees).
    Filtered { tip: u128, max_fee: u128 },
    /// The exit point or the give-up time came (left pending at these fees).
    Stopped { tip: u128, max_fee: u128 },
}

enum Broadcast {
    Ok,
    NonceTooLow,
    Underpriced(String),
    Funds(String),
    Failed(String),
}

/// The next session transaction.
enum Step {
    Open,
    Chunk {
        mask: u64,
        data: Vec<u8>,
        withheld: bool,
    },
}

struct Plan {
    /// `None`: hold (the cap would filter even the smallest next transaction).
    next: Option<Step>,
    /// Session transactions left, the next one included.
    remaining: u32,
    band: usize,
    /// The next transaction's estimated DA bytes.
    est: u64,
}

fn calldata_open(fixed: &[u8]) -> Vec<u8> {
    IRiscZeroStarkFacts::openSessionCall {
        fp: Bytes::from(fixed.to_vec()),
    }
    .abi_encode()
}

fn calldata_chunk(sid: B256, mask: u64, data: &[u8]) -> Vec<u8> {
    IRiscZeroStarkFacts::verifyQueriesCall {
        sessionId: sid,
        queryMask: mask,
        data: Bytes::from(data.to_vec()),
    }
    .abi_encode()
}

/// A session transaction's estimated DA bytes, from above (no RPC).
fn est_da(calldata_len: usize) -> u64 {
    // The unsigned transaction: the calldata and at most ~90 bytes of RLP fields.
    da_bytes_upper_bound(calldata_len + 90)
}

impl UploaderPool {
    /// The pool of `policy.keys` keys derived from `client`'s signer; `root` holds the records
    /// (`~/.zkminer/pq-seals`; `None` records in memory only).
    pub fn new(
        client: &ChainClient,
        policy: UploadPolicy,
        root: Option<PathBuf>,
        probe: LockProbe,
    ) -> Result<Self> {
        let n = policy.keys.max(1);
        let mut keys = Vec::new();
        let mut addrs = Vec::new();
        for i in 0..n {
            let signer = derive_uploader(&client.signer, i)?;
            addrs.push(signer.address());
            keys.push(Arc::new(tokio::sync::Mutex::new(KeyState {
                index: i,
                signer,
                next: None,
                replace: None,
                cool_until: None,
            })));
        }
        let mut records = BTreeMap::new();
        if let Some(r) = &root {
            for rec in record::scan(r) {
                if addrs.contains(&rec.key) {
                    records.insert((rec.key, rec.nonce), rec);
                }
            }
        }
        Ok(Self {
            client: client.clone(),
            policy,
            root,
            probe,
            keys,
            addrs,
            free: Arc::new(tokio::sync::Semaphore::new(n as usize)),
            records: Mutex::new(records),
            stats: Mutex::new(Stats::default()),
            funding: tokio::sync::Mutex::new(()),
            reading: Mutex::new(None),
            claims: Mutex::new(HashMap::new()),
            funded: Mutex::new(None),
            balances_seen: Mutex::new(vec![None; n as usize]),
        })
    }

    pub fn addresses(&self) -> &[Address] {
        &self.addrs
    }

    pub fn policy(&self) -> &UploadPolicy {
        &self.policy
    }

    /// The p95 inclusion latency of the last session transactions (seconds).
    pub fn latency_p95(&self) -> Option<f64> {
        let s = self.stats.lock().unwrap_or_else(|p| p.into_inner());
        rules::p95(&s.latencies.iter().copied().collect::<Vec<_>>())
    }

    /// Whether every key starts at the fixed rung (a floor escalation).
    pub fn escalated(&self) -> bool {
        let s = self.stats.lock().unwrap_or_else(|p| p.into_inner());
        s.escalated_until.is_some_and(|t| Instant::now() < t)
    }

    /// The upload budget (App. E.3) for `txs` sequential transactions at this miner's latency.
    pub fn upload_budget_secs(&self, txs: u32) -> u64 {
        rules::upload_budget_secs(txs, self.latency_p95())
    }

    /// Recorded transactions not yet known consumed (for a report).
    pub fn recorded(&self) -> Vec<TxRecord> {
        self.records
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .cloned()
            .collect()
    }

    /// Settle every key's recorded nonces (the restart path): each key in turn, skipping one that
    /// cannot settle now (its next lease tries again).
    pub async fn recover(&self) {
        for k in &self.keys {
            let mut st = k.lock().await;
            let addr = st.signer.address();
            match self.settle(&mut st).await {
                Ok(()) => tracing::info!(
                    "Keccak STARK: uploader key {} ({addr}) settled at nonce {}",
                    st.index,
                    st.next.unwrap_or_default()
                ),
                Err(e) => {
                    tracing::warn!(
                        "Keccak STARK: uploader key {} ({addr}) could not settle its recorded \
                         transactions yet ({e:#}); it is tried again before its next session",
                        st.index
                    );
                    st.next = None;
                }
            }
        }
    }

    /// Each key's balance (wei), for `doctor`-style reports.
    pub async fn balances(&self) -> Vec<(Address, Result<U256>)> {
        let mut out = Vec::new();
        for a in &self.addrs {
            let b = self
                .client
                .provider
                .get_balance(*a)
                .await
                .context("uploader balance");
            out.push((*a, b));
        }
        out
    }

    /// The floor a key is topped up below: the larger of the configured floor and twice a
    /// worst-case session at `base_fee` and the fixed rung.
    pub fn floor_wei(&self, base_fee: u128) -> u128 {
        let tip = self.policy.fixed_tip_wei.max(self.policy.start_tip_wei);
        let one = rules::cost_wei(
            rules::worst_case_session_gas(),
            rules::max_fee(base_fee, tip),
        );
        self.policy.floor_wei.max(one.saturating_mul(2))
    }

    // ── one session ───────────────────────────────────────────────────────────

    /// Upload `s` until Facts holds its fact (see the module docs). Errors carry an
    /// [`UploadStop`] where the caller must act on the reason.
    pub async fn upload(&self, s: &Session) -> Result<Uploaded> {
        anyhow::ensure!(
            s.fixed.len() == FIXED_LEN,
            "fixed part of {} bytes",
            s.fixed.len()
        );
        let sid = s.session_id();
        let mut out = Uploaded {
            session_id: sid,
            ..Default::default()
        };
        // Another job of the same claim uploading now: its fact serves this job too.
        let gate = self
            .claims
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry((s.facts, s.claim))
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone();
        let one_per_claim = match gate.clone().try_lock_owned() {
            Ok(g) => g,
            Err(_) => {
                tracing::info!(
                    "{}: Keccak STARK: another job's session for claim {} is in progress; waiting \
                     for its fact",
                    short(s.job_id),
                    s.claim
                );
                gate.clone().lock_owned().await
            }
        };
        let r = self.upload_one(s, &mut out).await;
        drop(one_per_claim);
        {
            let mut m = self.claims.lock().unwrap_or_else(|p| p.into_inner());
            if Arc::strong_count(&gate) <= 2 {
                m.remove(&(s.facts, s.claim));
            }
        }
        r.map(|()| out)
    }

    async fn upload_one(&self, s: &Session, out: &mut Uploaded) -> Result<()> {
        let before = self
            .retry_read("Facts.verifiedAt", || {
                verified_at(&self.client, s.facts, s.claim, None)
            })
            .await?;
        if before != 0 {
            out.already_verified = true;
            out.fact_block = before;
            return Ok(());
        }
        let mut lock = self.lock_running(s.job_id).await?;
        let bound = !s.withheld_last;
        let mut lease = self
            .lease(
                s.job_id,
                s.session_id(),
                &mut lock,
                rules::session_txs(None, bound),
            )
            .await?;
        let r = self.run(&mut lease.guard, s, out, lock).await;
        if r.is_err() {
            // Whatever is left at its nonces is settled at the next lease.
            lease.guard.next = None;
            lease.guard.replace = None;
        }
        r
    }

    async fn run(
        &self,
        st: &mut KeyState,
        s: &Session,
        out: &mut Uploaded,
        mut lock: LockView,
    ) -> Result<()> {
        let sid = s.session_id();
        let job = s.job_id;
        let key = st.signer.address();
        // B: reads that gate a send are pinned at or after it (the lock block before the first).
        let mut pinned = lock.block;
        let mut gas_over: HashMap<u64, u64> = HashMap::new();
        let mut force_open = false;
        let mut reopened = false;
        let mut held_since: Option<Instant> = None;
        let mut paged = false;
        let mut unknown_sims = 0u32;
        let mut retakes = 0u32;
        let mut band_logged: Option<usize> = None;
        loop {
            let (blob, done) = self
                .retry_read("Facts.session", || async {
                    let at = self.head_at_least(pinned).await?;
                    session_state(&self.client, s.facts, sid, Some(at)).await
                })
                .await?;
            let open = blob != Address::ZERO && !force_open;
            if open && done == ALL_QUERIES {
                break;
            }
            let backlog = self.backlog().await;
            let plan = self.plan(s, open, done, backlog)?;
            // The deadline exit, with the cutoff re-read once it looks due (a pause extends it).
            let exit = rules::exit_point(lock.cutoff, self.policy.release_margin_secs);
            if !rules::send_fits(
                chain_now(),
                exit,
                plan.remaining,
                self.policy.fulfil_floor_secs,
            ) {
                lock = self.lock_running(job).await?;
                let exit = rules::exit_point(lock.cutoff, self.policy.release_margin_secs);
                if !rules::send_fits(
                    chain_now(),
                    exit,
                    plan.remaining,
                    self.policy.fulfil_floor_secs,
                ) {
                    return Err(UploadStop::DeadlineExit(format!(
                        "{} session transaction(s) and the fulfil no longer fit before the exit \
                         point ({}s left)",
                        plan.remaining,
                        exit.saturating_sub(chain_now())
                    ))
                    .into());
                }
            }
            let Some(step) = plan.next else {
                let since = *held_since.get_or_insert_with(Instant::now);
                lock = self.lock_running(job).await?;
                if !paged && since.elapsed() >= self.policy.filtered_page_after {
                    paged = true;
                    tracing::error!(
                        "PAGE: PQ-UPLOAD-FILTERED-UNPAUSED: {}: the DA cap filters even the next \
                         smallest session transaction ({} estimated bytes, {backlog:?}) and the \
                         router is not paused; session {sid} waits",
                        short(job),
                        plan.est
                    );
                } else {
                    tracing::warn!(
                        "{}: Keccak STARK session {sid} waits: the DA cap filters its next \
                         transaction ({} estimated bytes, {backlog:?})",
                        short(job),
                        plan.est
                    );
                }
                tokio::time::sleep(Duration::from_secs(rules::BLOCK_SECS)).await;
                continue;
            };
            held_since = None;
            if plan.band != 0 && band_logged != Some(plan.band) {
                band_logged = Some(plan.band);
                tracing::info!(
                    "{}: Keccak STARK session {sid}: the DA cap ({backlog:?}) sets chunks of at \
                     most {} queries",
                    short(job),
                    rules::BAND_SIZES[plan.band].unwrap_or(9)
                );
            }
            // No key sends while the job's clock is stopped; the lock is re-read before every
            // transaction (and the withheld chunk never goes after losing it).
            lock = self.lock_running(job).await?;
            let exit = rules::exit_point(lock.cutoff, self.policy.release_margin_secs);
            if !rules::send_fits(
                chain_now(),
                exit,
                plan.remaining,
                self.policy.fulfil_floor_secs,
            ) {
                // A wait for the clock ate the slack: the loop's own check decides.
                continue;
            }
            let (payload, kind, what, mask, resplit) = match &step {
                Step::Open => (
                    Payload {
                        to: s.facts,
                        value: U256::ZERO,
                        input: calldata_open(&s.fixed).into(),
                        gas: *gas_over.get(&0).unwrap_or(&OPEN_SESSION_GAS),
                    },
                    TxKind::Open,
                    "openSession".to_string(),
                    0u64,
                    false,
                ),
                Step::Chunk {
                    mask,
                    data,
                    withheld,
                } => {
                    let input = calldata_chunk(sid, *mask, data);
                    let q = mask.count_ones();
                    let gas = *gas_over
                        .get(mask)
                        .unwrap_or(&chunk_gas_limit(q, input.len()));
                    let what = if *withheld {
                        format!("final chunk ({q} query, withheld until now)")
                    } else {
                        format!("chunk {mask:#07x} ({q} queries)")
                    };
                    (
                        Payload {
                            to: s.facts,
                            value: U256::ZERO,
                            input: input.into(),
                            gas,
                        },
                        if *withheld {
                            TxKind::Final
                        } else {
                            TxKind::Chunk
                        },
                        what,
                        *mask,
                        !*withheld && q > 1,
                    )
                }
            };
            if kind == TxKind::Final {
                let margin = rules::final_chunk_margin(
                    self.policy.final_chunk_margin_secs,
                    self.latency_p95(),
                );
                if chain_now().saturating_add(margin) > exit {
                    return Err(UploadStop::DeadlineExit(format!(
                        "the withheld final chunk needs {margin}s before the exit point, {}s left",
                        exit.saturating_sub(chain_now())
                    ))
                    .into());
                }
            } else {
                // Never for the withheld chunk: an `eth_call` would publish its opening.
                match self
                    .simulate(key, s.facts, &payload.input, payload.gas)
                    .await
                {
                    Ok(()) => {}
                    Err(data) => {
                        match self
                            .classify_revert(job, &what, s.facts, key, &payload, pinned, data)
                            .await?
                        {
                            Reverted::Gas(g) => {
                                gas_over.insert(mask, g);
                            }
                            // A replica behind our last receipt, or a session really missing:
                            // the loop reads the session at the pinned block again and opens it
                            // if it is not there.
                            Reverted::UnknownSession => {
                                unknown_sims += 1;
                                if unknown_sims > 5 {
                                    return Err(self.disagree(format!(
                                        "{what} keeps simulating UnknownSession while the session \
                                         reads open at block {pinned} (session {sid})"
                                    )));
                                }
                                tokio::time::sleep(Duration::from_secs(2)).await;
                            }
                        }
                        continue;
                    }
                }
            }
            let (nonce, floor) = match st.replace {
                Some((n, t, m)) => (n, Some((t, m))),
                None => (st.next.context("an unsettled uploader key")?, None),
            };
            let cap = if kind == TxKind::Final {
                rules::below_cap(self.policy.tip_cap_wei, rules::FINAL_RESERVED_RUNGS)
            } else {
                self.policy.tip_cap_wei
            };
            let exit_at = if kind == TxKind::Final {
                exit.saturating_sub(2 * rules::BLOCK_SECS)
            } else {
                exit
            };
            let opts = DriveOpts {
                kind,
                job,
                what: what.clone(),
                mask,
                sid,
                floor,
                prebuilt: None,
                exit_at: Some(exit_at),
                give_up: None,
                est: est_da(payload.input.len()),
                resplit,
                cap,
                exit_point: Some(exit),
                remaining: plan.remaining,
            };
            let drove = self.drive(st, nonce, &payload, &opts).await?;
            match drove {
                Drove::Mined {
                    receipt,
                    secs,
                    bumps,
                    resends,
                } => {
                    st.next = Some(nonce + 1);
                    st.replace = None;
                    retakes = 0;
                    let block = receipt.block_number.unwrap_or_default();
                    pinned = pinned.max(block);
                    out.txs.push(SentTx {
                        what: what.clone(),
                        hash: receipt.transaction_hash,
                        from: key,
                        nonce,
                        block,
                        gas_used: receipt.gas_used,
                        gas_limit: payload.gas,
                        bytes: payload.input.len(),
                        secs,
                        bumps,
                        resends,
                    });
                    if kind == TxKind::Open {
                        force_open = false;
                    }
                    if !receipt.status() {
                        // At the revert's parent state, as it ran; a node that cannot serve it is
                        // asked at its own block.
                        let blocks = [block.saturating_sub(1), block];
                        match self.rerun(key, s.facts, &payload.input, &blocks).await {
                            Ok(()) => {
                                let next = (payload.gas + payload.gas / 4).min(MAX_TX_GAS);
                                if next == payload.gas {
                                    return Err(self.disagree(format!(
                                        "{what} reverted at the gas cap and succeeds only in a \
                                         simulation (session {sid})"
                                    )));
                                }
                                tracing::warn!(
                                    "{}: {what} ran out of gas at {}; sending again with {next}",
                                    short(job),
                                    payload.gas
                                );
                                gas_over.insert(mask, next);
                            }
                            Err(d) if is_unknown_session(&d) && !reopened => {
                                tracing::warn!(
                                    "{}: {what} reverted UnknownSession: opening the session again",
                                    short(job)
                                );
                                reopened = true;
                                force_open = true;
                            }
                            Err(d) => {
                                return Err(self.disagree(format!(
                                    "Facts rejected {what} of a host-verified seal with {} \
                                     (session {sid})",
                                    facts_revert_name(&d)
                                )))
                            }
                        }
                    }
                }
                Drove::Taken { mined } => {
                    // The nonce was read behind the chain, or something else sent from this key:
                    // the transaction goes again at the chain's next nonce, reached the way any
                    // lease reaches it (every recorded nonce settled first, never another payload
                    // at a recorded one), at most a few times running.
                    retakes += 1;
                    if retakes > rules::MAX_NONCE_RETAKES {
                        return Err(UploadStop::NoKey(format!(
                            "{what}: nonce {nonce} of uploader {key} was used by a transaction \
                             this session never sent, {retakes} times running"
                        ))
                        .into());
                    }
                    tracing::warn!(
                        "{}: Keccak STARK {what}: nonce {nonce} of {key} was used by a \
                         transaction this session never sent (the chain is at {mined}): sending \
                         it again at the chain's next nonce",
                        short(job)
                    );
                    st.next = Some(nonce + 1);
                    st.replace = None;
                    self.settle(st).await?;
                    if let Ok(h) = self.client.provider.get_block_number().await {
                        pinned = pinned.max(h);
                    }
                    continue;
                }
                Drove::Filtered { tip, max_fee } => {
                    tracing::warn!(
                        "{}: Keccak STARK {what} at nonce {nonce} is filtered by the DA cap: \
                         re-splitting its queries at the live band, replacing it at its nonce",
                        short(job)
                    );
                    st.replace = Some((nonce, tip, max_fee));
                }
                Drove::Stopped { tip, max_fee } => {
                    if kind != TxKind::Final {
                        // A non-withheld chunk left pending publishes nothing anyone can use;
                        // the key's next lease settles its nonce.
                        return Err(UploadStop::DeadlineExit(format!(
                            "{what} still pending at the exit point"
                        ))
                        .into());
                    }
                    // App. E.2: the uploader-key final chunk is displaced by a self-transfer 2
                    // blocks before the exit point; if it landed anyway, the fact decides.
                    tracing::warn!(
                        "{}: Keccak STARK final chunk at nonce {nonce} still pending 2 blocks \
                         before the exit point: displacing it with a self-transfer",
                        short(job)
                    );
                    let fill = DriveOpts {
                        kind: TxKind::Fill,
                        job,
                        what: format!("self-transfer displacing the final chunk at {nonce}"),
                        mask: 0,
                        sid: B256::ZERO,
                        floor: Some((tip, max_fee)),
                        prebuilt: None,
                        exit_at: Some(lock.cutoff),
                        give_up: None,
                        est: 0,
                        resplit: false,
                        cap: self.policy.tip_cap_wei,
                        exit_point: None,
                        remaining: 1,
                    };
                    let d = self.drive(st, nonce, &Payload::fill(key), &fill).await?;
                    st.replace = None;
                    match d {
                        Drove::Taken { .. } => {
                            // The final chunk took the nonce: the loop reads the session again.
                            st.next = Some(nonce + 1);
                            if let Ok(h) = self.client.provider.get_block_number().await {
                                pinned = pinned.max(h);
                            }
                            continue;
                        }
                        Drove::Mined { .. } => {
                            st.next = Some(nonce + 1);
                            return Err(UploadStop::DeadlineExit(
                                "the final chunk was displaced at the exit point".into(),
                            )
                            .into());
                        }
                        _ => {
                            st.next = None;
                            return Err(UploadStop::DeadlineExit(
                                "the final chunk's displacement is still pending".into(),
                            )
                            .into());
                        }
                    }
                }
            }
        }
        // The fact, read at a block no older than the last receipt's.
        let mut fact = 0;
        for _ in 0..10 {
            let read = match self.head_at_least(pinned).await {
                Ok(at) => verified_at(&self.client, s.facts, s.claim, Some(at)).await,
                Err(e) => Err(e),
            };
            match read {
                Ok(v) if v != 0 => {
                    fact = v;
                    break;
                }
                Ok(_) => {
                    return Err(self.disagree(format!(
                        "all 17 queries of session {sid} are verified but Facts holds no fact \
                         for claim {}",
                        s.claim
                    )))
                }
                Err(e) => {
                    tracing::warn!("reading the fact: {e:#}; retrying");
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
            }
        }
        if fact == 0 {
            return Err(UploadStop::Unreadable(format!(
                "the fact for claim {} could not be read",
                s.claim
            ))
            .into());
        }
        out.fact_block = fact;
        Ok(())
    }

    /// The rest of the session at the live band (see the module docs).
    fn plan(&self, s: &Session, open: bool, done: u64, backlog: Backlog) -> Result<Plan> {
        let sid = s.session_id();
        let withheld = if s.withheld_last {
            s.chunks.last().cloned()
        } else {
            None
        };
        let wmask = withheld.as_ref().map_or(0, |c| c.0);
        let pending = ALL_QUERIES & !done & !wmask;
        let final_pending = wmask != 0 && done & wmask != wmask;
        let pending_qs = rules::queries_of(pending);
        // The chunks at band `b`: (mask, precomputed data).
        let chunks_at = |b: usize| -> Vec<(u64, Option<Vec<u8>>)> {
            match rules::BAND_SIZES[b] {
                None => s
                    .chunks
                    .iter()
                    .filter(|(m, _)| wmask == 0 || *m != wmask)
                    .filter_map(|(m, d)| {
                        let sub = m & pending;
                        if sub == 0 {
                            None
                        } else if sub == *m {
                            Some((*m, Some(d.clone())))
                        } else {
                            Some((sub, None))
                        }
                    })
                    .collect(),
                Some(k) => rules::split(&pending_qs, &s.positions, k)
                    .iter()
                    .map(|qs| (rules::mask_of(qs), None))
                    .collect(),
            }
        };
        let encode = |mask: u64, pre: Option<Vec<u8>>| -> Result<Option<Vec<u8>>> {
            match (pre, &s.rechunk) {
                (Some(d), _) => Ok(Some(d)),
                (None, Some(enc)) => (enc.0)(&rules::queries_of(mask)).map(Some),
                (None, None) => Ok(None),
            }
        };
        let open_est = est_da(calldata_open(&s.fixed).len());
        let final_est = withheld
            .as_ref()
            .map_or(0, |(m, d)| est_da(calldata_chunk(sid, *m, d).len()));
        let cap = match backlog {
            Backlog::Known(b) => live_tx_cap(batcher_view(b)),
            _ => None,
        };
        let deep = !matches!(backlog, Backlog::Known(_));
        let filters = |est: u64| -> bool {
            match backlog {
                Backlog::Known(_) => cap.is_some_and(|c| est > c),
                _ => backlog.would_filter(est) == Some(true),
            }
        };
        let bands: Vec<usize> = if deep {
            vec![rules::DEEPEST_BAND]
        } else if cap.is_none() {
            vec![0]
        } else {
            (0..rules::BAND_SIZES.len()).collect()
        };
        // The first band whose next chunk fits (the deepest one otherwise, to wait at).
        type Chosen = (usize, Vec<(u64, Option<Vec<u8>>)>, Option<(u64, Vec<u8>)>);
        let mut chosen: Option<Chosen> = None;
        for &b in &bands {
            let cs = chunks_at(b);
            let first = match cs.first() {
                None => None,
                Some((m, pre)) => match encode(*m, pre.clone())? {
                    Some(d) => Some((*m, d)),
                    // No encoder for a re-split: this band is not available.
                    None => continue,
                },
            };
            let fits = first
                .as_ref()
                .is_none_or(|(m, d)| !filters(est_da(calldata_chunk(sid, *m, d).len())));
            // The deepest band that can be encoded, unless an earlier one fits.
            chosen = Some((b, cs, first));
            if fits {
                break;
            }
        }
        let (band, cs, first) = match chosen {
            Some(c) => c,
            // No band can be encoded (a partial plan chunk without an encoder): the plan's.
            None => (0, chunks_at(0), None),
        };
        let remaining = u32::from(!open) + cs.len() as u32 + u32::from(final_pending);
        let (next, est) = if !open {
            (Some(Step::Open), open_est)
        } else if let Some((m, d)) = first {
            let est = est_da(calldata_chunk(sid, m, &d).len());
            (
                Some(Step::Chunk {
                    mask: m,
                    data: d,
                    withheld: false,
                }),
                est,
            )
        } else if !cs.is_empty() {
            bail!("session {sid}: the queries left need a re-split and no encoder was given");
        } else if final_pending {
            let (m, d) = withheld.context("the withheld chunk")?;
            (
                Some(Step::Chunk {
                    mask: m,
                    data: d,
                    withheld: true,
                }),
                final_est,
            )
        } else {
            bail!("session {sid}: nothing left to send, yet the mask is incomplete ({done:#07x})");
        };
        let next = if filters(est) { None } else { next };
        Ok(Plan {
            next,
            remaining,
            band,
            est,
        })
    }

    // ── keys ──────────────────────────────────────────────────────────────────

    /// A free key, settled and funded. Waits while every key is busy, re-checking the deadline
    /// exit for a session of `txs` transactions.
    async fn lease(&self, job: B256, sid: B256, lock: &mut LockView, txs: u32) -> Result<Lease> {
        let started = Instant::now();
        loop {
            let exit = rules::exit_point(lock.cutoff, self.policy.release_margin_secs);
            if !rules::send_fits(chain_now(), exit, txs, self.policy.fulfil_floor_secs) {
                *lock = self.lock_running(job).await?;
                let exit = rules::exit_point(lock.cutoff, self.policy.release_margin_secs);
                if !rules::send_fits(chain_now(), exit, txs, self.policy.fulfil_floor_secs) {
                    return Err(UploadStop::DeadlineExit(format!(
                        "no uploader key was free in time ({:.0}s waited)",
                        started.elapsed().as_secs_f64()
                    ))
                    .into());
                }
            }
            let permit = match tokio::time::timeout(
                Duration::from_secs(rules::BLOCK_SECS),
                self.free.clone().acquire_owned(),
            )
            .await
            {
                Ok(p) => p.map_err(|e| anyhow!("uploader pool closed: {e}"))?,
                Err(_) => continue,
            };
            let mut tried = 0;
            let mut last_err = String::new();
            // A key holding this session's recorded transactions (a restart, a session cut
            // short, whichever job of the claim recorded them) is waited for, not passed over:
            // another key would read the session before those land and send them again.
            let own = self.key_with_records_of(sid);
            // Then the keys last seen holding a session's worth, so a session waits on no top-up
            // while a funded key is free; an unfunded key is topped up at its lease.
            let session = self.funding().map_or(0, |f| f.session_wei);
            let funded: Vec<bool> = {
                let seen = self.balances_seen.lock().unwrap_or_else(|p| p.into_inner());
                (0..self.keys.len())
                    .map(|i| {
                        seen.get(i)
                            .copied()
                            .flatten()
                            .is_some_and(|b| session > 0 && b >= U256::from(session))
                    })
                    .collect()
            };
            let order: Vec<usize> = own
                .into_iter()
                .chain((0..self.keys.len()).filter(|i| Some(*i) != own && funded[*i]))
                .chain((0..self.keys.len()).filter(|i| Some(*i) != own && !funded[*i]))
                .collect();
            for i in order {
                let k = &self.keys[i];
                let guard = if Some(i) == own {
                    match tokio::time::timeout(
                        Duration::from_secs(rules::BLOCK_SECS),
                        k.clone().lock_owned(),
                    )
                    .await
                    {
                        Ok(g) => Some(g),
                        Err(_) => break,
                    }
                } else {
                    k.clone().try_lock_owned().ok()
                };
                let Some(mut guard) = guard else {
                    continue;
                };
                if guard.cool_until.is_some_and(|t| Instant::now() < t) {
                    continue;
                }
                tried += 1;
                let ready = match self.settle(&mut guard).await {
                    Ok(()) => self.ensure_funded(&guard).await,
                    Err(e) => Err(e),
                };
                match ready {
                    Ok(()) => {
                        guard.cool_until = None;
                        tracing::info!(
                            "{}: Keccak STARK session on uploader key {} ({}) from nonce {}",
                            short(job),
                            guard.index,
                            guard.signer.address(),
                            guard.next.unwrap_or_default()
                        );
                        return Ok(Lease {
                            guard,
                            _permit: permit,
                        });
                    }
                    Err(e) => {
                        tracing::warn!(
                            "Keccak STARK: uploader key {} ({}) is not ready ({e:#}); trying \
                             another",
                            guard.index,
                            guard.signer.address()
                        );
                        last_err = format!("{e:#}");
                        guard.next = None;
                        guard.cool_until = Some(Instant::now() + Duration::from_secs(60));
                    }
                }
            }
            drop(permit);
            if tried > 0 && started.elapsed() > self.policy.settle_timeout * 2 {
                return Err(UploadStop::NoKey(last_err).into());
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    /// The key whose recorded, not yet settled transactions include one of session `sid`'s
    /// (whichever job of its claim recorded them).
    fn key_with_records_of(&self, sid: B256) -> Option<usize> {
        let r = self.records.lock().unwrap_or_else(|p| p.into_inner());
        let key = r.values().find(|rec| rec.session_id == sid)?.key;
        self.addrs.iter().position(|a| *a == key)
    }

    /// Bring a key's nonces level with the chain: settle every recorded or unknown pending nonce
    /// at or above the mined count (see the module docs).
    async fn settle(&self, st: &mut KeyState) -> Result<()> {
        let addr = st.signer.address();
        let mined = self.count(addr, false).await?;
        let recs: Vec<TxRecord> = {
            let mut r = self.records.lock().unwrap_or_else(|p| p.into_inner());
            // Consumed nonces need nothing more.
            r.retain(|(k, n), _| *k != addr || *n >= mined);
            r.range((addr, mined)..=(addr, u64::MAX))
                .map(|(_, v)| v.clone())
                .collect()
        };
        let top = recs
            .last()
            .map_or(mined, |r| r.nonce + 1)
            .max(st.next.unwrap_or(mined))
            .max(mined);
        for n in mined..top {
            let rec = recs.iter().find(|r| r.nonce == n);
            // Below the next nonce this process left, with no record: this process saw it
            // consumed (its record is forgotten once mined or taken), whatever a count read from
            // a replica behind the chain says. The next nonce is the later of the two.
            if rec.is_none() && st.next.is_some_and(|k| n < k) {
                continue;
            }
            if self.count(addr, false).await? > n {
                continue;
            }
            match rec {
                Some(r) => self.settle_record(st, r).await?,
                None => self.settle_gap(st, n).await?,
            }
        }
        st.next = Some(top.max(self.count(addr, false).await?));
        st.replace = None;
        Ok(())
    }

    async fn settle_record(&self, st: &mut KeyState, r: &TxRecord) -> Result<()> {
        let env = r.envelope()?;
        let (tip, max_fee) = r.fees()?;
        let key = st.signer.address();
        let est = est_da(env.input().len());
        // Whether the recorded bytes may go again, and until when (chain time).
        let (rebroadcast, exit_at) = match r.kind {
            TxKind::Final => {
                let v = (self.probe)(r.job_id).await.with_context(|| {
                    format!(
                        "reading {}'s lock before settling its final chunk",
                        short(r.job_id)
                    )
                })?;
                let exit = rules::exit_point(v.cutoff, self.policy.release_margin_secs);
                let margin = rules::final_chunk_margin(
                    self.policy.final_chunk_margin_secs,
                    self.latency_p95(),
                );
                (
                    v.ours && !v.clock_stopped && chain_now().saturating_add(margin) <= exit,
                    Some(exit.saturating_sub(2 * rules::BLOCK_SECS)),
                )
            }
            // A session the lock no longer needs is not paid for again: a self-transfer frees
            // its nonce (an unreadable lock counts as ours: the bytes go again).
            TxKind::Open | TxKind::Chunk => {
                let ours = (self.probe)(r.job_id).await.map_or(true, |v| v.ours);
                (
                    ours && !matches!(self.backlog().await.would_filter(est), Some(true)),
                    None,
                )
            }
            TxKind::Fill => (true, None),
        };
        let fill_opts = |what: String, floor: (u128, u128)| DriveOpts {
            kind: TxKind::Fill,
            job: r.job_id,
            what,
            mask: 0,
            sid: B256::ZERO,
            floor: Some(floor),
            prebuilt: None,
            exit_at: None,
            give_up: Some(Instant::now() + self.policy.settle_timeout),
            est: 0,
            resplit: false,
            cap: self.policy.tip_cap_wei,
            exit_point: None,
            remaining: 1,
        };
        let drove = if rebroadcast {
            tracing::info!(
                "{}: Keccak STARK: broadcasting the recorded {} at nonce {} of uploader {key} \
                 again",
                short(r.job_id),
                r.what,
                r.nonce
            );
            let payload = Payload {
                to: env.to().unwrap_or(key),
                value: env.value(),
                input: env.input().clone(),
                gas: env.gas_limit(),
            };
            let opts = DriveOpts {
                kind: r.kind,
                job: r.job_id,
                what: r.what.clone(),
                mask: r.mask,
                sid: r.session_id,
                floor: None,
                prebuilt: Some(r.raw.clone()),
                exit_at,
                give_up: Some(Instant::now() + self.policy.settle_timeout),
                est,
                resplit: false,
                cap: if r.kind == TxKind::Final {
                    rules::below_cap(self.policy.tip_cap_wei, rules::FINAL_RESERVED_RUNGS)
                } else {
                    self.policy.tip_cap_wei
                },
                exit_point: None,
                remaining: 1,
            };
            match self.drive(st, r.nonce, &payload, &opts).await? {
                // A final chunk still out at its point is displaced, never left to land late.
                Drove::Stopped { tip, max_fee } if r.kind == TxKind::Final => {
                    tracing::warn!(
                        "{}: Keccak STARK: the recorded final chunk at nonce {} is still pending \
                         at its point: displacing it with a self-transfer",
                        short(r.job_id),
                        r.nonce
                    );
                    let o = fill_opts(
                        format!("self-transfer displacing the final chunk at {}", r.nonce),
                        (tip, max_fee),
                    );
                    self.drive(st, r.nonce, &Payload::fill(key), &o).await?
                }
                d => d,
            }
        } else {
            tracing::warn!(
                "{}: Keccak STARK: the recorded {} at nonce {} of uploader {key} may not go \
                 again (lock, clock, margin or DA cap): filling its nonce with a self-transfer",
                short(r.job_id),
                r.what,
                r.nonce
            );
            let o = fill_opts(
                format!("self-transfer in place of the recorded {}", r.what),
                (tip, max_fee),
            );
            self.drive(st, r.nonce, &Payload::fill(key), &o).await?
        };
        match drove {
            Drove::Mined { .. } | Drove::Taken { .. } => Ok(()),
            _ => bail!("nonce {} of {key} is still pending", r.nonce),
        }
    }

    /// A nonce with no record: something unknown may be pending there. Wait for it, then fill it.
    async fn settle_gap(&self, st: &mut KeyState, n: u64) -> Result<()> {
        let key = st.signer.address();
        if self.count(key, true).await? > n {
            let until = Instant::now() + self.policy.settle_timeout.min(Duration::from_secs(120));
            while Instant::now() < until {
                if self.count(key, false).await? > n {
                    return Ok(());
                }
                tokio::time::sleep(self.policy.poll).await;
            }
        }
        tracing::warn!(
            "Keccak STARK: nonce {n} of uploader {key} has no record and is not consumed: \
             filling it with a self-transfer"
        );
        let opts = DriveOpts {
            kind: TxKind::Fill,
            job: B256::ZERO,
            what: format!("self-transfer filling nonce {n}"),
            mask: 0,
            sid: B256::ZERO,
            floor: None,
            prebuilt: None,
            exit_at: None,
            give_up: Some(Instant::now() + self.policy.settle_timeout),
            est: 0,
            resplit: false,
            cap: self.policy.tip_cap_wei,
            exit_point: None,
            remaining: 1,
        };
        match self.drive(st, n, &Payload::fill(key), &opts).await? {
            Drove::Mined { .. } | Drove::Taken { .. } => Ok(()),
            _ => bail!("nonce {n} of {key} is still pending"),
        }
    }

    /// Top the key up from the staked key when it is below the floor (see the module docs).
    async fn ensure_funded(&self, st: &KeyState) -> Result<()> {
        self.fund_key(st, Duration::from_secs(120)).await
    }

    /// One worst-case session's cost at `base_fee` and the fixed rung (wei).
    pub fn session_wei(&self, base_fee: u128) -> u128 {
        rules::cost_wei(
            rules::worst_case_session_gas(),
            rules::max_fee(
                base_fee,
                self.policy.fixed_tip_wei.max(self.policy.start_tip_wei),
            ),
        )
    }

    /// Top `st`'s key up to the top-up level when it is below the floor, from the staked key and
    /// only while none of the staked key's transactions (fulfils, releases) waits: waited for up to
    /// `wait`, after which a key holding one session's worth goes on unfunded.
    async fn fund_key(&self, st: &KeyState, wait: Duration) -> Result<()> {
        let key = st.signer.address();
        let base = self.base_fee().await;
        let floor = self.floor_wei(base);
        let one = self.session_wei(base);
        let mut have = self.balance_of(st.index as usize, key).await?;
        if have >= U256::from(floor) {
            return Ok(());
        }
        if self.policy.top_up_wei < floor {
            tracing::warn!(
                "Keccak STARK: twice a worst-case session ({floor} wei) is above \
                 pq_uploader_top_up_wei ({} wei) at the live fees: topping up to the floor",
                self.policy.top_up_wei
            );
        }
        // Only while none of the staked key's transactions waits; waited for without holding the
        // funding lock, so other keys' top-ups are not held behind this wait.
        let staked = self.client.address;
        let until = Instant::now() + wait;
        loop {
            if self.count(staked, true).await? <= self.count(staked, false).await? {
                let _one_at_a_time = self.funding.lock().await;
                // Another top-up may have been sent meanwhile: look again under the lock.
                have = self.balance_of(st.index as usize, key).await?;
                if have >= U256::from(floor) {
                    return Ok(());
                }
                if self.count(staked, true).await? <= self.count(staked, false).await? {
                    let target = self.policy.top_up_wei.max(floor);
                    let value = U256::from(target).saturating_sub(have);
                    top_up(&self.client, key, value).await?;
                    self.balance_of(st.index as usize, key).await?;
                    return Ok(());
                }
            }
            if Instant::now() >= until {
                if have >= U256::from(one) {
                    tracing::debug!(
                        "Keccak STARK: the staked key's transactions still wait; uploader {key} \
                         holds one session's worth ({have} wei), not topping it up now"
                    );
                    return Ok(());
                }
                bail!("the staked key's transactions still wait: not topping up {key} now");
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    }

    /// Key `i`'s balance, read now and remembered for the lease's order.
    async fn balance_of(&self, i: usize, key: Address) -> Result<U256> {
        let b = self
            .client
            .provider
            .get_balance(key)
            .await
            .context("uploader balance")?;
        if let Some(slot) = self
            .balances_seen
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(i)
        {
            *slot = Some(b);
        }
        Ok(b)
    }

    /// What the keys hold, as last read by [`Self::refresh_funding`].
    pub fn funding(&self) -> Option<Funding> {
        *self.funded.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Read every key's balance and, with `top_up`, top up each key below the floor that no
    /// session holds (a leased key is funded at its lease), without waiting on a busy staked key.
    /// The claim gate reads the result ([`Self::funding`]): no hash claim while no key holds one
    /// worst-case session.
    pub async fn refresh_funding(&self, top_up: bool) -> Result<Funding> {
        let base = self.base_fee().await;
        let floor = self.floor_wei(base);
        let session = self.session_wei(base);
        let mut ready = 0;
        let mut least = U256::MAX;
        for (i, a) in self.addrs.iter().enumerate() {
            let mut have = self.balance_of(i, *a).await?;
            if top_up && have < U256::from(floor) {
                if let Ok(guard) = self.keys[i].clone().try_lock_owned() {
                    match self.fund_key(&guard, Duration::ZERO).await {
                        Ok(()) => {
                            have = self.balance_of(i, *a).await?;
                        }
                        Err(e) => tracing::debug!(
                            "Keccak STARK: uploader key {i} ({a}) not topped up now: {e:#}"
                        ),
                    }
                }
            }
            if have >= U256::from(session) {
                ready += 1;
            }
            least = least.min(have);
        }
        let f = Funding {
            keys: self.addrs.len(),
            ready,
            session_wei: session,
            floor_wei: floor,
            least_wei: least.saturating_to(),
        };
        *self.funded.lock().unwrap_or_else(|p| p.into_inner()) = Some(f);
        Ok(f)
    }

    // ── one transaction ──────────────────────────────────────────────────────

    /// Send `p` at `nonce` until it is mined, its nonce is taken, or `o` says stop.
    async fn drive(
        &self,
        st: &mut KeyState,
        nonce: u64,
        p: &Payload,
        o: &DriveOpts,
    ) -> Result<Drove> {
        let key = st.signer.address();
        let mut ladder = TipLadder::new(
            self.policy.start_tip_wei,
            self.policy.fixed_tip_wei,
            o.cap,
            self.escalated(),
        );
        let (mut tip, mut max_fee, mut raw) = match &o.prebuilt {
            Some(pre) => {
                let env = <TxEnvelope as alloy::eips::eip2718::Decodable2718>::decode_2718(
                    &mut pre.as_ref(),
                )
                .context("decode the recorded transaction")?;
                (
                    env.max_priority_fee_per_gas().unwrap_or_default(),
                    env.max_fee_per_gas(),
                    pre.clone(),
                )
            }
            None => {
                let base = self.base_fee().await;
                let (t, m) =
                    rules::over_floor(ladder.tip(), rules::max_fee(base, ladder.tip()), o.floor);
                let raw = self.sign_and_record(st, nonce, p, t, m, o)?;
                (t, m, raw)
            }
        };
        ladder.raise_to(tip);
        let mut hashes = vec![keccak256(&raw)];
        let first = Instant::now();
        let mut floor_signal = false;
        let mut slack_fired = false;
        let mut bumps = 0u32;
        let mut resends = 0u32;
        let mut underpriced = 0u32;
        let mut taken_rounds = 0u32;
        let head0 = self.client.provider.get_block_number().await.unwrap_or(0);
        let mut watch = RungWatch::new(head0);
        let broadcast_head = head0;
        let mut last_head = head0;
        let mut idle_polls = 0u64;
        let mut send_now = true;
        tracing::info!(
            "{}: Keccak STARK {}: sending {} at nonce {nonce} ({} bytes, gas {}, tip {tip} wei, \
             max fee {max_fee} wei) from uploader {key}",
            short(o.job),
            o.what,
            hashes[0],
            raw.len(),
            p.gas
        );
        loop {
            let mut trigger: Option<TipTrigger> = None;
            if send_now {
                send_now = false;
                match self.broadcast(&raw).await {
                    Broadcast::Ok | Broadcast::NonceTooLow => {}
                    Broadcast::Underpriced(e) => {
                        underpriced += 1;
                        if underpriced > 40 {
                            bail!("{}: the node keeps refusing it as underpriced: {e}", o.what);
                        }
                        tracing::warn!(
                            "{}: Keccak STARK {}: refused as underpriced ({e}); raising its tip",
                            short(o.job),
                            o.what
                        );
                        trigger = Some(TipTrigger::Underpriced);
                    }
                    Broadcast::Funds(e) => {
                        bail!("{}: uploader {key} cannot pay for it: {e}", o.what)
                    }
                    Broadcast::Failed(e) => tracing::warn!(
                        "{}: Keccak STARK {}: the broadcast failed ({e}); watching its nonce",
                        short(o.job),
                        o.what
                    ),
                }
            }
            if trigger.is_none() {
                tokio::time::sleep(self.policy.poll).await;
                if o.give_up.is_some_and(|g| Instant::now() >= g)
                    || o.exit_at.is_some_and(|e| chain_now() >= e)
                {
                    if let Some(r) = self.receipt_of(&hashes).await {
                        return Ok(self.mined(
                            o,
                            key,
                            nonce,
                            r,
                            first,
                            bumps,
                            resends,
                            floor_signal,
                        ));
                    }
                    return Ok(Drove::Stopped { tip, max_fee });
                }
                // Little to look at between blocks: the head, and now and then whether the node
                // still holds it (the RPC budget is shared with the fulfils).
                let Ok(head) = self.client.provider.get_block_number().await else {
                    continue;
                };
                idle_polls += 1;
                if head <= last_head && !idle_polls.is_multiple_of(4) {
                    continue;
                }
                let new_block = head > last_head;
                last_head = last_head.max(head);
                if new_block {
                    if let Some(r) = self.receipt_of(&hashes).await {
                        return Ok(self.mined(
                            o,
                            key,
                            nonce,
                            r,
                            first,
                            bumps,
                            resends,
                            floor_signal,
                        ));
                    }
                    // Whether the DA cap filters it now: room in a block then says nothing of
                    // its tip, and a re-splittable chunk is replaced.
                    let since = head.saturating_sub(broadcast_head);
                    let filtered_now = o.est > crate::da::THROTTLE_TX_CAP_LOW
                        && (o.resplit && since >= 2 || watch_has_room_soon(&watch))
                        && self.backlog().await.would_filter(o.est) == Some(true);
                    for b in (watch.last() + 1)..=head.min(watch.last() + 6) {
                        let Some(seen) = self.block_seen(b, p.gas, tip, p.to).await else {
                            break;
                        };
                        if let Some(t) = watch.observe(&seen, p.gas, filtered_now) {
                            trigger = Some(t);
                            break;
                        }
                    }
                    if o.resplit && filtered_now && since >= 2 {
                        return Ok(Drove::Filtered { tip, max_fee });
                    }
                    if trigger.is_none() && !slack_fired {
                        if let Some(x) = o.exit_point {
                            if rules::slack_short(chain_now(), x, o.remaining, self.latency_p95()) {
                                slack_fired = true;
                                trigger = Some(TipTrigger::Slack);
                            }
                        }
                    }
                }
                // Every other block (and between blocks now and then): taken, or dropped?
                if !new_block || head % 2 == 0 {
                    let mined = self.count(key, false).await.unwrap_or(0);
                    if mined > nonce {
                        if let Some(r) = self.receipt_of(&hashes).await {
                            return Ok(self.mined(
                                o,
                                key,
                                nonce,
                                r,
                                first,
                                bumps,
                                resends,
                                floor_signal,
                            ));
                        }
                        // Ours, with a receipt the node shows shortly, or another transaction's:
                        // the latter once a second look still finds no receipt for any of ours.
                        taken_rounds += 1;
                        if taken_rounds >= rules::NONCE_TAKEN_ROUNDS {
                            tracing::info!(
                                "{}: Keccak STARK {}: nonce {nonce} of {key} was taken by \
                                 another transaction (the chain is at {mined})",
                                short(o.job),
                                o.what
                            );
                            self.forget_through(key, nonce);
                            return Ok(Drove::Taken { mined });
                        }
                    } else {
                        taken_rounds = 0;
                        if self.count(key, true).await.unwrap_or(u64::MAX) <= nonce {
                            // Dropped from the pool (or a node whose pending count never shows
                            // it): the same bytes again. Not a new rung: the ladder's blocks
                            // still count from this rung's broadcast, so its triggers still fire.
                            resends += 1;
                            tracing::warn!(
                                "{}: Keccak STARK {}: the node does not show nonce {nonce} \
                                 pending; sending it again",
                                short(o.job),
                                o.what
                            );
                            send_now = true;
                        }
                    }
                }
            }
            let Some(t) = trigger else {
                continue;
            };
            if t.is_floor_signal() {
                floor_signal = true;
            }
            let head = self.client.provider.get_block_number().await.unwrap_or(0);
            match ladder.escalate() {
                Some(next) => {
                    let base = self.base_fee().await;
                    let (t2, m2) =
                        rules::over_floor(next, rules::max_fee(base, next), Some((tip, max_fee)));
                    // A replacement the ladder's cap cannot outbid holds instead.
                    if t2 > ladder.cap() {
                        send_now = true;
                        watch = RungWatch::new(head);
                        continue;
                    }
                    tip = t2;
                    max_fee = m2;
                    ladder.raise_to(tip);
                    raw = self.sign_and_record(st, nonce, p, tip, max_fee, o)?;
                    hashes.push(keccak256(&raw));
                    bumps += 1;
                    tracing::warn!(
                        "{}: Keccak STARK {}: {t:?} at nonce {nonce}: replacing it at tip {tip} \
                         wei, max fee {max_fee} wei ({})",
                        short(o.job),
                        o.what,
                        hashes.last().unwrap()
                    );
                }
                None => {
                    if t == TipTrigger::Underpriced {
                        bail!(
                            "{}: refused as underpriced at the tip cap ({} wei)",
                            o.what,
                            ladder.cap()
                        );
                    }
                    tracing::warn!(
                        "{}: Keccak STARK {}: {t:?} at nonce {nonce}, at the tip cap: \
                         re-publishing",
                        short(o.job),
                        o.what
                    );
                }
            }
            send_now = true;
            watch = RungWatch::new(head);
        }
    }

    /// Recorded transactions of `key` up to `nonce` are consumed: nothing to settle there.
    fn forget_through(&self, key: Address, nonce: u64) {
        self.records
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|(k, n), _| *k != key || *n > nonce);
    }

    #[allow(clippy::too_many_arguments)]
    fn mined(
        &self,
        o: &DriveOpts,
        key: Address,
        nonce: u64,
        r: TransactionReceipt,
        first: Instant,
        bumps: u32,
        resends: u32,
        floor_signal: bool,
    ) -> Drove {
        let secs = first.elapsed().as_secs_f64();
        self.forget_through(key, nonce);
        tracing::info!(
            "{}: Keccak STARK {}: {} in block {} ({} gas, {secs:.1}s)",
            short(o.job),
            o.what,
            if r.status() { "mined" } else { "REVERTED" },
            r.block_number.unwrap_or_default(),
            r.gas_used,
        );
        if o.kind != TxKind::Fill {
            let mut s = self.stats.lock().unwrap_or_else(|p| p.into_inner());
            s.latencies.push_back(secs);
            while s.latencies.len() > rules::LATENCY_SAMPLES {
                s.latencies.pop_front();
            }
            if s.streak.note(floor_signal) {
                s.escalated_until = Some(Instant::now() + rules::TIP_FLOOR_ESCALATION);
                tracing::error!(
                    "PAGE: PQ-BG-TIP-FLOOR: two session transactions in a row needed a tip above \
                     the start ({} wei) to be included: every uploader key starts at the fixed \
                     rung ({} wei) for 24 h",
                    self.policy.start_tip_wei,
                    self.policy.fixed_tip_wei.max(self.policy.start_tip_wei)
                );
            }
        }
        Drove::Mined {
            receipt: Box::new(r),
            secs,
            bumps,
            resends,
        }
    }

    fn sign_and_record(
        &self,
        st: &KeyState,
        nonce: u64,
        p: &Payload,
        tip: u128,
        max_fee: u128,
        o: &DriveOpts,
    ) -> Result<Bytes> {
        let mut tx = TxEip1559 {
            chain_id: self.client.chain_id,
            nonce,
            gas_limit: p.gas,
            max_fee_per_gas: max_fee,
            max_priority_fee_per_gas: tip,
            to: To::Call(p.to),
            value: p.value,
            access_list: Default::default(),
            input: p.input.clone(),
        };
        let sig = st
            .signer
            .sign_transaction_sync(&mut tx)
            .context("signing")?;
        let raw: Bytes = TxEnvelope::from(tx.into_signed(sig)).encoded_2718().into();
        let rec = TxRecord {
            job_id: o.job,
            key: st.signer.address(),
            nonce,
            kind: o.kind,
            what: o.what.clone(),
            mask: o.mask,
            session_id: o.sid,
            raw: raw.clone(),
        };
        // Written (fsynced) before the broadcast: a restart finds it and never signs another
        // session payload at this nonce.
        if let Some(root) = &self.root {
            record::write(root, &rec)?;
        }
        self.records
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert((rec.key, nonce), rec);
        Ok(raw)
    }

    /// `eth_sendRawTransaction`, retried on transport errors.
    async fn broadcast(&self, raw: &[u8]) -> Broadcast {
        let mut tries = 0;
        loop {
            match self.client.provider.send_raw_transaction(raw).await {
                Ok(_) => return Broadcast::Ok,
                Err(e) => {
                    let text = e.to_string();
                    let t = text.to_ascii_lowercase();
                    if t.contains("already known") || t.contains("known transaction") {
                        return Broadcast::Ok;
                    }
                    if t.contains("nonce too low") {
                        return Broadcast::NonceTooLow;
                    }
                    if t.contains("underpriced")
                        || t.contains("fee too low")
                        || t.contains("tip too low")
                        || t.contains("max fee per gas less than block base fee")
                    {
                        return Broadcast::Underpriced(text);
                    }
                    if t.contains("insufficient funds") {
                        return Broadcast::Funds(text);
                    }
                    tries += 1;
                    if tries >= 3 {
                        return Broadcast::Failed(text);
                    }
                    tokio::time::sleep(Duration::from_secs(2 * tries)).await;
                }
            }
        }
    }

    async fn receipt_of(&self, hashes: &[B256]) -> Option<TransactionReceipt> {
        for h in hashes.iter().rev() {
            if let Ok(Some(r)) = self.client.provider.get_transaction_receipt(*h).await {
                return Some(r);
            }
        }
        None
    }

    /// Block `n` as trigger (i)/(ii) need it: its gas, and for a block without room for `gas`,
    /// whether it included a higher tip than `tip` or another sender's transaction at it.
    async fn block_seen(
        &self,
        n: u64,
        gas: u64,
        tip: u128,
        registry: Address,
    ) -> Option<BlockSeen> {
        let b = self
            .client
            .provider
            .get_block_by_number(BlockNumberOrTag::Number(n))
            .await
            .ok()
            .flatten()?;
        let mut seen = BlockSeen {
            number: n,
            gas_used: b.header.gas_used,
            gas_limit: b.header.gas_limit,
            outbid: false,
        };
        if !seen.has_room(gas) {
            let base = u128::from(b.header.base_fee_per_gas.unwrap_or(0));
            if let Ok(Some(full)) = self
                .client
                .provider
                .get_block_by_number(BlockNumberOrTag::Number(n))
                .full()
                .await
            {
                seen.outbid = full.transactions.txns().any(|t| {
                    let paid = t.effective_tip_per_gas(base as u64).unwrap_or(0);
                    paid > tip || (paid == tip && t.to() != Some(registry))
                });
            }
        }
        Some(seen)
    }

    /// A block to read at that is at least `b` (App. E.2 *Pinned reads*): the head, once a
    /// replica's head has reached `b`.
    async fn head_at_least(&self, b: u64) -> Result<u64> {
        for _ in 0..10 {
            let head = self
                .client
                .provider
                .get_block_number()
                .await
                .context("block number")?;
            if head >= b {
                return Ok(head);
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        bail!("the RPC's head stays below block {b} (a lagging replica)")
    }

    async fn count(&self, a: Address, pending: bool) -> Result<u64> {
        let q = self.client.provider.get_transaction_count(a);
        let q = if pending { q.pending() } else { q.latest() };
        q.await.with_context(|| format!("transaction count of {a}"))
    }

    async fn base_fee(&self) -> u128 {
        match self
            .client
            .provider
            .get_block_by_number(BlockNumberOrTag::Latest)
            .await
        {
            Ok(Some(b)) => {
                crate::client::note_chain_time(b.header.timestamp);
                u128::from(b.header.base_fee_per_gas.unwrap_or(0))
            }
            _ => self.client.last_max_fee() / 2,
        }
    }

    /// A backlog reading at most a few seconds old.
    async fn backlog(&self) -> Backlog {
        {
            let r = self.reading.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((at, b)) = *r {
                if at.elapsed() < Duration::from_secs(5) {
                    return b;
                }
            }
        }
        let b = self.policy.backlog.read(&self.client).await.backlog;
        *self.reading.lock().unwrap_or_else(|p| p.into_inner()) = Some((Instant::now(), b));
        b
    }

    /// The lock, which must be ours, with its clock running (waited out in place for a while).
    async fn lock_running(&self, job: B256) -> Result<LockView> {
        let started = Instant::now();
        loop {
            let mut last = String::new();
            let mut view = None;
            for i in 0..3 {
                match (self.probe)(job).await {
                    Ok(v) => {
                        view = Some(v);
                        break;
                    }
                    Err(e) => {
                        last = format!("{e:#}");
                        if i < 2 {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                    }
                }
            }
            let Some(v) = view else {
                return Err(
                    UploadStop::Unreadable(format!("{}'s lock: {last}", short(job))).into(),
                );
            };
            if !v.ours {
                return Err(UploadStop::LockLost.into());
            }
            if !v.clock_stopped {
                return Ok(v);
            }
            if started.elapsed() >= self.policy.clock_wait {
                return Err(UploadStop::ClockStopped.into());
            }
            tracing::info!(
                "{}: Keccak STARK: the job's clock is held (a pause or a disabled adapter): no \
                 session transaction until the hold lifts",
                short(job)
            );
            tokio::time::sleep(Duration::from_secs(rules::BLOCK_SECS)).await;
        }
    }

    async fn retry_read<T, F, Fut>(&self, what: &str, f: F) -> Result<T>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        let mut last = String::new();
        for i in 0..5 {
            match f().await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    last = format!("{e:#}");
                    tokio::time::sleep(Duration::from_secs(2 * (i + 1))).await;
                }
            }
        }
        Err(UploadStop::Unreadable(format!("{what}: {last}")).into())
    }

    fn disagree(&self, why: String) -> anyhow::Error {
        tracing::error!(
            "PAGE: PQ-VERIFIER-DISAGREEMENT: {why}; stop claiming the Keccak STARK ids on this \
             registry until it is understood"
        );
        UploadStop::Disagreement(why).into()
    }

    /// `eth_call` of `data` to Facts from `from` with `gas`: `Err(revert data)` on a revert; an
    /// RPC failure says nothing about the seal (the send's receipt decides).
    async fn simulate(
        &self,
        from: Address,
        facts: Address,
        data: &[u8],
        gas: u64,
    ) -> std::result::Result<(), Vec<u8>> {
        let tx = TransactionRequest::default()
            .from(from)
            .to(facts)
            .input(Bytes::from(data.to_vec()).into())
            .gas_limit(gas);
        match self.client.provider.call(tx).await {
            Ok(_) => Ok(()),
            Err(e) => match e.as_error_resp().and_then(|r| r.as_revert_data()) {
                Some(rd) => Err(rd.to_vec()),
                None => {
                    tracing::warn!(
                        "simulating a session transaction failed without a revert ({e})"
                    );
                    Ok(())
                }
            },
        }
    }

    /// Re-run a revert by `eth_call` at 16M gas at the first of `blocks` that answers: `Ok` if it
    /// succeeds there (a gas event), else the revert data.
    async fn rerun(
        &self,
        from: Address,
        facts: Address,
        data: &[u8],
        blocks: &[u64],
    ) -> std::result::Result<(), Vec<u8>> {
        let tx = TransactionRequest::default()
            .from(from)
            .to(facts)
            .input(Bytes::from(data.to_vec()).into())
            .gas_limit(MAX_TX_GAS);
        for &at in blocks {
            match self.client.provider.call(tx.clone()).block(at.into()).await {
                Ok(_) => return Ok(()),
                Err(e) => {
                    if let Some(rd) = e.as_error_resp().and_then(|r| r.as_revert_data()) {
                        return Err(rd.to_vec());
                    }
                }
            }
        }
        Err(Vec::new())
    }

    /// A simulated revert: re-run at 16M gas at the pinned block (App. E.2 *Errors*).
    #[allow(clippy::too_many_arguments)]
    async fn classify_revert(
        &self,
        job: B256,
        what: &str,
        facts: Address,
        from: Address,
        p: &Payload,
        pinned: u64,
        data: Vec<u8>,
    ) -> Result<Reverted> {
        if is_unknown_session(&data) {
            return Ok(Reverted::UnknownSession);
        }
        let at = self.head_at_least(pinned).await?;
        match self.rerun(from, facts, &p.input, &[at]).await {
            Ok(()) => {
                let next = (p.gas + p.gas / 4).min(MAX_TX_GAS);
                if next == p.gas {
                    return Err(
                        self.disagree(format!("the simulation of {what} reverts at the gas cap"))
                    );
                }
                tracing::warn!(
                    "{}: the simulation of {what} ran out of gas at {}; using {next}",
                    short(job),
                    p.gas
                );
                Ok(Reverted::Gas(next))
            }
            Err(d) if is_unknown_session(&d) => Ok(Reverted::UnknownSession),
            Err(d) => Err(self.disagree(format!(
                "the simulation of {what} reverts with {} (and {} at 16M gas)",
                facts_revert_name(&data),
                facts_revert_name(&d)
            ))),
        }
    }
}

/// Whether the next block with room for it would make trigger (i): only then does the DA reading
/// matter to the room rule.
fn watch_has_room_soon(w: &RungWatch) -> bool {
    w.room() + 1 >= rules::ROOM_BLOCKS
}

enum Reverted {
    Gas(u64),
    UnknownSession,
}

/// The staked key sends `value` wei to `to` through its nonce allocator (the uploader's
/// `FundUploader`). Returns the transfer's hash.
pub async fn top_up(client: &ChainClient, to: Address, value: U256) -> Result<B256> {
    let nonce = client.reserve_nonce().await?;
    let (base_tip, base_max_fee) = client.base_fees().await;
    let tip = base_tip.max(crate::client::MIN_PRIORITY_FEE_WEI);
    let max_fee = base_max_fee.max(tip.saturating_mul(2));
    let tx = TransactionRequest::default()
        .to(to)
        .value(value)
        .nonce(nonce)
        .gas_limit(21_000)
        .max_priority_fee_per_gas(tip)
        .max_fee_per_gas(max_fee);
    let sent = {
        let _guard = client.tx_lock.lock().await;
        client.provider.send_transaction(tx).await
    };
    let pending = match sent {
        Ok(p) => p,
        Err(e) => {
            client.abort_nonce(nonce);
            bail!("funding the uploader {to}: the send was refused: {e:#}");
        }
    };
    let hash = *pending.tx_hash();
    client.note_broadcast_fee(nonce, tip, max_fee, base_max_fee);
    tracing::info!("Keccak STARK: topping up the session uploader {to} with {value} wei ({hash})");
    match client
        .await_own_receipt(hash, Duration::from_secs(180))
        .await
    {
        Some(r) if r.status() => {
            client.commit_nonce(nonce);
            Ok(hash)
        }
        Some(_) => {
            client.commit_nonce(nonce);
            bail!("funding the uploader {to}: the transfer {hash} reverted")
        }
        None => {
            client.settle_nonce(nonce, None).await;
            bail!("funding the uploader {to}: no receipt for {hash} in 180 s")
        }
    }
}

/// The pool against a stand-in node (a loopback JSON-RPC stub): one account nonce per sender,
/// transactions mined the moment they arrive unless their tip is under the sequencer's floor (then
/// pooled until a replacement clears it), a nonce another transaction takes the moment one of ours
/// arrives at it, and replicas whose counts lag the chain; and the Facts registry as the uploader
/// sees it, from the mined `openSession` and `verifyQueries` calls. These drive the nonce rules a
/// replica behind the chain tests: the next nonce kept between uploads, a transaction sent again at
/// the chain's next nonce when its nonce is taken, and a resend of the same bytes that does not hold
/// back the tip ladder.
#[cfg(test)]
mod stub_chain_tests {
    use super::*;
    use alloy::consensus::transaction::SignerRecoverable;
    use alloy::eips::eip2718::Decodable2718;
    use serde_json::{json, Value};
    use std::collections::{BTreeSet, HashSet};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const CHAIN_ID: u64 = 743111;
    const FACTS: Address = Address::repeat_byte(0xFA);
    /// Milliseconds a block lasts.
    const BLOCK_MS: u128 = 200;

    #[derive(Default)]
    struct Chain {
        /// The chain's count per sender.
        counts: HashMap<Address, u64>,
        /// Mined transactions: hash -> (block, sender, nonce).
        receipts: HashMap<B256, (u64, Address, u64)>,
        /// Pooled, unmined: (sender, nonce) -> (hash, tip).
        pooled: HashMap<(Address, u64), (B256, u128)>,
        /// Every transaction sent: (sender, nonce, hash, tip, input).
        sent: Vec<(Address, u64, B256, u128, Bytes)>,
        /// Facts: session -> (claim, done mask); claim -> fact block.
        sessions: HashMap<B256, (B256, u64)>,
        facts: HashMap<B256, u64>,
        /// Pending counts are this far behind the chain and never show what is pooled.
        pending_lag: u64,
        /// Latest counts are this far behind the chain (a replica behind it).
        latest_lag: u64,
        /// Tips under this stay pooled.
        min_tip: u128,
        /// Nonces another transaction takes the moment one of ours arrives at them.
        steal: BTreeSet<(Address, u64)>,
    }

    struct Stub {
        started: Instant,
        chain: Mutex<Chain>,
    }

    impl Stub {
        fn head(&self) -> u64 {
            100 + (self.started.elapsed().as_millis() / BLOCK_MS) as u64
        }

        fn chain(&self) -> std::sync::MutexGuard<'_, Chain> {
            self.chain.lock().unwrap()
        }
    }

    fn reply(id: &Value, result: Value) -> Value {
        json!({ "jsonrpc": "2.0", "id": id, "result": result })
    }
    fn error(id: &Value, message: &str) -> Value {
        json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": message } })
    }
    fn hex(v: u64) -> Value {
        json!(format!("0x{v:x}"))
    }
    fn zeros(n: usize) -> Value {
        json!(format!("0x{}", "00".repeat(n)))
    }

    fn block(number: u64) -> Value {
        json!({
            "hash": format!("{:#x}", B256::from(U256::from(number))), "parentHash": zeros(32),
            "sha3Uncles": zeros(32), "miner": zeros(20), "stateRoot": zeros(32),
            "transactionsRoot": zeros(32), "receiptsRoot": zeros(32), "logsBloom": zeros(256),
            "difficulty": "0x0", "number": hex(number), "gasLimit": hex(30_000_000),
            "gasUsed": "0x0", "timestamp": hex(1_700_000_000 + number), "extraData": "0x",
            "mixHash": zeros(32), "nonce": zeros(8), "baseFeePerGas": hex(1_000),
            "transactions": [], "uncles": []
        })
    }

    /// Apply a mined transaction's Facts call.
    fn facts_effect(c: &mut Chain, input: &[u8], at: u64) {
        if let Ok(call) = IRiscZeroStarkFacts::openSessionCall::abi_decode(input) {
            let sid = keccak256(&call.fp);
            let claim = B256::from_slice(&call.fp[..32]);
            c.sessions.entry(sid).or_insert((claim, 0));
        } else if let Ok(call) = IRiscZeroStarkFacts::verifyQueriesCall::abi_decode(input) {
            if let Some((claim, done)) = c.sessions.get_mut(&call.sessionId) {
                *done |= call.queryMask;
                if *done == ALL_QUERIES {
                    let claim = *claim;
                    c.facts.entry(claim).or_insert(at);
                }
            }
        }
    }

    fn handle(req: &Value, stub: &Stub) -> Value {
        let id = &req["id"];
        let params = &req["params"];
        let head = stub.head();
        match req["method"].as_str().unwrap_or_default() {
            "eth_chainId" => reply(id, hex(CHAIN_ID)),
            "eth_blockNumber" => reply(id, hex(head)),
            "eth_gasPrice" | "eth_maxPriorityFeePerGas" => reply(id, json!("0x3e8")),
            "eth_getBalance" => reply(id, json!("0xde0b6b3a7640000")),
            "eth_getBlockByNumber" => {
                let n = match params[0].as_str().unwrap_or("latest") {
                    "latest" | "pending" | "safe" | "finalized" => head,
                    n => u64::from_str_radix(n.trim_start_matches("0x"), 16).unwrap_or(head),
                };
                reply(id, block(n.min(head)))
            }
            "eth_getTransactionCount" => {
                let who: Address = params[0].as_str().unwrap_or_default().parse().unwrap();
                let c = stub.chain();
                let count = c.counts.get(&who).copied().unwrap_or(0);
                let shown = match params[1].as_str().unwrap_or("latest") {
                    "pending" => count.saturating_sub(c.pending_lag),
                    _ => count.saturating_sub(c.latest_lag),
                };
                reply(id, hex(shown))
            }
            "eth_call" => {
                let input: Bytes = params[0]["input"]
                    .as_str()
                    .or_else(|| params[0]["data"].as_str())
                    .unwrap_or("0x")
                    .parse()
                    .unwrap_or_default();
                let c = stub.chain();
                if let Ok(q) = IRiscZeroStarkFacts::verifiedAtCall::abi_decode(&input) {
                    let at = c.facts.get(&q.claimDigest).copied().unwrap_or(0);
                    let out =
                        IRiscZeroStarkFacts::verifiedAtCall::abi_encode_returns(&U256::from(at));
                    return reply(id, json!(format!("0x{}", alloy::hex::encode(out))));
                }
                if let Ok(q) = IRiscZeroStarkFacts::sessionCall::abi_decode(&input) {
                    let (blob, done, claim) = match c.sessions.get(&q.sessionId) {
                        Some((claim, done)) => (Address::repeat_byte(0xB1), *done, *claim),
                        None => (Address::ZERO, 0, B256::ZERO),
                    };
                    let out = IRiscZeroStarkFacts::sessionCall::abi_encode_returns(
                        &IRiscZeroStarkFacts::sessionReturn {
                            blob,
                            doneMask: U256::from(done),
                            claimDigest: claim,
                        },
                    );
                    return reply(id, json!(format!("0x{}", alloy::hex::encode(out))));
                }
                // A simulated session call succeeds.
                reply(id, json!("0x"))
            }
            "eth_sendRawTransaction" => {
                let raw: Bytes = params[0].as_str().unwrap_or_default().parse().unwrap();
                let tx = TxEnvelope::decode_2718(&mut raw.as_ref()).unwrap();
                let from = tx.recover_signer().unwrap();
                let (nonce, tip) = (tx.nonce(), tx.max_priority_fee_per_gas().unwrap_or(0));
                let hash = keccak256(&raw);
                let mut c = stub.chain();
                c.sent.push((from, nonce, hash, tip, tx.input().clone()));
                let count = c.counts.get(&from).copied().unwrap_or(0);
                if nonce < count {
                    return error(id, "nonce too low");
                }
                if nonce > count {
                    return error(id, "nonce too high");
                }
                if c.steal.remove(&(from, nonce)) {
                    // Pooled, but another transaction takes the nonce: no receipt for ours, ever.
                    *c.counts.entry(from).or_default() += 1;
                    return reply(id, json!(format!("{hash:#x}")));
                }
                if let Some((h, t)) = c.pooled.get(&(from, nonce)).copied() {
                    if h == hash {
                        return error(id, "already known");
                    }
                    if tip < t + t / 10 {
                        return error(id, "replacement transaction underpriced");
                    }
                }
                if tip < c.min_tip {
                    c.pooled.insert((from, nonce), (hash, tip));
                    return reply(id, json!(format!("{hash:#x}")));
                }
                c.pooled.remove(&(from, nonce));
                *c.counts.entry(from).or_default() += 1;
                c.receipts.insert(hash, (head, from, nonce));
                facts_effect(&mut c, tx.input(), head);
                reply(id, json!(format!("{hash:#x}")))
            }
            "eth_getTransactionReceipt" => {
                let asked: B256 = params[0].as_str().unwrap_or_default().parse().unwrap();
                match stub.chain().receipts.get(&asked).copied() {
                    Some((at, from, _)) => reply(
                        id,
                        json!({
                            "transactionHash": format!("{asked:#x}"), "transactionIndex": "0x0",
                            "blockHash": format!("{:#x}", B256::from(U256::from(at))),
                            "blockNumber": hex(at), "from": format!("{from:#x}"),
                            "to": format!("{FACTS:#x}"), "cumulativeGasUsed": hex(100_000),
                            "gasUsed": hex(100_000), "effectiveGasPrice": hex(1_000_000),
                            "contractAddress": null, "logs": [], "logsBloom": zeros(256),
                            "type": "0x2", "status": "0x1"
                        }),
                    ),
                    None => reply(id, Value::Null),
                }
            }
            _ => error(id, "method not served by the stub"),
        }
    }

    async fn serve(stub: Arc<Stub>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let stub = stub.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    loop {
                        let mut chunk = [0u8; 65536];
                        let n = match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                        let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                            continue;
                        };
                        let hdr = String::from_utf8_lossy(&buf[..end]).to_lowercase();
                        let len: usize = hdr
                            .split("content-length:")
                            .nth(1)
                            .and_then(|s| s.split("\r\n").next())
                            .and_then(|s| s.trim().parse().ok())
                            .unwrap_or(0);
                        if buf.len() < end + 4 + len {
                            continue;
                        }
                        let body: Value =
                            serde_json::from_slice(&buf[end + 4..end + 4 + len]).unwrap();
                        let resp = match &body {
                            Value::Array(reqs) => {
                                Value::Array(reqs.iter().map(|r| handle(r, &stub)).collect())
                            }
                            r => handle(r, &stub),
                        };
                        let out = serde_json::to_vec(&resp).unwrap();
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                             Content-Length: {}\r\n\r\n",
                            out.len()
                        );
                        if sock.write_all(head.as_bytes()).await.is_err()
                            || sock.write_all(&out).await.is_err()
                        {
                            return;
                        }
                        buf.drain(..end + 4 + len);
                    }
                });
            }
        });
        url
    }

    struct World {
        stub: Arc<Stub>,
        pool: UploaderPool,
        key: Address,
    }

    /// The stub, its chain set up by `setup` (given the pool's first key), and a one-key pool.
    async fn world(setup: impl FnOnce(&mut Chain, Address)) -> World {
        let stub = Arc::new(Stub {
            started: Instant::now(),
            chain: Mutex::new(Chain::default()),
        });
        let url = serve(stub.clone()).await;
        let fmt = |b: u8| format!("{:#x}", Address::repeat_byte(b));
        let mut config = zkminer_config::ZkMinerConfig::default();
        config.chain.rpc_url = url;
        config.chain.chain_id = CHAIN_ID;
        config.chain.max_requests_per_sec = Some(500);
        config.contracts.hemi_prove = fmt(0xCC);
        config.contracts.hemi_prove_staking = fmt(0xBB);
        config.contracts.hemi_prove_registry = fmt(0xDD);
        config.contracts.hemi_token = fmt(0xAA);
        let operator = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x22)).unwrap();
        let client = ChainClient::new(&config, operator).await.unwrap();
        let policy = UploadPolicy {
            keys: 1,
            start_tip_wei: 1_000_000,
            fixed_tip_wei: 10_000_000,
            tip_cap_wei: 1_000_000_000,
            floor_wei: 0,
            top_up_wei: 1,
            final_chunk_margin_secs: 0,
            release_margin_secs: 0,
            fulfil_floor_secs: 30,
            backlog: BacklogSource::Fixed(crate::da::BacklogReading::fixed(
                Backlog::Known(0),
                Some(0),
            )),
            settle_timeout: Duration::from_secs(20),
            poll: Duration::from_millis(50),
            clock_wait: Duration::from_secs(5),
            filtered_page_after: Duration::from_secs(10),
        };
        let probe: LockProbe = Arc::new(|_| {
            Box::pin(async {
                Ok(LockView {
                    ours: true,
                    clock_stopped: false,
                    cutoff: chain_now() + 3_600,
                    block: 0,
                })
            })
        });
        let pool = UploaderPool::new(&client, policy, None, probe).unwrap();
        let key = pool.addresses()[0];
        setup(&mut stub.chain(), key);
        World { stub, pool, key }
    }

    /// An unbound session for claim `keccak256(seed)` (8 + 8 queries, then query 16 alone).
    fn session(seed: &str) -> Session {
        let claim = keccak256(seed.as_bytes());
        let mut fixed = claim.to_vec();
        fixed.resize(FIXED_LEN, 0x5A);
        let lo: u64 = (0..8).fold(0, |m, q| m | 1 << q);
        let hi: u64 = (8..16).fold(0, |m, q| m | 1 << q);
        Session {
            job_id: keccak256([seed.as_bytes(), b"job"].concat()),
            facts: FACTS,
            claim,
            fixed,
            chunks: vec![
                (lo, vec![1; 3_000]),
                (hi, vec![2; 3_000]),
                (1 << 16, vec![3; 400]),
            ],
            withheld_last: true,
            positions: [0; 17],
            rechunk: None,
        }
    }

    /// No nonce of `key` was sent two different payloads (fee bumps re-sign the same one; a
    /// self-transfer may displace a pooled final chunk).
    fn one_payload_per_nonce(c: &Chain, key: Address) {
        let mut seen: HashMap<u64, HashSet<Bytes>> = HashMap::new();
        for (from, nonce, _, _, input) in &c.sent {
            if *from == key {
                seen.entry(*nonce).or_default().insert(input.clone());
            }
        }
        for (n, payloads) in seen {
            assert_eq!(
                payloads.len(),
                1,
                "nonce {n} carried {} payloads",
                payloads.len()
            );
        }
    }

    /// The pending count of a replica behind the chain is one low and never shows what is pooled,
    /// and that nonce is already used by a transaction the uploader never sent (#82's case). A key's
    /// first lease reads the chain's mined count, so nothing goes at the used nonce; and the next
    /// upload of the process starts past the last nonce used even when a replica's latest count is
    /// behind it: the later of the two.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_count_read_behind_the_chain_never_reuses_a_nonce() {
        const USED: u64 = 6;
        let w = world(|c, key| {
            c.counts.insert(key, USED + 1);
            c.pending_lag = 1;
        })
        .await;
        let started = Instant::now();
        let up = w.pool.upload(&session("behind")).await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(30));
        assert_eq!(
            up.txs.iter().map(|t| t.nonce).collect::<Vec<_>>(),
            vec![USED + 1, USED + 2, USED + 3, USED + 4]
        );
        assert!(up.fact_block > 0);
        assert!(
            w.stub.chain().sent.iter().all(|(_, n, ..)| *n > USED),
            "nothing at the used nonce"
        );
        // A replica now three behind the chain: the next upload starts at the nonce this process
        // left, not at the replica's count, and sends nothing below it (no self-transfer either).
        let next = USED + 5;
        w.stub.chain().latest_lag = 3;
        let sent_before = w.stub.chain().sent.len();
        let up = w.pool.upload(&session("behind-2")).await.unwrap();
        assert_eq!(up.txs[0].nonce, next, "{:?}", up.txs);
        assert!(w.stub.chain().sent[sent_before..]
            .iter()
            .all(|(_, n, ..)| *n >= next));
        one_payload_per_nonce(&w.stub.chain(), w.key);
    }

    /// The nonce a transaction is sent at is taken by another one (no receipt for ours ever comes):
    /// after two looks it goes again at the chain's next nonce, reached through the key's settling,
    /// never as another payload at a recorded nonce; three times running at most.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_taken_nonce_is_sent_again_at_the_chains_next() {
        let w = world(|c, key| {
            c.counts.insert(key, 7);
            c.steal.insert((key, 7));
        })
        .await;
        let started = Instant::now();
        let up = w.pool.upload(&session("taken")).await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(30));
        assert_eq!(up.txs[0].what, "openSession");
        assert_eq!(up.txs[0].nonce, 8, "{:?}", up.txs);
        assert_eq!(up.txs.len(), 4);
        {
            let c = w.stub.chain();
            let opens = c
                .sent
                .iter()
                .filter(|(_, _, h, ..)| c.receipts.contains_key(h))
                .filter(|(.., input)| {
                    IRiscZeroStarkFacts::openSessionCall::abi_decode(input).is_ok()
                })
                .count();
            assert_eq!(opens, 1, "one opening mined");
            one_payload_per_nonce(&c, w.key);
        }

        // Taken four times running: the session gives up.
        let w = world(|c, key| {
            c.counts.insert(key, 7);
            for n in 7..11 {
                c.steal.insert((key, n));
            }
        })
        .await;
        let e = w.pool.upload(&session("taken-4")).await.unwrap_err();
        assert!(
            matches!(e.downcast_ref::<UploadStop>(), Some(UploadStop::NoKey(_))),
            "{e:#}"
        );
        one_payload_per_nonce(&w.stub.chain(), w.key);
    }

    /// A node whose pending count never shows the pooled transaction makes the uploader send the
    /// same bytes again and again; that must not hold back the tip ladder (its blocks count from the
    /// rung's broadcast), so the transaction still reaches the tip the sequencer takes.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_resend_of_the_same_bytes_does_not_hold_back_the_ladder() {
        let w = world(|c, key| {
            c.counts.insert(key, 0);
            c.pending_lag = 1_000;
            c.min_tip = 5_000_000;
        })
        .await;
        let started = Instant::now();
        let up = w.pool.upload(&session("ladder")).await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(30));
        let open = &up.txs[0];
        assert!(open.resends >= 1, "{open:?}");
        assert!(open.bumps >= 1, "{open:?}");
        let c = w.stub.chain();
        let mined_tip = c
            .sent
            .iter()
            .find(|(_, _, h, ..)| *h == open.hash)
            .map(|(_, _, _, tip, _)| *tip)
            .unwrap();
        assert!(mined_tip >= c.min_tip, "mined at {mined_tip}");
        one_payload_per_nonce(&c, w.key);
    }
}
