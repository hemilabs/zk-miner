//! The uploader keys and the session engine (plan risc0-full §7.4, App. E.2, E.3).
//!
//! - *Keys:* [`UploadPolicy::keys`] keys derived from the staked key ([`derive_uploader`]), each
//!   with its own nonces and one in-flight session at a time ([`UploaderPool::upload`] leases a
//!   free one), so a session held up by its tip or the DA filter holds only its own key's nonces,
//!   never another session's, nor the staked key's fulfils and releases.
//! - *Funding:* before a session, a key below the floor (the larger of
//!   [`UploadPolicy::floor_wei`] and twice a worst-case session's cost at the live fees) is topped
//!   up to [`UploadPolicy::top_up_wei`] by the staked key, only while none of the staked key's
//!   transactions waits in the pool. Nothing is swept back, so what leaves the staked key is
//!   bounded by the operator's figures, not by what the RPC reports: a transfer is sized with the
//!   base fee held to the fee ceiling and never brings a key above
//!   [`UploadPolicy::top_up_max_wei`]; a key is sent at most [`UploadPolicy::top_up_daily_wei`] in
//!   any 24 hours; a key gets no second transfer until a balance read at or after the first one's
//!   block shows it; and the staked key keeps what the fulfils of the locks it holds need
//!   ([`UploaderPool::keeping_for`]). Each transfer is remembered on disk before its broadcast
//!   ([`super::top_ups`]). A key that is not refilled goes on with what it holds while that pays
//!   for a session, and the stop is paged (`PQ-TOPUP-LIMIT`, `PQ-TOPUP-UNSEEN`,
//!   `PQ-TOPUP-RESERVE`, `PQ-TOPUP-CAPPED`, `PQ-TOPUP-RECORD` while the record of top-ups is there
//!   and cannot be read; `PQ-TOPUP-PENDING` when a transfer's fate stays unread for ten minutes).
//!   A send the node answers with an error stays on record unless the error refuses the transfer
//!   itself ([`super::rules::top_up_refused`]): an answer such as a forwarding replica's timeout
//!   may come after the transfer was taken.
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
use super::rules::{self, BlockSeen, FloorStreak, RungWatch, TipLadder, TipTrigger, TopUpRefusal};
use super::top_ups::{self, Ledger, Seen, TopUp};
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
    /// The most a top-up brings a key to, whatever the fees read from the chain make of the
    /// floor.
    pub top_up_max_wei: u128,
    /// The most the staked key sends one key in any 24 hours.
    pub top_up_daily_wei: u128,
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
        let floor_wei = u128::from(c.uploader_floor_wei());
        let top_up_wei = u128::from(c.uploader_top_up_wei());
        // The level the two bounds are multiples of: what a key is topped up to at ordinary fees.
        let level = top_up_wei.max(floor_wei);
        Self {
            keys: c.uploader_keys(gpus),
            // Never above the ceiling, the most tip any transaction of the key carries (the miner
            // warns at start of a tip set above it).
            start_tip_wei: u128::from(c.upload_tip_wei()).min(tip_cap_wei),
            fixed_tip_wei: u128::from(c.upload_fixed_tip_wei()).min(tip_cap_wei),
            tip_cap_wei,
            floor_wei,
            top_up_wei,
            top_up_max_wei: level.saturating_mul(rules::TOP_UP_CAP_MULTIPLE),
            top_up_daily_wei: level.saturating_mul(rules::TOP_UP_DAILY_MULTIPLE),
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
    /// Keys a session can count on: holding at least one worst-case session at the live fees,
    /// and, for a key whose top-ups are stopped, at least the floor it would be refilled at.
    pub ready: usize,
    /// One worst-case session's cost, and the floor keys are topped up below (wei).
    pub session_wei: u128,
    pub floor_wei: u128,
    /// The smallest key balance (wei).
    pub least_wei: u128,
    /// Keys the staked key does not refill now: their 24-hour total is reached, the chain does
    /// not show their last top-up, or the staked key needs its ETH for the locks it holds.
    pub stopped: usize,
}

/// How many locks the staked key holds now (each may still need its fulfil sent): what a top-up
/// leaves on the staked key is sized on it ([`UploaderPool::keeping_for`]).
pub type HeldLocks = Arc<dyn Fn() -> BoxFuture<'static, usize> + Send + Sync>;

/// Why a key below its floor is not topped up now.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TopUpHold {
    /// A transaction of the staked key's own waits in the pool.
    StakedBusy,
    /// The key's last top-up is not settled yet, or its balance cannot be read at that block.
    Awaiting(String),
    /// The key's last top-up was mined and its balance does not show it.
    Unseen,
    /// The key's 24-hour total is reached.
    Daily,
    /// The staked key needs what it holds for the fulfils of the locks held.
    Reserve,
    /// The record of top-ups is there and cannot be read (why): nothing is sent until it can.
    Record(String),
}

impl TopUpHold {
    /// One that passes by itself in a moment: waited out before a session.
    fn passes(&self) -> bool {
        matches!(self, TopUpHold::StakedBusy | TopUpHold::Awaiting(_))
    }

    /// One that stays until the operator acts or the day's window moves on: the key is not
    /// refilled meanwhile.
    fn stops(&self) -> bool {
        matches!(
            self,
            TopUpHold::Unseen | TopUpHold::Daily | TopUpHold::Reserve | TopUpHold::Record(_)
        )
    }
}

impl std::fmt::Display for TopUpHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TopUpHold::StakedBusy => f.write_str("the staked key's transactions still wait"),
            TopUpHold::Awaiting(why) => f.write_str(why),
            TopUpHold::Unseen => {
                f.write_str("its balance does not show its last top-up (PQ-TOPUP-UNSEEN)")
            }
            TopUpHold::Daily => f.write_str("its 24 h top-up total is reached (PQ-TOPUP-LIMIT)"),
            TopUpHold::Reserve => f.write_str(
                "the staked key needs its ETH for the fulfils of the locks it holds \
                 (PQ-TOPUP-RESERVE)",
            ),
            TopUpHold::Record(why) => write!(
                f,
                "the record of top-ups cannot be read ({why}) (PQ-TOPUP-RECORD)"
            ),
        }
    }
}

/// One look at a key's funding ([`UploaderPool::top_up_once`]).
enum Funded {
    /// At or above its floor, topped up now, or holding the most a top-up gives.
    Yes,
    /// Below its floor (holding `have`; one session costs up to `one`) and not topped up.
    No {
        have: U256,
        one: u128,
        hold: TopUpHold,
    },
}

/// How long a top-up's receipt is waited for.
const TOP_UP_RECEIPT_WAIT: Duration = Duration::from_secs(180);
/// How often a top-up stop that lasts is paged again, per key and kind.
const TOP_UP_PAGE_EVERY: Duration = Duration::from_secs(3600);
/// How long a key may wait on a top-up whose fate cannot be read before that is paged.
const TOP_UP_PENDING_PAGE_AFTER: Duration = Duration::from_secs(600);

/// The wall clock, unix seconds: the top-up totals' time. Not the chain's clock, which the RPC's
/// headers move.
fn unix_now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

fn eth(wei: U256) -> String {
    crate::gas::fmt_eth(wei.saturating_to(), false)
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
    /// The last session transactions' inclusion latencies ([`rules::latency_sample`]), each with
    /// the chain time it was taken at.
    latencies: VecDeque<(u64, f64)>,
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
    /// What the staked key sent each key lately ([`super::top_ups`]).
    top_ups: Mutex<Ledger>,
    /// Each key's lasting top-up stop, if one is in force.
    top_up_holds: Mutex<Vec<Option<TopUpHold>>>,
    /// When each (key, page code) was last paged.
    top_up_paged: Mutex<HashMap<(usize, &'static str), Instant>>,
    held_locks: Option<HeldLocks>,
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

/// How a drive's transaction first went out, for its latency.
#[derive(Debug, Clone, Copy)]
struct FirstSend {
    /// Host time (the log's seconds).
    at: Instant,
    /// The head read before its first broadcast (0: not read).
    head: u64,
    /// A broadcast of it did not reach the node.
    unreached: bool,
}

/// A session transaction's estimated DA bytes, from above (no RPC).
fn est_da(calldata_len: usize) -> u64 {
    // The unsigned transaction: the calldata and at most ~90 bytes of RLP fields.
    da_bytes_upper_bound(calldata_len + 90)
}

/// [`record::write`], tried three times a second apart: another program that holds the previous
/// record open without delete sharing (on Windows), or a disk that was full, passes in a moment.
async fn write_record(root: &std::path::Path, rec: &TxRecord) -> Result<()> {
    let mut tries = 0;
    loop {
        match record::write(root, rec) {
            Ok(()) => return Ok(()),
            Err(e) if tries >= 2 => return Err(e),
            Err(_) => {
                tries += 1;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

/// A session transaction's record could not be written: paged (at most every ten minutes; logged
/// each time), saying what was done instead.
fn page_record_unwritable(rec: &TxRecord, root: &std::path::Path, e: &anyhow::Error) {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    let line = format!(
        "{}: the record of Keccak STARK {} at nonce {} of uploader {} cannot be written under {} \
         ({e:#}): it is sent all the same, from the record kept in memory, and the session goes \
         on. A crash before records can be written again leaves the next start without it. Check \
         the disk's free space, and that no other program keeps files there open",
        short(rec.job_id),
        rec.what,
        rec.nonce,
        rec.key,
        root.display()
    );
    let mut last = LAST.lock().unwrap_or_else(|p| p.into_inner());
    if last.is_some_and(|t| t.elapsed() < Duration::from_secs(600)) {
        tracing::warn!("{line}");
        return;
    }
    *last = Some(Instant::now());
    tracing::error!("PAGE: PQ-RECORD-UNWRITABLE — {line}");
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
            // The uploader keys and this directory are the same on every chain, their nonces are
            // not: a transaction signed for another chain (the same key and home on another
            // network) is no pending nonce here, and its bytes can never be mined here. Such
            // records are left as they are and settle nothing.
            let mut elsewhere = 0usize;
            for rec in record::scan(r) {
                if !addrs.contains(&rec.key) {
                    continue;
                }
                if rec.chain_id() != Some(client.chain_id) {
                    elsewhere += 1;
                    continue;
                }
                records.insert((rec.key, rec.nonce), rec);
            }
            if elsewhere > 0 {
                tracing::warn!(
                    "Keccak STARK: {elsewhere} recorded session transaction(s) under {} were \
                     signed for another chain than {}: left as they are, not sent here",
                    r.display(),
                    client.chain_id
                );
            }
        }
        let top_ups = Ledger::open(
            root.as_deref()
                .map(|r| top_ups::ledger_path(r, client.chain_id)),
            unix_now(),
        );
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
            top_ups: Mutex::new(top_ups),
            top_up_holds: Mutex::new(vec![None; n as usize]),
            top_up_paged: Mutex::new(HashMap::new()),
            held_locks: None,
        })
    }

    /// Keep on the staked key what the fulfils of the locks `held` counts need
    /// ([`crate::gas::held_need`] at the fees of the moment) before any top-up. Without it no lock
    /// is known, and a top-up leaves only its own gas.
    pub fn keeping_for(mut self, held: HeldLocks) -> Self {
        self.held_locks = Some(held);
        self
    }

    pub fn addresses(&self) -> &[Address] {
        &self.addrs
    }

    pub fn policy(&self) -> &UploadPolicy {
        &self.policy
    }

    /// The p95 inclusion latency of the last session transactions (seconds), over those of the last
    /// [`rules::LATENCY_MAX_AGE_SECS`] ([`rules::p95`]: none until there are a few).
    pub fn latency_p95(&self) -> Option<f64> {
        let s = self.stats.lock().unwrap_or_else(|p| p.into_inner());
        let now = chain_now();
        rules::p95(
            &s.latencies
                .iter()
                .filter(|(at, _)| now.saturating_sub(*at) <= rules::LATENCY_MAX_AGE_SECS)
                .map(|(_, secs)| *secs)
                .collect::<Vec<_>>(),
        )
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
        let mut lock = self.lock_running(s.job_id, None).await?;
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
            let (blob, done, read_at) = self
                .retry_read("Facts.session", || async {
                    let at = self.head_at_least(pinned).await?;
                    let (blob, done) = session_state(&self.client, s.facts, sid, Some(at)).await?;
                    Ok((blob, done, at))
                })
                .await?;
            let open = blob != Address::ZERO && !force_open;
            if open && done == ALL_QUERIES {
                // The fact is written with the query that completed the session: read at or after
                // the block that showed it complete, or a replica behind it reads no fact yet and
                // that one `0` would be taken for the verifier's disagreement.
                pinned = pinned.max(read_at);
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
                lock = self
                    .lock_running(
                        job,
                        Some(rules::exit_point(
                            lock.cutoff,
                            self.policy.release_margin_secs,
                        )),
                    )
                    .await?;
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
                lock = self
                    .lock_running(
                        job,
                        Some(rules::exit_point(
                            lock.cutoff,
                            self.policy.release_margin_secs,
                        )),
                    )
                    .await?;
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
            lock = self
                .lock_running(
                    job,
                    Some(rules::exit_point(
                        lock.cutoff,
                        self.policy.release_margin_secs,
                    )),
                )
                .await?;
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
                    .simulate(key, s.facts, &payload.input, payload.gas, read_at)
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
                *lock = self
                    .lock_running(
                        job,
                        Some(rules::exit_point(
                            lock.cutoff,
                            self.policy.release_margin_secs,
                        )),
                    )
                    .await?;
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
        // Up to the pending count too: a transaction of the key with no record (a previous run's
        // whose record was lost, or a node's) holds every later nonce until it is settled. At most
        // 64 above the mined count; an unread pending count settles what the records name.
        let pending = self
            .count(addr, true)
            .await
            .unwrap_or(mined)
            .min(mined.saturating_add(64));
        let top = recs
            .last()
            .map_or(mined, |r| r.nonce + 1)
            .max(st.next.unwrap_or(mined))
            .max(mined)
            .max(pending);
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
            // its nonce (an unreadable lock counts as ours: the bytes go again). Nor one of a lock
            // past its exit point (a start long after its cutoff, before anyone slashed it): no
            // fulfil can use the session any more, and a chunk is about 1.5M gas.
            TxKind::Open | TxKind::Chunk => {
                let usable = (self.probe)(r.job_id).await.map_or(true, |v| {
                    v.ours
                        && (v.cutoff == 0
                            || chain_now()
                                < rules::exit_point(v.cutoff, self.policy.release_margin_secs))
                });
                (
                    usable && !matches!(self.backlog().await.would_filter(est), Some(true)),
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

    /// Top `st`'s key up when it is below the floor, from the staked key, within the top-up bounds
    /// (see the module docs) and only while none of the staked key's transactions (fulfils,
    /// releases) waits. What passes by itself (those transactions, a top-up not mined yet) is
    /// waited for up to `wait`; after that, and at once for a stop that lasts, a key holding one
    /// session's worth goes on unfunded and any other is an error.
    async fn fund_key(&self, st: &KeyState, wait: Duration) -> Result<()> {
        let i = st.index as usize;
        let key = st.signer.address();
        let until = Instant::now() + wait;
        loop {
            let (have, one, hold) = match self.top_up_once(i, key).await? {
                Funded::Yes => return Ok(()),
                Funded::No { have, one, hold } => (have, one, hold),
            };
            if hold.passes() && Instant::now() < until {
                tokio::time::sleep(Duration::from_secs(3)).await;
                continue;
            }
            if have >= U256::from(one) {
                tracing::debug!(
                    "Keccak STARK: uploader {key} is not topped up now ({hold}); it holds one \
                     session's worth ({have} wei) and goes on with that"
                );
                return Ok(());
            }
            bail!(
                "uploader {key} holds {have} wei, under one session's worth ({one} wei), and is \
                 not topped up now: {hold}"
            );
        }
    }

    fn ledger(&self) -> std::sync::MutexGuard<'_, Ledger> {
        self.top_ups.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Key `i`'s lasting top-up stop, if one is in force.
    fn top_up_hold(&self, i: usize) -> Option<TopUpHold> {
        self.top_up_holds
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(i)
            .cloned()
            .flatten()
    }

    fn set_top_up_hold(&self, i: usize, hold: Option<TopUpHold>) {
        if hold.is_none() {
            // Funded, or as funded as a top-up makes it: no wait is running.
            self.awaiting_for(i, false);
        }
        if let Some(slot) = self
            .top_up_holds
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(i)
        {
            *slot = hold;
        }
    }

    /// How long key `i` has waited on a top-up whose fate it cannot read (`waiting`: it still
    /// does).
    fn awaiting_for(&self, i: usize, waiting: bool) -> Duration {
        let mut said = self.top_up_paged.lock().unwrap_or_else(|p| p.into_inner());
        if !waiting {
            said.remove(&(i, "awaiting"));
            return Duration::ZERO;
        }
        said.entry((i, "awaiting"))
            .or_insert_with(Instant::now)
            .elapsed()
    }

    /// Key `i` stays below its floor: remembered when the stop lasts (the claim gate reads it).
    /// A wait for its last top-up's fate that does not end is no passing wait: nothing else is
    /// sent to the key meanwhile, so it is paged like a stop.
    fn not_funded(&self, i: usize, have: U256, one: u128, hold: TopUpHold) -> Funded {
        if hold.stops() {
            self.set_top_up_hold(i, Some(hold.clone()));
        }
        let waited = self.awaiting_for(i, matches!(hold, TopUpHold::Awaiting(_)));
        if waited >= TOP_UP_PENDING_PAGE_AFTER && self.say_now(i, "PQ-TOPUP-PENDING") {
            tracing::error!(
                "PAGE: PQ-TOPUP-PENDING: uploader key {i} ({}) has had no top-up for {} min: \
                 {hold}. Nothing more is sent to it until its last top-up is mined, or replaced, \
                 and its balance can be read at that block. It holds {}; one Keccak STARK session \
                 costs up to {}. If the staked key's transactions are not being mined, or [chain] \
                 rpc_url cannot answer at recent blocks, that is the cause. No Keccak STARK job \
                 is claimed while no key can pay for a session, and a held lock whose session \
                 finds none is released at the penalty; you may send ETH to the key yourself",
                self.addrs[i],
                waited.as_secs() / 60,
                eth(have),
                crate::gas::fmt_eth(one, true)
            );
        }
        Funded::No { have, one, hold }
    }

    /// Whether key `i`'s stop `code` is said now: when it starts, then hourly while it lasts.
    fn say_now(&self, i: usize, code: &'static str) -> bool {
        let mut said = self.top_up_paged.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        match said.get(&(i, code)) {
            Some(at) if now.duration_since(*at) < TOP_UP_PAGE_EVERY => false,
            _ => {
                said.insert((i, code), now);
                true
            }
        }
    }

    /// Whether none of the staked key's own transactions waits in the pool.
    async fn staked_idle(&self) -> Result<bool> {
        let staked = self.client.address;
        Ok(self.count(staked, true).await? <= self.count(staked, false).await?)
    }

    /// One look at key `i`'s funding: a top-up when it is below its floor and the bounds leave
    /// room for one, or why not.
    async fn top_up_once(&self, i: usize, key: Address) -> Result<Funded> {
        let base = self.base_fee().await;
        let floor = self.floor_wei(base);
        let one = self.session_wei(base);
        let now = unix_now();
        let mut have = self.balance_of(i, key).await?;
        // A top-up whose fate is not read yet is looked at whatever the balance reads now: left
        // for later, what the key spends meanwhile would hide it.
        if self.ledger().pending(key, now).is_none() {
            if have >= U256::from(floor) {
                self.set_top_up_hold(i, None);
                return Ok(Funded::Yes);
            }
            // Only while none of the staked key's transactions waits; looked at before the funding
            // lock is taken, so other keys' top-ups are not held behind a wait for it.
            if !self.staked_idle().await? {
                let hold = TopUpHold::StakedBusy;
                return Ok(Funded::No { have, one, hold });
            }
        }
        let _one_at_a_time = self.funding.lock().await;
        // The record of what was sent must be readable before anything more is: it holds the
        // pending transfers and the day's totals (read again at every look).
        let (unreadable, remedy) = {
            let mut ledger = self.ledger();
            (ledger.unreadable(now), ledger.remedy())
        };
        if let Some(why) = unreadable {
            if self.say_now(i, "PQ-TOPUP-RECORD") {
                let path = self
                    .root
                    .as_deref()
                    .map(|r| top_ups::ledger_path(r, self.client.chain_id));
                tracing::error!(
                    "PAGE: PQ-TOPUP-RECORD: the record of uploader top-ups ({}) cannot be read \
                     ({why}): uploader key {i} ({key}) holds {} and is not topped up until it can \
                     be, since that record holds what was sent in the last 24 h. {remedy}; it \
                     is read again at every look. No Keccak STARK job is claimed while no key can \
                     pay for a session, and a held lock whose session finds none is released at \
                     the penalty; you may send ETH to the key yourself",
                    path.map_or_else(|| "?".to_string(), |p| p.display().to_string()),
                    eth(have)
                );
            }
            return Ok(self.not_funded(i, have, one, TopUpHold::Record(why)));
        }
        // The key's last top-up first: no other is sized before a balance read at or after its
        // block shows it.
        have = match self.balance_after_top_ups(i, key, one, now).await? {
            Ok(b) => b,
            Err((hold, seen)) => return Ok(self.not_funded(i, seen.unwrap_or(have), one, hold)),
        };
        if have >= U256::from(floor) {
            self.set_top_up_hold(i, None);
            return Ok(Funded::Yes);
        }
        if !self.staked_idle().await? {
            let hold = TopUpHold::StakedBusy;
            return Ok(Funded::No { have, one, hold });
        }
        // Sized from the operator's figures, not the chain's: the base fee held to the fee
        // ceiling, the target to a multiple of the configured level.
        let target = rules::top_up_target(
            self.policy.top_up_wei,
            self.floor_wei(base.min(self.client.fee_ceiling)),
            self.policy.top_up_max_wei,
        );
        let have_wei: u128 = have.saturating_to();
        let sent = self.ledger().total(key, now);
        let daily_left = self
            .policy
            .top_up_daily_wei
            .saturating_sub(sent.saturating_to());
        // What stays on the staked key: the fulfils of the locks it holds, at the fees this
        // transfer goes out at, and the transfer's own gas.
        let (base_tip, base_max_fee) = self.client.base_fees().await;
        let tip = base_tip.max(crate::client::MIN_PRIORITY_FEE_WEI);
        let max_fee = base_max_fee.max(tip.saturating_mul(2));
        let locks = match &self.held_locks {
            Some(held) => held().await,
            None => 0,
        };
        let keep = crate::gas::held_need(self.client.fulfill_gas_limit, max_fee, locks)
            .saturating_add(21_000u128.saturating_mul(max_fee));
        let staked = self.client.address;
        let staked_have: u128 = self.client.get_eth_balance().await?.saturating_to();
        let spare = staked_have.saturating_sub(keep);
        let fmt = crate::gas::fmt_eth;
        let value = match rules::top_up_value(have_wei, target, one, daily_left, spare) {
            Ok(v) => v,
            Err(TopUpRefusal::AtCap) => {
                // Not a stop: the key holds what a top-up gives, and goes on with it.
                self.set_top_up_hold(i, None);
                // Paged when the key is under a session's cost, whatever was said while it was
                // not: the two are timed apart.
                let urgent = have_wei < one;
                if self.say_now(i, if urgent { "PQ-TOPUP-CAPPED" } else { "capped" }) {
                    if urgent {
                        // What one session costs is the live base fee and the sessions' own tip,
                        // which the operator sets: both are named, as either may be what is high.
                        let session_tip = self.policy.fixed_tip_wei.max(self.policy.start_tip_wei);
                        tracing::error!(
                            "PAGE: PQ-TOPUP-CAPPED: one Keccak STARK session may cost up to {} at \
                             the live base fee ({base} wei) and the session tip ({session_tip} \
                             wei, from [prover] pq_upload_tip_wei and pq_upload_fixed_tip_wei), \
                             and uploader key {i} ({key}) holds {}, the most a top-up brings a key \
                             to ({} x the larger of [prover] pq_uploader_top_up_wei and \
                             pq_uploader_floor_wei). Its sessions go on with that; a transaction \
                             it cannot pay for ends the session and its lock is released at the \
                             penalty. No Keccak STARK job is claimed while no key holds a \
                             session's worth. If the tip is what makes it, lower those two; if the \
                             base fee is real and you want sessions funded at it, raise \
                             pq_uploader_top_up_wei or send ETH to {key}; if it is not, check \
                             [chain] rpc_url",
                            fmt(one, true),
                            eth(have),
                            rules::TOP_UP_CAP_MULTIPLE,
                        );
                    } else {
                        tracing::warn!(
                            "Keccak STARK: uploader key {i} ({key}) holds {}, the most a top-up \
                             brings a key to ({} x the larger of [prover] pq_uploader_top_up_wei \
                             and pq_uploader_floor_wei); twice a worst-case session costs {} at \
                             the live fees. Raise pq_uploader_top_up_wei if fees stay there",
                            eth(have),
                            rules::TOP_UP_CAP_MULTIPLE,
                            fmt(floor, true)
                        );
                    }
                }
                return Ok(Funded::Yes);
            }
            Err(TopUpRefusal::Daily) => {
                if self.say_now(i, "PQ-TOPUP-LIMIT") {
                    let until = self
                        .ledger()
                        .frees_at(key, now)
                        .and_then(|t| chrono::DateTime::from_timestamp(t as i64, 0))
                        .map_or_else(
                            || "the oldest of them is 24 h old".to_string(),
                            |t| t.format("%Y-%m-%d %H:%M UTC").to_string(),
                        );
                    tracing::error!(
                        "PAGE: PQ-TOPUP-LIMIT: the staked key sent uploader key {i} ({key}) {} in \
                         the last 24 h, and the most it sends one key in 24 h is {} ({} x the \
                         larger of [prover] pq_uploader_top_up_wei and pq_uploader_floor_wei): no \
                         top-up to it before {until}. It holds {}; one Keccak STARK session costs \
                         up to {}. No Keccak STARK job is claimed while no key can pay for a \
                         session, and a held lock whose session finds none is released at the \
                         penalty. If this key's sessions spent that much, raise \
                         pq_uploader_top_up_wei or send ETH to {key}; if they did not, the \
                         balances [chain] rpc_url reports for it are wrong: check that endpoint",
                        eth(sent),
                        fmt(self.policy.top_up_daily_wei, false),
                        rules::TOP_UP_DAILY_MULTIPLE,
                        eth(have),
                        fmt(one, true)
                    );
                }
                return Ok(self.not_funded(i, have, one, TopUpHold::Daily));
            }
            Err(TopUpRefusal::Reserve) => {
                // As above: the page for a key under a session's cost is not held back by the
                // warning that came while it still held one.
                let urgent = have_wei < one;
                if self.say_now(
                    i,
                    if urgent {
                        "PQ-TOPUP-RESERVE"
                    } else {
                        "reserve"
                    },
                ) {
                    // What would let the smallest useful transfer go.
                    let least = if have_wei < one {
                        one - have_wei
                    } else {
                        target - have_wei
                    };
                    let short = keep.saturating_add(least).saturating_sub(staked_have);
                    let what = format!(
                        "PQ-TOPUP-RESERVE: the staked key {staked} holds {}, and the fulfils of \
                         the {locks} lock(s) it holds need {} of it at today's fees: uploader key \
                         {i} ({key}) is not topped up (it holds {}; one Keccak STARK session costs \
                         up to {})",
                        fmt(staked_have, false),
                        fmt(keep, true),
                        eth(have),
                        fmt(one, true)
                    );
                    if urgent {
                        tracing::error!(
                            "PAGE: {what}. No Keccak STARK job is claimed while no key can pay \
                             for a session, and a held lock whose session finds none is released \
                             at the penalty. Send at least {} to {staked}",
                            fmt(short, true)
                        );
                    } else {
                        tracing::warn!(
                            "Keccak STARK: {what}; it goes on with what it holds. Send at least \
                             {} to {staked}",
                            fmt(short, true)
                        );
                    }
                }
                return Ok(self.not_funded(i, have, one, TopUpHold::Reserve));
            }
        };
        if value < target - have_wei {
            tracing::warn!(
                "Keccak STARK: uploader {key} gets {value} wei, one session's worth, not the \
                 {} wei that would bring it to its top-up level: its 24 h total or what the \
                 staked key must keep leaves no more",
                target - have_wei
            );
        } else if self.policy.top_up_wei < target {
            tracing::warn!(
                "Keccak STARK: twice a worst-case session ({floor} wei) is above \
                 pq_uploader_top_up_wei ({} wei) at the live fees: topping {key} up to {target} \
                 wei",
                self.policy.top_up_wei
            );
        }
        self.send_top_up(
            i,
            key,
            U256::from(value),
            have,
            one,
            (tip, max_fee, base_max_fee),
        )
        .await
    }

    /// `key`'s balance as its next top-up may be sized on it: read at or after the block of its
    /// last transfer, once that transfer's fate is known and, if it was mined, shown. `Err`: not
    /// yet (with the balance read, if one was).
    async fn balance_after_top_ups(
        &self,
        i: usize,
        key: Address,
        one: u128,
        now: u64,
    ) -> Result<std::result::Result<U256, (TopUpHold, Option<U256>)>> {
        /// What became of a transfer not yet shown.
        enum Fate {
            Mined(u64),
            Reverted,
            /// No receipt, and the staked key's count is past its nonce.
            NonceUsed,
        }
        let awaiting = |why: String| Ok(Err((TopUpHold::Awaiting(why), None)));
        let pending = self.ledger().pending(key, now);
        if pending.is_none() && self.ledger().last_block(key).is_none() {
            // No transfer on record. Another may have been sent meanwhile: look again.
            return Ok(Ok(self.balance_of(i, key).await?));
        }
        let provider = &self.client.provider;
        let head = provider.get_block_number().await.context("block number")?;
        let fate = match &pending {
            None => None,
            // Recorded with a block only once its receipt was read.
            Some(t) if t.block.is_some() => t.block.map(Fate::Mined),
            Some(t) => match provider.get_transaction_receipt(t.tx).await {
                Ok(Some(r)) => {
                    let block = r.block_number.unwrap_or(head);
                    let ok = r.status();
                    self.ledger().set(t.tx, |t| {
                        t.block = Some(block);
                        if !ok {
                            t.seen = Seen::Gone;
                        }
                    });
                    Some(if ok {
                        Fate::Mined(block)
                    } else {
                        Fate::Reverted
                    })
                }
                // Not mined. It cannot be once the staked key's count is past its nonce: the
                // balance at such a block says whether it was this transfer that used it.
                Ok(None) => {
                    let used = provider
                        .get_transaction_count(self.client.address)
                        .block_id(BlockId::number(head))
                        .await;
                    match used {
                        Ok(n) if n > t.nonce => Some(Fate::NonceUsed),
                        Ok(_) => return awaiting(format!("its top-up {} is not mined yet", t.tx)),
                        Err(e) => {
                            return awaiting(format!(
                                "the staked key's count at block {head} could not be read ({e})"
                            ))
                        }
                    }
                }
                Err(e) => {
                    return awaiting(format!(
                        "the receipt of its top-up {} could not be read ({e})",
                        t.tx
                    ))
                }
            },
        };
        let since = self.ledger().last_block(key).unwrap_or(0);
        if head < since {
            return awaiting(format!(
                "the RPC's head ({head}) is behind block {since} of its last top-up"
            ));
        }
        let bal = match provider
            .get_balance(key)
            .block_id(BlockId::number(head))
            .await
        {
            Ok(b) => b,
            Err(e) => {
                return awaiting(format!(
                    "its balance at block {head} could not be read ({e})"
                ))
            }
        };
        self.note_balance(i, bal);
        let Some((t, fate)) = pending.zip(fate) else {
            return Ok(Ok(bal));
        };
        let shown = rules::top_up_shown(
            bal.saturating_to(),
            t.before.saturating_to(),
            t.value.saturating_to(),
            one,
        );
        match fate {
            Fate::Reverted => {}
            _ if shown => self.ledger().set(t.tx, |t| {
                t.seen = Seen::Shown;
                t.block = t.block.or(Some(head));
            }),
            Fate::Mined(block) => {
                if self.say_now(i, "PQ-TOPUP-UNSEEN") {
                    tracing::error!(
                        "PAGE: PQ-TOPUP-UNSEEN: the top-up {} of {} to uploader key {i} ({key}) \
                         was mined in block {block}, but its balance at block {head} reads {} (it \
                         held {} before): no further top-up to this key until its balance shows \
                         that transfer. The RPC's answers disagree: check [chain] rpc_url. No \
                         Keccak STARK job is claimed while no key can pay for a session, and a \
                         held lock whose session finds none is released at the penalty",
                        t.tx,
                        eth(t.value),
                        eth(bal),
                        eth(t.before)
                    );
                }
                return Ok(Err((TopUpHold::Unseen, Some(bal))));
            }
            Fate::NonceUsed => {
                tracing::warn!(
                    "Keccak STARK: the top-up {} of {} wei to uploader {key} did not land: \
                     another transaction used the staked key's nonce {}",
                    t.tx,
                    t.value,
                    t.nonce
                );
                self.ledger().set(t.tx, |t| {
                    t.seen = Seen::Gone;
                    t.block = Some(head);
                });
            }
        }
        Ok(Ok(bal))
    }

    /// The staked key sends `value` wei to uploader key `i` through its nonce allocator (the
    /// uploader's `FundUploader`), signed for the configured chain and remembered on disk before
    /// its broadcast, so a restart, or a send the node never answered, cannot have it sent twice.
    async fn send_top_up(
        &self,
        i: usize,
        key: Address,
        value: U256,
        before: U256,
        one: u128,
        (tip, max_fee, seed_max_fee): (u128, u128, u128),
    ) -> Result<Funded> {
        let client = &self.client;
        let nonce = client.reserve_nonce().await?;
        let mut tx = TxEip1559 {
            chain_id: client.chain_id,
            nonce,
            gas_limit: 21_000,
            max_fee_per_gas: max_fee,
            max_priority_fee_per_gas: tip,
            to: To::Call(key),
            value,
            access_list: Default::default(),
            input: Bytes::new(),
        };
        let sig = match client.signer.sign_transaction_sync(&mut tx) {
            Ok(sig) => sig,
            Err(e) => {
                client.abort_nonce(nonce);
                return Err(anyhow!("funding the uploader {key}: signing: {e}"));
            }
        };
        let raw: Bytes = TxEnvelope::from(tx.into_signed(sig)).encoded_2718().into();
        let hash = keccak256(&raw);
        let now = unix_now();
        let remembered = self.ledger().add(
            TopUp {
                key,
                at: now,
                value,
                tx: hash,
                nonce,
                before,
                block: None,
                seen: Seen::Pending,
            },
            now,
        );
        if let Err(e) = remembered {
            client.abort_nonce(nonce);
            return Err(e.context(format!(
                "funding the uploader {key}: the transfer could not be recorded, so it is not sent"
            )));
        }
        let sent = {
            let _guard = client.tx_lock.lock().await;
            client.provider.send_raw_transaction(&raw).await
        };
        if let Err(e) = sent {
            let text = e.to_string().to_ascii_lowercase();
            if !(text.contains("already known") || text.contains("known transaction")) {
                client.abort_nonce(nonce);
                let refusal = e
                    .as_error_resp()
                    .filter(|p| rules::top_up_refused(&p.message));
                if refusal.is_some() {
                    // The node's own refusal of the transfer: it was never sent.
                    self.ledger().remove(hash);
                    bail!("funding the uploader {key}: the send was refused: {e:#}");
                }
                // No answer, or an answer that does not say the transfer was refused (a replica
                // that took it and then timed out on the sequencer): the node may hold it. It
                // stays on record, and nothing more goes to this key until its fate is read.
                client.resync_nonce().await.ok();
                tracing::warn!(
                    "Keccak STARK: the top-up {hash} of {value} wei to uploader {key} got no \
                     answer that says the node refused it ({e}); it may still land"
                );
                let hold = TopUpHold::Awaiting(format!(
                    "its top-up {hash} got no answer that says it was refused"
                ));
                return Ok(Funded::No {
                    have: before,
                    one,
                    hold,
                });
            }
        }
        client.note_broadcast_fee(nonce, tip, max_fee, seed_max_fee);
        tracing::info!(
            "Keccak STARK: topping up the session uploader {key} with {value} wei ({hash})"
        );
        match client.await_own_receipt(hash, TOP_UP_RECEIPT_WAIT).await {
            Some(r) => {
                client.commit_nonce(nonce);
                let block = r.block_number;
                if !r.status() {
                    self.ledger().set(hash, |t| {
                        t.block = block;
                        t.seen = Seen::Gone;
                    });
                    bail!("funding the uploader {key}: the transfer {hash} reverted")
                }
                self.ledger().set(hash, |t| t.block = block);
                match self.balance_after_top_ups(i, key, one, now).await? {
                    Err((hold @ TopUpHold::Unseen, seen)) => {
                        Ok(self.not_funded(i, seen.unwrap_or(before), one, hold))
                    }
                    // Mined: funded, also where no read at its block was to be had yet (the
                    // next look takes that read before anything more is sent).
                    _ => {
                        self.set_top_up_hold(i, None);
                        Ok(Funded::Yes)
                    }
                }
            }
            None => {
                client.settle_nonce(nonce, None).await;
                tracing::warn!(
                    "Keccak STARK: no receipt for the top-up {hash} of uploader {key} in {} s",
                    TOP_UP_RECEIPT_WAIT.as_secs()
                );
                let hold = TopUpHold::Awaiting(format!(
                    "no receipt for its top-up {hash} in {} s",
                    TOP_UP_RECEIPT_WAIT.as_secs()
                ));
                Ok(Funded::No {
                    have: before,
                    one,
                    hold,
                })
            }
        }
    }

    fn note_balance(&self, i: usize, b: U256) {
        if let Some(slot) = self
            .balances_seen
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(i)
        {
            *slot = Some(b);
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
        self.note_balance(i, b);
        Ok(b)
    }

    /// What the keys hold, as last read by [`Self::refresh_funding`].
    pub fn funding(&self) -> Option<Funding> {
        *self.funded.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Read every key's balance and, with `top_up`, top up each key below the floor that no
    /// session holds (a leased key is funded at its lease), without waiting on a busy staked key.
    /// The claim gate reads the result ([`Self::funding`]): no hash claim while no key holds one
    /// worst-case session, or, for a key that is not refilled now, its floor.
    pub async fn refresh_funding(&self, top_up: bool) -> Result<Funding> {
        let base = self.base_fee().await;
        let floor = self.floor_wei(base);
        let session = self.session_wei(base);
        let mut ready = 0;
        let mut stopped = 0;
        let mut least = U256::MAX;
        for (i, a) in self.addrs.iter().enumerate() {
            let mut have = self.balance_of(i, *a).await?;
            let unsettled = self.ledger().pending(*a, unix_now()).is_some();
            if top_up && (have < U256::from(floor) || unsettled) {
                if let Ok(guard) = self.keys[i].clone().try_lock_owned() {
                    if let Err(e) = self.fund_key(&guard, Duration::ZERO).await {
                        tracing::debug!(
                            "Keccak STARK: uploader key {i} ({a}) not topped up now: {e:#}"
                        );
                    }
                    // What that look read last: at its last top-up's block where one is on
                    // record.
                    let seen = self.balances_seen.lock().unwrap_or_else(|p| p.into_inner());
                    have = seen.get(i).copied().flatten().unwrap_or(have);
                }
            }
            // A key that is not refilled is counted on only while it holds its floor: below it,
            // nothing brings it back up as its sessions spend.
            let held = self.top_up_hold(i).is_some_and(|h| h.stops());
            if held {
                stopped += 1;
            }
            if have >= U256::from(if held { floor } else { session }) {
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
            stopped,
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
                let raw = self.sign_and_record(st, nonce, p, t, m, o).await?;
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
        // A broadcast that did not reach the node: counted from the head above, the latency would
        // hold the outage.
        let mut unreached = false;
        let first_send = |unreached: bool| FirstSend {
            at: first,
            head: broadcast_head,
            unreached,
        };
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
                    Broadcast::Failed(e) => {
                        unreached = true;
                        tracing::warn!(
                            "{}: Keccak STARK {}: the broadcast failed ({e}); watching its nonce",
                            short(o.job),
                            o.what
                        )
                    }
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
                            first_send(unreached),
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
                            first_send(unreached),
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
                                first_send(unreached),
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
                    raw = self.sign_and_record(st, nonce, p, tip, max_fee, o).await?;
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

    /// A drive's transaction, mined: the latency sample its first send makes
    /// ([`rules::latency_sample`]: in blocks from the head before it), and its seconds as the host
    /// counted them for the log and [`SentTx::secs`].
    #[allow(clippy::too_many_arguments)]
    fn mined(
        &self,
        o: &DriveOpts,
        key: Address,
        nonce: u64,
        r: TransactionReceipt,
        first: FirstSend,
        bumps: u32,
        resends: u32,
        floor_signal: bool,
    ) -> Drove {
        let secs = first.at.elapsed().as_secs_f64();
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
            // In chain blocks, not `secs`: a sleep or an outage while it was out is not latency.
            if let Some(x) = rules::latency_sample(first.head, r.block_number, first.unreached) {
                s.latencies.push_back((chain_now(), x));
                while s.latencies.len() > rules::LATENCY_SAMPLES {
                    s.latencies.pop_front();
                }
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

    /// Sign the transaction at `nonce` and record it before its broadcast. A record that cannot be
    /// written (after a few tries: another program holding the old file, a full disk) does not end
    /// the session, whose lock would be released with its proof done: the transaction goes out
    /// from the record kept in memory, which this run settles by, and that is paged. A replacement
    /// so sent leaves the disk with the earlier rung's record of the same payload, which a restart
    /// settles like any other (from a lower tip); a first send leaves none, so a crash before
    /// records can be written again leaves the next start without it.
    async fn sign_and_record(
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
            if let Err(e) = write_record(root, &rec).await {
                page_record_unwritable(&rec, root, &e);
            }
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

    /// A backlog reading at most a few seconds old, read for planning
    /// ([`crate::da::BacklogSource::read_for_planning`]): in the pacer's default lane, waiting at
    /// most [`crate::da::FULFIL_DA_WAIT`]. The session's own transactions are a held lock's, but
    /// its reading must neither take the held-lock lane's turn from a fulfil's (readings in one
    /// lane take turns, and a cold window takes tens of seconds to read) nor hold the session on
    /// such a window. A reading cut off gives way to the reader's latest complete one while that
    /// is recent, else it is unknown (the deepest band); the rest of the window is read in the
    /// background meanwhile.
    async fn backlog(&self) -> Backlog {
        {
            let r = self.reading.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((at, b)) = *r {
                if at.elapsed() < Duration::from_secs(5) {
                    return b;
                }
            }
        }
        let b = self
            .policy
            .backlog
            .read_for_planning(&self.client, crate::da::FULFIL_DA_WAIT)
            .await
            .backlog;
        *self.reading.lock().unwrap_or_else(|p| p.into_inner()) = Some((Instant::now(), b));
        b
    }

    /// The lock, which must be ours, with its clock running (waited out in place for a while).
    /// `until`: the exit point of the lock as last read (chain time), `None` before the first read.
    async fn lock_running(&self, job: B256, until: Option<u64>) -> Result<LockView> {
        /// How long an unreadable lock is read again, once the session is under way, before the
        /// upload hands it back: an RPC that fails for a while (429s, a lagging replica's "header
        /// not found") is waited out in place, where a hand-back leaves the session to a recovery
        /// pass and the time it takes to come back to it.
        const PROBE_PATIENCE: Duration = Duration::from_secs(120);
        let started = Instant::now();
        loop {
            let mut last = String::new();
            let mut view = None;
            let mut pause = Duration::from_secs(2);
            let mut reads = 0u32;
            loop {
                reads += 1;
                match (self.probe)(job).await {
                    Ok(v) => {
                        view = Some(v);
                        break;
                    }
                    Err(e) => last = format!("{e:#}"),
                }
                let again = match until {
                    // The first read, nothing sent yet and no exit point known: a hand-back costs
                    // nothing, and the time left may be short. Three reads 2 s apart.
                    None => reads < 3,
                    // Never past the exit point less a block or two: there the session stops and
                    // the lock goes to its release whatever this says.
                    Some(u) => {
                        started.elapsed() + pause < PROBE_PATIENCE
                            && chain_now().saturating_add(pause.as_secs() + 2 * rules::BLOCK_SECS)
                                < u
                    }
                };
                if !again {
                    break;
                }
                tokio::time::sleep(pause).await;
                if until.is_some() {
                    pause = (pause * 2).min(Duration::from_secs(30));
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
        at: u64,
    ) -> std::result::Result<(), Vec<u8>> {
        let tx = TransactionRequest::default()
            .from(from)
            .to(facts)
            .input(Bytes::from(data.to_vec()).into())
            .gas_limit(gas);
        // At the block the session was just read at: a replica behind our last receipt then
        // answers an error (it has no such block yet), not an `UnknownSession` revert that counts
        // as the verifier's. That error is asked again a block or so later before the
        // transaction goes unsimulated.
        let mut attempt = 0;
        loop {
            attempt += 1;
            match self
                .client
                .provider
                .call(tx.clone())
                .block(alloy::eips::BlockId::number(at))
                .await
            {
                Ok(_) => return Ok(()),
                Err(e) => match e.as_error_resp().and_then(|r| r.as_revert_data()) {
                    Some(rd) => return Err(rd.to_vec()),
                    None if attempt < 3 => tokio::time::sleep(Duration::from_secs(2)).await,
                    None => {
                        tracing::warn!(
                            "simulating a session transaction failed without a revert ({e})"
                        );
                        return Ok(());
                    }
                },
            }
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

    /// The operator's session tips are held to the fee ceiling they are given with, for the ladder
    /// and for what a key is funded at: a tip with zeros too many used to lift the ladder's cap over
    /// the ceiling and every session's funding with it.
    #[test]
    fn the_session_tips_are_held_to_the_fee_ceiling() {
        let knobs = zkminer_config::pq::PqConfig {
            pq_upload_tip_wei: Some(10_000_000_000),
            pq_upload_fixed_tip_wei: Some(20_000_000_000),
            ..Default::default()
        };
        let backlog =
            BacklogSource::Fixed(crate::da::BacklogReading::fixed(Backlog::Known(0), Some(0)));
        let p = UploadPolicy::from_config(&knobs, 1, 4_000_000_000, 330, 30, backlog);
        assert_eq!(
            (p.start_tip_wei, p.fixed_tip_wei, p.tip_cap_wei),
            (4_000_000_000, 4_000_000_000, 4_000_000_000)
        );
        let defaults = UploadPolicy::from_config(
            &Default::default(),
            1,
            4_000_000_000,
            330,
            30,
            BacklogSource::Fixed(crate::da::BacklogReading::fixed(Backlog::Known(0), Some(0))),
        );
        assert_eq!(
            (defaults.start_tip_wei, defaults.fixed_tip_wei),
            (100_000_000, 10_000_000)
        );
    }

    /// Milliseconds a block lasts.
    const BLOCK_MS: u128 = 200;
    const ONE_ETH: u128 = 1_000_000_000_000_000_000;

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
        /// The base fee every block reports (0: 1,000 wei).
        base_fee: u64,
        /// What an account holds, as (block, balance) from each change on (none: 1 ETH).
        balances: HashMap<Address, Vec<(u64, U256)>>,
        /// Balance reads without a block number answer as of this many blocks ago (a replica
        /// behind the chain).
        balance_lag: u64,
        /// Balance reads at a block number fail (a replica that does not have the block).
        pinned_balance_fails: bool,
        /// Every balance read of these accounts answers this, whatever they hold.
        balance_lie: HashMap<Address, U256>,
        /// Every value transfer mined: (from, to, wei).
        transfers: Vec<(Address, Address, U256)>,
        /// Nonces whose transaction of ours is mined without its receipt ever being served.
        unreceipted: BTreeSet<(Address, u64)>,
        /// Nonces whose transaction is taken and mined, and answered with an error all the same
        /// (a replica that forwarded it and then timed out on the sequencer).
        taken_then_refused: BTreeSet<(Address, u64)>,
        /// The block parameter of every simulated session call (`null` when none was given).
        simulated_at: Vec<serde_json::Value>,
        /// Transactions of a sender pooled at its next nonces that no record names (a previous
        /// run's): counted pending, displaced one by one by what mines at those nonces.
        unknown_pending: HashMap<Address, u64>,
        /// Every send reaches the pool and its answer is lost (`lost_answers`: a transport
        /// error), or is refused with this message (`refuse`).
        lost_answers: bool,
        refuse: Option<&'static str>,
    }

    impl Chain {
        fn balance_at(&self, who: Address, block: u64) -> U256 {
            match self.balances.get(&who) {
                None => U256::from(ONE_ETH),
                Some(h) => h
                    .iter()
                    .rev()
                    .find(|(at, _)| *at <= block)
                    .map_or(U256::ZERO, |(_, b)| *b),
            }
        }

        fn set_balance(&mut self, who: Address, block: u64, balance: U256) {
            self.balances
                .entry(who)
                .or_insert_with(|| vec![(0, U256::from(ONE_ETH))])
                .push((block, balance));
        }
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

    fn block(number: u64, base_fee: u64) -> Value {
        json!({
            "hash": format!("{:#x}", B256::from(U256::from(number))), "parentHash": zeros(32),
            "sha3Uncles": zeros(32), "miner": zeros(20), "stateRoot": zeros(32),
            "transactionsRoot": zeros(32), "receiptsRoot": zeros(32), "logsBloom": zeros(256),
            "difficulty": "0x0", "number": hex(number), "gasLimit": hex(30_000_000),
            "gasUsed": "0x0", "timestamp": hex(1_700_000_000 + number), "extraData": "0x",
            "mixHash": zeros(32), "nonce": zeros(8), "baseFeePerGas": hex(base_fee),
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
            "eth_getBalance" => {
                let who: Address = params[0].as_str().unwrap_or_default().parse().unwrap();
                let c = stub.chain();
                let at = match params[1].as_str().unwrap_or("latest") {
                    "latest" | "pending" | "safe" | "finalized" => {
                        head.saturating_sub(c.balance_lag)
                    }
                    n => match u64::from_str_radix(n.trim_start_matches("0x"), 16) {
                        Ok(n) if n <= head && !c.pinned_balance_fails => n,
                        _ => return error(id, "header not found"),
                    },
                };
                let b = match c.balance_lie.get(&who) {
                    Some(lie) => *lie,
                    None => c.balance_at(who, at),
                };
                reply(id, json!(format!("{b:#x}")))
            }
            "eth_getBlockByNumber" => {
                let n = match params[0].as_str().unwrap_or("latest") {
                    "latest" | "pending" | "safe" | "finalized" => head,
                    n => u64::from_str_radix(n.trim_start_matches("0x"), 16).unwrap_or(head),
                };
                let base_fee = match stub.chain().base_fee {
                    0 => 1_000,
                    b => b,
                };
                reply(id, block(n.min(head), base_fee))
            }
            "eth_getTransactionCount" => {
                let who: Address = params[0].as_str().unwrap_or_default().parse().unwrap();
                let c = stub.chain();
                let count = c.counts.get(&who).copied().unwrap_or(0);
                let unknown = c.unknown_pending.get(&who).copied().unwrap_or(0);
                let shown = match params[1].as_str().unwrap_or("latest") {
                    "pending" => (count + unknown).saturating_sub(c.pending_lag),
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
                drop(c);
                stub.chain()
                    .simulated_at
                    .push(params.get(1).cloned().unwrap_or(serde_json::Value::Null));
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
                if let Some(m) = c.refuse {
                    return error(id, m);
                }
                if c.lost_answers {
                    c.pooled.insert((from, nonce), (hash, tip));
                    return error(id, "request timed out");
                }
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
                if c.unreceipted.remove(&(from, nonce)) {
                    *c.counts.entry(from).or_default() += 1;
                    facts_effect(&mut c, tx.input(), head);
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
                if let Some(u) = c.unknown_pending.get_mut(&from) {
                    *u = u.saturating_sub(1);
                }
                *c.counts.entry(from).or_default() += 1;
                c.receipts.insert(hash, (head, from, nonce));
                if let (Some(to), false) = (tx.to(), tx.value().is_zero()) {
                    let (had, has) = (c.balance_at(from, head), c.balance_at(to, head));
                    c.set_balance(from, head, had.saturating_sub(tx.value()));
                    c.set_balance(to, head, has.saturating_add(tx.value()));
                    c.transfers.push((from, to, tx.value()));
                }
                facts_effect(&mut c, tx.input(), head);
                if c.taken_then_refused.remove(&(from, nonce)) {
                    return error(id, "upstream request timeout");
                }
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
        client: ChainClient,
        policy: UploadPolicy,
    }

    /// The stub, its chain set up by `setup` (given the pool's first key), and a one-key pool.
    async fn world(setup: impl FnOnce(&mut Chain, Address)) -> World {
        world_with(None, |_| {}, setup).await
    }

    /// [`world`] with the pool's records under `root` and its policy changed by `edit`.
    async fn world_with(
        root: Option<PathBuf>,
        edit: impl FnOnce(&mut UploadPolicy),
        setup: impl FnOnce(&mut Chain, Address),
    ) -> World {
        world_probed(root, edit, None, setup).await
    }

    /// [`world_with`] with the router's view of the lock given by `probe` (else [`always_ours`]).
    async fn world_probed(
        root: Option<PathBuf>,
        edit: impl FnOnce(&mut UploadPolicy),
        probe: Option<LockProbe>,
        setup: impl FnOnce(&mut Chain, Address),
    ) -> World {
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
        let mut policy = UploadPolicy {
            keys: 1,
            start_tip_wei: 1_000_000,
            fixed_tip_wei: 10_000_000,
            tip_cap_wei: 1_000_000_000,
            floor_wei: 0,
            top_up_wei: 1,
            top_up_max_wei: 4,
            top_up_daily_wei: 24,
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
        let probe = probe.unwrap_or_else(always_ours);
        edit(&mut policy);
        let pool = UploaderPool::new(&client, policy.clone(), root, probe).unwrap();
        let key = pool.addresses()[0];
        setup(&mut stub.chain(), key);
        World {
            stub,
            pool,
            key,
            client,
            policy,
        }
    }

    fn always_ours() -> LockProbe {
        Arc::new(|_| {
            Box::pin(async {
                Ok(LockView {
                    ours: true,
                    clock_stopped: false,
                    cutoff: chain_now() + 3_600,
                    block: 0,
                })
            })
        })
    }

    /// The operator's figures of the funding tests: a 0.003 ETH floor, keys topped up to 0.01 ETH,
    /// to 0.04 ETH at most, 0.24 ETH in a day.
    fn funding_policy(p: &mut UploadPolicy) {
        p.floor_wei = 3 * ONE_ETH / 1_000;
        p.top_up_wei = ONE_ETH / 100;
        p.top_up_max_wei = 4 * p.top_up_wei;
        p.top_up_daily_wei = 24 * p.top_up_wei;
    }

    /// The transfers the staked key sent `key`, in wei.
    fn top_ups_to(c: &Chain, key: Address) -> Vec<U256> {
        c.transfers
            .iter()
            .filter(|(_, to, _)| *to == key)
            .map(|(_, _, v)| *v)
            .collect()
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

    /// An RPC that reports a base fee of 50 gwei makes twice a worst-case session cost 3 ETH. The
    /// transfer is sized from the operator's figures all the same: the base fee held to the fee
    /// ceiling, the key brought to four times its top-up level at most, once.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_top_up_is_sized_by_the_operators_figures_whatever_base_fee_the_rpc_reports() {
        let w = world_with(None, funding_policy, |c, key| {
            c.base_fee = 50_000_000_000;
            c.set_balance(key, 0, U256::ZERO);
        })
        .await;
        let f = w.pool.refresh_funding(true).await.unwrap();
        assert!(f.floor_wei > 3 * ONE_ETH, "the floor at 50 gwei: {f:?}");
        let cap = U256::from(w.policy.top_up_max_wei);
        assert_eq!(top_ups_to(&w.stub.chain(), w.key), vec![cap]);
        // Not a session's worth at that base fee: no hash claim counts on the key, and it is not
        // a stop of the top-ups either.
        assert_eq!((f.ready, f.stopped), (0, 0), "{f:?}");
        assert_eq!(f.least_wei, w.policy.top_up_max_wei);
        // It holds what a top-up gives: nothing more is sent, however often it is looked at.
        for _ in 0..2 {
            w.pool.refresh_funding(true).await.unwrap();
        }
        assert_eq!(top_ups_to(&w.stub.chain(), w.key), vec![cap]);
    }

    /// An RPC that keeps answering 0 for an uploader's balance gets one transfer, not one per
    /// pass: the first was mined, a read at its block does not show it, and nothing more goes to
    /// that key (its top-ups count as stopped, so no hash claim counts on it).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_mined_top_up_the_balance_never_shows_is_not_sent_again() {
        let w = world_with(None, funding_policy, |c, key| {
            c.set_balance(key, 0, U256::ZERO);
            c.balance_lie.insert(key, U256::ZERO);
        })
        .await;
        let level = U256::from(w.policy.top_up_wei);
        for pass in 0..3 {
            let f = w.pool.refresh_funding(true).await.unwrap();
            assert_eq!((f.ready, f.stopped), (0, 1), "pass {pass}: {f:?}");
            assert_eq!(
                top_ups_to(&w.stub.chain(), w.key),
                vec![level],
                "pass {pass}"
            );
        }
        // Its balance shows the transfer after all: the stop ends, and nothing more is needed.
        w.stub.chain().balance_lie.clear();
        let f = w.pool.refresh_funding(true).await.unwrap();
        assert_eq!((f.ready, f.stopped), (1, 0), "{f:?}");
        assert_eq!(top_ups_to(&w.stub.chain(), w.key), vec![level]);
    }

    /// A replica behind the top-up's block still reports the old balance. The next transfer is
    /// sized on a read at or after that block, so none is sent; nor while no such read is to be
    /// had.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_balance_read_behind_a_top_up_sends_no_second_one() {
        let w = world_with(None, funding_policy, |c, key| {
            c.set_balance(key, 0, U256::ZERO);
            c.balance_lag = 1_000_000;
        })
        .await;
        let level = U256::from(w.policy.top_up_wei);
        let f = w.pool.refresh_funding(true).await.unwrap();
        assert_eq!((f.ready, f.stopped), (1, 0), "{f:?}");
        assert_eq!(f.least_wei, w.policy.top_up_wei, "read at its block");
        for _ in 0..2 {
            let f = w.pool.refresh_funding(true).await.unwrap();
            assert_eq!((f.ready, f.stopped), (1, 0), "{f:?}");
        }
        assert_eq!(top_ups_to(&w.stub.chain(), w.key), vec![level]);
        // No replica has the block: nothing is decided, so nothing is sent.
        w.stub.chain().pinned_balance_fails = true;
        w.pool.refresh_funding(true).await.unwrap();
        assert_eq!(top_ups_to(&w.stub.chain(), w.key), vec![level]);
    }

    /// The node answers a top-up's send with an error after it took the transfer (a replica that
    /// forwards to the sequencer and then times out on it), and later balance reads come from a
    /// replica behind the transfer's block. The transfer stays on record, its fate is read at a
    /// pinned block, and no second one is sent, also once the staked key's nonces are re-synced
    /// (by its other transactions, or the nonce watchdog).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_top_up_taken_and_answered_with_an_error_is_not_sent_again() {
        let w = world_with(None, funding_policy, |c, key| {
            c.set_balance(key, 0, U256::ZERO);
            c.balance_lag = 1_000_000;
        })
        .await;
        let staked = w.client.address;
        w.stub.chain().taken_then_refused.insert((staked, 0));
        let level = U256::from(w.policy.top_up_wei);
        for pass in 0..3 {
            let _ = w.pool.refresh_funding(true).await;
            w.client.resync_nonce().await.ok();
            assert_eq!(
                top_ups_to(&w.stub.chain(), w.key),
                vec![level],
                "pass {pass}"
            );
        }
        let f = w.pool.refresh_funding(true).await.unwrap();
        assert_eq!((f.ready, f.stopped), (1, 0), "{f:?}");
    }

    /// The session's backlog reading goes out in the pacer's default lane, also from inside the
    /// held-lock lane the session runs in: it never takes that lane's turn from a fulfil's reading.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_sessions_backlog_reading_takes_the_default_lane() {
        use crate::rpc_meter::{with_lane, Lane};
        let reader = |p: &mut UploadPolicy| {
            p.backlog = BacklogSource::Reader(Arc::new(crate::da::BacklogReader::default()))
        };
        let w = world_with(None, reader, |_, _| {}).await;
        let before = w.client.rpc_lane_stats();
        let b = with_lane(Lane::HeldLock, w.pool.backlog()).await;
        assert_eq!(b, Backlog::Known(0));
        let after = w.client.rpc_lane_stats();
        assert_eq!(
            after.dispatched(Lane::HeldLock),
            before.dispatched(Lane::HeldLock),
            "a request of the reading went out in the held-lock lane"
        );
        assert!(
            after.dispatched(Lane::Default) >= before.dispatched(Lane::Default) + 2,
            "{before:?} -> {after:?}"
        );
    }

    /// The record of top-ups is there and cannot be read (another program holds it; here its path
    /// is a directory): nothing is written over it, no top-up is sent and the key's top-ups count
    /// as stopped, until it reads again.
    #[tokio::test(flavor = "multi_thread")]
    async fn no_top_up_is_sent_while_the_record_cannot_be_read() {
        let root = std::env::temp_dir().join(format!("pq-unread-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let path = top_ups::ledger_path(&root, CHAIN_ID);
        std::fs::create_dir_all(&path).unwrap();
        let w = world_with(Some(root.clone()), funding_policy, |c, key| {
            c.set_balance(key, 0, U256::ZERO)
        })
        .await;
        for _ in 0..2 {
            let f = w.pool.refresh_funding(true).await.unwrap();
            assert_eq!((f.ready, f.stopped), (0, 1), "{f:?}");
        }
        assert!(top_ups_to(&w.stub.chain(), w.key).is_empty());
        assert!(path.is_dir(), "written over");
        // It reads again (no record at all now): the key is topped up.
        std::fs::remove_dir(&path).unwrap();
        let f = w.pool.refresh_funding(true).await.unwrap();
        assert_eq!((f.ready, f.stopped), (1, 0), "{f:?}");
        assert_eq!(
            top_ups_to(&w.stub.chain(), w.key),
            vec![U256::from(w.policy.top_up_wei)]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The record of top-ups was written by a newer release (a rollback): it may hold that
    /// release's pending transfer and the day's totals, so it is neither set aside nor written
    /// over, and no top-up is sent while it is there. Before, it was set aside and replaced by an
    /// empty record, and the key was sent another transfer at once.
    #[tokio::test(flavor = "multi_thread")]
    async fn no_top_up_is_sent_while_the_record_is_a_newer_releases() {
        let root = std::env::temp_dir().join(format!("pq-newer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let path = top_ups::ledger_path(&root, CHAIN_ID);
        let newer = br#"{"version":2,"sent":[]}"#;
        std::fs::write(&path, newer).unwrap();
        let w = world_with(Some(root.clone()), funding_policy, |c, key| {
            c.set_balance(key, 0, U256::ZERO)
        })
        .await;
        for _ in 0..2 {
            let f = w.pool.refresh_funding(true).await.unwrap();
            assert_eq!((f.ready, f.stopped), (0, 1), "{f:?}");
        }
        assert!(top_ups_to(&w.stub.chain(), w.key).is_empty());
        assert_eq!(std::fs::read(&path).unwrap(), newer, "written over");
        let ledgers = std::fs::read_dir(&root)
            .unwrap()
            .filter(|e| {
                let name = e.as_ref().unwrap().file_name();
                name.to_string_lossy().starts_with("top-ups-")
            })
            .count();
        assert_eq!(ledgers, 1, "set aside");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A key that spends what it is sent is refilled, up to its 24-hour total; then its top-ups
    /// stop, and a restart remembers what was sent.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_key_is_sent_no_more_than_its_daily_total() {
        let root = std::env::temp_dir().join(format!("pq-daily-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let edit = |p: &mut UploadPolicy| {
            funding_policy(p);
            p.top_up_daily_wei = 2 * p.top_up_wei;
        };
        let w = world_with(Some(root.clone()), edit, |c, key| {
            c.set_balance(key, 0, U256::ZERO)
        })
        .await;
        let level = U256::from(w.policy.top_up_wei);
        let spend_all = || {
            let head = w.stub.head();
            w.stub.chain().set_balance(w.key, head, U256::ZERO);
        };
        for sent in 1..=2 {
            let f = w.pool.refresh_funding(true).await.unwrap();
            assert_eq!((f.ready, f.stopped), (1, 0), "{f:?}");
            assert_eq!(top_ups_to(&w.stub.chain(), w.key).len(), sent);
            // Its sessions spend it (a real spend: every read shows it).
            spend_all();
        }
        let f = w.pool.refresh_funding(true).await.unwrap();
        assert_eq!((f.ready, f.stopped), (0, 1), "{f:?}");
        assert_eq!(top_ups_to(&w.stub.chain(), w.key), vec![level, level]);
        // The next run reads the same record: still nothing.
        let again = UploaderPool::new(
            &w.client,
            w.policy.clone(),
            Some(root.clone()),
            always_ours(),
        )
        .unwrap();
        let f = again.refresh_funding(true).await.unwrap();
        assert_eq!((f.ready, f.stopped), (0, 1), "{f:?}");
        assert_eq!(top_ups_to(&w.stub.chain(), w.key).len(), 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The staked key keeps what the fulfils of the locks it holds need: no top-up out of that,
    /// and one as soon as it can spare it.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_staked_key_keeps_what_its_held_locks_need() {
        let World {
            stub,
            pool,
            key,
            client,
            policy,
        } = world_with(None, funding_policy, |c, key| {
            c.set_balance(key, 0, U256::ZERO)
        })
        .await;
        // 0.0105 ETH: a top-up (0.01) fits, but not beside the fulfils of 200 locks (10M gas each
        // at 0.02 gwei: 0.04 ETH).
        stub.chain()
            .set_balance(client.address, 0, U256::from(105 * ONE_ETH / 10_000));
        let locks = Arc::new(std::sync::atomic::AtomicUsize::new(200));
        let held = locks.clone();
        let pool = pool.keeping_for(Arc::new(move || {
            let held = held.clone();
            Box::pin(async move { held.load(std::sync::atomic::Ordering::SeqCst) })
        }));
        for _ in 0..2 {
            let f = pool.refresh_funding(true).await.unwrap();
            assert_eq!((f.ready, f.stopped), (0, 1), "{f:?}");
        }
        assert!(top_ups_to(&stub.chain(), key).is_empty());
        // The locks are settled: the top-up goes.
        locks.store(0, std::sync::atomic::Ordering::SeqCst);
        let f = pool.refresh_funding(true).await.unwrap();
        assert_eq!((f.ready, f.stopped), (1, 0), "{f:?}");
        assert_eq!(
            top_ups_to(&stub.chain(), key),
            vec![U256::from(policy.top_up_wei)]
        );
    }

    /// The final chunk is mined but its receipt never shows (the node dropped it, a replica
    /// lacks it): its nonce counts as used by a transaction this run holds no receipt for. The
    /// session is complete all the same, and the upload ends with the fact, read at a block no
    /// older than that: the block the stage cites, with no second read pinned at the last
    /// receipt it did see.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_final_chunk_whose_receipt_never_shows_still_ends_with_the_fact() {
        let w = world(|c, key| {
            c.counts.insert(key, 0);
            // The opening and two chunks at 0..2, the withheld chunk at 3.
            c.unreceipted.insert((key, 3));
        })
        .await;
        let s = session("taken-final");
        let started = Instant::now();
        let up = w.pool.upload(&s).await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(30));
        assert_eq!(
            up.txs.len(),
            3,
            "the final chunk has no receipt: {:?}",
            up.txs
        );
        assert!(up.txs.iter().all(|t| !t.what.contains("final chunk")));
        let c = w.stub.chain();
        assert_eq!(c.facts.get(&s.claim).copied(), Some(up.fact_block));
        assert!(up.fact_block >= up.txs.last().unwrap().block);
        assert!(!up.already_verified);
        // The session read as complete, so the chunk was not sent again at the next nonce.
        let finals: Vec<u64> = c
            .sent
            .iter()
            .filter(|(.., input)| {
                IRiscZeroStarkFacts::verifyQueriesCall::abi_decode(input)
                    .is_ok_and(|q| q.queryMask == 1 << 16)
            })
            .map(|(_, nonce, ..)| *nonce)
            .collect();
        assert!(
            !finals.is_empty() && finals.iter().all(|n| *n == 3),
            "{finals:?}"
        );
        one_payload_per_nonce(&c, w.key);
    }

    /// A session whose transactions' records cannot be written (here the job's record directory
    /// is a file; on Windows another program holding a record open does the same) goes on from
    /// the records kept in memory, its fee bumps included, and ends with its fact: it used to end
    /// at the first record, and the lock was released with its proof done.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_session_whose_records_cannot_be_written_still_ends_with_the_fact() {
        let root = std::env::temp_dir().join(format!("pq-unwritable-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let s = session("unwritable");
        std::fs::write(root.join(format!("{:x}", s.job_id)), b"not a directory").unwrap();
        let w = world_with(
            Some(root.clone()),
            |_| {},
            |c, key| {
                c.counts.insert(key, 0);
                // Below it a transaction pools and is not mined: each needs a fee bump.
                c.min_tip = 5_000_000;
            },
        )
        .await;
        let started = Instant::now();
        let up = tokio::time::timeout(Duration::from_secs(60), w.pool.upload(&s))
            .await
            .expect("the session ends")
            .expect("the session goes on from memory");
        assert!(started.elapsed() < Duration::from_secs(45));
        assert_ne!(up.fact_block, 0);
        assert!(up.txs.iter().any(|t| t.bumps >= 1), "{:?}", up.txs);
        let c = w.stub.chain();
        assert_eq!(c.facts.get(&s.claim).copied(), Some(up.fact_block));
        one_payload_per_nonce(&c, w.key);
        drop(c);
        assert!(record::scan(&root).is_empty(), "nothing could be written");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The uploader's latency counts chain blocks from the head its first broadcast saw: whole
    /// blocks, whatever the host's clock did meanwhile (it was host seconds, a sleep or an outage
    /// while a transaction was out included, and with fewer than 20 samples the p95 was the
    /// largest). One session's samples give no figure yet; samples over six hours old drop out.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_latency_counts_blocks_and_ages_out() {
        let w = world(|c, key| {
            c.counts.insert(key, 0);
        })
        .await;
        w.pool.upload(&session("latency-1")).await.unwrap();
        let n = w.pool.stats.lock().unwrap().latencies.len();
        assert!(n > 0 && n < rules::LATENCY_MIN_SAMPLES, "{n}");
        assert_eq!(w.pool.latency_p95(), None, "too few for a figure");
        w.pool.upload(&session("latency-2")).await.unwrap();
        let p = w.pool.latency_p95().expect("two sessions' samples");
        let block = rules::BLOCK_SECS as f64;
        assert!(p >= block && p % block == 0.0, "{p}");
        assert!(p <= rules::LATENCY_CLAMP_SECS, "{p}");
        {
            let mut s = w.pool.stats.lock().unwrap();
            let old = chain_now() - rules::LATENCY_MAX_AGE_SECS - 1;
            for (at, _) in s.latencies.iter_mut() {
                *at = old;
            }
        }
        assert_eq!(w.pool.latency_p95(), None, "aged out");
    }

    /// Records another chain's run left under the same home (the uploader keys are the same on
    /// every chain) are not this chain's pending nonces: the pool settles nothing for them, the
    /// session starts at the chain's own count, and the files stay.
    #[tokio::test(flavor = "multi_thread")]
    async fn records_signed_for_another_chain_are_not_pending_here() {
        let root = std::env::temp_dir().join(format!("pq-chains-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let operator = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x22)).unwrap();
        let uploader = derive_uploader(&operator, 0).unwrap();
        let old_job = B256::repeat_byte(0x0d);
        let record_for = |chain_id: u64, nonce: u64| {
            let mut tx = TxEip1559 {
                chain_id,
                nonce,
                gas_limit: 21_000,
                max_fee_per_gas: 20_000_000,
                max_priority_fee_per_gas: 10_000_000,
                to: To::Call(uploader.address()),
                value: U256::ZERO,
                access_list: Default::default(),
                input: Bytes::new(),
            };
            let sig = uploader.sign_transaction_sync(&mut tx).unwrap();
            TxRecord {
                job_id: old_job,
                key: uploader.address(),
                nonce,
                kind: TxKind::Fill,
                what: "self-transfer".into(),
                mask: 0,
                session_id: B256::ZERO,
                raw: TxEnvelope::from(tx.into_signed(sig)).encoded_2718().into(),
            }
        };
        // Three from another network, one of this chain's own.
        for nonce in 0..3 {
            record::write(&root, &record_for(1, nonce)).unwrap();
        }
        record::write(&root, &record_for(CHAIN_ID, 5)).unwrap();
        let w = world_with(
            Some(root.clone()),
            |_| {},
            |c, key| {
                c.counts.insert(key, 0);
            },
        )
        .await;
        assert_eq!(w.key, uploader.address());
        let kept: Vec<u64> = w.pool.recorded().iter().map(|r| r.nonce).collect();
        assert_eq!(kept, vec![5], "only this chain's record is pending");
        assert_eq!(record::scan(&root).len(), 4, "the others stay on disk");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Every session call is simulated at the block its session was read at, never at a replica's
    /// latest: one behind our last receipt would otherwise answer `UnknownSession` for an open
    /// session, which is taken for the verifier's answer.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_session_call_is_simulated_at_the_block_the_session_was_read_at() {
        let w = world(|c, key| {
            c.counts.insert(key, 0);
        })
        .await;
        let s = session("pinned-simulation");
        w.pool.upload(&s).await.unwrap();
        let c = w.stub.chain();
        // The opening and the two chunks before the withheld one, which is never simulated.
        assert_eq!(c.simulated_at.len(), 3, "{:?}", c.simulated_at);
        for at in &c.simulated_at {
            let n = at
                .as_str()
                .and_then(|h| u64::from_str_radix(h.strip_prefix("0x")?, 16).ok());
            assert!(n.is_some(), "simulated at {at}, not at a block number");
        }
    }

    /// A lock read that fails a few times in a row once the session is under way (429s, a
    /// replica's "header not found") is read again with a growing pause, not taken at the third
    /// failure for an unreadable lock that hands the stage back.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_lock_read_that_fails_for_a_while_is_waited_out() {
        let reads = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let r = reads.clone();
        let probe: LockProbe = Arc::new(move |_| -> BoxFuture<'static, Result<LockView>> {
            let n = r.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                // The first read answers; the three after it (the read before the first send) fail,
                // as many as the lock used to be read before it was given up.
                if (1..=3).contains(&n) {
                    anyhow::bail!("HTTP 429 Too Many Requests");
                }
                Ok(LockView {
                    ours: true,
                    clock_stopped: false,
                    cutoff: chain_now() + 3_600,
                    block: 0,
                })
            })
        });
        let w = world_probed(
            None,
            |_| {},
            Some(probe),
            |c, key| {
                c.counts.insert(key, 0);
            },
        )
        .await;
        let s = session("probe-waits");
        let started = Instant::now();
        let up = w
            .pool
            .upload(&s)
            .await
            .expect("waited out, not handed back");
        assert!(
            started.elapsed() >= Duration::from_secs(14),
            "2, 4 and 8 s between the reads"
        );
        assert!(reads.load(std::sync::atomic::Ordering::SeqCst) > 3);
        assert_eq!(
            w.stub.chain().facts.get(&s.claim).copied(),
            Some(up.fact_block)
        );
    }

    /// A job-path send is recorded as ours at its nonce before it goes out: one whose answer is lost
    /// (it may be pooled) is the key's live send there at once, for the gap watchdog to send again
    /// rather than replace; one the node refuses leaves what was recorded there before.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_send_whose_answer_is_lost_is_already_recorded_as_ours() {
        let w = world(|c, _| c.lost_answers = true).await;
        let me = w.client.address;
        let send = |n: u64, tip: u128| {
            TransactionRequest::default()
                .from(me)
                .to(me)
                .nonce(n)
                .gas_limit(21_000)
                .max_fee_per_gas(2_000_000_000)
                .max_priority_fee_per_gas(tip)
                .value(U256::ZERO)
        };
        let n = w.client.reserve_nonce().await.unwrap();
        assert!(w.client.send_call(n, send(n, 1_000_000)).await.is_err());
        let first = w
            .client
            .live_send(n)
            .expect("recorded before the answer")
            .hash;
        // A re-bid the node refuses: the first bid stays the record.
        {
            let mut c = w.stub.chain();
            c.lost_answers = false;
            c.refuse = Some("replacement transaction underpriced");
        }
        assert!(w.client.send_call(n, send(n, 1_050_000)).await.is_err());
        assert_eq!(w.client.live_send(n).map(|s| s.hash), Some(first));
        // A refused first send at a nonce leaves nothing recorded there.
        let m = w.client.reserve_nonce().await.unwrap();
        assert!(w.client.send_call(m, send(m, 1_000_000)).await.is_err());
        assert!(w.client.live_send(m).is_none());
    }

    /// At start a transaction of the key that no record names and the node shows pending (a
    /// previous run's whose record was lost) is settled too: waited for, then displaced by a
    /// self-transfer, so that it holds no later nonce of the key.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pending_nonce_with_no_record_is_settled_at_start() {
        let w = world_with(
            None,
            |p| p.settle_timeout = Duration::from_secs(2),
            |c, key| {
                c.counts.insert(key, 0);
                c.unknown_pending.insert(key, 1);
            },
        )
        .await;
        w.pool.recover().await;
        let c = w.stub.chain();
        assert_eq!(c.counts.get(&w.key).copied(), Some(1), "nonce 0 settled");
        assert_eq!(c.unknown_pending.get(&w.key).copied(), Some(0));
        assert!(c
            .sent
            .iter()
            .any(|(from, n, .., input)| *from == w.key && *n == 0 && input.is_empty()));
    }

    /// A recorded session transaction of a lock already past its exit point (a start long after
    /// its cutoff, before anyone slashed it) is not paid for again, as no fulfil can use the
    /// session: its nonce is filled with a self-transfer. The same record of a lock with time left
    /// goes again as it is.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_recorded_chunk_of_a_lock_past_its_exit_is_not_sent_again() {
        for past in [true, false] {
            let root =
                std::env::temp_dir().join(format!("pq-past-exit-{past}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let operator = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x22)).unwrap();
            let uploader = derive_uploader(&operator, 0).unwrap();
            let input = Bytes::from(vec![0x5A; 64]);
            let mut tx = TxEip1559 {
                chain_id: CHAIN_ID,
                nonce: 0,
                gas_limit: 1_500_000,
                max_fee_per_gas: 20_000_000,
                max_priority_fee_per_gas: 10_000_000,
                to: To::Call(FACTS),
                value: U256::ZERO,
                access_list: Default::default(),
                input: input.clone(),
            };
            let sig = uploader.sign_transaction_sync(&mut tx).unwrap();
            record::write(
                &root,
                &TxRecord {
                    job_id: B256::repeat_byte(0x0e),
                    key: uploader.address(),
                    nonce: 0,
                    kind: TxKind::Chunk,
                    what: "chunk".into(),
                    mask: 0b11,
                    session_id: B256::repeat_byte(0x5E),
                    raw: TxEnvelope::from(tx.into_signed(sig)).encoded_2718().into(),
                },
            )
            .unwrap();
            let cutoff = if past {
                chain_now().saturating_sub(60)
            } else {
                chain_now() + 3_600
            };
            let probe: LockProbe = Arc::new(move |_| -> BoxFuture<'static, Result<LockView>> {
                Box::pin(async move {
                    Ok(LockView {
                        ours: true,
                        clock_stopped: false,
                        cutoff,
                        block: 0,
                    })
                })
            });
            let w = world_probed(
                Some(root.clone()),
                |_| {},
                Some(probe),
                |c, key| {
                    c.counts.insert(key, 0);
                },
            )
            .await;
            w.pool.recover().await;
            let c = w.stub.chain();
            assert_eq!(
                c.counts.get(&w.key).copied(),
                Some(1),
                "past {past}: settled"
            );
            let at0: Vec<&Bytes> = c
                .sent
                .iter()
                .filter(|(from, n, ..)| *from == w.key && *n == 0)
                .map(|(.., i)| i)
                .collect();
            if past {
                assert!(
                    !at0.is_empty() && at0.iter().all(|i| i.is_empty()),
                    "the chunk of a lock past its exit went again: {at0:?}"
                );
            } else {
                assert!(
                    at0.iter().any(|i| **i == input),
                    "the chunk of a live lock was not sent again: {at0:?}"
                );
            }
            drop(c);
            let _ = std::fs::remove_dir_all(&root);
        }
    }
}
