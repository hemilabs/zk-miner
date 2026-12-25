use alloy::primitives::{Address, B256};
use alloy::providers::Provider;
use alloy::rpc::types::{Filter, Log};
use anyhow::Result;
use tokio::sync::mpsc;
use tokio::time::{interval, Duration};

use crate::client::ChainClient;

/// Events emitted by the job monitor.
#[derive(Debug, Clone)]
pub enum MonitorEvent {
    /// A new job was submitted targeting RISC Zero.
    JobSubmitted {
        job_id: B256,
        proof_system_id: B256,
        caller: Address,
        program_id: B256,
        descriptor_hash: B256,
        deposited_amount: u128,
        min_price: u128,
        max_price: u128,
        fulfillment_timeout: u64,
    },
    /// A job was claimed.
    JobClaimed {
        job_id: B256,
        prover: Address,
        settled_price: u128,
        lock_deadline: u64,
    },
    /// A job was fulfilled.
    JobFulfilled {
        job_id: B256,
        prover: Address,
        payout: u128,
    },
    /// A job was released.
    JobReleased {
        job_id: B256,
        prover: Address,
        penalty: u128,
    },
    /// A job was reopened (prover slashed).
    JobReopened {
        job_id: B256,
        slashed_prover: Address,
        slashed_amount: u128,
    },
    /// A job was cancelled by its submitter (terminal — prover stays ZERO, so a
    /// per-tick prover check alone never evicts it from the candidate set).
    JobCancelled { job_id: B256, caller: Address },
    /// Every event up to the startup head has been delivered: events received BEFORE this one are
    /// the startup backfill (HISTORY — mostly settled jobs), events after it are live. Sent once.
    BackfillComplete,
    /// Monitor error (non-fatal).
    Error(String),
}

// Canonical topic0 hashes (see HemiProveBase.sol; VerifierTrust enum = uint8). Computed
// once — parse_monitor_log compares against these for every log. Test-pinned against the
// bindings' SolEvent::SIGNATURE_HASH so signature drift fails CI instead of silently
// ignoring the event class.
static JOB_SUBMITTED_TOPIC0: std::sync::LazyLock<B256> = std::sync::LazyLock::new(|| {
    alloy::primitives::keccak256(
        "JobSubmitted(bytes32,bytes32,address,bytes32,bytes32,uint96,uint96,uint96,uint40,uint8)",
    )
});
static JOB_CLAIMED_TOPIC0: std::sync::LazyLock<B256> = std::sync::LazyLock::new(|| {
    alloy::primitives::keccak256("JobClaimed(bytes32,address,address,uint96,uint96,uint40)")
});
static JOB_CANCELLED_TOPIC0: std::sync::LazyLock<B256> = std::sync::LazyLock::new(|| {
    alloy::primitives::keccak256("JobCancelled(bytes32,address,uint256,uint256)")
});

/// Canonical topic0 for JobSubmitted.
pub(crate) fn job_submitted_topic0() -> B256 {
    *JOB_SUBMITTED_TOPIC0
}

/// Canonical topic0 for JobClaimed.
pub(crate) fn job_claimed_topic0() -> B256 {
    *JOB_CLAIMED_TOPIC0
}

/// Canonical topic0 for JobCancelled.
pub(crate) fn job_cancelled_topic0() -> B256 {
    *JOB_CANCELLED_TOPIC0
}

/// Job monitor that watches for new RISC Zero jobs via polling eth_getLogs.
pub struct JobMonitor {
    client: ChainClient,
    poll_interval: Duration,
    /// Only watch for this proof system.
    /// If `Some`, the monitor only surfaces jobs for this proof system.
    /// If `None`, the monitor surfaces ALL JobSubmitted events regardless of
    /// backend; the brain filters by looking up `resolve_backend` later.
    proof_system_filter: Option<B256>,
    /// Blocks to rewind the initial start block by, so the first poll backfills
    /// jobs that were already Open when the miner started (it otherwise only sees
    /// jobs submitted after it began polling). 0 = forward-only.
    backfill_blocks: u64,
    /// When a block passed unread is asked for again, and paged.
    gap: GapTiming,
}

impl JobMonitor {
    /// When a block the endpoint refused is asked for again and when it is paged
    /// ([`GapTiming::default`] unless set).
    pub fn with_gap_timing(mut self, gap: GapTiming) -> Self {
        self.gap = gap;
        self
    }

    /// Rewind the monitor's start block by `blocks` so it backfills already-open
    /// jobs on the first poll.
    pub fn with_backfill(mut self, blocks: u64) -> Self {
        self.backfill_blocks = blocks;
        self
    }

    /// Watch jobs for every proof system our workers support (risc0, sp1, openvm).
    /// The brain drops events whose proof system doesn't map to a known backend.
    pub fn new(client: ChainClient) -> Self {
        Self {
            client,
            poll_interval: Duration::from_secs(5),
            proof_system_filter: None,
            backfill_blocks: 0,
            gap: GapTiming::default(),
        }
    }

    /// Watch only a specific proof system.
    pub fn for_proof_system(client: ChainClient, proof_system_id: B256) -> Self {
        Self {
            client,
            poll_interval: Duration::from_secs(5),
            proof_system_filter: Some(proof_system_id),
            backfill_blocks: 0,
            gap: GapTiming::default(),
        }
    }

    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }

    /// Start monitoring, sending events to the provided channel.
    /// Runs until the sender is dropped or an unrecoverable error occurs.
    pub async fn run(self, tx: mpsc::Sender<MonitorEvent>) -> Result<()> {
        let mut poll_timer = interval(self.poll_interval);
        // One poll after a stall (a sleep of the PC, which Windows' clock counts), not one per
        // poll missed back to back.
        poll_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Do NOT seed last_block from a failed head fetch. `unwrap_or(0)` would
        // make last_block ≈ 0, so the first get_logs queries a genesis..head range that
        // every provider rejects on size — immediate, permanent blindness. Retry the
        // head read until it succeeds so backfill anchors to the real head.
        let head = loop {
            match self.client.get_block_number().await {
                Ok(b) => break b,
                Err(e) => {
                    tracing::warn!("monitor: startup get_block_number failed ({e:#}); retrying");
                    poll_timer.tick().await;
                }
            }
        };
        // Rewind so the first poll backfills jobs already Open at startup.
        // ...but never below the deployment's first block (no HemiProve log exists there). A
        // "rewind to the deployment" default (u64::MAX) on a chain with NO known first block would mean
        // scanning from genesis: cap it at a bounded window instead.
        const UNKNOWN_DEPLOYMENT_BACKFILL: u64 = 5_000;
        let backfill = if self.backfill_blocks == u64::MAX && self.client.scan_from_block == 0 {
            UNKNOWN_DEPLOYMENT_BACKFILL
        } else {
            self.backfill_blocks
        };
        let mut last_block = scanned_through_at_start(head, backfill, self.client.scan_from_block);
        // The head at startup: JobClaimed events at or below this block
        // are HISTORICAL and must not prune (see the suppression in the log loop).
        let startup_head = head;

        tracing::info!(
            "Job monitor started, polling every {:?} from block {} (head {}, backfill {} blocks)",
            self.poll_interval,
            last_block + 1,
            head,
            head - last_block,
        );

        // 429 circuit-breaker for the monitor: while the endpoint is rate-limiting,
        // stretch the effective poll cadence (get_block_number + get_logs are among the
        // heavier requests) to MONITOR_RATE_LIMITED_POLL, but query IMMEDIATELY on the clear
        // edge so a job that arrived during the storm is picked up promptly. New-job
        // detection is slower during a storm — acceptable, since the brain pauses claims then
        // anyway. The chunk ratchet / last_block advancement are unchanged.
        const MONITOR_RATE_LIMITED_POLL: Duration = Duration::from_secs(30);
        const MONITOR_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(30);
        let mut last_query = tokio::time::Instant::now();
        let mut backfill_announced = false;
        let mut window = LogWindow::new();
        let mut skipped = Skipped::default();

        loop {
            // The backfill range is fully delivered once `last_block` reaches the startup head.
            if !backfill_announced && last_block >= startup_head {
                backfill_announced = true;
                if tx.send(MonitorEvent::BackfillComplete).await.is_err() {
                    return Ok(());
                }
            }
            poll_timer.tick().await;

            // Skip this tick's query only while STILL rate-limited AND we polled recently.
            // The clear edge needs no special case: the instant `rate_limited` goes false the
            // guard short-circuits, so the very next tick queries immediately (a job that
            // arrived during the storm is picked up right after it clears).
            let rate_limited = self
                .client
                .rpc_meter()
                .rate_limited_within(MONITOR_RATE_LIMIT_WINDOW);
            if rate_limited && last_query.elapsed() < MONITOR_RATE_LIMITED_POLL {
                continue;
            }
            last_query = tokio::time::Instant::now();

            let current_block = match self.client.get_block_number().await {
                Ok(b) => b,
                Err(e) => {
                    let _ = tx
                        .send(MonitorEvent::Error(format!(
                            "Failed to get block number: {}",
                            e
                        )))
                        .await;
                    continue;
                }
            };
            // Share the head with other tasks so they don't each poll block number.
            self.client.set_head_block(current_block);

            // The blocks passed unread earlier, asked for again when due.
            if !self.read_skipped(&mut skipped, startup_head, &tx).await {
                return Ok(());
            }

            if current_block <= last_block {
                continue;
            }
            tracing::debug!(
                "monitor: new blocks {}..={current_block}, querying {} on {}",
                last_block + 1,
                if self.proof_system_filter.is_some() {
                    "JobSubmitted"
                } else {
                    "JobSubmitted/JobClaimed/JobCancelled"
                },
                self.client.hemi_prove
            );

            // Query in bounded CHUNKs, advancing last_block per SUCCESSFUL chunk.
            // A single unchunked get_logs never advances last_block on error, so
            // during any outage the [last_block+1, current] range ratchets upward until it
            // permanently exceeds the provider's block-range/result cap — then every poll
            // fails on size FOREVER, even after the RPC recovers. Chunking caps each
            // request at CHUNK blocks (always under the cap) and, on a mid-range failure,
            // keeps the progress from the chunks that DID succeed so the range can't grow.
            // Matches find_locked_jobs.
            //
            // The window itself adapts ([`LogWindow`]): a range that fails is halved, down to one
            // block, and grown back after clean reads. A fixed window that the endpoint refused
            // (its result or size cap: anyone can add to these events) was asked for again
            // unchanged, for ever: one over-full stretch of history stopped job discovery, also
            // after a restart, which reads the same history again.
            let mut start = last_block + 1;
            while start <= current_block {
                let end = window.end(start, current_block);
                let filter = self.log_filter(start, end);

                match self.client.provider.get_logs(&filter).await {
                    Ok(logs) => {
                        tracing::debug!(
                            "monitor: get_logs {start}..={end} returned {} logs",
                            logs.len()
                        );
                        if !self.deliver(logs, startup_head, &tx).await {
                            return Ok(());
                        }
                        window.on_ok();
                        last_block = end; // advance per successful chunk
                        start = end + 1;
                    }
                    Err(e) => {
                        let refused = refused_the_range(&e);
                        // One block the endpoint has refused poll after poll. Move past it only
                        // when another block reads now (so it is this block, not the endpoint),
                        // and ask for it again later: a job submitted in it is not seen until it
                        // reads. Paged once it has been refused for a while.
                        let now = tokio::time::Instant::now();
                        if let Some((block, since)) = window.on_failed(start, end, refused, now) {
                            let other = block.saturating_sub(1);
                            let reads_elsewhere = other != block
                                && self
                                    .client
                                    .provider
                                    .get_logs(&self.log_filter(other, other))
                                    .await
                                    .is_ok();
                            if reads_elsewhere {
                                tracing::warn!(
                                    "monitor: the endpoint cannot return the HemiProve events of \
                                     block {block} ({e}), though it returns block {other}'s: moving \
                                     past it, and asking for it again in {} s",
                                    self.gap.retry_first.as_secs()
                                );
                                let dropped = skipped.add(block, since, now, self.gap);
                                if skipped.page_now(block, now, self.gap) {
                                    let gap = refused_block_gap(&skipped, block, now, &e);
                                    tracing::error!("PAGE: {gap}");
                                    let _ = tx.send(MonitorEvent::Error(gap)).await;
                                }
                                if let Some(lowest) = dropped {
                                    let gap = format!(
                                        "LOG-GAP — {MAX_SKIPPED} blocks whose HemiProve events the \
                                         endpoint would not return wait to be read again: block \
                                         {lowest}, the lowest, is no longer asked for, and a job \
                                         submitted in it is not seen by this miner until a restart \
                                         reads it again. Check the endpoint of [chain] rpc_url."
                                    );
                                    tracing::error!("PAGE: {gap}");
                                    let _ = tx.send(MonitorEvent::Error(gap)).await;
                                }
                                last_block = block;
                                start = block + 1;
                                continue;
                            }
                        }
                        // A range of several blocks the endpoint refused: ask again now, for half
                        // of it. (A transport failure or a rate limit waits for the next poll.)
                        if refused && end > start {
                            tracing::warn!(
                                "monitor: the endpoint refused the logs of blocks {start}..={end} \
                                 ({e}); asking for {} block(s) at a time",
                                window.size
                            );
                            continue;
                        }
                        let _ = tx
                            .send(MonitorEvent::Error(format!(
                                "Failed to get logs {start}..={end}: {}",
                                e
                            )))
                            .await;
                        // Stop this poll; retry from the FAILED block next poll (in a smaller
                        // window after a failed range). last_block has already advanced past the
                        // successful chunks, so the range never grows.
                        break;
                    }
                }
            }
        }
    }

    /// The request for the router's events in blocks `from..=to`. It watches JobClaimed and
    /// JobCancelled too (one widened topic0 array, the same single request) so the brain can
    /// prune foreign-claimed and cancelled jobs from the candidate set purely from log data, ONLY
    /// when no proof-system filter is set (the run path: the brain filters by resolve_backend at
    /// ingest). With a proof-system filter, topic2 means proofSystemId ONLY for JobSubmitted (it
    /// is prover/caller for the other events), so combining them in one query would silently
    /// mis-filter: that mode keeps the single-event query.
    fn log_filter(&self, from: u64, to: u64) -> Filter {
        let filter = Filter::new()
            .address(self.client.hemi_prove)
            .from_block(from)
            .to_block(to);
        match self.proof_system_filter {
            Some(ps) => filter.event_signature(job_submitted_topic0()).topic2(ps),
            None => filter.event_signature(vec![
                job_submitted_topic0(),
                job_claimed_topic0(),
                job_cancelled_topic0(),
            ]),
        }
    }

    /// Send the events of one answered request to `tx`; `false` once the channel is closed.
    async fn deliver(
        &self,
        logs: Vec<Log>,
        startup_head: u64,
        tx: &mpsc::Sender<MonitorEvent>,
    ) -> bool {
        for log in logs {
            let topic0 = log.topics().first().copied();
            // Cache jobId → submitting tx hash for the descriptor fast path. Free: the log already
            // carries both (topic1 = jobId). Populated for BOTH the live poll and the startup
            // backfill. GATED on topic0 == JobSubmitted: with the widened filter, a
            // JobClaimed/JobCancelled log's tx is the claim/cancel tx, NOT the submit tx — caching
            // it would poison the fast path (the hash-verify fallback would catch it, but every
            // lookup for that job would then waste the fast path).
            if topic0 == Some(job_submitted_topic0()) {
                if let Some(txh) = log.transaction_hash {
                    if let Some(jid) = log.topics().get(1) {
                        self.client.note_submit_tx(*jid, txh);
                    }
                }
            }
            if let Some(event) = parse_monitor_log(&log) {
                // Claims are NON-terminal: releaseJob and slashAndReopen reset a job to Open
                // (with a boosted bonus). A historical JobClaimed replayed through the startup
                // backfill says NOTHING about current state — pruning on it would permanently drop
                // a claimed-then-reopened job on every restart. Suppress backfill-range JobClaimed
                // (block <= startup head; missing block number → suppress, fail-safe = don't
                // prune). LIVE claims prune as designed. JobCancelled stays unconditional:
                // Cancelled is terminal — no contract path resets it.
                if matches!(event, MonitorEvent::JobClaimed { .. })
                    && log.block_number.is_none_or(|b| b <= startup_head)
                {
                    continue;
                }
                if tx.send(event).await.is_err() {
                    tracing::info!("Monitor channel closed, stopping");
                    return false;
                }
            }
        }
        true
    }

    /// Ask again for the blocks passed unread whose turn has come ([`Skipped`]); a block that
    /// reads now has its events sent like any other. `false` once the channel is closed.
    async fn read_skipped(
        &self,
        skipped: &mut Skipped,
        startup_head: u64,
        tx: &mpsc::Sender<MonitorEvent>,
    ) -> bool {
        let now = tokio::time::Instant::now();
        for block in skipped.due(now) {
            match self
                .client
                .provider
                .get_logs(&self.log_filter(block, block))
                .await
            {
                Ok(logs) => {
                    skipped.read(block);
                    tracing::info!(
                        "monitor: block {block}, passed unread earlier, is read now ({} log(s))",
                        logs.len()
                    );
                    if !self.deliver(logs, startup_head, tx).await {
                        return false;
                    }
                }
                Err(e) => {
                    let refused = refused_the_range(&e);
                    tracing::debug!("monitor: block {block}, passed unread earlier: still {e}");
                    if skipped.not_read(block, refused, now, self.gap) {
                        let gap = refused_block_gap(skipped, block, now, &e);
                        tracing::error!("PAGE: {gap}");
                        let _ = tx.send(MonitorEvent::Error(gap)).await;
                    }
                }
            }
        }
        true
    }
}

/// The `LOG-GAP` page of a block passed unread that the endpoint has refused for a while.
fn refused_block_gap(
    skipped: &Skipped,
    block: u64,
    now: tokio::time::Instant,
    e: &impl std::fmt::Display,
) -> String {
    let (age, wait) = skipped.age_and_wait(block, now).unwrap_or_default();
    format!(
        "LOG-GAP — the endpoint has refused the HemiProve events of block {block} for {} min \
         ({e}), though it returns the blocks around it: a job submitted in it is not seen by this \
         miner while it does. The job monitor reads the blocks after it and asks for block {block} \
         again every {} min or less until it answers (a restart reads it again too). Check the \
         endpoint of [chain] rpc_url.",
        age.as_secs() / 60,
        wait.as_secs().div_ceil(60).max(1)
    )
}

/// The widest block range one `eth_getLogs` of the monitor asks for.
const MAX_LOG_WINDOW: u64 = 9000;
/// Requests answered in a row before the window is doubled again.
const GROW_AFTER_OK: u32 = 4;
/// Refusals of one single block in a row (one a poll) before the monitor may move past it. Moving
/// past is not giving up: the block is asked for again ([`GapTiming`]).
const GIVE_UP_AFTER: u32 = 5;
/// The most blocks passed unread that the monitor keeps asking for; past it the lowest is dropped
/// (paged), and only a restart reads it again.
const MAX_SKIPPED: usize = 32;

/// When the monitor asks again for a block it moved past unread, and when it pages it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GapTiming {
    /// The first read again comes this long after the block was passed; each refusal doubles the
    /// wait, up to `retry_max`. A read that gets no answer (an outage, a rate limit) keeps it.
    pub retry_first: Duration,
    pub retry_max: Duration,
    /// A block the endpoint has refused for this long since its first refusal is paged
    /// (`LOG-GAP`), once: it is asked for again at that moment at the latest, so the page comes
    /// then (when that read is refused too).
    pub page_after: Duration,
}

impl Default for GapTiming {
    fn default() -> Self {
        Self {
            retry_first: Duration::from_secs(30),
            retry_max: Duration::from_secs(600),
            page_after: Duration::from_secs(600),
        }
    }
}

/// A block passed unread.
#[derive(Debug, Clone, Copy)]
struct Skip {
    /// The first refusal of the streak the block was passed after.
    since: tokio::time::Instant,
    /// When it is asked for next, and the wait after a refusal then.
    next: tokio::time::Instant,
    wait: Duration,
    paged: bool,
}

impl Skip {
    /// The next read after one at `now`: `wait` later, but while the block is not paged no later
    /// than the moment it has been refused for [`GapTiming::page_after`], so its page is not held
    /// back by a long wait (30 s doubling would read it at about 16 minutes, not 10).
    fn schedule(&mut self, now: tokio::time::Instant, t: GapTiming) {
        let page_at = self.since + t.page_after;
        self.next = if !self.paged && page_at > now {
            (now + self.wait).min(page_at)
        } else {
            now + self.wait
        };
    }
}

/// The blocks the monitor moved past unread, asked for again until they read. Open jobs do not
/// expire, so a block's events matter for as long as the monitor scans its history: none leaves
/// for its age, and the set is bounded instead ([`MAX_SKIPPED`]).
#[derive(Debug, Default)]
struct Skipped(std::collections::BTreeMap<u64, Skip>);

impl Skipped {
    /// `block`, refused since `since`, passed at `now`. Returns the block dropped to make room, if
    /// one was: the lowest, the oldest stretch of history.
    fn add(
        &mut self,
        block: u64,
        since: tokio::time::Instant,
        now: tokio::time::Instant,
        t: GapTiming,
    ) -> Option<u64> {
        let dropped = if self.0.len() >= MAX_SKIPPED && !self.0.contains_key(&block) {
            self.0.pop_first().map(|(b, _)| b)
        } else {
            None
        };
        let mut skip = Skip {
            since,
            next: now,
            wait: t.retry_first,
            paged: false,
        };
        skip.schedule(now, t);
        self.0.insert(block, skip);
        dropped
    }

    /// The blocks due to be asked for again at `now`, lowest first.
    fn due(&self, now: tokio::time::Instant) -> Vec<u64> {
        self.0
            .iter()
            .filter(|(_, s)| s.next <= now)
            .map(|(b, _)| *b)
            .collect()
    }

    /// `block` was read: nothing more to ask for.
    fn read(&mut self, block: u64) -> bool {
        self.0.remove(&block).is_some()
    }

    /// `block` was asked for again at `now` and not read; `refused`: the endpoint answered with an
    /// error ([`refused_the_range`]), which doubles the wait. Whether to page it now
    /// ([`Self::page_now`]): only a refusal counts toward the page, an outage says nothing about
    /// the block.
    fn not_read(
        &mut self,
        block: u64,
        refused: bool,
        now: tokio::time::Instant,
        t: GapTiming,
    ) -> bool {
        let Some(s) = self.0.get_mut(&block) else {
            return false;
        };
        if refused {
            s.wait = s.wait.saturating_mul(2).min(t.retry_max);
        }
        let page = refused && self.page_now(block, now, t);
        if let Some(s) = self.0.get_mut(&block) {
            s.schedule(now, t);
        }
        page
    }

    /// Whether `block` is to be paged now: refused for [`GapTiming::page_after`] since its first
    /// refusal, and not paged before (it is marked paged).
    fn page_now(&mut self, block: u64, now: tokio::time::Instant, t: GapTiming) -> bool {
        let Some(s) = self.0.get_mut(&block) else {
            return false;
        };
        if s.paged || now.saturating_duration_since(s.since) < t.page_after {
            return false;
        }
        s.paged = true;
        true
    }

    /// How long `block` has been refused at `now`, and how long it waits before its next read.
    fn age_and_wait(&self, block: u64, now: tokio::time::Instant) -> Option<(Duration, Duration)> {
        self.0
            .get(&block)
            .map(|s| (now.saturating_duration_since(s.since), s.wait))
    }
}

/// How many blocks the monitor asks one `eth_getLogs` for.
///
/// It starts at [`MAX_LOG_WINDOW`]. A request that fails, for whatever reason, halves it (down to
/// one block), so a range the endpoint will never answer (more logs than its result cap, a block
/// range wider than it allows) is narrowed until it does; [`GROW_AFTER_OK`] answers in a row
/// double it again. Doubling only after a run of answers keeps an endpoint with a fixed range cap
/// to one refused request in several, instead of every other one.
///
/// A single block is moved past only on evidence that it is the block: [`GIVE_UP_AFTER`] refusals
/// in a row that the endpoint ANSWERED (an outage, a timeout or a rate limit says nothing about
/// the block and does not count), and then only if the caller can read another block. The caller
/// asks for it again later ([`Skipped`]).
#[derive(Debug)]
struct LogWindow {
    size: u64,
    ok_streak: u32,
    /// The single block last refused, how many times in a row, and since when.
    stuck: Option<(u64, u32, tokio::time::Instant)>,
}

impl LogWindow {
    fn new() -> Self {
        Self {
            size: MAX_LOG_WINDOW,
            ok_streak: 0,
            stuck: None,
        }
    }

    /// The last block of the request that starts at `start`, with the chain's head at `head`.
    fn end(&self, start: u64, head: u64) -> u64 {
        start.saturating_add(self.size - 1).min(head)
    }

    fn on_ok(&mut self) {
        self.stuck = None;
        self.ok_streak += 1;
        if self.ok_streak >= GROW_AFTER_OK {
            self.ok_streak = 0;
            self.size = self.size.saturating_mul(2).min(MAX_LOG_WINDOW);
        }
    }

    /// The request for `start..=end` failed at `now`; `refused`: the endpoint answered it with an
    /// error ([`refused_the_range`]). Returns a single block that has now been refused
    /// [`GIVE_UP_AFTER`] times in a row, with the time of the first of them: the caller moves past
    /// it if another block reads.
    fn on_failed(
        &mut self,
        start: u64,
        end: u64,
        refused: bool,
        now: tokio::time::Instant,
    ) -> Option<(u64, tokio::time::Instant)> {
        self.ok_streak = 0;
        if end > start {
            // Half the blocks asked for (`end > start`, so at least one).
            self.size = (end - start).div_ceil(2);
            self.stuck = None;
            return None;
        }
        self.size = 1;
        if !refused {
            return None;
        }
        let (times, since) = match self.stuck {
            Some((block, n, since)) if block == start => (n + 1, since),
            _ => (1, now),
        };
        if times >= GIVE_UP_AFTER {
            // Counted afresh if the caller cannot move past it this time.
            self.stuck = None;
            return Some((start, since));
        }
        self.stuck = Some((start, times, since));
        None
    }
}

/// Whether the endpoint ANSWERED a log request with a refusal of the request itself: a JSON-RPC
/// error that is not a rate limit, nor a replica that has not reached the block yet. A transport
/// failure (no answer, an HTTP error, a timeout) is not one either.
fn refused_the_range(e: &alloy::transports::TransportError) -> bool {
    e.as_error_resp().is_some_and(|p| {
        let m = p.message.to_ascii_lowercase();
        let rate_limit = p.code == 429
            || [
                "rate limit",
                "rate exceeded",
                "too many requests",
                "request limit",
                "credits",
            ]
            .iter()
            .any(|w| m.contains(w));
        !rate_limit && !m.contains("header not found")
    })
}

/// Dispatch a raw log to the right per-event parser, keyed STRICTLY on
/// topic0. Unknown/other event topics (e.g. JobReopened, JobFulfilled) return None
/// and are ignored — they must never be misparsed as one of the handled events.
fn parse_monitor_log(log: &Log) -> Option<MonitorEvent> {
    let t0 = log.topics().first()?;
    if *t0 == job_submitted_topic0() {
        parse_job_submitted_log(log)
    } else if *t0 == job_claimed_topic0() {
        parse_job_claimed_log(log)
    } else if *t0 == job_cancelled_topic0() {
        parse_job_cancelled_log(log)
    } else {
        None
    }
}

/// Parse a JobClaimed log.
/// `JobClaimed(bytes32 indexed jobId, address indexed prover, address indexed operator,
///             uint96 settledPrice, uint96 bonusAmount, uint40 lockDeadline)`
fn parse_job_claimed_log(log: &Log) -> Option<MonitorEvent> {
    let topics = log.topics();
    // topic0 + jobId + prover (operator topic unused; tolerate its absence).
    if topics.len() < 3 {
        return None;
    }
    let job_id = topics[1];
    let prover = Address::from_slice(&topics[2][12..]);
    let data = log.data().data.as_ref();
    // 3 non-indexed words: settledPrice, bonusAmount, lockDeadline.
    if data.len() < 96 {
        return None;
    }
    // uint96 right-aligned in word 0 → low 16 bytes fit u128 (top 4 are zero).
    let settled_price = u128::from_be_bytes(data[16..32].try_into().ok()?);
    // uint40 right-aligned in word 2 ([64..96]) → low 5 bytes at [91..96].
    let lock_deadline = u64::from_be_bytes({
        let mut buf = [0u8; 8];
        buf[3..8].copy_from_slice(&data[91..96]);
        buf
    });
    Some(MonitorEvent::JobClaimed {
        job_id,
        prover,
        settled_price,
        lock_deadline,
    })
}

/// Parse a JobCancelled log.
/// `JobCancelled(bytes32 indexed jobId, address indexed caller, uint256 refundAmount,
///               uint256 bonusBurned)`
fn parse_job_cancelled_log(log: &Log) -> Option<MonitorEvent> {
    let topics = log.topics();
    // topic0 + jobId + caller.
    if topics.len() < 3 {
        return None;
    }
    let job_id = topics[1];
    let caller = Address::from_slice(&topics[2][12..]);
    Some(MonitorEvent::JobCancelled { job_id, caller })
}

/// Parse a raw log into a MonitorEvent for JobSubmitted.
fn parse_job_submitted_log(log: &Log) -> Option<MonitorEvent> {
    let topics = &log.topics();
    if topics.len() < 4 {
        return None;
    }

    let job_id = topics[1];
    let proof_system_id = topics[2];
    let caller_topic = topics[3];
    let caller = Address::from_slice(&caller_topic[12..]);

    // Decode non-indexed data from log.data
    let data = log.data().data.as_ref();
    if data.len() < 192 {
        // 6 * 32 bytes minimum for the non-indexed params
        return None;
    }

    let program_id = B256::from_slice(&data[0..32]);
    let descriptor_hash = B256::from_slice(&data[32..64]);

    // uint96 fields are right-aligned in 32-byte words
    let deposited_amount = u128::from_be_bytes(data[80..96].try_into().ok()?);
    let min_price = u128::from_be_bytes(data[112..128].try_into().ok()?);
    let max_price = u128::from_be_bytes(data[144..160].try_into().ok()?);

    // uint40 fulfillmentTimeout
    let timeout_bytes = &data[160..192];
    let fulfillment_timeout = u64::from_be_bytes({
        let mut buf = [0u8; 8];
        buf[3..8].copy_from_slice(&timeout_bytes[27..32]);
        buf
    });

    Some(MonitorEvent::JobSubmitted {
        job_id,
        proof_system_id,
        caller,
        program_id,
        descriptor_hash,
        deposited_amount,
        min_price,
        max_price,
        fulfillment_timeout,
    })
}

/// The block the monitor treats as already scanned when it starts: each poll scans from the block
/// after it. `backfill` blocks back from `head`, but never below `scan_from_block`, the first block
/// to scan (the deployment's first block), and never above `head`.
fn scanned_through_at_start(head: u64, backfill: u64, scan_from_block: u64) -> u64 {
    head.saturating_sub(backfill)
        .max(scan_from_block.saturating_sub(1).min(head))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{keccak256, Bytes, LogData};

    #[test]
    fn the_first_block_scanned_is_scan_from_block_itself() {
        // A long backfill stops at the deployment's first block, which is still scanned.
        assert_eq!(scanned_through_at_start(10_000, u64::MAX, 7_000), 6_999);
        // A short backfill starts above it.
        assert_eq!(scanned_through_at_start(10_000, 500, 7_000), 9_500);
        // No floor: the backfill alone.
        assert_eq!(scanned_through_at_start(10_000, 500, 0), 9_500);
        // A floor above the head (a node behind the deployment) scans nothing yet.
        assert_eq!(scanned_through_at_start(5_000, 500, 7_000), 5_000);
    }

    /// A failed window is halved (from what was asked, whatever failed), a run of answers doubles
    /// it again, and it never passes the maximum.
    #[test]
    fn a_failed_window_is_halved_and_grows_back_after_clean_reads() {
        let mut w = LogWindow::new();
        assert_eq!(w.end(1, 100_000), 9_000);
        assert_eq!(w.end(99_990, 100_000), 100_000, "never past the head");
        assert_eq!(w.failed(1, 9_000, true), None);
        assert_eq!(w.end(1, 100_000), 4_500);
        // A transport failure narrows too: a wide range may be what times out.
        assert_eq!(w.failed(1, 4_500, false), None);
        assert_eq!(w.size, 2_250);
        // A short range near the head halves from what was asked, not from the window.
        assert_eq!(w.failed(50, 59, true), None);
        assert_eq!(w.size, 5);
        for round in 1..=3 * GROW_AFTER_OK {
            w.on_ok();
            assert_eq!(
                w.size,
                5 << (round / GROW_AFTER_OK),
                "after {round} answers"
            );
        }
        for _ in 0..40 * GROW_AFTER_OK {
            w.on_ok();
        }
        assert_eq!(w.size, MAX_LOG_WINDOW);
        // An answer in between starts the run again.
        w.failed(1, 9_000, true);
        for _ in 0..GROW_AFTER_OK - 1 {
            w.on_ok();
        }
        w.failed(1, 4_500, true);
        for _ in 0..GROW_AFTER_OK - 1 {
            w.on_ok();
        }
        assert_eq!(w.size, 2_250);
    }

    /// Only a single block the endpoint refused poll after poll is offered for giving up: not a
    /// range, not a block that failed for want of an answer, and a clean read starts the count
    /// again.
    #[test]
    fn only_a_block_refused_poll_after_poll_is_given_up() {
        let mut w = LogWindow::new();
        assert_eq!(w.failed(500, 501, true), None, "a range is narrowed");
        assert_eq!(w.size, 1);
        for _ in 0..GIVE_UP_AFTER - 1 {
            assert_eq!(w.failed(500, 500, true), None);
            // An outage in between neither counts nor forgives.
            assert_eq!(w.failed(500, 500, false), None);
        }
        assert_eq!(w.failed(500, 500, true), Some(500));
        // Not passed by the caller (nothing else read either): counted from the start again.
        for _ in 0..GIVE_UP_AFTER - 1 {
            assert_eq!(w.failed(500, 500, true), None);
        }
        // An outage alone never gives a block up.
        for _ in 0..10 * GIVE_UP_AFTER {
            assert_eq!(w.failed(700, 700, false), None);
        }
        // A clean read, or another block, starts the count again.
        let mut w = LogWindow::new();
        for _ in 0..GIVE_UP_AFTER - 1 {
            assert_eq!(w.failed(500, 500, true), None);
        }
        w.on_ok();
        assert_eq!(w.failed(500, 500, true), None);
        assert_eq!(w.failed(501, 501, true), None);
        assert_eq!(w.stuck.map(|(b, n, _)| (b, n)), Some((501, 1)));
    }

    impl LogWindow {
        /// [`Self::on_failed`] now, the block alone.
        fn failed(&mut self, start: u64, end: u64, refused: bool) -> Option<u64> {
            self.on_failed(start, end, refused, tokio::time::Instant::now())
                .map(|(block, _)| block)
        }
    }

    /// A block given up comes with the time of the first refusal of its streak, not of the last:
    /// what the page counts from.
    #[test]
    fn a_block_given_up_carries_its_first_refusal() {
        let t0 = tokio::time::Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut w = LogWindow::new();
        for i in 0..GIVE_UP_AFTER as u64 - 1 {
            assert_eq!(w.on_failed(500, 500, true, at(i * 10)), None);
            // An outage in between keeps the streak and its start.
            assert_eq!(w.on_failed(500, 500, false, at(i * 10 + 5)), None);
        }
        assert_eq!(
            w.on_failed(500, 500, true, at(99)),
            Some((500, t0)),
            "the streak's first refusal"
        );
    }

    /// A block passed unread is asked for again with a growing wait, and at the moment it has been
    /// refused for `page_after`, when it is paged, once (an outage neither grows the wait nor
    /// counts); it is forgotten once it reads. The set is bounded: past it the lowest is dropped.
    #[test]
    fn a_block_passed_unread_is_asked_for_again_and_paged_once() {
        let t = GapTiming::default();
        assert_eq!(
            (t.retry_first, t.retry_max, t.page_after),
            (
                Duration::from_secs(30),
                Duration::from_secs(600),
                Duration::from_secs(600)
            )
        );
        let t0 = tokio::time::Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut s = Skipped::default();
        // Refused since t0, passed 25 s later: nothing paged yet, asked for again 30 s on.
        assert_eq!(s.add(500, t0, at(25), t), None);
        assert!(!s.page_now(500, at(25), t));
        assert!(s.due(at(54)).is_empty());
        assert_eq!(s.due(at(55)), vec![500]);
        // Refused again: the wait doubles (60, 120, 240, 480, then 600 at most), and the read due
        // past 600 s from the first refusal comes at 600 s, so the page comes then, not at 955 s.
        let mut now = 55;
        let mut reads = Vec::new();
        let mut paged_at = None;
        for _ in 0..7 {
            reads.push(now);
            if s.not_read(500, true, at(now), t) {
                assert!(paged_at.is_none(), "paged twice");
                paged_at = Some(now);
            }
            let next = s.0[&500].next.duration_since(t0).as_secs();
            assert!(s.due(at(next - 1)).is_empty() && s.due(at(next)) == vec![500]);
            now = next;
        }
        assert_eq!(reads, vec![55, 115, 235, 475, 600, 1_200, 1_800]);
        assert_eq!(s.age_and_wait(500, at(now)).unwrap().1.as_secs(), 600);
        // Paged at the refusal 600 s after the first one, once.
        assert_eq!(paged_at, Some(600));
        // A block passed after more than `page_after` of refusals is read again `retry_first` on.
        let mut late = Skipped::default();
        late.add(800, t0, at(700), t);
        assert_eq!(late.0[&800].next, at(730));
        // An outage: the same wait, and no page.
        let before = s.age_and_wait(500, at(now)).unwrap().1;
        assert!(!s.not_read(500, false, at(now), t));
        assert_eq!(s.age_and_wait(500, at(now)).unwrap().1, before);
        // It reads: forgotten.
        assert!(s.read(500));
        assert!(s.due(at(100_000)).is_empty());
        assert!(!s.read(500));

        // An outage never pages, however long.
        let mut s = Skipped::default();
        s.add(700, t0, t0, t);
        assert!(!s.not_read(700, false, at(10_000), t));
        // A block refused for long already when it is passed is paged at once.
        assert!(s.page_now(700, at(10_000), t));
        assert!(!s.page_now(700, at(10_001), t), "once");

        // Bounded: the lowest goes first.
        let mut s = Skipped::default();
        for b in 0..MAX_SKIPPED as u64 {
            assert_eq!(s.add(1_000 + b, t0, t0, t), None);
        }
        assert_eq!(s.add(1_000, t0, t0, t), None, "already there");
        assert_eq!(s.add(5_000, t0, t0, t), Some(1_000));
        assert_eq!(s.0.len(), MAX_SKIPPED);
    }

    #[test]
    fn a_rate_limit_a_lagging_replica_or_no_answer_is_not_a_refusal_of_the_range() {
        use alloy::transports::{RpcError, TransportErrorKind};
        let answered = |code: i64, message: &str| -> alloy::transports::TransportError {
            RpcError::ErrorResp(alloy_json_rpc::ErrorPayload {
                code,
                message: message.to_string().into(),
                data: None,
            })
        };
        for (code, message) in [
            (-32602, "query returned more than 10000 results"),
            (-32005, "query returned more than 10000 results"),
            (-32000, "block range is too wide"),
            (-32603, "internal error"),
        ] {
            assert!(refused_the_range(&answered(code, message)), "{message}");
        }
        for (code, message) in [
            (429, "slow down"),
            (-32005, "project ID request rate exceeded"),
            (-32016, "rate limit exceeded"),
            (-32000, "header not found"),
            (-32007, "100/second request limit reached"),
        ] {
            assert!(!refused_the_range(&answered(code, message)), "{message}");
        }
        assert!(!refused_the_range(&TransportErrorKind::custom_str(
            "error sending request: connection refused"
        )));
    }

    fn mk_log(topics: Vec<B256>, data: Vec<u8>) -> Log {
        Log {
            inner: alloy::primitives::Log {
                address: Address::ZERO,
                data: LogData::new_unchecked(topics, Bytes::from(data)),
            },
            ..Default::default()
        }
    }

    /// Right-align `bytes` into a fresh 32-byte word.
    fn word(bytes: &[u8]) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[32 - bytes.len()..].copy_from_slice(bytes);
        w
    }

    #[test]
    fn topic0s_match_bindings_signature_hashes() {
        // Independent pin against the sol!-generated event signatures. Without
        // this, a typo in the hand-written signature strings (or contracts/bindings
        // drift) silently kills the whole event class: every log is ignored with
        // the build still green.
        use alloy::sol_types::SolEvent;
        use zkminer_contracts::bindings::{IHemiProveCore, IHemiProveFulfill};
        assert_eq!(
            job_submitted_topic0(),
            IHemiProveCore::JobSubmitted::SIGNATURE_HASH,
            "JobSubmitted topic0 drifted from the bindings"
        );
        assert_eq!(
            job_claimed_topic0(),
            IHemiProveCore::JobClaimed::SIGNATURE_HASH,
            "JobClaimed topic0 drifted from the bindings"
        );
        assert_eq!(
            job_cancelled_topic0(),
            IHemiProveFulfill::JobCancelled::SIGNATURE_HASH,
            "JobCancelled topic0 drifted from the bindings"
        );
    }

    #[test]
    fn job_submitted_log_parses_through_dispatch() {
        // Positive coverage for the revenue-critical event through the dispatch path,
        // so a regression that drops job discovery entirely is caught here rather than
        // passing silently.
        let jid = B256::repeat_byte(0x01);
        let ps = B256::repeat_byte(0x02);
        let caller = Address::repeat_byte(0x03);
        let program = B256::repeat_byte(0x04);
        let dhash = B256::repeat_byte(0x05);
        let mut data = Vec::new();
        data.extend_from_slice(program.as_slice()); // programId
        data.extend_from_slice(dhash.as_slice()); // descriptorHash
        data.extend_from_slice(&word(&100_000_000_000_000_000_000u128.to_be_bytes()[4..])); // depositedAmount uint96
        data.extend_from_slice(&word(&50_000_000_000_000_000_000u128.to_be_bytes()[4..])); // minPrice
        data.extend_from_slice(&word(&100_000_000_000_000_000_000u128.to_be_bytes()[4..])); // maxPrice
        data.extend_from_slice(&word(&7200u64.to_be_bytes()[3..])); // fulfillmentTimeout uint40
        data.extend_from_slice(&word(&[0])); // trust uint8
        let log = mk_log(
            vec![
                job_submitted_topic0(),
                jid,
                ps,
                B256::from(word(caller.as_slice())),
            ],
            data,
        );
        match parse_monitor_log(&log) {
            Some(MonitorEvent::JobSubmitted {
                job_id,
                proof_system_id,
                caller: c,
                program_id,
                descriptor_hash,
                min_price,
                max_price,
                fulfillment_timeout,
                ..
            }) => {
                assert_eq!(job_id, jid);
                assert_eq!(proof_system_id, ps);
                assert_eq!(c, caller);
                assert_eq!(program_id, program);
                assert_eq!(descriptor_hash, dhash);
                assert_eq!(min_price, 50_000_000_000_000_000_000u128);
                assert_eq!(max_price, 100_000_000_000_000_000_000u128);
                assert_eq!(fulfillment_timeout, 7200);
            }
            other => panic!("expected JobSubmitted, got {other:?}"),
        }
    }

    #[test]
    fn topic0s_are_distinct_and_canonical() {
        let s = job_submitted_topic0();
        let c = job_claimed_topic0();
        let x = job_cancelled_topic0();
        assert_ne!(s, c);
        assert_ne!(s, x);
        assert_ne!(c, x);
        // Regression-pin JobSubmitted's canonical signature (shared with descriptor.rs).
        assert_eq!(
            s,
            keccak256(
                "JobSubmitted(bytes32,bytes32,address,bytes32,bytes32,uint96,uint96,uint96,uint40,uint8)"
            )
        );
    }

    #[test]
    fn job_claimed_log_parses_and_is_not_misparsed_as_submitted() {
        let jid = B256::repeat_byte(0xAB);
        let prover = Address::repeat_byte(0x11);
        let operator = Address::repeat_byte(0x22);
        // data: settledPrice=50e18 (uint96), bonusAmount=0, lockDeadline=1_784_000_000 (uint40)
        let mut data = Vec::new();
        data.extend_from_slice(&word(&50_000_000_000_000_000_000u128.to_be_bytes()[4..])); // low 12 bytes = uint96
        data.extend_from_slice(&[0u8; 32]);
        data.extend_from_slice(&word(&1_784_000_000u64.to_be_bytes()[3..])); // low 5 bytes = uint40
        let log = mk_log(
            vec![
                job_claimed_topic0(),
                jid,
                B256::from(word(prover.as_slice())),
                B256::from(word(operator.as_slice())),
            ],
            data,
        );
        match parse_monitor_log(&log) {
            Some(MonitorEvent::JobClaimed {
                job_id,
                prover: p,
                settled_price,
                lock_deadline,
            }) => {
                assert_eq!(job_id, jid);
                assert_eq!(p, prover);
                assert_eq!(settled_price, 50_000_000_000_000_000_000u128);
                assert_eq!(lock_deadline, 1_784_000_000u64);
            }
            other => panic!("expected JobClaimed, got {other:?}"),
        }
        // And the dedicated submitted-parser must never be reached for this topic0 —
        // parse_monitor_log dispatches on topic0, so a claimed log with data long enough
        // to satisfy the submitted layout still must NOT come back as JobSubmitted.
        let mut long_data = log.data().data.to_vec();
        long_data.resize(224, 0);
        let padded = mk_log(log.topics().to_vec(), long_data);
        assert!(matches!(
            parse_monitor_log(&padded),
            Some(MonitorEvent::JobClaimed { .. })
        ));
    }

    #[test]
    fn job_cancelled_log_parses() {
        let jid = B256::repeat_byte(0xCD);
        let caller = Address::repeat_byte(0x33);
        let mut data = Vec::new();
        data.extend_from_slice(&[0u8; 32]); // refundAmount
        data.extend_from_slice(&word(&[1])); // bonusIncluded = true
        let log = mk_log(
            vec![
                job_cancelled_topic0(),
                jid,
                B256::from(word(caller.as_slice())),
            ],
            data,
        );
        match parse_monitor_log(&log) {
            Some(MonitorEvent::JobCancelled { job_id, caller: c }) => {
                assert_eq!(job_id, jid);
                assert_eq!(c, caller);
            }
            other => panic!("expected JobCancelled, got {other:?}"),
        }
    }

    #[test]
    fn job_reopened_log_is_ignored_not_misparsed() {
        // A JobReopened log has 4 topics and a wide data section (8
        // non-indexed params ≥ 256 bytes) — enough to satisfy JobSubmitted's length
        // checks if dispatch were length-based. It must be IGNORED (None), never
        // misparsed as JobSubmitted.
        let reopened_topic = keccak256(
            "JobReopened(bytes32,address,address,uint128,uint256,uint256,uint96,uint8,uint40,uint40,address)",
        );
        let log = mk_log(
            vec![
                reopened_topic,
                B256::repeat_byte(0xEF),
                B256::from(word(Address::repeat_byte(0x44).as_slice())),
                B256::from(word(Address::repeat_byte(0x55).as_slice())),
            ],
            vec![0u8; 256],
        );
        assert!(
            parse_monitor_log(&log).is_none(),
            "JobReopened must be ignored"
        );
    }

    #[test]
    fn short_or_malformed_logs_return_none() {
        // Claimed log with too few topics.
        assert!(parse_monitor_log(&mk_log(
            vec![job_claimed_topic0(), B256::ZERO],
            vec![0u8; 96]
        ))
        .is_none());
        // Claimed log with short data.
        assert!(parse_monitor_log(&mk_log(
            vec![job_claimed_topic0(), B256::ZERO, B256::ZERO],
            vec![0u8; 64]
        ))
        .is_none());
        // Cancelled log with too few topics.
        assert!(
            parse_monitor_log(&mk_log(vec![job_cancelled_topic0(), B256::ZERO], vec![])).is_none()
        );
        // Empty-topic log.
        assert!(parse_monitor_log(&mk_log(vec![], vec![])).is_none());
    }
}
