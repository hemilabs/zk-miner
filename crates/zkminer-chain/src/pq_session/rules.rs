//! The session uploader's rules that need no chain (plan risc0-full App. E.2, E.3): the tip
//! ladder and its triggers, the DA bands (chunk sizes), the deadline exit, the final chunk's
//! margin and the upload budget. The engine ([`super::pool`]) feeds them what it reads.

use std::time::Duration;

use super::{chunk_gas_limit, OPEN_SESSION_GAS, QUERIES};

/// Hemi's block time: every "N blocks" budget below is N × this.
pub const BLOCK_SECS: u64 = 12;
/// A replacement at a nonce bids at least this much more (per mille) on both fee fields (the
/// contracts' runbook: 12.5% per missed block).
pub const RBF_PERMILLE: u128 = 1_125;
/// How long every uploader key starts at the fixed rung after two floor signals in a row (App.
/// E.2: trigger (i) or (v) twice).
pub const TIP_FLOOR_ESCALATION: Duration = Duration::from_secs(24 * 3600);
/// The staked key's fulfil ladder (the final chunk's margin counts it).
pub const FULFIL_LADDER_SECS: u64 = 120;
/// Rungs the final chunk's ladder leaves free below the cap, so a same-nonce self-transfer can
/// always displace it at the deadline exit.
pub const FINAL_RESERVED_RUNGS: u32 = 2;
/// Blocks a session transaction may go unmined before trigger (iii) moves its tip.
pub const STALE_BLOCKS: u64 = 5;
/// Blocks with room for a pending transaction that make trigger (i).
pub const ROOM_BLOCKS: u32 = 2;
/// Session transactions whose inclusion latency the p95 is taken over.
pub const LATENCY_SAMPLES: usize = 20;
/// Below this many samples there is no p95 (the rules' defaults apply): a few transactions, one of
/// them an outlier, are not a distribution.
pub const LATENCY_MIN_SAMPLES: usize = 5;
/// The most one latency sample counts for: five of trigger (iii)'s stale periods, by when the
/// ladder has answered a slow chain with five rungs.
pub const LATENCY_CLAMP_SECS: f64 = (5 * STALE_BLOCKS * BLOCK_SECS) as f64;
/// How long a latency sample counts (chain seconds): the chain of six hours ago is not now's, and
/// samples that hold back the claims whose sessions would bring new ones must not stand for good.
pub const LATENCY_MAX_AGE_SECS: u64 = 6 * 3600;
/// Looks in a row at a nonce the chain is past, with no receipt for any transaction sent at it,
/// before it counts as taken by another transaction (a receipt can show a little after the count).
pub const NONCE_TAKEN_ROUNDS: u32 = 2;
/// Times in a row a session's transaction may find its nonce taken and go again at the chain's
/// next nonce.
pub const MAX_NONCE_RETAKES: u32 = 3;

/// Why a pending session transaction's tip moves (App. E.2 *Tips*).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TipTrigger {
    /// (i) Two blocks after its broadcast each had room for it.
    RoomTwice,
    /// (ii) A block without room for it included a higher tip, or another sender's transaction
    /// at its tip.
    Outbid,
    /// (iii) [`STALE_BLOCKS`] blocks passed.
    Stale,
    /// (iv) The slack before the deadline exit fell below the upload budget + 5 blocks per
    /// remaining transaction.
    Slack,
    /// (v) The RPC refused it as underpriced.
    Underpriced,
}

impl TipTrigger {
    /// (i) and (v): the tip is below what the sequencer takes at all. Two in a row escalate every
    /// uploader key for [`TIP_FLOOR_ESCALATION`].
    pub fn is_floor_signal(self) -> bool {
        matches!(self, TipTrigger::RoomTwice | TipTrigger::Underpriced)
    }
}

/// `v` raised by [`RBF_PERMILLE`] (at least 1 wei).
pub fn bump(v: u128) -> u128 {
    (v.saturating_mul(RBF_PERMILLE) / 1_000).max(v.saturating_add(1))
}

/// `cap` lowered by `rungs` replacement steps.
pub fn below_cap(cap: u128, rungs: u32) -> u128 {
    (0..rungs).fold(cap, |c, _| c.saturating_mul(1_000) / RBF_PERMILLE)
}

/// One transaction's tip ladder: the start tip, then the fixed rung on the first trigger, then a
/// [`RBF_PERMILLE`] step per trigger up to the cap (where it holds: re-published, not raised).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TipLadder {
    fixed: u128,
    cap: u128,
    tip: u128,
    steps: u32,
}

impl TipLadder {
    /// `escalated`: the keys are in a floor escalation, so it starts at the fixed rung. The fixed
    /// rung is never below the start, and neither is above the cap: the cap is the most tip the
    /// transaction may carry (the key's fee ceiling, or below it), whatever the uploader's tips are
    /// set to.
    pub fn new(start: u128, fixed: u128, cap: u128, escalated: bool) -> Self {
        let cap = cap.max(1);
        let start = start.max(1).min(cap);
        let fixed = fixed.max(start).min(cap);
        Self {
            fixed,
            cap,
            tip: if escalated { fixed } else { start },
            steps: 0,
        }
    }

    pub fn tip(&self) -> u128 {
        self.tip
    }

    pub fn cap(&self) -> u128 {
        self.cap
    }

    /// Replacement steps taken past the fixed rung.
    pub fn steps(&self) -> u32 {
        self.steps
    }

    /// A tip already broadcast at this nonce: the ladder continues from it.
    pub fn raise_to(&mut self, tip: u128) {
        self.tip = self.tip.max(tip);
    }

    /// The next rung, or `None` at the cap (hold there).
    pub fn escalate(&mut self) -> Option<u128> {
        if self.tip < self.fixed {
            self.tip = self.fixed;
            return Some(self.tip);
        }
        let next = bump(self.tip);
        if next > self.cap {
            return None;
        }
        self.tip = next;
        self.steps += 1;
        Some(next)
    }
}

/// `maxFeePerGas` for `tip` over `base_fee` (op-geth includes by tip and DA cap only): 2 × base +
/// tip.
pub fn max_fee(base_fee: u128, tip: u128) -> u128 {
    base_fee.saturating_mul(2).saturating_add(tip)
}

/// The fees of a send at a nonce that already carries a broadcast at `floor`: each at least
/// [`bump`] of it.
pub fn over_floor(tip: u128, max_fee: u128, floor: Option<(u128, u128)>) -> (u128, u128) {
    match floor {
        Some((t, m)) => {
            let tip = tip.max(bump(t));
            (tip, max_fee.max(bump(m)).max(tip))
        }
        None => (tip, max_fee.max(tip)),
    }
}

/// A block seen while a session transaction was pending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockSeen {
    pub number: u64,
    pub gas_used: u64,
    pub gas_limit: u64,
    /// For a block without room for it: whether it included a higher tip, or another sender's
    /// non-registry transaction at its tip (read only for such a block).
    pub outbid: bool,
}

impl BlockSeen {
    pub fn has_room(&self, gas: u64) -> bool {
        self.gas_limit.saturating_sub(self.gas_used) >= gas
    }
}

/// Triggers (i)–(iii) for one rung of a pending transaction, from the blocks after its broadcast.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RungWatch {
    /// The head when this rung was broadcast: only later blocks count.
    pub since: u64,
    last: u64,
    room: u32,
}

impl RungWatch {
    pub fn new(head: u64) -> Self {
        Self {
            since: head,
            last: head,
            room: 0,
        }
    }

    /// Feed one block (in order; repeats are ignored). `filtered`: the DA cap filters the
    /// transaction now, so room for it in a block says nothing of its tip.
    pub fn observe(&mut self, b: &BlockSeen, gas: u64, filtered: bool) -> Option<TipTrigger> {
        if b.number <= self.last {
            return None;
        }
        self.last = b.number;
        if b.has_room(gas) {
            if !filtered {
                self.room += 1;
                if self.room >= ROOM_BLOCKS {
                    return Some(TipTrigger::RoomTwice);
                }
            }
        } else if b.outbid {
            return Some(TipTrigger::Outbid);
        }
        (b.number.saturating_sub(self.since) >= STALE_BLOCKS).then_some(TipTrigger::Stale)
    }

    /// The last block fed.
    pub fn last(&self) -> u64 {
        self.last
    }

    /// Blocks with room for it seen so far (since this rung).
    pub fn room(&self) -> u32 {
        self.room
    }
}

/// Pool-wide floor signals: two transactions in a row that needed (i) or (v) escalate every key.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FloorStreak {
    run: u32,
}

impl FloorStreak {
    /// A transaction mined; `floor_signal`: it needed trigger (i) or (v) on the way. Returns true
    /// when this makes two in a row (escalate).
    pub fn note(&mut self, floor_signal: bool) -> bool {
        if floor_signal {
            self.run += 1;
            if self.run >= 2 {
                self.run = 0;
                return true;
            }
        } else {
            self.run = 0;
        }
        false
    }
}

// ── the DA bands ──────────────────────────────────────────────────────────────

/// Chunk sizes by band (App. E.3): the codec's plan (8 + 8 then the withheld query, or 9 + 8),
/// then at most 4, 3 and 2 queries per chunk. The plan's DA split of the opening (`storePiece`,
/// `finalizeOpen`) is not in the deployed Facts registry, so the opening is always one
/// `openSession`.
pub const BAND_SIZES: [Option<usize>; 4] = [None, Some(4), Some(3), Some(2)];

/// The deepest band's index (an `Unknown` or `AtLeast` reading plans there).
pub const DEEPEST_BAND: usize = BAND_SIZES.len() - 1;

/// `queries` in chunks of at most `k`, grouped as the codec groups them: sorted by (position,
/// index), each chunk then in ascending query order.
pub fn split(queries: &[usize], positions: &[u32; QUERIES as usize], k: usize) -> Vec<Vec<usize>> {
    let mut order = queries.to_vec();
    order.sort_by_key(|&q| (positions[q], q));
    order
        .chunks(k.max(1))
        .map(|c| {
            let mut c = c.to_vec();
            c.sort_unstable();
            c
        })
        .collect()
}

/// The mask of `queries`.
pub fn mask_of(queries: &[usize]) -> u64 {
    queries.iter().fold(0, |m, q| m | 1 << q)
}

/// The queries in `mask`, ascending.
pub fn queries_of(mask: u64) -> Vec<usize> {
    (0..QUERIES as usize)
        .filter(|q| mask & (1 << q) != 0)
        .collect()
}

/// Sequential transactions a whole session takes at chunk size `k` (`None`: the codec's plan),
/// E.3's T without the DA split: 4 (bound 3) on the plan; 6/6, 8/7 and 10/10 at 4, 3 and 2.
pub fn session_txs(k: Option<usize>, bound: bool) -> u32 {
    let n = QUERIES as usize;
    match k {
        None => {
            if bound {
                3
            } else {
                4
            }
        }
        Some(k) => {
            let k = k.max(1);
            let chunked = if bound { n } else { n - 1 };
            (1 + chunked.div_ceil(k) + usize::from(!bound)) as u32
        }
    }
}

/// The most gas any one session's transactions are given together, over every band (the opening
/// at its limit and 2-query chunks being the most): the uploader's worst case for funding.
pub fn worst_case_session_gas() -> u64 {
    // ≈ 30.7 KB per 8 queries; the chunk's calldata only matters for EIP-7623's floor.
    let per_query = 3_900usize;
    let plan = chunk_gas_limit(9, 9 * per_query)
        + chunk_gas_limit(8, 8 * per_query)
        + chunk_gas_limit(1, per_query);
    let by_band = |k: usize| -> u64 {
        let chunks = (QUERIES as usize).div_ceil(k) as u64;
        chunks * chunk_gas_limit(k as u32, k * per_query)
    };
    OPEN_SESSION_GAS
        + [plan, by_band(4), by_band(3), by_band(2)]
            .into_iter()
            .max()
            .unwrap()
}

// ── the deadline exit and the margins ────────────────────────────────────────

/// The deadline exit's point (chain seconds): the job's cutoff (`slashOpensAt − 31 s`, the
/// effective lock deadline plus the prover's grace, after which no release lands) less 2 blocks
/// and the release's own inclusion budget.
pub fn exit_point(cutoff: u64, release_margin_secs: u64) -> u64 {
    cutoff.saturating_sub(2 * BLOCK_SECS + release_margin_secs)
}

/// Whether a session transaction may go at `now`: the `remaining` session transactions (this
/// one included) and the fulfil, 2 blocks each, plus the fulfil loop's own floor, fit before
/// `exit_point` (App. E.2 *Deadline exit*).
pub fn send_fits(now: u64, exit_point: u64, remaining: u32, fulfil_floor_secs: u64) -> bool {
    let need = (u64::from(remaining) + 1) * 2 * BLOCK_SECS + fulfil_floor_secs;
    now.saturating_add(need) <= exit_point
}

/// The p95 of `samples` (seconds) as the margins use it: none below [`LATENCY_MIN_SAMPLES`], and
/// never the largest sample (the nearest rank, one below the top at most), so that one outlier
/// never decides: with fewer than 20 samples the plain p95 is the largest.
pub fn p95(samples: &[f64]) -> Option<f64> {
    let mut v: Vec<f64> = samples.iter().copied().filter(|x| x.is_finite()).collect();
    if v.len() < LATENCY_MIN_SAMPLES.max(2) {
        return None;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    let n = v.len();
    let i = ((n as f64 * 0.95).ceil() as usize).clamp(1, n - 1) - 1;
    Some(v[i])
}

/// A session transaction's inclusion latency as a sample: the blocks from the head read before its
/// first broadcast (`sent_head`) to its receipt's (one at least), in chain seconds, at most
/// [`LATENCY_CLAMP_SECS`]. Chain blocks, not the host's clock: the machine asleep, or the RPC
/// unreachable, while it was out is not latency. `None` where it cannot be measured so: no head was
/// read before the broadcast (0), a broadcast did not reach the node (`unreached`: the count would
/// hold the outage), or the receipt is from before that head (a recorded transaction mined before
/// this drive sent it again).
pub fn latency_sample(sent_head: u64, receipt_block: Option<u64>, unreached: bool) -> Option<f64> {
    let block = receipt_block?;
    if sent_head == 0 || unreached || block < sent_head {
        return None;
    }
    let blocks = (block - sent_head).max(1);
    Some(((blocks * BLOCK_SECS) as f64).min(LATENCY_CLAMP_SECS))
}

/// The final chunk's margin before the exit point (App. E.2 *Final chunk*): `configured` if set
/// (never below 2 blocks + the fulfil ladder), else max(10 blocks, 2 × the p95 latency) + the
/// ladder.
pub fn final_chunk_margin(configured: u64, p95_secs: Option<f64>) -> u64 {
    let least = 2 * BLOCK_SECS + FULFIL_LADDER_SECS;
    if configured != 0 {
        return configured.max(least);
    }
    let lat = p95_secs.map_or(0, |p| (2.0 * p).ceil() as u64);
    (10 * BLOCK_SECS).max(lat) + FULFIL_LADDER_SECS
}

/// The upload budget for `t` sequential transactions (App. E.3): max(T × 24 s + 300 s, T × the
/// p95 inclusion latency).
pub fn upload_budget_secs(t: u32, p95_secs: Option<f64>) -> u64 {
    let base = u64::from(t) * 2 * BLOCK_SECS + 300;
    let lat = p95_secs.map_or(0, |p| (f64::from(t) * p).ceil() as u64);
    base.max(lat)
}

/// Trigger (iv): the slack before the exit point is below the upload budget + 5 blocks per
/// remaining transaction.
pub fn slack_short(now: u64, exit_point: u64, remaining: u32, p95_secs: Option<f64>) -> bool {
    let need = upload_budget_secs(remaining, p95_secs) + u64::from(remaining) * 5 * BLOCK_SECS;
    exit_point.saturating_sub(now) < need
}

/// The cost (wei) of `gas` at `max_fee` per gas.
pub fn cost_wei(gas: u64, max_fee: u128) -> u128 {
    u128::from(gas).saturating_mul(max_fee)
}

// ── top-ups ──────────────────────────────────────────────────────────────────

/// A top-up never brings a key above this many times the configured top-up level, whatever the
/// fees read from the chain make of the floor.
pub const TOP_UP_CAP_MULTIPLE: u128 = 4;
/// The staked key sends one uploader key at most this many times the configured top-up level in
/// any 24 hours.
pub const TOP_UP_DAILY_MULTIPLE: u128 = 24;

/// Why a key below its floor gets no top-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopUpRefusal {
    /// It already holds the most a top-up brings a key to.
    AtCap,
    /// The key's 24-hour total leaves no room for it.
    Daily,
    /// The staked key needs what it holds for the fulfils of the locks held.
    Reserve,
}

/// What a top-up brings a key to: the configured level, or `floor` (twice a worst-case session at
/// the fees used) where that is higher, never above `cap`.
pub fn top_up_target(top_up_wei: u128, floor: u128, cap: u128) -> u128 {
    top_up_wei.max(floor).min(cap)
}

/// The wei to send a key holding `have`, towards `target`: all of it when the key's 24-hour total
/// (`daily_left`) and what the staked key can spare (`spare`) leave room; else what brings the key
/// to one session's worth (`one`), when they leave room for that; else nothing.
pub fn top_up_value(
    have: u128,
    target: u128,
    one: u128,
    daily_left: u128,
    spare: u128,
) -> Result<u128, TopUpRefusal> {
    if have >= target {
        return Err(TopUpRefusal::AtCap);
    }
    let want = target - have;
    let room = daily_left.min(spare);
    if want <= room {
        return Ok(want);
    }
    if have < one && one <= target && one - have <= room {
        return Ok(one - have);
    }
    Err(if daily_left <= spare {
        TopUpRefusal::Daily
    } else {
        TopUpRefusal::Reserve
    })
}

/// Whether a key's balance `bal`, read at or after a transfer's block, shows that transfer of
/// `value` on top of the `before` it held. The key may have spent since (a session that began
/// right after the transfer), and `before` may have been read a block early, so one session's
/// cost (`one`), or half the transfer where that is more, may be missing.
pub fn top_up_shown(bal: u128, before: u128, value: u128, one: u128) -> bool {
    let slack = one.max(value / 2);
    bal.saturating_add(slack) >= before.saturating_add(value)
}

/// Whether a node's error answer to a top-up's send proves it does not hold the transfer: a
/// refusal of the transaction itself, which a node makes before it pools or forwards anything (its
/// nonce is used or out of reach, its fees are under what the pool takes or above what the account
/// or the RPC's fee cap allows, its gas, size, type or signature is wrong, the pool is full, it
/// reverts). Any other error answer may come after the transfer was taken: a replica that
/// forwards to the sequencer and then times out on it, an internal error, a gateway's limit
/// behind which the node may have answered. Its record then stays pending, and nothing else is
/// sent to the key until the transfer's fate is read. `message` is the error's text.
pub fn top_up_refused(message: &str) -> bool {
    let m = message.to_ascii_lowercase();
    [
        "nonce too low",
        "nonce too high",
        "underpriced",
        "less than block base fee",
        "insufficient funds",
        "intrinsic gas too low",
        "exceeds block gas limit",
        "exceeds the configured cap",
        "higher than max fee per gas",
        "invalid sender",
        "invalid chain id",
        "only replay-protected",
        "oversized data",
        "transaction type not supported",
        "txpool is full",
        "execution reverted",
    ]
    .iter()
    .any(|phrase| m.contains(phrase))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ladder_starts_low_moves_to_the_fixed_rung_then_replaces_up_to_its_cap() {
        let mut l = TipLadder::new(100_000, 10_000_000, 20_000_000, false);
        assert_eq!(l.tip(), 100_000);
        assert_eq!(l.escalate(), Some(10_000_000));
        assert_eq!(l.escalate(), Some(11_250_000));
        assert_eq!(l.escalate(), Some(12_656_250));
        let mut n = 0;
        while l.escalate().is_some() {
            n += 1;
        }
        assert!(l.tip() <= 20_000_000 && bump(l.tip()) > 20_000_000);
        assert_eq!(l.steps(), 2 + n);
        // At the cap it holds.
        assert_eq!(l.escalate(), None);
        // Escalated keys start at the fixed rung.
        assert_eq!(
            TipLadder::new(100_000, 10_000_000, 20_000_000, true).tip(),
            10_000_000
        );
        // A start above the fixed rung (the testnet default): the first trigger replaces.
        let mut t = TipLadder::new(100_000_000, 10_000_000, 4_000_000_000, false);
        assert_eq!(t.escalate(), Some(112_500_000));
        // Tips set above the cap are held to it (the cap used to rise to them instead, over the
        // key's fee ceiling): it starts at the cap and holds there.
        let mut over = TipLadder::new(10_000_000_000, 0, 4_000_000_000, false);
        assert_eq!((over.tip(), over.cap()), (4_000_000_000, 4_000_000_000));
        assert_eq!(over.escalate(), None);
        assert_eq!(TipLadder::new(1, 50, 10, false).cap(), 10);
        assert_eq!(TipLadder::new(1, 50, 10, true).tip(), 10);
    }

    #[test]
    fn replacements_outbid_both_fields_by_an_eighth() {
        assert_eq!(bump(1_000), 1_125);
        assert_eq!(bump(1), 2);
        let (t, m) = over_floor(100, 1_000, Some((1_000, 3_000)));
        assert_eq!((t, m), (1_125, 3_375));
        assert_eq!(
            over_floor(2_000, 5_000, Some((1_000, 3_000))),
            (2_000, 5_000)
        );
        assert_eq!(over_floor(7, 5, None), (7, 7));
        assert_eq!(max_fee(250, 100_000_000), 100_000_500);
        assert!(below_cap(1_000_000, FINAL_RESERVED_RUNGS) < 1_000_000);
        assert!(bump(bump(below_cap(1_000_000, 2))) <= 1_000_000);
    }

    fn block(number: u64, room: bool, outbid: bool) -> BlockSeen {
        BlockSeen {
            number,
            gas_used: if room { 1_000_000 } else { 29_000_000 },
            gas_limit: 30_000_000,
            outbid,
        }
    }

    #[test]
    fn two_blocks_with_room_are_trigger_one_unless_filtered() {
        let gas = 3_000_000;
        let mut w = RungWatch::new(100);
        // The broadcast's own block and earlier ones do not count.
        assert_eq!(w.observe(&block(100, true, false), gas, false), None);
        assert_eq!(w.observe(&block(101, true, false), gas, false), None);
        assert_eq!(
            w.observe(&block(102, true, false), gas, false),
            Some(TipTrigger::RoomTwice)
        );
        // Filtered by the DA cap: room says nothing, and only staleness fires.
        let mut w = RungWatch::new(100);
        for n in 101..105 {
            assert_eq!(w.observe(&block(n, true, false), gas, true), None);
        }
        assert_eq!(
            w.observe(&block(105, true, false), gas, true),
            Some(TipTrigger::Stale)
        );
        // Repeats are ignored.
        assert_eq!(w.observe(&block(103, true, false), gas, false), None);
    }

    #[test]
    fn a_full_block_that_outbid_it_is_trigger_two_and_five_blocks_trigger_three() {
        let gas = 3_000_000;
        let mut w = RungWatch::new(10);
        assert_eq!(w.observe(&block(11, false, false), gas, false), None);
        assert_eq!(
            w.observe(&block(12, false, true), gas, false),
            Some(TipTrigger::Outbid)
        );
        let mut w = RungWatch::new(10);
        for n in 11..15 {
            assert_eq!(w.observe(&block(n, false, false), gas, false), None);
        }
        assert_eq!(
            w.observe(&block(15, false, false), gas, false),
            Some(TipTrigger::Stale)
        );
    }

    #[test]
    fn two_floor_signals_in_a_row_escalate() {
        let mut s = FloorStreak::default();
        assert!(!s.note(true));
        assert!(!s.note(false));
        assert!(!s.note(true));
        assert!(s.note(true));
        // It starts over afterwards.
        assert!(!s.note(true));
        assert!(TipTrigger::RoomTwice.is_floor_signal());
        assert!(TipTrigger::Underpriced.is_floor_signal());
        assert!(!TipTrigger::Stale.is_floor_signal());
        assert!(!TipTrigger::Outbid.is_floor_signal());
        assert!(!TipTrigger::Slack.is_floor_signal());
    }

    #[test]
    fn chunks_split_by_position_like_the_codec() {
        let mut positions = [0u32; 17];
        for (q, p) in positions.iter_mut().enumerate() {
            *p = (17 - q as u32) * 10;
        }
        let qs: Vec<usize> = (0..16).collect();
        let c = split(&qs, &positions, 4);
        assert_eq!(c.len(), 4);
        // Highest query first in position order.
        assert_eq!(c[0], vec![12, 13, 14, 15]);
        assert_eq!(c[3], vec![0, 1, 2, 3]);
        assert_eq!(split(&qs, &positions, 3).len(), 6);
        assert_eq!(split(&[5], &positions, 2), vec![vec![5]]);
        assert_eq!(mask_of(&[0, 16]), 1 | 1 << 16);
        assert_eq!(queries_of(0b101), vec![0, 2]);
    }

    #[test]
    fn session_lengths_match_e3_without_the_da_split() {
        assert_eq!(session_txs(None, false), 4);
        assert_eq!(session_txs(None, true), 3);
        assert_eq!(session_txs(Some(4), false), 6);
        assert_eq!(session_txs(Some(4), true), 6);
        assert_eq!(session_txs(Some(3), false), 8);
        assert_eq!(session_txs(Some(3), true), 7);
        assert_eq!(session_txs(Some(2), false), 10);
        assert_eq!(session_txs(Some(2), true), 10);
        let g = worst_case_session_gas();
        assert!(g > 13_000_000 && g < 20_000_000, "{g}");
    }

    #[test]
    fn a_send_needs_its_followers_and_the_fulfil_before_the_exit_point() {
        // Cutoff at 10,000; a 228-s release budget.
        let exit = exit_point(10_000, 228);
        assert_eq!(exit, 10_000 - 24 - 228);
        // 4 transactions + the fulfil, 24 s each, + 30 s.
        let need = 5 * 24 + 30;
        assert!(send_fits(exit - need, exit, 4, 30));
        assert!(!send_fits(exit - need + 1, exit, 4, 30));
        assert!(send_fits(exit - 78, exit, 1, 30));
        assert!(!send_fits(exit - 77, exit, 1, 30));
        assert!(!send_fits(exit, exit, 0, 0));
    }

    /// A top-up's size comes from the configured level: capped at a multiple of it, held to what
    /// the key's 24-hour total and the staked key's own needs leave.
    #[test]
    fn a_top_up_is_bounded_by_the_configured_level_the_daily_total_and_the_reserve() {
        const ETH: u128 = 1_000_000_000_000_000_000;
        let level = ETH / 100;
        let cap = TOP_UP_CAP_MULTIPLE * level;
        // Calm fees: the configured level. A floor above it: the floor. A floor far above (a base
        // fee of 50 gwei makes it 3 ETH): the cap.
        assert_eq!(top_up_target(level, 3 * level / 10, cap), level);
        assert_eq!(top_up_target(level, 2 * level, cap), 2 * level);
        assert_eq!(top_up_target(level, 315 * level, cap), cap);
        let one = level / 6;
        let plenty = 10 * ETH;
        assert_eq!(top_up_value(0, level, one, plenty, plenty), Ok(level));
        assert_eq!(
            top_up_value(level / 4, level, one, plenty, plenty),
            Ok(level - level / 4)
        );
        // At (or above) what a top-up gives: nothing.
        assert_eq!(
            top_up_value(level, level, one, plenty, plenty),
            Err(TopUpRefusal::AtCap)
        );
        // Room for less than all of it: a session's worth, if the key is below that.
        assert_eq!(top_up_value(0, level, one, level / 2, plenty), Ok(one));
        assert_eq!(top_up_value(0, level, one, plenty, one), Ok(one));
        // No room for a session's worth either, or the key already holds one: nothing, and the
        // tighter bound is named.
        assert_eq!(
            top_up_value(0, level, one, one - 1, plenty),
            Err(TopUpRefusal::Daily)
        );
        assert_eq!(
            top_up_value(0, level, one, plenty, 0),
            Err(TopUpRefusal::Reserve)
        );
        assert_eq!(
            top_up_value(one, level, one, level / 2, plenty),
            Err(TopUpRefusal::Daily)
        );
        // A session that costs more than a top-up may give is not chased.
        assert_eq!(
            top_up_value(0, level, 2 * level, level / 2, plenty),
            Err(TopUpRefusal::Daily)
        );
        // Shown: the transfer on top of what the key held, less at most half of it (more than a
        // session here) spent since.
        assert!(top_up_shown(level, 0, level, one));
        assert!(top_up_shown(level / 2, 0, level, one));
        assert!(!top_up_shown(level / 2 - 1, 0, level, one));
        assert!(!top_up_shown(0, 0, level, one), "a balance stuck at 0");
        assert!(!top_up_shown(level / 4, level / 4, level, one), "unchanged");
        // A session that costs more than half the transfer: that much may be missing.
        assert!(top_up_shown(level / 4, 0, level, 3 * level / 4));
        assert!(!top_up_shown(level / 4 - 1, 0, level, 3 * level / 4));
    }

    /// Only a refusal of the transaction itself proves the node does not hold a top-up (geth's and
    /// op-geth's pool errors, as nodes and gateways word them); any other error answer may come
    /// after the transfer was taken.
    #[test]
    fn only_a_refusal_of_the_transfer_proves_it_was_not_taken() {
        for refused in [
            "nonce too low: next nonce 8, tx nonce 7",
            "nonce too high",
            "replacement transaction underpriced",
            "transaction underpriced: tip needed 10000000, tip permitted 1",
            "max fee per gas less than block base fee: address 0x1, maxFeePerGas: 1, baseFee: 2",
            "insufficient funds for gas * price + value: balance 0, tx cost 21000",
            "intrinsic gas too low: gas 0, minimum needed 21000",
            "exceeds block gas limit",
            "tx fee (1.20 ether) exceeds the configured cap (1.00 ether)",
            "max priority fee per gas higher than max fee per gas",
            "invalid sender",
            "invalid chain id for signer",
            "only replay-protected (EIP-155) transactions allowed over RPC",
            "oversized data",
            "transaction type not supported",
            "txpool is full",
            "execution reverted",
            "Nonce Too Low",
        ] {
            assert!(top_up_refused(refused), "{refused}");
        }
        for unknown in [
            "context deadline exceeded",
            "upstream request timeout",
            "request timed out",
            "internal error",
            "Internal server error",
            "429 Too Many Requests",
            "rate limit exceeded",
            "header not found",
            "already known",
            "",
        ] {
            assert!(!top_up_refused(unknown), "{unknown}");
        }
    }

    #[test]
    fn the_final_margin_and_the_upload_budget_follow_the_latency() {
        assert_eq!(final_chunk_margin(0, None), 240);
        assert_eq!(final_chunk_margin(0, Some(20.0)), 240);
        assert_eq!(final_chunk_margin(0, Some(90.0)), 300);
        assert_eq!(final_chunk_margin(100, None), 144);
        assert_eq!(final_chunk_margin(600, Some(90.0)), 600);
        assert_eq!(upload_budget_secs(4, None), 396);
        assert_eq!(upload_budget_secs(4, Some(200.0)), 800);
        assert_eq!(p95(&[]), None);
        let v: Vec<f64> = (1..=20).map(f64::from).collect();
        assert_eq!(p95(&v), Some(19.0));
        assert_eq!(p95(&[7.0]), None, "too few to be a distribution");
        // Slack: budget 396 + 4 × 60.
        assert!(slack_short(1_000, 1_000 + 635, 4, None));
        assert!(!slack_short(1_000, 1_000 + 636, 4, None));
    }

    /// A transaction in flight across a 10-minute sleep or outage used to be a 600 s sample, and
    /// with fewer than 20 samples the p95 was it: the final chunk's margin went from 240 s to
    /// 1,320 s and a 4-transaction budget from 396 s to 2,400 s. Measured in blocks it is the
    /// blocks it took; one outlier among a few never decides; one sample counts for 300 s at most.
    #[test]
    fn one_slow_sample_does_not_move_the_margins() {
        // Mined two blocks after the head its broadcast saw, however late it was seen.
        assert_eq!(latency_sample(1_000, Some(1_002), false), Some(24.0));
        assert_eq!(latency_sample(1_000, Some(1_000), false), Some(12.0));
        assert_eq!(
            latency_sample(1_000, Some(1_000 + 50 * 60), false),
            Some(300.0)
        );
        // Not measurable in blocks: no head before the broadcast, a broadcast that did not reach
        // the node, a receipt from before this drive, no receipt block.
        assert_eq!(latency_sample(0, Some(1_002), false), None);
        assert_eq!(latency_sample(1_000, Some(1_002), true), None);
        assert_eq!(latency_sample(1_000, Some(990), false), None);
        assert_eq!(latency_sample(1_000, None, false), None);
        // The old figures for one 600 s sample, and now.
        assert_eq!(final_chunk_margin(0, Some(600.0)), 1_320);
        assert_eq!(upload_budget_secs(4, Some(600.0)), 2_400);
        assert_eq!(p95(&[600.0]), None);
        assert_eq!(p95(&[24.0, 24.0, 12.0, 24.0, 600.0]), Some(24.0));
        let p = p95(&[24.0, 24.0, 12.0, 24.0, 600.0]);
        assert_eq!(final_chunk_margin(0, p), 240);
        assert_eq!(upload_budget_secs(4, p), 396);
        // Two slow ones among five are the chain's state, and count, clamped.
        assert_eq!(p95(&[24.0, 24.0, 12.0, 300.0, 300.0]), Some(300.0));
    }
}
