//! The chain-loss watch (review r6 D2): a page when the miner has lost the chain while it holds
//! locks, and one per lock whose cutoff comes inside its release margin meanwhile.
//!
//! Fulfils, releases and the state refresh all go through the one `[chain] rpc_url`, so a miner cut
//! off from it (a flooded link, an on-path drop, a dead provider) can neither prove nor give back
//! what it holds, and every lock is slashed at its deadline plus grace. Before this, nothing said so:
//! the refresh failure was a debug line, the claim hold a WARN, and the first page (LOCK-LATE) came
//! after the deadline. The watch keys on the age of the last successful refresh (the same
//! `last_refresh` the claim-freshness hold reads) and on the journal, the record of every lock held:
//! - `PAGE: CHAIN-UNREACHABLE` once no refresh has succeeded for [`UNREACHABLE_AFTER`] while a lock
//!   is held, again every [`UNREACHABLE_REPEAT`] while it lasts;
//! - `PAGE: LOCK-AT-RISK <job>` meanwhile, for each lock whose recorded cutoff is within the release
//!   margin (`DEADLINE_RELEASE_MARGIN_SECS`): the miner would be releasing it now, and cannot. Once,
//!   and once more at half the time that was left. Judged on the host clock's chain-time estimate,
//!   which needs no RPC.
//!
//! A miner that holds no lock loses nothing to an outage but its income: it cannot claim while it
//! cannot read the chain, and nothing would ever say so. It pages `CHAIN-UNREACHABLE` too, later
//! ([`IDLE_UNREACHABLE_AFTER`]) and less often ([`IDLE_UNREACHABLE_REPEAT`]), and both that page
//! and its worker look judge the outage on awake time ([`RefreshAge`]): an idle miner lets the PC
//! sleep, and a night's sleep is no outage.
//!
//! On Windows the watch also recycles workers (review r6 G-1). A Low-integrity worker keeps the
//! network, so one whose guest broke out of its executor can cut the miner off its RPC without
//! ending it (the host's ephemeral ports held open, or the uplink flooded): nothing crashes, so the
//! crash-loop guard never counts it, and every lock runs to a slash. When no chain read has
//! succeeded for [`RECYCLE_AFTER`] while workers run, locks held or not (a miner cut off holds none
//! for long, and can take none), the watch looks for the
//! symptom: the sockets each worker's processes hold (`zkminer_prover::netwatch`; an honest worker
//! holds none while it proves). Only the workers past the limits are stopped, busy or not
//! (`PAGE: WORKERS-RECYCLED`, naming each slot, its pids and its sockets); a proof stopped that way
//! is retried without counting an attempt (`zkminer_prover::dispatcher::WorkerRecycled`). When no
//! worker holds sockets, no proof is stopped: only idle workers, and the page says the link or the
//! endpoint is down. Rate limits do not hold it back: a worker found holding sockets is stopped
//! while the endpoint answers 429s (which such a worker could cause itself).
//!
//! An outage anyone can cause must not churn the cards, so the stops are spaced: at least
//! [`RECYCLE_GAP_FIRST`] after the last one, doubling with each in the last [`RECYCLE_WINDOW`] up
//! to [`RECYCLE_GAP_MAX`], whatever the chain did after each. A stop of workers found holding
//! sockets needs only [`RECYCLE_GAP_FIRST`] after the last such stop: it had evidence, not timing,
//! and a recycle that found nobody does not hold it back. More than one can come in one outage. On
//! Linux a confined worker has no socket at all, so it is not done there.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy::primitives::B256;
use zkminer_prover::netwatch::{Limits, SlotSockets};

/// No successful chain read for this long, with a lock held, pages. Well past a refresh's normal
/// period (15 s) and the claim-freshness hold (35 s), so one slow or failed read does not.
pub(crate) const UNREACHABLE_AFTER: Duration = Duration::from_secs(60);

/// How often CHAIN-UNREACHABLE is repeated while the outage lasts.
pub(crate) const UNREACHABLE_REPEAT: Duration = Duration::from_secs(5 * 60);

/// No successful chain read for this long with no lock held pages too: nothing is at stake, but
/// the miner claims nothing, and its operator would otherwise never hear of it.
pub(crate) const IDLE_UNREACHABLE_AFTER: Duration = Duration::from_secs(10 * 60);

/// How often that is repeated while the outage lasts.
pub(crate) const IDLE_UNREACHABLE_REPEAT: Duration = Duration::from_secs(3600);

/// How often the watch looks.
const TICK: Duration = Duration::from_secs(5);

/// Whether an outage recycles the workers: where they can reach the network (see the module docs).
const RECYCLE_ON_OUTAGE: bool = cfg!(windows);

/// No chain read for this long, with locks held and workers running, recycles the workers. Long
/// enough that an honest blip never kills a proof, short of the shortest lock's deadline plus grace
/// (about 35 min) by more than the release margin, so a recycle that frees the link still leaves
/// time to release.
pub(crate) const RECYCLE_AFTER: Duration = Duration::from_secs(10 * 60);

/// The least time between two recycles, and all a stop of workers found holding sockets waits.
pub(crate) const RECYCLE_GAP_FIRST: Duration = Duration::from_secs(30 * 60);

/// The most the gap between two recycles grows to.
pub(crate) const RECYCLE_GAP_MAX: Duration = Duration::from_secs(4 * 3600);

/// The recycles that double the gap: those in the last day.
pub(crate) const RECYCLE_WINDOW: Duration = Duration::from_secs(24 * 3600);

/// A lock on record: its job and its recorded cutoff (unix seconds, 0 unknown).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HeldLock {
    pub job: B256,
    pub cutoff: u64,
}

/// What a look at the chain's state calls for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Action {
    /// `PAGE: CHAIN-UNREACHABLE`: no chain read for `secs` with `locks` held, the earliest cutoff
    /// `earliest` (0 unknown).
    Unreachable {
        secs: u64,
        locks: usize,
        earliest: u64,
    },
    /// `PAGE: LOCK-AT-RISK`: `job`'s cutoff is `left` seconds away, inside its release margin.
    AtRisk { job: B256, left: u64, cutoff: u64 },
    /// The chain answers again after an outage that was paged.
    Restored { secs: u64 },
}

/// The watch's memory between looks.
pub(crate) struct Watch {
    /// When the watch started: the age of chain data never read.
    started: Instant,
    /// The outage under way: when it was first seen.
    outage: Option<Instant>,
    /// When CHAIN-UNREACHABLE was last paged in this outage.
    paged: Option<Instant>,
    /// Locks paged at risk in this outage: the time that was left when first paged, and whether the
    /// second page went out.
    at_risk: HashMap<B256, (u64, bool)>,
    /// When the workers were recycled, within the last [`RECYCLE_WINDOW`], oldest first.
    recycles: VecDeque<Instant>,
    /// When workers found holding sockets were last stopped: all the next such stop waits for.
    suspects_stopped: Option<Instant>,
}

impl Watch {
    pub(crate) fn new(now: Instant) -> Self {
        Watch {
            started: now,
            outage: None,
            paged: None,
            at_risk: HashMap::new(),
            recycles: VecDeque::new(),
            suspects_stopped: None,
        }
    }

    /// Whether the outage calls for a look at the workers' sockets now: no chain read for
    /// [`RECYCLE_AFTER`] (`age`, as in [`Watch::step`]) while a prove worker is up
    /// (`workers_running`), locks held or not: a worker that cut the miner off its RPC is just as
    /// much there when none is (and with no lock held, no proof is lost to a stop). Rate limits do
    /// not veto it (see the module docs).
    pub(crate) fn recycle_look_due(
        &self,
        now: Instant,
        age: Option<Duration>,
        workers_running: bool,
    ) -> bool {
        let age = age.unwrap_or_else(|| now.saturating_duration_since(self.started));
        age >= RECYCLE_AFTER && workers_running
    }

    /// The least time after the last recycle before the next: [`RECYCLE_GAP_FIRST`] doubled for each
    /// recycle in the last [`RECYCLE_WINDOW`] after the first, up to [`RECYCLE_GAP_MAX`]; just
    /// [`RECYCLE_GAP_FIRST`] when the look `found` workers holding sockets.
    pub(crate) fn recycle_gap(&mut self, now: Instant, found: bool) -> Duration {
        while self
            .recycles
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= RECYCLE_WINDOW)
        {
            self.recycles.pop_front();
        }
        let n = self.recycles.len() as u32;
        if found || n <= 1 {
            return RECYCLE_GAP_FIRST;
        }
        RECYCLE_GAP_FIRST
            .saturating_mul(1u32 << (n - 1).min(16))
            .min(RECYCLE_GAP_MAX)
    }

    /// Whether a recycle may run now, after a look that `found` (or did not) workers holding
    /// sockets; if so, recorded as done. A stop of workers found holding sockets waits only for
    /// the last such stop: a recycle that found nobody does not hold it back.
    pub(crate) fn recycle_now(&mut self, now: Instant, found: bool) -> bool {
        let gap = self.recycle_gap(now, found);
        let last = if found {
            self.suspects_stopped
        } else {
            self.recycles.back().copied()
        };
        let due = last.is_none_or(|t| now.saturating_duration_since(t) >= gap);
        if due {
            self.recycles.push_back(now);
            if found {
                self.suspects_stopped = Some(now);
            }
        }
        due
    }

    /// One look. `age`: since the last successful refresh (`None`: none yet). `held`: the journal's
    /// locks. `chain_now`: the chain-time estimate. `margin`: the release margin.
    pub(crate) fn step(
        &mut self,
        now: Instant,
        age: Option<Duration>,
        held: &[HeldLock],
        chain_now: u64,
        margin: u64,
    ) -> Vec<Action> {
        let mut out = Vec::new();
        let age = age.unwrap_or_else(|| now.saturating_duration_since(self.started));
        if age < UNREACHABLE_AFTER {
            if let Some(since) = self.outage.take() {
                if self.paged.is_some() {
                    out.push(Action::Restored {
                        secs: now.saturating_duration_since(since).as_secs() + age.as_secs(),
                    });
                }
            }
            self.paged = None;
            self.at_risk.clear();
            return out;
        }
        self.outage.get_or_insert(now);
        self.at_risk
            .retain(|job, _| held.iter().any(|h| h.job == *job));
        // With no lock held: later, and less often (see the module docs).
        let (after, repeat) = if held.is_empty() {
            (IDLE_UNREACHABLE_AFTER, IDLE_UNREACHABLE_REPEAT)
        } else {
            (UNREACHABLE_AFTER, UNREACHABLE_REPEAT)
        };
        if age >= after
            && self
                .paged
                .is_none_or(|t| now.saturating_duration_since(t) >= repeat)
        {
            self.paged = Some(now);
            out.push(Action::Unreachable {
                secs: age.as_secs(),
                locks: held.len(),
                earliest: held
                    .iter()
                    .filter(|h| h.cutoff != 0)
                    .map(|h| h.cutoff)
                    .min()
                    .unwrap_or(0),
            });
        }
        for h in held {
            if h.cutoff == 0 || chain_now.saturating_add(margin) < h.cutoff {
                continue;
            }
            let left = h.cutoff.saturating_sub(chain_now);
            let page = match self.at_risk.get_mut(&h.job) {
                None => {
                    self.at_risk.insert(h.job, (left, false));
                    true
                }
                Some((first, again)) if !*again && left <= *first / 2 => {
                    *again = true;
                    true
                }
                Some(_) => false,
            };
            if page {
                out.push(Action::AtRisk {
                    job: h.job,
                    left,
                    cutoff: h.cutoff,
                });
            }
        }
        out
    }
}

/// The page text for `a`.
pub(crate) fn describe(a: &Action, margin: u64) -> String {
    match a {
        Action::Unreachable { secs, locks: 0, .. } => format!(
            "PAGE: CHAIN-UNREACHABLE — no successful chain read for {secs}s; no lock is held, so \
             nothing is at stake, but the miner claims no job until a read succeeds again. Check \
             this host's link and the RPC endpoint ([chain] rpc_url); on Windows a worker found \
             holding this host's network is stopped (WORKERS-RECYCLED). If it goes on, restart \
             the miner"
        ),
        Action::Unreachable {
            secs,
            locks,
            earliest,
        } => format!(
            "PAGE: CHAIN-UNREACHABLE — no successful chain read for {secs}s while holding {locks} \
             lock(s) (earliest cutoff {}: its slash opens then; the grace is already in it); they \
             can be neither fulfilled nor released until the chain answers, and each still held at \
             its cutoff is slashed in full. Check this host's link and the RPC endpoint ([chain] \
             rpc_url). A restart with the same endpoint gains nothing. If the endpoint stays down, \
             move to a working one early: `zkminer stop --keep-locks`, change [chain] rpc_url, \
             start again (a start may prove the held locks again, which takes their proving time)",
            if *earliest == 0 {
                "unknown".to_string()
            } else {
                zkminer_chain::exit::fmt_unix(*earliest)
            }
        ),
        Action::AtRisk { job, left, cutoff } => format!(
            "PAGE: LOCK-AT-RISK {} — its cutoff is in {left}s ({}), inside the {margin}s a release \
             needs, and the chain is unreachable: it is slashed in full unless the chain comes back \
             in time",
            super::short_id(*job),
            zkminer_chain::exit::fmt_unix(*cutoff)
        ),
        Action::Restored { secs } => {
            format!("chain reachable again after about {secs}s without a successful read")
        }
    }
}

/// The page for a recycle after `secs` without a chain read, with `locks` held, that stops the
/// workers of `suspects` (each slot with its pids and sockets), found past `limits`.
pub(crate) fn describe_recycle(
    secs: u64,
    locks: usize,
    suspects: &[SlotSockets],
    limits: &Limits,
) -> String {
    let slots: Vec<String> = suspects
        .iter()
        .map(|s| {
            let mut pids: Vec<String> = s.pids.iter().take(8).map(|p| p.to_string()).collect();
            if s.pids.len() > 8 {
                pids.push(format!("+{} more", s.pids.len() - 8));
            }
            format!(
                "{} ({}, pid {}: {})",
                s.slot,
                if s.busy { "busy" } else { "idle" },
                pids.join(" "),
                s.sockets
            )
        })
        .collect();
    format!(
        "PAGE: WORKERS-RECYCLED — no chain read for {secs}s with {locks} lock(s) held, and {} \
         worker(s) held more network sockets than a prover does (over {} TCP or {} UDP; {} and {} \
         set the limits): stopped {}. Each starts again when next needed; a proof stopped this way \
         is retried and not counted against its job or card. A worker holding sockets may be \
         holding this host's network: see which job it was proving",
        suspects.len(),
        limits.tcp,
        limits.udp,
        zkminer_prover::netwatch::TCP_MAX_ENV,
        zkminer_prover::netwatch::UDP_MAX_ENV,
        slots.join("; ")
    )
}

/// The page for a look that found no worker holding sockets, after `secs` without a chain read
/// with `locks` held; `idle` idle workers were stopped. With `error`, for a look that could not
/// read the workers' sockets at all: nothing is known, and nothing was stopped.
pub(crate) fn describe_no_suspects(
    secs: u64,
    locks: usize,
    idle: usize,
    error: Option<&str>,
) -> String {
    match error {
        None => format!(
            "PAGE: CHAIN-UNREACHABLE — no chain read for {secs}s with {locks} lock(s) held, and \
             no worker holds network sockets, so the link or the RPC endpoint ([chain] rpc_url) \
             is down. No proof was stopped; {idle} idle worker(s) were (each starts again when \
             next needed)"
        ),
        Some(e) => format!(
            "PAGE: CHAIN-UNREACHABLE — no chain read for {secs}s with {locks} lock(s) held, and \
             the workers' sockets could not be read ({e}), so it is not known whether a worker \
             holds this host's network. No worker was stopped; the look is repeated"
        ),
    }
}

/// The page when this host has no ephemeral TCP port left (`why`: the miner's own bind's error),
/// by what was done (`stop`, with how many workers it stopped).
pub(crate) fn describe_ports_exhausted(
    secs: u64,
    locks: usize,
    stop: &Stop,
    stopped: usize,
    why: &str,
) -> String {
    let done = match stop {
        Stop::Suspects => format!(
            "The workers whose processes hold sockets past the limits were stopped ({stopped}, \
             busy or not; a proof stopped so is retried without counting an attempt)"
        ),
        Stop::All => format!(
            "Its workers' only-bound sockets could not be counted, so every prover worker was \
             stopped, busy or not ({stopped}; a proof stopped so is retried without counting an \
             attempt)"
        ),
        Stop::Idle | Stop::Nothing => "No worker of the miner holds them, so no proof was \
             stopped: another program of this PC does"
            .to_string(),
    };
    format!(
        "PAGE: PORTS-EXHAUSTED — no chain read for {secs}s with {locks} lock(s) held, and this host \
         has no ephemeral TCP port free (a bind of the miner's own failed: {why}), so no new \
         connection can be opened, to the RPC or anywhere. {done}. `Get-NetTCPConnection -State \
         Bound | Group-Object OwningProcess | Sort-Object Count` names the holder; end it, or \
         restart the PC"
    )
}

/// Whether `e`, from binding a TCP socket to port 0, says the host's ephemeral ports are gone
/// (`WSAEADDRINUSE`, `WSAENOBUFS`), which no link outage does.
fn is_port_exhaustion(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(10048 | 10055))
}

/// The miner's own probe of the host's ephemeral TCP ports: one socket bound to 127.0.0.1:0 (the
/// same pool as every address's, measured; never listening, so no firewall prompt), closed at
/// once. `Some(error)` when Windows has no port to give it.
fn ports_exhausted() -> Option<std::io::Error> {
    let probe = tokio::net::TcpSocket::new_v4()
        .and_then(|s| s.bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0))));
    probe.err().filter(is_port_exhaustion)
}

/// What a look stops. The workers found holding sockets (`found`), busy or not, in any case. With
/// the ports gone (`exhausted`) and none of ours holding sockets: nothing, where the only-bound
/// sockets were counted (`counted`: another program holds the ports, and stopping proofs frees none
/// of them, W8-FR F4); every worker where they could not be (it cannot be told). Else the idle ones.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    All,
    Suspects,
    Idle,
    Nothing,
}

fn what_to_stop(exhausted: bool, found: bool, counted: bool) -> Stop {
    match (exhausted, found, counted) {
        (_, true, _) => Stop::Suspects,
        (true, false, true) => Stop::Nothing,
        (true, false, false) => Stop::All,
        (false, false, _) => Stop::Idle,
    }
}

/// What a recycle stopped: the workers found holding sockets, or (none found) the idle ones; or
/// workers found holding sockets that the gap since the last recycle held back.
enum Stopped {
    /// The host's ephemeral ports were gone (why): what was decided, and how many workers it
    /// stopped (`None`: the gap since the last such stop held it back).
    PortsExhausted(Stop, Option<usize>, String),
    Suspects(Vec<SlotSockets>),
    Idle(usize),
    HeldBack(Vec<SlotSockets>),
    /// The workers' sockets could not be read (why): nothing was stopped, and no recycle is on
    /// record.
    Unread(String),
}

/// The workers a look found holding more sockets than a prover does, or why the look could not
/// tell. A table that cannot be read says nothing about who holds the network: it is not a look
/// that found nobody.
fn suspects_of(
    survey: std::io::Result<Vec<SlotSockets>>,
    limits: &Limits,
) -> Result<Vec<SlotSockets>, String> {
    match survey {
        Ok(all) => Ok(zkminer_prover::netwatch::suspects(&all, limits)
            .into_iter()
            .cloned()
            .collect()),
        Err(e) => Err(e.to_string()),
    }
}

/// The outage recycle, off the runtime (it reads the system's socket tables and ends processes):
/// look at each worker's sockets and, if the gap allows, stop those past the limits, or the idle
/// workers when none is. `None` when nothing was done (and nobody held sockets).
fn recycle(now: Instant, watch: &std::sync::Mutex<Watch>) -> Option<Stopped> {
    let pool = zkminer_prover::engine::worker_pool()?;
    // Evidence too, as sockets found are (the suspect gap): the tables do not list a socket that
    // is only bound, so a worker holding every port may show none (W10-n-resources-1).
    let limits = Limits::from_env();
    if let Some(why) = ports_exhausted() {
        // Who holds them: the workers' sockets, only-bound ones included where they are counted.
        let suspects = suspects_of(pool.worker_sockets(), &limits);
        let counted = suspects.is_ok() && zkminer_prover::netwatch::bound_sockets_counted();
        let holders = suspects.unwrap_or_default();
        let stop = what_to_stop(true, !holders.is_empty(), counted);
        if stop == Stop::Nothing {
            return Some(Stopped::PortsExhausted(stop, Some(0), why.to_string()));
        }
        let due = watch
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .recycle_now(now, true);
        let stopped = due.then(|| match stop {
            Stop::Suspects => {
                let keys: Vec<String> = holders.iter().map(|s| s.slot.clone()).collect();
                pool.stop_slots(&keys).len()
            }
            _ => pool.stop_all_slots().len(),
        });
        return Some(Stopped::PortsExhausted(stop, stopped, why.to_string()));
    }
    let suspects = match suspects_of(pool.worker_sockets(), &limits) {
        Ok(suspects) => suspects,
        // Not recorded as a recycle, and nothing stopped. Taken for "nobody holds sockets", it
        // stopped the idle workers for nothing and, worse, put a recycle on record: a worker that
        // the next look did find holding the network was then left running for the gap after it.
        Err(why) => return Some(Stopped::Unread(why)),
    };
    let found = !suspects.is_empty();
    if !watch
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .recycle_now(now, found)
    {
        return found.then_some(Stopped::HeldBack(suspects));
    }
    if found {
        let keys: Vec<String> = suspects.iter().map(|s| s.slot.clone()).collect();
        let stopped = pool.stop_slots(&keys);
        tracing::warn!("outage recycle: stopped {stopped:?}");
        Some(Stopped::Suspects(suspects))
    } else {
        let idle = pool.stop_idle_slots();
        Some(Stopped::Idle(idle.len()))
    }
}

/// The age of the last successful refresh in awake time, as an idle miner's outage is judged. With
/// no claim or lock on record the miner does not keep the PC awake, so it sleeps every night, and
/// the wall clock the refresh is stamped on counts the sleep (as Windows' `Instant` does): at the
/// first tick after a wake, before the refresh's round trip could land, the last refresh looked as
/// old as the sleep, and a sleep of 10 minutes paged CHAIN-UNREACHABLE and stopped every idle
/// worker. So a refresh is aged from when the watch first saw it, on awake time
/// (`zkminer_prover::slept::AwakeMark`), and the age it had then is at most the awake time since
/// the tick before (it landed after that one: the PC may have slept before this tick saw it).
/// Never more than its wall age. With a lock held the wall age is judged, as before.
#[derive(Debug, Default)]
struct RefreshAge {
    /// The refresh last seen, its age when first seen, and the awake time then.
    seen: Option<(chrono::DateTime<chrono::Utc>, Duration, Duration)>,
    /// The awake time at the tick before.
    previous: Option<Duration>,
}

impl RefreshAge {
    /// The awake age of the refresh stamped `last`, `wall` old on the wall clock now; `awake` is the
    /// awake time since the watch started, now. Never refreshed: `awake`, the time since then.
    fn idle_age(
        &mut self,
        last: Option<chrono::DateTime<chrono::Utc>>,
        wall: Option<Duration>,
        awake: Duration,
    ) -> Duration {
        let previous = self.previous.replace(awake);
        let (Some(last), Some(wall)) = (last, wall) else {
            return awake;
        };
        let (when_seen, awake_then) = match self.seen {
            Some((seen, age, then)) if seen == last => (age, then),
            _ => {
                let age = previous.map_or(wall, |p| wall.min(awake.saturating_sub(p)));
                self.seen = Some((last, age, awake));
                (age, awake)
            }
        };
        (when_seen + awake.saturating_sub(awake_then)).min(wall)
    }
}

/// How long ago the last state refresh landed, counted on awake time from when this watch first saw
/// it: the wall age the watch judges ([`RefreshAge`] for an idle miner) is never below it. Its
/// wall-clock stamp alone misleads twice: one stamped ahead of a clock stepped back read as age 0
/// until the clock caught up (no CHAIN-UNREACHABLE, no LOCK-AT-RISK, a false "reachable again"),
/// and after the PC slept the first tick read the sleep as an outage before any refresh could land
/// (workers stopped, a recycle recorded that held back a real one).
struct SeenAge {
    seen: Option<chrono::DateTime<chrono::Utc>>,
    /// Its wall-clock age when first seen (never below zero).
    base: Duration,
    mark: zkminer_prover::slept::AwakeMark,
}

impl SeenAge {
    fn new() -> Self {
        Self {
            seen: None,
            base: Duration::ZERO,
            mark: zkminer_prover::slept::AwakeMark::now(),
        }
    }

    /// The age of the refresh stamped `last`, read at `wall_now`.
    fn age(
        &mut self,
        last: Option<chrono::DateTime<chrono::Utc>>,
        wall_now: chrono::DateTime<chrono::Utc>,
    ) -> Option<Duration> {
        let last = last?;
        if self.seen != Some(last) {
            self.seen = Some(last);
            self.base = (wall_now - last).to_std().unwrap_or(Duration::ZERO);
            self.mark = zkminer_prover::slept::AwakeMark::now();
        }
        Some(self.base.saturating_add(self.mark.elapsed()))
    }
}

/// Run the watch until aborted: every few seconds, the age of the last refresh and the journal's
/// locks, and the pages (and, on Windows, the worker recycle) they call for.
pub(crate) fn spawn(
    state: zkminer_tui::state::SharedState,
    journal: super::SharedJournal,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let margin = super::DEADLINE_RELEASE_MARGIN_SECS;
        let watch = Arc::new(std::sync::Mutex::new(Watch::new(Instant::now())));
        // When workers held back by the recycle gap were last logged.
        let mut held_back_noted: Option<Instant> = None;
        // When a look that could not read the workers' sockets was last paged.
        let mut unread_noted: Option<Instant> = None;
        let awake = zkminer_prover::slept::AwakeMark::now();
        let mut refresh_age = RefreshAge::default();
        let mut seen_age = SeenAge::new();
        let mut tick = tokio::time::interval(TICK);
        // One look after a stall (a sleep of the PC), then every TICK from it.
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let last = state.read().await.last_refresh;
            // The wall age, never below the age on awake time since the refresh was first seen: a
            // refresh stamped ahead of a clock stepped back still ages ([`SeenAge`]).
            let seen = seen_age.age(last, chrono::Utc::now());
            let wall_age = last
                .map(|t| (chrono::Utc::now() - t).to_std().unwrap_or(Duration::ZERO))
                .map(|w| seen.map_or(w, |s| w.max(s)));
            let idle_age = refresh_age.idle_age(last, wall_age, awake.elapsed());
            let held: Vec<HeldLock> = {
                let j = journal.lock().unwrap_or_else(|p| p.into_inner());
                j.entries
                    .values()
                    .map(|e| HeldLock {
                        job: e.job_id,
                        cutoff: e.lock_deadline,
                    })
                    .collect()
            };
            // An idle miner's outage on awake time ([`RefreshAge`]).
            let age = if held.is_empty() {
                Some(idle_age)
            } else {
                wall_age
            };
            let chain_now = zkminer_chain::client::chain_now();
            let now = Instant::now();
            let workers_running = zkminer_prover::engine::worker_pool()
                .is_some_and(|p| !p.connected_backends().is_empty());
            // Not while stopping: the shutdown reaps the workers itself.
            let look = RECYCLE_ON_OUTAGE
                && !super::SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst)
                && watch
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .recycle_look_due(now, age, workers_running);
            if look {
                let w = watch.clone();
                let done = tokio::task::spawn_blocking(move || recycle(now, &w))
                    .await
                    .ok()
                    .flatten();
                let secs = age.map_or(0, |a| a.as_secs());
                match done {
                    Some(Stopped::PortsExhausted(Stop::Nothing, _, why))
                        if unread_noted.is_none_or(|t| {
                            now.saturating_duration_since(t) >= UNREACHABLE_REPEAT
                        }) =>
                    {
                        unread_noted = Some(now);
                        tracing::error!(
                            "{}",
                            describe_ports_exhausted(secs, held.len(), &Stop::Nothing, 0, &why)
                        );
                    }
                    Some(Stopped::PortsExhausted(Stop::Nothing, _, _)) => {}
                    Some(Stopped::PortsExhausted(stop, Some(n), why)) => tracing::error!(
                        "{}",
                        describe_ports_exhausted(secs, held.len(), &stop, n, &why)
                    ),
                    Some(Stopped::PortsExhausted(_, None, why))
                        if held_back_noted.is_none_or(|t| {
                            now.saturating_duration_since(t) >= UNREACHABLE_REPEAT
                        }) =>
                    {
                        held_back_noted = Some(now);
                        tracing::warn!(
                            "this host has no ephemeral TCP port free ({why}); the workers are not \
                             stopped again yet (the last stop was less than {} min ago)",
                            RECYCLE_GAP_FIRST.as_secs() / 60
                        );
                    }
                    Some(Stopped::Suspects(s)) => tracing::error!(
                        "{}",
                        describe_recycle(secs, held.len(), &s, &Limits::from_env())
                    ),
                    Some(Stopped::Idle(n)) => {
                        tracing::error!("{}", describe_no_suspects(secs, held.len(), n, None))
                    }
                    Some(Stopped::Unread(why))
                        if unread_noted.is_none_or(|t| {
                            now.saturating_duration_since(t) >= UNREACHABLE_REPEAT
                        }) =>
                    {
                        unread_noted = Some(now);
                        tracing::error!(
                            "{}",
                            describe_no_suspects(secs, held.len(), 0, Some(&why))
                        );
                    }
                    Some(Stopped::HeldBack(s))
                        if held_back_noted.is_none_or(|t| {
                            now.saturating_duration_since(t) >= UNREACHABLE_REPEAT
                        }) =>
                    {
                        held_back_noted = Some(now);
                        let slots: Vec<String> = s
                            .iter()
                            .map(|s| format!("{} ({})", s.slot, s.sockets))
                            .collect();
                        tracing::warn!(
                            "workers hold network sockets during the outage, not stopped yet (the \
                             last recycle was less than {} min ago): {}",
                            RECYCLE_GAP_FIRST.as_secs() / 60,
                            slots.join("; ")
                        );
                    }
                    Some(Stopped::HeldBack(_))
                    | Some(Stopped::Unread(_))
                    | Some(Stopped::PortsExhausted(_, None, _))
                    | None => {}
                }
            }
            let actions = watch
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .step(now, age, &held, chain_now, margin);
            for a in actions {
                let mut text = describe(&a, margin);
                // Windows' proxy setting, when it carries the chain requests or has changed since
                // the miner started (the HTTP client keeps the one it read then).
                if matches!(a, Action::Unreachable { .. }) {
                    if let Some(note) = zkminer_chain::rpc_path::proxy::chain_unreachable_note() {
                        text.push_str(". ");
                        text.push_str(&note);
                    }
                }
                match a {
                    Action::Restored { .. } => tracing::warn!("{text}"),
                    _ => tracing::error!("{text}"),
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MARGIN: u64 = 600;

    /// A refresh stamped ahead of the clock (stepped back) ages from when it is seen, not from
    /// when the clock catches up; one seen again keeps its age; a new one starts from its own.
    #[test]
    fn a_refresh_stamped_ahead_of_the_clock_still_ages() {
        let now = chrono::Utc::now();
        let mut a = SeenAge::new();
        assert_eq!(a.age(None, now), None);
        let ahead = now + chrono::Duration::hours(1);
        let first = a.age(Some(ahead), now).unwrap();
        assert!(first < Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(30));
        assert!(a.age(Some(ahead), now).unwrap() >= Duration::from_millis(30));
        let old = now - chrono::Duration::seconds(90);
        let aged = a.age(Some(old), now).unwrap();
        assert!(aged >= Duration::from_secs(90) && aged < Duration::from_secs(91));
        let src = include_str!("chain_watch.rs");
        assert!(src.contains("let seen = seen_age.age(last, chrono::Utc::now());"));
        assert!(src.contains(".map(|w| seen.map_or(w, |s| w.max(s)));"));
    }

    fn lock(b: u8, cutoff: u64) -> HeldLock {
        HeldLock {
            job: B256::repeat_byte(b),
            cutoff,
        }
    }

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    fn unreachable_pages(a: &[Action]) -> usize {
        a.iter()
            .filter(|a| matches!(a, Action::Unreachable { .. }))
            .count()
    }

    #[test]
    fn chain_unreachable_pages_after_a_minute_with_locks_held_then_every_five_minutes() {
        let t0 = Instant::now();
        let mut w = Watch::new(t0);
        let held = [lock(1, 1_000_000)];
        // A refresh 30 s old is normal.
        assert!(w.step(t0, Some(secs(30)), &held, 0, MARGIN).is_empty());
        // 90 s: one page.
        let a = w.step(t0 + secs(5), Some(secs(90)), &held, 0, MARGIN);
        assert_eq!(
            a,
            vec![Action::Unreachable {
                secs: 90,
                locks: 1,
                earliest: 1_000_000
            }]
        );
        // Not again inside five minutes, however often it looks.
        let mut n = 0;
        for i in 1..60 {
            n += unreachable_pages(&w.step(
                t0 + secs(5 + i * 5),
                Some(secs(90 + i * 5)),
                &held,
                0,
                MARGIN,
            ));
        }
        assert_eq!(n, 0);
        // Five minutes after the first: again.
        let a = w.step(t0 + secs(305), Some(secs(390)), &held, 0, MARGIN);
        assert_eq!(unreachable_pages(&a), 1);
        // The chain answers: said once, and a new outage pages anew.
        let a = w.step(t0 + secs(310), Some(secs(3)), &held, 0, MARGIN);
        assert!(matches!(a[..], [Action::Restored { .. }]));
        let a = w.step(t0 + secs(400), Some(secs(70)), &held, 0, MARGIN);
        assert_eq!(unreachable_pages(&a), 1);
    }

    /// With no lock held an outage costs only income, and it pages too: after ten minutes, then
    /// hourly, with wording that says nothing is at stake.
    #[test]
    fn an_idle_miner_pages_an_outage_after_ten_minutes_then_hourly() {
        let t0 = Instant::now();
        let mut w = Watch::new(t0);
        assert!(w.step(t0, Some(secs(599)), &[], 0, MARGIN).is_empty());
        let a = w.step(t0 + secs(5), Some(secs(604)), &[], 0, MARGIN);
        assert!(
            matches!(a[..], [Action::Unreachable { locks: 0, .. }]),
            "{a:?}"
        );
        let text = describe(&a[0], MARGIN);
        assert!(text.starts_with("PAGE: CHAIN-UNREACHABLE — "), "{text}");
        assert!(text.contains("nothing is at stake"), "{text}");
        let mut n = 0;
        for i in 1..700 {
            n += unreachable_pages(&w.step(
                t0 + secs(5 + i * 5),
                Some(secs(604 + i * 5)),
                &[],
                0,
                MARGIN,
            ));
        }
        assert_eq!(n, 0, "not again within the hour");
        let a = w.step(t0 + secs(3_605), Some(secs(4_204)), &[], 0, MARGIN);
        assert_eq!(unreachable_pages(&a), 1);
    }

    #[test]
    fn nothing_pages_before_the_first_minute() {
        let t0 = Instant::now();
        // Never refreshed: counted from the watch's start.
        let mut w = Watch::new(t0);
        assert!(w
            .step(t0 + secs(30), None, &[lock(1, 0)], 0, MARGIN)
            .is_empty());
        assert_eq!(
            unreachable_pages(&w.step(t0 + secs(61), None, &[lock(1, 0)], 0, MARGIN)),
            1
        );
    }

    #[test]
    fn lock_at_risk_pages_inside_the_margin_once_and_again_at_half_the_time_left() {
        let t0 = Instant::now();
        let mut w = Watch::new(t0);
        let now = 10_000;
        // One inside the margin (500 s left), one outside it (an hour).
        let held = [lock(1, now + 500), lock(2, now + 3_600)];
        let a = w.step(t0, Some(secs(120)), &held, now, MARGIN);
        let risks: Vec<_> = a
            .iter()
            .filter(|a| matches!(a, Action::AtRisk { .. }))
            .collect();
        assert_eq!(
            risks,
            vec![&Action::AtRisk {
                job: B256::repeat_byte(1),
                left: 500,
                cutoff: now + 500
            }]
        );
        // Not again until half of the 500 s is gone.
        let a = w.step(t0 + secs(100), Some(secs(220)), &held, now + 100, MARGIN);
        assert!(!a.iter().any(|a| matches!(a, Action::AtRisk { .. })));
        let a = w.step(t0 + secs(260), Some(secs(380)), &held, now + 260, MARGIN);
        assert!(a.contains(&Action::AtRisk {
            job: B256::repeat_byte(1),
            left: 240,
            cutoff: now + 500
        }));
        // And never a third time.
        let a = w.step(t0 + secs(400), Some(secs(520)), &held, now + 400, MARGIN);
        assert!(!a.iter().any(|a| matches!(a, Action::AtRisk { .. })));
    }

    #[test]
    fn a_lock_inside_its_margin_is_not_at_risk_while_the_chain_answers() {
        // The miner is releasing it then; a fulfilled one leaves the journal.
        let t0 = Instant::now();
        let mut w = Watch::new(t0);
        assert!(w
            .step(t0, Some(secs(10)), &[lock(1, 10_100)], 10_000, MARGIN)
            .is_empty());
    }

    /// A look is due after ten minutes without a chain read while workers run, locks held or not
    /// (a miner a worker cut off holds none for long), rate limits or not.
    #[test]
    fn a_look_is_due_after_ten_minutes_with_workers_running_locks_or_not() {
        let t0 = Instant::now();
        let w = Watch::new(t0);
        assert!(!w.recycle_look_due(t0, Some(secs(599)), true));
        assert!(!w.recycle_look_due(t0, Some(secs(700)), false));
        assert!(w.recycle_look_due(t0, Some(secs(700)), true));
        // Never read: counted from the watch's start.
        assert!(w.recycle_look_due(t0 + RECYCLE_AFTER, None, true));
        // No rate-limit veto: the look takes no such input (review r7 LD-4/C7-7).
        let src = include_str!("chain_watch.rs");
        let body = &src[src.find("    pub(crate) fn recycle_look_due(").unwrap()..];
        let body = &body[..body.find("\n    }\n").unwrap()];
        assert!(!body.contains("rate_limited"));
    }

    #[test]
    fn the_gap_doubles_per_recycle_in_a_day_whatever_the_chain_did_after_each() {
        let t0 = Instant::now();
        let held = [lock(1, 0)];
        let mut w = Watch::new(t0);
        // The first: at once.
        assert!(w.recycle_now(t0, false));
        // The chain is back a minute later (the old "helped" case): the gap does not reset.
        w.step(t0 + secs(60), Some(secs(5)), &held, 0, MARGIN);
        // Within the first gap: no; after it: yes, and more than once in one outage.
        assert!(!w.recycle_now(t0 + RECYCLE_GAP_FIRST - secs(1), false));
        let t1 = t0 + RECYCLE_GAP_FIRST;
        assert!(w.recycle_now(t1, false));
        // Two in the day: the next waits twice the first gap.
        assert_eq!(w.recycle_gap(t1, false), RECYCLE_GAP_FIRST * 2);
        assert!(!w.recycle_now(t1 + RECYCLE_GAP_FIRST * 2 - secs(1), false));
        let t2 = t1 + RECYCLE_GAP_FIRST * 2;
        assert!(w.recycle_now(t2, false));
        assert_eq!(w.recycle_gap(t2, false), RECYCLE_GAP_FIRST * 4);
        // ... up to the ceiling.
        let mut t = t2;
        for _ in 0..6 {
            t += RECYCLE_GAP_MAX;
            assert!(w.recycle_now(t, false));
        }
        assert_eq!(w.recycle_gap(t, false), RECYCLE_GAP_MAX);
        // Workers found holding sockets need only the first gap after the last such stop, and a
        // recycle that found nobody does not hold them back.
        assert_eq!(w.recycle_gap(t, true), RECYCLE_GAP_FIRST);
        assert!(w.recycle_now(t + secs(5), true));
        let s = t + secs(5);
        assert!(!w.recycle_now(s + RECYCLE_GAP_FIRST - secs(1), true));
        assert!(w.recycle_now(s + RECYCLE_GAP_FIRST, true));
        let t = s + RECYCLE_GAP_FIRST;
        // A day without one: back to the first gap.
        let later = t + RECYCLE_GAP_FIRST + RECYCLE_WINDOW;
        assert_eq!(w.recycle_gap(later, false), RECYCLE_GAP_FIRST);
        assert!(w.recycle_now(later, false));
    }

    /// An idle miner lets the PC sleep, and the wall clock the refresh is stamped on (as Windows'
    /// `Instant`) counts the sleep. A 15-minute sleep with no lock held raises no page and stops no
    /// worker: judged on awake time, the last refresh is seconds old at the wake, also when the PC
    /// slept between a refresh landing and the tick that would have seen it, or before any
    /// refresh. Judged on its wall age, as before, the same wake paged and looked; an outage as
    /// long, awake, still does both.
    #[test]
    fn a_sleep_of_an_idle_miner_raises_no_page_and_stops_no_worker() {
        let stamp = |s: i64| chrono::DateTime::from_timestamp(1_800_000_000 + s, 0).unwrap();
        let sleep = secs(15 * 60);
        let t0 = Instant::now();
        let quiet = |age: Duration, wake: Instant| {
            let mut w = Watch::new(t0);
            assert!(
                w.step(wake, Some(age), &[], 0, MARGIN).is_empty(),
                "{age:?}"
            );
            assert!(!w.recycle_look_due(wake, Some(age), true), "{age:?}");
        };

        // Slept after the watch saw the refresh (stamped at -2, seen at awake 0 and 5).
        let mut ages = RefreshAge::default();
        assert_eq!(
            ages.idle_age(Some(stamp(-2)), Some(secs(2)), secs(0)),
            secs(2)
        );
        assert_eq!(
            ages.idle_age(Some(stamp(-2)), Some(secs(7)), secs(5)),
            secs(7)
        );
        // Asleep at wall 6 for 15 min; the awake clock moved 1 s more before the sleep.
        let wall = secs(6) + sleep + secs(2);
        let age = ages.idle_age(Some(stamp(-2)), Some(wall), secs(6));
        assert_eq!(age, secs(8));
        quiet(age, t0 + sleep + secs(6));
        // On the wall age: the page and the look.
        let mut w = Watch::new(t0);
        let wake = t0 + sleep + secs(6);
        assert_eq!(
            unreachable_pages(&w.step(wake, Some(wall), &[], 0, MARGIN)),
            1
        );
        assert!(w.recycle_look_due(wake, Some(wall), true));

        // A refresh landed at wall 3, and the PC slept at 4, before the tick at 5 saw it.
        let mut ages = RefreshAge::default();
        assert_eq!(
            ages.idle_age(Some(stamp(-2)), Some(secs(2)), secs(0)),
            secs(2)
        );
        let wall = sleep + secs(4) - secs(3);
        let age = ages.idle_age(Some(stamp(3)), Some(wall), secs(4));
        assert_eq!(
            age,
            secs(4),
            "aged from the tick before, not from its stamp"
        );
        quiet(age, t0 + sleep + secs(4));

        // No refresh yet, then the sleep.
        let mut ages = RefreshAge::default();
        let age = ages.idle_age(None, None, secs(3));
        assert_eq!(age, secs(3));
        quiet(age, t0 + sleep + secs(3));

        // An outage of 15 min awake: the page and the look.
        let mut ages = RefreshAge::default();
        ages.idle_age(Some(stamp(-2)), Some(secs(2)), secs(0));
        let age = ages.idle_age(Some(stamp(-2)), Some(sleep + secs(2)), sleep);
        assert_eq!(age, sleep + secs(2));
        let mut w = Watch::new(t0);
        assert_eq!(
            unreachable_pages(&w.step(t0 + sleep, Some(age), &[], 0, MARGIN)),
            1
        );
        assert!(w.recycle_look_due(t0 + sleep, Some(age), true));
        // Never more than its wall age (a wall clock stepped back reads it younger).
        let mut ages = RefreshAge::default();
        ages.idle_age(Some(stamp(-2)), Some(secs(2)), secs(0));
        assert_eq!(
            ages.idle_age(Some(stamp(-2)), Some(secs(1)), secs(60)),
            secs(1)
        );
    }

    /// The ephemeral ports gone stops every worker, busy or not, whatever the socket tables show;
    /// else the ones found holding sockets, else the idle ones. The page names the cause and the
    /// command that finds the holder; the miner's own probe binds here (the ports are not gone).
    #[test]
    fn exhausted_ports_stop_their_holders_only() {
        // Ports gone: the holders among the workers; else nothing where only-bound sockets were
        // counted (another program holds them: stopping proofs frees none); else, as it cannot be
        // told, every worker.
        assert_eq!(what_to_stop(true, true, true), Stop::Suspects);
        assert_eq!(what_to_stop(true, true, false), Stop::Suspects);
        assert_eq!(what_to_stop(true, false, true), Stop::Nothing);
        assert_eq!(what_to_stop(true, false, false), Stop::All);
        assert_eq!(what_to_stop(false, true, true), Stop::Suspects);
        assert_eq!(what_to_stop(false, false, true), Stop::Idle);
        for code in [10048, 10055] {
            assert!(is_port_exhaustion(&std::io::Error::from_raw_os_error(code)));
        }
        assert!(!is_port_exhaustion(&std::io::Error::from_raw_os_error(
            10013
        )));
        let page = describe_ports_exhausted(700, 2, &Stop::All, 3, "os error 10055");
        assert!(page.starts_with("PAGE: PORTS-EXHAUSTED — "), "{page}");
        assert!(page.contains("busy or not") && page.contains("Get-NetTCPConnection -State Bound"));
        assert!(!page.contains("link or the RPC endpoint"), "{page}");
        let elsewhere = describe_ports_exhausted(700, 2, &Stop::Nothing, 0, "os error 10055");
        assert!(elsewhere.contains("no proof was stopped"), "{elsewhere}");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        assert!(rt.block_on(async { ports_exhausted() }).is_none());
    }

    /// A recycle that found nobody (a link that was down) does not hold back the stop of a worker
    /// a later look finds holding sockets.
    #[test]
    fn a_no_suspect_recycle_does_not_hold_back_a_suspect_stop() {
        let t0 = Instant::now();
        let mut w = Watch::new(t0);
        assert!(w.recycle_now(t0, false));
        assert!(w.recycle_now(t0 + secs(5), true));
        // But it is a recycle: the next that finds nobody waits its gap.
        assert!(!w.recycle_now(t0 + secs(10), false));
    }

    #[test]
    fn there_is_no_helped_reset() {
        let src = include_str!("chain_watch.rs");
        let code = &src[..src.find("#[cfg(test)]").unwrap()];
        for gone in [
            "RECYCLE_HELPED_WITHIN",
            "recycled_this_outage",
            "rate_limited",
        ] {
            assert!(!code.contains(gone), "{gone} is back");
        }
    }

    #[test]
    fn the_recycle_is_paged_and_only_where_workers_have_the_network() {
        let suspect = SlotSockets {
            slot: "risc0:cuda:0".to_string(),
            pids: vec![100, 101],
            age: Some(secs(900)),
            sockets: zkminer_prover::netwatch::Sockets {
                tcp_established: 3,
                tcp_other: 4_000,
                tcp_bound: 0,
                udp: 0,
            },
            busy: true,
        };
        let p = describe_recycle(700, 2, &[suspect], &Limits::DEFAULT);
        assert!(p.starts_with("PAGE: WORKERS-RECYCLED — no chain read for 700s with 2 lock(s)"));
        assert!(p.contains("risc0:cuda:0 (busy, pid 100 101: 4003 TCP (3 established), 0 UDP)"));
        assert!(p.contains("not counted against its job or card"));
        assert!(p.contains("ZKMINER_RECYCLE_TCP_MAX"));
        let n = describe_no_suspects(700, 2, 1, None);
        assert!(n.starts_with("PAGE: CHAIN-UNREACHABLE — no chain read for 700s"));
        assert!(
            n.contains("no worker holds network sockets") && n.contains("No proof was stopped")
        );
        assert!(
            describe_no_suspects(700, 2, 0, Some("denied")).contains("could not be read (denied)")
        );
        assert_eq!(RECYCLE_ON_OUTAGE, cfg!(windows));
    }

    /// A socket table that could not be read is not a look that found nobody: the look answers
    /// "unknown" (nothing is stopped and no recycle goes on record, which would hold back the stop
    /// of a worker found holding the network by the next look), and its page says so.
    #[test]
    fn an_unreadable_socket_table_is_unknown_not_no_suspects() {
        use zkminer_prover::netwatch::Sockets;
        let limits = Limits::DEFAULT;
        assert_eq!(
            suspects_of(Err(std::io::Error::other("denied")), &limits),
            Err("denied".to_string())
        );
        assert_eq!(suspects_of(Ok(Vec::new()), &limits), Ok(Vec::new()));
        let holding = SlotSockets {
            slot: "risc0:cuda:0".to_string(),
            pids: vec![7],
            age: None,
            sockets: Sockets {
                tcp_established: limits.tcp + 1,
                ..Sockets::default()
            },
            busy: true,
        };
        let quiet = SlotSockets {
            slot: "sp1:cuda:0".to_string(),
            sockets: Sockets::default(),
            ..holding.clone()
        };
        assert_eq!(
            suspects_of(Ok(vec![quiet, holding.clone()]), &limits),
            Ok(vec![holding])
        );
        let page = describe_no_suspects(700, 2, 0, Some("denied"));
        assert!(page.starts_with("PAGE: CHAIN-UNREACHABLE — "), "{page}");
        assert!(page.contains("No worker was stopped"), "{page}");
        assert!(!page.contains("is down"), "{page}");
    }

    #[test]
    fn the_pages_say_what_is_at_stake() {
        let u = describe(
            &Action::Unreachable {
                secs: 90,
                locks: 2,
                earliest: 0,
            },
            MARGIN,
        );
        assert!(u.starts_with("PAGE: CHAIN-UNREACHABLE — no successful chain read for 90s"));
        assert!(u.contains("neither fulfilled nor released"));
        // The cutoff is the slash time (the journal's cutoff has the grace in it), and the page
        // says what to do and what a restart buys.
        assert!(
            !u.contains("cutoff plus grace") && u.contains("slash opens then"),
            "{u}"
        );
        assert!(
            u.contains("stop --keep-locks") && u.contains("same endpoint gains nothing"),
            "{u}"
        );
        let r = describe(
            &Action::AtRisk {
                job: B256::repeat_byte(1),
                left: 120,
                cutoff: 1_700_000_000,
            },
            MARGIN,
        );
        assert!(r.starts_with("PAGE: LOCK-AT-RISK "));
        assert!(r.contains("in 120s") && r.contains("600s a release needs"));
    }
}
