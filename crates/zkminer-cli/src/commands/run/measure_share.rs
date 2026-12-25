//! Who gets the measure workers, and who is kept off them for a while.
//!
//! A job is claimed only on a measurement of its exact (program, input), and a backend has a
//! couple of measure workers. They went to the jobs with the highest price, which each job's
//! submitter sets, with nothing kept of whose jobs took the time or how they ended: a dozen open
//! jobs of one guest that runs past the measuring time limit kept both workers of a backend
//! executing for good (three tries each, a rest, and again), so no other job was measured, and so
//! none was claimed.
//!
//! - **A share per submitter** ([`admit_known`]): while jobs of several submitters ask for a
//!   measurement, one submitter's jobs hold at most half of a backend's executes, and the next
//!   free worker goes to the submitter that holds the fewest, then to the one whose measurements
//!   took the least time in the last hour. A submitter alone may use every worker.
//! - **Measurements before set-ups** ([`Reach`]): a job whose SP1 program must first be set up
//!   (minutes of a measure worker) is started only on a worker that no measurement of a program
//!   already set up asked for in the pass. Asks that came to nothing in a fraction of a second
//!   count as no time used, and went ahead of every submitter whose measurements had run: a
//!   handful of jobs waiting for a set-up, asking every few seconds, took every free worker.
//! - **The time a measurement costs** ([`charged_secs`]): what it took, plus the replacement of
//!   each measure worker its requests used up (a worker answers one request and is then started
//!   and, for SP1, set up again, after the request has returned), less any set-up of a worker an
//!   earlier request used up that it had to wait for. Counted by its own time alone, a submitter
//!   whose guests end at once looked free while it kept every worker being rebuilt.
//! - **A hold after measurements that ran out of time** ([`Holds`]), or to the execute's cycle
//!   cap, or failed after half the time limit: each one costs a worker most of its
//!   whole time limit and its process. A submitter whose jobs did that [`TIMEOUTS_BEFORE_HOLD`]
//!   times in an hour gets no new measurement for 30 minutes, doubling with each hold up to a
//!   day; so does a program on which the jobs of at least [`PROGRAM_HOLD_SUBMITTERS`] submitters
//!   did it that often in a day (one submitter's heavy input does not hold a program others
//!   use). Only new measurements are held: a job already measured is claimed as before.
//!
//! What this leaves: addresses cost nothing, so a requester with many of them gets one share each,
//! and two of them can have a program others use held for new inputs by posting inputs of it that
//! run out of time. Both now cost a registration or a posted job for every few minutes of a worker
//! taken, where a dozen jobs posted once took all of them.

use std::collections::{HashMap, VecDeque};
use std::sync::{LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use alloy::primitives::{Address, B256};
use zkminer_prover::dispatcher::MeasureCost;

/// Measurements of one submitter's jobs, or (from several submitters) of one program, that ran
/// out of time before new ones are held.
pub(crate) const TIMEOUTS_BEFORE_HOLD: usize = 3;
/// The submitters whose jobs must have run out of time on a program before the program is held.
pub(crate) const PROGRAM_HOLD_SUBMITTERS: usize = 2;
/// The window a submitter's timeouts are counted over.
const SUBMITTER_WINDOW: Duration = Duration::from_secs(3600);
/// The window a program's are: long enough that submitters taking turns an hour apart still count
/// together.
const PROGRAM_WINDOW: Duration = Duration::from_secs(24 * 3600);
/// The first hold, doubled by each further one.
const HOLD_BASE: Duration = Duration::from_secs(30 * 60);
/// The longest hold, and how long after a hold ended the next one starts over at [`HOLD_BASE`].
const HOLD_MAX: Duration = Duration::from_secs(24 * 3600);
/// The window measure time is summed over for [`admit_known`]'s order.
const USE_WINDOW: Duration = Duration::from_secs(3600);
/// Bound on the programs and submitters remembered.
const MAX_ENTRIES: usize = 4096;

/// What is said of a job whose submitter is held.
pub(crate) const SUBMITTER_HELD: &str =
    "not measured for now: its submitter's jobs kept running out of measuring time or cycles";
/// What is said of a job whose program is held.
pub(crate) const PROGRAM_HELD: &str =
    "not measured for now: its program's jobs kept running out of measuring time or cycles";

/// What a measurement that is asked for does with the worker it gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    /// It executes its guest: every job but an SP1 one whose program this host has not set up.
    Measures,
    /// It first sets its SP1 program up (`sp1_bind`: minutes of the worker): the one waiting job
    /// whose turn it is. Admitted after every [`Reach::Measures`] of its backend, so it never
    /// takes the last free worker while one of those waits.
    SetsUp,
    /// [`Reach::SetsUp`] for a line that has waited past its due (`sp1_bind::line_overdue`): it
    /// competes for a worker as one more submitter. Every SP1 measurement uses its worker up, and
    /// a steady flow of them (a busy market, or one address posting fresh inputs) kept every new
    /// program waiting for good.
    SetsUpOverdue,
}

/// A job that wants a measurement this pass.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Ask {
    pub(crate) submitter: Address,
    /// The backend's tag (`backend_tag`).
    pub(crate) backend: u8,
    /// The executes it lacks: one per size not measured yet.
    pub(crate) wants: usize,
    /// The executes its backend runs at once (its measure workers).
    pub(crate) budget: usize,
    pub(crate) reach: Reach,
}

/// Which of `asks` start measuring now, and with how many executes each, given the measurements
/// `in_flight` (backend tag, submitter, executes). `asks` are in the order the candidate loop met
/// them (by price); among equals that order stands. `used_secs` is the measure time a submitter's
/// jobs took lately.
///
/// For each backend, while a worker is free: the submitter holding the fewest executes goes next
/// (then the one that used the least time, then the first to ask), with its first job in order.
/// While another submitter is asking too, it gets no more executes than bring it to half the
/// backend's workers, and none once it holds half. The asks that measure are shared out first,
/// and one that sets a program up only on a worker they left ([`Reach`]).
#[cfg(test)]
pub(crate) fn admit(
    asks: &[Ask],
    in_flight: &[(u8, Address, usize)],
    used_secs: &dyn Fn(Address) -> u64,
) -> Vec<(usize, usize)> {
    admit_known(asks, in_flight, used_secs, &|_| false)
}

/// The share-out described on `admit` (which is this, with nobody paid), where `paid(s)` says
/// whether this miner has been paid for a job of submitter `s` ([`note_paid`]). While such a
/// submitter asks, the submitters it has not been paid by hold at
/// most [`unknown_share`] of a backend's executes between them: an address that measured nothing in
/// the last hour goes first by the share-out's order, and addresses cost nothing, so a stream of
/// fresh ones took every worker on every pass ahead of every submitter with a history here.
pub(crate) fn admit_known(
    asks: &[Ask],
    in_flight: &[(u8, Address, usize)],
    used_secs: &dyn Fn(Address) -> u64,
    paid: &dyn Fn(Address) -> bool,
) -> Vec<(usize, usize)> {
    let mut admitted = Vec::new();
    let mut backends: Vec<u8> = asks.iter().map(|a| a.backend).collect();
    backends.sort_unstable();
    backends.dedup();
    for backend in backends {
        let of_backend = |reach: Reach| -> Vec<usize> {
            (0..asks.len())
                .filter(|i| asks[*i].backend == backend && asks[*i].reach == reach)
                .collect()
        };
        let budget = asks
            .iter()
            .find(|a| a.backend == backend)
            .map_or(0, |a| a.budget);
        let mut held: HashMap<Address, usize> = HashMap::new();
        let mut executing = 0usize;
        // What submitters this miner has not been paid by hold between them.
        let mut unknown_held = 0usize;
        for (_, submitter, executes) in in_flight.iter().filter(|f| f.0 == backend) {
            *held.entry(*submitter).or_default() += executes;
            executing += executes;
            if !paid(*submitter) {
                unknown_held += executes;
            }
        }
        let mut pending = of_backend(Reach::Measures);
        pending.extend(of_backend(Reach::SetsUpOverdue));
        pending.sort_unstable();
        // Once nothing that measures is left to start, what sets a program up.
        let mut set_ups = Some(of_backend(Reach::SetsUp));
        loop {
            if pending.is_empty() {
                match set_ups.take() {
                    Some(next) => pending = next,
                    None => break,
                }
                continue;
            }
            if executing >= budget {
                break;
            }
            // The submitters still asking, in the order of their first ask.
            let mut asking: Vec<Address> = Vec::new();
            for i in &pending {
                if !asking.contains(&asks[*i].submitter) {
                    asking.push(asks[*i].submitter);
                }
            }
            let others_ask = asking.len() > 1;
            // Past their share, while a submitter this miner was paid by asks, the others wait.
            let unknown_capped =
                asking.iter().any(|s| paid(*s)) && unknown_held >= unknown_share(budget);
            // An overdue set-up is not held to that share: it has waited for a worker long enough,
            // and a new requester's program would otherwise wait behind paid traffic for good.
            let overdue: Vec<Address> = pending
                .iter()
                .filter(|i| asks[**i].reach == Reach::SetsUpOverdue)
                .map(|i| asks[*i].submitter)
                .collect();
            let Some(next) = asking
                .iter()
                .enumerate()
                .filter(|(_, s)| !unknown_capped || paid(**s) || overdue.contains(*s))
                .min_by_key(|(order, s)| {
                    (held.get(*s).copied().unwrap_or(0), used_secs(**s), *order)
                })
                .map(|(_, s)| *s)
            else {
                break;
            };
            let holds = held.get(&next).copied().unwrap_or(0);
            if others_ask && holds * 2 >= budget {
                // Half already, and it holds the fewest: its jobs wait for the others' turns.
                pending.retain(|i| asks[*i].submitter != next);
                continue;
            }
            let Some(i) = pending.iter().copied().find(|i| asks[*i].submitter == next) else {
                break;
            };
            // As many as are free, at least one; to half at most while others ask.
            let mut executes = super::measure_admits(executing, asks[i].wants, budget);
            if others_ask {
                executes = executes.min(budget.div_ceil(2).saturating_sub(holds).max(1));
            }
            admitted.push((i, executes));
            executing += executes;
            *held.entry(next).or_default() += executes;
            if !paid(next) {
                unknown_held += executes;
            }
            pending.retain(|p| *p != i);
        }
    }
    admitted
}

/// What a measurement's requests cost the measure pool beyond their own time, summed over its
/// executes and its SP1 program's set-up (`zkminer_prover::dispatcher::take_measure_cost`).
#[derive(Debug, Default)]
pub(crate) struct Spent(Mutex<MeasureCost>);

impl Spent {
    pub(crate) fn add(&self, cost: MeasureCost) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).add(cost);
    }

    pub(crate) fn get(&self) -> MeasureCost {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The seconds of measure time one measurement counts against its submitter ([`Holds::note_use`]):
/// what it `took`, less the time it waited for the set-up of a worker an earlier request had used
/// up (that request's cost), plus `rebuild` (what replacing a measure worker takes on this host)
/// for each worker its own requests used up.
pub(crate) fn charged_secs(took: Duration, cost: MeasureCost, rebuild: Duration) -> u64 {
    took.saturating_sub(cost.set_up_inside)
        .saturating_add(rebuild.saturating_mul(cost.workers_used))
        .as_secs()
}

/// The executes of a backend with `budget` workers that submitters this miner has not been paid by
/// hold between them while one it has been paid by asks ([`admit_known`]): a quarter, at least one.
pub(crate) fn unknown_share(budget: usize) -> usize {
    (budget / 4).max(1)
}

/// The submitters this miner has been paid for a job of, in this run (bounded): their asks are not
/// put behind fresh addresses beyond [`unknown_share`].
static PAID: LazyLock<Mutex<HashMap<Address, Instant>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// A fulfil of a job of `submitter` was paid.
pub(crate) fn note_paid(submitter: Address) {
    let mut m = PAID.lock().unwrap_or_else(|e| e.into_inner());
    if m.len() >= MAX_ENTRIES && !m.contains_key(&submitter) {
        // The one paid longest ago goes.
        if let Some(oldest) = m.iter().min_by_key(|(_, at)| **at).map(|(s, _)| *s) {
            m.remove(&oldest);
        }
    }
    m.insert(submitter, Instant::now());
}

/// Whether this miner has been paid for a job of `submitter` in this run.
pub(crate) fn was_paid(submitter: Address) -> bool {
    PAID.lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(&submitter)
}

/// The timeouts counted against one program or submitter, and its hold.
#[derive(Debug, Default)]
struct Tally {
    /// When, and whose job.
    timeouts: Vec<(Instant, Address)>,
    /// Holds so far (not counting ones that ended over [`HOLD_MAX`] ago).
    level: u32,
    until: Option<Instant>,
}

impl Tally {
    /// Counts a timeout of `submitter`'s job at `now`. Returns the hold it starts, if it starts
    /// one: when [`TIMEOUTS_BEFORE_HOLD`] are within `window`, from at least `submitters`
    /// submitters.
    fn note(
        &mut self,
        submitter: Address,
        now: Instant,
        window: Duration,
        submitters: usize,
    ) -> Option<Duration> {
        self.timeouts
            .retain(|(t, _)| now.saturating_duration_since(*t) < window);
        self.timeouts.push((now, submitter));
        let mut distinct: Vec<Address> = self.timeouts.iter().map(|(_, s)| *s).collect();
        distinct.sort_unstable();
        distinct.dedup();
        if self.timeouts.len() < TIMEOUTS_BEFORE_HOLD || distinct.len() < submitters {
            return None;
        }
        if self
            .until
            .is_some_and(|u| now.saturating_duration_since(u) >= HOLD_MAX)
        {
            self.level = 0;
        }
        self.level = self.level.saturating_add(1);
        let hold = HOLD_BASE
            .saturating_mul(1u32 << (self.level - 1).min(16))
            .min(HOLD_MAX);
        self.until = Some(now + hold);
        // The next hold takes as many again.
        self.timeouts.clear();
        Some(hold)
    }

    fn held(&self, now: Instant) -> bool {
        self.until.is_some_and(|u| now < u)
    }

    /// Nothing a later timeout or hold would build on.
    fn idle(&self, now: Instant, window: Duration) -> bool {
        self.until
            .is_none_or(|u| now.saturating_duration_since(u) >= HOLD_MAX)
            && self
                .timeouts
                .iter()
                .all(|(t, _)| now.saturating_duration_since(*t) >= window)
    }
}

/// The measurements that ran out of time, by program (under its backend) and by submitter, the
/// holds they led to, and the measure time each submitter's jobs took lately.
#[derive(Debug, Default)]
pub(crate) struct Holds {
    programs: HashMap<(u8, B256), Tally>,
    submitters: HashMap<Address, Tally>,
    /// Per submitter: when a measurement of its job ended, and how many seconds it took.
    used: HashMap<Address, VecDeque<(Instant, u64)>>,
}

impl Holds {
    /// A measurement of `submitter`'s job ran to the execute's cycle cap, or failed after half
    /// its time limit: counted against the submitter only, never its program. How long a
    /// program's guest runs can depend on its input, and counted per program, two addresses posting
    /// heavy inputs of an honest program held its new inputs for everyone. Returns the submitter's
    /// hold, if this started one.
    pub(crate) fn note_submitter_run(
        &mut self,
        submitter: Address,
        now: Instant,
    ) -> Option<Duration> {
        if self.submitters.len() >= MAX_ENTRIES && !self.submitters.contains_key(&submitter) {
            self.submitters
                .retain(|_, t| !t.idle(now, SUBMITTER_WINDOW));
        }
        (self.submitters.len() < MAX_ENTRIES || self.submitters.contains_key(&submitter))
            .then(|| {
                self.submitters.entry(submitter).or_default().note(
                    submitter,
                    now,
                    SUBMITTER_WINDOW,
                    1,
                )
            })
            .flatten()
    }

    /// A measurement of `submitter`'s job of `program` ran out of time. Returns the holds this
    /// started: the program's and the submitter's.
    pub(crate) fn note_timeout(
        &mut self,
        backend: u8,
        program: B256,
        submitter: Address,
        now: Instant,
    ) -> (Option<Duration>, Option<Duration>) {
        if self.programs.len() >= MAX_ENTRIES && !self.programs.contains_key(&(backend, program)) {
            self.programs.retain(|_, t| !t.idle(now, PROGRAM_WINDOW));
        }
        if self.submitters.len() >= MAX_ENTRIES && !self.submitters.contains_key(&submitter) {
            self.submitters
                .retain(|_, t| !t.idle(now, SUBMITTER_WINDOW));
        }
        // A full map of live entries: the new one is not counted (the share still bounds it).
        let program_hold = (self.programs.len() < MAX_ENTRIES
            || self.programs.contains_key(&(backend, program)))
        .then(|| {
            self.programs.entry((backend, program)).or_default().note(
                submitter,
                now,
                PROGRAM_WINDOW,
                PROGRAM_HOLD_SUBMITTERS,
            )
        })
        .flatten();
        let submitter_hold = (self.submitters.len() < MAX_ENTRIES
            || self.submitters.contains_key(&submitter))
        .then(|| {
            self.submitters
                .entry(submitter)
                .or_default()
                .note(submitter, now, SUBMITTER_WINDOW, 1)
        })
        .flatten();
        (program_hold, submitter_hold)
    }

    /// Why no new measurement of `submitter`'s job of `program` starts now, if one is held.
    pub(crate) fn held(
        &self,
        backend: u8,
        program: B256,
        submitter: Address,
        now: Instant,
    ) -> Option<&'static str> {
        if self.submitters.get(&submitter).is_some_and(|t| t.held(now)) {
            Some(SUBMITTER_HELD)
        } else if self
            .programs
            .get(&(backend, program))
            .is_some_and(|t| t.held(now))
        {
            Some(PROGRAM_HELD)
        } else {
            None
        }
    }

    /// A measurement of `submitter`'s job ended at `now` after `secs` seconds.
    pub(crate) fn note_use(&mut self, submitter: Address, secs: u64, now: Instant) {
        if self.used.len() >= MAX_ENTRIES && !self.used.contains_key(&submitter) {
            self.used.retain(|_, u| {
                u.back()
                    .is_some_and(|(t, _)| now.saturating_duration_since(*t) < USE_WINDOW)
            });
            if self.used.len() >= MAX_ENTRIES {
                return;
            }
        }
        let u = self.used.entry(submitter).or_default();
        while u
            .front()
            .is_some_and(|(t, _)| now.saturating_duration_since(*t) >= USE_WINDOW)
        {
            u.pop_front();
        }
        u.push_back((now, secs));
    }

    /// The seconds measurements of `submitter`'s jobs took in the last hour.
    pub(crate) fn used_secs(&self, submitter: Address, now: Instant) -> u64 {
        self.used.get(&submitter).map_or(0, |u| {
            u.iter()
                .filter(|(t, _)| now.saturating_duration_since(*t) < USE_WINDOW)
                .map(|(_, s)| *s)
                .sum()
        })
    }
}

static HOLDS: LazyLock<Mutex<Holds>> = LazyLock::new(|| Mutex::new(Holds::default()));

/// The miner's own [`Holds`] (one per process).
pub(crate) fn holds() -> MutexGuard<'static, Holds> {
    HOLDS.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SP1: u8 = 1;
    const RISC0: u8 = 0;

    fn who(n: u8) -> Address {
        Address::repeat_byte(n)
    }

    fn ask(submitter: u8, backend: u8, wants: usize, budget: usize) -> Ask {
        Ask {
            submitter: who(submitter),
            backend,
            wants,
            budget,
            reach: Reach::Measures,
        }
    }

    /// An SP1 job whose program must first be set up.
    fn set_up(submitter: u8, budget: usize) -> Ask {
        Ask {
            reach: Reach::SetsUp,
            ..ask(submitter, SP1, 1, budget)
        }
    }

    fn none_used(_: Address) -> u64 {
        0
    }

    /// Thirteen jobs of one submitter priced above one job of another: the other's measurement
    /// starts on the first free worker, whatever the first holds, and a submitter alone may use
    /// every worker.
    #[test]
    fn another_submitters_job_gets_the_next_free_worker() {
        let (a, b) = (1, 2);
        let mut asks: Vec<Ask> = (0..13).map(|_| ask(a, SP1, 1, 2)).collect();
        asks.push(ask(b, SP1, 1, 2));
        // Both workers free: one each, the higher-priced submitter's first.
        assert_eq!(admit(&asks, &[], &none_used), vec![(0, 1), (13, 1)]);
        // One of A's is executing (two minutes, until it runs out of time): the free worker is
        // B's, not A's next job.
        assert_eq!(admit(&asks, &[(SP1, who(a), 1)], &none_used), vec![(13, 1)]);
        // Both of A's executing (B was not asking then): nothing to give, and B is first when
        // one frees.
        assert_eq!(admit(&asks, &[(SP1, who(a), 2)], &none_used), vec![]);
        // B's is executing: A gets the other, and only one.
        assert_eq!(
            admit(&asks[..13], &[(SP1, who(b), 1)], &none_used),
            vec![(0, 1)]
        );
        // A alone: both workers.
        assert_eq!(admit(&asks[..13], &[], &none_used), vec![(0, 1), (1, 1)]);
        // Another backend's measurements in flight do not count.
        assert_eq!(
            admit(&asks, &[(RISC0, who(a), 2)], &none_used),
            vec![(0, 1), (13, 1)]
        );
    }

    /// With one worker (SP1 on a Mac) the half rule cannot split it: the worker goes to the
    /// submitter whose measurements took the least time lately.
    #[test]
    fn one_worker_goes_to_the_submitter_that_used_it_least() {
        let asks = [ask(1, SP1, 1, 1), ask(1, SP1, 1, 1), ask(2, SP1, 1, 1)];
        let used = |s: Address| if s == who(1) { 360 } else { 0 };
        assert_eq!(admit(&asks, &[], &used), vec![(2, 1)]);
        // Nothing used by either: the order they asked in (price).
        assert_eq!(admit(&asks, &[], &none_used), vec![(0, 1)]);
        // In use: nobody.
        assert_eq!(admit(&asks, &[(SP1, who(2), 1)], &none_used), vec![]);
    }

    /// A job measured at several sizes (risc0) takes the executes that are free, to half the
    /// workers while another submitter asks; each backend is shared out on its own.
    #[test]
    fn executes_are_shared_per_backend_and_a_job_takes_at_most_half_while_others_ask() {
        // Four risc0 workers; A's job lacks three sizes, B's two.
        let asks = [ask(1, RISC0, 3, 4), ask(2, RISC0, 2, 4)];
        assert_eq!(admit(&asks, &[], &none_used), vec![(0, 2), (1, 2)]);
        // A alone takes three.
        assert_eq!(admit(&asks[..1], &[], &none_used), vec![(0, 3)]);
        // Three workers: half is two; the third goes to whoever holds fewer.
        let asks = [
            ask(1, RISC0, 1, 3),
            ask(1, RISC0, 1, 3),
            ask(1, RISC0, 1, 3),
            ask(2, RISC0, 1, 3),
        ];
        assert_eq!(admit(&asks, &[], &none_used), vec![(0, 1), (3, 1), (1, 1)]);
        // Two backends at once.
        let asks = [ask(1, SP1, 1, 2), ask(1, RISC0, 1, 2), ask(2, SP1, 1, 2)];
        let mut got = admit(&asks, &[], &none_used);
        got.sort_unstable();
        assert_eq!(got, vec![(0, 1), (1, 1), (2, 1)]);
        // No ask, nothing admitted; a backend with no worker admits nothing.
        assert_eq!(admit(&[], &[], &none_used), vec![]);
        assert_eq!(admit(&[ask(1, SP1, 1, 0)], &[], &none_used), vec![]);
    }

    /// A set-up takes minutes of a measure worker. It is started only on a worker that no
    /// measurement asked for: never the last free one while a job of a program already set up
    /// waits, whoever asked first, at whatever price, and however little time its submitter's
    /// jobs have used.
    #[test]
    fn a_set_up_never_takes_the_worker_a_measurement_is_waiting_for() {
        let (new, bound) = (1, 2);
        let used = |s: Address| if s == who(bound) { 600 } else { 0 };
        // Listed first (the higher price) and with no time used: still after the measurement.
        let asks = [set_up(new, 2), ask(bound, SP1, 1, 2)];
        // Two workers free: the measurement, and the set-up on the one left.
        assert_eq!(admit(&asks, &[], &used), vec![(1, 1), (0, 1)]);
        // One free: the measurement.
        assert_eq!(admit(&asks, &[(SP1, who(9), 1)], &used), vec![(1, 1)]);
        // Two measurements asked for, two workers: no set-up this pass.
        let asks = [set_up(new, 2), ask(bound, SP1, 1, 2), ask(bound, SP1, 1, 2)];
        assert_eq!(admit(&asks, &[], &used), vec![(1, 1), (2, 1)]);
        // Nothing to measure: the set-up takes a worker, the last one included.
        assert_eq!(admit(&asks[..1], &[], &used), vec![(0, 1)]);
        assert_eq!(admit(&asks[..1], &[(SP1, who(9), 1)], &used), vec![(0, 1)]);
        assert_eq!(admit(&asks[..1], &[(SP1, who(9), 2)], &used), vec![]);
        // One worker (SP1 on a Mac): the same.
        let asks = [set_up(new, 1), ask(bound, SP1, 1, 1)];
        assert_eq!(admit(&asks, &[], &used), vec![(1, 1)]);
        assert_eq!(admit(&asks[..1], &[], &used), vec![(0, 1)]);
        // Another backend's measurements do not hold an SP1 set-up back.
        let asks = [set_up(new, 2), ask(bound, RISC0, 1, 2)];
        let mut got = admit(&asks, &[(SP1, who(9), 1)], &used);
        got.sort_unstable();
        assert_eq!(got, vec![(0, 1), (1, 1)]);
    }

    /// A steady flow of measurements of programs already set up (each uses its worker up) kept a
    /// set-up waiting for good: it took only a worker none of them asked for. Once the line is
    /// overdue the set-up competes as one more submitter, and gets the worker the flow's submitter
    /// leaves at its half.
    #[test]
    fn an_overdue_set_up_competes_for_a_worker_as_one_more_submitter() {
        let (new, flow) = (1, 2);
        let in_flight = [(SP1, who(flow), 1)];
        let mut asks = vec![ask(flow, SP1, 1, 2), ask(flow, SP1, 1, 2), set_up(new, 2)];
        // Before its due: the flow takes every worker it frees, pass after pass.
        for _ in 0..10 {
            assert_eq!(admit(&asks, &in_flight, &none_used), vec![(0, 1)]);
        }
        asks[2].reach = Reach::SetsUpOverdue;
        assert_eq!(admit(&asks, &in_flight, &none_used), vec![(2, 1)]);
        // Nothing else asking: it takes a free worker either way.
        assert_eq!(admit(&asks[2..], &[], &none_used), vec![(0, 1)]);
    }

    /// Five submitters whose jobs wait for a set-up, each with no measure time used (an ask that
    /// came to nothing counted none), and one whose measurements took a minute, with one worker
    /// free in each pass. The measurement is started in the first pass, and in every pass: asks
    /// that reach no worker went first for as long as they came, and it was never started.
    #[test]
    fn asks_that_set_up_never_go_ahead_of_one_that_measures() {
        let measured = 6;
        let mut asks: Vec<Ask> = (1..=5).map(|s| set_up(s, 2)).collect();
        asks.push(ask(measured, SP1, 1, 2));
        let used = |s: Address| if s == who(measured) { 60 } else { 0 };
        // One of the two workers is held all along (a set-up that runs for minutes).
        let in_flight = [(SP1, who(7), 1)];
        for pass in 0..10 {
            assert_eq!(admit(&asks, &in_flight, &used), vec![(5, 1)], "pass {pass}");
        }
        // The same asks as measurements, as they were all taken to be: the five go first, in
        // every pass, while they keep asking.
        let all_measure: Vec<Ask> = asks
            .iter()
            .map(|a| Ask {
                reach: Reach::Measures,
                ..*a
            })
            .collect();
        assert_eq!(admit(&all_measure, &in_flight, &used), vec![(0, 1)]);
    }

    /// Forty fresh addresses ask, each with no measure time used, and one submitter this miner has
    /// been paid by, with 30 s used. Before, a fresh address went first on every free worker, and
    /// the paid one waited for as long as fresh ones came. Now the fresh ones together hold at
    /// most their share (one of two workers) while it asks, and it gets the other.
    #[test]
    fn fresh_addresses_get_only_their_share_ahead_of_a_submitter_that_was_paid() {
        let paid_one = 99;
        let mut asks: Vec<Ask> = (1..=40).map(|s| ask(s, RISC0, 1, 2)).collect();
        asks.push(ask(paid_one, RISC0, 1, 2));
        let used = |s: Address| if s == who(paid_one) { 30 } else { 0 };
        let paid = |s: Address| s == who(paid_one);
        // One fresh address's measurement runs: the free worker is the paid submitter's.
        let in_flight = [(RISC0, who(7), 1)];
        assert_eq!(admit_known(&asks, &in_flight, &used, &paid), vec![(40, 1)]);
        assert_eq!(admit(&asks, &in_flight, &used), vec![(0, 1)], "as it was");
        // Both free: one each.
        assert_eq!(admit_known(&asks, &[], &used, &paid), vec![(0, 1), (40, 1)]);
        // Its own measurement running, the fresh ones may have the other worker.
        assert_eq!(
            admit_known(&asks, &[(RISC0, who(paid_one), 1)], &used, &paid),
            vec![(0, 1)]
        );
        // With no paid submitter asking, fresh addresses use every worker, as before.
        assert_eq!(
            admit_known(&asks[..40], &[], &used, &paid),
            vec![(0, 1), (1, 1)]
        );
        // A quarter of the workers, at least one.
        assert_eq!([1, 2, 4, 8].map(unknown_share), [1, 1, 1, 2]);
        note_paid(who(0xEE));
        assert!(was_paid(who(0xEE)) && !was_paid(who(0xEF)));
        // A new requester's overdue set-up is not held to the share: with fresh addresses at their
        // share and the paid submitter asking, the set-up still gets the free worker.
        let mut sp1_asks: Vec<Ask> = (1..=3).map(|s| ask(s, SP1, 1, 2)).collect();
        sp1_asks.push(ask(paid_one, SP1, 1, 2));
        sp1_asks.push(Ask {
            reach: Reach::SetsUpOverdue,
            ..set_up(77, 2)
        });
        let sp1_in_flight = [(SP1, who(7), 1)];
        assert_eq!(
            admit_known(&sp1_asks, &sp1_in_flight, &used, &paid),
            vec![(4, 1)]
        );
    }

    /// A measurement is charged the replacement of every measure worker its requests used up, and
    /// not the set-up of a worker an earlier request used up. So a submitter whose guests end in
    /// a moment, each costing a worker that is then set up again for a minute, no longer goes
    /// ahead of one whose measurement ran half a minute: before, it was charged nothing.
    #[test]
    fn a_measurement_is_charged_the_workers_it_used_up() {
        let rebuild = Duration::from_secs(61);
        let used = |n: u32, inside: u64| MeasureCost {
            workers_used: n,
            set_up_inside: Duration::from_secs(inside),
        };
        assert_eq!(
            charged_secs(Duration::from_millis(80), used(1, 0), rebuild),
            61
        );
        assert_eq!(
            charged_secs(Duration::from_secs(30), used(1, 0), rebuild),
            91
        );
        // It waited 50 s for a worker an earlier request used up to be set up: not its cost.
        assert_eq!(
            charged_secs(Duration::from_secs(80), used(1, 50), rebuild),
            91
        );
        // A derivation and then the execute: two workers.
        assert_eq!(
            charged_secs(Duration::from_secs(200), used(2, 0), rebuild),
            322
        );
        // Nothing reached a worker (no worker free, its fetch failed): what it took.
        assert_eq!(charged_secs(Duration::from_secs(2), used(0, 0), rebuild), 2);
        assert_eq!(charged_secs(Duration::ZERO, used(0, 5), rebuild), 0);
        let spent = Spent::default();
        spent.add(used(1, 3));
        spent.add(used(1, 0));
        assert_eq!(spent.get(), used(2, 3));

        // One submitter's guests end at once, another's ran 30 s; one worker of two is free in
        // each pass. Each is served in turn by what its measurements cost (the real one about a
        // third of the time); charged by their own time, the first took every free worker.
        let (instant, real) = (who(1), who(2));
        let t0 = Instant::now();
        let asks = [ask(1, SP1, 1, 2), ask(1, SP1, 1, 2), ask(2, SP1, 1, 2)];
        let in_flight = [(SP1, who(9), 1)];
        let served = |charge: &dyn Fn(Address) -> u64| {
            let mut h = Holds::default();
            h.note_use(real, charge(real), t0);
            (1..=6u64)
                .map(|pass| {
                    let now = t0 + Duration::from_secs(5 * pass);
                    let next = admit(&asks, &in_flight, &|s| h.used_secs(s, now));
                    let submitter = asks[next[0].0].submitter;
                    h.note_use(submitter, charge(submitter), now);
                    submitter == real
                })
                .collect::<Vec<bool>>()
        };
        let took = |s: Address| Duration::from_secs(if s == real { 30 } else { 0 });
        assert_eq!(
            served(&|s| charged_secs(took(s), used(1, 0), rebuild)),
            vec![false, false, true, false, true, false]
        );
        assert_eq!(
            served(&|s| took(s).as_secs()),
            vec![false; 6],
            "as it was: always the one whose guests end at once"
        );
        let _ = instant;
    }

    /// Runs to the cycle cap count against their submitter only: three from two addresses hold
    /// neither the program nor anyone else.
    #[test]
    fn a_run_to_the_cycle_cap_holds_its_submitter_and_never_the_program() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let program = B256::repeat_byte(0x61);
        let mut h = Holds::default();
        for n in 0..3 {
            h.note_submitter_run(who(1 + n % 2), at(n as u64));
        }
        assert_eq!(
            h.held(RISC0, program, who(3), at(10)),
            None,
            "the program is not held"
        );
        for n in 0..TIMEOUTS_BEFORE_HOLD {
            let hold = h.note_submitter_run(who(9), at(20 + n as u64));
            assert_eq!(hold.is_some(), n + 1 == TIMEOUTS_BEFORE_HOLD);
        }
        assert_eq!(h.held(RISC0, program, who(9), at(30)), Some(SUBMITTER_HELD));
    }

    /// Three timeouts of a submitter's jobs in an hour hold its new measurements for 30 minutes,
    /// then for twice as long each time, up to a day; a day after a hold ended it starts over.
    #[test]
    fn a_submitter_whose_measurements_run_out_of_time_is_held_for_longer_each_time() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let (a, b) = (who(1), who(2));
        let program = |n: u8| B256::repeat_byte(n);
        let mut h = Holds::default();
        // Two are not enough, on whatever programs.
        assert_eq!(h.note_timeout(SP1, program(1), a, at(0)), (None, None));
        assert_eq!(h.note_timeout(SP1, program(2), a, at(130)), (None, None));
        assert_eq!(h.held(SP1, program(3), a, at(131)), None);
        // The third holds the submitter, on every program, and nobody else.
        assert_eq!(
            h.note_timeout(SP1, program(3), a, at(260)),
            (None, Some(HOLD_BASE))
        );
        assert_eq!(h.held(SP1, program(9), a, at(261)), Some(SUBMITTER_HELD));
        assert_eq!(h.held(RISC0, program(9), a, at(261)), Some(SUBMITTER_HELD));
        assert_eq!(h.held(SP1, program(1), b, at(261)), None);
        // It ends by itself.
        let after = 260 + HOLD_BASE.as_secs();
        assert_eq!(h.held(SP1, program(9), a, at(after)), None);
        // Three more: an hour. And so on, up to a day.
        let mut expect = HOLD_BASE;
        let mut now = after;
        for _ in 0..8 {
            expect = (expect * 2).min(HOLD_MAX);
            for n in 0..TIMEOUTS_BEFORE_HOLD {
                let hold = h.note_timeout(SP1, program(1), a, at(now)).1;
                assert_eq!(hold.is_some(), n + 1 == TIMEOUTS_BEFORE_HOLD);
                if let Some(hold) = hold {
                    assert_eq!(hold, expect);
                    now += hold.as_secs();
                }
                now += 1;
            }
        }
        assert_eq!(expect, HOLD_MAX);
        // Timeouts more than an hour apart never add up.
        let mut h = Holds::default();
        for n in 0..10 {
            let hold = h.note_timeout(SP1, program(1), a, at(n * 3601));
            assert_eq!(hold, (None, None));
        }
        // A day after its hold ended, a submitter starts over at 30 minutes.
        let mut h = Holds::default();
        for n in 0..3 {
            h.note_timeout(SP1, program(1), a, at(n));
        }
        for n in 0..3 {
            h.note_timeout(SP1, program(1), a, at(HOLD_BASE.as_secs() + 10 + n));
        }
        assert!(h
            .held(SP1, program(1), a, at(HOLD_BASE.as_secs() + 20))
            .is_some());
        let later = HOLD_BASE.as_secs() * 3 + HOLD_MAX.as_secs() + 100;
        let mut last = None;
        for n in 0..3 {
            last = h.note_timeout(SP1, program(1), a, at(later + n)).1;
        }
        assert_eq!(last, Some(HOLD_BASE));
    }

    /// A program is held only when the jobs of two submitters ran out of time on it: one
    /// submitter's heavy inputs hold that submitter, not a program others use. Submitters taking
    /// turns hours apart still count together.
    #[test]
    fn a_program_is_held_only_for_timeouts_of_several_submitters() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let (a, b, c) = (who(1), who(2), who(3));
        let p = B256::repeat_byte(7);
        let mut h = Holds::default();
        for n in 0..6 {
            // Only A's jobs: A is held (twice), the program never.
            let (program, _) = h.note_timeout(SP1, p, a, at(n));
            assert_eq!(program, None);
        }
        assert_eq!(h.held(SP1, p, b, at(10)), None);
        // B's job runs out of time on it three hours later: the program is held, for everyone,
        // under that backend only.
        let later = 3 * 3600;
        assert_eq!(
            h.note_timeout(SP1, p, b, at(later)),
            (Some(HOLD_BASE), None)
        );
        assert_eq!(h.held(SP1, p, c, at(later + 1)), Some(PROGRAM_HELD));
        assert_eq!(h.held(RISC0, p, c, at(later + 1)), None);
        assert_eq!(h.held(SP1, B256::repeat_byte(8), c, at(later + 1)), None);
        assert_eq!(h.held(SP1, p, c, at(later + HOLD_BASE.as_secs())), None);
        // The next hold needs three more, again from two submitters, and lasts an hour.
        let now = later + HOLD_BASE.as_secs();
        assert_eq!(h.note_timeout(SP1, p, c, at(now)).0, None);
        assert_eq!(h.note_timeout(SP1, p, c, at(now + 1)).0, None);
        assert_eq!(
            h.note_timeout(SP1, p, c, at(now + 2)).0,
            None,
            "one submitter"
        );
        assert_eq!(
            h.note_timeout(SP1, p, b, at(now + 3)).0,
            Some(HOLD_BASE * 2)
        );
    }

    /// The time a submitter's measurements took is summed over the last hour, and the maps stay
    /// bounded however many submitters and programs there are.
    #[test]
    fn use_is_summed_over_an_hour_and_the_maps_are_bounded() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let a = who(1);
        let mut h = Holds::default();
        h.note_use(a, 120, at(0));
        h.note_use(a, 30, at(1800));
        assert_eq!(h.used_secs(a, at(1801)), 150);
        assert_eq!(h.used_secs(a, at(3601)), 30);
        assert_eq!(h.used_secs(a, at(2 * 3600)), 0);
        assert_eq!(h.used_secs(who(2), at(0)), 0);

        let id = |n: usize| B256::from(alloy::primitives::U256::from(n));
        let addr = |n: usize| Address::from_word(id(n));
        for n in 0..MAX_ENTRIES + 100 {
            h.note_timeout(SP1, id(n), addr(n), at(0));
            h.note_use(addr(n), 1, at(0));
        }
        assert!(h.programs.len() <= MAX_ENTRIES);
        assert!(h.submitters.len() <= MAX_ENTRIES);
        assert!(h.used.len() <= MAX_ENTRIES);
        // Once those have aged out, new ones are counted again.
        let later = 2 * HOLD_MAX.as_secs();
        h.note_timeout(SP1, id(1_000_000), addr(1_000_000), at(later));
        assert!(h.programs.contains_key(&(SP1, id(1_000_000))));
        assert!(h.submitters.contains_key(&addr(1_000_000)));
    }
}
