//! The inline path's tie between an SP1 program's ELF and its `programId`, made before a claim.
//!
//! An SP1 job's `programId` is the verifying-key hash of its guest ELF, and deriving that key is
//! SP1's `setup`: minutes of CPU, which the measuring `Execute` does not pay. The ProgramRegistry's
//! `elf_hash` holds the measured and the proven bytes to one ELF, but only on its registrant's word
//! that the ELF is the program's, and anyone may register any `programId` with any ELF. A job of
//! such a program measures clean and satisfies its own journal binding (its requester computed the
//! binding from that ELF's journal); claimed, it fails in the prove worker's `setup` and its lock
//! is released at the penalty, once for every program and address a requester cares to mint.
//!
//! So the miner derives each new SP1 ELF's key once, on an SP1 measure worker
//! (`WorkerPool::derive_program_id`, where a claimed proof that needs the memory preempts it),
//! before it measures a job of it, and claims only on bytes whose key is the job's `programId`:
//!
//! - the keys are kept by the ELF's keccak ([`Vkeys`]), and on disk across restarts
//!   ([`FILE_NAME`]), so a program is set up once per host and worker build;
//! - one set-up runs at a time, so the other measure worker keeps measuring. A job whose program
//!   is not set up asks for no measurement ([`standing`]): it waits in line, and the brain gives
//!   the turn, each pass, to the waiting job it would claim first ([`line_pass`]). Only that
//!   job's measurement is started, after every measurement of a program already set up
//!   (`measure_share::Reach`), so a set-up never takes the worker one of those is waiting for;
//! - a submitter gets [`DERIVATIONS_PER_SUBMITTER`] set-ups per [`WINDOW`];
//! - an ELF whose derivation ran out of time or killed its worker [`FAILURES_BEFORE_VERDICT`]
//!   times is not derived again for [`FIRST_FAILURE_VERDICT`] (the trouble may be the host's), and
//!   for [`FAILURE_TTL`] if it does so again; one that SP1 refuses, for [`FAILURE_TTL`] at once. A
//!   submitter whose ELFs failed [`SUBMITTER_FAILURES`] times in the window gets no more
//!   derivations there;
//! - a derivation that cannot run now (every worker busy, no memory, preempted, the miner
//!   stopping) leaves the job in line, and is said at WARN once it has lasted
//!   ([`STALL_WARN_AFTER`]). Nothing is claimed without the answer.
//!
//! What this leaves: the turn goes by price, and addresses and programs cost a registration, so
//! a requester that keeps posting higher-priced jobs of new programs has them set up first, one
//! at a time, each for a registration and a job with its reward in escrow. Programs already set
//! up are measured ahead of every set-up.
//!
//! The witness path keeps the same rule for its own jobs (`witness::runtime`, `derive_sp1_vkey`).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use alloy::primitives::{Address, B256};
use zkminer_prover::dispatcher::{MeasureCost, WorkerPool};
use zkminer_prover_protocol::BACKEND_SP1;

/// Bound on one derivation (SP1's `setup` on a measure worker's CPU: minutes for a large guest).
/// The witness path's bound for the same work.
const DERIVE_TIMEOUT: Duration = Duration::from_secs(900);
/// How many SP1 ELFs this host has not set up before one submitter may have derived in [`WINDOW`]:
/// each costs minutes of an SP1 measure worker and its host-RAM charge.
pub(crate) const DERIVATIONS_PER_SUBMITTER: usize = 3;
/// The window [`DERIVATIONS_PER_SUBMITTER`] and [`SUBMITTER_FAILURES`] count over.
pub(crate) const WINDOW: Duration = Duration::from_secs(3600);
/// Derivations of one ELF that ended without an answer (the wall clock, or its worker died) before
/// that is the ELF's: the derivation is a function of the bytes alone, so a repeat is not bad luck.
pub(crate) const FAILURES_BEFORE_VERDICT: u8 = 2;
/// How long an ELF is not derived again after its first [`FAILURES_BEFORE_VERDICT`] failures. They
/// may be the host's, and both in a row: a machine that slept through the time limit (on Windows
/// the clock it runs on counts the sleep), a worker killed for memory, every core proving while a
/// large guest is set up. A day for that was a day without the program.
pub(crate) const FIRST_FAILURE_VERDICT: Duration = Duration::from_secs(3600);
/// How long an ELF that SP1 refused, or whose derivations failed again after its first verdict, is
/// not derived again; and how long failures are remembered (a day without one, and they start over).
pub(crate) const FAILURE_TTL: Duration = Duration::from_secs(24 * 3600);
/// A set-up whose SP1 `setup` of the ELF ran this long (its measure worker's own preparation, a CPU
/// prover built inside it, not counted) counts as a failure against its submitter, whatever it
/// answered, and
/// two such of one program hold the program for [`FIRST_FAILURE_VERDICT`]: an ELF can be made to set
/// up just inside [`DERIVE_TIMEOUT`] (a padded one keeps its key), and the one set-up slot was then
/// held for a quarter of an hour by every fresh address that asked, at no cost to it.
const SLOW_SET_UP: Duration = Duration::from_secs(450);
/// Slow set-ups ([`SLOW_SET_UP`]) of one program within [`FAILURE_TTL`] that hold it.
const SLOW_SET_UPS_BEFORE_HOLD: u8 = 2;
/// What is said of a job whose program's set-ups were slow.
const PROGRAM_SLOW: &str =
    "its SP1 program's set-ups kept running most of their time limit: not set up for now";
/// Failed derivations of one submitter's ELFs, any of them, in [`WINDOW`] after which its new ELFs
/// are not derived: one that posts a fresh slow ELF each time would otherwise hold the one slot
/// for two full bounds per ELF.
pub(crate) const SUBMITTER_FAILURES: usize = 2;
/// How long the brain's last list of waiting jobs stands ([`Budget::pass`]). It passes every few
/// seconds; a list older than this is of a brain that has stopped measuring.
const LINE_FRESH: Duration = Duration::from_secs(60);
/// How long no set-up is started after one could not run for a reason of this host's (no worker
/// free, no memory, a claimed proof took its memory), and how long a caller outside the brain's
/// line waits before it asks again.
const RETRY: Duration = Duration::from_secs(20);
/// How long the turn stays with a job whose measurement was started for it, listed in the brain's
/// pass or not: a list longer than the candidates looked at in one pass rotates its tail through
/// them, and the turn moved to another job every pass while the first one's measurement fetched.
const TURN_START_HOLD: Duration = Duration::from_secs(300);
/// How long a job that was given the turn and did not come for it (its descriptor or its ELF
/// could not be fetched) is passed over, so that the next in line is not kept waiting for it.
const MISSED_TURN_REST: Duration = Duration::from_secs(60);
/// How long jobs may wait for a set-up with none running to an answer before it is said at WARN,
/// once per such spell.
pub(crate) const STALL_WARN_AFTER: Duration = Duration::from_secs(5 * 60);
/// How long jobs may wait for a set-up with none running before the one whose turn it is competes
/// for a measure worker as one more submitter (`measure_share::Reach::SetsUpOverdue`), instead of
/// only taking a worker no measurement asked for.
pub(crate) const SET_UP_OVERDUE: Duration = Duration::from_secs(120);
/// The longest a job is set aside on an ELF's verdict before the verdict is read again.
const VERDICT_RECHECK: Duration = Duration::from_secs(3600);
/// Bound on the submitters, programs and failed ELFs remembered.
const MAX_ENTRIES: usize = 4096;
/// Bound on the waiting jobs listed: more than the brain looks at in one pass.
const MAX_LINE: usize = 1024;
/// The keys kept, in memory and in the file.
const VKEY_ENTRIES: usize = 4096;

/// The keys' file, in the miner's directory.
const FILE_NAME: &str = "sp1_vkeys.json";
const FILE_VERSION: u32 = 1;
/// More than a full file holds (about 150 bytes an entry).
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// What is said of a job that waits for its program's set-up.
pub(crate) const WAITS_ITS_TURN: &str = "waiting its turn for an SP1 program set-up";
/// What is said of one whose submitter has used its set-ups for now.
const SUBMITTER_BUSY: &str = "its submitter had several new SP1 programs set up in the last hour";
/// What is said of one whose set-up was started and could not run.
const COULD_NOT_RUN: &str =
    "its SP1 program's set-up could not run now (workers busy, or no memory)";
const ELF_VERDICT: &str =
    "its SP1 program's ELF could not be set up (refused, out of time, or its worker died)";
const SUBMITTER_VERDICT: &str =
    "its submitter's SP1 programs failed their set-up: no more of them are set up for now";

/// Why an ELF's key is not derived now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Nothing is known against the ELF: the job asks again after `wait`.
    Later { wait: Duration, why: &'static str },
    /// The ELF's own verdict, or its submitter's, without (another) derivation: the job is set
    /// aside for `wait`.
    Verdict { wait: Duration, why: &'static str },
    /// It waits in line for the one set-up at a time. Nothing asks again for it: the brain gives
    /// it the turn ([`line_pass`]), or finds its program set up ([`standing`]).
    InLine { why: &'static str },
}

/// Why a derivation that was started did not run to an answer, when the reason is not the ELF's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotRun {
    /// The host-memory ledger had no room for its charge, even with idle provers recycled.
    Memory,
    /// No measure worker was free, or the one it got could not be set up.
    Busy,
    /// A claimed proof that needed its memory ended it.
    Preempted,
    /// The miner is stopping.
    Stopping,
}

/// How a derivation the budget admitted ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Derived {
    /// The ELF's verifying-key hash.
    Vkey(B256),
    /// SP1 refused the bytes: not an ELF it derives a key for.
    Refused,
    /// The wall clock ran out, or the worker died while deriving: counted against the ELF and its
    /// submitter.
    Failed,
    /// It never ran to an answer for a reason that is not the ELF's: the submitter's budget gets
    /// it back.
    NotRun(NotRun),
}

/// Who asks for an ELF's key to be derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Asker {
    /// A job the brain measures. `turn`: its measurement was started because the brain gave it
    /// the turn ([`line_pass`]), after every measurement of a program already set up. A job whose
    /// measurement was started as one of those (its program was set up, and its registry entry
    /// has since named another ELF) starts no set-up: it joins the line.
    Job { id: B256, turn: bool },
    /// Not a job in the brain's line (the watch-only inspector; a claim whose key was dropped
    /// from the set): set up only while no job waits in line, and told to ask again otherwise.
    Aside,
}

/// A job that waits for its SP1 program's set-up, as the brain lists it each pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Waiting {
    pub(crate) job: B256,
    pub(crate) program: B256,
    pub(crate) submitter: Address,
}

/// Jobs wait for a set-up and none has run to an answer for `waited`: what [`Budget::pass`]
/// returns once per such spell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stalled {
    pub(crate) waited: Duration,
    /// The jobs waiting now.
    pub(crate) jobs: usize,
    /// Why the last set-up that was started did not run, if one was started.
    pub(crate) why: Option<NotRun>,
}

/// A spell in which jobs wait and no set-up runs to an answer.
#[derive(Debug, Clone, Copy)]
struct Stall {
    since: Instant,
    warned: bool,
    why: Option<NotRun>,
}

/// What is remembered of an ELF whose derivations did not answer, or that SP1 refused.
#[derive(Debug, Clone, Copy)]
struct ElfFailures {
    /// Derivations that ran out of time or lost their worker since its last verdict.
    failed: u8,
    /// The last of those, or of its verdicts.
    at: Instant,
    /// Until when it is not derived again.
    until: Option<Instant>,
    /// Its verdicts so far.
    verdicts: u8,
}

impl ElfFailures {
    fn new(now: Instant) -> Self {
        ElfFailures {
            failed: 0,
            at: now,
            until: None,
            verdicts: 0,
        }
    }

    /// Whether anything of it is still to be remembered at `now`.
    fn live(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.at) < FAILURE_TTL
            || self.until.is_some_and(|until| now < until)
    }
}

/// The pre-claim derivations of new SP1 ELFs' keys: which one starts next, and what is remembered
/// of those that failed (see the module docs).
#[derive(Debug, Default)]
pub(crate) struct Budget {
    in_flight: Option<B256>,
    /// When the set-up in flight started.
    in_flight_since: Option<Instant>,
    /// How much of it went to starting and setting up the measure worker it ran on (its CPU
    /// prover), not to SP1's `setup` of the ELF ([`Self::note_prep`]).
    in_flight_prep: Duration,
    /// Programs whose set-ups ran [`SLOW_SET_UP`] or longer: how many, the last when, and until
    /// when the program is held.
    slow: HashMap<B256, (u8, Instant, Option<Instant>)>,
    starts: HashMap<Address, Vec<Instant>>,
    failures: HashMap<B256, ElfFailures>,
    submitter_failures: HashMap<Address, Vec<Instant>>,
    /// The ELF each program's registry entry named when a job of it was last measured, and when:
    /// what [`Binder::standing`] tells a program that is set up from one that waits by.
    elfs: HashMap<B256, (B256, Instant)>,
    /// The jobs waiting for a set-up, in the order the brain would claim them, as it last listed
    /// them ([`Self::pass`]), and when.
    line: Vec<Waiting>,
    line_at: Option<Instant>,
    /// The waiting job whose turn it is: the only one a set-up is started for.
    turn: Option<B256>,
    /// The turn's measurement was started then ([`Self::turn_started`]): the turn stays its own
    /// for [`TURN_START_HOLD`], listed or not.
    turn_started: Option<(B256, Instant)>,
    /// Jobs passed over until then: given the turn, they did not come for it.
    resting: HashMap<B256, Instant>,
    /// No set-up is started before this: the last one could not run for a reason of this host's.
    pause_until: Option<Instant>,
    stall: Option<Stall>,
}

impl Budget {
    /// The verdict on the ELF `elf`, while it lasts: how long a job of it is set aside, and why.
    fn elf_verdict(&self, elf: &B256, now: Instant) -> Option<(Duration, &'static str)> {
        let until = self.failures.get(elf)?.until?;
        (now < until).then(|| ((until - now).min(VERDICT_RECHECK), ELF_VERDICT))
    }

    /// The hold on `submitter`, while its ELFs' failed derivations in the window are too many.
    fn submitter_held(&self, submitter: Address, now: Instant) -> Option<(Duration, &'static str)> {
        let mut recent = self
            .submitter_failures
            .get(&submitter)?
            .iter()
            .filter(|t| now.saturating_duration_since(**t) < WINDOW);
        let oldest = *recent.next()?;
        (recent.count() + 1 >= SUBMITTER_FAILURES).then(|| {
            (
                WINDOW.saturating_sub(now.saturating_duration_since(oldest)),
                SUBMITTER_VERDICT,
            )
        })
    }

    /// How long until `submitter` may have another ELF derived, when it has had its
    /// [`DERIVATIONS_PER_SUBMITTER`] in the window.
    fn out_of_starts(&self, submitter: Address, now: Instant) -> Option<Duration> {
        let mut recent = self
            .starts
            .get(&submitter)?
            .iter()
            .filter(|t| now.saturating_duration_since(**t) < WINDOW);
        let oldest = *recent.next()?;
        (recent.count() + 1 >= DERIVATIONS_PER_SUBMITTER)
            .then(|| WINDOW.saturating_sub(now.saturating_duration_since(oldest)))
    }

    fn paused(&self, now: Instant) -> bool {
        self.pause_until.is_some_and(|until| now < until)
    }

    /// Whether jobs wait in line, by a list the brain made lately.
    fn line_waits(&self, now: Instant) -> bool {
        !self.line.is_empty()
            && self
                .line_at
                .is_some_and(|at| now.saturating_duration_since(at) < LINE_FRESH)
    }

    /// The waiting job a set-up may be started for now: the first the brain listed (the one it
    /// would claim first) whose submitter and ELF nothing holds back. None while a set-up runs
    /// or is paused.
    fn next_in_line(&self, now: Instant) -> Option<B256> {
        if self.in_flight.is_some() || self.paused(now) || !self.line_waits(now) {
            return None;
        }
        self.line
            .iter()
            .find(|w| {
                !self.resting.get(&w.job).is_some_and(|until| now < *until)
                    && self.out_of_starts(w.submitter, now).is_none()
                    && self.submitter_held(w.submitter, now).is_none()
                    && self.program_held(&w.program, now).is_none()
                    && !self
                        .elfs
                        .get(&w.program)
                        .is_some_and(|(elf, _)| self.elf_verdict(elf, now).is_some())
            })
            .map(|w| w.job)
    }

    /// The brain's pass: `waiting` are the jobs it found waiting for a set-up, in the order it
    /// would claim them, and `worker_free` whether an SP1 measure worker could take a set-up now.
    /// Returns the job whose turn it is, if a set-up may start (the brain then asks for that
    /// job's measurement, and no other waiting job's), and the spell to report, once, when jobs
    /// have waited [`STALL_WARN_AFTER`] with no set-up running to an answer.
    pub(crate) fn pass(
        &mut self,
        waiting: &[Waiting],
        worker_free: bool,
        now: Instant,
    ) -> (Option<B256>, Option<Stalled>) {
        self.line.clear();
        self.line.extend(waiting.iter().take(MAX_LINE).copied());
        self.line_at = Some(now);
        self.resting.retain(|_, until| now < *until);
        if let Some((job, at)) = self.turn_started {
            if self.turn == Some(job) && now.saturating_duration_since(at) < TURN_START_HOLD {
                // Its measurement is on its way to its set-up: the turn stays its own.
                return (None, self.note_stall(now));
            }
            self.turn_started = None;
        }
        if !worker_free {
            // Nobody is given the turn now, and whoever has it keeps it: the measurement started
            // for it may be on its way to its set-up.
            return (None, self.note_stall(now));
        }
        self.turn = self.next_in_line(now);
        (self.turn, self.note_stall(now))
    }

    /// The spell in which jobs wait and no set-up runs to an answer, counted on each pass;
    /// `Some` once when it has lasted [`STALL_WARN_AFTER`]. It ends when nobody waits, or when a
    /// set-up answers ([`Self::finish`]); one that is running is not a stall.
    fn note_stall(&mut self, now: Instant) -> Option<Stalled> {
        if self.line.is_empty() {
            self.stall = None;
            return None;
        }
        if self.in_flight.is_some() {
            return None;
        }
        let stall = self.stall.get_or_insert(Stall {
            since: now,
            warned: false,
            why: None,
        });
        let waited = now.saturating_duration_since(stall.since);
        if stall.warned || waited < STALL_WARN_AFTER {
            return None;
        }
        stall.warned = true;
        Some(Stalled {
            waited,
            jobs: self.line.len(),
            why: stall.why,
        })
    }

    /// The brain started the measurement of `job`, which has the turn.
    fn turn_started(&mut self, job: B256, now: Instant) {
        if self.turn == Some(job) {
            self.turn_started = Some((job, now));
        }
    }

    /// Whether jobs have waited [`SET_UP_OVERDUE`] with no set-up running.
    fn overdue(&self, now: Instant) -> bool {
        self.in_flight.is_none()
            && self
                .stall
                .is_some_and(|s| now.saturating_duration_since(s.since) >= SET_UP_OVERDUE)
    }

    /// The measurement started for `job`'s turn has ended. A job that still holds the turn never
    /// came for it (its fetches failed before the set-up was asked for): it is passed over for
    /// [`MISSED_TURN_REST`], so that one such job does not keep the line.
    pub(crate) fn turn_over(&mut self, job: B256, now: Instant) {
        if self.turn_started.is_some_and(|(j, _)| j == job) {
            self.turn_started = None;
        }
        if self.turn != Some(job) {
            return;
        }
        self.turn = None;
        if self.resting.len() >= MAX_ENTRIES {
            self.resting.retain(|_, until| now < *until);
        }
        if self.resting.len() < MAX_ENTRIES {
            self.resting.insert(job, now + MISSED_TURN_REST);
        }
    }

    /// The set-up of `elf` in flight spent `prep` starting and setting up its measure worker
    /// (`MeasureCost::set_up_inside`): not counted as the ELF's time ([`SLOW_SET_UP`]).
    fn note_prep(&mut self, elf: B256, prep: Duration) {
        if self.in_flight == Some(elf) {
            self.in_flight_prep = prep;
        }
    }

    /// The witness path's set-up of `elf` takes the one set-up slot ([`take_set_up_slot`]): false
    /// while a set-up of either path runs.
    fn take_external(&mut self, elf: B256) -> bool {
        if self.in_flight.is_some() {
            return false;
        }
        self.in_flight = Some(elf);
        true
    }

    /// The witness path's set-up of `elf` is over: the slot is free, and the next in line has the
    /// turn.
    fn release_external(&mut self, elf: B256, now: Instant) {
        if self.in_flight == Some(elf) {
            self.in_flight = None;
        }
        self.turn = self.next_in_line(now);
    }

    /// `program`'s registry entry names the ELF `elf` (a measurement of one of its jobs fetched
    /// it).
    fn note_elf(&mut self, program: B256, elf: B256, now: Instant) {
        if self.elfs.len() >= MAX_ENTRIES && !self.elfs.contains_key(&program) {
            // The one asked about longest ago goes: its next job's measurement names it again.
            if let Some(oldest) = self
                .elfs
                .iter()
                .min_by_key(|(_, (_, at))| *at)
                .map(|(k, _)| *k)
            {
                self.elfs.remove(&oldest);
            }
        }
        self.elfs.insert(program, (elf, now));
    }

    /// Whether `asker` may start the derivation of `submitter`'s ELF `elf` now. If so it is
    /// counted and in flight until [`Self::finish`].
    pub(crate) fn admit(
        &mut self,
        asker: Asker,
        submitter: Address,
        elf: B256,
        now: Instant,
    ) -> Result<(), Refusal> {
        // A job that comes for its turn has used it, however this ends: the next pass gives the
        // turn again, to it or to another.
        let held_turn = matches!(asker, Asker::Job { id, .. } if self.turn == Some(id));
        if held_turn {
            self.turn = None;
            self.turn_started = None;
        }
        if let Some((wait, why)) = self
            .elf_verdict(&elf, now)
            .or_else(|| self.submitter_held(submitter, now))
        {
            return Err(Refusal::Verdict { wait, why });
        }
        let wait_for = |why| match asker {
            Asker::Job { .. } => Refusal::InLine { why },
            Asker::Aside => Refusal::Later { wait: RETRY, why },
        };
        let its_turn = match asker {
            Asker::Job { turn, .. } => held_turn && turn,
            Asker::Aside => !self.line_waits(now),
        };
        if self.in_flight.is_some() || self.paused(now) || !its_turn {
            return Err(wait_for(WAITS_ITS_TURN));
        }
        if let Some(wait) = self.out_of_starts(submitter, now) {
            return Err(match asker {
                Asker::Job { .. } => Refusal::InLine {
                    why: SUBMITTER_BUSY,
                },
                Asker::Aside => Refusal::Later {
                    wait: wait.max(RETRY),
                    why: SUBMITTER_BUSY,
                },
            });
        }
        let starts = self.starts.entry(submitter).or_default();
        starts.retain(|t| now.saturating_duration_since(*t) < WINDOW);
        starts.push(now);
        self.in_flight = Some(elf);
        self.in_flight_since = Some(now);
        if self.starts.len() > MAX_ENTRIES {
            self.starts.retain(|s, at| {
                *s == submitter
                    || at
                        .iter()
                        .any(|t| now.saturating_duration_since(*t) < WINDOW)
            });
        }
        Ok(())
    }

    /// The derivation [`Self::admit`] let `submitter` start for `elf` ended as `end`. The next in
    /// line is given the turn here; the brain's next pass asks for its measurement.
    pub(crate) fn finish(&mut self, submitter: Address, elf: B256, end: Derived, now: Instant) {
        let mut ran = Duration::ZERO;
        if self.in_flight == Some(elf) {
            self.in_flight = None;
            // SP1's `setup` of the ELF: the worker's own preparation is not the ELF's.
            ran = self
                .in_flight_since
                .take()
                .map_or(Duration::ZERO, |at| now.saturating_duration_since(at))
                .saturating_sub(std::mem::take(&mut self.in_flight_prep));
        }
        // Most of the time limit, whatever it came to: the set-up slot was held that long.
        if ran >= SLOW_SET_UP && !matches!(end, Derived::Failed | Derived::NotRun(_)) {
            self.note_submitter_failure(submitter, now);
            if let Derived::Vkey(program) = end {
                self.note_slow(program, now);
            }
        }
        match end {
            Derived::Vkey(_) => {
                self.failures.remove(&elf);
            }
            Derived::Refused => {
                // SP1's own answer on the bytes: the ELF's, at once and for the whole time.
                self.make_room_for_failure(now);
                let e = self
                    .failures
                    .entry(elf)
                    .or_insert_with(|| ElfFailures::new(now));
                e.failed = 0;
                e.at = now;
                e.until = Some(now + FAILURE_TTL);
                e.verdicts = e.verdicts.saturating_add(1);
            }
            Derived::Failed => {
                self.make_room_for_failure(now);
                let e = self
                    .failures
                    .entry(elf)
                    .or_insert_with(|| ElfFailures::new(now));
                if !e.live(now) {
                    // A day with none: it starts over.
                    *e = ElfFailures::new(now);
                }
                e.failed = e.failed.saturating_add(1);
                e.at = now;
                if e.failed >= FAILURES_BEFORE_VERDICT {
                    // The first time it may be the host's; again after that, the ELF's.
                    let lasts = if e.verdicts == 0 {
                        FIRST_FAILURE_VERDICT
                    } else {
                        FAILURE_TTL
                    };
                    e.failed = 0;
                    e.until = Some(now + lasts);
                    e.verdicts = e.verdicts.saturating_add(1);
                }
                // And against the submitter, whichever of its ELFs it was.
                self.note_submitter_failure(submitter, now);
            }
            Derived::NotRun(why) => {
                if let Some(starts) = self.starts.get_mut(&submitter) {
                    starts.pop();
                }
                // The reason is this host's, and the next in line would meet it too.
                self.pause_until = Some(now + RETRY);
                if let Some(stall) = self.stall.as_mut() {
                    stall.why = Some(why);
                }
            }
        }
        if !matches!(end, Derived::NotRun(_)) {
            // A set-up ran to an answer: whatever spell there was is over.
            self.stall = None;
        }
        self.turn = self.next_in_line(now);
    }

    /// A failed (or slow) set-up of one of `submitter`'s ELFs, counted toward its hold.
    fn note_submitter_failure(&mut self, submitter: Address, now: Instant) {
        if self.submitter_failures.len() >= MAX_ENTRIES {
            self.submitter_failures.retain(|s, f| {
                *s == submitter || f.iter().any(|t| now.saturating_duration_since(*t) < WINDOW)
            });
        }
        let failed = self.submitter_failures.entry(submitter).or_default();
        failed.retain(|t| now.saturating_duration_since(*t) < WINDOW);
        failed.push(now);
    }

    /// A set-up of an ELF of `program` ran [`SLOW_SET_UP`] or longer.
    fn note_slow(&mut self, program: B256, now: Instant) {
        if self.slow.len() >= MAX_ENTRIES && !self.slow.contains_key(&program) {
            self.slow.retain(|_, (_, at, until)| {
                now.saturating_duration_since(*at) < FAILURE_TTL || until.is_some_and(|u| now < u)
            });
            if self.slow.len() >= MAX_ENTRIES {
                return;
            }
        }
        let e = self.slow.entry(program).or_insert((0, now, None));
        if now.saturating_duration_since(e.1) >= FAILURE_TTL {
            *e = (0, now, None);
        }
        e.0 = e.0.saturating_add(1);
        e.1 = now;
        if e.0 >= SLOW_SET_UPS_BEFORE_HOLD {
            e.0 = 0;
            e.2 = Some(now + FIRST_FAILURE_VERDICT);
        }
    }

    /// The hold on `program` after slow set-ups, while it lasts.
    fn program_held(&self, program: &B256, now: Instant) -> Option<(Duration, &'static str)> {
        let until = self.slow.get(program)?.2?;
        (now < until).then(|| (until - now, PROGRAM_SLOW))
    }

    fn make_room_for_failure(&mut self, now: Instant) {
        if self.failures.len() >= MAX_ENTRIES {
            self.failures.retain(|_, f| f.live(now));
        }
        if self.failures.len() >= MAX_ENTRIES {
            // Every one still live: the one seen longest ago goes.
            if let Some(oldest) = self
                .failures
                .iter()
                .min_by_key(|(_, f)| f.at)
                .map(|(k, _)| *k)
            {
                self.failures.remove(&oldest);
            }
        }
    }
}

/// The keys derived so far, by the keccak of the ELF. A full set drops its least recently used
/// entry, never all at once, so a program in use stays.
#[derive(Debug)]
pub(crate) struct Vkeys {
    capacity: usize,
    tick: u64,
    map: HashMap<B256, (B256, u64)>,
    /// How many ELFs of `map` have each key: the program ids this host has an ELF set up for.
    ids: HashMap<B256, usize>,
}

impl Vkeys {
    pub(crate) fn new(capacity: usize) -> Self {
        Vkeys {
            capacity: capacity.max(1),
            tick: 0,
            map: HashMap::new(),
            ids: HashMap::new(),
        }
    }

    /// The key of the ELF `elf`, if derived; marks it used.
    pub(crate) fn get(&mut self, elf: &B256) -> Option<B256> {
        self.tick += 1;
        let tick = self.tick;
        let e = self.map.get_mut(elf)?;
        e.1 = tick;
        Some(e.0)
    }

    /// The key of the ELF `elf`, if derived, without marking it used.
    fn peek(&self, elf: &B256) -> Option<B256> {
        self.map.get(elf).map(|e| e.0)
    }

    /// Whether an ELF kept here has `id` as its key: `id` is then a program this host has set up
    /// (while its registry entry names that ELF).
    fn derives(&self, id: &B256) -> bool {
        self.ids.contains_key(id)
    }

    fn forget(&mut self, elf: &B256) {
        if let Some((vkey, _)) = self.map.remove(elf) {
            if let Some(n) = self.ids.get_mut(&vkey) {
                *n -= 1;
                if *n == 0 {
                    self.ids.remove(&vkey);
                }
            }
        }
    }

    pub(crate) fn insert(&mut self, elf: B256, vkey: B256) {
        self.tick += 1;
        let tick = self.tick;
        if self.map.len() >= self.capacity && !self.map.contains_key(&elf) {
            if let Some(oldest) = self
                .map
                .iter()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(k, _)| *k)
            {
                self.forget(&oldest);
            }
        }
        self.forget(&elf);
        self.map.insert(elf, (vkey, tick));
        *self.ids.entry(vkey).or_default() += 1;
    }

    /// Every (ELF keccak, key), least recently used first.
    fn in_order(&self) -> Vec<(B256, B256)> {
        let mut v: Vec<_> = self.map.iter().map(|(k, (id, t))| (*t, *k, *id)).collect();
        v.sort_unstable_by_key(|e| e.0);
        v.into_iter().map(|(_, k, id)| (k, id)).collect()
    }
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct VkeyEntry {
    elf: String,
    vkey: String,
}

/// The keys' file: which SP1 workers derived them (a key is a function of the ELF and of the SDK's
/// circuit version), and the keys, least recently used first.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct VkeyFile {
    version: u32,
    build: String,
    vkeys: Vec<VkeyEntry>,
}

/// A 32-byte value as this file writes it: `0x` and 64 hex digits, nothing else.
fn parse_b256(s: &str) -> Option<B256> {
    let hex = s.strip_prefix("0x")?;
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| s.parse::<B256>().ok())
        .flatten()
}

/// Why the keys' file is not used.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Unusable {
    /// It is there and could not be read now (another program has it open without sharing, or a
    /// byte range of it locked; an I/O error). It is read again later ([`READ_RETRY`]), its keys
    /// used once it can be, and nothing is written over it meanwhile.
    Unreadable(String),
    /// It was read, and it is not a whole, well-formed record of these workers: nothing of it is
    /// used, every key is derived again, and the next save writes over it.
    Invalid(String),
}

/// The keys in `path`'s file as workers of `build` derived them: `Ok(empty)` when there is no
/// file; `Err` when it cannot be read now, or is not a whole, well-formed record of that build.
fn read_file(path: &Path, build: &str) -> Result<Vec<(B256, B256)>, Unusable> {
    let unreadable = |e: std::io::Error| Unusable::Unreadable(e.to_string());
    let len = match std::fs::metadata(path) {
        Ok(m) => m.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(unreadable(e)),
    };
    if len > MAX_FILE_BYTES {
        return Err(Unusable::Invalid(format!(
            "{len} bytes, more than a record holds"
        )));
    }
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        // Read, and not text.
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
            return Err(Unusable::Invalid(format!("not a record of keys ({e})")))
        }
        Err(e) => return Err(unreadable(e)),
    };
    parse_file(&text, build).map_err(Unusable::Invalid)
}

/// The keys in the text of a keys' file of workers of `build`, or why it is not a whole,
/// well-formed record of them.
fn parse_file(text: &str, build: &str) -> Result<Vec<(B256, B256)>, String> {
    let file: VkeyFile =
        serde_json::from_str(text).map_err(|e| format!("not a record of keys ({e})"))?;
    if file.version != FILE_VERSION {
        return Err(format!(
            "format version {}, not {FILE_VERSION}",
            file.version
        ));
    }
    if file.build != build {
        return Err("derived by other SP1 workers than this miner runs".into());
    }
    if file.vkeys.len() > VKEY_ENTRIES {
        return Err(format!(
            "{} keys, more than a record holds",
            file.vkeys.len()
        ));
    }
    let mut seen = HashSet::new();
    let mut keys = Vec::with_capacity(file.vkeys.len());
    for e in &file.vkeys {
        let (Some(elf), Some(vkey)) = (parse_b256(&e.elf), parse_b256(&e.vkey)) else {
            return Err("an entry is not two 32-byte hashes".into());
        };
        if !seen.insert(elf) {
            return Err("an ELF is listed twice".into());
        }
        keys.push((elf, vkey));
    }
    Ok(keys)
}

/// Writes `keys` for `build` to `path`: a temporary file, on disk before it is renamed into place,
/// so a reader sees the old file or the new one.
fn write_file(path: &Path, build: &str, keys: &[(B256, B256)]) -> std::io::Result<()> {
    let file = VkeyFile {
        version: FILE_VERSION,
        build: build.to_string(),
        vkeys: keys
            .iter()
            .map(|(elf, vkey)| VkeyEntry {
                elf: format!("{elf:#x}"),
                vkey: format!("{vkey:#x}"),
            })
            .collect(),
    };
    let text = serde_json::to_string(&file).map_err(std::io::Error::other)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // Its own name for each write: two writes at once (a set-up ending as the file is read again)
    // must not share one temporary file.
    static WRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = WRITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{}.{n}.tmp", std::process::id()));
    let tmp = path.with_file_name(name);
    let write = || {
        let mut f = std::fs::File::create(&tmp)?;
        std::io::Write::write_all(&mut f, text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    };
    write().inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// How long after a failed read the keys' file is read again (see [`Unusable::Unreadable`]).
const READ_RETRY: Duration = Duration::from_secs(60);

/// Where the keys are kept on disk, and for which workers.
#[derive(Debug, Clone)]
struct Store {
    path: PathBuf,
    build: String,
    /// False for a watch-only run, which reads the miner's file and never writes it.
    writable: bool,
    /// While the file could not be read (it may hold keys this run does not): when it was last
    /// tried. Nothing is written over it then.
    unread_since: Option<Instant>,
    /// Keys were derived while it could not be read: written once it has been.
    unsaved: bool,
}

/// The keys to write to the store after a derivation: where, for which workers, and all of them.
#[derive(Debug)]
pub(crate) struct KeysToWrite {
    path: PathBuf,
    build: String,
    keys: Vec<(B256, B256)>,
    /// When this set was taken, among all of them ([`next_save`]): a later one holds every key
    /// an earlier one does.
    taken: u64,
}

/// The order key sets are taken to be written in ([`KeysToWrite::taken`]).
fn next_save() -> u64 {
    static SAVES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    SAVES.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

impl KeysToWrite {
    /// Writes them, one write at a time per file, and never an older set over a newer one: a
    /// set-up's save and the save after a re-read can be made at once, and whichever rename came
    /// last won, the older keys included.
    fn write(&self) -> std::io::Result<()> {
        static WRITTEN: LazyLock<Mutex<HashMap<PathBuf, u64>>> =
            LazyLock::new(|| Mutex::new(HashMap::new()));
        let mut written = WRITTEN.lock().unwrap_or_else(|e| e.into_inner());
        if written
            .get(&self.path)
            .is_some_and(|last| *last >= self.taken)
        {
            return Ok(());
        }
        write_file(&self.path, &self.build, &self.keys)?;
        written.insert(self.path.clone(), self.taken);
        Ok(())
    }

    /// Writes them, and says so when that fails.
    fn write_or_say(&self) {
        if let Err(e) = self.write() {
            tracing::warn!(
                "{}: could not be written ({e}); SP1 programs set up in this run are set up again \
                 after a restart",
                self.path.display()
            );
        }
    }
}

/// The keys and the derivation budget of one miner.
#[derive(Debug)]
pub(crate) struct Binder {
    vkeys: Vkeys,
    budget: Budget,
    store: Option<Store>,
}

impl Binder {
    pub(crate) fn new(capacity: usize) -> Self {
        Binder {
            vkeys: Vkeys::new(capacity),
            budget: Budget::default(),
            store: None,
        }
    }

    /// Keeps the keys in `path` from now on, as workers of `build` derive them, starting with the
    /// ones its file held (`loaded`, from [`read_file`]). A file that is not a valid record is said
    /// and left to be written over; one that could not be read now is read again later
    /// ([`Self::reread`]) and is not written over meanwhile.
    fn attach(
        &mut self,
        path: PathBuf,
        build: String,
        writable: bool,
        loaded: Result<Vec<(B256, B256)>, Unusable>,
        now: Instant,
    ) {
        let unread_since = match loaded {
            Ok(keys) => {
                self.take_in(&path, keys);
                None
            }
            Err(Unusable::Invalid(why)) => {
                Self::say_invalid(&path, &why);
                None
            }
            Err(Unusable::Unreadable(why)) => {
                tracing::warn!(
                    "{}: could not be read ({why}); its SP1 program set-ups are used once it can \
                     be (it is read again every {} s), and it is not written over meanwhile",
                    path.display(),
                    READ_RETRY.as_secs()
                );
                Some(now)
            }
        };
        self.store = Some(Store {
            path,
            build,
            writable,
            unread_since,
            unsaved: false,
        });
    }

    /// The keys a file held, under the ones derived in this run, which are the newer.
    fn take_in(&mut self, path: &Path, keys: Vec<(B256, B256)>) {
        if !keys.is_empty() {
            tracing::info!(
                "{} SP1 program set-up(s) read from {}: those programs are not set up again",
                keys.len(),
                path.display()
            );
        }
        let derived = self.vkeys.in_order();
        for (elf, vkey) in keys.into_iter().chain(derived) {
            self.vkeys.insert(elf, vkey);
        }
    }

    fn say_invalid(path: &Path, why: &str) {
        tracing::warn!(
            "{}: {why}; its SP1 program set-ups are not used, and each program is set up again \
             before its first claim",
            path.display()
        );
    }

    /// Whether the keys' file, which could not be read, is to be read again now.
    fn reread_due(&self, now: Instant) -> bool {
        self.store.as_ref().is_some_and(|s| {
            s.unread_since
                .is_some_and(|at| now.saturating_duration_since(at) >= READ_RETRY)
        })
    }

    /// The keys' file read again (`loaded`), after it could not be read: its keys are taken in,
    /// and from now on it is written as keys are derived. Returns the keys derived while it could
    /// not be read, to write now. Still unreadable: tried again in [`READ_RETRY`].
    fn reread(
        &mut self,
        loaded: Result<Vec<(B256, B256)>, Unusable>,
        now: Instant,
    ) -> Option<KeysToWrite> {
        let path = self.store.as_ref()?.path.clone();
        match loaded {
            Ok(keys) => self.take_in(&path, keys),
            Err(Unusable::Invalid(why)) => Self::say_invalid(&path, &why),
            Err(Unusable::Unreadable(_)) => {
                if let Some(s) = self.store.as_mut() {
                    s.unread_since = Some(now);
                }
                return None;
            }
        }
        let keys = self.vkeys.in_order();
        let store = self.store.as_mut()?;
        store.unread_since = None;
        (std::mem::take(&mut store.unsaved) && store.writable).then(|| KeysToWrite {
            path: store.path.clone(),
            build: store.build.clone(),
            keys,
            taken: next_save(),
        })
    }

    /// The key of the ELF `elf`, if derived.
    pub(crate) fn vkey(&mut self, elf: &B256) -> Option<B256> {
        self.vkeys.get(elf)
    }

    /// The key of the ELF `elf` that `program`'s registry entry names, if derived; the ELF is
    /// remembered as the program's ([`Self::standing`]).
    pub(crate) fn vkey_of(&mut self, program: B256, elf: &B256, now: Instant) -> Option<B256> {
        self.budget.note_elf(program, *elf, now);
        self.vkeys.get(elf)
    }

    /// What the brain does with an unmeasured job of the SP1 program `program`, submitted by
    /// `submitter`, without asking a worker or the chain: from the keys kept and what the last
    /// measurement of a job of the program found its ELF to be.
    pub(crate) fn standing(&self, program: B256, submitter: Address, now: Instant) -> Standing {
        let elf = self.budget.elfs.get(&program).map(|(elf, _)| *elf);
        let set_up = match elf {
            // Its key is known: the measurement runs, and finds whether the key is the program's.
            Some(elf) => self.vkeys.peek(&elf).is_some(),
            // No job of it was measured in this run: set up if an ELF derived here (in an earlier
            // run) has this id as its key. Its measurement then finds whether the registry still
            // names that ELF.
            None => self.vkeys.derives(&program),
        };
        if set_up {
            return Standing::Runs;
        }
        if let Some((wait, why)) = elf
            .and_then(|elf| self.budget.elf_verdict(&elf, now))
            .or_else(|| self.budget.program_held(&program, now))
            .or_else(|| self.budget.submitter_held(submitter, now))
        {
            return Standing::Refused { wait, why };
        }
        Standing::Waits(if self.budget.out_of_starts(submitter, now).is_some() {
            SUBMITTER_BUSY
        } else {
            WAITS_ITS_TURN
        })
    }

    /// Whether `asker` may start a derivation of `submitter`'s ELF `elf` now ([`Budget::admit`]).
    pub(crate) fn begin(
        &mut self,
        asker: Asker,
        submitter: Address,
        elf: B256,
        now: Instant,
    ) -> Result<(), Refusal> {
        self.budget.admit(asker, submitter, elf, now)
    }

    /// The derivation [`Self::begin`] admitted ended as `end`: a key is kept. Returns what to
    /// write to disk, if anything.
    pub(crate) fn end(
        &mut self,
        submitter: Address,
        elf: B256,
        end: Derived,
        now: Instant,
    ) -> Option<KeysToWrite> {
        self.budget.finish(submitter, elf, end, now);
        let Derived::Vkey(vkey) = end else {
            return None;
        };
        self.vkeys.insert(elf, vkey);
        let store = self.store.as_mut().filter(|s| s.writable)?;
        if store.unread_since.is_some() {
            // It may hold keys this run does not have: kept in memory until it can be read.
            store.unsaved = true;
            return None;
        }
        Some(KeysToWrite {
            path: store.path.clone(),
            build: store.build.clone(),
            keys: self.vkeys.in_order(),
            taken: next_save(),
        })
    }
}

static BINDER: LazyLock<Mutex<Binder>> = LazyLock::new(|| Mutex::new(Binder::new(VKEY_ENTRIES)));

fn binder() -> MutexGuard<'static, Binder> {
    BINDER.lock().unwrap_or_else(|e| e.into_inner())
}

/// The SP1 workers a key is derived and proven by here, as they named themselves at their
/// handshake (SDK circuit version and worker version of every SP1 proving slot; the measure
/// workers run the first one's binary). `None` while no slot has completed one.
fn worker_build(pool: &WorkerPool) -> Option<String> {
    let mut builds: Vec<String> = pool
        .worker_builds(BACKEND_SP1)
        .into_iter()
        .filter_map(|(_, build)| build)
        .map(|(sdk, worker)| format!("{sdk} / {worker}"))
        .collect();
    builds.sort();
    builds.dedup();
    (!builds.is_empty()).then(|| builds.join(", "))
}

/// Reads the keys' file once, as soon as the SP1 workers' build is known; and again, every
/// [`READ_RETRY`], while it could not be read.
async fn attach_store() {
    let again = {
        let mut b = binder();
        let now = Instant::now();
        let due = b.reread_due(now);
        match b.store.as_mut() {
            Some(store) if due => {
                // One read at a time: the next caller finds it not due.
                store.unread_since = Some(now);
                Some((store.path.clone(), store.build.clone()))
            }
            Some(_) => return,
            None => None,
        }
    };
    // The read is a file of up to 2 MiB: off the async runtime, and not under the lock.
    if let Some((path, build)) = again {
        let _ = tokio::task::spawn_blocking(move || {
            let loaded = read_file(&path, &build);
            let save = binder().reread(loaded, Instant::now());
            if let Some(keys) = save {
                keys.write_or_say();
            }
        })
        .await;
        return;
    }
    let Some(build) = zkminer_prover::engine::worker_pool().and_then(worker_build) else {
        return;
    };
    let path = zkminer_config::ZkMinerConfig::default_dir().join(FILE_NAME);
    let writable = !super::watch_only();
    let _ = tokio::task::spawn_blocking(move || {
        let loaded = read_file(&path, &build);
        let mut b = binder();
        if b.store.is_none() {
            b.attach(path, build, writable, loaded, Instant::now());
        }
    })
    .await;
}

/// Reads the keys' file, if the SP1 workers' build is known and it has not been read (or could
/// not be, [`READ_RETRY`] ago): before the brain's [`standing`], which answers from the keys in
/// memory.
pub(crate) async fn ready() {
    attach_store().await;
}

/// The verifying-key hash of the SP1 ELF whose keccak is `elf`, if this host derived it: from
/// memory or the file, never by a derivation.
pub(crate) async fn known(elf: B256) -> Option<B256> {
    attach_store().await;
    binder().vkey(&elf)
}

/// What the brain does, this pass, with an unmeasured SP1 job it would claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Standing {
    /// Its program is set up here, as far as is known: its measurement is asked for like any
    /// other job's, and runs.
    Runs,
    /// Its program is not set up: it waits in line, for the reason given, and no measurement is
    /// asked for unless it is given the turn ([`line_pass`]).
    Waits(&'static str),
    /// Its program's ELF, or its submitter, is under a verdict: set aside for `wait`.
    Refused { wait: Duration, why: &'static str },
}

/// [`Binder::standing`] of the miner's own keys and line. Asks no worker and nothing of the
/// chain: the candidate loop calls it for every unmeasured SP1 job.
pub(crate) fn standing(program: B256, submitter: Address) -> Standing {
    binder().standing(program, submitter, Instant::now())
}

/// The brain's pass over the jobs it found waiting for a set-up ([`Standing::Waits`]), in the
/// order it would claim them: the job whose turn it is, if a set-up may start now
/// ([`Budget::pass`]). The brain asks for that job's measurement and for no other waiting job's.
/// Says at WARN, once per spell, when jobs have waited [`STALL_WARN_AFTER`] with no set-up
/// running to an answer.
pub(crate) fn line_pass(waiting: &[Waiting]) -> Option<B256> {
    // Not while every SP1 measure worker is busy or being set up: a turn given then is one its
    // job cannot take.
    let worker_free = waiting.is_empty()
        || zkminer_prover::engine::worker_pool()
            .is_some_and(|p| p.has_idle_or_revivable_worker(BACKEND_SP1));
    let (turn, stalled) = binder().budget.pass(waiting, worker_free, Instant::now());
    if let Some(stalled) = stalled {
        tracing::warn!("{}", stall_warning(&stalled));
    }
    turn
}

/// What is said of jobs that wait for a set-up none of which runs: how long, why, and what to do.
fn stall_warning(stalled: &Stalled) -> String {
    let (why, remedy) = match stalled.why {
        Some(NotRun::Memory) => (
            "the last one started was refused host memory (a set-up is charged what an SP1 \
             measurement may use, and that was not free even with idle provers recycled)",
            "Free memory or stop other programs; ZKMINER_SP1_MEASURE_PEAK_BYTES lowers the \
             charge, and with it the largest SP1 guest this miner measures",
        ),
        Some(NotRun::Preempted) => (
            "the last one started gave way to a claimed proof that needed its memory",
            "It runs once a proof leaves it the room; more host memory, or a lower \
             ZKMINER_SP1_MEASURE_PEAK_BYTES (which also lowers the largest SP1 guest this miner \
             measures), lets both run",
        ),
        Some(NotRun::Stopping) => ("the miner is stopping", "Nothing to do"),
        Some(NotRun::Busy) | None => (
            "every SP1 measure worker was busy or being set up (jobs of programs already set up \
             are measured first)",
            "ZKMINER_SP1_MEASURE_WORKERS (default 2, 1 on macOS) adds workers on a host with \
             cores and memory to spare",
        ),
    };
    format!(
        "{} SP1 job(s) wait for their program to be set up (its ELF's verifying key derived, \
         once per program), and no set-up has run for {} min: {why}. Until a program is set up \
         none of its jobs is measured or claimed. {remedy}.",
        stalled.jobs,
        stalled.waited.as_secs() / 60
    )
}

/// The brain started the measurement of `job` for its turn ([`Budget::turn_started`]).
pub(crate) fn turn_started(job: B256) {
    binder().budget.turn_started(job, Instant::now());
}

/// Whether the line has waited [`SET_UP_OVERDUE`] with no set-up running: the turn's measurement
/// then competes for a worker as one more submitter (`measure_share::Reach::SetsUpOverdue`).
pub(crate) fn line_overdue() -> bool {
    binder().budget.overdue(Instant::now())
}

/// The measurement the brain started for `job`'s turn has ended ([`Budget::turn_over`]).
pub(crate) fn turn_over(job: B256) {
    binder().budget.turn_over(job, Instant::now());
}

/// The one SP1 set-up slot, for the witness path's own set-up of the ELF `elf` (`witness::runtime`,
/// `derive_sp1_vkey`, which keeps its own budget per caller): one set-up at a time across both
/// paths, so the other SP1 measure worker keeps measuring. `None` while a set-up runs; given back
/// when the [`SetUpSlot`] is dropped.
pub(crate) fn take_set_up_slot(elf: B256) -> Option<SetUpSlot> {
    binder()
        .budget
        .take_external(elf)
        .then_some(SetUpSlot { elf })
}

/// The set-up slot [`take_set_up_slot`] gave out.
pub(crate) struct SetUpSlot {
    elf: B256,
}

impl Drop for SetUpSlot {
    fn drop(&mut self) {
        binder().budget.release_external(self.elf, Instant::now());
    }
}

/// What is known of whether an SP1 ELF is a job's program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Binding {
    /// The ELF's verifying-key hash is the `programId`.
    Bound,
    /// It is this other hash: the ELF is not the job's program.
    Mismatch(B256),
    /// Not derived, and not derived now.
    Deferred(Refusal),
}

impl Binding {
    fn of(vkey: B256, program_id: B256) -> Self {
        if vkey == program_id {
            Binding::Bound
        } else {
            Binding::Mismatch(vkey)
        }
    }
}

/// One derivation on an SP1 measure worker, and what its request cost the measure pool beyond its
/// own time. Nothing here waits for a worker: one that is busy, has no memory or is preempted by a
/// claimed proof is [`Derived::NotRun`], and the job stays in line.
fn derive(pool: &WorkerPool, elf: &[u8]) -> (Derived, MeasureCost) {
    let stopping =
        || pool.is_closing() || super::SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst);
    if stopping() {
        return (Derived::NotRun(NotRun::Stopping), MeasureCost::default());
    }
    // What the worker would refuse from the program headers before anything else is refused here:
    // sent, it ended a measure worker (one request each) and had it set up again for nothing.
    if let Some(why) = refused_from_headers(elf) {
        tracing::warn!("SP1 program set-up: the ELF is refused from its program headers: {why}");
        return (Derived::Refused, MeasureCost::default());
    }
    let _ = zkminer_prover::dispatcher::take_measure_cost();
    let derived = pool.derive_program_id(BACKEND_SP1, elf, Some(DERIVE_TIMEOUT));
    let cost = zkminer_prover::dispatcher::take_measure_cost();
    let end = match derived {
        Ok(d) => {
            tracing::info!(
                "SP1 program set-up: the ELF's verifying key was derived in {:.0}s",
                d.duration_secs
            );
            Derived::Vkey(B256::from(d.program_id))
        }
        Err(e) => {
            let end = failed_derivation(&e, cost.workers_used > 0, stopping());
            let why = zkminer_chain::programs::sanitize_log(&format!("{e:#}"));
            match end {
                Derived::Refused => {
                    tracing::warn!("SP1 program set-up: SP1 refused the ELF: {why}")
                }
                Derived::Failed => tracing::warn!("SP1 program set-up failed: {why}"),
                _ => tracing::debug!("SP1 program set-up did not run now: {why}"),
            }
            end
        }
    };
    (end, cost)
}

/// What a derivation that ended in the error `e` counts as. `reached_worker`: its request was sent
/// to a measure worker, which read the ELF.
///
/// SP1's refusal of the bytes is the ELF's verdict at once. A death or the wall clock, and any
/// other answer from a worker the ELF was sent to (an error of another kind than SP1's refusal, an
/// answer to something it was not asked), count against the ELF as failures: the derivation is a
/// function of the bytes alone, and a worker the ELF took over can answer anything. Counted as
/// not run, a worker an ELF took over could have it set up again, on a fresh worker, every 20 s.
/// What never reached a worker (none free, no memory, the worker gone before the request), a
/// claimed proof that took the memory, and the miner stopping are this host's: not run.
pub(crate) fn failed_derivation(
    e: &anyhow::Error,
    reached_worker: bool,
    stopping: bool,
) -> Derived {
    use zkminer_prover_protocol::types as t;
    if e.downcast_ref::<t::ProgramIdRefused>().is_some() {
        return Derived::Refused;
    }
    if stopping {
        return Derived::NotRun(NotRun::Stopping);
    }
    if e.downcast_ref::<t::MeasureWallClockTimeout>().is_some()
        || e.downcast_ref::<t::MeasureWorkerDied>().is_some()
    {
        return Derived::Failed;
    }
    let hosts = e.downcast_ref::<t::MeasurePreempted>().is_some()
        || e.downcast_ref::<t::HostMemoryShortage>().is_some()
        || e.downcast_ref::<t::MeasureSlotsBusy>().is_some()
        || e.downcast_ref::<t::MeasureWorkerGone>().is_some();
    if reached_worker && !hosts {
        return Derived::Failed;
    }
    Derived::NotRun(not_run_reason(e))
}

/// The most an SP1 ELF's loadable segments may span in memory: the SP1 worker's limit
/// (`SP1_MAX_LOADABLE_BYTES` in `zkminer-prove-sp1`), which it applies to every `ProgramId` and
/// `Execute` before it builds or runs anything.
const SP1_MAX_LOADABLE_BYTES: u64 = 1 << 30;

/// Why the SP1 worker refuses `elf` from its program headers alone (`refuse_oversized_elf` there,
/// in the same words), if it does: headers it cannot read, or loadable segments past
/// [`SP1_MAX_LOADABLE_BYTES`]. The worker reads nothing else of such an ELF, so it is refused here
/// without one: a measure worker answers one request and is then set up again (minutes of CPU),
/// and an ELF of a few hundred bytes made it do that for nothing. A test holds this to the
/// worker's own code.
fn refused_from_headers(elf: &[u8]) -> Option<String> {
    let Some(total) = elf_loadable_bytes(elf) else {
        return Some("invalid ELF: its program headers cannot be read".to_string());
    };
    (total > SP1_MAX_LOADABLE_BYTES).then(|| {
        format!(
            "invalid ELF: its loadable segments span {total} bytes in memory, over the {} byte limit",
            SP1_MAX_LOADABLE_BYTES
        )
    })
}

/// The sum of `p_memsz` over the `PT_LOAD` program headers of a little-endian ELF32 or ELF64, or
/// `None` if the header or a program header lies outside `elf`, or the sum overflows. The SP1
/// worker's function of the same name, line for line.
fn elf_loadable_bytes(elf: &[u8]) -> Option<u64> {
    const PT_LOAD: u64 = 1;
    let u16_at = |o: usize| -> Option<u64> {
        Some(u16::from_le_bytes(elf.get(o..o.checked_add(2)?)?.try_into().ok()?) as u64)
    };
    let u32_at = |o: usize| -> Option<u64> {
        Some(u32::from_le_bytes(elf.get(o..o.checked_add(4)?)?.try_into().ok()?) as u64)
    };
    let u64_at = |o: usize| -> Option<u64> {
        Some(u64::from_le_bytes(
            elf.get(o..o.checked_add(8)?)?.try_into().ok()?,
        ))
    };
    if elf.get(0..4)? != b"\x7fELF" || *elf.get(5)? != 1 {
        return None; // not an ELF, or not little-endian
    }
    // (e_phoff, e_phentsize, e_phnum) and, in a program header, (p_type, p_memsz), per class.
    let (phoff, phentsize, phnum, memsz_at, wide) = match *elf.get(4)? {
        1 => (u32_at(0x1C)?, u16_at(0x2A)?, u16_at(0x2C)?, 0x14, false),
        2 => (u64_at(0x20)?, u16_at(0x36)?, u16_at(0x38)?, 0x28, true),
        _ => return None,
    };
    let min_entry = if wide { 0x38 } else { 0x20 };
    if phentsize < min_entry {
        return None;
    }
    let mut total: u64 = 0;
    for i in 0..phnum {
        let at = usize::try_from(phoff.checked_add(i.checked_mul(phentsize)?)?).ok()?;
        if u32_at(at)? != PT_LOAD {
            continue;
        }
        let memsz_off = at.checked_add(memsz_at)?;
        let memsz = if wide {
            u64_at(memsz_off)?
        } else {
            u32_at(memsz_off)?
        };
        total = total.checked_add(memsz)?;
    }
    Some(total)
}

/// Why a derivation that ended in the error `e`, which is not the ELF's, did not run.
fn not_run_reason(e: &anyhow::Error) -> NotRun {
    use zkminer_prover_protocol::types as t;
    if e.downcast_ref::<t::HostMemoryShortage>().is_some() {
        NotRun::Memory
    } else if e.downcast_ref::<t::MeasurePreempted>().is_some() {
        NotRun::Preempted
    } else {
        // No worker free, or its worker could not be started or set up.
        NotRun::Busy
    }
}

/// Ends an admitted derivation however its thread ends, so a panic there cannot hold the one slot
/// for good.
struct Admitted {
    submitter: Address,
    elf: B256,
    end: Derived,
}

impl Drop for Admitted {
    fn drop(&mut self) {
        let save = binder().end(self.submitter, self.elf, self.end, Instant::now());
        if let Some(keys) = save {
            keys.write_or_say();
        }
    }
}

/// Whether the SP1 ELF `elf` (keccak `elf_keccak`) is the program `program_id`, deriving its key
/// on a measure worker if this host has not yet and it is `asker`'s turn ([`Budget::admit`]). What
/// a derivation cost the measure pool beyond its own time is added to `spent`, for its submitter's
/// share of the measure workers.
pub(crate) async fn bind(
    program_id: B256,
    submitter: Address,
    elf_keccak: B256,
    elf: Arc<Vec<u8>>,
    asker: Asker,
    spent: &super::measure_share::Spent,
) -> Binding {
    attach_store().await;
    if let Some(vkey) = binder().vkey_of(program_id, &elf_keccak, Instant::now()) {
        return Binding::of(vkey, program_id);
    }
    // Only on a dedicated measure worker: derived on a prove worker, a timeout would kill that
    // worker and its GPU server.
    let Some(pool) = zkminer_prover::engine::worker_pool()
        .filter(|p| p.measure_worker_count(BACKEND_SP1).is_some_and(|n| n > 0))
    else {
        return Binding::Deferred(Refusal::Later {
            wait: Duration::from_secs(60),
            why: "no SP1 measure worker to set its program up on",
        });
    };
    if let Err(refusal) = binder().begin(asker, submitter, elf_keccak, Instant::now()) {
        return Binding::Deferred(refusal);
    }
    tracing::info!(
        "SP1 program {}: setting it up once before its first job is measured or claimed (its \
         ELF's verifying key is derived on a measure worker; minutes for a large guest)",
        super::short_id(program_id)
    );
    // Everything after the admission runs on the blocking thread, its end recorded there: a caller
    // that drops this future leaves a derivation running, which keeps its place until it is over.
    let (derived, cost) = tokio::task::spawn_blocking(move || {
        let mut admitted = Admitted {
            submitter,
            elf: elf_keccak,
            end: Derived::NotRun(NotRun::Busy),
        };
        let (end, cost) = derive(pool, &elf);
        // Before `admitted` ends it: the worker's preparation is not the ELF's set-up time.
        binder().budget.note_prep(elf_keccak, cost.set_up_inside);
        admitted.end = end;
        (end, cost)
    })
    .await
    .unwrap_or((Derived::NotRun(NotRun::Busy), Default::default()));
    spent.add(cost);
    match derived {
        Derived::Vkey(vkey) => Binding::of(vkey, program_id),
        Derived::Refused => Binding::Deferred(Refusal::Verdict {
            wait: VERDICT_RECHECK,
            why: ELF_VERDICT,
        }),
        // Its job is passed over for a minute, so that others in line go first; a second failure
        // is the ELF's verdict.
        Derived::Failed => Binding::Deferred(Refusal::Later {
            wait: Duration::from_secs(60),
            why: "its SP1 program's set-up ran out of time or lost its worker",
        }),
        Derived::NotRun(_) => Binding::Deferred(match asker {
            Asker::Job { .. } => Refusal::InLine { why: COULD_NOT_RUN },
            Asker::Aside => Refusal::Later {
                wait: RETRY,
                why: COULD_NOT_RUN,
            },
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn elf(n: u8) -> B256 {
        B256::repeat_byte(n)
    }

    fn who(n: u8) -> Address {
        Address::repeat_byte(n)
    }

    fn attach(b: &mut Binder, path: &Path, build: &str, writable: bool) {
        b.attach(
            path.to_path_buf(),
            build.into(),
            writable,
            read_file(path, build),
            Instant::now(),
        );
    }

    /// The job `n` of submitter `n`, waiting for the set-up of program `n` (whose ELF is
    /// `elf(n)`).
    fn waiting(n: u8) -> Waiting {
        Waiting {
            job: B256::repeat_byte(n),
            program: B256::repeat_byte(n),
            submitter: who(n),
        }
    }

    /// The job `n`, coming for its turn.
    fn turn(n: u8) -> Asker {
        Asker::Job {
            id: B256::repeat_byte(n),
            turn: true,
        }
    }

    fn in_line(r: Result<(), Refusal>) -> bool {
        matches!(r, Err(Refusal::InLine { .. }))
    }

    fn later(r: Result<(), Refusal>) -> bool {
        matches!(r, Err(Refusal::Later { .. }))
    }

    fn verdict(r: Result<(), Refusal>) -> bool {
        matches!(r, Err(Refusal::Verdict { .. }))
    }

    /// One pass of the brain over `line` with a measure worker free: the job given the turn.
    fn pass(g: &mut Budget, line: &[Waiting], now: Instant) -> Option<B256> {
        g.pass(line, true, now).0
    }

    /// A key that is not the job's program id is a mismatch, whoever asks and however often, and
    /// is derived once: the second job of the ELF needs no derivation.
    #[test]
    fn a_derived_key_decides_every_job_of_its_elf_without_another_derivation() {
        let now = Instant::now();
        let (a, b) = (who(1), who(2));
        let (program, other) = (B256::repeat_byte(0xAA), B256::repeat_byte(0xBB));
        let mut binder = Binder::new(8);
        assert_eq!(binder.vkey(&elf(1)), None, "nothing is known before");
        binder.begin(Asker::Aside, a, elf(1), now).unwrap();
        assert!(binder.end(a, elf(1), Derived::Vkey(other), now).is_none());
        let vkey = binder.vkey(&elf(1)).expect("kept");
        assert_eq!(Binding::of(vkey, program), Binding::Mismatch(other));
        assert_eq!(Binding::of(vkey, other), Binding::Bound);
        // The slot is free again, and the answer did not cost the submitter a failure.
        binder.begin(Asker::Aside, b, elf(2), now).unwrap();
    }

    /// Thirty jobs of thirty addresses wait for a set-up, and a job the brain would claim before
    /// any of them comes last. The next set-up is its program's: the turn goes by the brain's
    /// order, each pass, not by who asked first, and nobody keeps a place by asking.
    #[test]
    fn the_turn_goes_to_the_job_the_brain_would_claim_first_not_to_the_first_to_ask() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let mut g = Budget::default();
        let crowd: Vec<Waiting> = (1..=30).map(waiting).collect();
        // The brain lists the thirty by price; the first is given the turn and comes for it.
        assert_eq!(pass(&mut g, &crowd, at(0)), Some(crowd[0].job));
        g.admit(turn(1), who(1), elf(1), at(1)).unwrap();
        // While its set-up runs nobody is given the turn, whoever is listed and however often.
        let honest = waiting(99);
        let mut line = vec![honest];
        line.extend_from_slice(&crowd[1..]);
        for pass_no in 0..120 {
            assert_eq!(pass(&mut g, &line, at(2 + 5 * pass_no)), None);
        }
        // It ends: the turn is the late job's, which the brain lists first.
        g.finish(who(1), elf(1), Derived::Vkey(B256::ZERO), at(600));
        assert_eq!(g.turn, Some(honest.job), "woken as the set-up ends");
        assert_eq!(pass(&mut g, &line, at(601)), Some(honest.job));
        // One of the thirty that asks all the same waits, and takes nobody's turn.
        assert!(in_line(g.admit(turn(2), who(2), elf(2), at(602))));
        assert_eq!(g.turn, Some(honest.job));
        g.admit(turn(99), who(99), elf(99), at(603)).unwrap();
        g.finish(who(99), elf(99), Derived::Vkey(B256::ZERO), at(700));
        // Then the thirty, in the brain's order.
        assert_eq!(pass(&mut g, &crowd[1..], at(701)), Some(crowd[1].job));
    }

    /// Only the job whose turn it is starts a set-up, and only by a measurement the brain started
    /// for the turn: one started as an ordinary measurement (its program's registry entry named
    /// another ELF since) joins the line, and a caller outside the line never goes ahead of it.
    #[test]
    fn only_the_turn_starts_a_set_up() {
        let now = Instant::now();
        let mut g = Budget::default();
        let line = [waiting(1), waiting(2)];
        // Nobody has the turn before the brain's pass.
        assert!(in_line(g.admit(turn(1), who(1), elf(1), now)));
        assert_eq!(pass(&mut g, &line, now), Some(line[0].job));
        // Not the turn's job, and not a measurement started for the turn.
        assert!(in_line(g.admit(turn(2), who(2), elf(2), now)));
        let ordinary = Asker::Job {
            id: line[0].job,
            turn: false,
        };
        assert!(in_line(g.admit(ordinary, who(1), elf(1), now)));
        // That one came with the turn and did not use it: the next pass gives it again.
        assert_eq!(g.turn, None);
        assert!(in_line(g.admit(turn(1), who(1), elf(1), now)));
        assert_eq!(pass(&mut g, &line, now), Some(line[0].job));
        // A caller outside the line waits while jobs are in it, and is told when to ask again.
        assert!(later(g.admit(Asker::Aside, who(7), elf(7), now)));
        g.admit(turn(1), who(1), elf(1), now).unwrap();
        assert!(later(g.admit(Asker::Aside, who(7), elf(7), now)));
        g.finish(who(1), elf(1), Derived::Vkey(B256::ZERO), now);
        assert!(later(g.admit(Asker::Aside, who(7), elf(7), now)));
        // With nobody in line (the brain's list is empty, or it stopped listing) it goes.
        assert_eq!(pass(&mut g, &[], now), None);
        g.admit(Asker::Aside, who(7), elf(7), now).unwrap();
        g.finish(who(7), elf(7), Derived::Vkey(B256::ZERO), now);
        assert_eq!(pass(&mut g, &line[1..], now), Some(line[1].job));
        g.admit(
            Asker::Aside,
            who(8),
            elf(8),
            now + LINE_FRESH + Duration::from_secs(1),
        )
        .unwrap();
    }

    /// A few set-ups per submitter per window (a start that never ran is given back), and an ELF
    /// that failed twice is the ELF's verdict without a third try.
    #[test]
    fn derivations_are_bounded_per_submitter_and_failures_are_remembered() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let (a, b) = (who(1), who(2));
        let job = |n: u8, submitter: Address| Waiting {
            job: B256::repeat_byte(n),
            program: B256::repeat_byte(n),
            submitter,
        };
        let mut g = Budget::default();
        // A's jobs are priced above B's.
        let mut line: Vec<Waiting> = (10..14).map(|n| job(n, a)).collect();
        line.push(job(20, b));
        for n in 0..DERIVATIONS_PER_SUBMITTER {
            // A job whose program is set up is no longer listed as waiting.
            assert_eq!(pass(&mut g, &line[n..], at(0)), Some(line[n].job));
            g.admit(turn(10 + n as u8), a, elf(10 + n as u8), at(0))
                .unwrap();
            g.finish(a, elf(10 + n as u8), Derived::Vkey(B256::ZERO), at(0));
        }
        // A's budget for the window is spent: its fourth job waits, and B's is next.
        assert_eq!(pass(&mut g, &line[3..], at(1)), Some(line[4].job));
        g.admit(turn(20), b, elf(20), at(1)).unwrap();
        // Never ran (preempted, no worker): the budget gets it back, and nothing starts for a
        // moment, for B or anyone.
        g.finish(b, elf(20), Derived::NotRun(NotRun::Preempted), at(2));
        assert!(g.starts[&b].is_empty());
        assert_eq!(pass(&mut g, &line[3..], at(3)), None);
        let resumed = at(3) + RETRY;
        assert_eq!(pass(&mut g, &line[3..], resumed), Some(line[4].job));
        g.admit(turn(20), b, elf(20), resumed).unwrap();
        g.finish(b, elf(20), Derived::Failed, resumed);
        // The window passes: A's fourth job has its turn.
        let later_on = at(10) + WINDOW;
        assert_eq!(pass(&mut g, &line[3..4], later_on), Some(line[3].job));
        g.admit(turn(13), a, elf(20), later_on).unwrap();
        // One failure is tried again (by another submitter here); the second is the verdict.
        g.finish(a, elf(20), Derived::Failed, later_on);
        assert!(verdict(g.admit(turn(13), a, elf(20), later_on)));
        assert!(verdict(g.admit(Asker::Aside, who(9), elf(20), later_on)));
        // The verdict lapses.
        let healed = later_on + FAILURE_TTL + Duration::from_secs(1);
        g.pass(&[], true, healed);
        g.admit(Asker::Aside, who(9), elf(20), healed).unwrap();
    }

    /// A submitter whose ELFs keep failing gets no more derivations in the window, and an ELF SP1
    /// refuses is not derived again.
    #[test]
    fn a_failing_submitter_and_a_refused_elf_are_not_derived_again() {
        let now = Instant::now();
        let (a, b) = (who(1), who(2));
        let mut g = Budget::default();
        for n in 0..SUBMITTER_FAILURES as u8 {
            g.admit(Asker::Aside, a, elf(n), now).unwrap();
            g.finish(a, elf(n), Derived::Failed, now);
        }
        assert!(
            verdict(g.admit(Asker::Aside, a, elf(50), now)),
            "a fresh ELF of A's"
        );
        // Another submitter is not held to A's failures.
        g.admit(Asker::Aside, b, elf(50), now).unwrap();
        g.finish(b, elf(50), Derived::Refused, now);
        assert!(verdict(g.admit(Asker::Aside, b, elf(50), now)));
        assert!(
            g.submitter_failures.get(&b).is_none_or(|f| f.is_empty()),
            "a refusal is the ELF's, not held against its submitter's other ELFs"
        );
        // A held submitter's job is not given the turn.
        let held = Waiting {
            job: B256::repeat_byte(60),
            program: B256::repeat_byte(60),
            submitter: a,
        };
        assert_eq!(pass(&mut g, &[held, waiting(3)], now), Some(waiting(3).job));
        // A's hold lapses with the window.
        g.pass(&[], true, now);
        g.admit(
            Asker::Aside,
            a,
            elf(51),
            now + WINDOW + Duration::from_secs(1),
        )
        .unwrap();
    }

    /// Two derivations of one ELF that ran out of time or lost their worker set it aside for an
    /// hour the first time, not a day: both may be the host's (a machine that slept through the
    /// time limit, a worker killed for memory, every core proving). Then it is set up again, and
    /// failing twice more is the ELF's, for a day. A day with no failure and it starts over. SP1's
    /// own refusal of the bytes is a day at once.
    #[test]
    fn a_first_failure_verdict_lasts_an_hour_and_a_second_a_day() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        // Each failure from another submitter, so no submitter is held for them.
        let fail = |g: &mut Budget, n: u8, e: B256, now: Instant| {
            g.admit(Asker::Aside, who(n), e, now).unwrap();
            g.finish(who(n), e, Derived::Failed, now);
        };
        let mut g = Budget::default();
        fail(&mut g, 1, elf(1), at(0));
        // One failure: tried again.
        g.admit(Asker::Aside, who(2), elf(1), at(60)).unwrap();
        g.finish(who(2), elf(1), Derived::Failed, at(960));
        match g.admit(Asker::Aside, who(3), elf(1), at(961)) {
            Err(Refusal::Verdict { wait, why }) => {
                assert_eq!(why, ELF_VERDICT);
                assert!(wait <= FIRST_FAILURE_VERDICT, "{wait:?}");
            }
            other => panic!("{other:?}"),
        }
        let first = 960 + FIRST_FAILURE_VERDICT.as_secs();
        assert!(verdict(g.admit(
            Asker::Aside,
            who(3),
            elf(1),
            at(first - 1)
        )));
        // An hour on it is set up again, and fails twice more: a day.
        fail(&mut g, 4, elf(1), at(first));
        fail(&mut g, 5, elf(1), at(first + 900));
        let second = first + 900;
        assert!(verdict(g.admit(
            Asker::Aside,
            who(6),
            elf(1),
            at(second + 23 * 3600)
        )));
        // A day on: again, and a day with no failure starts over at an hour.
        let later = second + FAILURE_TTL.as_secs();
        fail(&mut g, 6, elf(1), at(later));
        fail(&mut g, 7, elf(1), at(later + 60));
        assert!(verdict(g.admit(
            Asker::Aside,
            who(8),
            elf(1),
            at(later + 61)
        )));
        let short = later + 60 + FIRST_FAILURE_VERDICT.as_secs();
        g.admit(Asker::Aside, who(8), elf(1), at(short)).unwrap();
        g.finish(who(8), elf(1), Derived::Vkey(B256::ZERO), at(short));
        assert!(!g.failures.contains_key(&elf(1)), "an answer clears it");
        // SP1 refused the bytes: a day at once.
        g.admit(Asker::Aside, who(9), elf(2), at(0)).unwrap();
        g.finish(who(9), elf(2), Derived::Refused, at(0));
        assert!(verdict(g.admit(
            Asker::Aside,
            who(9),
            elf(2),
            at(23 * 3600)
        )));
        g.admit(Asker::Aside, who(9), elf(2), at(FAILURE_TTL.as_secs()))
            .unwrap();
    }

    /// A job that is given the turn and does not come for it (its ELF could not be fetched) is
    /// passed over for a while, so the next in line is set up; one whose measurement was never
    /// started keeps the turn.
    #[test]
    fn a_job_that_does_not_come_for_its_turn_is_passed_over() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let mut g = Budget::default();
        let line = [waiting(1), waiting(2)];
        // Not started (no measure worker was left for it): the turn is given again.
        assert_eq!(pass(&mut g, &line, at(0)), Some(line[0].job));
        assert_eq!(pass(&mut g, &line, at(5)), Some(line[0].job));
        // Started, and ended before it asked for the set-up.
        g.turn_over(line[0].job, at(6));
        assert_eq!(pass(&mut g, &line, at(10)), Some(line[1].job));
        // The other job's ending does not take this one's turn away.
        g.turn_over(line[0].job, at(11));
        assert_eq!(g.turn, Some(line[1].job));
        g.admit(turn(2), who(2), elf(2), at(12)).unwrap();
        // A job that came for its turn is not passed over afterwards.
        g.turn_over(line[1].job, at(13));
        g.finish(who(2), elf(2), Derived::NotRun(NotRun::Busy), at(13));
        let rested = at(6) + MISSED_TURN_REST;
        assert_eq!(pass(&mut g, &line, rested), Some(line[0].job));
        // No worker free: no turn is given, to anyone, and the job that has it keeps it: the
        // measurement started for it still sets its program up.
        assert_eq!(g.pass(&line, false, rested).0, None);
        g.admit(turn(1), who(1), elf(1), rested).unwrap();
    }

    /// Jobs that wait for a set-up while none runs to an answer are reported once per spell,
    /// after five minutes, with why the last one started did not run. A set-up that is running
    /// is not such a spell, and one that answers ends it.
    #[test]
    fn a_line_that_does_not_move_is_reported_once_per_spell() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let mut g = Budget::default();
        let line = [waiting(1), waiting(2)];
        let mut said = Vec::new();
        // Every 20 s the job with the turn asks, and host memory refuses its set-up.
        for n in 0..40u64 {
            let now = at(n * 20);
            let (turn_job, stalled) = g.pass(&line, true, now);
            said.extend(stalled.map(|s| (n * 20, s)));
            if turn_job.is_some() {
                g.admit(turn(1), who(1), elf(1), now).unwrap();
                g.finish(who(1), elf(1), Derived::NotRun(NotRun::Memory), now);
            }
        }
        assert_eq!(said.len(), 1, "once per spell: {said:?}");
        let (when, stalled) = said[0];
        assert_eq!(when, STALL_WARN_AFTER.as_secs());
        assert_eq!(
            stalled,
            Stalled {
                waited: STALL_WARN_AFTER,
                jobs: 2,
                why: Some(NotRun::Memory),
            }
        );
        let text = stall_warning(&stalled);
        assert!(
            text.contains("2 SP1 job(s)")
                && text.contains("5 min")
                && text.contains("host memory")
                && text.contains("ZKMINER_SP1_MEASURE_PEAK_BYTES"),
            "{text}"
        );
        // A set-up that runs for ten minutes is no spell, whoever waits behind it; its answer
        // ends the one before.
        let now = at(1000);
        assert_eq!(g.pass(&line, true, now).0, Some(line[0].job));
        g.admit(turn(1), who(1), elf(1), now).unwrap();
        for n in 0..120u64 {
            assert_eq!(g.pass(&line[1..], true, at(1000 + n * 5)).1, None);
        }
        g.finish(who(1), elf(1), Derived::Vkey(B256::ZERO), at(1600));
        assert_eq!(g.pass(&line[1..], true, at(1601)).1, None);
        // Workers never free (jobs of programs already set up take them): said again, after
        // another five minutes, with that reason.
        let mut said = Vec::new();
        for n in 0..100u64 {
            said.extend(g.pass(&line[1..], false, at(1601 + n * 5)).1);
        }
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].why, None);
        assert!(stall_warning(&said[0]).contains("ZKMINER_SP1_MEASURE_WORKERS"));
        // Nobody waits any more: the spell is over, and a new one starts from nothing.
        assert_eq!(g.pass(&[], false, at(3000)).1, None);
        assert_eq!(g.pass(&line[1..], false, at(3001)).1, None);
    }

    /// What the brain is told of an unmeasured SP1 job without a worker or the chain: its program
    /// is set up (an ELF kept here has its id as key, or the ELF its last measurement fetched has
    /// a key), it waits, or it is refused.
    #[test]
    fn a_jobs_standing_is_read_from_the_keys_and_its_programs_last_elf() {
        let now = Instant::now();
        let (a, program) = (who(1), B256::repeat_byte(0xA1));
        let mut b = Binder::new(8);
        // Nothing known: it waits.
        assert_eq!(b.standing(program, a, now), Standing::Waits(WAITS_ITS_TURN));
        // Its turn: the measurement fetches the ELF, and derives its key.
        assert_eq!(b.vkey_of(program, &elf(1), now), None);
        assert_eq!(b.standing(program, a, now), Standing::Waits(WAITS_ITS_TURN));
        b.budget.pass(
            &[Waiting {
                job: elf(0x10),
                program,
                submitter: a,
            }],
            true,
            now,
        );
        let asker = Asker::Job {
            id: elf(0x10),
            turn: true,
        };
        b.begin(asker, a, elf(1), now).unwrap();
        b.end(a, elf(1), Derived::Vkey(program), now);
        // Every other job of the program now runs, with no turn of its own.
        assert_eq!(b.standing(program, a, now), Standing::Runs);
        assert_eq!(b.standing(program, who(2), now), Standing::Runs);
        // Its registry entry names another ELF: the measurement that finds out starts no set-up
        // (it was started as one that runs), and the program's jobs wait from then on.
        assert_eq!(b.vkey_of(program, &elf(2), now), None);
        let ordinary = Asker::Job {
            id: elf(0x11),
            turn: false,
        };
        assert!(in_line(b.begin(ordinary, a, elf(2), now)));
        assert_eq!(b.standing(program, a, now), Standing::Waits(WAITS_ITS_TURN));
        // That ELF is refused by SP1: its jobs are set aside, whoever submits them.
        b.budget.pass(&[], true, now);
        b.begin(Asker::Aside, a, elf(2), now).unwrap();
        b.end(a, elf(2), Derived::Refused, now);
        assert!(matches!(
            b.standing(program, who(2), now),
            Standing::Refused { why, .. } if why == ELF_VERDICT
        ));
        // A key whose value is another id says nothing of that id's own program, but it is a
        // key: the job's measurement runs and finds the mismatch.
        let decoy = B256::repeat_byte(0xD0);
        assert_eq!(b.vkey_of(decoy, &elf(1), now), Some(program));
        assert_eq!(b.standing(decoy, a, now), Standing::Runs);

        // After a restart only the keys are known: a program whose id is a key kept here runs
        // at once, and a decoy that names that program's ELF waits its turn like any other.
        let mut again = Binder::new(8);
        again.vkeys.insert(elf(1), program);
        assert_eq!(again.standing(program, a, now), Standing::Runs);
        assert_eq!(
            again.standing(decoy, a, now),
            Standing::Waits(WAITS_ITS_TURN)
        );
        // A submitter out of set-ups for the hour, or held for its failures, is told so.
        for n in 0..DERIVATIONS_PER_SUBMITTER as u8 {
            again.begin(Asker::Aside, a, elf(20 + n), now).unwrap();
            again.end(a, elf(20 + n), Derived::Vkey(B256::ZERO), now);
        }
        assert_eq!(
            again.standing(B256::repeat_byte(0xE0), a, now),
            Standing::Waits(SUBMITTER_BUSY)
        );
        for n in 0..SUBMITTER_FAILURES as u8 {
            again.begin(Asker::Aside, who(3), elf(30 + n), now).unwrap();
            again.end(who(3), elf(30 + n), Derived::Failed, now);
        }
        assert!(matches!(
            again.standing(B256::repeat_byte(0xE0), who(3), now),
            Standing::Refused { why, .. } if why == SUBMITTER_VERDICT
        ));
    }

    /// A set-up that runs most of its time limit costs its submitter as a failure does, whatever it
    /// answers, and a second slow one of one program holds the program for an hour: an ELF padded
    /// to set up just inside the limit held the one slot a quarter of an hour per fresh address,
    /// and counted nothing.
    #[test]
    fn slow_set_ups_count_against_the_submitter_and_hold_the_program() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let program = B256::repeat_byte(0x9A);
        let mut g = Budget::default();
        // A quick one counts nothing.
        g.admit(Asker::Aside, who(1), elf(1), at(0)).unwrap();
        g.finish(who(1), elf(1), Derived::Vkey(program), at(60));
        assert!(!g.submitter_failures.contains_key(&who(1)));
        // Long only for its worker's own preparation (a CPU prover built inside it): not slow.
        g.admit(Asker::Aside, who(8), elf(8), at(0)).unwrap();
        g.note_prep(elf(8), Duration::from_secs(180));
        g.finish(who(8), elf(8), Derived::Vkey(program), at(600));
        assert!(!g.submitter_failures.contains_key(&who(8)));
        // A slow one: against its submitter, and once against the program.
        g.admit(Asker::Aside, who(2), elf(2), at(100)).unwrap();
        g.finish(who(2), elf(2), Derived::Vkey(program), at(570));
        assert_eq!(g.submitter_failures[&who(2)].len(), 1);
        assert!(
            g.program_held(&program, at(1000)).is_none(),
            "one is not enough"
        );
        // A second, from another address: the program is held for an hour.
        g.admit(Asker::Aside, who(3), elf(3), at(1000)).unwrap();
        g.finish(who(3), elf(3), Derived::Vkey(program), at(1700));
        assert!(g.program_held(&program, at(1701)).is_some());
        let held = Waiting {
            job: B256::repeat_byte(0x31),
            program,
            submitter: who(4),
        };
        assert_eq!(
            pass(&mut g, &[held, waiting(5)], at(1702)),
            Some(waiting(5).job),
            "its jobs are passed over"
        );
        assert!(g.program_held(&program, at(1700 + 3600)).is_none());
        // Two slow ones of one submitter in the hour hold the submitter, as failures do.
        g.admit(Asker::Aside, who(2), elf(6), at(2000)).unwrap();
        g.finish(who(2), elf(6), Derived::Refused, at(2650));
        assert!(g.submitter_held(who(2), at(2700)).is_some());
    }

    /// A job whose measurement was started for its turn keeps the turn while it fetches, whether
    /// or not the brain lists it in its next passes (a long candidate list rotates its tail), until
    /// it comes for the set-up, its measurement ends, or five minutes pass.
    #[test]
    fn the_turn_stays_with_a_job_whose_measurement_was_started() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let mut g = Budget::default();
        let (first, second) = (waiting(1), waiting(2));
        assert_eq!(pass(&mut g, &[first, second], at(0)), Some(first.job));
        g.turn_started(first.job, at(0));
        // Rotated out of the next passes: the turn is still its own, and nobody else is asked for.
        assert_eq!(pass(&mut g, &[second], at(5)), None);
        assert_eq!(pass(&mut g, &[second], at(10)), None);
        g.admit(turn(1), who(1), elf(1), at(12)).unwrap();
        g.finish(who(1), elf(1), Derived::Vkey(B256::ZERO), at(30));
        // Started and never came: after five minutes the next in line has it.
        assert_eq!(pass(&mut g, &[second], at(31)), Some(second.job));
        g.turn_started(second.job, at(31));
        assert_eq!(pass(&mut g, &[waiting(3)], at(31 + 299)), None);
        assert_eq!(
            pass(&mut g, &[waiting(3)], at(31 + 300)),
            Some(waiting(3).job)
        );
        // A measurement that ended gives the turn back at once.
        g.turn_started(waiting(3).job, at(400));
        g.turn_over(waiting(3).job, at(401));
        assert_eq!(pass(&mut g, &[waiting(4)], at(402)), Some(waiting(4).job));
    }

    /// Jobs that wait two minutes with no set-up running make the line overdue; a set-up running
    /// is not a wait.
    #[test]
    fn a_line_with_no_set_up_running_for_two_minutes_is_overdue() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let mut g = Budget::default();
        let line = [waiting(1)];
        g.pass(&line, false, at(0));
        assert!(!g.overdue(at(119)));
        g.pass(&line, false, at(119));
        g.pass(&line, false, at(120));
        assert!(g.overdue(at(120)));
        assert!(g.take_external(elf(0x55)));
        assert!(!g.overdue(at(121)), "one runs");
    }

    /// The witness path's set-ups take the same one slot: while one runs, no inline set-up starts
    /// and nobody is given the turn; when it ends, the next in line has it.
    #[test]
    fn one_set_up_runs_at_a_time_across_the_inline_and_the_witness_paths() {
        let now = Instant::now();
        let mut g = Budget::default();
        let line = [waiting(1)];
        assert!(g.take_external(elf(0x77)));
        assert!(!g.take_external(elf(0x78)), "one at a time");
        assert_eq!(pass(&mut g, &line, now), None);
        assert!(in_line(g.admit(turn(1), who(1), elf(1), now)));
        g.release_external(elf(0x77), now);
        assert_eq!(g.turn, Some(line[0].job), "handed on as it ends");
        g.admit(turn(1), who(1), elf(1), now).unwrap();
        // And an inline set-up keeps the witness path's out.
        assert!(!g.take_external(elf(0x77)));
        g.finish(who(1), elf(1), Derived::Vkey(B256::ZERO), now);
        assert!(g.take_external(elf(0x77)));
    }

    /// A worker the ELF was sent to that answers anything but a key or SP1's refusal counts
    /// against the ELF: counted as "did not run", a worker the ELF took over had it set up again,
    /// on a fresh worker, every 20 s. What never reached a worker, and a claimed proof that took
    /// the memory, are this host's.
    #[test]
    fn an_odd_answer_from_a_worker_the_elf_reached_counts_against_the_elf() {
        use zkminer_prover_protocol::types as t;
        let odd = || anyhow::anyhow!("program id derivation failed: no such thing");
        assert_eq!(failed_derivation(&odd(), true, false), Derived::Failed);
        assert_eq!(
            failed_derivation(&odd(), false, false),
            Derived::NotRun(NotRun::Busy)
        );
        let preempted = || {
            anyhow::Error::new(t::MeasurePreempted {
                slot_key: "sp1:measure:0".into(),
            })
        };
        assert_eq!(
            failed_derivation(&preempted(), true, false),
            Derived::NotRun(NotRun::Preempted)
        );
        let busy = anyhow::Error::new(t::MeasureSlotsBusy {
            backend: "sp1".into(),
            slots: 2,
        });
        assert_eq!(
            failed_derivation(&busy, false, false),
            Derived::NotRun(NotRun::Busy)
        );
        let died = anyhow::Error::new(t::MeasureWorkerDied {
            slot_key: "sp1:measure:0".into(),
            message: "gone".into(),
        });
        assert_eq!(failed_derivation(&died, true, false), Derived::Failed);
        let refused = anyhow::Error::new(t::ProgramIdRefused {
            message: "not an ELF".into(),
        });
        assert_eq!(failed_derivation(&refused, true, false), Derived::Refused);
        // The miner stopping ends it on its own account.
        assert_eq!(
            failed_derivation(&odd(), true, true),
            Derived::NotRun(NotRun::Stopping)
        );
    }

    /// A little-endian ELF64 header with one program header at 0x40 of type `p_type` and
    /// `p_memsz` (as the SP1 worker's own tests build one).
    fn elf64(p_type: u32, memsz: u64) -> Vec<u8> {
        let mut b = vec![0u8; 0x40 + 0x38];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; // ELFCLASS64
        b[5] = 1; // little-endian
        b[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes()); // e_phoff
        b[0x36..0x38].copy_from_slice(&0x38u16.to_le_bytes()); // e_phentsize
        b[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        b[0x40..0x44].copy_from_slice(&p_type.to_le_bytes());
        b[0x40 + 0x28..0x40 + 0x30].copy_from_slice(&memsz.to_le_bytes());
        b
    }

    /// An ELF the SP1 worker refuses from its program headers alone is refused before a measure
    /// worker is used for it, in the worker's words; every other ELF goes to the worker. The
    /// check is the worker's own: its limit, its messages and its parser, line for line.
    #[test]
    fn an_elf_the_worker_refuses_from_its_headers_uses_no_worker() {
        let crafted = elf64(1, 1 << 40);
        let why = refused_from_headers(&crafted).expect("refused");
        assert!(
            why.contains("loadable segments span 1099511627776 bytes"),
            "{why}"
        );
        assert_eq!(
            refused_from_headers(&elf64(1, SP1_MAX_LOADABLE_BYTES)),
            None
        );
        assert_eq!(refused_from_headers(&elf64(1, 16)), None);
        // Only PT_LOAD counts.
        assert_eq!(refused_from_headers(&elf64(4, 1 << 40)), None);
        let mut far = elf64(1, 16);
        far[0x20..0x28].copy_from_slice(&u64::MAX.to_le_bytes()); // e_phoff past the end
        let mut short = elf64(1, 16);
        short.truncate(0x50); // the program header is cut off
        let mut big_endian = elf64(1, 16);
        big_endian[5] = 2;
        for bad in [
            b"".to_vec(),
            b"not an elf at all".to_vec(),
            far,
            short,
            big_endian,
        ] {
            assert_eq!(
                refused_from_headers(&bad).as_deref(),
                Some("invalid ELF: its program headers cannot be read")
            );
        }

        let worker = include_str!("../../../../zkminer-prove-sp1/src/main.rs");
        let ours = include_str!("sp1_bind.rs");
        // This file's code, not these tests (which name what they look for).
        let ours = &ours[..ours.find("\n#[cfg(test)]\nmod tests {").expect("the tests")];
        for same in [
            "const SP1_MAX_LOADABLE_BYTES: u64 = 1 << 30;",
            "\"invalid ELF: its program headers cannot be read\"",
            "\"invalid ELF: its loadable segments span {total} bytes in memory, over the {} byte \
             limit\",\n            SP1_MAX_LOADABLE_BYTES",
        ] {
            assert!(worker.contains(same) && ours.contains(same), "{same}");
        }
        let parser = |src: &'static str| {
            let at = src
                .find("fn elf_loadable_bytes(elf: &[u8]) -> Option<u64> {")
                .expect("the parser");
            &src[at..at + src[at..].find("\n}\n").expect("its end")]
        };
        assert_eq!(parser(ours), parser(worker), "the worker's parser changed");
        // Before the request, so nothing is sent for such an ELF.
        let derive = &ours[ours.find("\nfn derive(").unwrap()..];
        let derive = &derive[..derive.find("\n}\n").unwrap()];
        let check = derive.find("refused_from_headers(elf)").expect("checked");
        assert!(check < derive.find("pool.derive_program_id(").unwrap());
    }

    /// Two saves of one file made at once land in the order their key sets were taken: an older
    /// set written last no longer takes the newer keys away.
    #[test]
    fn an_older_key_set_is_never_written_over_a_newer_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let build = "sp1-sdk v6 / 1.0";
        let set = |keys: Vec<(B256, B256)>| KeysToWrite {
            path: path.clone(),
            build: build.into(),
            keys,
            taken: next_save(),
        };
        let older = set(vec![(elf(1), elf(0xA1))]);
        let newer = set(vec![(elf(1), elf(0xA1)), (elf(2), elf(0xA2))]);
        newer.write().unwrap();
        older.write().unwrap();
        assert_eq!(
            read_file(&path, build).unwrap().len(),
            2,
            "the newer set stands"
        );
    }

    /// The least recently used key goes first, and a key in use stays.
    #[test]
    fn a_full_key_set_drops_the_least_recently_used() {
        let mut v = Vkeys::new(2);
        v.insert(elf(1), elf(0xA1));
        v.insert(elf(2), elf(0xA2));
        assert_eq!(v.get(&elf(1)), Some(elf(0xA1)));
        v.insert(elf(3), elf(0xA3));
        assert_eq!(v.get(&elf(2)), None);
        assert_eq!(v.get(&elf(1)), Some(elf(0xA1)));
        assert_eq!(v.get(&elf(3)), Some(elf(0xA3)));
        // The ids it has an ELF for go with the keys: dropped with the last ELF that has them,
        // and replaced when an ELF is derived again.
        assert!(v.derives(&elf(0xA1)) && v.derives(&elf(0xA3)) && !v.derives(&elf(0xA2)));
        v.insert(elf(1), elf(0xA3));
        assert!(!v.derives(&elf(0xA1)));
        v.insert(elf(4), elf(0xA4));
        assert!(v.derives(&elf(0xA3)), "one of its two ELFs is still kept");
        v.insert(elf(5), elf(0xA5));
        assert!(!v.derives(&elf(0xA3)) && v.derives(&elf(0xA4)) && v.derives(&elf(0xA5)));
    }

    /// The keys survive a restart under the same worker build, and only then; a file that is not
    /// a whole record is not used at all.
    #[test]
    fn keys_are_kept_across_restarts_and_the_file_is_checked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let now = Instant::now();
        let a = Address::repeat_byte(1);
        let build = "sp1-sdk v6 / 1.0";

        let mut first = Binder::new(8);
        attach(&mut first, &path, build, true);
        first.begin(Asker::Aside, a, elf(1), now).unwrap();
        first
            .end(a, elf(1), Derived::Vkey(elf(0xA1)), now)
            .expect("a key is written")
            .write()
            .unwrap();
        // A failure writes nothing.
        first.begin(Asker::Aside, a, elf(2), now).unwrap();
        assert!(first.end(a, elf(2), Derived::Failed, now).is_none());

        let mut second = Binder::new(8);
        attach(&mut second, &path, build, true);
        assert_eq!(second.vkey(&elf(1)), Some(elf(0xA1)));
        assert_eq!(second.vkey(&elf(2)), None);

        // Other workers (another SDK circuit version derives other keys): nothing is used.
        let mut other = Binder::new(8);
        attach(&mut other, &path, "sp1-sdk v7 / 1.0", true);
        assert_eq!(other.vkey(&elf(1)), None);

        // A watch-only run reads the file and never writes it.
        let mut watch = Binder::new(8);
        attach(&mut watch, &path, build, false);
        assert_eq!(watch.vkey(&elf(1)), Some(elf(0xA1)));
        watch.begin(Asker::Aside, a, elf(3), now).unwrap();
        assert!(watch
            .end(a, elf(3), Derived::Vkey(elf(0xA3)), now)
            .is_none());
        assert_eq!(watch.vkey(&elf(3)), Some(elf(0xA3)), "kept in memory");

        let entry = |elf: &str, vkey: &str| format!(r#"{{"elf":"{elf}","vkey":"{vkey}"}}"#);
        let file = |version: u32, entries: &[String]| {
            format!(
                r#"{{"version":{version},"build":"{build}","vkeys":[{}]}}"#,
                entries.join(",")
            )
        };
        let (h1, h2) = (format!("{:#x}", elf(1)), format!("{:#x}", elf(2)));
        let good = file(FILE_VERSION, &[entry(&h1, &h2)]);
        std::fs::write(&path, &good).unwrap();
        assert_eq!(read_file(&path, build), Ok(vec![(elf(1), elf(2))]));
        for bad in [
            "not json".to_string(),
            file(FILE_VERSION + 1, &[entry(&h1, &h2)]),
            // Not 32 bytes, not hex, no prefix.
            file(FILE_VERSION, &[entry("0x1234", &h2)]),
            file(FILE_VERSION, &[entry(&h1, &h2.replace("0x02", "0xzz"))]),
            file(FILE_VERSION, &[entry(&h1[2..], &h2)]),
            // The same ELF twice.
            file(FILE_VERSION, &[entry(&h1, &h2), entry(&h1, &h1)]),
            // A field this build does not know.
            good.replace(r#""version""#, r#""extra":1,"version""#),
            // Cut short.
            good[..good.len() - 4].to_string(),
        ] {
            std::fs::write(&path, &bad).unwrap();
            assert!(read_file(&path, build).is_err(), "{bad}");
            let mut b = Binder::new(8);
            attach(&mut b, &path, build, true);
            assert_eq!(b.vkey(&elf(1)), None, "{bad}");
        }
        // Too many entries, and too large a file.
        let many: Vec<String> = (0..=VKEY_ENTRIES as u64)
            .map(|n| {
                entry(
                    &format!("{:#x}", B256::from(alloy::primitives::U256::from(n))),
                    &h2,
                )
            })
            .collect();
        std::fs::write(&path, file(FILE_VERSION, &many)).unwrap();
        assert!(read_file(&path, build).is_err());
        std::fs::write(&path, vec![b' '; MAX_FILE_BYTES as usize + 1]).unwrap();
        assert!(read_file(&path, build).is_err());
        // No file is no keys, and not an error.
        std::fs::remove_file(&path).unwrap();
        assert_eq!(read_file(&path, build), Ok(Vec::new()));
    }

    /// A keys' file that is there and cannot be read now (another program has it open without
    /// sharing, or a byte range of it locked) is neither used nor written over: keys derived
    /// meanwhile are kept in memory, the file is read again a minute later, and once it can be
    /// its keys are used and everything is saved. One that was read and is not a valid record is
    /// written over, as before.
    #[test]
    fn a_keys_file_that_cannot_be_read_now_is_not_written_over() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let build = "sp1-sdk v6 / 1.0";
        let (t0, a) = (Instant::now(), who(1));
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        write_file(&path, build, &[(elf(1), elf(0xA1))]).unwrap();
        let on_disk = || {
            let mut keys = read_file(&path, build).unwrap();
            keys.sort();
            keys
        };

        // The read at the start of the run fails (as a byte-range lock makes it on Windows).
        let locked = || Err(Unusable::Unreadable("locked by another process".into()));
        let mut b = Binder::new(8);
        b.attach(path.clone(), build.into(), true, locked(), at(0));
        assert_eq!(b.vkey(&elf(1)), None, "not read: derived again if needed");
        b.begin(Asker::Aside, a, elf(2), at(1)).unwrap();
        assert!(
            b.end(a, elf(2), Derived::Vkey(elf(0xA2)), at(2)).is_none(),
            "nothing is written over it"
        );
        assert_eq!(
            on_disk(),
            vec![(elf(1), elf(0xA1))],
            "the file is as it was"
        );
        assert_eq!(b.vkey(&elf(2)), Some(elf(0xA2)), "kept in memory");

        // Read again a minute later, still locked: tried again a minute after that.
        assert!(!b.reread_due(at(59)));
        assert!(b.reread_due(at(60)));
        assert!(b.reread(locked(), at(60)).is_none());
        assert!(!b.reread_due(at(119)));
        assert_eq!(on_disk(), vec![(elf(1), elf(0xA1))]);
        // Then read: its keys are used, and what was derived meanwhile is saved beside them.
        b.reread(read_file(&path, build), at(120))
            .expect("the keys derived meanwhile are written")
            .write()
            .unwrap();
        assert!(!b.reread_due(at(1000)), "read: not read again");
        assert_eq!(b.vkey(&elf(1)), Some(elf(0xA1)));
        assert_eq!(
            on_disk(),
            vec![(elf(1), elf(0xA1)), (elf(2), elf(0xA2))],
            "nothing lost"
        );
        // From then on as usual.
        b.begin(Asker::Aside, a, elf(3), at(121)).unwrap();
        b.end(a, elf(3), Derived::Vkey(elf(0xA3)), at(122))
            .expect("written")
            .write()
            .unwrap();
        assert_eq!(on_disk().len(), 3);

        // A watch-only run that could not read it writes nothing when it can.
        let mut watch = Binder::new(8);
        watch.attach(path.clone(), build.into(), false, locked(), at(0));
        watch.begin(Asker::Aside, a, elf(4), at(1)).unwrap();
        assert!(watch
            .end(a, elf(4), Derived::Vkey(elf(0xA4)), at(1))
            .is_none());
        assert!(watch.reread(read_file(&path, build), at(60)).is_none());
        assert_eq!(watch.vkey(&elf(1)), Some(elf(0xA1)));

        // What the read tells apart: a real read error (portably, a directory where the file
        // should be) is "cannot be read"; a file that is not a record is invalid.
        let odd = dir.path().join("a-directory");
        std::fs::create_dir(&odd).unwrap();
        assert!(matches!(
            read_file(&odd, build),
            Err(Unusable::Unreadable(_))
        ));
        std::fs::write(&path, [0xFFu8, 0xFE, 0x00]).unwrap();
        assert!(matches!(read_file(&path, build), Err(Unusable::Invalid(_))));
        std::fs::write(&path, "not json").unwrap();
        assert!(matches!(read_file(&path, build), Err(Unusable::Invalid(_))));
        // An invalid record is written over by the next derivation, as before.
        let mut c = Binder::new(8);
        attach(&mut c, &path, build, true);
        c.begin(Asker::Aside, a, elf(5), at(0)).unwrap();
        c.end(a, elf(5), Derived::Vkey(elf(0xA5)), at(0))
            .expect("written over")
            .write()
            .unwrap();
        assert_eq!(on_disk(), vec![(elf(5), elf(0xA5))]);
    }
}
