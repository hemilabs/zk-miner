//! Look-ahead work queueing across GPUs.
//!
//! # Why
//!
//! `max_concurrent_proofs` caps in-flight work at one job per GPU. That leaves every GPU idle
//! for the whole claim round-trip between finishing one proof and starting the next: a claim
//! tx has to be built, broadcast, and mined before any work can begin. Measured on soak11 that
//! is ~15-30s per job against a mean proof time of 94s (5090) and 216s (4090) — single-digit
//! percent of throughput, but pure waste, and it grows as proofs get shorter.
//!
//! The fix is to claim slightly AHEAD: keep a small backlog queued per device so a finishing
//! GPU always has its next job already locked.
//!
//! # The thing that makes this dangerous
//!
//! A queued job does not start when it is claimed — it starts when the device ahead of it is
//! free. Every existing feasibility check in this codebase (`can_finish_before_deadline`,
//! `can_finish_at_throughput`) assumes work begins NOW. Queue two 216s proofs behind each other
//! against a job whose lock deadline is 300s away and the second one is stranded before it
//! starts: `releaseJob` past the deadline reverts, so the collateral is lost outright.
//!
//! So admission here is deadline-aware by construction: a job is admitted only if it can finish
//! **from the start time it would actually get**, not from now.
//!
//! And the deadline margin covers that start as well as the run. The work ahead of a queued job is
//! estimated just as the job is, so a card that proves k times slower than its estimates (heat, a
//! smaller shard or segment size, programs slower per cycle than the benchmark's) starts the job k
//! times late as well as running it k times long. With the margin on the job's own run alone, a job
//! queued behind work as long as itself was covered only to 1.25x at a margin of 1.5, and a 120 s
//! job behind 1800 s of work to about 1.03x.
//!
//! # Model
//!
//! List scheduling, which is exactly what the dispatcher does at prove time (it hands the job
//! to the first free slot). Each device carries a `backlog` — the work already running or
//! queued on it — so a new job on that device would start at `backlog` and finish at
//! `backlog + estimate`. Modelling it the same way the dispatcher behaves keeps the admission
//! decision honest rather than optimistic.

use std::time::Duration;

/// A proving device and the work already committed to it.
#[derive(Debug, Clone)]
pub struct DeviceSlot {
    /// Dispatcher device id, e.g. `risc0:cuda:0`.
    pub device_id: String,
    /// Work already running or queued here: how long until it is done at its estimates. `ZERO`
    /// means idle now. What the horizon is held to, and when a job queued here is expected to
    /// start.
    pub backlog: Duration,
    /// The same work as the deadline margin counts it: the estimated seconds of it still to do if
    /// the card has proved at the slowest pace the margin covers since each job was committed
    /// ([`QueueModel::tick`]). The margin times this is the latest the device is free while every
    /// job on it runs up to the margin times its estimate: a new job's deadline is tested from
    /// there. `Duration::MAX` when a job here has outrun even that pace: busy for a time nothing
    /// bounds.
    pub margin_backlog: Duration,
    /// Cycles per second on this device. `0.0` means unknown — the slot is then only
    /// usable via the suite-average fallback the caller supplies as `est`.
    pub throughput: f64,
}

/// Where an admitted job would run, and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admission {
    pub device_id: String,
    /// How long until it would START (the device's backlog).
    pub starts_in: Duration,
    /// How long until it would FINISH, from now, at the estimates. Its deadline was tested at the
    /// margin over the whole of it (see [`plan_admission`]).
    pub finishes_in: Duration,
}

/// Why a job was not admitted. Worth distinguishing: "queue is full" is a healthy steady state
/// and must not be logged as a problem, whereas "cannot meet the deadline anywhere" means we
/// are being offered work this rig cannot serve and the operator may want to know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    /// No device has room inside the horizon. Normal when saturated.
    HorizonFull,
    /// No device has room, and at least one is still proving a job that has run past its margin
    /// (`QueueModel::tick`): busy for a time nothing bounds, and not the healthy saturation above.
    Overrunning,
    /// Some device had room, but the job could not finish in time from any start it could get.
    DeadlineInfeasible,
    /// No devices at all, or none with a usable throughput estimate.
    NoUsableDevice,
}

/// Where a job the planner did not admit belongs in its model: on the device where it would finish
/// earliest, its run time there (`cycles` over the device's throughput) after the device's backlog.
/// With `cycles` unknown (0), or no throughput for a device, it is taken to run `unknown` there.
/// `None` with no device at all.
pub fn place(slots: &[DeviceSlot], cycles: u64, unknown: Duration) -> Option<(String, Duration)> {
    slots
        .iter()
        .map(|slot| {
            let run = if cycles > 0 && crate::timing::usable_rate(slot.throughput) {
                crate::timing::secs_or_infeasible(cycles as f64 / slot.throughput)
            } else {
                unknown
            };
            (slot.device_id.clone(), slot.backlog.saturating_add(run))
        })
        .min_by_key(|(_, finish)| *finish)
}

/// Decide whether to claim `estimated_cycles` of work, and where it would run.
///
/// * `horizon` — how far ahead to queue per device. `ZERO` disables look-ahead entirely and
///   reproduces the old behaviour exactly: only an idle device can take a job.
/// * `time_remaining` — seconds until this job's lock deadline, as of now.
/// * `safety_margin` — multiplier applied to the whole time until the job would finish: the work
///   ahead of it on the device (its `margin_backlog`) and its own estimate, as
///   `can_finish_before_deadline` applies it to a job that starts now. The work ahead is no
///   commitment of time, only an estimate made the same way, and the card that is slow on it is
///   slow on this job too: so an admitted job meets its deadline under any slowdown up to the
///   margin, not only under one that spares the work ahead. (On the estimate alone, a job queued
///   behind one of its own length was covered to 1.25x.)
/// * `fallback_throughput` — used for slots reporting `0.0`, so an unbenchmarked device is not
///   silently excluded.
///
/// Returns the admission that finishes EARLIEST among the feasible ones — not the one that
/// starts earliest. Those differ whenever devices have unequal throughput (here, ~2.3x), and
/// finishing earliest is what protects the deadline.
pub fn plan_admission(
    slots: &[DeviceSlot],
    horizon: Duration,
    estimated_cycles: u64,
    time_remaining: Duration,
    safety_margin: f64,
    fallback_throughput: f64,
) -> Result<Admission, Rejection> {
    if slots.is_empty() {
        return Err(Rejection::NoUsableDevice);
    }

    let mut saw_usable_device = false;
    let mut had_room = false;
    let mut saw_held_device = false;
    let mut best: Option<Admission> = None;

    for slot in slots {
        let tput = if slot.throughput > 0.0 {
            slot.throughput
        } else {
            fallback_throughput
        };
        if !crate::timing::usable_rate(tput) || estimated_cycles == 0 {
            continue; // cannot estimate on this device; do not gamble the collateral
        }
        saw_usable_device = true;

        // Room to queue? Not on a device still proving a job that has outrun its margin: it is
        // busy for a time nothing bounds (`QueueModel::tick`). And a device whose backlog already
        // reaches the horizon is full. With `horizon == ZERO` this admits only a device that is
        // idle right now, which is the pre-existing one-job-per-GPU behaviour.
        if slot.margin_backlog == Duration::MAX {
            saw_held_device = true;
            continue;
        }
        if slot.backlog > horizon {
            continue;
        }
        had_room = true;

        // Seconds that are no time (a rate of 1e-12, a margin that is not a number) are an
        // estimate that fits no deadline (`secs_or_infeasible`), where they used to panic.
        let est = crate::timing::secs_or_infeasible(estimated_cycles as f64 / tput);
        // Starts when the device frees; must FINISH inside the deadline from there, with the
        // margin over all of it: the work ahead, as the margin counts it, and this job's run.
        let finish = crate::timing::secs_or_infeasible(
            slot.margin_backlog.saturating_add(est).as_secs_f64() * safety_margin,
        );
        if finish >= time_remaining {
            continue;
        }

        let cand = Admission {
            device_id: slot.device_id.clone(),
            starts_in: slot.backlog,
            // Report the UNINFLATED finish: the margin is a decision input, not a prediction,
            // and the caller uses this to update the device backlog.
            finishes_in: slot.backlog.saturating_add(est),
        };
        if best
            .as_ref()
            .is_none_or(|b| cand.finishes_in < b.finishes_in)
        {
            best = Some(cand);
        }
    }

    match best {
        Some(a) => Ok(a),
        None if !saw_usable_device => Err(Rejection::NoUsableDevice),
        None if !had_room && saw_held_device => Err(Rejection::Overrunning),
        None if !had_room => Err(Rejection::HorizonFull),
        None => Err(Rejection::DeadlineInfeasible),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: fn(u64) -> Duration = Duration::from_secs;

    /// 1e9 cycles/s: a 100e9-cycle job takes 100s. Keeps the arithmetic readable. Both counts of
    /// the backlog alike, as they are when the work is committed.
    fn slot(id: &str, backlog_secs: u64, tput: f64) -> DeviceSlot {
        DeviceSlot {
            device_id: id.into(),
            backlog: SEC(backlog_secs),
            margin_backlog: SEC(backlog_secs),
            throughput: tput,
        }
    }
    const T: f64 = 1e9;
    const CYCLES_100S: u64 = 100_000_000_000;

    /// `horizon == ZERO` must reproduce today's behaviour exactly: only an idle device.
    #[test]
    fn zero_horizon_admits_only_an_idle_device() {
        let busy = [slot("a", 1, T)];
        assert_eq!(
            plan_admission(&busy, Duration::ZERO, CYCLES_100S, SEC(9999), 1.0, T),
            Err(Rejection::HorizonFull),
            "with look-ahead off, a device with ANY backlog must not take more work"
        );
        let idle = [slot("a", 0, T)];
        assert_eq!(
            plan_admission(&idle, Duration::ZERO, CYCLES_100S, SEC(9999), 1.0, T)
                .unwrap()
                .device_id,
            "a"
        );
    }

    /// THE POINT OF THE FEATURE: a busy device still accepts work inside the horizon.
    #[test]
    fn a_busy_device_accepts_work_inside_the_horizon() {
        let slots = [slot("a", 60, T)];
        let a = plan_admission(&slots, SEC(300), CYCLES_100S, SEC(9999), 1.0, T).unwrap();
        assert_eq!(a.starts_in, SEC(60), "it queues behind the running proof");
        assert_eq!(a.finishes_in, SEC(160));
    }

    /// THE DANGEROUS CASE. The job fits in the horizon and would fit if it started now, but
    /// NOT from the start it would actually get. Admitting it strands the collateral: past the
    /// lock deadline `releaseJob` reverts and the stake is lost outright.
    #[test]
    fn a_job_that_cannot_finish_after_the_queue_wait_is_refused() {
        let slots = [slot("a", 250, T)];
        // 100s of work, 300s until the deadline: trivially feasible if it started now...
        assert!(SEC(100) < SEC(300));
        // ...but it starts at 250s, so it finishes at 350s. Refuse.
        assert_eq!(
            plan_admission(&slots, SEC(300), CYCLES_100S, SEC(300), 1.0, T),
            Err(Rejection::DeadlineInfeasible)
        );
    }

    /// The same job IS admitted when the queue is short enough to leave room.
    #[test]
    fn the_same_job_is_admitted_when_the_queue_is_short_enough() {
        let slots = [slot("a", 150, T)];
        let a = plan_admission(&slots, SEC(300), CYCLES_100S, SEC(300), 1.0, T).unwrap();
        assert_eq!(a.finishes_in, SEC(250));
    }

    /// Pick the EARLIEST FINISH, not the earliest start. A fast device that is busy can still
    /// beat a slow device that is free — with the real 2.3x spread between the 5090 and 4090
    /// this is the common case, not a corner.
    #[test]
    fn prefers_the_earliest_finish_over_the_earliest_start() {
        let slots = [
            slot("slow-idle", 0, T / 3.0), // free now, but 300s of work
            slot("fast-busy", 40, T),      // busy 40s, then 100s => done at 140s
        ];
        let a = plan_admission(&slots, SEC(300), CYCLES_100S, SEC(9999), 1.0, T).unwrap();
        assert_eq!(
            a.device_id, "fast-busy",
            "earliest start would have picked the slow device"
        );
        assert_eq!(a.finishes_in, SEC(140));
    }

    /// The safety margin applies to the queue wait as well as to the estimate. This test used to
    /// pin the margin on the estimate alone ("the queue wait is a commitment already made"), but
    /// the wait is an estimate made the same way, and a card that runs slow is late to start the
    /// job by as much: admitted with 251 s left, this job missed if the card ran more than 1.25x
    /// slow, inside the margin of 1.5. The horizon is not involved: it is held to the backlog.
    #[test]
    fn the_safety_margin_covers_the_queue_wait_as_well_as_the_estimate() {
        let slots = [slot("a", 100, T)];
        // (100s queued + 100s est) * 1.5 => needs 300s of deadline.
        assert!(plan_admission(&slots, SEC(300), CYCLES_100S, SEC(251), 1.5, T).is_err());
        assert!(plan_admission(&slots, SEC(300), CYCLES_100S, SEC(300), 1.5, T).is_err());
        let a = plan_admission(&slots, SEC(300), CYCLES_100S, SEC(301), 1.5, T).unwrap();
        // ...but the REPORTED finish is uninflated, because the caller uses it as a backlog.
        assert_eq!(a.finishes_in, SEC(200));
    }

    /// A device with no throughput estimate must fall back, not be silently dropped — and if
    /// there is no fallback either, we must refuse rather than gamble the collateral.
    #[test]
    fn an_unbenchmarked_device_uses_the_fallback_and_refuses_without_one() {
        let slots = [slot("a", 0, 0.0)];
        assert_eq!(
            plan_admission(&slots, SEC(300), CYCLES_100S, SEC(9999), 1.0, T)
                .unwrap()
                .finishes_in,
            SEC(100)
        );
        assert_eq!(
            plan_admission(&slots, SEC(300), CYCLES_100S, SEC(9999), 1.0, 0.0),
            Err(Rejection::NoUsableDevice)
        );
    }

    /// Rejections must be distinguishable: a full queue is a healthy steady state, while
    /// "cannot meet this deadline anywhere" is worth telling the operator about.
    #[test]
    fn rejection_reasons_are_distinguishable() {
        let full = [slot("a", 400, T)];
        assert_eq!(
            plan_admission(&full, SEC(300), CYCLES_100S, SEC(9999), 1.0, T),
            Err(Rejection::HorizonFull)
        );
        let roomy_but_late = [slot("a", 10, T)];
        assert_eq!(
            plan_admission(&roomy_but_late, SEC(300), CYCLES_100S, SEC(50), 1.0, T),
            Err(Rejection::DeadlineInfeasible)
        );
        assert_eq!(
            plan_admission(&[], SEC(300), CYCLES_100S, SEC(9999), 1.0, T),
            Err(Rejection::NoUsableDevice)
        );
    }

    /// Zero cycles is a missing estimate, not a free job. Admitting it would queue unbounded
    /// unknown work against a real deadline.
    #[test]
    fn zero_cycles_is_never_admitted() {
        let slots = [slot("a", 0, T)];
        assert_eq!(
            plan_admission(&slots, SEC(300), 0, SEC(9999), 1.0, T),
            Err(Rejection::NoUsableDevice)
        );
    }

    /// Filling a two-GPU rig to a 300s horizon: successive admissions must spread across both
    /// devices and then stop, rather than piling onto one or running away.
    #[test]
    fn successive_admissions_fill_both_devices_then_stop() {
        let mut slots = vec![slot("a", 0, T), slot("b", 0, T)];
        let mut placed = Vec::new();
        for _ in 0..10 {
            match plan_admission(&slots, SEC(300), CYCLES_100S, SEC(9999), 1.0, T) {
                Ok(a) => {
                    let s = slots
                        .iter_mut()
                        .find(|s| s.device_id == a.device_id)
                        .unwrap();
                    // Commit it, as the caller would (at margin 1 the two counts agree).
                    s.backlog = a.finishes_in;
                    s.margin_backlog = a.finishes_in;
                    placed.push(a.device_id);
                }
                Err(Rejection::HorizonFull) => break,
                Err(e) => panic!("unexpected rejection: {e:?}"),
            }
        }
        assert_eq!(placed.len(), 8, "4 x 100s per device up to a 300s horizon");
        assert_eq!(
            placed.iter().filter(|d| *d == "a").count(),
            4,
            "must balance: {placed:?}"
        );
        assert_eq!(slots[0].backlog, SEC(400));
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Backlog tracking
//
// `plan_admission` needs each device's backlog, which the miner does not track today: jobs are
// assigned to a GPU by the dispatcher at PROVE time, and nothing records how much work is
// outstanding where. This is the smallest model that supplies it honestly.
//
// It is deliberately SELF-CORRECTING rather than accurate. Estimates come from benchmarks and
// will be wrong; what matters is that error cannot accumulate. Two mechanisms ensure that:
// remaining time decays with the wall clock, and a completed job is dropped outright. So a job
// that overruns its estimate decays to zero and stops inflating the backlog, and one that
// finishes early is removed early. The model converges on truth every completion.
//
// Deadlines read a second count of the same work, which runs down at the slowest pace the
// deadline margin covers (`QueueModel::tick`): a slow card has done less of the work ahead than
// the clock says, and a deadline must not take what it has not done as done. A job that outruns
// even that pace holds the card it is proving on for deadlines until it is dropped: it is still
// running, and nothing the model knows says when it ends. While it waits it holds none.
// ─────────────────────────────────────────────────────────────────────────────

use std::collections::HashMap;

/// Per-device outstanding work, maintained by the brain loop.
#[derive(Debug, Default)]
pub struct QueueModel {
    /// job key -> its device and how long until it finishes.
    assigned: HashMap<[u8; 32], Assigned>,
}

/// A modelled job: its device, and how long until THIS JOB FINISHES, from now, counted two ways.
///
/// Finish OFFSETS, not work durations. `tick` decays every entry by elapsed wall time, and that is
/// only coherent for a time-until-finish quantity: storing per-job work and summing meant a device
/// holding k jobs shed k seconds of backlog per wall second.
#[derive(Debug, Clone)]
struct Assigned {
    device: String,
    /// At the estimates, counted down with the wall clock: what [`DeviceSlot::backlog`] reads.
    left: Duration,
    /// In estimated seconds as the deadline margin counts them, counted down at the slowest pace
    /// the margin covers: what [`DeviceSlot::margin_backlog`] reads.
    margin_left: Duration,
    /// `margin_left` ran out while the job was still outstanding: it has outrun its margin.
    outrun: bool,
    /// Where its proof is, as the caller last said (`QueueModel::proving_on`).
    at: Where,
}

/// Where a modelled job's proof is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Where {
    /// Nothing said: taken to be on the device it was planned on.
    Planned,
    /// Proving on this device.
    On(String),
    /// On no device: it waits (for its claim to land, a card, memory, its backend's turn, a retry).
    Waiting,
}

impl Assigned {
    /// The device this job holds once it has outrun its margin: the one its proof runs on, none
    /// while it waits.
    fn holds(&self) -> Option<&str> {
        match &self.at {
            Where::Planned => Some(&self.device),
            Where::On(device) => Some(device),
            Where::Waiting => None,
        }
    }
}

impl QueueModel {
    pub fn new() -> Self {
        Self::default()
    }

    /// Advance the clock by `elapsed` of wall time, at the deadline margin `margin`.
    ///
    /// Every outstanding job's time left at the estimates shrinks by `elapsed`, saturating at zero
    /// — an overrunning job stops inflating its device's backlog, the one the horizon is held to,
    /// instead of shrinking it for good.
    ///
    /// Its margin count shrinks by `elapsed / margin`, the slowest pace the margin covers, so that
    /// `margin` times it is the latest the job ends while every job on its card runs up to `margin`
    /// times its estimate; `plan_admission` tests a new job's deadline from there. Counted at the
    /// clock's pace, a job queued behind one that had run 400 s of its 600 s was covered only to
    /// about 1.25x at margin 1.5: the 400 s spent were taken as the work they were estimated to do.
    /// A card's count moves no further than the end of its head job (the one with the least left),
    /// since the rest wait behind it. A job whose margin count runs out while it is still
    /// outstanding has outrun its margin: until it settles, the card its proof is running on
    /// ([`Self::proving_on`]; its planned one if nothing was said) reads busy for a time nothing
    /// bounds (`Duration::MAX`), and the work queued there stops counting down. Counted down to
    /// zero, as the time at the estimates is, a card still proving read free for a job's deadline,
    /// and a job queued behind it was taken to start at once. While it waits (its backend's turn,
    /// a retry) it holds no card: held where it was planned, it kept an idle card from every job.
    ///
    /// The caller ticks with `Instant`, which on Windows counts time asleep (on Linux and macOS it
    /// does not): there a sleep reads as time the cards proved, though no proof moved. One long
    /// enough to use up the margin of a card's work leaves the card busy until that work settles;
    /// a shorter one takes up to its length off the time the work ahead is given.
    pub fn tick(&mut self, elapsed: Duration, margin: f64) {
        for a in self.assigned.values_mut() {
            a.left = a.left.saturating_sub(elapsed);
        }
        // The config and the Settings screen hold the margin to 1..=100. One under 1 would count
        // the work down faster than the clock, and one that is no number gives no pace: count at
        // the clock's pace for the first, and not at all for the second.
        let pace = if margin.is_nan() {
            f64::INFINITY
        } else {
            margin.max(1.0)
        };
        let worked = Duration::try_from_secs_f64(elapsed.as_secs_f64() / pace).unwrap_or(elapsed);
        if worked.is_zero() {
            return;
        }
        // How far each card's count moves: `worked`, but no further than the end of its head job,
        // and not at all while a job past its margin is proving there.
        let mut moves: HashMap<String, Option<Duration>> = HashMap::new();
        for a in self.assigned.values() {
            if a.outrun {
                if let Some(device) = a.holds() {
                    moves.insert(device.to_string(), None);
                }
            } else {
                let step = moves.entry(a.device.clone()).or_insert(Some(worked));
                *step = step.map(|s| s.min(a.margin_left));
            }
        }
        for a in self.assigned.values_mut() {
            // Past its margin is for good, until it settles; the card it was planned on may move
            // on without it.
            if a.outrun {
                continue;
            }
            if let Some(&Some(step)) = moves.get(&a.device) {
                // Its count ran out before this tick's time did: outstanding past its margin.
                a.outrun = step < worked && a.margin_left == step;
                a.margin_left = a.margin_left.saturating_sub(step);
            }
        }
    }

    /// Record an admitted job against the device it was planned onto.
    ///
    /// `finish_offset` is `Admission::finishes_in` — how long until this job COMPLETES,
    /// measured from now. Not its work duration; see the field docs. It was planned behind the
    /// device's backlog as the model holds it now, so what it adds past that is its own run, and
    /// its margin count is that run behind the device's: behind the work still counted there, not
    /// behind a job that has outrun its margin (whose count has stopped, see `tick`).
    pub fn commit(&mut self, job: [u8; 32], device_id: &str, finish_offset: Duration) {
        let (mut ahead, mut margin_ahead) = (Duration::ZERO, Duration::ZERO);
        for (key, a) in &self.assigned {
            if *key != job && a.device == device_id {
                ahead = ahead.max(a.left);
                if !a.outrun {
                    margin_ahead = margin_ahead.max(a.margin_left);
                }
            }
        }
        self.assigned.insert(
            job,
            Assigned {
                device: device_id.to_string(),
                left: finish_offset,
                margin_left: margin_ahead.saturating_add(finish_offset.saturating_sub(ahead)),
                outrun: false,
                at: Where::Planned,
            },
        );
    }

    /// Where `job`'s proof is now: proving on `device` (a device id, as the slots are keyed), or on
    /// none (`None`: it waits). What a job past its margin holds (see `tick`); a job never said of
    /// is taken to be on the device it was planned on. Nothing for a job not modelled.
    pub fn proving_on(&mut self, job: &[u8; 32], device: Option<&str>) {
        if let Some(a) = self.assigned.get_mut(job) {
            a.at = device.map_or(Where::Waiting, |d| Where::On(d.to_string()));
        }
    }

    /// `job`'s margin count, for tests that look behind a held card.
    #[cfg(test)]
    fn margin_left(&self, job: &[u8; 32]) -> Option<Duration> {
        self.assigned.get(job).map(|a| a.margin_left)
    }

    /// Drop a finished (or abandoned) job. Idempotent — the brain settles jobs from several
    /// paths (completion, release, recovery) and must not need to know which ran first.
    pub fn settle(&mut self, job: &[u8; 32]) {
        self.assigned.remove(job);
    }

    /// Whether `job` is modelled.
    pub fn contains(&self, job: &[u8; 32]) -> bool {
        self.assigned.contains_key(job)
    }

    /// Jobs currently modelled as outstanding.
    pub fn outstanding(&self) -> usize {
        self.assigned.len()
    }

    /// Build the slot list for `plan_admission`: one entry per device, carrying the time
    /// until that device is FREE — i.e. the max finish offset over its jobs, not the sum.
    /// Summing finish offsets would double-count the queue wait each job already includes.
    /// Both counts of it (see [`DeviceSlot`]): a device a job past its margin is proving on reads
    /// `Duration::MAX` in the margin's.
    pub fn slots(&self, devices: &[(String, f64)]) -> Vec<DeviceSlot> {
        devices
            .iter()
            .map(|(id, tput)| {
                let mut backlog = Duration::ZERO;
                let mut margin_backlog = Duration::ZERO;
                let mut held = false;
                for a in self.assigned.values() {
                    if a.outrun {
                        held |= a.holds() == Some(id.as_str());
                    } else if a.device == *id {
                        margin_backlog = margin_backlog.max(a.margin_left);
                    }
                    if a.device == *id {
                        backlog = backlog.max(a.left);
                    }
                }
                DeviceSlot {
                    device_id: id.clone(),
                    backlog,
                    margin_backlog: if held { Duration::MAX } else { margin_backlog },
                    throughput: *tput,
                }
            })
            .collect()
    }

    /// Forget everything. For a re-anchor after the device set changes under us.
    pub fn clear(&mut self) {
        self.assigned.clear();
    }
}

#[cfg(test)]
mod model_tests {
    use super::*;

    fn job(n: u8) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[0] = n;
        k
    }

    /// A job the planner did not place goes where it would finish first; unknown, where the
    /// backlog is shortest.
    #[test]
    fn an_unplanned_job_is_placed_where_it_finishes_first() {
        let slot = |id: &str, backlog: u64, throughput: f64| DeviceSlot {
            device_id: id.to_string(),
            backlog: Duration::from_secs(backlog),
            margin_backlog: Duration::from_secs(backlog),
            throughput,
        };
        let slots = [
            slot("gpu0", 20, 3e6),
            slot("gpu1", 0, 1e6),
            slot("gpu-intel0", 5, 0.0),
        ];
        // 42M cycles: gpu0 20 + 14 = 34 s, gpu1 0 + 42 = 42 s, gpu-intel0 5 + 60 (unknown) = 65 s.
        assert_eq!(
            place(&slots, 42_000_000, Duration::from_secs(60)),
            Some(("gpu0".to_string(), Duration::from_secs(34)))
        );
        // Cycles unknown: the shortest backlog, for `unknown` more.
        assert_eq!(
            place(&slots, 0, Duration::from_secs(60)),
            Some(("gpu1".to_string(), Duration::from_secs(60)))
        );
        assert_eq!(place(&[], 1, Duration::from_secs(60)), None);

        let mut model = QueueModel::new();
        assert!(!model.contains(&job(1)));
        model.commit(job(1), "gpu0", Duration::from_secs(34));
        assert!(model.contains(&job(1)));
        model.settle(&job(1));
        assert!(!model.contains(&job(1)));
    }
    const T: f64 = 1e9;

    /// Backlog is WHEN THE DEVICE IS FREE — the max finish offset over its jobs, not a sum.
    /// Each offset already includes the queue wait ahead of it, so summing double-counts.
    #[test]
    fn backlog_is_the_time_until_the_device_is_free() {
        let mut m = QueueModel::new();
        let devs = vec![("a".to_string(), T), ("b".to_string(), T)];
        m.commit(job(1), "a", Duration::from_secs(100)); // finishes at t=100
        m.commit(job(2), "a", Duration::from_secs(150)); // queued behind it, finishes at t=150
        m.commit(job(3), "b", Duration::from_secs(30));

        let s = m.slots(&devs);
        assert_eq!(
            s[0].backlog,
            Duration::from_secs(150),
            "a is free when its LAST job ends"
        );
        assert_eq!(s[1].backlog, Duration::from_secs(30));
        // Until time passes the margin's count agrees: job 2 runs 50 s behind job 1's 100 s.
        assert_eq!(s[0].margin_backlog, Duration::from_secs(150));
        assert_eq!(s[1].margin_backlog, Duration::from_secs(30));

        m.settle(&job(2));
        assert_eq!(m.slots(&devs)[0].backlog, Duration::from_secs(100));
        m.settle(&job(2)); // idempotent: the brain settles from several paths
        assert_eq!(m.outstanding(), 2);
    }

    /// An OVERRUNNING job decays to zero in the backlog the horizon is held to, rather than
    /// shrink the usable horizon on that GPU. But it is still running, so its card is not free
    /// for a job's deadline until it settles. This test used to assert that the device was
    /// admissible again once the job had run 5x its estimate, i.e. that a job queued there would
    /// start at once: it really started whenever the overrunning one ended.
    #[test]
    fn an_overrunning_job_holds_its_card_for_deadlines_until_it_settles() {
        let mut m = QueueModel::new();
        let devs = vec![("a".to_string(), T)];
        let admit = |m: &QueueModel| {
            plan_admission(
                &m.slots(&devs),
                Duration::from_secs(300),
                100_000_000_000,
                Duration::from_secs(9999),
                1.0,
                T,
            )
        };
        m.commit(job(1), "a", Duration::from_secs(100));
        m.tick(Duration::from_secs(500), 1.5); // it ran 5x its estimate, past its margin
        let s = &m.slots(&devs)[0];
        assert_eq!(s.backlog, Duration::ZERO, "decayed, not negative or stuck");
        assert_eq!(
            s.margin_backlog,
            Duration::MAX,
            "busy for a time nothing bounds"
        );
        // Said as such, not as the healthy "horizon full" it was first reported as.
        assert_eq!(admit(&m), Err(Rejection::Overrunning));
        // ...until it settles: then the card is free at once.
        m.settle(&job(1));
        assert_eq!(m.slots(&devs)[0].margin_backlog, Duration::ZERO);
        assert!(admit(&m).is_ok());
    }

    /// Estimate error must not ACCUMULATE across jobs — the property that makes an approximate
    /// model safe to schedule against.
    #[test]
    fn estimate_error_does_not_accumulate_across_jobs() {
        let mut m = QueueModel::new();
        let devs = vec![("a".to_string(), T)];
        for i in 0..20u8 {
            m.commit(job(i), "a", Duration::from_secs(100));
            m.tick(Duration::from_secs(300), 1.5); // every job overruns 3x, past its margin
            m.settle(&job(i));
        }
        assert_eq!(m.outstanding(), 0);
        assert_eq!(m.slots(&devs)[0].backlog, Duration::ZERO);
        assert_eq!(m.slots(&devs)[0].margin_backlog, Duration::ZERO);
    }

    /// A device with no assigned work reports an empty backlog, not a missing entry — the
    /// planner must see every device.
    #[test]
    fn every_device_appears_even_with_no_work() {
        let m = QueueModel::new();
        let devs = vec![("a".to_string(), T), ("b".to_string(), 0.0)];
        let s = m.slots(&devs);
        assert_eq!(s.len(), 2);
        assert!(s
            .iter()
            .all(|d| d.backlog == Duration::ZERO && d.margin_backlog == Duration::ZERO));
    }
}

#[cfg(test)]
mod fallback_tests {
    use super::*;

    /// An INFINITE fallback must never be treated as "infinitely fast".
    ///
    /// The caller computes its fallback as a `min`-fold over known GPU throughputs, and an
    /// empty fold yields `f64::INFINITY`. If that reached the planner, `cycles / INFINITY` is
    /// zero, every job would look instantaneous, and admission would be unbounded — strictly
    /// worse than the cpu-skewed average it replaced. The caller collapses non-finite to 0.0;
    /// this pins that the planner refuses BOTH, so neither side can regress alone.
    #[test]
    fn a_non_finite_or_zero_fallback_refuses_rather_than_admitting_everything() {
        let unbenchmarked = [DeviceSlot {
            device_id: "gpu0".into(),
            backlog: Duration::ZERO,
            margin_backlog: Duration::ZERO,
            throughput: 0.0,
        }];
        for bad in [0.0_f64, -1.0] {
            assert_eq!(
                plan_admission(
                    &unbenchmarked,
                    Duration::from_secs(300),
                    100_000_000_000,
                    Duration::from_secs(9999),
                    1.0,
                    bad
                ),
                Err(Rejection::NoUsableDevice),
                "fallback {bad} must refuse, not admit"
            );
        }
        // And the pathological ones, refused here too: an infinite fallback used to admit with a
        // zero-length estimate, and one that is not a number panicked the conversion. The
        // caller's own guard is no longer the only one.
        for bad in [f64::INFINITY, f64::NAN] {
            assert_eq!(
                plan_admission(
                    &unbenchmarked,
                    Duration::from_secs(300),
                    100_000_000_000,
                    Duration::from_secs(9999),
                    1.0,
                    bad
                ),
                Err(Rejection::NoUsableDevice),
                "fallback {bad} must refuse, not admit"
            );
        }
    }

    /// A rate too small to be one (1e-12 cycles a second, as a saved benchmark or a proof's own
    /// figures may carry) is an estimate that fits no deadline, in the planner and in `place`.
    /// Both used to panic on it, in the task that decides every claim.
    #[test]
    fn a_rate_too_small_to_be_one_panics_nothing() {
        let slow = [DeviceSlot {
            device_id: "gpu0".into(),
            backlog: Duration::ZERO,
            margin_backlog: Duration::ZERO,
            throughput: 1e-12,
        }];
        for margin in [1.2, f64::NAN, -1.0] {
            assert_eq!(
                plan_admission(
                    &slow,
                    Duration::from_secs(300),
                    50_000_000,
                    Duration::from_secs(9999),
                    margin,
                    0.0
                ),
                Err(Rejection::DeadlineInfeasible),
                "margin {margin}"
            );
        }
        let (device, finish) = place(&slow, 50_000_000, Duration::from_secs(60)).unwrap();
        assert_eq!(device, "gpu0");
        assert!(finish > Duration::from_secs(9999));
    }

    /// The fallback must be PESSIMISTIC — the slowest known card, not an average that includes
    /// CPU rows. Measured on this rig: average_throughput() = 3.03M c/s vs the 4090's actual
    /// 1.44M, i.e. 2.11x optimistic, which halves the estimate and admits work that cannot
    /// finish.
    #[test]
    fn a_pessimistic_fallback_refuses_work_an_optimistic_one_would_admit() {
        let unbenchmarked = [DeviceSlot {
            device_id: "gpu9".into(),
            backlog: Duration::ZERO,
            margin_backlog: Duration::ZERO,
            throughput: 0.0,
        }];
        // 200M cycles: 66s at 3.03M c/s, 139s at 1.44M c/s. (Throughputs here are
        // ~1.4-3.0 MILLION cycles/s, so 200 BILLION would be ~18 hours — an easy
        // three-zero slip, and the reason this test asserts both directions.)
        let cycles = 200_000_000u64;
        let deadline = Duration::from_secs(100); // between the two
        assert!(
            plan_admission(
                &unbenchmarked,
                Duration::from_secs(300),
                cycles,
                deadline,
                1.0,
                3_030_000.0
            )
            .is_ok(),
            "the optimistic (cpu-skewed) fallback WOULD have admitted this"
        );
        assert_eq!(
            plan_admission(
                &unbenchmarked,
                Duration::from_secs(300),
                cycles,
                deadline,
                1.0,
                1_440_000.0
            ),
            Err(Rejection::DeadlineInfeasible),
            "the slowest-GPU fallback correctly refuses it"
        );
    }
}

#[cfg(test)]
mod depth_tests {
    use super::*;

    fn job(n: u8) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[0] = n;
        k
    }
    const T: f64 = 1e9;
    const CYCLES_100S: u64 = 100_000_000_000;

    /// THE R1 REGRESSION. Nothing previously ticked a device holding TWO jobs, which is the
    /// feature's own steady state and the only place the bug lived.
    ///
    /// With work-duration entries and a summing fold, a device holding k jobs shed k seconds
    /// of modelled backlog per wall second: two 100s jobs read 200s at t=0 and ZERO at t=100,
    /// when the truth is 100s. The planner then admitted a third job as if the device were
    /// free, and it missed its deadline — collateral lost outright, since `releaseJob` reverts
    /// past the lock deadline.
    #[test]
    fn a_device_holding_two_jobs_decays_at_exactly_one_x_wall_clock() {
        let mut m = QueueModel::new();
        let devs = vec![("a".to_string(), T)];
        m.commit(job(1), "a", Duration::from_secs(100)); // finishes at t=100
        m.commit(job(2), "a", Duration::from_secs(200)); // queued behind it, ends t=200

        assert_eq!(
            m.slots(&devs)[0].backlog,
            Duration::from_secs(200),
            "free at t=200"
        );
        m.tick(Duration::from_secs(100), 1.5);
        let s = &m.slots(&devs)[0];
        assert_eq!(
            s.backlog,
            Duration::from_secs(100),
            "after 100s the device is still 100s from free — NOT zero"
        );
        // The margin's count runs at 1/1.5 of the clock, ONCE for the device too: 200 - 66.7 s.
        assert!(
            (s.margin_backlog.as_secs_f64() - 133.333).abs() < 0.01,
            "{:?}",
            s.margin_backlog
        );
    }

    /// The consequence, end to end: at t=100 a job needing 100s against a 160s window must be
    /// REFUSED, because it would not start until t=100 and would finish at t=200.
    #[test]
    fn a_third_job_is_refused_while_the_device_is_genuinely_busy() {
        let mut m = QueueModel::new();
        let devs = vec![("a".to_string(), T)];
        m.commit(job(1), "a", Duration::from_secs(100));
        m.commit(job(2), "a", Duration::from_secs(200));
        m.tick(Duration::from_secs(100), 1.0);

        assert_eq!(
            plan_admission(
                &m.slots(&devs),
                Duration::from_secs(300),
                CYCLES_100S,
                Duration::from_secs(160), // its whole window
                1.0,
                T
            ),
            Err(Rejection::DeadlineInfeasible),
            "starts at t=100, finishes at t=200, window is 160s"
        );
    }

    /// Self-correction must survive the semantics change: an overrunning job still decays to
    /// zero in the backlog the horizon is held to, and it holds its card for deadlines only until
    /// it settles (it used to free the card for them too, while it ran: see `model_tests`).
    #[test]
    fn overrun_still_self_corrects_under_finish_offset_semantics() {
        let mut m = QueueModel::new();
        let devs = vec![("a".to_string(), T)];
        m.commit(job(1), "a", Duration::from_secs(100));
        m.tick(Duration::from_secs(500), 1.5);
        assert_eq!(m.slots(&devs)[0].backlog, Duration::ZERO);
        assert_eq!(m.slots(&devs)[0].margin_backlog, Duration::MAX);
        m.settle(&job(1));
        assert_eq!(m.slots(&devs)[0].margin_backlog, Duration::ZERO);
    }
}

#[cfg(test)]
mod margin_tests {
    use super::*;

    const SEC: fn(u64) -> Duration = Duration::from_secs;
    const T: f64 = 1e9;

    fn job(n: u8) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[0] = n;
        k
    }

    /// What the old rule admitted: 900 s of work queued, a 60 s job, a 1000 s window, margin 1.5
    /// (900 + 1.5 x 60 = 990 < 1000). With every duration 1.1x long it finished at 1056 s. With the
    /// margin over all of it, it needs 1.5 x 960 = 1440 s, and then finishes in time at 1.5x too.
    #[test]
    fn a_slowdown_inside_the_margin_cannot_strand_a_queued_job() {
        let slots = [DeviceSlot {
            device_id: "a".into(),
            backlog: SEC(900),
            margin_backlog: SEC(900),
            throughput: T,
        }];
        let job_60s = 60_000_000_000;
        for window in [1000, 1440] {
            assert_eq!(
                plan_admission(&slots, SEC(1800), job_60s, SEC(window), 1.5, T),
                Err(Rejection::DeadlineInfeasible),
                "window {window}"
            );
        }
        let a = plan_admission(&slots, SEC(1800), job_60s, SEC(1441), 1.5, T).unwrap();
        assert_eq!((a.starts_in, a.finishes_in), (SEC(900), SEC(960)));
    }

    /// A card whose job has run past its estimate is still proving: a job queued there starts
    /// when that one ends, not now. 600 s committed and 610 s gone: a 200 s job with a 310 s window
    /// (1.5 x 200 = 300 < 310) used to be admitted to start at once. At margin 1.5 the running job
    /// may take up to 900 s, so 193 s of it are still ahead of the new one; at margin 1 it has
    /// outrun its margin, and its card takes no queued job until it settles (said as such: it was
    /// reported as the healthy "horizon full" at first).
    #[test]
    fn a_card_still_proving_past_its_estimate_is_not_read_as_free() {
        let devs = vec![("a".to_string(), T)];
        let job_200s = 200_000_000_000;
        for (margin, refused) in [
            (1.5, Rejection::DeadlineInfeasible),
            (1.0, Rejection::Overrunning),
        ] {
            let mut m = QueueModel::new();
            m.commit(job(1), "a", SEC(600));
            m.tick(SEC(610), margin);
            assert_eq!(m.slots(&devs)[0].backlog, Duration::ZERO, "margin {margin}");
            assert_eq!(
                plan_admission(&m.slots(&devs), SEC(1800), job_200s, SEC(310), margin, T),
                Err(refused),
                "margin {margin}"
            );
            m.settle(&job(1));
            assert!(
                plan_admission(&m.slots(&devs), SEC(1800), job_200s, SEC(310), margin, T).is_ok(),
                "margin {margin}"
            );
        }
    }

    /// The part of the work ahead that a slow card has already spent is covered too: 400 s into a
    /// 600 s job, a card 1.5x slow has done 267 s of it, not 400. Taking the 200 s left at the
    /// clock's pace, a 200 s job in a 700 s window passed even with the margin over both
    /// (1.5 x (200 + 200) = 600), and at 1.4x it ended at 720 s.
    #[test]
    fn the_part_of_the_work_ahead_already_done_is_covered_too() {
        let mut m = QueueModel::new();
        let devs = vec![("a".to_string(), T)];
        m.commit(job(1), "a", SEC(600));
        m.tick(SEC(400), 1.5);
        let s = &m.slots(&devs)[0];
        assert_eq!(s.backlog, SEC(200));
        assert!(
            (s.margin_backlog.as_secs_f64() - 333.333).abs() < 0.01,
            "{:?}",
            s.margin_backlog
        );
        // 1.5 x (333.3 + 200) = 800 s.
        let job_200s = 200_000_000_000;
        for window in [700, 799] {
            assert!(
                plan_admission(&m.slots(&devs), SEC(1800), job_200s, SEC(window), 1.5, T).is_err(),
                "window {window}"
            );
        }
        let a = plan_admission(&m.slots(&devs), SEC(1800), job_200s, SEC(801), 1.5, T).unwrap();
        // Expected to start when the running job ends at its estimate: what the horizon and the
        // caller's backlog see.
        assert_eq!((a.starts_in, a.finishes_in), (SEC(200), SEC(400)));
    }

    /// The guarantee over time: every job the planner admits meets its deadline while every job
    /// on its card runs up to the margin times its estimate. Jobs arrive while the work ahead is
    /// part done, each with the shortest window admitted; the card runs every one at `k` times its
    /// estimate, and each is settled when it really ends, as the brain does.
    #[test]
    fn every_admitted_job_meets_its_deadline_at_any_slowdown_up_to_the_margin() {
        fn advance(m: &mut QueueModel, clock: &mut f64, to: f64, margin: f64) {
            m.tick(Duration::from_secs_f64((to - *clock).max(0.0)), margin);
            *clock = to;
        }
        let margin = 1.5;
        let devs = vec![("a".to_string(), T)];
        // (arrival, estimate), seconds.
        let arrivals = [
            (0u64, 600u64),
            (100, 200),
            (350, 300),
            (700, 100),
            (720, 50),
            (1500, 400),
        ];
        for k in [0.5, 1.0, 1.25, 1.5] {
            let mut m = QueueModel::new();
            let mut clock = 0.0;
            let mut free_at = 0.0_f64;
            let mut running: Vec<(u8, f64)> = Vec::new(); // (job, real end), first ending first
            for (i, &(at, est)) in arrivals.iter().enumerate() {
                while let Some(&(j, end)) = running.first() {
                    if end > at as f64 {
                        break;
                    }
                    advance(&mut m, &mut clock, end, margin);
                    m.settle(&job(j));
                    running.remove(0);
                }
                advance(&mut m, &mut clock, at as f64, margin);
                let slots = m.slots(&devs);
                let need = (slots[0].margin_backlog.as_secs_f64() + est as f64) * margin;
                // The shortest whole-second window it is admitted with.
                let (window, a) = (need.floor() as u64..=need.ceil() as u64 + 1)
                    .find_map(|w| {
                        plan_admission(&slots, SEC(1800), est * 1_000_000_000, SEC(w), margin, T)
                            .ok()
                            .map(|a| (w, a))
                    })
                    .unwrap_or_else(|| panic!("k {k}: job {i} not admitted"));
                m.commit(job(i as u8), "a", a.finishes_in);
                let end = free_at.max(at as f64) + k * est as f64;
                free_at = end;
                running.push((i as u8, end));
                let deadline = (at + window) as f64;
                assert!(
                    end <= deadline + 1e-6,
                    "k {k}: job {i} ends at {end:.1} s, its deadline is {deadline} s"
                );
            }
        }
    }

    /// Work queued behind a job that has outrun its margin has not started: it does not count
    /// down while that job runs on, and its whole run is ahead when that job settles. A job put on
    /// that card meanwhile (the planner refuses the card; `place` may put an unplanned job there)
    /// joins behind the work still counted.
    #[test]
    fn work_queued_behind_an_outrun_job_waits_for_it() {
        let mut m = QueueModel::new();
        let devs = vec![("a".to_string(), T)];
        m.commit(job(1), "a", SEC(100));
        m.commit(job(2), "a", SEC(250)); // 150 s behind it
        m.tick(SEC(160), 1.5); // 106.7 s at the margin's pace: job 1 is past its margin
        assert_eq!(m.slots(&devs)[0].margin_backlog, Duration::MAX);
        m.tick(SEC(1000), 1.5); // job 1 runs on, job 2 has not started
        let placed = m.slots(&devs)[0].backlog + SEC(40); // as `place` puts a 40 s job
        m.commit(job(3), "a", placed);
        m.settle(&job(1));
        // Job 2's whole run, and job 3's behind it.
        assert_eq!(m.slots(&devs)[0].margin_backlog, SEC(190));
        // A 100 s job then needs 1.5 x (190 + 100) = 435 s.
        let job_100s = 100_000_000_000;
        assert!(plan_admission(&m.slots(&devs), SEC(1800), job_100s, SEC(435), 1.5, T).is_err());
        assert!(plan_admission(&m.slots(&devs), SEC(1800), job_100s, SEC(436), 1.5, T).is_ok());
    }

    /// A job past its margin holds the card its proof is running on, and no card while it waits:
    /// counted against the card it was planned on, it held an idle card for every job, RISC Zero
    /// ones included, while an SP1 job planned there waited for its backend's turn behind the
    /// SP1 proof on the other card, or while its retry ran on another card. The work planned on
    /// the card it does hold waits behind it there; the work on the card it left moves on. A job
    /// nothing has been said of is taken to be where it was planned, as before.
    #[test]
    fn a_job_past_its_margin_holds_the_card_it_proves_on_and_none_while_it_waits() {
        let devs = vec![("a".to_string(), T), ("b".to_string(), T)];
        let held = |m: &QueueModel| -> Vec<bool> {
            m.slots(&devs)
                .iter()
                .map(|s| s.margin_backlog == Duration::MAX)
                .collect()
        };
        let job_100s = 100_000_000_000;
        let mut m = QueueModel::new();
        m.commit(job(1), "a", SEC(100));
        m.commit(job(2), "a", SEC(250)); // 150 s behind it on a
        m.commit(job(3), "b", SEC(300));
        m.tick(SEC(200), 1.5); // 133.3 s at the margin's pace: job 1 is past its margin
        assert_eq!(
            held(&m),
            [true, false],
            "nothing said: it is where it was planned"
        );
        // Waiting for its turn: no card held, and `a` takes the next job.
        m.proving_on(&job(1), None);
        assert_eq!(held(&m), [false, false]);
        assert!(
            plan_admission(&m.slots(&devs)[..1], SEC(1800), job_100s, SEC(9999), 1.5, T).is_ok()
        );
        // Its retry runs on `b`: `b` is held and its own work waits; `a`'s moves on.
        m.proving_on(&job(1), Some("b"));
        assert_eq!(held(&m), [false, true]);
        let b_before = m.margin_left(&job(3));
        m.tick(SEC(30), 1.5); // 20 s at the margin's pace
        assert_eq!(m.margin_left(&job(3)), b_before, "waits behind it on b");
        assert_eq!(m.slots(&devs)[0].margin_backlog, SEC(130), "a moved on");
        assert_eq!(
            plan_admission(&m.slots(&devs)[1..], SEC(1800), job_100s, SEC(9999), 1.5, T),
            Err(Rejection::Overrunning),
            "the only card it could take is held: not the healthy 'horizon full'"
        );
        m.settle(&job(1));
        assert_eq!(held(&m), [false, false]);
        assert_eq!(Some(m.slots(&devs)[1].margin_backlog), b_before);
    }

    /// The planner says why it has no room: a card full to the horizon is the healthy steady
    /// state; one held by a job past its margin is a proof running long, and wins when both.
    #[test]
    fn no_room_says_whether_a_card_is_held_by_a_job_past_its_margin() {
        let full = DeviceSlot {
            device_id: "a".into(),
            backlog: SEC(400),
            margin_backlog: SEC(400),
            throughput: T,
        };
        let held = DeviceSlot {
            device_id: "b".into(),
            backlog: Duration::ZERO,
            margin_backlog: Duration::MAX,
            throughput: T,
        };
        let job_100s = 100_000_000_000;
        let plan =
            |slots: &[DeviceSlot]| plan_admission(slots, SEC(300), job_100s, SEC(9999), 1.5, T);
        assert_eq!(
            plan(std::slice::from_ref(&full)),
            Err(Rejection::HorizonFull)
        );
        assert_eq!(
            plan(std::slice::from_ref(&held)),
            Err(Rejection::Overrunning)
        );
        assert_eq!(plan(&[full, held]), Err(Rejection::Overrunning));
    }

    /// The margin is held to 1..=100 before it gets here; a margin that is no margin counts the
    /// work down no faster than the clock (one that is no number, not at all: nothing is admitted
    /// with it anyway), and no clock reading panics.
    #[test]
    fn a_margin_that_is_no_margin_counts_no_faster_than_the_clock() {
        let mut m = QueueModel::new();
        let devs = vec![("a".to_string(), T)];
        m.commit(job(1), "a", SEC(100));
        m.tick(SEC(30), f64::NAN);
        assert_eq!(m.slots(&devs)[0].margin_backlog, SEC(100));
        m.tick(SEC(30), 0.5);
        assert_eq!(m.slots(&devs)[0].margin_backlog, SEC(70));
        m.tick(SEC(30), f64::INFINITY);
        assert_eq!(m.slots(&devs)[0].margin_backlog, SEC(70));
        m.tick(Duration::MAX, 1.5);
        let s = &m.slots(&devs)[0];
        assert_eq!(
            (s.backlog, s.margin_backlog),
            (Duration::ZERO, Duration::MAX)
        );
    }
}

#[cfg(test)]
mod earned_headroom_tests {
    use super::*;

    /// The look-ahead ceiling must be EARNED per job, not granted per tick.
    ///
    /// The caller triples its claim ceiling when the planner is active (a per-TICK predicate:
    /// horizon set and gpu benchmark rows present), but a job with no declared cycle count
    /// bypasses `plan_admission` entirely (a per-JOB predicate). On the only market ever
    /// observed — 298/298 jobs declaring zero cycles — that combination gave 3x claim depth
    /// with NO admission checking at all, strictly worse than the feature being off.
    ///
    /// This pins the rule at the level this crate owns: a job the planner never admitted has
    /// no `Admission`, so the caller must not count it against look-ahead headroom. The
    /// caller-side guard is `in_flight.len() < max_concurrent` on the bypass branch.
    #[test]
    fn an_unplanned_job_yields_no_admission_to_justify_headroom() {
        // "Unmeasurable" reaches the planner as zero cycles, which must never admit.
        let idle = [DeviceSlot {
            device_id: "gpu0".into(),
            backlog: Duration::ZERO,
            margin_backlog: Duration::ZERO,
            throughput: 1e9,
        }];
        assert_eq!(
            plan_admission(
                &idle,
                Duration::from_secs(300),
                0,
                Duration::from_secs(9999),
                1.0,
                1e9
            ),
            Err(Rejection::NoUsableDevice),
            "a job with no cycle count must produce no Admission — so the caller has nothing \
             to justify the tripled ceiling with, and must fall back to max_concurrent"
        );
    }

    /// A model that under-reports because bypassed jobs were never committed must not be
    /// planned against: an occupied device would look idle and the planner would place a job
    /// at `starts_in = 0` that actually starts when the running proof ends.
    #[test]
    fn an_empty_model_makes_an_occupied_device_look_idle() {
        let m = QueueModel::new(); // two bypassed jobs are running, none committed
        let devs = vec![("gpu0".to_string(), 1e9)];
        assert_eq!(
            m.slots(&devs)[0].backlog,
            Duration::ZERO,
            "this is WHY the caller must refuse to plan when outstanding() != in_flight.len()"
        );
    }
}
