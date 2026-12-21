//! One Keccak stage per claim. Jobs whose statements share a claim digest (the same image id and
//! journal: a FULL and a FIELDS job on one statement, say) need one fact on the Facts registry, so
//! they share one Keccak stage and one session: the first to reach the stage runs it (the CPU
//! unit's `Rewrap`, the host check, the upload), the others wait for its fact and then fulfil
//! citing it. A waiting job takes the stage over when the one running it fails or is abandoned
//! (its lifecycle returned without the fact), so a failure costs the claim one stage, never the
//! fact. Keyed by (Facts registry, claim): a claim's jobs on routes to different registries are
//! staged apart.
//!
//! - **Deadlines.** A waiting job waits until its own stage deadline, then fails like a stage that
//!   ran out of time (its job is released); meanwhile it polls the registry, so a fact written by
//!   anyone ends the wait too.
//! - **The plan.** The job running the stage withholds the last query (the unbound plan) unless
//!   every job sharing the claim when the stage starts is bound, so a bound job never publishes a
//!   whole opening for an unbound job of its claim.
//! - **Restarts.** Nothing here is persisted: after a restart the recovered locks reach the stage
//!   again and the first to arrive runs it (its first step reads the registry, so a fact written
//!   before the restart ends it at once). Which job leads does not matter: the stage resumes the
//!   session any job of the claim recorded before the restart (its seal, found through the claim
//!   index beside the jobs' seals, and its transactions, on the uploader key that recorded them)
//!   rather than starting another.
//! - **The uploader.** It also uploads one session per (registry, claim) at a time; with this
//!   module in front that lock is never contended, and stays as a safety net for any other caller.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use alloy::primitives::{Address, B256};
use anyhow::{bail, Context, Result};
use tokio::sync::watch;
use zkminer_chain::auction::ProofSystem;
use zkminer_chain::client::ChainClient;
use zkminer_chain::deployment::KeccakStarkRoute;

use super::pq::{self, StageReport};

/// How often a waiting job reads the registry for its claim's fact (a fact anyone wrote).
const FACT_POLL: Duration = Duration::from_secs(30);

/// Where a claim's stage stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// No job runs it: the next to look takes it.
    Vacant,
    /// `job` runs it.
    Running { job: B256 },
    /// Its fact is on the registry, at `block`.
    Done { block: u64 },
}

struct Slot {
    state: watch::Sender<Stage>,
    /// The jobs registered for the claim (running or waiting), each with whether it is bound.
    members: Mutex<HashMap<B256, bool>>,
}

impl Slot {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: watch::channel(Stage::Vacant).0,
            members: Mutex::new(HashMap::new()),
        })
    }

    fn stage(&self) -> Stage {
        *self.state.borrow()
    }

    fn members(&self) -> std::sync::MutexGuard<'_, HashMap<B256, bool>> {
        self.members.lock().unwrap_or_else(|p| p.into_inner())
    }
}

type Key = (Address, B256);

/// The claims whose stage is running or vacated with jobs waiting.
#[derive(Default)]
pub(super) struct Stages {
    slots: Mutex<HashMap<Key, Arc<Slot>>>,
}

/// The process's stages.
static STAGES: LazyLock<Arc<Stages>> = LazyLock::new(|| Arc::new(Stages::default()));

/// How many claims' stages run now in this process (the CPU unit's queue ahead of a new one).
pub(super) fn running() -> usize {
    STAGES.running()
}

/// How a job joined its claim's stage.
pub(super) enum Joined {
    /// It runs the stage.
    Lead(Lead),
    /// Another job runs it.
    Wait(Wait),
}

/// The job running a claim's stage. Dropped without [`Lead::finish`], it vacates the stage and a
/// waiting job takes it over.
pub(super) struct Lead {
    stages: Arc<Stages>,
    key: Key,
    slot: Arc<Slot>,
    job: B256,
    finished: bool,
}

/// A job waiting for another's stage.
pub(super) struct Wait {
    stages: Arc<Stages>,
    key: Key,
    slot: Arc<Slot>,
    job: B256,
    rx: watch::Receiver<Stage>,
    promoted: bool,
}

/// What a wait came to.
pub(super) enum Next {
    /// The fact exists, at this block.
    Done(u64),
    /// The stage was vacated: this job runs it now.
    Lead(Lead),
}

impl Stages {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Key, Arc<Slot>>> {
        self.slots.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Register `job` (`bound`: a bound or NONE-binding job) for its claim's stage on `facts`.
    pub(super) fn join(
        self: &Arc<Self>,
        facts: Address,
        claim: B256,
        job: B256,
        bound: bool,
    ) -> Joined {
        let key = (facts, claim);
        let mut slots = self.lock();
        // A vacated stage nobody waits for is forgotten.
        slots.retain(|_, s| !(s.stage() == Stage::Vacant && s.state.receiver_count() == 0));
        let slot = slots.entry(key).or_insert_with(Slot::new).clone();
        slot.members().insert(job, bound);
        match slot.stage() {
            Stage::Running { job: other } if other != job => Joined::Wait(Wait {
                stages: self.clone(),
                key,
                rx: slot.state.subscribe(),
                slot,
                job,
                promoted: false,
            }),
            _ => {
                slot.state.send_replace(Stage::Running { job });
                Joined::Lead(Lead {
                    stages: self.clone(),
                    key,
                    slot,
                    job,
                    finished: false,
                })
            }
        }
    }

    /// How many claims' stages are running now (each a `Rewrap` on the CPU unit, or an upload).
    pub(super) fn running(&self) -> usize {
        self.lock()
            .values()
            .filter(|s| matches!(s.stage(), Stage::Running { .. }))
            .count()
    }
}

impl Lead {
    /// Whether the stage may use the bound plan (nothing withheld): every job registered for the
    /// claim now is bound.
    pub(super) fn plan_bound(&self) -> bool {
        self.slot.members().values().all(|b| *b)
    }

    /// The fact is on the registry at `block`: every waiting job fulfils citing it.
    pub(super) fn finish(mut self, block: u64) {
        self.finished = true;
        let mut slots = self.stages.lock();
        self.slot.state.send_replace(Stage::Done { block });
        self.slot.members().remove(&self.job);
        if slots
            .get(&self.key)
            .is_some_and(|s| Arc::ptr_eq(s, &self.slot))
        {
            // Later jobs of the claim find the fact on the registry.
            slots.remove(&self.key);
        }
    }
}

impl Drop for Lead {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let mut slots = self.stages.lock();
        self.slot.members().remove(&self.job);
        if self.slot.stage() == (Stage::Running { job: self.job }) {
            self.slot.state.send_replace(Stage::Vacant);
        }
        if self.slot.state.receiver_count() == 0
            && slots
                .get(&self.key)
                .is_some_and(|s| Arc::ptr_eq(s, &self.slot))
        {
            slots.remove(&self.key);
        }
    }
}

impl Wait {
    /// The job running the stage now, if one is.
    pub(super) fn leader(&self) -> Option<B256> {
        match self.slot.stage() {
            Stage::Running { job } => Some(job),
            _ => None,
        }
    }

    /// Wait for the fact, or for the stage to be vacated (then this job takes it). Cancel-safe.
    pub(super) async fn next(&mut self) -> Next {
        loop {
            let seen = *self.rx.borrow_and_update();
            match seen {
                Stage::Done { block } => return Next::Done(block),
                Stage::Vacant => {
                    let _slots = self.stages.lock();
                    if self.slot.stage() == Stage::Vacant {
                        self.slot
                            .state
                            .send_replace(Stage::Running { job: self.job });
                        self.promoted = true;
                        return Next::Lead(Lead {
                            stages: self.stages.clone(),
                            key: self.key,
                            slot: self.slot.clone(),
                            job: self.job,
                            finished: false,
                        });
                    }
                }
                Stage::Running { .. } => {}
            }
            // The sender lives in the slot this wait holds, so this never closes; if it did, the
            // state it left is read again above.
            if self.rx.changed().await.is_err() {
                tokio::time::sleep(FACT_POLL).await;
            }
        }
    }
}

impl Drop for Wait {
    fn drop(&mut self) {
        if self.promoted {
            return;
        }
        let mut slots = self.stages.lock();
        self.slot.members().remove(&self.job);
        // This wait's receiver is still counted.
        if self.slot.stage() == Stage::Vacant
            && self.slot.state.receiver_count() <= 1
            && slots
                .get(&self.key)
                .is_some_and(|s| Arc::ptr_eq(s, &self.slot))
        {
            slots.remove(&self.key);
        }
    }
}

/// How a job's Keccak stage was served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Served {
    /// It ran the stage.
    Ran,
    /// It waited for the stage `leader` ran.
    Shared { leader: B256 },
    /// The fact was on the registry already when it looked (another job of this claim, or anyone's),
    /// or appeared there while it waited.
    FactFound,
}

impl Served {
    /// For the `PQ-TIMING` line.
    pub(super) fn label(&self) -> String {
        match self {
            Served::Ran => "ran".into(),
            Served::Shared { leader } => format!("shared:{}", short(*leader)),
            Served::FactFound => "fact".into(),
        }
    }
}

/// The fulfil's `proofBytes` for a fact that already exists: the single leg's selector, or the
/// hybrid's 260-byte Groth16 seal (which the caller checked).
fn proof_bytes(ps: ProofSystem, route: KeccakStarkRoute, groth16_seal: &[u8]) -> Result<Vec<u8>> {
    Ok(match ps {
        ProofSystem::Risc0KeccakStark => route
            .selector
            .context("the single-leg adapter's selector was not verified")?
            .to_vec(),
        ProofSystem::Risc0Hybrid => groth16_seal.to_vec(),
        _ => bail!("{} is not a Keccak STARK id", ps.label()),
    })
}

/// [`pq::keccak_stark_stage`], once per claim (see the module docs): returns the fulfil's
/// `proofBytes`, the stage's report (empty for a job that waited) and how it was served.
#[allow(clippy::too_many_arguments)]
pub(super) async fn keccak_stark_stage(
    pool: &'static zkminer_prover::dispatcher::WorkerPool,
    client: &ChainClient,
    job_id: B256,
    ps: ProofSystem,
    route: KeccakStarkRoute,
    image_id: B256,
    journal: &[u8],
    succinct: Vec<u8>,
    groth16_seal: &[u8],
    bound: bool,
    deadline: Instant,
) -> Result<(Vec<u8>, StageReport, Served)> {
    let claim = pq::claim_digest(image_id, journal);
    let mut succinct = Some(succinct);
    let mut joined = STAGES.join(route.facts, claim, job_id, bound);
    loop {
        let lead = match joined {
            Joined::Lead(lead) => lead,
            Joined::Wait(mut wait) => {
                let leader = wait.leader();
                tracing::info!(
                    "{}: waits for the Keccak stage of {} for claim {claim} (one stage and one \
                     session per claim)",
                    short(job_id),
                    leader.map_or_else(|| "another job".to_string(), short)
                );
                let mut poll =
                    tokio::time::interval_at(tokio::time::Instant::now() + FACT_POLL, FACT_POLL);
                let next = loop {
                    tokio::select! {
                        n = wait.next() => break n,
                        _ = poll.tick() => {
                            match zkminer_chain::pq_session::verified_at(
                                client, route.facts, claim, None,
                            )
                            .await
                            {
                                Ok(b) if b != 0 => break Next::Done(b),
                                Ok(_) => {}
                                Err(e) => tracing::debug!(
                                    "{}: reading the fact for claim {claim}: {e:#}",
                                    short(job_id)
                                ),
                            }
                        }
                        _ = tokio::time::sleep_until(deadline.into()) => bail!(
                            "the Keccak stage {} runs for claim {claim} did not write its fact \
                             before this job's stage deadline",
                            leader.map_or_else(|| "another job".to_string(), short)
                        ),
                    }
                };
                match next {
                    Next::Lead(lead) => {
                        tracing::warn!(
                            "{}: the Keccak stage for claim {claim} was given up by {}: taking \
                             it over",
                            short(job_id),
                            leader.map_or_else(|| "another job".to_string(), short)
                        );
                        lead
                    }
                    Next::Done(block) => {
                        drop(wait);
                        // Pinned at the fact's block, as before any fulfil.
                        let mut fact = 0;
                        for attempt in 0..3 {
                            match zkminer_chain::pq_session::verified_at(
                                client,
                                route.facts,
                                claim,
                                Some(block),
                            )
                            .await
                            {
                                Ok(b) => {
                                    fact = b;
                                    break;
                                }
                                Err(e) if attempt < 2 => {
                                    tracing::debug!(
                                        "{}: the pinned fact read at block {block}: {e:#}",
                                        short(job_id)
                                    );
                                    tokio::time::sleep(Duration::from_secs(4)).await;
                                }
                                Err(e) => return Err(e.context("the pinned fact read")),
                            }
                        }
                        if fact == 0 {
                            // The registry does not show it at that block: stage it anew (its first
                            // step reads the registry again).
                            tracing::warn!(
                                "{}: no fact for claim {claim} at block {block}: staging it",
                                short(job_id)
                            );
                            joined = STAGES.join(route.facts, claim, job_id, bound);
                            continue;
                        }
                        let served = match leader {
                            Some(leader) => Served::Shared { leader },
                            None => Served::FactFound,
                        };
                        tracing::info!(
                            "{}: claim {claim}'s fact is on the registry (block {fact}), from \
                             the Keccak stage of {}: no stage or session of its own",
                            short(job_id),
                            leader.map_or_else(|| "another job".to_string(), short)
                        );
                        let report = StageReport {
                            fact_block: fact,
                            ..StageReport::default()
                        };
                        return Ok((proof_bytes(ps, route, groth16_seal)?, report, served));
                    }
                }
            }
        };
        let plan_bound = lead.plan_bound();
        if bound && !plan_bound {
            tracing::info!(
                "{}: an unbound job shares claim {claim}: its session withholds the last query",
                short(job_id)
            );
        }
        let succinct = succinct
            .take()
            .context("the succinct receipt was already used")?;
        let staged = pq::keccak_stark_stage(
            pool,
            client,
            job_id,
            ps,
            route,
            image_id,
            journal,
            succinct,
            groth16_seal,
            plan_bound,
            deadline,
        )
        .await;
        return match staged {
            Ok((bytes, report)) => {
                lead.finish(report.fact_block);
                // The stage's first step found the fact already written: nothing ran.
                let served = if report.rewraps == 0 && report.txs.is_empty() {
                    Served::FactFound
                } else {
                    Served::Ran
                };
                Ok((bytes, report, served))
            }
            // Dropping `lead` vacates the stage: a waiting job takes it over.
            Err(e) => Err(e),
        };
    }
}

/// After a job's Keccak stage, inline or witness: the claim gate learns its timings and that the
/// job's fact is read back, and the log gets its `PQ-TIMING` line (`proof`: its GPU proof's time;
/// `total`: the stage's wall time) and a `PQ-TX` line per session transaction.
pub(super) fn note_stage_done(
    job_id: B256,
    ps: ProofSystem,
    served: Served,
    report: &StageReport,
    proof: Duration,
    total: Duration,
) {
    super::pq_gate::note_stage(report);
    super::pq_gate::note_verified(job_id);
    let gas: u64 = report.txs.iter().map(|t| t.gas_used).sum();
    tracing::info!(
        "PQ-TIMING {} {}: stage={} gpu_proof={:.1}s rewrap_wall={:.1}s unit_stage={:.1}s \
         grind={:.1}s grind_on={} host_check={:.2}s upload={:.1}s session_txs={} session_gas={} \
         fact_block={} total={:.1}s",
        short(job_id),
        ps.label(),
        served.label(),
        proof.as_secs_f64(),
        report.rewrap_wall_secs,
        report.unit_stage_secs,
        report.unit_grind_secs,
        report.grind_card.as_deref().unwrap_or("cpu"),
        report.check_secs,
        report.upload_secs,
        report.txs.len(),
        gas,
        report.fact_block,
        total.as_secs_f64()
    );
    for t in &report.txs {
        tracing::info!(
            "PQ-TX {} {} {} from={} nonce={} block={} gas_used={} gas_limit={} bytes={} \
             secs={:.1}",
            short(job_id),
            t.what,
            t.hash,
            t.from,
            t.nonce,
            t.block,
            t.gas_used,
            t.gas_limit,
            t.bytes,
            t.secs
        );
    }
}

fn short(id: B256) -> String {
    let h = format!("{id:x}");
    format!("0x{}", &h[..8])
}

#[cfg(test)]
mod tests {
    use super::*;

    const FACTS: Address = Address::repeat_byte(0xfa);

    fn job(n: u8) -> B256 {
        B256::repeat_byte(n)
    }

    fn lead(j: Joined) -> Lead {
        match j {
            Joined::Lead(l) => l,
            Joined::Wait(_) => panic!("expected to lead"),
        }
    }

    fn wait(j: Joined) -> Wait {
        match j {
            Joined::Wait(w) => w,
            Joined::Lead(_) => panic!("expected to wait"),
        }
    }

    #[tokio::test]
    async fn the_first_job_of_a_claim_runs_the_stage_and_the_others_wait_for_its_fact() {
        let s = Arc::new(Stages::default());
        let claim = B256::repeat_byte(0xc1);
        let a = lead(s.join(FACTS, claim, job(1), false));
        let mut b = wait(s.join(FACTS, claim, job(2), false));
        let mut c = wait(s.join(FACTS, claim, job(3), true));
        assert_eq!(b.leader(), Some(job(1)));
        assert_eq!(s.running(), 1);
        // Another claim, or the same claim on another registry, is staged apart.
        let other = lead(s.join(FACTS, B256::repeat_byte(0xc2), job(4), false));
        let elsewhere = lead(s.join(Address::repeat_byte(1), claim, job(5), false));
        assert_eq!(s.running(), 3);
        a.finish(77);
        for w in [&mut b, &mut c] {
            match w.next().await {
                Next::Done(block) => assert_eq!(block, 77),
                Next::Lead(_) => panic!("the fact was written"),
            }
        }
        drop((b, c, other, elsewhere));
        // Done slots are forgotten: a later job of the claim leads (and reads the registry).
        let later = lead(s.join(FACTS, claim, job(6), false));
        drop(later);
        assert_eq!(s.running(), 0);
        assert!(s.lock().is_empty(), "nothing left behind");
    }

    #[tokio::test]
    async fn a_waiting_job_takes_over_a_stage_its_runner_gave_up() {
        let s = Arc::new(Stages::default());
        let claim = B256::repeat_byte(0xc3);
        let a = lead(s.join(FACTS, claim, job(1), false));
        let mut b = wait(s.join(FACTS, claim, job(2), false));
        let mut c = wait(s.join(FACTS, claim, job(3), false));
        // The runner fails (its lifecycle returns without the fact).
        drop(a);
        let b_lead = match b.next().await {
            Next::Lead(l) => l,
            Next::Done(_) => panic!("no fact was written"),
        };
        // Exactly one takes it over; the other keeps waiting for the new runner.
        assert_eq!(c.leader(), Some(job(2)));
        let waiting = tokio::time::timeout(Duration::from_millis(50), c.next()).await;
        assert!(waiting.is_err(), "c waits while b runs the stage");
        drop(b);
        // The new runner is abandoned too: c takes it.
        drop(b_lead);
        let c_lead = match c.next().await {
            Next::Lead(l) => l,
            Next::Done(_) => panic!("no fact was written"),
        };
        c_lead.finish(9);
        drop(c);
        assert!(s.lock().is_empty());
    }

    #[tokio::test]
    async fn a_vacated_stage_nobody_waits_for_goes_to_the_next_job() {
        let s = Arc::new(Stages::default());
        let claim = B256::repeat_byte(0xc4);
        drop(lead(s.join(FACTS, claim, job(1), false)));
        assert!(
            s.lock().is_empty(),
            "a given-up stage with no waiter is forgotten"
        );
        // A waiter that gives up (its deadline) after the stage was vacated leaves nothing either.
        let a = lead(s.join(FACTS, claim, job(2), false));
        let b = wait(s.join(FACTS, claim, job(3), false));
        drop(a);
        drop(b);
        assert!(s.lock().is_empty());
        // And the next job of the claim runs it.
        let c = lead(s.join(FACTS, claim, job(4), false));
        c.finish(1);
    }

    #[test]
    fn the_plan_withholds_while_any_job_of_the_claim_is_unbound() {
        let s = Arc::new(Stages::default());
        let claim = B256::repeat_byte(0xc5);
        let a = lead(s.join(FACTS, claim, job(1), true));
        assert!(a.plan_bound(), "a bound job alone sends everything");
        let b = wait(s.join(FACTS, claim, job(2), false));
        assert!(!a.plan_bound(), "an unbound job of the claim waits on it");
        drop(b);
        assert!(a.plan_bound(), "once it is gone, the bound plan again");
    }

    #[test]
    fn a_job_never_waits_for_itself() {
        // A lifecycle run again for the same job (recovery while the first unwinds) runs the stage.
        let s = Arc::new(Stages::default());
        let claim = B256::repeat_byte(0xc6);
        let _a = lead(s.join(FACTS, claim, job(1), false));
        let _again = lead(s.join(FACTS, claim, job(1), false));
    }

    #[test]
    fn served_labels() {
        assert_eq!(Served::Ran.label(), "ran");
        assert_eq!(Served::FactFound.label(), "fact");
        assert_eq!(
            Served::Shared { leader: job(0xab) }.label(),
            "shared:0xabababab"
        );
    }
}
