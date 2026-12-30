//! What follows a failed SP1 prove attempt, from the worker's typed kind alone, and the set of
//! (program, ELF, input) tuples a typed guest-deterministic failure blocks.
//!
//! | worker kind (v25) | class | next |
//! |---|---|---|
//! | `JobUnprovable` (server cause `job/*`) | [`AttemptClass::Job`] | release now: mark the submitter, block the tuple, nothing against the card |
//! | `ProofFailed` (`ambiguous/*`, a legacy `controller task failed`, a prove-path panic) | [`AttemptClass::Ambiguous`] | one more attempt on another card, then release |
//! | `CardFault` (`hardware/*`) | [`AttemptClass::Card`] | the same job again on the same card ([`CardCheck`]); only a failure that does not repeat, or a known-good proof that then fails there, counts against the card |
//! | `ResourceExhausted` (`resource/*`, the out-of-memory text) | [`AttemptClass::Resource`] | the out-of-memory path |
//! | anything else, or a worker that died | [`AttemptClass::Other`] | the usual handling |
//!
//! Nothing here reads a worker's message, except to recover the stage of a `CardFault`, which the
//! worker writes from the server's closed cause table (`ProvingFailure::wire`) and which is matched
//! whole: no guest text can make that kind.
//!
//! **Why a device's failure is proven again on the same card.** A guest can reach a fault that only
//! one vendor's device code has: every card of that vendor then fails it alike, and the CPU's
//! re-check of the shard passes. Striking the card at once would let a requester strike every card
//! of a vendor for the price of a job. So the job is proven again where it failed: a failure that
//! repeats exactly is the backend's on this job (a known-good proof then decides: the card that
//! passes it is fine, and the job is released and blocked, nothing held against the card); a
//! failure that does not repeat, or repeats otherwise, is the card's.

use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use alloy::primitives::B256;
use serde::{Deserialize, Serialize};
use zkminer_prover_protocol::sp1_check::ProvingFailure;
use zkminer_prover_protocol::types::{ErrorKind, WorkerProofError};

/// The class of one failed attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttemptClass {
    /// A function of (program, input): every card fails it alike.
    Job,
    /// The guest's or the card's: needs a second card.
    Ambiguous,
    /// The server put it on the device; with its typed failure when the worker named one.
    Card(Option<ProvingFailure>),
    /// Memory ran out.
    Resource,
    /// Not classified here (the usual handling).
    Other,
}

/// The class of an SP1 attempt that failed with `worker_err` (`None`: no typed answer, such as a
/// worker that died). Other backends keep their handling: [`AttemptClass::Other`].
pub(crate) fn class_of(backend: &str, worker_err: Option<&WorkerProofError>) -> AttemptClass {
    if backend != zkminer_prover_protocol::BACKEND_SP1 {
        return AttemptClass::Other;
    }
    match worker_err.map(|w| (&w.kind, w.message.as_str())) {
        Some((ErrorKind::JobUnprovable, _)) => AttemptClass::Job,
        Some((ErrorKind::ProofFailed, _)) => AttemptClass::Ambiguous,
        Some((ErrorKind::CardFault, message)) => {
            AttemptClass::Card(ProvingFailure::from_wire(message))
        }
        Some((ErrorKind::ResourceExhausted, _)) => AttemptClass::Resource,
        _ => AttemptClass::Other,
    }
}

/// Ambiguous attempts a job gets in all: the first card, and one other.
pub(crate) const MAX_AMBIGUOUS_ATTEMPTS: u32 = 2;

/// What the prove loop does after a failed attempt of this class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NextStep {
    /// Stop proving and release: the job fails on every card.
    ReleaseNow,
    /// Stop proving and release: it failed ambiguously on two cards.
    ReleaseAmbiguous,
    /// Go on as the loop does (another attempt, steered off the card, up to its limit).
    Continue,
}

/// The step after an attempt of `class`, the `ambiguous`-th ambiguous one so far (counting it).
pub(crate) fn next_step(class: AttemptClass, ambiguous: u32) -> NextStep {
    match class {
        AttemptClass::Job => NextStep::ReleaseNow,
        AttemptClass::Ambiguous if ambiguous >= MAX_AMBIGUOUS_ATTEMPTS => {
            NextStep::ReleaseAmbiguous
        }
        _ => NextStep::Continue,
    }
}

/// Where a device's failure stands for one job ([`CardCheck`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) enum CardCheck {
    /// No device failure to settle.
    #[default]
    Idle,
    /// The job is being proven again on `slot`, where it failed with `failure`.
    Reproving {
        slot: String,
        failure: Option<ProvingFailure>,
    },
}

/// What a device failure, or the attempt after one, comes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CardVerdict {
    /// Prove the job again on `slot` (pin the next attempt there); nothing is held against it yet.
    ReproveHere(String),
    /// Count it against `slot`'s card: the failure did not repeat, or repeated otherwise.
    Strike(String, &'static str),
    /// The same failure on `slot` twice: a known-good proof there decides
    /// ([`CardCheck::after_canary`]).
    Repeated(String),
    /// The next attempt ran elsewhere, so nothing compares: nothing against the card, and the
    /// failure counts as an ambiguous one.
    NotComparable,
}

/// Why a card is struck: the job proved there after its device failed it.
pub(crate) const DID_NOT_REPEAT: &str =
    "its device failed a proof that then succeeded on it: a fault that does not repeat";

/// Why a card is struck: the job failed there again, otherwise.
pub(crate) const REPEATED_OTHERWISE: &str =
    "its device failed a proof, and the same job then failed on it in another way";

/// Why a card is struck: a known-good proof failed there.
pub(crate) const CANARY_FAILED: &str =
    "its device failed a job's proof twice the same way, and then a known-good proof";

/// What a backend divergence is said to be (the job is released and its tuple blocked).
pub(crate) const BACKEND_DIVERGENCE: &str =
    "the same device failure twice on a card that then passed a known-good proof: this job's \
     proof fails on this GPU backend, not on this card";

impl CardCheck {
    /// After an attempt on `slot` failed with `class`.
    pub(crate) fn after_failure(
        &mut self,
        slot: Option<&str>,
        class: AttemptClass,
    ) -> Option<CardVerdict> {
        match std::mem::take(self) {
            CardCheck::Idle => {
                let AttemptClass::Card(failure) = class else {
                    return None;
                };
                let slot = slot?.to_string();
                *self = CardCheck::Reproving {
                    slot: slot.clone(),
                    failure,
                };
                Some(CardVerdict::ReproveHere(slot))
            }
            CardCheck::Reproving {
                slot: was,
                failure: first,
            } => {
                if slot != Some(was.as_str()) {
                    return Some(CardVerdict::NotComparable);
                }
                match class {
                    AttemptClass::Card(again) if again.is_some() && again == first => {
                        Some(CardVerdict::Repeated(was))
                    }
                    _ => Some(CardVerdict::Strike(was, REPEATED_OTHERWISE)),
                }
            }
        }
    }

    /// After an attempt on `slot` proved the job.
    pub(crate) fn after_success(&mut self, slot: Option<&str>) -> Option<CardVerdict> {
        match std::mem::take(self) {
            CardCheck::Idle => None,
            CardCheck::Reproving { slot: was, .. } if slot == Some(was.as_str()) => {
                Some(CardVerdict::Strike(was, DID_NOT_REPEAT))
            }
            CardCheck::Reproving { .. } => Some(CardVerdict::NotComparable),
        }
    }

    /// After the known-good proof on a card that failed the job the same way twice: `passed`
    /// clears the card (the job's failure is the backend's: release it, block its tuple), a
    /// failure strikes it.
    pub(crate) fn after_canary(slot: &str, passed: bool) -> Option<CardVerdict> {
        (!passed).then(|| CardVerdict::Strike(slot.to_string(), CANARY_FAILED))
    }
}

/// How long a blocked tuple stays blocked: the longest fulfilment window.
pub(crate) const UNPROVABLE_TTL: Duration = Duration::from_secs(7 * 24 * 3600);

/// The most tuples kept; past it the one that expires soonest goes (only from this set: a flood of
/// measurements cannot evict it).
pub(crate) const UNPROVABLE_CAP: usize = 4096;

/// A blocked tuple. The ELF's keccak is in the key so that a decoy job naming an honest
/// `programId` but served other bytes cannot block the honest bytes' inputs; the worker build is
/// in it so that a fixed prover (a new SP1 fork commit) tries the tuple again.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) struct Tuple {
    pub backend: String,
    pub program: B256,
    pub elf_keccak: B256,
    pub input_hash: B256,
    /// The SP1 worker build (crate version and fork commit) whose proof failed it.
    pub build: String,
}

/// Tuples a typed guest-deterministic failure proved unprovable, until when (unix seconds).
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct UnprovableSet {
    until: Vec<(Tuple, u64)>,
}

impl UnprovableSet {
    /// Blocks `t` from `now` for [`UNPROVABLE_TTL`].
    pub(crate) fn block(&mut self, t: Tuple, now: u64) {
        self.until.retain(|(k, u)| *u > now && *k != t);
        if self.until.len() >= UNPROVABLE_CAP {
            if let Some(at) = self
                .until
                .iter()
                .enumerate()
                .min_by_key(|(_, (_, u))| *u)
                .map(|(i, _)| i)
            {
                self.until.remove(at);
            }
        }
        self.until.push((t, now + UNPROVABLE_TTL.as_secs()));
    }

    /// Whether `t` is blocked at `now`.
    pub(crate) fn blocked(&self, t: &Tuple, now: u64) -> bool {
        self.until.iter().any(|(k, u)| k == t && *u > now)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.until.len()
    }
}

struct Blocked {
    set: UnprovableSet,
    path: Option<PathBuf>,
}

static UNPROVABLE: LazyLock<Mutex<Blocked>> = LazyLock::new(|| {
    Mutex::new(Blocked {
        set: UnprovableSet::default(),
        path: None,
    })
});

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The blocked set's file in the miner's home.
pub(crate) fn path() -> PathBuf {
    super::zkminer_home().join("sp1-unprovable.json")
}

/// At start: the blocked set from `file` (none when it cannot be read: the tuples are then claimed
/// again, and fail fast again).
pub(crate) fn load(file: PathBuf) {
    let set = std::fs::read(&file)
        .ok()
        .and_then(|b| serde_json::from_slice::<UnprovableSet>(&b).ok())
        .unwrap_or_default();
    let mut g = UNPROVABLE.lock().unwrap_or_else(|p| p.into_inner());
    g.set = set;
    g.path = Some(file);
}

/// Blocks `t`, and keeps the set.
pub(crate) fn block(t: Tuple) {
    let mut g = UNPROVABLE.lock().unwrap_or_else(|p| p.into_inner());
    g.set.block(t, now_secs());
    if let Some(path) = &g.path {
        if let Ok(bytes) = serde_json::to_vec(&g.set) {
            let tmp = path.with_extension("json.tmp");
            if let Err(e) = std::fs::write(&tmp, &bytes).and_then(|()| std::fs::rename(&tmp, path))
            {
                tracing::warn!("could not save {}: {e}", path.display());
            }
        }
    }
}

/// Whether `t` is blocked.
pub(crate) fn blocked(t: &Tuple) -> bool {
    UNPROVABLE
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .set
        .blocked(t, now_secs())
}

/// What a job set aside for a blocked tuple is said to be.
pub(crate) const BLOCKED_TUPLE: &str =
    "this program's ELF failed a proof of this very input for a reason no card can change";

#[cfg(test)]
mod tests {
    use super::*;
    use zkminer_prover_protocol::sp1_check::{FailureCause, FailureStage};

    fn werr(kind: ErrorKind, message: &str) -> WorkerProofError {
        WorkerProofError {
            kind,
            slot_key: "sp1:cuda:0".into(),
            message: message.into(),
        }
    }

    fn hw(stage: FailureStage) -> ProvingFailure {
        ProvingFailure {
            cause: FailureCause::Hardware,
            stage,
        }
    }

    #[test]
    fn sp1_classes_come_from_the_kind_alone() {
        let sp1 = zkminer_prover_protocol::BACKEND_SP1;
        let text = "controller task failed (cause: job/completeness)";
        assert_eq!(
            class_of(sp1, Some(&werr(ErrorKind::JobUnprovable, text))),
            AttemptClass::Job
        );
        assert_eq!(
            class_of(sp1, Some(&werr(ErrorKind::ProofFailed, text))),
            AttemptClass::Ambiguous
        );
        let wire = hw(FailureStage::ShardConstraints).wire();
        assert_eq!(
            class_of(sp1, Some(&werr(ErrorKind::CardFault, &wire))),
            AttemptClass::Card(Some(hw(FailureStage::ShardConstraints)))
        );
        // A card fault whose message is not the table's: still the card's class, no stage.
        assert_eq!(
            class_of(sp1, Some(&werr(ErrorKind::CardFault, "anything"))),
            AttemptClass::Card(None)
        );
        assert_eq!(
            class_of(sp1, Some(&werr(ErrorKind::ResourceExhausted, text))),
            AttemptClass::Resource
        );
        assert_eq!(
            class_of(sp1, Some(&werr(ErrorKind::Internal, text))),
            AttemptClass::Other
        );
        assert_eq!(class_of(sp1, None), AttemptClass::Other);
        // Another backend keeps its handling.
        assert_eq!(
            class_of("risc0", Some(&werr(ErrorKind::JobUnprovable, text))),
            AttemptClass::Other
        );
    }

    #[test]
    fn a_job_failure_releases_at_once_and_ambiguous_ones_after_two_cards() {
        assert_eq!(next_step(AttemptClass::Job, 0), NextStep::ReleaseNow);
        assert_eq!(next_step(AttemptClass::Ambiguous, 1), NextStep::Continue);
        assert_eq!(
            next_step(AttemptClass::Ambiguous, 2),
            NextStep::ReleaseAmbiguous
        );
        for c in [
            AttemptClass::Card(None),
            AttemptClass::Resource,
            AttemptClass::Other,
        ] {
            assert_eq!(next_step(c, 5), NextStep::Continue);
        }
    }

    /// A device failure is never struck at once: the same card proves the job again.
    #[test]
    fn a_device_failure_is_proven_again_on_its_card_before_any_strike() {
        let card = AttemptClass::Card(Some(hw(FailureStage::ShardConstraints)));
        let mut c = CardCheck::default();
        assert_eq!(
            c.after_failure(Some("sp1:cuda:0"), card),
            Some(CardVerdict::ReproveHere("sp1:cuda:0".into()))
        );
        // It proves there: the fault did not repeat, so it was the card's.
        assert_eq!(
            c.clone().after_success(Some("sp1:cuda:0")),
            Some(CardVerdict::Strike("sp1:cuda:0".into(), DID_NOT_REPEAT))
        );
        // The same failure again: not yet the card's; a known-good proof decides.
        let mut again = c.clone();
        assert_eq!(
            again.after_failure(Some("sp1:cuda:0"), card),
            Some(CardVerdict::Repeated("sp1:cuda:0".into()))
        );
        assert_eq!(CardCheck::after_canary("sp1:cuda:0", true), None);
        assert_eq!(
            CardCheck::after_canary("sp1:cuda:0", false),
            Some(CardVerdict::Strike("sp1:cuda:0".into(), CANARY_FAILED))
        );
        // Another failure there: the card's.
        let mut other = c.clone();
        assert_eq!(
            other.after_failure(
                Some("sp1:cuda:0"),
                AttemptClass::Card(Some(hw(FailureStage::ShardInteractions)))
            ),
            Some(CardVerdict::Strike("sp1:cuda:0".into(), REPEATED_OTHERWISE))
        );
        let mut ambiguous = c.clone();
        assert_eq!(
            ambiguous.after_failure(Some("sp1:cuda:0"), AttemptClass::Ambiguous),
            Some(CardVerdict::Strike("sp1:cuda:0".into(), REPEATED_OTHERWISE))
        );
        // A failure without a stage cannot be told to repeat: a second one is "otherwise".
        let mut unknown = CardCheck::default();
        unknown.after_failure(Some("k"), AttemptClass::Card(None));
        assert!(matches!(
            unknown.after_failure(Some("k"), AttemptClass::Card(None)),
            Some(CardVerdict::Strike(..))
        ));
        // Elsewhere: nothing compares, nothing is held against either card.
        let mut moved = c.clone();
        assert_eq!(
            moved.after_failure(Some("sp1:cuda:1"), card),
            Some(CardVerdict::NotComparable)
        );
        assert_eq!(
            c.after_success(Some("sp1:cuda:1")),
            Some(CardVerdict::NotComparable)
        );
        // Nothing pending: other failures and successes say nothing of cards.
        let mut idle = CardCheck::default();
        assert_eq!(idle.after_failure(Some("k"), AttemptClass::Ambiguous), None);
        assert_eq!(idle.after_success(Some("k")), None);
    }

    #[test]
    fn the_set_blocks_the_exact_tuple_until_it_expires_or_the_build_changes() {
        let t = |b: u8| Tuple {
            backend: "sp1".into(),
            program: B256::repeat_byte(1),
            elf_keccak: B256::repeat_byte(2),
            input_hash: B256::repeat_byte(b),
            build: "0.1.0+sp1-abc".into(),
        };
        let now = 1_000_000;
        let mut s = UnprovableSet::default();
        s.block(t(3), now);
        assert!(s.blocked(&t(3), now));
        assert!(!s.blocked(&t(4), now));
        // Other bytes under the same program id: not blocked.
        let decoy = Tuple {
            elf_keccak: B256::repeat_byte(9),
            ..t(3)
        };
        assert!(!s.blocked(&decoy, now));
        // Another build: tried again.
        let fixed = Tuple {
            build: "0.1.1+sp1-def".into(),
            ..t(3)
        };
        assert!(!s.blocked(&fixed, now));
        assert!(!s.blocked(&t(3), now + UNPROVABLE_TTL.as_secs()));
        let round: UnprovableSet =
            serde_json::from_slice(&serde_json::to_vec(&s).unwrap()).unwrap();
        assert_eq!(round, s);
        for i in 0..(UNPROVABLE_CAP + 10) {
            let k = Tuple {
                input_hash: B256::left_padding_from(&(i as u64).to_be_bytes()),
                ..t(0)
            };
            s.block(k, now + i as u64);
        }
        assert_eq!(s.len(), UNPROVABLE_CAP);
    }
}
