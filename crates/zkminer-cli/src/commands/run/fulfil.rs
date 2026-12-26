//! The inline fulfil (`process_job_lifecycle`, from the moment a proof returns): what the miner
//! checks itself before it publishes a proof, and what its fulfil loop is held to.
//!
//! A worker ran the requester's guest, so what it returns as a proof is its word and no more. Before
//! anything is built on it (the Keccak STARK stage, the fulfil) the miner checks it here, in its own
//! process: a RISC Zero Groth16 proof is verified for the job's `programId` and the proof's journal
//! under the linked risc0's verifier parameters, which is what the chain's verifier will decide, and
//! a Keccak STARK proof's succinct receipt (which the CPU unit re-proves) must be one of the job's
//! claim that verifies. An SP1 seal is held to its size and its circuit's prefix only: this build
//! links no SP1 verifier.

use alloy::primitives::B256;
use zkminer_chain::auction::ProofSystem;
use zkminer_chain::client::ChainClient;
use zkminer_chain::da::{Backlog, BacklogReading, BacklogSource, NonceRuleConfig};
use zkminer_chain::jobs::FulfilDa;
use zkminer_contracts::bindings::JobDescriptor;
use zkminer_prover::engine::ProofOutput;

/// The bare RISC Zero Groth16 proof a worker returns: the on-chain seal less its 4-byte selector.
const RISC0_GROTH16_PROOF_LEN: usize = super::RISC0_GROTH16_SEAL_LEN - 4;

/// What the miner can check of the seal a worker returned for a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WorkerSeal {
    /// A RISC Zero Groth16 proof (`risczero.groth16.v1`, and the hybrid's Groth16 leg): verified.
    Risc0Groth16,
    /// An SP1 circuit v6.1.0 Groth16 seal: its size and prefix.
    Sp1Groth16,
    /// Nothing here: a single-leg Keccak STARK proof carries no Groth16 seal (its succinct receipt
    /// is checked instead, `check_worker_proof`'s `wants_succinct`, and what the CPU unit makes of
    /// it again: `pq::host_check`).
    Unchecked,
}

impl WorkerSeal {
    /// What `backend`'s proof for a `proof_system_id` job carries.
    pub(super) fn of(backend: &str, proof_system_id: B256) -> Self {
        if backend == zkminer_prover_protocol::BACKEND_SP1 {
            return WorkerSeal::Sp1Groth16;
        }
        if backend != zkminer_prover_protocol::BACKEND_RISC0 {
            return WorkerSeal::Unchecked;
        }
        match ProofSystem::from_id(proof_system_id).filter(|p| p.needs_keccak_stark()) {
            Some(p) if !p.carries_risc0_groth16() => WorkerSeal::Unchecked,
            _ => WorkerSeal::Risc0Groth16,
        }
    }
}

/// Why the miner will not build on what a worker returned as a proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SealDefect {
    /// Not the size of the proof system's seal.
    Length { got: usize, want: usize },
    /// (SP1) not prefixed with the pinned circuit's verifier hash.
    Prefix { got: [u8; 4], want: [u8; 4] },
    /// (RISC Zero) the Groth16 proof does not verify for the job's `programId` and the journal
    /// it came with.
    Unverified,
    /// The check did not finish (it panicked on what it was given).
    CheckDied,
    /// (A Keccak STARK output) the succinct receipt the Keccak stage re-proves is missing, or is
    /// not one of this job's claim that verifies (`pq::check_succinct`): what is wrong with it.
    Receipt(String),
}

impl std::fmt::Display for SealDefect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SealDefect::Length { got, want } => {
                write!(f, "it is {got} bytes, not the {want} of this proof system")
            }
            SealDefect::Prefix { got, want } => write!(
                f,
                "it is prefixed 0x{}, not 0x{} (the pinned circuit's)",
                alloy::hex::encode(got),
                alloy::hex::encode(want)
            ),
            SealDefect::Unverified => f.write_str(
                "it does not verify here for the job's programId and the journal it came with",
            ),
            SealDefect::CheckDied => f.write_str("the check of it did not finish"),
            SealDefect::Receipt(why) => f.write_str(why),
        }
    }
}

/// A proof attempt whose result the miner's own check refused: a failed attempt of the card that
/// returned it (the next goes to another), never a fulfil. The text is the miner's own, with
/// nothing of the worker's in it.
#[derive(Debug)]
pub(super) struct SealRejected {
    pub slot: Option<String>,
    pub defect: SealDefect,
}

impl std::fmt::Display for SealRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the seal {} returned was refused by the miner's own check: {}",
            self.slot.as_deref().unwrap_or("the worker"),
            self.defect
        )
    }
}

impl std::error::Error for SealRejected {}

/// Verify a worker's bare RISC Zero Groth16 `proof` for `image_id` and `journal` under the linked
/// risc0's verifier parameters: what the chain's `RiscZeroGroth16Verifier` of this release decides
/// for `selector ++ proof`, the job's `programId` and `sha256(journal)`. A pairing check: a few
/// milliseconds.
pub(super) fn verify_risc0_groth16(
    image_id: B256,
    journal: &[u8],
    proof: &[u8],
) -> Result<(), String> {
    use risc0_zkvm::sha::{Digest, Digestible};
    let image = Digest::from_bytes(image_id.0);
    let claim = risc0_zkvm::ReceiptClaim::ok(image, journal.to_vec());
    let params = risc0_zkvm::Groth16ReceiptVerifierParameters::default().digest();
    risc0_zkvm::Receipt::new(
        risc0_zkvm::InnerReceipt::Groth16(risc0_zkvm::Groth16Receipt::new(
            proof.to_vec(),
            claim.into(),
            params,
        )),
        journal.to_vec(),
    )
    .verify(image)
    .map_err(|e| e.to_string())
}

/// What is wrong with the `seal` a worker returned with `journal` for a `program_id` job, if
/// anything the miner can tell.
pub(super) fn worker_seal_defect(
    kind: WorkerSeal,
    program_id: B256,
    journal: &[u8],
    seal: &[u8],
) -> Option<SealDefect> {
    match kind {
        WorkerSeal::Risc0Groth16 => {
            if seal.len() != RISC0_GROTH16_PROOF_LEN {
                return Some(SealDefect::Length {
                    got: seal.len(),
                    want: RISC0_GROTH16_PROOF_LEN,
                });
            }
            verify_risc0_groth16(program_id, journal, seal)
                .err()
                .map(|why| {
                    tracing::debug!("a worker's Groth16 proof for {program_id}: {why}");
                    SealDefect::Unverified
                })
        }
        WorkerSeal::Sp1Groth16 => {
            if seal.len() != super::SP1_GROTH16_SEAL_LEN {
                return Some(SealDefect::Length {
                    got: seal.len(),
                    want: super::SP1_GROTH16_SEAL_LEN,
                });
            }
            let want = super::sp1_seal_prefix();
            let got = [seal[0], seal[1], seal[2], seal[3]];
            (got != want).then_some(SealDefect::Prefix { got, want })
        }
        WorkerSeal::Unchecked => None,
    }
}

/// [`worker_seal_defect`] for the proof an attempt returned, which comes back when nothing is
/// wrong with it, and (`wants_succinct`: a Keccak STARK output) its succinct receipt, which must be
/// one of the job's claim that verifies ([`receipt_defect`]). Run off the async threads: the check
/// is a moment's CPU work, and one that panics on what a worker sent ends its own thread and reads
/// as a defect, not as the lifecycle's end.
pub(super) async fn check_worker_proof(
    kind: WorkerSeal,
    program_id: B256,
    wants_succinct: bool,
    proof: ProofOutput,
) -> Result<ProofOutput, SealDefect> {
    if kind == WorkerSeal::Unchecked && !wants_succinct {
        return Ok(proof);
    }
    let checked = tokio::task::spawn_blocking(move || {
        let defect = match kind {
            WorkerSeal::Unchecked => None,
            _ => worker_seal_defect(kind, program_id, &proof.journal, &proof.seal),
        }
        .or_else(|| {
            wants_succinct
                .then(|| receipt_defect(program_id, &proof))
                .flatten()
        });
        (proof, defect)
    })
    .await;
    match checked {
        Ok((proof, None)) => Ok(proof),
        Ok((_, Some(defect))) => Err(defect),
        Err(_) => Err(SealDefect::CheckDied),
    }
}

/// What is wrong with the succinct receipt a Keccak STARK proof came with, if anything: none at
/// all, or one that is not of the job's claim or does not verify (`pq::check_succinct`).
pub(super) fn receipt_defect(program_id: B256, proof: &ProofOutput) -> Option<SealDefect> {
    let Some(receipt) = proof.succinct.as_deref() else {
        return Some(SealDefect::Receipt(
            "it came without the succinct receipt a Keccak STARK proof needs".into(),
        ));
    };
    super::pq::check_succinct(receipt, program_id, &proof.journal)
        .err()
        .map(SealDefect::Receipt)
}

/// A RISC Zero Groth16 seal in its on-chain form (`selector ++ proof`), held to what the chain
/// will hold it to: its length, this run's selector, and the proof itself for `program_id` and
/// `journal`. `None`: it would settle. For a path that builds the on-chain seal before it checks
/// it (the witness fulfil).
pub(super) async fn risc0_onchain_seal_defect(
    program_id: B256,
    journal: &[u8],
    seal: &[u8],
) -> Option<String> {
    let selector = super::risc0_seal_selector();
    if seal.len() != super::RISC0_GROTH16_SEAL_LEN || seal[..4] != selector {
        return Some(format!(
            "it is {} bytes prefixed 0x{}, not {} bytes prefixed 0x{}",
            seal.len(),
            alloy::hex::encode(&seal[..seal.len().min(4)]),
            super::RISC0_GROTH16_SEAL_LEN,
            alloy::hex::encode(selector)
        ));
    }
    let (journal, proof) = (journal.to_vec(), seal[4..].to_vec());
    let defect = tokio::task::spawn_blocking(move || {
        worker_seal_defect(WorkerSeal::Risc0Groth16, program_id, &journal, &proof)
    })
    .await
    .unwrap_or(Some(SealDefect::CheckDied));
    defect.map(|d| d.to_string())
}

/// Whether an inline fulfil goes out as `fulfillJobHashed`: wherever the router is known to have
/// the entry point. That is every deployment this build verifies: `verify_deployment` holds the
/// router to the audited code and checks that the selector is served there. Where nothing vouches
/// for it (the code pins are skipped, or the deployment has not passed its check, as for a lock
/// held across a router upgrade, which is still driven) the full `fulfillJob` is sent, as before.
pub(super) fn hashed_entry_point(deployment_verified: bool, code_pins_skipped: bool) -> bool {
    deployment_verified && !code_pins_skipped
}

/// The DA throttle rules an inline fulfil is sent under: the witness path's
/// (witness-construction-jobs §5.5), but for the safe-lag trigger (`NonceRuleConfig::inline`). A
/// fulfil of the standard size is sent as it always was; a LARGE one (a long journal or long
/// extra data) goes out only as this key's highest pending nonce, is held while a backlog reading
/// proves the sequencer would leave it out, and is replaced at its nonce if it stays unmined, so
/// that it cannot hold every later transaction of the key. The backlog is read through `client`'s
/// reader, the one the witness claim gate, the Keccak STARK claim gate and the session uploader
/// read through: an inline fulfil finds the unposted window they already read (`[dev]
/// da_backlog_bytes` in its place on a local test network). No reading holds the send for more
/// than a few seconds (`zkminer_chain::da::FULFIL_DA_WAIT`).
pub(super) fn inline_fulfil_da(client: &ChainClient) -> FulfilDa {
    FulfilDa {
        rule: NonceRuleConfig::inline(),
        backlog: match super::pq_gate::config().and_then(|c| c.dev_backlog) {
            Some(b) => BacklogSource::Fixed(BacklogReading::fixed(Backlog::Known(b), Some(0))),
            None => BacklogSource::Reader(client.backlog_reader()),
        },
    }
}

/// The size of the seal `backend`'s fulfil of a `proof_system_id` job carries: the 260-byte RISC
/// Zero Groth16 seal (`risczero.groth16.v1` and the hybrid), SP1's 356 bytes, or the 4-byte
/// selector of a single-leg Keccak STARK adapter (its proof is the fact on the Facts registry).
pub(super) fn fulfil_seal_len(backend: &str, proof_system_id: B256) -> usize {
    match WorkerSeal::of(backend, proof_system_id) {
        WorkerSeal::Risc0Groth16 => super::RISC0_GROTH16_SEAL_LEN,
        WorkerSeal::Sp1Groth16 => super::SP1_GROTH16_SEAL_LEN,
        WorkerSeal::Unchecked => 4,
    }
}

/// The claim gate's size check for an inline job: why its fulfil, with a journal of `journal_len`
/// bytes (the measured journal's), does not fit `cap` estimated DA bytes, or `None` when it does.
/// The fulfil is `fulfillJobHashed`'s: the journal, the descriptor's `callbackExtraData` and
/// `extraVerifierData` and the seal count; `inputData` does not, whatever its size. Sized without
/// an RPC, with every byte taken as incompressible
/// (`zkminer_chain::da::hashed_fulfil_fits_da_cap`), so it refuses a little before the oracle's
/// estimate of the real fulfil would.
// Not called yet. Wiring it into the claim gate (`process_job_lifecycle`, step 0, with
// `inline_fulfil_da_cap()`) would refuse every ordinary job whose journal and extra data come to
// more than about 1.4 KB at the default cap: a choice for the operator, not made here. Until then
// a large fulfil is sent under the DA nonce rule and, if the batcher stays throttled for the whole
// window, its lock is released.
#[allow(dead_code)]
pub(super) fn fulfil_da_too_large(
    backend: &str,
    d: &JobDescriptor,
    journal_len: usize,
    cap: u64,
) -> Option<String> {
    zkminer_chain::da::hashed_fulfil_fits_da_cap(
        journal_len,
        d.callbackExtraData.len(),
        d.extraVerifierData.len(),
        fulfil_seal_len(backend, d.proofSystemId),
        cap,
    )
    .err()
    .map(|over| over.to_string())
}

/// The operator's cap for [`fulfil_da_too_large`]: `[witness] fulfil_da_cap_bytes` (2,048 unless
/// set; at most 8,500), the cap the witness claim gate holds its fulfils to.
#[allow(dead_code)]
pub(super) fn inline_fulfil_da_cap() -> u64 {
    super::pq_gate::config().map_or(zkminer_chain::da::DEFAULT_FULFIL_DA_CAP_BYTES, |c| {
        c.inline_fulfil_da_cap_bytes
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zkminer_chain::deployment::risc0_preflight as pf;

    /// The contract suite's preflight receipt: a real RISC Zero Groth16 proof of the linked
    /// release, its image id and its journal.
    fn real() -> (B256, Vec<u8>, Vec<u8>) {
        let seal = pf::seal();
        assert_eq!(seal.len(), super::super::RISC0_GROTH16_SEAL_LEN);
        (pf::IMAGE_ID, pf::JOURNAL.to_vec(), seal[4..].to_vec())
    }

    fn risc0_proof(journal: Vec<u8>, seal: Vec<u8>) -> ProofOutput {
        ProofOutput {
            journal,
            seal,
            duration: std::time::Duration::from_secs(1),
            cycles: 1 << 20,
            succinct: None,
            host_peaks: None,
        }
    }

    /// A real proof verifies for its own image id and journal, and for nothing else: another
    /// program, another journal, a proof with one bit changed, 256 bytes of anything.
    #[test]
    fn a_groth16_proof_verifies_only_for_its_program_and_journal() {
        let (image, journal, proof) = real();
        let kind = WorkerSeal::Risc0Groth16;
        assert_eq!(worker_seal_defect(kind, image, &journal, &proof), None);

        let other = B256::repeat_byte(7);
        assert_eq!(
            worker_seal_defect(kind, other, &journal, &proof),
            Some(SealDefect::Unverified),
            "a proof of another program"
        );
        let mut longer = journal.clone();
        longer.push(0);
        assert_eq!(
            worker_seal_defect(kind, image, &longer, &proof),
            Some(SealDefect::Unverified),
            "a journal the proof does not commit to"
        );
        assert_eq!(
            worker_seal_defect(kind, image, &[], &proof),
            Some(SealDefect::Unverified)
        );
        for bit in [0usize, 100 * 8 + 3, 255 * 8 + 7] {
            let mut bad = proof.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(
                worker_seal_defect(kind, image, &journal, &bad),
                Some(SealDefect::Unverified),
                "bit {bit} changed"
            );
        }
        // What passed the length and prefix checks before: any 256 bytes.
        for filler in [0u8, 1, 0xff] {
            assert_eq!(
                worker_seal_defect(kind, image, &journal, &[filler; 256]),
                Some(SealDefect::Unverified),
                "256 bytes of {filler:#x}"
            );
        }
        for len in [0usize, 255, 257, 260, 4096] {
            assert_eq!(
                worker_seal_defect(kind, image, &journal, &vec![0u8; len]),
                Some(SealDefect::Length {
                    got: len,
                    want: 256
                })
            );
        }
    }

    /// An SP1 seal is held to its size and prefix (no SP1 verifier is linked), and a proof with
    /// no Groth16 seal to nothing.
    #[test]
    fn an_sp1_seal_is_held_to_its_size_and_prefix() {
        let kind = WorkerSeal::Sp1Groth16;
        let id = B256::repeat_byte(1);
        let want = super::super::sp1_seal_prefix();
        let mut seal = vec![0u8; super::super::SP1_GROTH16_SEAL_LEN];
        seal[..4].copy_from_slice(&want);
        assert_eq!(worker_seal_defect(kind, id, b"journal", &seal), None);
        seal[0] ^= 1;
        let got = [seal[0], seal[1], seal[2], seal[3]];
        assert_eq!(
            worker_seal_defect(kind, id, b"journal", &seal),
            Some(SealDefect::Prefix { got, want })
        );
        assert_eq!(
            worker_seal_defect(kind, id, b"journal", &seal[..300]),
            Some(SealDefect::Length {
                got: 300,
                want: super::super::SP1_GROTH16_SEAL_LEN
            })
        );
        assert!(worker_seal_defect(kind, id, b"journal", &[]).is_some());
        assert_eq!(
            worker_seal_defect(WorkerSeal::Unchecked, id, b"journal", &[]),
            None
        );
    }

    /// Which check a job's proof gets: the Groth16 one for `risczero.groth16.v1` and the hybrid,
    /// none for the single-leg Keccak STARK id (it carries no Groth16 seal), SP1's for SP1.
    #[test]
    fn the_check_follows_the_proof_system() {
        use zkminer_prover_protocol::{BACKEND_RISC0, BACKEND_SP1};
        let of = WorkerSeal::of;
        assert_eq!(
            of(BACKEND_RISC0, ProofSystem::Risc0Groth16.id()),
            WorkerSeal::Risc0Groth16
        );
        assert_eq!(
            of(BACKEND_RISC0, ProofSystem::Risc0Hybrid.id()),
            WorkerSeal::Risc0Groth16
        );
        assert_eq!(
            of(BACKEND_RISC0, ProofSystem::Risc0KeccakStark.id()),
            WorkerSeal::Unchecked
        );
        // An id this build does not know is fulfilled as a plain Groth16 job, so it is checked
        // as one.
        assert_eq!(
            of(BACKEND_RISC0, B256::repeat_byte(9)),
            WorkerSeal::Risc0Groth16
        );
        assert_eq!(
            of(BACKEND_SP1, ProofSystem::Sp1Groth16.id()),
            WorkerSeal::Sp1Groth16
        );
        assert_eq!(of("openvm", B256::ZERO), WorkerSeal::Unchecked);
    }

    /// A succinct receipt for `claim` (pruned to its digest) with a seal of garbage, as bincode: what
    /// a worker that a guest took over can return beside a Keccak STARK proof.
    fn forged_succinct(claim: B256) -> Vec<u8> {
        let digest =
            |b: [u8; 32]| serde_json::to_value(risc0_zkvm::sha::Digest::from_bytes(b)).unwrap();
        let r: risc0_zkvm::SuccinctReceipt<risc0_zkvm::ReceiptClaim> =
            serde_json::from_value(serde_json::json!({
                "seal": vec![7u32; 64],
                "control_id": digest([1; 32]),
                "claim": {"Pruned": digest(claim.0)},
                "hashfn": "poseidon2",
                "verifier_parameters": digest([2; 32]),
                "control_inclusion_proof": {"index": 0, "digests": []},
            }))
            .unwrap();
        bincode::serialize(&r).unwrap()
    }

    /// A Keccak STARK proof's succinct receipt is checked before the Keccak stage is given it: none,
    /// garbage, another claim's (a real receipt of another run), or one of this job's claim that
    /// does not verify is refused like a seal that does not verify (the card's failed attempt, its
    /// worker recycled, the next attempt elsewhere), never handed to the CPU unit, which refused it
    /// only after the lock and had it released on the caller's account.
    #[tokio::test]
    async fn a_keccak_proofs_succinct_receipt_is_checked_before_the_stage() {
        let image = B256::repeat_byte(0x1d);
        let journal = b"a journal".to_vec();
        let with = |succinct: Option<Vec<u8>>| ProofOutput {
            journal: journal.clone(),
            seal: Vec::new(),
            duration: std::time::Duration::from_secs(1),
            cycles: 1,
            succinct,
            host_peaks: None,
        };
        let refused = |r: Result<ProofOutput, SealDefect>| match r {
            Err(SealDefect::Receipt(why)) => why,
            Err(other) => panic!("refused otherwise: {other}"),
            Ok(_) => panic!("taken"),
        };
        let keccak = |p| check_worker_proof(WorkerSeal::Unchecked, image, true, p);
        let why = refused(keccak(with(None)).await);
        assert!(why.contains("without the succinct receipt"), "{why}");
        let why = refused(keccak(with(Some(vec![0xde, 0xad, 0xbe, 0xef]))).await);
        assert!(why.contains("does not decode"), "{why}");
        let why = refused(keccak(with(Some(vec![0; (4 << 20) + 1]))).await);
        assert!(why.contains("over"), "{why}");
        let other = forged_succinct(B256::repeat_byte(0x99));
        let why = refused(keccak(with(Some(other))).await);
        assert!(why.contains("proves claim"), "{why}");
        let ours = forged_succinct(super::super::pq::claim_digest(image, &journal));
        let why = refused(keccak(with(Some(ours))).await);
        assert!(
            why.contains("does not verify") || why.contains("did not finish"),
            "{why}"
        );
        // A proof whose output wants none is not held to one.
        assert!(
            check_worker_proof(WorkerSeal::Unchecked, image, false, with(None))
                .await
                .is_ok()
        );
        // A recorded Keccak STARK proof (taken back after a restart) comes with an empty receipt:
        // its stage resumes the STARK seal it recorded and never asks for one. Held to a receipt it
        // would fail every time and the lock would be proven again, so the lifecycle checks it with
        // `wants_succinct` off (`a_recorded_proof_is_sent_not_proven_again`).
        let why = refused(keccak(with(Some(Vec::new()))).await);
        assert!(why.contains("does not decode"), "{why}");
        assert!(
            check_worker_proof(WorkerSeal::Unchecked, image, false, with(Some(Vec::new())))
                .await
                .is_ok()
        );
    }

    /// The attempt's proof comes back untouched when it verifies, and a refusal carries nothing of
    /// the worker's text: it must not read as the worker's own "invalid proof" or "out of memory"
    /// (those are retried on the same card, or on a larger one), but as a failure of the card.
    #[tokio::test]
    async fn a_refused_proof_is_the_cards_failure() {
        let (image, journal, proof) = real();
        let kind = WorkerSeal::Risc0Groth16;
        let ok = check_worker_proof(
            kind,
            image,
            false,
            risc0_proof(journal.clone(), proof.clone()),
        )
        .await
        .expect("the real proof");
        assert_eq!((ok.journal, ok.seal), (journal.clone(), proof));

        let zeros =
            check_worker_proof(kind, image, false, risc0_proof(journal, vec![0u8; 256])).await;
        assert_eq!(zeros.err(), Some(SealDefect::Unverified));

        for defect in [
            SealDefect::Length { got: 1, want: 256 },
            SealDefect::Prefix {
                got: [1, 2, 3, 4],
                want: [5, 6, 7, 8],
            },
            SealDefect::Unverified,
            SealDefect::CheckDied,
            SealDefect::Receipt("its succinct receipt does not decode".into()),
        ] {
            let e = anyhow::Error::new(SealRejected {
                slot: Some("risc0:cuda:0".to_string()),
                defect,
            });
            let msg = format!("{e:#}");
            assert!(
                !super::super::is_invalid_proof(&msg),
                "read as the worker's invalid proof: {msg}"
            );
            assert!(
                !zkminer_prover_protocol::types::is_gpu_oom(&msg),
                "read as an out-of-memory: {msg}"
            );
            assert!(e.downcast_ref::<SealRejected>().is_some());
            // So the card that returned it is left for another.
            let mut excluded = Vec::new();
            let (mut pin, mut floor) = (None, None);
            super::super::steer_after_failure(
                &mut excluded,
                &mut pin,
                &mut floor,
                Some("risc0:cuda:0"),
                super::super::is_invalid_proof(&msg),
                zkminer_prover_protocol::types::is_gpu_oom(&msg),
                None,
                |_| None,
            );
            assert_eq!(excluded, vec!["risc0:cuda:0".to_string()]);
            assert_eq!((pin, floor), (None, None));
        }
    }

    /// The on-chain form: the selector first, then the same check.
    #[tokio::test]
    async fn an_onchain_seal_is_held_to_its_selector_and_its_proof() {
        let (image, journal, _) = real();
        let seal = pf::seal().to_vec();
        assert_eq!(
            risc0_onchain_seal_defect(image, &journal, &seal).await,
            None
        );
        let other = B256::repeat_byte(7);
        assert!(risc0_onchain_seal_defect(other, &journal, &seal)
            .await
            .is_some());
        let mut wrong_selector = seal.clone();
        wrong_selector[0] ^= 1;
        assert!(risc0_onchain_seal_defect(image, &journal, &wrong_selector)
            .await
            .is_some_and(|w| w.contains("prefixed")));
        // As long as the node allows: the witness path sent a seal of any length.
        assert!(
            risc0_onchain_seal_defect(image, &journal, &vec![0u8; 100_000])
                .await
                .is_some_and(|w| w.contains("100000 bytes"))
        );
        assert!(risc0_onchain_seal_defect(image, &journal, &[])
            .await
            .is_some());
    }

    /// Inline fulfils go out as `fulfillJobHashed` under the DA rules wherever the deployment is
    /// the verified one, and as the full form only where nothing vouches for the entry point.
    #[test]
    fn the_hashed_form_is_sent_on_a_verified_deployment() {
        assert!(hashed_entry_point(true, false));
        assert!(!hashed_entry_point(false, false), "not verified (yet)");
        assert!(!hashed_entry_point(true, true), "code pins skipped");
        assert!(!hashed_entry_point(false, true));

        let f = fulfil_loop();
        assert!(f.contains("fulfil::hashed_entry_point("));
        assert!(f.contains("DEPLOYMENT_VERIFIED.load(std::sync::atomic::Ordering::SeqCst),"));
        assert!(f.contains("zkminer_chain::deployment::code_pins_skipped(),"));
        let hashed = f.find(".fulfill_job_hashed(").expect("the hashed fulfil");
        let full = f
            .find(".fulfill_job(")
            .expect("the full form, as the fallback");
        assert!(hashed < full);
        // With the DA rules, and at the lock's block like the full form.
        let call = &f[hashed..full];
        assert!(call.contains("Some(da),") && call.contains("Some(lock_block),"));
        assert!(f.contains("fulfil::inline_fulfil_da(client),"));
    }

    /// One backlog reader serves the miner: the chain client's. The inline fulfil, the witness
    /// runtime (its claim gate and its fulfils), the Keccak STARK claim gate and the session
    /// uploader all read through it, so an inline fulfil that needs a reading finds the unposted
    /// window the others already read, and no path keeps a cache of its own to scan from cold.
    #[test]
    fn every_backlog_reading_goes_through_the_clients_reader() {
        let own = include_str!("fulfil.rs");
        let own = &own[..own.find("#[cfg(test)]").expect("the tests")];
        let da = &own[own.find("pub(super) fn inline_fulfil_da(").expect("moved")..];
        let da = &da[..da.find("\n}\n").expect("its end")];
        assert!(da.contains("None => BacklogSource::Reader(client.backlog_reader()),"));
        // The witness path's rule, but for the safe-lag trigger, which needs evidence here.
        assert!(da.contains("rule: NonceRuleConfig::inline(),"));
        let inline = NonceRuleConfig::inline();
        assert!(inline.safe_lag_requires_da_evidence);
        assert_eq!(
            NonceRuleConfig {
                safe_lag_requires_da_evidence: false,
                ..inline
            },
            NonceRuleConfig::default()
        );
        for (name, src) in [
            ("fulfil.rs", own),
            ("pq.rs", include_str!("pq.rs")),
            ("pq_gate.rs", include_str!("pq_gate.rs")),
            ("witness/runtime.rs", include_str!("witness/runtime.rs")),
        ] {
            let code = src.split("#[cfg(test)]").next().unwrap();
            for made in ["BacklogReader::default()", "BacklogReader::new("] {
                assert!(
                    !code.contains(made),
                    "{name} makes a backlog reader of its own ({made})"
                );
            }
        }
        // Each of them takes the client's.
        for (name, src, uses) in [
            ("pq.rs", include_str!("pq.rs"), 2),
            ("pq_gate.rs", include_str!("pq_gate.rs"), 1),
            ("witness/runtime.rs", include_str!("witness/runtime.rs"), 1),
        ] {
            let code = src.split("#[cfg(test)]").next().unwrap();
            assert_eq!(code.matches(".backlog_reader()").count(), uses, "{name}");
        }
        // The Keccak STARK gate's reading, which the brain's tick and a witness candidate's
        // pre-claim gate wait for, is a planning reading: in the default lane, a few seconds at
        // most, the reader's latest complete reading standing in for one cut off (the lane and
        // the fallback: `tests/backlog_reader.rs` in zkminer-chain).
        let gate = include_str!("pq_gate.rs");
        let gate = gate.split("#[cfg(test)]").next().unwrap();
        assert!(gate.contains(".read_for_planning(client, FULFIL_DA_WAIT)"));
        assert!(!gate.contains(".read_within(") && !gate.contains(".backlog_reader().read("));
    }

    /// The claim gate's size check: an ordinary job fits whatever its `inputData`; a journal or
    /// extra data of a few KB does not at the default cap.
    #[test]
    fn a_job_is_sized_by_what_its_hashed_fulfil_carries() {
        use zkminer_prover_protocol::{BACKEND_RISC0, BACKEND_SP1};
        let cap = inline_fulfil_da_cap();
        assert_eq!(cap, zkminer_chain::da::DEFAULT_FULFIL_DA_CAP_BYTES);
        let job = |ps: ProofSystem, input: usize, callback: usize, verifier: usize| JobDescriptor {
            programId: B256::repeat_byte(1),
            proofSystemId: ps.id(),
            callbackContract: Default::default(),
            assignedProver: Default::default(),
            tag: B256::ZERO,
            inputData: vec![7u8; input].into(),
            callbackExtraData: vec![7u8; callback].into(),
            extraVerifierData: vec![7u8; verifier].into(),
            expectedJournalHash: B256::repeat_byte(2),
            journalFields: B256::ZERO,
        };
        let risc0 = ProofSystem::Risc0Groth16;
        assert_eq!(
            fulfil_da_too_large(BACKEND_RISC0, &job(risc0, 0, 0, 0), 32, cap),
            None
        );
        // 64 KB of input: the fulfil does not carry it.
        assert_eq!(
            fulfil_da_too_large(BACKEND_RISC0, &job(risc0, 65_536, 0, 0), 32, cap),
            None
        );
        assert_eq!(
            fulfil_da_too_large(
                BACKEND_SP1,
                &job(ProofSystem::Sp1Groth16, 4_096, 0, 0),
                64,
                cap
            ),
            None
        );
        for (journal, callback, verifier) in
            [(4_096usize, 0usize, 0usize), (32, 4_096, 0), (32, 0, 4_096)]
        {
            let why = fulfil_da_too_large(
                BACKEND_RISC0,
                &job(risc0, 0, callback, verifier),
                journal,
                cap,
            )
            .expect("over the cap");
            assert!(why.starts_with("FulfilDaTooLarge"), "{why}");
            assert!(why.contains("2048"), "{why}");
        }
        // An unmeasured job is sized at the largest journal: over any cap.
        assert!(fulfil_da_too_large(
            BACKEND_RISC0,
            &job(risc0, 0, 0, 0),
            zkminer_chain::jobs::MAX_JOURNAL_BYTES,
            zkminer_chain::da::MAX_FULFIL_DA_CAP_BYTES
        )
        .is_some());
        assert_eq!(fulfil_seal_len(BACKEND_RISC0, risc0.id()), 260);
        assert_eq!(
            fulfil_seal_len(BACKEND_RISC0, ProofSystem::Risc0Hybrid.id()),
            260
        );
        assert_eq!(
            fulfil_seal_len(BACKEND_RISC0, ProofSystem::Risc0KeccakStark.id()),
            4
        );
        assert_eq!(
            fulfil_seal_len(BACKEND_SP1, ProofSystem::Sp1Groth16.id()),
            356
        );
    }

    /// In the lifecycle: every attempt's proof goes through the check before the loop can end
    /// with it, a refusal becomes the attempt's error (so the retry and its steering apply), and
    /// the Keccak stage and the fulfil come after.
    #[test]
    fn the_lifecycle_checks_each_attempts_proof_before_it_builds_on_it() {
        let src = include_str!("../run.rs");
        let job = src
            .split_once("\nasync fn process_job_lifecycle(")
            .expect("process_job_lifecycle moved; move this with it")
            .1;
        let check = job
            .find("match fulfil::check_worker_proof(\n                        seal_kind,\n                        descriptor.programId,\n                        pq::output_kind(descriptor.proofSystemId).wants_succinct(),")
            .expect("the check of the attempt's proof, its succinct receipt with it");
        let rejected = job
            .find("Err(anyhow::Error::new(fulfil::SealRejected {")
            .expect("a refusal is the attempt's error");
        let accept = job
            .find("break p;")
            .expect("the loop's only way out with a proof");
        let stage = job
            .find("pq_share::keccak_stark_stage(")
            .expect("the Keccak stage");
        let send = job.find(".fulfill_job").expect("the fulfil");
        assert!(check < rejected && rejected < accept && accept < stage && stage < send);
        assert_eq!(job.matches("break p;").count(), 1);
    }

    /// The inline lifecycle's fulfil loop, as written in `run.rs`.
    fn fulfil_loop() -> &'static str {
        let src = include_str!("../run.rs");
        let job = src
            .split_once("\nasync fn process_job_lifecycle(")
            .expect("process_job_lifecycle moved; move this with it")
            .1;
        let from = job
            .find("// 11. Fulfil on-chain.")
            .expect("the fulfil step");
        let to = job[from..]
            .find("// 12. Success")
            .expect("the step after the fulfil");
        &job[from..from + to]
    }

    /// A fulfil that was MINED and reverted leaves nothing pending: the loop must wait its ordinary
    /// retry interval, never the one second it gives a pooled transaction it is about to
    /// re-publish (each round after a mined revert would be a new transaction).
    #[test]
    fn a_mined_revert_waits_the_ordinary_interval() {
        let f = fulfil_loop();
        assert!(
            f.contains(".is_some_and(FulfilFailure::pending_unconfirmed);"),
            "the loop no longer asks the failure whether a send is pending"
        );
        assert!(
            !f.contains("f.published && f.class"),
            "published + Unknown is also what a mined revert with no readable reason looks like"
        );
        // The one-second arm is that flag's alone, and it comes after the release-point check.
        let release_point = f
            .find(
                "Some(b) if b <= FULFIL_RETRY_WAIT + Duration::from_secs(MIN_ATTEMPT_BUDGET_SECS)",
            )
            .expect("the release-point check");
        let at_once = f
            .find("_ if published_unconfirmed => tokio::time::sleep(Duration::from_secs(1)).await,")
            .expect("the resume-at-once arm");
        let ordinary = f
            .find("_ => tokio::time::sleep(FULFIL_RETRY_WAIT).await,")
            .expect("the ordinary wait");
        assert!(release_point < at_once && at_once < ordinary);
        assert_eq!(f.matches("Duration::from_secs(1)").count(), 1);
    }

    /// The chain client's hold after mined reverts is logged as what it is (no protocol state
    /// credits its time), and still ends at the release point like every kept fulfil.
    #[test]
    fn the_mined_revert_hold_is_named() {
        let f = fulfil_loop();
        let hold = f
            .find("if name == zkminer_chain::jobs::MINED_REVERT_HOLD_NAME")
            .expect("the hold's own arm");
        let keep = f
            .find("FulfilClass::Keep => tracing::warn!(")
            .expect("the Keep arm");
        assert!(
            hold < keep,
            "the named arm must come first, or Keep takes it"
        );
    }
}
