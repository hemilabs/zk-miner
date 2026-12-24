//! The Keccak STARK final stage's worker side (plan risc0-full §3.3, §7.3, App. E.1; protocol 20).
//!
//! - A GPU worker proving a job whose `Prove::output` wants it returns the Poseidon2 succinct
//!   receipt its proof went through ([`succinct_bytes`]), verified, beside (for a hybrid) the
//!   Groth16 seal made from that same receipt.
//! - The CPU unit (this binary built with `cpu`, no GPU feature: the fork's GPU builds refuse the
//!   `"keccak-256"` suite) answers `PqParams` ([`pq_params`]) and `Rewrap` ([`rewrap`]): it
//!   re-proves the succinct receipt with `identity_keccak` (rate 1/16, 17 queries, a 32-bit query
//!   proof of work searched on its CPU) and verifies the result under
//!   `VerifierContext::keccak_identity()` before answering. The host verifies it again.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use risc0_zkvm::sha::Digestible;
use risc0_zkvm::{
    ReceiptClaim, SuccinctReceipt, SuccinctReceiptVerifierParameters, VerifierContext,
};

/// Bytes of a Keccak identity stage seal (`KECCAK_IDENTITY_SEAL_BYTES`).
pub const KECCAK_SEAL_BYTES: usize = 90_584;

/// The largest succinct receipt a `Rewrap` accepts: a Poseidon2 succinct receipt is about 220 KB
/// serialized (55,667 seal words plus its claim and control proof).
const MAX_SUCCINCT_BYTES: usize = 4 << 20;

/// Whether this build can prove the Keccak identity stage: a CPU-only build. The fork's CUDA,
/// ROCm, Intel and Metal builds refuse the `"keccak-256"` suite at every entry point.
pub fn can_rewrap() -> bool {
    !cfg!(any(
        feature = "cuda",
        feature = "rocm",
        feature = "intel",
        feature = "metal"
    ))
}

/// The `PqParamsResult` value of this build: the Keccak identity stage's verifier-parameters
/// digest, its control root and seal length, under [`zkminer_prover_protocol::pq_params_digest`].
/// The host computes the same from its own risc0 and refuses a unit that answers otherwise.
pub fn pq_params() -> [u8; 32] {
    let params = SuccinctReceiptVerifierParameters::keccak_identity();
    let digest = params.digest();
    zkminer_prover_protocol::pq_params_digest(&[
        b"keccak-256",
        digest.as_bytes(),
        params.control_root.as_bytes(),
        &(KECCAK_SEAL_BYTES as u32).to_be_bytes(),
    ])
}

/// The bincode bytes of a job proof's succinct receipt (`ProofResult::succinct`).
pub fn succinct_bytes(receipt: &risc0_zkvm::Receipt) -> Result<Vec<u8>> {
    let succinct = receipt
        .inner
        .succinct()
        .map_err(|e| anyhow::anyhow!("expected a succinct receipt: {e}"))?;
    bincode::serialize(succinct).context("serialize the succinct receipt")
}

/// What a `Rewrap` produced.
pub struct Rewrapped {
    /// The bincode Keccak identity stage receipt.
    pub stark_receipt: Vec<u8>,
    pub stage_secs: f64,
    pub grind_secs: f64,
    /// Whether a card's nonce was used.
    pub grind_on_gpu: bool,
}

/// The worker loop's command input, shared with [`HostGrinder`].
pub type Input = Arc<Mutex<std::io::BufReader<std::io::Stdin>>>;

/// How long the unit waits for the host's `GrindNonce` before it grinds on its own CPU. The host
/// answers at once when no card is idle, and a card's search ends within its 2^36-nonce bound.
const HOST_GRIND_WAIT: Duration = Duration::from_secs(60);

/// A refusal of the `Rewrap`'s input (not this unit's fault): answered `InvalidInput`.
#[derive(Debug)]
pub struct BadSuccinct(pub String);

impl std::fmt::Display for BadSuccinct {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the succinct receipt to re-prove is unusable: {}",
            self.0
        )
    }
}

impl std::error::Error for BadSuccinct {}

/// The query proof-of-work search of a `Rewrap` (risc0-full App. E.1 `GrindNeeded`/`GrindNonce`,
/// simplified): the state goes to the host, which may have an idle card search it; a nonce that
/// comes back is checked here, and anything else (no answer within [`HOST_GRIND_WAIT`], `None`, a
/// nonce that fails the check) falls back to the CPU grinder from the same start. Timed either way.
pub struct HostGrinder {
    request_id: u64,
    input: Option<Input>,
    spent: Mutex<Duration>,
    on_gpu: std::sync::atomic::AtomicBool,
}

impl HostGrinder {
    pub fn new(request_id: u64, input: Input) -> Self {
        Self {
            request_id,
            input: Some(input),
            spent: Mutex::new(Duration::ZERO),
            on_gpu: Default::default(),
        }
    }

    /// The CPU grinder alone (tests, and a unit without a host channel).
    #[cfg(test)]
    pub fn cpu_only() -> Self {
        Self {
            request_id: 0,
            input: None,
            spent: Mutex::new(Duration::ZERO),
            on_gpu: Default::default(),
        }
    }

    /// The host's answer to a `GrindNeeded`, if one comes in time.
    fn ask_host(&self, state: &[u8; 32], bits: u32, start: u64) -> Option<u64> {
        let input = self.input.as_ref()?;
        let out = crate::IPC_OUT.get()?;
        let msg = zkminer_prover_protocol::WorkerResponse::GrindNeeded {
            request_id: self.request_id,
            state: *state,
            bits,
            start,
        };
        if zkminer_prover_protocol::write_message(&mut crate::SharedOut(out.clone()), &msg).is_err()
        {
            return None;
        }
        let deadline = Instant::now() + HOST_GRIND_WAIT;
        let mut input = input.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if input.buffer().is_empty() && !readable(left) {
                tracing::warn!(
                    "no GrindNonce from the host in {HOST_GRIND_WAIT:?}: grinding on the CPU"
                );
                return None;
            }
            match zkminer_prover_protocol::read_message::<_, zkminer_prover_protocol::WorkerCommand>(
                &mut *input,
            ) {
                Ok(zkminer_prover_protocol::WorkerCommand::GrindNonce { request_id, nonce })
                    if request_id == self.request_id =>
                {
                    return nonce;
                }
                Ok(other) => {
                    // Nothing but this `Rewrap`'s answer is expected while it runs.
                    tracing::warn!(
                        "dropping a command during a Rewrap's proof-of-work wait: {other:?}"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        "reading the host's GrindNonce failed ({e}): grinding on the CPU"
                    );
                    return None;
                }
            }
        }
    }
}

/// Whether stdin has data within `wait` (`poll(2)` on fd 0).
#[cfg(unix)]
fn readable(wait: Duration) -> bool {
    let mut fds = libc::pollfd {
        fd: 0,
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = wait.as_millis().min(i32::MAX as u128) as i32;
    let rc = unsafe { libc::poll(&mut fds, 1, ms) };
    rc > 0
}

#[cfg(not(unix))]
fn readable(_wait: Duration) -> bool {
    true
}

impl risc0_zkp::prove::pow::PowGrinder for HostGrinder {
    fn grind(&self, state: &[u8; 32], bits: u32, start: u64) -> Option<u64> {
        let t = Instant::now();
        let from_host = self
            .ask_host(state, bits, start)
            .filter(|n| risc0_zkp::core::hash::keccak::pow_valid(state, bits, *n));
        let nonce = match from_host {
            Some(n) => {
                self.on_gpu
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                n
            }
            None => risc0_zkp::prove::pow::grind_cpu(state, bits, start),
        };
        *self.spent.lock().unwrap_or_else(|p| p.into_inner()) += t.elapsed();
        Some(nonce)
    }
}

/// Re-prove `succinct` (bincode `SuccinctReceipt<ReceiptClaim>`) with the Keccak identity stage,
/// the query proof of work searched from `pow_start`; verify the result under the Keccak verifier
/// context and check it proves the same claim. Errors are this unit's, except [`BadSuccinct`].
pub fn rewrap(succinct: &[u8], pow_start: u64, grinder: HostGrinder) -> Result<Rewrapped> {
    if !can_rewrap() {
        bail!(
            "this worker is a GPU build, whose risc0 refuses the \"keccak-256\" suite: the Keccak \
             stage runs only in zkminer-prove-risc0-cpu"
        );
    }
    if succinct.len() > MAX_SUCCINCT_BYTES {
        return Err(BadSuccinct(format!("{} bytes", succinct.len())).into());
    }
    let inner: SuccinctReceipt<ReceiptClaim> = bincode::deserialize(succinct)
        .map_err(|e| anyhow::Error::new(BadSuccinct(format!("does not decode: {e}"))))?;
    // The GPU worker verified it; a unit spending a minute on a receipt that does not verify
    // would only fail at the end. Milliseconds.
    inner
        .verify_integrity_with_context(&VerifierContext::default())
        .map_err(|e| anyhow::Error::new(BadSuccinct(format!("does not verify: {e}"))))?;
    let claim = inner.claim.digest();

    let grinder = Arc::new(grinder);
    let started = Instant::now();
    let receipt = prove_stage(&inner, grinder.clone(), pow_start)?;
    let stage_secs = started.elapsed().as_secs_f64();
    let grind_secs = grinder
        .spent
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_secs_f64();
    let grind_on_gpu = grinder.on_gpu.load(std::sync::atomic::Ordering::Relaxed);

    check_stage_receipt(&receipt, &claim)?;
    let stark_receipt = bincode::serialize(&receipt).context("serialize the Keccak receipt")?;
    Ok(Rewrapped {
        stark_receipt,
        stage_secs,
        grind_secs,
        grind_on_gpu,
    })
}

#[cfg(not(any(
    feature = "cuda",
    feature = "rocm",
    feature = "intel",
    feature = "metal"
)))]
fn prove_stage(
    inner: &SuccinctReceipt<ReceiptClaim>,
    grinder: Arc<HostGrinder>,
    pow_start: u64,
) -> Result<SuccinctReceipt<ReceiptClaim>> {
    let grinder: Arc<dyn risc0_zkp::prove::pow::PowGrinder> = grinder;
    risc0_zkvm::recursion::identity_keccak_with_pow_start(inner, Some(grinder), pow_start).map_err(
        |e| match e.downcast_ref::<risc0_zkvm::recursion::UnusableInnerReceipt>() {
            // identity.zkr cannot re-prove this receipt: the input's fault, not this unit's.
            Some(u) => anyhow::Error::new(BadSuccinct(u.to_string())),
            None => e,
        },
    )
}

#[cfg(any(
    feature = "cuda",
    feature = "rocm",
    feature = "intel",
    feature = "metal"
))]
fn prove_stage(
    _inner: &SuccinctReceipt<ReceiptClaim>,
    _grinder: Arc<HostGrinder>,
    _pow_start: u64,
) -> Result<SuccinctReceipt<ReceiptClaim>> {
    bail!("a GPU build does not prove the Keccak identity stage")
}

/// What the unit checks of its own result before answering (the host checks it again): the
/// Keccak hash function, a seal of exactly [`KECCAK_SEAL_BYTES`], verification under the Keccak
/// verifier context, and the inner receipt's claim.
pub fn check_stage_receipt(
    receipt: &SuccinctReceipt<ReceiptClaim>,
    claim: &risc0_zkvm::sha::Digest,
) -> Result<()> {
    ensure!(
        receipt.hashfn == "keccak-256",
        "the stage receipt's hash function is {:?}",
        receipt.hashfn
    );
    ensure!(
        receipt.seal.len() * 4 == KECCAK_SEAL_BYTES,
        "the stage seal has {} bytes, not {KECCAK_SEAL_BYTES}",
        receipt.seal.len() * 4
    );
    receipt
        .verify_integrity_with_context(&VerifierContext::keccak_identity())
        .context("the Keccak stage receipt does not verify under the Keccak verifier context")?;
    ensure!(
        receipt.claim.digest() == *claim,
        "the Keccak stage receipt proves another claim than the receipt it re-proved"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_params_are_stable_and_bind_the_keccak_parameters() {
        // The same in every build (CPU and GPU): only parameters, no prover.
        assert_eq!(pq_params(), pq_params());
        let default = SuccinctReceiptVerifierParameters::default();
        let other = zkminer_prover_protocol::pq_params_digest(&[
            b"keccak-256",
            default.digest().as_bytes(),
            default.control_root.as_bytes(),
            &(KECCAK_SEAL_BYTES as u32).to_be_bytes(),
        ]);
        assert_ne!(pq_params(), other);
    }

    #[test]
    fn a_rewrap_refuses_bytes_that_are_not_a_receipt() {
        let cpu = HostGrinder::cpu_only;
        if !can_rewrap() {
            let e = rewrap(&[1, 2, 3], 0, cpu()).err().unwrap();
            assert!(format!("{e:#}").contains("GPU build"), "{e:#}");
            return;
        }
        let e = rewrap(&[1, 2, 3], 0, cpu()).err().unwrap();
        assert!(e.downcast_ref::<BadSuccinct>().is_some(), "{e:#}");
        let e = rewrap(&vec![0u8; MAX_SUCCINCT_BYTES + 1], 0, cpu())
            .err()
            .unwrap();
        assert!(e.downcast_ref::<BadSuccinct>().is_some(), "{e:#}");
    }
}
