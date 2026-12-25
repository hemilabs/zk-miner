//! The RISC Zero Keccak STARK route's host side (plan risc0-full §7.1, §7.3, §7.4; simplified for
//! a testnet). Two proof-system ids:
//!
//! - `risczero.keccak-stark.v1.r2` (single leg): the GPU worker proves to the Poseidon2 succinct
//!   receipt (no Groth16 wrap), the CPU unit re-proves it with the Keccak identity stage, the host
//!   verifies that receipt, encodes its seal for the Facts registry and uploads the session; the
//!   fulfil then carries the adapter's 4-byte selector.
//! - `risczero.groth16+keccak-stark.v1.r2` (hybrid): the same, and the GPU worker also wraps that
//!   succinct receipt to Groth16; the fulfil carries today's 260-byte seal.
//!
//! The host trusts no worker for any of it: it deserializes the unit's receipt, requires the
//! Keccak hash function, its own claim digest (from the job's image id and the proof's journal)
//! and verification under `VerifierContext::keccak_identity()`, then encodes (the codec refuses a
//! seal whose pinned fields differ, and checks `decode(encode(s)) == s`), runs the encoded session
//! through the Solidity verifier's Rust model, and only then sends anything.
//!
//! The session goes from the uploader keys ([`init_uploaders`]; zkminer-chain's `pq_session`), and
//! after a restart the seal recorded before the first send is used again, so a half-uploaded
//! session resumes where the chain has it.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use alloy::primitives::{Address, B256};
use anyhow::{bail, ensure, Context, Result};
use risc0_evm_model::codec;
use risc0_evm_model::facts::{Opts, Verdict};
use risc0_evm_model::table::CodeTable;
use risc0_zkvm::sha::Digestible;
use zkminer_chain::auction::ProofSystem;
use zkminer_chain::client::ChainClient;
use zkminer_chain::deployment::KeccakStarkRoute;
use zkminer_chain::pq_session::{Rechunk, UploadPolicy, UploadStop, UploaderPool};
use zkminer_prover_protocol::OutputKind;

/// Bytes of a Keccak identity stage seal.
pub(super) const SEAL_BYTES: usize = 90_584;

/// The least time a `Rewrap` gets once the CPU unit works on it: the stage (≈4–8 s) and a CPU grind
/// of 2^32 hashes (mean ≈45 s on 16 cores, p99 ≈206 s; ≈83 s / 380 s on 8), with room.
pub(super) const REWRAP_TIMEOUT: Duration = Duration::from_secs(600);

/// How long a `Rewrap` may run once the unit works on it, for `wrap_secs`, the time the claim gate
/// reserves for one on this machine (`pq_gate::pq_wrap_secs`: the stage and the CPU grinder's p99
/// on its cores, or its slowest `Rewrap` so far): twice that, and at least [`REWRAP_TIMEOUT`]. An
/// honest grind on a machine with few cores (p99 835 s on 4) is then not killed at 600 s, which
/// only a hung unit should be; the stage's deadline bounds it either way.
pub(super) fn rewrap_limit(wrap_secs: u64) -> Duration {
    REWRAP_TIMEOUT.max(Duration::from_secs(wrap_secs.saturating_mul(2)))
}

/// A `Rewrap` that never ran: the unit was busy with other jobs' stages, or the host's memory was
/// short of its charge, until the stage could wait no longer. Neither is a try.
fn rewrap_not_run(e: &anyhow::Error) -> bool {
    e.downcast_ref::<zkminer_prover::pq_unit::UnitBusy>()
        .is_some()
        || e.downcast_ref::<zkminer_prover_protocol::types::HostMemoryShortage>()
            .is_some_and(|s| !s.attempted)
}

/// The session uploader's keys, shared by every job's stage ([`init_uploaders`]).
static UPLOADERS: OnceLock<Arc<UploaderPool>> = OnceLock::new();

/// Set up the uploader keys from `[prover]`'s `pq_*` knobs for a host with `gpus` proving cards,
/// and settle, in the background, whatever the last run recorded at their nonces (plan risc0-full
/// App. E.2 *Crash safety*), then keep them funded. Once per process; a stage before it gets the
/// defaults. Returns that background task, for the caller to watch (`supervise::PQ_FUNDING`): it
/// runs for the life of the process, and hash claims go by the funding it reads.
pub(super) fn init_uploaders(
    client: &ChainClient,
    config: &zkminer_config::ZkMinerConfig,
    gpus: usize,
    state: &zkminer_tui::state::SharedState,
) -> Option<tokio::task::JoinHandle<()>> {
    if super::watch_only() || UPLOADERS.get().is_some() {
        return None;
    }
    for w in tip_warnings(&config.prover.pq, client.fee_ceiling) {
        tracing::warn!("Keccak STARK: {w}");
    }
    if let Some(w) = config.prover.pq.final_chunk_margin_warning() {
        tracing::warn!("Keccak STARK: {w}");
    }
    let backlog = match config.dev_da_backlog_bytes() {
        Some(b) => zkminer_chain::da::BacklogSource::Fixed(
            zkminer_chain::da::BacklogReading::fixed(zkminer_chain::da::Backlog::Known(b), Some(0)),
        ),
        // The miner's one reader: the claim gates and every fulfil read through the same cache.
        None => zkminer_chain::da::BacklogSource::Reader(client.backlog_reader()),
    };
    match new_pool(
        client,
        &config.prover.pq,
        gpus,
        backlog,
        Some(state.clone()),
    ) {
        Ok(pool) => {
            if UPLOADERS.set(pool.clone()).is_ok() {
                tracing::info!(
                    "Keccak STARK: {} session uploader key(s): {}",
                    pool.addresses().len(),
                    pool.addresses()
                        .iter()
                        .map(|a| a.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                // Settle what the last run recorded first: the funder's first pass then finds
                // every key free and tops them up before any hash claim needs one.
                return Some(tokio::spawn(async move {
                    zkminer_chain::rpc_meter::with_lane(
                        zkminer_chain::rpc_meter::Lane::HeldLock,
                        pool.recover(),
                    )
                    .await;
                    fund_uploaders(pool).await;
                }));
            }
            None
        }
        Err(e) => {
            tracing::error!("Keccak STARK: the session uploader keys: {e:#}");
            None
        }
    }
}

/// The operator's `[prover]` session tips above the fee ceiling (`ceiling` wei): the uploader holds
/// every session transaction to the ceiling (the most tip any transaction of the key carries), and
/// the claim gate prices sessions at it, so such a tip is not what is paid. Said at start.
fn tip_warnings(knobs: &zkminer_config::pq::PqConfig, ceiling: u128) -> Vec<String> {
    [
        ("pq_upload_tip_wei", knobs.upload_tip_wei()),
        ("pq_upload_fixed_tip_wei", knobs.upload_fixed_tip_wei()),
    ]
    .into_iter()
    .filter(|(_, v)| u128::from(*v) > ceiling)
    .map(|(key, v)| {
        format!(
            "[prover] {key} = {v} wei is above the fee ceiling ({ceiling} wei, [chain] \
             fee_ceiling_gwei): session transactions go out at the ceiling at most, and hash jobs \
             are priced at it. Lower {key}, or raise the ceiling if that tip is meant"
        )
    })
    .collect()
}

fn new_pool(
    client: &ChainClient,
    knobs: &zkminer_config::pq::PqConfig,
    gpus: usize,
    backlog: zkminer_chain::da::BacklogSource,
    state: Option<zkminer_tui::state::SharedState>,
) -> Result<Arc<UploaderPool>> {
    let policy = UploadPolicy::from_config(
        knobs,
        gpus,
        client.fee_ceiling,
        super::DEADLINE_RELEASE_MARGIN_SECS,
        super::MIN_ATTEMPT_BUDGET_SECS,
        backlog,
    );
    let root = dirs::home_dir().map(|h| h.join(".zkminer").join("pq-seals"));
    let probe = zkminer_chain::pq_session::router_lock_probe(client);
    let pool = UploaderPool::new(client, policy, root, probe)?;
    // A top-up leaves on the staked key what the fulfils of the locks it holds need, as a stake
    // from inside the miner does (the same count: `MinerState::locks_held`).
    Ok(Arc::new(match state {
        Some(state) => pool.keeping_for(Arc::new(move || {
            let state = state.clone();
            Box::pin(async move { state.read().await.locks_held() })
        })),
        None => pool,
    }))
}

/// How often the keys' balances are read for the claim gate (and topped up); sooner while a key
/// is below a session's worth (its top-up may have waited on the staked key's transactions).
const FUNDING_EVERY: Duration = Duration::from_secs(60);
const FUNDING_RETRY: Duration = Duration::from_secs(10);

/// While the hash ids are served: read the uploader keys' balances for the claim gate and top up,
/// from the staked key, any key below its floor that no session holds, when the staked key has no
/// transaction waiting (plan risc0-full App. E.2 *Uploader keys*).
async fn fund_uploaders(pool: Arc<UploaderPool>) {
    loop {
        let serving = !super::PQ_ROUTES
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty();
        let mut every = FUNDING_EVERY;
        if serving {
            match pool.refresh_funding(true).await {
                Ok(f) => {
                    if f.ready == 0 {
                        tracing::warn!(
                            "Keccak STARK: no uploader key holds a session's worth ({} wei; the \
                             least holds {} wei): hash claims wait for the staked key's top-ups{}",
                            f.session_wei,
                            f.least_wei,
                            if f.stopped > 0 {
                                format!(
                                    ", which are stopped for {} of {} key(s) (see the PQ-TOPUP \
                                     page)",
                                    f.stopped, f.keys
                                )
                            } else {
                                String::new()
                            }
                        );
                    }
                    if f.ready < f.keys {
                        every = FUNDING_RETRY;
                    }
                }
                Err(e) => {
                    tracing::warn!("Keccak STARK: reading the uploader keys: {e:#}");
                    every = FUNDING_RETRY;
                }
            }
        }
        tokio::time::sleep(every).await;
    }
}

/// How many uploader keys carry sessions (1 before they are set up).
pub(super) fn uploader_key_count() -> usize {
    UPLOADERS.get().map_or(1, |p| p.addresses().len())
}

/// The p95 inclusion latency of the uploader's last session transactions, if any.
pub(super) fn uploader_latency_p95() -> Option<f64> {
    UPLOADERS.get().and_then(|p| p.latency_p95())
}

/// What the uploader keys hold, as last read (`None` before the first read).
pub(super) fn uploader_funding() -> Option<zkminer_chain::pq_session::Funding> {
    UPLOADERS.get().and_then(|p| p.funding())
}

/// The pool [`init_uploaders`] set up, or one with the defaults.
fn uploaders(client: &ChainClient, gpus: usize) -> Result<Arc<UploaderPool>> {
    if let Some(p) = UPLOADERS.get() {
        return Ok(p.clone());
    }
    let pool = new_pool(
        client,
        &Default::default(),
        gpus,
        zkminer_chain::da::BacklogSource::Reader(client.backlog_reader()),
        None,
    )?;
    Ok(UPLOADERS.get_or_init(|| pool).clone())
}

/// The worker output a proof system's job proof must end in.
pub(super) fn output_kind(proof_system_id: B256) -> OutputKind {
    match ProofSystem::from_id(proof_system_id) {
        Some(ProofSystem::Risc0KeccakStark) => OutputKind::KeccakStark,
        Some(ProofSystem::Risc0Hybrid) => OutputKind::Hybrid,
        _ => OutputKind::Groth16,
    }
}

/// The host's `PqParamsResult` value: its own risc0's Keccak identity stage parameters, as the CPU
/// unit computes them (`zkminer-prove-risc0`'s `pq::pq_params`).
pub(super) fn host_pq_params() -> [u8; 32] {
    let params = risc0_zkvm::SuccinctReceiptVerifierParameters::keccak_identity();
    let digest = params.digest();
    zkminer_prover_protocol::pq_params_digest(&[
        b"keccak-256",
        digest.as_bytes(),
        params.control_root.as_bytes(),
        &(SEAL_BYTES as u32).to_be_bytes(),
    ])
}

/// The claim digest a fact is written for: `ReceiptClaim::ok(imageId, sha256(journal))`, the digest
/// the adapters look up (and the Groth16 verifier checks).
pub(super) fn claim_digest(image_id: B256, journal: &[u8]) -> B256 {
    let claim = risc0_zkvm::ReceiptClaim::ok(
        risc0_zkvm::sha::Digest::from_bytes(image_id.0),
        journal.to_vec(),
    );
    B256::from_slice(claim.digest().as_bytes())
}

/// A receipt the host checked: the seal's words and the claim it proves.
pub(super) struct HostChecked {
    pub words: Vec<u32>,
    pub claim: B256,
    /// The query proof-of-work nonce, `hi << 32 | lo` (a re-grind starts past its high word).
    pub query_nonce: u64,
}

/// The host check (§7.3): the unit's `stark_receipt` must deserialize, use `"keccak-256"`, prove
/// `claim` (the host's own digest) and verify under `VerifierContext::keccak_identity()`, with a
/// seal of exactly [`SEAL_BYTES`].
pub(super) fn host_check(stark_receipt: &[u8], claim: B256) -> Result<HostChecked> {
    let receipt: risc0_zkvm::SuccinctReceipt<risc0_zkvm::ReceiptClaim> =
        bincode::deserialize(stark_receipt).context("the CPU unit's receipt does not decode")?;
    ensure!(
        receipt.hashfn == "keccak-256",
        "the CPU unit's receipt uses hash function {:?}, not keccak-256",
        receipt.hashfn
    );
    ensure!(
        receipt.seal.len() * 4 == SEAL_BYTES,
        "the CPU unit's seal has {} bytes, not {SEAL_BYTES}",
        receipt.seal.len() * 4
    );
    let got = B256::from_slice(receipt.claim.digest().as_bytes());
    ensure!(
        got == claim,
        "the CPU unit's receipt proves claim {got}, not this job's {claim}"
    );
    receipt
        .verify_integrity_with_context(&risc0_zkvm::VerifierContext::keccak_identity())
        .context("the CPU unit's receipt does not verify under the Keccak verifier context")?;
    let words = receipt.seal.clone();
    let s = risc0_evm_model::seal::Seal::parse(&words).context("the seal does not parse")?;
    let query_nonce = (u64::from(s.nonce_q[0]) << 32) | u64::from(s.nonce_q[1]);
    Ok(HostChecked {
        words,
        claim,
        query_nonce,
    })
}

/// The largest succinct receipt taken from a risc0 worker (the CPU unit's `Rewrap` takes no more):
/// a Poseidon2 succinct receipt is about 220 KB serialized.
const MAX_WORKER_SUCCINCT_BYTES: usize = 4 << 20;

/// The succinct receipt a risc0 worker returned with a Keccak STARK job's proof, checked in the
/// miner before the Keccak stage is given it: at most [`MAX_WORKER_SUCCINCT_BYTES`], decoding, for
/// this job's claim (`ReceiptClaim::ok(image_id, sha256(journal))`), and verifying (its seal, under
/// the linked risc0's verifier parameters). A worker a guest took over can return anything there,
/// another claim's receipt included; the CPU unit then refused it after the lock, and the lock was
/// released on it with the caller and the card blamed, by every Keccak job sent to that worker
/// until its recycle. `Err` says what is wrong, in the miner's words.
pub(super) fn check_succinct(receipt: &[u8], image_id: B256, journal: &[u8]) -> Result<(), String> {
    if receipt.len() > MAX_WORKER_SUCCINCT_BYTES {
        return Err(format!(
            "its succinct receipt is {} bytes, over {MAX_WORKER_SUCCINCT_BYTES}",
            receipt.len()
        ));
    }
    let r: risc0_zkvm::SuccinctReceipt<risc0_zkvm::ReceiptClaim> = bincode::deserialize(receipt)
        .map_err(|_| "its succinct receipt does not decode".to_string())?;
    let want = claim_digest(image_id, journal);
    let got = B256::from_slice(r.claim.digest().as_bytes());
    if got != want {
        return Err(format!(
            "its succinct receipt proves claim {got}, not this job's {want}"
        ));
    }
    // Run on what a worker sent: a verifier that panics on it is a refusal, not the miner's end.
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        r.verify_integrity_with_context(&risc0_zkvm::VerifierContext::default())
    })) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err("its succinct receipt does not verify".into()),
        Err(_) => Err("the check of its succinct receipt did not finish".into()),
    }
}

/// A seal encoded for the Facts registry and checked locally.
pub(super) struct Encoded {
    pub fixed: Vec<u8>,
    pub chunks: Vec<(u64, Vec<u8>)>,
    pub positions: [u32; 17],
    /// The plan's name: "unbound" (8 + 8, then the withheld query 16) or "bound" (9 + 8).
    pub plan: &'static str,
}

/// The succinct receipt the risc0 worker returned could not be staged, by its own defect: what the
/// CPU unit made of it failed the host check twice (it proves another claim than the job's, or
/// does not verify). With [`zkminer_prover::pq_unit::RewrapRefused`] (the unit refused it), the
/// proof's failure, not the unit's or the chain's: see [`is_receipt_defect`]. Either is said only
/// once the miner's own check of the receipt ([`succinct_verifies`]) agrees ([`judged`]).
#[derive(Debug)]
pub(super) struct ReceiptDefect;

impl std::fmt::Display for ReceiptDefect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the risc0 worker's succinct receipt cannot be staged")
    }
}

/// Whether a Keccak stage failed on the receipt it was given ([`ReceiptDefect`], or the CPU unit's
/// `RewrapRefused`): the proving device's failure, as any other defect of a proof it returned.
#[cfg(any(target_os = "linux", windows, test))]
pub(super) fn is_receipt_defect(e: &anyhow::Error) -> bool {
    e.downcast_ref::<ReceiptDefect>().is_some()
        || e.downcast_ref::<zkminer_prover::pq_unit::RewrapRefused>()
            .is_some()
}

/// The most bytes of a succinct receipt the CPU unit takes (`zkminer-prove-risc0`'s
/// `MAX_SUCCINCT_BYTES`).
const MAX_SUCCINCT_BYTES: usize = 4 << 20;

/// The miner's own check of the GPU worker's succinct receipt, the one the CPU unit re-proves: at
/// most what the unit takes, it decodes, verifies under the default verifier context and proves
/// `claim`. Milliseconds; run only when the unit failed on the receipt, to tell whose failure that
/// was ([`judged`]).
pub(super) fn succinct_verifies(succinct: &[u8], claim: B256) -> Result<()> {
    ensure!(
        succinct.len() <= MAX_SUCCINCT_BYTES,
        "the succinct receipt has {} bytes, more than the CPU unit takes ({MAX_SUCCINCT_BYTES})",
        succinct.len()
    );
    let receipt: risc0_zkvm::SuccinctReceipt<risc0_zkvm::ReceiptClaim> =
        bincode::deserialize(succinct).context("the succinct receipt does not decode")?;
    receipt
        .verify_integrity_with_context(&risc0_zkvm::VerifierContext::default())
        .context("the succinct receipt does not verify")?;
    let got = B256::from_slice(receipt.claim.digest().as_bytes());
    ensure!(
        got == claim,
        "the succinct receipt proves claim {got}, not this job's {claim}"
    );
    Ok(())
}

/// The stage's error `e` after the CPU unit failed on a receipt (refused it, or twice answered with
/// what fails the host check), once the miner checked that receipt itself (`own`): a receipt the
/// miner's check fails too is the proof's defect, and `e` keeps what says so; one it verifies makes
/// the failure the unit's, which neither the proving card nor a witness caller is held to.
fn judged(e: anyhow::Error, own: &Result<()>) -> anyhow::Error {
    match own {
        Err(why) => e.context(format!(
            "the miner's own check of the receipt agrees ({why:#})"
        )),
        Ok(()) => anyhow::anyhow!(
            "the CPU unit failed on a receipt this miner verified itself: {}",
            zkminer_chain::programs::sanitize_log(&format!("{e:#}"))
        ),
    }
}

/// [`succinct_verifies`] off the async threads; a check that cannot run counts as failed.
async fn own_check(succinct: &Arc<Vec<u8>>, claim: B256) -> Result<()> {
    let s = succinct.clone();
    tokio::task::spawn_blocking(move || succinct_verifies(&s, claim))
        .await
        .unwrap_or_else(|e| Err(anyhow::anyhow!("the receipt check panicked: {e}")))
}

/// The CPU unit failed on job `job`'s receipt, which this miner verified: said so, as the unit is
/// replaced and the proof is not blamed.
fn page_unit_failed(job: B256, how: &str) {
    tracing::error!(
        "PAGE: PQ-UNIT-FAILED — the Keccak STARK CPU unit {how} for {}'s receipt, which this miner \
         verified itself: the unit is replaced and the proof is not held against its card. If this \
         repeats, the unit binary is not the one built with this zkminer or was tampered with: \
         install zkminer-prove-risc0-cpu again and restart",
        short(job)
    );
}

/// Why a seal cannot go out under an unbound plan: its withheld query's position repeats one of
/// queries 0..15, so its opening is already published (App. E.2 *Final chunk*). Re-grind past it.
#[derive(Debug)]
pub(super) struct WithheldPositionRepeats;

impl std::fmt::Display for WithheldPositionRepeats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the withheld query's position repeats an earlier query's")
    }
}

impl std::error::Error for WithheldPositionRepeats {}

/// Encode `words` (the codec refuses differing pinned fields and requires `decode(encode(s)) == s`)
/// and run the session through the Solidity verifier's model, which must accept for `claim`.
/// `bound`: a bound or NONE-binding job (nothing withheld).
pub(super) fn encode_and_model(
    words: &[u32],
    table: &CodeTable,
    claim: B256,
    bound: bool,
) -> Result<Encoded> {
    let plan = if bound { "bound" } else { "unbound" };
    let sess = match codec::encode_session(words, table, plan) {
        // The codec refuses this itself under the unbound plan; the caller re-grinds on our type.
        Err(e) if e.downcast_ref::<codec::WithheldPositionRepeats>().is_some() => {
            return Err(WithheldPositionRepeats.into())
        }
        r => r.context("encoding the seal")?,
    };
    if !bound && sess.positions[..16].contains(&sess.positions[16]) {
        return Err(WithheldPositionRepeats.into());
    }
    let back = codec::decode_session(&sess.fixed, &sess.chunks, table)
        .context("the encoding does not decode")?;
    ensure!(
        back.to_words() == words,
        "decode(encode(seal)) differs from the seal"
    );
    let (verdict, _) = risc0_evm_model::verify_session(&sess, table, Opts::default());
    match verdict {
        Verdict::Accept { claim: c } if B256::from(c) == claim => {}
        Verdict::Accept { claim: c } => bail!(
            "the verifier model accepts the session for claim {}, not {claim}",
            B256::from(c)
        ),
        other => bail!("the verifier model rejects the session: {other:?}"),
    }
    Ok(Encoded {
        fixed: sess.fixed,
        chunks: sess.chunks,
        positions: sess.positions,
        plan,
    })
}

/// The file beside a recorded seal that names its journal: the journal's SHA-256, never the journal
/// itself, whose bytes the guest chose (up to 32 KiB of a pattern an antivirus scanner may act on,
/// failing the write after the proof).
const JOURNAL_DIGEST: &str = "journal.sha256";

fn journal_digest(journal: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(journal).to_vec()
}

/// The seal recorded under `dir` before a session's first send, if it is this job's: same journal
/// (so the same claim), and the encoding and the verifier model accept it again. A restart then
/// resumes that session (same session id) instead of starting another.
fn resume_from_disk(
    dir: &std::path::Path,
    journal: &[u8],
    table: &CodeTable,
    claim: B256,
    bound: bool,
) -> Option<(HostChecked, Encoded)> {
    let seal = std::fs::read(dir.join("seal.bin")).ok()?;
    if std::fs::read(dir.join(JOURNAL_DIGEST)).ok()? != journal_digest(journal)
        || seal.len() != SEAL_BYTES
    {
        return None;
    }
    let words: Vec<u32> = seal
        .chunks_exact(4)
        .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
        .collect();
    let s = risc0_evm_model::seal::Seal::parse(&words)?;
    let query_nonce = (u64::from(s.nonce_q[0]) << 32) | u64::from(s.nonce_q[1]);
    match encode_and_model(&words, table, claim, bound) {
        Ok(e) => Some((
            HostChecked {
                words,
                claim,
                query_nonce,
            },
            e,
        )),
        Err(e) => {
            tracing::warn!(
                "the Keccak seal recorded at {} does not encode for this job ({e:#}); proving a \
                 new one",
                dir.display()
            );
            None
        }
    }
}

/// The code tables read so far, one per Facts address.
type CodeTables = Mutex<Vec<(Address, Arc<CodeTable>)>>;

/// The Facts registry's code table, read from the chain once per Facts address (and cached on
/// disk), verified to hash to the Keccak identity program's control ID. One read at a time: stages
/// that start together wait for the first one's table instead of each reading the registry's
/// contracts.
pub(super) async fn code_table(client: &ChainClient, facts: Address) -> Result<Arc<CodeTable>> {
    static TABLES: OnceLock<CodeTables> = OnceLock::new();
    static READING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let tables = TABLES.get_or_init(|| Mutex::new(Vec::new()));
    let known = || {
        tables
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .find(|(a, _)| *a == facts)
            .map(|(_, t)| t.clone())
    };
    if let Some(t) = known() {
        return Ok(t);
    }
    let _one = READING.lock().await;
    if let Some(t) = known() {
        return Ok(t);
    }
    let cache = dirs::home_dir().map(|h| {
        h.join(".zkminer")
            .join("pq")
            .join(format!("code-level16-{facts:x}.bin"))
    });
    let bytes = zkminer_chain::pq_session::read_code_table(client, facts, cache.as_deref()).await?;
    let table = match CodeTable::from_level16(&bytes) {
        Ok(t) => t,
        Err(e) => {
            // A bad cache is re-read from the chain once.
            if let Some(c) = &cache {
                let _ = std::fs::remove_file(c);
            }
            let bytes = zkminer_chain::pq_session::read_code_table(client, facts, None).await?;
            CodeTable::from_level16(&bytes)
                .map_err(|_| anyhow::Error::new(CodeTableMismatch))
                .with_context(|| {
                    format!("Facts {facts}'s code table does not hash to the control ID ({e:#})")
                })?
        }
    };
    let t = Arc::new(table);
    tables
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push((facts, t.clone()));
    Ok(t)
}

/// The registry's code table was read from the chain and is not the stage's: a verdict, not a
/// read to try again.
#[derive(Debug)]
struct CodeTableMismatch;

impl std::fmt::Display for CodeTableMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the code table read from the chain is not the Keccak identity program's")
    }
}

impl std::error::Error for CodeTableMismatch {}

/// A chain read the stage cannot go on without, tried again with a growing pause until it answers
/// or the stage's `deadline` comes. One that still fails then says nothing about the proof, which
/// is done (and whose session may be paid for): the lock is handed back, not released, and
/// recovery drives it again from the recorded seal, or releases it once its window leaves no room.
pub(super) async fn stage_read<T, F, Fut>(
    what: &str,
    deadline: &zkminer_prover::slept::Deadline,
    read: F,
) -> Result<T>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    let mut pause = Duration::from_secs(2);
    loop {
        let e = match read().await {
            Ok(v) => return Ok(v),
            Err(e) => e,
        };
        if deadline.remaining() <= pause {
            return Err(anyhow::Error::new(super::HandBack(format!(
                "Keccak STARK stage: {what} could not be read ({e:#})"
            ))));
        }
        tracing::warn!(
            "Keccak STARK stage: {what} could not be read ({e:#}); reading it again in {}s",
            pause.as_secs()
        );
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(Duration::from_secs(30));
    }
}

/// Where every job's seal and session records are kept (each job's in `<root>/<jobId>`).
fn seals_root() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".zkminer").join("pq-seals"))
}

/// The claim index under `root`: which job directory holds the seal a session of `claim` was
/// recorded with.
fn claim_index(root: &std::path::Path, claim: B256) -> PathBuf {
    root.join(format!("claim-{claim:x}"))
}

/// The claim index's file and what it holds once `job`'s directory holds the seal of `claim`'s
/// session.
fn claim_index_entry(root: &std::path::Path, claim: B256, job: B256) -> (PathBuf, Vec<u8>) {
    (claim_index(root, claim), format!("{job:x}").into_bytes())
}

/// What a restart resumes `job`'s session from, under the seals' `root`: in the job's directory
/// the seal (`words`) and its journal's digest, for the hybrid its Groth16 seal, which the caller checked;
/// then the claim index. A single-leg job's `groth16_seal` is not written: on the inline path it
/// is the worker's own and unchecked (an honest worker returns none), and nothing on disk may
/// pass for a checked seal.
fn resume_files(
    root: &std::path::Path,
    ps: ProofSystem,
    job: B256,
    claim: B256,
    words: &[u32],
    journal: &[u8],
    groth16_seal: &[u8],
) -> Vec<(PathBuf, Vec<u8>)> {
    let dir = root.join(format!("{job:x}"));
    let mut files = vec![
        (
            dir.join("seal.bin"),
            words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        ),
        (dir.join(JOURNAL_DIGEST), journal_digest(journal)),
    ];
    if matches!(ps, ProofSystem::Risc0Hybrid) && !groth16_seal.is_empty() {
        files.push((dir.join("groth16.bin"), groth16_seal.to_vec()));
    }
    files.push(claim_index_entry(root, claim, job));
    files
}

/// Note (fsynced) that `job`'s directory holds the seal of `claim`'s session.
#[cfg(test)]
fn write_claim_index(root: &std::path::Path, claim: B256, job: B256) -> Result<()> {
    let (path, body) = claim_index_entry(root, claim, job);
    zkminer_chain::pq_session::write_synced(&path, &body)
}

/// What a restart resumes a job's session from ([`resume_files`]), written before the session's
/// first send, each tried three times a second apart. One that still cannot be written (a full
/// disk; on Windows another program holding the old file open) costs only the resume, never the
/// finished proof: a restart before the fact is written proves the job again and opens another
/// session. Paged; the session goes on from memory.
async fn record_for_resume(job: B256, files: &[(PathBuf, Vec<u8>)]) {
    for (path, body) in files {
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let mut tries = 0;
        let failed = loop {
            match zkminer_chain::pq_session::write_synced(path, body) {
                Ok(()) => break None,
                Err(e) if tries >= 2 => break Some(e),
                Err(_) => {
                    tries += 1;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        };
        if let Some(e) = failed {
            tracing::error!(
                "PAGE: PQ-RECORD-UNWRITABLE — {}: what a restart resumes its Keccak STARK session \
                 from cannot be written at {} ({e:#}): the session goes on from memory, and a \
                 restart before its fact is written proves the job again. Check the disk's free \
                 space, and that no other program keeps files there open",
                short(job),
                path.display()
            );
            return;
        }
    }
}

/// The seal a session of `claim` was recorded with before a restart: `job`'s own, else the one
/// another job of the claim recorded (the claim index). All jobs of a claim prove one statement, so
/// whichever of them leads the claim's stage after a restart resumes that session instead of
/// starting another: its recorded transactions are then the session's, not a stray one's.
fn recorded_seal(
    root: &std::path::Path,
    job: B256,
    journal: &[u8],
    table: &CodeTable,
    claim: B256,
    bound: bool,
) -> Option<(HostChecked, Encoded)> {
    let own = root.join(format!("{job:x}"));
    if let Some(r) = resume_from_disk(&own, journal, table, claim, bound) {
        return Some(r);
    }
    let name = std::fs::read_to_string(claim_index(root, claim)).ok()?;
    let name = name.trim();
    if name.len() != 64 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let other = root.join(name);
    if other == own {
        return None;
    }
    let r = resume_from_disk(&other, journal, table, claim, bound)?;
    tracing::info!(
        "{}: claim {claim}'s session was recorded by job 0x{}: resuming it",
        short(job),
        &name[..8]
    );
    Some(r)
}

/// A Keccak STARK lock's finished proof to resume its stage with: `on_record`, the journal and the
/// worker's seal the lock's journal entry holds (`record_proof`), taken only while the STARK seal
/// its stage recorded before its first send is that journal's (its digest) and still encodes for
/// the claim (`recorded_seal`, the check the stage itself resumes on). A restart or a hand-back
/// then goes straight to the stage, which resumes that session, instead of proving the job again
/// on a card. The seal is the hybrid's Groth16 proof (the worker's form), none for the single leg.
/// `None`: nothing (or nothing usable) is recorded, and the job is proven as before.
pub(super) async fn recorded_keccak_proof(
    client: &ChainClient,
    job_id: B256,
    ps: ProofSystem,
    route: KeccakStarkRoute,
    image_id: B256,
    bound: bool,
    on_record: Option<(Vec<u8>, Vec<u8>)>,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let root = seals_root()?;
    let (journal, seal) = on_record?;
    let seal = match ps {
        ProofSystem::Risc0Hybrid => (!seal.is_empty()).then_some(seal)?,
        ProofSystem::Risc0KeccakStark => Vec::new(),
        _ => return None,
    };
    let table = code_table(client, route.facts).await.ok()?;
    let claim = claim_digest(image_id, &journal);
    recorded_seal(&root, job_id, &journal, &table, claim, bound)?;
    Some((journal, seal))
}

/// What the claim gate learns from one `Rewrap` of this machine ([`StageReport::rewrap_samples`]):
/// the unit's stage seconds without the grind, and the host's awake seconds. None from a `Rewrap`
/// the machine slept through: the unit's own seconds hold the sleep.
fn rewrap_sample(r: &zkminer_prover::pq_unit::Rewrapped) -> Option<(f64, f64)> {
    (r.slept_secs < 1.0).then(|| ((r.stage_secs - r.grind_secs).max(0.0), r.wall_secs))
}

/// The least of the stage's time a Rewrap is started with: its own shortest run and the upload
/// budget of the session after it.
fn rewrap_need(session_budget_secs: u64) -> Duration {
    zkminer_prover::pq_unit::MIN_REWRAP_RUN + Duration::from_secs(session_budget_secs)
}

/// How often a stage waiting out a pause looks again (the upload itself waits 300 s first).
const PAUSE_LOOK: Duration = Duration::from_secs(30);

/// Whether a session the job's stopped clock held back waits in the stage: while a router or
/// Registry pause, or the resume grace after one, holds the clock (`state`), unless the miner is
/// stopping. Not for a Disabled adapter (its lock is released free of penalty on the next drive),
/// nor when the clock cannot be read: those hand the lock back as before.
fn wait_out_pause(state: Option<&zkminer_chain::jobs::JobClockState>, stopping: bool) -> bool {
    use zkminer_chain::jobs::GovernanceHold;
    let Some(s) = state else {
        return false;
    };
    !stopping
        && match s.hold {
            Some(GovernanceHold::Paused) => true,
            Some(GovernanceHold::AdapterDisabled) => false,
            None => s.tail > 0,
        }
}

/// Timings and evidence of one job's Keccak STARK stage, for the log.
#[derive(Debug, Default, Clone)]
pub(super) struct StageReport {
    pub rewrap_wall_secs: f64,
    pub unit_stage_secs: f64,
    pub unit_grind_secs: f64,
    /// Each `Rewrap` the machine did not sleep through: the unit's stage seconds without the grind,
    /// and the host's awake seconds (what the claim gate learns this machine's Rewrap takes).
    pub rewrap_samples: Vec<(f64, f64)>,
    pub check_secs: f64,
    pub upload_secs: f64,
    pub rewraps: u32,
    /// The card whose kernel found the query proof of work, if a card did (else the unit's CPU).
    pub grind_card: Option<String>,
    pub fact_block: u64,
    pub txs: Vec<zkminer_chain::pq_session::SentTx>,
}

/// Everything between a Keccak STARK id's proof and its fulfil: the CPU unit's `Rewrap`, the host
/// check, the encoding and its model check, the session upload, and the fact read back. Returns the
/// fulfil's `proofBytes` for `ps` (the selector, or the hybrid's 260-byte Groth16 seal, which the
/// caller has checked) and the stage's report.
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
    deadline: zkminer_prover::slept::Deadline,
) -> Result<(Vec<u8>, StageReport)> {
    let mut report = StageReport::default();
    let claim = claim_digest(image_id, journal);
    let proof_bytes = match ps {
        ProofSystem::Risc0KeccakStark => route
            .selector
            .context("the single-leg adapter's selector was not verified")?
            .to_vec(),
        ProofSystem::Risc0Hybrid => groth16_seal.to_vec(),
        _ => bail!("{} is not a Keccak STARK id", ps.label()),
    };
    // A fact for this claim already exists (another job of the same statement, ours or anyone's):
    // the adapter accepts it as it stands, so no stage and no session.
    let existing = stage_read("the Facts registry's fact for the claim", &deadline, || {
        zkminer_chain::pq_session::verified_at(client, route.facts, claim, None)
    })
    .await?;
    if existing != 0 {
        tracing::info!(
            "{}: Facts already holds the fact for claim {claim} (block {existing}): no Keccak stage \
             or session needed",
            short(job_id)
        );
        report.fact_block = existing;
        return Ok((proof_bytes, report));
    }
    // A table that is not the stage's is a verdict (the inner `Err`); a failed read is not.
    let table = stage_read("the Facts registry's code table", &deadline, || async {
        match code_table(client, route.facts).await {
            Err(e) if e.downcast_ref::<CodeTableMismatch>().is_some() => Ok(Err(e)),
            read => read.map(Ok),
        }
    })
    .await??;
    let expected = host_pq_params();
    let succinct = Arc::new(succinct);
    // The unit's Rewrap, checked; a repeat of the withheld position or a failed check re-runs it
    // once (fresh noise, or a start past the used nonce).
    let mut pow_start = 0u64;
    let mut attempts = 0;
    let root = seals_root();
    let mut resumed = root
        .as_deref()
        .and_then(|r| recorded_seal(r, job_id, journal, &table, claim, bound));
    let limit = {
        let seen = super::pq_gate::seen();
        rewrap_limit(super::pq_gate::pq_wrap_secs(
            super::pq_gate::cores(),
            seen.stage,
            seen.slowest_wall,
        ))
    };
    let (checked, encoded) = loop {
        if let Some(r) = resumed.take() {
            tracing::info!(
                "{}: resuming with the Keccak seal recorded before a restart (session {})",
                short(job_id),
                alloy::primitives::keccak256(&r.1.fixed)
            );
            break r;
        }
        // No receipt: the proof was taken from the stage's record (`recorded_keccak_proof`), whose
        // seal no longer resumes here. Handed back, not released: the next pass finds no usable
        // record either, and proves the job again.
        if succinct.is_empty() {
            return Err(anyhow::Error::new(super::HandBack(format!(
                "{}: the recorded Keccak seal no longer resumes and there is no receipt to \
                 re-prove: proving the job again",
                short(job_id)
            ))));
        }
        // Started only with time for its session after it: one that waited in line until less
        // was left would hold the unit from the claims behind it to no end.
        let need = rewrap_need(super::pq_gate::session_budget_secs(bound));
        ensure!(
            deadline.remaining() > need,
            "too little time left for the Keccak stage and its session"
        );
        let s = succinct.clone();
        let rewrap = tokio::task::spawn_blocking(move || {
            pool.rewrap_keccak(expected, &s, pow_start, deadline, need, limit)
        })
        .await
        .map_err(|e| anyhow::anyhow!("the Rewrap task panicked: {e}"))?;
        let rewrap = match rewrap {
            // Waited for the unit or for the host's memory until the stage's deadline: nothing ran,
            // so not a try, and nothing is left to try with.
            Err(e) if rewrap_not_run(&e) => {
                return Err(e.context("the Keccak stage could not start on the CPU unit in time"))
            }
            r => r,
        };
        attempts += 1;
        report.rewraps = attempts;
        let rewrapped = match rewrap {
            Ok(r) => r,
            // The unit refused the receipt (and was replaced). The proof is blamed only if the
            // miner's own check of the receipt agrees; a refusal of a receipt it verifies is the
            // unit's failure, tried again once on the fresh unit.
            Err(e)
                if e.downcast_ref::<zkminer_prover::pq_unit::RewrapRefused>()
                    .is_some() =>
            {
                let own = own_check(&succinct, claim).await;
                if own.is_ok() {
                    page_unit_failed(job_id, "refused its Keccak stage");
                    if attempts < 2 {
                        continue;
                    }
                }
                return Err(judged(e.context("the Keccak stage on the CPU unit"), &own));
            }
            Err(e) if attempts < 2 => {
                tracing::warn!(
                    "{}: the Keccak stage failed ({}); running it again",
                    short(job_id),
                    zkminer_chain::programs::sanitize_log(&format!("{e:#}"))
                );
                continue;
            }
            Err(e) => return Err(e.context("the Keccak stage on the CPU unit")),
        };
        report.rewrap_wall_secs += rewrapped.wall_secs;
        report.unit_stage_secs += rewrapped.stage_secs;
        report.unit_grind_secs += rewrapped.grind_secs;
        report.rewrap_samples.extend(rewrap_sample(&rewrapped));
        report.grind_card = rewrapped.grind_card.clone();
        let t = Instant::now();
        let t2 = table.clone();
        let receipt = rewrapped.stark_receipt;
        let outcome =
            tokio::task::spawn_blocking(move || -> Result<(HostChecked, Result<Encoded>)> {
                let checked = host_check(&receipt, claim)?;
                let encoded = encode_and_model(&checked.words, &t2, claim, bound);
                Ok((checked, encoded))
            })
            .await
            .map_err(|e| anyhow::anyhow!("the host check panicked: {e}"))?;
        report.check_secs += t.elapsed().as_secs_f64();
        match outcome {
            Ok((checked, Ok(encoded))) => {
                if let Some(r) = &root {
                    let files =
                        resume_files(r, ps, job_id, claim, &checked.words, journal, groth16_seal);
                    record_for_resume(job_id, &files).await;
                }
                break (checked, encoded);
            }
            Ok((checked, Err(e)))
                if e.downcast_ref::<WithheldPositionRepeats>().is_some() && attempts < 3 =>
            {
                // App. E.2: re-grind from the next high word past the used nonce.
                const P: u64 = 2_013_265_921;
                pow_start = (((checked.query_nonce >> 32) + 1) % P) << 32;
                tracing::warn!(
                    "{}: the withheld query's position repeats an earlier one: grinding again from \
                     {pow_start:#x}",
                    short(job_id)
                );
            }
            Ok((_, Err(e))) => {
                return Err(e.context("the Keccak seal failed the host's encoding check"))
            }
            // What the unit made of the receipt fails the host check: the unit is suspect, and a
            // fresh one runs the stage again.
            Err(e) if attempts < 2 => {
                pool.pq_unit().retire();
                tracing::warn!(
                    "{}: the CPU unit's receipt failed the host check ({}); running the stage again \
                     on a fresh unit",
                    short(job_id),
                    zkminer_chain::programs::sanitize_log(&format!("{e:#}"))
                );
            }
            Err(e) => {
                pool.pq_unit().retire();
                let own = own_check(&succinct, claim).await;
                if own.is_ok() {
                    page_unit_failed(job_id, "twice answered with a receipt that fails the check");
                }
                return Err(judged(
                    e.context(ReceiptDefect)
                        .context("the CPU unit's receipt failed the host check twice"),
                    &own,
                ));
            }
        }
    };
    tracing::info!(
        "{}: Keccak stage done: {} B seal, claim {}, query PoW nonce {:#x}, {} plan (query 16 at \
         position {}); Rewrap {:.1}s (unit {:.1}s, grind {:.1}s), host check {:.2}s",
        short(job_id),
        checked.words.len() * 4,
        checked.claim,
        checked.query_nonce,
        encoded.plan,
        encoded.positions[16],
        report.rewrap_wall_secs,
        report.unit_stage_secs,
        report.unit_grind_secs,
        report.check_secs
    );

    // The session, from a free uploader key.
    let t = Instant::now();
    let uploader = uploaders(client, pool.proving_gpu_count())?;
    let seal =
        risc0_evm_model::seal::Seal::parse(&checked.words).context("the seal does not parse")?;
    let positions = encoded.positions;
    let chunk_table = table.clone();
    let session = zkminer_chain::pq_session::Session {
        job_id,
        facts: route.facts,
        claim: checked.claim,
        fixed: encoded.fixed,
        chunks: encoded.chunks,
        withheld_last: !bound,
        positions,
        rechunk: Some(Rechunk(Arc::new(move |qs: &[usize]| {
            codec::encode_chunk(&seal, &positions, qs, &chunk_table)
                .map_err(|e| anyhow::anyhow!("{e}"))
        }))),
    };
    let mut paused_said = false;
    let uploaded = loop {
        let r = zkminer_chain::rpc_meter::with_lane(
            zkminer_chain::rpc_meter::Lane::HeldLock,
            uploader.upload(&session),
        )
        .await;
        // The job's clock stopped by a pause: the proof is done and every deadline is credited
        // while it lasts, so the stage waits it out here and uploads on. Handed back, the lock was
        // proven again by the next recovery pass, once per proof and the upload's wait, for as
        // long as the pause lasted.
        if matches!(
            r.as_ref()
                .err()
                .and_then(|e| e.downcast_ref::<UploadStop>()),
            Some(UploadStop::ClockStopped)
        ) {
            let state = client.job_clock_state(ps.id()).await.ok();
            let stopping = super::SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst);
            if wait_out_pause(state.as_ref(), stopping) {
                if !std::mem::replace(&mut paused_said, true) {
                    tracing::warn!(
                        "{}: Keccak STARK session: the protocol is paused; keeping the finished \
                         proof and waiting for the pause to end",
                        short(job_id)
                    );
                }
                tokio::time::sleep(PAUSE_LOOK).await;
                continue;
            }
        }
        break r;
    }
    .map_err(|e| {
        // Keep the lock (no release) while its clock is stopped or its state is unreadable.
        match e.downcast_ref::<UploadStop>() {
            Some(UploadStop::ClockStopped | UploadStop::Unreadable(_)) => {
                anyhow::Error::new(super::HandBack(format!("Keccak STARK session: {e}")))
            }
            _ => e,
        }
    })?;
    report.upload_secs = t.elapsed().as_secs_f64();
    report.fact_block = uploaded.fact_block;
    report.txs = uploaded.txs.clone();
    let gas: u64 = uploaded.txs.iter().map(|t| t.gas_used).sum();
    tracing::info!(
        "{}: Keccak STARK session {} {}: fact for claim {} at block {} ({} transactions, {} gas, \
         {:.1}s)",
        short(job_id),
        uploaded.session_id,
        if uploaded.already_verified {
            "skipped (the fact already existed)"
        } else {
            "uploaded"
        },
        checked.claim,
        uploaded.fact_block,
        uploaded.txs.len(),
        gas,
        report.upload_secs
    );

    // The uploader read the fact before returning, at a block no older than the session's last
    // transaction (its own or, when a nonce was used by one it holds no receipt for, the chain's):
    // no second read here, which pinned at the last receipt this run saw could miss it.
    ensure!(
        uploaded.fact_block != 0,
        "no fact for claim {} before the fulfil",
        checked.claim
    );

    Ok((proof_bytes, report))
}

fn short(id: B256) -> String {
    let h = format!("{id:x}");
    format!("0x{}", &h[..8])
}

#[cfg(test)]
mod tests {
    /// The journal beside a recorded seal is named by its digest: none of its bytes are written.
    #[test]
    fn a_recorded_seal_names_its_journal_by_digest_only() {
        let journal = b"guest-chosen bytes".repeat(100);
        let digest = journal_digest(&journal);
        assert_eq!(digest.len(), 32);
        assert!(!digest
            .windows(8)
            .any(|w| journal.windows(8).any(|j| j == w)));
        let src = include_str!("pq.rs");
        assert!(!src.contains(concat!("d.join(\"journal", ".bin\")")));
    }

    use super::*;

    /// A stage that failed on its receipt (refused by the unit, or failing the host check twice)
    /// is told apart from every other stage failure, through the contexts added on the way up.
    #[test]
    fn a_receipt_defect_is_told_apart_from_other_stage_failures() {
        let refused: anyhow::Error = zkminer_prover::pq_unit::RewrapRefused("bad".into()).into();
        assert!(is_receipt_defect(
            &refused
                .context("the Keccak stage on the CPU unit")
                .context("the Keccak STARK stage")
        ));
        let checked = anyhow::anyhow!("the CPU unit's receipt proves claim 0x01, not this job's")
            .context(ReceiptDefect)
            .context("the CPU unit's receipt failed the host check twice")
            .context("the Keccak STARK stage");
        assert!(is_receipt_defect(&checked));
        let upload =
            anyhow::anyhow!("the session's transaction reverted").context("the Keccak STARK stage");
        assert!(!is_receipt_defect(&upload));
    }

    /// What a restart resumes the session from is written with a few tries; one that cannot be
    /// written at all is paged, and the stage goes on from memory (it used to end the stage, and
    /// the lock was released with its proof done).
    #[tokio::test]
    async fn a_resume_record_that_cannot_be_written_does_not_end_the_stage() {
        let root = std::env::temp_dir().join(format!("pq-resume-write-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let job = B256::repeat_byte(0x31);
        let claim = B256::repeat_byte(0x32);
        let dir = root.join(format!("{job:x}"));
        let files = resume_files(
            &root,
            ProofSystem::Risc0KeccakStark,
            job,
            claim,
            &[1, 2],
            b"j",
            &[],
        );
        record_for_resume(job, &files).await;
        assert_eq!(
            std::fs::read(dir.join("seal.bin")).unwrap(),
            [1u32.to_le_bytes(), 2u32.to_le_bytes()].concat()
        );
        assert_eq!(
            std::fs::read(dir.join(JOURNAL_DIGEST)).unwrap(),
            journal_digest(b"j")
        );
        assert_eq!(
            std::fs::read_to_string(claim_index(&root, claim)).unwrap(),
            format!("{job:x}")
        );
        // Its directory a file: nothing can be written, and the call still returns.
        let blocked = root.join("blocked");
        std::fs::write(&blocked, b"a file").unwrap();
        let started = Instant::now();
        record_for_resume(job, &[(blocked.join("seal.bin"), vec![1])]).await;
        assert!(started.elapsed() >= Duration::from_secs(2), "tried again");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A Rewrap is started only with time for its shortest run and its session's upload after it.
    #[test]
    fn a_rewrap_needs_time_for_its_session() {
        assert_eq!(rewrap_need(396), Duration::from_secs(60 + 396));
    }

    /// A session held back by a pause waits for it in the stage, the finished proof kept; a
    /// Disabled adapter, an unreadable clock or a stop hand the lock back as before.
    #[test]
    fn a_pause_is_waited_out_with_the_proof_kept() {
        use zkminer_chain::jobs::{GovernanceHold, JobClockState};
        let st = |hold, tail| JobClockState { hold, tail };
        assert!(wait_out_pause(
            Some(&st(Some(GovernanceHold::Paused), 0)),
            false
        ));
        assert!(wait_out_pause(Some(&st(None, 120)), false));
        assert!(!wait_out_pause(
            Some(&st(Some(GovernanceHold::Paused), 0)),
            true
        ));
        assert!(!wait_out_pause(
            Some(&st(Some(GovernanceHold::AdapterDisabled), 0)),
            false
        ));
        assert!(!wait_out_pause(Some(&st(None, 0)), false));
        assert!(!wait_out_pause(None, false));
    }

    /// A `Rewrap` the machine slept through teaches the claim gate nothing: its unit's seconds hold
    /// the sleep (it used to be the slowest Rewrap ever, and the reserve for every one after it).
    #[test]
    fn a_rewrap_slept_through_is_no_sample() {
        let r = |slept_secs: f64| zkminer_prover::pq_unit::Rewrapped {
            stark_receipt: Vec::new(),
            stage_secs: 200.0,
            grind_secs: 195.0,
            wall_secs: 210.0,
            slept_secs,
            grind_card: None,
        };
        assert_eq!(rewrap_sample(&r(0.0)), Some((5.0, 210.0)));
        assert_eq!(rewrap_sample(&r(600.0)), None);
    }

    /// A single-leg job's Groth16 seal (on the inline path the worker's own, unchecked) is not
    /// recorded for a restart; the hybrid's, which its caller checked, is.
    #[test]
    fn only_the_hybrids_checked_groth16_seal_is_recorded() {
        let root = std::path::Path::new("pq-seals");
        let names = |ps: ProofSystem| -> Vec<String> {
            resume_files(
                root,
                ps,
                B256::repeat_byte(1),
                B256::repeat_byte(2),
                &[7, 8],
                b"journal",
                &[9; 260],
            )
            .into_iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect()
        };
        let single = names(ProofSystem::Risc0KeccakStark);
        assert_eq!(
            single,
            vec![
                "seal.bin".to_string(),
                JOURNAL_DIGEST.to_string(),
                format!("claim-{:x}", B256::repeat_byte(2)),
            ]
        );
        let hybrid = names(ProofSystem::Risc0Hybrid);
        assert!(hybrid.iter().any(|n| n == "groth16.bin"), "{hybrid:?}");
    }

    /// A session tip set above the fee ceiling is said at start (the uploader holds it to the
    /// ceiling); the defaults, and a tip at the ceiling, are not.
    #[test]
    fn a_session_tip_above_the_fee_ceiling_is_said() {
        let ceiling = 4_000_000_000;
        assert!(tip_warnings(&Default::default(), ceiling).is_empty());
        let typo = zkminer_config::pq::PqConfig {
            pq_upload_tip_wei: Some(10_000_000_000),
            pq_upload_fixed_tip_wei: Some(4_000_000_000),
            ..Default::default()
        };
        let w = tip_warnings(&typo, ceiling);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains("pq_upload_tip_wei = 10000000000") && w[0].contains("fee ceiling"),
            "{}",
            w[0]
        );
    }

    /// A unit's refusal, or a receipt of the unit's failing the host check twice, is the proof's
    /// defect only when the miner's own check of the GPU worker's receipt fails too; for a receipt
    /// that check verifies it is the unit's, held against no card and no caller.
    #[test]
    fn a_unit_failure_on_a_receipt_the_miner_verified_is_not_the_proofs() {
        let refused = || {
            anyhow::Error::from(zkminer_prover::pq_unit::RewrapRefused(
                "does not verify".into(),
            ))
            .context("the Keccak stage on the CPU unit")
        };
        let ours = judged(refused(), &Err(anyhow::anyhow!("does not decode")));
        assert!(is_receipt_defect(&ours), "{ours:#}");
        let theirs = judged(refused(), &Ok(()));
        assert!(!is_receipt_defect(&theirs), "{theirs:#}");
        assert!(
            format!("{theirs:#}").contains("verified itself"),
            "{theirs:#}"
        );
        let twice = || {
            anyhow::anyhow!("the CPU unit's receipt proves claim 0x01")
                .context(ReceiptDefect)
                .context("the CPU unit's receipt failed the host check twice")
        };
        assert!(is_receipt_defect(&judged(
            twice(),
            &Err(anyhow::anyhow!("proves claim 0x02"))
        )));
        assert!(!is_receipt_defect(&judged(twice(), &Ok(()))));
        // The miner's own check verifies nothing that is not a receipt of the claim.
        assert!(succinct_verifies(b"mock succinct", B256::ZERO).is_err());
        let big = succinct_verifies(&vec![0; MAX_SUCCINCT_BYTES + 1], B256::ZERO).unwrap_err();
        assert!(
            format!("{big:#}").contains("more than the CPU unit takes"),
            "{big:#}"
        );
    }

    /// A Rewrap may run at least 600 s once the unit works on it, and twice what the claim gate
    /// reserves for one on this machine: on 4 cores the gate's own p99 is 835 s, which a fixed
    /// 600 s cut short; a slow Rewrap seen in this run raises it too.
    #[test]
    fn a_rewrap_may_run_twice_the_time_the_gate_reserves_for_it() {
        use super::super::pq_gate::pq_wrap_secs;
        assert_eq!(rewrap_limit(pq_wrap_secs(16, None, None)), REWRAP_TIMEOUT);
        assert_eq!(pq_wrap_secs(4, None, None), 835);
        assert_eq!(
            rewrap_limit(pq_wrap_secs(4, None, None)),
            Duration::from_secs(1670)
        );
        assert_eq!(
            rewrap_limit(pq_wrap_secs(16, None, Some(900.0))),
            Duration::from_secs(1800)
        );
    }

    /// Nothing ran (the unit busy with other jobs' stages until the deadline, or the host short of
    /// the charge before the start): not a try. A shortage during a Rewrap, or any other failure,
    /// is one.
    #[test]
    fn a_rewrap_that_never_ran_is_told_apart_from_a_failed_one() {
        use zkminer_prover_protocol::types::{HostMemoryKind, HostMemoryShortage};
        let busy: anyhow::Error = zkminer_prover::pq_unit::UnitBusy {
            waited: Duration::from_secs(9),
        }
        .into();
        assert!(rewrap_not_run(&busy.context("the Keccak stage")));
        let shortage = |attempted| {
            anyhow::Error::new(HostMemoryShortage {
                kind: HostMemoryKind::Ram,
                attempted,
                slot_key: "risc0:pq-unit".into(),
                needed: zkminer_prover::pq_unit::UNIT_RSS_BYTES,
                reserved: 0,
                available: 0,
            })
        };
        assert!(rewrap_not_run(&shortage(false)));
        assert!(!rewrap_not_run(&shortage(true)));
        assert!(!rewrap_not_run(&anyhow::anyhow!(
            "the CPU unit died during a Rewrap"
        )));
    }

    /// A stage read that fails once is read again and the stage goes on; one that keeps failing
    /// until the stage's deadline hands the lock back (a `HandBack`, which is not released)
    /// instead of failing the stage.
    #[tokio::test]
    async fn a_failed_stage_read_is_tried_again_and_handed_back_not_released() {
        use std::sync::atomic::{AtomicU32, Ordering};
        use zkminer_prover::slept::Deadline;
        let calls = AtomicU32::new(0);
        let once = stage_read(
            "the fact",
            &Deadline::after(Duration::from_secs(60)),
            || async {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    bail!("error sending request")
                }
                Ok(7u64)
            },
        )
        .await;
        assert_eq!(once.unwrap(), 7);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        let calls = AtomicU32::new(0);
        let never = stage_read(
            "the fact",
            &Deadline::after(Duration::from_secs(3)),
            || async {
                calls.fetch_add(1, Ordering::SeqCst);
                Err::<u64, _>(anyhow::anyhow!("429 Too Many Requests"))
            },
        )
        .await;
        let e = never.unwrap_err();
        let h = e
            .downcast_ref::<super::super::HandBack>()
            .expect("handed back");
        assert!(h.0.contains("the fact") && h.0.contains("429"), "{h}");
        assert!(
            calls.load(Ordering::SeqCst) >= 2,
            "read again before giving up"
        );
        // A code table that is not the stage's is a verdict: never mistaken for a hand-back.
        let wrong = anyhow::Error::new(CodeTableMismatch).context("does not hash");
        assert!(wrong.downcast_ref::<CodeTableMismatch>().is_some());
        assert!(wrong.downcast_ref::<super::super::HandBack>().is_none());
    }

    #[test]
    fn the_ids_map_to_their_worker_outputs() {
        use zkminer_chain::auction::*;
        assert_eq!(output_kind(risc_zero_groth16_v1_id()), OutputKind::Groth16);
        assert_eq!(
            output_kind(risc_zero_keccak_stark_v1_id()),
            OutputKind::KeccakStark
        );
        assert_eq!(output_kind(risc_zero_hybrid_v1_id()), OutputKind::Hybrid);
        assert_eq!(output_kind(sp1_groth16_v1_id()), OutputKind::Groth16);
    }

    #[test]
    fn the_host_params_bind_the_keccak_verifier_parameters() {
        assert_eq!(host_pq_params(), host_pq_params());
        let p = risc0_zkvm::SuccinctReceiptVerifierParameters::keccak_identity();
        // risc0 3.2's digest of these parameters (GHSA-2hwm-f3w3-mqh4 moved the Keccak identity
        // stage's control ID and root; 3.1's was d6e0fd48...).
        assert_eq!(
            format!("{}", p.digest()),
            "6b5320a5732c6e7e13610d85be40d00c106a01f58d98b990a7b2f209c46bf05e"
        );
    }

    /// zkminer-chain's Keccak STARK pins are the linked risc0's: the Keccak identity control ID is
    /// the Facts `CONTROL_ID` risc0-evm-model encodes for, and the inner control root is both the
    /// model's `INNER_CONTROL_ROOT` and risc0-zkvm's `ALLOWED_CONTROL_ROOT`.
    #[test]
    fn the_chain_pins_are_the_linked_risc0s_keccak_constants() {
        use zkminer_chain::deployment::pins;
        assert_eq!(
            pins::RISC0_KECCAK_IDENTITY_CONTROL_ID.0,
            risc0_evm_model::consts::CONTROL_ID
        );
        assert_eq!(
            pins::RISC0_V3_2_CONTROL_ROOT.0,
            risc0_evm_model::consts::INNER_CONTROL_ROOT
        );
        assert_eq!(
            pins::RISC0_V3_2_CONTROL_ROOT.as_slice(),
            risc0_zkvm::ALLOWED_CONTROL_ROOT.as_bytes()
        );
    }

    /// The loop guest's image id and claim (seal `k1-000`, whose claim has facts on
    /// 743111): `ReceiptClaim::ok(0x691fbe91…, sha256(""))` is `a7d7b79d…`.
    const LOOP_IMAGE: &str = "691fbe91155b80f5edc7d0f3fb91b8065b84f2a3cb392312d7ace283ab23b34d";
    const LOOP_CLAIM: &str = "a7d7b79d9fedbcd0981ec9d355a612b3106a668ff0aec816a03240949fab6408";

    #[test]
    fn the_claim_digest_is_receipt_claim_ok() {
        let image: B256 = LOOP_IMAGE.parse().unwrap();
        let a = claim_digest(image, b"");
        assert_eq!(a, LOOP_CLAIM.parse::<B256>().unwrap());
        assert_ne!(a, claim_digest(image, b"x"));
        assert_ne!(a, claim_digest(B256::repeat_byte(8), b""));
    }

    /// A real Keccak identity receipt (the directory `ZKMINER_PQ_SEALS` names, with
    /// `k1-000.receipt.bincode`, the level-16 code table `code-level16.bin` and
    /// `injected/I-DUP.seal`) passes the host check, encodes under both plans and is accepted by
    /// the verifier model for its claim; a seal word changed fails the host check, and another
    /// claim is refused.
    #[test]
    #[ignore = "reads a k1 seal corpus (ZKMINER_PQ_SEALS)"]
    fn a_real_keccak_receipt_passes_the_host_check_and_the_model() {
        let dir = std::path::PathBuf::from(std::env::var("ZKMINER_PQ_SEALS").expect(
            "ZKMINER_PQ_SEALS: a directory with k1-000.receipt.bincode and code-level16.bin",
        ));
        let receipt = std::fs::read(dir.join("k1-000.receipt.bincode")).unwrap();
        let table =
            CodeTable::from_level16(&std::fs::read(dir.join("code-level16.bin")).unwrap()).unwrap();
        let claim: B256 = LOOP_CLAIM.parse().unwrap();
        let checked = host_check(&receipt, claim).unwrap();
        assert_eq!(checked.words.len() * 4, SEAL_BYTES);
        assert!(
            host_check(&receipt, B256::repeat_byte(1)).is_err(),
            "another claim"
        );
        for bound in [false, true] {
            match encode_and_model(&checked.words, &table, claim, bound) {
                Ok(e) => {
                    assert_eq!(e.fixed.len(), zkminer_chain::pq_session::FIXED_LEN);
                    let masks: u64 = e.chunks.iter().map(|(m, _)| m).fold(0, |a, m| a | m);
                    assert_eq!(masks, zkminer_chain::pq_session::ALL_QUERIES);
                    assert_eq!(e.chunks.len(), if bound { 2 } else { 3 });
                    if !bound {
                        assert_eq!(e.chunks[2].0, 1 << 16, "query 16 last, alone");
                    }
                }
                Err(e) if e.downcast_ref::<WithheldPositionRepeats>().is_some() => {}
                Err(e) => panic!("{e:#}"),
            }
        }
        // One word of a query opening changed: the receipt no longer verifies.
        let mut r: risc0_zkvm::SuccinctReceipt<risc0_zkvm::ReceiptClaim> =
            bincode::deserialize(&receipt).unwrap();
        let n = r.seal.len();
        r.seal[n - 1] ^= 1;
        let bad = bincode::serialize(&r).unwrap();
        assert!(host_check(&bad, claim).is_err());
        // The model refuses the seal for another claim.
        assert!(encode_and_model(&checked.words, &table, B256::repeat_byte(2), true).is_err());

        // I-DUP, an honest seal of the same claim whose withheld query 16 has query 5's position:
        // the codec refuses it under the unbound plan, and that refusal is the type the re-grind
        // matches. Bound, it goes out whole and the model accepts it.
        let dup = std::fs::read(dir.join("injected/I-DUP.seal")).unwrap();
        let words: Vec<u32> = dup
            .chunks_exact(4)
            .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
            .collect();
        let e = encode_and_model(&words, &table, claim, false)
            .err()
            .unwrap();
        assert!(
            e.downcast_ref::<WithheldPositionRepeats>().is_some(),
            "{e:#}"
        );
        encode_and_model(&words, &table, claim, true).unwrap();
    }

    /// After a restart the seal recorded before the first send is used again (the same session),
    /// by whichever job of the claim leads, but only for the same journal and while the encoding
    /// and the model still accept it for the claim; and the uploader's re-chunk encoder gives the
    /// plan's own bytes for a plan chunk.
    #[test]
    #[ignore = "reads a k1 seal corpus (ZKMINER_PQ_SEALS)"]
    fn a_recorded_seal_is_used_again_only_for_its_own_journal() {
        let corpus = std::path::PathBuf::from(std::env::var("ZKMINER_PQ_SEALS").expect(
            "ZKMINER_PQ_SEALS: a directory with k1-000.receipt.bincode and code-level16.bin",
        ));
        let receipt = std::fs::read(corpus.join("k1-000.receipt.bincode")).unwrap();
        let table =
            CodeTable::from_level16(&std::fs::read(corpus.join("code-level16.bin")).unwrap())
                .unwrap();
        let claim: B256 = LOOP_CLAIM.parse().unwrap();
        let checked = host_check(&receipt, claim).unwrap();
        let dir = std::env::temp_dir().join(format!("pq-resume-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let seal: Vec<u8> = checked.words.iter().flat_map(|w| w.to_le_bytes()).collect();
        std::fs::write(dir.join("seal.bin"), &seal).unwrap();
        std::fs::write(dir.join(JOURNAL_DIGEST), journal_digest(b"")).unwrap();

        let (again, enc) = resume_from_disk(&dir, b"", &table, claim, true).expect("resumed");
        assert_eq!(again.words, checked.words);
        assert_eq!(again.query_nonce, checked.query_nonce);
        let fresh = encode_and_model(&checked.words, &table, claim, true).unwrap();
        assert_eq!(enc.fixed, fresh.fixed, "the same session id");
        assert_eq!(enc.chunks, fresh.chunks);
        // Another journal, another claim, or a damaged file: a new seal instead.
        assert!(resume_from_disk(&dir, b"x", &table, claim, true).is_none());
        assert!(resume_from_disk(&dir, b"", &table, B256::repeat_byte(2), true).is_none());
        std::fs::write(dir.join("seal.bin"), &seal[..seal.len() - 4]).unwrap();
        assert!(resume_from_disk(&dir, b"", &table, claim, true).is_none());
        let _ = std::fs::remove_dir_all(&dir);

        // After a restart any job of the claim resumes the session another job recorded (the
        // claim index), its own first; an index naming nothing usable is ignored.
        let root = std::env::temp_dir().join(format!("pq-seals-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (a, b) = (B256::repeat_byte(0xaa), B256::repeat_byte(0xbb));
        let a_dir = root.join(format!("{a:x}"));
        std::fs::create_dir_all(&a_dir).unwrap();
        std::fs::write(a_dir.join("seal.bin"), &seal).unwrap();
        std::fs::write(a_dir.join(JOURNAL_DIGEST), journal_digest(b"")).unwrap();
        assert!(
            recorded_seal(&root, b, b"", &table, claim, true).is_none(),
            "no index yet"
        );
        write_claim_index(&root, claim, a).unwrap();
        let (by_b, enc_b) = recorded_seal(&root, b, b"", &table, claim, true).expect("A's seal");
        assert_eq!(by_b.words, checked.words);
        assert_eq!(enc_b.fixed, fresh.fixed, "A's session");
        assert!(recorded_seal(&root, b, b"x", &table, claim, true).is_none());
        std::fs::write(claim_index(&root, claim), "not a job").unwrap();
        assert!(recorded_seal(&root, b, b"", &table, claim, true).is_none());
        assert!(
            recorded_seal(&root, a, b"", &table, claim, true).is_some(),
            "its own"
        );
        let _ = std::fs::remove_dir_all(&root);

        // The re-chunk encoder the uploader gets reproduces each plan chunk, and encodes any
        // other split of the queries.
        let s = risc0_evm_model::seal::Seal::parse(&checked.words).unwrap();
        for (mask, data) in &enc.chunks {
            let qs: Vec<usize> = (0..17).filter(|q| mask & (1 << q) != 0).collect();
            assert_eq!(
                &codec::encode_chunk(&s, &enc.positions, &qs, &table).unwrap(),
                data
            );
        }
        for qs in
            zkminer_chain::pq_session::rules::split(&(0..17).collect::<Vec<_>>(), &enc.positions, 2)
        {
            assert!(!codec::encode_chunk(&s, &enc.positions, &qs, &table)
                .unwrap()
                .is_empty());
        }
    }

    #[test]
    fn a_receipt_that_is_not_a_keccak_receipt_fails_the_host_check() {
        assert!(host_check(&[1, 2, 3], B256::ZERO).is_err());
    }
}
