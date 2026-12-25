//! JobDescriptor reconstruction from on-chain tx calldata.
//!
//! The full JobDescriptor (including inputData, callbackExtraData, extraVerifierData)
//! is not stored on-chain — only its keccak256 hash. To fulfill a job we need the full
//! descriptor, which we reconstruct by fetching the transaction that emitted the
//! JobSubmitted event and decoding its calldata.

use alloy::primitives::{keccak256, Address, Bytes, B256, U256};
use alloy::providers::Provider;
use alloy::rpc::types::Filter;
use alloy::sol_types::SolCall;
use anyhow::{bail, Context, Result};

use zkminer_contracts::bindings::{IHemiProveCore, JobDescriptor};

use crate::client::ChainClient;

/// A PERMANENT, deterministic reason a job's descriptor can never be reconstructed from its submit
/// transaction: the calldata's selector is not a known submit entry point (an integrator proxy /
/// multicall wrapper), or the calldata is too short to carry one. Unlike a transient fetch / RPC /
/// log-scan miss — which can heal on a later tick — this cannot change for a given job, because the
/// submit tx's calldata is immutable. Callers should NEGATIVE-CACHE the job on this error instead of
/// re-running the (up to `DEFAULT_DESCRIPTOR_LOOKBACK_BLOCKS`) descriptor scan + re-occupying a measure
/// slot for it every tick (a measure-budget + RPC DoS). It is produced only from decoding an
/// AUTHORITATIVE tx (the one the JobSubmitted-log scan locates, or a hash-verified fast-path tx), so a
/// stale cached tx cannot yield a false permanent verdict — a wrong-selector fast-path decode is
/// swallowed and retried via the scan.
#[derive(Debug, Clone)]
pub struct UndecodableDescriptor(pub String);

impl std::fmt::Display for UndecodableDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for UndecodableDescriptor {}

/// The four router entry points a job can be submitted through and still have its descriptor rebuilt
/// from the transaction's own calldata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubmitEntryPoint {
    SubmitJob,
    SubmitJobSimple,
    SubmitJobBatch,
    SubmitJobDefault,
}

impl SubmitEntryPoint {
    /// The entry point a 4-byte selector names, if it is one of the four.
    pub fn from_selector(selector: [u8; 4]) -> Option<Self> {
        [
            Self::SubmitJob,
            Self::SubmitJobSimple,
            Self::SubmitJobBatch,
            Self::SubmitJobDefault,
        ]
        .into_iter()
        .find(|e| e.selector() == selector)
    }

    /// The function's 4-byte selector (from the ABI-pinned bindings).
    pub fn selector(self) -> [u8; 4] {
        match self {
            Self::SubmitJob => IHemiProveCore::submitJobCall::SELECTOR,
            Self::SubmitJobSimple => IHemiProveCore::submitJobSimpleCall::SELECTOR,
            Self::SubmitJobBatch => IHemiProveCore::submitJobBatchCall::SELECTOR,
            Self::SubmitJobDefault => IHemiProveCore::submitJobDefaultCall::SELECTOR,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::SubmitJob => "submitJob",
            Self::SubmitJobSimple => "submitJobSimple",
            Self::SubmitJobBatch => "submitJobBatch",
            Self::SubmitJobDefault => "submitJobDefault",
        }
    }
}

/// The router's `multicall(bytes[])` selector. A job submitted inside it has a descriptor the outer
/// calldata does not carry as a submit call.
pub const ROUTER_MULTICALL_SELECTOR: [u8; 4] = [0xac, 0x96, 0x50, 0xd8];

/// How a job reached the router, judged from its submit transaction (design §5.3, "Submission form").
///
/// Only [`SubmissionForm::Direct`] is served as a witness job: a transaction sent straight to the
/// router (`tx.to == router`) calling one of the four submit entry points. Then the descriptor is the
/// calldata's, and the transaction's sender is the job's `caller`. Everything else is
/// [`SubmissionForm::Unsupported`]: the router's `multicall`, a submission through another contract
/// (the descriptor may still decode when that contract forwards identical calldata, but zkminer cannot
/// rebuild descriptors a contract builds, and the sender is not the caller), a contract creation, or a
/// descriptor that did not come from decoding its submit transaction at all.
///
/// Inline jobs ignore this: the existing fetch paths accept every transaction whose calldata decodes
/// to a descriptor matching the on-chain hash, exactly as before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmissionForm {
    Direct { selector: SubmitEntryPoint },
    Unsupported { reason: UnsupportedSubmission },
}

/// Why a submission is not [`SubmissionForm::Direct`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnsupportedSubmission {
    /// The transaction was sent to another address (an integrator contract, a proxy), or created a
    /// contract (`to` is `None`).
    NotSentToRouter { to: Option<Address> },
    /// Sent to the router, inside its `multicall`.
    RouterMulticall,
    /// Sent to the router, with a selector that is not one of the four submit entry points.
    UnknownSelector([u8; 4]),
    /// Sent to the router with calldata shorter than a selector.
    ShortCalldata { len: usize },
    /// The descriptor did not come from decoding its submit transaction (a descriptor file, a cache
    /// that did not keep the form).
    NoSubmitTx,
}

impl std::fmt::Display for UnsupportedSubmission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotSentToRouter { to: Some(to) } => {
                write!(f, "submitted through {to}, not directly to the router")
            }
            Self::NotSentToRouter { to: None } => {
                write!(f, "submitted by a contract-creation transaction, not directly to the router")
            }
            Self::RouterMulticall => write!(f, "submitted inside the router's multicall"),
            Self::UnknownSelector(s) => write!(
                f,
                "submitted with selector 0x{}, not submitJob/submitJobSimple/submitJobBatch/submitJobDefault",
                alloy::hex::encode(s)
            ),
            Self::ShortCalldata { len } => write!(f, "submit calldata is {len} bytes, shorter than a selector"),
            Self::NoSubmitTx => write!(f, "the descriptor was not decoded from its submit transaction"),
        }
    }
}

impl SubmissionForm {
    /// Whether a witness job with this form may be served.
    pub fn is_direct(&self) -> bool {
        matches!(self, Self::Direct { .. })
    }

    /// The form of a descriptor that did not come from its submit transaction.
    pub fn no_submit_tx() -> Self {
        Self::Unsupported {
            reason: UnsupportedSubmission::NoSubmitTx,
        }
    }
}

impl std::fmt::Display for SubmissionForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Direct { selector } => write!(f, "direct {} to the router", selector.name()),
            Self::Unsupported { reason } => write!(f, "{reason}"),
        }
    }
}

/// Classify a submit transaction by its recipient and calldata (pure; see [`SubmissionForm`]).
pub fn classify_submission(
    to: Option<Address>,
    router: Address,
    calldata: &[u8],
) -> SubmissionForm {
    let unsupported = |reason| SubmissionForm::Unsupported { reason };
    if to != Some(router) {
        return unsupported(UnsupportedSubmission::NotSentToRouter { to });
    }
    let Some(selector) = calldata.get(..4).map(|s| <[u8; 4]>::try_from(s).unwrap()) else {
        return unsupported(UnsupportedSubmission::ShortCalldata {
            len: calldata.len(),
        });
    };
    match SubmitEntryPoint::from_selector(selector) {
        Some(selector) => SubmissionForm::Direct { selector },
        None if selector == ROUTER_MULTICALL_SELECTOR => {
            unsupported(UnsupportedSubmission::RouterMulticall)
        }
        None => unsupported(UnsupportedSubmission::UnknownSelector(selector)),
    }
}

/// A descriptor rebuilt from its submit transaction, with that transaction's [`SubmissionForm`].
#[derive(Debug, Clone)]
pub struct FetchedDescriptor {
    pub descriptor: JobDescriptor,
    pub form: SubmissionForm,
    /// The submit transaction the descriptor was decoded from.
    pub submit_tx: B256,
    /// Its sender, when the node reported one (for a direct submission, the job's `caller`).
    pub tx_from: Option<Address>,
}

/// Default lookback window for JobSubmitted log queries, in blocks (floored at the deployment's
/// first block, `ChainClient::scan_from_block`). Hemi testnet produces 12-second blocks, so
/// 500_000 blocks ≈ 69 days — well beyond
/// any realistic lock_deadline + margin. This bounds the log scan to a range
/// most RPC providers accept (typically 1k–10k is the per-request cap, but
/// providers honour the absolute range here — the query is still narrowed by
/// topic0 and topic1 so result size is small).
pub const DEFAULT_DESCRIPTOR_LOOKBACK_BLOCKS: u64 = 500_000;

/// Topic0 for the JobSubmitted event. Derived from the canonical event signature.
fn job_submitted_topic() -> B256 {
    keccak256(
        "JobSubmitted(bytes32,bytes32,address,bytes32,bytes32,uint96,uint96,uint96,uint40,uint8)",
    )
}

/// Fetch the full JobDescriptor for a given job_id by locating the emitting tx
/// and decoding its calldata.
///
/// Supports jobs submitted via `submitJob` (full descriptor in calldata) or
/// `submitJobDefault` (synthesised descriptor with zero tag/assignedProver and
/// empty callbackExtraData/extraVerifierData).
///
/// The log scan is bounded to the last `DEFAULT_DESCRIPTOR_LOOKBACK_BLOCKS`
/// blocks to avoid hitting RPC-provider block-range limits (most providers
/// reject unbounded `Earliest..Latest` queries).
///
/// Returns an error if the job was submitted via an unsupported entry point
/// (e.g. a multicall or proxy-internal call where the HemiProve calldata is
/// not the outer tx input).
pub async fn fetch_job_descriptor(client: &ChainClient, job_id: B256) -> Result<JobDescriptor> {
    fetch_job_descriptor_with_lookback(client, job_id, DEFAULT_DESCRIPTOR_LOOKBACK_BLOCKS).await
}

/// Descriptor fetch with the monitor-cached submit-tx FAST PATH, verified
/// against the job's on-chain `descriptorHash` (which every caller already holds from
/// a JobStatusView / snapshot).
///
/// Fast path: the monitor caches jobId → submitting tx hash while parsing JobSubmitted
/// logs (zero extra requests — the log carries it). On a hit, ONE
/// `eth_getTransactionByHash` replaces the scan path's 500k-block `eth_getLogs` (the
/// single heaviest query the miner issues) + tx fetch. Sound because exactly one
/// JobSubmitted is ever emitted per jobId, so the cached tx IS the tx the scan finds.
///
/// Safety: the fast-path result is hash-verified; on ANY miss — no cache entry, tx not
/// found (e.g. reorg-replaced), decode failure, hash mismatch — it falls back SILENTLY
/// to the full scan, so the fast path can only save requests, never change outcomes.
/// The scan result is then also verified against `expected_hash` (Err on mismatch: the
/// descriptor is unusable either way), so the descriptor the pre-claim predicate gate
/// relies on is always hash-checked.
pub async fn fetch_job_descriptor_checked(
    client: &ChainClient,
    job_id: B256,
    expected_hash: B256,
) -> Result<JobDescriptor> {
    fetch_job_descriptor_checked_with_form(client, job_id, expected_hash)
        .await
        .map(|f| f.descriptor)
}

/// [`fetch_job_descriptor_checked`], also returning the submit transaction's [`SubmissionForm`]
/// (judged from the same transaction the descriptor was decoded from, on the fast path or the scan).
/// What it accepts and refuses is exactly what [`fetch_job_descriptor_checked`] does; the form is only
/// reported, for the witness-job static gate to act on.
pub async fn fetch_job_descriptor_checked_with_form(
    client: &ChainClient,
    job_id: B256,
    expected_hash: B256,
) -> Result<FetchedDescriptor> {
    if let Some(tx_hash) = client.submit_tx_for(job_id) {
        match decode_descriptor_from_tx(client, job_id, tx_hash, Some(expected_hash)).await {
            Ok(f) if compute_descriptor_hash(&f.descriptor) == expected_hash => return Ok(f),
            Ok(_) => tracing::warn!(
                "descriptor fast path hash mismatch for {job_id} (cached tx {tx_hash}) — falling back to log scan"
            ),
            Err(e) => tracing::debug!(
                "descriptor fast path for {job_id} failed ({e:#}) — falling back to log scan"
            ),
        }
    }
    let f = scan_for_descriptor(
        client,
        job_id,
        DEFAULT_DESCRIPTOR_LOOKBACK_BLOCKS,
        Some(expected_hash),
    )
    .await?;
    // The scan decoded the AUTHORITATIVE tx (the one whose JobSubmitted log names this jobId) and
    // the hash is a pure function of it, so a mismatch can never heal: type it permanent so the
    // caller negative-caches this jobId instead of re-scanning it every tick.
    verify_descriptor_hash(&f.descriptor, expected_hash)
        .map_err(|e| undecodable(format!("{e:#}")))?;
    Ok(f)
}

/// The descriptor of `job_id` from `tx_hash`, a transaction a caller names as the job's submit tx
/// (an indexer that saw the job's `JobSubmitted` log), checked first: the tx's receipt must hold the
/// router's `JobSubmitted` for `job_id`. One JobSubmitted is ever emitted per jobId, so that tx IS the
/// submit tx, and the descriptor is its calldata or nothing: calldata that does not decode, or whose
/// descriptor does not hash to `expected_hash`, is final ([`UndecodableDescriptor`]), with no log
/// scan behind it (the scan would find this same tx, after up to 500k blocks of `eth_getLogs`).
///
/// `Ok(None)`: the node knows no such tx, or its receipt holds no such log, so the hint says nothing
/// and the caller scans as usual. Any other `Err` is the RPC's.
pub async fn fetch_job_descriptor_from_submit_tx(
    client: &ChainClient,
    job_id: B256,
    tx_hash: B256,
    expected_hash: B256,
) -> Result<Option<JobDescriptor>> {
    fetch_job_descriptor_from_submit_tx_with_form(client, job_id, tx_hash, expected_hash)
        .await
        .map(|f| f.map(|f| f.descriptor))
}

/// [`fetch_job_descriptor_from_submit_tx`], also returning the submit transaction's
/// [`SubmissionForm`]. Accepts and refuses exactly what that function does.
pub async fn fetch_job_descriptor_from_submit_tx_with_form(
    client: &ChainClient,
    job_id: B256,
    tx_hash: B256,
    expected_hash: B256,
) -> Result<Option<FetchedDescriptor>> {
    // Raw JSON, as `decode_descriptor_from_tx` reads the tx: an L1 deposit (type 0x7E) does not
    // deserialize as an Ethereum receipt.
    let receipt: Option<serde_json::Value> = client
        .provider
        .raw_request("eth_getTransactionReceipt".into(), (tx_hash,))
        .await
        .context("Failed to fetch the submit tx's receipt")?;
    let Some(receipt) = receipt else {
        return Ok(None);
    };
    if !receipt_emits_job_submitted(&receipt, client.hemi_prove, job_id) {
        return Ok(None);
    }
    let f = decode_descriptor_from_tx(client, job_id, tx_hash, Some(expected_hash)).await?;
    verify_descriptor_hash(&f.descriptor, expected_hash)
        .map_err(|e| undecodable(format!("{e:#}")))?;
    Ok(Some(f))
}

/// Whether a receipt (as the node's JSON) holds `router`'s `JobSubmitted` log for `job_id`.
fn receipt_emits_job_submitted(receipt: &serde_json::Value, router: Address, job_id: B256) -> bool {
    let topic0 = job_submitted_topic();
    receipt
        .get("logs")
        .and_then(|l| l.as_array())
        .is_some_and(|logs| {
            logs.iter().any(|log| {
                let from_router = log
                    .get("address")
                    .and_then(|a| a.as_str())
                    .and_then(|a| a.parse::<Address>().ok())
                    == Some(router);
                let removed = log.get("removed").and_then(|r| r.as_bool()) == Some(true);
                let topic = |i: usize| {
                    log.get("topics")
                        .and_then(|t| t.as_array())
                        .and_then(|t| t.get(i))
                        .and_then(|t| t.as_str())
                        .and_then(|t| t.parse::<B256>().ok())
                };
                from_router && !removed && topic(0) == Some(topic0) && topic(1) == Some(job_id)
            })
        })
}

/// A permanent decode verdict (see [`UndecodableDescriptor`]) as an `anyhow::Error`.
fn undecodable(msg: String) -> anyhow::Error {
    UndecodableDescriptor(msg).into()
}

/// Same as [`fetch_job_descriptor`] with an explicit lookback window.
pub async fn fetch_job_descriptor_with_lookback(
    client: &ChainClient,
    job_id: B256,
    lookback_blocks: u64,
) -> Result<JobDescriptor> {
    scan_for_descriptor(client, job_id, lookback_blocks, None)
        .await
        .map(|f| f.descriptor)
}

/// [`fetch_job_descriptor`] (the scan path), also returning the submit transaction's
/// [`SubmissionForm`].
pub async fn fetch_job_descriptor_with_form(
    client: &ChainClient,
    job_id: B256,
) -> Result<FetchedDescriptor> {
    scan_for_descriptor(client, job_id, DEFAULT_DESCRIPTOR_LOOKBACK_BLOCKS, None).await
}

/// Scan path: locate the JobSubmitted log, then decode the emitting tx's calldata.
/// `known_hash` (when the caller holds the on-chain descriptorHash) lets the
/// submitJobBatch decode branch skip its extra getJobStatusView read.
async fn scan_for_descriptor(
    client: &ChainClient,
    job_id: B256,
    lookback_blocks: u64,
    known_hash: Option<B256>,
) -> Result<FetchedDescriptor> {
    // Use the monitor-populated cached head instead of a fresh
    // eth_blockNumber. We only fetch a descriptor for a job we've already seen (claimed
    // or under recovery), whose JobSubmitted is necessarily mined and older than any
    // cached head — so the cached value always spans the submit block. Falls back to a
    // live read when the cache is cold (startup). Removes 1 request per descriptor fetch
    // from the claim burst window.
    let latest = client
        .head_block_cached()
        .await
        .context("Failed to get cached head block for descriptor lookup")?;
    // Floor at the deployment's first block: no HemiProve log exists below it, and a 500k-block
    // window at Hemi's 12-s blocks (~69 days) would otherwise reach far before the deployment.
    let from_block = latest
        .saturating_sub(lookback_blocks)
        .max(client.scan_from_block.min(latest));

    // 1. Find the JobSubmitted log for this job_id. jobId is topic1 (indexed).
    let filter = Filter::new()
        .address(client.hemi_prove)
        .event_signature(job_submitted_topic())
        .topic1(job_id)
        .from_block(from_block)
        .to_block(latest);

    // One query over the whole window first (the common case, cheap where the RPC allows it). An RPC
    // that caps the block range refuses it every time, so fall back to a chunked scan BACKWARDS from
    // the head, stopping at the first hit — otherwise a held lock's descriptor could never be rebuilt
    // there, and the lock could only be released.
    let logs = match client.provider.get_logs(&filter).await {
        Ok(l) => l,
        Err(e) => {
            tracing::debug!(
                "JobSubmitted scan {from_block}..={latest} refused ({e:#}) — retrying in chunks"
            );
            const CHUNK: u64 = 9000;
            let mut end = latest;
            loop {
                let start = end.saturating_sub(CHUNK - 1).max(from_block);
                let chunk = filter.clone().from_block(start).to_block(end);
                let l = client.provider.get_logs(&chunk).await.with_context(|| {
                    format!("Failed to query JobSubmitted logs for descriptor recovery (blocks {start}..={end})")
                })?;
                if !l.is_empty() || start == from_block {
                    break l;
                }
                end = start - 1;
            }
        }
    };

    let log = logs
        .first()
        .ok_or_else(|| anyhow::anyhow!("No JobSubmitted log found for job_id {}", job_id))?;

    let tx_hash = log
        .transaction_hash
        .ok_or_else(|| anyhow::anyhow!("JobSubmitted log missing transaction hash"))?;

    decode_descriptor_from_tx(client, job_id, tx_hash, known_hash).await
}

/// Fetch the submitting tx by hash and decode the JobDescriptor from its calldata.
/// Shared by the fast path (monitor-cached tx hash) and the scan path (tx hash from
/// the JobSubmitted log). `known_hash` lets the submitJobBatch branch select the
/// right descriptor without an extra getJobStatusView read.
async fn decode_descriptor_from_tx(
    client: &ChainClient,
    job_id: B256,
    tx_hash: B256,
    known_hash: Option<B256>,
) -> Result<FetchedDescriptor> {
    // Fetch the submitting tx and extract its calldata — as RAW JSON, not through the typed
    // Ethereum-network response. Hemi is an OP Stack chain: a job can be submitted from L1 through a
    // deposit transaction (type 0x7E), which alloy's Ethereum `TxEnvelope` cannot deserialize. The
    // typed fetch then fails like a transport error, the job looks "transient" forever, and a few
    // such jobs priced above honest work hold every measure slot on every tick. Only `input` is
    // needed, and every tx type carries it.
    let raw: Option<serde_json::Value> = client
        .provider
        .raw_request("eth_getTransactionByHash".into(), (tx_hash,))
        .await
        .context("Failed to fetch submitting transaction")?;
    let raw = raw.ok_or_else(|| anyhow::anyhow!("Transaction {} not found", tx_hash))?;
    // A missing or unparsable `input` is the endpoint's answer, not the chain's: every transaction
    // carries its calldata, so this is a broken or lying node (a proxy that renames or truncates
    // the field, an answer for another hash), and another read may heal it. Not a permanent
    // verdict: for a lock this miner holds that would be a release on an endpoint's word alone.
    let calldata: Bytes = raw
        .get("input")
        .and_then(|v: &serde_json::Value| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("submitting tx {tx_hash}: the answer carries no `input`"))?
        .parse()
        .map_err(|e| {
            anyhow::anyhow!("submitting tx {tx_hash}: the answer's `input` does not parse: {e}")
        })?;
    let calldata = &calldata[..];
    // `to` is null for a contract creation; an address that does not parse is treated the same (not
    // the router), which only ever makes the form Unsupported.
    let address_field = |name: &str| {
        raw.get(name)
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<Address>().ok())
    };
    let form = classify_submission(address_field("to"), client.hemi_prove, calldata);
    let tx_from = address_field("from");
    if calldata.len() < 4 {
        // Deterministic & permanent: the authoritative submit tx's calldata cannot carry a selector,
        // so the descriptor can never be reconstructed. Typed so the caller negative-caches it.
        return Err(UndecodableDescriptor(format!(
            "Submitting tx calldata is too short: {} bytes",
            calldata.len()
        ))
        .into());
    }
    let selector: [u8; 4] = calldata[..4].try_into().unwrap();

    // 3. Decode the descriptor from whichever submit entry point was used. ALL of
    //    submitJob/submitJobDefault/submitJobSimple/submitJobBatch emit the same
    //    JobSubmitted event and create ordinary Open jobs, so recovery must handle every
    //    one — else a job submitted via a convenience entry point is claimed (collateral
    //    locked) but its descriptor can't be reconstructed → unfulfillable → strand. That
    //    is also a cheap griefing vector: a submitter can lock up a prover's collateral on
    //    a job it can never fulfill.
    // A recognised selector whose calldata does not decode is as permanent as an unknown one: the
    // calldata is immutable (typically a non-router contract exposing a same-selector function).
    let descriptor = if selector == IHemiProveCore::submitJobCall::SELECTOR {
        let decoded = IHemiProveCore::submitJobCall::abi_decode(calldata)
            .map_err(|e| undecodable(format!("submitJob calldata does not decode: {e}")))?;
        decoded.descriptor
    } else if selector == IHemiProveCore::submitJobSimpleCall::SELECTOR {
        let decoded = IHemiProveCore::submitJobSimpleCall::abi_decode(calldata)
            .map_err(|e| undecodable(format!("submitJobSimple calldata does not decode: {e}")))?;
        decoded.descriptor
    } else if selector == IHemiProveCore::submitJobBatchCall::SELECTOR {
        // A batch tx carries N descriptors; jobIds are index-derived and not recoverable
        // from calldata, so select the descriptor whose hash matches THIS job's on-chain
        // descriptorHash.
        let descriptors = decode_submit_batch(calldata).map_err(undecodable)?;
        // When the caller already holds the on-chain descriptorHash, use it to
        // select the descriptor without the extra getJobStatusView read.
        let want = match known_hash {
            Some(h) => h,
            None => {
                client
                    .get_job_status_view(job_id)
                    .await
                    .context(
                        "submitJobBatch: need on-chain descriptorHash to select the descriptor",
                    )?
                    .descriptorHash
            }
        };
        // `want` is the on-chain descriptorHash (caller-held or read from the chain), so no match in
        // this immutable calldata is permanent.
        descriptors
            .into_iter()
            .find(|d| compute_descriptor_hash(d) == want)
            .ok_or_else(|| {
                undecodable(format!(
                    "submitJobBatch: no descriptor in the batch matches job {job_id}'s hash {want}"
                ))
            })?
    } else if selector == IHemiProveCore::submitJobDefaultCall::SELECTOR {
        let decoded = IHemiProveCore::submitJobDefaultCall::abi_decode(calldata)
            .map_err(|e| undecodable(format!("submitJobDefault calldata does not decode: {e}")))?;
        // Mirrors HemiProveCore.submitJobDefault: zero assignedProver/tag, empty extra-data fields,
        // and the CALLER-SUPPLIED journal binding (both words). Every open-market job is FULL or
        // FIELDS bound, so the binding words are never implicitly zero here.
        JobDescriptor {
            programId: decoded.programId,
            proofSystemId: decoded.proofSystemId,
            callbackContract: decoded.callbackContract,
            assignedProver: Address::ZERO,
            tag: B256::ZERO,
            inputData: decoded.inputData,
            callbackExtraData: Bytes::new(),
            extraVerifierData: Bytes::new(),
            expectedJournalHash: decoded.expectedJournalHash,
            journalFields: decoded.journalFields,
        }
    } else {
        // Deterministic & permanent: the authoritative submit tx used an entry point we cannot decode
        // (an integrator proxy/multicall wrapper), so the descriptor can never be reconstructed for this
        // job. Typed (not a generic `bail!`) so the measure path negative-caches it instead of re-running
        // the block scan every tick. The selector is a property of the immutable submit tx calldata.
        return Err(UndecodableDescriptor(format!(
            "Unsupported submit selector 0x{} — job was not submitted via submitJob/submitJobSimple/submitJobBatch/submitJobDefault (likely an integrator proxy/multicall wrapper). Cannot reconstruct descriptor.",
            alloy::hex::encode(selector)
        ))
        .into());
    };

    Ok(FetchedDescriptor {
        descriptor,
        form,
        submit_tx: tx_hash,
        tx_from,
    })
}

/// `MAX_BATCH_SIZE` (Constants.sol): the most jobs the router creates from one `submitJobBatch`.
const MAX_BATCH_SIZE: usize = 10;

/// The descriptors of a `submitJobBatch` call, from its calldata.
///
/// The calldata need not have been sent to the router: a forwarding contract's transaction is
/// decoded too, on purpose (inline jobs accept every transaction whose calldata decodes). So no
/// contract has checked it, and ABI offsets may alias: N element offsets pointing at one descriptor
/// whose three `bytes` fields point at one L-byte blob decode to N x 3 x L owned bytes (2,000
/// entries over 64 KB: 384 MB from 130 KB of calldata, then hashed entry by entry), and a length
/// word of 10^8 has the decoder reserve gigabytes before it reads an element. Refused here:
/// - before decoding, an array longer than the router's own limit (the router creates no job from
///   such a call, so no job's descriptor is in one);
/// - after it, descriptors that hold more bytes than the calldata itself, which an encoding that
///   does not alias cannot.
fn decode_submit_batch(calldata: &[u8]) -> std::result::Result<Vec<JobDescriptor>, String> {
    // Four dynamic arrays: four offset words (from the start of the arguments), each to an
    // array's length word. An offset that points nowhere is the decoder's to refuse.
    let args = calldata.get(4..).unwrap_or_default();
    let word = |at: usize| Some(U256::from_be_slice(args.get(at..at.checked_add(32)?)?));
    for argument in 0..4 {
        let length = word(32 * argument)
            .and_then(|offset| usize::try_from(offset).ok())
            .and_then(word);
        if length.is_some_and(|n| n > U256::from(MAX_BATCH_SIZE)) {
            return Err(format!(
                "submitJobBatch calldata names an array of {} entries, more than the router's \
                 {MAX_BATCH_SIZE}",
                length.unwrap_or_default()
            ));
        }
    }
    let decoded = IHemiProveCore::submitJobBatchCall::abi_decode(calldata)
        .map_err(|e| format!("submitJobBatch calldata does not decode: {e}"))?;
    let held: usize = decoded
        .descriptors
        .iter()
        .map(|d| d.inputData.len() + d.callbackExtraData.len() + d.extraVerifierData.len())
        .sum();
    if held > calldata.len() {
        return Err(format!(
            "submitJobBatch calldata of {} bytes decodes to {held} bytes of descriptor data (its \
             offsets alias)",
            calldata.len()
        ));
    }
    Ok(decoded.descriptors)
}

/// Compute the descriptor hash matching the on-chain `_hashDescriptorFields` (HemiProveBase).
///
/// The Solidity implementation pre-hashes each `bytes` field before encoding:
/// ```solidity
/// keccak256(abi.encode(
///     programId, proofSystemId, callback, assignedProver, tag,
///     keccak256(inputData), keccak256(callbackExtraData), keccak256(extraVerifierData),
///     expectedJournalHash, journalFields  // slots 9 and 10, raw bytes32
/// ))
/// ```
///
/// This is NOT the same as `keccak256(abi.encode(descriptor))` because `abi.encode`
/// for a struct with `bytes` fields uses head+tail encoding, not pre-hashing.
pub fn compute_descriptor_hash(descriptor: &JobDescriptor) -> B256 {
    let input_data_hash = keccak256(&descriptor.inputData);
    let callback_extra_data_hash = keccak256(&descriptor.callbackExtraData);
    let extra_verifier_data_hash = keccak256(&descriptor.extraVerifierData);

    // 10 words × 32 bytes = 320 bytes, matching abi.encode of 10 fixed-size values
    let mut encoded = Vec::with_capacity(320);
    encoded.extend_from_slice(descriptor.programId.as_slice());
    encoded.extend_from_slice(descriptor.proofSystemId.as_slice());
    // address → left-padded 32 bytes
    let mut callback_word = [0u8; 32];
    callback_word[12..].copy_from_slice(descriptor.callbackContract.as_slice());
    encoded.extend_from_slice(&callback_word);
    let mut prover_word = [0u8; 32];
    prover_word[12..].copy_from_slice(descriptor.assignedProver.as_slice());
    encoded.extend_from_slice(&prover_word);
    encoded.extend_from_slice(descriptor.tag.as_slice());
    encoded.extend_from_slice(input_data_hash.as_slice());
    encoded.extend_from_slice(callback_extra_data_hash.as_slice());
    encoded.extend_from_slice(extra_verifier_data_hash.as_slice());
    // bytes32 expectedJournalHash and bytes32 journalFields (raw, NOT pre-hashed)
    encoded.extend_from_slice(descriptor.expectedJournalHash.as_slice());
    encoded.extend_from_slice(descriptor.journalFields.as_slice());

    keccak256(&encoded)
}

/// Verify a reconstructed descriptor matches its on-chain hash.
pub fn verify_descriptor_hash(descriptor: &JobDescriptor, expected: B256) -> Result<()> {
    let actual = compute_descriptor_hash(descriptor);
    if actual != expected {
        bail!(
            "Descriptor hash mismatch: expected 0x{}, got 0x{}",
            alloy::hex::encode(expected),
            alloy::hex::encode(actual),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::sol_types::SolValue;

    /// A `submitJobBatch` call's arguments built by hand: `entries` element offsets that all point at
    /// ONE descriptor, whose three `bytes` fields all point at ONE blob of `blob` bytes.
    fn aliased_batch(entries: usize, blob: usize) -> Vec<u8> {
        let word = |v: usize| U256::from(v).to_be_bytes::<32>();
        let mut data = IHemiProveCore::submitJobBatchCall::SELECTOR.to_vec();
        // Head: the descriptors at 0xa0; the three other arrays share one empty array at 0x80.
        for offset in [0xa0, 0x80, 0x80, 0x80] {
            data.extend_from_slice(&word(offset));
        }
        data.extend_from_slice(&word(0));
        // The descriptors: a length, then `entries` offsets (from the first of them) to the tuple.
        data.extend_from_slice(&word(entries));
        for _ in 0..entries {
            data.extend_from_slice(&word(32 * entries));
        }
        // The tuple's ten head words: five fixed fields, three `bytes` offsets (all to the word
        // after the head), two fixed fields.
        for field in 0..10 {
            data.extend_from_slice(&word(if (5..8).contains(&field) { 320 } else { 0 }));
        }
        data.extend_from_slice(&word(blob));
        data.extend(std::iter::repeat_n(0xabu8, blob.div_ceil(32) * 32));
        data
    }

    /// A batch whose calldata no contract checked (a forwarder's transaction is decoded too) is
    /// refused when it names more entries than the router ever creates jobs for, before anything
    /// is decoded, and when its offsets alias, so that it decodes to more than it holds. An
    /// ordinary batch decodes as before.
    #[test]
    fn a_batch_that_decodes_to_more_than_it_holds_is_refused() {
        // Ordinary: ten descriptors, each with its own data.
        let mut honest = Vec::new();
        for i in 0..MAX_BATCH_SIZE {
            let mut d = full_descriptor();
            d.inputData = vec![i as u8; 100 + i].into();
            honest.push(d);
        }
        let calldata = IHemiProveCore::submitJobBatchCall {
            descriptors: honest.clone(),
            configs: vec![],
            cycleConfigs: vec![],
            bidConfigs: vec![],
        }
        .abi_encode();
        let decoded = decode_submit_batch(&calldata).expect("an ordinary batch");
        assert_eq!(decoded.len(), MAX_BATCH_SIZE);
        for (got, want) in decoded.iter().zip(&honest) {
            assert_eq!(compute_descriptor_hash(got), compute_descriptor_hash(want));
        }
        // The hand-built form decodes when it is small (so the two refusals below are of what
        // would otherwise decode): two entries over one 64-byte blob hold 6 x 64 bytes.
        let small = decode_submit_batch(&aliased_batch(2, 64));
        assert!(
            small
                .as_ref()
                .is_ok_and(|d| d.len() == 2 && d[1].extraVerifierData.len() == 64),
            "{small:?}"
        );
        // 2,000 entries over one 64 KB blob: 384 MB if decoded. Refused on the length word.
        let flood = aliased_batch(2_000, 65_536);
        assert!(flood.len() < 140_000);
        let refused = decode_submit_batch(&flood).unwrap_err();
        assert!(refused.contains("2000 entries"), "{refused}");
        // Within the router's limit, but aliased: 10 x 3 x 64 KB from 66 KB of calldata.
        let refused = decode_submit_batch(&aliased_batch(MAX_BATCH_SIZE, 65_536)).unwrap_err();
        assert!(refused.contains("alias"), "{refused}");
        // A length word no array has.
        let mut absurd = aliased_batch(1, 32);
        absurd[4 + 0xa0..4 + 0xc0].copy_from_slice(&[0xff; 32]);
        assert!(decode_submit_batch(&absurd).is_err());
    }

    #[test]
    fn undecodable_descriptor_is_downcastable_through_anyhow() {
        // The measure path (run.rs) distinguishes a PERMANENT undecodable-selector decode failure
        // from a transient fetch error by `downcast_ref::<UndecodableDescriptor>()` on the propagated
        // anyhow::Error, and negative-caches only on the permanent one. Guard that contract: the typed
        // error must survive the `.into()` + `?` propagation used on the authoritative scan path.
        let err: anyhow::Error =
            UndecodableDescriptor("Unsupported submit selector 0xdeadbeef".into()).into();
        let got = err.downcast_ref::<UndecodableDescriptor>();
        assert!(
            got.is_some(),
            "UndecodableDescriptor must downcast through anyhow"
        );
        assert!(
            format!("{err:#}").contains("Unsupported submit selector"),
            "the message must be preserved for the sanitized log"
        );
        // A generic transient error must NOT masquerade as the permanent verdict.
        let transient: anyhow::Error = anyhow::anyhow!("Failed to fetch submitting transaction");
        assert!(
            transient.downcast_ref::<UndecodableDescriptor>().is_none(),
            "a transient fetch error must not be treated as permanently undecodable"
        );
    }

    /// A submit-tx hint is taken as the submit tx only when its receipt holds the router's
    /// JobSubmitted for this very job: another job's, another contract's, another event's, or a
    /// removed log says nothing.
    #[test]
    fn only_the_routers_job_submitted_for_the_job_makes_a_hint_the_submit_tx() {
        let router: Address = "0x00000000000000000000000000000000000000a1"
            .parse()
            .unwrap();
        let job = B256::repeat_byte(0x22);
        let log = |address: Address, topic0: B256, topic1: B256, removed: bool| {
            serde_json::json!({
                "address": address.to_string(),
                "topics": [topic0.to_string(), topic1.to_string(), B256::ZERO.to_string()],
                "removed": removed,
            })
        };
        let receipt =
            |logs: Vec<serde_json::Value>| serde_json::json!({ "status": "0x1", "logs": logs });
        let t = job_submitted_topic();
        let other: Address = "0x00000000000000000000000000000000000000b2"
            .parse()
            .unwrap();
        assert!(receipt_emits_job_submitted(
            &receipt(vec![log(router, t, job, false)]),
            router,
            job
        ));
        // Beside other logs, in any position.
        assert!(receipt_emits_job_submitted(
            &receipt(vec![log(other, t, job, false), log(router, t, job, false)]),
            router,
            job
        ));
        for wrong in [
            log(other, t, job, false),
            log(router, keccak256("Other()"), job, false),
            log(router, t, B256::repeat_byte(0x33), false),
            log(router, t, job, true),
        ] {
            assert!(
                !receipt_emits_job_submitted(&receipt(vec![wrong.clone()]), router, job),
                "{wrong}"
            );
        }
        assert!(!receipt_emits_job_submitted(&receipt(vec![]), router, job));
        assert!(!receipt_emits_job_submitted(
            &serde_json::json!({}),
            router,
            job
        ));
        // Address case does not matter (nodes answer lower case; a checksum parses the same).
        let mut upper = log(router, t, job, false);
        upper["address"] = serde_json::json!("0x00000000000000000000000000000000000000A1");
        assert!(receipt_emits_job_submitted(
            &receipt(vec![upper]),
            router,
            job
        ));
    }

    fn router_abi() -> alloy::json_abi::JsonAbi {
        let path = format!(
            "{}/../../hemiprove-abi/HemiProveRouter.abi.json",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
    }

    /// The selectors the form check accepts and names are the deployed router's.
    #[test]
    fn submission_selectors_are_the_deployed_routers() {
        let abi = router_abi();
        let sel = |name: &str| {
            let fs = abi
                .function(name)
                .unwrap_or_else(|| panic!("{name} missing"));
            assert_eq!(fs.len(), 1, "{name} is overloaded");
            fs[0].selector().0
        };
        for e in [
            SubmitEntryPoint::SubmitJob,
            SubmitEntryPoint::SubmitJobSimple,
            SubmitEntryPoint::SubmitJobBatch,
            SubmitEntryPoint::SubmitJobDefault,
        ] {
            assert_eq!(e.selector(), sel(e.name()), "{}", e.name());
            assert_eq!(SubmitEntryPoint::from_selector(e.selector()), Some(e));
        }
        assert_eq!(ROUTER_MULTICALL_SELECTOR, sel("multicall"));
        assert_eq!(
            SubmitEntryPoint::from_selector(ROUTER_MULTICALL_SELECTOR),
            None
        );
        assert_eq!(SubmitEntryPoint::from_selector(sel("claimJob")), None);
    }

    /// The witness-job submission form: only a direct transaction to the router calling one of the
    /// four submit entry points is Direct.
    #[test]
    fn only_a_direct_submit_to_the_router_is_a_direct_submission() {
        let router: Address = "0x00000000000000000000000000000000000000a1"
            .parse()
            .unwrap();
        let proxy: Address = "0x00000000000000000000000000000000000000b2"
            .parse()
            .unwrap();
        let call = |sel: [u8; 4]| {
            let mut c = sel.to_vec();
            c.extend_from_slice(&[0u8; 64]);
            c
        };
        for e in [
            SubmitEntryPoint::SubmitJob,
            SubmitEntryPoint::SubmitJobSimple,
            SubmitEntryPoint::SubmitJobBatch,
            SubmitEntryPoint::SubmitJobDefault,
        ] {
            let form = classify_submission(Some(router), router, &call(e.selector()));
            assert_eq!(form, SubmissionForm::Direct { selector: e });
            assert!(form.is_direct());
            // The same calldata through another contract (an integrator forwarding it verbatim):
            // the descriptor would still decode, but the form is not direct.
            let via = classify_submission(Some(proxy), router, &call(e.selector()));
            assert_eq!(
                via,
                SubmissionForm::Unsupported {
                    reason: UnsupportedSubmission::NotSentToRouter { to: Some(proxy) }
                }
            );
            assert!(!via.is_direct());
        }
        // Inside the router's multicall.
        assert_eq!(
            classify_submission(Some(router), router, &call(ROUTER_MULTICALL_SELECTOR)),
            SubmissionForm::Unsupported {
                reason: UnsupportedSubmission::RouterMulticall
            }
        );
        // Another router function.
        let claim = IHemiProveCore::claimJobCall::SELECTOR;
        assert_eq!(
            classify_submission(Some(router), router, &call(claim)),
            SubmissionForm::Unsupported {
                reason: UnsupportedSubmission::UnknownSelector(claim)
            }
        );
        // A contract creation, and short calldata.
        assert_eq!(
            classify_submission(None, router, &call(SubmitEntryPoint::SubmitJob.selector())),
            SubmissionForm::Unsupported {
                reason: UnsupportedSubmission::NotSentToRouter { to: None }
            }
        );
        assert_eq!(
            classify_submission(Some(router), router, &[0xac, 0x96]),
            SubmissionForm::Unsupported {
                reason: UnsupportedSubmission::ShortCalldata { len: 2 }
            }
        );
        // The recipient is judged before the selector: multicall through a proxy is "not to router".
        assert_eq!(
            classify_submission(Some(proxy), router, &call(ROUTER_MULTICALL_SELECTOR)),
            SubmissionForm::Unsupported {
                reason: UnsupportedSubmission::NotSentToRouter { to: Some(proxy) }
            }
        );
        assert!(!SubmissionForm::no_submit_tx().is_direct());
    }

    #[test]
    fn submission_forms_read_well_in_logs() {
        let router: Address = "0x00000000000000000000000000000000000000a1"
            .parse()
            .unwrap();
        let proxy: Address = "0x00000000000000000000000000000000000000b2"
            .parse()
            .unwrap();
        let direct = SubmissionForm::Direct {
            selector: SubmitEntryPoint::SubmitJobBatch,
        };
        assert_eq!(direct.to_string(), "direct submitJobBatch to the router");
        let via = classify_submission(Some(proxy), router, &[0u8; 4]);
        assert!(via.to_string().contains(&proxy.to_string()), "{via}");
        assert!(SubmissionForm::Unsupported {
            reason: UnsupportedSubmission::UnknownSelector([0xde, 0xad, 0xbe, 0xef])
        }
        .to_string()
        .contains("0xdeadbeef"));
    }

    #[test]
    fn topic_matches_canonical_signature() {
        let t = job_submitted_topic();
        let expected = keccak256(
            "JobSubmitted(bytes32,bytes32,address,bytes32,bytes32,uint96,uint96,uint96,uint40,uint8)",
        );
        assert_eq!(t, expected);
    }

    /// Descriptor with every field set to a distinct value (journalFields included).
    fn full_descriptor() -> JobDescriptor {
        JobDescriptor {
            programId: B256::repeat_byte(0x42),
            proofSystemId: keccak256("risczero.groth16.v1"),
            callbackContract: Address::repeat_byte(0xAB),
            assignedProver: Address::repeat_byte(0xCD),
            tag: B256::repeat_byte(0xEF),
            inputData: Bytes::from_static(b"hello world"),
            callbackExtraData: Bytes::from_static(b"cb-extra"),
            extraVerifierData: Bytes::from_static(b"vx"),
            expectedJournalHash: B256::repeat_byte(0x33),
            journalFields: B256::repeat_byte(0x55),
        }
    }

    #[test]
    fn descriptor_hash_prehashes_bytes_fields() {
        // With non-empty inputData, the hash must NOT equal naive abi.encode(struct).
        let d = full_descriptor();
        let correct_hash = compute_descriptor_hash(&d);
        let naive_hash = keccak256(d.abi_encode());
        assert_ne!(
            correct_hash, naive_hash,
            "descriptor hash should NOT equal naive abi.encode — bytes fields must be pre-hashed"
        );
        assert!(verify_descriptor_hash(&d, correct_hash).is_ok());
        assert!(verify_descriptor_hash(&d, naive_hash).is_err());
    }

    #[test]
    fn descriptor_hash_covers_both_binding_words() {
        // journalFields is the 10th hashed word: a job differing ONLY in it (or only in
        // expectedJournalHash) has a different descriptorHash, so the binding is pinned by the hash.
        let d = full_descriptor();
        let mut other_fields = d.clone();
        other_fields.journalFields = B256::repeat_byte(0x56);
        assert_ne!(
            compute_descriptor_hash(&d),
            compute_descriptor_hash(&other_fields)
        );
        let mut other_ejh = d.clone();
        other_ejh.expectedJournalHash = B256::repeat_byte(0x34);
        assert_ne!(
            compute_descriptor_hash(&d),
            compute_descriptor_hash(&other_ejh)
        );
    }

    #[test]
    fn descriptor_hash_matches_prover_crate() {
        // Cross-validate with the zkminer_prover descriptor hash implementation.
        let d = full_descriptor();
        let our_hash = compute_descriptor_hash(&d);
        let prover_hash = zkminer_prover::descriptor::compute_descriptor_hash(
            d.programId,
            d.proofSystemId,
            d.callbackContract,
            d.assignedProver,
            d.tag,
            &d.inputData,
            &d.callbackExtraData,
            &d.extraVerifierData,
            d.expectedJournalHash,
            d.journalFields,
        );
        assert_eq!(
            our_hash, prover_hash,
            "chain descriptor hash must match prover crate's implementation"
        );
    }

    #[test]
    fn descriptor_hash_matches_independent_tuple_encoding() {
        // Independent reference: alloy's tuple `abi_encode` of the 10 fixed-size words (Solidity's
        // `abi.encode(...)` for those types), NOT going through the sol!-generated struct path.
        let d = full_descriptor();
        let reference_tuple = (
            d.programId,
            d.proofSystemId,
            d.callbackContract,
            d.assignedProver,
            d.tag,
            keccak256(&d.inputData),
            keccak256(&d.callbackExtraData),
            keccak256(&d.extraVerifierData),
            d.expectedJournalHash,
            d.journalFields,
        );
        let reference_encoded = reference_tuple.abi_encode();
        assert_eq!(
            reference_encoded.len(),
            320,
            "abi.encode of 10 fixed-size values is 320 bytes"
        );
        assert_eq!(compute_descriptor_hash(&d), keccak256(&reference_encoded));
    }

    /// The 3bc441d Solidity test suite's pinned vector (test/utils/SP1PlonkNonceScenario.sol, asserted
    /// in test/integration/SP1PlonkProofs.t.sol `test_scenario_pinnedDerivations`): an SP1 PLONK job
    /// with a FULL expectedJournalHash AND the proof-nonce marker in journalFields slot 0. The
    /// expected values were produced by the deployed contracts' own code (and re-derived independently
    /// with Foundry's `cast abi-encode`), so this anchors zkminer to the CONTRACT, not to itself.
    #[test]
    fn descriptor_hash_matches_the_contract_suites_pinned_vector() {
        let vkey: B256 = "0x00122a038d1d9663aa5bd7cbd78d74f71c5e878ed253458363d8cb3ea9dafe7f"
            .parse()
            .unwrap();
        let journal =
            alloy::hex::decode("48656d6950726f766520535031206e6f6e636520666978747572652076310000")
                .unwrap();
        let sp1_plonk_v1 = keccak256("sp1.plonk.v1");
        let domain = keccak256("HemiProve.JournalPredicate.v1");
        assert_eq!(
            format!("{domain:x}"),
            "8fc1eec9ac3fed1ebf9116804d90a1da182248d5fcdc1edcc673416bf4231898"
        );
        // FULL hash = keccak256(abi.encode(DOMAIN, proofSystemId, programId, bytes publicValues)):
        // Solidity's abi.encode of a parameter LIST (abi_encode_params), not a wrapped tuple.
        let ejh = keccak256(
            (domain, sp1_plonk_v1, vkey, Bytes::from(journal.clone())).abi_encode_params(),
        );
        assert_eq!(
            format!("{ejh:x}"),
            "e677a15afce77fc76392d113eec364ff86ff836617a5c6da8f79aec1163bd6b5",
            "FULL expectedJournalHash (cast-derived)"
        );
        let mut nonce_marker = [0u8; 32];
        nonce_marker[..4].copy_from_slice(&[0xff, 0xff, 0xff, 0xfe]);
        let d = JobDescriptor {
            programId: vkey,
            proofSystemId: sp1_plonk_v1,
            callbackContract: Address::ZERO,
            assignedProver: Address::ZERO,
            tag: B256::ZERO,
            inputData: Bytes::from(journal),
            callbackExtraData: Bytes::new(),
            extraVerifierData: Bytes::new(),
            expectedJournalHash: ejh,
            journalFields: B256::from(nonce_marker),
        };
        let h = compute_descriptor_hash(&d);
        assert_eq!(
            format!("{h:x}"),
            "fac3c0e8c040b047fb89ef5ac44c4a760a3a5806f8150e46b08f74f74b160fd0",
            "descriptorHash pinned by the contract test suite"
        );
        // jobId = keccak256(abi.encode(chainid, router, uint48 jobIndex, descriptorHash)).
        let router: Address = "0xC353289ef20D8846Fd7cf3c50111a16f06C3CbC7"
            .parse()
            .unwrap();
        let job_id = keccak256(
            (
                alloy::primitives::U256::from(743111u64),
                router,
                alloy::primitives::aliases::U48::from(0u64),
                h,
            )
                .abi_encode(),
        );
        assert_eq!(
            format!("{job_id:x}"),
            "d7410d92ac26dbf8270be9f4d856510a7ca693de9cb94fec10fa6ccffa101ca8",
            "jobId pinned by the contract test suite"
        );
    }
}
