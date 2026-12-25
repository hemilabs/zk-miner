//! The Keccak STARK stage's session uploader (plan risc0-full §5, §7.4, App. E.2, E.3).
//!
//! A Keccak identity seal reaches the chain as the Facts registry's session: `openSession(fixed)`
//! (14,384 bytes; `sessionId = keccak256(fixed)`), then `verifyQueries(sessionId, mask, data)` per
//! chunk of query openings. Once all 17 queries are verified Facts writes `verifiedAt[claim]`, and a
//! fulfil on either Keccak STARK id may then cite the fact. Here:
//!
//! - *Uploader keys* ([`UploaderPool`]): N keys derived from the staked key (App. E.2:
//!   `keccak256("hemiprove-uploader-v1" ‖ operator_sk ‖ BE32(i))`), one in-flight session each,
//!   funded by the staked key between a floor and a top-up level; never the staked key, so a slow
//!   chunk never holds a fulfil or a release behind its nonce.
//! - *Chunk plan:* the codec's (for an unbound job two 8-query chunks then the withheld 1-query
//!   chunk, which is in no RPC request, simulation included, before its own broadcast and goes only
//!   once every other chunk is mined; for a bound job 9 + 8), re-split to at most 4, 3 or 2 queries
//!   per chunk as the live DA cap requires ([`Session::rechunk`]).
//! - *Sends:* type-2 transactions with explicit nonces and gas limits (2 × the measured gas, never
//!   `eth_estimateGas`), on the tip ladder of [`rules`]; each signed transaction is recorded
//!   (fsync) before its broadcast ([`record`]), and a restart settles every recorded nonce before
//!   its key sends anything new ([`UploaderPool::recover`]).
//! - *Checks:* `openSession` and each non-withheld chunk are simulated (`eth_call` from the
//!   uploader) before their first send; a session already open, a chunk whose queries are already
//!   verified and a claim already verified are skipped. A revert is re-run by `eth_call` at 16M gas
//!   at the pinned block: a success there is a gas event (sent again with 1.25 × the gas),
//!   `UnknownSession` re-opens the session, anything else is a verifier disagreement (paged).
//! - *Deadline exit:* a transaction goes only while it, the rest of the session and the fulfil fit
//!   before the exit point; otherwise the upload stops with [`UploadStop::DeadlineExit`] and the
//!   caller releases the lock.
//! - *Fact:* read at a block at least the last receipt's (`verifiedAt != 0`) before returning.
//!
//! Not here: origin timing (the plan gates it on a later measurement), the fee rule's cap at the
//! job's reachable payout (the ladder is capped at the staked key's fee ceiling instead), the DA
//! split of the opening (`storePiece`/`finalizeOpen`, not in the deployed registry), and the staked
//! key sending the final chunk (it goes from the session's uploader key, the plan's own rule for a
//! staked key that cannot send it, displaced by a self-transfer at the deadline exit).

pub mod pool;
pub mod record;
pub mod rules;
pub mod top_ups;

pub use pool::{
    lock_view, read_lock_view, router_lock_probe, Funding, HeldLocks, LockProbe, LockView,
    UploadPolicy, UploadStop, UploaderPool,
};

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use alloy::primitives::{keccak256, Address, B256};
use alloy::providers::Provider;
use alloy::signers::local::PrivateKeySigner;
use alloy::sol_types::{SolError, SolInterface};
use anyhow::{Context, Result};

use crate::client::ChainClient;

alloy::sol! {
    /// The Facts registry (`RiscZeroStarkFacts`, risc0-full §4.3, §5): the views and calls the
    /// uploader uses, and its errors.
    #[sol(rpc)]
    #[derive(Debug)]
    interface IRiscZeroStarkFacts {
        error NotTopLevel();
        error Format();
        error Statement();
        error HalfWord();
        error PowError(uint256 site);
        error ConstraintCheck();
        error UnknownSession();
        error BadMask();
        error BadQuery(uint256 slot);
        error HelperCodeHash();
        error BlobDeployFailed();
        error CodeTableRoot();
        error HelperCallFailed();
        error PieceMissing();
        function TABLE_DIR() external view returns (address);
        function session(bytes32 sessionId) external view returns (address blob, uint256 doneMask, bytes32 claimDigest);
        function verifiedAt(bytes32 claimDigest) external view returns (uint256);
        function openSession(bytes calldata fp) external;
        function verifyQueries(bytes32 sessionId, uint64 queryMask, bytes calldata data) external;
    }

    /// The Keccak STARK adapters (hemiprove-contracts `RiscZeroKeccakStarkAdapter`,
    /// `RiscZeroGroth16KeccakStarkAdapter`): the views zk-miner checks.
    #[sol(rpc)]
    #[derive(Debug)]
    interface IKeccakStarkAdapter {
        function facts() external view returns (address);
        function nativeVerifier() external view returns (address);
        function SELECTOR() external view returns (bytes4);
        function claimDigest(bytes32 imageId, bytes journal) external pure returns (bytes32);
    }
}

/// Bytes of a session's fixed part (`openSession`'s argument).
pub const FIXED_LEN: usize = 14_384;
/// Queries of a Keccak identity seal; a session's `doneMask` is complete at `2^17 - 1`.
pub const QUERIES: u32 = 17;
pub const ALL_QUERIES: u64 = (1 << QUERIES) - 1;
/// The most gas any session transaction is given (App. E.2's cap).
pub const MAX_TX_GAS: u64 = 16_000_000;

/// `openSession`'s gas limit: 2 × its measured 2.95M (on 743111).
pub const OPEN_SESSION_GAS: u64 = 6_000_000;

/// A `verifyQueries` chunk's gas limit for `queries` queries: 2 × (200k + 170k per query) (measured
/// 1.49–1.56M for 8, 0.33M for 1), at least 21,000 + 40 per byte (EIP-7623's floor),
/// at most [`MAX_TX_GAS`].
pub fn chunk_gas_limit(queries: u32, data_len: usize) -> u64 {
    let modelled = 2 * (200_000 + 170_000 * u64::from(queries));
    let floor = 21_000 + 40 * (data_len as u64 + 200);
    modelled.max(floor).min(MAX_TX_GAS)
}

/// The uploader key `index` of the staked key `operator` (App. E.2):
/// `keccak256("hemiprove-uploader-v1" ‖ operator_sk ‖ BE32(index))`. Held by the host only.
pub fn derive_uploader(operator: &PrivateKeySigner, index: u32) -> Result<PrivateKeySigner> {
    let mut pre = b"hemiprove-uploader-v1".to_vec();
    pre.extend_from_slice(&operator.to_bytes()[..]);
    pre.extend_from_slice(&index.to_be_bytes());
    let sk = keccak256(&pre);
    PrivateKeySigner::from_bytes(&sk).context("derived uploader key")
}

/// Encodes one chunk's data for a set of queries (the codec's `encode_chunk` over the session's
/// seal), so the uploader can re-split the queries left as the DA cap requires.
#[derive(Clone)]
pub struct Rechunk(pub ChunkEncoder);

/// Encodes the data of a chunk of the given queries.
pub type ChunkEncoder = Arc<dyn Fn(&[usize]) -> Result<Vec<u8>> + Send + Sync>;

impl std::fmt::Debug for Rechunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Rechunk(..)")
    }
}

/// A session to upload: the codec's encoding of one host-verified seal.
#[derive(Debug, Clone)]
pub struct Session {
    pub job_id: B256,
    pub facts: Address,
    /// The claim digest the fact is written for (`ReceiptClaim::ok(imageId, sha256(journal))`).
    pub claim: B256,
    /// `openSession`'s 14,384 bytes.
    pub fixed: Vec<u8>,
    /// `(queryMask, data)` per chunk of the codec's plan, in send order.
    pub chunks: Vec<(u64, Vec<u8>)>,
    /// Whether the last chunk is the withheld one (an unbound job): it is never simulated and goes
    /// only after every other chunk is mined, alone.
    pub withheld_last: bool,
    /// The 17 queries' positions (chunks are re-split in position order, as the codec plans them).
    pub positions: [u32; QUERIES as usize],
    /// Re-encodes chunks of any query set; without it only the codec's plan can go.
    pub rechunk: Option<Rechunk>,
}

impl Session {
    pub fn session_id(&self) -> B256 {
        keccak256(&self.fixed)
    }
}

/// One mined session transaction.
#[derive(Debug, Clone)]
pub struct SentTx {
    pub what: String,
    pub hash: B256,
    /// The uploader key that sent it.
    pub from: Address,
    pub nonce: u64,
    pub block: u64,
    pub gas_used: u64,
    pub gas_limit: u64,
    /// Signed bytes.
    pub bytes: usize,
    /// From the first broadcast to the receipt, as the host counted it (a sleep or an outage in
    /// between included): for the log. The uploader's latency figures count blocks instead.
    pub secs: f64,
    /// Replacements at its nonce and broadcasts of the same bytes.
    pub bumps: u32,
    pub resends: u32,
}

/// What an upload did.
#[derive(Debug, Clone, Default)]
pub struct Uploaded {
    pub session_id: B256,
    pub txs: Vec<SentTx>,
    /// The fact's block (`verifiedAt(claim)`).
    pub fact_block: u64,
    /// The fact existed before anything was sent.
    pub already_verified: bool,
}

/// A revert Facts names, read from `data`.
pub fn facts_revert_name(data: &[u8]) -> String {
    match IRiscZeroStarkFacts::IRiscZeroStarkFactsErrors::abi_decode(data) {
        Ok(e) => format!("{e:?}"),
        Err(_) => crate::revert::decode(data).name(),
    }
}

pub(crate) fn is_unknown_session(data: &[u8]) -> bool {
    data.len() >= 4 && data[..4] == IRiscZeroStarkFacts::UnknownSession::SELECTOR
}

/// `verifiedAt(claim)` at `block` (or the latest).
pub async fn verified_at(
    client: &ChainClient,
    facts: Address,
    claim: B256,
    block: Option<u64>,
) -> Result<u64> {
    let f = IRiscZeroStarkFacts::new(facts, &*client.provider);
    let call = f.verifiedAt(claim);
    let v = match block {
        Some(b) => call.block(b.into()).call().await,
        None => call.call().await,
    }
    .context("Facts.verifiedAt")?;
    Ok(u64::try_from(v).unwrap_or(u64::MAX))
}

/// `session(sessionId)`: its blob (zero when not open) and verified-query mask, at `block`.
pub async fn session_state(
    client: &ChainClient,
    facts: Address,
    sid: B256,
    block: Option<u64>,
) -> Result<(Address, u64)> {
    let f = IRiscZeroStarkFacts::new(facts, &*client.provider);
    let call = f.session(sid);
    let r = match block {
        Some(b) => call.block(b.into()).call().await,
        None => call.call().await,
    }
    .context("Facts.session")?;
    Ok((r.blob, u64::try_from(r.doneMask).unwrap_or(u64::MAX)))
}

pub(crate) fn short(id: B256) -> String {
    let h = format!("{id:x}");
    format!("0x{}", &h[..8])
}

/// Write `body` to `path` and fsync it, replacing it whole with a durable rename
/// ([`zkminer_config::replace::replace_file`]: the directory flushed on Unix, a write-through move
/// on Windows, where a directory cannot be flushed; a scanner holding a file there waited out).
/// A crash between the write and the rename leaves the whole file as `<name>.tmp`, which
/// [`record::scan`] reads.
pub fn write_synced(path: &Path, body: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    zkminer_config::replace::replace_file(path, &tmp, |tmp| {
        let mut f = std::fs::File::create(tmp)?;
        f.write_all(body)?;
        f.sync_all()
    })
    .map_err(|e| {
        e.context(
            || format!("create {}", tmp.display()),
            || format!("rename to {}", path.display()),
        )
    })
}

/// The Facts registry's level-16 code table (65,536 digests, 2 MiB), read from the chain:
/// `TABLE_DIR()`, then its 128 table contracts (each `0x00 ‖ 512 digests`). Cached at `cache`;
/// the caller verifies the table hashes to the stage's control ID before trusting either.
pub async fn read_code_table(
    client: &ChainClient,
    facts: Address,
    cache: Option<&Path>,
) -> Result<Vec<u8>> {
    const TABLES: usize = 128;
    const TABLE_BYTES: usize = 16_384;
    if let Some(c) = cache {
        if let Ok(b) = std::fs::read(c) {
            if b.len() == TABLES * TABLE_BYTES {
                return Ok(b);
            }
        }
    }
    let dir = IRiscZeroStarkFacts::new(facts, &*client.provider)
        .TABLE_DIR()
        .call()
        .await
        .context("Facts.TABLE_DIR")?;
    let dcode = client
        .provider
        .get_code_at(dir)
        .await
        .context("the table directory's code")?;
    anyhow::ensure!(
        dcode.len() > TABLES * 32,
        "the table directory {dir} holds {} bytes",
        dcode.len()
    );
    let mut table = Vec::with_capacity(TABLES * TABLE_BYTES);
    for c in 0..TABLES {
        let word = &dcode[1 + 32 * c..1 + 32 * c + 32];
        let addr = Address::from_slice(&word[12..]);
        let mut tries = 0;
        let code = loop {
            match client.provider.get_code_at(addr).await {
                Ok(code) => break code,
                Err(e) if tries < 5 => {
                    tries += 1;
                    tracing::warn!("reading code table contract {c} ({addr}): {e}; retrying");
                    tokio::time::sleep(Duration::from_secs(2 * tries)).await;
                }
                Err(e) => return Err(e).context(format!("code table contract {c} ({addr})")),
            }
        };
        anyhow::ensure!(
            code.len() == TABLE_BYTES + 1 && code[0] == 0,
            "code table contract {c} ({addr}) holds {} bytes",
            code.len()
        );
        table.extend_from_slice(&code[1..]);
    }
    if let Some(c) = cache {
        if let Some(parent) = c.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Err(e) = write_synced(c, &table) {
            tracing::warn!("caching the code table at {}: {e:#}", c.display());
        }
    }
    Ok(table)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::U256;

    #[test]
    fn the_uploader_key_is_derived_and_differs_by_index() {
        let op = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x11)).unwrap();
        let a = derive_uploader(&op, 0).unwrap();
        let b = derive_uploader(&op, 1).unwrap();
        assert_ne!(a.address(), b.address());
        assert_ne!(a.address(), op.address());
        assert_eq!(a.address(), derive_uploader(&op, 0).unwrap().address());
        // The rule, recomputed.
        let mut pre = b"hemiprove-uploader-v1".to_vec();
        pre.extend_from_slice(&[0x11; 32]);
        pre.extend_from_slice(&0u32.to_be_bytes());
        let want = PrivateKeySigner::from_bytes(&keccak256(&pre)).unwrap();
        assert_eq!(a.address(), want.address());
    }

    #[test]
    fn chunk_gas_limits_are_twice_the_measured_gas_and_capped() {
        // Measured on 743111: 1q 0.33M, 8q 1.49–1.56M.
        assert!(chunk_gas_limit(1, 4_100) >= 2 * 327_462);
        assert!(chunk_gas_limit(8, 31_000) >= 2 * 1_556_247);
        assert!(chunk_gas_limit(9, 35_000) >= 3_000_000);
        assert_eq!(chunk_gas_limit(17, 10_000_000), MAX_TX_GAS);
        // EIP-7623's floor for a long chunk.
        assert!(chunk_gas_limit(1, 100_000) >= 21_000 + 40 * 100_000);
        const _: () = assert!(OPEN_SESSION_GAS >= 2 * 2_945_234);
    }

    /// A hold stops session transactions; a resume grace after a lift does not, and its tail
    /// moves the cutoff (job-local time stands still for it).
    #[test]
    fn a_resume_grace_moves_the_cutoff_and_only_a_hold_stops_sends() {
        use crate::jobs::{GovernanceHold, JobClockState};
        let grace = crate::auction::PROVER_GRACE_SECS;
        let running = JobClockState {
            hold: None,
            tail: 0,
        };
        let v = lock_view(true, 10_000, running, 7);
        assert!(!v.clock_stopped);
        assert_eq!((v.cutoff, v.block, v.ours), (10_000 + grace, 7, true));
        let tail = JobClockState {
            hold: None,
            tail: 600,
        };
        let v = lock_view(true, 10_000, tail, 7);
        assert!(!v.clock_stopped, "a resume grace is not a stop");
        assert_eq!(v.cutoff, 10_600 + grace);
        for hold in [GovernanceHold::Paused, GovernanceHold::AdapterDisabled] {
            let held = JobClockState {
                hold: Some(hold),
                tail: 0,
            };
            assert!(lock_view(true, 10_000, held, 7).clock_stopped);
        }
        assert_eq!(lock_view(false, 0, tail, 7).cutoff, 0, "not locked");
    }

    #[test]
    fn facts_reverts_are_named() {
        let d = IRiscZeroStarkFacts::BadQuery {
            slot: U256::from(16),
        }
        .abi_encode();
        assert!(
            facts_revert_name(&d).contains("BadQuery"),
            "{}",
            facts_revert_name(&d)
        );
        let u = IRiscZeroStarkFacts::UnknownSession {}.abi_encode();
        assert!(is_unknown_session(&u));
        assert!(!is_unknown_session(&d));
    }
}
