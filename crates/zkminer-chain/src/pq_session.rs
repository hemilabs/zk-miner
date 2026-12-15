//! The Keccak STARK stage's session uploader (plan risc0-full §5, §7.4, App. E.2), simplified for a
//! testnet.
//!
//! A Keccak identity seal reaches the chain as the Facts registry's session: `openSession(fixed)`
//! (14,384 bytes; `sessionId = keccak256(fixed)`), then `verifyQueries(sessionId, mask, data)` per
//! chunk of query openings. Once all 17 queries are verified Facts writes `verifiedAt[claim]`, and a
//! fulfil on either Keccak STARK id may then cite the fact. Here:
//!
//! - *Uploader key:* the session goes from a key derived from the staked key (App. E.2:
//!   `keccak256("hemiprove-uploader-v1" ‖ operator_sk ‖ BE32(i))`, i = 0 only), never the staked
//!   key, so a slow chunk never holds a fulfil or a release behind its nonce. The staked key tops
//!   it up ([`ensure_uploader_funded`]).
//! - *Chunk plan:* the caller's (the codec's): for an unbound job two 8-query chunks then the
//!   withheld 1-query chunk, which is in no RPC request (no simulation either) before its own
//!   broadcast, and goes only once every other chunk is mined; for a bound job 9 + 8.
//! - *Sends:* type-2 transactions with explicit nonces, explicit gas limits (2 × the measured gas,
//!   never `eth_estimateGas`) and a tip of at least [`MIN_TIP_WEI`] (0.1 gwei), max fee 2 × base fee +
//!   tip. Each signed transaction is written (fsync) under the job's directory before it is
//!   broadcast. Each is confirmed by its receipt, polled within a bounded wait; a transaction the
//!   node drops is broadcast again as it was, one stuck past [`STUCK_AFTER`] is replaced at its
//!   nonce with fees 25% higher (at most [`MAX_BUMPS`] times), and nothing waits past the caller's
//!   deadline.
//! - *Checks:* `openSession` and each non-withheld chunk are simulated (`eth_call` from the uploader)
//!   before their first send; a session already open, a chunk whose queries are already verified
//!   and a claim already verified are skipped. A mined revert is re-run by `eth_call` at 16M gas: a
//!   success there is a gas event (sent again with 1.25 × the gas), `UnknownSession` re-opens the
//!   session, anything else is a verifier disagreement (an error naming the revert).
//! - *Fact:* read at a block at least the last receipt's (`verifiedAt != 0`) before returning.
//!
//! Deferred (plan): N uploader keys, the DA throttle rules and bands, the tip ladder's five
//! triggers, origin timing, the deadline exit and release from here, restart recovery from the
//! journal, and the staked key sending the final chunk.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use alloy::consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy::eips::eip2718::Encodable2718;
use alloy::network::TxSignerSync;
use alloy::primitives::{keccak256, Address, Bytes, TxKind, B256, U256};
use alloy::providers::Provider;
use alloy::rpc::types::{TransactionReceipt, TransactionRequest};
use alloy::signers::local::PrivateKeySigner;
use alloy::sol_types::{SolCall, SolError, SolInterface};
use anyhow::{bail, Context, Result};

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
        function TABLE_DIR() external view returns (address);
        function session(bytes32 sessionId) external view returns (address blob, uint256 doneMask);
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
/// The lowest tip a session transaction is sent with: the Hemi testnet's public RPC refuses less.
pub const MIN_TIP_WEI: u128 = 100_000_000;
/// The most gas any session transaction is given (App. E.2's cap).
pub const MAX_TX_GAS: u64 = 16_000_000;
/// A pending transaction is replaced at its nonce (fees +25%) after this long without a receipt.
pub const STUCK_AFTER: Duration = Duration::from_secs(90);
/// At most this many replacements per transaction.
pub const MAX_BUMPS: u32 = 4;
/// A receipt is polled for at most this long before the transaction's state is looked at again.
const RECEIPT_WAIT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 30 });
/// Rounds in a row the chain is past a nonce with no receipt for any transaction sent at it before
/// the nonce counts as used by another transaction.
const NONCE_TAKEN_ROUNDS: u32 = 2;
/// At most this many times a transaction is signed again at a fresh nonce.
const MAX_NONCE_RETAKES: u32 = 3;

/// Each uploader's next nonce, as the uploads of this process left it.
static NEXT_NONCES: std::sync::Mutex<std::collections::BTreeMap<Address, u64>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// How one attempt at a nonce ended.
enum Attempt {
    Done((bool, SentTx)),
    /// The chain is at `mined`, past `nonce`, and no transaction this attempt sent has a receipt.
    NonceTaken {
        nonce: u64,
        mined: u64,
    },
}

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

/// A session to upload: the codec's encoding of one host-verified seal.
#[derive(Debug, Clone)]
pub struct Session {
    pub job_id: B256,
    pub facts: Address,
    /// The claim digest the fact is written for (`ReceiptClaim::ok(imageId, sha256(journal))`).
    pub claim: B256,
    /// `openSession`'s 14,384 bytes.
    pub fixed: Vec<u8>,
    /// `(queryMask, data)` per chunk, in send order.
    pub chunks: Vec<(u64, Vec<u8>)>,
    /// Whether the last chunk is the withheld one (an unbound job): it is never simulated and goes
    /// only after every other chunk is mined.
    pub withheld_last: bool,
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
    pub nonce: u64,
    pub block: u64,
    pub gas_used: u64,
    pub gas_limit: u64,
    /// Signed bytes.
    pub bytes: usize,
    /// From the first broadcast to the receipt.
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

fn is_unknown_session(data: &[u8]) -> bool {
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

/// The staked key tops the uploader up to `top_up` wei when it holds less than `min` (App. E.2's
/// `FundUploader`, simplified: a plain transfer through the staked key's nonce allocator).
/// Returns the transfer's hash if one was sent.
pub async fn ensure_uploader_funded(
    client: &ChainClient,
    uploader: Address,
    min: u128,
    top_up: u128,
) -> Result<Option<B256>> {
    let have = client
        .provider
        .get_balance(uploader)
        .await
        .context("uploader balance")?;
    if have >= U256::from(min) {
        return Ok(None);
    }
    let value = U256::from(top_up).saturating_sub(have);
    let nonce = client.reserve_nonce().await?;
    let (base_tip, base_max_fee) = client.base_fees().await;
    let tip = base_tip.max(MIN_TIP_WEI);
    let max_fee = base_max_fee.max(tip.saturating_mul(2));
    let tx = TransactionRequest::default()
        .to(uploader)
        .value(value)
        .nonce(nonce)
        .gas_limit(21_000)
        .max_priority_fee_per_gas(tip)
        .max_fee_per_gas(max_fee);
    let sent = {
        let _guard = client.tx_lock.lock().await;
        client.provider.send_transaction(tx).await
    };
    let pending = match sent {
        Ok(p) => p,
        Err(e) => {
            client.abort_nonce(nonce);
            bail!("funding the uploader {uploader}: the send was refused: {e:#}");
        }
    };
    let hash = *pending.tx_hash();
    client.note_broadcast_fee(nonce, tip, max_fee, base_max_fee);
    tracing::info!(
        "Keccak STARK: topping up the session uploader {uploader} with {value} wei ({hash})"
    );
    match crate::tx::await_receipt(&*client.provider, hash, Duration::from_secs(180)).await {
        Some(r) if r.status() => {
            client.commit_nonce(nonce);
            Ok(Some(hash))
        }
        Some(_) => {
            client.commit_nonce(nonce);
            bail!("funding the uploader {uploader}: the transfer {hash} reverted")
        }
        None => {
            client.settle_nonce(nonce, None).await;
            bail!("funding the uploader {uploader}: no receipt for {hash} in 180 s")
        }
    }
}

/// The session uploader: one key, its nonces, the job's journal directory.
pub struct Uploader<'a> {
    client: &'a ChainClient,
    signer: PrivateKeySigner,
    /// The next nonce this uploader sends at; read from the chain's pending count at first use.
    nonce: Option<u64>,
    /// Where each signed transaction is written before its broadcast (crash evidence).
    journal: Option<PathBuf>,
    tip: u128,
}

impl<'a> Uploader<'a> {
    pub fn new(
        client: &'a ChainClient,
        signer: PrivateKeySigner,
        journal: Option<PathBuf>,
        tip: u128,
    ) -> Self {
        Self {
            client,
            signer,
            nonce: None,
            journal,
            tip: tip.max(MIN_TIP_WEI),
        }
    }

    pub fn address(&self) -> Address {
        self.signer.address()
    }

    /// Upload `s` until Facts holds its fact, or `deadline`. See the module docs.
    pub async fn upload(&mut self, s: &Session, deadline: Instant) -> Result<Uploaded> {
        anyhow::ensure!(
            s.fixed.len() == FIXED_LEN,
            "fixed part of {} bytes",
            s.fixed.len()
        );
        let sid = s.session_id();
        let mut out = Uploaded {
            session_id: sid,
            ..Default::default()
        };
        let before = verified_at(self.client, s.facts, s.claim, None).await?;
        if before != 0 {
            out.already_verified = true;
            out.fact_block = before;
            return Ok(out);
        }
        let (blob, mut done) = session_state(self.client, s.facts, sid, None).await?;
        let mut last_block: Option<u64> = None;
        if blob == Address::ZERO {
            self.open(s, &mut out, deadline).await?;
            last_block = out.txs.last().map(|t| t.block);
            done = session_state(self.client, s.facts, sid, last_block)
                .await?
                .1;
        }
        let n = s.chunks.len();
        for (i, (mask, data)) in s.chunks.iter().enumerate() {
            let withheld = s.withheld_last && i + 1 == n;
            if mask & !done == 0 {
                tracing::info!(
                    "{}: Keccak STARK chunk {i} (mask {mask:#07x}) already verified",
                    short(s.job_id)
                );
                continue;
            }
            let call = IRiscZeroStarkFacts::verifyQueriesCall {
                sessionId: sid,
                queryMask: *mask,
                data: Bytes::from(data.clone()),
            }
            .abi_encode();
            let queries = mask.count_ones();
            let what = if withheld {
                format!("final chunk ({queries} query, withheld until now)")
            } else {
                format!("chunk {i} ({queries} queries)")
            };
            let mut gas = chunk_gas_limit(queries, call.len());
            let mut reopened = false;
            loop {
                if !withheld {
                    // Never for the withheld chunk: an `eth_call` would publish its opening.
                    self.simulate(s.facts, &call, gas, &what).await?;
                }
                let tx = self
                    .send(s.job_id, s.facts, call.clone(), gas, &what, deadline)
                    .await?;
                let (ok, block) = (tx.0, tx.1.block);
                out.txs.push(tx.1);
                last_block = Some(block);
                if ok {
                    break;
                }
                // A mined revert: re-run at 16M gas at that block's state.
                match self.rerun(s.facts, &call, block).await {
                    Ok(()) => {
                        let next = (gas + gas / 4).min(MAX_TX_GAS);
                        if next == gas {
                            bail!(
                                "{what} reverted at the gas cap; it succeeds only in a simulation"
                            );
                        }
                        tracing::warn!(
                            "{}: {what} ran out of gas at {gas}; sending again with {next}",
                            short(s.job_id)
                        );
                        gas = next;
                    }
                    Err(data) if is_unknown_session(&data) && !reopened => {
                        tracing::warn!(
                            "{}: {what} reverted UnknownSession: opening the session again",
                            short(s.job_id)
                        );
                        reopened = true;
                        self.open(s, &mut out, deadline).await?;
                    }
                    Err(data) => bail!(
                        "verifier disagreement: Facts rejected {what} of a host-verified seal \
                         with {} (session {sid})",
                        facts_revert_name(&data)
                    ),
                }
            }
            done = session_state(self.client, s.facts, sid, last_block)
                .await?
                .1;
        }
        anyhow::ensure!(
            done == ALL_QUERIES,
            "every chunk was sent but the session's mask is {done:#07x} (session {sid})"
        );
        // The fact, read at a block no older than the last receipt's (a lagging replica must not
        // read it as missing).
        let at = last_block;
        let mut fact = 0;
        for _ in 0..10 {
            match verified_at(self.client, s.facts, s.claim, at).await {
                Ok(v) if v != 0 => {
                    fact = v;
                    break;
                }
                Ok(_) => bail!(
                    "verifier disagreement: all 17 queries of session {sid} are verified but \
                     Facts holds no fact for claim {}",
                    s.claim
                ),
                Err(e) => {
                    tracing::warn!("reading the fact: {e:#}; retrying");
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
            }
        }
        anyhow::ensure!(
            fact != 0,
            "the fact for claim {} could not be read",
            s.claim
        );
        out.fact_block = fact;
        Ok(out)
    }

    async fn open(&mut self, s: &Session, out: &mut Uploaded, deadline: Instant) -> Result<()> {
        let call = IRiscZeroStarkFacts::openSessionCall {
            fp: Bytes::from(s.fixed.clone()),
        }
        .abi_encode();
        let mut gas = OPEN_SESSION_GAS;
        loop {
            self.simulate(s.facts, &call, gas, "openSession").await?;
            let (ok, tx) = self
                .send(
                    s.job_id,
                    s.facts,
                    call.clone(),
                    gas,
                    "openSession",
                    deadline,
                )
                .await?;
            let block = tx.block;
            out.txs.push(tx);
            if ok {
                return Ok(());
            }
            match self.rerun(s.facts, &call, block).await {
                Ok(()) if gas < MAX_TX_GAS => gas = (gas + gas / 4).min(MAX_TX_GAS),
                Ok(()) => bail!("openSession reverted at the gas cap"),
                Err(data) => bail!(
                    "verifier disagreement: Facts rejected openSession of a host-verified seal \
                     with {}",
                    facts_revert_name(&data)
                ),
            }
        }
    }

    /// `eth_call` of `data` to Facts from the uploader with `gas`: an error naming the revert.
    async fn simulate(&self, facts: Address, data: &[u8], gas: u64, what: &str) -> Result<()> {
        let tx = TransactionRequest::default()
            .from(self.address())
            .to(facts)
            .input(Bytes::from(data.to_vec()).into())
            .gas_limit(gas);
        match self.client.provider.call(tx).await {
            Ok(_) => Ok(()),
            Err(e) => match e.as_error_resp().and_then(|r| r.as_revert_data()) {
                Some(rd) => bail!(
                    "verifier disagreement: the simulation of {what} reverts with {}",
                    facts_revert_name(&rd)
                ),
                None => {
                    // An RPC failure says nothing about the seal: the send's receipt decides.
                    tracing::warn!(
                        "simulating {what} failed without a revert ({e}); sending anyway"
                    );
                    Ok(())
                }
            },
        }
    }

    /// Re-run a mined revert by `eth_call` at 16M gas at `block`: `Ok` if it succeeds there (a
    /// gas event), else the revert data.
    async fn rerun(
        &self,
        facts: Address,
        data: &[u8],
        block: u64,
    ) -> std::result::Result<(), Vec<u8>> {
        let tx = TransactionRequest::default()
            .from(self.address())
            .to(facts)
            .input(Bytes::from(data.to_vec()).into())
            .gas_limit(MAX_TX_GAS);
        // At the revert's parent state, as the transaction ran; a node that cannot serve it is
        // asked at its own block.
        for at in [block.saturating_sub(1), block] {
            match self.client.provider.call(tx.clone()).block(at.into()).await {
                Ok(_) => return Ok(()),
                Err(e) => {
                    if let Some(rd) = e.as_error_resp().and_then(|r| r.as_revert_data()) {
                        return Err(rd.to_vec());
                    }
                }
            }
        }
        Err(Vec::new())
    }

    /// The next nonce: this upload's, or at its first send the later of the chain's pending count
    /// and the next one an earlier upload of this process left (a pending count read from a replica
    /// behind the chain can be lower than a nonce the last session just used).
    async fn next_nonce(&mut self) -> Result<u64> {
        if let Some(n) = self.nonce {
            return Ok(n);
        }
        let pending = self
            .client
            .provider
            .get_transaction_count(self.address())
            .pending()
            .await
            .context("uploader nonce")?;
        let known = NEXT_NONCES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&self.address())
            .copied()
            .unwrap_or(0);
        let n = pending.max(known);
        self.nonce = Some(n);
        Ok(n)
    }

    /// The uploader's next nonce, for this upload and the next of this process.
    fn set_next_nonce(&mut self, n: u64) {
        self.nonce = Some(n);
        // Both callers move it forward: past a mined transaction of ours, or to the chain's count
        // past a nonce another transaction took.
        NEXT_NONCES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(self.address(), n);
    }

    async fn fees(&self) -> Result<(u128, u128)> {
        let block = self
            .client
            .provider
            .get_block_by_number(alloy::eips::BlockNumberOrTag::Latest)
            .await
            .context("latest header")?
            .context("no latest header")?;
        let base = u128::from(block.header.base_fee_per_gas.unwrap_or(1_000_000_000));
        let tip = self.tip;
        Ok((tip, base.saturating_mul(2).saturating_add(tip)))
    }

    fn sign(&self, tx: TxEip1559) -> Result<(B256, Vec<u8>)> {
        let mut tx = tx;
        let sig = self
            .signer
            .sign_transaction_sync(&mut tx)
            .context("signing")?;
        let env = TxEnvelope::from(tx.into_signed(sig));
        Ok((*env.tx_hash(), env.encoded_2718()))
    }

    fn journal_write(&self, job: B256, nonce: u64, what: &str, raw: &[u8]) -> Result<()> {
        let Some(dir) = &self.journal else {
            return Ok(());
        };
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        let path = dir.join(format!("{job:x}-tx-{nonce}.hex"));
        let body = format!("{what}\n0x{}\n", alloy::hex::encode(raw));
        write_synced(&path, body.as_bytes())
    }

    /// Send `data` to `to` at the uploader's next nonce until a receipt: `(status, tx)`. If that
    /// nonce turns out to be used by a transaction this one never sent (the nonce was read from a
    /// replica behind the chain), it is signed again at the chain's next nonce, up to
    /// [`MAX_NONCE_RETAKES`] times.
    async fn send(
        &mut self,
        job: B256,
        to: Address,
        data: Vec<u8>,
        gas: u64,
        what: &str,
        deadline: Instant,
    ) -> Result<(bool, SentTx)> {
        let mut retakes = 0;
        loop {
            match self
                .send_at_next_nonce(job, to, data.clone(), gas, what, deadline)
                .await?
            {
                Attempt::Done(done) => return Ok(done),
                Attempt::NonceTaken { nonce, mined } => {
                    retakes += 1;
                    if retakes > MAX_NONCE_RETAKES {
                        bail!(
                            "{what}: nonce {nonce} was used by another transaction {retakes} times                              running"
                        );
                    }
                    tracing::warn!(
                        "{}: Keccak STARK {what}: nonce {nonce} is used (the chain is at {mined}) by                          no transaction this upload sent: the nonce was read behind the chain;                          signing it again at {mined}",
                        short(job)
                    );
                    self.set_next_nonce(mined);
                }
            }
        }
    }

    /// One attempt of [`Self::send`], at the uploader's next nonce.
    async fn send_at_next_nonce(
        &mut self,
        job: B256,
        to: Address,
        data: Vec<u8>,
        gas: u64,
        what: &str,
        deadline: Instant,
    ) -> Result<Attempt> {
        let nonce = self.next_nonce().await?;
        let chain_id = self.client.chain_id;
        let (mut tip, mut max_fee) = self.fees().await?;
        let build = |tip: u128, max_fee: u128| TxEip1559 {
            chain_id,
            nonce,
            gas_limit: gas,
            max_fee_per_gas: max_fee,
            max_priority_fee_per_gas: tip,
            to: TxKind::Call(to),
            value: U256::ZERO,
            access_list: Default::default(),
            input: Bytes::from(data.clone()),
        };
        let (mut hash, mut raw) = self.sign(build(tip, max_fee))?;
        self.journal_write(job, nonce, what, &raw)?;
        let first = Instant::now();
        let mut hashes = vec![hash];
        let mut bumps = 0u32;
        let mut resends = 0u32;
        self.broadcast(&raw, what).await?;
        tracing::info!(
            "{}: Keccak STARK {what}: sent {hash} at nonce {nonce} ({} bytes, gas {gas}, tip {tip} \
             wei, max fee {max_fee} wei) from the uploader {}",
            short(job),
            raw.len(),
            self.address()
        );
        // Since the first send at this nonce or its last replacement: a resend of the same bytes does
        // not restart it, or a node whose pending count never shows our pooled transaction would
        // put the replacement off forever.
        let mut last_action = Instant::now();
        // Rounds in a row the chain was past this nonce without a receipt for any of our hashes.
        let mut used_elsewhere = 0u32;
        loop {
            if Instant::now() >= deadline {
                bail!("{what}: no receipt for nonce {nonce} before the session's deadline");
            }
            let wait = RECEIPT_WAIT.min(deadline.saturating_duration_since(Instant::now()));
            // The receipt of any transaction sent at this nonce.
            let mut found: Option<TransactionReceipt> = None;
            if let Some(r) = crate::tx::await_receipt(&*self.client.provider, hash, wait).await {
                found = Some(r);
            } else {
                for h in &hashes {
                    if let Ok(Some(r)) = self.client.provider.get_transaction_receipt(*h).await {
                        found = Some(r);
                        break;
                    }
                }
            }
            if let Some(r) = found {
                self.set_next_nonce(nonce + 1);
                let tx = SentTx {
                    what: what.to_string(),
                    hash: r.transaction_hash,
                    nonce,
                    block: r.block_number.unwrap_or_default(),
                    gas_used: r.gas_used,
                    gas_limit: gas,
                    bytes: raw.len(),
                    secs: first.elapsed().as_secs_f64(),
                    bumps,
                    resends,
                };
                tracing::info!(
                    "{}: Keccak STARK {what}: {} in block {} ({} gas, {:.1}s)",
                    short(job),
                    if r.status() { "mined" } else { "REVERTED" },
                    tx.block,
                    tx.gas_used,
                    tx.secs
                );
                return Ok(Attempt::Done((r.status(), tx)));
            }
            // No receipt yet: is the nonce used (by a transaction of ours whose receipt the node
            // shows shortly), still pending, or dropped?
            let mined = self
                .client
                .provider
                .get_transaction_count(self.address())
                .latest()
                .await
                .unwrap_or(0);
            if mined > nonce {
                // Ours, with a receipt the node shows shortly, or another transaction's (our nonce
                // was read from a replica behind the chain): after a second round with no receipt
                // for any hash of ours, the latter.
                used_elsewhere += 1;
                if used_elsewhere >= NONCE_TAKEN_ROUNDS {
                    return Ok(Attempt::NonceTaken { nonce, mined });
                }
                continue;
            }
            used_elsewhere = 0;
            let pending = self
                .client
                .provider
                .get_transaction_count(self.address())
                .pending()
                .await
                .unwrap_or(u64::MAX);
            if pending <= nonce {
                // Dropped from the pool: the same bytes again.
                resends += 1;
                tracing::warn!(
                    "{}: Keccak STARK {what}: the node no longer holds nonce {nonce}; sending it again",
                    short(job)
                );
                self.broadcast(&raw, what).await?;
                continue;
            }
            if last_action.elapsed() >= STUCK_AFTER && bumps < MAX_BUMPS {
                let (_, fresh_max) = self.fees().await?;
                tip += tip / 4;
                max_fee = (max_fee + max_fee / 4).max(fresh_max + tip);
                bumps += 1;
                let (h, r) = self.sign(build(tip, max_fee))?;
                self.journal_write(job, nonce, what, &r)?;
                tracing::warn!(
                    "{}: Keccak STARK {what}: nonce {nonce} pending for {:.0}s; replacing it with \
                     fees 25% higher ({h}, tip {tip} wei)",
                    short(job),
                    last_action.elapsed().as_secs_f64()
                );
                self.broadcast(&r, what).await?;
                hash = h;
                raw = r;
                hashes.push(h);
                last_action = Instant::now();
            }
        }
    }

    /// `eth_sendRawTransaction`, retried on transport errors; "already known" is success.
    async fn broadcast(&self, raw: &[u8], what: &str) -> Result<()> {
        let mut tries = 0;
        loop {
            match self.client.provider.send_raw_transaction(raw).await {
                Ok(_) => return Ok(()),
                Err(e) => {
                    let text = e.to_string().to_ascii_lowercase();
                    if text.contains("already known") || text.contains("known transaction") {
                        return Ok(());
                    }
                    if text.contains("nonce too low") {
                        // Mined meanwhile (ours) or used by another sender: the receipt loop tells.
                        return Ok(());
                    }
                    if text.contains("insufficient funds") {
                        bail!(
                            "{what}: the uploader {} cannot pay for it: {e}",
                            self.address()
                        );
                    }
                    tries += 1;
                    if tries >= 5 {
                        bail!("{what}: the node refused the transaction: {e}");
                    }
                    tracing::warn!("{what}: sending failed ({e}); retrying");
                    tokio::time::sleep(Duration::from_secs(2 * tries)).await;
                }
            }
        }
    }
}

fn short(id: B256) -> String {
    let h = format!("{id:x}");
    format!("0x{}", &h[..8])
}

/// Write `body` to `path` and fsync it (and its directory).
pub fn write_synced(path: &Path, body: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    {
        let mut f =
            std::fs::File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(body)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("rename to {}", path.display()))?;
    if let Some(dir) = path.parent() {
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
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

    /// A replica behind the chain answers the uploader's pending count one nonce low, and the
    /// nonce it names is already used by another transaction: the send is refused "nonce too low"
    /// and nothing it sent ever has a receipt. The upload must sign again at the chain's next nonce,
    /// not wait for a receipt that cannot come until its session's deadline.
    mod stale_nonce {
        use super::*;
        use alloy::consensus::Transaction as _;
        use alloy::eips::Decodable2718 as _;
        use serde_json::{json, Value};
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        const CHAIN_ID: u64 = 743111;
        /// The chain's count for the uploader: nonce `USED` is taken by a transaction it never sent.
        const USED: u64 = 6;

        struct Stub {
            /// The hash of the transaction the stub mined (sent at nonce USED + 1), 0 until then.
            mined_hash: std::sync::Mutex<Option<B256>>,
            sends_at_used: AtomicU64,
        }

        fn reply(id: &Value, result: Value) -> Value {
            json!({ "jsonrpc": "2.0", "id": id, "result": result })
        }
        fn error(id: &Value, message: &str) -> Value {
            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": message } })
        }
        fn hex(v: u64) -> Value {
            json!(format!("0x{v:x}"))
        }
        fn zeros(n: usize) -> Value {
            json!(format!("0x{}", "00".repeat(n)))
        }

        fn handle(req: &Value, stub: &Stub) -> Value {
            let id = &req["id"];
            let params = &req["params"];
            let mined = stub.mined_hash.lock().unwrap().is_some();
            match req["method"].as_str().unwrap_or_default() {
                "eth_chainId" => reply(id, hex(CHAIN_ID)),
                "eth_blockNumber" => reply(id, hex(0x100)),
                "eth_gasPrice" | "eth_maxPriorityFeePerGas" => reply(id, json!("0x3b9aca00")),
                "eth_getBalance" => reply(id, json!("0xde0b6b3a7640000")),
                "eth_call" => error(id, "execution reverted"),
                "eth_getTransactionCount" => {
                    let latest = USED + 1 + u64::from(mined);
                    match params[1].as_str().unwrap_or("latest") {
                        // The lagging replica: one behind, and never showing what is pooled.
                        "pending" => reply(id, hex(USED)),
                        _ => reply(id, hex(latest)),
                    }
                }
                "eth_getBlockByNumber" => reply(
                    id,
                    json!({
                        "hash": zeros(32), "parentHash": zeros(32), "sha3Uncles": zeros(32),
                        "miner": zeros(20), "stateRoot": zeros(32), "transactionsRoot": zeros(32),
                        "receiptsRoot": zeros(32), "logsBloom": zeros(256), "difficulty": "0x0",
                        "number": hex(0x100), "gasLimit": hex(30_000_000), "gasUsed": "0x0",
                        "timestamp": hex(1_700_000_000), "extraData": "0x", "mixHash": zeros(32),
                        "nonce": zeros(8), "baseFeePerGas": hex(1_000_000), "transactions": [],
                        "uncles": []
                    }),
                ),
                "eth_sendRawTransaction" => {
                    let raw = params[0].as_str().unwrap_or_default();
                    let bytes = alloy::hex::decode(raw.trim_start_matches("0x")).unwrap();
                    let tx =
                        alloy::consensus::TxEnvelope::decode_2718(&mut bytes.as_slice()).unwrap();
                    if tx.nonce() <= USED {
                        stub.sends_at_used.fetch_add(1, Ordering::SeqCst);
                        return error(id, "nonce too low");
                    }
                    let hash = keccak256(&bytes);
                    *stub.mined_hash.lock().unwrap() = Some(hash);
                    reply(id, json!(format!("{hash:#x}")))
                }
                "eth_getTransactionReceipt" => {
                    let asked: B256 = params[0].as_str().unwrap_or_default().parse().unwrap();
                    match *stub.mined_hash.lock().unwrap() {
                        Some(h) if h == asked => reply(
                            id,
                            json!({
                                "transactionHash": format!("{h:#x}"), "transactionIndex": "0x0",
                                "blockHash": zeros(32), "blockNumber": hex(0x101),
                                "from": zeros(20), "to": zeros(20), "cumulativeGasUsed": hex(21_000),
                                "gasUsed": hex(21_000), "effectiveGasPrice": hex(1_000_000),
                                "contractAddress": null, "logs": [], "logsBloom": zeros(256),
                                "type": "0x2", "status": "0x1"
                            }),
                        ),
                        _ => reply(id, Value::Null),
                    }
                }
                _ => error(id, "method not served by the stub"),
            }
        }

        async fn start(stub: Arc<Stub>) -> String {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    let stub = stub.clone();
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        loop {
                            let mut chunk = [0u8; 8192];
                            let n = match sock.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => n,
                            };
                            buf.extend_from_slice(&chunk[..n]);
                            let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                                continue;
                            };
                            let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
                            let len: usize = head
                                .split("content-length:")
                                .nth(1)
                                .and_then(|s| s.split("\r\n").next())
                                .and_then(|s| s.trim().parse().ok())
                                .unwrap_or(0);
                            if buf.len() < end + 4 + len {
                                continue;
                            }
                            let body: Value =
                                serde_json::from_slice(&buf[end + 4..end + 4 + len]).unwrap();
                            let resp = match &body {
                                Value::Array(reqs) => {
                                    Value::Array(reqs.iter().map(|r| handle(r, &stub)).collect())
                                }
                                r => handle(r, &stub),
                            };
                            let out = serde_json::to_vec(&resp).unwrap();
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                                 Content-Length: {}\r\n\r\n",
                                out.len()
                            );
                            if sock.write_all(hdr.as_bytes()).await.is_err()
                                || sock.write_all(&out).await.is_err()
                            {
                                return;
                            }
                            buf.drain(..end + 4 + len);
                        }
                    });
                }
            });
            url
        }

        #[tokio::test]
        async fn a_nonce_read_behind_the_chain_is_signed_again_at_the_next() {
            let stub = Arc::new(Stub {
                mined_hash: std::sync::Mutex::new(None),
                sends_at_used: AtomicU64::new(0),
            });
            let url = start(stub.clone()).await;
            let fmt = |b: u8| format!("{:#x}", Address::repeat_byte(b));
            let mut config = zkminer_config::ZkMinerConfig::default();
            config.chain.rpc_url = url;
            config.chain.chain_id = CHAIN_ID;
            config.contracts.hemi_prove = fmt(0xCC);
            config.contracts.hemi_prove_staking = fmt(0xBB);
            config.contracts.hemi_prove_registry = fmt(0xDD);
            config.contracts.hemi_token = fmt(0xAA);
            let operator = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x22)).unwrap();
            let client = crate::client::ChainClient::new(&config, operator.clone())
                .await
                .unwrap();
            let uploader_key = derive_uploader(&operator, 7).unwrap();
            let mut up = Uploader::new(&client, uploader_key, None, MIN_TIP_WEI);
            let deadline = Instant::now() + Duration::from_secs(60);
            let started = Instant::now();
            let (ok, tx) = up
                .send(
                    B256::repeat_byte(1),
                    Address::repeat_byte(0xEE),
                    vec![1, 2, 3],
                    100_000,
                    "openSession",
                    deadline,
                )
                .await
                .unwrap();
            assert!(ok);
            assert_eq!(tx.nonce, USED + 1, "signed again at the chain's next nonce");
            assert!(stub.sends_at_used.load(Ordering::SeqCst) >= 1);
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "retaken promptly, not at the deadline: {:?}",
                started.elapsed()
            );
            // The next upload of this process starts past it, whatever the replica says.
            let mut next = Uploader::new(&client, derive_uploader(&operator, 7).unwrap(), None, 0);
            assert_eq!(next.next_nonce().await.unwrap(), USED + 2);
        }
    }
}
