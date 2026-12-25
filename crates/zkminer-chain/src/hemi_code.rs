//! Guest ELFs stored on Hemi as contract code (docs/witness-construction-jobs.md §13). A program's
//! Custom storage URI `hemi-code://<chainId>/0x<manifest>` names a manifest contract that lists chunk
//! contracts whose code is `0x00 ‖ chunk`. The miner reads them with `eth_getCode` from the
//! operator's artifact endpoint (`[artifacts] rpc_url`), never from the chain RPC: a program's
//! registrant chooses how many chunks every miner reads before it can measure the program's jobs.
//!
//! One read:
//!
//! 1. A manifest remembered as invalid, or as assembling to another ELF than the one the caller
//!    expects, is refused without a request.
//! 2. The endpoint must serve this chain (`eth_chainId`, checked until it once matches).
//! 3. Every read of one attempt is pinned to one block by hash (`eth_getCode(a, {"blockHash": H})`),
//!    so a reorg during the read cannot mix two chains: at the safe head first (`safe`, else
//!    `finalized`), then at the latest block when the manifest is not there yet (a fresh publish)
//!    or the node cannot serve the safe head's state.
//! 4. The manifest is checked ([`parse_manifest`]). One that declares more than `[artifacts]
//!    max_elf_bytes`, or more chunks than `zkminer artifact publish` plans for its length
//!    ([`ArtifactBudget`] over at least [`PLANNED_BUDGET_FLOOR`]), is refused before any chunk is
//!    read.
//! 5. Chunks are read in JSON-RPC batches of at most [`MAX_CODE_BATCH`], fewer when the endpoint
//!    refuses a batch as too large (free plans allow a few requests a batch, some none): the batch
//!    is halved down to single requests, and the size that then worked is kept for later reads, for
//!    an hour ([`zkminer_witness::chunk_batches`]: a refusal of every size, as a refused key or
//!    quota answers, keeps nothing). Each response is capped at what the manifest's length leaves
//!    for its batch (twice the bytes, as hex, plus envelopes; at least [`MIN_BATCH_CAP`], so an
//!    endpoint's short error page is not taken for chunks), and the chunks are assembled with their
//!    count and length checked as they arrive and the sha256 at the end.
//!
//! Code that starts with `0x00` can be neither replaced nor delegated, so what a manifest read at or
//! below the safe head assembles to is permanent: an invalid manifest or chunk found there is
//! remembered as invalid, and a success as the keccak256 of its bytes (step 1). Nothing read above
//! the safe head is remembered. Identity is the caller's to check: it holds the bytes' keccak256 to
//! the registry `elfHash`, the risc0 measurement and the URI's content hash, as for any download.
//!
//! A failure of the endpoint itself ([`HemiCodeError::is_endpoints`]: transport, status, malformed
//! answers, the time bound, another chain) says nothing about the program: the caller backs off
//! rather than counting it against the program.
//!
//! The endpoint's URL may carry a provider key, so it is never logged or put in an error: both name
//! its host only.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use alloy::primitives::{keccak256, Address, B256};
use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::json;
use zkminer_witness::chunk_batches::BatchLimit;
/// The least a batch's answer may be (the broker's reader uses the same floor).
pub use zkminer_witness::chunk_batches::MIN_BATCH_CAP;
use zkminer_witness::manifest::{
    chunk_body, parse_manifest, ArtifactBudget, Assembler, ManifestDefect, ManifestError,
    MAX_CHUNK_BODY, MAX_CODE_BYTES,
};

/// Bound on one whole read (every request of it, both attempts). The read comes before a program's
/// other storage URIs, inside the pre-claim measurement's 90 s fetch budget, so a slow endpoint
/// leaves those most of it.
pub const HEMI_CODE_FETCH_TIMEOUT: Duration = Duration::from_secs(30);
/// Bound on one request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// The largest JSON-RPC batch of `eth_getCode` reads (as the witness broker's).
pub const MAX_CODE_BATCH: usize = 256;
/// Response cap for one code read: the hex of 24,576 bytes plus the envelope.
const CODE_RESPONSE_CAP: u64 = 2 * MAX_CODE_BYTES as u64 + 512;
/// Per-answer allowance in a batch of code reads besides the code's hex: the envelope, the id, the
/// `0x` and the `00` prefix byte.
const CODE_ANSWER_OVERHEAD: u64 = 128;
/// Slack on a batch's cap (array brackets and separators beyond the per-answer allowance).
const BATCH_SLACK: u64 = 64;
/// `zkminer artifact publish` refuses a plan with more chunks than [`ArtifactBudget`] admits for
/// `max(length, 4 MiB)` (`plan::check_plan`, `DEFAULT_MAX_BUILDER_BYTES`), so a manifest with more
/// was not made by it.
pub const PLANNED_BUDGET_FLOOR: u64 = 4 << 20;
/// Response cap for a block without transaction bodies (it still lists their hashes).
const BLOCK_RESPONSE_CAP: u64 = 4 << 20;
const SMALL_RESPONSE_CAP: u64 = 4096;
/// Manifests remembered (as invalid, and as what they assemble to), each.
const REMEMBERED_MANIFESTS: usize = 4096;

/// The raw cap on a batch of `k` chunk reads whose bodies may total at most `remaining` bytes.
fn batch_cap(k: u64, remaining: u64) -> u64 {
    k * CODE_ANSWER_OVERHEAD + 2 * remaining.min(k * MAX_CHUNK_BODY as u64) + BATCH_SLACK
}

/// Why a hemi-code read failed. None of it is about the program's identity (the caller checks the
/// bytes), and none of it repeats the endpoint's URL.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HemiCodeError {
    /// No code at the manifest address at the safe head or the latest block: not published yet,
    /// published on another chain, or the wrong address.
    #[error("no manifest at {0} (not published yet, or the wrong address)")]
    Empty(Address),
    /// The manifest or a chunk is malformed, or the bytes do not hash to the manifest's sha256.
    /// `remembered` when read at or below the safe head (permanent: never read again).
    #[error("the artifact at {manifest} is invalid: {why}")]
    Invalid {
        manifest: Address,
        why: &'static str,
        remembered: bool,
    },
    /// Larger than this miner reads (`[artifacts] max_elf_bytes`).
    #[error(
        "the artifact at {manifest} is {length} bytes in {chunks} chunks, more than this miner \
         reads ([artifacts] max_elf_bytes = {max_bytes})"
    )]
    TooLarge {
        manifest: Address,
        length: u64,
        chunks: u32,
        max_bytes: u64,
    },
    /// In more chunks than `zkminer artifact publish` plans for its length.
    #[error(
        "the artifact at {manifest} is {length} bytes in {chunks} chunks, more than a publisher \
         plans ({max_chunks})"
    )]
    TooManyChunks {
        manifest: Address,
        length: u64,
        chunks: u32,
        max_chunks: u32,
    },
    /// Read before and found to assemble to bytes hashing to `keccak`, not to what the caller
    /// expects: refused without a request.
    #[error("the artifact at {manifest} is another ELF (keccak256 {keccak})")]
    OtherElf { manifest: Address, keccak: B256 },
    /// The endpoint serves another chain.
    #[error("the artifact endpoint ({host}) serves chain {got}, not chain {expected}")]
    WrongChain {
        host: String,
        expected: u64,
        got: u64,
    },
    /// The endpoint failed (transport, status, malformed answers, a timeout): the operator's side.
    #[error("the artifact endpoint ({host}) failed: {why}")]
    Endpoint { host: String, why: String },
}

impl HemiCodeError {
    /// Whether it is the endpoint's failure (transport, status, malformed answers, the time bound,
    /// another chain), which says nothing about the program.
    pub fn is_endpoints(&self) -> bool {
        matches!(
            self,
            HemiCodeError::Endpoint { .. } | HemiCodeError::WrongChain { .. }
        )
    }
}

/// Bytes read from a manifest, with their keccak256.
#[derive(Debug, Clone)]
pub struct HemiCodeElf {
    pub bytes: Vec<u8>,
    pub keccak: B256,
}

/// A block by number and hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BlockRef {
    number: u64,
    hash: B256,
}

/// A map that keeps its newest `cap` keys.
struct Bounded<V> {
    map: HashMap<Address, V>,
    order: VecDeque<Address>,
    cap: usize,
}

impl<V: Clone> Bounded<V> {
    fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            cap,
        }
    }

    fn get(&self, k: &Address) -> Option<V> {
        self.map.get(k).cloned()
    }

    fn insert(&mut self, k: Address, v: V) {
        if self.map.insert(k, v).is_none() {
            self.order.push_back(k);
        }
        while self.map.len() > self.cap {
            match self.order.pop_front() {
                Some(old) => {
                    self.map.remove(&old);
                }
                None => break,
            }
        }
    }
}

/// What one request failed with.
#[derive(Debug)]
enum RpcError {
    /// The response was longer than its cap.
    TooLarge,
    /// The node answered a JSON-RPC error (an unknown block, pruned state).
    Rpc(i64),
    /// An HTTP 4xx other than 408 and 429: the request refused as sent (a provider's limit on the
    /// size of a batch answers so, and so does a refused key, quota or payment: only a smaller
    /// batch served after it says it was the batch's size).
    Refused(u16),
    /// An answer that does not parse as the request's (a batch answered by one error object).
    Malformed,
    /// Transport, another HTTP status, or the time bound.
    Endpoint(String),
}

impl RpcError {
    /// Whether a batch that failed so may be served in smaller batches.
    fn refuses_batch(&self) -> bool {
        matches!(self, RpcError::Refused(_) | RpcError::Malformed)
    }
}

/// The result of reading at one block.
enum Read {
    Done(Vec<u8>),
    /// Malformed manifest or chunk, or a hash mismatch.
    Invalid(&'static str),
    /// No code at the manifest address there.
    Empty,
    /// The node cannot serve that block's state.
    Unavailable(String),
    TooLarge {
        length: u64,
        chunks: u32,
    },
    TooManyChunks {
        length: u64,
        chunks: u32,
        max_chunks: u32,
    },
    /// The endpoint failed: try again.
    Retry(String),
}

/// How one attempt ended, when it did not succeed.
enum Step {
    Fail(HemiCodeError),
    Retry(String),
}

#[derive(Deserialize)]
struct ErrObj {
    #[serde(default)]
    code: i64,
}

#[derive(Deserialize)]
struct StrResp {
    id: u64,
    result: Option<String>,
    error: Option<ErrObj>,
}

#[derive(Deserialize)]
struct BlockObj {
    number: String,
    hash: String,
}

#[derive(Deserialize)]
struct BlockResp {
    id: u64,
    result: Option<BlockObj>,
    error: Option<ErrObj>,
}

/// `0x` and 1–16 hex digits.
fn quantity(s: &str) -> Option<u64> {
    let h = s.strip_prefix("0x")?;
    if h.is_empty() || h.len() > 16 {
        return None;
    }
    u64::from_str_radix(h, 16).ok()
}

/// `0x` and exactly 64 hex digits.
fn hash32(s: &str) -> Option<B256> {
    let h = s.strip_prefix("0x")?;
    if h.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    alloy::hex::decode_to_slice(h, &mut out).ok()?;
    Some(B256::from(out))
}

/// `0x`-prefixed code hex, refused above [`MAX_CODE_BYTES`] before it is decoded.
fn code_hex(s: &str) -> Result<Vec<u8>, RpcError> {
    let malformed = || RpcError::Endpoint("malformed code in an answer".into());
    let h = s.strip_prefix("0x").ok_or_else(malformed)?;
    if h.len() % 2 != 0 {
        return Err(malformed());
    }
    if h.len() / 2 > MAX_CODE_BYTES {
        return Err(RpcError::TooLarge);
    }
    alloy::hex::decode(h).map_err(|_| malformed())
}

fn defect(d: ManifestDefect) -> &'static str {
    match d {
        ManifestDefect::TooShort => "the manifest code is too short",
        ManifestDefect::Prefix => "the manifest code does not start with 0x00",
        ManifestDefect::Tag => "the manifest code does not carry the manifest tag",
        ManifestDefect::ChunkCount => "the manifest lists no chunk, or more than one can",
        ManifestDefect::CodeLength => "the manifest code's length does not match its chunk count",
        ManifestDefect::ZeroLength => "the manifest declares zero bytes",
        ManifestDefect::LengthVsChunks => "the manifest's length and chunk count disagree",
        ManifestDefect::DuplicateAddress => "the manifest lists a chunk twice",
        ManifestDefect::SelfReference => "the manifest lists itself as a chunk",
    }
}

/// Reads `hemi-code` ELFs from the operator's artifact endpoint (see the module doc).
pub struct HemiCodeReader {
    http: reqwest::Client,
    /// For an endpoint on this machine (Windows): who may be listening there, checked before each
    /// request (`crate::rpc_path::listener`).
    listener_guard: Option<std::sync::Arc<crate::rpc_path::listener::ListenerGuard>>,
    /// Never logged: it may carry a provider key.
    url: String,
    host: String,
    chain_id: u64,
    max_bytes: u64,
    interval: Duration,
    next: tokio::sync::Mutex<Instant>,
    ids: AtomicU64,
    chain_checked: AtomicBool,
    /// The most chunk reads sent in one batch: [`MAX_CODE_BATCH`], or the size the endpoint served
    /// after it refused a larger batch, for an hour (1: single requests, no batch).
    batch_limit: BatchLimit,
    /// Manifests found invalid at or below the safe head, with why.
    invalid: Mutex<Bounded<&'static str>>,
    /// Manifests read at or below the safe head, with the keccak256 of what they assemble to.
    assembled: Mutex<Bounded<B256>>,
}

impl std::fmt::Debug for HemiCodeReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HemiCodeReader")
            .field("host", &self.host)
            .field("chain_id", &self.chain_id)
            .field("max_bytes", &self.max_bytes)
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl HemiCodeReader {
    /// The reader `config`'s `[artifacts]` asks for, or `None` without an `rpc_url`.
    pub fn from_config(config: &zkminer_config::ZkMinerConfig) -> Result<Option<Self>> {
        let Some(url) = &config.artifacts.rpc_url else {
            return Ok(None);
        };
        config.validate_artifacts()?;
        // A proxy that carries its requests is said once, as for the chain RPC (never one for an
        // endpoint on this machine: `crate::rpc_path::proxy`).
        static SAID: std::sync::Once = std::sync::Once::new();
        SAID.call_once(|| crate::rpc_path::proxy::warn_at_start("[artifacts] rpc_url", url));
        Self::with_listener_accounts(
            url,
            config.chain.chain_id,
            config.artifacts.requests_per_sec(),
            config.artifacts.elf_bytes(),
            &config.chain.rpc_listener_accounts,
        )
        .map(Some)
    }

    /// A reader of `chain_id`'s artifacts at `url`, at most `max_requests_per_sec` requests a
    /// second, reading artifacts of at most `max_bytes`.
    pub fn new(
        url: &str,
        chain_id: u64,
        max_requests_per_sec: u32,
        max_bytes: u64,
    ) -> Result<Self> {
        Self::with_listener_accounts(url, chain_id, max_requests_per_sec, max_bytes, &[])
    }

    /// [`Self::new`], trusting the listener accounts `[chain] rpc_listener_accounts` names when the
    /// endpoint is on this machine.
    fn with_listener_accounts(
        url: &str,
        chain_id: u64,
        max_requests_per_sec: u32,
        max_bytes: u64,
        listener_accounts: &[String],
    ) -> Result<Self> {
        let parsed = zkminer_netguard::Url::parse(url)
            .map_err(|_| anyhow::anyhow!("[artifacts] rpc_url is not a URL"))?;
        let host = parsed
            .host_str()
            .context("[artifacts] rpc_url has no host")?
            .to_string();
        // `localhost` is connected to as 127.0.0.1 (`crate::rpc_path`).
        let http = crate::rpc_path::client_builder(url)
            .user_agent(concat!("zkminer/", env!("CARGO_PKG_VERSION")))
            .timeout(REQUEST_TIMEOUT)
            .connect_timeout(Duration::from_secs(10))
            // The operator named this endpoint; a redirect would name another.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("building the artifact endpoint's HTTP client")?;
        let listener_guard = crate::rpc_path::listener::ListenerGuard::for_url(
            "[artifacts] rpc_url",
            url,
            listener_accounts,
        )?;
        let interval = Duration::from_secs(1) / max_requests_per_sec.max(1);
        Ok(Self {
            http,
            listener_guard,
            url: url.to_string(),
            host,
            chain_id,
            max_bytes,
            interval,
            next: tokio::sync::Mutex::new(Instant::now()),
            ids: AtomicU64::new(1),
            chain_checked: AtomicBool::new(false),
            batch_limit: BatchLimit::new(MAX_CODE_BATCH),
            invalid: Mutex::new(Bounded::new(REMEMBERED_MANIFESTS)),
            assembled: Mutex::new(Bounded::new(REMEMBERED_MANIFESTS)),
        })
    }

    /// The endpoint's host (what logs name).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The chain whose artifacts it reads.
    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// The largest artifact it reads.
    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    fn endpoint_error(&self, why: impl Into<String>) -> HemiCodeError {
        HemiCodeError::Endpoint {
            host: self.host.clone(),
            why: why.into(),
        }
    }

    /// Reads the artifact `manifest` describes. `expected` are the keccak256s the caller holds the
    /// bytes to: a manifest known to assemble to anything else is refused without a request.
    pub async fn read(
        &self,
        manifest: Address,
        expected: &[B256],
    ) -> Result<HemiCodeElf, HemiCodeError> {
        match tokio::time::timeout(HEMI_CODE_FETCH_TIMEOUT, self.read_inner(manifest, expected))
            .await
        {
            Ok(r) => r,
            Err(_) => Err(self.endpoint_error(format!(
                "no answer within {} s",
                HEMI_CODE_FETCH_TIMEOUT.as_secs()
            ))),
        }
    }

    /// Why `manifest` is refused without a request: remembered as invalid, or as assembling to
    /// another ELF than one of `expected`.
    pub fn refused_from_memory(
        &self,
        manifest: Address,
        expected: &[B256],
    ) -> Option<HemiCodeError> {
        if let Some(why) = lock(&self.invalid).get(&manifest) {
            return Some(HemiCodeError::Invalid {
                manifest,
                why,
                remembered: true,
            });
        }
        let keccak = lock(&self.assembled).get(&manifest)?;
        expected
            .iter()
            .any(|e| *e != keccak)
            .then_some(HemiCodeError::OtherElf { manifest, keccak })
    }

    async fn read_inner(
        &self,
        manifest: Address,
        expected: &[B256],
    ) -> Result<HemiCodeElf, HemiCodeError> {
        if let Some(e) = self.refused_from_memory(manifest, expected) {
            return Err(e);
        }
        self.check_chain().await?;
        let mut last = String::new();
        for _ in 0..2 {
            match self.attempt(manifest).await {
                Ok(elf) => return Ok(elf),
                Err(Step::Fail(e)) => return Err(e),
                Err(Step::Retry(why)) => {
                    tracing::warn!(endpoint = %self.host, "hemi-code read of {manifest} failed ({why}); retrying");
                    last = why;
                }
            }
        }
        Err(self.endpoint_error(last))
    }

    /// The endpoint must serve this chain. Checked until it once does.
    async fn check_chain(&self) -> Result<(), HemiCodeError> {
        if self.chain_checked.load(Ordering::Relaxed) {
            return Ok(());
        }
        let got = match self
            .call_str("eth_chainId", json!([]), SMALL_RESPONSE_CAP)
            .await
        {
            Ok(Some(s)) => {
                quantity(&s).ok_or_else(|| self.endpoint_error("a malformed eth_chainId"))?
            }
            Ok(None) => return Err(self.endpoint_error("no eth_chainId")),
            Err(e) => return Err(self.endpoint_error(describe(&e))),
        };
        if got != self.chain_id {
            tracing::warn!(
                endpoint = %self.host,
                "the artifact endpoint serves chain {got}, not chain {}: hemi-code ELF sources are skipped until it does",
                self.chain_id
            );
            return Err(HemiCodeError::WrongChain {
                host: self.host.clone(),
                expected: self.chain_id,
                got,
            });
        }
        self.chain_checked.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// One attempt: at the safe head, then (if the manifest is not there, or the node cannot serve
    /// that state) at the latest block.
    async fn attempt(&self, manifest: Address) -> Result<HemiCodeElf, Step> {
        let safe = self.safe_head().await?;
        if let Some(s) = safe {
            match self.read_at(manifest, s).await {
                Read::Done(bytes) => {
                    let elf = hashed(bytes).await;
                    lock(&self.assembled).insert(manifest, elf.keccak);
                    tracing::info!(endpoint = %self.host, block = s.number, "read {} bytes from hemi-code manifest {manifest}", elf.bytes.len());
                    return Ok(elf);
                }
                Read::Invalid(why) => {
                    lock(&self.invalid).insert(manifest, why);
                    return Err(Step::Fail(HemiCodeError::Invalid {
                        manifest,
                        why,
                        remembered: true,
                    }));
                }
                Read::Empty => {}
                Read::Unavailable(why) => {
                    tracing::info!(endpoint = %self.host, "the safe head's state is unavailable ({why}); reading at the latest block");
                }
                Read::TooLarge { length, chunks } => {
                    return Err(Step::Fail(self.too_large(manifest, length, chunks)))
                }
                Read::TooManyChunks {
                    length,
                    chunks,
                    max_chunks,
                } => {
                    return Err(Step::Fail(HemiCodeError::TooManyChunks {
                        manifest,
                        length,
                        chunks,
                        max_chunks,
                    }))
                }
                Read::Retry(why) => return Err(Step::Retry(why)),
            }
        }
        let latest = self
            .tag_block("latest")
            .await?
            .ok_or_else(|| Step::Retry("no latest block".into()))?;
        match self.read_at(manifest, latest).await {
            Read::Done(bytes) => {
                let elf = hashed(bytes).await;
                tracing::info!(endpoint = %self.host, block = latest.number, "read {} bytes from hemi-code manifest {manifest} (above the safe head)", elf.bytes.len());
                Ok(elf)
            }
            Read::Invalid(why) => Err(Step::Fail(HemiCodeError::Invalid {
                manifest,
                why,
                remembered: false,
            })),
            Read::Empty => Err(Step::Fail(HemiCodeError::Empty(manifest))),
            Read::Unavailable(why) | Read::Retry(why) => Err(Step::Retry(why)),
            Read::TooLarge { length, chunks } => {
                Err(Step::Fail(self.too_large(manifest, length, chunks)))
            }
            Read::TooManyChunks {
                length,
                chunks,
                max_chunks,
            } => Err(Step::Fail(HemiCodeError::TooManyChunks {
                manifest,
                length,
                chunks,
                max_chunks,
            })),
        }
    }

    fn too_large(&self, manifest: Address, length: u64, chunks: u32) -> HemiCodeError {
        HemiCodeError::TooLarge {
            manifest,
            length,
            chunks,
            max_bytes: self.max_bytes,
        }
    }

    /// The safe head: `safe`, else `finalized`; `None` on a node with neither.
    async fn safe_head(&self) -> Result<Option<BlockRef>, Step> {
        for tag in ["safe", "finalized"] {
            match self.block(json!([tag, false])).await {
                Ok(Some(b)) => return Ok(Some(b)),
                Ok(None) | Err(RpcError::Rpc(_)) => continue,
                Err(e) => return Err(Step::Retry(describe(&e))),
            }
        }
        Ok(None)
    }

    async fn tag_block(&self, tag: &str) -> Result<Option<BlockRef>, Step> {
        self.block(json!([tag, false]))
            .await
            .map_err(|e| Step::Retry(describe(&e)))
    }

    /// Reads the artifact with every read pinned to `at`'s hash.
    async fn read_at(&self, manifest: Address, at: BlockRef) -> Read {
        let code = match self
            .get_codes(&[manifest], at.hash, CODE_RESPONSE_CAP)
            .await
        {
            Ok(mut c) => c.pop().unwrap_or_default(),
            // Longer than any code can be (EIP-170): the endpoint's, not the manifest's.
            Err(RpcError::TooLarge) => return Read::Retry("an answer longer than any code".into()),
            Err(RpcError::Rpc(code)) => return Read::Unavailable(format!("JSON-RPC error {code}")),
            Err(e) => return Read::Retry(describe(&e)),
        };
        // Structure first, the caps after, so a too-large manifest is reported with its numbers.
        let m = match parse_manifest(&code, manifest, u64::MAX, None) {
            Ok(m) => m,
            Err(ManifestError::Empty) => return Read::Empty,
            Err(ManifestError::Structural(d)) => return Read::Invalid(defect(d)),
            // Neither can come back without a cap or an expected sha256.
            Err(ManifestError::TooLarge | ManifestError::IdMismatch) => {
                return Read::Retry("an unexpected manifest verdict".into())
            }
        };
        let chunks = m.chunks.len() as u32;
        if m.length > self.max_bytes {
            return Read::TooLarge {
                length: m.length,
                chunks,
            };
        }
        let budget = ArtifactBudget::for_max_bytes(m.length.max(PLANNED_BUDGET_FLOOR));
        if !budget.admits(m.length, chunks) {
            return Read::TooManyChunks {
                length: m.length,
                chunks,
                max_chunks: budget.max_chunks,
            };
        }
        tracing::info!(
            endpoint = %self.host,
            "reading hemi-code manifest {manifest}: {} bytes in {chunks} chunks at block {}",
            m.length,
            at.number
        );
        let mut asm = Assembler::new(&m, Vec::with_capacity(m.length as usize));
        let mut assembled = 0u64;
        let mut next = 0usize;
        // This read's batch size: the endpoint's, or less after a refusal or an answer that did
        // not parse.
        let mut limit = self.batch_limit.get(Instant::now());
        // Whether the endpoint refused a batch of this read (HTTP) that no smaller one has been
        // served since.
        let mut refused = false;
        while next < m.chunks.len() {
            let k = limit
                .min(self.batch_limit.get(Instant::now()))
                .clamp(1, MAX_CODE_BATCH)
                .min(m.chunks.len() - next);
            let batch = &m.chunks[next..next + k];
            // Every later chunk needs at least one byte of its own.
            let left = (m.chunks.len() - next - k) as u64;
            let remaining = m.length.saturating_sub(assembled).saturating_sub(left);
            let cap = batch_cap(k as u64, remaining).max(MIN_BATCH_CAP);
            let codes = match self.get_codes(batch, at.hash, cap).await {
                Ok(c) => {
                    // A smaller batch served after an HTTP refusal: the endpoint's limit, kept for
                    // later reads (a refusal of every size, a refused key or quota, keeps none).
                    if std::mem::take(&mut refused) {
                        self.batch_limit.lower_to(limit, Instant::now());
                    }
                    c
                }
                // Refused as too large a batch: the same chunks again, in halves. An answer that
                // did not parse (also a rate limit's single error object) shrinks this read's
                // batches only.
                Err(e) if k > 1 && e.refuses_batch() => {
                    let smaller = k / 2;
                    limit = smaller;
                    // Only a smaller batch served right after an HTTP refusal is the endpoint's
                    // limit: one served after an answer that did not parse is this read's.
                    refused = matches!(e, RpcError::Refused(_));
                    tracing::info!(
                        endpoint = %self.host,
                        "the artifact endpoint refused a batch of {k} reads ({}): sending at most {smaller} at a time",
                        describe(&e)
                    );
                    continue;
                }
                // More bytes than the manifest's length leaves for this batch.
                Err(RpcError::TooLarge) => {
                    return Read::Invalid("the chunks are longer than the manifest declares")
                }
                Err(RpcError::Rpc(code)) => {
                    return Read::Unavailable(format!("JSON-RPC error {code}"))
                }
                Err(e) => return Read::Retry(describe(&e)),
            };
            for code in &codes {
                let Ok(body) = chunk_body(code) else {
                    return Read::Invalid("a chunk is missing or malformed");
                };
                if asm.push(body).is_err() {
                    return Read::Invalid("the chunks are longer than the manifest declares");
                }
                assembled += body.len() as u64;
            }
            next += k;
        }
        match asm.finish() {
            Ok(bytes) => Read::Done(bytes),
            Err(zkminer_witness::manifest::AssembleError::HashMismatch) => {
                Read::Invalid("the chunks do not hash to the manifest's sha256")
            }
            Err(_) => Read::Invalid("the chunks are shorter than the manifest declares"),
        }
    }

    /// Waits for this endpoint's next request slot.
    async fn pace(&self) {
        let mut next = self.next.lock().await;
        let now = Instant::now();
        if *next > now {
            tokio::time::sleep(*next - now).await;
        }
        *next = (*next).max(now) + self.interval;
    }

    fn next_ids(&self, n: u64) -> u64 {
        self.ids.fetch_add(n, Ordering::Relaxed)
    }

    /// POSTs `body` and reads at most `cap` bytes of the answer.
    async fn post(&self, body: Vec<u8>, cap: u64) -> Result<Vec<u8>, RpcError> {
        self.pace().await;
        // Nothing goes to an endpoint on this machine whose listener is not trusted.
        if let Some(why) = self.listener_guard.as_ref().and_then(|g| g.check().err()) {
            return Err(RpcError::Endpoint(why));
        }
        // Errors name the host only: reqwest's would carry the URL.
        let mut resp = self
            .http
            .post(&self.url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| RpcError::Endpoint(transport(&e)))?;
        let status = resp.status().as_u16();
        if (400..500).contains(&status) && status != 408 && status != 429 {
            return Err(RpcError::Refused(status));
        }
        if !resp.status().is_success() {
            return Err(RpcError::Endpoint(format!("HTTP {status}")));
        }
        if resp.content_length().is_some_and(|n| n > cap) {
            return Err(RpcError::TooLarge);
        }
        let mut out = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| RpcError::Endpoint(transport(&e)))?
        {
            if out.len() as u64 + chunk.len() as u64 > cap {
                return Err(RpcError::TooLarge);
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    /// `eth_chainId` through this reader's request path, for other modules' tests.
    #[cfg(test)]
    pub(crate) async fn chain_id_for_tests(&self) -> Result<Option<String>, String> {
        self.call_str("eth_chainId", json!([]), 4096)
            .await
            .map_err(|e| describe(&e))
    }

    async fn call_str(
        &self,
        method: &str,
        params: serde_json::Value,
        cap: u64,
    ) -> Result<Option<String>, RpcError> {
        let id = self.next_ids(1);
        let body = serde_json::to_vec(
            &json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}),
        )
        .expect("serializes");
        let bytes = self.post(body, cap).await?;
        let r: StrResp = serde_json::from_slice(&bytes).map_err(|_| malformed())?;
        if r.id != id {
            return Err(malformed());
        }
        if let Some(e) = r.error {
            return Err(RpcError::Rpc(e.code));
        }
        Ok(r.result)
    }

    async fn block(&self, params: serde_json::Value) -> Result<Option<BlockRef>, RpcError> {
        let id = self.next_ids(1);
        let body = serde_json::to_vec(
            &json!({"jsonrpc": "2.0", "id": id, "method": "eth_getBlockByNumber", "params": params}),
        )
        .expect("serializes");
        let bytes = self.post(body, BLOCK_RESPONSE_CAP).await?;
        let r: BlockResp = serde_json::from_slice(&bytes).map_err(|_| malformed())?;
        if r.id != id {
            return Err(malformed());
        }
        if let Some(e) = r.error {
            return Err(RpcError::Rpc(e.code));
        }
        match r.result {
            None => Ok(None),
            Some(b) => match (quantity(&b.number), hash32(&b.hash)) {
                (Some(number), Some(hash)) => Ok(Some(BlockRef { number, hash })),
                _ => Err(malformed()),
            },
        }
    }

    /// `eth_getCode` for each address at the block with hash `at`, as one JSON-RPC batch (a single
    /// request for one address) whose raw answer may be at most `cap` bytes; answers in address
    /// order whatever order the node used.
    async fn get_codes(
        &self,
        addresses: &[Address],
        at: B256,
        cap: u64,
    ) -> Result<Vec<Vec<u8>>, RpcError> {
        assert!(!addresses.is_empty() && addresses.len() <= MAX_CODE_BATCH);
        let at = json!({ "blockHash": at.to_string() });
        if let [a] = addresses {
            let s = self
                .call_str(
                    "eth_getCode",
                    json!([a.to_string().to_ascii_lowercase(), at]),
                    cap,
                )
                .await?;
            return Ok(vec![code_hex(s.as_deref().ok_or_else(malformed)?)?]);
        }
        let n = addresses.len() as u64;
        let first = self.next_ids(n);
        let batch: Vec<_> = addresses
            .iter()
            .enumerate()
            .map(|(i, a)| {
                json!({
                    "jsonrpc": "2.0",
                    "id": first + i as u64,
                    "method": "eth_getCode",
                    "params": [a.to_string().to_ascii_lowercase(), at],
                })
            })
            .collect();
        let body = serde_json::to_vec(&batch).expect("serializes");
        let bytes = self.post(body, cap).await?;
        let answers: Vec<StrResp> = serde_json::from_slice(&bytes).map_err(|_| malformed())?;
        if answers.len() != addresses.len() {
            return Err(malformed());
        }
        let mut out: Vec<Option<Vec<u8>>> = vec![None; addresses.len()];
        for a in answers {
            let i =
                a.id.checked_sub(first)
                    .filter(|&i| i < n)
                    .ok_or_else(malformed)? as usize;
            if out[i].is_some() {
                return Err(malformed());
            }
            if let Some(e) = a.error {
                return Err(RpcError::Rpc(e.code));
            }
            out[i] = Some(code_hex(a.result.as_deref().ok_or_else(malformed)?)?);
        }
        Ok(out
            .into_iter()
            .map(|c| c.expect("every id seen once"))
            .collect())
    }
}

fn malformed() -> RpcError {
    RpcError::Malformed
}

fn describe(e: &RpcError) -> String {
    match e {
        RpcError::TooLarge => "an answer longer than expected".into(),
        RpcError::Rpc(code) => format!("JSON-RPC error {code}"),
        RpcError::Refused(status) => format!("HTTP {status}"),
        RpcError::Malformed => "a malformed JSON-RPC answer".into(),
        RpcError::Endpoint(why) => why.clone(),
    }
}

/// A transport error without its URL.
fn transport(e: &reqwest::Error) -> String {
    let kind = if e.is_timeout() {
        "timed out"
    } else if e.is_connect() {
        "could not connect"
    } else if e.is_body() || e.is_decode() {
        "the answer broke off"
    } else {
        "the request failed"
    };
    kind.to_string()
}

/// `bytes` with their keccak256 (on a blocking thread: up to `max_elf_bytes` of hashing).
async fn hashed(bytes: Vec<u8>) -> HemiCodeElf {
    let shared = std::sync::Arc::new(bytes);
    let for_hash = shared.clone();
    let keccak = match tokio::task::spawn_blocking(move || keccak256(for_hash.as_slice())).await {
        Ok(k) => k,
        Err(_) => keccak256(shared.as_slice()),
    };
    // The task dropped its clone: no copy.
    let bytes = std::sync::Arc::try_unwrap(shared).unwrap_or_else(|a| (*a).clone());
    HemiCodeElf { bytes, keccak }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_caps_follow_the_declared_length() {
        // 256 chunks of a manifest declaring 256 bytes: about twice that plus envelopes, not 12.6 MB.
        assert_eq!(batch_cap(256, 256), 256 * 128 + 512 + BATCH_SLACK);
        assert_eq!(
            batch_cap(256, u64::MAX),
            256 * 128 + 2 * 256 * MAX_CHUNK_BODY as u64 + BATCH_SLACK
        );
    }

    #[test]
    fn answers_parse_strictly() {
        assert_eq!(quantity("0xb56c7"), Some(743111));
        assert_eq!(quantity("0x"), None);
        assert_eq!(quantity("12"), None);
        assert_eq!(
            hash32(&format!("0x{}", "ab".repeat(32))),
            Some(B256::repeat_byte(0xab))
        );
        assert_eq!(hash32(&format!("0x{}", "ab".repeat(31))), None);
        assert_eq!(code_hex("0x00Ab").unwrap(), vec![0, 0xab]);
        assert!(matches!(code_hex("0x0"), Err(RpcError::Endpoint(_))));
        assert!(matches!(
            code_hex(&format!("0x{}", "00".repeat(MAX_CODE_BYTES + 1))),
            Err(RpcError::TooLarge)
        ));
    }

    #[test]
    fn remembered_manifests_are_bounded() {
        let mut b = Bounded::new(2);
        let a = |i: u8| Address::repeat_byte(i);
        b.insert(a(1), 1);
        b.insert(a(2), 2);
        b.insert(a(1), 10);
        b.insert(a(3), 3);
        assert_eq!(b.get(&a(1)), None, "the oldest key goes first");
        assert_eq!(b.get(&a(2)), Some(2));
        assert_eq!(b.get(&a(3)), Some(3));
        assert_eq!(b.map.len(), 2);
    }

    #[test]
    fn the_endpoint_url_is_never_shown() {
        let r =
            HemiCodeReader::new("https://artifacts.example/v1/s3cr3t", 743111, 2, 1 << 20).unwrap();
        assert_eq!(r.host(), "artifacts.example");
        assert!(!format!("{r:?}").contains("s3cr3t"));
        assert!(!r.endpoint_error("x").to_string().contains("s3cr3t"));
    }

    /// An endpoint named `localhost` is read on `127.0.0.1`, never from a listener on `[::1]` at
    /// its port (`crate::rpc_path`).
    #[tokio::test]
    async fn localhost_is_read_on_ipv4_whoever_listens_on_ipv6() {
        use crate::rpc_path::stub::{chain_id_stub, twin_listeners};
        let Some((v4, v6, port)) = twin_listeners().await else {
            eprintln!("no IPv6 loopback on this host: nothing to tell apart");
            return;
        };
        chain_id_stub(v4, 743111);
        chain_id_stub(v6, 1);
        let r =
            HemiCodeReader::new(&format!("http://localhost:{port}"), 743111, 100, 1 << 20).unwrap();
        let id = r.chain_id_for_tests().await.unwrap();
        assert_eq!(id.as_deref(), Some("0xb56c7"));
    }
}

/// A loopback JSON-RPC node for tests: blocks by tag, `eth_getCode` pinned to a block hash, and a
/// count of what was asked.
#[cfg(test)]
pub(crate) mod test_node {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use alloy::primitives::{keccak256, Address, B256};
    use serde_json::{json, Value};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use zkminer_witness::manifest::{chunk_runtime_code, manifest_runtime_code, sha256};

    pub(crate) const SAFE: u64 = 100;
    pub(crate) const LATEST: u64 = 105;

    pub(crate) fn block_hash(n: u64) -> B256 {
        keccak256(format!("block {n}"))
    }

    #[derive(Default)]
    pub(crate) struct Node {
        pub chain_id: u64,
        /// After this many HTTP requests, every one is answered by a single JSON-RPC error object
        /// (as a provider's rate limit answers a batch), with HTTP 200.
        pub rate_limit_after: Option<u64>,
        /// The largest batch served: a larger one is answered HTTP 400 with an error per request
        /// (as a free plan's batch limit is); `Some(1)` serves no batch at all.
        pub max_batch: Option<usize>,
        /// After this many HTTP requests, every one is answered with this HTTP status (a refused
        /// key, quota or payment), whatever it asks.
        pub refuse_after: Option<(u64, u16)>,
        /// Batch sizes asked for, in order (a single request counts as 0).
        pub batch_sizes: Vec<usize>,
        /// Whether `safe` (and `finalized`) are served.
        pub no_safe: bool,
        /// Code by block number (`SAFE` or `LATEST`); `LATEST` sees `SAFE`'s too.
        pub code: HashMap<u64, HashMap<Address, Vec<u8>>>,
        /// HTTP requests served.
        pub posts: u64,
        /// Every address `eth_getCode` was asked for, in order.
        pub code_reads: Vec<Address>,
    }

    impl Node {
        pub(crate) fn new(chain_id: u64) -> Arc<Mutex<Self>> {
            Arc::new(Mutex::new(Node {
                chain_id,
                ..Default::default()
            }))
        }

        fn code_at(&self, n: u64, a: &Address) -> Vec<u8> {
            let at = |m: u64| self.code.get(&m).and_then(|c| c.get(a)).cloned();
            match n {
                SAFE => at(SAFE),
                _ => at(LATEST).or_else(|| at(SAFE)),
            }
            .unwrap_or_default()
        }
    }

    /// Stores `bytes` at block `n` as chunks of `chunk` bytes and a manifest, with addresses derived
    /// from `tag`; returns the manifest's address.
    pub(crate) fn publish(
        node: &Arc<Mutex<Node>>,
        n: u64,
        tag: &str,
        bytes: &[u8],
        chunk: usize,
    ) -> Address {
        let mut node = node.lock().unwrap();
        let code = node.code.entry(n).or_default();
        let addrs: Vec<Address> = bytes
            .chunks(chunk)
            .enumerate()
            .map(|(i, body)| {
                let a = Address::from_slice(&keccak256(format!("{tag} chunk {i}"))[12..]);
                code.insert(a, chunk_runtime_code(body));
                a
            })
            .collect();
        let manifest = Address::from_slice(&keccak256(format!("{tag} manifest"))[12..]);
        code.insert(
            manifest,
            manifest_runtime_code(bytes.len() as u64, &sha256(bytes), &addrs),
        );
        manifest
    }

    fn handle(req: &Value, node: &mut Node) -> Value {
        let method = req["method"].as_str().unwrap_or_default();
        let params = &req["params"];
        let block = |n: u64| json!({"number": format!("0x{n:x}"), "hash": format!("{:#x}", block_hash(n)), "transactions": []});
        let result = match method {
            "eth_chainId" => json!(format!("0x{:x}", node.chain_id)),
            "eth_getBlockByNumber" => match params[0].as_str().unwrap_or_default() {
                "safe" | "finalized" if node.no_safe => Value::Null,
                "safe" | "finalized" => block(SAFE),
                "latest" => block(LATEST),
                other => panic!("unexpected block tag {other}"),
            },
            "eth_getCode" => {
                let a: Address = params[0].as_str().unwrap().parse().unwrap();
                node.code_reads.push(a);
                let h: B256 = params[1]["blockHash"].as_str().unwrap().parse().unwrap();
                let n = [SAFE, LATEST].into_iter().find(|&n| block_hash(n) == h);
                match n {
                    Some(n) => json!(format!("0x{}", alloy::hex::encode(node.code_at(n, &a)))),
                    None => {
                        return json!({"jsonrpc": "2.0", "id": req["id"].clone(), "error": {"code": -32000, "message": "header not found"}})
                    }
                }
            }
            other => panic!("unexpected method {other}"),
        };
        json!({"jsonrpc": "2.0", "id": req["id"].clone(), "result": result})
    }

    /// Serves `node` on 127.0.0.1; returns its URL (with a path standing in for a provider key).
    pub(crate) async fn start(node: Arc<Mutex<Node>>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1/s3cr3t", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let node = node.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    loop {
                        let mut chunk = [0u8; 4096];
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
                        let (status, resp) = {
                            let mut node = node.lock().unwrap();
                            node.posts += 1;
                            let size = body.as_array().map_or(0, Vec::len);
                            node.batch_sizes.push(size);
                            let limited = node.rate_limit_after.is_some_and(|n| node.posts > n);
                            let too_big = size > 0 && node.max_batch.is_some_and(|m| size > m);
                            let refused = node
                                .refuse_after
                                .and_then(|(n, status)| (node.posts > n).then_some(status));
                            let resp = match &body {
                                _ if refused.is_some() => json!({"error": "refused"}),
                                _ if too_big => Value::Array(
                                    body.as_array().unwrap().iter().map(|r| json!({
                                        "jsonrpc": "2.0",
                                        "id": r["id"].clone(),
                                        "error": {"code": -32600, "message": "Batch of more than 3 requests are not allowed on free plan"},
                                    })).collect(),
                                ),
                                _ if limited => json!({
                                    "jsonrpc": "2.0",
                                    "id": null,
                                    "error": {"code": -32005, "message": format!("rate limit exceeded, retry later {}", "-".repeat(200))},
                                }),
                                Value::Array(reqs) => Value::Array(
                                    reqs.iter().map(|r| handle(r, &mut node)).collect(),
                                ),
                                r => handle(r, &mut node),
                            };
                            let status = match refused {
                                Some(s) => format!("{s} Refused"),
                                None if too_big => "400 Bad Request".to_string(),
                                None => "200 OK".to_string(),
                            };
                            (status, resp)
                        };
                        let out = serde_json::to_vec(&resp).unwrap();
                        let hdr = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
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
}

#[cfg(test)]
mod reader_tests {
    use super::test_node::{publish, start, Node, LATEST, SAFE};
    use super::*;

    const CHAIN: u64 = 743111;

    fn bytes(n: usize, seed: u8) -> Vec<u8> {
        (0..n)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    async fn reader(
        node: &std::sync::Arc<std::sync::Mutex<Node>>,
        max_bytes: u64,
    ) -> HemiCodeReader {
        HemiCodeReader::new(&start(node.clone()).await, CHAIN, 1000, max_bytes).unwrap()
    }

    fn posts(node: &std::sync::Arc<std::sync::Mutex<Node>>) -> u64 {
        node.lock().unwrap().posts
    }

    /// At the safe head, in one batch of chunk reads; read again only when asked again, and a
    /// manifest known to be another ELF is refused without a request.
    #[tokio::test]
    async fn reads_an_elf_at_the_safe_head_and_remembers_what_it_is() {
        let node = Node::new(CHAIN);
        let elf = bytes(60_000, 1);
        let m = publish(&node, SAFE, "a", &elf, 23_000);
        let r = reader(&node, 1 << 20).await;
        let got = r.read(m, &[]).await.unwrap();
        assert_eq!(got.bytes, elf);
        assert_eq!(got.keccak, keccak256(&elf));
        // eth_chainId, the safe head, the manifest, one batch of 3 chunks.
        assert_eq!(posts(&node), 4);
        assert_eq!(node.lock().unwrap().code_reads.len(), 4);

        let got = r.read(m, &[keccak256(&elf)]).await.unwrap();
        assert_eq!(got.bytes, elf);
        assert_eq!(posts(&node), 7, "the chain id is checked once");

        let other = B256::repeat_byte(7);
        let e = r.read(m, &[other]).await.unwrap_err();
        assert_eq!(
            e,
            HemiCodeError::OtherElf {
                manifest: m,
                keccak: keccak256(&elf)
            }
        );
        assert_eq!(posts(&node), 7, "refused without a request");
    }

    /// A manifest not yet at the safe head is read at the latest block, and nothing read there is
    /// remembered.
    #[tokio::test]
    async fn a_fresh_publish_is_read_at_the_latest_block_and_not_remembered() {
        let node = Node::new(CHAIN);
        let elf = bytes(30_000, 2);
        let m = publish(&node, LATEST, "b", &elf, 20_000);
        let r = reader(&node, 1 << 20).await;
        assert_eq!(r.read(m, &[]).await.unwrap().bytes, elf);
        let before = posts(&node);
        // Not remembered as this ELF, so another expectation still reads it.
        assert_eq!(r.read(m, &[B256::repeat_byte(1)]).await.unwrap().bytes, elf);
        assert!(posts(&node) > before);
    }

    /// Bytes that do not hash to the manifest's sha256: at the safe head, remembered for good (no
    /// request again); above it, not remembered.
    #[tokio::test]
    async fn an_invalid_artifact_is_remembered_only_at_the_safe_head() {
        for (at, remembered) in [(SAFE, true), (LATEST, false)] {
            let node = Node::new(CHAIN);
            let elf = bytes(30_000, 3);
            let m = publish(&node, at, "c", &elf, 20_000);
            // Swap the second chunk's body for other bytes of the same length.
            {
                let mut n = node.lock().unwrap();
                let code = n.code.get_mut(&at).unwrap();
                let chunk = code
                    .iter_mut()
                    .find(|(a, c)| **a != m && c.len() == 10_001)
                    .unwrap()
                    .1;
                chunk[5] ^= 0xff;
            }
            let r = reader(&node, 1 << 20).await;
            let e = r.read(m, &[]).await.unwrap_err();
            assert!(
                matches!(e, HemiCodeError::Invalid { why, remembered: rem, .. } if rem == remembered && why.contains("sha256")),
                "{at}: {e:?}"
            );
            let before = posts(&node);
            let _ = r.read(m, &[]).await.unwrap_err();
            assert_eq!(posts(&node) == before, remembered, "{at}");
        }
    }

    /// A manifest declaring more than the cap is refused after reading the manifest alone.
    #[tokio::test]
    async fn too_large_an_artifact_is_refused_before_any_chunk_is_read() {
        let node = Node::new(CHAIN);
        let m = publish(&node, SAFE, "d", &bytes(60_000, 4), 23_000);
        let r = reader(&node, 50_000).await;
        let e = r.read(m, &[]).await.unwrap_err();
        assert_eq!(
            e,
            HemiCodeError::TooLarge {
                manifest: m,
                length: 60_000,
                chunks: 3,
                max_bytes: 50_000
            }
        );
        assert_eq!(node.lock().unwrap().code_reads, vec![m]);
        // More chunks than a publisher plans for its length: at most 257 under 4 MiB (chunks of at
        // least 16,384 bytes but the last, plus one).
        let node = Node::new(CHAIN);
        let m = publish(&node, SAFE, "e", &bytes(40_000, 4), 100);
        let r = reader(&node, 50_000).await;
        assert_eq!(
            r.read(m, &[]).await.unwrap_err(),
            HemiCodeError::TooManyChunks {
                manifest: m,
                length: 40_000,
                chunks: 400,
                max_chunks: 257
            }
        );
        assert_eq!(node.lock().unwrap().code_reads, vec![m]);
        // 257 is still read.
        let elf = bytes(257 * 100, 4);
        let m = publish(&node, SAFE, "e2", &elf, 100);
        assert_eq!(r.read(m, &[]).await.unwrap().bytes, elf);
    }

    /// An endpoint that refuses batches above 3 (HTTP 400, as dRPC's free plan) is read in halved
    /// batches, and later reads start at the size that worked; one that serves no batch at all is
    /// read one request at a time.
    #[tokio::test]
    async fn an_endpoint_that_refuses_large_batches_is_read_in_smaller_ones() {
        let node = Node::new(CHAIN);
        node.lock().unwrap().max_batch = Some(3);
        let elf = bytes(8 * 1_000, 9);
        let m = publish(&node, SAFE, "b", &elf, 1_000);
        let r = reader(&node, 1 << 20).await;
        assert_eq!(r.read(m, &[]).await.unwrap().bytes, elf);
        // chainId, safe, the manifest (single), 8 refused, 4 refused, then 2+2+2+2.
        let sizes = std::mem::take(&mut node.lock().unwrap().batch_sizes);
        assert_eq!(sizes, vec![0, 0, 0, 8, 4, 2, 2, 2, 2], "{sizes:?}");
        // The next read starts at 2.
        let n = publish(&node, SAFE, "b2", &elf, 1_000);
        assert_eq!(r.read(n, &[]).await.unwrap().bytes, elf);
        let sizes = std::mem::take(&mut node.lock().unwrap().batch_sizes);
        assert_eq!(sizes, vec![0, 0, 2, 2, 2, 2], "{sizes:?}");

        let node = Node::new(CHAIN);
        node.lock().unwrap().max_batch = Some(1);
        let m = publish(&node, SAFE, "c", &elf, 1_000);
        let r = reader(&node, 1 << 20).await;
        assert_eq!(r.read(m, &[]).await.unwrap().bytes, elf);
        let sizes = node.lock().unwrap().batch_sizes.clone();
        assert!(sizes.ends_with(&[0; 8]), "{sizes:?}");
    }

    /// An endpoint that refuses every request for a while (HTTP 403: a key, quota or payment
    /// refused) fails the read as the endpoint's and leaves the batch size as it was: the next read
    /// sends its chunks in one batch again, not one at a time for the rest of the process.
    #[tokio::test]
    async fn an_endpoint_that_refuses_everything_keeps_its_batch_size() {
        let node = Node::new(CHAIN);
        let elf = bytes(8 * 1_000, 10);
        let m = publish(&node, SAFE, "k", &elf, 1_000);
        let r = reader(&node, 1 << 20).await;
        // eth_chainId, the safe head and the manifest are served; then every request is refused.
        node.lock().unwrap().refuse_after = Some((3, 403));
        let e = r.read(m, &[]).await.unwrap_err();
        assert!(e.is_endpoints(), "{e:?}");
        // 8, 4 and 2 refused, then the single read: no smaller batch was served.
        let sizes = std::mem::take(&mut node.lock().unwrap().batch_sizes);
        assert!(sizes.starts_with(&[0, 0, 0, 8, 4, 2, 0]), "{sizes:?}");
        node.lock().unwrap().refuse_after = None;
        let n = publish(&node, SAFE, "k2", &elf, 1_000);
        assert_eq!(r.read(n, &[]).await.unwrap().bytes, elf);
        let sizes = std::mem::take(&mut node.lock().unwrap().batch_sizes);
        assert_eq!(
            sizes,
            vec![0, 0, 8],
            "the safe head, the manifest, one batch: {sizes:?}"
        );
    }

    /// A provider's rate-limit answer (one JSON-RPC error object for a whole batch, HTTP 200) on a
    /// batch whose declared bytes are few is the endpoint's failure, not chunks longer than declared:
    /// nothing is remembered, and the next read serves.
    #[tokio::test]
    async fn an_error_answer_to_a_small_batch_is_the_endpoints() {
        let node = Node::new(CHAIN);
        // A last chunk of 5 bytes alone in its batch (257 chunks: 256, then 1).
        let mut elf = bytes(256 * 100, 8);
        elf.extend_from_slice(b"tail!");
        let m = publish(&node, SAFE, "r", &elf, 100);
        let r = reader(&node, 1 << 20).await;
        // eth_chainId, the safe head, the manifest and the first batch are served; then refused.
        node.lock().unwrap().rate_limit_after = Some(4);
        let e = r.read(m, &[]).await.unwrap_err();
        assert!(e.is_endpoints(), "{e:?}");
        node.lock().unwrap().rate_limit_after = None;
        assert_eq!(r.read(m, &[]).await.unwrap().bytes, elf);
    }

    /// Chunks longer than the manifest declares are refused by the batch's response cap (the node
    /// never sends much more than the declared length).
    #[tokio::test]
    async fn chunks_longer_than_declared_are_refused() {
        let node = Node::new(CHAIN);
        let elf = bytes(40_000, 5);
        let m = publish(&node, SAFE, "f", &elf, 20_000);
        // Rewrite the manifest to declare 600 bytes (with their sha256) over the same two chunks.
        {
            let mut n = node.lock().unwrap();
            let code = n.code.get_mut(&SAFE).unwrap();
            let old = code[&m].clone();
            let addrs: Vec<Address> = old[77..].chunks(20).map(Address::from_slice).collect();
            let new = zkminer_witness::manifest::manifest_runtime_code(
                600,
                &zkminer_witness::manifest::sha256(&elf[..600]),
                &addrs,
            );
            code.insert(m, new);
        }
        let r = reader(&node, 1 << 20).await;
        let e = r.read(m, &[]).await.unwrap_err();
        assert!(
            matches!(e, HemiCodeError::Invalid { why, remembered: true, .. } if why.contains("longer")),
            "{e:?}"
        );
    }

    #[tokio::test]
    async fn an_unpublished_manifest_is_empty() {
        let node = Node::new(CHAIN);
        let r = reader(&node, 1 << 20).await;
        let m = Address::repeat_byte(9);
        assert_eq!(r.read(m, &[]).await.unwrap_err(), HemiCodeError::Empty(m));
    }

    /// An endpoint of another chain is refused before any code read.
    #[tokio::test]
    async fn an_endpoint_of_another_chain_is_refused() {
        let node = Node::new(1);
        let m = publish(&node, SAFE, "g", &bytes(100, 6), 100);
        let r = reader(&node, 1 << 20).await;
        let e = r.read(m, &[]).await.unwrap_err();
        assert!(
            matches!(
                e,
                HemiCodeError::WrongChain {
                    expected: CHAIN,
                    got: 1,
                    ..
                }
            ),
            "{e:?}"
        );
        assert!(node.lock().unwrap().code_reads.is_empty());
    }

    /// A node with neither `safe` nor `finalized` is read at the latest block.
    #[tokio::test]
    async fn a_node_without_a_safe_head_is_read_at_the_latest_block() {
        let node = Node::new(CHAIN);
        node.lock().unwrap().no_safe = true;
        let elf = bytes(1_000, 7);
        let m = publish(&node, SAFE, "h", &elf, 400);
        let r = reader(&node, 1 << 20).await;
        assert_eq!(r.read(m, &[]).await.unwrap().bytes, elf);
    }

    /// An endpoint that is down fails as the endpoint's, naming its host and not its URL.
    #[tokio::test]
    async fn a_dead_endpoint_fails_without_showing_its_url() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let r = HemiCodeReader::new(
            &format!("http://127.0.0.1:{port}/v1/s3cr3t"),
            CHAIN,
            1000,
            1 << 20,
        )
        .unwrap();
        let e = r.read(Address::repeat_byte(1), &[]).await.unwrap_err();
        assert!(matches!(e, HemiCodeError::Endpoint { .. }), "{e:?}");
        assert!(e.to_string().contains("127.0.0.1"), "{e}");
        assert!(!e.to_string().contains("s3cr3t"), "{e}");
    }
}
