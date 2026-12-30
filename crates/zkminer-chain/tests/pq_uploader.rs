//! The Keccak STARK session uploader (`zkminer_chain::pq_session::UploaderPool`) against anvil (no
//! fork), with a stand-in for the Facts registry that keeps its call shapes and session rules: a
//! session opens once per 14,384-byte fixed part (`sessionId = keccak256(fixed)`, the claim its first
//! 32 bytes), `verifyQueries` needs it open (`UnknownSession`), checks each masked query's opening
//! (here a toy one: query q's 3,840 bytes start with `keccak256(abi.encode(sessionId, q))`), sets its
//! bits, and the 17th bit writes `verifiedAt[claim]`. Covered:
//!
//! - several uploader keys carry concurrent sessions, one each, and the staked key funds them;
//! - a restart broadcasts the recorded transaction again (dropped from the node, or still pooled)
//!   and the session resumes on chain state, with no other transaction at a recorded nonce;
//! - a recorded withheld final chunk goes again only while the lock is still ours, else a
//!   self-transfer takes its nonce (also displacing it from the pool);
//! - chunk sizes follow the live DA cap, and a session waits while the cap filters its opening;
//! - the deadline exit displaces a final chunk still pending 2 blocks before the exit point;
//! - a transaction kept out of blocks climbs the tip ladder (trigger iii).
//!
//! Ignored by default (needs anvil: Foundry on `PATH`, or `ANVIL`):
//!
//! ```text
//! cargo test -p zkminer-chain --test pq_uploader -- --ignored --test-threads=1
//! ```
//!
//! The stand-in registry, compiled with solc 0.8.36 (`--optimize --bin-runtime`) into
//! [`MOCK_FACTS_RUNTIME`]:
//!
//! ```solidity
//! // SPDX-License-Identifier: MIT
//! pragma solidity 0.8.36;
//!
//! contract MockFacts {
//!     uint256 constant STRIDE = 3840;
//!     uint256 constant ALL = (1 << 17) - 1;
//!
//!     error UnknownSession();
//!     error BadMask();
//!     error BadQuery(uint256 slot);
//!     error Format();
//!
//!     struct S {
//!         address blob;
//!         uint256 doneMask;
//!         bytes32 claim;
//!     }
//!
//!     mapping(bytes32 => S) internal s;
//!     mapping(bytes32 => uint256) public verifiedAt;
//!
//!     function session(bytes32 id) external view returns (address blob, uint256 doneMask, bytes32 claimDigest) {
//!         return (s[id].blob, s[id].doneMask, s[id].claim);
//!     }
//!
//!     function openSession(bytes calldata fp) external {
//!         if (fp.length != 14384) revert Format();
//!         bytes32 id = keccak256(fp);
//!         if (s[id].blob != address(0)) return;
//!         s[id].blob = address(uint160(uint256(id)) | 1);
//!         s[id].claim = bytes32(fp[0:32]);
//!     }
//!
//!     function verifyQueries(bytes32 id, uint64 queryMask, bytes calldata data) external {
//!         S storage x = s[id];
//!         if (x.blob == address(0)) revert UnknownSession();
//!         if (queryMask == 0 || queryMask > ALL) revert BadMask();
//!         uint256 k = 0;
//!         for (uint256 q = 0; q < 17; q++) {
//!             if (queryMask & (1 << q) == 0) continue;
//!             if (data.length < (k + 1) * STRIDE) revert BadQuery(q);
//!             if (bytes32(data[k * STRIDE:k * STRIDE + 32]) != keccak256(abi.encode(id, q))) {
//!                 revert BadQuery(q);
//!             }
//!             k++;
//!         }
//!         if (data.length != k * STRIDE) revert Format();
//!         x.doneMask |= queryMask;
//!         if (x.doneMask == ALL && verifiedAt[x.claim] == 0) verifiedAt[x.claim] = block.number;
//!     }
//! }
//! ```

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alloy::consensus::Transaction as _;
use alloy::eips::BlockNumberOrTag;
use alloy::primitives::{address, keccak256, Address, B256, U256};
use alloy::providers::{DynProvider, Provider, ProviderBuilder};
use alloy::signers::local::PrivateKeySigner;
use futures::future::BoxFuture;
use serde_json::{json, Value};

use zkminer_chain::client::{chain_now, ChainClient};
use zkminer_chain::da::{
    batcher_view, da_bytes_upper_bound, live_tx_cap, Backlog, BacklogReading, BacklogSource,
};
use zkminer_chain::pq_session::record::{self, TxKind, TxRecord};
use zkminer_chain::pq_session::{
    session_state, verified_at, LockProbe, LockView, Rechunk, Session, UploadPolicy, UploadStop,
    UploaderPool, ALL_QUERIES, FIXED_LEN,
};

/// anvil's first dev key: the staked key here.
const KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const CHAIN_ID: u64 = 31337;
const FACTS: Address = address!("00000000000000000000000000000000000F4C75");
/// Bytes of one query's opening in the stand-in's chunks (≈ the real 8-query chunk's 31 KB).
const STRIDE: usize = 3_840;
const FINAL_BIT: u64 = 1 << 16;

const MOCK_FACTS_RUNTIME: &[&str] = &[
    "608060405234801561000f575f5ffd5b506004361061004a575f3560e01c80630b471d411461004e57806356ec383c14",
    "6100635780635903d97c146100955780638a7cfaaa146100f0575b5f5ffd5b61006161005c3660046103f9565b610103",
    "565b005b61008261007136600461045d565b60016020525f908152604090205481565b6040519081526020015b604051",
    "80910390f35b6100cb6100a336600461045d565b5f908152602081905260409020805460018201546002909201546001",
    "600160a01b0390911692565b604080516001600160a01b03909416845260208401929092529082015260600161008c56",
    "5b6100616100fe366004610474565b6102ff565b5f84815260208190526040902080546001600160a01b031661013857",
    "6040516327e53c9b60e11b815260040160405180910390fd5b67ffffffffffffffff8416158061015b57506201ffff84",
    "67ffffffffffffffff16115b156101795760405163dcdadd5760e01b815260040160405180910390fd5b5f805b601181",
    "1015610279576001811b861667ffffffffffffffff161561027157610f006101a88360016104c7565b6101b291906104",
    "e0565b8410156101da5760405163df1c2e6760e01b8152600481018290526024015b60405180910390fd5b6040805160",
    "208101899052908101829052606001604051602081830303815290604052805190602001208585610f00856102149190",
    "6104e0565b90610221610f00876104e0565b61022c9060206104c7565b92610239939291906104f7565b610242916105",
    "1e565b146102635760405163df1c2e6760e01b8152600481018290526024016101d1565b8161026d8161053b565b9250",
    "505b60010161017c565b50610286610f00826104e0565b83146102a557604051637f63ddd360e11b8152600401604051",
    "80910390fd5b60018201805467ffffffffffffffff871617908190556201ffff1480156102dc575060028201545f9081",
    "5260016020526040902054155b156102f75760028201545f9081526001602052604090204390555b505050505050565b",
    "613830811461032157604051637f63ddd360e11b815260040160405180910390fd5b5f82826040516103329291906105",
    "53565b60408051918290039091205f818152602081905291909120549091506001600160a01b03161561036157505050",
    "565b5f81815260208181526040822080546001600160a01b031916600185176001600160a01b03161790556103959184",
    "866104f7565b61039e9161051e565b5f91825260208290526040909120600201555050565b5f5f83601f8401126103c4",
    "575f5ffd5b50813567ffffffffffffffff8111156103db575f5ffd5b6020830191508360208285010111156103f2575f",
    "5ffd5b9250929050565b5f5f5f5f6060858703121561040c575f5ffd5b84359350602085013567ffffffffffffffff81",
    "16811461042a575f5ffd5b9250604085013567ffffffffffffffff811115610445575f5ffd5b610451878288016103b4",
    "565b95989497509550505050565b5f6020828403121561046d575f5ffd5b5035919050565b5f5f602083850312156104",
    "85575f5ffd5b823567ffffffffffffffff81111561049b575f5ffd5b6104a7858286016103b4565b9096909550935050",
    "5050565b634e487b7160e01b5f52601160045260245ffd5b808201808211156104da576104da6104b3565b9291505056",
    "5b80820281158282048414176104da576104da6104b3565b5f5f85851115610505575f5ffd5b83861115610511575f5f",
    "fd5b5050820193919092039150565b803560208310156104da575f19602084900360031b1b1692915050565b5f600182",
    "0161054c5761054c6104b3565b5060010190565b818382375f910190815291905056fea2646970667358221220586ab9",
    "d613dc045e52d5114c5442df99e200325118af2a8c0eae55475e0401a564736f6c63430008240033",
];

/// anvil; killed (by its own handle) on drop.
struct Anvil {
    child: Child,
    url: String,
    log: PathBuf,
}

impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn tmp_dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("pq-uploader-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn start_anvil(dir: &Path) -> Anvil {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let log = dir.join("anvil.log");
    let out = std::fs::File::create(&log).unwrap();
    let child = Command::new(std::env::var("ANVIL").unwrap_or_else(|_| "anvil".into()))
        .args(["--host", "127.0.0.1", "--port", &port.to_string()])
        .args(["--chain-id", &CHAIN_ID.to_string()])
        .args(["--block-time", "1"])
        .stdin(Stdio::null())
        .stdout(out.try_clone().unwrap())
        .stderr(out)
        .spawn()
        .expect("start anvil: install Foundry, or set ANVIL to its path");
    Anvil {
        child,
        url: format!("http://127.0.0.1:{port}"),
        log,
    }
}

async fn rpc(p: &DynProvider, method: &'static str, params: Value) -> Value {
    p.raw_request(method.into(), params)
        .await
        .unwrap_or_else(|e| panic!("{method}: {e}"))
}

struct World {
    _anvil: Anvil,
    provider: DynProvider,
    client: ChainClient,
    dir: PathBuf,
}

impl World {
    async fn new(name: &str) -> Self {
        let dir = tmp_dir(name);
        let mut anvil = start_anvil(&dir);
        let provider = ProviderBuilder::new()
            .connect_http(anvil.url.parse().unwrap())
            .erased();
        let started = Instant::now();
        while provider.get_chain_id().await.is_err() {
            if let Some(st) = anvil.child.try_wait().ok().flatten() {
                panic!("anvil exited ({st}); see {}", anvil.log.display());
            }
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "anvil did not come up"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let code = format!("0x{}", MOCK_FACTS_RUNTIME.concat());
        rpc(&provider, "anvil_setCode", json!([FACTS, code])).await;
        let mut c = zkminer_config::ZkMinerConfig::default();
        c.chain.rpc_url = anvil.url.clone();
        c.chain.chain_id = CHAIN_ID;
        c.chain.max_requests_per_sec = Some(200);
        for (slot, a) in [
            (&mut c.contracts.hemi_prove, 0xA1u8),
            (&mut c.contracts.hemi_prove_staking, 0xA2),
            (&mut c.contracts.hemi_prove_registry, 0xA3),
            (&mut c.contracts.hemi_token, 0xA4),
        ] {
            *slot = format!("{:#x}", Address::repeat_byte(a));
        }
        let signer: PrivateKeySigner = KEY.parse().unwrap();
        let client = ChainClient::new(&c, signer).await.unwrap();
        Self {
            _anvil: anvil,
            provider,
            client,
            dir,
        }
    }

    fn records(&self) -> PathBuf {
        self.dir.join("pq-seals")
    }

    async fn mining(&self, on: bool) {
        rpc(
            &self.provider,
            "evm_setIntervalMining",
            json!([u64::from(on)]),
        )
        .await;
    }

    async fn pending(&self) -> u64 {
        let v = rpc(&self.provider, "txpool_status", json!([])).await;
        u64::from_str_radix(v["pending"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
    }

    async fn nonce(&self, a: Address) -> u64 {
        self.provider.get_transaction_count(a).await.unwrap()
    }

    /// Every mined transaction from `from`, by nonce.
    async fn txs_from(&self, from: Address) -> BTreeMap<u64, alloy::rpc::types::Transaction> {
        let head = self.provider.get_block_number().await.unwrap();
        let mut out = BTreeMap::new();
        for n in 0..=head {
            let b = self
                .provider
                .get_block_by_number(BlockNumberOrTag::Number(n))
                .full()
                .await
                .unwrap()
                .unwrap();
            for t in b.transactions.txns() {
                if t.inner.signer() == from {
                    out.insert(t.nonce(), t.clone());
                }
            }
        }
        out
    }

    async fn done(&self, sid: B256) -> u64 {
        session_state(&self.client, FACTS, sid, None)
            .await
            .unwrap()
            .1
    }

    async fn fact(&self, claim: B256) -> u64 {
        verified_at(&self.client, FACTS, claim, None).await.unwrap()
    }
}

/// The lock the uploader sees, and an action run at each read (counted from 1).
#[derive(Clone)]
struct Probe {
    view: Arc<Mutex<LockView>>,
    calls: Arc<AtomicUsize>,
    hook: Arc<Mutex<Option<Hook>>>,
}

type Hook = Box<dyn Fn(usize) -> BoxFuture<'static, ()> + Send>;

impl Probe {
    fn new(cutoff_in: u64) -> Self {
        Self {
            view: Arc::new(Mutex::new(LockView {
                ours: true,
                clock_stopped: false,
                cutoff: chain_now() + cutoff_in,
                block: 0,
            })),
            calls: Arc::new(AtomicUsize::new(0)),
            hook: Arc::new(Mutex::new(None)),
        }
    }

    fn set(&self, f: impl FnOnce(&mut LockView)) {
        f(&mut self.view.lock().unwrap());
    }

    fn on_read(&self, h: impl Fn(usize) -> BoxFuture<'static, ()> + Send + 'static) {
        *self.hook.lock().unwrap() = Some(Box::new(h));
    }

    fn probe(&self) -> LockProbe {
        let me = self.clone();
        Arc::new(move |_job| {
            let me = me.clone();
            Box::pin(async move {
                let n = me.calls.fetch_add(1, Ordering::SeqCst) + 1;
                let fut = me.hook.lock().unwrap().as_ref().map(|h| h(n));
                if let Some(f) = fut {
                    f.await;
                }
                Ok(*me.view.lock().unwrap())
            })
        })
    }
}

fn policy(keys: u32, backlog: Backlog) -> UploadPolicy {
    UploadPolicy {
        keys,
        start_tip_wei: 1_000_000,
        fixed_tip_wei: 10_000_000,
        tip_cap_wei: 50_000_000_000,
        floor_wei: 0,
        top_up_wei: 1_000_000_000_000_000_000,
        top_up_max_wei: 4_000_000_000_000_000_000,
        top_up_daily_wei: 24_000_000_000_000_000_000,
        final_chunk_margin_secs: 0,
        release_margin_secs: 0,
        fulfil_floor_secs: 30,
        backlog: BacklogSource::Fixed(BacklogReading::fixed(backlog, Some(0))),
        settle_timeout: Duration::from_secs(60),
        poll: Duration::from_millis(400),
        clock_wait: Duration::from_secs(5),
        filtered_page_after: Duration::from_secs(10),
    }
}

/// Query `q`'s opening in session `sid`: the word the stand-in checks, then filler.
fn opening(sid: B256, q: usize) -> Vec<u8> {
    let mut enc = sid.to_vec();
    enc.extend_from_slice(&U256::from(q).to_be_bytes::<32>());
    let mut out = keccak256(&enc).to_vec();
    let mut seed = keccak256([&out[..], b"filler"].concat());
    while out.len() < STRIDE {
        out.extend_from_slice(seed.as_slice());
        seed = keccak256(seed);
    }
    out.truncate(STRIDE);
    out
}

fn chunk_data(sid: B256, qs: &[usize]) -> Vec<u8> {
    let mut qs = qs.to_vec();
    qs.sort_unstable();
    qs.iter().flat_map(|&q| opening(sid, q)).collect()
}

/// A session for claim `keccak256(seed)` planned as the codec plans it: unbound, queries 0..15 in
/// position order as 8 + 8 and query 16 alone, last; bound, 9 + 8.
fn session(seed: &str, bound: bool) -> Session {
    session_for_claim(seed, keccak256(seed.as_bytes()), bound)
}

/// [`session`] for a given claim (another seal of the same statement: another session id).
fn session_for_claim(seed: &str, claim: B256, bound: bool) -> Session {
    let mut fixed = claim.to_vec();
    let mut f = keccak256([seed.as_bytes(), b"fixed"].concat());
    while fixed.len() < FIXED_LEN {
        fixed.extend_from_slice(f.as_slice());
        f = keccak256(f);
    }
    fixed.truncate(FIXED_LEN);
    let sid = keccak256(&fixed);
    let mut positions = [0u32; 17];
    for (q, p) in positions.iter_mut().enumerate() {
        *p = u32::from_be_bytes(
            keccak256([sid.as_slice(), &[q as u8]].concat())[..4]
                .try_into()
                .unwrap(),
        ) % 65_536;
    }
    let n = if bound { 17 } else { 16 };
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by_key(|&q| (positions[q], q));
    let sizes: &[usize] = if bound { &[9, 8] } else { &[8, 8] };
    let mut chunks = Vec::new();
    let mut k = 0;
    for &s in sizes {
        let qs = &order[k..k + s];
        k += s;
        chunks.push((qs.iter().fold(0u64, |m, q| m | 1 << q), chunk_data(sid, qs)));
    }
    if !bound {
        chunks.push((FINAL_BIT, chunk_data(sid, &[16])));
    }
    Session {
        job_id: keccak256([seed.as_bytes(), b"job"].concat()),
        facts: FACTS,
        claim,
        fixed,
        chunks,
        withheld_last: !bound,
        positions,
        rechunk: Some(Rechunk(Arc::new(move |qs: &[usize]| {
            Ok(chunk_data(sid, qs))
        }))),
    }
}

fn read_record(root: &Path, job: B256, key: Address, nonce: u64) -> Option<TxRecord> {
    let b = std::fs::read(record::record_path(root, job, key, nonce)).ok()?;
    serde_json::from_slice(&b).ok()
}

async fn wait_for<F, Fut>(what: &str, secs: u64, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let until = Instant::now() + Duration::from_secs(secs);
    while !f().await {
        assert!(Instant::now() < until, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn stop_of(e: &anyhow::Error) -> Option<&UploadStop> {
    e.downcast_ref::<UploadStop>()
}

/// Upload `s` on `pool` in a task, wait until `key`'s transaction at `nonce` is recorded and
/// pooled with mining paused (the hook pauses it), then end the task: the crash.
async fn crash_while_pending(
    w: &World,
    pool: Arc<UploaderPool>,
    s: &Session,
    key: Address,
    nonce: u64,
) -> TxRecord {
    let s2 = s.clone();
    let task = tokio::spawn(async move { pool.upload(&s2).await });
    let root = w.records();
    let job = s.job_id;
    wait_for("the recorded transaction", 120, || {
        let root = root.clone();
        async move { read_record(&root, job, key, nonce).is_some() }
    })
    .await;
    wait_for("the pooled transaction", 30, || async {
        w.pending().await >= 1
    })
    .await;
    // A moment for the broadcast of the bytes just recorded.
    tokio::time::sleep(Duration::from_millis(300)).await;
    task.abort();
    let _ = task.await;
    read_record(&w.records(), job, key, nonce).unwrap()
}

/// Several keys carry concurrent sessions, one each. The staked key tops a key below its floor up
/// to the top-up level, and not while a transaction of its own waits.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs anvil"]
async fn several_keys_carry_concurrent_sessions() {
    let w = World::new("keys").await;
    let probe = Probe::new(3_600);
    let pool = Arc::new(
        UploaderPool::new(
            &w.client,
            policy(3, Backlog::Known(0)),
            Some(w.records()),
            probe.probe(),
        )
        .unwrap(),
    );
    assert_eq!(pool.addresses().len(), 3);
    // Above the floor, below the top-up level: no top-up.
    let half = U256::from(pool.policy().top_up_wei / 2);
    for a in pool.addresses() {
        rpc(&w.provider, "anvil_setBalance", json!([a, half])).await;
    }
    let sessions = [session("a", false), session("b", true), session("c", false)];
    let ups = futures::future::join_all(sessions.iter().map(|s| {
        let pool = pool.clone();
        async move { pool.upload(s).await }
    }))
    .await;
    let mut froms = Vec::new();
    let mut spans = Vec::new();
    for (s, up) in sessions.iter().zip(ups) {
        let up = up.unwrap_or_else(|e| panic!("{e:#}"));
        assert!(!up.already_verified);
        assert_ne!(w.fact(s.claim).await, 0);
        assert_eq!(w.done(s.session_id()).await, ALL_QUERIES);
        assert_eq!(up.txs.len(), if s.withheld_last { 4 } else { 3 });
        let from = up.txs[0].from;
        assert!(up.txs.iter().all(|t| t.from == from), "one key per session");
        if s.withheld_last {
            assert!(up.txs.last().unwrap().what.contains("final chunk"));
        }
        froms.push(from);
        spans.push((up.txs[0].block, up.txs.last().unwrap().block));
    }
    froms.sort();
    froms.dedup();
    assert_eq!(froms.len(), 3, "three keys");
    // The sessions ran at once, not one after another.
    let latest_start = spans.iter().map(|s| s.0).max().unwrap();
    let earliest_end = spans.iter().map(|s| s.1).min().unwrap();
    assert!(latest_start <= earliest_end, "sessions overlap: {spans:?}");
    assert_eq!(w.nonce(w.client.address).await, 0, "no top-up");

    // An empty key: topped up to the top-up level, but only once the staked key's own pending
    // transaction is mined.
    let key0 = pool.addresses()[0];
    rpc(&w.provider, "anvil_setBalance", json!([key0, "0x0"])).await;
    w.mining(false).await;
    let staked: PrivateKeySigner = KEY.parse().unwrap();
    let wallet = alloy::network::EthereumWallet::from(staked);
    let sender = ProviderBuilder::new()
        .wallet(wallet)
        .connect_http(w._anvil.url.parse().unwrap());
    let pending = sender
        .send_transaction(
            alloy::rpc::types::TransactionRequest::default()
                .to(Address::repeat_byte(0xee))
                .value(U256::from(1u64))
                .nonce(0)
                .gas_limit(21_000)
                .max_fee_per_gas(10_000_000_000)
                .max_priority_fee_per_gas(1_000_000),
        )
        .await
        .unwrap();
    let held = *pending.tx_hash();
    let task = {
        let pool = pool.clone();
        tokio::spawn(async move { pool.upload(&session("d", false)).await })
    };
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(
        w.pending().await,
        1,
        "only the staked key's own transaction waits"
    );
    w.mining(true).await;
    let up = task.await.unwrap().unwrap();
    assert_eq!(up.txs.len(), 4);
    assert_eq!(up.txs[0].from, key0);
    let mined = w.txs_from(w.client.address).await;
    assert_eq!(*mined[&0].inner.tx_hash(), held);
    assert_eq!(mined[&1].to(), Some(key0), "the top-up came after it");
    assert_eq!(mined[&1].value(), U256::from(pool.policy().top_up_wei));
    let b = w.provider.get_balance(key0).await.unwrap();
    assert!(b >= U256::from(pool.floor_wei(0)) && b < U256::from(pool.policy().top_up_wei));

    // Every mined session transaction is the one its key recorded at that nonce.
    let recs = record::scan(&w.records());
    for a in pool.addresses() {
        for (n, t) in w.txs_from(*a).await {
            let rec = recs
                .iter()
                .find(|r| r.key == *a && r.nonce == n)
                .unwrap_or_else(|| panic!("no record of {a} at {n}"));
            assert_eq!(rec.hash(), *t.inner.tx_hash());
        }
    }
}

/// The keys' funding as the claim gate reads it: read, topped up from the staked key in the
/// background (a key below the floor up to the top-up level), but not while a transaction of the
/// staked key's own waits, and without waiting for it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs anvil"]
async fn funding_is_read_and_topped_up_in_the_background() {
    let w = World::new("funding").await;
    let probe = Probe::new(3_600);
    let pool =
        UploaderPool::new(&w.client, policy(2, Backlog::Known(0)), None, probe.probe()).unwrap();
    let f = pool.refresh_funding(false).await.unwrap();
    assert_eq!((f.keys, f.ready, f.least_wei), (2, 0, 0));
    assert!(f.floor_wei >= 2 * f.session_wei && f.session_wei > 0);
    assert_eq!(pool.funding(), Some(f));

    // A staked-key transaction waits in the pool: no top-up now, and no wait for it.
    w.mining(false).await;
    let staked: PrivateKeySigner = KEY.parse().unwrap();
    let sender = ProviderBuilder::new()
        .wallet(alloy::network::EthereumWallet::from(staked))
        .connect_http(w._anvil.url.parse().unwrap());
    let _pending = sender
        .send_transaction(
            alloy::rpc::types::TransactionRequest::default()
                .to(Address::repeat_byte(0xee))
                .value(U256::from(1u64))
                .nonce(0)
                .gas_limit(21_000)
                .max_fee_per_gas(10_000_000_000)
                .max_priority_fee_per_gas(1_000_000),
        )
        .await
        .unwrap();
    let started = Instant::now();
    let f = pool.refresh_funding(true).await.unwrap();
    assert_eq!(f.ready, 0);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "it did not wait"
    );
    assert_eq!(w.pending().await, 1);

    // Idle: both keys topped up to the top-up level, one transfer each.
    w.mining(true).await;
    wait_for("the staked key's transaction", 30, || async {
        w.nonce(w.client.address).await == 1
    })
    .await;
    let f = pool.refresh_funding(true).await.unwrap();
    assert_eq!(f.ready, 2, "{f:?}");
    assert_eq!(f.least_wei, pool.policy().top_up_wei);
    assert_eq!(w.nonce(w.client.address).await, 3);
    // Funded: nothing more is sent.
    pool.refresh_funding(true).await.unwrap();
    assert_eq!(w.nonce(w.client.address).await, 3);
}

/// A session goes to a key last seen holding a session's worth before an empty one, so it waits
/// on no top-up while a funded key is free.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs anvil"]
async fn a_session_takes_a_funded_key_first() {
    let w = World::new("funded-first").await;
    let probe = Probe::new(3_600);
    let pool =
        UploaderPool::new(&w.client, policy(3, Backlog::Known(0)), None, probe.probe()).unwrap();
    // Only the last key holds anything; the read records each key's balance.
    let funded = pool.addresses()[2];
    let half = U256::from(pool.policy().top_up_wei / 2);
    rpc(&w.provider, "anvil_setBalance", json!([funded, half])).await;
    let f = pool.refresh_funding(false).await.unwrap();
    assert_eq!(f.ready, 1);
    let up = pool.upload(&session("funded-first", false)).await.unwrap();
    assert_eq!(up.txs.len(), 4);
    assert!(up.txs.iter().all(|t| t.from == funded), "{:?}", up.txs);
    assert_eq!(w.nonce(w.client.address).await, 0, "no top-up");
}

/// Two jobs of one claim (FULL and FIELDS on the same statement) at once: the second waits for
/// the first's session and finds the fact, sending nothing, though another key is free.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs anvil"]
async fn jobs_of_one_claim_upload_one_session() {
    let w = World::new("one-claim").await;
    let probe = Probe::new(3_600);
    let pool = Arc::new(
        UploaderPool::new(&w.client, policy(2, Backlog::Known(0)), None, probe.probe()).unwrap(),
    );
    let half = U256::from(pool.policy().top_up_wei / 2);
    for a in pool.addresses() {
        rpc(&w.provider, "anvil_setBalance", json!([a, half])).await;
    }
    let claim = keccak256(b"one statement");
    let a = session_for_claim("one-claim-a", claim, false);
    let b = session_for_claim("one-claim-b", claim, false);
    assert_ne!(a.session_id(), b.session_id());
    let (ua, ub) = tokio::join!(pool.upload(&a), pool.upload(&b));
    let (ua, ub) = (ua.unwrap(), ub.unwrap());
    let (sent, skipped) = if ua.txs.is_empty() {
        (ub, ua)
    } else {
        (ua, ub)
    };
    assert_eq!(sent.txs.len(), 4);
    assert!(skipped.already_verified && skipped.txs.is_empty());
    assert_eq!(skipped.fact_block, sent.fact_block);
    assert_ne!(w.fact(claim).await, 0);
    assert_eq!(
        w.done(if sent.session_id == a.session_id() {
            b.session_id()
        } else {
            a.session_id()
        })
        .await,
        0,
        "the other seal's session was never opened"
    );
}

/// A crash with a session transaction recorded but never reaching the node, then with one still
/// pooled: the restarted pool broadcasts the recorded bytes again before anything else, and the
/// session resumes from chain state.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs anvil"]
async fn a_restart_sends_the_recorded_transaction_again() {
    let w = World::new("restart").await;
    let probe = Probe::new(3_600);
    let s = session("restart", false);
    let pool = Arc::new(
        UploaderPool::new(
            &w.client,
            policy(1, Backlog::Known(0)),
            Some(w.records()),
            probe.probe(),
        )
        .unwrap(),
    );
    let key = pool.addresses()[0];
    // The second lock read is the opening's: stop mining there, so it stays pooled.
    let p = w.provider.clone();
    probe.on_read(move |n| {
        let p = p.clone();
        Box::pin(async move {
            if n == 2 {
                rpc(&p, "evm_setIntervalMining", json!([0])).await;
            }
        })
    });
    let open = crash_while_pending(&w, pool, &s, key, 0).await;
    assert_eq!(open.kind, TxKind::Open);
    // As if the broadcast never reached the node.
    rpc(&w.provider, "anvil_dropTransaction", json!([open.hash()])).await;
    assert_eq!(w.pending().await, 0);
    w.mining(true).await;
    *probe.hook.lock().unwrap() = None;

    let pool = Arc::new(
        UploaderPool::new(
            &w.client,
            policy(2, Backlog::Known(0)),
            Some(w.records()),
            probe.probe(),
        )
        .unwrap(),
    );
    assert!(pool.recorded().iter().any(|r| r.nonce == 0 && r.key == key));
    // The restart's settling and the resumed session at once (as a miner does), resumed by another
    // job of the claim (whichever leads after a restart): the session waits for the key holding
    // its recorded opening rather than opening it again from the other key.
    let mut other_job = s.clone();
    other_job.job_id = keccak256(b"another job of the same claim");
    let (_, up) = tokio::join!(pool.recover(), pool.upload(&other_job));
    assert_eq!(w.nonce(key).await, 4);
    let mined = w.txs_from(key).await;
    assert_eq!(
        *mined[&0].inner.tx_hash(),
        open.hash(),
        "the recorded bytes, again"
    );
    // Resume: the session is open, so only the chunks go, from nonce 1, on the same key.
    let up = up.unwrap();
    assert_eq!(up.txs.len(), 3, "{:?}", up.txs);
    assert_eq!(up.txs[0].nonce, 1);
    assert!(up.txs.iter().all(|t| t.from == key));
    assert!(w.txs_from(pool.addresses()[1]).await.is_empty());
    assert_ne!(w.fact(s.claim).await, 0);

    // Second crash: a chunk still pooled when the process ends.
    let s2 = session("restart-2", true);
    let p = w.provider.clone();
    let base = probe.calls.load(Ordering::SeqCst);
    probe.on_read(move |n| {
        let p = p.clone();
        Box::pin(async move {
            // upload's first read, the opening's, then the first chunk's.
            if n == base + 3 {
                rpc(&p, "evm_setIntervalMining", json!([0])).await;
            }
        })
    });
    let chunk = crash_while_pending(&w, pool, &s2, key, 5).await;
    assert_eq!(chunk.kind, TxKind::Chunk);
    *probe.hook.lock().unwrap() = None;
    let pool = Arc::new(
        UploaderPool::new(
            &w.client,
            policy(1, Backlog::Known(0)),
            Some(w.records()),
            probe.probe(),
        )
        .unwrap(),
    );
    let recover = {
        let pool = pool.clone();
        tokio::spawn(async move { pool.recover().await })
    };
    tokio::time::sleep(Duration::from_secs(2)).await;
    w.mining(true).await;
    recover.await.unwrap();
    let mined = w.txs_from(key).await;
    assert_eq!(*mined[&5].inner.tx_hash(), chunk.hash());
    let up = pool.upload(&s2).await.unwrap();
    assert_eq!(up.txs.len(), 1, "only the other chunk: {:?}", up.txs);
    assert_eq!(up.txs[0].nonce, 6);
    assert_ne!(w.fact(s2.claim).await, 0);
    // Nothing else was ever mined at a recorded nonce.
    for (n, t) in w.txs_from(key).await {
        let rec = record::scan(&w.records())
            .into_iter()
            .find(|r| r.key == key && r.nonce == n)
            .unwrap_or_else(|| panic!("no record at {n}"));
        assert_eq!(rec.hash(), *t.inner.tx_hash(), "nonce {n}");
    }
}

/// Crash right after the withheld final chunk is recorded (mining paused at its lock read).
async fn crash_at_the_final_chunk(w: &World, probe: &Probe, s: &Session) -> TxRecord {
    let pool = Arc::new(
        UploaderPool::new(
            &w.client,
            policy(1, Backlog::Known(0)),
            Some(w.records()),
            probe.probe(),
        )
        .unwrap(),
    );
    let key = pool.addresses()[0];
    let (p, client, sid) = (w.provider.clone(), w.client.clone(), s.session_id());
    probe.on_read(move |_| {
        let (p, client) = (p.clone(), client.clone());
        Box::pin(async move {
            let done = session_state(&client, FACTS, sid, None).await.unwrap().1;
            if done == ALL_QUERIES & !FINAL_BIT {
                rpc(&p, "evm_setIntervalMining", json!([0])).await;
            }
        })
    });
    let start = w.nonce(key).await;
    let rec = crash_while_pending(w, pool, s, key, start + 3).await;
    *probe.hook.lock().unwrap() = None;
    assert_eq!(rec.kind, TxKind::Final);
    assert_eq!(rec.mask, FINAL_BIT);
    rec
}

/// A recorded final chunk goes again only while the lock is ours (dropped from the node: sent
/// again; still pooled with the lock lost: displaced by a self-transfer, its opening never mined).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs anvil"]
async fn a_recorded_final_chunk_goes_again_only_while_the_lock_is_ours() {
    let w = World::new("final").await;
    let probe = Probe::new(3_600);
    // Dropped, lock ours: sent again, the fact follows.
    let s = session("final-ours", false);
    let rec = crash_at_the_final_chunk(&w, &probe, &s).await;
    rpc(&w.provider, "anvil_dropTransaction", json!([rec.hash()])).await;
    w.mining(true).await;
    let pool = UploaderPool::new(
        &w.client,
        policy(1, Backlog::Known(0)),
        Some(w.records()),
        probe.probe(),
    )
    .unwrap();
    pool.recover().await;
    assert_eq!(
        *w.txs_from(rec.key).await[&rec.nonce].inner.tx_hash(),
        rec.hash()
    );
    assert_eq!(w.done(s.session_id()).await, ALL_QUERIES);
    assert_ne!(w.fact(s.claim).await, 0);

    // Still pooled, and the lock is gone: a self-transfer outbids it at its nonce.
    let s = session("final-lost", false);
    let rec = crash_at_the_final_chunk(&w, &probe, &s).await;
    probe.set(|v| v.ours = false);
    let pool = Arc::new(
        UploaderPool::new(
            &w.client,
            policy(1, Backlog::Known(0)),
            Some(w.records()),
            probe.probe(),
        )
        .unwrap(),
    );
    let recover = {
        let pool = pool.clone();
        tokio::spawn(async move { pool.recover().await })
    };
    // The fill is recorded at that nonce before its broadcast; then blocks resume.
    let root = w.records();
    wait_for("the self-transfer's record", 60, || {
        let root = root.clone();
        let rec = rec.clone();
        async move {
            read_record(&root, rec.job_id, rec.key, rec.nonce)
                .is_some_and(|r| r.kind == TxKind::Fill)
        }
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    w.mining(true).await;
    recover.await.unwrap();
    let t = &w.txs_from(rec.key).await[&rec.nonce];
    assert_eq!(
        t.to(),
        Some(rec.key),
        "a self-transfer took the final chunk's nonce"
    );
    assert!(t.input().is_empty());
    assert_eq!(w.done(s.session_id()).await, ALL_QUERIES & !FINAL_BIT);
    assert_eq!(w.fact(s.claim).await, 0);
    // And the lock being gone, the session does not go on.
    let e = pool.upload(&s).await.unwrap_err();
    assert!(matches!(stop_of(&e), Some(UploadStop::LockLost)), "{e:#}");
}

/// Chunk sizes follow the live cap; an unknown reading plans 2-query chunks; a cap below the
/// opening holds the session with nothing sent.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs anvil"]
async fn chunk_sizes_follow_the_live_da_cap() {
    let w = World::new("bands").await;
    let probe = Probe::new(3_600);
    // The measured backlog whose live cap (at the batcher's view) is `cap`.
    let backlog_for = |cap: u64| -> u64 {
        let mut b = 3_200_000u64;
        while live_tx_cap(batcher_view(b)).is_none_or(|c| c > cap) {
            b += 10_000;
        }
        b
    };
    let est = |queries: usize| da_bytes_upper_bound(queries * STRIDE + 300);
    let s = session("bands-4", false);
    let open_est = da_bytes_upper_bound(FIXED_LEN + 200);
    // Between a 4-query chunk and an 8-query one.
    let cap = (est(4) + est(8)) / 2;
    assert!(est(4) < cap && cap < est(8) && open_est < cap);
    let pool = UploaderPool::new(
        &w.client,
        policy(1, Backlog::Known(backlog_for(cap))),
        None,
        probe.probe(),
    )
    .unwrap();
    let up = pool.upload(&s).await.unwrap();
    assert_eq!(
        up.txs.len(),
        6,
        "open, 4 chunks of 4, the final: {:?}",
        up.txs
    );
    assert!(up.txs.last().unwrap().what.contains("final chunk"));
    for t in &up.txs[1..5] {
        assert!(t.what.contains("(4 queries)"), "{}", t.what);
    }
    assert_ne!(w.fact(s.claim).await, 0);

    // Unknown: the deepest band, 2-query chunks.
    let s = session("bands-unknown", true);
    let pool =
        UploaderPool::new(&w.client, policy(1, Backlog::Unknown), None, probe.probe()).unwrap();
    let up = pool.upload(&s).await.unwrap();
    assert_eq!(up.txs.len(), 10, "{:?}", up.txs);
    assert!(up.txs[1..]
        .iter()
        .all(|t| t.what.contains("(2 queries)") || t.what.contains("(1 queries)")));
    assert_ne!(w.fact(s.claim).await, 0);

    // A cap below the opening: the session waits and sends nothing.
    let s = session("bands-hold", false);
    let pool = UploaderPool::new(
        &w.client,
        policy(2, Backlog::Known(backlog_for(open_est / 2))),
        None,
        probe.probe(),
    )
    .unwrap();
    let mut before = Vec::new();
    for a in pool.addresses() {
        before.push(w.nonce(*a).await);
    }
    let held = tokio::time::timeout(Duration::from_secs(20), pool.upload(&s)).await;
    assert!(held.is_err(), "still waiting");
    for (a, n) in pool.addresses().iter().zip(before) {
        assert_eq!(w.nonce(*a).await, n, "nothing sent from {a}");
    }
    assert_eq!(w.done(s.session_id()).await, 0);
}

/// The deadline exit: a final chunk still pending 2 blocks before the exit point is displaced by a
/// self-transfer at its nonce, and the upload ends with `DeadlineExit`, the opening never mined.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs anvil"]
async fn the_deadline_exit_displaces_a_pending_final_chunk() {
    let w = World::new("exit").await;
    // Fund the key first, so the session's own clock starts at its first transaction.
    let warm = Probe::new(3_600);
    let pool =
        UploaderPool::new(&w.client, policy(1, Backlog::Known(0)), None, warm.probe()).unwrap();
    pool.upload(&session("exit-warm", true)).await.unwrap();
    let key = pool.addresses()[0];
    drop(pool);

    // The final chunk needs 144 s before the exit point (24 s after the cutoff here: no release
    // budget): the first three transactions get 25 s.
    let probe = Probe::new(24 + 144 + 25);
    let s = session("exit", false);
    let (p, client, sid) = (w.provider.clone(), w.client.clone(), s.session_id());
    probe.on_read(move |_| {
        let (p, client) = (p.clone(), client.clone());
        Box::pin(async move {
            let done = session_state(&client, FACTS, sid, None).await.unwrap().1;
            if done == ALL_QUERIES & !FINAL_BIT {
                // Pause, let the final chunk into the pool, then make blocks too small for it.
                rpc(&p, "evm_setIntervalMining", json!([0])).await;
                let p2 = p.clone();
                tokio::spawn(async move {
                    loop {
                        let v = rpc(&p2, "txpool_status", json!([])).await;
                        if v["pending"].as_str() != Some("0x0") {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    rpc(&p2, "anvil_setBlockGasLimit", json!(["0x7a120"])).await;
                    rpc(&p2, "evm_setIntervalMining", json!([1])).await;
                });
            }
        })
    });
    let mut pol = policy(1, Backlog::Known(0));
    pol.final_chunk_margin_secs = 1;
    let pool = UploaderPool::new(&w.client, pol, Some(w.records()), probe.probe()).unwrap();
    let started = Instant::now();
    let e = pool.upload(&s).await.unwrap_err();
    assert!(
        matches!(stop_of(&e), Some(UploadStop::DeadlineExit(_))),
        "{e:#}"
    );
    eprintln!(
        "deadline exit after {:.0}s: {e:#}",
        started.elapsed().as_secs_f64()
    );
    let mined = w.txs_from(key).await;
    let (n, last) = mined.iter().next_back().unwrap();
    assert_eq!(last.to(), Some(key), "a self-transfer at nonce {n}");
    let rec = read_record(&w.records(), s.job_id, key, *n).unwrap();
    assert_eq!(rec.kind, TxKind::Fill);
    assert_eq!(w.done(sid).await, ALL_QUERIES & !FINAL_BIT);
    assert_eq!(w.fact(s.claim).await, 0);
}

/// A chunk kept out of blocks for 5 blocks moves to the fixed rung (trigger iii) and the session
/// still completes once blocks have room again.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs anvil"]
async fn a_transaction_kept_out_of_blocks_climbs_the_ladder() {
    let w = World::new("ladder").await;
    let probe = Probe::new(3_600);
    let s = session("ladder", true);
    let (p, client, sid) = (w.provider.clone(), w.client.clone(), s.session_id());
    let fired = Arc::new(AtomicUsize::new(0));
    let f2 = fired.clone();
    probe.on_read(move |_| {
        let (p, client, f2) = (p.clone(), client.clone(), f2.clone());
        Box::pin(async move {
            let (blob, done) = session_state(&client, FACTS, sid, None).await.unwrap();
            if blob != Address::ZERO && done == 0 && f2.fetch_add(1, Ordering::SeqCst) == 0 {
                rpc(&p, "evm_setIntervalMining", json!([0])).await;
                let p2 = p.clone();
                tokio::spawn(async move {
                    loop {
                        let v = rpc(&p2, "txpool_status", json!([])).await;
                        if v["pending"].as_str() != Some("0x0") {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    rpc(&p2, "anvil_setBlockGasLimit", json!(["0x1e8480"])).await;
                    rpc(&p2, "evm_setIntervalMining", json!([1])).await;
                });
            }
        })
    });
    let pool = Arc::new(
        UploaderPool::new(
            &w.client,
            policy(1, Backlog::Known(0)),
            Some(w.records()),
            probe.probe(),
        )
        .unwrap(),
    );
    let key = pool.addresses()[0];
    let task = {
        let (pool, s) = (pool.clone(), s.clone());
        tokio::spawn(async move { pool.upload(&s).await })
    };
    // The first chunk is at nonce 1 (the opening at 0): wait for it to be re-signed above the
    // start tip, then give blocks room again.
    let root = w.records();
    let job = s.job_id;
    wait_for("a replacement at the fixed rung", 90, || {
        let root = root.clone();
        async move {
            read_record(&root, job, key, 1)
                .and_then(|r| r.fees().ok())
                .is_some_and(|(tip, _)| tip >= 10_000_000)
        }
    })
    .await;
    rpc(&w.provider, "anvil_setBlockGasLimit", json!(["0x1c9c380"])).await;
    let up = task.await.unwrap().unwrap();
    assert_eq!(up.txs.len(), 3);
    assert_ne!(w.fact(s.claim).await, 0);
}
