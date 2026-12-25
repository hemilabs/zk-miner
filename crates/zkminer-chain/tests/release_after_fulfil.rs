//! A release whose lock ended in a fulfil of ours.
//!
//! The lifecycle hands a published-but-unconfirmed fulfil to the release at its release point, and
//! the release takes the fulfil's nonce to displace it there. When that fulfil mines first, the job
//! is Fulfilled and still names this key as its prover: nothing is left to release, every
//! `releaseJob` is refused (`JobNotLocked`), and the nonce the fulfil used is spent. The release must
//! say the lock ended paid, send nothing more, and never offer that nonce again.
//!
//! These drive the REAL `ChainClient` against a loopback JSON-RPC stub.

use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering},
    Arc, Mutex,
};

use alloy::primitives::{address, keccak256, Address, B256};
use alloy::sol_types::{SolCall, SolError, SolValue};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use zkminer_chain::client::ChainClient;
use zkminer_chain::jobs::{ReleaseEnd, JOB_STATUS_FULFILLED, JOB_STATUS_LOCKED};
use zkminer_contracts::bindings::{
    IHemiProveAux, IHemiProveErrors, IHemiProveFulfill, JobStatusView,
};

const CHAIN_ID: u64 = 743111;
/// anvil's first dev key (address 0xf39F…2266); the stub's chain is not a real one.
const KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
/// The account's transaction count before anything is sent.
const N: u64 = 100;
const HEAD: u64 = 0x100;
const JOB: B256 = B256::repeat_byte(0x22);

struct Stub {
    us: Address,
    /// The account's mined (and pending) transaction count.
    mined: AtomicU64,
    /// The job's status, and whether its prover is this key (`jobs()` and the view agree).
    status: AtomicU8,
    ours: AtomicBool,
    /// Whether `getJobStatusView` answers (an unreadable view leaves the ladder blind).
    view_readable: AtomicBool,
    /// Whether the release's gas estimate reverts `JobNotLocked` (a node estimating a release of a
    /// Fulfilled job) or passes (an estimate made before the fulfil mined).
    estimate_reverts: AtomicBool,
    /// Raw transactions accepted, by hash.
    sent: Mutex<Vec<B256>>,
}

fn reply(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_error(id: Value, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": message } })
}

fn revert(id: Value, data: Vec<u8>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": 3,
            "message": "execution reverted",
            "data": format!("0x{}", alloy::hex::encode(data)),
        }
    })
}

fn hex_u64(v: u64) -> Value {
    json!(format!("0x{v:x}"))
}

fn job_not_locked() -> Vec<u8> {
    IHemiProveErrors::JobNotLocked { jobId: JOB }.abi_encode()
}

/// The 27-word `jobs()` return with `status` and `prover` set.
fn job_words(status: u8, prover: Address) -> Value {
    let mut out = vec![0u8; 27 * 32];
    out[32 + 31] = status;
    out[8 * 32 + 12..9 * 32].copy_from_slice(prover.as_slice());
    json!(format!("0x{}", alloy::hex::encode(out)))
}

fn view(status: u8, prover: Address) -> Value {
    use alloy::primitives::aliases::{U40, U96};
    let v = JobStatusView {
        status,
        caller: Address::ZERO,
        prover,
        currentAuctionPrice: U96::ZERO,
        depositedAmount: U96::ZERO,
        bonusAmount: U96::ZERO,
        settledPrice: U96::ZERO,
        speedPremium: U96::ZERO,
        lockDeadline: U40::ZERO,
        timeRemaining: U40::ZERO,
        auctionTimeElapsed: U40::ZERO,
        rampUpPeriod: U40::ZERO,
        reopenCount: 0,
        callbackRejections: 0,
        proofSystemId: B256::ZERO,
        descriptorHash: B256::ZERO,
        currentBidder: Address::ZERO,
        currentBid: U96::ZERO,
        bidDeadline: U40::ZERO,
        expectedCycles: 0,
        verifierTrust: 0,
        slashOpensAt: U40::ZERO,
    };
    json!(format!("0x{}", alloy::hex::encode(v.abi_encode())))
}

/// A mined receipt for `hash`, reverted.
fn reverted_receipt(hash: &str) -> Value {
    json!({
        "transactionHash": hash,
        "transactionIndex": "0x0",
        "blockHash": "0x1111111111111111111111111111111111111111111111111111111111111111",
        "blockNumber": hex_u64(HEAD),
        "from": "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
        "to": "0x00000000000000000000000000000000000000cc",
        "cumulativeGasUsed": "0x186a0",
        "gasUsed": "0x186a0",
        "effectiveGasPrice": "0x3b9aca00",
        "contractAddress": Value::Null,
        "logs": [],
        "logsBloom": format!("0x{}", "00".repeat(256)),
        "status": "0x0",
        "type": "0x2",
    })
}

fn handle(req: &Value, stub: &Stub) -> Value {
    let id = req["id"].clone();
    let params = &req["params"];
    let prover = || {
        if stub.ours.load(Ordering::SeqCst) {
            stub.us
        } else {
            Address::ZERO
        }
    };
    match req["method"].as_str().unwrap_or_default() {
        "eth_chainId" => reply(id, hex_u64(CHAIN_ID)),
        "eth_blockNumber" => reply(id, hex_u64(HEAD)),
        "eth_gasPrice" | "eth_maxPriorityFeePerGas" => reply(id, json!("0x3b9aca00")),
        "eth_getBalance" => reply(id, json!("0xde0b6b3a7640000")),
        "eth_getTransactionCount" => reply(id, hex_u64(stub.mined.load(Ordering::SeqCst))),
        "eth_estimateGas" => {
            if stub.estimate_reverts.load(Ordering::SeqCst) {
                revert(id, job_not_locked())
            } else {
                reply(id, json!("0x186a0"))
            }
        }
        "eth_sendRawTransaction" => {
            let raw = params[0].as_str().unwrap_or_default();
            let bytes = alloy::hex::decode(raw.trim_start_matches("0x")).unwrap_or_default();
            let hash = keccak256(&bytes);
            stub.sent.lock().unwrap().push(hash);
            // A mined transaction spends its nonce.
            stub.mined.fetch_add(1, Ordering::SeqCst);
            reply(id, json!(format!("{hash:#x}")))
        }
        "eth_getTransactionReceipt" => {
            let hash = params[0].as_str().unwrap_or_default();
            reply(id, reverted_receipt(hash))
        }
        "eth_call" => {
            let input = params[0]["input"]
                .as_str()
                .or_else(|| params[0]["data"].as_str())
                .unwrap_or_default()
                .trim_start_matches("0x")
                .to_string();
            let is = |selector: [u8; 4]| input.starts_with(&alloy::hex::encode(selector));
            if is(IHemiProveAux::jobsCall::SELECTOR) {
                reply(id, job_words(stub.status.load(Ordering::SeqCst), prover()))
            } else if is(IHemiProveAux::getJobStatusViewCall::SELECTOR) {
                if stub.view_readable.load(Ordering::SeqCst) {
                    reply(id, view(stub.status.load(Ordering::SeqCst), prover()))
                } else {
                    rpc_error(id, "upstream request timed out")
                }
            } else if is(IHemiProveFulfill::releaseJobCall::SELECTOR) {
                // The replay of a mined release.
                revert(id, job_not_locked())
            } else {
                rpc_error(id, "the stub does not answer this read")
            }
        }
        _ => rpc_error(id, "method not served by the stub"),
    }
}

async fn start_stub(stub: Arc<Stub>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let stub = stub.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                loop {
                    let mut chunk = [0u8; 4096];
                    let n = match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&buf[..hdr_end]).to_lowercase();
                    let len: usize = head
                        .split("content-length:")
                        .nth(1)
                        .and_then(|s| s.split("\r\n").next())
                        .and_then(|s| s.trim().parse().ok())
                        .unwrap_or(0);
                    if buf.len() < hdr_end + 4 + len {
                        continue;
                    }
                    let body: Value =
                        serde_json::from_slice(&buf[hdr_end + 4..hdr_end + 4 + len]).unwrap();
                    let resp = match &body {
                        Value::Array(reqs) => {
                            Value::Array(reqs.iter().map(|r| handle(r, &stub)).collect())
                        }
                        r => handle(r, &stub),
                    };
                    let out = serde_json::to_vec(&resp).unwrap();
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                        out.len()
                    );
                    if sock.write_all(hdr.as_bytes()).await.is_err()
                        || sock.write_all(&out).await.is_err()
                    {
                        return;
                    }
                    buf.drain(..hdr_end + 4 + len);
                }
            });
        }
    });
    url
}

fn config(rpc_url: &str) -> zkminer_config::ZkMinerConfig {
    let fmt = |a: Address| format!("{a:#x}");
    let mut c = zkminer_config::ZkMinerConfig::default();
    c.chain.rpc_url = rpc_url.to_string();
    c.chain.chain_id = CHAIN_ID;
    c.contracts.hemi_prove = fmt(address!("00000000000000000000000000000000000000CC"));
    c.contracts.hemi_prove_staking = fmt(address!("00000000000000000000000000000000000000BB"));
    c.contracts.hemi_prove_registry = fmt(address!("00000000000000000000000000000000000000DD"));
    c.contracts.hemi_token = fmt(address!("00000000000000000000000000000000000000AA"));
    c
}

async fn client() -> (ChainClient, Arc<Stub>) {
    let signer: alloy::signers::local::PrivateKeySigner = KEY.parse().unwrap();
    let stub = Arc::new(Stub {
        us: signer.address(),
        mined: AtomicU64::new(N),
        status: AtomicU8::new(JOB_STATUS_LOCKED),
        ours: AtomicBool::new(true),
        view_readable: AtomicBool::new(true),
        estimate_reverts: AtomicBool::new(true),
        sent: Mutex::new(Vec::new()),
    });
    let url = start_stub(stub.clone()).await;
    let client = ChainClient::new(&config(&url), signer).await.unwrap();
    (client, stub)
}

const GWEI: u128 = 1_000_000_000;

/// The fulfil the release was to displace at its nonce mined first: the release ends the lock as
/// fulfilled, sends nothing, and the nonce that fulfil used is spent, not recycled.
#[tokio::test(flavor = "multi_thread")]
async fn a_release_whose_fulfil_mined_first_ends_fulfilled_and_keeps_its_nonce_spent() {
    let (client, stub) = client().await;
    // The fulfil of this job went out at N and was handed to the release.
    let nonce = client.reserve_nonce().await.unwrap();
    assert_eq!(nonce, N);
    client.note_broadcast_fee(nonce, GWEI, 3 * GWEI, 3 * GWEI);
    client.stash_abandoned_nonce(JOB, nonce);
    // ...and mined, settling the job, before the release's first read.
    stub.mined.store(N + 1, Ordering::SeqCst);
    stub.status.store(JOB_STATUS_FULFILLED, Ordering::SeqCst);

    let end = client
        .release_job(JOB)
        .await
        .expect("a job Fulfilled by this key is the end of the lock, not a failed release");
    assert_eq!(end, ReleaseEnd::FulfilledByUs);
    assert!(
        stub.sent.lock().unwrap().is_empty(),
        "a release was sent for a job already fulfilled"
    );
    assert!(
        !client.nonce_is_freed(nonce),
        "the nonce the fulfil was mined at was offered again: the next send would meet 'nonce too \
         low'"
    );
    assert_eq!(
        client.reserve_nonce().await.unwrap(),
        N + 1,
        "the next reservation follows the mined fulfil"
    );
}

/// A release that started blind (the view unreadable) and was mined as a `JobNotLocked` revert
/// because a fulfil of ours settled the job: the lock ended paid, not "release failed".
#[tokio::test(flavor = "multi_thread")]
async fn a_release_refused_because_our_fulfil_settled_the_job_ends_fulfilled() {
    let (client, stub) = client().await;
    stub.view_readable.store(false, Ordering::SeqCst);
    stub.estimate_reverts.store(false, Ordering::SeqCst);
    stub.status.store(JOB_STATUS_FULFILLED, Ordering::SeqCst);

    let end = client
        .release_job(JOB)
        .await
        .expect("a release refused for a job Fulfilled by this key ends the lock");
    assert_eq!(end, ReleaseEnd::FulfilledByUs);
    assert_eq!(
        stub.sent.lock().unwrap().len(),
        1,
        "one release went out (blind), and nothing after its revert"
    );
}

/// A lock that is still ours is released as before: the ladder does not take a Locked job for a
/// fulfilled one.
#[tokio::test(flavor = "multi_thread")]
async fn a_locked_job_is_not_taken_for_a_fulfilled_one() {
    let (client, stub) = client().await;
    stub.estimate_reverts.store(false, Ordering::SeqCst);
    let out = client.release_job(JOB).await;
    // The stub mines every release as a revert and the job stays Locked: a typed failure.
    let err = out.expect_err("the lock is still ours, so the reverted release is a failure");
    assert!(
        err.downcast_ref::<zkminer_chain::revert::FulfilFailure>()
            .is_some(),
        "{err:#}"
    );
    assert_eq!(stub.sent.lock().unwrap().len(), 1);
}
