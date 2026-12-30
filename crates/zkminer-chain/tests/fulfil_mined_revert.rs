//! A fulfil that is MINED and reverts is not sent again without bound.
//!
//! A mined revert spends its nonce and its gas, and leaves nothing pending: the next fulfil call for
//! the lock sends a NEW transaction. When the endpoint gives no reason for the revert (no revert
//! data from the replay), or the reason is one this miner cannot cure by sending again (the
//! verifier's refusal), the lifecycle kept calling, and every call was another mined transaction,
//! for as long as the lock's window stayed open.
//!
//! These drive the REAL `ChainClient` against a loopback JSON-RPC stub that mines every send as
//! reverted, and count the transactions it accepts while the fulfil is called again and again, as
//! the lifecycle does.

use std::sync::{
    atomic::{AtomicBool, AtomicU8, Ordering},
    Arc, Mutex,
};

use alloy::primitives::{address, keccak256, Address, Bytes, B256};
use alloy::sol_types::{SolCall, SolError};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use zkminer_chain::client::ChainClient;
use zkminer_chain::jobs::{
    HashedFulfil, JOB_STATUS_FULFILLED, JOB_STATUS_LOCKED, JOB_STATUS_OPEN,
    MAX_BLIND_FULFIL_RESENDS, MINED_REVERT_HOLD_NAME,
};
use zkminer_chain::revert::{FulfilClass, FulfilFailure};
use zkminer_contracts::bindings::{
    IHemiProveAux, IHemiProveErrors, IHemiProveFulfill, JobDescriptor,
};

const CHAIN_ID: u64 = 743111;
/// anvil's first dev key (address 0xf39F…2266); the stub's chain is not a real one.
const KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
/// The account's transaction count before the first send.
const N: u64 = 100;
const HEAD: u64 = 0x100;
const JOB: B256 = B256::repeat_byte(0x22);

/// What an `eth_call` of the fulfil (the replay of a mined revert) answers.
#[derive(Clone)]
enum Replay {
    /// An error without revert data (a replica without the block, a provider that strips it).
    NoData,
    /// The call returns cleanly (the state the transaction reverted on has passed).
    Clean,
    /// A revert with this data.
    Reverts(Vec<u8>),
}

struct Stub {
    us: Address,
    /// Hashes of the transactions accepted, in order.
    sent: Mutex<Vec<B256>>,
    replay: Mutex<Replay>,
    /// `jobs()`: the job's status, and whether its prover is this key.
    job: (AtomicU8, AtomicBool),
    /// Whether `paused()` answers (false) or fails.
    governance_readable: AtomicBool,
}

impl Stub {
    fn sends(&self) -> usize {
        self.sent.lock().unwrap().len()
    }
}

fn reply(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_error(id: Value, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": message } })
}

fn hex_u64(v: u64) -> Value {
    json!(format!("0x{v:x}"))
}

/// The 27-word `jobs()` return with `status`, `prover` and the test descriptor's hash set
/// (everything else zero).
fn job_words(status: u8, prover: Address) -> Value {
    let mut out = vec![0u8; 27 * 32];
    out[32 + 31] = status;
    let hash = HashedFulfil::from_descriptor(&descriptor()).descriptor_hash();
    out[4 * 32..5 * 32].copy_from_slice(hash.as_slice());
    out[8 * 32 + 12..9 * 32].copy_from_slice(prover.as_slice());
    json!(format!("0x{}", alloy::hex::encode(out)))
}

/// A mined, REVERTED receipt for `hash`.
fn reverted_receipt(hash: &str) -> Value {
    json!({
        "transactionHash": hash,
        "transactionIndex": "0x0",
        "blockHash": "0x1111111111111111111111111111111111111111111111111111111111111111",
        "blockNumber": hex_u64(HEAD),
        "from": "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
        "to": "0x00000000000000000000000000000000000000cc",
        "cumulativeGasUsed": "0x493e0",
        "gasUsed": "0x493e0",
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
    match req["method"].as_str().unwrap_or_default() {
        "eth_chainId" => reply(id, hex_u64(CHAIN_ID)),
        "eth_blockNumber" => reply(id, hex_u64(HEAD)),
        "eth_gasPrice" | "eth_maxPriorityFeePerGas" => reply(id, json!("0x3b9aca00")),
        "eth_getBalance" => reply(id, json!("0xde0b6b3a7640000")),
        // A release is sent with no explicit gas limit (a fulfil always carries its own).
        "eth_estimateGas" => reply(id, json!("0x186a0")),
        // Every accepted transaction is mined at once.
        "eth_getTransactionCount" => reply(id, hex_u64(N + stub.sends() as u64)),
        "eth_sendRawTransaction" => {
            let raw = params[0].as_str().unwrap_or_default();
            let bytes = alloy::hex::decode(raw.trim_start_matches("0x")).unwrap_or_default();
            let hash = keccak256(&bytes);
            stub.sent.lock().unwrap().push(hash);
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
                let prover = if stub.job.1.load(Ordering::SeqCst) {
                    stub.us
                } else {
                    Address::ZERO
                };
                reply(id, job_words(stub.job.0.load(Ordering::SeqCst), prover))
            } else if is(IHemiProveFulfill::fulfillJobCall::SELECTOR)
                || is(IHemiProveFulfill::fulfillJobHashedCall::SELECTOR)
            {
                match stub.replay.lock().unwrap().clone() {
                    Replay::NoData => rpc_error(id, "header not found"),
                    Replay::Clean => reply(id, json!("0x")),
                    Replay::Reverts(data) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": 3,
                            "message": "execution reverted",
                            "data": format!("0x{}", alloy::hex::encode(data)),
                        }
                    }),
                }
            } else if is(IHemiProveAux::pausedCall::SELECTOR)
                && stub.governance_readable.load(Ordering::SeqCst)
            {
                // Not paused (the job's proof system id is zero: no adapter is read).
                reply(id, json!(format!("0x{}", "00".repeat(32))))
            } else {
                // An unreadable governance state counts as no hold.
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

async fn client_with(replay: Replay) -> (ChainClient, Arc<Stub>) {
    let signer: alloy::signers::local::PrivateKeySigner = KEY.parse().unwrap();
    let stub = Arc::new(Stub {
        us: signer.address(),
        sent: Mutex::new(Vec::new()),
        replay: Mutex::new(replay),
        job: (AtomicU8::new(JOB_STATUS_LOCKED), AtomicBool::new(true)),
        governance_readable: AtomicBool::new(false),
    });
    let url = start_stub(stub.clone()).await;
    let client = ChainClient::new(&config(&url), signer).await.unwrap();
    (client, stub)
}

fn descriptor() -> JobDescriptor {
    JobDescriptor {
        programId: B256::ZERO,
        proofSystemId: B256::ZERO,
        callbackContract: Address::ZERO,
        assignedProver: Address::ZERO,
        tag: B256::ZERO,
        inputData: Bytes::new(),
        callbackExtraData: Bytes::new(),
        extraVerifierData: Bytes::new(),
        expectedJournalHash: B256::ZERO,
        journalFields: B256::ZERO,
    }
}

/// The block of the lock's claim receipt.
const LOCK_BLOCK: u64 = HEAD - 8;

/// One round of the lifecycle's fulfil loop.
async fn fulfil(client: &ChainClient) -> anyhow::Result<()> {
    client
        .fulfill_job(
            JOB,
            descriptor(),
            Bytes::from_static(&[1, 2, 3]),
            Bytes::from_static(&[4, 5, 6]),
            None,
            Some(LOCK_BLOCK),
        )
        .await
}

fn failure(r: anyhow::Result<()>) -> FulfilFailure {
    r.expect_err("the fulfil does not settle")
        .downcast_ref::<FulfilFailure>()
        .expect("a typed fulfil failure")
        .clone()
}

/// The most transactions one lock's fulfil may have mined when none of them settles.
const MOST_SENDS: usize = 1 + MAX_BLIND_FULFIL_RESENDS as usize;

/// The endpoint mines every fulfil as reverted and never says why. The lifecycle calls the fulfil
/// again for as long as the lock's window is open (about 70 rounds in the shortest window, tens of
/// thousands in a 7-day one): the transactions sent must be a small constant, not one per round.
#[tokio::test(flavor = "multi_thread")]
async fn a_revert_with_no_readable_reason_is_sent_again_a_fixed_number_of_times() {
    let (client, stub) = client_with(Replay::NoData).await;
    let mut rounds = Vec::new();
    for _ in 0..12 {
        rounds.push(failure(fulfil(&client).await));
    }
    assert_eq!(
        stub.sends(),
        MOST_SENDS,
        "12 rounds of a fulfil that reverts for no readable reason sent {} transactions",
        stub.sends()
    );
    // While a send is still allowed the failure is the unclassified one it always was, marked as
    // mined so the lifecycle does not take it for a pending transaction to resume at once.
    for f in &rounds[..MOST_SENDS] {
        assert_eq!(f.class, FulfilClass::Unknown, "{f}");
        assert!(f.mined_revert && f.published, "{f:?}");
        assert!(!f.pending_unconfirmed(), "{f:?}");
    }
    // After the last one the fulfil is held unsent: keep the lock, call again later.
    for f in &rounds[MOST_SENDS..] {
        assert_eq!(f.class, FulfilClass::Keep, "{f}");
        assert_eq!(f.error_name, MINED_REVERT_HOLD_NAME, "{f:?}");
        assert!(f.mined_revert, "{f:?}");
    }
    // A hold touches no nonce: the next reservation follows the mined transactions.
    assert_eq!(
        client.reserve_nonce().await.unwrap(),
        N + MOST_SENDS as u64,
        "a held round reserved (and dropped) a nonce"
    );
}

/// A transaction that reverted in its block and replays cleanly afterwards gives no reason either.
#[tokio::test(flavor = "multi_thread")]
async fn a_revert_that_replays_cleanly_is_sent_again_a_fixed_number_of_times() {
    let (client, stub) = client_with(Replay::Clean).await;
    for _ in 0..8 {
        let _ = failure(fulfil(&client).await);
    }
    assert_eq!(stub.sends(), MOST_SENDS);
}

/// The reason is read again before any further send, and a reason read then is acted on as if the
/// first replay had given it: nothing more is sent for a proof the router refuses.
#[tokio::test(flavor = "multi_thread")]
async fn a_reason_read_on_a_later_round_is_returned_without_another_send() {
    let (client, stub) = client_with(Replay::NoData).await;
    let first = failure(fulfil(&client).await);
    assert_eq!(first.class, FulfilClass::Unknown, "{first}");
    assert_eq!(stub.sends(), 1);

    let mismatch = IHemiProveErrors::JournalMismatch {
        expected: B256::ZERO,
        actual: B256::ZERO,
    }
    .abi_encode();
    *stub.replay.lock().unwrap() = Replay::Reverts(mismatch);
    let second = failure(fulfil(&client).await);
    assert_eq!(second.class, FulfilClass::ProofDefect, "{second}");
    assert_eq!(second.error_name, "JournalMismatch");
    assert!(second.mined_revert, "{second:?}");
    assert_eq!(
        stub.sends(),
        1,
        "the reason of the mined revert was readable, yet the fulfil was sent again"
    );
    assert_eq!(client.reserve_nonce().await.unwrap(), N + 1);
}

/// The verifier's refusal is a reason, but not one a second send cures. The lifecycle keeps the
/// lock while it cannot read the governance state that might explain it, and calls again: those
/// sends are bounded the same way, and the refusal keeps coming back (unsent) so the lifecycle
/// releases as soon as it can read that nothing explains it.
#[tokio::test(flavor = "multi_thread")]
async fn a_verifier_refusal_is_sent_again_a_fixed_number_of_times() {
    let refused = IHemiProveErrors::VerifierCallFailed {}.abi_encode();
    let (client, stub) = client_with(Replay::Reverts(refused)).await;
    for round in 0..10 {
        let f = failure(fulfil(&client).await);
        assert_eq!(f.class, FulfilClass::VerifierFailed, "round {round}: {f}");
        assert!(f.mined_revert, "round {round}: {f:?}");
    }
    assert_eq!(
        stub.sends(),
        MOST_SENDS,
        "10 rounds of a fulfil the verifier refuses sent {} transactions",
        stub.sends()
    );
}

/// A held fulfil still follows the job: one settled meanwhile ends the loop, and a lock that is
/// gone is reported as gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_fulfil_still_sees_the_job_settle_or_the_lock_go() {
    let (client, stub) = client_with(Replay::NoData).await;
    for _ in 0..MOST_SENDS + 1 {
        let _ = failure(fulfil(&client).await);
    }
    assert_eq!(stub.sends(), MOST_SENDS);

    stub.job.0.store(JOB_STATUS_OPEN, Ordering::SeqCst);
    stub.job.1.store(false, Ordering::SeqCst);
    let gone = failure(fulfil(&client).await);
    assert_eq!(gone.class, FulfilClass::Stale, "{gone}");

    let (client, stub) = client_with(Replay::NoData).await;
    for _ in 0..MOST_SENDS + 1 {
        let _ = failure(fulfil(&client).await);
    }
    stub.job.0.store(JOB_STATUS_FULFILLED, Ordering::SeqCst);
    fulfil(&client)
        .await
        .expect("the job is Fulfilled by this key");
    assert_eq!(stub.sends(), MOST_SENDS);
}

/// The count is the lock's: a later lock of the same job starts with its own.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_lock_of_the_same_job_is_not_held_by_the_last_one() {
    let (client, stub) = client_with(Replay::NoData).await;
    for _ in 0..MOST_SENDS + 2 {
        let _ = failure(fulfil(&client).await);
    }
    assert_eq!(stub.sends(), MOST_SENDS);
    let relocked = client
        .fulfill_job(
            JOB,
            descriptor(),
            Bytes::from_static(&[1, 2, 3]),
            Bytes::from_static(&[4, 5, 6]),
            None,
            Some(LOCK_BLOCK + 4),
        )
        .await;
    let f = failure(relocked);
    assert_eq!(f.class, FulfilClass::Unknown, "{f}");
    assert_eq!(stub.sends(), MOST_SENDS + 1);
}

/// The hashed entry point shares the path.
#[tokio::test(flavor = "multi_thread")]
async fn a_hashed_fulfil_is_bounded_the_same_way() {
    let (client, stub) = client_with(Replay::NoData).await;
    for _ in 0..8 {
        let r = client
            .fulfill_job_hashed(
                JOB,
                HashedFulfil::from_descriptor(&descriptor()),
                Bytes::from_static(&[1, 2, 3]),
                Bytes::from_static(&[4, 5, 6]),
                None,
                Some(LOCK_BLOCK),
                None,
            )
            .await;
        // (The hashed form checks the job's stored descriptor hash before it sends.)
        let f = failure(r);
        assert_ne!(f.error_name, "InvalidDescriptorHash", "{f}");
    }
    assert_eq!(stub.sends(), MOST_SENDS);
}

/// Every request of a fulfil and of a release goes out in the pacer's held-lock lane, whoever
/// calls it (an inline lifecycle, recovery, the shutdown's release): ahead of the brain's reads,
/// the monitor and the candidates' reads of a busy miner, none of it in the default lane.
#[tokio::test(flavor = "multi_thread")]
async fn a_fulfil_and_a_release_are_paced_in_the_held_lock_lane() {
    use zkminer_chain::rpc_meter::Lane;
    let (client, stub) = client_with(Replay::NoData).await;
    let before = client.rpc_lane_stats();
    let _ = failure(fulfil(&client).await);
    let after = client.rpc_lane_stats();
    assert_eq!(stub.sends(), 1);
    assert!(after.dispatched(Lane::HeldLock) > before.dispatched(Lane::HeldLock));
    assert_eq!(
        after.dispatched(Lane::Default),
        before.dispatched(Lane::Default),
        "a request of the fulfil went out in the default lane"
    );
    // The release (the stub mines it as reverted too: what matters is where its requests went).
    let _ = client.release_job(JOB).await;
    let released = client.rpc_lane_stats();
    assert_eq!(stub.sends(), 2, "the release was sent");
    assert!(released.dispatched(Lane::HeldLock) > after.dispatched(Lane::HeldLock));
    assert_eq!(
        released.dispatched(Lane::Default),
        before.dispatched(Lane::Default),
        "a request of the release went out in the default lane"
    );
}
