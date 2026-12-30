//! What the DA throttle rules cost a fulfil before its first send.
//!
//! A hashed fulfil is estimated (the `GasPriceOracle`), and a LARGE one (above the standard 600
//! estimated bytes) gets a backlog reading before it is sent: two headers and one
//! `eth_getBlockReceipts` for every unposted block the reader has not cached, up to 150. That
//! reading ran on no clock and was not charged to the fulfil's budget until it returned, so a proof
//! that came back with the lifecycle's last 30 s round ended "budget reached after 0 attempts":
//! nothing sent, the lock released at the penalty with a valid proof in hand. The estimate itself
//! carried the real seal to the endpoint before anything was broadcast, and when it failed every
//! fulfil was sized as large.
//!
//! These drive the REAL `ChainClient::fulfill_job_hashed` against a loopback JSON-RPC stub: a chain
//! with an unposted window, a slow `eth_getBlockReceipts`, the oracle, and a router that takes the
//! fulfil (mined at its first send, or at a later one, and settling the job).
//!
//! The stuck detector's reading, made once a large fulfil is already pooled, is held to the same
//! wait; there a reading that is only cut off is no evidence, so a fulfil held out of a few
//! blocks for its tip keeps its fee ladder and is not replaced.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alloy::consensus::{Transaction as _, TxEnvelope};
use alloy::eips::eip2718::Decodable2718;
use alloy::primitives::{address, keccak256, Address, Bytes, B256};
use alloy::sol_types::SolCall;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use zkminer_chain::client::ChainClient;
use zkminer_chain::da::{incompressible, BacklogSource, NonceRuleConfig, FULFIL_DA_WAIT};
use zkminer_chain::jobs::{FulfilDa, HashedFulfil, JOB_STATUS_FULFILLED, JOB_STATUS_LOCKED};
use zkminer_chain::rpc_meter::Lane;
use zkminer_contracts::bindings::{IGasPriceOracle, IHemiProveAux, JobDescriptor};

const CHAIN_ID: u64 = 743111;
/// anvil's first dev key (address 0xf39F…2266); the stub's chain is not a real one.
const KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
/// The account's transaction count before the first send.
const N: u64 = 100;
const JOB: B256 = B256::repeat_byte(0x22);

struct Stub {
    us: Address,
    head: AtomicU64,
    safe: u64,
    /// How long the endpoint takes to answer one `eth_getBlockReceipts`.
    receipt_delay: Duration,
    /// `getL1GasUsed`'s answer, in estimated DA bytes (`None`: the call fails).
    oracle_bytes: Option<u64>,
    /// The `eth_call` input of every `getL1GasUsed` (hex), in order.
    oracle_inputs: Mutex<Vec<String>>,
    /// Block numbers whose receipts were requested, in order.
    receipts_for: Mutex<Vec<u64>>,
    /// `eth_getBlockByNumber("safe")` requests: one per backlog reading.
    safe_reads: AtomicU64,
    /// The fulfils accepted (raw, hex): when, and how many receipt reads had been served then.
    sent: Mutex<Vec<(Instant, usize, String)>>,
    /// Self-transfers accepted: a fulfil replaced at its nonce.
    self_transfers: AtomicU64,
    /// The fulfil is mined at its this-many-th send.
    mine_at_send: usize,
    /// Where the head moves once the first fulfil is waited for (blocks pass while it is pooled).
    head_after_send: Option<u64>,
    head_moved: AtomicBool,
}

impl Stub {
    fn new(head: u64, safe: u64, receipt_delay: Duration, oracle_bytes: Option<u64>) -> Self {
        Self {
            us: KEY
                .parse::<alloy::signers::local::PrivateKeySigner>()
                .unwrap()
                .address(),
            head: AtomicU64::new(head),
            safe,
            receipt_delay,
            oracle_bytes,
            oracle_inputs: Mutex::new(Vec::new()),
            receipts_for: Mutex::new(Vec::new()),
            safe_reads: AtomicU64::new(0),
            sent: Mutex::new(Vec::new()),
            self_transfers: AtomicU64::new(0),
            mine_at_send: 1,
            head_after_send: None,
            head_moved: AtomicBool::new(false),
        }
    }

    fn head(&self) -> u64 {
        self.head.load(Ordering::SeqCst)
    }

    /// Whether the fulfil is mined (and the job settled).
    fn mined(&self) -> bool {
        self.sends() >= self.mine_at_send
    }

    fn self_transfers(&self) -> u64 {
        self.self_transfers.load(Ordering::SeqCst)
    }

    fn receipts(&self) -> usize {
        self.receipts_for.lock().unwrap().len()
    }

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

fn block_hash(n: u64) -> B256 {
    keccak256(format!("block {n}"))
}

fn header(n: u64) -> Value {
    let z = format!("{:#x}", B256::ZERO);
    json!({
        "hash": format!("{:#x}", block_hash(n)),
        "parentHash": format!("{:#x}", if n == 0 { B256::ZERO } else { block_hash(n - 1) }),
        "sha3Uncles": z, "miner": format!("{:#x}", Address::ZERO), "stateRoot": z,
        "transactionsRoot": z, "receiptsRoot": z,
        "logsBloom": format!("0x{}", "00".repeat(256)),
        "difficulty": "0x0", "number": format!("0x{n:x}"), "gasLimit": "0x1c9c380",
        "gasUsed": "0x0", "timestamp": format!("0x{:x}", 1_800_000_000u64 + 12 * n),
        "extraData": "0x", "mixHash": z, "nonce": "0x0000000000000000",
        "baseFeePerGas": "0xfe", "transactions": [], "uncles": [],
    })
}

/// A deposit and one user transaction of 120 estimated DA bytes.
fn block_receipts(n: u64) -> Value {
    let (h, num) = (format!("{:#x}", block_hash(n)), format!("0x{n:x}"));
    json!([
        {"type": "0x7e", "blockNumber": num, "blockHash": h},
        {"type": "0x2", "blockNumber": num, "blockHash": h, "l1GasUsed": format!("0x{:x}", 120 * 16)},
    ])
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

/// A mined, successful receipt for `hash` at `block`.
fn mined_receipt(hash: &str, block: u64, from: Address) -> Value {
    json!({
        "transactionHash": hash,
        "transactionIndex": "0x0",
        "blockHash": format!("{:#x}", block_hash(block)),
        "blockNumber": hex_u64(block),
        "from": format!("{from:#x}"),
        "to": "0x00000000000000000000000000000000000000cc",
        "cumulativeGasUsed": "0x493e0",
        "gasUsed": "0x493e0",
        "effectiveGasPrice": "0x3b9aca00",
        "contractAddress": Value::Null,
        "logs": [],
        "logsBloom": format!("0x{}", "00".repeat(256)),
        "status": "0x1",
        "type": "0x2",
    })
}

fn handle(req: &Value, stub: &Stub) -> Value {
    let id = req["id"].clone();
    let params = &req["params"];
    match req["method"].as_str().unwrap_or_default() {
        "eth_chainId" => reply(id, hex_u64(CHAIN_ID)),
        "eth_blockNumber" => reply(id, hex_u64(stub.head())),
        "eth_getBlockByNumber" => {
            let n = match params[0].as_str().unwrap_or("latest") {
                "latest" | "pending" => Some(stub.head()),
                "safe" => {
                    stub.safe_reads.fetch_add(1, Ordering::SeqCst);
                    Some(stub.safe)
                }
                t => u64::from_str_radix(t.trim_start_matches("0x"), 16).ok(),
            };
            match n {
                Some(n) if n <= stub.head() => reply(id, header(n)),
                _ => reply(id, Value::Null),
            }
        }
        "eth_getBlockReceipts" => {
            let n = u64::from_str_radix(
                params[0]
                    .as_str()
                    .unwrap_or_default()
                    .trim_start_matches("0x"),
                16,
            )
            .unwrap();
            stub.receipts_for.lock().unwrap().push(n);
            reply(id, block_receipts(n))
        }
        "eth_gasPrice" | "eth_maxPriorityFeePerGas" => reply(id, json!("0x3b9aca00")),
        "eth_getBalance" => reply(id, json!("0xde0b6b3a7640000")),
        // The fulfil's nonce is used once it is mined.
        "eth_getTransactionCount" => reply(id, hex_u64(N + u64::from(stub.mined()))),
        "eth_sendRawTransaction" => {
            let raw = params[0].as_str().unwrap_or_default().to_string();
            let bytes = alloy::hex::decode(raw.trim_start_matches("0x")).unwrap_or_default();
            let hash = keccak256(&bytes);
            let to = TxEnvelope::decode_2718(&mut bytes.as_slice())
                .ok()
                .and_then(|t| t.to());
            if to == Some(stub.us) {
                stub.self_transfers.fetch_add(1, Ordering::SeqCst);
            } else {
                let served = stub.receipts();
                stub.sent
                    .lock()
                    .unwrap()
                    .push((Instant::now(), served, raw.to_lowercase()));
            }
            reply(id, json!(format!("{hash:#x}")))
        }
        "eth_getTransactionReceipt" => {
            // Blocks pass while the first fulfil waits (after its acceptance was noted).
            if let Some(h) = stub.head_after_send {
                if !stub.head_moved.swap(true, Ordering::SeqCst) {
                    stub.head.store(h, Ordering::SeqCst);
                }
            }
            let hash = params[0].as_str().unwrap_or_default();
            if stub.mined() {
                reply(id, mined_receipt(hash, stub.head(), stub.us))
            } else {
                reply(id, Value::Null)
            }
        }
        "eth_call" => {
            let input = params[0]["input"]
                .as_str()
                .or_else(|| params[0]["data"].as_str())
                .unwrap_or_default()
                .trim_start_matches("0x")
                .to_lowercase();
            let is = |selector: [u8; 4]| input.starts_with(&alloy::hex::encode(selector));
            if is(IGasPriceOracle::getL1GasUsedCall::SELECTOR) {
                stub.oracle_inputs.lock().unwrap().push(input.clone());
                match stub.oracle_bytes {
                    Some(b) => reply(id, json!(format!("0x{:064x}", b * 16))),
                    None => rpc_error(id, "429 Too Many Requests"),
                }
            } else if is(IHemiProveAux::jobsCall::SELECTOR) {
                let status = if stub.mined() {
                    JOB_STATUS_FULFILLED
                } else {
                    JOB_STATUS_LOCKED
                };
                reply(id, job_words(status, stub.us))
            } else {
                // `paused()` and the rest: an unreadable governance state counts as no hold.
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
                    if body["method"] == "eth_getBlockReceipts" {
                        tokio::time::sleep(stub.receipt_delay).await;
                    }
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

/// A client on `stub`, paced at `requests_per_sec` (`None`: the default, 4).
async fn start(stub: Stub, requests_per_sec: Option<u32>) -> (ChainClient, Arc<Stub>) {
    let stub = Arc::new(stub);
    let url = start_stub(stub.clone()).await;
    let fmt = |a: Address| format!("{a:#x}");
    let mut c = zkminer_config::ZkMinerConfig::default();
    c.chain.rpc_url = url;
    c.chain.chain_id = CHAIN_ID;
    c.chain.max_requests_per_sec = requests_per_sec;
    c.contracts.hemi_prove = fmt(address!("00000000000000000000000000000000000000CC"));
    c.contracts.hemi_prove_staking = fmt(address!("00000000000000000000000000000000000000BB"));
    c.contracts.hemi_prove_registry = fmt(address!("00000000000000000000000000000000000000DD"));
    c.contracts.hemi_token = fmt(address!("00000000000000000000000000000000000000AA"));
    let client = ChainClient::new(&c, KEY.parse().unwrap()).await.unwrap();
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

/// The proof the seals below carry.
fn proof() -> Bytes {
    incompressible(256, b"the proof")
}

fn risc0_seal() -> Vec<u8> {
    [&[0x73, 0xc4, 0x57, 0xba][..], &proof()[..]].concat()
}

/// An SP1 Groth16 seal: verifier hash, exit code 0, vk root, a job without a proof nonce, proof.
fn sp1_seal() -> Vec<u8> {
    [
        &[0xa4, 0x59, 0x4c, 0x59][..],
        &[0u8; 32][..],
        &incompressible(32, b"vk root")[..],
        &[0u8; 32][..],
        &proof()[..],
    ]
    .concat()
}

/// The block of the lock's claim receipt.
fn lock_block(stub: &Stub) -> u64 {
    stub.head() - 8
}

/// One round of a lifecycle's fulfil loop, under the inline path's DA rules.
async fn fulfil(
    client: &ChainClient,
    stub: &Stub,
    journal: &[u8],
    seal: &[u8],
    budget: Duration,
) -> anyhow::Result<()> {
    let da = FulfilDa {
        rule: NonceRuleConfig::inline(),
        backlog: BacklogSource::Reader(client.backlog_reader()),
    };
    client
        .fulfill_job_hashed(
            JOB,
            HashedFulfil::from_descriptor(&descriptor()),
            Bytes::copy_from_slice(journal),
            Bytes::copy_from_slice(seal),
            Some(budget),
            Some(lock_block(stub)),
            Some(&da),
        )
        .await
}

/// Wait (up to `secs`) until `done` holds.
async fn wait_until(what: &str, secs: u64, mut done: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(secs);
    while !done() {
        assert!(Instant::now() < until, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// 150 unposted blocks, 300 ms an `eth_getBlockReceipts`, a fulfil the oracle puts at 650 bytes
/// (large) and the lifecycle's shortest round, 30 s, at the default pacing of 4 requests a second.
/// The scan alone takes 45 s: waited for, it left the send loop "budget reached after 0
/// attempts". The send goes out within the budget; the reading is cut off and its rest is read
/// in the background, in the default lane, not the held-lock lane.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_fulfil_is_sent_within_its_budget_whatever_the_scan_costs() {
    let (client, stub) = start(
        Stub::new(1_150, 1_000, Duration::from_millis(300), Some(650)),
        None,
    )
    .await;
    let budget = Duration::from_secs(30);
    let started = Instant::now();
    let out = fulfil(
        &client,
        &stub,
        &incompressible(32, b"journal"),
        &risc0_seal(),
        budget,
    )
    .await;
    let (sent_at, read_by_then) = {
        let sent = stub.sent.lock().unwrap();
        let first = sent.first().expect("nothing was sent within the budget");
        (first.0, first.1)
    };
    let to_send = sent_at - started;
    assert!(
        to_send < budget,
        "the first send went out {to_send:?} into a {budget:?} budget"
    );
    assert!(
        to_send < FULFIL_DA_WAIT + Duration::from_secs(15),
        "the DA rules held the first send for {to_send:?}"
    );
    out.expect("the fulfil settles the job");
    assert_eq!(stub.sends(), 1);
    // It was large, and its reading was cut off part-way.
    assert!(stub.safe_reads.load(Ordering::SeqCst) >= 1, "no reading");
    assert!(
        read_by_then < 150,
        "the whole window was read before the send ({read_by_then} blocks)"
    );

    // The rest is read in the background, in the default lane: none of it in the held-lock lane.
    let held = client.rpc_lane_stats().dispatched(Lane::HeldLock);
    let default = client.rpc_lane_stats().dispatched(Lane::Default);
    let at_end = stub.receipts();
    wait_until("the background reading", 60, || {
        stub.receipts() >= at_end + 5
    })
    .await;
    let now = client.rpc_lane_stats();
    assert_eq!(
        now.dispatched(Lane::HeldLock),
        held,
        "held-lock requests after the fulfil"
    );
    assert!(now.dispatched(Lane::Default) >= default + 5, "{now:?}");
}

/// The oracle cannot be read (a 429, a timeout): a fulfil of standard shape is not large for it.
/// It goes out with no backlog reading at all, as before the DA rules; one with a 1 KB journal is
/// large, and is read for.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_estimate_does_not_make_a_standard_fulfil_large() {
    let budget = Duration::from_secs(60);
    for seal in [risc0_seal(), sp1_seal()] {
        let (client, stub) =
            start(Stub::new(1_010, 1_000, Duration::ZERO, None), Some(1_000)).await;
        fulfil(
            &client,
            &stub,
            &incompressible(32, b"journal"),
            &seal,
            budget,
        )
        .await
        .expect("the fulfil settles the job");
        assert_eq!(stub.oracle_inputs.lock().unwrap().len(), 1, "no estimate");
        assert_eq!(stub.sends(), 1);
        assert_eq!(
            stub.safe_reads.load(Ordering::SeqCst),
            0,
            "a standard fulfil was read for as a large one"
        );
        assert_eq!(stub.receipts(), 0);
    }

    let (client, stub) = start(Stub::new(1_010, 1_000, Duration::ZERO, None), Some(1_000)).await;
    fulfil(
        &client,
        &stub,
        &incompressible(1_024, b"journal"),
        &risc0_seal(),
        budget,
    )
    .await
    .expect("the fulfil settles the job");
    assert!(
        stub.safe_reads.load(Ordering::SeqCst) >= 1,
        "a large fulfil went out with no reading"
    );
    assert_eq!(stub.receipts(), 10);
    assert_eq!(stub.sends(), 1);
}

/// The estimate is asked before anything is broadcast, and carries no byte of the proof: the
/// seal's proof is filler of its length, and the words in front of it (RISC Zero's selector, SP1's
/// verifier hash, exit code, vk root and proof nonce) are as they are.
#[tokio::test(flavor = "multi_thread")]
async fn the_estimate_does_not_carry_the_proof() {
    let proof_pieces: Vec<String> = proof().chunks(16).map(alloy::hex::encode).collect();
    for seal in [risc0_seal(), sp1_seal()] {
        let (client, stub) = start(
            Stub::new(1_010, 1_000, Duration::ZERO, Some(500)),
            Some(1_000),
        )
        .await;
        fulfil(
            &client,
            &stub,
            &incompressible(32, b"journal"),
            &seal,
            Duration::from_secs(60),
        )
        .await
        .expect("the fulfil settles the job");
        let asked = stub.oracle_inputs.lock().unwrap().clone();
        assert_eq!(asked.len(), 1);
        for piece in &proof_pieces {
            assert!(
                !asked[0].contains(piece.as_str()),
                "the proof reached the endpoint before the fulfil did"
            );
        }
        let front = alloy::hex::encode(&seal[..seal.len() - 256]);
        assert!(
            asked[0].contains(&front),
            "the seal's public words were left out"
        );
        // The fulfil sent carries the proof, of course.
        let sent = stub.sent.lock().unwrap();
        assert!(proof_pieces.iter().all(|p| sent[0].2.contains(p.as_str())));
    }
}

/// A large fulfil, pooled and not mined for 10 blocks (held out by tips, say), on an endpoint
/// answering receipts in 600 ms, the backlog far under the throttle. The stuck detector's first
/// reading (two headers, the parent check, ten receipts) does not finish in its 5 s, which said
/// "unknown", which was evidence: the fulfil was replaced by a self-transfer and its fee ladder
/// started again at the bottom. Now that reading is no evidence: the fulfil is re-sent on its
/// ladder, the next attempt reads the window the background read meanwhile (it fits), and the
/// fulfil is mined at its third send with no self-transfer.
#[tokio::test(flavor = "multi_thread")]
async fn a_cut_off_reading_does_not_replace_a_pooled_fulfil() {
    let mut stub = Stub::new(1_005, 1_000, Duration::from_millis(600), Some(650));
    stub.mine_at_send = 3;
    stub.head_after_send = Some(1_015);
    let (client, stub) = start(stub, None).await;
    fulfil(
        &client,
        &stub,
        &incompressible(32, b"journal"),
        &risc0_seal(),
        Duration::from_secs(180),
    )
    .await
    .expect("the fulfil settles the job");
    assert_eq!(stub.self_transfers(), 0, "the pooled fulfil was replaced");
    assert_eq!(stub.sends(), 3);
    // The detector's first reading was cut off: the window was not read by the second send.
    let read_by_second = stub.sent.lock().unwrap()[1].1;
    assert!(read_by_second < 15, "{read_by_second} blocks read");
}

/// An inline large fulfil sent while the batcher has not posted for 16 minutes (an 80-block
/// window, a cold reader whose readings the endpoint serves slowly), mined one block late. With
/// the lag over 600 s the inline rule reads the backlog at the first missed block; that reading is
/// cut off, which counted as unknown and replaced the fulfil at once (and held its re-send for 50
/// blocks while the lag stayed high). Now it is no evidence, and the re-send is mined.
#[tokio::test(flavor = "multi_thread")]
async fn a_cut_off_reading_under_a_high_lag_does_not_replace_an_inline_fulfil() {
    let mut stub = Stub::new(1_080, 1_000, Duration::from_millis(600), Some(650));
    stub.mine_at_send = 2;
    stub.head_after_send = Some(1_081);
    let (client, stub) = start(stub, None).await;
    fulfil(
        &client,
        &stub,
        &incompressible(32, b"journal"),
        &risc0_seal(),
        Duration::from_secs(180),
    )
    .await
    .expect("the fulfil settles the job");
    assert_eq!(stub.self_transfers(), 0, "the pooled fulfil was replaced");
    assert_eq!(stub.sends(), 2);
}
