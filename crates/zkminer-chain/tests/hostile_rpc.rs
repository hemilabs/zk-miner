//! What a lying chain endpoint can make the staked key sign.
//!
//! The REAL `ChainClient` send paths run against a loopback JSON-RPC stub that answers as a hostile
//! (or simply wrong) endpoint would, and every raw transaction the client hands it is decoded. The
//! assertions are on those signed bytes: what leaves the process is what the operator configured,
//! whatever the endpoint says.

use std::collections::VecDeque;
use std::sync::{
    atomic::{AtomicU32, AtomicU64, Ordering},
    Arc, Mutex,
};

use alloy::consensus::{Transaction as _, TxEnvelope};
use alloy::eips::eip2718::Decodable2718;
use alloy::network::TransactionBuilder as _;
use alloy::primitives::{address, keccak256, Address, Bytes, B256, U256};
use alloy::providers::Provider as _;
use alloy::sol_types::{SolCall, SolValue};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use zkminer_chain::client::ChainClient;
use zkminer_chain::jobs::{ClaimQuote, JOB_STATUS_LOCKED};
use zkminer_contracts::bindings::{IHemiProveAux, JobDescriptor, IERC20};

const TOKEN: Address = address!("00000000000000000000000000000000000000AA");
const STAKING: Address = address!("00000000000000000000000000000000000000BB");
const ROUTER: Address = address!("00000000000000000000000000000000000000CC");
const REGISTRY: Address = address!("00000000000000000000000000000000000000DD");
const CHAIN_ID: u64 = 743111;
/// anvil's first dev key (address 0xf39F…2266); the stub's chain is not a real one.
const KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
/// The account's transaction count, mined and pending, before anything is sent.
const N: u64 = 100;
const HEAD: u64 = 0x100;
const GWEI: u128 = 1_000_000_000;
/// The key's ETH, as the stub reports it.
const BALANCE: u128 = 1_000_000_000_000_000_000;

/// How the stub answers.
#[derive(Clone, Copy)]
struct Behaviour {
    /// What `eth_chainId` answers after its first answer (the configured id).
    later_chain_id: u64,
    /// A sent transaction shows a (successful) receipt once this many were sent; `usize::MAX`:
    /// never.
    receipts_after: usize,
    /// `baseFeePerGas` of the first block read.
    base_fee: u64,
    /// Whether every later block read reports 1.5 x the base fee of the one before.
    base_fee_rises: bool,
    /// What `eth_maxPriorityFeePerGas` answers.
    suggested_tip: u64,
    /// Whether `jobs()` shows every job Locked by this key.
    locked: bool,
    /// Whether 256-bit answers come back wider than the fields the miner keeps them in.
    oversized: bool,
}

impl Default for Behaviour {
    fn default() -> Self {
        Self {
            later_chain_id: CHAIN_ID,
            receipts_after: 0,
            base_fee: 1_000,
            base_fee_rises: false,
            suggested_tip: 1_000,
            locked: false,
            oversized: false,
        }
    }
}

/// An endpoint that takes every transaction, never shows one mined, reports a base fee 1.5 x
/// higher with every block, and suggests `suggested_tip`.
fn never_mines(suggested_tip: u128) -> Behaviour {
    Behaviour {
        receipts_after: usize::MAX,
        base_fee: GWEI as u64,
        base_fee_rises: true,
        suggested_tip: suggested_tip as u64,
        locked: true,
        ..Default::default()
    }
}

struct Stub {
    behaviour: Behaviour,
    /// The key the client signs with.
    us: Address,
    chain_id_calls: AtomicU32,
    /// The base fee the next block read reports.
    base_fee: Mutex<u64>,
    /// Every raw transaction handed to `eth_sendRawTransaction`, in order.
    raw_txs: Mutex<Vec<Bytes>>,
    /// The account's mined transaction count.
    mined: AtomicU64,
    /// Wrong answers for the next reads of the mined and of the pending count, one read each.
    wrong_mined: Mutex<VecDeque<u64>>,
    wrong_pending: Mutex<VecDeque<u64>>,
}

impl Stub {
    fn new(behaviour: Behaviour) -> Arc<Self> {
        Arc::new(Self {
            behaviour,
            us: signer().address(),
            chain_id_calls: AtomicU32::new(0),
            base_fee: Mutex::new(behaviour.base_fee),
            raw_txs: Mutex::new(Vec::new()),
            mined: AtomicU64::new(N),
            wrong_mined: Mutex::default(),
            wrong_pending: Mutex::default(),
        })
    }

    /// The transactions sent so far, decoded.
    fn sent(&self) -> Vec<TxEnvelope> {
        self.raw_txs
            .lock()
            .unwrap()
            .iter()
            .map(|raw| TxEnvelope::decode_2718(&mut raw.as_ref()).expect("a signed transaction"))
            .collect()
    }
}

/// Multicall3's `aggregate3((address,bool,bytes)[])`.
const AGGREGATE3: [u8; 4] = [0x82, 0xad, 0x56, 0xcb];

alloy::sol! {
    /// One entry of `aggregate3`'s answer.
    struct McResult {
        bool success;
        bytes returnData;
    }
}

fn reply(id: &Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_error(id: &Value, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32000, "message": message } })
}

fn hex_u64(v: u64) -> Value {
    json!(format!("0x{v:x}"))
}

fn zeros(n: usize) -> Value {
    json!(format!("0x{}", "00".repeat(n)))
}

fn word(v: U256) -> Value {
    json!(format!("0x{v:064x}"))
}

/// A block header as a node answers it, stamped now (the client reads the chain's clock off it).
fn block(number: u64, base_fee: u64) -> Value {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    json!({
        "hash": format!("{:#x}", keccak256(number.to_be_bytes())), "parentHash": zeros(32),
        "sha3Uncles": zeros(32), "miner": zeros(20), "stateRoot": zeros(32),
        "transactionsRoot": zeros(32), "receiptsRoot": zeros(32), "logsBloom": zeros(256),
        "difficulty": "0x0", "number": hex_u64(number), "gasLimit": hex_u64(30_000_000),
        "gasUsed": "0x0", "timestamp": hex_u64(now), "extraData": "0x",
        "mixHash": zeros(32), "nonce": zeros(8), "baseFeePerGas": hex_u64(base_fee),
        "transactions": [], "uncles": []
    })
}

fn receipt(tx_hash: &str) -> Value {
    json!({
        "transactionHash": tx_hash,
        "transactionIndex": "0x0",
        "blockHash": format!("{:#x}", keccak256(HEAD.to_be_bytes())),
        "blockNumber": hex_u64(HEAD),
        "from": "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
        "to": format!("{TOKEN:#x}"),
        "cumulativeGasUsed": "0x186a0",
        "gasUsed": "0x186a0",
        "effectiveGasPrice": "0x3b9aca00",
        "contractAddress": Value::Null,
        "logs": [],
        "logsBloom": zeros(256),
        "status": "0x1",
        "type": "0x2",
    })
}

fn handle(req: &Value, stub: &Stub) -> Value {
    let id = &req["id"];
    let params = &req["params"];
    match req["method"].as_str().unwrap_or_default() {
        "eth_chainId" => {
            let first = stub.chain_id_calls.fetch_add(1, Ordering::SeqCst) == 0;
            reply(
                id,
                hex_u64(if first {
                    CHAIN_ID
                } else {
                    stub.behaviour.later_chain_id
                }),
            )
        }
        "eth_blockNumber" => reply(id, hex_u64(HEAD)),
        "eth_getBlockByNumber" => {
            let mut next = stub.base_fee.lock().unwrap();
            let now = *next;
            if stub.behaviour.base_fee_rises {
                *next = (now / 2 * 3).min(1_000_000 * GWEI as u64);
            }
            reply(id, block(HEAD, now))
        }
        "eth_gasPrice" | "eth_maxPriorityFeePerGas" => {
            reply(id, hex_u64(stub.behaviour.suggested_tip))
        }
        "eth_estimateGas" => reply(id, json!("0x186a0")),
        "eth_getBalance" => reply(id, word(U256::from(BALANCE))),
        // Nothing the stub is sent is ever mined; what it took is pending.
        "eth_getTransactionCount" => {
            let mined = stub.mined.load(Ordering::SeqCst);
            let count = if params[1].as_str() == Some("pending") {
                let top = stub.sent().iter().map(|tx| tx.nonce() + 1).max();
                let wrong = stub.wrong_pending.lock().unwrap().pop_front();
                wrong.unwrap_or(top.unwrap_or(0).max(mined))
            } else {
                let wrong = stub.wrong_mined.lock().unwrap().pop_front();
                wrong.unwrap_or(mined)
            };
            reply(id, hex_u64(count))
        }
        "eth_sendRawTransaction" => {
            let raw: Bytes = params[0].as_str().unwrap_or("0x").parse().expect("raw tx");
            let hash = keccak256(&raw);
            stub.raw_txs.lock().unwrap().push(raw);
            reply(id, json!(format!("{hash:#x}")))
        }
        "eth_getTransactionReceipt"
            if stub.raw_txs.lock().unwrap().len() >= stub.behaviour.receipts_after =>
        {
            reply(id, receipt(params[0].as_str().unwrap_or_default()))
        }
        "eth_getTransactionReceipt" => reply(id, Value::Null),
        "eth_call" => {
            let input: Bytes = params[0]["input"]
                .as_str()
                .or_else(|| params[0]["data"].as_str())
                .unwrap_or("0x")
                .parse()
                .unwrap_or_default();
            let selector: [u8; 4] = input
                .get(..4)
                .and_then(|s| s.try_into().ok())
                .unwrap_or_default();
            if selector == IERC20::balanceOfCall::SELECTOR {
                reply(id, word(U256::MAX))
            } else if selector == IERC20::allowanceCall::SELECTOR {
                // No allowance: a stake is preceded by its approve.
                reply(id, word(U256::ZERO))
            } else if selector == AGGREGATE3 && stub.behaviour.oversized {
                // The refresh multicall: a block number of 2^64 and an ETH balance of 2^200 (both
                // uint256 on the wire); the four contract reads fail, which the caller allows.
                let wide = |v: U256| McResult {
                    success: true,
                    returnData: v.abi_encode().into(),
                };
                let mut results = vec![
                    wide(U256::from(1u8) << 64),
                    wide(U256::from(1u8) << 200),
                    // The HEMI balance (`balanceOf`), past u128 too.
                    wide(U256::from(1u8) << 130),
                ];
                results.resize_with(6, || McResult {
                    success: false,
                    returnData: Bytes::new(),
                });
                reply(
                    id,
                    json!(format!("0x{}", alloy::hex::encode(results.abi_encode()))),
                )
            } else if selector == IHemiProveAux::MIN_COLLATERAL_AMOUNTCall::SELECTOR
                && stub.behaviour.oversized
            {
                reply(id, word(U256::MAX))
            } else if selector == IHemiProveAux::jobsCall::SELECTOR && stub.behaviour.locked {
                // The 27-word `jobs()` record: status in word 1, the prover in word 8.
                let mut out = vec![0u8; 27 * 32];
                out[32 + 31] = JOB_STATUS_LOCKED;
                out[8 * 32 + 12..9 * 32].copy_from_slice(stub.us.as_slice());
                reply(id, json!(format!("0x{}", alloy::hex::encode(out))))
            } else {
                // Every other read (stake figures, governance state) is unreadable here.
                rpc_error(id, "execution reverted")
            }
        }
        _ => rpc_error(id, "method not served by the stub"),
    }
}

async fn start(stub: Arc<Stub>) -> String {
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
    c.contracts.hemi_prove = fmt(ROUTER);
    c.contracts.hemi_prove_staking = fmt(STAKING);
    c.contracts.hemi_prove_registry = fmt(REGISTRY);
    c.contracts.hemi_token = fmt(TOKEN);
    c
}

fn signer() -> alloy::signers::local::PrivateKeySigner {
    KEY.parse().unwrap()
}

async fn client_for(stub: &Arc<Stub>) -> ChainClient {
    let url = start(stub.clone()).await;
    ChainClient::new(&config(&url), signer()).await.unwrap()
}

fn tip(tx: &TxEnvelope) -> u128 {
    tx.max_priority_fee_per_gas()
        .expect("an EIP-1559 transaction")
}

/// What the node checks the balance against: the gas limit at the max fee.
fn fee_cap(tx: &TxEnvelope) -> u128 {
    u128::from(tx.gas_limit()) * tx.max_fee_per_gas()
}

/// No transaction the endpoint was handed carries a tip above `ceiling`.
fn assert_tips_within(stub: &Stub, ceiling: u128) {
    for tx in stub.sent() {
        assert!(
            tip(&tx) <= ceiling,
            "a transaction to {:?} at nonce {} carries a tip of {} wei, above the fee ceiling \
             {ceiling}",
            tx.to(),
            tx.nonce(),
            tip(&tx)
        );
    }
}

fn job() -> B256 {
    B256::repeat_byte(0x22)
}

/// The chain id inside a signature is the configured one, which the endpoint confirmed once at
/// start: an endpoint that answers `eth_chainId` differently afterwards (or a party on the path of
/// a plain-http one) must not get a transaction signed for another chain, where it would spend the
/// same address's funds. No send asks the endpoint for the id at all.
///
/// The three ways a transaction of the key is built are each sent once: a contract call (the
/// approve), a request filled and signed by hand (the stake), and a plain transfer (the filler).
#[tokio::test(flavor = "multi_thread")]
async fn every_signature_carries_the_configured_chain_id() {
    let stub = Stub::new(Behaviour {
        later_chain_id: 1,
        ..Default::default()
    });
    let client = client_for(&stub).await;
    assert_eq!(
        stub.chain_id_calls.load(Ordering::SeqCst),
        1,
        "the startup check reads the endpoint's chain id once"
    );

    client
        .approve_and_stake(10 * 10u128.pow(18))
        .await
        .expect("the approve and the stake are sent and confirmed");
    let nonce = client.reserve_nonce().await.unwrap();
    client
        .fill_reserved_nonce(nonce)
        .await
        .expect("the self-transfer is sent");

    let sent = stub.sent();
    assert_eq!(
        sent.iter().map(|tx| tx.to()).collect::<Vec<_>>(),
        vec![Some(TOKEN), Some(STAKING), Some(client.address)],
        "an approve, a stake and a self-transfer"
    );
    for tx in &sent {
        assert_eq!(
            tx.chain_id(),
            Some(CHAIN_ID),
            "a transaction to {:?} was signed for chain {:?}, the id the endpoint answered \
             after start, not the configured {CHAIN_ID}",
            tx.to(),
            tx.chain_id()
        );
    }
    assert_eq!(
        stub.chain_id_calls.load(Ordering::SeqCst),
        1,
        "a send asked the endpoint which chain to sign for"
    );
}

/// The key itself refuses another chain: a request that names one is not signed, whatever built
/// it, and nothing reaches the endpoint.
#[tokio::test(flavor = "multi_thread")]
async fn a_transaction_naming_another_chain_is_not_signed() {
    let stub = Stub::new(Behaviour::default());
    let client = client_for(&stub).await;
    let tx = alloy::rpc::types::TransactionRequest::default()
        .with_chain_id(1)
        .with_to(client.address)
        .with_value(U256::ZERO)
        .with_nonce(N)
        .with_gas_limit(21_000)
        .with_max_priority_fee_per_gas(1_000_000_000)
        .with_max_fee_per_gas(2_000_000_000);
    let refused = client
        .provider
        .send_transaction(tx)
        .await
        .expect_err("a transaction for chain 1 must not be signed by a key bound to 743111");
    assert!(
        format!("{refused:#}").to_lowercase().contains("chain"),
        "{refused:#}"
    );
    assert!(
        stub.sent().is_empty(),
        "nothing for another chain may be broadcast"
    );
}

// ── The fee ceiling ─────────────────────────────────────────────────────────────────────────────
//
// `[chain] fee_ceiling_gwei` is the most tip any transaction of the key carries. The endpoint here
// takes every transaction, never shows one mined, and reports a base fee 1.5 x higher with every
// block: each send path re-sends for as long as its ladder runs, and no payload may pass the
// ceiling (4 gwei, the default). Real waits: the ladders pace themselves by the chain's blocks.

/// A fulfil re-sent at the same nonce stops two 12.5% steps below the ceiling, where its release
/// can still out-bid it.
#[tokio::test(flavor = "multi_thread")]
async fn a_fulfil_never_bids_a_tip_over_the_ceiling() {
    // A suggested tip that alone puts the first bid at the limit.
    let stub = Stub::new(never_mines(3 * GWEI));
    let client = client_for(&stub).await;
    let fulfil = client
        .fulfill_job(
            job(),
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
            },
            Bytes::from_static(&[1, 2, 3]),
            Bytes::from_static(&[4, 5, 6]),
            // Two sends, about a block apart.
            Some(std::time::Duration::from_secs(25)),
            None,
        )
        .await;
    assert!(fulfil.is_err(), "nothing was mined");
    let sent = stub.sent();
    assert!(
        sent.len() >= 2 && sent.iter().all(|tx| tx.to() == Some(ROUTER)),
        "the fulfil is sent, and sent again: {} transaction(s)",
        sent.len()
    );
    assert_tips_within(&stub, client.fee_ceiling / 9 * 8 / 9 * 8);
}

/// A fulfil that reaches its tip limit is from then on only re-published as it is (its tip cannot
/// rise, so no replacement can raise its max fee either): it goes out there with the max fee raised
/// to half of what the balance admits once one release at the quote is set aside (the only send of
/// the key here), so a base fee still rising does not strand it, and keeps it.
#[tokio::test(flavor = "multi_thread")]
async fn a_fulfil_held_at_its_tip_limit_keeps_room_for_a_rising_base_fee() {
    // A suggested tip that puts the first bid at the limit; the base fee rises 1.5 x a read.
    let stub = Stub::new(never_mines(3 * GWEI));
    let client = client_for(&stub).await;
    let _ = client
        .fulfill_job(
            job(),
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
            },
            Bytes::from_static(&[1, 2, 3]),
            Bytes::from_static(&[4, 5, 6]),
            Some(std::time::Duration::from_secs(25)),
            None,
        )
        .await;
    let sent = stub.sent();
    assert!(!sent.is_empty(), "the fulfil was sent");
    // What the node admits for the fulfil: nine tenths of the balance over its gas limit.
    let affordable = BALANCE / 10 * 9 / u128::from(sent[0].gas_limit());
    for tx in &sent {
        // Half of the room after a release's reserve: a little under half of the whole room.
        assert!(
            tx.max_fee_per_gas() >= affordable / 10 * 4,
            "a fulfil held at its tip limit carries a max fee of {} wei, far under half of the {} \
             the balance admits: a rising base fee strands it",
            tx.max_fee_per_gas(),
            affordable
        );
        assert!(
            tx.max_fee_per_gas() <= affordable / 2,
            "a held fulfil takes more than half of what the balance admits: {} of {}",
            tx.max_fee_per_gas(),
            affordable
        );
        assert!(fee_cap(tx) <= BALANCE, "past what the balance admits");
    }
    assert_tips_within(&stub, client.fee_ceiling / 9 * 8 / 9 * 8);
}

/// The release that replaces a stuck fulfil out-bids it twice inside the ceiling, then holds the
/// bid it has (re-publishing it) instead of raising past the ceiling or opening a second nonce.
#[tokio::test(flavor = "multi_thread")]
async fn a_release_out_bids_its_stuck_fulfil_and_stops_at_the_ceiling() {
    // A quiet suggested tip: every step the release takes is a lift over what is out. The third
    // send is shown mined, which ends the ladder.
    let stub = Stub::new(Behaviour {
        receipts_after: 3,
        ..never_mines(1_000)
    });
    let client = client_for(&stub).await;
    let ceiling = client.fee_ceiling;
    // A fulfil of this job is out at its nonce, as high as a fulfil goes.
    let held = ceiling / 9 * 8 / 9 * 8;
    let nonce = client.reserve_nonce().await.unwrap();
    client.note_broadcast_fee(nonce, held, held + 2 * GWEI, held + 2 * GWEI);
    client.stash_abandoned_nonce(job(), nonce);

    client
        .release_job(job())
        .await
        .expect("the release is shown mined");
    let sent = stub.sent();
    assert_eq!(sent.len(), 3, "two raises and one re-publish");
    assert!(
        sent.iter().all(|tx| tx.nonce() == nonce),
        "every release replaces the fulfil at its own nonce"
    );
    let tips: Vec<u128> = sent.iter().map(tip).collect();
    assert!(
        tips[0] >= held + held / 10 && tips[1] >= tips[0] + tips[0] / 10,
        "each raise clears the node's replacement margin: {held} -> {tips:?}"
    );
    assert_eq!(tips[2], tips[1], "at the ceiling the release holds its bid");
    assert_tips_within(&stub, ceiling);
}

/// A claim's ladder ends at the ceiling, on a fresh nonce and on a recycled one whose earlier
/// transaction is already near it.
#[tokio::test(flavor = "multi_thread")]
async fn a_claim_never_bids_a_tip_over_the_ceiling() {
    // The job's record is unreadable here: a claim is confirmed by its receipt or not at all.
    let stub = Stub::new(Behaviour {
        locked: false,
        ..never_mines(3 * GWEI)
    });
    let client = client_for(&stub).await;
    let ceiling = client.fee_ceiling;
    let quote = ClaimQuote {
        block: 0,
        price_floor: 0,
        premium_floor: 0,
    };
    // A nonce an earlier claim gave up, its transaction still out within one step of the ceiling:
    // nothing inside the ceiling replaces it, so nothing is sent.
    let recycled = client.reserve_nonce().await.unwrap();
    let out = ceiling / 100 * 95;
    client.note_broadcast_fee(recycled, out, out + 2 * GWEI, 100 * GWEI);
    client.abort_nonce(recycled);
    assert!(client.claim_job(job(), &quote).await.is_err());
    assert!(
        stub.sent().is_empty(),
        "a claim was sent over a transaction it cannot out-bid inside the ceiling"
    );
    // A fresh nonce: the first bid is at the ceiling already, and the second round sends nothing.
    assert!(client.claim_job(job(), &quote).await.is_err());
    let sent = stub.sent();
    assert_eq!(sent.len(), 1, "one claim, not re-sent above the ceiling");
    assert_eq!(sent[0].to(), Some(ROUTER));
    assert_tips_within(&stub, ceiling);
}

/// The nonce-recovery self-transfer bids high, and each one over the last, but inside the ceiling.
#[tokio::test(flavor = "multi_thread")]
async fn a_heal_never_bids_a_tip_over_the_ceiling() {
    let stub = Stub::new(never_mines(3 * GWEI));
    let client = client_for(&stub).await;
    // A hole above the mined frontier: its fill is confirmed off the pending count, at once.
    let _frontier = client.reserve_nonce().await.unwrap();
    let hole = client.reserve_nonce().await.unwrap();
    for _ in 0..3 {
        let _ = client.heal_nonce_gap_at(hole).await;
    }
    let sent = stub.sent();
    assert!(
        !sent.is_empty() && sent.iter().all(|tx| tx.to() == Some(client.address)),
        "the hole is filled with a self-transfer"
    );
    assert_tips_within(&stub, client.fee_ceiling);
}

/// The max fee follows the base fee the endpoint reports, but only as far as the node would admit
/// the transaction for the key's balance: a claim and a nonce-recovery transfer under a base fee
/// reported at 50,000 gwei.
#[tokio::test(flavor = "multi_thread")]
async fn a_reported_base_fee_cannot_take_a_claim_or_a_heal_past_what_the_balance_admits() {
    let stub = Stub::new(Behaviour {
        base_fee: 50_000 * GWEI as u64,
        base_fee_rises: false,
        ..never_mines(1_000)
    });
    let client = client_for(&stub).await;
    let _frontier = client.reserve_nonce().await.unwrap();
    let hole = client.reserve_nonce().await.unwrap();
    let _ = client.heal_nonce_gap_at(hole).await;
    // The claim's first send is what is looked at: its ladder is not waited out.
    let quote = ClaimQuote {
        block: 0,
        price_floor: 0,
        premium_floor: 0,
    };
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        client.claim_job(job(), &quote),
    )
    .await;
    let sent = stub.sent();
    assert_eq!(
        sent.iter().map(|tx| tx.to()).collect::<Vec<_>>(),
        vec![Some(client.address), Some(ROUTER)],
        "a self-transfer and a claim"
    );
    for tx in &sent {
        assert!(
            fee_cap(tx) <= BALANCE,
            "the transaction to {:?} asks for up to {} wei of fees from a key holding {BALANCE}",
            tx.to(),
            fee_cap(tx)
        );
    }
    assert_tips_within(&stub, client.fee_ceiling);
}

// ── Answers wider than their fields ─────────────────────────────────────────────────────────────

/// A 256-bit answer that does not fit the field the miner keeps it in is a failed read of that
/// field, not a panic: the refresh (head block, balances, stake) runs in a task of its own, and a
/// panic there ended it for the rest of the run while claiming went on with the figures it had.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_wider_than_its_field_is_a_failed_read() {
    let stub = Stub::new(Behaviour {
        oversized: true,
        ..Default::default()
    });
    let client = client_for(&stub).await;
    let refresh = client
        .get_refresh_batch()
        .await
        .expect("the multicall itself was answered");
    assert_eq!(refresh.head, None, "a block number of 2^64");
    assert_eq!(refresh.eth_balance, None, "a balance of 2^200 wei");
    assert_eq!(refresh.hemi_balance, None, "a HEMI balance of 2^130");
    let floor = client.get_min_collateral_amount().await;
    assert!(floor.is_err(), "a collateral floor of 2^256 - 1: {floor:?}");
}

// ── Redirects ───────────────────────────────────────────────────────────────────────────────────

/// The chain client follows no redirect. An endpoint (or anyone on the path of a plain-http one)
/// that answers 307 would otherwise have the miner send its request again, a signed transaction
/// included, to whatever host the answer names, one inside the operator's own network included.
#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_is_not_followed() {
    // Where the redirect points. It answers as an endpoint would, so following it "works".
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let location = format!("http://{}/", target.local_addr().unwrap());
    let reached = Arc::new(AtomicU32::new(0));
    let seen = reached.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = target.accept().await else {
                return;
            };
            seen.fetch_add(1, Ordering::SeqCst);
            let mut request = [0u8; 4096];
            let _ = sock.read(&mut request).await;
            let body = format!(r#"{{"jsonrpc":"2.0","id":0,"result":"0x{CHAIN_ID:x}"}}"#);
            let answer = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(answer.as_bytes()).await;
        }
    });
    // The configured endpoint: every request is answered with a redirect there.
    let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", front.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = front.accept().await else {
                return;
            };
            let mut request = [0u8; 4096];
            let _ = sock.read(&mut request).await;
            let answer = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = sock.write_all(answer.as_bytes()).await;
        }
    });
    let connected = ChainClient::new(&config(&url), signer()).await;
    assert!(
        connected.is_err(),
        "a redirect is a failed request, not an answer from somewhere else"
    );
    assert_eq!(
        reached.load(Ordering::SeqCst),
        0,
        "the request was sent again to the redirect's target"
    );
}

/// A start tells an endpoint that does not answer (what waiting can fix: the network not up yet
/// after a boot or a logon) from a configuration that cannot work: nothing listening on the port is
/// `ChainUnreachableAtStart`, which a start with locks on record waits out; an endpoint on another
/// chain, and a URL that does not parse, are not, and end the start at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_tells_an_unreachable_endpoint_from_a_wrong_one() {
    use zkminer_chain::client::unreachable_at_start;
    // Nothing listens: the port of a listener just closed.
    let gone = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", gone.local_addr().unwrap());
    drop(gone);
    let refused = ChainClient::new(&config(&url), signer())
        .await
        .err()
        .expect("nothing listens there");
    assert!(unreachable_at_start(&refused), "{refused:#}");
    assert!(
        format!("{refused:#}").starts_with("Failed to query RPC chain_id at startup: "),
        "{refused:#}"
    );
    // An endpoint of another chain.
    let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", other.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = other.accept().await else {
                return;
            };
            let mut request = [0u8; 4096];
            let _ = sock.read(&mut request).await;
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":0,"result":"0x{:x}"}}"#,
                CHAIN_ID + 1
            );
            let answer = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(answer.as_bytes()).await;
        }
    });
    let wrong = ChainClient::new(&config(&url), signer())
        .await
        .err()
        .expect("another chain's endpoint");
    assert!(!unreachable_at_start(&wrong), "{wrong:#}");
    assert!(
        format!("{wrong:#}").contains("Chain ID mismatch"),
        "{wrong:#}"
    );
    let unparsable = ChainClient::new(&config("not a url"), signer())
        .await
        .err()
        .expect("no URL");
    assert!(!unreachable_at_start(&unparsable), "{unparsable:#}");
}

// ── Transaction counts ──────────────────────────────────────────────────────────────────────────

/// The nonce allocator only moves up, so one wrong `eth_getTransactionCount` answer far above the
/// account's nonce (a faulty replica, a party on the path) must not move it: every later
/// transaction of the run would be signed at a nonce the chain never reaches, and held locks
/// slashed. An advance the endpoint repeats (transactions sent from elsewhere) is still followed.
#[tokio::test(flavor = "multi_thread")]
async fn one_wrong_transaction_count_does_not_move_the_nonce_allocator() {
    let stub = Stub::new(Behaviour::default());
    let client = client_for(&stub).await;
    assert_eq!(client.reserve_nonce().await.unwrap(), N);
    // One mined count a million above the account's nonce, then the truth again.
    stub.wrong_mined.lock().unwrap().push_back(N + 1_000_000);
    let _ = client.resync_nonce().await;
    assert_eq!(
        client.peek_nonce(),
        Some(N + 1),
        "one wrong count moved the allocator"
    );
    // One pending count at the top of its range: no hole is read off it.
    assert_eq!(client.reserve_nonce().await.unwrap(), N + 1);
    stub.wrong_pending.lock().unwrap().push_back(u64::MAX);
    assert_eq!(client.nonce_gap_frontier().await.unwrap(), None);
    // Seven transactions from elsewhere really mined: the answer repeats, the allocator follows.
    stub.mined.store(N + 7, Ordering::SeqCst);
    assert_eq!(client.resync_nonce().await.unwrap(), N + 7);
    assert_eq!(client.reserve_nonce().await.unwrap(), N + 7);
}

/// The first reservation of a run anchors the allocator at the pending count: one wrong answer
/// there does not anchor it either.
#[tokio::test(flavor = "multi_thread")]
async fn one_wrong_pending_count_does_not_anchor_the_allocator() {
    let stub = Stub::new(Behaviour::default());
    let client = client_for(&stub).await;
    stub.wrong_pending.lock().unwrap().push_back(N + 1_000_000);
    assert_eq!(client.reserve_nonce().await.unwrap(), N);
}
