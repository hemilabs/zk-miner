//! What a lying chain endpoint can make the staked key sign.
//!
//! The REAL `ChainClient` send paths run against a loopback JSON-RPC stub that answers as a hostile
//! (or simply wrong) endpoint would, and every raw transaction the client hands it is decoded. The
//! assertions are on those signed bytes: what leaves the process is what the operator configured,
//! whatever the endpoint says.

use std::sync::{
    atomic::{AtomicU32, Ordering},
    Arc, Mutex,
};

use alloy::consensus::{Transaction as _, TxEnvelope};
use alloy::eips::eip2718::Decodable2718;
use alloy::network::TransactionBuilder as _;
use alloy::primitives::{address, keccak256, Address, Bytes, U256};
use alloy::providers::Provider as _;
use alloy::sol_types::SolCall;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use zkminer_chain::client::ChainClient;
use zkminer_contracts::bindings::IERC20;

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

/// How the stub answers.
#[derive(Clone, Copy)]
struct Behaviour {
    /// What `eth_chainId` answers after its first answer (the configured id).
    later_chain_id: u64,
    /// Whether a sent transaction ever shows a receipt.
    receipts: bool,
}

impl Default for Behaviour {
    fn default() -> Self {
        Self {
            later_chain_id: CHAIN_ID,
            receipts: true,
        }
    }
}

struct Stub {
    behaviour: Behaviour,
    chain_id_calls: AtomicU32,
    /// Every raw transaction handed to `eth_sendRawTransaction`, in order.
    raw_txs: Mutex<Vec<Bytes>>,
}

impl Stub {
    fn new(behaviour: Behaviour) -> Arc<Self> {
        Arc::new(Self {
            behaviour,
            chain_id_calls: AtomicU32::new(0),
            raw_txs: Mutex::new(Vec::new()),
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
        "eth_getBlockByNumber" => reply(id, block(HEAD, 1_000)),
        "eth_gasPrice" | "eth_maxPriorityFeePerGas" => reply(id, json!("0x3e8")),
        "eth_estimateGas" => reply(id, json!("0x186a0")),
        "eth_getBalance" => reply(id, json!("0xde0b6b3a7640000")),
        "eth_getTransactionCount" => reply(id, hex_u64(N)),
        "eth_sendRawTransaction" => {
            let raw: Bytes = params[0].as_str().unwrap_or("0x").parse().expect("raw tx");
            let hash = keccak256(&raw);
            stub.raw_txs.lock().unwrap().push(raw);
            reply(id, json!(format!("{hash:#x}")))
        }
        "eth_getTransactionReceipt" if stub.behaviour.receipts => {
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

async fn client_for(stub: &Arc<Stub>) -> ChainClient {
    let url = start(stub.clone()).await;
    let signer: alloy::signers::local::PrivateKeySigner = KEY.parse().unwrap();
    ChainClient::new(&config(&url), signer).await.unwrap()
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
