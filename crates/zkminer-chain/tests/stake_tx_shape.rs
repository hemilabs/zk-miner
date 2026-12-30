//! Chainless integration test for the `stake` send path.
//!
//! No anvil, no node, no network: a loopback JSON-RPC stub speaks just enough
//! Ethereum to let the REAL `ChainClient::approve_and_stake` run to completion,
//! and captures the raw signed transactions it broadcasts. The assertions are on
//! the bytes that would have hit the chain.

use std::sync::{Arc, Mutex};

use alloy::consensus::Transaction as _;
use alloy::eips::eip2718::Decodable2718;
use alloy::primitives::{address, Address, Bytes, U256};
use alloy_sol_types::SolCall;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use zkminer_chain::client::ChainClient;
use zkminer_contracts::bindings::{IHemiProveStaking, IERC20};

const TOKEN: Address = address!("00000000000000000000000000000000000000AA");
const STAKING: Address = address!("00000000000000000000000000000000000000BB");
const CHAIN_ID: u64 = 743111;
/// The node reports this as the PENDING transaction count.
const PENDING_NONCE: u64 = 7;
/// Test key (well-known anvil key #0).
const KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

#[derive(Default)]
struct Captured {
    raw_txs: Vec<Bytes>,
    /// Whether allowance() has already been answered (lets a test flip it).
    allowance: U256,
    balance: U256,
    /// When true the stub ACCEPTS sends but never produces a receipt — the
    /// "accepted, receipt unobserved" state, which is NOT the same as "did not land".
    no_receipt: bool,
    /// The account's ETH (gas) balance.
    eth: U256,
    /// Revert data an `eth_call` of `stake` answers with (the pre-check refused).
    stake_call_revert: Option<Bytes>,
    /// Revert data the gas estimate of `stake` answers with (the send refused before broadcast).
    stake_estimate_revert: Option<Bytes>,
    /// Revert data an `eth_call` or gas estimate of `stake` answers with when it reads the head
    /// rather than a pinned block: a replica that has not seen the approve yet.
    stake_latest_revert: Option<Bytes>,
    /// When true a read pinned to a block (not the head) fails with no revert data, as a replica
    /// still behind that block answers ("header not found").
    pinned_reads_fail: bool,
    /// When true the stub takes the stake's raw transaction and then closes the connection
    /// without answering: the node has it, the miner sees a transport error.
    drop_stake_send_answer: bool,
    /// The MINED transaction count (`latest`), when below [`PENDING_NONCE`]: transactions of the
    /// account still in the mempool. `None`: the pending count.
    mined_nonce: Option<u64>,
    /// The PENDING transaction count, when not [`PENDING_NONCE`]: lowered, a transaction the
    /// mempool dropped.
    pending_nonce: Option<u64>,
}

impl Captured {
    fn new(allowance: U256, balance: U256) -> Self {
        Captured {
            allowance,
            balance,
            eth: U256::from(10u64).pow(U256::from(18)), // 1 ETH
            ..Default::default()
        }
    }
}

/// A JSON-RPC "execution reverted" error carrying `data`, as a node answers a reverting call.
fn reverted(req: &Value, data: &Bytes) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": req["id"].clone(),
        "error": { "code": 3, "message": "execution reverted", "data": format!("{data}") },
    })
}

fn calldata_selector(params: &Value) -> [u8; 4] {
    let data = params[0]["input"]
        .as_str()
        .or_else(|| params[0]["data"].as_str())
        .unwrap_or("0x");
    let bytes = alloy::hex::decode(data.trim_start_matches("0x")).unwrap_or_default();
    bytes
        .get(..4)
        .and_then(|s| s.try_into().ok())
        .unwrap_or([0; 4])
}

/// Whether a call's block parameter (`params[1]`) reads the head rather than a pinned block.
fn reads_head(params: &Value) -> bool {
    matches!(
        params.get(1).and_then(Value::as_str),
        None | Some("latest" | "pending")
    )
}

fn word(v: U256) -> String {
    format!("0x{:064x}", v)
}

fn handle(req: &Value, cap: &Arc<Mutex<Captured>>) -> Value {
    let method = req["method"].as_str().unwrap_or_default();
    let params = &req["params"];
    if matches!(method, "eth_estimateGas" | "eth_call")
        && !reads_head(params)
        && cap.lock().unwrap().pinned_reads_fail
    {
        return json!({
            "jsonrpc": "2.0",
            "id": req["id"].clone(),
            "error": { "code": -32000, "message": "header not found" },
        });
    }
    let result: Value = match method {
        "eth_chainId" => json!(format!("0x{:x}", CHAIN_ID)),
        "eth_blockNumber" => json!("0x100"),
        "eth_getTransactionCount" => {
            let (mined, pending) = {
                let c = cap.lock().unwrap();
                (c.mined_nonce, c.pending_nonce.unwrap_or(PENDING_NONCE))
            };
            let n = match (params.get(1).and_then(Value::as_str), mined) {
                (Some("pending"), _) | (_, None) => pending,
                (_, Some(m)) => m,
            };
            json!(format!("0x{n:x}"))
        }
        "eth_gasPrice" => json!("0x3b9aca00"),
        "eth_maxPriorityFeePerGas" => json!("0x3b9aca00"),
        "eth_getBalance" => json!(word(cap.lock().unwrap().eth)),
        "eth_estimateGas" => {
            let (refused, stale) = {
                let c = cap.lock().unwrap();
                (
                    c.stake_estimate_revert.clone(),
                    c.stake_latest_revert.clone(),
                )
            };
            let refused = refused.or(stale.filter(|_| reads_head(params)));
            match refused {
                Some(data)
                    if calldata_selector(params) == IHemiProveStaking::stakeCall::SELECTOR =>
                {
                    return reverted(req, &data)
                }
                _ => json!("0x186a0"),
            }
        }
        "eth_feeHistory" => json!({
            "oldestBlock": "0xfe",
            "baseFeePerGas": ["0x7", "0x7", "0x7"],
            "gasUsedRatio": [0.5, 0.5],
            "reward": [["0x3b9aca00"], ["0x3b9aca00"]],
        }),
        "eth_call" => {
            // alloy serializes the calldata as `input`; accept `data` too.
            let data = params[0]["input"]
                .as_str()
                .or_else(|| params[0]["data"].as_str())
                .unwrap_or("0x");
            let bytes = alloy::hex::decode(data.trim_start_matches("0x")).unwrap_or_default();
            let sel: [u8; 4] = bytes
                .get(..4)
                .and_then(|s| s.try_into().ok())
                .unwrap_or([0; 4]);
            let c = cap.lock().unwrap();
            if sel == IHemiProveStaking::stakeCall::SELECTOR {
                if let Some(data) = &c.stake_call_revert {
                    return reverted(req, data);
                }
                if let Some(data) = c
                    .stake_latest_revert
                    .as_ref()
                    .filter(|_| reads_head(params))
                {
                    return reverted(req, data);
                }
            }
            if sel == IERC20::balanceOfCall::SELECTOR {
                json!(word(c.balance))
            } else if sel == IERC20::allowanceCall::SELECTOR {
                json!(word(c.allowance))
            } else {
                json!(word(U256::ZERO))
            }
        }
        "eth_sendRawTransaction" => {
            let raw = params[0].as_str().unwrap_or("0x");
            let bytes: Bytes = raw.parse().expect("raw tx hex");
            let hash = alloy::primitives::keccak256(&bytes);
            cap.lock().unwrap().raw_txs.push(bytes);
            json!(format!("{hash:#x}"))
        }
        "eth_getTransactionReceipt" => {
            if cap.lock().unwrap().no_receipt {
                return json!({ "jsonrpc": "2.0", "id": req["id"].clone(), "result": Value::Null });
            }
            let hash = params[0].as_str().unwrap_or_default().to_string();
            json!({
                "transactionHash": hash,
                "transactionIndex": "0x0",
                "blockHash": "0x1111111111111111111111111111111111111111111111111111111111111111",
                "blockNumber": "0x101",
                "from": "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
                "to": format!("{TOKEN:#x}"),
                "cumulativeGasUsed": "0x186a0",
                "gasUsed": "0x186a0",
                "effectiveGasPrice": "0x3b9aca00",
                "contractAddress": Value::Null,
                "logs": [],
                "logsBloom": format!("0x{}", "00".repeat(256)),
                "status": "0x1",
                "type": "0x2",
            })
        }
        other => panic!("stub RPC got an unexpected method: {other}"),
    };
    json!({ "jsonrpc": "2.0", "id": req["id"].clone(), "result": result })
}

/// Start the stub and return its URL.
async fn start_stub(cap: Arc<Mutex<Captured>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = match listener.accept().await {
                Ok(x) => x,
                Err(_) => return,
            };
            let cap = cap.clone();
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
                    // The stake's raw transaction (the second, after an approve, or the only one):
                    // taken, and the connection closed with no answer.
                    let takes_stake = |r: &Value| {
                        r["method"] == "eth_sendRawTransaction" && {
                            let raw: Bytes =
                                r["params"][0].as_str().unwrap_or("0x").parse().unwrap();
                            alloy::consensus::TxEnvelope::decode_2718(&mut raw.as_ref())
                                .is_ok_and(|t| t.to() == Some(STAKING))
                        }
                    };
                    if cap.lock().unwrap().drop_stake_send_answer && takes_stake(&body) {
                        handle(&body, &cap);
                        return;
                    }
                    let resp = match &body {
                        Value::Array(reqs) => {
                            Value::Array(reqs.iter().map(|r| handle(r, &cap)).collect())
                        }
                        r => handle(r, &cap),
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
    let mut c = zkminer_config::ZkMinerConfig::default();
    c.chain.rpc_url = rpc_url.to_string();
    c.chain.chain_id = CHAIN_ID;
    c.contracts.hemi_prove = format!(
        "{:#x}",
        address!("00000000000000000000000000000000000000CC")
    );
    c.contracts.hemi_prove_staking = format!("{STAKING:#x}");
    c.contracts.hemi_prove_registry = format!(
        "{:#x}",
        address!("00000000000000000000000000000000000000DD")
    );
    c.contracts.hemi_token = format!("{TOKEN:#x}");
    c
}

async fn run_stake(
    amount_wei: u128,
    allowance: U256,
    balance: U256,
) -> (Vec<Bytes>, anyhow::Result<()>) {
    run_stake_with(amount_wei, Captured::new(allowance, balance)).await
}

async fn run_stake_with(amount_wei: u128, captured: Captured) -> (Vec<Bytes>, anyhow::Result<()>) {
    let cap = Arc::new(Mutex::new(captured));
    let url = start_stub(cap.clone()).await;
    let signer: alloy::signers::local::PrivateKeySigner = KEY.parse().unwrap();
    let client = ChainClient::new(&config(&url), signer).await.unwrap();
    let res = client.approve_and_stake(amount_wei).await;
    let txs = cap.lock().unwrap().raw_txs.clone();
    (txs, res.map(|_| ()))
}

/// TRAP 1+2: the ABI is `stake(address,uint128)`, and the allowance starts at 0 so an
/// approve must precede it — on the right nonces, in the right order.
#[tokio::test(flavor = "multi_thread")]
async fn approve_then_stake_uses_the_uint128_abi_and_consecutive_nonces() {
    // 4.25 HEMI — the exact shortfall from the incident.
    let amount: u128 = 4_250_000_000_000_000_000;
    let (txs, res) = run_stake(
        amount,
        U256::ZERO,
        U256::from(444_804u64) * U256::from(10u64).pow(U256::from(18)),
    )
    .await;
    res.expect("approve_and_stake should succeed against the stub");
    assert_eq!(txs.len(), 2, "expected exactly approve + stake");

    let approve = alloy::consensus::TxEnvelope::decode_2718(&mut txs[0].as_ref()).unwrap();
    let stake = alloy::consensus::TxEnvelope::decode_2718(&mut txs[1].as_ref()).unwrap();

    // Order + destination.
    assert_eq!(
        approve.to(),
        Some(TOKEN),
        "first tx must be the ERC-20 approve"
    );
    assert_eq!(stake.to(), Some(STAKING), "second tx must be the stake");

    // TRAP: nonces must come from the shared allocator, anchored at the node's
    // PENDING count, and be consecutive.
    assert_eq!(approve.nonce(), PENDING_NONCE);
    assert_eq!(stake.nonce(), PENDING_NONCE + 1);

    // TRAP: the deployed ABI is `stake(address,uint128)`. `stake(address,uint256)`
    // is a DIFFERENT selector; it mines with status 1 and changes nothing.
    // The expected value is HARDCODED ground truth on purpose — deriving it from
    // `IHemiProveStaking::stakeCall::SELECTOR` would make the assertion circular and
    // it would happily follow the bindings into the wrong ABI (verified: mutating
    // bindings.rs:322 to uint256 kept a bindings-derived assertion green).
    const STAKE_ADDRESS_UINT128: [u8; 4] = [0x19, 0xf8, 0xd5, 0xb4]; // keccak("stake(address,uint128)")[..4]
    const STAKE_ADDRESS_UINT256: [u8; 4] = [0xad, 0xc9, 0x77, 0x2e]; // the silent no-op
    let sel: [u8; 4] = stake.input()[..4].try_into().unwrap();
    assert_ne!(
        sel, STAKE_ADDRESS_UINT256,
        "uint256 stake() silently does nothing"
    );
    assert_eq!(sel, STAKE_ADDRESS_UINT128, "wrong stake() selector");
    assert_eq!(
        stake.input().len(),
        4 + 32 + 32,
        "stake calldata must be 2 words"
    );
    let decoded = IHemiProveStaking::stakeCall::abi_decode(stake.input()).unwrap();
    assert_eq!(decoded.amount, amount, "amount must be the full wei value");
    assert_eq!(
        decoded.prover,
        "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
            .parse::<Address>()
            .unwrap(),
        "stake() must credit this signer as prover"
    );

    // The approve must cover the stake.
    let a = IERC20::approveCall::abi_decode(approve.input()).unwrap();
    assert_eq!(a.spender, STAKING);
    assert!(a.amount >= U256::from(amount));
}

/// The balance pre-flight must refuse BEFORE granting an allowance.
#[tokio::test(flavor = "multi_thread")]
async fn insufficient_balance_sends_nothing_at_all() {
    let (txs, res) = run_stake(500 * 10u128.pow(18), U256::ZERO, U256::from(1u64)).await;
    let err = format!("{:#}", res.unwrap_err());
    assert!(err.contains("Insufficient HEMI balance"), "got: {err}");
    assert!(txs.is_empty(), "no approval may be left dangling: {txs:?}");
}

/// Without the ETH for approve + stake (+ a revoke), nothing is sent, and the refusal says so and
/// names the address to fund.
#[tokio::test(flavor = "multi_thread")]
async fn too_little_eth_for_gas_sends_nothing_at_all() {
    let captured = Captured {
        eth: U256::from(1u64),
        ..Captured::new(U256::ZERO, U256::MAX)
    };
    let (txs, res) = run_stake_with(100 * 10u128.pow(18), captured).await;
    let err = format!("{:#}", res.unwrap_err());
    assert!(
        err.contains("Not enough ETH for gas") && err.contains("Nothing was sent"),
        "got: {err}"
    );
    assert!(
        err.to_lowercase()
            .contains("0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"),
        "names the address to fund: {err}"
    );
    assert!(txs.is_empty(), "nothing may be sent: {txs:?}");
}

/// Staking refusing the stake (the pre-check, after the approve landed): the reason is decoded,
/// no stake is sent, and the approve made for it is revoked.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_stake_is_explained_and_its_approve_revoked() {
    use alloy_sol_types::SolError;
    let refusal = zkminer_contracts::bindings::IHemiProveErrors::MaxTotalStakedExceeded {
        newTotal: U256::from(1_100u64) * U256::from(10u64).pow(U256::from(18)),
        max: U256::from(1_000u64) * U256::from(10u64).pow(U256::from(18)),
    }
    .abi_encode();
    let captured = Captured {
        stake_call_revert: Some(refusal.into()),
        ..Captured::new(U256::ZERO, U256::MAX)
    };
    let (txs, res) = run_stake_with(100 * 10u128.pow(18), captured).await;
    let err = format!("{:#}", res.unwrap_err());
    assert!(
        err.contains("cap on all stake") && err.contains("the stake was not sent"),
        "got: {err}"
    );
    assert!(err.contains("allowance was revoked"), "got: {err}");
    assert_eq!(txs.len(), 2, "approve, then its revoke; no stake");
    for raw in &txs {
        let tx = alloy::consensus::TxEnvelope::decode_2718(&mut raw.as_ref()).unwrap();
        assert_eq!(tx.to(), Some(TOKEN), "no stake may be sent");
    }
    let revoke = alloy::consensus::TxEnvelope::decode_2718(&mut txs[1].as_ref()).unwrap();
    assert_eq!(
        IERC20::approveCall::abi_decode(revoke.input())
            .unwrap()
            .amount,
        U256::ZERO
    );
}

/// A node that refuses the stake at its gas estimate (the pre-check passed): the send's revert data
/// is decoded too, and nothing is broadcast for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_stake_refused_at_send_is_explained() {
    use alloy_sol_types::SolError;
    let refusal = zkminer_contracts::bindings::IHemiProveErrors::Unauthorized {}.abi_encode();
    let captured = Captured {
        stake_estimate_revert: Some(refusal.into()),
        ..Captured::new(U256::MAX, U256::MAX)
    };
    let (txs, res) = run_stake_with(100 * 10u128.pow(18), captured).await;
    let err = format!("{:#}", res.unwrap_err());
    assert!(
        err.contains("only the prover itself may stake") && err.contains("not sent"),
        "got: {err}"
    );
    assert!(
        txs.is_empty(),
        "the allowance was already there; nothing sent: {txs:?}"
    );
}

/// An allowance that already covers the amount must not be re-approved.
#[tokio::test(flavor = "multi_thread")]
async fn sufficient_allowance_skips_the_approve() {
    let amount: u128 = 10 * 10u128.pow(18);
    let (txs, res) = run_stake(amount, U256::MAX, U256::MAX).await;
    res.unwrap();
    assert_eq!(txs.len(), 1, "only the stake should be sent");
    let stake = alloy::consensus::TxEnvelope::decode_2718(&mut txs[0].as_ref()).unwrap();
    assert_eq!(stake.to(), Some(STAKING));
    // The single tx takes the FIRST allocator nonce, not a skipped one.
    assert_eq!(stake.nonce(), PENDING_NONCE);
}

/// The cross-process hazard, made executable. Two `ChainClient`s over the same
/// signer and the same node — a running miner and a `zkminer stake` invocation —
/// each mint their own `NonceManager` (client.rs:256) anchored at the node's
/// pending count (client.rs:283-287), so they hand out the SAME nonce. The
/// allocator's "no two tasks share a nonce" invariant (nonce.rs) is per-process.
///
/// This documents the CHAIN-LAYER behaviour, which is unchanged and still correct to
/// assert: `ChainClient` itself offers no cross-process coordination. The guard added for
/// this hazard lives one layer up, in the CLI (`stake.rs::other_running_miners`, which
/// scans /proc and refuses), so it does not affect this assertion. If cross-process
/// coordination ever moves INTO the chain layer, invert it then.
#[tokio::test(flavor = "multi_thread")]
async fn two_processes_over_one_signer_collide_on_the_same_nonce() {
    let cap = Arc::new(Mutex::new(Captured::new(U256::MAX, U256::MAX)));
    let url = start_stub(cap).await;
    let signer: alloy::signers::local::PrivateKeySigner = KEY.parse().unwrap();

    // "the miner"
    let miner = ChainClient::new(&config(&url), signer.clone())
        .await
        .unwrap();
    // "zkminer stake", a separate process, same key, same node
    let cli = ChainClient::new(&config(&url), signer).await.unwrap();

    let miner_nonce = miner.reserve_nonce().await.unwrap();
    let cli_nonce = cli.reserve_nonce().await.unwrap();
    assert_eq!(miner_nonce, PENDING_NONCE);
    assert_eq!(
        cli_nonce, miner_nonce,
        "the CLI does not merely risk the miner's nonce — it picks exactly it"
    );
}

/// An accepted send whose RECEIPT is never observed must not recycle its nonce.
///
/// `abort` inserts into `freed` AND writes an abandonment record, and the following `resync`
/// cannot undo either: the stake is unmined, so the mined frontier IS that nonce and
/// `freed.retain(f >= chain_nonce)` keeps it. That is the gap detector's branch (B) trigger,
/// and the watchdog consumes branch (B) ungated — it then bids `max(4x base, 2 gwei)` with no
/// floor to lift over (staking records no fee) and replaces the still-resident stake with a
/// 0-value self-transfer. Nothing retries: `approve_and_stake`'s unobserved arm deliberately
/// neither re-sends nor revokes, precisely because the tx may still be in the mempool.
///
/// SLOW (~120s): it must traverse the real TX_RECEIPT_TIMEOUT. A paused clock does not work
/// here — auto-advance races the stub's TCP round-trip and the send never happens at all.
/// Worth the wall clock: this is a silent fund-loss path with no other coverage.
#[tokio::test(flavor = "multi_thread")]
async fn an_unobserved_receipt_does_not_recycle_the_nonce() {
    // Skip the approve (a full allowance); exercise the stake send alone.
    let cap = Arc::new(Mutex::new(Captured {
        no_receipt: true,
        ..Captured::new(U256::MAX, U256::MAX)
    }));
    let url = start_stub(cap.clone()).await;
    let signer: alloy::signers::local::PrivateKeySigner = KEY.parse().unwrap();
    let client = ChainClient::new(&config(&url), signer).await.unwrap();

    let res = client.approve_and_stake(10 * 10u128.pow(18)).await;
    assert!(
        res.is_err(),
        "an unobserved receipt must not be reported as success"
    );

    assert_eq!(
        cap.lock().unwrap().raw_txs.len(),
        1,
        "exactly one stake tx was accepted"
    );
    assert!(
        !client.nonce_is_freed(PENDING_NONCE),
        "nonce {PENDING_NONCE} was recycled after an ACCEPTED send — that arms the gap \
         detector against our own live stake, and the watchdog will evict it"
    );
}

/// From inside the miner, the ETH pre-flight keeps the held locks' fulfil gas: a balance that pays
/// for the stake alone is refused beside many held locks, and nothing is sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_stake_beside_held_locks_keeps_their_fulfil_gas() {
    let cap = Arc::new(Mutex::new(Captured::new(U256::ZERO, U256::MAX)));
    let url = start_stub(cap.clone()).await;
    let signer: alloy::signers::local::PrivateKeySigner = KEY.parse().unwrap();
    let client = ChainClient::new(&config(&url), signer).await.unwrap();
    // 1 ETH: the stake flow fits, a thousand 10M-gas fulfils do not.
    let err = client
        .approve_and_stake_beside_locks(10 * 10u128.pow(18), 1000)
        .await
        .unwrap_err();
    let err = format!("{err:#}");
    assert!(
        err.contains("the 1000 lock(s) the miner holds") && err.contains("nothing was sent"),
        "got: {err}"
    );
    assert!(
        cap.lock().unwrap().raw_txs.is_empty(),
        "nothing may be sent"
    );
}

/// A stake whose receipt was not seen is looked up later: mined, still pending (the account's mined
/// nonce has not passed it), or replaced (it has, and the stake has no receipt).
#[tokio::test(flavor = "multi_thread")]
async fn an_unobserved_stake_is_resolved_by_receipt_or_nonce() {
    use zkminer_chain::staking::StakeTxState;
    let cap = Arc::new(Mutex::new(Captured {
        no_receipt: true,
        ..Captured::new(U256::MAX, U256::MAX)
    }));
    let url = start_stub(cap.clone()).await;
    let signer: alloy::signers::local::PrivateKeySigner = KEY.parse().unwrap();
    let client = ChainClient::new(&config(&url), signer).await.unwrap();
    let tx = alloy::primitives::B256::repeat_byte(0x42);
    // The stub's mined count is PENDING_NONCE: a stake at it is still pending, one below it was
    // replaced.
    assert_eq!(
        client.stake_tx_state(tx, PENDING_NONCE).await.unwrap(),
        StakeTxState::Pending
    );
    assert_eq!(
        client.stake_tx_state(tx, PENDING_NONCE - 1).await.unwrap(),
        StakeTxState::Replaced { head: 0x100 }
    );
    cap.lock().unwrap().no_receipt = false;
    assert_eq!(
        client.stake_tx_state(tx, PENDING_NONCE - 1).await.unwrap(),
        StakeTxState::Mined { success: true }
    );
}

/// A stake send that errors after the node took the raw transaction (here: the connection closes
/// with no answer) is not "nothing staked": the nonce is not recycled, the approve is not revoked,
/// and the stake is followed to its receipt by the signed envelope's hash.
#[tokio::test(flavor = "multi_thread")]
async fn a_stake_send_without_an_answer_is_followed_not_revoked() {
    let cap = Arc::new(Mutex::new(Captured {
        drop_stake_send_answer: true,
        ..Captured::new(U256::ZERO, U256::MAX)
    }));
    let url = start_stub(cap.clone()).await;
    let signer: alloy::signers::local::PrivateKeySigner = KEY.parse().unwrap();
    let client = ChainClient::new(&config(&url), signer).await.unwrap();
    let hash = client
        .approve_and_stake(10 * 10u128.pow(18))
        .await
        .expect("the stake mined: its receipt is found by the envelope's hash");
    let txs = cap.lock().unwrap().raw_txs.clone();
    assert_eq!(
        txs.len(),
        2,
        "the approve and the stake, and no revoke: {txs:?}"
    );
    let stake = alloy::consensus::TxEnvelope::decode_2718(&mut txs[1].as_ref()).unwrap();
    assert_eq!(stake.to(), Some(STAKING));
    assert_eq!(hash, Some(*stake.tx_hash()));
    assert!(
        !client.nonce_is_freed(PENDING_NONCE + 1),
        "the stake's nonce was recycled though the node may hold the stake"
    );
}

/// Right after an approve, the pre-check and the stake's gas estimate read as of the approve's
/// block: a replica still behind it (here: every read of the head) refuses the stake for the
/// allowance it does not see, and that must not refuse the stake and revoke the approve.
#[tokio::test(flavor = "multi_thread")]
async fn a_replica_behind_the_approve_does_not_refuse_the_stake() {
    use alloy_sol_types::SolError;
    alloy::sol! {
        error ERC20InsufficientAllowance(address spender, uint256 allowance, uint256 needed);
    }
    let short = ERC20InsufficientAllowance {
        spender: STAKING,
        allowance: U256::ZERO,
        needed: U256::from(10u64),
    }
    .abi_encode();
    let captured = Captured {
        stake_latest_revert: Some(short.into()),
        ..Captured::new(U256::ZERO, U256::MAX)
    };
    let (txs, res) = run_stake_with(10 * 10u128.pow(18), captured).await;
    res.unwrap();
    assert_eq!(
        txs.len(),
        2,
        "the approve and the stake, and no revoke: {txs:?}"
    );
    let stake = alloy::consensus::TxEnvelope::decode_2718(&mut txs[1].as_ref()).unwrap();
    assert_eq!(stake.to(), Some(STAKING));
}

/// A replica that stays behind the approve's block for longer than the pinned estimate's tries
/// (every pinned read fails with no revert data, the head refuses for the allowance): the stake is
/// sent with a fixed gas limit instead of an estimate at the head, so it is not refused and its
/// approve is not revoked.
#[tokio::test(flavor = "multi_thread")]
async fn a_replica_long_behind_the_approve_still_does_not_refuse_the_stake() {
    use alloy_sol_types::SolError;
    alloy::sol! {
        error ERC20InsufficientAllowance(address spender, uint256 allowance, uint256 needed);
    }
    let short = ERC20InsufficientAllowance {
        spender: STAKING,
        allowance: U256::ZERO,
        needed: U256::from(10u64),
    }
    .abi_encode();
    let captured = Captured {
        stake_latest_revert: Some(short.into()),
        pinned_reads_fail: true,
        ..Captured::new(U256::ZERO, U256::MAX)
    };
    let (txs, res) = run_stake_with(10 * 10u128.pow(18), captured).await;
    res.unwrap();
    assert_eq!(
        txs.len(),
        2,
        "the approve and the stake, and no revoke: {txs:?}"
    );
    let stake = alloy::consensus::TxEnvelope::decode_2718(&mut txs[1].as_ref()).unwrap();
    assert_eq!(stake.to(), Some(STAKING));
    assert_eq!(
        stake.gas_limit(),
        zkminer_chain::staking::FALLBACK_STAKE_GAS
    );
}

/// A transaction of the account sent before this run still unmined (a stake whose receipt wait a
/// restart cut off, perhaps): the stake refuses, broadcasting nothing, not even the approve.
#[tokio::test(flavor = "multi_thread")]
async fn a_transaction_left_pending_by_an_earlier_run_shuts_staking() {
    let mut captured = Captured::new(
        U256::ZERO,
        U256::from(1_000u64) * U256::from(10u64).pow(U256::from(18)),
    );
    captured.mined_nonce = Some(PENDING_NONCE - 1);
    let (txs, res) = run_stake_with(10 * 10u128.pow(18), captured).await;
    let e = format!(
        "{:#}",
        res.expect_err("a stake beside a pending transaction")
    );
    assert!(
        e.contains("not mined yet") && e.contains("Nothing was sent"),
        "{e}"
    );
    assert!(e.contains(&format!("nonce {}", PENDING_NONCE - 1)), "{e}");
    assert!(txs.is_empty(), "nothing may be broadcast: {txs:?}");
}

/// The block opens again within the run when the earlier transaction is DROPPED rather than mined:
/// it is then in neither count, though below this process's first anchor, which the check no
/// longer takes as its bound alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_earlier_transaction_reopens_staking() {
    let mut captured = Captured::new(
        U256::ZERO,
        U256::from(1_000u64) * U256::from(10u64).pow(U256::from(18)),
    );
    captured.mined_nonce = Some(PENDING_NONCE - 1);
    let cap = Arc::new(Mutex::new(captured));
    let url = start_stub(cap.clone()).await;
    let signer: alloy::signers::local::PrivateKeySigner = KEY.parse().unwrap();
    let client = ChainClient::new(&config(&url), signer).await.unwrap();
    // This process anchors (at the pending count) and sends at its first nonce.
    assert_eq!(client.reserve_nonce().await.unwrap(), PENDING_NONCE);
    assert_eq!(
        client.foreign_pending().await.unwrap(),
        Some((PENDING_NONCE - 1, PENDING_NONCE))
    );
    // The earlier transaction is dropped: nothing pending past the mined count.
    cap.lock().unwrap().pending_nonce = Some(PENDING_NONCE - 1);
    assert_eq!(client.foreign_pending().await.unwrap(), None);
    let res = client.approve_and_stake(10 * 10u128.pow(18)).await;
    if let Err(e) = &res {
        let e = format!("{e:#}");
        assert!(!e.contains("not mined yet"), "{e}");
    }
    assert!(
        !cap.lock().unwrap().raw_txs.is_empty(),
        "the stake goes ahead once the earlier transaction is gone"
    );
}
