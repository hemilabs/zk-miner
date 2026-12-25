//! Chainless test of how a submit transaction's answer is judged
//! (`descriptor::fetch_job_descriptor_from_submit_tx`): an answer whose `input` is missing or does
//! not parse is the endpoint's failure, retried like any RPC error, never the permanent
//! `UndecodableDescriptor` verdict (on a lock the miner holds, that verdict is a release). Calldata
//! that parsed but carries an unknown entry point stays permanent.

use std::sync::{Arc, Mutex};

use alloy::primitives::{address, keccak256, Address, B256};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use zkminer_chain::client::ChainClient;
use zkminer_chain::descriptor::{fetch_job_descriptor_from_submit_tx, UndecodableDescriptor};

const ROUTER: Address = address!("00000000000000000000000000000000000000CC");
const CHAIN_ID: u64 = 743111;

/// What `eth_getTransactionByHash` answers.
#[derive(Clone, Copy)]
enum Answer {
    /// No `input` field.
    NoInput,
    /// An `input` that is not hex.
    GarbledInput,
    /// Calldata with a selector no submit entry point has.
    UnknownSelector,
}

fn job() -> B256 {
    B256::repeat_byte(0x42)
}

fn handle(req: &Value, answer: Answer) -> Value {
    let method = req["method"].as_str().unwrap_or_default();
    let result: Value = match method {
        "eth_chainId" => json!(format!("0x{CHAIN_ID:x}")),
        "eth_blockNumber" => json!("0x100"),
        "eth_getTransactionReceipt" => json!({
            "status": "0x1",
            "logs": [{
                "address": format!("{ROUTER:#x}"),
                "removed": false,
                "topics": [
                    format!("{:#x}", keccak256("JobSubmitted(bytes32,bytes32,address,bytes32,bytes32,uint96,uint96,uint96,uint40,uint8)")),
                    format!("{:#x}", job()),
                ],
                "data": "0x",
            }],
        }),
        "eth_getTransactionByHash" => {
            let mut tx = json!({
                "hash": req["params"][0].clone(),
                "to": format!("{ROUTER:#x}"),
                "from": "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
            });
            match answer {
                Answer::NoInput => {}
                Answer::GarbledInput => tx["input"] = json!("0xzz-not-hex"),
                Answer::UnknownSelector => tx["input"] = json!("0xdeadbeef00"),
            }
            tx
        }
        _ => Value::Null,
    };
    json!({ "jsonrpc": "2.0", "id": req["id"].clone(), "result": result })
}

async fn start_stub(answer: Answer) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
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
                    let body: Value = serde_json::from_slice(&buf[end + 4..end + 4 + len]).unwrap();
                    let resp = match &body {
                        Value::Array(reqs) => {
                            Value::Array(reqs.iter().map(|r| handle(r, answer)).collect())
                        }
                        r => handle(r, answer),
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
                    buf.drain(..end + 4 + len);
                }
            });
        }
    });
    url
}

async fn fetch(answer: Answer) -> anyhow::Result<bool> {
    let url = start_stub(answer).await;
    let mut c = zkminer_config::ZkMinerConfig::default();
    c.chain.rpc_url = url;
    c.chain.chain_id = CHAIN_ID;
    c.contracts.hemi_prove = format!("{ROUTER:#x}");
    c.contracts.hemi_prove_staking = format!(
        "{:#x}",
        address!("00000000000000000000000000000000000000BB")
    );
    c.contracts.hemi_prove_registry = format!(
        "{:#x}",
        address!("00000000000000000000000000000000000000DD")
    );
    c.contracts.hemi_token = format!(
        "{:#x}",
        address!("00000000000000000000000000000000000000AA")
    );
    let client = ChainClient::new_watch_only(&c, Address::repeat_byte(0x11))
        .await
        .unwrap();
    fetch_job_descriptor_from_submit_tx(&client, job(), B256::repeat_byte(0x77), B256::ZERO)
        .await
        .map(|d| d.is_some())
}

fn permanent(e: &anyhow::Error) -> bool {
    e.downcast_ref::<UndecodableDescriptor>().is_some()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_with_no_input_is_an_rpc_failure_not_a_verdict() {
    let e = fetch(Answer::NoInput).await.expect_err("no descriptor");
    assert!(!permanent(&e), "{e:#}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_whose_input_does_not_parse_is_an_rpc_failure_not_a_verdict() {
    let e = fetch(Answer::GarbledInput)
        .await
        .expect_err("no descriptor");
    assert!(!permanent(&e), "{e:#}");
}

#[tokio::test(flavor = "multi_thread")]
async fn calldata_with_an_unknown_entry_point_stays_a_verdict() {
    let e = fetch(Answer::UnknownSelector)
        .await
        .expect_err("no descriptor");
    assert!(permanent(&e), "{e:#}");
}
