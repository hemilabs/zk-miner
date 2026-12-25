//! The job monitor's log window against an endpoint that refuses some ranges.
//!
//! The monitor reads the router's JobSubmitted / JobClaimed / JobCancelled events, a stream anyone
//! can add to, in windows of up to 9,000 blocks. Hosted endpoints refuse an answer above a result
//! or size cap. The REAL `JobMonitor` runs here against a loopback JSON-RPC stub that does the
//! same, and the test waits for every log and for the end of the backfill.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use alloy::primitives::{address, Address, B256, U256};
use alloy::sol_types::SolEvent;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use zkminer_chain::client::ChainClient;
use zkminer_chain::monitor::{GapTiming, JobMonitor, MonitorEvent};
use zkminer_contracts::bindings::IHemiProveCore;

const CHAIN_ID: u64 = 743111;
const ROUTER: Address = address!("00000000000000000000000000000000000000CC");
const HEAD: u64 = 30_000;
const KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

#[derive(Default)]
struct Stub {
    /// Blocks holding one JobSubmitted each (its job id is the block number).
    job_blocks: Vec<u64>,
    /// The most logs one answer carries: a range holding more is refused.
    result_cap: usize,
    /// A block no range holding it is answered for (while it is set).
    unreadable: Mutex<Option<u64>>,
    /// Every range asked for, in order.
    asked: Mutex<Vec<(u64, u64)>>,
}

fn word(v: u64) -> String {
    format!("{v:064x}")
}

fn submitted_log(block: u64) -> Value {
    // programId, descriptorHash, depositedAmount, minPrice, maxPrice, fulfillmentTimeout, trust.
    let data: String = [1u64, 2, 100, 50, 100, 7_200, 0]
        .iter()
        .map(|v| word(*v))
        .collect();
    json!({
        "address": format!("{ROUTER:#x}"),
        "topics": [
            format!("{:#x}", IHemiProveCore::JobSubmitted::SIGNATURE_HASH),
            format!("0x{}", word(block)),
            format!("0x{}", word(7)),
            format!("0x{}", word(9)),
        ],
        "data": format!("0x{data}"),
        "blockNumber": format!("0x{block:x}"),
        "blockHash": format!("0x{}", word(block)),
        "transactionHash": format!("0x{}", word(block)),
        "transactionIndex": "0x0",
        "logIndex": "0x0",
        "removed": false,
    })
}

fn handle(req: &Value, stub: &Stub) -> Value {
    let id = &req["id"];
    let ok = |result: Value| json!({ "jsonrpc": "2.0", "id": id, "result": result });
    let refuse = |code: i64, message: String| json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } });
    match req["method"].as_str().unwrap_or_default() {
        "eth_chainId" => ok(json!(format!("0x{CHAIN_ID:x}"))),
        "eth_blockNumber" => ok(json!(format!("0x{HEAD:x}"))),
        "eth_getLogs" => {
            let bound = |name: &str| {
                let hex = req["params"][0][name].as_str().unwrap_or("0x0");
                u64::from_str_radix(hex.trim_start_matches("0x"), 16).unwrap()
            };
            let (from, to) = (bound("fromBlock"), bound("toBlock"));
            stub.asked.lock().unwrap().push((from, to));
            if stub
                .unreadable
                .lock()
                .unwrap()
                .is_some_and(|b| (from..=to).contains(&b))
            {
                return refuse(-32000, "failed to read the block's receipts".into());
            }
            let logs: Vec<Value> = stub
                .job_blocks
                .iter()
                .filter(|b| (from..=to).contains(*b))
                .map(|b| submitted_log(*b))
                .collect();
            if logs.len() > stub.result_cap {
                return refuse(
                    -32602,
                    format!("query returned more than {} results", stub.result_cap),
                );
            }
            ok(Value::Array(logs))
        }
        _ => refuse(-32601, "method not served by the stub".into()),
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

/// Run the monitor over blocks `1..=HEAD` of the stub's chain and return what it sent up to the
/// end of its backfill. Panics if the backfill does not end.
async fn backfill(stub: Arc<Stub>) -> Vec<MonitorEvent> {
    backfill_with(stub, GapTiming::default()).await.0
}

/// [`backfill`] with `gap`, and the channel the monitor goes on sending on.
async fn backfill_with(
    stub: Arc<Stub>,
    gap: GapTiming,
) -> (Vec<MonitorEvent>, mpsc::Receiver<MonitorEvent>) {
    let url = start(stub).await;
    let fmt = |a: Address| format!("{a:#x}");
    let mut c = zkminer_config::ZkMinerConfig::default();
    c.chain.rpc_url = url;
    c.chain.chain_id = CHAIN_ID;
    // The stub's chain starts at block 1, and the test is not about pacing.
    c.chain.scan_from_block = Some(1);
    c.chain.max_requests_per_sec = Some(1_000);
    c.contracts.hemi_prove = fmt(ROUTER);
    c.contracts.hemi_prove_staking = fmt(address!("00000000000000000000000000000000000000BB"));
    c.contracts.hemi_prove_registry = fmt(address!("00000000000000000000000000000000000000DD"));
    c.contracts.hemi_token = fmt(address!("00000000000000000000000000000000000000AA"));
    let signer: alloy::signers::local::PrivateKeySigner = KEY.parse().unwrap();
    let client = ChainClient::new(&c, signer).await.unwrap();
    let monitor = JobMonitor::new(client)
        .with_backfill(HEAD)
        .with_poll_interval(Duration::from_millis(20))
        .with_gap_timing(gap);
    let (tx, mut rx) = mpsc::channel(64);
    tokio::spawn(monitor.run(tx));
    let mut events = Vec::new();
    let collect = async {
        while let Some(event) = rx.recv().await {
            let done = matches!(event, MonitorEvent::BackfillComplete);
            events.push(event);
            if done {
                return;
            }
        }
    };
    let ended = tokio::time::timeout(Duration::from_secs(30), collect).await;
    assert!(
        ended.is_ok(),
        "the monitor did not finish its backfill: it sent {} event(s), the last {:?}",
        events.len(),
        events.last()
    );
    (events, rx)
}

fn jobs(events: &[MonitorEvent]) -> Vec<B256> {
    events
        .iter()
        .filter_map(|e| match e {
            MonitorEvent::JobSubmitted { job_id, .. } => Some(*job_id),
            _ => None,
        })
        .collect()
}

fn job_at(block: u64) -> B256 {
    B256::from(U256::from(block))
}

/// 50 jobs in 50 blocks, against an endpoint that answers at most 20 logs: the first 9,000-block
/// window holds them all and is refused. The window is halved until the endpoint answers, every
/// log is delivered once and in order, the window grows back, and the backfill ends.
#[tokio::test(flavor = "multi_thread")]
async fn a_range_the_endpoint_refuses_is_halved_until_every_log_is_read() {
    let stub = Arc::new(Stub {
        job_blocks: (100..150).collect(),
        result_cap: 20,
        ..Default::default()
    });
    let events = backfill(stub.clone()).await;
    assert_eq!(
        jobs(&events),
        (100..150).map(job_at).collect::<Vec<_>>(),
        "every job, once, in block order"
    );
    let asked = stub.asked.lock().unwrap();
    assert!(
        asked.len() < 200,
        "{} requests for {HEAD} blocks: the window did not grow back",
        asked.len()
    );
    assert!(
        asked
            .iter()
            .any(|(from, to)| *from > 150 && to - from >= 1_000),
        "past the full stretch the window is wide again"
    );
}

/// A block the endpoint answers no range for, while it answers its neighbours: the monitor narrows
/// down to it, gives it some polls, then moves past it, and once the block has been refused long
/// enough (here at once) pages which block it could not read. The jobs around it are delivered and
/// the backfill ends.
#[tokio::test(flavor = "multi_thread")]
async fn a_block_the_endpoint_cannot_answer_is_passed_and_reported() {
    let stub = Arc::new(Stub {
        job_blocks: vec![499, 501],
        result_cap: 1_000,
        unreadable: Mutex::new(Some(500)),
        ..Default::default()
    });
    let gap = GapTiming {
        page_after: Duration::ZERO,
        ..GapTiming::default()
    };
    let (events, _rx) = backfill_with(stub.clone(), gap).await;
    assert_eq!(jobs(&events), vec![job_at(499), job_at(501)]);
    assert!(
        events.iter().any(
            |e| matches!(e, MonitorEvent::Error(m) if m.contains("LOG-GAP") && m.contains("block 500"))
        ),
        "the gap is reported: {events:?}"
    );
    // Only that block was given up: every other one was read in a range that was answered.
    let asked = stub.asked.lock().unwrap();
    for block in [1, 499, 501, 502, HEAD] {
        assert!(
            asked
                .iter()
                .any(|(from, to)| (from..=to).contains(&&block) && !(from..=to).contains(&&500)),
            "block {block} was never read"
        );
    }
}

/// A block whose events the endpoint does not serve for a while (the newest block's logs not
/// indexed yet, a gateway's error) is moved past, and asked for again: once the endpoint serves
/// it, its job is delivered. Served before it has been refused for `page_after`, nothing is paged.
#[tokio::test(flavor = "multi_thread")]
async fn a_block_passed_unread_is_read_once_the_endpoint_serves_it() {
    let stub = Arc::new(Stub {
        job_blocks: vec![499, 500, 501],
        result_cap: 1_000,
        unreadable: Mutex::new(Some(500)),
        ..Default::default()
    });
    let gap = GapTiming {
        retry_first: Duration::from_millis(100),
        retry_max: Duration::from_millis(400),
        page_after: Duration::from_secs(3_600),
    };
    let (events, mut rx) = backfill_with(stub.clone(), gap).await;
    assert_eq!(jobs(&events), vec![job_at(499), job_at(501)]);
    let paged = |events: &[MonitorEvent]| {
        events
            .iter()
            .any(|e| matches!(e, MonitorEvent::Error(m) if m.contains("LOG-GAP")))
    };
    assert!(!paged(&events), "paged before page_after: {events:?}");
    // Asked for again, and refused, while the endpoint does not serve it.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let alone = |asked: &[(u64, u64)]| asked.iter().filter(|r| **r == (500, 500)).count();
    let refused_alone = alone(&stub.asked.lock().unwrap());
    assert!(
        refused_alone > 5,
        "{refused_alone} single reads of block 500"
    );

    // The endpoint serves it now: its job comes, once.
    *stub.unreadable.lock().unwrap() = None;
    let mut later = Vec::new();
    let found = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(event) = rx.recv().await {
            let done = matches!(&event, MonitorEvent::JobSubmitted { job_id, .. } if *job_id == job_at(500));
            later.push(event);
            if done {
                return;
            }
        }
    })
    .await;
    assert!(found.is_ok(), "block 500's job never came: {later:?}");
    assert!(!paged(&later), "{later:?}");
    // It is not asked for again once read.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let read_alone = alone(&stub.asked.lock().unwrap());
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(alone(&stub.asked.lock().unwrap()), read_alone);
    assert_eq!(jobs(&later), vec![job_at(500)]);
}
