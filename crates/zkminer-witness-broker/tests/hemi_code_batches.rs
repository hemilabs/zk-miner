//! `hemi-code` chunk reads through an endpoint that refuses large JSON-RPC batches, as free RPC plans
//! do (an HTTP 400 for a batch of more than a few requests): the reader halves the batch until the
//! endpoint takes it, and keeps the size that worked for later reads. Against a mock node on
//! 127.0.0.1 that serves manifest and chunk code from memory (no anvil).

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use alloy_primitives::{Address, B256};
use common::*;
use serde_json::{json, Value};
use zkminer_witness::ipc::{ArtifactFailure, ArtifactSource};
use zkminer_witness::manifest::{chunk_runtime_code, manifest_runtime_code, sha256};
use zkminer_witness_broker::client::{ArtifactRequest, FetchedArtifact};
use zkminer_witness_broker::testkit::{config_text, test_hooks, TestResponse, TestServer};

const CHAIN: u64 = 31337;
/// The largest batch the mock endpoint takes.
const ENDPOINT_BATCH_LIMIT: usize = 3;
const BLOCK_HASH: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

/// A published artifact held by the mock node: its manifest address, bytes and hash.
struct Published {
    manifest: Address,
    bytes: Vec<u8>,
    sha256: B256,
}

/// Lays out `bytes` as chunks of `chunk` bytes with a manifest at `manifest`, into `code`.
fn publish(
    code: &mut HashMap<Address, Vec<u8>>,
    manifest: Address,
    first_chunk: u8,
    bytes: Vec<u8>,
    chunk: usize,
) -> Published {
    let mut chunks = Vec::new();
    for (i, body) in bytes.chunks(chunk).enumerate() {
        let a = Address::repeat_byte(first_chunk + i as u8);
        code.insert(a, chunk_runtime_code(body));
        chunks.push(a);
    }
    let hash = sha256(&bytes);
    code.insert(
        manifest,
        manifest_runtime_code(bytes.len() as u64, &hash, &chunks),
    );
    Published {
        manifest,
        bytes,
        sha256: B256::from(hash),
    }
}

/// The answer to one JSON-RPC call, or `None` for a method the mock does not serve.
fn answer(call: &Value, code: &HashMap<Address, Vec<u8>>) -> Value {
    let id = call["id"].clone();
    let result = match call["method"].as_str().unwrap_or("") {
        "eth_chainId" => json!(format!("{CHAIN:#x}")),
        "eth_blockNumber" => json!("0x10"),
        "eth_getBlockByNumber" | "eth_getBlockByHash" => {
            json!({"number": "0x10", "hash": BLOCK_HASH, "timestamp": "0x1"})
        }
        "eth_getCode" => {
            assert_eq!(
                call["params"][1]["blockHash"], BLOCK_HASH,
                "every read is pinned to the block"
            );
            let a: Address = call["params"][0].as_str().unwrap().parse().unwrap();
            json!(format!(
                "0x{}",
                hex(code.get(&a).map_or(&[][..], |c| c.as_slice()))
            ))
        }
        other => panic!("the mock node was asked for {other}"),
    };
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A node that refuses (HTTP 400) any batch of more than [`ENDPOINT_BATCH_LIMIT`] calls, and records
/// the size of every batch it was sent and whether it took it.
fn node(
    code: Arc<HashMap<Address, Vec<u8>>>,
    batches: Arc<Mutex<Vec<(usize, bool)>>>,
) -> impl Fn(zkminer_witness_broker::testkit::TestRequest) -> TestResponse + Send + Sync + 'static {
    move |req| {
        let body: Value = serde_json::from_slice(&req.body).expect("JSON-RPC body");
        match body {
            Value::Array(calls) => {
                let taken = calls.len() <= ENDPOINT_BATCH_LIMIT;
                batches.lock().unwrap().push((calls.len(), taken));
                if !taken {
                    return TestResponse::status(400);
                }
                TestResponse::ok(
                    serde_json::to_vec(&calls.iter().map(|c| answer(c, &code)).collect::<Vec<_>>())
                        .unwrap(),
                )
            }
            call => TestResponse::ok(serde_json::to_vec(&answer(&call, &code)).unwrap()),
        }
    }
}

async fn fetch(
    client: &zkminer_witness_broker::client::BrokerClient,
    p: &Published,
) -> Result<FetchedArtifact, ArtifactFailure> {
    let req = ArtifactRequest {
        job_key: B256::repeat_byte(1),
        caller: Address::repeat_byte(2),
        source: ArtifactSource::HemiCode {
            chain_id: CHAIN,
            manifest: p.manifest,
        },
        builder_type: 1,
        expected_sha256: Some(p.sha256),
        max_bytes: 1 << 20,
        held_lock: false,
    };
    client
        .fetch_artifact(req, |_| async { true })
        .await
        .expect("control channel")
}

#[cfg(unix)]
fn contents(a: &FetchedArtifact) -> Vec<u8> {
    use std::os::unix::fs::FileExt;
    let mut v = vec![0u8; a.len as usize];
    a.memfd.read_exact_at(&mut v, 0).unwrap();
    v
}

#[cfg(windows)]
fn contents(a: &FetchedArtifact) -> Vec<u8> {
    a.bytes.clone()
}

/// The testnet failure: a builder in 5 chunks could not be read through an endpoint that answers 400
/// to a batch of more than 3 (the broker sent all 5 at once, every time). It now reads it in batches
/// the endpoint takes, and a later read starts at that size instead of being refused again.
#[tokio::test]
async fn a_refused_batch_is_read_again_in_halves_and_the_size_is_kept() {
    let mut code = HashMap::new();
    let first = publish(
        &mut code,
        Address::repeat_byte(0x05),
        0x10,
        (0..1_000u32).map(|i| (i * 7) as u8).collect(),
        100,
    );
    let second = publish(
        &mut code,
        Address::repeat_byte(0x06),
        0x40,
        (0..900u32).map(|i| (i * 13) as u8).collect(),
        100,
    );
    let batches = Arc::new(Mutex::new(Vec::new()));
    let server = TestServer::start(node(Arc::new(code), batches.clone())).await;

    let dir = tempfile::tempdir().unwrap();
    let artifacts = format!(
        "[artifacts]\nalias = \"mock\"\nurl = \"{}\"\nchain_id = {CHAIN}\nmax_requests_per_sec = 1000\nmax_builder_bytes = 33554432\ncidrs = [\"127.0.0.1/32\"]\n",
        server.url()
    );
    let (client, _task) = start(
        dir.path(),
        &config_text(dir.path(), &artifacts),
        test_hooks(),
    )
    .await;

    // 10 chunks: refused at 10 and 5, read in batches of 2.
    let a = fetch(&client, &first)
        .await
        .expect("read through the refusing endpoint");
    assert_eq!((a.len, a.sha256), (1_000, first.sha256));
    assert_eq!(contents(&a), first.bytes);
    let seen = std::mem::take(&mut *batches.lock().unwrap());
    let refused: Vec<usize> = seen.iter().filter(|(_, t)| !t).map(|(n, _)| *n).collect();
    let taken: Vec<usize> = seen.iter().filter(|(_, t)| *t).map(|(n, _)| *n).collect();
    assert_eq!(refused, vec![10, 5], "halved after each refusal: {seen:?}");
    assert_eq!(
        taken.iter().sum::<usize>(),
        10,
        "every chunk read once: {seen:?}"
    );
    assert!(taken.iter().all(|n| *n <= ENDPOINT_BATCH_LIMIT), "{seen:?}");

    // A later read (another artifact) starts at the size that worked: nothing refused.
    let b = fetch(&client, &second).await.expect("second read");
    assert_eq!(contents(&b), second.bytes);
    let seen = std::mem::take(&mut *batches.lock().unwrap());
    assert!(
        seen.iter().all(|(_, t)| *t),
        "no batch refused on the second read: {seen:?}"
    );
    assert_eq!(seen.iter().map(|(n, _)| *n).sum::<usize>(), 9, "{seen:?}");
}

/// A broker reading the mock endpoint `server` serves.
async fn broker_on(
    dir: &std::path::Path,
    server: &TestServer,
) -> (
    zkminer_witness_broker::client::BrokerClient,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let artifacts = format!(
        "[artifacts]\nalias = \"mock\"\nurl = \"{}\"\nchain_id = {CHAIN}\nmax_requests_per_sec = 1000\nmax_builder_bytes = 33554432\ncidrs = [\"127.0.0.1/32\"]\n",
        server.url()
    );
    start(dir, &config_text(dir, &artifacts), test_hooks()).await
}

/// An endpoint's error answer (one JSON-RPC error object, HTTP 200, as a rate limiter answers) to
/// a batch holding one short chunk is the endpoint's failure, not chunks longer than the manifest
/// declares: the builder is not remembered as invalid, and the next fetch serves it.
#[tokio::test]
async fn a_rate_limit_answer_to_a_short_chunk_is_the_endpoints() {
    let mut code = HashMap::new();
    // Two chunks: 100 bytes and 10.
    let p = publish(
        &mut code,
        Address::repeat_byte(0x07),
        0x60,
        (0..110u32).map(|i| (i * 3) as u8).collect(),
        100,
    );
    let short_chunk = Address::repeat_byte(0x61);
    let code = Arc::new(code);
    // The short chunk's next reads answered with the rate limiter's object.
    let limited = Arc::new(AtomicUsize::new(2));
    let left = limited.clone();
    let server = TestServer::start(move |req: zkminer_witness_broker::testkit::TestRequest| {
        let body: Value = serde_json::from_slice(&req.body).expect("JSON-RPC body");
        match body {
            // No batch of more than one read, so the short chunk is read alone.
            Value::Array(calls) if calls.len() > 1 => TestResponse::status(400),
            Value::Array(calls) => {
                let asked: Address = calls[0]["params"][0].as_str().unwrap().parse().unwrap();
                if asked == short_chunk
                    && left
                        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                        .is_ok()
                {
                    return TestResponse::ok(
                        serde_json::to_vec(&json!({
                            "jsonrpc": "2.0",
                            "id": null,
                            "error": {"code": -32005, "message": format!("rate limit exceeded, retry later {}", "-".repeat(200))},
                        }))
                        .unwrap(),
                    );
                }
                TestResponse::ok(
                    serde_json::to_vec(&calls.iter().map(|c| answer(c, &code)).collect::<Vec<_>>())
                        .unwrap(),
                )
            }
            call => TestResponse::ok(serde_json::to_vec(&answer(&call, &code)).unwrap()),
        }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let (client, _task) = broker_on(dir.path(), &server).await;
    // Both attempts of the fetch meet the rate limit: the endpoint's failure.
    assert_eq!(
        fetch(&client, &p).await.err(),
        Some(ArtifactFailure::Endpoint)
    );
    assert_eq!(limited.load(Ordering::SeqCst), 0);
    // Not remembered: the next fetch reads it.
    let a = fetch(&client, &p)
        .await
        .expect("served once the limit is lifted");
    assert_eq!(contents(&a), p.bytes);
}

/// An endpoint that refuses every batch for a while (HTTP 403: a key, quota or payment refused)
/// fails the fetch as the endpoint's and leaves the batch size as it was: the next read sends its
/// chunks in one batch again, not one at a time for the rest of the broker's life.
#[tokio::test]
async fn an_endpoint_that_refuses_every_batch_keeps_its_batch_size() {
    let mut code = HashMap::new();
    let first = publish(
        &mut code,
        Address::repeat_byte(0x08),
        0x70,
        (0..1_000u32).map(|i| (i * 11) as u8).collect(),
        100,
    );
    let second = publish(
        &mut code,
        Address::repeat_byte(0x09),
        0xa0,
        (0..900u32).map(|i| (i * 17) as u8).collect(),
        100,
    );
    let code = Arc::new(code);
    let refusing = Arc::new(AtomicBool::new(true));
    let batches = Arc::new(Mutex::new(Vec::new()));
    let (on, seen) = (refusing.clone(), batches.clone());
    let server = TestServer::start(move |req: zkminer_witness_broker::testkit::TestRequest| {
        let body: Value = serde_json::from_slice(&req.body).expect("JSON-RPC body");
        match body {
            Value::Array(calls) => {
                let refused = on.load(Ordering::SeqCst);
                seen.lock().unwrap().push((calls.len(), !refused));
                if refused {
                    return TestResponse::status(403);
                }
                TestResponse::ok(
                    serde_json::to_vec(&calls.iter().map(|c| answer(c, &code)).collect::<Vec<_>>())
                        .unwrap(),
                )
            }
            call => TestResponse::ok(serde_json::to_vec(&answer(&call, &code)).unwrap()),
        }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let (client, _task) = broker_on(dir.path(), &server).await;
    assert_eq!(
        fetch(&client, &first).await.err(),
        Some(ArtifactFailure::Endpoint)
    );
    let refused: Vec<usize> = std::mem::take(&mut *batches.lock().unwrap())
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    assert!(refused.starts_with(&[10, 5, 2, 1]), "{refused:?}");
    refusing.store(false, Ordering::SeqCst);
    let b = fetch(&client, &second).await.expect("served");
    assert_eq!(contents(&b), second.bytes);
    let seen = std::mem::take(&mut *batches.lock().unwrap());
    assert_eq!(seen, vec![(9, true)], "one batch of all nine chunks");
}

/// A manifest that under-declares its length (ten 8,000-byte chunks declared as 10 bytes, as a
/// hostile requester can publish), read through an endpoint that takes batches of at most 3:
/// refused at 10 and 5, the batch of 2 then comes over its cap and its chunks are read one at a
/// time, the first already longer than declared. Those single reads are not the endpoint's batch
/// limit: an honest builder read next still gets batches of 2, not single requests for an hour.
#[tokio::test]
async fn single_reads_after_an_over_cap_answer_leave_the_batch_size_alone() {
    let mut code = HashMap::new();
    let mut chunks = Vec::new();
    for i in 0..10u8 {
        let a = Address::repeat_byte(0xb0 + i);
        code.insert(a, chunk_runtime_code(&vec![0x5a; 8_000]));
        chunks.push(a);
    }
    let hostile = Published {
        manifest: Address::repeat_byte(0x0a),
        bytes: Vec::new(),
        sha256: B256::repeat_byte(9),
    };
    code.insert(
        hostile.manifest,
        manifest_runtime_code(10, &[9u8; 32], &chunks),
    );
    let honest = publish(
        &mut code,
        Address::repeat_byte(0x0b),
        0x20,
        (0..900u32).map(|i| (i * 19) as u8).collect(),
        100,
    );
    let batches = Arc::new(Mutex::new(Vec::new()));
    let server = TestServer::start(node(Arc::new(code), batches.clone())).await;
    let dir = tempfile::tempdir().unwrap();
    let (client, _task) = broker_on(dir.path(), &server).await;
    assert!(
        matches!(
            fetch(&client, &hostile).await.err(),
            Some(ArtifactFailure::ChunkInvalid { .. })
        ),
        "the chunks are longer than declared"
    );
    let seen = std::mem::take(&mut *batches.lock().unwrap());
    assert!(
        seen.starts_with(&[(10, false), (5, false), (2, true)]),
        "{seen:?}"
    );
    let b = fetch(&client, &honest).await.expect("served");
    assert_eq!(contents(&b), honest.bytes);
    let seen = std::mem::take(&mut *batches.lock().unwrap());
    let taken: Vec<usize> = seen.iter().filter(|(_, t)| *t).map(|(n, _)| *n).collect();
    assert!(
        taken.iter().any(|n| *n > 1),
        "not single requests: {seen:?}"
    );
    assert_eq!(taken.iter().sum::<usize>(), 9, "{seen:?}");
}
