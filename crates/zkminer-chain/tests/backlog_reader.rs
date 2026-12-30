//! Chainless test of `da::BacklogReader` (witness-construction-jobs §13.5).
//!
//! A loopback JSON-RPC stub serves a small chain — headers by number and by the `latest` / `safe`
//! tags, and `eth_getBlockReceipts` with OP Stack receipts — and counts every request, so the REAL
//! reader runs against controlled chain state with no node: the sum over (safe, head], the per-block
//! cache (a second reading fetches only new blocks), reorg handling, the scan cap and an endpoint
//! whose receipts carry no `l1GasUsed`; readings in several pacer lanes at once: one cache, and
//! no wait behind a reading in a lower lane; a fulfil's reading, which waits a few seconds at
//! most and leaves the rest of the window to a reading in the background; and a planning reading
//! (the Keccak STARK claim gate's, the session uploader's), made in the default lane whatever its
//! caller's, with the reader's latest complete reading standing in for one cut off.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alloy::primitives::{address, keccak256, Address, B256};
use alloy::signers::local::PrivateKeySigner;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use zkminer_chain::client::ChainClient;
use zkminer_chain::da::{
    Backlog, BacklogConfig, BacklogReader, BacklogSource, FULFIL_DA_WAIT, STALE_READING,
};
use zkminer_chain::rpc_meter::{with_lane, Lane};

const CHAIN_ID: u64 = 743111;

/// The stub's chain: blocks `0..=head`, each hash derived from `(number, fork[number])`.
struct Chain {
    head: u64,
    safe: u64,
    /// A block's "fork id": changing it for a range of blocks reorgs them (new hashes).
    fork: HashMap<u64, u64>,
    /// Blocks whose user receipt carries no `l1GasUsed` (an endpoint that is not op-geth).
    no_l1_gas: Vec<u64>,
    /// Requests served, by method.
    calls: HashMap<String, u64>,
    /// Block numbers whose receipts were requested, in order.
    receipts_for: Vec<u64>,
    /// How long the endpoint takes to answer one `eth_getBlockReceipts`.
    receipt_delay: Duration,
}

impl Chain {
    fn hash(&self, n: u64) -> B256 {
        let f = self.fork.get(&n).copied().unwrap_or(0);
        keccak256(format!("block {n} fork {f}"))
    }

    /// Estimated DA bytes of the user transaction in block `n` (fork-dependent, so a reorg shows).
    fn user_bytes(&self, n: u64) -> u64 {
        100 + (n % 7) * 10 + self.fork.get(&n).copied().unwrap_or(0) * 1_000
    }

    fn header(&self, n: u64) -> Value {
        let z = format!("{:#x}", B256::ZERO);
        json!({
            "hash": format!("{:#x}", self.hash(n)),
            "parentHash": format!("{:#x}", if n == 0 { B256::ZERO } else { self.hash(n - 1) }),
            "sha3Uncles": z, "miner": format!("{:#x}", Address::ZERO), "stateRoot": z,
            "transactionsRoot": z, "receiptsRoot": z,
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "difficulty": "0x0", "number": format!("0x{n:x}"), "gasLimit": "0x1c9c380",
            "gasUsed": "0x0", "timestamp": format!("0x{:x}", 1_800_000_000u64.wrapping_add(12u64.wrapping_mul(n))),
            "extraData": "0x", "mixHash": z, "nonce": "0x0000000000000000",
            "baseFeePerGas": "0xfe", "transactions": [], "uncles": [],
        })
    }

    fn receipts(&self, n: u64) -> Value {
        let h = format!("{:#x}", self.hash(n));
        let num = format!("0x{n:x}");
        let mut user = json!({"type": "0x2", "blockNumber": num, "blockHash": h});
        if !self.no_l1_gas.contains(&n) {
            user["l1GasUsed"] = json!(format!("0x{:x}", self.user_bytes(n) * 16));
        }
        json!([
            {"type": "0x7e", "blockNumber": num, "blockHash": h},
            user,
            // A PoP payout: skipped whatever it carries.
            {"type": "0x7d", "blockNumber": num, "blockHash": h, "l1GasUsed": "0xffff"},
        ])
    }
}

fn handle(req: &Value, c: &Arc<Mutex<Chain>>) -> Value {
    let method = req["method"].as_str().unwrap_or_default().to_string();
    let params = &req["params"];
    let mut c = c.lock().unwrap();
    *c.calls.entry(method.clone()).or_default() += 1;
    let block_of = |tag: &str, c: &Chain| -> Option<u64> {
        match tag {
            "latest" | "pending" => Some(c.head),
            "safe" => Some(c.safe),
            t => u64::from_str_radix(t.trim_start_matches("0x"), 16).ok(),
        }
    };
    let result: Value = match method.as_str() {
        "eth_chainId" => json!(format!("0x{:x}", CHAIN_ID)),
        "eth_blockNumber" => json!(format!("0x{:x}", c.head)),
        "eth_getBlockByNumber" => match block_of(params[0].as_str().unwrap_or("latest"), &c) {
            Some(n) if n <= c.head => c.header(n),
            _ => Value::Null,
        },
        "eth_getBlockReceipts" => {
            let n = block_of(params[0].as_str().unwrap(), &c).unwrap();
            c.receipts_for.push(n);
            c.receipts(n)
        }
        other => panic!("stub RPC got an unexpected method: {other}"),
    };
    json!({ "jsonrpc": "2.0", "id": req["id"].clone(), "result": result })
}

async fn start_stub(chain: Arc<Mutex<Chain>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let chain = chain.clone();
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
                        let delay = chain.lock().unwrap().receipt_delay;
                        tokio::time::sleep(delay).await;
                    }
                    let resp = match &body {
                        Value::Array(reqs) => {
                            Value::Array(reqs.iter().map(|r| handle(r, &chain)).collect())
                        }
                        r => handle(r, &chain),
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

fn config(rpc_url: &str, requests_per_sec: u32) -> zkminer_config::ZkMinerConfig {
    let mut c = zkminer_config::ZkMinerConfig::default();
    c.chain.rpc_url = rpc_url.to_string();
    c.chain.chain_id = CHAIN_ID;
    c.chain.max_requests_per_sec = Some(requests_per_sec);
    let a = |x: Address| format!("{x:#x}");
    c.contracts.hemi_prove = a(address!("00000000000000000000000000000000000000CC"));
    c.contracts.hemi_prove_staking = a(address!("00000000000000000000000000000000000000BB"));
    c.contracts.hemi_prove_registry = a(address!("00000000000000000000000000000000000000DD"));
    c.contracts.hemi_token = a(address!("00000000000000000000000000000000000000AA"));
    c
}

async fn setup(head: u64, safe: u64) -> (Arc<Mutex<Chain>>, ChainClient) {
    setup_paced(head, safe, 1_000).await
}

/// [`setup`], with the client's pacer at `requests_per_sec`.
async fn setup_paced(
    head: u64,
    safe: u64,
    requests_per_sec: u32,
) -> (Arc<Mutex<Chain>>, ChainClient) {
    let chain = Arc::new(Mutex::new(Chain {
        head,
        safe,
        fork: HashMap::new(),
        no_l1_gas: Vec::new(),
        calls: HashMap::new(),
        receipts_for: Vec::new(),
        receipt_delay: Duration::ZERO,
    }));
    let url = start_stub(chain.clone()).await;
    let client = ChainClient::new(&config(&url, requests_per_sec), PrivateKeySigner::random())
        .await
        .expect("client on the stub");
    (chain, client)
}

/// Wait (up to `secs`) until `done` holds.
async fn wait_until(what: &str, secs: u64, mut done: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(secs);
    while !done() {
        assert!(Instant::now() < until, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn expected(chain: &Chain) -> u64 {
    (chain.safe + 1..=chain.head)
        .map(|n| chain.user_bytes(n))
        .sum()
}

#[tokio::test]
async fn sums_the_unposted_window_and_reads_each_block_once() {
    let (chain, client) = setup(1_000, 990).await;
    let reader = BacklogReader::default();
    let r = reader.read(&client).await;
    let want = expected(&chain.lock().unwrap());
    assert_eq!(r.backlog, Backlog::Known(want), "{r:?}");
    assert_eq!(r.chain_bytes, Some(want));
    assert_eq!(
        (r.head, r.safe, r.safe_lag_secs),
        (Some(1_000), Some(990), Some(120))
    );
    assert_eq!(r.blocks_fetched, 10);
    assert_eq!(
        chain.lock().unwrap().receipts_for,
        (991..=1_000).collect::<Vec<_>>()
    );

    // The head moves 3 blocks and the safe head 2: only the 3 new blocks are fetched.
    {
        let mut c = chain.lock().unwrap();
        c.head = 1_003;
        c.safe = 992;
        c.receipts_for.clear();
    }
    let r = reader.read(&client).await;
    let want = expected(&chain.lock().unwrap());
    assert_eq!(r.backlog, Backlog::Known(want), "{r:?}");
    assert_eq!(r.blocks_fetched, 3);
    assert_eq!(
        chain.lock().unwrap().receipts_for,
        vec![1_001, 1_002, 1_003]
    );

    // Nothing new: no receipts at all, and two header reads (head, safe).
    let before = chain.lock().unwrap().calls.clone();
    let r = reader.read(&client).await;
    assert_eq!(r.backlog, Backlog::Known(want));
    assert_eq!(r.blocks_fetched, 0);
    let after = chain.lock().unwrap().calls.clone();
    assert_eq!(
        after.get("eth_getBlockReceipts"),
        before.get("eth_getBlockReceipts")
    );
    assert_eq!(
        after["eth_getBlockByNumber"] - before["eth_getBlockByNumber"],
        2,
        "a reading with nothing new costs the two headers"
    );

    // This key's own unmined fulfils count too.
    client
        .da_book()
        .note_accepted(B256::repeat_byte(1), 5, 1_400, 1_003);
    let r = reader.read(&client).await;
    assert_eq!(r.own_unmined_bytes, 1_400);
    assert_eq!(r.backlog, Backlog::Known(want + 1_400));
}

#[tokio::test]
async fn a_reorg_drops_the_cache() {
    let (chain, client) = setup(1_000, 990).await;
    let reader = BacklogReader::default();
    reader.read(&client).await;
    // Blocks 998.. are replaced (new hashes, new contents), and the head moves on to 1,001.
    {
        let mut c = chain.lock().unwrap();
        for n in 998..=1_001 {
            c.fork.insert(n, 1);
        }
        c.head = 1_001;
        c.receipts_for.clear();
    }
    let r = reader.read(&client).await;
    let want = expected(&chain.lock().unwrap());
    assert_eq!(
        r.backlog,
        Backlog::Known(want),
        "the reorged contents count: {r:?}"
    );
    // The new block did not extend the cached 1,000: the whole window was re-read.
    assert_eq!(
        chain.lock().unwrap().receipts_for,
        (991..=1_001).collect::<Vec<_>>()
    );

    // The head itself replaced at the same height: also re-read.
    {
        let mut c = chain.lock().unwrap();
        c.fork.insert(1_001, 2);
        c.receipts_for.clear();
    }
    let r = reader.read(&client).await;
    assert_eq!(r.backlog, Backlog::Known(expected(&chain.lock().unwrap())));
    assert_eq!(
        chain.lock().unwrap().receipts_for,
        (991..=1_001).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn a_long_lag_or_a_non_op_endpoint_reads_as_unknown() {
    // More unposted blocks than the cap: unknown, and nothing scanned.
    let (chain, client) = setup(1_000, 800).await;
    let reader = BacklogReader::new(BacklogConfig { max_blocks: 150 });
    let r = reader.read(&client).await;
    assert_eq!(r.backlog, Backlog::Unknown);
    assert!(r.note.as_deref().unwrap().contains("scan cap"), "{r:?}");
    assert_eq!(r.safe_lag_secs, Some(2_400), "the lag is still reported");
    assert!(chain.lock().unwrap().receipts_for.is_empty());

    // A user receipt without l1GasUsed (anvil, a non-OP node): unknown.
    let (chain, client) = setup(1_000, 990).await;
    chain.lock().unwrap().no_l1_gas.push(995);
    let r = BacklogReader::default().read(&client).await;
    assert_eq!(r.backlog, Backlog::Unknown);
    assert!(r.note.as_deref().unwrap().contains("l1GasUsed"), "{r:?}");
}

/// Block numbers at the top of their range (no chain has them: a lying or broken endpoint). The
/// window between them is empty and `safe + 1` does not exist: the reader says unknown, where the
/// sum used to wrap to block 0 and the reader to list every block number there is.
#[tokio::test]
async fn block_numbers_at_the_top_of_their_range_read_as_unknown() {
    let (chain, client) = setup(u64::MAX, u64::MAX).await;
    let read = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        BacklogReader::default().read(&client),
    )
    .await
    .expect("the read ends");
    assert_eq!(read.backlog, Backlog::Unknown);
    assert!(
        read.note.as_deref().unwrap().contains("out of range"),
        "{read:?}"
    );
    assert!(chain.lock().unwrap().receipts_for.is_empty());
}

/// One reader serves a client and every clone of it: what one of them read, the others find.
#[tokio::test]
async fn a_client_and_its_clones_read_through_one_cache() {
    let (chain, client) = setup(1_000, 990).await;
    let clone = client.clone();
    assert!(Arc::ptr_eq(
        &client.backlog_reader(),
        &clone.backlog_reader()
    ));
    let first = client.backlog_reader().read(&client).await;
    assert_eq!(first.blocks_fetched, 10);
    let second = clone.backlog_reader().read(&clone).await;
    assert_eq!(second.backlog, first.backlog);
    assert_eq!(second.blocks_fetched, 0, "the clone read the window again");
    assert_eq!(chain.lock().unwrap().receipts_for.len(), 10);
}

/// A reading for a held lock is not held behind one in a lower pacer lane. Here a scan in the
/// default lane is under way when that lane stops getting slots (lock transactions take every one
/// the held-lock lane leaves), so it stands still part-way: the held lock's reading goes on in its
/// own lane with what that scan had cached, and the starved one then finds the rest.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_locks_reading_does_not_wait_for_a_scan_in_a_lower_lane() {
    let (chain, client) = setup_paced(1_010, 1_000, 10).await;
    chain.lock().unwrap().receipt_delay = Duration::from_millis(50);
    let reader = client.backlog_reader();
    let low = {
        let (r, c) = (reader.clone(), client.clone());
        tokio::spawn(with_lane(Lane::Default, async move { r.read(&c).await }))
    };
    wait_until("the default-lane scan to be under way", 20, || {
        chain.lock().unwrap().receipts_for.len() >= 2
    })
    .await;
    // Two streams of lock-lane requests: one is always waiting when a slot comes.
    let busy: Vec<_> = (0..2)
        .map(|_| {
            let c = client.clone();
            tokio::spawn(with_lane(Lane::Lock, async move {
                loop {
                    let _ = c.get_block_number().await;
                }
            }))
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let starved_at = client.rpc_lane_stats().dispatched(Lane::Default);
    assert!(!low.is_finished(), "the default-lane scan was not starved");

    let held = tokio::time::timeout(
        Duration::from_secs(20),
        with_lane(Lane::HeldLock, reader.read(&client)),
    )
    .await
    .expect("the held lock's reading waited for the starved scan");
    assert_eq!(
        held.backlog,
        Backlog::Known(expected(&chain.lock().unwrap()))
    );
    // It read what the starved scan had not, and nothing that scan had.
    assert!((1..=8).contains(&held.blocks_fetched), "{held:?}");
    assert!(!low.is_finished());
    assert_eq!(
        client.rpc_lane_stats().dispatched(Lane::Default),
        starved_at,
        "the default lane got a slot"
    );

    // Once the pacer has room, the starved scan ends with nothing left to fetch.
    for b in busy {
        b.abort();
    }
    let low = tokio::time::timeout(Duration::from_secs(20), low)
        .await
        .expect("the default-lane reading ends")
        .unwrap();
    assert_eq!(low.backlog, held.backlog);
    let requests = chain.lock().unwrap().receipts_for.len() as u64;
    assert_eq!(low.blocks_fetched + held.blocks_fetched, requests);
    assert!((10..=11).contains(&requests), "{requests} receipt reads");
}

/// Readings in one lane take turns: the second finds what the first fetched, and no block is
/// fetched twice.
#[tokio::test(flavor = "multi_thread")]
async fn readings_in_one_lane_do_not_fetch_a_block_twice() {
    let (chain, client) = setup(1_020, 1_000).await;
    chain.lock().unwrap().receipt_delay = Duration::from_millis(20);
    let reader = client.backlog_reader();
    let (a, b, c) = tokio::join!(
        reader.read(&client),
        reader.read(&client),
        reader.read(&client)
    );
    let want = Backlog::Known(expected(&chain.lock().unwrap()));
    assert_eq!((a.backlog, b.backlog, c.backlog), (want, want, want));
    assert_eq!(a.blocks_fetched + b.blocks_fetched + c.blocks_fetched, 20);
    assert_eq!(
        chain.lock().unwrap().receipts_for,
        (1_001..=1_020).collect::<Vec<_>>()
    );
}

/// A fulfil waits for its reading a few seconds at most: one not done by then is unknown (which
/// never holds a first send). What it fetched stays cached, the rest of the window is read in the
/// background in the default lane (never the held lock's), and the next reading finds it read.
#[tokio::test(flavor = "multi_thread")]
async fn a_fulfils_reading_is_cut_off_and_finished_in_the_background() {
    let (chain, client) = setup_paced(1_040, 1_000, 50).await;
    chain.lock().unwrap().receipt_delay = Duration::from_millis(100);
    let source = BacklogSource::Reader(client.backlog_reader());
    let before = client.rpc_lane_stats();
    let started = Instant::now();
    let cut = with_lane(
        Lane::HeldLock,
        source.read_within(&client, Duration::from_millis(1_000)),
    )
    .await;
    assert!(
        started.elapsed() < Duration::from_millis(1_800),
        "the reading held its caller for {:?}",
        started.elapsed()
    );
    assert_eq!(cut.backlog, Backlog::Unknown, "{cut:?}");
    assert!(cut.cut_off, "{cut:?}");
    assert!(
        cut.note.as_deref().unwrap().contains("did not finish"),
        "{cut:?}"
    );
    let at_cut = chain.lock().unwrap().receipts_for.len();
    assert!((1..40).contains(&at_cut), "{at_cut} of 40 blocks read");
    let held_at_cut = client.rpc_lane_stats().dispatched(Lane::HeldLock);

    // The rest of the window, in the background: in the default lane, none in the held lock's.
    wait_until("the background reading", 30, || {
        chain.lock().unwrap().receipts_for.len() >= 40
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let after = client.rpc_lane_stats();
    assert_eq!(after.dispatched(Lane::HeldLock), held_at_cut);
    assert!(
        after.dispatched(Lane::Default) - before.dispatched(Lane::Default) >= (40 - at_cut) as u64,
        "{before:?} -> {after:?}"
    );
    // Every block read, and none twice but the one in flight at the cut.
    let mut reads = chain.lock().unwrap().receipts_for.clone();
    assert!(reads.len() <= 41, "{reads:?}");
    reads.sort_unstable();
    reads.dedup();
    assert_eq!(reads, (1_001..=1_040).collect::<Vec<_>>());

    // The next reading is whole, with nothing left to fetch.
    let next = source
        .read_within(&client, Duration::from_millis(1_000))
        .await;
    assert_eq!(
        next.backlog,
        Backlog::Known(expected(&chain.lock().unwrap())),
        "{next:?}"
    );
    assert_eq!(next.blocks_fetched, 0);
    assert!(!next.cut_off);

    // An unknown the chain answers (a lag past the scan cap) is not a cut-off: it is evidence.
    let (_, client) = setup(1_000, 800).await;
    let capped = BacklogSource::Reader(client.backlog_reader())
        .read_within(&client, Duration::from_secs(5))
        .await;
    assert_eq!(capped.backlog, Backlog::Unknown);
    assert!(!capped.cut_off, "{capped:?}");
}

/// With no time left for it, no reading is started at all.
#[tokio::test]
async fn no_time_left_reads_nothing() {
    let (chain, client) = setup(1_010, 1_000).await;
    let before = chain.lock().unwrap().calls.clone();
    let r = BacklogSource::Reader(client.backlog_reader())
        .read_within(&client, Duration::ZERO)
        .await;
    assert_eq!(r.backlog, Backlog::Unknown);
    assert_eq!(r.safe_lag_secs, None);
    assert!(r.cut_off);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(chain.lock().unwrap().calls, before, "a request went out");
}

/// A planning reading (the Keccak STARK claim gate's) made from the witness pre-claim path, at the
/// default 4 requests a second, of which that lane gets one a second. In that lane its two
/// headers and five receipts took about 7 s, so the 5 s wait cut it off at every refresh and the
/// gate held every Keccak STARK claim. It is made in the default lane and finishes.
#[tokio::test(flavor = "multi_thread")]
async fn a_planning_reading_from_the_pre_claim_path_takes_the_default_lane() {
    let (chain, client) = setup_paced(1_005, 1_000, 4).await;
    let source = BacklogSource::Reader(client.backlog_reader());
    let before = client.rpc_lane_stats();
    let started = Instant::now();
    let r = with_lane(
        Lane::PreClaim,
        source.read_for_planning(&client, FULFIL_DA_WAIT),
    )
    .await;
    assert_eq!(
        r.backlog,
        Backlog::Known(expected(&chain.lock().unwrap())),
        "{r:?} after {:?}",
        started.elapsed()
    );
    assert!(!r.cut_off);
    let after = client.rpc_lane_stats();
    assert_eq!(
        after.dispatched(Lane::PreClaim),
        before.dispatched(Lane::PreClaim),
        "a request of the reading went out in the pre-claim lane"
    );
}

/// A planning reading cut off gives way to the reader's latest complete reading, whoever made it:
/// here the background reading the first cut-off started, which no caller waited for. With none
/// yet (a cold reader), the cut-off one stands: unknown.
#[tokio::test(flavor = "multi_thread")]
async fn a_cut_off_planning_reading_gives_way_to_the_readers_latest_complete_one() {
    let (chain, client) = setup_paced(1_040, 1_000, 50).await;
    chain.lock().unwrap().receipt_delay = Duration::from_millis(100);
    let reader = client.backlog_reader();
    let source = BacklogSource::Reader(reader.clone());
    let wait = Duration::from_millis(500);
    let first = source.read_for_planning(&client, wait).await;
    assert_eq!(first.backlog, Backlog::Unknown, "{first:?}");
    assert!(first.cut_off);
    wait_until("the background reading", 30, || {
        reader.recent(STALE_READING).is_some()
    })
    .await;
    let read = Backlog::Known(expected(&chain.lock().unwrap()));
    assert_eq!(reader.recent(STALE_READING).unwrap().backlog, read);
    // Twenty new blocks, slow to serve: the next reading is cut off too, and the background
    // reading's stands in for it.
    {
        let mut c = chain.lock().unwrap();
        c.head += 20;
        c.receipt_delay = Duration::from_millis(400);
    }
    let next = source.read_for_planning(&client, wait).await;
    assert_eq!(next.backlog, read, "{next:?}");
    assert!(!next.cut_off);
    // The fulfil path's own reading is not given a stand-in: a cut-off stays one for it.
    let own = source.read_within(&client, wait).await;
    assert!(own.cut_off && own.backlog == Backlog::Unknown, "{own:?}");
}
