//! Chainless test for `ChainClient::nonce_gap_frontier`.
//!
//! A loopback JSON-RPC stub reports whatever `latest` and `pending` transaction counts a
//! test asks for, so the REAL detector runs against controlled chain state with no node.
//!
//! The detector must be able to nominate a hole ABOVE the mined frontier, not only AT it. A
//! hole above the mined frontier is the shape left by a leaked reservation (a task that
//! reserved a nonce then panicked, was cancelled at an await, or returned down a path that
//! skips `abort`): `pending` sits AT the hole, strictly above `mined`, and there is no local
//! trace at `mined` because the leak is not at `mined`. Every tx above the hole is queued and
//! unmineable; for a releaseJob that means its collateral rides to the lock deadline and is
//! lost. So the detector reads the hole off the node rather than assuming it is the mined
//! frontier: `eth_getTransactionCount` at `pending` IS the lowest nonce with no executable tx.

use std::sync::{Arc, Mutex};

use alloy::primitives::{address, Address};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use zkminer_chain::client::{ChainClient, SignedKind};

const CHAIN_ID: u64 = 743111;
const KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

#[derive(Clone, Default)]
struct Counts {
    mined: u64,
    pending: u64,
    /// Every raw transaction handed to `eth_sendRawTransaction`, in order.
    sent: Vec<Vec<u8>>,
    /// Whether `eth_getTransactionByHash` knows what was sent (a replica that pools nothing of
    /// ours knows none of it).
    knows_sent: bool,
    /// An error message `eth_sendRawTransaction` answers with (the bytes are still recorded).
    send_error: Option<&'static str>,
    /// How many `latest` transaction counts fail before one is answered.
    fail_latest: u32,
    /// What `jobs()` answers: `(status, prover)`; `None` answers an error (an unreadable record).
    job: Option<(u8, alloy::primitives::Address)>,
}

fn rpc_error(id: &Value, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id.clone(), "error": { "code": -32000, "message": message } })
}

/// A pending transaction as a node answers `eth_getTransactionByHash`, from its raw bytes.
fn pending_tx_json(raw: &[u8]) -> Value {
    use alloy::consensus::transaction::SignerRecoverable as _;
    use alloy::eips::eip2718::Decodable2718 as _;
    let envelope = alloy::consensus::TxEnvelope::decode_2718(&mut &raw[..]).unwrap();
    let from = envelope.recover_signer().unwrap();
    let tx = alloy::rpc::types::Transaction {
        inner: alloy::consensus::transaction::Recovered::new_unchecked(envelope, from),
        block_hash: None,
        block_number: None,
        transaction_index: None,
        effective_gas_price: None,
    };
    serde_json::to_value(tx).unwrap()
}

fn handle(req: &Value, c: &Arc<Mutex<Counts>>) -> Value {
    let method = req["method"].as_str().unwrap_or_default();
    let params = &req["params"];
    let result: Value = match method {
        "eth_chainId" => json!(format!("0x{:x}", CHAIN_ID)),
        "eth_blockNumber" => json!("0x100"),
        "eth_getTransactionCount" => {
            // params[1] is the block tag; alloy sends "pending" for `.pending()`.
            let tag = params[1].as_str().unwrap_or("latest");
            let mut c = c.lock().unwrap();
            if tag != "pending" && c.fail_latest > 0 {
                c.fail_latest -= 1;
                return rpc_error(&req["id"], "upstream request timed out");
            }
            let n = if tag == "pending" { c.pending } else { c.mined };
            json!(format!("0x{n:x}"))
        }
        "eth_getBlockByNumber" => json!({
            "hash": format!("0x{}", "11".repeat(32)), "parentHash": format!("0x{}", "00".repeat(32)),
            "sha3Uncles": format!("0x{}", "00".repeat(32)), "miner": format!("0x{}", "00".repeat(20)),
            "stateRoot": format!("0x{}", "00".repeat(32)),
            "transactionsRoot": format!("0x{}", "00".repeat(32)),
            "receiptsRoot": format!("0x{}", "00".repeat(32)),
            "logsBloom": format!("0x{}", "00".repeat(256)), "difficulty": "0x0", "number": "0x100",
            "gasLimit": "0x1c9c380", "gasUsed": "0x0", "extraData": "0x",
            "timestamp": format!("0x{:x}", std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()),
            "mixHash": format!("0x{}", "00".repeat(32)), "nonce": format!("0x{}", "00".repeat(8)),
            "baseFeePerGas": "0x7", "transactions": [], "uncles": []
        }),
        "eth_getBalance" => json!("0xde0b6b3a7640000"),
        "eth_getTransactionByHash" => {
            let want = params[0].as_str().unwrap_or_default().to_ascii_lowercase();
            let c = c.lock().unwrap();
            c.sent
                .iter()
                .find(|raw| format!("{:#x}", alloy::primitives::keccak256(raw)) == want)
                .filter(|_| c.knows_sent)
                .map_or(Value::Null, |raw| pending_tx_json(raw))
        }
        // Enough of a node to let a REAL heal broadcast and then wait for a receipt that
        // never comes. Without these the send panics the stub thread, the heal takes its
        // Err path, and any test of the receipt-wait path silently measures nothing.
        "eth_gasPrice" | "eth_maxPriorityFeePerGas" => json!("0x3b9aca00"),
        "eth_estimateGas" => json!("0x5208"),
        "eth_feeHistory" => json!({
            "oldestBlock": "0xfe",
            "baseFeePerGas": ["0x7", "0x7", "0x7"],
            "gasUsedRatio": [0.5, 0.5],
            "reward": [["0x3b9aca00"], ["0x3b9aca00"]],
        }),
        "eth_sendRawTransaction" => {
            let raw = params[0].as_str().unwrap_or("0x");
            let bytes = alloy::hex::decode(raw.trim_start_matches("0x")).unwrap_or_default();
            let hash = format!("{:#x}", alloy::primitives::keccak256(&bytes));
            let mut c = c.lock().unwrap();
            c.sent.push(bytes);
            if let Some(message) = c.send_error {
                return rpc_error(&req["id"], message);
            }
            json!(hash)
        }
        // The router's `jobs()` record: 27 words, the status at 1 and the prover at 8.
        "eth_call" => match c.lock().unwrap().job {
            Some((status, prover)) => {
                let mut words = vec![0u8; 27 * 32];
                words[63] = status;
                words[8 * 32 + 12..9 * 32].copy_from_slice(prover.as_slice());
                json!(format!("0x{}", alloy::hex::encode(words)))
            }
            None => return rpc_error(&req["id"], "execution reverted"),
        },
        // Accepted, but never mined: the state the receipt budget exists to bound.
        "eth_getTransactionReceipt" => Value::Null,
        other => panic!("stub RPC got an unexpected method: {other}"),
    };
    json!({ "jsonrpc": "2.0", "id": req["id"].clone(), "result": result })
}

async fn start_stub(counts: Arc<Mutex<Counts>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = match listener.accept().await {
                Ok(x) => x,
                Err(_) => return,
            };
            let counts = counts.clone();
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
                            Value::Array(reqs.iter().map(|r| handle(r, &counts)).collect())
                        }
                        r => handle(r, &counts),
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
    c.contracts.hemi_prove = fmt(address!("00000000000000000000000000000000000000CC"));
    c.contracts.hemi_prove_staking = fmt(address!("00000000000000000000000000000000000000BB"));
    c.contracts.hemi_prove_registry = fmt(address!("00000000000000000000000000000000000000DD"));
    c.contracts.hemi_token = fmt(address!("00000000000000000000000000000000000000AA"));
    c
}

fn fmt(a: Address) -> String {
    format!("{a:#x}")
}

/// Build a client whose allocator has handed out nonces up to `next - 1`.
///
/// The allocator anchors at the node's PENDING count on its first reservation, so the stub
/// starts there and the counts are set afterwards — mirroring reality, where the hole opens
/// after the nonces around it were handed out.
async fn client_with(mined: u64, pending: u64, next: u64) -> ChainClient {
    client_from(mined, mined, pending, next).await
}

/// `anchor_at` is what the node reports when the allocator first syncs; `mined`/`pending`
/// are what it reports afterwards. Separating them lets a test advance the chain underneath
/// a synced allocator, which is the only way to reach `next == mined` with `synced == true`.
async fn client_from(anchor_at: u64, mined: u64, pending: u64, next: u64) -> ChainClient {
    client_and_stub(anchor_at, mined, pending, next).await.0
}

/// [`client_from`], with the stub's state for the test to change and read.
async fn client_and_stub(
    anchor_at: u64,
    mined: u64,
    pending: u64,
    next: u64,
) -> (ChainClient, Arc<Mutex<Counts>>) {
    let counts = Arc::new(Mutex::new(Counts {
        mined: anchor_at,
        pending: anchor_at,
        ..Default::default()
    }));
    let url = start_stub(counts.clone()).await;
    let signer: alloy::signers::local::PrivateKeySigner = KEY.parse().unwrap();
    let client = ChainClient::new(&config(&url), signer).await.unwrap();
    // Hand out nonces `anchor_at .. next-1`, so `peek_next() == next`.
    for _ in anchor_at..next {
        client.reserve_nonce().await.unwrap();
    }
    if next > anchor_at {
        assert_eq!(client.peek_nonce(), Some(next), "test setup: wrong `next`");
    }
    // Now set the chain state under it: executable txs up to `pending`, nothing AT `pending`.
    {
        let mut c = counts.lock().unwrap();
        c.mined = mined;
        c.pending = pending;
    }
    (client, counts)
}

/// A hole above the mined frontier: mined=100, txs executable at 100 and 101, hole at 102,
/// queued txs at 103-104. `pending`(102) is strictly above `mined`(100) and there is no local
/// abort record at 100, so the detector must read the hole off the node at `pending` rather
/// than looking only at the mined frontier.
#[tokio::test(flavor = "multi_thread")]
async fn detects_a_hole_above_the_mined_frontier() {
    let c = client_with(100, 102, 105).await;
    assert_eq!(
        c.nonce_gap_frontier().await.unwrap(),
        Some(102),
        "a hole above the mined frontier must be detected — everything above it is queued \
         and unmineable, and a queued releaseJob loses its collateral at the lock deadline"
    );
}

/// The classic case must be unchanged: the hole IS the mined frontier.
#[tokio::test(flavor = "multi_thread")]
async fn still_detects_a_hole_at_the_mined_frontier() {
    let c = client_with(100, 100, 103).await;
    assert_eq!(c.nonce_gap_frontier().await.unwrap(), Some(100));
}

/// A single reserved-but-not-yet-sent nonce is NOT a hole. This is the false positive the
/// `> pending + 1` guard exists to prevent: filling it would collide with the task's own
/// imminent broadcast.
#[tokio::test(flavor = "multi_thread")]
async fn a_lone_unsent_reservation_is_not_a_hole() {
    // At the frontier: reserved 100, nothing sent yet.
    assert_eq!(
        client_with(100, 100, 101)
            .await
            .nonce_gap_frontier()
            .await
            .unwrap(),
        None
    );
    // Above the frontier: 100-101 executable, 102 reserved but unsent, nothing above it.
    assert_eq!(
        client_with(100, 102, 103)
            .await
            .nonce_gap_frontier()
            .await
            .unwrap(),
        None
    );
}

/// Nothing handed out past the mined frontier => nothing of ours can be stuck. Reached by
/// letting the chain catch up to a SYNCED allocator (anchored at 100, handed out 100, then
/// the chain mines it so mined == next == 101).
#[tokio::test(flavor = "multi_thread")]
async fn no_gap_when_the_allocator_is_level_with_chain() {
    let c = client_from(100, 101, 101, 101).await;
    assert_eq!(
        c.peek_nonce(),
        Some(101),
        "must be SYNCED and level, not unsynced"
    );
    assert_eq!(c.nonce_gap_frontier().await.unwrap(), None);
}

/// An allocator that has never anchored knows nothing about the chain and must never
/// nominate a hole — there is no first-person evidence that anything is ours.
#[tokio::test(flavor = "multi_thread")]
async fn an_unsynced_allocator_never_reports_a_gap() {
    let counts = Arc::new(Mutex::new(Counts {
        mined: 100,
        pending: 100,
        ..Default::default()
    }));
    let url = start_stub(counts).await;
    let signer: alloy::signers::local::PrivateKeySigner = KEY.parse().unwrap();
    let c = ChainClient::new(&config(&url), signer).await.unwrap();
    assert_eq!(c.peek_nonce(), None, "no reservation yet => unsynced");
    assert_eq!(c.nonce_gap_frontier().await.unwrap(), None);
}

/// A fully-executable queue is not a hole, however long it is: `pending` has advanced past
/// everything we handed out, so every tx will mine in order.
#[tokio::test(flavor = "multi_thread")]
async fn a_healthy_backlog_is_not_a_hole() {
    assert_eq!(
        client_with(100, 105, 105)
            .await
            .nonce_gap_frontier()
            .await
            .unwrap(),
        None
    );
}

/// A load-balanced RPC can serve a STALE pending read that trails `mined`. That must never
/// be taken at face value and turned into a fabricated low hole — filling a nonce below the
/// mined frontier is meaningless, and the resulting tx would be rejected "nonce too low"
/// every tick.
#[tokio::test(flavor = "multi_thread")]
async fn a_stale_pending_read_below_mined_never_fabricates_a_low_hole() {
    let c = client_with(100, 98, 105).await;
    let got = c.nonce_gap_frontier().await.unwrap();
    assert!(
        got.is_none_or(|h| h >= 100),
        "nominated {got:?}, which is below the mined frontier"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// nonce_gap_safe_to_fill — the SHUTDOWN gate.
//
// Filling a hole during shutdown is destructive when the nonce is actually a live unsent
// reservation: heal bids >= 4x base, the release ladder tops out at 1.15^9 ~= 3.52x base and
// never lifts over the recorded floor, so the releaseJob is rejected "replacement
// underpriced" on all 5 attempts and never reaches the wire — silently, with the process
// exiting immediately after. So the gate demands a first-person abort record at the hole.
// ─────────────────────────────────────────────────────────────────────────────

/// The abandon path pre-reserves a nonce for EVERY doomed job in one burst before any task
/// sends. A task still in pre-flight when the join budget expires leaves a nonce that looks
/// exactly like a hole. Filling it destroys that job's release.
#[tokio::test(flavor = "multi_thread")]
async fn shutdown_gate_refuses_a_hole_with_no_abort_record() {
    // mined=100, release@100 broadcast (pending=101), 101 and 102 reserved but still unsent.
    let c = client_with(100, 101, 103).await;
    assert_eq!(
        c.nonce_gap_frontier().await.unwrap(),
        Some(101),
        "the detector still SEES it — the gate, not the detector, is what must refuse"
    );
    assert_eq!(
        c.nonce_gap_safe_to_fill().await.unwrap(),
        None,
        "no abort record at 101: it may be a live unsent release, and filling it at >=4x base \
         makes that release unsendable"
    );
}

/// The motivating case must still heal: every skip arm in the abandon path recycles its
/// nonce through `abort_nonce`, so the hole carries a first-person abort record.
#[tokio::test(flavor = "multi_thread")]
async fn shutdown_gate_fills_a_hole_we_provably_abandoned() {
    let c = client_with(100, 101, 103).await;
    c.abort_nonce(101); // what release_and_clean_with_nonce's skip arms do
    assert_eq!(
        c.nonce_gap_safe_to_fill().await.unwrap(),
        Some(101),
        "we recycled this nonce ourselves — it is a real hole and safe to fill"
    );
}

/// Branch (B) runs first and its `recently_aborted` evidence is sticky for 600s and survives
/// re-reservation. A stale record at `mined` makes the detector nominate `mined`, which the
/// gate then refuses (frontier busy) — which would mask a genuine hole above it on the very
/// path this gate exists for. The gate must fall through, not give up.
#[tokio::test(flavor = "multi_thread")]
async fn a_stale_abort_record_at_the_frontier_does_not_mask_a_hole_above_it() {
    // mined=100 with an executable tx at 100 (pending=101), hole at 101, 102 broadcast.
    let c = client_with(100, 101, 103).await;
    c.abort_nonce(100); // stale record from earlier in the session; 100 was re-reserved+sent
    c.abort_nonce(101); // the genuinely abandoned nonce
    assert_eq!(
        c.nonce_gap_frontier().await.unwrap(),
        Some(100),
        "branch (B) nominates the frontier on the stale record"
    );
    assert_eq!(
        c.nonce_gap_safe_to_fill().await.unwrap(),
        Some(101),
        "must fall through to the real hole above, not return None"
    );
}

/// Displacing a tx at the frontier stays forbidden during shutdown: it would replace our own
/// still-mineable releaseJob with a 0-value self-transfer, with no time left to re-send.
#[tokio::test(flavor = "multi_thread")]
async fn shutdown_gate_never_displaces_an_executable_tx_at_the_frontier() {
    // mined=100, executable tx at 100 (pending=101), and NO hole above (101 is the last).
    let c = client_with(100, 101, 102).await;
    c.abort_nonce(100);
    assert_eq!(c.nonce_gap_safe_to_fill().await.unwrap(), None);
}

/// An empty frontier is NECESSARY but not SUFFICIENT evidence during shutdown.
///
/// In the abandon burst every nonce is pre-reserved before any task sends, which makes
/// "nothing executable at the frontier" true BY CONSTRUCTION. With the allocator level with
/// chain — mined=100, pending=100, next=103, all three jobs still in pre-flight — treating an
/// empty frontier as sufficient would hand back 100, the NEAREST-DEADLINE job's live nonce,
/// for a >=4x self-transfer seconds before process::exit. So the gate also demands a
/// first-person abort record.
#[tokio::test(flavor = "multi_thread")]
async fn shutdown_gate_refuses_an_empty_frontier_we_cannot_prove_we_abandoned() {
    let c = client_with(100, 100, 103).await;
    assert_eq!(
        c.nonce_gap_frontier().await.unwrap(),
        Some(100),
        "the detector still nominates it"
    );
    assert_eq!(
        c.nonce_gap_safe_to_fill().await.unwrap(),
        None,
        "no abort record: 100 may be the nearest-deadline job's live pre-flight nonce"
    );
}

/// With an empty frontier AND proof we abandoned the nonce, displacing our own tx there is
/// the original, still-correct behaviour.
#[tokio::test(flavor = "multi_thread")]
async fn shutdown_gate_fills_an_empty_frontier_we_provably_abandoned() {
    let c = client_with(100, 100, 103).await;
    c.abort_nonce(100);
    assert_eq!(c.nonce_gap_safe_to_fill().await.unwrap(), Some(100));
}

/// An ACCEPTED broadcast retires stale abandonment evidence.
///
/// `aborted_at` deliberately survives re-reservation and `reserve_locked` reissues freed
/// nonces FIRST, so a nonce recycled by a give-up and then taken by a healthy task still
/// carries its predecessor's abort record. Branch (B) does no pending read and is consumed
/// UNGATED by the watchdog, so without retirement it would nominate that nonce and the healer
/// would evict a live, executable tx with a >=4x self-transfer.
///
/// State: mined=100, everything up to 103 executable (pending=103), so branch (A) cannot
/// fire and branch (B) is isolated.
#[tokio::test(flavor = "multi_thread")]
async fn an_accepted_broadcast_clears_the_abort_record() {
    let c = client_with(100, 103, 103).await;
    c.abort_nonce(100);
    assert_eq!(
        c.reserve_nonce().await.unwrap(),
        100,
        "freed is reissued first"
    );
    assert_eq!(
        c.nonce_gap_frontier().await.unwrap(),
        Some(100),
        "before the new owner broadcasts, the sticky record still flags it — this is the \
         flicker-proofing branch (B) needs, and it must be preserved"
    );
    // The new owner's send is ACCEPTED by the node.
    c.note_broadcast_fee(100, 1_000, 1_000, 1_000);
    assert_eq!(
        c.nonce_gap_frontier().await.unwrap(),
        None,
        "100 is legitimately in use again; nominating it would evict a live executable tx"
    );
}

/// `reserve_locked` reissues the LOWEST freed nonce FIRST, and `aborted_at`
/// survives that re-reservation. Together that means the abandon burst typically hands the
/// NEAREST-DEADLINE job a nonce still carrying its predecessor's abort record. That record is
/// evidence about the PAST, not proof the nonce is unowned — so the gate must refuse.
#[tokio::test(flavor = "multi_thread")]
async fn shutdown_gate_refuses_a_nonce_re_reserved_after_its_abort() {
    let c = client_with(100, 101, 103).await;
    c.abort_nonce(101);
    assert_eq!(
        c.reserve_nonce().await.unwrap(),
        101,
        "freed is reissued FIRST"
    );
    assert_eq!(
        c.nonce_gap_safe_to_fill().await.unwrap(),
        None,
        "101 is a LIVE pre-flight release; filling it at >=4x base makes it unsendable, and \
         the process exits with nothing alive to re-send it"
    );
}

/// The gate and the detector are DESIGNED to disagree (the fall-through above). If a caller
/// vetted a nonce and then let heal re-derive its own target, heal could fill precisely the
/// nonce the gate had refused. This pins that they can differ, so the split entry point
/// (`heal_nonce_gap_at`) taking the vetted nonce as an argument is load-bearing rather than
/// cosmetic.
#[tokio::test(flavor = "multi_thread")]
async fn the_gate_and_the_detector_can_nominate_different_nonces() {
    let c = client_with(100, 101, 103).await;
    c.abort_nonce(100); // stale record at the frontier, where an executable tx now sits
    c.abort_nonce(101); // the genuinely abandoned nonce
    let detector = c.nonce_gap_frontier().await.unwrap();
    let gate = c.nonce_gap_safe_to_fill().await.unwrap();
    assert_eq!(detector, Some(100), "branch (B) nominates the frontier");
    assert_eq!(gate, Some(101), "the gate nominates the real hole above it");
    assert_ne!(
        detector, gate,
        "they disagree — so heal MUST take the vetted nonce as an argument, not re-derive it"
    );
}

/// The shutdown gate and the broadcast are separated by at least one throttled
/// RPC round-trip (`base_fees`). In that window a sibling task can take the very nonce the
/// gate approved — `reserve_locked` hands out the LOWEST freed first — and broadcast an
/// immediately-executable releaseJob on it. The healer must then refuse rather than evict it.
#[tokio::test(flavor = "multi_thread")]
async fn a_vetted_heal_refuses_a_nonce_re_reserved_after_the_gate() {
    let c = client_with(100, 100, 103).await;
    c.abort_nonce(100);
    // The gate approves it: it is a gap we own.
    assert_eq!(c.nonce_gap_safe_to_fill().await.unwrap(), Some(100));
    // ...then a sibling task takes it out of `freed` before the fill goes out.
    assert_eq!(
        c.reserve_nonce().await.unwrap(),
        100,
        "freed is reissued FIRST"
    );
    assert_eq!(
        c.heal_owned_nonce_gap_at(100, std::time::Duration::from_secs(1))
            .await
            .unwrap(),
        zkminer_chain::client::OwnedHealOutcome::RefusedNotOurs,
        "must not displace a nonce that was re-reserved after the gate approved it — that \
         task's releaseJob is live, and we exit with nothing alive to re-send it. It must \
         also be DISTINGUISHABLE from an unconfirmed fill: the refusal proves this nonce \
         will be plugged by its owner, so the shutdown walk should continue to the hole above"
    );
}

/// The staking paths reserve from the SAME allocator as the job paths but cannot
/// record a fee (alloy's gas filler owns their pair). Without an explicit retirement signal a
/// nonce recycled by a job give-up and then taken by a stake keeps its stale abort record, so
/// branch (B) nominates it and the UNGATED watchdog evicts the live stake.
#[tokio::test(flavor = "multi_thread")]
async fn an_accepted_send_with_no_fee_record_still_retires_the_abort() {
    let c = client_with(100, 103, 103).await;
    c.abort_nonce(100);
    assert_eq!(
        c.reserve_nonce().await.unwrap(),
        100,
        "freed is reissued first"
    );
    assert_eq!(
        c.nonce_gap_frontier().await.unwrap(),
        Some(100),
        "before the send, the sticky record still flags it"
    );
    // A staking send is accepted; it has no bid of its own to record.
    c.note_nonce_in_use(100);
    assert_eq!(
        c.nonce_gap_frontier().await.unwrap(),
        None,
        "100 is a live stake now; healing it would evict a tx whose unobserved-receipt arm \
         neither retries nor revokes, so the stake would silently never land"
    );
}

/// The detector and the gate must judge against the SAME mined frontier. Taking
/// two independent reads would let the gate decide against a frontier the nomination never saw.
#[tokio::test(flavor = "multi_thread")]
async fn the_gate_never_nominates_below_the_mined_frontier() {
    for (mined, pending, next) in [(100u64, 100u64, 103u64), (100, 101, 103), (100, 103, 103)] {
        let c = client_from(100, mined, pending, next).await;
        c.abort_nonce(mined);
        if let Some(h) = c.nonce_gap_safe_to_fill().await.unwrap() {
            assert!(
                h >= mined,
                "nominated {h} below the frontier {mined}: a bid there is rejected \
                 'nonce too low', which ends the multi-hole walk before the real hole"
            );
        }
    }
}

/// A fee record must not PERMANENTLY veto healing a hole we provably abandoned.
///
/// `fee_floor` is immortal at a nonce that never mines (`commit` is its only pruner; `resync`
/// deliberately skips it), and a broadcast tx can be EVICTED — which is the canonical cause of
/// a hole. Requiring `fee_floor(mined).is_none()` outright would therefore short-circuit past
/// both `frontier_has_executable_tx` and `is_freed`, breaking the shutdown loop on its first
/// iteration with every sibling releaseJob queued above the hole. An abort record is strictly
/// later evidence than the fee record and must win.
#[tokio::test(flavor = "multi_thread")]
async fn a_stale_fee_record_does_not_veto_healing_a_hole_we_abandoned() {
    let c = client_with(100, 100, 103).await;
    c.note_broadcast_fee(100, 1_000, 1_000, 1_000); // we broadcast there...
    c.abort_nonce(100); // ...then gave up; the tx was evicted
    assert_eq!(
        c.nonce_gap_safe_to_fill().await.unwrap(),
        Some(100),
        "an abort record is strictly LATER evidence than the fee record and must win"
    );
}

/// The converse still holds, via `is_freed` rather than the fee record: an accepted broadcast
/// means someone HELD the nonce, and holding it removed it from `freed`.
#[tokio::test(flavor = "multi_thread")]
async fn a_live_broadcast_at_the_frontier_is_still_refused() {
    let c = client_with(100, 100, 103).await;
    c.abort_nonce(100);
    assert_eq!(
        c.reserve_nonce().await.unwrap(),
        100,
        "a sibling takes it back"
    );
    c.note_broadcast_fee(100, 1_000, 1_000, 1_000); // ...and broadcasts
    assert_eq!(
        c.nonce_gap_safe_to_fill().await.unwrap(),
        None,
        "that tx is live and must not be evicted"
    );
}

/// A staking receipt timeout must NOT arm branch (B) against its own live tx.
/// The node accepted the send; only the receipt went unobserved. Aborting there would put the
/// nonce in `freed` (and `resync` keeps it, since the unmined stake IS the mined frontier),
/// which is branch (B)'s literal trigger — and the ungated watchdog would then evict the live
/// stake.
#[tokio::test(flavor = "multi_thread")]
async fn an_accepted_send_with_an_unobserved_receipt_is_not_a_hole() {
    let c = client_with(100, 101, 101).await;
    c.note_nonce_in_use(100); // the send was ACCEPTED
                              // ...the receipt never arrives. The path must leave no abandonment evidence behind.
    assert_eq!(
        c.nonce_gap_frontier().await.unwrap(),
        None,
        "the stake may still be resident; nominating it lets the watchdog evict a tx that \
         nothing will retry or revoke"
    );
}

/// The shutdown heal must honour the caller's remaining budget, not a hard-coded
/// 30s. A 30s wait inside a 20s loop budget is arithmetic, not a race: the first frontier pass
/// always overruns, the walk becomes single-shot, and shutdown runs past the supervisor kill —
/// losing the worker reap and the exit-75 verdict that triggers the recovery restart.
#[tokio::test(flavor = "multi_thread")]
async fn the_vetted_heal_honours_the_callers_receipt_budget() {
    let c = client_with(100, 100, 103).await;
    c.abort_nonce(100);
    assert_eq!(c.nonce_gap_safe_to_fill().await.unwrap(), Some(100));
    // The stub never yields a receipt, so this returns only when the budget elapses.
    let budget = std::time::Duration::from_secs(2);
    let t0 = std::time::Instant::now();
    let _ = c.heal_owned_nonce_gap_at(100, budget).await;
    let waited = t0.elapsed();
    assert!(
        waited < std::time::Duration::from_secs(12),
        "waited {waited:?} against a 2s budget — a hard-coded receipt wait would blow the \
         shutdown deadline and make the multi-hole walk single-shot"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Our own live sends, as a replica that never saw them counts the nonces.
//
// Behind a load balancer whose replicas do not share pools (or a provider that relays sends
// straight to the sequencer), a read can answer `pending == mined` while our transactions at
// `mined` and above are live. The "hole" the pending count shows is then our own oldest
// transaction, and the watchdog used to replace it with a self-transfer bid 12.5% over our own fee.
// ─────────────────────────────────────────────────────────────────────────────

/// Two live sends of ours at 100 and 101; the endpoint's pending count says 100 (a replica that
/// pools nothing of ours). The detector sends our transaction at 100 again and nominates nothing;
/// the healer, asked for 100 anyway, sends no self-transfer over it.
#[tokio::test(flavor = "multi_thread")]
async fn a_replica_without_our_sends_never_gets_our_live_transaction_replaced() {
    let (c, stub) = client_and_stub(100, 100, 100, 100).await;
    let first = c.reserve_nonce().await.unwrap();
    let second = c.reserve_nonce().await.unwrap();
    assert_eq!((first, second), (100, 101));
    // Two sends of ours the node takes (the filler is the simplest send that keeps its bytes).
    c.fill_reserved_nonce(first).await.unwrap();
    c.fill_reserved_nonce(second).await.unwrap();
    let ours = stub.lock().unwrap().sent.clone();
    assert_eq!(ours.len(), 2);
    // The replica counting the nonces holds none of them.
    stub.lock().unwrap().pending = 100;

    assert_eq!(
        c.nonce_gap_frontier().await.unwrap(),
        None,
        "our own live transaction at 100 was taken for a hole"
    );
    {
        let s = stub.lock().unwrap();
        assert_eq!(s.sent.len(), 3, "our transaction at 100 is sent again");
        assert_eq!(
            s.sent[2], ours[0],
            "with the very bytes we signed, not a replacement"
        );
    }

    assert!(!c.heal_nonce_gap_at(100).await.unwrap());
    let s = stub.lock().unwrap();
    assert!(
        s.sent[3..].iter().all(|raw| raw == &ours[0]),
        "the healer sent something over our own live transaction"
    );
}

/// With only its hash kept, a transaction a replica still knows settles it: not a hole. One no
/// replica knows (dropped) is a hole again, and the healer may fill it.
#[tokio::test(flavor = "multi_thread")]
async fn a_live_send_known_only_by_its_hash_is_judged_by_that_hash() {
    let (c, stub) = client_and_stub(100, 100, 100, 100).await;
    let first = c.reserve_nonce().await.unwrap();
    let second = c.reserve_nonce().await.unwrap();
    let hash = c.fill_reserved_nonce(first).await.unwrap();
    c.fill_reserved_nonce(second).await.unwrap();
    // Forget its bytes: as a send path that keeps only the hash records it.
    c.note_sent_hash(first, hash);
    {
        let mut s = stub.lock().unwrap();
        s.pending = 100;
        s.knows_sent = true;
    }
    assert_eq!(
        c.nonce_gap_frontier().await.unwrap(),
        None,
        "a replica that knows our transaction by its hash shows the nonce is not empty"
    );
    stub.lock().unwrap().knows_sent = false;
    assert_eq!(
        c.nonce_gap_frontier().await.unwrap(),
        Some(100),
        "no replica knows the transaction: the nonce is a hole"
    );
}

/// A lone recycled nonce at the frontier, with nothing handed out above it, blocks nothing: the
/// next reservation takes it first. The watchdog must not pay a self-transfer for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_lone_recycled_nonce_at_the_frontier_is_not_a_wedge() {
    let c = client_with(100, 100, 101).await;
    c.abort_nonce(100);
    assert_eq!(c.nonce_gap_frontier().await.unwrap(), None);
    assert_eq!(
        c.reserve_nonce().await.unwrap(),
        100,
        "it is reissued first"
    );
}

/// The previous run's pending transactions are marked at the first send even when the endpoint
/// fails the first mined-count read; and when every read fails, at the next nonce check.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_read_at_the_first_send_does_not_leave_inherited_nonces_unmarked() {
    for fails in [1u32, 5] {
        let counts = Arc::new(Mutex::new(Counts {
            mined: 100,
            pending: 102,
            ..Default::default()
        }));
        let url = start_stub(counts.clone()).await;
        let signer: alloy::signers::local::PrivateKeySigner = KEY.parse().unwrap();
        let c = ChainClient::new(&config(&url), signer).await.unwrap();
        counts.lock().unwrap().fail_latest = fails;
        // The first send anchors at the pending count, above the two inherited nonces.
        assert_eq!(c.reserve_nonce().await.unwrap(), 102);
        assert_eq!(c.reserve_nonce().await.unwrap(), 103);
        counts.lock().unwrap().fail_latest = 0;
        assert_eq!(
            c.nonce_gap_frontier().await.unwrap(),
            Some(100),
            "the inherited nonce 100 carries no mark after {fails} failed read(s): a stuck \
             transaction of the previous run there would hold every later send"
        );
    }
}

/// An answer that may have come after the node took the transaction ("already known") counts as
/// sent: the nonce is not recycled for the next reservation to draw and replace our own send.
#[tokio::test(flavor = "multi_thread")]
async fn an_ambiguous_send_answer_does_not_recycle_the_nonce() {
    let (c, stub) = client_and_stub(100, 100, 100, 100).await;
    let n = c.reserve_nonce().await.unwrap();
    let _above = c.reserve_nonce().await.unwrap();
    stub.lock().unwrap().send_error = Some("already known");
    c.fill_reserved_nonce(n)
        .await
        .expect("an 'already known' answer is a filler the node holds");
    assert!(!c.nonce_is_freed(n), "the filler's nonce was recycled");
    // The heal of a recycled gap of ours, answered the same way: the gap is in use.
    c.abort_nonce(n);
    let _ = c.heal_nonce_gap_at(n).await;
    assert!(
        !c.nonce_is_freed(n),
        "the heal's nonce was recycled though the node may hold the fill"
    );
}

/// A refused fill of an UNRESOLVED nonce (no second owner, never in `freed`) leaves it unresolved:
/// recycled, a new owner could reserve it while the shutdown and release gates still read it as
/// abandoned.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_fill_of_an_unresolved_nonce_keeps_it_out_of_the_reissue_set() {
    let (c, stub) = client_and_stub(100, 100, 100, 103).await;
    c.note_nonce_unresolved(100);
    stub.lock().unwrap().send_error = Some("insufficient funds for gas * price + value");
    let out = c
        .heal_owned_nonce_gap_at(100, std::time::Duration::from_secs(1))
        .await;
    assert!(out.is_err(), "{out:?}");
    assert!(
        !c.nonce_is_freed(100),
        "an unresolved nonce went into the reissue set after a refused fill"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Held transactions must not block a more urgent one behind them.
// ─────────────────────────────────────────────────────────────────────────────

/// Another lock's fulfil is HELD at the mined frontier (at its tip limit, re-published as it is),
/// and its lock's release point is later than this release's: the release takes that nonce, the
/// fulfil's stash goes (its next round starts at a fresh nonce) and the nonce reads as taken (its
/// running loop moves on). Not so for a lock due sooner, for this lock's own fulfil, or when the
/// frontier is not below the release.
#[tokio::test(flavor = "multi_thread")]
async fn a_due_release_takes_the_nonce_of_a_held_fulfil_whose_lock_is_due_later() {
    let other = alloy::primitives::B256::repeat_byte(0x0a);
    let ours = alloy::primitives::B256::repeat_byte(0x0b);
    let now = zkminer_chain::client::chain_now();
    // The other lock's fulfil out at 100 (the frontier), our release at 101.
    let c = client_with(100, 102, 102).await;
    c.note_broadcast_fee(100, 3_000_000_000, 9_000_000_000, 9_000_000_000);
    c.stash_abandoned_nonce(other, 100);

    // Its lock is due sooner than ours: it goes first, nothing is taken.
    c.note_nonce_held(100, other, Some(now - 10));
    assert_eq!(c.take_held_frontier(ours, 101, now).await, None);
    // Our own fulfil is our release's to displace through its stash, not this way.
    c.note_nonce_held(100, ours, Some(now + 3_600));
    assert_eq!(c.take_held_frontier(ours, 101, now).await, None);
    // The frontier is not below the release.
    c.note_nonce_held(100, other, Some(now + 3_600));
    assert_eq!(c.take_held_frontier(ours, 100, now).await, None);

    assert_eq!(c.take_held_frontier(ours, 101, now).await, Some(100));
    assert_eq!(c.nonce_taken_by(100), Some(ours));
    assert!(
        !c.has_abandoned_nonce(other),
        "the held fulfil's stash still names the nonce the release took"
    );
    // Its lifecycle cannot stash it again: the nonce is the release's now.
    c.stash_abandoned_nonce(other, 100);
    assert!(!c.has_abandoned_nonce(other));
    // Taken once: a second release finds nothing held there.
    assert_eq!(
        c.take_held_frontier(alloy::primitives::B256::repeat_byte(0x0c), 101, now)
            .await,
        None
    );
}

/// A self-transfer of ours (a DA filler) still unmined a block after it was sent is raised over
/// itself (12.5% at the going quote, inside the ceiling); one that mined is left alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_stuck_filler_climbs_its_own_fee_ladder() {
    let (c, stub) = client_and_stub(100, 100, 100, 100).await;
    let filler = c.reserve_nonce().await.unwrap();
    let _fulfil = c.reserve_nonce().await.unwrap();
    c.fill_reserved_nonce(filler).await.unwrap();
    assert_eq!(
        c.rebid_stuck_transfers(102).await,
        0,
        "raised before it had a block"
    );
    tokio::time::sleep(std::time::Duration::from_secs(15)).await;
    assert_eq!(c.rebid_stuck_transfers(102).await, 1);
    let (first, second) = {
        use alloy::consensus::Transaction as _;
        use alloy::eips::eip2718::Decodable2718 as _;
        let s = stub.lock().unwrap();
        assert_eq!(s.sent.len(), 2);
        let tx = |raw: &Vec<u8>| alloy::consensus::TxEnvelope::decode_2718(&mut &raw[..]).unwrap();
        let (a, b) = (tx(&s.sent[0]), tx(&s.sent[1]));
        assert_eq!((a.nonce(), b.nonce()), (filler, filler));
        (
            a.max_priority_fee_per_gas().unwrap(),
            b.max_priority_fee_per_gas().unwrap(),
        )
    };
    assert!(second >= first + first / 8, "{first} -> {second}");
    // Mined: nothing to raise.
    stub.lock().unwrap().mined = 101;
    tokio::time::sleep(std::time::Duration::from_secs(15)).await;
    assert_eq!(c.rebid_stuck_transfers(102).await, 0);
}

// ─────────────────────────────────────────────────────────────────────────────
// A restart takes back the fulfils and releases the last run recorded.
// ─────────────────────────────────────────────────────────────────────────────

/// A fulfil of this key to the router at `nonce`, signed as the miner signs it.
async fn signed_fulfil(c: &ChainClient, nonce: u64) -> Vec<u8> {
    use alloy::eips::eip2718::Encodable2718 as _;
    use alloy::network::TransactionBuilder as _;
    let req = alloy::rpc::types::TransactionRequest::default()
        .with_from(c.address)
        .with_to(address!("00000000000000000000000000000000000000CC"))
        .with_nonce(nonce)
        .with_gas_limit(10_000_000)
        .with_max_priority_fee_per_gas(3_000_000_000)
        .with_max_fee_per_gas(9_000_000_000)
        .with_input(vec![0xde, 0xad])
        .with_chain_id(CHAIN_ID);
    let filled = c.provider.fill(req).await.unwrap();
    filled.try_into_envelope().unwrap().encoded_2718()
}

/// The previous run's fulfil at 100 is pending (the count says 101) and recorded in the journal.
/// Taken back before the first send: it is sent again, the allocator starts above it, its nonce is
/// not marked as a stranger's (no heal is armed on it), a replica that does not show it gets it sent
/// again rather than replaced, and the lock's next fulfil goes on at it.
#[tokio::test(flavor = "multi_thread")]
async fn a_restart_takes_back_the_fulfil_its_journal_recorded() {
    let job = alloy::primitives::B256::repeat_byte(0x0d);
    let (c, stub) = client_and_stub(100, 100, 101, 100).await;
    let raw = signed_fulfil(&c, 100).await;
    assert!(c
        .adopt_recorded_send(job, SignedKind::Fulfil, 100, &raw, true)
        .await
        .unwrap());
    assert_eq!(
        stub.lock().unwrap().sent,
        vec![raw.clone()],
        "sent again at start"
    );
    assert!(
        c.has_abandoned_nonce(job),
        "the lock's next fulfil resumes it"
    );
    // The first send of the run anchors above it, and marks nothing of ours inherited.
    assert_eq!(c.reserve_nonce().await.unwrap(), 101);
    assert_eq!(c.reserve_nonce().await.unwrap(), 102);
    assert!(
        c.live_send(100).is_some(),
        "the recorded fulfil was marked a stranger's"
    );
    // A replica that pools nothing of ours: the fulfil is sent again, not replaced.
    stub.lock().unwrap().pending = 100;
    assert_eq!(c.nonce_gap_frontier().await.unwrap(), None);
    assert_eq!(stub.lock().unwrap().sent.last(), Some(&raw));

    // What is not this key's transaction to the router at that nonce is not taken back.
    let (c2, _stub2) = client_and_stub(100, 100, 101, 100).await;
    assert!(c2
        .adopt_recorded_send(job, SignedKind::Fulfil, 101, &raw, true)
        .await
        .is_err());
    let mut tampered = raw.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(c2
        .adopt_recorded_send(job, SignedKind::Fulfil, 100, &tampered, true)
        .await
        .is_err());
    // One that mined meanwhile: nothing to take back.
    let (c3, stub3) = client_and_stub(100, 101, 101, 100).await;
    stub3.lock().unwrap().send_error = Some("nonce too low");
    assert!(!c3
        .adopt_recorded_send(job, SignedKind::Fulfil, 100, &raw, true)
        .await
        .unwrap());
    assert!(!c3.has_abandoned_nonce(job));
}

/// The previous run ended with a release broadcast at 101 above a nonce it had reserved and never
/// sent (100): the release waits behind that hole. Taken back at start, the release is kept, and
/// the hole below it is the first nonce this run hands out, so its first send fills it.
#[tokio::test(flavor = "multi_thread")]
async fn the_hole_below_a_taken_back_transaction_is_handed_out_first() {
    let job = alloy::primitives::B256::repeat_byte(0x0e);
    // Mined 100, and the node counts 100 pending: its transaction at 101 is queued behind 100.
    let (c, stub) = client_and_stub(100, 100, 100, 100).await;
    let raw = signed_fulfil(&c, 101).await;
    assert!(c
        .adopt_recorded_send(job, SignedKind::Fulfil, 101, &raw, true)
        .await
        .unwrap());
    assert_eq!(stub.lock().unwrap().sent, vec![raw]);
    assert_eq!(c.reserve_nonce().await.unwrap(), 100, "the hole first");
    assert_eq!(
        c.reserve_nonce().await.unwrap(),
        102,
        "never the taken-back nonce"
    );
}

/// A recorded fulfil is not sent again for a lock that is no longer ours (it ended while the miner
/// was down: fulfilled, released, slashed or reopened), nor where the node answers that a different
/// transaction holds the nonce ("replacement transaction underpriced"); neither lock goes on at it.
/// One that is still ours, or whose record cannot be read, is.
#[tokio::test(flavor = "multi_thread")]
async fn a_recorded_send_is_not_taken_back_for_an_ended_lock_or_an_occupied_nonce() {
    let job = alloy::primitives::B256::repeat_byte(0x0f);
    // Fulfilled (status 2) while the miner was down.
    let (c, stub) = client_and_stub(100, 100, 101, 100).await;
    let raw = signed_fulfil(&c, 100).await;
    stub.lock().unwrap().job = Some((2, c.address));
    assert!(!c
        .adopt_recorded_send(job, SignedKind::Fulfil, 100, &raw, true)
        .await
        .unwrap());
    assert!(
        stub.lock().unwrap().sent.is_empty(),
        "sent for an ended lock"
    );
    assert!(!c.has_abandoned_nonce(job));
    // Locked, but by someone else (reopened and claimed again).
    let stranger = alloy::primitives::Address::repeat_byte(0x77);
    stub.lock().unwrap().job = Some((1, stranger));
    assert!(!c
        .adopt_recorded_send(job, SignedKind::Fulfil, 100, &raw, true)
        .await
        .unwrap());
    // Ours, but another transaction holds the nonce at a higher bid.
    stub.lock().unwrap().job = Some((1, c.address));
    stub.lock().unwrap().send_error = Some("replacement transaction underpriced");
    assert!(!c
        .adopt_recorded_send(job, SignedKind::Fulfil, 100, &raw, true)
        .await
        .unwrap());
    assert!(!c.has_abandoned_nonce(job));
    assert!(c.live_send(100).is_none());
    // Ours and held: taken back.
    stub.lock().unwrap().send_error = None;
    assert!(c
        .adopt_recorded_send(job, SignedKind::Fulfil, 100, &raw, true)
        .await
        .unwrap());
    assert!(c.has_abandoned_nonce(job));
}
