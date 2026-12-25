//! Windows: a broker that keeps every connection it is handed, without ever making a socket from
//! one.
//!
//! `WSADuplicateSocketW` opens a handle to the socket in the broker's process as the connector
//! calls it; the broker need do nothing for the connection to stay open, and nothing in Windows
//! caps how many such handles a process holds. Here the "broker" is a process that does nothing at
//! all (the sockets are duplicated for its pid, and it never reads a byte), while this test speaks
//! the broker's side of the connector protocol and asks for far more connections than the
//! endpoint's bound.
//!
//! The one test of this file runs in a process of its own, so this process's handle count is the
//! connector's (and the endpoint's accepted connections', which are counted out; the runtime's
//! blocking threads are few and end as soon as they idle).
#![cfg(windows)]

use std::io::ErrorKind;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::windows::io::AsRawHandle;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessHandleCount};
use zkminer_netguard::{HostFacts, NetPolicy};
use zkminer_witness_broker::client::BrokerPeer;
use zkminer_witness_broker::connector::{
    Connector, Request, Response, SessionEnd, Status, RESPONSE_LEN, WIRE_RESPONSE_LEN,
};
use zkminer_witness_broker::egress::{NetMode, Role};
use zkminer_witness_broker::testkit::config_text;
use zkminer_witness_broker::winpipe::{self, Pipe};
use zkminer_witness_broker::BrokerConfig;

/// The endpoint's `max_concurrency`, and what the connector lets a broker hold for it at once
/// (`connector::held_bound`: twice that and eight).
const MAX_CONCURRENCY: usize = 12;
const BOUND: usize = 2 * MAX_CONCURRENCY + 8;
/// Requests the fake broker makes: all at once within the connector's burst.
const REQUESTS: usize = 56;
/// Handles this process may gain or lose for reasons of its own between two looks (the runtime's
/// threads coming and going).
const NOISE: i64 = 10;

fn handles_of(process: HANDLE) -> i64 {
    let mut n = 0u32;
    // SAFETY: plain FFI with an out-parameter of the right type.
    assert_ne!(unsafe { GetProcessHandleCount(process, &mut n) }, 0);
    i64::from(n)
}

fn own_handles() -> i64 {
    // SAFETY: plain FFI; the pseudo handle needs no closing.
    handles_of(unsafe { GetCurrentProcess() })
}

/// A process that does nothing for ten minutes: what the sockets are duplicated for.
struct Idle(Child);

impl Idle {
    fn start() -> Self {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let ping = std::path::Path::new(&root)
            .join("System32")
            .join("PING.EXE");
        let child = Command::new(ping)
            .args(["-n", "600", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("an idle process");
        Idle(child)
    }

    fn handles(&self) -> i64 {
        handles_of(self.0.as_raw_handle() as HANDLE)
    }
}

impl Drop for Idle {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Accepts everything, keeping each connection: what the endpoint sees.
struct Endpoint {
    addr: SocketAddr,
    accepted: Arc<Mutex<Vec<TcpStream>>>,
}

impl Endpoint {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted: Arc<Mutex<Vec<TcpStream>>> = Arc::default();
        std::thread::spawn({
            let accepted = accepted.clone();
            move || {
                for stream in listener.incoming().flatten() {
                    stream.set_nonblocking(true).unwrap();
                    accepted.lock().unwrap().push(stream);
                }
            }
        });
        Endpoint { addr, accepted }
    }

    /// The connections accepted so far: each is a handle of this process, open or not.
    fn accepted(&self) -> i64 {
        self.accepted.lock().unwrap().len() as i64
    }

    /// (connections accepted, those still open: neither closed nor reset by the other side).
    fn connections(&self) -> (usize, usize) {
        let accepted = self.accepted.lock().unwrap();
        let open = accepted
            .iter()
            .filter(|s| {
                let mut byte = [0u8; 1];
                matches!(s.peek(&mut byte), Err(e) if e.kind() == ErrorKind::WouldBlock)
            })
            .count();
        (accepted.len(), open)
    }
}

/// Waits (up to five seconds) until `cond` holds.
fn eventually(what: &str, mut cond: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(5);
    while !cond() {
        assert!(Instant::now() < until, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn connector_for(dir: &std::path::Path, port: u16) -> Arc<Connector> {
    let text = format!(
        "[[evm_rpc]]\nalias = \"n\"\nurl = \"http://127.0.0.1:{port}\"\nchain_id = 8453\n\
         method_sets = [\"state-read\"]\ncidrs = [\"127.0.0.1/32\"]\nmax_concurrency = {MAX_CONCURRENCY}\n"
    );
    let cfg =
        BrokerConfig::from_toml_for_connector(&config_text(dir, &text), dir, NetMode::DevPrivate)
            .expect("config");
    let facts = HostFacts::new(
        vec!["127.0.0.0/8".parse().unwrap()],
        vec!["127.0.0.1".parse().unwrap()],
    );
    let floor = NetPolicy::with_facts(NetMode::Public, facts, Vec::new());
    Connector::with_floor(&cfg, Vec::new(), floor).unwrap()
}

/// One answer off the pipe: its response, and whether it carries a socket's protocol info.
async fn answer(broker: &Pipe) -> (Response, bool) {
    let mut buf = [0u8; WIRE_RESPONSE_LEN];
    broker.recv_exact(&mut buf).await.unwrap();
    let resp = Response::decode(buf[..RESPONSE_LEN].try_into().unwrap()).unwrap();
    (resp, buf[RESPONSE_LEN..].iter().any(|&b| b != 0))
}

fn request(id: u64, port: u16) -> [u8; 32] {
    Request {
        id,
        endpoint: 0,
        role: Role::EvmRpc,
        port,
    }
    .encode()
}

#[test]
fn a_broker_that_claims_nothing_holds_its_bound_and_nothing_outlives_its_session() {
    // Few blocking threads, gone as soon as they idle: each is a handle of this process while it
    // lives, and the handles are what is counted here.
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .thread_keep_alive(Duration::from_millis(50))
        .enable_all()
        .build()
        .unwrap()
        .block_on(claims_nothing());
}

async fn claims_nothing() {
    let endpoint = Endpoint::start();
    let port = endpoint.addr.port();
    let dir = tempfile::tempdir().unwrap();
    let connector = connector_for(dir.path(), port);

    // A first session with this process as its own broker, so that everything made once (Winsock,
    // the runtime's threads) is made before the handles are counted.
    {
        let (ours, theirs) = winpipe::pair().unwrap();
        let session = tokio::spawn(
            connector
                .clone()
                .serve(ours, BrokerPeer::current().unwrap()),
        );
        let broker = Pipe::from_handle(theirs).unwrap();
        broker.send_all(&request(1, port)).await.unwrap();
        let (resp, has_socket) = answer(&broker).await;
        assert_eq!((resp.status, has_socket), (Status::Connected, true));
        drop(broker);
        assert_eq!(session.await.unwrap(), SessionEnd::Closed);
    }
    eventually("the first session's connection closes", || {
        endpoint.connections() == (1, 0)
    });

    let idle = Idle::start();
    let peer = BrokerPeer::new(idle.0.as_raw_handle(), idle.0.id()).unwrap();
    let (ours, theirs) = winpipe::pair().unwrap();
    let broker = Pipe::from_handle(theirs).unwrap();
    // Let the runtime's threads settle before the count. This process's own handles are counted
    // without the endpoint's accepted connections.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let own = || own_handles() - endpoint.accepted();
    let (own_before, idle_before) = (own(), idle.handles());
    let session = tokio::spawn(connector.clone().serve(ours, peer));

    // The broker asks, reads its answers, and makes no socket from any of them.
    let mut frames = Vec::new();
    for id in 0..REQUESTS as u64 {
        frames.extend_from_slice(&request(100 + id, port));
    }
    broker.send_all(&frames).await.unwrap();
    let (mut connected, mut limited) = (0usize, 0usize);
    for _ in 0..REQUESTS {
        match answer(&broker).await {
            (r, true) if r.status == Status::Connected => connected += 1,
            (r, false) if r.status == Status::RateLimited => limited += 1,
            (r, has_socket) => panic!("an answer {r:?} (a socket: {has_socket})"),
        }
    }

    // It holds its bound, in its own process: one handle each there, though it claimed nothing.
    assert_eq!(
        (connected, limited),
        (BOUND, REQUESTS - BOUND),
        "handed its bound and refused the rest"
    );
    assert_eq!(
        idle.handles() - idle_before,
        BOUND as i64,
        "one handle in the broker's process for each socket handed over"
    );
    eventually("only the handed connections stay open", || {
        endpoint.connections().1 == BOUND
    });
    // The connector keeps its own handle to each (it is how it knows the broker still holds
    // them), and no more than that.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let held = own() - own_before;
    assert!(
        (BOUND as i64 - NOISE..=BOUND as i64 + NOISE).contains(&held),
        "this process holds {held} more handles than before the session"
    );
    // Asking again changes nothing: the bound is of what it holds, not of a rate.
    broker.send_all(&request(900, port)).await.unwrap();
    let (again, has_socket) = answer(&broker).await;
    assert_eq!((again.status, has_socket), (Status::RateLimited, false));
    assert_eq!(idle.handles() - idle_before, BOUND as i64);

    // The session ends (the broker's end of the pipe closes) while the process the sockets were
    // duplicated for lives on, still holding every handle: the connector ends the connections
    // under it, and keeps none of its own.
    drop(broker);
    assert_eq!(session.await.unwrap(), SessionEnd::Closed);
    eventually("every handed connection is closed for the endpoint", || {
        endpoint.connections().1 == 0
    });
    assert_eq!(
        idle.handles() - idle_before,
        BOUND as i64,
        "the broker's process still holds its handles: only its end reclaims those"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    let left = own() - own_before;
    assert!(
        (-NOISE..=NOISE).contains(&left),
        "this process is {left} handles from where it was before the session"
    );
    assert_eq!(
        connector
            .stats
            .held_limited
            .load(std::sync::atomic::Ordering::Relaxed),
        (REQUESTS - BOUND + 1) as u64
    );
}
