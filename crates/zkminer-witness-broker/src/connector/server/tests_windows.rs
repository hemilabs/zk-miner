//! The connector on Windows: its pipe sessions, connections relayed over pipes (this process
//! stands in for the broker), refusals and cut-offs. The floor's own behaviour is the same code as
//! on Linux and is tested there (`tests.rs`); the relay's own in `connector::relay`.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::connector::{RelayedStream, WIRE_RESPONSE_LEN};
use crate::testkit::config_text;
use crate::winpipe::Pipe;

fn facts() -> zkminer_netguard::HostFacts {
    zkminer_netguard::HostFacts::new(
        vec![
            "127.0.0.0/8".parse().unwrap(),
            "192.168.7.0/24".parse().unwrap(),
        ],
        vec![
            "127.0.0.1".parse().unwrap(),
            "192.168.7.10".parse().unwrap(),
        ],
    )
}

fn connector_for(
    text: &str,
    mode: NetMode,
    dns: Vec<SocketAddr>,
) -> (Arc<Connector>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let cfg =
        BrokerConfig::from_toml_for_connector(&config_text(dir.path(), text), dir.path(), mode)
            .expect("config");
    let deny = Connector::deny_for(&cfg, &["203.0.113.0/24".parse().unwrap()], &dns);
    let floor = NetPolicy::with_facts(NetMode::Public, facts(), deny);
    (Connector::with_floor(&cfg, dns, floor).unwrap(), dir)
}

fn evm(alias: &str, url: &str, extra: &str) -> String {
    format!("[[evm_rpc]]\nalias = \"{alias}\"\nurl = \"{url}\"\nchain_id = 8453\nmethod_sets = [\"state-read\"]\n{extra}\n")
}

/// A session on a fresh pipe pair, this process as the broker: the broker's end and the result.
fn session(c: &Arc<Connector>) -> (Pipe, tokio::task::JoinHandle<SessionEnd>) {
    let (ours, theirs) = crate::winpipe::connector_pair().unwrap();
    let peer = BrokerPeer::current().unwrap();
    (
        Pipe::from_handle(theirs).unwrap(),
        tokio::spawn(c.clone().serve(ours, peer)),
    )
}

/// One request and its answer, with the connection it carries: this process's end of the pipe the
/// connector relays it over, read as the broker reads it.
async fn request(b: &Pipe, r: &Request) -> io::Result<(Response, Option<RelayedStream>)> {
    b.send_all(&r.encode()).await?;
    let mut buf = [0u8; WIRE_RESPONSE_LEN];
    b.recv_exact(&mut buf).await?;
    let resp = Response::decode(buf[..RESPONSE_LEN].try_into().unwrap())
        .map_err(|m| io::Error::other(m.to_string()))?;
    let value = u64::from_be_bytes(buf[RESPONSE_LEN..].try_into().unwrap());
    let relayed = if value != 0 {
        // SAFETY: the pipe end the connector duplicated into this process (the broker here) for
        // this answer.
        let h = unsafe { OwnedHandle::from_raw_handle(value as usize as RawHandle) };
        Some(RelayedStream::new(Pipe::from_handle(h)?))
    } else {
        None
    };
    Ok((resp, relayed))
}

/// Reads a relayed connection to its end (or to the error it ends in).
async fn read_to_end(s: &mut RelayedStream) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.map(|_| out)
}

fn req(id: u64, endpoint: u32, port: u16) -> Request {
    Request {
        id,
        endpoint,
        role: Role::EvmRpc,
        port,
    }
}

/// Developer mode: endpoint 0 (a loopback literal with its host route) is connected and relayed;
/// the answer names exactly that peer, and the relayed connection carries bytes both ways. A port
/// nobody configured is a mismatch.
#[tokio::test(flavor = "multi_thread")]
async fn connects_only_to_the_configured_endpoint_and_relays_it() {
    let node = TcpListener::bind("127.0.0.1:0").unwrap();
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    other.set_nonblocking(true).unwrap();
    let port = node.local_addr().unwrap().port();
    let (c, _d) = connector_for(
        &evm(
            "n",
            &format!("http://127.0.0.1:{port}"),
            "cidrs = [\"127.0.0.1/32\"]",
        ),
        NetMode::DevPrivate,
        vec![],
    );
    let (b, s) = session(&c);
    let (resp, relayed) = request(&b, &req(1, 0, port)).await.unwrap();
    assert_eq!(resp.status, Status::Connected);
    assert_eq!(resp.peer, Some(SocketAddr::from(([127, 0, 0, 1], port))));
    let mut relayed = relayed.expect("a relayed connection");
    let other_port = other.local_addr().unwrap().port();
    let (m, none) = request(&b, &req(2, 0, other_port)).await.unwrap();
    assert_eq!((m.status, none.is_none()), (Status::Mismatch, true));
    assert!(
        other.accept().is_err(),
        "the unconfigured listener was reached"
    );
    let (mut served, _) = node.accept().unwrap();
    relayed.write_all(b"ping").await.unwrap();
    let mut got = [0u8; 4];
    served.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ping");
    served.write_all(b"pong").unwrap();
    relayed.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"pong");
    drop(b);
    assert_eq!(s.await.unwrap(), SessionEnd::Closed);
    // The session's end cuts the connection, for the endpoint and for the broker.
    let mut rest = Vec::new();
    served.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());
    let e = read_to_end(&mut relayed).await.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted);
}

/// A broker has at most its endpoint's bound of relayed connections at once (here it keeps every
/// one): the next request is answered `RateLimited`, with nothing connected for it. Connections it
/// closes close for the endpoint at once and make room again.
#[tokio::test(flavor = "multi_thread")]
async fn a_broker_holds_its_bound_of_connections_and_closing_some_makes_room() {
    let node = TcpListener::bind("127.0.0.1:0").unwrap();
    node.set_nonblocking(true).unwrap();
    let port = node.local_addr().unwrap().port();
    let (c, _d) = connector_for(
        &evm(
            "n",
            &format!("http://127.0.0.1:{port}"),
            "cidrs = [\"127.0.0.1/32\"]\nmax_concurrency = 1",
        ),
        NetMode::DevPrivate,
        vec![],
    );
    let bound = crate::connector::held_bound(1);
    let (b, s) = session(&c);
    let mut held = Vec::new();
    for id in 0..bound as u64 {
        let (resp, relayed) = request(&b, &req(id, 0, port)).await.unwrap();
        assert_eq!(resp.status, Status::Connected, "request {id}");
        held.push(relayed.expect("a relayed connection"));
    }
    let accepted = |node: &TcpListener| {
        let mut streams = Vec::new();
        while let Ok((stream, _)) = node.accept() {
            stream.set_nonblocking(true).unwrap();
            streams.push(stream);
        }
        streams
    };
    let served = accepted(&node);
    assert_eq!(served.len(), bound);
    let (over, none) = request(&b, &req(100, 0, port)).await.unwrap();
    assert_eq!((over.status, none.is_none()), (Status::RateLimited, true));
    assert_eq!(c.stats.held_limited.load(Ordering::Relaxed), 1);
    assert!(
        accepted(&node).is_empty(),
        "nothing is connected for a request over the bound"
    );

    // Still usable, each of them.
    held[0].write_all(b"ping").await.unwrap();
    // It closes three: the endpoint sees them closed, and three more requests are served, the one
    // after them not.
    held.drain(..3);
    let closed = |served: &[std::net::TcpStream]| {
        let mut byte = [0u8; 1];
        served
            .iter()
            .filter(|s| matches!(s.peek(&mut byte), Ok(0)))
            .count()
    };
    let until = Instant::now() + Duration::from_secs(5);
    while closed(&served) < 2 {
        assert!(Instant::now() < until, "closed for the endpoint in time");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // The one written to has a byte to read first, then its end.
    assert_eq!(closed(&served), 2);
    for id in 200..203 {
        let (resp, relayed) = request(&b, &req(id, 0, port)).await.unwrap();
        assert_eq!(resp.status, Status::Connected, "request {id}");
        held.push(relayed.expect("a relayed connection"));
    }
    let (over, none) = request(&b, &req(300, 0, port)).await.unwrap();
    assert_eq!((over.status, none.is_none()), (Status::RateLimited, true));

    // The session ends with the broker still holding its pipe ends (here: this process): their
    // connections are ended all the same, and the pipes with them.
    let still_served = accepted(&node);
    assert_eq!(still_served.len(), 3);
    drop(b);
    assert_eq!(s.await.unwrap(), SessionEnd::Closed);
    let until = Instant::now() + Duration::from_secs(5);
    while closed(&still_served) < 3 {
        assert!(Instant::now() < until, "ended with the session");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for relayed in &mut held {
        let e = read_to_end(relayed).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted, "cut too");
    }
}

/// What a broker taken over by what it parses does with a connection it was handed, the way it was
/// measured to work on a socket the miner made (in an AppContainer too): `DisconnectEx` with
/// `TF_REUSE_SOCKET` once the endpoint has closed its side, then `ConnectEx` to `elsewhere` (tried
/// whatever the first call said). The extension functions come from a socket of its own, as any
/// process may make one. Each call's result: `Ok` when it did what it was asked.
fn re_point(handed: usize, elsewhere: SocketAddr) -> (Result<(), i32>, Result<(), i32>) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Networking::WinSock::{
        closesocket, socket, WSAGetLastError, WSAGetOverlappedResult, WSAIoctl, AF_INET,
        INVALID_SOCKET, IPPROTO_TCP, LPFN_CONNECTEX, LPFN_DISCONNECTEX,
        SIO_GET_EXTENSION_FUNCTION_POINTER, SOCKADDR, SOCKADDR_IN, SOCKET, SOCK_STREAM,
        TF_REUSE_SOCKET, WSAID_CONNECTEX, WSAID_DISCONNECTEX, WSA_IO_PENDING,
    };
    use windows_sys::Win32::System::Threading::CreateEventW;
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let SocketAddr::V4(to) = elsewhere else {
        panic!("an IPv4 listener")
    };
    // SAFETY: plain FFI on a socket made here and closed below.
    let own = unsafe { socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP) };
    assert_ne!(own, INVALID_SOCKET);
    let pointer = |guid: &windows_sys::core::GUID| -> *mut core::ffi::c_void {
        let mut f: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut n = 0u32;
        // SAFETY: plain FFI with in and out buffers of the sizes passed.
        let rc = unsafe {
            WSAIoctl(
                own,
                SIO_GET_EXTENSION_FUNCTION_POINTER,
                (guid as *const windows_sys::core::GUID).cast(),
                std::mem::size_of::<windows_sys::core::GUID>() as u32,
                (&mut f as *mut *mut core::ffi::c_void).cast(),
                std::mem::size_of::<*mut core::ffi::c_void>() as u32,
                &mut n,
                std::ptr::null_mut(),
                None,
            )
        };
        assert_eq!(rc, 0, "extension function pointer");
        f
    };
    // SAFETY: the pointers WSAIoctl returned for these GUIDs have these signatures.
    let (disconnect, connect) = unsafe {
        (
            std::mem::transmute::<*mut core::ffi::c_void, LPFN_DISCONNECTEX>(pointer(
                &WSAID_DISCONNECTEX,
            )),
            std::mem::transmute::<*mut core::ffi::c_void, LPFN_CONNECTEX>(pointer(
                &WSAID_CONNECTEX,
            )),
        )
    };
    let (disconnect, connect) = (disconnect.unwrap(), connect.unwrap());
    // Completes an overlapped call that returned `ok`.
    let complete = |s: SOCKET, ok: i32, ov: &mut OVERLAPPED| -> Result<(), i32> {
        // SAFETY: plain FFI on the overlapped structure the call was given.
        unsafe {
            if ok != 0 {
                return Ok(());
            }
            let e = WSAGetLastError();
            if e != WSA_IO_PENDING {
                return Err(e);
            }
            let (mut n, mut flags) = (0u32, 0u32);
            if WSAGetOverlappedResult(s, ov, &mut n, 1, &mut flags) != 0 {
                Ok(())
            } else {
                Err(WSAGetLastError())
            }
        }
    };
    let overlapped = || {
        // SAFETY: a zeroed OVERLAPPED is valid; the event is closed below.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        assert!(!ov.hEvent.is_null());
        ov
    };
    let s = handed as SOCKET;
    let mut ov = overlapped();
    // SAFETY: plain FFI; `ov` outlives the call's completion (waited for in `complete`).
    let disconnected = complete(
        s,
        unsafe { disconnect(s, &mut ov, TF_REUSE_SOCKET, 0) },
        &mut ov,
    );
    let mut ov2 = overlapped();
    // SAFETY: a zeroed SOCKADDR_IN is valid; its fields are set below.
    let mut sa: SOCKADDR_IN = unsafe { std::mem::zeroed() };
    sa.sin_family = AF_INET;
    sa.sin_port = to.port().to_be();
    sa.sin_addr.S_un.S_addr = u32::from_ne_bytes(to.ip().octets());
    let mut sent = 0u32;
    // SAFETY: plain FFI with a sockaddr of the stated length; `ov2` outlives the call.
    let ok = unsafe {
        connect(
            s,
            (&sa as *const SOCKADDR_IN).cast::<SOCKADDR>(),
            std::mem::size_of::<SOCKADDR_IN>() as i32,
            std::ptr::null(),
            0,
            &mut sent,
            &mut ov2,
        )
    };
    let connected = complete(s, ok, &mut ov2);
    // SAFETY: closing what was made here.
    unsafe {
        CloseHandle(ov.hEvent);
        CloseHandle(ov2.hEvent);
        closesocket(own);
    }
    (disconnected, connected)
}

/// A broker taken over by what it parses tries to point a connection it was handed at an address
/// nobody configured (here a second loopback listener), the way that works on a socket the miner
/// made and handed over: the endpoint closes its side first, then `DisconnectEx(TF_REUSE_SOCKET)`
/// and `ConnectEx` on what the broker holds. It holds a pipe end, which is no socket: both calls
/// fail and the other listener is never reached.
#[tokio::test(flavor = "multi_thread")]
async fn a_broker_cannot_re_point_a_connection_it_was_handed() {
    let node = TcpListener::bind("127.0.0.1:0").unwrap();
    let elsewhere = TcpListener::bind("127.0.0.1:0").unwrap();
    elsewhere.set_nonblocking(true).unwrap();
    let port = node.local_addr().unwrap().port();
    let (c, _d) = connector_for(
        &evm(
            "n",
            &format!("http://127.0.0.1:{port}"),
            "cidrs = [\"127.0.0.1/32\"]",
        ),
        NetMode::DevPrivate,
        vec![],
    );
    let (b, s) = session(&c);
    let (resp, handed) = request(&b, &req(1, 0, port)).await.unwrap();
    assert_eq!(resp.status, Status::Connected);
    let mut handed = handed.expect("a connection");
    // The endpoint ends the connection first, so nothing on the broker's side waits out TIME_WAIT,
    // and the broker sees the end.
    let (served, _) = node.accept().unwrap();
    drop(served);
    assert!(read_to_end(&mut handed).await.unwrap().is_empty());
    let raw = handed.pipe().as_raw_handle() as usize;
    let target = elsewhere.local_addr().unwrap();
    let tried = tokio::task::spawn_blocking(move || re_point(raw, target))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let reached = elsewhere.accept();
    assert!(
        reached.is_err(),
        "the broker pointed what it was handed at {target} (DisconnectEx, ConnectEx: {tried:?})"
    );
    assert!(
        tried.0.is_err() && tried.1.is_err(),
        "what the broker holds is no socket: {tried:?}"
    );
    drop(handed);
    drop(b);
    assert_eq!(s.await.unwrap(), SessionEnd::Closed);
}

/// A bad index or role/port is refused; past `MAX_MISUSE` within the window the broker is cut off
/// and its pipe disconnected.
#[tokio::test(flavor = "multi_thread")]
async fn misuse_is_refused_then_cut_off() {
    let (c, _d) = connector_for(
        &evm("n", "http://127.0.0.1:9", "cidrs = [\"127.0.0.1/32\"]"),
        NetMode::DevPrivate,
        vec![],
    );
    let (b, s) = session(&c);
    let mut statuses = Vec::new();
    for r in [
        req(1, 1, 9),
        req(2, u32::MAX, 9),
        req(3, 0, 10),
        Request {
            id: 4,
            endpoint: 0,
            role: Role::Artifact,
            port: 9,
        },
    ] {
        statuses.push(request(&b, &r).await.unwrap().0.status);
    }
    assert_eq!(
        statuses,
        vec![
            Status::NoSuchEndpoint,
            Status::NoSuchEndpoint,
            Status::Mismatch,
            Status::Mismatch
        ]
    );
    for id in 10..10 + MAX_MISUSE as u64 {
        let _ = request(&b, &req(id, 99, 9)).await;
    }
    assert_eq!(s.await.unwrap(), SessionEnd::CutOff(CutOff::Misuse));
    let mut buf = [0u8; 1];
    assert!(
        matches!(b.recv(&mut buf).await, Ok(0) | Err(_)),
        "the pipe was cut"
    );
}

/// Strict decoding: one bad byte cuts the broker off, and the pipe is disconnected at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_malformed_frame_cuts_the_broker_off() {
    let (c, _d) = connector_for(
        &evm("n", "http://127.0.0.1:9", "cidrs = [\"127.0.0.1/32\"]"),
        NetMode::DevPrivate,
        vec![],
    );
    let mut frame = req(1, 0, 9).encode();
    frame[31] = 1;
    let (b, s) = session(&c);
    b.send_all(&frame).await.unwrap();
    assert!(matches!(
        s.await.unwrap(),
        SessionEnd::CutOff(CutOff::Malformed(Malformed("reserved bytes")))
    ));
    let mut buf = [0u8; 8];
    assert!(matches!(b.recv(&mut buf).await, Ok(0) | Err(_)));
}

/// A broker that stops reading its answers stalls the connector's writer after a few of them (its
/// channel holds a few, as the Linux socket does), and is cut off once one has waited the request
/// budget. With a pipe's whole buffer it took some 1,365 unread answers first.
#[tokio::test(start_paused = true)]
async fn a_broker_that_stops_reading_its_answers_is_cut_off() {
    let (c, _d) = connector_for(
        &evm("n", "http://127.0.0.1:9", "cidrs = [\"127.0.0.1/32\"]"),
        NetMode::DevPrivate,
        vec![],
    );
    let (b, s) = session(&c);
    let mut frames = Vec::new();
    for id in 0..20u64 {
        frames.extend_from_slice(&req(id, 0, 9).encode());
    }
    b.send_all(&frames).await.unwrap();
    let limit = request_budget(c.connect_timeout) + Duration::from_secs(60);
    let end = tokio::time::timeout(limit, s)
        .await
        .expect("cut off in time")
        .unwrap();
    assert_eq!(end, SessionEnd::CutOff(CutOff::AnswersStalled));
}

/// A request id still in flight, and more requests in flight than the bound, cut the broker off.
#[tokio::test(flavor = "multi_thread")]
async fn duplicate_ids_and_floods_cut_the_broker_off() {
    let lit = evm(
        "n",
        "http://127.0.0.1:9",
        "cidrs = [\"127.0.0.1/32\"]\nmax_concurrency = 1024",
    );
    let (c, _d) = connector_for(&lit, NetMode::DevPrivate, vec![]);
    let (b, s) = session(&c);
    let mut frames = Vec::new();
    for id in 0..(RATE_BURST as u64 + MAX_INFLIGHT as u64 + 4) {
        frames.extend_from_slice(&req(100 + id, 0, 9).encode());
    }
    b.send_all(&frames).await.unwrap();
    let end = tokio::time::timeout(Duration::from_secs(20), s)
        .await
        .expect("cut off in time");
    assert_eq!(end.unwrap(), SessionEnd::CutOff(CutOff::Flood));
}

/// The connector's self-test passes (its throwaway session runs over a pipe pair too).
#[tokio::test(flavor = "multi_thread")]
async fn the_self_test_passes() {
    let text = evm("lit", "https://1.1.1.1/", "");
    let (c, _d) = connector_for(&text, NetMode::Public, vec![]);
    let r = c.self_test().await;
    assert_eq!(r.len(), 4, "{r:?}");
    assert!(r.iter().all(|(_, ok)| *ok), "{r:?}");
}
