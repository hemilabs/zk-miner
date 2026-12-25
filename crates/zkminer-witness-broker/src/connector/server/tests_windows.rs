//! The connector on Windows: its pipe sessions, the socket hand-off by `WSADuplicateSocketW`
//! (this process stands in for the broker), refusals and cut-offs. The floor's own behaviour is
//! the same code as on Linux and is tested there (`tests.rs`).

use std::io::{Read, Write};
use std::net::TcpListener;

use super::*;
use crate::connector::WIRE_RESPONSE_LEN;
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
    let (ours, theirs) = crate::winpipe::pair().unwrap();
    let peer = BrokerPeer::current().unwrap();
    (
        Pipe::from_handle(theirs).unwrap(),
        tokio::spawn(c.clone().serve(ours, peer)),
    )
}

/// One request and its answer, the handed socket made from its protocol info.
async fn request(b: &Pipe, r: &Request) -> io::Result<(Response, Option<std::net::TcpStream>)> {
    b.send_all(&r.encode()).await?;
    let mut buf = [0u8; WIRE_RESPONSE_LEN];
    b.recv_exact(&mut buf).await?;
    let resp = Response::decode(buf[..RESPONSE_LEN].try_into().unwrap())
        .map_err(|m| io::Error::other(m.to_string()))?;
    let info: &[u8; crate::fdpass::PROTOCOL_INFO_LEN] = buf[RESPONSE_LEN..].try_into().unwrap();
    let socket = if info.iter().any(|&x| x != 0) {
        Some(crate::fdpass::socket_from_protocol_info(info)?)
    } else {
        None
    };
    Ok((resp, socket))
}

fn req(id: u64, endpoint: u32, port: u16) -> Request {
    Request {
        id,
        endpoint,
        role: Role::EvmRpc,
        port,
    }
}

/// Developer mode: endpoint 0 (a loopback literal with its host route) is connected and handed
/// over; the handed socket is connected exactly there and carries bytes. A port nobody configured
/// is a mismatch.
#[tokio::test(flavor = "multi_thread")]
async fn connects_only_to_the_configured_endpoint_and_hands_the_socket_over() {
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
    let (resp, socket) = request(&b, &req(1, 0, port)).await.unwrap();
    assert_eq!(resp.status, Status::Connected);
    let mut stream = socket.expect("a socket");
    assert_eq!(
        stream.peer_addr().unwrap(),
        SocketAddr::from(([127, 0, 0, 1], port))
    );
    assert_eq!(resp.peer, Some(stream.peer_addr().unwrap()));
    let other_port = other.local_addr().unwrap().port();
    let (m, none) = request(&b, &req(2, 0, other_port)).await.unwrap();
    assert_eq!((m.status, none.is_none()), (Status::Mismatch, true));
    assert!(
        other.accept().is_err(),
        "the unconfigured listener was reached"
    );
    let (mut served, _) = node.accept().unwrap();
    stream.write_all(b"ping").unwrap();
    let mut got = [0u8; 4];
    served.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ping");
    drop(b);
    assert_eq!(s.await.unwrap(), SessionEnd::Closed);
}

/// A broker holds at most its endpoint's bound of handed connections at once (here it makes a
/// socket from each and keeps it): the next request is answered `RateLimited`, with nothing
/// connected for it. Connections it closes close for the endpoint (the connector, which kept a
/// handle to each, lets go at its next look) and make room again.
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
        let (resp, socket) = request(&b, &req(id, 0, port)).await.unwrap();
        assert_eq!(resp.status, Status::Connected, "request {id}");
        held.push(socket.expect("a socket"));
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

    // Still usable, each of them: the connector's own handle changes nothing for the broker.
    held[0].write_all(b"ping").unwrap();
    // It closes three: the endpoint sees them closed once the connector has looked, and three
    // more requests are served, the one after them not.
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
        let (resp, socket) = request(&b, &req(id, 0, port)).await.unwrap();
        assert_eq!(resp.status, Status::Connected, "request {id}");
        held.push(socket.expect("a socket"));
    }
    let (over, none) = request(&b, &req(300, 0, port)).await.unwrap();
    assert_eq!((over.status, none.is_none()), (Status::RateLimited, true));

    // The session ends with the broker still holding its sockets (here: this process): their
    // connections are ended all the same.
    let still_served = accepted(&node);
    assert_eq!(still_served.len(), 3);
    drop(b);
    assert_eq!(s.await.unwrap(), SessionEnd::Closed);
    let until = Instant::now() + Duration::from_secs(5);
    while closed(&still_served) < 3 {
        assert!(Instant::now() < until, "ended with the session");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(held);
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
