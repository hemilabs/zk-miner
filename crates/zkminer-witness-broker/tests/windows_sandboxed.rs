//! Windows: the real broker binary in the broker's AppContainer (`zkminer-witness-winsandbox`,
//! `Role::Broker`: an AppContainer of its own holding only its role's capability, a job object, the process mitigations), as the miner runs it:
//! its control and connector pipe ends inherited (`--handles`), the real connector served here
//! with the broker's process as the peer. It passes its own self-test — in an AppContainer, a
//! `connect` to a public address and to loopback refused, the endpoints' chain ids read over
//! connections the connector made and relays over pipes whose ends it duplicated into the broker —
//! serves a job whose pipe the client duplicated into it (a blob spooled in the spool directory
//! granted to it), and exits 0 when the control pipe closes.
//!
//! The public-endpoint test reads Hemi testnet's chain id over HTTPS through a relayed connection;
//! it is skipped when this host cannot reach it directly.
#![cfg(windows)]

mod common;

use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::time::Duration;

use alloy_primitives::B256;
use common::*;
use zkminer_witness::envelope::{encode_blob_config, CLASS_BLOB_V1};
use zkminer_witness::ipc::{FetchStatus, SelfTestCheck};
use zkminer_witness::manifest::sha256;
use zkminer_witness_broker::client::{BrokerClient, BrokerPeer};
use zkminer_witness_broker::connector::{Connector, SessionEnd};
use zkminer_witness_broker::egress::NetMode;
use zkminer_witness_broker::testkit::{
    config_text, test_connector, test_hooks, TestRequest, TestResponse, TestServer,
};
use zkminer_witness_broker::{winpipe, BrokerConfig};
use zkminer_witness_winsandbox::{
    container_sid, grant, grant_program, spawn, wait_or_kill, Access, Limits, Role, SandboxedChild,
};

const BROKER: &str = env!("CARGO_BIN_EXE_zkminer-witness-broker");

struct Sandboxed {
    child: SandboxedChild,
    client: BrokerClient,
    session: tokio::task::JoinHandle<SessionEnd>,
}

/// Starts the broker binary in its AppContainer on `text` (written to `dir`), with the connector
/// for the same config served here.
async fn start_sandboxed(
    dir: &Path,
    text: &str,
    mode: NetMode,
    connector: std::sync::Arc<Connector>,
) -> Sandboxed {
    let sid = container_sid(Role::Broker).unwrap();
    grant_program(Path::new(BROKER), &sid).unwrap();
    let config = dir.join("broker.toml");
    std::fs::write(&config, text).unwrap();
    grant(&config, &sid, Access::Read).unwrap();
    // As the miner does: the broker's own directory inside `spool_dir`, and that alone, granted.
    let work = zkminer_witness_broker::spool::work_dir(&dir.join("spool"));
    std::fs::create_dir_all(&work).unwrap();
    grant(&work, &sid, Access::ReadWriteTree).unwrap();

    let (control_miner, control_broker) = winpipe::pair().unwrap();
    let (connector_miner, connector_broker) = winpipe::connector_pair().unwrap();
    let child = spawn(
        Path::new(BROKER),
        Role::Broker,
        Limits {
            memory_bytes: Some(1 << 30),
            active_processes: 1,
            cpu_weight: None,
        },
        &[
            control_broker.as_raw_handle(),
            connector_broker.as_raw_handle(),
        ],
        |h| {
            let mut a: Vec<std::ffi::OsString> = vec![
                "--handles".into(),
                format!("{},{}", h[0], h[1]).into(),
                "--config".into(),
                config.clone().into_os_string(),
            ];
            if mode == NetMode::DevPrivate {
                a.push("--dev-private-network".into());
            }
            a
        },
    )
    .unwrap();
    drop((control_broker, connector_broker));
    let peer = BrokerPeer::new(child.process_handle(), child.pid()).unwrap();
    let session = tokio::spawn(connector.serve(connector_miner, peer.clone()));
    let client = BrokerClient::new(control_miner, peer).unwrap();
    Sandboxed {
        child,
        client,
        session,
    }
}

/// Ends the broker the way the miner does (the control pipe closes) and expects a clean exit.
async fn stop(s: Sandboxed) {
    drop(s.client);
    let child = s.child;
    let code =
        tokio::task::spawn_blocking(move || wait_or_kill(&child, Duration::from_secs(20)).unwrap())
            .await
            .unwrap();
    assert_eq!(
        code,
        Some(0),
        "the broker exits 0 when its control pipe closes"
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), s.session)
            .await
            .unwrap()
            .unwrap(),
        SessionEnd::Closed
    );
}

/// In its AppContainer, but in a job with no memory cap (not as the miner starts it): the broker
/// refuses to serve, before it reads its configuration, as it does outside an AppContainer.
#[test]
fn the_broker_refuses_to_serve_outside_a_confining_job() {
    use std::io::Read;

    let dir = tempfile::tempdir().unwrap();
    let sid = container_sid(Role::Broker).unwrap();
    grant_program(Path::new(BROKER), &sid).unwrap();
    let config = dir.path().join("broker.toml");
    let (control_miner, control_broker) = winpipe::pair().unwrap();
    let (connector_miner, connector_broker) = winpipe::connector_pair().unwrap();
    let (mut said_read, said_write) = std::io::pipe().unwrap();
    let child = zkminer_witness_winsandbox::spawn_with_stderr(
        Path::new(BROKER),
        Role::Broker,
        Limits {
            memory_bytes: None,
            active_processes: 1,
            cpu_weight: None,
        },
        &[
            control_broker.as_raw_handle(),
            connector_broker.as_raw_handle(),
        ],
        Some(said_write.as_raw_handle()),
        |h| {
            vec![
                "--handles".into(),
                format!("{},{}", h[0], h[1]).into(),
                "--config".into(),
                config.clone().into_os_string(),
            ]
        },
    )
    .unwrap();
    drop((control_broker, connector_broker, said_write));
    let code = wait_or_kill(&child, Duration::from_secs(20)).unwrap();
    let mut said = String::new();
    let _ = said_read.read_to_string(&mut said);
    assert_eq!(code, Some(3), "{said}");
    assert!(
        said.contains("not confined by the broker's job") && said.contains("no memory limit"),
        "{said}"
    );
    drop((control_miner, connector_miner));
}

fn sandbox_checks_pass(r: &zkminer_witness_broker::client::SelfTestResult) {
    for c in [
        SelfTestCheck::LandlockActive,
        SelfTestCheck::ConnectDenied,
        SelfTestCheck::ConnectorRefusesBadIndex,
    ] {
        assert!(r.checks.contains(&(c, true)), "{c:?}: {r:?}");
    }
}

/// A mirror serving `content` for its own hash (404 otherwise).
fn serving(content: Vec<u8>) -> impl Fn(TestRequest) -> TestResponse + Send + Sync + 'static {
    let path = format!("/blobs/{}", hex::encode(sha256(&content)));
    move |req| {
        if req.path == path {
            TestResponse::ok(content.clone())
        } else {
            TestResponse::status(404)
        }
    }
}

/// Developer mode, endpoints on loopback: the miner connects them, the AppContainer broker (which
/// cannot reach loopback itself) uses the connections the miner relays for it.
#[tokio::test(flavor = "multi_thread")]
async fn the_broker_binary_serves_in_its_app_container() {
    let dir = tempfile::tempdir().unwrap();
    let node = TestServer::start(chain_id_node(8453)).await;
    let content = pattern(300_000, 3);
    let mirror = TestServer::start(serving(content.clone())).await;
    let text = config_text(
        dir.path(),
        &format!(
            "[[evm_rpc]]\nalias = \"local\"\nurl = \"{}\"\nchain_id = 8453\nmethod_sets = [\"state-read\"]\ncidrs = [\"127.0.0.1/32\"]\n\
             [[blob_mirror]]\nalias = \"m\"\nurl_template = \"{}/blobs/{{sha256}}\"\ncidrs = [\"127.0.0.1/32\"]\n",
            node.url(),
            mirror.url()
        ),
    );
    let cfg = BrokerConfig::from_toml(&text, dir.path(), NetMode::DevPrivate).unwrap();
    let connector = test_connector(&cfg, &test_hooks()).await;
    let s = start_sandboxed(dir.path(), &text, NetMode::DevPrivate, connector.clone()).await;

    let r = tokio::time::timeout(Duration::from_secs(60), s.client.self_test())
        .await
        .expect("self-test in time")
        .unwrap();
    sandbox_checks_pass(&r);
    assert!(
        r.checks
            .contains(&(SelfTestCheck::EndpointsReachable, true)),
        "chain id over a relayed connection: {r:?}"
    );
    assert!(r.ok, "{r:?}");
    assert!(node.hits() >= 1);

    // A job: its pipe duplicated into the broker; a blob fetched over a relayed connection,
    // spooled in the granted spool directory, and returned whole.
    let mut b = register(
        &s.client,
        1,
        vec![(CLASS_BLOB_V1, encode_blob_config(1 << 20))],
        budget(10, 1 << 20, 1 << 20),
        false,
    )
    .await;
    let (status, body) = b.fetch(0, &sha256(&content)).await;
    assert_eq!(status, FetchStatus::Ok);
    assert_eq!(body, content);
    assert_eq!(b.fetch(1, &[0u8; 32]).await.0, FetchStatus::Denied);
    let stats = s.client.end_job(B256::repeat_byte(1)).await.unwrap();
    assert_eq!(stats.fetch_bytes, content.len() as u64);
    assert!(
        b.recv().await.is_none(),
        "the broker closed its end of the job pipe"
    );
    // Nothing is left in the broker's directory (delete-on-close), and nothing was made beside it:
    // the rest of `spool_dir` is not the broker's.
    let spool = dir.path().join("spool");
    let work = zkminer_witness_broker::spool::work_dir(&spool);
    assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0);
    let beside: Vec<_> = std::fs::read_dir(&spool)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(beside, vec![work]);
    stop(s).await;
}

/// Public mode against Hemi testnet over HTTPS: the TLS connection runs, end to end in the
/// AppContainer broker, over a socket the miner connected and relays.
#[tokio::test(flavor = "multi_thread")]
async fn a_handed_socket_reaches_a_public_https_endpoint() {
    const HOST: &str = "testnet.rpc.hemi.network:443";
    let reachable = tokio::task::spawn_blocking(|| {
        use std::net::ToSocketAddrs;
        HOST.to_socket_addrs()
            .ok()
            .and_then(|mut a| a.next())
            .is_some_and(|a| {
                std::net::TcpStream::connect_timeout(&a, Duration::from_secs(5)).is_ok()
            })
    })
    .await
    .unwrap();
    if !reachable {
        eprintln!("SKIPPED: {HOST} is not reachable from this host");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let text = config_text(
        dir.path(),
        "[[evm_rpc]]\nalias = \"hemi-testnet\"\nurl = \"https://testnet.rpc.hemi.network/rpc\"\nchain_id = 743111\nmethod_sets = [\"state-read\"]\n",
    );
    let cfg = BrokerConfig::load_for_connector(
        &{
            let p = dir.path().join("connector.toml");
            std::fs::write(&p, &text).unwrap();
            p
        },
        NetMode::Public,
    )
    .unwrap();
    let connector = Connector::for_miner(&cfg, &[], Default::default()).unwrap();
    let s = start_sandboxed(dir.path(), &text, NetMode::Public, connector).await;
    let r = tokio::time::timeout(Duration::from_secs(90), s.client.self_test())
        .await
        .expect("self-test in time")
        .unwrap();
    sandbox_checks_pass(&r);
    assert!(
        r.checks
            .contains(&(SelfTestCheck::EndpointsReachable, true)),
        "chain id over TLS on a relayed connection: {r:?}"
    );
    stop(s).await;
}
