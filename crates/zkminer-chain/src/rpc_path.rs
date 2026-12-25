//! How the miner's own RPC clients reach the endpoints the operator configured: `[chain] rpc_url`
//! ([`crate::client::ChainClient`]) and `[artifacts] rpc_url`
//! ([`crate::hemi_code::HemiCodeReader`]).
//!
//! **`localhost` is `127.0.0.1`.** The system resolver answers `localhost` with `::1` first (on
//! Windows, and on most Linux hosts), and the HTTP client tries the first address's family first.
//! A node that listens on `127.0.0.1` alone (geth's default `--http.addr localhost` binds one
//! address) leaves `[::1]` at its port free, and any process that listened there, of any account,
//! got every request while the node ran normally. So the name is never resolved: both clients
//! connect to `127.0.0.1` at the URL's port, as for `http://127.0.0.1:<port>`. A node that listens
//! on `::1` alone is written `http://[::1]:<port>`.
//!
//! **Who listens there** ([`listener`], Windows): before each request to an endpoint on this
//! machine, the process listening at its address must be one the miner trusts, and the request is
//! then made on a connection of its own, never on one kept from an earlier request.
//!
//! **Proxies** ([`proxy`]): an endpoint on this machine is never sent through one.

pub mod listener;
pub mod proxy;

use std::net::{Ipv4Addr, SocketAddr};

/// The host a `localhost` endpoint names, as the URL parser leaves it, with the address it is
/// connected to instead of resolving it: `127.0.0.1`, port 0 (the HTTP client takes the URL's
/// port, or the scheme's default). `None` for any other host.
pub(crate) fn localhost_pin(url: &str) -> Option<(String, SocketAddr)> {
    zkminer_config::rpc_localhost_name(url)
        .map(|host| (host, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))))
}

/// A client builder for the endpoint at `url`, with this module's rules applied: the RPC clients
/// add their own timeouts, redirect policy and user agent.
pub(crate) fn client_builder(url: &str) -> reqwest::ClientBuilder {
    let mut builder = reqwest::Client::builder();
    if let Some((host, addr)) = localhost_pin(url) {
        builder = builder.resolve(&host, addr);
    }
    // Neither a proxy variable nor the system setting is followed for a node on this machine
    // (`proxy`).
    if zkminer_config::rpc_on_loopback(url) {
        builder = builder.no_proxy();
        // On Windows each request to it is checked for who listens there (`listener`) and then
        // made on a connection of its own (about 0.1 ms on loopback): a kept connection would go
        // to whoever got it, perhaps a process that won the moment between an earlier look and
        // its connect, however the listeners look now.
        if cfg!(windows) {
            builder = builder.pool_max_idle_per_host(0);
        }
    }
    builder
}

/// What to add to a failed first read of a `localhost` endpoint: where the miner connected, and how
/// to name a node that listens on IPv6 loopback only. Empty for any other host.
pub(crate) fn localhost_note(url: &str) -> &'static str {
    if localhost_pin(url).is_some() {
        " (the miner connects to localhost as 127.0.0.1 only: a node that listens on ::1 alone is \
         written http://[::1]:<port>)"
    } else {
        ""
    }
}

/// Loopback JSON-RPC stubs for the tests of both clients.
#[cfg(test)]
pub(crate) mod stub {
    use serde_json::{json, Value};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A JSON-RPC stub on `listener` that answers `eth_chainId` with `chain_id` (and any other
    /// method with an error), for as long as the test runs.
    pub(crate) fn chain_id_stub(listener: TcpListener, chain_id: u64) {
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    loop {
                        let mut chunk = [0u8; 4096];
                        match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                        let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                            continue;
                        };
                        let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                        let len: usize = head
                            .split("content-length:")
                            .nth(1)
                            .and_then(|s| s.split("\r\n").next())
                            .and_then(|s| s.trim().parse().ok())
                            .unwrap_or(0);
                        if buf.len() < end + 4 + len {
                            continue;
                        }
                        let req: Value = serde_json::from_slice(&buf[end + 4..end + 4 + len])
                            .unwrap_or_default();
                        let answer = if req["method"] == "eth_chainId" {
                            json!({"jsonrpc": "2.0", "id": req["id"], "result": format!("{chain_id:#x}")})
                        } else {
                            json!({"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32601, "message": "not served"}})
                        };
                        let body = serde_json::to_vec(&answer).unwrap();
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        );
                        if sock.write_all(head.as_bytes()).await.is_err()
                            || sock.write_all(&body).await.is_err()
                        {
                            return;
                        }
                        buf.drain(..end + 4 + len);
                    }
                });
            }
        });
    }

    /// Listeners on `127.0.0.1:p` and `[::1]:p`, one port. `None` on a host without IPv6 loopback.
    pub(crate) async fn twin_listeners() -> Option<(TcpListener, TcpListener, u16)> {
        for _ in 0..32 {
            let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.ok()?;
            let port = v4.local_addr().ok()?.port();
            if let Ok(v6) = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await {
                return Some((v4, v6, port));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::stub::{chain_id_stub, twin_listeners};
    use super::*;
    use alloy::primitives::Address;

    fn config(rpc_url: &str) -> zkminer_config::ZkMinerConfig {
        let mut c = zkminer_config::ZkMinerConfig::default();
        c.chain.rpc_url = rpc_url.to_string();
        c.chain.chain_id = 743111;
        let a = |b: u8| format!("{:#x}", Address::repeat_byte(b));
        c.contracts.hemi_prove = a(0xcc);
        c.contracts.hemi_prove_staking = a(0xbb);
        c.contracts.hemi_prove_registry = a(0xdd);
        c.contracts.hemi_token = a(0xaa);
        c
    }

    #[test]
    fn localhost_is_pinned_to_ipv4_loopback_and_nothing_else_is() {
        let pin = |url: &str| localhost_pin(url).map(|(h, a)| (h, a.to_string()));
        assert_eq!(
            pin("http://localhost:8545"),
            Some(("localhost".into(), "127.0.0.1:0".into()))
        );
        assert_eq!(
            pin("http://LOCALHOST.:8545/rpc"),
            Some(("localhost.".into(), "127.0.0.1:0".into()))
        );
        for url in [
            "http://127.0.0.1:8545",
            "http://[::1]:8545",
            "https://rpc.example.org/v1/KEY",
        ] {
            assert_eq!(pin(url), None, "{url}");
            assert_eq!(localhost_note(url), "", "{url}");
        }
        assert!(localhost_note("http://localhost:8545").contains("http://[::1]:<port>"));
    }

    /// The chain client built for `http://localhost:<p>` reads the chain from the listener on
    /// `127.0.0.1:<p>`, never from one on `[::1]:<p>` (which the system resolver names first):
    /// there a process of any account answered every request while the node ran on IPv4.
    #[tokio::test]
    async fn the_chain_client_reaches_localhost_on_ipv4_whoever_listens_on_ipv6() {
        let Some((v4, v6, port)) = twin_listeners().await else {
            eprintln!("no IPv6 loopback on this host: nothing to tell apart");
            return;
        };
        // The node, on the configured chain; the impostor answers for another.
        chain_id_stub(v4, 743111);
        chain_id_stub(v6, 1);
        let connected = crate::client::ChainClient::new_watch_only(
            &config(&format!("http://localhost:{port}")),
            Address::ZERO,
        )
        .await;
        if let Err(e) = connected {
            panic!("{e:#}");
        }
    }

    /// Windows: every request to an endpoint on this machine is made on a connection of its own,
    /// opened after the listener check that came before it, never on one kept from an earlier
    /// request (which a process that won an earlier look-to-connect moment could still hold).
    #[cfg(windows)]
    #[tokio::test]
    async fn each_request_to_a_checked_endpoint_opens_its_own_connection() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        // Keeps every connection open and answers each request on it.
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                        while let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                            let len: usize = head
                                .split("content-length:")
                                .nth(1)
                                .and_then(|s| s.split("\r\n").next())
                                .and_then(|s| s.trim().parse().ok())
                                .unwrap_or(0);
                            if buf.len() < end + 4 + len {
                                break;
                            }
                            buf.drain(..end + 4 + len);
                            let reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
                            if sock.write_all(reply.as_bytes()).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        let client = client_builder(&url).build().unwrap();
        for _ in 0..3 {
            let answer = client.post(&url).body("{}").send().await.unwrap();
            assert!(answer.status().is_success());
            answer.bytes().await.unwrap();
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 3);
    }

    /// Set in the environment of [`proxied_environment_child`]'s process.
    const PROXY_CHILD_ENV: &str = "ZKMINER_TEST_RPC_PROXY_CHILD";

    /// Run as a child by the test below, with every proxy variable naming a port nobody listens
    /// on (a no-op otherwise): both RPC clients read a node on `127.0.0.1` directly.
    #[tokio::test]
    async fn proxied_environment_child() {
        if std::env::var_os(PROXY_CHILD_ENV).is_none() {
            return;
        }
        let node = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let url = format!("http://{}", node.local_addr().unwrap());
        chain_id_stub(node, 743111);
        if let Err(e) =
            crate::client::ChainClient::new_watch_only(&config(&url), Address::ZERO).await
        {
            panic!("the chain client: {e:#}");
        }
        let reader = crate::hemi_code::HemiCodeReader::new(&url, 743111, 100, 1 << 20).unwrap();
        assert_eq!(
            reader.chain_id_for_tests().await,
            Ok(Some("0xb56c7".to_string())),
            "the artifact reader"
        );
    }

    /// An endpoint on this machine is never sent through a proxy (the HTTP client has no loopback
    /// rule of its own): with HTTP_PROXY and ALL_PROXY naming a closed port, both clients still
    /// read the node. Run in a child process, so the variables reach no other test.
    #[test]
    fn an_endpoint_on_this_machine_is_never_proxied() {
        let closed = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let proxy = format!("http://{}", closed.local_addr().unwrap());
        drop(closed);
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "rpc_path::tests::proxied_environment_child",
                "--test-threads=1",
            ])
            .env(PROXY_CHILD_ENV, "1")
            .env("HTTP_PROXY", &proxy)
            .env("ALL_PROXY", &proxy)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .env_remove("REQUEST_METHOD")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
