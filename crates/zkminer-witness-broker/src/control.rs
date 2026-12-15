//! The control channel (plan §10.1): the miner's end of a socketpair at fd 3, `KIND_CONTROL` frames
//! with [`ControlMessage`] JSON (at most `MAX_CONTROL_BYTES`), fds by `SCM_RIGHTS` (see
//! [`crate::fdpass`]). Requests are served concurrently; one writer task sends every response, so a
//! frame and its fd are never interleaved with another. A frame the broker cannot read in full (too
//! large, cut short) ends the channel; a malformed one is answered `Error{Malformed}` with id 0 (or
//! its own id when that much parsed). A request whose id belongs to a request still being served
//! (`EndJob`, `FetchArtifact`, `SelfTest`) is refused the same way, with id 0, so it cannot take
//! over the pending request's answer or its `ChargeDecision`; an id may be reused once its request
//! was answered. When the channel closes, every job is cancelled and [`run`] returns.

use std::collections::{HashMap, HashSet};
#[cfg(unix)]
use std::os::fd::{AsFd, OwnedFd};
// Windows: a handle where Linux has an fd (see `crate::fdpass` for how one travels).
#[cfg(windows)]
use std::os::windows::io::{FromRawHandle, IntoRawHandle, OwnedHandle as OwnedFd, RawHandle};
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;
use zkminer_witness::ipc::{
    decode_control, encode_control, ControlErrorCode, ControlMessage, ControlRequest,
    ControlResponse, FrameError, KIND_CONTROL, MAX_CONTROL_BYTES,
};

use crate::artifact::{ArtifactRequest, ChargeFn};
use crate::broker::Broker;
use crate::config::parse_cidr;
use crate::egress::Prefix;
use crate::fdpass::{recv_with_fd_async, send_with_fd_async};

type Reply = (u64, ControlResponse, Option<OwnedFd>);
type Decisions = Arc<Mutex<HashMap<u64, mpsc::UnboundedSender<bool>>>>;
type InFlight = Arc<Mutex<HashSet<u64>>>;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Removes an id from the in-flight set when its request is answered (or its task is dropped).
struct Answering(InFlight, u64);

impl Drop for Answering {
    fn drop(&mut self) {
        lock(&self.0).remove(&self.1);
    }
}

#[cfg(unix)]
type Sock = tokio::net::UnixStream;
#[cfg(windows)]
type Sock = crate::winpipe::Pipe;

pub(crate) async fn run(b: Arc<Broker>, sock: Sock) -> anyhow::Result<()> {
    let sock = Arc::new(sock);
    let (tx, mut rx) = mpsc::channel::<Reply>(256);
    let writer = {
        let sock = sock.clone();
        tokio::spawn(async move {
            while let Some((id, body, fd)) = rx.recv().await {
                let payload = encode_control(&ControlMessage { id, body });
                #[cfg(unix)]
                let fd = fd.as_ref().map(|f| f.as_fd());
                // The miner pulls the handle out of this process (closing it here): it is given up.
                #[cfg(windows)]
                let fd = fd.map(|h| h.into_raw_handle() as usize as u64);
                if let Err(e) = send_with_fd_async(&sock, KIND_CONTROL, &payload, fd).await {
                    tracing::warn!(error = %e, "control channel write failed");
                    return;
                }
            }
        })
    };
    let decisions: Decisions = Arc::default();
    let in_flight: InFlight = Arc::default();
    let result = loop {
        let frame = match recv_with_fd_async(&sock, MAX_CONTROL_BYTES).await {
            Ok(Some(f)) => f,
            Ok(None) => break Ok(()),
            Err(FrameError::Malformed) => {
                let _ = tx.send((0, error(ControlErrorCode::Malformed), None)).await;
                continue;
            }
            Err(e) => break Err(anyhow::anyhow!("control channel: {e}")),
        };
        // Owned at once, so a frame refused below closes its descriptor.
        #[cfg(unix)]
        let fd = frame.fd;
        // SAFETY: the miner duplicated the handle into this process before sending its value
        // (`crate::fdpass`); nothing else here owns it.
        #[cfg(windows)]
        let fd = frame
            .fd
            .map(|v| unsafe { OwnedFd::from_raw_handle(v as usize as RawHandle) });
        if frame.kind != KIND_CONTROL {
            let _ = tx.send((0, error(ControlErrorCode::Malformed), None)).await;
            continue;
        }
        let msg = match decode_control::<ControlMessage<ControlRequest>>(&frame.payload) {
            Ok(m) => m,
            Err(_) => {
                let _ = tx.send((0, error(ControlErrorCode::Malformed), None)).await;
                continue;
            }
        };
        dispatch(&b, &tx, &decisions, &in_flight, msg, fd).await;
    };
    crate::job::cancel_all(&b);
    drop(tx);
    let _ = writer.await;
    result
}

fn error(code: ControlErrorCode) -> ControlResponse {
    ControlResponse::Error { code }
}

async fn dispatch(
    b: &Arc<Broker>,
    tx: &mpsc::Sender<Reply>,
    decisions: &Decisions,
    in_flight: &InFlight,
    msg: ControlMessage<ControlRequest>,
    fd: Option<OwnedFd>,
) {
    let id = msg.id;
    let takes_fd = matches!(msg.body, ControlRequest::RegisterJob { .. });
    if fd.is_some() != takes_fd {
        let _ = tx
            .send((id, error(ControlErrorCode::Malformed), None))
            .await;
        return;
    }
    // Requests served in their own task hold their id until they are answered.
    let long = matches!(
        msg.body,
        ControlRequest::EndJob { .. }
            | ControlRequest::FetchArtifact { .. }
            | ControlRequest::SelfTest
    );
    let busy =
        !matches!(msg.body, ControlRequest::ChargeDecision { .. }) && lock(in_flight).contains(&id);
    if busy || (long && !lock(in_flight).insert(id)) {
        tracing::warn!(
            id,
            "control request reuses the id of a request still being served"
        );
        let _ = tx.send((0, error(ControlErrorCode::Malformed), None)).await;
        return;
    }
    let answering = || Answering(in_flight.clone(), id);
    match msg.body {
        ControlRequest::RegisterJob {
            job_key,
            caller,
            sources,
            budget,
            held_lock,
        } => {
            let fd = fd.expect("checked above");
            let r = crate::job::register(b, job_key, caller, &sources, budget, held_lock, fd);
            let _ = tx.send((id, r, None)).await;
        }
        ControlRequest::EndJob { job_key } => {
            let (b, tx, done) = (b.clone(), tx.clone(), answering());
            tokio::spawn(async move {
                let r = crate::job::end(&b, job_key).await;
                drop(done);
                let _ = tx.send((id, r, None)).await;
            });
        }
        ControlRequest::FetchArtifact {
            job_key,
            caller,
            source,
            builder_type,
            expected_sha256,
            max_bytes,
            held_lock,
        } => {
            let req = ArtifactRequest {
                source,
                builder_type,
                expected_sha256,
                max_bytes,
                held_lock,
            };
            let charge = charge_hook(
                id,
                tx.clone(),
                decisions.clone(),
                b.cfg.timeouts.charge_decision(),
            );
            let (b, tx, done) = (b.clone(), tx.clone(), answering());
            tokio::spawn(async move {
                let job = hex::encode(&job_key[..6]);
                let reply = match b.artifacts.fetch(&req, charge).await {
                    #[cfg(unix)]
                    Ok(a) => {
                        tracing::info!(job = %job, caller = %caller, len = a.len, cached = a.cached, "artifact served");
                        (
                            id,
                            ControlResponse::Artifact {
                                len: a.len,
                                sha256: a.sha256,
                                cached: a.cached,
                            },
                            Some(OwnedFd::from(a.file)),
                        )
                    }
                    // A new read-only handle to the artifact's section, given to the miner.
                    #[cfg(windows)]
                    Ok(a) => match a.file.share() {
                        Ok(h) => {
                            tracing::info!(job = %job, caller = %caller, len = a.len, cached = a.cached, "artifact served");
                            (
                                id,
                                ControlResponse::Artifact {
                                    len: a.len,
                                    sha256: a.sha256,
                                    cached: a.cached,
                                },
                                Some(h),
                            )
                        }
                        Err(e) => {
                            tracing::warn!(job = %job, caller = %caller, error = %e, "sharing the artifact section failed");
                            (
                                id,
                                ControlResponse::ArtifactFailed {
                                    failure: zkminer_witness::ipc::ArtifactFailure::Endpoint,
                                },
                                None,
                            )
                        }
                    },
                    Err(failure) => {
                        tracing::info!(job = %job, caller = %caller, ?failure, "artifact fetch failed");
                        (id, ControlResponse::ArtifactFailed { failure }, None)
                    }
                };
                drop(done);
                let _ = tx.send(reply).await;
            });
        }
        ControlRequest::ChargeDecision { proceed } => {
            let waiter = lock(decisions).get(&id).cloned();
            match waiter {
                Some(w) => {
                    let _ = w.send(proceed);
                }
                None => tracing::warn!(id, "charge decision for no pending artifact charge"),
            }
        }
        ControlRequest::CheckProvisioned { sources } => {
            let ok = sources
                .iter()
                .map(|(class, config)| b.provision(*class, config).is_some())
                .collect();
            let _ = tx
                .send((id, ControlResponse::Provisioned { ok }, None))
                .await;
        }
        ControlRequest::SelfTest => {
            let (b, tx, done) = (b.clone(), tx.clone(), answering());
            tokio::spawn(async move {
                let r = crate::selftest::run(&b).await;
                drop(done);
                let _ = tx.send((id, r, None)).await;
            });
        }
        ControlRequest::RefreshPrefixes {
            prefixes,
            own_addresses,
        } => {
            let r = refresh(b, &prefixes, own_addresses);
            let _ = tx.send((id, r, None)).await;
        }
    }
}

/// Replaces the miner's part of the connected prefixes and own addresses: the floor holds the
/// union of the broker's own startup facts and this refresh (review r2 B2: a refresh never takes
/// away what the broker's own `[egress]` options found). Every prefix must be valid; otherwise
/// nothing changes.
fn refresh(
    b: &Broker,
    prefixes: &[zkminer_witness::ipc::IpPrefix],
    own: Vec<std::net::IpAddr>,
) -> ControlResponse {
    let mut parsed: Vec<Prefix> = Vec::with_capacity(prefixes.len());
    for p in prefixes {
        if !p.is_valid() {
            return error(ControlErrorCode::Malformed);
        }
        // Normalize through the config parser (host bits are cleared, not refused, here: an
        // interface prefix names its address).
        let net = crate::config::mask(p.addr, p.len);
        match parse_cidr(&format!("{net}/{}", p.len)) {
            Ok(prefix) => parsed.push(prefix),
            Err(_) => return error(ControlErrorCode::Malformed),
        }
    }
    let mut own = own;
    for ip in &b.startup.own_addresses {
        if !own.contains(ip) {
            own.push(*ip);
        }
    }
    for p in &b.startup.connected {
        if !parsed.contains(p) {
            parsed.push(*p);
        }
    }
    // No site prefix is derived here: the miner's refused prefixes already carry its IPv6 sites
    // (netguard derives one only around an interface address, or a public address both reflectors
    // agree on), and the startup prefixes carry the broker's own. Deriving one around every own
    // address sent would let a single forged reflector answer refuse an operator's role entry.
    let count = u32::try_from(parsed.len()).unwrap_or(u32::MAX);
    b.policy.write().unwrap_or_else(|p| p.into_inner()).facts =
        zkminer_netguard::HostFacts::new(parsed, own);
    tracing::info!(count, "connected prefixes refreshed");
    ControlResponse::PrefixesRefreshed { count }
}

/// The charge hook of one `FetchArtifact`: sends `ArtifactCharge` (same id) and waits for the
/// miner's `ChargeDecision` (refused on timeout or a closed channel).
fn charge_hook(
    id: u64,
    tx: mpsc::Sender<Reply>,
    decisions: Decisions,
    wait: std::time::Duration,
) -> ChargeFn {
    Box::new(move |length, chunks| {
        let (tx, decisions) = (tx.clone(), decisions.clone());
        Box::pin(async move {
            let (dtx, mut drx) = mpsc::unbounded_channel();
            lock(&decisions).insert(id, dtx);
            let proceed = if tx
                .send((id, ControlResponse::ArtifactCharge { length, chunks }, None))
                .await
                .is_ok()
            {
                matches!(tokio::time::timeout(wait, drx.recv()).await, Ok(Some(true)))
            } else {
                false
            };
            lock(&decisions).remove(&id);
            proceed
        })
    })
}
