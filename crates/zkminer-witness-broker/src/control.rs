//! The control channel (plan §10.1): the miner's end of a socketpair at fd 3, `KIND_CONTROL` frames
//! with [`ControlMessage`] JSON (at most `MAX_CONTROL_BYTES`), fds by `SCM_RIGHTS` (see
//! [`crate::fdpass`]). Requests are served concurrently; one writer task sends every response, so a
//! frame and its fd are never interleaved with another. A frame the broker cannot read in full (too
//! large, cut short, or refused by the reader for a descriptor where none may be: nothing is read
//! of a frame past that) ends the channel; one it read but cannot make sense of is answered
//! `Error{Malformed}` with id 0 (or its own id when that much parsed). A request whose id belongs to a request still being served
//! (`EndJob`, `FetchArtifact`, `SelfTest`) is refused the same way, with id 0, so it cannot take
//! over the pending request's answer or its `ChargeDecision`; an id may be reused once its request
//! was answered. When the channel closes, every job is cancelled and [`run`] returns.
//!
//! A `RefreshPrefixes` too long for one frame arrives in parts ([`RefreshParts`]): they are held,
//! and the floor changes only when the last one is in, to the whole list at once.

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
    ControlResponse, IpPrefix, KIND_CONTROL, MAX_CONTROL_BYTES, MAX_REFRESH_ENTRIES,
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

/// The parts of a `RefreshPrefixes` received so far (see `zkminer_witness::ipc`).
#[derive(Debug, Default)]
struct RefreshParts {
    /// The part that continues the list held; 0 when none is held.
    next: u32,
    prefixes: Vec<IpPrefix>,
    own: Vec<std::net::IpAddr>,
}

/// What became of one `RefreshPrefixes` frame.
#[derive(Debug, PartialEq, Eq)]
enum RefreshPart {
    /// Held, with this many entries so far: more parts follow.
    Held(u32),
    /// The last part: the whole list, to apply.
    Whole(Vec<IpPrefix>, Vec<std::net::IpAddr>),
    /// Not the part expected, or a list above [`MAX_REFRESH_ENTRIES`]: everything held is dropped.
    Refused,
}

impl RefreshParts {
    fn take(
        &mut self,
        part: u32,
        more: bool,
        prefixes: Vec<IpPrefix>,
        own: Vec<std::net::IpAddr>,
    ) -> RefreshPart {
        // Part 0 starts a list, whatever was held of an earlier one.
        let held = if part == 0 {
            RefreshParts::default()
        } else {
            std::mem::take(self)
        };
        let entries = held.prefixes.len() + held.own.len() + prefixes.len() + own.len();
        if part != held.next || entries > MAX_REFRESH_ENTRIES {
            return RefreshPart::Refused;
        }
        let (mut all, mut all_own) = (held.prefixes, held.own);
        all.extend(prefixes);
        all_own.extend(own);
        if !more {
            return RefreshPart::Whole(all, all_own);
        }
        let Some(next) = part.checked_add(1) else {
            return RefreshPart::Refused;
        };
        *self = RefreshParts {
            next,
            prefixes: all,
            own: all_own,
        };
        RefreshPart::Held(entries as u32)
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
    let mut refresh_parts = RefreshParts::default();
    let result = loop {
        // A frame the reader refused (too large, cut short, a descriptor or handle value where
        // none may be) is refused before it is read whole: the stream is out of frame from there,
        // so the channel ends. (What it could read but not make sense of is answered below.)
        let frame = match recv_with_fd_async(&sock, MAX_CONTROL_BYTES).await {
            Ok(Some(f)) => f,
            Ok(None) => break Ok(()),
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
        dispatch(&b, &tx, &decisions, &in_flight, &mut refresh_parts, msg, fd).await;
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
    refresh_parts: &mut RefreshParts,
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
            part,
            more,
        } => {
            let r = match refresh_parts.take(part, more, prefixes, own_addresses) {
                RefreshPart::Held(count) => ControlResponse::PrefixesRefreshed { count },
                RefreshPart::Whole(prefixes, own) => refresh(b, &prefixes, own),
                RefreshPart::Refused => {
                    tracing::warn!(
                        part,
                        "a prefix refresh out of sequence or too long; nothing changes"
                    );
                    error(ControlErrorCode::Malformed)
                }
            };
            let _ = tx.send((id, r, None)).await;
        }
        ControlRequest::Version => {
            let r = ControlResponse::Version {
                control_version: zkminer_witness::ipc::CONTROL_VERSION,
            };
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
    // The union with the startup facts, each entry once (by set: the lists may be thousands long,
    // and this runs on the control channel's own task).
    let mut own = own;
    let mut seen: HashSet<std::net::IpAddr> = own.iter().copied().collect();
    own.extend(
        b.startup
            .own_addresses
            .iter()
            .filter(|ip| seen.insert(**ip)),
    );
    let mut seen: HashSet<Prefix> = parsed.iter().copied().collect();
    parsed.extend(b.startup.connected.iter().filter(|p| seen.insert(**p)));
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

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    fn prefixes(n: usize, seed: u8) -> Vec<IpPrefix> {
        (0..n)
            .map(|i| IpPrefix {
                addr: IpAddr::from([seed, (i >> 8) as u8, i as u8, 0]),
                len: 24,
            })
            .collect()
    }

    /// A refresh in parts is one list, applied when its last part is in and not before.
    #[test]
    fn refresh_parts_make_one_list() {
        let own: Vec<IpAddr> = vec![IpAddr::from([192, 0, 2, 1])];
        let mut parts = RefreshParts::default();
        // One frame: applied as it is, nothing held.
        assert_eq!(
            parts.take(0, false, prefixes(3, 1), own.clone()),
            RefreshPart::Whole(prefixes(3, 1), own.clone())
        );
        assert_eq!(
            parts.take(0, true, prefixes(1_000, 1), vec![]),
            RefreshPart::Held(1_000)
        );
        assert_eq!(
            parts.take(1, true, prefixes(1_000, 2), vec![]),
            RefreshPart::Held(2_000)
        );
        let mut all = prefixes(1_000, 1);
        all.extend(prefixes(1_000, 2));
        all.extend(prefixes(7, 3));
        assert_eq!(
            parts.take(2, false, prefixes(7, 3), own.clone()),
            RefreshPart::Whole(all, own)
        );
        assert_eq!(
            (parts.next, parts.prefixes.len()),
            (0, 0),
            "nothing is held after the last part"
        );
    }

    /// A part that is not the next one is refused and drops what was held (the miner starts over
    /// with part 0); part 0 always starts over; a list past the limit is refused.
    #[test]
    fn refresh_parts_out_of_sequence_or_too_long_are_refused() {
        let mut parts = RefreshParts::default();
        // A later part with nothing held.
        assert_eq!(
            parts.take(1, false, prefixes(1, 1), vec![]),
            RefreshPart::Refused
        );
        // A part skipped: refused, and the list held with it is gone.
        assert_eq!(
            parts.take(0, true, prefixes(5, 1), vec![]),
            RefreshPart::Held(5)
        );
        assert_eq!(
            parts.take(2, false, prefixes(1, 1), vec![]),
            RefreshPart::Refused
        );
        assert_eq!(
            parts.take(1, false, prefixes(1, 1), vec![]),
            RefreshPart::Refused
        );
        // A sequence cut short is replaced by the next one, not continued.
        assert_eq!(
            parts.take(0, true, prefixes(5, 1), vec![]),
            RefreshPart::Held(5)
        );
        assert_eq!(
            parts.take(0, true, prefixes(2, 2), vec![]),
            RefreshPart::Held(2)
        );
        assert_eq!(
            parts.take(1, false, prefixes(1, 3), vec![]),
            RefreshPart::Whole([prefixes(2, 2), prefixes(1, 3)].concat(), vec![])
        );
        // The limit, over the parts together and counting the own addresses.
        let full = MAX_REFRESH_ENTRIES - 1;
        assert_eq!(
            parts.take(0, true, prefixes(full, 1), vec![]),
            RefreshPart::Held(full as u32)
        );
        assert_eq!(
            parts.take(1, false, prefixes(1, 2), vec![IpAddr::from([192, 0, 2, 1])]),
            RefreshPart::Refused
        );
        assert_eq!(parts.prefixes.len(), 0, "and nothing of it is kept");
        assert_eq!(
            parts.take(0, false, prefixes(MAX_REFRESH_ENTRIES + 1, 1), vec![]),
            RefreshPart::Refused
        );
    }
}
