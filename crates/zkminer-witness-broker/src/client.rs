//! The miner's side of the control channel (plan §10.1).
//!
//! ```text
//! let (miner_end, broker_end) = UnixStream::pair()?;   // broker_end → fd 3 of the broker process
//! let broker = BrokerClient::new(miner_end)?;
//! let (builder_end, broker_job_end) = job_socketpair()?; // builder_end → the builder runner
//! broker.register_job(registration, broker_job_end).await?;
//! … run the builder …
//! let stats = broker.end_job(job_key).await?;
//! ```
//!
//! Requests may be issued concurrently from many tasks; each gets its own id and its own answer.
//! The first thing asked is the broker's control version ([`BrokerClient::check_version`]): every
//! request waits for it, and a broker of another version is sent nothing else.
//!
//! # A broker that breaks the protocol (review r3 W1)
//!
//! The broker is sandboxed but not trusted, so nothing it sends may grow the miner without bound.
//! Each request queues at most [`ANSWER_QUEUE`] answers; an fd is taken only on an `Artifact`
//! answer; a fetch takes at most one `ArtifactCharge`; sends, calls and fetches are bounded in time
//! ([`SEND_TIMEOUT`], [`CALL_TIMEOUT`], [`BrokerClient::with_artifact_fetch_timeout`]). A broker
//! that floods a request, attaches an fd anywhere else, sends a second charge, sends more than
//! [`MAX_UNDECODABLE`] frames that do not decode, or stops taking requests has broken the
//! protocol: the client stops reading, every waiter gets [`ClientError::Violation`], and
//! [`BrokerClient::violated`] resolves. The broker process cuts the broker off on it, as it does
//! when the connector cuts it off.
//!
//! Descriptors are no way around that (Linux, where one is in this process as soon as the byte
//! it rode on is read): a frame carries at most one, with its header, and the read that brings
//! another, or one with payload bytes, ends the frame and the channel with everything it brought
//! closed; a frame begun must be whole within `fdpass::FRAME_TIMEOUT`, or it is given up the same
//! way. An unfinished frame so leaves one descriptor here at most, for that long, where it could
//! leave a thousand for good (`crate::frame_fds`). Each is a violation.
//!
//! # What the client never sends
//!
//! The broker reads control frames of at most [`MAX_CONTROL_BYTES`] and ends its channel (and so
//! itself) on a longer one, whose payload it never reads; a frame longer than the socket's buffer
//! would also sit half written while the broker finishes what it was doing, which looks like a
//! broker that takes no request. So a request whose frame would be over the limit is never
//! written: it fails here with [`ClientError::TooLarge`] and a page, and the channel and the broker
//! stay as they were. No request the miner makes is that long by design (a job's sources are
//! bounded by its envelope); the one list without a bound of its own, the host's refused prefixes,
//! is sent in as many frames as it needs ([`BrokerClient::refresh_prefixes`]).
//!
//! # Windows
//!
//! The channels are pipes ([`crate::winpipe::pair`]; the miner keeps the first, server, end) and
//! descriptors travel as handle values (see `crate::fdpass`), so the client needs the broker's
//! process ([`BrokerPeer`]):
//!
//! ```text
//! let (miner_end, broker_end) = winpipe::pair()?;       // broker_end → inherited by the broker,
//! let (conn_miner, conn_broker) = winpipe::pair()?;     //   with conn_broker: `--handles C,K`
//! let child = zkminer_witness_winsandbox::spawn(…, Role::Broker, …, &[broker_end, conn_broker], …)?;
//! let peer = BrokerPeer::new(child.process_handle(), child.pid())?;
//! let broker = BrokerClient::new(miner_end, peer.clone())?;
//! tokio::spawn(connector.serve(conn_miner, peer));
//! let (runner_end, broker_job_end) = job_socketpair()?; // runner_end → the builder runner
//! broker.register_job(registration, broker_job_end).await?; // duplicated into the broker
//! broker.runners().add_killer(move || { let _ = runner.kill(); });
//! ```
//!
//! An artifact arrives as the broker's section handle, pulled out of the broker read-only and
//! copied ([`FetchedArtifact::bytes`]). One difference from Linux: a pipe write is complete once
//! it is buffered (64 KiB), so a broker that takes no request is not found by [`SEND_TIMEOUT`]
//! until the buffer is full. It is found instead by its silence: control calls of [`CALL_TIMEOUT`]
//! (which wait on no network; the self-test does, and does not count) timing out one after another
//! while the broker sends nothing at all, for [`UNANSWERED_SILENCE`] from the first one's send, is
//! a violation, as a send that times out is on Linux. One stall, however many calls it catches at
//! once, is a timeout and no more; any frame, or a quiet spell with no call waiting, starts over.
//! A frame the broker begins must be whole within `fdpass::FRAME_TIMEOUT` here too, whether or not
//! a call waits: one left unfinished is a violation then, as on Linux.

use std::collections::HashMap;
#[cfg(unix)]
use std::fs::File;
use std::future::Future;
use std::io;
use std::net::IpAddr;
#[cfg(unix)]
use std::os::fd::{AsFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(windows)]
use std::os::windows::io::{AsHandle, OwnedHandle};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use alloy_primitives::{Address, B256};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, Notify};
use zkminer_witness::ipc::{
    decode_control, encode_control, ArtifactFailure, ArtifactSource, ControlErrorCode,
    ControlMessage, ControlRequest, ControlResponse, FrameError, IpPrefix, JobBudget,
    SelfTestCheck, KIND_CONTROL, MAX_CONTROL_BYTES,
};

#[cfg(unix)]
use crate::fdpass::check_sealed;
#[cfg(windows)]
pub use crate::fdpass::BrokerPeer;
#[cfg(windows)]
use crate::fdpass::{duplicate_into, pull_artifact, RemoteHandle};
use crate::fdpass::{recv_with_fd_async, send_with_fd_async};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("control channel: {0}")]
    Io(#[from] io::Error),
    #[error("the broker closed the control channel")]
    Closed,
    #[error("the broker refused the request: {0:?}")]
    Refused(ControlErrorCode),
    #[error("unexpected answer from the broker")]
    Protocol,
    #[error("the artifact memfd failed its checks: {0}")]
    BadMemfd(io::Error),
    #[error("the broker did not answer in time")]
    Timeout,
    #[error("the broker broke the control protocol")]
    Violation,
    /// The request was not sent: its frame would be over the control channel's limit, or it holds
    /// more than the broker takes. Nothing was written and the channel is as it was.
    #[error("the request was not sent: {0}")]
    TooLarge(String),
    /// The broker answered its self-test as another build's: it speaks another version of the
    /// control channel than this miner (`zkminer_witness::ipc::CONTROL_VERSION`), 0 when it is
    /// from before it reported one.
    #[error(
        "the witness broker is not from this miner's build (its control channel is version \
         {broker}, the miner's {}): it would not take every request as the miner means it. \
         Install the zkminer-witness-broker that came with this zkminer (beside it, or where \
         [broker] binary points) and restart the miner",
        zkminer_witness::ipc::CONTROL_VERSION
    )]
    Version { broker: u32 },
}

/// What the broker's answer to `SelfTest` is to the miner: its checks, if the broker is of this
/// build's control version; an error otherwise, on which no witness job is served (the miner
/// and the broker ship together, and a mismatched pair fails here, at the start, with what to
/// do, rather than later and silently).
fn self_test_answer(response: ControlResponse) -> Result<SelfTestResult, ClientError> {
    match response {
        ControlResponse::SelfTest {
            ok,
            checks,
            control_version,
        } if control_version == zkminer_witness::ipc::CONTROL_VERSION => {
            Ok(SelfTestResult { ok, checks })
        }
        ControlResponse::SelfTest {
            control_version, ..
        } => Err(ClientError::Version {
            broker: control_version,
        }),
        _ => Err(ClientError::Protocol),
    }
}

#[cfg(unix)]
type Answer = (ControlResponse, Option<OwnedFd>);
/// Windows: an artifact's section, still in the broker (closed there unless pulled).
#[cfg(windows)]
type Answer = (ControlResponse, Option<RemoteHandle>);
/// What a request frame carries: an fd (Linux), a handle value already in the broker (Windows).
#[cfg(unix)]
type Attach<'a> = Option<std::os::fd::BorrowedFd<'a>>;
#[cfg(windows)]
type Attach<'a> = Option<u64>;
#[cfg(unix)]
type Sock = tokio::net::UnixStream;
#[cfg(windows)]
type Sock = crate::winpipe::Pipe;
type Pending = Arc<Mutex<HashMap<u64, mpsc::Sender<Answer>>>>;

/// Answers queued for one request before the broker counts as flooding it. A fetch gets two at
/// most (its charge and its answer), every other request one.
pub const ANSWER_QUEUE: usize = 4;
/// Frames that do not decode (or are not control frames) tolerated over the channel's life. An
/// honest broker sends none.
pub const MAX_UNDECODABLE: u32 = 8;
/// Writing one request frame, the wait for the write lock included. A frame not written in time
/// may be half written, which desyncs the stream: a violation.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// The answer to `RegisterJob`, `EndJob` (the broker waits ≤ 5 s for the job's task),
/// `CheckProvisioned` and `RefreshPrefixes`, none of which waits on the network.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// Windows: how long a broker with control calls waiting may send nothing at all before a call that
/// times out is a violation (a broker that takes no request; see the module's note on pipe writes).
/// Three call timeouts: a single stall, which may catch several calls at once, is a timeout and no
/// more, as on Linux.
#[cfg(windows)]
pub const UNANSWERED_SILENCE: Duration = Duration::from_secs(3 * CALL_TIMEOUT.as_secs());

/// Windows: the broker's silence while control calls time out (see the module's note).
#[cfg(windows)]
#[derive(Debug, Default)]
struct Silence {
    /// When it last sent a frame (any: an answer, late or not, a charge, a fetch's).
    last_frame: Option<tokio::time::Instant>,
    /// The send time of the first call of the current run of timeouts.
    since: Option<tokio::time::Instant>,
    /// When the last call of that run timed out.
    last_timeout: Option<tokio::time::Instant>,
}

#[cfg(windows)]
impl Silence {
    fn heard(&mut self, now: tokio::time::Instant) {
        self.last_frame = Some(now);
        self.since = None;
    }

    /// A control call sent at `sent` timed out at `now`: how long the broker has been silent while
    /// calls waited, or `None` when it sent something after that call went out.
    fn timed_out(
        &mut self,
        sent: tokio::time::Instant,
        now: tokio::time::Instant,
    ) -> Option<Duration> {
        if self.last_frame.is_some_and(|f| f >= sent) {
            return None;
        }
        // A call is overdue at its limit, however late its timer fires: the box asleep or this
        // process stalled is not the broker's silence.
        let now = now.min(sent + CALL_TIMEOUT);
        // A call sent after a quiet spell with none waiting starts a new run.
        let run_on = self.last_timeout.is_some_and(|t| sent <= t + CALL_TIMEOUT);
        let since = match self.since.filter(|_| run_on) {
            Some(s) => s.min(sent),
            None => sent,
        };
        self.since = Some(since);
        self.last_timeout = Some(now);
        Some(now.saturating_duration_since(since))
    }
}
/// The answer to `SelfTest` (the miner bounds its whole self-test at 120 s too).
pub const SELF_TEST_TIMEOUT: Duration = Duration::from_secs(120);
/// A fetch's limit beyond the broker's own `artifact_fetch_secs`, which bounds everything the
/// broker does for it (its reads through the connector, whose stall timers are shorter, included):
/// an honest broker has answered by then.
pub const FETCH_SLACK: Duration = Duration::from_secs(30);
/// The longest a fetch may take, whatever the broker's `artifact_fetch_secs`.
pub const FETCH_MAX: Duration = Duration::from_secs(15 * 60);
/// How often a request too long to send is paged at most (each one fails with its own error).
const TOO_LARGE_PAGE_EVERY: Duration = Duration::from_secs(600);

fn fetch_limit(broker: Duration) -> Duration {
    broker.saturating_add(FETCH_SLACK).min(FETCH_MAX)
}

/// Set once the broker broke the control protocol; [`BrokerClient::violated`] waits for it.
#[derive(Debug, Default)]
struct Violation {
    why: OnceLock<String>,
    notify: Notify,
}

impl Violation {
    /// The first reason is kept.
    fn raise(&self, why: String) {
        let _ = self.why.set(why);
        self.notify.notify_waiters();
    }

    fn get(&self) -> Option<&str> {
        self.why.get().map(String::as_str)
    }

    async fn wait(&self) -> String {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            // Registered before the check, so a `raise` in between is not missed.
            notified.as_mut().enable();
            if let Some(why) = self.why.get() {
                return why.clone();
            }
            notified.await;
        }
    }
}

/// A request's entry in `pending`, removed when this is dropped: on every way out of the request,
/// a dropped future included.
struct InFlight<'a> {
    pending: &'a Pending,
    id: u64,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.id);
    }
}

/// A registration: the job's capabilities exactly as in the envelope (fetch `cap` indexes them).
#[derive(Debug, Clone)]
pub struct JobRegistration {
    pub job_key: B256,
    pub caller: Address,
    pub sources: Vec<(B256, Vec<u8>)>,
    pub budget: JobBudget,
    pub held_lock: bool,
}

/// The broker's account of a finished job (`JobStats`; see `ControlResponse::JobStats` for the
/// exact meaning of each flag).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobStats {
    pub fetches: u32,
    pub fetch_bytes: u64,
    /// Some fetch failed (status 2) for an operator-side reason.
    pub operator_failure: bool,
    /// Some fetch failed (status 2) because every endpoint tried lacked what it asked for, as at
    /// least two independent endpoints (or the source's pruning horizon) confirm.
    pub unanswerable: bool,
    /// Some fetch failed (status 2) because the endpoints tried lacked the block or state, but
    /// fewer than two independent ones said so and it is within the pruning horizon (a lagging
    /// node looks the same).
    pub lagging_unconfirmed: bool,
    /// A fetch was being served when the job ended or its socket closed.
    pub fetch_in_flight_at_end: bool,
    /// ...and it was waiting on operator-side capacity or had met an operator-side failure.
    pub in_flight_operator_wait: bool,
    pub denied: u32,
    /// Fetch frames received after a builder-visible budget was spent.
    pub frames_after_exhaustion: u32,
}

#[derive(Debug, Clone)]
pub struct ArtifactRequest {
    pub job_key: B256,
    pub caller: Address,
    pub source: ArtifactSource,
    pub builder_type: u8,
    pub expected_sha256: Option<B256>,
    pub max_bytes: u64,
    pub held_lock: bool,
}

/// The cost of a `hemi-code` read, reported before any chunk is read: `length` bytes and `chunks`
/// chunk reads (`chunks + 1` with the manifest).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactCharge {
    pub length: u64,
    pub chunks: u32,
}

/// A verified artifact: a sealed memfd of exactly `len` bytes. Read it with `pread`/`mmap` only:
/// a cache hit is a duplicate of the broker's cached descriptor, so its file offset is shared with
/// the broker and with every other job served the same artifact, and is never meaningful.
#[cfg(unix)]
#[derive(Debug)]
pub struct FetchedArtifact {
    pub memfd: File,
    pub len: u64,
    pub sha256: B256,
    pub cached: bool,
}

/// A verified artifact (Windows): `len` bytes copied out of the broker's section (mapped
/// read-only, then closed), so nothing the broker does afterwards can change them.
#[cfg(windows)]
#[derive(Debug)]
pub struct FetchedArtifact {
    pub bytes: Vec<u8>,
    pub len: u64,
    pub sha256: B256,
    pub cached: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfTestResult {
    pub ok: bool,
    pub checks: Vec<(SelfTestCheck, bool)>,
}

/// A connected socketpair for one job: `(builder end, broker end)`. Pass the broker end to
/// [`BrokerClient::register_job`] and the builder end to the builder runner.
#[cfg(unix)]
pub fn job_socketpair() -> io::Result<(UnixStream, OwnedFd)> {
    let (a, b) = UnixStream::pair()?;
    Ok((a, OwnedFd::from(b)))
}

/// A connected pipe pair for one job (Windows): `(builder end, broker end)`, both overlapped and
/// byte mode, neither inheritable. Pass the broker end to [`BrokerClient::register_job`] (which
/// duplicates it into the broker) and the builder end to the builder runner (its `PipeChannel`).
#[cfg(windows)]
pub fn job_socketpair() -> io::Result<(OwnedHandle, OwnedHandle)> {
    crate::winpipe::pair()
}

/// The cgroups of the builder runners that hold a job socket to this broker.
///
/// The broker can pass any descriptor it holds over a job socket (`SCM_RIGHTS`), a TCP socket the
/// connector handed it included, and a passed socket lives on in the runner after the broker is
/// killed. So when the broker's connector session ends — a cut-off above all — the miner kills
/// every runner registered here with it, and closes the set: a runner registered afterwards (one
/// spawned with a socket already queued on its job socket) is killed at once.
///
/// Windows: the broker can hand a runner nothing over its job pipe (no handle travels on a pipe,
/// and its AppContainer cannot open the runner's process to duplicate one in), but the set is kept
/// the same way: the host registers a killer per runner ([`RunnerCgroups::add_killer`], e.g. a
/// closure that terminates the runner's job object) instead of a cgroup path.
#[derive(Debug, Default)]
pub struct RunnerCgroups {
    inner: Mutex<RunnerSet>,
}

#[cfg(unix)]
#[derive(Debug, Default)]
struct RunnerSet {
    closed: bool,
    next: u64,
    cgroups: HashMap<u64, std::path::PathBuf>,
}

/// Kills one builder runner (Windows): called at most once, under the set's lock.
#[cfg(windows)]
pub type RunnerKiller = Box<dyn Fn() + Send + Sync>;

#[cfg(windows)]
#[derive(Default)]
struct RunnerSet {
    closed: bool,
    next: u64,
    cgroups: HashMap<u64, RunnerKiller>,
}

#[cfg(windows)]
impl std::fmt::Debug for RunnerSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunnerSet")
            .field("closed", &self.closed)
            .field("runners", &self.cgroups.len())
            .finish()
    }
}

#[cfg(unix)]
fn kill_cgroup(path: &std::path::Path) -> io::Result<()> {
    std::fs::write(path.join("cgroup.kill"), "1")
}

#[cfg(windows)]
impl RunnerCgroups {
    /// Registers the killer of a runner that holds a job pipe of this broker. `None` if the set is
    /// closed: the runner was killed instead (`kill` called before this returns).
    pub fn add_killer(&self, kill: impl Fn() + Send + Sync + 'static) -> Option<u64> {
        let mut set = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if set.closed {
            drop(set);
            kill();
            return None;
        }
        set.next += 1;
        let id = set.next;
        set.cgroups.insert(id, Box::new(kill));
        Some(id)
    }

    /// Closes the set and kills every registered runner; returns how many were registered.
    pub fn close_and_kill(&self) -> usize {
        let mut set = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        set.closed = true;
        let killers: Vec<_> = set.cgroups.drain().map(|(_, k)| k).collect();
        // Killed under the lock: a registration waits, then finds the set closed.
        for kill in &killers {
            kill();
        }
        killers.len()
    }
}

impl RunnerCgroups {
    /// Registers the cgroup at `path`, which a runner holding a job socket of this broker is
    /// already in. `None` if the set is closed: the cgroup was killed instead.
    #[cfg(unix)]
    pub fn add(&self, path: &std::path::Path) -> Option<u64> {
        let mut set = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if set.closed {
            drop(set);
            if let Err(e) = kill_cgroup(path) {
                tracing::error!(cgroup = %path.display(), error = %e, "killing a builder runner registered after its broker's end");
            }
            return None;
        }
        set.next += 1;
        let id = set.next;
        set.cgroups.insert(id, path.to_path_buf());
        Some(id)
    }

    /// Forgets a runner that is done.
    pub fn remove(&self, id: u64) {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .cgroups
            .remove(&id);
    }

    /// Whether the set is closed (the broker's session ended).
    pub fn closed(&self) -> bool {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).closed
    }

    /// Closes the set and kills every registered cgroup; returns how many were registered.
    #[cfg(unix)]
    pub fn close_and_kill(&self) -> usize {
        let mut set = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        set.closed = true;
        let cgroups: Vec<_> = set.cgroups.drain().map(|(_, p)| p).collect();
        // Killed under the lock: a registration waits, then finds the set closed.
        for path in &cgroups {
            if let Err(e) = kill_cgroup(path) {
                // A runner that finished and removed its cgroup in the meantime.
                tracing::debug!(cgroup = %path.display(), error = %e, "killing a builder runner with its broker");
            }
        }
        cgroups.len()
    }
}

pub struct BrokerClient {
    sock: Arc<Sock>,
    /// Windows: the broker process, for handles into and out of it.
    #[cfg(windows)]
    peer: BrokerPeer,
    write: tokio::sync::Mutex<()>,
    /// Every id below it was issued (the reader tells a request that ended from one never made).
    next_id: Arc<AtomicU64>,
    pending: Pending,
    reader: tokio::task::JoinHandle<()>,
    runners: Arc<RunnerCgroups>,
    violation: Arc<Violation>,
    fetch_limit: Duration,
    /// Held over all the frames of one `RefreshPrefixes`, so two refreshes never interleave parts.
    refresh: tokio::sync::Mutex<()>,
    /// When a request too long to send was last paged.
    too_large_paged: Mutex<Option<std::time::Instant>>,
    /// Windows: what the broker's silence is judged by ([`Silence`]).
    #[cfg(windows)]
    silence: Arc<Mutex<Silence>>,
    /// The broker's control version, once it answered (or 0: it could not read the question).
    version: tokio::sync::OnceCell<u32>,
    /// Told when the broker answers `Error{Malformed}` under id 0: what a broker from before the
    /// version was asked answers it ([`BrokerClient::check_version`]).
    unread_request: Arc<Notify>,
}

impl Drop for BrokerClient {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl BrokerClient {
    /// Wraps the miner's end of the control socketpair. Needs a tokio runtime.
    #[cfg(unix)]
    pub fn new(sock: UnixStream) -> io::Result<Self> {
        sock.set_nonblocking(true)?;
        let sock = Arc::new(tokio::net::UnixStream::from_std(sock)?);
        let pending: Pending = Arc::default();
        let next_id = Arc::new(AtomicU64::new(1));
        let violation = Arc::new(Violation::default());
        let unread_request = Arc::new(Notify::new());
        let reader = tokio::spawn(read_loop(
            sock.clone(),
            pending.clone(),
            next_id.clone(),
            violation.clone(),
            unread_request.clone(),
        ));
        Ok(Self {
            sock,
            write: tokio::sync::Mutex::new(()),
            next_id,
            pending,
            reader,
            runners: Arc::default(),
            violation,
            fetch_limit: fetch_limit(crate::config::TimeoutConfig::default().artifact_fetch()),
            refresh: tokio::sync::Mutex::new(()),
            too_large_paged: Mutex::new(None),
            version: tokio::sync::OnceCell::new(),
            unread_request,
        })
    }

    /// Wraps the miner's end of the control pipe (the first end of [`crate::winpipe::pair`]; the
    /// broker inherited the other) for the broker process `peer`. Needs a tokio runtime.
    #[cfg(windows)]
    pub fn new(sock: OwnedHandle, peer: BrokerPeer) -> io::Result<Self> {
        let sock = Arc::new(crate::winpipe::Pipe::from_handle(sock)?);
        let pending: Pending = Arc::default();
        let next_id = Arc::new(AtomicU64::new(1));
        let violation = Arc::new(Violation::default());
        let silence: Arc<Mutex<Silence>> = Arc::default();
        let unread_request = Arc::new(Notify::new());
        let reader = tokio::spawn(read_loop(
            sock.clone(),
            pending.clone(),
            next_id.clone(),
            violation.clone(),
            unread_request.clone(),
            peer.clone(),
            silence.clone(),
        ));
        Ok(Self {
            sock,
            peer,
            write: tokio::sync::Mutex::new(()),
            next_id,
            pending,
            reader,
            runners: Arc::default(),
            violation,
            fetch_limit: fetch_limit(crate::config::TimeoutConfig::default().artifact_fetch()),
            refresh: tokio::sync::Mutex::new(()),
            too_large_paged: Mutex::new(None),
            silence,
            version: tokio::sync::OnceCell::new(),
            unread_request,
        })
    }

    /// Bounds each `FetchArtifact` by the broker's own `artifact_fetch_secs` (`broker`, from the
    /// broker's config as the miner reads it) plus [`FETCH_SLACK`], at most [`FETCH_MAX`]. Without
    /// it the default `artifact_fetch_secs` is assumed.
    pub fn with_artifact_fetch_timeout(mut self, broker: Duration) -> Self {
        self.fetch_limit = fetch_limit(broker);
        self
    }

    /// Resolves, with the reason, once the broker has broken the control protocol (see the module
    /// doc). Holds no reference to the client.
    pub fn violated(&self) -> impl Future<Output = String> + Send + 'static {
        let v = self.violation.clone();
        async move { v.wait().await }
    }

    /// Why the broker broke the control protocol, if it did.
    pub fn violation(&self) -> Option<String> {
        self.violation.get().map(str::to_string)
    }

    /// The error for a request whose answer channel closed: the reader stopped.
    fn ended(&self) -> ClientError {
        if self.violation.get().is_some() {
            ClientError::Violation
        } else {
            ClientError::Closed
        }
    }

    /// The builder runners holding a job socket of this broker ([`RunnerCgroups`]).
    pub fn runners(&self) -> &Arc<RunnerCgroups> {
        &self.runners
    }

    /// Writes one request frame within [`SEND_TIMEOUT`]; a broker that does not take it in time
    /// has broken the protocol. A frame the broker would not read ([`MAX_CONTROL_BYTES`]) is not
    /// written at all (see the module doc).
    async fn send(&self, id: u64, body: ControlRequest, fd: Attach<'_>) -> Result<(), ClientError> {
        let payload = encode_control(&ControlMessage { id, body });
        if payload.len() > MAX_CONTROL_BYTES as usize {
            return Err(self.too_large(payload.len()));
        }
        let sent = tokio::time::timeout(SEND_TIMEOUT, async {
            let _g = self.write.lock().await;
            send_with_fd_async(&self.sock, KIND_CONTROL, &payload, fd).await
        })
        .await;
        match sent {
            Ok(r) => Ok(r?),
            Err(_) => {
                self.violation
                    .raise(format!("it took no request for {SEND_TIMEOUT:?}"));
                Err(ClientError::Violation)
            }
        }
    }

    /// The error for a request of `len` encoded bytes, which is not sent; paged at most every
    /// [`TOO_LARGE_PAGE_EVERY`].
    fn too_large(&self, len: usize) -> ClientError {
        let mut paged = self
            .too_large_paged
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if paged.is_none_or(|t| t.elapsed() >= TOO_LARGE_PAGE_EVERY) {
            *paged = Some(std::time::Instant::now());
            tracing::error!(
                "PAGE: WITNESS-BROKER-REQUEST a {len}-byte request to the witness broker was not sent: the \
                 broker reads at most {MAX_CONTROL_BYTES} bytes and would have ended on it. The work that \
                 needed it fails as this host's own (no caller is blamed) and the broker keeps serving. \
                 No request should be this long: please report it with this line"
            );
        }
        ClientError::TooLarge(format!(
            "a {len}-byte control frame, over the {MAX_CONTROL_BYTES} bytes the broker reads"
        ))
    }

    /// The broker's control version, asked once, before anything else is sent to it: every request
    /// waits for it, and the broker process serves the broker's connector only once it has passed
    /// (`zkminer-witness-host`). [`ClientError::Version`] unless it is this build's, with what to
    /// install. A broker of this build answers the question with its version. One from before the
    /// question cannot read it and answers `Error{Malformed}` under id 0; that, or any other answer
    /// under the question's id, is version 0. A channel that ends or a broker that does not answer
    /// in time is not taken for a version: the next request asks again.
    pub async fn check_version(&self) -> Result<(), ClientError> {
        let version = self
            .version
            .get_or_try_init(|| async {
                let asked = self.call_raw(ControlRequest::Version, None, CALL_TIMEOUT);
                tokio::select! {
                    answer = asked => match answer {
                        Ok((ControlResponse::Version { control_version }, None)) => {
                            Ok(control_version)
                        }
                        Ok(_) | Err(ClientError::Refused(_)) => Ok(0),
                        Err(e) => Err(e),
                    },
                    () = self.unread_request.notified() => Ok(0),
                }
            })
            .await?;
        if *version == zkminer_witness::ipc::CONTROL_VERSION {
            Ok(())
        } else {
            Err(ClientError::Version { broker: *version })
        }
    }

    /// Tests whose fake broker answers no `Version`: its version taken as this build's.
    #[cfg(test)]
    fn assume_own_version(self) -> Self {
        let _ = self.version.set(zkminer_witness::ipc::CONTROL_VERSION);
        self
    }

    /// [`Self::start_raw`], once the broker's version has passed ([`Self::check_version`]).
    async fn start(
        &self,
        body: ControlRequest,
        fd: Attach<'_>,
    ) -> Result<(InFlight<'_>, mpsc::Receiver<Answer>), ClientError> {
        self.check_version().await?;
        self.start_raw(body, fd).await
    }

    /// Sends a request and returns its entry in `pending` and the channel its answers arrive on.
    async fn start_raw(
        &self,
        body: ControlRequest,
        fd: Attach<'_>,
    ) -> Result<(InFlight<'_>, mpsc::Receiver<Answer>), ClientError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(ANSWER_QUEUE);
        self.pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(id, tx);
        let req = InFlight {
            pending: &self.pending,
            id,
        };
        // Nothing would read the answer (checked after the insert: the reader clears `pending`
        // before it finishes).
        // A violation is raised before the reader clears `pending`, under the same lock this insert
        // took: an insert after the clear sees it, though the reader may not count as finished yet.
        if self.violation.get().is_some() || self.reader.is_finished() {
            return Err(self.ended());
        }
        self.send(id, body, fd).await?;
        Ok((req, rx))
    }

    /// [`Self::call_raw`], once the broker's version has passed ([`Self::check_version`]).
    async fn call(
        &self,
        body: ControlRequest,
        fd: Attach<'_>,
        limit: Duration,
    ) -> Result<Answer, ClientError> {
        self.check_version().await?;
        self.call_raw(body, fd, limit).await
    }

    /// One request and its one answer, within `limit` (then [`ClientError::Timeout`]).
    async fn call_raw(
        &self,
        body: ControlRequest,
        fd: Attach<'_>,
        limit: Duration,
    ) -> Result<Answer, ClientError> {
        #[cfg(windows)]
        let sent = tokio::time::Instant::now();
        let (_req, mut rx) = self.start_raw(body, fd).await?;
        let answer = tokio::time::timeout(limit, rx.recv()).await;
        #[cfg(windows)]
        if answer.is_err() && limit == CALL_TIMEOUT {
            let silent_for = self
                .silence
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .timed_out(sent, tokio::time::Instant::now());
            if let Some(d) = silent_for.filter(|d| *d >= UNANSWERED_SILENCE) {
                self.violation.raise(format!(
                    "it sent nothing for {}s while requests waited",
                    d.as_secs()
                ));
                return Err(ClientError::Violation);
            }
        }
        match answer {
            Err(_) => Err(ClientError::Timeout),
            Ok(None) => Err(self.ended()),
            Ok(Some((ControlResponse::Error { code }, _))) => Err(ClientError::Refused(code)),
            Ok(Some(a)) => Ok(a),
        }
    }

    /// `RegisterJob`, handing the broker its end of the job's socketpair.
    ///
    /// Windows: `broker_end` (from [`job_socketpair`]) is duplicated into the broker, which owns
    /// the duplicate from then on; the miner's copy is closed when this returns.
    #[cfg(windows)]
    pub async fn register_job(
        &self,
        reg: JobRegistration,
        broker_end: OwnedHandle,
    ) -> Result<(), ClientError> {
        let value = duplicate_into(&self.peer, broker_end.as_handle())?;
        drop(broker_end);
        let body = ControlRequest::RegisterJob {
            job_key: reg.job_key,
            caller: reg.caller,
            sources: reg.sources,
            budget: reg.budget,
            held_lock: reg.held_lock,
        };
        match self.call(body, Some(value), CALL_TIMEOUT).await? {
            (ControlResponse::Registered { job_key }, None) if job_key == reg.job_key => Ok(()),
            _ => Err(ClientError::Protocol),
        }
    }

    /// `RegisterJob`, handing the broker its end of the job's socketpair.
    #[cfg(unix)]
    pub async fn register_job(
        &self,
        reg: JobRegistration,
        broker_end: OwnedFd,
    ) -> Result<(), ClientError> {
        let body = ControlRequest::RegisterJob {
            job_key: reg.job_key,
            caller: reg.caller,
            sources: reg.sources,
            budget: reg.budget,
            held_lock: reg.held_lock,
        };
        match self
            .call(body, Some(broker_end.as_fd()), CALL_TIMEOUT)
            .await?
        {
            (ControlResponse::Registered { job_key }, None) if job_key == reg.job_key => Ok(()),
            _ => Err(ClientError::Protocol),
        }
    }

    /// `EndJob`: stops the broker serving the job and returns its account.
    pub async fn end_job(&self, job_key: B256) -> Result<JobStats, ClientError> {
        match self
            .call(ControlRequest::EndJob { job_key }, None, CALL_TIMEOUT)
            .await?
        {
            (
                ControlResponse::JobStats {
                    job_key: k,
                    fetches,
                    fetch_bytes,
                    operator_failure,
                    unanswerable,
                    lagging_unconfirmed,
                    fetch_in_flight_at_end,
                    in_flight_operator_wait,
                    denied,
                    frames_after_exhaustion,
                },
                None,
            ) if k == job_key => Ok(JobStats {
                fetches,
                fetch_bytes,
                operator_failure,
                unanswerable,
                lagging_unconfirmed,
                fetch_in_flight_at_end,
                in_flight_operator_wait,
                denied,
                frames_after_exhaustion,
            }),
            _ => Err(ClientError::Protocol),
        }
    }

    /// `FetchArtifact`. For a `hemi-code` read that is not cached, `charge` is called with its cost
    /// before any chunk is read, once at most (a second charge is a violation); `false` ends the
    /// fetch with `ArtifactFailure::Budget`. The memfd's seals and size are checked before it is
    /// returned. The broker must answer within the fetch limit
    /// ([`Self::with_artifact_fetch_timeout`], not counting the time `charge` takes), else
    /// [`ClientError::Timeout`].
    pub async fn fetch_artifact<F, Fut>(
        &self,
        req: ArtifactRequest,
        mut charge: F,
    ) -> Result<Result<FetchedArtifact, ArtifactFailure>, ClientError>
    where
        F: FnMut(ArtifactCharge) -> Fut,
        Fut: Future<Output = bool>,
    {
        #[cfg(windows)]
        let max_bytes = req.max_bytes;
        let body = ControlRequest::FetchArtifact {
            job_key: req.job_key,
            caller: req.caller,
            source: req.source,
            builder_type: req.builder_type,
            expected_sha256: req.expected_sha256,
            max_bytes: req.max_bytes,
            held_lock: req.held_lock,
        };
        let (req, mut rx) = self.start(body, None).await?;
        // One bound for every wait on the broker (an honest one sends nothing between its charge
        // and its answer while it reads every chunk, so an idle bound is the fetch's bound).
        let mut deadline = tokio::time::Instant::now() + self.fetch_limit;
        let mut charged = false;
        loop {
            let answer = match tokio::time::timeout_at(deadline, rx.recv()).await {
                Err(_) => return Err(ClientError::Timeout),
                Ok(None) => return Err(self.ended()),
                Ok(Some(a)) => a,
            };
            match answer {
                (ControlResponse::ArtifactCharge { length, chunks }, None) if !charged => {
                    charged = true;
                    let asked = tokio::time::Instant::now();
                    let proceed = charge(ArtifactCharge { length, chunks }).await;
                    deadline += asked.elapsed();
                    self.send(req.id, ControlRequest::ChargeDecision { proceed }, None)
                        .await?;
                }
                // The broker charges a fetch once, before its first chunk read (and reads nothing
                // after a refusal): another charge would be admitted twice, or answered forever.
                (ControlResponse::ArtifactCharge { .. }, None) => {
                    self.violation
                        .raise("a second ArtifactCharge for one fetch".into());
                    return Err(ClientError::Protocol);
                }
                #[cfg(unix)]
                (
                    ControlResponse::Artifact {
                        len,
                        sha256,
                        cached,
                    },
                    Some(fd),
                ) => {
                    if let Err(e) = check_sealed(fd.as_fd(), len) {
                        return Err(ClientError::BadMemfd(e));
                    }
                    return Ok(Ok(FetchedArtifact {
                        memfd: File::from(fd),
                        len,
                        sha256,
                        cached,
                    }));
                }
                // The section is pulled out of the broker read-only and copied: the copy is the
                // artifact. A section shorter than `len` (or no section) fails the pull.
                #[cfg(windows)]
                (
                    ControlResponse::Artifact {
                        len,
                        sha256,
                        cached,
                    },
                    Some(h),
                ) => {
                    // The copy is made before the pipeline checks the length: a broker announcing more
                    // than the request allows would have the miner allocate it first.
                    if len > max_bytes {
                        self.violation.raise(format!(
                            "an artifact of {len} bytes, over the {max_bytes} asked for"
                        ));
                        return Err(ClientError::Violation);
                    }
                    let bytes =
                        match tokio::task::spawn_blocking(move || pull_artifact(h, len)).await {
                            Ok(Ok(b)) => b,
                            // A handle that is not a committed pagefile section: no honest broker sends one.
                            Ok(Err(e)) if e.kind() == io::ErrorKind::InvalidData => {
                                self.violation
                                    .raise(format!("an artifact handle refused ({e})"));
                                return Err(ClientError::Violation);
                            }
                            Ok(Err(e)) => return Err(ClientError::BadMemfd(e)),
                            Err(e) => {
                                return Err(ClientError::BadMemfd(io::Error::other(e.to_string())))
                            }
                        };
                    return Ok(Ok(FetchedArtifact {
                        bytes,
                        len,
                        sha256,
                        cached,
                    }));
                }
                (ControlResponse::ArtifactFailed { failure }, None) => return Ok(Err(failure)),
                (ControlResponse::Error { code }, _) => return Err(ClientError::Refused(code)),
                _ => return Err(ClientError::Protocol),
            }
        }
    }

    /// `CheckProvisioned`: one answer per `(class, config)`, in order.
    pub async fn check_provisioned(
        &self,
        sources: Vec<(B256, Vec<u8>)>,
    ) -> Result<Vec<bool>, ClientError> {
        let n = sources.len();
        match self
            .call(
                ControlRequest::CheckProvisioned { sources },
                None,
                CALL_TIMEOUT,
            )
            .await?
        {
            (ControlResponse::Provisioned { ok }, None) if ok.len() == n => Ok(ok),
            _ => Err(ClientError::Protocol),
        }
    }

    /// The broker's self-test, from a broker of this miner's build: one that reports another
    /// control version (or none) is an error ([`ClientError::Version`]), whatever its checks say.
    pub async fn self_test(&self) -> Result<SelfTestResult, ClientError> {
        match self
            .call(ControlRequest::SelfTest, None, SELF_TEST_TIMEOUT)
            .await?
        {
            (response, None) => self_test_answer(response),
            _ => Err(ClientError::Protocol),
        }
    }

    /// `RefreshPrefixes` (see [`crate::hostinfo::refresh_message`]): returns the prefix count.
    ///
    /// A list too long for one frame is sent in parts ([`crate::hostinfo::refresh_parts`]), which
    /// the broker applies as one list when the last is in; if a part fails, the broker's view is
    /// unchanged and the next refresh starts over. A list above
    /// [`zkminer_witness::ipc::MAX_REFRESH_ENTRIES`] is not sent: [`ClientError::TooLarge`].
    pub async fn refresh_prefixes(
        &self,
        prefixes: Vec<IpPrefix>,
        own_addresses: Vec<IpAddr>,
    ) -> Result<u32, ClientError> {
        let parts = crate::hostinfo::refresh_parts(prefixes, own_addresses)
            .map_err(|e| ClientError::TooLarge(e.to_string()))?;
        let _one_at_a_time = self.refresh.lock().await;
        let mut count = 0;
        for part in parts {
            match self.call(part, None, CALL_TIMEOUT).await? {
                (ControlResponse::PrefixesRefreshed { count: c }, None) => count = c,
                _ => return Err(ClientError::Protocol),
            }
        }
        Ok(count)
    }
}

#[cfg(windows)]
struct OwnedFrame {
    kind: u8,
    payload: Vec<u8>,
    fd: Option<RemoteHandle>,
}

/// Hands each answer to its request. Stops at end-of-file or at a violation (found here or by a
/// request); every waiter then sees its channel close.
async fn read_loop(
    sock: Arc<Sock>,
    pending: Pending,
    next_id: Arc<AtomicU64>,
    violation: Arc<Violation>,
    unread_request: Arc<Notify>,
    #[cfg(windows)] peer: BrokerPeer,
    #[cfg(windows)] silence: Arc<Mutex<Silence>>,
) {
    let mut undecodable = 0u32;
    let why = loop {
        let read = tokio::select! {
            r = recv_with_fd_async(&sock, MAX_CONTROL_BYTES) => r,
            // Found by a request (a second charge, a request not taken).
            _ = violation.wait() => break None,
        };
        // A received fd is owned by the frame: closed with it unless handed on.
        let frame = match read {
            Ok(Some(f)) => f,
            // A frame the reader gave up on: more descriptors on one message than a frame may
            // carry, or a frame begun and not finished in its time (`crate::frame_fds`). What it
            // brought is closed, the stream is out of frame, and it is the broker's doing: not a
            // channel that closed.
            Err(FrameError::Io(e)) if crate::frame_fds::refusal(&e).is_some() => {
                break Some(e.to_string())
            }
            Ok(None) | Err(FrameError::Io(_)) => break None,
            Err(e) => break Some(format!("a malformed frame ({e})")),
        };
        // Any frame (a late answer, a charge, a fetch's) shows the broker is taking requests.
        #[cfg(windows)]
        silence
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .heard(tokio::time::Instant::now());
        // Windows: the value names a handle in the broker, owned (closed there) from here on.
        #[cfg(windows)]
        let frame = OwnedFrame {
            kind: frame.kind,
            payload: frame.payload,
            fd: frame.fd.map(|v| RemoteHandle::new(peer.clone(), v)),
        };
        let msg = match frame.kind {
            KIND_CONTROL => decode_control::<ControlMessage<ControlResponse>>(&frame.payload).ok(),
            _ => None,
        };
        let Some(msg) = msg else {
            if frame.fd.is_some() {
                break Some("a file descriptor on a frame that does not decode".into());
            }
            undecodable += 1;
            if undecodable > MAX_UNDECODABLE {
                break Some(format!(
                    "more than {MAX_UNDECODABLE} frames that do not decode"
                ));
            }
            continue;
        };
        // Only an artifact comes with a descriptor.
        if frame.fd.is_some() && !matches!(msg.body, ControlResponse::Artifact { .. }) {
            break Some("a file descriptor on an answer other than Artifact".into());
        }
        let tx = pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&msg.id)
            .cloned();
        let Some(tx) = tx else {
            // A request that ended (answered, timed out or dropped) may still get an honest
            // broker's answer, its memfd included (closed here at once). An id never issued is the
            // broker's invention.
            if frame.fd.is_some() && (msg.id == 0 || msg.id >= next_id.load(Ordering::Relaxed)) {
                break Some("a file descriptor for a request never made".into());
            }
            // What a broker answers a request it cannot read (a broker from before `Version`).
            if msg.id == 0
                && matches!(
                    msg.body,
                    ControlResponse::Error {
                        code: ControlErrorCode::Malformed
                    }
                )
            {
                unread_request.notify_one();
            }
            continue;
        };
        match tx.try_send((msg.body, frame.fd)) {
            Ok(()) => {}
            // The waiter is gone: the answer, and its fd, are dropped.
            Err(TrySendError::Closed(_)) => {}
            Err(TrySendError::Full(_)) => {
                break Some(format!(
                    "more than {ANSWER_QUEUE} answers queued for one request"
                ))
            }
        }
    };
    if let Some(why) = why {
        violation.raise(why);
    }
    // Closed or cut off: every waiter sees its channel close.
    pending.lock().unwrap_or_else(|p| p.into_inner()).clear();
}

#[cfg(test)]
mod version_tests {
    use super::*;
    use zkminer_witness::ipc::{decode_control, CONTROL_VERSION};

    /// A broker of this build passes with its checks; one from before the version was reported
    /// (its answer as it was written then), or of any other version, is refused whatever its
    /// checks say, in words that name the binary to replace.
    #[test]
    fn a_broker_of_another_build_fails_its_self_test() {
        let answer = |control_version| ControlResponse::SelfTest {
            ok: true,
            checks: vec![(SelfTestCheck::SeccompActive, true)],
            control_version,
        };
        let r = self_test_answer(answer(CONTROL_VERSION)).unwrap();
        assert!(r.ok && r.checks.len() == 1);
        let old: ControlResponse =
            decode_control(br#"{"type":"self_test","ok":true,"checks":[["seccomp_active",true]]}"#)
                .unwrap();
        for (response, version) in [
            (old, 0),
            (answer(0), 0),
            (answer(CONTROL_VERSION + 1), CONTROL_VERSION + 1),
        ] {
            let e = self_test_answer(response).unwrap_err();
            assert!(
                matches!(e, ClientError::Version { broker } if broker == version),
                "{e:?}"
            );
            let text = e.to_string();
            for part in [
                format!("version {version}, the miner's {CONTROL_VERSION}"),
                "zkminer-witness-broker that came with this zkminer".to_string(),
                "[broker] binary".to_string(),
                "restart the miner".to_string(),
            ] {
                assert!(text.contains(&part), "{part}: {text}");
            }
            assert!(!text.contains("  "), "{text}");
        }
        // Any other answer is the protocol error it was.
        assert!(matches!(
            self_test_answer(ControlResponse::Provisioned { ok: Vec::new() }),
            Err(ClientError::Protocol)
        ));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::io::{Read, Write};
    use std::sync::atomic::AtomicU32;

    use super::*;

    /// A client and the broker's end of its control socket (a fake broker drives it).
    fn pair() -> (BrokerClient, Arc<tokio::net::UnixStream>) {
        let (miner, broker) = UnixStream::pair().unwrap();
        broker.set_nonblocking(true).unwrap();
        (
            BrokerClient::new(miner).unwrap().assume_own_version(),
            Arc::new(tokio::net::UnixStream::from_std(broker).unwrap()),
        )
    }

    async fn request(
        broker: &tokio::net::UnixStream,
    ) -> (ControlMessage<ControlRequest>, Option<OwnedFd>) {
        let f = recv_with_fd_async(broker, MAX_CONTROL_BYTES)
            .await
            .unwrap()
            .unwrap();
        (decode_control(&f.payload).unwrap(), f.fd)
    }

    async fn answer(
        broker: &tokio::net::UnixStream,
        id: u64,
        body: ControlResponse,
        fd: Option<std::os::fd::BorrowedFd<'_>>,
    ) -> io::Result<()> {
        send_with_fd_async(
            broker,
            KIND_CONTROL,
            &encode_control(&ControlMessage { id, body }),
            fd,
        )
        .await
    }

    fn fetch_request() -> ArtifactRequest {
        ArtifactRequest {
            job_key: B256::ZERO,
            caller: Address::ZERO,
            source: ArtifactSource::Mirror {
                builder_type: 1,
                builder_id: B256::ZERO,
            },
            builder_type: 1,
            expected_sha256: None,
            max_bytes: 1 << 20,
            held_lock: false,
        }
    }

    fn pending_len(c: &BrokerClient) -> usize {
        c.pending.lock().unwrap().len()
    }

    /// A descriptor to pass, and a probe that reads end-of-file once every copy of it is closed.
    fn passed_fd() -> (UnixStream, OwnedFd) {
        let (probe, passed) = UnixStream::pair().unwrap();
        probe.set_nonblocking(true).unwrap();
        (probe, OwnedFd::from(passed))
    }

    /// Whether every copy of the probe's peer is closed (the miner kept none).
    async fn all_copies_closed(mut probe: &UnixStream) -> bool {
        for _ in 0..500 {
            match probe.read(&mut [0u8; 1]) {
                Ok(0) => return true,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(Duration::from_millis(10)).await
                }
                _ => return false,
            }
        }
        false
    }

    async fn violated_soon(c: &BrokerClient) -> String {
        tokio::time::timeout(Duration::from_secs(5), c.violated())
            .await
            .expect("a violation")
    }

    /// A client whose broker's version is still to be asked.
    fn unchecked_pair() -> (BrokerClient, Arc<tokio::net::UnixStream>) {
        let (miner, broker) = UnixStream::pair().unwrap();
        broker.set_nonblocking(true).unwrap();
        (
            BrokerClient::new(miner).unwrap(),
            Arc::new(tokio::net::UnixStream::from_std(broker).unwrap()),
        )
    }

    /// The version is asked first: a broker of another version is asked nothing else, and its
    /// self-test fails with what to install, not with what its connector or checks would say.
    #[tokio::test]
    async fn a_broker_of_another_version_is_asked_nothing_else() {
        let (client, broker) = unchecked_pair();
        let other = zkminer_witness::ipc::CONTROL_VERSION + 1;
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                let (msg, _) = request(&broker).await;
                assert_eq!(msg.body, ControlRequest::Version);
                let v = ControlResponse::Version {
                    control_version: other,
                };
                answer(&broker, msg.id, v, None).await.unwrap();
                let more = tokio::time::timeout(
                    Duration::from_millis(500),
                    recv_with_fd_async(&broker, MAX_CONTROL_BYTES),
                )
                .await;
                assert!(more.is_err(), "asked more: {more:?}");
            }
        });
        let e = client.self_test().await.unwrap_err();
        assert!(
            matches!(e, ClientError::Version { broker } if broker == other),
            "{e:?}"
        );
        assert!(e.to_string().contains("not from this miner's build"), "{e}");
        fake.await.unwrap();
    }

    /// A broker from before the version was asked cannot read the question and answers it
    /// `Malformed` under id 0; one that answers it under its id with anything but a version is not
    /// of this build either. Each is version 0, at once, and is asked nothing else.
    #[tokio::test]
    async fn a_broker_that_does_not_answer_its_version_is_version_0() {
        for under_its_id in [false, true] {
            let (client, broker) = unchecked_pair();
            let fake = tokio::spawn({
                let broker = broker.clone();
                async move {
                    let (msg, _) = request(&broker).await;
                    let id = if under_its_id { msg.id } else { 0 };
                    let e = ControlResponse::Error {
                        code: ControlErrorCode::Malformed,
                    };
                    answer(&broker, id, e, None).await.unwrap();
                    let more = tokio::time::timeout(
                        Duration::from_millis(500),
                        recv_with_fd_async(&broker, MAX_CONTROL_BYTES),
                    )
                    .await;
                    assert!(more.is_err(), "asked more: {more:?}");
                }
            });
            let r = tokio::time::timeout(Duration::from_secs(5), client.check_version())
                .await
                .expect("at once, not at the call's timeout");
            assert!(
                matches!(r, Err(ClientError::Version { broker: 0 })),
                "{r:?}"
            );
            let r = client.check_provisioned(Vec::new()).await;
            assert!(
                matches!(r, Err(ClientError::Version { broker: 0 })),
                "{r:?}"
            );
            fake.await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_flood_of_charges_is_a_violation() {
        let (client, broker) = pair();
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                let (msg, _) = request(&broker).await;
                for _ in 0..1000 {
                    let charge = ControlResponse::ArtifactCharge {
                        length: 1,
                        chunks: 1,
                    };
                    if answer(&broker, msg.id, charge, None).await.is_err() {
                        break;
                    }
                }
            }
        });
        let charges = AtomicU32::new(0);
        let r = tokio::time::timeout(
            Duration::from_secs(5),
            client.fetch_artifact(fetch_request(), |_| {
                charges.fetch_add(1, Ordering::SeqCst);
                async { true }
            }),
        )
        .await
        .expect("the fetch ends");
        assert!(
            matches!(r, Err(ClientError::Protocol | ClientError::Violation)),
            "{r:?}"
        );
        assert!(charges.load(Ordering::SeqCst) <= 1);
        violated_soon(&client).await;
        assert_eq!(pending_len(&client), 0);
        fake.abort();
    }

    #[tokio::test]
    async fn a_second_charge_is_a_protocol_error_and_a_violation() {
        let (client, broker) = pair();
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                let (msg, _) = request(&broker).await;
                answer(
                    &broker,
                    msg.id,
                    ControlResponse::ArtifactCharge {
                        length: 1,
                        chunks: 1,
                    },
                    None,
                )
                .await
                .unwrap();
                let (decision, _) = request(&broker).await;
                assert_eq!(
                    (decision.id, decision.body),
                    (msg.id, ControlRequest::ChargeDecision { proceed: false })
                );
                // After a refusal, and a second one at that.
                answer(
                    &broker,
                    msg.id,
                    ControlResponse::ArtifactCharge {
                        length: 2,
                        chunks: 1,
                    },
                    None,
                )
                .await
                .unwrap();
            }
        });
        let charges = AtomicU32::new(0);
        let r = client
            .fetch_artifact(fetch_request(), |_| {
                charges.fetch_add(1, Ordering::SeqCst);
                async { false }
            })
            .await;
        assert!(matches!(r, Err(ClientError::Protocol)), "{r:?}");
        assert_eq!(charges.load(Ordering::SeqCst), 1);
        assert!(violated_soon(&client)
            .await
            .contains("second ArtifactCharge"));
        fake.await.unwrap();
        // The reader stopped: a new request fails at once.
        assert!(matches!(
            client.check_provisioned(Vec::new()).await,
            Err(ClientError::Violation)
        ));
    }

    #[tokio::test]
    async fn descriptors_on_other_answers_are_a_violation_and_none_is_kept() {
        let (client, broker) = pair();
        let (probe, passed) = passed_fd();
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                let (msg, _job_socket) = request(&broker).await;
                for _ in 0..1000 {
                    let registered = ControlResponse::Registered {
                        job_key: B256::ZERO,
                    };
                    if answer(&broker, msg.id, registered, Some(passed.as_fd()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        });
        let reg = JobRegistration {
            job_key: B256::ZERO,
            caller: Address::ZERO,
            sources: Vec::new(),
            budget: JobBudget {
                max_fetches: 1,
                max_fetch_bytes: 1,
                max_request_bytes: 1,
                max_response_bytes: 1,
            },
            held_lock: false,
        };
        let (_builder_end, broker_end) = job_socketpair().unwrap();
        let r = client.register_job(reg, broker_end).await;
        assert!(matches!(r, Err(ClientError::Violation)), "{r:?}");
        assert!(violated_soon(&client).await.contains("other than Artifact"));
        // The fake's copy and the frames still queued (closed with the socket) go too.
        fake.abort();
        let _ = fake.await;
        drop(client);
        drop(broker);
        assert!(
            all_copies_closed(&probe).await,
            "the miner kept a passed descriptor"
        );
    }

    /// A frame begun and never finished used to leave every descriptor attached to its payload
    /// bytes in this process (28 a byte: 36 bytes for a thousand, against a limit of 1,024), with
    /// no end. The first such byte is now a violation, and none of them stays open.
    #[tokio::test]
    async fn descriptors_on_an_unfinished_frame_are_a_violation_at_once_and_none_is_kept() {
        use std::os::fd::AsRawFd;
        let (client, broker) = pair();
        let (probe, passed) = passed_fd();
        // A header announcing the longest payload a control frame may have, one byte of it with
        // 28 descriptors attached, and nothing more.
        let len = (MAX_CONTROL_BYTES - 1).to_be_bytes();
        let header = [KIND_CONTROL, len[0], len[1], len[2], len[3]];
        let raw = broker.as_raw_fd();
        assert_eq!(crate::fdpass::sendmsg_fds(raw, &header, &[]).unwrap(), 5);
        let fds = [passed.as_raw_fd(); 28];
        assert_eq!(crate::fdpass::sendmsg_fds(raw, b"x", &fds).unwrap(), 1);
        drop(passed);
        let why = violated_soon(&client).await;
        assert!(why.contains("malformed frame"), "{why}");
        assert!(
            all_copies_closed(&probe).await,
            "the miner kept a descriptor of a frame it refused"
        );
        // More than its control buffer takes on one message: refused as well, by its own name.
        let (client, broker) = pair();
        let (probe, passed) = passed_fd();
        let raw = broker.as_raw_fd();
        let fds = [passed.as_raw_fd(); 64];
        assert_eq!(crate::fdpass::sendmsg_fds(raw, &header, &fds).unwrap(), 5);
        drop(passed);
        let why = violated_soon(&client).await;
        assert!(why.contains("ancillary data truncated"), "{why}");
        assert!(all_copies_closed(&probe).await);
    }

    /// A frame has `FRAME_TIMEOUT` from its first byte to its last: a broker that begins one (its
    /// one descriptor on the header, as the convention has it) and stops is cut off for it, and
    /// the descriptor is closed.
    #[tokio::test(start_paused = true)]
    async fn a_frame_left_unfinished_is_a_violation_and_its_descriptor_is_closed() {
        use std::os::fd::AsRawFd;
        let (client, broker) = pair();
        let (probe, passed) = passed_fd();
        let header = [KIND_CONTROL, 0, 0, 0, 64];
        let sent = crate::fdpass::sendmsg_fds(broker.as_raw_fd(), &header, &[passed.as_raw_fd()]);
        assert_eq!(sent.unwrap(), 5);
        drop(passed);
        let limit = crate::fdpass::FRAME_TIMEOUT + Duration::from_secs(5);
        let why = tokio::time::timeout(limit, client.violated())
            .await
            .expect("a violation");
        assert!(why.contains("left unfinished"), "{why}");
        assert!(all_copies_closed(&probe).await);
    }

    #[tokio::test]
    async fn a_descriptor_for_a_request_never_made_is_a_violation() {
        let (client, broker) = pair();
        let (probe, passed) = passed_fd();
        let artifact = ControlResponse::Artifact {
            len: 0,
            sha256: B256::ZERO,
            cached: false,
        };
        answer(&broker, 999, artifact, Some(passed.as_fd()))
            .await
            .unwrap();
        drop(passed);
        assert!(violated_soon(&client).await.contains("never made"));
        assert!(all_copies_closed(&probe).await);
    }

    #[tokio::test]
    async fn frames_that_do_not_decode_are_tolerated_up_to_a_bound() {
        let (client, broker) = pair();
        for _ in 0..MAX_UNDECODABLE {
            send_with_fd_async(&broker, KIND_CONTROL, b"not json", None)
                .await
                .unwrap();
        }
        // Still serving: an answer after them arrives. The one frame more waits until that is
        // checked: sent right behind the answer, the client's reader took both before this task
        // looked, and the violation it is meant to cause was already there.
        let (go, wait_for_go) = tokio::sync::oneshot::channel::<()>();
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                let (msg, _) = request(&broker).await;
                answer(
                    &broker,
                    msg.id,
                    ControlResponse::Provisioned { ok: Vec::new() },
                    None,
                )
                .await
                .unwrap();
                wait_for_go.await.unwrap();
                send_with_fd_async(&broker, KIND_CONTROL, b"not json", None)
                    .await
                    .unwrap();
            }
        });
        assert_eq!(
            client.check_provisioned(Vec::new()).await.unwrap(),
            Vec::<bool>::new()
        );
        assert!(client.violation().is_none());
        go.send(()).unwrap();
        fake.await.unwrap();
        assert!(violated_soon(&client).await.contains("do not decode"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_broker_that_takes_no_request_is_a_violation() {
        let (miner, broker) = UnixStream::pair().unwrap();
        // The broker reads nothing: fill the miner's direction of the socket.
        miner.set_nonblocking(true).unwrap();
        let junk = [0u8; 4096];
        loop {
            match (&miner).write(&junk) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("{e}"),
            }
        }
        let client = BrokerClient::new(miner).unwrap().assume_own_version();
        let t0 = tokio::time::Instant::now();
        let r = client
            .fetch_artifact(fetch_request(), |_| async { true })
            .await;
        assert!(matches!(r, Err(ClientError::Violation)), "{r:?}");
        assert!(
            t0.elapsed() >= SEND_TIMEOUT && t0.elapsed() < SEND_TIMEOUT + Duration::from_secs(1),
            "{:?}",
            t0.elapsed()
        );
        assert!(client.violation().unwrap().contains("took no request"));
        assert_eq!(pending_len(&client), 0);
        drop(broker);
    }

    #[tokio::test(start_paused = true)]
    async fn an_unanswered_call_times_out_and_leaves_nothing_pending() {
        let (client, broker) = pair();
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                loop {
                    request(&broker).await;
                }
            }
        });
        let t0 = tokio::time::Instant::now();
        let r = client.check_provisioned(Vec::new()).await;
        assert!(matches!(r, Err(ClientError::Timeout)), "{r:?}");
        assert!(
            t0.elapsed() >= CALL_TIMEOUT && t0.elapsed() < CALL_TIMEOUT + Duration::from_secs(1),
            "{:?}",
            t0.elapsed()
        );
        assert_eq!(pending_len(&client), 0);
        assert!(
            client.violation().is_none(),
            "a slow answer is not a violation"
        );
        // A dropped request leaves nothing pending either.
        let _ = tokio::time::timeout(Duration::from_secs(1), client.check_provisioned(Vec::new()))
            .await;
        assert_eq!(pending_len(&client), 0);
        fake.abort();
    }

    #[tokio::test]
    async fn a_late_artifact_for_an_ended_request_is_closed_without_a_violation() {
        let (client, broker) = pair();
        let (probe, passed) = passed_fd();
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                let (first, _) = request(&broker).await;
                let (second, _) = request(&broker).await;
                // The first request's waiter is gone by now: its answer comes late.
                let artifact = ControlResponse::Artifact {
                    len: 0,
                    sha256: B256::ZERO,
                    cached: false,
                };
                answer(&broker, first.id, artifact, Some(passed.as_fd()))
                    .await
                    .unwrap();
                drop(passed);
                answer(
                    &broker,
                    second.id,
                    ControlResponse::Provisioned { ok: Vec::new() },
                    None,
                )
                .await
                .unwrap();
            }
        });
        let dropped = client.fetch_artifact(fetch_request(), |_| async { true });
        assert!(tokio::time::timeout(Duration::from_millis(50), dropped)
            .await
            .is_err());
        assert_eq!(pending_len(&client), 0);
        // Answered after the late artifact: the reader has handled (and closed) it.
        assert_eq!(
            client.check_provisioned(Vec::new()).await.unwrap(),
            Vec::<bool>::new()
        );
        fake.await.unwrap();
        assert!(client.violation().is_none());
        assert!(all_copies_closed(&probe).await);
    }

    /// A request whose frame would be over the limit ended the broker: its reader refuses the
    /// frame by its header and its channel ends there. It is not written; the channel carries the
    /// next request as if nothing had happened.
    #[tokio::test]
    async fn a_request_too_long_for_a_frame_is_not_sent() {
        let (client, broker) = pair();
        // No envelope names this many sources (8 at most): about 130 KiB of JSON.
        let long: Vec<(B256, Vec<u8>)> = (0..32).map(|_| (B256::ZERO, vec![0xab; 1024])).collect();
        let r = client.check_provisioned(long).await;
        assert!(matches!(r, Err(ClientError::TooLarge(_))), "{r:?}");
        assert!(client.violation().is_none());
        assert_eq!(client.pending.lock().unwrap().len(), 0);
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                // The first frame the broker ever sees is the next request, whole.
                let (msg, _) = request(&broker).await;
                assert_eq!(
                    msg.body,
                    ControlRequest::CheckProvisioned {
                        sources: Vec::new()
                    }
                );
                answer(
                    &broker,
                    msg.id,
                    ControlResponse::Provisioned { ok: Vec::new() },
                    None,
                )
                .await
                .unwrap();
            }
        });
        assert_eq!(
            client.check_provisioned(Vec::new()).await.unwrap(),
            Vec::<bool>::new()
        );
        fake.await.unwrap();
    }

    fn many_prefixes(n: u32) -> Vec<IpPrefix> {
        (0..n)
            .map(|i| IpPrefix {
                addr: IpAddr::V6(std::net::Ipv6Addr::from(
                    (0xfd12_3456_789a_0000_u128 | u128::from(i)) << 64,
                )),
                len: 64,
            })
            .collect()
    }

    /// A refresh too long for one frame goes out in parts, each a frame the broker reads, and
    /// together the list as it was given.
    #[tokio::test]
    async fn a_long_refresh_goes_out_in_parts() {
        let (client, broker) = pair();
        let prefixes = many_prefixes(2_500);
        let own: Vec<IpAddr> = vec!["192.0.2.7".parse().unwrap(), "2001:db8::7".parse().unwrap()];
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                let (mut got, mut got_own, mut frames) = (Vec::new(), Vec::new(), 0u32);
                loop {
                    let (msg, _) = request(&broker).await;
                    let ControlRequest::RefreshPrefixes {
                        prefixes,
                        own_addresses,
                        part,
                        more,
                    } = msg.body
                    else {
                        panic!("{:?}", msg.body);
                    };
                    assert_eq!(part, frames);
                    frames += 1;
                    got.extend(prefixes);
                    got_own.extend(own_addresses);
                    let count = (got.len() + got_own.len()) as u32;
                    answer(
                        &broker,
                        msg.id,
                        ControlResponse::PrefixesRefreshed { count },
                        None,
                    )
                    .await
                    .unwrap();
                    if !more {
                        return (got, got_own, frames);
                    }
                }
            }
        });
        assert_eq!(
            client
                .refresh_prefixes(prefixes.clone(), own.clone())
                .await
                .unwrap(),
            2_502
        );
        assert_eq!(fake.await.unwrap(), (prefixes, own, 3));
        // More than the broker takes: refused here, nothing sent.
        let r = client
            .refresh_prefixes(
                many_prefixes(zkminer_witness::ipc::MAX_REFRESH_ENTRIES as u32 + 1),
                Vec::new(),
            )
            .await;
        assert!(matches!(r, Err(ClientError::TooLarge(_))), "{r:?}");
        assert!(client.violation().is_none());
    }

    /// A part the broker refuses ends the refresh: no later part is sent after it.
    #[tokio::test]
    async fn a_refused_part_ends_the_refresh() {
        let (client, broker) = pair();
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                let (first, _) = request(&broker).await;
                answer(
                    &broker,
                    first.id,
                    ControlResponse::Error {
                        code: ControlErrorCode::Malformed,
                    },
                    None,
                )
                .await
                .unwrap();
                // The next frame is the next request, not the refresh's second part.
                let (next, _) = request(&broker).await;
                assert_eq!(
                    next.body,
                    ControlRequest::CheckProvisioned {
                        sources: Vec::new()
                    }
                );
                answer(
                    &broker,
                    next.id,
                    ControlResponse::Provisioned { ok: Vec::new() },
                    None,
                )
                .await
                .unwrap();
            }
        });
        let r = client
            .refresh_prefixes(many_prefixes(1_500), Vec::new())
            .await;
        assert!(
            matches!(r, Err(ClientError::Refused(ControlErrorCode::Malformed))),
            "{r:?}"
        );
        assert_eq!(
            client.check_provisioned(Vec::new()).await.unwrap(),
            Vec::<bool>::new()
        );
        fake.await.unwrap();
    }

    /// A broker from another build answers its self-test with no control version: the client
    /// fails the self-test with what to do, without counting it against the broker, and takes
    /// the same answer from a broker of its own build.
    #[tokio::test]
    async fn a_self_test_from_another_builds_broker_is_an_error() {
        let (client, broker) = pair();
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                for control_version in [0, zkminer_witness::ipc::CONTROL_VERSION] {
                    let (msg, _) = request(&broker).await;
                    assert_eq!(msg.body, ControlRequest::SelfTest);
                    let body = ControlResponse::SelfTest {
                        ok: true,
                        checks: Vec::new(),
                        control_version,
                    };
                    answer(&broker, msg.id, body, None).await.unwrap();
                }
            }
        });
        let r = client.self_test().await;
        assert!(
            matches!(r, Err(ClientError::Version { broker: 0 })),
            "{r:?}"
        );
        assert!(client.violation().is_none());
        assert!(client.self_test().await.unwrap().ok);
        fake.await.unwrap();
    }
}

/// Windows: the same protocol checks over a pipe, this process standing in for the broker (the
/// handle values it sends are its own, given up as the broker gives them up).
#[cfg(all(test, windows))]
mod tests_windows {
    use std::io::Write;
    use std::os::windows::io::{AsHandle, FromRawHandle, IntoRawHandle, RawHandle};
    use std::sync::atomic::AtomicU32;

    use super::*;
    use crate::winpipe::Pipe;

    fn pair() -> (BrokerClient, Arc<Pipe>) {
        let (miner, broker) = crate::winpipe::pair().unwrap();
        let client = BrokerClient::new(miner, BrokerPeer::current().unwrap())
            .unwrap()
            .assume_own_version();
        (client, Arc::new(Pipe::from_handle(broker).unwrap()))
    }

    async fn request(broker: &Pipe) -> (ControlMessage<ControlRequest>, Option<u64>) {
        let f = recv_with_fd_async(broker, MAX_CONTROL_BYTES)
            .await
            .unwrap()
            .unwrap();
        (decode_control(&f.payload).unwrap(), f.fd)
    }

    async fn answer(
        broker: &Pipe,
        id: u64,
        body: ControlResponse,
        handle: Option<u64>,
    ) -> io::Result<()> {
        send_with_fd_async(
            broker,
            KIND_CONTROL,
            &encode_control(&ControlMessage { id, body }),
            handle,
        )
        .await
    }

    fn fetch_request() -> ArtifactRequest {
        ArtifactRequest {
            job_key: B256::ZERO,
            caller: Address::ZERO,
            source: ArtifactSource::Mirror {
                builder_type: 1,
                builder_id: B256::ZERO,
            },
            builder_type: 1,
            expected_sha256: None,
            max_bytes: 1 << 20,
            held_lock: false,
        }
    }

    fn reg() -> JobRegistration {
        JobRegistration {
            job_key: B256::ZERO,
            caller: Address::ZERO,
            sources: Vec::new(),
            budget: JobBudget {
                max_fetches: 1,
                max_fetch_bytes: 1,
                max_request_bytes: 1,
                max_response_bytes: 1,
            },
            held_lock: false,
        }
    }

    /// A handle the fake broker gives up, and a probe that reads end of file once it is closed.
    fn passed_handle() -> (Pipe, u64) {
        let (probe, passed) = crate::winpipe::pair().unwrap();
        (
            Pipe::from_handle(probe).unwrap(),
            passed.into_raw_handle() as usize as u64,
        )
    }

    async fn closed(probe: &Pipe) -> bool {
        let mut b = [0u8; 1];
        matches!(
            tokio::time::timeout(Duration::from_secs(5), probe.recv(&mut b)).await,
            Ok(Ok(0))
        )
    }

    async fn violated_soon(c: &BrokerClient) -> String {
        tokio::time::timeout(Duration::from_secs(5), c.violated())
            .await
            .expect("a violation")
    }

    /// The miner copies an artifact out of the broker's section before the pipeline checks its
    /// length: a broker announcing more than the request allows is a violation before anything is
    /// mapped or allocated.
    #[tokio::test]
    async fn an_artifact_longer_than_asked_is_a_violation() {
        let (client, broker) = pair();
        let mut f = crate::fdpass::memfd(c"big").unwrap();
        f.write_all(b"x").unwrap();
        crate::fdpass::seal(&f).unwrap();
        let fake = tokio::spawn({
            let (broker, f) = (broker.clone(), f.clone());
            async move {
                let (msg, _) = request(&broker).await;
                let h = f.share().unwrap().into_raw_handle() as usize as u64;
                let a = ControlResponse::Artifact {
                    len: (1 << 20) + 1,
                    sha256: B256::ZERO,
                    cached: false,
                };
                let _ = answer(&broker, msg.id, a, Some(h)).await;
            }
        });
        let r = client
            .fetch_artifact(fetch_request(), |_| async { true })
            .await;
        assert!(matches!(r, Err(ClientError::Violation)), "{r:?}");
        assert!(
            client.violation().unwrap().contains("over the"),
            "{:?}",
            client.violation()
        );
        fake.await.unwrap();
    }

    /// The Linux test of a broker that takes no request finds it at the first send. On Windows the
    /// send completes into the pipe's buffer, so it is found by its silence: two calls time out,
    /// and the third, 90 s after the first was sent with nothing heard since, is a violation.
    #[tokio::test(start_paused = true)]
    async fn a_broker_that_takes_no_request_is_a_violation_by_its_silence() {
        let (client, _broker) = pair();
        for n in 1..=2 {
            let t0 = tokio::time::Instant::now();
            let r = client.check_provisioned(Vec::new()).await;
            assert!(matches!(r, Err(ClientError::Timeout)), "call {n}: {r:?}");
            assert!(
                t0.elapsed() >= CALL_TIMEOUT
                    && t0.elapsed() < CALL_TIMEOUT + Duration::from_secs(1)
            );
            assert!(client.violation().is_none(), "call {n}");
        }
        let r = client.check_provisioned(Vec::new()).await;
        assert!(matches!(r, Err(ClientError::Violation)), "{r:?}");
        assert!(
            client.violation().unwrap().contains("sent nothing for 90s"),
            "{:?}",
            client.violation()
        );
    }

    /// A client whose broker's version is still to be asked.
    fn unchecked_pair() -> (BrokerClient, Arc<Pipe>) {
        let (miner, broker) = crate::winpipe::pair().unwrap();
        let client = BrokerClient::new(miner, BrokerPeer::current().unwrap()).unwrap();
        (client, Arc::new(Pipe::from_handle(broker).unwrap()))
    }

    /// The version is asked first: a broker of another version is asked nothing else, and its
    /// self-test fails with what to install, not with what its connector or checks would say.
    #[tokio::test]
    async fn a_broker_of_another_version_is_asked_nothing_else() {
        let (client, broker) = unchecked_pair();
        let other = zkminer_witness::ipc::CONTROL_VERSION + 1;
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                let (msg, _) = request(&broker).await;
                assert_eq!(msg.body, ControlRequest::Version);
                let v = ControlResponse::Version {
                    control_version: other,
                };
                answer(&broker, msg.id, v, None).await.unwrap();
                let more = tokio::time::timeout(
                    Duration::from_millis(500),
                    recv_with_fd_async(&broker, MAX_CONTROL_BYTES),
                )
                .await;
                assert!(more.is_err(), "asked more: {more:?}");
            }
        });
        let e = client.self_test().await.unwrap_err();
        assert!(
            matches!(e, ClientError::Version { broker } if broker == other),
            "{e:?}"
        );
        assert!(e.to_string().contains("not from this miner's build"), "{e}");
        let r = client.check_provisioned(Vec::new()).await;
        assert!(matches!(r, Err(ClientError::Version { .. })), "{r:?}");
        fake.await.unwrap();
    }

    /// A broker from before the version was asked cannot read the question and answers it
    /// `Malformed` under id 0; one that answers it under its id with anything but a version is not
    /// of this build either. Each is version 0, at once, and is asked nothing else.
    #[tokio::test]
    async fn a_broker_that_does_not_answer_its_version_is_version_0() {
        for under_its_id in [false, true] {
            let (client, broker) = unchecked_pair();
            let fake = tokio::spawn({
                let broker = broker.clone();
                async move {
                    let (msg, _) = request(&broker).await;
                    let id = if under_its_id { msg.id } else { 0 };
                    let e = ControlResponse::Error {
                        code: ControlErrorCode::Malformed,
                    };
                    answer(&broker, id, e, None).await.unwrap();
                    let more = tokio::time::timeout(
                        Duration::from_millis(500),
                        recv_with_fd_async(&broker, MAX_CONTROL_BYTES),
                    )
                    .await;
                    assert!(more.is_err(), "asked more: {more:?}");
                }
            });
            let r = tokio::time::timeout(Duration::from_secs(5), client.check_version())
                .await
                .expect("at once, not at the call's timeout");
            assert!(
                matches!(r, Err(ClientError::Version { broker: 0 })),
                "{r:?}"
            );
            let r = client.check_provisioned(Vec::new()).await;
            assert!(
                matches!(r, Err(ClientError::Version { broker: 0 })),
                "{r:?}"
            );
            fake.await.unwrap();
        }
    }

    /// A broker of this version is asked once, by the first requests together; then they go.
    #[tokio::test]
    async fn the_version_is_asked_once_and_then_requests_go() {
        let (client, broker) = unchecked_pair();
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                let (msg, _) = request(&broker).await;
                assert_eq!(msg.body, ControlRequest::Version);
                let v = ControlResponse::Version {
                    control_version: zkminer_witness::ipc::CONTROL_VERSION,
                };
                answer(&broker, msg.id, v, None).await.unwrap();
                for _ in 0..2 {
                    let (msg, _) = request(&broker).await;
                    assert!(
                        matches!(msg.body, ControlRequest::CheckProvisioned { .. }),
                        "{:?}",
                        msg.body
                    );
                    let ok = ControlResponse::Provisioned { ok: Vec::new() };
                    answer(&broker, msg.id, ok, None).await.unwrap();
                }
            }
        });
        let (a, b) = tokio::join!(
            client.check_provisioned(Vec::new()),
            client.check_provisioned(Vec::new())
        );
        assert!(a.unwrap().is_empty() && b.unwrap().is_empty());
        fake.await.unwrap();
    }

    /// A frame has `FRAME_TIMEOUT` from its first byte to its last on Windows as on Linux: a broker
    /// that begins one and stops is cut off for it then, whether or not a call is waiting (the
    /// silence rule judges only while calls wait, and 90 s on).
    #[tokio::test(start_paused = true)]
    async fn a_frame_left_unfinished_is_a_violation() {
        let (client, broker) = pair();
        broker.send_all(&[KIND_CONTROL, 0, 0, 0, 64]).await.unwrap();
        let t0 = tokio::time::Instant::now();
        let limit = crate::fdpass::FRAME_TIMEOUT + Duration::from_secs(5);
        let why = tokio::time::timeout(limit, client.violated())
            .await
            .expect("a violation");
        assert!(why.contains("left unfinished"), "{why}");
        assert!(
            t0.elapsed() >= crate::fdpass::FRAME_TIMEOUT,
            "{:?}",
            t0.elapsed()
        );
    }

    /// The rule itself: a run of timeouts with nothing heard trips at 90 s from its first send; a
    /// frame after a call's send, or a quiet spell with no call waiting, does not chain.
    #[test]
    fn silence_is_judged_from_the_first_call_of_a_run() {
        let t0 = tokio::time::Instant::now();
        let s = |secs: u64| t0 + Duration::from_secs(secs);
        let mut q = Silence::default();
        assert_eq!(q.timed_out(s(0), s(30)), Some(Duration::from_secs(30)));
        assert_eq!(q.timed_out(s(30), s(60)), Some(Duration::from_secs(60)));
        assert_eq!(q.timed_out(s(60), s(90)), Some(Duration::from_secs(90)));
        // A late answer, heard after the next call went out: that call's timeout does not count.
        let mut q = Silence::default();
        q.timed_out(s(0), s(30));
        q.heard(s(31));
        assert_eq!(q.timed_out(s(30), s(60)), None);
        // Quiet for an hour with no call waiting, then one stall: a new run, not 3600 s of silence.
        let mut q = Silence::default();
        q.timed_out(s(0), s(30));
        assert_eq!(q.timed_out(s(3600), s(3630)), Some(Duration::from_secs(30)));
        // The box slept for an hour with a call waiting: its timer fires late, and the silence is
        // its limit, no more.
        let mut q = Silence::default();
        assert_eq!(q.timed_out(s(0), s(3600)), Some(CALL_TIMEOUT));
        assert_eq!(q.timed_out(s(3601), s(3631)), Some(Duration::from_secs(30)));
    }

    /// The self-test waits on the network for up to 120 s: its timeout is not silence.
    #[tokio::test(start_paused = true)]
    async fn a_self_test_timeout_is_no_violation() {
        let (client, _broker) = pair();
        let r = client.self_test().await;
        assert!(matches!(r, Err(ClientError::Timeout)), "{r:?}");
        assert!(client.violation().is_none());
    }

    /// One stall that catches several calls at once (pipelines registering jobs, the facts refresh)
    /// is a timeout for each, not a violation: what counts is how long the broker said nothing.
    #[tokio::test(start_paused = true)]
    async fn one_stall_catching_several_calls_is_no_violation() {
        let (client, _broker) = pair();
        let (a, b, c) = tokio::join!(
            client.check_provisioned(Vec::new()),
            client.check_provisioned(Vec::new()),
            client.check_provisioned(Vec::new())
        );
        for r in [a, b, c] {
            assert!(matches!(r, Err(ClientError::Timeout)), "{r:?}");
        }
        assert!(client.violation().is_none());
    }

    /// Any frame from the broker ends its silence: one that is only slow now and then is not cut off.
    #[tokio::test(start_paused = true)]
    async fn an_answer_restarts_the_count_of_unanswered_calls() {
        let (client, broker) = pair();
        // Answers only the third request it reads.
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                for i in 1..=5 {
                    let (msg, _) = request(&broker).await;
                    if i == 3 {
                        answer(
                            &broker,
                            msg.id,
                            ControlResponse::Provisioned { ok: Vec::new() },
                            None,
                        )
                        .await
                        .unwrap();
                    }
                }
            }
        });
        for i in 1..=5 {
            let r = client.check_provisioned(Vec::new()).await;
            if i == 3 {
                assert!(r.is_ok(), "{r:?}");
            } else {
                assert!(matches!(r, Err(ClientError::Timeout)), "call {i}: {r:?}");
            }
        }
        assert!(client.violation().is_none());
        fake.await.unwrap();
    }

    #[tokio::test]
    async fn a_flood_of_charges_is_a_violation() {
        let (client, broker) = pair();
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                let (msg, _) = request(&broker).await;
                for _ in 0..1000 {
                    if answer(
                        &broker,
                        msg.id,
                        ControlResponse::ArtifactCharge {
                            length: 1,
                            chunks: 1,
                        },
                        None,
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                }
            }
        });
        let charges = AtomicU32::new(0);
        let r = tokio::time::timeout(
            Duration::from_secs(5),
            client.fetch_artifact(fetch_request(), |_| {
                charges.fetch_add(1, Ordering::SeqCst);
                async { true }
            }),
        )
        .await
        .expect("the fetch ends");
        assert!(
            matches!(r, Err(ClientError::Protocol | ClientError::Violation)),
            "{r:?}"
        );
        assert!(charges.load(Ordering::SeqCst) <= 1);
        violated_soon(&client).await;
        assert_eq!(client.pending.lock().unwrap().len(), 0);
        fake.abort();
    }

    #[tokio::test]
    async fn a_second_charge_is_a_protocol_error_and_a_violation() {
        let (client, broker) = pair();
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                let (msg, _) = request(&broker).await;
                answer(
                    &broker,
                    msg.id,
                    ControlResponse::ArtifactCharge {
                        length: 1,
                        chunks: 1,
                    },
                    None,
                )
                .await
                .unwrap();
                let (decision, _) = request(&broker).await;
                assert_eq!(
                    (decision.id, decision.body),
                    (msg.id, ControlRequest::ChargeDecision { proceed: false })
                );
                answer(
                    &broker,
                    msg.id,
                    ControlResponse::ArtifactCharge {
                        length: 2,
                        chunks: 1,
                    },
                    None,
                )
                .await
                .unwrap();
            }
        });
        let r = client
            .fetch_artifact(fetch_request(), |_| async { false })
            .await;
        assert!(matches!(r, Err(ClientError::Protocol)), "{r:?}");
        assert!(violated_soon(&client)
            .await
            .contains("second ArtifactCharge"));
        fake.await.unwrap();
        assert!(matches!(
            client.check_provisioned(Vec::new()).await,
            Err(ClientError::Violation)
        ));
    }

    /// The job pipe reaches the broker as its own handle; a handle on an answer other than
    /// `Artifact` is a violation, and the miner closes it in the broker (it keeps none).
    #[tokio::test]
    async fn handles_on_other_answers_are_a_violation_and_none_is_kept() {
        let (client, broker) = pair();
        let (probe, passed) = passed_handle();
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                let (msg, job) = request(&broker).await;
                // SAFETY: the client duplicated the job pipe into this process for exactly this.
                let job = unsafe {
                    OwnedHandle::from_raw_handle(job.expect("a job handle") as usize as RawHandle)
                };
                assert!(crate::fdpass::is_pipe(job.as_handle()));
                answer(
                    &broker,
                    msg.id,
                    ControlResponse::Registered {
                        job_key: B256::ZERO,
                    },
                    Some(passed),
                )
                .await
                .unwrap();
                job
            }
        });
        let (builder_end, broker_end) = job_socketpair().unwrap();
        let r = client.register_job(reg(), broker_end).await;
        assert!(matches!(r, Err(ClientError::Violation)), "{r:?}");
        assert!(violated_soon(&client).await.contains("other than Artifact"));
        // The duplicate the "broker" got is the other end of the builder's pipe.
        let job = Pipe::from_handle(fake.await.unwrap()).unwrap();
        let builder = Pipe::from_handle(builder_end).unwrap();
        builder.send_all(b"fetch").await.unwrap();
        let mut got = [0u8; 5];
        job.recv_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"fetch");
        assert!(
            closed(&probe).await,
            "the miner kept a passed handle open in the broker"
        );
    }

    #[tokio::test]
    async fn a_handle_for_a_request_never_made_is_a_violation() {
        let (client, broker) = pair();
        let (probe, passed) = passed_handle();
        let artifact = ControlResponse::Artifact {
            len: 0,
            sha256: B256::ZERO,
            cached: false,
        };
        answer(&broker, 999, artifact, Some(passed)).await.unwrap();
        assert!(violated_soon(&client).await.contains("never made"));
        assert!(closed(&probe).await);
    }

    #[tokio::test]
    async fn frames_that_do_not_decode_are_tolerated_up_to_a_bound() {
        let (client, broker) = pair();
        for _ in 0..MAX_UNDECODABLE {
            send_with_fd_async(&broker, KIND_CONTROL, b"not json", None)
                .await
                .unwrap();
        }
        let (go, wait_for_go) = tokio::sync::oneshot::channel::<()>();
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                let (msg, _) = request(&broker).await;
                answer(
                    &broker,
                    msg.id,
                    ControlResponse::Provisioned { ok: Vec::new() },
                    None,
                )
                .await
                .unwrap();
                wait_for_go.await.unwrap();
                send_with_fd_async(&broker, KIND_CONTROL, b"not json", None)
                    .await
                    .unwrap();
            }
        });
        assert_eq!(
            client.check_provisioned(Vec::new()).await.unwrap(),
            Vec::<bool>::new()
        );
        assert!(client.violation().is_none());
        go.send(()).unwrap();
        fake.await.unwrap();
        assert!(violated_soon(&client).await.contains("do not decode"));
    }

    /// An artifact arrives as the broker's section: pulled read-only and copied. A section shorter
    /// than the announced length fails the fetch.
    #[tokio::test]
    async fn an_artifact_section_is_pulled_and_copied() {
        let (client, broker) = pair();
        let mut f = crate::fdpass::memfd(c"a").unwrap();
        f.write_all(b"artifact bytes").unwrap();
        crate::fdpass::seal(&f).unwrap();
        let fake = tokio::spawn({
            let (broker, f) = (broker.clone(), f.clone());
            async move {
                for len in [14, 1 << 20] {
                    let (msg, _) = request(&broker).await;
                    let h = f.share().unwrap().into_raw_handle() as usize as u64;
                    let a = ControlResponse::Artifact {
                        len,
                        sha256: B256::repeat_byte(7),
                        cached: false,
                    };
                    answer(&broker, msg.id, a, Some(h)).await.unwrap();
                }
            }
        });
        let a = client
            .fetch_artifact(fetch_request(), |_| async { true })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (&a.bytes[..], a.len, a.sha256),
            (&b"artifact bytes"[..], 14, B256::repeat_byte(7))
        );
        let r = client
            .fetch_artifact(fetch_request(), |_| async { true })
            .await;
        assert!(matches!(r, Err(ClientError::BadMemfd(_))), "{r:?}");
        fake.await.unwrap();
        assert!(client.violation().is_none());
    }

    #[tokio::test]
    async fn a_late_artifact_for_an_ended_request_is_closed_without_a_violation() {
        let (client, broker) = pair();
        let (probe, passed) = passed_handle();
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                let (first, _) = request(&broker).await;
                let (second, _) = request(&broker).await;
                let artifact = ControlResponse::Artifact {
                    len: 0,
                    sha256: B256::ZERO,
                    cached: false,
                };
                answer(&broker, first.id, artifact, Some(passed))
                    .await
                    .unwrap();
                answer(
                    &broker,
                    second.id,
                    ControlResponse::Provisioned { ok: Vec::new() },
                    None,
                )
                .await
                .unwrap();
            }
        });
        let dropped = client.fetch_artifact(fetch_request(), |_| async { true });
        assert!(tokio::time::timeout(Duration::from_millis(50), dropped)
            .await
            .is_err());
        assert_eq!(
            client.check_provisioned(Vec::new()).await.unwrap(),
            Vec::<bool>::new()
        );
        fake.await.unwrap();
        assert!(client.violation().is_none());
        assert!(closed(&probe).await);
    }

    /// A request whose frame would be over the limit ended the broker: its reader refuses the
    /// frame by its header and its channel ends there. It is not written; the channel carries the
    /// next request as if nothing had happened.
    #[tokio::test]
    async fn a_request_too_long_for_a_frame_is_not_sent() {
        let (client, broker) = pair();
        // No envelope names this many sources (8 at most): about 130 KiB of JSON.
        let long: Vec<(B256, Vec<u8>)> = (0..32).map(|_| (B256::ZERO, vec![0xab; 1024])).collect();
        let r = client.check_provisioned(long).await;
        assert!(matches!(r, Err(ClientError::TooLarge(_))), "{r:?}");
        assert!(client.violation().is_none());
        assert_eq!(client.pending.lock().unwrap().len(), 0);
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                // The first frame the broker ever sees is the next request, whole.
                let (msg, _) = request(&broker).await;
                assert_eq!(
                    msg.body,
                    ControlRequest::CheckProvisioned {
                        sources: Vec::new()
                    }
                );
                answer(
                    &broker,
                    msg.id,
                    ControlResponse::Provisioned { ok: Vec::new() },
                    None,
                )
                .await
                .unwrap();
            }
        });
        assert_eq!(
            client.check_provisioned(Vec::new()).await.unwrap(),
            Vec::<bool>::new()
        );
        fake.await.unwrap();
    }

    fn many_prefixes(n: u32) -> Vec<IpPrefix> {
        (0..n)
            .map(|i| IpPrefix {
                addr: IpAddr::V6(std::net::Ipv6Addr::from(
                    (0xfd12_3456_789a_0000_u128 | u128::from(i)) << 64,
                )),
                len: 64,
            })
            .collect()
    }

    /// A refresh too long for one frame goes out in parts, each a frame the broker reads, and
    /// together the list as it was given.
    #[tokio::test]
    async fn a_long_refresh_goes_out_in_parts() {
        let (client, broker) = pair();
        let prefixes = many_prefixes(2_500);
        let own: Vec<IpAddr> = vec!["192.0.2.7".parse().unwrap(), "2001:db8::7".parse().unwrap()];
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                let (mut got, mut got_own, mut frames) = (Vec::new(), Vec::new(), 0u32);
                loop {
                    let (msg, _) = request(&broker).await;
                    let ControlRequest::RefreshPrefixes {
                        prefixes,
                        own_addresses,
                        part,
                        more,
                    } = msg.body
                    else {
                        panic!("{:?}", msg.body);
                    };
                    assert_eq!(part, frames);
                    frames += 1;
                    got.extend(prefixes);
                    got_own.extend(own_addresses);
                    let count = (got.len() + got_own.len()) as u32;
                    answer(
                        &broker,
                        msg.id,
                        ControlResponse::PrefixesRefreshed { count },
                        None,
                    )
                    .await
                    .unwrap();
                    if !more {
                        return (got, got_own, frames);
                    }
                }
            }
        });
        assert_eq!(
            client
                .refresh_prefixes(prefixes.clone(), own.clone())
                .await
                .unwrap(),
            2_502
        );
        assert_eq!(fake.await.unwrap(), (prefixes, own, 3));
        // More than the broker takes: refused here, nothing sent.
        let r = client
            .refresh_prefixes(
                many_prefixes(zkminer_witness::ipc::MAX_REFRESH_ENTRIES as u32 + 1),
                Vec::new(),
            )
            .await;
        assert!(matches!(r, Err(ClientError::TooLarge(_))), "{r:?}");
        assert!(client.violation().is_none());
    }

    /// A part the broker refuses ends the refresh: no later part is sent after it.
    #[tokio::test]
    async fn a_refused_part_ends_the_refresh() {
        let (client, broker) = pair();
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                let (first, _) = request(&broker).await;
                answer(
                    &broker,
                    first.id,
                    ControlResponse::Error {
                        code: ControlErrorCode::Malformed,
                    },
                    None,
                )
                .await
                .unwrap();
                // The next frame is the next request, not the refresh's second part.
                let (next, _) = request(&broker).await;
                assert_eq!(
                    next.body,
                    ControlRequest::CheckProvisioned {
                        sources: Vec::new()
                    }
                );
                answer(
                    &broker,
                    next.id,
                    ControlResponse::Provisioned { ok: Vec::new() },
                    None,
                )
                .await
                .unwrap();
            }
        });
        let r = client
            .refresh_prefixes(many_prefixes(1_500), Vec::new())
            .await;
        assert!(
            matches!(r, Err(ClientError::Refused(ControlErrorCode::Malformed))),
            "{r:?}"
        );
        assert_eq!(
            client.check_provisioned(Vec::new()).await.unwrap(),
            Vec::<bool>::new()
        );
        fake.await.unwrap();
    }

    #[test]
    fn runners_are_killed_with_the_set_and_after_it_closes() {
        let set = RunnerCgroups::default();
        let killed = Arc::new(AtomicU32::new(0));
        let k = |n: &Arc<AtomicU32>| {
            let n = n.clone();
            move || {
                n.fetch_add(1, Ordering::SeqCst);
            }
        };
        let a = set.add_killer(k(&killed)).unwrap();
        let _b = set.add_killer(k(&killed)).unwrap();
        set.remove(a);
        assert_eq!(set.close_and_kill(), 1);
        assert_eq!(killed.load(Ordering::SeqCst), 1);
        assert!(set.closed());
        assert!(
            set.add_killer(k(&killed)).is_none(),
            "registered after the end: killed at once"
        );
        assert_eq!(killed.load(Ordering::SeqCst), 2);
    }

    /// A broker from another build answers its self-test with no control version: the client
    /// fails the self-test with what to do, without counting it against the broker, and takes
    /// the same answer from a broker of its own build.
    #[tokio::test]
    async fn a_self_test_from_another_builds_broker_is_an_error() {
        let (client, broker) = pair();
        let fake = tokio::spawn({
            let broker = broker.clone();
            async move {
                for control_version in [0, zkminer_witness::ipc::CONTROL_VERSION] {
                    let (msg, _) = request(&broker).await;
                    assert_eq!(msg.body, ControlRequest::SelfTest);
                    let body = ControlResponse::SelfTest {
                        ok: true,
                        checks: Vec::new(),
                        control_version,
                    };
                    answer(&broker, msg.id, body, None).await.unwrap();
                }
            }
        });
        let r = client.self_test().await;
        assert!(
            matches!(r, Err(ClientError::Version { broker: 0 })),
            "{r:?}"
        );
        assert!(client.violation().is_none());
        assert!(client.self_test().await.unwrap().ok);
        fake.await.unwrap();
    }
}
