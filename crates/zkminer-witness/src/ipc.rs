//! Frames between the miner, the broker and builder runners (plan §10.1, §11.4).
//!
//! Every frame is `kind (u8) ‖ length (u32 BE) ‖ payload`. A reader is given a per-channel maximum
//! and rejects a larger length *before* allocating. The builder is treated as hostile: its frames
//! are fixed-layout binary; control frames between the miner and the broker carry capped JSON.
//!
//! # The control channel
//!
//! The miner spawns the broker with one end of a Unix stream socketpair at fd [`BROKER_CONTROL_FD`].
//! Each frame is `KIND_CONTROL` with a JSON [`ControlMessage`] payload of at most
//! [`MAX_CONTROL_BYTES`]: `{"id":…,"body":…}`. The miner picks the ids; every response carries the
//! id of the request it answers, so requests are served concurrently and answered in any order (a
//! held-lock `RegisterJob` never waits behind a slow `FetchArtifact`).
//!
//! **File descriptors** travel as `SCM_RIGHTS` ancillary data on the frame that names them: exactly
//! one fd, sent in the same `sendmsg` as the frame's first byte (its header). A reader takes fds
//! only while it reads a frame's 5-byte header, never reads past the frame it is reading (so one
//! `recvmsg` never spans two frames), and treats a frame with an fd it does not expect, without one
//! it expects, with more than one, or with one attached to a later byte as malformed (closing every
//! fd it received). Two messages carry one:
//! - `RegisterJob` carries the broker's end of the job's socketpair (a connected `AF_UNIX`
//!   `SOCK_STREAM` socket). The job's identity at the broker is that socket, never `SO_PEERCRED`.
//! - `Artifact` carries a memfd holding exactly `len` bytes, sealed with
//!   `F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE`. The receiver checks the seals and
//!   the size before trusting it, and reads it with `pread`/`mmap`.
//!
//! **Artifact charge.** Before it reads a `hemi-code` artifact's chunks, the broker sends the
//! interim response `ArtifactCharge` (same id as the `FetchArtifact`) and waits for the miner's
//! `ChargeDecision` (same id): `proceed: false` ends the fetch with `ArtifactFailure::Budget`.

use std::io::{self, Read, Write};
use std::net::IpAddr;

use alloy_primitives::{Address, B256};
use serde::{Deserialize, Serialize};

pub const FRAME_HEADER_BYTES: usize = 5;

/// Builder → broker: `cap (u32 BE) ‖ request bytes`.
pub const KIND_FETCH: u8 = 0x01;
/// Broker → builder: `status (u8) ‖ body`.
pub const KIND_FETCH_RESULT: u8 = 0x02;
/// Miner ↔ broker control frames (JSON payloads, at most `MAX_CONTROL_BYTES`).
pub const KIND_CONTROL: u8 = 0x10;
/// The largest control payload either side reads. A reader refuses a longer frame by its header and
/// cannot find the next one, so its channel ends there: a sender must never write one (the miner's
/// client refuses to, `zkminer_witness_broker::client`).
pub const MAX_CONTROL_BYTES: u32 = 64 * 1024;
/// The most entries (prefixes and own addresses together) one `RefreshPrefixes` frame carries. With
/// each address in its longest spelling a full frame stays under [`MAX_CONTROL_BYTES`]; a longer
/// list travels in several frames (`RefreshPrefixes::part`).
pub const REFRESH_ENTRIES_PER_FRAME: usize = 1_000;
/// The most entries a whole `RefreshPrefixes` may carry, over all its parts: what the broker holds
/// for the miner, and what its floor then compares every connection against.
pub const MAX_REFRESH_ENTRIES: usize = 16_000;
/// The version of the control channel, which the miner asks a broker for before anything else
/// (`ControlRequest::Version`, `zkminer_witness_broker::client::BrokerClient::check_version`) and
/// requires to be its own before it sends it any other request or serves its connector; the
/// broker reports it with its `SelfTest` answer too. The two ship together, and a request one of
/// them understands otherwise than the other is not always refused. Any change to what either side
/// reads on the control channel or on the connector's socket bumps it.
/// 1: `RefreshPrefixes` in parts (`part`, `more`). A broker from before reports no version (read
/// as 0), ignores both fields and takes every part for a whole list, so that its floor would end
/// up with the last part only.
/// 2: on Windows a connector answer carries the value of the pipe end a connection is relayed over
/// (48 bytes), not a socket's protocol info (668 bytes), and the miner asks the version first
/// (`ControlRequest::Version`). A broker of version 1 cannot answer that, and would read the
/// connector's answers out of frame.
pub const CONTROL_VERSION: u32 = 2;
/// The fd at which the broker finds its end of the control socketpair.
pub const BROKER_CONTROL_FD: i32 = 3;
/// The fd at which the broker finds its end of the socketpair to the miner's connector, which
/// makes every network connection the broker uses (the broker's sandbox has no `socket` or
/// `connect`): see `zkminer_witness_broker::connector`.
pub const BROKER_CONNECTOR_FD: i32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum FetchStatus {
    Ok = 0,
    Denied = 1,
    Failed = 2,
    Exhausted = 3,
}

impl FetchStatus {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::Ok,
            1 => Self::Denied,
            2 => Self::Failed,
            3 => Self::Exhausted,
            _ => return None,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("frame of {len} bytes exceeds the channel maximum {max}")]
    TooLarge { len: u32, max: u32 },
    #[error("unexpected frame kind {0:#x}")]
    UnexpectedKind(u8),
    #[error("malformed frame payload")]
    Malformed,
}

pub fn write_frame(w: &mut impl Write, kind: u8, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len()).map_err(|_| io::Error::other("frame too large"))?;
    let mut header = [0u8; FRAME_HEADER_BYTES];
    header[0] = kind;
    header[1..].copy_from_slice(&len.to_be_bytes());
    w.write_all(&header)?;
    w.write_all(payload)?;
    w.flush()
}

/// Reads one frame, refusing a length above `max` before allocating.
pub fn read_frame(r: &mut impl Read, max: u32) -> Result<(u8, Vec<u8>), FrameError> {
    let mut header = [0u8; FRAME_HEADER_BYTES];
    r.read_exact(&mut header)?;
    let len = u32::from_be_bytes(header[1..].try_into().unwrap());
    if len > max {
        return Err(FrameError::TooLarge { len, max });
    }
    let mut payload = vec![0u8; len as usize];
    r.read_exact(&mut payload)?;
    Ok((header[0], payload))
}

/// The largest `KIND_FETCH` payload a reader accepts for a job whose effective `maxRequestBytes` is
/// `max_request_bytes`: the 4-byte cap index plus the request (plan §11.4 caps the request bytes).
pub fn fetch_frame_max(max_request_bytes: u32) -> u32 {
    max_request_bytes.max(64 * 1024).saturating_add(4)
}

/// Fetch frames the broker answers (status 3, at no cost) after a job's builder-visible budget is
/// spent; the next one closes the job's socket.
pub const MAX_FRAMES_AFTER_EXHAUSTION: u32 = 1_000;

/// The largest `KIND_FETCH_RESULT` payload: the status byte plus the response.
pub fn fetch_result_frame_max(max_response_bytes: u32) -> u32 {
    max_response_bytes.saturating_add(1)
}

pub fn encode_fetch(cap: u32, request: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(4 + request.len());
    p.extend_from_slice(&cap.to_be_bytes());
    p.extend_from_slice(request);
    p
}

pub fn decode_fetch(payload: &[u8]) -> Result<(u32, &[u8]), FrameError> {
    if payload.len() < 4 {
        return Err(FrameError::Malformed);
    }
    Ok((
        u32::from_be_bytes(payload[..4].try_into().unwrap()),
        &payload[4..],
    ))
}

pub fn encode_fetch_result(status: FetchStatus, body: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(1 + body.len());
    p.push(status as u8);
    p.extend_from_slice(body);
    p
}

pub fn decode_fetch_result(payload: &[u8]) -> Result<(FetchStatus, &[u8]), FrameError> {
    let (&s, body) = payload.split_first().ok_or(FrameError::Malformed)?;
    Ok((FetchStatus::from_u8(s).ok_or(FrameError::Malformed)?, body))
}

/// Builder runner exit codes (the runner's process exit status). Part of the runner's protocol
/// ([`RUNNER_PROTOCOL_VERSION`]): a code is never given another meaning, and one this list lacks is
/// read as the host's, never the module's (`crate::verdict::builder_verdict`).
pub mod exit {
    pub const OK: i32 = 0;
    pub const INVALID_MODULE: i32 = 10;
    pub const UNKNOWN_IMPORT: i32 = 11;
    pub const TRAP: i32 = 12;
    pub const FUEL: i32 = 13;
    pub const MEMORY: i32 = 14;
    pub const NONZERO_RETURN: i32 = 15;
    pub const WITNESS_TOO_LARGE: i32 = 16;
    pub const WALL_CLOCK: i32 = 17;
    /// A memory growth the module's cap allowed was refused by the operating system (the host's
    /// commit), and the module then trapped. Not the module's cap: that is [`MEMORY`].
    pub const HOST_MEMORY: i32 = 18;
    pub const INTERNAL: i32 = 20;
    /// Not the runner's own: Rust's exit status for a panic nothing caught (the runner sets no other
    /// handler).
    pub const PANIC: i32 = 101;
}

/// The builder runner's protocol with the miner: its argv and fd contract, its exit codes
/// ([`exit`]) and its summary ([`BuilderSummary`]). Bumped whenever any of them changes. The miner
/// serves witness jobs only with a runner that answers [`RUNNER_BUILD_ARG`] with this number and the
/// miner's own version: a runner of another release would end runs with codes this miner reads by
/// other rules, and every requester would be judged by them.
///
/// Fixed for good, so that any later miner can tell this release's runner apart: the answer's first
/// word, and its `runner-protocol=` field.
pub const RUNNER_PROTOCOL_VERSION: u32 = 1;
/// Alone on argv: the runner writes [`runner_build_answer`] on stdout and exits [`exit::OK`]. It
/// reads nothing else and runs no builder, before anything else it does.
pub const RUNNER_BUILD_ARG: &str = "--build";
const RUNNER_BUILD_MAGIC: &str = "zkminer-witness-builder";

/// The runner's answer to [`RUNNER_BUILD_ARG`]: one line,
/// `zkminer-witness-builder runner-protocol=N version=V`, `V` its crate's version.
pub fn runner_build_answer(version: &str) -> String {
    format!("{RUNNER_BUILD_MAGIC} runner-protocol={RUNNER_PROTOCOL_VERSION} version={version}\n")
}

/// What a builder runner said it is ([`runner_build_answer`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerBuild {
    pub protocol: u32,
    pub version: String,
}

/// A runner's answer to [`RUNNER_BUILD_ARG`] read back; `None` for anything else (another program,
/// or a runner from before the handshake, which takes the flag for a run's and fails). Fields it
/// does not know are skipped: a later runner may add some, and its protocol number says what counts.
pub fn parse_runner_build(answer: &str) -> Option<RunnerBuild> {
    let mut words = answer.lines().next()?.split_whitespace();
    if words.next()? != RUNNER_BUILD_MAGIC {
        return None;
    }
    let (mut protocol, mut version) = (None, None);
    for word in words {
        if let Some(v) = word.strip_prefix("runner-protocol=") {
            protocol = v.parse().ok();
        } else if let Some(v) = word.strip_prefix("version=") {
            version = Some(v.to_string());
        }
    }
    Some(RunnerBuild {
        protocol: protocol?,
        version: version?,
    })
}

/// The fixed-layout summary a builder runner writes to its summary fd before exiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BuilderSummary {
    pub exit_code: i32,
    /// Some fetch returned status 2 (failed). Informational: verdicts take this from the broker.
    pub transient: bool,
    pub fetches: u32,
    pub fetch_bytes: u64,
    /// Fuel consumed, start function included; [`FUEL_USED_UNKNOWN`] when the runner cannot know it:
    /// after the epoch interrupt (wasmtime does not save its fuel counter before that trap), and when
    /// the waiting thread reports alone (a stuck or panicked execution thread).
    pub fuel_used: u64,
    pub witness_bytes: u64,
    pub compile_ms: u32,
    pub run_ms: u32,
}

pub const BUILDER_SUMMARY_MAGIC: [u8; 4] = *b"WBS1";
pub const BUILDER_SUMMARY_BYTES: usize = 48;
/// [`BuilderSummary::fuel_used`] when the fuel consumed is not known.
pub const FUEL_USED_UNKNOWN: u64 = u64::MAX;
/// The most a runner writes to its summary pipe: the marker and the summary. A reader stops there.
pub const SUMMARY_PIPE_MAX_BYTES: usize = 1 + BUILDER_SUMMARY_BYTES;

/// Writes [`abi::MODULE_STARTED_MARKER`](crate::abi::MODULE_STARTED_MARKER) to the summary pipe (the
/// runner, once, just before instantiation).
pub fn write_module_started(w: &mut impl Write) -> io::Result<()> {
    w.write_all(&[crate::abi::MODULE_STARTED_MARKER])?;
    w.flush()
}

/// Everything a runner wrote to its summary pipe, read to EOF (at most [`SUMMARY_PIPE_MAX_BYTES`]):
/// whether the module started (the marker is the first byte), and the summary if exactly one
/// well-formed summary follows. A missing or malformed summary (`None`) after the marker is still
/// `started`: the module may have run.
pub fn decode_summary_pipe(bytes: &[u8]) -> (bool, Option<BuilderSummary>) {
    let (started, rest) = match bytes.split_first() {
        Some((&crate::abi::MODULE_STARTED_MARKER, rest)) => (true, rest),
        _ => (false, bytes),
    };
    (started, BuilderSummary::decode(rest))
}

impl BuilderSummary {
    pub fn encode(&self) -> [u8; BUILDER_SUMMARY_BYTES] {
        let mut b = [0u8; BUILDER_SUMMARY_BYTES];
        b[0..4].copy_from_slice(&BUILDER_SUMMARY_MAGIC);
        b[4..8].copy_from_slice(&self.exit_code.to_be_bytes());
        b[8] = u8::from(self.transient);
        b[12..16].copy_from_slice(&self.fetches.to_be_bytes());
        b[16..24].copy_from_slice(&self.fetch_bytes.to_be_bytes());
        b[24..32].copy_from_slice(&self.fuel_used.to_be_bytes());
        b[32..40].copy_from_slice(&self.witness_bytes.to_be_bytes());
        b[40..44].copy_from_slice(&self.compile_ms.to_be_bytes());
        b[44..48].copy_from_slice(&self.run_ms.to_be_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() != BUILDER_SUMMARY_BYTES
            || b[0..4] != BUILDER_SUMMARY_MAGIC
            || b[8] > 1
            || b[9..12] != [0; 3]
        {
            return None;
        }
        let u32_at = |i: usize| u32::from_be_bytes(b[i..i + 4].try_into().unwrap());
        let u64_at = |i: usize| u64::from_be_bytes(b[i..i + 8].try_into().unwrap());
        Some(Self {
            exit_code: i32::from_be_bytes(b[4..8].try_into().unwrap()),
            transient: b[8] == 1,
            fetches: u32_at(12),
            fetch_bytes: u64_at(16),
            fuel_used: u64_at(24),
            witness_bytes: u64_at(32),
            compile_ms: u32_at(40),
            run_ms: u32_at(44),
        })
    }
}

/// Builder-visible budgets the broker enforces for one job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobBudget {
    pub max_fetches: u32,
    pub max_fetch_bytes: u64,
    pub max_request_bytes: u32,
    pub max_response_bytes: u32,
}

/// One control frame's payload: a request or response and the id that pairs them (see the module
/// docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlMessage<T> {
    pub id: u64,
    pub body: T,
}

/// Miner → broker control messages. The broker's end of the job's socketpair travels with
/// `RegisterJob` as an `SCM_RIGHTS` fd; artifacts come back as a sealed memfd.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlRequest {
    RegisterJob {
        job_key: B256,
        caller: Address,
        /// (class, config) pairs exactly as in the envelope, in envelope order (fetch `cap` indexes them).
        sources: Vec<(B256, Vec<u8>)>,
        budget: JobBudget,
        /// Held-lock work draws on the reserved lane.
        held_lock: bool,
    },
    EndJob {
        job_key: B256,
    },
    FetchArtifact {
        job_key: B256,
        caller: Address,
        source: ArtifactSource,
        builder_type: u8,
        /// `Some(builderId)` for builder types whose id is the sha256 (1 and 3).
        expected_sha256: Option<B256>,
        max_bytes: u64,
        held_lock: bool,
    },
    SelfTest,
    /// Which `(class, config)` pairs this broker provisions (plan §11.1), answered by `Provisioned`
    /// with one entry per source, in order.
    CheckProvisioned {
        sources: Vec<(B256, Vec<u8>)>,
    },
    /// The answer to an `ArtifactCharge`, sent with the id of the `FetchArtifact` it answers.
    ChargeDecision {
        proceed: bool,
    },
    /// Replaces the broker's view of the host's connected prefixes and own addresses (plan §14.2),
    /// which it cannot read itself once sandboxed (no netlink). The miner sends it when interfaces
    /// change; answered by `PrefixesRefreshed`.
    ///
    /// A list of more than [`REFRESH_ENTRIES_PER_FRAME`] entries is sent in parts, numbered from 0,
    /// each with `more` set but the last. The broker holds the parts and changes nothing until the
    /// last one arrives, then applies them as one list; each earlier part is answered
    /// `PrefixesRefreshed` with the entries held so far. Part 0 starts over (a sequence that was cut
    /// short is dropped); a part that is not the next one, or a list above [`MAX_REFRESH_ENTRIES`],
    /// is refused `Malformed` and dropped whole.
    RefreshPrefixes {
        prefixes: Vec<IpPrefix>,
        own_addresses: Vec<IpAddr>,
        #[serde(default, skip_serializing_if = "is_zero")]
        part: u32,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        more: bool,
    },
    /// The broker's [`CONTROL_VERSION`], answered by `Version`. The miner asks it first, before it
    /// sends anything else or serves the broker's connector, and goes on only with a broker of its
    /// own version. A broker from before it was asked cannot read it: it answers `Error{Malformed}`
    /// under id 0, which is read as version 0.
    Version,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// An IPv4 or IPv6 prefix on the control channel (`len` ≤ 32 or ≤ 128).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpPrefix {
    pub addr: IpAddr,
    pub len: u8,
}

impl IpPrefix {
    /// Whether `len` fits the address family.
    pub fn is_valid(&self) -> bool {
        self.len <= if self.addr.is_ipv4() { 32 } else { 128 }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ArtifactSource {
    HemiCode { chain_id: u64, manifest: Address },
    Mirror { builder_type: u8, builder_id: B256 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactFailure {
    NotConfigured,
    EmptyManifest,
    /// Structural failure, permanent for the manifest address when read at or below the safe head.
    ManifestInvalid {
        at_or_below_safe: bool,
    },
    IdMismatch,
    ChunkInvalid {
        at_or_below_safe: bool,
    },
    /// The chunks assembled to bytes that do not hash to the manifest's own sha256.
    HashMismatch {
        at_or_below_safe: bool,
    },
    TooLarge,
    Endpoint,
    Budget,
    /// The operator artifact mirror does not have it (404 or 410): operator side, not the caller's.
    MirrorMissing,
    /// The operator artifact mirror served bytes that do not hash to the builder id: operator side.
    MirrorMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlResponse {
    Registered {
        job_key: B256,
    },
    /// The broker's account of a job, sent in answer to `EndJob`.
    ///
    /// A status-2 fetch sets at most one of three flags:
    /// - `operator_failure`: it failed for an operator-side reason — a transport error or connect
    ///   timeout, a non-2xx other than 404, a malformed answer, an operator budget or the spool
    ///   quota exhausted, the fetch deadline hitting a lane, pacer or concurrency wait;
    /// - `unanswerable`: every endpoint it was allowed to try answered that it lacks the block or
    ///   state (lagging or `null`) and at least two independent endpoints (distinct host and port)
    ///   said so, or the block is older than the source's pruning horizon; or every mirror answered
    ///   404 — a builder can ask for that on demand, so it is not the operator's failure;
    /// - `lagging_unconfirmed`: the endpoints tried answered that they lack the block or state (or
    ///   the block is above every head they report), but fewer than two independent ones did and the
    ///   block is within the pruning horizon — a node behind the chain answers exactly so, so the
    ///   requester is not blamed and the job is retried.
    ///
    /// A status-2 fetch with neither flag failed on its own cost (a timeout once the request was
    /// sent, or the fetch deadline while an endpoint worked on it). `fetch_in_flight_at_end` = a
    /// fetch was still being served when the job ended or its socket closed;
    /// `in_flight_operator_wait` = that fetch was then waiting on operator-side capacity or had
    /// already met an operator-side failure. `frames_after_exhaustion` counts fetch frames received
    /// after the job's builder-visible budget was spent; the broker closes the job's socket after
    /// [`MAX_FRAMES_AFTER_EXHAUSTION`].
    JobStats {
        job_key: B256,
        fetches: u32,
        fetch_bytes: u64,
        operator_failure: bool,
        unanswerable: bool,
        #[serde(default)]
        lagging_unconfirmed: bool,
        fetch_in_flight_at_end: bool,
        in_flight_operator_wait: bool,
        denied: u32,
        frames_after_exhaustion: u32,
    },
    /// The artifact is in the memfd sent with this frame. `sha256` is the broker's own hash of the
    /// bytes; `cached` = served from the broker's artifact cache, with no endpoint reads.
    Artifact {
        len: u64,
        sha256: B256,
        #[serde(default)]
        cached: bool,
    },
    ArtifactFailed {
        failure: ArtifactFailure,
    },
    SelfTest {
        ok: bool,
        checks: Vec<(SelfTestCheck, bool)>,
        /// The broker's [`CONTROL_VERSION`]; 0 from a broker built before it reported one.
        #[serde(default)]
        control_version: u32,
    },
    Error {
        code: ControlErrorCode,
    },
    /// One entry per `CheckProvisioned` source, in order.
    Provisioned {
        ok: Vec<bool>,
    },
    /// Interim answer to a `hemi-code` `FetchArtifact` (same id), sent after the manifest passed and
    /// before any chunk is read (plan §13.4 step 3): `length` bytes and `chunks` chunk reads (`chunks
    /// + 1` reads with the manifest). The broker waits for a `ChargeDecision`.
    ArtifactCharge {
        length: u64,
        chunks: u32,
    },
    /// `RefreshPrefixes` applied: the number of prefixes now in the floor.
    PrefixesRefreshed {
        count: u32,
    },
    /// The answer to `Version`: the broker's [`CONTROL_VERSION`].
    Version {
        control_version: u32,
    },
}

/// The broker's self-test checks (plan §10.3): a fixed set, no broker-supplied strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelfTestCheck {
    SeccompActive,
    NoNewPrivs,
    LandlockActive,
    SecretUnreadable,
    GpuNodeUnopenable,
    LoopbackDenied,
    MetadataDenied,
    Rfc1918Denied,
    OwnAddressDenied,
    ConnectedPrefixDenied,
    /// Every `evm-rpc` endpoint answered `eth_chainId` (asked up to three times): `false` says an
    /// endpoint did not answer, nothing about what the floor or the sandbox let through. A wrong
    /// answer is [`SelfTestCheck::EndpointsChainId`]'s.
    EndpointsReachable,
    /// The artifact endpoint did not answer `eth_chainId` with another chain's id (`true` too
    /// when it did not answer at all: that is [`SelfTestCheck::ArtifactEndpointReachable`]'s).
    ArtifactEndpointChainId,
    /// No `evm-rpc` endpoint answered `eth_chainId` with another chain's id than its configured
    /// one.
    EndpointsChainId,
    /// The artifact endpoint answered `eth_chainId` (asked up to three times).
    ArtifactEndpointReachable,
    /// Public mode only: every prefix of every role entry the floor admits (configured or from a
    /// DNS answer) is entirely global and reaches none of the host's addresses, its connected
    /// prefixes, the deny CIDRs or a DNS server.
    RoleEntriesPublic,
    /// Inside the broker: `socket(AF_INET)` and `socket(AF_INET6)` fail (it has no network of
    /// its own).
    InetSocketDenied,
    /// Inside the broker: `connect`, `bind`, `listen` and `accept4` fail with the filter's `EPERM`.
    ConnectDenied,
    /// Inside the broker: every socket option that re-routes a socket (an IPv6 routing header,
    /// IPv4 source routing, an interface, a next hop, a mark, a TTL) fails with the filter's
    /// `EPERM`, on fd -1 and on a socket the connector handed it, while `TCP_NODELAY` is let
    /// through.
    SocketOptionsDenied,
    /// The connector, asked by the broker over its socket for an endpoint index past the
    /// miner's configuration, refuses.
    ConnectorRefusesBadIndex,
    /// The miner's connector (checked in the miner): no endpoint admits an address outside its
    /// configured role entry or its current DNS answer.
    ConnectorRefusesUnconfigured,
    /// The miner's connector, public mode only: no endpoint admits loopback, the metadata
    /// service, RFC 1918 probes, the host's own addresses or its connected prefixes.
    ConnectorRefusesPrivate,
    /// The miner's connector: a malformed request is refused and ends the broker's session.
    ConnectorRefusesMalformed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlErrorCode {
    Malformed,
    UnknownJob,
    Busy,
    Internal,
    /// `RegisterJob` named a source this broker does not provision.
    NotProvisioned,
    /// `RegisterJob` for a job key that is already registered.
    DuplicateJob,
}

pub fn encode_control<T: Serialize>(msg: &T) -> Vec<u8> {
    serde_json::to_vec(msg).expect("control messages serialize")
}

pub fn decode_control<T: for<'de> Deserialize<'de>>(payload: &[u8]) -> Result<T, FrameError> {
    if payload.len() > MAX_CONTROL_BYTES as usize {
        return Err(FrameError::TooLarge {
            len: payload.len() as u32,
            max: MAX_CONTROL_BYTES,
        });
    }
    serde_json::from_slice(payload).map_err(|_| FrameError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The runner's build answer reads back as what it says, fields a later runner adds are
    /// skipped, and nothing else passes for one (another program, a runner that took the flag for a
    /// run's and failed with no answer, a line with no protocol number).
    #[test]
    fn a_runner_build_answer_reads_back_and_nothing_else_does() {
        let answer = runner_build_answer("0.1.0");
        assert_eq!(
            parse_runner_build(&answer),
            Some(RunnerBuild {
                protocol: RUNNER_PROTOCOL_VERSION,
                version: "0.1.0".into()
            })
        );
        assert_eq!(
            parse_runner_build(
                "zkminer-witness-builder engine=wasmtime runner-protocol=7 version=0.2.0\nmore"
            ),
            Some(RunnerBuild {
                protocol: 7,
                version: "0.2.0".into()
            })
        );
        for other in [
            "",
            "\n",
            "zkminer-prove-risc0 runner-protocol=1 version=0.1.0",
            "zkminer-witness-builder version=0.1.0",
            "zkminer-witness-builder runner-protocol=one version=0.1.0",
            "zkminer-witness-builder runner-protocol=1",
            "[runner] unknown flag --build",
        ] {
            assert_eq!(parse_runner_build(other), None, "{other:?}");
        }
    }

    #[test]
    fn frames_round_trip_and_cap_before_allocating() {
        let mut buf = Vec::new();
        write_frame(&mut buf, KIND_FETCH, &encode_fetch(3, b"{}")).unwrap();
        let (k, p) = read_frame(&mut &buf[..], 1024).unwrap();
        assert_eq!(k, KIND_FETCH);
        assert_eq!(decode_fetch(&p).unwrap(), (3, &b"{}"[..]));
        let mut huge = vec![KIND_FETCH];
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            read_frame(&mut &huge[..], 1024),
            Err(FrameError::TooLarge { .. })
        ));
        // EOF inside the payload is an error, not a short frame.
        let mut cut = Vec::new();
        write_frame(&mut cut, KIND_FETCH, &[1, 2, 3, 4, 5]).unwrap();
        cut.truncate(cut.len() - 2);
        assert!(matches!(
            read_frame(&mut &cut[..], 1024),
            Err(FrameError::Io(_))
        ));
    }

    #[test]
    fn a_maximal_legal_request_fits_its_frame() {
        let req = vec![b'x'; 65_536];
        let mut buf = Vec::new();
        write_frame(&mut buf, KIND_FETCH, &encode_fetch(0, &req)).unwrap();
        let (_, p) = read_frame(&mut &buf[..], fetch_frame_max(65_536)).unwrap();
        assert_eq!(decode_fetch(&p).unwrap().1.len(), 65_536);
        assert_eq!(
            fetch_frame_max(100),
            65_540,
            "small limits still allow the 64 KiB floor"
        );
        assert_eq!(fetch_result_frame_max(10), 11);
        assert!(
            matches!(decode_fetch_result(&[4]), Err(FrameError::Malformed)),
            "unknown status"
        );
        assert!(matches!(
            decode_fetch_result(&[]),
            Err(FrameError::Malformed)
        ));
    }

    #[test]
    fn summary_round_trip() {
        let s = BuilderSummary {
            exit_code: exit::FUEL,
            transient: true,
            fetches: 7,
            fetch_bytes: 99,
            fuel_used: 5,
            witness_bytes: 3,
            compile_ms: 1,
            run_ms: 2,
        };
        assert_eq!(BuilderSummary::decode(&s.encode()), Some(s));
        let mut b = s.encode();
        b[8] = 7;
        assert_eq!(BuilderSummary::decode(&b), None);
        let mut b = s.encode();
        b[10] = 1;
        assert_eq!(
            BuilderSummary::decode(&b),
            None,
            "reserved bytes must be zero"
        );
        let neg = BuilderSummary { exit_code: -9, ..s };
        assert_eq!(BuilderSummary::decode(&neg.encode()), Some(neg));
    }

    #[test]
    fn summary_pipe_with_and_without_the_marker() {
        let s = BuilderSummary {
            exit_code: exit::TRAP,
            fuel_used: FUEL_USED_UNKNOWN,
            ..Default::default()
        };
        let mut pipe = Vec::new();
        write_module_started(&mut pipe).unwrap();
        assert_eq!(pipe, [crate::abi::MODULE_STARTED_MARKER]);
        assert_eq!(
            decode_summary_pipe(&pipe),
            (true, None),
            "started, then died before the summary"
        );
        pipe.extend_from_slice(&s.encode());
        assert_eq!(pipe.len(), SUMMARY_PIPE_MAX_BYTES);
        assert_eq!(decode_summary_pipe(&pipe), (true, Some(s)));
        // A pre-pass or compile failure: the summary alone.
        assert_eq!(decode_summary_pipe(&s.encode()), (false, Some(s)));
        assert_eq!(decode_summary_pipe(&[]), (false, None));
        // Anything else is malformed, but a leading marker still counts.
        let mut twice = vec![crate::abi::MODULE_STARTED_MARKER; 2];
        twice.extend_from_slice(&s.encode());
        assert_eq!(decode_summary_pipe(&twice), (true, None));
        let mut trailing = s.encode().to_vec();
        trailing.push(crate::abi::MODULE_STARTED_MARKER);
        assert_eq!(decode_summary_pipe(&trailing), (false, None));
        assert_ne!(crate::abi::MODULE_STARTED_MARKER, BUILDER_SUMMARY_MAGIC[0]);
    }

    #[test]
    fn control_round_trip() {
        let m = ControlRequest::FetchArtifact {
            job_key: B256::repeat_byte(1),
            caller: Address::repeat_byte(2),
            source: ArtifactSource::HemiCode {
                chain_id: 743111,
                manifest: Address::repeat_byte(3),
            },
            builder_type: 1,
            expected_sha256: Some(B256::repeat_byte(4)),
            max_bytes: 1 << 22,
            held_lock: false,
        };
        let bytes = encode_control(&m);
        assert_eq!(decode_control::<ControlRequest>(&bytes).unwrap(), m);
        assert!(decode_control::<ControlRequest>(b"not json").is_err());
        let big = vec![b' '; MAX_CONTROL_BYTES as usize + 1];
        assert!(matches!(
            decode_control::<ControlRequest>(&big),
            Err(FrameError::TooLarge { .. })
        ));
        let st = ControlResponse::SelfTest {
            ok: false,
            checks: vec![(SelfTestCheck::LoopbackDenied, false)],
            control_version: CONTROL_VERSION,
        };
        assert_eq!(
            decode_control::<ControlResponse>(&encode_control(&st)).unwrap(),
            st
        );
        // A broker from before the version was reported: its answer still decodes, as version 0,
        // which no miner takes for its own.
        let old = br#"{"type":"self_test","ok":true,"checks":[["loopback_denied",true]]}"#;
        assert_eq!(
            decode_control::<ControlResponse>(old).unwrap(),
            ControlResponse::SelfTest {
                ok: true,
                checks: vec![(SelfTestCheck::LoopbackDenied, true)],
                control_version: 0,
            }
        );
        const _: () = assert!(CONTROL_VERSION != 0);
        assert!(decode_control::<ControlResponse>(
            br#"{"type":"self_test","ok":true,"checks":[["made_up",true]]}"#
        )
        .is_err());
    }

    /// A reader ends its channel on a frame over the limit, so a full `RefreshPrefixes` part must
    /// fit whatever its addresses: each in its longest spelling, the largest id and part number.
    #[test]
    fn a_full_refresh_part_fits_a_control_frame() {
        let longest: IpAddr = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap();
        assert_eq!(longest.to_string().len(), 39, "no IP address prints longer");
        for prefixes in [REFRESH_ENTRIES_PER_FRAME, REFRESH_ENTRIES_PER_FRAME / 2, 0] {
            let m = ControlMessage {
                id: u64::MAX,
                body: ControlRequest::RefreshPrefixes {
                    prefixes: vec![
                        IpPrefix {
                            addr: longest,
                            len: 128,
                        };
                        prefixes
                    ],
                    own_addresses: vec![longest; REFRESH_ENTRIES_PER_FRAME - prefixes],
                    part: u32::MAX,
                    more: true,
                },
            };
            let len = encode_control(&m).len();
            assert!(len <= MAX_CONTROL_BYTES as usize, "{prefixes}: {len}");
        }
        assert_eq!(MAX_REFRESH_ENTRIES % REFRESH_ENTRIES_PER_FRAME, 0);
    }

    #[test]
    fn control_messages_carry_ids() {
        let m = ControlMessage {
            id: 7,
            body: ControlRequest::CheckProvisioned {
                sources: vec![(B256::repeat_byte(1), vec![1, 2])],
            },
        };
        let bytes = encode_control(&m);
        assert_eq!(
            decode_control::<ControlMessage<ControlRequest>>(&bytes).unwrap(),
            m
        );
        let d = ControlMessage {
            id: 9,
            body: ControlRequest::ChargeDecision { proceed: false },
        };
        assert_eq!(
            decode_control::<ControlMessage<ControlRequest>>(&encode_control(&d)).unwrap(),
            d
        );
        let r = ControlMessage {
            id: 10,
            body: ControlRequest::RefreshPrefixes {
                prefixes: vec![IpPrefix {
                    addr: "192.0.2.0".parse().unwrap(),
                    len: 24,
                }],
                own_addresses: vec!["2001:db8::1".parse().unwrap()],
                part: 0,
                more: false,
            },
        };
        assert_eq!(
            decode_control::<ControlMessage<ControlRequest>>(&encode_control(&r)).unwrap(),
            r
        );
        // A refresh in one frame is written as it always was: no `part`, no `more`.
        let text = String::from_utf8(encode_control(&r)).unwrap();
        assert!(!text.contains("part") && !text.contains("more"), "{text}");
        let p = ControlMessage {
            id: 11,
            body: ControlRequest::RefreshPrefixes {
                prefixes: vec![],
                own_addresses: vec![],
                part: 3,
                more: true,
            },
        };
        assert_eq!(
            decode_control::<ControlMessage<ControlRequest>>(&encode_control(&p)).unwrap(),
            p
        );
        assert!(!IpPrefix {
            addr: "192.0.2.0".parse().unwrap(),
            len: 33
        }
        .is_valid());
        assert!(IpPrefix {
            addr: "::".parse().unwrap(),
            len: 128
        }
        .is_valid());
        for r in [
            ControlResponse::Provisioned {
                ok: vec![true, false],
            },
            ControlResponse::ArtifactCharge {
                length: 5,
                chunks: 1,
            },
            ControlResponse::Artifact {
                len: 3,
                sha256: B256::repeat_byte(2),
                cached: true,
            },
            ControlResponse::ArtifactFailed {
                failure: ArtifactFailure::MirrorMismatch,
            },
            ControlResponse::Error {
                code: ControlErrorCode::NotProvisioned,
            },
            ControlResponse::PrefixesRefreshed { count: 3 },
        ] {
            let m = ControlMessage { id: 1, body: r };
            assert_eq!(
                decode_control::<ControlMessage<ControlResponse>>(&encode_control(&m)).unwrap(),
                m
            );
        }
        // `cached` defaults to false; unknown envelope keys are refused.
        let a = br#"{"id":1,"body":{"type":"artifact","len":1,"sha256":"0x0202020202020202020202020202020202020202020202020202020202020202"}}"#;
        assert!(matches!(
            decode_control::<ControlMessage<ControlResponse>>(a)
                .unwrap()
                .body,
            ControlResponse::Artifact { cached: false, .. }
        ));
        assert!(decode_control::<ControlMessage<ControlRequest>>(
            br#"{"id":1,"body":{"type":"self_test"},"x":1}"#
        )
        .is_err());
    }
}
