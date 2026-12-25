//! The broker process (§10.1): one per host, spawned through the sandbox launcher into its own
//! cgroup with its control socket at fd 3 and its connector socket at fd 4. The miner talks to it
//! with [`BrokerClient`].
//!
//! # The connector (review r2 F5)
//!
//! The broker has no network of its own: its sandbox denies `socket`, `connect`, `bind`, `listen`
//! and `accept*`. Every TCP connection it uses is made here, in the miner, by
//! [`Connector`]: [`BrokerProcess::start`] loads the broker's config file **itself**
//! ([`BrokerConfig::load_for_connector`], in the miner's network mode, without reading keys),
//! builds the connector from that copy with the miner's `[egress] deny_cidrs` and facts options,
//! and serves the broker's requests on a socketpair created before `exec`. The broker can only
//! name an endpoint index; the connector resolves, admits (netguard's floor with the miner's facts)
//! and connects, and hands back the connected socket. A broker that breaks the protocol is cut off:
//! the socket is closed, the miner pages (`WITNESS-BROKER-CUT-OFF`) and kills the broker's cgroup,
//! and witness serving stops. So is a broker that breaks the control protocol ([`BrokerClient`]
//! raises it) or closes its connector socket and is still running
//! [`BROKER_EXIT_GRACE`] later (an honest one closes it only by exiting). When the session ends,
//! for any reason, the builder runners registered with the broker
//! ([`zkminer_witness_broker::client::RunnerCgroups`]) are killed too: a socket the broker passed
//! one over its job socket would outlive the broker in it.
//!
//! The broker runs in the miner's network mode and no other: [`BrokerProcess::start`] takes the
//! miner's config and passes `--dev-private-network` exactly when its
//! [`ZkMinerConfig::net_mode`] is [`NetMode::DevPrivate`] (`[dev] private_network`, never on
//! mainnet). The broker's config file has no key for it.
//!
//! The broker cannot read the host's interfaces or routes once sandboxed, so the miner keeps its
//! second-layer view current: every [`BROKER_FACTS_REFRESH_EVERY`] it gathers netguard's facts with
//! its own `[egress]` options and, when they changed (and once at start), sends them with
//! `RefreshPrefixes` (every prefix they refuse plus the miner's `[egress] deny_cidrs`, and the own
//! addresses, public NAT ones included). The broker unions them with what it read at startup.
//! A list too long for one control frame is sent in several, unchanged. One longer than the broker
//! takes ([`MAX_REFRESH_ENTRIES`]: a routing table with thousands of routes off the default path, a
//! flood of router advertisements) is not sent and never trimmed: the broker is told to refuse
//! every address instead (`PAGE: WITNESS-BROKER-FACTS`), so no builder fetch goes out until the
//! host's list is shorter. The connector, in the miner, admits with the full facts either way.

use std::io::{BufRead, BufReader};
#[cfg(unix)]
use std::os::fd::AsFd;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::Path;
#[cfg(unix)]
use std::process::{Child, Command, Stdio};
#[cfg(unix)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use zkminer_config::ZkMinerConfig;
use zkminer_netguard::NetMode;
use zkminer_witness::ipc::{IpPrefix, MAX_REFRESH_ENTRIES};
#[cfg(unix)]
use zkminer_witness::ipc::{BROKER_CONNECTOR_FD, BROKER_CONTROL_FD};
use zkminer_witness_broker::client::{BrokerClient, ClientError, SelfTestResult};
use zkminer_witness_broker::connector::{Connector, SessionEnd};
use zkminer_witness_broker::egress::sanitize_log;
use zkminer_witness_broker::BrokerConfig;
#[cfg(unix)]
use zkminer_witness_sandbox::{prepare_command, Cgroup, CgroupSpec};

use crate::spawner::Spawner;

/// Threads the broker may run (its main thread, 4 runtime workers, ≤ 8 blocking threads) plus slack.
pub const BROKER_PIDS_MAX: u32 = 32;
/// The broker's CPU weight on Windows (a job object's 1–9 scale, 5 a normal process's): the builder
/// runner's. An honest broker mostly waits on its endpoints; one taken over by what it parses gets
/// this share of a busy CPU and no more, however many threads it runs at whatever priority. On
/// Linux its cgroup keeps the default weight, and `pids.max` bounds what it can run.
#[cfg(windows)]
pub const BROKER_CPU_WEIGHT_WINDOWS: u32 = 2;
/// Longest broker log line forwarded to the miner's log.
const MAX_LOG_LINE: usize = 2_048;

/// Each line of `r` (at most [`MAX_LOG_LINE`] bytes of it kept, the rest of a longer one dropped up
/// to its newline) passed to `f`, until `r` ends: the broker is not trusted, and a reader that
/// buffered up to a newline would hold whatever it wrote without one.
fn bounded_lines(r: impl std::io::Read, mut f: impl FnMut(&[u8])) {
    let mut r = BufReader::new(r);
    let mut line = Vec::with_capacity(MAX_LOG_LINE);
    loop {
        let buf = match r.fill_buf() {
            Ok(b) if !b.is_empty() => b,
            _ => break,
        };
        let newline = buf.iter().position(|&b| b == b'\n');
        let chunk = &buf[..newline.unwrap_or(buf.len())];
        let room = MAX_LOG_LINE.saturating_sub(line.len());
        line.extend_from_slice(&chunk[..chunk.len().min(room)]);
        let used = newline.map_or(buf.len(), |i| i + 1);
        r.consume(used);
        if newline.is_some() {
            f(&line);
            line.clear();
        }
    }
    if !line.is_empty() {
        f(&line);
    }
}
/// The most broker log the miner forwards to its own log in one [`LOG_BUDGET_WINDOW`], each line
/// counted with [`LOG_LINE_OVERHEAD`]: the broker is not trusted, the miner's log files have no
/// size cap of their own, and a broker that wrote without end would fill the filesystem they
/// share with the journal. An honest broker under a hostile builder writes a few lines per fetch.
const LOG_BUDGET_BYTES: usize = 256 << 10;
const LOG_BUDGET_WINDOW: Duration = Duration::from_secs(60);
/// What a forwarded line costs besides its own bytes (the miner's timestamp and target), so that
/// empty lines are not free.
const LOG_LINE_OVERHEAD: usize = 64;

/// The byte budget of the broker's forwarded log lines.
#[derive(Debug)]
struct LogBudget {
    window_started: std::time::Instant,
    used: usize,
    dropped: u64,
}

impl LogBudget {
    fn new(now: std::time::Instant) -> Self {
        Self {
            window_started: now,
            used: 0,
            dropped: 0,
        }
    }

    /// Whether a line of `len` bytes read at `now` is forwarded; and, when a window in which
    /// lines were dropped ended before it, the bytes that window dropped.
    fn take(&mut self, len: usize, now: std::time::Instant) -> (bool, Option<u64>) {
        let mut ended = None;
        if now.duration_since(self.window_started) >= LOG_BUDGET_WINDOW {
            ended = Some(self.dropped).filter(|d| *d > 0);
            *self = Self::new(now);
        }
        let cost = len + LOG_LINE_OVERHEAD;
        if self.used + cost <= LOG_BUDGET_BYTES {
            self.used += cost;
            (true, ended)
        } else {
            self.dropped += len as u64;
            (false, ended)
        }
    }
}

/// Each line of the broker's log `r` ([`bounded_lines`]) to `forward`, within [`LogBudget`]; what a
/// minute dropped is reported once to `suppressed`, when the next minute's first line arrives or
/// the log ends.
fn budgeted_lines(
    r: impl std::io::Read,
    mut now: impl FnMut() -> std::time::Instant,
    mut forward: impl FnMut(&[u8]),
    mut suppressed: impl FnMut(u64),
) {
    let mut budget = LogBudget::new(now());
    bounded_lines(r, |line| {
        let (forwarded, ended) = budget.take(line.len(), now());
        if let Some(dropped) = ended {
            suppressed(dropped);
        }
        if forwarded {
            forward(line);
        }
    });
    if budget.dropped > 0 {
        suppressed(budget.dropped);
    }
}

/// Forwards the broker's log `r` to the miner's (sanitized, target `zkminer::broker`), at most
/// [`LOG_BUDGET_BYTES`] a minute.
fn forward_broker_log(r: impl std::io::Read) {
    budgeted_lines(
        r,
        std::time::Instant::now,
        |line| {
            tracing::info!(target: "zkminer::broker", "{}", sanitize_log(line, MAX_LOG_LINE));
        },
        |dropped| {
            tracing::warn!(
                target: "zkminer::broker",
                "{dropped} bytes of the witness broker's log were dropped: it wrote more than {} KiB within a minute",
                LOG_BUDGET_BYTES >> 10
            );
        },
    );
}

/// Makes each broker's cgroup name unique within the delegated root (one broker per miner, but tests
/// run several in one process).
#[cfg(unix)]
static BROKER_SEQ: AtomicU64 = AtomicU64::new(0);
/// How often the miner re-reads the host's facts for the broker (see the module doc).
pub const BROKER_FACTS_REFRESH_EVERY: Duration = Duration::from_secs(5);

pub struct BrokerProcess {
    #[cfg(unix)]
    child: Child,
    #[cfg(unix)]
    cgroup: Option<Cgroup>,
    /// Windows: the broker in its AppContainer and job object (dropping the last reference kills it).
    #[cfg(windows)]
    child: Arc<zkminer_witness_winsandbox::SandboxedChild>,
    /// Windows: ends the broker log thread's read once the broker is gone.
    #[cfg(windows)]
    log_stop: Option<crate::winio::StopReads>,
    /// Windows: the broker's memory cap, and whether its end for being over it was logged.
    #[cfg(windows)]
    memory: (u64, bool),
    pub client: Arc<BrokerClient>,
    /// The miner's connector: every connection the broker uses.
    pub connector: Arc<Connector>,
    /// The strictest `[[evm_rpc]] head_fresh_secs` of its file: the broker judges a node at the
    /// chain's head when its latest block is within this of this host's clock, so the miner holds
    /// witness jobs back while the clock is off by more (`DEFAULT_HEAD_FRESH_SECS` with none).
    pub head_fresh: Duration,
    session: Option<tokio::task::JoinHandle<SessionEnd>>,
    cut: Arc<std::sync::atomic::AtomicBool>,
    refresher: Option<tokio::task::JoinHandle<()>>,
}

/// The smallest `head_fresh` of `cfg`'s `[[evm_rpc]]` endpoints ([`BrokerProcess::head_fresh`]).
pub fn strictest_head_fresh(cfg: &BrokerConfig) -> Duration {
    cfg.evm_rpc
        .iter()
        .map(|e| e.head_fresh)
        .min()
        .unwrap_or(Duration::from_secs(
            zkminer_witness_broker::config::DEFAULT_HEAD_FRESH_SECS,
        ))
}

/// §11.1: the broker refuses every endpoint on its `chain_rpc_host`, which only keeps the builder's
/// and the artifact reader's traffic off the miner's chain RPC if it is that RPC's host. So the file's
/// value must be the host of this miner's own `[chain] rpc_url`; anything else refuses the start.
/// Developer mode (`[dev] private_network`, never on a production chain) only warns: its tests run
/// the chain and the broker's endpoints on one loopback host.
pub fn check_chain_rpc_host(broker: &BrokerConfig, miner: &ZkMinerConfig) -> Result<()> {
    let ours = zkminer_witness_broker::config::chain_rpc_host_of(&miner.chain.rpc_url)
        .context("[chain] rpc_url names no host")?;
    if broker.chain_rpc_host == ours {
        return Ok(());
    }
    if miner.net_mode() == NetMode::DevPrivate {
        tracing::warn!(
            "{}: the broker's chain_rpc_host {:?} is not [chain] rpc_url's host {ours:?}, so its endpoints may share \
             the miner's chain RPC",
            zkminer_netguard::DEV_MODE_BANNER,
            broker.chain_rpc_host
        );
        return Ok(());
    }
    anyhow::bail!(
        "its chain_rpc_host is {:?}, but this miner's [chain] rpc_url is on {ours:?}: set chain_rpc_host = {ours:?} \
         (the broker refuses endpoints on the miner's chain-RPC host, and only that host)",
        broker.chain_rpc_host
    )
}

/// A directory the broker's `spool_dir` must keep apart from, as a running miner knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct KeptApart {
    /// In the operator's words, for the refusal.
    what: String,
    dir: std::path::PathBuf,
    /// Whether a spool inside it is refused too (always one that is it, or holds it).
    inside_too: bool,
}

/// The directories a running miner keeps the broker's spool apart from: its own directory
/// (`~/.zkminer`), the retention store and the segment directory and every temporary directory
/// (a spool that is one, holds one or lies inside one is refused), and the directories of its
/// configuration file and of its key file (a spool that is one or holds one).
fn kept_apart(miner: &ZkMinerConfig, miner_config: &Path) -> Vec<KeptApart> {
    let kept = |what: &str, dir: &Path, inside_too| KeptApart {
        what: what.to_string(),
        dir: dir.to_path_buf(),
        inside_too,
    };
    let mut v = vec![kept(
        "the miner's own directory",
        &ZkMinerConfig::default_dir(),
        true,
    )];
    // The directory of a file as the miner opens it: a relative name from where it was started.
    let dir_of = |file: &Path| {
        let file = std::path::absolute(file).ok()?;
        file.parent().map(Path::to_path_buf)
    };
    if let Some(dir) = dir_of(miner_config) {
        v.push(kept(
            "the directory of the miner's configuration file",
            &dir,
            false,
        ));
    }
    if let Some(dir) = miner
        .wallet
        .key_file_path
        .as_deref()
        .and_then(|file| dir_of(Path::new(file)))
    {
        v.push(kept("the directory of the miner's key file", &dir, false));
    }
    if let Some(r) = &miner.retention {
        v.push(kept("the retention store ([retention] dir)", &r.dir, true));
        v.push(kept(
            "the segment directory ([retention] segment_dir)",
            &r.segment_dir,
            true,
        ));
    }
    let mut temp = vec![std::env::temp_dir()];
    if cfg!(unix) {
        temp.extend(["/tmp", "/var/tmp", "/dev/shm"].map(std::path::PathBuf::from));
    } else if let Some(root) = std::env::var_os("SystemRoot") {
        temp.push(Path::new(&root).join("Temp"));
    }
    for dir in temp {
        v.push(kept("a temporary directory", &dir, true));
    }
    v
}

/// A place for the broker's spool that no miner refuses, for the refusal to name: not beside
/// the broker's configuration file, which may itself be in the miner's own directory. On Windows
/// below this account's own local application data (the broker's start makes it this account's
/// alone), not below `C:\ProgramData`, whose folders every local user may add files and folders
/// to: another account could keep the broker's own directory there taken, and the broker would
/// never start.
fn spool_example() -> std::path::PathBuf {
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Users\<account>\AppData\Local"))
            .join("zkminer-broker")
            .join("spool")
    }
    #[cfg(not(windows))]
    {
        std::path::PathBuf::from("/var/lib/zkminer-broker/spool")
    }
}

/// Why `spool_dir` is refused among `kept`, in the operator's words; `None` when it stands apart
/// from all of them.
fn spool_dir_refusal(spool_dir: &Path, kept: &[KeptApart]) -> Option<String> {
    use zkminer_witness_broker::config::{dir_overlap, DirOverlap};
    kept.iter().find_map(|k| {
        let how = match dir_overlap(spool_dir, &k.dir)? {
            DirOverlap::Same => "is",
            DirOverlap::Contains => "contains",
            DirOverlap::Inside if k.inside_too => "is inside",
            DirOverlap::Inside => return None,
        };
        Some(format!(
            "spool_dir {} {how} {} ({}): the witness broker, which parses what requesters and \
             endpoints send, writes below spool_dir. Give it a directory of its own that holds \
             nothing else, outside the miner's directories ({} included) and off the temporary \
             directories (for example {}), and set spool_dir to it",
            spool_dir.display(),
            k.what,
            k.dir.display(),
            ZkMinerConfig::default_dir().display(),
            spool_example().display()
        ))
    })
}

/// Windows: why the reach of other accounts refuses the broker's spool `spool_dir`, or `None`. One
/// that another account may add a file or a folder to (a folder made below `C:\ProgramData`, or
/// made there first by that account) lets it keep the broker's own directory in it taken before
/// every start, so the broker never starts and witness serving stays off, or put a link where that
/// directory is made. Read from the spool's access list, as the retention store's is.
#[cfg(windows)]
fn spool_dir_exposure(spool_dir: &Path) -> Result<Option<String>> {
    use zkminer_prover::windows_account::{principal_name, tree_access};
    let own = zkminer_config::wallet::current_user_sid().context("this account's SID")?;
    let (writers, _) = tree_access(spool_dir, &own).with_context(|| {
        format!(
            "the access list of the broker's spool {}",
            spool_dir.display()
        )
    })?;
    if writers.is_empty() {
        return Ok(None);
    }
    let who: Vec<String> = writers.iter().map(|sid| principal_name(sid)).collect();
    Ok(Some(format!(
        "the broker's spool {dir} lets {who} add files and folders in it: another account could \
         keep the broker's own directory there taken, and witness serving would stay off. Set \
         spool_dir to a directory of this account's own (for example {example}, which the miner \
         makes this account's alone), or make this one so: `icacls \"{dir}\" /inheritance:r \
         /grant:r *{own}:(OI)(CI)F *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F` (as an \
         administrator if this account does not own it)",
        dir = spool_dir.display(),
        who = who.join(", "),
        example = spool_example().display(),
    )))
}

/// What a running miner refuses of the broker file's `spool_dir` before it starts the broker
/// (besides what every load of the file refuses, `zkminer_witness_broker::config`): a spool that
/// is, holds or lies inside the miner's own directory, the retention store, the segment directory
/// or a temporary directory, or that is or holds the directory of the miner's configuration file
/// or key file ([`kept_apart`]). `zkminer simulate` does not come here: it never uses the
/// operator's `spool_dir`, each of its brokers gets a directory of the run's own.
///
/// On Windows it first takes back what an earlier build granted the broker's sandbox on a whole
/// `spool_dir`, wherever that grant would still reach something now ([`stale_grant_dirs`]),
/// also when the file or its `spool_dir` is refused. Where that cannot be done on the directory of
/// the broker file or of a key file it names, or one above them, the broker is not started: holding
/// such a grant it could rewrite the file the miner reads to know what to grant it. And a
/// `spool_dir` another account can add to is refused ([`spool_dir_exposure`]).
pub fn check_spool_dir(
    broker_config: &Path,
    miner: &ZkMinerConfig,
    miner_config: &Path,
) -> Result<()> {
    let kept = kept_apart(miner, miner_config);
    let cfg = BrokerConfig::load_for_connector(broker_config, miner.net_mode())
        .with_context(|| format!("the broker config {}", broker_config.display()));
    #[cfg(windows)]
    {
        let failed = clear_stale_grants(&stale_grant_dirs(
            broker_config,
            &kept,
            cfg.as_ref().ok().map(|c| c.spool_dir.as_path()),
        ));
        if let Some(why) = own_file_failure(failed, &broker_file_dirs(broker_config)) {
            anyhow::bail!(
                "the broker config {}: {why}. A broker holding such a grant could rewrite its own \
                 configuration, so it is not started until it is removed",
                broker_config.display()
            );
        }
    }
    let cfg = cfg?;
    if let Some(why) = spool_dir_refusal(&cfg.spool_dir, &kept) {
        anyhow::bail!("the broker config {}: {why}", broker_config.display());
    }
    #[cfg(windows)]
    if cfg.spool_dir.exists() {
        if let Some(why) = spool_dir_exposure(&cfg.spool_dir)? {
            anyhow::bail!("the broker config {}: {why}", broker_config.display());
        }
    }
    Ok(())
}

/// Windows: of the directories whose old grant could not be checked or taken back (`failed`: each
/// with what to do), the first that is one of `own_files` ([`broker_file_dirs`]), whose text refuses
/// the broker's start. A failure elsewhere is only said ([`clear_stale_grants`]).
#[cfg(windows)]
fn own_file_failure(
    failed: Vec<(std::path::PathBuf, String)>,
    own_files: &[std::path::PathBuf],
) -> Option<String> {
    failed
        .into_iter()
        .find_map(|(dir, why)| own_files.contains(&dir).then_some(why))
}

/// Windows: the directories of the broker file and of the key files it names, each with every
/// directory above it: where a grant to the broker's sandbox would let it rewrite them.
#[cfg(windows)]
fn broker_file_dirs(broker_config: &Path) -> Vec<std::path::PathBuf> {
    let parent = |file: &Path| {
        std::path::absolute(file)
            .ok()
            .and_then(|f| f.parent().map(Path::to_path_buf))
    };
    let mut out: Vec<std::path::PathBuf> = Vec::new();
    let files = std::iter::once(broker_config.to_path_buf())
        .chain(broker_key_files(broker_config).unwrap_or_default());
    for dir in files.filter_map(|f| parent(&f)) {
        for at in dir.ancestors() {
            if !out.iter().any(|seen| seen == at) {
                out.push(at.to_path_buf());
            }
        }
    }
    out
}

/// Windows: where a grant an earlier build made on all of `spool_dir` would still matter, each
/// with every directory above it (an earlier `spool_dir` may have been any of them): the
/// `spool_dir` named now, the directories the spool is kept apart from (`kept`: the miner's own,
/// its configuration's and key file's, the retention store, the segment directory, the temporary
/// directories), and the directories of the broker file and of the key files it names (a broker
/// that could write there could rewrite the file the miner reads to know what to grant it).
#[cfg(windows)]
fn stale_grant_dirs(
    broker_config: &Path,
    kept: &[KeptApart],
    spool_dir: Option<&Path>,
) -> Vec<std::path::PathBuf> {
    let parent = |file: &Path| {
        std::path::absolute(file)
            .ok()
            .and_then(|f| f.parent().map(Path::to_path_buf))
    };
    let mut named: Vec<std::path::PathBuf> = spool_dir.map(Path::to_path_buf).into_iter().collect();
    named.extend(kept.iter().map(|k| k.dir.clone()));
    named.extend(parent(broker_config));
    named.extend(
        broker_key_files(broker_config)
            .unwrap_or_default()
            .iter()
            .filter_map(|f| parent(f)),
    );
    let mut out: Vec<std::path::PathBuf> = Vec::new();
    for dir in named {
        let Ok(dir) = std::path::absolute(&dir) else {
            continue;
        };
        for at in dir.ancestors() {
            // Every walk goes up to the root: what is above one already listed is listed too.
            if out.iter().any(|seen| seen == at) {
                break;
            }
            out.push(at.to_path_buf());
        }
    }
    out
}

/// Windows: takes back from each of `dirs` what an earlier build granted the broker's sandbox
/// there ([`revoke_own_grant`]), saying so. One that cannot be checked is named, with the command
/// that removes such a grant by hand, and returned with that text (the caller refuses where it
/// matters: [`check_spool_dir`]).
#[cfg(windows)]
fn clear_stale_grants(dirs: &[std::path::PathBuf]) -> Vec<(std::path::PathBuf, String)> {
    use zkminer_witness_winsandbox as ws;
    let sid = match ws::container_sid(ws::Role::Broker) {
        Ok(sid) => sid,
        Err(e) => {
            // The broker's own start needs it too, and fails on it.
            tracing::warn!(
                "could not check for access an earlier build granted the witness broker's \
                 sandbox: its capability SID ({e})"
            );
            return Vec::new();
        }
    };
    let mut failed = Vec::new();
    for dir in dirs {
        match revoke_own_grant(dir, sid.as_psid()) {
            Ok(false) => {}
            Ok(true) => tracing::warn!(
                "removed the access an earlier build granted the witness broker's sandbox to {} \
                 and everything below it",
                dir.display()
            ),
            Err(e) => {
                let why = format!(
                    "could not check {} for access an earlier build granted the witness broker's \
                     sandbox ({e}): remove any there by hand with `icacls \"{}\" /remove:g *{}`",
                    dir.display(),
                    dir.display(),
                    sid.to_string_sid()
                );
                tracing::warn!("{why}");
                failed.push((dir.clone(), why));
            }
        }
    }
    failed
}

/// Windows: removes the allow entries `sid` has on `dir` itself, and with them what everything
/// below inherited from them; `false` when it has none of its own there, which is the usual case
/// and writes nothing (an entry inherited from a directory above is that directory's). Also
/// `false` for a directory that is not there, and for one whose access list this account cannot
/// read: an earlier build, running as this account, read the list before it wrote one.
///
/// An earlier build granted the broker's role capability all of `spool_dir`, read and write,
/// inherited by everything below. A grant persists and the capability is the same at every
/// start, so a broker of this build would still hold whatever else `spool_dir` holds beside its
/// own directory. `SetNamedSecurityInfoW` takes the inherited entries off what is below too.
#[cfg(windows)]
fn revoke_own_grant(dir: &Path, sid: windows_sys::Win32::Security::PSID) -> std::io::Result<bool> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::{
        DeleteAce, EqualSid, GetAce, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        DACL_SECURITY_INFORMATION, INHERITED_ACE, PSECURITY_DESCRIPTOR, PSID,
    };
    // advapi32's own, as `zkminer-witness-winsandbox` calls them for its grants: the features
    // this crate builds windows-sys with do not have them.
    #[link(name = "advapi32")]
    extern "system" {
        fn GetNamedSecurityInfoW(
            name: *const u16,
            object_type: i32,
            information: u32,
            owner: *mut PSID,
            group: *mut PSID,
            dacl: *mut *mut ACL,
            sacl: *mut *mut ACL,
            descriptor: *mut PSECURITY_DESCRIPTOR,
        ) -> u32;
        fn SetNamedSecurityInfoW(
            name: *const u16,
            object_type: i32,
            information: u32,
            owner: PSID,
            group: PSID,
            dacl: *const ACL,
            sacl: *const ACL,
        ) -> u32;
    }
    const SE_FILE_OBJECT: i32 = 1;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    const ERROR_PATH_NOT_FOUND: u32 = 3;
    const ERROR_ACCESS_DENIED: u32 = 5;

    let name: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: plain FFI; `descriptor` is LocalFree'd below and `dacl` points into it.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    match rc {
        0 => {}
        // Not made yet: nothing was ever granted on it. Not readable: nor could it be granted.
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_ACCESS_DENIED => return Ok(false),
        _ => return Err(std::io::Error::from_raw_os_error(rc as i32)),
    }
    let mut removed = false;
    let mut failed = None;
    // SAFETY: `dacl` is the descriptor's own access list (null: it has none, and nothing to
    // remove), which is this call's copy to edit; every entry is read through `GetAce`, by its
    // header first, and only an allow entry is read as one. An entry removed moves the next one
    // to its index.
    let rc = unsafe {
        let mut i = 0u32;
        while !dacl.is_null() && i < u32::from((*dacl).AceCount) {
            let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
            let own_allow = GetAce(dacl, i, &mut ace) != 0 && !ace.is_null() && {
                let header = &*ace.cast::<ACE_HEADER>();
                header.AceType == ACCESS_ALLOWED_ACE_TYPE
                    && u32::from(header.AceFlags) & INHERITED_ACE == 0
                    && EqualSid(
                        std::ptr::addr_of_mut!((*ace.cast::<ACCESS_ALLOWED_ACE>()).SidStart).cast(),
                        sid,
                    ) != 0
            };
            if !own_allow {
                i += 1;
            } else if DeleteAce(dacl, i) != 0 {
                removed = true;
            } else {
                failed = Some(std::io::Error::last_os_error());
                break;
            }
        }
        let rc = if removed && failed.is_none() {
            SetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            )
        } else {
            0
        };
        LocalFree(descriptor as _);
        rc
    };
    if let Some(e) = failed {
        return Err(e);
    }
    if rc != 0 {
        return Err(std::io::Error::from_raw_os_error(rc as i32));
    }
    Ok(removed)
}

/// Windows: makes the broker's own directory `work` (inside `spool_dir`) anew, with an ACL of this
/// account alone, for the grant to the broker's AppContainer that follows. Whatever has that name
/// is removed first, as itself: an empty directory, or a link (never what it names). So the grant
/// lands on a directory this call made, not on one somebody put there, and not on the target of a
/// junction. A directory that still holds something is what an earlier broker left there: spool
/// files of one that ran when the PC stopped without shutting down (they are deleted when a broker
/// closes them, which it never did), or whatever a compromised broker put there to keep the next
/// one from starting. It is moved aside whole, beside it, for the operator to look at, and its new
/// name returned (`None` when nothing was there); one that cannot be moved (a file in it still
/// open: a broker of this directory still runs) is refused. Anything else there (a file) is
/// the operator's to look at.
#[cfg(windows)]
fn fresh_work_dir(work: &Path) -> Result<Option<std::path::PathBuf>> {
    const ERROR_DIR_NOT_EMPTY: i32 = 145;
    let mut aside = None;
    match std::fs::remove_dir(work) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        // A link is removed as itself above, whatever it names: this is a directory with entries.
        Err(e) if e.raw_os_error() == Some(ERROR_DIR_NOT_EMPTY) => {
            let moved = set_aside(work).map_err(|e| {
                anyhow::anyhow!(
                    "it holds what an earlier broker left, and it could not be moved aside ({e}): a \
                     broker of this spool_dir may still be running; if none is, move it away"
                )
            })?;
            aside = Some(moved);
        }
        Err(e) => anyhow::bail!(
            "it exists and could not be removed ({e}): it must be a directory; move it away"
        ),
    }
    if !zkminer_config::wallet::create_private_dir(work)? {
        anyhow::bail!("something made it again while the miner was making it");
    }
    let meta = std::fs::symlink_metadata(work)?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        anyhow::bail!("it is not a plain directory");
    }
    Ok(aside)
}

/// Windows: takes the grant of the broker capability `sid` back from the directory `aside` (one
/// [`fresh_work_dir`] moved aside) and from everything below that inherited it.
#[cfg(windows)]
fn close_aside(aside: &Path, sid: windows_sys::Win32::Security::PSID) -> std::io::Result<()> {
    revoke_own_grant(aside, sid).map(drop)
}

/// Windows: renames the directory `dir` to a name beside it that nothing has yet,
/// `<name>.left-<unix seconds>` (then `-1`, `-2`, …), and returns it. Nothing is overwritten: a
/// name taken meanwhile is skipped.
#[cfg(windows)]
fn set_aside(dir: &Path) -> std::io::Result<std::path::PathBuf> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::MoveFileExW;
    const ERROR_FILE_EXISTS: i32 = 80;
    const ERROR_ALREADY_EXISTS: i32 = 183;
    let wide = |p: &std::ffi::OsStr| p.encode_wide().chain([0]).collect::<Vec<u16>>();
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let from = wide(dir.as_os_str());
    for n in 0..64u32 {
        let mut name = dir.as_os_str().to_owned();
        name.push(format!(".left-{secs}"));
        if n > 0 {
            name.push(format!("-{n}"));
        }
        // SAFETY: two NUL-terminated paths; no flag, so an existing name is never replaced.
        if unsafe { MoveFileExW(from.as_ptr(), wide(&name).as_ptr(), 0) } != 0 {
            return Ok(name.into());
        }
        let e = std::io::Error::last_os_error();
        if !matches!(
            e.raw_os_error(),
            Some(ERROR_FILE_EXISTS | ERROR_ALREADY_EXISTS)
        ) {
            return Err(e);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "64 names beside it are taken",
    ))
}

impl BrokerProcess {
    /// Spawns the broker with its config file `config`, in the network mode of `miner` (the miner's
    /// own config: [`ZkMinerConfig::net_mode`]), and serves its connector. Must be called inside a
    /// tokio runtime (the client and the connector are async). In public mode a config with an
    /// endpoint that is not on the public internet is refused here, by the miner's own load, before
    /// anything is spawned (and the broker would refuse it too, exiting with status 2); so is one
    /// whose `chain_rpc_host` is not this miner's chain RPC host ([`check_chain_rpc_host`]).
    #[cfg(unix)]
    pub fn start(
        spawner: &Spawner,
        binary: &Path,
        config: &Path,
        cgroup_root: &Path,
        memory_bytes: u64,
        miner: &ZkMinerConfig,
    ) -> Result<Self> {
        let net_mode = miner.net_mode();
        let facts_options = miner.egress_facts_options()?;
        let miner_deny = miner.egress_deny()?;
        if net_mode == NetMode::DevPrivate {
            tracing::warn!(
                "{}: the witness broker's endpoints may be on the local network",
                zkminer_netguard::DEV_MODE_BANNER
            );
        }
        // The connector's only source: the operator's file as the miner reads it, in the miner's
        // mode. Nothing the broker says ever reaches it.
        let broker_cfg = BrokerConfig::load_for_connector(config, net_mode)
            .with_context(|| format!("the broker config {}", config.display()))?;
        check_chain_rpc_host(&broker_cfg, miner)
            .with_context(|| format!("the broker config {}", config.display()))?;
        // Before a key file of it is opened to the broker: none may be the miner's own secret.
        check_key_files(config, miner)?;
        let connector = Connector::for_miner(&broker_cfg, &miner_deny, facts_options.clone())
            .context("the broker's connector")?;
        let artifact_fetch = broker_cfg.timeouts.artifact_fetch();
        let head_fresh = strictest_head_fresh(&broker_cfg);
        drop(broker_cfg);
        let cgroup = Cgroup::create(
            cgroup_root,
            &CgroupSpec {
                name: format!("broker-{}", BROKER_SEQ.fetch_add(1, Ordering::Relaxed)),
                memory_max: memory_bytes,
                pids_max: BROKER_PIDS_MAX,
                cpu_max: None,
                cpu_weight: 100,
            },
        )
        .context("creating the broker's cgroup")?;
        let (miner_end, broker_end) = UnixStream::pair().context("control socketpair")?;
        let (connector_end, broker_connector_end) =
            UnixStream::pair().context("connector socketpair")?;
        // Absolute: the sandbox launcher starts the broker in `/`.
        let binary = std::path::absolute(binary).context("the broker binary's path")?;
        let config = std::path::absolute(config).context("the broker config's path")?;
        let (spawned, cgroup) = spawner
            .run(move || {
                let mut cmd = Command::new(&binary);
                cmd.arg("--config")
                    .arg(&config)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped());
                if net_mode == NetMode::DevPrivate {
                    cmd.arg("--dev-private-network");
                }
                cmd.env_clear();
                let child = prepare_command(
                    &mut cmd,
                    &cgroup,
                    &[
                        (broker_end.as_fd(), BROKER_CONTROL_FD),
                        (broker_connector_end.as_fd(), BROKER_CONNECTOR_FD),
                    ],
                )
                .map_err(std::io::Error::other)
                .and_then(|()| cmd.spawn());
                drop(broker_end);
                drop(broker_connector_end);
                (child, cgroup)
            })
            .context("the spawner thread")?;
        let mut child = spawned.context("spawning the broker")?;
        if let Some(stderr) = child.stderr.take() {
            std::thread::Builder::new()
                .name("broker-log".into())
                .spawn(move || forward_broker_log(stderr))
                .ok();
        }
        let client = Arc::new(
            BrokerClient::new(miner_end)
                .context("broker client")?
                .with_artifact_fetch_timeout(artifact_fetch),
        );
        connector.warm_up();
        let cgroup_dir = cgroup.path().to_path_buf();
        let cut = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let session = tokio::spawn({
            let (connector, cut, runners) =
                (connector.clone(), cut.clone(), client.runners().clone());
            let violated = client.violated();
            let client = client.clone();
            async move {
                // The connector serves a broker only once its control version has passed: one of
                // another build is served nothing (its self-test fails with what to install, not
                // as a breach), and one that breaks the protocol meanwhile is cut off below.
                let serve = async move {
                    if version_passed(&client).await {
                        connector.serve(connector_end).await
                    } else {
                        std::future::pending().await
                    }
                };
                tokio::pin!(serve);
                // A broker that broke the control protocol (review r3 W1) is cut off as one that
                // broke the connector's.
                let (end, violation) = tokio::select! {
                    end = &mut serve => (Some(end), None),
                    why = violated => (None, Some(why)),
                };
                let why = match (&end, violation) {
                    (_, Some(v)) => Some(format!("it broke the control protocol: {v}")),
                    (Some(SessionEnd::CutOff(why)), None) => Some(why.to_string()),
                    // An honest broker closes its connector socket only by exiting.
                    (Some(SessionEnd::Closed), None) if still_running(&cgroup_dir, BROKER_EXIT_GRACE).await => {
                        Some(format!("it closed its connector socket and was still running {BROKER_EXIT_GRACE:?} later"))
                    }
                    (Some(SessionEnd::Closed), None) | (None, None) => None,
                };
                if let Some(why) = &why {
                    cut.store(true, Ordering::SeqCst);
                    // The broker broke a protocol: treat it as compromised.
                    let killed = std::fs::write(cgroup_dir.join("cgroup.kill"), "1");
                    tracing::error!("PAGE: WITNESS-BROKER-CUT-OFF: the broker was killed ({why}; cgroup.kill: {killed:?})");
                }
                // A socket the broker passed over a job socket lives on in the runner that got
                // it: the runners registered with this broker end with its session, and any
                // registered later is killed at once.
                let runners_killed = runners.close_and_kill();
                if runners_killed > 0 {
                    tracing::warn!(
                        runners_killed,
                        cut_off = why.is_some(),
                        "the builder runners of the broker's session were killed with it"
                    );
                }
                match end {
                    Some(end) => end,
                    // The broker was killed: its connector session ends with it.
                    None => tokio::time::timeout(BROKER_EXIT_GRACE, serve)
                        .await
                        .unwrap_or(SessionEnd::Closed),
                }
            }
        });
        let refresher = Some(tokio::spawn(refresh_facts(
            client.clone(),
            facts_options,
            miner_deny,
        )));
        Ok(Self {
            head_fresh,
            child,
            cgroup: Some(cgroup),
            client,
            connector,
            session: Some(session),
            cut,
            refresher,
        })
    }

    /// Whether the broker was cut off (and killed): by the connector, or for breaking the control
    /// protocol.
    pub fn cut_off(&self) -> bool {
        self.cut.load(Ordering::SeqCst)
    }

    /// The broker's pid (for logs and `/proc` checks).
    #[cfg(unix)]
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Whether the broker has exited.
    #[cfg(unix)]
    pub fn exited(&mut self) -> Option<std::process::ExitStatus> {
        self.child.try_wait().ok().flatten()
    }

    /// The broker's pid (for logs).
    #[cfg(windows)]
    pub fn pid(&self) -> u32 {
        self.child.pid()
    }

    /// Whether the broker has exited (its exit code as the status's code). A broker the sandbox
    /// ended for what it held (sections and kernel pool past its cap, which its job object does
    /// not count, or threads and handles past its role's bounds) has exited as one that ran out of
    /// memory has: it is replaced as any that exited on its own, and why is logged here, once.
    #[cfg(windows)]
    pub fn exited(&mut self) -> Option<std::process::ExitStatus> {
        use std::os::windows::process::ExitStatusExt;
        let status = self.child.try_wait().ok().flatten()?;
        if let (Some(why), (_, false)) = (self.child.ended_by_watch(), self.memory) {
            self.memory.1 = true;
            let setting = match why {
                zkminer_witness_winsandbox::WatchEnd::Memory { .. } => " ([broker] memory_bytes)",
                _ => "",
            };
            tracing::error!("the witness broker was ended by the miner: {why}{setting}");
        }
        Some(std::process::ExitStatus::from_raw(status))
    }
}

/// Windows: the broker runs in `Role::Broker`'s sandbox (`zkminer-witness-winsandbox`: an
/// AppContainer of its own holding only its role's capability, so no network and only the paths granted to that capability; a job
/// object holding `memory_bytes` as its committed-memory cap; the process mitigations). Its control
/// and connector channels are the far ends of two duplex pipes ([`zkminer_witness_broker::winpipe`])
/// named first on its argv (`--handles <control>,<connector>`); the miner keeps the near ends, with
/// the broker's process as their peer ([`BrokerPeer`]) for the handles that cross them.
#[cfg(windows)]
impl BrokerProcess {
    /// As on Linux (see the Linux `start`), with the broker in its AppContainer: its binary (the
    /// program file only: it links the C runtime statically and loads no DLL from beside it), its
    /// config file and every key file the config names are granted to its role's capability for
    /// reading (with Low workers, in a DACL that keeps them out), and its own directory inside
    /// `spool_dir` (`zkminer_witness_broker::spool::work_dir`, made anew with an ACL of this
    /// account alone: [`fresh_work_dir`]) for reading and writing. Nothing else of `spool_dir` is
    /// granted, and a grant on all of it that an earlier build left there is removed
    /// ([`revoke_own_grant`]).
    /// `cgroup_root` is unused; `spawner` too (the job object, not the spawning thread, ties the
    /// broker's life to the miner's).
    pub fn start(
        spawner: &Spawner,
        binary: &Path,
        config: &Path,
        cgroup_root: &Path,
        memory_bytes: u64,
        miner: &ZkMinerConfig,
    ) -> Result<Self> {
        use std::os::windows::io::AsRawHandle;
        use zkminer_witness_broker::client::BrokerPeer;
        use zkminer_witness_broker::winpipe;
        use zkminer_witness_winsandbox as ws;

        let _ = (spawner, cgroup_root);
        let net_mode = miner.net_mode();
        let facts_options = miner.egress_facts_options()?;
        let miner_deny = miner.egress_deny()?;
        if net_mode == NetMode::DevPrivate {
            tracing::warn!(
                "{}: the witness broker's endpoints may be on the local network",
                zkminer_netguard::DEV_MODE_BANNER
            );
        }
        // The connector's only source: the operator's file as the miner reads it, in the miner's
        // mode. Nothing the broker says ever reaches it.
        let broker_cfg = BrokerConfig::load_for_connector(config, net_mode)
            .with_context(|| format!("the broker config {}", config.display()))?;
        check_chain_rpc_host(&broker_cfg, miner)
            .with_context(|| format!("the broker config {}", config.display()))?;
        // Before a key file of it is opened to the broker: none may be the miner's own secret.
        check_key_files(config, miner)?;
        let connector = Connector::for_miner(&broker_cfg, &miner_deny, facts_options.clone())
            .context("the broker's connector")?;
        let artifact_fetch = broker_cfg.timeouts.artifact_fetch();
        let head_fresh = strictest_head_fresh(&broker_cfg);
        let spool_dir = broker_cfg.spool_dir.clone();
        drop(broker_cfg);
        let binary = std::path::absolute(binary).context("the broker binary's path")?;
        let config = std::path::absolute(config).context("the broker config's path")?;

        // What the broker may open: its program, its config and keys (read), its spool.
        let sid = ws::container_sid(ws::Role::Broker).context("the broker's AppContainer")?;
        crate::winio::granted(&binary, ws::Role::Broker)
            .context("granting the broker binary to its AppContainer")?;
        let mut files = vec![config.clone()];
        files.extend(broker_key_files(&config)?);
        for file in &files {
            ws::grant(file, &sid, ws::Access::Read).with_context(|| {
                format!("granting {} to the broker's AppContainer", file.display())
            })?;
        }
        // Then given the DACL that grants them to the miner and the broker's role alone
        // (`windows_sandbox::protect_broker_files`, as at the miner's start), whatever the grant
        // made of the file's ACL and whatever the workers' integrity: the broker is at Low in its
        // AppContainer like a Low worker, and the DACL, through its grant to the broker's
        // capability, is what tells the two apart; and an AppContainer reads a file its DACL
        // grants (one kept below `C:\Program Files` grants every one) whatever its label, so the
        // builder runner and the execute worker would read the provider keys too. A file that
        // cannot be given it is not opened to the broker: the broker is not started.
        zkminer_prover::windows_sandbox::protect_broker_files(&files).map_err(|why| {
            anyhow::anyhow!("the broker is not started beside files others could read: {why}")
        })?;
        // Made this account's alone when it is made here; one that exists must let no other
        // account add to it ([`spool_dir_exposure`]), or that account could keep the broker's own
        // directory in it taken.
        zkminer_config::wallet::create_private_dir(&spool_dir)
            .with_context(|| format!("creating the broker's spool {}", spool_dir.display()))?;
        if let Some(why) = spool_dir_exposure(&spool_dir)? {
            anyhow::bail!("{why}");
        }
        // An earlier build granted the capability all of `spool_dir`, and a grant persists: it
        // is taken back, or this broker would hold everything there beside its own directory.
        let stale = revoke_own_grant(&spool_dir, sid.as_psid()).with_context(|| {
            format!(
                "removing the access an earlier build granted the broker's sandbox to all of {}",
                spool_dir.display()
            )
        })?;
        if stale {
            tracing::info!(
                "removed the access an earlier build granted the witness broker's sandbox to \
                 all of {}: it now holds only its own directory inside it",
                spool_dir.display()
            );
        }
        // Only its own directory inside it, made here: what else `spool_dir` holds stays closed
        // to the broker.
        let work = zkminer_witness_broker::spool::work_dir(&spool_dir);
        let aside = fresh_work_dir(&work)
            .with_context(|| format!("the broker's own directory {}", work.display()))?;
        if let Some(aside) = aside {
            // Renamed, it keeps the broker capability's grant, which every later broker holds:
            // taken back, so what one broker left is out of every later one's reach.
            if let Err(e) = close_aside(&aside, sid.as_psid()) {
                tracing::warn!(
                    "the broker's sandbox could still reach {} ({e}): remove it",
                    aside.display()
                );
            }
            tracing::error!(
                "PAGE: WITNESS-BROKER-LEFTOVERS the witness broker's own directory {} held what an \
                 earlier broker left there, and was moved to {} so that this one could start: a \
                 broker leaves spool files there only when the PC stopped without shutting down, and \
                 anything else was put there by a broker that may have been compromised. Look at \
                 what it holds, then delete it",
                work.display(),
                aside.display()
            );
        }
        ws::grant(&work, &sid, ws::Access::ReadWriteTree)
            .context("granting the broker's own spool directory to its AppContainer")?;

        // The broker's AppContainer reads this user's registry environment: never beside a copy
        // of the key it could read there (a `setx` copy), as no Low worker is.
        zkminer_prover::windows_sandbox::secrets_closed_to_sandboxes().map_err(|why| {
            anyhow::anyhow!("the broker is not started: something the witness sandboxes could read is open to them: {why}")
        })?;
        let (miner_end, broker_end) = winpipe::pair().context("control pipe")?;
        // Buffering a few answers toward the broker, so one that stops reading them is cut off
        // after a few (the connector's stall bound), as on Linux.
        let (connector_end, broker_connector_end) =
            winpipe::connector_pair().context("connector pipe")?;
        let log_stop = crate::winio::StopReads::new().context("the broker log pipe")?;
        let (log_read, log_write) =
            crate::winio::pipe(&log_stop, 64 << 10).context("the broker log pipe")?;
        let child = ws::spawn_with_stderr(
            &binary,
            ws::Role::Broker,
            ws::Limits {
                memory_bytes: Some(memory_bytes),
                active_processes: 1,
                cpu_weight: Some(BROKER_CPU_WEIGHT_WINDOWS),
            },
            &[
                broker_end.as_raw_handle(),
                broker_connector_end.as_raw_handle(),
            ],
            Some(log_write.as_raw_handle()),
            |h| {
                let mut a: Vec<std::ffi::OsString> = vec![
                    "--handles".into(),
                    format!("{},{}", h[0], h[1]).into(),
                    "--config".into(),
                    config.clone().into_os_string(),
                ];
                if net_mode == NetMode::DevPrivate {
                    a.push("--dev-private-network".into());
                }
                a
            },
        )
        .context("spawning the broker")?;
        drop((broker_end, broker_connector_end, log_write));
        let child = Arc::new(child);
        std::thread::Builder::new()
            .name("broker-log".into())
            .spawn(move || forward_broker_log(log_read))
            .ok();
        let peer = BrokerPeer::new(child.process_handle(), child.pid())
            .context("the broker's process handle")?;
        let client = Arc::new(
            BrokerClient::new(miner_end, peer.clone())
                .context("broker client")?
                .with_artifact_fetch_timeout(artifact_fetch),
        );
        connector.warm_up();
        let cut = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let session = tokio::spawn({
            let (connector, cut, runners, child) = (
                connector.clone(),
                cut.clone(),
                client.runners().clone(),
                child.clone(),
            );
            let violated = client.violated();
            let client = client.clone();
            async move {
                // The connector serves a broker only once its control version has passed: one of
                // another build is served nothing (its self-test fails with what to install, not
                // as a breach), and one that breaks the protocol meanwhile is cut off below.
                let serve = async move {
                    if version_passed(&client).await {
                        connector.serve(connector_end, peer).await
                    } else {
                        std::future::pending().await
                    }
                };
                tokio::pin!(serve);
                // A broker that broke the control protocol (review r3 W1) is cut off as one that
                // broke the connector's.
                let (end, violation) = tokio::select! {
                    end = &mut serve => (Some(end), None),
                    why = violated => (None, Some(why)),
                };
                let why = match (&end, violation) {
                    (_, Some(v)) => Some(format!("it broke the control protocol: {v}")),
                    (Some(SessionEnd::CutOff(why)), None) => Some(why.to_string()),
                    // An honest broker closes its connector pipe only by exiting.
                    (Some(SessionEnd::Closed), None) if still_running_windows(&child, BROKER_EXIT_GRACE).await => {
                        Some(format!("it closed its connector pipe and was still running {BROKER_EXIT_GRACE:?} later"))
                    }
                    (Some(SessionEnd::Closed), None) | (None, None) => None,
                };
                if let Some(why) = &why {
                    cut.store(true, Ordering::SeqCst);
                    // The broker broke a protocol: treat it as compromised.
                    let killed = child.kill();
                    tracing::error!("PAGE: WITNESS-BROKER-CUT-OFF: the broker was killed ({why}; job kill: {killed:?})");
                }
                // The runners registered with this broker end with its session, and any registered
                // later is killed at once.
                let runners_killed = runners.close_and_kill();
                if runners_killed > 0 {
                    tracing::warn!(
                        runners_killed,
                        cut_off = why.is_some(),
                        "the builder runners of the broker's session were killed with it"
                    );
                }
                match end {
                    Some(end) => end,
                    // The broker was killed: its connector session ends with it.
                    None => tokio::time::timeout(BROKER_EXIT_GRACE, serve)
                        .await
                        .unwrap_or(SessionEnd::Closed),
                }
            }
        });
        let refresher = Some(tokio::spawn(refresh_facts(
            client.clone(),
            facts_options,
            miner_deny,
        )));
        Ok(Self {
            head_fresh,
            child,
            log_stop: Some(log_stop),
            memory: (memory_bytes, false),
            client,
            connector,
            session: Some(session),
            cut,
            refresher,
        })
    }
}

/// Windows: whether the broker is still running after `grace`.
#[cfg(windows)]
async fn still_running_windows(
    child: &Arc<zkminer_witness_winsandbox::SandboxedChild>,
    grace: Duration,
) -> bool {
    let child = child.clone();
    tokio::task::spawn_blocking(move || matches!(child.wait_timeout(grace), Ok(None)))
        .await
        .unwrap_or(true)
}

/// The miner's own secret files, which no broker key file may be: the key file the miner's config
/// names, `~/.zkminer/key` (where `zkminer init` makes one), `~/.zkminer/.env`, the miner's config
/// file (its RPC URLs may carry a provider's key; `miner.source`, and the default one) and the job
/// journal. Each with what it is, for the refusal.
fn miner_secret_files(miner: &ZkMinerConfig) -> Vec<(&'static str, std::path::PathBuf)> {
    let state = ZkMinerConfig::default_dir();
    let mut files = Vec::new();
    if let Some(key) = miner.wallet.key_file_path.as_deref() {
        files.push(("the miner's key file", std::path::PathBuf::from(key)));
    }
    files.push(("the miner's key file", state.join("key")));
    files.push(("the miner's .env file", state.join(".env")));
    if let Some(config) = &miner.source {
        files.push(("the miner's configuration file", config.clone()));
    }
    files.push((
        "the miner's configuration file",
        ZkMinerConfig::default_path(),
    ));
    files.push(("the miner's job journal", state.join("job_journal.json")));
    files
}

/// Whether `a` and `b` name one file: the same file object (its volume and index on Windows, its
/// device and inode elsewhere: a link, a hard link, another spelling of the path all lead to it)
/// when both can be opened, else the same path once made absolute, with what of it exists resolved
/// (links, `..`, Windows' short names and `\\?\`) and, on Windows, case ignored.
pub fn same_file(a: &Path, b: &Path) -> bool {
    match (file_identity(a), file_identity(b)) {
        (Some(x), Some(y)) => x == y,
        _ => comparable_path(a) == comparable_path(b),
    }
}

#[cfg(unix)]
fn file_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some((m.dev(), m.ino()))
}

#[cfg(windows)]
fn file_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS,
    };
    // No access asked: a secret labelled against Low processes opens all the same.
    let file = std::fs::OpenOptions::new()
        .access_mode(0)
        .share_mode(0x7)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .ok()?;
    // SAFETY: an all-zero BY_HANDLE_FILE_INFORMATION is a valid value of it.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: an open handle and an out-pointer to a struct of the size the call writes.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) } == 0 {
        return None;
    }
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Some((u64::from(info.dwVolumeSerialNumber), index))
}

#[cfg(not(any(unix, windows)))]
fn file_identity(_: &Path) -> Option<(u64, u64)> {
    None
}

/// `path` absolute, its longest existing ancestor resolved (`canonicalize`), and on Windows without
/// the `\\?\` prefix and lowercased: how two spellings of one path compare.
fn comparable_path(path: &Path) -> std::path::PathBuf {
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut rest = Vec::new();
    let mut base = path.as_path();
    let mut out = loop {
        if let Ok(real) = std::fs::canonicalize(base) {
            break real;
        }
        match (base.parent(), base.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                base = parent;
            }
            _ => break base.to_path_buf(),
        }
    };
    for name in rest.iter().rev() {
        out.push(name);
    }
    if cfg!(windows) {
        let text = out.to_string_lossy();
        let text = match text.strip_prefix(r"\\?\UNC\") {
            Some(unc) => format!(r"\\{unc}"),
            None => text.strip_prefix(r"\\?\").unwrap_or(&text).to_string(),
        };
        std::path::PathBuf::from(text.to_lowercase())
    } else {
        out
    }
}

/// Why the broker's key files `key_files` may not be used: the first that is one of the miner's
/// own secrets (`secrets`: [`miner_secret_files`]; [`same_file`]), in the operator's words; `None`
/// when none is. The broker sends a key file's content to its endpoint as a provider's key, so a
/// typo there would send the prover key (or `.env`, or the config) away.
fn key_file_refusal(
    key_files: &[std::path::PathBuf],
    secrets: &[(&str, std::path::PathBuf)],
) -> Option<String> {
    key_files.iter().find_map(|key| {
        let (what, secret) = secrets.iter().find(|(_, s)| same_file(key, s))?;
        Some(format!(
            "its key_file {} is {what} ({}): the witness broker sends a key file's content to its \
             endpoint as the provider's key, so it would send that file away. Name the provider's \
             own key file there (a file of its own beside the broker's configuration)",
            key.display(),
            secret.display()
        ))
    })
}

/// What the miner refuses of the broker config at `broker_config` before it starts the broker or
/// opens a key file of it to the broker: a `key_file` that is one of the miner's own secrets
/// ([`key_file_refusal`]). Witness jobs are then not served; doctor says the same.
pub fn check_key_files(broker_config: &Path, miner: &ZkMinerConfig) -> Result<()> {
    let key_files = broker_key_files(broker_config)?;
    match miner_secret_named(&key_files, miner) {
        Some(why) => anyhow::bail!("the broker config {}: {why}", broker_config.display()),
        None => Ok(()),
    }
}

/// [`key_file_refusal`] of the broker key files `key_files` against the secrets of the miner whose
/// configuration is `miner`.
pub fn miner_secret_named(
    key_files: &[std::path::PathBuf],
    miner: &ZkMinerConfig,
) -> Option<String> {
    key_file_refusal(key_files, &miner_secret_files(miner))
}

/// Whether `file` is one of the miner's own secrets ([`miner_secret_files`]): never given to the
/// broker, whatever its config says.
pub fn is_miner_secret(file: &Path, miner: &ZkMinerConfig) -> bool {
    miner_secret_files(miner)
        .iter()
        .any(|(_, secret)| same_file(file, secret))
}

/// Every `key_file` the broker config at `config` names (`[[evm_rpc]]` and `[artifacts]`; a
/// relative one from the config's directory, as the broker reads it): on Windows to grant to its
/// AppContainer, everywhere to keep apart from the miner's own secrets ([`check_key_files`]). The
/// broker reads its keys itself; the miner never does.
pub fn broker_key_files(config: &Path) -> Result<Vec<std::path::PathBuf>> {
    zkminer_witness_broker::config::key_file_paths(config)
        .with_context(|| format!("the broker config {}", config.display()))
}

/// How long a broker whose connector session closed may take to exit before it counts as cut off
/// (an honest broker closes its connector socket only by exiting).
pub const BROKER_EXIT_GRACE: Duration = Duration::from_secs(5);

/// Whether the cgroup at `dir` still holds a process after `grace` (`cgroup.events` `populated`;
/// a process that exited no longer counts, reaped or not).
#[cfg(unix)]
async fn still_running(dir: &Path, grace: Duration) -> bool {
    let until = tokio::time::Instant::now() + grace;
    loop {
        let events = tokio::fs::read_to_string(dir.join("cgroup.events"))
            .await
            .unwrap_or_default();
        if !events.lines().any(|l| l.trim() == "populated 1") {
            return false;
        }
        if tokio::time::Instant::now() >= until {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The broker's self-test (from inside its sandbox) and its connector's (here, in the miner), as
/// one result: `ok` only if every check of both passed.
pub async fn self_test(
    client: &BrokerClient,
    connector: &Arc<Connector>,
) -> Result<SelfTestResult, ClientError> {
    let mut r = client.self_test().await?;
    let own = connector.self_test().await;
    r.ok &= own.iter().all(|(_, ok)| *ok);
    r.checks.extend(own);
    Ok(r)
}

/// How often the miner pages that its facts are too long for the broker, while they stay so.
const FACTS_PAGE_EVERY: Duration = Duration::from_secs(3600);

/// What the broker is sent for the host's lists `prefixes` and `own_addresses`: the lists as they
/// are, or, when they hold more than the broker takes, the refresh that has it refuse every address
/// ([`zkminer_witness_broker::hostinfo::refuse_everything`]) and how many entries did not fit.
/// Never a shortened list, which would have the broker's floor refuse less than the miner's facts.
fn refresh_to_send(
    prefixes: Vec<IpPrefix>,
    own_addresses: Vec<std::net::IpAddr>,
) -> (Vec<IpPrefix>, Vec<std::net::IpAddr>, Option<usize>) {
    let entries = prefixes.len() + own_addresses.len();
    if entries <= MAX_REFRESH_ENTRIES {
        return (prefixes, own_addresses, None);
    }
    let (all, none) = zkminer_witness_broker::hostinfo::refuse_everything();
    (all, none, Some(entries))
}

/// Sends the host's facts to the broker at start and whenever they change (see the module doc).
/// How soon a broker that has not answered the version question yet is asked again.
const VERSION_ASKED_AGAIN: Duration = Duration::from_secs(5);

/// Waits until the broker's control version has passed ([`BrokerClient::check_version`]): `true`
/// once it has, `false` once it never will (a broker of another build, or a channel that ended).
/// The broker's self-test then says which, with what to do. A broker that has not answered yet (one
/// slow to start) is asked again.
async fn version_passed(client: &BrokerClient) -> bool {
    loop {
        match client.check_version().await {
            Ok(()) => return true,
            Err(ClientError::Version { broker }) => {
                tracing::warn!(
                    broker,
                    "the witness broker is of another build: nothing of it is served"
                );
                return false;
            }
            Err(ClientError::Closed | ClientError::Violation) => return false,
            Err(e) => {
                tracing::debug!(error = %e, "the witness broker's version: asked again");
                tokio::time::sleep(VERSION_ASKED_AGAIN).await;
            }
        }
    }
}

async fn refresh_facts(
    client: Arc<BrokerClient>,
    opts: zkminer_netguard::FactsOptions,
    deny: Vec<zkminer_netguard::Prefix>,
) {
    let mut sent = None;
    // When the too-long page was last raised, while the list is too long.
    let mut paged: Option<tokio::time::Instant> = None;
    let mut tick = tokio::time::interval(BROKER_FACTS_REFRESH_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let (o, d) = (opts.clone(), deny.clone());
        // The lists are made off the runtime too: they may be thousands of entries long.
        let lists = match tokio::task::spawn_blocking(move || {
            zkminer_netguard::HostFacts::gather_with(&o)
                .map(|facts| zkminer_witness_broker::hostinfo::refresh_lists(&facts, &d))
        })
        .await
        {
            Ok(Ok(l)) => l,
            Ok(Err(e)) => {
                tracing::warn!("network guard: re-reading this host's facts for the witness broker failed: {e}");
                continue;
            }
            Err(_) => continue,
        };
        let now = Some(lists.clone());
        if now == sent {
            continue;
        }
        let (prefixes, own_addresses, too_long) = refresh_to_send(lists.0, lists.1);
        match client.refresh_prefixes(prefixes, own_addresses).await {
            Ok(count) => {
                sent = now;
                match too_long {
                    Some(entries) => {
                        if paged.is_none_or(|t| t.elapsed() >= FACTS_PAGE_EVERY) {
                            paged = Some(tokio::time::Instant::now());
                            tracing::error!(
                                "PAGE: WITNESS-BROKER-FACTS this host refuses {entries} prefixes and addresses \
                                 (connected networks, routes off the default path, [egress] deny_cidrs and \
                                 internal_ranges), more than the {MAX_REFRESH_ENTRIES} the witness broker takes. \
                                 The broker was told to refuse every address instead, so witness builders \
                                 fetch nothing until the list is shorter; inline jobs are unaffected. Look at \
                                 the routing table (a VPN or overlay with a route per peer, router \
                                 advertisements on the link) and use wider ranges in [egress] deny_cidrs"
                            );
                        }
                    }
                    None => {
                        if paged.take().is_some() {
                            tracing::warn!(
                                "network guard: this host's refused prefixes fit the witness broker again \
                                 ({count} in its floor)"
                            );
                        }
                        tracing::debug!(count, "the witness broker's host facts refreshed");
                    }
                }
            }
            // A broker of another build is not refreshed: its self-test says what to do.
            Err(ClientError::Closed | ClientError::Violation | ClientError::Version { .. }) => {
                return
            }
            Err(e) => tracing::warn!(
                "network guard: refreshing the witness broker's host facts failed: {e}"
            ),
        }
    }
}

impl Drop for BrokerProcess {
    fn drop(&mut self) {
        if let Some(r) = self.refresher.take() {
            r.abort();
        }
        if let Some(s) = self.session.take() {
            s.abort();
        }
        #[cfg(unix)]
        if let Some(cg) = self.cgroup.take() {
            let _ = cg.kill();
            let _ = self.child.wait();
            let _ = cg.remove();
        }
        #[cfg(windows)]
        {
            let _ = self.child.kill();
            let _ = self.child.wait_timeout(BROKER_EXIT_GRACE);
            if let Some(stop) = self.log_stop.take() {
                stop.stop();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A broker stand-in that answers the version question with `version`.
    async fn answering_version(version: u32) -> (BrokerClient, tokio::task::JoinHandle<()>) {
        use zkminer_witness::ipc::{
            decode_control, encode_control, ControlMessage, ControlRequest, ControlResponse,
            KIND_CONTROL, MAX_CONTROL_BYTES,
        };
        use zkminer_witness_broker::fdpass::{recv_with_fd_async, send_with_fd_async};
        #[cfg(unix)]
        let (client, broker) = {
            let (miner, broker) = UnixStream::pair().unwrap();
            broker.set_nonblocking(true).unwrap();
            (
                BrokerClient::new(miner).unwrap(),
                tokio::net::UnixStream::from_std(broker).unwrap(),
            )
        };
        #[cfg(windows)]
        let (client, broker) = {
            let (miner, broker) = zkminer_witness_broker::winpipe::pair().unwrap();
            let peer = zkminer_witness_broker::client::BrokerPeer::current().unwrap();
            (
                BrokerClient::new(miner, peer).unwrap(),
                zkminer_witness_broker::winpipe::Pipe::from_handle(broker).unwrap(),
            )
        };
        let fake = tokio::spawn(async move {
            let f = recv_with_fd_async(&broker, MAX_CONTROL_BYTES)
                .await
                .unwrap()
                .unwrap();
            let msg: ControlMessage<ControlRequest> = decode_control(&f.payload).unwrap();
            assert_eq!(msg.body, ControlRequest::Version);
            let body = ControlResponse::Version {
                control_version: version,
            };
            let reply = encode_control(&ControlMessage { id: msg.id, body });
            send_with_fd_async(&broker, KIND_CONTROL, &reply, None)
                .await
                .unwrap();
            // Kept open until the test is done with the client.
            std::future::pending::<()>().await;
        });
        (client, fake)
    }

    /// The broker's connector is served only once its version has passed: a broker of another
    /// build never passes (it is served nothing), one of this build does.
    #[tokio::test]
    async fn only_a_broker_of_this_build_passes_its_version() {
        let own = zkminer_witness::ipc::CONTROL_VERSION;
        for (version, passes) in [(own + 1, false), (0, false), (own, true)] {
            let (client, fake) = answering_version(version).await;
            let passed = tokio::time::timeout(Duration::from_secs(10), version_passed(&client))
                .await
                .expect("an answer in time");
            assert_eq!(passed, passes, "version {version}");
            fake.abort();
        }
    }

    fn miner(rpc_url: &str, dev: bool) -> ZkMinerConfig {
        let mut c = ZkMinerConfig::default();
        c.chain.chain_id = 31337;
        c.chain.rpc_url = rpc_url.to_string();
        if dev {
            c.dev.private_network = true;
            c.dev.chain_id = Some(31337);
        }
        assert_eq!(c.net_mode() == NetMode::DevPrivate, dev);
        c
    }

    fn broker_file(dir: &Path, chain_rpc_host: &str) -> std::path::PathBuf {
        let path = dir.join("broker.toml");
        std::fs::write(
            &path,
            format!(
                "chain_rpc_host = \"{chain_rpc_host}\"\nspool_dir = \"{}\"\n",
                zkminer_witness_broker::testkit::toml_path(&dir.join("spool"))
            ),
        )
        .unwrap();
        path
    }

    fn check(dir: &Path, chain_rpc_host: &str, miner: &ZkMinerConfig) -> Result<()> {
        let cfg =
            BrokerConfig::load_for_connector(&broker_file(dir, chain_rpc_host), miner.net_mode())
                .unwrap();
        check_chain_rpc_host(&cfg, miner)
    }

    /// The broker's own-host refusal is only as good as `chain_rpc_host`: it must be the host of the
    /// miner's `[chain] rpc_url`, compared as the broker normalizes hosts.
    #[test]
    fn chain_rpc_host_must_be_the_miners_chain_rpc_host() {
        let dir = tempfile::tempdir().unwrap();
        let public = miner("https://RPC.example.org/v1/some-key", false);
        for same in [
            "rpc.example.org",
            "https://rpc.example.org:8443/other",
            "RPC.EXAMPLE.ORG",
        ] {
            check(dir.path(), same, &public).unwrap_or_else(|e| panic!("{same}: {e:#}"));
        }
        for other in ["chain-rpc.invalid", "rpc2.example.org", "example.org"] {
            let e = format!("{:#}", check(dir.path(), other, &public).unwrap_err());
            assert!(
                e.contains("set chain_rpc_host = \"rpc.example.org\""),
                "{other}: {e}"
            );
        }
        // Developer mode's loopback tests run the chain and the endpoints on one host: a warning.
        check(
            dir.path(),
            "chain-rpc.invalid",
            &miner("http://127.0.0.1:8545", true),
        )
        .unwrap();
    }

    /// And the miner refuses to start a broker whose file names another host, before anything is
    /// spawned (the binary and the cgroup root here could never be).
    #[tokio::test]
    async fn a_broker_file_naming_another_chain_rpc_host_is_refused_at_start() {
        let dir = tempfile::tempdir().unwrap();
        let config = broker_file(dir.path(), "chain-rpc.invalid");
        let spawner = Spawner::new().unwrap();
        let public = miner("https://rpc.example.org", false);
        let e = match BrokerProcess::start(
            &spawner,
            Path::new("/nonexistent/broker"),
            &config,
            dir.path(),
            1 << 26,
            &public,
        ) {
            Ok(_) => panic!("a broker was started with another host's chain_rpc_host"),
            Err(e) => format!("{e:#}"),
        };
        assert!(
            e.contains("chain_rpc_host is \"chain-rpc.invalid\"") && e.contains("rpc.example.org"),
            "{e}"
        );
        // A file without the key is refused too (it is required).
        std::fs::write(
            &config,
            format!(
                "spool_dir = \"{}\"\n",
                zkminer_witness_broker::testkit::toml_path(&dir.path().join("spool"))
            ),
        )
        .unwrap();
        let e = match BrokerProcess::start(
            &spawner,
            Path::new("/nonexistent/broker"),
            &config,
            dir.path(),
            1 << 26,
            &public,
        ) {
            Ok(_) => panic!("a broker was started without chain_rpc_host"),
            Err(e) => format!("{e:#}"),
        };
        assert!(e.contains("chain_rpc_host"), "{e}");
    }
}

#[cfg(test)]
mod key_file_tests {
    use super::*;

    /// A broker key file that is one of the miner's own secrets is refused however it is spelled:
    /// its own path, through `..`, a hard link, a link to its directory, and on Windows in another
    /// case or with `\\?\`; a secret not there yet (no `.env`) by its path. Another file is not.
    #[test]
    fn a_broker_key_file_that_is_a_miner_secret_is_refused_however_it_is_spelled() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("prover.key");
        std::fs::write(&key, b"0x00").unwrap();
        let provider = dir.path().join("rpc.key");
        std::fs::write(&provider, b"provider").unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let linked = dir.path().join("linked.key");
        std::fs::hard_link(&key, &linked).unwrap();
        let mut spellings = vec![
            key.clone(),
            dir.path().join("sub").join("..").join("prover.key"),
            linked,
        ];
        let link = dir.path().join("link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.path(), &link).unwrap();
        #[cfg(windows)]
        {
            let made = std::process::Command::new("cmd")
                .arg("/c")
                .arg("mklink")
                .arg("/J")
                .arg(&link)
                .arg(dir.path())
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(made.success());
            spellings.push(std::path::PathBuf::from(
                key.to_string_lossy().to_uppercase(),
            ));
            spellings.push(std::path::PathBuf::from(format!(r"\\?\{}", key.display())));
        }
        spellings.push(link.join("prover.key"));
        let secrets = [("the miner's key file", key.clone())];
        for spelling in &spellings {
            let why = key_file_refusal(std::slice::from_ref(spelling), &secrets);
            assert!(
                why.as_ref()
                    .is_some_and(|w| w.contains("the miner's key file") && w.contains("send")),
                "{}: {why:?}",
                spelling.display()
            );
        }
        assert_eq!(
            key_file_refusal(std::slice::from_ref(&provider), &secrets),
            None
        );
        let env = dir.path().join(".env");
        let not_yet = [("the miner's .env file", env.clone())];
        assert!(key_file_refusal(std::slice::from_ref(&env), &not_yet).is_some());
        assert!(key_file_refusal(&[provider], &not_yet).is_none());
    }
}

#[cfg(test)]
mod spool_dir_tests {
    use super::*;

    fn kept(what: &str, dir: &Path, inside_too: bool) -> KeptApart {
        KeptApart {
            what: what.to_string(),
            dir: dir.to_path_buf(),
            inside_too,
        }
    }

    /// `spool_dir` was taken as written: the miner's own directory, the retention store or the
    /// temporary directory could be named, and everything below was the broker's. A running miner
    /// refuses a spool that is one of them, holds one or lies inside one, saying which and what to
    /// do; beside the configuration or key file's directory a spool may lie inside, never over it.
    #[test]
    fn a_spool_dir_among_the_miners_directories_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        let (home, store, segments, conf) = (
            r.join("home").join(".zkminer"),
            r.join("store"),
            r.join("segments"),
            r.join("conf"),
        );
        let list = [
            kept("the miner's own directory", &home, true),
            kept("the retention store ([retention] dir)", &store, true),
            kept(
                "the segment directory ([retention] segment_dir)",
                &segments,
                true,
            ),
            kept(
                "the directory of the miner's configuration file",
                &conf,
                false,
            ),
        ];
        for (spool, how, what) in [
            (home.clone(), " is ", "the miner's own directory"),
            (r.join("home"), " contains ", "the miner's own directory"),
            (
                home.join("spool"),
                " is inside ",
                "the miner's own directory",
            ),
            (store.clone(), " is ", "the retention store"),
            (store.join("bundles"), " is inside ", "the retention store"),
            (segments.join("x"), " is inside ", "the segment directory"),
            (conf.clone(), " is ", "the miner's configuration file"),
            (r.to_path_buf(), " contains ", "the miner's own directory"),
        ] {
            let why = spool_dir_refusal(&spool, &list)
                .unwrap_or_else(|| panic!("{} was accepted", spool.display()));
            assert!(
                why.contains(how) && why.contains(what),
                "{}: {why}",
                spool.display()
            );
            assert!(why.contains("Give it a directory of its own"), "{why}");
        }
        for spool in [
            r.join("broker-spool"),
            r.join("home").join("broker-spool"),
            r.join("store-2"),
            conf.join("spool"),
        ] {
            assert_eq!(
                spool_dir_refusal(&spool, &list),
                None,
                "{}",
                spool.display()
            );
        }
    }

    /// What a miner keeps the spool apart from: its own directory, its key file's, its
    /// configuration file's, the retention store, the segment directory, the temporary directory.
    #[test]
    fn the_miners_directories_are_all_kept_apart() {
        let mut c = ZkMinerConfig::default();
        let base = std::path::absolute(Path::new("zkminer-spool-test")).unwrap();
        c.wallet.key_file_path = Some(base.join("keys").join("prover.key").display().to_string());
        c.retention = Some(zkminer_config::witness::RetentionConfig {
            dir: base.join("store"),
            store_uuid: "u".into(),
            quota_bytes: 1,
            quota_inodes: 1,
            per_caller_bytes: 1,
            free_floor_pct: 0.0,
            segment_dir: base.join("segments"),
            require_dedicated_mount: false,
            allow_any_filesystem: false,
        });
        let list = kept_apart(&c, &base.join("etc").join("config.toml"));
        let refused = |spool: &Path| spool_dir_refusal(spool, &list);
        for (spool, what) in [
            (ZkMinerConfig::default_dir(), "the miner's own directory"),
            (
                ZkMinerConfig::default_dir().join("broker").join("spool"),
                "the miner's own directory",
            ),
            (base.join("keys"), "the miner's key file"),
            (base.join("etc"), "the miner's configuration file"),
            (base.join("store").join("x"), "the retention store"),
            (base.join("segments"), "the segment directory"),
            (std::env::temp_dir(), "a temporary directory"),
            (
                std::env::temp_dir().join("zkminer-spool"),
                "a temporary directory",
            ),
        ] {
            let why = refused(&spool).unwrap_or_else(|| panic!("{} accepted", spool.display()));
            assert!(why.contains(what), "{}: {why}", spool.display());
        }
        #[cfg(unix)]
        for spool in ["/tmp", "/tmp/spool", "/var/tmp/x", "/dev/shm/x"] {
            assert!(refused(Path::new(spool)).is_some(), "{spool}");
        }
        // (Where this test runs from is itself apart from all of them, unless the checkout is in
        // a temporary directory.)
        if refused(&base).is_none() {
            assert_eq!(refused(&base.join("broker-spool")), None);
            assert_eq!(refused(&base.join("etc").join("spool")), None);
            // A key file and a configuration file named relative to where the miner was started
            // are kept apart too, where the miner opens them.
            c.wallet.key_file_path = Some("zkminer-spool-test/rel-keys/prover.key".into());
            let list = kept_apart(&c, Path::new("zkminer-spool-test/rel-etc/config.toml"));
            for (dir, what) in [
                ("rel-keys", "the miner's key file"),
                ("rel-etc", "the miner's configuration file"),
            ] {
                let why = spool_dir_refusal(&base.join(dir), &list)
                    .unwrap_or_else(|| panic!("{dir} accepted"));
                assert!(why.contains(what), "{why}");
            }
        }
        // The place a refusal names is one no miner refuses, whatever its own layout: the broker's
        // configuration file may be in the miner's own directory, and a spool beside it is not.
        let why = refused(&ZkMinerConfig::default_dir().join("spool")).unwrap();
        assert!(
            why.contains(&spool_example().display().to_string()),
            "{why}"
        );
        assert!(
            why.contains(&ZkMinerConfig::default_dir().display().to_string()),
            "{why}"
        );
        assert!(
            !why.contains("beside the broker's configuration file"),
            "{why}"
        );
        assert_eq!(refused(&spool_example()), None);
        // On Windows this account's own, not a folder every local user may add to.
        #[cfg(windows)]
        {
            let local = std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap());
            assert!(spool_example().starts_with(&local), "{:?}", spool_example());
            assert!(!spool_example()
                .to_string_lossy()
                .to_lowercase()
                .contains("programdata"));
        }
    }

    /// Windows: a spool another account may add files and folders to is refused, naming who and
    /// how to make it this account's alone; one the miner made (private from its creation) is used.
    #[cfg(windows)]
    #[test]
    fn a_spool_other_accounts_can_add_to_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let own = dir.path().join("own");
        zkminer_config::wallet::create_private_dir(&own).unwrap();
        assert_eq!(spool_dir_exposure(&own).unwrap(), None);
        // As `C:\ProgramData` gives every local user below it: add files and folders.
        let shared = dir.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        let out = std::process::Command::new("icacls")
            .arg(&shared)
            .args(["/grant", "*S-1-5-32-545:(CI)(WD,AD,WEA,WA)"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let why = spool_dir_exposure(&shared).unwrap().unwrap();
        assert!(
            why.contains("S-1-5-32-545") && why.contains("icacls"),
            "{why}"
        );
    }

    /// Windows: an old grant that could not be checked or removed refuses the broker's start where
    /// it would let the broker rewrite its own files (the broker file's directory, a key file's,
    /// one above them), and only warns elsewhere.
    #[cfg(windows)]
    #[test]
    fn an_old_grant_that_cannot_be_removed_from_the_brokers_files_refuses_its_start() {
        let root = tempfile::tempdir().unwrap();
        let etc = root.path().join("etc");
        std::fs::create_dir_all(etc.join("keys")).unwrap();
        let config = etc.join("broker.toml");
        std::fs::write(&config, broker_file_naming_keys("keys/a.key", None)).unwrap();
        let own = broker_file_dirs(&config);
        for dir in [etc.clone(), etc.join("keys"), root.path().to_path_buf()] {
            assert!(own.contains(&dir), "{} not in {own:?}", dir.display());
        }
        let elsewhere = root.path().join("spool");
        assert!(!own.contains(&elsewhere));
        let failed = |dir: &Path| vec![(dir.to_path_buf(), format!("{} failed", dir.display()))];
        assert_eq!(own_file_failure(failed(&elsewhere), &own), None);
        for dir in [etc.clone(), etc.join("keys"), root.path().to_path_buf()] {
            let why = own_file_failure(failed(&dir), &own).unwrap();
            assert!(why.contains(&dir.display().to_string()), "{why}");
        }
    }

    /// Windows: the broker's own directory is made anew and private; what stood there is removed
    /// only as itself (an empty directory, a link), and a directory holding files is moved aside
    /// whole, so that what a broker left there never keeps the next one from starting, unless a
    /// file in it is still open (a broker of that directory still runs).
    #[cfg(windows)]
    #[test]
    fn the_brokers_directory_is_made_anew() {
        let dir = tempfile::tempdir().unwrap();
        let work = zkminer_witness_broker::spool::work_dir(&dir.path().join("spool"));
        std::fs::create_dir_all(work.parent().unwrap()).unwrap();
        assert_eq!(fresh_work_dir(&work).unwrap(), None);
        assert!(work.is_dir());
        // Again over the empty one it left.
        assert_eq!(fresh_work_dir(&work).unwrap(), None);
        // A junction in its place is removed as a link: what it names keeps its files and gets
        // no grant.
        let target = dir.path().join("secrets");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("key"), b"k").unwrap();
        std::fs::remove_dir(&work).unwrap();
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&work)
            .arg(&target)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        assert_eq!(fresh_work_dir(&work).unwrap(), None);
        assert!(!std::fs::symlink_metadata(&work)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0);
        assert_eq!(std::fs::read(target.join("key")).unwrap(), b"k");
        // A file in it, and a directory below (what a compromised broker could leave): all of it
        // moved aside, as it was, and the directory made anew.
        std::fs::write(work.join("stray"), b"x").unwrap();
        std::fs::create_dir(work.join("below")).unwrap();
        std::fs::write(work.join("below").join("deep"), b"y").unwrap();
        let aside = fresh_work_dir(&work).unwrap().expect("moved aside");
        assert_eq!(aside.parent(), work.parent());
        let name = aside.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with("zkminer-witness-broker.left-"), "{name}");
        assert_eq!(std::fs::read(aside.join("stray")).unwrap(), b"x");
        assert_eq!(
            std::fs::read(aside.join("below").join("deep")).unwrap(),
            b"y"
        );
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0);
        // Granted to the broker capability as the miner grants it, then closed to it once moved
        // aside: the capability is every broker's.
        {
            use zkminer_witness_winsandbox as ws;
            let sid = ws::container_sid(ws::Role::Broker).unwrap();
            let name = sid.to_string_sid();
            std::fs::write(work.join("stray"), b"w").unwrap();
            ws::grant(&work, &sid, ws::Access::ReadWriteTree).unwrap();
            let moved = fresh_work_dir(&work).unwrap().expect("moved aside");
            assert!(sddl(&moved).contains(&name));
            close_aside(&moved, sid.as_psid()).unwrap();
            for p in [moved.clone(), moved.join("stray")] {
                let now = sddl(&p);
                assert!(!now.contains(&name), "{}: {now}", p.display());
            }
            assert_eq!(std::fs::read(moved.join("stray")).unwrap(), b"w");
        }
        // Again within the same second: a name of its own, the first one left as it is.
        std::fs::write(work.join("stray"), b"z").unwrap();
        let again = fresh_work_dir(&work).unwrap().expect("moved aside");
        assert_ne!(again, aside);
        assert_eq!(std::fs::read(aside.join("stray")).unwrap(), b"x");
        assert_eq!(std::fs::read(again.join("stray")).unwrap(), b"z");
        // A spool file still open in it, as a running broker holds one (no sharing, deleted on
        // close): not moved, refused, and the file is left to its broker.
        let open = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .share_mode(0)
                .custom_flags(0x0400_0000) // FILE_FLAG_DELETE_ON_CLOSE
                .open(work.join(".spool-1-0-0123456789abcdef0123456789abcdef"))
                .unwrap()
        };
        let e = format!("{:#}", fresh_work_dir(&work).unwrap_err());
        assert!(e.contains("could not be moved aside"), "{e}");
        assert!(work
            .join(".spool-1-0-0123456789abcdef0123456789abcdef")
            .exists());
        drop(open);
        assert_eq!(fresh_work_dir(&work).unwrap(), None);
    }

    /// The access list (and label) of a file or directory, as SDDL.
    #[cfg(windows)]
    fn sddl(path: &Path) -> String {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .unwrap();
        zkminer_witness_winsandbox::security_sddl(f.as_raw_handle()).unwrap()
    }

    /// Windows: the grant an earlier build made on all of `spool_dir` is taken back, with what
    /// the files and directories below inherited from it; the broker's own directory keeps its
    /// own grant, and a directory with no entry of its own is left as it is.
    #[cfg(windows)]
    #[test]
    fn a_grant_an_earlier_build_left_on_the_spool_is_removed() {
        use zkminer_witness_winsandbox as ws;
        let dir = tempfile::tempdir().unwrap();
        let spool = dir.path().join("spool");
        std::fs::create_dir_all(&spool).unwrap();
        let sid = ws::container_sid(ws::Role::Broker).unwrap();
        let name = sid.to_string_sid();
        // Derived from the role's name, so the same on every PC: SECURITY.md names it for
        // removing such a grant by hand.
        assert_eq!(
            name,
            "S-1-15-3-1024-1806167812-2728954249-1946923014-3681870653-508213648-1950848148-\
             1586525179-4275339341"
        );
        // Nothing granted yet, and a directory that is not there: nothing to remove.
        assert!(!revoke_own_grant(&spool, sid.as_psid()).unwrap());
        assert!(!revoke_own_grant(&dir.path().join("absent"), sid.as_psid()).unwrap());
        let before = sddl(&spool);
        // As the earlier build did at every broker start, then what was put there under it.
        ws::grant(&spool, &sid, ws::Access::ReadWriteTree).unwrap();
        std::fs::write(spool.join("other"), b"x").unwrap();
        std::fs::create_dir(spool.join("below")).unwrap();
        std::fs::write(spool.join("below").join("deep"), b"x").unwrap();
        for held in [
            spool.clone(),
            spool.join("other"),
            spool.join("below").join("deep"),
        ] {
            assert!(sddl(&held).contains(&name), "{}", held.display());
        }
        // What is below holds the entry by inheritance only: not its own to remove.
        assert!(!revoke_own_grant(&spool.join("below"), sid.as_psid()).unwrap());
        assert!(sddl(&spool.join("below")).contains(&name));
        // This build's start: the stale grant goes, the broker's own directory gets its own.
        assert!(revoke_own_grant(&spool, sid.as_psid()).unwrap());
        let work = zkminer_witness_broker::spool::work_dir(&spool);
        fresh_work_dir(&work).unwrap();
        ws::grant(&work, &sid, ws::Access::ReadWriteTree).unwrap();
        for freed in [
            spool.clone(),
            spool.join("other"),
            spool.join("below"),
            spool.join("below").join("deep"),
        ] {
            let now = sddl(&freed);
            assert!(!now.contains(&name), "{}: {now}", freed.display());
        }
        // The other entries are as they were (a list once written says which of its entries
        // are inherited, `AI` and `ID`, where one made with its directory did not).
        let entries = |sddl: &str| sddl.replace("D:AI", "D:").replace("ID;", ";");
        assert_eq!(entries(&sddl(&spool)), entries(&before));
        assert!(sddl(&work).contains(&name));
        // The next start finds nothing to remove, and leaves the broker's own directory alone.
        assert!(!revoke_own_grant(&spool, sid.as_psid()).unwrap());
        clear_stale_grants(std::slice::from_ref(&spool));
        assert!(sddl(&work).contains(&name));
    }

    /// A broker file that parses (`zkminer_witness_broker::config::key_file_paths` reads it as one)
    /// naming the key file `evm` for its RPC endpoint and `artifacts`, if any, for its artifacts.
    #[cfg(windows)]
    fn broker_file_naming_keys(evm: &str, artifacts: Option<&str>) -> String {
        let mut file = format!(
            "chain_rpc_host = \"rpc.example\"\nspool_dir = \"spool\"\n\
             [[evm_rpc]]\nalias = \"a\"\nurl = \"https://a.example\"\nchain_id = 1\n\
             method_sets = [\"base\"]\nkey_file = '{evm}'\n"
        );
        if let Some(key) = artifacts {
            file.push_str(&format!(
                "[artifacts]\nalias = \"b\"\nurl = \"https://b.example\"\nchain_id = 1\n\
                 key_file = '{key}'\n"
            ));
        }
        file
    }

    /// Windows: a grant an earlier build left on a directory that is no longer the spool is
    /// looked for wherever it would still reach something: above the broker file (an earlier
    /// spool that held it would let the broker rewrite it), above the spool named now and above
    /// the miner's own directories; and taken back there. One elsewhere is not looked at.
    #[cfg(windows)]
    #[test]
    fn a_grant_an_earlier_build_left_above_the_brokers_files_is_removed() {
        use zkminer_witness_winsandbox as ws;
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        // The earlier spool: the broker file's directory, its key in a directory below.
        let old = r.join("broker");
        std::fs::create_dir_all(old.join("keys")).unwrap();
        let config = old.join("broker.toml");
        std::fs::write(
            &config,
            broker_file_naming_keys("keys/a.key", Some(r"C:\elsewhere\b.key")),
        )
        .unwrap();
        std::fs::write(old.join("keys").join("a.key"), b"k").unwrap();
        let sid = ws::container_sid(ws::Role::Broker).unwrap();
        let name = sid.to_string_sid();
        ws::grant(&old, &sid, ws::Access::ReadWriteTree).unwrap();
        let unrelated = r.join("unrelated");
        std::fs::create_dir(&unrelated).unwrap();
        ws::grant(&unrelated, &sid, ws::Access::ReadWriteTree).unwrap();
        assert!(sddl(&config).contains(&name));

        let (spool, home) = (r.join("spool"), r.join("home").join(".zkminer"));
        let all = stale_grant_dirs(
            &config,
            &[kept("the miner's own directory", &home, true)],
            Some(&spool),
        );
        for dir in [
            old.clone(),
            old.join("keys"),
            spool.clone(),
            home.clone(),
            r.join("home"),
            Path::new(r"C:\elsewhere").to_path_buf(),
        ] {
            assert!(all.contains(&dir), "{} not in {all:?}", dir.display());
        }
        for above in r.ancestors() {
            assert!(all.contains(&above.to_path_buf()), "{}", above.display());
        }
        assert!(!all.contains(&unrelated));
        let mut once = all.clone();
        once.sort();
        once.dedup();
        assert_eq!(once.len(), all.len(), "{all:?}");

        // Taken back where it is listed (here only below the test's own directory: what is above
        // it is not the test's to write), with what was inherited from it.
        let ours: Vec<_> = all.into_iter().filter(|d| d.starts_with(r)).collect();
        clear_stale_grants(&ours);
        for freed in [&old, &config, &old.join("keys").join("a.key")] {
            let now = sddl(freed);
            assert!(!now.contains(&name), "{}: {now}", freed.display());
        }
        assert!(sddl(&unrelated).contains(&name));
    }
}

#[cfg(test)]
mod refresh_tests {
    use super::*;

    fn prefixes(n: usize) -> Vec<IpPrefix> {
        (0..n)
            .map(|i| IpPrefix {
                addr: std::net::IpAddr::from([10, (i >> 16) as u8, (i >> 8) as u8, i as u8]),
                len: 32,
            })
            .collect()
    }

    /// A list the broker takes is sent as it is; a longer one is never cut down to one that fits
    /// (the broker's floor would then refuse less than the miner's facts): the broker is told to
    /// refuse every address instead.
    #[test]
    fn a_list_too_long_for_the_broker_becomes_refuse_everything() {
        let own = vec![std::net::IpAddr::from([192, 0, 2, 1])];
        let fits = prefixes(MAX_REFRESH_ENTRIES - 1);
        assert_eq!(
            refresh_to_send(fits.clone(), own.clone()),
            (fits, own.clone(), None)
        );
        let (sent, sent_own, too_long) = refresh_to_send(prefixes(MAX_REFRESH_ENTRIES), own);
        assert_eq!(too_long, Some(MAX_REFRESH_ENTRIES + 1));
        assert!(sent_own.is_empty());
        assert_eq!(
            sent.iter()
                .map(|p| (p.addr.to_string(), p.len))
                .collect::<Vec<_>>(),
            vec![("0.0.0.0".to_string(), 0), ("::".to_string(), 0)]
        );
    }
}

#[cfg(test)]
mod bounded_lines_tests {
    use super::*;

    /// A broker writing megabytes without a newline costs the miner at most one line's bound.
    #[test]
    fn a_line_without_end_is_bounded() {
        let mut input = vec![b'x'; 8 << 20];
        input.extend_from_slice(b"\nshort\ntail");
        let mut lines = Vec::new();
        bounded_lines(&input[..], |l| lines.push(l.to_vec()));
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0].len(), MAX_LOG_LINE);
        assert_eq!(lines[1], b"short");
        assert_eq!(lines[2], b"tail");
    }

    /// A broker writing to its log without end filled the miner's log files, which have no size
    /// cap, and with them the filesystem the journal may share. Its lines are forwarded up to a
    /// budget a minute; the rest is dropped and counted in one line. Empty lines are not free.
    #[test]
    fn a_flood_of_broker_log_lines_is_forwarded_up_to_its_budget() {
        let t0 = std::time::Instant::now();
        // 16 MiB of 1 KiB lines within one minute.
        let line = [b'x'; 1023];
        let mut flood = Vec::new();
        for _ in 0..(16 << 10) {
            flood.extend_from_slice(&line);
            flood.push(b'\n');
        }
        let (mut forwarded, mut reports) = (0usize, Vec::new());
        budgeted_lines(
            &flood[..],
            || t0,
            |l| forwarded += l.len(),
            |d| reports.push(d),
        );
        assert!(forwarded <= LOG_BUDGET_BYTES, "{forwarded}");
        assert!(forwarded > LOG_BUDGET_BYTES / 2, "{forwarded}");
        assert_eq!(
            reports,
            vec![(16 << 10) * 1023 - forwarded as u64],
            "what was dropped, said once"
        );
        // A million empty lines: each costs its overhead, so few are forwarded.
        let empty = vec![b'\n'; 1 << 20];
        let (mut lines, mut reports) = (0usize, 0usize);
        budgeted_lines(&empty[..], || t0, |_| lines += 1, |_| reports += 1);
        assert_eq!(lines, LOG_BUDGET_BYTES / LOG_LINE_OVERHEAD);
        assert_eq!(reports, 0, "nothing but line ends was dropped");

        // The budget is per minute: the next minute forwards again, after saying what the last
        // one dropped; an honest broker's few lines are never touched.
        let mut b = LogBudget::new(t0);
        let big = LOG_BUDGET_BYTES - LOG_LINE_OVERHEAD;
        assert_eq!(b.take(big, t0), (true, None));
        assert_eq!(b.take(100, t0), (false, None));
        assert_eq!(b.take(50, t0 + Duration::from_secs(59)), (false, None));
        assert_eq!(
            b.take(100, t0 + LOG_BUDGET_WINDOW),
            (true, Some(150)),
            "a new minute"
        );
        assert_eq!(
            b.take(100, t0 + LOG_BUDGET_WINDOW * 3),
            (true, None),
            "nothing was dropped in that one"
        );
    }
}
