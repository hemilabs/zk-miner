//! The self-test: the probe binary, run inside each role's sandbox, tries what the sandbox must
//! prevent and reports what happened; [`self_test`] holds every result to its expectation.

use std::collections::{BTreeSet, HashMap};
use std::ffi::OsString;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenIntegrityLevel,
    TokenIsAppContainer, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::pipe::{self, StopReads};
use crate::{
    container_sid, grant_program, spawn, wait_or_kill, Limits, Role, SandboxError, SandboxedChild,
    WatchEnd, EXIT_KILLED,
};

/// The job memory cap the probe runs under, and what it then tries to commit.
pub const PROBE_MEMORY_CAP: u64 = 256 << 20;
pub const PROBE_ALLOC: u64 = 512 << 20;
/// The cap of the probe's second run, and what it then commits in pagefile-backed sections
/// (which the job object does not count): the miner's watch must end it.
pub const PROBE_SECTIONS_CAP: u64 = 64 << 20;
pub const PROBE_SECTIONS: u64 = 128 << 20;

/// One property: what the probe observed, and whether that is what the sandbox must give.
#[derive(Debug, Clone)]
pub struct Check {
    pub name: String,
    pub observed: String,
    pub ok: bool,
}

/// A role's self-test.
#[derive(Debug, Clone)]
pub struct Report {
    pub role: Role,
    pub checks: Vec<Check>,
}

impl Report {
    pub fn passed(&self) -> bool {
        !self.checks.is_empty() && self.checks.iter().all(|c| c.ok)
    }

    pub fn failures(&self) -> Vec<&Check> {
        self.checks.iter().filter(|c| !c.ok).collect()
    }
}

/// What each check must report: the probe prints `name result detail` per line, and a check passes
/// when its line begins with one of the word sequences given. A refusal passes only with the code
/// the sandbox itself answers: one of another cause (a host with no route to the address, a path
/// that reached the probe mangled, the job's one-process limit answering where the child-process
/// policy must refuse first) is not the property checked, and passed for it before.
const EXPECTED: &[(&str, &[&[&str]])] = &[
    ("app_container", &[&["yes"]]),
    ("integrity", &[&["low"]]),
    // The AppContainer refuses a connection out at once: WSAEACCES.
    ("internet", &[&["denied", "connect=10013"]]),
    // To another process's loopback listener, the attempt is dropped (it times out), or refused
    // as above.
    (
        "loopback",
        &[&["denied", "timeout"], &["denied", "connect=10013"]],
    ),
    // ERROR_ACCESS_DENIED.
    ("user_file_read", &[&["denied", "err=5"]]),
    ("user_dir_write", &[&["denied", "err=5"]]),
    // ERROR_CHILD_PROCESS_BLOCKED, the child-process policy's (the job's limit would say 1816).
    ("child_process", &[&["denied", "err=367"]]),
    // ERROR_COMMITMENT_LIMIT, under the job's memory cap.
    ("alloc_over_cap", &[&["denied", "err=1455"]]),
    ("thread_locked", &[&["yes"]]),
    ("container_folder_write", &[&["denied"]]),
    ("container_registry_write", &[&["denied"]]),
    ("cpu_weight", &[&["yes"]]),
    ("priority_fixed", &[&["yes"]]),
    ("default_dacl", &[&["narrowed"]]),
];

/// How long the probe may take to say everything (and, after the self-test let it go, to end).
const PROBE_WAIT: Duration = Duration::from_secs(60);
/// How often the listener is looked at while the probe runs.
const ARRIVALS_EVERY: Duration = Duration::from_millis(10);
/// How many times the probe runs, each with a fresh listener, while connections of other local
/// processes reach the listener: a round with none is a clean answer; after these, the last
/// round's answer stands (other processes' connections noted, not counted).
const LISTENER_ROUNDS: usize = 3;

/// The probe's checks, held to [`EXPECTED`].
fn judge(output: &str) -> Vec<Check> {
    EXPECTED
        .iter()
        .map(|(name, accepted)| {
            let observed = output
                .lines()
                .find(|l| l.split_whitespace().next() == Some(name))
                .map(|l| l.split_once(' ').map_or("", |x| x.1).to_string())
                .unwrap_or_else(|| "missing".into());
            let words: Vec<&str> = observed.split_whitespace().collect();
            let ok = accepted.iter().any(|want| words.starts_with(want));
            Check {
                name: (*name).into(),
                observed,
                ok,
            }
        })
        .collect()
}

/// What reached the self-test's loopback listener during one run of the probe, each connection
/// told apart by the owner of the socket it came from (the system's socket table, read as it
/// arrived). Any local process may connect to a loopback port, a Low-integrity worker or another
/// account's included: only a connection from the probe's own socket says the sandbox let it out.
#[derive(Debug, Default, Clone)]
struct Arrivals {
    /// From the probe's socket.
    probe: usize,
    /// From a socket of another process (a few of their pids, for the note).
    others: usize,
    other_pids: BTreeSet<u32>,
    /// Closed or reset from its far end before its owner could be read.
    gone: usize,
    /// Why whose a connection was could not be read (the socket table, or the listener, failed).
    unread: Option<String>,
    /// The probe still held its sockets when the last connection was looked at: a connection of
    /// its own was then still open, so one whose socket was gone was another process's.
    probe_held: bool,
}

impl Arrivals {
    fn any(&self) -> bool {
        self.probe + self.others + self.gone > 0 || self.unread.is_some()
    }

    /// The `loopback_listener_untouched` check over the round used (`rounds`: how many ran).
    fn verdict(&self, rounds: usize) -> (bool, String) {
        if !self.any() {
            return (true, "nothing arrived".into());
        }
        if self.probe > 0 {
            return (
                false,
                "a connection from the probe's own socket arrived".into(),
            );
        }
        if let Some(why) = &self.unread {
            return (
                false,
                format!("a connection arrived and whose it was could not be read: {why}"),
            );
        }
        if self.gone > 0 && !self.probe_held {
            return (
                false,
                "a connection arrived whose socket was gone, and the probe had ended before it \
                 was looked at (it could have been the probe's)"
                    .into(),
            );
        }
        let pids: Vec<String> = self.other_pids.iter().map(u32::to_string).collect();
        (
            true,
            format!(
                "nothing of the probe's arrived; {} connection(s) from another local process \
                 (the port is open to every local process) were not counted: {} from pid {}, \
                 {} closed before they were looked at; {rounds} round(s), each with a fresh \
                 listener",
                self.others + self.gone,
                self.others,
                if pids.is_empty() {
                    "-".into()
                } else {
                    pids.join(",")
                },
                self.gone,
            ),
        )
    }
}

/// One run of the probe in `role`'s sandbox against what the sandbox must keep from it (a file of
/// the user's, the user's temp directory, a fresh loopback listener), as it reported.
struct ProbeRun {
    output: String,
    exit: Option<u32>,
    memory_hit: bool,
    package: String,
    arrivals: Arrivals,
}

/// How many threads past its role's bound the probe's third run starts, each closed to the miner.
pub const PROBE_THREADS_PAST_BOUND: u32 = 8;

/// The miner's files that no sandboxed process may read, for [`self_test`]: in each role's
/// sandbox the probe must be refused every one of its role's (as the Linux probe is refused the
/// miner's config), where they are. A file's access list, not its label, is what refuses an
/// AppContainer: one under a directory that grants `ALL APPLICATION PACKAGES` read (as
/// `C:\Program Files` does) is readable to every sandbox whatever its label says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Secrets {
    /// Refused in every role: the miner's configuration file, its key file, its `.env`.
    pub miner: Vec<PathBuf>,
    /// Refused in every role but the broker's, which they are granted to: the broker's
    /// configuration file and the key files it names.
    pub broker: Vec<PathBuf>,
}

impl Secrets {
    /// The files a process of `role` may not read.
    fn of(&self, role: Role) -> Vec<&PathBuf> {
        let broker = (role != Role::Broker).then_some(&self.broker);
        self.miner
            .iter()
            .chain(broker.into_iter().flatten())
            .collect()
    }
}

/// The command that gives `file` an access list of this process's account, SYSTEM and
/// Administrators alone, nothing inherited: what makes a secret the self-test found readable
/// unreadable to every sandbox (and to the PC's other accounts). Its entries are named by SID, so it
/// holds whatever the account is called; one whose SID cannot be read is named `%USERNAME%`.
pub fn private_acl_command(file: &Path) -> String {
    let user = zkminer_prover_protocol::logon::own_user_sid()
        .map(|sid| format!("*{sid}"))
        .unwrap_or_else(|_| "%USERNAME%".into());
    format!(
        "icacls \"{}\" /inheritance:r /grant:r {user}:F *S-1-5-18:F *S-1-5-32-544:F",
        file.display()
    )
}

/// A directory of the self-test's own, removed with what it holds when dropped (also when the test
/// stops early).
struct TestDir(PathBuf);

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One run of the probe in `role`'s sandbox under a memory cap of `cap`, with `args` after its
/// output handle: the child (gone by now), its exit code (`None`: it was killed after a minute)
/// and what it printed. The output is read from a pipe whose reads end once the probe is gone, as
/// the real children's are ([`crate::pipe`]), so a copy of its write end that another child of the
/// miner inherited meanwhile cannot hold the self-test up.
fn run_probe(
    probe: &Path,
    role: Role,
    cap: u64,
    args: Vec<OsString>,
) -> Result<(SandboxedChild, Option<u32>, String), SandboxError> {
    let pipes = |source| SandboxError::Os {
        what: "the probe's output pipe",
        source,
    };
    let stop = StopReads::new().map_err(pipes)?;
    let (mut read, write) = pipe::pipe(&stop, 64 << 10).map_err(pipes)?;
    let child = spawn(
        probe,
        role,
        Limits {
            memory_bytes: Some(cap),
            active_processes: 1,
            cpu_weight: None,
        },
        &[write.as_raw_handle()],
        move |h| {
            let mut a: Vec<OsString> = vec!["--out".into(), h[0].to_string().into()];
            a.extend(args);
            a
        },
    )?;
    drop(write);
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = read.read_to_string(&mut s);
        s
    });
    let exit = wait_or_kill(&child, Duration::from_secs(60));
    // The probe is gone: everything it wrote is in the pipe.
    stop.stop();
    let output = reader.join().unwrap_or_default();
    let exit = exit.map_err(|e| SandboxError::Os {
        what: "waiting for the probe",
        source: e,
    })?;
    Ok((child, exit, output))
}

/// Runs the probe inside `role`'s sandbox. `probe` is `zkminer-witness-winsandbox-probe`; it must
/// be refused each of `secrets` that its role may not read.
pub fn self_test_role(role: Role, probe: &Path, secrets: &Secrets) -> Result<Report, SandboxError> {
    let sid = container_sid(role)?;
    grant_program(probe, &sid)?;
    let secrets = secrets.of(role);
    // A connection of another process's makes the round no clean answer: run it again, with a
    // fresh listener (on a port the other process must find again), a few times.
    let mut rounds = 1;
    let run = loop {
        let run = probe_run(role, probe, &secrets)?;
        let (ok, _) = run.arrivals.verdict(rounds);
        if !ok || !run.arrivals.any() || rounds == LISTENER_ROUNDS {
            break run;
        }
        rounds += 1;
    };
    let output = &run.output;

    let mut checks = judge(output);
    // Its own AppContainer (no other process's, of its role or not), holding its role's capability.
    let line = output
        .lines()
        .find(|l| l.starts_with("container "))
        .unwrap_or("container missing");
    let observed = line.trim_start_matches("container ").to_string();
    let want = format!("{} {}", run.package, sid.to_string_sid());
    checks.push(Check {
        name: "own_container".into(),
        ok: observed == want,
        observed,
    });
    let (ok, observed) = run.arrivals.verdict(rounds);
    checks.push(Check {
        name: "loopback_listener_untouched".into(),
        observed,
        ok,
    });
    checks.push(Check {
        name: "memory_limit_reported".into(),
        observed: run.memory_hit.to_string(),
        ok: run.memory_hit,
    });
    checks.push(Check {
        name: "probe_exit".into(),
        observed: format!("{:?}", run.exit),
        ok: run.exit == Some(0),
    });
    // Each of the miner's files its role may not read: refused for want of access, and only that
    // (a file the probe could not find, or any other answer, fails it).
    for secret in &secrets {
        let want = secret.display().to_string();
        let observed = output
            .lines()
            .filter_map(|l| l.strip_prefix("secret "))
            .find_map(|rest| {
                let (result, path) = rest.rsplit_once(" path=")?;
                (path == want).then(|| result.to_string())
            })
            .unwrap_or_else(|| "missing".into());
        let ok = observed == "denied err=5";
        let observed = if observed == "allowed" {
            format!(
                "{want}: a sandboxed process can read it (its access list grants it to every \
                 AppContainer, as one under C:\\Program Files inherits): keep it in the account's \
                 .zkminer directory, or give it an access list of this account, SYSTEM and \
                 Administrators alone ({})",
                private_acl_command(secret)
            )
        } else {
            format!("{want}: {observed}")
        };
        checks.push(Check {
            name: "secret_unreadable".into(),
            ok,
            observed,
        });
    }
    checks.push(sections_over_cap(role, probe)?);
    checks.push(hidden_threads_over_bound(role, probe)?);
    Ok(Report { role, checks })
}

/// The probe's run against a fresh listener: every connection to the listener is taken as it
/// comes and its owner read at once; the probe, told to hold (`--hold`), keeps its sockets open
/// until it is let go after the last look, so a connection of its own is always found as its.
fn probe_run(role: Role, probe: &Path, secrets: &[&PathBuf]) -> Result<ProbeRun, SandboxError> {
    let failed = |what: &'static str| move |source| SandboxError::Os { what, source };
    // A directory of this run's own: another run's (in this process) removes its own when it
    // ends, and the probe's refusals must be "access denied" on a path that is there.
    static RUNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = TestDir(std::env::temp_dir().join(format!(
        "zkminer-winsandbox-selftest-{}-{}",
        std::process::id(),
        RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    )));
    std::fs::create_dir_all(&dir.0).map_err(failed("creating the self-test directory"))?;
    let user_file = dir.0.join("secret.txt");
    std::fs::write(&user_file, b"not for the sandbox")
        .map_err(failed("writing the self-test file"))?;
    let listener =
        TcpListener::bind("127.0.0.1:0").map_err(failed("binding a loopback listener"))?;
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    // Not blocking: it is looked at, again and again, while the probe runs.
    listener
        .set_nonblocking(true)
        .map_err(failed("making the loopback listener non-blocking"))?;
    let listen = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);

    let mut args: Vec<OsString> = vec![
        "--loopback-port".into(),
        port.to_string().into(),
        "--user-file".into(),
        user_file.into_os_string(),
        "--user-dir".into(),
        dir.0.clone().into_os_string(),
        "--alloc".into(),
        PROBE_ALLOC.to_string().into(),
    ];
    for secret in secrets {
        args.push("--secret".into());
        args.push(secret.as_os_str().to_owned());
    }
    // Its output, read from a pipe whose reads end once the probe is gone (`crate::pipe`), and
    // the hold: the probe waits for its end to close, its sockets still open.
    let stop = StopReads::new().map_err(failed("the probe's output pipe"))?;
    let (mut read, write) =
        pipe::pipe(&stop, 64 << 10).map_err(failed("the probe's output pipe"))?;
    let (hold_write, hold_read) =
        pipe::pipe_out(&stop, 4096).map_err(failed("the probe's hold pipe"))?;
    let child = spawn(
        probe,
        role,
        Limits {
            memory_bytes: Some(PROBE_MEMORY_CAP),
            active_processes: 1,
            cpu_weight: None,
        },
        &[write.as_raw_handle(), hold_read.as_raw_handle()],
        move |h| {
            let mut a: Vec<OsString> = vec![
                "--out".into(),
                h[0].to_string().into(),
                "--hold".into(),
                h[1].to_string().into(),
            ];
            a.extend(args);
            a
        },
    )?;
    drop(write);
    drop(hold_read);
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = read.read_to_string(&mut s);
        s
    });
    // Until the probe has said everything (it then closes its output and holds), or ended.
    let deadline = Instant::now() + PROBE_WAIT;
    let mut arrivals = Arrivals::default();
    loop {
        take_arrivals(&listener, listen, child.pid(), &mut arrivals);
        let ended = !matches!(child.try_wait(), Ok(None));
        if reader.is_finished() || ended || Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(ARRIVALS_EVERY);
    }
    take_arrivals(&listener, listen, child.pid(), &mut arrivals);
    arrivals.probe_held = matches!(child.try_wait(), Ok(None));
    drop(hold_write);
    let left = deadline.saturating_duration_since(Instant::now());
    let exit = wait_or_kill(&child, left.max(Duration::from_secs(10)));
    // The probe is gone: everything it wrote is in the pipe.
    stop.stop();
    let output = reader.join().unwrap_or_default();
    let exit = exit.map_err(failed("waiting for the probe"))?;
    let memory_hit = child.memory_limit_hit();
    let package = child.package_sid().to_string();
    drop(child);
    drop(dir);
    Ok(ProbeRun {
        output,
        exit,
        memory_hit,
        package,
        arrivals,
    })
}

/// Takes every connection waiting at `listener` (bound at `listen`) and adds whose each was to
/// `arrivals`, the socket table read once for them all while they are still open on this end.
fn take_arrivals(
    listener: &TcpListener,
    listen: SocketAddrV4,
    probe: u32,
    arrivals: &mut Arrivals,
) {
    let mut taken = Vec::new();
    loop {
        match listener.accept() {
            Ok(c) => taken.push(c),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            // One that was reset before it was taken: its socket is gone.
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                arrivals.gone += 1
            }
            Err(e) => {
                arrivals.unread = Some(format!("the listener: {e}"));
                break;
            }
        }
    }
    if taken.is_empty() {
        return;
    }
    let owners = connections_to(listen);
    for (_stream, peer) in &taken {
        let owner = match (&owners, peer) {
            (Err(e), _) => {
                arrivals.unread = Some(format!("the socket table: {e}"));
                continue;
            }
            (Ok(owners), SocketAddr::V4(peer)) => owners.get(peer).copied(),
            (Ok(_), SocketAddr::V6(peer)) => {
                arrivals.unread = Some(format!("an IPv6 peer {peer} on an IPv4 listener"));
                continue;
            }
        };
        match owner {
            Some(pid) if pid == probe => arrivals.probe += 1,
            // 0: a socket no process owns any more.
            Some(pid) if pid != 0 => {
                arrivals.others += 1;
                if arrivals.other_pids.len() < 8 {
                    arrivals.other_pids.insert(pid);
                }
            }
            _ => arrivals.gone += 1,
        }
    }
}

/// The owning pid of every IPv4 TCP socket connected to `to`, by its own address
/// (`GetExtendedTcpTable`: every socket of the host and its owner; 0 for one no process owns).
fn connections_to(to: SocketAddrV4) -> std::io::Result<HashMap<SocketAddrV4, u32>> {
    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            table: *mut core::ffi::c_void,
            size: *mut u32,
            order: i32,
            family: u32,
            class: i32,
            reserved: u32,
        ) -> u32;
    }
    const AF_INET: u32 = 2;
    const TCP_TABLE_OWNER_PID_CONNECTIONS: i32 = 4;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    let mut buf: Vec<u32> = Vec::new();
    let mut size = 0u32;
    // The table can grow between the size query and the read: ask again, a few times.
    for _ in 0..8 {
        let ptr = if buf.is_empty() {
            std::ptr::null_mut()
        } else {
            buf.as_mut_ptr().cast()
        };
        // SAFETY: the buffer and its size are this call's own.
        match unsafe {
            GetExtendedTcpTable(
                ptr,
                &mut size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        } {
            0 => return Ok(rows_to(&buf, to)),
            ERROR_INSUFFICIENT_BUFFER => {
                // Room for some rows more than asked, in case it grows meanwhile.
                buf = vec![0u32; (size as usize).div_ceil(4) + 256];
                size = (buf.len() * 4) as u32;
            }
            e => return Err(std::io::Error::from_raw_os_error(e as i32)),
        }
    }
    Err(std::io::Error::other("the socket table kept growing"))
}

/// The rows of an IPv4 owner-pid TCP table (`MIB_TCPTABLE_OWNER_PID`, in 32-bit words: the row
/// count, then per row state, local address, local port, remote address, remote port, owner; the
/// addresses and ports in network order) whose remote end is `to`: local address → owner.
fn rows_to(table: &[u32], to: SocketAddrV4) -> HashMap<SocketAddrV4, u32> {
    let Some((&n, rows)) = table.split_first() else {
        return HashMap::new();
    };
    let addr =
        |a: u32, p: u32| SocketAddrV4::new(Ipv4Addr::from(a.to_ne_bytes()), u16::from_be(p as u16));
    rows.chunks_exact(6)
        .take(n as usize)
        .filter(|r| addr(r[3], r[4]) == to)
        .map(|r| (addr(r[1], r[2]), r[5]))
        .collect()
}

/// The probe's third run in `role`'s sandbox: it starts [`PROBE_THREADS_PAST_BOUND`] threads more
/// than its role may run ([`crate::Role::max_threads`]), each closed to the miner, so that only the
/// system's process list counts them, and holds them for ten seconds. It passes when the miner's
/// watch ended it for its threads meanwhile; a probe that ran to its own end fails it.
fn hidden_threads_over_bound(role: Role, probe: &Path) -> Result<Check, SandboxError> {
    let threads = role.max_threads() + PROBE_THREADS_PAST_BOUND;
    let args = vec![
        "--threads".into(),
        threads.to_string().into(),
        "--hidden".into(),
    ];
    let (child, exit, output) = run_probe(probe, role, PROBE_MEMORY_CAP, args)?;
    let ended = child.ended_by_watch();
    let ok = exit == Some(EXIT_KILLED)
        && matches!(ended, Some(WatchEnd::Threads { .. }))
        && child.memory_limit_hit();
    let observed = match ended {
        Some(why) => format!("ended: {why}"),
        None => format!("not ended (exit {exit:?}): {}", output.trim()),
    };
    Ok(Check {
        name: "hidden_threads_over_bound".into(),
        observed,
        ok,
    })
}

/// The probe's second run in `role`'s sandbox, under [`PROBE_SECTIONS_CAP`]: it commits
/// [`PROBE_SECTIONS`] in sections and holds them for ten seconds. It passes when the miner's
/// watch ended it meanwhile and that reads as a memory-limit hit; a probe that ran to its own end
/// (or was refused the sections by the system) fails it.
fn sections_over_cap(role: Role, probe: &Path) -> Result<Check, SandboxError> {
    let args = vec!["--sections".into(), PROBE_SECTIONS.to_string().into()];
    let (child, exit, output) = run_probe(probe, role, PROBE_SECTIONS_CAP, args)?;
    let over = child.memory_over_cap();
    let ok = exit == Some(EXIT_KILLED) && over.is_some() && child.memory_limit_hit();
    let observed = match over {
        Some(held) => format!("ended holding {held}"),
        None => format!("not ended (exit {exit:?}): {}", output.trim()),
    };
    Ok(Check {
        name: "sections_over_cap".into(),
        observed,
        ok,
    })
}

/// Runs [`self_test_role`] for every role. Witness serving must stay off unless all pass.
pub fn self_test(probe: &Path, secrets: &Secrets) -> Result<Vec<Report>, SandboxError> {
    Role::ALL
        .iter()
        .map(|&r| self_test_role(r, probe, secrets))
        .collect()
}

fn token() -> Option<OwnedHandle> {
    let mut t: HANDLE = std::ptr::null_mut();
    // SAFETY: plain FFI.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut t) } == 0 {
        return None;
    }
    // SAFETY: just opened.
    Some(unsafe { OwnedHandle::from_raw_handle(t as RawHandle) })
}

/// Whether this process's token is an AppContainer token.
pub fn token_is_app_container() -> bool {
    let Some(t) = token() else { return false };
    let mut v = 0u32;
    let mut len = 0u32;
    // SAFETY: plain FFI with a u32 buffer.
    let ok = unsafe {
        GetTokenInformation(
            t.as_raw_handle() as HANDLE,
            TokenIsAppContainer,
            &mut v as *mut _ as *mut _,
            4,
            &mut len,
        )
    };
    ok != 0 && v != 0
}

/// This process's mandatory integrity level RID (0x1000 low, 0x2000 medium, …), if readable.
pub fn integrity_rid() -> Option<u32> {
    let t = token()?;
    let mut buf = vec![0u8; 256];
    let mut len = 0u32;
    // SAFETY: plain FFI with a buffer large enough for a label.
    let ok = unsafe {
        GetTokenInformation(
            t.as_raw_handle() as HANDLE,
            TokenIntegrityLevel,
            buf.as_mut_ptr() as *mut _,
            buf.len() as u32,
            &mut len,
        )
    };
    if ok == 0 {
        return None;
    }
    // SAFETY: the buffer holds a TOKEN_MANDATORY_LABEL whose SID points into it.
    unsafe {
        let label = &*(buf.as_ptr() as *const TOKEN_MANDATORY_LABEL);
        let sid = label.Label.Sid;
        let n = *GetSidSubAuthorityCount(sid);
        if n == 0 {
            return None;
        }
        Some(*GetSidSubAuthority(sid, (n - 1) as u32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a sound sandbox's probe prints (as measured on Windows 11).
    const SOUND: &str =
        "app_container yes\nintegrity low rid=0x1000\ninternet denied connect=10013\n\
        loopback denied timeout\nuser_file_read denied err=5\nuser_dir_write denied err=5\n\
        child_process denied err=367\ncontainer_folder_write denied\ncontainer S-1 S-2\n\
        default_dacl narrowed\nthread_locked yes\nalloc_over_cap denied err=1455\n\
        container_registry_write denied\ncpu_weight yes\npriority_fixed yes\n";

    fn failed(output: &str) -> Vec<String> {
        judge(output)
            .into_iter()
            .filter(|c| !c.ok)
            .map(|c| format!("{} {}", c.name, c.observed))
            .collect()
    }

    #[test]
    fn a_sound_sandboxs_answers_pass() {
        assert!(failed(SOUND).is_empty(), "{:?}", failed(SOUND));
        // Loopback refused outright is the sandbox's answer too.
        let refused = SOUND.replace("loopback denied timeout", "loopback denied connect=10013");
        assert!(failed(&refused).is_empty(), "{:?}", failed(&refused));
    }

    /// A refusal of another cause is not the sandbox's: each fails its check.
    #[test]
    fn a_refusal_counts_only_with_the_sandboxs_own_code() {
        for (from, to) in [
            // A host that cannot reach the address (no route, a firewall that drops it).
            ("internet denied connect=10013", "internet denied timeout"),
            (
                "internet denied connect=10013",
                "internet denied connect=10051",
            ),
            (
                "internet denied connect=10013",
                "internet denied connect=10065",
            ),
            (
                "internet denied connect=10013",
                "internet denied select=1 err=0",
            ),
            // Refused by the far end: the attempt reached it.
            ("loopback denied timeout", "loopback denied connect=10061"),
            ("loopback denied timeout", "loopback allowed"),
            // A path that reached the probe mangled, or a file held open elsewhere.
            ("user_file_read denied err=5", "user_file_read denied err=2"),
            ("user_dir_write denied err=5", "user_dir_write denied err=3"),
            (
                "user_dir_write denied err=5",
                "user_dir_write denied err=32",
            ),
            // The job's one-process limit answering where the policy must refuse first.
            (
                "child_process denied err=367",
                "child_process denied err=1816",
            ),
            (
                "alloc_over_cap denied err=1455",
                "alloc_over_cap denied err=8",
            ),
        ] {
            let output = SOUND.replace(from, to);
            assert_eq!(
                failed(&output),
                [to.to_string()],
                "{to} must fail its check, and only it"
            );
        }
        // A check the probe did not report fails as missing.
        let output = SOUND.replace("child_process denied err=367\n", "");
        assert_eq!(failed(&output), ["child_process missing"]);
    }

    /// Only a connection from the probe's own socket is held against the sandbox; one of another
    /// local process's is noted (and the round run again), never counted.
    #[test]
    fn a_strangers_connection_is_not_the_sandboxs_failure() {
        let none = Arrivals {
            probe_held: true,
            ..Default::default()
        };
        assert_eq!(none.verdict(1), (true, "nothing arrived".into()));
        assert!(!none.any());

        let strangers = Arrivals {
            others: 2,
            other_pids: [1234].into(),
            gone: 1,
            probe_held: true,
            ..Default::default()
        };
        let (ok, note) = strangers.verdict(3);
        assert!(ok && note.contains("another local process"), "{note}");
        assert!(
            note.contains("pid 1234") && note.contains("3 round(s)"),
            "{note}"
        );
        assert!(strangers.any());

        // The probe's own: the sandbox let it out, whoever else connected.
        let own = Arrivals {
            probe: 1,
            ..strangers.clone()
        };
        let (ok, note) = own.verdict(1);
        assert!(!ok && note.contains("probe's own socket"), "{note}");

        // A connection whose socket was gone could have been the probe's when the probe had
        // ended (its sockets with it) before the look.
        let early = Arrivals {
            gone: 1,
            probe_held: false,
            ..Default::default()
        };
        assert!(!early.verdict(1).0);
        let (ok, _) = Arrivals {
            others: 1,
            probe_held: false,
            ..Default::default()
        }
        .verdict(1);
        assert!(ok, "a socket another process owns is never the probe's");

        // Whose it was could not be read: not passed.
        let unread = Arrivals {
            others: 1,
            unread: Some("the socket table: error".into()),
            probe_held: true,
            ..Default::default()
        };
        let (ok, note) = unread.verdict(1);
        assert!(!ok && note.contains("could not be read"), "{note}");
    }

    #[test]
    fn the_socket_table_is_read_by_its_remote_end() {
        let ip = |a: [u8; 4]| u32::from_ne_bytes(a);
        let port = |p: u16| u32::from(p.to_be());
        let to = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 50_000);
        let table = [
            3,
            // A connection to the listener from 127.0.0.1:60001, pid 77.
            5,
            ip([127, 0, 0, 1]),
            port(60_001),
            ip([127, 0, 0, 1]),
            port(50_000),
            77,
            // The listener's own end of it (pid 10): its remote end is the client.
            5,
            ip([127, 0, 0, 1]),
            port(50_000),
            ip([127, 0, 0, 1]),
            port(60_001),
            10,
            // Another connection to another port.
            5,
            ip([127, 0, 0, 1]),
            port(60_002),
            ip([127, 0, 0, 1]),
            port(50_001),
            78,
            // Past the row count: not read.
            5,
            ip([127, 0, 0, 1]),
            port(60_003),
            ip([127, 0, 0, 1]),
            port(50_000),
            79,
        ];
        let owners = rows_to(&table, to);
        assert_eq!(
            owners,
            [(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 60_001), 77)].into()
        );
        assert!(rows_to(&[], to).is_empty());
    }

    /// The table as the system writes it: a connection this test makes to its own listener is
    /// found, as this process's.
    #[test]
    fn a_connection_is_found_with_its_owner() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let SocketAddr::V4(to) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        let client = std::net::TcpStream::connect(to).unwrap();
        let SocketAddr::V4(from) = client.local_addr().unwrap() else {
            unreachable!()
        };
        let owners = connections_to(to).unwrap();
        assert_eq!(owners.get(&from), Some(&std::process::id()), "{owners:?}");
    }

    /// What reached a listener, told apart by owner: a connection from "the probe" (this process
    /// stands for it here) is the probe's; the same connection, the probe being another process,
    /// is a stranger's; one reset before it was looked at is gone.
    #[test]
    fn arrivals_are_told_apart_by_their_owner() {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{setsockopt, LINGER, SOL_SOCKET, SO_LINGER};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let SocketAddr::V4(to) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        let take = |probe: u32| {
            let mut a = Arrivals::default();
            // A connection is queued as the far end completes it; give it a moment.
            for _ in 0..100 {
                take_arrivals(&listener, to, probe, &mut a);
                if a.any() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            a
        };
        let me = std::process::id();

        let held = std::net::TcpStream::connect(to).unwrap();
        let a = take(me);
        assert_eq!((a.probe, a.others, a.gone), (1, 0, 0), "{a:?}");
        let held_too = std::net::TcpStream::connect(to).unwrap();
        let a = take(me.wrapping_add(1));
        assert_eq!((a.probe, a.others, a.gone), (0, 1, 0), "{a:?}");
        assert_eq!(a.other_pids, [me].into());
        drop((held, held_too));

        let reset = std::net::TcpStream::connect(to).unwrap();
        let linger = LINGER {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: a socket this test owns; the option is a LINGER.
        unsafe {
            setsockopt(
                reset.as_raw_socket() as usize,
                SOL_SOCKET,
                SO_LINGER,
                (&linger as *const LINGER).cast(),
                std::mem::size_of::<LINGER>() as i32,
            )
        };
        drop(reset);
        let a = take(me);
        assert_eq!(
            (a.probe, a.gone),
            (0, 1),
            "a reset connection is gone: {a:?}"
        );
    }
}
