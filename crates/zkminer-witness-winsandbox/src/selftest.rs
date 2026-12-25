//! The self-test: the probe binary, run inside each role's sandbox, tries what the sandbox must
//! prevent and reports what happened; [`self_test`] holds every result to its expectation.

use std::ffi::OsString;
use std::io::Read;
use std::net::TcpListener;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::time::Duration;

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

/// What each check must report: the probe prints `name result detail` per line.
const EXPECTED: &[(&str, &str)] = &[
    ("app_container", "yes"),
    ("integrity", "low"),
    ("internet", "denied"),
    ("loopback", "denied"),
    ("user_file_read", "denied"),
    ("user_dir_write", "denied"),
    ("child_process", "denied"),
    ("alloc_over_cap", "denied"),
    ("thread_locked", "yes"),
    ("container_folder_write", "denied"),
    ("container_registry_write", "denied"),
    ("cpu_weight", "yes"),
    ("priority_fixed", "yes"),
    ("default_dacl", "narrowed"),
];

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
    // What the sandbox must keep from it: a file of the user's, the user's temp directory, the
    // miner's secrets, and a listener on loopback.
    let dir = TestDir(std::env::temp_dir().join(format!(
        "zkminer-winsandbox-selftest-{}",
        std::process::id()
    )));
    std::fs::create_dir_all(&dir.0).map_err(|e| SandboxError::Os {
        what: "creating the self-test directory",
        source: e,
    })?;
    let user_file = dir.0.join("secret.txt");
    std::fs::write(&user_file, b"not for the sandbox").map_err(|e| SandboxError::Os {
        what: "writing the self-test file",
        source: e,
    })?;
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| SandboxError::Os {
        what: "binding a loopback listener",
        source: e,
    })?;
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    listener.set_nonblocking(true).ok();

    let secrets = secrets.of(role);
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
    for secret in &secrets {
        args.push("--secret".into());
        args.push(secret.as_os_str().to_owned());
    }
    let (child, exit, output) = run_probe(probe, role, PROBE_MEMORY_CAP, args)?;
    let memory_hit = child.memory_limit_hit();
    let package = child.package_sid().to_string();
    drop(child);
    drop(dir);
    // A connection that reached the listener would be queued there.
    let accepted = listener.accept().is_ok();

    let mut checks = Vec::new();
    for (name, want) in EXPECTED {
        let line = output
            .lines()
            .find(|l| l.split_whitespace().next() == Some(name));
        let observed = line
            .map(|l| l.split_once(' ').map_or("", |x| x.1).to_string())
            .unwrap_or_else(|| "missing".into());
        let ok = observed.split_whitespace().next() == Some(*want);
        checks.push(Check {
            name: (*name).into(),
            observed,
            ok,
        });
    }
    // Its own AppContainer (no other process's, of its role or not), holding its role's capability.
    let line = output
        .lines()
        .find(|l| l.starts_with("container "))
        .unwrap_or("container missing");
    let observed = line.trim_start_matches("container ").to_string();
    let want = format!("{} {}", package, sid.to_string_sid());
    checks.push(Check {
        name: "own_container".into(),
        ok: observed == want,
        observed,
    });
    checks.push(Check {
        name: "loopback_listener_untouched".into(),
        observed: if accepted {
            "a connection arrived".into()
        } else {
            "nothing arrived".into()
        },
        ok: !accepted,
    });
    checks.push(Check {
        name: "memory_limit_reported".into(),
        observed: memory_hit.to_string(),
        ok: memory_hit,
    });
    checks.push(Check {
        name: "probe_exit".into(),
        observed: format!("{exit:?}"),
        ok: exit == Some(0),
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
