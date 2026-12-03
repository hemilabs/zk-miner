//! macOS: the miner's start-up reaper for orphaned SP1 workers and servers (SP1 Metal port, item
//! KS1E; the follow-up of KS1D-WRK's finding U4).
//!
//! Before `zkminer` starts any prover worker (`Dispatcher::discover_and_spawn`, which `run`, the TUI,
//! `benchmark` and the simulations all go through), it ends what an earlier miner of this install
//! left: `zkminer-prove-sp1` workers and `sp1-gpu-server-metal` servers (and their Groth16 helpers,
//! the same binary) whose dispatcher or worker is gone. Such a leftover holds unified memory (up to
//! 21 GiB at `2^28`) that the new SP1 server's start-time choice would count as taken.
//!
//! Since KS1D-WRK a worker whose dispatcher dies ends itself and its server within about 0.1 s, and
//! the next SP1 worker's own start-up reaper (`zkminer-prove-sp1`, `macos_procs.rs`) ends older
//! orphans. This reaper covers the rest in the miner itself: a worker of an older build (one that
//! does not end itself, as KIT-FINAL's), and a server whose worker was SIGKILLed.
//!
//! **What is ended** ([`is_orphan_of_install`]), all of it required:
//! - the executable's file name is `zkminer-prove-sp1` or `sp1-gpu-server-metal`;
//! - the process is this user's and not a zombie;
//! - its parent is launchd (pid 1): a Mac has no subreaper, so this is what "orphaned" means. A
//!   process with a live parent (a running miner's worker, its server) is never touched;
//! - its executable lies in one of this install's directories ([`install_dirs`]: exactly where this
//!   miner looks for its workers, `discovery::discover_workers`'s directories, and `~/.sp1/bin`,
//!   where the worker installs and runs the server), compared after resolving links. A miner of
//!   another install, and anything run from elsewhere, is not this one's. Not `$PATH` (discovery's
//!   last resort; far too broad to end processes in), and since KS1F not this executable's
//!   `provers/` either: discovery never starts a worker from there, so no earlier miner left one;
//! - a worker, as the worker's own reaper requires (`is_orphaned_worker`): it leads its own process
//!   group (the dispatcher spawns every worker with `process_group(0)`) and was started with no
//!   argument (its name alone, as the dispatcher starts it). A `--benchmark` or other run by hand is
//!   left alone.
//!
//! Each selected process is ended with what it started ([`victims`]): its descendants, and, for a
//! worker that leads its group, the group's other members whose parent is launchd or already one of
//! the victims; all this user's. SIGTERM first (a dispatcher-started worker then ends its own server
//! group and removes the server's socket), then, after [`TERM_WAIT`], SIGKILL for what is left and
//! anything it started meanwhile, then up to [`KILL_WAIT`] for them to finish exiting. Every signal
//! is sent only after the pid's start time is checked again, so a pid the kernel has handed to
//! another process is never signalled. Each process ended is logged.
//!
//! The rule is the worker's (`macos_procs::is_orphaned_server` and `is_orphaned_worker`, KS1D-WRK),
//! narrowed by the install's directories; the code is not shared. The worker is a binary crate that
//! depends on `zkminer-prover-protocol` only, and its process code is `libc` FFI, which that protocol
//! crate (no `libc`) should not carry. This crate already reads processes with libproc on its own
//! (`memory::proc_identity`, `worker::macos_live_group_members`).
//!
//! macOS only, `std` and `libc` only.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The SP1 worker's file name, as installed (`provers/zkminer-prove-sp1`).
pub const WORKER_NAME: &str = "zkminer-prove-sp1";

/// The Metal SP1 server's file name, as installed (`provers/` and `~/.sp1/bin/`); its Groth16 CPU
/// helper is the same binary.
pub const SERVER_NAME: &str = "sp1-gpu-server-metal";

/// How long a SIGTERMed orphan has to exit before it is SIGKILLed.
pub const TERM_WAIT: Duration = Duration::from_secs(2);

/// How long to wait for SIGKILLed orphans to finish exiting (their memory to be free).
pub const KILL_WAIT: Duration = Duration::from_secs(3);

/// launchd: the parent of every orphan on macOS.
const LAUNCHD: i32 = 1;

/// One process, as this reaper sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proc {
    pub pid: i32,
    pub ppid: i32,
    pub pgid: i32,
    pub uid: u32,
    pub zombie: bool,
    /// Start time (seconds, microseconds): tells a pid from a later process that reuses it.
    pub start: (u64, u64),
    /// The executable, resolved (`None`: not read, or not readable).
    pub exe: Option<PathBuf>,
    /// How many arguments it was started with, its own name included (`None`: not read).
    pub argc: Option<usize>,
}

impl Proc {
    fn name(&self) -> &str {
        self.exe
            .as_deref()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            .unwrap_or("?")
    }
}

/// Whether `p` is an orphaned SP1 worker or server of this install: see the module documentation.
/// `dirs` are the install's directories, resolved; `worker_argc` the argument count of a worker
/// the dispatcher started (1; the tests' stand-ins use their own).
pub fn is_orphan_of_install(p: &Proc, uid: u32, dirs: &[PathBuf], worker_argc: usize) -> bool {
    if p.uid != uid || p.ppid != LAUNCHD || p.zombie {
        return false;
    }
    let Some(exe) = p.exe.as_deref() else {
        return false;
    };
    if !exe.parent().is_some_and(|d| dirs.iter().any(|x| x == d)) {
        return false;
    }
    match exe.file_name().and_then(|n| n.to_str()) {
        Some(WORKER_NAME) => p.pgid == p.pid && p.argc == Some(worker_argc),
        Some(SERVER_NAME) => true,
        _ => false,
    }
}

/// What ending the orphan `sel` ends: `sel`, its descendants and, when it leads its process group,
/// the group's members whose parent is launchd or a victim; all of user `uid`, none a zombie.
/// `sel` first.
pub fn victims(sel: &Proc, procs: &[Proc], uid: u32) -> Vec<Proc> {
    let mut out = vec![sel.clone()];
    loop {
        let before = out.len();
        for q in procs {
            if q.uid != uid || q.zombie || out.iter().any(|v| v.pid == q.pid) {
                continue;
            }
            let parent_is_victim = out.iter().any(|v| v.pid == q.ppid);
            let in_group = sel.pgid == sel.pid && q.pgid == sel.pgid;
            if parent_is_victim || (in_group && q.ppid == LAUNCHD) {
                out.push(q.clone());
            }
        }
        if out.len() == before {
            return out;
        }
    }
}

/// Where this install's SP1 worker and server live, resolved and without duplicates: the
/// directories this miner looks for its workers in, as `discovery::discover_workers` does
/// (`search_dirs` from the config, `~/.zkminer/provers`, this executable's directory, the directory
/// of a configured SP1 binary), and `~/.sp1/bin`. Only the ones that exist.
pub fn install_dirs(search_dirs: &[PathBuf], explicit_sp1: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = search_dirs.to_vec();
    if let Some(home) = dirs::home_dir() {
        dirs.push(home.join(".zkminer").join("provers"));
        dirs.push(home.join(".sp1").join("bin"));
    }
    if let Some(exe_dir) = std::env::current_exe()
        .ok()
        .and_then(|e| e.canonicalize().ok())
        .and_then(|e| e.parent().map(Path::to_path_buf))
    {
        dirs.push(exe_dir);
    }
    if let Some(parent) = explicit_sp1.and_then(Path::parent) {
        dirs.push(parent.to_path_buf());
    }
    let mut out: Vec<PathBuf> = Vec::new();
    for d in dirs {
        if let Ok(d) = d.canonicalize() {
            if !out.contains(&d) {
                out.push(d);
            }
        }
    }
    out
}

/// How an orphan's process ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// It exited after the SIGTERM.
    Terminated,
    /// It was SIGKILLed after [`TERM_WAIT`] and has exited.
    Killed,
    /// SIGKILLed, and still exiting after [`KILL_WAIT`] (probably in the GPU driver).
    StillExiting,
}

/// One process this reaper ended.
#[derive(Debug, Clone)]
pub struct Ended {
    pub proc: Proc,
    pub outcome: Outcome,
}

/// End every orphaned SP1 worker and server of this install (see the module documentation), with
/// the default waits, and log each one. Returns what was ended.
pub fn reap(dirs: &[PathBuf]) -> Vec<Ended> {
    reap_with(dirs, 1, TERM_WAIT, KILL_WAIT)
}

/// [`reap`] with a worker argument count and waits of its own (the tests').
pub fn reap_with(
    dirs: &[PathBuf],
    worker_argc: usize,
    term_wait: Duration,
    kill_wait: Duration,
) -> Vec<Ended> {
    if dirs.is_empty() {
        return Vec::new();
    }
    // SAFETY: no preconditions.
    let (me, uid) = unsafe { (libc::getpid(), libc::geteuid()) };
    let procs = process_table(uid);
    let mut chosen: Vec<Proc> = Vec::new();
    for p in &procs {
        if p.pid == me || !is_orphan_of_install(p, uid, dirs, worker_argc) {
            continue;
        }
        for v in victims(p, &procs, uid) {
            if v.pid != me && !chosen.iter().any(|c| c.pid == v.pid) {
                chosen.push(v);
            }
        }
    }
    if chosen.is_empty() {
        return Vec::new();
    }
    for v in &chosen {
        tracing::warn!(
            "ending orphaned {} pid {} (parent pid {}, process group {}, {}): left by an earlier \
             zkminer of this install, it would hold memory the new SP1 server needs",
            v.name(),
            v.pid,
            v.ppid,
            v.pgid,
            v.exe
                .as_deref()
                .map(|e| e.display().to_string())
                .unwrap_or_else(|| "a process it started".into())
        );
        signal_if_same(v, libc::SIGTERM);
    }
    let mut pending = wait_for_exit(chosen.clone(), term_wait);
    let mut ended: Vec<Ended> = chosen
        .iter()
        .filter(|c| !pending.iter().any(|p| p.pid == c.pid))
        .map(|c| Ended {
            proc: c.clone(),
            outcome: Outcome::Terminated,
        })
        .collect();
    if !pending.is_empty() {
        // Anything the survivors started since the first look goes too.
        let now = process_table(uid);
        let mut more: Vec<Proc> = Vec::new();
        for p in &pending {
            for v in victims(p, &now, uid) {
                if v.pid != me
                    && !chosen.iter().any(|c| c.pid == v.pid)
                    && !more.iter().any(|m| m.pid == v.pid)
                {
                    more.push(v);
                }
            }
        }
        pending.extend(more);
        for v in &pending {
            signal_if_same(v, libc::SIGKILL);
        }
        let stuck = wait_for_exit(pending.clone(), kill_wait);
        for p in pending {
            let outcome = if stuck.iter().any(|s| s.pid == p.pid) {
                Outcome::StillExiting
            } else {
                Outcome::Killed
            };
            ended.push(Ended { proc: p, outcome });
        }
    }
    for e in &ended {
        match e.outcome {
            Outcome::Terminated => tracing::warn!(
                "ended orphaned {} pid {} with SIGTERM",
                e.proc.name(),
                e.proc.pid
            ),
            Outcome::Killed => tracing::warn!(
                "ended orphaned {} pid {} with SIGKILL (it had not exited {term_wait:?} after \
                 SIGTERM)",
                e.proc.name(),
                e.proc.pid
            ),
            Outcome::StillExiting => tracing::warn!(
                "orphaned {} pid {} SIGKILLed, still exiting after {kill_wait:?} (probably in the \
                 GPU driver); its memory is not yet free",
                e.proc.name(),
                e.proc.pid
            ),
        }
    }
    ended
}

/// Signal `p` only if its pid still names the same process (start time), and it is not a zombie.
fn signal_if_same(p: &Proc, sig: libc::c_int) {
    if proc_info(p.pid).is_some_and(|now| now.start == p.start && !now.zombie) {
        // SAFETY: a plain signal to a pid of this user that was just checked to be the process
        // selected (pid > 1: launchd's children and their descendants).
        unsafe { libc::kill(p.pid, sig) };
    }
}

/// Wait up to `wait` for `procs` to finish exiting (gone, a zombie, or the pid reused). Returns
/// the ones that have not.
fn wait_for_exit(mut procs: Vec<Proc>, wait: Duration) -> Vec<Proc> {
    let started = Instant::now();
    loop {
        procs.retain(|k| proc_info(k.pid).is_some_and(|now| now.start == k.start && !now.zombie));
        if procs.is_empty() || started.elapsed() >= wait {
            return procs;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

// ---- Reading processes (libproc, sysctl) ----

/// Every process of user `uid` (and every launchd child of it), with the executable and argument
/// count read only for launchd's children, which are the only ones [`is_orphan_of_install`] can
/// select; the others are needed for [`victims`] only.
fn process_table(uid: u32) -> Vec<Proc> {
    all_pids()
        .into_iter()
        .filter_map(proc_info)
        .filter(|p| p.uid == uid)
        .map(|mut p| {
            if p.ppid == LAUNCHD && !p.zombie {
                p.exe = exe_path(p.pid).and_then(|e| e.canonicalize().ok());
                p.argc = proc_argc(p.pid);
            } else {
                p.exe = exe_path(p.pid);
            }
            p
        })
        .collect()
}

/// Every pid on the machine (`proc_listallpids`).
fn all_pids() -> Vec<i32> {
    // SAFETY: a null buffer of size 0 asks only for the count.
    let n = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if n <= 0 {
        return Vec::new();
    }
    // Room for processes started between the two calls.
    let mut buf = vec![0 as libc::pid_t; n as usize + 64];
    let bytes = (buf.len() * std::mem::size_of::<libc::pid_t>()) as libc::c_int;
    // SAFETY: the buffer holds `bytes` bytes and the call writes at most that many.
    let n = unsafe { libc::proc_listallpids(buf.as_mut_ptr().cast(), bytes) };
    if n <= 0 {
        return Vec::new();
    }
    buf.truncate((n as usize).min(buf.len()));
    buf.retain(|&p| p > 0);
    buf
}

/// `pid`'s [`Proc`] (without the executable and arguments), or `None` once it is gone.
fn proc_info(pid: i32) -> Option<Proc> {
    if pid <= 0 {
        return None;
    }
    // SAFETY: plain old data, filled by the call.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: the buffer is one `proc_bsdinfo` of `size` bytes.
    let n = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast(),
            size,
        )
    };
    (n == size && info.pbi_pid as i32 == pid).then_some(Proc {
        pid,
        ppid: info.pbi_ppid as i32,
        pgid: info.pbi_pgid as i32,
        uid: info.pbi_uid,
        zombie: info.pbi_status == libc::SZOMB,
        start: (info.pbi_start_tvsec, info.pbi_start_tvusec),
        exe: None,
        argc: None,
    })
}

/// The path of `pid`'s executable (`proc_pidpath`), or `None` (gone, a zombie, not ours).
fn exe_path(pid: i32) -> Option<PathBuf> {
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: the buffer holds `buf.len()` bytes.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(PathBuf::from(String::from_utf8(buf).ok()?))
}

/// How many arguments `pid` was started with, its own name included (`sysctl(KERN_PROCARGS2)`,
/// which starts with `argc`; macOS gives it for a process of the same user), or `None`.
fn proc_argc(pid: i32) -> Option<usize> {
    if pid <= 0 {
        return None;
    }
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut size: libc::size_t = 0;
    // SAFETY: a size query (null buffer) of a three-level name.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || size < 4 {
        return None;
    }
    let mut buf = vec![0u8; size];
    // SAFETY: `buf` holds `size` bytes, which the call writes at most and updates `size` to.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || size < 4 {
        return None;
    }
    let argc = i32::from_ne_bytes(buf[..4].try_into().ok()?);
    usize::try_from(argc).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const UID: u32 = 501;

    fn proc(pid: i32, ppid: i32, exe: Option<&str>) -> Proc {
        Proc {
            pid,
            ppid,
            pgid: pid,
            uid: UID,
            zombie: false,
            start: (1, 2),
            exe: exe.map(PathBuf::from),
            argc: Some(1),
        }
    }

    fn dirs() -> Vec<PathBuf> {
        vec![
            PathBuf::from("/u/h/.zkminer/provers"),
            PathBuf::from("/u/h/.sp1/bin"),
        ]
    }

    const WORKER: &str = "/u/h/.zkminer/provers/zkminer-prove-sp1";
    const SERVER: &str = "/u/h/.sp1/bin/sp1-gpu-server-metal";
    const PROVERS_SERVER: &str = "/u/h/.zkminer/provers/sp1-gpu-server-metal";

    #[test]
    fn only_a_launchd_child_of_this_user_from_this_install_is_selected() {
        let is = |p: &Proc| is_orphan_of_install(p, UID, &dirs(), 1);
        // The installed layout: the worker in provers/, the server in ~/.sp1/bin (and provers/).
        assert!(is(&proc(9, 1, Some(WORKER))));
        assert!(is(&proc(9, 1, Some(SERVER))));
        assert!(is(&proc(9, 1, Some(PROVERS_SERVER))));
        // A server need not lead a group: its group is its dead worker's.
        assert!(is(&Proc {
            pgid: 7,
            ..proc(9, 1, Some(SERVER))
        }));
        // A live parent: a running miner's worker, a live worker's server.
        assert!(!is(&proc(9, 300, Some(WORKER))));
        assert!(!is(&proc(9, 300, Some(SERVER))));
        // Another user's.
        assert!(!is(&Proc {
            uid: 502,
            ..proc(9, 1, Some(WORKER))
        }));
        // Another path: another install, a build tree, a subdirectory, a path that cannot be read.
        assert!(!is(&proc(
            9,
            1,
            Some("/u/other/.zkminer/provers/zkminer-prove-sp1")
        )));
        assert!(!is(&proc(
            9,
            1,
            Some("/u/h/src/target/release/zkminer-prove-sp1")
        )));
        assert!(!is(&proc(
            9,
            1,
            Some("/u/h/.sp1/bin/old/sp1-gpu-server-metal")
        )));
        assert!(!is(&proc(9, 1, None)));
        // Another program in the install's directories.
        assert!(!is(&proc(
            9,
            1,
            Some("/u/h/.zkminer/provers/zkminer-prove-risc0-metal")
        )));
        assert!(!is(&proc(9, 1, Some("/u/h/.sp1/bin/sp1-gpu-server"))));
        assert!(!is(&proc(9, 1, Some("/u/h/.sp1/bin/cargo-prove"))));
        // A zombie: already exited.
        assert!(!is(&Proc {
            zombie: true,
            ..proc(9, 1, Some(WORKER))
        }));
        // A worker started by hand (`--benchmark`), or not leading its own group (a shell's job).
        assert!(!is(&Proc {
            argc: Some(2),
            ..proc(9, 1, Some(WORKER))
        }));
        assert!(!is(&Proc {
            argc: None,
            ..proc(9, 1, Some(WORKER))
        }));
        assert!(!is(&Proc {
            pgid: 3,
            ..proc(9, 1, Some(WORKER))
        }));
        // No directories, nothing.
        assert!(!is_orphan_of_install(
            &proc(9, 1, Some(WORKER)),
            UID,
            &[],
            1
        ));
    }

    #[test]
    fn an_orphan_takes_what_it_started_and_nothing_with_another_live_parent() {
        let worker = proc(10, 1, Some(WORKER));
        let server = Proc {
            pgid: 10,
            ..proc(11, 10, Some(SERVER))
        };
        let helper = Proc {
            pgid: 10,
            ..proc(12, 11, Some(SERVER))
        };
        // A group member reparented to launchd (its parent in the group died).
        let stray = Proc {
            pgid: 10,
            ..proc(13, 1, Some(SERVER))
        };
        // In the group but with a live parent outside it: not touched.
        let foreign = Proc {
            pgid: 10,
            ..proc(14, 500, Some("/bin/sleep"))
        };
        // Another user's child of the worker: not ours.
        let other_user = Proc {
            uid: 502,
            ..proc(15, 10, Some("/bin/sleep"))
        };
        let zombie = Proc {
            zombie: true,
            ..proc(16, 10, None)
        };
        let unrelated = proc(20, 1, Some("/bin/sleep"));
        let all = vec![
            worker.clone(),
            server,
            helper,
            stray,
            foreign,
            other_user,
            zombie,
            unrelated,
        ];
        let pids: Vec<i32> = victims(&worker, &all, UID).iter().map(|p| p.pid).collect();
        assert_eq!(pids[0], 10);
        let mut sorted = pids.clone();
        sorted.sort();
        assert_eq!(sorted, vec![10, 11, 12, 13]);
        // An orphaned server that does not lead its group (its worker is gone): itself and its
        // helper, not the rest of the group.
        let lone = Proc {
            pgid: 30,
            ..proc(31, 1, Some(SERVER))
        };
        let lone_helper = Proc {
            pgid: 30,
            ..proc(32, 31, Some(SERVER))
        };
        let lone_sibling = Proc {
            pgid: 30,
            ..proc(33, 1, Some(SERVER))
        };
        let all = vec![lone.clone(), lone_helper, lone_sibling];
        let pids: Vec<i32> = victims(&lone, &all, UID).iter().map(|p| p.pid).collect();
        assert_eq!(pids, vec![31, 32]);
    }

    #[test]
    fn the_install_dirs_are_resolved_existing_and_unique() {
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("a");
        std::fs::create_dir(&a).unwrap();
        let link = t.path().join("link");
        std::os::unix::fs::symlink(&a, &link).unwrap();
        let ds = install_dirs(
            &[a.clone(), link, t.path().join("missing")],
            Some(&a.join("zkminer-prove-sp1")),
        );
        let a = a.canonicalize().unwrap();
        assert_eq!(ds.iter().filter(|d| **d == a).count(), 1);
        assert!(ds
            .iter()
            .all(|d| d.is_dir() && d.canonicalize().unwrap() == *d));
        assert!(!ds.iter().any(|d| d.ends_with("missing")));
    }

    /// KS1F: the directories are discovery's (and `~/.sp1/bin`), nothing more: this executable's
    /// own directory is one, its `provers/` is not (discovery never starts a worker from there).
    #[test]
    fn the_install_dirs_are_where_discovery_looks_and_no_more() {
        let exe_dir = std::env::current_exe()
            .unwrap()
            .canonicalize()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let ds = install_dirs(&[], None);
        assert!(ds.contains(&exe_dir), "{ds:?}");
        let home = dirs::home_dir().and_then(|h| h.canonicalize().ok());
        for d in &ds {
            let ok = *d == exe_dir
                || home.as_ref().is_some_and(|h| {
                    *d == h.join(".zkminer").join("provers") || *d == h.join(".sp1").join("bin")
                });
            assert!(
                ok,
                "{} is not one of discovery's directories or ~/.sp1/bin",
                d.display()
            );
        }
    }

    // ---- Stand-in processes, as in the worker's KS1D-WRK tests ----

    /// Stand-in for an orphan (inert unless `KS1E_ORPHAN` names a file): leads a process group of
    /// its own when `KS1E_LEAD` is set, as the dispatcher's workers do; ignores SIGTERM when
    /// `KS1E_IGNORE_TERM` is set; starts a `/bin/sleep` child (a server or helper) in its group,
    /// writes that child's pid to the file, and sleeps.
    #[test]
    fn ks1e_orphan_child() {
        let Some(out) = std::env::var_os("KS1E_ORPHAN") else {
            return;
        };
        if std::env::var_os("KS1E_LEAD").is_some() {
            // SAFETY: no preconditions.
            unsafe { libc::setpgid(0, 0) };
        }
        let child = std::process::Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .unwrap();
        // After the spawn: an ignored signal stays ignored across exec, and the child must not.
        if std::env::var_os("KS1E_IGNORE_TERM").is_some() {
            // SAFETY: SIG_IGN installs no handler code.
            unsafe { libc::signal(libc::SIGTERM, libc::SIG_IGN) };
        }
        std::fs::write(out, child.id().to_string()).unwrap();
        std::thread::sleep(Duration::from_secs(60));
        std::process::exit(3);
    }

    const STAND_IN: &str = "sp1_orphans::tests::ks1e_orphan_child";

    /// Start `exe` as the stand-in, orphaned (its `sh` parent exits, so launchd adopts it).
    /// Returns (its pid, its child's pid).
    fn orphan(exe: &Path, file: &Path, extra: &str, env: &[(&str, &str)]) -> (i32, i32) {
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.arg("-c")
            .arg(format!(
                "\"$0\" --exact {STAND_IN} {extra} >/dev/null 2>&1 & echo $!"
            ))
            .arg(exe)
            .env("KS1E_ORPHAN", file);
        for (k, v) in env {
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        let pid: i32 = String::from_utf8(out.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while proc_info(pid).map(|p| p.ppid) != Some(LAUNCHD) || !file.exists() {
            assert!(Instant::now() < deadline, "the stand-in never started");
            std::thread::sleep(Duration::from_millis(10));
        }
        let child = std::fs::read_to_string(file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        (pid, child)
    }

    fn alive(pid: i32) -> bool {
        proc_info(pid).is_some_and(|p| !p.zombie)
    }

    /// The reaper against real processes: copies of this test binary stand in for an orphaned
    /// worker in the install's provers dir (leads its group, a child as its server; ends on
    /// SIGTERM) and an orphaned server in its `~/.sp1/bin` (not leading a group, a child as its
    /// helper; ignores SIGTERM, so it needs the SIGKILL). Spared: the same worker started with other
    /// arguments (by hand), one from another directory, and one with a live parent (this test).
    #[test]
    fn orphans_of_this_install_are_ended_and_the_rest_spared() {
        let t = tempfile::tempdir().unwrap();
        let provers = t.path().join("provers");
        let sp1_bin = t.path().join("sp1bin");
        let other = t.path().join("other");
        for d in [&provers, &sp1_bin, &other] {
            std::fs::create_dir(d).unwrap();
        }
        let me = std::env::current_exe().unwrap();
        let worker_exe = provers.join(WORKER_NAME);
        let server_exe = sp1_bin.join(SERVER_NAME);
        let other_exe = other.join(WORKER_NAME);
        for e in [&worker_exe, &server_exe, &other_exe] {
            std::fs::copy(&me, e).unwrap();
        }
        let f = |n: &str| t.path().join(n);
        // `"$0" --exact <name>`: three arguments, as the reaper is told below.
        let (worker, worker_child) = orphan(&worker_exe, &f("w"), "", &[("KS1E_LEAD", "1")]);
        let (server, helper) = orphan(&server_exe, &f("s"), "", &[("KS1E_IGNORE_TERM", "1")]);
        let (by_hand, by_hand_child) =
            orphan(&worker_exe, &f("h"), "--nocapture", &[("KS1E_LEAD", "1")]);
        let (elsewhere, elsewhere_child) = orphan(&other_exe, &f("o"), "", &[("KS1E_LEAD", "1")]);
        let mut owned = std::process::Command::new(&worker_exe)
            .args(["--exact", STAND_IN])
            .env("KS1E_ORPHAN", f("c"))
            .env("KS1E_LEAD", "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while !f("c").exists() {
            assert!(
                Instant::now() < deadline,
                "the owned stand-in never started"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let owned_child: i32 = std::fs::read_to_string(f("c"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let dirs = vec![
            provers.canonicalize().unwrap(),
            sp1_bin.canonicalize().unwrap(),
        ];
        let ended = reap_with(&dirs, 3, Duration::from_secs(2), Duration::from_secs(5));
        let outcome = |pid: i32| ended.iter().find(|e| e.proc.pid == pid).map(|e| e.outcome);
        let spared: Vec<(i32, bool)> = [
            by_hand,
            by_hand_child,
            elsewhere,
            elsewhere_child,
            owned.id() as i32,
            owned_child,
        ]
        .iter()
        .map(|&p| (p, alive(p)))
        .collect();
        let gone: Vec<(i32, bool)> = [worker, worker_child, server, helper]
            .iter()
            .map(|&p| (p, !alive(p)))
            .collect();
        // Clean up before asserting.
        // SAFETY: plain signals to this test's own stand-ins.
        unsafe {
            for p in [
                by_hand,
                by_hand_child,
                elsewhere,
                elsewhere_child,
                owned_child,
                worker,
                worker_child,
                server,
                helper,
            ] {
                libc::kill(p, libc::SIGKILL);
            }
        }
        let _ = owned.kill();
        let _ = owned.wait();
        let mut pids: Vec<i32> = ended.iter().map(|e| e.proc.pid).collect();
        pids.sort();
        let mut want = vec![worker, worker_child, server, helper];
        want.sort();
        assert_eq!(
            pids, want,
            "the orphans of this install and what they started"
        );
        assert!(gone.iter().all(|g| g.1), "not all ended: {gone:?}");
        assert!(spared.iter().all(|s| s.1), "one was touched: {spared:?}");
        assert_eq!(outcome(worker), Some(Outcome::Terminated));
        assert_eq!(outcome(worker_child), Some(Outcome::Terminated));
        assert_eq!(outcome(server), Some(Outcome::Killed), "it ignores SIGTERM");
        assert_eq!(outcome(helper), Some(Outcome::Terminated));
    }
}
