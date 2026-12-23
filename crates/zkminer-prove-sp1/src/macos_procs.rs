//! macOS: what this worker knows about processes without `/proc` (SP1 Metal port, item ZS2;
//! sp1-gpu `docs/metal-port/PLAN.md` W4, integration findings Z5 and Z8).
//!
//! Linux reads `/proc` for three things this file does on a Mac with libproc and `sysctl`:
//!
//! - **The orphan reaper** ([`reap_orphaned_servers`]). The SDK starts `sp1-gpu-server-metal` as a
//!   child of this worker and kills it only when its `Child` is dropped. A worker that is killed
//!   (SIGKILL, its own footprint ceiling, a crash) leaves the server running under launchd, holding
//!   its unified memory (12.9 GiB GPU-resident at the 24 GB tier, 20.5 GiB at 2^28) and listening on
//!   its socket, which the next worker's client would connect into. The same reasons as on Linux
//!   (`reap_orphaned_gpu_servers` in `main.rs`); the macOS test of "orphaned" is simpler, because a
//!   Mac has no subreapers: an orphan's parent is launchd, pid 1. Since KS1F only an orphan run from
//!   the server this worker would run (its executable's path, `proc_pidpath`, resolved), never one
//!   that is only named so, and never one whose path cannot be read.
//! - **The footprint of the whole server group** ([`worker_footprint`]). On unified memory the
//!   server's GPU allocations are in its `phys_footprint`, and its Groth16 CPU helper
//!   (`sp1-gpu-server-metal --sp1-groth16-cpu-helper`) is a process of its own. The worker leads its
//!   process group (the dispatcher spawns it with `process_group(0)`), so the group is the worker,
//!   the server and the helper: the same figure the dispatcher reads (`memory::anon_memory_of_pid`).
//! - **The footprint guard** ([`start_guard`]): the per-worker ceiling the dispatcher hands every
//!   macOS worker (`ZKMINER_WORKER_MAX_FOOTPRINT_BYTES`, RAM less the 3 GiB reserve), enforced on the
//!   group, and the exit when the dispatcher is gone. Like the risc0 Metal worker's (M6), with one
//!   difference: `std::process::exit` runs no destructor, so the SDK's `kill_on_drop` never fires,
//!   and the guard ends the server and its helper itself before it exits.
//!
//! **When the dispatcher dies** (item KS1D-WRK, finding U4 of SP1-KS1C-UPGRADE): a SIGKILLed miner
//! takes the read end of the worker's stderr pipe with it. Every later write to stderr fails
//! (EPIPE), and `tracing_subscriber`'s default `log_internal_errors` then reports that failure with
//! `eprintln!`, which panics on the same broken stderr. The guard's "the dispatcher is gone" line
//! did exactly that, so the guard thread died before it ended anything, and the worker and its
//! server lived on until the proof in flight finished and the main thread hit the same panic (about
//! 45 s). Now: the worker's subscriber does not report its own write errors (`main.rs`), the guard
//! checks the parent first and ends the server group before it logs anything ([`end_worker`]),
//! nothing it logs can end it (`catch_unwind`), EOF on the command pipe ends the worker the same way
//! at once, mid-proof included, and a worker that starts kills orphaned workers of its own install
//! ([`reap_orphaned_workers`]).
//!
//! macOS only, `std` and `libc` only.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Once, OnceLock};
use std::time::{Duration, Instant};

/// The footprint ceiling the dispatcher gives a macOS worker, in bytes (`0` disables). The same
/// variable as `metal_sizing::WORKER_MAX_FOOTPRINT_ENV`, which this worker does not compile in
/// (`the_footprint_contract_is_the_hosts` holds the two together).
pub(crate) const WORKER_MAX_FOOTPRINT_ENV: &str = "ZKMINER_WORKER_MAX_FOOTPRINT_BYTES";

/// Exit status of a worker that ended itself at [`WORKER_MAX_FOOTPRINT_ENV`], as the risc0 Metal
/// worker's (`metal_sizing::FOOTPRINT_EXIT_CODE`): the status a cgroup OOM kill gives on Linux.
pub(crate) const FOOTPRINT_EXIT_CODE: i32 = 137;

/// Every build of the server is named so (`sp1-gpu-server-metal` on a Mac; its Groth16 CPU helper is
/// the same binary).
pub(crate) const SERVER_NAME_PREFIX: &str = "sp1-gpu-server";

/// launchd: the parent of every orphan on macOS.
const LAUNCHD: i32 = 1;

// ---- Process table ----

/// One process, as `proc_pidinfo(PROC_PIDTBSDINFO)` describes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Proc {
    pub pid: i32,
    pub ppid: i32,
    pub pgid: i32,
    pub uid: u32,
    pub zombie: bool,
    /// Start time (seconds, microseconds): tells a pid from a later process that reuses it.
    pub start: (u64, u64),
}

/// Every pid on the machine (`proc_listallpids`).
pub(crate) fn all_pids() -> Vec<i32> {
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

/// The members of process group `pgid` (`proc_listpids(PROC_PGRP_ONLY)`).
pub(crate) fn group_members(pgid: i32) -> Vec<i32> {
    if pgid <= 0 {
        return Vec::new();
    }
    const PROC_PGRP_ONLY: u32 = 2; // <sys/proc_info.h>
    let mut buf = vec![0 as libc::pid_t; 256];
    let bytes = (buf.len() * std::mem::size_of::<libc::pid_t>()) as libc::c_int;
    // SAFETY: the buffer holds `bytes` bytes and the call writes at most that many.
    let n =
        unsafe { libc::proc_listpids(PROC_PGRP_ONLY, pgid as u32, buf.as_mut_ptr().cast(), bytes) };
    if n <= 0 {
        return Vec::new();
    }
    buf.truncate(n as usize / std::mem::size_of::<libc::pid_t>());
    buf.retain(|&p| p > 0);
    buf
}

/// `pid`'s [`Proc`], or `None` once it is gone (or not ours to read).
pub(crate) fn proc_info(pid: i32) -> Option<Proc> {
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
    (n == size).then_some(Proc {
        pid,
        ppid: info.pbi_ppid as i32,
        pgid: info.pbi_pgid as i32,
        uid: info.pbi_uid,
        zombie: info.pbi_status == libc::SZOMB,
        start: (info.pbi_start_tvsec, info.pbi_start_tvusec),
    })
}

/// The path of `pid`'s executable (`proc_pidpath`), or `None` (gone, a zombie, not ours).
pub(crate) fn exe_path(pid: i32) -> Option<PathBuf> {
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: the buffer holds `buf.len()` bytes.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(PathBuf::from(String::from_utf8(buf).ok()?))
}

/// The file name of `pid`'s executable ([`exe_path`]).
pub(crate) fn exe_name(pid: i32) -> Option<String> {
    Some(exe_path(pid)?.file_name()?.to_str()?.to_string())
}

/// How many arguments `pid` was started with, its own name included (`sysctl(KERN_PROCARGS2)`,
/// which starts with `argc`; macOS gives it for a process of the same user), or `None`.
pub(crate) fn proc_argc(pid: i32) -> Option<usize> {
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

/// Every descendant of `root` in `table` (`(pid, ppid)` pairs), children before grandchildren.
pub(crate) fn descendants_in(root: i32, table: &[(i32, i32)]) -> Vec<i32> {
    let mut found = Vec::new();
    let mut frontier = vec![root];
    while let Some(parent) = frontier.pop() {
        for &(pid, ppid) in table {
            if ppid == parent && pid != root && pid > 0 && !found.contains(&pid) {
                found.push(pid);
                frontier.push(pid);
            }
        }
    }
    found
}

/// `(pid, ppid)` of every process this user may read.
fn process_table() -> Vec<(i32, i32)> {
    all_pids()
        .into_iter()
        .filter_map(proc_info)
        .map(|p| (p.pid, p.ppid))
        .collect()
}

/// The descendants of `root` running now.
pub(crate) fn descendants(root: i32) -> Vec<i32> {
    descendants_in(root, &process_table())
}

// ---- Footprints ----

/// `(phys_footprint, lifetime max phys_footprint)` of `pid` (`proc_pid_rusage(RUSAGE_INFO_V4)`).
pub(crate) fn pid_footprint(pid: i32) -> Option<(u64, u64)> {
    // SAFETY: plain old data; the call fills at most one `rusage_info_v4`.
    let mut ri: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::proc_pid_rusage(
            pid,
            libc::RUSAGE_INFO_V4,
            (&mut ri as *mut libc::rusage_info_v4).cast(),
        )
    };
    (rc == 0).then_some((
        ri.ri_phys_footprint,
        ri.ri_lifetime_max_phys_footprint.max(ri.ri_phys_footprint),
    ))
}

/// Which processes are this worker's: its process group when it leads one (under the dispatcher,
/// always), else itself and its descendants (`--benchmark` from a shell, whose group is the
/// shell's job). A server whose helper outlived it stays in the group, which is why the group is
/// preferred.
pub(crate) fn members_for(
    me: i32,
    pgid: i32,
    group: impl FnOnce() -> Vec<i32>,
    tree: impl FnOnce() -> Vec<i32>,
) -> Vec<i32> {
    let mut pids = if pgid == me { group() } else { tree() };
    if !pids.contains(&me) {
        pids.push(me);
    }
    pids
}

/// This worker's processes now ([`members_for`]).
pub(crate) fn worker_members() -> Vec<i32> {
    // SAFETY: neither call has preconditions.
    let (me, pgid) = unsafe { (libc::getpid(), libc::getpgrp()) };
    members_for(me, pgid, || group_members(pgid), || descendants(me))
}

/// The summed `phys_footprint` of this worker's processes ([`worker_members`]) now: the worker,
/// `sp1-gpu-server-metal` with its GPU allocations, and its Groth16 helper while one runs.
pub(crate) fn worker_footprint() -> Option<u64> {
    let mut total = 0u64;
    let mut found = false;
    for pid in worker_members() {
        if let Some((now, _)) = pid_footprint(pid) {
            total = total.saturating_add(now);
            found = true;
        }
    }
    found.then_some(total)
}

/// The bytes this process's malloc zones hand out now (`malloc_zone_statistics`, all zones): live
/// allocations only. Unlike `phys_footprint`, it falls when memory is freed into libmalloc's large
/// cache (`MallocLargeCache`, on by default) and rises again when that memory is reused, so growth in
/// it is seen even where the footprint does not move.
pub(crate) fn malloc_in_use() -> u64 {
    // SAFETY: a zeroed plain-data struct the call fills; a null zone means every zone.
    let mut stats: libc::malloc_statistics_t = unsafe { std::mem::zeroed() };
    unsafe { libc::malloc_zone_statistics(std::ptr::null_mut(), &mut stats) };
    stats.size_in_use as u64
}

/// The growth of a sampled window over its start, in bytes: the larger of the group footprint's
/// growth and the malloc zones' growth ([`with_peak_footprint_sampling`]). `0` when the footprint
/// could never be read.
pub(crate) fn growth(
    footprint_start: Option<u64>,
    footprint_peak: Option<u64>,
    heap_start: u64,
    heap_peak: u64,
) -> u64 {
    let (Some(start), Some(peak)) = (footprint_start, footprint_peak) else {
        return 0;
    };
    peak.saturating_sub(start)
        .max(heap_peak.saturating_sub(heap_start))
}

/// Run `f` while a thread samples [`worker_footprint`] and [`malloc_in_use`] every 50 ms, and
/// return `f`'s result and how far the worker grew during it (Z8; the Linux arm samples the
/// executor child's RSS): the largest of the group footprint's growth over its value when `f`
/// started and the malloc zones' growth over theirs ([`growth`]). `0` if the footprint could not be
/// read ("unknown" to the host).
///
/// Growth, not the absolute footprint (review r1 of ZS2): on a Mac the executor runs in this
/// process (the portable executor), so the footprint at the start already holds the `CpuProver`
/// (about 7 GiB, measured on a debug build: `cpu_prover` builds it before the execute) and, on a
/// prove worker, the warm server. Neither is the execute's: a prove worker re-runs the execute
/// beside a server it already has, and the host adds that server's resident itself (`host_want`).
/// The heap term covers what the footprint misses: memory a previous execute freed into libmalloc's
/// large cache stays in the footprint and is reused without growing it, but it leaves and re-enters
/// the zones' in-use count.
pub(crate) fn with_peak_footprint_sampling<T>(f: impl FnOnce() -> T) -> (T, u64) {
    use std::sync::Arc;
    // `u64::MAX` = no footprint read yet.
    let peak = Arc::new(AtomicU64::new(u64::MAX));
    let heap_peak = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let sample = |peak: &AtomicU64, heap_peak: &AtomicU64| {
        heap_peak.fetch_max(malloc_in_use(), Ordering::Relaxed);
        if let Some(now) = worker_footprint() {
            let _ = peak.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |p| {
                Some(if p == u64::MAX { now } else { p.max(now) })
            });
        }
    };
    let footprint_start = worker_footprint();
    let heap_start = malloc_in_use();
    sample(&peak, &heap_peak);
    let handle = {
        let (peak, heap_peak, stop) = (peak.clone(), heap_peak.clone(), stop.clone());
        std::thread::Builder::new()
            .name("footprint-sampler".into())
            .spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    sample(&peak, &heap_peak);
                    std::thread::sleep(Duration::from_millis(50));
                }
            })
            .ok()
    };
    // Stops and joins the sampler however `f` ends: a hostile ELF panics the executor, which the
    // caller catches, and one leaked thread per such submission would add up.
    struct Stop {
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }
    impl Drop for Stop {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }
    let guard = Stop { stop, handle };
    let out = f();
    drop(guard);
    sample(&peak, &heap_peak);
    let footprint_peak = match peak.load(Ordering::Relaxed) {
        u64::MAX => None,
        p => Some(p),
    };
    let grew = growth(
        footprint_start,
        footprint_peak,
        heap_start,
        heap_peak.load(Ordering::Relaxed),
    );
    (out, grew)
}

// ---- Ending the server ----

/// SIGKILL every process of this worker but itself ([`worker_members`] plus its descendants):
/// `sp1-gpu-server-metal` and its Groth16 helper. For an exit that runs no destructor. Returns how
/// many were signalled.
pub(crate) fn kill_worker_children() -> usize {
    // SAFETY: no preconditions.
    let me = unsafe { libc::getpid() };
    let mut pids = worker_members();
    for pid in descendants(me) {
        if !pids.contains(&pid) {
            pids.push(pid);
        }
    }
    let mut signalled = 0;
    for pid in pids.into_iter().filter(|&p| p != me && p > 1) {
        // SAFETY: plain signal to a pid; a gone pid answers ESRCH.
        if unsafe { libc::kill(pid, libc::SIGKILL) } == 0 {
            signalled += 1;
        }
    }
    signalled
}

/// SIGKILL this worker's process group, itself included: the last resort of [`end_worker`] when
/// [`kill_worker_children`] could not run. Only when it leads the group (under the dispatcher,
/// always); a worker started from a shell shares the shell's job and does nothing here.
fn kill_own_group() {
    // SAFETY: no preconditions; a plain signal to this process's own group.
    unsafe {
        let (me, pgid) = (libc::getpid(), libc::getpgrp());
        if pgid == me && pgid > 1 {
            libc::killpg(pgid, libc::SIGKILL);
        }
    }
}

/// This worker's server socket (`/tmp/sp1-gpu-server-metal-0.sock`), as the SDK names it from the
/// worker's `SP1_GPU_SERVER_NAME` and card, set once at start-up ([`set_own_socket`]) so that an
/// exit path never reads the environment; `None`: no server (a measure-only worker). With the name
/// prefix of the servers that may listen there ([`SERVER_NAME_PREFIX`]).
static OWN_SOCKET: OnceLock<(Option<PathBuf>, String)> = OnceLock::new();

/// Record this worker's server socket for [`remove_own_socket_if_ours`].
pub(crate) fn set_own_socket(path: Option<PathBuf>) {
    set_own_socket_of(path, SERVER_NAME_PREFIX);
}

/// [`set_own_socket`] for servers named `server_prefix`.
pub(crate) fn set_own_socket_of(path: Option<PathBuf>, server_prefix: &str) {
    let _ = OWN_SOCKET.set((path, server_prefix.to_string()));
}

/// Whether a socket file may be removed as this worker's own: it is a socket, this user's, and no
/// server of this user other than this worker's own is running (`others`), since nothing else tells
/// whose server listens at the path (see [`reap_orphaned_servers`]).
pub(crate) fn socket_is_ours_to_remove(
    is_socket: bool,
    file_uid: u32,
    uid: u32,
    others: &[i32],
) -> bool {
    is_socket && file_uid == uid && others.is_empty()
}

/// The `name_prefix` processes of user `uid` in `procs` that are not in `mine` and not zombies:
/// servers (and helpers) of other workers.
pub(crate) fn other_servers(
    procs: &[(Proc, String)],
    mine: &[i32],
    uid: u32,
    name_prefix: &str,
) -> Vec<i32> {
    procs
        .iter()
        .filter(|(p, name)| {
            name.starts_with(name_prefix) && p.uid == uid && !p.zombie && !mine.contains(&p.pid)
        })
        .map(|(p, _)| p.pid)
        .collect()
}

/// Remove this worker's server socket once its server is ended, when it is ours
/// ([`socket_is_ours_to_remove`]; item KS1D-WRK). The server unlinks it only on SIGINT; on the
/// SIGKILL of `kill_on_drop` or of this module, and on the SIGTERM of the dispatcher's
/// `shutdown_all`, it stays in `/tmp` (seen after every normal stop, SP1-KS1C-SOAK). Harmless, as
/// the next server replaces it, but it is litter. Returns the path removed.
pub(crate) fn remove_own_socket_if_ours() -> Option<PathBuf> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let (path, server_prefix) = OWN_SOCKET.get()?;
    let path = path.as_ref()?;
    let meta = std::fs::symlink_metadata(path).ok()?;
    // SAFETY: no preconditions.
    let (me, uid) = unsafe { (libc::getpid(), libc::geteuid()) };
    // This worker's own processes: its server may still be exiting.
    let mut mine = worker_members();
    mine.extend(descendants(me));
    let procs: Vec<(Proc, String)> = all_pids()
        .into_iter()
        .filter_map(proc_info)
        .filter_map(|p| exe_name(p.pid).map(|name| (p, name)))
        .collect();
    let others = other_servers(&procs, &mine, uid, server_prefix);
    if !socket_is_ours_to_remove(meta.file_type().is_socket(), meta.uid(), uid, &others) {
        return None;
    }
    // Still the same file: a server that bound in the meantime replaced it.
    let again = std::fs::symlink_metadata(path).ok()?;
    if (again.dev(), again.ino()) != (meta.dev(), meta.ino()) {
        return None;
    }
    std::fs::remove_file(path).ok()?;
    Some(path.clone())
}

/// Why [`end_worker`] ends this worker.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Ending {
    /// A [`Verdict`] of the footprint guard.
    Guard(Verdict),
    /// EOF or a read error on stdin, the dispatcher's command pipe: the dispatcher is gone, or has
    /// let go of this worker without a `Shutdown`.
    StdinClosed,
    /// SIGTERM, the dispatcher's `shutdown_all` (or an operator).
    Terminated,
}

impl Ending {
    /// The exit status, or `None` for SIGTERM, which ends the process with the signal itself.
    pub(crate) fn exit_code(&self) -> Option<i32> {
        match self {
            Ending::Guard(v) => Some(v.exit_code()),
            Ending::StdinClosed => Some(1),
            Ending::Terminated => None,
        }
    }

    /// The line logged after the server group is ended (`killed` processes signalled).
    pub(crate) fn message(&self, killed: usize, socket: Option<&Path>) -> String {
        let why = match self {
            Ending::Guard(Verdict::OverCeiling { now, limit }) => format!(
                "worker group footprint {} MiB (worker, sp1-gpu-server-metal and its helper) passed \
                 the {} MiB ceiling ({WORKER_MAX_FOOTPRINT_ENV}): the proof fails here instead of \
                 pushing the Mac into swap",
                now >> 20,
                limit >> 20
            ),
            Ending::Guard(Verdict::Orphaned { parent }) => format!(
                "the dispatcher (PID {parent}) is gone: not proving for nobody"
            ),
            Ending::StdinClosed => "the dispatcher's command pipe (stdin) closed: the dispatcher \
                                    is gone, so not proving for nobody"
                .to_string(),
            Ending::Terminated => "SIGTERM (the miner is stopping)".to_string(),
        };
        let socket = socket
            .map(|p| format!(", removed {}", p.display()))
            .unwrap_or_default();
        format!("{why}; ended the server group ({killed} process(es) signalled{socket}), exiting")
    }
}

/// End this worker now, from any thread, mid-proof included: the server group first, then its
/// socket when it is ours, then one line on stderr, then the exit. Nothing before the kill logs,
/// allocates much or can fail the kill: a panic in [`kill_worker_children`] falls back to
/// SIGKILLing the whole group, this worker with it. The line is written under `catch_unwind`, as
/// stderr may be a pipe whose reader is dead (finding U4).
pub(crate) fn end_worker(ending: Ending) -> ! {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    // Once: a killed dispatcher closes stdin and reparents this worker at the same moment, so the
    // command reader and the guard can both get here. The second waits for the first one's exit.
    static ENDING: AtomicBool = AtomicBool::new(false);
    if ENDING.swap(true, Ordering::SeqCst) {
        loop {
            std::thread::park();
        }
    }
    let killed = match catch_unwind(kill_worker_children) {
        Ok(n) => n,
        Err(_) => {
            kill_own_group();
            0
        }
    };
    let socket = catch_unwind(remove_own_socket_if_ours).ok().flatten();
    let _ = catch_unwind(AssertUnwindSafe(|| {
        tracing::error!("{}", ending.message(killed, socket.as_deref()))
    }));
    match ending.exit_code() {
        // `_exit`: everything to clean up was done above, and `exit` would run atexit handlers and
        // destructors under the threads still running.
        // SAFETY: ends the process at once; nothing after it runs.
        Some(code) => unsafe { libc::_exit(code) },
        None => {
            // SAFETY: back to the default action, then the signal itself, so the dispatcher sees
            // the status a SIGTERM always gave.
            unsafe {
                libc::signal(libc::SIGTERM, libc::SIG_DFL);
                libc::raise(libc::SIGTERM);
            }
            std::process::exit(128 + libc::SIGTERM)
        }
    }
}

// ---- The orphan reaper ----

/// Whether `p`, running the executable `exe` (resolved; `None` when its path could not be read), is
/// a server whose worker is gone: the server this worker would run (`server`, resolved: the
/// install's `~/.sp1/bin/sp1-gpu-server-metal`, `warmup::server_path`), of this user (`uid`),
/// reparented to launchd, and not already a zombie.
///
/// A server a live worker owns (this one, a sibling slot's, another miner's) has that worker as its
/// parent, so it is never touched. A Mac has no subreaper: every orphan goes to launchd. The path
/// (item KS1F, as `zkminer`'s own reaper, `sp1_orphans.rs`): a process that is only *named* like a
/// server (another install's, a copy run by hand, anything of that name elsewhere) is not this
/// worker's to end, and one whose path cannot be read is never ended.
pub(crate) fn is_orphaned_server(exe: Option<&Path>, p: &Proc, uid: u32, server: &Path) -> bool {
    exe == Some(server) && p.uid == uid && p.ppid == LAUNCHD && !p.zombie
}

/// `path` with its links resolved, or as it is when it cannot be (gone, unreadable): the form both
/// sides of [`is_orphaned_server`]'s comparison take.
pub(crate) fn resolved(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

/// Whether the process `killed` described has finished exiting, given what its pid reads as now:
/// gone, a zombie (its descriptors, so its socket, are closed), or another process that reuses the
/// pid.
pub(crate) fn has_finished_exiting(killed: &Proc, now: Option<Proc>) -> bool {
    match now {
        None => true,
        Some(p) => p.zombie || p.start != killed.start,
    }
}

/// What one reaper pass did.
#[derive(Debug, Default)]
pub(crate) struct Reaped {
    /// The orphaned servers (and their descendants) that were SIGKILLed.
    pub killed: Vec<Proc>,
    /// The sockets removed.
    pub sockets: Vec<PathBuf>,
}

/// Kill every orphaned server run from `server` ([`is_orphaned_server`]; resolved here) and
/// everything it started (its Groth16 helper), then at once remove
/// `own_socket` if a server was killed and no server of a live worker is running, and then wait up
/// to `wait` for them to finish exiting.
///
/// The socket goes right after the SIGKILLs, before the wait, as on Linux: a killed server stops
/// answering, but until it has finished exiting it may still accept a connect, and with the path
/// gone the next client cannot reach it.
///
/// The socket. Linux reads the orphan's socket from its environment (`/proc/<pid>/environ`); macOS
/// does not hand one process's environment to another, not even of the same user (measured on
/// macOS 27.2: `sysctl(KERN_PROCARGS2)` returns the arguments and an empty environment, and
/// `ps -E` shows none). So the socket removed is this worker's own card's (`own_socket`, named as
/// the SDK names it from this process's `SP1_GPU_SERVER_NAME`): a Mac has one GPU, device 0, and
/// the orphan was started by a worker of this miner with the same environment. Any other stale
/// socket is harmless once its server has finished exiting (the wait below): a connect to it is
/// refused, the SDK's client retries while its new server starts, and the server replaces a
/// socket file of its own user.
///
/// Not while a live worker's server runs (one whose parent is alive; any process of this user whose
/// executable name starts with `name_prefix`, wherever it runs from, counts): with no environment to read,
/// nothing tells whose the socket at that path is, and it may be that server's (seen on this dev
/// Mac: a benchmark's server under another parent listened on `/tmp/sp1-cuda-0.sock`). Removing it
/// would cut that server off from every later connection. Then the orphan's socket stays, which
/// costs at most one refused connect once the orphan has exited.
pub(crate) fn reap_orphaned_servers(
    name_prefix: &str,
    server: &Path,
    own_socket: Option<PathBuf>,
    wait: Duration,
) -> Reaped {
    // SAFETY: no preconditions.
    let uid = unsafe { libc::geteuid() };
    let server = resolved(server);
    let procs: Vec<Proc> = all_pids().into_iter().filter_map(proc_info).collect();
    let table: Vec<(i32, i32)> = procs.iter().map(|p| (p.pid, p.ppid)).collect();
    let mut reaped = Reaped::default();
    // Servers (and helpers) of this user that are not orphans: their workers are alive.
    let mut others: Vec<i32> = Vec::new();
    for p in &procs {
        let Some(name) = exe_name(p.pid) else {
            continue;
        };
        if !name.starts_with(name_prefix) || p.uid != uid || p.zombie {
            continue;
        }
        let exe = exe_path(p.pid).map(|e| resolved(&e));
        if !is_orphaned_server(exe.as_deref(), p, uid, &server) {
            if p.ppid == LAUNCHD {
                tracing::info!(
                    "leaving orphaned {name} pid {} alone: it runs from {}, not from this \
                     worker's server {}",
                    p.pid,
                    exe.as_deref()
                        .map_or("an executable whose path cannot be read".into(), |e| e
                            .display()
                            .to_string()),
                    server.display()
                );
            }
            others.push(p.pid);
            continue;
        }
        tracing::warn!(
            "reaping orphaned {name} pid {} (ppid {}) left by a worker that is gone; adopting it \
             instead would reuse a server nothing can end",
            p.pid,
            p.ppid
        );
        // Its helper first, so it is not orphaned in turn while this pass looks away.
        let mut victims: Vec<Proc> = descendants_in(p.pid, &table)
            .into_iter()
            .filter_map(|pid| procs.iter().find(|q| q.pid == pid).copied())
            .filter(|q| q.uid == uid)
            .collect();
        victims.push(*p);
        for v in victims {
            // SAFETY: plain signal to a pid of this user.
            if unsafe { libc::kill(v.pid, libc::SIGKILL) } == 0 {
                reaped.killed.push(v);
            } else {
                tracing::warn!(
                    "could not SIGKILL pid {} of an orphaned server: {}",
                    v.pid,
                    std::io::Error::last_os_error()
                );
            }
        }
    }
    if reaped.killed.is_empty() {
        return reaped;
    }
    // An orphan's helper is not a live worker's server.
    others.retain(|pid| !reaped.killed.iter().any(|k| k.pid == *pid));
    if let Some(own) = own_socket {
        if !others.is_empty() {
            tracing::warn!(
                "leaving {} in place: server process(es) {others:?} of live workers may be \
                 listening on it",
                own.display()
            );
        } else if std::fs::remove_file(&own).is_ok() {
            reaped.sockets.push(own);
        }
    }
    tracing::warn!(
        "reaped {} process(es) of orphaned {name_prefix} builds",
        reaped.killed.len()
    );
    if wait.is_zero() {
        return reaped;
    }
    let started = Instant::now();
    let mut pending: Vec<Proc> = reaped.killed.clone();
    loop {
        pending.retain(|k| !has_finished_exiting(k, proc_info(k.pid)));
        if pending.is_empty() {
            tracing::info!(
                "orphaned server finished exiting after {:.2?}",
                started.elapsed()
            );
            return reaped;
        }
        if started.elapsed() >= wait {
            let pids: Vec<i32> = pending.iter().map(|p| p.pid).collect();
            if reaped.sockets.is_empty() {
                tracing::warn!(
                    "orphaned server pid(s) {pids:?} still exiting after {wait:?}, probably stuck \
                     in the GPU driver; going ahead, but this card's socket was left in place \
                     (see above), so a client may still reach the dying server until it exits"
                );
            } else {
                tracing::warn!(
                    "orphaned server pid(s) {pids:?} still exiting after {wait:?}, probably stuck \
                     in the GPU driver; going ahead, as this card's socket was removed; its \
                     unified memory is not yet free"
                );
            }
            return reaped;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Whether `p`, whose executable is `exe` and who was started with `argc` arguments, is an SP1
/// worker of this install that its dispatcher left (item KS1D-WRK): not this worker, this user's,
/// reparented to launchd, not a zombie, leading its own process group (the dispatcher spawns every
/// worker with `process_group(0)`), started with `want_argc` arguments (1, its name alone, as the
/// dispatcher starts one; never a `--benchmark` or other run by hand), and from the same executable
/// as this worker (`own_exe`, both resolved): the same install.
pub(crate) fn is_orphaned_worker(
    p: &Proc,
    exe: Option<&Path>,
    argc: Option<usize>,
    (own_exe, want_argc): (&Path, usize),
    uid: u32,
    me: i32,
) -> bool {
    p.pid != me
        && p.uid == uid
        && p.ppid == LAUNCHD
        && !p.zombie
        && p.pgid == p.pid
        && argc == Some(want_argc)
        && exe == Some(own_exe)
}

/// SIGKILL the process group of every orphaned SP1 worker of this install
/// ([`is_orphaned_worker`]): the worker, its `sp1-gpu-server-metal` and the server's Groth16 helper,
/// plus anything it started that left the group. Then wait up to `wait` for them to finish exiting.
/// Returns what was signalled.
///
/// A worker whose dispatcher died should end itself within one guard poll (50 ms) or at the EOF on
/// its stdin; this is for one that could not (finding U4: the guard thread had died, and the orphan
/// held 16.5 GiB for about 45 s, so a new start would have waited for memory). Run before
/// [`reap_orphaned_servers`], which then finds any server of such a worker still exiting.
pub(crate) fn reap_orphaned_workers(wait: Duration) -> Vec<Proc> {
    match std::env::current_exe().and_then(|p| p.canonicalize()) {
        Ok(own) => reap_orphaned_workers_of(&own, 1, wait),
        Err(_) => Vec::new(),
    }
}

/// [`reap_orphaned_workers`] for the workers started from `own` (resolved) with `want_argc`
/// arguments ([`is_orphaned_worker`]).
pub(crate) fn reap_orphaned_workers_of(own: &Path, want_argc: usize, wait: Duration) -> Vec<Proc> {
    // SAFETY: no preconditions.
    let (me, uid) = unsafe { (libc::getpid(), libc::geteuid()) };
    let procs: Vec<Proc> = all_pids().into_iter().filter_map(proc_info).collect();
    let table: Vec<(i32, i32)> = procs.iter().map(|p| (p.pid, p.ppid)).collect();
    let mut killed: Vec<Proc> = Vec::new();
    for p in &procs {
        // The cheap tests first: most processes are not launchd's children of this user.
        if p.ppid != LAUNCHD || p.uid != uid || p.pid == me || p.pgid != p.pid {
            continue;
        }
        let exe = exe_path(p.pid).and_then(|e| e.canonicalize().ok());
        let argc = proc_argc(p.pid);
        if !is_orphaned_worker(p, exe.as_deref(), argc, (own, want_argc), uid, me) {
            continue;
        }
        tracing::warn!(
            "reaping orphaned SP1 worker pid {} of this install ({}), its server and helper: its \
             dispatcher is gone and it did not end itself",
            p.pid,
            own.display()
        );
        let descendants = descendants_in(p.pid, &table);
        let victims: Vec<Proc> = procs
            .iter()
            .filter(|q| q.uid == uid && (q.pgid == p.pgid || descendants.contains(&q.pid)))
            .copied()
            .collect();
        // SAFETY: plain signals to processes of this user: the group (pgid > 1, it leads it) and
        // any descendant that left it.
        unsafe {
            libc::kill(-p.pgid, libc::SIGKILL);
            for v in &victims {
                if v.pgid != p.pgid {
                    libc::kill(v.pid, libc::SIGKILL);
                }
            }
        }
        killed.extend(victims);
    }
    if killed.is_empty() || wait.is_zero() {
        return killed;
    }
    let started = Instant::now();
    let mut pending = killed.clone();
    while !pending.is_empty() && started.elapsed() < wait {
        std::thread::sleep(Duration::from_millis(10));
        pending.retain(|k| !has_finished_exiting(k, proc_info(k.pid)));
    }
    if !pending.is_empty() {
        let pids: Vec<i32> = pending.iter().map(|p| p.pid).collect();
        tracing::warn!("orphaned SP1 worker process(es) {pids:?} still exiting after {wait:?}");
    }
    killed
}

// ---- The footprint guard ----

/// How often the guard looks. A prover allocates GiBs per second at worst, so the ceiling can be
/// overshot by about that much before the exit; the host reserve (3 GiB) absorbs it.
const POLL: Duration = Duration::from_millis(50);

/// The ceiling from the environment: `None` if unset, `0` or malformed (reported, not guessed at).
pub(crate) fn ceiling() -> Option<u64> {
    parse_ceiling(std::env::var(WORKER_MAX_FOOTPRINT_ENV).ok().as_deref())
}

/// [`ceiling`] without the environment.
pub(crate) fn parse_ceiling(text: Option<&str>) -> Option<u64> {
    let text = text?;
    match text.trim().parse::<u64>() {
        Ok(0) => None,
        Ok(n) => Some(n),
        Err(_) => {
            tracing::error!("{WORKER_MAX_FOOTPRINT_ENV}={text:?} is not a byte count; ignored");
            None
        }
    }
}

/// Why the guard ends the worker on one poll.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// The group's footprint `now` passed the ceiling `limit`.
    OverCeiling { now: u64, limit: u64 },
    /// The worker was reparented: the dispatcher that spawned it (`parent`) is gone.
    Orphaned { parent: i32 },
}

impl Verdict {
    pub(crate) fn exit_code(&self) -> i32 {
        match self {
            Verdict::OverCeiling { .. } => FOOTPRINT_EXIT_CODE,
            Verdict::Orphaned { .. } => 1,
        }
    }
}

/// One poll's decision, free of side effects: `now` is the group's footprint (`None` if it could
/// not be read), `parent` the parent pid at start, `ppid` the current one. A `parent` of 0/1
/// (started under launchd) is never treated as orphaned. The dispatcher's death wins when both
/// apply (item KS1D-WRK): nobody reads the exit status then, and the guard checks the parent before
/// it reads any footprint ([`start_guard`]).
pub(crate) fn guard_verdict(
    now: Option<u64>,
    limit: Option<u64>,
    parent: i32,
    ppid: i32,
    watch_parent: bool,
) -> Option<Verdict> {
    if watch_parent && parent > 1 && ppid != parent {
        return Some(Verdict::Orphaned { parent });
    }
    match (now, limit) {
        (Some(now), Some(limit)) if now > limit => Some(Verdict::OverCeiling { now, limit }),
        _ => None,
    }
}

/// Set by the SIGTERM handler the guard installs under a dispatcher ([`start_guard`]).
static TERMINATED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_sigterm(_: libc::c_int) {
    // Async-signal-safe: one atomic store. The guard acts on it within a poll.
    TERMINATED.store(true, Ordering::SeqCst);
}

/// One pass of the guard: SIGTERM, then the dispatcher's death, both without reading anything or
/// logging; only then the footprint, under `catch_unwind`, so that a failure there (once logged
/// with a panic on a dead stderr) can neither stop the guard nor delay the parent check. Ends the
/// worker ([`end_worker`]) or returns.
fn guard_pass(limit: Option<u64>, parent: i32, watch_parent: bool, reported: &mut bool) {
    if TERMINATED.load(Ordering::SeqCst) {
        end_worker(Ending::Terminated);
    }
    // SAFETY: getppid has no preconditions.
    let ppid = unsafe { libc::getppid() };
    if let Some(v) = guard_verdict(None, None, parent, ppid, watch_parent) {
        end_worker(Ending::Guard(v));
    }
    // Read only under a ceiling: outside a group it walks the whole process table.
    let polled = std::panic::catch_unwind(|| limit.and_then(|_| worker_footprint()));
    match polled {
        Ok(now) => {
            if let Some(v) = guard_verdict(now, limit, parent, ppid, watch_parent) {
                end_worker(Ending::Guard(v));
            }
        }
        Err(_) if !*reported => {
            *reported = true;
            let _ = std::panic::catch_unwind(|| {
                tracing::error!(
                    "the footprint guard could not read the worker group's footprint (a panic); \
                     it goes on watching the dispatcher and retries"
                )
            });
        }
        Err(_) => {}
    }
}

/// Start the guard thread once: exits [`FOOTPRINT_EXIT_CODE`] when the group passes the ceiling,
/// and (when `watch_parent`, under the dispatcher) 1 when the dispatcher that spawned this worker is
/// gone, and with SIGTERM's own status on a SIGTERM (the dispatcher's `shutdown_all`); each time
/// after ending the server and its helper and removing the server's socket when it is ours
/// ([`end_worker`]).
///
/// A proof in flight dies with it. This is the one place a proof is ever ended for memory; the
/// tier choice and its adaptation (ZS3, ZS3d) switch only between proofs.
pub(crate) fn start_guard(watch_parent: bool) {
    static STARTED: Once = Once::new();
    STARTED.call_once(|| {
        let limit = ceiling();
        // SAFETY: getppid has no preconditions.
        let parent = unsafe { libc::getppid() };
        if let Some(limit) = limit {
            tracing::info!(
                "worker group footprint ceiling {:.1} GiB ({WORKER_MAX_FOOTPRINT_ENV})",
                limit as f64 / (1u64 << 30) as f64
            );
        }
        if limit.is_none() && !watch_parent {
            return;
        }
        let spawned = std::thread::Builder::new()
            .name("footprint-guard".into())
            .spawn(move || {
                let mut reported = false;
                loop {
                    guard_pass(limit, parent, watch_parent, &mut reported);
                    std::thread::sleep(POLL);
                }
            });
        match spawned {
            Err(e) => tracing::warn!("could not start the footprint guard: {e}"),
            // Under the dispatcher, a SIGTERM (its `shutdown_all` signals the whole group) ends the
            // worker through the guard, which also removes the server's socket; the server, which
            // unlinks it only on SIGINT, would leave it in /tmp. Without a guard SIGTERM keeps its
            // default action.
            Ok(_) if watch_parent => {
                let handler: extern "C" fn(libc::c_int) = on_sigterm;
                // SAFETY: the handler only stores to an atomic.
                unsafe { libc::signal(libc::SIGTERM, handler as libc::sighandler_t) };
            }
            Ok(_) => {}
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    /// The dispatcher sets the variable from `metal_sizing.rs`, which this worker does not
    /// compile: the name and the exit status must stay the host's.
    #[test]
    fn the_footprint_contract_is_the_hosts() {
        let host = include_str!("../../zkminer-prover/src/metal_sizing.rs");
        assert!(host.contains(&format!(
            "pub const WORKER_MAX_FOOTPRINT_ENV: &str = \"{WORKER_MAX_FOOTPRINT_ENV}\";"
        )));
        assert!(host.contains(&format!(
            "pub const FOOTPRINT_EXIT_CODE: i32 = {FOOTPRINT_EXIT_CODE};"
        )));
        // The macOS spawn hands it to every backend's worker, this one included.
        let spawn = include_str!("../../zkminer-prover/src/worker.rs");
        assert!(spawn.contains("let key = crate::metal_sizing::WORKER_MAX_FOOTPRINT_ENV;"));
    }

    #[test]
    fn the_ceiling_parses_only_a_positive_byte_count() {
        assert_eq!(parse_ceiling(None), None);
        assert_eq!(parse_ceiling(Some("0")), None, "0 disables the guard");
        assert_eq!(parse_ceiling(Some("")), None);
        assert_eq!(parse_ceiling(Some("33G")), None, "no unit suffixes");
        assert_eq!(parse_ceiling(Some("-5")), None);
        assert_eq!(parse_ceiling(Some("35433480192")), Some(33 * GIB));
        assert_eq!(parse_ceiling(Some(" 4096\n")), Some(4096));
    }

    /// Over the ceiling: 137. When the dispatcher is gone as well, that wins (KS1D-WRK: the guard
    /// checks the parent first, and nobody reads the status then), and the parent is judged with
    /// no footprint at all, as the guard's first check does.
    #[test]
    fn over_the_ceiling_exits_137_and_the_dispatchers_death_wins() {
        let v = guard_verdict(Some(26 * GIB), Some(25 * GIB), 100, 100, true);
        assert_eq!(
            v,
            Some(Verdict::OverCeiling {
                now: 26 * GIB,
                limit: 25 * GIB
            })
        );
        assert_eq!(v.unwrap().exit_code(), 137);
        let both = guard_verdict(Some(26 * GIB), Some(25 * GIB), 100, 1, true).unwrap();
        assert_eq!(both, Verdict::Orphaned { parent: 100 });
        assert_eq!(both.exit_code(), 1);
        assert_eq!(
            guard_verdict(None, None, 100, 1, true),
            Some(Verdict::Orphaned { parent: 100 })
        );
        assert_eq!(guard_verdict(None, None, 100, 100, true), None);
    }

    /// E-W3-9 (a): the 2^28 setting's group peak (25.5-26.2 GiB, V8) must fit under the ceiling a
    /// 36 GB Mac's dispatcher hands out (RAM less 3 GiB = 33 GiB); the guard ends nothing below it.
    #[test]
    fn the_2_28_peak_is_under_a_36_gb_macs_ceiling() {
        let ceiling = 36 * GIB - 3 * GIB;
        let peak_2_28 = 26 * GIB + GIB / 5;
        assert_eq!(
            guard_verdict(Some(peak_2_28), Some(ceiling), 100, 100, true),
            None
        );
    }

    #[test]
    fn at_or_under_the_ceiling_or_without_one_the_guard_stays_quiet() {
        assert_eq!(
            guard_verdict(Some(8 * GIB), Some(8 * GIB), 100, 100, true),
            None
        );
        assert_eq!(
            guard_verdict(Some(GIB), Some(8 * GIB), 100, 100, true),
            None
        );
        assert_eq!(guard_verdict(Some(64 * GIB), None, 100, 100, true), None);
        assert_eq!(guard_verdict(None, Some(1), 100, 100, true), None);
    }

    #[test]
    fn a_reparented_worker_exits_1_only_when_watching_a_real_parent() {
        let v = guard_verdict(Some(GIB), Some(8 * GIB), 4242, 1, true);
        assert_eq!(v, Some(Verdict::Orphaned { parent: 4242 }));
        assert_eq!(v.unwrap().exit_code(), 1);
        assert_eq!(guard_verdict(Some(GIB), None, 4242, 1, false), None);
        assert_eq!(guard_verdict(Some(GIB), None, 1, 1, true), None);
        assert_eq!(guard_verdict(Some(GIB), None, 0, 1, true), None);
        assert_eq!(guard_verdict(Some(GIB), None, 4242, 4242, true), None);
    }

    fn proc(pid: i32, ppid: i32, uid: u32, zombie: bool) -> Proc {
        Proc {
            pid,
            ppid,
            pgid: pid,
            uid,
            zombie,
            start: (1, 2),
        }
    }

    #[test]
    fn only_a_launchd_child_of_this_user_running_this_workers_server_is_an_orphan() {
        let server = Path::new("/u/h/.sp1/bin/sp1-gpu-server-metal");
        let at = Some(server);
        assert!(is_orphaned_server(at, &proc(9, 1, 501, false), 501, server));
        // Owned by a live worker.
        assert!(!is_orphaned_server(
            at,
            &proc(9, 4242, 501, false),
            501,
            server
        ));
        // Another user's: not ours to judge (and kill would be refused).
        assert!(!is_orphaned_server(
            at,
            &proc(9, 1, 502, false),
            501,
            server
        ));
        // Already exited.
        assert!(!is_orphaned_server(at, &proc(9, 1, 501, true), 501, server));
        // Not a server.
        let worker = Path::new("/u/h/.zkminer/provers/zkminer-prove-sp1");
        assert!(!is_orphaned_server(
            Some(worker),
            &proc(9, 1, 501, false),
            501,
            server
        ));
        // KS1F: a server of that name run from anywhere else (another install's, the kit's own
        // copy, one run by hand) is not this worker's.
        for elsewhere in [
            "/u/other/.sp1/bin/sp1-gpu-server-metal",
            "/u/h/.zkminer/provers/sp1-gpu-server-metal",
            "/tmp/kit/provers/sp1-gpu-server-metal",
            "/u/h/.sp1/bin/sp1-gpu-server-metal-old",
        ] {
            let other = Some(Path::new(elsewhere));
            assert!(
                !is_orphaned_server(other, &proc(9, 1, 501, false), 501, server),
                "{elsewhere}"
            );
        }
        // A process whose executable path cannot be read is never ended.
        assert!(!is_orphaned_server(
            None,
            &proc(9, 1, 501, false),
            501,
            server
        ));
    }

    #[test]
    fn a_path_is_resolved_or_kept_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("sp1-gpu-server-metal");
        std::fs::write(&real, b"x").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(resolved(&link), real.canonicalize().unwrap());
        let gone = dir.path().join("gone");
        assert_eq!(resolved(&gone), gone);
    }

    #[test]
    fn a_killed_server_is_finished_once_gone_a_zombie_or_its_pid_reused() {
        let k = proc(9, 1, 501, false);
        assert!(has_finished_exiting(&k, None));
        assert!(has_finished_exiting(&k, Some(proc(9, 1, 501, true))));
        let mut reused = proc(9, 77, 501, false);
        reused.start = (5, 0);
        assert!(has_finished_exiting(&k, Some(reused)));
        assert!(!has_finished_exiting(&k, Some(k)));
    }

    #[test]
    fn descendants_are_found_through_every_generation_and_nothing_else() {
        // 10 -> 11 -> 12, 10 -> 13; 20 -> 21 is someone else's; 11 lists 10 as a child (a cycle a
        // racing snapshot could show) without looping.
        let table = [
            (10, 1),
            (11, 10),
            (12, 11),
            (13, 10),
            (20, 1),
            (21, 20),
            (10, 11),
        ];
        let mut d = descendants_in(10, &table);
        d.sort();
        assert_eq!(d, vec![11, 12, 13]);
        assert!(descendants_in(12, &table).is_empty());
    }

    #[test]
    fn the_group_is_used_when_the_worker_leads_it() {
        assert_eq!(
            members_for(5, 5, || vec![5, 6, 7], || panic!("tree")),
            vec![5, 6, 7]
        );
        assert_eq!(
            members_for(5, 3, || panic!("group"), || vec![6]),
            vec![6, 5]
        );
        // An unreadable group still counts the worker.
        assert_eq!(members_for(5, 5, Vec::new, Vec::new), vec![5]);
    }

    /// Against the kernel: a child's identity, its executable's name, and that it is a
    /// descendant.
    #[test]
    fn a_real_childs_identity_and_name_are_read() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let deadline = Instant::now() + Duration::from_secs(5);
        // The exec may not have happened yet.
        while exe_name(pid).as_deref() != Some("sleep") {
            assert!(Instant::now() < deadline, "never read");
            std::thread::sleep(Duration::from_millis(10));
        }
        // SAFETY: no preconditions.
        let (me, uid) = unsafe { (libc::getpid(), libc::geteuid()) };
        let p = proc_info(pid).unwrap();
        assert_eq!((p.ppid, p.uid, p.zombie), (me, uid, false));
        assert!(descendants(me).contains(&pid));
        assert!(all_pids().contains(&pid));
        let _ = child.kill();
        child.wait().unwrap();
        assert!(has_finished_exiting(&p, proc_info(pid)));
    }

    /// Wait until `pid` reads as finished, or fail after 5 s.
    fn assert_ends(pid: i32, start: (u64, u64), what: &str) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let k = Proc {
            pid,
            ppid: 0,
            pgid: 0,
            uid: 0,
            zombie: false,
            start,
        };
        while !has_finished_exiting(&k, proc_info(pid)) {
            assert!(
                Instant::now() < deadline,
                "{what} (pid {pid}) is still running"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Stand-in server for [`an_orphaned_server_is_reaped_and_a_live_ones_is_spared`], run from a
    /// copy of this test binary under a server's name: inert unless `ZS2_SLEEPER` names a file,
    /// where it writes the pid of its own child (a stand-in Groth16 helper), then sleeps.
    #[test]
    fn sleeper_child() {
        let Some(out) = std::env::var_os("ZS2_SLEEPER") else {
            return;
        };
        let helper = std::process::Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .unwrap();
        std::fs::write(out, helper.id().to_string()).unwrap();
        std::thread::sleep(Duration::from_secs(60));
        std::process::exit(3);
    }

    /// End to end against the kernel: a server-named process whose worker exited is reparented to
    /// launchd, found, SIGKILLed with its helper, waited for, and the card's socket removed; a
    /// server-named process with a live parent is left alone. The name is unique to this run, so
    /// no real orphaned server on the machine is touched by the test.
    #[test]
    fn an_orphaned_server_is_reaped_and_a_live_ones_is_spared() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = format!("sp1-gpu-server-zs2test-{}", std::process::id());
        // A copy of this binary (APFS clones it), as a copied system binary is killed at exec.
        let exe = dir.path().join(format!("{prefix}-metal"));
        std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
        let socket = dir.path().join(format!("{prefix}-0.sock"));
        std::fs::write(&socket, b"").unwrap();
        let helper_file = dir.path().join("helper.pid");
        let (orphan, start) = start_orphan(&exe, &helper_file);
        // KS1F: an orphan of the same name run from another directory is not this worker's
        // server, so it is left alone (and counted as a server that may hold the socket).
        let elsewhere_dir = dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere_dir).unwrap();
        let elsewhere = elsewhere_dir.join(exe.file_name().unwrap());
        std::fs::copy(&exe, &elsewhere).unwrap();
        let (decoy, _) = start_orphan(&elsewhere, &dir.path().join("decoy.pid"));
        let decoy_helper = read_pid_of(&dir.path().join("decoy.pid"));
        // The owned one: this test is its parent.
        let owned_file = dir.path().join("owned.pid");
        let mut owned = std::process::Command::new(&exe)
            .args(["--exact", "macos_procs::tests::sleeper_child"])
            .env("ZS2_SLEEPER", &owned_file)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while !owned_file.exists() {
            assert!(
                Instant::now() < deadline,
                "the owned stand-in never started"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let read_pid = |f: &std::path::Path| -> i32 {
            std::fs::read_to_string(f).unwrap().trim().parse().unwrap()
        };
        let helper = read_pid(&helper_file);
        let owned_helper = read_pid(&owned_file);
        let helper_start = proc_info(helper).unwrap().start;
        let reaped =
            reap_orphaned_servers(&prefix, &exe, Some(socket.clone()), Duration::from_secs(10));
        let mut killed: Vec<i32> = reaped.killed.iter().map(|p| p.pid).collect();
        killed.sort();
        let mut expected = vec![orphan, helper];
        expected.sort();
        assert_eq!(killed, expected, "the orphan and its helper");
        assert_ends(orphan, start, "the orphan");
        assert_ends(helper, helper_start, "the orphan's helper");
        // The owned one and its helper are alive and untouched, and as the socket may be theirs,
        // it stays.
        assert!(reaped.sockets.is_empty());
        assert!(socket.exists());
        assert!(owned.try_wait().unwrap().is_none());
        assert!(proc_info(owned_helper).is_some_and(|p| !p.zombie));
        let _ = owned.kill();
        owned.wait().unwrap();
        // SAFETY: plain signal to the stand-in's child.
        unsafe { libc::kill(owned_helper, libc::SIGKILL) };
        // The decoy is alive and untouched; while it runs, the socket stays too.
        assert!(proc_info(decoy).is_some_and(|p| !p.zombie && p.ppid == LAUNCHD));
        assert!(proc_info(decoy_helper).is_some_and(|p| !p.zombie));
        // SAFETY: plain signals to the decoy and its child, both started by this test.
        unsafe {
            libc::kill(decoy, libc::SIGKILL);
            libc::kill(decoy_helper, libc::SIGKILL);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while proc_info(decoy).is_some_and(|p| !p.zombie) {
            assert!(Instant::now() < deadline, "the decoy did not exit");
            std::thread::sleep(Duration::from_millis(10));
        }
        // A second orphan, with no live server left: its card's socket goes with it.
        let (orphan2, start2) = start_orphan(&exe, &dir.path().join("helper2.pid"));
        let reaped =
            reap_orphaned_servers(&prefix, &exe, Some(socket.clone()), Duration::from_secs(10));
        assert!(reaped.killed.iter().any(|p| p.pid == orphan2));
        assert_eq!(reaped.sockets, vec![socket.clone()]);
        assert!(!socket.exists());
        assert_ends(orphan2, start2, "the second orphan");
        // Nothing of either left: another pass kills nothing and removes no socket.
        std::fs::write(&socket, b"").unwrap();
        let again = reap_orphaned_servers(&prefix, &exe, Some(socket.clone()), Duration::ZERO);
        assert!(again.killed.is_empty() && again.sockets.is_empty());
        assert!(socket.exists());
    }

    fn read_pid_of(f: &std::path::Path) -> i32 {
        std::fs::read_to_string(f).unwrap().trim().parse().unwrap()
    }

    /// Start `exe` as [`sleeper_child`] from a shell that exits at once, as a worker that dies
    /// leaves its server; wait until launchd is its parent and its helper's pid is in
    /// `helper_file`. Returns the orphan's pid and start time.
    fn start_orphan(exe: &std::path::Path, helper_file: &std::path::Path) -> (i32, (u64, u64)) {
        let out = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("\"$0\" --exact macos_procs::tests::sleeper_child >/dev/null 2>&1 & echo $!")
            .arg(exe)
            .env("ZS2_SLEEPER", helper_file)
            .output()
            .unwrap();
        let orphan: i32 = String::from_utf8(out.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while proc_info(orphan).map(|p| p.ppid) != Some(LAUNCHD)
            || exe_name(orphan).as_deref() != exe.file_name().and_then(|n| n.to_str())
            || !helper_file.exists()
        {
            assert!(Instant::now() < deadline, "the orphan never started");
            std::thread::sleep(Duration::from_millis(10));
        }
        (orphan, proc_info(orphan).unwrap().start)
    }

    /// Child half of [`over_the_ceiling_the_worker_ends_its_server_and_exits_137`]: inert unless
    /// the parent set `ZS2_GUARD_CHILD`. Starts a stand-in server, says its pid, and starts the
    /// guard; the parent's 1 MiB ceiling is below any process's footprint.
    #[test]
    fn guard_child() {
        if std::env::var_os("ZS2_GUARD_CHILD").is_none() {
            return;
        }
        let server = std::process::Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .unwrap();
        println!("server-pid={}", server.id());
        use std::io::Write;
        std::io::stdout().flush().unwrap();
        std::thread::sleep(Duration::from_millis(200));
        start_guard(false);
        std::thread::sleep(Duration::from_secs(10));
        // Still alive: the guard did not fire.
        std::process::exit(3);
    }

    /// The self-cap end to end, once as a group leader (under the dispatcher) and once not
    /// (`--benchmark` from a shell): exit 137, and the server is gone with the worker rather than
    /// left under launchd.
    #[test]
    fn over_the_ceiling_the_worker_ends_its_server_and_exits_137() {
        use std::os::unix::process::CommandExt;
        for leader in [true, false] {
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            cmd.args(["--exact", "macos_procs::tests::guard_child", "--nocapture"])
                .env("ZS2_GUARD_CHILD", "1")
                .env(WORKER_MAX_FOOTPRINT_ENV, (1u64 << 20).to_string())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null());
            if leader {
                cmd.process_group(0);
            }
            let out = cmd.output().unwrap();
            assert_eq!(
                out.status.code(),
                Some(FOOTPRINT_EXIT_CODE),
                "leader {leader}: {:?}",
                out.status
            );
            let text = String::from_utf8_lossy(&out.stdout);
            let pid: i32 = text
                .lines()
                .find_map(|l| l.strip_prefix("server-pid="))
                .unwrap_or_else(|| panic!("no server pid in {text:?}"))
                .trim()
                .parse()
                .unwrap();
            // Its start time is unknown here; any process at that pid now is not `sleep` or is a
            // zombie, or the pid is gone.
            let deadline = Instant::now() + Duration::from_secs(5);
            while proc_info(pid)
                .is_some_and(|p| !p.zombie && exe_name(pid).as_deref() == Some("sleep"))
            {
                assert!(
                    Instant::now() < deadline,
                    "leader {leader}: the server outlived the worker"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    // ---- KS1D-WRK: the dispatcher's death (finding U4) ----

    #[test]
    fn a_socket_is_removed_only_when_it_is_this_users_and_no_other_server_runs() {
        assert!(socket_is_ours_to_remove(true, 501, 501, &[]));
        // Another server of this user may be listening there.
        assert!(!socket_is_ours_to_remove(true, 501, 501, &[77]));
        // Another user's, or not a socket.
        assert!(!socket_is_ours_to_remove(true, 502, 501, &[]));
        assert!(!socket_is_ours_to_remove(false, 501, 501, &[]));
    }

    #[test]
    fn other_servers_leave_out_this_workers_own_zombies_and_other_users() {
        let n = |s: &str| s.to_string();
        let procs = [
            (proc(10, 5, 501, false), n("sp1-gpu-server-metal")), // this worker's
            (proc(11, 1, 501, false), n("sp1-gpu-server-metal")), // an orphan
            (proc(12, 9, 501, false), n("sp1-gpu-server-metal")), // another worker's
            (proc(13, 9, 501, true), n("sp1-gpu-server-metal")),  // exited
            (proc(14, 9, 502, false), n("sp1-gpu-server-metal")), // another user's
            (proc(15, 9, 501, false), n("zkminer-prove-sp1")),    // not a server
        ];
        assert_eq!(
            other_servers(&procs, &[5, 10], 501, SERVER_NAME_PREFIX),
            vec![11, 12]
        );
    }

    #[test]
    fn an_orphaned_worker_is_one_of_this_install_its_dispatcher_left() {
        let own = Path::new("/u/h/.zkminer/provers/zkminer-prove-sp1");
        let other = Path::new("/u/other/.zkminer/provers/zkminer-prove-sp1");
        let leader = |pid: i32, ppid: i32| Proc {
            pgid: pid,
            ..proc(pid, ppid, 501, false)
        };
        let is = |p: &Proc, exe: Option<&Path>, argc: Option<usize>| {
            is_orphaned_worker(p, exe, argc, (own, 1), 501, 4)
        };
        assert!(is(&leader(9, 1), Some(own), Some(1)));
        // A live dispatcher's worker.
        assert!(!is(&leader(9, 300), Some(own), Some(1)));
        // Another install's, or one whose path or arguments could not be read.
        assert!(!is(&leader(9, 1), Some(other), Some(1)));
        assert!(!is(&leader(9, 1), None, Some(1)));
        assert!(!is(&leader(9, 1), Some(own), None));
        // Started by hand: `--benchmark`, `--sp1-metal-memory`.
        assert!(!is(&leader(9, 1), Some(own), Some(2)));
        // Not leading its group (a shell's job), another user's, a zombie, this worker.
        assert!(!is(
            &Proc {
                pgid: 3,
                ..leader(9, 1)
            },
            Some(own),
            Some(1)
        ));
        assert!(!is(
            &Proc {
                uid: 502,
                ..leader(9, 1)
            },
            Some(own),
            Some(1)
        ));
        assert!(!is(
            &Proc {
                zombie: true,
                ..leader(9, 1)
            },
            Some(own),
            Some(1)
        ));
        assert!(!is(&leader(4, 1), Some(own), Some(1)));
    }

    #[test]
    fn a_real_childs_argument_count_is_read() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let deadline = Instant::now() + Duration::from_secs(5);
        while exe_name(pid).as_deref() != Some("sleep") {
            assert!(Instant::now() < deadline, "never read");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(proc_argc(pid), Some(2));
        // SAFETY: no preconditions.
        assert_eq!(
            proc_argc(unsafe { libc::getpid() }),
            Some(std::env::args().count())
        );
        let _ = child.kill();
        child.wait().unwrap();
        assert_eq!(proc_argc(pid), None);
    }

    /// Run this test binary's test `name` with `env`, as a child of this process.
    fn this_test(name: &str) -> std::process::Command {
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", name, "--nocapture", "--test-threads=1"]);
        cmd
    }

    /// The first `key=<number>` word in `out`.
    fn read_value(out: &mut impl std::io::BufRead, key: &str) -> i64 {
        let mut line = String::new();
        loop {
            line.clear();
            assert!(out.read_line(&mut line).unwrap() > 0, "no {key}=");
            // libtest prints "test <name> ... " before the test's own output, on the same line.
            let prefix = format!("{key}=");
            if let Some(v) = line
                .split_whitespace()
                .find_map(|w| w.strip_prefix(&prefix))
            {
                return v.parse().unwrap();
            }
        }
    }

    /// Wait until the process `pid` (started at `start`) has finished exiting; how long it took,
    /// or `None` after `limit`.
    fn time_to_end(pid: i32, start: (u64, u64), limit: Duration) -> Option<Duration> {
        let t = Instant::now();
        let k = Proc {
            pid,
            ppid: 0,
            pgid: 0,
            uid: 0,
            zombie: false,
            start,
        };
        while !has_finished_exiting(&k, proc_info(pid)) {
            if t.elapsed() > limit {
                return None;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Some(t.elapsed())
    }

    /// The worker half of the dispatcher tests below (inert unless `KS1D_WORKER` is set): the
    /// worker's own log set-up, a stand-in server (`sleep`) in its group, a socket of its own, the
    /// guard as under a dispatcher, the command reader when `KS1D_WORKER=reader`, and a thread that
    /// logs all along, as a prover does. The main thread "proves" for 30 s, then exits 3.
    #[test]
    fn ks1d_worker_stand_in() {
        let Ok(mode) = std::env::var("KS1D_WORKER") else {
            return;
        };
        crate::init_logging();
        let socket = PathBuf::from(std::env::var("KS1D_SOCKET").unwrap());
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        set_own_socket_of(Some(socket), &std::env::var("KS1D_PREFIX").unwrap());
        let server = std::process::Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .unwrap();
        println!("server-pid={}", server.id());
        use std::io::Write;
        std::io::stdout().flush().unwrap();
        start_guard(true);
        let _commands = (mode == "reader").then(crate::spawn_command_reader);
        std::thread::spawn(|| loop {
            tracing::info!("proving");
            std::thread::sleep(Duration::from_millis(20));
        });
        std::thread::sleep(Duration::from_secs(30));
        std::process::exit(3);
    }

    /// The dispatcher half (inert unless `KS1D_DISPATCHER` is set): starts the worker stand-in in a
    /// process group of its own with its stdin, stdout and stderr piped as the dispatcher does
    /// (stderr is never read, and goes with this process), says the two pids, waits for a go line
    /// on its own stdin (not in `kill` mode), then by mode:
    /// `kill`: waits to be SIGKILLed; `eof`: closes the worker's stdin and stays alive, then says
    /// how the worker exited; `term`: SIGTERMs the worker's group (as `shutdown_all`) and says how
    /// it exited.
    #[test]
    fn ks1d_dispatcher_stand_in() {
        let Ok(mode) = std::env::var("KS1D_DISPATCHER") else {
            return;
        };
        use std::io::Write;
        use std::os::unix::process::{CommandExt, ExitStatusExt};
        let worker_mode = if mode == "eof" { "reader" } else { "guard" };
        let mut child = this_test("macos_procs::tests::ks1d_worker_stand_in")
            .env("KS1D_WORKER", worker_mode)
            .env_remove("KS1D_DISPATCHER")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
        let server = read_value(&mut out, "server-pid");
        // Past the guard's start and the reader's.
        std::thread::sleep(Duration::from_millis(300));
        println!("worker={}", child.id());
        println!("server={server}");
        std::io::stdout().flush().unwrap();
        if mode != "kill" {
            // Wait for the test's go line, so that it has read the two start times before the
            // worker and its server can end.
            let mut go = String::new();
            std::io::BufRead::read_line(&mut std::io::stdin().lock(), &mut go).unwrap();
        }
        match mode.as_str() {
            "eof" => drop(child.stdin.take()),
            "term" => {
                // SAFETY: a signal to the group this process just started.
                unsafe { libc::kill(-(child.id() as i32), libc::SIGTERM) };
            }
            // `kill`: this process is SIGKILLed while it waits.
            _ => {}
        }
        let status = child.wait().unwrap();
        println!("code={}", status.code().unwrap_or(-1));
        println!("signal={}", status.signal().unwrap_or(0));
        std::io::stdout().flush().unwrap();
        std::thread::sleep(Duration::from_secs(2));
    }

    /// One dispatcher test: start the dispatcher stand-in in `mode`, read the worker and server
    /// pids and their start times, act (`kill`: SIGKILL the dispatcher; otherwise send it the go
    /// line), then check that the worker and its server end within 5 s and that the server's socket
    /// goes. Returns the dispatcher's later output lines.
    fn dispatcher_case(mode: &str) -> (Duration, Vec<String>) {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("ks1d.sock");
        let prefix = format!("sp1-gpu-server-ks1dtest-{}", std::process::id());
        let mut dispatcher = this_test("macos_procs::tests::ks1d_dispatcher_stand_in")
            .env("KS1D_DISPATCHER", mode)
            .env("KS1D_SOCKET", &socket)
            .env("KS1D_PREFIX", &prefix)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut out = std::io::BufReader::new(dispatcher.stdout.take().unwrap());
        let worker = read_value(&mut out, "worker") as i32;
        let server = read_value(&mut out, "server") as i32;
        let (worker_start, server_start) = (
            proc_info(worker).unwrap().start,
            proc_info(server).unwrap().start,
        );
        assert!(socket.exists());
        if mode == "kill" {
            dispatcher.kill().unwrap();
        } else {
            use std::io::Write;
            let mut go = dispatcher.stdin.take().unwrap();
            go.write_all(b"go\n").unwrap();
            go.flush().unwrap();
        }
        let t = Instant::now();
        let worker_gone = time_to_end(worker, worker_start, Duration::from_secs(5));
        let server_gone = time_to_end(server, server_start, Duration::from_secs(5));
        let took = t.elapsed();
        // Clean up whatever is left before asserting.
        // SAFETY: plain signals to this test's own stand-ins.
        unsafe {
            if worker_gone.is_none() {
                libc::kill(-worker, libc::SIGKILL);
            }
            if server_gone.is_none() {
                libc::kill(server, libc::SIGKILL);
            }
        }
        let mut rest = Vec::new();
        if mode != "kill" {
            use std::io::BufRead;
            rest = out.lines().map_while(Result::ok).collect();
        }
        let _ = dispatcher.kill();
        let _ = dispatcher.wait();
        assert!(worker_gone.is_some(), "{mode}: the worker outlived 5 s");
        assert!(server_gone.is_some(), "{mode}: the server outlived 5 s");
        assert!(!socket.exists(), "{mode}: the server's socket was left");
        (took, rest)
    }

    /// U4: the dispatcher SIGKILLed while the worker proves and logs, with its stderr then a pipe
    /// nobody reads. The guard ends the server and the worker within a few polls, not when the
    /// "proof" ends (30 s), and removes the socket.
    #[test]
    fn a_killed_dispatchers_worker_ends_its_server_at_once() {
        let (took, _) = dispatcher_case("kill");
        assert!(took < Duration::from_secs(5), "{took:?}");
    }

    /// EOF on the command pipe while the dispatcher lives: the reader ends the worker at once,
    /// mid-"proof", with status 1.
    #[test]
    fn eof_on_stdin_ends_the_worker_and_its_server_at_once() {
        let (_, rest) = dispatcher_case("eof");
        assert!(rest.iter().any(|l| l.contains("code=1")), "{rest:?}");
    }

    /// SIGTERM to the group (the dispatcher's `shutdown_all`): the server is ended, its socket
    /// removed, and the worker still ends by SIGTERM.
    #[test]
    fn sigterm_ends_the_worker_by_sigterm_and_removes_the_socket() {
        let (_, rest) = dispatcher_case("term");
        assert!(rest.iter().any(|l| l.contains("signal=15")), "{rest:?}");
    }

    /// Child half of [`the_workers_log_survives_a_dead_stderr`]: logs from a thread with stderr a
    /// pipe whose reader is gone, with the worker's set-up (`KS1D_LOG=worker`) or the default
    /// `fmt()` (`default`), and says whether the thread panicked.
    #[test]
    fn ks1d_log_child() {
        let Ok(mode) = std::env::var("KS1D_LOG") else {
            return;
        };
        if mode == "worker" {
            crate::init_logging();
        } else {
            tracing_subscriber::fmt()
                .with_writer(std::io::stderr)
                .init();
        }
        let panicked = std::thread::spawn(|| tracing::error!("the dispatcher is gone"))
            .join()
            .is_err();
        println!("panicked={}", i32::from(panicked));
    }

    /// The root cause of U4, in small: with `tracing_subscriber`'s default `log_internal_errors`, a
    /// line that cannot be written to a dead stderr panics the thread that logged it (it reports
    /// the failure with `eprintln!`, which panics); the worker's own set-up does not.
    #[test]
    fn the_workers_log_survives_a_dead_stderr() {
        for (mode, expect) in [("default", 1), ("worker", 0)] {
            let mut child = this_test("macos_procs::tests::ks1d_log_child")
                .env("KS1D_LOG", mode)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            // Nobody reads its stderr any more.
            drop(child.stderr.take());
            let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
            assert_eq!(read_value(&mut out, "panicked"), expect, "{mode}");
            let _ = child.wait();
        }
    }

    /// Stand-in for an orphaned worker (inert unless `KS1D_ORPHAN` names a file): leads a process
    /// group of its own, as the dispatcher's workers do, starts a stand-in server in it, writes
    /// the server's pid to the file, and sleeps.
    #[test]
    fn ks1d_orphan_child() {
        let Some(out) = std::env::var_os("KS1D_ORPHAN") else {
            return;
        };
        // SAFETY: no preconditions.
        unsafe { libc::setpgid(0, 0) };
        let server = std::process::Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .unwrap();
        std::fs::write(out, server.id().to_string()).unwrap();
        std::thread::sleep(Duration::from_secs(60));
        std::process::exit(3);
    }

    /// The start-up reaper (KS1D-WRK): an orphaned worker of this install (a copy of this binary
    /// started the same way) is SIGKILLed with its group; the same executable under a live parent,
    /// or started with other arguments, is left alone.
    #[test]
    fn an_orphaned_worker_of_this_install_is_reaped_with_its_group() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("zkminer-prove-sp1-ks1dtest");
        std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
        let exe = exe.canonicalize().unwrap();
        let name = "macos_procs::tests::ks1d_orphan_child";
        let orphan = |file: &Path, extra: &str| -> (i32, i32) {
            let out = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(format!(
                    "\"$0\" --exact {name} {extra} >/dev/null 2>&1 & echo $!"
                ))
                .arg(&exe)
                .env("KS1D_ORPHAN", file)
                .output()
                .unwrap();
            let pid: i32 = String::from_utf8(out.stdout)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(20);
            while proc_info(pid).map(|p| (p.ppid, p.pgid)) != Some((LAUNCHD, pid)) || !file.exists()
            {
                assert!(Instant::now() < deadline, "the orphan never started");
                std::thread::sleep(Duration::from_millis(10));
            }
            let server = std::fs::read_to_string(file)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            (pid, server)
        };
        // `"$0" --exact <name>`: three arguments, as the reaper is told below.
        let (worker, server) = orphan(&dir.path().join("a"), "");
        let (other_args, other_server) = orphan(&dir.path().join("b"), "--nocapture");
        let mut owned = std::process::Command::new(&exe)
            .args(["--exact", name])
            .env("KS1D_ORPHAN", dir.path().join("c"))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while !dir.path().join("c").exists() {
            assert!(
                Instant::now() < deadline,
                "the owned stand-in never started"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let starts: Vec<(u64, u64)> = [worker, server]
            .iter()
            .map(|&p| proc_info(p).unwrap().start)
            .collect();
        let killed = reap_orphaned_workers_of(&exe, 3, Duration::from_secs(10));
        let mut pids: Vec<i32> = killed.iter().map(|p| p.pid).collect();
        pids.sort();
        let mut expected = vec![worker, server];
        expected.sort();
        let spared = |pid: i32| proc_info(pid).is_some_and(|p| !p.zombie);
        let (a, b, c) = (
            spared(other_args),
            spared(other_server),
            owned.try_wait().unwrap().is_none(),
        );
        // Clean up before asserting.
        // SAFETY: plain signals to this test's own stand-ins.
        unsafe {
            libc::kill(-other_args, libc::SIGKILL);
            libc::kill(-(owned.id() as i32), libc::SIGKILL);
        }
        let _ = owned.kill();
        let _ = owned.wait();
        assert_eq!(pids, expected, "the orphan and its server");
        assert!(time_to_end(worker, starts[0], Duration::from_secs(5)).is_some());
        assert!(time_to_end(server, starts[1], Duration::from_secs(5)).is_some());
        assert!(
            a && b,
            "the orphan started with other arguments was touched"
        );
        assert!(c, "the worker with a live parent was touched");
    }

    const MIB: usize = 1 << 20;

    /// Serialises the tests that measure this process's memory, so one's allocation is not seen by
    /// another's window.
    static MEMORY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Allocate and touch `mib` MiB, hold it a few samples long, and free it.
    fn touch_and_free(mib: usize) {
        let mut v = vec![0u8; mib * MIB];
        for i in (0..v.len()).step_by(4096) {
            v[i] = 1;
        }
        std::thread::sleep(Duration::from_millis(200));
        std::hint::black_box(&v);
    }

    /// The figure is growth over the window's start, the larger of footprint and heap growth, and
    /// unknown (0) without a footprint.
    #[test]
    fn the_execute_figure_is_growth_over_the_start() {
        const G: u64 = 1 << 30;
        // A 7 GiB baseline (the CpuProver) and 1 GiB of growth: 1 GiB, not 8.
        assert_eq!(growth(Some(7 * G), Some(8 * G), 6 * G, 6 * G), G);
        // Reused large-cache memory: the footprint does not move, the heap does.
        assert_eq!(growth(Some(7 * G), Some(7 * G), 3 * G, 5 * G), 2 * G);
        // Nothing grew.
        assert_eq!(growth(Some(7 * G), Some(7 * G), 3 * G, 3 * G), 0);
        // No footprint could be read: unknown.
        assert_eq!(growth(None, Some(8 * G), 0, G), 0);
        assert_eq!(growth(Some(7 * G), None, 0, G), 0);
    }

    /// A sampled window sees memory touched inside it, and not what was already resident when it
    /// started (review r1 of ZS2: the CpuProver's baseline).
    #[test]
    fn the_sampled_figure_sees_an_allocation_but_not_the_baseline() {
        let _lock = MEMORY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // A resident baseline the window must not count.
        let mut baseline = vec![0u8; 2048 * MIB];
        for i in (0..baseline.len()).step_by(4096) {
            baseline[i] = 1;
        }
        let ((), grew) = with_peak_footprint_sampling(|| touch_and_free(512));
        std::hint::black_box(&baseline);
        assert!(grew >= 500 * MIB as u64, "grew {} MiB", grew >> 20);
        assert!(grew < 1536 * MIB as u64, "grew {} MiB", grew >> 20);
    }

    /// Memory a previous window freed into libmalloc's large cache stays in the footprint; when the
    /// next window reuses it, the footprint does not grow but the heap does, so it is still seen.
    #[test]
    fn memory_reused_from_the_large_cache_is_still_counted() {
        let _lock = MEMORY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        touch_and_free(512);
        let ((), grew) = with_peak_footprint_sampling(|| touch_and_free(512));
        assert!(grew >= 500 * MIB as u64, "grew {} MiB", grew >> 20);
    }
}
