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
//!   Mac has no subreapers: an orphan's parent is launchd, pid 1.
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
//! macOS only, `std` and `libc` only.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Once;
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

/// The file name of `pid`'s executable (`proc_pidpath`), or `None` (gone, a zombie, not ours).
pub(crate) fn exe_name(pid: i32) -> Option<String> {
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: the buffer holds `buf.len()` bytes.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    let path = PathBuf::from(String::from_utf8(buf).ok()?);
    Some(path.file_name()?.to_str()?.to_string())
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
    use std::sync::atomic::AtomicBool;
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

// ---- The orphan reaper ----

/// Whether `p`, running the executable `name`, is a server whose worker is gone: an `name_prefix`
/// build, of this user (`uid`), reparented to launchd, and not already a zombie.
///
/// A server a live worker owns (this one, a sibling slot's, another miner's) has that worker as its
/// parent, so it is never touched. A Mac has no subreaper: every orphan goes to launchd.
pub(crate) fn is_orphaned_server(name: &str, p: &Proc, uid: u32, name_prefix: &str) -> bool {
    name.starts_with(name_prefix) && p.uid == uid && p.ppid == LAUNCHD && !p.zombie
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

/// Kill every orphaned server whose executable name starts with `name_prefix`
/// ([`is_orphaned_server`]) and everything it started (its Groth16 helper), then at once remove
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
/// Not while a live worker's server runs (one whose parent is alive): with no environment to read,
/// nothing tells whose the socket at that path is, and it may be that server's (seen on this dev
/// Mac: a benchmark's server under another parent listened on `/tmp/sp1-cuda-0.sock`). Removing it
/// would cut that server off from every later connection. Then the orphan's socket stays, which
/// costs at most one refused connect once the orphan has exited.
pub(crate) fn reap_orphaned_servers(
    name_prefix: &str,
    own_socket: Option<PathBuf>,
    wait: Duration,
) -> Reaped {
    // SAFETY: no preconditions.
    let uid = unsafe { libc::geteuid() };
    let procs: Vec<Proc> = all_pids().into_iter().filter_map(proc_info).collect();
    let table: Vec<(i32, i32)> = procs.iter().map(|p| (p.pid, p.ppid)).collect();
    let mut reaped = Reaped::default();
    // Servers (and helpers) of this user that are not orphans: their workers are alive.
    let mut others: Vec<i32> = Vec::new();
    for p in &procs {
        let Some(name) = exe_name(p.pid) else {
            continue;
        };
        if !is_orphaned_server(&name, p, uid, name_prefix) {
            if name.starts_with(name_prefix) && p.uid == uid && !p.zombie {
                others.push(p.pid);
            }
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
/// (started under launchd) is never treated as orphaned. The ceiling wins when both apply.
pub(crate) fn guard_verdict(
    now: Option<u64>,
    limit: Option<u64>,
    parent: i32,
    ppid: i32,
    watch_parent: bool,
) -> Option<Verdict> {
    if let (Some(now), Some(limit)) = (now, limit) {
        if now > limit {
            return Some(Verdict::OverCeiling { now, limit });
        }
    }
    (watch_parent && parent > 1 && ppid != parent).then_some(Verdict::Orphaned { parent })
}

/// Start the guard thread once: exits [`FOOTPRINT_EXIT_CODE`] when the group passes the ceiling,
/// and (when `watch_parent`) 1 when the dispatcher that spawned this worker is gone; either way
/// after ending the server and its helper ([`kill_worker_children`]).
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
            .spawn(move || loop {
                // Read only under a ceiling: outside a group it walks the whole process table.
                let now = limit.and_then(|_| worker_footprint());
                // SAFETY: getppid has no preconditions.
                let ppid = unsafe { libc::getppid() };
                if let Some(v) = guard_verdict(now, limit, parent, ppid, watch_parent) {
                    match v {
                        Verdict::OverCeiling { now, limit } => tracing::error!(
                            "worker group footprint {} MiB (worker, sp1-gpu-server-metal and its \
                             helper) passed the {} MiB ceiling ({WORKER_MAX_FOOTPRINT_ENV}); \
                             ending the server and exiting so the proof fails here instead of \
                             pushing the Mac into swap",
                            now >> 20,
                            limit >> 20
                        ),
                        Verdict::Orphaned { parent } => tracing::error!(
                            "the dispatcher (PID {parent}) is gone; ending the server and exiting \
                             instead of proving for nobody"
                        ),
                    }
                    let n = kill_worker_children();
                    tracing::error!("signalled {n} server process(es)");
                    std::process::exit(v.exit_code());
                }
                std::thread::sleep(POLL);
            });
        if let Err(e) = spawned {
            tracing::warn!("could not start the footprint guard: {e}");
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

    #[test]
    fn over_the_ceiling_exits_137_and_the_ceiling_wins() {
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
        assert_eq!(both.exit_code(), 137);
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
    fn only_a_launchd_child_of_this_user_is_an_orphan() {
        let p = "sp1-gpu-server";
        assert!(is_orphaned_server(
            "sp1-gpu-server-metal",
            &proc(9, 1, 501, false),
            501,
            p
        ));
        // Owned by a live worker.
        assert!(!is_orphaned_server(
            "sp1-gpu-server-metal",
            &proc(9, 4242, 501, false),
            501,
            p
        ));
        // Another user's: not ours to judge (and kill would be refused).
        assert!(!is_orphaned_server(
            "sp1-gpu-server-metal",
            &proc(9, 1, 502, false),
            501,
            p
        ));
        // Already exited.
        assert!(!is_orphaned_server(
            "sp1-gpu-server-metal",
            &proc(9, 1, 501, true),
            501,
            p
        ));
        // Not a server.
        assert!(!is_orphaned_server(
            "zkminer-prove-sp1",
            &proc(9, 1, 501, false),
            501,
            p
        ));
        assert!(!is_orphaned_server(
            "my-sp1-gpu-server",
            &proc(9, 1, 501, false),
            501,
            p
        ));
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
        let reaped = reap_orphaned_servers(&prefix, Some(socket.clone()), Duration::from_secs(10));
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
        // A second orphan, with no live server left: its card's socket goes with it.
        let (orphan2, start2) = start_orphan(&exe, &dir.path().join("helper2.pid"));
        let reaped = reap_orphaned_servers(&prefix, Some(socket.clone()), Duration::from_secs(10));
        assert!(reaped.killed.iter().any(|p| p.pid == orphan2));
        assert_eq!(reaped.sockets, vec![socket.clone()]);
        assert!(!socket.exists());
        assert_ends(orphan2, start2, "the second orphan");
        // Nothing of either left: another pass kills nothing and removes no socket.
        std::fs::write(&socket, b"").unwrap();
        let again = reap_orphaned_servers(&prefix, Some(socket.clone()), Duration::ZERO);
        assert!(again.killed.is_empty() && again.sockets.is_empty());
        assert!(socket.exists());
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
