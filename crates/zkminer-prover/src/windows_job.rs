//! Ending the workers with the miner on Windows.
//!
//! Workers run in consoles of their own (`worker::isolate_from_console`), so the miner's console
//! events (Ctrl+C, closing the window, a system shutdown) do not kill the proofs a drain is waiting
//! for. That also means closing the window, a crash or `taskkill /F` of the miner no longer ends
//! them: a worker mid-proof would go on holding VRAM until its proof ended, and an SP1 worker's
//! `sp1-gpu-server` with it, which the next start's worker could then connect to. So every worker
//! joins a job that kills everything in it when its last handle closes. The only handle is the
//! miner's, which the system closes however the miner ends. (The SP1 worker puts itself in a job
//! of its own too; jobs nest.)
//!
//! Each worker is also in a job of its own inside that one ([`new_worker_job`]), which keeps it
//! from the desktop: the clipboard, other processes' windows, the global atom table, the display
//! and system settings. Those limits are never put on the miner's job, which the miner is in.
//!
//! The miner's job also ends any process in it, the miner included, on an unhandled exception.
//! The miner's process is locked down (`windows_sandbox::lock_down_this_process`), so Windows Error
//! Reporting cannot open it: a crash left the faulting thread stuck forever and the miner alive
//! (no exit for a service manager to restart, locks held to their deadlines). The miner joins the
//! job first thing ([`join_early`]), and its own crash handler (`windows_crash`) records the crash
//! and exits before this applies; the job is the backstop if a library replaced that handler.
//!
//! A worker that only measures gets a commit limit on its job ([`new_worker_job_limited`]): it
//! runs a requester's guest before any claim, for free, and SP1's executor builds a host buffer of
//! whatever size a guest's `write` names, outside the executor's own memory cap. Linux ends such a
//! worker at its cgroup's ceiling; here the job refuses the allocation, and the worker dies of it.

use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle, RawHandle};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;

const JOB_OBJECT_BASIC_UI_RESTRICTIONS: i32 = 4;
const JOB_OBJECT_ASSOCIATE_COMPLETION_PORT_INFORMATION: i32 = 7;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;
const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0200;
const JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: u32 = 0x0400;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
const JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT: u32 = 9;
const JOB_OBJECT_MSG_JOB_MEMORY_LIMIT: u32 = 10;
const JOB_OBJECT_UILIMIT_HANDLES: u32 = 0x0001;
const JOB_OBJECT_UILIMIT_READCLIPBOARD: u32 = 0x0002;
const JOB_OBJECT_UILIMIT_WRITECLIPBOARD: u32 = 0x0004;
const JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS: u32 = 0x0008;
const JOB_OBJECT_UILIMIT_DISPLAYSETTINGS: u32 = 0x0010;
const JOB_OBJECT_UILIMIT_GLOBALATOMS: u32 = 0x0020;
const JOB_OBJECT_UILIMIT_DESKTOP: u32 = 0x0040;
const JOB_OBJECT_UILIMIT_EXITWINDOWS: u32 = 0x0080;
/// Newer than the eight above (winnt.h of SDK 10.0.26100; not on learn.microsoft.com).
const JOB_OBJECT_UILIMIT_IME: u32 = 0x0100;
const JOB_OBJECT_UILIMIT_INJECTION: u32 = 0x0200;

#[repr(C)]
#[derive(Default)]
struct BasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
#[derive(Default)]
struct ExtendedLimitInformation {
    basic: BasicLimitInformation,
    io_counters: [u64; 6],
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

/// `JOBOBJECT_ASSOCIATE_COMPLETION_PORT`.
#[repr(C)]
struct AssociateCompletionPort {
    completion_key: *mut c_void,
    completion_port: *mut c_void,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> *mut c_void;
    fn SetInformationJobObject(
        job: *mut c_void,
        class: i32,
        info: *const c_void,
        length: u32,
    ) -> i32;
    fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
    fn IsProcessInJob(process: *mut c_void, job: *mut c_void, result: *mut i32) -> i32;
    fn QueryInformationJobObject(
        job: *mut c_void,
        class: i32,
        info: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
    fn GetCurrentProcess() -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn CreateIoCompletionPort(
        file: *mut c_void,
        existing: *mut c_void,
        key: usize,
        threads: u32,
    ) -> *mut c_void;
    fn GetQueuedCompletionStatus(
        port: *mut c_void,
        bytes: *mut u32,
        key: *mut usize,
        overlapped: *mut *mut c_void,
        milliseconds: u32,
    ) -> i32;
}

/// The commit limit on a worker's job ([`new_worker_job_limited`]), and what tells the miner the
/// limit refused memory: the job's completion port, to which Windows sends
/// `JOB_OBJECT_MSG_JOB_MEMORY_LIMIT` when a process in the job asks for memory past it. The request
/// fails; the process is not ended for it, but a Rust worker aborts on a failed allocation.
///
/// Counts what the job's processes commit privately, which under WDDM includes the VRAM they
/// allocate: never put on a worker that proves on a GPU. Not what pagefile-backed sections take,
/// which the job does not see.
pub(crate) struct JobMemoryLimit {
    /// The limit now: as the job was made, or as [`JobMemoryLimit::raise`] last set it.
    bytes: AtomicU64,
    /// `None` when the port could not be made or tied to the job: the limit holds all the same,
    /// and only the miner's knowing of a hit is lost.
    port: Option<OwnedHandle>,
    hit: AtomicBool,
}

impl JobMemoryLimit {
    /// The limit, in bytes.
    pub(crate) fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Acquire)
    }

    /// Raises the limit on `job`, the job this limit was set on, by `by` bytes: for one request
    /// that was reserved that much more (SP1's deep check), sent to a worker that answers it and
    /// is ended. Every other limit of the job is kept, as read back from it. An error when Windows
    /// refuses: the limit is then as it was.
    pub(crate) fn raise(&self, job: &OwnedHandle, by: u64) -> std::io::Result<u64> {
        let new = self.bytes().saturating_add(by);
        let bytes = usize::try_from(new).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "a job memory limit too large for this system",
            )
        })?;
        let mut info = ExtendedLimitInformation::default();
        // SAFETY: a valid job handle; `info` is this call's own and outlives both calls.
        unsafe {
            if QueryInformationJobObject(
                job.as_raw_handle(),
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                (&mut info as *mut ExtendedLimitInformation).cast(),
                std::mem::size_of::<ExtendedLimitInformation>() as u32,
                std::ptr::null_mut(),
            ) == 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if info.basic.limit_flags & JOB_OBJECT_LIMIT_JOB_MEMORY == 0 {
                return Err(std::io::Error::other(
                    "the job has no commit limit to raise",
                ));
            }
            info.job_memory_limit = bytes;
            if SetInformationJobObject(
                job.as_raw_handle(),
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                (&info as *const ExtendedLimitInformation).cast(),
                std::mem::size_of::<ExtendedLimitInformation>() as u32,
            ) == 0
            {
                return Err(std::io::Error::last_os_error());
            }
        }
        self.bytes.store(new, Ordering::Release);
        Ok(new)
    }

    /// Whether a process of the job has asked for memory past the limit, by the messages Windows
    /// has posted to the job's port so far, read without waiting. Windows does not promise every
    /// message (only notification limits are), so `false` does not prove the limit was not hit.
    pub(crate) fn was_hit(&self) -> bool {
        let Some(port) = &self.port else {
            return self.hit.load(Ordering::Acquire);
        };
        loop {
            let (mut message, mut key, mut overlapped) = (0u32, 0usize, std::ptr::null_mut());
            // SAFETY: a valid port handle; the out-parameters are this call's own.
            let got = unsafe {
                GetQueuedCompletionStatus(
                    port.as_raw_handle(),
                    &mut message,
                    &mut key,
                    &mut overlapped,
                    0,
                )
            };
            // Nothing queued (a timeout of 0), or the port failed: done either way.
            if got == 0 {
                break;
            }
            if is_memory_limit_message(message) {
                self.hit.store(true, Ordering::Release);
            }
        }
        self.hit.load(Ordering::Acquire)
    }
}

/// Whether a job's completion-port message says a process asked for memory past a limit.
fn is_memory_limit_message(message: u32) -> bool {
    matches!(
        message,
        JOB_OBJECT_MSG_JOB_MEMORY_LIMIT | JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT
    )
}

/// A completion port tied to `job`, for its limit messages; `None` if either step failed.
fn limit_port(job: &OwnedHandle) -> Option<OwnedHandle> {
    const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;
    // SAFETY: plain kernel32 calls; the port is owned as soon as it exists, and `info` outlives
    // the call that reads it.
    unsafe {
        let port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, std::ptr::null_mut(), 0, 1);
        if port.is_null() {
            return None;
        }
        let port = OwnedHandle::from_raw_handle(port);
        let info = AssociateCompletionPort {
            completion_key: std::ptr::null_mut(),
            completion_port: port.as_raw_handle(),
        };
        (SetInformationJobObject(
            job.as_raw_handle(),
            JOB_OBJECT_ASSOCIATE_COMPLETION_PORT_INFORMATION,
            (&info as *const AssociateCompletionPort).cast(),
            std::mem::size_of::<AssociateCompletionPort>() as u32,
        ) != 0)
            .then_some(port)
    }
}

/// The job's handle (as an address), made once; `Err` if it could not be made.
static JOB: OnceLock<Result<usize, String>> = OnceLock::new();

/// The job the miner was started in, as found just before it joined its own ([`job`]): `None` for
/// none; else that job's user-interface limits (0 for none, or where they could not be read).
static STARTER_JOB: OnceLock<Option<u32>> = OnceLock::new();

/// [`STARTER_JOB`], once the miner has joined its own job (`None` before, too).
pub(crate) fn starter_job_ui_limits() -> Option<u32> {
    STARTER_JOB.get().copied().flatten()
}

/// Whether this process is in a job now, and that (immediate) job's user-interface limits.
fn current_job_ui_limits() -> Option<u32> {
    let mut in_job = 0i32;
    // SAFETY: plain kernel32 calls on this process's pseudo-handle and a NULL job (the process's
    // own immediate job), into locals of the size given.
    unsafe {
        if IsProcessInJob(GetCurrentProcess(), std::ptr::null_mut(), &mut in_job) == 0
            || in_job == 0
        {
            return None;
        }
        let mut ui = 0u32;
        let read = QueryInformationJobObject(
            std::ptr::null_mut(),
            JOB_OBJECT_BASIC_UI_RESTRICTIONS,
            (&mut ui as *mut u32).cast(),
            4,
            std::ptr::null_mut(),
        );
        Some(if read == 0 { 0 } else { ui })
    }
}

fn job() -> Result<*mut c_void, String> {
    JOB.get_or_init(|| {
        // SAFETY: plain kernel32 calls on a job this function owns; `info` outlives the call.
        unsafe {
            let job = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
            if job.is_null() {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let mut info = ExtendedLimitInformation::default();
            info.basic.limit_flags =
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
            if SetInformationJobObject(
                job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                (&info as *const ExtendedLimitInformation).cast(),
                std::mem::size_of::<ExtendedLimitInformation>() as u32,
            ) == 0
            {
                let e = std::io::Error::last_os_error().to_string();
                CloseHandle(job);
                return Err(e);
            }
            // The miner joins it itself, before it starts any worker: a child then belongs to it
            // from its creation. (Assigning each worker after it started raced the SP1 worker,
            // which puts itself in a job of its own early; a process already in a job can join
            // another only if that one is empty or in its tree, so the miner's assignment failed.
            // Jobs nest, so the SP1 worker's job now sits inside this one.)
            let _ = STARTER_JOB.set(current_job_ui_limits());
            if AssignProcessToJobObject(job, GetCurrentProcess()) == 0 {
                let e = std::io::Error::last_os_error().to_string();
                CloseHandle(job);
                return Err(e);
            }
            // Deliberately never closed: the system closes it when the miner ends, and that is
            // what ends the workers.
            Ok(job as usize)
        }
    })
    .clone()
    .map(|h| h as *mut c_void)
}

/// Join this process to the job before a worker is started (see the module docs). Idempotent.
pub(crate) fn join() {
    if let Err(e) = job() {
        tracing::warn!(
            "workers will not end with the miner ({e}): if the miner is killed or its window \
             closed, end them by hand before the next start"
        );
    }
}

/// [`join`] for the miner's `main`, before anything else runs: from then on an unhandled exception
/// ends the process (see the module docs). What went wrong, if it could not join.
pub(crate) fn join_early() -> Result<(), String> {
    job().map(|_| ())
}

/// Make the process `process` (pid `pid`) end when this process ends. Never fails the spawn: without
/// it a worker outlives an abruptly ended miner, as it did before. (A child started after [`join`]
/// is in the job already; assigning it again is harmless.)
pub(crate) fn end_with_this_process(process: RawHandle, pid: u32) {
    let result = job().and_then(|job| {
        // SAFETY: a valid job handle and the live child's process handle.
        let ok = unsafe { AssignProcessToJobObject(job, process) };
        if ok == 0 {
            Err(std::io::Error::last_os_error().to_string())
        } else {
            Ok(())
        }
    });
    if let Err(e) = result {
        tracing::warn!(
            "worker pid {} will not end with the miner ({e}): if the miner is killed or its window \
             closed, end the worker by hand before the next start",
            pid
        );
    }
}

/// A job for one worker, which the worker is created in (`windows_sandbox::spawn`). It nests in
/// the miner's job, so the worker still ends with the miner. It ends everything in it when its
/// handle closes (the worker's handle holds it), refuses a process in it that asks to break away (a
/// process a worker starts as another process's child, naming that one as its parent, is in that
/// one's jobs instead: SECURITY.md), ends a process on an unhandled exception rather than waiting
/// on an error dialog, and keeps its processes from the desktop: other processes' windows and
/// hooking their threads (it does not keep another process's hook out of its threads:
/// `windows_sandbox::WORKER_MITIGATIONS`), the clipboard, the global atom table, other desktops,
/// display and system settings, and logging off or shutting down. A prover needs none of it (the
/// GPU runtimes do not go through the desktop for compute).
///
/// No limit on processes (the SP1 worker starts `sp1-gpu-server`, the risc0 one its Groth16 helper
/// and `nvidia-smi`) nor on memory: Windows charges a process's VRAM to its commit, so a commit
/// limit would fail GPU allocations.
#[cfg(test)]
pub(crate) fn new_worker_job() -> std::io::Result<OwnedHandle> {
    new_worker_job_limited(true, None).map(|(job, _)| job)
}

/// [`new_worker_job`], without its user-interface limits when `ui` is false (every other limit
/// kept: for a Windows that nests no job with such limits under another, `windows_sandbox::spawn`),
/// and with the commit its processes may hold together limited to `memory_limit` bytes when that is
/// given (`JOB_OBJECT_LIMIT_JOB_MEMORY`), for a worker that never touches a GPU (see
/// [`JobMemoryLimit`]). An error when the limit cannot be set: such a worker is not started without
/// it.
pub(crate) fn new_worker_job_limited(
    ui: bool,
    memory_limit: Option<u64>,
) -> std::io::Result<(OwnedHandle, Option<JobMemoryLimit>)> {
    #[repr(C)]
    struct UiRestrictions {
        class: u32,
    }
    let limit = match memory_limit {
        Some(bytes) => Some(usize::try_from(bytes).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "a job memory limit too large for this system",
            )
        })?),
        None => None,
    };
    // SAFETY: plain kernel32 calls; the handle is owned at once, and every `info` outlives its
    // call.
    unsafe {
        let job = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
        if job.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let job = OwnedHandle::from_raw_handle(job);
        let mut info = ExtendedLimitInformation::default();
        info.basic.limit_flags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        if let Some(bytes) = limit {
            info.basic.limit_flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            info.job_memory_limit = bytes;
        }
        if SetInformationJobObject(
            job.as_raw_handle(),
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            (&info as *const ExtendedLimitInformation).cast(),
            std::mem::size_of::<ExtendedLimitInformation>() as u32,
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let classic = JOB_OBJECT_UILIMIT_HANDLES
            | JOB_OBJECT_UILIMIT_READCLIPBOARD
            | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
            | JOB_OBJECT_UILIMIT_GLOBALATOMS
            | JOB_OBJECT_UILIMIT_DESKTOP
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
            | JOB_OBJECT_UILIMIT_EXITWINDOWS
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS;
        // And the input-method and injected-input limits of newer builds, where Windows takes
        // them: a build that does not know them refuses the whole set, and gets the eight.
        let set = |class: u32| {
            let ui = UiRestrictions { class };
            SetInformationJobObject(
                job.as_raw_handle(),
                JOB_OBJECT_BASIC_UI_RESTRICTIONS,
                (&ui as *const UiRestrictions).cast(),
                std::mem::size_of::<UiRestrictions>() as u32,
            ) != 0
        };
        if ui
            && !set(classic | JOB_OBJECT_UILIMIT_IME | JOB_OBJECT_UILIMIT_INJECTION)
            && !set(classic)
        {
            return Err(std::io::Error::last_os_error());
        }
        let watch = memory_limit.map(|bytes| JobMemoryLimit {
            bytes: AtomicU64::new(bytes),
            port: limit_port(&job),
            hit: AtomicBool::new(false),
        });
        Ok((job, watch))
    }
}

/// The share of the machine's CPU the workers may take together, in the 1/10,000 a job's CPU rate
/// counts the whole machine's cycles in: all but one of its `logical_cpus`, so the miner (its chain
/// watch, its fulfils and releases, its watchdogs) always keeps at least one; never less than half.
pub(crate) fn workers_cpu_rate(logical_cpus: u32) -> u32 {
    let n = logical_cpus.max(1);
    (10_000 * (n - 1) / n).max(5_000)
}

/// The job every worker's own job is made in (`windows_sandbox::spawn`), inside the miner's. A
/// process at Low integrity may raise its own priority class and threads (to 15 with no privilege),
/// and the miner's threads, at Normal, then run only when Windows' anti-starvation boost lets them:
/// held locks could run to their deadlines with nothing paged. So in this job every process keeps
/// the Normal priority class, and all of them together get at most [`workers_cpu_rate`] of the
/// machine, a hard cap that binds whatever priority they give their threads (measured: a
/// priority-15 thread capped at half a CPU left a Normal one on its CPU 81%). It does not bind a
/// thread the multimedia scheduler (MMCSS) runs at 26 (measured), which that scheduler itself
/// holds to about four fifths of a CPU. Where Windows refuses a CPU cap (Dynamic Fair Share
/// Scheduling, on by default on a Remote Desktop session host: error 50, documented) the job is
/// kept without it, and that is paged once ([`cpu_cap_unavailable`]): workers start as before the
/// cap. Made once it succeeds (a failure is tried again at the next worker, its Windows error kept);
/// ends everything in it with the miner.
pub(crate) fn workers_job() -> std::io::Result<RawHandle> {
    const ALL_PROCESSOR_GROUPS: u16 = 0xFFFF;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetActiveProcessorCount(group: u16) -> u32;
    }
    static WORKERS: std::sync::Mutex<Option<usize>> = std::sync::Mutex::new(None);
    let mut made = WORKERS.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(job) = *made {
        return Ok(job as RawHandle);
    }
    // SAFETY: a plain kernel32 call.
    let cpus = unsafe { GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) };
    let (job, cap) = capped_job(workers_cpu_rate(cpus))?;
    if let Err(e) = cap {
        cpu_cap_unavailable(&e);
    }
    // What a worker starts is closed to the other workers as it joins.
    crate::windows_sandbox::watch_worker_children(job.as_raw_handle())?;
    // Kept for the life of the process: the system closes it when the miner ends, which ends
    // every worker still in it.
    let job = job.into_raw_handle() as usize;
    *made = Some(job);
    Ok(job as RawHandle)
}

/// The workers' CPU cap was refused (`why`): paged once a run. The workers still keep the Normal
/// priority class, but a guest that escaped can take the CPU from the miner by raising its threads'
/// priority (SECURITY.md).
pub(crate) fn cpu_cap_unavailable(why: &std::io::Error) {
    static PAGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if PAGED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    tracing::error!(
        "PAGE: CPU-CAP-UNAVAILABLE — Windows would not cap the prover workers' CPU ({why}; \
         error 50 where Dynamic Fair Share Scheduling is on, as on a Remote Desktop session host): \
         they run without the cap that leaves the miner a CPU of its own, so a requester's guest \
         that breaks out of one can raise its threads above the miner's and starve it, held locks \
         included. The workers keep the Normal priority class. Where you can, turn Dynamic Fair \
         Share Scheduling off (EnableCpuQuota under \
         HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Quota System) or mine on a \
         host that is not a session host"
    );
}

#[cfg(test)]
thread_local! {
    /// Tests: the CPU-rate call fails on this thread with this Windows error, as under DFSS (50).
    pub(crate) static REFUSE_CPU_RATE: std::cell::Cell<Option<i32>> =
        const { std::cell::Cell::new(None) };
}

/// A job (see [`workers_job`]) whose processes keep the Normal priority class and get together at
/// most `rate` 1/10,000 of the machine's CPU, whatever their threads' priorities, and that ends
/// them when its last handle closes. The cap is best-effort: the job, and `Err` with Windows' error
/// where the cap was refused (the job then has its other limits).
pub(crate) fn capped_job(rate: u32) -> std::io::Result<(OwnedHandle, std::io::Result<()>)> {
    const JOB_OBJECT_LIMIT_PRIORITY_CLASS: u32 = 0x0000_0020;
    const NORMAL_PRIORITY_CLASS: u32 = 0x0000_0020;
    const JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION: i32 = 15;
    const JOB_OBJECT_CPU_RATE_CONTROL_ENABLE: u32 = 0x1;
    const JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP: u32 = 0x4;
    #[repr(C)]
    struct CpuRateControl {
        control_flags: u32,
        cpu_rate: u32,
    }
    // SAFETY: plain kernel32 calls; the handle is owned at once, and every `info` outlives its
    // call.
    unsafe {
        let job = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
        if job.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let job = OwnedHandle::from_raw_handle(job);
        let mut info = ExtendedLimitInformation::default();
        info.basic.limit_flags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_PRIORITY_CLASS;
        info.basic.priority_class = NORMAL_PRIORITY_CLASS;
        let cap = CpuRateControl {
            control_flags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE
                | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
            cpu_rate: rate,
        };
        if SetInformationJobObject(
            job.as_raw_handle(),
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            (&info as *const ExtendedLimitInformation).cast(),
            std::mem::size_of::<ExtendedLimitInformation>() as u32,
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        #[cfg(test)]
        if let Some(code) = REFUSE_CPU_RATE.with(|r| r.get()) {
            return Ok((job, Err(std::io::Error::from_raw_os_error(code))));
        }
        let capped = SetInformationJobObject(
            job.as_raw_handle(),
            JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION,
            (&cap as *const CpuRateControl).cast(),
            std::mem::size_of::<CpuRateControl>() as u32,
        ) != 0;
        let cap = if capped {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        };
        Ok((job, cap))
    }
}

/// What the processes of `job` (its nested jobs' included) have committed privately, in bytes, by
/// the job's own accounting (`JobObjectMemoryUsageInformation`): `(now, the most so far)`. Counts
/// every process in the job, one that refuses to be opened included, and under WDDM the VRAM they
/// allocated; not what pagefile-backed sections take. `None` if the job cannot be asked.
pub(crate) fn job_private_commit(job: &OwnedHandle) -> Option<(u64, u64)> {
    const JOB_OBJECT_MEMORY_USAGE_INFORMATION: i32 = 28;
    /// `JOBOBJECT_MEMORY_USAGE_INFORMATION`.
    #[repr(C)]
    #[derive(Default)]
    struct MemoryUsage {
        job_memory: u64,
        peak_job_memory_used: u64,
    }
    let mut usage = MemoryUsage::default();
    // SAFETY: a valid job handle; `usage` is this call's own and sized by `length`.
    let ok = unsafe {
        QueryInformationJobObject(
            job.as_raw_handle(),
            JOB_OBJECT_MEMORY_USAGE_INFORMATION,
            (&mut usage as *mut MemoryUsage).cast(),
            std::mem::size_of::<MemoryUsage>() as u32,
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some((usage.job_memory, usage.peak_job_memory_used))
}

/// Put `process` in `job` (a [`new_worker_job`]). For tests: a worker is created in its job
/// (`windows_sandbox::spawn`), never put in one afterwards.
#[cfg(test)]
pub(crate) fn assign(job: &OwnedHandle, process: RawHandle) -> std::io::Result<()> {
    // SAFETY: a valid job handle and a live process handle.
    if unsafe { AssignProcessToJobObject(job.as_raw_handle(), process) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// The workers together get all of the machine but one logical CPU, and never less than half
    /// of it (a one- or two-CPU machine).
    #[test]
    fn the_workers_cap_leaves_the_miner_one_cpu() {
        use super::workers_cpu_rate;
        assert_eq!(workers_cpu_rate(0), 5_000);
        assert_eq!(workers_cpu_rate(1), 5_000);
        assert_eq!(workers_cpu_rate(2), 5_000);
        assert_eq!(workers_cpu_rate(4), 7_500);
        assert_eq!(workers_cpu_rate(16), 9_375);
        assert_eq!(workers_cpu_rate(32), 9_687);
    }

    /// A CPU cap Windows refuses (error 50, as under Dynamic Fair Share Scheduling) leaves the job
    /// with its other limits, the error kept with its code: a worker is still created in it.
    #[test]
    fn a_refused_cpu_cap_keeps_the_job() {
        use std::os::windows::io::AsRawHandle;
        super::REFUSE_CPU_RATE.with(|r| r.set(Some(50)));
        let made = super::capped_job(5_000);
        super::REFUSE_CPU_RATE.with(|r| r.set(None));
        let (job, cap) = made.unwrap();
        assert_eq!(cap.unwrap_err().raw_os_error(), Some(50));
        let child = std::process::Command::new(
            std::path::Path::new(&std::env::var_os("SystemRoot").unwrap())
                .join("System32")
                .join("cmd.exe"),
        )
        .args(["/c", "set /p X="])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
        // A process can still join it (as a worker is created in it).
        let joined = super::assign(&job, child.as_raw_handle());
        let mut child = child;
        drop(child.stdin.take());
        let _ = child.wait();
        joined.unwrap();
    }

    /// A worker's job sets every user-interface limit this build of Windows knows, the input-method
    /// and injected-input ones included where it takes them (it does here), and the eight
    /// documented ones always.
    #[test]
    fn a_worker_job_sets_every_ui_limit_windows_takes() {
        use std::os::windows::io::AsRawHandle;
        #[link(name = "kernel32")]
        extern "system" {
            fn QueryInformationJobObject(
                job: *mut std::ffi::c_void,
                class: i32,
                info: *mut std::ffi::c_void,
                length: u32,
                returned: *mut u32,
            ) -> i32;
        }
        let job = super::new_worker_job().unwrap();
        let mut class = 0u32;
        // SAFETY: a valid job handle and a buffer of the size given.
        let read = unsafe {
            QueryInformationJobObject(
                job.as_raw_handle(),
                super::JOB_OBJECT_BASIC_UI_RESTRICTIONS,
                (&mut class as *mut u32).cast(),
                4,
                std::ptr::null_mut(),
            )
        };
        assert!(read != 0, "{}", std::io::Error::last_os_error());
        // All ten (build 26300 takes them), or the eight on a build that knows no more.
        assert!(class == 0x3FF || class == 0xFF, "{class:#x}");
    }

    /// A child joined to the job is ended when the process that joined it ends, however it ends.
    /// Run in a child test process, so this one's job is left alone.
    #[test]
    fn a_worker_ends_with_the_miner() {
        use std::process::Command;
        if std::env::var_os("ZKMINER_MINER_JOB_TEST_PARENT").is_some() {
            super::join();
            let mut cmd = Command::new("powershell");
            cmd.args(["-NoProfile", "-Command", "Start-Sleep -Seconds 60"])
                // Not our stdout: `.output()` below would wait for it to close, and the test would
                // pass by outwaiting the sleep even with the job broken.
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            // As a worker is started: in a console of its own.
            crate::worker::isolate_from_console(&mut cmd);
            let child = cmd.spawn().unwrap();
            {
                use std::os::windows::io::AsRawHandle;
                super::end_with_this_process(child.as_raw_handle(), child.id());
            }
            println!("CHILD_PID={}", child.id());
            // Ends abruptly, as a killed miner would.
            std::process::exit(0);
        }
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "windows_job::tests::a_worker_ends_with_the_miner",
                "--nocapture",
            ])
            .env("ZKMINER_MINER_JOB_TEST_PARENT", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let pid: u32 = stdout
            .lines()
            .find_map(|l| l.strip_prefix("CHILD_PID="))
            .unwrap_or_else(|| panic!("no child pid in:\n{stdout}"))
            .trim()
            .parse()
            .unwrap();
        // Give the system a moment to end it, then look for it.
        let gone = (0..50).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(100));
            let list = Command::new("tasklist")
                .args(["/FI", &format!("PID eq {pid}"), "/NH"])
                .output()
                .unwrap();
            !String::from_utf8_lossy(&list.stdout).contains(&pid.to_string())
        });
        if !gone {
            let _ = Command::new("taskkill")
                .args(["/F", "/PID", &pid.to_string()])
                .output();
        }
        assert!(gone, "the worker outlived the process that started it");
    }

    /// A deep check's worker: its job's commit limit is raised by what the request was reserved,
    /// and every other limit of the job stays; a job without a limit has none to raise.
    #[test]
    fn a_jobs_commit_limit_is_raised_and_its_other_limits_kept() {
        use std::os::windows::io::AsRawHandle;
        const GIB: u64 = 1024 * 1024 * 1024;
        let (job, limit) = super::new_worker_job_limited(true, Some(4 * GIB)).unwrap();
        let limit = limit.unwrap();
        assert_eq!(limit.raise(&job, 2 * GIB).unwrap(), 6 * GIB);
        assert_eq!(limit.bytes(), 6 * GIB);
        let mut info = super::ExtendedLimitInformation::default();
        // SAFETY: a valid job handle; `info` outlives the call.
        let ok = unsafe {
            super::QueryInformationJobObject(
                job.as_raw_handle(),
                super::JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                (&mut info as *mut super::ExtendedLimitInformation).cast(),
                std::mem::size_of::<super::ExtendedLimitInformation>() as u32,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0);
        assert_eq!(info.job_memory_limit as u64, 6 * GIB);
        for flag in [
            super::JOB_OBJECT_LIMIT_JOB_MEMORY,
            super::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            super::JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
        ] {
            assert_ne!(info.basic.limit_flags & flag, 0, "{flag:#x}");
        }
        // A job made without a limit: nothing to raise.
        let (bare, none) = super::new_worker_job_limited(true, None).unwrap();
        assert!(none.is_none());
        let fake = super::JobMemoryLimit {
            bytes: std::sync::atomic::AtomicU64::new(GIB),
            port: None,
            hit: std::sync::atomic::AtomicBool::new(false),
        };
        assert!(fake.raise(&bare, GIB).is_err());
        assert_eq!(fake.bytes(), GIB);
    }
}
