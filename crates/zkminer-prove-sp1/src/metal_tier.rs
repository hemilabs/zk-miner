//! The SP1 worker's start-time choice of the Metal server's settings (SP1 Metal port, item ZS3).
//!
//! Before the SDK starts `sp1-gpu-server-metal` (`build_prover`, after the orphan reaper has
//! returned, so a dying orphan's memory is not counted as free), the worker reads what the Mac has
//! available now ([`read_host_memory`]), applies the shared rule (`sp1_metal_sizing::choose`: the
//! larger setting that fits live, committed and under the ceiling, else the smaller, else a
//! refusal; below 24 GB always a refusal) and passes the result to the server through the fork's
//! selector, `SP1_METAL_TIER_SETTINGS` (item Z0), which the server inherits from this process and
//! reads once at Setup. It logs the choice and every figure it was made from.
//!
//! At the handshake ([`static_refusal`]) the worker declines a Mac on which even the best case
//! (installed RAM less macOS's wired memory) cannot fit the smaller setting, so that such a Mac is
//! refused cleanly once instead of failing every proof. Before a proving worker builds its CPU
//! prover beside a running server (`Execute`, `ProgramId`), [`cpu_executor_fits`] checks that the
//! 7 GiB it adds still leaves the server's peak room.
//!
//! What the worker reads, and where from:
//! - available memory and wired memory: `host_statistics64(HOST_VM_INFO64)` free + inactive pages,
//!   and wired pages, times `hw.pagesize` (free + inactive is the figure the SP1 fork's V2 reads on
//!   macOS, `gnark-ffi` `macos_host::available`);
//! - the server's working-set budget: the Metal device's `recommendedMaxWorkingSetSize` (through
//!   the Objective-C runtime, no crate), or `SP1_METAL_MAX_WORKING_SET_BYTES` /
//!   `RISC0_METAL_MAX_WORKING_SET_BYTES` capped at it, the server's own rule;
//! - what the RISC Zero workers hold: the `phys_footprint` of every process group led by this user's
//!   `zkminer-prove-risc0` (the dispatcher spawns each worker as a group leader), and their wired
//!   bytes;
//! - this worker's own footprint, and its group's (ZS2's `macos_procs`);
//! - the worker's footprint ceiling (`ZKMINER_WORKER_MAX_FOOTPRINT_BYTES`, ZS2's guard).
//!
//! `ZKMINER_SP1_METAL_AVAILABLE_BYTES` and `ZKMINER_SP1_METAL_HOST_RAM_BYTES` lower the available
//! and RAM figures, to try the choice on one Mac (never raise them). An operator's own
//! `SP1_METAL_TIER_SETTINGS=2^27` or `2^28` forces that setting (logged, with a warning naming why
//! it would not be chosen); `auto` or unset lets the worker choose.
//!
//! macOS only, `std` and `libc` only.

use std::ffi::{c_char, c_int, c_void};
use std::sync::OnceLock;

use crate::sp1_metal_sizing::{self as sizing, HostMemory, Refusal, Setting};

// ---- Mach: available memory ----

extern "C" {
    fn mach_host_self() -> u32;
    fn mach_port_deallocate(task: u32, name: u32) -> c_int;
    /// What `mach_task_self()` (a macro in `<mach/mach_init.h>`) reads.
    static mach_task_self_: u32;
}

/// The words of `vm_statistics64` up to and including `wire_count` (free, active, inactive, wire):
/// the kernel must have written at least these for the figures to be used.
const VM_STATS_MIN_WORDS: u32 = 4;

/// Mach's page counts, in bytes: free + inactive (what macOS can hand out without compressing or
/// swapping: `vm_stat`'s "Pages free" + "Pages speculative" + "Pages inactive"; `free_count`
/// already holds the speculative pages) and wired ("Pages wired down"). `None` if the call fails.
pub(crate) fn mach_vm_bytes() -> Option<VmBytes> {
    let page = sysctl_u64("hw.pagesize").filter(|&p| p > 0)?;
    // SAFETY: plain old data, filled by the call.
    let mut stats: libc::vm_statistics64 = unsafe { std::mem::zeroed() };
    let mut count = libc::HOST_VM_INFO64_COUNT;
    // SAFETY: no preconditions; returns a send right to the host port.
    let host = unsafe { mach_host_self() };
    // SAFETY: `stats` is valid for `count` 32-bit words of writes; `host` is the host port.
    let rc = unsafe {
        libc::host_statistics64(
            host,
            libc::HOST_VM_INFO64,
            (&mut stats as *mut libc::vm_statistics64).cast(),
            &mut count,
        )
    };
    // `mach_host_self` added a user reference to the send right; give it back, so that repeated
    // readings (ZS3d) do not accumulate references.
    // SAFETY: `host` is a send right this task holds; `mach_task_self_` is this task's port.
    unsafe { mach_port_deallocate(mach_task_self_, host) };
    if rc != 0 || count < VM_STATS_MIN_WORDS {
        return None;
    }
    // By value: the struct is packed.
    let (free, inactive, wired) = (stats.free_count, stats.inactive_count, stats.wire_count);
    Some(VmBytes {
        available: (u64::from(free) + u64::from(inactive)).saturating_mul(page),
        wired: u64::from(wired).saturating_mul(page),
    })
}

/// [`mach_vm_bytes`]'s two figures.
#[derive(Debug, Clone, Copy)]
pub(crate) struct VmBytes {
    pub(crate) available: u64,
    pub(crate) wired: u64,
}

/// Mach's free + inactive pages, in bytes ([`mach_vm_bytes`]).
pub(crate) fn mach_available_bytes() -> Option<u64> {
    mach_vm_bytes().map(|v| v.available)
}

fn sysctl_u64(name: &str) -> Option<u64> {
    let cname = std::ffi::CString::new(name).ok()?;
    let mut buf = [0u8; 8];
    let mut len: libc::size_t = buf.len();
    // SAFETY: a NUL-terminated name and an 8-byte out buffer with its length; nothing is set.
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    match (rc, len) {
        (0, 4) => Some(u32::from_ne_bytes(buf[..4].try_into().ok()?) as u64),
        (0, 8) => Some(u64::from_ne_bytes(buf)),
        _ => None,
    }
}

// ---- Metal: recommendedMaxWorkingSetSize ----

#[link(name = "Metal", kind = "framework")]
extern "C" {
    fn MTLCreateSystemDefaultDevice() -> *mut c_void;
}

// `MTLCreateSystemDefaultDevice` finds no device in a process without CoreGraphics on some Macs.
#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {}

#[link(name = "objc")]
extern "C" {
    fn sel_registerName(name: *const c_char) -> *mut c_void;
    fn objc_msgSend();
    fn objc_release(object: *mut c_void);
}

/// The system default Metal device's `recommendedMaxWorkingSetSize`, read once per process (it is a
/// property of the device). `None` when there is no Metal device. Creating the device object opens
/// a connection to the GPU driver but allocates nothing on the GPU; it is released at once.
pub(crate) fn recommended_working_set() -> Option<u64> {
    static VALUE: OnceLock<Option<u64>> = OnceLock::new();
    *VALUE.get_or_init(|| {
        // SAFETY: returns a +1 reference to the default device, or null.
        let device = unsafe { MTLCreateSystemDefaultDevice() };
        if device.is_null() {
            return None;
        }
        // SAFETY: a NUL-terminated selector name; the runtime interns it.
        let selector = unsafe { sel_registerName(c"recommendedMaxWorkingSetSize".as_ptr()) };
        // `objc_msgSend` has no fixed signature: it is called as the method's. The property is
        // `uint64_t recommendedMaxWorkingSetSize` (no arguments), and on arm64 a message send with
        // an integer return is an ordinary call.
        type Getter = unsafe extern "C" fn(*mut c_void, *mut c_void) -> u64;
        // SAFETY: the same function, called with the signature of the method it dispatches to.
        let get = unsafe { std::mem::transmute::<unsafe extern "C" fn(), Getter>(objc_msgSend) };
        // SAFETY: `device` is a live MTLDevice, which responds to this selector.
        let bytes = unsafe { get(device, selector) };
        // SAFETY: balances the +1 reference `MTLCreateSystemDefaultDevice` returned.
        unsafe { objc_release(device) };
        (bytes > 0).then_some(bytes)
    })
}

// ---- zk-miner's workers ----

/// The executable name of the RISC Zero worker (one per GPU slot, each its own process group).
const RISC0_WORKER_NAME: &str = "zkminer-prove-risc0";

/// `(phys_footprint, wired bytes)` of `pid` (`proc_pid_rusage(RUSAGE_INFO_V4)`).
fn pid_footprint_and_wired(pid: i32) -> Option<(u64, u64)> {
    // SAFETY: plain old data; the call fills at most one `rusage_info_v4`.
    let mut ri: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    // SAFETY: `ri` is a writable `rusage_info_v4`, the flavour asked for.
    let rc = unsafe {
        libc::proc_pid_rusage(
            pid,
            libc::RUSAGE_INFO_V4,
            (&mut ri as *mut libc::rusage_info_v4).cast(),
        )
    };
    (rc == 0).then_some((ri.ri_phys_footprint, ri.ri_wired_size))
}

/// What zk-miner's workers hold now, in bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Held {
    /// The summed `phys_footprint` of this user's RISC Zero worker groups.
    pub(crate) risc0: u64,
    /// This worker's own `phys_footprint`.
    pub(crate) worker: u64,
    /// This worker's group less the worker (its server and Groth16 helper).
    pub(crate) own_server: u64,
    /// The wired bytes of all of these: memory that is not macOS's own.
    pub(crate) wired: u64,
}

/// [`Held`] now: every process of each group that a `zkminer-prove-risc0` of this user leads (or
/// the worker and its descendants when it leads none, started from a shell), and this worker's
/// group (`macos_procs::worker_members`).
pub(crate) fn held_now() -> Held {
    use crate::macos_procs as procs;
    // SAFETY: no preconditions.
    let (uid, me) = unsafe { (libc::getuid(), libc::getpid()) };
    let mut held = Held::default();
    let mut groups: Vec<i32> = Vec::new();
    for pid in procs::all_pids() {
        let Some(p) = procs::proc_info(pid) else {
            continue;
        };
        if p.uid != uid
            || p.zombie
            || !procs::exe_name(pid).is_some_and(|n| n.starts_with(RISC0_WORKER_NAME))
        {
            continue;
        }
        let members = if p.pgid == pid {
            if groups.contains(&pid) {
                continue;
            }
            groups.push(pid);
            procs::group_members(pid)
        } else if groups.contains(&p.pgid) {
            continue;
        } else {
            let mut tree = procs::descendants(pid);
            tree.push(pid);
            tree
        };
        for member in members {
            if let Some((footprint, wired)) = pid_footprint_and_wired(member) {
                held.risc0 = held.risc0.saturating_add(footprint);
                held.wired = held.wired.saturating_add(wired);
            }
        }
    }
    for member in procs::worker_members() {
        if let Some((footprint, wired)) = pid_footprint_and_wired(member) {
            if member == me {
                held.worker = footprint;
            } else {
                held.own_server = held.own_server.saturating_add(footprint);
            }
            held.wired = held.wired.saturating_add(wired);
        }
    }
    held
}

/// The summed `phys_footprint` of this user's RISC Zero worker groups now ([`held_now`]).
#[cfg(test)]
pub(crate) fn risc0_held_bytes() -> u64 {
    held_now().risc0
}

// ---- The reading and the choice ----

fn env_bytes(name: &str) -> Option<u64> {
    let text = std::env::var(name).ok()?;
    let parsed = sizing::parse_bytes(&text);
    if parsed.is_none() {
        tracing::warn!("{name}={text:?} is not a byte count; ignored");
    }
    parsed
}

/// `real`, lowered to the simulation variable `name` when that is set (never raised, so that a
/// simulation cannot take a Mac past its real figure, D2 included). `None` when `real` is.
fn lowered(real: Option<u64>, name: &str) -> Option<u64> {
    let real = real?;
    Some(env_bytes(name).map_or(real, |sim| sim.min(real)))
}

fn host_ram() -> Option<u64> {
    lowered(sysctl_u64("hw.memsize"), sizing::HOST_RAM_ENV)
}

fn working_set() -> Option<u64> {
    let [primary, alias] = sizing::MAX_WORKING_SET_ENVS.map(|k| std::env::var(k).ok());
    Some(sizing::working_set_budget(
        recommended_working_set()?,
        primary.as_deref(),
        alias.as_deref(),
    ))
}

/// The Mac's memory now, for `sizing::choose`, with what this worker's own server holds counted as
/// freed by a restart (`own_server_held`: 0 when no server runs). `None` when a figure that cannot
/// be replaced is unknown (no Metal device, or Mach's statistics fail).
pub(crate) fn read_host_memory() -> Option<HostMemory> {
    let host_ram = host_ram()?;
    let available = lowered(mach_available_bytes(), sizing::AVAILABLE_ENV)?;
    let working_set = working_set()?;
    let held = held_now();
    Some(HostMemory {
        host_ram,
        available,
        working_set,
        risc0_held: held.risc0,
        own_server_held: held.own_server,
        worker_held: held.worker,
        ceiling: crate::macos_procs::ceiling(),
    })
}

/// At the handshake: why SP1 can never run on this Mac, if it cannot. D2 by installed RAM first
/// (touching no GPU), then [`sizing::never_fits`] on the Mac's best case: RAM less the wired memory
/// that is macOS's own (the wired total less zk-miner's workers'), the working-set budget and the
/// ceiling. A figure that cannot be read refuses nothing here; the server start then refuses.
pub(crate) fn static_refusal() -> Option<String> {
    let host_ram = host_ram()?;
    if host_ram < sizing::MIN_HOST_RAM_BYTES {
        return Some(Refusal::HostTooSmall { host_ram }.message());
    }
    let wired = mach_vm_bytes()?.wired;
    let system_wired = wired.saturating_sub(held_now().wired);
    let best = HostMemory::best_case(
        host_ram,
        working_set()?,
        crate::macos_procs::ceiling(),
        system_wired,
    );
    let refusal = sizing::never_fits(&best)?;
    let message = refusal.message();
    tracing::error!(
        "SP1 Metal: declining: {message} (RAM {:.2} GiB, wired by macOS {:.2} GiB, working set \
         {:.2} GiB)",
        gib(host_ram),
        gib(system_wired),
        gib(best.working_set)
    );
    Some(message)
}

/// `SP1_METAL_TIER_SETTINGS` as the operator set it, read before this worker first sets it itself.
fn operator_setting() -> &'static Option<String> {
    static VALUE: OnceLock<Option<String>> = OnceLock::new();
    VALUE.get_or_init(|| std::env::var(sizing::TIER_SETTINGS_ENV).ok())
}

/// The placeholder [`prepare_environment`] gives `SP1_METAL_TIER_SETTINGS` when the operator did not
/// set it: the server's own `auto`, as long as both selectors, so that every later
/// [`choose_for_server_start`] overwrites an existing value of the same length.
const PLACEHOLDER: &str = "auto";

/// At startup, before any thread is spawned (`main`, ahead of ZS2's footprint guard): read and keep
/// the operator's `SP1_METAL_TIER_SETTINGS`, and when it is unset or shorter than a selector, set it
/// to [`PLACEHOLDER`]. The variable then exists, holding at least four bytes, for the rest of the
/// worker's life: what `set_var` does later is overwrite one value with another no longer than it
/// (the selectors are four bytes), never add a variable to the environment.
pub(crate) fn prepare_environment() {
    let operator = operator_setting();
    if operator
        .as_deref()
        .is_none_or(|v| v.len() < PLACEHOLDER.len())
    {
        // SAFETY: single-threaded startup: no other thread exists yet (`main` calls this before it
        // starts the footprint guard, the first thread it spawns).
        unsafe { std::env::set_var(sizing::TIER_SETTINGS_ENV, PLACEHOLDER) };
    }
}

fn gib(bytes: u64) -> f64 {
    bytes as f64 / sizing::GIB as f64
}

/// One line with every figure, for the log.
pub(crate) fn describe(m: &HostMemory) -> String {
    let need = |s: Setting| {
        if m.working_set < s.min_working_set() {
            "budget too small".to_string()
        } else {
            format!(
                "{:.2} GiB available, {:.2} GiB of RAM committed",
                gib(m.need(s, 0, 0)),
                gib(m.committed(s, 0))
            )
        }
    };
    format!(
        "RAM {:.2} GiB, available {:.2} GiB (free + inactive), own server {:.2} GiB, usable {:.2} \
         GiB; worker {:.2} GiB, RISC Zero workers {:.2} GiB; working set {:.2} GiB, footprint \
         ceiling {}; 2^28 needs {}, 2^27 needs {} (the measured peaks of server, Groth16 helper and \
         worker, plus the {:.0} GiB reserve)",
        gib(m.host_ram),
        gib(m.available),
        gib(m.own_server_held),
        gib(m.usable()),
        gib(m.worker_held),
        gib(m.risc0_held),
        gib(m.working_set),
        m.ceiling
            .map(|c| format!("{:.2} GiB", gib(c)))
            .unwrap_or_else(|| "none".into()),
        need(Setting::Pow28),
        need(Setting::Pow27),
        gib(sizing::RESERVE_BYTES),
    )
}

/// What [`decide`] says for a server start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Decision {
    /// Start the server with this setting; `forced` when the operator chose it.
    Start { setting: Setting, forced: bool },
    /// Do not start it: the message, and whether the refusal is permanent (a decline).
    Refuse { message: String, permanent: bool },
}

/// The message for a start without a reading.
const NO_READING: &str = "could not read this Mac's available memory or its Metal working set, so \
                          the SP1 Metal server's settings cannot be chosen; retry, or set \
                          SP1_METAL_TIER_SETTINGS=2^27 or 2^28 to start one anyway";

/// The decision for a server start, as a pure function of the operator's value and the reading
/// (`None`: the memory could not be read).
pub(crate) fn decide(operator: Option<&str>, memory: Option<&HostMemory>) -> Decision {
    let forced = match Setting::from_operator(operator) {
        Ok(forced) => forced,
        Err(message) => {
            return Decision::Refuse {
                message,
                permanent: true,
            }
        }
    };
    let Some(m) = memory else {
        // Without a reading the rule cannot be applied: only an operator's explicit setting starts
        // a server; otherwise a transient refusal (the reading may work next time).
        return match forced {
            Some(setting) => Decision::Start {
                setting,
                forced: true,
            },
            None => Decision::Refuse {
                message: NO_READING.to_string(),
                permanent: false,
            },
        };
    };
    match (sizing::choose(m, 0), forced) {
        // D2 and the server's floor hold whatever the operator says.
        (Err(r @ (Refusal::HostTooSmall { .. } | Refusal::WorkingSetTooSmall { .. })), _) => {
            Decision::Refuse {
                message: r.message(),
                permanent: true,
            }
        }
        (_, Some(setting)) => Decision::Start {
            setting,
            forced: true,
        },
        (Ok(setting), None) => Decision::Start {
            setting,
            forced: false,
        },
        (Err(r), None) => Decision::Refuse {
            message: r.message(),
            permanent: r.permanent(),
        },
    }
}

/// Why the operator's `forced` setting is not the one the rule would start, for the warning:
/// `None` when it is.
pub(crate) fn forced_warning(forced: Setting, m: &HostMemory) -> Option<String> {
    let chosen = sizing::choose(m, 0);
    if chosen == Ok(forced) {
        return None;
    }
    let why = match sizing::misfit(m, forced, 0, 0) {
        Some(Refusal::WorkingSetTooSmall { working_set }) => format!(
            "the working-set budget ({:.2} GiB) is below the {:.0} GiB {} is measured from, so it \
             runs unmeasured",
            gib(working_set),
            gib(forced.min_working_set()),
            forced.selector()
        ),
        Some(r) => r.message(),
        // It fits, but the rule would start the larger one.
        None => "it fits, but the larger setting does too".to_string(),
    };
    let rule = match chosen {
        Ok(s) => format!("the rule would start {}", s.selector()),
        Err(_) => "the rule would start none".to_string(),
    };
    Some(format!("{why}; {rule}"))
}

/// The setting of the server this worker started, while it runs ([`server_started`]).
static RUNNING: std::sync::Mutex<Option<Setting>> = std::sync::Mutex::new(None);

/// At a server start (`build_prover`): read the Mac, decide, log it, and on a start set
/// `SP1_METAL_TIER_SETTINGS` for the server the SDK is about to spawn. `Err` is the message to
/// refuse with, already prefixed with `WORKER_DECLINED` when the refusal is permanent.
pub(crate) fn choose_for_server_start() -> Result<Setting, String> {
    let operator = operator_setting().as_deref();
    let memory = read_host_memory();
    match &memory {
        Some(m) => tracing::info!("SP1 Metal memory: {}", describe(m)),
        None => tracing::warn!("SP1 Metal memory: {NO_READING}"),
    }
    match decide(operator, memory.as_ref()) {
        Decision::Start { setting, forced } => {
            if forced {
                match &memory {
                    Some(m) => {
                        if let Some(why) = forced_warning(setting, m) {
                            tracing::warn!(
                                "SP1 Metal: {}={} set by the operator, although {why}",
                                sizing::TIER_SETTINGS_ENV,
                                setting.selector()
                            );
                        }
                    }
                    None => tracing::warn!(
                        "SP1 Metal: {}={} set by the operator, started without a memory reading",
                        sizing::TIER_SETTINGS_ENV,
                        setting.selector()
                    ),
                }
            }
            tracing::info!(
                "SP1 Metal: starting the server with {}={} ({}{})",
                sizing::TIER_SETTINGS_ENV,
                setting.selector(),
                if forced {
                    "forced by the operator"
                } else {
                    "chosen from the memory available now"
                },
                memory
                    .as_ref()
                    .map(|m| format!(
                        "; table figures: server and Groth16 helper {:.2} GiB, worker {:.2} GiB, \
                         {:.2} GiB needed of {:.2} GiB usable",
                        gib(setting.peak_bytes(m.working_set)),
                        gib(m.worker_peak(0)),
                        gib(m.need(setting, 0, 0)),
                        gib(m.usable())
                    ))
                    .unwrap_or_default(),
            );
            // SAFETY: not single-threaded any more (ZS2's footprint guard runs, and Metal's
            // framework threads may, from `recommended_working_set`), so the argument is narrower.
            // Rust's own readers take std's environment lock, which `set_var` holds. The variable
            // was set at startup, before any thread (`prepare_environment`), to a value at least as
            // long as either selector, so this call overwrites an existing value with one no longer
            // than it: macOS's libc (BSD `setenv`) copies such a value in place, without
            // reallocating the environment array or freeing the old string, so a foreign `getenv`
            // racing with it reads a valid pointer. (That libc behaviour is BSD's documented one,
            // not re-verified here against Apple's source.) Nothing in this process but the SDK's
            // server spawn, which follows on this thread, reads this variable.
            unsafe { std::env::set_var(sizing::TIER_SETTINGS_ENV, setting.selector()) };
            Ok(setting)
        }
        Decision::Refuse { message, permanent } => {
            tracing::error!("SP1 Metal: not starting the server: {message}");
            Err(if permanent {
                format!(
                    "{}: {message}",
                    zkminer_prover_protocol::types::WORKER_DECLINED
                )
            } else {
                message
            })
        }
    }
}

/// Records that the server `setting` was started with is up (`build_prover`, after the SDK built
/// its client), for [`cpu_executor_fits`].
pub(crate) fn server_started(setting: Setting) {
    *RUNNING.lock().unwrap_or_else(|e| e.into_inner()) = Some(setting);
}

/// Before a proving worker builds its CPU prover (`Execute` / `ProgramId` with its server up): the
/// prover adds `sizing::CPU_PROVER_BYTES` for the worker's life, beside a server whose setting was
/// chosen without it. `Err` (transient) when the running setting no longer fits with that growth:
/// the server's peak (less what it holds now) and the CPU prover in what is available, the group
/// under the ceiling and within RAM with the RISC Zero workers. `Ok` when no server runs (its start
/// then counts the CPU prover in the worker's footprint).
pub(crate) fn cpu_executor_fits() -> Result<(), String> {
    let Some(setting) = *RUNNING.lock().unwrap_or_else(|e| e.into_inner()) else {
        return Ok(());
    };
    let Some(m) = read_host_memory() else {
        return Err(format!(
            "not building the SP1 CPU prover beside the running Metal server: {NO_READING}"
        ));
    };
    match sizing::misfit(&m, setting, sizing::CPU_PROVER_BYTES, 0) {
        None => Ok(()),
        Some(r) => {
            let message = format!(
                "not building the SP1 CPU prover ({:.2} GiB, held for the worker's life) beside \
                 the running Metal server ({}), counted in what follows: {}",
                gib(sizing::CPU_PROVER_BYTES),
                setting.selector(),
                r.message()
            );
            tracing::warn!("SP1 Metal: {message} ({})", describe(&m));
            Err(message)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sizing::GIB;

    fn mac(ram: u64, available: u64) -> HostMemory {
        HostMemory {
            host_ram: ram,
            available,
            working_set: 30_150_672_384,
            risc0_held: 0,
            own_server_held: 0,
            worker_held: 2 << 20,
            ceiling: Some(ram - 3 * GIB),
        }
    }

    #[test]
    fn the_worker_chooses_unless_the_operator_forces() {
        let start = |setting, forced| Decision::Start { setting, forced };
        let roomy = mac(36 * GIB, 30 * GIB);
        let tight = mac(36 * GIB, 23 * GIB);
        let short = mac(36 * GIB, 12 * GIB);
        assert_eq!(decide(None, Some(&roomy)), start(Setting::Pow28, false));
        assert_eq!(
            decide(Some("auto"), Some(&tight)),
            start(Setting::Pow27, false)
        );
        assert_eq!(
            decide(Some("2^27"), Some(&roomy)),
            start(Setting::Pow27, true)
        );
        assert_eq!(
            decide(Some("2^28"), Some(&tight)),
            start(Setting::Pow28, true)
        );
        // A forced setting runs through a shortage (the operator's call; the guard still caps it).
        assert_eq!(
            decide(Some("2^28"), Some(&short)),
            start(Setting::Pow28, true)
        );
        match decide(None, Some(&short)) {
            Decision::Refuse { message, permanent } => {
                assert!(!permanent);
                assert!(message.contains("not enough memory"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        // No reading: a transient refusal, unless the operator forced a setting.
        match decide(None, None) {
            Decision::Refuse { message, permanent } => {
                assert!(!permanent);
                assert!(message.contains("could not read"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            decide(Some("auto"), None),
            Decision::Refuse {
                permanent: false,
                ..
            }
        ));
        assert_eq!(decide(Some("2^28"), None), start(Setting::Pow28, true));
    }

    /// The operator's warning names what decides: the budget, the memory, or neither.
    #[test]
    fn the_forced_warning_names_the_reason() {
        let roomy = mac(36 * GIB, 30 * GIB);
        assert_eq!(forced_warning(Setting::Pow28, &roomy), None);
        let w = forced_warning(Setting::Pow27, &roomy).unwrap();
        assert!(
            w.contains("larger setting does too") && w.contains("would start 2^28"),
            "{w}"
        );
        // The reviewer's case: 2^28 forced at a 16 GiB budget, plenty of memory.
        let mut small_budget = roomy;
        small_budget.working_set = 16 * GIB;
        let w = forced_warning(Setting::Pow28, &small_budget).unwrap();
        assert!(
            w.contains("working-set budget (16.00 GiB)")
                && w.contains("24 GiB 2^28 is measured from")
                && w.contains("would start 2^27"),
            "{w}"
        );
        assert!(!w.contains("memory available"), "{w}");
        // Short of memory: the memory's figures.
        let tight = mac(36 * GIB, 23 * GIB);
        let w = forced_warning(Setting::Pow28, &tight).unwrap();
        assert!(
            w.contains("not enough memory") && w.contains("would start 2^27"),
            "{w}"
        );
        let short = mac(36 * GIB, 12 * GIB);
        let w = forced_warning(Setting::Pow27, &short).unwrap();
        assert!(w.contains("would start none"), "{w}");
    }

    #[test]
    fn d2_and_bad_values_are_permanent_refusals_even_when_forced() {
        let small = mac(16 * GIB, 15 * GIB);
        for operator in [None, Some("2^27"), Some("2^28"), Some("auto")] {
            match decide(operator, Some(&small)) {
                Decision::Refuse { message, permanent } => {
                    assert!(permanent);
                    assert!(message.contains("at least 24 GB"), "{message}");
                }
                other => panic!("{operator:?}: {other:?}"),
            }
        }
        let mut low_budget = mac(36 * GIB, 30 * GIB);
        low_budget.working_set = 10 * GIB;
        assert!(matches!(
            decide(Some("2^27"), Some(&low_budget)),
            Decision::Refuse {
                permanent: true,
                ..
            }
        ));
        match decide(Some("2^29"), Some(&mac(36 * GIB, 30 * GIB))) {
            Decision::Refuse { message, permanent } => {
                assert!(permanent);
                assert!(message.contains("SP1_METAL_TIER_SETTINGS"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// This Mac's own figures are readable and plausible.
    #[test]
    fn this_mac_is_read() {
        let ram = sysctl_u64("hw.memsize").expect("hw.memsize");
        let available = mach_available_bytes().expect("host_statistics64");
        assert!(available > 0 && available <= ram, "{available} of {ram}");
        let ws = recommended_working_set().expect("a Metal device");
        // Apple's working set is two thirds to three quarters of RAM, with some slack.
        assert!(ws > ram / 2 && ws < ram, "{ws} of {ram}");
        // Read twice: the same (cached) and no port reference leak in a loop of Mach reads.
        assert_eq!(recommended_working_set(), Some(ws));
        for _ in 0..1000 {
            assert!(mach_available_bytes().is_some());
        }
        let vm = mach_vm_bytes().unwrap();
        assert!(vm.wired > 0 && vm.wired < ram, "{vm:?}");
        // This test process holds memory of its own, and is in its group.
        let held = held_now();
        assert!(held.worker > 0, "{held:?}");
        let line = describe(&HostMemory {
            host_ram: ram,
            available,
            working_set: ws,
            risc0_held: held.risc0,
            own_server_held: 0,
            worker_held: 0,
            ceiling: None,
        });
        assert!(line.contains("2^28 needs 25.00 GiB available"), "{line}");
        // This Mac is not declined at the handshake (36 GB, 2.3 GiB wired) at its own budget; under
        // `gpu-run --light` (a 2 GiB budget) it is, for the budget.
        if std::env::var_os(sizing::HOST_RAM_ENV).is_none() {
            match working_set() {
                Some(budget) if budget >= 24 * GIB => assert_eq!(static_refusal(), None),
                Some(budget) if budget < sizing::MIN_WORKING_SET_BYTES => {
                    let why = static_refusal().expect("a budget below the floor");
                    assert!(why.contains("working-set budget"), "{why}");
                }
                _ => {}
            }
        }
    }

    /// Mach's figure agrees with `vm_stat`'s free + speculative + inactive pages within 256 MiB
    /// (the two readings are not at the same instant; up to 8 tries on a busy Mac).
    #[test]
    fn the_available_figure_matches_vm_stat() {
        fn vm_stat() -> u64 {
            let out = std::process::Command::new("/usr/bin/vm_stat")
                .output()
                .expect("vm_stat");
            let text = String::from_utf8_lossy(&out.stdout).to_string();
            let page: u64 = text
                .split("page size of ")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .and_then(|s| s.parse().ok())
                .expect("page size");
            let field = |name: &str| -> u64 {
                text.lines()
                    .find(|l| l.starts_with(name))
                    .and_then(|l| l.rsplit(':').next())
                    .and_then(|v| v.trim().trim_end_matches('.').parse().ok())
                    .unwrap_or_else(|| panic!("{name} in {text}"))
            };
            (field("Pages free") + field("Pages speculative") + field("Pages inactive")) * page
        }
        let mut last = (0, 0);
        for _ in 0..8 {
            let before = vm_stat();
            let mach = mach_available_bytes().unwrap();
            let after = vm_stat();
            let (lo, hi) = (before.min(after), before.max(after));
            if mach + (256 << 20) >= lo && mach <= hi + (256 << 20) {
                return;
            }
            last = (mach, before);
        }
        panic!("Mach {} vs vm_stat {}", last.0, last.1);
    }

    /// A RISC Zero worker group is found by name and counted: a copy of this test binary named
    /// `zkminer-prove-risc0`, leading its own group, with a child, both holding touched memory.
    #[test]
    fn a_risc0_worker_group_is_counted() {
        use std::os::unix::process::CommandExt;
        let dir = crate::warmup::TestDir::new();
        let exe = dir.path().join("zkminer-prove-risc0");
        std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
        let before = risc0_held_bytes();
        let mut child = std::process::Command::new(&exe)
            .args([
                "--exact",
                "metal_tier::tests::hold_memory_stand_in",
                "--ignored",
            ])
            .env("ZKMINER_ZS3_HOLD", "1")
            .process_group(0)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut seen = 0;
        for _ in 0..100 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            seen = risc0_held_bytes().saturating_sub(before);
            if seen >= 512 << 20 {
                break;
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        assert!(seen >= 512 << 20, "counted {seen} bytes");
    }

    /// The stand-in for [`a_risc0_worker_group_is_counted`]: holds 768 MiB of touched memory for up
    /// to 20 s. Does nothing unless that test starts it.
    #[test]
    #[ignore]
    fn hold_memory_stand_in() {
        if std::env::var_os("ZKMINER_ZS3_HOLD").is_none() {
            return;
        }
        let held = vec![1u8; 768 << 20];
        std::thread::sleep(std::time::Duration::from_secs(20));
        assert_eq!(held[held.len() - 1], 1);
    }

    #[test]
    fn the_handshake_refuses_a_small_mac_by_its_ram() {
        let r = Refusal::HostTooSmall { host_ram: 16 * GIB }.message();
        assert!(r.contains("D2"), "{r}");
    }

    /// The simulation variables only lower the real figure.
    #[test]
    fn simulations_only_lower_the_figures() {
        // A name no other test sets.
        const SIM: &str = "ZKMINER_ZS3_TEST_LOWERED";
        assert_eq!(lowered(Some(36 * GIB), SIM), Some(36 * GIB));
        // SAFETY: this test alone uses the variable; no other thread reads it.
        unsafe { std::env::set_var(SIM, "16G") };
        assert_eq!(lowered(Some(36 * GIB), SIM), Some(16 * GIB));
        assert_eq!(lowered(Some(8 * GIB), SIM), Some(8 * GIB));
        assert_eq!(lowered(None, SIM), None);
        // SAFETY: as above.
        unsafe { std::env::set_var(SIM, "64G") };
        assert_eq!(lowered(Some(16 * GIB), SIM), Some(16 * GIB));
        // SAFETY: as above.
        unsafe { std::env::remove_var(SIM) };
    }

    /// With no server started, building the CPU prover needs no check.
    #[test]
    fn no_server_no_cpu_prover_check() {
        if RUNNING.lock().unwrap().is_none() {
            assert_eq!(cpu_executor_fits(), Ok(()));
        }
    }
}
