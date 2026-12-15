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
//! (installed RAM less macOS's wired memory) cannot fit the smaller setting, and a malformed
//! `SP1_METAL_TIER_SETTINGS`, so that such a Mac is refused cleanly once instead of failing every
//! proof; an operator's forced `2^27` passes the best-case and ceiling checks (not D2 or the
//! budget floor), and a forced `2^28` passes nothing the rule checks for it ([`forced_2p28_misfit`]:
//! the server accepts 2^28 at any budget, so zk-miner's check is the guard). Before a proving worker builds its CPU prover (`Execute`, `ProgramId`),
//! [`cpu_prover_coming`] flags it, so that a server start from then on counts its 7 GiB, and checks
//! a server already chosen without it; the worker ends that server between jobs when the two do
//! not fit together, rather than refuse the CPU command.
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
//! it would not be chosen); `auto` or unset lets the worker choose. A forced `2^28` still has to fit
//! its own figures (budget, ceiling, RAM, memory available): below them the worker refuses it
//! rather than start the larger setting unmeasured or into a shortage.
//!
//! macOS only, `std` and `libc` only.

use std::ffi::{c_char, c_int, c_void};
use std::sync::OnceLock;
use std::time::Duration;

use crate::sp1_metal_adapt::{self as adapt, Adapter, Level, Pressure, Record, Sample};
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

pub(crate) fn sysctl_u64(name: &str) -> Option<u64> {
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
    /// The SP1 measure workers of the dispatcher that started this worker ([`is_sp1_sibling`]):
    /// KS1D D1, `HostMemory::sp1_measure_held`.
    pub(crate) sp1_measure: u64,
    /// The wired bytes of all of these: memory that is not macOS's own.
    pub(crate) wired: u64,
}

/// Whether `p` (named `name`) is another SP1 worker of the dispatcher (`parent`) that started this
/// worker (`me`, named `me_name`): on a Mac the dispatcher's only SP1 workers beside the prover on
/// the Apple GPU are its SP1 measure workers (`sp1:measure:<i>`, the same binary). `parent` is
/// `None` for a worker not started by a dispatcher (no state file named: by hand, from a shell),
/// which counts no siblings.
fn is_sp1_sibling(
    p: &crate::macos_procs::Proc,
    name: Option<&str>,
    me: i32,
    me_name: Option<&str>,
    uid: u32,
    parent: Option<i32>,
) -> bool {
    parent.is_some_and(|parent| parent > 1 && p.ppid == parent)
        && p.pid != me
        && p.uid == uid
        && !p.zombie
        && name.is_some()
        && name == me_name
}

/// [`Held`] now: every process of each group that a `zkminer-prove-risc0` of this user leads (or
/// the worker and its descendants when it leads none, started from a shell), this worker's group
/// (`macos_procs::worker_members`), and the groups of its dispatcher's SP1 measure workers
/// ([`is_sp1_sibling`]).
pub(crate) fn held_now() -> Held {
    use crate::macos_procs as procs;
    // SAFETY: no preconditions.
    let (uid, me, parent) = unsafe { (libc::getuid(), libc::getpid(), libc::getppid()) };
    // Only a worker the dispatcher started (it names the state file) has measure workers beside it.
    let parent = std::env::var_os(adapt::STATE_FILE_ENV).map(|_| parent);
    let me_name = procs::exe_name(me);
    let mut held = Held::default();
    let mut groups: Vec<i32> = Vec::new();
    for pid in procs::all_pids() {
        let Some(p) = procs::proc_info(pid) else {
            continue;
        };
        // The parent first: the executable's name is read only for the dispatcher's children.
        if parent == Some(p.ppid)
            && is_sp1_sibling(
                &p,
                procs::exe_name(pid).as_deref(),
                me,
                me_name.as_deref(),
                uid,
                parent,
            )
        {
            let members = if p.pgid == pid {
                procs::group_members(pid)
            } else {
                vec![pid]
            };
            for member in members {
                if let Some((footprint, wired)) = pid_footprint_and_wired(member) {
                    held.sp1_measure = held.sp1_measure.saturating_add(footprint);
                    held.wired = held.wired.saturating_add(wired);
                }
            }
            continue;
        }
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

/// The summed `phys_footprint` of this user's RISC Zero worker groups now ([`held_now`]). Test-only
/// again since KS1D D1 (ZS11 fix round 2's sampler compared it with the busy marker's reservation).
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

pub(crate) fn host_ram() -> Option<u64> {
    lowered(sysctl_u64("hw.memsize"), sizing::HOST_RAM_ENV)
}

pub(crate) fn working_set() -> Option<u64> {
    let [primary, alias] = sizing::MAX_WORKING_SET_ENVS.map(|k| std::env::var(k).ok());
    Some(sizing::working_set_budget(
        recommended_working_set()?,
        primary.as_deref(),
        alias.as_deref(),
    ))
}

/// Where the working-set budget came from, for a refusal over it: the variable that was read (the
/// first of `sizing::MAX_WORKING_SET_ENVS` that parses, the server's rule) or the device's figure.
pub(crate) fn budget_origin() -> String {
    let values = sizing::MAX_WORKING_SET_ENVS.map(|k| std::env::var(k).ok());
    budget_origin_of(&values)
}

/// [`budget_origin`] for the values of `sizing::MAX_WORKING_SET_ENVS`.
fn budget_origin_of(values: &[Option<String>; 2]) -> String {
    let [primary, alias] = sizing::MAX_WORKING_SET_ENVS;
    match values {
        [Some(v), _] if sizing::parse_bytes(v).is_some() => {
            format!("read from {primary}={v}")
        }
        [_, Some(v)] if sizing::parse_bytes(v).is_some() => format!(
            "read from {alias}={v}, the RISC Zero cap, which the SP1 server also reads while \
             {primary} is unset: set {primary} to give SP1 its own budget"
        ),
        _ => "this Mac's recommendedMaxWorkingSetSize".to_string(),
    }
}

/// `r`'s message, with the budget's origin named when the budget is what refuses.
fn refusal_message(r: &Refusal, origin: &str) -> String {
    match r {
        Refusal::WorkingSetTooSmall { .. } => format!("{} [budget {origin}]", r.message()),
        r => r.message(),
    }
}

/// The Mac's memory now, for `sizing::choose`, with what this worker's own server holds counted as
/// freed by a restart (`own_server_held`: 0 when no server runs). `None` when a figure that cannot
/// be replaced is unknown (no Metal device, or Mach's statistics fail).
pub(crate) fn read_host_memory() -> Option<HostMemory> {
    let host_ram = host_ram()?;
    // Never more than the RAM: under a simulated smaller RAM (`HOST_RAM_ENV`), the real free memory
    // of the larger Mac would otherwise exceed it.
    let available = lowered(mach_available_bytes(), sizing::AVAILABLE_ENV)?.min(host_ram);
    let working_set = working_set()?;
    let held = held_now();
    Some(HostMemory {
        host_ram,
        available,
        working_set,
        risc0_held: held.risc0,
        own_server_held: held.own_server,
        sp1_measure_held: held.sp1_measure,
        worker_held: held.worker,
        ceiling: crate::macos_procs::ceiling(),
    })
}

/// What the handshake does with SP1 ([`handshake_verdict`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Handshake {
    /// Advertise SP1.
    Advertise,
    /// Advertise SP1 although the best case does not fit, because the operator forced a setting:
    /// the reason, for the warning.
    AdvertiseForced { setting: Setting, why: String },
    /// Decline SP1: the message.
    Decline(String),
}

/// The handshake's verdict, as a pure function: D2 by installed RAM, then the operator's value (a
/// malformed one is a permanent misconfiguration, declined here rather than at every server start),
/// then, for a forced `2^28`, whether the best case fits 2^28 ([`forced_2p28_misfit`]), then
/// [`sizing::never_fits`] on the Mac's best case (`best`; `None` when a figure could not be
/// read, which declines nothing here: the server start then decides). The budget floor and D2 hold
/// whatever the operator says; the best case not fitting (`NeverFits`) and the ceiling
/// (`CeilingTooLow`) do not decline a forced `2^27`, which is the operator's call, as at a server
/// start ([`decide`]), so that a 24 GB Mac can be measured through the worker.
pub(crate) fn handshake_verdict(
    operator: Option<&str>,
    host_ram: u64,
    best: Option<&HostMemory>,
    budget_origin: &str,
) -> Handshake {
    if host_ram < sizing::MIN_HOST_RAM_BYTES {
        return Handshake::Decline(Refusal::HostTooSmall { host_ram }.message());
    }
    let forced = match Setting::from_operator(operator) {
        Ok(forced) => forced,
        Err(message) => return Handshake::Decline(message),
    };
    if forced == Some(Setting::Pow28) {
        // The best case not fitting 2^28 lasts as long as the Mac and its configuration do.
        if let Some(r) = best.and_then(|b| forced_2p28_misfit(b, 0)) {
            return Handshake::Decline(forced_2p28_message(&r, budget_origin, true));
        }
    }
    let Some(refusal) = best.and_then(sizing::never_fits) else {
        return Handshake::Advertise;
    };
    match (refusal, forced) {
        (Refusal::NeverFits { .. } | Refusal::CeilingTooLow { .. }, Some(setting)) => {
            Handshake::AdvertiseForced {
                setting,
                why: refusal.message(),
            }
        }
        (r, _) => Handshake::Decline(refusal_message(&r, budget_origin)),
    }
}

/// At the handshake: why SP1 can never run on this Mac, if it cannot ([`handshake_verdict`] on this
/// Mac's figures: its best case is RAM less the wired memory that is macOS's own, the wired total
/// less zk-miner's workers', with the working-set budget and the ceiling). Touches no GPU before
/// D2 has passed.
pub(crate) fn static_refusal() -> Option<String> {
    let host_ram = host_ram()?;
    let operator = operator_setting().as_deref();
    let mut system_wired = None;
    let best = if host_ram < sizing::MIN_HOST_RAM_BYTES {
        None
    } else {
        mach_vm_bytes().zip(working_set()).map(|(vm, working_set)| {
            let wired = vm.wired.saturating_sub(held_now().wired);
            system_wired = Some(wired);
            HostMemory::best_case(host_ram, working_set, crate::macos_procs::ceiling(), wired)
        })
    };
    let figures = || {
        format!(
            "RAM {:.2} GiB, wired by macOS {}, working set {}",
            gib(host_ram),
            system_wired
                .map(|w| format!("{:.2} GiB", gib(w)))
                .unwrap_or_else(|| "unread".into()),
            best.map(|b| format!("{:.2} GiB", gib(b.working_set)))
                .unwrap_or_else(|| "unread".into()),
        )
    };
    match handshake_verdict(operator, host_ram, best.as_ref(), &budget_origin()) {
        Handshake::Advertise => None,
        Handshake::AdvertiseForced { setting, why } => {
            tracing::warn!(
                "SP1 Metal: advertising SP1 only because the operator set {}={}: {why} ({})",
                sizing::TIER_SETTINGS_ENV,
                setting.selector(),
                figures()
            );
            None
        }
        Handshake::Decline(message) => {
            tracing::error!("SP1 Metal: declining: {message} ({})", figures());
            Some(message)
        }
    }
}

/// `SP1_METAL_TIER_SETTINGS` as the operator set it, read before this worker first sets it itself.
pub(crate) fn operator_setting() -> &'static Option<String> {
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
        "RAM {:.2} GiB, available {:.2} GiB (free + inactive), own server {:.2} GiB, SP1 measure \
         workers {:.2} GiB, usable {:.2} GiB; worker {:.2} GiB, RISC Zero workers {:.2} GiB; \
         working set {:.2} GiB, footprint ceiling {}; 2^28 needs {}, 2^27 needs {} (the measured \
         peaks of server, Groth16 helper and worker, plus the {:.0} GiB reserve)",
        gib(m.host_ram),
        gib(m.available),
        gib(m.own_server_held),
        gib(m.sp1_measure_held),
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

/// The message for a forced `2^28` start without a reading.
const NO_READING_2P28: &str = "could not read this Mac's memory or its Metal working set, so \
                               SP1_METAL_TIER_SETTINGS=2^28 cannot be checked against the 2^28 \
                               settings' figures and is not started; retry, or set 2^27 or auto";

/// Why a forced `2^28` does not fit `m` with the worker growing by `growth`, if it does not: the same
/// conditions as the rule's own ([`sizing::misfit`]: the 24 GiB budget 2^28 is measured from, the
/// ceiling, installed RAM, the memory available), with no margin.
pub(crate) fn forced_2p28_misfit(m: &HostMemory, growth: u64) -> Option<Refusal> {
    sizing::misfit(m, Setting::Pow28, growth, 0)
}

/// The message refusing a forced `2^28` over `r` ([`forced_2p28_misfit`]); `best_case` when `r` was
/// found on the Mac's best case (the handshake), where a shortage can never pass.
fn forced_2p28_message(r: &Refusal, origin: &str, best_case: bool) -> String {
    let env = sizing::TIER_SETTINGS_ENV;
    let advice = "zk-miner does not start the 2^28 settings below their measured figures (the \
                  server itself would accept them); set 2^27 or auto";
    match *r {
        Refusal::WorkingSetTooSmall { working_set } => format!(
            "{env}=2^28 is set, but the GPU working-set budget ({:.2} GiB) is below the {:.0} GiB \
             the 2^28 settings are measured from [budget {origin}]; {advice}",
            gib(working_set),
            gib(Setting::Pow28.min_working_set())
        ),
        Refusal::NotEnoughAvailable { usable, need, .. } if best_case => format!(
            "{env}=2^28 is set, but this Mac can never have the {:.2} GiB free that the 2^28 \
             settings need (the measured peak plus the {:.0} GiB reserve): at most {:.2} GiB can be \
             free (installed RAM less what macOS keeps wired); {advice}",
            gib(need),
            gib(sizing::RESERVE_BYTES),
            gib(usable)
        ),
        Refusal::TooMuchCommitted {
            committed,
            host_ram,
            ..
        } if best_case => format!(
            "{env}=2^28 is set, but the 2^28 settings' measured peak and the {:.0} GiB reserve \
             come to {:.2} GiB, more than this Mac's {:.2} GiB; {advice}",
            gib(sizing::RESERVE_BYTES),
            gib(committed),
            gib(host_ram)
        ),
        ref r => format!("{env}=2^28 is set, but {}; {advice}", r.message()),
    }
}

/// What [`decide`] reads beside the operator's value.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Reading<'a> {
    /// The full reading, `None` when a figure of it could not be read.
    pub(crate) memory: Option<&'a HostMemory>,
    /// Installed RAM and the working-set budget on their own, for D2 and the budget floor when
    /// `memory` is `None` (each `None` when it, too, could not be read).
    pub(crate) host_ram: Option<u64>,
    pub(crate) working_set: Option<u64>,
    /// What the worker will still add beside the server (its CPU prover, about to be built).
    pub(crate) growth: u64,
    /// Where the budget came from ([`budget_origin`]), for a refusal over it.
    pub(crate) budget_origin: &'a str,
}

/// The decision for a server start, as a pure function of the operator's value and the reading.
/// D2 and the budget floor refuse whatever the operator says (from the full reading, or from the
/// RAM and budget figures alone when it failed); any other misfit does not stop a forced `2^27`.
/// A forced `2^28` is refused wherever 2^28 does not fit ([`forced_2p28_misfit`]: permanently for a
/// budget below 24 GiB or a ceiling a fresh worker does not fit under, else transiently, as
/// without a reading), because the server accepts 2^28 at any budget and zk-miner's admission is
/// the only guard (W4 gate, owner decision after ZS3 review round 3).
pub(crate) fn decide(operator: Option<&str>, r: Reading<'_>) -> Decision {
    let forced = match Setting::from_operator(operator) {
        Ok(forced) => forced,
        Err(message) => {
            return Decision::Refuse {
                message,
                permanent: true,
            }
        }
    };
    let floors = |host_ram: Option<u64>, working_set: Option<u64>| {
        if let Some(host_ram) = host_ram.filter(|&h| h < sizing::MIN_HOST_RAM_BYTES) {
            return Some(Refusal::HostTooSmall { host_ram });
        }
        working_set
            .filter(|&w| w < sizing::MIN_WORKING_SET_BYTES)
            .map(|working_set| Refusal::WorkingSetTooSmall { working_set })
    };
    let refuse_floor = |f: Refusal| Decision::Refuse {
        message: refusal_message(&f, r.budget_origin),
        permanent: true,
    };
    let Some(m) = r.memory else {
        // Without a full reading the rule cannot be applied: D2 and the floor from what was read,
        // then only an operator's explicit setting starts a server; otherwise a transient refusal
        // (the reading may work next time).
        if let Some(f) = floors(r.host_ram, r.working_set) {
            return refuse_floor(f);
        }
        return match forced {
            // 2^28 is started only where its figures are known to fit (the server would accept it
            // at any budget): a budget read below its own is permanent, anything else unknown waits.
            Some(Setting::Pow28) => match r.working_set {
                Some(working_set) if working_set < Setting::Pow28.min_working_set() => {
                    Decision::Refuse {
                        message: forced_2p28_message(
                            &Refusal::WorkingSetTooSmall { working_set },
                            r.budget_origin,
                            false,
                        ),
                        permanent: true,
                    }
                }
                _ => Decision::Refuse {
                    message: NO_READING_2P28.to_string(),
                    permanent: false,
                },
            },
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
    if let Some(f) = floors(Some(m.host_ram), Some(m.working_set)) {
        return refuse_floor(f);
    }
    if forced == Some(Setting::Pow28) {
        if let Some(refusal) = forced_2p28_misfit(m, r.growth) {
            let permanent = match refusal {
                Refusal::CeilingTooLow { ceiling, .. } => {
                    // Permanent when a fresh worker's group would not fit under it either.
                    let fresh = HostMemory {
                        worker_held: 0,
                        ..*m
                    };
                    fresh.group_peak(Setting::Pow28, 0) > ceiling
                }
                r => r.permanent(),
            };
            return Decision::Refuse {
                message: forced_2p28_message(&refusal, r.budget_origin, false),
                permanent,
            };
        }
    }
    match (sizing::choose_with_growth(m, r.growth, 0), forced) {
        (_, Some(setting)) => Decision::Start {
            setting,
            forced: true,
        },
        (Ok(setting), None) => Decision::Start {
            setting,
            forced: false,
        },
        (Err(refusal), None) => {
            let permanent = refusal.permanent_for(m);
            let mut message = refusal_message(&refusal, r.budget_origin);
            if matches!(refusal, Refusal::CeilingTooLow { .. }) && !permanent {
                message.push_str(&format!(
                    "; a fresh SP1 worker fits under it, this one holds {:.2} GiB (its CPU prover)",
                    gib(m.worker_held.max(r.growth))
                ));
            }
            Decision::Refuse { message, permanent }
        }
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

/// What the server start and the CPU commands share, under one lock so that a server start's choice
/// and a CPU command's check see each other: a choice made before the CPU command flagged its CPU
/// prover is checked by that command ([`cpu_prover_coming`]); one made after counts the CPU prover
/// as growth.
#[derive(Debug)]
struct State {
    /// The setting of the last server start that was decided, until that server ends
    /// ([`server_ended`]).
    chosen: Option<Setting>,
    /// A CPU command is about to build the CPU prover ([`cpu_prover_coming`]); cleared when the
    /// next command arrives ([`command_arrived`]).
    cpu_prover_coming: bool,
    /// ZS3d: the runtime adaptation, once started ([`adapt_start`]); `None` while it is off.
    adapter: Option<Adapter>,
    /// The level the worker loop last acted on ([`between_jobs`]).
    applied: Option<Level>,
    /// Jobs that started with an upshift decided but deferred ([`between_jobs`]).
    upshift_deferred: u32,
    /// Why the level is what it is (the last change's reason), for the state file.
    reason: String,
    /// The state file the dispatcher handed this worker (`sp1_metal_adapt::STATE_FILE_ENV`).
    state_file: Option<std::path::PathBuf>,
    /// When the state file was last written ([`clock`]).
    written_at: Option<Duration>,
    /// The last write of the state file failed (warned once until one succeeds).
    write_failed: bool,
    /// A proof (or benchmark) is running in the worker loop ([`proof_running`]).
    busy: bool,
    /// ZS13b: the guest memory the dispatcher charged the proof this worker is starting or running
    /// ([`guest_coming`]), counted as growth by a server start meanwhile; `0` otherwise.
    guest: u64,
    /// ZS13b fix round 1: the dispatcher admitted that proof at `2^27`'s charge only, so a server
    /// start meanwhile is capped to `2^27` ([`guest_coming`]).
    guest_at_2p27: bool,
}

static STATE: std::sync::Mutex<State> = std::sync::Mutex::new(State {
    chosen: None,
    cpu_prover_coming: false,
    adapter: None,
    applied: None,
    upshift_deferred: 0,
    reason: String::new(),
    state_file: None,
    written_at: None,
    write_failed: false,
    busy: false,
    guest: 0,
    guest_at_2p27: false,
});

fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// The growth a server start counts for a CPU prover about to be built: [`sizing::CPU_PROVER_BYTES`]
/// while one is flagged and the worker's footprint does not hold it yet (once built, it is in
/// `worker_held`, so it is not counted twice).
pub(crate) fn pending_growth(cpu_prover_coming: bool, worker_held: u64) -> u64 {
    if cpu_prover_coming && worker_held < sizing::CPU_PROVER_BYTES {
        sizing::CPU_PROVER_BYTES
    } else {
        0
    }
}

/// At a server start (`build_prover`): read the Mac, decide, log it, and on a start set
/// `SP1_METAL_TIER_SETTINGS` for the server the SDK is about to spawn. `Err` is the message to
/// refuse with, already prefixed with `WORKER_DECLINED` when the refusal is permanent.
pub(crate) fn choose_for_server_start() -> Result<Setting, String> {
    let operator = operator_setting().as_deref();
    let mut state = state();
    let memory = read_host_memory();
    let cpu_growth = pending_growth(state.cpu_prover_coming, memory.map_or(0, |m| m.worker_held));
    // ZS13b: the guest of the proof this start is for, which lives in the server beside the trace.
    let growth = cpu_growth.saturating_add(state.guest);
    match &memory {
        Some(m) => tracing::info!("SP1 Metal memory: {}", describe(m)),
        None => tracing::warn!("SP1 Metal memory: {NO_READING}"),
    }
    if cpu_growth > 0 {
        tracing::info!(
            "SP1 Metal: counting the CPU prover about to be built ({:.2} GiB) in the choice",
            gib(cpu_growth)
        );
    }
    if state.guest > 0 {
        tracing::info!(
            "SP1 Metal: counting this proof's guest ({:.3} GiB, the dispatcher's charge) in the \
             choice",
            gib(state.guest)
        );
    }
    let origin = budget_origin();
    let reading = Reading {
        memory: memory.as_ref(),
        host_ram: host_ram(),
        working_set: working_set(),
        growth,
        budget_origin: &origin,
    };
    let decision = cap_to_admitted(decide(operator, reading), state.guest_at_2p27);
    // ZS3d: the runtime adaptation's level caps what the rule chose (an operator's forced setting
    // turns the adaptation off, so it is never capped), and learns what the start used.
    let decision = apply_level(&mut state, decision);
    state.chosen = match decision {
        Decision::Start { setting, .. } => Some(setting),
        Decision::Refuse { .. } => None,
    };
    drop(state);
    match decision {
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
                        gib(m.worker_peak(growth)),
                        gib(m.need(setting, growth, 0)),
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
            // Fix round 2: a refusal while paused is the adaptation working, not a fault.
            if !permanent && is_paused_refusal(&message) {
                tracing::info!("SP1 Metal: not starting the server: {message}");
            } else {
                tracing::error!("SP1 Metal: not starting the server: {message}");
            }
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

/// This worker's server ended, or its start failed after the choice (`build_prover`,
/// `retire_server`, an abandoned or failed prewarm): no setting is running.
pub(crate) fn server_ended() {
    state().chosen = None;
}

/// A new command has arrived: a CPU prover flagged by the previous one is built by now or not
/// coming.
pub(crate) fn command_arrived() {
    state().cpu_prover_coming = false;
}

/// Before a proving worker builds its CPU prover (`Execute` / `ProgramId`, no CPU prover yet): flag
/// it, so that a server start decided from now on counts it as growth, and check a server that is
/// up or starting (`server_up`) whose setting was chosen without it. `Err` (with the reason) when
/// that setting no longer fits with the CPU prover beside it: the server's peak (less what it holds
/// now) and the CPU prover in what is available, the group under the ceiling and within RAM with
/// the RISC Zero workers. The caller then ends that server between jobs (a planned restart: the
/// next start chooses again, with the CPU prover counted), so the CPU command is answered rather
/// than refused. `Ok` when no server is up, or its setting was not decided yet (it then counts the
/// CPU prover), or the memory cannot be read (nothing to judge by; the CPU prover was built
/// unchecked before ZS3 too).
pub(crate) fn cpu_prover_coming(server_up: bool) -> Result<(), String> {
    let mut state = state();
    state.cpu_prover_coming = true;
    let Some(setting) = state.chosen.filter(|_| server_up) else {
        return Ok(());
    };
    let Some(m) = read_host_memory() else {
        return Ok(());
    };
    match cpu_prover_misfit(&m, setting) {
        None => Ok(()),
        Some(r) => {
            let message = format!(
                "the CPU prover ({:.2} GiB, held for the worker's life) does not fit beside this \
                 worker's running {} server: {}",
                gib(sizing::CPU_PROVER_BYTES),
                setting.selector(),
                r.message()
            );
            tracing::warn!("SP1 Metal: {message} ({})", describe(&m));
            Err(message)
        }
    }
}

/// ZS13b: the guest memory of the proof this worker is about to run ([`guest_coming`]), counted by
/// server starts until this is dropped (when the `Prove` has been answered).
pub(crate) struct GuestCharge(());

impl Drop for GuestCharge {
    fn drop(&mut self) {
        let mut state = state();
        state.guest = 0;
        state.guest_at_2p27 = false;
    }
}

/// ZS13b fix round 1: `decision` capped to `2^27` when the dispatcher admitted this proof at
/// `2^27`'s charge only (`admitted_at_2p27`): the dispatcher reserved that charge, and the worker,
/// which reads live memory and not the dispatcher's ledger, could otherwise start `2^28` beside it
/// and run past it. A forced setting is never changed (the dispatcher never falls back from one).
fn cap_to_admitted(decision: Decision, admitted_at_2p27: bool) -> Decision {
    match decision {
        Decision::Start {
            setting,
            forced: false,
        } if admitted_at_2p27 && setting > Setting::Pow27 => {
            tracing::info!(
                "SP1 Metal: the rule would start {}, the dispatcher admitted this proof at {}'s \
                 charge: starting {}",
                setting.selector(),
                Setting::Pow27.selector(),
                Setting::Pow27.selector()
            );
            Decision::Start {
                setting: Setting::Pow27,
                forced: false,
            }
        }
        other => other,
    }
}

/// Before a proof (ZS13b, owner option (c)): `guest` is what the dispatcher told about this
/// proof (its guest marker): the guest's memory (the claim-time measurement, else the 4 GiB Mac
/// measurement cap) and whether it admitted the proof at `2^27`'s charge only. Record it, so that
/// a server start for this proof counts the guest as growth (the shared rule then starts `2^27`,
/// or refuses and pauses, when it keeps `2^28` out) and is capped to `2^27` when admitted so
/// ([`cap_to_admitted`]); and check a server that is up or starting (`server_up`) whose setting
/// was chosen without it, as [`cpu_prover_coming`] does for the CPU prover. `Err` (with the reason)
/// when that setting is above `2^27` for a proof admitted at `2^27`, or does not fit with the
/// guest beside it ([`guest_misfit`]): the caller ends that server first, and the proof's own start
/// chooses again. Not checked when the operator forced a setting (the forced start still counts
/// the guest), when there is no guest, or (the fit) when the memory cannot be read.
pub(crate) fn guest_coming(
    server_up: bool,
    guest: crate::metal_coexist::Guest,
) -> (GuestCharge, Result<(), String>) {
    let mut state = state();
    state.guest = guest.bytes;
    state.guest_at_2p27 = guest.admitted_at_2p27;
    let charge = GuestCharge(());
    let forced = !matches!(
        Setting::from_operator(operator_setting().as_deref()),
        Ok(None)
    );
    let Some(setting) = state
        .chosen
        .filter(|_| server_up && guest.bytes > 0 && !forced)
    else {
        return (charge, Ok(()));
    };
    if guest.admitted_at_2p27 && setting > Setting::Pow27 {
        let message = format!(
            "the dispatcher admitted this proof at {}'s charge (its {} charge with the guest did \
             not fit), and this worker's server runs {}",
            Setting::Pow27.selector(),
            setting.selector(),
            setting.selector()
        );
        tracing::warn!("SP1 Metal: {message}");
        return (charge, Err(message));
    }
    let guest = guest.bytes;
    let cpu_prover_coming = state.cpu_prover_coming;
    drop(state);
    let Some(m) = read_host_memory() else {
        return (charge, Ok(()));
    };
    let growth = pending_growth(cpu_prover_coming, m.worker_held).saturating_add(guest);
    match guest_misfit(&m, setting, growth) {
        None => (charge, Ok(())),
        Some(r) => {
            let message = format!(
                "this proof's guest ({:.3} GiB, the dispatcher's charge) does not fit beside this \
                 worker's running {} server: {}",
                gib(guest),
                setting.selector(),
                r.message()
            );
            tracing::warn!("SP1 Metal: {message} ({})", describe(&m));
            (charge, Err(message))
        }
    }
}

/// Why `setting`'s running server and a proof's guest (in `growth`, with whatever else the worker
/// still grows by) do not fit `m` together, if they do not (ZS13b): ZS3's rule, the guest counted
/// as growth.
pub(crate) fn guest_misfit(m: &HostMemory, setting: Setting, growth: u64) -> Option<Refusal> {
    sizing::misfit(m, setting, growth, 0)
}

/// `m` as it would read once the worker has dropped its CPU prover: the worker back to its own
/// figure, and what the CPU prover held (beyond that) free again. An optimistic estimate, for the
/// decision to drop it only: measured, the worker's footprint fell from 7.11 to 5.63 GiB in the
/// 56 ms after the drop (malloc keeps most of the freed small blocks for reuse), so the server
/// start that follows, which reads the Mac again, may still refuse.
pub(crate) fn without_cpu_prover(m: &HostMemory) -> HostMemory {
    HostMemory {
        worker_held: 0,
        available: m
            .available
            .saturating_add(m.worker_held.saturating_sub(sizing::WORKER_BYTES)),
        ..*m
    }
}

/// Whether a worker that holds its CPU prover (`m.worker_held` counts it) should drop it before a
/// server start: no setting fits with it, one would without it. With a forced `2^28` (`forced_2p28`),
/// the same for 2^28 alone, the only setting that start may use. A pure function of the reading.
pub(crate) fn cpu_prover_blocks_start(m: &HostMemory, forced_2p28: bool) -> bool {
    if forced_2p28 {
        return forced_2p28_misfit(m, 0).is_some()
            && forced_2p28_misfit(&without_cpu_prover(m), 0).is_none();
    }
    sizing::choose(m, 0).is_err() && sizing::choose(&without_cpu_prover(m), 0).is_ok()
}

/// Before a proving worker that holds its CPU prover starts a server (`Prove`, `Benchmark`): the
/// reason to drop that CPU prover first, if it is what keeps every setting from fitting
/// ([`cpu_prover_blocks_start`]). It is rebuilt by the next `Execute` / `ProgramId`, which the
/// dispatcher sends to its measure pool once that exists. `None` when the operator forced `2^27`
/// (it starts whatever is read), set a malformed value, or the memory cannot be read. A forced
/// `2^28` is judged by 2^28's figures alone.
pub(crate) fn cpu_prover_in_the_way() -> Option<String> {
    let forced_2p28 = match Setting::from_operator(operator_setting().as_deref()) {
        Ok(None) => false,
        Ok(Some(Setting::Pow28)) => true,
        Ok(Some(Setting::Pow27)) | Err(_) => return None,
    };
    let m = read_host_memory()?;
    cpu_prover_blocks_start(&m, forced_2p28).then(|| {
        format!(
            "{} beside the CPU prover this worker holds ({})",
            if forced_2p28 {
                "the forced 2^28 settings do not fit"
            } else {
                "no setting fits"
            },
            describe(&m)
        )
    })
}

/// Why `setting`'s running server and the CPU prover do not fit `m` together, if they do not.
pub(crate) fn cpu_prover_misfit(m: &HostMemory, setting: Setting) -> Option<Refusal> {
    sizing::misfit(m, setting, sizing::CPU_PROVER_BYTES, 0)
}

// ---- ZS3d: runtime adaptation between proofs ----

/// Unix time now (the state file's time).
fn now_unix() -> Duration {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
}

/// The adaptation's clock: monotonic (`Instant`, which on macOS stands still while the Mac
/// sleeps), from the Unix time at its first use. A wall-clock step or a sleep therefore never
/// counts as time a setting has fitted; the state file gets Unix times through
/// `Adapter::record` / `Adapter::inherit`, which keep each change's age.
fn clock() -> Duration {
    static ANCHOR: OnceLock<(std::time::Instant, Duration)> = OnceLock::new();
    let (instant, unix) = ANCHOR.get_or_init(|| (std::time::Instant::now(), now_unix()));
    unix.saturating_add(instant.elapsed())
}

/// While the value lives, a proof (or a benchmark) is running: the adaptation's samples then count
/// only against the level (`Sample::busy`: the Groth16 helper's phase inflates the reading).
pub(crate) struct ProofRunning(());

impl Drop for ProofRunning {
    fn drop(&mut self) {
        state().busy = false;
    }
}

/// Mark a proof (or benchmark) running in the worker loop until the value is dropped.
pub(crate) fn proof_running() -> ProofRunning {
    state().busy = true;
    ProofRunning(())
}

/// macOS's memory-pressure level now (`kern.memorystatus_vm_pressure_level`); normal when it
/// cannot be read.
pub(crate) fn pressure_now() -> Pressure {
    sysctl_u64("kern.memorystatus_vm_pressure_level")
        .map_or(Pressure::Normal, Pressure::from_sysctl)
}

/// The words every refusal while paused carries ([`paused_message`], [`is_paused_refusal`]).
const PAUSED_MARK: &str = "SP1 on Metal is paused for memory";

/// The message refusing a server start while the adaptation is paused.
fn paused_message(reason: &str) -> String {
    format!(
        "{PAUSED_MARK} ({reason}); it takes SP1 jobs again once a setting has fitted for a while; \
         retry later"
    )
}

/// Whether a server-start refusal is the adaptation's pause (an expected state, logged at INFO,
/// not a fault).
pub(crate) fn is_paused_refusal(message: &str) -> bool {
    message.contains(PAUSED_MARK)
}

/// Whether a server-start refusal `message` (from [`choose_for_server_start`]) leaves this worker
/// paused for memory (ZS11, fix round 1): refused as paused, or a transient refusal that paused the
/// adaptation (`apply_level` gives both the pause's words); never a decline. The SP1 worker then
/// marks the refused `Prove` for the dispatcher (`metal_coexist::note_refused_while_paused`).
///
/// Fix round 2 (review r2): decided by the message alone. `paused_now()` was accepted too, so a
/// start that failed for another reason (a server crash at Setup, a `build_prover` failure after
/// the choice) while the sampler thread paused the adaptation became a free wait.
pub(crate) fn refused_as_paused(message: &str) -> bool {
    !message.starts_with(zkminer_prover_protocol::types::WORKER_DECLINED)
        && is_paused_refusal(message)
}

/// [`choose_for_server_start`]'s decision under the adaptation's level (pure apart from the
/// state): a start the rule chose is capped at the level, refused while paused, and recorded; a
/// transient refusal pauses. Forced starts pass unchanged (the adaptation is off then).
fn apply_level(state: &mut State, decision: Decision) -> Decision {
    let at = clock();
    let Some(adapter) = state.adapter.as_mut() else {
        return decision;
    };
    let (decision, change) = match decision {
        Decision::Start {
            setting,
            forced: false,
        } => match adapter.cap(setting) {
            None => (
                Decision::Refuse {
                    message: paused_message(&state.reason),
                    permanent: false,
                },
                None,
            ),
            Some(capped) => {
                if capped < setting {
                    tracing::info!(
                        "SP1 Metal adaptation: the rule would start {}, the level is {}: starting {}",
                        setting.selector(),
                        capped.selector(),
                        capped.selector()
                    );
                }
                let change = adapter.started(at, capped);
                (
                    Decision::Start {
                        setting: capped,
                        forced: false,
                    },
                    change,
                )
            }
        },
        Decision::Refuse {
            message,
            permanent: false,
        } => {
            let was_paused = adapter.level() == Some(Level::Paused);
            let change = adapter.start_refused(at, &message);
            // ZS11 fix round 2: a refusal that paused the adaptation carries the pause's words as
            // well as one refused while already paused, so the message alone says the worker is
            // paused for memory (`refused_as_paused`; logged at INFO, the pause's own WARN line
            // says it paused).
            let message = if was_paused {
                format!("{message}; {}", paused_message(&state.reason))
            } else if adapter.level() == Some(Level::Paused) {
                // The pause this refusal causes (its reason, `start_refused`'s).
                format!(
                    "{message}; {}",
                    paused_message("a server start was refused")
                )
            } else {
                message
            };
            (
                Decision::Refuse {
                    message,
                    permanent: false,
                },
                change,
            )
        }
        other => (other, None),
    };
    if let Some(change) = change {
        note_change(state, &change, None);
    }
    decision
}

/// Log a level change and write it to the state file.
fn note_change(state: &mut State, change: &adapt::Change, m: Option<&HostMemory>) {
    let figures = m.map(|m| format!(" ({})", describe(m))).unwrap_or_default();
    let from = change.from.map_or("none", Level::name);
    if change.is_drop() {
        tracing::warn!(
            "SP1 Metal adaptation: {from} -> {}: {}{figures}",
            change.to.name(),
            change.reason
        );
    } else {
        tracing::info!(
            "SP1 Metal adaptation: {from} -> {}: {}{figures}",
            change.to.name(),
            change.reason
        );
    }
    state.reason = change.reason.clone();
    write_record(state, clock());
}

/// Write the state file (when the dispatcher gave one): whole, by a rename over it. `at` is on
/// [`clock`]. A failure is a warning (once until a write succeeds): the dispatcher then does not
/// see a pause and may hand this worker SP1 jobs it refuses.
fn write_record(state: &mut State, at: Duration) {
    let (Some(path), Some(adapter)) = (state.state_file.as_ref(), state.adapter.as_ref()) else {
        return;
    };
    let Some(record) = adapter.record(at, now_unix(), std::process::id(), &state.reason) else {
        return;
    };
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let written =
        write_private(&tmp, record.to_line().as_bytes()).and_then(|()| std::fs::rename(&tmp, path));
    match written {
        Ok(()) => {
            state.written_at = Some(at);
            state.write_failed = false;
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            if !state.write_failed {
                tracing::warn!(
                    "SP1 Metal adaptation: could not write the state file {}: {e}; the miner does \
                     not see this worker's level (a pause included) until a write succeeds",
                    path.display()
                );
            }
            state.write_failed = true;
            // Retried at the next sample, not only at the next heartbeat.
            state.written_at = None;
        }
    }
}

/// Write `bytes` to a new file `tmp`, readable by this user only (ZS11 fix round 2, review r2: the
/// state file was 0644, unlike ZS11's 0600 markers): a leftover of our own at that name is removed
/// first (a symlink is removed, never followed), and the file is created exclusively.
fn write_private(tmp: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let _ = std::fs::remove_file(tmp);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(tmp)
        .and_then(|mut f| f.write_all(bytes))
}

/// The state file the dispatcher handed this worker, if any.
fn state_file_of_env() -> Option<std::path::PathBuf> {
    std::env::var_os(adapt::STATE_FILE_ENV)
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
}

/// The adaptation is off in this worker: a predecessor's record in its slot is nobody's any more
/// (it would hold the dispatcher's SP1 claims back until it went stale), so it is removed.
fn forget_record(path: Option<&std::path::Path>) {
    if let Some(path) = path {
        if std::fs::remove_file(path).is_ok() {
            tracing::info!(
                "SP1 Metal adaptation off: removed the slot's earlier state file {}",
                path.display()
            );
        }
    }
}

/// Start the runtime adaptation (once per worker; a proving worker, after its handshake passed):
/// unless the operator forced a setting or set `ZKMINER_SP1_METAL_ADAPT=off`. It inherits a
/// predecessor's fresh state file, then samples the Mac in a background thread every
/// `Config::sample` and whenever the memory-pressure level changes. Whether it runs.
pub(crate) fn adapt_start() -> bool {
    static STARTED: OnceLock<bool> = OnceLock::new();
    *STARTED.get_or_init(|| {
        if let Ok(Some(forced)) = Setting::from_operator(operator_setting().as_deref()) {
            tracing::info!(
                "SP1 Metal adaptation off: the operator forced {}={}",
                sizing::TIER_SETTINGS_ENV,
                forced.selector()
            );
            forget_record(state_file_of_env().as_deref());
            return false;
        }
        let (on, warning) = adapt::enabled_of(std::env::var(adapt::ADAPT_ENV).ok().as_deref());
        if let Some(w) = warning {
            tracing::warn!("{w}");
        }
        if !on {
            tracing::info!("SP1 Metal adaptation off ({}=off)", adapt::ADAPT_ENV);
            forget_record(state_file_of_env().as_deref());
            return false;
        }
        let (cfg, warnings) = adapt::Config::from_lookup(|k| std::env::var(k).ok());
        for w in warnings {
            tracing::warn!("{w}");
        }
        let mut adapter = Adapter::new(cfg);
        let state_file = state_file_of_env();
        let mut inherited_reason = None;
        if let Some(path) = &state_file {
            let inherited = std::fs::read_to_string(path)
                .ok()
                .and_then(|text| Record::parse(&text));
            if let Some(r) = inherited {
                // The predecessor is a sibling: the same dispatcher spawned it (fix round 2: a
                // pause is not taken over from a worker that has exited, as the dispatcher stops
                // holding claims for it then).
                let alive = adapt::writer_alive(r.pid, std::os::unix::process::parent_id());
                if adapter.inherit(&r, clock(), now_unix(), alive) {
                    let taken = adapter.level().map_or("none", Level::name);
                    if taken == r.level.name() {
                        tracing::info!(
                            "SP1 Metal adaptation: level {taken} inherited from worker {} ({})",
                            r.pid,
                            r.reason
                        );
                    } else {
                        tracing::info!(
                            "SP1 Metal adaptation: worker {} was {} and has exited: starting at \
                             {taken} with its change times ({})",
                            r.pid,
                            r.level.name(),
                            r.reason
                        );
                    }
                    inherited_reason = Some(r.reason);
                }
            }
        }
        tracing::info!(
            "SP1 Metal adaptation on: sampling every {}s; down after {} sample(s) ({:.2} GiB allowed \
             for a running proof), up after {}s with a {:.2} GiB margin and {}s after any change, \
             resume after {}s, {}s of settling after a server start; RISC Zero charged at {}; \
             samples while RISC Zero work holds the Apple GPU not judged (unless the pressure is \
             critical)",
            cfg.sample.as_secs(),
            cfg.down_samples,
            gib(cfg.busy_allowance),
            cfg.up_hold.as_secs(),
            gib(cfg.margin),
            cfg.dwell.as_secs(),
            cfg.resume_hold.as_secs(),
            cfg.settle.as_secs(),
            if cfg.risc0_horizon.is_zero() {
                "what it holds now".to_string()
            } else {
                format!("its most over {}s", cfg.risc0_horizon.as_secs())
            }
        );
        {
            let mut st = state();
            // A server started before this (none should: the handshake starts the adaptation
            // before its prewarm) is the adaptation's first start.
            if let Some(running) = st.chosen {
                adapter.started(clock(), running);
            }
            if let Some(applied) = inherited_applied(adapter.level(), st.chosen) {
                st.applied = Some(applied);
            }
            st.adapter = Some(adapter);
            st.state_file = state_file;
            if let Some(reason) = inherited_reason {
                st.reason = reason;
            }
            write_record(&mut st, clock());
        }
        let spawned = std::thread::Builder::new()
            .name("sp1-metal-adapt".into())
            .spawn(move || sampler(cfg.sample));
        if let Err(e) = spawned {
            // Without samples a pause could never end and the record would go stale: off, as with
            // `ZKMINER_SP1_METAL_ADAPT=off`.
            tracing::warn!("SP1 Metal adaptation off: no sampler thread ({e})");
            let mut st = state();
            st.adapter = None;
            st.applied = None;
            let path = st.state_file.take();
            drop(st);
            forget_record(path.as_deref());
            return false;
        }
        true
    })
}

/// What the worker loop has in effect at the adaptation's start: an inherited pause with no server
/// running is the loop's state already (the handshake's prewarm is refused), so that when the pause
/// ends [`step_for`] prewarms the server instead of leaving the first job a cold start (fix round
/// 2). `None` otherwise (the first server start sets the level).
fn inherited_applied(level: Option<Level>, chosen: Option<Setting>) -> Option<Level> {
    (level == Some(Level::Paused) && chosen.is_none()).then_some(Level::Paused)
}

/// The sampler thread: the pressure level every second, a full sample every `every` or at once
/// when the level changes.
fn sampler(every: Duration) {
    let tick = Duration::from_secs(1);
    let mut last_pressure = pressure_now();
    let mut last_sample: Option<std::time::Instant> = None;
    loop {
        std::thread::sleep(tick);
        let pressure = pressure_now();
        let due = last_sample.is_none_or(|t| t.elapsed() >= every);
        if pressure != last_pressure {
            tracing::info!(
                "SP1 Metal adaptation: memory pressure {last_pressure:?} -> {pressure:?}"
            );
        }
        if due || pressure != last_pressure {
            last_pressure = pressure;
            last_sample = Some(std::time::Instant::now());
            adapt_sample(pressure);
        }
    }
}

/// One sample: read the Mac, feed the adapter, log and record a change, and rewrite the state
/// file at least every `HEARTBEAT`.
fn adapt_sample(pressure: Pressure) {
    // ZS11 (fix round 1): while RISC Zero work holds the Apple GPU (the dispatcher's busy marker)
    // the reading carries that work's transient (12-13 GiB for a large RISC Zero proof). KS1D D1:
    // such a sample is not judged at all, except under critical pressure (the Mac is short whoever
    // holds the memory): the adapter is told (`Sample::risc0_busy`) and leaves its windows as they
    // are. Before D1 a sample was judged once the RISC Zero groups passed what the dispatcher had
    // reserved for that work, which paused SP1 at an unmeasured RISC Zero proof (KS1C soak). The
    // dispatcher still recycles an idle SP1 server before a RISC Zero proof that needs its memory
    // (`make_host_room`). The marker is read before the state lock is taken.
    let risc0_work = crate::metal_coexist::gpu_busy();
    let mut st = state();
    if st.adapter.is_none() {
        return;
    }
    let memory = read_host_memory();
    let at = clock();
    let sample = Sample {
        at,
        memory,
        pressure,
        busy: st.busy,
        risc0_busy: risc0_work.is_some(),
    };
    if let Some(work) = &risc0_work {
        if pressure == Pressure::Critical {
            tracing::debug!(
                "SP1 Metal adaptation sample judged during RISC Zero work: critical pressure ({work})"
            );
        } else {
            tracing::debug!("SP1 Metal adaptation sample not judged: {work}");
        }
    }
    let change = st.adapter.as_mut().and_then(|a| a.observe(&sample));
    if let Some(m) = &memory {
        tracing::debug!(
            "SP1 Metal adaptation sample: level {}, pressure {pressure:?}, {}",
            st.adapter
                .as_ref()
                .and_then(Adapter::level)
                .map_or("none", Level::name),
            describe(m)
        );
    }
    match change {
        Some(change) => note_change(&mut st, &change, memory.as_ref()),
        None => {
            if st
                .written_at
                .is_none_or(|w| at.saturating_sub(w) >= adapt::HEARTBEAT)
            {
                write_record(&mut st, at);
            }
        }
    }
}

/// What a server restart should give back: Mach's available memory and this worker's server group
/// footprint now, before the server is ended ([`wait_for_freed`]).
pub(crate) fn before_restart() -> Option<(u64, u64)> {
    Some((mach_available_bytes()?, held_now().own_server))
}

/// How much of an ended server's footprint must be back in free + inactive before the next server
/// start reads the Mac: all of it less this slack (other processes move too).
const FREED_SLACK: u64 = sizing::GIB / 2;

/// After a restart ended the server: wait (at most `timeout`) until Mach's available memory has
/// risen by the server group's footprint (less [`FREED_SLACK`]), so that the start that follows
/// does not read the dying server's pages as missing. Measured (ZS3d E2E): 54 ms after the old
/// server had exited, free + inactive was still 3 GiB short, the start was refused and the
/// adaptation paused. Stops early once free + inactive no longer rises. Returns how long it waited
/// and whether the memory came back in full.
pub(crate) fn wait_for_freed(before: Option<(u64, u64)>, timeout: Duration) -> (Duration, bool) {
    let started = std::time::Instant::now();
    let Some((available, own)) = before else {
        return (Duration::ZERO, true);
    };
    let want = available.saturating_add(own.saturating_sub(FREED_SLACK));
    // Settled: free + inactive has not risen by [`FREED_STEP`] over the last second (other
    // processes may have taken what the server gave back; measured, an upshift right after the
    // memory hog was freed waited the whole 10 s for a figure that never came).
    let mut mark = (
        std::time::Instant::now(),
        mach_available_bytes().unwrap_or(0),
    );
    loop {
        let now = mach_available_bytes();
        if now.is_some_and(|now| now >= want) {
            return (started.elapsed(), true);
        }
        if started.elapsed() >= timeout {
            return (started.elapsed(), false);
        }
        let now = now.unwrap_or(0);
        if now >= mark.1.saturating_add(FREED_STEP) {
            mark = (std::time::Instant::now(), now);
        } else if mark.0.elapsed() >= Duration::from_secs(1) {
            return (started.elapsed(), false);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// What free + inactive must rise by within a second for [`wait_for_freed`] to keep waiting.
const FREED_STEP: u64 = 64 << 20;

/// Whether the adaptation holds this worker paused now (SP1 Metal port ZS11): no server is started
/// in the background then (`start_prewarm` in `main.rs`). The pause's end prewarms one
/// ([`Step::Prewarm`]), which needs no other prewarm pending: a background start refused as paused
/// would stay pending, giving nothing, and that prewarm would never come.
pub(crate) fn paused_now() -> bool {
    state().adapter.as_ref().and_then(Adapter::level) == Some(Level::Paused)
}

/// The largest setting a server started now may use (ZS11's starting marker,
/// `metal_coexist::starting_bytes`): the operator's forced one, else `2^27` when the adaptation's
/// level caps the start there ([`choose_for_server_start`] applies it) or the working-set budget
/// does not reach `2^28`, else `2^28`. An upper bound: the start's own choice may still take `2^27`.
pub(crate) fn largest_start_setting() -> Setting {
    if let Ok(Some(forced)) = Setting::from_operator(operator_setting().as_deref()) {
        return forced;
    }
    if state().adapter.as_ref().and_then(Adapter::level) == Some(Level::Run(Setting::Pow27)) {
        return Setting::Pow27;
    }
    match working_set() {
        Some(ws) if ws >= Setting::Pow28.min_working_set() => Setting::Pow28,
        _ => Setting::Pow27,
    }
}

/// What the worker loop does between jobs for the adaptation ([`between_jobs`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Step {
    /// End the server and start one with the new level (a downshift or an upshift).
    Restart(String),
    /// End the server: paused.
    Retire(String),
    /// Prewarm a server: the pause ended.
    Prewarm(String),
}

/// The step the level asks for, as a pure function: `level` against `applied` (what the loop last
/// acted on), the server's setting (`running`, when one is up) and `server_up`. `urgent_only` (a
/// job is about to start) defers an upshift, leaving it for an idle moment; `None` in the second
/// field then means "not acted on yet".
pub(crate) fn step_for(
    level: Level,
    applied: Option<Level>,
    running: Option<Setting>,
    server_up: bool,
    urgent_only: bool,
    reason: &str,
) -> (Option<Step>, Option<Level>) {
    if applied == Some(level) {
        return (None, applied);
    }
    let step = match level {
        Level::Paused => server_up.then(|| Step::Retire(format!("paused for memory: {reason}"))),
        Level::Run(to) => match running {
            Some(from) if from > to => Some(Step::Restart(format!(
                "downshift {} -> {}: {reason}",
                from.selector(),
                to.selector()
            ))),
            Some(from) if from < to => {
                if urgent_only {
                    return (None, applied);
                }
                Some(Step::Restart(format!(
                    "upshift {} -> {}: {reason}",
                    from.selector(),
                    to.selector()
                )))
            }
            Some(_) => None,
            None if applied == Some(Level::Paused) && !server_up => Some(Step::Prewarm(format!(
                "the pause ended ({}): {reason}",
                to.selector()
            ))),
            None => None,
        },
    };
    (step, Some(level))
}

/// An upshift waits for an idle moment of the worker loop (no command for a second), but for at
/// most this many jobs: under jobs sent back to back with no such moment, it is then applied
/// before the next job (that job waits for the restart and the new server's setup, about 4-5 s
/// measured on a warm shader cache) rather than never (fix round 2).
pub(crate) const UPSHIFT_MAX_DEFERRED_JOBS: u32 = 3;

/// Between jobs (the worker loop, idle or about to start a job): the step the adaptation's level
/// asks for, if any ([`step_for`]). `server_up`: a server is up or being prewarmed.
/// `urgent_only` (a job is about to start) defers an upshift, for at most
/// [`UPSHIFT_MAX_DEFERRED_JOBS`] jobs.
pub(crate) fn between_jobs(server_up: bool, urgent_only: bool) -> Option<Step> {
    let mut st = state();
    let level = st.adapter.as_ref()?.level()?;
    let running = st.chosen.filter(|_| server_up);
    let (step, applied, deferred) = step_bounded(
        level,
        st.applied,
        running,
        server_up,
        urgent_only,
        st.upshift_deferred,
        &st.reason,
    );
    st.applied = applied;
    st.upshift_deferred = deferred;
    step
}

/// [`step_for`] with the deferral bound: `deferred` jobs have started with this upshift deferred so
/// far; returns the step, the level acted on and the new count.
fn step_bounded(
    level: Level,
    applied: Option<Level>,
    running: Option<Setting>,
    server_up: bool,
    urgent_only: bool,
    deferred: u32,
    reason: &str,
) -> (Option<Step>, Option<Level>, u32) {
    let urgent = urgent_only && deferred < UPSHIFT_MAX_DEFERRED_JOBS;
    let (step, now_applied) = step_for(level, applied, running, server_up, urgent, reason);
    if now_applied != Some(level) {
        // The upshift was deferred (the only case `step_for` leaves the level unapplied).
        return (step, now_applied, deferred + 1);
    }
    if urgent_only && !urgent {
        if let Some(Step::Restart(why)) = &step {
            tracing::info!(
                "SP1 Metal adaptation: {why}; applied before a job after {deferred} job(s) with \
                 no idle moment"
            );
        }
    }
    (step, now_applied, 0)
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
            sp1_measure_held: 0,
            worker_held: 2 << 20,
            ceiling: Some(ram - 3 * GIB),
        }
    }

    fn rd(memory: Option<&HostMemory>) -> Reading<'_> {
        Reading {
            memory,
            host_ram: None,
            working_set: None,
            growth: 0,
            budget_origin: "test",
        }
    }

    #[test]
    fn the_worker_chooses_unless_the_operator_forces() {
        let start = |setting, forced| Decision::Start { setting, forced };
        let roomy = mac(36 * GIB, 30 * GIB);
        let tight = mac(36 * GIB, 24 * GIB);
        let short = mac(36 * GIB, 12 * GIB);
        assert_eq!(decide(None, rd(Some(&roomy))), start(Setting::Pow28, false));
        assert_eq!(
            decide(Some("auto"), rd(Some(&tight))),
            start(Setting::Pow27, false)
        );
        assert_eq!(
            decide(Some("2^27"), rd(Some(&roomy))),
            start(Setting::Pow27, true)
        );
        assert_eq!(
            decide(Some("2^28"), rd(Some(&roomy))),
            start(Setting::Pow28, true)
        );
        // A forced 2^27 runs through a shortage (the operator's call; the guard still caps it).
        assert_eq!(
            decide(Some("2^27"), rd(Some(&short))),
            start(Setting::Pow27, true)
        );
        // A forced 2^28 does not (W4 gate, after review round 3): below its figures it is
        // refused, transiently for memory, as an automatic choice would wait.
        for m in [&tight, &short] {
            match decide(Some("2^28"), rd(Some(m))) {
                Decision::Refuse { message, permanent } => {
                    assert!(!permanent, "{message}");
                    assert!(
                        message.contains("SP1_METAL_TIER_SETTINGS=2^28 is set")
                            && message.contains("not enough memory")
                            && message.contains("needed for the 2^28 settings")
                            && message.contains("set 2^27 or auto"),
                        "{message}"
                    );
                }
                other => panic!("{other:?}"),
            }
        }
        // Exactly at 2^28's line it starts; a byte below, it is refused.
        let line = mac(36 * GIB, 0).need(Setting::Pow28, 0, 0);
        assert_eq!(
            decide(Some("2^28"), rd(Some(&mac(36 * GIB, line)))),
            start(Setting::Pow28, true)
        );
        assert!(matches!(
            decide(Some("2^28"), rd(Some(&mac(36 * GIB, line - 1)))),
            Decision::Refuse {
                permanent: false,
                ..
            }
        ));
        // A budget below 2^28's 24 GiB (the server would accept it): permanent, with the budget.
        let mut small_budget = roomy;
        small_budget.working_set = 16 * GIB;
        match decide(Some("2^28"), rd(Some(&small_budget))) {
            Decision::Refuse { message, permanent } => {
                assert!(permanent, "{message}");
                assert!(
                    message.contains("budget (16.00 GiB) is below the 24 GiB")
                        && message.contains("[budget test]"),
                    "{message}"
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            decide(Some("2^27"), rd(Some(&small_budget))),
            start(Setting::Pow27, true)
        );
        // The CPU prover about to be built counts for a forced 2^28 too.
        let growing = Reading {
            growth: sizing::CPU_PROVER_BYTES,
            ..rd(Some(&roomy))
        };
        assert!(matches!(
            decide(Some("2^28"), growing),
            Decision::Refuse {
                permanent: false,
                ..
            }
        ));
        // A ceiling 2^28's group never fits under, even fresh: permanent; one only this worker's
        // CPU prover passes: transient.
        let mut low_ceiling = roomy;
        low_ceiling.ceiling = Some(21 * GIB);
        assert!(matches!(
            decide(Some("2^28"), rd(Some(&low_ceiling))),
            Decision::Refuse {
                permanent: true,
                ..
            }
        ));
        let mut warm = mac(36 * GIB, 36 * GIB);
        warm.worker_held = sizing::CPU_PROVER_BYTES;
        warm.ceiling = Some(25 * GIB);
        assert!(matches!(
            decide(Some("2^28"), rd(Some(&warm))),
            Decision::Refuse {
                permanent: false,
                ..
            }
        ));
        match decide(None, rd(Some(&short))) {
            Decision::Refuse { message, permanent } => {
                assert!(!permanent);
                assert!(message.contains("not enough memory"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        // No reading: a transient refusal, unless the operator forced a setting.
        match decide(None, rd(None)) {
            Decision::Refuse { message, permanent } => {
                assert!(!permanent);
                assert!(message.contains("could not read"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            decide(Some("auto"), rd(None)),
            Decision::Refuse {
                permanent: false,
                ..
            }
        ));
        assert_eq!(decide(Some("2^27"), rd(None)), start(Setting::Pow27, true));
        // A forced 2^28 is not started unchecked.
        match decide(Some("2^28"), rd(None)) {
            Decision::Refuse { message, permanent } => {
                assert!(!permanent);
                assert!(message.contains("cannot be checked"), "{message}");
            }
            other => panic!("{other:?}"),
        }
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
        let tight = mac(36 * GIB, 24 * GIB);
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
            match decide(operator, rd(Some(&small))) {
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
            decide(Some("2^27"), rd(Some(&low_budget))),
            Decision::Refuse {
                permanent: true,
                ..
            }
        ));
        match decide(Some("2^29"), rd(Some(&mac(36 * GIB, 30 * GIB)))) {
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
            sp1_measure_held: 0,
            worker_held: 0,
            ceiling: None,
        });
        // 2^28's figure on a Mac whose working set admits it (24 GiB and up: a 36 GB Mac's is
        // 28 GiB); a smaller one (a 24 GB Mac, or a 14 GiB CI runner's 9.3 GiB) has none.
        if ws >= Setting::Pow28.min_working_set() {
            assert!(line.contains("2^28 needs 25.00 GiB available"), "{line}");
        } else {
            assert!(line.contains("2^28 needs budget too small"), "{line}");
        }
        // This Mac is not declined at the handshake (36 GB, 2.3 GiB wired) at its own budget; under
        // `gpu-run --light` (a 2 GiB budget) it is, for the budget.
        if std::env::var_os(sizing::HOST_RAM_ENV).is_none() {
            match working_set() {
                // A Mac under the RAM floor (a 14 GiB CI runner) is declined for its RAM first.
                _ if ram < sizing::MIN_HOST_RAM_BYTES => {
                    let why = static_refusal().expect("a Mac under the RAM floor");
                    assert!(why.contains("at least 24 GB"), "{why}");
                }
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
        // Kept through `black_box`: CI runs these tests in release, where a buffer whose last byte
        // alone is read may be filled no further (no memory held, nothing to count).
        let held = std::hint::black_box(vec![1u8; 768 << 20]);
        std::thread::sleep(std::time::Duration::from_secs(20));
        assert_eq!(
            std::hint::black_box(&held)
                .iter()
                .map(|&b| u64::from(b))
                .sum::<u64>(),
            768 << 20
        );
    }

    /// KS1D D1: the dispatcher's SP1 measure workers are the processes of the same binary with the
    /// same parent, this user's and alive; none for a worker not started by a dispatcher.
    #[test]
    fn the_sp1_measure_workers_are_this_workers_siblings() {
        use crate::macos_procs::Proc;
        let p = |pid, ppid, uid, zombie| Proc {
            pid,
            ppid,
            pgid: pid,
            uid,
            zombie,
            start: (1, 0),
        };
        let name = Some("zkminer-prove-sp1");
        let sib = |q: &Proc, n: Option<&str>, parent| is_sp1_sibling(q, n, 10, name, 501, parent);
        assert!(sib(&p(11, 5, 501, false), name, Some(5)));
        // Itself, another parent, another user, a zombie, another binary, a dead name.
        assert!(!sib(&p(10, 5, 501, false), name, Some(5)));
        assert!(!sib(&p(11, 6, 501, false), name, Some(5)));
        assert!(!sib(&p(11, 5, 502, false), name, Some(5)));
        assert!(!sib(&p(11, 5, 501, true), name, Some(5)));
        assert!(!sib(
            &p(11, 5, 501, false),
            Some("zkminer-prove-risc0-metal"),
            Some(5)
        ));
        assert!(!sib(&p(11, 5, 501, false), None, Some(5)));
        // Started by hand (no dispatcher), or orphaned to launchd: no siblings.
        assert!(!sib(&p(11, 5, 501, false), name, None));
        assert!(!sib(&p(11, 1, 501, false), name, Some(1)));
        assert!(!is_sp1_sibling(
            &p(11, 5, 501, false),
            None,
            10,
            None,
            501,
            Some(5)
        ));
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

    /// With no server up, or none chosen, the CPU prover needs no check, and it is flagged.
    #[test]
    fn no_server_no_cpu_prover_check() {
        assert_eq!(cpu_prover_coming(false), Ok(()));
        assert!(state().cpu_prover_coming);
        command_arrived();
        assert!(!state().cpu_prover_coming);
    }

    /// The CPU prover to come is counted once: while flagged and not yet in the footprint.
    #[test]
    fn the_pending_cpu_prover_is_counted_once() {
        assert_eq!(pending_growth(false, 0), 0);
        assert_eq!(pending_growth(true, 2 << 20), sizing::CPU_PROVER_BYTES);
        assert_eq!(pending_growth(true, sizing::CPU_PROVER_BYTES), 0);
        assert_eq!(pending_growth(true, 8 * GIB), 0);
    }

    /// Review round 2: a server start with the CPU prover to come chooses the smaller setting where
    /// it alone fits (the Execute-before-Prove run: 30.88 GiB usable), and a 2^28 server chosen
    /// without it does not fit beside it.
    #[test]
    fn a_start_beside_the_cpu_prover_counts_it() {
        let m = mac(36 * GIB, 30 * GIB + 900 * (1 << 20));
        let with = |growth| Reading {
            growth,
            ..rd(Some(&m))
        };
        let start = |setting| Decision::Start {
            setting,
            forced: false,
        };
        assert_eq!(decide(None, with(0)), start(Setting::Pow28));
        assert_eq!(
            decide(None, with(sizing::CPU_PROVER_BYTES)),
            start(Setting::Pow27)
        );
        assert!(cpu_prover_misfit(&m, Setting::Pow28).is_some());
        assert!(cpu_prover_misfit(&m, Setting::Pow27).is_none());
    }

    /// ZS13b (owner option (c)): the guest the dispatcher charged a proof is growth for the start
    /// of that proof's server. Where 2^28 fits without it, a guest that pushes 2^28 past the memory
    /// available falls back to 2^27; a guest too large for 2^27 as well is a transient refusal (the
    /// adaptation pauses on it), never a decline; a small (measured) guest changes nothing; and a
    /// warm 2^28 server it does not fit beside is found by `guest_misfit`.
    #[test]
    fn a_proofs_guest_counts_in_its_servers_setting() {
        let start = |setting| Decision::Start {
            setting,
            forced: false,
        };
        let with = |m, growth| Reading {
            growth,
            ..rd(Some(m))
        };
        // 26 GiB usable: 2^28 needs 21.75 + 0.25 + 3 = 25.0 GiB, 2^27 needs 23.5 GiB.
        let m = mac(36 * GIB, 26 * GIB);
        assert_eq!(decide(None, with(&m, 0)), start(Setting::Pow28));
        // A measured small guest (32 KiB, the claim sim's fibonacci): still 2^28.
        assert_eq!(decide(None, with(&m, 32 << 10)), start(Setting::Pow28));
        // A 2 GiB guest: 2^28 would need 27.0 GiB, so 2^27 (25.5 GiB).
        assert_eq!(decide(None, with(&m, 2 * GIB)), start(Setting::Pow27));
        // An unmeasured guest, charged the 4 GiB cap: 2^27 needs 27.5 GiB, so neither: refused,
        // transient (memory), so the adaptation pauses and the dispatcher waits for free.
        match decide(None, with(&m, 4 * GIB)) {
            Decision::Refuse { message, permanent } => {
                assert!(!permanent, "{message}");
                assert!(message.contains("not enough memory"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        // With more memory the 4 GiB guest is proved at 2^28 again.
        let roomy = mac(36 * GIB, 30 * GIB);
        assert_eq!(decide(None, with(&roomy, 4 * GIB)), start(Setting::Pow28));
        // A warm 2^28 server (its group's 11.3 GiB idle footprint counted as usable) and the guest.
        let mut warm = mac(36 * GIB, 15 * GIB);
        warm.own_server_held = 11 * GIB + 300 * (1 << 20);
        assert!(guest_misfit(&warm, Setting::Pow28, 0).is_none());
        assert!(guest_misfit(&warm, Setting::Pow28, 32 << 10).is_none());
        assert!(guest_misfit(&warm, Setting::Pow28, 2 * GIB).is_some());
        assert!(guest_misfit(&warm, Setting::Pow27, 2 * GIB).is_none());
        // A guest never makes a ceiling refusal permanent: a fresh worker without it fits.
        let mut capped = mac(36 * GIB, 30 * GIB);
        capped.ceiling = Some(23 * GIB);
        match decide(None, with(&capped, 4 * GIB)) {
            Decision::Refuse { permanent, message } => assert!(!permanent, "{message}"),
            Decision::Start { setting, .. } => panic!("started {setting:?} past the ceiling"),
        }
    }

    /// ZS13b fix round 1: a proof the dispatcher admitted at 2^27's charge only gets a 2^27
    /// server even where the worker reads room for 2^28 (it cannot see the dispatcher's ledger);
    /// a 2^27 start, a refusal, a forced setting and a proof admitted at the level are unchanged.
    #[test]
    fn a_proof_admitted_at_2p27_gets_a_2p27_server() {
        let start = |setting, forced| Decision::Start { setting, forced };
        let roomy = mac(36 * GIB, 30 * GIB);
        let with = |growth| Reading {
            growth,
            ..rd(Some(&roomy))
        };
        let rule = decide(None, with(32 << 10));
        assert_eq!(rule, start(Setting::Pow28, false));
        assert_eq!(
            cap_to_admitted(rule.clone(), true),
            start(Setting::Pow27, false)
        );
        assert_eq!(cap_to_admitted(rule, false), start(Setting::Pow28, false));
        assert_eq!(
            cap_to_admitted(start(Setting::Pow27, false), true),
            start(Setting::Pow27, false)
        );
        assert_eq!(
            cap_to_admitted(start(Setting::Pow28, true), true),
            start(Setting::Pow28, true),
            "a forced setting is never changed"
        );
        let refused = Decision::Refuse {
            message: "not enough memory".into(),
            permanent: false,
        };
        assert_eq!(cap_to_admitted(refused.clone(), true), refused);
    }

    /// A worker holding its CPU prover drops it before a server start only when it is what keeps
    /// every setting out (the review round 2 run: 20.73 GiB usable with 7.12 GiB held).
    #[test]
    fn the_cpu_prover_is_dropped_only_when_it_blocks_the_start() {
        let mut m = mac(36 * GIB, 20 * GIB + 750 * (1 << 20));
        m.worker_held = 7 * GIB + 120 * (1 << 20);
        assert!(sizing::choose(&m, 0).is_err());
        let freed = without_cpu_prover(&m);
        assert_eq!(freed.worker_held, 0);
        assert!(freed.available > 27 * GIB);
        assert!(cpu_prover_blocks_start(&m, false));
        // Roomy: it fits with the CPU prover, nothing is dropped.
        let mut roomy = m;
        roomy.available = 30 * GIB;
        assert!(!cpu_prover_blocks_start(&roomy, false));
        // Short even without it: dropping would not help.
        let mut short = m;
        short.available = 10 * GIB;
        assert!(!cpu_prover_blocks_start(&short, false));
        // A fresh worker: nothing to free.
        let fresh = mac(36 * GIB, 10 * GIB);
        assert!(!cpu_prover_blocks_start(&fresh, false));
        // A forced 2^28 is judged by 2^28 alone: 2^27 fits beside the CPU prover (no drop for
        // the rule), 2^28 only without it (dropped for the forced setting).
        let mut mid = m;
        mid.available = 24 * GIB;
        assert_eq!(sizing::choose(&mid, 0), Ok(Setting::Pow27));
        assert!(!cpu_prover_blocks_start(&mid, false));
        assert!(cpu_prover_blocks_start(&mid, true));
        assert!(cpu_prover_blocks_start(&m, true));
        assert!(!cpu_prover_blocks_start(&short, true));
        assert!(!cpu_prover_blocks_start(&fresh, true));
    }

    /// A ceiling misfit caused by this worker's CPU prover is transient (a fresh worker fits); one
    /// that a fresh worker does not fit under either declines.
    #[test]
    fn a_ceiling_misfit_from_the_cpu_prover_is_transient() {
        let mut m = mac(24 * GIB, 24 * GIB);
        m.working_set = 16 * GIB;
        m.worker_held = sizing::CPU_PROVER_BYTES;
        match decide(None, rd(Some(&m))) {
            Decision::Refuse { message, permanent } => {
                assert!(!permanent, "{message}");
                assert!(message.contains("a fresh SP1 worker fits"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        m.ceiling = Some(19 * GIB);
        assert!(matches!(
            decide(None, rd(Some(&m))),
            Decision::Refuse {
                permanent: true,
                ..
            }
        ));
    }

    /// Review round 2: without a full reading, D2 and the budget floor still refuse a forced
    /// setting, from the RAM and budget figures read on their own.
    #[test]
    fn d2_holds_for_a_forced_setting_without_a_reading() {
        let partial = |host_ram, working_set| Reading {
            host_ram,
            working_set,
            ..rd(None)
        };
        for forced in ["2^27", "2^28"] {
            match decide(Some(forced), partial(Some(16 * GIB), None)) {
                Decision::Refuse { message, permanent } => {
                    assert!(permanent);
                    assert!(message.contains("at least 24 GB"), "{message}");
                }
                other => panic!("{other:?}"),
            }
            match decide(Some(forced), partial(Some(36 * GIB), Some(4 * GIB))) {
                Decision::Refuse { message, permanent } => {
                    assert!(permanent);
                    assert!(message.contains("[budget test]"), "{message}");
                }
                other => panic!("{other:?}"),
            }
        }
        // A forced 2^27 starts on what was read; a forced 2^28 waits for a full reading, and a
        // budget read below its 24 GiB refuses it permanently.
        for (host_ram, working_set) in [(Some(36 * GIB), Some(28 * GIB)), (None, None)] {
            assert!(matches!(
                decide(Some("2^27"), partial(host_ram, working_set)),
                Decision::Start { forced: true, .. }
            ));
            assert!(matches!(
                decide(Some("2^28"), partial(host_ram, working_set)),
                Decision::Refuse {
                    permanent: false,
                    ..
                }
            ));
        }
        assert!(matches!(
            decide(Some("2^27"), partial(Some(36 * GIB), Some(16 * GIB))),
            Decision::Start { forced: true, .. }
        ));
        match decide(Some("2^28"), partial(Some(36 * GIB), Some(16 * GIB))) {
            Decision::Refuse { message, permanent } => {
                assert!(permanent);
                assert!(message.contains("below the 24 GiB"), "{message}");
            }
            other => panic!("{other:?}"),
        }
        // Unforced, no reading: transient, unless D2 already refuses.
        assert!(matches!(
            decide(None, partial(Some(36 * GIB), None)),
            Decision::Refuse {
                permanent: false,
                ..
            }
        ));
        assert!(matches!(
            decide(None, partial(Some(16 * GIB), None)),
            Decision::Refuse {
                permanent: true,
                ..
            }
        ));
    }

    /// The handshake (review round 2): D2, a malformed selector and the budget floor decline
    /// whatever the operator says; the best case not fitting and the ceiling decline an automatic
    /// choice but not a forced setting, as at a server start.
    #[test]
    fn the_handshake_honours_a_forced_setting() {
        // A 24 GB Mac with 2.16 GiB wired: the best case (21.84 GiB) is short of 22.25 GiB.
        let ram = 24 * GIB;
        let wired = 2 * GIB + 160 * (1 << 20);
        let best = HostMemory::best_case(ram, 16 * GIB, Some(ram - 3 * GIB), wired);
        assert!(matches!(
            sizing::never_fits(&best),
            Some(Refusal::NeverFits { .. })
        ));
        let v = |op, best: Option<&HostMemory>| handshake_verdict(op, ram, best, "test");
        for op in [None, Some("auto"), Some("")] {
            match v(op, Some(&best)) {
                Handshake::Decline(m) => assert!(m.contains("can never have"), "{m}"),
                other => panic!("{op:?}: {other:?}"),
            }
        }
        match v(Some("2^27"), Some(&best)) {
            Handshake::AdvertiseForced { setting, why } => {
                assert_eq!(setting, Setting::Pow27);
                assert!(why.contains("can never have"), "{why}");
            }
            other => panic!("{other:?}"),
        }
        // A forced 2^28 there is declined: its budget (16 GiB) is below its 24 GiB.
        match v(Some("2^28"), Some(&best)) {
            Handshake::Decline(m) => assert!(
                m.contains("SP1_METAL_TIER_SETTINGS=2^28 is set") && m.contains("below the 24 GiB"),
                "{m}"
            ),
            other => panic!("{other:?}"),
        }
        // On this Mac's best case a forced 2^28 is advertised; with so much wired that 2^28 can
        // never fit (but 2^27 can), declined with the best case's figures.
        let this = HostMemory::best_case(36 * GIB, 30_150_672_384, Some(33 * GIB), 2 * GIB);
        assert_eq!(v(Some("2^28"), Some(&this)), Handshake::Advertise);
        let wired = HostMemory::best_case(36 * GIB, 30_150_672_384, Some(33 * GIB), 12 * GIB);
        assert_eq!(sizing::never_fits(&wired), None);
        match v(Some("2^28"), Some(&wired)) {
            Handshake::Decline(m) => assert!(
                m.contains("can never have the 25.00 GiB free that the 2^28 settings need"),
                "{m}"
            ),
            other => panic!("{other:?}"),
        }
        assert_eq!(v(None, Some(&wired)), Handshake::Advertise);
        // No reading: advertised (the server start decides).
        assert_eq!(v(Some("2^28"), None), Handshake::Advertise);
        // The ceiling (19 GiB, below 2^27's 20.5 GiB group) likewise.
        let mut low = mac(36 * GIB, 30 * GIB);
        low.ceiling = Some(19 * GIB);
        let low = HostMemory::best_case(36 * GIB, low.working_set, low.ceiling, 2 * GIB);
        assert!(matches!(v(None, Some(&low)), Handshake::Decline(_)));
        assert!(matches!(
            v(Some("2^27"), Some(&low)),
            Handshake::AdvertiseForced { .. }
        ));
        // A malformed selector: declined at once, even with no reading.
        for best in [Some(&low), None] {
            match v(Some("2^29"), best) {
                Handshake::Decline(m) => assert!(m.contains("SP1_METAL_TIER_SETTINGS"), "{m}"),
                other => panic!("{other:?}"),
            }
        }
        // D2 and the budget floor: declined even when forced.
        for op in [Some("2^27"), Some("2^28")] {
            assert!(matches!(
                handshake_verdict(op, 16 * GIB, None, "test"),
                Handshake::Decline(m) if m.contains("at least 24 GB")
            ));
            let small_budget = HostMemory::best_case(36 * GIB, 4 * GIB, None, 2 * GIB);
            match v(op, Some(&small_budget)) {
                Handshake::Decline(m) => {
                    assert!(
                        m.contains("working-set budget") && m.contains("[budget test]"),
                        "{m}"
                    )
                }
                other => panic!("{other:?}"),
            }
        }
        // This Mac's best case: advertised.
        let this = HostMemory::best_case(36 * GIB, 30_150_672_384, Some(33 * GIB), 2 * GIB);
        assert_eq!(v(None, Some(&this)), Handshake::Advertise);
        assert_eq!(v(None, None), Handshake::Advertise);
    }

    /// The budget's origin names the variable that was read (review round 2: the kit's RISC Zero
    /// cap, `RISC0_METAL_MAX_WORKING_SET_BYTES=4G`, declined SP1 under a message naming only the
    /// SP1 variable).
    #[test]
    fn the_budget_origin_names_the_variable_read() {
        let o = |p: Option<&str>, a: Option<&str>| {
            budget_origin_of(&[p.map(String::from), a.map(String::from)])
        };
        assert_eq!(o(None, None), "this Mac's recommendedMaxWorkingSetSize");
        let alias = o(None, Some("4G"));
        assert!(
            alias.contains("RISC0_METAL_MAX_WORKING_SET_BYTES=4G")
                && alias.contains("set SP1_METAL_MAX_WORKING_SET_BYTES"),
            "{alias}"
        );
        assert_eq!(
            o(Some("20G"), Some("4G")),
            "read from SP1_METAL_MAX_WORKING_SET_BYTES=20G"
        );
        // A malformed primary falls through to the alias, as the server's rule does.
        assert!(o(Some("lots"), Some("4G")).contains("RISC0_METAL"));
        assert_eq!(
            o(Some("lots"), None),
            "this Mac's recommendedMaxWorkingSetSize"
        );
        let msg = refusal_message(
            &Refusal::WorkingSetTooSmall {
                working_set: 4 * GIB,
            },
            &alias,
        );
        assert!(msg.contains("4.00 GiB") && msg.contains("RISC0_METAL_MAX_WORKING_SET_BYTES=4G"));
    }

    // ---- ZS3d ----

    fn st(adapter: Option<Adapter>) -> State {
        State {
            chosen: None,
            cpu_prover_coming: false,
            adapter,
            applied: None,
            upshift_deferred: 0,
            reason: "why".into(),
            state_file: None,
            written_at: None,
            write_failed: false,
            busy: false,
            guest: 0,
            guest_at_2p27: false,
        }
    }

    /// The adaptation's clock is monotonic and Unix-aligned at its start; the samples, the cap at
    /// server starts and the heartbeat use it, never the wall clock (fix round 1: a wall-clock step
    /// or a sleep used to satisfy the up hold and the dwell in one sample).
    #[test]
    fn the_adaptation_runs_on_the_monotonic_clock() {
        let a = clock();
        let b = clock();
        assert!(b >= a);
        assert!(now_unix().abs_diff(a) < Duration::from_secs(60));
        let src = include_str!("metal_tier.rs");
        let body = |name: &str| {
            let f = src.split_once(&format!("\nfn {name}(")).unwrap().1;
            f[..f.find("\n}\n").unwrap()].to_string()
        };
        assert!(body("adapt_sample").contains("let at = clock();"));
        assert!(body("apply_level").contains("let at = clock();"));
        assert!(!body("adapt_sample").contains("now_unix()"));
        assert!(!body("apply_level").contains("now_unix()"));
        // The wall clock only for the record's Unix times.
        assert!(body("write_record").contains("adapter.record(at, now_unix(),"));
    }

    /// ZS11 fix round 2: the state file's temporary is this user's only, and a planted symlink at
    /// its name is removed, not followed.
    #[test]
    fn the_state_file_is_written_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("zkminer-zs11-private-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        std::fs::write(&target, "keep").unwrap();
        let tmp = dir.join("x.tmp-1");
        std::os::unix::fs::symlink(&target, &tmp).unwrap();
        write_private(&tmp, b"line\n").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        let meta = std::fs::symlink_metadata(&tmp).unwrap();
        assert!(meta.file_type().is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// ZS11 fix round 1: a refusal as paused is marked for the dispatcher, a decline never.
    #[test]
    fn a_refusal_as_paused_is_never_a_decline() {
        let paused = paused_message("test");
        assert!(refused_as_paused(&paused));
        let declined = format!(
            "{}: {paused}",
            zkminer_prover_protocol::types::WORKER_DECLINED
        );
        assert!(!refused_as_paused(&declined));
        // Fix round 2: any other failure is the worker's error, whatever the level is now.
        assert!(!refused_as_paused("sp1-gpu-server exited during Setup"));
    }

    /// ZS11 fix round 1, KS1D D1: a sample while RISC Zero holds the Apple GPU goes to the adapter
    /// marked `risc0_busy` (which leaves it unjudged unless the pressure is critical:
    /// `sp1_metal_adapt`'s tests), and the busy marker is read before the state lock is taken.
    #[test]
    fn a_sample_during_risc0_work_is_marked_for_the_adapter() {
        let src = include_str!("metal_tier.rs");
        let f = src.split_once("\nfn adapt_sample(").unwrap().1;
        let f = &f[..f.find("\n}\n").unwrap()];
        let busy = f
            .find("let risc0_work = crate::metal_coexist::gpu_busy();")
            .expect("reads the marker");
        assert!(busy < f.find("let mut st = state();").unwrap());
        let marked = f
            .find("risc0_busy: risc0_work.is_some(),")
            .expect("tells the adapter");
        assert!(marked < f.find("a.observe(&sample)").unwrap());
        // No sample is dropped before the adapter sees it.
        assert!(!f[..f.find("a.observe(&sample)").unwrap()].contains("risc0_work.is_some() {"));
    }

    /// A proof marks the samples busy for exactly as long as it runs.
    #[test]
    fn a_proof_marks_the_samples_busy() {
        assert!(!state().busy);
        {
            let _p = proof_running();
            assert!(state().busy);
        }
        assert!(!state().busy);
    }

    /// The level caps the rule's choice, a pause refuses (transient), a transient refusal pauses,
    /// and with no adapter (off, or an operator's forced setting) nothing changes.
    #[test]
    fn the_level_caps_and_pauses_server_starts() {
        let start = |setting, forced| Decision::Start { setting, forced };
        let mut off = st(None);
        assert_eq!(
            apply_level(&mut off, start(Setting::Pow28, false)),
            start(Setting::Pow28, false)
        );
        let mut on = st(Some(Adapter::new(adapt::Config::DEFAULT)));
        // The first start sets the level.
        assert_eq!(
            apply_level(&mut on, start(Setting::Pow28, false)),
            start(Setting::Pow28, false)
        );
        assert_eq!(
            on.adapter.as_ref().unwrap().level(),
            Some(Level::Run(Setting::Pow28))
        );
        // A start that found only 2^27 lowers it; a later 2^28 choice is capped at 2^27.
        apply_level(&mut on, start(Setting::Pow27, false));
        assert_eq!(
            apply_level(&mut on, start(Setting::Pow28, false)),
            start(Setting::Pow27, false)
        );
        // A forced setting is never capped (the adaptation is off for it anyway).
        assert_eq!(
            apply_level(&mut on, start(Setting::Pow28, true)),
            start(Setting::Pow28, true)
        );
        // A transient refusal pauses; then every start is refused, transiently, naming the pause.
        let refuse = Decision::Refuse {
            message: "short".into(),
            permanent: false,
        };
        // ZS11 fix round 2: the refusal that pauses names the pause too (`refused_as_paused`
        // decides by the message alone).
        match apply_level(&mut on, refuse.clone()) {
            Decision::Refuse {
                message,
                permanent: false,
            } => assert!(
                message.starts_with("short; ") && refused_as_paused(&message),
                "{message}"
            ),
            other => panic!("{other:?}"),
        }
        assert_eq!(on.adapter.as_ref().unwrap().level(), Some(Level::Paused));
        // Refused again while paused: the message says so.
        match apply_level(&mut on, refuse.clone()) {
            Decision::Refuse {
                message,
                permanent: false,
            } => assert!(
                message.starts_with("short; ") && message.contains("paused for memory"),
                "{message}"
            ),
            other => panic!("{other:?}"),
        }
        match apply_level(&mut on, start(Setting::Pow27, false)) {
            Decision::Refuse {
                message,
                permanent: false,
            } => {
                assert!(message.contains("paused for memory"), "{message}")
            }
            other => panic!("{other:?}"),
        }
        // A permanent refusal does not pause (the worker declines SP1 instead).
        let mut on = st(Some(Adapter::new(adapt::Config::DEFAULT)));
        let decline = Decision::Refuse {
            message: "D2".into(),
            permanent: true,
        };
        assert_eq!(apply_level(&mut on, decline.clone()), decline);
        assert_eq!(on.adapter.as_ref().unwrap().level(), None);
    }

    /// What the worker loop does for each level against the running server: a downshift restarts
    /// at once, also before a job; an upshift only when idle; a pause ends the server; the end of a
    /// pause prewarms; each level is acted on once.
    #[test]
    fn the_steps_between_jobs() {
        let (p27, p28) = (Level::Run(Setting::Pow27), Level::Run(Setting::Pow28));
        let (s27, s28) = (Some(Setting::Pow27), Some(Setting::Pow28));
        let restart = |s: &Option<Step>| matches!(s, Some(Step::Restart(_)));
        // Downshift: before a job too.
        for urgent in [false, true] {
            let (s, a) = step_for(p27, Some(p28), s28, true, urgent, "r");
            assert!(restart(&s), "{s:?}");
            assert_eq!(a, Some(p27));
        }
        // Upshift: idle only; deferred (not marked acted on) before a job.
        let (s, a) = step_for(p28, Some(p27), s27, true, true, "r");
        assert_eq!((s, a), (None, Some(p27)));
        let (s, a) = step_for(p28, Some(p27), s27, true, false, "r");
        assert!(
            matches!(&s, Some(Step::Restart(w)) if w.starts_with("upshift 2^27 -> 2^28")),
            "{s:?}"
        );
        assert_eq!(a, Some(p28));
        // Acted on once.
        assert_eq!(
            step_for(p28, Some(p28), s27, true, false, "r"),
            (None, Some(p28))
        );
        // Pause: the server ends; without a server nothing to do.
        let (s, _) = step_for(Level::Paused, Some(p27), s27, true, true, "r");
        assert!(matches!(s, Some(Step::Retire(_))), "{s:?}");
        assert_eq!(
            step_for(Level::Paused, Some(p27), None, false, false, "r"),
            (None, Some(Level::Paused))
        );
        // The pause ends: prewarm when no server is up; nothing when one already is.
        let (s, _) = step_for(p27, Some(Level::Paused), None, false, false, "r");
        assert!(matches!(s, Some(Step::Prewarm(_))), "{s:?}");
        assert_eq!(
            step_for(p27, Some(Level::Paused), None, true, false, "r").0,
            None
        );
        // No server running (per-job, or a prewarm that has not chosen yet): the cap does it.
        assert_eq!(step_for(p27, Some(p28), None, true, false, "r").0, None);
        // The running setting already at the level: nothing.
        assert_eq!(step_for(p27, None, s27, true, false, "r").0, None);
    }

    /// Fix round 2: an upshift waits for an idle moment for at most `UPSHIFT_MAX_DEFERRED_JOBS`
    /// jobs, then is applied before the next one; a downshift never waits; idle resets the count.
    #[test]
    fn an_upshift_is_deferred_for_a_bounded_number_of_jobs() {
        let (p27, p28) = (Level::Run(Setting::Pow27), Level::Run(Setting::Pow28));
        let s27 = Some(Setting::Pow27);
        let mut applied = Some(p27);
        let mut deferred = 0;
        let mut jobs = 0;
        loop {
            let (s, a, d) = step_bounded(p28, applied, s27, true, true, deferred, "r");
            jobs += 1;
            applied = a;
            deferred = d;
            if s.is_some() {
                assert!(
                    matches!(&s, Some(Step::Restart(w)) if w.starts_with("upshift")),
                    "{s:?}"
                );
                break;
            }
            assert!(jobs <= UPSHIFT_MAX_DEFERRED_JOBS, "never applied");
        }
        assert_eq!(jobs, UPSHIFT_MAX_DEFERRED_JOBS + 1);
        assert_eq!((applied, deferred), (Some(p28), 0));
        // An idle tick applies it at once and resets the count.
        let (s, a, d) = step_bounded(p28, Some(p27), s27, true, false, 2, "r");
        assert!(s.is_some() && a == Some(p28) && d == 0);
        // A downshift before a job is not counted as deferred.
        let (s, _, d) = step_bounded(p27, Some(p28), Some(Setting::Pow28), true, true, 0, "r");
        assert!(s.is_some() && d == 0);
    }

    /// Fix round 2: an inherited pause with no server is the loop's applied state, so its end
    /// prewarms; anything else leaves it to the first server start.
    #[test]
    fn an_inherited_pause_ends_with_a_prewarm() {
        let p27 = Level::Run(Setting::Pow27);
        let applied = inherited_applied(Some(Level::Paused), None);
        assert_eq!(applied, Some(Level::Paused));
        let (s, _) = step_for(p27, applied, None, false, true, "r");
        assert!(matches!(s, Some(Step::Prewarm(_))), "{s:?}");
        assert_eq!(inherited_applied(Some(p27), None), None);
        assert_eq!(
            inherited_applied(Some(Level::Paused), Some(Setting::Pow27)),
            None
        );
        assert_eq!(inherited_applied(None, None), None);
    }
}
