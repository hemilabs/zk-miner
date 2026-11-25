//! The SP1 worker's start-time choice of the Metal server's settings (SP1 Metal port, item ZS3).
//!
//! Before the SDK starts `sp1-gpu-server-metal` (`build_prover`, after the orphan reaper has
//! returned, so a dying orphan's memory is not counted as free), the worker reads what the Mac has
//! available now ([`read_host_memory`]), applies the shared rule
//! (`sp1_metal_sizing::choose`: 2^28 if its peak plus the 3 GiB reserve fits, else 2^27, else a
//! refusal; below 24 GB always a refusal) and passes the result to the server through the fork's
//! selector, `SP1_METAL_TIER_SETTINGS` (item Z0), which the server inherits from this process and
//! reads once at Setup. It logs the choice and every figure it was made from.
//!
//! What the worker reads, and where from:
//! - available memory: `host_statistics64(HOST_VM_INFO64)` free + inactive pages times
//!   `hw.pagesize`, the figure the SP1 fork's V2 reads on macOS (`gnark-ffi` `macos_host::available`);
//! - the server's working-set budget: the Metal device's `recommendedMaxWorkingSetSize` (through
//!   the Objective-C runtime, no crate), or `SP1_METAL_MAX_WORKING_SET_BYTES` /
//!   `RISC0_METAL_MAX_WORKING_SET_BYTES` capped at it, the server's own rule;
//! - what the RISC Zero workers hold: the `phys_footprint` of every process group led by this user's
//!   `zkminer-prove-risc0` (the dispatcher spawns each worker as a group leader);
//! - the worker's footprint ceiling (`ZKMINER_WORKER_MAX_FOOTPRINT_BYTES`, ZS2's guard).
//!
//! `ZKMINER_SP1_METAL_AVAILABLE_BYTES` and `ZKMINER_SP1_METAL_HOST_RAM_BYTES` replace the first and
//! the RAM figure, to try the choice on one Mac. An operator's own `SP1_METAL_TIER_SETTINGS=2^27` or
//! `2^28` forces that setting (logged, with a warning when it does not fit); `auto` or unset lets the
//! worker choose.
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

/// The words of `vm_statistics64` up to and including `inactive_count`: the kernel must have written
/// at least these for the figure to be used.
const VM_STATS_MIN_WORDS: u32 = 3;

/// Mach's free + inactive pages, in bytes: what macOS can hand out without compressing or swapping
/// (`vm_stat`'s "Pages free" + "Pages speculative" + "Pages inactive"; `free_count` already holds
/// the speculative pages). `None` if the call fails.
pub(crate) fn mach_available_bytes() -> Option<u64> {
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
    let (free, inactive) = (stats.free_count, stats.inactive_count);
    Some((u64::from(free) + u64::from(inactive)).saturating_mul(page))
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

// ---- RISC Zero workers ----

/// The executable name of the RISC Zero worker (one per GPU slot, each its own process group).
const RISC0_WORKER_NAME: &str = "zkminer-prove-risc0";

/// The summed `phys_footprint` of this user's RISC Zero worker groups now: every process of each
/// group that a `zkminer-prove-risc0` leads, or the worker and its descendants when it leads none
/// (started from a shell).
pub(crate) fn risc0_held_bytes() -> u64 {
    use crate::macos_procs as procs;
    // SAFETY: no preconditions.
    let uid = unsafe { libc::getuid() };
    let mut groups: Vec<i32> = Vec::new();
    let mut total = 0u64;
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
            if let Some((now, _)) = procs::pid_footprint(member) {
                total = total.saturating_add(now);
            }
        }
    }
    total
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

/// The Mac's memory now, for `sizing::choose`. `None` when a figure that cannot be replaced is
/// unknown (no Metal device, or Mach's statistics fail).
pub(crate) fn read_host_memory() -> Option<HostMemory> {
    let host_ram = env_bytes(sizing::HOST_RAM_ENV).or_else(|| sysctl_u64("hw.memsize"))?;
    let available = env_bytes(sizing::AVAILABLE_ENV).or_else(mach_available_bytes)?;
    let [primary, alias] = sizing::MAX_WORKING_SET_ENVS.map(|k| std::env::var(k).ok());
    let working_set = sizing::working_set_budget(
        recommended_working_set()?,
        primary.as_deref(),
        alias.as_deref(),
    );
    Some(HostMemory {
        host_ram,
        available,
        working_set,
        risc0_held: risc0_held_bytes(),
        own_server_held: 0,
        ceiling: crate::macos_procs::ceiling(),
    })
}

/// D2 at the handshake: why this Mac is refused for its installed RAM alone, if it is. Reads only
/// `hw.memsize` (or [`sizing::HOST_RAM_ENV`]), touching no GPU.
pub(crate) fn host_ram_refusal() -> Option<String> {
    let host_ram = env_bytes(sizing::HOST_RAM_ENV).or_else(|| sysctl_u64("hw.memsize"))?;
    (host_ram < sizing::MIN_HOST_RAM_BYTES).then(|| Refusal::HostTooSmall { host_ram }.message())
}

/// `SP1_METAL_TIER_SETTINGS` as the operator set it, read before this worker first sets it itself.
fn operator_setting() -> &'static Option<String> {
    static VALUE: OnceLock<Option<String>> = OnceLock::new();
    VALUE.get_or_init(|| std::env::var(sizing::TIER_SETTINGS_ENV).ok())
}

/// One line with every figure, for the log.
pub(crate) fn describe(m: &HostMemory) -> String {
    let gib = |b: u64| b as f64 / sizing::GIB as f64;
    format!(
        "RAM {:.2} GiB, available {:.2} GiB (free + inactive), RISC Zero workers {:.2} GiB, usable \
         {:.2} GiB, working set {:.2} GiB, footprint ceiling {}; need 2^28 {:.2} GiB, 2^27 {:.2} \
         GiB (peak + {:.0} GiB reserve)",
        gib(m.host_ram),
        gib(m.available),
        gib(m.risc0_held),
        gib(m.usable()),
        gib(m.working_set),
        m.ceiling
            .map(|c| format!("{:.2} GiB", gib(c)))
            .unwrap_or_else(|| "none".into()),
        gib(sizing::need_bytes(Setting::Pow28, m.working_set, 0)),
        gib(sizing::need_bytes(Setting::Pow27, m.working_set, 0)),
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
        // Without a reading the worker cannot apply the rule. An operator's forced setting still
        // runs; otherwise the smaller setting, which the server's own floor still guards: the
        // same as a start with no selection, minus the risk of 2^28.
        return Decision::Start {
            setting: forced.unwrap_or(Setting::Pow27),
            forced: forced.is_some(),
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

/// At a server start (`build_prover`): read the Mac, decide, log it, and on a start set
/// `SP1_METAL_TIER_SETTINGS` for the server the SDK is about to spawn. `Err` is the message to
/// refuse with, already prefixed with `WORKER_DECLINED` when the refusal is permanent.
pub(crate) fn choose_for_server_start() -> Result<Setting, String> {
    let operator = operator_setting().as_deref();
    let memory = read_host_memory();
    match &memory {
        Some(m) => tracing::info!("SP1 Metal memory: {}", describe(m)),
        None => tracing::warn!(
            "SP1 Metal memory: could not read this Mac's available memory or its Metal working set"
        ),
    }
    match decide(operator, memory.as_ref()) {
        Decision::Start { setting, forced } => {
            let fits = memory.as_ref().map(|m| sizing::choose(m, 0));
            if forced {
                if let Some(Ok(chosen)) = fits.filter(|f| f.as_ref().ok() != Some(&setting)) {
                    tracing::warn!(
                        "SP1 Metal: {}={} set by the operator, where the memory now would choose {}",
                        sizing::TIER_SETTINGS_ENV,
                        setting.selector(),
                        chosen.selector()
                    );
                } else if let Some(Err(r)) = fits {
                    tracing::warn!(
                        "SP1 Metal: {}={} set by the operator, although {}",
                        sizing::TIER_SETTINGS_ENV,
                        setting.selector(),
                        r.message()
                    );
                }
            }
            let peak = memory
                .as_ref()
                .map(|m| setting.peak_bytes(m.working_set) as f64 / sizing::GIB as f64);
            tracing::info!(
                "SP1 Metal: starting the server with {}={} ({}{})",
                sizing::TIER_SETTINGS_ENV,
                setting.selector(),
                if forced {
                    "forced by the operator"
                } else if memory.is_some() {
                    "chosen from the memory available now"
                } else {
                    "the smaller setting, as the memory could not be read"
                },
                peak.map(|p| format!(", measured group peak {p:.2} GiB"))
                    .unwrap_or_default(),
            );
            // SAFETY: the server is spawned by the SDK after this, from this thread, and inherits
            // the environment. No other thread of this worker reads or writes the environment while
            // it runs (the footprint guard read its ceiling at start).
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
        // No reading: the smaller setting, or the operator's.
        assert_eq!(decide(None, None), start(Setting::Pow27, false));
        assert_eq!(decide(Some("2^28"), None), start(Setting::Pow28, true));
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
        let line = describe(&HostMemory {
            host_ram: ram,
            available,
            working_set: ws,
            risc0_held: risc0_held_bytes(),
            own_server_held: 0,
            ceiling: None,
        });
        assert!(line.contains("need 2^28 23.75 GiB"), "{line}");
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
        // This Mac (36 GB) is not refused.
        if std::env::var_os(sizing::HOST_RAM_ENV).is_none() {
            assert_eq!(host_ram_refusal(), None);
        }
        let r = Refusal::HostTooSmall { host_ram: 16 * GIB }.message();
        assert!(r.contains("D2"), "{r}");
    }
}
