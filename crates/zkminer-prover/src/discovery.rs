//! Worker binary discovery.
//!
//! Searches for prover worker binaries (`zkminer-prove-{backend}`) in a priority order:
//! 1. Explicit paths from config
//! 2. Configured search directories
//! 3. `~/.zkminer/provers/`
//! 4. Sibling directory of the main binary (finds cargo target dir during development)
//! 5. `$PATH`
//!
//! For each backend, GPU-suffixed variants are searched first:
//!   `zkminer-prove-{backend}-cuda`  → gpu_tag = "cuda"
//!   `zkminer-prove-{backend}-rocm`  → gpu_tag = "rocm"
//!   `zkminer-prove-{backend}-intel` → gpu_tag = "intel"
//!   `zkminer-prove-{backend}-metal` → gpu_tag = "metal" (macOS, Apple silicon)
//!   `zkminer-prove-{backend}`       → gpu_tag = "generic"
//!
//! GPU binaries are auto-expanded: one worker entry per detected physical GPU of that vendor.
//! For example, a `-cuda` binary with 2 NVIDIA GPUs produces two `DiscoveredWorker` entries.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use zkminer_prover_protocol::{BACKEND_OPENVM, BACKEND_RISC0, BACKEND_SP1};

/// All known backend names.
const ALL_BACKENDS: &[&str] = &[BACKEND_RISC0, BACKEND_SP1, BACKEND_OPENVM];

/// GPU variant suffixes to search, in order. "generic" means no suffix.
const GPU_TAGS: &[&str] = &["cuda", "rocm", "intel", "metal", "generic"];

/// A detected physical GPU.
#[derive(Debug, Clone)]
pub struct DetectedGpu {
    /// "cuda", "rocm", "intel" or "metal"
    pub gpu_tag: String,
    /// Sequential index within vendor (0, 1, ...)
    pub device_index: u32,
    /// PCI bus ID, e.g. "0000:01:00.0" — used for *_VISIBLE_DEVICES. An Apple GPU is not on PCI
    /// and gets the stable pseudo id [`APPLE_GPU_PSEUDO_BUS_ID`].
    pub pci_bus_id: String,
    /// Human-readable GPU name
    pub name: String,
    /// CUDA compute capability as `(major, minor)`, e.g. `(12, 0)` for Blackwell, or `None` if it
    /// could not be read. Needed because some backends are broken on specific architectures in a way
    /// VRAM and model name cannot express — see `backend_broken_on_compute_cap`.
    pub compute_cap: Option<(u32, u32)>,
}

/// A discovered worker binary.
#[derive(Debug, Clone)]
pub struct DiscoveredWorker {
    pub backend: String,
    /// GPU variant: "cuda", "rocm", "intel", "metal", or "generic".
    pub gpu_tag: String,
    /// Device index within vendor (None for "generic" or explicit binaries).
    pub device_index: Option<u32>,
    /// PCI bus ID for GPU pinning (None for "generic" or explicit binaries).
    pub pci_bus_id: Option<String>,
    /// Human-readable GPU name (None for "generic" or explicit binaries).
    pub gpu_name: Option<String>,
    /// CUDA compute capability of the card, when known. Carried so the dispatcher can refuse a
    /// backend that is known to fault on this architecture — see `backend_broken_on_compute_cap` —
    /// or whose binary carries no GPU code this card can run — see `gpu_code_binary`.
    pub compute_cap: Option<(u32, u32)>,
    pub path: PathBuf,
}

/// Binary name for a given backend and GPU tag.
fn worker_binary_name(backend: &str, gpu_tag: &str) -> String {
    if gpu_tag == "generic" {
        format!("zkminer-prove-{backend}")
    } else {
        format!("zkminer-prove-{backend}-{gpu_tag}")
    }
}

/// Detect all physical GPUs (NVIDIA + AMD + Intel, and Apple on macOS).
pub fn detect_all_gpus() -> Vec<DetectedGpu> {
    detect_all_gpus_with(&HashMap::new(), &[], &|_| {})
}

/// `detect_all_gpus`, also looking for the HIP probe (see `detect_amd_gpus_windows`) where
/// `discover_workers` looks for worker binaries: `explicit_binaries` and `search_dirs`. `report` is
/// told which vendor it is checking.
fn detect_all_gpus_with(
    explicit_binaries: &HashMap<String, PathBuf>,
    search_dirs: &[PathBuf],
    report: &dyn Fn(&str),
) -> Vec<DetectedGpu> {
    let mut gpus = Vec::new();

    report("Looking for NVIDIA GPUs");
    let nvidia = detect_nvidia_gpus();
    if !nvidia.is_empty() {
        let names: Vec<_> = nvidia
            .iter()
            .map(|g| format!("[{}] {} ({})", g.device_index, g.name, g.pci_bus_id))
            .collect();
        tracing::info!(
            "Detected {} NVIDIA GPU(s): {}",
            nvidia.len(),
            names.join(", ")
        );
        gpus.extend(nvidia);
    }

    report("Looking for AMD GPUs");
    #[cfg(windows)]
    let mut amd = detect_amd_gpus_windows(explicit_binaries, search_dirs);
    #[cfg(not(windows))]
    let mut amd = {
        let _ = (explicit_binaries, search_dirs);
        detect_amd_gpus()
    };
    apply_gpu_name_filter(&mut amd, "AMD");
    if !amd.is_empty() {
        let names: Vec<_> = amd
            .iter()
            .map(|g| format!("[{}] {} ({})", g.device_index, g.name, g.pci_bus_id))
            .collect();
        tracing::info!("Detected {} AMD GPU(s): {}", amd.len(), names.join(", "));
        #[cfg(unix)]
        warn_if_inaccessible(&[Path::new("/dev/kfd")], "AMD");
        gpus.extend(amd);
    }

    report("Looking for Intel GPUs");
    let (mut intel, other_intel) = detect_intel_gpus();
    if !intel.is_empty() {
        number_intel_gpus_by_level_zero(&mut intel, other_intel, explicit_binaries, search_dirs);
        // After the numbering: a card keeps the Level Zero index its pin selects it by.
        apply_gpu_name_filter(&mut intel, "Intel");
    }
    if !intel.is_empty() {
        let names: Vec<_> = intel
            .iter()
            .map(|g| format!("[{}] {} ({})", g.device_index, g.name, g.pci_bus_id))
            .collect();
        tracing::info!(
            "Detected {} Intel GPU(s): {}",
            intel.len(),
            names.join(", ")
        );
        // Unix's device nodes (on Windows `/dev/dri` would be a folder at the current drive's root).
        #[cfg(unix)]
        let render_nodes: Vec<PathBuf> = std::fs::read_dir("/dev/dri")
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("renderD"))
            .map(|e| e.path())
            .collect();
        #[cfg(unix)]
        let render_nodes: Vec<&Path> = render_nodes.iter().map(PathBuf::as_path).collect();
        #[cfg(unix)]
        warn_if_inaccessible(&render_nodes, "Intel");
        gpus.extend(intel);
    }

    #[cfg(target_os = "macos")]
    {
        let mut apple = detect_apple_gpus();
        apply_gpu_name_filter(&mut apple, "Apple");
        if !apple.is_empty() {
            let names: Vec<_> = apple
                .iter()
                .map(|g| format!("[{}] {} ({})", g.device_index, g.name, g.pci_bus_id))
                .collect();
            tracing::info!(
                "Detected {} Apple GPU(s): {}",
                apple.len(),
                names.join(", ")
            );
            gpus.extend(apple);
        }
    }

    gpus
}

/// The pseudo PCI bus id of the Apple GPU. Apple silicon's GPU sits on the SoC, not on PCI, but
/// everything downstream (benchmark rows' `pci_bus_id`, cache migration, the dashboard) keys a card
/// by this string, so it must be non-empty and stable across runs. It contains no `:`, so
/// `normalize_pci_bus_id` leaves it alone and it can never equal a real bus id.
pub const APPLE_GPU_PSEUDO_BUS_ID: &str = "apple-gpu0";

/// Detect the Apple silicon GPU on macOS: exactly one, device index 0, which is the device
/// `MTLCreateSystemDefaultDevice` returns and the only one the risc0 Metal HAL drives.
///
/// `system_profiler SPDisplaysDataType -json` names it (bounded by `GPU_TOOL_TIMEOUT` like
/// `nvidia-smi` and `rocm-smi`; it took 0.16 s on an M5 Max). If that does not answer, the SoC's
/// brand string (`sysctl machdep.cpu.brand_string`, e.g. "Apple M5 Max") is the same name, since the
/// GPU is part of the chip. An Intel Mac reports neither as Apple and gets no entry: the Metal port
/// targets Apple silicon only. No compute capability: that is a CUDA notion.
#[cfg(target_os = "macos")]
fn detect_apple_gpus() -> Vec<DetectedGpu> {
    let (outcome, stdout) = zkminer_prover_protocol::proc::output_with_timeout_capturing_stdout(
        std::process::Command::new("system_profiler").args(["SPDisplaysDataType", "-json"]),
        GPU_TOOL_TIMEOUT,
        1024 * 1024,
    );
    let from_profiler = if matches!(
        outcome,
        zkminer_prover_protocol::proc::Outcome::Ran { success: true, .. }
    ) {
        if let Some(cores) = apple_gpu_cores_from_profiler_json(&stdout) {
            let _ = APPLE_GPU_CORES.set(cores);
        }
        apple_gpu_name_from_profiler_json(&stdout)
    } else {
        tracing::warn!(
            "system_profiler did not answer ({}); naming the Apple GPU after the chip",
            outcome.describe()
        );
        None
    };
    let name = from_profiler.or_else(|| {
        crate::memory::sysctl_string("machdep.cpu.brand_string").filter(|b| b.starts_with("Apple"))
    });
    match name {
        Some(name) => vec![apple_gpu(name)],
        None => Vec::new(),
    }
}

/// Where the owner-activity reading comes from (W7-M10), so the tier logic can be tested with a
/// fake one. [`MacOwnerSource`] is the real one.
pub trait OwnerSource {
    /// Time since the last keyboard, mouse or trackpad input.
    fn hid_idle(&self) -> Option<std::time::Duration>;
    /// Whether the main display is asleep.
    fn display_asleep(&self) -> Option<bool>;
    /// On battery power.
    fn on_battery(&self) -> Option<bool>;
    /// Low Power Mode.
    fn low_power_mode(&self) -> Option<bool>;
}

/// One owner reading from `source`.
pub fn read_owner(source: &dyn OwnerSource) -> crate::metal_sizing::OwnerReading {
    crate::metal_sizing::OwnerReading {
        hid_idle: source.hid_idle(),
        display_asleep: source.display_asleep(),
        on_battery: source.on_battery(),
        low_power_mode: source.low_power_mode(),
    }
}

/// The owner reading of this Mac now ([`MacOwnerSource`]); all `None` off macOS.
pub fn owner_reading() -> crate::metal_sizing::OwnerReading {
    read_owner(&MacOwnerSource)
}

/// W7-M11: this host's power state now, in the form a worker's benchmark entry carries it
/// (`BenchmarkEntry::power_state`): Low Power Mode, battery, `NSProcessInfo.thermalState`. All
/// `None` off macOS. `benchmark::load_cached_benchmark` compares it with a cached suite's marks.
pub fn host_power_state() -> zkminer_prover_protocol::BenchPowerState {
    #[cfg(target_os = "macos")]
    {
        zkminer_prover_protocol::BenchPowerState {
            low_power_mode: mac_owner::low_power_mode(),
            on_battery: mac_owner::on_battery(),
            thermal: mac_owner::thermal_state(),
        }
    }
    #[cfg(windows)]
    {
        zkminer_prover_protocol::types::windows_power_state().unwrap_or_default()
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        zkminer_prover_protocol::BenchPowerState::default()
    }
}

/// The real owner-activity source. Every probe works as an ordinary user, with no entitlement and
/// no sudo:
/// - IOKit `IOHIDSystem`'s `HIDIdleTime` (nanoseconds since the last HID event; what `ioreg -c
///   IOHIDSystem` prints);
/// - CoreGraphics `CGDisplayIsAsleep(CGMainDisplayID())`;
/// - IOKit's power-source type ("Battery Power"), as M9's worker power guard reads it;
/// - `NSProcessInfo.isLowPowerModeEnabled` (macOS 12+), as M9's power guard reads it.
pub struct MacOwnerSource;

#[cfg(not(target_os = "macos"))]
impl OwnerSource for MacOwnerSource {
    fn hid_idle(&self) -> Option<std::time::Duration> {
        None
    }
    fn display_asleep(&self) -> Option<bool> {
        None
    }
    fn on_battery(&self) -> Option<bool> {
        None
    }
    fn low_power_mode(&self) -> Option<bool> {
        None
    }
}

#[cfg(target_os = "macos")]
mod mac_owner {
    use std::ffi::{c_char, c_void, CStr};

    type CFTypeRef = *const c_void;

    #[link(name = "IOKit", kind = "framework")]
    extern "C" {
        fn IOServiceMatching(name: *const c_char) -> *mut c_void;
        fn IOServiceGetMatchingService(main_port: u32, matching: *mut c_void) -> u32;
        fn IORegistryEntryCreateCFProperty(
            entry: u32,
            key: CFTypeRef,
            allocator: CFTypeRef,
            options: u32,
        ) -> CFTypeRef;
        fn IOObjectRelease(object: u32) -> i32;
        fn IOPSCopyPowerSourcesInfo() -> CFTypeRef;
        fn IOPSGetProvidingPowerSourceType(blob: CFTypeRef) -> CFTypeRef;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFStringCreateWithCString(alloc: CFTypeRef, s: *const c_char, enc: u32) -> CFTypeRef;
        fn CFStringGetCString(s: CFTypeRef, buf: *mut c_char, size: isize, enc: u32) -> u8;
        fn CFRelease(cf: CFTypeRef);
        fn CFGetTypeID(cf: CFTypeRef) -> usize;
        fn CFNumberGetTypeID() -> usize;
        fn CFDataGetTypeID() -> usize;
        fn CFNumberGetValue(number: CFTypeRef, the_type: isize, out: *mut c_void) -> u8;
        fn CFDataGetLength(data: CFTypeRef) -> isize;
        fn CFDataGetBytePtr(data: CFTypeRef) -> *const u8;
    }
    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGMainDisplayID() -> u32;
        fn CGDisplayIsAsleep(display: u32) -> u32;
    }
    #[link(name = "Foundation", kind = "framework")]
    extern "C" {
        // Referenced so Foundation (NSProcessInfo) is linked and loaded.
        static NSFoundationVersionNumber: f64;
    }
    #[link(name = "objc")]
    extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
    }

    const UTF8: u32 = 0x0800_0100;
    const K_CF_NUMBER_SINT64: isize = 4;

    /// `HIDIdleTime` of IOHIDSystem, in nanoseconds.
    pub fn hid_idle_ns() -> Option<u64> {
        // SAFETY: IOKit registry API. `IOServiceGetMatchingService` consumes the matching dict;
        // the service and the property are released here (Create/Copy rule).
        unsafe {
            let matching = IOServiceMatching(c"IOHIDSystem".as_ptr());
            if matching.is_null() {
                return None;
            }
            let service = IOServiceGetMatchingService(0, matching);
            if service == 0 {
                return None;
            }
            let key = CFStringCreateWithCString(std::ptr::null(), c"HIDIdleTime".as_ptr(), UTF8);
            let prop = if key.is_null() {
                std::ptr::null()
            } else {
                IORegistryEntryCreateCFProperty(service, key, std::ptr::null(), 0)
            };
            if !key.is_null() {
                CFRelease(key);
            }
            IOObjectRelease(service);
            if prop.is_null() {
                return None;
            }
            let ty = CFGetTypeID(prop);
            let mut ns: Option<u64> = None;
            if ty == CFNumberGetTypeID() {
                let mut v: i64 = 0;
                if CFNumberGetValue(prop, K_CF_NUMBER_SINT64, (&mut v as *mut i64).cast()) != 0 {
                    ns = u64::try_from(v).ok();
                }
            } else if ty == CFDataGetTypeID() && CFDataGetLength(prop) == 8 {
                let p = CFDataGetBytePtr(prop);
                if !p.is_null() {
                    ns = Some(u64::from_ne_bytes(
                        std::slice::from_raw_parts(p, 8).try_into().ok()?,
                    ));
                }
            }
            CFRelease(prop);
            ns
        }
    }

    /// Whether the main display is asleep; `None` on a Mac with no display.
    pub fn display_asleep() -> Option<bool> {
        // SAFETY: plain CoreGraphics queries.
        unsafe {
            let d = CGMainDisplayID();
            (d != 0).then(|| CGDisplayIsAsleep(d) != 0)
        }
    }

    /// The providing power source is the battery.
    pub fn on_battery() -> Option<bool> {
        // SAFETY: IOKit power-source API; the blob is released after use, and the source-type
        // string is owned by the blob (Get rule), read before the release.
        unsafe {
            let blob = IOPSCopyPowerSourcesInfo();
            if blob.is_null() {
                return None;
            }
            let ty = IOPSGetProvidingPowerSourceType(blob);
            let mut buf = [0 as c_char; 64];
            let ok = !ty.is_null()
                && CFStringGetCString(ty, buf.as_mut_ptr(), buf.len() as isize, UTF8) != 0;
            let text = ok.then(|| CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned());
            CFRelease(blob);
            text.map(|t| t == "Battery Power")
        }
    }

    /// `[[NSProcessInfo processInfo] thermalState]` (0 nominal .. 3 critical).
    pub fn thermal_state() -> Option<u8> {
        type MsgId = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
        type MsgInt = unsafe extern "C" fn(*mut c_void, *mut c_void) -> isize;
        // SAFETY: as in `low_power_mode`: `objc_msgSend` through each message's real signature;
        // `thermalState` (macOS 10.10.3+) returns an NSInteger; the shared instance is not owned.
        unsafe {
            if NSFoundationVersionNumber <= 0.0 {
                return None;
            }
            let class = objc_getClass(c"NSProcessInfo".as_ptr());
            if class.is_null() {
                return None;
            }
            let send = objc_msgSend as unsafe extern "C" fn();
            let id: MsgId = std::mem::transmute(send);
            let int: MsgInt = std::mem::transmute(send);
            let info = id(class, sel_registerName(c"processInfo".as_ptr()));
            if info.is_null() {
                return None;
            }
            let t = int(info, sel_registerName(c"thermalState".as_ptr()));
            (0..=3).contains(&t).then_some(t as u8)
        }
    }

    /// `[[NSProcessInfo processInfo] isLowPowerModeEnabled]`, when the OS has it.
    pub fn low_power_mode() -> Option<bool> {
        type MsgId = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
        type MsgBool = unsafe extern "C" fn(*mut c_void, *mut c_void) -> bool;
        type MsgRespond = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> bool;
        // SAFETY: `objc_msgSend` is called through the function type of each message's real
        // signature (arm64 requires the cast); the shared NSProcessInfo instance is not owned.
        unsafe {
            if NSFoundationVersionNumber <= 0.0 {
                return None;
            }
            let class = objc_getClass(c"NSProcessInfo".as_ptr());
            if class.is_null() {
                return None;
            }
            let send = objc_msgSend as unsafe extern "C" fn();
            let id: MsgId = std::mem::transmute(send);
            let boolean: MsgBool = std::mem::transmute(send);
            let respond: MsgRespond = std::mem::transmute(send);
            let info = id(class, sel_registerName(c"processInfo".as_ptr()));
            if info.is_null() {
                return None;
            }
            let lpm = sel_registerName(c"isLowPowerModeEnabled".as_ptr());
            if !respond(info, sel_registerName(c"respondsToSelector:".as_ptr()), lpm) {
                return None;
            }
            Some(boolean(info, lpm))
        }
    }
}

#[cfg(target_os = "macos")]
impl OwnerSource for MacOwnerSource {
    fn hid_idle(&self) -> Option<std::time::Duration> {
        mac_owner::hid_idle_ns().map(std::time::Duration::from_nanos)
    }
    fn display_asleep(&self) -> Option<bool> {
        mac_owner::display_asleep()
    }
    fn on_battery(&self) -> Option<bool> {
        mac_owner::on_battery()
    }
    fn low_power_mode(&self) -> Option<bool> {
        mac_owner::low_power_mode()
    }
}

/// The Apple GPU's core count (`sppci_cores`), recorded when discovery ran `system_profiler`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
static APPLE_GPU_CORES: std::sync::OnceLock<u32> = std::sync::OnceLock::new();

/// This Mac's GPU core count, if discovery read it (macOS only; `None` elsewhere or before
/// discovery). Read at runtime, never assumed: the dev machine reports 32, the minimum tier 7-10
/// (PLAN 9.1). Used to scale the Metal benchmark's deadline (`dispatcher::metal_benchmark_timeout`).
pub fn apple_gpu_cores() -> Option<u32> {
    APPLE_GPU_CORES.get().copied()
}

/// `sppci_cores` of the first Apple GPU in `system_profiler SPDisplaysDataType -json` output.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn apple_gpu_cores_from_profiler_json(json: &str) -> Option<u32> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    v.get("SPDisplaysDataType")?
        .as_array()?
        .iter()
        .filter(|gpu| {
            gpu.get("spdisplays_vendor")
                .and_then(|x| x.as_str())
                .is_some_and(|v| v.to_ascii_lowercase().contains("apple"))
                || gpu
                    .get("sppci_model")
                    .and_then(|x| x.as_str())
                    .is_some_and(|m| m.starts_with("Apple"))
        })
        .find_map(|gpu| gpu.get("sppci_cores")?.as_str()?.trim().parse::<u32>().ok())
        .filter(|&c| c > 0)
}

/// The single Apple GPU entry, given its name.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn apple_gpu(name: String) -> DetectedGpu {
    DetectedGpu {
        gpu_tag: "metal".to_string(),
        device_index: 0,
        pci_bus_id: APPLE_GPU_PSEUDO_BUS_ID.to_string(),
        name,
        compute_cap: None,
    }
}

/// The name of the first Apple-made GPU in `system_profiler SPDisplaysDataType -json` output, or
/// `None` when there is none (an Intel Mac's AMD or Intel GPU is skipped) or the JSON is not the
/// expected shape. Split out so the parse is testable without a Mac.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn apple_gpu_name_from_profiler_json(json: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    v.get("SPDisplaysDataType")?
        .as_array()?
        .iter()
        .filter(|gpu| {
            let vendor = gpu.get("spdisplays_vendor").and_then(|x| x.as_str());
            let model = gpu.get("sppci_model").and_then(|x| x.as_str());
            vendor.is_some_and(|v| v.to_ascii_lowercase().contains("apple"))
                || model.is_some_and(|m| m.starts_with("Apple"))
        })
        .find_map(|gpu| {
            ["sppci_model", "_name"]
                .iter()
                .filter_map(|k| gpu.get(*k).and_then(|x| x.as_str()))
                .map(str::trim)
                .find(|n| !n.is_empty())
                .map(str::to_string)
        })
}

/// Says so, once, when this user cannot open the device nodes an AMD (`/dev/kfd`) or Intel
/// (`/dev/dri/renderD*`) worker needs. They are `root:render`, mode 0660: a desktop session's user
/// is let in by its seat, but a service, a cron job or an SSH session needs the user in `render`,
/// and without it every worker on those cards fails to start, with only the runtime's own error.
#[cfg(unix)]
fn warn_if_inaccessible(nodes: &[&Path], vendor: &str) {
    use std::os::unix::ffi::OsStrExt;
    let denied: Vec<String> = nodes
        .iter()
        .filter(|node| {
            let Ok(path) = std::ffi::CString::new(node.as_os_str().as_bytes()) else {
                return false;
            };
            // access(2) checks the real user and all its groups, as opening the node would.
            let status = unsafe { libc::access(path.as_ptr(), libc::R_OK | libc::W_OK) };
            status != 0
        })
        .map(|node| node.display().to_string())
        .collect();
    if !denied.is_empty() && denied.len() == nodes.len() {
        tracing::warn!(
            "{vendor} GPU(s) found, but this user cannot open {}: their workers will fail to \
             start. Add the user to the `render` group (`sudo usermod -aG render $USER`, then log \
             in again): a desktop session is let in, a service or SSH session is not.",
            denied.join(", ")
        );
    }
}

/// Detect NVIDIA GPUs via nvidia-smi, falling back to /proc/driver/nvidia/gpus/.
fn detect_nvidia_gpus() -> Vec<DetectedGpu> {
    // Primary: nvidia-smi
    if let Some(gpus) = detect_nvidia_via_smi() {
        return gpus;
    }
    // Fallback: /proc filesystem
    detect_nvidia_via_proc()
}

/// How long a GPU-tool query may take before we treat it as having no answer.
///
/// `nvidia-smi` and `rocm-smi` block in the driver — often in uninterruptible sleep — after an
/// Xid, a bus fall-off or an ECC remap, and `Command::output()` waits forever. Discovery runs at
/// startup, so an unbounded fork here hangs the miner before it has done anything, on exactly the
/// sick host the probes exist to characterise. (The benchmark-cache fingerprint has its own
/// budget, `NVIDIA_SMI_FINGERPRINT_TIMEOUT`, because a missing answer there costs a re-benchmark
/// rather than a delayed start.)
const GPU_TOOL_TIMEOUT: Duration = Duration::from_secs(5);

/// `detect_nvidia_via_smi`, for the live power check's skip gate.
///
/// The gate must distinguish "nvidia-smi reports cards" from "a GPU exists somehow", because the
/// /proc fallback answers the second and the test is about the first.
#[cfg(test)]
pub(crate) fn detect_nvidia_via_smi_for_test() -> Option<Vec<DetectedGpu>> {
    detect_nvidia_via_smi()
}

/// Parse nvidia-smi CSV output.
fn detect_nvidia_via_smi() -> Option<Vec<DetectedGpu>> {
    let (outcome, stdout) = zkminer_prover_protocol::proc::output_with_timeout_capturing_stdout(
        zkminer_prover_protocol::trust::nvidia_smi().args([
            "--query-gpu=index,name,pci.bus_id,compute_cap",
            "--format=csv,noheader,nounits",
        ]),
        GPU_TOOL_TIMEOUT,
        256 * 1024,
    );
    nvidia_gpus_from_smi(&outcome, &stdout)
}

/// The NVIDIA GPUs in `nvidia-smi --query-gpu=index,name,pci.bus_id,compute_cap`'s answer
/// (`outcome`, `stdout`), or `None` when it gave none to read (the caller falls back). Only a
/// whole answer (`Ran`) is read: one whose output did not all arrive (`Incomplete`) is no answer,
/// never an empty listing.
fn nvidia_gpus_from_smi(
    outcome: &zkminer_prover_protocol::proc::Outcome,
    stdout: &str,
) -> Option<Vec<DetectedGpu>> {
    if !matches!(
        outcome,
        zkminer_prover_protocol::proc::Outcome::Ran { success: true, .. }
    ) {
        // The caller falls back to /proc, which is the whole reason that fallback exists: a
        // missing answer is not evidence that there is no GPU.
        tracing::warn!("nvidia-smi did not answer ({})", outcome.describe());
        warn_of_refused_nvidia_smi();
        return None;
    }
    let mut gpus = Vec::new();
    let mut saw_nonempty_line = false;
    // Cards `ZKMINER_GPU_NAME_FILTER` left out: an empty list because of them is the operator's
    // choice, not an unparseable probe, and must not fall back to /proc (which would bring them back).
    let mut filtered_out = 0usize;

    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        saw_nonempty_line = true;
        let parts: Vec<&str> = line.splitn(4, ',').map(|s| s.trim()).collect();
        if parts.len() < 3 {
            continue;
        }
        // `compute_cap` is appended last and is optional: an older nvidia-smi omits the column, and a
        // missing capability must not stop us detecting the card.
        let compute_cap = parts.get(3).and_then(|cc| {
            let (maj, min) = cc.split_once('.')?;
            Some((maj.trim().parse().ok()?, min.trim().parse().ok()?))
        });
        let index: u32 = match parts[0].parse() {
            Ok(i) => i,
            Err(_) => continue,
        };
        let name = parts[1].to_string();
        // Optional operator override to restrict which physical GPUs are used — e.g.
        // to isolate a single card for testing, or to exclude one in a bad driver
        // state. Case-insensitive substring match on the GPU name; unset = all GPUs.
        if !passes_gpu_name_filter(&name) {
            filtered_out += 1;
            continue;
        }
        // nvidia-smi outputs an 8-digit domain ("00000000:01:00.0"); sysfs uses 4.
        // Normalize so both sides of the cross-crate join produce the same string.
        let pci_bus_id = normalize_pci_bus_id(parts[2]);

        gpus.push(DetectedGpu {
            gpu_tag: "cuda".to_string(),
            device_index: index,
            pci_bus_id,
            name,
            compute_cap,
        });
    }

    warn_if_index_order_is_not_pci_order(&gpus);

    // If nvidia-smi ran but we couldn't parse a single GPU out of non-empty output
    // (e.g. a future column change or all-error lines), do NOT report "0 GPUs" —
    // that would silently skip the CUDA worker. Fall through to the /proc fallback.
    if gpus.is_empty() && saw_nonempty_line && filtered_out == 0 {
        tracing::warn!(
            "nvidia-smi produced output but no GPUs were parsed; falling back to /proc detection"
        );
        return None;
    }

    Some(gpus)
}

/// Windows: says, once per file, which `nvidia-smi` on `PATH` was not run because someone else
/// could replace it (`zkminer_prover_protocol::trust::nvidia_smi`), so a host whose only copy is
/// such a one is told why its NVIDIA cards are not seen. Nothing elsewhere.
fn warn_of_refused_nvidia_smi() {
    #[cfg(windows)]
    for (path, why) in zkminer_prover_protocol::trust::nvidia_smi_refused() {
        static WARNED: std::sync::Mutex<std::collections::BTreeSet<PathBuf>> =
            std::sync::Mutex::new(std::collections::BTreeSet::new());
        if WARNED
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(path.clone())
        {
            tracing::warn!(
                "not running {} from PATH: {why}. The NVIDIA driver installs nvidia-smi in the \
                 Windows system directory, where the miner looks first; one from PATH is run only \
                 from a directory only administrators can write",
                path.display()
            );
        }
    }
}

/// `ZKMINER_GPU_NAME_FILTER` (a case-insensitive substring of the GPU name; unset or empty keeps every
/// card): whether an NVIDIA card named `name` is kept.
fn passes_gpu_name_filter(name: &str) -> bool {
    name_filter_keeps(gpu_name_filter().as_deref(), name)
}

/// The variable naming the cards to use by name, for every vendor.
pub const GPU_NAME_FILTER_ENV: &str = "ZKMINER_GPU_NAME_FILTER";

fn gpu_name_filter() -> Option<String> {
    std::env::var(GPU_NAME_FILTER_ENV)
        .ok()
        .filter(|f| !f.is_empty())
}

/// Whether a card named `name` passes `filter` (a case-insensitive substring; `None` keeps every
/// card).
fn name_filter_keeps(filter: Option<&str>, name: &str) -> bool {
    filter.is_none_or(|f| name.to_lowercase().contains(&f.to_lowercase()))
}

/// [`GPU_NAME_FILTER_ENV`] over an AMD, Intel or Apple list (NVIDIA's is filtered as `nvidia-smi`
/// is read): the cards whose name passes `filter`, each keeping its index, which is its device pin.
/// Returns the names left out.
fn retain_by_name(gpus: &mut Vec<DetectedGpu>, filter: Option<&str>) -> Vec<String> {
    let mut dropped = Vec::new();
    gpus.retain(|g| {
        let keep = name_filter_keeps(filter, &g.name);
        if !keep {
            dropped.push(format!("[{}] {}", g.device_index, g.name));
        }
        keep
    });
    dropped
}

/// [`retain_by_name`] with the process's filter, saying what it left out.
fn apply_gpu_name_filter(gpus: &mut Vec<DetectedGpu>, vendor: &str) {
    let filter = gpu_name_filter();
    let dropped = retain_by_name(gpus, filter.as_deref());
    if !dropped.is_empty() {
        tracing::info!(
            "{GPU_NAME_FILTER_ENV}={:?} leaves out {vendor} GPU(s): {}",
            filter.unwrap_or_default(),
            dropped.join(", ")
        );
    }
}

/// Enumerate /proc/driver/nvidia/gpus/*/information as fallback.
#[cfg(not(windows))]
fn detect_nvidia_via_proc() -> Vec<DetectedGpu> {
    let base = Path::new("/proc/driver/nvidia/gpus");
    if !base.is_dir() {
        return Vec::new();
    }

    let mut gpus = Vec::new();
    let mut entries: Vec<_> = match std::fs::read_dir(base) {
        Ok(rd) => rd.filter_map(|e| e.ok()).collect(),
        Err(_) => return Vec::new(),
    };
    entries.sort_by_key(|e| e.file_name());

    for (idx, entry) in entries.iter().enumerate() {
        let info_path = entry.path().join("information");
        let content = match std::fs::read_to_string(&info_path) {
            Ok(c) => c,
            Err(_) => continue,
        };

        let mut model = String::new();
        let mut bus_location = String::new();

        for line in content.lines() {
            if let Some(val) = line.strip_prefix("Model:") {
                model = val.trim().to_string();
            } else if let Some(val) = line.strip_prefix("Bus Location:") {
                bus_location = val.trim().to_string();
            }
        }

        if bus_location.is_empty() {
            // Use directory name as PCI bus ID
            bus_location = entry.file_name().to_string_lossy().to_string();
        }
        // The same filter as the nvidia-smi path, which this one stands in for. The index stays the
        // card's position among them all, as there.
        if !model.is_empty() && !passes_gpu_name_filter(&model) {
            continue;
        }

        gpus.push(DetectedGpu {
            gpu_tag: "cuda".to_string(),
            device_index: idx as u32,
            pci_bus_id: normalize_pci_bus_id(&bus_location),
            name: if model.is_empty() {
                "NVIDIA GPU".to_string()
            } else {
                model
            },
            // Not exposed by `/proc/driver/nvidia`. `None` means "cannot tell", and
            // `backend_broken_on_compute_cap` answers false for it — a card we cannot identify is not
            // assumed broken, and the worker declines on first use if it is.
            compute_cap: None,
        });
    }

    gpus
}

/// Windows has no `/proc`: no card from it, as on every Windows host before (nvidia-smi is the
/// only source there, and a card it did not list has no index or bus id to pin a worker to). Not
/// read: there a path rooted at `/` is relative to the current drive, whose root any local
/// account may create folders in, and its entries would be taken for the driver's cards.
#[cfg(windows)]
fn detect_nvidia_via_proc() -> Vec<DetectedGpu> {
    Vec::new()
}

/// One device of an Intel worker's `--list-ze-devices`.
#[derive(Debug, Clone, PartialEq)]
struct ZeListedDevice {
    driver: u32,
    /// Its index within its driver: what `ZE_AFFINITY_MASK` selects it by.
    index: u32,
    /// Normalised; empty where the driver did not report it.
    pci_bus_id: String,
    integrated: bool,
}

/// Parse the `ze|driver|index|pci_bus_id|integrated|device_id|name` lines of an Intel worker's
/// `--list-ze-devices`. Other lines (and everything from a worker that predates the flag) are
/// skipped.
fn parse_ze_device_list(output: &str) -> Vec<ZeListedDevice> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.trim().splitn(7, '|');
            if parts.next()? != "ze" {
                return None;
            }
            Some(ZeListedDevice {
                driver: parts.next()?.trim().parse().ok()?,
                index: parts.next()?.trim().parse().ok()?,
                pci_bus_id: normalize_pci_bus_id(parts.next()?),
                integrated: parts.next()?.trim() != "0",
            })
        })
        .collect()
}

/// Give each Intel card the index Level Zero knows it by, from `listing` (`--list-ze-devices`, or
/// why it could not be had), matched by PCI address, and take out every card that cannot be given
/// one, returning why for each. Discovery numbers only the discrete cards, but `ZE_AFFINITY_MASK`
/// counts every device of the card's driver, an integrated GPU included, and the integrated GPU
/// comes first in PCI order: a worker pinned by discovery's numbering drove it, not its card.
///
/// * A card the listing does not show, or shows at an index a device of another driver has too,
///   has no index to pin it by: `ZE_AFFINITY_MASK` selects that index on every driver, so the
///   worker would have both, whether the other is a card or an integrated GPU on a driver of its
///   own (a legacy one, say).
/// * Without a listing, the cards keep discovery's numbering only where it is Level Zero's: on a
///   host with no Intel GPU discovery leaves out (`others`: an integrated one, or a card whose
///   address could not be read), Level Zero lists the same cards in the same PCI order. Beside
///   one, every card is taken out.
fn number_by_level_zero(
    gpus: &mut Vec<DetectedGpu>,
    listing: Result<&[ZeListedDevice], &str>,
    others: usize,
) -> Vec<String> {
    let listing = match listing {
        Ok(listing) => listing,
        Err(_) if others == 0 => return Vec::new(),
        Err(why) => {
            return std::mem::take(gpus)
                .into_iter()
                .map(|gpu| {
                    format!(
                        "{} at {}: Level Zero's numbering could not be read ({why}), and this host \
                         has {others} other Intel GPU(s), which Level Zero numbers too",
                        gpu.name, gpu.pci_bus_id
                    )
                })
                .collect();
        }
    };
    let found: Vec<Option<&ZeListedDevice>> = gpus
        .iter()
        .map(|gpu| {
            let pci = normalize_pci_bus_id(&gpu.pci_bus_id);
            listing
                .iter()
                .find(|d| !d.integrated && !d.pci_bus_id.is_empty() && d.pci_bus_id == pci)
        })
        .collect();
    let mut left_out = Vec::new();
    let mut kept = Vec::new();
    for (mut gpu, dev) in std::mem::take(gpus).into_iter().zip(&found) {
        match dev {
            None => left_out.push(format!(
                "{} at {}: Level Zero does not list it",
                gpu.name, gpu.pci_bus_id
            )),
            // Every listed device, not only the cards: an integrated GPU is selected as well.
            Some(dev)
                if listing
                    .iter()
                    .any(|o| o.index == dev.index && o.driver != dev.driver) =>
            {
                left_out.push(format!(
                    "{} at {}: another Intel GPU has its Level Zero index {} on another driver, \
                     and ZE_AFFINITY_MASK would give the worker both",
                    gpu.name, gpu.pci_bus_id, dev.index
                ))
            }
            Some(dev) => {
                gpu.device_index = dev.index;
                kept.push(gpu);
            }
        }
    }
    *gpus = kept;
    left_out
}

/// Why the Level Zero devices were not listed (`list_level_zero_devices`).
struct ZeUnlisted {
    why: String,
    /// Whether there was a risc0 Intel worker to list them with: one that failed, not one missing.
    probe_found: bool,
}

/// The Level Zero devices the risc0 Intel worker lists (`--list-ze-devices`), or why it could not.
/// A listing that ran out of time (a large binary's first start, a loaded host) is tried once more
/// with twice the time; any other failure would fail again.
fn list_level_zero_devices(
    explicit_binaries: &HashMap<String, PathBuf>,
    search_dirs: &[PathBuf],
) -> Result<Vec<ZeListedDevice>, ZeUnlisted> {
    let Some(probe) = find_ze_probe(explicit_binaries, search_dirs) else {
        return Err(ZeUnlisted {
            why: format!(
                "no {} to list them with",
                worker_binary_name(BACKEND_RISC0, "intel")
            ),
            probe_found: false,
        });
    };
    let mut budget = GPU_TOOL_TIMEOUT * 4;
    loop {
        // The probe must see every device, as a worker does before the host pins it.
        let mut cmd = probe_command(&probe);
        cmd.arg("--list-ze-devices")
            .env_remove("ZE_AFFINITY_MASK")
            .env_remove("ONEAPI_DEVICE_SELECTOR")
            .env("RUST_LOG", "error");
        // The order the mask counts in, as the dispatcher sets it for each worker (`gpu_env`).
        if std::env::var_os("ZE_ENABLE_PCI_ID_DEVICE_ORDER").is_none() {
            cmd.env("ZE_ENABLE_PCI_ID_DEVICE_ORDER", "1");
        }
        // A worker's start-up (a large binary, the SYCL runtime) takes longer than a GPU tool's.
        let (outcome, stdout) = zkminer_prover_protocol::proc::output_with_timeout_capturing_stdout(
            &mut cmd,
            budget,
            256 * 1024,
        );
        use zkminer_prover_protocol::proc::Outcome;
        let listing = parse_ze_device_list(&stdout);
        let why = match outcome {
            Outcome::Ran { success: true, .. } if !listing.is_empty() => return Ok(listing),
            Outcome::Ran { success: true, .. } => "it listed no device".to_string(),
            Outcome::TimedOut { .. } | Outcome::Incomplete { .. }
                if budget == GPU_TOOL_TIMEOUT * 4 =>
            {
                tracing::warn!(
                    "listing the Level Zero devices with {} did not finish in {budget:?}; trying \
                     once more with twice the time",
                    probe.display()
                );
                budget *= 2;
                continue;
            }
            other => other.describe(),
        };
        return Err(ZeUnlisted {
            why: format!("{} --list-ze-devices: {why}", probe.display()),
            probe_found: true,
        });
    }
}

/// Whether some worker would start on an Intel card, as `survey_workers` decides: a backend's
/// Intel build (`zkminer-prove-<backend>-intel`), or the SP1 worker with the server it runs an
/// Intel card with (`sp1_serves_card`). A backend's configured binary is the only one looked at
/// for it, as there.
fn intel_worker_found(
    explicit_binaries: &HashMap<String, PathBuf>,
    search_dirs: &[PathBuf],
) -> bool {
    let dirs = worker_search_dirs(search_dirs);
    let find = |name: &str| search_in_dirs(name, &dirs).or_else(|| search_in_path(name));
    ALL_BACKENDS.iter().any(|backend| {
        let serves = |path: &Path, tag: &str| {
            tag == "intel"
                || (tag == "generic"
                    && drives_cuda_without_visibility_pin(backend)
                    && sp1_serves_card("intel", path))
        };
        match explicit_binaries.get(*backend).filter(|p| p.is_file()) {
            Some(path) => serves(path, &infer_gpu_tag(path)),
            None => {
                find(&worker_binary_name(backend, "intel")).is_some()
                    || find(&worker_binary_name(backend, "generic"))
                        .is_some_and(|path| serves(&path, "generic"))
            }
        }
    })
}

/// What is said of the Intel cards `left_out` (`number_by_level_zero`'s reasons, one a card), and
/// whether as a page: a page where a worker would have started on them (`worker_found`,
/// [`intel_worker_found`]), else an info line, since no worker was going to run there (an operator
/// who mines on another vendor's cards and keeps an Arc for the display has nothing to fix, and a
/// page at every start would teach them to ignore pages). `None` when no card is left out.
fn unpinned_intel_report(
    left_out: &[String],
    worker_found: bool,
    probe_found: bool,
) -> Option<(bool, String)> {
    if left_out.is_empty() {
        return None;
    }
    let probe = worker_binary_name(BACKEND_RISC0, "intel");
    // What to do, by the workers there are: the risc0 Intel worker numbers the cards, so where
    // only another Intel worker (SP1's) is installed, it is the one to add.
    let fix = if probe_found {
        format!(
            "Check that the risc0 Intel worker beside the miner lists the cards (`{probe} \
             --list-ze-devices` prints one `ze|` line per device with its PCI address) and that \
             the Intel graphics driver is current, then restart the miner"
        )
    } else {
        format!(
            "Install {probe} beside the miner, even to prove only SP1 on these cards: it lists \
             them as Level Zero numbers them, which the workers are pinned by. Then restart the \
             miner"
        )
    };
    Some(if worker_found {
        (
            true,
            format!(
                "{} Intel GPU(s) get no worker, as none could be pinned to its own device: {}. \
                 {fix}",
                left_out.len(),
                left_out.join("; "),
            ),
        )
    } else {
        (
            false,
            format!(
                "{} Intel GPU(s) left out, as no Intel worker is installed: {}",
                left_out.len(),
                left_out.join("; ")
            ),
        )
    })
}

/// Number the Intel cards as Level Zero does (see `number_by_level_zero`), from the risc0 Intel
/// worker's listing, taking out the cards that cannot be numbered so (no worker starts on them;
/// paged once a process where a worker would have, `unpinned_intel_report`). `others` is how many
/// Intel GPUs the host has besides `gpus`.
fn number_intel_gpus_by_level_zero(
    gpus: &mut Vec<DetectedGpu>,
    others: usize,
    explicit_binaries: &HashMap<String, PathBuf>,
    search_dirs: &[PathBuf],
) {
    let listing = list_level_zero_devices(explicit_binaries, search_dirs);
    let before: Vec<u32> = gpus.iter().map(|g| g.device_index).collect();
    let left_out =
        number_by_level_zero(gpus, listing.as_deref().map_err(|e| e.why.as_str()), others);
    if let Err(e) = &listing {
        // Kept on discovery's numbering, which is Level Zero's here. A missing worker is the
        // normal case on a host that proves on another vendor's cards.
        if left_out.is_empty() && e.probe_found {
            tracing::warn!(
                "listing the Level Zero devices failed ({}); the Intel GPUs keep discovery's \
                 numbering, which is Level Zero's on this host (it has no other Intel GPU)",
                e.why
            );
        } else if left_out.is_empty() {
            tracing::debug!("{}; the Intel GPUs keep discovery's numbering", e.why);
        }
    }
    let worker_found = !left_out.is_empty() && intel_worker_found(explicit_binaries, search_dirs);
    let probe_found = listing.as_ref().map_or_else(|e| e.probe_found, |_| true);
    match unpinned_intel_report(&left_out, worker_found, probe_found) {
        Some((true, message)) => {
            static PAGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
            if !PAGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                tracing::error!("PAGE: INTEL-GPU-UNPINNED — {message}");
            } else {
                tracing::warn!("{message}");
            }
        }
        Some((false, message)) => tracing::info!("{message}"),
        None => {}
    }
    let after: Vec<u32> = gpus.iter().map(|g| g.device_index).collect();
    if !gpus.is_empty() && after != before {
        tracing::info!(
            "Intel GPUs numbered as Level Zero enumerates them (an integrated GPU counts too): \
             {after:?}"
        );
    }
}

/// A `Command` for a worker binary run to list GPUs: on Windows in the binary's own directory, as a
/// worker starts (`windows_sandbox::medium_command`), so no DLL in the miner's current directory
/// is loaded into it.
fn probe_command(probe: &Path) -> std::process::Command {
    #[cfg(windows)]
    return crate::windows_sandbox::medium_command(probe);
    #[cfg(not(windows))]
    std::process::Command::new(probe)
}

/// The risc0 Intel worker, which lists the Level Zero devices (`--list-ze-devices`): a configured
/// one first, then where discovery looks for workers.
fn find_ze_probe(
    explicit_binaries: &HashMap<String, PathBuf>,
    search_dirs: &[PathBuf],
) -> Option<PathBuf> {
    if let Some(path) = explicit_binaries.get(BACKEND_RISC0) {
        if path.is_file()
            && infer_gpu_tag(path) == "intel"
            && trusted_worker(path, WorkerSource::Configured)
        {
            return Some(path.clone());
        }
    }
    let bin_name = worker_binary_name(BACKEND_RISC0, "intel");
    search_in_dirs(&bin_name, &worker_search_dirs(search_dirs))
        .or_else(|| search_in_path(&bin_name))
}

/// Detect Intel discrete GPUs: from sysfs on Linux, from the PnP display devices on Windows. Also
/// how many other Intel GPUs the host has (an integrated one, or a card whose PCI address could
/// not be read), which Level Zero numbers too (`number_by_level_zero`).
fn detect_intel_gpus() -> (Vec<DetectedGpu>, usize) {
    #[cfg(windows)]
    {
        detect_intel_gpus_windows()
    }
    #[cfg(not(windows))]
    {
        detect_intel_gpus_sysfs()
    }
}

/// PowerShell that lists the PnP display devices as `name|PNPDeviceID|location|memory|bus|address`
/// lines: the location is `DEVPKEY_Device_LocationInfo` ("PCI bus 3, device 0, function 0" in
/// English, in the display language elsewhere: "PCI-Bus 3, Gerät 0, Funktion 0"), the memory the
/// adapter's `HardwareInformation.qwMemorySize` from its driver key (bytes; empty if absent), and
/// the bus and address `DEVPKEY_Device_BusNumber` and `DEVPKEY_Device_Address`, numbers in every
/// language (see `pci_bus_id_from_bus_and_address`). (WMI's `AdapterRAM` is a 32-bit field, capped
/// at 4 GiB.)
#[cfg(any(windows, test))]
#[cfg(windows)]
const WINDOWS_DISPLAY_DEVICES_PS: &str = r#"Get-CimInstance Win32_PnPEntity -Filter "PNPClass='Display'" | ForEach-Object { $p = @{}; Get-PnpDeviceProperty -InstanceId $_.PNPDeviceID -KeyName DEVPKEY_Device_LocationInfo,DEVPKEY_Device_Driver,DEVPKEY_Device_BusNumber,DEVPKEY_Device_Address -ErrorAction SilentlyContinue | ForEach-Object { $p[$_.KeyName] = $_.Data }; $mem = ''; if ($p['DEVPKEY_Device_Driver']) { $mem = (Get-ItemProperty ('HKLM:\SYSTEM\CurrentControlSet\Control\Class\' + $p['DEVPKEY_Device_Driver']) -ErrorAction SilentlyContinue).'HardwareInformation.qwMemorySize' }; '{0}|{1}|{2}|{3}|{4}|{5}' -f $_.Name, $_.PNPDeviceID, $p['DEVPKEY_Device_LocationInfo'], $mem, $p['DEVPKEY_Device_BusNumber'], $p['DEVPKEY_Device_Address'] }"#;

/// Detect Intel discrete GPUs on Windows, which has no sysfs: list the PnP display devices
/// through PowerShell and keep Intel's discrete parts (see `parse_windows_intel_gpus`), and count
/// the other Intel display devices.
#[cfg(windows)]
fn detect_intel_gpus_windows() -> (Vec<DetectedGpu>, usize) {
    let (gpus, others) = query_windows_intel_gpus();
    (gpus.into_iter().map(|(gpu, _)| gpu).collect(), others)
}

/// The VRAM of the Intel GPU at `pci_bus_id`, where the platform reports it: on Windows, what its
/// driver's key gave when the display devices were listed ([`INTEL_VRAM`]), else the kernel's figure
/// for the adapter at that address (`windows_gpu_memory::dedicated_bytes_at`). `None` elsewhere or if
/// unknown, which keeps SP1 off the card (`dispatcher::spawn_refusal`). By PCI address, not index: a
/// card's index is Level Zero's (`number_intel_gpus_by_level_zero`), which this query does not know.
pub fn intel_vram_bytes(pci_bus_id: &str) -> Option<u64> {
    #[cfg(windows)]
    {
        let pci = normalize_pci_bus_id(pci_bus_id);
        // Discovery lists the display devices; a process that has not asks once.
        if INTEL_VRAM
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_none()
        {
            let _ = query_windows_intel_gpus();
        }
        let known = |pci: &str| {
            INTEL_VRAM
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .and_then(|sizes| sizes.get(pci).copied())
        };
        if let Some(bytes) = known(&pci) {
            return Some(bytes);
        }
        let bytes = crate::windows_gpu_memory::dedicated_bytes_at(&pci)?;
        remember_intel_vram(
            INTEL_VRAM
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_or_insert_with(HashMap::new),
            &pci,
            bytes,
        );
        known(&pci)
    }
    #[cfg(not(windows))]
    {
        let _ = pci_bus_id;
        None
    }
}

/// Each Intel GPU's memory on Windows, by PCI bus id: the first answer that gave a size for it
/// ([`remember_intel_vram`]). A card's size does not change, and listing the display devices again
/// at each use (a PowerShell and WMI query of up to 20 s, three times for each Intel slot at a
/// start) let one slow or failed answer make a known card one of unknown size. `None` until the
/// display devices have been listed in this process.
#[cfg(windows)]
static INTEL_VRAM: std::sync::Mutex<Option<HashMap<String, u64>>> = std::sync::Mutex::new(None);

/// Records `bytes` as the size of the card at `pci` unless one is known already: the first good
/// answer stands.
#[cfg(any(windows, test))]
fn remember_intel_vram(known: &mut HashMap<String, u64>, pci: &str, bytes: u64) {
    known.entry(pci.to_string()).or_insert(bytes);
}

/// The Intel discrete GPUs on Windows with their VRAM (see `WINDOWS_DISPLAY_DEVICES_PS`), each size
/// also remembered in [`INTEL_VRAM`], and how many other Intel display devices there are
/// (`other_intel_display_devices`).
#[cfg(windows)]
fn query_windows_intel_gpus() -> (Vec<(DetectedGpu, Option<u64>)>, usize) {
    let Some(stdout) = run_windows_display_devices_ps("Intel GPUs") else {
        let _ = INTEL_VRAM
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_or_insert_with(HashMap::new);
        return (Vec::new(), 0);
    };
    let gpus = parse_windows_intel_gpus_with_vram(&stdout);
    let others = other_intel_display_devices(&stdout, gpus.len());
    let mut known = INTEL_VRAM.lock().unwrap_or_else(|e| e.into_inner());
    let known = known.get_or_insert_with(HashMap::new);
    for (gpu, vram) in &gpus {
        if let Some(bytes) = vram {
            remember_intel_vram(known, &gpu.pci_bus_id, *bytes);
        }
    }
    (gpus, others)
}

/// How many Intel PCI display devices `output` (`WINDOWS_DISPLAY_DEVICES_PS`) lists besides the
/// `kept` discrete cards: integrated GPUs, and cards left out for an unreadable address. Level Zero
/// numbers them too.
#[cfg(any(windows, test))]
fn other_intel_display_devices(output: &str, kept: usize) -> usize {
    output
        .lines()
        .filter(|line| {
            line.trim()
                .split('|')
                .nth(1)
                .is_some_and(|id| id.trim().to_uppercase().starts_with("PCI\\VEN_8086&DEV_"))
        })
        .count()
        .saturating_sub(kept)
}

/// The output of `WINDOWS_DISPLAY_DEVICES_PS`, or `None` (logged, as listing them for `what`) if
/// it failed or timed out.
#[cfg(windows)]
fn run_windows_display_devices_ps(what: &str) -> Option<String> {
    // PowerShell's own start-up takes a second or so: allow it more than a GPU tool.
    let (outcome, stdout) = zkminer_prover_protocol::proc::output_with_timeout_capturing_stdout(
        zkminer_prover_protocol::trust::powershell().args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            WINDOWS_DISPLAY_DEVICES_PS,
        ]),
        GPU_TOOL_TIMEOUT * 4,
        256 * 1024,
    );
    if !matches!(
        outcome,
        zkminer_prover_protocol::proc::Outcome::Ran { success: true, .. }
    ) {
        tracing::warn!(
            "listing display devices for {what} failed ({})",
            outcome.describe()
        );
        return None;
    }
    Some(stdout)
}

/// Whether an Intel PCI device ID is a discrete GPU: Arc Alchemist / Flex (DG2, 0x56xx), Arc
/// Battlemage (BMG, 0xe2xx) and Data Center GPU Max (PVC, 0x0bd5-0x0bdb). Integrated GPUs share
/// the vendor ID, and on Windows there is no local-memory attribute to tell them apart by.
fn is_discrete_intel_device_id(device_id: u16) -> bool {
    matches!(device_id >> 8, 0x56 | 0xe2) || (0x0bd5..=0x0bdb).contains(&device_id)
}

/// Parse `name|PNPDeviceID|location[|memory]` lines (`WINDOWS_DISPLAY_DEVICES_PS`) into Intel
/// discrete GPUs, ordered by PCI bus ID. `device_index` follows that order, which is the order
/// Level Zero enumerates them in (the index `ZE_AFFINITY_MASK` selects by).
#[cfg(test)]
fn parse_windows_intel_gpus(output: &str) -> Vec<DetectedGpu> {
    parse_windows_intel_gpus_with_vram(output)
        .into_iter()
        .map(|(gpu, _)| gpu)
        .collect()
}

/// `parse_windows_intel_gpus`, with each GPU's VRAM in bytes where the line reports it.
#[cfg(any(windows, test))]
fn parse_windows_intel_gpus_with_vram(output: &str) -> Vec<(DetectedGpu, Option<u64>)> {
    let mut gpus: Vec<(DetectedGpu, Option<u64>)> = output
        .lines()
        .filter_map(|line| {
            let mut parts = line.trim().splitn(6, '|');
            let name = parts.next()?.trim();
            let pnp_id = parts.next()?.trim().to_uppercase();
            let location = parts.next().unwrap_or("").trim();
            let vram = parts
                .next()
                .and_then(|m| m.trim().parse::<u64>().ok())
                .filter(|&m| m > 0);
            let (bus, address) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
            let ids = pnp_id.strip_prefix("PCI\\VEN_8086&DEV_")?;
            let device_id = u16::from_str_radix(ids.get(..4)?, 16).ok()?;
            if !is_discrete_intel_device_id(device_id) {
                return None;
            }
            let Some(pci_bus_id) = display_device_pci_bus_id(bus, address, location) else {
                // No worker can be pinned to a card without its address: say so, as nothing else
                // would.
                tracing::warn!(
                    "the Intel GPU {name:?} ({pnp_id}) is left out: Windows gave no PCI address for \
                     it (bus {bus:?}, address {address:?}, location {location:?}), so no worker can \
                     be pinned to it"
                );
                return None;
            };
            let name = if name.is_empty() {
                intel_gpu_name_from_id(&format!("0x{device_id:04x}"))
            } else {
                name.to_string()
            };
            Some((
                DetectedGpu {
                    gpu_tag: "intel".to_string(),
                    device_index: 0,
                    pci_bus_id,
                    name,
                    // Not a CUDA device; CUDA compute capability does not apply.
                    compute_cap: None,
                },
                vram,
            ))
        })
        .collect();
    gpus.sort_by(|a, b| a.0.pci_bus_id.cmp(&b.0.pci_bus_id));
    for (i, (gpu, _)) in gpus.iter_mut().enumerate() {
        gpu.device_index = i as u32;
    }
    gpus
}

/// A PnP display device's PCI address (`0000:bb:dd.f`): from its bus number and address
/// (`pci_bus_id_from_bus_and_address`), which are numbers whatever the display language, else from
/// its location text (`pci_bus_id_from_location_info`, which reads English only).
#[cfg(any(windows, test))]
fn display_device_pci_bus_id(bus: &str, address: &str, location: &str) -> Option<String> {
    pci_bus_id_from_bus_and_address(bus, address)
        .or_else(|| pci_bus_id_from_location_info(location))
}

/// `DEVPKEY_Device_BusNumber` and `DEVPKEY_Device_Address` (decimal) -> "0000:03:00.0". A PCI
/// device's address is its device number in the high 16 bits and its function in the low 16 (the
/// bus driver's `DEVICE_CAPABILITIES.Address`).
#[cfg(any(windows, test))]
fn pci_bus_id_from_bus_and_address(bus: &str, address: &str) -> Option<String> {
    let bus: u32 = bus.trim().parse().ok()?;
    let address: u32 = address.trim().parse().ok()?;
    let (device, function) = (address >> 16, address & 0xffff);
    if bus > 255 || device > 31 || function > 7 {
        return None;
    }
    Some(format!("0000:{bus:02x}:{device:02x}.{function:x}"))
}

/// "PCI bus 3, device 0, function 0" (Windows' `DEVPKEY_Device_LocationInfo`, decimal) ->
/// "0000:03:00.0". English only: other display languages word it otherwise, which is why the bus
/// number and address are read first (`display_device_pci_bus_id`).
#[cfg(any(windows, test))]
fn pci_bus_id_from_location_info(location: &str) -> Option<String> {
    let mut nums = location
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<u32>());
    let (bus, device, function) = (nums.next()?.ok()?, nums.next()?.ok()?, nums.next()?.ok()?);
    if !location.to_ascii_lowercase().starts_with("pci bus") || device > 31 || function > 7 {
        return None;
    }
    Some(format!("0000:{bus:02x}:{device:02x}.{function:x}"))
}

/// Whether a PCI device's third BAR (`resource`, line 2) is non-empty.
fn pci_bar2_nonempty(device_dir: &Path) -> bool {
    std::fs::read_to_string(device_dir.join("resource"))
        .ok()
        .and_then(|r| {
            let line = r.lines().nth(2)?.to_string();
            let mut parts = line.split_whitespace();
            let start = u64::from_str_radix(parts.next()?.trim_start_matches("0x"), 16).ok()?;
            let end = u64::from_str_radix(parts.next()?.trim_start_matches("0x"), 16).ok()?;
            Some(end > start)
        })
        .unwrap_or(false)
}

/// Whether an Intel GPU sysfs lists is a discrete card: a known discrete device ID
/// (`is_discrete_intel_device_id`), or, for one this build does not know, local memory (a `tile0`
/// directory or a BAR2) on a bus other than the root complex's. Local memory alone is not enough:
/// an integrated GPU has a `tile0` under xe and a BAR2 (its aperture) under i915, and it always
/// sits on bus 0 (`0000:00:02.0`), where no add-in card can.
fn is_discrete_intel_sysfs_device(
    device_id: Option<u16>,
    pci_bus_id: &str,
    has_local_memory: bool,
) -> bool {
    if device_id.is_some_and(is_discrete_intel_device_id) {
        return true;
    }
    let on_root_bus = pci_bus_id.split(':').nth(1) == Some("00");
    has_local_memory && !on_root_bus
}

/// sysfs's DRM class, where the AMD and Intel cards are found off Windows. None on Windows, which
/// has no sysfs: there a path rooted at `/` is relative to the current drive, whose root any local
/// account may create folders in.
#[cfg(not(windows))]
const DRM_CLASS: Option<&str> = Some("/sys/class/drm");
#[cfg(windows)]
const DRM_CLASS: Option<&str> = None;

/// Detect Intel discrete GPUs via /sys/class/drm/card*/device/ (see
/// `is_discrete_intel_sysfs_device`), and count the other Intel GPUs there (integrated ones, and
/// any without a readable PCI address).
#[cfg_attr(windows, allow(dead_code))]
fn detect_intel_gpus_sysfs() -> (Vec<DetectedGpu>, usize) {
    let Some(drm_base) = DRM_CLASS.map(Path::new) else {
        return (Vec::new(), 0);
    };
    if !drm_base.is_dir() {
        return (Vec::new(), 0);
    }

    let mut entries: Vec<_> = match std::fs::read_dir(drm_base) {
        Ok(rd) => rd.filter_map(|e| e.ok()).collect(),
        Err(_) => return (Vec::new(), 0),
    };
    // Numeric cardN order (card10 must sort after card2, not before it).
    entries.sort_by_key(|e| card_number(&e.file_name().to_string_lossy()));

    let mut gpus = Vec::new();
    let mut others = 0;
    let mut device_index: u32 = 0;

    for entry in entries {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        // Only look at cardN entries (not card0-DP-1, renderD128, etc.)
        if !name_str.starts_with("card") || name_str.contains('-') {
            continue;
        }

        let device_dir = entry.path().join("device");

        // Check vendor is Intel (0x8086)
        let vendor_path = device_dir.join("vendor");
        let vendor = match std::fs::read_to_string(&vendor_path) {
            Ok(v) => v.trim().to_lowercase(),
            Err(_) => continue,
        };
        if vendor != "0x8086" {
            continue;
        }

        // Read PCI bus ID from uevent
        let pci_bus_id = normalize_pci_bus_id(
            &read_pci_slot_from_uevent(&device_dir.join("uevent")).unwrap_or_default(),
        );
        if pci_bus_id.is_empty() {
            others += 1;
            continue;
        }

        // Must be a discrete GPU (see `is_discrete_intel_sysfs_device`).
        let device_id = std::fs::read_to_string(device_dir.join("device"))
            .ok()
            .and_then(|d| u16::from_str_radix(d.trim().trim_start_matches("0x"), 16).ok());
        let has_local_memory = device_dir.join("tile0").is_dir() || pci_bar2_nonempty(&device_dir);
        if !is_discrete_intel_sysfs_device(device_id, &pci_bus_id, has_local_memory) {
            others += 1;
            continue;
        }

        // Read device name
        let gpu_name = read_intel_gpu_name(&device_dir);

        gpus.push(DetectedGpu {
            gpu_tag: "intel".to_string(),
            device_index,
            pci_bus_id,
            name: gpu_name,
            // Not a CUDA device; CUDA compute capability does not apply.
            compute_cap: None,
        });
        device_index += 1;
    }

    (gpus, others)
}

/// An Intel discrete card's device memory as its driver reports it: `(total, used)` in bytes over its
/// VRAM regions.
///
/// sysfs has no answer on current xe kernels (`tile0/physical_vram_size_bytes` is gone, and BAR2 is the
/// aperture, not the memory: 16 GiB on a 12 GB Arc B580), and none on i915, so this asks the driver
/// directly on the card's render node, which any user that may compute on the card can open: xe's
/// `DRM_XE_DEVICE_QUERY_MEM_REGIONS` (Battlemage and later), or i915's `DRM_I915_QUERY_MEMORY_REGIONS`
/// (Alchemist, e.g. the Arc A770, which kernels still give to i915). `None` for another driver, a card
/// with no render node, or a query that fails.
#[cfg(target_os = "linux")]
pub fn intel_vram(pci_bus_id: &str) -> Option<(u64, u64)> {
    let dev = Path::new("/sys/bus/pci/devices").join(pci_bus_id.to_ascii_lowercase());
    let driver = std::fs::read_link(dev.join("driver")).ok()?;
    let driver = driver.file_name()?.to_str()?.to_string();
    if driver != "xe" && driver != "i915" {
        return None;
    }
    let render = std::fs::read_dir(dev.join("drm"))
        .ok()?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| n.starts_with("renderD"))?;
    let node = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(Path::new("/dev/dri").join(render))
        .ok()?;
    if driver == "xe" {
        xe_vram(&node)
    } else {
        i915_vram(&node)
    }
}

/// `intel_vram` on an xe card: `DRM_IOCTL_XE_DEVICE_QUERY` / `DRM_XE_DEVICE_QUERY_MEM_REGIONS`.
#[cfg(target_os = "linux")]
fn xe_vram(node: &std::fs::File) -> Option<(u64, u64)> {
    use std::os::fd::AsRawFd;

    /// `struct drm_xe_device_query` (uapi/drm/xe_drm.h).
    #[repr(C)]
    struct DeviceQuery {
        extensions: u64,
        query: u32,
        size: u32,
        data: u64,
        reserved: [u64; 2],
    }
    // _IOWR('d', DRM_COMMAND_BASE + DRM_XE_DEVICE_QUERY, struct drm_xe_device_query)
    const DRM_IOCTL_XE_DEVICE_QUERY: u64 = (3 << 30) | (40 << 16) | ((b'd' as u64) << 8) | 0x40;
    const DRM_XE_DEVICE_QUERY_MEM_REGIONS: u32 = 1;
    const _: () = assert!(std::mem::size_of::<DeviceQuery>() == 40);

    let mut q = DeviceQuery {
        extensions: 0,
        query: DRM_XE_DEVICE_QUERY_MEM_REGIONS,
        size: 0,
        data: 0,
        reserved: [0; 2],
    };
    // SAFETY: `q` is a live, correctly laid out `drm_xe_device_query`; with `size == 0` the driver
    // only writes the size it needs into it.
    if unsafe { libc::ioctl(node.as_raw_fd(), DRM_IOCTL_XE_DEVICE_QUERY as _, &mut q) } != 0 {
        return None;
    }
    if q.size == 0 || q.size > 1 << 16 {
        return None;
    }
    let mut buf = vec![0u64; (q.size as usize).div_ceil(8)];
    q.data = buf.as_mut_ptr() as u64;
    // SAFETY: `data` points at `buf`, which holds at least the `size` bytes the driver asked for.
    if unsafe { libc::ioctl(node.as_raw_fd(), DRM_IOCTL_XE_DEVICE_QUERY as _, &mut q) } != 0 {
        return None;
    }
    // SAFETY: `buf` is `size.div_ceil(8) * 8 >= size` initialized bytes.
    let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), q.size as usize) };
    parse_xe_mem_regions(bytes)
}

/// `intel_vram` on an i915 card: `DRM_IOCTL_I915_QUERY` / `DRM_I915_QUERY_MEMORY_REGIONS`. Without
/// `CAP_PERFMON` the driver reports each region's unallocated size as its probed size, so the used
/// figure is then 0 (`card_occupancy` also counts what each process holds); the total is exact.
#[cfg(target_os = "linux")]
fn i915_vram(node: &std::fs::File) -> Option<(u64, u64)> {
    use std::os::fd::AsRawFd;

    /// `struct drm_i915_query_item` (uapi/drm/i915_drm.h).
    #[repr(C)]
    struct QueryItem {
        query_id: u64,
        length: i32,
        flags: u32,
        data_ptr: u64,
    }
    /// `struct drm_i915_query`.
    #[repr(C)]
    struct Query {
        num_items: u32,
        flags: u32,
        items_ptr: u64,
    }
    // _IOWR('d', DRM_COMMAND_BASE + DRM_I915_QUERY, struct drm_i915_query)
    const DRM_IOCTL_I915_QUERY: u64 = (3 << 30) | (16 << 16) | ((b'd' as u64) << 8) | (0x40 + 0x39);
    const DRM_I915_QUERY_MEMORY_REGIONS: u64 = 4;
    const _: () = assert!(std::mem::size_of::<QueryItem>() == 24);
    const _: () = assert!(std::mem::size_of::<Query>() == 16);

    let mut item = QueryItem {
        query_id: DRM_I915_QUERY_MEMORY_REGIONS,
        length: 0,
        flags: 0,
        data_ptr: 0,
    };
    let mut q = Query {
        num_items: 1,
        flags: 0,
        items_ptr: std::ptr::addr_of_mut!(item) as u64,
    };
    // SAFETY: `q` names one live, correctly laid out `drm_i915_query_item`; with `length == 0` the
    // driver only writes the length it needs into it (or a negative error code).
    if unsafe { libc::ioctl(node.as_raw_fd(), DRM_IOCTL_I915_QUERY as _, &mut q) } != 0 {
        return None;
    }
    if item.length <= 0 || item.length > 1 << 16 {
        return None;
    }
    let len = item.length as usize;
    let mut buf = vec![0u64; len.div_ceil(8)];
    item.data_ptr = buf.as_mut_ptr() as u64;
    q.items_ptr = std::ptr::addr_of_mut!(item) as u64;
    // SAFETY: `data_ptr` points at `buf`, which holds at least the `length` bytes the driver asked for.
    if unsafe { libc::ioctl(node.as_raw_fd(), DRM_IOCTL_I915_QUERY as _, &mut q) } != 0 {
        return None;
    }
    if item.length <= 0 || item.length as usize > len {
        return None;
    }
    // SAFETY: `buf` is `len.div_ceil(8) * 8 >= item.length` initialized bytes.
    let bytes =
        unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), item.length as usize) };
    parse_i915_mem_regions(bytes)
}

#[cfg(not(target_os = "linux"))]
pub fn intel_vram(_pci_bus_id: &str) -> Option<(u64, u64)> {
    None
}

/// `(total, used)` over the VRAM regions of a `struct drm_xe_query_mem_regions`: a `u32` count and a
/// `u32` pad, then that many 88-byte `struct drm_xe_mem_region` (`u16 mem_class`, `u16 instance`,
/// `u32 min_page_size`, `u64 total_size`, `u64 used`, ...). `None` when it is cut short or has no VRAM.
#[cfg(any(target_os = "linux", test))]
fn parse_xe_mem_regions(b: &[u8]) -> Option<(u64, u64)> {
    const REGION: usize = 88;
    const DRM_XE_MEM_REGION_CLASS_VRAM: u16 = 1;
    let n = u32::from_ne_bytes(b.get(0..4)?.try_into().ok()?) as usize;
    let (mut total, mut used) = (0u64, 0u64);
    for i in 0..n {
        let r = b.get(8 + i * REGION..8 + (i + 1) * REGION)?;
        if u16::from_ne_bytes(r[0..2].try_into().ok()?) == DRM_XE_MEM_REGION_CLASS_VRAM {
            total += u64::from_ne_bytes(r[8..16].try_into().ok()?);
            used += u64::from_ne_bytes(r[16..24].try_into().ok()?);
        }
    }
    (total > 0).then_some((total, used))
}

/// `(total, used)` over the device-memory regions of a `struct drm_i915_query_memory_regions`: a `u32`
/// count and three reserved `u32`, then that many 88-byte `struct drm_i915_memory_region_info`
/// (`u16 memory_class`, `u16 memory_instance`, `u32` reserved, `u64 probed_size`,
/// `u64 unallocated_size`, ...); used is probed less unallocated. `None` when it is cut short or has no
/// device memory.
#[cfg(any(target_os = "linux", test))]
fn parse_i915_mem_regions(b: &[u8]) -> Option<(u64, u64)> {
    const HEADER: usize = 16;
    const REGION: usize = 88;
    const I915_MEMORY_CLASS_DEVICE: u16 = 1;
    let n = u32::from_ne_bytes(b.get(0..4)?.try_into().ok()?) as usize;
    let (mut total, mut used) = (0u64, 0u64);
    for i in 0..n {
        let r = b.get(HEADER + i * REGION..HEADER + (i + 1) * REGION)?;
        if u16::from_ne_bytes(r[0..2].try_into().ok()?) == I915_MEMORY_CLASS_DEVICE {
            let probed = u64::from_ne_bytes(r[8..16].try_into().ok()?);
            let unallocated = u64::from_ne_bytes(r[16..24].try_into().ok()?);
            total += probed;
            used += probed.saturating_sub(unallocated);
        }
    }
    (total > 0).then_some((total, used))
}

/// Whether the Intel card at `pci_bus_id` is an Alchemist (Xe-HPG: Arc A-series, Arc Pro A, Flex)
/// part, by its PCI device id (`0x56xx`). False where sysfs has no answer (not Linux, or no such card).
#[cfg(not(windows))]
pub fn intel_is_alchemist(pci_bus_id: &str) -> bool {
    let dev = Path::new("/sys/bus/pci/devices").join(pci_bus_id.to_ascii_lowercase());
    let read = |f: &str| std::fs::read_to_string(dev.join(f)).ok();
    let hex = |s: String| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok();
    read("vendor").and_then(hex) == Some(0x8086)
        && read("device")
            .and_then(hex)
            .is_some_and(is_alchemist_device_id)
}

/// Windows has no sysfs: false, the answer it always got there. Not read: there a path rooted at
/// `/` is relative to the current drive, whose root any local account may create folders in.
#[cfg(windows)]
pub fn intel_is_alchemist(_pci_bus_id: &str) -> bool {
    false
}

/// Alchemist's PCI device ids, `0x5690`..=`0x56ff` (Arc A770 `0x56a0`, A750 `0x56a1`, A380 `0x56a5`, ...).
#[cfg_attr(windows, allow(dead_code))]
fn is_alchemist_device_id(id: u32) -> bool {
    (0x5690..=0x56ff).contains(&id)
}

/// Read Intel GPU name from sysfs, with fallbacks.
fn read_intel_gpu_name(device_dir: &Path) -> String {
    // Try product_name (available on some cards via xe driver)
    if let Ok(name) = std::fs::read_to_string(device_dir.join("product_name")) {
        let name = name.trim().to_string();
        if !name.is_empty() {
            return name;
        }
    }
    // Try label file (xe driver)
    if let Ok(name) = std::fs::read_to_string(device_dir.join("label")) {
        let name = name.trim().to_string();
        if !name.is_empty() {
            return name;
        }
    }
    // Fallback: PCI device ID → known name table
    if let Ok(device_id) = std::fs::read_to_string(device_dir.join("device")) {
        let device_id = device_id.trim().to_lowercase();
        if !device_id.is_empty() {
            return intel_gpu_name_from_id(&device_id);
        }
    }
    "Intel GPU".to_string()
}

/// Known Intel PCI device IDs → marketing names.
fn intel_gpu_name_from_id(device_id: &str) -> String {
    match device_id {
        // Arc Alchemist (DG2)
        "0x56a0" => "Arc A770".to_string(),
        "0x56a1" => "Arc A750".to_string(),
        "0x56a5" => "Arc A580".to_string(),
        "0x56a6" => "Arc A380".to_string(),
        "0x5690" => "Arc A770M".to_string(),
        "0x5691" => "Arc A730M".to_string(),
        "0x5692" => "Arc A550M".to_string(),
        "0x56b0" => "Data Center GPU Flex 170".to_string(),
        "0x56b1" => "Data Center GPU Flex 140".to_string(),
        // Arc Battlemage — BMG-G21 (small die)
        "0xe202" => "Arc BMG-G21".to_string(),
        "0xe209" => "Arc B580".to_string(),
        "0xe20b" => "Arc B580".to_string(),
        "0xe20c" => "Arc B570".to_string(),
        "0xe20d" => "Arc BMG-G21".to_string(),
        "0xe210" => "Arc BMG-G21".to_string(),
        "0xe211" => "Arc Pro B60".to_string(),
        "0xe212" => "Arc Pro B50".to_string(),
        "0xe216" => "Arc BMG-G21".to_string(),
        // Arc Battlemage — BMG-G31 (big die)
        "0xe220" => "Arc BMG-G31".to_string(),
        "0xe221" => "Arc BMG-G31".to_string(),
        "0xe222" => "Arc BMG-G31".to_string(),
        "0xe223" => "Arc Pro B70".to_string(),
        // Data Center GPU Max (Ponte Vecchio / PVC)
        "0x0bd5" => "Data Center GPU Max 1550".to_string(),
        "0x0bd6" => "Data Center GPU Max 1100".to_string(),
        "0x0bd9" => "Data Center GPU Max 1350".to_string(),
        "0x0bda" => "Data Center GPU Max 1100C".to_string(),
        "0x0bdb" => "Data Center GPU Max 1550VG".to_string(),
        _ => format!("Intel GPU ({})", device_id),
    }
}

/// Detect AMD discrete GPUs on Windows, which has neither sysfs nor rocm-smi, from the HIP runtime
/// itself: run a ROCm worker binary's `--list-hip-devices` (see `parse_hip_device_list`). Only
/// the runtime knows its own device order, which is what `HIP_VISIBLE_DEVICES` selects by (an
/// integrated GPU, which it lists too, can sit anywhere in it), and which devices are integrated.
/// No ROCm worker binary, no AMD GPU: there would be nothing to run on it.
#[cfg(windows)]
fn detect_amd_gpus_windows(
    explicit_binaries: &HashMap<String, PathBuf>,
    search_dirs: &[PathBuf],
) -> Vec<DetectedGpu> {
    let Some(probe) = find_hip_probe(explicit_binaries, search_dirs) else {
        return Vec::new();
    };
    // The probe starts the HIP runtime at Medium, which obeys whoever serves AMD's developer pipe:
    // not while someone else may (paged there).
    if let Some(why) = crate::windows_amd::devdriver_refusal() {
        tracing::warn!("not listing the AMD GPUs with {}: {why}", probe.display());
        return Vec::new();
    }
    // The probe must see every device, whatever this process was started with.
    let mut cmd = probe_command(&probe);
    cmd.arg("--list-hip-devices")
        .env_remove("HIP_VISIBLE_DEVICES")
        .env_remove("ROCR_VISIBLE_DEVICES")
        .env_remove("CUDA_VISIBLE_DEVICES")
        .env("RUST_LOG", "error");
    // A worker's start-up (a large binary, the HIP runtime) takes longer than a GPU tool's.
    let (outcome, stdout) = zkminer_prover_protocol::proc::output_with_timeout_capturing_stdout(
        &mut cmd,
        GPU_TOOL_TIMEOUT * 4,
        256 * 1024,
    );
    if !matches!(
        outcome,
        zkminer_prover_protocol::proc::Outcome::Ran { success: true, .. }
    ) {
        tracing::warn!(
            "listing HIP devices with {} failed ({})",
            probe.display(),
            outcome.describe()
        );
        return Vec::new();
    }
    let gpus = parse_hip_device_list_with_vram(&stdout);
    if let Ok(mut known) = AMD_HIP_GFX.lock() {
        known
            .get_or_insert_with(HashMap::new)
            .extend(parse_hip_arch_list(&stdout));
    }
    if let Ok(mut known) = AMD_HIP_VRAM.lock() {
        let known = known.get_or_insert_with(HashMap::new);
        for (gpu, vram) in &gpus {
            if let Some(vram) = vram {
                known.insert(gpu.pci_bus_id.clone(), *vram);
            }
        }
    }
    gpus.into_iter().map(|(gpu, _)| gpu).collect()
}

/// Each discrete AMD GPU's memory as the HIP runtime reported it to the last
/// `detect_amd_gpus_windows`, by PCI bus id. Windows has no amdgpu sysfs to read it from.
#[cfg(windows)]
static AMD_HIP_VRAM: std::sync::Mutex<Option<HashMap<String, u64>>> = std::sync::Mutex::new(None);

/// Each AMD GPU's target (`gfx1201`) as the HIP runtime reported it to the last
/// `detect_amd_gpus_windows`, by PCI bus id. Windows has no KFD topology to read it from.
#[cfg(windows)]
static AMD_HIP_GFX: std::sync::Mutex<Option<HashMap<String, String>>> = std::sync::Mutex::new(None);

/// The target of the AMD GPU at `pci_bus_id` as the HIP runtime reported it at discovery
/// (`--list-hip-devices`, on Windows). `None` elsewhere, before discovery, from a worker that
/// predates reporting it, or if unknown.
fn amd_hip_gfx_target(pci_bus_id: &str) -> Option<String> {
    #[cfg(windows)]
    {
        AMD_HIP_GFX.lock().ok()?.as_ref()?.get(pci_bus_id).cloned()
    }
    #[cfg(not(windows))]
    {
        let _ = pci_bus_id;
        None
    }
}

/// Parse the `arch|pci_bus_id|gcnArchName` lines of a ROCm worker's `--list-hip-devices` into
/// each device's target by PCI bus id (see `gfx_target_from_gcn_arch_name`).
#[cfg(any(windows, test))]
fn parse_hip_arch_list(output: &str) -> HashMap<String, String> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.trim().splitn(3, '|');
            if parts.next()?.trim() != "arch" {
                return None;
            }
            let pci_bus_id = normalize_pci_bus_id(parts.next()?);
            let gfx = gfx_target_from_gcn_arch_name(parts.next()?)?;
            (!pci_bus_id.is_empty()).then_some((pci_bus_id, gfx))
        })
        .collect()
}

/// The target a HIP `gcnArchName` names, without its feature flags: `gfx90a:sramecc+:xnack-` ->
/// `gfx90a`, as a HIP binary's code objects are listed (`gpu_code::EmbeddedHipCode`). `None`
/// for anything that is not a `gfx` target.
#[cfg(any(windows, test))]
fn gfx_target_from_gcn_arch_name(name: &str) -> Option<String> {
    let target = name.trim().split(':').next()?.trim().to_ascii_lowercase();
    let suffix = target.strip_prefix("gfx")?;
    (!suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_alphanumeric())).then_some(target)
}

/// The memory of the AMD GPU at `pci_bus_id`, where the platform reports it without sysfs: on
/// Windows, what the HIP runtime said at discovery (`--list-hip-devices`). `None` elsewhere, before
/// discovery, or if unknown.
pub fn amd_hip_vram_bytes(pci_bus_id: &str) -> Option<u64> {
    #[cfg(windows)]
    {
        let key = normalize_pci_bus_id(pci_bus_id);
        AMD_HIP_VRAM.lock().ok()?.as_ref()?.get(&key).copied()
    }
    #[cfg(not(windows))]
    {
        let _ = pci_bus_id;
        None
    }
}

/// The ROCm worker binary to list HIP devices with: an explicitly configured one, else the first
/// `zkminer-prove-<backend>-rocm` where `discover_workers` searches.
#[cfg(windows)]
fn find_hip_probe(
    explicit_binaries: &HashMap<String, PathBuf>,
    search_dirs: &[PathBuf],
) -> Option<PathBuf> {
    for backend in ALL_BACKENDS {
        if let Some(path) = explicit_binaries.get(*backend) {
            if path.is_file()
                && infer_gpu_tag(path) == "rocm"
                && trusted_worker(path, WorkerSource::Configured)
            {
                return Some(path.clone());
            }
        }
    }
    let dirs = worker_search_dirs(search_dirs);
    ALL_BACKENDS.iter().find_map(|backend| {
        let bin_name = worker_binary_name(backend, "rocm");
        search_in_dirs(&bin_name, &dirs).or_else(|| search_in_path(&bin_name))
    })
}

/// Parse `index|pci_bus_id|integrated|total_mem|name` lines (a ROCm worker's
/// `--list-hip-devices`) into the discrete AMD GPUs, keeping HIP's own index.
#[cfg(test)]
fn parse_hip_device_list(output: &str) -> Vec<DetectedGpu> {
    parse_hip_device_list_with_vram(output)
        .into_iter()
        .map(|(gpu, _)| gpu)
        .collect()
}

/// [`parse_hip_device_list`], with each GPU's memory in bytes as HIP reports it (`total_mem`).
#[cfg(any(windows, test))]
fn parse_hip_device_list_with_vram(output: &str) -> Vec<(DetectedGpu, Option<u64>)> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.trim().splitn(5, '|');
            let device_index = parts.next()?.trim().parse::<u32>().ok()?;
            let pci_bus_id = normalize_pci_bus_id(parts.next()?);
            let integrated = parts.next()?.trim() != "0";
            let total_mem = parts.next()?.trim().parse::<u64>().ok().filter(|b| *b > 0);
            let name = parts.next()?.trim().to_string();
            if integrated {
                tracing::debug!("Skipping integrated AMD GPU [{device_index}] {name}");
                return None;
            }
            if pci_bus_id.is_empty() {
                return None;
            }
            let gpu = DetectedGpu {
                gpu_tag: "rocm".to_string(),
                device_index,
                pci_bus_id,
                name,
                // Not a CUDA device; CUDA compute capability does not apply.
                compute_cap: None,
            };
            Some((gpu, total_mem))
        })
        .collect()
}

/// Detect AMD GPUs via /sys/class/drm/card*/device/.
#[cfg_attr(windows, allow(dead_code))]
fn detect_amd_gpus() -> Vec<DetectedGpu> {
    let Some(drm_base) = DRM_CLASS.map(Path::new) else {
        return Vec::new();
    };
    if !drm_base.is_dir() {
        return Vec::new();
    }

    // HIP device indices from the kernel's KFD topology, which needs no ROCm install; rocm-smi's
    // where that cannot be read (and product names, where rocm-smi is installed).
    let kfd_index = KFD_TOPOLOGY
        .map(|topology| kfd_hip_indices(Path::new(topology)))
        .unwrap_or_default();
    let rocm_info = query_rocm_smi_info();

    let mut entries: Vec<_> = match std::fs::read_dir(drm_base) {
        Ok(rd) => rd.filter_map(|e| e.ok()).collect(),
        Err(_) => return Vec::new(),
    };
    // Sort by the numeric cardN suffix, not lexically (else card10 < card2).
    entries.sort_by_key(|e| card_number(&e.file_name().to_string_lossy()));

    let mut gpus = Vec::new();
    // Fallback index counter, used only when rocm-smi can't provide a HIP index.
    let mut fallback_index: u32 = 0;

    for entry in entries {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        // Only look at cardN entries (not card0-DP-1 render nodes etc.)
        if !name_str.starts_with("card") || name_str.contains('-') {
            continue;
        }

        let device_dir = entry.path().join("device");

        // Check vendor is AMD (0x1002)
        let vendor_path = device_dir.join("vendor");
        let vendor = match std::fs::read_to_string(&vendor_path) {
            Ok(v) => v.trim().to_lowercase(),
            Err(_) => continue,
        };
        if vendor != "0x1002" {
            continue;
        }

        // Must have amdgpu driver (gpu_busy_percent exists)
        if !device_dir.join("gpu_busy_percent").exists() {
            continue;
        }

        // Filter out APU iGPUs: must have VRAM > 0
        let vram_path = device_dir.join("mem_info_vram_total");
        if let Ok(vram_str) = std::fs::read_to_string(&vram_path) {
            if let Ok(vram) = vram_str.trim().parse::<u64>() {
                if vram == 0 {
                    continue;
                }
            }
        } else {
            // No VRAM info — likely iGPU, skip
            continue;
        }

        // Read PCI bus ID from uevent
        let pci_bus_id = normalize_pci_bus_id(
            &read_pci_slot_from_uevent(&device_dir.join("uevent")).unwrap_or_default(),
        );
        if pci_bus_id.is_empty() {
            continue;
        }

        // Prefer rocm-smi name, fall back to sysfs
        let gpu_name = rocm_info
            .name_by_bus
            .get(&pci_bus_id)
            .cloned()
            .unwrap_or_else(|| read_amd_gpu_name(&device_dir));

        // HIP_VISIBLE_DEVICES must use the ROCm/HIP device index: KFD's GPU order, which
        // rocm-smi's GPU[N] also reports. The DRM cardN walk order need not match it
        // (an skipped iGPU or non-PCI ordering would shift the index and mis-pin
        // the worker onto the wrong AMD GPU — the same failure class as the CUDA
        // PCI-bus-id bug). Fall back to a positional counter only if neither
        // gave us an index for this bus.
        let device_index = kfd_index
            .get(&pci_bus_id)
            .or_else(|| rocm_info.index_by_bus.get(&pci_bus_id))
            .copied()
            .unwrap_or_else(|| {
                let i = fallback_index;
                fallback_index += 1;
                i
            });

        gpus.push(DetectedGpu {
            gpu_tag: "rocm".to_string(),
            device_index,
            pci_bus_id,
            name: gpu_name,
            // Not a CUDA device; CUDA compute capability does not apply.
            compute_cap: None,
        });
    }

    gpus
}

/// The kernel's KFD topology, which a host with only the amdgpu driver has. None on Windows,
/// which has no KFD: there a path rooted at `/` is relative to the current drive, whose root any
/// local account may create folders in, and a tree there would name every AMD card's target (and
/// `spawn_refusal` refuse every AMD slot the build has code for).
#[cfg(not(windows))]
const KFD_TOPOLOGY: Option<&str> = Some("/sys/class/kfd/kfd/topology");
#[cfg(windows)]
const KFD_TOPOLOGY: Option<&str> = None;

/// A GPU node of the KFD topology.
#[derive(Debug)]
struct KfdGpu {
    /// Its PCI bus id.
    bus: String,
    /// `gfx_target_version`, `major * 10000 + minor * 100 + stepping`; `None` where the kernel
    /// reports none (or 0).
    gfx_version: Option<u64>,
    /// `num_xcc`, its accelerator complex dies: 1 on a consumer card; `None` on a kernel too old
    /// to report it.
    num_xcc: Option<u64>,
}

impl KfdGpu {
    /// Its target, `gfx<major><minor:x><stepping:x>` (`gfx1100` for an RX 7900 XTX).
    fn gfx(&self) -> Option<String> {
        self.gfx_version
            .map(|v| format!("gfx{}{:x}{:x}", v / 10_000, (v / 100) % 100, v % 100))
    }
}

/// The GPU nodes of the kernel's KFD topology (`<topology>/nodes/<n>/properties`), in node order.
/// CPU nodes, which have no SIMDs, are left out. A node's `location_id` is its PCI address,
/// `bus << 8 | device << 3 | function`, in PCI domain `domain`.
///
/// `None` when the topology cannot be read whole: a GPU node missing from the list would shift
/// every later HIP index, and pin a worker onto the wrong card.
fn kfd_gpu_nodes(topology: &Path) -> Option<Vec<KfdGpu>> {
    let mut nodes: Vec<(u32, PathBuf)> = std::fs::read_dir(topology.join("nodes"))
        .ok()?
        .filter_map(|e| e.ok())
        .filter_map(|e| Some((e.file_name().to_str()?.parse().ok()?, e.path())))
        .collect();
    nodes.sort();
    let mut gpus = Vec::new();
    for (_, dir) in nodes {
        let properties = std::fs::read_to_string(dir.join("properties")).ok()?;
        let value = |key: &str| {
            properties.lines().find_map(|line| {
                let (k, v) = line.split_once(' ')?;
                (k == key).then(|| v.trim().parse::<u64>().ok()).flatten()
            })
        };
        if value("simd_count").unwrap_or(0) == 0 {
            continue;
        }
        let (location, domain) = (value("location_id")?, value("domain")?);
        let bus = format!(
            "{domain:04x}:{:02x}:{:02x}.{:x}",
            (location >> 8) & 0xff,
            (location >> 3) & 0x1f,
            location & 0x7
        );
        gpus.push(KfdGpu {
            bus: normalize_pci_bus_id(&bus),
            gfx_version: value("gfx_target_version").filter(|v| *v > 0),
            num_xcc: value("num_xcc"),
        });
    }
    Some(gpus)
}

/// Each AMD GPU's HIP device index, by PCI bus id: HIP numbers the GPUs in the order of their KFD
/// nodes, counting every GPU node (an APU's too). Empty when the topology cannot be read whole.
fn kfd_hip_indices(topology: &Path) -> HashMap<String, u32> {
    kfd_gpu_nodes(topology)
        .unwrap_or_default()
        .into_iter()
        .enumerate()
        .map(|(index, gpu)| (gpu.bus, index as u32))
        .collect()
}

/// The target of the AMD GPU at `pci_bus_id` (`gfx1100` for an RX 7900 XTX), for checking a HIP
/// binary carries code for it (`gpu_code::EmbeddedHipCode`). From the first source that knows it:
/// the kernel's KFD topology (Linux), what the HIP runtime reported at discovery (Windows, which
/// has no KFD), then the card's PCI device id (`amd_gfx_target_for_device_id`), for a worker that
/// does not report its runtime's target.
pub fn amd_gfx_target(pci_bus_id: &str) -> Option<String> {
    let bus = normalize_pci_bus_id(pci_bus_id);
    first_gfx_target(
        &bus,
        &[
            ("the KFD topology", &kfd_gfx_target),
            ("the HIP runtime", &amd_hip_gfx_target),
            ("its PCI device id", &pci_id_gfx_target),
        ],
    )
}

/// A source of AMD GPU targets, by PCI bus id, and what to call it in the log.
type GfxTargetSource<'a> = (&'a str, &'a dyn Fn(&str) -> Option<String>);

/// The target the first of `sources` that knows one gives for the card at `bus`.
fn first_gfx_target(bus: &str, sources: &[GfxTargetSource]) -> Option<String> {
    sources.iter().find_map(|(what, source)| {
        let gfx = source(bus)?;
        tracing::debug!("AMD GPU {bus} is {gfx}, from {what}");
        Some(gfx)
    })
}

/// The target of the AMD GPU at `bus` in the kernel's KFD topology, which a Linux host with the
/// amdgpu driver has. `None` on Windows, without a read ([`KFD_TOPOLOGY`]).
fn kfd_gfx_target(bus: &str) -> Option<String> {
    kfd_gpu(Path::new(KFD_TOPOLOGY?), bus)?.gfx()
}

/// The KFD node of the AMD GPU at `pci_bus_id`.
fn kfd_gpu(topology: &Path, pci_bus_id: &str) -> Option<KfdGpu> {
    let bus = normalize_pci_bus_id(pci_bus_id);
    kfd_gpu_nodes(topology)?
        .into_iter()
        .find(|gpu| gpu.bus == bus)
}

/// The highest `HSA_SCRATCH_SINGLE_LIMIT` the ROCm runtime takes for the AMD GPU at `pci_bus_id`:
/// 4 GiB of scratch (per-lane private memory) per XCC, ROCr's `GpuAgent::MaxScratchDevice` in ROCm
/// 6.4 to 7.2. ROCr cuts a higher limit down to it, printing "User specified scratch limit exceeds
/// device limits" for every queue it creates. ROCm 10.1 allows gfx12 8 GiB per XCC; there 4 GiB
/// changes nothing, because the limit only decides which scratch ROCr gives back after its dispatch,
/// and ROCr gives back any above an eighth of its scratch pool, at most 1 GiB per XCC, regardless
/// (`AcquireQueueMainScratch`). `None` when the card's KFD node cannot be read, and on Windows
/// ([`KFD_TOPOLOGY`]).
pub fn amd_max_scratch_bytes(pci_bus_id: &str) -> Option<u64> {
    let gpu = kfd_gpu(Path::new(KFD_TOPOLOGY?), pci_bus_id)?;
    Some(max_scratch_bytes(gpu.num_xcc))
}

/// ROCr's scratch aperture for a card of `num_xcc` XCCs, as the KFD reports it: a kernel too old to
/// report any has single-XCC cards.
fn max_scratch_bytes(num_xcc: Option<u64>) -> u64 {
    (4u64 << 30).saturating_mul(num_xcc.unwrap_or(1).max(1))
}

/// The target of the AMD GPU at `bus` from its PCI device id, which Windows lists with the display
/// devices (`WINDOWS_DISPLAY_DEVICES_PS`; read once). `None` elsewhere: a Linux host has the KFD
/// topology.
fn pci_id_gfx_target(bus: &str) -> Option<String> {
    #[cfg(windows)]
    {
        static DEVICE_IDS: std::sync::OnceLock<HashMap<String, u16>> = std::sync::OnceLock::new();
        let ids = DEVICE_IDS.get_or_init(|| {
            run_windows_display_devices_ps("AMD GPU device ids")
                .map(|out| parse_windows_amd_device_ids(&out))
                .unwrap_or_default()
        });
        amd_gfx_target_for_device_id(*ids.get(bus)?).map(str::to_string)
    }
    #[cfg(not(windows))]
    {
        let _ = bus;
        None
    }
}

/// Parse `name|PNPDeviceID|location[|memory]` lines (`WINDOWS_DISPLAY_DEVICES_PS`) into each AMD
/// display device's PCI device id, by PCI bus id.
#[cfg(any(windows, test))]
fn parse_windows_amd_device_ids(output: &str) -> HashMap<String, u16> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.trim().splitn(6, '|');
            let _name = parts.next()?;
            let pnp_id = parts.next()?.trim().to_uppercase();
            let location = parts.next().unwrap_or("").trim();
            let _memory = parts.next();
            let (bus, address) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
            let ids = pnp_id.strip_prefix("PCI\\VEN_1002&DEV_")?;
            let device_id = u16::from_str_radix(ids.get(..4)?, 16).ok()?;
            Some((
                display_device_pci_bus_id(bus, address, location)?,
                device_id,
            ))
        })
        .collect()
}

/// The HIP target of an AMD (vendor 0x1002) GPU by PCI device id, for the RDNA 2, 3 and 4 parts;
/// `None` for any other, which is then not checked.
///
/// The ids are the amdgpu driver's for its RDNA 2 dies (Linux `drivers/gpu/drm/amd/amdgpu/
/// amdgpu_drv.c` `pciidlist`: SIENNA_CICHLID = Navi 21, NAVY_FLOUNDER = Navi 22,
/// DIMGREY_CAVEFISH = Navi 23, BEIGE_GOBY = Navi 24, YELLOW_CARP = Rembrandt). The driver matches
/// newer dies by class and reads their IP versions instead, so for those, and for Van Gogh and
/// Raphael, the ids are the PCI ID Repository's (pci-ids.ucw.cz, vendor 1002) for each die. The
/// target is the one the kernel's KFD reports for the die's GC IP version
/// (`drivers/gpu/drm/amd/amdkfd/kfd_device.c`, `gfx_target_version`), which is what the HIP
/// runtime names it: Navi 31 (GC 11.0.0) gfx1100, Navi 32 (11.0.3) gfx1101, Navi 33 (11.0.2)
/// gfx1102, Phoenix and Hawk Point (11.0.1, 11.0.4) gfx1103, Strix (11.5.0) gfx1150, Strix Halo
/// (11.5.1) gfx1151, Krackan (11.5.2) gfx1152, Navi 44 (12.0.0) gfx1200, Navi 48 (12.0.1)
/// gfx1201; Mendocino (10.3.7) is reported as gfx1036, as Raphael is.
#[cfg(any(windows, test))]
fn amd_gfx_target_for_device_id(device_id: u16) -> Option<&'static str> {
    Some(match device_id {
        // Navi 21: RX 6800 / 6800 XT / 6900 XT / 6950 XT, PRO W6800, V620.
        0x73a0..=0x73a3 | 0x73a5 | 0x73a8 | 0x73a9 | 0x73ab..=0x73af | 0x73bf => "gfx1030",
        // Navi 22: RX 6700 / 6700 XT / 6750 XT, 6800M.
        0x73c0 | 0x73c1 | 0x73c3 | 0x73da..=0x73df => "gfx1031",
        // Navi 23: RX 6600 / 6600 XT / 6650 XT, PRO W6600.
        0x73e0..=0x73e3 | 0x73e8..=0x73ed | 0x73ef | 0x73ff => "gfx1032",
        // Van Gogh (Steam Deck).
        0x163f => "gfx1033",
        // Navi 24: RX 6400 / 6500 XT, PRO W6400.
        0x7420..=0x7424 | 0x743f => "gfx1034",
        // Rembrandt: Radeon 660M / 680M.
        0x164d | 0x1681 => "gfx1035",
        // Raphael, Granite Ridge, Mendocino: Radeon 610M.
        0x164e | 0x13c0 | 0x1506 => "gfx1036",
        // Navi 31: RX 7900 XT / XTX / GRE, PRO W7800 / W7900.
        0x7448..=0x744c | 0x745e => "gfx1100",
        // Navi 32: RX 7700 XT / 7800 XT, PRO W7700, V710.
        0x7460 | 0x7461 | 0x7470 | 0x747e => "gfx1101",
        // Navi 33: RX 7600 / 7600 XT / 7500 / 7400, PRO W7600 / W7500.
        0x73f0 | 0x7480 | 0x7481 | 0x7483 | 0x7487 | 0x7489 | 0x748b | 0x7499 | 0x749f => "gfx1102",
        // Phoenix, Hawk Point: Radeon 740M / 760M / 780M.
        0x15bf | 0x15c8 | 0x164f | 0x1900 | 0x1901 => "gfx1103",
        // Strix: Radeon 880M / 890M.
        0x150e => "gfx1150",
        // Strix Halo: Radeon 8050S / 8060S.
        0x1586 => "gfx1151",
        // Krackan: Radeon 840M / 860M.
        0x1114 => "gfx1152",
        // Navi 44: RX 9060 XT.
        0x7590 => "gfx1200",
        // Navi 48: RX 9070 / 9070 XT / 9070 GRE, AI PRO R9700.
        0x7550 | 0x7551 => "gfx1201",
        _ => return None,
    })
}

/// The binary holding a backend's HIP device code, for `gpu_code::EmbeddedHipCode` to read: the
/// risc0 worker itself, or the SP1 HIP server the SP1 worker will run.
pub fn hip_code_binary(backend: &str, worker: &Path) -> Option<PathBuf> {
    if backend != "sp1" {
        return Some(worker.to_path_buf());
    }
    let install = std::env::var(zkminer_prover_protocol::types::SP1_SERVER_INSTALL_ENV)
        .map_or(true, |v| v.trim() != "0");
    sp1_named_server_for(
        sp1_server_name("rocm")?,
        worker,
        install,
        dirs::home_dir().as_deref(),
    )
}

/// Parse the numeric suffix of a DRM node name like "card10" -> 10.
/// Non-cardN names sort last (u32::MAX) so they don't disturb ordering.
fn card_number(name: &str) -> u32 {
    name.strip_prefix("card")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(u32::MAX)
}

/// Normalize a PCI bus id to the canonical lowercase 4-digit-domain form,
/// e.g. `0000:06:1b.0`.
///
/// This MUST agree byte-for-byte with `zkminer_tui::hardware::normalize_pci_bus_id`,
/// because the two are joined as strings across the crate boundary: the TUI matches
/// benchmark rows and worker slots to physical cards on this value.
///
/// The formats genuinely differ by source. `nvidia-smi` emits an 8-digit domain
/// (`00000000:06:1B.0`) while sysfs `uevent` emits 4 (`0000:06:10.0`). Lowercasing
/// alone -- which is all this did before -- leaves the two incomparable, so a
/// bus-id join would match every AMD card and silently miss every NVIDIA one.
pub fn normalize_pci_bus_id(id: &str) -> String {
    let id = id.trim().to_lowercase();
    let Some(first_colon) = id.find(':') else {
        return id;
    };
    let (domain, rest) = id.split_at(first_colon);
    // Trim an over-long domain to its last 4 hex digits ("00000000" -> "0000"). By `get`: the
    // text comes from tools, drivers and files, and an offset inside a character of a malformed
    // one leaves it as it is (it then matches no card) instead of panicking.
    let last4 = domain
        .len()
        .checked_sub(4)
        .filter(|cut| *cut > 0)
        .and_then(|cut| domain.get(cut..));
    match last4 {
        Some(last4) => format!("{last4}{rest}"),
        None => id,
    }
}

/// Parse PCI_SLOT_NAME from a uevent file.
pub(crate) fn read_pci_slot_from_uevent(path: &Path) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    for line in content.lines() {
        if let Some(val) = line.strip_prefix("PCI_SLOT_NAME=") {
            return Some(val.trim().to_string());
        }
    }
    None
}

/// Read AMD GPU name from sysfs, with fallbacks.
fn read_amd_gpu_name(device_dir: &Path) -> String {
    // Try product_name first (available on some cards)
    if let Ok(name) = std::fs::read_to_string(device_dir.join("product_name")) {
        let name = name.trim().to_string();
        if !name.is_empty() {
            return name;
        }
    }
    let read = |file: &str| {
        std::fs::read_to_string(device_dir.join(file))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    let (device_id, revision) = (read("device"), read("revision"));
    // The marketing name from libdrm's table, which Mesa installs (libdrm-common): a host with only
    // the GPU driver has no rocm-smi to ask.
    if let Some(name) = [
        "/usr/share/libdrm/amdgpu.ids",
        "/usr/local/share/libdrm/amdgpu.ids",
    ]
    .iter()
    .filter_map(|path| std::fs::read_to_string(path).ok())
    .find_map(|ids| amdgpu_ids_name(&ids, &device_id, &revision))
    {
        return name;
    }
    // Fallback: device ID
    if !device_id.is_empty() {
        return format!("AMD GPU ({})", device_id);
    }
    "AMD GPU".to_string()
}

/// The product name libdrm's `amdgpu.ids` gives a device id and revision (sysfs's `0x744c` and
/// `0xc8`), from its `744C,\tC8,\tAMD Radeon RX 7900 XTX` lines.
fn amdgpu_ids_name(ids: &str, device_id: &str, revision: &str) -> Option<String> {
    let hex = |s: &str| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok();
    let (device, revision) = (hex(device_id)?, hex(revision)?);
    ids.lines().find_map(|line| {
        let mut fields = line.splitn(3, ',');
        let (d, r, name) = (fields.next()?, fields.next()?, fields.next()?);
        (hex(d)? == device && hex(r)? == revision).then(|| name.trim().to_string())
    })
}

/// rocm-smi enumeration info, keyed by lowercase PCI bus id.
#[derive(Default)]
struct RocmSmiInfo {
    /// PCI bus id -> Card Series name.
    name_by_bus: HashMap<String, String>,
    /// PCI bus id -> rocm-smi `GPU[N]` index. This index IS the ROCm/HIP device
    /// index, so it's the correct value for HIP_VISIBLE_DEVICES — unlike the DRM
    /// `cardN` walk order, which need not match HIP enumeration.
    index_by_bus: HashMap<String, u32>,
}

/// Query rocm-smi for GPU names and the authoritative HIP device index per PCI bus.
fn query_rocm_smi_info() -> RocmSmiInfo {
    let mut info = RocmSmiInfo::default();
    let (outcome, text) = zkminer_prover_protocol::proc::output_with_timeout_capturing_stdout(
        std::process::Command::new("rocm-smi").args(["--showproductname", "--showbus"]),
        GPU_TOOL_TIMEOUT,
        256 * 1024,
    );
    if !matches!(
        outcome,
        zkminer_prover_protocol::proc::Outcome::Ran { success: true, .. }
    ) {
        tracing::warn!("rocm-smi did not answer ({})", outcome.describe());
        return info;
    }

    // Parse GPU indices to PCI bus IDs and card series names
    let mut bus_ids: HashMap<String, String> = HashMap::new();
    let mut series: HashMap<String, String> = HashMap::new();

    for line in text.lines() {
        let line = line.trim();
        // "GPU[0]		: PCI Bus: 0000:00:10.0"
        if line.contains("PCI Bus:") {
            if let (Some(idx), Some(bus)) = (
                line.split('[').nth(1).and_then(|s| s.split(']').next()),
                line.split("PCI Bus:").nth(1),
            ) {
                bus_ids.insert(idx.trim().to_string(), bus.trim().to_lowercase());
            }
        }
        // "GPU[0]		: Card Series: 		AMD Radeon RX 9070 XT"
        if line.contains("Card Series:") {
            if let (Some(idx), Some(name)) = (
                line.split('[').nth(1).and_then(|s| s.split(']').next()),
                line.split("Card Series:").nth(1),
            ) {
                let name = name.trim().to_string();
                if !name.is_empty() {
                    series.insert(idx.trim().to_string(), name);
                }
            }
        }
    }

    // Map PCI bus ID -> card series name, and PCI bus ID -> HIP index.
    for (idx, bus_id) in &bus_ids {
        if let Some(name) = series.get(idx) {
            info.name_by_bus.insert(bus_id.clone(), name.clone());
        }
        if let Ok(i) = idx.parse::<u32>() {
            info.index_by_bus.insert(bus_id.clone(), i);
        }
    }
    info
}

/// Search for all available worker binaries.
///
/// `explicit_binaries`: backend -> exact path (highest priority, overrides all)
/// `search_dirs`: additional directories to search
///
/// GPU binaries are auto-expanded into one entry per detected physical GPU.
pub fn discover_workers(
    explicit_binaries: &HashMap<String, PathBuf>,
    search_dirs: &[PathBuf],
) -> Vec<DiscoveredWorker> {
    discover_workers_reporting(explicit_binaries, search_dirs, &|_| {})
}

/// `discover_workers`, telling `report` which GPU vendor it is checking, for a startup display.
pub fn discover_workers_reporting(
    explicit_binaries: &HashMap<String, PathBuf>,
    search_dirs: &[PathBuf],
    report: &dyn Fn(&str),
) -> Vec<DiscoveredWorker> {
    survey_workers(explicit_binaries, search_dirs, report).workers
}

/// What worker discovery found: the GPUs, a worker for each card a binary was found for, and the
/// directories it searched.
#[derive(Debug, Clone, Default)]
pub struct DiscoverySurvey {
    pub gpus: Vec<DetectedGpu>,
    pub workers: Vec<DiscoveredWorker>,
    /// Searched in this order, then `PATH`.
    pub searched: Vec<PathBuf>,
}

/// The directories searched for worker binaries, in order (then `PATH`): the configured ones,
/// `~/.zkminer/provers`, and the directory of the running executable.
pub fn worker_search_dirs(search_dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut all_dirs: Vec<PathBuf> = search_dirs.to_vec();
    if let Some(home_dir) = dirs::home_dir() {
        all_dirs.push(home_dir.join(".zkminer").join("provers"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            all_dirs.push(parent.to_path_buf());
        }
    }
    all_dirs
}

/// The binary of the Keccak STARK stage's CPU unit (`zkminer-prove-risc0-cpu`, a risc0 worker built
/// without a GPU feature): `ZKMINER_RISC0_PQ_UNIT` when set (a path), else the first executable of
/// that name in [`worker_search_dirs`], then `$PATH`. `None` when there is none: the host then
/// claims no Keccak STARK job.
pub fn pq_unit_binary(search_dirs: &[PathBuf]) -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(PQ_UNIT_ENV).filter(|p| !p.is_empty()) {
        let p = PathBuf::from(p);
        return (p.is_file() && is_executable(&p) && trusted_worker(&p, WorkerSource::Variable))
            .then_some(p);
    }
    search_in_dirs(PQ_UNIT_BINARY, &worker_search_dirs(search_dirs))
        .or_else(|| search_in_path(PQ_UNIT_BINARY))
}

/// The CPU unit's binary name (see [`pq_unit_binary`]).
pub const PQ_UNIT_BINARY: &str = "zkminer-prove-risc0-cpu";

/// An explicit path for the CPU unit's binary (see [`pq_unit_binary`]).
pub const PQ_UNIT_ENV: &str = "ZKMINER_RISC0_PQ_UNIT";

/// The file names a `backend` worker for `gpu_tag` cards is looked for under: the vendor's own,
/// then the generic one.
pub fn worker_file_names(backend: &str, gpu_tag: &str) -> Vec<String> {
    let mut names = vec![worker_file_name(&worker_binary_name(backend, gpu_tag))];
    if gpu_tag != "generic" {
        names.push(worker_file_name(&worker_binary_name(backend, "generic")));
    }
    names
}

/// Files in `dirs` named like a `backend` worker for `gpu_tag` cards that discovery skips because
/// they are not executable (on unix; elsewhere, none).
pub fn non_executable_workers(backend: &str, gpu_tag: &str, dirs: &[PathBuf]) -> Vec<PathBuf> {
    worker_file_names(backend, gpu_tag)
        .iter()
        .flat_map(|name| dirs.iter().map(move |d| d.join(name)))
        .filter(|p| p.is_file() && !is_executable(p))
        .collect()
}

/// [`discover_workers_reporting`], keeping the GPUs it detected and where it looked.
pub fn survey_workers(
    explicit_binaries: &HashMap<String, PathBuf>,
    search_dirs: &[PathBuf],
    report: &dyn Fn(&str),
) -> DiscoverySurvey {
    let gpus = detect_all_gpus_with(explicit_binaries, search_dirs, report);
    let mut found: Vec<DiscoveredWorker> = Vec::new();

    for backend in ALL_BACKENDS {
        // 1. Explicit path from config. Normally NOT auto-expanded, because the user controls GPU
        //    visibility through their own environment.
        //
        //    The exception is a backend that cannot take `CUDA_VISIBLE_DEVICES` at all. For SP1 the
        //    "user controls visibility" premise is simply false: whatever the operator sets, the SDK
        //    overrides it on the `sp1-gpu-server` child. So leaving the explicit path unexpanded did not
        //    hand control to the operator, it silently removed it — `sp1:generic` has no per-card lock,
        //    is absent from `proving_gpu_count`, maps to the CPU device id, and always lands on device
        //    0. Putting `worker_binaries = { sp1 = "..." }` in `config.toml`, the documented way to pin
        //    a binary, reverted every property this module exists to provide, without a warning.
        if let Some(path) = explicit_binaries.get(*backend) {
            // One that may not be run (`trusted_worker`, which said why) is passed over as a
            // missing one is: the search below takes the first that may.
            if path.is_file() && trusted_worker(path, WorkerSource::Configured) {
                let gpu_tag = infer_gpu_tag(path);
                let cuda_cards: Vec<&DetectedGpu> =
                    if gpu_tag == "generic" && drives_cuda_without_visibility_pin(backend) {
                        gpus.iter()
                            .filter(|g| sp1_serves_card(&g.gpu_tag, path))
                            .collect()
                    } else {
                        Vec::new()
                    };
                if cuda_cards.is_empty()
                    && gpu_tag == "generic"
                    && leaves_out_unpinned_worker(backend, gpu_name_filter().as_deref())
                {
                    // See `leaves_out_unpinned_worker`.
                } else if cuda_cards.is_empty() {
                    found.push(DiscoveredWorker {
                        backend: backend.to_string(),
                        gpu_tag,
                        device_index: None,
                        pci_bus_id: None,
                        gpu_name: None,
                        compute_cap: None,
                        path: path.clone(),
                    });
                } else {
                    for gpu in cuda_cards {
                        found.push(DiscoveredWorker {
                            backend: backend.to_string(),
                            gpu_tag: gpu.gpu_tag.clone(),
                            device_index: Some(gpu.device_index),
                            pci_bus_id: Some(gpu.pci_bus_id.clone()),
                            gpu_name: Some(gpu.name.clone()),
                            compute_cap: gpu.compute_cap,
                            path: path.clone(),
                        });
                    }
                }
                continue;
            } else if !path.is_file() {
                tracing::warn!(
                    "Configured worker binary for {backend} not found at {}",
                    path.display()
                );
            }
        }

        // Build search directories list: configured -> ~/.zkminer/provers/ -> sibling of exe
        let all_dirs = worker_search_dirs(search_dirs);

        // Search for each GPU variant
        for gpu_tag in GPU_TAGS {
            let bin_name = worker_binary_name(backend, gpu_tag);

            let bin_path =
                search_in_dirs(&bin_name, &all_dirs).or_else(|| search_in_path(&bin_name));

            let Some(path) = bin_path else {
                continue;
            };

            // A backend that drives CUDA without being able to take the visibility pin is expanded
            // per-card like any CUDA worker, even though its binary name carries no `-cuda` suffix.
            // That is what buys it a per-card lock, a place in the capacity count, and a device it
            // can be routed to. See `drives_cuda_without_visibility_pin`.
            let cuda_tags: Vec<&DetectedGpu> =
                if *gpu_tag == "generic" && drives_cuda_without_visibility_pin(backend) {
                    gpus.iter()
                        .filter(|g| sp1_serves_card(&g.gpu_tag, &path))
                        .collect()
                } else {
                    Vec::new()
                };
            if !cuda_tags.is_empty() {
                for gpu in cuda_tags {
                    found.push(DiscoveredWorker {
                        backend: backend.to_string(),
                        // The card's vendor, not `generic`: this is the occupancy fact, and every
                        // consumer of `gpu_tag` (`physical_gpu_id`, `gpu_device_id`,
                        // `proving_gpu_count`) wants it. The pin is withheld separately, in `gpu_env`.
                        gpu_tag: gpu.gpu_tag.clone(),
                        device_index: Some(gpu.device_index),
                        pci_bus_id: Some(gpu.pci_bus_id.clone()),
                        gpu_name: Some(gpu.name.clone()),
                        compute_cap: gpu.compute_cap,
                        path: path.clone(),
                    });
                }
            } else if *gpu_tag == "generic"
                && leaves_out_unpinned_worker(backend, gpu_name_filter().as_deref())
            {
                // See `leaves_out_unpinned_worker`.
            } else if *gpu_tag == "generic" {
                // Generic binary: single entry, no GPU pinning
                found.push(DiscoveredWorker {
                    backend: backend.to_string(),
                    gpu_tag: gpu_tag.to_string(),
                    device_index: None,
                    pci_bus_id: None,
                    gpu_name: None,
                    compute_cap: None,
                    path,
                });
            } else {
                // GPU binary: expand into one entry per detected GPU of this vendor
                let vendor_gpus: Vec<&DetectedGpu> =
                    gpus.iter().filter(|g| g.gpu_tag == *gpu_tag).collect();

                if vendor_gpus.is_empty() {
                    // Binary exists but no GPUs of this vendor detected — skip silently
                    tracing::debug!(
                        "Found {} but no {} GPUs detected, skipping",
                        bin_name,
                        gpu_tag
                    );
                    continue;
                }

                for gpu in vendor_gpus {
                    found.push(DiscoveredWorker {
                        backend: backend.to_string(),
                        gpu_tag: gpu_tag.to_string(),
                        device_index: Some(gpu.device_index),
                        pci_bus_id: Some(gpu.pci_bus_id.clone()),
                        gpu_name: Some(gpu.name.clone()),
                        compute_cap: gpu.compute_cap,
                        path: path.clone(),
                    });
                }
            }
        }
    }

    DiscoverySurvey {
        gpus,
        workers: found,
        searched: worker_search_dirs(search_dirs),
    }
}

/// Which devices and backends get workers (`[prover] devices`, `exclude_devices`, `backends`):
/// device ids are benchmark device ids (`gpu0` NVIDIA, `gpu-rocm0` AMD, `gpu-intel0` Intel,
/// `gpu-metal0` Apple, `cpu` the CPU provers), matched without regard to case. Empty lists select
/// everything, so the default leaves discovery exactly as it was.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceSelection {
    /// Only these devices (empty: all).
    pub devices: Vec<String>,
    /// Never these devices; wins over `devices`.
    pub exclude_devices: Vec<String>,
    /// Only these backends (empty: all).
    pub backends: Vec<String>,
}

impl DeviceSelection {
    pub fn from_config(p: &zkminer_config::config::ProverConfig) -> Self {
        DeviceSelection {
            devices: p.devices.clone(),
            exclude_devices: p.exclude_devices.clone(),
            backends: p.backends.clone(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.devices.is_empty() && self.exclude_devices.is_empty() && self.backends.is_empty()
    }

    fn has(list: &[String], id: &str) -> bool {
        list.iter().any(|d| d.trim().eq_ignore_ascii_case(id))
    }

    /// Whether a `backend` worker on `device` is kept.
    pub fn keeps(&self, backend: &str, device: &str) -> bool {
        (self.backends.is_empty() || Self::has(&self.backends, backend))
            && (self.devices.is_empty() || Self::has(&self.devices, device))
            && !Self::has(&self.exclude_devices, device)
    }

    /// Whether worker `w` is kept. An unpinned generic worker of a backend that drives CUDA
    /// without the visibility pin (SP1, started when no card it serves was detected) carries the
    /// id `cpu` but proves on CUDA device 0, so it must pass as both: left out when either is
    /// excluded, and kept by a `devices` list only when that names both.
    pub fn keeps_worker(&self, w: &DiscoveredWorker) -> bool {
        let device = worker_device_id(w);
        self.keeps(&w.backend, &device)
            && (!lands_on_cuda_device_0(&w.backend, &w.gpu_tag) || self.keeps(&w.backend, "gpu0"))
    }

    /// Keep the workers this selection allows. Returns what to WARN about: an id or backend that
    /// names nothing found here (a typo selects nothing, silently, otherwise), and a selection
    /// that leaves no worker at all.
    pub fn apply(&self, workers: &mut Vec<DiscoveredWorker>) -> Vec<String> {
        if self.is_empty() {
            return Vec::new();
        }
        let mut found: Vec<String> = workers.iter().map(worker_device_id).collect();
        found.sort();
        found.dedup();
        let mut warnings = Vec::new();
        for (key, list) in [
            ("devices", &self.devices),
            ("exclude_devices", &self.exclude_devices),
        ] {
            for id in list {
                if !found.iter().any(|f| f.eq_ignore_ascii_case(id.trim())) {
                    warnings.push(format!(
                        "[prover] {key} names {id:?}, which no worker here has (found: {})",
                        if found.is_empty() {
                            "none".to_string()
                        } else {
                            found.join(", ")
                        }
                    ));
                }
            }
        }
        for b in &self.backends {
            if !ALL_BACKENDS
                .iter()
                .any(|k| k.eq_ignore_ascii_case(b.trim()))
            {
                warnings.push(format!(
                    "[prover] backends names {b:?}, which is not a backend (use {})",
                    ALL_BACKENDS.join(", ")
                ));
            }
        }
        for w in workers.iter() {
            if lands_on_cuda_device_0(&w.backend, &w.gpu_tag)
                && self.keeps(&w.backend, &worker_device_id(w))
                && !self.keeps_worker(w)
            {
                warnings.push(format!(
                    "no CUDA card the {} worker can drive was detected, so it would run unpinned \
                     on CUDA device 0, which [prover] devices / exclude_devices leave out: not \
                     starting it",
                    w.backend
                ));
            }
        }
        let before = workers.len();
        workers.retain(|w| self.keeps_worker(w));
        if before > 0 && workers.is_empty() {
            warnings.push(
                "[prover] devices / exclude_devices / backends leave no prover worker: this host \
                 proves nothing"
                    .to_string(),
            );
        }
        warnings
    }
}

/// A worker's benchmark device id, as `SlotCheck::device_id` names its slot: `cpu` for a generic
/// worker, else its vendor's card (card 0 for an explicit vendor binary with no index).
pub fn worker_device_id(w: &DiscoveredWorker) -> String {
    match (w.gpu_tag.as_str(), w.device_index) {
        ("generic", _) => "cpu".to_string(),
        (tag, Some(i)) => crate::dispatcher::WorkerPool::gpu_device_id(tag, &i.to_string()),
        (tag, None) => crate::dispatcher::WorkerPool::gpu_device_id(tag, "0"),
    }
}

/// The visibility variables the miner sets for each pinned worker, by vendor tag.
const VISIBILITY_VARS: &[(&str, &str)] = &[
    ("cuda", "CUDA_VISIBLE_DEVICES"),
    ("rocm", "HIP_VISIBLE_DEVICES"),
    ("rocm", "ROCR_VISIBLE_DEVICES"),
    ("intel", "ZE_AFFINITY_MASK"),
];

/// The WARN for each visibility variable set in the miner's environment (`get`) that its per-card
/// pins replace: a worker pinned to one card gets that card's index whatever the operator set, so
/// the variable selects nothing. `[prover] devices` is the way to choose cards.
pub fn visibility_overrides(
    workers: &[DiscoveredWorker],
    get: impl Fn(&str) -> Option<String>,
) -> Vec<String> {
    VISIBILITY_VARS
        .iter()
        .filter(|(tag, _)| {
            workers
                .iter()
                .any(|w| w.gpu_tag == *tag && w.device_index.is_some())
        })
        .filter_map(|(_, var)| {
            let v = get(var).filter(|v| !v.trim().is_empty())?;
            Some(format!(
                "{var}={v} is set, but the miner pins each worker to its own card and replaces it, \
                 so it does not choose the cards: use [prover] devices / exclude_devices (by the \
                 ids the log lists, e.g. gpu0, gpu-rocm1) or {GPU_NAME_FILTER_ENV}"
            ))
        })
        .collect()
}

/// Check the one assumption every device pin in this program rests on.
///
/// We take `device_index` from `nvidia-smi`'s own index column and hand it to CUDA under
/// `CUDA_DEVICE_ORDER=PCI_BUS_ID`, which orders devices by PCI bus id. Those two agree only because
/// NVML enumerates in PCI order — true on this box (index 0 = 06:10.0, index 1 = 06:1B.0, and sorting
/// the bus ids gives the same ranking) and true in general, but nowhere guaranteed by us.
///
/// If they ever disagreed, every pin in the program would name the wrong card: a proof would run on a
/// GPU other than the one whose per-card lock it holds, so SP1 and risc0 could double-book one card
/// while each believed it had its own, the VRAM floor would route large jobs to the small card, and
/// the dashboard would attribute work to the wrong row. All of it silent. Since the whole routing
/// guarantee hangs on it, say so loudly rather than assume it.
///
/// Warn-only: refusing to mine over a reordered enumeration would be worse than mining with a
/// warning, and the operator can set `ZKMINER_GPU_NAME_FILTER` to a single card to sidestep it.
/// Does `nvidia-smi`'s index order agree with PCI bus order? See the warner below for why it matters.
fn index_order_matches_pci_order(gpus: &[DetectedGpu]) -> bool {
    let mut by_bus: Vec<&DetectedGpu> = gpus.iter().collect();
    by_bus.sort_by(|a, b| a.pci_bus_id.cmp(&b.pci_bus_id));
    // Compare the indices against their own sorted ORDER, not against 0..n.
    //
    // `ZKMINER_GPU_NAME_FILTER` drops cards while deliberately keeping nvidia-smi's original index, so
    // filtering to the 4090 leaves a single GPU with `device_index == 1`. Against 0..n that reads as a
    // reordered enumeration and emitted an error advising the operator to set the very variable they
    // had just set — which teaches them to ignore the one alarm that means the routing guarantee is
    // void. What actually matters is whether index order and bus order AGREE, which is preserved by
    // filtering.
    by_bus
        .windows(2)
        .all(|w| w[0].device_index < w[1].device_index)
}

fn warn_if_index_order_is_not_pci_order(gpus: &[DetectedGpu]) {
    if index_order_matches_pci_order(gpus) {
        return;
    }
    let mut by_bus: Vec<&DetectedGpu> = gpus.iter().collect();
    by_bus.sort_by(|a, b| a.pci_bus_id.cmp(&b.pci_bus_id));
    for (rank, gpu) in by_bus.iter().enumerate() {
        if gpu.device_index as usize != rank {
            tracing::error!(
                "GPU enumeration does not match PCI bus order: {} reports index {} but is PCI rank \
                 {rank}. Every device pin in this miner assumes the two agree (we pass nvidia-smi's \
                 index to CUDA under CUDA_DEVICE_ORDER=PCI_BUS_ID), so proofs may run on a different \
                 card than the one whose VRAM lock they hold — two backends could double-book one \
                 card, and large jobs could be routed to the smaller one. Consider restricting to a \
                 single card with ZKMINER_GPU_NAME_FILTER until this is understood.",
                gpu.name,
                gpu.device_index,
            );
            return;
        }
    }
}

/// Does this backend drive a CUDA card while being unable to accept `CUDA_VISIBLE_DEVICES`?
///
/// SP1 is the case this exists for, and it is worth spelling out because the obvious fix is wrong.
///
/// `zkminer-prove-sp1` forks `sp1-gpu-server` (a 236 MB CUDA process measured holding 10.3 GB of
/// VRAM) yet carries no `-cuda` suffix, so `infer_gpu_tag` called it `generic`. A generic slot gets a
/// 2-part key, which cost three separate things: `physical_gpu_id` returned `None` so SP1 took no
/// per-card lock and could double-book a card with risc0; `proving_gpu_count` did not count it; and
/// no device could be chosen for it at all, so it silently always used CUDA device 0.
///
/// Re-tagging it `cuda` to earn those things was TRIED and REVERTED — `sp1:cuda:0` and `sp1:cuda:1`
/// both died with "process died (EOF)" in ~7s — and the cause is now understood, having first been
/// misdiagnosed as the visibility pin. It was not the pin. `sp1/crates/cuda/src/server.rs` does
/// `cmd.env("CUDA_VISIBLE_DEVICES", cuda_id.to_string())` on the server child, which OVERRIDES
/// whatever the worker had, and `cuda_id` comes from `CudaProver::new_with_id` — never from the
/// worker's environment. So our pin could not reach the server at all; it was useless, not harmful.
///
/// What actually broke was the SOCKET. Re-tagging produced two SP1 worker PROCESSES, and at the time
/// neither passed a device id, so both called `CudaClient::connect(0)`. The SDK's client cache is
/// process-local (`static CLIENT` in `crates/cuda/src/client.rs`), so the second process could not see
/// the first's server and started its own for device 0 — which unlinks and rebinds
/// `/tmp/sp1-cuda-0.sock`. Both clients then talked to one server on one card, double-booked its VRAM,
/// and died within seconds. On both keys, which is exactly what was observed.
///
/// So the fix is to give each worker a DISTINCT device id: distinct `cuda_id` means a distinct socket
/// and a distinct server, which is what makes two SP1 workers able to coexist. Occupancy — the
/// per-card lock, the capacity count, routing — comes from the per-device slot key, and the id is
/// carried in `types::CUDA_DEVICE_ID_ENV` so the worker can hand it to the SDK's own `with_device_id`
/// and let the SDK set `CUDA_VISIBLE_DEVICES` on its child the way it expects to.
pub fn drives_cuda_without_visibility_pin(backend: &str) -> bool {
    backend == "sp1"
}

/// Whether a worker of `backend` with `gpu_tag` is the unpinned generic one that, driving CUDA
/// without the visibility pin, lands on CUDA device 0 (`gpu0`) under the id `cpu`.
pub fn lands_on_cuda_device_0(backend: &str, gpu_tag: &str) -> bool {
    gpu_tag == "generic" && drives_cuda_without_visibility_pin(backend)
}

/// Whether the unpinned generic worker of `backend` is left out, saying why: one that drives CUDA
/// without the visibility pin (SP1) and serves none of the cards kept, while the operator chose the
/// cards by name (`filter`, [`GPU_NAME_FILTER_ENV`]). Started unpinned, its SDK takes CUDA device 0,
/// which is then a card the filter left out (or no card at all), under the id `cpu`, with no card
/// lock and out of reach of `exclude_devices`.
fn leaves_out_unpinned_worker(backend: &str, filter: Option<&str>) -> bool {
    let Some(filter) = filter else {
        return false;
    };
    if !drives_cuda_without_visibility_pin(backend) {
        return false;
    }
    tracing::warn!(
        "{GPU_NAME_FILTER_ENV}={filter:?} keeps no card the {backend} worker can drive; not starting \
         it unpinned, where it would take CUDA device 0 whatever the filter says"
    );
    true
}

/// Is this backend known to FAULT on a card of this compute capability, regardless of its size?
///
/// Currently NOTHING is. Kept because the mechanism earned its place and the next architecture may
/// need it, and because the history is worth not relearning.
///
/// SP1 did fault on `sm_120` (Blackwell): a 16,303 MiB RTX 5080 died within seconds in
/// `CudaRustError: misaligned address`, while a 24,564 MiB sm_89 4090 completed the same proof on the
/// same binary. It was never about VRAM. compute-sanitizer found FOUR distinct out-of-bounds bugs in
/// the fork's CUDA code, every one of them a latent bug on every architecture that only faulted on
/// Blackwell because local-memory layout and allocator slack differ there:
///
/// 1. `challenger.cuh` — `grind`'s thread-local `local_state[WIDTH + 2*RATE]` gave `output_buffer` only
///    RATE = 8 slots while `permute(in[WIDTH], out[WIDTH])` writes WIDTH = 16, overflowing by 8
///    elements on every duplexing.
/// 2. `grinding_challenger.rs` — `found_flag` was a 1-byte `DeviceBuffer<bool>` written with
///    `atomicExch((int*)found_flag, 1)`, a 4-byte atomic three bytes past the allocation.
/// 3. `jagged_sumcheck.cu` — `paddedHadamardFixAndSum` guarded the COMPUTATION with
///    `secondIdx < outputHeight` but stored at `secondIdx` unconditionally, writing one element past
///    both output buffers whenever `outputHeight` is odd.
/// 4. `poseidon2.cuh` — plain `F_t[...]` arrays were `reinterpret_cast` to `__align__(16) FDW_t` and
///    dereferenced as 128-bit vectors, which is only ever correct by luck of stack layout.
///
/// With all four fixed, both cards produce valid 356-byte Groth16 proofs (5080 in 51s, 4090 in 52s)
/// and compute-sanitizer reports no invalid accesses in the proving path at all.
///
/// `ZKMINER_ALLOW_BROKEN_GPU=1` still bypasses this, for reaching a card while debugging it.
pub fn backend_broken_on_compute_cap(backend: &str, cap: Option<(u32, u32)>) -> bool {
    if zkminer_config::env::flag("ZKMINER_ALLOW_BROKEN_GPU", false) {
        return false;
    }
    let _ = (backend, cap);
    false
}

/// The binary holding a backend's CUDA device code, for `gpu_code::EmbeddedGpuCode` to read.
///
/// For most backends that is the worker itself. SP1's worker carries none: its proving runs in
/// `sp1-gpu-server`, so the server is the binary whose GPU code decides which cards SP1 can use.
/// `None` when that cannot be determined, which the caller must treat as "unknown", never as
/// "cannot run".
pub fn gpu_code_binary(backend: &str, worker: &Path) -> Option<PathBuf> {
    if backend != "sp1" {
        return Some(worker.to_path_buf());
    }
    let install = std::env::var(zkminer_prover_protocol::types::SP1_SERVER_INSTALL_ENV)
        .map_or(true, |v| v.trim() != "0");
    sp1_server_for(worker, install, dirs::home_dir().as_deref())
}

/// The `sp1-gpu-server` an SP1 worker at `worker` will run. Mirrors `zkminer-prove-sp1`'s
/// `bundled_server`, which at startup installs the server shipped beside the worker over
/// `~/.sp1/bin/sp1-gpu-server` unless `install` is off — so that shipped server, not the one
/// installed now, is the one the worker will use. Without either, the SDK downloads upstream's
/// build later, whose GPU code nothing here can see in advance.
fn sp1_server_for(worker: &Path, install: bool, home: Option<&Path>) -> Option<PathBuf> {
    sp1_named_server_for("sp1-gpu-server", worker, install, home)
}

/// The `sp1-gpu-server` build an SP1 worker runs on a card of `gpu_tag`, or `None` for a card no
/// SP1 build drives. The CUDA build keeps the SDK's default name; hemilabs/sp1's HIP and SYCL builds
/// (#19) are installed beside it under their own names and chosen with `SP1_GPU_SERVER_NAME`, and so
/// is the Metal build for an Apple GPU (SP1 Metal port V0: `sp1-gpu-server-metal`, whose socket is
/// then `/tmp/sp1-gpu-server-metal-<id>.sock`).
pub fn sp1_server_name(gpu_tag: &str) -> Option<&'static str> {
    match gpu_tag {
        "cuda" => Some("sp1-gpu-server"),
        "rocm" => Some("sp1-gpu-server-hip"),
        "intel" => Some("sp1-gpu-server-sycl"),
        "metal" => Some(SP1_METAL_SERVER_NAME),
        _ => None,
    }
}

/// `prover.sp1_metal` from the config, as the miner loaded it: 0 unset, 1 false, 2 true.
static SP1_METAL_CONFIG: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// Hands discovery and the dispatcher the config's `prover.sp1_metal` (SP1 Metal port KS1). The
/// miner calls it once it has loaded its config, before it discovers workers; until then, and in a
/// process that never calls it, the config does not say.
pub fn set_sp1_metal_config(value: Option<bool>) {
    let v = match value {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    };
    SP1_METAL_CONFIG.store(v, std::sync::atomic::Ordering::Relaxed);
}

/// The installed RAM SP1 on Metal's default is decided on (item KS1A): `hw.memsize`, lowered (never
/// raised) by the simulation and test override `ZKMINER_SP1_METAL_HOST_RAM_BYTES`, as the SP1 worker
/// reads it (`metal_tier::host_ram`). `None` off macOS, where the default stays off.
pub fn sp1_metal_host_ram() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let sim = std::env::var(crate::sp1_metal_sizing::HOST_RAM_ENV).ok();
        lowered_host_ram(crate::memory::mem_total_bytes(), sim.as_deref())
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// `real`, lowered to the byte count `sim` when that parses (never raised); `None` when `real` is.
#[cfg(any(target_os = "macos", test))]
fn lowered_host_ram(real: Option<u64>, sim: Option<&str>) -> Option<u64> {
    let real = real?;
    Some(
        sim.and_then(crate::sp1_metal_sizing::parse_bytes)
            .map_or(real, |sim| sim.min(real)),
    )
}

/// The chip SP1 on Metal's default is decided on (item KS1B): `sysctl machdep.cpu.brand_string`
/// ("Apple M5 Max"), as the SP1 worker reads it, through
/// [`zkminer_prover_protocol::sp1_metal_chip_name`]: the simulation and test override
/// `ZKMINER_SP1_METAL_CHIP_NAME` can only turn the default off. `None` off macOS, where the default
/// stays off.
pub fn sp1_metal_chip() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let real = crate::memory::sysctl_string("machdep.cpu.brand_string");
        let sim = std::env::var(zkminer_prover_protocol::SP1_METAL_CHIP_ENV).ok();
        zkminer_prover_protocol::sp1_metal_chip_name(real.as_deref(), sim.as_deref())
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// SP1 on Metal's kill switch for this host (SP1 Metal port KS1, owner decision D5):
/// `ZKMINER_SP1_METAL`, else the config's `prover.sp1_metal`, else the default, which is on only for
/// an M5 Max (not an Ultra, item KS1B, [`sp1_metal_chip`]) with at least 36 GiB of RAM (item KS1A,
/// [`sp1_metal_host_ram`]) and off otherwise. Only macOS acts on it; elsewhere neither is read and
/// the default is off, as before.
pub fn sp1_metal_switch() -> zkminer_prover_protocol::Sp1MetalSwitch {
    let config = match SP1_METAL_CONFIG.load(std::sync::atomic::Ordering::Relaxed) {
        1 => Some(false),
        2 => Some(true),
        _ => None,
    };
    let env = match std::env::var(zkminer_prover_protocol::SP1_METAL_ENV) {
        Ok(v) => Some(v),
        Err(std::env::VarError::NotPresent) => None,
        // Not UTF-8: neither on nor off, so off.
        Err(std::env::VarError::NotUnicode(_)) => Some("\u{FFFD}".to_string()),
    };
    zkminer_prover_protocol::Sp1MetalSwitch::resolve(
        env.as_deref(),
        config,
        sp1_metal_host_ram(),
        sp1_metal_chip().as_deref(),
    )
}

/// Why SP1 on Metal is on or off on this host (the switch's reason, item KS1A), for the benchmark
/// header and the miner's startup log. `None` off macOS, where there is no SP1 Metal path.
pub fn sp1_metal_status() -> Option<String> {
    cfg!(target_os = "macos").then(|| sp1_metal_switch().describe())
}

/// Says once per process that the Apple GPU gets no SP1 slot because of the switch.
fn log_sp1_metal_off() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        tracing::info!(
            "{}; SP1 gets no slot on the Apple GPU",
            sp1_metal_switch().describe()
        );
    });
}

/// The Metal build of `sp1-gpu-server` (SP1 Metal port V0), for an Apple GPU. The SP1 SDK's own
/// default on an Apple Silicon Mac is this name too (`sp1-cuda`'s `platform_server_name`).
pub const SP1_METAL_SERVER_NAME: &str = "sp1-gpu-server-metal";

/// Whether the SP1 worker at `worker` can drive a card of `gpu_tag`: always a CUDA card (the SDK
/// downloads a CUDA server when none is shipped); an AMD or Intel card, or (on macOS) the Apple GPU,
/// only when its server is shipped beside the worker or installed in `~/.sp1/bin`, since nothing
/// downloads those (the Metal build is never downloaded: SP1 Metal port V0, S1).
///
/// On a Mac the kill switch decides first (SP1 Metal port KS1, `sp1_metal_switch`): while SP1 on
/// Metal is off, the Apple GPU gets no SP1 slot, and the SP1 worker stays the generic entry, whose
/// handshake declines with the switch's reason.
fn sp1_serves_card(gpu_tag: &str, worker: &Path) -> bool {
    match gpu_tag {
        "cuda" => true,
        "metal" if !cfg!(target_os = "macos") => false,
        "metal" if !sp1_metal_switch().enabled => {
            log_sp1_metal_off();
            false
        }
        "rocm" | "intel" | "metal" => {
            let install = std::env::var(zkminer_prover_protocol::types::SP1_SERVER_INSTALL_ENV)
                .map_or(true, |v| v.trim() != "0");
            sp1_server_name(gpu_tag).is_some_and(|name| {
                sp1_named_server_for(name, worker, install, dirs::home_dir().as_deref()).is_some()
            })
        }
        _ => false,
    }
}

fn sp1_named_server_for(
    server: &str,
    worker: &Path,
    install: bool,
    home: Option<&Path>,
) -> Option<PathBuf> {
    // `.exe` on Windows.
    let server = worker_file_name(server);
    if install {
        // The worker looks beside its own executable, which for a symlinked worker is the target's
        // directory; a wrapper script sits beside the binary it runs, so its own directory works too.
        let real = std::fs::canonicalize(worker).ok().map(strip_verbatim);
        let shipped = [real.as_deref().and_then(Path::parent), worker.parent()]
            .into_iter()
            .flatten()
            .map(|dir| dir.join(&server))
            .find(|path| path.is_file());
        if shipped.is_some() {
            return shipped;
        }
    }
    let installed = home?.join(".sp1").join("bin").join(&server);
    installed.is_file().then_some(installed)
}

/// `path` without the `\\?\` that `canonicalize` puts before a Windows drive path, so a canonical
/// path compares and prints as the ordinary spelling of the same file. Anything else is unchanged.
fn strip_verbatim(path: PathBuf) -> PathBuf {
    match path.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
        _ => path,
    }
}

/// Minimum VRAM a card must have for a backend to run on it at all, or `None` for no floor.
///
/// SP1 has a HARD one, enforced inside `sp1-gpu-server` before any proving starts, and it is a
/// capability check rather than an out-of-memory risk: the server refuses the device and panics.
///
/// **The figure depends on which server is installed**, which is the whole reason this constant has
/// moved. Measured on this box on 2026-10-05:
///
/// * The server the SDK downloads from `succinctlabs/sp1` releases — UPSTREAM, see
///   `crates/cuda/src/server.rs` — floors at 24 GB. Pinned to the 16,303 MiB RTX 5080 it printed
///   `Unsupported GPU memory: 20, must be at least 24GB` and the worker died on the SDK's own
///   `.expect("Failed to create the CUDA prover impl")` when the socket refused the connection.
/// * The fork this workspace actually pins (`hemilabs/sp1` @ 676290bb) floors at **16 GB** and carries
///   a dedicated 16 GB tier, added in `9c8a21cf4` (2026-03-20). The upstream binary predates it by a
///   month and could never contain it. Built from source and installed, so the floor is now 16 GB.
///
/// The number is 16 decimal GB, matched to the evidence rather than to the server's arithmetic — it
/// computes `ceil(vram / 1 GiB) + 4`, so the 5080 reports 20 and the 4090 reports 28, and neither is
/// a straight conversion. 16e9 separates the cards we have from anything genuinely too small.
///
/// Note the server's own guard has slack: `ceil(11.x) + 4 = 16` is not `< 16`, so a 12 GB card passes
/// it and then lands in the 16 GB tier. Our floor is the stricter of the two, deliberately.
///
/// If the upstream binary is ever restored — which happens silently if ours fails to exec, since an
/// empty `--version` reads as a version mismatch — this constant becomes too permissive and SP1 will
/// fail on the 5080 again. `strings ~/.sp1/bin/sp1-gpu-server | grep 'must be at least'` is the check;
/// `--version` cannot tell them apart, both print 6.0.2.
///
/// **hemilabs/sp1 #19 (6.8.1):** its server, on every backend, refuses only below
/// `ceil(GiB) + 4 = 16`, so a 12 GB card (11.x GiB) runs, in the same element tier as a 16 GB one; an
/// RTX 4070 and an Arc B580 proved SP1 Groth16 fibonacci on it. The floor is therefore the server's
/// own: more than 11 GiB (an 11,264 MiB card is `11 + 4 = 15` and refused), in bytes as the card
/// totals are read.
///
/// **hemilabs/sp1 #26 (`zkminer/turing-11gb`):** its server takes an 11 GB card (`11 + 4 = 15`)
/// too, at 134,217,728 elements a shard (an RTX 2080 Ti proved the SP1 suite in 8,971 MiB), so the
/// floor is now more than 10 GiB.
///
/// Whether a card has ROOM for a job is still [`min_available_vram_bytes_for_backend`]'s measured
/// question, answered for 12-16 GB CUDA cards from an RTX 4070's peaks (2026-11-16) and for 11 GB
/// ones from an RTX 2080 Ti's (2026-11-26).
pub fn min_vram_bytes_for_backend(backend: &str) -> Option<u64> {
    match backend {
        "sp1" => Some(10 * 1024 * 1024 * 1024 + 1),
        _ => None,
    }
}

/// Env override for [`min_available_vram_bytes_for_backend`], in MiB. `0` disables the check.
pub const MIN_AVAILABLE_VRAM_MB_ENV: &str = "ZKMINER_MIN_AVAILABLE_VRAM_MB";

/// How much VRAM must be FREE TO US on a card before this backend may be given work there, or `None`
/// for a backend with no such requirement.
///
/// This is [`min_vram_bytes_for_backend`] applied to what is available rather than to what is
/// installed, and the restatement is the whole point. That floor is already the figure below which
/// SP1's own prover refuses a device; a card with a desktop session on it has less VRAM free than it
/// has fitted, so the floor is the number that must clear after the display's share is subtracted.
///
/// Why it has to be checked at all: `sp1-gpu/crates/prover_components/src/builder.rs` picks its shard
/// element threshold from `cuda_memory_info().1` — the card's TOTAL. `cuda_memory_info` returns
/// `(free, total)`, so SP1 fetches the free figure and discards it. A card with 2 GiB held by a
/// compositor therefore sizes exactly as if it were empty, commits to that tier, and runs out of
/// device memory part-way through work we have already claimed and bonded collateral against. Nothing
/// inside SP1 can notice, because the sizing happens before its first allocation.
///
/// Why this, rather than a flat allowance for foreign VRAM, which is what this replaced: a flat
/// allowance refuses work the card could actually do. SP1 proves in anything from about 10 GiB free
/// (134M lean on a 24 GB CUDA card) to 22 (268M full on a 32 GB one), see `sp1_measured_configs`; a
/// 24,564 MiB 4090 with 6 GiB held by a display still has 18 GiB free — room for 268M lean — and a
/// 512 MiB allowance refused it outright. Requiring the FLOOR to be free instead admits that card and
/// leaves the sizing to `sp1_config_for_available_vram`, which steps the configuration down to match.
/// The floor itself is the smallest configuration's measured need plus margin on that card — 10,344
/// MiB on a 24 GB CUDA card, 9,167 on one of 16 GiB or less, 15,604 on a card nothing has measured —
/// so a card that clears the floor has room for the configuration it will actually be given.
///
/// risc0 and openvm have no floor here: a risc0 card proves jobs at its own segment size
/// (`benchmark::risc0_job_po2`), and one too small for any proves none. A risc0 PROOF has one of
/// its own, by its segment size: [`risc0_proof_vram_bytes`].
///
/// `gpu_tag` and `total` (the card's capacity, `None` when unknown) pick SP1's measured table, as do
/// the operator's savers in the miner's environment, which the workers inherit (`sp1_operator_lean`).
pub fn min_available_vram_bytes_for_backend(
    backend: &str,
    gpu_tag: &str,
    total: Option<u64>,
) -> Option<u64> {
    use zkminer_prover_protocol::types as t;
    let default = match backend {
        // Derived from the MEASURED tier table rather than from the installed-VRAM floor, so this and
        // the tier the worker will actually be given cannot disagree about whether a card is usable.
        // They did in the first draft: a 16e9 floor admitted cards the tier function had no
        // configuration for.
        "sp1" => {
            let gpu = t::Sp1Gpu::from_gpu_tag(gpu_tag);
            t::sp1_min_available_vram_bytes(
                gpu,
                total,
                t::sp1_operator_lean(crate::env::var, gpu, total),
            )
        }
        _ => return None,
    };
    if free_vram_checks_off() {
        return None;
    }
    match crate::env::var(MIN_AVAILABLE_VRAM_MB_ENV) {
        // 0 is an explicit opt-out, for an operator who knows the other occupant of their card is
        // harmless and would rather risk the work than have it refused.
        Some(v) => match v.trim().parse::<u64>() {
            Ok(0) => None,
            Ok(mb) => Some(mb * 1024 * 1024),
            Err(_) => {
                tracing::warn!(
                    "{MIN_AVAILABLE_VRAM_MB_ENV}={v:?} is not a number of MiB; using the default \
                     {:.1} GB for {backend}",
                    default as f64 / 1e9,
                );
                Some(default)
            }
        },
        None => Some(default),
    }
}

/// Whether the operator turned the free-VRAM checks off: [`MIN_AVAILABLE_VRAM_MB_ENV`] set to 0.
pub fn free_vram_checks_off() -> bool {
    crate::env::var(MIN_AVAILABLE_VRAM_MB_ENV).is_some_and(|v| v.trim().parse::<u64>() == Ok(0))
}

/// What a risc0 proof at segment size `po2` takes on a CUDA card of `total` bytes, as measured
/// (`benchmark::RISC0_GPU_MEASURED_PEAK_MIB`), plus the Groth16 prover and SRS a worker keeps on a
/// card of 20 GiB or more ([`RISC0_RESIDENT_GROTH16_BYTES`]): the room a proof must have before it
/// starts, or it spills into system memory (Windows) or runs out (Linux). Not a margin: a proof
/// that fits is never refused.
///
/// `None`, no requirement, for a size nothing measured (16 and 17, whose peaks are only bounded by
/// 18's; 21 and up, which are extrapolated), another vendor's card, a card of unknown size or one
/// that could never hold it (a refusal there would release every job such a card claims, where
/// today it proves them slowly; the planner prices that, see
/// `benchmark::risc0_largest_fitting_po2`), and with the checks off (`free_vram_checks_off`).
pub fn risc0_proof_vram_bytes(po2: u8, gpu_tag: &str, total: Option<u64>) -> Option<u64> {
    const MIB: u64 = 1024 * 1024;
    if gpu_tag != "cuda" || free_vram_checks_off() {
        return None;
    }
    let total = total?;
    let peak = crate::benchmark::RISC0_GPU_MEASURED_PEAK_MIB
        .iter()
        .find(|(p, _)| *p == po2)
        .map(|(_, mib)| mib * MIB)?;
    let resident = if total >= RISC0_KEEPS_GROTH16_FROM_BYTES {
        RISC0_RESIDENT_GROTH16_BYTES
    } else {
        0
    };
    let need = peak.saturating_add(resident);
    (need <= total).then_some(need)
}

/// The card size from which a CUDA risc0 worker keeps its Groth16 prover and SRS on the card
/// between proofs (`RELEASE_GROTH16_CACHE_BELOW_BYTES` in `zkminer-prove-risc0`).
pub const RISC0_KEEPS_GROTH16_FROM_BYTES: u64 = 20 * 1024 * 1024 * 1024;

/// What the kept Groth16 cache adds to a risc0 proof's peak: 15,834 MiB at po2 20 with it kept,
/// against 12,436 with it released (both on a 16 GB RTX 5080).
pub const RISC0_RESIDENT_GROTH16_BYTES: u64 = (15_834 - 12_436) * 1024 * 1024;

/// Whether this backend sizes its workers from the VRAM free when they start — SP1, by
/// `sp1_worker_sizing` — so that a live worker can be sized for more than is free now.
///
/// risc0 and openvm size per segment from `po2`, which the dispatcher picks per proof
/// (`risc0_size_that_fits`); there is no spawn-time configuration to go stale.
pub fn sizes_from_vram(backend: &str) -> bool {
    backend == "sp1"
}

/// Infer GPU tag from binary filename.
fn infer_gpu_tag(path: &Path) -> String {
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let name = name
            .strip_suffix(std::env::consts::EXE_SUFFIX)
            .unwrap_or(name);
        if name.ends_with("-cuda") {
            return "cuda".to_string();
        }
        if name.ends_with("-rocm") {
            return "rocm".to_string();
        }
        if name.ends_with("-intel") {
            return "intel".to_string();
        }
        if name.ends_with("-metal") {
            return "metal".to_string();
        }
    }
    "generic".to_string()
}

/// The file a worker binary is installed as: `bin_name` plus the platform's
/// executable suffix (`.exe` on Windows, nothing elsewhere).
fn worker_file_name(bin_name: &str) -> String {
    format!("{bin_name}{}", std::env::consts::EXE_SUFFIX)
}

fn search_in_dirs(bin_name: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    for dir in dirs {
        let candidate = dir.join(worker_file_name(bin_name));
        if candidate.is_file()
            && is_executable(&candidate)
            && trusted_worker(&candidate, WorkerSource::SearchDir)
        {
            return Some(candidate);
        }
    }
    None
}

fn search_in_path(bin_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in path_search_dirs(&path_var) {
        let candidate = dir.join(worker_file_name(bin_name));
        if candidate.is_file()
            && is_executable(&candidate)
            && trusted_worker(&candidate, WorkerSource::Path)
        {
            return Some(candidate);
        }
    }
    None
}

/// The directories of `PATH` (`path_var`) searched for a worker: only the absolute ones. An empty
/// or relative entry names a directory below the miner's current one, wherever it was started from
/// (a downloads folder, `/tmp`), and what is found there runs as the miner's account, key access
/// included.
fn path_search_dirs(path_var: &std::ffi::OsStr) -> Vec<PathBuf> {
    zkminer_prover_protocol::trust::path_dirs(path_var)
}

/// Windows: the worker binaries on `PATH` (`zkminer-prove*.exe` in [`path_search_dirs`]), for
/// `zkminer doctor`'s check of who can replace what the miner runs. Every one, trusted or not
/// ([`trusted_path_hit`]).
#[cfg(windows)]
pub fn workers_on_path() -> Vec<PathBuf> {
    let Some(path_var) = std::env::var_os("PATH") else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for dir in path_search_dirs(&path_var) {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        found.extend(entries.flatten().map(|e| e.path()).filter(|p| {
            p.is_file()
                && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    let n = n.to_ascii_lowercase();
                    n.starts_with("zkminer-prove") && n.ends_with(".exe")
                })
        }));
    }
    found
}

/// Where discovery found a worker binary, for [`trusted_worker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkerSource {
    /// `[prover] worker_binaries`.
    Configured,
    /// A directory searched for workers: `[prover] worker_search_paths`, `~/.zkminer/provers`,
    /// the miner's own directory.
    SearchDir,
    /// A directory of `PATH`.
    Path,
    /// `ZKMINER_RISC0_PQ_UNIT`.
    Variable,
}

impl WorkerSource {
    fn said(self) -> &'static str {
        match self {
            WorkerSource::Configured => "named in [prover] worker_binaries",
            WorkerSource::SearchDir => "found where workers are looked for",
            WorkerSource::Path => "found on PATH",
            WorkerSource::Variable => "named by ZKMINER_RISC0_PQ_UNIT",
        }
    }
}

/// Windows: why the worker binary `candidate` may not be run, wherever it was found: someone else
/// could replace it, a directory on the way to it, a library beside it, a link on the way, or a
/// Low-integrity process of this account could
/// (`zkminer_prover_protocol::trust::start_refusal`); for an SP1 worker also the server it runs
/// ([`sp1_server_paths`]). With what to do about it. `None` if nothing is wrong. Asked once per
/// path in a process.
#[cfg(windows)]
pub fn worker_refusal(candidate: &Path) -> Option<String> {
    use zkminer_prover_protocol::trust::start_refusal;
    start_refusal(candidate).or_else(|| {
        sp1_server_paths(candidate).iter().find_map(|path| {
            start_refusal(path).map(|why| format!("the SP1 server it runs: {why}"))
        })
    })
}

/// Windows: what an SP1 worker binary at `worker` has run besides itself, at Medium
/// (`--install-bundled-server`, `--install-artifacts`) and at Low: the server builds and their
/// helpers shipped beside it (`sp1-gpu-server*` with their `-lib` directories,
/// `groth16_gpu_helper.exe`, `r1cs_solve_plan.exe`), and `~/.sp1/bin`, where the server is
/// installed and run from, with what is there. Nothing for any other binary.
#[cfg(windows)]
fn sp1_server_paths(worker: &Path) -> Vec<PathBuf> {
    sp1_server_paths_in(worker, dirs::home_dir().as_deref())
}

/// [`sp1_server_paths`] with the home `home`. Where `~/.sp1/bin` is not there yet (a first run),
/// the nearest of `~/.sp1` and the home that is: the server is installed below it, at Medium,
/// before it first runs, and what the miner makes there gets who may change it from there (a
/// `~/.sp1` that is a junction to another drive is caught here, before anything is installed).
#[cfg(windows)]
fn sp1_server_paths_in(worker: &Path, home: Option<&Path>) -> Vec<PathBuf> {
    let name = worker
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if !name.starts_with("zkminer-prove-sp1") {
        return Vec::new();
    }
    let servers_in = |dir: &Path| -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut found: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|n| n.to_str())
                    .map(str::to_ascii_lowercase)
                    .is_some_and(|n| {
                        n.starts_with("sp1-gpu-server")
                            || n == "groth16_gpu_helper.exe"
                            || n == "r1cs_solve_plan.exe"
                    })
            })
            .collect();
        found.sort();
        found
    };
    let mut paths = worker.parent().map(servers_in).unwrap_or_default();
    if let Some(home) = home {
        let bin = home.join(".sp1").join("bin");
        if bin.is_dir() {
            paths.push(bin.clone());
            paths.extend(servers_in(&bin));
        } else if let Some(nearest) = [home.join(".sp1"), home.to_path_buf()]
            .into_iter()
            .find(|path| std::fs::symlink_metadata(path).is_ok())
        {
            paths.push(nearest);
        }
    }
    paths
}

/// Whether the worker binary `candidate`, found where `source` says, may be run. What discovery
/// takes runs as the miner's account, at Medium for the GPU listings and the installs: a directory
/// can be writable by more than its owner (a `D:\zk` or `C:\tools` made at the root of a drive
/// inherits Modify for Authenticated Users; a group-writable `/usr/local/bin`), can be another
/// user's own, can stand below a directory another user may rename or a link one may point
/// elsewhere, or (Windows) carry a Low label, which lets a worker that ran a requester's guest
/// change it. On Windows every binary, wherever it was found, is held to the rule
/// ([`worker_refusal`]); elsewhere one found on `PATH` is
/// (`zkminer_prover_protocol::trust::replace_refusal`), and `zkminer doctor` reports on the rest.
/// One that fails is skipped, with a warning (once per path; on Windows `PAGE: WORKER-REPLACEABLE`)
/// naming what is wrong and what to do: its backend then has no worker before anything is claimed.
fn trusted_worker(candidate: &Path, source: WorkerSource) -> bool {
    #[cfg(windows)]
    let why = worker_refusal(candidate);
    #[cfg(not(windows))]
    let why = (source == WorkerSource::Path)
        .then(|| zkminer_prover_protocol::trust::replace_refusal(candidate))
        .flatten()
        .map(|why| {
            format!(
                "{why}. Install the workers beside the miner or in a directory only root and this \
                 user can write"
            )
        });
    let Some(why) = why else {
        return true;
    };
    static WARNED: std::sync::Mutex<std::collections::BTreeSet<PathBuf>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    if WARNED
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(candidate.to_path_buf())
    {
        // Windows: a page (once per program), as every such program used to run: its backend has
        // no worker on this host until it is mended, and nothing else says so in `pages.log`. A
        // lock held for that backend is then one the host cannot prove (no worker of it is
        // registered), not the job's fault.
        #[cfg(windows)]
        tracing::error!(
            "PAGE: WORKER-REPLACEABLE — not running {} ({}): {why}",
            candidate.display(),
            source.said()
        );
        #[cfg(not(windows))]
        tracing::warn!(
            "not running {} ({}): {why}",
            candidate.display(),
            source.said()
        );
    }
    false
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn worker(backend: &str, tag: &str, index: Option<u32>, name: &str) -> DiscoveredWorker {
        DiscoveredWorker {
            backend: backend.into(),
            gpu_tag: tag.into(),
            device_index: index,
            pci_bus_id: index.map(|i| format!("0000:0{i}:00.0")),
            gpu_name: (tag != "generic").then(|| name.to_string()),
            compute_cap: None,
            path: PathBuf::from(format!("zkminer-prove-{backend}-{tag}")),
        }
    }

    /// A box with every vendor: two NVIDIA cards (risc0, and SP1's generic binary expanded per
    /// card), an AMD card, an Intel card, the Apple GPU, an explicit AMD binary with no index, and
    /// a CPU prover.
    fn every_vendor() -> Vec<DiscoveredWorker> {
        vec![
            worker("risc0", "cuda", Some(0), "NVIDIA GeForce RTX 5090"),
            worker("risc0", "cuda", Some(1), "NVIDIA GeForce RTX 4070"),
            worker("sp1", "cuda", Some(0), "NVIDIA GeForce RTX 5090"),
            worker("sp1", "cuda", Some(1), "NVIDIA GeForce RTX 4070"),
            worker("risc0", "rocm", Some(0), "AMD Radeon RX 9070 XT"),
            worker("risc0", "intel", Some(0), "Intel Arc Pro B70"),
            worker("risc0", "metal", Some(0), "Apple M5 Max"),
            worker("openvm", "rocm", None, "AMD"),
            worker("sp1", "generic", None, ""),
        ]
    }

    fn ids(workers: &[DiscoveredWorker]) -> Vec<String> {
        workers
            .iter()
            .map(|w| format!("{}@{}", w.backend, worker_device_id(w)))
            .collect()
    }

    /// The ids are the benchmark device ids for every vendor (what `risc0_job_po2` is keyed by).
    #[test]
    fn worker_device_ids_are_the_benchmark_ids() {
        assert_eq!(
            ids(&every_vendor()),
            [
                "risc0@gpu0",
                "risc0@gpu1",
                "sp1@gpu0",
                "sp1@gpu1",
                "risc0@gpu-rocm0",
                "risc0@gpu-intel0",
                "risc0@gpu-metal0",
                "openvm@gpu-rocm0",
                "sp1@cpu",
            ]
        );
        for w in every_vendor() {
            let key = crate::dispatcher::slot_key(&w.backend, &w.gpu_tag, w.device_index);
            assert_eq!(
                crate::dispatcher::WorkerPool::benchmark_device_id(&key),
                worker_device_id(&w),
                "{key}"
            );
        }
    }

    /// With nothing selected, discovery keeps exactly the workers it found, in order.
    #[test]
    fn no_selection_keeps_every_worker() {
        let mut w = every_vendor();
        assert!(DeviceSelection::default().apply(&mut w).is_empty());
        assert_eq!(ids(&w), ids(&every_vendor()));
        let empty = DeviceSelection::from_config(&zkminer_config::config::ProverConfig::default());
        assert!(empty.is_empty());
    }

    /// `devices` keeps only the ids named (any case), `exclude_devices` wins over it, `backends`
    /// keeps only those backends; each across vendors.
    #[test]
    fn the_selection_filters_every_vendor() {
        let pick = |sel: DeviceSelection| {
            let mut w = every_vendor();
            let warnings = sel.apply(&mut w);
            assert!(warnings.is_empty(), "{warnings:?}");
            ids(&w)
        };
        assert_eq!(
            pick(DeviceSelection {
                devices: vec!["gpu1".into(), "GPU-ROCM0".into(), " gpu-metal0 ".into()],
                ..Default::default()
            }),
            [
                "risc0@gpu1",
                "sp1@gpu1",
                "risc0@gpu-rocm0",
                "risc0@gpu-metal0",
                "openvm@gpu-rocm0"
            ]
        );
        assert_eq!(
            pick(DeviceSelection {
                exclude_devices: vec!["gpu0".into(), "gpu-intel0".into(), "cpu".into()],
                ..Default::default()
            }),
            [
                "risc0@gpu1",
                "sp1@gpu1",
                "risc0@gpu-rocm0",
                "risc0@gpu-metal0",
                "openvm@gpu-rocm0"
            ]
        );
        assert_eq!(
            pick(DeviceSelection {
                devices: vec!["gpu0".into(), "gpu1".into()],
                exclude_devices: vec!["gpu1".into()],
                backends: vec!["SP1".into()],
            }),
            ["sp1@gpu0"]
        );
        assert_eq!(
            pick(DeviceSelection {
                backends: vec!["risc0".into()],
                ..Default::default()
            }),
            [
                "risc0@gpu0",
                "risc0@gpu1",
                "risc0@gpu-rocm0",
                "risc0@gpu-intel0",
                "risc0@gpu-metal0"
            ]
        );
    }

    /// The unpinned generic SP1 worker (no CUDA card detected) carries the id `cpu` but proves on
    /// CUDA device 0: excluding `gpu0`, or a `devices` list without it, leaves it out, with a WARN.
    #[test]
    fn excluding_gpu0_leaves_out_the_unpinned_sp1_worker() {
        let generic = |backend: &str| DiscoveredWorker {
            backend: backend.into(),
            gpu_tag: "generic".into(),
            device_index: None,
            pci_bus_id: None,
            gpu_name: None,
            compute_cap: None,
            path: PathBuf::from("w"),
        };
        let run = |sel: DeviceSelection| {
            let mut w = vec![generic("sp1"), generic("risc0")];
            let warnings = sel.apply(&mut w);
            (ids(&w), warnings)
        };
        let (kept, warnings) = run(DeviceSelection {
            exclude_devices: vec!["GPU0".into()],
            ..Default::default()
        });
        assert_eq!(kept, ["risc0@cpu"]);
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("CUDA device 0") && w.contains("sp1")),
            "{warnings:?}"
        );
        let (kept, _) = run(DeviceSelection {
            devices: vec!["cpu".into()],
            ..Default::default()
        });
        assert_eq!(kept, ["risc0@cpu"]);
        let (kept, warnings) = run(DeviceSelection {
            devices: vec!["cpu".into(), "gpu0".into()],
            ..Default::default()
        });
        assert_eq!(kept, ["sp1@cpu", "risc0@cpu"]);
        assert!(!warnings.iter().any(|w| w.contains("CUDA device 0")));
        let (kept, _) = run(DeviceSelection {
            exclude_devices: vec!["gpu1".into()],
            ..Default::default()
        });
        assert_eq!(kept, ["sp1@cpu", "risc0@cpu"]);
    }

    /// A typo selects nothing silently otherwise: an id no worker has and a backend that does not
    /// exist are warned about, and so is a selection that leaves no worker.
    #[test]
    fn a_selection_naming_nothing_is_warned_about() {
        let mut w = every_vendor();
        let warnings = DeviceSelection {
            devices: vec!["gpu3".into()],
            backends: vec!["risc5".into()],
            ..Default::default()
        }
        .apply(&mut w);
        assert!(w.is_empty());
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        assert!(
            warnings[0].contains("\"gpu3\"") && warnings[0].contains("gpu0, gpu1"),
            "{warnings:?}"
        );
        assert!(warnings[1].contains("risc5") && warnings[1].contains("risc0, sp1, openvm"));
        assert!(warnings[2].contains("proves nothing"), "{warnings:?}");
    }

    /// ZKMINER_GPU_NAME_FILTER for AMD, Intel and Apple lists: by name, any case, each card keeping
    /// its index (its device pin); unset keeps every card.
    #[test]
    fn the_name_filter_keeps_indices_for_every_vendor() {
        let card = |tag: &str, i: u32, name: &str| DetectedGpu {
            gpu_tag: tag.into(),
            device_index: i,
            pci_bus_id: format!("0000:0{i}:00.0"),
            name: name.into(),
            compute_cap: None,
        };
        let all = vec![
            card("rocm", 0, "AMD Radeon RX 6750 XT"),
            card("rocm", 1, "AMD Radeon RX 9070 XT"),
            card("intel", 0, "Intel Arc B580"),
            card("intel", 1, "Intel Arc Pro B70"),
            card("metal", 0, "Apple M5 Max"),
        ];
        let mut kept = all.clone();
        assert!(retain_by_name(&mut kept, None).is_empty());
        assert_eq!(kept.len(), all.len());
        let mut kept = all.clone();
        let dropped = retain_by_name(&mut kept, Some("9070"));
        assert_eq!(kept.len(), 1);
        assert_eq!(
            (kept[0].gpu_tag.as_str(), kept[0].device_index),
            ("rocm", 1)
        );
        assert_eq!(dropped.len(), 4);
        let mut kept = all.clone();
        retain_by_name(&mut kept, Some("pro b70"));
        assert_eq!(
            (kept[0].gpu_tag.as_str(), kept[0].device_index),
            ("intel", 1)
        );
        let mut kept = all;
        retain_by_name(&mut kept, Some("m5"));
        assert_eq!(kept[0].gpu_tag, "metal");
        assert!(name_filter_keeps(Some("4090"), "NVIDIA GeForce RTX 4090"));
        assert!(!name_filter_keeps(Some("4090"), "NVIDIA GeForce RTX 5090"));
    }

    /// A user's CUDA_VISIBLE_DEVICES / HIP_VISIBLE_DEVICES / ZE_AFFINITY_MASK is warned about when a
    /// pinned worker of that vendor replaces it, and only then.
    #[test]
    fn a_users_visibility_variable_is_warned_about() {
        let env = |v: &str| match v {
            "CUDA_VISIBLE_DEVICES" => Some("1".to_string()),
            "HIP_VISIBLE_DEVICES" => Some("0".to_string()),
            "ZE_AFFINITY_MASK" => Some(" ".to_string()),
            _ => None,
        };
        let warnings = visibility_overrides(&every_vendor(), env);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(
            warnings[0].starts_with("CUDA_VISIBLE_DEVICES=1")
                && warnings[0].contains("[prover] devices")
        );
        assert!(warnings[1].starts_with("HIP_VISIBLE_DEVICES=0"));
        // No pinned NVIDIA worker (an explicit binary keeps the user's variable): no warning.
        let unpinned = vec![worker("risc0", "cuda", None, "")];
        assert!(visibility_overrides(&unpinned, env).is_empty());
        assert!(visibility_overrides(&every_vendor(), |_| None).is_empty());
    }

    fn intel_card(index: u32, pci: &str) -> DetectedGpu {
        DetectedGpu {
            gpu_tag: "intel".into(),
            device_index: index,
            pci_bus_id: pci.into(),
            name: "Arc".into(),
            compute_cap: None,
        }
    }

    #[test]
    fn an_integrated_gpu_shifts_the_cards_level_zero_index() {
        // An Intel CPU's integrated GPU at 00:02.0 and two Arc cards: discovery numbers the cards
        // 0 and 1, Level Zero (PCI order) 1 and 2.
        let listing = parse_ze_device_list(concat!(
            "ze|0|0|0000:00:02.0|1|0x7d55|Intel(R) Graphics\n",
            "some log line\n",
            "ze|0|1|0000:03:00.0|0|0xe20b|Intel(R) Arc(TM) B580 Graphics\n",
            "ze|0|2|0000:0A:00.0|0|0x56a0|Intel(R) Arc(TM) A770 Graphics\n",
        ));
        assert_eq!(listing.len(), 3);
        assert!(listing[0].integrated);
        assert_eq!(listing[2].pci_bus_id, "0000:0a:00.0");
        let mut gpus = vec![intel_card(0, "0000:03:00.0"), intel_card(1, "0000:0a:00.0")];
        assert!(number_by_level_zero(&mut gpus, Ok(listing.as_slice()), 1).is_empty());
        assert_eq!(gpus.len(), 2);
        assert_eq!(gpus[0].device_index, 1);
        assert_eq!(gpus[1].device_index, 2);
    }

    /// A card Level Zero cannot be asked to pin gets no worker: kept on discovery's numbering (as
    /// these cards used to be), its worker would drive another device. The others keep the index
    /// the listing gives them.
    #[test]
    fn a_card_level_zero_cannot_pin_is_left_out() {
        // A card the listing does not have: left out; the listed one is numbered as listed (its
        // discovery index, 0, is the integrated GPU's).
        let listing = parse_ze_device_list(concat!(
            "ze|0|0|0000:00:02.0|1|0x7d55|iGPU\n",
            "ze|0|1|0000:03:00.0|0|0xe20b|B580\n",
        ));
        let mut gpus = vec![intel_card(0, "0000:03:00.0"), intel_card(1, "0000:0a:00.0")];
        let left_out = number_by_level_zero(&mut gpus, Ok(listing.as_slice()), 1);
        assert_eq!(left_out.len(), 1, "{left_out:?}");
        assert!(left_out[0].contains("0000:0a:00.0"), "{left_out:?}");
        assert_eq!(gpus.len(), 1);
        assert_eq!(
            (gpus[0].pci_bus_id.as_str(), gpus[0].device_index),
            ("0000:03:00.0", 1)
        );
        // Two cards on two drivers at the same index: the mask could not tell them apart.
        let listing = parse_ze_device_list(concat!(
            "ze|0|0|0000:03:00.0|0|0xe20b|B580\n",
            "ze|1|0|0000:0a:00.0|0|0x56a0|A770\n",
        ));
        let mut gpus = vec![intel_card(0, "0000:03:00.0"), intel_card(1, "0000:0a:00.0")];
        assert_eq!(
            number_by_level_zero(&mut gpus, Ok(listing.as_slice()), 0).len(),
            2
        );
        assert!(gpus.is_empty());
        // An integrated GPU on a driver of its own, at the first card's index: the mask would give
        // that card's worker both. The card at an index no other driver has keeps it.
        let listing = parse_ze_device_list(concat!(
            "ze|0|0|0000:00:02.0|1|0x46a6|iGPU\n",
            "ze|1|0|0000:03:00.0|0|0xe20b|B580\n",
            "ze|1|1|0000:0a:00.0|0|0x56a0|A770\n",
        ));
        let mut gpus = vec![intel_card(0, "0000:03:00.0"), intel_card(1, "0000:0a:00.0")];
        let left_out = number_by_level_zero(&mut gpus, Ok(listing.as_slice()), 1);
        assert_eq!(left_out.len(), 1, "{left_out:?}");
        assert!(left_out[0].contains("0000:03:00.0"), "{left_out:?}");
        assert_eq!(gpus.len(), 1);
        assert_eq!(
            (gpus[0].pci_bus_id.as_str(), gpus[0].device_index),
            ("0000:0a:00.0", 1)
        );
        // A worker that predates the flag prints no `ze|` lines.
        assert!(parse_ze_device_list("0|0000:03:00.0|0|1|x\n").is_empty());
    }

    /// W11-e-multigpu-2: Intel cards left out are paged only where a worker would have started on
    /// one. A host with no Intel worker installed (an Arc kept for the display beside the NVIDIA
    /// cards it mines on) got the page at every start, naming a worker its operator never meant to
    /// install; it gets an info line. A configured Intel build is such a worker.
    #[test]
    fn left_out_intel_cards_are_paged_only_where_a_worker_would_start() {
        assert_eq!(unpinned_intel_report(&[], true, true), None);
        let left_out = vec!["Arc B580 at 0000:03:00.0: Level Zero does not list it".to_string()];
        let (page, message) = unpinned_intel_report(&left_out, true, true).unwrap();
        assert!(page);
        assert!(
            message.contains("0000:03:00.0") && message.contains("--list-ze-devices"),
            "{message}"
        );
        // Only SP1's Intel worker installed: the page says to add the worker that lists the
        // cards, not to check one that is not there.
        let (page, message) = unpinned_intel_report(&left_out, true, false).unwrap();
        assert!(page);
        assert!(
            message.contains("Install zkminer-prove-risc0-intel")
                && !message.contains("Check that"),
            "{message}"
        );
        let (page, message) = unpinned_intel_report(&left_out, false, false).unwrap();
        assert!(!page);
        assert!(
            message.contains("no Intel worker is installed") && message.contains("0000:03:00.0"),
            "{message}"
        );
        let dir = tempfile::tempdir().unwrap();
        let risc0 = dir.path().join(worker_file_name(&worker_binary_name(
            BACKEND_RISC0,
            "intel",
        )));
        std::fs::write(&risc0, b"x").unwrap();
        let explicit = HashMap::from([(BACKEND_RISC0.to_string(), risc0)]);
        assert!(intel_worker_found(&explicit, &[]));
    }

    /// Without Level Zero's listing, discovery's numbering is kept where it is Level Zero's (no
    /// other Intel GPU on the host), and nothing is pinned beside an integrated GPU, which Level
    /// Zero numbers first: there a worker pinned by discovery's index 0 drove the integrated GPU.
    #[test]
    fn without_a_listing_no_card_is_pinned_beside_another_intel_gpu() {
        let cards = || vec![intel_card(0, "0000:03:00.0"), intel_card(1, "0000:0a:00.0")];
        let mut gpus = cards();
        assert!(number_by_level_zero(&mut gpus, Err("it timed out"), 0).is_empty());
        assert_eq!(
            gpus.iter().map(|g| g.device_index).collect::<Vec<_>>(),
            [0, 1]
        );
        let mut gpus = cards();
        let left_out = number_by_level_zero(&mut gpus, Err("it timed out"), 1);
        assert!(gpus.is_empty());
        assert_eq!(left_out.len(), 2);
        assert!(left_out[0].contains("it timed out"), "{left_out:?}");
        // What counts as another Intel GPU on Windows: an Intel PCI display device not kept as a card.
        let out = [
            r"AMD Radeon(TM) Graphics|PCI\VEN_1002&DEV_13C0&SUBSYS_D0001458&REV_C9\4&1&0&0|PCI bus 19, device 0, function 0||25|0",
            r"Intel(R) Arc(TM) B580 Graphics|PCI\VEN_8086&DEV_E20B&SUBSYS_11001849&REV_00\6&1&0&0|PCI bus 3, device 0, function 0|12884901888|3|0",
            r"Intel(R) Graphics|PCI\VEN_8086&DEV_7D55&SUBSYS_00000000&REV_08\3&1&0&10|PCI bus 0, device 2, function 0||0|131072",
        ]
        .join("\r\n");
        let kept = parse_windows_intel_gpus_with_vram(&out).len();
        assert_eq!(kept, 1);
        assert_eq!(other_intel_display_devices(&out, kept), 1);
        assert_eq!(
            other_intel_display_devices(&out.replace("DEV_7D55", "DEV_E20B"), 2),
            0
        );
    }

    #[test]
    fn sysfs_tells_an_integrated_intel_gpu_from_a_card() {
        let is_card = is_discrete_intel_sysfs_device;
        // A known discrete device ID is a card wherever it sits.
        assert!(is_card(Some(0xe20b), "0000:03:00.0", false));
        // An integrated GPU: local memory evidence (xe's tile0, i915's aperture BAR2) on bus 0.
        assert!(!is_card(Some(0x7d55), "0000:00:02.0", true));
        assert!(!is_card(None, "0000:00:02.0", true));
        // A discrete part this build does not know, off the root bus, with local memory.
        assert!(is_card(Some(0xe999), "0000:05:00.0", true));
        assert!(!is_card(Some(0xe999), "0000:05:00.0", false));
    }

    #[test]
    fn amd_names_come_from_libdrm_without_rocm() {
        let ids = "# comment\n1.0.0\n744C,\tC8,\tAMD Radeon RX 7900 XTX\n744C,\tCC,\tAMD Radeon RX 7900 XT\n7550,\tC0,\tAMD Radeon RX 9070 XT\n";
        assert_eq!(
            amdgpu_ids_name(ids, "0x744c", "0xc8").as_deref(),
            Some("AMD Radeon RX 7900 XTX")
        );
        assert_eq!(
            amdgpu_ids_name(ids, "0x7550", "0xc0").as_deref(),
            Some("AMD Radeon RX 9070 XT")
        );
        assert_eq!(amdgpu_ids_name(ids, "0x744c", "0xff"), None);
        assert_eq!(amdgpu_ids_name(ids, "", "0xc8"), None);
    }

    #[test]
    fn gfx_targets_are_named_from_their_version() {
        let root = std::env::temp_dir().join(format!("zkminer-kfd-gfx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (n, version) in [(1, 110001), (2, 120001), (3, 90010), (4, 90402)] {
            let dir = root.join(format!("nodes/{n}"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("properties"),
                format!(
                    "simd_count 64\nlocation_id {}\ndomain 0\ngfx_target_version {version}\n",
                    n << 8
                ),
            )
            .unwrap();
        }
        let gfx: Vec<String> = kfd_gpu_nodes(&root)
            .unwrap()
            .into_iter()
            .filter_map(|g| g.gfx())
            .collect();
        assert_eq!(gfx, ["gfx1101", "gfx1201", "gfx90a", "gfx942"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn scratch_maximum_follows_rocr() {
        let gib = 1u64 << 30;
        // RX 7900 XTX: one XCC, the 4 GiB ROCr's warning names as the maximum.
        assert_eq!(max_scratch_bytes(Some(1)), 4 * gib);
        // An MI300X in SPX mode: 8 XCCs.
        assert_eq!(max_scratch_bytes(Some(8)), 32 * gib);
        // A kernel that reports no XCCs has single-XCC cards.
        assert_eq!(max_scratch_bytes(None), 4 * gib);
        assert_eq!(max_scratch_bytes(Some(0)), 4 * gib);

        let root = std::env::temp_dir().join(format!("zkminer-kfd-xcc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (n, properties) in [
            (
                1,
                "simd_count 192\nlocation_id 256\ndomain 0\ngfx_target_version 110000\nnum_xcc 1\n",
            ),
            (
                2,
                "simd_count 64\nlocation_id 512\ndomain 0\ngfx_target_version 120001\n",
            ),
        ] {
            let dir = root.join(format!("nodes/{n}"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("properties"), properties).unwrap();
        }
        let gpu = kfd_gpu(&root, "0000:01:00.0").unwrap();
        assert_eq!((gpu.gfx_version, gpu.num_xcc), (Some(110000), Some(1)));
        let gpu = kfd_gpu(&root, "0000:02:00.0").unwrap();
        assert_eq!((gpu.gfx_version, gpu.num_xcc), (Some(120001), None));
        assert!(kfd_gpu(&root, "0000:03:00.0").is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn hip_indices_follow_the_kfd_topology_without_rocm() {
        let root = std::env::temp_dir().join(format!("zkminer-kfd-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let node = |n: u32, properties: &str| {
            let dir = root.join(format!("nodes/{n}"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("properties"), properties).unwrap();
        };
        // A CPU node, an APU, then two discrete cards, listed out of order (node 10 after 2).
        node(
            0,
            "cpu_cores_count 16\nsimd_count 0\nlocation_id 0\ndomain 0\n",
        );
        node(1, "simd_count 24\nlocation_id 1280\ndomain 0\n");
        node(10, "simd_count 128\nlocation_id 49152\ndomain 1\n");
        node(
            2,
            "simd_count 192\nlocation_id 2168\ndomain 0\ngfx_target_version 110000\n",
        );

        let gpus = kfd_gpu_nodes(&root).unwrap();
        assert_eq!(gpus[1].bus, "0000:08:0f.0");
        assert_eq!(gpus[1].gfx().as_deref(), Some("gfx1100"));
        assert_eq!(gpus[0].gfx(), None, "a node without its target version");
        let indices = kfd_hip_indices(&root);
        // 1280 = 0x500: 05:00.0; 2168 = 0x878: 08:0f.0; 49152 = 0xc000: c0:00.0.
        assert_eq!(indices.get("0000:05:00.0"), Some(&0), "the APU counts");
        assert_eq!(indices.get("0000:08:0f.0"), Some(&1));
        assert_eq!(
            indices.get("0001:c0:00.0"),
            Some(&2),
            "node 10 sorts after node 2"
        );
        assert_eq!(indices.len(), 3);

        // A GPU node without its address: no index is trusted.
        node(11, "simd_count 64\n");
        assert!(kfd_hip_indices(&root).is_empty());
        assert!(kfd_hip_indices(&root.join("missing")).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The layout an Arc B580 returned on xe (kernel 7.0): system memory, then one VRAM region.
    #[test]
    fn xe_mem_regions_sum_only_vram() {
        fn region(class: u16, instance: u16, total: u64, used: u64) -> Vec<u8> {
            let mut r = Vec::new();
            r.extend(class.to_ne_bytes());
            r.extend(instance.to_ne_bytes());
            r.extend(4096u32.to_ne_bytes());
            r.extend(total.to_ne_bytes());
            r.extend(used.to_ne_bytes());
            r.extend([0u8; 88 - 24]);
            r
        }
        let mut b = Vec::new();
        b.extend(2u32.to_ne_bytes());
        b.extend(0u32.to_ne_bytes());
        b.extend(region(0, 0, 98_776_000_000, 0));
        b.extend(region(1, 1, 12_809_404_416, 20 << 20));
        assert_eq!(b.len(), 184);
        assert_eq!(parse_xe_mem_regions(&b), Some((12_809_404_416, 20 << 20)));
        // Cut short: no answer rather than a partial sum.
        assert_eq!(parse_xe_mem_regions(&b[..100]), None);
        // System memory only (an integrated GPU): no VRAM, no answer.
        let mut igpu = Vec::new();
        igpu.extend(1u32.to_ne_bytes());
        igpu.extend(0u32.to_ne_bytes());
        igpu.extend(region(0, 0, 1 << 34, 0));
        assert_eq!(parse_xe_mem_regions(&igpu), None);
    }

    #[test]
    fn alchemist_device_ids() {
        for id in [0x5690, 0x56a0, 0x56a1, 0x56a5, 0x56b0, 0x56c0] {
            assert!(is_alchemist_device_id(id), "{id:#x}");
        }
        // Battlemage (Arc B580 0xe20b), Lunar Lake (0x64a0), DG1 (0x4905): not Alchemist.
        for id in [0xe20b, 0xe211, 0x64a0, 0x4905, 0x568f] {
            assert!(!is_alchemist_device_id(id), "{id:#x}");
        }
    }

    /// The layout an Arc A770 (i915) answers with, as measured: system memory, then 15.9 GiB of device
    /// memory, reported unallocated in full to a user without `CAP_PERFMON`.
    #[test]
    fn i915_mem_regions_sum_only_device_memory() {
        fn region(class: u16, probed: u64, unallocated: u64) -> Vec<u8> {
            let mut r = Vec::new();
            r.extend(class.to_ne_bytes());
            r.extend(0u16.to_ne_bytes());
            r.extend(0u32.to_ne_bytes());
            r.extend(probed.to_ne_bytes());
            r.extend(unallocated.to_ne_bytes());
            r.extend([0u8; 88 - 24]);
            r
        }
        let mut b = Vec::new();
        b.extend(2u32.to_ne_bytes());
        b.extend([0u8; 12]);
        b.extend(region(0, 64_952_971_264, 64_952_971_264));
        b.extend(region(1, 17_079_205_888, 17_079_205_888));
        assert_eq!(b.len(), 192);
        assert_eq!(parse_i915_mem_regions(&b), Some((17_079_205_888, 0)));
        // With CAP_PERFMON the unallocated size is real.
        let mut p = b.clone();
        p[16 + 88 + 16..16 + 88 + 24]
            .copy_from_slice(&(17_079_205_888u64 - (3 << 30)).to_ne_bytes());
        assert_eq!(parse_i915_mem_regions(&p), Some((17_079_205_888, 3 << 30)));
        assert_eq!(parse_i915_mem_regions(&b[..120]), None);
        let mut igpu = Vec::new();
        igpu.extend(1u32.to_ne_bytes());
        igpu.extend([0u8; 12]);
        igpu.extend(region(0, 1 << 34, 1 << 34));
        assert_eq!(parse_i915_mem_regions(&igpu), None);
    }

    #[test]
    fn parse_hip_device_list_keeps_discrete_gpus_with_hip_index() {
        // A Ryzen host with an RX 9070 XT: the iGPU is HIP device 1 here, but could be any index.
        let out = "0|0000:03:00.0|0|17095983104|AMD Radeon RX 9070 XT
                   1|0000:16:00.0|1|62477336576|AMD Radeon(TM) Graphics
                   2|00000000:2d:00.0|0|25753026560|AMD Radeon RX 7900 XTX
                   garbage line
";
        let gpus = parse_hip_device_list(out);
        assert_eq!(gpus.len(), 2);
        assert_eq!(gpus[0].device_index, 0);
        assert_eq!(gpus[0].pci_bus_id, "0000:03:00.0");
        assert_eq!(gpus[0].name, "AMD Radeon RX 9070 XT");
        assert_eq!(gpus[0].gpu_tag, "rocm");
        // The index is HIP's, not the position among discrete GPUs.
        assert_eq!(gpus[1].device_index, 2);
        assert_eq!(gpus[1].pci_bus_id, "0000:2d:00.0");
        let with_vram = parse_hip_device_list_with_vram(out);
        assert_eq!(with_vram[0].1, Some(17_095_983_104));
        assert_eq!(with_vram[1].1, Some(25_753_026_560));
        // An unreadable or zero size is unknown, not zero.
        let odd = parse_hip_device_list_with_vram("0|0000:03:00.0|0|?|X\n1|0000:04:00.0|0|0|Y");
        assert_eq!(
            odd.iter().map(|(_, v)| *v).collect::<Vec<_>>(),
            [None, None]
        );
    }

    #[test]
    fn hip_arch_lines_give_each_card_its_target_and_old_hosts_skip_them() {
        // A worker's `--list-hip-devices`: each device line followed by its runtime's target.
        let out = "0|0000:03:00.0|0|17095983104|AMD Radeon RX 9070 XT
                   arch|0000:03:00.0|gfx1201
                   1|0000:16:00.0|1|62477336576|AMD Radeon(TM) Graphics
                   arch|0000:16:00.0|gfx1036
                   2|00000000:2D:00.0|0|68702699520|AMD Instinct MI210
                   arch|00000000:2D:00.0|gfx90a:sramecc+:xnack-
                   arch|0000:2e:00.0|not-a-target
                   arch|0000:2f:00.0
";
        let gfx = parse_hip_arch_list(out);
        assert_eq!(gfx.len(), 3, "{gfx:?}");
        assert_eq!(gfx["0000:03:00.0"], "gfx1201");
        assert_eq!(gfx["0000:16:00.0"], "gfx1036");
        // Keyed as the device lines are, and without the feature flags.
        assert_eq!(gfx["0000:2d:00.0"], "gfx90a");
        // The device list a host that predates the arch lines reads is unchanged by them.
        let gpus = parse_hip_device_list(out);
        assert_eq!(gpus.len(), 2);
        assert_eq!(gpus[0].name, "AMD Radeon RX 9070 XT");
        assert_eq!(gpus[1].pci_bus_id, "0000:2d:00.0");
        // And a worker that predates them gives no targets.
        assert!(
            parse_hip_arch_list("0|0000:03:00.0|0|17095983104|AMD Radeon RX 9070 XT").is_empty()
        );
    }

    #[test]
    fn gcn_arch_names_lose_their_feature_flags() {
        for (name, want) in [
            ("gfx1201", Some("gfx1201")),
            ("gfx1030", Some("gfx1030")),
            (" gfx90a:sramecc+:xnack- ", Some("gfx90a")),
            ("gfx942:sramecc-:xnack+", Some("gfx942")),
            ("GFX1100", Some("gfx1100")),
            ("gfx", None),
            ("gfx11-generic", None),
            ("sm_89", None),
            ("", None),
            (":xnack-", None),
        ] {
            assert_eq!(
                gfx_target_from_gcn_arch_name(name).as_deref(),
                want,
                "{name:?}"
            );
        }
    }

    #[test]
    fn amd_pci_device_ids_map_to_their_targets() {
        for (id, want) in [
            // RDNA 2: RX 6950 XT, 6900 XT, 6800 XT, 6700 XT, 6600 XT, 6500 XT, iGPUs.
            (0x73a5, Some("gfx1030")),
            (0x73af, Some("gfx1030")),
            (0x73bf, Some("gfx1030")),
            (0x73df, Some("gfx1031")),
            (0x73ff, Some("gfx1032")),
            (0x73ef, Some("gfx1032")),
            (0x743f, Some("gfx1034")),
            (0x1681, Some("gfx1035")),
            (0x13c0, Some("gfx1036")),
            (0x164e, Some("gfx1036")),
            // RDNA 3: RX 7900 XTX, 7800 XT, 7600 (and the 7600M XT's 0x73f0), Phoenix, Strix.
            (0x744c, Some("gfx1100")),
            (0x747e, Some("gfx1101")),
            (0x7480, Some("gfx1102")),
            (0x73f0, Some("gfx1102")),
            (0x15bf, Some("gfx1103")),
            (0x150e, Some("gfx1150")),
            (0x1586, Some("gfx1151")),
            (0x1114, Some("gfx1152")),
            // RDNA 4: RX 9060 XT, 9070 XT, AI PRO R9700.
            (0x7590, Some("gfx1200")),
            (0x7550, Some("gfx1201")),
            (0x7551, Some("gfx1201")),
            // Unknown, and not a gap in a range: no target, so the card is not checked.
            (0x73a4, None), // Navi 21's USB controller
            (0x731f, None), // RDNA 1, which no build targets
            (0x74a1, None), // MI300X
            (0xffff, None),
        ] {
            assert_eq!(amd_gfx_target_for_device_id(id), want, "{id:#06x}");
        }
    }

    #[test]
    fn windows_display_devices_give_amd_device_ids_by_bus() {
        let out = [
            r"AMD Radeon RX 9070 XT|PCI\VEN_1002&DEV_7550&SUBSYS_24161EAE&REV_C0\6&2BA1C4D7&0&00000019|PCI bus 3, device 0, function 0|17095983104",
            r"AMD Radeon(TM) Graphics|PCI\VEN_1002&DEV_13C0&SUBSYS_D0001458&REV_C9\4&16012499&0&0041|PCI bus 19, device 0, function 0",
            r"AMD Radeon RX 6950 XT|pci\ven_1002&dev_73a5&subsys_0e3a1002&rev_c0\6&1&0&0|PCI bus 45, device 0, function 0|",
            r"Intel(R) Arc(TM) Pro B70 Graphics|PCI\VEN_8086&DEV_E223&SUBSYS_60251849&REV_00\6&81E8C03&0&00080009|PCI bus 4, device 0, function 0|34359738368",
            r"AMD Radeon RX 7900 XTX|PCI\VEN_1002&DEV_744C&SUBSYS_0E3B1002&REV_C8\6&3&0&0|",
        ]
        .join("\n");
        let ids = parse_windows_amd_device_ids(&out);
        assert_eq!(ids.len(), 3, "{ids:?}");
        assert_eq!(ids["0000:03:00.0"], 0x7550);
        assert_eq!(ids["0000:13:00.0"], 0x13c0);
        assert_eq!(ids["0000:2d:00.0"], 0x73a5);
        assert_eq!(
            amd_gfx_target_for_device_id(ids["0000:03:00.0"]),
            Some("gfx1201")
        );
        assert_eq!(
            amd_gfx_target_for_device_id(ids["0000:2d:00.0"]),
            Some("gfx1030")
        );
    }

    #[test]
    fn gfx_target_comes_from_the_first_source_that_knows_it() {
        use std::cell::RefCell;
        let asked = RefCell::new(Vec::new());
        let source = |name: &'static str, gfx: Option<&'static str>| {
            let asked = &asked;
            move |bus: &str| {
                asked.borrow_mut().push((name, bus.to_string()));
                gfx.map(str::to_string)
            }
        };
        let (kfd, hip, pci) = (
            source("kfd", Some("gfx1100")),
            source("hip", Some("gfx1201")),
            source("pci", Some("gfx1030")),
        );
        let (no_kfd, no_hip, no_pci) = (
            source("kfd", None),
            source("hip", None),
            source("pci", None),
        );
        let bus = "0000:03:00.0";
        let names = |asked: &RefCell<Vec<(&'static str, String)>>| -> Vec<&'static str> {
            asked.borrow_mut().drain(..).map(|(n, _)| n).collect()
        };

        // KFD (Linux) wins, and nothing after it is asked.
        let got = first_gfx_target(bus, &[("kfd", &kfd), ("hip", &hip), ("pci", &pci)]);
        assert_eq!(got.as_deref(), Some("gfx1100"));
        assert_eq!(names(&asked), ["kfd"]);
        // No KFD (Windows): the HIP runtime's.
        let got = first_gfx_target(bus, &[("kfd", &no_kfd), ("hip", &hip), ("pci", &pci)]);
        assert_eq!(got.as_deref(), Some("gfx1201"));
        assert_eq!(names(&asked), ["kfd", "hip"]);
        // A worker that does not report its runtime's target: the PCI device id's.
        let got = first_gfx_target(bus, &[("kfd", &no_kfd), ("hip", &no_hip), ("pci", &pci)]);
        assert_eq!(got.as_deref(), Some("gfx1030"));
        assert_eq!(names(&asked), ["kfd", "hip", "pci"]);
        // None knows: unknown, which the spawn gate does not refuse.
        let got = first_gfx_target(bus, &[("kfd", &no_kfd), ("hip", &no_hip), ("pci", &no_pci)]);
        assert_eq!(got, None);
        assert_eq!(names(&asked), ["kfd", "hip", "pci"]);
        // Each is asked for the card's bus id as given.
        first_gfx_target(bus, &[("kfd", &no_kfd)]);
        assert_eq!(asked.borrow().as_slice(), [("kfd", bus.to_string())]);
    }

    #[test]
    fn amd_gfx_target_without_kfd_or_discovery_is_unknown_off_windows() {
        // This host's sources: on Linux the KFD topology, which a CI runner has no AMD GPU in;
        // nothing reported a HIP target, and no PCI id is read off Windows.
        if cfg!(windows) || Path::new("/sys/class/kfd/kfd/topology").exists() {
            return;
        }
        assert_eq!(amd_gfx_target("0000:03:00.0"), None);
    }

    /// Windows names no KFD topology, so the KFD source answers nothing and reads nothing (a tree
    /// at the current drive's root is anybody's): the target is the HIP runtime's, else the PCI
    /// device id's, as before.
    #[cfg(windows)]
    #[test]
    fn windows_reads_no_kfd_topology() {
        assert_eq!(KFD_TOPOLOGY, None);
        assert_eq!(kfd_gfx_target("0000:03:00.0"), None);
        assert_eq!(amd_max_scratch_bytes("0000:03:00.0"), None);
    }

    #[test]
    fn worker_binary_names() {
        assert_eq!(
            worker_binary_name("risc0", "generic"),
            "zkminer-prove-risc0"
        );
        assert_eq!(
            worker_binary_name("risc0", "cuda"),
            "zkminer-prove-risc0-cuda"
        );
        assert_eq!(
            worker_binary_name("risc0", "rocm"),
            "zkminer-prove-risc0-rocm"
        );
        assert_eq!(worker_binary_name("sp1", "generic"), "zkminer-prove-sp1");
    }

    /// The assumption every device pin rests on, pinned as a test.
    /// Nothing is currently excluded on architecture grounds — SP1's Blackwell fault was four
    /// out-of-bounds bugs in the fork's CUDA code, now fixed, and both cards prove. The mechanism stays
    /// for the next architecture that needs it; see `backend_broken_on_compute_cap`.
    #[test]
    fn no_backend_is_excluded_on_architecture_now() {
        for cap in [Some((12, 0)), Some((8, 9)), Some((13, 0)), None] {
            for backend in ["sp1", "risc0", "openvm"] {
                assert!(
                    !backend_broken_on_compute_cap(backend, cap),
                    "{backend} on {cap:?} should no longer be excluded"
                );
            }
        }
        // And the 5080 passes the VRAM floor, so nothing stops it being used.
        let floor = min_vram_bytes_for_backend("sp1").expect("sp1 has a floor");
        assert!(16_303u64 * 1024 * 1024 >= floor);
    }

    /// Which server's GPU code decides SP1's cards: the one the worker is about to install, not
    /// whatever is installed now.
    #[test]
    fn the_sp1_server_checked_is_the_one_the_worker_will_run() {
        // Canonical, because `sp1_named_server_for` canonicalizes the worker's path: on macOS the
        // temp dir is `/var/folders/...`, a symlink into `/private/var/folders/...`.
        let tmp =
            std::fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
        let root = tmp.join(format!(
            "zk-sp1-server-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        // In its canonical spelling, as `sp1_server_for` returns paths: a temp dir can be spelled
        // otherwise (a Windows runner's TEMP is `C:\Users\RUNNER~1\...`, 8.3 for `runneradmin`).
        std::fs::create_dir_all(&root).unwrap();
        let root = strip_verbatim(std::fs::canonicalize(&root).unwrap());
        let (release, home) = (root.join("provers"), root.join("home"));
        let server = worker_file_name("sp1-gpu-server");
        let installed = home.join(".sp1").join("bin").join(&server);
        std::fs::create_dir_all(installed.parent().unwrap()).unwrap();
        std::fs::create_dir_all(&release).unwrap();
        let worker = release.join(worker_file_name("zkminer-prove-sp1"));
        let shipped = release.join(&server);
        for file in [&worker, &shipped, &installed] {
            std::fs::write(file, b"x").unwrap();
        }

        // The release layout: the shipped server will replace the installed one.
        assert_eq!(
            sp1_server_for(&worker, true, Some(&home)),
            Some(shipped.clone())
        );
        // `ZKMINER_SP1_SERVER_INSTALL=0`: the worker leaves the installed one in place.
        assert_eq!(
            sp1_server_for(&worker, false, Some(&home)),
            Some(installed.clone())
        );
        // A development build, with nothing shipped beside it.
        std::fs::remove_file(&shipped).unwrap();
        assert_eq!(
            sp1_server_for(&worker, true, Some(&home)),
            Some(installed.clone())
        );
        // Neither: the SDK will download upstream's, which cannot be read in advance.
        std::fs::remove_file(&installed).unwrap();
        assert_eq!(sp1_server_for(&worker, true, Some(&home)), None);
        assert_eq!(sp1_server_for(&worker, true, None), None);

        // Every other backend's GPU code is in the worker itself.
        assert_eq!(
            gpu_code_binary("risc0", Path::new("/opt/zk/zkminer-prove-risc0-cuda")),
            Some(PathBuf::from("/opt/zk/zkminer-prove-risc0-cuda"))
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn index_order_matching_pci_order_is_checked_not_assumed() {
        let gpu = |idx: u32, bus: &str| DetectedGpu {
            gpu_tag: "cuda".to_string(),
            device_index: idx,
            pci_bus_id: bus.to_string(),
            name: format!("card{idx}"),
            compute_cap: None,
        };
        // This box's real layout: index order and PCI rank agree.
        let agreeing = vec![gpu(0, "0000:06:10.0"), gpu(1, "0000:06:1b.0")];
        assert!(index_order_matches_pci_order(&agreeing));
        // A reordered enumeration, which would make every pin name the wrong card.
        let disagreeing = vec![gpu(1, "0000:06:10.0"), gpu(0, "0000:06:1b.0")];
        assert!(!index_order_matches_pci_order(&disagreeing));
        // Single card and no cards are trivially consistent.
        assert!(index_order_matches_pci_order(&[gpu(0, "0000:06:10.0")]));
        assert!(index_order_matches_pci_order(&[]));
        // And a FILTERED list must not trip the alarm. `ZKMINER_GPU_NAME_FILTER=4090` keeps
        // nvidia-smi's original index, so the surviving card is index 1 with nothing at index 0 —
        // agreement is about ORDER, not about starting at zero. Firing here advised the operator to
        // set the variable they had just set.
        assert!(index_order_matches_pci_order(&[gpu(1, "0000:06:1b.0")]));
        assert!(index_order_matches_pci_order(&[
            gpu(1, "0000:06:10.0"),
            gpu(3, "0000:06:1b.0")
        ]));
    }

    /// SP1's VRAM floor is a hard capability check, not a tunable risk — and the figure tracks which
    /// `sp1-gpu-server` is installed.
    ///
    /// With the fork's server as first built (2026-10-05) the floor was 16 GB (it is now more than
    /// 11 GiB, see `min_vram_bytes_for_backend`) and BOTH cards here
    /// qualify. With the upstream binary the SDK downloads by default it is 24 GB and the 5080 is
    /// refused outright. The constant must match the installed server; see the doc on
    /// `min_vram_bytes_for_backend` for how to tell which one is in place.
    #[test]
    fn sp1_requires_a_card_its_server_will_accept() {
        let floor = min_vram_bytes_for_backend("sp1").expect("sp1 has a floor");
        // RTX 4090, 24564 MiB.
        assert!(24_564u64 * 1024 * 1024 >= floor, "the 4090 must qualify");
        // RTX 5080, 16303 MiB — qualifies against the FORK's 16 GB server, which is what is installed.
        assert!(
            16_303u64 * 1024 * 1024 >= floor,
            "the 5080 must qualify: the installed server's floor is 16 GB"
        );
        // A 12 GB card runs on hemilabs/sp1 #19's server (an RTX 4070 and an Arc B580 proved on it);
        // whether it has room for a job is the available-VRAM floor's question.
        assert!(
            12_288u64 * 1024 * 1024 >= floor,
            "a 12 GB card must qualify: #19's server admits it"
        );
        // But a genuinely small card must not: below `ceil(GiB) + 4 = 16` the server refuses it.
        assert!(
            10_240u64 * 1024 * 1024 < floor,
            "a 10 GB card must be refused, as the server refuses it"
        );
        // Nothing else has a floor: risc0 degrades by lowering po2 instead of refusing.
        assert_eq!(min_vram_bytes_for_backend("risc0"), None);
        assert_eq!(min_vram_bytes_for_backend("openvm"), None);
    }

    #[test]
    fn discover_with_empty_config() {
        // Should not panic, may find 0 workers
        let workers = discover_workers(&HashMap::new(), &[]);
        for w in &workers {
            assert!(ALL_BACKENDS.contains(&w.backend.as_str()));
            assert!(GPU_TAGS.contains(&w.gpu_tag.as_str()));
        }
    }

    /// SP1's binary name says `generic`, but SP1 drives a CUDA card. Discovery must expand it per
    /// card anyway, because a 2-part key is unguarded, uncounted and unaddressable — the three things
    /// that let SP1 silently sit on device 0 and double-book it with risc0.
    #[test]
    fn a_cuda_backend_without_a_cuda_suffix_is_still_expanded_per_card() {
        assert!(drives_cuda_without_visibility_pin("sp1"));
        assert!(!drives_cuda_without_visibility_pin("risc0"));
        assert!(!drives_cuda_without_visibility_pin("openvm"));
        // An unpinned SP1 worker that serves no kept card is left out only while the cards are chosen
        // by name: it would take CUDA device 0, a card the filter left out.
        assert!(leaves_out_unpinned_worker("sp1", Some("9070")));
        assert!(!leaves_out_unpinned_worker("sp1", None));
        assert!(!leaves_out_unpinned_worker("risc0", Some("9070")));
        // The tag inference is unchanged — the expansion is what differs, so that the SDK can still
        // be handed an unfiltered view of the devices.
        assert_eq!(
            infer_gpu_tag(Path::new("/x/zkminer-prove-sp1")),
            "generic",
            "the filename is still what it is; the per-card decision is made from the backend"
        );
    }

    #[test]
    fn infer_gpu_tag_from_path() {
        assert_eq!(
            infer_gpu_tag(Path::new("/usr/bin/zkminer-prove-risc0-cuda")),
            "cuda"
        );
        assert_eq!(
            infer_gpu_tag(Path::new("/usr/bin/zkminer-prove-risc0-rocm")),
            "rocm"
        );
        assert_eq!(
            infer_gpu_tag(Path::new("/usr/bin/zkminer-prove-risc0-intel")),
            "intel"
        );
        assert_eq!(
            infer_gpu_tag(Path::new("/usr/bin/zkminer-prove-risc0")),
            "generic"
        );
    }

    /// Windows installs workers as `<name>.exe`: discovery must find them under that
    /// name, and an explicitly configured `...-cuda.exe` is still a CUDA worker.
    #[test]
    #[cfg(windows)]
    fn windows_worker_names_carry_exe() {
        assert_eq!(
            worker_file_name("zkminer-prove-risc0-cuda"),
            "zkminer-prove-risc0-cuda.exe"
        );
        assert_eq!(
            infer_gpu_tag(Path::new(r"C:\zk\zkminer-prove-risc0-cuda.exe")),
            "cuda"
        );
        let dir = std::env::temp_dir().join(format!("zkminer-disc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("zkminer-prove-risc0-cuda.exe"), b"").unwrap();
        let found = search_in_dirs("zkminer-prove-risc0-cuda", std::slice::from_ref(&dir));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(found, Some(dir.join("zkminer-prove-risc0-cuda.exe")));
    }

    #[test]
    fn detected_gpu_struct() {
        let gpu = DetectedGpu {
            gpu_tag: "cuda".to_string(),
            device_index: 0,
            pci_bus_id: "0000:01:00.0".to_string(),
            name: "GeForce RTX 4090".to_string(),
            compute_cap: None,
        };
        assert_eq!(gpu.gpu_tag, "cuda");
        assert_eq!(gpu.device_index, 0);
    }

    #[test]
    fn discovered_worker_new_fields() {
        let w = DiscoveredWorker {
            backend: "risc0".to_string(),
            gpu_tag: "cuda".to_string(),
            device_index: Some(1),
            pci_bus_id: Some("0000:41:00.0".to_string()),
            gpu_name: Some("GeForce RTX 4090".to_string()),
            compute_cap: Some((8, 9)),
            path: PathBuf::from("/usr/bin/zkminer-prove-risc0-cuda"),
        };
        assert_eq!(w.device_index, Some(1));
        assert_eq!(w.pci_bus_id.as_deref(), Some("0000:41:00.0"));
    }

    #[test]
    fn nvidia_smi_parse() {
        // Test that parse logic handles nvidia-smi-like output
        let csv = "0, GeForce RTX 4090, 00000000:01:00.0\n1, GeForce RTX 4090, 00000000:41:00.0\n";
        let mut gpus = Vec::new();
        for line in csv.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.splitn(3, ',').map(|s| s.trim()).collect();
            if parts.len() < 3 {
                continue;
            }
            let index: u32 = parts[0].parse().unwrap();
            let name = parts[1].to_string();
            // Use the REAL normalizer, not a bare lowercase. The production parser
            // canonicalizes nvidia-smi's 8-digit domain to 4 so the id compares equal to
            // the sysfs form the TUI reads; a test that lowercases only would keep passing
            // if that normalization were dropped, while every NVIDIA card silently stopped
            // matching its benchmark row.
            let pci_bus_id = normalize_pci_bus_id(parts[2]);
            gpus.push(DetectedGpu {
                gpu_tag: "cuda".to_string(),
                device_index: index,
                pci_bus_id,
                name,
                compute_cap: None,
            });
        }
        assert_eq!(gpus.len(), 2);
        assert_eq!(gpus[0].device_index, 0);
        assert_eq!(gpus[0].name, "GeForce RTX 4090");
        assert_eq!(gpus[1].device_index, 1);
        assert_eq!(gpus[1].pci_bus_id, "0000:41:00.0");
        assert_eq!(gpus[0].pci_bus_id, "0000:01:00.0");
        // And the canonical form must match what the TUI produces from sysfs.
        assert_eq!(normalize_pci_bus_id("0000:41:00.0"), gpus[1].pci_bus_id);
    }

    /// A malformed bus id (from a tool, a driver or a file) is left as it is, lowercased and
    /// trimmed: never a panic on a byte offset inside a character.
    #[test]
    fn a_malformed_bus_id_is_kept_not_a_panic() {
        for (raw, want) in [
            ("€€:01:00.0", "€€:01:00.0"),
            ("0\u{e9}000:01:00.0", "0\u{e9}000:01:00.0"),
            ("ab€cde:01:00.0", "ab€cde:01:00.0"),
            ("€", "€"),
            (":", ":"),
            ("", ""),
        ] {
            assert_eq!(normalize_pci_bus_id(raw), want, "{raw:?}");
        }
        // Well formed ones as before, a non-ASCII prefix on an 8-digit domain included.
        assert_eq!(normalize_pci_bus_id(" 00000000:01:00.0 "), "0000:01:00.0");
        assert_eq!(normalize_pci_bus_id("€0000000:01:00.0"), "0000:01:00.0");
        assert_eq!(normalize_pci_bus_id("0000:01:00.0"), "0000:01:00.0");
    }

    #[test]
    fn metal_is_a_gpu_tag_with_a_suffixed_binary() {
        assert!(GPU_TAGS.contains(&"metal"));
        // Searched before the generic name, like every other vendor suffix.
        let metal = GPU_TAGS.iter().position(|t| *t == "metal").unwrap();
        let generic = GPU_TAGS.iter().position(|t| *t == "generic").unwrap();
        assert!(metal < generic);
        assert_eq!(
            worker_binary_name("risc0", "metal"),
            "zkminer-prove-risc0-metal"
        );
        assert_eq!(
            infer_gpu_tag(Path::new(
                "/Users/x/.zkminer/provers/zkminer-prove-risc0-metal"
            )),
            "metal"
        );
        // Only a suffix counts.
        assert_eq!(
            infer_gpu_tag(Path::new("/x/zkminer-prove-risc0-metal-old")),
            "generic"
        );
        // The Metal build of the SP1 server drives an Apple GPU (SP1 Metal port ZS1), under its own
        // name; SP1 is expanded onto the GPU only when that server is there (nothing downloads it).
        assert_eq!(sp1_server_name("metal"), Some("sp1-gpu-server-metal"));
        assert!(!sp1_serves_card(
            "metal",
            Path::new("/nonexistent/zkminer-prove-sp1")
        ));
    }

    /// SP1 on an Apple GPU (SP1 Metal port ZS1, Z12/Z13): the worker is expanded onto the GPU only
    /// when the Metal server is shipped beside it (or installed in `~/.sp1/bin`), and only on macOS.
    #[test]
    fn sp1_serves_the_apple_gpu_only_with_its_metal_server_shipped() {
        if std::env::var_os(zkminer_prover_protocol::types::SP1_SERVER_INSTALL_ENV).is_some() {
            // The shipped server is then not what decides; the case below assumes the default.
            return;
        }
        // Spelled as the lookup spells the worker's directory: canonical (a Mac's `/var` is
        // `/private/var`; a Windows temp directory may be an 8.3 short name, `RUNNER~1` on a CI
        // runner) and without the `\\?\` that canonicalizing adds on Windows (`strip_verbatim`).
        let tmp = std::fs::canonicalize(std::env::temp_dir())
            .map(strip_verbatim)
            .unwrap_or_else(|_| std::env::temp_dir());
        let root = tmp.join(format!(
            "zk-sp1-metal-server-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let worker = root.join(worker_file_name("zkminer-prove-sp1"));
        std::fs::write(&worker, b"x").unwrap();
        let metal = |install| sp1_named_server_for(SP1_METAL_SERVER_NAME, &worker, install, None);
        // Only the CUDA and HIP builds beside it: no SP1 build for the Apple GPU (each vendor's card
        // wants its own build). `home` is `None` so this Mac's own `~/.sp1/bin` cannot answer.
        for other in ["sp1-gpu-server", "sp1-gpu-server-hip"] {
            std::fs::write(root.join(worker_file_name(other)), b"x").unwrap();
        }
        assert_eq!(metal(true), None);
        // The Metal build shipped beside the worker: served, on a Mac only.
        let shipped = root.join(worker_file_name(SP1_METAL_SERVER_NAME));
        std::fs::write(&shipped, b"x").unwrap();
        assert_eq!(metal(true), Some(shipped.clone()));
        // `ZKMINER_SP1_SERVER_INSTALL=0`: only an installed one counts, and there is none.
        assert_eq!(metal(false), None);
        // And only while the kill switch is on (SP1 Metal port KS1; by default on an M5 Max with
        // at least 36 GiB, items KS1A and KS1B, unless `ZKMINER_SP1_METAL` says). No test in this
        // binary changes the config's value.
        assert_eq!(
            sp1_serves_card("metal", &worker),
            cfg!(target_os = "macos") && sp1_metal_switch().enabled
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Items KS1A and KS1B: the default reads `hw.memsize` and the chip's brand string on a Mac
    /// only, lowered (never raised) by `ZKMINER_SP1_METAL_HOST_RAM_BYTES`; elsewhere there is no
    /// figure, so the default is off as before, and no status line is given.
    #[test]
    fn the_sp1_metal_default_reads_the_ram_on_a_mac_only() {
        const GIB: u64 = 1 << 30;
        let real = Some(36 * GIB);
        assert_eq!(lowered_host_ram(real, None), real);
        assert_eq!(lowered_host_ram(real, Some("24G")), Some(24 * GIB));
        assert_eq!(lowered_host_ram(real, Some("64G")), real, "never raised");
        assert_eq!(
            lowered_host_ram(real, Some("lots")),
            real,
            "malformed is ignored"
        );
        assert_eq!(lowered_host_ram(None, Some("24G")), None);
        let ram = sp1_metal_host_ram();
        assert_eq!(ram.is_some(), cfg!(target_os = "macos"), "{ram:?}");
        // Item KS1B: the chip is read the same way, on a Mac only.
        let chip = sp1_metal_chip();
        assert_eq!(chip.is_some(), cfg!(target_os = "macos"), "{chip:?}");
        assert_eq!(sp1_metal_status().is_some(), cfg!(target_os = "macos"));
        if !cfg!(target_os = "macos")
            && std::env::var_os(zkminer_prover_protocol::SP1_METAL_ENV).is_none()
        {
            assert!(!sp1_metal_switch().enabled);
        }
    }

    #[test]
    fn apple_gpu_is_named_from_system_profiler() {
        // Trimmed from `system_profiler SPDisplaysDataType -json` on an M5 Max (macOS 27.2).
        let m5 = r#"{
          "SPDisplaysDataType" : [
            {
              "_name" : "Apple M5 Max",
              "spdisplays_mtlgpufamilysupport" : "spdisplays_metal4",
              "spdisplays_ndrvs" : [ { "_name" : "Some Display" } ],
              "spdisplays_vendor" : "sppci_vendor_Apple",
              "sppci_bus" : "spdisplays_builtin",
              "sppci_cores" : "32",
              "sppci_device_type" : "spdisplays_gpu",
              "sppci_model" : "Apple M5 Max"
            }
          ]
        }"#;
        assert_eq!(
            apple_gpu_name_from_profiler_json(m5).as_deref(),
            Some("Apple M5 Max")
        );
        // An Intel Mac's discrete AMD GPU is not an Apple GPU: no entry.
        let intel_mac = r#"{"SPDisplaysDataType":[{"_name":"AMD Radeon Pro 5500M",
            "spdisplays_vendor":"sppci_vendor_amd","sppci_model":"AMD Radeon Pro 5500M"}]}"#;
        assert_eq!(apple_gpu_name_from_profiler_json(intel_mac), None);
        // Falls back to `_name` when the model is missing.
        let no_model = r#"{"SPDisplaysDataType":[{"_name":"Apple M1",
            "spdisplays_vendor":"sppci_vendor_Apple"}]}"#;
        assert_eq!(
            apple_gpu_name_from_profiler_json(no_model).as_deref(),
            Some("Apple M1")
        );
        assert_eq!(apple_gpu_name_from_profiler_json(""), None);
        assert_eq!(apple_gpu_name_from_profiler_json("{}"), None);
        assert_eq!(apple_gpu_name_from_profiler_json("not json"), None);
        // The core count, for the Metal benchmark deadline (M6).
        assert_eq!(apple_gpu_cores_from_profiler_json(m5), Some(32));
        assert_eq!(apple_gpu_cores_from_profiler_json(intel_mac), None);
        assert_eq!(apple_gpu_cores_from_profiler_json(no_model), None);

        let gpu = apple_gpu("Apple M5 Max".into());
        assert_eq!(gpu.gpu_tag, "metal");
        assert_eq!(gpu.device_index, 0);
        assert_eq!(gpu.pci_bus_id, APPLE_GPU_PSEUDO_BUS_ID);
        assert_eq!(gpu.compute_cap, None);
        // The pseudo id must survive normalisation unchanged, or rows keyed by it would not join.
        assert_eq!(normalize_pci_bus_id(APPLE_GPU_PSEUDO_BUS_ID), "apple-gpu0");
    }

    /// On an Apple silicon Mac, discovery reports exactly one Apple GPU.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn this_mac_reports_one_apple_gpu() {
        let apple = detect_apple_gpus();
        assert_eq!(apple.len(), 1, "{apple:?}");
        assert!(apple[0].name.starts_with("Apple"), "{apple:?}");
        assert_eq!(apple[0].gpu_tag, "metal");
        assert_eq!(apple[0].device_index, 0);
        assert_eq!(apple[0].pci_bus_id, "apple-gpu0");
        let all = detect_all_gpus();
        assert_eq!(all.iter().filter(|g| g.gpu_tag == "metal").count(), 1);
    }

    /// W7-M10: a fake owner source drives the reading and, through it, the tier.
    #[test]
    fn a_fake_owner_source_drives_the_tier() {
        use crate::metal_sizing::{OwnerForce, OwnerTier, OwnerTierState};
        use std::cell::Cell;
        use std::time::Duration;
        struct Fake {
            idle: Cell<Option<u64>>,
            asleep: Cell<Option<bool>>,
            battery: Option<bool>,
            lpm: Option<bool>,
        }
        impl OwnerSource for Fake {
            fn hid_idle(&self) -> Option<Duration> {
                self.idle.get().map(Duration::from_secs)
            }
            fn display_asleep(&self) -> Option<bool> {
                self.asleep.get()
            }
            fn on_battery(&self) -> Option<bool> {
                self.battery
            }
            fn low_power_mode(&self) -> Option<bool> {
                self.lpm
            }
        }
        let fake = Fake {
            idle: Cell::new(Some(4)),
            asleep: Cell::new(Some(false)),
            battery: Some(false),
            lpm: None,
        };
        let r = read_owner(&fake);
        assert_eq!(r.hid_idle, Some(Duration::from_secs(4)));
        assert_eq!(
            (r.display_asleep, r.on_battery, r.low_power_mode),
            (Some(false), Some(false), None)
        );
        assert!(r.describe().contains("input idle 4 s"), "{}", r.describe());
        let t = Duration::from_secs(300);
        let mut s = OwnerTierState::default();
        assert_eq!(
            s.update(&read_owner(&fake), t, OwnerForce::Auto),
            OwnerTier::Active
        );
        fake.idle.set(Some(400));
        assert_eq!(
            s.update(&read_owner(&fake), t, OwnerForce::Auto),
            OwnerTier::Active
        );
        fake.asleep.set(Some(true));
        assert_eq!(
            s.update(&read_owner(&fake), t, OwnerForce::Auto),
            OwnerTier::Idle
        );
        // An unreadable source (every probe None): no change.
        let none = Fake {
            idle: Cell::new(None),
            asleep: Cell::new(None),
            battery: None,
            lpm: None,
        };
        assert_eq!(
            s.update(&read_owner(&none), t, OwnerForce::Auto),
            OwnerTier::Idle
        );
    }

    /// The real probes answer on this Mac, as an ordinary user (no sudo).
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn this_macs_owner_probes_answer() {
        let r = owner_reading();
        eprintln!("owner reading: {}", r.describe());
        assert!(r.hid_idle.is_some(), "{r:?}");
        assert!(r.low_power_mode.is_some(), "{r:?}");
        assert!(r.on_battery.is_some(), "{r:?}");
        // What a reading costs (the dispatcher reads at every Metal job start and claim-side
        // sizing read).
        let t = std::time::Instant::now();
        for _ in 0..100 {
            assert!(owner_reading().hid_idle.is_some());
        }
        eprintln!(
            "one owner reading: {:.1} us",
            t.elapsed().as_secs_f64() * 1e4
        );
    }

    /// W7-M11: the host's power state answers here too (a Mac Studio on mains power, thermal
    /// nominal or fair at rest), and is full power, so a marked cached suite would get re-benchmark
    /// advice.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn this_macs_power_state_answers_and_is_full() {
        let p = host_power_state();
        eprintln!("host power state: {p:?}");
        assert!(p.low_power_mode.is_some() && p.thermal.is_some(), "{p:?}");
        assert_eq!(p.on_battery, owner_reading().on_battery);
        if p.thermal.unwrap() < zkminer_prover_protocol::THERMAL_THROTTLED {
            assert_eq!(p.reduced(), None, "{p:?}");
        }
    }

    #[test]
    fn parses_windows_intel_display_devices() {
        // As listed on a Windows box with an Arc Pro B70 and a Ryzen iGPU, plus an Intel iGPU
        // (Meteor Lake, 0x7d55) and a second B70 on a lower bus, to check filtering and order.
        let out = [
            r"AMD Radeon(TM) Graphics|PCI\VEN_1002&DEV_13C0&SUBSYS_D0001458&REV_C9\4&16012499&0&0041|PCI bus 19, device 0, function 0",
            r"Intel(R) Arc(TM) Pro B70 Graphics|PCI\VEN_8086&DEV_E223&SUBSYS_60251849&REV_00\6&81E8C03&0&00080009|PCI bus 3, device 0, function 0|34359738368",
            r"Intel(R) Graphics|PCI\VEN_8086&DEV_7D55&SUBSYS_00000000&REV_08\3&11583659&0&10|PCI bus 0, device 2, function 0",
            r"|PCI\VEN_8086&DEV_E223&SUBSYS_60251849&REV_00\6&1&0&0|PCI bus 2, device 0, function 0",
            // No location: dropped, as it couldn't be matched to a device.
            r"Intel(R) Arc(TM) A770|PCI\VEN_8086&DEV_56A0&SUBSYS_1020172F&REV_08\6&2&0&0|",
        ]
        .join("\r\n");
        let out = out.as_str();
        let gpus = parse_windows_intel_gpus(out);
        assert_eq!(gpus.len(), 2, "{gpus:?}");
        assert_eq!(gpus[0].pci_bus_id, "0000:02:00.0");
        assert_eq!(gpus[0].name, "Arc Pro B70");
        assert_eq!(gpus[0].device_index, 0);
        assert_eq!(gpus[1].pci_bus_id, "0000:03:00.0");
        assert_eq!(gpus[1].name, "Intel(R) Arc(TM) Pro B70 Graphics");
        assert_eq!(gpus[1].device_index, 1);
        assert!(gpus
            .iter()
            .all(|g| g.gpu_tag == "intel" && g.compute_cap.is_none()));
        let vram: Vec<Option<u64>> = parse_windows_intel_gpus_with_vram(out)
            .into_iter()
            .map(|(_, v)| v)
            .collect();
        assert_eq!(vram, vec![None, Some(34359738368)]);
    }

    #[test]
    fn pci_location_info_to_bus_id() {
        assert_eq!(
            pci_bus_id_from_location_info("PCI bus 3, device 0, function 0").as_deref(),
            Some("0000:03:00.0")
        );
        assert_eq!(
            pci_bus_id_from_location_info("PCI bus 129, device 31, function 7").as_deref(),
            Some("0000:81:1f.7")
        );
        assert_eq!(pci_bus_id_from_location_info(""), None);
        assert_eq!(pci_bus_id_from_location_info("Internal"), None);
        assert!(is_discrete_intel_device_id(0xe223));
        assert!(is_discrete_intel_device_id(0x56a0));
        assert!(is_discrete_intel_device_id(0x0bd5));
        assert!(!is_discrete_intel_device_id(0x7d55));
        assert!(!is_discrete_intel_device_id(0xa7a0));
    }

    /// Windows words a PCI device's location text in its display language, so on a Windows that
    /// is not English every Intel card was dropped. Its bus number and address are numbers in every
    /// language, and are what the card's address is read from; the English text is the fallback
    /// for a line that lacks them, as one from the older listing did.
    #[test]
    fn a_display_device_is_found_whatever_the_display_language() {
        for location in [
            "PCI bus 3, device 0, function 0",
            "PCI-Bus 3, Gerät 0, Funktion 0",
            "Bus PCI 3, périphérique 0, fonction 0",
            "PCI バス 3、デバイス 0、機能 0",
            "",
        ] {
            let line = format!(
                r"Intel(R) Arc(TM) B580 Graphics|PCI\VEN_8086&DEV_E20B&SUBSYS_11001849&REV_00\6&1&0&0|{location}|12884901888|3|0"
            );
            let gpus = parse_windows_intel_gpus_with_vram(&line);
            assert_eq!(gpus.len(), 1, "{location}");
            assert_eq!(gpus[0].0.pci_bus_id, "0000:03:00.0", "{location}");
            assert_eq!(gpus[0].1, Some(12884901888), "{location}");
            let amd = parse_windows_amd_device_ids(&format!(
                r"AMD Radeon RX 9070 XT|PCI\VEN_1002&DEV_7550&SUBSYS_0E321002&REV_C0\6&2&0&0|{location}||3|0"
            ));
            assert_eq!(amd.get("0000:03:00.0"), Some(&0x7550), "{location}");
        }
        // Device 2, function 1 is address 0x0002_0001.
        assert_eq!(
            pci_bus_id_from_bus_and_address("0", "131073").as_deref(),
            Some("0000:00:02.1")
        );
        assert_eq!(
            pci_bus_id_from_bus_and_address(" 129 ", "2031623").as_deref(),
            Some("0000:81:1f.7")
        );
        for (bus, address) in [
            ("256", "0"),
            ("1", "2097152"),
            ("1", "8"),
            ("", "0"),
            ("x", "0"),
        ] {
            assert_eq!(
                pci_bus_id_from_bus_and_address(bus, address),
                None,
                "{bus} {address}"
            );
        }
        // Without the numbers (the older four-field line), the English text still gives the
        // address; another language's gives none, and the card is left out (with a warning).
        let older = r"Intel(R) Arc(TM) B580 Graphics|PCI\VEN_8086&DEV_E20B&SUBSYS_11001849&REV_00\6&1&0&0|PCI bus 3, device 0, function 0|12884901888";
        assert_eq!(parse_windows_intel_gpus_with_vram(older).len(), 1);
        let older_german = older.replace(
            "PCI bus 3, device 0, function 0",
            "PCI-Bus 3, Gerät 0, Funktion 0",
        );
        assert!(parse_windows_intel_gpus_with_vram(&older_german).is_empty());
    }

    /// An Intel card's size is the first answer that gave one: a later answer without it, or with
    /// another figure, does not replace it.
    #[test]
    fn an_intel_cards_size_is_its_first_answer() {
        let mut known = HashMap::new();
        remember_intel_vram(&mut known, "0000:03:00.0", 12 << 30);
        remember_intel_vram(&mut known, "0000:03:00.0", 1 << 30);
        remember_intel_vram(&mut known, "0000:04:00.0", 16 << 30);
        assert_eq!(known.get("0000:03:00.0"), Some(&(12 << 30)));
        assert_eq!(known.get("0000:04:00.0"), Some(&(16 << 30)));
        assert_eq!(known.get("0000:05:00.0"), None);
    }

    /// An `nvidia-smi` listing whose output did not all arrive is no answer (the caller falls
    /// back), never an empty listing: read as one, a host with NVIDIA cards started no CUDA worker
    /// for the whole run. A whole answer is read as it stands, an empty one included.
    #[test]
    fn an_unfinished_nvidia_smi_listing_is_no_answer() {
        use zkminer_prover_protocol::proc::Outcome;
        let line = "0, NVIDIA GeForce RTX 5090, 00000000:01:00.0, 12.0\n";
        let cut = || Outcome::Incomplete {
            success: true,
            stderr: String::new(),
        };
        let whole = || Outcome::Ran {
            success: true,
            code: Some(0),
            stderr: String::new(),
        };
        assert!(nvidia_gpus_from_smi(&cut(), "").is_none());
        assert!(nvidia_gpus_from_smi(&cut(), line).is_none());
        assert_eq!(nvidia_gpus_from_smi(&whole(), "").map(|g| g.len()), Some(0));
        let gpus = nvidia_gpus_from_smi(&whole(), line).unwrap();
        assert_eq!(gpus.len(), 1);
        assert_eq!(gpus[0].pci_bus_id, "0000:01:00.0");
        assert_eq!(gpus[0].compute_cap, Some((12, 0)));
    }

    /// `PATH`'s empty and relative entries (below the miner's current directory) are not searched
    /// for a worker, on any system; its absolute ones are, in order.
    #[test]
    fn path_search_skips_relative_entries() {
        #[cfg(windows)]
        {
            let path = std::ffi::OsString::from(r"C:\a;;bin;.\here;\no-drive;D:rel;C:\b");
            assert_eq!(
                path_search_dirs(&path),
                [PathBuf::from(r"C:\a"), PathBuf::from(r"C:\b")]
            );
        }
        #[cfg(not(windows))]
        {
            let path = std::ffi::OsString::from("/a::bin:./here:/b");
            assert_eq!(path_search_dirs(&path), ["/a", "/b"].map(PathBuf::from));
        }
    }

    /// Windows, on this host's file system: a worker on `PATH` is run only when no one else owns
    /// or can replace it, its directory or a directory above (the rule's own cases are tested in
    /// `zkminer_prover_protocol::trust`), and one in a directory Authenticated Users may write is
    /// not.
    #[cfg(windows)]
    #[test]
    fn a_path_worker_others_can_write_is_refused() {
        use zkminer_prover_protocol::trust::replace_refusal;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("zkminer-prove-risc0-rocm.exe");
        std::fs::write(&file, b"").unwrap();
        let before = replace_refusal(&file);
        assert_eq!(
            trusted_worker(&file, WorkerSource::Path),
            before.is_none(),
            "{before:?}"
        );
        let out = std::process::Command::new("icacls")
            .arg(dir.path())
            .args(["/grant", "*S-1-5-11:(OI)(CI)M"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        // Another file: the rule's answer for a path is kept for the process.
        let other = dir.path().join("zkminer-prove-sp1.exe");
        std::fs::write(&other, b"").unwrap();
        let why = replace_refusal(&other).unwrap();
        assert!(
            before.is_some() || why.contains("can be written by Authenticated Users (S-1-5-11)"),
            "{why}"
        );
        assert!(!trusted_worker(&other, WorkerSource::Path));
    }

    /// Windows, on this host's file system: a worker found in a directory searched for workers,
    /// named in `[prover] worker_binaries` or by `ZKMINER_RISC0_PQ_UNIT` is held to the rule a
    /// `PATH` one is. One in a directory Authenticated Users may write (what a folder made at a
    /// drive's root inherits) is passed over, and the refusal says what to do (no longer: name it
    /// in `worker_binaries`); one in the profile, where the README installs them, is taken.
    #[cfg(windows)]
    #[test]
    fn workers_wherever_found_are_held_to_the_rule() {
        let base = tempfile::tempdir().unwrap();
        let (clean, open) = (base.path().join("provers"), base.path().join("open"));
        let name = worker_binary_name("risc0", "rocm");
        let file = worker_file_name(&name);
        for dir in [&clean, &open] {
            std::fs::create_dir(dir).unwrap();
            std::fs::write(dir.join(&file), b"").unwrap();
        }
        let out = std::process::Command::new("icacls")
            .arg(&open)
            .args(["/grant", "*S-1-5-11:(OI)(CI)M"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        // Whatever stands above the temporary directory on this host is not this test's.
        if worker_refusal(&clean.join(&file)).is_none() {
            assert_eq!(
                search_in_dirs(&name, &[open.clone(), clean.clone()]),
                Some(clean.join(&file))
            );
        }
        let why = worker_refusal(&open.join(&file)).unwrap();
        assert!(why.contains("Authenticated Users (S-1-5-11)"), "{why}");
        assert!(
            why.contains("icacls") && !why.contains("worker_binaries"),
            "{why}"
        );
        assert!(!trusted_worker(&open.join(&file), WorkerSource::Configured));
        assert!(!trusted_worker(&open.join(&file), WorkerSource::Variable));
        assert_eq!(search_in_dirs(&name, std::slice::from_ref(&open)), None);
        // The README's layout: workers below the profile's `.zkminer` (here the test's own home).
        let home = dirs::home_dir().unwrap();
        let provers = home.join(".zkminer").join("provers");
        std::fs::create_dir_all(&provers).unwrap();
        let ours = provers.join(format!("zkminer-trust-layout-{}.exe", std::process::id()));
        std::fs::write(&ours, b"").unwrap();
        let found = worker_refusal(&ours);
        let _ = std::fs::remove_file(&ours);
        assert_eq!(found, None, "the README layout below {}", home.display());
    }

    /// Windows: an SP1 worker brings the server builds and helpers shipped beside it and
    /// `~/.sp1/bin` into its check, and one of them that others can write refuses the worker.
    #[cfg(windows)]
    #[test]
    fn an_sp1_worker_is_held_to_the_rule_for_its_server_too() {
        let layout = |open_lib: bool| {
            let base = tempfile::tempdir().unwrap();
            let lib = base.path().join("sp1-gpu-server-hip-lib");
            std::fs::create_dir(&lib).unwrap();
            for file in [
                "zkminer-prove-sp1.exe",
                "sp1-gpu-server-hip.exe",
                "groth16_gpu_helper.exe",
                "unrelated.txt",
            ] {
                std::fs::write(base.path().join(file), b"").unwrap();
            }
            if open_lib {
                let out = std::process::Command::new("icacls")
                    .arg(&lib)
                    .args(["/grant", "*S-1-5-11:(OI)(CI)M"])
                    .output()
                    .unwrap();
                assert!(out.status.success(), "{out:?}");
            }
            base
        };
        let clean = layout(false);
        let worker = clean.path().join("zkminer-prove-sp1.exe");
        let paths = sp1_server_paths(&worker);
        for expected in [
            "sp1-gpu-server-hip.exe",
            "sp1-gpu-server-hip-lib",
            "groth16_gpu_helper.exe",
        ] {
            assert!(paths.contains(&clean.path().join(expected)), "{paths:?}");
        }
        assert!(!paths.contains(&clean.path().join("unrelated.txt")));
        assert!(sp1_server_paths(&clean.path().join("zkminer-prove-risc0-cuda.exe")).is_empty());
        // Whatever stands above the temporary directory on this host is not this test's.
        let before = worker_refusal(&worker);
        let open = layout(true);
        let why = worker_refusal(&open.path().join("zkminer-prove-sp1.exe")).unwrap();
        assert!(
            before.is_some() || why.starts_with("the SP1 server it runs: "),
            "{why}"
        );
        assert!(why.contains("Authenticated Users (S-1-5-11)"), "{why}");
    }

    /// Windows: before `~/.sp1/bin` is there (a first run), an SP1 worker brings the nearest of
    /// `~/.sp1` and the home into its check, so a `~/.sp1` that is a junction to a directory others
    /// can write refuses the worker before the server is installed through it.
    #[cfg(windows)]
    #[test]
    fn a_first_run_checks_where_the_sp1_server_will_be_installed() {
        let base = tempfile::tempdir().unwrap();
        let home = base.path().join("home");
        let elsewhere = base.path().join("big-drive-sp1");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        let worker = base.path().join("zkminer-prove-sp1.exe");
        std::fs::write(&worker, b"MZ").unwrap();
        // Nothing yet: the home itself.
        assert!(sp1_server_paths_in(&worker, Some(&home)).contains(&home));
        let out = std::process::Command::new("icacls")
            .arg(&elsewhere)
            .args(["/grant", "*S-1-5-11:(OI)(CI)M"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let sp1 = home.join(".sp1");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&sp1)
            .arg(&elsewhere)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        let paths = sp1_server_paths_in(&worker, Some(&home));
        let why = zkminer_prover_protocol::trust::start_refusal(&sp1);
        let _ = std::fs::remove_dir(&sp1);
        assert!(paths.contains(&sp1), "{paths:?}");
        // Whatever stands above the temporary directory on this host is not this test's.
        if zkminer_prover_protocol::trust::start_refusal(&home).is_none() {
            let why = why.expect("a ~/.sp1 that leads where others can write");
            assert!(why.contains("Authenticated Users (S-1-5-11)"), "{why}");
        }
    }
}
