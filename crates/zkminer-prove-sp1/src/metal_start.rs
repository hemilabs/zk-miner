//! What the SP1 worker does on a Mac before it proves anything, for its benchmark to measure what this
//! Mac proves at (SP1 Metal port ZS4, after the RISC Zero Metal worker's item M9 / W7-M11):
//!
//! - [`apply_proving_qos`]: leave the Darwin background policy if the worker was started under it
//!   (`taskpolicy -b`, a launchd `Background` job), and run the main thread at user-initiated QoS.
//!   The policy matters here more than the thread class: proving runs in `sp1-gpu-server-metal`, a
//!   child of this process, and a child **inherits** the background policy (probed on this Mac:
//!   a child of a `taskpolicy -b` process reads `getpriority(PRIO_DARWIN_PROCESS) = 1`; after the
//!   parent clears its own, a child it starts reads 0). The policy confines a process to the
//!   efficiency cores with throttled I/O and GPU priority, and it cannot be cleared on another
//!   process (`setpriority` on the child's pid has no effect, probed), so it is cleared here, first,
//!   before any server exists. The server's own threads keep the default QoS class, which M9
//!   measured to prove at the same speed as user-initiated under a normal launch. A clamp set from
//!   outside (`taskpolicy -c`) cannot be lifted from inside: it is logged.
//! - [`power_state`]: Low Power Mode, battery power and `NSProcessInfo.thermalState`, logged at
//!   start and at each benchmark, and reported with every benchmark row (`BenchmarkEntry::power_state`)
//!   so the host marks a row measured below full speed, as it does the RISC Zero worker's.
//!
//! Every probe works as an ordinary user, with no entitlement and no sudo, through the C API
//! (`objc_msgSend`, IOKit, CoreFoundation): no new crate.

use std::ffi::{c_char, c_void, CStr};

/// Revert knob for [`apply_proving_qos`], the same as the RISC Zero Metal worker's: `0`, `off` or
/// `false` leaves the process's scheduling as it was started.
pub(crate) const QOS_ENV: &str = "ZKMINER_WORKER_QOS";

// <pthread/qos.h>
const QOS_CLASS_USER_INITIATED: u32 = 0x19;
const QOS_CLASS_DEFAULT: u32 = 0x15;
extern "C" {
    fn pthread_set_qos_class_self_np(qos_class: u32, relative_priority: libc::c_int)
        -> libc::c_int;
    fn qos_class_self() -> u32;
}

/// Whether a knob value means "off" (`0`, `off` or `false`, surrounding spaces ignored).
fn value_is_off(v: &str) -> bool {
    matches!(v.trim(), "0" | "off" | "false")
}

/// What [`apply_proving_qos`] found and changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QosReport {
    /// The process was started with the Darwin background policy.
    pub(crate) was_background: bool,
    /// The background policy was cleared.
    pub(crate) cleared_background: bool,
    /// The main thread's QoS class before (raw `qos_class_t`).
    pub(crate) main_qos_before: u32,
    /// The main thread now runs at user-initiated.
    pub(crate) main_user_initiated: bool,
}

/// Whether this process runs under the Darwin background policy now.
pub(crate) fn is_background() -> bool {
    // SAFETY: `getpriority` on this process; no pointers.
    unsafe { libc::getpriority(libc::PRIO_DARWIN_PROCESS, 0) > 0 }
}

/// Call first thing in `main`, before any thread exists and before any server is started (the
/// server inherits the policy this leaves). `knob`: the value of [`QOS_ENV`]; off skips all of it.
pub(crate) fn apply_proving_qos(knob: Option<&str>) -> Option<QosReport> {
    if knob.is_some_and(value_is_off) {
        return None;
    }
    let was_background = is_background();
    let cleared_background =
        // SAFETY: `setpriority` on this process; no pointers.
        was_background && unsafe { libc::setpriority(libc::PRIO_DARWIN_PROCESS, 0, 0) } == 0;
    // SAFETY: reads and sets the calling thread's own QoS class; no pointers.
    let main_qos_before = unsafe { qos_class_self() };
    let main_user_initiated =
        unsafe { pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0) } == 0;
    Some(QosReport {
        was_background,
        cleared_background,
        main_qos_before,
        main_user_initiated,
    })
}

/// Logs [`apply_proving_qos`]'s report (once logging is set up).
pub(crate) fn log_qos(report: &Option<QosReport>) {
    let Some(r) = report else {
        tracing::info!(
            "proving QoS left as started ({QOS_ENV}=0): a background launch keeps the SP1 server \
             it starts on the efficiency cores"
        );
        return;
    };
    if r.main_qos_before != 0 && r.main_qos_before < QOS_CLASS_DEFAULT && !r.was_background {
        tracing::warn!(
            "this worker was started at a low QoS class (0x{:x}, utility or background, e.g. \
             `taskpolicy -c`); a clamp set that way cannot be lifted from inside and may keep the \
             SP1 server it starts off the performance cores",
            r.main_qos_before
        );
    }
    if r.was_background && !r.cleared_background {
        tracing::warn!(
            "this worker was started with the background scheduling policy and could not leave \
             it: the SP1 server it starts inherits it and proves on the efficiency cores only"
        );
    } else if r.was_background {
        tracing::warn!(
            "this worker was started with the background scheduling policy (efficiency cores \
             only); cleared it before starting the SP1 server, which inherits the policy"
        );
    }
    tracing::info!(
        "proving QoS: background policy {}, main thread user-initiated {} (was 0x{:x})",
        if is_background() { "on" } else { "off" },
        r.main_user_initiated,
        r.main_qos_before,
    );
}

/// The Mac's power state now, in the protocol's form (`BenchmarkEntry::power_state`). `None` fields
/// could not be read.
pub(crate) fn power_state() -> zkminer_prover_protocol::BenchPowerState {
    zkminer_prover_protocol::BenchPowerState {
        low_power_mode: low_power_mode(),
        on_battery: on_battery(),
        thermal: thermal_state(),
    }
}

/// One line for logs: `Low Power Mode no, on battery no, thermal nominal`.
pub(crate) fn describe(p: &zkminer_prover_protocol::BenchPowerState) -> String {
    let b = |v: Option<bool>| match v {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    };
    format!(
        "Low Power Mode {}, on battery {}, thermal {}",
        b(p.low_power_mode),
        b(p.on_battery),
        match p.thermal {
            Some(0) => "nominal",
            Some(1) => "fair",
            Some(2) => "serious",
            Some(3) => "critical",
            _ => "unknown",
        }
    )
}

/// Logs the power state at `at` (`warn` when it slows proving) and returns it.
pub(crate) fn log_power_state(at: &str) -> zkminer_prover_protocol::BenchPowerState {
    let p = power_state();
    match p.reduced() {
        Some(why) => tracing::warn!(
            "power state at {at}: {} -- proving is slower than this Mac's full speed ({why}); a \
             benchmark taken now underestimates it",
            describe(&p)
        ),
        None => tracing::info!("power state at {at}: {}", describe(&p)),
    }
    p
}

type CFTypeRef = *const c_void;

#[link(name = "IOKit", kind = "framework")]
extern "C" {
    fn IOPSCopyPowerSourcesInfo() -> CFTypeRef;
    fn IOPSGetProvidingPowerSourceType(blob: CFTypeRef) -> CFTypeRef;
}
#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFStringGetCString(s: CFTypeRef, buf: *mut c_char, size: isize, enc: u32) -> u8;
    fn CFRelease(cf: CFTypeRef);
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

/// The providing power source is the battery.
fn on_battery() -> Option<bool> {
    // SAFETY: IOKit power-source API; the blob is released after use, and the source-type string
    // is owned by the blob (Get rule), read before the release.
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

/// The shared `NSProcessInfo` instance (not owned), or null.
///
/// # Safety
/// Calls `objc_msgSend` through the `id (id, SEL)` signature of `+processInfo`.
unsafe fn process_info() -> *mut c_void {
    type MsgId = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
    if NSFoundationVersionNumber <= 0.0 {
        return std::ptr::null_mut();
    }
    let class = objc_getClass(c"NSProcessInfo".as_ptr());
    if class.is_null() {
        return std::ptr::null_mut();
    }
    let id: MsgId = std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
    id(class, sel_registerName(c"processInfo".as_ptr()))
}

/// `[[NSProcessInfo processInfo] thermalState]` (0 nominal .. 3 critical).
fn thermal_state() -> Option<u8> {
    type MsgInt = unsafe extern "C" fn(*mut c_void, *mut c_void) -> isize;
    // SAFETY: `objc_msgSend` through `thermalState`'s real signature (it returns an NSInteger,
    // macOS 10.10.3+); the shared instance is not owned.
    unsafe {
        let info = process_info();
        if info.is_null() {
            return None;
        }
        let int: MsgInt = std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let t = int(info, sel_registerName(c"thermalState".as_ptr()));
        (0..=3).contains(&t).then_some(t as u8)
    }
}

/// `[[NSProcessInfo processInfo] isLowPowerModeEnabled]`, when the OS has it (macOS 12+).
fn low_power_mode() -> Option<bool> {
    type MsgBool = unsafe extern "C" fn(*mut c_void, *mut c_void) -> bool;
    type MsgRespond = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> bool;
    // SAFETY: `objc_msgSend` through each message's real signature (arm64 requires the cast); the
    // selector is only sent when the instance responds to it.
    unsafe {
        let info = process_info();
        if info.is_null() {
            return None;
        }
        let send = objc_msgSend as unsafe extern "C" fn();
        let boolean: MsgBool = std::mem::transmute(send);
        let respond: MsgRespond = std::mem::transmute(send);
        let lpm = sel_registerName(c"isLowPowerModeEnabled".as_ptr());
        if !respond(info, sel_registerName(c"respondsToSelector:".as_ptr()), lpm) {
            return None;
        }
        Some(boolean(info, lpm))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_macs_power_state_is_readable() {
        let p = power_state();
        assert!(p.low_power_mode.is_some(), "{p:?}");
        assert!(p.thermal.is_some(), "{p:?}");
        // A Mac Studio has no battery: the providing source is AC (`Some(false)`); a laptop on
        // mains power also reads `Some(false)`.
        assert!(p.on_battery.is_some(), "{p:?}");
        assert!(
            describe(&p).starts_with("Low Power Mode "),
            "{}",
            describe(&p)
        );
    }

    #[test]
    fn the_description_names_every_field() {
        let p = zkminer_prover_protocol::BenchPowerState {
            low_power_mode: Some(true),
            on_battery: None,
            thermal: Some(2),
        };
        assert_eq!(
            describe(&p),
            "Low Power Mode yes, on battery unknown, thermal serious"
        );
        assert_eq!(describe(&Default::default()).matches("unknown").count(), 3);
    }

    #[test]
    fn the_knob_turns_the_qos_change_off() {
        assert_eq!(apply_proving_qos(Some("0")), None);
        assert_eq!(apply_proving_qos(Some(" off ")), None);
        assert_eq!(apply_proving_qos(Some("false")), None);
    }

    /// On its own thread, so the test harness's threads keep their class. The thread runs at
    /// user-initiated after the call, and a process that is not in the background stays so.
    #[test]
    fn the_calling_thread_runs_user_initiated() {
        let bg_before = is_background();
        let report = std::thread::spawn(|| {
            let r = apply_proving_qos(Some("1")).expect("not turned off");
            // SAFETY: reads the calling thread's QoS class.
            (r, unsafe { qos_class_self() })
        })
        .join()
        .unwrap();
        assert!(report.0.main_user_initiated, "{report:?}");
        assert_eq!(report.1, QOS_CLASS_USER_INITIATED);
        assert_eq!(report.0.was_background, bg_before);
        assert!(!is_background(), "a cleared policy reads off afterwards");
    }
}
