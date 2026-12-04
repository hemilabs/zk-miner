//! `zkminer-prove-sp1 --sp1-metal-memory` (SP1 Metal port, item ZS12): what this Mac gives the SP1
//! Metal sizing rule, and its row of the measured-Macs table (`sp1_metal_macs`).
//!
//! It is the reading step of the feedback procedure (zk-miner
//! `docs/metal-port-notes/SP1-ZS12.md`): run on a Mac, it prints the Mac's model, RAM, the Metal
//! device's `recommendedMaxWorkingSetSize`, the memory macOS keeps wired, what is available now,
//! the handshake's verdict and the start-time decision in this environment (the simulation
//! variables and an operator's `SP1_METAL_TIER_SETTINGS` apply, as in the worker), and then either
//! the row of `MEASURED_MACS` this Mac matches, with what differs from it, or the row to add.
//!
//! It starts no server, allocates nothing on the GPU (it opens the default Metal device to read one
//! property, as the handshake does), proves nothing and touches no other process; it runs before
//! the worker's footprint guard and orphan reaper. The kill switch (KS1) does not stop it: it only
//! reports the switch's state. Output on stderr (the worker's stdout is its IPC channel), exit 0
//! when this worker would advertise SP1 here, 3 when it would decline, 1 when a figure that
//! decides cannot be read.

use std::ffi::CString;

use crate::metal_tier::{self, Decision, Reading};
use crate::sp1_metal_macs::{self as macs, MeasuredMac};
use crate::sp1_metal_sizing::{self as sizing, Setting, GIB};

/// The flag.
pub(crate) const FLAG: &str = "--sp1-metal-memory";

/// Exit: this worker would advertise SP1 on this Mac.
const EXIT_ADVERTISE: i32 = 0;
/// Exit: a figure that decides could not be read (no Metal device, Mach's statistics failed).
const EXIT_UNREAD: i32 = 1;
/// Exit: this worker would decline SP1 on this Mac.
const EXIT_DECLINE: i32 = 3;

fn gib(bytes: u64) -> f64 {
    bytes as f64 / GIB as f64
}

/// A string `sysctl` (`hw.model`, `machdep.cpu.brand_string`), `None` if it cannot be read.
fn sysctl_string(name: &str) -> Option<String> {
    let cname = CString::new(name).ok()?;
    let mut len: libc::size_t = 0;
    // SAFETY: a NUL-terminated name, no out buffer: asks for the value's length only.
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len == 0 || len > 4096 {
        return None;
    }
    let mut buf = vec![0u8; len];
    // SAFETY: `buf` is writable for `len` bytes, the length passed; nothing is set.
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    buf.truncate(len);
    let text = String::from_utf8_lossy(&buf);
    Some(text.trim_end_matches('\0').trim().to_string())
}

/// This Mac's row as read now: its real figures (the simulation variables do not apply), the
/// verdict the rule gives its best case, no peaks (they come from a sampled proof).
fn row_read(model: &str, chip: &str, host_ram: u64, recommended: u64, wired: u64) -> MeasuredMac {
    let label: &'static str = Box::leak(format!("{chip}, {} GB", host_ram / GIB).into_boxed_str());
    let model: &'static str = Box::leak(model.to_string().into_boxed_str());
    let mut row = MeasuredMac {
        label,
        model,
        host_ram,
        recommended_working_set: recommended,
        system_wired: wired,
        best_case: None,
        server_helper_peak_2p27: None,
        server_helper_peak_2p28: None,
        source: concat!(
            "zkminer-prove-sp1 ",
            env!("CARGO_PKG_VERSION"),
            " --sp1-metal-memory (add the date and the peaks of a sampled proof)"
        ),
    };
    row.best_case = row.verdict();
    row
}

/// What differs between this Mac's reading (`now`) and its recorded row (`known`), as sentences;
/// empty when the row still holds. A larger wired figure or another working set or verdict means
/// the row (and the table's tests) must be updated from this reading.
fn differences(now: &MeasuredMac, known: &MeasuredMac) -> Vec<String> {
    let mut out = Vec::new();
    if now.recommended_working_set != known.recommended_working_set {
        out.push(format!(
            "recommendedMaxWorkingSetSize is {} here, the row records {}",
            now.recommended_working_set, known.recommended_working_set
        ));
    }
    if now.system_wired > known.system_wired {
        out.push(format!(
            "macOS has {:.2} GiB wired now, more than the {:.2} GiB the row records: record the \
             larger figure",
            gib(now.system_wired),
            gib(known.system_wired)
        ));
    }
    if now.verdict() != known.best_case {
        out.push(format!(
            "the best case gives {} now, the row records {}",
            verdict_text(now.verdict()),
            verdict_text(known.best_case)
        ));
    }
    out.extend(known.uncovered());
    out
}

fn verdict_text(v: Option<Setting>) -> &'static str {
    match v {
        Some(Setting::Pow28) => "2^28",
        Some(Setting::Pow27) => "2^27",
        None => "a decline",
    }
}

/// The report. Returns the exit code.
pub(crate) fn run() -> i32 {
    let say = |line: String| eprintln!("{line}");
    say(format!(
        "SP1 Metal memory report (zkminer-prove-sp1 {} {FLAG}; SP1 Metal port ZS12)",
        env!("CARGO_PKG_VERSION")
    ));
    let model = sysctl_string("hw.model").unwrap_or_else(|| "unknown".into());
    let chip = sysctl_string("machdep.cpu.brand_string").unwrap_or_else(|| "unknown".into());
    let real_ram = metal_tier::sysctl_u64("hw.memsize");
    let recommended = metal_tier::recommended_working_set();
    let vm = metal_tier::mach_vm_bytes();
    let held = metal_tier::held_now();
    say(format!(
        "mac: model {model}, chip {chip}, RAM {}",
        real_ram
            .map(|r| format!("{r} B ({:.2} GiB)", gib(r)))
            .unwrap_or_else(|| "unread".into())
    ));
    say(format!(
        "device: recommendedMaxWorkingSetSize {}",
        recommended
            .map(|w| format!("{w} B ({:.2} GiB)", gib(w)))
            .unwrap_or_else(|| "unread (no Metal device)".into())
    ));
    let system_wired = vm.map(|v| v.wired.saturating_sub(held.wired));
    if let Some(v) = vm {
        say(format!(
            "memory now: free + inactive {:.2} GiB; wired {:.2} GiB, of which zk-miner's workers \
             {:.2} GiB, macOS {:.2} GiB; RISC Zero workers' footprint {:.2} GiB",
            gib(v.available),
            gib(v.wired),
            gib(held.wired),
            gib(v.wired.saturating_sub(held.wired)),
            gib(held.risc0)
        ));
    } else {
        say("memory now: unread (host_statistics64 failed)".into());
    }
    say(format!(
        "switch: {}",
        crate::metal_device::describe_here(&crate::metal_device::switch_here())
    ));

    // In this environment, as the worker would see it (simulations and the operator's value apply).
    let origin = metal_tier::budget_origin();
    let memory = metal_tier::read_host_memory();
    match &memory {
        Some(m) => say(format!("reading: {}", metal_tier::describe(m))),
        None => say("reading: unread".into()),
    }
    say(format!("budget: {origin}"));
    let handshake = metal_tier::static_refusal();
    let advertise = handshake.is_none();
    say(match &handshake {
        None => "handshake: SP1 advertised".to_string(),
        Some(why) => format!("handshake: SP1 declined: {why}"),
    });
    let decision = metal_tier::decide(
        metal_tier::operator_setting().as_deref(),
        Reading {
            memory: memory.as_ref(),
            host_ram: metal_tier::host_ram(),
            working_set: metal_tier::working_set(),
            growth: 0,
            budget_origin: &origin,
        },
    );
    say(match decision {
        Decision::Start { setting, forced } => format!(
            "server start now: {}={}{}",
            sizing::TIER_SETTINGS_ENV,
            setting.selector(),
            if forced {
                " (forced by the operator)"
            } else {
                ""
            }
        ),
        Decision::Refuse { message, permanent } => format!(
            "server start now: refused ({}): {message}",
            if permanent { "permanent" } else { "transient" }
        ),
    });

    // The table row: real figures only.
    let (Some(ram), Some(ws), Some(wired)) = (real_ram, recommended, system_wired) else {
        say("table: a figure is unread, so no row can be given".into());
        return EXIT_UNREAD;
    };
    let now = row_read(&model, &chip, ram, ws, wired);
    match macs::lookup(&model, ram) {
        Some(known) => {
            let diff = differences(&now, known);
            say(format!(
                "table: this Mac is the row {:?} of MEASURED_MACS (crates/zkminer-prover/src/\
                 sp1_metal_macs.rs; {}): {}",
                known.label,
                known.source,
                if diff.is_empty() {
                    "it still holds".to_string()
                } else {
                    format!("update it: {}", diff.join("; "))
                }
            ));
        }
        None => say(format!(
            "table: this Mac is not in MEASURED_MACS (crates/zkminer-prover/src/sp1_metal_macs.rs); \
             the row to add, from this reading (its best case gives {}):\n{}",
            verdict_text(now.best_case),
            macs::row_literal(&now)
        )),
    }
    if memory.is_none() {
        EXIT_UNREAD
    } else if advertise {
        EXIT_ADVERTISE
    } else {
        EXIT_DECLINE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sp1_metal_macs::{hundredths, MEASURED_MACS};

    #[test]
    fn the_row_read_is_the_rules_verdict() {
        let this = row_read(
            "Mac17,14",
            "Apple M5 Max",
            36 * GIB,
            30_150_672_384,
            2 * GIB,
        );
        assert_eq!(this.label, "Apple M5 Max, 36 GB");
        assert_eq!(this.best_case, Some(Setting::Pow28));
        assert_eq!(this.server_helper_peak_2p27, None);
        // A 24 GB Mac with a 16 GiB budget and 2 GiB wired: declined (SP1-ZS3.md, D2's open
        // decision); with 1.75 GiB, 2^27. Not measurements: the rule's arithmetic.
        let small = row_read("Test1,1", "Apple M4", 24 * GIB, 16 * GIB, 2 * GIB);
        assert_eq!(small.best_case, None);
        let small = row_read("Test1,1", "Apple M4", 24 * GIB, 16 * GIB, hundredths(175));
        assert_eq!(small.best_case, Some(Setting::Pow27));
        // 16 GB: D2.
        let base = row_read("Test1,2", "Apple M1", 16 * GIB, 11_453_251_584, GIB);
        assert_eq!(base.best_case, None);
        let text = macs::row_literal(&base);
        assert!(text.contains("label: \"Apple M1, 16 GB\""), "{text}");
        assert!(
            text.contains("recommended_working_set: 11453251584,"),
            "{text}"
        );
    }

    #[test]
    fn the_recorded_row_holds_against_a_matching_reading() {
        let known = &MEASURED_MACS[0];
        let now = row_read(
            known.model,
            "Apple M5 Max",
            known.host_ram,
            known.recommended_working_set,
            known.system_wired,
        );
        assert!(differences(&now, known).is_empty());
        // Less wired than recorded: still holds (the row keeps the largest).
        let less = MeasuredMac {
            system_wired: GIB,
            ..now
        };
        assert!(differences(&less, known).is_empty());
    }

    #[test]
    fn what_differs_is_named() {
        let known = &MEASURED_MACS[0];
        let now = MeasuredMac {
            recommended_working_set: 16 * GIB,
            system_wired: 14 * GIB,
            ..*known
        };
        let d = differences(&now, known);
        assert_eq!(d.len(), 3, "{d:?}");
        assert!(
            d[0].contains("17179869184") && d[0].contains("30150672384"),
            "{d:?}"
        );
        assert!(
            d[1].contains("14.00 GiB") && d[1].contains("2.31 GiB"),
            "{d:?}"
        );
        // 36 less 14 wired is 22 GiB at a 16 GiB budget: 2^27 needs 22.25: declined.
        assert!(d[2].contains("a decline") && d[2].contains("2^28"), "{d:?}");
    }

    #[test]
    fn sysctl_strings_are_read() {
        // "Mac16,5", "MacBookPro18,1", "iMac21,1", "Macmini9,1"; "VirtualMac2,1" in a macOS VM
        // (a CI runner).
        let model = sysctl_string("hw.model").expect("hw.model");
        assert!(model.contains("Mac") && model.contains(','), "{model:?}");
        assert!(!model.contains('\0'));
        assert_eq!(sysctl_string("zkminer.no.such.name"), None);
    }
}
