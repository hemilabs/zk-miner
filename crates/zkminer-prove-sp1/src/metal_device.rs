//! The SP1 worker's device check on a Mac (SP1 Metal port ZS1, integration finding Z2).
//!
//! On a Mac the worker drives the Apple GPU through the Metal build of the server,
//! `sp1-gpu-server-metal` (`warmup::METAL_SERVER_NAME`). Before this, the worker's device check was
//! CUDA-only: with no NVIDIA GPU it declined every Mac with "this SP1 worker is CUDA-only". What it
//! checks here, cheaply and without touching the GPU (the server does the Metal work and refuses a
//! working-set budget too small for its smallest tier itself, cleanly: SP1 Metal port V1', V0):
//! - an aarch64 build, not running under Rosetta: Intel Macs are not supported (PLAN 2.1), and an
//!   x86_64 build has no Metal server to run;
//! - the server it is told to run is the Metal build, since no other build runs on a Mac.
//!
//! How much memory a Mac needs (24 GB minimum, a clean refusal on 16 GB, owner decision D2) is the
//! SP1 Metal sizing's question (ZS3), not this module's.

use std::sync::OnceLock;

/// The Apple GPU this worker drives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AppleGpu {
    /// The chip's name, `machdep.cpu.brand_string` ("Apple M5 Max"): the GPU is part of it, and the
    /// risc0 Metal worker reports the same name for it (its Metal device name).
    pub(crate) name: String,
}

/// What this Mac reports, as read from `sysctl`.
#[derive(Debug, Clone, Default)]
struct Facts {
    /// This build is for aarch64.
    aarch64_build: bool,
    /// `sysctl.proc_translated`: 1 under Rosetta, 0 natively, absent on a Mac without Rosetta.
    translated: Option<u64>,
    /// `machdep.cpu.brand_string`.
    brand: Option<String>,
}

fn sysctl_bytes(name: &str) -> Option<Vec<u8>> {
    let cname = std::ffi::CString::new(name).ok()?;
    let mut len: libc::size_t = 0;
    // SAFETY: a size query (null buffer) of a NUL-terminated name.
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
    // SAFETY: `buf` holds `len` bytes, which `sysctlbyname` writes at most and updates `len` to.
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
    Some(buf)
}

fn sysctl_u64(name: &str) -> Option<u64> {
    let bytes = sysctl_bytes(name)?;
    match bytes.len() {
        4 => Some(u32::from_ne_bytes(bytes[..].try_into().ok()?) as u64),
        8 => Some(u64::from_ne_bytes(bytes[..].try_into().ok()?)),
        _ => None,
    }
}

fn sysctl_string(name: &str) -> Option<String> {
    let bytes = sysctl_bytes(name)?;
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let text = String::from_utf8_lossy(&bytes[..end]).trim().to_string();
    (!text.is_empty()).then_some(text)
}

fn read_facts() -> Facts {
    Facts {
        aarch64_build: cfg!(target_arch = "aarch64"),
        translated: sysctl_u64("sysctl.proc_translated"),
        brand: sysctl_string("machdep.cpu.brand_string"),
    }
}

/// The verdict on `facts`: the Apple GPU, or the message this worker declines SP1 with.
fn check(facts: &Facts) -> Result<AppleGpu, String> {
    if !facts.aarch64_build {
        return Err(
            "SP1 on a Mac needs an Apple Silicon Mac and an aarch64-apple-darwin build of this \
             worker: Intel Macs (and x86_64 builds under Rosetta) are not supported"
                .to_string(),
        );
    }
    if facts.translated == Some(1) {
        return Err(
            "this SP1 worker is running under Rosetta translation; SP1 on a Mac needs the \
             aarch64-apple-darwin build"
                .to_string(),
        );
    }
    let name = match &facts.brand {
        Some(brand) if brand.starts_with("Apple") => brand.clone(),
        Some(brand) => {
            return Err(format!(
                "this Mac's chip is {brand:?}, not Apple Silicon: SP1 on a Mac supports Apple \
                 Silicon only"
            ))
        }
        // An aarch64 Mac is Apple Silicon; only its name could not be read.
        None => "Apple GPU".to_string(),
    };
    Ok(AppleGpu { name })
}

/// Whether this Mac can run SP1 on its GPU: `Err` carries the message the worker declines with.
/// Read once per process; logged once when refused.
pub(crate) fn support() -> &'static Result<AppleGpu, String> {
    static SUPPORT: OnceLock<Result<AppleGpu, String>> = OnceLock::new();
    SUPPORT.get_or_init(|| {
        let verdict = check(&read_facts());
        if let Err(msg) = &verdict {
            tracing::error!("{msg}");
        }
        verdict
    })
}

/// Why SP1 on Metal is off on this host, if it is: the kill switch (SP1 Metal port KS1, owner
/// decision D5), from `ZKMINER_SP1_METAL` (`env`; the dispatcher always sets it for the workers it
/// starts, from the environment, the config and the default) or, for a worker started by hand
/// without it, the release's default, which is off until the owner ships SP1 on Metal.
pub(crate) fn switch_refusal(env: Option<&str>) -> Option<String> {
    let switch = zkminer_prover_protocol::Sp1MetalSwitch::resolve(env, None);
    (!switch.enabled).then(|| switch.describe())
}

/// [`switch_refusal`] for this process's environment (a value that is not UTF-8 is off).
pub(crate) fn switch_refusal_here() -> Option<String> {
    let env = std::env::var_os(zkminer_prover_protocol::SP1_METAL_ENV)
        .map(|v| v.into_string().unwrap_or_else(|_| "\u{FFFD}".to_string()));
    switch_refusal(env.as_deref())
}

/// Why the server this worker is told to run (`warmup::server_name`) cannot run on a Mac, if it
/// cannot: only the Metal build does.
pub(crate) fn server_refusal(name: &str) -> Option<String> {
    (name != crate::warmup::METAL_SERVER_NAME).then(|| {
        format!(
            "SP1_GPU_SERVER_NAME names {name:?}, but on a Mac SP1 runs only the Metal build of the \
             server, {:?}",
            crate::warmup::METAL_SERVER_NAME
        )
    })
}

/// What the Metal build of the server lists in `--capabilities` (SP1 Metal port V0: `backend=metal`,
/// `executor=portable`, `commit=<rev>`). A CUDA server's `fd-shared-memory` names the native x86-64
/// executor's memfd sharing, which a Mac has neither of, and is not wanted here.
pub(crate) const SERVER_CAPABILITIES: [&str; 2] = ["backend=metal", "executor=portable"];

/// The [`SERVER_CAPABILITIES`] that `--capabilities` output `stdout` lacks (empty: none lacks).
pub(crate) fn missing_capabilities(stdout: &str) -> Vec<&'static str> {
    SERVER_CAPABILITIES
        .iter()
        .copied()
        .filter(|want| !stdout.lines().any(|line| line.trim() == *want))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(aarch64_build: bool, translated: Option<u64>, brand: Option<&str>) -> Facts {
        Facts {
            aarch64_build,
            translated,
            brand: brand.map(str::to_string),
        }
    }

    /// The kill switch (SP1 Metal port KS1): off by default (D5), and off for a typo; on only when
    /// it says so. The reason names the variable to set.
    #[test]
    fn the_kill_switch_is_off_unless_turned_on() {
        let off = switch_refusal(None).expect("off by default");
        assert!(off.contains("ZKMINER_SP1_METAL=1"), "{off}");
        assert!(switch_refusal(Some("")).is_some());
        assert!(switch_refusal(Some("0")).is_some_and(|m| m.contains("is off")));
        assert!(switch_refusal(Some("enable"))
            .is_some_and(|m| m.contains("neither on (1, true) nor off")));
        assert_eq!(switch_refusal(Some("1")), None);
        assert_eq!(switch_refusal(Some("true")), None);
    }

    #[test]
    fn an_apple_silicon_mac_is_supported() {
        assert_eq!(
            check(&facts(true, Some(0), Some("Apple M5 Max"))),
            Ok(AppleGpu {
                name: "Apple M5 Max".into()
            })
        );
        // A Mac without Rosetta installed has no `sysctl.proc_translated`.
        assert!(check(&facts(true, None, Some("Apple M1"))).is_ok());
        // The name could not be read: still an Apple Silicon Mac.
        assert_eq!(
            check(&facts(true, Some(0), None)).map(|g| g.name),
            Ok("Apple GPU".into())
        );
    }

    #[test]
    fn intel_macs_and_rosetta_are_refused_by_name() {
        let intel = check(&facts(
            false,
            None,
            Some("Intel(R) Core(TM) i9-9980HK CPU @ 2.40GHz"),
        ))
        .unwrap_err();
        assert!(intel.contains("Intel Macs"), "{intel}");
        assert!(!intel.contains("NVIDIA"), "{intel}");
        let rosetta = check(&facts(true, Some(1), Some("Apple M5 Max"))).unwrap_err();
        assert!(rosetta.contains("Rosetta"), "{rosetta}");
        let other = check(&facts(true, Some(0), Some("Intel(R) Xeon"))).unwrap_err();
        assert!(other.contains("Apple Silicon only"), "{other}");
    }

    /// This machine is the dev Mac, an Apple Silicon one: the check must pass on it.
    #[test]
    #[cfg(target_arch = "aarch64")]
    fn this_mac_is_supported() {
        let gpu = check(&read_facts()).expect("this Apple Silicon Mac is supported");
        assert!(gpu.name.starts_with("Apple"), "{gpu:?}");
    }

    #[test]
    fn only_the_metal_server_runs_on_a_mac() {
        assert_eq!(server_refusal("sp1-gpu-server-metal"), None);
        for other in [
            "sp1-gpu-server",
            "sp1-gpu-server-hip",
            "sp1-gpu-server-sycl",
        ] {
            let why = server_refusal(other).expect("refused");
            assert!(why.contains("sp1-gpu-server-metal"), "{why}");
        }
    }

    #[test]
    fn the_metal_servers_capabilities_are_checked_by_line() {
        // What the V0 server prints.
        assert!(
            missing_capabilities("backend=metal\nexecutor=portable\ncommit=c268e0b45\n").is_empty()
        );
        assert!(missing_capabilities("  backend=metal \n executor=portable\n").is_empty());
        // A CUDA build's list.
        assert_eq!(
            missing_capabilities("fd-shared-memory\ncommit=abc\n"),
            vec!["backend=metal", "executor=portable"]
        );
        // Only whole lines count.
        assert_eq!(
            missing_capabilities("backend=metal-old\nexecutor=portable\n"),
            vec!["backend=metal"]
        );
        assert_eq!(
            missing_capabilities("backend=metal\n"),
            vec!["executor=portable"]
        );
        assert_eq!(missing_capabilities("").len(), 2);
    }
}
