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
//! SP1 Metal sizing's question (ZS3, `metal_tier`), not this module's. This module only requires a
//! server that takes the sizing's choice (`tier-settings=` in `--capabilities`, SP1 fork item Z0).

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

/// SP1 on Metal's kill switch as this worker resolves it (SP1 Metal port KS1, owner decision D5):
/// from `ZKMINER_SP1_METAL` (`env`; the dispatcher always sets it for the workers it starts, from the
/// environment, the config and the default) or, for a worker started by hand without it, the default
/// for `host_ram` of installed RAM and the chip `chip`: on for an M5 Max (not an Ultra) with at least
/// 36 GiB, off otherwise (items KS1A and KS1B).
pub(crate) fn switch(
    env: Option<&str>,
    host_ram: Option<u64>,
    chip: Option<&str>,
) -> zkminer_prover_protocol::Sp1MetalSwitch {
    zkminer_prover_protocol::Sp1MetalSwitch::resolve(env, None, host_ram, chip)
}

/// Why SP1 on Metal is off on this host, if it is ([`switch`], in [`describe`]'s words).
#[cfg(test)]
pub(crate) fn switch_refusal(
    env: Option<&str>,
    host_ram: Option<u64>,
    chip: Option<&str>,
) -> Option<String> {
    let switch = switch(env, host_ram, chip);
    (!switch.enabled).then(|| describe(&switch, host_ram, chip))
}

/// The worker's own words for its [`switch`] (item KS1C), for its declined handshake and the
/// `--sp1-metal-memory` `switch:` line. `Sp1MetalSwitch::describe` is the miner's: it tells the
/// operator to set `prover.sp1_metal`, which a worker started by hand does not read.
/// - Off or on by default (no `ZKMINER_SP1_METAL`, as when started by hand): the chip and RAM rule,
///   this Mac's chip and RAM, `ZKMINER_SP1_METAL` for this worker, and what the miner reads for the
///   workers it starts.
/// - `ZKMINER_SP1_METAL=0` / `=1`: forced off / on by it. The miner hands every SP1 worker it starts
///   its own resolved value there (from its environment, `prover.sp1_metal` or the default), so the
///   line says so and adds what the default on this Mac would be, with the rule, chip and RAM.
/// - A typo: off, as the miner says it.
pub(crate) fn describe(
    switch: &zkminer_prover_protocol::Sp1MetalSwitch,
    host_ram: Option<u64>,
    chip: Option<&str>,
) -> String {
    use zkminer_prover_protocol::{Sp1MetalSource, SP1_METAL_ENV};
    let state = if switch.enabled { "on" } else { "off" };
    let rule = zkminer_prover_protocol::sp1_metal_default_rule(host_ram, chip);
    let default_state = if zkminer_prover_protocol::sp1_metal_default_enabled(host_ram, chip) {
        "on"
    } else {
        "off"
    };
    match &switch.source {
        Sp1MetalSource::Default { .. } => {
            let (value, config) = if switch.enabled {
                ("0", "false")
            } else {
                ("1", "true")
            };
            let other = if switch.enabled { "off" } else { "on" };
            format!(
                "SP1 on Metal is {state} by default: {rule}; set {SP1_METAL_ENV}={value} in this \
                 worker's environment to turn it {other} (for the workers the miner starts: \
                 {SP1_METAL_ENV}={value} for zkminer, or [prover] sp1_metal = {config} in \
                 ~/.zkminer/config.toml)"
            )
        }
        Sp1MetalSource::Env => format!(
            "SP1 on Metal is {state}: {SP1_METAL_ENV}={} in this worker's environment turns it \
             {state} (set by hand, or by the miner, which passes on its own setting or default to \
             the workers it starts); without it, it would be {default_state} by default here: \
             {rule}",
            switch.env_value()
        ),
        Sp1MetalSource::InvalidEnv | Sp1MetalSource::Config => switch.describe(),
    }
}

/// What forcing SP1 on Metal on does not change, said wherever a run is or could be forced on
/// (item KS1D-WRK).
pub(crate) const FORCED_ON_MEMORY_RULES: &str =
    "the worker's memory rules still apply when it is forced on: it may still choose the smaller \
     2^27 setting, or refuse to start the server, for this Mac's memory";

/// Whether `--benchmark` run by hand proves, under the same [`switch`] as the miner's workers for
/// this Mac (item KS1D-WRK): `Ok` with the line it prints first, or `Err` with why it declines.
/// - On by default (an M5 Max, not an Ultra, with at least 36 GiB, and no `ZKMINER_SP1_METAL`):
///   runs, and says so with the rule and how to turn it off.
/// - Off by default (any other Mac), or `ZKMINER_SP1_METAL=0` (or a typo): declines with the rule,
///   this Mac's chip and RAM ([`describe`]), and that `ZKMINER_SP1_METAL=1` runs it here, with
///   [`FORCED_ON_MEMORY_RULES`].
/// - `ZKMINER_SP1_METAL=1`: runs on any Mac, saying what the default here would be and, where that
///   is off, [`FORCED_ON_MEMORY_RULES`].
pub(crate) fn benchmark_switch(
    switch: &zkminer_prover_protocol::Sp1MetalSwitch,
    host_ram: Option<u64>,
    chip: Option<&str>,
) -> Result<String, String> {
    use zkminer_prover_protocol::{Sp1MetalSource, SP1_METAL_ENV};
    let text = describe(switch, host_ram, chip);
    if !switch.enabled {
        return Err(format!(
            "{text}. This benchmark follows the same switch; {SP1_METAL_ENV}=1 \
             zkminer-prove-sp1 --benchmark runs it on this Mac anyway ({FORCED_ON_MEMORY_RULES})"
        ));
    }
    let by_default_here = zkminer_prover_protocol::sp1_metal_default_enabled(host_ram, chip);
    Ok(match switch.source {
        Sp1MetalSource::Env if !by_default_here => {
            format!("{text}. Benchmarking on this Mac anyway; {FORCED_ON_MEMORY_RULES}")
        }
        _ => text,
    })
}

/// [`benchmark_switch`] for this process ([`switch_here`]).
pub(crate) fn benchmark_switch_here() -> Result<String, String> {
    benchmark_switch(
        &switch_here(),
        crate::metal_tier::host_ram(),
        host_chip().as_deref(),
    )
}

/// The chip SP1 on Metal's default is decided on (item KS1B): `machdep.cpu.brand_string`, as the
/// miner's discovery reads it, through `zkminer_prover_protocol::sp1_metal_chip_name` (the test
/// override `ZKMINER_SP1_METAL_CHIP_NAME` can only turn the default off).
pub(crate) fn host_chip() -> Option<String> {
    let sim = std::env::var(zkminer_prover_protocol::SP1_METAL_CHIP_ENV).ok();
    zkminer_prover_protocol::sp1_metal_chip_name(
        sysctl_string("machdep.cpu.brand_string").as_deref(),
        sim.as_deref(),
    )
}

/// [`switch`] for this process's environment (a value that is not UTF-8 is off), this Mac's RAM
/// (`metal_tier::host_ram`: `hw.memsize`, lowered by `ZKMINER_SP1_METAL_HOST_RAM_BYTES`) and its
/// chip ([`host_chip`]).
pub(crate) fn switch_here() -> zkminer_prover_protocol::Sp1MetalSwitch {
    let env = std::env::var_os(zkminer_prover_protocol::SP1_METAL_ENV)
        .map(|v| v.into_string().unwrap_or_else(|_| "\u{FFFD}".to_string()));
    switch(
        env.as_deref(),
        crate::metal_tier::host_ram(),
        host_chip().as_deref(),
    )
}

/// [`switch_refusal`] for this process ([`switch_here`]).
pub(crate) fn switch_refusal_here() -> Option<String> {
    let switch = switch_here();
    (!switch.enabled).then(|| describe_here(&switch))
}

/// [`describe`] for this process: this Mac's RAM and chip, read as [`switch_here`] reads them.
pub(crate) fn describe_here(switch: &zkminer_prover_protocol::Sp1MetalSwitch) -> String {
    describe(
        switch,
        crate::metal_tier::host_ram(),
        host_chip().as_deref(),
    )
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

/// How [`missing_capabilities`] names a server that does not read `SP1_METAL_TIER_SETTINGS` with
/// both settings (SP1 Metal port Z0's `tier-settings=2^27,2^28,auto`). The worker chooses the
/// server's settings at start (ZS3); an older server would ignore the choice and take its own tier.
pub(crate) const TIER_SETTINGS_WANTED: &str = "tier-settings=2^27,2^28";

/// The [`SERVER_CAPABILITIES`] that `--capabilities` output `stdout` lacks, then
/// [`TIER_SETTINGS_WANTED`] when it lacks that (empty: none lacks).
pub(crate) fn missing_capabilities(stdout: &str) -> Vec<&'static str> {
    let mut missing: Vec<&'static str> = SERVER_CAPABILITIES
        .iter()
        .copied()
        .filter(|want| !stdout.lines().any(|line| line.trim() == *want))
        .collect();
    if !crate::sp1_metal_sizing::server_takes_tier_settings(stdout) {
        missing.push(TIER_SETTINGS_WANTED);
    }
    missing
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

    /// The kill switch (SP1 Metal port KS1): by default on for an M5 Max (not an Ultra) with at
    /// least 36 GiB of RAM and off otherwise (items KS1A and KS1B); off for a typo; the environment
    /// wins both ways. The reason names the rule and the variable to set.
    #[test]
    fn the_kill_switch_follows_the_chip_and_ram_unless_set() {
        const GIB: u64 = 1 << 30;
        let m5_max = Some("Apple M5 Max");
        for gib in [16, 18, 24, 32] {
            let ram = Some(gib * GIB);
            let off = switch_refusal(None, ram, m5_max).expect("off by default below 36 GiB");
            assert!(off.contains("ZKMINER_SP1_METAL=1"), "{off}");
            assert!(off.contains("(below 36 GiB)"), "{off}");
            assert!(switch_refusal(Some(""), ram, m5_max).is_some());
            assert_eq!(
                switch_refusal(Some("1"), ram, m5_max),
                None,
                "{gib} GiB forced on"
            );
        }
        for gib in [36, 48, 64, 96, 128] {
            let ram = Some(gib * GIB);
            assert_eq!(
                switch_refusal(None, ram, m5_max),
                None,
                "{gib} GiB on by default"
            );
            assert_eq!(switch_refusal(Some(""), ram, m5_max), None);
            let why = switch(None, ram, m5_max).describe();
            assert!(why.contains("ZKMINER_SP1_METAL=0"), "{why}");
            assert!(
                why.contains("only on an Apple M5 Max (not an Ultra)"),
                "{why}"
            );
            assert!(switch_refusal(Some("0"), ram, m5_max).is_some_and(|m| m.contains("is off")));
            // Every other chip: off by default, the chip named; `1` turns it on.
            for chip in [
                "Apple M5 Max Ultra",
                "Apple M5 Ultra",
                "Apple M5",
                "Apple M5 Pro",
                "Apple M4 Max",
                "Apple M3 Ultra",
                "Apple M2 Max",
                "Apple M1 Max",
            ] {
                let off = switch_refusal(None, ram, Some(chip)).expect("off on other chips");
                assert!(
                    off.contains(&format!("this Mac's chip is {chip} (")),
                    "{off}"
                );
                assert!(off.contains("ZKMINER_SP1_METAL=1"), "{off}");
                assert_eq!(switch_refusal(Some("1"), ram, Some(chip)), None, "{chip}");
            }
            // An unknown chip: off.
            assert!(switch_refusal(None, ram, None).is_some_and(|m| m.contains("not known")));
        }
        for ram in [Some(24 * GIB), Some(36 * GIB), None] {
            assert!(switch_refusal(Some("enable"), ram, m5_max)
                .is_some_and(|m| m.contains("neither on (1, true) nor off")));
            assert_eq!(switch_refusal(Some("1"), ram, m5_max), None);
            assert_eq!(switch_refusal(Some("true"), ram, m5_max), None);
        }
        // No RAM figure: off.
        assert!(switch_refusal(None, None, m5_max).is_some());
        // This Mac's chip is read the way the miner reads it.
        assert!(host_chip().is_some_and(|c| c.starts_with("Apple")));
    }

    /// The worker's own words for the switch (item KS1C). Off or on by default (a worker started by
    /// hand): the chip and RAM rule, this Mac's chip and RAM, and the override for this worker and
    /// for the miner. Forced by `ZKMINER_SP1_METAL`: says so, that the miner may have set it, and
    /// what the default here would be. A typo: the miner's words.
    #[test]
    fn the_worker_names_the_chip_and_ram_rule_and_how_to_override() {
        const GIB: u64 = 1 << 30;
        let rule =
            "it is on by default only on an Apple M5 Max (not an Ultra) with at least 36 GiB \
                    of memory";
        let text = |env: Option<&str>, gib: Option<u64>, chip: Option<&str>| {
            let ram = gib.map(|g| g * GIB);
            describe(&switch(env, ram, chip), ram, chip)
        };
        let turn_on = "set ZKMINER_SP1_METAL=1 in this worker's environment to turn it on (for \
                       the workers the miner starts: ZKMINER_SP1_METAL=1 for zkminer, or [prover] \
                       sp1_metal = true in ~/.zkminer/config.toml)";
        assert_eq!(
            text(None, Some(36), Some("Apple M5 Pro")),
            format!(
                "SP1 on Metal is off by default: {rule}; this Mac's chip is Apple M5 Pro (not an \
                 Apple M5 Max), and this Mac has 36 GiB (at least 36 GiB); {turn_on}"
            )
        );
        assert_eq!(
            text(None, Some(32), Some("Apple M5 Max")),
            format!(
                "SP1 on Metal is off by default: {rule}; this Mac's chip is Apple M5 Max, and this \
                 Mac has 32 GiB (below 36 GiB); {turn_on}"
            )
        );
        assert_eq!(
            text(None, Some(128), Some("Apple M5 Max Ultra")),
            format!(
                "SP1 on Metal is off by default: {rule}; this Mac's chip is Apple M5 Max Ultra (an \
                 Ultra chip is not covered), and this Mac has 128 GiB (at least 36 GiB); {turn_on}"
            )
        );
        assert_eq!(
            text(None, None, None),
            format!(
                "SP1 on Metal is off by default: {rule}; this host's chip is not known, and this \
                 host's memory is not known; {turn_on}"
            )
        );
        assert_eq!(
            text(None, Some(36), Some("Apple M5 Max")),
            format!(
                "SP1 on Metal is on by default: {rule}; this Mac's chip is Apple M5 Max, and this \
                 Mac has 36 GiB (at least 36 GiB); set ZKMINER_SP1_METAL=0 in this worker's \
                 environment to turn it off (for the workers the miner starts: \
                 ZKMINER_SP1_METAL=0 for zkminer, or [prover] sp1_metal = false in \
                 ~/.zkminer/config.toml)"
            )
        );
        // Forced off on an M5 Pro (as the miner passes on its own default there): forced, and the
        // default's rule with the chip.
        let passed = "(set by hand, or by the miner, which passes on its own setting or default \
                      to the workers it starts)";
        assert_eq!(
            text(Some("0"), Some(36), Some("Apple M5 Pro")),
            format!(
                "SP1 on Metal is off: ZKMINER_SP1_METAL=0 in this worker's environment turns it \
                 off {passed}; without it, it would be off by default here: {rule}; this Mac's \
                 chip is Apple M5 Pro (not an Apple M5 Max), and this Mac has 36 GiB (at least \
                 36 GiB)"
            )
        );
        // Forced off on an M5 Max at 36 GiB, which would be on.
        assert_eq!(
            text(Some("false"), Some(36), Some("Apple M5 Max")),
            format!(
                "SP1 on Metal is off: ZKMINER_SP1_METAL=0 in this worker's environment turns it \
                 off {passed}; without it, it would be on by default here: {rule}; this Mac's \
                 chip is Apple M5 Max, and this Mac has 36 GiB (at least 36 GiB)"
            )
        );
        // Forced on at 24 GiB (the worker's memory rules still apply; this is the switch only).
        assert_eq!(
            text(Some("1"), Some(24), Some("Apple M5 Max")),
            format!(
                "SP1 on Metal is on: ZKMINER_SP1_METAL=1 in this worker's environment turns it \
                 on {passed}; without it, it would be off by default here: {rule}; this Mac's \
                 chip is Apple M5 Max, and this Mac has 24 GiB (below 36 GiB)"
            )
        );
        assert_eq!(
            text(Some("enable"), Some(36), Some("Apple M5 Max")),
            "SP1 on Metal is off: ZKMINER_SP1_METAL is set to a value that is neither on (1, \
             true) nor off (0, false)"
        );
        // The refusal is this text, only while off.
        assert_eq!(
            switch_refusal(None, Some(36 * GIB), Some("Apple M5 Pro")),
            Some(text(None, Some(36), Some("Apple M5 Pro")))
        );
        assert_eq!(
            switch_refusal(Some("1"), Some(36 * GIB), Some("Apple M5 Pro")),
            None
        );
        // The miner's hint "prover.sp1_metal = …" is not given: the worker does not read the config.
        for env in [None, Some("0"), Some("1")] {
            let t = text(env, Some(36), Some("Apple M5 Pro"));
            assert!(!t.contains("prover.sp1_metal ="), "{t}");
        }
    }

    /// `--benchmark` by hand (item KS1D-WRK) follows the miner's switch for the Mac it runs on: on by
    /// default only on an M5 Max (not an Ultra) with at least 36 GiB, declined elsewhere with the
    /// rule, chip and RAM and how to force it; `ZKMINER_SP1_METAL=1` runs it on any Mac and says
    /// the memory rules still apply where the default is off; `=0` (and a typo) declines.
    #[test]
    fn a_benchmark_by_hand_follows_the_switch_for_this_mac() {
        const GIB: u64 = 1 << 30;
        let bench = |env: Option<&str>, gib: u64, chip: &str| {
            let ram = Some(gib * GIB);
            benchmark_switch(&switch(env, ram, Some(chip)), ram, Some(chip))
        };
        let text = |env: Option<&str>, gib: u64, chip: &str| {
            let ram = Some(gib * GIB);
            describe(&switch(env, ram, Some(chip)), ram, Some(chip))
        };
        let anyway = format!(
            ". This benchmark follows the same switch; ZKMINER_SP1_METAL=1 zkminer-prove-sp1 \
             --benchmark runs it on this Mac anyway ({FORCED_ON_MEMORY_RULES})"
        );
        // On by default: runs, with the rule and how to turn it off.
        for gib in [36, 48, 128] {
            assert_eq!(
                bench(None, gib, "Apple M5 Max"),
                Ok(text(None, gib, "Apple M5 Max")),
                "{gib} GiB"
            );
        }
        let on = bench(None, 36, "Apple M5 Max").unwrap();
        assert!(on.starts_with("SP1 on Metal is on by default: "), "{on}");
        assert!(on.contains("ZKMINER_SP1_METAL=0"), "{on}");
        // Off by default: declined, with the rule, this Mac's chip and RAM, and the override.
        for (gib, chip, why) in [
            (32, "Apple M5 Max", "this Mac has 32 GiB (below 36 GiB)"),
            (24, "Apple M5 Max", "this Mac has 24 GiB (below 36 GiB)"),
            (36, "Apple M5 Pro", "Apple M5 Pro (not an Apple M5 Max)"),
            (48, "Apple M4 Max", "Apple M4 Max (not an Apple M5 Max)"),
            (
                128,
                "Apple M5 Max Ultra",
                "Apple M5 Max Ultra (an Ultra chip is not covered)",
            ),
        ] {
            let off = bench(None, gib, chip).unwrap_err();
            assert_eq!(
                off,
                format!("{}{anyway}", text(None, gib, chip)),
                "{chip} {gib}"
            );
            assert!(off.starts_with("SP1 on Metal is off by default: it is on by default only on an Apple M5 Max (not an Ultra) with at least 36 GiB"), "{off}");
            assert!(off.contains(why), "{off}");
            assert!(
                off.contains("may still choose the smaller 2^27 setting"),
                "{off}"
            );
        }
        // Forced on where the default is off: runs, and says the memory rules still apply.
        for (gib, chip) in [(24, "Apple M5 Max"), (36, "Apple M5 Pro"), (16, "Apple M2")] {
            let forced = bench(Some("1"), gib, chip).unwrap();
            assert_eq!(
                forced,
                format!(
                    "{}. Benchmarking on this Mac anyway; {FORCED_ON_MEMORY_RULES}",
                    text(Some("1"), gib, chip)
                )
            );
            assert!(forced.contains("would be off by default here"), "{forced}");
        }
        // Forced on where it is on anyway: the switch's own text, no warning.
        assert_eq!(
            bench(Some("true"), 36, "Apple M5 Max"),
            Ok(text(Some("true"), 36, "Apple M5 Max"))
        );
        // Forced off, on the Mac where it would be on, and a typo: declined.
        let off = bench(Some("0"), 36, "Apple M5 Max").unwrap_err();
        assert!(
            off.starts_with("SP1 on Metal is off: ZKMINER_SP1_METAL=0"),
            "{off}"
        );
        assert!(off.contains("it would be on by default here"), "{off}");
        assert!(off.ends_with(&anyway), "{off}");
        let typo = bench(Some("maybe"), 36, "Apple M5 Max").unwrap_err();
        assert!(
            typo.contains("neither on (1, true) nor off (0, false)"),
            "{typo}"
        );
        // An unknown host: off by default, declined.
        assert!(benchmark_switch(&switch(None, None, None), None, None).is_err());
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
        // What the Z0 server prints.
        assert!(missing_capabilities(
            "backend=metal\nexecutor=portable\ntier-settings=2^27,2^28,auto\ncommit=bf7fa259a\n"
        )
        .is_empty());
        assert!(missing_capabilities(
            "  backend=metal \n executor=portable\n tier-settings=2^28,2^27 \n"
        )
        .is_empty());
        // The V0 / W3b-gate server, before Z0: it would ignore the worker's choice (ZS3).
        assert_eq!(
            missing_capabilities("backend=metal\nexecutor=portable\ncommit=c268e0b45\n"),
            vec![TIER_SETTINGS_WANTED]
        );
        // A CUDA build's list.
        assert_eq!(
            missing_capabilities("fd-shared-memory\ncommit=abc\n"),
            vec!["backend=metal", "executor=portable", TIER_SETTINGS_WANTED]
        );
        // Only whole lines count.
        assert_eq!(
            missing_capabilities(
                "backend=metal-old\nexecutor=portable\ntier-settings=2^27,2^28,auto\n"
            ),
            vec!["backend=metal"]
        );
        assert_eq!(
            missing_capabilities("backend=metal\ntier-settings=2^27,2^28,auto\n"),
            vec!["executor=portable"]
        );
        // Both settings must be listed.
        assert_eq!(
            missing_capabilities("backend=metal\nexecutor=portable\ntier-settings=2^27,auto\n"),
            vec![TIER_SETTINGS_WANTED]
        );
        assert_eq!(missing_capabilities("").len(), 3);
    }
}
