//! SP1 on Metal sizing (SP1 Metal port, item ZS3; sp1-gpu `docs/metal-port/PLAN.md` W4, findings
//! Z10 and Z15, owner decision D2 and the tier-selection decision of 2026-11-24).
//!
//! On a Mac the GPU's memory is the owner's RAM, so the SP1 server's settings are chosen from the
//! memory that is **available** when the server starts, not from installed RAM: other processes,
//! the RISC Zero worker and memory pressure all take from the same pool. The SP1 fork's Metal server
//! has two settings it can be told to use at start (item Z0, `SP1_METAL_TIER_SETTINGS`):
//!
//! - `2^28`: the 32-48 GB tier's row (2^28 element threshold, a 4 GiB allocator-cache cap, no
//!   persistent shrink/wrap keys), the faster one: `stark_secs` 18.30-18.58 s on zkop-mix(3202) at
//!   this M5 Max's 28.08 GiB budget;
//! - `2^27`: the 24 GB tier's full settings, 22.50-22.65 s at the same budget, with a smaller peak.
//!
//! [`choose`] picks the larger one whose measured peak plus [`RESERVE_BYTES`] fits in what is usable
//! now, else the smaller one, else refuses: a pure function of a [`HostMemory`] reading, so the
//! worker's start-time choice (ZS3) and its runtime adaptation between proofs (ZS3d, which adds a
//! hysteresis margin) use the same rule. Macs below 24 GB are always refused (D2).
//!
//! **Shared.** The SP1 worker (`zkminer-prove-sp1`), which starts the server, compiles this file into
//! itself with `#[path]` (it does not depend on this crate), so it uses `std` only, and every item
//! is used by that worker (it has no dead-code allowance).
//!
//! The figures are the SP1 fork's measurements on the 36 GB M5 Max (sp1-gpu
//! `docs/metal-port/notes/Z0.md`, "Numbers for zk-miner's selection"; the 24 GB tier's from V8 and
//! the W3b gate, PLAN "Errata after Wave 3b" E-W3b-4). Other Macs are owner hardware (ZS12).

/// One GiB.
pub const GIB: u64 = 1 << 30;

/// The server's selector (SP1 fork item Z0): `2^27`, `2^28` or `auto` (the budget's own tier).
/// Read once at the server's Setup, so a server's setting is fixed for its life.
pub const TIER_SETTINGS_ENV: &str = "SP1_METAL_TIER_SETTINGS";

/// The `--capabilities` line by which a server says it reads [`TIER_SETTINGS_ENV`]
/// (`tier-settings=2^27,2^28,auto`). An older server ignores the variable.
pub const TIER_SETTINGS_CAPABILITY: &str = "tier-settings";

/// What the host keeps free beside the server group's peak (the same 3 GiB as the dispatcher's
/// `memory::DEFAULT_HOST_RESERVE_BYTES` and the macOS footprint ceiling's reserve).
pub const RESERVE_BYTES: u64 = 3 * GIB;

/// Macs with less installed RAM than this are refused (owner decision D2: 24 GB minimum, a clean
/// refusal on 16 GB). 23 GiB, not 24, so that a 24 GB Mac (24 GiB `hw.memsize`) is never refused
/// over rounding; the next size down that Apple sells is 18 GB.
pub const MIN_HOST_RAM_BYTES: u64 = 23 * GIB;

/// The least working-set budget the server runs with at all (the fork's `METAL_MIN_BUDGET`, the
/// 24 GB tier's floor). A 16 GB Mac has about 10.7 GiB and is refused by the server too.
pub const MIN_WORKING_SET_BYTES: u64 = 14 * GIB;

/// The least working-set budget the `2^28` settings are used from: where the server's own `auto`
/// takes that row (the fork's `METAL_MID_TIER_MIN_BUDGET`). Below it 2^28 is not measured.
pub const WORKING_SET_2P28_MIN_BYTES: u64 = 24 * GIB;

/// The working-set budget at and below which the `2^27` settings' 24 GB-tier figure applies
/// ([`Setting::peak_bytes`]): V8 and the W3b gate measured them at a 16 GiB budget.
pub const WORKING_SET_24GB_TIER_MAX_BYTES: u64 = 16 * GIB;

/// Simulation and test override of the memory available now (bytes, `4G` style accepted): unset,
/// the worker reads Mach's free + inactive pages. For trying the choice on one Mac.
pub const AVAILABLE_ENV: &str = "ZKMINER_SP1_METAL_AVAILABLE_BYTES";

/// Simulation and test override of the installed RAM: unset, `hw.memsize`.
pub const HOST_RAM_ENV: &str = "ZKMINER_SP1_METAL_HOST_RAM_BYTES";

/// The server's working-set budget variable (the fork's `MAX_WORKING_SET_ENV`) and its alias, read
/// only when that one is unset or malformed (`RISC0_METAL_MAX_WORKING_SET_BYTES`, which `gpu-run`
/// exports). Either is capped at the device's `recommendedMaxWorkingSetSize`.
pub const MAX_WORKING_SET_ENVS: [&str; 2] = [
    "SP1_METAL_MAX_WORKING_SET_BYTES",
    "RISC0_METAL_MAX_WORKING_SET_BYTES",
];

/// One of the server's two settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Setting {
    /// The 24 GB tier's full settings (2^27 element threshold).
    Pow27,
    /// The 32-48 GB tier's settings (2^28 element threshold, item Z0's row).
    Pow28,
}

impl Setting {
    /// Largest first: the order [`choose`] tries them in.
    pub const LARGEST_FIRST: [Setting; 2] = [Setting::Pow28, Setting::Pow27];

    /// The value of [`TIER_SETTINGS_ENV`] that forces this setting.
    pub fn selector(self) -> &'static str {
        match self {
            Setting::Pow27 => "2^27",
            Setting::Pow28 => "2^28",
        }
    }

    /// The least working-set budget this setting is used from.
    pub fn min_working_set(self) -> u64 {
        match self {
            Setting::Pow27 => MIN_WORKING_SET_BYTES,
            Setting::Pow28 => WORKING_SET_2P28_MIN_BYTES,
        }
    }

    /// The admission figure: the server group's peak `phys_footprint` (the server with its GPU
    /// allocations, plus its Groth16 CPU helper) over compressed proofs and a Groth16, at a
    /// working-set budget of `working_set`, rounded up to a quarter GiB. The larger of the server's
    /// own lifetime maximum and the 1 s sampled group peak (Z0 note):
    ///
    /// | Setting | Budget | Measured | Figure |
    /// |---|---|---|---|
    /// | `2^28` | 28.08 GiB | server max 20.55, group 20.60 GiB (Z0, 6 processes) | 20.75 GiB |
    /// | `2^27` | 28.08 GiB | server max 16.10, group 19.04 GiB (Z0) | 19.25 GiB |
    /// | `2^27` | 16 GiB | server max 15.23, Groth16 group 18.2 GiB (V8, W3b gate) | 18.25 GiB |
    ///
    /// Between 16 and 28.08 GiB the 2^27 figure is the 28.08 GiB one (the larger). Above 28.08 GiB
    /// nothing is measured: the same figures are assumed (ZS12 on owner hardware). The 2^28 row caps
    /// the allocator's cache at 4 GiB whatever the budget; the 2^27 row's cache is half the budget,
    /// which did not raise its peak between 16 and 28.08 GiB by more than 0.9 GiB.
    pub fn peak_bytes(self, working_set: u64) -> u64 {
        const Q: u64 = GIB / 4;
        match self {
            Setting::Pow28 => 83 * Q,
            Setting::Pow27 if working_set <= WORKING_SET_24GB_TIER_MAX_BYTES => 73 * Q,
            Setting::Pow27 => 77 * Q,
        }
    }

    /// [`TIER_SETTINGS_ENV`] as the operator set it: `Ok(Some(_))` for `2^27` / `2^28` (forced),
    /// `Ok(None)` for unset, empty or `auto` (zk-miner chooses), `Err` for anything else (the server
    /// would refuse it at Setup). Case and surrounding blanks are ignored, as the server does.
    pub fn from_operator(value: Option<&str>) -> Result<Option<Setting>, String> {
        let Some(value) = value else { return Ok(None) };
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(None),
            "2^27" => Ok(Some(Setting::Pow27)),
            "2^28" => Ok(Some(Setting::Pow28)),
            _ => Err(format!(
                "{TIER_SETTINGS_ENV}={value:?} is not one of 2^27, 2^28 or auto, which the SP1 \
                 Metal server would refuse at Setup"
            )),
        }
    }
}

/// What [`choose`] reads, in bytes. The worker fills it from the Mac (`metal_tier` in
/// `zkminer-prove-sp1`); tests and ZS3d fill it by hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostMemory {
    /// Installed RAM (`hw.memsize`).
    pub host_ram: u64,
    /// Available now: Mach's free + inactive pages (`host_statistics64(HOST_VM_INFO64)`, as the SP1
    /// fork's V2 reads it), the memory macOS can hand out without compressing or swapping.
    pub available: u64,
    /// The server's working-set budget: `recommendedMaxWorkingSetSize`, or
    /// [`MAX_WORKING_SET_ENVS`] when set (capped at it).
    pub working_set: u64,
    /// The `phys_footprint` of the RISC Zero worker groups now. Subtracted from `available` as the
    /// owner's rule says: on a Mac the inactive queue also holds idle anonymous pages, which such a
    /// worker reclaims at its next proof, so this errs on the safe side.
    pub risc0_held: u64,
    /// What a restart of this worker's own server would free (its group's footprint less the
    /// worker's): 0 at the first start; ZS3d's reading while a server runs.
    pub own_server_held: u64,
    /// The worker's footprint ceiling (`ZKMINER_WORKER_MAX_FOOTPRINT_BYTES`), if any: a setting
    /// whose peak is above it would be ended by the worker's own guard.
    pub ceiling: Option<u64>,
}

impl HostMemory {
    /// What the server may use: available, plus what its own restart frees, less what the RISC
    /// Zero workers hold.
    pub fn usable(&self) -> u64 {
        self.available
            .saturating_add(self.own_server_held)
            .saturating_sub(self.risc0_held)
    }
}

/// Why no setting is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Below 24 GB of RAM (D2). Permanent.
    HostTooSmall { host_ram: u64 },
    /// The working-set budget is below the server's floor. Permanent for this budget.
    WorkingSetTooSmall { working_set: u64 },
    /// Every setting's peak is above the worker's footprint ceiling. Permanent for this ceiling.
    CeilingTooLow { ceiling: u64, need: u64 },
    /// Not enough memory available now for the smaller setting: transient (pause, then retry).
    NotEnoughAvailable { usable: u64, need: u64 },
}

impl Refusal {
    /// Whether this holds for as long as the Mac and its configuration do (the worker then
    /// declines SP1), as opposed to a shortage that passes.
    pub fn permanent(&self) -> bool {
        !matches!(self, Refusal::NotEnoughAvailable { .. })
    }

    /// The message the worker refuses with.
    pub fn message(&self) -> String {
        let gib = |b: u64| b as f64 / GIB as f64;
        match *self {
            Refusal::HostTooSmall { host_ram } => format!(
                "this Mac has {:.1} GiB of memory: SP1 on Metal needs a Mac with at least 24 GB \
                 (a 16 or 18 GB Mac cannot hold the SP1 server beside macOS; owner decision D2)",
                gib(host_ram)
            ),
            Refusal::WorkingSetTooSmall { working_set } => format!(
                "the GPU working-set budget is {:.2} GiB, below the {:.0} GiB the SP1 Metal server \
                 needs for its smallest settings (recommendedMaxWorkingSetSize, or \
                 SP1_METAL_MAX_WORKING_SET_BYTES when set)",
                gib(working_set),
                gib(MIN_WORKING_SET_BYTES)
            ),
            Refusal::CeilingTooLow { ceiling, need } => format!(
                "the worker's footprint ceiling ({:.2} GiB, ZKMINER_WORKER_MAX_FOOTPRINT_BYTES) is \
                 below the SP1 server group's measured peak at its smallest settings ({:.2} GiB): \
                 every proof would be ended by it",
                gib(ceiling),
                gib(need)
            ),
            Refusal::NotEnoughAvailable { usable, need } => format!(
                "not enough memory available for the SP1 Metal server now: {:.2} GiB usable \
                 (free + inactive, less what RISC Zero workers hold), {:.2} GiB needed for the \
                 2^27 settings (peak plus the {:.0} GiB reserve); retry when memory is free",
                gib(usable),
                gib(need),
                gib(RESERVE_BYTES)
            ),
        }
    }
}

/// What `setting` needs usable to start, with `margin` on top: its peak plus [`RESERVE_BYTES`].
pub fn need_bytes(setting: Setting, working_set: u64, margin: u64) -> u64 {
    setting
        .peak_bytes(working_set)
        .saturating_add(RESERVE_BYTES)
        .saturating_add(margin)
}

/// The setting the server starts with: `2^28` if the working-set budget allows it and its peak plus
/// [`RESERVE_BYTES`] plus `margin` fits in [`HostMemory::usable`], else `2^27` likewise, else a
/// [`Refusal`]. Below 24 GB of RAM always a refusal (D2). A setting whose peak is above the
/// worker's footprint ceiling is never chosen.
///
/// `margin` is 0 for a start (ZS3). ZS3d passes its hysteresis margin when it considers an upshift,
/// so that a reading just above a setting's line does not flip the server back and forth.
pub fn choose(m: &HostMemory, margin: u64) -> Result<Setting, Refusal> {
    if m.host_ram < MIN_HOST_RAM_BYTES {
        return Err(Refusal::HostTooSmall {
            host_ram: m.host_ram,
        });
    }
    if m.working_set < MIN_WORKING_SET_BYTES {
        return Err(Refusal::WorkingSetTooSmall {
            working_set: m.working_set,
        });
    }
    let budget_allows = |s: &Setting| m.working_set >= s.min_working_set();
    let under_ceiling = |s: &Setting| m.ceiling.is_none_or(|c| s.peak_bytes(m.working_set) <= c);
    let Some(smallest) = Setting::LARGEST_FIRST
        .into_iter()
        .filter(budget_allows)
        .rfind(under_ceiling)
    else {
        return Err(Refusal::CeilingTooLow {
            ceiling: m.ceiling.unwrap_or(0),
            need: Setting::Pow27.peak_bytes(m.working_set),
        });
    };
    let usable = m.usable();
    Setting::LARGEST_FIRST
        .into_iter()
        .filter(budget_allows)
        .filter(under_ceiling)
        .find(|&s| usable >= need_bytes(s, m.working_set, margin))
        .ok_or(Refusal::NotEnoughAvailable {
            usable,
            need: need_bytes(smallest, m.working_set, margin),
        })
}

/// A byte count with an optional binary suffix (`K`, `M`, `G`, `T`, optionally followed by `iB` or
/// `B`), as the SP1 fork's `parse_bytes` reads [`MAX_WORKING_SET_ENVS`]. `None` if malformed or 0.
pub fn parse_bytes(text: &str) -> Option<u64> {
    let t = text.trim();
    let t = t
        .strip_suffix("iB")
        .or_else(|| t.strip_suffix("ib"))
        .or_else(|| t.strip_suffix('B'))
        .or_else(|| t.strip_suffix('b'))
        .unwrap_or(t);
    let (digits, shift) = match t.chars().last()? {
        'k' | 'K' => (&t[..t.len() - 1], 10),
        'm' | 'M' => (&t[..t.len() - 1], 20),
        'g' | 'G' => (&t[..t.len() - 1], 30),
        't' | 'T' => (&t[..t.len() - 1], 40),
        _ => (t, 0),
    };
    let n: u64 = digits.trim().parse().ok()?;
    n.checked_mul(1u64 << shift).filter(|&b| b > 0)
}

/// The server's working-set budget for a device limit of `recommended` and the values of
/// [`MAX_WORKING_SET_ENVS`] (`primary`, `alias`): the first that parses, capped at `recommended`;
/// else `recommended`. The fork's `budget.rs` rule.
pub fn working_set_budget(recommended: u64, primary: Option<&str>, alias: Option<&str>) -> u64 {
    primary
        .and_then(parse_bytes)
        .or_else(|| alias.and_then(parse_bytes))
        .map_or(recommended, |b| b.min(recommended))
}

/// Whether a server's `--capabilities` output says it reads [`TIER_SETTINGS_ENV`] with both
/// settings: a whole line `tier-settings=<list>` whose comma list holds `2^27` and `2^28`.
pub fn server_takes_tier_settings(capabilities: &str) -> bool {
    capabilities.lines().any(|line| {
        line.trim()
            .strip_prefix(TIER_SETTINGS_CAPABILITY)
            .and_then(|rest| rest.strip_prefix('='))
            .is_some_and(|list| {
                let values: Vec<&str> = list.split(',').map(str::trim).collect();
                Setting::LARGEST_FIRST
                    .iter()
                    .all(|s| values.contains(&s.selector()))
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// This M5 Max: 36 GiB of RAM, `recommendedMaxWorkingSetSize` 30,150,672,384 B (28.08 GiB).
    const THIS_MAC_WS: u64 = 30_150_672_384;

    fn mac(host_ram: u64, available: u64, working_set: u64) -> HostMemory {
        HostMemory {
            host_ram,
            available,
            working_set,
            risc0_held: 0,
            own_server_held: 0,
            ceiling: Some(host_ram.saturating_sub(RESERVE_BYTES)),
        }
    }

    fn gib(n: f64) -> u64 {
        (n * GIB as f64) as u64
    }

    #[test]
    fn the_figures_are_z0s_rounded_up() {
        let q = GIB / 4;
        assert_eq!(Setting::Pow28.peak_bytes(THIS_MAC_WS), 83 * q); // 20.75
        assert_eq!(Setting::Pow27.peak_bytes(THIS_MAC_WS), 77 * q); // 19.25
        assert_eq!(Setting::Pow27.peak_bytes(16 * GIB), 73 * q); // 18.25
        assert!(Setting::Pow28.peak_bytes(THIS_MAC_WS) >= gib(20.60));
        assert!(Setting::Pow27.peak_bytes(THIS_MAC_WS) >= gib(19.04));
        assert!(Setting::Pow27.peak_bytes(16 * GIB) >= gib(18.2));
        // Need = peak + 3 GiB: Z0's "about 23.6 / 22.0 GiB" plus the rounding.
        assert_eq!(need_bytes(Setting::Pow28, THIS_MAC_WS, 0), gib(23.75));
        assert_eq!(need_bytes(Setting::Pow27, THIS_MAC_WS, 0), gib(22.25));
        assert_eq!(need_bytes(Setting::Pow27, 16 * GIB, 0), gib(21.25));
        // The 2^28 peak is above 2^27's at every budget, and 2^28 needs the larger budget.
        for ws in [14 * GIB, 16 * GIB, 17 * GIB, THIS_MAC_WS, 48 * GIB] {
            assert!(Setting::Pow28.peak_bytes(ws) > Setting::Pow27.peak_bytes(ws));
        }
        assert!(Setting::Pow28.min_working_set() > Setting::Pow27.min_working_set());
    }

    /// The owner's example on this Mac, over the whole range of available memory: 2^28 from 23.75
    /// GiB usable, 2^27 from 22.25, a refusal below; the step is exactly at the line.
    #[test]
    fn this_mac_by_available_memory() {
        let ram = 36 * GIB;
        let line28 = need_bytes(Setting::Pow28, THIS_MAC_WS, 0);
        let line27 = need_bytes(Setting::Pow27, THIS_MAC_WS, 0);
        let mut step = 0;
        while step <= 36 * 8 {
            let available = step * GIB / 8;
            let got = choose(&mac(ram, available, THIS_MAC_WS), 0);
            let want = if available >= line28 {
                Ok(Setting::Pow28)
            } else if available >= line27 {
                Ok(Setting::Pow27)
            } else {
                Err(Refusal::NotEnoughAvailable {
                    usable: available,
                    need: line27,
                })
            };
            assert_eq!(got, want, "available {available}");
            step += 1;
        }
        assert_eq!(
            choose(&mac(ram, line28, THIS_MAC_WS), 0),
            Ok(Setting::Pow28)
        );
        assert_eq!(
            choose(&mac(ram, line28 - 1, THIS_MAC_WS), 0),
            Ok(Setting::Pow27)
        );
        assert_eq!(
            choose(&mac(ram, line27, THIS_MAC_WS), 0),
            Ok(Setting::Pow27)
        );
        assert!(choose(&mac(ram, line27 - 1, THIS_MAC_WS), 0).is_err());
        // Typical readings: a quiet Mac (~30 GiB free + inactive, Z0's admissions 23-31 GiB).
        assert_eq!(
            choose(&mac(ram, gib(30.9), THIS_MAC_WS), 0),
            Ok(Setting::Pow28)
        );
        assert_eq!(
            choose(&mac(ram, gib(23.2), THIS_MAC_WS), 0),
            Ok(Setting::Pow27)
        );
    }

    /// D2: a Mac below 24 GB is refused whatever it has free, permanently; a 24 GB Mac is not
    /// refused over rounding.
    #[test]
    fn below_24_gb_is_always_refused() {
        for ram in [8 * GIB, 16 * GIB, 18 * GIB, MIN_HOST_RAM_BYTES - 1] {
            for available in [0, 10 * GIB, ram, u64::MAX] {
                for ws in [gib(10.7), 16 * GIB, THIS_MAC_WS, u64::MAX] {
                    let got = choose(&mac(ram, available, ws), 0);
                    assert_eq!(got, Err(Refusal::HostTooSmall { host_ram: ram }));
                    assert!(got.unwrap_err().permanent());
                }
            }
        }
        let msg = Refusal::HostTooSmall { host_ram: 16 * GIB }.message();
        assert!(
            msg.contains("at least 24 GB") && msg.contains("16.0 GiB"),
            "{msg}"
        );
        // A 24 GB Mac with everything free and a 16 GiB budget: the 24 GB tier.
        assert_eq!(
            choose(&mac(24 * GIB, 24 * GIB, 16 * GIB), 0),
            Ok(Setting::Pow27)
        );
    }

    /// A 24 GB Mac (budget about 16-18 GiB): 2^28 is never chosen (budget below 24 GiB), and 2^27
    /// needs 21.25 GiB usable at 16 GiB, 22.25 above.
    #[test]
    fn a_24_gb_mac() {
        let ram = 24 * GIB;
        for ws in [14 * GIB, 16 * GIB, 17 * GIB, 18 * GIB] {
            for available in [0, 12 * GIB, 20 * GIB, 22 * GIB, 23 * GIB, 24 * GIB] {
                let got = choose(&mac(ram, available, ws), 0);
                assert_ne!(got, Ok(Setting::Pow28), "{ws} {available}");
                let need = need_bytes(Setting::Pow27, ws, 0);
                if available >= need {
                    assert_eq!(got, Ok(Setting::Pow27));
                } else {
                    assert_eq!(
                        got,
                        Err(Refusal::NotEnoughAvailable {
                            usable: available,
                            need
                        })
                    );
                    assert!(!got.unwrap_err().permanent());
                }
            }
        }
        // 16 GiB budget: the 24 GB tier's measured figure, 21.25 GiB needed.
        assert_eq!(need_bytes(Setting::Pow27, 16 * GIB, 0), gib(21.25));
        assert!(choose(&mac(ram, gib(21.2), 16 * GIB), 0).is_err());
        assert_eq!(
            choose(&mac(ram, gib(21.25), 16 * GIB), 0),
            Ok(Setting::Pow27)
        );
    }

    /// A 16 GB Mac's budget (10.7 GiB) is refused even if the RAM figure were larger (a simulated
    /// budget): the server's own floor, permanent.
    #[test]
    fn a_budget_below_the_floor_is_refused() {
        for ws in [0, gib(10.7), MIN_WORKING_SET_BYTES - 1] {
            let got = choose(&mac(36 * GIB, 36 * GIB, ws), 0);
            assert_eq!(got, Err(Refusal::WorkingSetTooSmall { working_set: ws }));
            assert!(got.unwrap_err().permanent());
        }
        assert_eq!(
            choose(&mac(36 * GIB, 36 * GIB, MIN_WORKING_SET_BYTES), 0),
            Ok(Setting::Pow27)
        );
    }

    /// 2^28 only from a 24 GiB budget, even with all the memory in the world (a 32 GB Mac's budget
    /// may be below it).
    #[test]
    fn two_to_the_28_needs_its_budget() {
        let got = |ws| choose(&mac(64 * GIB, 64 * GIB, ws), 0);
        assert_eq!(got(24 * GIB - 1), Ok(Setting::Pow27));
        assert_eq!(got(24 * GIB), Ok(Setting::Pow28));
        assert_eq!(got(THIS_MAC_WS), Ok(Setting::Pow28));
        // A 64 GB+ Mac (48 GiB budget) gets 2^28 too: the owner's two settings, not the fork's
        // unmeasured high-end row.
        assert_eq!(got(48 * GIB), Ok(Setting::Pow28));
    }

    /// What the RISC Zero workers hold is not usable; what the worker's own server holds is (a
    /// restart frees it, ZS3d). Neither underflows.
    #[test]
    fn risc0_holdings_and_the_own_server() {
        let mut m = mac(36 * GIB, 30 * GIB, THIS_MAC_WS);
        assert_eq!(choose(&m, 0), Ok(Setting::Pow28));
        m.risc0_held = 7 * GIB; // usable 23: 2^27
        assert_eq!(m.usable(), 23 * GIB);
        assert_eq!(choose(&m, 0), Ok(Setting::Pow27));
        m.risc0_held = 10 * GIB; // usable 20: refused
        assert_eq!(
            choose(&m, 0),
            Err(Refusal::NotEnoughAvailable {
                usable: 20 * GIB,
                need: gib(22.25)
            })
        );
        m.own_server_held = 13 * GIB; // a running 2^28 server's steady footprint: 33 usable
        assert_eq!(m.usable(), 33 * GIB);
        assert_eq!(choose(&m, 0), Ok(Setting::Pow28));
        m.risc0_held = u64::MAX;
        assert_eq!(m.usable(), 0);
        m.available = u64::MAX;
        m.own_server_held = u64::MAX;
        m.risc0_held = 0;
        assert_eq!(m.usable(), u64::MAX);
        assert_eq!(choose(&m, 0), Ok(Setting::Pow28));
    }

    /// A setting whose peak is above the footprint ceiling is never chosen; with none under it the
    /// refusal is permanent and names the ceiling.
    #[test]
    fn the_footprint_ceiling_bounds_the_choice() {
        let mut m = mac(36 * GIB, 36 * GIB, THIS_MAC_WS);
        assert_eq!(m.ceiling, Some(33 * GIB)); // the dispatcher's figure for this Mac
        assert_eq!(choose(&m, 0), Ok(Setting::Pow28));
        m.ceiling = Some(Setting::Pow28.peak_bytes(THIS_MAC_WS) - 1);
        assert_eq!(choose(&m, 0), Ok(Setting::Pow27));
        m.ceiling = Some(Setting::Pow27.peak_bytes(THIS_MAC_WS) - 1);
        let got = choose(&m, 0);
        assert_eq!(
            got,
            Err(Refusal::CeilingTooLow {
                ceiling: Setting::Pow27.peak_bytes(THIS_MAC_WS) - 1,
                need: Setting::Pow27.peak_bytes(THIS_MAC_WS)
            })
        );
        assert!(got.unwrap_err().permanent());
        m.ceiling = None;
        assert_eq!(choose(&m, 0), Ok(Setting::Pow28));
        // A 24 GB Mac's ceiling (21 GiB) is above its 2^27 peak.
        let small = mac(24 * GIB, 24 * GIB, 16 * GIB);
        assert_eq!(small.ceiling, Some(21 * GIB));
        assert_eq!(choose(&small, 0), Ok(Setting::Pow27));
    }

    /// ZS3d's margin moves both lines up by itself, and nothing else.
    #[test]
    fn the_margin_shifts_the_lines() {
        let margin = GIB;
        let at = |available| choose(&mac(36 * GIB, available, THIS_MAC_WS), margin);
        assert_eq!(at(gib(23.75)), Ok(Setting::Pow27));
        assert_eq!(at(gib(24.75)), Ok(Setting::Pow28));
        assert_eq!(
            at(gib(23.0)),
            Err(Refusal::NotEnoughAvailable {
                usable: gib(23.0),
                need: gib(23.25)
            })
        );
        assert_eq!(at(gib(23.25)), Ok(Setting::Pow27));
        assert_eq!(
            choose(&mac(36 * GIB, 36 * GIB, THIS_MAC_WS), u64::MAX),
            Err(Refusal::NotEnoughAvailable {
                usable: 36 * GIB,
                need: u64::MAX
            })
        );
        // The need saturates rather than wrapping.
        assert_eq!(
            choose(&mac(36 * GIB, u64::MAX, THIS_MAC_WS), u64::MAX),
            Ok(Setting::Pow28)
        );
    }

    /// Many readings at once: the chosen setting always fits with the reserve, is allowed by the
    /// budget and the ceiling, and is the largest that does; a refusal means none fits.
    #[test]
    fn the_choice_is_the_largest_that_fits_everywhere() {
        let rams = [16, 18, 24, 32, 36, 48, 64, 96, 128].map(|g| g * GIB);
        let fractions = [0.0, 0.3, 0.5, 0.6, 0.65, 0.7, 0.75, 0.8, 0.9, 1.0];
        let mut seen = [0usize; 3];
        for &ram in &rams {
            for &wf in &[0.6667, 0.75] {
                let ws = (ram as f64 * wf) as u64;
                for &af in &fractions {
                    for held in [0, 2 * GIB, 8 * GIB] {
                        for ceiling in [None, Some(ram.saturating_sub(RESERVE_BYTES))] {
                            let m = HostMemory {
                                host_ram: ram,
                                available: (ram as f64 * af) as u64,
                                working_set: ws,
                                risc0_held: held,
                                own_server_held: 0,
                                ceiling,
                            };
                            let fits = |s: Setting| {
                                ram >= MIN_HOST_RAM_BYTES
                                    && ws >= s.min_working_set()
                                    && ceiling.is_none_or(|c| s.peak_bytes(ws) <= c)
                                    && m.usable() >= s.peak_bytes(ws) + RESERVE_BYTES
                            };
                            match choose(&m, 0) {
                                Ok(s) => {
                                    assert!(fits(s), "{m:?} -> {s:?}");
                                    if s == Setting::Pow27 {
                                        assert!(!fits(Setting::Pow28), "{m:?}");
                                    }
                                    seen[s as usize] += 1;
                                }
                                Err(r) => {
                                    assert!(
                                        !fits(Setting::Pow27) && !fits(Setting::Pow28),
                                        "{m:?} -> {r:?}"
                                    );
                                    seen[2] += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(seen.iter().all(|&n| n > 0), "{seen:?}");
    }

    #[test]
    fn the_operator_can_force_either_setting() {
        assert_eq!(Setting::from_operator(None), Ok(None));
        assert_eq!(Setting::from_operator(Some("")), Ok(None));
        assert_eq!(Setting::from_operator(Some(" AUTO ")), Ok(None));
        assert_eq!(
            Setting::from_operator(Some("2^27")),
            Ok(Some(Setting::Pow27))
        );
        assert_eq!(
            Setting::from_operator(Some(" 2^28\n")),
            Ok(Some(Setting::Pow28))
        );
        for bad in ["2^26", "28", "27", "pow28", "2^28,2^27"] {
            let err = Setting::from_operator(Some(bad)).unwrap_err();
            assert!(err.contains(TIER_SETTINGS_ENV), "{err}");
        }
        assert_eq!(Setting::Pow27.selector(), "2^27");
        assert_eq!(Setting::Pow28.selector(), "2^28");
    }

    #[test]
    fn the_working_set_follows_the_servers_rule() {
        let rec = THIS_MAC_WS;
        assert_eq!(working_set_budget(rec, None, None), rec);
        assert_eq!(working_set_budget(rec, Some("16G"), None), 16 * GIB);
        assert_eq!(working_set_budget(rec, Some("16GiB"), Some("8G")), 16 * GIB);
        // The alias only when the primary is unset or malformed.
        assert_eq!(working_set_budget(rec, None, Some("8G")), 8 * GIB);
        assert_eq!(working_set_budget(rec, Some("lots"), Some("8G")), 8 * GIB);
        // Capped at the device's limit.
        assert_eq!(working_set_budget(rec, Some("64G"), None), rec);
        assert_eq!(working_set_budget(rec, Some("0"), None), rec);
        assert_eq!(parse_bytes("17179869184"), Some(16 * GIB));
        assert_eq!(parse_bytes(" 512M "), Some(512 << 20));
        assert_eq!(parse_bytes("1T"), Some(1 << 40));
        assert_eq!(parse_bytes("4k"), Some(4096));
        assert_eq!(parse_bytes(""), None);
        assert_eq!(parse_bytes("G"), None);
        assert_eq!(parse_bytes("-1"), None);
        assert_eq!(parse_bytes("99999999999T"), None);
    }

    #[test]
    fn the_capability_line_names_both_settings() {
        // What the Z0 server prints.
        let z0 =
            "backend=metal\nexecutor=portable\ntier-settings=2^27,2^28,auto\ncommit=bf7fa259a\n";
        assert!(server_takes_tier_settings(z0));
        assert!(server_takes_tier_settings(" tier-settings= 2^28 , 2^27 \n"));
        // The W3b-gate server (before Z0) and partial lists.
        assert!(!server_takes_tier_settings(
            "backend=metal\nexecutor=portable\ncommit=c268e0b45\n"
        ));
        assert!(!server_takes_tier_settings("tier-settings=2^27,auto\n"));
        assert!(!server_takes_tier_settings("tier-settings=2^28\n"));
        assert!(!server_takes_tier_settings("tier-settingsx=2^27,2^28\n"));
        assert!(!server_takes_tier_settings("# tier-settings=2^27,2^28\n"));
        assert!(!server_takes_tier_settings(""));
    }

    #[test]
    fn refusal_messages_carry_the_numbers() {
        let m = Refusal::NotEnoughAvailable {
            usable: gib(20.5),
            need: gib(22.25),
        }
        .message();
        assert!(
            m.contains("20.50 GiB usable") && m.contains("22.25 GiB needed"),
            "{m}"
        );
        let w = Refusal::WorkingSetTooSmall {
            working_set: gib(10.7),
        }
        .message();
        assert!(w.contains("10.70 GiB") && w.contains("14 GiB"), "{w}");
        let c = Refusal::CeilingTooLow {
            ceiling: 18 * GIB,
            need: gib(19.25),
        }
        .message();
        assert!(c.contains("18.00 GiB") && c.contains("19.25 GiB"), "{c}");
    }
}
