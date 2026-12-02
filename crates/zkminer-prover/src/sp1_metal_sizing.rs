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
//! [`choose`] picks the larger one that fits, else the smaller one, else refuses. A setting fits when
//! three conditions hold, the two of the dispatcher's `memory::can_admit` plus its footprint ceiling:
//!
//! 1. **live:** what the worker's group will still add (the server group's peak, plus whatever the
//!    worker itself may still grow) plus [`RESERVE_BYTES`] is in what is available now (Mach's free +
//!    inactive pages, plus what a restart of the worker's own server frees);
//! 2. **committed:** the whole group's peak, plus what the RISC Zero workers hold, plus
//!    [`RESERVE_BYTES`], is within installed RAM. The RISC Zero term is here and not in (1): their
//!    active and wired pages are already missing from free + inactive;
//! 3. **ceiling:** the whole group's peak (worker, server, Groth16 helper: what ZS2's guard measures)
//!    is under the worker's footprint ceiling.
//!
//! A pure function of a [`HostMemory`] reading, so the worker's start-time choice (ZS3) and its
//! runtime adaptation between proofs (ZS3d, which adds a hysteresis margin) use the same rule. Macs
//! below 24 GB are always refused (D2), and so is a Mac on which even the best case
//! ([`HostMemory::best_case`]: nothing running but macOS's wired memory) cannot fit the smaller
//! setting ([`never_fits`]): that refusal is permanent and made at the handshake.
//!
//! **Shared.** The SP1 worker (`zkminer-prove-sp1`), which starts the server, compiles this file into
//! itself with `#[path]` (it does not depend on this crate), so it uses `std` only, and every item
//! is used by that worker (it has no dead-code allowance).
//!
//! The figures are measured on the 36 GB M5 Max: the server group's by the SP1 fork (sp1-gpu
//! `docs/metal-port/notes/Z0.md`, V8, the W3b gate, PLAN E-W3b-4) and by zk-miner's ZS3 through the
//! real worker (`docs/metal-port-notes/SP1-ZS3.md`, "Numbers"); the worker's by ZS3. Other Macs are
//! owner hardware (ZS12).

/// One GiB.
pub const GIB: u64 = 1 << 30;

/// A quarter GiB, the rounding step of the figures.
const Q: u64 = GIB / 4;

/// The server's selector (SP1 fork item Z0): `2^27`, `2^28` or `auto` (the budget's own tier).
/// Read once at the server's Setup, so a server's setting is fixed for its life.
pub const TIER_SETTINGS_ENV: &str = "SP1_METAL_TIER_SETTINGS";

/// The `--capabilities` line by which a server says it reads [`TIER_SETTINGS_ENV`]
/// (`tier-settings=2^27,2^28,auto`). An older server ignores the variable.
pub const TIER_SETTINGS_CAPABILITY: &str = "tier-settings";

/// What the host keeps free beside the worker group's growth (the same 3 GiB as the dispatcher's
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
/// ([`Setting::peak_bytes`]): measured at a 16 GiB budget.
pub const WORKING_SET_24GB_TIER_MAX_BYTES: u64 = 16 * GIB;

/// The SP1 worker's own peak `phys_footprint` over a proof when it has no CPU prover: 54-55 MiB
/// measured (release build, Hello then Prove with Groth16, both settings), rounded up to a quarter
/// GiB. The SDK's `CudaProver` client holds little; the guest runs in the server.
pub const WORKER_BYTES: u64 = Q;

/// What the worker adds when it builds its CPU prover (`Execute` / `ProgramId`, which a proving
/// worker answers only before the dispatcher's measure pool exists): 7.16 GiB measured (release,
/// held for the worker's life; 7.11 GiB in the ZS3 review), rounded up to a quarter GiB.
pub const CPU_PROVER_BYTES: u64 = 29 * Q;

/// Simulation and test override of the memory available now (bytes, `4G` style accepted). It can
/// only lower the reading (the smaller of the two is used): for trying the choice on one Mac.
pub const AVAILABLE_ENV: &str = "ZKMINER_SP1_METAL_AVAILABLE_BYTES";

/// Simulation and test override of the installed RAM, which likewise can only lower `hw.memsize`,
/// so it cannot take a 16 GB Mac past D2.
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

    /// The server group's peak `phys_footprint` (the server with its GPU allocations, plus its
    /// Groth16 CPU helper; not the worker) at a working-set budget of `working_set`: the maximum of
    /// its compressed-phase and its Groth16-phase peaks over every measurement on record, rounded up
    /// to a quarter GiB. **Not an upper bound**: see below.
    ///
    /// | Setting | Budget | Compressed phase (server) | Groth16 phase (server + helper) | Figure |
    /// |---|---|---|---|---|
    /// | `2^28` | 28.08 GiB | 20.0-20.6 GiB (Z0); 12.0-12.41 (ZS3 runs and reviews) | 21.74, 21.69 (ZS3 r1, helper Go heap 15 GiB), 20.07-20.40 (ZS3 r1-r2), 19.83, 19.84 (ZS3 review r3); 19.5-20.6 (Z0) | 21.75 GiB |
    /// | `2^27` | 28.08 GiB | 15.87-16.10 GiB (Z0); 11.0-12.06 (ZS3) | **20.01** (ZS3 review r3, x-exec), 19.84, 19.65 (review r3), 19.64 (review r1), 19.45, 19.29 (ZS3 r1), 18.0-18.79 (review r2); 18.3-19.0 (Z0) | 20.25 GiB |
    /// | `2^27` | 16 GiB | 15.23 GiB (V8, W3b gate); 16.29, 16.76 (ZS12, the whole benchmark suite) | 18.84 (ZS3 r1, helper heap 12 GiB), 18.78, 18.54 (ZS12 `--benchmark`, helper heap 12 GiB, the second with 12 GiB of other memory held), 18.04 (ZS3 r1); 18.2 (V8, W3b gate) | 19.00 GiB |
    ///
    /// The Groth16 phase is the larger at every row: there the gnark helper sizes its Go heap from
    /// the memory then available (12-15 GiB measured) beside the server's steady 5.3-5.8 GiB, so the
    /// peak follows the memory left, not only the setting. A run whose helper sees more free memory
    /// than any measured one can therefore pass these figures (not measured): such a run is bounded
    /// by ZS2's footprint guard, not by this table. At a 16 GiB budget the helper's heap is at its
    /// 12 GiB floor whatever the Mac has free (the fork's Metal prover answers the helper's memory
    /// query from the budget: 4.67 GiB there in ZS12's runs), so that row is the floor's, and a
    /// real 24 GB Mac's run is owner hardware (ZS12).
    /// Between 16 and 28.08 GiB the 2^27 figure is the 28.08 GiB one (the larger); the W4 gate's
    /// 2^27 run at a 22.00 GiB budget peaked at 18.18 GiB (summed RSS, whole group), under it.
    /// Above 28.08 GiB nothing is measured: the same figures are assumed (ZS12 on owner hardware).
    pub fn peak_bytes(self, working_set: u64) -> u64 {
        match self {
            Setting::Pow28 => 87 * Q,
            Setting::Pow27 if working_set <= WORKING_SET_24GB_TIER_MAX_BYTES => 76 * Q,
            Setting::Pow27 => 81 * Q,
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
    /// fork's V2 reads it), the memory macOS can hand out without compressing or swapping. Wired
    /// and active pages (macOS's own, and those of every running process) are not in it.
    pub available: u64,
    /// The server's working-set budget: `recommendedMaxWorkingSetSize`, or
    /// [`MAX_WORKING_SET_ENVS`] when set (capped at it).
    pub working_set: u64,
    /// The `phys_footprint` of the RISC Zero worker groups now. Charged against installed RAM
    /// (condition 2), not against `available`, which already lacks their active and wired pages.
    pub risc0_held: u64,
    /// What a restart of this worker's own server would free (its group's footprint less the
    /// worker's): 0 at the first start; ZS3d's reading while a server runs.
    pub own_server_held: u64,
    /// The `phys_footprint` of the SP1 measure workers of the dispatcher that started this worker
    /// (KS1D D1; macOS, 0 elsewhere and for a worker started by hand). A warm one keeps its CPU
    /// prover (about 7 GiB) until the dispatcher recycles it, which it does before every SP1 proof
    /// that needs the memory (`make_host_room`), so it is memory the server will have when it
    /// proves, like [`HostMemory::own_server_held`].
    pub sp1_measure_held: u64,
    /// The SP1 worker's own `phys_footprint` now (its CPU prover included once built).
    pub worker_held: u64,
    /// The worker's footprint ceiling (`ZKMINER_WORKER_MAX_FOOTPRINT_BYTES`), if any: ZS2's guard
    /// ends the worker when its whole group's footprint passes it.
    pub ceiling: Option<u64>,
}

impl HostMemory {
    /// The best this Mac can ever read: everything but `system_wired` (the memory macOS keeps
    /// wired, without zk-miner's workers) free, no RISC Zero worker, a fresh worker. Free + inactive
    /// can never exceed RAM less the wired pages.
    pub fn best_case(
        host_ram: u64,
        working_set: u64,
        ceiling: Option<u64>,
        system_wired: u64,
    ) -> HostMemory {
        HostMemory {
            host_ram,
            available: host_ram.saturating_sub(system_wired),
            working_set,
            risc0_held: 0,
            own_server_held: 0,
            sp1_measure_held: 0,
            worker_held: 0,
            ceiling,
        }
    }

    /// What the worker's group may grow into: available, plus what its own server's restart frees
    /// and what the dispatcher's SP1 measure workers hold (recycled before an SP1 proof).
    pub fn usable(&self) -> u64 {
        self.available
            .saturating_add(self.own_server_held)
            .saturating_add(self.sp1_measure_held)
    }

    /// The worker's own peak while `setting`'s server runs: what it holds (at least
    /// [`WORKER_BYTES`]) plus `growth`, what it may still add ([`CPU_PROVER_BYTES`] when the caller
    /// is about to build its CPU prover; 0 otherwise).
    pub fn worker_peak(&self, growth: u64) -> u64 {
        self.worker_held.max(WORKER_BYTES).saturating_add(growth)
    }

    /// The whole group's peak (worker, server and Groth16 helper) with `setting`'s server.
    pub fn group_peak(&self, setting: Setting, growth: u64) -> u64 {
        setting
            .peak_bytes(self.working_set)
            .saturating_add(self.worker_peak(growth))
    }

    /// Condition 1's figure: what the group will still add, plus [`RESERVE_BYTES`] and `margin`.
    pub fn need(&self, setting: Setting, growth: u64, margin: u64) -> u64 {
        setting
            .peak_bytes(self.working_set)
            .saturating_add(self.worker_peak(growth).saturating_sub(self.worker_held))
            .saturating_add(RESERVE_BYTES)
            .saturating_add(margin)
    }

    /// Condition 2's figure: the group's peak, the RISC Zero workers and [`RESERVE_BYTES`].
    pub fn committed(&self, setting: Setting, growth: u64) -> u64 {
        self.group_peak(setting, growth)
            .saturating_add(self.risc0_held)
            .saturating_add(RESERVE_BYTES)
    }
}

/// Why no setting is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Below 24 GB of RAM (D2). Permanent.
    HostTooSmall { host_ram: u64 },
    /// The working-set budget is below the server's floor. Permanent for this budget.
    WorkingSetTooSmall { working_set: u64 },
    /// Every setting's group peak is above the worker's footprint ceiling. Permanent for this
    /// ceiling, unless only this worker's own growth puts it there ([`Refusal::permanent_for`]).
    CeilingTooLow { ceiling: u64, need: u64 },
    /// Even the best case ([`HostMemory::best_case`]) cannot fit the smaller setting: `bound` is the
    /// most this Mac can ever have usable, `need` what the setting needs. Permanent ([`never_fits`]).
    NeverFits { bound: u64, need: u64 },
    /// Not enough memory available now for `setting` (the smaller one, from [`choose`]): transient
    /// (pause, then retry).
    NotEnoughAvailable {
        setting: Setting,
        usable: u64,
        need: u64,
    },
    /// `setting`'s group peak, the RISC Zero workers and the reserve exceed RAM: transient (they may
    /// stop holding memory).
    TooMuchCommitted {
        setting: Setting,
        committed: u64,
        host_ram: u64,
    },
}

impl Refusal {
    /// Whether this holds for as long as the Mac and its configuration do (the worker then
    /// declines SP1), as opposed to a shortage that passes.
    pub fn permanent(&self) -> bool {
        !matches!(
            self,
            Refusal::NotEnoughAvailable { .. } | Refusal::TooMuchCommitted { .. }
        )
    }

    /// [`Refusal::permanent`] for the reading `m` the refusal was made from: a ceiling refusal is
    /// transient when a fresh worker (no CPU prover, nothing grown) would fit under the same ceiling,
    /// because then it is this worker's state (it holds its CPU prover) and not the Mac's
    /// configuration that is too large: a fresh worker does not decline SP1 for the whole run.
    pub fn permanent_for(&self, m: &HostMemory) -> bool {
        match self {
            Refusal::CeilingTooLow { ceiling, .. } => {
                let fresh = HostMemory {
                    worker_held: 0,
                    ..*m
                };
                Setting::LARGEST_FIRST
                    .iter()
                    .all(|&s| fresh.group_peak(s, 0) > *ceiling)
            }
            r => r.permanent(),
        }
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
                 SP1_METAL_MAX_WORKING_SET_BYTES when set, else its alias \
                 RISC0_METAL_MAX_WORKING_SET_BYTES, the RISC Zero cap, which the SP1 server reads \
                 too)",
                gib(working_set),
                gib(MIN_WORKING_SET_BYTES)
            ),
            Refusal::CeilingTooLow { ceiling, need } => format!(
                "the worker's footprint ceiling ({:.2} GiB, ZKMINER_WORKER_MAX_FOOTPRINT_BYTES) is \
                 below the SP1 worker group's measured peak at its smallest settings ({:.2} GiB: \
                 server, Groth16 helper and worker): every proof would be ended by it",
                gib(ceiling),
                gib(need)
            ),
            Refusal::NeverFits { bound, need } => format!(
                "this Mac can never have the {:.2} GiB free that the SP1 Metal server's smallest \
                 settings need (the measured peak plus the {:.0} GiB reserve): at most {:.2} GiB \
                 can be free (installed RAM less what macOS keeps wired)",
                gib(need),
                gib(RESERVE_BYTES),
                gib(bound)
            ),
            Refusal::NotEnoughAvailable {
                setting,
                usable,
                need,
            } => format!(
                "not enough memory available for the SP1 Metal server now: {:.2} GiB usable \
                 (free + inactive), {:.2} GiB needed for the {} settings (measured peaks plus the \
                 {:.0} GiB reserve); retry when memory is free",
                gib(usable),
                gib(need),
                setting.selector(),
                gib(RESERVE_BYTES)
            ),
            Refusal::TooMuchCommitted {
                setting,
                committed,
                host_ram,
            } => format!(
                "the SP1 Metal server's {} settings, what the RISC Zero workers hold and the {:.0} \
                 GiB reserve come to {:.2} GiB, more than this Mac's {:.2} GiB; retry when the \
                 RISC Zero workers have given memory back",
                setting.selector(),
                gib(RESERVE_BYTES),
                gib(committed),
                gib(host_ram)
            ),
        }
    }
}

/// Why `setting` does not fit `m` with the worker growing by `growth` and `margin` on condition 1,
/// if it does not: the budget, the ceiling (3), installed RAM (2), then the memory available (1).
/// D2 and the server's floor are [`choose`]'s.
pub fn misfit(m: &HostMemory, setting: Setting, growth: u64, margin: u64) -> Option<Refusal> {
    if m.working_set < setting.min_working_set() {
        return Some(Refusal::WorkingSetTooSmall {
            working_set: m.working_set,
        });
    }
    let group = m.group_peak(setting, growth);
    if let Some(ceiling) = m.ceiling.filter(|&c| group > c) {
        return Some(Refusal::CeilingTooLow {
            ceiling,
            need: group,
        });
    }
    let committed = m.committed(setting, growth);
    if committed > m.host_ram {
        return Some(Refusal::TooMuchCommitted {
            setting,
            committed,
            host_ram: m.host_ram,
        });
    }
    let need = m.need(setting, growth, margin);
    (m.usable() < need).then_some(Refusal::NotEnoughAvailable {
        setting,
        usable: m.usable(),
        need,
    })
}

/// The setting the server starts with: `2^28` if it fits ([`misfit`] finds nothing, with the worker
/// as it is now and `margin` on condition 1), else `2^27` likewise, else a [`Refusal`]: the
/// smaller setting's, permanent when it is the budget or the ceiling. Below 24 GB of RAM always a
/// refusal (D2).
///
/// `margin` is 0 for a start (ZS3). ZS3d passes its hysteresis margin when it considers an upshift,
/// so that a reading just above a setting's line does not flip the server back and forth.
pub fn choose(m: &HostMemory, margin: u64) -> Result<Setting, Refusal> {
    choose_with_growth(m, 0, margin)
}

/// [`choose`] with the worker still to grow by `growth` beside the server ([`CPU_PROVER_BYTES`]
/// when it is about to build its CPU prover and has not yet): counted in all three conditions.
pub fn choose_with_growth(m: &HostMemory, growth: u64, margin: u64) -> Result<Setting, Refusal> {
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
    let mut refusal = None;
    for setting in Setting::LARGEST_FIRST {
        match misfit(m, setting, growth, margin) {
            None => return Ok(setting),
            Some(r) => refusal = Some(r),
        }
    }
    // The smaller setting's reason (it is tried last). A budget too small for it is ruled out above.
    Err(refusal.unwrap_or(Refusal::WorkingSetTooSmall {
        working_set: m.working_set,
    }))
}

/// Why this Mac can never run the SP1 Metal server, judged on its best case (`best`, from
/// [`HostMemory::best_case`]): D2, the budget, the ceiling, or [`Refusal::NeverFits`] when even
/// then the smaller setting does not fit. `None` when it can.
pub fn never_fits(best: &HostMemory) -> Option<Refusal> {
    match choose(best, 0) {
        Ok(_) => None,
        Err(Refusal::NotEnoughAvailable { usable, need, .. }) => Some(Refusal::NeverFits {
            bound: usable,
            need,
        }),
        Err(Refusal::TooMuchCommitted { committed, .. }) => Some(Refusal::NeverFits {
            bound: best.host_ram,
            need: committed,
        }),
        Err(r) => Some(r),
    }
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

    /// A fresh worker (no CPU prover, 2 MiB) on a Mac with the dispatcher's ceiling (RAM - 3 GiB).
    fn mac(host_ram: u64, available: u64, working_set: u64) -> HostMemory {
        HostMemory {
            host_ram,
            available,
            working_set,
            risc0_held: 0,
            own_server_held: 0,
            sp1_measure_held: 0,
            worker_held: 2 << 20,
            ceiling: Some(host_ram.saturating_sub(RESERVE_BYTES)),
        }
    }

    fn gib(n: f64) -> u64 {
        (n * GIB as f64) as u64
    }

    #[test]
    fn the_figures_are_the_measurements_rounded_up() {
        assert_eq!(Setting::Pow28.peak_bytes(THIS_MAC_WS), gib(21.75));
        assert_eq!(Setting::Pow27.peak_bytes(THIS_MAC_WS), gib(20.25));
        assert_eq!(Setting::Pow27.peak_bytes(16 * GIB), gib(19.0));
        // Never below a measurement on record, compressed phase (server) or Groth16 phase (server +
        // helper): ZS3's runs and reviews (r1-r3), Z0's, V8's and the W3b gate's.
        let p28 = [
            21.74, 21.69, 20.40, 20.31, 20.21, 20.20, 20.15, 20.07, 19.84, 19.83, 20.6, 12.41,
        ];
        let p27 = [
            20.01, 19.84, 19.65, 19.64, 19.45, 19.29, 18.79, 18.64, 19.04, 19.0, 16.10, 12.06,
        ];
        let p27_16 = [18.84, 18.78, 18.54, 18.04, 18.2, 16.76, 16.29, 15.23];
        for (s, ws, measured) in [
            (Setting::Pow28, THIS_MAC_WS, &p28[..]),
            (Setting::Pow27, THIS_MAC_WS, &p27[..]),
            (Setting::Pow27, 16 * GIB, &p27_16[..]),
            // Between 16 and 28.08 GiB the 28.08 GiB figure: the W4 gate's 22 GiB run (18.18).
            (Setting::Pow27, 22 * GIB, &[18.18][..]),
        ] {
            for &m in measured {
                assert!(s.peak_bytes(ws) >= gib(m), "{s:?} {ws} {m}");
            }
        }
        // The largest 2^27 measurement at 28.08 GiB, rounded up to a quarter GiB, is the figure:
        // the full 3 GiB reserve stands at the boundary (perf review round 3).
        assert_eq!(
            Setting::Pow27.peak_bytes(THIS_MAC_WS),
            gib(20.01).div_ceil(Q) * Q
        );
        const { assert!(WORKER_BYTES >= 55 << 20) };
        assert!(CPU_PROVER_BYTES >= gib(7.16));
        // Need now = server group + the worker's quarter GiB + 3 GiB, for a fresh worker.
        let m = mac(36 * GIB, 0, THIS_MAC_WS);
        let fresh = WORKER_BYTES - m.worker_held;
        assert_eq!(m.need(Setting::Pow28, 0, 0), gib(24.75) + fresh);
        assert_eq!(m.need(Setting::Pow27, 0, 0), gib(23.25) + fresh);
        // The 2^28 peak is above 2^27's at every budget, and 2^28 needs the larger budget.
        for ws in [14 * GIB, 16 * GIB, 17 * GIB, THIS_MAC_WS, 48 * GIB] {
            assert!(Setting::Pow28.peak_bytes(ws) > Setting::Pow27.peak_bytes(ws));
        }
        assert!(Setting::Pow28.min_working_set() > Setting::Pow27.min_working_set());
    }

    /// This Mac over the whole range of available memory: 2^28 from its line, 2^27 from its line, a
    /// transient refusal below; the step is exactly at each line.
    #[test]
    fn this_mac_by_available_memory() {
        let ram = 36 * GIB;
        let base = mac(ram, 0, THIS_MAC_WS);
        let line28 = base.need(Setting::Pow28, 0, 0);
        let line27 = base.need(Setting::Pow27, 0, 0);
        for step in 0..=36 * 8 {
            let available = step * GIB / 8;
            let got = choose(&mac(ram, available, THIS_MAC_WS), 0);
            let want = if available >= line28 {
                Ok(Setting::Pow28)
            } else if available >= line27 {
                Ok(Setting::Pow27)
            } else {
                Err(Refusal::NotEnoughAvailable {
                    setting: Setting::Pow27,
                    usable: available,
                    need: line27,
                })
            };
            assert_eq!(got, want, "available {available}");
        }
        let at = |a| choose(&mac(ram, a, THIS_MAC_WS), 0);
        assert_eq!(at(line28), Ok(Setting::Pow28));
        assert_eq!(at(line28 - 1), Ok(Setting::Pow27));
        assert_eq!(at(line27), Ok(Setting::Pow27));
        assert!(!at(line27 - 1).unwrap_err().permanent());
        // This round's real readings: 28.8-31.7 GiB free + inactive on a quiet Mac.
        assert_eq!(at(gib(28.8)), Ok(Setting::Pow28));
        assert_eq!(at(gib(23.5)), Ok(Setting::Pow27));
        assert!(at(gib(23.25)).is_err());
    }

    /// D2: a Mac below 24 GB is refused whatever it has free, permanently.
    #[test]
    fn below_24_gb_is_always_refused() {
        for ram in [8 * GIB, 16 * GIB, 18 * GIB, MIN_HOST_RAM_BYTES - 1] {
            for available in [0, 10 * GIB, ram, u64::MAX] {
                for ws in [gib(10.7), 16 * GIB, THIS_MAC_WS, u64::MAX] {
                    let got = choose(&mac(ram, available, ws), 0);
                    assert_eq!(got, Err(Refusal::HostTooSmall { host_ram: ram }));
                    assert!(got.unwrap_err().permanent());
                    let best = HostMemory::best_case(ram, ws, None, 0);
                    assert_eq!(
                        never_fits(&best),
                        Some(Refusal::HostTooSmall { host_ram: ram })
                    );
                }
            }
        }
        let msg = Refusal::HostTooSmall { host_ram: 16 * GIB }.message();
        assert!(
            msg.contains("at least 24 GB") && msg.contains("16.0 GiB"),
            "{msg}"
        );
    }

    /// A 24 GB Mac at its 16 GiB budget needs 22.25 GiB free + inactive for 2^27, which only a Mac
    /// with at most 1.75 GiB wired could ever have. With this Mac's 2.31 GiB of wired memory the
    /// best case cannot fit: a permanent refusal at the handshake (reviewer's finding; the 24 GB
    /// tier is PENDING OWNER). 2^28 is never chosen there (budget below 24 GiB).
    #[test]
    fn a_24_gb_mac() {
        let ram = 24 * GIB;
        let ws = 16 * GIB;
        let fresh = mac(ram, 0, ws);
        assert_eq!(
            fresh.need(Setting::Pow27, 0, 0),
            gib(22.25) - fresh.worker_held
        );
        // Best cases by wired memory.
        let best = |wired| HostMemory::best_case(ram, ws, Some(ram - RESERVE_BYTES), wired);
        assert_eq!(never_fits(&best(gib(1.75))), None);
        let refused = never_fits(&best(gib(2.31))).expect("this Mac's wired figure");
        assert_eq!(
            refused,
            Refusal::NeverFits {
                bound: ram - gib(2.31),
                need: gib(22.25)
            }
        );
        assert!(refused.permanent());
        assert!(refused
            .message()
            .contains("can never have the 22.25 GiB free"));
        // At any reading, never 2^28; a 2^27 start only from the line.
        for available in [0, 12 * GIB, 20 * GIB, gib(22.25), 23 * GIB, 24 * GIB] {
            for budget in [14 * GIB, 16 * GIB, 17 * GIB, 18 * GIB] {
                let m = mac(ram, available, budget);
                let got = choose(&m, 0);
                assert_ne!(got, Ok(Setting::Pow28), "{budget} {available}");
                assert_eq!(got.is_ok(), available >= m.need(Setting::Pow27, 0, 0));
            }
        }
        // The ceiling (21 GiB) is above the whole group's peak (19 + 0.25), the committed sum
        // (22.25) within RAM: only the live condition stands in the way.
        let roomy = mac(ram, ram, ws);
        assert_eq!(roomy.ceiling, Some(21 * GIB));
        assert_eq!(choose(&roomy, 0), Ok(Setting::Pow27));
        // With the CPU prover built (a worker that was sent Execute), the group's peak passes
        // the ceiling: the setting is refused. Not permanently: a fresh worker fits under the same
        // ceiling, so it is this worker's state, not the Mac's (review round 2).
        let mut warm = roomy;
        warm.worker_held = CPU_PROVER_BYTES;
        let got = choose(&warm, 0).unwrap_err();
        assert!(matches!(got, Refusal::CeilingTooLow { .. }), "{got:?}");
        assert!(got.permanent());
        assert!(!got.permanent_for(&warm));
        // The same growth still to come (a CPU prover about to be built) is refused alike.
        let got = choose_with_growth(&roomy, CPU_PROVER_BYTES, 0).unwrap_err();
        assert!(matches!(got, Refusal::CeilingTooLow { .. }), "{got:?}");
        // A ceiling that a fresh worker does not fit under either stays permanent.
        let mut low = warm;
        low.ceiling = Some(19 * GIB);
        let got = choose(&low, 0).unwrap_err();
        assert!(got.permanent_for(&low), "{got:?}");
        // Every other refusal is as permanent as `permanent` says.
        for r in [
            Refusal::HostTooSmall { host_ram: 16 * GIB },
            Refusal::NotEnoughAvailable {
                setting: Setting::Pow27,
                usable: 0,
                need: 1,
            },
        ] {
            assert_eq!(r.permanent_for(&warm), r.permanent());
        }
    }

    /// The worker's growth still to come (its CPU prover) moves the choice down: on this Mac at a
    /// quiet reading 2^28 alone fits, 2^28 with the CPU prover does not, 2^27 with it does (the
    /// review's Execute-before-Prove run: 30.88 GiB usable).
    #[test]
    fn the_cpu_prover_to_come_is_counted() {
        let m = mac(36 * GIB, gib(30.88), THIS_MAC_WS);
        assert_eq!(choose(&m, 0), Ok(Setting::Pow28));
        assert_eq!(choose_with_growth(&m, 0, 0), Ok(Setting::Pow28));
        assert_eq!(
            choose_with_growth(&m, CPU_PROVER_BYTES, 0),
            Ok(Setting::Pow27)
        );
        assert!(misfit(&m, Setting::Pow28, CPU_PROVER_BYTES, 0).is_some());
        assert!(misfit(&m, Setting::Pow27, CPU_PROVER_BYTES, 0).is_none());
        // Short of even that: a transient refusal for 2^27.
        let tight = mac(36 * GIB, 26 * GIB, THIS_MAC_WS);
        let got = choose_with_growth(&tight, CPU_PROVER_BYTES, 0).unwrap_err();
        assert!(!got.permanent_for(&tight), "{got:?}");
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
        assert_eq!(
            misfit(&mac(64 * GIB, 64 * GIB, 20 * GIB), Setting::Pow28, 0, 0),
            Some(Refusal::WorkingSetTooSmall {
                working_set: 20 * GIB
            })
        );
    }

    /// What the RISC Zero workers hold is charged against RAM (condition 2), not against free +
    /// inactive, which already lacks their active and wired pages: no double count.
    #[test]
    fn risc0_holdings_count_against_ram_once() {
        let mut m = mac(36 * GIB, 26 * GIB, THIS_MAC_WS);
        assert_eq!(choose(&m, 0), Ok(Setting::Pow28));
        // The reviewer's example: RISC Zero holding 4 GiB active, 26 GiB available. Before: 22
        // GiB usable, refused. Now: 2^28 commits 21.75 + 0.25 + 4 + 3 = 29 <= 36.
        m.risc0_held = 4 * GIB;
        assert_eq!(m.usable(), 26 * GIB);
        assert_eq!(choose(&m, 0), Ok(Setting::Pow28));
        // A RISC Zero group holding 12 GiB: 2^28 would commit 37 GiB > 36, 2^27 35.5 fits.
        m.risc0_held = 12 * GIB;
        assert_eq!(choose(&m, 0), Ok(Setting::Pow27));
        // 14 GiB: 2^27 commits 37.5 > 36: transient.
        m.risc0_held = 14 * GIB;
        let got = choose(&m, 0).unwrap_err();
        assert_eq!(
            got,
            Refusal::TooMuchCommitted {
                setting: Setting::Pow27,
                committed: gib(20.25) + WORKER_BYTES + 14 * GIB + RESERVE_BYTES,
                host_ram: 36 * GIB
            }
        );
        assert!(!got.permanent());
        assert!(got.message().contains("RISC Zero"), "{}", got.message());
        m.risc0_held = u64::MAX;
        assert!(matches!(
            choose(&m, 0),
            Err(Refusal::TooMuchCommitted { .. })
        ));
    }

    /// KS1D D1: what the dispatcher's SP1 measure workers hold is usable (it recycles them before
    /// an SP1 proof), and committed nowhere: the KS1C soak's start, 17.1 GiB free + inactive
    /// beside a 4.8 GiB idle server and a 7.5 GiB warm measure worker.
    #[test]
    fn the_sp1_measure_workers_are_usable() {
        let mut m = mac(36 * GIB, gib(17.1), THIS_MAC_WS);
        m.own_server_held = gib(4.8);
        m.risc0_held = gib(2.1);
        assert!(choose(&m, 0).is_err());
        m.sp1_measure_held = gib(7.5);
        assert_eq!(m.usable(), gib(17.1) + gib(4.8) + gib(7.5));
        assert_eq!(choose(&m, GIB), Ok(Setting::Pow28));
        assert_eq!(
            m.committed(Setting::Pow28, 0),
            HostMemory {
                sp1_measure_held: 0,
                ..m
            }
            .committed(Setting::Pow28, 0)
        );
    }

    /// What the worker's own server holds is usable (a restart frees it, ZS3d); what the worker
    /// itself holds is in the group's peak (ceiling, RAM) but not grown again (condition 1).
    #[test]
    fn the_own_server_and_the_worker() {
        let mut m = mac(36 * GIB, 20 * GIB, THIS_MAC_WS);
        assert!(choose(&m, 0).is_err());
        m.own_server_held = 13 * GIB; // a running 2^28 server's steady footprint: 33 usable
        assert_eq!(m.usable(), 33 * GIB);
        assert_eq!(choose(&m, 0), Ok(Setting::Pow28));
        // A worker holding its CPU prover: nothing more to grow, but 7.25 GiB more in the group.
        let mut w = mac(36 * GIB, 25 * GIB, THIS_MAC_WS);
        w.worker_held = CPU_PROVER_BYTES;
        assert_eq!(w.need(Setting::Pow28, 0, 0), gib(24.75));
        assert_eq!(w.group_peak(Setting::Pow28, 0), gib(29.0));
        assert_eq!(choose(&w, 0), Ok(Setting::Pow28));
        // ... and about to build it beside a running server (`growth`): 7.25 GiB more needed.
        let fresh = mac(36 * GIB, 31 * GIB, THIS_MAC_WS);
        assert_eq!(
            fresh.need(Setting::Pow28, CPU_PROVER_BYTES, 0),
            fresh.need(Setting::Pow28, 0, 0) + CPU_PROVER_BYTES
        );
        assert!(misfit(&fresh, Setting::Pow28, CPU_PROVER_BYTES, 0).is_some());
        assert_eq!(misfit(&fresh, Setting::Pow27, CPU_PROVER_BYTES, 0), None);
        // Saturation, never a wrap into a yes.
        let mut huge = fresh;
        huge.available = u64::MAX;
        huge.own_server_held = u64::MAX;
        assert_eq!(huge.usable(), u64::MAX);
        assert_eq!(choose(&huge, 0), Ok(Setting::Pow28));
        huge.worker_held = u64::MAX;
        assert!(choose(&huge, 0).is_err());
    }

    /// The ceiling bounds the whole group's peak, worker included: a ceiling just above the server
    /// group's peak but below it plus the worker refuses the setting.
    #[test]
    fn the_footprint_ceiling_bounds_the_whole_group() {
        let mut m = mac(36 * GIB, 36 * GIB, THIS_MAC_WS);
        assert_eq!(m.ceiling, Some(33 * GIB)); // the dispatcher's figure for this Mac
        assert_eq!(choose(&m, 0), Ok(Setting::Pow28));
        m.ceiling = Some(Setting::Pow28.peak_bytes(THIS_MAC_WS)); // the worker's quarter is over
        assert_eq!(choose(&m, 0), Ok(Setting::Pow27));
        m.ceiling = Some(m.group_peak(Setting::Pow27, 0) - 1);
        let got = choose(&m, 0);
        assert_eq!(
            got,
            Err(Refusal::CeilingTooLow {
                ceiling: m.group_peak(Setting::Pow27, 0) - 1,
                need: m.group_peak(Setting::Pow27, 0)
            })
        );
        assert!(got.unwrap_err().permanent());
        m.ceiling = None;
        assert_eq!(choose(&m, 0), Ok(Setting::Pow28));
        // The reviewer's case: a ceiling within 1 GiB above a setting's server peak. With the
        // CPU prover held, 21.75 + 7.25 = 29 GiB must be under it.
        m.ceiling = Some(gib(22.5));
        m.worker_held = CPU_PROVER_BYTES;
        assert!(matches!(choose(&m, 0), Err(Refusal::CeilingTooLow { .. })));
    }

    /// ZS3d's margin moves condition 1's lines up by itself, and nothing else.
    #[test]
    fn the_margin_shifts_the_lines() {
        let margin = GIB;
        let base = mac(36 * GIB, 0, THIS_MAC_WS);
        let (l28, l27) = (
            base.need(Setting::Pow28, 0, 0),
            base.need(Setting::Pow27, 0, 0),
        );
        let at = |available| choose(&mac(36 * GIB, available, THIS_MAC_WS), margin);
        assert_eq!(at(l28), Ok(Setting::Pow27));
        assert_eq!(at(l28 + margin), Ok(Setting::Pow28));
        assert_eq!(
            at(l27),
            Err(Refusal::NotEnoughAvailable {
                setting: Setting::Pow27,
                usable: l27,
                need: l27 + margin
            })
        );
        assert_eq!(at(l27 + margin), Ok(Setting::Pow27));
        assert_eq!(
            choose(&mac(36 * GIB, 36 * GIB, THIS_MAC_WS), u64::MAX),
            Err(Refusal::NotEnoughAvailable {
                setting: Setting::Pow27,
                usable: 36 * GIB,
                need: u64::MAX
            })
        );
        assert_eq!(
            choose(&mac(36 * GIB, u64::MAX, THIS_MAC_WS), u64::MAX),
            Ok(Setting::Pow28)
        );
    }

    /// Many readings at once: the chosen setting satisfies all three conditions, is allowed by the
    /// budget and is the largest that does; a refusal means none does, and is permanent exactly
    /// when the best case of the same Mac cannot fit either.
    #[test]
    fn the_choice_is_the_largest_that_fits_everywhere() {
        let rams = [16, 18, 24, 32, 36, 48, 64, 96, 128].map(|g| g * GIB);
        let fractions = [0.0, 0.3, 0.5, 0.6, 0.65, 0.7, 0.75, 0.8, 0.9, 1.0];
        let mut seen = [0usize; 4];
        for &ram in &rams {
            for &wf in &[0.6667, 0.75] {
                let ws = (ram as f64 * wf) as u64;
                for &af in &fractions {
                    for held in [0, 2 * GIB, 8 * GIB] {
                        for worker in [2 << 20, CPU_PROVER_BYTES] {
                            for ceiling in [None, Some(ram.saturating_sub(RESERVE_BYTES))] {
                                let m = HostMemory {
                                    host_ram: ram,
                                    available: (ram as f64 * af) as u64,
                                    working_set: ws,
                                    risc0_held: held,
                                    own_server_held: 0,
                                    sp1_measure_held: 0,
                                    worker_held: worker,
                                    ceiling,
                                };
                                let fits = |s: Setting| {
                                    let group = s.peak_bytes(ws) + worker.max(WORKER_BYTES);
                                    ram >= MIN_HOST_RAM_BYTES
                                        && ws >= s.min_working_set()
                                        && ceiling.is_none_or(|c| group <= c)
                                        && group + held + RESERVE_BYTES <= ram
                                        && m.available >= group - worker.min(group) + RESERVE_BYTES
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
                                        seen[2 + usize::from(r.permanent())] += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(seen.iter().all(|&n| n > 0), "{seen:?}");
    }

    /// The best case: free + inactive can be at most RAM less the wired pages.
    #[test]
    fn the_best_case_of_each_mac() {
        // This Mac (2.31 GiB wired): 2^28 fits at best, so it is never declined.
        let this = HostMemory::best_case(36 * GIB, THIS_MAC_WS, Some(33 * GIB), gib(2.31));
        assert_eq!(this.available, 36 * GIB - gib(2.31));
        assert_eq!(never_fits(&this), None);
        assert_eq!(choose(&this, 0), Ok(Setting::Pow28));
        // A 32 GB Mac (budget about 21.3 GiB, 2^27 only): 23.5 GiB needed of at most ~29.7.
        let m32 = HostMemory::best_case(32 * GIB, gib(21.33), Some(29 * GIB), gib(2.31));
        assert_eq!(never_fits(&m32), None);
        // Wired memory that leaves too little: declined permanently with both figures.
        let wired = HostMemory::best_case(36 * GIB, THIS_MAC_WS, None, 14 * GIB);
        assert_eq!(
            never_fits(&wired),
            Some(Refusal::NeverFits {
                bound: 22 * GIB,
                need: gib(23.5)
            })
        );
        // A budget or a ceiling that never allows it stays its own (permanent) reason.
        let low = HostMemory::best_case(36 * GIB, 10 * GIB, None, 0);
        assert!(matches!(
            never_fits(&low),
            Some(Refusal::WorkingSetTooSmall { .. })
        ));
        let tight = HostMemory::best_case(36 * GIB, THIS_MAC_WS, Some(18 * GIB), 0);
        assert!(matches!(
            never_fits(&tight),
            Some(Refusal::CeilingTooLow { .. })
        ));
        // `never_fits` never refuses what `choose` would start at its best.
        for ram in [24, 32, 36, 48, 64].map(|g| g * GIB) {
            for wired in [0, GIB, 2 * GIB, 4 * GIB, 8 * GIB] {
                let best = HostMemory::best_case(ram, ram * 2 / 3, None, wired);
                assert_eq!(never_fits(&best).is_none(), choose(&best, 0).is_ok());
            }
        }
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
            setting: Setting::Pow27,
            usable: gib(20.5),
            need: gib(22.5),
        }
        .message();
        assert!(
            m.contains("20.50 GiB usable") && m.contains("22.50 GiB needed for the 2^27 settings"),
            "{m}"
        );
        let m = Refusal::NotEnoughAvailable {
            setting: Setting::Pow28,
            usable: gib(31.02),
            need: gib(32.22),
        }
        .message();
        assert!(m.contains("needed for the 2^28 settings"), "{m}");
        let w = Refusal::WorkingSetTooSmall {
            working_set: gib(10.7),
        }
        .message();
        assert!(w.contains("10.70 GiB") && w.contains("14 GiB"), "{w}");
        let c = Refusal::CeilingTooLow {
            ceiling: 18 * GIB,
            need: gib(19.75),
        }
        .message();
        assert!(
            c.contains("18.00 GiB") && c.contains("19.75 GiB") && c.contains("worker"),
            "{c}"
        );
        let n = Refusal::NeverFits {
            bound: gib(21.69),
            need: gib(22.25),
        }
        .message();
        assert!(n.contains("22.25 GiB") && n.contains("21.69 GiB"), "{n}");
        let t = Refusal::TooMuchCommitted {
            setting: Setting::Pow27,
            committed: gib(36.75),
            host_ram: 36 * GIB,
        }
        .message();
        assert!(t.contains("36.75 GiB") && t.contains("36.00 GiB"), "{t}");
    }
}
