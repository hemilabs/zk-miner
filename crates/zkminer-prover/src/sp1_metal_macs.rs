//! The Macs SP1 on Metal has been measured on (SP1 Metal port, item ZS12; sp1-gpu
//! `docs/metal-port/PLAN.md` W4: "the measured `recommendedMaxWorkingSetSize` per machine fed back
//! into the tier table").
//!
//! The sizing rule (`sp1_metal_sizing`) reads the Mac it runs on, so it needs no per-model table to
//! decide. What it does rest on is a set of figures measured on one Mac (the 36 GB M5 Max): the
//! server group's peaks, keyed by the GPU working-set budget, and the 16 GiB line below which the
//! 24 GB tier's figure applies. Whether a given Mac lands on the row its RAM suggests depends on its
//! `recommendedMaxWorkingSetSize`, which Apple does not document per model, and whether the
//! handshake advertises SP1 there depends on the memory macOS keeps wired on it.
//!
//! [`MEASURED_MACS`] holds one row per Mac those figures were read on, from the worker's own report
//! (`zkminer-prove-sp1 --sp1-metal-memory`, which prints the row to paste when its Mac is not here),
//! with the server group's peak where a proof was sampled there. The tests below then hold the
//! table to every row: no measured peak above the figure of the row it ran on, and the best-case
//! verdict the rule gives each Mac equal to the one recorded there. A Mac whose figures move a line
//! fails a test instead of being sized from another Mac's numbers. Only measured values go in a row:
//! no row is derived from another Mac's figures or from Apple's marketing sizes.
//!
//! **Shared** with the SP1 worker by `#[path]`, like `sp1_metal_sizing` (std only, every item used
//! by the worker's report).

use crate::sp1_metal_sizing::{self as sizing, HostMemory, Setting, GIB};

/// `n` hundredths of a GiB, the precision the measurements are recorded with.
pub const fn hundredths(n: u64) -> u64 {
    n * GIB / 100
}

/// One Mac, as measured on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeasuredMac {
    /// What it is, for people: chip and RAM (`machdep.cpu.brand_string`, the RAM in GB).
    pub label: &'static str,
    /// `hw.model`.
    pub model: &'static str,
    /// Installed RAM (`hw.memsize`), bytes.
    pub host_ram: u64,
    /// The Metal device's `recommendedMaxWorkingSetSize`, bytes: the server's budget when no
    /// variable lowers it.
    pub recommended_working_set: u64,
    /// The most memory macOS kept wired at a handshake there (wired pages less zk-miner's
    /// workers'), bytes: what bounds the best case ([`HostMemory::best_case`]).
    pub system_wired: u64,
    /// The setting the handshake's best case gives there (the larger setting that can ever fit,
    /// `None` when SP1 is declined): the verdict the report printed on that Mac.
    pub best_case: Option<Setting>,
    /// The largest server + Groth16 helper `phys_footprint` sampled there at that Mac's own
    /// budget with the `2^27` settings (a proof through the worker), if one was.
    pub server_helper_peak_2p27: Option<u64>,
    /// The same with the `2^28` settings.
    pub server_helper_peak_2p28: Option<u64>,
    /// Where the figures were read.
    pub source: &'static str,
}

/// Every Mac measured so far. Add a row from `zkminer-prove-sp1 --sp1-metal-memory` on the Mac
/// (it prints it), with the peaks from a sampled proof there when there is one (zk-miner
/// `docs/metal-port-notes/SP1-ZS12.md`, "The feedback procedure").
pub const MEASURED_MACS: &[MeasuredMac] = &[MeasuredMac {
    label: "Apple M5 Max, 36 GB",
    model: "Mac17,14",
    host_ram: 36 * GIB,
    recommended_working_set: 30_150_672_384,
    // `vm_stat` and the handshake's "wired by macOS" over ZS3's rounds 1-3 and ZS12: 2.07-2.31 GiB.
    system_wired: hundredths(231),
    best_case: Some(Setting::Pow28),
    // ZS3 review r3 `x-exec` (2^27 at the 28.08 GiB budget, Groth16 phase).
    server_helper_peak_2p27: Some(hundredths(2001)),
    // ZS3 round 1 `exec28-footprint1` (Groth16 phase).
    server_helper_peak_2p28: Some(hundredths(2174)),
    source: "ZS3 rounds 1-3 and its reviews; ZS12 report (2026-11-24)",
}];

impl MeasuredMac {
    /// This Mac's best case, with the dispatcher's footprint ceiling for it (RAM less the 3 GiB
    /// reserve, ZS2).
    pub fn best_case_reading(&self) -> HostMemory {
        HostMemory::best_case(
            self.host_ram,
            self.recommended_working_set,
            Some(self.host_ram.saturating_sub(sizing::RESERVE_BYTES)),
            self.system_wired,
        )
    }

    /// The setting the rule gives this Mac's best case, `None` when it declines SP1 there.
    pub fn verdict(&self) -> Option<Setting> {
        sizing::choose(&self.best_case_reading(), 0).ok()
    }

    /// Every measured peak of this Mac that its row's figure does not cover, as a sentence each:
    /// the table must be raised for it (`Setting::peak_bytes`). Empty when the table holds.
    pub fn uncovered(&self) -> Vec<String> {
        let gib = |b: u64| b as f64 / GIB as f64;
        [
            (Setting::Pow27, self.server_helper_peak_2p27),
            (Setting::Pow28, self.server_helper_peak_2p28),
        ]
        .into_iter()
        .filter_map(|(setting, peak)| {
            let peak = peak?;
            let figure = setting.peak_bytes(self.recommended_working_set);
            (peak > figure).then(|| {
                format!(
                    "{}: the {} server + Groth16 helper peak measured there, {:.2} GiB, is above \
                     the table's {:.2} GiB at its {:.2} GiB budget",
                    self.label,
                    setting.selector(),
                    gib(peak),
                    gib(figure),
                    gib(self.recommended_working_set)
                )
            })
        })
        .collect()
    }
}

/// The row of `model` with `host_ram` of RAM, if it was measured.
pub fn lookup(model: &str, host_ram: u64) -> Option<&'static MeasuredMac> {
    MEASURED_MACS
        .iter()
        .find(|m| m.model == model && m.host_ram == host_ram)
}

/// `mac` as Rust source, for pasting into [`MEASURED_MACS`]. Bytes are written as read; the wired
/// figure in hundredths of a GiB, rounded up.
pub fn row_literal(mac: &MeasuredMac) -> String {
    let peak = |p: Option<u64>| match p {
        Some(b) => format!("Some({b})"),
        None => "None".to_string(),
    };
    let setting = match mac.best_case {
        Some(Setting::Pow28) => "Some(Setting::Pow28)",
        Some(Setting::Pow27) => "Some(Setting::Pow27)",
        None => "None",
    };
    format!(
        "MeasuredMac {{\n    label: {:?},\n    model: {:?},\n    host_ram: {},\n    \
         recommended_working_set: {},\n    system_wired: hundredths({}),\n    best_case: {},\n    \
         server_helper_peak_2p27: {},\n    server_helper_peak_2p28: {},\n    source: {:?},\n}},",
        mac.label,
        mac.model,
        mac.host_ram,
        mac.recommended_working_set,
        mac.system_wired.saturating_mul(100).div_ceil(GIB),
        setting,
        peak(mac.server_helper_peak_2p27),
        peak(mac.server_helper_peak_2p28),
        mac.source,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_measured_peak_is_inside_the_table() {
        for mac in MEASURED_MACS {
            let uncovered = mac.uncovered();
            assert!(uncovered.is_empty(), "{uncovered:?}");
        }
    }

    #[test]
    fn every_measured_mac_gets_the_verdict_recorded_there() {
        for mac in MEASURED_MACS {
            assert_eq!(mac.verdict(), mac.best_case, "{}", mac.label);
        }
    }

    #[test]
    fn rows_are_unique_and_plausible() {
        for (i, mac) in MEASURED_MACS.iter().enumerate() {
            assert!(
                MEASURED_MACS[..i]
                    .iter()
                    .all(|m| (m.model, m.host_ram) != (mac.model, mac.host_ram)),
                "{} twice",
                mac.label
            );
            assert!(mac.recommended_working_set > 0 && mac.recommended_working_set < mac.host_ram);
            assert!(mac.system_wired < mac.host_ram);
            assert_eq!(lookup(mac.model, mac.host_ram), Some(mac));
        }
        assert_eq!(lookup("Mac17,14", 24 * GIB), None);
    }

    #[test]
    fn this_mac_is_measured() {
        let m5 = lookup("Mac17,14", 36 * GIB).expect("the M5 Max row");
        assert_eq!(m5.recommended_working_set, 30_150_672_384);
        // Its best case: 36 GiB less 2.31 GiB wired is 33.69 GiB free, above 2^28's 25.00 GiB line.
        let best = m5.best_case_reading();
        assert_eq!(best.available, 36 * GIB - hundredths(231));
        assert_eq!(best.ceiling, Some(33 * GIB));
        assert_eq!(m5.verdict(), Some(Setting::Pow28));
    }

    /// What a row that does not hold looks like: a peak above its figure is reported, a verdict the
    /// rule does not give is caught by the test above.
    #[test]
    fn a_row_that_moves_a_line_is_caught() {
        // A hypothetical 24 GB Mac (not a measurement): budget 16 GiB, 2.0 GiB wired.
        let mut mac = MeasuredMac {
            label: "test 24 GB",
            model: "Test1,1",
            host_ram: 24 * GIB,
            recommended_working_set: 16 * GIB,
            system_wired: 2 * GIB,
            best_case: None,
            server_helper_peak_2p27: Some(hundredths(1884)),
            server_helper_peak_2p28: None,
            source: "test",
        };
        // 19.00 GiB covers 18.84; 19.00 + 0.25 + 3 = 22.25 GiB > 22.00 free: declined (D2's open
        // decision, SP1-ZS3.md).
        assert!(mac.uncovered().is_empty());
        assert_eq!(mac.verdict(), None);
        // A peak above 19.00 GiB at that budget is reported, with the numbers.
        mac.server_helper_peak_2p27 = Some(hundredths(1950));
        let u = mac.uncovered();
        assert_eq!(u.len(), 1);
        assert!(
            u[0].contains("19.50 GiB") && u[0].contains("19.00 GiB"),
            "{u:?}"
        );
        // A budget just above 16 GiB takes the 28.08 GiB figure (20.25): covered again.
        mac.recommended_working_set = 16 * GIB + 1;
        assert!(mac.uncovered().is_empty());
        // 1.75 GiB wired is where 2^27 fits the best case at a 16 GiB budget.
        mac.recommended_working_set = 16 * GIB;
        mac.system_wired = hundredths(175);
        assert_eq!(mac.verdict(), Some(Setting::Pow27));
    }

    #[test]
    fn the_row_literal_reads_back() {
        let mac = MEASURED_MACS[0];
        let text = row_literal(&mac);
        assert!(text.starts_with("MeasuredMac {\n"), "{text}");
        assert!(text.contains("model: \"Mac17,14\",\n"), "{text}");
        assert!(text.contains("host_ram: 38654705664,\n"), "{text}");
        assert!(
            text.contains("recommended_working_set: 30150672384,\n"),
            "{text}"
        );
        assert!(text.contains("system_wired: hundredths(231),\n"), "{text}");
        assert!(
            text.contains("best_case: Some(Setting::Pow28),\n"),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "server_helper_peak_2p27: Some({}),\n",
                hundredths(2001)
            )),
            "{text}"
        );
        assert!(text.ends_with("},"), "{text}");
        // Wired rounds up to the next hundredth, so the recorded bound is never above the reading.
        let odd = MeasuredMac {
            system_wired: hundredths(207) + 1,
            best_case: None,
            server_helper_peak_2p28: None,
            ..mac
        };
        let text = row_literal(&odd);
        assert!(text.contains("system_wired: hundredths(208),\n"), "{text}");
        assert!(text.contains("best_case: None,\n"), "{text}");
        assert!(text.contains("server_helper_peak_2p28: None,\n"), "{text}");
    }
}
