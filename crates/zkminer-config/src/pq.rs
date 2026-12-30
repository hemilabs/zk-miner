//! The Keccak STARK ids' `[prover]` settings (plan risc0-full §7.4, §7.5, App. E.2–E.4): their
//! pricing and claim gate, and the session uploader (how many uploader keys, their tips, how the
//! staked key funds them, the final chunk's margin).
//!
//! Every key is optional and not written when unset (`zkminer init` leaves them out); each has an
//! accessor giving its default. The plan's figures are mainnet ones; the uploader defaults here are
//! the Hemi testnet's (743111), where the public RPC refuses tips below 0.1 gwei and the L1 data fee
//! is about zero. Each knob says which.

use serde::{Deserialize, Serialize};

/// Flattened into `[prover]`: the keys read `pq_uploader_keys`, `pq_gas_headroom`, …
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PqConfig {
    /// A Keccak STARK job pays for a session of about 6.4M gas on the Facts registry besides the
    /// claim and the fulfil. It is priced at `pq_gas_headroom` times that modelled gas at the L2
    /// gas price, plus `pq_l1_fee_headroom` times the transactions' L1 data fee upper bound,
    /// converted with `[witness] hemi_per_eth` (which the hash ids need set and unexpired). Both
    /// default to 3 and are lowered once the gas and the L1 fee are measured. From 1 to 100.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_gas_headroom: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_l1_fee_headroom: Option<f64>,
    /// No Keccak STARK job is claimed while the chain's measured DA backlog is above this many
    /// bytes (default 1,500,000, the level its sessions are planned below). Raising it claims above
    /// that level, priced and timed at the next deeper throttle band.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_claim_hold_bytes: Option<u64>,
    /// A Keccak STARK job whose fulfil is estimated above this many DA bytes is skipped before it
    /// is proven (default 7,113; 100 to 8,500).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_fulfil_da_cap_bytes: Option<u64>,
    /// How many uploader keys (`keccak256("hemiprove-uploader-v1" ‖ operator key ‖ BE32(i))`, i =
    /// 0..n) carry Keccak STARK sessions, one in-flight session each, so a slow session holds only
    /// its own key's nonces. Default: one per detected GPU, plus one. 1 to 64.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_uploader_keys: Option<u32>,
    /// The tip a session transaction starts at (wei). The plan's mainnet start is 10^5; the default
    /// here is 10^8 (0.1 gwei), the lowest tip the Hemi testnet's public RPC accepts. At least 1.
    /// Never above `[chain] fee_ceiling_gwei`, the most tip any transaction of the key carries: a
    /// larger value is held to it (said at start), and hash jobs are priced at the tip used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_upload_tip_wei: Option<u64>,
    /// The fixed rung a session transaction moves to on its first escalation trigger, before the
    /// 12.5% replacements (wei; default the plan's 10^7). Never below `pq_upload_tip_wei`, and,
    /// like it, never above the fee ceiling.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_upload_fixed_tip_wei: Option<u64>,
    /// The least an uploader key is topped up at (wei). The floor in force is the larger of this
    /// and twice a worst-case session's cost at the live fees (App. E.2). Default 0.003 ETH.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_uploader_floor_wei: Option<u64>,
    /// What the staked key tops an uploader key up to (wei), or twice a worst-case session's cost
    /// where that is more. Nothing sweeps that ETH back, so two bounds follow from this figure
    /// (the larger of it and `pq_uploader_floor_wei`), whatever fees and balances the RPC reports:
    /// one transfer never brings a key above 4 times it, and a key is sent at most 24 times it in
    /// any 24 hours. The staked key also keeps the gas the fulfils of its held locks need. The
    /// miner pages when one of these stops a top-up (`PQ-TOPUP-LIMIT`, `PQ-TOPUP-CAPPED`,
    /// `PQ-TOPUP-RESERVE`, `PQ-TOPUP-UNSEEN`); raise this to raise both bounds. Default 0.01 ETH.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_uploader_top_up_wei: Option<u64>,
    /// Seconds before the deadline exit's point the withheld final chunk needs to go out at all
    /// (App. E.2 *Final chunk*). Default: max(10 blocks, 2 × the p95 inclusion latency of the last
    /// 20 session transactions) + the 120-s fulfil ladder, i.e. 240 s while transactions land in a
    /// few blocks. Never below 2 blocks + the ladder (144 s), at most [`MAX_FINAL_CHUNK_MARGIN_SECS`]
    /// (a larger value is held to it, said at start);
    /// the claim gate leaves the time above the default in each hash job's window.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_final_chunk_margin_secs: Option<u64>,
}

pub const DEFAULT_PQ_GAS_HEADROOM: f64 = 3.0;
pub const DEFAULT_PQ_L1_FEE_HEADROOM: f64 = 3.0;
pub const DEFAULT_PQ_CLAIM_HOLD_BYTES: u64 = 1_500_000;
pub const DEFAULT_PQ_FULFIL_DA_CAP_BYTES: u64 = 7_113;
/// The lowest priority fee the Hemi testnet's public RPC (chain 743111) accepts, 0.1 gwei: below it
/// a transaction is refused as underpriced. The figure the uploader's default tip was set to; the
/// plan's mainnet start is lower (10^5 wei).
pub const TESTNET_RPC_MIN_TIP_WEI: u64 = 100_000_000;
/// A session transaction's starting tip: [`TESTNET_RPC_MIN_TIP_WEI`].
pub const DEFAULT_PQ_UPLOAD_TIP_WEI: u64 = TESTNET_RPC_MIN_TIP_WEI;
/// The plan's fixed rung, 0.01 gwei (zkminer-chain's `MIN_PRIORITY_FEE_WEI`).
pub const DEFAULT_PQ_UPLOAD_FIXED_TIP_WEI: u64 = 10_000_000;
/// 0.003 ETH: two worst-case sessions' gas limits at a 0.1-gwei tip.
pub const DEFAULT_PQ_UPLOADER_FLOOR_WEI: u64 = 3_000_000_000_000_000;
/// 0.01 ETH.
pub const DEFAULT_PQ_UPLOADER_TOP_UP_WEI: u64 = 10_000_000_000_000_000;
/// The most uploader keys a miner derives.
pub const MAX_PQ_UPLOADER_KEYS: u32 = 64;

/// The most `pq_final_chunk_margin_secs` may be: 15 minutes, above the most the default reaches
/// (2 x a 300 s p95 latency + the 120 s ladder = 720 s).
pub const MAX_FINAL_CHUNK_MARGIN_SECS: u64 = 900;

impl PqConfig {
    pub fn gas_headroom(&self) -> f64 {
        self.pq_gas_headroom.unwrap_or(DEFAULT_PQ_GAS_HEADROOM)
    }

    pub fn l1_fee_headroom(&self) -> f64 {
        self.pq_l1_fee_headroom
            .unwrap_or(DEFAULT_PQ_L1_FEE_HEADROOM)
    }

    pub fn claim_hold_bytes(&self) -> u64 {
        self.pq_claim_hold_bytes
            .unwrap_or(DEFAULT_PQ_CLAIM_HOLD_BYTES)
    }

    pub fn fulfil_da_cap_bytes(&self) -> u64 {
        self.pq_fulfil_da_cap_bytes
            .unwrap_or(DEFAULT_PQ_FULFIL_DA_CAP_BYTES)
    }

    /// The number of uploader keys for a host with `gpus` proving cards (unset: one per card + 1),
    /// held to 1..=[`MAX_PQ_UPLOADER_KEYS`].
    pub fn uploader_keys(&self, gpus: usize) -> u32 {
        self.pq_uploader_keys
            .unwrap_or_else(|| u32::try_from(gpus).unwrap_or(u32::MAX).saturating_add(1))
            .clamp(1, MAX_PQ_UPLOADER_KEYS)
    }

    pub fn upload_tip_wei(&self) -> u64 {
        self.pq_upload_tip_wei
            .unwrap_or(DEFAULT_PQ_UPLOAD_TIP_WEI)
            .max(1)
    }

    pub fn upload_fixed_tip_wei(&self) -> u64 {
        self.pq_upload_fixed_tip_wei
            .unwrap_or(DEFAULT_PQ_UPLOAD_FIXED_TIP_WEI)
    }

    pub fn uploader_floor_wei(&self) -> u64 {
        self.pq_uploader_floor_wei
            .unwrap_or(DEFAULT_PQ_UPLOADER_FLOOR_WEI)
    }

    pub fn uploader_top_up_wei(&self) -> u64 {
        self.pq_uploader_top_up_wei
            .unwrap_or(DEFAULT_PQ_UPLOADER_TOP_UP_WEI)
    }

    /// The configured final-chunk margin, 0 for the plan's rule.
    /// The final chunk's margin as used: at most [`MAX_FINAL_CHUNK_MARGIN_SECS`] (a larger value is
    /// held to it, and said at start: [`Self::final_chunk_margin_warning`]; it never stops a start,
    /// which would leave held locks undriven).
    pub fn final_chunk_margin_secs(&self) -> u64 {
        self.pq_final_chunk_margin_secs
            .unwrap_or(0)
            .min(MAX_FINAL_CHUNK_MARGIN_SECS)
    }

    /// What the start says of a `pq_final_chunk_margin_secs` above [`MAX_FINAL_CHUNK_MARGIN_SECS`].
    pub fn final_chunk_margin_warning(&self) -> Option<String> {
        let m = self.pq_final_chunk_margin_secs?;
        (m > MAX_FINAL_CHUNK_MARGIN_SECS).then(|| {
            format!(
                "[prover] pq_final_chunk_margin_secs = {m} is above the most it may be \
                 ({MAX_FINAL_CHUNK_MARGIN_SECS}): {MAX_FINAL_CHUNK_MARGIN_SECS} is used. Lower it, or \
                 omit it for the default (240 s while transactions land in a few blocks)"
            )
        })
    }

    /// Refuse values out of their ranges (see each key).
    pub fn validate(&self) -> anyhow::Result<()> {
        for (name, h) in [
            ("pq_gas_headroom", self.pq_gas_headroom),
            ("pq_l1_fee_headroom", self.pq_l1_fee_headroom),
        ] {
            if let Some(h) = h {
                if !(h.is_finite() && (1.0..=100.0).contains(&h)) {
                    anyhow::bail!(
                        "prover.{name} must be from 1 to 100 (got {h}): the factor a Keccak STARK \
                         job's modelled on-chain cost is priced at; omit it for the default 3"
                    );
                }
            }
        }
        if self.pq_claim_hold_bytes == Some(0) {
            anyhow::bail!(
                "prover.pq_claim_hold_bytes must be more than 0; omit it for the default 1,500,000"
            );
        }
        if let Some(c) = self.pq_fulfil_da_cap_bytes {
            if !(100..=8_500).contains(&c) {
                anyhow::bail!(
                    "prover.pq_fulfil_da_cap_bytes must be from 100 to 8500 (got {c}); omit it for \
                     the default 7113"
                );
            }
        }
        if let Some(n) = self.pq_uploader_keys {
            if !(1..=MAX_PQ_UPLOADER_KEYS).contains(&n) {
                anyhow::bail!(
                    "prover.pq_uploader_keys must be from 1 to {MAX_PQ_UPLOADER_KEYS} (got {n}); \
                     omit it for one per GPU, plus one"
                );
            }
        }
        if self.pq_upload_tip_wei == Some(0) {
            anyhow::bail!(
                "prover.pq_upload_tip_wei must be at least 1 wei; omit it for the default 0.1 gwei"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The final chunk's margin is at most 15 minutes: a larger one turned the hash jobs the gate
    /// claimed into deadline exits after their sessions were paid. One left in an older config is
    /// held to it, never a refused start (held locks would go undriven).
    #[test]
    fn the_final_chunk_margin_is_bounded() {
        let with = |m| PqConfig {
            pq_final_chunk_margin_secs: Some(m),
            ..PqConfig::default()
        };
        assert!(with(MAX_FINAL_CHUNK_MARGIN_SECS).validate().is_ok());
        assert!(with(MAX_FINAL_CHUNK_MARGIN_SECS)
            .final_chunk_margin_warning()
            .is_none());
        // Above it the start is not refused: the value is held to the bound and said.
        let old = with(1_800);
        assert!(old.validate().is_ok());
        assert_eq!(old.final_chunk_margin_secs(), MAX_FINAL_CHUNK_MARGIN_SECS);
        let w = old.final_chunk_margin_warning().unwrap();
        assert!(w.contains("1800") && w.contains("900 is used"), "{w}");
    }

    #[test]
    fn the_key_count_defaults_to_one_per_card_plus_one() {
        let c = PqConfig::default();
        assert_eq!(c.uploader_keys(0), 1);
        assert_eq!(c.uploader_keys(1), 2);
        assert_eq!(c.uploader_keys(4), 5);
        let c = PqConfig {
            pq_uploader_keys: Some(3),
            ..c
        };
        assert_eq!(c.uploader_keys(8), 3);
        let c = PqConfig {
            pq_uploader_keys: Some(1000),
            ..c
        };
        assert_eq!(c.uploader_keys(1), MAX_PQ_UPLOADER_KEYS);
        assert!(c.validate().is_err());
    }

    #[test]
    fn the_knobs_sit_in_the_prover_table_and_round_trip() {
        let toml_in = "[prover]\nmax_concurrent_proofs = 2\npq_uploader_keys = 3\n\
                       pq_upload_tip_wei = 100000\npq_final_chunk_margin_secs = 300\n\
                       pq_gas_headroom = 1.5\n";
        let c: crate::ZkMinerConfig = toml::from_str(toml_in).unwrap();
        assert_eq!(c.prover.max_concurrent_proofs, 2);
        assert_eq!(c.prover.pq.uploader_keys(8), 3);
        assert_eq!(c.prover.pq.upload_tip_wei(), 100_000);
        assert_eq!(c.prover.pq.final_chunk_margin_secs(), 300);
        assert_eq!(c.prover.pq.gas_headroom(), 1.5);
        // Unset ones keep their defaults.
        assert_eq!(
            c.prover.pq.uploader_top_up_wei(),
            DEFAULT_PQ_UPLOADER_TOP_UP_WEI
        );
        assert_eq!(c.prover.pq.l1_fee_headroom(), DEFAULT_PQ_L1_FEE_HEADROOM);
        let out = toml::to_string(&c).unwrap();
        let back: crate::ZkMinerConfig = toml::from_str(&out).unwrap();
        assert_eq!(back.prover.pq, c.prover.pq);
        assert!(out.contains("pq_uploader_keys = 3"), "{out}");
        assert!(!out.contains("pq_uploader_top_up_wei"), "{out}");
        // A config without any of them reads as the defaults, and none is written.
        let c: crate::ZkMinerConfig = toml::from_str("[prover]\n").unwrap();
        assert_eq!(c.prover.pq, PqConfig::default());
        let written = toml::to_string(&crate::ZkMinerConfig::default()).unwrap();
        assert!(!written.contains("pq_"), "{written}");
    }

    #[test]
    fn uploader_knobs_are_held_to_their_ranges() {
        for bad in [
            PqConfig {
                pq_uploader_keys: Some(0),
                ..Default::default()
            },
            PqConfig {
                pq_upload_tip_wei: Some(0),
                ..Default::default()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        assert!(PqConfig {
            pq_uploader_keys: Some(64),
            pq_upload_tip_wei: Some(100_000),
            ..Default::default()
        }
        .validate()
        .is_ok());
    }
}
