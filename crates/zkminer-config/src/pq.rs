//! The Keccak STARK session uploader's `[prover]` settings (plan risc0-full §7.4, App. E.2): how
//! many uploader keys, their tips, how the staked key funds them, and the final chunk's margin.
//!
//! The plan's figures are mainnet ones; the defaults here are the Hemi testnet's (743111), where the
//! public RPC refuses tips below 0.1 gwei and the L1 data fee is about zero. Each knob says which.

use serde::{Deserialize, Serialize};

/// Flattened into `[prover]`: the keys read `pq_uploader_keys`, `pq_upload_tip_wei`, …
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PqUploadConfig {
    /// How many uploader keys (`keccak256("hemiprove-uploader-v1" ‖ operator key ‖ BE32(i))`, i =
    /// 0..n) carry Keccak STARK sessions, one in-flight session each, so a slow session holds only
    /// its own key's nonces. `0` (the default): one per detected GPU, plus one.
    pub pq_uploader_keys: u32,
    /// The tip a session transaction starts at (wei). The plan's mainnet start is 10^5; the default
    /// here is 10^8 (0.1 gwei), the lowest tip the Hemi testnet's public RPC accepts.
    pub pq_upload_tip_wei: u64,
    /// The fixed rung a session transaction moves to on its first escalation trigger, before the
    /// 12.5% replacements (wei; the plan's 10^7). Never below `pq_upload_tip_wei`.
    pub pq_upload_fixed_tip_wei: u64,
    /// The least an uploader key is topped up at (wei). The floor in force is the larger of this and
    /// twice a worst-case session's cost at the live fees (App. E.2). Default 0.003 ETH.
    pub pq_uploader_floor_wei: u64,
    /// What the staked key tops an uploader key up to (wei): the most it funds one with (unless twice
    /// a worst-case session costs more). Default 0.01 ETH.
    pub pq_uploader_top_up_wei: u64,
    /// Seconds before the deadline exit's point the withheld final chunk needs to go out at all
    /// (App. E.2 *Final chunk*). `0` (the default): max(10 blocks, 2 × the p95 inclusion latency of
    /// the last 20 session transactions) + the 120-s fulfil ladder, i.e. 240 s while transactions
    /// land in a few blocks. Never below 2 blocks + the ladder (144 s).
    pub pq_final_chunk_margin_secs: u64,
}

/// 0.1 gwei.
pub const DEFAULT_PQ_UPLOAD_TIP_WEI: u64 = 100_000_000;
/// The plan's fixed rung, 0.01 gwei (zkminer-chain's `MIN_PRIORITY_FEE_WEI`).
pub const DEFAULT_PQ_UPLOAD_FIXED_TIP_WEI: u64 = 10_000_000;
/// 0.003 ETH: two worst-case sessions' gas limits at a 0.1-gwei tip.
pub const DEFAULT_PQ_UPLOADER_FLOOR_WEI: u64 = 3_000_000_000_000_000;
/// 0.01 ETH.
pub const DEFAULT_PQ_UPLOADER_TOP_UP_WEI: u64 = 10_000_000_000_000_000;
/// The most uploader keys a miner derives.
pub const MAX_PQ_UPLOADER_KEYS: u32 = 64;

impl Default for PqUploadConfig {
    fn default() -> Self {
        Self {
            pq_uploader_keys: 0,
            pq_upload_tip_wei: DEFAULT_PQ_UPLOAD_TIP_WEI,
            pq_upload_fixed_tip_wei: DEFAULT_PQ_UPLOAD_FIXED_TIP_WEI,
            pq_uploader_floor_wei: DEFAULT_PQ_UPLOADER_FLOOR_WEI,
            pq_uploader_top_up_wei: DEFAULT_PQ_UPLOADER_TOP_UP_WEI,
            pq_final_chunk_margin_secs: 0,
        }
    }
}

impl PqUploadConfig {
    /// The number of uploader keys for a host with `gpus` proving cards (`0` = one per card + 1),
    /// held to 1..=[`MAX_PQ_UPLOADER_KEYS`].
    pub fn uploader_keys(&self, gpus: usize) -> u32 {
        let n = match self.pq_uploader_keys {
            0 => u32::try_from(gpus).unwrap_or(u32::MAX).saturating_add(1),
            n => n,
        };
        n.clamp(1, MAX_PQ_UPLOADER_KEYS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_count_defaults_to_one_per_card_plus_one() {
        let c = PqUploadConfig::default();
        assert_eq!(c.uploader_keys(0), 1);
        assert_eq!(c.uploader_keys(1), 2);
        assert_eq!(c.uploader_keys(4), 5);
        let c = PqUploadConfig {
            pq_uploader_keys: 3,
            ..c
        };
        assert_eq!(c.uploader_keys(8), 3);
        let c = PqUploadConfig {
            pq_uploader_keys: 1000,
            ..c
        };
        assert_eq!(c.uploader_keys(1), MAX_PQ_UPLOADER_KEYS);
    }

    #[test]
    fn the_knobs_sit_in_the_prover_table_and_round_trip() {
        let toml_in = "[prover]\nmax_concurrent_proofs = 2\npq_uploader_keys = 3\n\
                       pq_upload_tip_wei = 100000\npq_final_chunk_margin_secs = 300\n";
        let c: crate::ZkMinerConfig = toml::from_str(toml_in).unwrap();
        assert_eq!(c.prover.max_concurrent_proofs, 2);
        assert_eq!(c.prover.pq_upload.pq_uploader_keys, 3);
        assert_eq!(c.prover.pq_upload.pq_upload_tip_wei, 100_000);
        assert_eq!(c.prover.pq_upload.pq_final_chunk_margin_secs, 300);
        // Unset ones keep their defaults.
        assert_eq!(
            c.prover.pq_upload.pq_uploader_top_up_wei,
            DEFAULT_PQ_UPLOADER_TOP_UP_WEI
        );
        let out = toml::to_string(&c).unwrap();
        let back: crate::ZkMinerConfig = toml::from_str(&out).unwrap();
        assert_eq!(back.prover.pq_upload, c.prover.pq_upload);
        assert!(out.contains("pq_uploader_keys = 3"), "{out}");
        // A config without any of them reads as the defaults.
        let c: crate::ZkMinerConfig = toml::from_str("[prover]\n").unwrap();
        assert_eq!(c.prover.pq_upload, PqUploadConfig::default());
    }
}
