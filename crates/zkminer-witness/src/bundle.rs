//! The retention bundle schema (plan §15.1). The store crate owns the on-disk layout; this module
//! owns the record types so the miner, the store and tooling agree on them.

use alloy_primitives::{keccak256, Address, B256};
use serde::{Deserialize, Serialize};

/// The record format this build writes. 3: the record names its job's `proofSystemId` and, for an
/// SP1 job bound by the proof-nonce marker, the nonce it is proven with. 2: `sys_rand_rule`
/// replaced version 1's key fingerprint when the risc0 `sys_rand` seed became a public rule; a
/// version-1 record does not load.
pub const BUNDLE_FORMAT_VERSION: u32 = 3;
/// The older format this build still reads ([`BundleV1::format_defect`]): written only for
/// `risczero.groth16.v1`, so a version-2 record reads as one.
pub const BUNDLE_FORMAT_V2: u32 = 2;

/// `keccak256("risczero.groth16.v1")`: the proof system of every format-2 record (the chain crate's
/// `risc_zero_groth16_v1_id`, which this crate does not depend on).
pub fn risc0_groth16_proof_system_id() -> B256 {
    keccak256("risczero.groth16.v1")
}

/// Per-po2 execution results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Po2Result {
    pub po2: u32,
    /// The journal, hex (at most 32 KiB).
    pub journal_hex: String,
    pub journal_sha256: B256,
    /// Sized cycles in the `maxGuestCycles` unit.
    pub cycles: u64,
    pub exit: GuestExit,
    pub segment_bytes: u64,
}

/// How a guest execution ended (risc0 `ExitCode`); only `Halted(0)` is provable for a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "code", rename_all = "snake_case")]
pub enum GuestExit {
    Halted(u32),
    Paused(u32),
    SystemSplit,
    SessionLimit,
}

/// Everything a lock is proven from (plan §15.1). `W` itself is a separate file (`w.bin`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleV1 {
    pub format_version: u32,
    pub job_id: B256,
    pub descriptor_hash: B256,
    pub prover: Address,
    /// The store version this record is published as (`v<version>/`); checked against the
    /// directory on every read, so a record never passes for another version's.
    pub version: u32,
    /// The full descriptor, ABI-encoded, hex; verified against `descriptor_hash` on read.
    pub descriptor_hex: String,
    pub submit_tx_hash: B256,
    pub prefix: bool,
    pub image_id: B256,
    pub po2_results: Vec<Po2Result>,
    /// `sha256(prefix ‖ W)`: what the prove worker checks its input against.
    pub input_sha256: B256,
    /// `sha256(W)`: what reads of `w.bin` are verified against.
    pub w_sha256: B256,
    pub w_len: u64,
    /// The `sys_rand` rule the executions were seeded by (`sys_rand::rule_id()` of
    /// zkminer-prover-protocol, `SHA-256(SYS_RAND_DOMAIN)`): revalidation executes a bundle
    /// recorded under another rule again rather than prove it as if its journals still held.
    pub sys_rand_rule: B256,
    pub keccak_po2: u32,
    /// Build ids of every worker binary that may prove this bundle.
    pub worker_builds: Vec<String>,
    pub created_at_block: u64,
    pub builder_id: B256,
    pub caller: Address,
    /// Milliseconds one po2's execute took when the bundle was simulated (the execute step's wall
    /// time over its po2s): the prove executes the guest again and replays its segments, so a lock
    /// taken on a retained bundle budgets that time as a fresh simulation would. `None` in a record
    /// written before it was kept; such a bundle is not reused for a new lock.
    #[serde(default)]
    pub execute_ms_per_po2: Option<u64>,
    /// `sha256` of the retained ELF's bytes as the store holds them under `image_id` (verified
    /// against `image_id` when it was retained). A read through the bundle checks the ELF against it,
    /// so proving a held lock needs no image-id derivation. `None` in a record written before it was
    /// kept: the ELF's image id is derived again.
    #[serde(default)]
    pub elf_sha256: Option<B256>,
    /// The job's `proofSystemId` (the descriptor's, recorded so a held lock is proven by the system
    /// it was simulated for without decoding the descriptor first). A format-2 record has none and
    /// reads as `risczero.groth16.v1`.
    #[serde(default = "risc0_groth16_proof_system_id")]
    pub proof_system_id: B256,
    /// For an SP1 job bound by the proof-nonce marker: `getProofNonce(jobId, prover).limbs`, the
    /// argument the prove passes to `with_proof_nonce` (and the nonce word its seal must carry).
    /// `None` for every other job, and in a format-2 record.
    #[serde(default)]
    pub proof_nonce: Option<[u32; 4]>,
    /// For an SP1 job: the cap in proving-cost units its sandboxed execute ran under (the job's
    /// `maxGuestCycles`). The execution before its proof runs under exactly this cap, so a lock is
    /// never refused there for a run the simulation accepted. `None` for a risc0 job (not written),
    /// and in a format-2 record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_guest_cycles: Option<u64>,
    /// For an SP1 job: the execute's measured host peak in bytes (the larger of the launcher's job
    /// or cgroup peak and the worker's report). The prove executes the guest again beside the warm
    /// sp1-gpu-server, so a lock taken on a retained or recovered bundle is charged this as a fresh
    /// simulation's is. `None` for a risc0 job (not written), and in a format-2 record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execute_peak_bytes: Option<u64>,
    /// For an SP1 job: the guest-memory limit (bytes) its sandboxed execute ran under, the prove
    /// workers' `MEMORY_LIMIT` then. The prove executes the guest again under the workers' limit at
    /// that time, which the environment and the host's RAM set: a retained bundle is reused only
    /// while that limit is at least this one (else it is simulated again). `None` for a risc0 job
    /// (not written), and in a format-2 record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_memory_limit: Option<u64>,
}

impl BundleV1 {
    /// Why this record's format is not one this build reads: its `format_version` is neither
    /// [`BUNDLE_FORMAT_VERSION`] nor [`BUNDLE_FORMAT_V2`], or it says 2 but carries what only
    /// format 3 records (another proof system, a nonce). `None`: it reads.
    pub fn format_defect(&self) -> Option<&'static str> {
        match self.format_version {
            BUNDLE_FORMAT_VERSION => None,
            BUNDLE_FORMAT_V2
                if self.proof_system_id == risc0_groth16_proof_system_id()
                    && self.proof_nonce.is_none()
                    && self.max_guest_cycles.is_none()
                    && self.execute_peak_bytes.is_none()
                    && self.guest_memory_limit.is_none() =>
            {
                None
            }
            BUNDLE_FORMAT_V2 => {
                Some("a format-2 record names a proof system, nonce, cap or peak of format 3")
            }
            _ => Some("an unknown record format"),
        }
    }

    /// The po2 result for `po2`, if executed.
    pub fn at(&self, po2: u32) -> Option<&Po2Result> {
        self.po2_results.iter().find(|r| r.po2 == po2)
    }

    /// The prefix the bundle's guest input starts with (`abi.encode(jobId, prover)` for a prefix
    /// job): the one derivation the store's `W` check, the prove dispatch and recovery share.
    pub fn input_prefix(&self) -> Option<[u8; crate::binding::PREFIX_BYTES]> {
        self.prefix
            .then(|| crate::binding::journal_prefix(self.job_id, self.prover))
    }
}

/// The store's identity record (plan §15.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreIdentity {
    pub store_uuid: String,
    pub chain_id: u64,
    pub router: Address,
    pub prover: Address,
}

/// A pin: fsynced before the claim intent is journaled and before the lock transaction is signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinRecord {
    pub job_id: B256,
    pub descriptor_hash: B256,
    pub prover: Address,
    /// The bundle version the lock will prove.
    pub bundle_version: u32,
    pub pinned_at_block: u64,
    /// The pinned version's `input_sha256` (`sha256(prefix ‖ W)`), checked on every read through
    /// the pin.
    pub input_sha256: B256,
    /// `sha256` of the pinned version's `bundle.json` bytes, checked on every read through the pin.
    pub bundle_json_sha256: B256,
    /// The job's `reopenCount` when the pin was taken (the lock instance the claim is for). A read
    /// showing a higher count proves that instance ended, whoever held it. `None` in a pin written
    /// before it was kept.
    #[serde(default)]
    pub reopen_count: Option<u8>,
    /// A block at which the job read Locked by this prover (0 until the claim is confirmed): a read
    /// pinned at or after it that shows another prover proves our lock is gone.
    #[serde(default)]
    pub lock_block: u64,
    /// Chain time (unix seconds) when the pin was taken, for the claim-intent age rule (§15.2: a
    /// claim that provably never landed is judged by chain time). 0 in a pin written before it was
    /// kept.
    #[serde(default)]
    pub pinned_at_unix: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record or pin written before the newer fields existed still reads, with them unset.
    #[test]
    fn older_records_read_with_the_newer_fields_unset() {
        let pin = PinRecord {
            job_id: B256::repeat_byte(1),
            descriptor_hash: B256::repeat_byte(2),
            prover: Address::repeat_byte(3),
            bundle_version: 4,
            pinned_at_block: 5,
            input_sha256: B256::repeat_byte(6),
            bundle_json_sha256: B256::repeat_byte(7),
            reopen_count: Some(1),
            lock_block: 9,
            pinned_at_unix: 10,
        };
        let mut v = serde_json::to_value(&pin).unwrap();
        for k in ["reopen_count", "lock_block", "pinned_at_unix"] {
            v.as_object_mut().unwrap().remove(k);
        }
        let old: PinRecord = serde_json::from_value(v).unwrap();
        assert_eq!(
            old,
            PinRecord {
                reopen_count: None,
                lock_block: 0,
                pinned_at_unix: 0,
                ..pin
            }
        );
    }

    #[test]
    fn the_input_prefix_is_the_journal_prefix_of_a_prefix_job() {
        let b = BundleV1 {
            format_version: BUNDLE_FORMAT_VERSION,
            job_id: B256::repeat_byte(0xaa),
            descriptor_hash: B256::ZERO,
            prover: Address::repeat_byte(0xbb),
            version: 1,
            descriptor_hex: String::new(),
            submit_tx_hash: B256::ZERO,
            prefix: true,
            image_id: B256::ZERO,
            po2_results: Vec::new(),
            input_sha256: B256::ZERO,
            w_sha256: B256::ZERO,
            w_len: 0,
            sys_rand_rule: B256::ZERO,
            keccak_po2: 17,
            worker_builds: Vec::new(),
            created_at_block: 0,
            builder_id: B256::ZERO,
            caller: Address::ZERO,
            execute_ms_per_po2: None,
            elf_sha256: None,
            proof_system_id: risc0_groth16_proof_system_id(),
            proof_nonce: None,
            max_guest_cycles: None,
            execute_peak_bytes: None,
            guest_memory_limit: None,
        };
        assert_eq!(
            b.input_prefix(),
            Some(crate::binding::journal_prefix(b.job_id, b.prover))
        );
        assert_eq!(
            BundleV1 {
                prefix: false,
                ..b.clone()
            }
            .input_prefix(),
            None
        );
        let mut v = serde_json::to_value(&b).unwrap();
        v.as_object_mut().unwrap().remove("execute_ms_per_po2");
        v.as_object_mut().unwrap().remove("elf_sha256");
        assert_eq!(serde_json::from_value::<BundleV1>(v).unwrap(), b);
    }

    fn record(format_version: u32) -> BundleV1 {
        BundleV1 {
            format_version,
            job_id: B256::repeat_byte(0xaa),
            descriptor_hash: B256::repeat_byte(1),
            prover: Address::repeat_byte(0xbb),
            version: 2,
            descriptor_hex: "00".into(),
            submit_tx_hash: B256::repeat_byte(2),
            prefix: false,
            image_id: B256::repeat_byte(3),
            po2_results: Vec::new(),
            input_sha256: B256::repeat_byte(4),
            w_sha256: B256::repeat_byte(5),
            w_len: 6,
            sys_rand_rule: B256::repeat_byte(7),
            keccak_po2: 17,
            worker_builds: vec!["risc0 3.0".into()],
            created_at_block: 8,
            builder_id: B256::repeat_byte(9),
            caller: Address::repeat_byte(10),
            execute_ms_per_po2: Some(11),
            elf_sha256: Some(B256::repeat_byte(12)),
            proof_system_id: risc0_groth16_proof_system_id(),
            proof_nonce: None,
            max_guest_cycles: None,
            execute_peak_bytes: None,
            guest_memory_limit: None,
        }
    }

    /// A format-2 record (written before the proof system was recorded) reads as risc0 Groth16
    /// with no nonce, exactly as it was proven before.
    #[test]
    fn a_format_2_record_reads_as_risc0_groth16() {
        let v2 = record(BUNDLE_FORMAT_V2);
        let mut v = serde_json::to_value(&v2).unwrap();
        v.as_object_mut().unwrap().remove("proof_system_id");
        v.as_object_mut().unwrap().remove("proof_nonce");
        let read: BundleV1 = serde_json::from_value(v).unwrap();
        assert_eq!(read, v2);
        assert_eq!(read.proof_system_id, risc0_groth16_proof_system_id());
        assert_eq!(read.proof_nonce, None);
        assert_eq!(read.format_defect(), None);
        // A risc0 record writes neither SP1 field: its JSON is what it was before they existed.
        let json = serde_json::to_value(&v2).unwrap();
        assert!(json.get("max_guest_cycles").is_none() && json.get("execute_peak_bytes").is_none());
        assert!(json.get("guest_memory_limit").is_none());
        assert_eq!(
            risc0_groth16_proof_system_id(),
            alloy_primitives::b256!(
                "f8fe527fde36a1f428dcd6b89b775a345a829f12ff8f54ba488149a8dc3960c5"
            )
        );
    }

    /// Format 3 carries the proof system and the nonce through a round trip; format 2 cannot
    /// claim them, and other formats do not read.
    #[test]
    fn only_format_3_names_another_proof_system_or_a_nonce() {
        let mut v3 = record(BUNDLE_FORMAT_VERSION);
        v3.proof_system_id = keccak256("sp1.groth16.v1");
        v3.proof_nonce = Some([1, 2, 3, 0x3fff_ffff]);
        v3.max_guest_cycles = Some(3 << 30);
        v3.execute_peak_bytes = Some(5 << 30);
        v3.guest_memory_limit = Some(24 << 30);
        let back: BundleV1 = serde_json::from_slice(&serde_json::to_vec(&v3).unwrap()).unwrap();
        assert_eq!(back, v3);
        assert_eq!(back.format_defect(), None);

        let v2 = BundleV1 {
            format_version: BUNDLE_FORMAT_V2,
            ..v3.clone()
        };
        assert!(v2.format_defect().is_some());
        let v2_nonce = BundleV1 {
            proof_system_id: risc0_groth16_proof_system_id(),
            ..v2.clone()
        };
        assert!(v2_nonce.format_defect().is_some());
        let v2_cap = BundleV1 {
            proof_system_id: risc0_groth16_proof_system_id(),
            proof_nonce: None,
            execute_peak_bytes: None,
            guest_memory_limit: None,
            ..v2.clone()
        };
        assert!(v2_cap.format_defect().is_some());
        let v2_limit = BundleV1 {
            max_guest_cycles: None,
            ..v2_cap.clone()
        };
        assert_eq!(v2_limit.format_defect(), None);
        assert!(BundleV1 {
            guest_memory_limit: Some(1),
            ..v2_limit
        }
        .format_defect()
        .is_some());
        for f in [1, 4] {
            assert!(record(f).format_defect().is_some(), "format {f}");
        }
    }
}
