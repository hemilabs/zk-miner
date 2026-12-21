//! The router's journal binding (handoff §8), mirrored so a job is checked BEFORE it is claimed.
//!
//! `HemiProveFulfill._checkBinding` runs on every fulfil path before the verifier: a journal that
//! does not satisfy the job's `expectedJournalHash` / `journalFields` reverts `JournalMismatch` (or
//! `JournalPrefixMismatch`) after we have locked collateral, and the lock then ends in a release
//! penalty. The binding is a pure function of the descriptor and the journal, and the journal is a
//! deterministic function of (ELF, input), so the pre-claim measurement decides it exactly.
//!
//! This mirrors the Solidity line for line (hemiprove-contracts 3bc441d, the deployed 8e1808b,
//! `src/core/HemiProveFulfill.sol` `_checkBinding`):
//! - slot 0 of `journalFields` may hold a marker. `0xffffffff` (journal prefix) requires
//!   `journal[0:64] == jobId ‖ uint256(prover)` and moves the statement check to `journal[64:]`;
//!   `0xfffffffe` (SP1 proof nonce) is a check on the SEAL: [`check_journal_binding`], which sees
//!   only the journal, refuses a job carrying it (`NonceUnchecked`) rather than pass it;
//!   [`check_statement_binding`] checks the statement (the whole journal) and leaves the seal to
//!   [`check_sp1_seal`]. Slot 0 is then cleared before the mode is chosen.
//! - `expectedJournalHash == 0` is NONE: nothing to check.
//! - the remaining `journalFields == 0` is FULL: `keccak256(abi.encode(JOURNAL_PREDICATE_DOMAIN_V1,
//!   proofSystemId, programId, journal))`.
//! - otherwise FIELDS: plain `keccak256` of the used slots' ranges in slot order, or 0 when a used
//!   range ends past the journal (a mismatch, never a truncation).

use alloy::primitives::{b256, keccak256, Address, B256};
use zkminer_contracts::bindings::JobDescriptor;

/// `keccak256("HemiProve.JournalPredicate.v1")`.
pub const JOURNAL_PREDICATE_DOMAIN_V1: B256 =
    b256!("8fc1eec9ac3fed1ebf9116804d90a1da182248d5fcdc1edcc673416bf4231898");
/// `journalFields` slot 0: the journal must begin with `abi.encode(jobId, prover)`.
pub const JOURNAL_PREFIX_MARKER: u32 = 0xffff_ffff;
/// `journalFields` slot 0: the SP1 seal's nonce word must equal `getProofNonce(jobId, prover)`.
pub const PROOF_NONCE_MARKER: u32 = 0xffff_fffe;
/// Length of the journal prefix, `abi.encode(bytes32 jobId, address prover)`.
pub const JOURNAL_PREFIX_BYTES: usize = 64;

/// Why a journal does not satisfy a job's binding, as the router would revert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindingMismatch {
    /// `JournalPrefixMismatch(jobId, prover)`: the journal does not begin with `jobId ‖ prover`.
    Prefix,
    /// `JournalMismatch(expected, computed)`.
    Journal { expected: B256, computed: B256 },
    /// The SP1 proof-nonce marker binds the seal (`ProofNonceMismatch`), which this check does not
    /// see: not satisfied as far as it can tell.
    NonceUnchecked,
}

impl std::fmt::Display for BindingMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BindingMismatch::Prefix => write!(f, "JournalPrefixMismatch"),
            BindingMismatch::NonceUnchecked => write!(f, "the SP1 proof nonce is not checked here"),
            BindingMismatch::Journal { expected, computed } => {
                write!(
                    f,
                    "JournalMismatch(expected {expected}, computed {computed})"
                )
            }
        }
    }
}

/// The marker in slot 0 of `journalFields`, if any.
pub fn marker(journal_fields: B256) -> Option<u32> {
    let slot0 = u32::from_be_bytes(journal_fields.0[..4].try_into().unwrap());
    (slot0 >= PROOF_NONCE_MARKER).then_some(slot0)
}

/// The FULL statement hash: `keccak256(abi.encode(JOURNAL_PREDICATE_DOMAIN_V1, proofSystemId,
/// programId, journal))`, `journal` encoded as dynamic `bytes`.
pub fn full_hash(proof_system_id: B256, program_id: B256, journal: &[u8]) -> B256 {
    let padded = journal.len().div_ceil(32) * 32;
    let mut enc = Vec::with_capacity(5 * 32 + padded);
    enc.extend_from_slice(JOURNAL_PREDICATE_DOMAIN_V1.as_slice());
    enc.extend_from_slice(proof_system_id.as_slice());
    enc.extend_from_slice(program_id.as_slice());
    // Head word of the dynamic argument: its offset, after the four head words.
    enc.extend_from_slice(B256::left_padding_from(&[0x80]).as_slice());
    enc.extend_from_slice(
        B256::left_padding_from(&(journal.len() as u64).to_be_bytes()).as_slice(),
    );
    enc.extend_from_slice(journal);
    enc.resize(5 * 32 + padded, 0);
    keccak256(&enc)
}

/// The FIELDS hash of `journal` under `fields` (`_journalFieldsHash`): the plain `keccak256` of the
/// used slots' ranges concatenated in slot order, or `B256::ZERO` when a used range ends past the
/// journal. A slot is `(uint16 offset << 16) | uint16 length`, slot 0 the top 32 bits; length 0 is
/// unused.
pub fn fields_hash(journal: &[u8], fields: B256) -> B256 {
    let mut buf = Vec::new();
    for slot in fields.0.chunks_exact(4) {
        let off = u16::from_be_bytes([slot[0], slot[1]]) as usize;
        let len = u16::from_be_bytes([slot[2], slot[3]]) as usize;
        if len == 0 {
            continue;
        }
        if off + len > journal.len() {
            return B256::ZERO;
        }
        buf.extend_from_slice(&journal[off..off + len]);
    }
    keccak256(&buf)
}

/// Does `journal` satisfy `d`'s binding for job `job_id` locked by `prover`? Mirrors the router's
/// `_checkBinding`. The SP1 proof-nonce marker binds the seal, not the journal, so a job carrying it
/// is never reported satisfied (`NonceUnchecked`): a caller that also checks the seal uses
/// [`check_statement_binding`] and [`check_sp1_seal`].
pub fn check_journal_binding(
    d: &JobDescriptor,
    journal: &[u8],
    job_id: B256,
    prover: Address,
) -> Result<(), BindingMismatch> {
    if marker(d.journalFields) == Some(PROOF_NONCE_MARKER) {
        return Err(BindingMismatch::NonceUnchecked);
    }
    check_statement_binding(d, journal, job_id, prover)
}

/// The journal's part of the router's `_checkBinding`: the journal-prefix marker and the statement
/// binding. Under the SP1 proof-nonce marker the statement is the whole journal (FULL and FIELDS
/// apply to all of it) and the nonce word of the seal is NOT checked here: a caller serving such a
/// job must also hold its seal to [`check_sp1_seal`] with [`proof_nonce`] before it is sent.
pub fn check_statement_binding(
    d: &JobDescriptor,
    journal: &[u8],
    job_id: B256,
    prover: Address,
) -> Result<(), BindingMismatch> {
    let mut fields = d.journalFields;
    let mut statement = journal;
    if let Some(m) = marker(fields) {
        fields.0[..4].fill(0);
        if m == JOURNAL_PREFIX_MARKER {
            if journal.len() < JOURNAL_PREFIX_BYTES
                || journal[..32] != job_id.0
                || journal[32..64] != B256::left_padding_from(prover.as_slice()).0
            {
                return Err(BindingMismatch::Prefix);
            }
            statement = &journal[JOURNAL_PREFIX_BYTES..];
        }
    }
    let expected = d.expectedJournalHash;
    if expected == B256::ZERO {
        return Ok(());
    }
    let computed = if fields == B256::ZERO {
        full_hash(d.proofSystemId, d.programId, statement)
    } else {
        fields_hash(statement, fields)
    };
    if computed == expected {
        Ok(())
    } else {
        Err(BindingMismatch::Journal { expected, computed })
    }
}

/// An SP1 Groth16 seal as the router receives it (SP1 circuit v6): the verifier hash's first 4
/// bytes, the exit code, the vk root and the proof nonce (32 bytes each), then the 256-byte proof.
pub const SP1_GROTH16_SEAL_BYTES: usize = 4 + 3 * 32 + 256;
/// Where the nonce word sits in an SP1 seal (`proofBytes[68:100]`, either wrapper).
pub const SP1_SEAL_NONCE_RANGE: std::ops::Range<usize> = 68..100;

/// Why an SP1 Groth16 seal would not settle its job: the verifier would revert on its shape, or the
/// router `ProofNonceMismatch` on its nonce word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sp1SealMismatch {
    /// Not `SP1_GROTH16_SEAL_BYTES` long.
    Length(usize),
    /// Its first 4 bytes are not the circuit v6.1.0 Groth16 verifier hash's.
    Prefix([u8; 4]),
    /// `ProofNonceMismatch(expected, actual)`.
    Nonce {
        expected: alloy::primitives::U256,
        actual: alloy::primitives::U256,
    },
}

impl std::fmt::Display for Sp1SealMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Sp1SealMismatch::Length(n) => write!(
                f,
                "a {n}-byte seal, not an SP1 Groth16 seal ({SP1_GROTH16_SEAL_BYTES} bytes)"
            ),
            Sp1SealMismatch::Prefix(p) => write!(
                f,
                "a seal prefixed 0x{}, not the circuit v6.1.0 Groth16 verifier's",
                alloy::hex::encode(p)
            ),
            Sp1SealMismatch::Nonce { expected, actual } => {
                write!(
                    f,
                    "ProofNonceMismatch(expected {expected}, actual {actual})"
                )
            }
        }
    }
}

/// Would `seal` settle an SP1 Groth16 job? Its length and prefix are the circuit v6.1.0 Groth16
/// verifier's, and, for a job with the proof-nonce marker (`nonce`: its [`proof_nonce`]), its nonce
/// word `seal[68..100]` equals the nonce, as the router checks before the verifier. `nonce` `None`:
/// the job has no nonce marker, and the word is not looked at.
pub fn check_sp1_seal(
    seal: &[u8],
    nonce: Option<alloy::primitives::U256>,
) -> Result<(), Sp1SealMismatch> {
    if seal.len() != SP1_GROTH16_SEAL_BYTES {
        return Err(Sp1SealMismatch::Length(seal.len()));
    }
    let h = crate::deployment::pins::SP1_V6_1_0_GROTH16_VERIFIER_HASH;
    let prefix: [u8; 4] = seal[..4].try_into().unwrap();
    if prefix != [h[0], h[1], h[2], h[3]] {
        return Err(Sp1SealMismatch::Prefix(prefix));
    }
    if let Some(expected) = nonce {
        let actual = alloy::primitives::U256::from_be_slice(&seal[SP1_SEAL_NONCE_RANGE]);
        if actual != expected {
            return Err(Sp1SealMismatch::Nonce { expected, actual });
        }
    }
    Ok(())
}

/// The nonce `limbs` stand for (`Σ limb_i << 31 (3 - i)`, SP1's packing): what the router computes
/// from them in `getProofNonce`, and what a seal proven with `with_proof_nonce(limbs)` carries.
pub fn nonce_of_limbs(limbs: [u32; 4]) -> alloy::primitives::U256 {
    use alloy::primitives::U256;
    limbs.iter().enumerate().fold(U256::ZERO, |n, (i, l)| {
        n | (U256::from(*l) << (31 * (3 - i)))
    })
}

/// `keccak256("HemiProve.ProofBinding.v1")`.
pub const PROOF_BINDING_DOMAIN_V1: B256 =
    b256!("d9d0b06eb5709bf8ec053d0c242bcb55e68556ff65978aa7ecadc92fd79cde4a");

/// The SP1 proof nonce of `job_id` locked by `prover` on `router` (handoff §8; the router's pure
/// view `getProofNonce`): `B = keccak256(abi.encode(DOMAIN, chainid, router, jobId, prover))`,
/// `limb_i = (B >> (96 - 32 i)) & 0x3fffffff`, `nonce = Σ limb_i << (31 (3 - i))`. `router` is the
/// router PROXY's address. The limbs are what a nonce-marker job is proven with, the nonce what its
/// seal's word (`seal[68..100]`) is held to ([`check_sp1_seal`]).
pub fn proof_nonce(
    chain_id: u64,
    router: Address,
    job_id: B256,
    prover: Address,
) -> (alloy::primitives::U256, [u32; 4]) {
    use alloy::primitives::U256;
    use alloy::sol_types::SolValue;
    let b = keccak256(
        (
            PROOF_BINDING_DOMAIN_V1,
            U256::from(chain_id),
            router,
            job_id,
            prover,
        )
            .abi_encode_params(),
    );
    let b = U256::from_be_bytes(b.0);
    let mut limbs = [0u32; 4];
    let mut nonce = U256::ZERO;
    for (i, limb) in limbs.iter_mut().enumerate() {
        *limb = ((b >> (96 - 32 * i)) & U256::from(0x3fff_ffffu32)).to::<u32>();
        nonce |= U256::from(*limb) << (31 * (3 - i));
    }
    (nonce, limbs)
}

#[cfg(test)]
mod tests {
    /// Handoff §8's test vector (chain 743111, router 0x1111…, jobId 0x2222…, prover 0x3333…),
    /// and three vectors read from the live 2026-11-16 router's `getProofNonce` on 2026-11-17
    /// (router 0xD931…Ed58, block ~7234362): the derivation matches the deployed code.
    #[test]
    fn the_proof_nonce_matches_the_handoff_vector_and_the_live_router() {
        use alloy::primitives::{address, U256};
        let job = B256::repeat_byte(0x22);
        let prover = Address::repeat_byte(0x33);
        let (n, l) = super::proof_nonce(743111, Address::repeat_byte(0x11), job, prover);
        assert_eq!(l, [0x18d1097b, 0x28ce9cf6, 0x1e4353ab, 0x166b4653]);
        assert_eq!(n, U256::from(0x31a212f6a33a73d8f21a9d5966b4653u128));
        let live = address!("D931725db336B57dBB9A3123F2238A4FE3c6Ed58");
        let aa = Address::left_padding_from(&[0xaa]);
        for (job, prover, nonce, limbs) in [
            (
                job,
                prover,
                8157429966494166312767719768175514302u128,
                [823689931, 469517864, 201939907, 12948158],
            ),
            (
                job,
                aa,
                6238643415755799344764758572637723246,
                [629942002, 461581846, 743445732, 599890542],
            ),
            (
                keccak256("b"),
                aa,
                8640352386461366598656625975475374548,
                [872452634, 518816459, 157039485, 198773204],
            ),
        ] {
            assert_eq!(
                super::proof_nonce(743111, live, job, prover),
                (U256::from(nonce), limbs)
            );
        }
        assert_eq!(
            super::PROOF_BINDING_DOMAIN_V1,
            keccak256("HemiProve.ProofBinding.v1")
        );
    }

    use super::*;
    use alloy::primitives::address;

    // The contract suite's real RISC Zero receipt (test/fixtures/RiscZeroTestReceipt.sol): journal
    // "zkpool e2e test" under its image id.
    const JOURNAL: &[u8] = b"zkpool e2e test";
    const IMAGE_ID: B256 =
        b256!("bc93ea63d7adda6b4e2f0f930c2c9fe53d57e8f4add5aa81af2373949517edfe");

    fn slots(s: &[u32]) -> B256 {
        let mut w = B256::ZERO;
        for (i, v) in s.iter().enumerate() {
            w.0[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
        }
        w
    }

    fn desc(expected: B256, fields: B256) -> JobDescriptor {
        JobDescriptor {
            programId: IMAGE_ID,
            proofSystemId: crate::auction::risc_zero_groth16_v1_id(),
            callbackContract: Address::ZERO,
            assignedProver: Address::ZERO,
            tag: B256::ZERO,
            inputData: Default::default(),
            callbackExtraData: Default::default(),
            extraVerifierData: Default::default(),
            expectedJournalHash: expected,
            journalFields: fields,
        }
    }

    const JOB: B256 = b256!("2222222222222222222222222222222222222222222222222222222222222222");
    const PROVER: Address = address!("3333333333333333333333333333333333333333");

    fn prefixed(statement: &[u8]) -> Vec<u8> {
        let mut j = JOB.to_vec();
        j.extend_from_slice(&B256::left_padding_from(PROVER.as_slice()).0);
        j.extend_from_slice(statement);
        j
    }

    #[test]
    fn domain_is_the_keccak_of_its_tag() {
        assert_eq!(
            JOURNAL_PREDICATE_DOMAIN_V1,
            keccak256("HemiProve.JournalPredicate.v1")
        );
    }

    // Expected values from `cast keccak $(cast abi-encode "f(bytes32,bytes32,bytes32,bytes)" ...)`.
    #[test]
    fn full_hash_matches_solidity_abi_encode() {
        let ps = crate::auction::risc_zero_groth16_v1_id();
        assert_eq!(
            ps,
            b256!("f8fe527fde36a1f428dcd6b89b775a345a829f12ff8f54ba488149a8dc3960c5")
        );
        assert_eq!(
            full_hash(ps, IMAGE_ID, JOURNAL),
            b256!("9ae65eff5da6fdb352555713541992128e277bf5312518474d899fe2effe13b8")
        );
        assert_eq!(
            full_hash(ps, IMAGE_ID, &[]),
            b256!("3e46812c126ac848216cfb28de779bf0d54c51a9d137d622dff4fec92c733a0a")
        );
        let j33: Vec<u8> = (0u8..33).collect();
        assert_eq!(
            full_hash(ps, IMAGE_ID, &j33),
            b256!("686cc68d740711aa83aa9c7f5952c7c4e92c779668080770f1492b88af44a21f")
        );
    }

    #[test]
    fn full_hash_agrees_with_alloy_abi_encode_params() {
        use alloy::sol_types::SolValue;
        let ps = crate::auction::risc_zero_groth16_v1_id();
        for len in [0usize, 1, 31, 32, 33, 64, 100] {
            let j: Vec<u8> = (0..len).map(|i| i as u8 ^ 0x5a).collect();
            let enc = (
                JOURNAL_PREDICATE_DOMAIN_V1,
                ps,
                IMAGE_ID,
                alloy::primitives::Bytes::from(j.clone()),
            )
                .abi_encode_params();
            assert_eq!(full_hash(ps, IMAGE_ID, &j), keccak256(&enc), "len {len}");
        }
    }

    #[test]
    fn fields_hash_follows_slot_order_and_allows_overlap() {
        // "zkpool " = bytes 0..7.
        assert_eq!(
            fields_hash(JOURNAL, slots(&[7])),
            b256!("84773cd7dcc845cbacc63f7800da89ac53d6c63725f155d2ac301f3b63adf84f")
        );
        // "e2e test" (7..15) then "pool" (2..6): out of order, overlapping, an unused slot between.
        assert_eq!(
            fields_hash(JOURNAL, slots(&[(7 << 16) | 8, 0x1234_0000, (2 << 16) | 4])),
            b256!("97f1540fc026c8e5464ad9bbafc0c371fad1c39a8e69815a294b5af8cfd73983")
        );
    }

    #[test]
    fn a_field_past_the_journal_is_zero_not_a_truncation() {
        assert_eq!(fields_hash(JOURNAL, slots(&[(8 << 16) | 8])), B256::ZERO);
        assert_ne!(fields_hash(JOURNAL, slots(&[(7 << 16) | 8])), B256::ZERO);
        assert_eq!(fields_hash(JOURNAL, slots(&[0xffff_ffff])), B256::ZERO);
    }

    #[test]
    fn full_and_fields_jobs_are_checked() {
        let full = full_hash(crate::auction::risc_zero_groth16_v1_id(), IMAGE_ID, JOURNAL);
        assert_eq!(
            check_journal_binding(&desc(full, B256::ZERO), JOURNAL, JOB, PROVER),
            Ok(())
        );
        let err = check_journal_binding(&desc(full, B256::ZERO), b"zkpool e2e tesT", JOB, PROVER);
        assert!(matches!(err, Err(BindingMismatch::Journal { expected, .. }) if expected == full));

        let f = slots(&[7]);
        let h = fields_hash(JOURNAL, f);
        assert_eq!(
            check_journal_binding(&desc(h, f), JOURNAL, JOB, PROVER),
            Ok(())
        );
        // The result bytes are free under FIELDS.
        assert_eq!(
            check_journal_binding(&desc(h, f), b"zkpool other", JOB, PROVER),
            Ok(())
        );
        assert_eq!(
            check_journal_binding(&desc(h, f), b"zkpo", JOB, PROVER),
            Err(BindingMismatch::Journal {
                expected: h,
                computed: B256::ZERO
            })
        );
    }

    #[test]
    fn the_full_hash_binds_the_proof_system_and_program() {
        let full = full_hash(crate::auction::risc_zero_groth16_v1_id(), IMAGE_ID, JOURNAL);
        let mut d = desc(full, B256::ZERO);
        d.proofSystemId = crate::auction::sp1_groth16_v1_id();
        assert!(check_journal_binding(&d, JOURNAL, JOB, PROVER).is_err());
        let mut d = desc(full, B256::ZERO);
        d.programId = B256::repeat_byte(1);
        assert!(check_journal_binding(&d, JOURNAL, JOB, PROVER).is_err());
    }

    #[test]
    fn none_checks_nothing() {
        assert_eq!(
            check_journal_binding(&desc(B256::ZERO, B256::ZERO), b"", JOB, PROVER),
            Ok(())
        );
    }

    #[test]
    fn the_prefix_marker_binds_job_and_prover_and_shifts_the_statement() {
        let statement = JOURNAL;
        let full = full_hash(
            crate::auction::risc_zero_groth16_v1_id(),
            IMAGE_ID,
            statement,
        );
        let d = desc(full, slots(&[JOURNAL_PREFIX_MARKER]));
        assert_eq!(
            check_journal_binding(&d, &prefixed(statement), JOB, PROVER),
            Ok(())
        );
        // Another prover, another job, a short journal, or dirty high bytes in the prover word.
        let other = address!("4444444444444444444444444444444444444444");
        assert_eq!(
            check_journal_binding(&d, &prefixed(statement), JOB, other),
            Err(BindingMismatch::Prefix)
        );
        assert_eq!(
            check_journal_binding(&d, &prefixed(statement), B256::repeat_byte(9), PROVER),
            Err(BindingMismatch::Prefix)
        );
        assert_eq!(
            check_journal_binding(&d, &prefixed(statement)[..63], JOB, PROVER),
            Err(BindingMismatch::Prefix)
        );
        let mut dirty = prefixed(statement);
        dirty[32] = 1;
        assert_eq!(
            check_journal_binding(&d, &dirty, JOB, PROVER),
            Err(BindingMismatch::Prefix)
        );
        // The bare statement (no prefix) is refused.
        assert!(check_journal_binding(&d, statement, JOB, PROVER).is_err());

        // FIELDS under the marker: ranges in slots 1..7, offsets counted from byte 64.
        let f = slots(&[JOURNAL_PREFIX_MARKER, 7]);
        let h = fields_hash(statement, slots(&[7]));
        assert_eq!(
            check_journal_binding(&desc(h, f), &prefixed(statement), JOB, PROVER),
            Ok(())
        );
    }

    #[test]
    fn the_nonce_marker_is_never_reported_satisfied() {
        // The journal would satisfy the statement binding, but the nonce lives in the seal.
        let full = full_hash(crate::auction::risc_zero_groth16_v1_id(), IMAGE_ID, JOURNAL);
        let d = desc(full, slots(&[PROOF_NONCE_MARKER]));
        assert_eq!(
            check_journal_binding(&d, JOURNAL, JOB, PROVER),
            Err(BindingMismatch::NonceUnchecked)
        );
        let none = desc(B256::ZERO, slots(&[PROOF_NONCE_MARKER]));
        assert_eq!(
            check_journal_binding(&none, JOURNAL, JOB, PROVER),
            Err(BindingMismatch::NonceUnchecked)
        );
    }

    /// Under the nonce marker the statement is the whole journal: FULL and FIELDS apply to all of
    /// it (FIELDS offsets from byte 0), NONE checks nothing, and the journal check alone still
    /// never reports the job satisfied.
    #[test]
    fn under_the_nonce_marker_the_statement_is_the_whole_journal() {
        let ps = crate::auction::sp1_groth16_v1_id();
        let full = full_hash(ps, IMAGE_ID, JOURNAL);
        let mut d = desc(full, slots(&[PROOF_NONCE_MARKER]));
        d.proofSystemId = ps;
        assert_eq!(check_statement_binding(&d, JOURNAL, JOB, PROVER), Ok(()));
        assert!(matches!(
            check_statement_binding(&d, b"zkpool e2e tesT", JOB, PROVER),
            Err(BindingMismatch::Journal { .. })
        ));
        // A prefix in front is not skipped: it is part of the statement.
        assert!(check_statement_binding(&d, &prefixed(JOURNAL), JOB, PROVER).is_err());
        assert_eq!(
            check_journal_binding(&d, JOURNAL, JOB, PROVER),
            Err(BindingMismatch::NonceUnchecked)
        );

        // FIELDS in slots 1..7, offsets from byte 0 of the journal.
        let f = slots(&[PROOF_NONCE_MARKER, 7]);
        let mut d = desc(fields_hash(JOURNAL, slots(&[7])), f);
        d.proofSystemId = ps;
        assert_eq!(check_statement_binding(&d, JOURNAL, JOB, PROVER), Ok(()));
        assert_eq!(
            check_statement_binding(&d, b"zkpool other", JOB, PROVER),
            Ok(())
        );
        assert!(check_statement_binding(&d, b"zkpoo", JOB, PROVER).is_err());

        let none = desc(B256::ZERO, slots(&[PROOF_NONCE_MARKER]));
        assert_eq!(check_statement_binding(&none, b"", JOB, PROVER), Ok(()));
        // Without a marker, the statement check is the journal check.
        let f = desc(full_hash(ps, IMAGE_ID, JOURNAL), B256::ZERO);
        assert_eq!(
            check_statement_binding(&f, JOURNAL, JOB, PROVER),
            check_journal_binding(&f, JOURNAL, JOB, PROVER)
        );
    }

    fn sp1_seal(nonce: alloy::primitives::U256) -> Vec<u8> {
        let h = crate::deployment::pins::SP1_V6_1_0_GROTH16_VERIFIER_HASH;
        let mut seal = vec![0x5a; SP1_GROTH16_SEAL_BYTES];
        seal[..4].copy_from_slice(&h[..4]);
        seal[SP1_SEAL_NONCE_RANGE].copy_from_slice(&nonce.to_be_bytes::<32>());
        seal
    }

    /// The nonce word of the handoff vector's job: a seal carrying it passes, one carrying another
    /// job's or prover's nonce is `ProofNonceMismatch` with both values, and a seal of another shape
    /// is refused before its word is read.
    #[test]
    fn an_sp1_seal_carries_its_jobs_nonce() {
        use alloy::primitives::U256;
        let router = Address::repeat_byte(0x11);
        let (nonce, limbs) = proof_nonce(743111, router, JOB, PROVER);
        assert_eq!(nonce, U256::from(0x31a212f6a33a73d8f21a9d5966b4653u128));
        assert_eq!(nonce_of_limbs(limbs), nonce);
        let seal = sp1_seal(nonce);
        assert_eq!(check_sp1_seal(&seal, Some(nonce)), Ok(()));
        // No nonce marker: the word is not looked at.
        assert_eq!(check_sp1_seal(&sp1_seal(U256::ZERO), None), Ok(()));

        let (other, _) = proof_nonce(
            743111,
            router,
            JOB,
            address!("4444444444444444444444444444444444444444"),
        );
        assert_eq!(
            check_sp1_seal(&sp1_seal(other), Some(nonce)),
            Err(Sp1SealMismatch::Nonce {
                expected: nonce,
                actual: other
            })
        );
        let (other_job, _) = proof_nonce(743111, router, B256::repeat_byte(9), PROVER);
        assert!(check_sp1_seal(&sp1_seal(other_job), Some(nonce)).is_err());
        // Another chain or router is another nonce.
        assert_ne!(proof_nonce(1, router, JOB, PROVER).0, nonce);
        assert_ne!(
            proof_nonce(743111, Address::repeat_byte(0x12), JOB, PROVER).0,
            nonce
        );

        assert_eq!(
            check_sp1_seal(&seal[..SP1_GROTH16_SEAL_BYTES - 1], Some(nonce)),
            Err(Sp1SealMismatch::Length(SP1_GROTH16_SEAL_BYTES - 1))
        );
        let mut risc0 = seal.clone();
        risc0[..4].copy_from_slice(&[0x73, 0xc4, 0x57, 0xba]);
        assert!(matches!(
            check_sp1_seal(&risc0, Some(nonce)),
            Err(Sp1SealMismatch::Prefix(_))
        ));
    }

    /// The limbs' packing agrees with every vector the live router answered.
    #[test]
    fn nonce_limbs_pack_as_sp1_packs_them() {
        use alloy::primitives::U256;
        for (nonce, limbs) in [
            (
                8157429966494166312767719768175514302u128,
                [823689931, 469517864, 201939907, 12948158],
            ),
            (
                6238643415755799344764758572637723246,
                [629942002, 461581846, 743445732, 599890542],
            ),
            (
                8640352386461366598656625975475374548,
                [872452634, 518816459, 157039485, 198773204],
            ),
        ] {
            assert_eq!(nonce_of_limbs(limbs), U256::from(nonce));
        }
    }

    #[test]
    fn a_field_under_the_prefix_is_bounded_by_the_narrowed_journal() {
        // 15 statement bytes after the prefix: offset 8 + length 8 ends at 16, past the statement,
        // although it is well inside the whole 79-byte journal.
        let f = slots(&[JOURNAL_PREFIX_MARKER, (8 << 16) | 8]);
        let d = desc(B256::repeat_byte(1), f);
        assert_eq!(
            check_journal_binding(&d, &prefixed(JOURNAL), JOB, PROVER),
            Err(BindingMismatch::Journal {
                expected: B256::repeat_byte(1),
                computed: B256::ZERO
            })
        );
    }

    #[test]
    fn markers_are_only_the_two_top_values() {
        assert_eq!(marker(slots(&[0xffff_ffff])), Some(JOURNAL_PREFIX_MARKER));
        assert_eq!(marker(slots(&[0xffff_fffe])), Some(PROOF_NONCE_MARKER));
        assert_eq!(marker(slots(&[0xffff_fffd])), None);
        assert_eq!(marker(B256::ZERO), None);
    }
}
