//! Witness-construction jobs in the SP1 worker's prove path (`WorkerCommand::Prove` with `witness`,
//! protocol 22; docs/witness-construction-jobs.md §15.3, owner decision 6).
//!
//! The input is one stdin element: `prefix ‖ W` under the journal-prefix marker, `W` alone under the
//! proof-nonce marker (the job's nonce then goes with the execution and the proof), read from the
//! bundle's file through one descriptor and refused unless it has the bundle's length and hash. The
//! guest is executed again with the nonce before any proof is spent on it, and the run is proven
//! only if its public values hash to the journal the bundle recorded; otherwise the answer is a
//! typed `JournalDiverged`. After the proof, its public values must be the executed ones and its
//! seal's nonce word the job's nonce. This module holds the parts that need no prover: the
//! request's checks, the input's reading, the divergence and the nonce word.

use std::fs::File;
use std::io::Read;

use sha2::{Digest as _, Sha256};
use zkminer_prover_protocol::{
    ErrorKind, OutputKind, WitnessProve, EXECUTE_JOURNAL_MAX_BYTES, GUEST_EXIT_HALTED,
    GUEST_EXIT_SESSION_LIMIT,
};

/// The only non-empty prefix: `abi.encode(jobId, prover)`.
const PREFIX_BYTES: usize = 64;

/// How much of `W` is read at a time.
const READ_CHUNK_BYTES: usize = 1 << 20;

/// Where the nonce word sits in an SP1 Groth16 seal (`proofBytes[68:100]`: after the verifier hash's
/// 4 bytes, the exit code and the vk root).
pub(crate) const SEAL_NONCE_RANGE: std::ops::Range<usize> = 68..100;

/// A witness proof the worker refuses for a reason it types itself, before any execution: the host
/// branches on the [`ErrorKind`], never on the message.
#[derive(Debug)]
pub(crate) enum WitnessRefusal {
    /// The command breaks the witness contract (inline input beside a witness, a prefix of another
    /// length, a prefix with a nonce, an output other than Groth16): a host bug.
    Protocol(String),
    /// Read in full, the input does not have the bundle's length or `sha256(prefix ‖ W)`.
    InputMismatch(String),
    /// The input could not be opened or read: the retention store may be unavailable.
    InputUnreadable(String),
}

impl WitnessRefusal {
    pub(crate) fn kind(&self) -> ErrorKind {
        match self {
            Self::Protocol(_) => ErrorKind::ProtocolError,
            Self::InputMismatch(_) => ErrorKind::InputMismatch,
            Self::InputUnreadable(_) => ErrorKind::Internal,
        }
    }
}

impl std::fmt::Display for WitnessRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Protocol(m) => write!(f, "witness proof refused (host protocol): {m}"),
            Self::InputMismatch(m) => write!(f, "witness input does not match its bundle: {m}"),
            Self::InputUnreadable(m) => write!(f, "witness input unreadable: {m}"),
        }
    }
}

impl std::error::Error for WitnessRefusal {}

/// A witness proof's input, read and checked: what the execution and the proof run on.
pub(crate) struct WitnessInput {
    /// The one stdin element (`prefix ‖ W`, or `W` under the nonce marker).
    pub input: Vec<u8>,
    /// The job's nonce under the proof-nonce marker.
    pub proof_nonce: Option<[u32; 4]>,
    /// `sha256` of the journal the bundle recorded.
    pub expect_journal_sha256: [u8; 32],
    /// The job's cap in proving-cost units, the one its simulation ran under
    /// ([`WitnessProve::max_cycles`]).
    pub max_cycles: u64,
}

/// How a witness execution ended where it did not reproduce its bundle: the protocol's
/// `JournalDiverged` fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Divergence {
    pub journal: Vec<u8>,
    pub journal_len: u32,
    pub journal_sha256: [u8; 32],
    pub exit_kind: u8,
    pub exit_code: u32,
    pub cycles: u64,
}

/// What a witness proof came to.
pub(crate) enum WitnessOutcome {
    /// As an inline proof's: the journal, the seal, the proving seconds and the cost.
    Proved((Vec<u8>, Vec<u8>, f64, u64)),
    /// The execution did not reproduce the bundle; nothing was proven.
    Diverged(Divergence),
}

/// The request's own checks, then the input (see the module docs).
pub(crate) fn read_input(
    w: &WitnessProve,
    input_data: &[u8],
    output: OutputKind,
) -> Result<WitnessInput, WitnessRefusal> {
    if !input_data.is_empty() {
        return Err(WitnessRefusal::Protocol(format!(
            "{} bytes of inline input beside a witness, whose input is read from its bundle",
            input_data.len()
        )));
    }
    if output != OutputKind::Groth16 {
        return Err(WitnessRefusal::Protocol(format!(
            "an output of {output:?}: an SP1 job is proven in Groth16"
        )));
    }
    if w.proof_nonce.is_some() && !w.prefix.is_empty() {
        return Err(WitnessRefusal::Protocol(
            "both a prefix and a proof nonce: the two markers never bind one job".to_string(),
        ));
    }
    // The execution before the proof runs under the simulation's cap, never this worker's own: a cap
    // of its own could refuse, after the lock, a run the simulation accepted.
    let Some(max_cycles) = w.max_cycles.filter(|c| *c > 0) else {
        return Err(WitnessRefusal::Protocol(
            "no cycle cap: an SP1 witness proof runs under the cap its simulation ran under"
                .to_string(),
        ));
    };
    let file = File::open(&w.input_path).map_err(|e| {
        if std::fs::metadata(&w.input_path).is_ok_and(|m| m.is_dir()) {
            WitnessRefusal::InputMismatch(format!("{} is not a regular file", w.input_path))
        } else {
            WitnessRefusal::InputUnreadable(format!("open {}: {e}", w.input_path))
        }
    })?;
    let meta = file
        .metadata()
        .map_err(|e| WitnessRefusal::InputUnreadable(format!("fstat {}: {e}", w.input_path)))?;
    if !meta.is_file() {
        return Err(WitnessRefusal::InputMismatch(format!(
            "{} is not a regular file",
            w.input_path
        )));
    }
    if meta.len() != w.w_len {
        return Err(WitnessRefusal::InputMismatch(format!(
            "{} holds {} bytes, the bundle {}",
            w.input_path,
            meta.len(),
            w.w_len
        )));
    }
    let input = read_prefixed(file, &w.prefix, w.w_len, &w.input_sha256)?;
    Ok(WitnessInput {
        input,
        proof_nonce: w.proof_nonce,
        expect_journal_sha256: w.expect_journal_sha256,
        max_cycles,
    })
}

/// `prefix ‖ (exactly w_len bytes of r)`, hashed as it streams in. Refused unless `prefix` is 0 or
/// [`PREFIX_BYTES`] long, `r` holds exactly `w_len` bytes, and the whole input hashes to `expect`.
fn read_prefixed(
    mut r: impl Read,
    prefix: &[u8],
    w_len: u64,
    expect: &[u8; 32],
) -> Result<Vec<u8>, WitnessRefusal> {
    if !(prefix.is_empty() || prefix.len() == PREFIX_BYTES) {
        return Err(WitnessRefusal::Protocol(format!(
            "a {}-byte prefix (0 or {PREFIX_BYTES})",
            prefix.len()
        )));
    }
    let total = usize::try_from(w_len)
        .ok()
        .and_then(|w| w.checked_add(prefix.len()))
        .ok_or_else(|| WitnessRefusal::InputMismatch(format!("|W| = {w_len} does not fit")))?;
    let mut input = Vec::new();
    input
        .try_reserve_exact(total)
        .map_err(|e| WitnessRefusal::InputUnreadable(format!("{total} bytes of input: {e}")))?;
    let mut hasher = Sha256::new();
    hasher.update(prefix);
    input.extend_from_slice(prefix);
    let mut buf = vec![0u8; READ_CHUNK_BYTES.min(total.saturating_sub(prefix.len()) + 1)];
    let mut read = 0u64;
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(WitnessRefusal::InputUnreadable(format!("read: {e}"))),
        };
        read += n as u64;
        if read > w_len {
            return Err(WitnessRefusal::InputMismatch(format!(
                "W holds more than the bundle's {w_len} bytes"
            )));
        }
        hasher.update(&buf[..n]);
        input.extend_from_slice(&buf[..n]);
    }
    if read != w_len {
        return Err(WitnessRefusal::InputMismatch(format!(
            "W holds {read} bytes, the bundle {w_len}"
        )));
    }
    let got: [u8; 32] = hasher.finalize().into();
    if got != *expect {
        return Err(WitnessRefusal::InputMismatch(
            "sha256(prefix ‖ W) is not the bundle's".to_string(),
        ));
    }
    Ok(input)
}

/// The execution's public values, unless they are the bundle's journal: the divergence to answer
/// with. A guest that halted with a non-zero exit code also diverges (the bundle recorded 0), with
/// its code.
pub(crate) fn divergence(
    public_values: &[u8],
    exit_code: u64,
    cycles: u64,
    expect_journal_sha256: &[u8; 32],
) -> Option<Divergence> {
    let journal_sha256: [u8; 32] = Sha256::digest(public_values).into();
    if exit_code == 0 && journal_sha256 == *expect_journal_sha256 {
        return None;
    }
    Some(Divergence {
        journal: if public_values.len() <= EXECUTE_JOURNAL_MAX_BYTES {
            public_values.to_vec()
        } else {
            Vec::new()
        },
        journal_len: u32::try_from(public_values.len()).unwrap_or(u32::MAX),
        journal_sha256,
        exit_kind: GUEST_EXIT_HALTED,
        exit_code: u32::try_from(exit_code).unwrap_or(u32::MAX),
        cycles,
    })
}

/// The divergence a run that stopped at, or went over, the job's cap answers with: the simulation
/// ran the same guest on the same input under the same cap and finished within it, so a run that does
/// not is the guest's own (one that behaves differently from run to run), never the card's. Typed as
/// a session limit with no journal, which the host can never reuse: the lock is released as a
/// divergence.
pub(crate) fn over_the_cap(cycles: u64) -> Divergence {
    Divergence {
        journal: Vec::new(),
        journal_len: 0,
        journal_sha256: Sha256::digest([]).into(),
        exit_kind: GUEST_EXIT_SESSION_LIMIT,
        exit_code: 0,
        cycles,
    }
}

/// The nonce word a seal proven with `with_proof_nonce(limbs)` carries, big-endian: the nonce
/// `Σ limb_i << 31 (3 - i)` the router computes in `getProofNonce` (at most 124 bits).
pub(crate) fn nonce_word(limbs: [u32; 4]) -> [u8; 32] {
    let n = limbs
        .iter()
        .enumerate()
        .fold(0u128, |n, (i, l)| n | (u128::from(*l) << (31 * (3 - i))));
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&n.to_be_bytes());
    w
}

/// Whether `seal` carries the job's nonce word where the router reads it (`seal[68..100]`): a proof
/// that does not would revert `ProofNonceMismatch` after the fulfil's gas.
pub(crate) fn check_seal_nonce(seal: &[u8], limbs: [u32; 4]) -> anyhow::Result<()> {
    let Some(word) = seal.get(SEAL_NONCE_RANGE) else {
        anyhow::bail!(
            "a {}-byte SP1 seal has no nonce word: not an SP1 Groth16 seal",
            seal.len()
        );
    };
    anyhow::ensure!(
        word == nonce_word(limbs),
        "the proof's nonce word is 0x{}, not the job's proof nonce: it would revert \
         ProofNonceMismatch",
        word.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256(b: &[u8]) -> [u8; 32] {
        Sha256::digest(b).into()
    }

    fn witness(dir: &std::path::Path, w: &[u8], prefix: &[u8]) -> WitnessProve {
        let path = dir.join("w.bin");
        std::fs::write(&path, w).unwrap();
        WitnessProve {
            input_path: path.to_str().unwrap().to_string(),
            prefix: prefix.to_vec(),
            input_sha256: sha256(&[prefix, w].concat()),
            w_len: w.len() as u64,
            expect_journal_sha256: sha256(b"journal"),
            segment_dir: String::new(),
            proof_nonce: None,
            max_cycles: Some(1 << 30),
        }
    }

    /// The input is `prefix ‖ W` (or `W` alone with a nonce), read in full and held to the bundle;
    /// a witness command that breaks the contract is the host's protocol error.
    #[test]
    fn the_input_is_the_bundles_or_refused() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = [7u8; 64];
        let w = witness(dir.path(), b"w-bytes", &prefix);
        let got = read_input(&w, &[], OutputKind::Groth16).unwrap();
        assert_eq!(got.input, [&prefix[..], b"w-bytes"].concat());
        assert_eq!(got.proof_nonce, None);
        assert_eq!(got.max_cycles, 1 << 30);

        let nonce = WitnessProve {
            proof_nonce: Some([1, 2, 3, 4]),
            ..witness(dir.path(), b"w-bytes", &[])
        };
        let got = read_input(&nonce, &[], OutputKind::Groth16).unwrap();
        assert_eq!(
            (got.input, got.proof_nonce),
            (b"w-bytes".to_vec(), Some([1, 2, 3, 4]))
        );

        let kind = |w: &WitnessProve, inline: &[u8], output| {
            read_input(w, inline, output).err().map(|e| e.kind())
        };
        assert!(matches!(
            kind(&w, &[1], OutputKind::Groth16),
            Some(ErrorKind::ProtocolError)
        ));
        assert!(matches!(
            kind(&w, &[], OutputKind::KeccakStark),
            Some(ErrorKind::ProtocolError)
        ));
        let both = WitnessProve {
            proof_nonce: Some([1, 2, 3, 4]),
            ..w.clone()
        };
        assert!(matches!(
            kind(&both, &[], OutputKind::Groth16),
            Some(ErrorKind::ProtocolError)
        ));
        let short_prefix = WitnessProve {
            prefix: vec![1; 63],
            ..w.clone()
        };
        assert!(matches!(
            kind(&short_prefix, &[], OutputKind::Groth16),
            Some(ErrorKind::ProtocolError)
        ));
        let wrong_hash = WitnessProve {
            input_sha256: [0; 32],
            ..w.clone()
        };
        assert!(matches!(
            kind(&wrong_hash, &[], OutputKind::Groth16),
            Some(ErrorKind::InputMismatch)
        ));
        let wrong_len = WitnessProve {
            w_len: 3,
            ..w.clone()
        };
        assert!(matches!(
            kind(&wrong_len, &[], OutputKind::Groth16),
            Some(ErrorKind::InputMismatch)
        ));
        // Without the simulation's cap (or with none at all) the host broke the contract: the worker
        // never falls back to a cap of its own.
        for max_cycles in [None, Some(0)] {
            let uncapped = WitnessProve {
                max_cycles,
                ..w.clone()
            };
            assert!(matches!(
                kind(&uncapped, &[], OutputKind::Groth16),
                Some(ErrorKind::ProtocolError)
            ));
        }
        let gone = WitnessProve {
            input_path: dir.path().join("nope").to_str().unwrap().to_string(),
            ..w.clone()
        };
        assert!(matches!(
            kind(&gone, &[], OutputKind::Groth16),
            Some(ErrorKind::Internal)
        ));
    }

    /// Only the bundle's journal with exit 0 is proven; anything else is a divergence carrying what
    /// the run committed.
    #[test]
    fn a_run_diverges_unless_it_commits_the_bundles_journal_with_exit_0() {
        let expect = sha256(b"journal");
        assert_eq!(divergence(b"journal", 0, 5, &expect), None);
        let d = divergence(b"other", 0, 5, &expect).unwrap();
        assert_eq!(
            (
                d.journal,
                d.journal_len,
                d.journal_sha256,
                d.exit_code,
                d.cycles
            ),
            (b"other".to_vec(), 5, sha256(b"other"), 0, 5)
        );
        let d = divergence(b"journal", 3, 5, &expect).unwrap();
        assert_eq!((d.exit_kind, d.exit_code), (GUEST_EXIT_HALTED, 3));
        let big = vec![1u8; EXECUTE_JOURNAL_MAX_BYTES + 1];
        let d = divergence(&big, 0, 5, &expect).unwrap();
        assert!(d.journal.is_empty());
        assert_eq!(d.journal_len as usize, big.len());
    }

    /// A run over the job's cap is a divergence the host cannot reuse (not halted, no journal), so
    /// the lock is released as the guest's, never charged to the card.
    #[test]
    fn a_run_over_the_cap_is_an_unreusable_divergence() {
        let d = over_the_cap(7);
        assert_eq!(d.exit_kind, GUEST_EXIT_SESSION_LIMIT);
        assert_eq!((d.journal_len, d.cycles), (0, 7));
        assert!(d.journal.is_empty());
    }

    /// The nonce word is the router's packing of the limbs (the handoff's vector), at
    /// `seal[68..100]`; a seal without it, or with another, is refused.
    #[test]
    fn the_seal_carries_the_jobs_nonce_word() {
        // Handoff §8: limbs [0x18d1097b, 0x28ce9cf6, 0x1e4353ab, 0x166b4653] stand for
        // 0x31a212f6a33a73d8f21a9d5966b4653.
        let limbs = [0x18d1097b, 0x28ce9cf6, 0x1e4353ab, 0x166b4653];
        let word = nonce_word(limbs);
        assert_eq!(
            u128::from_be_bytes(word[16..].try_into().unwrap()),
            0x31a212f6a33a73d8f21a9d5966b4653
        );
        assert_eq!(&word[..16], &[0u8; 16]);
        let mut seal = vec![0u8; 356];
        seal[SEAL_NONCE_RANGE].copy_from_slice(&word);
        check_seal_nonce(&seal, limbs).unwrap();
        assert!(check_seal_nonce(&seal, [0, 0, 0, 1]).is_err());
        assert!(check_seal_nonce(&seal[..99], limbs).is_err());
        seal[99] ^= 1;
        assert!(check_seal_nonce(&seal, limbs).is_err());
    }
}
