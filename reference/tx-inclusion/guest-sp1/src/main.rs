//! The tx-inclusion example guest for SP1 (`sp1.groth16.v1`): proves "the block whose hash is B
//! holds transaction h_j at position i_j" from a scheme-1 witness, with the same statement as the
//! risc0 guest (`hemiprove-tx-inclusion`, unchanged).
//!
//! It is for journal-prefix jobs: the miner gives an SP1 witness job's guest one stdin element,
//! `abi.encode(jobId, prover) ‖ W`, which the statement splits and checks, as the risc0 guest's
//! input. (Under the SP1 proof-nonce marker the element is `W` alone, which this statement refuses:
//! it reads the prefix.) This file only moves bytes: it reads that one element, runs the statement,
//! and commits the journal it returns with one `commit_slice`. A failed check panics before anything
//! is committed, so a bad witness yields no proof. It reads no other input: no second stdin
//! element, no hint, nothing unconstrained, no deferred proof (`../check-guest-sp1-lints.sh`,
//! `methods/tests/guest_lints.rs`).

#![no_main]
sp1_zkvm::entrypoint!(main);

fn main() {
    match hemiprove_tx_inclusion::run(&sp1_zkvm::io::read_vec()) {
        Ok(journal) => sp1_zkvm::io::commit_slice(&journal),
        Err(e) => panic!("tx-inclusion: {e}"),
    }
}
