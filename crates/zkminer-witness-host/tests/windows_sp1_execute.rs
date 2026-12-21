//! Windows: the pipeline's SP1 execute step on the real SP1 worker in its real sandbox, as an SP1
//! witness job runs it: the build handshake (`execute_worker_build_of` with `ExecFlavour::Sp1`), then
//! `execute_once_sp1` (the request `simulate_witness_job` makes, `W` sealed as the pipeline seals
//! it) under both SP1 bindings, judged by `check_execution_sp1` and the journal binding as the
//! pipeline judges it. The fibonacci guest reads its `n` (one u32) from the input and commits
//! `fib(n)` (8 little-endian bytes).
//!
//! Needs a release build of `zkminer-prove-sp1` with its guests (see its
//! `tests/witness_execute_windows.rs`) and the fibonacci guest's ELF:
//!
//! ```text
//! ZKMINER_TEST_SP1_WORKER=<zkminer-prove-sp1.exe> ZKMINER_TEST_SP1_FIBONACCI_ELF=<fibonacci-sp1-guest> \
//!   cargo test -p zkminer-witness-host --test windows_sp1_execute
//! ```
//!
//! Skipped when either is not named. No GPU.
#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use alloy_primitives::{Address, B256};
use zkminer_chain::auction::sp1_groth16_v1_id;
use zkminer_chain::binding::{
    check_journal_binding, check_statement_binding, full_hash, proof_nonce, BindingMismatch,
    JOURNAL_PREFIX_MARKER, PROOF_NONCE_MARKER,
};
use zkminer_contracts::bindings::JobDescriptor;
use zkminer_prover::witness_exec::ExecFlavour;
use zkminer_witness::binding::guest_input_prefix;
use zkminer_witness::verdict::SkipReason;
use zkminer_witness_host::abort::AbortToken;
use zkminer_witness_host::pipeline::{
    check_execution_sp1, execute_once_sp1, execute_worker_build_of, ExecuteOnceSp1, Sp1Execute,
};

const TIMEOUT: Duration = Duration::from_secs(300);
/// The job's committed-memory cap: SP1's gas pass reserves its trace chunks whole.
const MEMORY: u64 = 8 << 30;
const CHAIN: u64 = 743_111;

fn fib(n: u32) -> u64 {
    let (mut a, mut b) = (0u64, 1u64);
    for _ in 0..n {
        (a, b) = (b, a.wrapping_add(b));
    }
    a
}

fn inputs() -> Option<(PathBuf, Vec<u8>)> {
    let (Some(worker), Some(elf)) = (
        std::env::var_os("ZKMINER_TEST_SP1_WORKER"),
        std::env::var_os("ZKMINER_TEST_SP1_FIBONACCI_ELF"),
    ) else {
        eprintln!(
            "SKIPPED windows_sp1_execute: ZKMINER_TEST_SP1_WORKER or ZKMINER_TEST_SP1_FIBONACCI_ELF unset"
        );
        return None;
    };
    Some((PathBuf::from(worker), std::fs::read(elf).unwrap()))
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

fn marker_fields(m: u32) -> B256 {
    let mut w = B256::ZERO;
    w.0[..4].copy_from_slice(&m.to_be_bytes());
    w
}

fn descriptor(program_id: B256, expected: B256, fields: B256) -> JobDescriptor {
    JobDescriptor {
        programId: program_id,
        proofSystemId: sp1_groth16_v1_id(),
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

/// A nonce-marker job (`W` alone, the job's proof nonce) executes to `fib(n)` within its cost cap,
/// under the build its handshake named, and satisfies FULL over the whole journal (the check the
/// pipeline runs for SP1), where the risc0 binding check refuses to judge it (its seal's nonce is
/// the fulfil's to check). A prefix-marker job runs the guest on `prefix ‖ W` (here it reads its
/// `n` from the prefix's first word and commits no prefix: a binding mismatch). A cap below the
/// cost is a skip for the guest's cycles.
#[test]
fn sp1_jobs_execute_in_the_sandbox_as_the_pipeline_runs_them() {
    let Some((worker, elf)) = inputs() else {
        return;
    };
    runtime().block_on(async {
        let build = execute_worker_build_of(ExecFlavour::Sp1, &worker, Path::new(""), TIMEOUT)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(build.starts_with("sp1/sp1-sdk "), "{build}");
        let sp1 = Sp1Execute {
            binary: worker.clone(),
            build: build.clone(),
            memory_bytes: MEMORY,
            guest_memory_limit: 24 << 30,
        };
        let token = AbortToken::new();
        let (router, prover) = (Address::repeat_byte(0x11), Address::repeat_byte(0x33));
        let program_id = B256::repeat_byte(0x5b);

        // The proof-nonce marker: stdin = W, the job's nonce.
        let job_id = B256::repeat_byte(0x22);
        let n = 1_000u32;
        let w = n.to_le_bytes();
        let limbs = proof_nonce(CHAIN, router, job_id, prover).1;
        let journal = fib(n).to_le_bytes();
        let d = descriptor(
            program_id,
            full_hash(sp1_groth16_v1_id(), program_id, &journal),
            marker_fields(PROOF_NONCE_MARKER),
        );
        assert_eq!(guest_input_prefix(d.journalFields, job_id, prover), None);
        let resp = execute_once_sp1(
            &sp1,
            Path::new(""),
            &token,
            &w,
            &ExecuteOnceSp1 {
                elf: &elf,
                prefix: None,
                proof_nonce: Some(limbs),
                max_cycles: 1 << 30,
                timeout: TIMEOUT,
            },
        )
        .await
        .unwrap_or_else(|f| panic!("{}", f.skip));
        assert_eq!(
            format!("sp1/{}/{}", resp.sdk_version, resp.worker_version),
            build
        );
        let got = check_execution_sp1(&resp, 1 << 30).unwrap();
        eprintln!(
            "fib({n}) under the nonce marker: {} SP1 proving-cost units, peak {} bytes",
            resp.cycles, resp.peak_host_bytes
        );
        assert_eq!(got, journal);
        assert!(resp.cycles > 0 && resp.peak_host_bytes > 0);
        check_statement_binding(&d, &got, job_id, prover).unwrap();
        assert_eq!(
            check_journal_binding(&d, &got, job_id, prover),
            Err(BindingMismatch::NonceUnchecked)
        );
        assert_eq!(
            check_execution_sp1(&resp, resp.cycles - 1).unwrap_err().0,
            SkipReason::GuestCyclesAboveLimit
        );

        // The journal-prefix marker: stdin = prefix ‖ W, no nonce.
        let mut job_id = B256::repeat_byte(0x44);
        job_id.0[..4].copy_from_slice(&20u32.to_le_bytes());
        let d = descriptor(
            program_id,
            B256::repeat_byte(9),
            marker_fields(JOURNAL_PREFIX_MARKER),
        );
        let prefix = guest_input_prefix(d.journalFields, job_id, prover);
        assert!(prefix.is_some());
        let resp = execute_once_sp1(
            &sp1,
            Path::new(""),
            &token,
            &w,
            &ExecuteOnceSp1 {
                elf: &elf,
                prefix,
                proof_nonce: None,
                max_cycles: 1 << 30,
                timeout: TIMEOUT,
            },
        )
        .await
        .unwrap_or_else(|f| panic!("{}", f.skip));
        let got = check_execution_sp1(&resp, 1 << 30).unwrap();
        assert_eq!(got, fib(20).to_le_bytes(), "n read from the prefix");
        assert_eq!(
            check_statement_binding(&d, &got, job_id, prover),
            Err(BindingMismatch::Prefix)
        );

        // A cap below the cost: the worker stops the run, or the check refuses its report.
        let small = execute_once_sp1(
            &sp1,
            Path::new(""),
            &token,
            &w,
            &ExecuteOnceSp1 {
                elf: &elf,
                prefix: None,
                proof_nonce: Some(limbs),
                max_cycles: 100,
                timeout: TIMEOUT,
            },
        )
        .await;
        let reason = match small {
            Ok(r) => check_execution_sp1(&r, 100).unwrap_err().0,
            Err(f) => f.skip.reason().unwrap(),
        };
        assert_eq!(reason, SkipReason::GuestCyclesAboveLimit);
    });
}
