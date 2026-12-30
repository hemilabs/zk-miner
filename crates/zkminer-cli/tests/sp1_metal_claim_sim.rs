//! SP1 Metal port ZS10 (the RC check): one SP1 job taken through the miner's claim path end to end on
//! this Mac's GPU, with **no chain**. Nothing is signed or sent, and no RPC is read.
//!
//! The workers are discovered and spawned as `zkminer run` spawns them, with the kill switch on: by
//! default on an M5 Max with at least 36 GiB (KS1A, KS1B), or forced on for this process only with
//! `ZKMINER_SP1_METAL=1` (KS1). It fails at once, with the switch's reason, when it resolves off.
//! The job is built here:
//! - an SP1 Groth16 job (`proofSystemId` = `sp1.groth16.v1`) for the fibonacci guest;
//! - its `programId` given in `ZKMINER_TEST_SP1_PROGRAM_ID` (as a job carries it to `zkminer run`,
//!   whose measure worker checks the ELF against it), or else derived on a measure worker as
//!   `zkminer simulate` derives it (`WorkerPool::derive_program_id`, the SP1 verifying-key hash);
//! - its input a `u32`;
//! - bound by a FULL journal hash, and in a second descriptor by a FIELDS range.
//!
//! The steps follow `run.rs`'s `process_job_lifecycle`, minus the chain:
//! 1. **Pre-claim, for every job.** `Execute` runs on a measure worker (`execute_cycles`, with the
//!    job's `programId`). A host-memory refusal is transient for the miner, so it is retried every
//!    10 s for up to `ZKMINER_TEST_SP1_MEASURE_WAIT_SECS` (default 180), and each refusal is
//!    reported. The measured journal must satisfy both descriptors' bindings
//!    (`check_journal_binding`); a wrong-journal descriptor must fail it.
//! 2. **The claim gate.** `backend_fits_for_claim` admits the job at the pool's SP1 charge (ZS3's
//!    table figure on a Mac), and SP1 is not paused (`sp1_metal_paused`, ZS3d). The claim
//!    transaction itself is **simulated**: nothing is sent.
//! 3. **Prove** on `sp1:metal:0` through `prove_min_vram`, with the job's `programId` and the measured
//!    execute peak, as the miner calls it. The worker verifies before it answers.
//! 4. **The checks before a fulfil**, as `run.rs` makes them: the payload cap; the SP1 seal's length
//!    (4 + 3 x 32 + 256 bytes) and its circuit v6.1.0 prefix (`VERIFIER_HASH()[0:4]`); the journal cap;
//!    the journal's binding to the job. Then the `fulfillJobHashed` calldata is built
//!    (`fulfill_job_hashed_calldata`) and decoded again, and its descriptor hash is compared with the
//!    full descriptor's.
//! 5. **What the chain would check.** The proof is checked by the on-chain SP1 verifier's own code: its
//!    runtime bytecode is placed in a **local, unforked anvil** (`anvil_setCode`; no fork, no
//!    upstream RPC). The bytecode's keccak must equal zkminer's pin
//!    (`pins::SP1_V6_1_0_GROTH16_VERIFIER`). Then `eth_call verifyProof(programId, publicValues, seal)`
//!    must succeed. Three negative controls must revert: another program's id, other public values,
//!    and a seal with one bit flipped. Nothing is ever sent as a transaction.
//!
//! `#[ignore]`d: real GPU proofs, minutes. Run it alone, exclusive on the GPU, with memguard running:
//!
//! ```text
//! ZKMINER_TEST_PROVERS_DIR=<dir holding zkminer-prove-sp1 and sp1-gpu-server-metal of this tree> \
//! ZKMINER_SP1_GUESTS_DIR=<dir holding fibonacci-sp1-guest> \
//! ZKMINER_TEST_SP1_VERIFIER_RUNTIME=<file: 0x-hex runtime of SP1VerifierGroth16 v6.1.0> \
//! ANVIL=<anvil> \
//!   ~/zkminer/bin/gpu-run --huge --no-budget -- \
//!   cargo test --release -p zkminer-cli --test sp1_metal_claim_sim -- --ignored --nocapture
//! ```
//!
//! Other knobs:
//! - `ZKMINER_TEST_SP1_FIB_N` (default 1000), the job's input;
//! - `ZKMINER_TEST_SP1_GUEST` (default `fibonacci`), the guest (ZS13b): `ecdsa-verify`, the heaviest
//!   trace measured at 2^28, with `ZKMINER_TEST_SP1_FIB_N=10` (the benchmark's input) is the other
//!   one this test knows the journal of;
//! - `ZKMINER_TEST_SP1_JOBS` (default 2), how many jobs are proved one after the other. Each one gets
//!   its own job id, and all of them go through steps 1-5;
//! - `ZKMINER_TEST_SP1_UNCLAIMED` (default 0): that many jobs are measured first (steps 1 and 2) and
//!   then not claimed, as the miner screens jobs it does not take;
//! - `ZKMINER_SP1_SERVER_LIFECYCLE=per-job` and `MTL_SHADER_CACHE_SIZE=0` (a cold shader cache) are
//!   passed to the workers as they are.
//!
//! The SP1 Groth16 circuit must be in `~/.sp1/circuits` (the warm-up fetches it otherwise: 6.2 GB).
//! The verifier runtime is public chain data, which zkminer pins by hash. One way to get it is
//! `cast code <SP1 v6.1.0 Groth16 verifier> --rpc-url <testnet RPC>` on a machine allowed to read the
//! chain. Another is a localnet run's anvil cache. The ZS10 note says where this RC's copy came from.
#![cfg(target_os = "macos")]

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use alloy::primitives::{keccak256, Address, Bytes, B256};
use alloy::providers::{Provider, ProviderBuilder};
use alloy::rpc::types::TransactionRequest;
use alloy::sol_types::{SolCall, SolValue};
use zkminer_chain::auction::sp1_groth16_v1_id;
use zkminer_chain::binding::{check_journal_binding, fields_hash, full_hash};
use zkminer_chain::deployment::pins;
use zkminer_chain::jobs::{fulfill_job_hashed_calldata, HashedFulfil, MAX_JOURNAL_BYTES};
use zkminer_contracts::bindings::{IHemiProveFulfill, JobDescriptor};
use zkminer_prover::dispatcher::{JobCards, WorkerPool};

const SP1: &str = "sp1:metal:0";
/// `run.rs` `SP1_GROTH16_SEAL_LEN`: the verifier hash prefix, the exit code, the vk root and the proof
/// nonce (32 each), then the 256-byte Groth16 proof.
const SP1_GROTH16_SEAL_LEN: usize = 4 + 3 * 32 + 256;
/// `run.rs`'s `MAX_FULFILL_PAYLOAD_BYTES`.
const MAX_FULFILL_PAYLOAD_BYTES: usize = 128 * 1024;
/// The simulated miner's address: the journal binding names the prover only for a prefix job, which
/// this one is not, so any address does.
const PROVER: Address = Address::new([0x5a; 20]);
/// Where the verifier's code is placed in the local anvil.
const VERIFIER_AT: Address = Address::new([0x51; 20]);

alloy::sol! {
    /// sp1-contracts v6.1.1 `SP1VerifierGroth16` (the functions this test calls).
    interface ISP1VerifierGroth16 {
        function VERIFIER_HASH() external pure returns (bytes32);
        function verifyProof(bytes32 programVKey, bytes calldata publicValues, bytes calldata proofBytes) external view;
    }
}

fn env_path(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("set {name}")))
}

fn fib(n: u32) -> u64 {
    let (mut a, mut b) = (0u64, 1u64);
    for _ in 0..n {
        (a, b) = (b, a.wrapping_add(b));
    }
    a
}

/// A local anvil with no fork: an EVM on this Mac, for `eth_call` only. Ended on drop.
struct LocalEvm {
    child: Child,
    url: String,
}

impl LocalEvm {
    fn start() -> LocalEvm {
        let anvil = std::env::var("ANVIL").unwrap_or_else(|_| "anvil".into());
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("a free port")
            .port();
        let mut child = Command::new(anvil)
            .args(["--host", "127.0.0.1", "--port", &port.to_string()])
            // No `--fork-url`: nothing is read from any chain.
            .args(["--chain-id", "31337", "--no-mining"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start anvil (install Foundry, or set ANVIL)");
        let out = child.stdout.take().expect("anvil's stdout");
        let started = Instant::now();
        for line in BufReader::new(out).lines() {
            let line = line.expect("read anvil's output");
            if line.contains("Listening on") {
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "anvil did not start"
            );
        }
        LocalEvm {
            child,
            url: format!("http://127.0.0.1:{port}"),
        }
    }
}

impl Drop for LocalEvm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The verifier's runtime from `ZKMINER_TEST_SP1_VERIFIER_RUNTIME`, which must be the pinned code.
fn verifier_runtime() -> Bytes {
    let text = std::fs::read_to_string(env_path("ZKMINER_TEST_SP1_VERIFIER_RUNTIME"))
        .expect("read the verifier runtime");
    let code: Bytes = text.trim().parse().expect("the runtime is 0x-prefixed hex");
    assert_eq!(
        keccak256(&code),
        pins::SP1_V6_1_0_GROTH16_VERIFIER,
        "the runtime given is not the pinned SP1 v6.1.0 Groth16 verifier"
    );
    code
}

/// `eth_call` of `data` to the verifier: `Ok(return data)` or `Err(the revert)`.
async fn call_verifier(url: &str, data: Vec<u8>) -> Result<Bytes, String> {
    let provider = ProviderBuilder::new().connect_http(url.parse().expect("anvil's url"));
    provider
        .call(
            TransactionRequest::default()
                .to(VERIFIER_AT)
                .input(Bytes::from(data).into()),
        )
        .await
        .map_err(|e| e.to_string())
}

fn verify_call(program_id: B256, public_values: &[u8], seal: &[u8]) -> Vec<u8> {
    ISP1VerifierGroth16::verifyProofCall {
        programVKey: program_id,
        publicValues: Bytes::copy_from_slice(public_values),
        proofBytes: Bytes::copy_from_slice(seal),
    }
    .abi_encode()
}

fn descriptor(
    program_id: B256,
    input: &[u8],
    expected: B256,
    fields: B256,
    tag: &str,
) -> JobDescriptor {
    JobDescriptor {
        programId: program_id,
        proofSystemId: sp1_groth16_v1_id(),
        callbackContract: Address::ZERO,
        assignedProver: Address::ZERO,
        tag: keccak256(tag),
        inputData: Bytes::copy_from_slice(input),
        callbackExtraData: Bytes::new(),
        extraVerifierData: Bytes::new(),
        expectedJournalHash: expected,
        journalFields: fields,
    }
}

#[test]
#[ignore = "real SP1 Groth16 proofs on the Apple GPU, minutes"]
fn an_sp1_job_goes_through_the_claim_path_on_metal_with_no_chain() {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .try_init();
    // SP1 on Metal must resolve on here: by default on an M5 Max with at least 36 GiB (items KS1A
    // and KS1B), with `ZKMINER_SP1_METAL` unset, or forced on for this run with `=1` (KS1). This
    // test reads no config, so the environment or the default decides.
    let switch = zkminer_prover::discovery::sp1_metal_switch();
    assert!(
        switch.enabled,
        "SP1 on Metal resolves off on this Mac ({}): this test needs it on; turn it on for this \
         run only with ZKMINER_SP1_METAL=1 (KS1)",
        switch.describe()
    );
    eprintln!("{}", switch.describe());
    // ZS13b: `ZKMINER_TEST_SP1_GUEST` picks the guest (default `fibonacci`); `ecdsa-verify`, the
    // heaviest trace measured at 2^28, is the other one this test knows the journal of.
    let guest = std::env::var("ZKMINER_TEST_SP1_GUEST").unwrap_or_else(|_| "fibonacci".into());
    let elf = std::fs::read(env_path("ZKMINER_SP1_GUESTS_DIR").join(format!("{guest}-sp1-guest")))
        .unwrap_or_else(|e| panic!("the SP1 {guest} guest: {e}"));
    let code = verifier_runtime();
    let n: u32 = std::env::var("ZKMINER_TEST_SP1_FIB_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000);
    let jobs: usize = std::env::var("ZKMINER_TEST_SP1_JOBS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);
    let input = n.to_le_bytes().to_vec();
    // What the guest commits for input `n` (the u32 the worker writes, little-endian): fib(n) as a
    // u64; ecdsa-verify commits how many signatures it verified, `n` (fixtures PROVENANCE.md: input
    // 10, public values `0a000000`).
    let want_journal = match guest.as_str() {
        "fibonacci" => fib(n).to_le_bytes().to_vec(),
        "ecdsa-verify" => n.to_le_bytes().to_vec(),
        other => {
            panic!("ZKMINER_TEST_SP1_GUEST={other}: no known journal (fibonacci, ecdsa-verify)")
        }
    };

    let mut pool = WorkerPool::new(
        HashMap::new(),
        vec![env_path("ZKMINER_TEST_PROVERS_DIR")],
        Some(Duration::from_secs(900)),
    );
    let t = Instant::now();
    let connected = pool.discover_and_spawn();
    eprintln!(
        "RESULT workers {connected:?} in {:.1}s",
        t.elapsed().as_secs_f64()
    );
    assert!(
        connected.iter().any(|k| k == SP1),
        "no {SP1} (connected: {connected:?})"
    );

    // The job's programId: given (`ZKMINER_TEST_SP1_PROGRAM_ID`, as a job carries it: `zkminer run`
    // derives nothing, its measure worker checks the ELF against it), or derived by the measure worker
    // as `zkminer simulate` derives it.
    let program_id: B256 = match std::env::var("ZKMINER_TEST_SP1_PROGRAM_ID") {
        Ok(id) => id
            .parse()
            .expect("ZKMINER_TEST_SP1_PROGRAM_ID is a 0x-hex bytes32"),
        Err(_) => {
            let t = Instant::now();
            let derived = pool
                .derive_program_id("sp1", &elf, Some(Duration::from_secs(600)))
                .expect("derive the SP1 program id");
            eprintln!(
                "RESULT programId {} (SP1 vkey hash) derived in {:.1}s",
                B256::from(derived.program_id),
                t.elapsed().as_secs_f64()
            );
            B256::from(derived.program_id)
        }
    };
    let psid = sp1_groth16_v1_id();
    let first_8 = {
        let mut f = B256::ZERO;
        // The first 8 bytes, or the whole journal when it is shorter (ecdsa-verify's 4).
        f.0[..4].copy_from_slice(&(want_journal.len().min(8) as u32).to_be_bytes());
        f
    };
    // The submitter binds the journal its input commits.
    let full = descriptor(
        program_id,
        &input,
        full_hash(psid, program_id, &want_journal),
        B256::ZERO,
        "zkminer ZS10 full",
    );
    let fields = descriptor(
        program_id,
        &input,
        fields_hash(&want_journal, first_8),
        first_8,
        "zkminer ZS10 fields",
    );
    let mut wrong = want_journal.clone();
    wrong[0] ^= 1;
    let wrong_job = descriptor(
        program_id,
        &input,
        full_hash(psid, program_id, &wrong),
        B256::ZERO,
        "zkminer ZS10 wrong journal",
    );
    let job_id = |k: usize| keccak256(format!("zkminer ZS10 simulated SP1 job {k}"));
    // A host-RAM shortage is transient for the miner (`measure_cycles`: no strike, the job is tried
    // again on a later pass), so it is retried here too, every 10 s for up to
    // `ZKMINER_TEST_SP1_MEASURE_WAIT_SECS` (default 180), and each refusal is reported.
    let wait = Duration::from_secs(
        std::env::var("ZKMINER_TEST_SP1_MEASURE_WAIT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(180),
    );
    // 1 and 2 for job `k`: the pre-claim measurement and bindings, then the claim gate and the
    // (simulated) claim. Every job is measured before its claim, as the miner measures it.
    let pre_claim = |k: usize| {
        let t = Instant::now();
        let measured = loop {
            match pool.execute_cycles(
                "sp1",
                &elf,
                &input,
                Some(Duration::from_secs(300)),
                Some(program_id.0),
                None,
                None,
            ) {
                Ok(m) => break m,
                Err(e)
                    if e.downcast_ref::<zkminer_prover_protocol::types::HostMemoryShortage>()
                        .is_some()
                        && t.elapsed() < wait =>
                {
                    eprintln!(
                        "RESULT job {k}: measurement refused after {:.1}s (transient, tried again \
                         in 10 s): {e:#}",
                        t.elapsed().as_secs_f64()
                    );
                    std::thread::sleep(Duration::from_secs(10));
                }
                Err(e) => panic!(
                    "job {k}: execute (pre-claim measurement) after {:.1}s: {e:#}",
                    t.elapsed().as_secs_f64()
                ),
            }
        };
        let journal = measured
            .journal
            .clone()
            .expect("the worker reports the whole journal");
        eprintln!(
            "RESULT job {k}: executed: {} cycles, journal {} bytes, peak {} bytes, {:.1}s",
            measured.cycles,
            journal.len(),
            measured.peak_host_bytes,
            t.elapsed().as_secs_f64()
        );
        assert_eq!(
            journal, want_journal,
            "{guest}({n}) as the guest commits it"
        );
        for d in [&full, &fields] {
            check_journal_binding(d, &journal, job_id(k), PROVER)
                .expect("the measured journal satisfies the binding: the miner would claim");
        }
        assert!(
            check_journal_binding(&wrong_job, &journal, job_id(k), PROVER).is_err(),
            "a job bound to another journal must be refused before the claim"
        );
        // `run.rs`: the backend-wide gate at the table figure, then (ZS13b) this job's proof
        // charge, the table figure plus the guest's measured memory.
        let gib = |b: u64| b as f64 / (1u64 << 30) as f64;
        let table = pool.expected_host_peak("sp1");
        let fits = pool.backend_fits_for_claim(table, "sp1", 0, 1);
        let charge = pool.sp1_proof_charge(measured.peak_host_bytes);
        let admitted = charge.pick(|c| pool.backend_fits_for_claim(c, "sp1", 0, 1));
        let paused = pool.sp1_metal_paused("sp1");
        eprintln!(
            "RESULT job {k}: claim gate: SP1 table figure {:.2} GiB {}; proof charge {:.2} GiB \
             (guest {} bytes; at 2^27: {}) {}; paused: {paused:?}; claim simulated (nothing sent)",
            gib(table),
            if fits { "admits" } else { "refuses" },
            gib(charge.want),
            charge.guest,
            charge
                .at_2p27
                .map_or("none".to_string(), |c| format!("{:.2} GiB", gib(c))),
            match admitted {
                Some(c) if c == charge.want => "admits at the level".to_string(),
                Some(c) => format!("admits at 2^27's {:.2} GiB", gib(c)),
                None => "refuses".to_string(),
            }
        );
        assert!(
            fits,
            "job {k}: the claim gate refused the SP1 job on an idle Mac"
        );
        assert_eq!(
            admitted,
            Some(charge.want),
            "job {k}: a small guest's proof charge is admitted at the worker's level on an idle Mac"
        );
        assert!(
            paused.is_none(),
            "job {k}: SP1 paused on an idle Mac: {paused:?}"
        );
        (measured, journal)
    };

    let evm = LocalEvm::start();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    rt.block_on(async {
        let provider = ProviderBuilder::new().connect_http(evm.url.parse().unwrap());
        let _: serde_json::Value = provider
            .raw_request("anvil_setCode".into(), (VERIFIER_AT, code.clone()))
            .await
            .expect("anvil_setCode");
        let hash = call_verifier(
            &evm.url,
            ISP1VerifierGroth16::VERIFIER_HASHCall {}.abi_encode(),
        )
        .await
        .expect("VERIFIER_HASH()");
        assert_eq!(
            B256::from_slice(&hash),
            pins::SP1_V6_1_0_GROTH16_VERIFIER_HASH,
            "the verifier in the local EVM is not v6.1.0"
        );
    });

    // Jobs the miner measures and then does not claim (a screen it refuses on price, say): each one
    // still takes a measurement, and nothing is proved for it.
    let unclaimed: usize = std::env::var("ZKMINER_TEST_SP1_UNCLAIMED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    for u in 0..unclaimed {
        let _ = pre_claim(1000 + u);
        eprintln!("RESULT job {}: measured, not claimed", 1000 + u);
    }
    for k in 0..jobs {
        let (measured, journal) = pre_claim(k);
        // 3. Prove, as the miner's lifecycle calls it.
        let t = Instant::now();
        let mut used = None;
        let proof = pool
            .prove_min_vram(
                "sp1",
                &elf,
                &input,
                None,
                Some(Duration::from_secs(900)),
                None,
                None,
                &[],
                &[],
                &mut used,
                None,
                None,
                Some(program_id.0),
                JobCards::default(),
                measured.peak_host_bytes,
            )
            .unwrap_or_else(|e| panic!("job {k}: the SP1 proof failed: {e:#}"));
        eprintln!(
            "RESULT job {k}: proved on {used:?} in {:.1}s ({:.1}s by the worker), {} cycles, seal {} \
             bytes, journal {} bytes",
            t.elapsed().as_secs_f64(),
            proof.duration.as_secs_f64(),
            proof.cycles,
            proof.seal.len(),
            proof.journal.len()
        );
        assert_eq!(used.as_deref(), Some(SP1), "job {k} proved elsewhere");

        // 4. The checks `run.rs` makes before a fulfil, then the calldata it would send.
        let payload = proof.journal.len()
            + proof.seal.len()
            + full.inputData.len()
            + full.callbackExtraData.len()
            + full.extraVerifierData.len();
        assert!(
            payload <= MAX_FULFILL_PAYLOAD_BYTES,
            "job {k}: payload {payload} bytes"
        );
        assert_eq!(
            proof.seal.len(),
            SP1_GROTH16_SEAL_LEN,
            "job {k}: not a v6.1.0 Groth16 seal"
        );
        assert_eq!(
            proof.seal[..4],
            pins::SP1_V6_1_0_GROTH16_VERIFIER_HASH[..4],
            "job {k}: the seal's prefix is not the v6.1.0 verifier's"
        );
        assert!(proof.journal.len() <= MAX_JOURNAL_BYTES);
        assert_eq!(
            proof.journal, journal,
            "job {k}: proved and measured journals differ"
        );
        for d in [&full, &fields] {
            check_journal_binding(d, &proof.journal, job_id(k), PROVER)
                .unwrap_or_else(|e| panic!("job {k}: the proof's journal fails the binding: {e}"));
        }
        let hashed = HashedFulfil::from_descriptor(&full);
        assert_eq!(
            hashed.descriptor_hash(),
            keccak256(
                (
                    full.programId,
                    full.proofSystemId,
                    full.callbackContract,
                    full.assignedProver,
                    full.tag,
                    keccak256(&full.inputData),
                    keccak256(&full.callbackExtraData),
                    keccak256(&full.extraVerifierData),
                    full.expectedJournalHash,
                    full.journalFields,
                )
                    .abi_encode()
            ),
            "the hashed fulfil's descriptor hash"
        );
        let calldata = fulfill_job_hashed_calldata(job_id(k), &hashed, &proof.journal, &proof.seal);
        let decoded = IHemiProveFulfill::fulfillJobHashedCall::abi_decode(&calldata)
            .expect("the fulfil calldata decodes");
        assert_eq!(decoded.jobId, job_id(k));
        assert_eq!(decoded.publicValues.as_ref(), proof.journal.as_slice());
        assert_eq!(decoded.proofBytes.as_ref(), proof.seal.as_slice());
        eprintln!(
            "RESULT job {k}: fulfillJobHashed calldata {} bytes built (not sent)",
            calldata.len()
        );

        // 5. What the chain's verifier says, in the local EVM.
        let mut flipped = proof.seal.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        let mut other_values = proof.journal.clone();
        other_values[0] ^= 1;
        let other_program = keccak256(program_id);
        rt.block_on(async {
            call_verifier(
                &evm.url,
                verify_call(program_id, &proof.journal, &proof.seal),
            )
            .await
            .unwrap_or_else(|e| panic!("job {k}: the SP1 verifier rejects the proof: {e}"));
            for (what, data) in [
                (
                    "another programId",
                    verify_call(other_program, &proof.journal, &proof.seal),
                ),
                (
                    "other public values",
                    verify_call(program_id, &other_values, &proof.seal),
                ),
                (
                    "a flipped seal bit",
                    verify_call(program_id, &proof.journal, &flipped),
                ),
            ] {
                let r = call_verifier(&evm.url, data).await;
                assert!(r.is_err(), "job {k}: the verifier accepted {what}");
                eprintln!("RESULT job {k}: verifier reverts on {what}");
            }
        });
        eprintln!("RESULT job {k}: the pinned SP1 v6.1.0 verifier accepts the proof (eth_call, local EVM)");
    }
    pool.shutdown_all();
}
