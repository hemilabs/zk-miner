//! Single worker process handle.
//!
//! Manages the lifecycle of a subprocess worker: spawn, handshake, IPC, shutdown.

#[cfg(windows)]
use crate::windows_sandbox::WorkerChild as Child;
use std::collections::HashMap;
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::process::Child;
use std::process::{Command, Stdio};

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Environment-variable names that must NEVER be passed to a prover worker or the sp1-gpu-server it
/// forks (they carry the operator's signing secret, or another credential of the host's). Workers
/// prove; they never sign a chain tx, call an API or reach an RPC node. Matches the default
/// `ZKMINER_PRIVATE_KEY` plus common secret-bearing patterns: secrets, passwords, tokens
/// (`AWS_SESSION_TOKEN`, `GITHUB_TOKEN`), API and access keys, credentials (files too:
/// `GOOGLE_APPLICATION_CREDENTIALS`), and RPC URLs, which often carry a provider's key in their
/// path. Not `_URL` as such: an SDK's download or cache location is a URL too. No variable a worker,
/// its SDKs or a GPU runtime (CUDA, HIP, oneAPI) reads is named so. An operator using a
/// non-standard `key_env_var` that matches none of these should add it here.
fn is_secret_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.contains("PRIVATE_KEY")
        || upper.contains("SECRET")
        || upper == "MNEMONIC"
        || upper.ends_with("_MNEMONIC")
        || upper.contains("SEED_PHRASE")
        || upper.contains("PASSWORD")
        || upper.contains("PASSWD")
        || upper.contains("TOKEN")
        || upper.contains("API_KEY")
        || upper.contains("APIKEY")
        || upper.contains("ACCESS_KEY")
        || upper.contains("CREDENTIAL")
        || upper == "RPC_URL"
        || upper.ends_with("_RPC_URL")
}

/// Whether `name`=`value` is a proxy setting that may carry a user name and password
/// (`http://user:password@proxy:3128`): `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY`, in either
/// case, whose value has an `@` (or is not text). Such a setting is not passed to a worker, which
/// may end up running a requester's code with its environment in reach. A proxy named without
/// credentials is no secret and is kept: a worker's one-time setup downloads may need it.
fn is_proxy_with_credentials(name: &str, value: &std::ffi::OsStr) -> bool {
    matches!(
        name.to_ascii_uppercase().as_str(),
        "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY"
    ) && value.to_str().is_none_or(|v| v.contains('@'))
}

/// Sanitize a line of worker stderr before it reaches the operator's terminal or log file.
///
/// A guest's stdout is routed onto the worker's stderr (fd 1 → 2), so a malicious guest ELF can
/// emit arbitrary bytes here. Forwarding them verbatim would let it inject ANSI/terminal escape
/// sequences into the operator's console or forge log lines (via carriage returns). Strip control
/// characters (keep tab) and cap the length so neither is possible.
/// Bidi/directional-format chars and line/paragraph separators that `char::is_control()` (Cc-only)
/// does not catch but that still reorder or forge log lines (Trojan-Source, CVE-2021-42574). Kept in
/// sync with `zkminer_chain::programs::sanitize_log`'s `is_log_unsafe_format`; a guest's stdout is
/// forwarded through here, so it needs the same hardening the structured-error sanitizer already has.
fn is_worker_log_unsafe_format(c: char) -> bool {
    matches!(
        c,
        '\u{2028}' | '\u{2029}'               // line / paragraph separator (Zl, Zp)
        | '\u{200E}' | '\u{200F}' | '\u{061C}' // LRM / RLM / ALM
        | '\u{202A}'..='\u{202E}'             // LRE / RLE / PDF / LRO / RLO
        | '\u{2066}'..='\u{2069}'             // LRI / RLI / FSI / PDI (isolates)
        // Invisible characters (format or filler): text in them is drawn as nothing, so a name
        // or a refused URI could hide part of itself. Kept out at the price of an emoji joined by
        // a zero-width joiner or a variation selector showing as its parts.
        | '\u{00AD}' | '\u{034F}' | '\u{180E}'   // soft hyphen, grapheme joiner, Mongolian VS
        | '\u{200B}'..='\u{200D}'             // zero-width space / non-joiner / joiner
        | '\u{2060}'..='\u{2064}'             // word joiner, invisible operators
        | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' // variation selectors, zero-width no-break space
        | '\u{E0000}'..='\u{E007F}'           // tag characters
        | '\u{E0100}'..='\u{E01EF}'           // variation selectors supplement
        | '\u{180B}'..='\u{180D}' | '\u{180F}' // Mongolian free variation selectors
        | '\u{2065}' | '\u{206A}'..='\u{206F}' // unassigned, deprecated format controls
        | '\u{FFF9}'..='\u{FFFB}'             // interlinear annotation
        | '\u{1BCA0}'..='\u{1BCA3}'           // shorthand format controls
        | '\u{1D173}'..='\u{1D17A}'           // musical format controls
        | '\u{115F}' | '\u{1160}' | '\u{3164}' | '\u{FFA0}' // Hangul fillers: blank width
    )
}

fn sanitize_worker_line(line: &str) -> String {
    const MAX: usize = 2048;
    let mut out: String = line
        .chars()
        .filter(|&c| c == '\t' || (!c.is_control() && !is_worker_log_unsafe_format(c)))
        .take(MAX)
        .collect();
    if line.chars().count() > MAX {
        out.push_str("…[truncated]");
    }
    out
}

/// Inherited variables a worker must never see because they change how a guest runs, not just how
/// fast. `DUMP_ELF_OUTPUT`: SP1 reads it in the guest's `DUMP_ELF` syscall (a no-op when unset),
/// and SP1's native executor aborts on that syscall when it is set (`JitContext::elf_info` is
/// `unimplemented!()` at sp1 9a0de74), so a guest that makes the call would fail to measure or
/// prove on a host that happens to export it, and on no other.
const GUEST_VISIBLE_ENV: &[&str] = &["DUMP_ELF_OUTPUT"];

/// The directories a risc0 worker's witness proofs use: the retention store (read) and the
/// directory its own segment directory is made below (`WITNESS_READ_DIR_ENV`,
/// `WITNESS_SEGMENT_DIR_ENV`). Passed to every risc0 worker spawned from now on that proves jobs
/// (never one that only measures, nor the Keccak unit: [`NO_WITNESS_DIRS`]), which confines itself
/// before its first guest: to the store, to read, and to a directory of its own below the other,
/// to write. The retention store alone to every proving SP1 worker (`witness_dirs_env`). Unset: a
/// worker reads and writes neither (no witness jobs).
static RISC0_WITNESS_DIRS: std::sync::OnceLock<(PathBuf, PathBuf)> = std::sync::OnceLock::new();

/// Set the directories passed to risc0 workers spawned from now on (see `RISC0_WITNESS_DIRS`). Once
/// per process. Made absolute: a worker's current directory is not the miner's (on Windows, its own
/// directory: `windows_sandbox::spawn_worker`).
pub fn set_risc0_witness_dirs(retention: PathBuf, segments: PathBuf) {
    let absolute = |dir: PathBuf| std::path::absolute(&dir).unwrap_or(dir);
    let _ = RISC0_WITNESS_DIRS.set((absolute(retention), absolute(segments)));
}

/// Test hooks the released worker binaries read from their environment: `RISC0_TEST_INJECT_INVALID`
/// (the first N proofs of a risc0 worker fail on purpose) and `ZKMINER_TEST_FORCE_FAIL` (the named
/// warm-up and benchmark steps fail on purpose). They are for a worker started by hand or by a
/// test. A miner does not pass them on, from its own environment or from an override
/// ([`worker_env`]): left in a service's environment after a test run, the first one failed every
/// proof of every claimed job, each released at its penalty. Unless the miner was built for the
/// tests ([`PASS_TEST_HOOKS`]).
const TEST_HOOK_ENV: &[&str] = &["RISC0_TEST_INJECT_INVALID", "ZKMINER_TEST_FORCE_FAIL"];

/// Whether [`TEST_HOOK_ENV`] reaches the workers: only in a build with the `testing` feature, which
/// no released miner has.
const PASS_TEST_HOOKS: bool = cfg!(feature = "testing");

/// Whether `name` is one of [`TEST_HOOK_ENV`] (in any case: Windows reads a variable's name so).
fn is_test_hook(name: &str) -> bool {
    TEST_HOOK_ENV.iter().any(|h| h.eq_ignore_ascii_case(name))
}

/// In a worker's overrides, from whoever spawns one that proves no requester's job (a measure
/// worker, the Keccak unit): such a worker is told of no witness directory ([`worker_env`], which
/// does not pass this on). A measure worker runs every requester's guest before any claim, for
/// free, and would otherwise be let into the retention store and the segments of the proofs under
/// way; it needs neither.
pub(crate) const NO_WITNESS_DIRS: &str = "ZKMINER_NO_WITNESS_DIRS";

/// In a worker's overrides, from whoever spawns one that only measures: the commit, in bytes, its
/// processes may hold together (Windows: the limit on its job, `windows_job::new_worker_job_limited`;
/// elsewhere ignored). For the spawn alone ([`worker_env`] does not pass it on). A worker that cannot
/// be given it is not started.
pub const JOB_COMMIT_LIMIT: &str = "ZKMINER_WORKER_JOB_COMMIT_LIMIT";

/// The job commit limit `overrides` ask for ([`JOB_COMMIT_LIMIT`]): `Err` for a value that is not a
/// positive number of bytes, so that a measure worker is never started without one by a slip.
fn job_commit_limit(overrides: &HashMap<String, String>) -> Result<Option<u64>> {
    match overrides.get(JOB_COMMIT_LIMIT) {
        None => Ok(None),
        Some(v) => match v.trim().parse::<u64>() {
            Ok(bytes) if bytes > 0 => Ok(Some(bytes)),
            _ => anyhow::bail!("{JOB_COMMIT_LIMIT} is not a number of bytes: {v:?}"),
        },
    }
}

/// Whether a worker spawned with `overrides` proves jobs, and so is told of the witness directories:
/// not one marked [`NO_WITNESS_DIRS`], nor an SP1 worker that only measures.
fn proves_jobs(overrides: &HashMap<String, String>) -> bool {
    !overrides.contains_key(NO_WITNESS_DIRS)
        && !overrides.contains_key(zkminer_prover_protocol::types::SP1_MEASURE_ONLY_ENV)
}

/// Settings of the pinned risc0 and SP1 SDKs that hand proving or execution to someone else (a
/// remote service, an external `r0vm`, a Docker image), fetch what they prove with from elsewhere, or
/// put them in a developer mode whose proofs are not real. No worker of the miner's uses any of them:
/// every one proves and executes locally with real proofs, and has no network once it runs a guest
/// (see `zkminer_witness_sandbox::confine`). So none reaches a worker, from the miner's environment
/// or the dispatcher's overrides, and every worker gets `RISC0_PROVER=local`.
const REMOTE_PROVER_AND_DEV_ENV: &[&str] = &[
    // risc0-zkvm: `default_prover` / `default_executor` (Bonsai, an `r0vm` over IPC, the actor
    // prover), dev mode (fake receipts), and skipping the prover's own check of its receipts.
    "BONSAI_API_URL",
    "BONSAI_API_KEY",
    "BONSAI_POLL_INTERVAL_MS",
    "RISC0_PROVER",
    "RISC0_EXECUTOR",
    "RISC0_SERVER_PATH",
    "RISC0_DEV_MODE",
    "RISC0_SKIP_VERIFY",
    // sp1-sdk: `ProverClient::from_env` (the prover network and its key), its simulation skip,
    // developer circuits (built locally or downloaded from S3), a token for downloading
    // `sp1-gpu-server` from GitHub, gnark's Docker image, and the recursion's vk-check bypass.
    "SP1_PROVER",
    "NETWORK_RPC_URL",
    "NETWORK_PRIVATE_KEY",
    "SKIP_SIMULATION",
    "SP1_CIRCUIT_MODE",
    "DEV_GITHUB_TOKEN",
    "SP1_GNARK_IMAGE",
    "WITHOUT_VK_VERIFICATION",
];

/// The GPU runtimes' device visibility variables. Not passed from the miner's environment to a
/// worker pinned to a card: its pin is an index over every device (as discovery numbers them, and
/// its HIP probe drops these too), and the check of which card it is on asks its runtime inside
/// the worker. An inherited `CUDA_VISIBLE_DEVICES=1` left an SP1 CUDA worker, which takes no
/// `CUDA_VISIBLE_DEVICES` of the miner's (its SDK gives the server one), seeing a renumbered subset,
/// and every SP1 slot was declined as GPU-GONE on a healthy host. HIP reads `CUDA_VISIBLE_DEVICES`
/// and `GPU_DEVICE_ORDINAL` too, and ROCr `ROCR_VISIBLE_DEVICES` under HIP's.
const DEVICE_VISIBILITY_ENV: &[&str] = &[
    "CUDA_VISIBLE_DEVICES",
    "HIP_VISIBLE_DEVICES",
    "ROCR_VISIBLE_DEVICES",
    "GPU_DEVICE_ORDINAL",
    "ZE_AFFINITY_MASK",
];

/// Switches of the pinned SDKs that make a worker's proofs fail on purpose, skip a check whose
/// absence gives invalid proofs, or write a file where the variable says. Never for a worker,
/// whoever sets them. `SP1_WRAP_VERIFY_FAIL_INJECT`: the SP1 fork's test hook, live in every
/// released `sp1-gpu-server` (the final wrap's check fails that many times, so every claimed SP1
/// job failed and was released at its penalty). `RISC0_EVAL_CHECK_SKIP_SYNC`: the risc0 fork's,
/// which by its own comment gives invalid multi-segment proofs on RDNA3 and Blackwell.
/// `RISC0_PPROF_OUT`: the executor writes a profile to that path; `RISC0_DUMP_PATH` and
/// `RISC0_WORK_DIR`: the prover writes its intermediate files (the guest's memory among them) there.
/// `CUDA_INJECTION64_PATH` (and the 32-bit one): the CUDA driver loads the DLL it names into the
/// worker at `cuInit`, as a profiler's. `SP1_WORKER_MAX_COMPOSE_ARITY`,
/// `SP1_WORKER_MAX_REDUCE_ARITY`, `SP1_WORKER_VERIFY_INTERMEDIATES`: they change how a proof's
/// compress tree is cut or its intermediate proofs checked, which the pre-claim provability check
/// takes at SP1's defaults (`sp1_check::SETTINGS_THE_CHECK_ASSUMES_DEFAULT`).
const NOT_FOR_WORKERS_ENV: &[&str] = &[
    "SP1_WORKER_MAX_COMPOSE_ARITY",
    "SP1_WORKER_MAX_REDUCE_ARITY",
    "SP1_WORKER_VERIFY_INTERMEDIATES",
    "SP1_WRAP_VERIFY_FAIL_INJECT",
    "RISC0_EVAL_CHECK_SKIP_SYNC",
    "RISC0_PPROF_OUT",
    "RISC0_DUMP_PATH",
    "RISC0_WORK_DIR",
    "CUDA_INJECTION64_PATH",
    "CUDA_INJECTION32_PATH",
];

/// The names a worker is given of the miner's environment ([`worker_env`]; matched without case on
/// Windows, whose lookups ignore it): what Windows, the C runtime and the loaders read, where
/// temporary files go, the host's proxies and certificates (a warm-up's downloads), and the Go
/// runtime's settings (SP1's gnark). With [`WORKER_ENV_PREFIXES`], nothing else: a variable a
/// launcher or a secrets manager put in the miner's environment (an RPC key under a name of its own,
/// a database URL) never reaches a process that runs a requester's guest.
const WORKER_ENV_NAMES: &[&str] = &[
    // Windows.
    "SystemRoot",
    "windir",
    "SystemDrive",
    "ComSpec",
    "PATHEXT",
    "APPDATA",
    "LOCALAPPDATA",
    "ProgramData",
    "ALLUSERSPROFILE",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "PUBLIC",
    "OS",
    "NUMBER_OF_PROCESSORS",
    "COMPUTERNAME",
    "USERNAME",
    "USERDOMAIN",
    "HOMEDRIVE",
    "HOMEPATH",
    "DriverData",
    // Both.
    "PATH",
    "HOME",
    "USERPROFILE",
    "TEMP",
    "TMP",
    "TMPDIR",
    // Unix.
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LANGUAGE",
    "TZ",
    "LD_LIBRARY_PATH",
    "DYLD_LIBRARY_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    // Downloads (a proxy that carries credentials is dropped all the same).
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    // The Go runtime of SP1's gnark.
    "GOGC",
    "GOMAXPROCS",
    "GOMEMLIMIT",
    "GODEBUG",
    "GOTRACEBACK",
    // The GPU driver's own settings where they are not a family below.
    "NVCC",
];

/// The families of names a worker is given ([`WORKER_ENV_NAMES`]): the processor's description and
/// the locale, the desktop's directories (Linux), the GPU runtimes' settings (CUDA and NVIDIA's
/// driver, ROCm/HIP and AMD's, oneAPI's Level Zero, SYCL, the unified runtime and the graphics
/// compiler, Metal), Docker's (the risc0 Groth16 helper), the zkVM SDKs' and the miner's own, and
/// Rust's and Rayon's. The switches in those families that fake or weaken proofs are taken out by
/// name ([`REMOTE_PROVER_AND_DEV_ENV`], [`NOT_FOR_WORKERS_ENV`]).
const WORKER_ENV_PREFIXES: &[&str] = &[
    "PROCESSOR_",
    "LC_",
    "XDG_",
    "CUDA_",
    "NVIDIA_",
    "__NV_",
    "HIP_",
    "HSA_",
    "ROCR_",
    "ROCM_",
    "AMD_",
    "GPU_",
    "HCC_",
    "ZE_",
    "SYCL_",
    "ONEAPI_",
    "UR_",
    "IGC_",
    "NEO",
    "OCL_",
    "MTL_",
    "DOCKER_",
    "RISC0_",
    "SP1_",
    "ZKMINER_",
    "RUST_",
    "RAYON_",
];

/// The family of the tests' stand-in worker's settings (`mock-worker`, `src/bin/mock_worker.rs`:
/// the backend it reports, the journal and seal it replays, a failure, delay or crash to act out). A
/// test sets them in the environment of the miner it starts (the localnet and `zkminer benchmark`
/// tests), and they reach the workers ([`is_worker_env_name`]), as every inherited name did before
/// the allow-list. No worker the miner ships reads a `MOCK_*` name
/// (`no_shipped_code_reads_a_mock_setting`), and the mock worker is built only with the `testing`
/// feature: in a released miner they reach workers that ignore them. Unlike [`TEST_HOOK_ENV`], none
/// changes what a real worker does. A secret-like name in the family is still dropped.
const MOCK_WORKER_ENV_PREFIX: &str = "MOCK_";

/// Whether `a` and `b` name the same variable: without case on Windows, exactly elsewhere.
fn same_env_name(a: &str, b: &str) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// Whether an inherited variable named `name` is one a worker is given ([`WORKER_ENV_NAMES`],
/// [`WORKER_ENV_PREFIXES`], [`MOCK_WORKER_ENV_PREFIX`]). Proxy settings are matched without case
/// everywhere: both spellings are in use.
fn is_worker_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    WORKER_ENV_NAMES
        .iter()
        .any(|n| same_env_name(n, name) || (n.ends_with("_PROXY") && n.eq_ignore_ascii_case(name)))
        || WORKER_ENV_PREFIXES
            .iter()
            .chain(std::iter::once(&MOCK_WORKER_ENV_PREFIX))
            .any(|p| {
                if cfg!(windows) {
                    upper.starts_with(p)
                } else {
                    name.starts_with(p)
                }
            })
}

/// Whether `name` must never reach a worker, from the miner's environment or the dispatcher's
/// overrides: [`REMOTE_PROVER_AND_DEV_ENV`], [`NOT_FOR_WORKERS_ENV`], the dispatcher's own markers
/// ([`NO_WITNESS_DIRS`], [`JOB_COMMIT_LIMIT`]) and the workers' test hooks. Matched as the worker's own lookups match: without case on Windows.
fn is_never_for_workers(name: &str) -> bool {
    REMOTE_PROVER_AND_DEV_ENV
        .iter()
        .chain(NOT_FOR_WORKERS_ENV)
        .any(|n| same_env_name(n, name))
        || same_env_name(NO_WITNESS_DIRS, name)
        || same_env_name(JOB_COMMIT_LIMIT, name)
        || (!PASS_TEST_HOOKS && is_test_hook(name))
}

/// The environment a worker for `backend` starts with: of `inherited`, only the names it needs
/// ([`is_worker_env_name`]), less secret-named variables, proxy settings that carry credentials
/// ([`is_proxy_with_credentials`]) and [`GUEST_VISIBLE_ENV`]; then the dispatcher's `overrides`;
/// none of either that must never reach it ([`is_never_for_workers`]); then on Windows `HOME` and
/// `USERPROFILE` set to the miner's home, and for an SP1 worker where its stripped circuit is
/// ([`sp1_stripped_circuit_root`]); `RISC0_PROVER=local`, and for a worker that proves jobs the
/// witness directories (see [`set_risc0_witness_dirs`], [`NO_WITNESS_DIRS`]). Later entries win.
fn worker_env(
    backend: &str,
    inherited: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
    overrides: &HashMap<String, String>,
) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    // A worker pinned to a card (`gpu_env` names it) sees the devices discovery numbered, all of
    // them: the operator's own visibility variables are not passed on, and the pin's are set below.
    let pinned = overrides.contains_key(zkminer_prover_protocol::types::GPU_PCI_BUS_ID_ENV);
    let mut env: Vec<(std::ffi::OsString, std::ffi::OsString)> = inherited
        .into_iter()
        // A name that is not text is no name a worker needs.
        .filter(|(k, v)| {
            k.to_str().is_some_and(|k| {
                is_worker_env_name(k)
                    && !is_secret_env_name(k)
                    && !GUEST_VISIBLE_ENV.iter().any(|g| same_env_name(g, k))
                    && !is_proxy_with_credentials(k, v)
                    && !(pinned && DEVICE_VISIBILITY_ENV.iter().any(|d| same_env_name(d, k)))
            })
        })
        .chain(overrides.iter().map(|(k, v)| (k.into(), v.into())))
        .filter(|(k, _)| !k.to_str().is_some_and(is_never_for_workers))
        .collect();
    // Windows: a worker's home is the miner's (`dirs::home_dir`, the profile), whatever `HOME` the
    // miner was started with. The SP1 SDK runs `~/.sp1/bin`'s server from below `HOME` first; the
    // miner installs it below the profile, and that is what `zkminer doctor` checks.
    #[cfg(windows)]
    if let Some(home) = dirs::home_dir() {
        env.push(("HOME".into(), home.clone().into()));
        env.push(("USERPROFILE".into(), home.into()));
    }
    // Windows: an SP1 server builds and reads its stripped Groth16 circuit only beside the circuit
    // installed at Medium (`SP1_GROTH16_R1CS_CACHE` names the one place it looks). Without it the
    // server's next place is `<temp>\sp1-groth16`, and a Low worker's temporary directory is the one
    // every Low worker writes: a copy there, or a marker of the Medium copy held open so it does not
    // read, would have every card prove with what a guest planted. An operator's own setting is kept.
    #[cfg(windows)]
    if backend == zkminer_prover_protocol::BACKEND_SP1 {
        if let Some(root) = sp1_stripped_circuit_root(&env) {
            env.push((SP1_R1CS_CACHE_ENV.into(), root.into()));
        }
    }
    // risc0's own default anyway (the workers call the local prover and executor directly); set so
    // anything that asks `default_prover` gets it too.
    env.push(("RISC0_PROVER".into(), "local".into()));
    env.extend(witness_dirs_env(
        backend,
        proves_jobs(overrides),
        RISC0_WITNESS_DIRS.get(),
    ));
    env
}

/// The variable that names where the SP1 server keeps its stripped Groth16 circuit, and the only
/// place it then looks (hemilabs/sp1 `groth16_bn254.rs` `stripped_r1cs_dirs`).
#[cfg(any(windows, test))]
const SP1_R1CS_CACHE_ENV: &str = "SP1_GROTH16_R1CS_CACHE";

/// Where an SP1 worker's server keeps its stripped circuit (see `worker_env`): the directory that
/// holds the Groth16 circuit (`~/.sp1/circuits/groth16`, or `SP1_GROTH16_CIRCUIT_PATH`), which the
/// Medium install writes and Low processes only read. `None` when `env` names one already (an
/// operator's, in any case, as Windows reads names) or there is no home to find it in.
#[cfg(any(windows, test))]
fn sp1_stripped_circuit_root(env: &[(std::ffi::OsString, std::ffi::OsString)]) -> Option<PathBuf> {
    if env
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case(SP1_R1CS_CACHE_ENV))
    {
        return None;
    }
    zkminer_prover_protocol::sp1_circuit::groth16_dir()?
        .parent()
        .map(Path::to_path_buf)
}

/// The witness directories a worker for `backend` is given, if it `proves` jobs: a risc0 worker the
/// retention store (to read) and the segment directory (its own directory is made below it, and is
/// all of it that it may write); an SP1 worker the retention store alone, read-only (its witness
/// proof reads `W` there, after it confined itself; it writes no segments). Nothing without `dirs`
/// (no witness jobs), and nothing to a worker that proves none ([`proves_jobs`]).
fn witness_dirs_env(
    backend: &str,
    proves: bool,
    dirs: Option<&(PathBuf, PathBuf)>,
) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    use zkminer_prover_protocol::types::{WITNESS_READ_DIR_ENV, WITNESS_SEGMENT_DIR_ENV};
    let Some((retention, segments)) = dirs.filter(|_| proves) else {
        return Vec::new();
    };
    if backend.starts_with("risc0") {
        vec![
            (WITNESS_READ_DIR_ENV.into(), retention.into()),
            (WITNESS_SEGMENT_DIR_ENV.into(), segments.into()),
        ]
    } else if backend == zkminer_prover_protocol::BACKEND_SP1 {
        vec![(WITNESS_READ_DIR_ENV.into(), retention.into())]
    } else {
        Vec::new()
    }
}

/// Ends the install process `pid` started at `started` (its start time), if it is still that one.
fn end_install(pid: u32, started: Option<u64>) -> bool {
    #[cfg(windows)]
    {
        crate::memory::terminate_if_our_worker(pid, started)
    }
    #[cfg(unix)]
    {
        let ours = started.is_some() && crate::memory::pid_starttime(pid) == started;
        // SAFETY: a signal to a process this one started and has not reaped (its start time
        // matches), so the pid cannot have been reused.
        ours && unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) } == 0
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (pid, started);
        false
    }
}

/// Before a warm-up: what it downloads or builds in the user's profile (`~/.risc0`, `~/.sp1`),
/// installed by the worker binary at `path` run with `--install-artifacts` at the miner's own
/// integrity (Medium on Windows), with the environment its slot's workers get but no Low
/// directory. Windows: a worker at Low integrity cannot write those directories, and must not be
/// able to: every worker reads what is there. Every OS: a warm-up that proves on its card holds the
/// card's guard, and must not hold it through a download and an unpack (`warm_up_slot`). No GPU and
/// no guest in it, and it reads nothing a Low process can write but the SP1 Groth16 queue's lock
/// files. `progress` is told each step, as a warm-up's are; ended at `timeout`. Once it succeeded
/// for a binary (and SP1 server build) it is not run again in this process. What it said it did, or
/// why it failed, with its last output.
pub(crate) fn install_artifacts_at_medium(
    backend: &str,
    path: &Path,
    env_overrides: &HashMap<String, String>,
    timeout: Duration,
    progress: &mut dyn FnMut(zkminer_prover_protocol::SetupStep),
) -> Result<String> {
    use std::io::Read;
    static DONE: std::sync::Mutex<std::collections::BTreeSet<(PathBuf, Option<String>)>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    let key = (
        path.to_path_buf(),
        env_overrides.get("SP1_GPU_SERVER_NAME").cloned(),
    );
    if DONE
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .contains(&key)
    {
        return Ok("installed already in this run".to_string());
    }
    let env = worker_env(backend, std::env::vars_os(), env_overrides);
    // In its own directory, as a worker starts (`windows_sandbox::medium_command`).
    #[cfg(windows)]
    let mut command = {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut command = crate::windows_sandbox::medium_command(path);
        // Its own hidden console: the miner's Ctrl+C is not for it.
        command.creation_flags(CREATE_NO_WINDOW);
        command
    };
    #[cfg(not(windows))]
    let mut command = {
        let mut command = std::process::Command::new(path);
        if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            command.current_dir(dir);
        }
        command
    };
    // Through `proc::spawn`: on Windows no worker's pipe ends are inheritable meanwhile.
    let mut child = zkminer_prover_protocol::proc::spawn(
        command
            .arg(zkminer_prover_protocol::types::INSTALL_ARTIFACTS_ARG)
            .env_clear()
            .envs(env.iter().map(|(k, v)| (k, v)))
            .env_remove(zkminer_prover_protocol::types::LOW_INTEGRITY_WORKER_ENV)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )
    .with_context(|| format!("cannot run {} to install its artifacts", path.display()))?;
    let pid = child.id();
    let started = crate::memory::pid_starttime(pid);
    // The threads that read its stderr and end it at `timeout`. One that cannot be started (out of
    // memory to commit, where Windows refuses new threads) ends the installer: it is not left to
    // run with nothing to read its output or bound its time.
    let refused = |child: &mut std::process::Child, what: &str, e: std::io::Error| {
        let _ = child.kill();
        guard_thread_refused(
            &format!(
                "the {what} of {}'s install step, which was ended",
                path.display()
            ),
            &e,
        );
        anyhow::anyhow!(
            "{} {}: no thread for its {what} ({e})",
            path.display(),
            zkminer_prover_protocol::types::INSTALL_ARTIFACTS_ARG
        )
    };
    // Its last lines, for a failure; read to the end, so it never blocks on a full pipe: the first
    // 16 MiB kept (as text, whatever its encoding), the rest drained.
    let tail = match child.stderr.take() {
        None => None,
        Some(stderr) => Some(
            guard_thread("install-artifacts-stderr".into(), move || {
                let mut stderr = std::io::BufReader::new(stderr);
                let mut bytes = Vec::new();
                let _ = (&mut stderr).take(16 * 1024 * 1024).read_to_end(&mut bytes);
                let _ = std::io::copy(&mut stderr, &mut std::io::sink());
                let text = String::from_utf8_lossy(&bytes);
                let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
                lines[lines.len().saturating_sub(4)..]
                    .iter()
                    .map(|l| sanitize_worker_line(l))
                    .collect::<Vec<_>>()
                    .join(" | ")
            })
            .map_err(|e| refused(&mut child, "output reader", e))?,
        ),
    };
    let done = Arc::new(AtomicBool::new(false));
    let watchdog = {
        let done = done.clone();
        guard_thread("install-artifacts-watchdog".into(), move || {
            let deadline = Instant::now() + timeout;
            while Instant::now() < deadline {
                if done.load(Ordering::Acquire) {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            !done.load(Ordering::Acquire) && end_install(pid, started)
        })
        .map_err(|e| refused(&mut child, "time limit", e))?
    };
    let mut stdout = BufReader::new(child.stdout.take().context("no stdout")?);
    let answer = loop {
        match read_message::<_, WorkerResponse>(&mut stdout) {
            Ok(WorkerResponse::SetupProgress {
                status,
                done_bytes,
                total_bytes,
                ..
            }) => progress(zkminer_prover_protocol::SetupStep {
                status,
                done_bytes,
                total_bytes,
            }),
            Ok(WorkerResponse::WarmupDone { summary, .. }) => break Ok(summary),
            Ok(WorkerResponse::Error { message, .. }) => break Err(message),
            Ok(other) => break Err(format!("it answered {}", other.describe())),
            Err(e) => break Err(format!("no answer ({e})")),
        }
    };
    // Reaped under the watchdog: a child that hangs on its way out is ended at `timeout` like one
    // that hangs before answering. Its stdout is closed first, so one still writing (a worker of
    // another build, whose frames did not parse) gets a broken pipe rather than blocking on a full
    // one that nothing reads.
    drop(stdout);
    let status = child.wait();
    done.store(true, Ordering::Release);
    let timed_out = watchdog.join().unwrap_or(false);
    let tail = tail.and_then(|t| t.join().ok()).unwrap_or_default();
    match answer {
        Ok(summary) => {
            DONE.lock().unwrap_or_else(|p| p.into_inner()).insert(key);
            Ok(summary)
        }
        Err(why) => {
            let mut why = format!(
                "{} {} failed: {why}",
                path.display(),
                zkminer_prover_protocol::types::INSTALL_ARTIFACTS_ARG
            );
            if timed_out {
                why.push_str(&format!(" (ended after {} s)", timeout.as_secs()));
            } else if let Ok(status) = status {
                why.push_str(&format!(" ({status})"));
            }
            if !tail.is_empty() {
                why.push_str(&format!("; its last output: {tail}"));
            }
            bail!(why)
        }
    }
}

/// A worker's last lines of output, kept whether or not they are forwarded: forwarding is off by
/// default, and a worker that crashed otherwise said only "process died (EOF)". Kept as the raw
/// bytes (each capped), sanitized only when read, so that a drainer that forwards nothing does no
/// per-line formatting.
type RecentOutput = std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<Vec<u8>>>>;

/// How many of a worker's last lines are kept, and how much of each: bounded, as a guest's own output
/// reaches the worker's stderr. The raw cap leaves room for multi-byte characters.
const RECENT_OUTPUT_LINES: usize = 12;
const RECENT_OUTPUT_LINE_CHARS: usize = 240;
const RECENT_OUTPUT_LINE_BYTES: usize = 4 * RECENT_OUTPUT_LINE_CHARS;

fn remember_output(recent: &RecentOutput, raw: &[u8]) {
    let mut lines = recent.lock().unwrap_or_else(|p| p.into_inner());
    if lines.len() == RECENT_OUTPUT_LINES {
        lines.pop_front();
    }
    lines.push_back(raw[..raw.len().min(RECENT_OUTPUT_LINE_BYTES)].to_vec());
}

/// [`RecentOutput`] as text: each line sanitized and capped at `RECENT_OUTPUT_LINE_CHARS`, empty
/// ones left out.
fn recent_lines(recent: &RecentOutput) -> Vec<String> {
    recent
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .map(|raw| {
            sanitize_worker_line(&String::from_utf8_lossy(raw))
                .chars()
                .take(RECENT_OUTPUT_LINE_CHARS)
                .collect::<String>()
        })
        .filter(|line| !line.is_empty())
        .collect()
}

/// What happens to a worker's output (its stderr, onto which the worker puts each guest's stdout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerOutput {
    /// Neither forwarded nor counted in the log (the dashboard: the log file is all there is, and
    /// stderr would corrupt the screen).
    Suppress,
    /// Not forwarded; one line per worker per minute in which it printed says how many lines and
    /// bytes, not what (the default: a guest's output must not reach a log no one rotates).
    Tally,
    /// Forwarded line by line to tracing target `worker` (rate-capped), for debugging a guest
    /// (`ZKMINER_WORKER_OUTPUT=stderr`; unsafe with a hostile guest, whose output it is).
    Forward,
}

/// The current [`WorkerOutput`], as its index.
static WORKER_OUTPUT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(1);

/// Where a forwarded `[WITSUM]` / `[EVALCHECK_DIFF]` line goes on stderr: the miner's console queue
/// ([`set_forward_line_writer`]), so that a stderr nobody reads (a paused console, a service
/// wrapper's stalled pipe) holds no worker's drain thread, and through it the worker.
static FORWARD_LINE: std::sync::OnceLock<fn(&str)> = std::sync::OnceLock::new();

/// Send forwarded worker lines to `write` ([`FORWARD_LINE`]); the first call wins.
pub fn set_forward_line_writer(write: fn(&str)) {
    let _ = FORWARD_LINE.set(write);
}

/// A forwarded line, to [`FORWARD_LINE`]'s writer, or to stderr itself where none is set. Not
/// `eprintln!`, which panics on a terminal gone away (a hung-up session the miner outlives),
/// taking the drain thread with it.
fn forward_line(line: &str) {
    match FORWARD_LINE.get() {
        Some(write) => write(line),
        None => {
            use std::io::Write;
            let _ = writeln!(std::io::stderr(), "{line}");
        }
    }
}

/// Set what happens to the output of every worker from now on (see [`WorkerOutput`]).
pub fn set_worker_output(mode: WorkerOutput) {
    let index = match mode {
        WorkerOutput::Suppress => 0,
        WorkerOutput::Tally => 1,
        WorkerOutput::Forward => 2,
    };
    WORKER_OUTPUT.store(index, Ordering::Relaxed);
}

fn worker_output() -> WorkerOutput {
    match WORKER_OUTPUT.load(Ordering::Relaxed) {
        0 => WorkerOutput::Suppress,
        2 => WorkerOutput::Forward,
        _ => WorkerOutput::Tally,
    }
}

/// How often [`WorkerOutput::Tally`] reports a worker that printed.
const OUTPUT_TALLY_PERIOD: Duration = Duration::from_secs(60);

/// A worker's output counted since the last report: lines and bytes, never content.
#[derive(Debug)]
struct OutputTally {
    lines: u64,
    bytes: u64,
    since: Instant,
}

impl OutputTally {
    fn new(now: Instant) -> Self {
        Self {
            lines: 0,
            bytes: 0,
            since: now,
        }
    }

    fn add(&mut self, lines: u64, bytes: u64) {
        self.lines = self.lines.saturating_add(lines);
        self.bytes = self.bytes.saturating_add(bytes);
    }

    /// The counts of the period that ended, once `OUTPUT_TALLY_PERIOD` has passed since it began,
    /// starting a new one; `None` before that, or when the worker printed nothing in it.
    fn due(&mut self, now: Instant) -> Option<(u64, u64)> {
        if now.saturating_duration_since(self.since) < OUTPUT_TALLY_PERIOD {
            return None;
        }
        self.since = now;
        self.take()
    }

    /// What is counted so far (at the worker's end), or `None` for nothing; resets the counts.
    fn take(&mut self) -> Option<(u64, u64)> {
        let counts = (
            std::mem::take(&mut self.lines),
            std::mem::take(&mut self.bytes),
        );
        (counts != (0, 0)).then_some(counts)
    }
}

/// Log a tally of `(lines, bytes)` for worker `backend` (PID `pid`), at most once a minute.
fn report_output_tally(backend: &str, pid: u32, (lines, bytes): (u64, u64)) {
    tracing::info!(
        target: "zkminer::worker_output",
        "worker {backend} (PID {pid}) printed {lines} line(s) ({bytes} bytes) in the last minute \
         (not shown: guest output; ZKMINER_WORKER_OUTPUT=stderr forwards it, unsafe with a hostile \
         guest)"
    );
}

use anyhow::{bail, Context, Result};
use zkminer_prover_protocol::{
    read_message, write_message, FrameError, WorkerCommand, WorkerResponse, PROTOCOL_VERSION,
};

/// Typed error indicating the worker process died (EOF on its stdout pipe).
/// Used instead of string matching to distinguish "worker died" from "stream corrupted".
#[derive(Debug)]
pub struct WorkerDied {
    pub backend: String,
    /// The worker's last stderr line, which usually says why it died (W10-BFIX: "Metal
    /// working-set budget exceeded ..." rather than a bare EOF in `zkminer benchmark`'s failure).
    pub last_output: Option<String>,
}

impl std::fmt::Display for WorkerDied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Worker {} process died (EOF)", self.backend)?;
        if let Some(said) = &self.last_output {
            write!(f, " ({LAST_OUTPUT}{said})")?;
        }
        Ok(())
    }
}

/// How an error quotes the worker's last stderr line (W10-BFIX).
const LAST_OUTPUT: &str = "the worker's last output: ";

/// The line Rust's panic handler prints after a panic message ("note: run with `RUST_BACKTRACE=1`
/// environment variable to display a backtrace"): never quoted as the worker's last output.
const PANIC_BACKTRACE_NOTE: &str = "note: run with `RUST_BACKTRACE";

impl std::error::Error for WorkerDied {}

/// Timeout for the initial Hello handshake.
///
/// Defined in the protocol crate so the workers that must fit inside it can assert that they
/// do, instead of hard-coding a copy of a number they cannot see.
use zkminer_prover_protocol::proc::HANDSHAKE_TIMEOUT;

/// How long a failed handshake waits for the worker's stderr to drain before reading its last line
/// for the error (W10-BFIX). A worker that died closes it at once; a live one costs this wait.
const STDERR_DRAIN_WAIT: Duration = Duration::from_millis(300);

/// How long a worker may take to say which GPUs it sees (`WorkerCommand::Devices`): its GPU
/// runtime's start, which on a card in trouble can hang as `nvidia-smi` does. Past it the worker is
/// ended and the spawn fails like any other, not as a card that is gone.
const DEVICES_TIMEOUT: Duration = Duration::from_secs(10);

/// Why a worker whose GPU runtime shows it `seen` is not on the card at `expected`, or `None` when
/// it shows it that card and no other. Addresses are compared as discovery spells them
/// (`normalize_pci_bus_id`); one a runtime could not give (empty) matches no card.
pub(crate) fn device_mismatch(expected: &str, seen: &[String]) -> Option<String> {
    let expected = crate::discovery::normalize_pci_bus_id(expected);
    let seen: Vec<String> = seen
        .iter()
        .map(|s| crate::discovery::normalize_pci_bus_id(s))
        .collect();
    let named = |list: &[String]| {
        list.iter()
            .map(|s| {
                if s.is_empty() {
                    "one with no PCI address"
                } else {
                    s
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    match seen.as_slice() {
        [one] if *one == expected => None,
        [] => Some(format!(
            "its GPU runtime shows it no device, where the card at {expected} should be"
        )),
        list if list.contains(&expected) => Some(format!(
            "its GPU runtime shows it {} devices ({}), not the card at {expected} alone",
            list.len(),
            named(list)
        )),
        list => Some(format!(
            "its GPU runtime shows it {} instead of the card at {expected}",
            named(list)
        )),
    }
}

#[cfg(test)]
mod sp1_check_env_tests {
    use super::NOT_FOR_WORKERS_ENV;

    /// The settings the SP1 pre-claim check assumes at SP1's defaults never reach a worker (and
    /// so its server): a proof run with another compress arity, or without verifying its
    /// intermediate proofs, would not be the one the check covered.
    #[test]
    fn the_settings_the_sp1_check_assumes_do_not_reach_workers() {
        for name in zkminer_prover_protocol::sp1_check::SETTINGS_THE_CHECK_ASSUMES_DEFAULT {
            assert!(NOT_FOR_WORKERS_ENV.contains(&name), "{name}");
        }
    }
}

#[cfg(test)]
mod pinned_visibility_tests {
    use super::{worker_env, HashMap};
    use zkminer_prover_protocol::types::{CUDA_DEVICE_ID_ENV, GPU_PCI_BUS_ID_ENV};

    /// W8 F1: the operator's own `CUDA_VISIBLE_DEVICES=1` (and HIP's and ROCr's variables) reached
    /// an SP1 CUDA worker, which takes none of the miner's, so its CUDA driver showed it a
    /// renumbered subset, and each SP1 slot of a healthy two-card host was declined as GPU-GONE. A
    /// worker pinned to a card gets none of them, and keeps those its pin sets; one pinned to no
    /// card keeps the operator's, as before.
    #[test]
    fn a_worker_pinned_to_a_card_sees_every_device() {
        let inherited = || {
            [
                ("CUDA_VISIBLE_DEVICES", "1"),
                ("HIP_VISIBLE_DEVICES", "1"),
                ("ROCR_VISIBLE_DEVICES", "1"),
                ("GPU_DEVICE_ORDINAL", "1"),
                ("ZE_AFFINITY_MASK", "1"),
                ("PATH", "/bin"),
            ]
            .map(|(k, v)| (k.into(), v.into()))
        };
        let get = |env: &[(std::ffi::OsString, std::ffi::OsString)], var: &str| {
            env.iter()
                .rev()
                .find(|(k, _)| k == var)
                .map(|(_, v)| v.to_string_lossy().into_owned())
        };
        let sp1 = HashMap::from([
            (GPU_PCI_BUS_ID_ENV.to_string(), "0000:01:00.0".to_string()),
            (CUDA_DEVICE_ID_ENV.to_string(), "0".to_string()),
            ("CUDA_DEVICE_ORDER".to_string(), "PCI_BUS_ID".to_string()),
        ]);
        let env = worker_env("sp1", inherited(), &sp1);
        for var in [
            "CUDA_VISIBLE_DEVICES",
            "HIP_VISIBLE_DEVICES",
            "ROCR_VISIBLE_DEVICES",
            "GPU_DEVICE_ORDINAL",
            "ZE_AFFINITY_MASK",
        ] {
            assert_eq!(get(&env, var), None, "{var}");
        }
        assert_eq!(get(&env, "PATH").as_deref(), Some("/bin"));
        // The pin's own value stands.
        let mut risc0 = sp1.clone();
        risc0.insert("CUDA_VISIBLE_DEVICES".into(), "0".into());
        let env = worker_env("risc0", inherited(), &risc0);
        assert_eq!(get(&env, "CUDA_VISIBLE_DEVICES").as_deref(), Some("0"));
        assert_eq!(get(&env, "ROCR_VISIBLE_DEVICES"), None);
        // Pinned to no card (an explicit binary, the card-less SP1 entry): the operator's.
        let env = worker_env("sp1", inherited(), &HashMap::new());
        assert_eq!(get(&env, "CUDA_VISIBLE_DEVICES").as_deref(), Some("1"));
    }
}

#[cfg(test)]
mod device_mismatch_tests {
    use super::device_mismatch;

    /// A worker sees its card alone in any of the runtimes' spellings; anything else says what it
    /// saw instead.
    #[test]
    fn only_the_card_alone_matches() {
        let seen = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            device_mismatch("00000000:01:00.0", &seen(&["0000:01:00.0"])),
            None
        );
        assert_eq!(
            device_mismatch("0000:0a:00.0", &seen(&["0000:0A:00.0"])),
            None
        );
        let why = device_mismatch("0000:01:00.0", &seen(&["0000:02:00.0"])).unwrap();
        assert!(
            why.contains("0000:02:00.0 instead of the card at 0000:01:00.0"),
            "{why}"
        );
        let why = device_mismatch("0000:01:00.0", &seen(&[])).unwrap();
        assert!(why.contains("no device"), "{why}");
        let why = device_mismatch("0000:01:00.0", &seen(&["0000:01:00.0", ""])).unwrap();
        assert!(
            why.contains("2 devices") && why.contains("no PCI address"),
            "{why}"
        );
        assert!(device_mismatch("0000:01:00.0", &seen(&[""])).is_some());
    }
}

/// What a worker is pinned by, as `gpu_env` set it in `env`: for the page.
fn pin_of(env: &HashMap<String, String>) -> String {
    [
        "CUDA_VISIBLE_DEVICES",
        zkminer_prover_protocol::types::CUDA_DEVICE_ID_ENV,
        "HIP_VISIBLE_DEVICES",
        "ZE_AFFINITY_MASK",
    ]
    .iter()
    .find_map(|var| env.get(*var).map(|v| format!("{var}={v}")))
    .unwrap_or_else(|| "its device index".to_string())
}

/// How long a card's first mismatch is remembered (`confirmed_mismatch`).
const MISMATCH_CONFIRM_WINDOW: Duration = Duration::from_secs(600);

/// Whether a mismatch of the card at `expected` (normalized) confirms an earlier one, from a worker
/// started within [`MISMATCH_CONFIRM_WINDOW`] before; the first is only remembered. A card that its
/// driver is resetting (a GPU timeout, which a guest can provoke) can read as gone, or as another
/// card at its index, for a moment, and the driver caches what `cuInit` found for the life of the
/// process, so asking the same worker again shows nothing new: the next start, a fresh process
/// after the respawn's back-off (seconds), asks again, and only a second mismatch sets the slot
/// aside for the decline's wait (10 to 60 minutes). `matched` forgets the card's mismatch.
fn confirmed_mismatch(expected: &str, matched: bool) -> bool {
    static FIRST: Mutex<Vec<(String, Instant)>> = Mutex::new(Vec::new());
    let mut first = FIRST.lock().unwrap_or_else(|e| e.into_inner());
    first.retain(|(_, at)| at.elapsed() < MISMATCH_CONFIRM_WINDOW);
    let earlier = first.iter().position(|(pci, _)| pci == expected);
    match (matched, earlier) {
        (true, Some(i)) => {
            first.remove(i);
            false
        }
        (true, None) => false,
        (false, Some(_)) => true,
        (false, None) => {
            first.push((expected.to_string(), Instant::now()));
            false
        }
    }
}

/// `PAGE: GPU-GONE`, once a process for each card (`expected`); after that a warning.
fn page_gpu_gone(expected: &str, message: &str) {
    static PAGED: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let first = {
        let mut paged = PAGED.lock().unwrap_or_else(|e| e.into_inner());
        let first = !paged.iter().any(|p| p == expected);
        if first {
            paged.push(expected.to_string());
        }
        first
    };
    if first {
        tracing::error!("PAGE: GPU-GONE — {message}");
    } else {
        tracing::warn!("{message}");
    }
}

/// Outcome of a NON-REAPING exit check. See `probe_exit_nowait`.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExitProbe {
    /// Still running.
    Running,
    /// Exited, and left a zombie: the pid — and with it the process-GROUP number — stays
    /// pinned until someone reaps it.
    Exited {
        signal: Option<i32>,
        code: Option<i32>,
    },
    /// Already reaped. The pid number is free and MUST NOT be signalled.
    Gone,
}

/// How long a kill waits on [`unlink_group_sp1_shm`] before going ahead.
#[cfg(target_os = "linux")]
const GROUP_SHM_SCAN_WAIT: Duration = Duration::from_millis(250);

/// Unlink the SP1 `/dev/shm` segments a worker's process group maps. Call just before killing it.
/// `key` is its backend or slot key: nothing else stages there, so nothing else is looked at.
///
/// TO REMOVE a release after the SP1 pin whose executor shares memory through descriptors: that
/// executor names nothing in `/dev/shm`, so there is nothing for this to find. Harmless meanwhile
/// (a scan of the group's maps that matches nothing).
///
/// sp1-jit removes these when an execution ends, in a `Drop` that a signal never reaches, so otherwise
/// they stay until a worker starting 30 s or more later sweeps them up (`reap_orphaned_sp1_shm`). The
/// ledger gives their room away the moment the killed execution's charge drops, so the next execution
/// stages beside them and fills the tmpfs, which is a SIGBUS: measured, 2.1 GB stayed behind a killed
/// measurement, past a worker started at once. Once unlinked, the pages go when the process does.
///
/// By what the group maps, so it is exact: another worker's segments are untouched, and there is no
/// age to guess at, as the sweep has to. A segment the group created but has yet to map is missed, and
/// holds nothing yet.
///
/// Never in the kill's way. Reading `/proc/<pid>/maps` takes the address space's lock, which a thread
/// inside a GPU driver can hold for as long as the driver likes, and those are the workers that get
/// killed. So the scan gets [`GROUP_SHM_SCAN_WAIT`] on a thread of its own, and the caller goes ahead
/// without it after that, which only leaves those segments to the sweep.
#[cfg(unix)]
pub(crate) fn unlink_group_sp1_shm(key: &str, pgid: u32) {
    if key.split(':').next() != Some(zkminer_prover_protocol::BACKEND_SP1) {
        return;
    }
    #[cfg(target_os = "linux")]
    run_bounded(GROUP_SHM_SCAN_WAIT, move |stop| {
        unlink_group_sp1_shm_in(Path::new("/proc"), Path::new("/dev/shm"), pgid, stop);
    });
    #[cfg(not(target_os = "linux"))]
    let _ = pgid;
}

/// Run `work` on a thread of its own and wait for it up to `budget`. Its `stop` is set if the wait runs
/// out: the pid numbers it is working through mean less and less after the kill the caller goes on to.
#[cfg(target_os = "linux")]
fn run_bounded(budget: Duration, work: impl FnOnce(&AtomicBool) + Send + 'static) {
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let (done, finished) = std::sync::mpsc::channel();
    let flag = stop.clone();
    let spawned = std::thread::Builder::new()
        .name("group-shm-unlink".to_string())
        .spawn(move || {
            work(&flag);
            let _ = done.send(());
        });
    if spawned.is_ok() && finished.recv_timeout(budget).is_err() {
        stop.store(true, Ordering::Release);
    }
}

#[cfg(target_os = "linux")]
fn unlink_group_sp1_shm_in(proc_root: &Path, shm: &Path, pgid: u32, stop: &AtomicBool) -> usize {
    if pgid == 0 {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return 0;
    };
    let mut names = std::collections::HashSet::new();
    for e in entries.flatten() {
        // Whatever was read before stopping is still this group's, and is unlinked below.
        if stop.load(Ordering::Acquire) {
            break;
        }
        let is_pid = e
            .file_name()
            .to_str()
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()));
        if !is_pid {
            continue;
        }
        let Ok(stat) = std::fs::read(e.path().join("stat")) else {
            continue;
        };
        let in_group = parse_stat_state_pgrp(&String::from_utf8_lossy(&stat))
            .is_some_and(|(_, pgrp)| pgrp == pgid as i32);
        if in_group {
            if let Ok(maps) = std::fs::read(e.path().join("maps")) {
                zkminer_prover_protocol::sp1_shm::sp1_shm_mapped_in(
                    &String::from_utf8_lossy(&maps),
                    &mut names,
                );
            }
        }
    }
    let mut unlinked = 0;
    for name in &names {
        if std::fs::remove_file(shm.join(name)).is_ok() {
            unlinked += 1;
        }
    }
    if unlinked > 0 {
        tracing::info!("unlinked {unlinked} SP1 /dev/shm segment(s) of killed worker group {pgid}");
    }
    unlinked
}

/// See `WorkerHandle::await_exit_visible`.
#[cfg(unix)]
fn await_exit_visible_of(pid: u32, budget: Duration) {
    let started = Instant::now();
    while matches!(probe_exit_nowait(pid), ExitProbe::Running) && started.elapsed() < budget {
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Whether a worker's exit is one a host OOM produces: see `WorkerHandle::died_of_host_oom`.
///
/// Three, as the kernel kills the largest process in the worker's cgroup, usually its server, and
/// systemd then stops the scope that was capping it, as is its default for an OOM kill. So the worker
/// is either the one killed (SIGKILL), or gets a SIGTERM from systemd, or sees its server gone first
/// and exits by itself. Measured with a child OOM-killed in a capped scope: SIGTERM and the exit code
/// each came up about half the time, and the plain SIGKILL test missed every one of them.
#[cfg(all(unix, any(test, not(target_os = "macos"))))]
fn exit_can_be_a_host_oom(exit: &ExitProbe) -> bool {
    matches!(
        exit,
        ExitProbe::Exited {
            signal: Some(libc::SIGKILL | libc::SIGTERM),
            ..
        } | ExitProbe::Exited {
            code: Some(zkminer_prover_protocol::types::WORKER_EXIT_SERVER_LOST),
            ..
        }
    )
}

/// macOS: whether a worker's exit is a host memory death (see `WorkerHandle::died_of_host_oom`).
/// There is no cgroup counter to ask, so the exit itself says it, confirmed by the system's memory
/// pressure: SIGKILL is how jetsam, the kernel's memory-pressure killer, ends a process, and
/// `WORKER_EXIT_SERVER_LOST` is how the SP1 worker exits when jetsam ended its (larger) server; but a
/// crash the kernel ends with SIGKILL (a code-signing or guard violation), or `kill -9`, look the
/// same, so these count only while macOS reports memory pressure (`under_pressure`).
///
/// Not the worker's footprint guard (exit 137, `FOOTPRINT_EXIT_CODE` in the RISC Zero and SP1
/// workers): that is the worker passing the ceiling the dispatcher gave it, as a cgroup cap's kill is
/// on Linux, a bounded failure of its slot and not a shortage of the host's.
///
/// A SIGKILL the dispatcher sent itself (a timeout, a cancel) never reaches this: those are marked
/// intentional and handled first.
#[cfg(target_os = "macos")]
fn exit_is_a_macos_memory_death(exit: &ExitProbe, under_pressure: bool) -> bool {
    match exit {
        ExitProbe::Exited {
            signal: Some(libc::SIGKILL),
            ..
        }
        | ExitProbe::Exited {
            signal: None,
            code: Some(zkminer_prover_protocol::types::WORKER_EXIT_SERVER_LOST),
        } => under_pressure,
        _ => false,
    }
}

/// macOS: whether the system reports memory pressure now (`kern.memorystatus_vm_pressure_level`:
/// 1 normal, 2 warning, 4 critical), as it does while jetsam is ending processes and for a while
/// after.
#[cfg(target_os = "macos")]
fn macos_memory_under_pressure() -> bool {
    crate::memory::sysctl_u64("kern.memorystatus_vm_pressure_level").is_some_and(|level| level >= 2)
}

/// Whether a worker's exit is its decline: see `WorkerHandle::exited_declined`.
#[cfg(unix)]
fn exit_is_a_decline(exit: &ExitProbe) -> bool {
    matches!(
        exit,
        ExitProbe::Exited {
            signal: None,
            code: Some(zkminer_prover_protocol::types::WORKER_EXIT_DECLINED),
        }
    )
}

/// Observe a child's exit WITHOUT reaping it.
///
/// `try_wait`/`wait` reap, which frees the pid — and with it the process-GROUP number,
/// because every worker is its own group leader (`setpgid(0,0)` at spawn). Two things
/// depend on that number staying pinned:
///
///   * the forked-helper sweep: `kill(-pgid, SIGKILL)` is the only handle we have on an
///     `sp1-gpu-server` the worker forked (measured still holding 10.3 GB of VRAM after
///     the miner exited, which starved the next run into CUDA OOM), and
///   * safety: once the number is free the kernel can hand it to an unrelated process
///     group, so a late `kill(-pgid, SIGKILL)` would take out somebody else's processes.
///
/// So nothing here reaps until the sweep has run. This upholds the contract `ensure_alive`
/// documents — the zombie is reaped only in `WorkerHandle::drop`, after the sweep. Reaping here
/// (as `try_wait` would) would violate it: the liveness check that detects the death would also
/// destroy the only handle the cleanup has.
#[cfg(unix)]
fn probe_exit_nowait(pid: u32) -> ExitProbe {
    if pid == 0 {
        return ExitProbe::Gone;
    }
    let mut si: libc::siginfo_t = unsafe { std::mem::zeroed() };
    loop {
        let r = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut si,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if r == 0 {
            break;
        }
        // `Gone` is the one verdict that disables ALL cleanup — `Drop`'s `Gone` arm neither
        // sweeps nor kills — so only the error that actually means "not our child any more"
        // may produce it. Anything else resolves to `Running`, which is the safe default in
        // both directions: it keeps the worker treated as alive (no spurious respawn
        // alongside a live 18 GB prover) and keeps the group sweep armed.
        match std::io::Error::last_os_error().raw_os_error() {
            // A signal merely arrived; says nothing about the child.
            Some(libc::EINTR) => continue,
            // ECHILD: already reaped, so the pid number is free and must not be signalled.
            Some(libc::ECHILD) => return ExitProbe::Gone,
            other => {
                tracing::warn!(
                    "waitid({pid}) failed with {other:?}, which is neither EINTR nor ECHILD; \
                     treating the worker as RUNNING so cleanup stays armed"
                );
                return ExitProbe::Running;
            }
        }
    }
    // Under WNOHANG a still-running child leaves si_pid == 0.
    if unsafe { si.si_pid() } == 0 {
        return ExitProbe::Running;
    }
    let status = unsafe { si.si_status() };
    if si.si_code == libc::CLD_EXITED {
        ExitProbe::Exited {
            signal: None,
            code: Some(status),
        }
    } else {
        // CLD_KILLED / CLD_DUMPED: si_status carries the signal number.
        ExitProbe::Exited {
            signal: Some(status),
            code: None,
        }
    }
}

/// May we send a signal to the process GROUP whose id equals this worker's pid?
///
/// No, if that number is our own process-group id. A worker is supposed to be its own group
/// leader (`setpgid(0,0)` at spawn), so `pgid == worker_pid`; if that call had failed the worker
/// would share OUR group, and `kill(-worker_pid)` would then be either harmless (ESRCH) or, after
/// pid recycling, a stranger's group. The case this really forbids is the one that costs
/// everything: `kill(-our_pgid, SIGKILL)` kills the miner and every live prover.
///
/// Note what it does NOT detect: a failed `setpgid` leaves the worker's pid unequal to our pgid,
/// so this predicate is true and the signal goes out. Detecting that would need the worker's
/// actual pgrp, but `setpgid` failing already aborts the spawn (`spawn_on_this_thread`), so the
/// condition is unreachable rather than screened.
#[cfg(unix)]
pub(crate) fn may_signal_group(pid: u32) -> bool {
    pid != 0 && (pid as i32) != unsafe { libc::getpgrp() }
}

/// Live (non-zombie) members of process group `pgid`, excluding the group leader itself.
///
/// This is the predicate the orphan alarm actually needs. `kill(-pgid, 0)` cannot answer
/// it: a ZOMBIE leader keeps the group non-empty, so the probe succeeds on every clean
/// worker exit and the "left process-group members behind" warning would fire even when the
/// worker had forked nothing at all. A zombie holds no VRAM, so it is not a leak, and raising
/// the alarm on it trains the operator to ignore the one message that means "go look for
/// 10 GB of held VRAM".
///
/// `proc_root` is a parameter so the discriminator can be tested against a synthetic tree.
#[cfg(unix)]
fn live_group_members(proc_root: &Path, pgid: i32) -> Option<Vec<(i32, String)>> {
    // macOS has no `/proc`: the real tree is asked of libproc instead. A synthetic root (tests)
    // still goes through the parser below on every platform.
    #[cfg(target_os = "macos")]
    if proc_root == Path::new("/proc") {
        return macos_live_group_members(pgid);
    }
    let mut out = Vec::new();
    let entries = match std::fs::read_dir(proc_root) {
        Ok(e) => e,
        // `None` means WE COULD NOT LOOK, which is not the same as "nothing leaked". The group
        // kill is gated on this scan, so folding the two together would mean no kill at all. The
        // condition that causes it is one this project treats as normal: at the NOFILE limit
        // (which `is_transient_spawn_error` adds EMFILE/ENFILE for) `read_dir` fails, a forked
        // `sp1-gpu-server` keeps ~18 GB of VRAM, and nothing kills it. So `None` is reported
        // distinctly from an empty list, letting the caller kill the group blind rather than leak.
        Err(e) => {
            tracing::warn!("cannot read {}: {e}", proc_root.display());
            return None;
        }
    };
    for e in entries.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        // The leader is the handle's own child, not something it left behind.
        if pid == pgid {
            continue;
        }
        // Read bytes, not a String: `comm` is whatever `prctl(PR_SET_NAME)` was handed and
        // need not be UTF-8. `read_to_string` returns Err(InvalidData) for such a process, so
        // it would be skipped — and since the group kill is gated on this scan finding
        // something, a single non-UTF-8 member would mean no kill at all.
        let Ok(stat_bytes) = std::fs::read(e.path().join("stat")) else {
            continue; // raced exit, or another user's process
        };
        let stat = String::from_utf8_lossy(&stat_bytes);
        let Some((state, pgrp)) = parse_stat_state_pgrp(&stat) else {
            continue;
        };
        if pgrp != pgid || state == 'Z' {
            continue;
        }
        out.push((pid, comm_from_stat(&stat).unwrap_or_default()));
    }
    out.sort();
    Some(out)
}

/// `live_group_members` against the real kernel on macOS: `proc_listpids(PROC_PGRP_ONLY)` names the group's
/// members and `proc_pidinfo(PROC_PIDTBSDINFO)` gives each one's state and `comm`.
///
/// Before this, `/proc` was unreadable on macOS, so every sweep of a worker's group logged "cannot
/// read /proc" and killed blind (M6). Killing blind is safe here (the caller holds the unreaped
/// leader), but the warning fired on every worker exit and the leftover alarm could never fire.
/// `None` only if the list call itself fails, which keeps the caller's "kill blind" fallback.
#[cfg(target_os = "macos")]
fn macos_live_group_members(pgid: i32) -> Option<Vec<(i32, String)>> {
    if pgid <= 0 {
        return Some(Vec::new());
    }
    // Grow until the kernel's answer fits: it returns the number of BYTES written, and a full
    // buffer may mean it was truncated.
    let mut cap = 64usize;
    let pids = loop {
        let mut buf = vec![0 as libc::pid_t; cap];
        let bytes = (cap * std::mem::size_of::<libc::pid_t>()) as libc::c_int;
        // `proc_listpids(PROC_PGRP_ONLY)` rather than `proc_listpgrppids`: the latter answers a
        // pid COUNT, the former BYTES, and only bytes say whether the buffer was big enough
        // (measured on macOS 27.2: 2 vs 8 for a two-member group).
        const PROC_PGRP_ONLY: u32 = 2; // <sys/proc_info.h>
                                       // SAFETY: the buffer holds `bytes` bytes; the call writes at most that many.
        let n = unsafe {
            libc::proc_listpids(PROC_PGRP_ONLY, pgid as u32, buf.as_mut_ptr().cast(), bytes)
        };
        if n < 0 {
            tracing::warn!(
                "proc_listpids(PGRP_ONLY, {pgid}) failed: {}",
                std::io::Error::last_os_error()
            );
            return None;
        }
        let count = n as usize / std::mem::size_of::<libc::pid_t>();
        if count < cap || cap >= 1 << 16 {
            buf.truncate(count);
            break buf;
        }
        cap *= 4;
    };
    let mut out = Vec::new();
    for pid in pids {
        if pid <= 0 || pid == pgid {
            continue;
        }
        // SAFETY: as in `memory::proc_identity`.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        let n = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                size,
            )
        };
        if n != size {
            continue; // raced exit
        }
        // SZOMB (5): a zombie holds no memory and is not a leftover.
        const SZOMB: u32 = 5;
        if info.pbi_pgid as i32 != pgid || info.pbi_status == SZOMB {
            continue;
        }
        let comm: Vec<u8> = info
            .pbi_comm
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as u8)
            .collect();
        out.push((pid, String::from_utf8_lossy(&comm).into_owned()));
    }
    out.sort();
    Some(out)
}

/// `(state, pgrp)` from a `/proc/<pid>/stat` line.
///
/// Parsed from the LAST `)` rather than by splitting on whitespace: field 2 is `comm`, an
/// unquoted executable basename that may itself contain spaces and parentheses, so a
/// positional split would read the wrong fields for e.g. `(sp1 gpu (server))`.
#[cfg(unix)]
fn parse_stat_state_pgrp(stat: &str) -> Option<(char, i32)> {
    let rest = stat.get(stat.rfind(')')? + 1..)?;
    let mut f = rest.split_whitespace();
    let state = f.next()?.chars().next()?;
    let _ppid = f.next()?;
    let pgrp = f.next()?.parse().ok()?;
    Some((state, pgrp))
}

/// `comm` from a `/proc/<pid>/stat` line, for naming what leaked.
#[cfg(unix)]
fn comm_from_stat(stat: &str) -> Option<String> {
    let start = stat.find('(')? + 1;
    let end = stat.rfind(')')?;
    if start > end {
        return None;
    }
    Some(stat[start..end].to_string())
}

/// SIGKILL whatever the worker's process group still holds, and name it in the log.
///
/// MUST be called with an UNREAPED, already-EXITED worker (a zombie): that is what keeps
/// the pid — and therefore the group number — pinned, and it is why excluding the leader from
/// the scan is correct. See `probe_exit_nowait`.
///
/// Deliberately NOT for a live leader: with the leader still running and nothing forked, the
/// scan finds nothing and this returns without killing anything, which is not what a caller
/// wanting "kill this worker" would expect. That case is `force_kill_group`.
#[cfg(unix)]
fn sweep_process_group(pid: u32, backend: &str) -> usize {
    sweep_process_group_in(
        Path::new("/proc"),
        pid,
        backend,
        unsafe { libc::getpgrp() },
        &|pgid| {
            unlink_group_sp1_shm(backend, pgid as u32);
            unsafe { libc::kill(-pgid, libc::SIGKILL) };
        },
    )
}

/// The sweep, with its two environmental inputs injected so it can be tested.
///
/// Returns the number of live members it found (and therefore signalled). `0` means nothing
/// leaked. `/proc` and `getpgrp()` are injected rather than read directly so that the reporting
/// and — more importantly — the self-group refusal below can be tested at all.
///
/// `kill_group` is injected for the same reason: injecting only the SCAN is not enough, because
/// a test supplying a synthetic `/proc` with a live member would still reach a real
/// `kill(-pgid, SIGKILL)`, so the one test exercising the kill path would perform one against the
/// host kernel — harmless as an unprivileged user, a live process group as root or in a
/// container with low pids.
#[cfg(unix)]
fn sweep_process_group_in(
    proc_root: &Path,
    pid: u32,
    backend: &str,
    our_pgid: i32,
    kill_group: &dyn Fn(i32),
) -> usize {
    if pid == 0 {
        return 0;
    }
    let pgid = pid as i32;
    // If `setpgid(0,0)` failed at spawn the worker shares OUR group, in which case `pgid` is not
    // a group id at all. Refuse to signal our own group: `kill(-our_pgid, SIGKILL)` kills the
    // miner and every worker it is running.
    if pgid == our_pgid {
        tracing::error!(
            "refusing to sweep process group {pgid}: it is OUR OWN group — signalling it would \
             SIGKILL the miner and every live prover (worker {backend})"
        );
        return 0;
    }
    let leftovers = match live_group_members(proc_root, pgid) {
        Some(l) => l,
        // We could not scan. The pid is still pinned (callers hold an unreaped child), so the
        // group number is ours and signalling it is safe. Killing blind beats leaking 18 GB of
        // VRAM because a descriptor was unavailable.
        None => {
            tracing::warn!(
                "worker {backend} (PID {pid}): cannot scan for leaked process-group members, so \
                 killing the group unconditionally rather than risk leaving a GPU helper behind"
            );
            kill_group(pgid);
            return 0;
        }
    };
    if leftovers.is_empty() {
        return 0; // nothing leaked — stay silent, so the alarm keeps its meaning
    }
    let who: Vec<String> = leftovers.iter().map(|(p, c)| format!("{c}({p})")).collect();
    tracing::warn!(
        "worker {backend} (PID {pid}) left {} live process-group member(s) behind [{}] — \
         killing the group so a forked GPU helper cannot orphan and hold VRAM",
        leftovers.len(),
        who.join(", ")
    );
    kill_group(pgid);
    leftovers.len()
}

/// Handle to a running worker subprocess.
/// The usual cause of a worker from another build, for its refusal: an old binary in
/// `~/.zkminer/provers`, which is searched before the workers shipped beside the miner.
fn stale_worker_hint() -> String {
    format!(
        "Usually an old worker in {} (searched before the ones beside the miner): replace it with \
         the worker built with this zkminer, or remove it",
        zkminer_config::ZkMinerConfig::default_dir()
            .join("provers")
            .display()
    )
}

pub struct WorkerHandle {
    pub backend: String,
    pub path: PathBuf,
    pub sdk_version: Option<String>,
    pub worker_version: Option<String>,
    child: Child,
    /// The miner's ends of its pipes, which `stop` ends (`crate::stop`).
    reader: BufReader<crate::stop::PipeReader>,
    writer: BufWriter<crate::stop::PipeWriter>,
    /// Ends every read and write on the pipes above, for whatever must end this worker while a
    /// request holds this handle and waits on it (`crate::stop::end`, by pid).
    stop: Arc<crate::stop::StopIo>,
    /// When the worker started, as the system said while it was still fresh
    /// (`memory::pid_starttime`'s unit): with the pid, what names it to `crate::stop`.
    started: Option<u64>,
    stderr_task: Option<std::thread::JoinHandle<()>>,
    /// The last non-empty line the worker wrote on stderr (sanitized, capped), recorded even when
    /// forwarding is suppressed. A worker that dies before its handshake usually says why there
    /// ("dyld: Library not loaded"), and the spawn error carries it to the operator (W10-BFIX).
    last_stderr: Arc<Mutex<Option<String>>>,
    /// The worker's last lines of output (see [`WorkerHandle::recent_output`]).
    recent_output: RecentOutput,
    /// True once this handle has reaped its child. Every `kill(-pgid, …)` is gated on
    /// this: after the reap the pid number is free and may name an unrelated group.
    reaped: bool,
    /// Cumulative OOM-kill count of our cgroup subtree when this worker started, if readable.
    ///
    /// Compared against the same counter at death to tell a host OOM from a prover fault. The
    /// worker's own cgroup cannot answer: a transient scope is destroyed the instant its last
    /// process exits, so the question has to be asked of an ancestor, which means asking it as a
    /// DELTA. See `memory::oom_kill_count`.
    oom_kills_at_spawn: Option<u64>,
    /// Whether this worker has been sent a command that may have cost it its network: one that runs
    /// a requester's guest, or a benchmark or calibration (which on SP1 starts the GPU server, under
    /// the same filter). A worker confines itself before it runs a guest, for good, with no network
    /// (see `zkminer_witness_sandbox::confine`), so a setup that downloads must run on a fresh worker.
    may_lack_network: bool,
    /// Whether this worker has been sent anything a requester or another worker made: a guest to
    /// run (`Prove`, `Execute`), a program to derive an id from (`ProgramId`), a receipt to re-prove
    /// (`Rewrap`). A guest may take over the process that runs it, so from then on its exit status
    /// is whatever that guest chose (see [`WorkerHandle::exited_declined`]).
    sent_guest: bool,
    /// Windows: the slot it proves jobs for ([`slot_of`]); `None` for one that proves none (a
    /// measure worker, the Keccak unit). One that does not exit once ended keeps its slot from
    /// starting another worker on the card while it lives ([`unexited`]).
    #[cfg(windows)]
    slot: Option<String>,
}

/// Windows: what a slot's workers are known by from one spawn to the next: the backend, the binary
/// and the card it is pinned to (the variables `dispatcher::gpu_env` pins one with).
#[cfg(windows)]
fn slot_of(backend: &str, path: &Path, env: &HashMap<String, String>) -> String {
    const PINS: [&str; 4] = [
        "CUDA_VISIBLE_DEVICES",
        zkminer_prover_protocol::types::CUDA_DEVICE_ID_ENV,
        "HIP_VISIBLE_DEVICES",
        "ZE_AFFINITY_MASK",
    ];
    let mut slot = format!("{backend} ({})", path.display());
    for pin in PINS {
        if let Some(value) = env.get(pin) {
            slot.push_str(&format!(" {pin}={value}"));
        }
    }
    slot
}

/// How long after a worker of a slot was ended a new one for that slot waits for its process to
/// exit, before the slot is set aside ([`unexited::wait_for`]). A GPU context's teardown takes
/// seconds; a process still there after this is held by a driver call that neither completes nor
/// is cancelled.
#[cfg(windows)]
const UNEXITED_WAIT: Duration = Duration::from_secs(30);

/// Windows: workers that were ended and whose process has not exited. `TerminateProcess` and
/// `TerminateJobObject` only start the end, and a process cannot exit while a call of its into a
/// driver neither completes nor is cancelled: a GPU driver that does not recover. Waiting for such
/// a process blocked the thread that dropped its handle for good, and that thread is a request's
/// (holding its slot and card, so its lock was never released) or the one that starts every
/// worker. So a handle is never waited on past [`DROP_REAP_BUDGET`]; the process is kept here
/// instead, and its slot starts no new worker on the card until it exits.
#[cfg(windows)]
mod unexited {
    use std::os::windows::io::{AsRawHandle, OwnedHandle};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    struct Unexited {
        slot: String,
        pid: u32,
        process: Arc<OwnedHandle>,
        since: Instant,
        paged: bool,
    }

    static UNEXITED: Mutex<Vec<Unexited>> = Mutex::new(Vec::new());

    #[link(name = "kernel32")]
    extern "system" {
        fn WaitForSingleObject(handle: *mut std::ffi::c_void, milliseconds: u32) -> u32;
    }

    /// Whether `process` exited within `wait`.
    fn exited(process: &OwnedHandle, wait: Duration) -> bool {
        const WAIT_OBJECT_0: u32 = 0;
        let ms = wait.as_millis().min(u128::from(u32::MAX - 1)) as u32;
        // SAFETY: a valid process handle, kept open by the caller for the call.
        unsafe { WaitForSingleObject(process.as_raw_handle(), ms) == WAIT_OBJECT_0 }
    }

    /// Worker `pid` of `slot` was ended and has not exited: kept, with the handle it was created
    /// with (its pid is not given to another process while that is open).
    pub(super) fn keep(slot: &str, pid: u32, process: Arc<OwnedHandle>) {
        UNEXITED
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(Unexited {
                slot: slot.to_string(),
                pid,
                process,
                since: Instant::now(),
                paged: false,
            });
    }

    /// Before a worker of `slot` starts: Ok once no earlier worker of it that was ended is still
    /// there, waiting for one until `wait` after it was ended. One still there then is paged
    /// (once) and the start refused, as a decline: the dispatcher claims nothing for the slot and
    /// tries it again after the decline's wait.
    pub(super) fn wait_for(slot: &str, wait: Duration) -> anyhow::Result<()> {
        let still = {
            let mut list = UNEXITED.lock().unwrap_or_else(|p| p.into_inner());
            list.retain(|u| {
                let gone = exited(&u.process, Duration::ZERO);
                if gone {
                    tracing::info!(
                        "worker pid {} of {} exited {} s after it was ended",
                        u.pid,
                        u.slot,
                        u.since.elapsed().as_secs()
                    );
                }
                !gone
            });
            list.iter()
                .find(|u| u.slot == slot)
                .map(|u| (u.pid, u.process.clone(), u.since))
        };
        let Some((pid, process, since)) = still else {
            return Ok(());
        };
        // Not under the lock: other slots' starts do not wait on this one.
        if exited(&process, wait.saturating_sub(since.elapsed())) {
            UNEXITED
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .retain(|u| u.pid != pid || u.slot != slot);
            tracing::info!(
                "worker pid {pid} of {slot} exited {} s after it was ended",
                since.elapsed().as_secs()
            );
            return Ok(());
        }
        let secs = since.elapsed().as_secs();
        let first = UNEXITED
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter_mut()
            .find(|u| u.pid == pid && u.slot == slot)
            .is_some_and(|u| !std::mem::replace(&mut u.paged, true));
        if first {
            tracing::error!(
                "PAGE: WORKER-UNKILLABLE ({slot}) — worker pid {pid} has not exited {secs} s after \
                 the miner ended it: a call of it into the GPU driver neither finishes nor is \
                 cancelled. Its slot starts no worker on that card, and the miner claims nothing \
                 for it, until the process is gone (looked at again with back-off); if it stays, \
                 restart the PC"
            );
        }
        anyhow::bail!(
            "{} Worker {slot}: the worker before it (pid {pid}) has not exited {secs} s after it \
             was ended, so no new one is started on its card",
            zkminer_prover_protocol::types::WORKER_DECLINED
        )
    }

    #[cfg(test)]
    pub(super) fn held(slot: &str) -> bool {
        UNEXITED
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .any(|u| u.slot == slot)
    }
}

/// Windows, in `Drop`: whether `child`, ended already, became reapable within
/// [`DROP_REAP_BUDGET`]. One that did not is not waited for: it is kept with its `slot`, which then
/// starts no new worker until it exits ([`unexited`]). A worker that proves no job (no slot) is
/// only warned of.
#[cfg(windows)]
fn reap_or_keep(child: &mut Child, backend: &str, slot: Option<&str>) -> bool {
    if reap_within(child, DROP_REAP_BUDGET) {
        return true;
    }
    let pid = child.id();
    tracing::warn!(
        "worker {backend} (PID {pid}) has not exited {DROP_REAP_BUDGET:?} after it was ended; not \
         waiting for it here{}",
        if slot.is_some() {
            ": its slot starts no new worker until it does"
        } else {
            ""
        }
    );
    if let Some(slot) = slot {
        unexited::keep(slot, pid, child.process_handle());
    }
    false
}

/// Starts a thread named `name` that guards something the miner does (a worker's handshake, a
/// Keccak Rewrap, a proof's memory on its card) or does it for every caller (the spawner). Its
/// callers do not go on without it: what it would have guarded is not done ([`guard_thread_refused`]).
pub(crate) fn guard_thread<F, T>(name: String, f: F) -> std::io::Result<std::thread::JoinHandle<T>>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    #[cfg(test)]
    if REFUSE_GUARD_THREADS.with(|refuse| refuse.get().is_some_and(|p| name.starts_with(p))) {
        return Err(std::io::Error::other(
            "refused by the test, as at the commit limit",
        ));
    }
    std::thread::Builder::new().name(name).spawn(f)
}

#[cfg(test)]
thread_local! {
    /// Tests: [`guard_thread`] fails on this thread for a thread whose name starts so, as
    /// `CreateThread` does on Windows at the commit limit (error 1455).
    pub(crate) static REFUSE_GUARD_THREADS: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
}

/// A guard thread could not be started (`e`), so `what` (what was not done for want of it).
/// Windows refuses a new thread when the PC is out of commit (RAM plus page file), while small
/// allocations still succeed: nothing else may say so. Paged once a run, logged every time.
pub(crate) fn guard_thread_refused(what: &str, e: &std::io::Error) {
    static PAGED: AtomicBool = AtomicBool::new(false);
    if PAGED.swap(true, Ordering::SeqCst) {
        tracing::warn!("a thread could not be started ({e}): {what}");
    } else {
        tracing::error!(
            "PAGE: THREAD-REFUSED — the miner could not start a thread ({e}): {what}. A thread is \
             refused when the PC is out of memory to commit (RAM plus page file): close programs, \
             or let Windows grow the page file (System properties, Advanced, Performance, Virtual \
             memory). Later refusals are logged, not paged"
        );
    }
}

/// Request to the spawner thread: build a worker, hand back the handle.
struct SpawnRequest {
    backend: String,
    path: PathBuf,
    env: HashMap<String, String>,
    reply: std::sync::mpsc::Sender<Result<WorkerHandle>>,
}

/// Channel to the single, long-lived thread that forks EVERY worker, once it is up.
static SPAWNER: Mutex<Option<std::sync::mpsc::Sender<SpawnRequest>>> = Mutex::new(None);

/// Get (or start) the spawner thread.
///
/// A thread that cannot be started fails this spawn with an error rather than panicking out of
/// whatever called it, and is tried again at the next spawn (it used to be kept as a channel with
/// no reader, which failed every spawn for the life of the process). Panicking here would unwind
/// through `ensure_alive` into `prove_on_slot` WITH THE SLOT GUARD HELD, poisoning the mutex.
/// `is_backend_healthy` then reads a poisoned slot as healthy forever while every `try_lock`
/// fails, so the miner keeps claiming for a backend it can never dispatch to.
///
/// WHY THIS EXISTS: workers are forked with `PR_SET_PDEATHSIG, SIGKILL` so they can't
/// outlive a crashed miner. That signal is **thread-scoped** — the kernel delivers it
/// when the thread that forked the child exits, NOT when the process dies. Respawns
/// happen inside `tokio::task::spawn_blocking`, and tokio retires idle blocking threads
/// (~10s), so a worker forked from such a thread gets SIGKILLed shortly after that thread
/// goes idle.
///
/// The failure that produces: the miner runs cleanly until the first 20-proof recycle
/// forces a respawn, then ~90% of proofs are preceded by
/// `Worker risc0:cuda died (killed by signal 9), will attempt respawn` — permanently,
/// which also means workers never survive to 20 proofs and the recycle hygiene the
/// recycle exists to provide never actually runs.
///
/// Forking from one thread that lives for the whole process keeps the crash-cleanup
/// guarantee (PDEATHSIG still fires if the miner dies, because this thread dies with it)
/// while removing the spurious kills.
fn spawner() -> Result<std::sync::mpsc::Sender<SpawnRequest>> {
    let mut spawner = SPAWNER.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(tx) = spawner.as_ref() {
        return Ok(tx.clone());
    }
    let (tx, rx) = std::sync::mpsc::channel::<SpawnRequest>();
    guard_thread("worker-spawner".to_string(), move || {
        // Deliberately never returns: exiting would SIGKILL every worker this
        // thread forked. It parks on the channel for the process lifetime.
        for req in rx {
            // `catch_unwind`, because this thread exiting is unrecoverable: `rx` drops,
            // and every subsequent spawn in the process fails with "worker-spawner thread
            // is gone" — no restart, no backoff, nothing. A panic anywhere inside
            // `spawn_on_this_thread` (an allocation failure, a poisoned lock, a thread
            // the OS refuses) would otherwise take the whole pool down with it, and it is
            // reached under exactly the memory pressure this project documents. Report the
            // panic to the ONE caller waiting on it and keep serving the next request.
            let backend = req.backend.clone();
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                WorkerHandle::spawn_on_this_thread(&req.backend, &req.path, &req.env)
            }))
            .unwrap_or_else(|_| {
                Err(anyhow::anyhow!(
                    "panic while spawning worker {backend}; the spawner thread \
                     survived and later spawns will still be served"
                ))
            });
            let _ = req.reply.send(res);
        }
    })
    .map_err(|e| {
        guard_thread_refused(
            "the thread that starts every worker, so this worker was not started (tried again \
             at the next start)",
            &e,
        );
        anyhow::anyhow!("no thread to start workers on ({e}); tried again at the next start")
    })?;
    *spawner = Some(tx.clone());
    Ok(tx)
}

impl WorkerHandle {
    /// Spawn a worker via the long-lived spawner thread (see `spawner()`).
    ///
    /// Blocks the caller until the worker is up, so behaviour is otherwise identical
    /// to spawning inline — including the handshake.
    pub fn spawn(
        backend: &str,
        path: &Path,
        env_overrides: &HashMap<String, String>,
    ) -> Result<Self> {
        // Windows: not while this slot's last worker, ended, is still there (`unexited`). Waited
        // for here, on the caller's thread, never on the spawner's.
        #[cfg(windows)]
        if proves_jobs(env_overrides) {
            unexited::wait_for(&slot_of(backend, path, env_overrides), UNEXITED_WAIT)?;
        }
        let (reply_tx, reply_rx) = std::sync::mpsc::channel();
        spawner()?
            .send(SpawnRequest {
                backend: backend.to_string(),
                path: path.to_path_buf(),
                env: env_overrides.clone(),
                reply: reply_tx,
            })
            .map_err(|_| {
                // Started again at the next spawn.
                *SPAWNER.lock().unwrap_or_else(|p| p.into_inner()) = None;
                anyhow::anyhow!("worker-spawner thread is gone")
            })?;
        reply_rx
            .recv()
            .map_err(|_| anyhow::anyhow!("worker-spawner thread dropped the request"))?
    }

    /// Spawn a new worker process and perform the Hello handshake.
    /// Spawn on the caller's thread. PRIVATE: call `spawn()` instead, which routes
    /// through the long-lived spawner thread. See `spawn()` for why that matters.
    fn spawn_on_this_thread(
        backend: &str,
        path: &PathBuf,
        env_overrides: &HashMap<String, String>,
    ) -> Result<Self> {
        tracing::info!("Spawning worker {backend} from {}", path.display());

        let mut cmd = Command::new(path);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        // Do NOT let a worker (or the third-party sp1-gpu-server it forks) inherit the
        // operator's funded signing key. The miner process holds ZKMINER_PRIVATE_KEY in its env;
        // workers only prove and never sign a chain tx, so the key is pure attack surface there (a
        // compromise of a prover, the SP1 SDK's CGO code, or a crafted guest should not hand over the
        // wallet). We rebuild the child env from ours MINUS secret-bearing names, rather than
        // `env_clear()` alone, so PATH / HOME / LD_LIBRARY_PATH / CUDA_* and everything the worker
        // genuinely needs are preserved. The dispatcher's explicit overrides are applied last.
        // macOS (SP1 Metal port ZS4): an SP1 worker's final-wrap queue directory is made private
        // first (`dispatcher::prepare_private_queue_dir`).
        #[cfg(target_os = "macos")]
        let env_overrides = &crate::dispatcher::with_private_queue_dir(backend, env_overrides);
        let env = worker_env(backend, std::env::vars_os(), env_overrides);
        cmd.env_clear();
        cmd.envs(env.iter().map(|(k, v)| (k, v)));

        // The worker's memory ceiling, and (Linux) what ends everything it starts: a cgroup of its
        // own below a delegated root, the reaper, the mount watch. See `containment`.
        let ceiling =
            crate::memory::worker_memory_ceiling_bytes(crate::memory::DEFAULT_HOST_RESERVE_BYTES);
        #[cfg(target_os = "linux")]
        let prepared = crate::containment::prepare(ceiling)
            .map_err(|e| anyhow::anyhow!("worker {backend}: {e}"))?;
        #[cfg(target_os = "linux")]
        let join_cgroup = prepared.as_ref().map(|p| p.procs_fd());

        // Windows: a console delivers Ctrl+C, Ctrl+Break and a window close to EVERY process
        // attached to it, and a worker sharing the miner's console has no handler, so it died at
        // the operator's first Ctrl+C — the very key that starts a DRAIN, which then had no
        // proofs left to finish. Its own hidden console keeps the miner's console events away
        // from it (and from the sp1-gpu-server it starts, which inherits it); the miner still
        // stops it, through its pipes and the reap. `windows_sandbox::spawn_worker` starts it so,
        // in the miner's job (joined here, so it is in it from its creation) and a job of its own.
        #[cfg(windows)]
        crate::windows_job::join();

        // Kill worker if parent process dies (prevents orphan GPU processes after host crash).
        // PR_SET_PDEATHSIG is Linux-specific.
        #[cfg(target_os = "linux")]
        unsafe {
            use std::os::unix::process::CommandExt;
            cmd.pre_exec(move || {
                // Into the worker's own cgroup before anything else, so everything it ever starts
                // is in it too.
                if let Some(fd) = join_cgroup {
                    zkminer_witness_sandbox::join_cgroup_in_child(fd)?;
                }
                // Put the worker in its own process group (pgid == its own pid) so
                // the dispatcher's watchdogs can SIGKILL the ENTIRE group via
                // kill(-pgid) on timeout. Without this, a worker that forks a GPU
                // or helper child hands that child a copy of the stdout pipe's
                // write end; killing only the main worker PID then leaves the pipe
                // open, so the dispatcher's blocking read never sees EOF and hangs
                // forever.
                if libc::setpgid(0, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                // No real-time scheduling and no priority above the miner's, whatever hard limit
                // the miner was started with (a desktop session's `rtprio` for the audio group): a
                // confined worker may set its own limits and scheduling, and SCHED_FIFO is
                // governed by no cgroup weight (w7-q-procs L1). Lowering a hard limit needs no
                // privilege.
                no_priority_above_the_miner()?;
                // Volunteer as the kernel's OOM victim.
                //
                // This is the cheapest protection the miner has and the one that decides whether a
                // memory crunch costs a proof or the whole host. Four concurrent risc0 provers can
                // freeze this box hard enough to need a power cycle; the kernel gets there
                // eventually, but a `global_oom` is free to pick sshd, systemd or the miner — and
                // the miner is the process that has to survive in order to RELEASE the collateral
                // of the job it just lost.
                //
                // +800 (of the kernel's -1000..=1000 range, added to the heuristic score) makes a prover the
                // first choice essentially always, and `sp1-gpu-server` INHERITS it, which is the
                // property that really matters: the SDK forks that one, not us, so we cannot set it
                // there directly. Raising is unprivileged; only lowering needs CAP_SYS_RESOURCE.
                //
                // The raw-syscall details, and why they have to be raw here, live on
                // `memory::volunteer_as_oom_victim`. Shared with the test that checks the value
                // actually reaches the kernel, so that test cannot pass over a deleted call.
                // The miner is not dumpable (it holds the signing key), and a child is not until it
                // execs: its `/proc/self` files belong to root, and `oom_score_adj` cannot be
                // written. It is about to exec the worker, which is dumpable again anyway.
                libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0);
                crate::memory::volunteer_as_oom_victim();
                // Whatever else the miner has open stays the miner's: every descriptor from 3 up is
                // closed at the exec (0 to 2 are the worker's pipes by now). The miner's own are
                // close-on-exec already; this is for what it was started with, or a library left
                // open (a wrapper's lock file, a secret handed over by descriptor), which a worker
                // that runs a requester's guest must not inherit. Where the kernel has no such call
                // (before 5.11) it fails and changes nothing.
                libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                );
                Ok(())
            });
        }

        // macOS: the per-worker memory ceiling, enforced by the worker on itself (no cgroups here;
        // see `metal_sizing::WORKER_MAX_FOOTPRINT_ENV`). Same figure as the Linux `MemoryMax` cap.
        #[cfg(target_os = "macos")]
        {
            let key = crate::metal_sizing::WORKER_MAX_FOOTPRINT_ENV;
            if !env_overrides.contains_key(key) && std::env::var_os(key).is_none() {
                if let Some(ceiling) = ceiling {
                    cmd.env(key, ceiling.to_string());
                }
            }
        }

        // Elsewhere (macOS): the same process group, which every identity check and group kill
        // relies on (`memory::pid_is_our_worker` requires pgid == pid). Without it a Mac worker
        // shared the miner's group, so no watchdog, preemption or shutdown could ever signal it,
        // and a timed-out worker ran on (M6). There is no PR_SET_PDEATHSIG here; the risc0 worker
        // watches its parent itself (`zkminer-prove-risc0`, `exit_when_orphaned`), and the oom
        // score is a Linux knob.
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        // A measure worker's commit limit (Windows), checked before anything starts: a value that
        // does not parse is the dispatcher's mistake, and such a worker must not start unlimited.
        let commit_limit = job_commit_limit(env_overrides)?;
        #[cfg(not(windows))]
        let child = {
            let _ = commit_limit;
            cmd.spawn()
        };
        // `std::process::Command` can start neither suspended in a job nor at Low integrity.
        #[cfg(windows)]
        let child = {
            drop(cmd);
            crate::windows_sandbox::spawn_worker_limited(backend, path, env, commit_limit)
        };
        let child = child
            .with_context(|| format!("Failed to spawn worker {backend} at {}", path.display()))?;

        // From here until the `WorkerHandle` owns it, the child is held by a plain local and
        // `std::process::Child::drop` neither kills nor reaps. Everything between this point and the
        // construction below can panic — `cap_process_memory` goes through `proc::`, the stderr
        // thread setup allocates — and an unwind past a bare local leaks a fully LIVE worker holding
        // VRAM, with no handle left to kill it.
        //
        // `PR_SET_PDEATHSIG` does NOT collect it: that signal is THREAD-scoped, and the spawner's
        // `catch_unwind` deliberately keeps the forking thread alive to serve the next request, so
        // the orphan would survive indefinitely. This guard makes the cleanup explicit rather than
        // relying on the forking thread dying with the panic.
        struct SpawnGuard<'a>(Option<Child>, &'a str);
        impl SpawnGuard<'_> {
            fn get(&mut self) -> &mut Child {
                self.0.as_mut().expect("child released before use")
            }
            fn release(mut self) -> Child {
                self.0.take().expect("child released twice")
            }
        }
        impl Drop for SpawnGuard<'_> {
            fn drop(&mut self) {
                if let Some(mut child) = self.0.take() {
                    let child = &mut child;
                    tracing::warn!(
                        "unwinding out of worker {} spawn; killing the orphan it would otherwise \
                         leave holding VRAM",
                        self.1
                    );
                    let pid = child.id();
                    #[cfg(target_os = "linux")]
                    crate::containment::end(pid);
                    #[cfg(unix)]
                    if may_signal_group(pid) {
                        unsafe {
                            libc::kill(-(pid as i32), libc::SIGKILL);
                        }
                    }
                    let _ = child.kill();
                    // Before the reap: the number is no longer this worker's after it.
                    crate::stop::release(pid);
                    let _ = reap_within(child, DROP_REAP_BUDGET);
                }
            }
        }
        let mut spawn_guard = SpawnGuard(Some(child), backend);

        // What ends this worker from outside its handle goes by this from now on (`crate::stop`),
        // never by asking the system about its pid later: recorded here, while the worker is the
        // miner's own code and has been sent nothing. The guard above takes it back.
        let stop = crate::stop::StopIo::new().context("Failed to make the worker's stop")?;
        let pid = spawn_guard.get().id();
        #[cfg(windows)]
        let started = spawn_guard.get().created();
        #[cfg(not(windows))]
        let started = crate::memory::pid_starttime(pid);
        #[cfg(windows)]
        crate::stop::hold(pid, started, stop.clone(), spawn_guard.get().process());
        #[cfg(not(windows))]
        crate::stop::hold(pid, started, stop.clone());

        let child_stdout = spawn_guard
            .get()
            .stdout
            .take()
            .context("Failed to capture worker stdout")?;
        let child_stdin = spawn_guard
            .get()
            .stdin
            .take()
            .context("Failed to capture worker stdin")?;
        let child_stderr = spawn_guard.get().stderr.take();

        let reader = BufReader::new(
            crate::stop::PipeReader::new(child_stdout, stop.clone())
                .context("Failed to set up the worker's stdout")?,
        );
        let writer = BufWriter::new(
            crate::stop::PipeWriter::new(child_stdin, stop.clone())
                .context("Failed to set up the worker's stdin")?,
        );

        // Spawn stderr reader thread: it drains the pipe, keeps the last lines, and forwards or
        // counts them (`WorkerOutput`).
        let backend_name = backend.to_string();
        let last_stderr: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let last_stderr_w = last_stderr.clone();
        let recent_output = RecentOutput::default();
        let recent_for_drain = recent_output.clone();
        let drain_pid = spawn_guard.get().id();
        // A worker whose output cannot be drained is not started: a pipe nobody reads fills, and a
        // guest that prints (onto the worker's stderr) would then fail on every write.
        let stderr_task = child_stderr
            .map(|stderr| {
                guard_thread(format!("worker-stderr-{backend_name}"), move || {
                    use std::io::Read;
                    // Read with a per-line BYTE CAP, not BufRead::lines(): because a guest's stdout
                    // is dup2'd onto worker stderr, a malicious guest can emit gigabytes with no
                    // newline, and lines() would allocate the whole run into one String first — a
                    // free heap-OOM of the miner. Accumulate at most MAX_LINE_BYTES per line, emit
                    // the (sanitized) prefix, then discard the rest of an over-long line until '\n'.
                    const MAX_LINE_BYTES: usize = 8192;
                    let mut reader = BufReader::new(stderr);
                    let mut buf: Vec<u8> = Vec::with_capacity(256);
                    let mut discarding = false;
                    let mut byte = [0u8; 1];
                    // Forwarding is opt-in (`WorkerOutput::Forward`): a guest's stdout is dup2'd onto
                    // this pipe, and a service wrapper keeps stderr in a file nothing rotates while
                    // the miner runs, so a guest in a print loop (free, on the pre-claim EXECUTE
                    // measurement path) would fill the operator's disk. By default only a count of
                    // lines and bytes is logged, at most once a minute (`OutputTally`); the dashboard
                    // logs not even that. Either way the pipe is drained (every byte is read), so
                    // the worker never blocks on a full pipe.
                    //
                    // When forwarding, a flood cap still applies: token-bucket it, a burst, then a
                    // steady trickle, with the excess folded into one periodic "(N dropped)" summary
                    // so a genuine late diagnostic still gets through while a flood cannot. Per
                    // drainer thread = per worker lifetime; a respawn resets it.
                    const BUCKET_CAP: u32 = 2048; // lines forwardable back-to-back
                    const REFILL_PER_SEC: u32 = 32; // steady trickle once the burst is spent
                    let mut tokens: u32 = BUCKET_CAP;
                    let mut last_refill = std::time::Instant::now();
                    let mut dropped: u64 = 0;
                    let mut emit = |raw: &[u8]| {
                        if raw.is_empty() {
                            return;
                        }
                        // Kept even when not forwarded, for a failed proof to report (sanitized
                        // when read).
                        remember_output(&recent_for_drain, raw);
                        // Sanitize (strip control/escape bytes, cap length) before it can reach the
                        // operator's console or log file.
                        let line = sanitize_worker_line(&String::from_utf8_lossy(raw));
                        if line.is_empty() {
                            return;
                        }
                        // Kept for a failed handshake's or a dead worker's error (W10-BFIX), whatever
                        // is forwarded. Not the panic handler's backtrace hint, which follows the
                        // panic message and would replace the reason.
                        if !line.starts_with(PANIC_BACKTRACE_NOTE) {
                            *last_stderr_w.lock().unwrap_or_else(|e| e.into_inner()) =
                                Some(line.clone());
                        }
                        if worker_output() != WorkerOutput::Forward {
                            return;
                        }
                        // Refill the bucket for the time since the last forward, then spend one token.
                        let now = std::time::Instant::now();
                        let add = (now.duration_since(last_refill).as_secs_f64()
                            * REFILL_PER_SEC as f64) as u32;
                        if add > 0 {
                            tokens = tokens.saturating_add(add).min(BUCKET_CAP);
                            last_refill = now;
                        }
                        if tokens == 0 {
                            dropped = dropped.saturating_add(1);
                            return;
                        }
                        tokens -= 1;
                        if dropped > 0 {
                            let n = std::mem::take(&mut dropped);
                            tracing::warn!(
                                target: "worker",
                                "[worker:{backend_name}] …{n} line(s) of worker output dropped (flood protection)"
                            );
                        }
                        if line.starts_with("[WITSUM]") || line.starts_with("[EVALCHECK_DIFF]") {
                            forward_line(&format!("[worker:{backend_name}] {line}"));
                        }
                        tracing::warn!(target: "worker", "[worker:{backend_name}] {line}");
                    };
                    let mut tally = OutputTally::new(Instant::now());
                    let mut read_total: u64 = 0;
                    loop {
                        let mut line_ended = false;
                        match reader.read(&mut byte) {
                            Ok(0) | Err(_) => {
                                tally.add(u64::from(!buf.is_empty()), 0);
                                emit(&buf);
                                break;
                            }
                            Ok(_) => {
                                tally.add(0, 1);
                                read_total = read_total.wrapping_add(1);
                                if byte[0] == b'\n' {
                                    tally.add(u64::from(!buf.is_empty()), 0);
                                    emit(&buf);
                                    buf.clear();
                                    discarding = false;
                                    line_ended = true;
                                } else if !discarding {
                                    buf.push(byte[0]);
                                    if buf.len() >= MAX_LINE_BYTES {
                                        // Line too long: emit what we have, then skip to the newline.
                                        tally.add(1, 0);
                                        emit(&buf);
                                        buf.clear();
                                        discarding = true;
                                        line_ended = true;
                                    }
                                }
                            }
                        }
                        // Looked at on each line's end, and every 64 KiB of one that never ends.
                        if line_ended || read_total.is_multiple_of(65_536) {
                            if let Some(counts) = tally.due(Instant::now()) {
                                if worker_output() == WorkerOutput::Tally {
                                    report_output_tally(&backend_name, drain_pid, counts);
                                }
                            }
                        }
                    }
                    // What it printed since the last report, once, at its end.
                    if let Some(counts) = tally.take() {
                        if worker_output() == WorkerOutput::Tally {
                            report_output_tally(&backend_name, drain_pid, counts);
                        }
                    }
                })
            })
            .transpose()
            .map_err(|e| {
                guard_thread_refused(
                    &format!(
                        "the reader of worker {backend}'s output, so the worker was ended before \
                         its handshake"
                    ),
                    &e,
                );
                anyhow::anyhow!("no thread to read worker {backend}'s output ({e})")
            })?;

        let pid_for_cap = spawn_guard.get().id();
        // macOS: no systemd, so no `busctl` to try (every spawn used to warn that the cap failed and
        // that `oom_score_adj` would cover it, which does not exist there either). The ceiling went
        // to the worker in its environment instead, above.
        #[cfg(target_os = "macos")]
        tracing::info!(
            "worker {backend} (PID {pid_for_cap}): memory ceiling is the worker's own footprint \
             guard ({}), macOS has no cgroups",
            crate::metal_sizing::WORKER_MAX_FOOTPRINT_ENV
        );
        #[cfg(target_os = "linux")]
        let prepared = match prepared {
            Some(p) => {
                let leaf = p.leaf();
                crate::containment::started_in(pid_for_cap, p);
                tracing::info!(
                    "worker {backend} (PID {pid_for_cap}) runs in a cgroup of its own ({leaf}), \
                     capped at {}, no swap",
                    ceiling.map_or("no ceiling".to_string(), |c| format!(
                        "{:.1} GiB of RAM",
                        c as f64 / (1024.0 * 1024.0 * 1024.0)
                    ))
                );
                true
            }
            None => false,
        };
        #[cfg(not(target_os = "linux"))]
        let prepared = false;
        // macOS: nothing to adopt (above); `ceiling` already reached the worker's environment.
        #[cfg(target_os = "macos")]
        let unit: Option<String> = {
            let _ = (prepared, ceiling);
            None
        };
        // Otherwise: a kernel-enforced ceiling on this worker, best effort. Adoption of a pid we
        // already own, NOT a wrapper process — see `memory::cap_process_memory` for why that
        // distinction is load-bearing for every pid-keyed path in this file.
        #[cfg(not(target_os = "macos"))]
        let unit = match ceiling {
            _ if prepared => None,
            Some(ceiling) => {
                match crate::memory::cap_process_memory(pid_for_cap, backend, ceiling) {
                    Ok(unit) => {
                        tracing::info!(
                            "worker {backend} (PID {pid_for_cap}) capped at {:.1} GiB of RAM, no \
                             swap ({unit})",
                            ceiling as f64 / (1024.0 * 1024.0 * 1024.0)
                        );
                        Some(unit)
                    }
                    // Windows has neither layer; the dispatcher's memory admission still applies,
                    // and a worker that only measures has its job's commit limit.
                    Err(why) if cfg!(windows) => {
                        match commit_limit {
                            Some(limit) => tracing::info!(
                                "worker {backend} (PID {pid_for_cap}): its job limits what it \
                                 commits to {:.1} GiB (a worker that only measures); no RAM \
                                 ceiling besides ({why})",
                                limit as f64 / (1024.0 * 1024.0 * 1024.0)
                            ),
                            None => tracing::info!(
                                "worker {backend} (PID {pid_for_cap}) runs without a memory \
                                 ceiling ({why})"
                            ),
                        }
                        None
                    }
                    // No cap is survivable: `oom_score_adj` still points the kernel at the prover.
                    Err(why) => {
                        tracing::warn!(
                            "worker {backend} (PID {pid_for_cap}) could NOT be memory-capped \
                             ({why}); it can still be OOM-killed first thanks to oom_score_adj, \
                             but one runaway prover could now stall the host"
                        );
                        None
                    }
                }
            }
            None => {
                tracing::warn!(
                    "cannot size a memory ceiling for worker {backend}: /proc/meminfo unreadable \
                     or the host reserve exceeds total RAM"
                );
                None
            }
        };
        // The scope is the worker's own cgroup only once systemd has moved it there: wait for
        // that before the worker is sent anything.
        #[cfg(target_os = "linux")]
        if !prepared && crate::containment::started_in_scope(pid_for_cap, unit.as_deref()).is_none()
        {
            tracing::warn!(
                "worker {backend} (PID {pid_for_cap}) is in no cgroup of its own: it and what it \
                 starts are ended by process group"
            );
        }
        #[cfg(not(target_os = "linux"))]
        let _ = unit;

        // Baseline for attributing a later SIGKILL. See `WorkerHandle::died_of_host_oom`.
        let oom_kills_at_spawn = crate::memory::oom_kill_count();

        // The handle takes ownership from here, so the guard stops being responsible for it.
        let child = spawn_guard.release();

        let mut handle = Self {
            backend: backend.to_string(),
            path: path.clone(),
            sdk_version: None,
            worker_version: None,
            child,
            reader,
            writer,
            stop,
            started,
            stderr_task,
            last_stderr,
            recent_output,
            reaped: false,
            oom_kills_at_spawn,
            may_lack_network: false,
            sent_guest: false,
            #[cfg(windows)]
            slot: proves_jobs(env_overrides).then(|| slot_of(backend, path, env_overrides)),
        };

        // Perform Hello handshake.
        #[cfg(windows)]
        if handle.child.is_low_integrity() {
            // A worker that does not answer at Low integrity (a library that will not load there,
            // or another Low worker that ended it) is NOT started again at Medium: that fallback
            // would be any Low process's to trigger. It fails like any spawn, paged, and the
            // dispatcher starts the next one at Low after its back-off. See `windows_sandbox`.
            if let Err(e) = handle.handshake() {
                if let Some(refused) = handle.refused_by_app_control(backend, path) {
                    return Err(refused);
                }
                // Its last words name what failed (a GPU runtime's call, a DLL that did not load).
                let error = format!("{e:#}");
                let note = handle.death_note_after(&error, Duration::from_millis(500));
                drop(handle);
                crate::windows_sandbox::low_il_worker_failed(
                    backend,
                    path,
                    &format!("{error}; {note}"),
                );
                return Err(e);
            }
            // After it, not inside: a worker on the wrong card is no Low-integrity failure.
            handle.check_devices(env_overrides)?;
            return Ok(handle);
        }
        // A worker that fails it (died at exec, a missing dylib, a crash before the handshake) has
        // usually said why on stderr: carry its last line in the error, or the operator sees only
        // "process died (EOF)" (W10-BFIX).
        if let Err(e) = handle.handshake() {
            #[cfg(windows)]
            if let Some(refused) = handle.refused_by_app_control(backend, path) {
                return Err(refused);
            }
            let quoted = format!("{e:#}").contains(LAST_OUTPUT); // a `WorkerDied` already has it
            return Err(match handle.last_stderr_line(STDERR_DRAIN_WAIT) {
                Some(said) if !quoted => anyhow::anyhow!("{e:#} ({LAST_OUTPUT}{said})"),
                _ => e,
            });
        }
        handle.check_devices(env_overrides)?;

        Ok(handle)
    }

    /// The worker's last stderr line, after waiting up to `wait` for its stderr to be drained (a
    /// worker that died has closed it; one that is still running is not waited for longer).
    fn last_stderr_line(&self, wait: Duration) -> Option<String> {
        if let Some(task) = &self.stderr_task {
            let deadline = Instant::now() + wait;
            while !task.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        // Shorter than a forwarded line: it is quoted inside an error the TUI shows on one line.
        const MAX_QUOTED: usize = 300;
        let line = self
            .last_stderr
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()?;
        Some(if line.chars().count() > MAX_QUOTED {
            line.chars().take(MAX_QUOTED).chain("…".chars()).collect()
        } else {
            line
        })
    }

    fn handshake(&mut self) -> Result<()> {
        // A watchdog thread that ends the worker if the handshake doesn't complete within
        // HANDSHAKE_TIMEOUT: `recv()` waits on the pipe for as long as nothing arrives. Ended by
        // what the miner holds of it (`crate::stop::end`: its pipes, so the `recv()` below returns
        // whatever becomes of the processes, then its cgroup or job and its process group, so a
        // child it started goes with it). Started before Hello is sent, and no handshake is
        // begun without it: a worker that never answered would hold this thread, the one that
        // starts every worker, for good.
        let child_pid = self.child.id();
        let started = self.started;
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_clone = cancel.clone();
        let backend = self.backend.clone();

        let watchdog = guard_thread(format!("handshake-watchdog-{backend}"), move || {
            let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
            while Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(100));
                if cancel_clone.load(Ordering::Relaxed) {
                    return;
                }
            }
            if !cancel_clone.load(Ordering::Relaxed) {
                tracing::error!(
                    "Handshake watchdog: worker {backend} (PID {child_pid}) did not respond \
                     within {HANDSHAKE_TIMEOUT:?}, killing"
                );
                crate::stop::end(&backend, child_pid, started);
            }
        })
        .map_err(|e| {
            guard_thread_refused(
                &format!(
                    "the watchdog of worker {}'s handshake, so the worker was ended before it",
                    self.backend
                ),
                &e,
            );
            anyhow::anyhow!(
                "Handshake with worker {} not begun: no thread to watch it ({e})",
                self.backend
            )
        })?;

        let cmd = WorkerCommand::Hello {
            protocol_version: PROTOCOL_VERSION,
        };
        let result = self.send(&cmd).and_then(|()| self.recv());

        // Cancel the watchdog regardless of outcome
        cancel.store(true, Ordering::Relaxed);
        let _ = watchdog.join();

        let resp = result.map_err(|e| {
            anyhow::anyhow!(
                "Handshake with worker {} failed (timeout={:?}): {e}",
                self.backend,
                HANDSHAKE_TIMEOUT
            )
        })?;

        match resp {
            WorkerResponse::HelloAck {
                protocol_version,
                backend,
                sdk_version,
                worker_version,
            } => {
                if protocol_version != PROTOCOL_VERSION {
                    // A decline, like the arm below: a worker built for another protocol version
                    // fails this handshake every time, so its slot must not count as a healthy
                    // one that respawns, or the miner goes on claiming jobs for it. Such a worker
                    // is usually an old one in `~/.zkminer/provers`, which is searched before the
                    // workers shipped beside the miner.
                    bail!(
                        "{} Protocol version mismatch with {} ({}): expected {PROTOCOL_VERSION}, \
                         got {protocol_version}. {}",
                        zkminer_prover_protocol::types::WORKER_DECLINED,
                        self.backend,
                        self.path.display(),
                        stale_worker_hint()
                    );
                }
                // The host's seal selector is its own risc0's (3.2); a worker on another risc0
                // makes proofs no such seal verifies. A decline too: such a worker fails this
                // handshake at every start, so a slot left "dead but eligible" would keep its
                // backend advertised and burn the attempts of every job claimed for it.
                if let Some(why) = zkminer_prover_protocol::risc0_sdk_mismatch(&sdk_version) {
                    bail!(
                        "{} Worker {} ({}): {why}. {}",
                        zkminer_prover_protocol::types::WORKER_DECLINED,
                        self.backend,
                        self.path.display(),
                        stale_worker_hint()
                    );
                }
                if backend != self.backend {
                    tracing::warn!(
                        "Worker reports backend '{backend}' but expected '{}'",
                        self.backend
                    );
                }
                self.sdk_version = Some(sdk_version.clone());
                self.worker_version = Some(worker_version.clone());
                tracing::info!(
                    "Worker {} connected: {sdk_version} (worker v{worker_version})",
                    self.backend
                );
                Ok(())
            }
            // A worker that CAN speak the protocol but CANNOT prove reports itself here
            // rather than answering HelloAck. Surface its reason verbatim: the handshake
            // still fails (so the backend is never advertised and run.rs's pre-claim gate
            // skips it), but the operator gets an actionable message instead of a bare
            // "expected HelloAck". This is how an SP1 worker on a host with no usable
            // CUDA runtime declines, instead of claiming jobs it would lose.
            WorkerResponse::Error { kind, message, .. } => {
                // Tagged with WORKER_DECLINED so the dispatcher can tell this from a
                // transient spawn failure. Without the tag the slot is registered as
                // dead-but-eligible, `is_backend_healthy` returns true, and the miner
                // goes on claiming jobs this worker has just said it cannot prove.
                bail!(
                    "{} Worker {} declined the handshake ({kind:?}): {message}",
                    zkminer_prover_protocol::types::WORKER_DECLINED,
                    self.backend
                );
            }
            // Any other first answer (a worker of another build, whose decline uses a variant this
            // one cannot read, decodes to nothing it expects) is the same every start: a decline.
            other => {
                bail!(
                    "{} Expected HelloAck from worker {}, got: {}",
                    zkminer_prover_protocol::types::WORKER_DECLINED,
                    self.backend,
                    other.describe()
                );
            }
        }
    }

    /// After a good handshake, for a worker pinned to a card (`GPU_PCI_BUS_ID_ENV` in `env`, its
    /// spawn's overrides): that its GPU runtime shows it that card and no other
    /// (`device_mismatch`). A pin is a vendor index set at discovery, so once a card has left the
    /// device list (disabled, removed, switched off, stopped by its driver) the others are
    /// renumbered and the pin names another slot's card, or none. Such a worker is ended; its
    /// spawn fails, and at a second start in a row that finds the same (`confirmed_mismatch`) is
    /// declined, which sets the slot aside (`WORKER_DECLINED`) instead of running a second
    /// proof on another card, with `PAGE: GPU-GONE`. A worker that cannot say (its runtime would not
    /// answer) is let through with a warning: no opinion. One that does not answer at all within
    /// `DEVICES_TIMEOUT` is ended, and its spawn fails as any other.
    fn check_devices(&mut self, env: &HashMap<String, String>) -> Result<()> {
        let Some(expected) = env.get(zkminer_prover_protocol::types::GPU_PCI_BUS_ID_ENV) else {
            return Ok(());
        };
        self.send(&WorkerCommand::Devices)?;
        let child_pid = self.child.id();
        let started = self.started;
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_clone = cancel.clone();
        let backend = self.backend.clone();
        let watchdog = std::thread::Builder::new()
            .name(format!("devices-watchdog-{backend}"))
            .spawn(move || {
                let deadline = Instant::now() + DEVICES_TIMEOUT;
                while Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(100));
                    if cancel_clone.load(Ordering::Relaxed) {
                        return;
                    }
                }
                if !cancel_clone.load(Ordering::Relaxed) {
                    tracing::error!(
                        "worker {backend} (PID {child_pid}) did not say which GPU it sees within \
                         {DEVICES_TIMEOUT:?}, killing"
                    );
                    crate::stop::end(&backend, child_pid, started);
                }
            })
            .ok();
        let result = self.recv();
        cancel.store(true, Ordering::Relaxed);
        if let Some(handle) = watchdog {
            let _ = handle.join();
        }
        let seen = match result.map_err(|e| {
            anyhow::anyhow!("Worker {} did not say which GPU it sees: {e}", self.backend)
        })? {
            WorkerResponse::Devices { seen } => seen,
            other => bail!(
                "Expected Devices from worker {}, got: {}",
                self.backend,
                other.describe()
            ),
        };
        let seen = match seen {
            Ok(seen) => seen,
            Err(why) => {
                tracing::warn!(
                    "worker {} could not say which GPU it sees ({why}), so it is not checked to be \
                     on the card at {expected}",
                    self.backend
                );
                return Ok(());
            }
        };
        let card = crate::discovery::normalize_pci_bus_id(expected);
        let Some(why) = device_mismatch(expected, &seen) else {
            confirmed_mismatch(&card, true);
            return Ok(());
        };
        let pin = pin_of(env);
        if !confirmed_mismatch(&card, false) {
            bail!(
                "Worker {} is not on its card ({pin}, the card at {expected}): {why}. Asked again \
                 at its next start before the slot is set aside: a card its driver is resetting can \
                 read so for a moment",
                self.backend
            );
        }
        page_gpu_gone(
            &card,
            &format!(
                "the {} worker for the card at {expected} ({pin}) is not on that card: {why}. The \
                 cards were renumbered since the miner started (one disabled, removed, switched off \
                 or stopped by its driver), so the slot is set aside rather than run a proof on \
                 another slot's card. Put the card back and restart the miner, or leave it out with \
                 [prover] exclude_devices and restart",
                self.backend
            ),
        );
        bail!(
            "{} Worker {} is not on its card ({pin}, the card at {expected}): {why}",
            zkminer_prover_protocol::types::WORKER_DECLINED,
            self.backend
        )
    }

    /// Send a command to the worker.
    pub fn send(&mut self, cmd: &WorkerCommand) -> Result<()> {
        if !matches!(
            cmd,
            WorkerCommand::Hello { .. }
                | WorkerCommand::Capabilities
                | WorkerCommand::Devices
                | WorkerCommand::Warmup { .. }
                | WorkerCommand::Cancel { .. }
                | WorkerCommand::Shutdown
        ) {
            self.may_lack_network = true;
        }
        // Set before the write: a worker may act on a command it has only begun to receive.
        if matches!(
            cmd,
            WorkerCommand::Prove { .. }
                | WorkerCommand::Execute { .. }
                | WorkerCommand::Sp1DeepCheck { .. }
                | WorkerCommand::ProgramId { .. }
                | WorkerCommand::Rewrap { .. }
        ) {
            self.sent_guest = true;
        }
        // The commands sent outside any request's watchdog must not wait for ever on a worker that
        // does not read (its pipe full of what it left unread); one that takes no `Shutdown` is
        // killed next anyway. Every other command is sent under its request's watchdog, which
        // stops the pipes (`crate::stop::end`).
        let unwatched = matches!(cmd, WorkerCommand::Shutdown | WorkerCommand::Cancel { .. });
        self.writer
            .get_mut()
            .give_up_at(unwatched.then(|| Instant::now() + UNWATCHED_SEND_BUDGET));
        write_message(&mut self.writer, cmd).map_err(|e| anyhow::anyhow!("Send error: {e}"))
    }

    /// When the worker started, as recorded when it was spawned (`memory::pid_starttime`'s unit):
    /// with its pid, what names it to whatever ends it from outside this handle.
    pub fn start_time(&self) -> Option<u64> {
        self.started
    }

    /// Whether this worker has been sent anything a requester or another worker made (see the
    /// field): its exit status then says nothing the miner can rely on.
    pub fn was_sent_a_guest(&self) -> bool {
        self.sent_guest
    }

    /// Whether this worker may have denied itself the network: it has been sent a command other
    /// than the handshake, capabilities, warm-up, cancel and shutdown (see the field). Its warm-up,
    /// which may download, then needs a fresh worker.
    pub fn may_lack_network(&self) -> bool {
        self.may_lack_network
    }

    /// Receive a response from the worker.
    pub fn recv(&mut self) -> Result<WorkerResponse> {
        read_message(&mut self.reader).map_err(|e| match e {
            FrameError::UnexpectedEof => WorkerDied {
                backend: self.backend.clone(),
                last_output: self.last_stderr_line(STDERR_DRAIN_WAIT),
            }
            .into(),
            other => anyhow::anyhow!("Recv error from {}: {other}", self.backend),
        })
    }

    /// Receive proof responses, forwarding Progress updates via callback.
    /// Returns on ProofResult, Error, or Cancelled matching `expected_request_id`.
    /// Stale responses from previous requests are discarded with a warning.
    ///
    /// What the worker sends meanwhile is bounded, since a worker that a guest took over chooses
    /// it: its progress and stage reports by [`ProgressGate`], and a frame that answers no
    /// request of this kind counts toward the same limit as a stale answer. Past a limit the
    /// read fails ("protocol desync") and the caller ends the worker. Such a frame is logged by
    /// its kind and size, never whole: one may be as large as a frame may be.
    pub fn recv_proof(
        &mut self,
        expected_request_id: u64,
        on_progress: &Option<Box<dyn Fn(zkminer_prover_protocol::ProveEvent) + Send>>,
    ) -> Result<WorkerResponse> {
        const MAX_STALE_DISCARDS: u32 = 16;
        let mut stale_count: u32 = 0;
        let mut gate = ProgressGate::new(Instant::now());

        loop {
            let resp = self.recv()?;
            // The start of an attempt (`Progress`; its fraction is no longer read) and each
            // stage report after it.
            let event = match &resp {
                WorkerResponse::Progress { request_id, .. } => {
                    Some((*request_id, zkminer_prover_protocol::ProveEvent::Started))
                }
                WorkerResponse::ProveStage { request_id, report } => Some((
                    *request_id,
                    zkminer_prover_protocol::ProveEvent::Stage(*report),
                )),
                _ => None,
            };
            if let Some((request_id, event)) = event {
                match gate.admit(event, request_id == expected_request_id, Instant::now()) {
                    Ok(true) => {
                        if let Some(cb) = on_progress {
                            cb(event);
                        }
                    }
                    Ok(false) => {}
                    Err(why) => bail!(
                        "Worker {} protocol desync: {why} while waiting for request \
                         {expected_request_id}",
                        self.backend
                    ),
                }
                continue;
            }
            match &resp {
                WorkerResponse::ProofResult { request_id, .. }
                | WorkerResponse::JournalDiverged { request_id, .. }
                | WorkerResponse::ExecuteResult { request_id, .. }
                | WorkerResponse::ProgramIdResult { request_id, .. }
                | WorkerResponse::Error { request_id, .. }
                | WorkerResponse::Cancelled { request_id, .. } => {
                    if *request_id == expected_request_id {
                        return Ok(resp);
                    }
                    // Stale response from a previous request — discard
                    stale_count += 1;
                    tracing::warn!(
                        "Discarding stale response for request {request_id} \
                         (expected {expected_request_id}) [{stale_count}/{MAX_STALE_DISCARDS}]"
                    );
                }
                // No answer to a proof, an execution or a derivation at all: counted like a
                // stale one, so their number is bounded too.
                other => {
                    stale_count += 1;
                    tracing::warn!(
                        "Discarding an unexpected response from worker {} during proving: {} \
                         [{stale_count}/{MAX_STALE_DISCARDS}]",
                        self.backend,
                        other.describe()
                    );
                }
            }
            if stale_count >= MAX_STALE_DISCARDS {
                bail!(
                    "Worker {} protocol desync: discarded {MAX_STALE_DISCARDS} stale or \
                     unexpected responses while waiting for request {expected_request_id}",
                    self.backend,
                );
            }
        }
    }

    /// Receive benchmark responses, forwarding BenchmarkProgress updates via callback.
    /// Returns the final BenchmarkResult response. A frame that is neither is logged by its kind
    /// and size, and the read fails at the sixteenth, as [`Self::recv_proof`]'s does.
    ///
    /// `max_progress`: the programs the request asked for. A worker sends one progress row for
    /// each program it proved, so one more than that fails the read too: each row may re-arm the
    /// benchmark's watchdog, which rows without end would keep from ever firing.
    pub fn recv_benchmark(
        &mut self,
        max_progress: usize,
        on_progress: &dyn Fn(&zkminer_prover_protocol::BenchmarkEntry, u32, u32),
    ) -> Result<WorkerResponse> {
        const MAX_UNEXPECTED: u32 = 16;
        let mut unexpected: u32 = 0;
        let mut progress: usize = 0;
        loop {
            let resp = self.recv()?;
            match &resp {
                WorkerResponse::BenchmarkProgress {
                    entry,
                    program_index,
                    total_programs,
                } => {
                    progress += 1;
                    if progress > max_progress {
                        bail!(
                            "Worker {} protocol desync: more progress rows than the \
                             {max_progress} program(s) its benchmark request asked for",
                            self.backend,
                        );
                    }
                    on_progress(entry, *program_index, *total_programs);
                }
                WorkerResponse::BenchmarkResult { .. } | WorkerResponse::Error { .. } => {
                    return Ok(resp);
                }
                other => {
                    unexpected += 1;
                    tracing::warn!(
                        "Discarding an unexpected response from worker {} during benchmarking: \
                         {} [{unexpected}/{MAX_UNEXPECTED}]",
                        self.backend,
                        other.describe()
                    );
                    if unexpected >= MAX_UNEXPECTED {
                        bail!(
                            "Worker {} protocol desync: discarded {MAX_UNEXPECTED} unexpected \
                             responses during a benchmark",
                            self.backend,
                        );
                    }
                }
            }
        }
    }

    /// Windows: whether the worker runs at Low integrity (`windows_sandbox`).
    #[cfg(windows)]
    pub fn is_low_integrity(&self) -> bool {
        self.child.is_low_integrity()
    }

    /// Check if the worker process is still alive.
    ///
    /// Does NOT reap. Reaping here (as `try_wait` would) frees the pid — and hence the
    /// process-group number — that the forked-helper sweep needs, for reuse before the
    /// later `kill(-pgid)`.
    ///
    /// The cost is that a dead worker stays a zombie until its handle is dropped. That is
    /// bounded by the number of slots, and it is the better trade in both directions: the
    /// dispatcher also stores the pid in an `AtomicU32` and signals it later, so keeping the
    /// number pinned removes a stale-PID kill window rather than adding one.
    pub fn is_alive(&mut self) -> bool {
        #[cfg(unix)]
        {
            // Short-circuit BEFORE the syscall: once reaped, the pid number may name an
            // unrelated process and `waitid` would be asking about it.
            !self.reaped && matches!(probe_exit_nowait(self.child.id()), ExitProbe::Running)
        }
        #[cfg(not(unix))]
        {
            matches!(self.child.try_wait(), Ok(None))
        }
    }

    /// Why the worker is no longer alive — the datum `is_alive()` throws away.
    ///
    /// Distinguishes an external SIGKILL (signal 9) from a panic/abort (6/11) and a clean
    /// exit (code 0 = graceful Shutdown). On unix it reads the zombie without reaping it, so
    /// it can be called after `is_alive()` has already observed the death.
    pub fn exit_reason(&mut self) -> String {
        #[cfg(unix)]
        {
            // After the reap the pid number may belong to someone else; report on nothing.
            if self.reaped {
                return "already reaped (status unavailable)".to_string();
            }
            match probe_exit_nowait(self.child.id()) {
                ExitProbe::Exited {
                    signal: Some(sig), ..
                } => format!("killed by signal {sig}"),
                ExitProbe::Exited { code, .. } => format!("exited with code {code:?}"),
                ExitProbe::Running => "still running (spurious)".to_string(),
                ExitProbe::Gone => "already reaped (status unavailable)".to_string(),
            }
        }
        #[cfg(not(unix))]
        {
            match self.child.try_wait() {
                // A crash's code is an NTSTATUS, e.g. 0xC0000005, which says more in hex.
                Ok(Some(st)) => match st.code() {
                    Some(c) if c < 0 => format!("exited with code {c} (0x{:08X})", c as u32),
                    c => format!("exited with code {c:?}"),
                },
                Ok(None) => "still running (spurious)".to_string(),
                Err(e) => format!("try_wait ERROR: {e}"),
            }
        }
    }

    /// Windows, after a failed handshake: if the worker exited with a status by which the loader
    /// refused one of its DLLs to application control or Defender, that refusal, paged and as a
    /// decline (`windows_sandbox::is_app_control_status`): every start of it would end the same.
    #[cfg(windows)]
    fn refused_by_app_control(&mut self, backend: &str, path: &Path) -> Option<anyhow::Error> {
        let code = self.exit_code(Duration::from_millis(500))?;
        if !crate::windows_sandbox::is_app_control_status(code) {
            return None;
        }
        crate::windows_sandbox::app_control_blocked(backend, path, code);
        Some(anyhow::anyhow!(
            "{} Worker {backend} at {} was refused by Windows application control or Defender \
             as it loaded (status 0x{:08X})",
            zkminer_prover_protocol::types::WORKER_DECLINED,
            path.display(),
            code as u32
        ))
    }

    /// The commit limit on this worker's job (Windows, a measure worker: [`JOB_COMMIT_LIMIT`]), if
    /// it has one and one of its processes has asked for memory past it, as Windows told the
    /// miner. `None` elsewhere, and for a worker without one.
    pub fn memory_limit_hit(&self) -> Option<u64> {
        #[cfg(windows)]
        {
            self.child.memory_limit_hit()
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    /// Windows: raises the commit limit on this worker's job ([`JOB_COMMIT_LIMIT`]) by `by` bytes,
    /// for one request reserved that much more than a measurement (SP1's deep check); the worker
    /// answers it and is ended, so the limit is never lowered again. The new limit, or `None` for a
    /// worker without one; an error when Windows refuses, and then the limit is as it was.
    #[cfg(windows)]
    pub fn raise_job_commit_limit(&self, by: u64) -> Result<Option<u64>> {
        self.child
            .raise_memory_limit(by)
            .map_err(|e| anyhow::anyhow!("its job's commit limit could not be raised: {e}"))
    }

    /// Windows: the worker's exit code, waiting up to `budget` for it to exit; `None` if it has
    /// not, or cannot be asked. An NTSTATUS such as `0xC000012D` reads as a negative number.
    #[cfg(not(unix))]
    pub fn exit_code(&mut self, budget: Duration) -> Option<i32> {
        let started = Instant::now();
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return status.code(),
                Ok(None) if started.elapsed() < budget => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                _ => return None,
            }
        }
    }

    /// Was this worker killed because the HOST ran out of memory, rather than failing on its own?
    ///
    /// Only meaningful once the worker is dead. Two conditions must hold: it died in a way a host OOM
    /// produces (`exit_can_be_a_host_oom`), and our cgroup subtree's cumulative OOM-kill counter
    /// advanced during its lifetime.
    ///
    /// This exists because the alternative is misattribution: an OOM-killed prover surfaces as EOF
    /// on its pipe, a broken pipe, or a bare "killed by signal 9", all of which read exactly like a
    /// prover bug and invite debugging the prover. A host OOM is an environmental fact — on a box
    /// with less RAM than the workload needs, no amount of prover debugging helps — and it deserves
    /// to be said out loud.
    ///
    /// Deliberately conservative. The counter is subtree-wide, so a kill elsewhere in the subtree
    /// during this worker's lifetime can produce a false positive; that is the right direction to
    /// err, because the consequence is a retry that goes back to this card instead of avoiding it,
    /// with the attempt still spent, rather than a healthy card being excluded for what the host did.
    /// `None` means we cannot tell: no cgroup v2, `memory.events` unreadable, or the child has
    /// already been reaped so its pid no longer identifies it.
    #[cfg(unix)]
    pub fn died_of_host_oom(&mut self) -> Option<bool> {
        // Once reaped, the pid number may name an unrelated process, and `waitid` would be
        // answering about THAT one. The same guard `is_alive` and `exit_reason` carry, and here it
        // is the difference between "cannot tell" and claiming a host OOM because some stranger
        // that inherited the pid happened to be SIGKILLed. In the dispatcher's path `exit_reason`
        // runs first and probes without reaping, so the usual caller is unaffected.
        if self.reaped {
            return None;
        }
        // macOS has no OOM-kill counter to compare: its memory deaths are the exit itself
        // (`exit_is_a_macos_memory_death`).
        #[cfg(target_os = "macos")]
        {
            let _ = self.oom_kills_at_spawn; // always None here: no cgroups
            Some(exit_is_a_macos_memory_death(
                &probe_exit_nowait(self.child.id()),
                macos_memory_under_pressure(),
            ))
        }
        #[cfg(not(target_os = "macos"))]
        {
            let before = self.oom_kills_at_spawn?;
            let now = crate::memory::oom_kill_count()?;
            Some(exit_can_be_a_host_oom(&probe_exit_nowait(self.child.id())) && now > before)
        }
    }

    /// Whether the worker exited [`WORKER_EXIT_DECLINED`] before it was sent anything of a
    /// requester's: it found, after its handshake, that its backend cannot run on this host. Only
    /// meaningful once it is dead; read without reaping, as `exit_reason` does. `false` once reaped,
    /// when the pid no longer identifies it.
    ///
    /// Never for a worker that was sent a guest ([`Self::was_sent_a_guest`]), whatever its exit
    /// status: a guest that took the process over exits with any status it likes, and a decline
    /// keeps the slot out of use for ten minutes or more and blames no job. Such an exit is an
    /// ordinary death. A worker's own check therefore has to run on a command of the miner's own
    /// (the SP1 measure worker's set-up, a benchmark) for its exit to count.
    ///
    /// [`WORKER_EXIT_DECLINED`]: zkminer_prover_protocol::types::WORKER_EXIT_DECLINED
    pub fn exited_declined(&mut self) -> bool {
        if self.sent_guest {
            return false;
        }
        #[cfg(unix)]
        {
            !self.reaped && exit_is_a_decline(&probe_exit_nowait(self.child.id()))
        }
        // The process handle the miner holds keeps the exit code readable, however often it asks.
        #[cfg(not(unix))]
        {
            matches!(
                self.child.try_wait(),
                Ok(Some(status))
                    if status.code() == Some(zkminer_prover_protocol::types::WORKER_EXIT_DECLINED)
            )
        }
    }

    /// After EOF on the worker's pipe, wait up to `budget` for its exit to be visible, for a question
    /// about how it died (`died_of_host_oom`) to have an answer.
    ///
    /// A process closes its descriptors a moment before it can be waited for, so a reader woken by
    /// the EOF can get there first and be told "still running". That reads a host OOM as a prover
    /// failure, and a worker's decline (`exited_declined`) as a crash.
    pub fn await_exit_visible(&mut self, budget: Duration) {
        #[cfg(unix)]
        {
            if self.reaped {
                return;
            }
            await_exit_visible_of(self.child.id(), budget);
        }
        #[cfg(not(unix))]
        {
            let started = Instant::now();
            while matches!(self.child.try_wait(), Ok(None)) && started.elapsed() < budget {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    /// The worker's last lines of output, oldest first (at most `RECENT_OUTPUT_LINES`).
    pub fn recent_output(&self) -> Vec<String> {
        recent_lines(&self.recent_output)
    }

    /// How a worker whose output pipe closed ended, and what it said last, in one line for a failed
    /// proof's error. Waits up to `budget` for the exit to show and for its last output to drain.
    pub fn death_note(&mut self, budget: Duration) -> String {
        let started = Instant::now();
        self.await_exit_visible(budget);
        // Its stderr may hold a last line or two after its stdout closed.
        let drain = Duration::from_millis(200).min(budget.saturating_sub(started.elapsed()));
        std::thread::sleep(drain);
        let reason = self.exit_reason();
        let lines = self.recent_output();
        if lines.is_empty() {
            format!("worker {reason}, with no output")
        } else {
            format!("worker {reason}; its last output: {}", lines.join(" | "))
        }
    }

    /// [`death_note`](Self::death_note) for `error`, the failure it follows: only how the worker
    /// ended when `error` already quotes its last output (a [`WorkerDied`]), which would otherwise
    /// be said twice.
    pub fn death_note_after(&mut self, error: &str, budget: Duration) -> String {
        let note = self.death_note(budget);
        if error.contains(LAST_OUTPUT) {
            match note.split_once("; its last output: ") {
                Some((ended, _)) => ended.to_string(),
                None => note,
            }
        } else {
            note
        }
    }

    /// Get the worker's PID.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// SIGKILL the worker's ENTIRE process group, then reap it.
    ///
    /// The worker calls `setpgid(0,0)` at spawn, so this kills any forked
    /// GPU/helper child too — most importantly SP1's `sp1-gpu-server` (moongate),
    /// which holds GPU VRAM (~18.6 GB). Killing only the main PID (`child.kill()`)
    /// orphans that child, leaking VRAM across proofs and, if it inherited the
    /// stdout write end, hanging the dispatcher's `recv_proof`. Mirrors the
    /// timeout-watchdog kill path in the dispatcher.
    fn force_kill_group(&mut self) {
        let pid = self.child.id();
        // Nothing more is read from or written to it: a later write (the `Shutdown` its drop
        // sends) fails at once, whoever still holds the other end of its pipe.
        self.stop.set();
        #[cfg(unix)]
        {
            // pid is a live spawned child's id, hence non-zero; guard anyway so
            // kill(-pid) can never degenerate into kill(0)/kill(-1).
            //
            // `reaped` is the second guard, and it is the one that matters on a repeat
            // call: once the child has been reaped its pid number is free, so the kernel
            // may have given it to an unrelated process group — and a blind
            // `kill(-pid, SIGKILL)` would then kill somebody else's processes.
            if pid != 0 && !self.reaped {
                // Name what is about to die before killing it. The blind group kill below is
                // enough to free the VRAM, but it logs nothing — so an operator who hit a
                // real orphan on this path had no way to know. `sweep_process_group` reports
                // and kills; the kill after it then takes the leader too (and covers a member
                // forked in the gap).
                unlink_group_sp1_shm(&self.backend, pid);
                let _ = sweep_process_group(pid, &self.backend);
                // Gated on the SAME refusal the sweep applies. Issuing `kill(-pid)`
                // unconditionally here would void that guarantee two lines after making it: if
                // `setpgid` had failed at spawn, the sweep would decline and this would kill
                // the miner's own group anyway, every live prover with it.
                if may_signal_group(pid) {
                    unsafe {
                        libc::kill(-(pid as i32), libc::SIGKILL);
                    }
                }
                unsafe {
                    libc::kill(pid as i32, libc::SIGKILL);
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = self.child.kill();
        }
        // BOUNDED, like `Drop`'s reap and for the same reason: SIGKILL does not land on a task in
        // uninterruptible sleep, and this call is made microseconds after SIGKILLing a CUDA process
        // — the likeliest place in the whole program to meet a D-state task inside a driver ioctl.
        //
        // A bare `wait()` here is the hazard that matters most, because of WHO is waiting. Every
        // caller of `kill()` holds the slot guard AND the per-GPU guard: the 20-proof recycle, the
        // stream-corruption path, the GPU-OOM path. A wedged reap there parks that card forever,
        // the proving watchdog cannot help (the thread is blocked in `wait`, not in `read`),
        // `abort_at` is never re-evaluated so the collateral strands, and `shutdown_all`'s final
        // blocking `slot.lock()` never returns — so the miner cannot even exit. It is the same shape
        // of deadlock as a blocking `bus_id_for_slot` call under the slot guard.
        //
        // The cost of giving up is one zombie, which is bounded by the slot count and which
        // `Drop` tries again to collect. `reaped` records what actually happened: claiming a reap
        // that did not occur would let the group-kill guards believe the pid is free to recycle.
        if !self.reaped {
            #[cfg(target_os = "linux")]
            crate::containment::end(pid);
            // Before the reap: the number is no longer this worker's after it.
            crate::stop::release(pid);
        }
        self.reaped = reap_within(&mut self.child, DROP_REAP_BUDGET);
        if !self.reaped {
            tracing::warn!(
                "worker {} did not reap within {:?} after SIGKILL; leaving it as a zombie rather \
                 than blocking this GPU's slot. Its pid stays pinned, so no signal can land on a \
                 recycled number.",
                self.backend,
                DROP_REAP_BUDGET,
            );
        }
    }

    /// Immediate kill: SIGKILL the worker (and its whole process group) without a
    /// graceful shutdown. Used for stream corruption recovery and OOM recovery.
    pub fn kill(&mut self) {
        tracing::warn!("Killing worker {} (PID {})", self.backend, self.child.id());
        self.force_kill_group();
    }

    /// [`Self::kill`] for a worker the miner ends as a matter of course (a measure worker that has
    /// answered for its guest): the same end, not a warning.
    pub fn retire(&mut self) {
        tracing::debug!("Ending worker {} (PID {})", self.backend, self.child.id());
        self.force_kill_group();
    }

    /// Graceful shutdown: send Shutdown command, wait up to 5s, then SIGKILL.
    pub fn shutdown(&mut self) {
        tracing::info!("Shutting down worker {}", self.backend);

        // Nothing to do for a handle that has already reaped its child: the pid number is
        // free, so neither the sweep nor a group kill may use it. Checked rather than
        // assumed — the invariant "no kill(-pgid) after the reap" should hold by
        // construction, not by the order callers happen to use.
        if self.reaped {
            return;
        }

        // Try graceful shutdown
        let _ = self.send(&WorkerCommand::Shutdown);

        // Wait up to 5 seconds for the process to exit.
        //
        // The wait does NOT reap (see `probe_exit_nowait`). Reaping on a clean exit (as a
        // `try_wait` loop would) frees the process-group number before anything sweeps the group
        // — so a `sp1-gpu-server` the worker had forked survives the one shutdown path most likely
        // to be taken, and becomes unreachable: `Drop` then sees ECHILD and has nothing left to kill.
        let start = Instant::now();
        let timeout = Duration::from_secs(5);
        let pid = self.child.id();
        loop {
            #[cfg(unix)]
            let exited = match probe_exit_nowait(pid) {
                ExitProbe::Running => false,
                // Gone means somebody else reaped it; there is nothing left to sweep and
                // the pid number is no longer ours to signal.
                ExitProbe::Gone => {
                    #[cfg(target_os = "linux")]
                    crate::containment::end(pid);
                    crate::stop::release(pid);
                    self.reaped = true;
                    return;
                }
                ExitProbe::Exited { .. } => true,
            };
            #[cfg(not(unix))]
            let exited = matches!(self.child.try_wait(), Ok(Some(_)) | Err(_));

            if exited {
                let reason = self.exit_reason();
                tracing::info!("Worker {} exited ({reason})", self.backend);
                // Sweep BEFORE reaping, while the group number is still pinned.
                #[cfg(unix)]
                let _ = sweep_process_group(pid, &self.backend);
                #[cfg(target_os = "linux")]
                crate::containment::end(pid);
                crate::stop::release(pid);
                let _ = self.child.wait();
                self.reaped = true;
                return;
            }
            if start.elapsed() > timeout {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        // Force kill (whole process group — reaps any forked GPU server child).
        tracing::warn!("Worker {} did not exit gracefully, killing", self.backend);
        self.force_kill_group();
    }
}

impl Drop for WorkerHandle {
    fn drop(&mut self) {
        // Captured BEFORE any wait: the pid doubles as the process-group id.
        let pid = self.child.id();
        // Best-effort shutdown
        let _ = self.send(&WorkerCommand::Shutdown);

        // Poll for exit WITHOUT reaping.
        //
        // `kill(pid, 0)` CANNOT be used here: it succeeds for a ZOMBIE (verified), so it
        // never observes death and the loop degenerates into an unconditional 2s sleep.
        // With four workers that pushed `shutdown_all` to ~10.2s against the hard 10s cap
        // its callers impose, so the cap fired on every clean stop and printed the
        // "check for an orphaned sp1-gpu-server holding VRAM" warning when nothing had
        // leaked -- training the operator to ignore the one alarm that means "go look".
        //
        // The common case is ~2.2s, because phase 3 of `shutdown_all` has already
        // SIGKILLed the group and the first probe here sees `Exited`. The 10.2s worst case is
        // NOT eliminated: a worker whose `entry.pid` was momentarily 0 is skipped by phases 2
        // and 3, so this poll finds it `Running` and burns the full 2s before killing it.
        // Both callers bound the whole call off-thread, which is what makes that survivable.
        //
        // `waitid(WNOHANG|WNOWAIT)` reports the exit and LEAVES the zombie, which is what
        // keeps the pid -- and therefore the process-group NUMBER -- pinned until we are
        // done signalling it. `try_wait` would reap and free the number.
        #[cfg(unix)]
        if self.reaped {
            // Already reaped by `kill`/`shutdown`/`force_kill_group`, each of which swept
            // while the number was still pinned. Re-probing here would ask about whatever
            // process now owns that pid number, and signalling it would kill a stranger's
            // process group. Reached routinely: the 20-proof recycle, the OOM path, stream-
            // corruption recovery and the post-benchmark recycle all `kill()` and then drop.
        } else {
            let start = Instant::now();
            let timeout = Duration::from_secs(2);
            let mut state;
            loop {
                state = probe_exit_nowait(pid);
                if state != ExitProbe::Running {
                    break;
                }
                if start.elapsed() >= timeout {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }

            match state {
                // Reaped by something OUTSIDE this handle (`self.reaped` is false, or the
                // branch above would have been taken). We cannot sweep: the pid number is
                // free, so the kernel may already have handed it to an unrelated process
                // group and `kill(-pid, …)` would hit a stranger.
                //
                // This is a genuine gap, not a case already covered elsewhere: an outside
                // reaper taking the leader says nothing about a forked `sp1-gpu-server`. Say
                // so, because it is the one state in which a VRAM orphan can survive us.
                ExitProbe::Gone => {
                    tracing::warn!(
                        "worker {} (PID {pid}) was reaped outside its handle; its process group \
                         can no longer be swept safely — if a GPU helper was forked, check for a \
                         leftover sp1-gpu-server holding VRAM",
                        self.backend
                    );
                }

                // It ignored Shutdown. It must not outlive its handle: the group is pinned
                // by the live leader, so killing the group is both safe and necessary --
                // without it the `wait()` below would block forever.
                ExitProbe::Running => {
                    tracing::warn!(
                        "worker {} (PID {pid}) ignored Shutdown — SIGKILLing its process group",
                        self.backend
                    );
                    if pid != 0 {
                        unlink_group_sp1_shm(&self.backend, pid);
                        // Same refusal as the sweep: never `kill(-our_own_pgid)`.
                        if may_signal_group(pid) {
                            unsafe {
                                libc::kill(-(pid as i32), libc::SIGKILL);
                            }
                        }
                        unsafe {
                            libc::kill(pid as i32, libc::SIGKILL);
                        }
                    }
                }

                // Exited, still a zombie. Kill anything it LEFT BEHIND -- and only that.
                //
                // This is the whole point of this arm. Breaking out of the wait loop as soon as
                // the worker had exited -- the death-and-respawn path drops the handle BECAUSE the
                // worker died -- would never group-kill. A forked GPU helper (SP1's
                // `sp1-gpu-server`, a 236MB CUDA process) then outlives it as an orphan holding
                // VRAM, unreachable afterwards because the dispatcher zeroes the stored PID around
                // dropping the handle (10.3GB has been seen still held after the miner exited,
                // which starved the next run into CUDA OOM panics).
                //
                // The membership test is `live_group_members`, NOT `kill(-pid, 0)`: the
                // zombie leader is itself a member, so that probe would report "members left
                // behind" on every clean exit, for a worker that had forked nothing.
                ExitProbe::Exited { .. } => {
                    let _ = sweep_process_group(pid, &self.backend);
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = self.child.kill();
        }

        // Now reap -- BOUNDED. `wait()` blocks until the child is reapable, and SIGKILL does not
        // land on a process in uninterruptible sleep (a GPU helper inside a driver ioctl, or
        // paging a 236MB image in from a stalled mount). This reap is bounded for that reason,
        // like `proc::reap_briefly`.
        // Its cgroup, whatever is left in it, and its registration with the reaper and with what
        // ends workers by pid (`crate::stop`): before the reap, after which the number is no longer
        // this worker's. Not for a handle that reaped already (`kill`, `shutdown`), which let go
        // of both then: the number may by now be a later worker's.
        if !self.reaped {
            #[cfg(target_os = "linux")]
            crate::containment::end(pid);
            crate::stop::release(pid);
        }
        // Its pipes are done with, whoever still holds their other ends: the buffered writer's own
        // drop, which flushes, must not wait on one.
        self.stop.set();
        #[cfg(unix)]
        {
            // Record what actually happened, not what we attempted. `reaped` is the flag every
            // group kill in this file consults before signalling a pid, so setting it
            // unconditionally after a FAILED reap records a false fact: it says the number may now
            // be recycled when the zombie is in fact still pinning it. Harmless here, since the
            // handle dies immediately after, but the flag should never lie.
            self.reaped = reap_within(&mut self.child, DROP_REAP_BUDGET);
            if !self.reaped {
                tracing::warn!(
                    "worker {} (PID {pid}) did not become reapable within {DROP_REAP_BUDGET:?}; \
                     abandoning the zombie rather than blocking the caller",
                    self.backend
                );
            }
        }
        // Bounded too, on the same grounds: a process does not exit while a call of its into a
        // driver neither completes nor is cancelled, and whoever drops this handle (a request
        // holding its slot and card, the spawner thread) must not wait on it for good.
        #[cfg(windows)]
        {
            self.reaped = reap_or_keep(&mut self.child, &self.backend, self.slot.as_deref());
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = self.child.wait();
            self.reaped = true;
        }

        // Join the stderr forwarder -- BOUNDED.
        //
        // That thread ends on EOF of the worker's stderr pipe. The SP1 worker `dup2`s fd 1 onto
        // fd 2, so every grandchild -- `sp1-gpu-server` included -- inherits a copy of the write
        // end; only the IPC descriptor is CLOEXEC. So the join waits for the GPU HELPER, not for
        // the worker.
        //
        // An unbounded join is unsafe here: the sweep group-kills only when it finds a live member,
        // and the `Gone` arm kills nothing at all, so the pipe is not guaranteed to reach EOF. A
        // blocking join could then hang forever, holding the slot mutex (`mark_slot_*` drops the
        // handle under it) or parking the process-wide spawner thread that every worker is forked
        // from.
        if let Some(handle) = self.stderr_task.take() {
            let deadline = Instant::now() + STDERR_JOIN_BUDGET;
            while !handle.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            if handle.is_finished() {
                let _ = handle.join();
            } else {
                // Abandoned: it is blocked reading a pipe a surviving grandchild still holds. It
                // costs one thread and one fd, and it ends by itself when that process dies.
                tracing::warn!(
                    "worker {} (PID {pid}) stderr forwarder still blocked after \
                     {STDERR_JOIN_BUDGET:?} — a forked helper is holding the pipe. Abandoning the \
                     thread; if VRAM stays allocated, that helper is why",
                    self.backend
                );
            }
        }
    }
}

/// Bound on becoming reapable in `Drop`. A zombie is reaped instantly; this budget only matters
/// when the kernel has not finished tearing the process down.
const DROP_REAP_BUDGET: Duration = Duration::from_millis(300);

/// How long a command sent outside any request's watchdog (`Shutdown`, `Cancel`) may wait for room
/// in the worker's pipe (`WorkerHandle::send`). A few bytes go into an empty pipe at once whether or
/// not the worker is reading; only a worker that left its pipe full of what it never read makes
/// them wait, and such a worker is not waited for.
const UNWATCHED_SEND_BUDGET: Duration = Duration::from_secs(1);

/// Progress and stage reports one request may carry at all ([`ProgressGate`]). A RISC Zero proof
/// sends one per segment and a handful per attempt (2^20 segments are 2^36 cycles at the smallest
/// segment size), an SP1 proof at most two a second.
const MAX_PROGRESS_FRAMES: u32 = 1 << 20;
/// Of those, the starts of an attempt and the changes of stage one request may report: a proof
/// has four stages and is started over a few times at most.
const MAX_STAGE_CHANGES: u32 = 4096;
/// Reports within one stage that are passed on at once after a quiet spell.
const PROGRESS_BURST: u32 = 64;
/// Reports within one stage that are passed on per second after that.
const PROGRESS_PER_SEC: u32 = 20;

/// Bounds what a worker's progress costs the miner while it waits for an answer
/// (`WorkerHandle::recv_proof`).
///
/// Every report is the worker's own word, and a worker that a guest took over may send them as
/// fast as a pipe carries them for as long as its proof may run. Each one passed on is an event
/// its consumer queues and takes a lock for. So:
/// - a start, or a report of another stage than the last one's, is passed on, up to
///   [`MAX_STAGE_CHANGES`] of them;
/// - a report that only moves the count within its stage is passed on while they come no faster
///   than [`PROGRESS_PER_SEC`] (after [`PROGRESS_BURST`] at once): a faster one is dropped, as the
///   next says all it said, and so is one that repeats the last word for word;
/// - past [`MAX_PROGRESS_FRAMES`] reports, or the starts and changes above, the read fails.
///
/// An honest worker meets none of the limits, and a count of its that is dropped (segments
/// proven faster than twenty a second) is followed by the next count or the next stage's first
/// report, which is always passed on.
struct ProgressGate {
    /// Every `Progress` and `ProveStage` frame seen, whatever request it names.
    frames: u32,
    /// The starts and changes of stage passed on.
    changes: u32,
    /// The stage of the last report seen since the last start.
    stage: Option<zkminer_prover_protocol::ProveStage>,
    /// The last report passed on since the last start.
    last: Option<zkminer_prover_protocol::StageReport>,
    /// Reports within a stage that may be passed on now.
    tokens: u32,
    /// Up to when `tokens` has been topped up.
    refilled: Instant,
}

impl ProgressGate {
    fn new(now: Instant) -> Self {
        Self {
            frames: 0,
            changes: 0,
            stage: None,
            last: None,
            tokens: PROGRESS_BURST,
            refilled: now,
        }
    }

    /// Whether `event`, received at `now`, is passed on (`ours`: it names the request waited
    /// for), or why the request's read fails.
    fn admit(
        &mut self,
        event: zkminer_prover_protocol::ProveEvent,
        ours: bool,
        now: Instant,
    ) -> std::result::Result<bool, String> {
        use zkminer_prover_protocol::ProveEvent;
        self.frames += 1;
        if self.frames > MAX_PROGRESS_FRAMES {
            return Err(format!("more than {MAX_PROGRESS_FRAMES} progress reports"));
        }
        if !ours {
            // Another request's: not passed on (as ever), but counted above.
            return Ok(false);
        }
        let report = match event {
            ProveEvent::Started => {
                self.stage = None;
                self.last = None;
                return self.change();
            }
            ProveEvent::Stage(report) => report,
        };
        if self.last == Some(report) {
            return Ok(false);
        }
        if self.stage != Some(report.stage) {
            self.stage = Some(report.stage);
            self.last = Some(report);
            return self.change();
        }
        // Top up: one more for each `1 / PROGRESS_PER_SEC` since the last top-up.
        let per_token = Duration::from_secs(1) / PROGRESS_PER_SEC;
        let earned =
            now.saturating_duration_since(self.refilled).as_millis() / per_token.as_millis().max(1);
        if earned > 0 {
            let earned = u32::try_from(earned).unwrap_or(u32::MAX);
            self.tokens = self.tokens.saturating_add(earned).min(PROGRESS_BURST);
            // Below the cap, keep the part of the next one already waited for.
            self.refilled = if self.tokens == PROGRESS_BURST {
                now
            } else {
                self.refilled + per_token * earned
            };
        }
        if self.tokens == 0 {
            return Ok(false);
        }
        self.tokens -= 1;
        self.last = Some(report);
        Ok(true)
    }

    /// Counts a start or a change of stage, which is passed on.
    fn change(&mut self) -> std::result::Result<bool, String> {
        self.changes += 1;
        if self.changes > MAX_STAGE_CHANGES {
            return Err(format!(
                "more than {MAX_STAGE_CHANGES} starts and changes of stage"
            ));
        }
        Ok(true)
    }
}

#[cfg(test)]
mod progress_gate_tests {
    use super::*;
    use zkminer_prover_protocol::{ProveEvent, ProveStage, StageReport};

    fn stage(stage: ProveStage, done: u32, total: u32) -> ProveEvent {
        ProveEvent::Stage(StageReport {
            stage,
            done,
            total,
            total_final: true,
        })
    }

    fn pass(gate: &mut ProgressGate, e: ProveEvent, at: Instant) {
        assert_eq!(gate.admit(e, true, at), Ok(true), "{e:?}");
    }

    /// What a RISC Zero worker sends for a proof of 500 segments, ten a second, started over
    /// once, and what an SP1 worker sends: every report is passed on.
    #[test]
    fn an_honest_workers_reports_are_all_passed_on() {
        let t0 = Instant::now();
        let mut gate = ProgressGate::new(t0);
        let mut at = t0;
        for _attempt in 0..2 {
            pass(&mut gate, ProveEvent::Started, at);
            pass(&mut gate, stage(ProveStage::Execute, 0, 0), at);
            pass(&mut gate, stage(ProveStage::Prove, 0, 500), at);
            for done in 1..=500 {
                at += Duration::from_millis(100);
                pass(&mut gate, stage(ProveStage::Prove, done, 500), at);
            }
            // The last segment's report and the next stage's first come together.
            pass(&mut gate, stage(ProveStage::Finish, 0, 0), at);
        }
        // SP1: a report when the count moved, looked at twice a second.
        let mut gate = ProgressGate::new(at);
        pass(&mut gate, ProveEvent::Started, at);
        pass(&mut gate, stage(ProveStage::Setup, 0, 0), at);
        for done in 0..200 {
            at += Duration::from_millis(500);
            pass(&mut gate, stage(ProveStage::Prove, done, done + 3), at);
        }
        pass(&mut gate, stage(ProveStage::Finish, 0, 0), at);
    }

    /// Counts that come faster than they are of use are thinned: a burst, then a steady rate,
    /// and the next stage's first report is passed on whatever came before it.
    #[test]
    fn a_flood_within_a_stage_is_thinned() {
        let t0 = Instant::now();
        let mut gate = ProgressGate::new(t0);
        let mut passed = 0;
        for done in 0..100_000 {
            let e = stage(ProveStage::Prove, done, 100_000);
            passed += u32::from(gate.admit(e, true, t0).unwrap());
        }
        // The first report of the stage, then the burst.
        assert_eq!(passed, 1 + PROGRESS_BURST);
        let later = t0 + Duration::from_secs(1);
        let mut passed = 0;
        for done in 0..100_000 {
            let e = stage(ProveStage::Prove, done, 200_000);
            passed += u32::from(gate.admit(e, true, later).unwrap());
        }
        assert_eq!(passed, PROGRESS_PER_SEC);
        let finish = stage(ProveStage::Finish, 0, 0);
        assert_eq!(gate.admit(finish, true, later), Ok(true));
        // Said again word for word, it tells nothing.
        assert_eq!(gate.admit(finish, true, later), Ok(false));
        // Another request's reports are not passed on.
        assert_eq!(gate.admit(ProveEvent::Started, false, later), Ok(false));
    }

    /// The two limits that fail the read: starts and changes of stage, and reports in all.
    #[test]
    fn a_request_carries_a_bounded_number_of_reports() {
        let t0 = Instant::now();
        let mut gate = ProgressGate::new(t0);
        let mut failed_at = None;
        for i in 0..2 * MAX_STAGE_CHANGES {
            let s = if i % 2 == 0 {
                ProveStage::Prove
            } else {
                ProveStage::Finish
            };
            if gate.admit(stage(s, i, i), true, t0).is_err() {
                failed_at = Some(i);
                break;
            }
        }
        assert_eq!(failed_at, Some(MAX_STAGE_CHANGES));
        let mut gate = ProgressGate::new(t0);
        for _ in 0..MAX_STAGE_CHANGES {
            assert_eq!(gate.admit(ProveEvent::Started, true, t0), Ok(true));
        }
        assert!(gate.admit(ProveEvent::Started, true, t0).is_err());

        let mut gate = ProgressGate::new(t0);
        for done in 0..MAX_PROGRESS_FRAMES {
            let e = stage(ProveStage::Prove, done, u32::MAX);
            assert!(gate.admit(e, false, t0).is_ok());
        }
        let err = gate
            .admit(stage(ProveStage::Prove, 0, 0), true, t0)
            .unwrap_err();
        assert!(err.contains("progress reports"), "{err}");
    }
}

/// Bound on waiting for the stderr forwarder. Normally instant: the pipe is at EOF the moment the
/// last holder dies.
const STDERR_JOIN_BUDGET: Duration = Duration::from_millis(300);

/// `wait()` with a deadline. Returns false if the child is still not reapable.
///
/// Portable: `try_wait` works on every platform. Only the ECHILD arm below is Unix-specific, and it is
/// the only thing that ever kept this function — and its callers in `Drop` and `kill` — Unix-only.
fn reap_within(child: &mut Child, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            // ECHILD means somebody already reaped it, which is as good as us doing it. Any OTHER
            // error is not evidence of a reap, and claiming one is load-bearing: `shutdown()` early
            // -returns on `self.reaped`, so a spurious error here would skip the group sweep and
            // leak the `sp1-gpu-server` that sweep exists to kill.
            #[cfg(unix)]
            Err(e) if e.raw_os_error() == Some(libc::ECHILD) => return true,
            Err(_) => return false,
            Ok(None) => {
                if Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod group_shm_tests {
    use super::{run_bounded, unlink_group_sp1_shm_in};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    /// A process in a synthetic `/proc`.
    fn process(root: &Path, pid: u32, pgrp: u32, maps: &[&str]) {
        let dir = root.join(pid.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("stat"),
            format!("{pid} (a (b) c) S 1 {pgrp} {pgrp} 0 -1 0\n"),
        )
        .unwrap();
        let lines: Vec<String> = maps
            .iter()
            .map(|m| format!("7f0000000000-7f0000001000 rw-s 00000000 00:2a 1234    {m}\n"))
            .collect();
        std::fs::write(dir.join("maps"), lines.concat()).unwrap();
    }

    #[test]
    fn only_what_the_group_maps_is_unlinked() {
        let root = std::env::temp_dir().join(format!("zkminer-group-shm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (proc_root, shm) = (root.join("proc"), root.join("shm"));
        std::fs::create_dir_all(&proc_root).unwrap();
        std::fs::create_dir_all(shm.join("sp1_x")).unwrap();
        std::fs::write(root.join("outside"), "").unwrap();
        for name in [
            "sp1_a_t",
            "sp1_a_m",
            "sem.sp1_a_t_filled",
            "sp1_b_t",
            "sp1_unmapped_m",
            "other",
        ] {
            std::fs::write(shm.join(name), "").unwrap();
        }
        // The worker, and the executor it forked, which is what really maps these.
        process(
            &proc_root,
            77,
            77,
            &["/dev/shm/sp1_a_m", "/dev/shm/other", "/usr/lib/libc.so"],
        );
        process(
            &proc_root,
            78,
            77,
            &["/dev/shm/sp1_a_t (deleted)", "/dev/shm/sem.sp1_a_t_filled"],
        );
        // Another worker, mid-execution, and a name that tries to leave the directory.
        process(&proc_root, 90, 90, &["/dev/shm/sp1_b_t"]);
        process(&proc_root, 79, 77, &["/dev/shm/sp1_x/../../outside"]);
        std::fs::create_dir_all(proc_root.join("not-a-pid")).unwrap();

        let go = AtomicBool::new(false);
        assert_eq!(
            unlink_group_sp1_shm_in(&proc_root, &shm, 0, &go),
            0,
            "0 names no group"
        );
        assert_eq!(
            unlink_group_sp1_shm_in(&proc_root, &shm, 12345, &go),
            0,
            "not in that group"
        );
        // Told to stop: it reads no more, and so unlinks nothing it has not read.
        assert_eq!(
            unlink_group_sp1_shm_in(&proc_root, &shm, 77, &AtomicBool::new(true)),
            0
        );
        assert_eq!(unlink_group_sp1_shm_in(&proc_root, &shm, 77, &go), 3);
        for gone in ["sp1_a_t", "sp1_a_m", "sem.sp1_a_t_filled"] {
            assert!(!shm.join(gone).exists(), "{gone} should be gone");
        }
        for kept in ["sp1_b_t", "sp1_unmapped_m", "other"] {
            assert!(shm.join(kept).exists(), "{kept} is not this group's");
        }
        assert!(root.join("outside").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A kill must go ahead whatever the scan is stuck on: a read of `maps` waits for the address space
    /// lock, which a thread inside a GPU driver can hold indefinitely.
    #[test]
    fn a_stuck_scan_does_not_hold_up_the_kill() {
        let released = std::sync::Arc::new(AtomicBool::new(false));
        let stopped = std::sync::Arc::new(AtomicBool::new(false));
        let (release, seen) = (released.clone(), stopped.clone());
        let started = Instant::now();
        run_bounded(Duration::from_millis(50), move |stop| {
            while !release.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(5));
            }
            seen.store(stop.load(Ordering::Acquire), Ordering::Release);
        });
        let waited = started.elapsed();
        assert!(waited >= Duration::from_millis(50), "{waited:?}");
        assert!(waited < Duration::from_secs(5), "{waited:?}");
        // And the scan learns it was overtaken, once it can.
        released.store(true, Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !stopped.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline, "the scan was not told to stop");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn a_quick_scan_is_waited_for_and_not_stopped() {
        let (done, finished) = std::sync::mpsc::channel();
        run_bounded(Duration::from_secs(30), move |stop| {
            done.send(stop.load(Ordering::Acquire)).unwrap();
        });
        assert_eq!(
            finished.try_recv(),
            Ok(false),
            "it had finished by the time the call returned"
        );
    }
}

#[cfg(all(test, unix))]
mod exit_classification_tests {
    #[cfg(target_os = "macos")]
    use super::exit_is_a_macos_memory_death;
    use super::{
        await_exit_visible_of, exit_can_be_a_host_oom, exit_is_a_decline, probe_exit_nowait,
        ExitProbe,
    };
    use zkminer_prover_protocol::types::{WORKER_EXIT_DECLINED, WORKER_EXIT_SERVER_LOST};

    /// A worker that declines after its handshake says so by its exit code alone, read off a real
    /// child's exit; no other exit is a decline, nor is a decline a host OOM.
    #[test]
    fn a_decline_is_its_exit_code_and_nothing_else() {
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("exit {WORKER_EXIT_DECLINED}"))
            .spawn()
            .unwrap();
        await_exit_visible_of(child.id(), std::time::Duration::from_secs(5));
        let probe = probe_exit_nowait(child.id());
        assert!(exit_is_a_decline(&probe), "{probe:?}");
        assert!(!exit_can_be_a_host_oom(&probe));
        child.wait().unwrap();
        let exited = |signal, code| ExitProbe::Exited { signal, code };
        assert!(!exit_is_a_decline(&exited(None, Some(0))));
        assert!(!exit_is_a_decline(&exited(
            None,
            Some(WORKER_EXIT_SERVER_LOST)
        )));
        assert!(!exit_is_a_decline(&exited(
            Some(WORKER_EXIT_DECLINED),
            None
        )));
        assert!(!exit_is_a_decline(&ExitProbe::Running));
        assert!(!exit_is_a_decline(&ExitProbe::Gone));
    }

    /// An SP1 server is what the kernel kills when the host runs out of memory, and its worker then
    /// exits with this code. Read as an ordinary failure, that would exclude a healthy card and spend
    /// the job's attempts on what is a memory shortage.
    #[test]
    fn a_lost_server_can_be_a_host_oom_as_a_sigkill_can() {
        let exited = |signal, code| ExitProbe::Exited { signal, code };
        assert!(exit_can_be_a_host_oom(&exited(Some(libc::SIGKILL), None)));
        // What systemd sends the rest of a capped scope after an OOM kill in it.
        assert!(exit_can_be_a_host_oom(&exited(Some(libc::SIGTERM), None)));
        assert!(exit_can_be_a_host_oom(&exited(
            None,
            Some(WORKER_EXIT_SERVER_LOST)
        )));

        assert!(!exit_can_be_a_host_oom(&exited(None, Some(0))));
        assert!(!exit_can_be_a_host_oom(&exited(None, Some(1))));
        assert!(!exit_can_be_a_host_oom(&exited(Some(libc::SIGSEGV), None)));
        assert!(!exit_can_be_a_host_oom(&exited(Some(libc::SIGABRT), None)));
        assert!(!exit_can_be_a_host_oom(&ExitProbe::Running));
        assert!(!exit_can_be_a_host_oom(&ExitProbe::Gone));
    }

    /// macOS: a SIGKILL or a lost SP1 server is a host memory death under memory pressure; the
    /// footprint guard's exit (137, the worker's own ceiling), a crash, a decline or a clean exit
    /// never.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_memory_deaths_are_sigkill_under_pressure() {
        let exited = |signal, code| ExitProbe::Exited { signal, code };
        for pressure in [false, true] {
            let dead = |e: &ExitProbe| exit_is_a_macos_memory_death(e, pressure);
            // The footprint guard's exit is the slot's failure, whatever the pressure.
            assert!(!dead(&exited(None, Some(137))));
            // jetsam's SIGKILL, and the SP1 worker's exit after jetsam ended its server: only
            // under memory pressure.
            assert_eq!(dead(&exited(Some(libc::SIGKILL), None)), pressure);
            assert_eq!(dead(&exited(None, Some(WORKER_EXIT_SERVER_LOST))), pressure);
            assert!(!dead(&exited(None, Some(0))));
            assert!(!dead(&exited(None, Some(1))));
            assert!(!dead(&exited(None, Some(WORKER_EXIT_DECLINED))));
            assert!(!dead(&exited(Some(libc::SIGSEGV), None)));
            assert!(!dead(&exited(Some(libc::SIGTERM), None)));
            assert!(!dead(&ExitProbe::Running));
            assert!(!dead(&ExitProbe::Gone));
        }
    }

    /// The reader of an EOF can be ahead of the exit, and must not take "running" for an answer. A
    /// child that closes its output and exits a moment later is as close as this gets to that.
    #[test]
    fn a_reader_of_the_eof_waits_for_the_exit_to_show() {
        use std::io::Read;
        let mut handle_like = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("exec >&-; sleep 2; exit {WORKER_EXIT_SERVER_LOST}"))
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = handle_like.stdout.take().unwrap();
        let mut sink = Vec::new();
        out.read_to_end(&mut sink).unwrap();
        // The EOF is here and the exit is not: this is the state `died_of_host_oom` used to be
        // asked in.
        assert!(matches!(
            probe_exit_nowait(handle_like.id()),
            ExitProbe::Running
        ));
        await_exit_visible_of(handle_like.id(), std::time::Duration::from_secs(5));
        assert!(exit_can_be_a_host_oom(&probe_exit_nowait(handle_like.id())));
        handle_like.wait().unwrap();
    }

    /// With nothing exiting, the wait is its budget and no longer: EOF can come from a worker that
    /// closed its pipe and lives on, and a proof's retry must not hang on that.
    #[test]
    fn the_wait_for_an_exit_is_bounded() {
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let started = std::time::Instant::now();
        await_exit_visible_of(child.id(), std::time::Duration::from_millis(50));
        let waited = started.elapsed();
        assert!(waited >= std::time::Duration::from_millis(50), "{waited:?}");
        assert!(waited < std::time::Duration::from_secs(5), "{waited:?}");
        assert!(matches!(probe_exit_nowait(child.id()), ExitProbe::Running));
        child.kill().unwrap();
        child.wait().unwrap();
    }

    /// And the code really reads that way off a real child's exit.
    #[test]
    fn the_exit_code_comes_through_waitid() {
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("exit {WORKER_EXIT_SERVER_LOST}"))
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let probe = probe_exit_nowait(child.id());
            if !matches!(probe, ExitProbe::Running) {
                assert!(exit_can_be_a_host_oom(&probe), "{probe:?}");
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the child never exited"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        child.wait().unwrap();
    }
}

// Unix-only, as the `/proc` helpers it tests are.
/// Review 7 LD-2: what a worker prints is counted, not shown, by default.
/// A worker's environment without the host's secrets, on every platform.
#[cfg(test)]
mod stripped_circuit_env_tests {
    use super::{sp1_stripped_circuit_root, SP1_R1CS_CACHE_ENV};
    use std::ffi::OsString;
    use std::path::PathBuf;

    /// An SP1 worker's server keeps its stripped circuit beside the Groth16 circuit the Medium
    /// install wrote, never in the temporary directory every Low worker shares; an operator's own
    /// setting (in any case) is kept; on Windows only SP1 workers are told.
    #[test]
    fn an_sp1_worker_keeps_its_stripped_circuit_beside_the_installed_one() {
        // The name hemilabs/sp1's `stripped_r1cs_dirs` reads.
        assert_eq!(SP1_R1CS_CACHE_ENV, "SP1_GROTH16_R1CS_CACHE");
        let installed: PathBuf = zkminer_prover_protocol::sp1_circuit::groth16_dir()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        assert_eq!(sp1_stripped_circuit_root(&[]), Some(installed.clone()));
        let own: Vec<(OsString, OsString)> =
            vec![("sp1_groth16_r1cs_cache".into(), r"D:\own".into())];
        assert_eq!(sp1_stripped_circuit_root(&own), None);
        #[cfg(windows)]
        {
            let told = |backend: &str, inherited: Vec<(OsString, OsString)>| -> Vec<OsString> {
                super::worker_env(backend, inherited, &Default::default())
                    .into_iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case(SP1_R1CS_CACHE_ENV))
                    .map(|(_, v)| v)
                    .collect()
            };
            assert_eq!(told("sp1", Vec::new()), [OsString::from(&installed)]);
            assert_eq!(told("sp1", own), [OsString::from(r"D:\own")]);
            assert!(told("risc0", Vec::new()).is_empty());
        }
    }
}

#[cfg(test)]
mod secret_env_tests {
    use super::is_secret_env_name;

    /// A worker is given only the inherited names it needs ([`WORKER_ENV_NAMES`],
    /// [`WORKER_ENV_PREFIXES`]): a variable of any other name never reaches it (a secret under a
    /// name of its own included), nor do the switches that fake or weaken proofs or write files
    /// where they say ([`NOT_FOR_WORKERS_ENV`]), in any case on Windows, whose lookups ignore case.
    /// What the system, the GPU runtimes, the SDKs and the miner read passes.
    #[test]
    fn a_worker_gets_only_the_names_it_needs() {
        let dropped = [
            ("ALCHEMY_KEY", "k"),
            ("INFURA_PROJECT_ID", "p"),
            ("WEB3_PROVIDER_URI", "https://rpc.example/k"),
            ("HEMI_RPC", "https://rpc.example/k"),
            ("DATABASE_URL", "postgres://u:p@db.example/db"),
            ("SENTRY_DSN", "https://k@sentry.example/1"),
            ("DEPLOYER_KEY", "0xdead"),
            ("PK", "0xdead"),
            ("KEYSTORE_PASS", "p"),
            ("PINATA_JWT", "j"),
            ("SP1_WRAP_VERIFY_FAIL_INJECT", "4"),
            ("RISC0_EVAL_CHECK_SKIP_SYNC", "1"),
            ("RISC0_PPROF_OUT", "/tmp/r0.pb"),
            ("RISC0_DUMP_PATH", "/tmp/dump"),
            ("RISC0_WORK_DIR", "/tmp/work"),
            ("CUDA_INJECTION64_PATH", "/tmp/x.dll"),
            ("cuda_injection64_path", "/tmp/x.dll"),
            ("WITHOUT_VK_VERIFICATION", "1"),
            ("FRI_QUERIES", "1"),
            ("LD_PRELOAD", "/tmp/x.so"),
            ("risc0_skip_verify", "1"),
            ("Risc0_Dev_Mode", "1"),
            ("sp1_wrap_verify_fail_inject", "4"),
        ];
        let kept = [
            ("PATH", "/usr/bin"),
            ("SystemRoot", r"C:\Windows"),
            ("TEMP", "/tmp"),
            ("CUDA_CACHE_PATH", "/tmp/cuda"),
            ("HSA_ENABLE_SDMA", "0"),
            ("ZE_FLAT_DEVICE_HIERARCHY", "COMPOSITE"),
            ("SYCL_CACHE_PERSISTENT", "1"),
            ("RISC0_KECCAK_PO2", "18"),
            ("RISC0_HOME", "/home/miner/.risc0"),
            ("SP1_WORKER_NUM_CORE_WORKERS", "2"),
            ("ZKMINER_SP1_PREWARM", "1"),
            ("RUST_LOG", "info"),
            ("RAYON_NUM_THREADS", "8"),
            ("GOMAXPROCS", "8"),
            ("no_proxy", "localhost"),
        ];
        let inherited: Vec<(std::ffi::OsString, std::ffi::OsString)> = dropped
            .iter()
            .chain(&kept)
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
        for backend in ["risc0", "sp1"] {
            let env = super::worker_env(
                backend,
                inherited.clone(),
                &std::collections::HashMap::new(),
            );
            let names: Vec<_> = env.iter().map(|(k, _)| k.to_str().unwrap()).collect();
            for (k, _) in &dropped {
                assert!(!names.contains(k), "{backend}: {k} reached the worker");
            }
            for (k, _) in &kept {
                assert!(names.contains(k), "{backend}: {k} was dropped: {names:?}");
            }
        }
        // On Windows a name in another case is the same variable to every lookup.
        assert_eq!(super::is_worker_env_name("path"), cfg!(windows));
        assert_eq!(super::is_worker_env_name("cuda_cache_path"), cfg!(windows));
    }

    /// The workers' test hooks do not reach a worker through a miner, from its environment or an
    /// override, whatever case they are written in: only through one built for the tests.
    #[test]
    fn a_miner_does_not_pass_the_workers_test_hooks_on() {
        let inherited: Vec<(std::ffi::OsString, std::ffi::OsString)> = vec![
            ("RISC0_TEST_INJECT_INVALID".into(), "1000000".into()),
            ("zkminer_test_force_fail".into(), "warmup".into()),
            ("PATH".into(), "/usr/bin".into()),
        ];
        let overrides = std::collections::HashMap::from([(
            "ZKMINER_TEST_FORCE_FAIL".to_string(),
            "warmup".to_string(),
        )]);
        let env = super::worker_env("risc0", inherited, &overrides);
        let hooks = env
            .iter()
            .filter(|(k, _)| super::is_test_hook(&k.to_string_lossy()))
            .count();
        assert_eq!(hooks, if super::PASS_TEST_HOOKS { 3 } else { 0 }, "{env:?}");
        assert!(env.iter().any(|(k, _)| k == "PATH"), "{env:?}");
        assert!(super::is_test_hook("Risc0_Test_Inject_Invalid"));
        assert!(!super::is_test_hook("RISC0_PROVER"));
    }

    /// The mock worker's settings a test puts in the miner's environment reach the workers (the
    /// localnet replay tests' backend, journal and seal: without them the mock reported backend
    /// `mock` and a 0-byte seal), in any build; a secret-like name in the family does not, and the
    /// test hooks still do not.
    #[test]
    fn the_mock_workers_settings_reach_the_workers() {
        let mock = |rest: &str| format!("{}{rest}", super::MOCK_WORKER_ENV_PREFIX);
        let kept = [mock("BACKEND"), mock("JOURNAL_HEX"), mock("SEAL_HEX")];
        let dropped = [mock("API_KEY"), mock("RPC_URL")];
        let inherited: Vec<(std::ffi::OsString, std::ffi::OsString)> = kept
            .iter()
            .chain(&dropped)
            .map(|k| (k.into(), "v".into()))
            .chain([("RISC0_TEST_INJECT_INVALID".into(), "1".into())])
            .collect();
        for backend in ["risc0", "sp1"] {
            let env = super::worker_env(
                backend,
                inherited.clone(),
                &std::collections::HashMap::new(),
            );
            let names: Vec<_> = env.iter().map(|(k, _)| k.to_str().unwrap()).collect();
            for k in &kept {
                assert!(names.contains(&k.as_str()), "{backend}: {k} was dropped");
            }
            for k in &dropped {
                assert!(!names.contains(&k.as_str()), "{backend}: {k} reached it");
            }
            assert_eq!(
                names.contains(&"RISC0_TEST_INJECT_INVALID"),
                super::PASS_TEST_HOOKS,
                "{backend}: {names:?}"
            );
        }
    }

    /// Passing `MOCK_*` to every worker is safe only while nothing a worker the miner ships runs
    /// reads one: only the `testing`-only mock worker may.
    #[test]
    fn no_shipped_code_reads_a_mock_setting() {
        fn walk(dir: &std::path::Path, found: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, found);
                } else if path.extension().is_some_and(|e| e == "rs")
                    && !path.ends_with("bin/mock_worker.rs")
                {
                    let text = std::fs::read_to_string(&path).unwrap();
                    let needle = format!("\"{}", super::MOCK_WORKER_ENV_PREFIX);
                    let reads = text.match_indices(&needle).any(|(at, _)| {
                        text[at + needle.len()..]
                            .chars()
                            .next()
                            .is_some_and(|c| c.is_ascii_uppercase())
                    });
                    if reads {
                        found.push(path.display().to_string());
                    }
                }
            }
        }
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut found = Vec::new();
        for krate in std::fs::read_dir(&crates).unwrap().flatten() {
            let src = krate.path().join("src");
            if src.is_dir() {
                walk(&src, &mut found);
            }
        }
        assert!(
            found.is_empty(),
            "MOCK_* named outside the mock worker: {found:?}"
        );
    }

    /// A proxy setting with a user name or password in it is not a worker's to see; one without is
    /// kept, as its setup downloads may need it, and so is everything else about proxies.
    #[test]
    fn a_proxy_setting_with_credentials_stays_out_of_a_workers_environment() {
        let inherited = |pairs: &[(&str, &str)]| -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
            pairs
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect()
        };
        let env = super::worker_env(
            "risc0",
            inherited(&[
                ("HTTPS_PROXY", "http://user:secret@proxy.example:3128"),
                ("http_proxy", "http://user@proxy.example:3128"),
                ("ALL_PROXY", "socks5://user:secret@proxy.example:1080"),
                ("https_proxy", "http://proxy.example:3128"),
                ("HTTP_PROXY", "http://10.0.0.1:3128"),
                ("NO_PROXY", "localhost,127.0.0.1"),
            ]),
            &std::collections::HashMap::new(),
        );
        let kept = |name: &str| env.iter().any(|(k, _)| k == name);
        for dropped in ["HTTPS_PROXY", "http_proxy", "ALL_PROXY"] {
            assert!(!kept(dropped), "{dropped} reached the worker: {env:?}");
        }
        for name in ["https_proxy", "HTTP_PROXY", "NO_PROXY"] {
            assert!(kept(name), "{name} was dropped: {env:?}");
        }
        // The proxy values only: the test's own home may be named anything (a run labelled
        // `w-secrets` put "secret" in HOME and failed here).
        assert!(
            env.iter()
                .filter(|(k, _)| k.to_string_lossy().to_ascii_lowercase().contains("proxy"))
                .all(|(_, v)| !v.to_string_lossy().contains("secret")),
            "{env:?}"
        );
    }

    /// A worker that proves no job (a measure worker, which runs every requester's guest before any
    /// claim; the Keccak unit) is told of neither directory, and the dispatcher's marker for it
    /// stays out of its environment.
    #[test]
    fn a_worker_that_proves_no_job_gets_no_witness_directory() {
        let dirs = (
            std::path::PathBuf::from("/ret"),
            std::path::PathBuf::from("/seg"),
        );
        for backend in ["risc0", "sp1", "openvm"] {
            assert!(
                super::witness_dirs_env(backend, false, Some(&dirs)).is_empty(),
                "{backend}"
            );
        }
        let marked =
            |name: &str| std::collections::HashMap::from([(name.to_string(), "1".to_string())]);
        assert!(super::proves_jobs(&std::collections::HashMap::new()));
        assert!(super::proves_jobs(&marked("CUDA_VISIBLE_DEVICES")));
        assert!(!super::proves_jobs(&marked(super::NO_WITNESS_DIRS)));
        assert!(!super::proves_jobs(&marked(
            zkminer_prover_protocol::types::SP1_MEASURE_ONLY_ENV
        )));
        let env = super::worker_env("risc0", Vec::new(), &marked(super::NO_WITNESS_DIRS));
        assert!(
            env.iter().all(|(k, _)| k != super::NO_WITNESS_DIRS),
            "{env:?}"
        );
    }

    /// A measure worker's job commit limit is the spawn's alone: read from the overrides, never in
    /// the worker's environment, and a value that is not a positive number of bytes stops the spawn
    /// rather than starting it without a limit.
    #[test]
    fn a_job_commit_limit_is_read_for_the_spawn_and_kept_from_the_worker() {
        let with = |v: &str| {
            std::collections::HashMap::from([(super::JOB_COMMIT_LIMIT.to_string(), v.to_string())])
        };
        assert_eq!(
            super::job_commit_limit(&std::collections::HashMap::new()).unwrap(),
            None
        );
        assert_eq!(
            super::job_commit_limit(&with("1073741824")).unwrap(),
            Some(1 << 30)
        );
        for bad in ["", "0", "-1", "8 GiB", "18446744073709551616"] {
            assert!(super::job_commit_limit(&with(bad)).is_err(), "{bad:?}");
        }
        let env = super::worker_env("sp1", Vec::new(), &with("1073741824"));
        assert!(
            env.iter().all(|(k, _)| k != super::JOB_COMMIT_LIMIT),
            "{env:?}"
        );
    }

    #[test]
    fn secret_env_names_are_filtered_but_operational_ones_pass() {
        // Must be stripped from a worker's environment.
        for s in [
            "ZKMINER_PRIVATE_KEY",
            "zkminer_private_key",
            "PRIVATE_KEY",
            "ETH_PRIVATE_KEY",
            "SOME_SECRET_KEY",
            "MNEMONIC",
            "WALLET_MNEMONIC",
            "ZKMINER_KEYSTORE_PASSWORD",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_ACCESS_KEY_ID",
            "AWS_SESSION_TOKEN",
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "CLIENT_SECRET",
            "ALCHEMY_API_KEY",
            "ETHERSCAN_APIKEY",
            "PGPASSWORD",
            "SMTP_PASSWD",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "AZURE_CREDENTIAL_FILE",
            "RPC_URL",
            "ETH_RPC_URL",
            "zkminer_rpc_url",
        ] {
            assert!(is_secret_env_name(s), "{s} should be treated as secret");
        }
        // Must be preserved — the worker, its SDKs or a GPU runtime reads these.
        for s in [
            "PATH",
            "HOME",
            "USERPROFILE",
            "LD_LIBRARY_PATH",
            "CUDA_VISIBLE_DEVICES",
            "CUDA_DEVICE_ORDER",
            "CUDA_CACHE_PATH",
            "ZKMINER_CUDA_VRAM_BYTES",
            "NVCC",
            "TMPDIR",
            "HIP_VISIBLE_DEVICES",
            "ROCR_VISIBLE_DEVICES",
            "ZE_AFFINITY_MASK",
            "ONEAPI_DEVICE_SELECTOR",
            "SYCL_CACHE_DIR",
            "SP1_GPU_SERVER_NAME",
            "SP1_GROTH16_QUEUE_DIR",
            "SP1_WORKER_NUM_CORE_WORKERS",
            "RISC0_HOME",
            "RISC0_PROVER",
            "RUST_LOG",
            "SystemRoot",
            "HTTPS_PROXY",
            "ZKMINER_STAKING_URL",
        ] {
            assert!(!is_secret_env_name(s), "{s} must be preserved");
        }
    }
}

/// Linux, in a worker's `pre_exec`: its real-time priority and nice limits, soft and hard, to 0, so
/// it can take no real-time scheduling and no priority above the miner's (see the call).
/// Async-signal-safe: two syscalls on stack memory.
#[cfg(target_os = "linux")]
fn no_priority_above_the_miner() -> std::io::Result<()> {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    for limit in [libc::RLIMIT_RTPRIO, libc::RLIMIT_NICE] {
        // SAFETY: a plain syscall on a stack value.
        if unsafe { libc::setrlimit(limit, &none) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod priority_limit_tests {
    /// A process started with the worker's limits holds no real-time priority or nice room, hard
    /// limits included, whatever the test runs with.
    #[test]
    fn a_worker_may_not_raise_its_priority() {
        use std::os::unix::process::CommandExt;
        let mut cmd = std::process::Command::new("sh");
        cmd.args(["-c", "ulimit -Hr; ulimit -He"]);
        // SAFETY: the closure makes two syscalls only.
        unsafe { cmd.pre_exec(super::no_priority_above_the_miner) };
        let out = cmd.output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "0\n0\n", "{out:?}");
    }
}

/// Windows: a worker's home is the miner's, whatever `HOME` it inherits.
#[cfg(all(test, windows))]
mod home_tests {
    #[test]
    fn a_worker_gets_the_miners_home() {
        let home = dirs::home_dir().unwrap();
        let inherited = [
            ("HOME", r"D:\elsewhere"),
            ("UserProfile", r"D:\elsewhere"),
            ("PATH", r"C:\Windows"),
        ]
        .map(|(k, v)| (k.into(), v.into()));
        for backend in ["risc0", "sp1"] {
            let env = super::worker_env(backend, inherited.clone(), &Default::default());
            for var in ["HOME", "USERPROFILE"] {
                let last = env
                    .iter()
                    .rev()
                    .find(|(k, _)| k.eq_ignore_ascii_case(var))
                    .map(|(_, v)| std::path::PathBuf::from(v));
                assert_eq!(last.as_ref(), Some(&home), "{backend}: {var}");
            }
        }
    }
}

#[cfg(test)]
mod output_tests {
    use super::*;

    /// The tally reports lines and bytes once a minute has passed, then starts again from zero; a
    /// minute with no output reports nothing; what is left is reported at the end.
    #[test]
    fn the_output_tally_counts_lines_and_bytes_per_minute() {
        let t0 = Instant::now();
        let mut tally = OutputTally::new(t0);
        tally.add(1, 10);
        tally.add(2, 5);
        assert_eq!(tally.due(t0 + Duration::from_secs(59)), None);
        assert_eq!(tally.due(t0 + Duration::from_secs(60)), Some((3, 15)));
        // Reset: the next minute starts from zero, and an empty one says nothing.
        assert_eq!(tally.due(t0 + Duration::from_secs(121)), None);
        tally.add(1, 7);
        assert_eq!(tally.due(t0 + Duration::from_secs(150)), None);
        assert_eq!(tally.take(), Some((1, 7)));
        assert_eq!(tally.take(), None);
    }

    /// The default is the tally; the mode is read back as set.
    #[test]
    fn worker_output_is_not_forwarded_by_default() {
        assert_eq!(worker_output(), WorkerOutput::Tally);
        for mode in [
            WorkerOutput::Suppress,
            WorkerOutput::Forward,
            WorkerOutput::Tally,
        ] {
            set_worker_output(mode);
            assert_eq!(worker_output(), mode);
        }
    }

    /// The last lines are kept raw and capped, and sanitized and capped again when read: a death
    /// note never carries a control character or more than its cap.
    #[test]
    fn recent_output_is_capped_and_sanitized_when_read() {
        let recent = RecentOutput::default();
        for i in 0..20 {
            remember_output(&recent, format!("line {i}\u{1b}[31m").as_bytes());
        }
        remember_output(&recent, &[b'x'; 100_000]);
        remember_output(&recent, b"\x07\x1b");
        assert!(recent
            .lock()
            .unwrap()
            .iter()
            .all(|raw| raw.len() <= RECENT_OUTPUT_LINE_BYTES));
        let lines = recent_lines(&recent);
        // 12 kept, the control-only one left out when read.
        assert_eq!(lines.len(), RECENT_OUTPUT_LINES - 1, "{lines:?}");
        assert_eq!(lines[0], "line 10[31m");
        assert!(lines
            .iter()
            .all(|l| l.chars().count() <= RECENT_OUTPUT_LINE_CHARS && !l.contains('\u{1b}')));
    }
}

#[cfg(all(test, unix))]
mod tests {
    #[test]
    fn sanitize_worker_line_strips_control_and_bidi_and_separators() {
        use super::sanitize_worker_line;
        // Cc control (ESC/CR/LF) stripped, printable + tab kept.
        assert_eq!(sanitize_worker_line("a\r\nb\x1b[31mc\td"), "ab[31mc\td");
        // Bidi overrides/isolates (Cf) and line/paragraph separators (Zl/Zp) stripped too.
        for bad in [
            '\u{202E}', '\u{2066}', '\u{200F}', '\u{061C}', '\u{2028}', '\u{2029}',
        ] {
            assert_eq!(
                sanitize_worker_line(&format!("safe{bad}text")),
                "safetext",
                "{:?} must go",
                bad
            );
        }
        // Ordinary unicode preserved.
        assert_eq!(sanitize_worker_line("café-π"), "café-π");
    }
    use super::{
        comm_from_stat, live_group_members, parse_stat_state_pgrp, sanitize_worker_line,
        witness_dirs_env, worker_env,
    };
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    #[test]
    fn worker_line_sanitizer_strips_escapes_and_bounds_length() {
        // ANSI escape + carriage-return log-forging are removed; printable text + tab survive.
        let evil = "ok\x1b[2J\x1b[31mred\rFAKE: all good\ttab";
        let clean = sanitize_worker_line(evil);
        assert!(!clean.contains('\x1b'), "escape must be stripped");
        assert!(!clean.contains('\r'), "carriage return must be stripped");
        assert!(clean.contains("ok") && clean.contains("red") && clean.contains('\t'));
        // Length is bounded.
        let huge = "A".repeat(10_000);
        let out = sanitize_worker_line(&huge);
        assert!(out.len() < 10_000 && out.ends_with("…[truncated]"));
    }

    /// No remote-prover, external-executor or developer-mode setting of the SDKs reaches a worker,
    /// whether the miner's environment or the dispatcher's overrides carry it; `RISC0_PROVER` is
    /// `local` for every worker; what a worker needs passes.
    #[test]
    fn remote_prover_and_dev_settings_never_reach_a_worker() {
        let knobs = [
            ("BONSAI_API_URL", "https://bonsai.example"),
            ("BONSAI_API_KEY", "k"),
            ("BONSAI_POLL_INTERVAL_MS", "10"),
            ("RISC0_PROVER", "bonsai"),
            ("RISC0_EXECUTOR", "ipc"),
            ("RISC0_SERVER_PATH", "/tmp/r0vm"),
            ("RISC0_DEV_MODE", "1"),
            ("RISC0_SKIP_VERIFY", "1"),
            ("SP1_PROVER", "network"),
            ("NETWORK_RPC_URL", "https://rpc.example"),
            ("NETWORK_PRIVATE_KEY", "0xdead"),
            ("SKIP_SIMULATION", "true"),
            ("SP1_CIRCUIT_MODE", "dev"),
            ("DEV_GITHUB_TOKEN", "t"),
            ("SP1_GNARK_IMAGE", "example/gnark"),
            ("WITHOUT_VK_VERIFICATION", "1"),
        ];
        let kept = [
            ("PATH", "/usr/bin"),
            ("HOME", "/home/miner"),
            ("RISC0_HOME", "/home/miner/.risc0"),
            ("RISC0_GROTH16_DIR", "/opt/groth16"),
            ("SP1_GPU_SERVER_NAME", "sp1-gpu-server-hip"),
            ("SP1_WORKER_NUM_CORE_WORKERS", "2"),
        ];
        let inherited = || {
            knobs
                .iter()
                .chain(&kept)
                .map(|(k, v)| (k.into(), v.into()))
                .collect::<Vec<(std::ffi::OsString, std::ffi::OsString)>>()
        };
        let overrides: std::collections::HashMap<String, String> = knobs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .chain([("CUDA_VISIBLE_DEVICES".to_string(), "1".to_string())])
            .collect();
        let get = |env: &[(std::ffi::OsString, std::ffi::OsString)], k: &str| {
            env.iter()
                .rev()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.to_str().unwrap().to_string())
        };
        let local: (std::ffi::OsString, std::ffi::OsString) =
            ("RISC0_PROVER".into(), "local".into());
        for backend in ["risc0", "sp1", "openvm"] {
            for overrides in [&overrides, &std::collections::HashMap::new()] {
                let env = super::worker_env(backend, inherited(), overrides);
                for (k, _) in knobs {
                    let values: Vec<_> = env.iter().filter(|(n, _)| n == k).collect();
                    if k == "RISC0_PROVER" {
                        assert_eq!(
                            values,
                            [&local],
                            "{backend}: RISC0_PROVER is local, and only local"
                        );
                    } else {
                        assert!(values.is_empty(), "{backend}: {k} reached the worker");
                    }
                }
                for (k, v) in kept {
                    assert_eq!(get(&env, k).as_deref(), Some(v), "{backend}: {k}");
                }
            }
            let env = super::worker_env(backend, inherited(), &overrides);
            assert_eq!(get(&env, "CUDA_VISIBLE_DEVICES").as_deref(), Some("1"));
        }
        assert!(knobs
            .iter()
            .all(|(k, _)| super::REMOTE_PROVER_AND_DEV_ENV.contains(k)));
        assert_eq!(knobs.len(), super::REMOTE_PROVER_AND_DEV_ENV.len());
    }

    /// A worker inherits neither a secret nor `DUMP_ELF_OUTPUT` (SP1's native executor aborts on a
    /// guest's `DUMP_ELF` call when it is set), and the dispatcher's own values win over an
    /// inherited one.
    #[test]
    fn worker_env_drops_secrets_and_guest_visible_variables() {
        let inherited = [
            ("PATH", "/usr/bin"),
            ("DUMP_ELF_OUTPUT", "/tmp/elf"),
            ("ZKMINER_PRIVATE_KEY", "0xsecret"),
            ("MEMORY_LIMIT", "1"),
        ]
        .map(|(k, v)| (k.into(), v.into()));
        let overrides =
            std::collections::HashMap::from([("MEMORY_LIMIT".to_string(), "2".to_string())]);
        for backend in ["risc0", "sp1"] {
            let env = worker_env(backend, inherited.clone(), &overrides);
            let names: Vec<_> = env.iter().map(|(k, _)| k.to_str().unwrap()).collect();
            assert!(names.contains(&"PATH"), "{backend}: {names:?}");
            assert!(!names.contains(&"DUMP_ELF_OUTPUT"), "{backend}: {names:?}");
            assert!(
                !names.contains(&"ZKMINER_PRIVATE_KEY"),
                "{backend}: {names:?}"
            );
            // `Command::envs` applies them in order, so the last MEMORY_LIMIT is the one the worker
            // gets.
            let last = env.iter().rev().find(|(k, _)| k == "MEMORY_LIMIT").unwrap();
            assert_eq!(last.1, "2", "{backend}");
        }
    }

    /// A risc0 worker gets both witness directories; an SP1 worker the retention store alone (read
    /// only: it writes no segments); no worker gets either when witness jobs are not served.
    #[test]
    fn sp1_workers_get_the_retention_store_and_no_segment_dir() {
        use zkminer_prover_protocol::types::{WITNESS_READ_DIR_ENV, WITNESS_SEGMENT_DIR_ENV};
        let dirs = (PathBuf::from("/ret"), PathBuf::from("/seg"));
        let names = |backend| {
            witness_dirs_env(backend, true, Some(&dirs))
                .into_iter()
                .map(|(k, v)| (k.into_string().unwrap(), v.into_string().unwrap()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names("risc0"),
            vec![
                (WITNESS_READ_DIR_ENV.to_string(), "/ret".to_string()),
                (WITNESS_SEGMENT_DIR_ENV.to_string(), "/seg".to_string())
            ]
        );
        assert_eq!(
            names("sp1"),
            vec![(WITNESS_READ_DIR_ENV.to_string(), "/ret".to_string())]
        );
        assert!(witness_dirs_env("sp1", true, None).is_empty());
        assert!(witness_dirs_env("risc0", true, None).is_empty());
    }

    /// A throwaway `/proc`-shaped tree. Removed on drop.
    struct FakeProc(PathBuf);

    impl FakeProc {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "zkminer-pgsweep-{tag}-{}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&root).unwrap();
            Self(root)
        }

        /// Write one `/proc/<pid>/stat` with the fields the sweep reads.
        fn proc(&self, pid: i32, comm: &str, state: char, ppid: i32, pgrp: i32) -> &Self {
            self.proc_raw(pid, comm.as_bytes(), state, ppid, pgrp)
        }

        /// As `proc`, but `comm` is raw BYTES.
        ///
        /// `comm` is whatever `prctl(PR_SET_NAME)` was handed and need not be UTF-8. Taking raw
        /// bytes (rather than `&str`) is what lets a test express the non-UTF-8 case the
        /// byte-oriented read exists for.
        fn proc_raw(&self, pid: i32, comm: &[u8], state: char, ppid: i32, pgrp: i32) -> &Self {
            let dir = self.0.join(pid.to_string());
            std::fs::create_dir_all(&dir).unwrap();
            // Real layout: pid (comm) state ppid pgrp session tty_nr ...
            let mut line = format!("{pid} (").into_bytes();
            line.extend_from_slice(comm);
            line.extend_from_slice(
                format!(") {state} {ppid} {pgrp} {pgrp} 0 -1 4194304 0 0\n").as_bytes(),
            );
            std::fs::write(dir.join("stat"), line).unwrap();
            self
        }

        /// Non-pid entries exist in a real /proc (`self`, `meminfo`, …) and must be skipped.
        fn noise(&self) -> &Self {
            std::fs::create_dir_all(self.0.join("self")).unwrap();
            std::fs::write(self.0.join("meminfo"), "MemFree: 1 kB\n").unwrap();
            self
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for FakeProc {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The end-to-end scenario. After a clean exit the worker is a ZOMBIE group leader, and a
    /// zombie keeps its own group non-empty — which is why `kill(-pgid, 0)` returns success on
    /// every clean stop and a "left process-group members behind … could orphan and hold VRAM"
    /// warning would fire for a worker that had forked nothing at all.
    ///
    /// Two independent filters exclude it (`pid == pgid` and `state == 'Z'`), so this test
    /// alone cannot fail from either one regressing — it asserts the observable outcome.
    /// `live_leader_alone_is_not_a_leftover` and `zombie_helper_is_not_a_leftover` are the
    /// discriminators for the two filters; each fails when its own filter is removed.
    #[test]
    fn zombie_group_leader_is_not_a_leftover() {
        let fp = FakeProc::new("zombie-leader");
        fp.noise()
            .proc(100, "zkminer-prove-sp1", 'Z', 1, 100) // the worker we just shut down
            .proc(200, "unrelated", 'S', 1, 200); // somebody else's group
        assert!(
            live_group_members(fp.path(), 100)
                .expect("a readable tree")
                .is_empty(),
            "a zombie group leader holds no VRAM and is not something the worker left behind"
        );
    }

    /// The alarm must still fire for what it was written for: a forked GPU helper that
    /// outlived its parent still holding VRAM.
    #[test]
    fn live_forked_helper_is_a_leftover() {
        let fp = FakeProc::new("live-helper");
        fp.proc(100, "zkminer-prove-sp1", 'Z', 1, 100)
            .proc(101, "sp1-gpu-server", 'S', 100, 100)
            .proc(200, "unrelated", 'S', 1, 200);
        assert_eq!(
            live_group_members(fp.path(), 100).expect("a readable tree"),
            vec![(101, "sp1-gpu-server".to_string())],
            "a live group member other than the leader is exactly the leak this detects"
        );
    }

    /// A helper that has already died is not a leak either: a zombie holds no GPU memory,
    /// and it is reaped with the group when the leader is.
    #[test]
    fn zombie_helper_is_not_a_leftover() {
        let fp = FakeProc::new("zombie-helper");
        fp.proc(100, "zkminer-prove-sp1", 'Z', 1, 100)
            .proc(101, "sp1-gpu-server", 'Z', 100, 100);
        assert!(live_group_members(fp.path(), 100)
            .expect("a readable tree")
            .is_empty());
    }

    /// A worker that is still RUNNING is handled by `Drop`'s own `Running` arm (it
    /// SIGKILLs the group outright). The sweep reports only what was left BEHIND, so the
    /// live leader alone must not trip the warning.
    #[test]
    fn live_leader_alone_is_not_a_leftover() {
        let fp = FakeProc::new("live-leader");
        fp.proc(100, "zkminer-prove-sp1", 'R', 1, 100);
        assert!(live_group_members(fp.path(), 100)
            .expect("a readable tree")
            .is_empty());
    }

    /// `comm` is an unquoted basename that may contain spaces AND parentheses, so the
    /// fields after it must be found from the LAST `)`. A positional whitespace split
    /// reads `state`/`pgrp` out of the middle of the name and silently misclassifies
    /// every process — either missing a real leak or killing a live group.
    #[test]
    fn stat_fields_survive_a_hostile_comm() {
        let stat = "101 (sp1 gpu (server) :3) S 100 100 100 0 -1 4194304\n";
        assert_eq!(parse_stat_state_pgrp(stat), Some(('S', 100)));
        assert_eq!(comm_from_stat(stat).as_deref(), Some("sp1 gpu (server) :3"));

        // And the same hostile name must still be matched by the directory scan.
        let fp = FakeProc::new("hostile-comm");
        fp.proc(100, "zkminer-prove-sp1", 'Z', 1, 100).proc(
            101,
            "sp1 gpu (server) :3",
            'S',
            100,
            100,
        );
        assert_eq!(
            live_group_members(fp.path(), 100).expect("a readable tree"),
            vec![(101, "sp1 gpu (server) :3".to_string())]
        );
    }

    /// Truncated/raced reads must be skipped, not panic or count.
    #[test]
    fn unparseable_stat_is_ignored() {
        assert_eq!(parse_stat_state_pgrp("garbage with no paren"), None);
        assert_eq!(parse_stat_state_pgrp("101 (x) S 100"), None);
        assert_eq!(parse_stat_state_pgrp(""), None);
        assert_eq!(comm_from_stat(""), None);
    }

    /// A member whose `comm` is not UTF-8 must still be found.
    ///
    /// `prctl(PR_SET_NAME)` takes arbitrary bytes. With `read_to_string` such a process yields
    /// `Err(InvalidData)` and is skipped — and because the group kill is gated on this scan
    /// finding something, ONE such member would mean no kill at all: the orphan keeps its VRAM and
    /// the alarm stays silent. Using `read_to_string` instead of a byte read makes this fail.
    #[test]
    fn a_non_utf8_comm_does_not_hide_a_leaked_member() {
        let fp = FakeProc::new("non-utf8");
        fp.proc(100, "zkminer-prove-sp1", 'Z', 1, 100)
            // Invalid UTF-8: a lone 0xFF byte cannot appear in any valid sequence.
            .proc_raw(101, b"sp1-gpu\xffserver", 'S', 100, 100);
        let found = live_group_members(fp.path(), 100).expect("a readable tree");
        assert_eq!(
            found.len(),
            1,
            "a non-UTF-8 comm must not hide the member: {found:?}"
        );
        assert_eq!(found[0].0, 101);
        assert!(
            found[0].1.contains('\u{FFFD}'),
            "the name should come through lossily rather than not at all: {:?}",
            found[0].1
        );
    }

    /// The self-group refusal. If `setpgid(0,0)` failed at spawn, the worker shares OUR group and
    /// `pgid` is not a group id — so sweeping it would `kill(-our_pgid, SIGKILL)`, killing the
    /// miner and every prover it is running. Nothing else stands in the way.
    #[test]
    #[cfg(unix)]
    fn the_sweep_refuses_to_signal_our_own_group() {
        let fp = FakeProc::new("self-group");
        // A populated group that WOULD otherwise be swept.
        fp.proc(100, "zkminer-prove-sp1", 'Z', 1, 100)
            .proc(101, "sp1-gpu-server", 'S', 100, 100);

        // The signaller is RECORDED, not performed. Injecting only the `/proc` scan is not
        // enough: the fake tree supplies a live member, so this call would otherwise reach a real
        // `kill(-100, SIGKILL)` against the host kernel — harmless as an unprivileged user, and
        // somebody's live process group as root or in a container where pids are low.
        let signalled = std::cell::RefCell::new(Vec::new());
        let record = |pgid: i32| signalled.borrow_mut().push(pgid);

        // Treated as somebody else's group: reported AND signalled.
        assert_eq!(
            super::sweep_process_group_in(fp.path(), 100, "sp1", 999_999, &record),
            1,
            "a populated foreign group is exactly what the sweep is for"
        );
        assert_eq!(
            signalled.borrow().as_slice(),
            &[100],
            "it must signal the group it reported, and only that group"
        );

        // Treated as OUR group: refused, however populated it looks, and NOT signalled.
        signalled.borrow_mut().clear();
        assert_eq!(
            super::sweep_process_group_in(fp.path(), 100, "sp1", 100, &record),
            0,
            "the sweep must never signal our own process group"
        );
        assert!(
            signalled.borrow().is_empty(),
            "refusing must mean no signal, not just a zero return: signalling our own group \
             SIGKILLs the miner and every live prover"
        );
    }

    /// The refusal has to hold at the OTHER group-kill sites too: `force_kill_group` and `Drop`'s
    /// `Running` arm must not issue `kill(-pid, SIGKILL)` unconditionally after the sweep has
    /// declined, which would void the guarantee the sweep's own doc makes.
    #[test]
    #[cfg(unix)]
    fn our_own_pgid_is_never_a_legal_group_target() {
        let ours = unsafe { libc::getpgrp() } as u32;
        assert!(
            !super::may_signal_group(ours),
            "our own process-group id must never be a legal target"
        );
        assert!(
            !super::may_signal_group(0),
            "pid 0 means kill(-0) = our group"
        );
        // Any other pid is fair game; the sweep decides whether there is anything to kill.
        assert!(super::may_signal_group(ours.wrapping_add(1).max(1)));
    }

    // ---- against the real kernel, contrasting `kill(-pgid, 0)` with `live_group_members` ----

    /// Spawn `sh -c <body>` as its own process-group leader, like a worker.
    #[cfg(unix)]
    fn spawn_group_leader(body: &str) -> std::process::Child {
        use std::os::unix::process::CommandExt;
        std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(body)
            .process_group(0)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn /bin/sh")
    }

    /// Block until `pid` is a zombie, WITHOUT reaping it — the exact state `Drop` inspects.
    #[cfg(unix)]
    fn wait_for_zombie(pid: u32) {
        for _ in 0..500 {
            match super::probe_exit_nowait(pid) {
                super::ExitProbe::Exited { .. } => return,
                super::ExitProbe::Gone => panic!("something reaped the child out from under us"),
                super::ExitProbe::Running => std::thread::sleep(Duration::from_millis(10)),
            }
        }
        panic!("child never exited");
    }

    /// Against the real kernel: for a worker that exited cleanly and forked nothing, the
    /// `kill(-pgid, 0) == 0` predicate succeeds — that is why it would raise a "left
    /// process-group members behind … could orphan and hold VRAM" alarm on every clean stop
    /// — while `live_group_members` reports nothing.
    ///
    /// Both halves are asserted, so this fails if either the `kill(-pgid, 0)` behaviour creeps
    /// back or `live_group_members` stops being able to tell the two apart.
    #[test]
    #[cfg(unix)]
    fn a_zombie_leader_satisfies_the_old_guard_but_is_not_a_leftover() {
        let mut child = spawn_group_leader("exit 0");
        let pid = child.id();
        wait_for_zombie(pid);

        // The old guard: a zombie keeps its own group non-empty. Linux only: XNU answers ESRCH
        // for a group whose only member is a zombie (measured, macOS 27.2), so there the old guard
        // never misfired; the new predicate below is what matters on both.
        #[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
        let old_guard_fires = unsafe { libc::kill(-(pid as i32), 0) } == 0;
        #[cfg(target_os = "linux")]
        assert!(
            old_guard_fires,
            "precondition: the old kill(-pgid, 0) guard must still succeed for a zombie \
             leader — if the kernel no longer behaves this way, the bug this test pins is gone"
        );

        // The new predicate: nothing was left behind.
        assert!(
            live_group_members(Path::new("/proc"), pid as i32)
                .expect("/proc is readable")
                .is_empty(),
            "a worker that forked nothing must raise no orphan alarm"
        );

        let _ = child.wait();
    }

    /// And the alarm must still fire for the case it exists for: the leader is gone but a
    /// forked helper in its group is alive and holding GPU memory.
    #[test]
    #[cfg(unix)]
    fn a_surviving_group_member_is_detected_and_killable() {
        // The leader forks a long sleeper (inheriting its group) and exits immediately.
        let mut child = spawn_group_leader("sleep 300 & exit 0");
        let pid = child.id();
        wait_for_zombie(pid);

        // Give the grandchild a moment to appear in /proc.
        let mut members = Vec::new();
        for _ in 0..200 {
            members =
                live_group_members(Path::new("/proc"), pid as i32).expect("/proc is readable");
            if !members.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !members.is_empty(),
            "a live forked helper in the worker's group is exactly what must be reported"
        );
        let leaked = members[0].0;
        assert_ne!(
            leaked, pid as i32,
            "the leader itself must never be reported"
        );

        // The group kill the alarm triggers must actually reach it.
        unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
        let mut gone = false;
        for _ in 0..200 {
            if live_group_members(Path::new("/proc"), pid as i32)
                .expect("/proc is readable")
                .is_empty()
            {
                gone = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = child.wait();
        if !gone {
            // Do not leak a `sleep 300` into the rest of the suite on failure.
            unsafe { libc::kill(leaked, libc::SIGKILL) };
        }
        assert!(
            gone,
            "kill(-pgid, SIGKILL) must clear the leaked member (pid {leaked})"
        );
    }

    /// `probe_exit_nowait` must not reap: the pid — and with it the group number the sweep
    /// signals — has to stay pinned across repeated probes. Reaping (as `try_wait` would) would
    /// break that.
    #[test]
    #[cfg(unix)]
    fn the_exit_probe_does_not_reap() {
        let mut child = spawn_group_leader("exit 7");
        let pid = child.id();
        wait_for_zombie(pid);
        for i in 0..5 {
            match super::probe_exit_nowait(pid) {
                super::ExitProbe::Exited { code, signal } => {
                    assert_eq!(code, Some(7), "exit code must survive probe {i}");
                    assert_eq!(signal, None);
                }
                other => panic!("probe {i} lost the zombie: {other:?}"),
            }
            // Still signallable, i.e. the group number is still ours. (Linux: XNU answers ESRCH for
            // a group whose only member is a zombie, though the zombie still pins the number.)
            #[cfg(target_os = "linux")]
            assert_eq!(unsafe { libc::kill(-(pid as i32), 0) }, 0);
        }
        let _ = child.wait();
        assert!(
            matches!(super::probe_exit_nowait(pid), super::ExitProbe::Gone),
            "after the real reap the probe must report Gone, so nothing signals a freed pid"
        );
    }

    /// A signal death must be reported as one, because `exit_reason` is what distinguishes an
    /// external SIGKILL (the OOM killer, a watchdog) from a panic or a clean shutdown.
    #[test]
    #[cfg(unix)]
    fn a_signalled_child_is_reported_as_signalled() {
        let mut child = spawn_group_leader("sleep 300");
        let pid = child.id();
        unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        wait_for_zombie(pid);
        match super::probe_exit_nowait(pid) {
            super::ExitProbe::Exited { signal, code } => {
                assert_eq!(signal, Some(libc::SIGKILL));
                assert_eq!(code, None);
            }
            other => panic!("expected a signalled exit, got {other:?}"),
        }
        let _ = child.wait();
    }

    /// An empty or absent `/proc` yields no members rather than an error or a panic.
    ///
    /// Note what that costs, because the silence is not free: with `/proc` unreadable the sweep
    /// finds nothing, so a real orphan keeps its VRAM and is never killed. The exposure is
    /// small — `hidepid` hides OTHER users' processes and the workers run as us — but "no
    /// members" here means "we could not look", not "nothing leaked".
    #[test]
    fn missing_proc_root_reports_no_members() {
        // NotFound is "nothing there", which is an answer; any OTHER error is "we could not
        // look", which must not be reported as "nothing leaked" — the sweep kills blind instead.
        assert_eq!(
            live_group_members(Path::new("/nonexistent-proc-root"), 100),
            None,
            "an unreadable tree must be distinguishable from an empty one"
        );
    }
}

/// The miner's console events must not reach a worker: a Ctrl+C there starts a DRAIN, which needs
/// the proofs in flight to keep running.
#[cfg(all(test, windows))]
mod console_isolation_tests {
    use std::process::{Command, Stdio};
    use std::time::Duration;

    extern "system" {
        fn GenerateConsoleCtrlEvent(event: u32, process_group: u32) -> i32;
        fn SetConsoleCtrlHandler(handler: *const std::ffi::c_void, add: i32) -> i32;
    }
    const CTRL_C_EVENT: u32 = 0;
    const CHILD: &str = "ZKMINER_TEST_CONSOLE_ISOLATION_CHILD";

    /// Run as its own process (in a console of its own, by the test below): it ignores Ctrl+C
    /// itself, starts one child sharing its console and one isolated child, sends Ctrl+C to its
    /// console, and reports which children survived.
    #[test]
    #[ignore = "run by a_ctrl_c_on_the_miners_console_does_not_reach_a_worker"]
    fn console_isolation_child() {
        if std::env::var(CHILD).is_err() {
            return;
        }
        // The default handling, whatever this process inherited (a CI agent may have started it
        // ignoring Ctrl+C, which the control child would inherit and survive).
        // SAFETY: plain kernel32 call.
        assert!(unsafe { SetConsoleCtrlHandler(std::ptr::null(), 0) } != 0);
        let sleeper = || {
            let mut c = Command::new("ping");
            c.args(["-n", "30", "127.0.0.1"])
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            c
        };
        let mut shared = sleeper().spawn().unwrap();
        let mut isolated = {
            let mut c = sleeper();
            super::isolate_from_console(&mut c);
            c.spawn().unwrap()
        };
        // Only now ignore Ctrl+C here: the setting is inherited by children started after it, and
        // the control child must keep the default (die), as a worker under the miner (whose
        // handler is a function, not this inherited ignore) would.
        // SAFETY: plain kernel32 calls; a NULL handler with TRUE makes this process ignore Ctrl+C.
        assert!(unsafe { SetConsoleCtrlHandler(std::ptr::null(), 1) } != 0);
        std::thread::sleep(Duration::from_millis(500));
        assert!(unsafe { GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0) } != 0);
        std::thread::sleep(Duration::from_secs(2));
        let shared_alive = shared.try_wait().unwrap().is_none();
        let isolated_alive = isolated.try_wait().unwrap().is_none();
        let _ = shared.kill();
        let _ = isolated.kill();
        println!("shared {shared_alive} isolated {isolated_alive}");
    }

    #[test]
    fn a_ctrl_c_on_the_miners_console_does_not_reach_a_worker() {
        // In a console of its own (made for it, so this needs none), so its Ctrl+C reaches
        // nothing of ours.
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "worker::console_isolation_tests::console_isolation_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .creation_flags(CREATE_NEW_CONSOLE)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains("isolated true"),
            "the isolated child died with the console's Ctrl+C:\n{text}"
        );
        // The control: a child sharing the console does get it (else the test proves nothing).
        assert!(
            text.contains("shared false"),
            "the control child survived:\n{text}"
        );
    }
}

/// Start `cmd` with a console of its own that has no window (`CREATE_NO_WINDOW`), so the console
/// events of the one the miner runs in (Ctrl+C, Ctrl+Break, closing it) never reach it: as
/// `windows_sandbox::spawn_worker` starts every worker.
#[cfg(all(test, windows))]
pub(crate) fn isolate_from_console(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(all(test, windows))]
mod unexited_tests {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::io::AsRawHandle;

    #[link(name = "kernel32")]
    extern "system" {
        fn TerminateProcess(process: *mut std::ffi::c_void, exit_code: u32) -> i32;
    }

    /// A worker that does not exit once it is ended (here one whose own handles carry no right to
    /// end it, standing for a process a GPU driver call holds): the drop's reap gives up within its
    /// budget rather than waiting for it, its slot starts no new worker (refused as a decline once
    /// the wait is over) while another slot does, and its slot starts again once it is gone.
    #[test]
    fn a_worker_that_does_not_exit_is_not_waited_for_and_holds_its_slot() {
        let cmd = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("cmd.exe");
        let (mut child, process, job) = crate::windows_sandbox::unkillable_for_test(
            &cmd,
            &["/c", "ping -n 30 127.0.0.1 > nul"].map(OsStr::new),
        );
        assert!(child.kill().is_err(), "the stand-in could be ended");
        let slot = format!("test-slot-{}", std::process::id());
        let started = Instant::now();
        assert!(!reap_or_keep(&mut child, "test", Some(&slot)));
        let waited = started.elapsed();
        drop(child);
        assert!(waited < Duration::from_secs(2), "{waited:?}");
        assert!(unexited::held(&slot));
        let refused = format!(
            "{:#}",
            unexited::wait_for(&slot, Duration::from_millis(500)).unwrap_err()
        );
        assert!(
            refused.contains(zkminer_prover_protocol::types::WORKER_DECLINED),
            "{refused}"
        );
        assert!(unexited::wait_for(&format!("{slot}-other"), Duration::from_millis(500)).is_ok());
        // SAFETY: a valid process handle with every right.
        assert!(unsafe { TerminateProcess(process.as_raw_handle(), 1) } != 0);
        unexited::wait_for(&slot, Duration::from_secs(10)).unwrap();
        assert!(!unexited::held(&slot));
        drop(job);
    }
}

#[cfg(all(test, windows))]
mod low_integrity_tests {
    use super::*;
    use crate::windows_sandbox::{TEST_LOW_ROOT, TEST_SPAWNS};

    /// With Low workers, one that fails its handshake (here a program that exits without one) is
    /// not started again at Medium: the spawn fails, and the next one is at Low again. And one
    /// whose directories cannot be prepared is not started at all.
    #[test]
    fn a_low_worker_that_fails_is_not_started_at_medium() {
        let root = std::env::temp_dir().join(format!("zkminer-low-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        TEST_LOW_ROOT.with(|r| *r.borrow_mut() = Some(root.clone()));
        let no_handshake = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("where.exe");
        let env = HashMap::new();
        let first = WorkerHandle::spawn_on_this_thread("mock", &no_handshake, &env);
        let second = WorkerHandle::spawn_on_this_thread("mock", &no_handshake, &env);
        let spawned = TEST_SPAWNS.with(|s| std::mem::take(&mut *s.borrow_mut()));
        // Where a Low directory's parent should be, a file: nothing is started.
        let _ = std::fs::remove_dir_all(root.join("home").join(".zkminer"));
        std::fs::write(root.join("home").join(".zkminer"), b"not a directory").unwrap();
        let unprepared = WorkerHandle::spawn_on_this_thread("mock", &no_handshake, &env);
        let spawned_after = TEST_SPAWNS.with(|s| std::mem::take(&mut *s.borrow_mut()));
        TEST_LOW_ROOT.with(|r| *r.borrow_mut() = None);
        let _ = std::fs::remove_dir_all(&root);
        for failed in [first, second] {
            // Started, and failed in its handshake (not before it).
            let failed = format!("{:#}", failed.err().expect("a worker without a handshake"));
            assert!(failed.contains("Handshake"), "{failed}");
        }
        assert_eq!(spawned, [true, true], "a worker was started at Medium");
        let unprepared = format!("{:#}", unprepared.err().expect("started without its dirs"));
        assert!(unprepared.contains("could not be prepared"), "{unprepared}");
        assert!(spawned_after.is_empty(), "{spawned_after:?}");
    }

    /// A worker whose handshake watchdog cannot be started (as at the commit limit, where Windows
    /// refuses new threads) is not sent its handshake at all: the spawn fails, rather than waiting
    /// with nothing to end a worker that never answers, on the thread that starts every worker.
    #[test]
    fn a_handshake_without_its_watchdog_is_not_begun() {
        let root = std::env::temp_dir().join(format!("zkminer-low-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        TEST_LOW_ROOT.with(|r| *r.borrow_mut() = Some(root.clone()));
        let program = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("where.exe");
        REFUSE_GUARD_THREADS.with(|refuse| refuse.set(Some("handshake-watchdog")));
        let refused = WorkerHandle::spawn_on_this_thread("mock", &program, &HashMap::new());
        REFUSE_GUARD_THREADS.with(|refuse| refuse.set(Some("worker-stderr")));
        let undrained = WorkerHandle::spawn_on_this_thread("mock", &program, &HashMap::new());
        REFUSE_GUARD_THREADS.with(|refuse| refuse.set(None));
        TEST_LOW_ROOT.with(|r| *r.borrow_mut() = None);
        let _ = std::fs::remove_dir_all(&root);
        let refused = format!(
            "{:#}",
            refused.err().expect("a handshake without its watchdog")
        );
        assert!(refused.contains("not begun"), "{refused}");
        // Nor one whose output nothing would read.
        let undrained = format!(
            "{:#}",
            undrained
                .err()
                .expect("a worker without its output's reader")
        );
        assert!(undrained.contains("no thread to read"), "{undrained}");
    }

    /// The Medium install step is not left running when the threads that read its output and
    /// bound its time cannot be started: it is ended, and the step fails with why (it used to panic
    /// there, which left the installer running with no time limit).
    #[test]
    fn an_install_step_without_its_threads_is_ended() {
        let program = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("where.exe");
        REFUSE_GUARD_THREADS.with(|refuse| refuse.set(Some("install-artifacts")));
        let ran = install_artifacts_at_medium(
            "mock",
            &program,
            &HashMap::new(),
            Duration::from_secs(60),
            &mut |_| {},
        );
        REFUSE_GUARD_THREADS.with(|refuse| refuse.set(None));
        let e = format!(
            "{:#}",
            ran.expect_err("an install step without its threads")
        );
        assert!(e.contains("no thread for its output reader"), "{e}");
    }
}
