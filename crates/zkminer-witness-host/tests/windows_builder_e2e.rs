//! Windows: whole builder runs on the real binaries, as the miner runs them. The broker binary in
//! its AppContainer (`BrokerProcess::start`: `Role::Broker`, its config, keys and spool granted,
//! the miner's connector serving it) in front of a real endpoint, and the runner binary in its own
//! AppContainer and job object (`run_builder`) running the SDK's `latest-block` example builder,
//! which fetches `eth_getBlockByNumber("finalized")` through the broker and writes `number ‖ hash`
//! as W.
//!
//! - Hemi testnet (`https://testnet.rpc.hemi.network/rpc`, chain 743111) in public mode, the TLS
//!   connection over a socket the miner's connector made and handed to the broker; skipped when
//!   this host cannot reach it, or when the network guard refuses it (then the anvil test is the
//!   end-to-end run).
//! - anvil in developer mode (`[dev] private_network`); skipped without `anvil` on `PATH`. The
//!   same broker then runs a spinning module out of fuel, and spinning runners killed by an abort and
//!   by the end of the broker's session.
//! - The sandbox self-test (`zkminer-witness-winsandbox-probe` in every role).
//!
//! The binaries are not built by this test: build them into the same target dir first:
//!
//! ```text
//! cargo build -p zkminer-witness-broker -p zkminer-witness-builder -p zkminer-witness-winsandbox --bins
//! ```
//!
//! The example builder is built with the SDK's pinned toolchain (`sdk/rust-toolchain.toml`, target
//! `wasm32-unknown-unknown`).
#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use alloy_primitives::{Address, B256};
use zkminer_witness::context::{build_context, encode_context, DescriptorFields};
use zkminer_witness::envelope::{
    effective_limits, encode_evm_rpc_config, Capability, HostMaxima, Limits, CLASS_EVM_RPC_V1,
    METHOD_SET_STATE_READ,
};
use zkminer_witness::ipc::JobBudget;
use zkminer_witness::verdict::SkipReason;
use zkminer_witness::WitnessJobV1;
use zkminer_witness_broker::client::JobRegistration;
use zkminer_witness_broker::testkit::toml_path;
use zkminer_witness_host::abort::{AbortReason, AbortToken};
use zkminer_witness_host::broker_proc::{self, BrokerProcess};
use zkminer_witness_host::builder_run::{
    run_builder, run_builder_abortable, BuilderRun, BuilderRunResult, VecSink, KILLED_SIGNAL,
};
use zkminer_witness_host::spawner::Spawner;

const ANVIL_CHAIN: u64 = 31337;
const HEMI_TESTNET: u64 = 743_111;
const HEMI_RPC: &str = "https://testnet.rpc.hemi.network/rpc";

/// The target dir this test binary lives in (`<target>/debug/deps/<test>.exe`).
fn target_dir() -> PathBuf {
    std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

/// A binary built into this test's target dir (`<target>/debug/<name>.exe`).
fn binary(name: &str) -> PathBuf {
    let p = target_dir().join("debug").join(format!("{name}.exe"));
    assert!(
        p.is_file(),
        "{} is missing: build it first with `cargo build -p zkminer-witness-broker -p zkminer-witness-builder \
         -p zkminer-witness-winsandbox --bins --target-dir {}`",
        p.display(),
        target_dir().display()
    );
    p
}

fn sdk_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../sdk")
        .canonicalize()
        .unwrap()
}

/// `tool` of the toolchain the SDK pins (`rustup which` in the SDK, without this process's
/// `RUSTUP_TOOLCHAIN`), or plain `tool`.
fn sdk_tool(tool: &str) -> std::ffi::OsString {
    let out = Command::new("rustup")
        .args(["which", tool])
        .current_dir(sdk_dir())
        .env_remove("RUSTUP_TOOLCHAIN")
        .output();
    match out {
        Ok(o) if o.status.success() => String::from_utf8(o.stdout).unwrap().trim().into(),
        _ => tool.into(),
    }
}

/// The SDK's example builder, built as `crates/zkminer-witness-builder/tests/common::build_sdk` does.
fn example_wasm() -> Vec<u8> {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("sdk-target-host-e2e");
    let mut cmd = Command::new(sdk_tool("cargo"));
    cmd.current_dir(sdk_dir())
        .args([
            "build",
            "--locked",
            "--release",
            "--target",
            "wasm32-unknown-unknown",
            "-p",
            "latest-block",
            "--target-dir",
        ])
        .arg(&target)
        .env("RUSTC", sdk_tool("rustc"));
    for v in [
        "RUSTUP_TOOLCHAIN",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_RUSTFLAGS",
        "CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS",
        "CARGO_BUILD_TARGET",
        "CARGO_TARGET_DIR",
    ] {
        cmd.env_remove(v);
    }
    let out = cmd.output().expect("cargo runs");
    assert!(
        out.status.success(),
        "building latest-block failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::read(target.join("wasm32-unknown-unknown/release/latest_block.wasm")).unwrap()
}

/// One JSON-RPC call with curl (no HTTP client among this crate's dependencies).
fn rpc(url: &str, method: &str, params: serde_json::Value) -> Option<serde_json::Value> {
    let body = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        .to_string();
    let out = Command::new("curl")
        .args([
            "-s",
            "--max-time",
            "20",
            "-H",
            "content-type: application/json",
            "--data-binary",
            &body,
            url,
        ])
        .output()
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    v.get("result").cloned()
}

fn quantity(v: &serde_json::Value) -> u64 {
    u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// `(number, hash)` of `block` (`"finalized"` or a quantity).
fn block(url: &str, tag: serde_json::Value) -> Option<(u64, String)> {
    let b = rpc(url, "eth_getBlockByNumber", serde_json::json!([tag, false]))?;
    Some((quantity(&b["number"]), b["hash"].as_str()?.to_lowercase()))
}

struct Anvil {
    child: Child,
    url: String,
}

impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_anvil() -> Option<Anvil> {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let child = Command::new("anvil")
        .args(["--port", &port.to_string(), "--silent"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let a = Anvil {
        child,
        url: format!("http://127.0.0.1:{port}"),
    };
    for _ in 0..100 {
        if rpc(&a.url, "eth_chainId", serde_json::json!([])).is_some() {
            return Some(a);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("anvil did not start");
}

/// A miner config on `chain_id` whose chain RPC is on `chain-rpc.invalid` (the broker configs
/// here name that host); `dev` turns on `[dev] private_network` (developer mode).
fn miner(chain_id: u64, dev: bool) -> zkminer_config::ZkMinerConfig {
    let mut c = zkminer_config::ZkMinerConfig::default();
    c.chain.chain_id = chain_id;
    c.chain.rpc_url = "https://chain-rpc.invalid/rpc".into();
    if dev {
        c.dev.private_network = true;
        c.dev.chain_id = Some(chain_id);
    }
    assert_eq!(c.net_mode() == zkminer_netguard::NetMode::DevPrivate, dev);
    c
}

fn broker_config(dir: &Path, endpoint: &str) -> PathBuf {
    let config = dir.join("broker.toml");
    std::fs::write(
        &config,
        format!(
            "chain_rpc_host = \"chain-rpc.invalid\"\nspool_dir = \"{}\"\n{endpoint}",
            toml_path(&dir.join("spool"))
        ),
    )
    .unwrap();
    config
}

fn source(chain_id: u64, archive: bool) -> Capability {
    Capability {
        class: CLASS_EVM_RPC_V1,
        config: encode_evm_rpc_config(chain_id, archive, METHOD_SET_STATE_READ, 0).into(),
    }
}

fn declared(seconds: u32, fuel: u64) -> Limits {
    Limits {
        maxFetches: 16,
        maxFetchBytes: 1 << 22,
        maxRequestBytes: 65_536,
        maxResponseBytes: 1 << 20,
        maxBuilderFuel: fuel,
        maxBuilderMemoryBytes: 64 << 20,
        maxBuilderSeconds: seconds,
        maxWitnessBytes: 1 << 20,
        maxGuestCycles: 1 << 26,
    }
}

fn host() -> HostMaxima {
    HostMaxima {
        max_witness_bytes: 32 << 20,
        max_guest_cycles: 1 << 30,
        max_fetches: 1_024,
        max_fetch_bytes: 1 << 28,
        max_request_bytes: 65_536,
        max_response_bytes: 32 << 20,
        max_builder_fuel: 1 << 50,
        max_builder_memory_bytes: 512 << 20,
        max_builder_seconds: 120,
    }
}

fn context(source: &Capability, limits: &Limits) -> Vec<u8> {
    let job = WitnessJobV1 {
        builderType: 1,
        builderId: B256::ZERO,
        builderURIs: vec![],
        builderParams: vec![].into(),
        sources: vec![source.clone()],
        limits: limits.clone(),
    };
    let d = DescriptorFields {
        program_id: B256::repeat_byte(1),
        proof_system_id: B256::repeat_byte(2),
        expected_journal_hash: B256::repeat_byte(3),
        journal_fields: B256::repeat_byte(4),
    };
    encode_context(&build_context(
        HEMI_TESTNET,
        Address::repeat_byte(5),
        &d,
        &job,
    ))
}

fn registration(job_key: B256, source: &Capability, limits: &Limits) -> JobRegistration {
    JobRegistration {
        job_key,
        caller: Address::repeat_byte(6),
        sources: vec![(source.class, source.config.to_vec())],
        budget: JobBudget {
            max_fetches: limits.maxFetches,
            max_fetch_bytes: limits.maxFetchBytes,
            max_request_bytes: limits.maxRequestBytes,
            max_response_bytes: limits.maxResponseBytes,
        },
        held_lock: false,
    }
}

#[allow(clippy::too_many_arguments)]
/// Runs `module` once through `broker` with `limits` (declared, clamped to [`host`]), firing `abort`
/// when given.
async fn run(
    spawner: &Spawner,
    broker: &BrokerProcess,
    runner: &Path,
    module: &[u8],
    source: &Capability,
    declared: &Limits,
    key: u8,
    abort: Option<&AbortToken>,
) -> (BuilderRunResult, VecSink) {
    let limits = effective_limits(declared, &host()).unwrap();
    let context = context(source, declared);
    let job_key = B256::repeat_byte(key);
    let run = BuilderRun {
        binary: runner,
        cgroup_root: Path::new(""),
        job_key,
        module,
        context: &context,
        limits: &limits,
    };
    let reg = registration(job_key, source, &limits);
    match abort {
        None => run_builder(spawner, &broker.client, &run, reg, VecSink::default()).await,
        Some(t) => {
            run_builder_abortable(spawner, &broker.client, &run, reg, VecSink::default(), t).await
        }
    }
    .unwrap()
}

/// W as the example writes it: `(number, 0x-hash)`.
fn decode_w(w: &[u8]) -> (u64, String) {
    assert_eq!(
        w.len(),
        40,
        "W is number (8) ‖ hash (32): {}",
        hex::encode(w)
    );
    (
        u64::from_be_bytes(w[..8].try_into().unwrap()),
        format!("0x{}", hex::encode(&w[8..])),
    )
}

fn spin_module() -> Vec<u8> {
    wat::parse_str(r#"(module (memory (export "memory") 1) (func (export "run") (result i32) (loop $l (br $l)) (i32.const 0)))"#)
        .unwrap()
}

#[test]
fn the_sandbox_self_test_passes_with_the_probe() {
    let probe = binary(zkminer_witness_host::paths::PROBE_BINARY);
    // A file of this user's (a stand-in for the miner's config) no sandbox may read.
    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("config.toml");
    std::fs::write(&secret, b"[chain]\n").unwrap();
    let secrets = zkminer_witness_host::sandbox_check::Secrets {
        miner: vec![secret],
        broker: Vec::new(),
    };
    let passed = zkminer_witness_host::sandbox_check::self_test(&probe, &secrets)
        .unwrap_or_else(|e| panic!("sandbox self-test: {e}"));
    assert_eq!(passed.roles, 3);
    assert!(passed.checks >= 3 * 10, "{passed:?}");
}

/// A broker file every AppContainer may read (as one under `C:\\Program Files` inherits) fails the
/// self-test; `zkminer doctor`, knowing `run` locks such a file down first, may excuse it, and is
/// told which file it excused.
#[test]
fn a_readable_broker_file_fails_unless_excused() {
    let probe = binary(zkminer_witness_host::paths::PROBE_BINARY);
    let dir = tempfile::tempdir().unwrap();
    let granted = std::process::Command::new("icacls")
        .arg(dir.path())
        .args(["/grant", "*S-1-15-2-1:(OI)(CI)(R)"])
        .output()
        .unwrap();
    assert!(granted.status.success(), "{granted:?}");
    let broker = dir.path().join("broker.toml");
    std::fs::write(&broker, b"").unwrap();
    let secrets = zkminer_witness_host::sandbox_check::Secrets {
        miner: Vec::new(),
        broker: vec![broker.clone()],
    };
    let e = zkminer_witness_host::sandbox_check::self_test(&probe, &secrets).unwrap_err();
    assert!(e.contains("broker.toml"), "{e}");
    let (_, excused) =
        zkminer_witness_host::sandbox_check::self_test_excusing(&probe, &secrets, |c| {
            c.name == "secret_unreadable"
        })
        .unwrap_or_else(|e| panic!("{e}"));
    // The runner's and the execute worker's sandboxes read it; the broker's is not asked.
    assert_eq!(excused.len(), 2, "{excused:?}");
    assert!(excused
        .iter()
        .all(|o| o.starts_with(&format!("{}: ", broker.display()))));
}

/// Public mode against Hemi testnet: the broker in its AppContainer reads the finalized block over
/// a TLS connection on a socket the miner's connector made, and the runner in its AppContainer
/// writes that block's `number ‖ hash`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_builder_reads_hemi_testnet_through_the_sandboxed_broker() {
    const HOST: &str = "testnet.rpc.hemi.network:443";
    let reachable = tokio::task::spawn_blocking(|| {
        use std::net::ToSocketAddrs;
        HOST.to_socket_addrs()
            .ok()
            .and_then(|mut a| a.next())
            .is_some_and(|a| {
                std::net::TcpStream::connect_timeout(&a, Duration::from_secs(5)).is_ok()
            })
    })
    .await
    .unwrap();
    let before = tokio::task::spawn_blocking(|| block(HEMI_RPC, "finalized".into()))
        .await
        .unwrap();
    let (Some(before), true) = (before, reachable) else {
        eprintln!("SKIPPED: {HEMI_RPC} is not reachable from this host");
        return;
    };
    let (runner, broker_bin) = (
        binary("zkminer-witness-builder"),
        binary("zkminer-witness-broker"),
    );
    let wasm = example_wasm();
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    // A key file in a directory of its own, named relative to the config: the broker reads it in its
    // AppContainer, so `start` must grant it (the endpoint ignores the header).
    std::fs::create_dir_all(dir.path().join("keys")).unwrap();
    std::fs::write(dir.path().join("keys").join("hemi.key"), "not-a-real-key\n").unwrap();
    let config = broker_config(
        dir.path(),
        &format!(
            "[[evm_rpc]]\nalias = \"hemi-testnet\"\nurl = \"{HEMI_RPC}\"\nchain_id = {HEMI_TESTNET}\nmethod_sets = [\"state-read\"]\n\
             key_file = \"keys/hemi.key\"\nkey_header = \"x-zkminer-test-key\"\n"
        ),
    );
    assert_eq!(
        broker_proc::broker_key_files(&config).unwrap(),
        vec![dir.path().join("keys/hemi.key")]
    );
    let spawner = Spawner::new().unwrap();
    let broker = match BrokerProcess::start(
        &spawner,
        &broker_bin,
        &config,
        Path::new(""),
        512 << 20,
        &miner(HEMI_TESTNET, false),
    ) {
        Ok(b) => b,
        Err(e) => {
            eprintln!(
                "SKIPPED: the network guard refused the Hemi testnet endpoint on this host: {e:#}"
            );
            return;
        }
    };
    let st = tokio::time::timeout(
        Duration::from_secs(90),
        broker_proc::self_test(&broker.client, &broker.connector),
    )
    .await
    .expect("broker self-test in time")
    .unwrap();
    assert!(st.ok, "the broker's self-test in its AppContainer: {st:?}");

    let src = source(HEMI_TESTNET, false);
    let (result, sink) = run(
        &spawner,
        &broker,
        &runner,
        &wasm,
        &src,
        &declared(60, 1_000_000_000),
        0x41,
        None,
    )
    .await;
    assert_eq!(
        result.verdict, None,
        "outcome {:?}\nlog:\n{}",
        result.outcome, result.log
    );
    assert!(result.outcome.module_started);
    assert_eq!(result.outcome.exit, Some(0));
    assert_eq!(result.w_bytes, 40);
    let (number, hash) = decode_w(&sink.0);
    let after = tokio::task::spawn_blocking(|| block(HEMI_RPC, "finalized".into()))
        .await
        .unwrap()
        .unwrap();
    assert!(
        before.0 <= number && number <= after.0,
        "W's block {number} is the finalized block (between {} and {})",
        before.0,
        after.0
    );
    let canonical =
        tokio::task::spawn_blocking(move || block(HEMI_RPC, format!("0x{number:x}").into()))
            .await
            .unwrap()
            .expect("the block by number");
    assert_eq!(
        (number, hash),
        canonical,
        "W is the finalized block's number ‖ hash"
    );
    let stats = result.stats.unwrap();
    assert_eq!(stats.fetches, 1);
    assert!(!stats.operator_failure);
    assert!(result
        .memory_peak
        .is_some_and(|p| p > 0
            && p <= (64 << 20) + zkminer_witness_host::builder_run::RUNNER_MEMORY_OVERHEAD));
    eprintln!(
        "hemi testnet: W = block {number} {}; runner peak commit {:?}, {:?}",
        canonical.1, result.memory_peak, result.elapsed
    );
    drop(broker);
}

/// Developer mode against anvil: the same run, then the same broker serving a module that spins
/// (out of fuel: the caller's), one killed by an abort, and one killed by the end of the broker's
/// session (the miner's own failure).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_builder_reads_anvil_through_the_sandboxed_broker_in_developer_mode() {
    let Some(anvil) = start_anvil() else {
        eprintln!("SKIPPED: anvil is not on PATH");
        return;
    };
    let (runner, broker_bin) = (
        binary("zkminer-witness-builder"),
        binary("zkminer-witness-broker"),
    );
    let wasm = example_wasm();
    rpc(&anvil.url, "anvil_mine", serde_json::json!(["0x64"])).unwrap(); // 100 blocks: `finalized` is latest − 64
    let (want_number, want_hash) = block(&anvil.url, "finalized".into()).unwrap();
    assert!(want_number > 0);

    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let config = broker_config(
        dir.path(),
        &format!(
            "[[evm_rpc]]\nalias = \"anvil\"\nurl = \"{}\"\nchain_id = {ANVIL_CHAIN}\narchive = true\nmax_proof_age = 1000000\n\
             method_sets = [\"state-read\"]\ncidrs = [\"127.0.0.1/32\"]\n",
            anvil.url
        ),
    );
    let spawner = Spawner::new().unwrap();
    // The same file in public mode: the miner's own load refuses the loopback endpoint.
    let e = match BrokerProcess::start(
        &spawner,
        &broker_bin,
        &config,
        Path::new(""),
        512 << 20,
        &miner(ANVIL_CHAIN, false),
    ) {
        Ok(_) => panic!("a loopback endpoint was accepted in public mode"),
        Err(e) => format!("{e:#}"),
    };
    assert!(e.contains("not on the public internet"), "{e}");
    let broker = BrokerProcess::start(
        &spawner,
        &broker_bin,
        &config,
        Path::new(""),
        512 << 20,
        &miner(ANVIL_CHAIN, true),
    )
    .unwrap();
    assert!(broker.pid() > 0);

    let src = source(ANVIL_CHAIN, true);
    let (result, sink) = run(
        &spawner,
        &broker,
        &runner,
        &wasm,
        &src,
        &declared(30, 1_000_000_000),
        0x42,
        None,
    )
    .await;
    assert_eq!(
        result.verdict, None,
        "outcome {:?}\nlog:\n{}",
        result.outcome, result.log
    );
    assert!(result.outcome.module_started);
    assert_eq!(
        decode_w(&sink.0),
        (want_number, want_hash),
        "W is the finalized block's number ‖ hash"
    );
    assert_eq!(result.stats.unwrap().fetches, 1);
    assert!(result.log.contains("latest-block: block"), "{}", result.log);

    // A module that spins: FUEL, the caller's, and no W kept.
    let spin = spin_module();
    let (result, sink) = run(
        &spawner,
        &broker,
        &runner,
        &spin,
        &src,
        &declared(30, 1_000_000),
        0x43,
        None,
    )
    .await;
    assert_eq!(
        result.verdict,
        Some(SkipReason::BuilderFuelExhausted),
        "{:?}\n{}",
        result.outcome,
        result.log
    );
    assert!(sink.0.is_empty());

    // An abort kills the runner's job at once: the miner's doing, never the module's.
    let token = AbortToken::new();
    let t = token.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        t.abort(AbortReason::JobClaimed);
    });
    let started = Instant::now();
    let (result, _) = run(
        &spawner,
        &broker,
        &runner,
        &spin,
        &src,
        &declared(60, 1 << 50),
        0x44,
        Some(&token),
    )
    .await;
    assert!(result.aborted, "{:?}\n{}", result.outcome, result.log);
    assert_eq!(result.outcome.signal, Some(KILLED_SIGNAL));
    assert_eq!(result.verdict, Some(SkipReason::RunnerInternal));
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "killed at the abort, not at the deadline: {:?}",
        started.elapsed()
    );

    // The end of the broker's session kills the runners registered with it (as a cut-off does).
    let runners = broker.client.runners().clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        runners.close_and_kill();
    });
    let started = Instant::now();
    let (result, _) = run(
        &spawner,
        &broker,
        &runner,
        &spin,
        &src,
        &declared(60, 1 << 50),
        0x45,
        None,
    )
    .await;
    assert_eq!(
        result.outcome.signal,
        Some(KILLED_SIGNAL),
        "{:?}\n{}",
        result.outcome,
        result.log
    );
    assert!(result.outcome.miner_side_failure && !result.aborted);
    assert_eq!(
        result.verdict,
        Some(SkipReason::RunnerInternal),
        "never the builder's fault"
    );
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "killed with the session: {:?}",
        started.elapsed()
    );
    drop(broker);
}
