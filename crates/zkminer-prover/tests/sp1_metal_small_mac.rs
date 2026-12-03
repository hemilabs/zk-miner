//! SP1 on Metal on small Macs (SP1 Metal port ZS12, owner decision D2: 24 GB minimum, a clean
//! refusal on 16 GB), through the real SP1 worker on this Mac with simulated figures
//! (`ZKMINER_SP1_METAL_HOST_RAM_BYTES` and `ZKMINER_SP1_METAL_AVAILABLE_BYTES` lower the RAM and the
//! available memory the worker reads, `SP1_METAL_MAX_WORKING_SET_BYTES` the GPU budget).
//!
//! - The dispatcher's own spawn (`WorkerHandle::spawn`, the handshake) is declined on a simulated
//!   16 or 18 GB Mac whatever `SP1_METAL_TIER_SETTINGS` says, and on a 16 GB Mac's working set, with
//!   the D2 or budget message and never a panic; on a simulated 24 GB Mac (16 GiB budget) it is
//!   declined by the best case when this Mac's macOS keeps more than 1.75 GiB wired (the rule of
//!   `SP1-ZS3.md`, D2's open decision), and offered when the operator forces `2^27`.
//! - `--benchmark` on a simulated 16 GB Mac, and on a 24 GB one short of memory, exits 1 with the
//!   refusal and starts no server.
//! - `--sp1-metal-memory` reports the same verdicts with its exit code (0 advertise, 3 decline).
//!
//! The server is a stand-in script in a scratch `HOME` that answers `--version` and
//! `--capabilities` as the Metal build does and records any other start; nothing here starts a
//! GPU job. Needs the built worker (`ZKMINER_SP1_WORKER`, default `target/debug/zkminer-prove-sp1`).
//! Run by hand:
//!   ZKMINER_SP1_WORKER=target/sp1/release/zkminer-prove-sp1 \
//!     cargo test -p zkminer-prover --test sp1_metal_small_mac -- --ignored
#![cfg(target_os = "macos")]

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use zkminer_prover::worker::WorkerHandle;

fn worker_binary() -> PathBuf {
    std::env::var_os("ZKMINER_SP1_WORKER")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let target = std::env::var_os("CARGO_TARGET_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target"));
            target.join("debug/zkminer-prove-sp1")
        })
}

/// A scratch `HOME` with the stand-in server; it removes itself.
struct Home(PathBuf);

impl Home {
    fn new(tag: &str) -> Home {
        let home = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("zk-zs12-{tag}-{}", std::process::id()));
        let bin = home.join(".sp1/bin");
        std::fs::create_dir_all(&bin).unwrap();
        let server = bin.join("sp1-gpu-server-metal");
        std::fs::write(
            &server,
            "#!/bin/sh\n\
             case \"$1\" in\n\
             --version) echo 6.8.1 ;;\n\
             --capabilities) printf 'backend=metal\\nexecutor=portable\\ntier-settings=2^27,2^28,auto\\ncommit=zs12-stand-in\\n' ;;\n\
             *) echo \"$@\" >> \"$HOME/server-started\"; exit 2 ;;\n\
             esac\n",
        )
        .unwrap();
        std::fs::set_permissions(&server, std::fs::Permissions::from_mode(0o755)).unwrap();
        Home(home)
    }

    fn server_started(&self) -> bool {
        self.0.join("server-started").exists()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The worker's environment: the stand-in server, SP1 on Metal on, and `sim`.
fn env(home: &Path, sim: &[(&str, &str)]) -> HashMap<String, String> {
    let mut env = HashMap::from([
        ("HOME".to_string(), home.display().to_string()),
        (
            "SP1_GPU_SERVER_NAME".to_string(),
            "sp1-gpu-server-metal".to_string(),
        ),
        ("ZKMINER_SP1_SERVER_INSTALL".to_string(), "0".to_string()),
        (
            zkminer_prover_protocol::SP1_METAL_ENV.to_string(),
            "1".to_string(),
        ),
        // The operator's selector unset unless a case sets it, whatever this process carries.
        ("SP1_METAL_TIER_SETTINGS".to_string(), "auto".to_string()),
        // A budget the handshake accepts, whatever `gpu-run --light` exports (2 GiB), unless a
        // case lowers it.
        (
            "SP1_METAL_MAX_WORKING_SET_BYTES".to_string(),
            "24G".to_string(),
        ),
    ]);
    for (k, v) in sim {
        env.insert(k.to_string(), v.to_string());
    }
    env
}

const RAM: &str = "ZKMINER_SP1_METAL_HOST_RAM_BYTES";
const AVAILABLE: &str = "ZKMINER_SP1_METAL_AVAILABLE_BYTES";
const BUDGET: &str = "SP1_METAL_MAX_WORKING_SET_BYTES";
const TIER: &str = "SP1_METAL_TIER_SETTINGS";
const D2: &str = "SP1 on Metal needs a Mac with at least 24 GB";

/// macOS's wired memory now, GiB (`vm_stat`, 16 KiB pages), for the 24 GB case's expectation.
fn wired_gib() -> f64 {
    let out = Command::new("vm_stat").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let pages: f64 = text
        .lines()
        .find(|l| l.starts_with("Pages wired down"))
        .and_then(|l| l.split(':').nth(1))
        .map(|v| v.trim().trim_end_matches('.').parse().unwrap())
        .unwrap();
    pages * 16384.0 / (1u64 << 30) as f64
}

/// Runs the worker with `args` (not the IPC loop), up to 120 s: (exit code, stderr).
fn run(worker: &Path, args: &[&str], env: &HashMap<String, String>) -> (i32, String) {
    let mut child = Command::new(worker)
        .args(args)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .envs(env)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let mut err = String::new();
            use std::io::Read;
            child
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut err)
                .unwrap();
            return (status.code().unwrap_or(-1), err);
        }
        if start.elapsed() > Duration::from_secs(120) {
            let _ = child.kill();
            panic!("{args:?}: still running after 120 s");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn handshake(worker: &Path, env: &HashMap<String, String>) -> Result<(), String> {
    WorkerHandle::spawn("sp1", &worker.to_path_buf(), env)
        .map(drop)
        .map_err(|e| format!("{e:#}"))
}

#[test]
#[ignore = "needs the built zkminer-prove-sp1"]
fn sixteen_and_eighteen_gb_macs_are_declined_cleanly() {
    let worker = worker_binary();
    assert!(
        worker.is_file(),
        "build zkminer-prove-sp1 first: {}",
        worker.display()
    );
    let home = Home::new("d2");
    for ram in ["16G", "18G"] {
        for tier in ["auto", "2^27", "2^28"] {
            let e = handshake(&worker, &env(&home.0, &[(RAM, ram), (TIER, tier)]))
                .expect_err(&format!("{ram} {tier}: offered"));
            assert!(e.contains(D2), "{ram} {tier}: {e}");
            assert!(!e.contains("panicked"), "{ram} {tier}: {e}");
            eprintln!("{ram} {tier}: {e}");
        }
    }
    // A 16 GB Mac's working set (about 10.67 GiB, Apple's figure as the plan has it, not measured)
    // on a Mac that passes D2: declined by the server's 14 GiB floor, naming the variable read.
    let e = handshake(
        &worker,
        &env(&home.0, &[(BUDGET, "11453251584"), (TIER, "2^27")]),
    )
    .expect_err("10.67 GiB budget: offered");
    assert!(
        e.contains("below the 14 GiB") && e.contains("SP1_METAL_MAX_WORKING_SET_BYTES=11453251584"),
        "{e}"
    );
    assert!(!home.server_started(), "a server was started");
}

#[test]
#[ignore = "needs the built zkminer-prove-sp1"]
fn a_24_gb_mac_follows_the_rule() {
    let worker = worker_binary();
    assert!(
        worker.is_file(),
        "build zkminer-prove-sp1 first: {}",
        worker.display()
    );
    let home = Home::new("24");
    let small = [(RAM, "24G"), (BUDGET, "16G")];
    let wired = wired_gib();
    let auto = handshake(&worker, &env(&home.0, &small));
    // 2^27 at a 16 GiB budget needs 19.00 + 0.25 + 3 = 22.25 GiB free: a 24 GiB Mac has it only
    // with at most 1.75 GiB wired. Away from the line, the verdict is certain.
    if wired > 1.9 {
        let e = auto.expect_err("24 GB: offered");
        assert!(e.contains("can never have the 22.25 GiB free"), "{e}");
        eprintln!("24 GB auto ({wired:.2} GiB wired): {e}");
    } else if wired < 1.6 {
        auto.unwrap_or_else(|e| panic!("24 GB, {wired:.2} GiB wired: {e}"));
    }
    // 2^28 is never for a 16 GiB budget.
    let mut forced28 = small.to_vec();
    forced28.push((TIER, "2^28"));
    let e = handshake(&worker, &env(&home.0, &forced28)).expect_err("24 GB forced 2^28: offered");
    assert!(e.contains("below the 24 GiB"), "{e}");
    // No server for a declined worker.
    if wired > 1.9 {
        assert!(!home.server_started(), "a declined worker started a server");
    }
    // The operator's 2^27 is the owner's way to measure a 24 GB Mac (SP1-ZS3.md owner step 1).
    // It is offered (and the worker may then prewarm its server: ZS9), in a HOME of its own.
    let own = Home::new("24f");
    let mut forced = small.to_vec();
    forced.push((TIER, "2^27"));
    handshake(&worker, &env(&own.0, &forced))
        .unwrap_or_else(|e| panic!("24 GB forced 2^27: declined: {e}"));
}

#[test]
#[ignore = "needs the built zkminer-prove-sp1"]
fn the_benchmark_refuses_without_starting_a_server() {
    let worker = worker_binary();
    assert!(
        worker.is_file(),
        "build zkminer-prove-sp1 first: {}",
        worker.display()
    );
    let home = Home::new("bench");
    // 16 GB: D2, permanent.
    let (rc, err) = run(&worker, &["--benchmark"], &env(&home.0, &[(RAM, "16G")]));
    assert_eq!(rc, 1, "{err}");
    assert!(err.contains(D2), "{err}");
    assert!(!err.contains("panicked"), "{err}");
    // A 24 GB Mac short of memory, auto: a transient refusal.
    let (rc, err) = run(
        &worker,
        &["--benchmark"],
        &env(
            &home.0,
            &[(RAM, "24G"), (BUDGET, "16G"), (AVAILABLE, "12G")],
        ),
    );
    assert_eq!(rc, 1, "{err}");
    assert!(
        err.contains("not enough memory available for the SP1 Metal server now")
            && err.contains("12.00 GiB usable"),
        "{err}"
    );
    assert!(!err.contains("panicked"), "{err}");
    assert!(!home.server_started(), "a server was started");
}

#[test]
#[ignore = "needs the built zkminer-prove-sp1"]
fn the_memory_report_gives_the_verdicts() {
    let worker = worker_binary();
    assert!(
        worker.is_file(),
        "build zkminer-prove-sp1 first: {}",
        worker.display()
    );
    let home = Home::new("report");
    let flag = "--sp1-metal-memory";
    // This Mac as it is (36 GB, its own budget): advertised, its row named.
    let mut here = env(&home.0, &[]);
    here.remove(BUDGET);
    let (rc, err) = run(&worker, &[flag], &here);
    assert_eq!(rc, 0, "{err}");
    assert!(err.contains("handshake: SP1 advertised"), "{err}");
    assert!(err.contains("recommendedMaxWorkingSetSize"), "{err}");
    assert!(err.contains("table: this Mac"), "{err}");
    // Simulated 16 GB: declined, exit 3, the row printed from the real figures all the same.
    let (rc, err) = run(&worker, &[flag], &env(&home.0, &[(RAM, "16G")]));
    assert_eq!(rc, 3, "{err}");
    assert!(
        err.contains("handshake: SP1 declined") && err.contains(D2),
        "{err}"
    );
    assert!(
        err.contains("server start now: refused (permanent)"),
        "{err}"
    );
    // The switch off is reported, not obeyed: the report still runs.
    let mut off = env(&home.0, &[]);
    off.insert(
        zkminer_prover_protocol::SP1_METAL_ENV.to_string(),
        "0".to_string(),
    );
    let (_, err) = run(&worker, &[flag], &off);
    assert!(err.contains("switch: SP1 on Metal is off"), "{err}");
    assert!(!home.server_started(), "a server was started");
}
