//! SP1 on Metal's kill switch (SP1 Metal port KS1, owner decision D5) through the real SP1 worker's
//! handshake: with `ZKMINER_SP1_METAL` off or mistyped, or unset on a Mac under 36 GiB (item KS1A,
//! simulated with `ZKMINER_SP1_METAL_HOST_RAM_BYTES`), the worker declines with the switch's reason;
//! with it on, or unset on a Mac of 36 GiB or more, the same worker and server are offered.
//!
//! The server is a stand-in script in a scratch `HOME` (`~/.sp1/bin/sp1-gpu-server-metal`) that
//! answers `--version` and `--capabilities` as the Metal build does; nothing here starts a GPU. Needs
//! the built worker (`cargo build -p zkminer-prove-sp1 --bin zkminer-prove-sp1`, or
//! `ZKMINER_SP1_WORKER`). Run by hand:
//!   cargo test -p zkminer-prover --test sp1_metal_kill_switch -- --ignored
#![cfg(target_os = "macos")]

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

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

#[test]
#[ignore = "needs the built zkminer-prove-sp1"]
fn the_real_worker_obeys_the_kill_switch() {
    let worker = worker_binary();
    assert!(
        worker.is_file(),
        "build zkminer-prove-sp1 first: {}",
        worker.display()
    );
    let home = std::fs::canonicalize(std::env::temp_dir())
        .unwrap()
        .join(format!("zk-ks1-home-{}", std::process::id()));
    let bin = home.join(".sp1/bin");
    std::fs::create_dir_all(&bin).unwrap();
    let server = bin.join("sp1-gpu-server-metal");
    std::fs::write(
        &server,
        "#!/bin/sh\n\
         case \"$1\" in\n\
         --version) echo 6.8.1 ;;\n\
         --capabilities) printf 'backend=metal\\nexecutor=portable\\ntier-settings=2^27,2^28,auto\\ncommit=ks1-stand-in\\n' ;;\n\
         *) exit 2 ;;\n\
         esac\n",
    )
    .unwrap();
    std::fs::set_permissions(&server, std::fs::Permissions::from_mode(0o755)).unwrap();

    let spawn = |switch: Option<&str>, ram: Option<&str>| {
        let mut env = HashMap::from([
            ("HOME".to_string(), home.display().to_string()),
            (
                "SP1_GPU_SERVER_NAME".to_string(),
                "sp1-gpu-server-metal".to_string(),
            ),
            // The stand-in must stay what runs.
            ("ZKMINER_SP1_SERVER_INSTALL".to_string(), "0".to_string()),
            // A budget the handshake accepts (ZS3 declines one below the server's 14 GiB floor),
            // whatever `gpu-run --light` exports (2 GiB).
            (
                "SP1_METAL_MAX_WORKING_SET_BYTES".to_string(),
                "24G".to_string(),
            ),
        ]);
        if let Some(v) = switch {
            env.insert(
                zkminer_prover_protocol::SP1_METAL_ENV.to_string(),
                v.to_string(),
            );
        }
        if let Some(v) = ram {
            env.insert(
                zkminer_prover::sp1_metal_sizing::HOST_RAM_ENV.to_string(),
                v.to_string(),
            );
        }
        WorkerHandle::spawn("sp1", &worker, &env).map(drop)
    };

    // Unset on this Mac's own RAM: on from 36 GiB (item KS1A).
    let big = zkminer_prover::discovery::sp1_metal_host_ram()
        .is_some_and(|r| r >= zkminer_prover_protocol::SP1_METAL_DEFAULT_MIN_HOST_RAM_BYTES);
    let mut results = Vec::new();
    for (switch, ram, on) in [
        (None, Some("24G"), false),
        (None, Some("32G"), false),
        (None, None, big),
        (Some("0"), None, false),
        (Some("enable"), None, false),
        (Some("1"), None, true),
    ] {
        // An inherited value would decide the unset case: this process must not carry one.
        if switch.is_none() && std::env::var_os(zkminer_prover_protocol::SP1_METAL_ENV).is_some() {
            continue;
        }
        results.push((switch, ram, on, spawn(switch, ram)));
    }
    let _ = std::fs::remove_dir_all(&home);
    for (switch, ram, on, r) in results {
        match (on, r) {
            (true, r) => r.unwrap_or_else(|e| panic!("{switch:?} {ram:?}: declined: {e:#}")),
            (false, Ok(())) => panic!("{switch:?} {ram:?}: offered while the switch is off"),
            (false, Err(e)) => {
                let e = format!("{e:#}");
                assert!(e.contains("SP1 on Metal is off"), "{switch:?} {ram:?}: {e}");
                eprintln!("{switch:?} {ram:?}: {e}");
            }
        }
    }
}
