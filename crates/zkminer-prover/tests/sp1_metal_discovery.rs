//! SP1 on the Apple GPU, from discovery (SP1 Metal port ZS1, Z12/Z13): an SP1 worker with the Metal
//! build of the server shipped beside it is expanded onto the Mac's GPU, as a `metal` worker on
//! device 0; without that server it is not (nothing downloads the Metal build).
//!
//! macOS only: discovery finds an Apple GPU only there (`system_profiler`), and runs it for real.
#![cfg(target_os = "macos")]

use std::collections::HashMap;
use std::path::PathBuf;

use zkminer_prover::discovery::{discover_workers, sp1_server_name, SP1_METAL_SERVER_NAME};

fn release_dir(tag: &str) -> PathBuf {
    let root = std::fs::canonicalize(std::env::temp_dir())
        .unwrap()
        .join(format!(
            "zk-zs1-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn sp1_workers(worker: &std::path::Path) -> Vec<zkminer_prover::discovery::DiscoveredWorker> {
    let explicit = HashMap::from([("sp1".to_string(), worker.to_path_buf())]);
    discover_workers(&explicit, &[])
        .into_iter()
        .filter(|w| w.backend == "sp1")
        .collect()
}

#[test]
fn an_sp1_worker_with_the_metal_server_beside_it_drives_the_apple_gpu() {
    if std::env::var_os("ZKMINER_SP1_SERVER_INSTALL").is_some() {
        return;
    }
    if !cfg!(target_arch = "aarch64") {
        // An Intel Mac has no Apple GPU to find.
        return;
    }
    let dir = release_dir("with");
    let worker = dir.join("zkminer-prove-sp1");
    std::fs::write(&worker, b"x").unwrap();
    std::fs::write(dir.join(SP1_METAL_SERVER_NAME), b"x").unwrap();
    assert_eq!(sp1_server_name("metal"), Some(SP1_METAL_SERVER_NAME));

    let found = sp1_workers(&worker);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(found.len(), 1, "{found:?}");
    let w = &found[0];
    assert_eq!(w.gpu_tag, "metal", "{w:?}");
    assert_eq!(w.device_index, Some(0), "{w:?}");
    assert!(
        w.gpu_name
            .as_deref()
            .is_some_and(|n| n.starts_with("Apple")),
        "{w:?}"
    );
    assert_eq!(w.path, worker);
}

#[test]
fn without_the_metal_server_sp1_stays_off_the_apple_gpu() {
    let dir = release_dir("without");
    let worker = dir.join("zkminer-prove-sp1");
    std::fs::write(&worker, b"x").unwrap();
    // Only the CUDA build beside it, which cannot run on a Mac.
    std::fs::write(dir.join("sp1-gpu-server"), b"x").unwrap();
    let installed = dirs_home().join(".sp1/bin").join(SP1_METAL_SERVER_NAME);
    let found = sp1_workers(&worker);
    let _ = std::fs::remove_dir_all(&dir);
    if installed.is_file() {
        // This Mac has the Metal server installed in `~/.sp1/bin`, which serves the GPU too.
        return;
    }
    assert!(found.iter().all(|w| w.gpu_tag != "metal"), "{found:?}");
    // The worker is still found, as the generic (unexpanded) SP1 entry it was before.
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].gpu_tag, "generic");
    assert_eq!(found[0].device_index, None);
}

fn dirs_home() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
}
