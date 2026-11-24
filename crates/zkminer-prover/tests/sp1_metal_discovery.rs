//! SP1 on the Apple GPU, from discovery (SP1 Metal port ZS1, Z12/Z13): an SP1 worker with the Metal
//! build of the server shipped beside it is expanded onto the Mac's GPU, as a `metal` worker on
//! device 0; without that server it is not (nothing downloads the Metal build).
//!
//! The kill switch (SP1 Metal port KS1) comes first: while SP1 on Metal is off (the default, D5),
//! the worker stays the generic entry even with the Metal server beside it.
//!
//! macOS only: discovery finds an Apple GPU only there (`system_profiler`), and runs it for real.
#![cfg(target_os = "macos")]

use std::collections::HashMap;
use std::path::PathBuf;

use zkminer_prover::discovery::{
    discover_workers, set_sp1_metal_config, sp1_metal_switch, sp1_server_name,
    SP1_METAL_SERVER_NAME,
};

/// The switch is process-wide (the config's value and the environment): one test at a time.
fn switch_lock() -> std::sync::MutexGuard<'static, ()> {
    static L: std::sync::Mutex<()> = std::sync::Mutex::new(());
    L.lock().unwrap_or_else(|e| e.into_inner())
}

/// Runs `f` with the config saying `config` and `ZKMINER_SP1_METAL` set to `env`, then restores both.
fn with_switch<T>(config: Option<bool>, env: Option<&str>, f: impl FnOnce() -> T) -> T {
    let _g = switch_lock();
    let key = zkminer_prover_protocol::SP1_METAL_ENV;
    let saved = std::env::var_os(key);
    match env {
        Some(v) => std::env::set_var(key, v),
        None => std::env::remove_var(key),
    }
    set_sp1_metal_config(config);
    let out = f();
    set_sp1_metal_config(None);
    match saved {
        Some(v) => std::env::set_var(key, v),
        None => std::env::remove_var(key),
    }
    out
}

/// A release dir with the worker and the Metal server beside it.
fn release_with_metal_server(tag: &str) -> (PathBuf, PathBuf) {
    let dir = release_dir(tag);
    let worker = dir.join("zkminer-prove-sp1");
    std::fs::write(&worker, b"x").unwrap();
    std::fs::write(dir.join(SP1_METAL_SERVER_NAME), b"x").unwrap();
    (dir, worker)
}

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
    let (dir, worker) = release_with_metal_server("with");
    assert_eq!(sp1_server_name("metal"), Some(SP1_METAL_SERVER_NAME));

    // Turned on in the config (the environment does not say).
    let found = with_switch(Some(true), None, || {
        assert!(sp1_metal_switch().enabled);
        sp1_workers(&worker)
    });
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

/// The kill switch off, from each place it can say so: the default (D5), the config, the
/// environment over a config that says on, and a value that is neither on nor off. With the Metal
/// server beside it, the worker still stays the generic entry, whose handshake then declines.
#[test]
fn the_kill_switch_keeps_sp1_off_the_apple_gpu() {
    if std::env::var_os("ZKMINER_SP1_SERVER_INSTALL").is_some() {
        return;
    }
    let (dir, worker) = release_with_metal_server("off");
    let cases = [
        (None, None),
        (Some(false), None),
        (Some(true), Some("0")),
        (Some(true), Some("perhaps")),
        (None, Some("false")),
    ];
    let mut results = Vec::new();
    for (config, env) in cases {
        results.push(with_switch(config, env, || {
            (config, env, sp1_metal_switch(), sp1_workers(&worker))
        }));
    }
    // And the environment turns it on over a config that says off.
    let on = with_switch(Some(false), Some("1"), || sp1_workers(&worker));
    let _ = std::fs::remove_dir_all(&dir);
    for (config, env, switch, found) in results {
        assert!(!switch.enabled, "{config:?} {env:?}: {switch:?}");
        assert_eq!(found.len(), 1, "{config:?} {env:?}: {found:?}");
        assert_eq!(found[0].gpu_tag, "generic", "{config:?} {env:?}: {found:?}");
        assert_eq!(found[0].device_index, None);
    }
    if cfg!(target_arch = "aarch64") {
        assert_eq!(on.len(), 1, "{on:?}");
        assert_eq!(on[0].gpu_tag, "metal", "{on:?}");
    }
}

#[test]
fn without_the_metal_server_sp1_stays_off_the_apple_gpu() {
    let dir = release_dir("without");
    let worker = dir.join("zkminer-prove-sp1");
    std::fs::write(&worker, b"x").unwrap();
    // Only the CUDA build beside it, which cannot run on a Mac.
    std::fs::write(dir.join("sp1-gpu-server"), b"x").unwrap();
    let installed = dirs_home().join(".sp1/bin").join(SP1_METAL_SERVER_NAME);
    // With the switch on, so that only the missing server keeps SP1 off the GPU.
    let found = with_switch(Some(true), None, || sp1_workers(&worker));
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
