//! Windows: the witness broker's config and key files, given the DACL that keeps Low workers out of
//! them (`zkminer_prover::windows_sandbox::protect_broker_files`: a label would keep the broker out
//! too, at Low in its AppContainer), are still read by the broker's role in its sandbox, and by the
//! miner. The probe, in `Role::Broker`'s AppContainer, reads such a file; a plain one of the
//! user's it cannot.
//!
//! The probe is not built by this test: build it into the same target dir first:
//!
//! ```text
//! cargo build -p zkminer-witness-winsandbox --bins
//! ```
#![cfg(windows)]

use std::io::Read;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::time::Duration;

use zkminer_prover::windows_sandbox::{broker_files_exposed, protect_broker_files};
use zkminer_witness_winsandbox as ws;

/// `<target>/debug/zkminer-witness-winsandbox-probe.exe`, beside this test's own directory.
fn probe() -> PathBuf {
    let target = std::env::current_exe()
        .unwrap()
        .ancestors()
        .nth(3)
        .unwrap()
        .to_path_buf();
    let p = target
        .join("debug")
        .join("zkminer-witness-winsandbox-probe.exe");
    assert!(
        p.is_file(),
        "{} is missing: build it first with `cargo build -p zkminer-witness-winsandbox --bins \
         --target-dir {}`",
        p.display(),
        target.display()
    );
    p
}

/// What the probe in the broker's sandbox says of reading `file` (`allowed`, or `denied err=<n>`).
fn broker_reads(probe: &Path, file: &Path) -> String {
    let (mut read, write) = std::io::pipe().unwrap();
    let write = OwnedHandle::from(write);
    let child = ws::spawn(
        probe,
        ws::Role::Broker,
        ws::Limits {
            memory_bytes: Some(256 << 20),
            active_processes: 1,
            cpu_weight: None,
        },
        &[write.as_raw_handle()],
        |h| {
            vec![
                "--out".into(),
                h[0].to_string().into(),
                "--user-file".into(),
                file.as_os_str().to_owned(),
            ]
        },
    )
    .unwrap();
    drop(write);
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = read.read_to_string(&mut s);
        s
    });
    ws::wait_or_kill(&child, Duration::from_secs(60)).unwrap();
    let out = reader.join().unwrap();
    out.lines()
        .find_map(|l| l.strip_prefix("user_file_read "))
        .unwrap_or("missing")
        .to_string()
}

#[test]
fn the_broker_reads_its_files_through_the_dacl_that_keeps_low_workers_out() {
    let probe = probe();
    ws::grant_program_once(&probe, ws::Role::Broker).unwrap();
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let key = dir.path().join("rpc.key");
    let plain = dir.path().join("plain.key");
    std::fs::write(&key, b"not-a-real-key\n").unwrap();
    std::fs::write(&plain, b"not-a-real-key\n").unwrap();

    assert!(broker_reads(&probe, &plain).starts_with("denied"));
    protect_broker_files(std::slice::from_ref(&key)).unwrap();
    assert!(broker_files_exposed(std::slice::from_ref(&key)).is_empty());
    assert_eq!(broker_reads(&probe, &key), "allowed");
    assert_eq!(std::fs::read(&key).unwrap(), b"not-a-real-key\n");
}
