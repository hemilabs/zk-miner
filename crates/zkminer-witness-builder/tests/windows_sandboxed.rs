//! Windows: the runner binary in its AppContainer refuses to run a builder unless its job is the
//! one the miner makes for it (`zkminer-witness-host`'s `run_builder`: a memory cap, the runner
//! alone in it). The run in that job is `zkminer-witness-host`'s `windows_builder_e2e`.
#![cfg(windows)]

use std::io::Read;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::time::Duration;

use zkminer_witness::ipc::{decode_summary_pipe, exit};
use zkminer_witness_winsandbox::{
    grant_program_once, spawn_with_stderr, wait_or_kill, Limits, Role,
};

const RUNNER: &str = env!("CARGO_BIN_EXE_zkminer-witness-builder");

/// In its AppContainer but in a job with no memory cap (not as the miner starts it), the runner
/// refuses before it reads its module, as it does outside an AppContainer: the reason in its log,
/// INTERNAL in its summary and as its exit status.
#[test]
fn the_runner_refuses_to_run_outside_a_confining_job() {
    grant_program_once(Path::new(RUNNER), Role::BuilderRunner).unwrap();
    // W, SUMMARY, BROKER, MODULE, CONTEXT, LOG, as the miner passes them.
    let (_w_read, w_write) = std::io::pipe().unwrap();
    let (mut summary_read, summary_write) = std::io::pipe().unwrap();
    let (_broker_ours, broker_theirs) = std::io::pipe().unwrap();
    let (module_read, _module_write) = std::io::pipe().unwrap();
    let (context_read, _context_write) = std::io::pipe().unwrap();
    let (mut log_read, log_write) = std::io::pipe().unwrap();
    let child = spawn_with_stderr(
        Path::new(RUNNER),
        Role::BuilderRunner,
        Limits {
            memory_bytes: None,
            active_processes: 1,
            cpu_weight: None,
        },
        &[
            w_write.as_raw_handle(),
            summary_write.as_raw_handle(),
            broker_theirs.as_raw_handle(),
            module_read.as_raw_handle(),
            context_read.as_raw_handle(),
            log_write.as_raw_handle(),
        ],
        Some(log_write.as_raw_handle()),
        |h| {
            let list = h
                .iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join(",");
            vec!["--handles".into(), list.into()]
        },
    )
    .unwrap();
    drop((
        w_write,
        summary_write,
        broker_theirs,
        module_read,
        context_read,
        log_write,
    ));
    let code = wait_or_kill(&child, Duration::from_secs(30)).unwrap();
    let mut log = String::new();
    let _ = log_read.read_to_string(&mut log);
    let mut summary = Vec::new();
    let _ = summary_read.read_to_end(&mut summary);
    assert_eq!(code, Some(exit::INTERNAL as u32), "{log}");
    assert!(
        log.contains("not confined by the runner's job") && log.contains("no memory limit"),
        "{log}"
    );
    let (started, summary) = decode_summary_pipe(&summary);
    assert!(!started, "{log}");
    assert_eq!(summary.map(|s| s.exit_code), Some(exit::INTERNAL), "{log}");
}
