//! `zkminer-witness-builder`: runs one WASM witness builder inside the witness sandbox. See
//! [`zkminer_witness_builder::cli`] for the argv and fd (Windows: handle) contract.

use std::time::Instant;

#[cfg(unix)]
fn main() {
    use std::fs::File;
    use std::io::Write;
    use std::mem::ManuallyDrop;
    use std::os::fd::FromRawFd;

    use zkminer_witness::abi;
    use zkminer_witness::ipc::{exit, BuilderSummary};
    use zkminer_witness_builder::{main_with_fds, RunnerFds};
    use zkminer_witness_sandbox::{restrict_self, Profile};

    // The build handshake before anything else: it reads nothing and runs no builder, so none of
    // the lock-down below is needed for it (the miner asks it outside the sandbox).
    let argv: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if let Some(code) = zkminer_witness_builder::answer_build(&argv, &mut std::io::stdout()) {
        std::process::exit(code);
    }
    // The wall clock starts here: compilation counts against it.
    let process_start = Instant::now();
    // First, while the process still has one thread and has read nothing untrusted. There is no way
    // to skip this for a run (only the build handshake above comes before it).
    if let Err(e) = restrict_self(&Profile::BuilderRunner) {
        // SAFETY: fds 2 and 4 were placed by the miner; ManuallyDrop leaves them open for exit.
        let (mut log, mut summary) = unsafe {
            (
                ManuallyDrop::new(File::from_raw_fd(abi::fd::LOG)),
                ManuallyDrop::new(File::from_raw_fd(abi::fd::SUMMARY)),
            )
        };
        let _ = writeln!(log, "[runner] sandbox: {e}");
        let _ = summary.write_all(
            &BuilderSummary {
                exit_code: exit::INTERNAL,
                ..Default::default()
            }
            .encode(),
        );
        std::process::exit(exit::INTERNAL);
    }
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    // SAFETY: the miner placed fds 2–7 and nothing else in this process owns them.
    let fds = unsafe { RunnerFds::from_standard_fds() };
    std::process::exit(main_with_fds(&args, fds, process_start));
}

/// On Windows the sandbox (an AppContainer of its own holding only its role's capability (no network), a job object and process
/// mitigations) is applied by the miner when it creates this process, before its first instruction:
/// there is nothing to restrict here, but the runner refuses to run a builder outside it, as the
/// broker does: a runner started any other way would give a requester's module the user's files
/// and network. `ZKMINER_RUNNER_UNSANDBOXED_TESTS=1` lifts the check for tests that run the binary
/// directly (a sandboxed process never sees it: its environment is SystemRoot and LOCALAPPDATA).
#[cfg(windows)]
fn main() {
    // First: libraries loaded by name come from beside this binary or System32 only, never from
    // its current directory or `PATH` (`zkminer_prover_protocol::trust::restrict_library_search`),
    // as in the miner and the GPU workers.
    if let Err(e) = zkminer_prover_protocol::trust::restrict_library_search() {
        eprintln!(
            "zkminer-witness-builder: the library search could not be limited to System32 ({e})"
        );
    }
    use std::fs::File;
    use std::io::Write;

    use zkminer_witness::ipc::{exit, BuilderSummary};
    use zkminer_witness_builder::{main_with_fds, split_handles, RunnerFds};

    // The build handshake before anything else: it reads nothing and runs no builder, so none of
    // the lock-down below is needed for it (the miner asks it outside the sandbox).
    let argv: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if let Some(code) = zkminer_witness_builder::answer_build(&argv, &mut std::io::stdout()) {
        std::process::exit(code);
    }
    let process_start = Instant::now();
    // Its threads, those running and those to come, closed to every other process of the user: a
    // GPU worker at Low, or another job's sandboxed process (each has an AppContainer of its own)
    // (`zkminer_prover_protocol::threads`). Without that, no runner.
    if zkminer_prover_protocol::threads::keep_threads_locked(std::time::Duration::from_secs(1))
        .is_err()
    {
        std::process::exit(exit::INTERNAL);
    }
    // Every object it creates from now on (the loader's own threads included) closed to the GPU
    // workers from its creation (`zkminer_prover_protocol::logon::narrow_default_dacl`).
    if zkminer_prover_protocol::logon::narrow_default_dacl().is_err() {
        std::process::exit(exit::INTERNAL);
    }
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let Some((handles, rest)) = split_handles(&args) else {
        // No channels to report on: the exit status is the only signal.
        std::process::exit(exit::INTERNAL);
    };
    // SAFETY: the miner passed these six handles to this process for this purpose only.
    let fds = unsafe { RunnerFds::from_handles(handles) };
    let unsandboxed_ok =
        std::env::var_os("ZKMINER_RUNNER_UNSANDBOXED_TESTS").is_some_and(|v| v == "1");
    // In an AppContainer, and in the job the miner made for it (a memory cap, and no process
    // beside it): an AppContainer process started some other way would run a builder with neither.
    let sandbox = if unsandboxed_ok {
        Ok(())
    } else if !zkminer_witness_winsandbox::in_app_container() {
        Err("not in an AppContainer".to_string())
    } else {
        zkminer_witness_winsandbox::in_confining_job()
            .map_err(|why| format!("not confined by the runner's job ({why})"))
    };
    if let Err(why) = sandbox {
        let RunnerFds { summary, log, .. } = fds;
        let _ = writeln!(
            File::from(log),
            "[runner] sandbox: {why}; refusing to run a builder"
        );
        let _ = File::from(summary).write_all(
            &BuilderSummary {
                exit_code: exit::INTERNAL,
                ..Default::default()
            }
            .encode(),
        );
        std::process::exit(exit::INTERNAL);
    }
    std::process::exit(main_with_fds(rest, fds, process_start));
}
