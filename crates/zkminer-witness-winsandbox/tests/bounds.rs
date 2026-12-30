//! The sandbox's bounds besides its memory cap, for real: the probe in the builder runner's sandbox
//! holding more handles or running more threads than its role may (some of them made closed to the
//! miner), or holding kernel pool past its cap, is ended by the miner's watch and reads as a
//! memory-limit hit; an honest run stays far inside every bound; and every job gets a CPU weight
//! and holds the process's priority class.
#![cfg(windows)]

use std::io::Read;
use std::os::windows::io::AsRawHandle;
use std::time::{Duration, Instant};

use zkminer_witness_winsandbox::{
    grant_program_once, spawn, wait_or_kill, Limits, Role, SandboxedChild, WatchEnd, EXIT_KILLED,
};

/// The probe in `role`'s sandbox under a memory cap of `cap` and CPU weight `cpu_weight`, with
/// `args` after its output handle: the child, and a reader of what it prints.
fn probe(
    role: Role,
    cap: u64,
    cpu_weight: Option<u32>,
    args: &[String],
) -> (SandboxedChild, std::thread::JoinHandle<String>) {
    let probe = std::path::PathBuf::from(env!("CARGO_BIN_EXE_zkminer-witness-winsandbox-probe"));
    grant_program_once(&probe, role).unwrap();
    let (read, write) = std::io::pipe().unwrap();
    let args = args.to_vec();
    let child = spawn(
        &probe,
        role,
        Limits {
            memory_bytes: Some(cap),
            active_processes: 1,
            cpu_weight,
        },
        &[write.as_raw_handle()],
        move |h| {
            let mut a: Vec<std::ffi::OsString> = vec!["--out".into(), h[0].to_string().into()];
            a.extend(args.into_iter().map(Into::into));
            a
        },
    )
    .unwrap();
    drop(write);
    let reader = std::thread::spawn(move || {
        let mut read = read;
        let mut s = String::new();
        let _ = read.read_to_string(&mut s);
        s
    });
    (child, reader)
}

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

/// Runs the probe with `a` in the runner's sandbox (256 MiB cap) until it ends: why the watch ended
/// it, how long that took, and what it printed.
fn ended_by_watch(a: &[&str]) -> (Option<WatchEnd>, Duration, String) {
    let started = Instant::now();
    let (child, reader) = probe(Role::BuilderRunner, 256 << 20, None, &args(a));
    let exit = wait_or_kill(&child, Duration::from_secs(60)).unwrap();
    let took = started.elapsed();
    let said = reader.join().unwrap();
    let why = child.ended_by_watch();
    if why.is_some() {
        assert_eq!(exit, Some(EXIT_KILLED), "ended by the miner ({said:?})");
        assert!(child.memory_limit_hit(), "read as a memory-limit hit");
        assert_eq!(child.memory_over_cap(), None, "not for memory ({why:?})");
    }
    (why, took, said)
}

/// A process holding more handles than its role may (each could carry an object name of up to
/// 64 KiB, charged to no quota) is ended within a look or two.
#[test]
fn a_process_holding_too_many_handles_is_ended() {
    let bound = Role::BuilderRunner.max_handles();
    let n = (bound + 512).to_string();
    let (why, took, said) = ended_by_watch(&["--handles", &n, "--hold-ms", "20000"]);
    match why {
        Some(WatchEnd::Handles { handles, bound: b }) => {
            assert_eq!(b, bound);
            assert!(handles > bound, "{handles}");
        }
        other => panic!("not ended for its handles: {other:?} ({said:?})"),
    }
    assert!(!said.contains("allowed"), "{said:?}");
    assert!(took < Duration::from_secs(10), "{took:?}");
}

/// A process running more threads than its role may is ended within a look or two.
#[test]
fn a_process_running_too_many_threads_is_ended() {
    let bound = Role::BuilderRunner.max_threads();
    let n = (bound + 8).to_string();
    let (why, took, said) = ended_by_watch(&["--threads", &n, "--hold-ms", "20000"]);
    match why {
        Some(WatchEnd::Threads { threads, bound: b }) => {
            assert_eq!(b, bound);
            assert!(threads > bound, "{threads}");
        }
        other => panic!("not ended for its threads: {other:?} ({said:?})"),
    }
    assert!(took < Duration::from_secs(10), "{took:?}");
}

/// Threads a process made closed to the miner, which the miner cannot open to count, are counted in
/// the system's process list: the process is ended for them too, within about a second.
#[test]
fn threads_closed_to_the_miner_are_counted_too() {
    let bound = Role::BuilderRunner.max_threads();
    let n = (bound + 8).to_string();
    let (why, took, said) = ended_by_watch(&["--threads", &n, "--hidden", "--hold-ms", "20000"]);
    match why {
        Some(WatchEnd::Threads { threads, .. }) => assert!(threads > bound, "{threads}"),
        other => panic!("not ended for its hidden threads: {other:?} ({said:?})"),
    }
    assert!(
        took < zkminer_witness_winsandbox::THREAD_CENSUS_EVERY * 5,
        "{took:?}"
    );
}

/// Kernel pool charged to the process counts against its cap with its commit: one completion port
/// holding packets nobody takes (one handle, little commit) is ended once its pool is past the
/// cap, where the job's own cap refuses nothing.
#[test]
fn kernel_pool_counts_against_the_cap() {
    const CAP: u64 = 64 << 20;
    let started = Instant::now();
    let (child, reader) = probe(
        Role::BuilderRunner,
        CAP,
        None,
        &args(&["--port-packets", "2000000", "--hold-ms", "20000"]),
    );
    let exit = wait_or_kill(&child, Duration::from_secs(60)).unwrap();
    let took = started.elapsed();
    let said = reader.join().unwrap();
    assert_eq!(exit, Some(EXIT_KILLED), "ended by the miner ({said:?})");
    assert!(child.memory_limit_hit());
    let held = child.memory_over_cap().expect("ended for what it held");
    println!("ended after {took:?} holding {held}");
    assert!(held.total() > CAP, "{held}");
    assert!(
        held.pool > held.private && held.pool > held.shared,
        "{held}"
    );
    assert!(
        child.peak_memory() < CAP,
        "the job's own count: {}",
        child.peak_memory()
    );
    assert!(took < Duration::from_secs(20), "{took:?}");
}

/// An honest run (16 MiB of sections, held for half a second) stays far inside its role's bounds,
/// and is left alone.
#[test]
fn an_honest_run_stays_far_inside_its_bounds() {
    for role in Role::ALL {
        let (child, reader) = probe(
            role,
            256 << 20,
            None,
            &args(&["--sections", "16777216", "--hold-ms", "500"]),
        );
        let exit = wait_or_kill(&child, Duration::from_secs(60)).unwrap();
        let said = reader.join().unwrap();
        assert_eq!(exit, Some(0), "{role:?}: {said:?}");
        let (threads, handles) = child.peak_threads_and_handles();
        println!("{role:?}: at most {threads} threads and {handles} handles");
        assert!(
            threads > 0 && threads * 2 <= role.max_threads(),
            "{role:?}: {threads}"
        );
        assert!(
            handles > 0 && handles * 4 <= role.max_handles(),
            "{role:?}: {handles}"
        );
        assert_eq!(child.ended_by_watch(), None, "{role:?}");
        assert!(!child.memory_limit_hit(), "{role:?}");
    }
}

/// Every job gets a CPU weight (the default where the caller names none) and holds the process's
/// priority class, which the process then cannot raise; and the probe cannot write its
/// AppContainer's registry storage.
#[test]
fn every_job_gets_a_cpu_weight_and_a_fixed_priority_class() {
    for (role, weight, want) in [
        (
            Role::BuilderRunner,
            None,
            zkminer_witness_winsandbox::DEFAULT_CPU_WEIGHT,
        ),
        (Role::Broker, Some(2), 2),
        (Role::ExecuteWorker, Some(7), 7),
    ] {
        let (child, reader) = probe(role, 256 << 20, weight, &[]);
        let exit = wait_or_kill(&child, Duration::from_secs(60)).unwrap();
        let said = reader.join().unwrap();
        assert_eq!(exit, Some(0), "{role:?}: {said:?}");
        let line = |name: &str| {
            said.lines()
                .find(|l| l.split_whitespace().next() == Some(name))
                .unwrap_or_else(|| panic!("{role:?}: no {name} line in {said:?}"))
                .to_string()
        };
        assert_eq!(
            line("cpu_weight"),
            format!("cpu_weight yes weight={want}"),
            "{role:?}"
        );
        // This test runs at normal priority: so does the probe, and raising it is ignored.
        assert_eq!(
            line("priority_fixed"),
            "priority_fixed yes class=0x20",
            "{role:?}"
        );
        assert_eq!(
            line("container_registry_write"),
            "container_registry_write denied err=5",
            "{role:?}"
        );
        assert_eq!(child.ended_by_watch(), None, "{role:?}");
    }
}
