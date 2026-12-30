//! The sandbox's self-test, for real: the probe inside each role's AppContainer, job and mitigations.
#![cfg(windows)]

use std::path::Path;

use zkminer_witness_winsandbox::{self_test, self_test_role, Role, Secrets};

/// A fresh directory of this test's in the user's temp directory, removed when dropped.
struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "zkminer-winsandbox-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Files of this user's in a fresh directory, as the miner's own are: no sandbox may read them.
fn secrets(dir: &Path) -> Secrets {
    let file = |name: &str| {
        let p = dir.join(name);
        std::fs::write(&p, b"not for the sandbox").unwrap();
        p
    };
    Secrets {
        miner: vec![file("config.toml"), file("prover.key")],
        broker: vec![file("broker.toml")],
    }
}

#[test]
fn every_role_passes_the_self_test() {
    let probe = Path::new(env!("CARGO_BIN_EXE_zkminer-witness-winsandbox-probe"));
    let dir = TempDir::new("selftest");
    let secrets = secrets(dir.path());
    let reports = self_test(probe, &secrets).expect("the self-test ran");
    let mut failed = Vec::new();
    for r in &reports {
        for c in &r.checks {
            println!(
                "{:?} {:<28} {:<5} {}",
                r.role,
                c.name,
                if c.ok { "ok" } else { "FAIL" },
                c.observed
            );
            if !c.ok {
                failed.push(format!("{:?} {}: {}", r.role, c.name, c.observed));
            }
        }
    }
    assert_eq!(reports.len(), Role::ALL.len());
    assert!(failed.is_empty(), "{failed:#?}");
    // Each role was refused each of its secrets: the broker the miner's only (it reads its own).
    for r in &reports {
        let refused = r
            .checks
            .iter()
            .filter(|c| c.name == "secret_unreadable")
            .count();
        let want = if r.role == Role::Broker { 2 } else { 3 };
        assert_eq!(refused, want, "{:?}", r.role);
    }
}

/// A secret whose access list grants every AppContainer read (as a file under `C:\Program Files`
/// inherits) is read from the sandbox, whatever its label: the self-test fails, naming the file.
#[test]
fn a_secret_every_appcontainer_may_read_fails_the_self_test() {
    let probe = Path::new(env!("CARGO_BIN_EXE_zkminer-witness-winsandbox-probe"));
    let dir = TempDir::new("readable-secret");
    // What `C:\\Program Files` hands down: read for ALL APPLICATION PACKAGES (S-1-15-2-1), ALL
    // RESTRICTED APPLICATION PACKAGES (S-1-15-2-2) and Users, inherited by what the directory holds.
    let granted = std::process::Command::new("icacls")
        .arg(dir.path())
        .args([
            "/grant",
            "*S-1-15-2-1:(OI)(CI)(R)",
            "*S-1-15-2-2:(OI)(CI)(R)",
            "*S-1-5-32-545:(OI)(CI)(R)",
        ])
        .output()
        .unwrap();
    assert!(granted.status.success(), "{granted:?}");
    let secrets = secrets(dir.path());
    let report = self_test_role(Role::BuilderRunner, probe, &secrets).expect("the self-test ran");
    let read: Vec<_> = report
        .failures()
        .into_iter()
        .filter(|c| c.name == "secret_unreadable")
        .collect();
    assert_eq!(read.len(), 3, "{:#?}", report.checks);
    for c in &read {
        assert!(
            c.observed.contains("a sandboxed process can read it"),
            "{}",
            c.observed
        );
    }
    assert!(
        read[0].observed.contains("config.toml"),
        "{}",
        read[0].observed
    );
    assert!(!report.passed());
    // The command the failure prints, run as it is printed: the self-test then passes, and the
    // file no longer grants anyone but this account, SYSTEM and Administrators.
    for file in secrets.miner.iter().chain(&secrets.broker) {
        let command = zkminer_witness_winsandbox::private_acl_command(file);
        assert!(
            read.iter().any(|c| c.observed.contains(&command)),
            "{command}"
        );
        let ran = {
            // As an operator pastes it: cmd reads the line itself, quotes and all.
            use std::os::windows::process::CommandExt;
            std::process::Command::new("cmd")
                .arg("/C")
                .raw_arg(&command)
                .output()
                .unwrap()
        };
        assert!(ran.status.success(), "{command}: {ran:?}");
        let acl = {
            use std::os::windows::io::AsRawHandle;
            let f = std::fs::File::open(file).unwrap();
            zkminer_witness_winsandbox::security_sddl(f.as_raw_handle()).unwrap()
        };
        assert!(acl.starts_with("D:P"), "nothing inherited: {acl}");
        for other in [";;;AC)", "S-1-15-2-2", ";;;BU)", ";;;AU)", ";;;WD)"] {
            assert!(!acl.contains(other), "{other} in {acl}");
        }
    }
    let report = self_test_role(Role::BuilderRunner, probe, &secrets).expect("the self-test ran");
    let still: Vec<_> = report
        .failures()
        .into_iter()
        .filter(|c| c.name == "secret_unreadable")
        .collect();
    assert!(still.is_empty(), "{still:#?}");
}

/// The loopback TCP listeners this process holds, by port (`GetExtendedTcpTable`, the table every
/// local process may read, with each socket's owning pid).
fn own_loopback_listeners() -> Vec<u16> {
    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            table: *mut std::ffi::c_void,
            size: *mut u32,
            order: i32,
            family: u32,
            class: i32,
            reserved: u32,
        ) -> u32;
    }
    const AF_INET: u32 = 2;
    const TCP_TABLE_OWNER_PID_LISTENER: i32 = 3;
    let mut buf = vec![0u32; 4096];
    let mut size = (buf.len() * 4) as u32;
    // SAFETY: the buffer and its size are this call's own.
    let rc = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if rc != 0 {
        return Vec::new();
    }
    let loopback = u32::from_ne_bytes([127, 0, 0, 1]);
    let (&n, rows) = buf.split_first().unwrap();
    rows.chunks_exact(6)
        .take(n as usize)
        .filter(|r| r[5] == std::process::id() && r[1] == loopback)
        .map(|r| u16::from_be(r[2] as u16))
        .collect()
}

/// A connection another local process makes to the self-test's loopback listener (any process may
/// reach a loopback port: a Low-integrity worker, another account) is not held against the
/// sandbox; only one from the probe's own socket would be. A stranger here connects to each such
/// listener of this process as soon as it appears, three times: a connection it holds, one it
/// closes at once and one it resets at once (`SO_LINGER` 0).
#[test]
fn a_strangers_connection_to_the_loopback_listener_does_not_fail_the_self_test() {
    use std::os::windows::io::AsRawSocket;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use windows_sys::Win32::Networking::WinSock::{setsockopt, LINGER, SOL_SOCKET, SO_LINGER};

    let probe = Path::new(env!("CARGO_BIN_EXE_zkminer-witness-winsandbox-probe"));
    let stop = Arc::new(AtomicBool::new(false));
    let stranger = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            let mut hit = std::collections::HashSet::new();
            let mut held = Vec::new();
            while !stop.load(Ordering::SeqCst) {
                for port in own_loopback_listeners() {
                    if !hit.insert(port) {
                        continue;
                    }
                    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
                    let timeout = std::time::Duration::from_secs(1);
                    if let Ok(s) = std::net::TcpStream::connect_timeout(&addr, timeout) {
                        held.push(s);
                    }
                    drop(std::net::TcpStream::connect_timeout(&addr, timeout));
                    if let Ok(s) = std::net::TcpStream::connect_timeout(&addr, timeout) {
                        let linger = LINGER {
                            l_onoff: 1,
                            l_linger: 0,
                        };
                        // SAFETY: a socket this thread owns; the option is a LINGER.
                        unsafe {
                            setsockopt(
                                s.as_raw_socket() as usize,
                                SOL_SOCKET,
                                SO_LINGER,
                                (&linger as *const LINGER).cast(),
                                std::mem::size_of::<LINGER>() as i32,
                            )
                        };
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            hit.len()
        })
    };
    let report =
        zkminer_witness_winsandbox::self_test_role(Role::BuilderRunner, probe, &Secrets::default())
            .expect("the self-test ran");
    stop.store(true, Ordering::SeqCst);
    let listeners_hit = stranger.join().unwrap();
    for c in &report.checks {
        println!(
            "{:<28} {:<5} {}",
            c.name,
            if c.ok { "ok" } else { "FAIL" },
            c.observed
        );
    }
    assert!(
        listeners_hit > 0,
        "the stranger found no listener to connect to"
    );
    assert!(report.passed(), "{:#?}", report.failures());
    let listener = report
        .checks
        .iter()
        .find(|c| c.name == "loopback_listener_untouched")
        .unwrap();
    assert!(
        listener.observed.contains("another local process"),
        "{}",
        listener.observed
    );
}

/// A sandboxed process and its thread are created with a descriptor no Low-integrity process can
/// open (a Medium label, no read, write or execute up): with the creator's default, a Low GPU
/// worker of the same user could open it, inject code, and forge what it reports.
#[test]
fn a_sandboxed_process_carries_a_medium_no_up_label() {
    let probe = std::path::PathBuf::from(env!("CARGO_BIN_EXE_zkminer-witness-winsandbox-probe"));
    zkminer_witness_winsandbox::grant_program_once(
        &probe,
        zkminer_witness_winsandbox::Role::BuilderRunner,
    )
    .unwrap();
    let child = zkminer_witness_winsandbox::spawn(
        &probe,
        zkminer_witness_winsandbox::Role::BuilderRunner,
        zkminer_witness_winsandbox::Limits {
            memory_bytes: Some(64 << 20),
            active_processes: 1,
            cpu_weight: None,
        },
        &[],
        |_| Vec::new(),
    )
    .unwrap();
    let sddl = zkminer_witness_winsandbox::security_sddl(child.process_handle()).unwrap();
    // This test runs as the miner's user at Medium, as any other program of the user's does: it
    // may open the process to wait for it, never to duplicate a handle into it (which would hand
    // it the process's own handle to itself, with every right).
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut core::ffi::c_void;
        fn CloseHandle(h: *mut core::ffi::c_void) -> i32;
        fn GetLastError() -> u32;
    }
    let open = |access: u32| {
        // SAFETY: plain FFI; a handle opened here is closed at once.
        unsafe {
            let h = OpenProcess(access, 0, child.pid());
            if h.is_null() {
                return Err(GetLastError());
            }
            CloseHandle(h);
            Ok(())
        }
    };
    let (wait, dup) = (open(0x0010_0000), open(0x0040));
    let _ = child.kill();
    assert!(sddl.contains("S:(ML;;NWNRNX;;;ME)"), "{sddl}");
    assert!(sddl.contains("D:P"), "protected DACL: {sddl}");
    // The owner may only see, wait for and end it; nobody else but SYSTEM is named.
    assert!(sddl.contains("(A;;0x101001;;;OW)"), "{sddl}");
    assert!(
        !sddl.contains(";;;WD)") && !sddl.contains(";;;AU)"),
        "{sddl}"
    );
    assert_eq!(wait, Ok(()), "SYNCHRONIZE by pid");
    assert_eq!(dup, Err(5), "PROCESS_DUP_HANDLE by pid");
}

/// The probe in the builder runner's sandbox under a memory cap of `cap`, told to commit
/// `sections` bytes in pagefile-backed sections and hold them for `hold_ms`: the child, and a
/// reader of what it prints.
fn probe_with_sections(
    cap: u64,
    sections: u64,
    hold_ms: u64,
) -> (
    zkminer_witness_winsandbox::SandboxedChild,
    std::thread::JoinHandle<String>,
) {
    use std::io::Read;
    use std::os::windows::io::AsRawHandle;
    use zkminer_witness_winsandbox::{grant_program_once, spawn, Limits};

    let probe = std::path::PathBuf::from(env!("CARGO_BIN_EXE_zkminer-witness-winsandbox-probe"));
    grant_program_once(&probe, Role::BuilderRunner).unwrap();
    let (read, write) = std::io::pipe().unwrap();
    let child = spawn(
        &probe,
        Role::BuilderRunner,
        Limits {
            memory_bytes: Some(cap),
            active_processes: 1,
            cpu_weight: None,
        },
        &[write.as_raw_handle()],
        |h| {
            vec![
                "--out".into(),
                h[0].to_string().into(),
                "--sections".into(),
                sections.to_string().into(),
                "--hold-ms".into(),
                hold_ms.to_string().into(),
            ]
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

/// The job object's memory cap refuses private commit only: a process can create, map and write
/// pagefile-backed sections far past it (2 GiB under a 128 MiB cap, measured), and so take the
/// host's commit. The miner measures what the process has committed, sections included, and ends
/// its job once that is past the cap, reported as the cap's own hit is.
#[test]
fn a_process_that_commits_sections_past_its_cap_is_ended() {
    use zkminer_witness_winsandbox::{wait_or_kill, EXIT_KILLED};
    const CAP: u64 = 48 << 20;

    let started = std::time::Instant::now();
    let (child, reader) = probe_with_sections(CAP, 160 << 20, 20_000);
    let exit = wait_or_kill(&child, std::time::Duration::from_secs(60)).unwrap();
    let took = started.elapsed();
    let said = reader.join().unwrap();
    assert_eq!(
        exit,
        Some(EXIT_KILLED),
        "ended by the miner, not at its own end ({said:?})"
    );
    assert!(
        child.memory_limit_hit(),
        "reported as a memory-limit hit ({said:?})"
    );
    // What it held when it was ended: more than the cap, nearly all of it in sections (the job's
    // own count of it, its private commit, stayed far below the cap).
    let held = child
        .memory_over_cap()
        .expect("ended for what it committed");
    println!("ended after {took:?} holding {held}");
    assert!(held.total() > CAP && held.shared > held.private, "{held}");
    assert!(child.peak_memory() < CAP, "{}", child.peak_memory());
    assert!(child.peak_shared_memory() >= held.shared);
    assert!(!said.contains("allowed"), "{said:?}");
    assert!(
        took < std::time::Duration::from_secs(10),
        "long before the probe let go of them: {took:?}"
    );
}

/// Sections within the cap are left alone: the probe holds 16 MiB of them under a 256 MiB cap
/// and ends on its own, with no memory-limit hit.
#[test]
fn sections_within_the_cap_are_left_alone() {
    use zkminer_witness_winsandbox::wait_or_kill;

    let (child, reader) = probe_with_sections(256 << 20, 16 << 20, 400);
    let exit = wait_or_kill(&child, std::time::Duration::from_secs(60)).unwrap();
    let said = reader.join().unwrap();
    assert_eq!(exit, Some(0), "{said:?}");
    assert!(said.contains("sections allowed 16777216 bytes"), "{said:?}");
    assert!(!child.memory_limit_hit());
    assert_eq!(child.memory_over_cap(), None);
}
