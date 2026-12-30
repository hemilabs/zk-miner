//! What the real worker does when its `sp1-gpu-server` misbehaves, with a stand-in for the server.
//!
//! No GPU. This binary is also the server: the worker starts it from `~/.sp1/bin`, under a server's
//! name, and `FAKE_SERVER_MODE` makes it speak the server's wire format and fail in a chosen way.
//!
//!   cargo test --release -p zkminer-prove-sp1 --test server_faults [-- <substring of a scenario>]
//!
//! In release: the benchmark scenarios execute every guest, and a debug build of the executor takes
//! minutes over that.
//!
//! The worker's reaper kills ANY orphaned `sp1-gpu-server` on the machine, which is what it is for, so
//! do not run this while a server you care about has lost its worker.
//!
//! `-- --gpu` instead runs the one scenario a stand-in cannot, on a real server and card: forcing key
//! evictions, then checking that real proofs carry their own input's journal. `HOME` must hold the
//! server and Groth16 artifacts, or set `SP1_GROTH16_CIRCUIT_PATH`.

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use zkminer_prover_protocol::types::{ErrorKind, WORKER_EXIT_SERVER_LOST};
use zkminer_prover_protocol::{
    read_message, write_message, WorkerCommand, WorkerResponse, PROTOCOL_VERSION,
};

const WORKER: &str = env!("CARGO_BIN_EXE_zkminer-prove-sp1");
/// A card number nothing else uses, so the sockets here cannot be anyone's.
const DEVICE: u32 = 6;
const CUDA_SERVER: &str = "sp1-gpu-server";
const HIP_SERVER: &str = "sp1-gpu-server-hip";

// ---- The stand-in server ----

/// The server's `Response`, by position: bincode encodes an enum as its index.
const RESPONSE_OK: u32 = 0;
const RESPONSE_INTERNAL_ERROR: u32 = 4;

fn fake_server(mode: &str) {
    if std::env::args().any(|a| a == "--version") {
        println!("{}", sp1_primitives::SP1_CRATE_VERSION);
        return;
    }
    if std::env::args().any(|a| a == "--capabilities") {
        // A server older than the flag refuses it, as clap does.
        if mode == "old" {
            eprintln!("error: unexpected argument '--capabilities' found");
            std::process::exit(2);
        }
        println!("fd-shared-memory");
        // One built before its socket's directory came from its worker lists only the above.
        if mode != "stale" {
            println!("socket-from-env");
        }
        return;
    }
    if mode.starts_with("probe-shm:") {
        probe_dev_shm();
    }
    let name = std::env::var("SP1_GPU_SERVER_NAME").unwrap_or_default();
    let base = if name.is_empty() { "sp1-cuda" } else { &name };
    let device = std::env::var("CUDA_VISIBLE_DEVICES").expect("the SDK sets this");
    // Where a real server listens: in the directory its worker names for it, else in `/tmp`.
    let dir = std::env::var("SP1_GPU_SERVER_SOCKET_DIR")
        .ok()
        .filter(|dir| !dir.is_empty())
        .unwrap_or_else(|| "/tmp".to_string());
    let path = format!("{dir}/{base}-{device}.sock");
    // About as long as a real one takes, which is what lets a client beat it to the socket.
    std::thread::sleep(Duration::from_millis(450));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).expect("bind");
    if let Ok(log) = std::env::var("FAKE_SERVER_LOG") {
        std::fs::write(log, "reached\n").unwrap_or_default();
    }
    for stream in listener.incoming() {
        let mut stream = stream.expect("accept");
        loop {
            let mut len = [0u8; 4];
            if stream.read_exact(&mut len).is_err() {
                break;
            }
            let mut request = vec![0u8; u32::from_le_bytes(len) as usize];
            if stream.read_exact(&mut request).is_err() {
                break;
            }
            let mut reply = Vec::new();
            match mode.split_once(':').unwrap_or((mode, "")) {
                ("err" | "probe-shm", text) => {
                    reply.extend(RESPONSE_INTERNAL_ERROR.to_le_bytes());
                    reply.extend((text.len() as u64).to_le_bytes());
                    reply.extend(text.as_bytes());
                }
                ("ok", _) => reply.extend(RESPONSE_OK.to_le_bytes()),
                ("close", _) => break,
                ("die", _) => unsafe {
                    libc::kill(libc::getpid(), libc::SIGKILL);
                },
                (other, _) => panic!("unknown mode {other}"),
            }
            let _ = stream.write_all(&(reply.len() as u32).to_le_bytes());
            let _ = stream.write_all(&reply);
        }
    }
}

/// From inside the stand-in, which the worker's shim runs confined as it runs a real server: what
/// each way into `/dev/shm` answers, and each way to another process's descriptors (where SP1's
/// executor now keeps the memory it shares), a `<what> <errno>` line each (0 where it worked), into
/// `FAKE_SERVER_SHM_PROBE`. `FAKE_SHM_VICTIM` is a file in `/dev/shm` that the test made.
fn probe_dev_shm() {
    use std::ffi::CString;
    let errno = || std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
    let victim = std::env::var("FAKE_SHM_VICTIM").expect("FAKE_SHM_VICTIM");
    let tag = format!("zkminer-server-faults-{}", std::process::id());
    let open = |path: &str, flags: libc::c_int| {
        let path = CString::new(path).unwrap();
        // SAFETY: a NUL-terminated path; the descriptor is closed at once.
        let fd = unsafe { libc::open(path.as_ptr(), flags | libc::O_CLOEXEC, 0o600) };
        if fd < 0 {
            return errno();
        }
        unsafe { libc::close(fd) };
        0
    };
    let mut lines = vec![
        format!(
            "create {}",
            open(
                &format!("/dev/shm/{tag}-new"),
                libc::O_CREAT | libc::O_EXCL | libc::O_RDWR
            )
        ),
        format!("read_existing {}", open(&victim, libc::O_RDONLY)),
        format!("write_existing {}", open(&victim, libc::O_RDWR)),
    ];
    let shm = CString::new(format!("/{tag}-shm")).unwrap();
    // SAFETY: a NUL-terminated name; the descriptor is closed at once.
    let fd = unsafe { libc::shm_open(shm.as_ptr(), libc::O_CREAT | libc::O_RDWR, 0o600) };
    lines.push(format!("shm_open {}", if fd < 0 { errno() } else { 0 }));
    if fd >= 0 {
        unsafe { libc::close(fd) };
    }
    let sem = CString::new(format!("/{tag}-sem")).unwrap();
    // SAFETY: a NUL-terminated name; a semaphore that opened is closed at once.
    let s = unsafe { libc::sem_open(sem.as_ptr(), libc::O_CREAT, 0o600, 0) };
    lines.push(format!(
        "sem_open {}",
        if s == libc::SEM_FAILED { errno() } else { 0 }
    ));
    if s != libc::SEM_FAILED {
        unsafe { libc::sem_close(s) };
    }
    let path = CString::new(victim.as_str()).unwrap();
    // SAFETY: a NUL-terminated path.
    let rc = unsafe { libc::unlink(path.as_ptr()) };
    lines.push(format!(
        "unlink_existing {}",
        if rc < 0 { errno() } else { 0 }
    ));
    lines.push(format!(
        "list {}",
        open("/dev/shm", libc::O_RDONLY | libc::O_DIRECTORY)
    ));
    // The shim (its parent) and the worker (the shim's parent), by their stdin.
    // SAFETY: getppid has no arguments.
    let shim = unsafe { libc::getppid() };
    let worker = std::fs::read_to_string(format!("/proc/{shim}/stat"))
        .ok()
        .and_then(|s| {
            s.rsplit_once(')')?
                .1
                .split_whitespace()
                .nth(1)?
                .parse::<i32>()
                .ok()
        })
        .unwrap_or(-1);
    lines.push(format!(
        "proc_fd_shim {}",
        open(&format!("/proc/{shim}/fd/0"), libc::O_RDONLY)
    ));
    lines.push(format!(
        "proc_fd_worker {}",
        open(&format!("/proc/{worker}/fd/0"), libc::O_RDONLY)
    ));
    let out = std::env::var("FAKE_SERVER_SHM_PROBE").expect("FAKE_SERVER_SHM_PROBE");
    std::fs::write(out, lines.join("\n") + "\n").expect("write the probe's answers");
}

// ---- The rig ----

/// A directory, HOME and server for one scenario.
struct Rig {
    dir: PathBuf,
    env: Vec<(String, String)>,
}

impl Rig {
    fn new(name: &str, server: &str, mode: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "zkminer-server-faults-{}-{name}",
            std::process::id()
        ));
        let bin = dir.join(".sp1/bin");
        std::fs::create_dir_all(&bin).unwrap();
        // The host-wide Groth16 queue's directory: where the server, which runs confined
        // (Landlock), may write.
        let queue = dir.join("queue");
        std::fs::create_dir_all(&queue).unwrap();
        // A link keeps this quick: what runs is named by its path, and that is what its `comm` is.
        std::os::unix::fs::symlink(std::env::current_exe().unwrap(), bin.join(server)).unwrap();
        let mut env = vec![
            (
                "PATH".to_string(),
                std::env::var("PATH").unwrap_or_default(),
            ),
            ("HOME".to_string(), dir.display().to_string()),
            ("RUST_LOG".to_string(), "info".to_string()),
            ("ZKMINER_CUDA_DEVICE_ID".to_string(), DEVICE.to_string()),
            ("ZKMINER_SP1_SERVER_INSTALL".to_string(), "0".to_string()),
            ("FAKE_SERVER_MODE".to_string(), mode.to_string()),
            (
                "SP1_GROTH16_QUEUE_DIR".to_string(),
                queue.display().to_string(),
            ),
            (
                "FAKE_SERVER_LOG".to_string(),
                queue.join("reached").display().to_string(),
            ),
        ];
        if server != CUDA_SERVER {
            env.push(("SP1_GPU_SERVER_NAME".to_string(), server.to_string()));
        }
        Self { dir, env }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("worker.log")).unwrap_or_default()
    }

    fn command(&self) -> Command {
        let mut command = Command::new(WORKER);
        command
            .env_clear()
            .envs(self.env.iter().map(|(k, v)| (k, v)));
        command.current_dir(&self.dir);
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("worker.log"))
            .unwrap();
        command.stderr(log);
        command
    }

    fn start(&self) -> Worker {
        let mut child = self
            .command()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut worker = Worker {
            child,
            stdin,
            stdout: Some(stdout),
        };
        worker.send(&WorkerCommand::Hello {
            protocol_version: PROTOCOL_VERSION,
        });
        match worker.answer() {
            Some(WorkerResponse::HelloAck { .. }) => worker,
            other => panic!("no HelloAck: {other:?}"),
        }
    }

    fn benchmark_by_hand(&self) -> i32 {
        let status = self
            .command()
            .arg("--benchmark")
            .stdout(Stdio::null())
            .status()
            .unwrap();
        status.code().unwrap_or(-1)
    }

    fn no_panic(&self) -> Result<(), String> {
        match self.log().lines().find(|l| l.contains("panicked")) {
            Some(line) => Err(format!("the worker panicked: {line}")),
            None => Ok(()),
        }
    }

    fn server_was_reached(&self) -> bool {
        self.env
            .iter()
            .find(|(k, _)| k == "FAKE_SERVER_LOG")
            .is_some_and(|(_, v)| Path::new(v).exists())
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
        // A killed server leaves its socket, as a real one does.
        for socket in [
            format!("/tmp/sp1-cuda-{DEVICE}.sock"),
            format!("/tmp/{HIP_SERVER}-{DEVICE}.sock"),
            format!("/tmp/{HIP_SERVER}-3.sock"),
            format!("/tmp/zkminer-confined-{CUDA_SERVER}-{DEVICE}.sock"),
            format!("/tmp/zkminer-confined-{HIP_SERVER}-{DEVICE}.sock"),
        ] {
            let _ = std::fs::remove_file(socket);
        }
    }
}

struct Worker {
    child: Child,
    stdin: ChildStdin,
    stdout: Option<ChildStdout>,
}

impl Worker {
    fn send(&mut self, command: &WorkerCommand) {
        let _ = write_message(&mut self.stdin, command);
    }

    /// The next answer that is not progress (a proof's stages included). `None` is EOF.
    fn answer(&mut self) -> Option<WorkerResponse> {
        loop {
            match read_message(self.stdout.as_mut().unwrap()) {
                Ok(WorkerResponse::Progress { .. } | WorkerResponse::ProveStage { .. }) => continue,
                Ok(answer) => return Some(answer),
                Err(_) => return None,
            }
        }
    }

    fn prove(
        &mut self,
        elf: &[u8],
        input: u32,
        program_id: Option<[u8; 32]>,
    ) -> Option<WorkerResponse> {
        self.send(&WorkerCommand::Prove {
            request_id: 1,
            elf: elf.to_vec(),
            input_data: input.to_le_bytes().to_vec(),
            po2: None,
            program_id,
            witness: None,
            measured: None,
            output: Default::default(),
        });
        self.answer()
    }

    fn benchmark(&mut self) -> Option<WorkerResponse> {
        // The suite a host sends.
        self.send(&WorkerCommand::Benchmark {
            programs: zkminer_prover_protocol::benchmark_suite(
                zkminer_prover_protocol::BACKEND_SP1,
            ),
            po2: None,
        });
        self.answer()
    }

    fn exit_code(&mut self) -> i32 {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code().unwrap_or(-1);
            }
            assert!(Instant::now() < deadline, "the worker did not exit");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn shutdown(&mut self) -> i32 {
        self.send(&WorkerCommand::Shutdown);
        self.exit_code()
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        unsafe { libc::kill(-(self.child.id() as i32), libc::SIGKILL) };
        let _ = self.child.wait();
    }
}

/// Stand-in servers still running, found by the variable only they have.
fn fake_servers() -> Vec<i32> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").unwrap().flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
        else {
            continue;
        };
        let environ = std::fs::read(format!("/proc/{pid}/environ")).unwrap_or_default();
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
        if comm.starts_with("sp1-gpu-server")
            && environ.windows(16).any(|w| w == b"FAKE_SERVER_MODE")
        {
            found.push(pid);
        }
    }
    found
}

/// None left, allowing for one that is on its way out.
fn no_server_left() -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let left = fake_servers();
        if left.is_empty() {
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err(format!("left running: {left:?}"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn expect(ok: bool, what: impl std::fmt::Display) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(what.to_string())
    }
}

/// A process of `gb` touched gigabytes named as a server, with the environment the SDK gives a real
/// one, listening at `socket`, whose parent is gone. Returns its pid once it is ready.
fn orphan(dir: &Path, server: &str, device: u32, socket: &str, gb: usize) -> i32 {
    let ready = dir.join(format!("orphan-{device}.ready"));
    let link = dir.join(server);
    std::os::unix::fs::symlink(std::env::current_exe().unwrap(), &link).unwrap();
    // Started in the background by a shell that then exits, which leaves it an orphan.
    let mut script = Command::new("sh");
    script
        .arg("-c")
        .arg("\"$0\" &")
        .arg(&link)
        .env("FAKE_ORPHAN_SOCKET", socket)
        .env("FAKE_ORPHAN_GB", gb.to_string())
        .env("FAKE_ORPHAN_READY", &ready)
        .env("CUDA_VISIBLE_DEVICES", device.to_string())
        .env("FAKE_SERVER_MODE", "orphan");
    if server != CUDA_SERVER {
        script.env("SP1_GPU_SERVER_NAME", server);
    }
    script
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if let Ok(text) = std::fs::read_to_string(&ready) {
            if let Ok(pid) = text.trim().parse() {
                return pid;
            }
        }
        assert!(Instant::now() < deadline, "the orphan never came up");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// `orphan`'s body, in the process it started.
fn be_orphan() {
    let socket = std::env::var("FAKE_ORPHAN_SOCKET").unwrap();
    let gb: usize = std::env::var("FAKE_ORPHAN_GB").unwrap().parse().unwrap();
    let held = vec![1u8; gb << 30];
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).unwrap();
    std::fs::write(
        std::env::var("FAKE_ORPHAN_READY").unwrap(),
        std::process::id().to_string(),
    )
    .unwrap();
    // Accepting, as a dying server's socket goes on doing: a client that gets here is lost.
    for stream in listener.incoming() {
        std::mem::forget(stream);
    }
    drop(held);
}

// ---- The scenarios ----

const FORGED: [&str; 3] = [
    "CudaClientError: Failed to read the response: Custom { kind: UnexpectedEof }",
    "CudaClientError: Failed to write the request: Os { code: 32 }",
    "CudaClientError: The server returned an unexpected response: \"Ok\"",
];

/// The server runs confined, as the worker's shim runs it: nothing in `/dev/shm` can be opened,
/// created or removed from it, nor a descriptor of the shim or the worker through `/proc`. Nor does
/// the worker need `/dev/shm`: it executes the guest before it asks the server, with SP1's executor
/// sharing the guest's memory with its runner by descriptor.
fn a_confined_server_reaches_nothing_in_dev_shm(elf: &[u8]) -> Result<(), String> {
    let victim = format!(
        "/dev/shm/zkminer-server-faults-{}-victim",
        std::process::id()
    );
    std::fs::write(&victim, b"not the server's").map_err(|e| format!("{victim}: {e}"))?;
    let mut rig = Rig::new("dev-shm", CUDA_SERVER, "probe-shm:probed");
    let probe = rig.dir.join("queue").join("shm-probe");
    rig.env
        .push(("FAKE_SHM_VICTIM".to_string(), victim.clone()));
    rig.env.push((
        "FAKE_SERVER_SHM_PROBE".to_string(),
        probe.display().to_string(),
    ));
    let mut worker = rig.start();
    let answered = worker.prove(elf, 10, None);
    let code = worker.shutdown();
    let probed = std::fs::read_to_string(&probe).unwrap_or_default();
    let victim_after = std::fs::read(&victim).ok();
    let _ = std::fs::remove_file(&victim);
    let answer = |what: &str| {
        probed
            .lines()
            .find_map(|l| l.strip_prefix(what)?.strip_prefix(' '))
            .and_then(|e| e.parse::<i32>().ok())
    };
    match &answered {
        Some(WorkerResponse::Error { message, .. }) if message.contains("probed") => {}
        other => return Err(format!("answered {other:?}")),
    }
    expect(code == 0, format!("exit {code}"))?;
    for what in [
        "create",
        "read_existing",
        "write_existing",
        "shm_open",
        "sem_open",
        "unlink_existing",
        "proc_fd_shim",
        "proc_fd_worker",
    ] {
        expect(
            answer(what) == Some(libc::EACCES),
            format!("{what} answered {:?}, not EACCES:\n{probed}", answer(what)),
        )?;
    }
    expect(
        victim_after.as_deref() == Some(&b"not the server's"[..]),
        "the file the server could not open changed",
    )?;
    // Listing `/dev` is the system's to allow, and only names what is there.
    println!(
        "  (listing /dev/shm from the server: errno {:?})",
        answer("list")
    );
    rig.no_panic()?;
    no_server_left()
}

fn prove_error_keeps_the_worker(elf: &[u8]) -> Result<(), String> {
    let rig = Rig::new("prove-error", CUDA_SERVER, "err:boom");
    let mut worker = rig.start();
    for _ in 0..2 {
        match worker.prove(elf, 10, None) {
            Some(WorkerResponse::Error {
                kind: ErrorKind::ProofFailed,
                message,
                ..
            }) if message.contains("boom") => {}
            other => return Err(format!("answered {other:?}")),
        }
    }
    let code = worker.shutdown();
    expect(code == 0, format!("exit {code}"))?;
    rig.no_panic()?;
    no_server_left()
}

/// A guest's text can reach the server's errors, and must not be able to end a worker.
fn forged_text_keeps_the_worker(elf: &[u8]) -> Result<(), String> {
    for (i, text) in FORGED.iter().enumerate() {
        let rig = Rig::new(&format!("forged-{i}"), CUDA_SERVER, &format!("err:{text}"));
        let mut worker = rig.start();
        match worker.prove(elf, 10, None) {
            Some(WorkerResponse::Error {
                kind: ErrorKind::ProofFailed,
                ..
            }) => {}
            other => return Err(format!("{text}: answered {other:?}")),
        }
        expect(
            worker.child.try_wait().unwrap().is_none(),
            format!("{text}: the worker exited"),
        )?;
    }
    Ok(())
}

fn a_lost_server_ends_the_worker(elf: &[u8]) -> Result<(), String> {
    for mode in ["close", "die", "ok"] {
        let rig = Rig::new(&format!("lost-{mode}"), CUDA_SERVER, mode);
        let mut worker = rig.start();
        let answer = worker.prove(elf, 10, None);
        expect(
            answer.is_none(),
            format!("{mode}: answered {answer:?} instead of exiting"),
        )?;
        let code = worker.exit_code();
        expect(
            code == WORKER_EXIT_SERVER_LOST,
            format!("{mode}: exit {code}"),
        )?;
        rig.no_panic()?;
        expect(
            rig.log().contains("lost the connection to sp1-gpu-server"),
            format!("{mode}: no reason logged"),
        )?;
        // Closing the connection leaves the server alive, and the worker must end it.
        no_server_left().map_err(|e| format!("{mode}: {e}"))?;
    }
    Ok(())
}

fn an_undelivered_answer_does_not_panic(elf: &[u8]) -> Result<(), String> {
    let rig = Rig::new("host-gone", CUDA_SERVER, "err:boom");
    let mut worker = rig.start();
    worker.prove(elf, 10, None);
    worker.send(&WorkerCommand::Prove {
        request_id: 2,
        elf: elf.to_vec(),
        input_data: 10u32.to_le_bytes().to_vec(),
        po2: None,
        program_id: None,
        witness: None,
        measured: None,
        output: Default::default(),
    });
    // The miner gone: this worker's next write fails, and `?` leaves its loop.
    drop(worker.stdout.take());
    let code = worker.exit_code();
    expect(code == 1, format!("exit {code}"))?;
    rig.no_panic()?;
    no_server_left()
}

fn an_ipc_benchmark_with_no_rows_is_an_error() -> Result<(), String> {
    let rig = Rig::new("ipc-bench", CUDA_SERVER, "err:boom");
    let mut worker = rig.start();
    match worker.benchmark() {
        Some(WorkerResponse::Error {
            kind: ErrorKind::Internal,
            message,
            ..
        }) if message.contains("no SP1 benchmark completed") && message.contains("boom") => {}
        other => return Err(format!("answered {other:?}")),
    }
    let code = worker.shutdown();
    expect(code == 0, format!("exit {code}"))?;
    rig.no_panic()?;
    no_server_left()
}

fn an_ipc_benchmark_that_loses_its_server_answers_and_exits() -> Result<(), String> {
    let rig = Rig::new("ipc-bench-lost", CUDA_SERVER, "close");
    let mut worker = rig.start();
    match worker.benchmark() {
        Some(WorkerResponse::Error { message, .. }) if message.contains("lost the connection") => {}
        other => return Err(format!("answered {other:?}")),
    }
    let code = worker.exit_code();
    expect(code == WORKER_EXIT_SERVER_LOST, format!("exit {code}"))?;
    rig.no_panic()?;
    no_server_left()
}

/// Where the panic this file exists for was: `--benchmark` dropping its prover outside a runtime.
fn benchmark_by_hand_reports_and_cleans_up() -> Result<(), String> {
    for (mode, want) in [
        ("err:boom", 1),
        ("close", WORKER_EXIT_SERVER_LOST),
        ("die", WORKER_EXIT_SERVER_LOST),
    ] {
        let rig = Rig::new(
            &format!("by-hand-{}", mode.replace(':', "-")),
            CUDA_SERVER,
            mode,
        );
        let code = rig.benchmark_by_hand();
        expect(code == want, format!("{mode}: exit {code}, wanted {want}"))?;
        rig.no_panic()?;
        expect(
            rig.log().contains("FAILED"),
            format!("{mode}: nothing said what failed"),
        )?;
        no_server_left().map_err(|e| format!("{mode}: {e}"))?;
    }
    Ok(())
}

/// The race: an orphan's socket goes on accepting while it frees its memory, so without the wait the
/// worker's client gets there before the new server has bound, and never reconnects.
fn an_orphan_is_waited_for(elf: &[u8]) -> Result<(), String> {
    for server in [CUDA_SERVER, HIP_SERVER] {
        let rig = Rig::new(&format!("orphan-{server}"), server, "err:boom");
        // Where a worker's server listened before it had a directory of its own (through the shim
        // it names `zkminer-confined-<server>`, and the socket after it): an orphan there is still
        // ended and waited for, before this worker's server takes the card.
        let socket = format!("/tmp/zkminer-confined-{server}-{DEVICE}.sock");
        orphan(&rig.dir, server, DEVICE, &socket, 8);
        let started = Instant::now();
        let mut worker = rig.start();
        let handshake = started.elapsed();
        match worker.prove(elf, 10, None) {
            Some(WorkerResponse::Error { message, .. }) if message.contains("boom") => {}
            other => return Err(format!("{server}: answered {other:?}")),
        }
        expect(
            rig.server_was_reached(),
            format!("{server}: the new server was never reached"),
        )?;
        expect(
            handshake < Duration::from_secs(5),
            format!("{server}: the handshake took {handshake:?}"),
        )?;
        rig.no_panic()?;
    }
    Ok(())
}

/// A server older than `--capabilities`, which answers `--version` as the right one does, cannot
/// share memory with its executor's runner except through `/dev/shm`, which its confinement gives
/// none of: the worker declines SP1 at its handshake, before any job could be claimed for it, and
/// starts no server.
fn an_old_server_is_declined_at_the_handshake() -> Result<(), String> {
    declined_at_the_handshake("old", "/dev/shm")
}

/// A server built before its socket's directory came from its worker, which answers `--version`
/// as the right one does (one kept by hand with `ZKMINER_SP1_SERVER_INSTALL=0`), would listen in
/// `/tmp`, where its confinement lets it create nothing and its worker does not look: the worker
/// declines SP1 at its handshake, and starts no server.
fn a_server_that_listens_in_tmp_is_declined_at_the_handshake() -> Result<(), String> {
    declined_at_the_handshake("stale", "does not listen where")
}

/// A worker whose server is the stand-in in `mode` declines SP1 at its handshake, with `reason`
/// in what it answers, and starts no server.
fn declined_at_the_handshake(mode: &str, reason: &str) -> Result<(), String> {
    let rig = Rig::new(mode, CUDA_SERVER, mode);
    let mut child = rig
        .command()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let mut worker = Worker {
        stdin: child.stdin.take().unwrap(),
        stdout: child.stdout.take(),
        child,
    };
    worker.send(&WorkerCommand::Hello {
        protocol_version: PROTOCOL_VERSION,
    });
    let answer = worker.answer();
    let _ = worker.child.wait();
    match answer {
        Some(WorkerResponse::Error { message, .. }) if message.contains(reason) => {}
        Some(WorkerResponse::Error { message, .. }) if message.contains("GPU") => {
            // A host with no NVIDIA card declines on that first.
        }
        other => return Err(format!("the {mode} server was not declined: {other:?}")),
    }
    if rig.server_was_reached() {
        return Err("a server was started".to_string());
    }
    rig.no_panic()
}

/// The reaper removes an orphan's socket whichever vendor's build it was, and only that.
fn only_an_orphans_socket_is_removed() -> Result<(), String> {
    let rig = Rig::new("sockets", CUDA_SERVER, "err:boom");
    let theirs = format!("/tmp/{HIP_SERVER}-3.sock");
    orphan(&rig.dir, HIP_SERVER, 3, &theirs, 0);
    expect(Path::new(&theirs).exists(), "the orphan has no socket")?;
    let bystander = format!("/tmp/{HIP_SERVER}-4.sock");
    std::fs::write(&bystander, "").map_err(|e| e.to_string())?;
    let worker = rig.start();
    let removed = !Path::new(&theirs).exists();
    let spared = Path::new(&bystander).exists();
    drop(worker);
    let _ = std::fs::remove_file(&bystander);
    expect(removed, "the orphan's socket is still there")?;
    expect(spared, "another card's socket was removed")
}

/// The path the server's socket had in `/tmp`, held by something this user cannot remove (here a
/// directory; on a shared host, anything another user put there first). The server listens in its
/// worker's private directory, so it starts and answers all the same.
fn a_taken_path_in_tmp_does_not_stop_the_server(elf: &[u8]) -> Result<(), String> {
    let rig = Rig::new("taken", CUDA_SERVER, "err:boom");
    let taken = format!("/tmp/zkminer-confined-{CUDA_SERVER}-{DEVICE}.sock");
    // (One an earlier run left, too.)
    let _ = std::fs::remove_file(&taken);
    let _ = std::fs::remove_dir(&taken);
    std::fs::create_dir(&taken).map_err(|e| format!("{taken}: {e}"))?;
    let mut worker = rig.start();
    let answered = worker.prove(elf, 10, None);
    let code = worker.shutdown();
    let still_there = Path::new(&taken).is_dir();
    let _ = std::fs::remove_dir(&taken);
    match answered {
        Some(WorkerResponse::Error { message, .. }) if message.contains("boom") => {}
        other => return Err(format!("answered {other:?}")),
    }
    expect(rig.server_was_reached(), "the server was never reached")?;
    expect(still_there, "what held the old path was removed")?;
    expect(code == 0, format!("exit {code}"))?;
    rig.no_panic()?;
    no_server_left()
}

// ---- On a real server ----

/// Many evictions, cheaply: a job whose programId matches nothing runs setup, evicts the cached key,
/// and is refused before proving. Real proofs after that must still carry their own input's journal.
fn gpu_evictions() -> Result<(), String> {
    let dir =
        std::env::temp_dir().join(format!("zkminer-server-faults-{}-gpu", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let fibonacci = export_guest("fibonacci", &dir);
    let other = export_guest("bigint-mul", &dir);
    let mut command = Command::new(WORKER);
    command
        .env("ZKMINER_SP1_PK_CACHE_MAX", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .process_group(0);
    let mut child = command.spawn().unwrap();
    let stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut worker = Worker {
        child,
        stdin,
        stdout: Some(stdout),
    };
    worker.send(&WorkerCommand::Hello {
        protocol_version: PROTOCOL_VERSION,
    });
    worker.answer();
    for i in 0..40 {
        let elf = if i % 2 == 0 { &other } else { &fibonacci };
        match worker.prove(elf, 1, Some([0x11; 32])) {
            Some(WorkerResponse::Error {
                kind: ErrorKind::ProgramMismatch,
                ..
            }) => {}
            other => return Err(format!("decoy {i}: answered {other:?}")),
        }
    }
    for n in [1000u32, 2000, 3000] {
        worker.send(&WorkerCommand::Execute {
            request_id: 9,
            elf: fibonacci.clone(),
            input_data: n.to_le_bytes().to_vec(),
            program_id: None,
            po2: None,
            sp1_check: None,
        });
        let Some(WorkerResponse::ExecuteResult {
            journal: Some(want),
            ..
        }) = worker.answer()
        else {
            return Err("no execution result".to_string());
        };
        match worker.prove(&fibonacci, n, None) {
            Some(WorkerResponse::ProofResult { journal, .. }) if journal == want => {}
            Some(WorkerResponse::ProofResult { .. }) => {
                return Err(format!("fib({n}): the journal of another input"));
            }
            other => return Err(format!("fib({n}): answered {other:?}")),
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

fn export_guest(name: &str, dir: &Path) -> Vec<u8> {
    let path = dir.join(format!("{name}.elf"));
    let status = Command::new(WORKER)
        .arg("--export-guest")
        .arg(name)
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "--export-guest {name}");
    std::fs::read(&path).unwrap()
}

fn main() {
    if let Ok(mode) = std::env::var("FAKE_SERVER_MODE") {
        if mode == "orphan" {
            return be_orphan();
        }
        return fake_server(&mode);
    }
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with("--") || a == "--gpu")
        .collect();
    if args.iter().any(|a| a == "--gpu") {
        match gpu_evictions() {
            Ok(()) => println!("ok: every eviction answered, every journal its own"),
            Err(e) => {
                println!("FAILED: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    let dir = std::env::temp_dir().join(format!("zkminer-server-faults-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let elf = export_guest("fibonacci", &dir);
    let _ = std::fs::remove_dir_all(&dir);
    type Run<'a> = Box<dyn Fn() -> Result<(), String> + 'a>;
    let scenarios: Vec<(&str, Run)> = vec![
        (
            "an ordinary server error keeps the worker",
            Box::new(|| prove_error_keeps_the_worker(&elf)),
        ),
        (
            "a guest's text cannot end the worker",
            Box::new(|| forged_text_keeps_the_worker(&elf)),
        ),
        (
            "a lost server ends the worker, with no panic and no server left",
            Box::new(|| a_lost_server_ends_the_worker(&elf)),
        ),
        (
            "an answer that cannot be delivered does not panic",
            Box::new(|| an_undelivered_answer_does_not_panic(&elf)),
        ),
        (
            "an IPC benchmark with no rows is an error",
            Box::new(an_ipc_benchmark_with_no_rows_is_an_error),
        ),
        (
            "an IPC benchmark that loses its server answers, then exits",
            Box::new(an_ipc_benchmark_that_loses_its_server_answers_and_exits),
        ),
        (
            "--benchmark reports, cleans up, and does not panic",
            Box::new(benchmark_by_hand_reports_and_cleans_up),
        ),
        (
            "an orphan is waited for, outside the handshake",
            Box::new(|| an_orphan_is_waited_for(&elf)),
        ),
        (
            "only an orphan's socket is removed",
            Box::new(only_an_orphans_socket_is_removed),
        ),
        (
            "a path taken in /tmp does not stop the server",
            Box::new(|| a_taken_path_in_tmp_does_not_stop_the_server(&elf)),
        ),
        (
            "a confined server reaches nothing in /dev/shm, and its worker needs nothing there",
            Box::new(|| a_confined_server_reaches_nothing_in_dev_shm(&elf)),
        ),
        (
            "a server older than --capabilities is declined at the handshake",
            Box::new(an_old_server_is_declined_at_the_handshake),
        ),
        (
            "a server that would listen in /tmp is declined at the handshake",
            Box::new(a_server_that_listens_in_tmp_is_declined_at_the_handshake),
        ),
    ];
    let mut failed = 0;
    for (name, run) in &scenarios {
        if !args.is_empty() && !args.iter().any(|a| name.contains(a.as_str())) {
            continue;
        }
        let started = Instant::now();
        match run() {
            Ok(()) => println!("test {name} ... ok ({:.1?})", started.elapsed()),
            Err(e) => {
                failed += 1;
                println!("test {name} ... FAILED: {e}");
            }
        }
    }
    if failed > 0 {
        println!("\n{failed} failed");
        std::process::exit(1);
    }
}
