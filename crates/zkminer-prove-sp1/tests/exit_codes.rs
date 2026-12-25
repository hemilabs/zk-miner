//! What the worker's exit code says about how it ended. 0 is a shutdown the miner asked for (it
//! closed the worker's input). A handshake the worker declines, after its answer, exits
//! `WORKER_EXIT_DECLINED`, which the miner reads as a decline from a worker it has sent no guest;
//! a command the worker cannot read exits 1. Neither is a clean shutdown.
//!
//! No GPU, no server: `cargo test -p zkminer-prove-sp1 --test exit_codes`.

use std::io::{BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use zkminer_prover_protocol::types::{SP1_MEASURE_ONLY_ENV, WORKER_EXIT_DECLINED};
use zkminer_prover_protocol::{
    read_message, write_message, FrameError, WorkerCommand, WorkerResponse, PROTOCOL_VERSION,
};

const WORKER: &str = env!("CARGO_BIN_EXE_zkminer-prove-sp1");

/// How long a debug build of the worker may take to start and answer, or to exit.
const PATIENCE: Duration = Duration::from_secs(120);

/// A worker in empty directories of its own, its answers read on a thread so that no read can hang
/// the test.
struct Worker {
    child: Child,
    stdin: Option<ChildStdin>,
    answers: mpsc::Receiver<Result<WorkerResponse, String>>,
    _dirs: (tempfile::TempDir, tempfile::TempDir),
}

impl Worker {
    /// A measuring worker (`measure_only`), whose handshake asks nothing of the host, or a proving
    /// one with no server it could run: its `HOME` has none, and on Windows it is not the worker's
    /// profile either, which the SDK's server lookup refuses.
    fn start(measure_only: bool) -> Worker {
        let home = tempfile::tempdir().unwrap();
        let profile = tempfile::tempdir().unwrap();
        let mut cmd = Command::new(WORKER);
        cmd.env("HOME", home.path())
            .env(
                "USERPROFILE",
                if measure_only {
                    home.path()
                } else {
                    profile.path()
                },
            )
            .env("RUST_LOG", "warn")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        if measure_only {
            cmd.env(SP1_MEASURE_ONLY_ENV, "1");
        } else {
            cmd.env_remove(SP1_MEASURE_ONLY_ENV);
        }
        let mut child = cmd.spawn().unwrap();
        let stdin = child.stdin.take();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let (tx, answers) = mpsc::channel();
        std::thread::spawn(move || loop {
            let answer: Result<WorkerResponse, FrameError> = read_message(&mut stdout);
            let end = answer.is_err();
            if tx.send(answer.map_err(|e| e.to_string())).is_err() || end {
                return;
            }
        });
        Worker {
            child,
            stdin,
            answers,
            _dirs: (home, profile),
        }
    }

    fn send(&mut self, cmd: &WorkerCommand) {
        write_message(self.stdin.as_mut().unwrap(), cmd).unwrap();
    }

    fn answer(&self) -> Result<WorkerResponse, String> {
        self.answers
            .recv_timeout(PATIENCE)
            .expect("the worker neither answered nor exited")
    }

    fn hello(&mut self) -> WorkerResponse {
        self.send(&WorkerCommand::Hello {
            protocol_version: PROTOCOL_VERSION,
        });
        self.answer().expect("an answer to Hello")
    }

    /// Its exit code, once it has exited (it is killed if it does not).
    fn exit_code(mut self) -> Option<i32> {
        let deadline = Instant::now() + PATIENCE;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code();
            }
            if Instant::now() > deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                panic!("the worker did not exit");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// The control: a worker whose input the miner closes exits 0.
#[test]
fn a_closed_input_is_a_clean_exit() {
    let mut worker = Worker::start(true);
    assert!(matches!(worker.hello(), WorkerResponse::HelloAck { .. }));
    drop(worker.stdin.take());
    assert_eq!(worker.exit_code(), Some(0));
}

/// A frame the worker cannot read (here one longer than any frame may be) gets no answer, and the
/// worker's exit code says it failed, where it used to be a clean shutdown's 0.
#[test]
fn an_unreadable_command_is_not_a_clean_exit() {
    let mut worker = Worker::start(true);
    assert!(matches!(worker.hello(), WorkerResponse::HelloAck { .. }));
    let stdin = worker.stdin.as_mut().unwrap();
    stdin.write_all(&u32::MAX.to_be_bytes()).unwrap();
    stdin.flush().unwrap();
    assert!(
        worker.answer().is_err(),
        "an unreadable command is not answered"
    );
    assert_eq!(worker.exit_code(), Some(1));
}

/// A worker that declines the handshake answers why, then exits with the decline's code, where it
/// used to exit 0.
#[test]
fn a_declined_handshake_exits_declined() {
    let mut worker = Worker::start(false);
    match worker.hello() {
        WorkerResponse::Error { message, .. } => {
            assert!(
                message.contains("sp1 unavailable on this host"),
                "{message}"
            )
        }
        other => panic!("expected a declined handshake, got {}", other.describe()),
    }
    assert_eq!(worker.exit_code(), Some(WORKER_EXIT_DECLINED));
}
