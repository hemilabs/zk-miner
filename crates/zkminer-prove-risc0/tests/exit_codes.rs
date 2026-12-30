//! What the worker's exit code says about how it ended: 0 is a shutdown the miner asked for (it
//! closed the worker's input); a command the worker cannot read exits 1, not a clean shutdown's 0.
//!
//! `cargo test -p zkminer-prove-risc0 --features cpu --test exit_codes`. No GPU, no guest.
#![cfg(feature = "cpu")]

use std::io::{BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use zkminer_prover_protocol::{
    read_message, write_message, FrameError, WorkerCommand, WorkerResponse, PROTOCOL_VERSION,
};

const WORKER: &str = env!("CARGO_BIN_EXE_zkminer-prove-risc0-cpu");

/// How long a debug build of the worker may take to start and answer, or to exit.
const PATIENCE: Duration = Duration::from_secs(120);

/// A worker with an empty `HOME` and rzup home of its own (its profile is the test's), its answers
/// read on a thread so that no read can hang the test.
struct Worker {
    child: Child,
    stdin: Option<ChildStdin>,
    answers: mpsc::Receiver<Result<WorkerResponse, String>>,
    _home: tempfile::TempDir,
}

impl Worker {
    fn start() -> Worker {
        let home = tempfile::tempdir().unwrap();
        let mut child = Command::new(WORKER)
            .env("HOME", home.path())
            .env("RISC0_HOME", home.path().join("risc0"))
            .env("RUST_LOG", "warn")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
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
            _home: home,
        }
    }

    fn answer(&self) -> Result<WorkerResponse, String> {
        self.answers
            .recv_timeout(PATIENCE)
            .expect("the worker neither answered nor exited")
    }

    fn hello(&mut self) {
        write_message(
            self.stdin.as_mut().unwrap(),
            &WorkerCommand::Hello {
                protocol_version: PROTOCOL_VERSION,
            },
        )
        .unwrap();
        match self.answer() {
            Ok(WorkerResponse::HelloAck { .. }) => {}
            other => panic!("the worker did not take the handshake: {other:?}"),
        }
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
    let mut worker = Worker::start();
    worker.hello();
    drop(worker.stdin.take());
    assert_eq!(worker.exit_code(), Some(0));
}

/// A frame the worker cannot read (here one longer than any frame may be) gets no answer, and the
/// worker's exit code says it failed, where it used to be a clean shutdown's 0.
#[test]
fn an_unreadable_command_is_not_a_clean_exit() {
    let mut worker = Worker::start();
    worker.hello();
    let stdin = worker.stdin.as_mut().unwrap();
    stdin.write_all(&u32::MAX.to_be_bytes()).unwrap();
    stdin.flush().unwrap();
    assert!(
        worker.answer().is_err(),
        "an unreadable command is not answered"
    );
    assert_eq!(worker.exit_code(), Some(1));
}
