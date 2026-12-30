//! `zkminer-witness-broker --config <path> [--dev-private-network]`: the control socket is fd 3
//! (plan §10.1), the socket to the miner's connector fd 4 (review r2 F5).
//!
//! `--dev-private-network` is developer mode ([`NetMode::DevPrivate`]): the miner passes it only
//! when its own config has `[dev] private_network = true`, and the broker config file has no key
//! for it. Refused when an endpoint serves a production chain (Hemi mainnet); announced in the log.
//! Without it the broker refuses, before its sandbox, any endpoint that is not on the public
//! internet (see [`zkminer_witness_broker::config`]).
//!
//! Order matters: everything that needs the filesystem or netlink without the sandbox happens
//! first, single-threaded — the config and key files, the host facts for the broker's own floor
//! (the DNS servers from `/etc/resolv.conf` unless `[dns] servers` is set, connected prefixes, own
//! addresses), the broker's own directory inside the spool directory — then `restrict_self` (which refuses a process that already has
//! a second thread), then the tokio runtime (whose signal driver makes the one socket pair the
//! broker ever creates), then `seal_socket_creation`, and only then logging (every line redacted at
//! the writer), the HTTP clients and the first untrusted byte. The sandbox grants no file but the
//! broker's own directory inside `spool_dir` (`zkminer_witness_broker::spool::open_work_dir`: made
//! 0700, checked and granted through one descriptor) and **no network**: no `socket`, `connect`, `bind`, `listen` or `accept*`, and
//! no TCP port in Landlock. Every connection comes from the miner's connector, already connected,
//! for an endpoint the broker names by index ([`zkminer_witness_broker::connector`]); the broker
//! resolves no names.
//!
//! Threads: the main thread, [`WORKER_THREADS`] runtime workers and at most
//! [`MAX_BLOCKING_THREADS`] blocking-pool threads: 13 in all, the broker cgroup's `pids.max` floor.
//!
//! # Windows
//!
//! `zkminer-witness-broker --handles <control>,<connector> --config <path> [--dev-private-network]`:
//! the control and connector pipe ends are handles the broker inherited, their values in decimal,
//! first on the command line (`zkminer_witness_winsandbox::spawn` builds the arguments from the
//! values the child sees). The sandbox — an AppContainer of its own holding only its role's
//! capability (no network at all; no file but those granted to that capability: its binary, config
//! and key files read-only, its own directory inside `spool_dir` read-write, which the miner makes
//! for it), a job object and the
//! process mitigations — is applied by the miner when it creates the process, suspended, so there is
//! no `restrict_self` here, and no `seal_socket_creation`: an AppContainer process may create a
//! socket, but cannot connect one, bind one for others or reach loopback. The broker checks at
//! startup that it runs in an AppContainer and refuses to serve otherwise, unless the environment
//! has `ZKMINER_BROKER_UNSANDBOXED_TESTS=1`, which only this crate's tests set: the sandbox gives
//! the broker an environment of `SystemRoot` and `LOCALAPPDATA` alone, so a broker the miner
//! starts never sees it. The config and key files are read before serving, as on Linux.

#[cfg(unix)]
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::process::ExitCode;

#[cfg(unix)]
use zkminer_witness::ipc::{BROKER_CONNECTOR_FD, BROKER_CONTROL_FD};
use zkminer_witness_broker::egress::NetMode;
use zkminer_witness_broker::hooks::RealEgress;
use zkminer_witness_broker::logging::{env_filter, Redacting};
use zkminer_witness_broker::{
    serve, BrokerConfig, HostFacts, MAX_BLOCKING_THREADS, WORKER_THREADS,
};
#[cfg(target_os = "linux")]
use zkminer_witness_sandbox::{restrict_self, seal_socket_creation, Profile};

#[cfg(unix)]
const USAGE: &str =
    "usage: zkminer-witness-broker --config <path> [--dev-private-network] (control socket at fd 3, connector at fd 4)";
#[cfg(windows)]
const USAGE: &str = "usage: zkminer-witness-broker --handles <control>,<connector> --config <path> [--dev-private-network]";

/// The environment variable that lets the broker serve outside an AppContainer (Windows): set by
/// this crate's tests only (see the module doc).
#[cfg(windows)]
const UNSANDBOXED_TESTS_ENV: &str = "ZKMINER_BROKER_UNSANDBOXED_TESTS";

/// Windows: `--handles C,K` first, then as [`args`].
#[cfg(windows)]
fn handles_and_args() -> Result<((usize, usize), PathBuf, NetMode), String> {
    let mut all = std::env::args_os().skip(1);
    if all.next().as_deref() != Some(std::ffi::OsStr::new("--handles")) {
        return Err(USAGE.into());
    }
    let v = all.next().ok_or(USAGE)?;
    let v = v.to_str().ok_or(USAGE)?;
    let (c, k) = v.split_once(',').ok_or(USAGE)?;
    let parse = |s: &str| {
        s.parse::<usize>()
            .ok()
            .filter(|&h| h != 0)
            .ok_or_else(|| USAGE.to_string())
    };
    let handles = (parse(c)?, parse(k)?);
    let (path, mode) = parse_args(all)?;
    Ok((handles, path, mode))
}

/// `--config <path>` once, and `--dev-private-network` at most once, in either order.
#[cfg(unix)]
fn args() -> Result<(PathBuf, NetMode), String> {
    parse_args(std::env::args_os().skip(1))
}

/// `--config <path>` once, and `--dev-private-network` at most once, in either order.
fn parse_args(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<(PathBuf, NetMode), String> {
    let mut path = None;
    let mut mode = NetMode::Public;
    while let Some(a) = args.next() {
        if a == "--config" && path.is_none() {
            path = Some(PathBuf::from(args.next().ok_or(USAGE)?));
        } else if a == "--dev-private-network" && mode == NetMode::Public {
            mode = NetMode::DevPrivate;
        } else {
            return Err(USAGE.into());
        }
    }
    Ok((path.ok_or(USAGE)?, mode))
}

#[cfg(unix)]
fn main() -> ExitCode {
    let (path, mode) = match args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let mut config = match BrokerConfig::load(&path, mode) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("zkminer-witness-broker: {e}");
            return ExitCode::from(2);
        }
    };
    // SAFETY: fcntl(F_GETFD) only checks that fd 3 is open; it is then owned here alone.
    if unsafe { libc::fcntl(BROKER_CONTROL_FD, libc::F_GETFD) } < 0 {
        eprintln!("zkminer-witness-broker: no control socket at fd {BROKER_CONTROL_FD}");
        return ExitCode::from(2);
    }
    // SAFETY: fd 3 is open (checked above) and nothing else in this process owns it.
    let control = unsafe { OwnedFd::from_raw_fd(BROKER_CONTROL_FD) };
    // SAFETY: as for fd 3.
    if unsafe { libc::fcntl(BROKER_CONNECTOR_FD, libc::F_GETFD) } < 0 {
        eprintln!("zkminer-witness-broker: no connector socket at fd {BROKER_CONNECTOR_FD}");
        return ExitCode::from(2);
    }
    // SAFETY: fd 4 is open (checked above) and nothing else in this process owns it.
    let connector = unsafe { OwnedFd::from_raw_fd(BROKER_CONNECTOR_FD) };
    // The facts are read once, here, and `restrict_self` refuses a second thread: netguard must
    // not start its PREF64 listener, whose thread outlives the read (the miner keeps one).
    zkminer_netguard::nat64::without_listener();
    match HostFacts::gather(&config, &RealEgress) {
        Ok(h) => {
            if let Err(e) = config.validate_host(&h) {
                eprintln!("zkminer-witness-broker: {e}");
                return ExitCode::from(2);
            }
            config.host = Some(h);
        }
        Err(e) => {
            eprintln!("zkminer-witness-broker: reading the host's interfaces: {e}");
            return ExitCode::from(2);
        }
    }
    let work = match zkminer_witness_broker::spool::open_work_dir(&config.spool_dir) {
        Ok((_, dir)) => dir,
        Err(e) => {
            eprintln!("zkminer-witness-broker: its directory in spool_dir: {e}");
            return ExitCode::from(2);
        }
    };
    // No readable files; blob/v1 spool files are created in the broker's own directory inside
    // spool_dir, and nothing else of spool_dir is granted. The rule names that directory by the
    // descriptor it was checked on, not by its path again. No network.
    let profile = Profile::Broker {
        readable: Vec::new(),
        writable: vec![PathBuf::from(format!(
            "/proc/self/fd/{}",
            std::os::fd::AsRawFd::as_raw_fd(&work)
        ))],
    };
    if let Err(e) = restrict_self(&profile) {
        eprintln!("zkminer-witness-broker: sandbox: {e}");
        return ExitCode::from(3);
    }
    drop(work);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(WORKER_THREADS)
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("zkminer-witness-broker: tokio runtime: {e}");
            return ExitCode::from(1);
        }
    };
    // The runtime made its socket pair; from here on the broker can make no socket at all.
    if let Err(e) = seal_socket_creation() {
        eprintln!("zkminer-witness-broker: sandbox: {e}");
        return ExitCode::from(3);
    }
    tracing_subscriber::fmt()
        .with_writer(Redacting(std::io::stderr))
        .with_ansi(false)
        .with_env_filter(env_filter(std::env::var("RUST_LOG").ok().as_deref()))
        .init();
    match runtime.block_on(serve(config, control, connector)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "broker stopped");
            ExitCode::from(1)
        }
    }
}

/// Windows: as on Linux, less the in-process sandbox (applied at spawn) and with the channel
/// handles from the command line.
#[cfg(windows)]
fn main() -> ExitCode {
    // First: libraries loaded by name come from beside this binary or System32 only, never from
    // its current directory or `PATH` (`zkminer_prover_protocol::trust::restrict_library_search`),
    // as in the miner and the GPU workers.
    if let Err(e) = zkminer_prover_protocol::trust::restrict_library_search() {
        eprintln!(
            "zkminer-witness-broker: the library search could not be limited to System32 ({e})"
        );
    }
    // Its threads, those running and those to come (the runtime's), closed to every other process
    // of the user: a GPU worker at Low could otherwise take one over and with it the broker's keys
    // and connections (`zkminer_prover_protocol::threads`).
    if let Err(e) =
        zkminer_prover_protocol::threads::keep_threads_locked(std::time::Duration::from_secs(1))
    {
        eprintln!("zkminer-witness-broker: closing its threads to other processes: {e}");
        return ExitCode::from(2);
    }
    // Every object it creates from now on (the loader's own threads included) closed to the GPU
    // workers from its creation (`zkminer_prover_protocol::logon::narrow_default_dacl`).
    if let Err(e) = zkminer_prover_protocol::logon::narrow_default_dacl() {
        eprintln!("zkminer-witness-broker: narrowing its default DACL: {e}");
        return ExitCode::from(2);
    }
    use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};

    let ((control, connector), path, mode) = match handles_and_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    if std::env::var_os(UNSANDBOXED_TESTS_ENV).as_deref() != Some(std::ffi::OsStr::new("1")) {
        if !zkminer_witness_broker::fdpass::in_app_container() {
            eprintln!("zkminer-witness-broker: not running in an AppContainer: refusing to serve (the miner starts the broker sandboxed)");
            return ExitCode::from(3);
        }
        // And in the job the miner made for it (a memory cap, and no process beside it): an
        // AppContainer process started some other way would serve with neither.
        if let Err(why) = zkminer_witness_winsandbox::in_confining_job() {
            eprintln!("zkminer-witness-broker: not confined by the broker's job ({why}): refusing to serve (the miner starts the broker sandboxed)");
            return ExitCode::from(3);
        }
    }
    let mut config = match BrokerConfig::load(&path, mode) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("zkminer-witness-broker: {e}");
            return ExitCode::from(2);
        }
    };
    for (h, what) in [(control, "control"), (connector, "connector")] {
        // SAFETY: a value the miner passed as an inherited handle; only borrowed for the check.
        let borrowed = unsafe { std::os::windows::io::BorrowedHandle::borrow_raw(h as RawHandle) };
        if !zkminer_witness_broker::fdpass::is_pipe(borrowed) {
            eprintln!("zkminer-witness-broker: the {what} handle is not a pipe");
            return ExitCode::from(2);
        }
    }
    // SAFETY: the values name the inherited pipe ends the miner passed for exactly this (checked
    // above); each is owned here alone.
    let (control, connector) = unsafe {
        (
            OwnedHandle::from_raw_handle(control as RawHandle),
            OwnedHandle::from_raw_handle(connector as RawHandle),
        )
    };
    match HostFacts::gather(&config, &RealEgress) {
        Ok(h) => {
            if let Err(e) = config.validate_host(&h) {
                eprintln!("zkminer-witness-broker: {e}");
                return ExitCode::from(2);
            }
            config.host = Some(h);
        }
        Err(e) => {
            eprintln!("zkminer-witness-broker: reading the host's interfaces: {e}");
            return ExitCode::from(2);
        }
    }
    // Its own directory inside spool_dir, which the miner made and granted to this AppContainer
    // (nothing else of spool_dir is). Outside one (this crate's tests) nobody made it.
    let work = config.spool_work_dir();
    if !work.is_dir() {
        if let Err(e) = std::fs::DirBuilder::new().recursive(true).create(&work) {
            eprintln!(
                "zkminer-witness-broker: its directory in spool_dir ({}): {e}",
                work.display()
            );
            return ExitCode::from(2);
        }
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(WORKER_THREADS)
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("zkminer-witness-broker: tokio runtime: {e}");
            return ExitCode::from(1);
        }
    };
    tracing_subscriber::fmt()
        .with_writer(Redacting(std::io::stderr))
        .with_ansi(false)
        .with_env_filter(env_filter(std::env::var("RUST_LOG").ok().as_deref()))
        .init();
    match runtime.block_on(serve(config, control, connector)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "broker stopped");
            ExitCode::from(1)
        }
    }
}
