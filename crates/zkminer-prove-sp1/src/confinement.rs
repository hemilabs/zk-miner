//! Workers that run requester guests are confined (`zkminer_witness_sandbox::confine`), and so is
//! the `sp1-gpu-server` an SP1 worker starts, which runs the guests of every proof.
//!
//! **The worker.** The first command that runs a guest or reaches the server (`Execute`,
//! `ProgramId`, `Prove`, `Benchmark`) first confines this process, every thread it has and
//! everything it starts, for the rest of its life ([`confine`]): no new socket, no `connect` (only
//! Unix stream and seqpacket pairs, which the SDK's tokio runtime and Rust's `Command` make, and
//! which connect only their two ends). A worker that only measures ([`crate::sp1_measure_only`])
//! keeps no socket. A proving worker first starts its server and connects to it (`build_prover`),
//! then confines itself keeping that one connection and nothing else. Files: read the system's, what
//! a release ships beside this binary (the server builds and their libraries: never its directory
//! as a whole, which beside the miner is the one that holds the key),
//! `LD_LIBRARY_PATH` and `~/.sp1`; write only its private temporary directory (`TMPDIR`, made at
//! startup by [`prepare`], where the SDK's executor puts its runner, which it may also execute).
//! Nothing in `/dev/shm`: SP1's executor shares the guest's memory and trace ring with its runner
//! through file descriptors (memfds), which no path reaches, and what SP1's final-wrap provers would
//! put in `/dev/shm` goes to the private directory too (`SP1_SHM_DIR`). No signal to the miner or
//! another worker; `/proc` is readable (the executor's memory monitor reads its runner child's
//! entries), but not another process's memory or environment. (The runner, and the memory shared
//! with it, are SP1's native executor's. The portable one, which zk-miner builds
//! (`crate::executor_build`), runs the guest in the worker's own process, or the server's.)
//!
//! **The server.** The SDK starts the server as `~/.sp1/bin/<SP1_GPU_SERVER_NAME>`. A proving worker
//! points that name at [`SHIM_PREFIX`]`<the real name>`, a link to this binary, and the real
//! server's path in [`REAL_SERVER_ENV`] ([`route_server_through_shim`]). Started under that name,
//! this binary is the shim ([`run_if_shim`]): it runs the real server confined, under a supervisor
//! (`zkminer_witness_sandbox::supervise`): its own listener and the CUDA driver's until it accepts
//! its first connection, no socket, `bind` or `listen` after, never `connect`; Landlock as for the
//! worker, plus executing itself (its Groth16 CPU helper), the host-wide Groth16 queue's lock files
//! (`SP1_GROTH16_QUEUE_DIR`, `~/.zkminer/locks` unless the operator put it elsewhere) and creating
//! its socket in the worker's private temporary directory, and nowhere else; `/dev/null` for stdin.
//! The server ends when the worker does.
//!
//! **The server's socket.** The SDK and the server put it at `<directory>/<name>-<id>.sock`, in
//! `/tmp` unless [`SOCKET_DIR_ENV`] names a directory. `/tmp` is every local user's to write to, and
//! the path there was the same on every host: another user who made it first kept the server from
//! binding it (no SP1 proof, on jobs already claimed), or listened there in the server's place. So a
//! proving worker names its private temporary directory (made by `mkdtemp` with mode 0700, this
//! user's, one for each worker and removed after it) for the SDK and the server
//! ([`route_server_through_shim`]), and the server may create sockets there only. The socket is
//! therefore `<TMPDIR>/zkminer-confined-<name>-<id>.sock`, where no other user can reach it; each end
//! also refuses a peer that runs as another user (the SDK's transport).
//!
//! Neither may change a file's mode. The SDK's executor unpacks its runner into `TMPDIR` and makes
//! it executable: the worker puts its runner there before it confines itself, without running
//! anything (`place_executor_runner`, in `main`), and the server's supervisor makes the server's
//! executable for it (the runner directory given to `run_supervised`).
//!
//! The one-time setup that needs the network (`Warmup`: the Groth16 circuit download) runs before;
//! a `Warmup` after refuses rather than download. A server the SDK would download (absent, or another
//! version) is refused (`server_needs_no_download`).

#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};

/// The prefix of the name the SDK runs the server under, which makes this binary the shim.
pub(crate) const SHIM_PREFIX: &str = "zkminer-confined-";

/// The absolute path of the real `sp1-gpu-server`, for the shim.
#[cfg(target_os = "linux")]
pub(crate) const REAL_SERVER_ENV: &str = "ZKMINER_SP1_REAL_SERVER";

/// The directory the SDK's client and the server it starts put the server's socket in
/// (`sp1_cuda::client::SOCKET_DIR_ENV`; `/tmp` without it). The server inherits it from the worker.
#[cfg(any(target_os = "linux", test))]
pub(crate) const SOCKET_DIR_ENV: &str = "SP1_GPU_SERVER_SOCKET_DIR";

/// The longest path the address of a Unix socket holds on Linux: `sun_path`'s 108 bytes less the
/// terminating NUL (`sp1_cuda::client::UNIX_SOCKET_PATH_MAX` there).
#[cfg(any(target_os = "linux", test))]
const SOCKET_PATH_MAX: usize = 107;

/// The server's socket for card `device` in the directory `dir`, as the SDK names it after the name
/// it runs the server under (`sdk_name`: [`sdk_server_name`]);
/// `the_socket_is_where_the_sdk_puts_it` holds the two together. `None` for a name no socket could
/// have.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn server_socket_in(dir: &str, sdk_name: &str, device: u32) -> Option<String> {
    if sdk_name.contains('/') {
        return None;
    }
    let base = match sdk_name {
        "" | "sp1-gpu-server" => "sp1-cuda",
        name => name,
    };
    Some(format!(
        "{}/{base}-{device}.sock",
        dir.trim_end_matches('/')
    ))
}

/// Why the server's socket cannot be at `path`, if it cannot: the address of a Unix socket holds
/// [`SOCKET_PATH_MAX`] bytes, and `bind` and `connect` fail on a longer path. The directory is this
/// worker's private one, made below `TMPDIR`, which is the part an operator can shorten.
#[cfg(any(target_os = "linux", test))]
fn socket_path_problem(path: &str) -> Option<String> {
    (path.len() > SOCKET_PATH_MAX).then(|| {
        format!(
            "the server's socket would be at {path}, which is {} bytes long, and the path of a \
             Unix socket holds at most {SOCKET_PATH_MAX}: start the miner with a shorter TMPDIR \
             (this worker's private directory is made below it), or with none, for /tmp",
            path.len()
        )
    })
}

/// What is wrong with a directory that is to hold the server's socket, if anything, from what
/// `lstat` says of it: it must be a directory itself (not a link to one, which whoever owns the link
/// could point elsewhere), this user's (`me`), and closed to every other user (no permission bit for
/// the group or for others in `mode`), so that nobody else can put a socket, or anything, in it.
#[cfg(any(target_os = "linux", test))]
fn private_dir_problem(
    is_dir: bool,
    is_symlink: bool,
    owner: u32,
    me: u32,
    mode: u32,
) -> Option<String> {
    if is_symlink {
        Some("is a symbolic link".to_string())
    } else if !is_dir {
        Some("is not a directory".to_string())
    } else if owner != me {
        Some(format!(
            "belongs to uid {owner}, not to this user (uid {me})"
        ))
    } else if mode & 0o077 != 0 {
        Some(format!("is open to other users (mode {:o})", mode & 0o7777))
    } else {
        None
    }
}

/// `dir`, when it can hold the server's socket ([`private_dir_problem`]), or why it cannot.
#[cfg(target_os = "linux")]
fn check_socket_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    match private_dir_problem(
        meta.is_dir(),
        meta.file_type().is_symlink(),
        meta.uid(),
        me,
        meta.mode(),
    ) {
        None => Ok(()),
        Some(problem) => Err(format!(
            "{} {problem}, so the server's socket cannot be kept there",
            dir.display()
        )),
    }
}

/// The directory [`SOCKET_DIR_ENV`] names for the server's socket, when it is one no other user can
/// reach ([`check_socket_dir`]); else why no server may be started.
#[cfg(target_os = "linux")]
fn socket_dir_from_env() -> Result<PathBuf, String> {
    let dir = std::env::var_os(SOCKET_DIR_ENV)
        .map(PathBuf::from)
        .filter(|d| d.is_absolute())
        .ok_or_else(|| format!("{SOCKET_DIR_ENV} names no directory for the server's socket"))?;
    check_socket_dir(&dir)?;
    Ok(dir)
}

/// The name the SDK runs the server under, and names its socket after: `SP1_GPU_SERVER_NAME` as it
/// is now (the shim's name once [`route_server_through_shim`] ran), else the SDK's default.
#[cfg(target_os = "linux")]
pub(crate) fn sdk_server_name() -> String {
    std::env::var("SP1_GPU_SERVER_NAME")
        .ok()
        .filter(|name| !name.is_empty() && !name.contains('/'))
        .unwrap_or_else(|| "sp1-gpu-server".to_string())
}

/// `~/.sp1/bin`, as the SDK finds it.
#[cfg(target_os = "linux")]
fn sp1_bin_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".sp1/bin"))
}

/// Whether the SDK will start the server through the shim: the name it runs points at a link to this
/// binary and the real server is named, and its socket will be in a directory no other user can
/// reach. `build_prover` starts no server otherwise.
#[cfg(target_os = "linux")]
pub(crate) fn server_routed_through_shim() -> Result<(), String> {
    let name = sdk_server_name();
    if !name.starts_with(SHIM_PREFIX) {
        return Err(format!(
            "SP1_GPU_SERVER_NAME is {name:?}, not the confining shim: the server would run \
             unconfined"
        ));
    }
    let real = std::env::var_os(REAL_SERVER_ENV)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && p.is_file())
        .ok_or_else(|| format!("{REAL_SERVER_ENV} names no server"))?;
    let shim = sp1_bin_dir().ok_or("$HOME is not set")?.join(&name);
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let target = std::fs::canonicalize(&shim).map_err(|e| format!("{}: {e}", shim.display()))?;
    if target != std::fs::canonicalize(&exe).map_err(|e| e.to_string())? {
        return Err(format!(
            "{} is not this worker ({}), so it would not confine the server",
            shim.display(),
            exe.display()
        ));
    }
    let _ = real;
    // Never in `/tmp`, nor in any directory another user can write to (see the module docs).
    socket_dir_from_env()?;
    Ok(())
}

/// At startup, while the process has one thread, for a worker that proves on card `device`: makes
/// the SDK start the server through the shim, with its socket in this worker's private temporary
/// directory (see the module docs). The real server stays where it is (`warmup::server_path`); the
/// link `~/.sp1/bin/zkminer-confined-<name>` to this binary is (re)made.
#[cfg(target_os = "linux")]
pub(crate) fn route_server_through_shim(device: Option<u32>) -> Result<(), String> {
    let real = crate::warmup::server_path().map_err(|e| e.to_string())?;
    let real_name = crate::warmup::server_name();
    let shim_name = format!("{SHIM_PREFIX}{real_name}");
    // Where the server will listen: this worker's private directory, which must be able to hold the
    // socket. Settled here, so that a worker whose server could not listen declines SP1 at its
    // handshake, before any job is claimed for it. Without a device the SDK uses card 0.
    let sockets = imp::socket_dir()?;
    let socket = server_socket_in(&sockets, &shim_name, device.unwrap_or(0))
        .ok_or_else(|| format!("{shim_name:?} names no socket"))?;
    if let Some(problem) = socket_path_problem(&socket) {
        return Err(problem);
    }
    let dir = sp1_bin_dir().ok_or("$HOME is not set")?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // The servers' host-wide Groth16 queue (lock files): the miner's (as the dispatcher sets it),
    // never `/dev/shm`, which a confined server cannot reach: an operator's directory there is
    // refused, as the server's confinement would grant it. It must exist before the server is
    // confined to it; where it cannot be made, SP1 proves without the queue, and says so. The
    // default, `~/.zkminer/locks`, is private to this user.
    let queue = std::env::var_os("SP1_GROTH16_QUEUE_DIR")
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
        .or_else(|| home().map(|h| zkminer_prover_protocol::types::sp1_groth16_queue_dir(&h)))
        .ok_or("$HOME is not set")?;
    if imp::reaches_dev_shm(&queue) {
        return Err(format!(
            "SP1_GROTH16_QUEUE_DIR is {}, which is or holds /dev/shm: a confined SP1 server is \
             given no part of /dev/shm. Point it at a directory on disk, or unset it for \
             ~/.zkminer/locks",
            queue.display()
        ));
    }
    // Nor any place the miner runs or reads from: the server may write everything below it.
    if let Some(why) = zkminer_witness_sandbox::confine::writable_dir_refusal(&queue) {
        return Err(format!(
            "SP1_GROTH16_QUEUE_DIR: {why}, or unset it for ~/.zkminer/locks"
        ));
    }
    if home().is_some_and(|h| queue == zkminer_prover_protocol::types::sp1_groth16_queue_dir(&h)) {
        private_dir(&queue);
    } else {
        let _ = std::fs::create_dir_all(&queue);
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let link = dir.join(&shim_name);
    let current = std::fs::read_link(&link).ok();
    if current.as_deref() != Some(exe.as_path()) {
        // A new link under a temporary name, renamed over the old one: never a moment without it.
        let tmp = dir.join(format!(".{shim_name}.{}.tmp", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        std::os::unix::fs::symlink(&exe, &tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &link).map_err(|e| format!("{}: {e}", link.display()))?;
    }
    // SAFETY: called from `main` before any thread exists.
    unsafe {
        std::env::set_var(REAL_SERVER_ENV, &real);
        std::env::set_var("SP1_GPU_SERVER_NAME", &shim_name);
        std::env::set_var("SP1_GROTH16_QUEUE_DIR", &queue);
        // Whatever the worker was started with: the socket is never where another user could be.
        std::env::set_var(SOCKET_DIR_ENV, &sockets);
    }
    server_routed_through_shim()
}

/// Makes `dir` (and its parents) with mode 0700, or makes an existing one of this user's 0700: the
/// default Groth16 queue's lock files are this user's alone. Best effort, as making the queue is.
#[cfg(target_os = "linux")]
fn private_dir(dir: &Path) {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    if let Some(parent) = dir.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // Not through a link: only a directory of this user's own is changed.
            let Ok(meta) = std::fs::symlink_metadata(dir) else {
                return;
            };
            // SAFETY: geteuid has no preconditions.
            let me = unsafe { libc::geteuid() };
            if meta.is_dir() && meta.uid() == me && meta.mode() & 0o077 != 0 {
                if let Err(e) =
                    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                {
                    tracing::warn!("cannot make {} private: {e}", dir.display());
                }
            }
        }
        Err(e) => tracing::warn!("cannot make {}: {e}", dir.display()),
    }
}

/// `$HOME`, if set.
#[cfg(target_os = "linux")]
fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

#[cfg(target_os = "linux")]
mod imp {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;

    use zkminer_witness_sandbox::confine::{self, Confinement, Rights, Sockets};

    use super::home;

    /// The private temporary directory [`prepare`] made.
    static TMPDIR: OnceLock<PathBuf> = OnceLock::new();

    /// At startup, while the process has one thread: a private temporary directory, which `TMPDIR`
    /// then names for everything in this process and its server (the SDK's executor runner, gnark's
    /// files), and `SP1_SHM_DIR` for whatever SP1's final-wrap provers would put in `/dev/shm`.
    pub fn prepare() {
        match confine::private_tmpdir("sp1") {
            Ok(dir) => {
                // SAFETY: called from `main` before any thread exists.
                unsafe {
                    std::env::set_var("TMPDIR", &dir);
                    std::env::set_var("SP1_SHM_DIR", &dir);
                }
                let _ = TMPDIR.set(dir);
            }
            Err(e) => eprintln!(
                "cannot make a private temporary directory ({e}); this worker will refuse to run \
                 guests"
            ),
        }
    }

    /// The private temporary directory [`prepare`] made, if it made one.
    pub fn private_tmp() -> Option<&'static Path> {
        TMPDIR.get().map(PathBuf::as_path)
    }

    /// The directory the server's socket is kept in: the private temporary directory [`prepare`]
    /// made, checked again to be one no other user can reach. An error without one: the socket is
    /// never put in a directory this worker did not make for itself.
    pub fn socket_dir() -> Result<String, String> {
        let dir = TMPDIR.get().ok_or(
            "this worker has no private temporary directory to keep the server's socket in",
        )?;
        super::check_socket_dir(dir)?;
        // The SDK reads the variable as text.
        dir.to_str().map(str::to_string).ok_or_else(|| {
            format!(
                "{} is not UTF-8, so the server's socket cannot be kept there: start the miner \
                 with a TMPDIR that is",
                dir.display()
            )
        })
    }

    pub fn is_confined() -> bool {
        confine::is_active()
    }

    /// Confines this worker; `keep_server`: it proves, and keeps its connection to its server.
    /// Either way the SDK's runtime needs a stream pair, which only the [`Sockets::KeepConnected`]
    /// policy allows; a measuring worker has no connection to keep.
    pub fn confine(keep_server: bool) -> Result<(), String> {
        if confine::report().is_some() {
            // Confined already: the sockets and the filesystems within reach, again.
            return confine::recheck().map_err(|e| e.to_string());
        }
        let tmp = TMPDIR
            .get()
            .ok_or("no private temporary directory to confine this worker to")?;
        let c = worker_policy(tmp, keep_server, witness_read_dir().as_deref());
        let report = confine::confine_all_threads(&c).map_err(|e| e.to_string())?;
        tracing::info!("worker confined: {report}");
        Ok(())
    }

    /// The worker's confinement: see the module docs. `witness`: the retention store its witness
    /// proofs read (`witness_read_dir`).
    fn worker_policy(tmp: &Path, keep_server: bool, witness: Option<&Path>) -> Confinement {
        let mut c = Confinement::with_system(Sockets::KeepConnected);
        common_rules(&mut c, tmp);
        // A witness proof reads its `W` from the retention store (the dispatcher's
        // `WITNESS_READ_DIR_ENV`), possibly after an earlier command confined this worker: read only,
        // for a proving worker alone (a measuring one, and the server, read no witness input). Not
        // in or above `/dev/shm`.
        if let Some(dir) = witness
            .filter(|_| keep_server)
            .filter(|d| !reaches_dev_shm(d))
        {
            c.allow(dir, Rights::READ);
        }
        if keep_server {
            // A later warm-up asks the server about its Groth16 helper (`--sp1-groth16-cpu-helper
            // --help`, `--prepare`); what it starts is confined as this worker is.
            if let Ok(server) = crate::warmup::server_path() {
                c.allow(server, Rights::EXEC);
            }
        }
        c
    }

    /// The retention store a witness proof reads from, when the dispatcher named one that reaches no
    /// part of `/dev/shm`.
    fn witness_read_dir() -> Option<PathBuf> {
        std::env::var_os(zkminer_prover_protocol::types::WITNESS_READ_DIR_ENV)
            .filter(|d| !d.is_empty())
            .map(PathBuf::from)
            .filter(|d| !reaches_dev_shm(d))
    }

    /// What the worker and its server both need.
    fn common_rules(c: &mut Confinement, tmp: &Path) {
        // Of this binary's directory only what a release ships beside a worker (the server's CUDA
        // runtime, the HIP and SYCL builds' libraries), and no library directory that would hand
        // over the rest: `main` puts this directory on the server's library path, and installed
        // beside the miner it holds the key file, the config and the lock journal.
        c.allow_own_dir();
        c.allow_library_dirs();
        // The SDK's executor extracts its runner here and runs it. (It shares the guest's memory
        // image and trace ring with the runner through file descriptors, which need no path.)
        c.allow(tmp, Rights::WRITE | Rights::EXEC);
        // All of `/proc`, not only this process's: the executor's memory monitor (`sysinfo`) reads
        // its runner child's `/proc/<pid>/{stat,statm,io,exe}`, and the worker its server's
        // `/proc/<pid>/stat`, at pids no rule can name in advance.
        c.allow("/proc", Rights::READ);
        if let Some(h) = home() {
            c.allow(h.join(".sp1"), Rights::READ);
        }
        for var in ["SP1_GROTH16_CIRCUIT_PATH", "SP1_PLONK_CIRCUIT_PATH"] {
            if let Some(p) = std::env::var_os(var).filter(|p| !p.is_empty()) {
                c.allow(PathBuf::from(p), Rights::READ);
            }
        }
    }

    /// Whether `path` is `/dev/shm`, is in it, or holds it, once resolved (through a symbolic link
    /// such as `/run/shm` too, and for a path that does not exist yet, through its nearest existing
    /// ancestor). No SP1 process is given any of it.
    pub(crate) fn reaches_dev_shm(path: &Path) -> bool {
        let shm = Path::new("/dev/shm");
        let real_shm = std::fs::canonicalize(shm).unwrap_or_else(|_| shm.to_path_buf());
        let resolved = resolve(path);
        [path.to_path_buf(), resolved].iter().any(|p| {
            [shm, real_shm.as_path()]
                .iter()
                .any(|s| s.starts_with(p) || p.starts_with(s))
        })
    }

    /// `path` with every symbolic link resolved, as far as it exists; the rest as it is.
    fn resolve(path: &Path) -> PathBuf {
        let mut rest = Vec::new();
        let mut at = path;
        loop {
            if let Ok(real) = std::fs::canonicalize(at) {
                return rest.iter().rev().fold(real, |p, part| p.join(part));
            }
            match (at.parent(), at.file_name()) {
                (Some(parent), Some(name)) => {
                    rest.push(name.to_os_string());
                    at = parent;
                }
                _ => return path.to_path_buf(),
            }
        }
    }

    /// The server's confinement: see the module docs. `sockets`: the directory its socket is kept
    /// in (the worker's private one). `queue`: the host-wide Groth16 queue
    /// (`SP1_GROTH16_QUEUE_DIR`, which `route_server_through_shim` names), never granted where it
    /// reaches `/dev/shm`.
    fn server_policy(real: &Path, tmp: &Path, sockets: &Path, queue: Option<&Path>) -> Confinement {
        let mut c = Confinement::with_system(Sockets::Supervised);
        common_rules(&mut c, tmp);
        // Its own listener, before its first connection (bind is the supervisor's to allow): in the
        // directory its worker keeps for it and nowhere else. Not in `/tmp`, where it used to be:
        // what another user put there is not the server's to meet, and nothing else the server
        // runs makes a socket file (the CUDA driver's own listener has no file).
        c.allow(sockets, Rights::MAKE_SOCK);
        // Its Groth16 CPU helper is itself, started again.
        c.allow(real, Rights::EXEC);
        if let Some(dir) = queue.filter(|dir| !reaches_dev_shm(dir)) {
            c.allow(dir, Rights::WRITE);
        }
        // What is shipped beside the server (its `-lib` directory), as for the worker's own.
        if let Some(dir) = real.parent() {
            c.allow_program_dir(dir);
        }
        c.allow_gpu_devices();
        if crate::warmup::server_name().ends_with("-hip") {
            // ROCm starts its threads with a CPU set, which glibc applies by thread id: without
            // this the HIP server finds no device.
            c.allow_thread_affinity();
        }
        if let Some(h) = home() {
            // The CUDA driver's JIT cache, read only: the server carries code for its cards.
            c.allow(h.join(".nv"), Rights::READ);
        }
        // The SYCL build compiles kernels on first use and caches them.
        let cache = std::env::var_os("XDG_CACHE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| home().map(|h| h.join(".cache")));
        if let Some(cache) = cache {
            if crate::warmup::server_name().ends_with("-sycl") {
                for name in ["libsycl_cache", "neo_compiler_cache"] {
                    let dir = cache.join(name);
                    // Not where the miner runs or reads from (an XDG_CACHE_HOME that names such a
                    // place): the server then compiles its kernels anew every time.
                    if let Some(why) = confine::writable_dir_refusal(&dir) {
                        eprintln!("zkminer: no kernel cache for sp1-gpu-server: {why}");
                        continue;
                    }
                    let _ = std::fs::create_dir_all(&dir);
                    c.allow(dir, Rights::WRITE);
                }
            }
        }
        c
    }

    /// The shim's work, in server mode: run the real server confined and supervised; its exit
    /// code.
    pub fn shim_server(real: &Path) -> i32 {
        // The SDK leaves the worker's stdin (the miner's command pipe) to what it starts: the
        // supervisor reads nothing, and the server gets `/dev/null` (`supervise`).
        // SAFETY: opening /dev/null and duplicating it onto fd 0.
        unsafe {
            let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
            if null >= 0 {
                libc::dup2(null, 0);
                libc::close(null);
            }
        }
        let Some(tmp) = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .filter(|t| t.is_absolute() && t.is_dir() && t != Path::new("/tmp"))
        else {
            eprintln!("zkminer: no private TMPDIR for sp1-gpu-server; refusing to start it");
            return 1;
        };
        // The server's socket goes where the worker said, a directory no other user can reach (its
        // private one), or no server is started: never in `/tmp`.
        let sockets = match super::socket_dir_from_env() {
            Ok(dir) => dir,
            Err(why) => {
                eprintln!(
                    "zkminer: no private directory for sp1-gpu-server's socket ({why}); refusing \
                     to start it"
                );
                return 1;
            }
        };
        // A killed server's socket there (one this worker started before), which a confined
        // server need not be able to remove.
        let device = std::env::var("CUDA_VISIBLE_DEVICES")
            .ok()
            .and_then(|d| d.trim().parse::<u32>().ok())
            .unwrap_or(0);
        let socket = sockets
            .to_str()
            .and_then(|dir| super::server_socket_in(dir, &super::sdk_server_name(), device))
            .map(PathBuf::from);
        if let Some(socket) = socket.filter(|socket| {
            std::fs::symlink_metadata(socket).is_ok_and(|m| {
                use std::os::unix::fs::FileTypeExt;
                m.file_type().is_socket()
            })
        }) {
            let _ = std::fs::remove_file(socket);
        }
        let queue = std::env::var_os("SP1_GROTH16_QUEUE_DIR")
            .filter(|d| !d.is_empty())
            .map(PathBuf::from);
        if let Some(dir) = queue.as_deref().filter(|dir| reaches_dev_shm(dir)) {
            eprintln!(
                "zkminer: SP1_GROTH16_QUEUE_DIR ({}) is or holds /dev/shm, which no SP1 process \
                 is given; refusing to start sp1-gpu-server",
                dir.display()
            );
            return 1;
        }
        if let Some(why) = queue.as_deref().and_then(confine::writable_dir_refusal) {
            eprintln!("zkminer: SP1_GROTH16_QUEUE_DIR: {why}; refusing to start sp1-gpu-server");
            return 1;
        }
        let c = server_policy(real, &tmp, &sockets, queue.as_deref());
        let args: Vec<OsString> = Vec::new();
        // The executor in the server unpacks its runner into `TMPDIR` and makes it executable,
        // which the supervisor does for it (the server may not change a file's mode itself).
        match zkminer_witness_sandbox::supervise::run_supervised(real, &args, &c, Some(&tmp)) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("zkminer: cannot run sp1-gpu-server confined: {e}");
                1
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Neither the worker (measuring or proving) nor its server may open, create or remove
        /// anything in `/dev/shm`, whatever queue directory an operator names. The one rule above
        /// it is the system's listing of `/dev`, which opens no file.
        #[test]
        fn no_confinement_reaches_dev_shm() {
            let tmp =
                std::env::temp_dir().join(format!("zkminer-sp1-policy-{}", std::process::id()));
            std::fs::create_dir_all(&tmp).unwrap();
            let server = std::env::current_exe().unwrap();
            let home_queue = tmp.join(".zkminer/locks");
            let mut policies = vec![
                ("measuring worker", worker_policy(&tmp, false, None)),
                ("proving worker", worker_policy(&tmp, true, None)),
                ("server", server_policy(&server, &tmp, &tmp, None)),
                (
                    "server",
                    server_policy(&server, &tmp, &tmp, Some(&home_queue)),
                ),
            ];
            // An operator's queue directory in /dev/shm, of it, above it, or through a link.
            let link = tmp.join("shm-link");
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink("/dev/shm", &link).unwrap();
            let queues = [
                PathBuf::from("/dev/shm"),
                PathBuf::from("/dev/shm/"),
                PathBuf::from("/dev/shm/zkminer-locks"),
                PathBuf::from("/dev/shm/not/made/yet"),
                PathBuf::from("/dev"),
                PathBuf::from("/"),
                link.clone(),
                link.join("locks"),
                PathBuf::from("/dev/./shm/../shm/locks"),
            ];
            for queue in &queues {
                policies.push((
                    "proving worker",
                    worker_policy(&tmp, true, Some(queue.as_path())),
                ));
                assert!(
                    reaches_dev_shm(queue),
                    "{} is not seen to reach /dev/shm",
                    queue.display()
                );
                policies.push(("server", server_policy(&server, &tmp, &tmp, Some(queue))));
            }
            assert!(!reaches_dev_shm(&home_queue));
            assert!(!reaches_dev_shm(Path::new("/run/lock")));
            for (what, c) in policies {
                for (path, rights) in c.rules() {
                    if reaches_dev_shm(path) {
                        assert!(
                            *rights == Rights::LIST && path == Path::new("/dev"),
                            "the {what}'s rule on {} ({rights:?}) reaches /dev/shm",
                            path.display()
                        );
                    }
                }
            }
            let _ = std::fs::remove_dir_all(&tmp);
        }

        /// Neither the worker nor its server is granted the directory this binary is in, whole or
        /// for listing, nor one above it: only entries of it that a release ships beside a worker.
        /// In `~/.zkminer`, beside the miner, the key file is then out of their reach.
        #[test]
        fn the_workers_own_directory_is_not_granted() {
            let tmp =
                std::env::temp_dir().join(format!("zkminer-sp1-owndir-{}", std::process::id()));
            std::fs::create_dir_all(&tmp).unwrap();
            let exe = std::env::current_exe().unwrap();
            let dir = exe.parent().unwrap();
            for (what, c) in [
                ("measuring worker", worker_policy(&tmp, false, None)),
                ("proving worker", worker_policy(&tmp, true, None)),
                // A server installed beside the worker.
                ("server", server_policy(&exe, &tmp, &tmp, None)),
            ] {
                assert!(c.rules().iter().any(|(p, _)| p == &exe), "{what}");
                for (path, rights) in c.rules() {
                    assert!(
                        !dir.starts_with(path),
                        "the {what}'s rule on {} ({rights:?}) reaches this binary's directory",
                        path.display()
                    );
                    if path.parent() == Some(dir) && path != &exe {
                        let name = path.file_name().unwrap().to_string_lossy();
                        assert!(
                            !zkminer_witness_sandbox::reach::is_miner_state(&name),
                            "{what}: {name}"
                        );
                    }
                }
            }
            let _ = std::fs::remove_dir_all(&tmp);
        }

        /// A proving worker reads the retention store its witness proofs' `W` is in (so a witness
        /// proof after its first command still opens it), and only reads it; a measuring worker and
        /// the server get none of it.
        #[test]
        fn a_proving_worker_reads_the_retention_store_and_nothing_more() {
            let tmp =
                std::env::temp_dir().join(format!("zkminer-sp1-witness-{}", std::process::id()));
            let store = tmp.join("retention");
            std::fs::create_dir_all(&store).unwrap();
            let rule = |c: &Confinement| {
                c.rules()
                    .iter()
                    .find(|(p, _)| p.as_path() == store.as_path())
                    .map(|(_, r)| *r)
            };
            assert_eq!(
                rule(&worker_policy(&tmp, true, Some(store.as_path()))),
                Some(Rights::READ)
            );
            assert_eq!(
                rule(&worker_policy(&tmp, false, Some(store.as_path()))),
                None
            );
            assert_eq!(rule(&worker_policy(&tmp, true, None)), None);
            let server = std::env::current_exe().unwrap();
            assert_eq!(rule(&server_policy(&server, &tmp, &tmp, None)), None);
            let _ = std::fs::remove_dir_all(&tmp);
        }

        /// The server may create a socket in the directory its worker keeps for it and nowhere
        /// else: no rule of its confinement names `/tmp`, where any other user could have put
        /// something at its socket's path first. Neither worker may create one anywhere.
        #[test]
        fn the_server_makes_sockets_in_its_workers_directory_only() {
            let tmp =
                std::env::temp_dir().join(format!("zkminer-sp1-sockets-{}", std::process::id()));
            let sockets = tmp.join("private");
            std::fs::create_dir_all(&sockets).unwrap();
            let server = std::env::current_exe().unwrap();
            let c = server_policy(&server, &tmp, &sockets, None);
            let makes_sockets: Vec<&Path> = c
                .rules()
                .iter()
                .filter(|(_, rights)| *rights == Rights::MAKE_SOCK)
                .map(|(path, _)| path.as_path())
                .collect();
            assert_eq!(makes_sockets, [sockets.as_path()]);
            for policy in [
                c,
                worker_policy(&tmp, true, None),
                worker_policy(&tmp, false, None),
            ] {
                for (path, rights) in policy.rules() {
                    assert_ne!(path.as_path(), Path::new("/tmp"), "{rights:?}");
                }
            }
            for worker in [
                worker_policy(&tmp, true, None),
                worker_policy(&tmp, false, None),
            ] {
                assert!(worker
                    .rules()
                    .iter()
                    .all(|(_, rights)| *rights != Rights::MAKE_SOCK));
            }
            let _ = std::fs::remove_dir_all(&tmp);
        }
    }
}

/// Where the server's socket is kept: the parts that decide it, which run on every host.
#[cfg(test)]
mod socket_tests {
    use super::{
        private_dir_problem, server_socket_in, socket_path_problem, SHIM_PREFIX, SOCKET_DIR_ENV,
        SOCKET_PATH_MAX,
    };

    /// The worker's own idea of the socket's path (what its shim clears a stale socket from, and
    /// what must fit a socket address) is the SDK's, which is where the client connects and the
    /// server listens.
    #[test]
    fn the_socket_is_where_the_sdk_puts_it() {
        assert_eq!(SOCKET_DIR_ENV, sp1_cuda::client::SOCKET_DIR_ENV);
        #[cfg(target_os = "linux")]
        assert_eq!(SOCKET_PATH_MAX, sp1_cuda::client::UNIX_SOCKET_PATH_MAX);
        for dir in ["/tmp/zkminer-sp1-4242-AbCdEf", "/run/user/1000/", "/tmp"] {
            for name in [
                "",
                "sp1-gpu-server",
                "zkminer-confined-sp1-gpu-server",
                "zkminer-confined-sp1-gpu-server-hip",
                "zkminer-confined-sp1-gpu-server-sycl",
            ] {
                for device in [0, 1, 7, 12] {
                    assert_eq!(
                        server_socket_in(dir, name, device).unwrap(),
                        sp1_cuda::client::unix_socket_path(
                            Some(dir),
                            Some(name),
                            device,
                            SOCKET_PATH_MAX
                        )
                        .unwrap(),
                        "{dir} {name:?} {device}"
                    );
                }
            }
        }
        assert_eq!(
            server_socket_in(
                "/tmp/zkminer-sp1-4242-AbCdEf",
                "zkminer-confined-sp1-gpu-server",
                0
            )
            .as_deref(),
            Some("/tmp/zkminer-sp1-4242-AbCdEf/zkminer-confined-sp1-gpu-server-0.sock")
        );
        // A name that would put the socket in another directory names none.
        assert_eq!(server_socket_in("/tmp/private", "../x", 0), None);
        assert_eq!(server_socket_in("/tmp/private", "a/b", 0), None);
    }

    /// A private directory below `/tmp`, or below an operator's `TMPDIR` of ordinary length, holds
    /// the socket of the longest-named server on any card; a path the address of a socket cannot
    /// hold is refused in words that say what to shorten, and the SDK refuses the same paths.
    #[test]
    fn a_socket_path_must_fit_a_socket_address() {
        let longest = format!("{SHIM_PREFIX}sp1-gpu-server-sycl");
        for base in [
            "/tmp",
            "/var/tmp",
            "/var/lib/zkminer/tmp",
            "/home/zkminer/.cache/tmp",
        ] {
            // `private_tmpdir`: zkminer-sp1-<pid>-XXXXXX, with the longest pid Linux gives.
            let dir = format!("{base}/zkminer-sp1-4194304-AbCdEf");
            let socket = server_socket_in(&dir, &longest, 15).unwrap();
            assert_eq!(socket_path_problem(&socket), None, "{socket}");
        }
        let dir = format!("/{}/zkminer-sp1-4194304-AbCdEf", "t".repeat(60));
        let socket = server_socket_in(&dir, &longest, 0).unwrap();
        let problem = socket_path_problem(&socket).expect("too long");
        assert!(
            problem.contains(&socket) && problem.contains("TMPDIR"),
            "{problem}"
        );
        assert!(
            problem.contains(&format!("at most {SOCKET_PATH_MAX}")),
            "{problem}"
        );
        assert!(
            sp1_cuda::client::unix_socket_path(Some(&dir), Some(&longest), 0, SOCKET_PATH_MAX)
                .is_err()
        );
        // To the byte.
        let at_limit = format!("/{}", "s".repeat(SOCKET_PATH_MAX - 1));
        assert_eq!(socket_path_problem(&at_limit), None);
        assert!(socket_path_problem(&format!("{at_limit}s")).is_some());
    }

    /// Only a directory of this user's own that nobody else can enter or write holds the socket: a
    /// link, a file, another user's directory, or one with any group or other permission does not.
    #[test]
    fn only_a_directory_no_other_user_can_reach_holds_the_socket() {
        let (dir, link, me, them) = (true, false, 1000, 1001);
        assert_eq!(private_dir_problem(dir, link, me, me, 0o40700), None);
        assert_eq!(private_dir_problem(dir, link, me, me, 0o700), None);
        // Root's own private directory, for a miner run as root.
        assert_eq!(private_dir_problem(dir, link, 0, 0, 0o40700), None);
        let problem = |is_dir, is_symlink, owner, mode| {
            private_dir_problem(is_dir, is_symlink, owner, me, mode).expect("refused")
        };
        assert!(problem(false, true, me, 0o120777).contains("symbolic link"));
        assert!(problem(false, false, me, 0o100600).contains("not a directory"));
        let theirs = problem(dir, link, them, 0o40700);
        assert!(
            theirs.contains("uid 1001") && theirs.contains("uid 1000"),
            "{theirs}"
        );
        assert!(problem(dir, link, 0, 0o40700).contains("uid 0"));
        for mode in [
            0o40777, 0o41777, 0o40755, 0o40750, 0o40710, 0o40701, 0o40702, 0o40770,
        ] {
            let open = problem(dir, link, me, mode);
            assert!(open.contains("open to other users"), "{mode:o}: {open}");
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod private_dir_tests {
    use std::os::unix::fs::PermissionsExt;

    fn mode(p: &std::path::Path) -> u32 {
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
    }

    /// The default queue directory is made 0700, its parents too if missing, and an existing one
    /// of the user's own that others could reach is made 0700; a link in its place is left alone.
    #[test]
    fn the_default_queue_directory_is_private() {
        let tmp = std::env::temp_dir().join(format!("zkminer-locks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let made = tmp.join("home/.zkminer/locks");
        super::private_dir(&made);
        assert_eq!(mode(&made), 0o700);

        let open = tmp.join("open");
        std::fs::create_dir_all(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o775)).unwrap();
        super::private_dir(&open);
        assert_eq!(mode(&open), 0o700);

        let target = tmp.join("target");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = tmp.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        super::private_dir(&link);
        assert_eq!(mode(&target), 0o755, "a link's target is not changed");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}

#[cfg(target_os = "linux")]
pub(crate) use imp::{confine, is_confined, prepare, private_tmp};

#[cfg(not(target_os = "linux"))]
pub(crate) fn confine(_keep_server: bool) -> Result<(), String> {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn is_confined() -> bool {
    false
}

/// First thing in `main`: if this binary was started as the shim (under a [`SHIM_PREFIX`] name),
/// do the shim's work and exit. Otherwise returns.
#[cfg(target_os = "linux")]
pub(crate) fn run_if_shim() {
    let Some(argv0) = std::env::args_os().next() else {
        return;
    };
    let is_shim = Path::new(&argv0)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with(SHIM_PREFIX));
    if !is_shim {
        return;
    }
    let Some(real) = std::env::var_os(REAL_SERVER_ENV)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && p.is_file())
    else {
        eprintln!("zkminer: {REAL_SERVER_ENV} names no sp1-gpu-server; refusing to start one");
        std::process::exit(1);
    };
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if !args.is_empty() {
        // `--version` and the like, which no requester's bytes reach: the real server as it is.
        use std::os::unix::process::CommandExt;
        let e = std::process::Command::new(&real).args(&args).exec();
        eprintln!("zkminer: cannot run {}: {e}", real.display());
        std::process::exit(127);
    }
    std::process::exit(imp::shim_server(&real));
}
