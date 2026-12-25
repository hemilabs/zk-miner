//! One-time setup before a host's first SP1 proof, done when the dispatcher asks
//! (`WorkerCommand::Warmup`) rather than inside a proof's watchdog.
//!
//! - **Groth16 circuit artifacts** (~8 GB, downloaded once per host). The SDK's own installer
//!   creates the version directory first, then downloads and extracts into it, and treats any
//!   directory it finds as installed. A download cut short, as a first proof's watchdog cuts one
//!   on a fresh host, therefore leaves a torn directory that every later Groth16 proof fails on
//!   until someone deletes it. Here the artifacts are installed (`circuit_install`: a pinned,
//!   verified download kept until the install is in place) into a staging directory under a lock
//!   and renamed into place once complete, and a torn directory is replaced. On Windows the lock,
//!   the download and the staging directory are in a directory no Low process can open
//!   (`zkminer_prover_protocol::windows_labels`), so none can stall the install or hold a file that
//!   keeps its rename from going through.
//! - **The stripped circuit**, where this host's `sp1-gpu-server` runs Groth16 in a helper process
//!   (hemilabs `sp1` from v6.8.1, `--sp1-groth16-cpu-helper`). Building it reads the full circuit:
//!   ~26 s and ~14 GiB at peak, once per host. The server takes its own host-wide final-wrap slot
//!   for it. Older servers prove Groth16 in-process and have nothing to build.
//!
//! The downloads here are the worker's only use of the network, and only before it runs any
//! requester's guest or starts its server (see `confine_worker` in main.rs). Their clients and
//! runtimes are dropped before `warm_up` returns, so no connection outlives them.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use zkminer_prover_protocol::proc::{self, Outcome};

// The directory's completeness rule is shared with the miner, which claims no SP1 job while it
// does not hold (`sp1_circuit`). `sp1-gpu-server` runs the SDK's own check at every Groth16 proof,
// so a directory the warm-up calls complete must pass it too.
#[cfg(test)]
use zkminer_prover_protocol::sp1_circuit::{
    DOWNLOAD_LEFTOVER, REQUIRED_FILES, SDK_COMPLETE_MARKER,
};

/// The argument that makes a hemilabs `sp1-gpu-server` act as its Groth16 CPU helper.
const CPU_HELPER_ARG: &str = "--sp1-groth16-cpu-helper";
/// What the helper's `--help` says about itself.
const CPU_HELPER_ABOUT: &str = "Runs gnark's CPU Groth16 prover";
/// The `--help` probe execs a 125 MB binary that resolves the CUDA runtime, like `--version`.
const HELPER_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// Building the stripped circuit takes ~26 s; leave room for a loaded host and for waiting on the
/// host-wide final-wrap slot behind a proof.
const PREPARE_TIMEOUT: Duration = Duration::from_secs(20 * 60);
/// Enough of the helper's stderr to say why it failed.
const STDERR_CAP: u64 = 64 * 1024;

/// What the warm-up did, for the dispatcher.
pub(crate) struct WarmupReport {
    pub summary: String,
    /// Whether this host's server proves Groth16 in a helper process.
    pub groth16_helper: bool,
}

/// Told a long step's name, and its bytes done and in all when known: `report(step, done, total)`.
pub(crate) type Progress<'a> = dyn FnMut(&str, Option<u64>, Option<u64>) + 'a;

/// Installs the Groth16 circuit artifacts if they are not installed, and builds the stripped
/// circuit where the server supports it. `report(step, done bytes, total bytes)` is told before
/// each long step, and every second during a download or an unpack.
pub(crate) fn warm_up(report: &mut Progress<'_>) -> Result<WarmupReport> {
    let dir = sp1_prover::build::groth16_circuit_artifacts_dir()
        .context("cannot locate the Groth16 circuit artifacts directory")?;
    // A Low-integrity worker (Windows) cannot write `~/.sp1`: the miner installs the artifacts at its
    // own integrity first (`--install-artifacts`). Say so rather than fail inside the install.
    if zkminer_prover_protocol::types::is_low_integrity_worker() && !is_complete(&dir) {
        bail!(
            "the Groth16 circuit artifacts are not installed in {}, and this worker runs at Low \
             integrity, which cannot install them: the miner installs them at Medium integrity \
             before a Low worker's warm-up (`{}`); its log says why that did not",
            dir.display(),
            zkminer_prover_protocol::types::INSTALL_ARTIFACTS_ARG,
        );
    }
    let started = Instant::now();
    let layout = Layout::of(&dir)?;
    let installed = ensure_installed(&dir, |staging| install_circuit(staging, &layout, report))?;
    // In place: the download it was unpacked from is no longer needed. (A Low worker's warm-up
    // cannot remove it, nor needs to: the install before it did.)
    let downloaded = layout.archive_paths();
    let _ = fs::remove_file(&downloaded.archive);
    let _ = fs::remove_file(&downloaded.part);
    let mut summary = format!(
        "Groth16 circuit artifacts {} ({}, {:.0?})",
        installed.describe(),
        dir.display(),
        started.elapsed()
    );

    let server = server_path()?;
    let groth16_helper = server.exists() && server_hosts_groth16_helper(&server);
    if groth16_helper {
        let started = Instant::now();
        report(
            "Preparing the Groth16 circuit (about 30 s on a first run)",
            None,
            None,
        );
        prepare_stripped_circuit(&server, &dir)?;
        summary.push_str(&format!(
            "; stripped circuit ready ({:.0?})",
            started.elapsed()
        ));
    } else {
        summary.push_str("; this sp1-gpu-server proves Groth16 in-process");
    }
    Ok(WarmupReport {
        summary,
        groth16_helper,
    })
}

/// `~/.sp1/bin/sp1-gpu-server` (`.exe` on Windows), where the SDK runs it from. The home directory
/// is found as the SDK finds it ([`sdk_home`]).
pub(crate) fn server_path() -> Result<PathBuf> {
    let home = sdk_home(
        std::env::var_os("HOME"),
        std::env::var_os("USERPROFILE"),
        cfg!(windows),
    )?;
    Ok(home
        .join(".sp1/bin")
        .join(format!("{}{}", server_name(), std::env::consts::EXE_SUFFIX)))
}

/// The home directory the SDK runs the server from, given `HOME` and `USERPROFILE`: `HOME`, or on
/// Windows, which does not set it, `USERPROFILE`. On Windows (`windows`) a `HOME` that is not
/// `USERPROFILE` (compared as Windows does, ignoring case) is refused: the miner's home is the
/// profile, and `%USERPROFILE%\.sp1\bin` is what it installs the server into and `zkminer doctor`
/// checks (and what it sets every worker's `HOME` to). A `HOME` set elsewhere would have the SDK
/// run a server from a directory nothing checks.
fn sdk_home(
    home: Option<std::ffi::OsString>,
    profile: Option<std::ffi::OsString>,
    windows: bool,
) -> Result<PathBuf> {
    let home = home.filter(|home| !home.is_empty());
    let profile = profile.filter(|profile| !profile.is_empty());
    if windows {
        if let (Some(home), Some(profile)) = (&home, &profile) {
            let key = |p: &std::ffi::OsString| {
                p.to_string_lossy()
                    .trim_end_matches(['\\', '/'])
                    .replace('/', "\\")
                    .to_lowercase()
            };
            if key(home) != key(profile) {
                return Err(anyhow!(
                    "HOME ({}) is not this user's profile ({}): the SP1 SDK would run \
                     sp1-gpu-server from below HOME, where the miner neither installs nor checks \
                     it. Unset HOME",
                    PathBuf::from(home).display(),
                    PathBuf::from(profile).display()
                ));
            }
        }
    }
    home.or(profile).map(PathBuf::from).ok_or_else(|| {
        anyhow!(
            "$HOME is not set, and the SP1 SDK requires it to locate ~/.sp1/bin/sp1-gpu-server \
             (it panics without it)"
        )
    })
}

/// The build of `sp1-gpu-server` this worker's SDK runs: `SP1_GPU_SERVER_NAME` (set by the dispatcher
/// for an AMD or Intel card, hemilabs/sp1 #19, and for the Apple GPU), else the platform's default:
/// the CUDA build, or on macOS the Metal build ([`METAL_SERVER_NAME`]), as the SDK of the SP1 Metal
/// port defaults to on an Apple Silicon Mac (V0).
///
/// Once a proving worker routes the SDK through its confining shim (`confinement`), the variable
/// names the shim, `zkminer-confined-<build>`: this is still the build's own name.
pub(crate) fn server_name() -> String {
    server_name_from(std::env::var("SP1_GPU_SERVER_NAME").ok())
}

/// [`server_name`] for a given `SP1_GPU_SERVER_NAME`, without reading the environment.
fn server_name_from(var: Option<String>) -> String {
    let name = var
        .filter(|name| !name.is_empty() && !name.contains('/'))
        .unwrap_or_else(|| DEFAULT_SERVER_NAME.to_string());
    match name.strip_prefix(crate::confinement::SHIM_PREFIX) {
        Some(real) if !real.is_empty() => real.to_string(),
        _ => name,
    }
}

/// The Metal build of `sp1-gpu-server` (SP1 Metal port V0), for the Apple GPU of an Apple Silicon Mac.
/// Nothing downloads it: the release ships it beside the worker.
#[cfg(target_os = "macos")]
pub(crate) const METAL_SERVER_NAME: &str = "sp1-gpu-server-metal";

/// The server a worker runs when `SP1_GPU_SERVER_NAME` names none.
#[cfg(not(target_os = "macos"))]
const DEFAULT_SERVER_NAME: &str = "sp1-gpu-server";
/// The server a worker runs when `SP1_GPU_SERVER_NAME` names none: on a Mac only the Metal build
/// can run (an Intel Mac is refused by `metal_device`, by name, rather than over a missing NVIDIA GPU).
#[cfg(target_os = "macos")]
const DEFAULT_SERVER_NAME: &str = METAL_SERVER_NAME;

/// Whether this worker drives a CUDA card (the default server), rather than the HIP or SYCL build.
pub(crate) fn drives_cuda() -> bool {
    server_name() == "sp1-gpu-server"
}

/// How the artifacts came to be in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Installed {
    AlreadyPresent,
    /// Another worker on this host installed them while this one waited for the lock.
    ByAnother,
    Downloaded,
    /// An earlier attempt finished the install but could not move it into place; this one did.
    Resumed,
}

impl Installed {
    fn describe(self) -> &'static str {
        match self {
            Installed::AlreadyPresent => "already installed",
            Installed::ByAnother => "installed by another worker",
            Installed::Downloaded => "downloaded",
            Installed::Resumed => "moved into place from an earlier attempt",
        }
    }
}

/// Where an install of a circuit directory keeps its lock, its download and its staging
/// directories: on Windows in [`WORK_DIR`] beside the circuit, which no Low process can open
/// (`zkminer_prover_protocol::windows_labels`); elsewhere beside the circuit, as before (the lock
/// is the one the macOS kit's installer takes too).
pub(crate) struct Layout {
    /// The directory holding the circuit directory, `~/.sp1/circuits/groth16`.
    parent: PathBuf,
    /// The circuit directory's name, the version.
    name: String,
    work: PathBuf,
}

/// The work directory's name, in the circuit directory's parent (Windows).
#[cfg(windows)]
const WORK_DIR: &str = ".zkminer-install";

impl Layout {
    pub(crate) fn of(dir: &Path) -> Result<Layout> {
        let parent = dir
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .ok_or_else(|| anyhow!("{} has no parent directory", dir.display()))?
            .to_path_buf();
        let name = dir
            .file_name()
            .ok_or_else(|| anyhow!("{} has no name", dir.display()))?
            .to_string_lossy()
            .into_owned();
        #[cfg(windows)]
        let work = parent.join(WORK_DIR);
        #[cfg(not(windows))]
        let work = parent.clone();
        Ok(Layout { parent, name, work })
    }

    fn lock(&self) -> PathBuf {
        self.work
            .join(format!(".{}.zkminer-install.lock", self.name))
    }

    /// The download: verified, and while it streams (the macOS kit's `.part` name).
    pub(crate) fn archive_paths(&self) -> crate::circuit_install::ArchivePaths {
        let archive = self.work.join(format!(".{}-groth16.tar.gz", self.name));
        let part = self
            .work
            .join(format!(".{}-groth16.tar.gz.part", self.name));
        crate::circuit_install::ArchivePaths { archive, part }
    }

    fn staging_prefix(&self) -> String {
        format!(".{}.staging.", self.name)
    }

    /// Where staging directories may be: the work directory, and on Windows also the circuit's
    /// parent, where an older worker staged.
    fn staging_dirs(&self) -> Vec<&Path> {
        let mut dirs = vec![self.work.as_path()];
        if self.parent != self.work {
            dirs.push(&self.parent);
        }
        dirs
    }
}

/// How long an install waits for another to finish before giving up: below the miner's one-hour
/// bound on a warm-up, so the reason is this and not the bound. Another install of the same host
/// holds the lock for its whole download and unpack.
const LOCK_WAIT: Duration = Duration::from_secs(50 * 60);

/// The waits between attempts to rename a finished install into place. On Windows a directory
/// cannot be renamed while any file in it is open, and something may open the new files just
/// then (an antivirus scan, an indexer): about a minute in all. Elsewhere a rename that fails does
/// not succeed on retry.
#[cfg(windows)]
const MOVE_RETRIES: &[Duration] = &[
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(8),
    Duration::from_secs(8),
    Duration::from_secs(8),
    Duration::from_secs(8),
    Duration::from_secs(8),
];
#[cfg(not(windows))]
const MOVE_RETRIES: &[Duration] = &[];

/// Installs the circuit into the empty directory `staging`: the verified download an earlier
/// attempt kept, else a new one, unpacked once there is room for it (`circuit_install`).
fn install_circuit(staging: &Path, layout: &Layout, report: &mut Progress<'_>) -> Result<()> {
    use crate::circuit_install::{
        check_room, download_archive, fetch_archive, unpack, ARCHIVE, ARCHIVE_BYTES, CHECKING,
        DOWNLOADING, UNPACKED_BYTES, UNPACKING,
    };
    let paths = layout.archive_paths();
    let hashed = std::sync::atomic::AtomicU64::new(0);
    report(
        if paths.archive.exists() {
            CHECKING
        } else {
            DOWNLOADING
        },
        Some(0),
        Some(ARCHIVE_BYTES),
    );
    with_progress(
        report,
        || {
            if paths.part.exists() {
                (
                    DOWNLOADING,
                    Some(size_on_disk(&paths.part)),
                    Some(ARCHIVE_BYTES),
                )
            } else {
                let done = hashed.load(std::sync::atomic::Ordering::Relaxed);
                (CHECKING, Some(done), Some(ARCHIVE_BYTES))
            }
        },
        || {
            fetch_archive(&paths, ARCHIVE, &hashed, |part| {
                // A worker that has run a requester's guest (or started its server) has no
                // network: say so rather than fail inside the download.
                if crate::network_denied() {
                    bail!(
                        "the Groth16 circuit artifacts are not installed, and this worker cannot \
                         download them: it has run a requester's guest, after which a worker has \
                         no network. A fresh worker installs them in its warm-up"
                    );
                }
                download_archive(part)
            })
        },
    )?;
    check_room(staging, UNPACKED_BYTES, &paths.archive)?;
    report(UNPACKING, Some(0), Some(UNPACKED_BYTES));
    with_progress(
        report,
        || (UNPACKING, Some(size_on_disk(staging)), Some(UNPACKED_BYTES)),
        || unpack(&paths.archive, staging),
    )
}

/// Whether `dir` holds a complete set of Groth16 circuit artifacts: one the SDK too takes as
/// installed (its `.complete` marker), and so never downloads again in a proof.
pub(crate) fn is_complete(dir: &Path) -> bool {
    zkminer_prover_protocol::sp1_circuit::is_complete(dir)
}

/// How long the SDK's own download directory (`<version>.incomplete.*`) must have been left alone
/// before an installer takes it for debris: a proof's in-flight download writes to it all along.
const SDK_DOWNLOAD_STALE: Duration = Duration::from_secs(60 * 60);

/// Makes `dir` a complete artifact directory, running `install` (which fills the empty directory
/// it is given) if it is not one. One installer at a time per host; see the module docs. A finished
/// install that cannot be moved into place is kept, never removed, and the next call moves it.
pub(crate) fn ensure_installed(
    dir: &Path,
    install: impl FnOnce(&Path) -> Result<()>,
) -> Result<Installed> {
    ensure_installed_with(dir, install, MOVE_RETRIES, LOCK_WAIT)
}

/// [`ensure_installed`] with its waits given: between attempts to move the install into place
/// (`move_retries`), and for another install's lock (`lock_wait`).
fn ensure_installed_with(
    dir: &Path,
    install: impl FnOnce(&Path) -> Result<()>,
    move_retries: &[Duration],
    lock_wait: Duration,
) -> Result<Installed> {
    if is_complete(dir) {
        open_to_low_workers(dir)?;
        return Ok(Installed::AlreadyPresent);
    }
    let layout = Layout::of(dir)?;
    fs::create_dir_all(&layout.parent)
        .with_context(|| format!("cannot create {}", layout.parent.display()))?;
    #[cfg(windows)]
    zkminer_prover_protocol::windows_labels::make_closed_to_low(&layout.work).with_context(
        || {
            format!(
                "cannot make {} a directory no Low process can open, for the install",
                layout.work.display()
            )
        },
    )?;
    let _lock = lock(&layout.lock(), lock_wait)?;
    if is_complete(dir) {
        open_to_low_workers(dir)?;
        return Ok(Installed::ByAnother);
    }

    // With the lock held nothing else is installing, so whatever is here is debris: a torn
    // install at `dir`, and staging directories of an installer that died, with their SDK locks.
    // But never a staging directory that holds a finished install, which a move into place that
    // failed left: that one is moved into place instead.
    if dir.exists() {
        tracing::warn!("{} is an incomplete install; replacing it", dir.display());
        fs::remove_dir_all(dir).with_context(|| format!("cannot remove {}", dir.display()))?;
    }
    let staging_prefix = layout.staging_prefix();
    // The SDK's installer locks `.<name of the directory it installs>.lock` beside that directory
    // and keeps the file, so every installer locks one inode. Here that directory is a staging
    // directory named for one process: its lock file is never taken again.
    let sdk_lock_prefix = format!(".{staging_prefix}");
    // And the SDK's own download directories, which a server killed mid-download (inside a proof)
    // leaves beside the install, up to 6-14 GB each (review I-1): once nothing has written to one
    // for an hour.
    let sdk_download_prefix =
        zkminer_prover_protocol::sp1_circuit::sdk_download_prefix(&layout.name);
    let mut finished = None;
    for staging_dir in layout.staging_dirs() {
        for entry in fs::read_dir(staging_dir)?.flatten() {
            let entry_name = entry.file_name();
            let entry_name = entry_name.to_string_lossy();
            if entry_name.starts_with(&staging_prefix) {
                if finished.is_none() && is_complete(&entry.path()) {
                    finished = Some(entry.path());
                } else {
                    let _ = fs::remove_dir_all(entry.path());
                }
            } else if entry_name.starts_with(&sdk_lock_prefix) {
                let _ = fs::remove_file(entry.path());
            } else if entry_name.starts_with(&sdk_download_prefix)
                && is_stale(&entry.path(), SDK_DOWNLOAD_STALE)
            {
                tracing::info!(
                    "removing {}, a download a killed proof left",
                    entry.path().display()
                );
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }

    let (staging, installed) = match finished {
        Some(staging) => {
            tracing::info!(
                "{} holds the Groth16 circuit an earlier attempt installed but could not move \
                 into place; moving it now",
                staging.display()
            );
            (staging, Installed::Resumed)
        }
        None => {
            let staging = layout
                .work
                .join(format!("{staging_prefix}{}", std::process::id()));
            fs::create_dir(&staging)
                .with_context(|| format!("cannot create {}", staging.display()))?;
            let filled = install(&staging).and_then(|()| {
                if is_complete(&staging) {
                    Ok(())
                } else {
                    Err(anyhow!(
                        "the install into {} is incomplete",
                        staging.display()
                    ))
                }
            });
            if let Err(e) = filled {
                // Not a finished install: the verified download, if there was one, is kept apart.
                let _ = fs::remove_dir_all(&staging);
                return Err(e);
            }
            (staging, Installed::Downloaded)
        }
    };
    if let Err(e) = move_into_place(&staging, dir, move_retries) {
        // Something that does not take this lock (an SDK installing during a proof) got there
        // first. Fine if what it left is complete.
        if is_complete(dir) {
            let _ = fs::remove_dir_all(&staging);
            open_to_low_workers(dir)?;
            return Ok(Installed::ByAnother);
        }
        return Err(e.context(format!(
            "the finished install is kept in {}, and the next attempt moves it into place",
            staging.display()
        )));
    }
    open_to_low_workers(dir)?;
    Ok(installed)
}

/// Renames the finished install `staging` to `dir`, trying again after each of `retries` while the
/// rename is refused (see [`MOVE_RETRIES`]).
fn move_into_place(staging: &Path, dir: &Path, retries: &[Duration]) -> Result<()> {
    let mut waits = retries.iter();
    loop {
        let refused = match fs::rename(staging, dir) {
            Ok(()) => return Ok(()),
            Err(e) => e,
        };
        match waits.next() {
            Some(wait) if !dir.exists() => {
                tracing::debug!(
                    "cannot move {} to {} yet ({refused}); trying again in {wait:?}",
                    staging.display(),
                    dir.display()
                );
                std::thread::sleep(*wait);
            }
            _ => {
                return Err(anyhow::Error::new(refused).context(format!(
                    "the Groth16 circuit {} at {}",
                    zkminer_prover_protocol::setup_failure::MOVE,
                    dir.display()
                )))
            }
        }
    }
}

/// On Windows, makes the installed circuit at `dir` readable by Low workers again: what was moved
/// out of the work directory took its label along (`windows_labels::open_to_low`). A Low worker
/// cannot change it, and needs not: the install before its warm-up did. Elsewhere nothing to do.
fn open_to_low_workers(dir: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        use zkminer_prover_protocol::windows_labels;
        if windows_labels::closed_to_low(dir)
            .with_context(|| format!("cannot read the label of {}", dir.display()))?
        {
            windows_labels::open_to_low(dir).with_context(|| {
                format!(
                    "the Groth16 circuit is installed in {}, but cannot be opened to the Low \
                     workers that prove with it",
                    dir.display()
                )
            })?;
        }
    }
    #[cfg(not(windows))]
    let _ = dir;
    Ok(())
}

/// How often a long step's progress is reported.
const PROGRESS_EVERY: Duration = Duration::from_secs(1);

/// Runs `step` on a thread of its own, passing `report` what `measure` says every second: the step
/// and its bytes so far. For a download or an unpack whose library reports nothing itself.
fn with_progress<T: Send>(
    report: &mut Progress<'_>,
    measure: impl Fn() -> (&'static str, Option<u64>, Option<u64>),
    step: impl FnOnce() -> T + Send,
) -> T {
    std::thread::scope(|scope| {
        let running = scope.spawn(step);
        let mut reported = Instant::now();
        while !running.is_finished() {
            std::thread::sleep(Duration::from_millis(250));
            if reported.elapsed() >= PROGRESS_EVERY {
                reported = Instant::now();
                let (status, done, total) = measure();
                report(status, done, total);
            }
        }
        running
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// Bytes in `path`, a file or a directory tree; what cannot be read counts as nothing.
fn size_on_disk(path: &Path) -> u64 {
    let Ok(meta) = fs::metadata(path) else {
        return 0;
    };
    if !meta.is_dir() {
        return meta.len();
    }
    fs::read_dir(path)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| size_on_disk(&entry.path()))
        .sum()
}

/// Whether nothing in `dir` (itself or its entries, one level down) was modified in the last `age`.
fn is_stale(dir: &Path, age: Duration) -> bool {
    let recent = |p: &Path| {
        fs::symlink_metadata(p)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_none_or(|elapsed| elapsed < age)
    };
    if recent(dir) {
        return false;
    }
    match fs::read_dir(dir) {
        Ok(entries) => !entries.flatten().any(|e| recent(&e.path())),
        Err(_) => false,
    }
}

/// An exclusive lock on `path`, held until the file is dropped: `flock` on Unix, `LockFileEx` on
/// Windows. Waits at most `wait` for another holder, then fails naming the file: a holder that
/// never lets go (a stuck install, or a process that only opened the file to lock it) stalls one
/// attempt, not the warm-up for good.
fn lock(path: &Path, wait: Duration) -> Result<File> {
    let mut options = fs::OpenOptions::new();
    options.create(true).truncate(false).write(true);
    // Readable by its owner only: `flock` needs no write access, so a lock file another account can
    // open is one it can hold, stalling every install here (on a Mac every account shares `staff`).
    // On Windows the work directory keeps Low processes from opening it (`Layout`).
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options
        .open(path)
        .with_context(|| format!("cannot open {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    let give_up = Instant::now() + wait;
    let mut told = false;
    loop {
        if try_lock(&file).with_context(|| format!("cannot lock {}", path.display()))? {
            return Ok(file);
        }
        if Instant::now() >= give_up {
            bail!(
                "{} ({} for {:.0?})",
                zkminer_prover_protocol::setup_failure::LOCK,
                path.display(),
                wait
            );
        }
        if !told {
            tracing::info!(
                "waiting for another install of the Groth16 circuit to finish (its lock is {})",
                path.display()
            );
            told = true;
        }
        std::thread::sleep(Duration::from_secs(1).min(wait));
    }
}

/// One try at an exclusive lock on `file`: whether it was taken.
fn try_lock(file: &File) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        loop {
            // SAFETY: flock on a descriptor we own.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(true);
            }
            let err = std::io::Error::last_os_error();
            match err.kind() {
                std::io::ErrorKind::Interrupted => continue,
                std::io::ErrorKind::WouldBlock => return Ok(false),
                _ => return Err(err),
            }
        }
    }
    #[cfg(windows)]
    {
        match file.try_lock() {
            Ok(()) => Ok(true),
            Err(fs::TryLockError::WouldBlock) => Ok(false),
            Err(fs::TryLockError::Error(e)) => Err(e),
        }
    }
}

/// Whether `server` can act as its own Groth16 CPU helper. An older server rejects the argument
/// (clap exits 2 at once), so asking is safe.
pub(crate) fn server_hosts_groth16_helper(server: &Path) -> bool {
    let (outcome, stdout) = proc::output_with_timeout_capturing_stdout(
        Command::new(server).args([CPU_HELPER_ARG, "--help"]),
        HELPER_PROBE_TIMEOUT,
        STDERR_CAP,
    );
    matches!(outcome, Outcome::Ran { success: true, .. }) && stdout.contains(CPU_HELPER_ABOUT)
}

/// Has `server` build the stripped circuit for the artifacts in `build_dir`.
fn prepare_stripped_circuit(server: &Path, build_dir: &Path) -> Result<()> {
    tracing::info!("building the stripped Groth16 circuit (~26 s, ~14 GiB at peak)");
    let mut cmd = Command::new(server);
    cmd.args([CPU_HELPER_ARG, "--prepare", "--build-dir"])
        .arg(build_dir);
    match proc::output_with_timeout(&mut cmd, PREPARE_TIMEOUT, STDERR_CAP) {
        Outcome::Ran { success: true, .. } => Ok(()),
        Outcome::Ran {
            success: false,
            stderr,
            ..
        } => {
            bail!("building the stripped circuit failed: {}", stderr.trim())
        }
        other => bail!("building the stripped circuit failed: {}", other.describe()),
    }
}

/// A directory for one test, removed when dropped.
#[cfg(test)]
pub(crate) struct TestDir(PathBuf);

#[cfg(test)]
impl TestDir {
    pub(crate) fn new() -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "zkminer-prove-sp1-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(test)]
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    /// The SDK's home: `HOME`, else `USERPROFILE`; on Windows a `HOME` that is not the profile is
    /// refused (case and a trailing separator aside), elsewhere taken.
    #[test]
    fn the_sdk_home_is_the_profile_on_windows() {
        use super::sdk_home;
        let os = |s: &str| Some(std::ffi::OsString::from(s));
        let profile = os(r"C:\Users\miner");
        assert_eq!(
            sdk_home(None, profile.clone(), true).unwrap(),
            std::path::PathBuf::from(r"C:\Users\miner")
        );
        assert_eq!(
            sdk_home(os(""), profile.clone(), true).unwrap(),
            std::path::PathBuf::from(r"C:\Users\miner")
        );
        assert_eq!(
            sdk_home(os(r"c:/users/MINER/"), profile.clone(), true).unwrap(),
            std::path::PathBuf::from(r"c:/users/MINER/")
        );
        let err = sdk_home(os(r"D:\elsewhere"), profile.clone(), true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not this user's profile"), "{err}");
        assert_eq!(
            sdk_home(os("/home/miner"), os("/other"), false).unwrap(),
            std::path::PathBuf::from("/home/miner")
        );
        assert_eq!(
            sdk_home(os(r"D:\elsewhere"), None, true).unwrap(),
            std::path::PathBuf::from(r"D:\elsewhere")
        );
        let err = sdk_home(None, None, false).unwrap_err().to_string();
        assert!(err.contains("HOME"), "{err}");
    }

    /// The server a worker runs: the variable's, else the platform's (SP1 Metal port ZS1: the Metal
    /// build on a Mac, the CUDA build elsewhere), and the build behind the confining shim's name.
    #[test]
    fn the_server_name_defaults_to_the_platforms_build() {
        use super::server_name_from as name;
        let default = if cfg!(target_os = "macos") {
            "sp1-gpu-server-metal"
        } else {
            "sp1-gpu-server"
        };
        assert_eq!(name(None), default);
        assert_eq!(name(Some(String::new())), default);
        assert_eq!(name(Some("a/b".into())), default);
        for build in [
            "sp1-gpu-server",
            "sp1-gpu-server-hip",
            "sp1-gpu-server-sycl",
            "sp1-gpu-server-metal",
        ] {
            assert_eq!(name(Some(build.into())), build);
            assert_eq!(
                name(Some(format!("{}{build}", crate::confinement::SHIM_PREFIX))),
                build
            );
        }
    }

    use super::*;
    use std::cell::Cell;
    use zkminer_prover_protocol::setup_failure;

    /// The miner's copy of the circuit version is the pinned SDK's.
    #[test]
    fn the_shared_circuit_version_is_the_sdks() {
        assert_eq!(
            zkminer_prover_protocol::sp1_circuit::SP1_CIRCUIT_VERSION,
            sp1_prover::SP1_CIRCUIT_VERSION.trim()
        );
    }

    /// I-1: an install sweeps the SDK's download directory a killed proof left, once nothing has
    /// written to it for an hour, and leaves a fresh one (a download in progress) alone.
    #[test]
    fn an_install_sweeps_a_stale_sdk_download_only() {
        let root = std::env::temp_dir().join(format!("zkminer-i1-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dir = root.join("v6.1.0");
        let stale = root.join("v6.1.0.incomplete.AAAA");
        let fresh = root.join("v6.1.0.incomplete.BBBB");
        for d in [&stale, &fresh] {
            fs::create_dir_all(d).unwrap();
            fs::write(d.join("artifacts.tar.gz"), b"partial").unwrap();
        }
        let old = std::time::SystemTime::now() - Duration::from_secs(2 * 60 * 60);
        for p in [stale.join("artifacts.tar.gz"), stale.clone()] {
            let mut options = fs::File::options();
            options.write(true);
            // Windows opens a directory only with backup semantics (FILE_FLAG_BACKUP_SEMANTICS).
            #[cfg(windows)]
            std::os::windows::fs::OpenOptionsExt::custom_flags(&mut options, 0x0200_0000);
            options
                .open(&p)
                .or_else(|_| fs::File::open(&p))
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        assert!(is_stale(&stale, SDK_DOWNLOAD_STALE));
        assert!(!is_stale(&fresh, SDK_DOWNLOAD_STALE));
        assert_eq!(ensure_installed(&dir, fill).unwrap(), Installed::Downloaded);
        assert!(!stale.exists(), "the stale download is swept");
        assert!(fresh.exists(), "a download in progress is left alone");
        let _ = fs::remove_dir_all(&root);
    }

    fn fill(dir: &Path) -> Result<()> {
        for name in REQUIRED_FILES {
            fs::write(dir.join(name), b"x")?;
        }
        fs::write(dir.join(SDK_COMPLETE_MARKER), b"")?;
        Ok(())
    }

    /// What is left of staging directories for `dir`'s install: in its parent and in the work
    /// directory.
    fn staging_leftovers(dir: &Path) -> Vec<String> {
        let layout = Layout::of(dir).unwrap();
        layout
            .staging_dirs()
            .into_iter()
            .filter_map(|d| fs::read_dir(d).ok())
            .flat_map(|entries| entries.flatten())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains("staging"))
            .collect()
    }

    #[test]
    fn a_successful_install_leaves_no_staging_behind() {
        let root = TestDir::new();
        let dir = root.path().join("v6.0.0");
        let outcome = ensure_installed(&dir, fill);
        assert_eq!(outcome.unwrap(), Installed::Downloaded);
        assert!(is_complete(&dir));
        let leftovers = staging_leftovers(&dir);
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    /// A staging directory that holds a finished install (an earlier attempt could not move it into
    /// place) is moved into place, not removed and installed again.
    #[test]
    fn a_finished_install_left_in_staging_is_moved_into_place() {
        let root = TestDir::new();
        let dir = root.path().join("v6.0.0");
        let layout = Layout::of(&dir).unwrap();
        fs::create_dir_all(&layout.work).unwrap();
        let staged = layout
            .work
            .join(format!("{}999999", layout.staging_prefix()));
        fs::create_dir(&staged).unwrap();
        fill(&staged).unwrap();
        let outcome = ensure_installed(&dir, |_| panic!("installed again"));
        assert_eq!(outcome.unwrap(), Installed::Resumed);
        assert!(is_complete(&dir));
        assert!(staging_leftovers(&dir).is_empty());
    }

    /// A lock another holder keeps is waited for, at most the time given, and the refusal names the
    /// file; once let go it is taken.
    #[test]
    fn a_held_install_lock_is_waited_for_a_bounded_time() {
        let root = TestDir::new();
        let path = root.path().join(".v6.0.0.zkminer-install.lock");
        let held = lock(&path, Duration::from_secs(1)).unwrap();
        let started = Instant::now();
        let err = lock(&path, Duration::from_millis(1500)).unwrap_err();
        let text = format!("{err:#}");
        assert!(
            text.contains(setup_failure::LOCK) && text.contains(".v6.0.0.zkminer-install.lock"),
            "{text}"
        );
        assert!(started.elapsed() >= Duration::from_millis(1500));
        drop(held);
        lock(&path, Duration::from_secs(1)).unwrap();
    }

    /// Windows: a directory cannot be renamed while a file in it is open, even through a handle that
    /// asked for no access (what `fs::metadata` opens). The rename is tried again, and an install
    /// whose file is let go meanwhile moves into place; one held for good stays where it is,
    /// finished, and the next attempt moves it without installing again.
    #[cfg(windows)]
    #[test]
    fn a_held_file_delays_the_move_but_never_loses_the_install() {
        use std::os::windows::fs::OpenOptionsExt;
        use std::sync::{Arc, Mutex};
        let hold = |staging: &Path| {
            fs::OpenOptions::new()
                .access_mode(0)
                .open(staging.join(REQUIRED_FILES[0]))
        };

        // Let go while the rename is being retried.
        let root = TestDir::new();
        let dir = root.path().join("v6.0.0");
        let held: Arc<Mutex<Option<File>>> = Arc::default();
        let outcome = std::thread::scope(|scope| {
            let release = {
                let held = held.clone();
                scope.spawn(move || {
                    while held.lock().unwrap().is_none() {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    std::thread::sleep(Duration::from_millis(300));
                    held.lock().unwrap().take();
                })
            };
            let outcome = ensure_installed_with(
                &dir,
                |staging| {
                    fill(staging)?;
                    *held.lock().unwrap() = Some(hold(staging)?);
                    Ok(())
                },
                &[Duration::from_millis(100); 20],
                Duration::from_secs(5),
            );
            release.join().unwrap();
            outcome
        });
        assert_eq!(outcome.unwrap(), Installed::Downloaded);
        assert!(is_complete(&dir));

        // Held through every retry.
        let root = TestDir::new();
        let dir = root.path().join("v6.0.0");
        let mut kept = None;
        let err = ensure_installed_with(
            &dir,
            |staging| {
                fill(staging)?;
                kept = Some(hold(staging)?);
                Ok(())
            },
            &[Duration::from_millis(20); 3],
            Duration::from_secs(5),
        )
        .unwrap_err();
        let text = format!("{err:#}");
        assert!(
            text.contains(setup_failure::MOVE) && text.contains("is kept in"),
            "{text}"
        );
        assert!(!dir.exists());
        assert_eq!(
            staging_leftovers(&dir).len(),
            1,
            "the finished install is kept"
        );
        drop(kept);
        let again = ensure_installed_with(
            &dir,
            |_| panic!("installed again"),
            &[],
            Duration::from_secs(5),
        );
        assert_eq!(again.unwrap(), Installed::Resumed);
        assert!(is_complete(&dir));
        assert!(staging_leftovers(&dir).is_empty());
    }

    /// Windows: the install works in a directory no Low process can open, and what it moves into
    /// place is open to the Low workers again.
    #[cfg(windows)]
    #[test]
    fn the_install_works_where_no_low_process_can_open_it() {
        use zkminer_prover_protocol::windows_labels::closed_to_low;
        let root = TestDir::new();
        let dir = root.path().join("v6.0.0");
        let layout = Layout::of(&dir).unwrap();
        let mut staged_in = None;
        let outcome = ensure_installed(&dir, |staging| {
            staged_in = Some(staging.to_path_buf());
            assert!(closed_to_low(staging).unwrap());
            fill(staging)
        });
        assert_eq!(outcome.unwrap(), Installed::Downloaded);
        assert!(staged_in.unwrap().starts_with(&layout.work));
        assert!(closed_to_low(&layout.work).unwrap());
        assert!(closed_to_low(&layout.lock()).unwrap());
        for path in [dir.clone(), dir.join(REQUIRED_FILES[0])] {
            assert!(!closed_to_low(&path).unwrap(), "{}", path.display());
        }
    }

    /// Every file but the SDK's marker: the SDK would download the artifacts again, inside a proof,
    /// so the warm-up replaces them now.
    #[test]
    fn an_install_without_the_sdks_marker_is_replaced() {
        let root = TestDir::new();
        let dir = root.path().join("v6.0.0");
        fs::create_dir(&dir).unwrap();
        fill(&dir).unwrap();
        assert!(is_complete(&dir));
        fs::remove_file(dir.join(SDK_COMPLETE_MARKER)).unwrap();
        assert!(!is_complete(&dir));
        assert_eq!(ensure_installed(&dir, fill).unwrap(), Installed::Downloaded);
        assert!(is_complete(&dir));
    }

    #[test]
    fn a_complete_install_is_left_alone() {
        let root = TestDir::new();
        let dir = root.path().join("v6.0.0");
        fs::create_dir(&dir).unwrap();
        fill(&dir).unwrap();
        let ran = Cell::new(false);
        let outcome = ensure_installed(&dir, |_| {
            ran.set(true);
            Ok(())
        });
        assert_eq!(outcome.unwrap(), Installed::AlreadyPresent);
        assert!(!ran.get());
    }

    /// What the SDK's installer leaves when it is killed mid-download: the directory, part of a
    /// tarball, nothing extracted. It must be replaced, not trusted.
    #[test]
    fn a_torn_install_is_replaced() {
        let root = TestDir::new();
        let dir = root.path().join("v6.0.0");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join(DOWNLOAD_LEFTOVER), b"partial").unwrap();
        assert!(!is_complete(&dir));
        assert_eq!(ensure_installed(&dir, fill).unwrap(), Installed::Downloaded);
        assert!(is_complete(&dir));
        assert!(!dir.join(DOWNLOAD_LEFTOVER).exists());

        // Extracted but cut short: an empty file counts as missing.
        fs::write(dir.join("groth16_pk.bin"), b"").unwrap();
        assert!(!is_complete(&dir));
        assert_eq!(ensure_installed(&dir, fill).unwrap(), Installed::Downloaded);
    }

    /// A failed download publishes nothing and leaves no staging directory behind; staging left by
    /// a dead installer is swept by the next one.
    #[test]
    fn a_failed_download_leaves_nothing() {
        let root = TestDir::new();
        let dir = root.path().join("v6.0.0");
        let stale = root.path().join(".v6.0.0.staging.999999");
        fs::create_dir(&stale).unwrap();
        fs::write(root.path().join("..v6.0.0.staging.999999.lock"), b"").unwrap();
        let failed = ensure_installed(&dir, |staging| {
            fs::write(staging.join("groth16_pk.bin"), b"half")?;
            Err(anyhow!("connection reset"))
        });
        assert!(format!("{:#}", failed.unwrap_err()).contains("connection reset"));
        assert!(!dir.exists());
        let leftovers = staging_leftovers(&dir);
        assert!(leftovers.is_empty(), "{leftovers:?}");

        // And a download that "succeeds" without every file is not published either.
        let short = ensure_installed(&dir, |staging| {
            Ok(fs::write(staging.join("groth16_vk.bin"), b"x")?)
        });
        assert!(format!("{:#}", short.unwrap_err()).contains("incomplete"));
        assert!(!dir.exists());
    }

    /// Two workers (one per card) warming at once: one downloads, the other waits and finds it done.
    #[test]
    fn concurrent_installers_download_once() {
        let root = TestDir::new();
        let dir = root.path().join("v6.0.0");
        let downloads = std::sync::atomic::AtomicUsize::new(0);
        let outcomes: Vec<Installed> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..3)
                .map(|_| {
                    scope.spawn(|| {
                        ensure_installed(&dir, |staging| {
                            downloads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            std::thread::sleep(Duration::from_millis(200));
                            fill(staging)
                        })
                        .unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(downloads.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            outcomes
                .iter()
                .filter(|o| **o == Installed::Downloaded)
                .count(),
            1
        );
        assert!(is_complete(&dir));
    }

    /// The probe tells a helper-hosting server from one that rejects the argument, as the pinned
    /// v6.0.2 server does, without starting either as a server.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_helper_probe_reads_the_servers_answer() {
        // Other tests in this binary briefly point PATH elsewhere, and the scripts are written with
        // `cat` and `chmod` found on it.
        let _env = crate::usability_tests::env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let root = TestDir::new();
        // Written by a child process: a file this multi-threaded test process held open for
        // writing could be inherited by a fork elsewhere, and exec'ing it would then fail
        // ("text file busy").
        let script = |name: &str, body: &str| {
            let path = root.path().join(name);
            let mut writer = Command::new("/bin/sh")
                .args(["-c", r#"cat > "$1" && chmod 755 "$1""#, "sh"])
                .arg(&path)
                .stdin(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            use std::io::Write as _;
            let mut stdin = writer.stdin.take().unwrap();
            stdin
                .write_all(format!("#!/bin/sh\n{body}\n").as_bytes())
                .unwrap();
            drop(stdin);
            let written = writer.wait_with_output().unwrap();
            assert!(
                written.status.success(),
                "writing {}: {written:?}",
                path.display()
            );
            path
        };
        let new = script(
            "new",
            &format!(
                r#"[ "$1" = {CPU_HELPER_ARG} ] && [ "$2" = --help ] && echo "{CPU_HELPER_ABOUT} for one proof""#
            ),
        );
        let old = script(
            "old",
            "echo \"error: unexpected argument '$1' found\" >&2; exit 2",
        );
        assert!(server_hosts_groth16_helper(&new));
        assert!(!server_hosts_groth16_helper(&old));
        assert!(!server_hosts_groth16_helper(&root.path().join("missing")));
    }
}
