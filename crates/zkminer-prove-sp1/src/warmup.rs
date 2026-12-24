//! One-time setup before a host's first SP1 proof, done when the dispatcher asks
//! (`WorkerCommand::Warmup`) rather than inside a proof's watchdog.
//!
//! - **Groth16 circuit artifacts** (~8 GB, downloaded once per host). The SDK's own installer
//!   creates the version directory first, then downloads and extracts into it, and treats any
//!   directory it finds as installed. A download cut short, as a first proof's watchdog cuts one
//!   on a fresh host, therefore leaves a torn directory that every later Groth16 proof fails on
//!   until someone deletes it. Here the artifacts are installed into a staging directory under a
//!   lock and renamed into place once complete, and a torn directory is replaced.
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
    let installed = ensure_installed(&dir, |staging| {
        // A worker that has run a requester's guest (or started its server) has no network: say so
        // rather than fail inside the download.
        if crate::network_denied() {
            bail!(
                "the Groth16 circuit artifacts are not installed in {}, and this worker cannot \
                 download them: it has run a requester's guest, after which a worker has no \
                 network. A fresh worker installs them in its warm-up",
                dir.display()
            );
        }
        let archive_bytes = archive_size();
        report(DOWNLOADING, Some(0), archive_bytes);
        with_progress(
            report,
            || sdk_progress(staging, archive_bytes),
            || download(staging),
        )
    })?;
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
}

impl Installed {
    fn describe(self) -> &'static str {
        match self {
            Installed::AlreadyPresent => "already installed",
            Installed::ByAnother => "installed by another worker",
            Installed::Downloaded => "downloaded",
        }
    }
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
/// it is given) if it is not one. One installer at a time per host; see the module docs.
pub(crate) fn ensure_installed(
    dir: &Path,
    install: impl FnOnce(&Path) -> Result<()>,
) -> Result<Installed> {
    if is_complete(dir) {
        return Ok(Installed::AlreadyPresent);
    }
    let parent = dir
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| anyhow!("{} has no parent directory", dir.display()))?;
    let name = dir
        .file_name()
        .ok_or_else(|| anyhow!("{} has no name", dir.display()))?
        .to_string_lossy()
        .into_owned();
    fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
    let _lock = lock(&parent.join(format!(".{name}.zkminer-install.lock")))?;
    if is_complete(dir) {
        return Ok(Installed::ByAnother);
    }

    // With the lock held nothing else is installing, so whatever is here is debris: a torn
    // install at `dir`, and staging directories of an installer that died, with their SDK locks.
    if dir.exists() {
        tracing::warn!("{} is an incomplete install; replacing it", dir.display());
        fs::remove_dir_all(dir).with_context(|| format!("cannot remove {}", dir.display()))?;
    }
    let staging_prefix = format!(".{name}.staging.");
    // The SDK's installer locks `.<name of the directory it installs>.lock` beside that directory
    // and keeps the file, so every installer locks one inode. Here that directory is a staging
    // directory named for one process: its lock file is never taken again.
    let sdk_lock_prefix = format!(".{staging_prefix}");
    // And the SDK's own download directories, which a server killed mid-download (inside a proof)
    // leaves beside the install, up to 6-14 GB each (review I-1): once nothing has written to one
    // for an hour.
    let sdk_download_prefix = zkminer_prover_protocol::sp1_circuit::sdk_download_prefix(&name);
    for entry in fs::read_dir(parent)?.flatten() {
        let entry_name = entry.file_name();
        let entry_name = entry_name.to_string_lossy();
        if entry_name.starts_with(&staging_prefix) {
            let _ = fs::remove_dir_all(entry.path());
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

    let staging_name = format!("{staging_prefix}{}", std::process::id());
    let staging = parent.join(&staging_name);
    let sdk_lock = parent.join(format!(".{staging_name}.lock"));
    fs::create_dir(&staging).with_context(|| format!("cannot create {}", staging.display()))?;
    let installed = install(&staging).and_then(|()| {
        if is_complete(&staging) {
            Ok(())
        } else {
            Err(anyhow!(
                "the download into {} is incomplete",
                staging.display()
            ))
        }
    });
    if let Err(e) = installed {
        let _ = fs::remove_dir_all(&staging);
        let _ = fs::remove_file(&sdk_lock);
        return Err(e);
    }
    let renamed = fs::rename(&staging, dir);
    let _ = fs::remove_file(&sdk_lock);
    if let Err(e) = renamed {
        let _ = fs::remove_dir_all(&staging);
        // Something that does not take this lock (an SDK installing during a proof) got there
        // first. Fine if what it left is complete.
        if is_complete(dir) {
            return Ok(Installed::ByAnother);
        }
        return Err(e).with_context(|| format!("cannot move the artifacts to {}", dir.display()));
    }
    Ok(Installed::Downloaded)
}

const DOWNLOADING: &str = "Downloading the Groth16 circuit (first run)";
const UNPACKING: &str = "Unpacking the Groth16 circuit (first run)";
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

/// Where the SDK's install into `staging` is. It downloads `artifacts.tar.gz` into a sibling
/// `<staging>.incomplete.*` folder, unpacks it there, then renames that folder to `staging`.
fn sdk_progress(
    staging: &Path,
    archive_bytes: Option<u64>,
) -> (&'static str, Option<u64>, Option<u64>) {
    let prefix = format!(
        "{}.incomplete.",
        staging
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
    );
    let work = staging
        .parent()
        .and_then(|parent| fs::read_dir(parent).ok())
        .into_iter()
        .flatten()
        .flatten()
        .find(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
        .map(|entry| entry.path());
    let Some(work) = work else {
        return (DOWNLOADING, Some(0), archive_bytes);
    };
    let archive = work.join("artifacts.tar.gz");
    let archive_done = size_on_disk(&archive);
    let unpacking = fs::read_dir(&work)
        .into_iter()
        .flatten()
        .flatten()
        .any(|entry| entry.file_name() != "artifacts.tar.gz");
    if unpacking {
        let unpacked = size_on_disk(&work).saturating_sub(archive_done);
        (UNPACKING, Some(unpacked), None)
    } else {
        (DOWNLOADING, Some(archive_done), archive_bytes)
    }
}

/// The size of the archive the SDK downloads, asked of the server, for a progress bar.
fn archive_size() -> Option<u64> {
    let url = format!(
        "{}/{}-groth16.tar.gz",
        sp1_prover::build::CIRCUIT_ARTIFACTS_URL_BASE,
        sp1_prover::SP1_CIRCUIT_VERSION.trim()
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    runtime.block_on(async {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .ok()?;
        let response = client
            .head(&url)
            .send()
            .await
            .ok()?
            .error_for_status()
            .ok()?;
        // The header, not `content_length()`: for a HEAD reply that is the empty body's size, 0.
        response
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)?
            .to_str()
            .ok()?
            .parse()
            .ok()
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

/// The SDK's download and extraction, into `staging`.
fn download(staging: &Path) -> Result<()> {
    tracing::info!(
        "downloading the Groth16 circuit artifacts (~8 GB) into {}",
        staging.display()
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("cannot start a runtime for the download")?;
    runtime.block_on(sp1_sdk::install::install_circuit_artifacts(
        staging.to_path_buf(),
        "groth16",
    ))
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
/// Windows (std's `File::lock`).
fn lock(path: &Path) -> Result<File> {
    #[cfg(unix)]
    use std::os::unix::io::AsRawFd;
    let mut options = fs::OpenOptions::new();
    options.create(true).truncate(false).write(true);
    // Readable by its owner only: `flock` needs no write access, so a lock file another account can
    // open is one it can hold, stalling every install here (on a Mac every account shares `staff`).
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
    #[cfg(unix)]
    loop {
        // SAFETY: flock on a descriptor we own.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(file);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(err).with_context(|| format!("cannot lock {}", path.display()));
        }
    }
    #[cfg(windows)]
    {
        file.lock()
            .with_context(|| format!("cannot lock {}", path.display()))?;
        Ok(file)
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

    /// The size the progress bar divides by, from the real server. Run by hand:
    /// `cargo test -p zkminer-prove-sp1 archive_size -- --ignored`.
    #[test]
    #[ignore = "asks SP1's download server"]
    fn the_archive_size_comes_from_the_server() {
        let bytes = super::archive_size().expect("the server gives the archive's size");
        assert!(bytes > 1_000_000_000, "{bytes} bytes");
    }

    use super::*;
    use std::cell::Cell;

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

    /// The lock file the SDK's installer keeps beside the directory it installs into.
    fn sdk_lock_beside(dir: &Path) -> Result<()> {
        let name = dir.file_name().unwrap().to_string_lossy().into_owned();
        Ok(fs::write(
            dir.parent().unwrap().join(format!(".{name}.lock")),
            b"",
        )?)
    }

    fn staging_leftovers(root: &Path) -> Vec<String> {
        fs::read_dir(root)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains("staging"))
            .collect()
    }

    /// The SDK keeps its install lock beside the staging directory it was given: a successful
    /// install takes it away with the staging directory.
    #[test]
    fn a_successful_install_leaves_no_staging_lock() {
        let root = TestDir::new();
        let dir = root.path().join("v6.0.0");
        let outcome = ensure_installed(&dir, |staging| {
            sdk_lock_beside(staging)?;
            fill(staging)
        });
        assert_eq!(outcome.unwrap(), Installed::Downloaded);
        assert!(is_complete(&dir));
        let leftovers = staging_leftovers(root.path());
        assert!(leftovers.is_empty(), "{leftovers:?}");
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
            sdk_lock_beside(staging)?;
            fs::write(staging.join("groth16_pk.bin"), b"half")?;
            Err(anyhow!("connection reset"))
        });
        assert!(format!("{:#}", failed.unwrap_err()).contains("connection reset"));
        assert!(!dir.exists());
        let leftovers: Vec<_> = fs::read_dir(root.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains("staging"))
            .collect();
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
