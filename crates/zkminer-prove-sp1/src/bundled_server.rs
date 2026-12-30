//! Installing the `sp1-gpu-server` shipped beside this worker.
//!
//! The SDK runs `~/.sp1/bin/sp1-gpu-server`, and downloads upstream's build there when it is missing
//! or reports a different version. Upstream's build has none of the hemilabs fork's GPU fixes (the
//! Blackwell out-of-bounds faults, the 16 GB tier) nor, from fork v6.8.1, its Groth16 helper, and
//! its `--version` matches the fork's, so the SDK cannot tell them apart. The release therefore
//! ships the server built from the same commit as this worker's SDK, and this installs it before
//! anything runs a server.
//!
//! It is installed when the file there is missing or differs, by copying to a temporary name in
//! the same directory and renaming over it: a server already running from the old file keeps
//! running, and nothing ever sees half a binary. `ZKMINER_SP1_SERVER_INSTALL=0` turns this off, for
//! a host whose server is managed by hand.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};

/// Set to `0` to leave `~/.sp1/bin/sp1-gpu-server` alone.
pub(crate) const INSTALL_ENV: &str = zkminer_prover_protocol::types::SP1_SERVER_INSTALL_ENV;

/// Libraries the server loads from its own directory: the MSVC runtime the server links, which a
/// machine with only a GPU driver may not have (a DLL beside an executable is found before
/// System32's, so the server always gets the runtime it shipped with), and the SYCL build's own
/// kernels, `sp1_gpu_sycl.dll`: beside it, it is replaced with the server, never left from an older
/// build to shadow the new one (a DLL beside the executable wins over one on PATH). Each is
/// installed if the release ships it beside this worker. Not gnark's Groth16 prover ([`GNARK_DLL`]),
/// whose build differs per vendor's server.
#[cfg(windows)]
const COMPANIONS: &[&str] = &[
    "sp1_gpu_sycl.dll",
    "vcruntime140.dll",
    "vcruntime140_1.dll",
    "msvcp140.dll",
];

/// gnark's Groth16 prover on Windows (hemilabs/sp1's gnark-ffi, a DLL there; Linux links it into
/// the server statically), which every build of the server imports. Each vendor's release builds
/// its own, and every server is installed in the one `~/.sp1/bin`, so a copy there is shared: a host
/// with both an NVIDIA and an Intel card had each card's worker install its build over the other's
/// (and the one a running server holds cannot be replaced). The release ships each server's in its
/// own `<name>-lib/` ([`server_lib_dir`]), first on the PATH the worker gives its server; nothing is
/// installed beside the server then, and a copy an older release left there, which would be found
/// first, is removed ([`place_gnark`]).
#[cfg(windows)]
const GNARK_DLL: &str = "sp1gnark.dll";
#[cfg(not(windows))]
const COMPANIONS: &[&str] = &[];

/// Why the server shipped beside this worker could not be installed, if it could not
/// ([`install_bundled_server`]).
static INSTALL_FAILURE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Why the server this release ships beside the worker is not the one installed, if
/// [`install_bundled_server`] could not install it. A worker that proves then declines SP1
/// (`sp1_usability`): whatever is installed instead is not the build this worker was made for, and
/// may need what its confinement no longer gives (the named `/dev/shm` objects of an older one).
pub(crate) fn install_failure() -> Option<&'static str> {
    INSTALL_FAILURE.get().map(String::as_str)
}

/// Installs the server shipped beside this executable, if there is one; see the module docs. Does
/// not fail the worker itself: a failure is kept for [`install_failure`].
pub(crate) fn install_bundled_server() {
    if std::env::var(INSTALL_ENV).is_ok_and(|value| value.trim() == "0") {
        return;
    }
    // The build for this worker's card (`warmup::server_name`), shipped under its own name.
    let name = crate::warmup::server_name();
    let Some(bundled) = std::env::current_exe()
        .ok()
        .and_then(|exe| {
            exe.parent()
                .map(|dir| dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX)))
        })
        .filter(|path| path.is_file())
    else {
        // Not a release layout (a development build, say): nothing shipped to install.
        return;
    };
    let target = match crate::warmup::server_path() {
        Ok(target) => target,
        Err(e) => {
            tracing::warn!("not installing {}: {e:#}", bundled.display());
            let _ = INSTALL_FAILURE.set(format!("not installing {}: {e:#}", bundled.display()));
            return;
        }
    };
    // A build with libraries of its own ships them in `<name>-lib/` beside it, which is used where it
    // is (`server_lib_dir`), not copied: it is the whole ROCm or Intel runtime, in subdirectories.
    match install(&bundled, &target) {
        Ok(true) => tracing::info!("installed {} as {}", bundled.display(), target.display()),
        Ok(false) => tracing::debug!("{} is already installed", bundled.display()),
        Err(e) => {
            let failure = format!(
                "could not install {} as {} ({e:#}), and what is there instead is not the server \
                 shipped beside this worker (built from the same hemilabs/sp1 commit): fix the \
                 install, or put that server there",
                bundled.display(),
                target.display()
            );
            tracing::warn!("{failure}");
            let _ = INSTALL_FAILURE.set(failure);
        }
    }
    // What the server loads from beside itself, shipped beside it in turn.
    if let (Some(from_dir), Some(to_dir)) = (bundled.parent(), target.parent()) {
        #[cfg(windows)]
        if let Err(failure) = place_gnark(from_dir, server_lib_dir().as_deref(), to_dir) {
            tracing::warn!("{failure}");
            let _ = INSTALL_FAILURE.set(failure);
        }
        for name in COMPANIONS {
            let from = from_dir.join(name);
            if !from.is_file() {
                continue;
            }
            if let Err(e) = install(&from, &to_dir.join(name)) {
                tracing::warn!(
                    "could not install {} beside the server ({e:#})",
                    from.display()
                );
            }
        }
    }
}

/// Where the server's gnark DLL ([`GNARK_DLL`]) comes from: from its own `lib` directory when that
/// has one (none is installed beside the server in `sp1_bin`, and one left there is removed, since
/// it would be found first), else (an older layout, or a release without `<name>-lib/`) the one
/// shipped in `worker_dir`, installed beside the server as before. An error when one left beside
/// the server can be neither removed nor moved aside: the server would load it, not its own build's.
#[cfg(windows)]
fn place_gnark(worker_dir: &Path, lib: Option<&Path>, sp1_bin: &Path) -> Result<(), String> {
    let beside = sp1_bin.join(GNARK_DLL);
    if lib.is_some_and(|lib| lib.join(GNARK_DLL).is_file()) {
        remove_stale_gnark(sp1_bin);
        return match remove_or_set_aside(&beside, |path| fs::remove_file(path)) {
            Ok(None) => Ok(()),
            Ok(Some(gone)) => {
                tracing::info!(
                    "{gone}: the server loads its own from {}",
                    lib.map(Path::display)
                        .map(|d| d.to_string())
                        .unwrap_or_default()
                );
                Ok(())
            }
            Err(e) => Err(format!(
                "{e}; while it is there a server loads it before its own build's: stop the \
                 miner's SP1 servers and start it again"
            )),
        };
    }
    let shipped = worker_dir.join(GNARK_DLL);
    if shipped.is_file() {
        if let Err(e) = install(&shipped, &beside) {
            tracing::warn!(
                "could not install {} beside the server ({e:#})",
                shipped.display()
            );
        }
    }
    Ok(())
}

/// Takes `path` out of the way with `remove`, else (a server running from it holds it open, which
/// Windows refuses to delete but lets be renamed) by renaming it to `<name>.stale-<pid>` beside it,
/// which a later worker removes ([`remove_stale_gnark`]). What became of it (`None`: it was not
/// there), or why it is still there.
#[cfg(windows)]
fn remove_or_set_aside(
    path: &Path,
    remove: impl FnOnce(&Path) -> std::io::Result<()>,
) -> Result<Option<String>, String> {
    let removed = match remove(path) {
        Ok(()) => return Ok(Some(format!("removed {}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => e,
    };
    let mut aside = path.as_os_str().to_owned();
    aside.push(format!(".stale-{}", std::process::id()));
    let aside = PathBuf::from(aside);
    match fs::rename(path, &aside) {
        Ok(()) => Ok(Some(format!(
            "could not remove {} ({removed}): moved it to {}",
            path.display(),
            aside.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !path.exists() => Ok(None),
        Err(e) => Err(format!(
            "cannot remove {} ({removed}) nor move it to {} ({e})",
            path.display(),
            aside.display()
        )),
    }
}

/// Removes what [`remove_or_set_aside`] left in `sp1_bin` once nothing holds it; one still held
/// stays for a later worker.
#[cfg(windows)]
fn remove_stale_gnark(sp1_bin: &Path) {
    let prefix = format!("{GNARK_DLL}.stale-");
    let Ok(entries) = fs::read_dir(sp1_bin) else {
        return;
    };
    for entry in entries.flatten() {
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(&prefix))
            && fs::remove_file(entry.path()).is_ok()
        {
            tracing::debug!("removed {}", entry.path().display());
        }
    }
}

/// The directory of libraries the server for this worker's card needs and a host does not have, if
/// there is one: the HIP build's ROCm runtime, or the SYCL build's `libsp1_gpu_sycl.so`, oneAPI
/// runtime and Intel driver stack. `main` puts it first on the library path the server inherits.
///
/// The release ships it beside this worker as `<name>-lib/` (for SYCL, a link to
/// `zkminer-intel/lib`, which the risc0 Intel worker loads from too); it is used in place. Without one, or
/// with installing turned off (a server managed by hand), it is `<name>-lib/` beside the installed
/// server.
pub(crate) fn server_lib_dir() -> Option<PathBuf> {
    let installing = !std::env::var(INSTALL_ENV).is_ok_and(|value| value.trim() == "0");
    let exe = std::env::current_exe().ok();
    lib_dir_for(
        &crate::warmup::server_name(),
        exe.as_deref().and_then(Path::parent),
        crate::warmup::server_path().ok().as_deref(),
        installing,
    )
}

/// Windows: the directory `main` makes this worker's current one before anything starts a server,
/// which inherits it. A DLL a program imports is looked for in the current directory after System32
/// and before PATH, so the folder the miner was started from (anyone's downloads, or another
/// vendor's release with its own [`GNARK_DLL`] at the top) would otherwise supply the server's
/// `sp1gnark.dll` or a HIP or SYCL runtime DLL before its own `<name>-lib/`. That directory then,
/// else the installed server's own (searched first anyway), else this worker's.
#[cfg(windows)]
pub(crate) fn server_current_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok();
    current_dir_for(
        server_lib_dir().as_deref(),
        crate::warmup::server_path().ok().as_deref(),
        exe.as_deref().and_then(Path::parent),
    )
}

/// [`server_current_dir`] for the server's `lib` directory `lib`, the server installed at `server`
/// and a worker in `worker_dir`: the first of them that is a directory.
#[cfg(windows)]
fn current_dir_for(
    lib: Option<&Path>,
    server: Option<&Path>,
    worker_dir: Option<&Path>,
) -> Option<PathBuf> {
    lib.into_iter()
        .chain(server.and_then(Path::parent))
        .chain(worker_dir)
        .find(|dir| dir.is_absolute() && dir.is_dir())
        .map(Path::to_path_buf)
}

/// [`server_lib_dir`] for a server called `name`, a worker in `worker_dir` and the server installed
/// at `server`.
fn lib_dir_for(
    name: &str,
    worker_dir: Option<&Path>,
    server: Option<&Path>,
    installing: bool,
) -> Option<PathBuf> {
    let lib = format!("{name}-lib");
    let shipped = worker_dir.filter(|_| installing).map(|dir| dir.join(&lib));
    let installed = server.map(|server| server.with_file_name(&lib));
    shipped
        .into_iter()
        .chain(installed)
        .find(|dir| dir.is_dir())
}

/// Copies `from` to `to`, executable, unless `to` already has the same contents. Whether it
/// copied. Copies an install ended mid-copy left beside `to` are removed first
/// ([`remove_stale_copies`]).
pub(crate) fn install(from: &Path, to: &Path) -> Result<bool> {
    let base = to
        .file_name()
        .map_or_else(|| "sp1-gpu-server".into(), |n| n.to_string_lossy());
    if let Some(dir) = to.parent() {
        remove_stale_copies(dir, &base, STALE_COPY);
    }
    if same_contents(from, to)? {
        return Ok(false);
    }
    let dir = to
        .parent()
        .ok_or_else(|| anyhow!("{} has no parent directory", to.display()))?;
    fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let temp = dir.join(format!(".{base}.{}.tmp", std::process::id()));
    let copied = (|| -> Result<()> {
        fs::copy(from, &temp).with_context(|| format!("cannot copy to {}", temp.display()))?;
        // Windows has no execute bit: an .exe runs as copied.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temp, fs::Permissions::from_mode(0o755))?;
        }
        #[cfg(not(windows))]
        fs::File::open(&temp)?.sync_all()?;
        // Opened for writing: Windows flushes only through a handle with write access.
        #[cfg(windows)]
        fs::OpenOptions::new().write(true).open(&temp)?.sync_all()?;
        fs::rename(&temp, to).with_context(|| format!("cannot replace {}", to.display()))
    })();
    if copied.is_err() {
        let _ = fs::remove_file(&temp);
    }
    copied.map(|()| true)
}

/// How long a copy an install writes must have been left alone before another install takes it for
/// debris: a copy in progress (another worker's install of the same server) is written all along.
const STALE_COPY: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// Removes from `dir` the copies of `base` that an install ended mid-copy left (`.<base>.<pid>.tmp`,
/// the size of the server, which [`install`] names so): another process's, once nothing has written
/// to it for `stale`. A Low worker cannot remove them, and leaves them to the next Medium install.
fn remove_stale_copies(dir: &Path, base: &str, stale: std::time::Duration) {
    let prefix = format!(".{base}.");
    let own = format!(".{base}.{}.tmp", std::process::id());
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let a_copy = name
            .strip_prefix(&prefix)
            .and_then(|rest| rest.strip_suffix(".tmp"))
            .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()));
        let left = entry
            .metadata()
            .ok()
            .filter(|meta| meta.is_file())
            .and_then(|meta| meta.modified().ok())
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age >= stale);
        if a_copy && name != own && left && fs::remove_file(entry.path()).is_ok() {
            tracing::info!(
                "removed {}, a copy an interrupted install left",
                entry.path().display()
            );
        }
    }
}

/// Whether the files at `a` and `b` have the same contents; false when `b` does not exist.
fn same_contents(a: &Path, b: &Path) -> Result<bool> {
    let len_a = fs::metadata(a)
        .with_context(|| format!("cannot read {}", a.display()))?
        .len();
    let len_b = match fs::metadata(b) {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", b.display())),
    };
    if len_a != len_b {
        return Ok(false);
    }
    let (mut file_a, mut file_b) = (fs::File::open(a)?, fs::File::open(b)?);
    let (mut buf_a, mut buf_b) = (vec![0u8; 1 << 20], vec![0u8; 1 << 20]);
    loop {
        let n = file_a.read(&mut buf_a)?;
        if n == 0 {
            return Ok(true);
        }
        file_b.read_exact(&mut buf_b[..n])?;
        if buf_a[..n] != buf_b[..n] {
            return Ok(false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::warmup::TestDir;

    // The release's link is a symlink, made here as on Linux, where the SYCL server ships.
    #[cfg(unix)]
    #[test]
    fn the_shipped_lib_dir_is_used_in_place_unless_installing_is_off() {
        let root = TestDir::new();
        let worker = root.path().join("provers");
        let sp1_bin = root.path().join(".sp1/bin");
        let server = sp1_bin.join("sp1-gpu-server-sycl");
        std::fs::create_dir_all(&worker).unwrap();
        std::fs::create_dir_all(&sp1_bin).unwrap();
        let find = |installing| {
            lib_dir_for(
                "sp1-gpu-server-sycl",
                Some(&worker),
                Some(&server),
                installing,
            )
        };

        assert_eq!(find(true), None, "no directory anywhere");
        std::fs::create_dir(sp1_bin.join("sp1-gpu-server-sycl-lib")).unwrap();
        assert_eq!(find(true), Some(sp1_bin.join("sp1-gpu-server-sycl-lib")));
        // The release's SYCL one: a link to the libraries the risc0 Intel worker uses.
        std::fs::create_dir_all(worker.join("zkminer-intel/lib")).unwrap();
        std::os::unix::fs::symlink("zkminer-intel/lib", worker.join("sp1-gpu-server-sycl-lib"))
            .unwrap();
        assert_eq!(find(true), Some(worker.join("sp1-gpu-server-sycl-lib")));
        // A server managed by hand keeps its own libraries.
        assert_eq!(find(false), Some(sp1_bin.join("sp1-gpu-server-sycl-lib")));
    }

    /// A server with its own gnark DLL in its `lib` directory gets none beside it in `~/.sp1/bin`,
    /// and one an older release left there (which Windows would load first) is removed; without
    /// one there, the shipped DLL is installed beside the server as before.
    #[cfg(windows)]
    #[test]
    fn each_server_loads_its_own_gnark_dll() {
        let root = TestDir::new();
        let worker = root.path().join("release");
        let lib = worker.join("sp1-gpu-server-sycl-lib");
        let sp1_bin = root.path().join(".sp1/bin");
        fs::create_dir_all(&lib).unwrap();
        fs::create_dir_all(&sp1_bin).unwrap();
        fs::write(worker.join(GNARK_DLL), b"gnark built with the CUDA server").unwrap();

        // An older layout: no lib directory of its own; installed beside the server.
        place_gnark(&worker, None, &sp1_bin).unwrap();
        assert_eq!(
            fs::read(sp1_bin.join(GNARK_DLL)).unwrap(),
            b"gnark built with the CUDA server"
        );
        // Its own in its lib directory: the one beside the server goes, and none is installed.
        fs::write(lib.join(GNARK_DLL), b"gnark built with the SYCL server").unwrap();
        place_gnark(&worker, Some(&lib), &sp1_bin).unwrap();
        assert!(!sp1_bin.join(GNARK_DLL).exists());
        place_gnark(&worker, Some(&lib), &sp1_bin).unwrap();
        assert!(!sp1_bin.join(GNARK_DLL).exists());
        // A lib directory without one is an older layout too.
        let empty = worker.join("sp1-gpu-server-lib");
        fs::create_dir_all(&empty).unwrap();
        place_gnark(&worker, Some(&empty), &sp1_bin).unwrap();
        assert!(sp1_bin.join(GNARK_DLL).is_file());
    }

    /// A gnark DLL beside the server that cannot be removed (a running server holds it) is moved
    /// aside, and what is moved aside is removed by a later worker; one that can be neither removed
    /// nor moved is an error, which declines SP1, rather than the DLL a server would load.
    #[cfg(windows)]
    #[test]
    fn a_gnark_dll_that_cannot_be_removed_is_moved_aside_or_refused() {
        let root = TestDir::new();
        let sp1_bin = root.path().join(".sp1/bin");
        fs::create_dir_all(&sp1_bin).unwrap();
        let beside = sp1_bin.join(GNARK_DLL);
        let held = |_: &Path| Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        let aside = sp1_bin.join(format!("{GNARK_DLL}.stale-{}", std::process::id()));

        assert_eq!(remove_or_set_aside(&beside, held), Ok(None), "not there");
        fs::write(&beside, b"an older release's").unwrap();
        let moved = remove_or_set_aside(&beside, held).unwrap().unwrap();
        assert!(moved.contains("moved it to"), "{moved}");
        assert!(!beside.exists());
        assert_eq!(fs::read(&aside).unwrap(), b"an older release's");
        remove_stale_gnark(&sp1_bin);
        assert!(!aside.exists());

        // Nowhere to move it: a directory of that name, not empty, is in the way.
        fs::write(&beside, b"an older release's").unwrap();
        fs::create_dir_all(aside.join("in the way")).unwrap();
        let refused = remove_or_set_aside(&beside, held).unwrap_err();
        assert!(refused.contains("nor move it"), "{refused}");
        assert!(beside.is_file());
        // And `place_gnark` reports it, for `install_bundled_server` to decline SP1 on.
        let worker = root.path().join("release");
        let lib = worker.join("sp1-gpu-server-lib");
        fs::create_dir_all(&lib).unwrap();
        fs::write(lib.join(GNARK_DLL), b"its own").unwrap();
        // A plain remove succeeds here, so hold the file open without delete sharing.
        let _open = {
            use std::os::windows::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .read(true)
                .share_mode(1) // FILE_SHARE_READ
                .open(&beside)
                .unwrap()
        };
        let failure = place_gnark(&worker, Some(&lib), &sp1_bin).unwrap_err();
        assert!(failure.contains("loads it before its own"), "{failure}");
        assert!(beside.is_file());
    }

    /// The server's current directory is its own `lib` directory, else the installed server's,
    /// else the worker's; never one that is not there, nor a relative one.
    #[cfg(windows)]
    #[test]
    fn the_server_runs_in_a_directory_of_its_own() {
        let root = TestDir::new();
        let worker = root.path().join("release");
        let lib = worker.join("sp1-gpu-server-sycl-lib");
        let sp1_bin = root.path().join(".sp1/bin");
        let server = sp1_bin.join("sp1-gpu-server-sycl.exe");
        let find = |lib: Option<&Path>| current_dir_for(lib, Some(&server), Some(&worker));

        assert_eq!(find(None), None, "no directory anywhere");
        fs::create_dir_all(&worker).unwrap();
        assert_eq!(find(None), Some(worker.clone()));
        fs::create_dir_all(&sp1_bin).unwrap();
        assert_eq!(find(None), Some(sp1_bin.clone()));
        assert_eq!(find(Some(&lib)), Some(sp1_bin.clone()), "a lib not there");
        fs::create_dir_all(&lib).unwrap();
        assert_eq!(find(Some(&lib)), Some(lib.clone()));
        assert_eq!(
            current_dir_for(Some(Path::new("lib")), None, None),
            None,
            "relative"
        );
    }

    #[test]
    fn installs_when_missing_or_different_and_not_otherwise() {
        let root = TestDir::new();
        let shipped = root.path().join("sp1-gpu-server");
        fs::write(&shipped, b"server built from the pinned commit").unwrap();
        let installed = root.path().join("home/.sp1/bin/sp1-gpu-server");

        assert!(install(&shipped, &installed).unwrap(), "missing: installed");
        assert_eq!(fs::read(&installed).unwrap(), fs::read(&shipped).unwrap());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&installed).unwrap().permissions().mode() & 0o777,
                0o755
            );
        }
        assert!(
            !install(&shipped, &installed).unwrap(),
            "the same: left alone"
        );

        // Upstream's download, the same length or not: replaced.
        fs::write(&installed, b"server downloaded from upstream!!!!").unwrap();
        assert_eq!(
            fs::metadata(&installed).unwrap().len(),
            fs::metadata(&shipped).unwrap().len()
        );
        assert!(install(&shipped, &installed).unwrap());
        fs::write(&installed, b"short").unwrap();
        assert!(install(&shipped, &installed).unwrap());
        assert_eq!(fs::read(&installed).unwrap(), fs::read(&shipped).unwrap());

        // No temporary file is left beside it.
        let names: Vec<_> = fs::read_dir(installed.parent().unwrap())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["sp1-gpu-server".to_string()]);
    }

    /// A copy an install ended mid-copy left (`.<server>.<pid>.tmp`) is removed by the next install,
    /// once nothing has written to it for the time given; a fresh one (another install copying now)
    /// and other files are left alone.
    #[test]
    fn a_copy_an_interrupted_install_left_is_removed() {
        let root = TestDir::new();
        let shipped = root.path().join("sp1-gpu-server");
        fs::write(&shipped, b"server").unwrap();
        let bin = root.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        let installed = bin.join("sp1-gpu-server");
        let left = bin.join(".sp1-gpu-server.999999.tmp");
        let fresh = bin.join(".sp1-gpu-server.888888.tmp");
        let other = bin.join(".sp1-gpu-server-hip.777777.tmp");
        let unnamed = bin.join(".sp1-gpu-server.x.tmp");
        for file in [&left, &fresh, &other, &unnamed] {
            fs::write(file, b"part of a server").unwrap();
        }
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 60 * 60);
        for file in [&left, &other, &unnamed] {
            fs::OpenOptions::new()
                .write(true)
                .open(file)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        assert!(install(&shipped, &installed).unwrap());
        assert!(!left.exists(), "a stale copy is removed");
        assert!(fresh.exists(), "a copy being written is left alone");
        assert!(
            other.exists(),
            "another server's copy is not this install's to remove"
        );
        assert!(unnamed.exists(), "only names an install gives are removed");
        // Removed by an install that has nothing to copy too.
        fs::write(&left, b"again").unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&left)
            .unwrap()
            .set_modified(old)
            .unwrap();
        assert!(!install(&shipped, &installed).unwrap());
        assert!(!left.exists());
    }

    /// A server running from the old file keeps its file: the new one is renamed over the name,
    /// not written into the old inode.
    #[test]
    fn a_running_servers_file_is_not_overwritten() {
        let root = TestDir::new();
        let shipped = root.path().join("sp1-gpu-server");
        fs::write(&shipped, b"new").unwrap();
        let installed = root.path().join("bin/sp1-gpu-server");
        fs::create_dir_all(installed.parent().unwrap()).unwrap();
        fs::write(&installed, b"old").unwrap();
        let mut open_by_running_server = fs::File::open(&installed).unwrap();
        assert!(install(&shipped, &installed).unwrap());
        let mut old = String::new();
        open_by_running_server.read_to_string(&mut old).unwrap();
        assert_eq!(old, "old");
        assert_eq!(fs::read(&installed).unwrap(), b"new");
    }
}
