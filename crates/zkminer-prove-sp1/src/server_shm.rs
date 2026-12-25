//! Windows: where `sp1-gpu-server` puts each proof's files, and its per-circuit caches.
//!
//! The server's final wrap (the pinned SP1 fork's gnark-ffi, in `sp1-gpu-server` and the
//! `groth16_gpu_helper` it starts; both read this worker's environment, which the SDK's client
//! hands its server whole) writes each proof's files (witnesses, the helper's FIFOs) in
//! `SP1_SHM_DIR`, else in `/dev/shm` where that is a directory, else in the system's temporary
//! directory. Its per-circuit caches (the GPU-format proving key, several GB and minutes to build,
//! then shared by every prover on the host) go where their own variables say, else to the same
//! place. On Windows `/dev/shm` is `\dev\shm` at the root of the current drive, a folder any local
//! account may create: every wrap's files, and a proving key it would then trust, would be that
//! account's to read and replace.
//!
//! So before any server starts, this worker names:
//! - `SP1_SHM_DIR`: a directory of its own, `zkminer-sp1-shm-<pid>-<start>-<128 random bits>` in
//!   the temporary directory the miner gives it (in this user's profile, which no other account
//!   reaches; `<start>` is the worker's process creation time). It is made new, so never one that
//!   is there already (a directory or a link put there first), and removed when this worker ends;
//!   one that a worker killed before it could remove it left is removed by the next SP1 worker,
//!   once no process runs under its pid or the one that does started at another time (Windows
//!   reuses pids). No other worker
//!   uses it, and its proofs' files are not swept by another worker's server. It is not private
//!   from another Low worker: those are all this user at Low, and no DACL tells one from another
//!   (SECURITY.md, "Windows workers: Low integrity").
//! - each cache's variable the operator did not set: that temporary directory, where the caches
//!   were before (shared, built once), so no worker builds a proving key of its own.
//!
//! An `SP1_SHM_DIR` the operator set is left as it is; one rooted at no drive (`/dev/shm`, which
//! names the current drive's root folder again) is warned about.

use std::io;
use std::path::{Component, Path, PathBuf};

use zkminer_prover_protocol::liveness::Liveness;

/// The variable naming the directory a proof's own files go in, and the default of the caches'.
const SHM_DIR_ENV: &str = "SP1_SHM_DIR";

/// The caches' own variables (the fork's `groth16_bn254.rs` and `plonk_bn254.rs`), each of which
/// would otherwise default to [`SHM_DIR_ENV`]'s directory.
const CACHE_ENVS: [&str; 4] = [
    "SP1_GROTH16_PK_CACHE",
    "SP1_GPU_R1CS_PREP_CACHE",
    "SP1_PLONK_GPU_CACHE",
    "SP1_GPU_PLONK_PREP_CACHE",
];

/// The name of a worker's directory starts with this, then its pid and a `-`.
const PREFIX: &str = "zkminer-sp1-shm-";

/// What this worker names for its server: [`SHM_DIR_ENV`] its own directory `own`, and each cache
/// variable not set (`is_set`) the shared directory `shared`.
fn server_env(
    own: &Path,
    shared: &Path,
    is_set: impl Fn(&str) -> bool,
) -> Vec<(&'static str, PathBuf)> {
    let mut env = vec![(SHM_DIR_ENV, own.to_path_buf())];
    env.extend(
        CACHE_ENVS
            .iter()
            .filter(|var| !is_set(var))
            .map(|var| (*var, shared.to_path_buf())),
    );
    env
}

/// Makes the directory of the worker `pid`, started at `start` (a FILETIME), in `temp`, named with
/// `token`: created new, so never a directory or a link that is there already.
fn make_own_dir(temp: &Path, pid: u32, start: u64, token: &str) -> io::Result<PathBuf> {
    let dir = temp.join(format!("{PREFIX}{pid}-{start}-{token}"));
    std::fs::create_dir(&dir)?;
    Ok(dir)
}

/// Whether the worker a directory of `name` was made for has ended, by what `liveness` says of
/// its pid: no process runs under it, or the one that does started at another time than the name
/// records. One whose start time cannot be read (`Running(None)`) is taken to be running, and so is
/// one whose name records no start time (made by a build before it did) while its pid is in use.
/// `None` for a name not of a worker's directory.
fn ended(name: &str, liveness: impl Fn(u32) -> Liveness) -> Option<bool> {
    let mut parts = name.strip_prefix(PREFIX)?.split('-');
    let pid = parts.next()?.parse::<u32>().ok()?;
    let (second, third) = (parts.next()?, parts.next());
    let start = third.and_then(|_| second.parse::<u64>().ok());
    Some(match liveness(pid) {
        Liveness::Gone => true,
        Liveness::Running(Some(now)) => start.is_some_and(|start| start != now),
        Liveness::Running(None) => false,
    })
}

/// Removes from `temp` the directories [`make_own_dir`] made for workers that have ended
/// ([`ended`]): only directories, never a link or a file of such a name, and nothing through a link
/// inside them (`remove_dir_all` removes a link as itself).
fn remove_stale(temp: &Path, liveness: impl Fn(u32) -> Liveness) {
    for entry in std::fs::read_dir(temp).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let Some(ended) = name.to_str().and_then(|name| ended(name, &liveness)) else {
            continue;
        };
        let plain_dir = entry
            .file_type()
            .is_ok_and(|kind| kind.is_dir() && !kind.is_symlink());
        if plain_dir && ended {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// At startup, before any server or thread exists: names this worker's directory and the caches'
/// for the server it will start (see the module docs). The directory made, to remove at exit;
/// `None` if the operator named one, or none could be made (the server's proofs then use the
/// shared temporary directory, as they did before, never the drive root's).
pub(crate) fn name_the_server_dirs() -> Option<PathBuf> {
    use zkminer_prover_protocol::liveness::liveness;
    if let Some(dir) = std::env::var_os(SHM_DIR_ENV).filter(|dir| !dir.is_empty()) {
        if at_no_drive(Path::new(&dir)) {
            tracing::warn!(
                "{SHM_DIR_ENV}={} names no drive: on Windows it is a folder at the root of the \
                 current drive ({}), which any local account may create, and the server puts every \
                 proof's files there. Name a directory with its drive, or unset it.",
                Path::new(&dir).display(),
                std::path::absolute(&dir)
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            );
        }
        return None;
    }
    let temp = std::env::temp_dir();
    remove_stale(&temp, liveness);
    let pid = std::process::id();
    let start = match liveness(pid) {
        Liveness::Running(Some(start)) => start,
        _ => 0,
    };
    let made = crate::server_pipe::random_token()
        .map_err(io::Error::other)
        .and_then(|token| make_own_dir(&temp, pid, start, &token));
    let own = match &made {
        Ok(dir) => dir.clone(),
        Err(e) => {
            tracing::warn!(
                "cannot make a directory of this worker's own in {} ({e}): the server puts its \
                 proofs' files in that directory itself, beside other workers'",
                temp.display()
            );
            temp.clone()
        }
    };
    for (var, dir) in server_env(&own, &temp, |var| std::env::var_os(var).is_some()) {
        tracing::debug!("{var}={} for sp1-gpu-server", dir.display());
        // Before any thread or server: the server inherits this process's environment.
        std::env::set_var(var, dir);
    }
    made.ok()
}

/// Whether `path` is rooted without a drive (`/dev/shm`, `\dev\shm`): on Windows a folder at the
/// root of whatever drive is current.
fn at_no_drive(path: &Path) -> bool {
    let mut parts = path.components();
    matches!(parts.next(), Some(Component::RootDir))
}

/// At exit: removes the directory [`name_the_server_dirs`] made (best effort: a file the server
/// still holds keeps it, for the next worker's sweep).
pub(crate) fn remove_own_dir(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Set in the child process of [`the_server_is_started_with_a_directory_of_its_workers_own`].
    const CHILD_ENV: &str = "ZKMINER_SERVER_SHM_TEST_CHILD";

    /// A new directory of this test's own, below the system's temporary directory.
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zkminer-server-shm-test-{name}-{}-{}",
            std::process::id(),
            crate::server_pipe::random_token().unwrap()
        ));
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    /// The server is named this worker's own directory, and the shared one for every cache the
    /// operator did not name.
    #[test]
    fn the_server_gets_its_own_directory_and_the_shared_caches() {
        let (own, shared) = (Path::new(r"C:\t\zkminer-sp1-shm-7-ab"), Path::new(r"C:\t"));
        let env = server_env(own, shared, |var| var == "SP1_PLONK_GPU_CACHE");
        assert_eq!(env[0], ("SP1_SHM_DIR", own.to_path_buf()));
        let caches: Vec<&str> = env[1..].iter().map(|(var, _)| *var).collect();
        assert_eq!(
            caches,
            [
                "SP1_GROTH16_PK_CACHE",
                "SP1_GPU_R1CS_PREP_CACHE",
                "SP1_GPU_PLONK_PREP_CACHE"
            ]
        );
        assert!(env[1..].iter().all(|(_, dir)| dir == shared));
    }

    /// A worker's directory has ended when its pid runs nothing, or a process started at another
    /// time; a pid in use whose start time cannot be read, or a name without one, keeps it.
    #[test]
    fn a_reused_pid_does_not_keep_a_dead_workers_directory() {
        let at = |t| move |_| Liveness::Running(t);
        let name = format!("{PREFIX}9-100-ab");
        assert_eq!(ended(&name, |_| Liveness::Gone), Some(true));
        assert_eq!(ended(&name, at(Some(100))), Some(false));
        assert_eq!(ended(&name, at(Some(101))), Some(true));
        assert_eq!(ended(&name, at(None)), Some(false));
        let old = format!("{PREFIX}9-ab");
        assert_eq!(ended(&old, at(Some(5))), Some(false));
        assert_eq!(ended(&old, |_| Liveness::Gone), Some(true));
        assert_eq!(ended("sp1_groth16_pk_cache_9", |_| Liveness::Gone), None);
    }

    /// An operator's directory that names no drive is found (on Windows it is the drive root's).
    #[test]
    fn a_directory_without_a_drive_is_found() {
        assert!(at_no_drive(Path::new("/dev/shm")));
        assert!(at_no_drive(Path::new(r"\dev\shm")));
        assert!(!at_no_drive(Path::new(r"C:\Users\u\shm")));
        assert!(!at_no_drive(Path::new(r"shm")));
        assert!(!at_no_drive(Path::new(r"\\?\C:\shm")));
    }

    /// A worker's directory is made new: one of its name that is there already is not taken.
    #[test]
    fn a_directory_that_is_there_already_is_not_taken() {
        let temp = scratch("new");
        let dir = make_own_dir(&temp, 42, 7, "ab").unwrap();
        assert!(dir.is_dir());
        assert!(make_own_dir(&temp, 42, 7, "ab").is_err());
        std::fs::remove_dir_all(&temp).unwrap();
    }

    /// A dead worker's directory is removed with what it holds; a live worker's is kept, and so
    /// are a file of such a name and directories of other names.
    #[test]
    fn a_dead_workers_directory_is_removed_and_a_live_ones_kept() {
        use zkminer_prover_protocol::liveness::liveness;
        let temp = scratch("stale");
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/C", "exit 0"])
            .spawn()
            .unwrap();
        let dead = child.id();
        child.wait().unwrap();
        drop(child);
        let live = std::process::id();
        let dead_dir = make_own_dir(&temp, dead, 1, "aa").unwrap();
        std::fs::write(dead_dir.join("witness.bin"), b"x").unwrap();
        let Liveness::Running(Some(started)) = liveness(live) else {
            panic!("this process's start time")
        };
        let live_dir = make_own_dir(&temp, live, started, "bb").unwrap();
        // This process's pid with another start time: a worker that ended, its pid reused.
        let reused_dir = make_own_dir(&temp, live, started + 1, "dd").unwrap();
        let file = temp.join(format!("{PREFIX}{dead}-cc"));
        std::fs::write(&file, b"not a directory").unwrap();
        let other = temp.join(format!("sp1_groth16_pk_cache_{dead}"));
        std::fs::create_dir(&other).unwrap();
        remove_stale(&temp, liveness);
        assert!(!dead_dir.exists(), "{}", dead_dir.display());
        assert!(!reused_dir.exists(), "{}", reused_dir.display());
        assert!(live_dir.is_dir() && file.is_file() && other.is_dir());
        std::fs::remove_dir_all(&temp).unwrap();
    }

    /// The child of [`the_server_is_started_with_a_directory_of_its_workers_own`]: names the
    /// server's directories as this worker does at startup, then starts a stand-in server the way
    /// the SDK's client starts `sp1-gpu-server` (this process's environment, plus its card), which
    /// prints the `SP1_` variables it got. Nothing when not that child.
    #[test]
    fn server_shm_child() {
        if std::env::var_os(CHILD_ENV).is_none() {
            return;
        }
        let made = name_the_server_dirs().expect("a directory of this worker's own");
        println!("MADE={}", made.display());
        let out = std::process::Command::new("cmd.exe")
            .args(["/C", "set SP1_"])
            .env("CUDA_VISIBLE_DEVICES", "0")
            .output()
            .unwrap();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            println!("SERVER {line}");
        }
    }

    /// On Windows the server a worker starts carries `SP1_SHM_DIR`, naming a directory the worker
    /// made for itself in its own temporary directory (never `\dev\shm` at the drive root), and the
    /// caches' variables naming that temporary directory. Run in a child process of this test, with
    /// a temporary directory of its own, so this process's environment is not changed.
    #[test]
    fn the_server_is_started_with_a_directory_of_its_workers_own() {
        let temp = scratch("server");
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .args([
                "--exact",
                "server_shm::tests::server_shm_child",
                "--nocapture",
            ])
            .env(CHILD_ENV, "1")
            .env("TEMP", &temp)
            .env("TMP", &temp)
            .env_remove(SHM_DIR_ENV);
        for var in CACHE_ENVS {
            child.env_remove(var);
        }
        let out = child.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{stdout}");
        let line = |prefix: &str| {
            stdout
                .lines()
                .find_map(|line| line.strip_prefix(prefix))
                .unwrap_or_else(|| panic!("no {prefix:?} in {stdout}"))
                .to_string()
        };
        let made = PathBuf::from(line("MADE="));
        assert_eq!(PathBuf::from(line("SERVER SP1_SHM_DIR=")), made);
        assert_eq!(made.parent(), Some(temp.as_path()), "{}", made.display());
        let name = made.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with(PREFIX), "{name}");
        assert!(made.is_dir(), "{}", made.display());
        for var in CACHE_ENVS {
            assert_eq!(PathBuf::from(line(&format!("SERVER {var}="))), temp);
        }
        std::fs::remove_dir_all(&temp).unwrap();
    }
}
