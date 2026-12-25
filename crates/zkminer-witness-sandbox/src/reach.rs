//! What lies within a confined worker's reach, decided from names and paths alone.
//!
//! A worker that runs requester guests confines itself ([`crate::confine`]) and may then read the
//! system's files and what its own rules name. The decisions about those rules that need no Linux
//! call are made here, apart from the calls that apply them, so that they are tested on every host:
//!
//! - **The worker's own directory** ([`ships_beside_a_worker`]). A worker's executable may be
//!   installed beside the miner (`~/.zkminer/zkminer-prove-sp1`, say), and then its directory is
//!   the one that holds the key file, the config and the lock journal. A rule on a directory
//!   reaches everything below it, so the directory is never granted whole: a worker reads the
//!   entries of it that a release ships beside a worker (the worker binaries, `sp1-gpu-server*`
//!   and their `-lib` directories, `zkminer-rocm/`, `zkminer-intel/`, `cuda12/`, shared libraries
//!   and their licence files) and nothing else of it: no file of the miner's state
//!   ([`is_miner_state`]), nothing through a symbolic link, and not the list of its names.
//! - **A library directory** ([`library_dir_rule`]). A directory of `LD_LIBRARY_PATH` is granted
//!   whole, unless it is the worker's own directory or holds it, or is or holds the miner's state
//!   directory (`~/.zkminer`, and so the home directory and everything above it): such a one is
//!   granted entry by entry, as the worker's own directory is.
//! - **The miner's side** ([`secrets_in_reach`]). Which of the miner's secrets lie in or below a
//!   path a worker is granted for reading: the miner starts no worker beside a secret one could
//!   read. [`url_carries_key`] says whether a config's URL makes the config a secret.
//! - **Directories a worker writes** ([`writable_dir_refusal`]). A write rule is for everything
//!   below its path too, and some of those paths are the operator's to name (a segment directory,
//!   a queue directory, cache directories). One that is, holds or lies in what the miner runs or
//!   reads would let a guest that escaped its executor replace a worker binary or the config: it is
//!   refused, by the worker before it adds the rule and by the miner at start.

use std::path::{Component, Path, PathBuf};

/// What a directory entry is, as `lstat` says: a symbolic link is itself, never its target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
    /// A socket, a fifo, a device.
    Other,
}

/// The name every worker binary starts with.
const WORKER_PREFIX: &str = "zkminer-prove-";
/// The name every build of SP1's server starts with (`sp1-gpu-server`, `-hip`, `-sycl`), and with
/// [`SERVER_LIB_SUFFIX`] the directory of the libraries that build needs.
const SERVER_PREFIX: &str = "sp1-gpu-server";
const SERVER_LIB_SUFFIX: &str = "-lib";
/// The runtimes a release ships beside the workers that load them, each a directory of its own:
/// ROCm's HIP runtime for the risc0 AMD worker, Intel's for the Intel workers, and a CUDA 12
/// runtime for SP1's server.
const RUNTIME_DIRS: &[&str] = &["zkminer-rocm", "zkminer-intel", "cuda12"];
/// How a licence file shipped beside a library is named (`libcudart.so.12.LICENSE.txt`).
const LICENCE_SUFFIX: &str = ".LICENSE.txt";

/// Whether `name` is a shared library's: `lib<name>.so`, or `lib<name>.so.<version>` with a
/// version of numbers and dots.
pub fn is_shared_library(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("lib") else {
        return false;
    };
    if let Some(stem) = rest.strip_suffix(".so") {
        return !stem.is_empty();
    }
    rest.split_once(".so.").is_some_and(|(stem, version)| {
        !stem.is_empty()
            && version
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// Whether `name` is, or looks like, a file or directory of the miner's own state: what
/// `~/.zkminer` holds beside the provers (the key file, the config, `.env`, the lock journal, the
/// slash latch, the instance lock, logs, crash records, the requests of `zkminer stake` and
/// `zkminer stop`, the Keccak seals), a copy or temporary file of one, or anything named like a
/// key, a config or a log. No rule of a worker ever names such an entry, whatever else matches it.
pub fn is_miner_state(name: &str) -> bool {
    const NAMES: &[&str] = &[
        "key",
        "logs",
        "locks",
        "crashes",
        "simulate",
        "watch",
        "elfs",
        "spool",
        "pq-seals",
        "risc0-segments",
    ];
    const STARTS: &[&str] = &[
        "key",
        ".env",
        "job_journal",
        "slash_latch",
        "stake-re",
        "stop-request",
        "miner.lock",
    ];
    const HOLDS: &[&str] = &[
        ".toml", ".json", ".key", ".pem", ".env", ".log", ".lock", "secret", "wallet",
    ];
    let name = name.to_ascii_lowercase();
    NAMES.contains(&name.as_str())
        || STARTS.iter().any(|s| name.starts_with(s))
        || HOLDS.iter().any(|h| name.contains(h))
}

/// Whether a confined worker may read the entry `name` (a `kind`) of the directory its executable
/// is in: only what a release ships beside a worker (see the module docs). A directory that passes
/// is granted with everything below it; a symbolic link never passes (what it points to is read
/// where a rule of its own grants that, as with any path), and neither does a name of the miner's
/// state ([`is_miner_state`]).
pub fn ships_beside_a_worker(name: &str, kind: EntryKind) -> bool {
    if is_miner_state(name) {
        return false;
    }
    match kind {
        EntryKind::File => {
            name.starts_with(WORKER_PREFIX)
                || name.starts_with(SERVER_PREFIX)
                || is_shared_library(name)
                || name.ends_with(LICENCE_SUFFIX)
        }
        EntryKind::Dir => {
            RUNTIME_DIRS.contains(&name)
                || (name.starts_with(SERVER_PREFIX) && name.ends_with(SERVER_LIB_SUFFIX))
        }
        EntryKind::Symlink | EntryKind::Other => false,
    }
}

/// How a library directory is granted to a confined worker ([`library_dir_rule`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LibraryDir {
    /// The directory and everything below it.
    Whole,
    /// Only its entries that [`ships_beside_a_worker`] passes.
    Entries,
}

/// How a confined worker is granted `dir`, a directory of `LD_LIBRARY_PATH`, given the directory
/// its executable is in (`own_dir`) and the user's home directory (`home`), all three with their
/// symbolic links resolved. Whole, as an operator's library directory is meant, unless that would
/// hand over the worker's own directory (`dir` is it, or holds it) or the miner's state directory
/// (`dir` is `<home>/.zkminer` or holds it: the home directory, `/home`, `/`).
pub fn library_dir_rule(dir: &Path, own_dir: Option<&Path>, home: Option<&Path>) -> LibraryDir {
    let state = home.map(|h| h.join(".zkminer"));
    let holds = |p: Option<&Path>| p.is_some_and(|p| p.starts_with(dir));
    if holds(own_dir) || holds(state.as_deref()) {
        LibraryDir::Entries
    } else {
        LibraryDir::Whole
    }
}

/// Those of `secrets` that lie in or below a path of `granted`: each as its index and the index of
/// the first such path. The caller resolves the symbolic links of both: a rule reaches what is
/// below its path as the kernel sees it, whatever name a file was given by. An empty path reaches
/// nothing.
pub fn secrets_in_reach(secrets: &[PathBuf], granted: &[PathBuf]) -> Vec<(usize, usize)> {
    secrets
        .iter()
        .enumerate()
        .filter_map(|(i, secret)| {
            granted
                .iter()
                .position(|g| !g.as_os_str().is_empty() && secret.starts_with(g))
                .map(|g| (i, g))
        })
        .collect()
}

/// A place a confined worker must not be able to write in ([`writable_dir_refusal`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protected {
    pub path: PathBuf,
    /// Whether a directory inside it is refused as well (programs or libraries are loaded from
    /// below it, or the miner reads what is below it), or only one that is it or holds it (the
    /// home directory, a shared temporary directory, a directory on `PATH`, of which only the
    /// files directly in it are run).
    pub inside: bool,
    /// What it is, for the message: "a directory on PATH".
    pub what: String,
}

/// The directories below the miner's own (`~/.zkminer`) that are the workers' to write in: a
/// risc0 worker's proof segments, and the SP1 servers' Groth16 queue.
pub const WORKER_DIRS_IN_STATE: &[&str] = &["risc0-segments", "locks"];

/// `path` made absolute, with its symbolic links resolved as far as it exists and the rest as it
/// is: what a rule on it would reach, also before the directory is made.
pub fn resolved(path: &Path) -> PathBuf {
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut rest = Vec::new();
    let mut at = path.as_path();
    loop {
        if let Ok(real) = std::fs::canonicalize(at) {
            return rest.iter().rev().fold(real, |p, part| p.join(part));
        }
        match (at.parent(), at.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                at = parent;
            }
            _ => return path.clone(),
        }
    }
}

/// Why a confined worker must not be given the directory `dir` to write in, if it must not. A
/// write rule is for everything below its path, so `dir` may not be, nor hold, the miner's own
/// directory (`state_dir`: `~/.zkminer`) or any of `protected`, nor lie inside one of those marked
/// so. Inside the miner's own directory it may be one of the workers' own
/// ([`WORKER_DIRS_IN_STATE`], whatever else is said of them) or a new directory of its own, but not
/// one the miner keeps there (`provers`, `bin`, or a name of its state: [`is_miner_state`]), nor
/// inside one. All paths as [`resolved`] gives them. A `..` left in `dir` (in a part that does not
/// exist yet) is refused: where it leads cannot be told before the directory is made.
pub fn writable_dir_refusal(
    dir: &Path,
    state_dir: Option<&Path>,
    protected: &[Protected],
) -> Option<String> {
    const WHY: &str = "where a worker that ran a guest must not be able to write (it could \
                       replace what the miner, or another program, runs or reads): point it at a \
                       directory of its own";
    let refusal = |relation: &str, path: &Path, what: &str| {
        let place = match relation {
            "is" => what.to_string(),
            _ => format!("{} ({what})", path.display()),
        };
        format!("{} {relation} {place}, {WHY}", dir.display())
    };
    if dir.components().any(|c| c == Component::ParentDir) {
        return Some(format!(
            "{} has a `..` in it, so where it leads cannot be told: name the directory itself",
            dir.display()
        ));
    }
    if let Some(state) = state_dir {
        const STATE: &str = "the miner's own directory";
        if dir == state {
            return Some(refusal("is", state, STATE));
        }
        if state.starts_with(dir) {
            return Some(refusal("holds", state, STATE));
        }
        if let Ok(below) = dir.strip_prefix(state) {
            let first = below
                .components()
                .next()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .unwrap_or_default();
            if WORKER_DIRS_IN_STATE.contains(&first.as_str()) {
                return None;
            }
            if first == "provers" || first == "bin" || is_miner_state(&first) {
                let kept = state.join(&first);
                let relation = if dir == kept { "is" } else { "is inside" };
                return Some(refusal(
                    relation,
                    &kept,
                    "a part of the miner's own directory that the miner runs or reads",
                ));
            }
        }
    }
    protected.iter().find_map(|p| {
        let relation = if dir == p.path {
            "is"
        } else if p.path.starts_with(dir) {
            "holds"
        } else if p.inside && dir.starts_with(&p.path) {
            "is inside"
        } else {
            return None;
        };
        Some(refusal(relation, &p.path, &p.what))
    })
}

/// Whether `url` may carry a provider's key, which makes the file that holds it a secret: a user
/// name or password, a query, a path segment of 16 or more letters, digits, `-` and `_` with a
/// digit among them (`/v2/<key>`), or such a host label of 24 or more. A guess that errs towards
/// yes: a plain endpoint (`http://localhost:8545`, `https://rpc.example.org/rpc`) is not one.
pub fn url_carries_key(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, tail) = match rest.find(['/', '?']) {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    let (path, query) = tail.split_once('?').unwrap_or((tail, ""));
    if authority.contains('@') || !query.is_empty() {
        return true;
    }
    let token = |s: &str, least: usize| {
        s.len() >= least
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && s.bytes().any(|b| b.is_ascii_digit())
    };
    path.split('/').any(|segment| token(segment, 16))
        || authority.split('.').any(|label| token(label, 24))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One line of the README's listing of `~/.zkminer/provers/`: the entry's name and what it is.
    fn listed(line: &str) -> Option<(String, EntryKind)> {
        let entry = line
            .trim_start_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.')
            .trim();
        let mut words = entry.split_whitespace();
        let name = words.next()?;
        if words.next() == Some("->") {
            return Some((name.to_string(), EntryKind::Symlink));
        }
        Some(match name.strip_suffix('/') {
            Some(dir) => (dir.to_string(), EntryKind::Dir),
            None => (name.to_string(), EntryKind::File),
        })
    }

    /// Everything the README lists in the provers directory is what a worker may read there, the
    /// one link aside, whose target is inside a directory that is.
    #[test]
    fn what_the_readme_lists_beside_the_workers_is_granted() {
        let readme = include_str!("../../../README.md");
        let start = readme
            .find("\n~/.zkminer/provers/\n")
            .expect("the README lists the provers directory");
        let listing: Vec<(String, EntryKind)> = readme[start..]
            .lines()
            .skip(2)
            .take_while(|l| !l.starts_with("```"))
            .filter_map(listed)
            .collect();
        assert!(listing.len() >= 12, "{listing:?}");
        for (name, kind) in &listing {
            match kind {
                EntryKind::Symlink => {
                    assert_eq!(name, "sp1-gpu-server-sycl-lib");
                    assert!(!ships_beside_a_worker(name, *kind));
                    // The directory it points into is granted, and it would be as a directory.
                    assert!(ships_beside_a_worker("zkminer-intel", EntryKind::Dir));
                    assert!(ships_beside_a_worker(name, EntryKind::Dir));
                }
                _ => assert!(ships_beside_a_worker(name, *kind), "{name} {kind:?}"),
            }
        }
        // And what the release assembles beside them (scripts/ci/assemble-release.sh).
        for name in [
            "zkminer-prove-openvm",
            "zkminer-prove-risc0-cpu",
            "zkminer-prove-risc0-cuda",
            "zkminer-prove-risc0-rocm",
            "zkminer-prove-risc0-intel",
            "zkminer-prove-sp1",
            "sp1-gpu-server",
            "sp1-gpu-server-hip",
            "sp1-gpu-server-sycl",
            "libcudart.so.12",
            "libcudart.so.12.LICENSE.txt",
            "libsp1_gpu_sycl.so",
        ] {
            assert!(ships_beside_a_worker(name, EntryKind::File), "{name}");
        }
        for name in [
            "zkminer-rocm",
            "zkminer-intel",
            "cuda12",
            "sp1-gpu-server-hip-lib",
            "sp1-gpu-server-sycl-lib",
            "sp1-gpu-server-lib",
        ] {
            assert!(ships_beside_a_worker(name, EntryKind::Dir), "{name}");
        }
    }

    /// A worker installed beside the miner in `~/.zkminer` reads none of the miner's state there:
    /// not the key, the config, `.env`, the journal, the latch or the logs, under any kind of entry,
    /// and nothing else that is not shipped beside a worker.
    #[test]
    fn nothing_of_the_miners_state_is_granted() {
        let state = [
            "key",
            "key.bak",
            "keyfile",
            "prover.key",
            "id.pem",
            "config.toml",
            "config.toml.4242.tmp",
            "config.toml.bak",
            "devices.toml",
            "tui.toml",
            ".env",
            ".env.local",
            "prod.env",
            "job_journal.json",
            "job_journal.json.aside-42",
            "slash_latch.json",
            "benchmarks.json",
            "host_peaks.json",
            "sp1_shard_caps.json",
            "miner.lock",
            "stake-request",
            "stake-response.7",
            "stop-request",
            "logs",
            "zkminer.log",
            "zkminer.log.1",
            "pages.log",
            "crashes",
            "locks",
            "pq-seals",
            "risc0-segments",
            "simulate",
            "spool",
            "elfs",
            "watch",
            "wallet",
            "secrets",
        ];
        for name in state {
            assert!(is_miner_state(name), "{name}");
            assert!(is_miner_state(&name.to_uppercase()), "{name}, upper case");
            for kind in [
                EntryKind::File,
                EntryKind::Dir,
                EntryKind::Symlink,
                EntryKind::Other,
            ] {
                assert!(!ships_beside_a_worker(name, kind), "{name} {kind:?}");
            }
        }
        // A name of the state wins over a name that is otherwise shipped.
        for name in [
            "zkminer-prove-sp1.key",
            "zkminer-prove-sp1.toml",
            "sp1-gpu-server.json",
            "libkey.so.env",
            "libwallet.so",
            "key.LICENSE.txt",
        ] {
            assert!(!ships_beside_a_worker(name, EntryKind::File), "{name}");
        }
        // What else may sit beside a worker is not granted either: the miner, the other witness
        // binaries, the provers directory, a stray file, a hidden one.
        for (name, kind) in [
            ("zkminer", EntryKind::File),
            ("zkminer-witness-broker", EntryKind::File),
            ("zkminer-witness-builder", EntryKind::File),
            ("zkminer-witness-sandbox-probe", EntryKind::File),
            ("provers", EntryKind::Dir),
            ("bin", EntryKind::Dir),
            ("notes.txt", EntryKind::File),
            (".bash_history", EntryKind::File),
            (".ssh", EntryKind::Dir),
            ("zkminer-prove-sp1", EntryKind::Dir),
            ("zkminer-rocm", EntryKind::File),
            ("libcudart.so.12", EntryKind::Dir),
            ("lib", EntryKind::Dir),
        ] {
            assert!(!ships_beside_a_worker(name, kind), "{name} {kind:?}");
        }
        // No link is granted, whatever its name: it is read where its target is.
        for name in ["zkminer-intel", "libcudart.so.12", "zkminer-prove-sp1"] {
            assert!(!ships_beside_a_worker(name, EntryKind::Symlink), "{name}");
            assert!(!ships_beside_a_worker(name, EntryKind::Other), "{name}");
        }
    }

    #[test]
    fn shared_library_names() {
        for name in [
            "libcudart.so.12",
            "libamdhip64.so.7",
            "libze_intel_gpu.so.1",
            "libsycl.so.8.0.0",
            "libstdc++.so.6",
            "libsp1_gpu_sycl.so",
            "libfoo-1.2.so",
        ] {
            assert!(is_shared_library(name), "{name}");
        }
        for name in [
            "lib.so",
            "libcudart.so.12.LICENSE.txt",
            "libfoo.so.",
            "libfoo.so.1.",
            "libfoo.so.x",
            "libfoo.so.1..2",
            "libfoo.sox",
            "libfoo.a",
            "foo.so",
            "key.so.1",
            "so",
            "",
        ] {
            assert!(!is_shared_library(name), "{name}");
        }
    }

    /// An operator's library directory is granted whole; one that would hand over the worker's own
    /// directory or the miner's state directory is granted entry by entry.
    #[test]
    fn a_library_directory_never_hands_over_the_state_directory() {
        let home = Path::new("/home/miner");
        let own = Path::new("/home/miner/.zkminer/provers");
        let rule = |dir: &str| library_dir_rule(Path::new(dir), Some(own), Some(home));
        for dir in [
            "/usr/local/cuda-12.4/lib64",
            "/opt/rocm/lib",
            "/home/miner/lib",
            "/home/miner/venv/lib/python3.12/site-packages/nvidia/cuda_runtime/lib",
            "/home/miner/.sp1/bin/sp1-gpu-server-hip-lib",
            "/home/miner/.zkminer/provers/zkminer-intel/lib",
            "/home/miner/.zkminer/provers/sp1-gpu-server-hip-lib",
            "/home/other/.zkminer",
            "/home/miner/.zkminer2",
        ] {
            assert_eq!(rule(dir), LibraryDir::Whole, "{dir}");
        }
        for dir in [
            "/home/miner/.zkminer/provers",
            "/home/miner/.zkminer",
            "/home/miner",
            "/home",
            "/",
        ] {
            assert_eq!(rule(dir), LibraryDir::Entries, "{dir}");
        }
        // A worker beside the miner in /usr/local/bin, or in /opt/zkminer.
        let own = Path::new("/opt/zkminer");
        let rule = |dir: &str| library_dir_rule(Path::new(dir), Some(own), Some(home));
        assert_eq!(rule("/opt/zkminer"), LibraryDir::Entries);
        assert_eq!(rule("/opt"), LibraryDir::Entries);
        assert_eq!(rule("/opt/zkminer/zkminer-rocm/lib"), LibraryDir::Whole);
        assert_eq!(rule("/home/miner/.zkminer"), LibraryDir::Entries);
        // Without a home directory or an executable's directory to go by, the other still counts.
        assert_eq!(
            library_dir_rule(Path::new("/opt"), Some(own), None),
            LibraryDir::Entries
        );
        assert_eq!(
            library_dir_rule(Path::new("/home/miner"), None, Some(home)),
            LibraryDir::Entries
        );
        assert_eq!(
            library_dir_rule(Path::new("/opt/rocm/lib"), None, None),
            LibraryDir::Whole
        );
    }

    /// The miner's check: a key below `/opt`, below a worker's directory or below a library
    /// directory is within a worker's reach; the documented layouts are not.
    #[test]
    fn a_secret_below_a_granted_path_is_within_reach() {
        let granted: Vec<PathBuf> = [
            "/usr",
            "/opt",
            "/etc/passwd",
            "/etc/ssl",
            // The workers' directories, a library directory, SP1's files.
            "/home/miner/.zkminer/provers",
            "/home/miner/.zkminer/bin",
            "/home/miner/cuda/lib64",
            "/home/miner/.sp1",
            "",
        ]
        .iter()
        .map(PathBuf::from)
        .collect();
        let found = |secret: &str| {
            secrets_in_reach(&[PathBuf::from(secret)], &granted)
                .first()
                .map(|(_, g)| granted[*g].to_string_lossy().into_owned())
        };
        // The documented layout: the key, the config and `.env` in ~/.zkminer, the workers in
        // provers/, the miner and the witness binaries in bin/; the unit's environment file and
        // the broker's key in /etc, which no worker is granted.
        for secret in [
            "/home/miner/.zkminer/key",
            "/home/miner/.zkminer/config.toml",
            "/home/miner/.zkminer/.env",
            "/etc/zkminer/env",
            "/etc/zkminer-broker/base.key",
            "/run/credentials/zkminer.service/key",
            "/var/lib/zkminer/key",
            "/optional/key",
            "/usr2/key",
            "relative/key",
        ] {
            assert_eq!(found(secret), None, "{secret}");
        }
        for (secret, grant) in [
            ("/opt/zkminer/key", "/opt"),
            ("/opt/zkminer/config.toml", "/opt"),
            ("/usr/local/etc/zkminer/key", "/usr"),
            ("/etc/ssl/private/prover.key", "/etc/ssl"),
            ("/etc/passwd", "/etc/passwd"),
            (
                "/home/miner/.zkminer/provers/key",
                "/home/miner/.zkminer/provers",
            ),
            (
                "/home/miner/.zkminer/bin/config.toml",
                "/home/miner/.zkminer/bin",
            ),
            ("/home/miner/cuda/lib64/key", "/home/miner/cuda/lib64"),
            ("/home/miner/.sp1/key", "/home/miner/.sp1"),
        ] {
            assert_eq!(found(secret).as_deref(), Some(grant), "{secret}");
        }
        // The old layout: the miner and a worker beside the key in ~/.zkminer.
        let old = [PathBuf::from("/home/miner/.zkminer")];
        let secrets = [
            PathBuf::from("/home/miner/.zkminer/key"),
            PathBuf::from("/etc/zkminer/env"),
            PathBuf::from("/home/miner/.zkminer/config.toml"),
        ];
        assert_eq!(secrets_in_reach(&secrets, &old), [(0, 0), (2, 0)]);
        assert!(secrets_in_reach(&secrets, &[]).is_empty());
        assert!(secrets_in_reach(&[], &old).is_empty());
    }

    fn place(path: &str, inside: bool, what: &str) -> Protected {
        Protected {
            path: PathBuf::from(path),
            inside,
            what: what.to_string(),
        }
    }

    /// A directory named for workers to write in is refused where a write would reach what the
    /// miner runs or reads: the home or the miner's own directory (or one above them), what the
    /// miner keeps there, a directory programs or libraries are loaded from, a shared temporary
    /// directory. A directory of its own is granted, in the miner's own directory too.
    #[test]
    fn a_worker_is_not_given_what_the_miner_runs_or_reads_to_write_in() {
        let state = Path::new("/home/m/.zkminer");
        let places = [
            place("/home/m", false, "the home directory"),
            place("/home/m/.sp1", true, "SP1's directory"),
            place("/home/m/.risc0", true, "risc0's directory"),
            place(
                "/home/m/.zkminer/bin",
                true,
                "the directory this program is in",
            ),
            place("/home/m/.local/bin", false, "a directory on PATH"),
            place("/opt/rocm/lib", true, "a directory on LD_LIBRARY_PATH"),
            place("/usr", true, "a system directory"),
            place(
                "/",
                false,
                "a directory shared with other programs or users",
            ),
            place(
                "/opt",
                false,
                "a directory shared with other programs or users",
            ),
            place(
                "/tmp",
                false,
                "a directory shared with other programs or users",
            ),
            place("/srv/zk", false, "the directory of the config file"),
            place("/srv/store", true, "the retention store"),
        ];
        let refusal = |dir: &str| writable_dir_refusal(Path::new(dir), Some(state), &places);
        for (dir, part) in [
            ("/home/m/.zkminer", "is the miner's own directory"),
            (
                "/home/m",
                "holds /home/m/.zkminer (the miner's own directory)",
            ),
            ("/home", "holds /home/m/.zkminer"),
            ("/", "holds /home/m/.zkminer"),
            (
                "/home/m/.zkminer/provers",
                "is a part of the miner's own directory",
            ),
            (
                "/home/m/.zkminer/provers/cache",
                "is inside /home/m/.zkminer/provers",
            ),
            (
                "/home/m/.zkminer/bin",
                "is a part of the miner's own directory",
            ),
            ("/home/m/.zkminer/logs/x", "is inside /home/m/.zkminer/logs"),
            (
                "/home/m/.zkminer/key",
                "is a part of the miner's own directory",
            ),
            (
                "/home/m/.zkminer/pq-seals",
                "is a part of the miner's own directory",
            ),
            ("/home/m/.sp1", "is SP1's directory"),
            (
                "/home/m/.sp1/bin",
                "is inside /home/m/.sp1 (SP1's directory)",
            ),
            ("/home/m/.risc0/cache", "is inside /home/m/.risc0"),
            ("/home/m/.local/bin", "is a directory on PATH"),
            (
                "/home/m/.local",
                "holds /home/m/.local/bin (a directory on PATH)",
            ),
            ("/opt/rocm/lib/cache", "is inside /opt/rocm/lib"),
            ("/opt/rocm", "holds /opt/rocm/lib"),
            ("/usr/lib/zkminer", "is inside /usr (a system directory)"),
            ("/tmp", "is a directory shared with other programs or users"),
            ("/opt", "holds /opt/rocm/lib"),
            ("/srv/zk", "is the directory of the config file"),
            ("/srv", "holds /srv/zk"),
            (
                "/srv/store/segments",
                "is inside /srv/store (the retention store)",
            ),
            ("/data/x/../../home/m/.zkminer", "has a `..` in it"),
        ] {
            let why = refusal(dir).unwrap_or_else(|| panic!("{dir} is granted"));
            // (Where this test runs on Windows, a joined path is shown with its separator.)
            let why = why.replace('\\', "/");
            assert!(why.starts_with(&format!("{dir} {part}")), "{why}");
            assert!(!why.contains("  "), "{why}");
        }
        assert!(refusal("/home/m/.zkminer")
            .unwrap()
            .ends_with("point it at a directory of its own"));
        for dir in [
            // The workers' own, and a directory of its own in the miner's.
            "/home/m/.zkminer/risc0-segments",
            "/home/m/.zkminer/risc0-segments/4242-17",
            "/home/m/.zkminer/locks",
            "/home/m/.zkminer/segments",
            "/home/m/.zkminer/segments/inline/4242-17",
            // The usual caches, a disk of its own, a private directory below a shared one.
            "/home/m/.cache/risc0-groth16",
            "/home/m/.cache/libsycl_cache",
            "/data/segments",
            "/var/lib/zkminer/segments",
            "/tmp/zkminer-risc0-4242-AbCdEf",
            "/opt/zkminer-cache",
            "/srv/zk/segments",
            "/home/m/.zkminer2",
            "/home/other/.zkminer",
        ] {
            assert_eq!(refusal(dir), None, "{dir}");
        }
        // Without a home directory to go by, the other places still count.
        assert!(writable_dir_refusal(Path::new("/tmp"), None, &places).is_some());
        assert_eq!(
            writable_dir_refusal(Path::new("/data/segments"), None, &[]),
            None
        );
    }

    /// A path is judged as it resolves: what exists with its links followed, the rest as named.
    #[test]
    fn a_path_is_resolved_as_far_as_it_exists() {
        let dir = tempfile::tempdir().unwrap();
        let real = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir(dir.path().join("made")).unwrap();
        assert_eq!(resolved(&dir.path().join("made")), real.join("made"));
        assert_eq!(
            resolved(&dir.path().join("made").join("not").join("yet")),
            real.join("made").join("not").join("yet")
        );
        assert!(resolved(Path::new("relative-and-missing")).is_absolute());
    }

    #[test]
    fn a_url_with_a_key_makes_its_file_a_secret() {
        for url in [
            "https://hemi-mainnet.g.alchemy.com/v2/AbCdEf0123456789AbCdEf0123456789",
            "https://mainnet.infura.io/v3/0123456789abcdef0123456789abcdef",
            "wss://example.quiknode.pro/0123456789abcdef0123456789abcdef01234567/",
            "https://user:pass@rpc.example.org/",
            "https://token@rpc.example.org",
            "https://rpc.example.org/rpc?apikey=1",
            "https://rpc.example.org?key=abc",
            "https://0123456789abcdef0123456789abcdef.rpc.example.org/",
            "rpc.example.org/v1/abcdefghij0123456789",
        ] {
            assert!(url_carries_key(url), "{url}");
        }
        for url in [
            "http://localhost:8545",
            "http://127.0.0.1:8545/",
            "http://[::1]:8545",
            "https://rpc.hemi.network/rpc",
            "https://testnet.rpc.hemi.network/rpc",
            "wss://rpc.example.org/ws/v1",
            "https://rpc.example.org/ext/bc/C/rpc",
            "https://rpc.example.org/mainnet-archive#frag?x",
            "https://rpc.example.org/a-long-path-without-digits",
            "",
        ] {
            assert!(!url_carries_key(url), "{url}");
        }
    }
}
