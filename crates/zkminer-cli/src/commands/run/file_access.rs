//! Linux: who can read the key's files, who can replace what the miner runs (review r6 LS1, LS3),
//! and whether a secret of the miner lies where a worker's confinement lets it read.
//!
//! - **The key's files.** With `key_source = "env"` the key usually comes from a systemd unit's
//!   `EnvironmentFile` (`contrib/zkminer.service`: [`UNIT_ENV_FILE`]). systemd reads it as root
//!   before it starts the miner, so it should be root's and private to root. One written with an
//!   editor or `tee` under the usual umask is 0644, readable by every local user. With `key_source =
//!   "file"`, the key file should be private to this user (or to root). Group or other bits, or
//!   another owner, are a `PAGE: KEY-FILE-READABLE` at start-up and a doctor failure. A guest that
//!   escaped its executor cannot read the miner's files in `/etc`, whatever their mode
//!   (`zkminer_witness_sandbox::confine::ETC_DENIED`).
//! - **Who can replace the miner.** The Linux counterpart of the Windows check
//!   (`windows_account::replace_report`) covers the miner's program, its configuration, its workers
//!   (those configured and those in the directories searched for them), the witness jobs'
//!   binaries (`doctor::witness_binaries`), `~/.sp1/bin`, and the unit's `ExecStart` and
//!   environment files. Each of these, and every directory above it, must be owned by root or this
//!   user and writable by no one else; a sticky directory above them is fine. Whoever else can
//!   write one can run code as the miner's account, key included.
//! - **Secrets within a worker's reach.** A worker that runs guests confines itself
//!   (`zkminer_witness_sandbox::confine`) and may then read the system's paths (`/usr`, `/opt`,
//!   `/etc` but for the miner's own files there), the directories of `LD_LIBRARY_PATH`, the SDKs'
//!   own directories and, of the directory its executable is in, what a release ships beside a
//!   worker. The key file, a unit's environment file, `~/.zkminer/.env`, the config when its URLs
//!   carry a provider's key, and the witness broker's key files must lie outside all of it
//!   ([`secrets_in_worker_reach`]), the whole directory of every worker included (a worker of an
//!   older release read all of its own). One that does not is a `PAGE:
//!   SECRETS-IN-WORKER-REACH` at start-up and a doctor failure, and the miner then starts no
//!   worker that runs guests: a guest that escaped its executor would otherwise read the key.
//! - **Directories a worker writes.** A directory the operator names for workers to write in
//!   (`[retention] segment_dir`, the SP1 servers' queue, the cache directories) must not be, hold
//!   or lie in what the miner runs or reads ([`unsafe_writable_dirs`]): a write rule is for
//!   everything below its path. One that does is a `PAGE: WORKER-WRITABLE-DIR`, a doctor failure,
//!   and likewise no worker that runs guests; the workers refuse such a directory themselves too.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use zkminer_config::config::WalletConfig;
use zkminer_config::ZkMinerConfig;
use zkminer_witness_sandbox::{confine, reach};

/// The environment file `contrib/zkminer.service` names.
pub(crate) const UNIT_ENV_FILE: &str = "/etc/zkminer/env";

/// The systemd unit the miner is documented to run as (`contrib/zkminer.service`).
pub(crate) const SERVICE: &str = "zkminer.service";

/// Why the file of mode `mode` owned by `uid`, which holds a secret, is not private to one of
/// `owners`: its group or other users may read or change it, or it belongs to someone else. `None`
/// if it is private.
pub(crate) fn secret_exposure(mode: u32, uid: u32, owners: &[u32]) -> Option<String> {
    let mut why = Vec::new();
    if mode & 0o077 != 0 {
        let read = mode & 0o044 != 0;
        let write = mode & 0o022 != 0;
        why.push(format!(
            "mode {:04o}: {} its group or other users",
            mode & 0o7777,
            match (read, write) {
                (true, true) => "readable and writable by",
                (true, false) => "readable by",
                (false, true) => "writable by",
                (false, false) => "open to",
            }
        ));
    }
    if !owners.contains(&uid) {
        why.push(format!("owned by uid {uid}"));
    }
    (!why.is_empty()).then(|| why.join(", "))
}

/// The files on the `EnvironmentFiles=` lines of `systemctl show` output: one line per file,
/// `EnvironmentFiles=<path> (ignore_errors=<yes|no>)`.
pub(crate) fn environment_files(props: &str) -> Vec<PathBuf> {
    props
        .lines()
        .filter_map(|l| l.strip_prefix("EnvironmentFiles="))
        .map(|v| {
            let v = v.trim_end();
            v.rsplit_once(" (ignore_errors=").map_or(v, |(p, _)| p)
        })
        .filter(|p| p.starts_with('/'))
        .map(PathBuf::from)
        .collect()
}

/// The program on the `ExecStart=` line of `systemctl show` output:
/// `ExecStart={ path=<program> ; argv[]=… }`.
pub(crate) fn exec_start_program(props: &str) -> Option<PathBuf> {
    let value = props.lines().find_map(|l| l.strip_prefix("ExecStart="))?;
    let rest = value.split_once("path=")?.1;
    let program = rest.split(" ;").next()?.trim();
    program.starts_with('/').then(|| PathBuf::from(program))
}

/// The value of `key` in `systemctl show` output.
fn property<'a>(props: &'a str, key: &str) -> Option<&'a str> {
    props
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
        .map(str::trim)
}

/// `systemctl [--user] show` of `unit`'s `props` (comma-separated), if it ran and the unit is
/// loaded.
fn unit_properties(unit: &str, user: bool, props: &str) -> Option<String> {
    let mut cmd = std::process::Command::new("systemctl");
    if user {
        cmd.arg("--user");
    }
    cmd.args(["show", &format!("--property=LoadState,{props}"), "--", unit])
        .stdin(std::process::Stdio::null());
    let (outcome, out) = zkminer_prover_protocol::proc::output_with_timeout_capturing_stdout(
        &mut cmd,
        Duration::from_secs(5),
        64 * 1024,
    );
    let ran = matches!(
        outcome,
        zkminer_prover_protocol::proc::Outcome::Ran { success: true, .. }
    );
    (ran && property(&out, "LoadState") == Some("loaded")).then_some(out)
}

/// The installed [`SERVICE`]'s `EnvironmentFiles` and `ExecStart`, if it is loaded (for `zkminer
/// doctor`, which runs from a shell, not in the unit).
pub(crate) fn installed_service() -> Option<String> {
    unit_properties(SERVICE, false, "EnvironmentFiles,ExecStart")
}

/// The systemd unit this process runs in, and whether a user manager runs it: under systemd only
/// (`INVOCATION_ID`, which systemd sets for a unit's processes).
fn own_unit() -> Option<(String, bool)> {
    std::env::var_os("INVOCATION_ID")?;
    match zkminer_witness_sandbox::own_systemd_unit()? {
        zkminer_witness_sandbox::SystemdUnit::System(u) => Some((u, false)),
        zkminer_witness_sandbox::SystemdUnit::User(u) => Some((u, true)),
        _ => None,
    }
}

fn euid() -> u32 {
    // SAFETY: geteuid cannot fail.
    unsafe { libc::geteuid() }
}

/// With an `env` key: the environment files of the unit this process runs in, and whether a user
/// manager runs it (`systemctl show`, asked once). Nothing otherwise.
fn own_unit_env_files(wallet: &WalletConfig) -> (Vec<PathBuf>, bool) {
    static FOUND: OnceLock<(Vec<PathBuf>, bool)> = OnceLock::new();
    if wallet.key_source != "env" {
        return (Vec::new(), false);
    }
    FOUND
        .get_or_init(|| match own_unit() {
            Some((unit, user)) => (
                unit_properties(&unit, user, "EnvironmentFiles")
                    .map(|p| environment_files(&p))
                    .unwrap_or_default(),
                user,
            ),
            None => (Vec::new(), false),
        })
        .clone()
}

/// A file that holds the key, or may, and is not private.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExposedKeyFile {
    pub path: PathBuf,
    /// [`secret_exposure`]'s reason.
    pub why: String,
    /// The commands that make it private.
    pub fix: String,
}

/// The key's files that are not private ([`secret_exposure`]), each followed through links as
/// systemd and the miner read it:
/// - `env` key: [`UNIT_ENV_FILE`] and `env_files` (a unit's environment files, `user_unit` if a
///   user manager reads them). They must be root's, or this user's for a user unit.
/// - `file` key: the key file, which must be this user's or root's (a systemd credential).
///
/// A file that is missing, or that this user cannot stat (a directory above it is private), is
/// not reported.
pub(crate) fn exposed_key_files(
    wallet: &WalletConfig,
    env_files: &[PathBuf],
    user_unit: bool,
) -> Vec<ExposedKeyFile> {
    let own = euid();
    let mut checked: Vec<(PathBuf, Vec<u32>)> = Vec::new();
    match wallet.key_source.as_str() {
        "env" => {
            checked.push((PathBuf::from(UNIT_ENV_FILE), vec![0]));
            let owners = if user_unit { vec![0, own] } else { vec![0] };
            checked.extend(env_files.iter().map(|p| (p.clone(), owners.clone())));
        }
        "file" => {
            if let Some(p) = wallet.key_file_path.as_deref() {
                checked.push((PathBuf::from(p), vec![own, 0]));
            }
        }
        _ => {}
    }
    let mut seen = std::collections::BTreeSet::new();
    checked
        .into_iter()
        .filter(|(p, _)| seen.insert(p.clone()))
        .filter_map(|(path, owners)| {
            let meta = std::fs::metadata(&path).ok()?;
            let why = secret_exposure(meta.mode(), meta.uid(), &owners)?;
            let p = path.display();
            let fix = if owners == [0] {
                format!("sudo chown root:root {p} && sudo chmod 600 {p}")
            } else {
                format!("chmod 600 {p}, as the user the miner runs as")
            };
            Some(ExposedKeyFile { path, why, fix })
        })
        .collect()
}

/// The start-up pages of [`exposed_key_files`], with the environment files of the unit this
/// process runs in. Not a refusal: the key is loaded already, and refusing would only leave held
/// locks undriven.
pub(crate) fn key_file_pages(wallet: &WalletConfig) -> Vec<String> {
    let (env_files, user_unit) = own_unit_env_files(wallet);
    exposed_key_files(wallet, &env_files, user_unit)
        .into_iter()
        .map(|e| {
            format!(
                "PAGE: KEY-FILE-READABLE {} ({}) may hold the signing key: other users of this \
                 host could read or change it. Run `{}`, and if others could read it, consider \
                 the key exposed",
                e.path.display(),
                e.why,
                e.fix
            )
        })
        .collect()
}

/// `zkminer doctor`: [`exposed_key_files`] with the installed [`SERVICE`]'s environment files
/// (`service`: [`installed_service`]'s output), each as a failure's text.
pub(crate) fn key_file_findings(wallet: &WalletConfig, service: Option<&str>) -> Vec<String> {
    let env_files = service.map(environment_files).unwrap_or_default();
    exposed_key_files(wallet, &env_files, false)
        .into_iter()
        .map(|e| {
            format!(
                "{} ({}) may hold the key, and other users of this host could read or change it \
                 (`zkminer run` pages KEY-FILE-READABLE): `{}`",
                e.path.display(),
                e.why,
                e.fix
            )
        })
        .collect()
}

/// A path a worker's confinement lets it read, as the miner knows the workers' rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkerGrant {
    /// With its symbolic links resolved, as the kernel sees what a rule on it reaches.
    pub path: PathBuf,
    /// What it is to a worker, after the path and a comma: "which every worker may read".
    pub what: String,
    /// What to do about a secret in it, as a sentence without its full stop.
    pub fix: String,
}

const SYSTEM_FIX: &str = "Keep it in ~/.zkminer (a unit's files: in /etc/zkminer, which no \
                          worker reads) and name it there in the config";
const LIBRARY_FIX: &str = "Take that directory off LD_LIBRARY_PATH, or keep the file elsewhere";
const WORKER_DIR_FIX: &str =
    "Keep the workers in a directory that holds nothing of the miner's (the GPU workers in \
     ~/.zkminer/provers; zkminer and the witness binaries in one of their own, such as \
     ~/.zkminer/bin), or keep the file elsewhere";
const DATA_FIX: &str = "Keep the file elsewhere";

/// The worker binaries this miner may start: those configured, those in the directories searched
/// for workers and on `PATH` (by name: `zkminer-prove*`), the witness jobs' own, and the Keccak
/// unit named outright.
fn worker_binaries(config: &ZkMinerConfig) -> Vec<PathBuf> {
    let is_worker = |p: &Path| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("zkminer-prove"))
    };
    let mut found: Vec<PathBuf> = config
        .prover
        .worker_binaries
        .values()
        .map(PathBuf::from)
        .collect();
    let mut dirs = zkminer_prover::discovery::worker_search_dirs(
        &config
            .prover
            .worker_search_paths
            .iter()
            .map(PathBuf::from)
            .collect::<Vec<_>>(),
    );
    if let Some(path) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&path).filter(|d| d.is_absolute()));
    }
    for dir in dirs {
        if let Ok(entries) = std::fs::read_dir(dir) {
            found.extend(entries.flatten().map(|e| e.path()).filter(|p| is_worker(p)));
        }
    }
    found.extend(
        crate::commands::doctor::witness_binaries(config)
            .into_iter()
            .filter(|p| is_worker(p)),
    );
    found.extend(
        std::env::var_os(zkminer_prover::discovery::PQ_UNIT_ENV)
            .filter(|p| !p.is_empty())
            .map(PathBuf::from),
    );
    found
}

/// What a worker that runs guests may read once it has confined itself, as its own rules grant it
/// (`zkminer-prove-risc0`'s and `zkminer-prove-sp1`'s `confinement`, and
/// `zkminer_witness_sandbox::confine::Confinement::with_system`): the system's paths; the
/// directories of `LD_LIBRARY_PATH` and of a CUDA runtime named for SP1; the directory of every
/// worker binary this miner may start, whole (what a worker of an older release read of it; one
/// of this release reads only what is shipped beside a worker); and the SDKs' directories. Each
/// with its links resolved; one that does not exist grants nothing.
pub(crate) fn worker_read_grants(config: &ZkMinerConfig) -> Vec<WorkerGrant> {
    let mut grants: Vec<WorkerGrant> = Vec::new();
    let mut add = |path: PathBuf, what: String, fix: &str| {
        if let Ok(path) = std::fs::canonicalize(path) {
            if !grants.iter().any(|g| g.path == path) {
                grants.push(WorkerGrant {
                    path,
                    what,
                    fix: fix.to_string(),
                });
            }
        }
    };
    for path in confine::system_read_paths() {
        add(
            path,
            "which every worker may read as one of the system's paths".into(),
            SYSTEM_FIX,
        );
    }
    let env_path = |var: &str| {
        std::env::var_os(var)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    for dir in confine::library_path_dirs()
        .into_iter()
        .chain(env_path("ZKMINER_SP1_CUDA_RUNTIME_DIR"))
    {
        add(
            dir,
            "which workers load libraries from (LD_LIBRARY_PATH)".into(),
            LIBRARY_FIX,
        );
    }
    for binary in worker_binaries(config) {
        // Where the worker itself finds its executable: through every link.
        let Ok(real) = std::fs::canonicalize(&binary) else {
            continue;
        };
        if let Some(dir) = real.parent() {
            add(
                dir.to_path_buf(),
                format!(
                    "the directory of the worker {} (a worker reads what is shipped beside it; \
                     one of an older release, all of its directory)",
                    binary.display()
                ),
                WORKER_DIR_FIX,
            );
        }
    }
    let home = dirs::home_dir();
    let in_home = |name: &str| home.as_ref().map(|h| h.join(name));
    for (dir, what) in [
        (in_home(".sp1"), "which the SP1 worker reads (SP1's files)"),
        (
            env_path("SP1_GROTH16_CIRCUIT_PATH"),
            "which the SP1 worker reads (SP1_GROTH16_CIRCUIT_PATH)",
        ),
        (
            env_path("SP1_PLONK_CIRCUIT_PATH"),
            "which the SP1 worker reads (SP1_PLONK_CIRCUIT_PATH)",
        ),
        (
            env_path("RISC0_HOME").or_else(|| in_home(".risc0")),
            "which the risc0 workers read (rzup's home)",
        ),
        (
            env_path("RISC0_GROTH16_DIR"),
            "which the risc0 workers read (RISC0_GROTH16_DIR)",
        ),
        (
            env_path("CUDA_CACHE_PATH").or_else(|| in_home(".nv")),
            "which the workers read (the CUDA driver's cache)",
        ),
        (
            config.retention.as_ref().map(|r| r.dir.clone()),
            "which proving workers read (the retention store)",
        ),
    ] {
        if let Some(dir) = dir {
            add(dir, what.to_string(), DATA_FIX);
        }
    }
    grants
}

/// The `key_file`s the witness broker's config at `config` names (a relative one from the config's
/// directory, as the broker reads it), and the config itself when a URL in it carries a key
/// (`reach::url_carries_key`). The miner reads the config, never a key. One it cannot read or
/// parse names nothing: the broker does not start with it either.
fn broker_secrets(config: &Path) -> Vec<(PathBuf, &'static str)> {
    fn visit(value: &toml::Value, found: &mut dyn FnMut(&str, &str)) {
        match value {
            toml::Value::Table(table) => {
                for (key, value) in table {
                    match value.as_str() {
                        Some(text) => found(key, text),
                        None => visit(value, found),
                    }
                }
            }
            toml::Value::Array(values) => values.iter().for_each(|v| visit(v, found)),
            _ => {}
        }
    }
    let Some(value) = std::fs::read_to_string(config)
        .ok()
        .and_then(|text| toml::from_str::<toml::Value>(&text).ok())
    else {
        return Vec::new();
    };
    let base = config.parent().unwrap_or(Path::new("."));
    let mut out = Vec::new();
    let mut keyed_url = false;
    visit(&value, &mut |key, text| {
        if key == "key_file" {
            out.push((base.join(text), "a key file of the witness broker"));
        } else if key.ends_with("url") && reach::url_carries_key(text) {
            keyed_url = true;
        }
    });
    if keyed_url {
        out.push((
            config.to_path_buf(),
            "the witness broker's config, whose URLs carry a key",
        ));
    }
    out
}

/// The files that hold a secret of the miner's, each with what it is and with its links resolved
/// (one that does not exist holds nothing): the key file, or with an `env` key [`UNIT_ENV_FILE`]
/// and `env_files` (a unit's environment files); the config this miner was started with, when a
/// URL in it carries a provider's key; `~/.zkminer/.env`; and the witness broker's key files
/// ([`broker_secrets`]).
pub(crate) fn miner_secrets(
    config: &ZkMinerConfig,
    env_files: &[PathBuf],
) -> Vec<(PathBuf, &'static str)> {
    let mut named: Vec<(PathBuf, &'static str)> = Vec::new();
    match config.wallet.key_source.as_str() {
        "file" => {
            if let Some(p) = config.wallet.key_file_path.as_deref() {
                named.push((PathBuf::from(p), "the key file"));
            }
        }
        "env" => {
            const WHAT: &str = "an environment file of the miner's unit, which may hold the key";
            named.push((PathBuf::from(UNIT_ENV_FILE), WHAT));
            named.extend(env_files.iter().map(|p| (p.clone(), WHAT)));
        }
        _ => {}
    }
    let urls = [
        Some(config.chain.rpc_url.as_str()),
        config.chain.ws_url.as_deref(),
        config.artifacts.rpc_url.as_deref(),
    ];
    if let Some(file) = &config.source {
        if urls.into_iter().flatten().any(reach::url_carries_key) {
            named.push((
                file.clone(),
                "the config, whose URLs carry a provider's key",
            ));
        }
    }
    if let Some(home) = dirs::home_dir() {
        named.push((home.join(".zkminer").join(".env"), "the miner's .env file"));
    }
    if let Some(broker) = &config.broker {
        named.extend(broker_secrets(&broker.config));
    }
    let mut seen = std::collections::BTreeSet::new();
    named
        .into_iter()
        .filter_map(|(p, what)| std::fs::canonicalize(p).ok().map(|p| (p, what)))
        .filter(|(p, _)| seen.insert(p.clone()))
        .collect()
}

/// A secret of the miner's where a worker's confinement lets it read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SecretInReach {
    pub secret: PathBuf,
    /// What the file is: "the key file".
    pub what: &'static str,
    pub grant: WorkerGrant,
}

impl SecretInReach {
    /// "`<file>` (the key file) is in `<path>`, which ...".
    fn place(&self) -> String {
        format!(
            "{} ({}) is in {}, {}",
            self.secret.display(),
            self.what,
            self.grant.path.display(),
            self.grant.what
        )
    }
}

/// Those of `secrets` (a file and what it is) that lie in or below one of `grants`, each with the
/// first such grant. Paths as the kernel sees them, both.
pub(crate) fn found_in_reach(
    secrets: &[(PathBuf, &'static str)],
    grants: &[WorkerGrant],
) -> Vec<SecretInReach> {
    let files: Vec<PathBuf> = secrets.iter().map(|(p, _)| p.clone()).collect();
    let paths: Vec<PathBuf> = grants.iter().map(|g| g.path.clone()).collect();
    reach::secrets_in_reach(&files, &paths)
        .into_iter()
        .map(|(secret, grant)| SecretInReach {
            secret: secrets[secret].0.clone(),
            what: secrets[secret].1,
            grant: grants[grant].clone(),
        })
        .collect()
}

/// The miner's secrets ([`miner_secrets`], with `env_files` a unit's environment files) that lie
/// where a worker's confinement lets it read ([`worker_read_grants`]).
pub(crate) fn secrets_in_worker_reach(
    config: &ZkMinerConfig,
    env_files: &[PathBuf],
) -> Vec<SecretInReach> {
    found_in_reach(
        &miner_secrets(config, env_files),
        &worker_read_grants(config),
    )
}

/// The page for a secret within a worker's reach.
fn worker_reach_page(found: &SecretInReach) -> String {
    format!(
        "PAGE: SECRETS-IN-WORKER-REACH {}: a guest that escaped its executor in a worker could \
         read it there. No worker that runs guests is started until that is fixed. {}; then \
         restart the miner",
        found.place(),
        found.grant.fix
    )
}

/// A directory the operator named for workers to write in that is, holds or lies in what the
/// miner runs or reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnsafeWritableDir {
    pub dir: PathBuf,
    /// The setting or variable that names it: "[retention] segment_dir".
    pub named_by: String,
    /// `reach::writable_dir_refusal`'s reason, which names the directory and what to do.
    pub why: String,
}

/// The directories the operator named that workers are given to write in, each with what names
/// it: `[retention] segment_dir` (each risc0 worker's own directory is made below it), the SP1
/// servers' Groth16 queue and the cache directories, where the miner's environment, which its
/// workers inherit, names them.
fn named_writable_dirs(config: &ZkMinerConfig) -> Vec<(PathBuf, String)> {
    let env = |var: &str| {
        std::env::var_os(var)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let mut dirs = Vec::new();
    if let Some(retention) = &config.retention {
        dirs.push((
            retention.segment_dir.clone(),
            "[retention] segment_dir".to_string(),
        ));
    }
    for var in [
        "SP1_GROTH16_QUEUE_DIR",
        "RISC0_G16_CACHE_DIR",
        "SYCL_CACHE_DIR",
        "NEO_CACHE_DIR",
    ] {
        dirs.extend(env(var).map(|dir| (dir, var.to_string())));
    }
    if let Some(cache) = env("XDG_CACHE_HOME") {
        for name in ["risc0-groth16", "libsycl_cache", "neo_compiler_cache"] {
            dirs.push((cache.join(name), format!("XDG_CACHE_HOME (for {name})")));
        }
    }
    dirs
}

/// Those of [`named_writable_dirs`] that no worker may be given to write in
/// (`reach::writable_dir_refusal`): the places every worker protects for itself
/// (`confine::protected_places`), and what only the miner knows: the directory of every worker it
/// may start, the config's and the key file's directory, and the retention store.
pub(crate) fn unsafe_writable_dirs(config: &ZkMinerConfig) -> Vec<UnsafeWritableDir> {
    let (state, mut places) = confine::protected_places();
    for binary in worker_binaries(config) {
        let real = std::fs::canonicalize(&binary).ok();
        if let Some(dir) = real.as_deref().and_then(Path::parent) {
            let what = format!("the directory of the worker {}", binary.display());
            places.extend(confine::program_dir_places(dir, &what));
        }
    }
    let mut add = |path: &Path, inside: bool, what: String| {
        places.push(reach::Protected {
            path: reach::resolved(path),
            inside,
            what,
        });
    };
    // The files themselves are what matters there: a directory of its own beside them is fine.
    if let Some(dir) = config.source.as_deref().and_then(Path::parent) {
        add(dir, false, "the directory of the config file".to_string());
    }
    if config.wallet.key_source == "file" {
        let key = config.wallet.key_file_path.as_deref().map(Path::new);
        if let Some(dir) = key.and_then(Path::parent) {
            add(dir, false, "the directory of the key file".to_string());
        }
    }
    if let Some(retention) = &config.retention {
        add(&retention.dir, true, "the retention store".to_string());
    }
    named_writable_dirs(config)
        .into_iter()
        .filter_map(|(dir, named_by)| {
            let why =
                reach::writable_dir_refusal(&reach::resolved(&dir), state.as_deref(), &places)?;
            Some(UnsafeWritableDir { dir, named_by, why })
        })
        .collect()
}

/// The page for a directory no worker may be given to write in.
fn writable_dir_page(found: &UnsafeWritableDir) -> String {
    format!(
        "PAGE: WORKER-WRITABLE-DIR {}: {}. No worker that runs guests is started until then; \
         restart the miner after changing it",
        found.named_by, found.why
    )
}

/// At the miner's start: the pages of [`secrets_in_worker_reach`], with the environment files of
/// the unit this process runs in, and of [`unsafe_writable_dirs`]. With any, this process starts no
/// worker that runs guests from here on (`confine::refuse_guest_workers`, which the worker spawn
/// asks), as a Windows miner starts no Low worker beside a secret it could not label: the miner
/// itself runs on, to drive (and release) what it holds.
pub(crate) fn worker_reach_pages(config: &ZkMinerConfig) -> Vec<String> {
    let found = secrets_in_worker_reach(config, &own_unit_env_files(&config.wallet).0);
    let writable = unsafe_writable_dirs(config);
    let secret = found.first().map(|f| {
        format!(
            "{} (PAGE: SECRETS-IN-WORKER-REACH): a worker that ran a guest could read it, so \
             none is started until it is moved and the miner restarted",
            f.place()
        )
    });
    let directory = writable.first().map(|w| {
        format!(
            "{}: {} (PAGE: WORKER-WRITABLE-DIR); no worker is started until then, and the miner \
             restarted",
            w.named_by, w.why
        )
    });
    confine::refuse_guest_workers(secret.or(directory));
    found
        .iter()
        .map(worker_reach_page)
        .chain(writable.iter().map(writable_dir_page))
        .collect()
}

/// `zkminer doctor`: [`secrets_in_worker_reach`] with the installed [`SERVICE`]'s environment
/// files (`service`: [`installed_service`]'s output) and [`unsafe_writable_dirs`], each as a
/// failure's text. Nothing is refused here.
pub(crate) fn worker_reach_findings(config: &ZkMinerConfig, service: Option<&str>) -> Vec<String> {
    let env_files = service.map(environment_files).unwrap_or_default();
    let secrets = secrets_in_worker_reach(config, &env_files);
    let secrets = secrets.iter().map(|f| {
        format!(
            "{}: a guest that escaped its executor in a worker could read it there, so \
             `zkminer run` starts no worker that runs guests (PAGE: \
             SECRETS-IN-WORKER-REACH). {}",
            f.place(),
            f.grant.fix
        )
    });
    let writable = unsafe_writable_dirs(config);
    let writable = writable.iter().map(|w| {
        format!(
            "{}: {}. `zkminer run` starts no worker that runs guests until then (PAGE: \
             WORKER-WRITABLE-DIR)",
            w.named_by, w.why
        )
    });
    secrets.chain(writable).collect()
}

/// Why another user could replace the file or directory of mode `mode` owned by `uid`, if one
/// could: it belongs to someone other than root and `own`, or its group or others may write it. A
/// symbolic link's own mode means nothing. A sticky directory (`/tmp`) lets no one replace what is
/// not theirs in it, so it is fine above what is checked, but not as a directory searched for
/// workers (`searched`), where anyone could add one.
pub(crate) fn replace_risk(
    mode: u32,
    uid: u32,
    own: u32,
    dir: bool,
    symlink: bool,
    searched: bool,
) -> Option<String> {
    if uid != 0 && uid != own {
        return Some(format!("is owned by uid {uid}"));
    }
    if symlink || mode & 0o022 == 0 {
        return None;
    }
    if dir && mode & 0o1000 != 0 && !searched {
        return None;
    }
    Some(format!(
        "is writable by {} (mode {:04o})",
        if mode & 0o002 != 0 {
            "every user"
        } else {
            "its group"
        },
        mode & 0o7777
    ))
}

/// What [`replace_problems`] checks: this program, the configuration file `config_file`, the
/// worker binaries configured and those in the directories searched for them, `~/.sp1/bin` and
/// what is in it, and the installed unit's program and environment files (`service`:
/// [`installed_service`]'s output). Each is given with whether workers are searched for in it.
pub(crate) fn replace_targets(
    config: &ZkMinerConfig,
    config_file: &Path,
    service: Option<&str>,
) -> Vec<(PathBuf, bool)> {
    let mut targets: Vec<(PathBuf, bool)> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        targets.push((exe, false));
    }
    targets.push((config_file.to_path_buf(), false));
    targets.extend(
        config
            .prover
            .worker_binaries
            .values()
            .map(|p| (PathBuf::from(p), false)),
    );
    let searched = zkminer_prover::discovery::worker_search_dirs(
        &config
            .prover
            .worker_search_paths
            .iter()
            .map(PathBuf::from)
            .collect::<Vec<_>>(),
    );
    for dir in &searched {
        if let Ok(entries) = std::fs::read_dir(dir) {
            targets.extend(
                entries
                    .flatten()
                    .filter(|e| {
                        e.file_name()
                            .to_str()
                            .is_some_and(|n| n.starts_with("zkminer-prove"))
                    })
                    .map(|e| (e.path(), false)),
            );
        }
        targets.push((dir.clone(), true));
    }
    targets.extend(
        crate::commands::doctor::witness_binaries(config)
            .into_iter()
            .map(|p| (p, false)),
    );
    if let Some(home) = dirs::home_dir() {
        let sp1_bin = home.join(".sp1").join("bin");
        if let Ok(entries) = std::fs::read_dir(&sp1_bin) {
            targets.extend(entries.flatten().map(|e| (e.path(), false)));
        }
        targets.push((sp1_bin, true));
    }
    if let Some(service) = service {
        targets.extend(exec_start_program(service).map(|p| (p, false)));
        targets.extend(environment_files(service).into_iter().map(|p| (p, false)));
    }
    targets
}

/// For each of `targets` (path, searched for workers) and every directory above it, both as named
/// and with links resolved, that another user could replace ([`replace_risk`]): the path and why.
/// What is missing is skipped (said elsewhere).
pub(crate) fn replace_problems(targets: &[(PathBuf, bool)]) -> Vec<(PathBuf, String)> {
    let own = euid();
    // Each path once, searched if it is searched for any target.
    let mut paths: BTreeMap<PathBuf, bool> = BTreeMap::new();
    for (target, searched) in targets {
        let resolved = std::fs::canonicalize(target).ok();
        for start in std::iter::once(target).chain(resolved.as_ref()) {
            if !start.is_absolute() {
                continue;
            }
            for (depth, p) in start.ancestors().enumerate() {
                let entry = paths.entry(p.to_path_buf()).or_insert(false);
                // The target itself (and what it resolves to), not the directories above it.
                *entry |= depth == 0 && *searched;
            }
        }
    }
    paths
        .into_iter()
        .filter_map(|(path, searched)| {
            let meta = std::fs::symlink_metadata(&path).ok()?;
            let why = replace_risk(
                meta.mode(),
                meta.uid(),
                own,
                meta.is_dir(),
                meta.file_type().is_symlink(),
                searched,
            )?;
            Some((path, why))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Review r6 LS1: 0600 and 0400 are private; any group or other bit, or a foreign owner, is
    /// not.
    #[test]
    fn a_secret_file_is_private_to_its_owner_only() {
        for mode in [0o100600, 0o100400, 0o600, 0o400, 0o700] {
            assert_eq!(secret_exposure(mode, 0, &[0]), None, "{mode:o}");
        }
        let world = secret_exposure(0o100644, 0, &[0]).unwrap();
        assert!(
            world.contains("0644") && world.contains("readable by"),
            "{world}"
        );
        let group = secret_exposure(0o640, 0, &[0]).unwrap();
        assert!(group.contains("readable by"), "{group}");
        let writable = secret_exposure(0o620, 0, &[0]).unwrap();
        assert!(writable.contains("writable by"), "{writable}");
        assert!(secret_exposure(0o601, 0, &[0]).is_some());
        // The miner's own user, for a key file; another user, never.
        assert_eq!(secret_exposure(0o600, 1000, &[1000, 0]), None);
        let foreign = secret_exposure(0o600, 1001, &[1000, 0]).unwrap();
        assert!(foreign.contains("uid 1001"), "{foreign}");
        // An environment file of the system unit is root's.
        assert!(secret_exposure(0o600, 1000, &[0]).is_some());
    }

    /// The shipped unit's environment file is the one checked, and the unit says how to create it
    /// private (review r6 LS1).
    #[test]
    fn the_shipped_unit_creates_its_environment_file_private() {
        let unit = include_str!("../../../../../contrib/zkminer.service");
        assert!(unit
            .lines()
            .any(|l| l.trim() == format!("EnvironmentFile=-{UNIT_ENV_FILE}")));
        assert!(
            unit.contains(&format!(
                "sudo install -m 600 -o root -g root /dev/null {UNIT_ENV_FILE}"
            )),
            "the unit's create command"
        );
        assert!(unit.contains(&format!("/run/credentials/{SERVICE}/")));
    }

    #[test]
    fn the_units_environment_files_and_program_are_read_from_systemctl() {
        let props = "LoadState=loaded\n\
                     EnvironmentFiles=/etc/zkminer/env (ignore_errors=yes)\n\
                     EnvironmentFiles=/etc/default/zk miner (ignore_errors=no)\n\
                     ExecStart={ path=/usr/local/bin/zkminer ; argv[]=/usr/local/bin/zkminer run \
                     --headless ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; \
                     code=(null) ; status=0/0 }\n";
        assert_eq!(
            environment_files(props),
            [
                PathBuf::from("/etc/zkminer/env"),
                PathBuf::from("/etc/default/zk miner")
            ]
        );
        assert_eq!(
            exec_start_program(props),
            Some(PathBuf::from("/usr/local/bin/zkminer"))
        );
        assert!(environment_files("LoadState=loaded\nEnvironmentFiles=\n").is_empty());
        assert_eq!(exec_start_program("ExecStart=\n"), None);
    }

    /// The key file's mode, read from disk: the warning `load_from_file` gives becomes a page.
    #[test]
    fn a_key_file_others_can_read_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key");
        std::fs::write(&key, b"not a key").unwrap();
        let wallet = WalletConfig {
            key_source: "file".into(),
            key_file_path: Some(key.to_string_lossy().into_owned()),
            ..WalletConfig::default()
        };
        for (mode, exposed) in [(0o600, false), (0o400, false), (0o644, true), (0o660, true)] {
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(mode)).unwrap();
            let found = exposed_key_files(&wallet, &[], false);
            assert_eq!(found.len(), usize::from(exposed), "{mode:o}: {found:?}");
            if exposed {
                assert!(found[0].fix.contains("chmod 600"), "{:?}", found[0]);
            }
        }
        // An `env` key ignores the key file but checks the unit's environment files, as root's.
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        let env = WalletConfig {
            key_source: "env".into(),
            ..wallet.clone()
        };
        let found = exposed_key_files(&env, std::slice::from_ref(&key), false);
        assert!(found.iter().any(|e| e.path == key), "{found:?}");
        assert!(found
            .iter()
            .filter(|e| e.path == key)
            .all(|e| e.fix.starts_with("sudo chown root:root")));
        let pages = key_file_pages(&wallet);
        assert!(pages
            .iter()
            .all(|p| p.starts_with("PAGE: KEY-FILE-READABLE ") && !p.contains("  ")));
    }

    fn grant(path: &Path, what: &str, fix: &str) -> WorkerGrant {
        WorkerGrant {
            path: path.to_path_buf(),
            what: what.to_string(),
            fix: fix.to_string(),
        }
    }

    /// A key beside a worker, or below a system path, is found with the path that reaches it and
    /// what to do; one in a directory no worker reads is not.
    #[test]
    fn a_secret_beside_a_worker_is_found_and_paged() {
        let home = tempfile::tempdir().unwrap();
        let state = home.path().join(".zkminer");
        let secrets = [
            (state.join("key"), "the key file"),
            (PathBuf::from("/etc/zkminer/env"), "an environment file"),
            (
                PathBuf::from("/opt/zkminer/broker.key"),
                "a key file of the witness broker",
            ),
        ];
        // The documented layout: the workers in provers/, the miner in bin/.
        let apart = [
            grant(Path::new("/usr"), "which every worker may read", SYSTEM_FIX),
            grant(
                &state.join("provers"),
                "the directory of a worker",
                WORKER_DIR_FIX,
            ),
            grant(
                &state.join("bin"),
                "the directory of a worker",
                WORKER_DIR_FIX,
            ),
        ];
        assert_eq!(found_in_reach(&secrets[..2], &apart), []);
        // A worker beside the miner in ~/.zkminer, and a broker key below /opt.
        let beside = [
            grant(Path::new("/opt"), "which every worker may read", SYSTEM_FIX),
            grant(
                &state,
                "the directory of the worker zkminer-prove-sp1",
                WORKER_DIR_FIX,
            ),
        ];
        let found = found_in_reach(&secrets, &beside);
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].secret, state.join("key"));
        assert_eq!(found[0].grant.path, state);
        assert_eq!(found[1].grant.path, Path::new("/opt"));
        let page = worker_reach_page(&found[0]);
        assert!(page.starts_with("PAGE: SECRETS-IN-WORKER-REACH "), "{page}");
        for part in [
            state.join("key").display().to_string().as_str(),
            "(the key file)",
            "zkminer-prove-sp1",
            "No worker that runs guests is started",
            "~/.zkminer/provers",
            "~/.zkminer/bin",
            "restart the miner",
        ] {
            assert!(page.contains(part), "{part}: {page}");
        }
        assert!(!page.contains("  "), "{page}");
        let page = worker_reach_page(&found[1]);
        assert!(page.contains("/opt/zkminer/broker.key") && page.contains("/etc/zkminer"));
    }

    /// A directory named for workers to write in that is the miner's own is paged with the
    /// setting that names it, the reason and what to do.
    #[test]
    fn a_writable_directory_the_miner_reads_from_is_paged() {
        let state = Path::new("/home/m/.zkminer");
        let why = reach::writable_dir_refusal(state, Some(state), &[]).unwrap();
        let page = writable_dir_page(&UnsafeWritableDir {
            dir: state.to_path_buf(),
            named_by: "[retention] segment_dir".into(),
            why,
        });
        assert!(
            page.starts_with(
                "PAGE: WORKER-WRITABLE-DIR [retention] segment_dir: /home/m/.zkminer is the \
                 miner's own directory, "
            ),
            "{page}"
        );
        for part in [
            "point it at a directory of its own",
            "No worker that runs guests is started",
            "restart the miner",
        ] {
            assert!(page.contains(part), "{part}: {page}");
        }
        assert!(!page.contains("  "), "{page}");
        // The default config names no directory of its own: nothing to refuse.
        let named = named_writable_dirs(&ZkMinerConfig::default());
        assert!(
            named.iter().all(|(_, by)| by != "[retention] segment_dir"),
            "{named:?}"
        );
    }

    /// The secrets are found where the config puts them: the key file, the config itself only
    /// when a URL in it carries a key, and the broker's key files, a relative one from its
    /// config's directory.
    #[test]
    fn the_miners_secrets_are_the_key_the_keyed_config_and_the_brokers_keys() {
        let dir = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(dir.path()).unwrap();
        let (key, file, broker) = (
            dir.join("key"),
            dir.join("config.toml"),
            dir.join("broker.toml"),
        );
        for f in [&key, &file, &dir.join("base.key"), &dir.join("abs.key")] {
            std::fs::write(f, b"x").unwrap();
        }
        std::fs::write(
            &broker,
            format!(
                "[[evm_rpc]]\nchain_id = 1\nurl = \"https://rpc.example.org/rpc\"\nkey_file = \
                 \"base.key\"\n[artifacts]\nrpc_url = \"https://rpc.example.org\"\nkey_file = \
                 \"{}\"\n",
                dir.join("abs.key").display()
            ),
        )
        .unwrap();
        let mut config = ZkMinerConfig::default();
        config.wallet.key_source = "file".into();
        config.wallet.key_file_path = Some(key.to_string_lossy().into_owned());
        config.source = Some(file.clone());
        config.chain.rpc_url = "https://rpc.example.org/rpc".into();
        config.broker = Some(zkminer_config::witness::BrokerSection {
            config: broker.clone(),
            binary: None,
            memory_bytes: 1 << 30,
        });
        // Those in the test's directory, sorted by name.
        let names = |c: &ZkMinerConfig| -> Vec<PathBuf> {
            let mut found: Vec<PathBuf> = miner_secrets(c, &[])
                .into_iter()
                .map(|(p, _)| p)
                .filter(|p| p.starts_with(&dir))
                .collect();
            found.sort();
            found
        };
        assert_eq!(
            names(&config),
            [dir.join("abs.key"), dir.join("base.key"), key.clone()]
        );
        // A provider's key in a URL makes the config a secret, and the broker's config likewise.
        config.chain.ws_url = Some("wss://rpc.example.org/v2/0123456789abcdef0123456789".into());
        assert!(names(&config).contains(&file));
        std::fs::write(
            &broker,
            "[[evm_rpc]]\nurl = \"https://user:pw@rpc.example.org\"\n",
        )
        .unwrap();
        assert_eq!(names(&config), [broker.clone(), file.clone(), key.clone()]);
        // An `env` key: the unit's environment files instead of the key file.
        config.wallet.key_source = "env".into();
        let found = miner_secrets(&config, std::slice::from_ref(&key));
        assert!(found
            .iter()
            .any(|(p, what)| p == &key && what.contains("environment file")));
        // A key file that is not there holds nothing.
        config.wallet.key_source = "file".into();
        config.wallet.key_file_path = Some(dir.join("absent").to_string_lossy().into_owned());
        assert!(!names(&config).iter().any(|p| p.ends_with("absent")));
    }

    /// What the workers read, as the miner knows it: the system's paths, the library path, and
    /// every worker's own directory, whole.
    #[test]
    fn the_workers_read_grants_include_each_workers_directory() {
        let dir = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(dir.path()).unwrap();
        let worker = dir.join("provers").join("zkminer-prove-sp1");
        std::fs::create_dir_all(worker.parent().unwrap()).unwrap();
        std::fs::write(&worker, b"").unwrap();
        // A configured worker that is a link: its directory is where the link leads.
        let link = dir.join("zkminer-prove-risc0-cuda");
        std::os::unix::fs::symlink(&worker, &link).unwrap();
        let mut config = ZkMinerConfig::default();
        config
            .prover
            .worker_binaries
            .insert("risc0".into(), link.to_string_lossy().into_owned());
        let grants = worker_read_grants(&config);
        let has = |p: &Path| grants.iter().any(|g| g.path == p);
        assert!(has(Path::new("/usr")), "{grants:?}");
        assert!(has(&dir.join("provers")), "{grants:?}");
        assert!(!has(&dir), "{grants:?}");
        assert!(!has(Path::new("/etc")) && !has(Path::new("/etc/zkminer")));
        // A key beside that worker is within reach; beside the link it is not.
        let secrets = [
            (dir.join("provers").join("key"), "the key file"),
            (dir.join("key"), "the key file"),
        ];
        let found = found_in_reach(&secrets, &grants);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].secret, dir.join("provers").join("key"));
        assert!(found[0].grant.fix.contains("~/.zkminer/bin"));
    }

    /// Review r6 LS3: only root or this user may own what the miner runs, and no one else may write
    /// it; a sticky directory is fine above it, not as a searched directory.
    #[test]
    fn who_can_replace_the_miner() {
        let own = 1000;
        assert_eq!(replace_risk(0o100755, 0, own, false, false, false), None);
        assert_eq!(replace_risk(0o40755, own, own, true, false, true), None);
        assert!(replace_risk(0o100755, 1001, own, false, false, false)
            .unwrap()
            .contains("uid 1001"));
        assert!(replace_risk(0o100775, own, own, false, false, false)
            .unwrap()
            .contains("its group"));
        assert!(replace_risk(0o40777, 0, own, true, false, false)
            .unwrap()
            .contains("every user"));
        // /tmp: fine above, not as a directory searched for workers.
        assert_eq!(replace_risk(0o41777, 0, own, true, false, false), None);
        assert!(replace_risk(0o41777, 0, own, true, false, true).is_some());
        // A link's own mode means nothing; its owner does.
        assert_eq!(replace_risk(0o120777, 0, own, false, true, false), None);
        assert!(replace_risk(0o120777, 1001, own, false, true, false).is_some());
    }

    #[test]
    fn a_group_writable_workers_directory_is_found() {
        let dir = tempfile::tempdir().unwrap();
        let provers = dir.path().join("provers");
        std::fs::create_dir(&provers).unwrap();
        let worker = provers.join("zkminer-prove-risc0-cuda");
        std::fs::write(&worker, b"").unwrap();
        std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&provers, std::fs::Permissions::from_mode(0o755)).unwrap();
        let targets = [(worker.clone(), false), (provers.clone(), true)];
        let flagged = |found: &[(PathBuf, String)], p: &Path| found.iter().any(|(q, _)| q == p);
        let found = replace_problems(&targets);
        assert!(
            !flagged(&found, &provers) && !flagged(&found, &worker),
            "{found:?}"
        );
        std::fs::set_permissions(&provers, std::fs::Permissions::from_mode(0o775)).unwrap();
        let found = replace_problems(&targets);
        assert!(flagged(&found, &provers), "{found:?}");
        std::fs::set_permissions(&provers, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}
