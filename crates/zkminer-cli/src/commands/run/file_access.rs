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
//!   write one can run code as the miner's account, key included. The rule is
//!   `zkminer_prover_protocol::trust`'s, which a worker found on `PATH` is held to before it is
//!   run.
//! - **Secrets within a worker's reach.** A worker that runs guests confines itself
//!   (`zkminer_witness_sandbox::confine`) and may then read the system's paths (`/usr`, `/opt`,
//!   `/etc` but for the miner's own files there), the directories of `LD_LIBRARY_PATH`, the SDKs'
//!   own directories and, of the directory its executable is in, what a release ships beside a
//!   worker. The key file, a unit's environment file, `~/.zkminer/.env`, the config when its URLs
//!   carry a provider's key, and the witness broker's key files must lie outside all of it
//!   ([`secrets_in_worker_reach`]). Of a worker's own directory that is the entries its rules
//!   name, not the directory: a key file beside a worker is out of its reach, and every worker
//!   this miner starts follows those rules (the handshake refuses one of another protocol
//!   version, which moved with them). One that does not is a `PAGE: SECRETS-IN-WORKER-REACH` at
//!   start-up and a doctor failure, and the miner then starts no worker that runs guests: a
//!   guest that escaped its executor would otherwise read the key.
//! - **Directories a worker writes.** A directory the operator names for workers to write in
//!   (`[retention] segment_dir`, the SP1 servers' queue, the cache directories) must not be, hold
//!   or lie in what the miner runs or reads ([`unsafe_writable_dirs`]): a write rule is for
//!   everything below its path. One that does is a `PAGE: WORKER-WRITABLE-DIR`, a doctor failure,
//!   and likewise no worker that runs guests; the workers refuse such a directory themselves too.
//!   A cache directory nobody named, which a GPU worker then keeps below `~/.cache`, is looked
//!   at too ([`refused_default_caches`]): where the home directory is below `/usr`, or on
//!   `LD_LIBRARY_PATH`, that worker refuses it and runs no guest, which is paged under the same
//!   name with the variable to set. The other workers are started.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use zkminer_config::config::WalletConfig;
use zkminer_config::ZkMinerConfig;
pub(crate) use zkminer_prover_protocol::trust::replace_problems;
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

/// A path a worker's confinement lets it read, as the miner knows the workers' rules
/// (`reach::worker_read_grants`), with what it is to a worker and what to do about a secret
/// there.
pub(crate) use zkminer_witness_sandbox::reach::ReadGrant as WorkerGrant;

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

/// What a worker that runs guests may read once it has confined itself, as the workers' own
/// rules grant it (`reach::worker_read_grants`, from what this host has): the system's paths;
/// the directories of `LD_LIBRARY_PATH` and of a CUDA runtime named for SP1, each whole or
/// entry by entry as the workers are granted it; of the directory of every worker binary this
/// miner may start, the entries a release ships beside a worker (not the directory: no worker
/// this miner starts reads it); and the SDKs' directories. Each with its links resolved; one
/// that does not exist grants nothing.
pub(crate) fn worker_read_grants(config: &ZkMinerConfig) -> Vec<WorkerGrant> {
    let real = |path: PathBuf| std::fs::canonicalize(path).ok();
    let env_path = |var: &str| {
        std::env::var_os(var)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let home = dirs::home_dir();
    let in_home = |name: &str| home.as_ref().map(|h| h.join(name));
    let data = [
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
    ];
    reach::worker_read_grants(&reach::WorkerHost {
        system: confine::system_read_paths()
            .into_iter()
            .filter_map(real)
            .collect(),
        library_dirs: confine::library_path_dirs()
            .into_iter()
            .chain(env_path("ZKMINER_SP1_CUDA_RUNTIME_DIR"))
            .filter_map(real)
            .collect(),
        // Where the worker itself finds its executable: through every link.
        workers: worker_binaries(config)
            .into_iter()
            .filter_map(|named| real(named.clone()).map(|at| (named, at)))
            .collect(),
        state_dirs: home.as_deref().map(reach::state_dirs).unwrap_or_default(),
        data: data
            .into_iter()
            .filter_map(|(dir, what)| Some((real(dir?)?, what.to_string())))
            .collect(),
    })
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
            out.push((
                base.join(text),
                "a key file of the witness broker, key_file in its config",
            ));
        } else if key.ends_with("url") && reach::url_carries_key(text) {
            keyed_url = true;
        }
    });
    if keyed_url {
        out.push((
            config.to_path_buf(),
            "the witness broker's config, [broker] config, whose URLs carry a key",
        ));
    }
    out
}

/// The files that hold a secret of the miner's, each with what it is (and the setting that names
/// it, which a page then tells the operator to change) and with its links resolved (one that
/// does not exist holds nothing): the key file, or with an `env` key [`UNIT_ENV_FILE`]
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
                named.push((PathBuf::from(p), "the key file, [wallet] key_file_path"));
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
    if urls.into_iter().flatten().any(reach::url_carries_key) {
        if let Some(file) = &config.source {
            named.push((
                file.clone(),
                "the config, whose URLs carry a provider's key",
            ));
        }
        // Its copy as the last config that started (`start_config`), in `~/.zkminer`.
        named.push((
            super::start_config::last_good_path(),
            "the last config that started (a copy of the config), whose URLs carry a provider's key",
        ));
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
    /// "`<file>` (the key file) is in `<path>`, which ...", or for a rule that names the file
    /// itself, "`<file>` (the key file) is ...".
    fn place(&self) -> String {
        self.grant.place(&self.secret, self.what)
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

/// A cache directory a GPU worker keeps where no variable names another, and which that worker
/// refuses to write in: it then runs no guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RefusedDefaultCache {
    /// The worker binary's name: "zkminer-prove-risc0-cuda".
    pub worker: String,
    /// The variable that would name another directory.
    pub var: &'static str,
    /// `reach::writable_dir_refusal`'s reason, which names the directory.
    pub why: String,
}

/// The default cache directories of the GPU workers found here (`reach::default_cache_dirs`,
/// below `~/.cache`) that such a worker refuses for itself (the rule of
/// `confine::writable_dir_refusal`, with the worker's own directory): with a home directory
/// below `/usr`, or one on `LD_LIBRARY_PATH`, the risc0 CUDA and Intel workers answer every
/// guest with that refusal. Only where neither the directory's own variable nor
/// `XDG_CACHE_HOME` names another: those are among [`named_writable_dirs`].
pub(crate) fn refused_default_caches(config: &ZkMinerConfig) -> Vec<RefusedDefaultCache> {
    let set = |var: &str| std::env::var_os(var).is_some_and(|v| !v.is_empty());
    let Some(cache) = dirs::home_dir().map(|home| home.join(".cache")) else {
        return Vec::new();
    };
    if set("XDG_CACHE_HOME") {
        return Vec::new();
    }
    let (state, places) = confine::protected_places();
    let mut found: Vec<RefusedDefaultCache> = Vec::new();
    for binary in worker_binaries(config) {
        let Some(name) = binary.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let caches = reach::default_cache_dirs(name);
        if caches.is_empty() {
            continue;
        }
        // As that worker judges it: the directory it is in is one of its places too.
        let mut places = places.clone();
        let real = std::fs::canonicalize(&binary).ok();
        if let Some(dir) = real.as_deref().and_then(Path::parent) {
            places.extend(confine::program_dir_places(
                dir,
                "the directory this worker is in",
            ));
        }
        for (var, dir) in caches {
            if set(var) || found.iter().any(|f| f.var == *var) {
                continue;
            }
            let dir = reach::resolved(&cache.join(dir));
            if let Some(why) = reach::writable_dir_refusal(&dir, state.as_deref(), &places) {
                found.push(RefusedDefaultCache {
                    worker: name.to_string(),
                    var,
                    why,
                });
            }
        }
    }
    found
}

/// What is wrong with a default cache directory and what to do, for the page and for `doctor`.
fn default_cache_problem(found: &RefusedDefaultCache) -> String {
    format!(
        "the default cache directory of {} ({} names no other): {}. That worker runs no guest \
         until then: set {} in the miner's environment to a directory of the worker's own that \
         this user can write (below /var/cache or /var/lib, say) and restart the miner",
        found.worker, found.var, found.why, found.var
    )
}

/// At the miner's start: the pages of [`secrets_in_worker_reach`], with the environment files of
/// the unit this process runs in, and of [`unsafe_writable_dirs`]. With any, this process starts no
/// worker that runs guests from here on (`confine::refuse_guest_workers`, which the worker spawn
/// asks), as a Windows miner starts no Low worker beside a secret it could not label: the miner
/// itself runs on, to drive (and release) what it holds. And the pages of
/// [`refused_default_caches`], which refuse nothing here: the one worker that would write there
/// refuses its guests itself, and the others prove on.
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
    let caches = refused_default_caches(config);
    found
        .iter()
        .map(worker_reach_page)
        .chain(writable.iter().map(writable_dir_page))
        .chain(
            caches
                .iter()
                .map(|c| format!("PAGE: WORKER-WRITABLE-DIR {}", default_cache_problem(c))),
        )
        .collect()
}

/// `zkminer doctor`: [`secrets_in_worker_reach`] with the installed [`SERVICE`]'s environment
/// files (`service`: [`installed_service`]'s output), [`unsafe_writable_dirs`] and
/// [`refused_default_caches`], each as a failure's text. Nothing is refused here.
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
    let caches = refused_default_caches(config);
    let caches = caches
        .iter()
        .map(|c| format!("{} (PAGE: WORKER-WRITABLE-DIR)", default_cache_problem(c)));
    secrets.chain(writable).chain(caches).collect()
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

    /// A key below a system path, or inside a runtime directory beside a worker, is found with
    /// the path that reaches it and what to do; one beside a worker, or in a directory no worker
    /// reads, is not.
    #[test]
    fn a_secret_within_a_workers_reach_is_found_and_paged() {
        let home = tempfile::tempdir().unwrap();
        let state = home.path().join(".zkminer");
        let runtime = state.join("provers").join("zkminer-rocm");
        let secrets = [
            (state.join("key"), "the key file"),
            (PathBuf::from("/etc/zkminer/env"), "an environment file"),
            (
                PathBuf::from("/opt/zkminer/broker.key"),
                "a key file of the witness broker",
            ),
            (runtime.join("key"), "the key file"),
        ];
        // What a worker beside the miner in ~/.zkminer reads there: itself, never the directory.
        let beside = [
            grant(Path::new("/usr"), "which every worker may read", "Move it"),
            grant(
                &state.join("zkminer-prove-sp1"),
                "read by its name in the directory of the worker zkminer-prove-sp1",
                "Give the file another name",
            ),
        ];
        assert!(found_in_reach(&secrets[..2], &beside).is_empty());
        // A broker key below /opt, and a key inside a runtime directory beside a worker.
        let reached = [
            grant(
                Path::new("/opt"),
                "which every worker may read as one of the system's paths",
                "Move it to ~/.zkminer",
            ),
            grant(
                &runtime,
                "a runtime directory in the directory of the worker zkminer-prove-risc0-rocm, \
                 which a worker reads with everything in it",
                "Move the file out of that directory",
            ),
        ];
        let found = found_in_reach(&secrets, &reached);
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].grant.path, Path::new("/opt"));
        assert_eq!(found[1].secret, runtime.join("key"));
        assert_eq!(found[1].grant.path, runtime);
        let page = worker_reach_page(&found[1]);
        assert!(page.starts_with("PAGE: SECRETS-IN-WORKER-REACH "), "{page}");
        for part in [
            runtime.join("key").display().to_string().as_str(),
            "(the key file) is in ",
            "zkminer-prove-risc0-rocm",
            "No worker that runs guests is started",
            "Move the file out of that directory",
            "restart the miner",
        ] {
            assert!(page.contains(part), "{part}: {page}");
        }
        assert!(!page.contains("  "), "{page}");
        let page = worker_reach_page(&found[0]);
        assert!(page.contains("/opt/zkminer/broker.key") && page.contains("Move it to ~/.zkminer"));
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

    /// A default cache directory its worker refuses (a home directory below `/usr`) is told with
    /// the worker, the directory, the reason and the variable that names another.
    #[test]
    fn a_default_cache_directory_its_worker_refuses_is_told_with_the_variable() {
        let dir = Path::new("/usr/local/zkminer/.cache/risc0-groth16");
        let places = [reach::Protected {
            path: PathBuf::from("/usr"),
            inside: true,
            what: "a system directory".into(),
        }];
        let state = Path::new("/usr/local/zkminer/.zkminer");
        let (var, _) = reach::default_cache_dirs("zkminer-prove-risc0-cuda")[0];
        let told = default_cache_problem(&RefusedDefaultCache {
            worker: "zkminer-prove-risc0-cuda".into(),
            var,
            why: reach::writable_dir_refusal(dir, Some(state), &places).unwrap(),
        });
        for part in [
            "the default cache directory of zkminer-prove-risc0-cuda (RISC0_G16_CACHE_DIR names \
             no other): /usr/local/zkminer/.cache/risc0-groth16 is inside /usr (a system \
             directory)",
            "That worker runs no guest until then",
            "set RISC0_G16_CACHE_DIR in the miner's environment",
            "restart the miner",
        ] {
            assert!(told.contains(part), "{part}: {told}");
        }
        assert!(!told.contains("  "), "{told}");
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

    /// What the workers read, as the miner knows it: the system's paths, and of every worker's
    /// own directory what a release ships beside a worker, never the directory. A key beside a
    /// worker is out of its reach; one inside a runtime directory there is not.
    #[test]
    fn the_workers_read_grants_are_entries_of_each_workers_directory() {
        let dir = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(dir.path()).unwrap();
        let provers = dir.join("provers");
        let runtime = provers.join("zkminer-rocm");
        let worker = provers.join("zkminer-prove-sp1");
        std::fs::create_dir_all(&runtime).unwrap();
        for f in [
            &worker,
            &provers.join("key"),
            &runtime.join("key"),
            &dir.join("key"),
        ] {
            std::fs::write(f, b"").unwrap();
        }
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
        assert!(has(&worker) && has(&runtime), "{grants:?}");
        assert!(!has(&provers) && !has(&dir), "{grants:?}");
        assert!(!has(Path::new("/etc")) && !has(Path::new("/etc/zkminer")));
        let secrets = [
            (provers.join("key"), "the key file"),
            (dir.join("key"), "the key file"),
            (runtime.join("key"), "the key file"),
        ];
        let found = found_in_reach(&secrets, &grants);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].secret, runtime.join("key"));
        assert!(found[0]
            .grant
            .fix
            .contains("Move the file out of that directory"));
    }

    /// Review r6 LS3: a directory searched for workers that its group may write is found (the
    /// rule itself is tested in `zkminer_prover_protocol::trust`).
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
