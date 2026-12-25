//! Old copies of the key in Volume Shadow Copies (restore points), where a Low-integrity worker can
//! read them (review 7 KE-1).
//!
//! The label that keeps Low processes from reading a file ([`crate::windows_sandbox`]) lives in the
//! file's SACL, and a snapshot keeps the SACL a file had when the snapshot was taken. So a copy
//! snapshotted before the miner labelled the file (the key file between `zkminer init` and the
//! first run, an old `.env`, a PowerShell history from before the miner labelled histories) or
//! before the key was removed from it (`NTUSER.DAT` with a `setx` copy of the key's variable) has
//! no label, and its DACL grants this user, whose SID a Low worker's token also holds. Nor does a
//! copy labelled by a build before this release keep it out: those labelled no-read-up without
//! no-execute-up, and a Low process reads such a file through an execute-only mapping. A Low
//! process reads either through `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy<N>\<path>`.
//!
//! [`inspect`] lists the snapshot devices in the object manager's `\Device` directory (any user may)
//! and looks at each copy of the key file (and of `~/.zkminer/key`, whatever the config says: a key
//! moved from there left its old copies), `~/.zkminer/.env`, PowerShell's command histories, the
//! user's registry hive, the miner's config (and `~/.zkminer/config.toml`) and the witness broker's
//! config and key files in the snapshots of the volume that holds them:
//!
//! - a copy of the key file this account can read, with no label that keeps Low processes from
//!   reading it (no-read-up and no-execute-up: `windows_sandbox::label_keeps_low_from_reading`),
//!   is an exposure;
//! - such a `.env` or history copy is read here (the miner, at Medium, is trusted with the key) and
//!   searched for the key variable's *name* only; a hit is an exposure. The value is never looked
//!   at or logged, and the buffers are zeroed;
//! - the hive and its transaction logs (`.LOG1`, `.LOG2`) are read in place, a chunk at a time
//!   through buffers zeroed afterwards, for a registry value record named as the variable
//!   ([`value_record_named`]), in use or freed: a value deleted since leaves its record, and its
//!   data, in the file until the cell is reused, and a Low process that reads the copy finds them
//!   as well as this does. No hive is loaded: `RegLoadAppKeyW`, which loaded a copy before, fails
//!   on a hive whose keys carry more than one security descriptor, as a real profile's do
//!   (error 1009 on the default profile's), so a `setx` copy was only ever "unchecked".
//!
//! - a copy of the config a Low process can read is read here and searched for a URL with more
//!   than a scheme and a host (where RPC providers put API keys), and a copy of a broker file whose
//!   label and DACL let a Low worker of this user in (one from before the miner gave it its DACL) is
//!   open as it is. Either holds a provider's key at most, never the signing key: said
//!   (`PROVIDER-KEYS-IN-SNAPSHOT`, a warning: replace the key at the provider, or delete the restore
//!   points), and the workers start. Refusing them would stop every proof, held locks' included,
//!   for what one call to the provider fixes.
//!
//! What cannot be checked (access denied, a log of the hive that cannot be read) is "unknown":
//! `zkminer doctor` warns and the miner pages (`SNAPSHOT-UNCHECKED`) but starts its workers. An exposure pages
//! `SECRETS-IN-SNAPSHOT` and keeps Low workers from starting, as `SECRETS-UNLABELLED` does
//! ([`protect`], called from `windows_sandbox::protect_secrets`). The journal is not looked at: it
//! holds no key. Without snapshots this costs one directory listing.
//!
//! The lasting fix is a worker the DACL itself refuses (a restricted token without the user SID,
//! review 7 design 7c), planned, not done here.
//!
//! Manual check, on a test VM only (making snapshots changes the system): as an administrator,
//! `wmic shadowcopy call create Volume=C:\` with an unlabelled test file in place; from a Low
//! process (a copy of `cmd.exe` given `icacls <copy> /setintegritylevel low`), `type
//! \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy<N>\<path minus drive>` prints it. Name that file
//! as the key file in a test config: `zkminer doctor` fails with the snapshot named, and `zkminer
//! run` pages `SECRETS-IN-SNAPSHOT` and starts no worker. Delete the snapshot afterwards
//! (`vssadmin delete shadows /shadow={id}`).

use std::ffi::{c_void, OsStr};
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf, Prefix};

/// The key variable's name when the configuration names none (`key_env_var`'s default), searched
/// for whatever the key source: a key moved to a file may have been in that variable before.
const DEFAULT_KEY_ENV_VAR: &str = zkminer_config::wallet::DEFAULT_KEY_ENV_VAR;

/// The object manager's name of a snapshot device, before its number.
const SHADOW_COPY_DEVICE: &str = "HarddiskVolumeShadowCopy";

/// A history or `.env` copy larger than this is not read ("unknown").
const MAX_TEXT_BYTES: u64 = 64 << 20;

/// How much of a hive is read at a time ([`file_has_value_named`]).
const HIVE_CHUNK: usize = 1 << 20;

/// The bytes of a registry value record (`vk`) before its name: the signature, the name's length
/// (u16), the data's size and offset and the type (u32 each), the flags and a spare (u16 each).
const VALUE_HEADER: usize = 20;

type Handle = *mut c_void;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: Handle,
    object_name: *const UnicodeString,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}

#[link(name = "ntdll")]
extern "system" {
    fn NtOpenDirectoryObject(
        handle: *mut Handle,
        access: u32,
        attributes: *const ObjectAttributes,
    ) -> i32;
    fn NtQueryDirectoryObject(
        handle: Handle,
        buffer: *mut c_void,
        length: u32,
        single_entry: u8,
        restart_scan: u8,
        context: *mut u32,
        returned: *mut u32,
    ) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetVolumePathNameW(path: *const u16, mount: *mut u16, length: u32) -> i32;
    fn GetVolumeInformationW(
        root: *const u16,
        name: *mut u16,
        name_length: u32,
        serial: *mut u32,
        max_component: *mut u32,
        flags: *mut u32,
        fs_name: *mut u16,
        fs_name_length: u32,
    ) -> i32;
    fn LocalFree(mem: *mut c_void) -> *mut c_void;
}

#[link(name = "advapi32")]
extern "system" {
    fn GetSecurityInfo(
        handle: Handle,
        object_type: i32,
        information: u32,
        owner: *mut *mut c_void,
        group: *mut *mut c_void,
        dacl: *mut *mut c_void,
        sacl: *mut *mut c_void,
        descriptor: *mut *mut c_void,
    ) -> u32;
    fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
        descriptor: *mut c_void,
        revision: u32,
        information: u32,
        sddl: *mut *mut u16,
        length: *mut u32,
    ) -> i32;
}

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}

/// What [`inspect`] found.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SnapshotReport {
    /// Copies of the key a Low-integrity worker can read, each named with its snapshot.
    pub exposed: Vec<String>,
    /// What could not be checked, and why.
    pub unknown: Vec<String>,
    /// Copies that may hold a provider's key (the config, a broker file) a Low-integrity worker
    /// can read, each named with its snapshot.
    pub provider: Vec<String>,
}

impl SnapshotReport {
    /// With an exposure: what was found and the remedy (`SECRETS-IN-SNAPSHOT`).
    pub fn refusal(&self) -> Option<String> {
        (!self.exposed.is_empty()).then(|| {
            format!(
                "old copies of the key are kept in Volume Shadow Copies (restore points), where a \
                 Low-integrity worker can read them: {}. A snapshot keeps a file as it was, label \
                 included, so a copy taken before the miner labelled the file (or before the key \
                 was removed from it), or labelled by a build before this release (no-read-up \
                 without no-execute-up, which a Low process reads through an execute mapping), is \
                 open to the workers. No Low worker is started until they are gone: as an administrator, run `vssadmin list shadows` to find the snapshot \
                 whose \"Shadow Copy Volume\" is the device named above and `vssadmin delete \
                 shadows /shadow={{id}}` (or System Protection > Configure > Delete, which deletes \
                 every restore point of that drive; either way those restore points are lost). \
                 Then treat the key as exposed and rotate it: unstake, withdraw, and move the HEMI \
                 to a new key",
                self.exposed.join("; ")
            )
        })
    }

    /// With copies that may hold a provider's key open to Low workers: what, and what to do
    /// (`PROVIDER-KEYS-IN-SNAPSHOT`; no refusal).
    pub fn provider_warning(&self) -> Option<String> {
        (!self.provider.is_empty()).then(|| {
            format!(
                "old copies of files that may hold a provider's API key are kept in Volume Shadow \
                 Copies (restore points), where a Low-integrity worker can read them: {}. They \
                 hold no signing key, so the workers still start. If such a copy held a provider's \
                 key (an RPC URL's, a broker key file's), replace that key at the provider; or, as \
                 an administrator, delete the restore points made before the miner protected the \
                 file (`vssadmin list shadows`, then `vssadmin delete shadows /shadow={{id}}`)",
                self.provider.join("; ")
            )
        })
    }

    /// With something unchecked: what, and what to do (`SNAPSHOT-UNCHECKED`; no refusal).
    pub fn warning(&self) -> Option<String> {
        (!self.unknown.is_empty()).then(|| {
            format!(
                "Volume Shadow Copies (restore points) could not be fully checked for old, \
                 unlabelled copies of the key, which a Low-integrity worker could read: {}. The \
                 workers still start. If the key was ever in a file, in .env, typed at a \
                 PowerShell prompt or set with setx before the miner labelled or removed it, \
                 delete the restore points made before then (as an administrator, `vssadmin list \
                 shadows`, then `vssadmin delete shadows /shadow={{id}}`, or System Protection > \
                 Configure > Delete) and treat the key as exposed",
                self.unknown.join("; ")
            )
        })
    }
}

/// [`inspect`] for the miner's start, with the account's home and roaming application data: pages
/// `SECRETS-IN-SNAPSHOT` (and returns it, so that no Low worker starts) on an exposure, and
/// `SNAPSHOT-UNCHECKED` on what could not be checked.
pub(crate) fn protect(
    key_file: Option<&Path>,
    key_env_vars: &[String],
    config: Option<&Path>,
    broker_files: &[PathBuf],
) -> Result<(), String> {
    let report = inspect(
        key_file,
        key_env_vars,
        dirs::home_dir().as_deref(),
        dirs::config_dir().as_deref(),
        config,
        broker_files,
    );
    if let Some(warning) = report.warning() {
        tracing::warn!("PAGE: SNAPSHOT-UNCHECKED — {warning}");
    }
    if let Some(warning) = report.provider_warning() {
        tracing::warn!("PAGE: PROVIDER-KEYS-IN-SNAPSHOT — {warning}");
    }
    match report.refusal() {
        Some(why) => {
            tracing::error!(
                "PAGE: SECRETS-IN-SNAPSHOT — {why}. {}",
                crate::windows_sandbox::HELD_LOCKS_WAIT
            );
            Err(why)
        }
        None => Ok(()),
    }
}

/// What may hold the key, by how its copies are judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The key file: an unlabelled copy this account can read is an exposure.
    KeyFile,
    /// `.env` or a command history: an unlabelled copy is searched for the variable's name.
    Text,
    /// The user's registry hive (`NTUSER.DAT`): a value named as the variable is looked for.
    Hive,
    /// The miner's config: an unlabelled copy is searched for a URL that may carry a provider's
    /// key ([`has_keyed_url`]).
    Config,
    /// A witness broker file: a copy whose label and DACL let a Low worker in may hold a
    /// provider's key ([`broker_label`]).
    BrokerFile,
}

/// A live path and what it is; a history directory is listed in each snapshot instead, so that
/// histories deleted since are seen too.
enum Target {
    File(PathBuf, Kind),
    HistoryDir(PathBuf),
}

/// The copies of the key file and `<home>/.zkminer/key`, `<home>/.zkminer/.env`, the command
/// histories below `appdata` (PSReadLine's, as `windows_sandbox::command_histories` names them),
/// `<home>/NTUSER.DAT`, the miner's config (`config`) and `<home>/.zkminer/config.toml`, and the
/// witness broker's config and key files (`broker_files`) in the snapshots of their volumes that a
/// Low-integrity worker can read, and what could not be checked. Reads label and DACL metadata,
/// and the copies of `.env`, histories, the hive and the config as described in the module docs;
/// never a live file's contents.
pub fn inspect(
    key_file: Option<&Path>,
    key_env_vars: &[String],
    home: Option<&Path>,
    appdata: Option<&Path>,
    config: Option<&Path>,
    broker_files: &[PathBuf],
) -> SnapshotReport {
    let mut report = SnapshotReport::default();
    let devices = match shadow_copy_devices() {
        Ok(devices) => devices,
        Err(e) => {
            report
                .unknown
                .push(format!("the list of snapshots could not be read ({e})"));
            return report;
        }
    };
    if devices.is_empty() {
        return report;
    }
    let names = key_var_names(key_env_vars);
    let mut targets: Vec<Target> = Vec::new();
    if let Some(key) = key_file {
        targets.push(Target::File(key.to_path_buf(), Kind::KeyFile));
    }
    if let Some(home) = home {
        let state = home.join(".zkminer");
        // Whatever the config says: a key moved from there, or an older config, left its copies.
        let (default_key, default_config) = (state.join("key"), state.join("config.toml"));
        if !key_file.is_some_and(|k| same_path(k, &default_key)) {
            targets.push(Target::File(default_key, Kind::KeyFile));
        }
        targets.push(Target::File(state.join(".env"), Kind::Text));
        targets.push(Target::File(home.join("NTUSER.DAT"), Kind::Hive));
        if !config.is_some_and(|c| same_path(c, &default_config)) {
            targets.push(Target::File(default_config, Kind::Config));
        }
    }
    if let Some(config) = config {
        targets.push(Target::File(config.to_path_buf(), Kind::Config));
    }
    targets.extend(
        broker_files
            .iter()
            .map(|file| Target::File(file.clone(), Kind::BrokerFile)),
    );
    if let Some(appdata) = appdata {
        targets.push(Target::HistoryDir(
            appdata
                .join("Microsoft")
                .join("Windows")
                .join("PowerShell")
                .join("PSReadLine"),
        ));
    }
    // Each snapshot's volume serial, read once: a snapshot is a block copy of its volume, serial
    // included.
    // A snapshot device that no longer answers (deleted, or its storage gone while the name
    // lingers) holds no copy anyone can open, a Low worker included: it is skipped rather than
    // called unchecked.
    let serials: Vec<io::Result<u32>> = devices
        .iter()
        .map(|device| volume_serial(Path::new(&format!(r"\\?\GLOBALROOT\Device\{device}\"))))
        .collect();
    for target in &targets {
        let live = match target {
            Target::File(path, _) | Target::HistoryDir(path) => path,
        };
        // A relative key file path, as the miner would open it.
        let absolute = std::path::absolute(live).unwrap_or_else(|_| live.clone());
        let live = &absolute;
        let Some(mount) = mount_point(live) else {
            report
                .unknown
                .push(format!("{}: its volume could not be told", live.display()));
            continue;
        };
        let serial = volume_serial(&mount).ok();
        for (device, snapshot_serial) in devices.iter().zip(&serials) {
            if snapshot_serial.as_ref().is_err_and(device_gone) {
                continue;
            }
            // Another volume's snapshot (when both serials are known).
            if matches!((serial, snapshot_serial), (Some(a), Ok(b)) if a != *b) {
                continue;
            }
            let Some(copy) = snapshot_path(device, &mount, live) else {
                continue;
            };
            match target {
                Target::File(_, kind) => {
                    record(&mut report, live, device, judge(&copy, *kind, &names))
                }
                Target::HistoryDir(_) => match std::fs::read_dir(&copy) {
                    Ok(entries) => {
                        let mut files: Vec<PathBuf> = entries
                            .flatten()
                            .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
                            .map(|e| e.path())
                            .filter(|p| is_history_file(p))
                            .collect();
                        files.sort();
                        for file in files {
                            let shown = live.join(file.file_name().unwrap_or_default());
                            record(
                                &mut report,
                                &shown,
                                device,
                                judge(&file, Kind::Text, &names),
                            );
                        }
                    }
                    Err(e) if is_absent(&e) => {}
                    Err(e) => report.unknown.push(format!(
                        "{} in {device}: could not be listed ({e})",
                        live.display()
                    )),
                },
            }
        }
    }
    report
}

/// The variable names searched for: the default, and `key_env_vars` (every name the key is or was
/// given as: `wallet::key_env_names`), each once.
pub(crate) fn key_var_names(key_env_vars: &[String]) -> Vec<String> {
    let mut names = vec![DEFAULT_KEY_ENV_VAR.to_string()];
    for var in key_env_vars.iter().filter(|v| !v.is_empty()) {
        if !names.iter().any(|n| n.eq_ignore_ascii_case(var)) {
            names.push(var.to_string());
        }
    }
    names
}

/// Whether `a` and `b` name one path, made absolute and with case ignored (as Windows compares).
fn same_path(a: &Path, b: &Path) -> bool {
    let plain = |p: &Path| {
        std::path::absolute(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .to_string_lossy()
            .to_lowercase()
    };
    plain(a) == plain(b)
}

fn is_history_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().ends_with("_history.txt"))
}

fn record(report: &mut SnapshotReport, live: &Path, device: &str, verdict: Verdict) {
    match verdict {
        Verdict::Absent | Verdict::Safe => {}
        Verdict::Exposed(why) => report
            .exposed
            .push(format!("{} as kept in {device} ({why})", live.display())),
        Verdict::Unknown(why) => report
            .unknown
            .push(format!("{} as kept in {device} ({why})", live.display())),
        Verdict::ProviderKey(why) => report
            .provider
            .push(format!("{} as kept in {device} ({why})", live.display())),
    }
}

/// How a copy was judged.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    /// Not in this snapshot.
    Absent,
    /// Labelled, or holding no copy of the key.
    Safe,
    Exposed(String),
    Unknown(String),
    /// Open to a Low worker, and may hold a provider's key (no signing key).
    ProviderKey(String),
}

/// A copy's label.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Label {
    Absent,
    /// One that keeps Low processes from reading it (no-read-up and no-execute-up).
    NoReadUp,
    /// None, or one Low processes read through (no-read-up alone among them).
    Open,
    Unreadable(String),
}

/// What a look inside an unlabelled copy found.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Content {
    /// The copy is readable and holds the key (the key file), or the variable's name.
    Hit,
    Miss,
    Unreadable(String),
}

/// The verdict on a copy of `kind` with `label`, looking inside (`look`) only an unlabelled one.
fn verdict(kind: Kind, label: Label, look: impl FnOnce() -> Content) -> Verdict {
    match label {
        Label::Absent => Verdict::Absent,
        Label::NoReadUp => Verdict::Safe,
        Label::Unreadable(e) => Verdict::Unknown(format!("its label could not be read: {e}")),
        Label::Open => match (kind, look()) {
            (Kind::KeyFile, Content::Hit) => Verdict::Exposed(
                "a copy of the key file a Low process can read (no label, or one without \
                 no-execute-up)"
                    .to_string(),
            ),
            (Kind::Text, Content::Hit) => Verdict::Exposed(
                "a copy a Low process can read (no label, or one without no-execute-up) that names \
                 the key's variable"
                    .to_string(),
            ),
            (Kind::Hive, Content::Hit) => Verdict::Exposed(
                "the user's registry hive holds a value named as the key's variable: a setx copy, \
                 or one deleted since whose bytes stay in the file"
                    .to_string(),
            ),
            (Kind::Config, Content::Hit) => Verdict::ProviderKey(
                "a copy of the miner's config a Low process can read (no label, or one without \
                 no-execute-up), with an RPC URL that carries a credential (a provider's key)"
                    .to_string(),
            ),
            (Kind::BrokerFile, Content::Hit) => Verdict::ProviderKey(
                "a copy of a witness broker file a Low process can read, from before the miner \
                 gave it its DACL"
                    .to_string(),
            ),
            (_, Content::Miss) => Verdict::Safe,
            (_, Content::Unreadable(e)) => {
                Verdict::Unknown(format!("unlabelled, but could not be read here: {e}"))
            }
        },
    }
}

/// [`verdict`] on the snapshot copy `copy`.
fn judge(copy: &Path, kind: Kind, names: &[String]) -> Verdict {
    let label = match kind {
        Kind::BrokerFile => broker_label(copy),
        _ => label_of(copy),
    };
    verdict(kind, label, || match kind {
        Kind::KeyFile => match std::fs::File::open(copy) {
            Ok(_) => Content::Hit,
            Err(e) => Content::Unreadable(e.to_string()),
        },
        Kind::Text => search_file(copy, names),
        Kind::Hive => hive_check(copy, names),
        Kind::Config => match read_copy(copy) {
            Ok(bytes) if has_keyed_url(&bytes.0) => Content::Hit,
            Ok(_) => Content::Miss,
            Err(e) => Content::Unreadable(e),
        },
        // Open as it is: a broker key file is a key, its config names them.
        Kind::BrokerFile => Content::Hit,
    })
}

/// A broker file's copy as a label: closed (as [`Label::NoReadUp`]) when its label or its DACL
/// keeps a Low worker out (`windows_sandbox::broker_file_kept`: only SYSTEM, the marker and the
/// broker's capability may read it), open otherwise.
fn broker_label(copy: &Path) -> Label {
    match label_of(copy) {
        Label::Open => {}
        other => return other,
    }
    let ids = zkminer_prover_protocol::logon::marker_sid()
        .and_then(|marker| Ok((marker, crate::windows_sandbox::broker_capability()?)));
    match ids.and_then(|(marker, broker)| {
        crate::windows_sandbox::broker_file_kept(copy, &marker, &broker)
    }) {
        Ok(true) => Label::NoReadUp,
        Ok(false) => Label::Open,
        Err(e) => Label::Unreadable(format!("its DACL could not be judged: {e}")),
    }
}

/// Whether `text` holds a URL with a credential part, where RPC providers put API keys: user
/// information, a query or a fragment (`?apikey=`), or a path segment that reads as a token (20 or
/// more letters, digits, `-` or `_`: `/v2/<key>`, `/v3/<key>`). A plain path does not count: the
/// built-in public endpoints (`https://testnet.rpc.hemi.network/rpc`) carry no key, and saying so
/// at every start would teach the operator to ignore the page.
fn has_keyed_url(text: &[u8]) -> bool {
    let token = |segment: &[u8]| {
        segment.len() >= 20
            && segment
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
    let mut rest = text;
    while let Some(at) = rest.windows(3).position(|w| w == b"://") {
        let after = &rest[at + 3..];
        let end = after
            .iter()
            .position(|&b| b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'<' | b'>'))
            .unwrap_or(after.len());
        let url = &after[..end];
        let host_end = url
            .iter()
            .position(|&b| matches!(b, b'/' | b'?' | b'#'))
            .unwrap_or(url.len());
        let (authority, tail) = url.split_at(host_end);
        let path_end = tail
            .iter()
            .position(|&b| matches!(b, b'?' | b'#'))
            .unwrap_or(tail.len());
        let (path, query) = tail.split_at(path_end);
        if authority.contains(&b'@') || query.len() > 1 || path.split(|&b| b == b'/').any(token) {
            return true;
        }
        rest = &after[end..];
    }
    false
}

/// Whether `e` says the file (or a directory above it) is not there.
fn is_absent(e: &io::Error) -> bool {
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_PATH_NOT_FOUND: i32 = 3;
    e.kind() == io::ErrorKind::NotFound
        || matches!(
            e.raw_os_error(),
            Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)
        )
}

/// The label of `path`, read through a handle opened for `READ_CONTROL` only.
fn label_of(path: &Path) -> Label {
    match read_label_sddl(path) {
        Ok(sddl) => label_from_sddl(&sddl),
        Err(e) if is_absent(&e) => Label::Absent,
        Err(e) => Label::Unreadable(e.to_string()),
    }
}

/// [`Label`] from a label's SDDL (`S:(ML;;NWNRNX;;;ME)`, or nothing for none): `NoReadUp` only for one
/// with no-read-up and no-execute-up, the only label a Low process cannot read a file through.
fn label_from_sddl(sddl: &str) -> Label {
    if crate::windows_sandbox::label_keeps_low_from_reading(sddl) {
        Label::NoReadUp
    } else {
        Label::Open
    }
}

fn read_label_sddl(path: &Path) -> io::Result<String> {
    const READ_CONTROL: u32 = 0x0002_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const LABEL_SECURITY_INFORMATION: u32 = 0x10;
    const SE_FILE_OBJECT: i32 = 1;
    let file = std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL)
        .share_mode(0x7)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: an open handle and out-pointers; the descriptor is freed below.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let (mut text, mut length) = (std::ptr::null_mut(), 0u32);
    // SAFETY: a valid descriptor and out-pointers; the string (its length in UTF-16 units, the NUL
    // included) and the descriptor are freed here.
    unsafe {
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            1,
            LABEL_SECURITY_INFORMATION,
            &mut text,
            &mut length,
        );
        let result = if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            let units = std::slice::from_raw_parts(text, length.saturating_sub(1) as usize);
            let sddl = String::from_utf16_lossy(units);
            LocalFree(text.cast());
            Ok(sddl.trim_end_matches('\0').to_string())
        };
        LocalFree(descriptor);
        result
    }
}

/// Bytes zeroed when dropped: a copy that may hold the key.
struct Zeroed(Vec<u8>);

impl Drop for Zeroed {
    fn drop(&mut self) {
        for byte in self.0.iter_mut() {
            // SAFETY: a valid, aligned `u8` of this vector; volatile so the write is kept.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

/// Whether `copy` names any of `names` ([`mentions_name`]). Its bytes are held only here, zeroed.
fn search_file(copy: &Path, names: &[String]) -> Content {
    match read_copy(copy) {
        Ok(bytes) if names.iter().any(|name| mentions_name(&bytes.0, name)) => Content::Hit,
        Ok(_) => Content::Miss,
        Err(e) => Content::Unreadable(e),
    }
}

/// Which of `names` the file at `path` names ([`mentions_name`]), read whole (at most
/// [`MAX_TEXT_BYTES`]) into a buffer zeroed afterwards; `Err` when it cannot be read. For a live
/// file the miner trusts itself with (a PowerShell history on a network share, where no label
/// holds: `windows_sandbox`).
pub(crate) fn names_in_file(path: &Path, names: &[String]) -> Result<Option<String>, String> {
    let bytes = read_copy(path)?;
    Ok(names
        .iter()
        .find(|name| mentions_name(&bytes.0, name))
        .cloned())
}

/// The bytes of `copy`, at most [`MAX_TEXT_BYTES`], in a buffer zeroed when dropped.
fn read_copy(copy: &Path) -> Result<Zeroed, String> {
    let mut file = std::fs::File::open(copy).map_err(|e| e.to_string())?;
    let length = file.metadata().map_err(|e| e.to_string())?.len();
    if length > MAX_TEXT_BYTES {
        return Err(format!("larger than {} MiB", MAX_TEXT_BYTES >> 20));
    }
    // Room for it all, so that reading never moves (and leaves behind) a partial copy.
    let mut bytes = Zeroed(Vec::with_capacity(length as usize + 1));
    (&mut file)
        .take(MAX_TEXT_BYTES)
        .read_to_end(&mut bytes.0)
        .map_err(|e| e.to_string())?;
    Ok(bytes)
}

/// Whether `haystack` holds `name` (case-insensitive in ASCII) as a whole word: not inside a
/// longer identifier. Names only: `$env:ZKMINER_PRIVATE_KEY = ...`, `ZKMINER_PRIVATE_KEY=...`,
/// `setx ZKMINER_PRIVATE_KEY ...` all match. In single bytes (ASCII, UTF-8) and in UTF-16 of
/// either byte order: Windows PowerShell's `>` and `Out-File` write UTF-16, and a copy in which
/// the name was looked for byte by byte only was judged free of it.
fn mentions_name(haystack: &[u8], name: &str) -> bool {
    mentions_name_in_bytes(haystack, name)
        || mentions_name_in_utf16(haystack, name, true)
        || mentions_name_in_utf16(haystack, name, false)
}

/// [`mentions_name`] in text of single bytes.
fn mentions_name_in_bytes(haystack: &[u8], name: &str) -> bool {
    let needle = name.as_bytes();
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    (0..=haystack.len() - needle.len()).any(|at| {
        haystack[at..at + needle.len()].eq_ignore_ascii_case(needle)
            && (at == 0 || !ident(haystack[at - 1]))
            && haystack.get(at + needle.len()).is_none_or(|&b| !ident(b))
    })
}

/// [`mentions_name`] in UTF-16 text, `little`-endian or big, starting at any byte (a file need not
/// be aligned). Compared where it lies: no second copy of the text is made.
fn mentions_name_in_utf16(haystack: &[u8], name: &str, little: bool) -> bool {
    let needle: Vec<u16> = name.encode_utf16().collect();
    let length = needle.len() * 2;
    if needle.is_empty() || haystack.len() < length {
        return false;
    }
    let unit = |at: usize| -> Option<u16> {
        let pair = [*haystack.get(at)?, *haystack.get(at + 1)?];
        Some(if little {
            u16::from_le_bytes(pair)
        } else {
            u16::from_be_bytes(pair)
        })
    };
    let ascii = |unit: u16| u8::try_from(unit).ok().filter(u8::is_ascii);
    let ident = |unit: u16| ascii(unit).is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_');
    let same = |a: u16, b: u16| {
        a == b || matches!((ascii(a), ascii(b)), (Some(a), Some(b)) if a.eq_ignore_ascii_case(&b))
    };
    (0..=haystack.len() - length).any(|at| {
        needle
            .iter()
            .enumerate()
            .all(|(i, wanted)| unit(at + 2 * i).is_some_and(|found| same(found, *wanted)))
            && (at < 2 || !unit(at - 2).is_some_and(ident))
            && !unit(at + length).is_some_and(ident)
    })
}

/// Whether the hive `copy` (a snapshot's `NTUSER.DAT`) or its transaction logs beside it (`.LOG1`,
/// `.LOG2`: changes not yet written to it) hold a registry value named any of `names`, in use or
/// freed ([`file_has_value_named`]). A missing log is no part of the hive; one that cannot be read
/// leaves the hive unchecked.
fn hive_check(copy: &Path, names: &[String]) -> Content {
    match file_has_value_named(copy, names) {
        Ok(true) => return Content::Hit,
        Ok(false) => {}
        Err(e) => return Content::Unreadable(e.to_string()),
    }
    let mut unread = Vec::new();
    for log in ["LOG1", "LOG2"] {
        let mut path = copy.as_os_str().to_os_string();
        path.push(format!(".{log}"));
        match file_has_value_named(Path::new(&path), names) {
            Ok(true) => return Content::Hit,
            Ok(false) => {}
            Err(e) if is_absent(&e) => {}
            Err(e) => unread.push(format!("its .{log} ({e})")),
        }
    }
    if unread.is_empty() {
        Content::Miss
    } else {
        Content::Unreadable(unread.join(", "))
    }
}

/// Whether the file at `path` holds a registry value record named any of `names`
/// ([`value_record_named`]): read in place a chunk ([`HIVE_CHUNK`]) at a time, the end of each kept
/// for the next so that a record across two is seen whole, through a buffer zeroed afterwards
/// (what it held may be the key).
fn file_has_value_named(path: &Path, names: &[String]) -> io::Result<bool> {
    let longest = names
        .iter()
        .map(|n| n.encode_utf16().count())
        .max()
        .unwrap_or(0);
    if longest == 0 {
        return Ok(false);
    }
    let overlap = VALUE_HEADER + 2 * longest;
    let mut file = std::fs::File::open(path)?;
    let mut buffer = Zeroed(vec![0u8; HIVE_CHUNK + overlap]);
    let mut kept = 0;
    loop {
        let read = file.read(&mut buffer.0[kept..])?;
        if read == 0 {
            return Ok(false);
        }
        let filled = kept + read;
        let window = &buffer.0[..filled];
        if names.iter().any(|name| value_record_named(window, name)) {
            return Ok(true);
        }
        let carry = overlap.min(filled);
        buffer.0.copy_within(filled - carry..filled, 0);
        kept = carry;
    }
}

/// Whether `bytes` holds a registry value record named `name` (ASCII case ignored), as the hive
/// format lays one out: `vk`, the name's length in bytes, and after [`VALUE_HEADER`] the name, in
/// single bytes (Latin-1) when bit 0 of the flags says so, else in UTF-16LE. Wherever it lies: an
/// allocated cell or a freed one, the file or a log's copy of a page.
fn value_record_named(bytes: &[u8], name: &str) -> bool {
    let wanted: Vec<u16> = name.encode_utf16().collect();
    if wanted.is_empty() {
        return false;
    }
    let same = |found: u16, want: u16| {
        found == want
            || matches!(
                (u8::try_from(found), u8::try_from(want)),
                (Ok(a), Ok(b)) if a.is_ascii() && a.eq_ignore_ascii_case(&b)
            )
    };
    bytes
        .windows(2)
        .enumerate()
        .filter(|(_, pair)| *pair == b"vk")
        .any(|(at, _)| {
            let Some(header) = bytes.get(at..at + VALUE_HEADER) else {
                return false;
            };
            let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
            let single_bytes = u16::from_le_bytes([header[16], header[17]]) & 1 != 0;
            let Some(stored) = bytes.get(at + VALUE_HEADER..at + VALUE_HEADER + length) else {
                return false;
            };
            if single_bytes {
                stored.len() == wanted.len()
                    && stored
                        .iter()
                        .zip(&wanted)
                        .all(|(&b, &w)| same(u16::from(b), w))
            } else {
                stored.len() == 2 * wanted.len()
                    && stored
                        .chunks_exact(2)
                        .zip(&wanted)
                        .all(|(pair, &w)| same(u16::from_le_bytes([pair[0], pair[1]]), w))
            }
        })
}

/// The mount point of the volume holding `path` (`C:\`), which need not exist.
fn mount_point(path: &Path) -> Option<PathBuf> {
    let name = wide(path.as_os_str());
    let mut buffer = vec![0u16; 1024];
    // SAFETY: a NUL-terminated path and a buffer of the length given.
    let ok = unsafe { GetVolumePathNameW(name.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) };
    if ok != 0 {
        let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
        return Some(PathBuf::from(String::from_utf16_lossy(&buffer[..end])));
    }
    // The drive's root, for want of better.
    match path.components().next() {
        Some(Component::Prefix(p)) => match p.kind() {
            Prefix::Disk(d) | Prefix::VerbatimDisk(d) => {
                Some(PathBuf::from(format!("{}:\\", d as char)))
            }
            _ => None,
        },
        _ => None,
    }
}

/// Whether `e`, from opening a snapshot device's root, says the device is not there at all.
fn device_gone(e: &io::Error) -> bool {
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_PATH_NOT_FOUND: i32 = 3;
    const ERROR_DEV_NOT_EXIST: i32 = 55;
    const ERROR_NO_SUCH_DEVICE: i32 = 433;
    matches!(
        e.raw_os_error(),
        Some(
            ERROR_FILE_NOT_FOUND
                | ERROR_PATH_NOT_FOUND
                | ERROR_DEV_NOT_EXIST
                | ERROR_NO_SUCH_DEVICE
        )
    )
}

/// The serial number of the volume whose root is `root`.
fn volume_serial(root: &Path) -> io::Result<u32> {
    let mut root = root.as_os_str().to_os_string();
    if !root.to_string_lossy().ends_with('\\') {
        root.push("\\");
    }
    let name = wide(&root);
    let mut serial = 0u32;
    // SAFETY: a NUL-terminated path and one out-pointer; the rest are not asked for.
    let ok = unsafe {
        GetVolumeInformationW(
            name.as_ptr(),
            std::ptr::null_mut(),
            0,
            &mut serial,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(serial)
}

/// `path`'s parts: the drive (`C:`) and each name; `None` for a path that is not on a drive or
/// climbs (`..`).
fn parts(path: &Path) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for component in path.components() {
        match component {
            Component::Prefix(p) => match p.kind() {
                Prefix::Disk(d) | Prefix::VerbatimDisk(d) => {
                    out.push(format!("{}:", (d as char).to_ascii_uppercase()))
                }
                _ => return None,
            },
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => return None,
            Component::Normal(name) => out.push(name.to_str()?.to_string()),
        }
    }
    (!out.is_empty()).then_some(out)
}

/// `live` as kept in the snapshot device `device` of the volume mounted at `mount`:
/// `\\?\GLOBALROOT\Device\<device>\<live below mount>`. `None` if `live` is not below `mount`.
fn snapshot_path(device: &str, mount: &Path, live: &Path) -> Option<PathBuf> {
    let (mount, live) = (parts(mount)?, parts(live)?);
    if live.len() <= mount.len()
        || !mount
            .iter()
            .zip(&live)
            .all(|(a, b)| a.to_lowercase() == b.to_lowercase())
    {
        return None;
    }
    Some(PathBuf::from(format!(
        r"\\?\GLOBALROOT\Device\{device}\{}",
        live[mount.len()..].join("\\")
    )))
}

/// The snapshot devices in the object manager's `\Device` directory (`HarddiskVolumeShadowCopy<N>`),
/// by number. Listing it needs no privilege.
fn shadow_copy_devices() -> io::Result<Vec<String>> {
    Ok(shadow_copies_in(&list_object_directory(r"\Device")?))
}

/// Those of `entries` (name, type) that are snapshot devices, by number.
fn shadow_copies_in(entries: &[(String, String)]) -> Vec<String> {
    let mut found: Vec<(u64, String)> = entries
        .iter()
        .filter(|(_, kind)| kind == "Device")
        .filter_map(|(name, _)| {
            let digits = name.strip_prefix(SHADOW_COPY_DEVICE)?;
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some((digits.parse().ok()?, name.clone()))
        })
        .collect();
    found.sort();
    found.dedup();
    found.into_iter().map(|(_, name)| name).collect()
}

fn nt_error(status: i32) -> io::Error {
    // SAFETY: a plain conversion.
    io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32)
}

/// Every (name, type) in the object directory `dir`.
fn list_object_directory(dir: &str) -> io::Result<Vec<(String, String)>> {
    const DIRECTORY_QUERY: u32 = 0x0001;
    const OBJ_CASE_INSENSITIVE: u32 = 0x40;
    const STATUS_NO_MORE_ENTRIES: i32 = 0x8000_001A_u32 as i32;
    let mut name: Vec<u16> = dir.encode_utf16().collect();
    let bytes = (name.len() * 2) as u16;
    let unicode = UnicodeString {
        length: bytes,
        maximum_length: bytes,
        buffer: name.as_mut_ptr(),
    };
    let attributes = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: std::ptr::null_mut(),
        object_name: &unicode,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality_of_service: std::ptr::null_mut(),
    };
    let mut handle = std::ptr::null_mut();
    // SAFETY: valid attributes naming a live string, and an out-pointer; the handle is owned at once.
    let status = unsafe { NtOpenDirectoryObject(&mut handle, DIRECTORY_QUERY, &attributes) };
    if status < 0 {
        return Err(nt_error(status));
    }
    // SAFETY: a handle just opened, closed by `OwnedHandle`.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    // u64s, so the entries (pointers) are aligned.
    let mut buffer = vec![0u64; 8 << 10];
    let length = (buffer.len() * 8) as u32;
    let (mut context, mut restart, mut entries) = (0u32, 1u8, Vec::new());
    for _ in 0..100_000 {
        buffer.fill(0);
        let mut returned = 0u32;
        // SAFETY: an open directory handle, a buffer of `length` bytes, and out-pointers.
        let status = unsafe {
            NtQueryDirectoryObject(
                handle.as_raw_handle(),
                buffer.as_mut_ptr().cast(),
                length,
                0,
                restart,
                &mut context,
                &mut returned,
            )
        };
        restart = 0;
        if status == STATUS_NO_MORE_ENTRIES {
            break;
        }
        if status < 0 {
            return Err(nt_error(status));
        }
        // SAFETY: the same buffer, as bytes.
        let view =
            unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), length as usize) };
        let batch = parse_directory_buffer(view);
        if batch.is_empty() {
            break;
        }
        // `STATUS_MORE_ENTRIES`, or `STATUS_SUCCESS`, which may still leave entries for the next
        // call: only "no more entries" (or an empty batch) ends it.
        entries.extend(batch);
    }
    Ok(entries)
}

/// The (name, type) entries of an `NtQueryDirectoryObject` buffer: `OBJECT_DIRECTORY_INFORMATION`s
/// (two `UNICODE_STRING`s each, whose pointers point into the buffer), ended by an empty one. An
/// entry whose strings fall outside the buffer is skipped.
fn parse_directory_buffer(buffer: &[u8]) -> Vec<(String, String)> {
    const PTR: usize = std::mem::size_of::<usize>();
    // UNICODE_STRING: two u16s, padding to the pointer, the pointer.
    const STRING: usize = 2 * PTR;
    const ENTRY: usize = 2 * STRING;
    let base = buffer.as_ptr() as usize;
    let string_at = |at: usize| -> Option<Option<String>> {
        let length = u16::from_le_bytes(buffer.get(at..at + 2)?.try_into().ok()?) as usize;
        let pointer = usize::from_le_bytes(buffer.get(at + PTR..at + 2 * PTR)?.try_into().ok()?);
        if length == 0 && pointer == 0 {
            return Some(None);
        }
        let start = pointer.checked_sub(base)?;
        let bytes = buffer.get(start..start.checked_add(length)?)?;
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(Some(String::from_utf16_lossy(&units)))
    };
    let mut out = Vec::new();
    let mut at = 0;
    while at + ENTRY <= buffer.len() {
        let name = string_at(at);
        let kind = string_at(at + STRING);
        match (name, kind) {
            // The empty entry that ends the list.
            (Some(None), Some(None)) => break,
            (Some(Some(name)), Some(Some(kind))) => out.push((name, kind)),
            _ => {}
        }
        at += ENTRY;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_snapshot_device_that_is_gone_is_skipped_not_unchecked() {
        for code in [2, 3, 55, 433] {
            assert!(device_gone(&io::Error::from_raw_os_error(code)), "{code}");
        }
        // Access denied or a busy device is not "gone": that stays unchecked.
        for code in [5, 21, 32] {
            assert!(!device_gone(&io::Error::from_raw_os_error(code)), "{code}");
        }
    }

    #[test]
    fn a_path_maps_into_the_snapshot_of_its_volume() {
        let device = "HarddiskVolumeShadowCopy7";
        assert_eq!(
            snapshot_path(
                device,
                Path::new(r"C:\"),
                Path::new(r"C:\Users\u\.zkminer\.env")
            ),
            Some(PathBuf::from(
                r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7\Users\u\.zkminer\.env"
            ))
        );
        // Drive letters and names compare without case; a verbatim path maps the same.
        assert_eq!(
            snapshot_path(device, Path::new(r"C:\"), Path::new(r"\\?\c:\Keys\k.hex")),
            Some(PathBuf::from(
                r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7\Keys\k.hex"
            ))
        );
        // A volume mounted in a folder: the path below the mount point.
        assert_eq!(
            snapshot_path(
                device,
                Path::new(r"C:\Mnt\Data\"),
                Path::new(r"c:\mnt\data\k.hex")
            ),
            Some(PathBuf::from(
                r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7\k.hex"
            ))
        );
        // Not below the mount point, the mount point itself, a climb, a share.
        assert_eq!(
            snapshot_path(device, Path::new(r"D:\"), Path::new(r"C:\k.hex")),
            None
        );
        assert_eq!(
            snapshot_path(device, Path::new(r"C:\"), Path::new(r"C:\")),
            None
        );
        assert_eq!(
            snapshot_path(device, Path::new(r"C:\"), Path::new(r"C:\a\..\k.hex")),
            None
        );
        assert_eq!(
            snapshot_path(
                device,
                Path::new(r"C:\"),
                Path::new(r"\\server\share\k.hex")
            ),
            None
        );
    }

    #[test]
    fn labels_and_verdicts() {
        assert_eq!(label_from_sddl("S:(ML;;NWNRNX;;;ME)"), Label::NoReadUp);
        // What builds before this release set: a Low process reads it through an execute view.
        assert_eq!(label_from_sddl("S:(ML;;NWNR;;;ME)"), Label::Open);
        assert_eq!(label_from_sddl("S:(ML;;NWNX;;;ME)"), Label::Open);
        assert_eq!(label_from_sddl("S:(ML;;NW;;;ME)"), Label::Open);
        assert_eq!(label_from_sddl("S:(ML;;NWNRNX;;;LW)"), Label::Open);
        assert_eq!(label_from_sddl(""), Label::Open);
        // So a key file copy so labelled, readable here, is an exposure.
        assert!(matches!(
            verdict(Kind::KeyFile, label_from_sddl("S:(ML;;NWNR;;;ME)"), || {
                Content::Hit
            }),
            Verdict::Exposed(_)
        ));

        let never = || -> Content { panic!("a labelled or missing copy is never read") };
        assert_eq!(
            verdict(Kind::KeyFile, Label::Absent, never),
            Verdict::Absent
        );
        assert_eq!(
            verdict(Kind::KeyFile, Label::NoReadUp, never),
            Verdict::Safe
        );
        assert!(matches!(
            verdict(Kind::Text, Label::Unreadable("denied".into()), never),
            Verdict::Unknown(_)
        ));
        for kind in [Kind::KeyFile, Kind::Text, Kind::Hive] {
            assert!(matches!(
                verdict(kind, Label::Open, || Content::Hit),
                Verdict::Exposed(_)
            ));
            assert_eq!(verdict(kind, Label::Open, || Content::Miss), Verdict::Safe);
            // Access denied to this account: unknown, never an exposure.
            assert!(matches!(
                verdict(kind, Label::Open, || Content::Unreadable("denied".into())),
                Verdict::Unknown(_)
            ));
        }
    }

    #[test]
    fn a_report_refuses_only_on_an_exposure() {
        let mut report = SnapshotReport::default();
        assert_eq!((report.refusal(), report.warning()), (None, None));
        report
            .unknown
            .push("x as kept in HarddiskVolumeShadowCopy3 (denied)".into());
        assert!(report.refusal().is_none());
        assert!(report
            .warning()
            .unwrap()
            .contains("HarddiskVolumeShadowCopy3"));
        report
            .exposed
            .push("k as kept in HarddiskVolumeShadowCopy4 (unlabelled)".into());
        let refusal = report.refusal().unwrap();
        assert!(refusal.contains("HarddiskVolumeShadowCopy4"));
        assert!(refusal.contains("vssadmin delete shadows /shadow={id}"));
        assert!(refusal.contains("rotate"));
    }

    #[test]
    fn the_name_is_found_as_a_whole_word_only() {
        let name = "ZKMINER_PRIVATE_KEY";
        for text in [
            &b"$env:ZKMINER_PRIVATE_KEY = \"0xabc\"\r\n"[..],
            b"zkminer_private_key=0xabc",
            b"cd x\nsetx ZKMINER_PRIVATE_KEY 0xabc\n",
            b"ZKMINER_PRIVATE_KEY",
        ] {
            assert!(
                mentions_name(text, name),
                "{}",
                String::from_utf8_lossy(text)
            );
        }
        for text in [
            &b""[..],
            b"ZKMINER_PRIVATE_KEY_FILE=C:\\k",
            b"MY_ZKMINER_PRIVATE_KEY=1",
            b"ZKMINER_PRIVATE_KE",
            b"cargo build --release",
        ] {
            assert!(
                !mentions_name(text, name),
                "{}",
                String::from_utf8_lossy(text)
            );
        }
        assert_eq!(key_var_names(&[]), vec![DEFAULT_KEY_ENV_VAR.to_string()]);
        assert_eq!(
            key_var_names(&["zkminer_private_key".into()]),
            vec![DEFAULT_KEY_ENV_VAR.to_string()]
        );
        assert_eq!(
            key_var_names(&["MY_KEY".into(), "OLD_KEY".into(), "my_key".into()]),
            vec![
                DEFAULT_KEY_ENV_VAR.to_string(),
                "MY_KEY".to_string(),
                "OLD_KEY".to_string()
            ]
        );
    }

    /// `text` as Windows PowerShell 5.1's `>` and `Out-File` write it: UTF-16, a byte-order mark
    /// first.
    fn utf16(text: &str, little: bool) -> Vec<u8> {
        "\u{feff}"
            .encode_utf16()
            .chain(text.encode_utf16())
            .flat_map(|unit| {
                if little {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                }
            })
            .collect()
    }

    /// A copy written as UTF-16 names the variable all the same: in either byte order, at an
    /// odd offset, in any case, and still only as a whole word.
    #[test]
    fn the_name_is_found_in_utf16_text() {
        let name = "ZKMINER_PRIVATE_KEY";
        for little in [true, false] {
            for text in [
                "ZKMINER_PRIVATE_KEY=0xabc\r\n",
                "RPC=x\r\nzkminer_private_key = 0xabc",
                "$env:ZKMINER_PRIVATE_KEY = \"0xabc\"",
                "ZKMINER_PRIVATE_KEY",
            ] {
                let bytes = utf16(text, little);
                assert!(mentions_name(&bytes, name), "{text} (little: {little})");
                // Not aligned to two bytes (a stray byte before it).
                let shifted = [&b"\n"[..], &bytes].concat();
                assert!(mentions_name(&shifted, name), "{text} (little: {little})");
            }
            for text in [
                "",
                "ZKMINER_PRIVATE_KEY_FILE=C:\\k",
                "MY_ZKMINER_PRIVATE_KEY=1",
                "ZKMINER_PRIVATE_KE",
                "cargo build --release",
            ] {
                let bytes = utf16(text, little);
                assert!(!mentions_name(&bytes, name), "{text} (little: {little})");
            }
        }
        // A name that is not ASCII is matched unit for unit.
        assert!(mentions_name(
            &utf16("SCHL\u{dc}SSEL=1", true),
            "SCHL\u{dc}SSEL"
        ));
        assert!(!mentions_name(
            &utf16("SCHL\u{dc}SSEL=1", true),
            "SCHLUSSEL"
        ));
    }

    /// A `.env` copy PowerShell wrote (UTF-16) is a hit like one an editor wrote.
    #[test]
    fn a_utf16_copy_is_searched_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let names = key_var_names(&[]);
        for (file, little) in [("le.env", true), ("be.env", false)] {
            let with = dir.path().join(file);
            std::fs::write(&with, utf16("ZKMINER_PRIVATE_KEY=0xnot-a-key\r\n", little)).unwrap();
            assert_eq!(search_file(&with, &names), Content::Hit, "{file}");
            let without = dir.path().join(format!("no-{file}"));
            std::fs::write(&without, utf16("RPC_URL=https://example.org\r\n", little)).unwrap();
            assert_eq!(search_file(&without, &names), Content::Miss, "{file}");
        }
    }

    #[test]
    fn a_text_copy_is_searched_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let (with, without) = (dir.path().join("a_history.txt"), dir.path().join("b.txt"));
        std::fs::write(&with, "ls\n$env:MY_KEY = 'not-a-key'\n").unwrap();
        std::fs::write(&without, "ls\n").unwrap();
        let names = key_var_names(&["MY_KEY".into()]);
        assert_eq!(search_file(&with, &names), Content::Hit);
        assert_eq!(search_file(&without, &names), Content::Miss);
        assert!(matches!(
            search_file(&dir.path().join("none"), &names),
            Content::Unreadable(_)
        ));
        assert!(is_history_file(&with) && !is_history_file(&without));
    }

    /// Builds an `NtQueryDirectoryObject` buffer for `entries`, its pointers into itself.
    fn fake_listing(entries: &[(&str, &str)], corrupt: Option<usize>) -> Vec<u8> {
        const PTR: usize = std::mem::size_of::<usize>();
        let entry = 4 * PTR;
        let strings_at = entry * (entries.len() + 1);
        let total = strings_at
            + entries
                .iter()
                .map(|(n, t)| 2 * (n.len() + t.len()))
                .sum::<usize>();
        let mut buffer = vec![0u8; total];
        let base = buffer.as_ptr() as usize;
        let mut next = strings_at;
        for (i, (name, kind)) in entries.iter().enumerate() {
            for (j, text) in [name, kind].into_iter().enumerate() {
                let at = i * entry + j * 2 * PTR;
                let units: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
                buffer[at..at + 2].copy_from_slice(&(units.len() as u16).to_le_bytes());
                buffer[at + 2..at + 4].copy_from_slice(&(units.len() as u16).to_le_bytes());
                let pointer = if corrupt == Some(i) { 16 } else { base + next };
                buffer[at + PTR..at + 2 * PTR].copy_from_slice(&pointer.to_le_bytes());
                buffer[next..next + units.len()].copy_from_slice(&units);
                next += units.len();
            }
        }
        buffer
    }

    #[test]
    fn snapshot_devices_are_picked_from_a_directory_listing() {
        let listing = fake_listing(
            &[
                ("HarddiskVolume3", "Device"),
                ("HarddiskVolumeShadowCopy12", "Device"),
                ("HarddiskVolumeShadowCopy7", "Device"),
                ("HarddiskVolumeShadowCopy", "Device"),
                ("HarddiskVolumeShadowCopy9x", "Device"),
                ("HarddiskVolumeShadowCopy8", "SymbolicLink"),
                ("HarddiskVolumeShadowCopy5", "Device"),
            ],
            Some(6),
        );
        let entries = parse_directory_buffer(&listing);
        // The last entry's strings point outside the buffer: skipped.
        assert_eq!(entries.len(), 6);
        assert_eq!(entries[0], ("HarddiskVolume3".into(), "Device".into()));
        assert_eq!(
            shadow_copies_in(&entries),
            vec!["HarddiskVolumeShadowCopy7", "HarddiskVolumeShadowCopy12"]
        );
        assert!(parse_directory_buffer(&fake_listing(&[], None)).is_empty());
        assert!(parse_directory_buffer(&[]).is_empty());
    }

    /// A config copy is a provider's key at most: one with a URL past its host is said (a
    /// warning, never a refusal), one with bare hosts is not; a broker file's copy is said when
    /// open at all; neither is a signing-key exposure.
    #[test]
    fn copies_that_may_hold_a_provider_key_are_said_not_refused() {
        assert!(has_keyed_url(
            b"rpc_url = \"https://eth-mainnet.g.alchemy.com/v2/AbCdEfGhIjKlMnOpQrStUv12\""
        ));
        assert!(has_keyed_url(
            b"rpc_url = 'https://rpc.example.org/?apikey=abc'"
        ));
        assert!(has_keyed_url(b"url = \"wss://user:pass@node.example.org\""));
        assert!(has_keyed_url(b"a = \"https://rpc.example.org#k\""));
        // The public defaults, and paths that are not tokens: no key.
        assert!(!has_keyed_url(
            b"rpc_url = \"https://testnet.rpc.hemi.network/rpc\""
        ));
        assert!(!has_keyed_url(
            b"u = \"https://rpc.hemi.network/rpc/v1/eth-mainnet-rpc\""
        ));
        assert!(has_keyed_url(
            b"u = \"https://x.infura.io/v3/9aa3d95b3bc440fa88ea12eaa4456161\""
        ));
        assert!(!has_keyed_url(
            b"rpc_url = \"https://rpc.example.org/\"\nb = \"https://x.org\""
        ));
        assert!(!has_keyed_url(b"no urls here"));
        let provider = |kind| verdict(kind, Label::Open, || Content::Hit);
        for kind in [Kind::Config, Kind::BrokerFile] {
            assert!(
                matches!(provider(kind), Verdict::ProviderKey(_)),
                "{kind:?}"
            );
            assert_eq!(
                verdict(kind, Label::NoReadUp, || unreachable!()),
                Verdict::Safe
            );
        }
        assert_eq!(
            verdict(Kind::Config, Label::Open, || Content::Miss),
            Verdict::Safe
        );
        let mut report = SnapshotReport::default();
        record(
            &mut report,
            Path::new(r"C:\zk\config.toml"),
            "HarddiskVolumeShadowCopy3",
            provider(Kind::Config),
        );
        assert!(report.refusal().is_none() && report.warning().is_none());
        let warning = report.provider_warning().unwrap();
        assert!(
            warning.contains(r"C:\zk\config.toml as kept in HarddiskVolumeShadowCopy3")
                && warning.contains("replace that key at the provider")
                && warning.contains("the workers still start"),
            "{warning}"
        );
        assert!(same_path(Path::new(r"C:\A\Key"), Path::new(r"c:\a\key")));
        assert!(!same_path(Path::new(r"C:\A\Key"), Path::new(r"C:\A\Key2")));
    }

    /// A registry value record is found by its name however it is stored (single bytes or
    /// UTF-16LE, any case), not by a longer or shorter name, not by the name outside a record, and
    /// not past the end of what was read.
    #[test]
    fn a_value_record_is_found_by_its_name() {
        let record = |name: &[u8], single_bytes: bool| {
            let mut r = b"vk".to_vec();
            r.extend((name.len() as u16).to_le_bytes());
            r.extend([0u8; 12]);
            r.extend(u16::from(single_bytes).to_le_bytes());
            r.extend([0u8; 2]);
            r.extend(name);
            r
        };
        let utf16 =
            |name: &str| -> Vec<u8> { name.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        let padded = |r: Vec<u8>| [b"junk vk".to_vec(), r, b"more".to_vec()].concat();
        let name = "ZKMINER_PRIVATE_KEY";
        assert!(value_record_named(
            &padded(record(b"zkminer_private_key", true)),
            name
        ));
        assert!(value_record_named(
            &padded(record(&utf16("Zkminer_Private_Key"), false)),
            name
        ));
        assert!(!value_record_named(
            &padded(record(b"ZKMINER_PRIVATE_KEY_OLD", true)),
            name
        ));
        assert!(!value_record_named(
            &padded(record(b"ZKMINER_PRIVATE_KE", true)),
            name
        ));
        // Single bytes read as UTF-16, or the other way round, are another name.
        assert!(!value_record_named(
            &padded(record(&utf16(name), true)),
            name
        ));
        assert!(!value_record_named(
            &padded(record(name.as_bytes(), false)),
            name
        ));
        assert!(!value_record_named(b"setx ZKMINER_PRIVATE_KEY 0x", name));
        let whole = record(name.as_bytes(), true);
        assert!(
            !value_record_named(&whole[..whole.len() - 1], name),
            "cut short"
        );
        assert!(!value_record_named(&whole, ""));
    }

    /// A record across two reads of a hive is seen whole, and one after a long stretch of other
    /// bytes is found; a file without it is not.
    #[test]
    fn a_value_record_across_two_reads_is_found() {
        let dir = tempfile::tempdir().unwrap();
        let mut record = b"vk".to_vec();
        record.extend(6u16.to_le_bytes());
        record.extend([0u8; 12]);
        record.extend(1u16.to_le_bytes());
        record.extend([0u8; 2]);
        record.extend(b"MY_KEY");
        let names = key_var_names(&["MY_KEY".into()]);
        for start in [
            HIVE_CHUNK - 3,
            HIVE_CHUNK - VALUE_HEADER,
            3 * HIVE_CHUNK + 1,
        ] {
            let file = dir.path().join(format!("hive-{start}"));
            let mut bytes = vec![0u8; start];
            bytes.extend(&record);
            bytes.extend([0u8; 100]);
            std::fs::write(&file, &bytes).unwrap();
            assert!(file_has_value_named(&file, &names).unwrap(), "at {start}");
        }
        let none = dir.path().join("none");
        std::fs::write(&none, vec![0u8; 2 * HIVE_CHUNK]).unwrap();
        assert!(!file_has_value_named(&none, &names).unwrap());
    }

    /// The default profile's hive, whose keys carry many security descriptors, as a real profile's
    /// do (`RegLoadAppKeyW` refuses it: error 1009), is checked, not called unchecked.
    #[test]
    fn a_real_profile_hive_is_checked() {
        let hive = Path::new(r"C:\Users\Default\NTUSER.DAT");
        if !hive.is_file() {
            return;
        }
        assert_eq!(hive_check(hive, &key_var_names(&[])), Content::Miss);
    }

    /// A hive made here (`RegLoadAppKeyW` makes one for a missing file), with and without the
    /// variable, read back as a snapshot's copy would be.
    #[test]
    fn a_hive_copy_is_checked_for_the_variable() {
        type Hkey = isize;
        const KEY_ALL_ACCESS: u32 = 0x000F_003F;
        const REG_SZ: u32 = 1;
        /// An open registry key, closed on drop (an application hive is unloaded with its last).
        struct Key(Hkey);
        impl Drop for Key {
            fn drop(&mut self) {
                // SAFETY: a key this test opened.
                unsafe { RegCloseKey(self.0) };
            }
        }
        #[link(name = "advapi32")]
        extern "system" {
            fn RegLoadAppKeyW(
                file: *const u16,
                key: *mut Hkey,
                access: u32,
                options: u32,
                reserved: u32,
            ) -> i32;
            fn RegCloseKey(key: Hkey) -> i32;
            fn RegCreateKeyExW(
                key: Hkey,
                sub_key: *const u16,
                reserved: u32,
                class: *const u16,
                options: u32,
                access: u32,
                security: *const c_void,
                out: *mut Hkey,
                disposition: *mut u32,
            ) -> i32;
            fn RegSetValueExW(
                key: Hkey,
                name: *const u16,
                reserved: u32,
                kind: u32,
                data: *const u8,
                length: u32,
            ) -> i32;
        }
        let dir = tempfile::tempdir().unwrap();
        let make = |file: &Path, var: Option<&str>| {
            let name = wide(file.as_os_str());
            let mut root: Hkey = 0;
            // SAFETY: test FFI on a hive file in a temporary directory.
            unsafe {
                assert_eq!(
                    RegLoadAppKeyW(name.as_ptr(), &mut root, KEY_ALL_ACCESS, 1, 0),
                    0
                );
                let root = Key(root);
                let mut env: Hkey = 0;
                let sub = wide(OsStr::new("Environment"));
                assert_eq!(
                    RegCreateKeyExW(
                        root.0,
                        sub.as_ptr(),
                        0,
                        std::ptr::null(),
                        0,
                        KEY_ALL_ACCESS,
                        std::ptr::null(),
                        &mut env,
                        std::ptr::null_mut()
                    ),
                    0
                );
                let env = Key(env);
                if let Some(var) = var {
                    let value = wide(OsStr::new(var));
                    let data = [b'x', 0, 0, 0];
                    assert_eq!(
                        RegSetValueExW(env.0, value.as_ptr(), 0, REG_SZ, data.as_ptr(), 4),
                        0
                    );
                }
            }
        };
        let (with, without) = (dir.path().join("with.dat"), dir.path().join("without.dat"));
        make(&with, Some("MY_KEY"));
        make(&without, Some("OTHER"));
        let names = key_var_names(&["MY_KEY".into()]);
        // The hives are let go when their keys close; retry briefly.
        let check = |hive: &Path| {
            for _ in 0..20 {
                match hive_check(hive, &names) {
                    Content::Unreadable(_) => {
                        std::thread::sleep(std::time::Duration::from_millis(50))
                    }
                    found => return found,
                }
            }
            hive_check(hive, &names)
        };
        assert_eq!(check(&with), Content::Hit);
        assert_eq!(check(&without), Content::Miss);
        assert!(matches!(
            hive_check(&dir.path().join("none.dat"), &names),
            Content::Unreadable(_)
        ));
        assert!(matches!(
            verdict(Kind::Hive, Label::Open, || check(&with)),
            Verdict::Exposed(why) if why.contains("a setx copy")
        ));
    }

    /// The label of a file made here, read the way a snapshot's copy is.
    #[test]
    fn a_copy_label_is_read_through_its_handle() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("plain");
        std::fs::write(&plain, "x").unwrap();
        assert_eq!(label_of(&plain), Label::Open);
        // A file made in a no-read-up directory inherits its label.
        let private = dir.path().join("private");
        crate::windows_sandbox::make_no_read_up_dir(&private).unwrap();
        let labelled = private.join("labelled");
        std::fs::write(&labelled, "x").unwrap();
        assert_eq!(label_of(&labelled), Label::NoReadUp);
        assert_eq!(label_of(&dir.path().join("none")), Label::Absent);
        assert_eq!(label_of(&dir.path().join("no").join("none")), Label::Absent);
    }

    /// Both entries to the Low workers' secret check consult the snapshots.
    #[test]
    fn the_secret_checks_look_at_snapshots() {
        let source = include_str!("windows_sandbox.rs");
        let body = |start: &str| {
            let at = source.find(start).unwrap();
            let end = source[at..].find("\n}\n").unwrap();
            &source[at..at + end]
        };
        for function in ["pub fn protect_secrets(", "fn secrets_labelled("] {
            assert!(
                body(function).contains("crate::windows_snapshots::protect("),
                "{function}"
            );
        }
    }
}
