use alloy::signers::local::PrivateKeySigner;
use anyhow::{bail, Context, Result};
/// Re-exported for the secrets callers hold (`zkminer init --import-env-key`).
pub use zeroize::Zeroizing;

use crate::config::WalletConfig;

/// Load a private key signer based on the wallet configuration.
/// The key's own text as a search looks for it: `0x` and 64 hex digits, and the hex alone
/// (lowercase; a search ignores case), in memory zeroed afterwards. `None` when the key cannot be
/// loaded. For a file the miner reads to tell whether the key was pasted into it.
pub fn key_texts(config: &WalletConfig) -> Option<Zeroizing<Vec<String>>> {
    let signer = load_signer(config).ok()?;
    let hex = Zeroizing::new(alloy::hex::encode(signer.to_bytes()));
    Some(Zeroizing::new(vec![
        format!("0x{}", hex.as_str()),
        hex.to_string(),
    ]))
}

pub fn load_signer(config: &WalletConfig) -> Result<PrivateKeySigner> {
    match config.key_source.as_str() {
        "env" => load_from_env(&config.key_env_var),
        "file" => load_from_file(config.key_file_path.as_deref()),
        "keystore" => {
            bail!(
                "Keystore loading not yet supported. Use key_source = \"env\" or \"file\" instead."
            );
        }
        other => bail!(
            "Unknown key_source: '{}'. Use 'env', 'file', or 'keystore'",
            other
        ),
    }
}

/// The key variable's name when the configuration names none (`key_env_var`'s default).
pub const DEFAULT_KEY_ENV_VAR: &str = "ZKMINER_PRIVATE_KEY";

/// Every name the key may be given, or have been given, as in the environment: the configured
/// `key_env_var`, the one `zkminer init --import-env-key` copied it from (`imported_key_env_var`),
/// and the default, whatever the key source (a copy of the variable outlives a move of the key to a
/// file). Each once, compared without case, as Windows compares variables' names.
pub fn key_env_names(wallet: &WalletConfig) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for name in [
        Some(wallet.key_env_var.as_str()),
        wallet.imported_key_env_var.as_deref(),
        Some(DEFAULT_KEY_ENV_VAR),
    ]
    .into_iter()
    .flatten()
    .map(str::trim)
    .filter(|n| !n.is_empty() && !n.contains('=') && !n.contains('\0'))
    {
        if !names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
            names.push(name.to_string());
        }
    }
    names
}

/// The name of the variable an `env` key is read from, if the key comes from one.
fn env_key_name(wallet: &WalletConfig) -> Option<&str> {
    (wallet.key_source == "env").then_some(wallet.key_env_var.as_str())
}

/// What [`take_key_env`] took out of this process's environment for [`load_signer`]: the variable
/// an `env` key is read from, and its value (`None`: it was not Unicode), in memory zeroed on drop.
type TakenKey = (String, Option<Zeroizing<String>>);
static TAKEN_KEY: std::sync::Mutex<Option<TakenKey>> = std::sync::Mutex::new(None);

/// At the start of every command that starts another process (a worker, a probe, `nvidia-smi`,
/// PowerShell), before it starts one: take every name of [`key_env_names`] out of this process's
/// environment ([`scrub_env_var`]), so that no process it starts inherits a copy of the key, whatever
/// the variable is named and whatever the key source. The value of the one an `env` key is read
/// from is kept here, in memory zeroed on drop, for [`load_signer`]. The names that were set besides
/// that one (a copy left from before the key moved to a key file): for the caller to say so.
pub fn take_key_env(wallet: &WalletConfig) -> Vec<String> {
    let read_from = env_key_name(wallet);
    let mut left = Vec::new();
    for name in key_env_names(wallet) {
        let present = std::env::var_os(&name).is_some();
        if read_from.is_some_and(|r| r.eq_ignore_ascii_case(&name)) {
            // A second call finds the variable gone and keeps what the first took.
            match std::env::var(&name) {
                Ok(value) => set_taken(&name, Some(Zeroizing::new(value))),
                Err(std::env::VarError::NotUnicode(_)) => set_taken(&name, None),
                Err(std::env::VarError::NotPresent) => {}
            }
        } else if present {
            left.push(name.clone());
        }
        if present {
            scrub_env_var(&name);
        }
    }
    left
}

/// Drop what [`take_key_env`] kept (zeroed): for a command that reads no key.
pub fn forget_taken_key() {
    *TAKEN_KEY.lock().unwrap_or_else(|p| p.into_inner()) = None;
}

fn set_taken(name: &str, value: Option<Zeroizing<String>>) {
    *TAKEN_KEY.lock().unwrap_or_else(|p| p.into_inner()) = Some((name.to_string(), value));
}

/// What [`take_key_env`] took for the variable `name`: `None` if it took nothing of that name, else
/// its value (`None` inside: not Unicode).
fn taken_key_env(name: &str) -> Option<Option<Zeroizing<String>>> {
    let taken = TAKEN_KEY.lock().unwrap_or_else(|p| p.into_inner());
    let (taken_name, value) = taken.as_ref()?;
    taken_name.eq_ignore_ascii_case(name).then(|| value.clone())
}

fn load_from_env(env_var: &str) -> Result<PrivateKeySigner> {
    // Taken out of this process's environment at the command's start (`take_key_env`).
    if let Some(taken) = taken_key_env(env_var) {
        let Some(key_hex) = taken else {
            bail!("Environment variable '{env_var}' is not valid Unicode (its value is not shown)")
        };
        return parse_private_key(&key_hex);
    }
    // Not `with_context` on `env::var`'s error: `VarError::NotUnicode` displays the value, which
    // would put the key in the error a caller prints.
    let key_hex = Zeroizing::new(match std::env::var(env_var) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => bail!("Environment variable '{env_var}' not set"),
        Err(std::env::VarError::NotUnicode(_)) => {
            scrub_env_var(env_var);
            bail!("Environment variable '{env_var}' is not valid Unicode (its value is not shown)")
        }
    });

    // Remove the key from THIS process's environment the moment it is read, so no child we
    // later spawn (prover workers, the SP1 gpu-server) can inherit it — whatever the variable
    // is named — and its bytes leave the process image. This covers a non-standard
    // `key_env_var`; the worker-side secret-name filter (`is_secret_env_name`) remains as a
    // second layer.
    scrub_env_var(env_var);

    parse_private_key(&key_hex)
}

/// Zero an environment variable's value bytes in place, then unset it.
///
/// `std::env::remove_var` only drops the variable from `environ[]`: on Linux its `NAME=VALUE` bytes
/// stay in the process image, readable through `/proc/<pid>/environ` by any process of the same
/// user for the life of the process, and in a core dump. A private key read from the environment
/// must not stay there, so its value bytes are overwritten first.
///
/// Windows is the same through another path: `remove_var` clears the process's environment block,
/// but the C runtime keeps its own narrow copy of the environment, made at startup from that block,
/// which `remove_var` (`SetEnvironmentVariableW`) never touches. That copy kept the key for the life
/// of the process, readable by any process of the same user and in a crash dump; the runtime's
/// `getenv` points into it, so it is zeroed the same way.
///
/// The bytes are the C library's own string for the variable, which it never frees (the
/// exec-time environment, or a copy only a later `set_var` of this same variable would replace;
/// on Windows, a later `_putenv` of it), so writing them is memory-safe from any thread. The only
/// race is with a concurrent read of this variable, which may see part of the value zeroed. Only
/// the first entry for the name is zeroed; an environment that repeats a name is not one a shell
/// or service manager produces.
pub fn scrub_env_var(name: &str) {
    #[cfg(any(unix, windows))]
    {
        if let Ok(c_name) = std::ffi::CString::new(name) {
            // SAFETY: `getenv` returns null or a pointer to the value of the variable's
            // NUL-terminated `NAME=VALUE` string; only bytes up to that NUL are written, and the
            // string is not freed (see above).
            unsafe {
                let mut value = c_getenv(c_name.as_ptr());
                while !value.is_null() && *value != 0 {
                    *value = 0;
                    value = value.add(1);
                }
            }
        }
    }
    std::env::remove_var(name);
}

/// The C library's `getenv`: libc's on unix, the Universal C Runtime's on Windows (which every
/// MSVC-target Rust program links).
///
/// # Safety
/// `name` is a NUL-terminated string.
#[cfg(unix)]
unsafe fn c_getenv(name: *const std::ffi::c_char) -> *mut std::ffi::c_char {
    libc::getenv(name)
}

#[cfg(windows)]
unsafe fn c_getenv(name: *const std::ffi::c_char) -> *mut std::ffi::c_char {
    extern "C" {
        fn getenv(name: *const std::ffi::c_char) -> *mut std::ffi::c_char;
    }
    getenv(name)
}

fn load_from_file(path: Option<&str>) -> Result<PrivateKeySigner> {
    let path = path.context("key_file_path not set in config")?;

    // Check file permissions on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = std::fs::metadata(path)
            .with_context(|| format!("Failed to read metadata for key file: {}", path))?;
        let mode = metadata.permissions().mode() & 0o777;
        // Owner-only (0600, or 0400 as systemd's `LoadCredential=` leaves it): anything for the
        // group or others is too much.
        if mode & 0o077 != 0 {
            tracing::warn!(
                "Key file {} has permissions {:04o} — should be 0600. \
                 Fix with: chmod 600 {}",
                path,
                mode,
                path,
            );
        }
    }
    // The same check on Windows, where only `generate` and `import` read the ACL: a key file whose
    // ACL lets other users read it (or inherits a folder's that does) loaded without a word.
    #[cfg(windows)]
    if let Some((problems, fix)) = windows_key_acl_problems(std::path::Path::new(path)) {
        tracing::warn!(
            "Key file {path} is not private to this user ({}). Fix with, as its owner or an \
             administrator, in cmd or PowerShell: `{fix}`",
            problems.join("; "),
        );
    }

    let content = Zeroizing::new(
        std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read key file: {}", path))?,
    );

    parse_private_key(content.trim())
}

fn parse_private_key(key_hex: &str) -> Result<PrivateKeySigner> {
    let key_hex = key_hex.trim().strip_prefix("0x").unwrap_or(key_hex.trim());

    let signer: PrivateKeySigner = key_hex.parse().context("Failed to parse private key hex")?;

    Ok(signer)
}

/// What [`generate_key_file`] or [`import_key_file`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFile {
    /// A fresh key was written.
    Created(alloy::primitives::Address),
    /// A key file was already there, so it was kept: a key is never overwritten.
    Kept(alloy::primitives::Address),
    /// A key given to [`import_key_file`] was written.
    Imported(alloy::primitives::Address),
}

impl KeyFile {
    pub fn address(self) -> alloy::primitives::Address {
        match self {
            KeyFile::Created(a) | KeyFile::Kept(a) | KeyFile::Imported(a) => a,
        }
    }
}

/// Generate a private key into `path` (hex, readable by this user only), or keep the key already
/// there — the funds behind an existing key would be lost with it, so it is never replaced.
///
/// The file is created exclusively (an existing file is never truncated), already private: on unix
/// mode 0600; on Windows with a protected ACL of its owner and SYSTEM only and a label that keeps
/// Low-integrity processes from reading it, set by the call that creates it, and opened unshared
/// until the key is written. (Restricting it after creation left a window in which, in a folder
/// outside the profile such as `C:\zkminer`, any local user could open it for reading, or rename it
/// away and plant their own; and a restore point taken before the miner first labelled it kept a
/// copy Low processes can read.) A write that fails part-way removes the file it created. An
/// existing key is kept only if no one else can read or write it ([`check_private`]).
pub fn generate_key_file(path: &std::path::Path) -> Result<KeyFile> {
    if path.exists() {
        return Ok(KeyFile::Kept(kept_key_address(path)?));
    }
    let signer = PrivateKeySigner::random();
    write_new_key(path, &signer)?;
    Ok(KeyFile::Created(signer.address()))
}

/// Write the private key `secret` (hex, with or without `0x`) into a new key file at `path`,
/// created as [`generate_key_file`] creates one, and read it back. A key file already at `path` is
/// never replaced: one holding the same key is kept ([`KeyFile::Kept`]); one holding another key
/// is refused, with both addresses. The secret is never logged or put in an error.
pub fn import_key_file(path: &std::path::Path, secret: &str) -> Result<KeyFile> {
    let signer = parse_private_key(secret)
        .map_err(|_| anyhow::anyhow!("the value given is not a private key (64 hex digits)"))?;
    if path.exists() {
        let there = kept_key_address(path)?;
        if there != signer.address() {
            bail!(
                "{} already holds the key of {there:?}, not of {:?}, the key being imported: it \
                 is never replaced. Move it aside first if you mean to (its stake and payouts stay \
                 with {there:?})",
                path.display(),
                signer.address()
            );
        }
        return Ok(KeyFile::Kept(there));
    }
    write_new_key(path, &signer)?;
    // Read back: what the miner will load must be the key given.
    let loaded = load_from_file(Some(&path.to_string_lossy()))?;
    if loaded.address() != signer.address() {
        let _ = std::fs::remove_file(path);
        bail!("{} did not read back as the key written", path.display());
    }
    Ok(KeyFile::Imported(signer.address()))
}

/// The address of the private key `secret` (hex, with or without `0x`); an error that does not
/// echo it when it is not one.
pub fn address_of_key(secret: &str) -> Result<alloy::primitives::Address> {
    parse_private_key(secret)
        .map(|s| s.address())
        .map_err(|_| anyhow::anyhow!("the value given is not a private key (64 hex digits)"))
}

/// The address of the existing key file at `path`, if it may be used ([`check_private`]).
fn kept_key_address(path: &std::path::Path) -> Result<alloy::primitives::Address> {
    check_private(path)?;
    let signer = load_from_file(Some(&path.to_string_lossy()))
        .with_context(|| format!("{} exists but is not a usable key file", path.display()))?;
    Ok(signer.address())
}

/// Write `signer`'s key into the new file `path` ([`create_private`]), removing it again on a
/// failure part-way.
fn write_new_key(path: &std::path::Path, signer: &PrivateKeySigner) -> Result<()> {
    use std::io::Write;
    // Private from birth on Windows ([`create_private_dirs`]): no other account may rename the key's
    // folder away and put a key of its own there.
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        create_private_dirs(dir).with_context(|| format!("Failed to create {}", dir.display()))?;
    }
    let mut hex = Zeroizing::new(String::with_capacity(67));
    hex.push_str("0x");
    hex.push_str(&Zeroizing::new(alloy::hex::encode(signer.to_bytes())));
    hex.push('\n');
    let mut file = create_private(path)
        .with_context(|| format!("Failed to create key file {}", path.display()))?;
    // From here the file is ours: remove it on any failure rather than leave a partial key that
    // every later run would refuse.
    let written = file
        .write_all(hex.as_bytes())
        .and_then(|()| file.sync_all())
        .with_context(|| format!("Failed to write key file {}", path.display()));
    if let Err(e) = written {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(())
}

/// Refuse to use an existing key file others could read or replace: on unix any group/other bits;
/// on Windows an owner other than this user or Administrators, a DACL that inherits, or one that
/// grants anyone but this user, SYSTEM and Administrators (a file someone else put beside the
/// config is not adopted as the key).
fn check_private(path: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .with_context(|| format!("Failed to read metadata for {}", path.display()))?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "{} is readable or writable by other users (mode {mode:04o}), so it is not used as \
                 the key. If it is yours: chmod 600 {}",
                path.display(),
                path.display()
            );
        }
    }
    #[cfg(windows)]
    {
        let user = current_user_sid().context("cannot read this process's user")?;
        let view = win_security::acl_view_of(path)
            .with_context(|| format!("cannot read the owner and ACL of {}", path.display()))?;
        let problems = key_acl_problems(&view, &user);
        if !problems.is_empty() {
            bail!(
                "{} is not private to this user ({}), so it is not used as the key. If this key \
                 is yours, as its owner or an administrator, in cmd or PowerShell, run `{}` \
                 (Administrators as its owner is accepted when the ACL is otherwise clean); if \
                 you did not put it there, do not use it",
                path.display(),
                problems.join("; "),
                private_key_file_fix(&view, &user, path)
            );
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = path;
    Ok(())
}

/// Whether a file this user made with [`create_private`] (a request another `zkminer` left for the
/// miner) is still private to this user, by the key file's rule: unix, no group or other bits;
/// Windows, owned by this user (or Administrators) with a DACL that inherits nothing and grants no
/// one else. `Err` says what is wrong, or that it could not be read.
pub fn ensure_private_file(path: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .with_context(|| format!("Failed to read metadata for {}", path.display()))?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "{} is readable or writable by other users (mode {mode:04o})",
                path.display()
            );
        }
    }
    #[cfg(windows)]
    {
        let user = current_user_sid().context("cannot read this process's user")?;
        let view = win_security::acl_view_of(path)
            .with_context(|| format!("cannot read the owner and ACL of {}", path.display()))?;
        let problems = key_acl_problems(&view, &user);
        if !problems.is_empty() {
            bail!(
                "{} is not private to this user ({})",
                path.display(),
                problems.join("; ")
            );
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = path;
    Ok(())
}

/// Windows: what makes the key file at `path` not private to this user (`key_acl_problems`), with
/// the commands that make it so ([`private_key_file_fix`]), or `None` when nothing does or its ACL
/// cannot be read (reading the key then reports the error).
#[cfg(windows)]
fn windows_key_acl_problems(path: &std::path::Path) -> Option<(Vec<String>, String)> {
    let user = current_user_sid().ok()?;
    let view = win_security::acl_view_of(path).ok()?;
    let problems = key_acl_problems(&view, &user);
    (!problems.is_empty()).then(|| {
        let fix = private_key_file_fix(&view, &user, path);
        (problems, fix)
    })
}

/// A key file other accounts of this PC may open: who, and the commands that take it from them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFileExposure {
    /// [`key_acl_problems`]' reasons, joined.
    pub why: String,
    /// [`private_key_file_fix`]'s commands.
    pub fix: String,
}

/// Windows: who besides this user, SYSTEM and Administrators may open the key file at `path`
/// (owner and DACL: [`key_file_exposure`]), or `None` when no one may, or its owner and DACL cannot
/// be read (reading the key then reports the error). The label the miner sets on the file keeps
/// only this user's Low-integrity processes out; another account's access is the DACL's.
#[cfg(windows)]
pub fn windows_key_file_exposure(path: &std::path::Path) -> Option<KeyFileExposure> {
    let user = current_user_sid().ok()?;
    let view = win_security::acl_view_of(path).ok()?;
    key_file_exposure(&view, &user, path)
}

/// Windows, a `file` key: the start-up page (`KEY-FILE-READABLE`, as Linux pages a key file other
/// users may read) when other accounts of this PC may open the key file
/// ([`windows_key_file_exposure`]). Not a refusal: the key is loaded already, and refusing would
/// only leave held locks undriven.
#[cfg(windows)]
pub fn key_file_readable_page(wallet: &WalletConfig) -> Option<String> {
    let path = wallet
        .key_file_path
        .as_deref()
        .filter(|_| wallet.key_source == "file")?;
    key_file_readable_page_at(std::path::Path::new(path))
}

/// [`key_file_readable_page`] for the key file at `path`.
#[cfg(windows)]
pub fn key_file_readable_page_at(path: &std::path::Path) -> Option<String> {
    let exposure = windows_key_file_exposure(path)?;
    Some(key_file_readable_text(&path.to_string_lossy(), &exposure))
}

/// The text of [`key_file_readable_page`].
#[cfg(any(windows, test))]
fn key_file_readable_text(path: &str, exposure: &KeyFileExposure) -> String {
    format!(
        "PAGE: KEY-FILE-READABLE {path} ({}) holds the signing key: other accounts of this PC \
         could read or change it (its label keeps out only this user's Low-integrity workers). As \
         its owner or an administrator, in cmd or PowerShell, run `{}`; and if another account \
         could read it, consider the key exposed and rotate it",
        exposure.why, exposure.fix
    )
}

/// Windows, read only: who besides this user, SYSTEM and Administrators may open the file at
/// `path` that holds secrets the miner reads (its config), by the key file's rule
/// ([`key_file_exposure`], AppContainers included), with the `icacls` commands; `None` when no one
/// may. `Err` when its owner and DACL cannot be read (it may well be open).
#[cfg(windows)]
pub fn secret_file_exposure(
    path: &std::path::Path,
) -> std::result::Result<Option<KeyFileExposure>, String> {
    let user = current_user_sid().map_err(|e| format!("this account could not be read ({e})"))?;
    let view = win_security::acl_view_of(path).map_err(|e| {
        format!(
            "the owner and ACL of {} could not be read ({e})",
            path.display()
        )
    })?;
    Ok(key_file_exposure(&view, &user, path))
}

/// Windows: the AppContainer SIDs the DACL of `path` grants ([`appcontainer_sids`]); empty for a
/// missing file. `Err` when it cannot be read.
#[cfg(windows)]
pub fn appcontainer_grants(path: &std::path::Path) -> std::result::Result<Vec<String>, String> {
    match path.try_exists() {
        Ok(false) => return Ok(Vec::new()),
        Ok(true) => {}
        Err(e) => return Err(format!("{} could not be examined ({e})", path.display())),
    }
    let view = win_security::acl_view_of(path)
        .map_err(|e| format!("the ACL of {} could not be read ({e})", path.display()))?;
    Ok(appcontainer_sids(&view))
}

/// The AppContainer and capability SIDs (`S-1-15-...`) `view`'s DACL allows anything, each once:
/// an entry that applies to the object (not inherit-only), not a deny.
#[cfg(any(windows, test))]
fn appcontainer_sids(view: &AclView) -> Vec<String> {
    const INHERIT_ONLY_ACE: u8 = 0x8;
    let mut sids: Vec<String> = Vec::new();
    for ace in view.dacl.iter().flat_map(|d| &d.entries) {
        if ace.flags & INHERIT_ONLY_ACE != 0 || denies(ace.kind) {
            continue;
        }
        if let Some(sid) = ace.sid.as_deref().filter(|s| s.starts_with("S-1-15-")) {
            if !sids.iter().any(|s| s == sid) {
                sids.push(sid.to_string());
            }
        }
    }
    sids
}

/// Windows: take back what the DACL of the miner's own secret `path` (the key file, `.env`, the
/// journal) grants an AppContainer: an older build granted the witness broker's capability a
/// broker `key_file` that named one of them, and an AppContainer reads a file its DACL grants
/// through the label the miner sets. One this account owns gets the DACL a private file is made
/// with (this account and SYSTEM), read back: `Ok(the SIDs taken back)`, empty when there were
/// none. `Err`, with the command, when another account owns it or it does not take.
#[cfg(windows)]
pub fn take_back_appcontainer_grants(
    path: &std::path::Path,
) -> std::result::Result<Vec<String>, String> {
    let granted = appcontainer_grants(path)?;
    if granted.is_empty() {
        return Ok(granted);
    }
    let user = current_user_sid().map_err(|e| format!("this account could not be read ({e})"))?;
    let refusal = |why: String| {
        format!(
            "{} grants AppContainers ({}), which read it whatever its label, the witness \
             sandboxes among them: {why}. As its owner or an administrator, in cmd or PowerShell, \
             run `icacls \"{}\" /inheritance:r /grant:r \"*{user}:F\" \"*{SYSTEM_SID}:F\"`",
            path.display(),
            granted.join(", "),
            path.display()
        )
    };
    let view = win_security::acl_view_of(path).map_err(|e| refusal(e.to_string()))?;
    if view.owner.as_deref() != Some(user.as_str()) {
        return Err(refusal("another account owns it".into()));
    }
    win_security::set_protected_dacl(path, &format!("D:P(A;;FA;;;{user})(A;;FA;;;SY)"))
        .map_err(|e| refusal(format!("this account could not change it ({e})")))?;
    match appcontainer_grants(path) {
        Ok(left) if left.is_empty() => Ok(granted),
        Ok(left) => Err(refusal(format!("{} still granted", left.join(", ")))),
        Err(e) => Err(refusal(e)),
    }
}

/// Windows, before a command starts a worker or a sandbox: the file at `path` that holds secrets
/// the miner reads (`what`, as the message names it: its config, whose RPC URLs may carry a
/// provider's key) private to this account by the key file's rule ([`key_file_exposure`]): no
/// entry for another account, a group (Users, Everyone) or an AppContainer (`ALL APPLICATION
/// PACKAGES`, a package or capability SID), which reads a file through the Medium label the miner
/// sets (measured). A file kept where every account may read (`C:\Program Files` gives Users and
/// every AppContainer reading to what is made below it) has such entries. One this account owns
/// is given the DACL a private file is made with ([`create_private`]: this account and SYSTEM),
/// read back: `Ok(what it had)`, empty when it was private already. `Err` with the `icacls`
/// commands when another account owns it (it is not this account's to change), the DACL does not
/// take, or its owner and DACL cannot be read.
#[cfg(windows)]
pub fn ensure_private_secret_file(
    path: &std::path::Path,
    what: &str,
) -> std::result::Result<Vec<String>, String> {
    let user = current_user_sid().map_err(|e| format!("this account could not be read ({e})"))?;
    let read = || {
        win_security::acl_view_of(path).map_err(|e| {
            format!(
                "the owner and ACL of {what} {} could not be read ({e})",
                path.display()
            )
        })
    };
    let view = read()?;
    let Some(before) = key_file_exposure(&view, &user, path) else {
        return Ok(Vec::new());
    };
    let refusal = |exposure: &KeyFileExposure| {
        format!(
            "{what} {} can be opened by others ({}): other accounts of this PC, and AppContainers \
             (the witness sandboxes among them), which read it whatever its label. As its owner or \
             an administrator, in cmd or PowerShell, run `{}`",
            path.display(),
            exposure.why,
            exposure.fix
        )
    };
    if view.owner.as_deref() != Some(user.as_str()) {
        return Err(refusal(&before));
    }
    if let Err(e) =
        win_security::set_protected_dacl(path, &format!("D:P(A;;FA;;;{user})(A;;FA;;;SY)"))
    {
        return Err(format!(
            "{} (this account could not change it: {e})",
            refusal(&before)
        ));
    }
    match key_file_exposure(&read()?, &user, path) {
        None => Ok(vec![before.why]),
        Some(after) => Err(refusal(&after)),
    }
}

/// Windows: the owner of the file at `path`, as a SID string, for a report.
#[cfg(windows)]
pub fn file_owner_sid(path: &std::path::Path) -> Option<String> {
    let sddl = win_security::sddl(path, win_security::OWNER).ok()?;
    let owner = sddl_sections(&sddl).owner?;
    Some(win_security::resolve_alias(owner))
}

/// SYSTEM and BUILTIN\Administrators: who a kept key file's DACL may grant, besides the user.
#[cfg(any(windows, test))]
const SYSTEM_SID: &str = "S-1-5-18";
#[cfg(any(windows, test))]
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";

/// The parts of an SDDL string: the owner SID, the DACL's flags (`P`, `AI`…) and ACE strings, and
/// the SACL's ACE strings (`None`/empty for a part not there).
#[cfg(any(windows, test))]
#[derive(Debug, Default, PartialEq, Eq)]
struct SddlSections<'a> {
    owner: Option<&'a str>,
    dacl: Option<(&'a str, Vec<&'a str>)>,
    #[cfg_attr(not(test), allow(dead_code))]
    sacl: Vec<&'a str>,
}

#[cfg(any(windows, test))]
fn sddl_sections(sddl: &str) -> SddlSections<'_> {
    // Section starts (`O:`, `G:`, `D:`, `S:`) outside parentheses.
    let bytes = sddl.as_bytes();
    let mut starts = Vec::new();
    let mut depth = 0i32;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => depth -= 1,
            b'O' | b'G' | b'D' | b'S' if depth == 0 && bytes.get(i + 1) == Some(&b':') => {
                starts.push((b, i))
            }
            _ => {}
        }
    }
    let mut out = SddlSections::default();
    for (n, &(kind, at)) in starts.iter().enumerate() {
        let end = starts.get(n + 1).map_or(sddl.len(), |&(_, e)| e);
        let body = &sddl[at + 2..end];
        let flags_end = body.find('(').unwrap_or(body.len());
        let aces: Vec<&str> = body[flags_end..]
            .split(')')
            .filter_map(|a| a.strip_prefix('('))
            .collect();
        match kind {
            b'O' => out.owner = Some(body),
            b'D' => out.dacl = Some((&body[..flags_end], aces)),
            b'S' => out.sacl = aces,
            _ => {}
        }
    }
    out
}

/// An owner and DACL as the key file checks judge them, read from a security descriptor's binary
/// form ([`acl_view`]), never from its SDDL text: a conditional entry's string literal is free text
/// there, and one holding `))O:<sid>D:P(...)` read as a second owner and DACL that replaced the
/// real ones (measured: a file another account owns, with Everyone: Full control, passed).
#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct AclView {
    owner: Option<String>,
    /// `None`: no DACL at all, so anyone may open the file.
    dacl: Option<DaclView>,
}

#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct DaclView {
    /// `SE_DACL_PROTECTED`: nothing inherited from the folder.
    protected: bool,
    entries: Vec<AceView>,
}

#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct AceView {
    /// `ACCESS_ALLOWED_ACE_TYPE` (0), `ACCESS_DENIED_ACE_TYPE` (1), and so on.
    kind: u8,
    /// `INHERIT_ONLY_ACE` (0x8), `INHERITED_ACE` (0x10), ...
    flags: u8,
    mask: u32,
    /// `None` for a type whose SID this does not read.
    sid: Option<String>,
}

/// `S-1-…` for the binary SID at the start of `sid`, or `None` if it is not one.
#[cfg(any(windows, test))]
fn binary_sid(sid: &[u8]) -> Option<String> {
    let count = usize::from(*sid.get(1)?);
    if sid.first() != Some(&1) || sid.len() < 8 + 4 * count {
        return None;
    }
    let authority = sid[2..8].iter().fold(0u64, |a, b| (a << 8) | u64::from(*b));
    let mut text = format!("S-1-{authority}");
    for i in 0..count {
        let at = 8 + 4 * i;
        let sub = u32::from_le_bytes(sid[at..at + 4].try_into().ok()?);
        text.push_str(&format!("-{sub}"));
    }
    Some(text)
}

/// [`AclView`] from the self-relative security descriptor `descriptor` (its owner and DACL);
/// `Err` for one that does not read as such.
#[cfg(any(windows, test))]
fn acl_view(descriptor: &[u8]) -> Result<AclView, &'static str> {
    const SE_DACL_PRESENT: u16 = 0x4;
    const SE_DACL_PROTECTED: u16 = 0x1000;
    const SE_SELF_RELATIVE: u16 = 0x8000;
    let u16_at = |b: &[u8], at: usize| b.get(at..at + 2).map(|s| u16::from_le_bytes([s[0], s[1]]));
    let u32_at = |b: &[u8], at: usize| {
        b.get(at..at + 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    };
    let control = u16_at(descriptor, 2).ok_or("too short")?;
    if control & SE_SELF_RELATIVE == 0 {
        return Err("not self-relative");
    }
    let owner_at = u32_at(descriptor, 4).ok_or("too short")? as usize;
    let owner = match owner_at {
        0 => None,
        at => Some(
            binary_sid(descriptor.get(at..).ok_or("owner out of bounds")?).ok_or("a bad owner")?,
        ),
    };
    let dacl_at = u32_at(descriptor, 16).ok_or("too short")? as usize;
    if control & SE_DACL_PRESENT == 0 || dacl_at == 0 {
        return Ok(AclView { owner, dacl: None });
    }
    let acl = descriptor.get(dacl_at..).ok_or("DACL out of bounds")?;
    let count = u16_at(acl, 4).ok_or("DACL too short")?;
    let mut entries = Vec::new();
    let mut at = 8;
    for _ in 0..count {
        let kind = *acl.get(at).ok_or("an entry out of bounds")?;
        let flags = *acl.get(at + 1).ok_or("an entry out of bounds")?;
        let size = usize::from(u16_at(acl, at + 2).ok_or("an entry out of bounds")?);
        if size < 8 || at + size > acl.len() {
            return Err("an entry out of bounds");
        }
        let ace = &acl[at..at + size];
        let mask = u32_at(ace, 4).ok_or("an entry too short")?;
        // Where the SID starts: after the mask, or for an object entry after its flags and the
        // GUIDs those say it carries.
        let sid_at = match kind {
            0 | 1 | 9 | 10 => Some(8),
            5 | 6 | 11 | 12 => u32_at(ace, 8)
                .map(|f| 12 + 16 * usize::from(f & 1 != 0) + 16 * usize::from(f & 2 != 0)),
            _ => None,
        };
        let sid = sid_at.and_then(|s| ace.get(s..)).and_then(binary_sid);
        entries.push(AceView {
            kind,
            flags,
            mask,
            sid,
        });
        at += size;
    }
    Ok(AclView {
        owner,
        dacl: Some(DaclView {
            protected: control & SE_DACL_PROTECTED != 0,
            entries,
        }),
    })
}

/// Whether `kind` is a deny entry (plain, object, callback or callback object).
#[cfg(any(windows, test))]
fn denies(kind: u8) -> bool {
    matches!(kind, 1 | 6 | 10 | 12)
}

/// What makes a key file with the owner and DACL `view` not private to the user `user` (a SID
/// string): an owner other than the user or Administrators, no DACL or one that inherits, or an
/// entry that grants anyone but the user, SYSTEM and Administrators, or of a kind other than a
/// plain allow (a callback or object entry, one this cannot read). Deny entries and inherit-only
/// entries (which do not apply to a file) are fine.
#[cfg(any(windows, test))]
fn key_acl_problems(view: &AclView, user: &str) -> Vec<String> {
    const INHERIT_ONLY_ACE: u8 = 0x8;
    let mut problems = Vec::new();
    let allowed = |sid: &str| sid == user || sid == SYSTEM_SID || sid == ADMINISTRATORS_SID;
    match view.owner.as_deref() {
        Some(o) if o == user || o == ADMINISTRATORS_SID => {}
        Some(o) => problems.push(format!("owned by {}", account_of(o))),
        None => problems.push("its owner could not be read".to_string()),
    }
    match &view.dacl {
        None => problems.push("it has no ACL: anyone may open it".to_string()),
        Some(dacl) => {
            if !dacl.protected {
                problems.push(ACL_INHERITS.to_string());
            }
            for ace in &dacl.entries {
                if ace.flags & INHERIT_ONLY_ACE != 0 || denies(ace.kind) {
                    continue;
                }
                match ace.sid.as_deref() {
                    Some(sid) if ace.kind == 0 && allowed(sid) => {}
                    Some(sid) => problems.push(format!(
                        "an entry ({}, rights {:#x}) for {}",
                        ace_kind_name(ace.kind),
                        ace.mask,
                        account_of(sid)
                    )),
                    None => problems.push(format!(
                        "an entry it does not understand (type {}, rights {:#x})",
                        ace.kind, ace.mask
                    )),
                }
            }
        }
    }
    problems
}

/// An entry kind as an operator reads it.
#[cfg(any(windows, test))]
fn ace_kind_name(kind: u8) -> &'static str {
    match kind {
        0 => "allowed",
        5 => "allowed for an object type",
        9 => "allowed on a condition",
        11 => "allowed on a condition for an object type",
        _ => "of another kind",
    }
}

/// [`key_acl_problems`]' reason for a DACL that is not protected. On its own it lets no one else in
/// (what is inherited is listed entry by entry), only a later change of the folder's ACL.
#[cfg(any(windows, test))]
const ACL_INHERITS: &str = "its ACL inherits from the folder";

/// `sid` with the name of the groups a folder's ACL usually lets in (Everyone, Authenticated
/// Users, Users...), as an operator reads it; another SID as it is.
#[cfg(any(windows, test))]
fn account_of(sid: &str) -> String {
    let name = match sid {
        "S-1-1-0" => "Everyone",
        "S-1-5-11" => "Authenticated Users",
        "S-1-5-32-545" => "Users",
        "S-1-5-4" => "INTERACTIVE",
        "S-1-5-32-546" => "Guests",
        "S-1-5-7" => "ANONYMOUS LOGON",
        "S-1-3-4" => "OWNER RIGHTS",
        "S-1-15-2-1" => "ALL APPLICATION PACKAGES: every AppContainer",
        "S-1-15-2-2" => "ALL RESTRICTED APPLICATION PACKAGES",
        _ if sid.starts_with("S-1-15-2-") => "an AppContainer",
        _ if sid.starts_with("S-1-15-3-") => "an AppContainer capability",
        _ => return sid.to_string(),
    };
    format!("{sid} ({name})")
}

/// Who besides the user `user` (a SID string), SYSTEM and Administrators may open a key file at
/// `path` whose owner and DACL are `sddl`: [`key_acl_problems`] without [`ACL_INHERITS`], with the
/// commands that take it from them ([`private_key_file_fix`]); `None` when no one may.
#[cfg(any(windows, test))]
fn key_file_exposure(
    view: &AclView,
    user: &str,
    path: &std::path::Path,
) -> Option<KeyFileExposure> {
    let why: Vec<String> = key_acl_problems(view, user)
        .into_iter()
        .filter(|p| p != ACL_INHERITS)
        .collect();
    (!why.is_empty()).then(|| KeyFileExposure {
        why: why.join("; "),
        fix: private_key_file_fix(view, user, path),
    })
}

/// The `icacls` commands that leave the key file at `path` (owner and DACL `view`) to the user
/// `user` and SYSTEM, as [`create_private`] makes one: the user as its owner if it is someone
/// else's, then no inherited entry, full access for the two, and every other account's entry of the
/// file's own removed (`/inheritance:r` takes away only the inherited ones; measured). Accounts by
/// SID (`*S-1-...`) and every argument quoted, so each command works as typed in cmd and in
/// PowerShell (which expands no `%USERNAME%`, and reads `(R,WO)` unquoted as an expression). Two
/// are joined by `` `, then ` ``: every text that gives the remedy quotes it whole in backticks,
/// so each command stands in backticks of its own and is pasted alone (one line with both hands
/// the second to the first as arguments).
#[cfg(any(windows, test))]
fn private_key_file_fix(view: &AclView, user: &str, path: &std::path::Path) -> String {
    const INHERITED_ACE: u8 = 0x10;
    let p = path.display();
    let mut lines = Vec::new();
    if view
        .owner
        .as_deref()
        .is_none_or(|o| o != user && o != ADMINISTRATORS_SID)
    {
        lines.push(format!("icacls \"{p}\" /setowner \"*{user}\""));
    }
    let mut set =
        format!("icacls \"{p}\" /inheritance:r /grant:r \"*{user}:F\" \"*{SYSTEM_SID}:F\"");
    let mut removed: Vec<&str> = Vec::new();
    for ace in view.dacl.iter().flat_map(|d| &d.entries) {
        let Some(sid) = ace.sid.as_deref() else {
            continue;
        };
        if ace.flags & INHERITED_ACE != 0 || denies(ace.kind) {
            continue;
        }
        if sid != user && sid != SYSTEM_SID && sid != ADMINISTRATORS_SID && !removed.contains(&sid)
        {
            set.push_str(&format!(" /remove:g \"*{sid}\""));
            removed.push(sid);
        }
    }
    lines.push(set);
    lines.join("`, then `")
}

/// Windows security descriptors as SDDL, for [`check_private`] and the tests.
#[cfg(windows)]
mod win_security {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    pub const OWNER: u32 = 0x1;
    pub const DACL: u32 = 0x4;
    #[cfg(test)]
    pub const LABEL: u32 = 0x10;
    const SE_FILE_OBJECT: i32 = 1;
    const SDDL_REVISION_1: u32 = 1;

    #[link(name = "advapi32")]
    extern "system" {
        fn GetNamedSecurityInfoW(
            name: *const u16,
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
            string: *mut *mut u16,
            length: *mut u32,
        ) -> i32;
        fn ConvertStringSidToSidW(string: *const u16, sid: *mut *mut c_void) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string: *mut *mut u16) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }

    /// A NUL-terminated wide string allocated by the system, as a `String`, and freed.
    ///
    /// # Safety
    /// `p` is a valid NUL-terminated string from a `LocalAlloc`.
    unsafe fn take(p: *mut u16) -> String {
        let len = (0..).take_while(|&i| *p.add(i) != 0).count();
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
        LocalFree(p.cast());
        s
    }

    /// The owner and DACL of the file `path` names (a link followed, as the key is read through it),
    /// read in their binary form ([`super::acl_view`]): the key file checks judge these, never SDDL
    /// text, which a conditional entry's string literal can fill with a second owner and DACL.
    pub(super) fn acl_view_of(path: &std::path::Path) -> std::io::Result<super::AclView> {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        const READ_CONTROL: u32 = 0x0002_0000;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        #[link(name = "advapi32")]
        extern "system" {
            fn GetKernelObjectSecurity(
                handle: *mut c_void,
                information: u32,
                descriptor: *mut c_void,
                length: u32,
                needed: *mut u32,
            ) -> i32;
        }
        let file = std::fs::OpenOptions::new()
            .access_mode(READ_CONTROL)
            .share_mode(0x7)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?;
        let mut needed = 0u32;
        // SAFETY: an open handle; a size query (no buffer).
        unsafe {
            GetKernelObjectSecurity(
                file.as_raw_handle(),
                OWNER | DACL,
                std::ptr::null_mut(),
                0,
                &mut needed,
            )
        };
        if needed == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: an open handle and a buffer of at least `needed` bytes that outlives the call.
        if unsafe {
            GetKernelObjectSecurity(
                file.as_raw_handle(),
                OWNER | DACL,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
                &mut needed,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let bytes: Vec<u8> = buf.iter().flat_map(|w| w.to_ne_bytes()).collect();
        super::acl_view(&bytes).map_err(std::io::Error::other)
    }

    /// Give the file `path` names the DACL of `sddl` (a `D:P(...)` string), protected: nothing
    /// inherited from its folder. The owner and the label stay as they are.
    pub(super) fn set_protected_dacl(path: &std::path::Path, sddl: &str) -> std::io::Result<()> {
        #[link(name = "advapi32")]
        extern "system" {
            fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl: *const u16,
                revision: u32,
                descriptor: *mut *mut c_void,
                size: *mut u32,
            ) -> i32;
            fn GetSecurityDescriptorDacl(
                descriptor: *mut c_void,
                present: *mut i32,
                dacl: *mut *mut c_void,
                defaulted: *mut i32,
            ) -> i32;
            fn SetNamedSecurityInfoW(
                name: *const u16,
                object_type: i32,
                information: u32,
                owner: *mut c_void,
                group: *mut c_void,
                dacl: *mut c_void,
                sacl: *mut c_void,
            ) -> u32;
        }
        const PROTECTED_DACL: u32 = 0x8000_0000;
        let text: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut descriptor: *mut c_void = std::ptr::null_mut();
        // SAFETY: NUL-terminated strings and out-pointers; the DACL points into the descriptor,
        // which is freed after the call that reads it.
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            ) == 0
            {
                return Err(std::io::Error::last_os_error());
            }
            let (mut present, mut dacl, mut defaulted) = (0, std::ptr::null_mut(), 0);
            let status =
                if GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted)
                    == 0
                    || present == 0
                {
                    u32::MAX
                } else {
                    SetNamedSecurityInfoW(
                        name.as_ptr(),
                        SE_FILE_OBJECT,
                        DACL | PROTECTED_DACL,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        dacl,
                        std::ptr::null_mut(),
                    )
                };
            LocalFree(descriptor);
            match status {
                0 => Ok(()),
                u32::MAX => Err(std::io::Error::other("the new DACL could not be read")),
                e => Err(std::io::Error::from_raw_os_error(e as i32)),
            }
        }
    }

    /// The self-relative binary form of the security descriptor `sddl`, for tests of
    /// [`super::acl_view`].
    #[cfg(test)]
    pub fn binary_descriptor(sddl: &str) -> Vec<u8> {
        #[link(name = "advapi32")]
        extern "system" {
            fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl: *const u16,
                revision: u32,
                descriptor: *mut *mut c_void,
                size: *mut u32,
            ) -> i32;
        }
        let text: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let (mut descriptor, mut size) = (std::ptr::null_mut(), 0u32);
        // SAFETY: a NUL-terminated string and out-pointers; the descriptor is copied and freed.
        unsafe {
            assert!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    text.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    &mut size,
                ) != 0,
                "{sddl}"
            );
            let bytes = std::slice::from_raw_parts(descriptor.cast::<u8>(), size as usize).to_vec();
            LocalFree(descriptor);
            bytes
        }
    }

    /// The parts `information` of `path`'s security descriptor, as SDDL. Needs READ_CONTROL only.
    pub fn sddl(path: &std::path::Path, information: u32) -> std::io::Result<String> {
        let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut descriptor: *mut c_void = std::ptr::null_mut();
        let (mut owner, mut dacl, mut sacl) = (
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        // SAFETY: a NUL-terminated path and out-pointers; the descriptor is freed below.
        let status = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                information,
                &mut owner,
                std::ptr::null_mut(),
                &mut dacl,
                &mut sacl,
                &mut descriptor,
            )
        };
        if status != 0 {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
        let mut string: *mut u16 = std::ptr::null_mut();
        // SAFETY: the descriptor read above and an out-pointer.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                information,
                &mut string,
                std::ptr::null_mut(),
            )
        };
        let error = std::io::Error::last_os_error();
        // SAFETY: allocated by GetNamedSecurityInfoW, no longer used.
        unsafe { LocalFree(descriptor) };
        if ok == 0 {
            return Err(error);
        }
        // SAFETY: a string the conversion allocated.
        Ok(unsafe { take(string) })
    }

    /// An SDDL SID (an alias such as `SY`, `BA` or `WD`, or a SID string) as a SID string; as
    /// given when it does not convert.
    pub fn resolve_alias(sid: &str) -> String {
        if sid.starts_with("S-") {
            return sid.to_string();
        }
        let wide: Vec<u16> = sid.encode_utf16().chain([0]).collect();
        let mut binary: *mut c_void = std::ptr::null_mut();
        // SAFETY: a NUL-terminated string and out-pointers; each allocation is freed.
        unsafe {
            if ConvertStringSidToSidW(wide.as_ptr(), &mut binary) == 0 {
                return sid.to_string();
            }
            let mut string: *mut u16 = std::ptr::null_mut();
            let ok = ConvertSidToStringSidW(binary, &mut string);
            LocalFree(binary);
            if ok == 0 {
                return sid.to_string();
            }
            take(string)
        }
    }
}

/// What to do about a copy of the key's variable `var` kept in the registry (`location`, as
/// `wallet_win::persisted_key_env_copies` names it), in the order that never loses the key: copy
/// it into a key file, check the address, only then delete the copy, and plan a rotation, since
/// the copy was readable. One text for the miner's refusal, its page and `zkminer doctor`.
pub fn key_env_move_steps(var: &str, location: &str) -> String {
    let import = if var == "ZKMINER_PRIVATE_KEY" {
        "zkminer init --import-env-key".to_string()
    } else {
        format!("zkminer init --import-env-key --key-env-var {var}")
    };
    let delete = key_env_delete_step(var, location);
    format!(
        "1) copy the key into a key file: `{import}`, run as the miner's account (it reads the \
         variable from this process or the registry, writes the key file, points the config at it \
         and changes nothing else); 2) check that the address it prints is the one `zkminer \
         status` shows, the one the stake and payouts belong to; 3) only then delete the copy \
         ({delete}); 4) consider the key exposed and plan to rotate it (`zkminer unstake --all`, \
         `zkminer withdraw` 7 days on, the funds moved to a new key) rather than only deleting it"
    )
}

/// What to do about a copy of the variable `var` kept at `location` (as
/// `wallet_win::persisted_key_env_copies` names it) for a miner whose key is configured as `wallet`:
/// for the variable an `env` key is read from, [`key_env_move_steps`]; for any other of
/// [`key_env_names`] (the key moved to a key file, or another variable named since), delete it once
/// the key the miner uses holds the same address, and plan a rotation: it is a full copy of a key.
pub fn key_env_copy_steps(wallet: &WalletConfig, var: &str, location: &str) -> String {
    if env_key_name(wallet).is_some_and(|r| r.eq_ignore_ascii_case(var)) {
        return key_env_move_steps(var, location);
    }
    let source = match (wallet.key_source.as_str(), wallet.key_file_path.as_deref()) {
        ("file", Some(file)) => format!("the key file {file}"),
        ("env", _) => format!("the variable {}", wallet.key_env_var),
        (other, _) => format!("its {other} key source"),
    };
    format!(
        "the miner takes its key from {source} now, and this copy is a full copy of a key: 1) \
         check that `zkminer status` shows the address your stake and payouts belong to; 2) only \
         then delete the copy ({}); 3) consider that key exposed and plan to rotate it (`zkminer \
         unstake --all`, `zkminer withdraw` 7 days on, the funds moved to a new key)",
        key_env_delete_step(var, location)
    )
}

/// How to delete the copy of the variable `var` at `location` (as
/// `wallet_win::persisted_key_env_copies` names it; anything else is the process environment).
pub fn key_env_delete_step(var: &str, location: &str) -> String {
    if location.starts_with("HKCU") {
        format!("in PowerShell: [Environment]::SetEnvironmentVariable('{var}', $null, 'User')")
    } else if location.contains(r"\Services\") {
        format!(
            "as an administrator, remove {var} from that service's environment (NSSM: `nssm edit \
             <service>`, Environment), then restart the service"
        )
    } else if location.starts_with("HKLM") {
        format!(
            "as an administrator, in PowerShell: [Environment]::SetEnvironmentVariable('{var}', \
             $null, 'Machine')"
        )
    } else {
        format!("remove {var} from wherever it is set (a profile script, a service's environment)")
    }
}

/// The cloud-synced folder `path` is in, if any, described as `OneDrive (C:\Users\me\OneDrive)`:
/// a key file there is uploaded, kept in the service's version history and recycle bin, and
/// reachable from any device of whoever holds the account. Paths only: nothing is opened.
pub fn cloud_synced_folder(path: &std::path::Path) -> Option<String> {
    // Without case on Windows and macOS, whose default volumes are case-insensitive: there
    // `~/dropbox/key` is the same file as `~/Dropbox/key`.
    let named = cloud_synced_root(
        path,
        &cloud_sync_roots(),
        cfg!(any(windows, target_os = "macos")),
    );
    #[cfg(windows)]
    let named = named.or_else(|| cloud_files_sync_root(path));
    named
}

/// Windows: the sync root of a Cloud Files provider (OneDrive's own folder, and the SharePoint and
/// Teams libraries it syncs, which no variable names: `C:\Users\<user>\<organisation>\<site> -
/// Documents`; any other provider that registers one) holding `path` or, for one not made yet,
/// its nearest existing folder, as `CfGetSyncRootInfoByPath` finds it on the file itself (a
/// junction, a `subst` drive or a short name leads to it all the same). `cldapi.dll` is loaded from
/// System32 when it is there (Windows 10 1709 and later), never linked: without it there are no
/// such roots. Opens no file of the miner's for reading.
#[cfg(windows)]
fn cloud_files_sync_root(path: &std::path::Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    type GetSyncRootInfoByPath =
        unsafe extern "system" fn(*const u16, i32, *mut std::ffi::c_void, u32, *mut u32) -> i32;
    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryExW(
            name: *const u16,
            file: *mut std::ffi::c_void,
            flags: u32,
        ) -> *mut std::ffi::c_void;
        fn GetProcAddress(module: *mut std::ffi::c_void, name: *const u8) -> *mut std::ffi::c_void;
    }
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x800;
    const CF_SYNC_ROOT_INFO_PROVIDER: i32 = 2;
    let absolute = std::path::absolute(path).ok()?;
    let existing = absolute.ancestors().find(|p| p.exists())?;
    static FUNCTION: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let function = *FUNCTION.get_or_init(|| {
        let name: Vec<u16> = "cldapi.dll".encode_utf16().chain([0]).collect();
        // SAFETY: a NUL-terminated name, loaded from System32 only; the module is never freed.
        unsafe {
            let module = LoadLibraryExW(
                name.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
            if module.is_null() {
                return 0;
            }
            GetProcAddress(module, c"CfGetSyncRootInfoByPath".as_ptr().cast()) as usize
        }
    });
    if function == 0 {
        return None;
    }
    // SAFETY: the address of CfGetSyncRootInfoByPath, whose signature this is.
    let get: GetSyncRootInfoByPath = unsafe { std::mem::transmute(function) };
    let wide: Vec<u16> = existing.as_os_str().encode_wide().chain([0]).collect();
    // CF_SYNC_ROOT_PROVIDER_INFO: a status, then the provider's name and version (256 UTF-16 each).
    let mut info = vec![0u16; 2 + 2 * 256];
    let mut returned = 0u32;
    // SAFETY: a NUL-terminated path, a buffer of the size given, and an out-pointer.
    let status = unsafe {
        get(
            wide.as_ptr(),
            CF_SYNC_ROOT_INFO_PROVIDER,
            info.as_mut_ptr().cast(),
            (info.len() * 2) as u32,
            &mut returned,
        )
    };
    if status < 0 {
        return None;
    }
    let name: String = String::from_utf16_lossy(&info[2..2 + 256])
        .trim_end_matches('\0')
        .to_string();
    Some(format!(
        "{} (a folder it syncs: {})",
        if name.is_empty() {
            "a cloud sync client"
        } else {
            &name
        },
        existing.display()
    ))
}

/// The roots of folders a sync client uploads: OneDrive's (`%OneDrive%`, `%OneDriveConsumer%`,
/// `%OneDriveCommercial%`, `~/OneDrive`) and Dropbox's, Google Drive's, iCloud Drive's and
/// Nextcloud's default folders in the home.
fn cloud_sync_roots() -> Vec<(String, std::path::PathBuf)> {
    let mut roots = Vec::new();
    for var in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
        if let Some(v) = std::env::var_os(var).filter(|v| !v.is_empty()) {
            roots.push(("OneDrive".to_string(), std::path::PathBuf::from(v)));
        }
    }
    if let Some(home) = dirs::home_dir() {
        for (name, dir) in [
            ("OneDrive", "OneDrive"),
            ("Dropbox", "Dropbox"),
            ("Google Drive", "Google Drive"),
            ("Google Drive", "My Drive"),
            ("iCloud Drive", "iCloudDrive"),
            ("Nextcloud", "Nextcloud"),
        ] {
            roots.push((name.to_string(), home.join(dir)));
        }
        #[cfg(target_os = "macos")]
        roots.extend(macos_cloud_sync_roots(&home));
    }
    roots
}

/// macOS: iCloud Drive (`~/Library/Mobile Documents/com~apple~CloudDocs`) and every File Provider
/// folder in `~/Library/CloudStorage` (Dropbox, Google Drive, OneDrive and Box put theirs there, as
/// `GoogleDrive-<account>` and so on). Not `~/Desktop` and `~/Documents`, which iCloud may sync:
/// their folders stay in iCloud Drive after the sync is turned off, so they cannot tell.
#[cfg(target_os = "macos")]
fn macos_cloud_sync_roots(home: &std::path::Path) -> Vec<(String, std::path::PathBuf)> {
    let mut roots = Vec::new();
    roots.push((
        "iCloud Drive".to_string(),
        home.join("Library/Mobile Documents/com~apple~CloudDocs"),
    ));
    if let Ok(entries) = std::fs::read_dir(home.join("Library/CloudStorage")) {
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let name = file_name.to_string_lossy();
            if name.starts_with('.') {
                continue;
            }
            let service = name.split('-').next().unwrap_or(&name).to_string();
            roots.push((service, entry.path()));
        }
    }
    roots
}

/// [`cloud_synced_folder`] against `roots`, comparing whole path components (without case when
/// `ignore_case`, as on Windows). A root with no named component (a drive, `/`) is ignored: a sync
/// variable set to one would otherwise flag every path.
fn cloud_synced_root(
    path: &std::path::Path,
    roots: &[(String, std::path::PathBuf)],
    ignore_case: bool,
) -> Option<String> {
    use std::path::Component;
    let parts = |p: &std::path::Path| -> Vec<String> {
        let p = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
        p.components()
            .filter(|c| !matches!(c, Component::CurDir))
            .map(|c| {
                let s = c.as_os_str().to_string_lossy().into_owned();
                if ignore_case {
                    s.to_lowercase()
                } else {
                    s
                }
            })
            .collect()
    };
    let path_parts = parts(path);
    roots.iter().find_map(|(name, root)| {
        let named = root.components().any(|c| matches!(c, Component::Normal(_)));
        (named && path_parts.starts_with(&parts(root)))
            .then(|| format!("{name} ({})", root.display()))
    })
}

/// `GetProfileType`'s flags: a temporary profile (deleted at sign-out), a roaming one (copied to
/// the profile server at sign-out), a mandatory one (every change discarded at sign-out), and a
/// roaming one that already existed on this PC.
pub const PROFILE_TEMPORARY: u32 = 0x1;
pub const PROFILE_ROAMING: u32 = 0x2;
pub const PROFILE_MANDATORY: u32 = 0x4;
pub const PROFILE_ROAMING_PREEXISTING: u32 = 0x8;

/// Windows: this account's profile kind (`GetProfileType`'s flags), or `None` when it cannot be
/// told (no profile loaded).
#[cfg(windows)]
pub fn profile_type() -> Option<u32> {
    #[link(name = "userenv")]
    extern "system" {
        fn GetProfileType(flags: *mut u32) -> i32;
    }
    let mut flags = 0u32;
    // SAFETY: an out-pointer to a u32.
    (unsafe { GetProfileType(&mut flags) } != 0).then_some(flags)
}

/// What a profile of the kind `flags` (`GetProfileType`) at `home` means for the miner, whose key,
/// config and journal live in `~/.zkminer`: `Err` for a temporary or mandatory one, which Windows
/// deletes or resets at sign-out (`zkminer init` would write a key there, after saying to fund
/// and stake it; the real profile's held locks are not there to be proven); a warning for a
/// roaming one, which carries them to a server and every PC the account signs in to.
pub fn profile_verdict(
    flags: u32,
    home: &std::path::Path,
) -> std::result::Result<Option<String>, String> {
    let home = home.display();
    if flags & PROFILE_TEMPORARY != 0 {
        return Err(format!(
            "Windows signed this account in with a temporary profile ({home}), which it deletes at \
             sign-out: the miner's key, config and journal of held locks are in the account's own \
             profile, not here, and what is written here is lost. Sign out and in again (Windows \
             uses a temporary profile when it cannot load the account's own; if it keeps doing so, \
             have the profile repaired), then start the miner: locks its journal holds are proven \
             only from there"
        ));
    }
    if flags & PROFILE_MANDATORY != 0 {
        return Err(format!(
            "this account's profile ({home}) is a mandatory one: Windows discards every change to \
             it at sign-out, the miner's key, config and journal of held locks included. Run the \
             miner as an account with a profile of its own (the README's service set-up makes one)"
        ));
    }
    if flags & (PROFILE_ROAMING | PROFILE_ROAMING_PREEXISTING) != 0 {
        return Ok(Some(format!(
            "this account's profile ({home}) roams: at every sign-out Windows copies .zkminer (the \
             key file, the config, .env, the job journal), .sp1 and .risc0 (about 20 GB of proving \
             artifacts) and AppData\\Roaming (PowerShell's histories) to the profile server, its \
             backups, and every PC the account signs in to, where no miner labels them and a \
             second miner with the same key could start. Run the miner as a local account (the \
             README's service set-up), or have an administrator add .zkminer;.sp1;.risc0;.cache to \
             \"Exclude directories in roaming profile\""
        )));
    }
    Ok(None)
}

/// What to say when PowerShell logging (`logging`: `wallet_win::powershell_logging`) is on and the
/// key has been given as a variable (`wallet`: an `env` key, or one `init --import-env-key`
/// imported): a key typed into PowerShell to set that variable is in the PowerShell Operational
/// event log (or a transcript), where every interactive account, every service and this account's
/// Low-integrity workers may read it, and which this account cannot clear. `None` otherwise.
pub fn powershell_logging_text(wallet: &WalletConfig, logging: &[&str]) -> Option<String> {
    if logging.is_empty() {
        return None;
    }
    let var = if wallet.key_source == "env" {
        Some(wallet.key_env_var.as_str())
    } else {
        wallet.imported_key_env_var.as_deref()
    }?;
    Some(format!(
        "this PC's policy turns on PowerShell {}: if the key was ever typed or pasted into \
         PowerShell (`$env:{var} = ...`, setx), it is kept in the PowerShell Operational event log \
         (or a transcript), which every account that signs in here, every service and this \
         account's Low-integrity workers may read, and which this account cannot clear. Treat the \
         key as exposed and rotate it into a key file made with `zkminer init --generate-key` (never \
         type the key into PowerShell); then, as an administrator, clear the log: `wevtutil cl \
         Microsoft-Windows-PowerShell/Operational` (and delete any transcript of that session)",
        logging.join(", ")
    ))
}

/// What `init` says about backing the key file up: offline or in a password manager, never a
/// plain copy in a synced or shared folder.
pub const KEY_BACKUP_ADVICE: &[&str] = &[
    "Back it up now, as it is the only copy: put the key in a password manager, or copy",
    "the file to a removable drive you keep offline, and label that copy (a bare key file",
    "says nothing of what it is for). Not to Documents, Desktop, OneDrive, Dropbox or",
    "Google Drive: a sync client uploads it and keeps old versions, and a plain copy there",
    "has no label keeping the miner's Low-integrity workers from reading it.",
];

/// Create `path`, which must not exist, readable and writable by this user only (unix: 0600).
#[cfg(not(windows))]
pub fn create_private(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Create `path`, which must not exist, owned by this user and with a protected ACL (no inherited
/// entries) granting full access to this user and SYSTEM only, and a Medium label that gives Low
/// processes nothing of it (no reading, no handle that would keep it from being replaced), in
/// the same call that creates it, and open it for writing with no sharing, so nothing else can
/// open it until it is closed. By the user's own SID, not OWNER RIGHTS: from an elevated prompt
/// the default owner is Administrators, and a later non-elevated miner could then not read its own
/// key.
#[cfg(windows)]
pub fn create_private(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let user = current_user_sid()?;
    // Labelled Medium no-read-up/no-write-up/no-execute-up from its creation, as the miner labels
    // it at start (`windows_sandbox`): a restore point taken before then would otherwise keep a
    // copy that Low-integrity processes can read, and without no-execute-up a Low process could
    // hold the file open so that it cannot be replaced. A process may set a label up to its own
    // level.
    create_with_sddl(
        path,
        &format!("O:{user}D:P(A;;FA;;;{user})(A;;FA;;;SY)S:(ML;;NWNRNX;;;ME)"),
    )
}

/// Create `path`, which must not exist, with the security descriptor `sddl`, opened for writing
/// with no sharing.
#[cfg(windows)]
fn create_with_sddl(path: &std::path::Path, sddl: &str) -> std::io::Result<std::fs::File> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;

    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: *mut c_void,
        inherit_handle: i32,
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            revision: u32,
            descriptor: *mut *mut c_void,
            size: *mut u32,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            attributes: *const SecurityAttributes,
            disposition: u32,
            flags: u32,
            template: *mut c_void,
        ) -> *mut c_void;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }
    const SDDL_REVISION_1: u32 = 1;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const CREATE_NEW: u32 = 1;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    let invalid = usize::MAX as *mut c_void; // INVALID_HANDLE_VALUE

    let sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut descriptor: *mut c_void = std::ptr::null_mut();
    // SAFETY: a NUL-terminated SDDL string and an out-pointer; the descriptor is freed below.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let attributes = SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32,
        descriptor,
        inherit_handle: 0,
    };
    // SAFETY: a NUL-terminated path and a valid SECURITY_ATTRIBUTES that outlives the call.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE,
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    let error = std::io::Error::last_os_error();
    // SAFETY: allocated by the conversion above, no longer used.
    unsafe { LocalFree(descriptor) };
    if handle == invalid || handle.is_null() {
        return Err(error);
    }
    // SAFETY: a valid file handle we own, handed to `File` to close.
    Ok(unsafe { std::fs::File::from_raw_handle(handle) })
}

/// Make the directory `dir` and every missing one above it, each with [`create_private_dir`]'s DACL
/// from its creation (this user's, SYSTEM's and Administrators' alone), as `create_dir_all` would
/// make them; those already there are left as they are. For what `zkminer init` and `zkminer
/// simulate` make for a config, a key or a broker's files: a folder made below a volume's root with
/// `create_dir_all` inherits Authenticated Users: Modify, and another account could then rename it
/// away and put its own config and key in its place.
#[cfg(windows)]
pub fn create_private_dirs(dir: &std::path::Path) -> std::io::Result<()> {
    let missing: Vec<&std::path::Path> = dir
        .ancestors()
        .take_while(|d| !d.as_os_str().is_empty() && !d.is_dir())
        .collect();
    for d in missing.into_iter().rev() {
        create_private_dir(d)?;
    }
    Ok(())
}

/// What lets another account of the PC into a directory with the owner and DACL `view` (`user`:
/// this account's SID): another owner (it may change the DACL), no DACL, or an allow entry for
/// anyone but this user, SYSTEM, Administrators and CREATOR OWNER (who is this user for what this
/// user makes there), an inherit-only one included, as that one reaches what is made inside. A
/// DACL inherited from a private parent (the profile's) is no problem.
#[cfg(any(windows, test))]
fn dir_exposure(view: &AclView, user: &str) -> Vec<String> {
    const CREATOR_OWNER: &str = "S-1-3-0";
    let mut problems = Vec::new();
    match view.owner.as_deref() {
        Some(o) if o == user || o == ADMINISTRATORS_SID => {}
        Some(o) => problems.push(format!("owned by {}", account_of(o))),
        None => problems.push("its owner could not be read".to_string()),
    }
    match &view.dacl {
        None => problems.push("it has no ACL: anyone may open it".to_string()),
        Some(dacl) => {
            for ace in dacl.entries.iter().filter(|a| !denies(a.kind)) {
                match ace.sid.as_deref() {
                    Some(sid)
                        if [user, SYSTEM_SID, ADMINISTRATORS_SID, CREATOR_OWNER].contains(&sid) => {
                    }
                    Some(sid) => problems.push(format!(
                        "an entry (rights {:#x}) for {}",
                        ace.mask,
                        account_of(sid)
                    )),
                    None => problems.push(format!(
                        "an entry it does not understand (type {}, rights {:#x})",
                        ace.kind, ace.mask
                    )),
                }
            }
        }
    }
    problems
}

/// Windows: what lets another account of the PC into the miner's state directory `dir`
/// (`~/.zkminer`, or the directory it is a link to: followed), [`dir_exposure`]; empty when only
/// this account (and SYSTEM, Administrators) may. `Err` when its owner and DACL cannot be read.
#[cfg(windows)]
pub fn state_dir_exposure(dir: &std::path::Path) -> std::io::Result<Vec<String>> {
    let user = current_user_sid()?;
    Ok(dir_exposure(&win_security::acl_view_of(dir)?, &user))
}

/// Windows, at every start: make the miner's state directory `dir` (`~/.zkminer`, or the directory
/// it is a link to, which the operator may keep on another disk) this account's alone, as Linux
/// makes it 0700: owned by this account, with a protected DACL granting this account, SYSTEM and
/// Administrators full control, inherited by everything in it (the journal, the requests, the lock
/// file the miner writes there take the folder's entries). A folder made below a volume's root
/// inherits Authenticated Users: Modify, and every account of the PC could then leave a stop
/// request the miner obeys, take its lock, hold its journal, read `.env`, or swap the folder.
/// `Ok(problems)` when it had to be repaired (what it was), `Ok(empty)` when it was private;
/// `Err` (why, and what to do) when it is not and cannot be made so: another account owns it and
/// this one may not take it, or the volume keeps no ACL (a share, FAT).
#[cfg(windows)]
pub fn ensure_private_state_dir(dir: &std::path::Path) -> std::result::Result<Vec<String>, String> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "advapi32")]
    extern "system" {
        fn SetNamedSecurityInfoW(
            name: *const u16,
            object_type: i32,
            information: u32,
            owner: *mut std::ffi::c_void,
            group: *mut std::ffi::c_void,
            dacl: *mut std::ffi::c_void,
            sacl: *mut std::ffi::c_void,
        ) -> u32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            revision: u32,
            descriptor: *mut *mut std::ffi::c_void,
            size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorOwner(
            descriptor: *mut std::ffi::c_void,
            owner: *mut *mut std::ffi::c_void,
            defaulted: *mut i32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            descriptor: *mut std::ffi::c_void,
            present: *mut i32,
            dacl: *mut *mut std::ffi::c_void,
            defaulted: *mut i32,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(mem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    }
    const SE_FILE_OBJECT: i32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x1;
    const DACL_SECURITY_INFORMATION: u32 = 0x4;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    let user = current_user_sid().map_err(|e| format!("this account could not be read ({e})"))?;
    let remedy = format!(
        "As an administrator, in cmd or PowerShell: `icacls \"{}\" /setowner \"*{user}\"`, then \
         start the miner again (it makes the folder private itself); or keep the state on a local \
         NTFS disk",
        dir.display()
    );
    let before = state_dir_exposure(dir).map_err(|e| {
        format!("its owner and ACL could not be read ({e}): it may be on a share or a disk that keeps none. {remedy}")
    })?;
    if before.is_empty() {
        return Ok(before);
    }
    let sddl: Vec<u16> = private_dir_sddl(&user).encode_utf16().chain([0]).collect();
    let name: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: a NUL-terminated SDDL string and out-pointers; the descriptor is freed below, and
    // the owner and DACL pointers point into it.
    let status = unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(format!(
                "its new ACL could not be made ({})",
                std::io::Error::last_os_error()
            ));
        }
        let (mut owner, mut dacl, mut present, mut defaulted) =
            (std::ptr::null_mut(), std::ptr::null_mut(), 0, 0);
        let parts = GetSecurityDescriptorOwner(descriptor, &mut owner, &mut defaulted) != 0
            && GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) != 0;
        // Owner first, DACL protected: what is inherited below is recomputed from it.
        let status = if parts {
            SetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                owner,
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            )
        } else {
            u32::MAX
        };
        LocalFree(descriptor);
        status
    };
    if status != 0 {
        let why = if status == u32::MAX {
            std::io::Error::other("its new ACL could not be read")
        } else {
            std::io::Error::from_raw_os_error(status as i32)
        };
        return Err(format!(
            "other accounts of this PC may change it ({}), and it could not be made this account's \
             alone ({why}). {remedy}",
            before.join("; ")
        ));
    }
    match state_dir_exposure(dir) {
        Ok(after) if after.is_empty() => Ok(before),
        Ok(after) => Err(format!(
            "it was made this account's alone, but other accounts may still change it ({}). \
             {remedy}",
            after.join("; ")
        )),
        Err(e) => Err(format!("its ACL could not be read back ({e}). {remedy}")),
    }
}

/// Elsewhere [`create_private_dirs`] is `create_dir_all`: a directory below another user's is not
/// theirs to rename.
#[cfg(not(windows))]
pub fn create_private_dirs(dir: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

/// The DACL [`create_private_dir`] gives a directory, for the user `user` (a string SID): protected
/// (nothing inherited from above), full access to the user, SYSTEM and Administrators, inherited
/// by everything made inside it.
#[cfg(windows)]
pub fn private_dir_sddl(user: &str) -> String {
    format!("O:{user}D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
}

/// Create the directory `path` (its missing parents as plain directories) owned by this user and
/// with [`private_dir_sddl`]'s protected DACL from its creation, so another user of the PC can
/// neither read nor change what is made in it, whatever the volume or the parent grants (a volume
/// root gives Authenticated Users Modify on everything below it). An existing directory is left as
/// it is: `Ok(false)`. For what the miner keeps outside its profile: the retention store and the
/// segment directory.
#[cfg(windows)]
pub fn create_private_dir(path: &std::path::Path) -> std::io::Result<bool> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: *mut c_void,
        inherit_handle: i32,
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            revision: u32,
            descriptor: *mut *mut c_void,
            size: *mut u32,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateDirectoryW(name: *const u16, attributes: *const SecurityAttributes) -> i32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }
    const SDDL_REVISION_1: u32 = 1;
    if path.is_dir() {
        return Ok(false);
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let sddl: Vec<u16> = private_dir_sddl(&current_user_sid()?)
        .encode_utf16()
        .chain([0])
        .collect();
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut descriptor: *mut c_void = std::ptr::null_mut();
    // SAFETY: a NUL-terminated SDDL string and an out-pointer; the descriptor is freed below.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let attributes = SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32,
        descriptor,
        inherit_handle: 0,
    };
    // SAFETY: a NUL-terminated path and a valid SECURITY_ATTRIBUTES that outlives the call.
    let made = unsafe { CreateDirectoryW(name.as_ptr(), &attributes) };
    let error = std::io::Error::last_os_error();
    // SAFETY: allocated by the conversion above, no longer used.
    unsafe { LocalFree(descriptor) };
    if made == 0 {
        return Err(error);
    }
    Ok(true)
}

/// This process's user SID as a string (`S-1-5-21-…`), from its token. (Also the user the miner's
/// own process and threads are locked to, in `zkminer_prover::windows_sandbox`.)
#[cfg(windows)]
pub fn current_user_sid() -> std::io::Result<String> {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
        fn GetTokenInformation(
            token: *mut c_void,
            class: u32,
            info: *mut c_void,
            length: u32,
            returned: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string: *mut *mut u16) -> i32;
    }
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER: u32 = 1;
    // SAFETY: plain advapi32/kernel32 calls; every buffer outlives its use, every handle and
    // allocation is released below.
    unsafe {
        let mut token: *mut c_void = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut needed = 0u32;
        GetTokenInformation(token, TOKEN_USER, std::ptr::null_mut(), 0, &mut needed);
        // u64s: TOKEN_USER starts with a pointer, so the buffer must be pointer-aligned.
        let mut buf = vec![0u64; (needed as usize).div_ceil(8).max(1)];
        let ok = GetTokenInformation(
            token,
            TOKEN_USER,
            buf.as_mut_ptr().cast(),
            (buf.len() * 8) as u32,
            &mut needed,
        );
        let error = std::io::Error::last_os_error();
        CloseHandle(token);
        if ok == 0 {
            return Err(error);
        }
        // TOKEN_USER { User: SID_AND_ATTRIBUTES { Sid: PSID, Attributes: u32 } }
        let sid = *(buf.as_ptr() as *const *mut c_void);
        let mut string: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut string) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let len = (0..).take_while(|&i| *string.add(i) != 0).count();
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(string, len));
        LocalFree(string.cast());
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    /// Windows: a key read from the environment leaves the C runtime's narrow copy of it, which
    /// still holds the exec-time value after `remove_var` alone (its `getenv` reads that copy). In
    /// a child process (this test, run again), so the secret is in its exec-time environment.
    #[cfg(windows)]
    #[test]
    fn a_scrubbed_variable_leaves_the_c_runtimes_copy() {
        const CHILD: &str = "ZKMINER_TEST_SCRUB_CHILD";
        const VAR: &str = "ZKMINER_TEST_SCRUB_SECRET";
        const SECRET: &str = "0x6c0ffee6c0ffee6c0ffee6c0ffee";
        if std::env::var_os(CHILD).is_some() {
            let name = std::ffi::CString::new(VAR).unwrap();
            // The runtime's copy, as the scrub finds it: the same string before and after.
            let copy = unsafe { super::c_getenv(name.as_ptr()) };
            assert!(!copy.is_null(), "the child was not given the secret");
            let read = || {
                unsafe { std::ffi::CStr::from_ptr(copy) }
                    .to_bytes()
                    .to_vec()
            };
            assert_eq!(read(), SECRET.as_bytes());
            super::scrub_env_var(VAR);
            assert!(std::env::var_os(VAR).is_none());
            assert!(
                read().is_empty(),
                "the secret is still in the C runtime's copy"
            );
            return;
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "wallet::tests::a_scrubbed_variable_leaves_the_c_runtimes_copy",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(VAR, SECRET)
            .status()
            .unwrap();
        assert!(status.success(), "the child's check failed");
    }

    /// A key read from the environment leaves `/proc/self/environ`, which still shows the exec-time
    /// value after `remove_var` alone. In a child process (this test, run again), so the secret is
    /// in its exec-time environment.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_scrubbed_variable_leaves_the_process_image() {
        const CHILD: &str = "ZKMINER_TEST_SCRUB_CHILD";
        const VAR: &str = "ZKMINER_TEST_SCRUB_SECRET";
        const SECRET: &[u8] = b"0x6c0ffee6c0ffee6c0ffee6c0ffee";
        let contains = |hay: &[u8]| hay.windows(SECRET.len()).any(|w| w == SECRET);
        if std::env::var_os(CHILD).is_some() {
            let before = std::fs::read("/proc/self/environ").unwrap();
            assert!(contains(&before), "the child was not given the secret");
            super::scrub_env_var(VAR);
            assert!(std::env::var_os(VAR).is_none());
            let after = std::fs::read("/proc/self/environ").unwrap();
            assert!(
                !contains(&after),
                "the secret is still in /proc/self/environ"
            );
            return;
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "wallet::tests::a_scrubbed_variable_leaves_the_process_image",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(VAR, std::str::from_utf8(SECRET).unwrap())
            .status()
            .unwrap();
        assert!(status.success(), "the child's check failed");
    }

    use super::*;

    /// The names a copy of the key is looked for under: the configured one, the one imported from,
    /// and the default, each once (without case), whatever the key source.
    #[test]
    fn every_name_the_key_is_or_was_given_as_is_looked_for() {
        let mut w = WalletConfig::default();
        assert_eq!(key_env_names(&w), vec!["ZKMINER_PRIVATE_KEY"]);
        w.key_source = "file".into();
        w.key_env_var = "PK".into();
        w.imported_key_env_var = Some("pk".into());
        assert_eq!(key_env_names(&w), vec!["PK", "ZKMINER_PRIVATE_KEY"]);
        w.imported_key_env_var = Some("OLD_KEY".into());
        assert_eq!(
            key_env_names(&w),
            vec!["PK", "OLD_KEY", "ZKMINER_PRIVATE_KEY"]
        );
        // Nothing that could not be a variable's name.
        w.imported_key_env_var = Some(" ".into());
        w.key_env_var = "A=B".into();
        assert_eq!(key_env_names(&w), vec!["ZKMINER_PRIVATE_KEY"]);
    }

    /// `take_key_env` takes every name out of the environment, so no process started afterwards
    /// inherits a copy of the key, and keeps an `env` key's value: the key still loads, again too;
    /// once forgotten it does not. A name set besides it is returned, for the caller to say.
    #[test]
    fn the_key_variables_leave_the_environment_and_an_env_key_still_loads() {
        let var = format!("ZKMINER_TEST_TAKEN_KEY_{}", std::process::id());
        let old = format!("ZKMINER_TEST_TAKEN_OLD_{}", std::process::id());
        std::env::set_var(&var, TEST_KEY);
        std::env::set_var(&old, "not a key");
        let wallet = WalletConfig {
            key_source: "env".into(),
            key_env_var: var.clone(),
            imported_key_env_var: Some(old.clone()),
            ..WalletConfig::default()
        };
        let left = take_key_env(&wallet);
        assert!(left.contains(&old) && !left.contains(&var), "{left:?}");
        let names: Vec<String> = std::env::vars_os()
            .map(|(k, _)| k.to_string_lossy().to_uppercase())
            .collect();
        assert!(
            !names.contains(&var.to_uppercase()) && !names.contains(&old.to_uppercase()),
            "a variable stayed in the environment a child inherits"
        );
        let address = address_of_key(TEST_KEY).unwrap();
        assert_eq!(load_signer(&wallet).unwrap().address(), address);
        assert!(take_key_env(&wallet).is_empty());
        assert_eq!(load_signer(&wallet).unwrap().address(), address);
        forget_taken_key();
        assert!(load_signer(&wallet).is_err());
        // A key file source: its configured variable leaves the environment too.
        std::env::set_var(&var, TEST_KEY);
        let file = WalletConfig {
            key_source: "file".into(),
            key_env_var: var.clone(),
            ..WalletConfig::default()
        };
        assert!(take_key_env(&file).contains(&var));
        assert!(std::env::var_os(&var).is_none());
        assert!(taken_key_env(&var).is_none());
    }

    /// A key variable that is not valid Unicode is refused without its value in the error (which
    /// `VarError::NotUnicode` displays), and removed from the environment as a read one is.
    #[test]
    fn a_non_unicode_key_variable_is_not_echoed() {
        let name = format!("ZKMINER_TEST_NON_UNICODE_KEY_{}", std::process::id());
        #[cfg(unix)]
        let value: std::ffi::OsString = {
            use std::os::unix::ffi::OsStringExt;
            std::ffi::OsString::from_vec(b"0xab\xffSECRETMARK".to_vec())
        };
        #[cfg(windows)]
        let value: std::ffi::OsString = {
            use std::os::windows::ffi::OsStringExt;
            let mut wide: Vec<u16> = "0xabSECRETMARK".encode_utf16().collect();
            wide.insert(4, 0xD800);
            std::ffi::OsString::from_wide(&wide)
        };
        std::env::set_var(&name, &value);
        let err = format!("{:#}", load_from_env(&name).unwrap_err());
        assert!(!err.contains("SECRETMARK"), "{err}");
        assert!(err.contains("not valid Unicode"), "{err}");
        assert!(std::env::var_os(&name).is_none());
        let err = format!("{:#}", load_from_env(&name).unwrap_err());
        assert!(err.contains("not set"), "{err}");
    }

    #[test]
    fn a_generated_key_loads_back_and_is_never_overwritten() {
        let dir = std::env::temp_dir().join(format!("zkminer-keygen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("nested").join("key");
        let created = generate_key_file(&path).unwrap();
        let KeyFile::Created(addr) = created else {
            panic!("expected a new key, got {created:?}")
        };
        let loaded = load_from_file(Some(&path.to_string_lossy())).unwrap();
        assert_eq!(loaded.address(), addr);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Again: the same key, kept.
        assert_eq!(generate_key_file(&path).unwrap(), KeyFile::Kept(addr));
        // On unix, a key others can read is refused, not used.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(generate_key_file(&path).is_err());
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        // On Windows, only the user and SYSTEM are on its ACL.
        #[cfg(windows)]
        {
            let out = std::process::Command::new("icacls")
                .arg(&path)
                .output()
                .unwrap();
            let acl = String::from_utf8_lossy(&out.stdout).to_lowercase();
            assert!(
                !acl.contains("users:") && !acl.contains("everyone"),
                "{acl}"
            );
            assert!(!acl.contains("(i)"), "inheritance removed: {acl}");
            // The user by name (not localized, unlike SYSTEM's or OWNER RIGHTS').
            let user = std::env::var("USERNAME").unwrap_or_default().to_lowercase();
            assert!(
                acl.contains(&format!("{user}:(f)")),
                "the user has full access: {acl}"
            );
        }
        // A file that is not a key is refused, not replaced.
        let junk = dir.join("junk");
        std::fs::write(&junk, "not a key").unwrap();
        assert!(generate_key_file(&junk).is_err());
        assert_eq!(std::fs::read_to_string(&junk).unwrap(), "not a key");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("zkminer-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The well-known first Anvil/Hardhat dev key (public, never funded on a real chain).
    const TEST_KEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

    /// Windows: the state directory is judged by who may get in: a DACL inherited from a private
    /// profile is fine, an entry for Authenticated Users (an inherit-only one too: it reaches what
    /// is made inside) or another owner is not; CREATOR OWNER is this user for what this user makes.
    /// A config written in a folder that grants every AppContainer and every user reading, as
    /// `C:\Program Files` does to what is made below it, can be opened by them (the label the
    /// miner sets keeps neither out); this account owns it, so it is made private, read back, and
    /// left as it is the next time. AppContainer SIDs are named as such.
    #[cfg(windows)]
    #[test]
    fn a_config_others_can_open_is_made_private_when_this_account_owns_it() {
        let user = current_user_sid().unwrap();
        let dir = temp_dir("config-private");
        let folder = dir.join("Program Files like");
        std::fs::create_dir(&folder).unwrap();
        win_security::set_protected_dacl(
            &folder,
            &format!(
                "D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;AC)(A;OICI;0x1200a9;;;BU)"
            ),
        )
        .unwrap();
        let config = folder.join("config.toml");
        std::fs::write(&config, b"[chain]\n").unwrap();
        let open = secret_file_exposure(&config)
            .unwrap()
            .expect("open to others");
        assert!(
            open.why.contains("S-1-15-2-1 (ALL APPLICATION PACKAGES")
                && open.why.contains("S-1-5-32-545 (Users)"),
            "{open:?}"
        );
        let had = ensure_private_secret_file(&config, "the config").unwrap();
        assert!(
            had.join(" ").contains("ALL APPLICATION PACKAGES"),
            "{had:?}"
        );
        assert_eq!(secret_file_exposure(&config).unwrap(), None);
        assert_eq!(
            ensure_private_secret_file(&config, "the config").unwrap(),
            Vec::<String>::new()
        );
        // Still this account's to read and write.
        std::fs::write(&config, b"[chain]\nrpc_url = \"x\"\n").unwrap();
        assert!(std::fs::read_to_string(&config)
            .unwrap()
            .contains("rpc_url"));
        assert_eq!(
            account_of("S-1-15-3-1024-1"),
            "S-1-15-3-1024-1 (an AppContainer capability)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// PowerShell logging is said only with a key given as a variable (an `env` key, or one
    /// imported from one), with the rotation and the command that clears the log.
    #[test]
    fn powershell_logging_is_said_for_a_key_given_as_a_variable() {
        let on = ["script block logging"];
        let file = WalletConfig {
            key_source: "file".into(),
            ..Default::default()
        };
        assert_eq!(powershell_logging_text(&file, &on), None);
        let env = WalletConfig {
            key_source: "env".into(),
            key_env_var: "MY_KEY".into(),
            ..Default::default()
        };
        assert_eq!(powershell_logging_text(&env, &[]), None);
        let text = powershell_logging_text(&env, &on).unwrap();
        assert!(
            text.contains("$env:MY_KEY")
                && text.contains("wevtutil cl Microsoft-Windows-PowerShell/Operational")
                && text.contains("rotate"),
            "{text}"
        );
        let imported = WalletConfig {
            imported_key_env_var: Some("OLD_KEY".into()),
            ..file
        };
        assert!(powershell_logging_text(&imported, &on)
            .unwrap()
            .contains("$env:OLD_KEY"));
        #[cfg(windows)]
        {
            let _ = crate::wallet_win::powershell_logging();
            let json = r#"{ "PowerShellPolicies": { "ScriptBlockLogging": {
                "EnableScriptBlockLogging" : true }, "Transcription": { "EnableTranscripting": false } } }"#;
            assert_eq!(
                crate::wallet_win::json_policies_on(json),
                ["script block logging (PowerShell 7)"]
            );
            assert!(
                crate::wallet_win::json_policies_on(r#"{"ExecutionPolicy":"RemoteSigned"}"#)
                    .is_empty()
            );
        }
    }

    /// A temporary or a mandatory profile is refused (Windows deletes or resets it at sign-out),
    /// a roaming one is warned of with what roams and the remedy, a local one says nothing.
    #[test]
    fn profiles_that_do_not_keep_the_miners_files_are_named() {
        let home = std::path::Path::new(r"C:\Users\TEMP");
        let temporary = profile_verdict(PROFILE_TEMPORARY, home).unwrap_err();
        assert!(
            temporary.contains("temporary profile (C:\\Users\\TEMP)")
                && temporary.contains("Sign out and in again"),
            "{temporary}"
        );
        // A temporary profile is said as one, whatever else it is.
        assert!(profile_verdict(PROFILE_TEMPORARY | PROFILE_ROAMING, home)
            .unwrap_err()
            .contains("temporary"));
        let mandatory = profile_verdict(PROFILE_MANDATORY | PROFILE_ROAMING, home).unwrap_err();
        assert!(mandatory.contains("mandatory"), "{mandatory}");
        for roaming in [PROFILE_ROAMING, PROFILE_ROAMING_PREEXISTING] {
            let warning = profile_verdict(roaming, home).unwrap().unwrap();
            assert!(
                warning.contains("roams")
                    && warning.contains("the key file")
                    && warning.contains(".zkminer;.sp1;.risc0;.cache"),
                "{warning}"
            );
        }
        assert_eq!(profile_verdict(0, home), Ok(None));
        // This PC's own: told without failing.
        #[cfg(windows)]
        assert!(profile_type().is_some());
    }

    /// A folder outside every sync root (a temporary one), one not made yet and one below a file
    /// are no cloud folder: the sync-root look finds nothing and fails nothing.
    #[cfg(windows)]
    #[test]
    fn a_folder_outside_every_sync_root_is_no_cloud_folder() {
        let dir = temp_dir("not-synced");
        assert_eq!(cloud_files_sync_root(&dir), None);
        assert_eq!(cloud_files_sync_root(&dir.join("new").join("key")), None);
        std::fs::write(dir.join("file"), b"x").unwrap();
        assert_eq!(cloud_files_sync_root(&dir.join("file").join("key")), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn a_state_directory_is_private_only_to_this_account() {
        let user = "S-1-5-21-1-2-3-1001";
        let open = |sddl: &str| dir_exposure(&view(sddl), user);
        assert!(open(&format!(
            "O:{user}D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;{user})"
        ))
        .is_empty());
        assert!(open(&format!(
            "O:{user}D:P(A;OICI;FA;;;{user})(A;OICIIO;FA;;;CO)(D;;FA;;;WD)"
        ))
        .is_empty());
        let p = open(&format!(
            "O:{user}D:AI(A;ID;0x1301bf;;;AU)(A;OICIIOID;GA;;;AU)(A;OICIID;FA;;;{user})"
        ));
        assert!(
            p.len() == 2 && p.iter().all(|x| x.contains("Authenticated Users")),
            "{p:?}"
        );
        assert!(!open(&format!("O:BUD:P(A;OICI;FA;;;{user})")).is_empty());
        assert!(!open(&format!("O:{user}D:NO_ACCESS_CONTROL")).is_empty());
    }

    /// Windows, on a real folder made the way a folder below a volume root is (Authenticated
    /// Users: Modify, inherited by what is made inside): the start makes it this account's alone,
    /// what is inside loses the entry too, and a second start changes nothing. A request written
    /// `create_private`'s way passes the check the miner makes before it obeys one, one written
    /// plainly into the folder does not.
    #[cfg(windows)]
    #[test]
    fn an_open_state_directory_is_made_private_at_start() {
        let root = temp_dir("state-private");
        let user = current_user_sid().unwrap();
        let state = root.join("state");
        {
            #[repr(C)]
            struct SecurityAttributes {
                length: u32,
                descriptor: *mut std::ffi::c_void,
                inherit_handle: i32,
            }
            #[link(name = "advapi32")]
            extern "system" {
                fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl: *const u16,
                    revision: u32,
                    descriptor: *mut *mut std::ffi::c_void,
                    size: *mut u32,
                ) -> i32;
            }
            #[link(name = "kernel32")]
            extern "system" {
                fn CreateDirectoryW(name: *const u16, attributes: *const SecurityAttributes)
                    -> i32;
                fn LocalFree(mem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
            }
            use std::os::windows::ffi::OsStrExt;
            let sddl: Vec<u16> =
                format!("O:{user}D:P(A;OICI;0x1301bf;;;AU)(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)")
                    .encode_utf16()
                    .chain([0])
                    .collect();
            let name: Vec<u16> = state.as_os_str().encode_wide().chain([0]).collect();
            let mut descriptor = std::ptr::null_mut();
            // SAFETY: test FFI: a NUL-terminated SDDL and path, a descriptor freed after.
            unsafe {
                assert!(
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl.as_ptr(),
                        1,
                        &mut descriptor,
                        std::ptr::null_mut()
                    ) != 0
                );
                let attributes = SecurityAttributes {
                    length: std::mem::size_of::<SecurityAttributes>() as u32,
                    descriptor,
                    inherit_handle: 0,
                };
                assert!(CreateDirectoryW(name.as_ptr(), &attributes) != 0);
                LocalFree(descriptor);
            }
        }
        let journal = state.join("job_journal.json");
        std::fs::write(&journal, b"{}").unwrap();
        assert!(!state_dir_exposure(&state).unwrap().is_empty());
        let was = ensure_private_state_dir(&state).unwrap();
        assert!(
            was.iter().any(|w| w.contains("Authenticated Users")),
            "{was:?}"
        );
        assert!(state_dir_exposure(&state).unwrap().is_empty());
        let inside = win_security::sddl(&journal, win_security::DACL).unwrap();
        assert!(!inside.contains(";;;AU)"), "{inside}");
        assert!(ensure_private_state_dir(&state).unwrap().is_empty());
        // The stop request's check: written privately, or plainly.
        let private = state.join("stop-request");
        {
            use std::io::Write;
            create_private(&private)
                .unwrap()
                .write_all(b"drain")
                .unwrap();
        }
        assert!(ensure_private_file(&private).is_ok());
        let plain = state.join("plain-request");
        std::fs::write(&plain, b"abandon").unwrap();
        assert!(ensure_private_file(&plain).is_err());
        // A folder whose ACL cannot be read: refused, never taken for private.
        assert!(ensure_private_state_dir(&root.join("missing")).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Windows: every folder made for a config or a key file is this user's alone from its creation
    /// (a protected DACL: nothing inherited from a volume root that lets every authenticated user
    /// modify it); a folder already there is left as it was.
    #[cfg(windows)]
    #[test]
    fn the_folders_made_for_a_config_or_a_key_are_private_from_birth() {
        let dir = temp_dir("private-dirs");
        let before = win_security::sddl(&dir, win_security::DACL).unwrap();
        let config = dir.join("a").join("b").join("config.toml");
        crate::ZkMinerConfig::default().save(Some(&config)).unwrap();
        let key = dir.join("k1").join("k2").join("key");
        generate_key_file(&key).unwrap();
        let user = current_user_sid().unwrap();
        for made in [
            dir.join("a"),
            dir.join("a").join("b"),
            dir.join("k1"),
            dir.join("k1").join("k2"),
        ] {
            let sddl = win_security::sddl(&made, win_security::DACL).unwrap();
            assert!(
                sddl.starts_with("D:P") && sddl.contains(&user) && !sddl.contains(";;;AU)"),
                "{}: {sddl}",
                made.display()
            );
        }
        assert_eq!(
            win_security::sddl(&dir, win_security::DACL).unwrap(),
            before
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_imported_key_loads_back_and_never_replaces_another() {
        let dir = temp_dir("keyimport");
        let path = dir.join("key");
        let expected = parse_private_key(TEST_KEY).unwrap().address();
        assert_eq!(
            import_key_file(&path, TEST_KEY).unwrap(),
            KeyFile::Imported(expected)
        );
        let loaded = load_from_file(Some(&path.to_string_lossy())).unwrap();
        assert_eq!(loaded.address(), expected);
        // Again, the same key (without its 0x): kept.
        assert_eq!(
            import_key_file(&path, TEST_KEY.trim_start_matches("0x")).unwrap(),
            KeyFile::Kept(expected)
        );
        // Another key over it: refused, naming both addresses, and the file is untouched.
        let other = dir.join("other");
        let KeyFile::Created(other_addr) = generate_key_file(&other).unwrap() else {
            panic!("expected a new key")
        };
        let before = std::fs::read(&other).unwrap();
        let refused = import_key_file(&other, TEST_KEY).unwrap_err().to_string();
        assert!(
            refused.contains(&format!("{other_addr:?}"))
                && refused.contains(&format!("{expected:?}")),
            "{refused}"
        );
        assert_eq!(std::fs::read(&other).unwrap(), before);
        // Not a key: refused without echoing it, and no file is left.
        let bad = dir.join("bad");
        let err = import_key_file(&bad, "0xnot-a-key-value")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("not-a-key-value"), "{err}");
        assert!(!bad.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sddl_is_split_into_owner_dacl_and_sacl() {
        let s = sddl_sections("O:BAG:SYD:PAI(A;;FA;;;SY)(D;OICI;FA;;;WD)S:(ML;;NWNR;;;ME)");
        assert_eq!(s.owner, Some("BA"));
        assert_eq!(s.dacl, Some(("PAI", vec!["A;;FA;;;SY", "D;OICI;FA;;;WD"])));
        assert_eq!(s.sacl, vec!["ML;;NWNR;;;ME"]);
        let s = sddl_sections("O:S-1-5-21-1-2-3-1001D:(A;ID;FA;;;S-1-5-21-1-2-3-1001)");
        assert_eq!(s.owner, Some("S-1-5-21-1-2-3-1001"));
        assert_eq!(s.dacl, Some(("", vec!["A;ID;FA;;;S-1-5-21-1-2-3-1001"])));
        assert_eq!(sddl_sections(""), SddlSections::default());
    }

    /// The owner and DACL of the security descriptor `sddl`, as the checks read a file's: from
    /// the binary form.
    #[cfg(windows)]
    fn view(sddl: &str) -> AclView {
        acl_view(&win_security::binary_descriptor(sddl)).unwrap()
    }

    /// KE-3: a kept key file must be private to the user: owned by them (or Administrators, as
    /// one an administrator copied in), a protected DACL, and grants to the user, SYSTEM and
    /// Administrators only. Judged from the binary descriptor: a conditional entry whose string
    /// literal spells a second owner and DACL (`))O:<user>D:P(...)`, which an SDDL-text reading
    /// took for the real ones) changes nothing.
    #[cfg(windows)]
    #[test]
    fn a_key_file_is_kept_only_when_private_to_the_user() {
        let user = "S-1-5-21-1-2-3-1001";
        let ok = |sddl: &str| key_acl_problems(&view(sddl), user);
        // As `create_private` makes it, and as the README's icacls leaves one an admin copied in.
        assert!(ok(&format!("O:{user}D:P(A;;FA;;;{user})(A;;FA;;;SY)")).is_empty());
        assert!(ok(&format!(
            "O:BAD:PAI(A;;0x1200a9;;;{user})(A;;FA;;;SY)(A;;FA;;;BA)"
        ))
        .is_empty());
        // A deny entry, or one that applies only to children, does not matter.
        assert!(ok(&format!(
            "O:{user}D:P(D;;FA;;;WD)(A;OICIIO;FA;;;BU)(A;;FA;;;{user})"
        ))
        .is_empty());
        // Another owner (a file planted by another user).
        let p = ok(&format!("O:BUD:P(A;;FA;;;{user})"));
        assert!(p.len() == 1 && p[0].contains("S-1-5-32-545"), "{p:?}");
        // Everyone may read it.
        let p = ok(&format!("O:{user}D:P(A;;FA;;;{user})(A;;FR;;;WD)"));
        assert!(p.len() == 1 && p[0].contains("S-1-1-0"), "{p:?}");
        // Inherits from the folder (a file copied in with Explorer).
        let p = ok(&format!("O:{user}D:AI(A;ID;FA;;;{user})(A;ID;FA;;;SY)"));
        assert!(p.len() == 1 && p[0].contains("inherits"), "{p:?}");
        // No DACL at all, an object entry, no owner.
        assert!(!ok(&format!("O:{user}D:NO_ACCESS_CONTROL")).is_empty());
        assert!(!ok(&format!("O:{user}")).is_empty());
        assert!(!ok(&format!(
            "O:{user}D:P(OA;;FA;00000000-0000-0000-0000-000000000001;;{user})"
        ))
        .is_empty());
        assert!(!ok("D:P(A;;FA;;;SY)").is_empty());
        // A file another account owns, Everyone: Full control, and a conditional entry whose
        // literal spells this user as owner and a private DACL: every real problem is named.
        let forged = format!(
            "O:S-1-5-21-9-9-9-2000D:P(A;;FA;;;WD)(XA;;FR;;;WD;(@User.zk == \"))O:{user}D:P(A;;FA;;;SY)(A;;FA;;;{user})\"))"
        );
        let p = ok(&forged);
        assert!(
            p.iter().any(|x| x.contains("owned by S-1-5-21-9-9-9-2000"))
                && p.iter()
                    .any(|x| x.contains("S-1-1-0 (Everyone)") && x.contains("0x1f01ff"))
                && p.iter().any(|x| x.contains("on a condition")),
            "{p:?}"
        );
    }

    /// The binary reader takes what the text cannot be trusted with: the owner and each entry's
    /// kind, flags, rights and SID; a descriptor cut short is an error, never a clean bill.
    #[cfg(windows)]
    #[test]
    fn a_binary_descriptor_is_read_entry_by_entry() {
        let user = "S-1-5-21-1-2-3-1001";
        let v = view(&format!(
            "O:{user}D:PAI(A;;FA;;;{user})(D;;FW;;;WD)(A;ID;FR;;;BU)"
        ));
        assert_eq!(v.owner.as_deref(), Some(user));
        let dacl = v.dacl.unwrap();
        assert!(dacl.protected);
        let kinds: Vec<(u8, u8, Option<&str>)> = dacl
            .entries
            .iter()
            .map(|e| (e.kind, e.flags, e.sid.as_deref()))
            .collect();
        assert_eq!(
            kinds,
            [
                (0, 0, Some(user)),
                (1, 0, Some("S-1-1-0")),
                (0, 0x10, Some("S-1-5-32-545"))
            ]
        );
        let bytes = win_security::binary_descriptor(&format!("O:{user}D:P(A;;FA;;;{user})"));
        assert!(acl_view(&bytes[..bytes.len() - 4]).is_err());
        assert!(acl_view(&[]).is_err());
    }

    /// A grant an older build gave the witness broker's capability on one of the miner's own
    /// secrets is found and taken back (the file is this account's); inherit-only and deny entries
    /// are no grant.
    #[cfg(windows)]
    #[test]
    fn an_appcontainer_grant_on_a_secret_is_taken_back() {
        let user = current_user_sid().unwrap();
        let sids = appcontainer_sids(&view(&format!(
            "O:{user}D:P(A;;FA;;;{user})(A;;FR;;;S-1-15-3-1024-9)(A;IO;FR;;;S-1-15-2-1)\
             (D;;FR;;;S-1-15-2-2)(A;;FR;;;S-1-15-3-1024-9)"
        )));
        assert_eq!(sids, ["S-1-15-3-1024-9"]);
        let dir = temp_dir("ac-grant");
        let key = dir.join("key");
        std::fs::write(&key, b"not a key").unwrap();
        let out = std::process::Command::new("icacls")
            .arg(&key)
            .args(["/grant", "*S-1-15-2-1:(R)"])
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(appcontainer_grants(&key).unwrap(), ["S-1-15-2-1"]);
        assert_eq!(take_back_appcontainer_grants(&key).unwrap(), ["S-1-15-2-1"]);
        assert!(appcontainer_grants(&key).unwrap().is_empty());
        assert!(take_back_appcontainer_grants(&key).unwrap().is_empty());
        assert_eq!(std::fs::read(&key).unwrap(), b"not a key");
        assert!(appcontainer_grants(&dir.join("missing"))
            .unwrap()
            .is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What C:\Program Files gives a file made below it (inherited reading for Users and both
    /// AppContainer groups), and explicit entries for Authenticated Users and ALL RESTRICTED
    /// APPLICATION PACKAGES: each is an exposure of a secret file (the config), and the remedy takes
    /// them all away, the inherited ones by turning inheritance off, the file's own by SID.
    #[cfg(windows)]
    #[test]
    fn every_group_program_files_grants_is_an_exposure_and_the_remedy_removes_it() {
        let user = "S-1-5-21-1-2-3-1001";
        let path = std::path::Path::new(r"C:\Program Files\zkminer\config.toml");
        let inherited = format!(
            "O:BAD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;BU)(A;ID;0x1200a9;;;AC)\
             (A;ID;0x1200a9;;;S-1-15-2-2)(A;;FR;;;{user})"
        );
        let e = key_file_exposure(&view(&inherited), user, path).expect("open");
        for sid in ["S-1-5-32-545", "S-1-15-2-1", "S-1-15-2-2"] {
            assert!(e.why.contains(sid), "{sid}: {}", e.why);
        }
        assert!(e.fix.contains("/inheritance:r /grant:r"), "{}", e.fix);
        let own = format!("O:BAD:P(A;;FA;;;SY)(A;;FR;;;AU)(A;;FR;;;S-1-15-2-2)(A;;FR;;;{user})");
        let e = key_file_exposure(&view(&own), user, path).expect("open");
        for sid in ["S-1-5-11", "S-1-15-2-2"] {
            assert!(e.why.contains(sid), "{sid}: {}", e.why);
            assert!(
                e.fix.contains(&format!("/remove:g \"*{sid}\"")),
                "{}",
                e.fix
            );
        }
    }

    /// A key file other accounts may open (Everyone, Users, another owner: what Linux pages as
    /// KEY-FILE-READABLE) is an exposure; one that only inherits from a folder that grants no one
    /// else is not. The remedy names every account by SID, quoted, removes the file's own entries
    /// for others (which `/inheritance:r` keeps) and makes the user the owner first when someone
    /// else is.
    #[cfg(windows)]
    #[test]
    fn a_key_file_others_can_open_is_an_exposure_with_a_remedy_for_both_shells() {
        let user = "S-1-5-21-1-2-3-1001";
        let path = std::path::Path::new(r"C:\zk dir\key");
        let exposure = |sddl: &str| key_file_exposure(&view(sddl), user, path);
        // Private, made by `create_private` or inherited from the profile: no exposure.
        assert_eq!(
            exposure(&format!("O:{user}D:P(A;;FA;;;{user})(A;;FA;;;SY)")),
            None
        );
        assert_eq!(
            exposure(&format!(
                "O:{user}D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;{user})"
            )),
            None
        );
        // Everyone may read it, by an entry of its own: removed by name.
        let e = exposure(&format!("O:{user}D:AI(A;;FR;;;WD)(A;ID;FA;;;{user})")).unwrap();
        assert!(e.why.contains("S-1-1-0 (Everyone)"), "{e:?}");
        assert_eq!(
            e.fix,
            format!(
                r#"icacls "C:\zk dir\key" /inheritance:r /grant:r "*{user}:F" "*S-1-5-18:F" /remove:g "*S-1-1-0""#
            )
        );
        // A folder under C:\ lets Authenticated Users and Users in: inherited, so no removal.
        let e = exposure(&format!(
            "O:{user}D:AI(A;ID;0x1301bf;;;AU)(A;ID;0x1200a9;;;BU)(A;ID;FA;;;{user})"
        ))
        .unwrap();
        assert!(
            e.why.contains("Authenticated Users") && e.why.contains("(Users)"),
            "{e:?}"
        );
        assert!(
            !e.fix.contains("/remove") && !e.fix.contains("%"),
            "{}",
            e.fix
        );
        // Another owner: made the user's first.
        let e = exposure(&format!("O:BUD:P(A;;FA;;;{user})")).unwrap();
        assert!(e.why.contains("owned by S-1-5-32-545"), "{e:?}");
        assert!(
            e.fix.starts_with(&format!(
                r#"icacls "C:\zk dir\key" /setowner "*{user}"`, then `icacls"#
            )),
            "{}",
            e.fix
        );
        // Every account is quoted, and none is a name a shell expands; quoted in a message, each
        // command stands in backticks of its own.
        for arg in e.fix.split(' ').filter(|a| a.contains("*S-")) {
            assert!(
                arg.starts_with("\"*S-") && arg.trim_end_matches([',', '`']).ends_with('"'),
                "{arg}"
            );
        }
        let quoted = format!("run `{}`", e.fix);
        assert_eq!(quoted.matches('`').count(), 4, "{quoted}");
        let text = key_file_readable_text(r"C:\zk dir\key", &e);
        assert!(text.starts_with("PAGE: KEY-FILE-READABLE "), "{text}");
    }

    #[test]
    fn the_env_key_remedy_imports_and_checks_before_it_deletes() {
        for location in [
            r"HKCU\Environment (ZKMINER_PRIVATE_KEY)",
            r"HKLM\SYSTEM\CurrentControlSet\Services\zkminer\Parameters (AppEnvironmentExtra)",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment (ZKMINER_PRIVATE_KEY)",
        ] {
            let steps = key_env_move_steps("ZKMINER_PRIVATE_KEY", location);
            let at = |needle: &str| {
                steps
                    .find(needle)
                    .unwrap_or_else(|| panic!("no {needle:?} in {steps}"))
            };
            assert!(at("--import-env-key") < at("zkminer status"), "{steps}");
            assert!(at("zkminer status") < at("delete"), "{steps}");
            assert!(at("delete") < at("rotate"), "{steps}");
            assert!(!steps.contains("--generate-key"), "{steps}");
        }
        assert!(
            key_env_move_steps("ZKMINER_PRIVATE_KEY", r"HKCU\Environment (X)")
                .contains("SetEnvironmentVariable('ZKMINER_PRIVATE_KEY', $null, 'User')")
        );
        assert!(key_env_move_steps("MY_KEY", r"HKCU\Environment (MY_KEY)")
            .contains("--import-env-key --key-env-var MY_KEY"));
        assert!(key_env_move_steps(
            "K",
            r"HKLM\SYSTEM\x\Services\svc\Parameters (AppEnvironmentExtra)"
        )
        .contains("nssm edit"));
    }

    /// HT-1: a path inside a sync client's folder is found, by whole components (without case on
    /// Windows); a sibling with a longer name, or a root naming no folder, is not.
    #[test]
    fn a_path_in_a_cloud_synced_folder_is_found() {
        let base = std::env::temp_dir().join("zkminer-cloud-test");
        let roots = vec![
            ("OneDrive".to_string(), base.join("OneDrive")),
            ("Dropbox".to_string(), base.join("Dropbox")),
        ];
        let found = |p: &std::path::Path, ignore_case| cloud_synced_root(p, &roots, ignore_case);
        let hit = found(&base.join("OneDrive").join("Documents").join("key"), false).unwrap();
        assert!(
            hit.starts_with("OneDrive (") && hit.contains("OneDrive"),
            "{hit}"
        );
        assert!(found(&base.join("Dropbox"), false)
            .unwrap()
            .starts_with("Dropbox"));
        assert!(found(&base.join("OneDrive - Contoso").join("key"), false).is_none());
        assert!(found(&base.join(".zkminer").join("key"), false).is_none());
        assert!(found(&base.join("onedrive").join("key"), false).is_none());
        assert!(found(&base.join("onedrive").join("key"), true).is_some());
        // A variable set to a bare root names no folder: ignored.
        let bare = vec![("OneDrive".to_string(), std::path::PathBuf::from("/"))];
        assert!(cloud_synced_root(&base.join("key"), &bare, false).is_none());
    }

    /// macOS: iCloud Drive and the File Provider folders in ~/Library/CloudStorage are sync roots,
    /// matched without case; ~/Desktop is not one.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_sync_folders_are_found() {
        let home = std::env::temp_dir().join(format!("zkminer-macos-sync-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let icloud = home.join("Library/Mobile Documents/com~apple~CloudDocs");
        std::fs::create_dir_all(icloud.join("Desktop")).unwrap();
        std::fs::create_dir_all(home.join("Library/CloudStorage/GoogleDrive-me@example.com"))
            .unwrap();
        std::fs::create_dir_all(home.join("Library/CloudStorage/.hidden")).unwrap();
        let roots = macos_cloud_sync_roots(&home);
        let found = |p: &std::path::Path| cloud_synced_root(p, &roots, true);
        assert!(found(&icloud.join("key"))
            .unwrap()
            .starts_with("iCloud Drive"));
        // Matched without case (APFS); Desktop is never taken for synced.
        assert!(found(&home.join("Library/mobile documents/com~apple~clouddocs/k")).is_some());
        assert!(found(&home.join("Desktop").join("key")).is_none());
        assert!(
            found(&home.join("Library/CloudStorage/GoogleDrive-me@example.com/My Drive/key"))
                .unwrap()
                .starts_with("GoogleDrive (")
        );
        assert!(roots.iter().all(|(_, r)| !r.ends_with(".hidden")));
        assert!(found(&home.join(".zkminer").join("key")).is_none());
        let _ = std::fs::remove_dir_all(&home);
    }

    /// KE-1 (7a): a key file is labelled no-read-up from its creation, so no restore point holds
    /// a copy Low-integrity processes can read; and a file made that way is kept.
    #[cfg(windows)]
    #[test]
    fn a_created_key_file_is_labelled_and_kept() {
        let dir = temp_dir("keylabel");
        let made = dir.join("made");
        let imported = dir.join("imported");
        generate_key_file(&made).unwrap();
        import_key_file(&imported, TEST_KEY).unwrap();
        for path in [&made, &imported] {
            let sddl = win_security::sddl(path, win_security::LABEL).unwrap();
            let sacl = sddl_sections(&sddl).sacl;
            assert!(
                sacl.iter().any(|ace| {
                    let f: Vec<&str> = ace.split(';').collect();
                    f.first() == Some(&"ML")
                        && f.get(2)
                            .is_some_and(|p| p.contains("NR") && p.contains("NX"))
                        && f.get(5) == Some(&"ME")
                }),
                "{}: {sddl}",
                path.display()
            );
            check_private(path).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// KE-3 on a real file: one Everyone may read, or one whose ACL inherits from its folder, is
    /// not adopted as the key.
    #[cfg(windows)]
    #[test]
    fn a_key_file_others_can_open_is_not_kept() {
        let dir = temp_dir("keyacl");
        let user = current_user_sid().unwrap();
        let everyone = dir.join("everyone");
        let inherited = dir.join("inherited");
        {
            use std::io::Write;
            let mut f = create_with_sddl(
                &everyone,
                &format!("O:{user}D:P(A;;FA;;;{user})(A;;FR;;;WD)"),
            )
            .unwrap();
            f.write_all(TEST_KEY.as_bytes()).unwrap();
        }
        std::fs::write(&inherited, TEST_KEY).unwrap();
        let e = generate_key_file(&everyone).unwrap_err().to_string();
        assert!(e.contains("S-1-1-0") && e.contains("icacls"), "{e}");
        let e = import_key_file(&inherited, TEST_KEY)
            .unwrap_err()
            .to_string();
        assert!(e.contains("inherits"), "{e}");
        assert_eq!(file_owner_sid(&everyone).as_deref(), Some(user.as_str()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A key file another account could have planted, with a conditional entry whose string
    /// literal spells this user as its owner and a private DACL: still named as open to Everyone,
    /// never kept as the key, and paged as readable (an SDDL-text reading of it found nothing).
    #[cfg(windows)]
    #[test]
    fn a_conditional_entry_cannot_make_a_key_file_look_private() {
        use std::io::Write;
        let dir = temp_dir("keyacl-forged");
        let user = current_user_sid().unwrap();
        let forged = dir.join("key");
        let sddl = format!(
            "O:{user}D:P(A;;FA;;;WD)(XA;;FR;;;WD;(@User.zk == \"))O:{user}D:P(A;;FA;;;SY)(A;;FA;;;{user})\"))"
        );
        {
            let mut f = create_with_sddl(&forged, &sddl).unwrap();
            f.write_all(TEST_KEY.as_bytes()).unwrap();
        }
        let (problems, fix) = windows_key_acl_problems(&forged).expect("not private");
        assert!(
            problems.iter().any(|p| p.contains("S-1-1-0 (Everyone)")),
            "{problems:?}"
        );
        assert!(fix.contains("/remove:g \"*S-1-1-0\""), "{fix}");
        let refused = generate_key_file(&forged).unwrap_err().to_string();
        assert!(refused.contains("not private"), "{refused}");
        assert!(windows_key_file_exposure(&forged).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// At load, as at `generate`/`import`: a key file others may open is named (the load warns and
    /// goes on, as a unix mode does), and a private one is not.
    #[cfg(windows)]
    #[test]
    fn a_loaded_key_file_others_can_open_is_named() {
        let dir = temp_dir("keyacl-load");
        let user = current_user_sid().unwrap();
        let everyone = dir.join("everyone");
        let private = dir.join("private");
        for (path, sddl) in [
            (
                &everyone,
                format!("O:{user}D:P(A;;FA;;;{user})(A;;FR;;;WD)"),
            ),
            (&private, format!("O:{user}D:P(A;;FA;;;{user})")),
        ] {
            use std::io::Write;
            let mut f = create_with_sddl(path, &sddl).unwrap();
            f.write_all(TEST_KEY.as_bytes()).unwrap();
        }
        let (problems, fix) = windows_key_acl_problems(&everyone).expect("named");
        assert!(
            problems.iter().any(|p| p.contains("S-1-1-0")),
            "{problems:?}"
        );
        assert!(
            fix.contains("/remove:g \"*S-1-1-0\"") && !fix.contains('%'),
            "{fix}"
        );
        assert_eq!(windows_key_acl_problems(&private), None);
        assert!(
            load_from_file(everyone.to_str()).is_ok(),
            "a warning, not a refusal"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// On real files: a key file Everyone may read, and one in a folder that lets Users in, are
    /// exposures and their pages say so; the remedy printed, run as typed in cmd and in PowerShell
    /// (a script line is a typed line), leaves each private ([`check_private`] passes), and a
    /// private key file is no exposure.
    #[cfg(windows)]
    #[test]
    fn the_key_file_remedy_works_in_cmd_and_powershell() {
        use std::os::windows::process::CommandExt;
        let dir = temp_dir("key-remedy");
        let open_dir = dir.join("open folder");
        std::fs::create_dir_all(&open_dir).unwrap();
        let grant = |path: &std::path::Path, ace: &str| {
            let out = std::process::Command::new("icacls")
                .arg(path)
                .args(["/grant", ace])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stdout)
            );
        };
        // Files made in this folder inherit a grant to Users, as one below C:\ does.
        grant(&open_dir, "*S-1-5-32-545:(OI)(R)");
        let made = |name: &str| {
            let path = open_dir.join(name);
            std::fs::write(&path, TEST_KEY).unwrap();
            grant(&path, "*S-1-1-0:(R)");
            path
        };
        let (by_cmd, by_powershell) = (made("cmd key"), made("ps key"));
        let private = dir.join("private");
        generate_key_file(&private).unwrap();
        assert_eq!(windows_key_file_exposure(&private), None);
        for (path, shell) in [(&by_cmd, "cmd"), (&by_powershell, "powershell")] {
            let exposure = windows_key_file_exposure(path).expect("an exposure");
            assert!(
                exposure.why.contains("Everyone") && exposure.why.contains("(Users)"),
                "{exposure:?}"
            );
            let wallet = WalletConfig {
                key_source: "file".into(),
                key_file_path: Some(path.to_string_lossy().into_owned()),
                ..Default::default()
            };
            let page = key_file_readable_page(&wallet).expect("a page");
            assert!(page.starts_with("PAGE: KEY-FILE-READABLE "), "{page}");
            // Each command as pasted on its own (the text quotes each in backticks of its own).
            for command in exposure.fix.split("`, then `") {
                let status = if shell == "cmd" {
                    std::process::Command::new("cmd")
                        .arg("/c")
                        .raw_arg(command)
                        .output()
                        .unwrap()
                } else {
                    let script = dir.join("remedy.ps1");
                    std::fs::write(&script, command).unwrap();
                    std::process::Command::new("powershell")
                        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
                        .arg(&script)
                        .output()
                        .unwrap()
                };
                assert!(
                    status.status.success(),
                    "{shell}: {command}: {}",
                    String::from_utf8_lossy(&status.stdout)
                );
            }
            assert_eq!(windows_key_file_exposure(path), None, "{shell}");
            assert_eq!(key_file_readable_page(&wallet), None, "{shell}");
            check_private(path).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
