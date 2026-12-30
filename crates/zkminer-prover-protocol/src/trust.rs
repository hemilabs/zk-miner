//! Whether someone else on this host could replace a program before this account runs it.
//!
//! What the miner or one of its workers starts runs as the miner's account: beside the miner
//! that is the signing key and the stake. A program taken from `PATH` is only as safe as every
//! directory on the way to it: a `PATH` entry can be a directory another user made (and owns,
//! whatever its access list says today), or one below a directory another user can rename. So:
//!
//! - `PATH`'s empty and relative entries are never searched ([`path_dirs`]);
//! - a program found on `PATH` is run only when no one but this account and the system's own
//!   principals (root; on Windows SYSTEM, Administrators and TrustedInstaller) owns it, can write
//!   it, or can swap it or a directory on the way to it ([`replace_refusal`]);
//! - on Windows the tools the system or a driver installs are started from the system directory
//!   by their full path, never by name ([`nvidia_smi`], `powershell`), and a tool that has to come
//!   from `PATH` is held to the rule above ([`path_tool`]). A name alone is looked for beside the
//!   program, in the system directories and then in every `PATH` directory, the relative ones
//!   included, and the first file of that name is run.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The directories of `PATH` (`path_var`) that are searched for a program: the absolute ones. An
/// empty or relative entry names a directory below the current one, wherever this process was
/// started from (a downloads folder, `/tmp`), and what is found there runs as this account.
pub fn path_dirs(path_var: &OsStr) -> Vec<PathBuf> {
    std::env::split_paths(path_var)
        .filter(|dir| dir.is_absolute())
        .collect()
}

/// A `Command` for `nvidia-smi`. On Windows the one in the system directory, where NVIDIA's
/// driver installs it; where an older driver package left it elsewhere, the first on `PATH` that
/// no one else could replace (`on_path`); if there is neither, a command that fails to start as
/// one for a missing program does. Elsewhere `nvidia-smi` by name.
pub fn nvidia_smi() -> Command {
    #[cfg(windows)]
    {
        let in_system = system_directory()
            .map(|dir| dir.join(NVIDIA_SMI_EXE))
            .unwrap_or_default();
        if in_system.is_file() {
            return Command::new(in_system);
        }
        Command::new(on_path(NVIDIA_SMI_EXE).unwrap_or(in_system))
    }
    #[cfg(not(windows))]
    {
        Command::new("nvidia-smi")
    }
}

/// A `Command` for a tool with no place of its own in the system, which its installer puts on
/// `PATH` (`docker`). On Windows the first `<name>.exe` on `PATH` that no one else could replace
/// (`on_path`), or a command that fails to start; elsewhere `name` as it is.
pub fn path_tool(name: &str) -> Command {
    #[cfg(windows)]
    {
        Command::new(on_path(&format!("{name}.exe")).unwrap_or_default())
    }
    #[cfg(not(windows))]
    {
        Command::new(name)
    }
}

/// Why another user could replace the file or directory of mode `mode` owned by `uid`, if one
/// could: it belongs to someone other than root and `own`, or its group or others may write it. A
/// symbolic link's own mode means nothing. A sticky directory (`/tmp`) lets no one replace what is
/// not theirs in it, so it is fine above what is checked, but not as a directory searched for
/// programs (`searched`), where anyone could add one.
#[cfg(any(unix, test))]
pub fn replace_risk(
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

/// For each of `targets` (path, searched for programs) and every directory above it, both as named
/// and with links resolved, that another user could replace ([`replace_risk`]): the path and why.
/// What is missing is skipped (said elsewhere).
#[cfg(unix)]
pub fn replace_problems(targets: &[(PathBuf, bool)]) -> Vec<(PathBuf, String)> {
    use std::os::unix::fs::MetadataExt;
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid cannot fail.
    let own = unsafe { geteuid() };
    // Each path once, searched if it is searched for any target.
    let mut paths: std::collections::BTreeMap<PathBuf, bool> = std::collections::BTreeMap::new();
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

/// Why `program`, found in a directory of `PATH`, is not to be run: someone other than root and
/// this user owns or can write it, the directory it is in (where anyone who can write could add a
/// program of any name: a sticky one counts) or a directory above ([`replace_problems`]). `None`
/// if no one else can.
#[cfg(unix)]
pub fn replace_refusal(program: &Path) -> Option<String> {
    let mut targets = vec![(program.to_path_buf(), false)];
    targets.extend(
        program
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .map(|dir| (dir.to_path_buf(), true)),
    );
    replace_problems(&targets)
        .into_iter()
        .next()
        .map(|(path, why)| format!("{} {why}", path.display()))
}

#[cfg(windows)]
pub use windows::*;

#[cfg(windows)]
mod windows {
    use super::*;
    use std::ffi::{c_void, OsString};
    use std::io;
    use std::os::windows::ffi::OsStringExt;

    /// SYSTEM, Administrators and TrustedInstaller: the principals that may own and write what
    /// the miner runs, with the miner's own account.
    pub const TRUSTED_WRITERS: [&str; 3] = [
        "S-1-5-18",
        "S-1-5-32-544",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    ];

    const DELETE: u32 = 0x1_0000;

    /// The rights in a file or directory ACE that let its holder replace what is there, or put
    /// something new there: write or append (add a file or subdirectory), delete it or a child,
    /// change its DACL or owner, and the generic rights that include those.
    pub const REPLACE_RIGHTS: u32 =
        0x2 | 0x4 | 0x40 | DELETE | 0x4_0000 | 0x8_0000 | 0x4000_0000 | 0x1000_0000;

    /// The rights in a directory ACE that let its holder take away what is in it, or the
    /// directory itself, and put another in its place: delete a child, delete (so rename) the
    /// directory, change its DACL or owner, and the generic right that includes those. Adding a
    /// new entry is not one of them: what is there already is found by its name.
    const MOVE_RIGHTS: u32 = 0x40 | DELETE | 0x4_0000 | 0x8_0000 | 0x1000_0000;

    /// `FILE_WRITE_ATTRIBUTES`.
    const WRITE_ATTRIBUTES: u32 = 0x100;

    /// The rights in a link's own ACE (a junction's, a symbolic link's, a volume mount point's)
    /// that let its holder point it somewhere else or put another in its place: those of
    /// [`REPLACE_RIGHTS`] and `FILE_WRITE_ATTRIBUTES` (0x500D0146 in all). A handle with only
    /// `FILE_ADD_FILE` (0x2), only `FILE_ADD_SUBDIRECTORY` (0x4) or only `FILE_WRITE_ATTRIBUTES`
    /// rewrites a junction's target (`FSCTL_SET_REPARSE_POINT`, measured on NTFS); one with
    /// `READ_CONTROL`, `FILE_READ_ATTRIBUTES` or `FILE_WRITE_EA` alone does not. Deleting the
    /// link to make another is `DELETE` on it, here too, or `FILE_DELETE_CHILD` on the directory
    /// it is in, which is held to [`Place::Above`] (or stricter) itself.
    pub const LINK_RIGHTS: u32 = REPLACE_RIGHTS | WRITE_ATTRIBUTES;

    /// The rights in the ACE of the program, or of the directory it is in, that let its holder
    /// change what runs: [`REPLACE_RIGHTS`] and `FILE_WRITE_ATTRIBUTES`, with which alone a handle
    /// turns a program file into a reparse point (an app execution alias, a third party's tag) and
    /// back again, no privilege needed (measured): every start of it then fails, and where an
    /// alias names a package that is installed, it may start something else.
    pub const TARGET_RIGHTS: u32 = REPLACE_RIGHTS | WRITE_ATTRIBUTES;

    /// Where a path stands to the program that is checked.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Place {
        /// The program itself, or the directory it is in: no one else may write or delete it, put
        /// something new there or change its attributes ([`TARGET_RIGHTS`]). The directory's label
        /// must not give what is made in it a Low one either: the libraries beside the program are
        /// loaded from it.
        Target,
        /// A directory above: no one else may rename or delete it or what is in it.
        Above,
        /// The root of a volume, above: as [`Place::Above`], but a root cannot itself be renamed
        /// or deleted, whoever its access list says may (a data volume's gives every user that).
        Root,
        /// A link on the way, the program itself or a directory, wherever it stands (a junction,
        /// a symbolic link, a volume mount point: any reparse point): no one else may point it
        /// somewhere else or replace it ([`LINK_RIGHTS`]). Where it points is checked as well,
        /// with the links resolved.
        Link,
    }

    impl Place {
        /// Which of two places a path that stands at both is held to: the stricter.
        fn stricter(self, other: Place) -> Place {
            let rank = |place: Place| match place {
                Place::Root => 0,
                Place::Above => 1,
                Place::Target => 2,
                Place::Link => 3,
            };
            if rank(other) > rank(self) {
                other
            } else {
                self
            }
        }
    }

    /// A mandatory label below Medium integrity on a file or directory: every process of this
    /// account at Low integrity (a worker that ran a requester's guest among them) may change
    /// what carries it. No label at all is the system's own Medium one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct LowLabel {
        /// The label entry, as SDDL: `(ML;OICI;NW;;;LW)`.
        pub ace: String,
        /// It came from a directory above (`ID`), whose own label is where it is mended.
        pub inherited: bool,
        /// It is not the directory's own label but the one what is made in it gets (`IO`): the
        /// files in it, the libraries beside a program among them.
        pub for_contents: bool,
    }

    /// Who besides [`TRUSTED_WRITERS`] and this account can replace a file or directory.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Replacers {
        /// Its owner, when that is someone else: an owner may always rewrite the access list.
        pub owner: Option<String>,
        /// Those its access list lets write it, or (`above`) move what is in it.
        pub writers: Vec<String>,
        /// A directory above what is checked ([`Place::Above`], [`Place::Root`]).
        pub above: bool,
        /// A link on the way ([`Place::Link`]): the writers can point it somewhere else.
        pub link: bool,
        /// Its mandatory label lets a Low-integrity process of this account change it.
        pub low_label: Option<LowLabel>,
        /// The root of a network drive: who may change what is there is the server's to say,
        /// and this computer's integrity labels do not hold there.
        pub remote: bool,
        /// A folder or file a sync client keeps in step with an online account (OneDrive, a
        /// SharePoint or Teams library, another Cloud Files provider), as it stands here: whoever
        /// can change that account's files has the client write them here, as this account.
        pub cloud: bool,
    }

    impl Replacers {
        pub fn is_empty(&self) -> bool {
            self.owner.is_none()
                && self.writers.is_empty()
                && self.low_label.is_none()
                && !self.remote
                && !self.cloud
        }

        /// What is wrong, to follow the path in a sentence (`is owned by …`, `can be written by
        /// …`), or `None` if nothing is.
        pub fn describe(&self) -> Option<String> {
            let mut parts = Vec::new();
            if self.cloud {
                parts.push(
                    "is kept in step with an online account by a sync client (OneDrive, a \
                     SharePoint library): whoever can change that account's files there replaces it \
                     here, as this account"
                        .to_string(),
                );
            }
            if self.remote {
                parts.push(
                    "is a network drive, where the server decides who may change what is on it and \
                     this computer's integrity labels do not hold"
                        .to_string(),
                );
            }
            if let Some(owner) = &self.owner {
                parts.push(format!("is owned by {}", principal_name(owner)));
            }
            if !self.writers.is_empty() {
                let names = self
                    .writers
                    .iter()
                    .map(|sid| principal_name(sid))
                    .collect::<Vec<_>>()
                    .join(", ");
                parts.push(if self.link {
                    format!("is a link {names} can point somewhere else or replace")
                } else if self.above {
                    format!("lets {names} rename or delete it or what is in it")
                } else {
                    format!("can be written by {names}")
                });
            }
            if let Some(label) = &self.low_label {
                parts.push(if label.for_contents {
                    format!(
                        "gives what is made in it a Low integrity label ({}), so every \
                         Low-integrity process of this account, a worker that ran a requester's \
                         guest among them, can change the files in it",
                        label.ace
                    )
                } else {
                    format!(
                        "carries a Low integrity label ({}), so every Low-integrity process of \
                         this account, a worker that ran a requester's guest among them, can \
                         change it",
                        label.ace
                    )
                });
            }
            (!parts.is_empty()).then(|| parts.join(" and "))
        }
    }

    /// A name for a SID an operator knows: a well-known one's, else the account's as the system
    /// resolves it (`DOMAIN\name`), with the SID; the bare SID when it does not resolve.
    pub fn principal_name(sid: &str) -> String {
        let name = match sid {
            "S-1-1-0" => "Everyone",
            "S-1-5-11" => "Authenticated Users",
            "S-1-5-32-545" => "Users",
            "S-1-5-4" => "INTERACTIVE",
            "S-1-5-32-546" => "Guests",
            "S-1-3-0" => "CREATOR OWNER",
            "S-1-3-4" => "OWNER RIGHTS",
            "S-1-15-2-1" => "ALL APPLICATION PACKAGES",
            _ => {
                return match account_name(sid) {
                    Some(name) => format!("{name} ({sid})"),
                    None => sid.to_string(),
                }
            }
        };
        format!("{name} ({sid})")
    }

    /// The account `sid` (`S-1-…`) names, as `DOMAIN\name` (or `name` with no domain), where
    /// the system can resolve it.
    fn account_name(sid: &str) -> Option<String> {
        #[link(name = "advapi32")]
        extern "system" {
            fn ConvertStringSidToSidW(string: *const u16, sid: *mut *mut c_void) -> i32;
            fn LookupAccountSidW(
                system: *const u16,
                sid: *mut c_void,
                name: *mut u16,
                name_len: *mut u32,
                domain: *mut u16,
                domain_len: *mut u32,
                kind: *mut u32,
            ) -> i32;
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn LocalFree(mem: *mut c_void) -> *mut c_void;
        }
        let text: Vec<u16> = sid.encode_utf16().chain([0]).collect();
        let mut binary = std::ptr::null_mut();
        // SAFETY: a NUL-terminated string and an out pointer; the SID is freed below.
        if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut binary) } == 0 {
            return None;
        }
        let (mut name, mut domain) = ([0u16; 256], [0u16; 256]);
        let (mut name_len, mut domain_len, mut kind) = (256u32, 256u32, 0u32);
        // SAFETY: a valid SID and buffers of the lengths given.
        let found = unsafe {
            LookupAccountSidW(
                std::ptr::null(),
                binary,
                name.as_mut_ptr(),
                &mut name_len,
                domain.as_mut_ptr(),
                &mut domain_len,
                &mut kind,
            )
        } != 0;
        // SAFETY: allocated by ConvertStringSidToSidW, freed once.
        unsafe { LocalFree(binary) };
        if !found {
            return None;
        }
        let name = String::from_utf16_lossy(&name[..(name_len as usize).min(name.len())]);
        let domain = String::from_utf16_lossy(&domain[..(domain_len as usize).min(domain.len())]);
        Some(if domain.is_empty() {
            name
        } else {
            format!("{domain}\\{name}")
        })
    }

    /// `S-1-…` for a binary SID, or `None` if `sid` is not one.
    pub fn sid_string(sid: &[u8]) -> Option<String> {
        let count = usize::from(*sid.get(1)?);
        if sid.len() < 8 + 4 * count || sid[0] != 1 {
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

    fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
        bytes
            .get(at..at + 2)
            .map(|s| u16::from_le_bytes([s[0], s[1]]))
    }

    fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
        bytes
            .get(at..at + 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    /// What the ACE of type `kind` and `size` bytes at `at` in `acl` grants: `Some((mask, SID))`
    /// for an allow ACE of a kind the file system weighs, `None` for a deny ACE (it never grants),
    /// `Err` for any other kind, which this check cannot read and so cannot say is harmless.
    ///
    /// The allow kinds: the plain one and the callback one (mask, then the SID; a callback ACE's
    /// condition follows the SID and is not weighed: it may hold), and the object and
    /// callback-object ones, which NTFS stores and honours on a file as well (mask, a flags word,
    /// then the object type GUID and the inherited object type GUID each where its flag says, then
    /// the SID; the GUIDs are not weighed either).
    fn ace_grant(
        acl: &[u8],
        at: usize,
        kind: u8,
        size: usize,
    ) -> Result<Option<(u32, &[u8])>, &'static str> {
        const ACCESS_ALLOWED_ACE: u8 = 0x0;
        const ACCESS_DENIED_ACE: u8 = 0x1;
        const ACCESS_ALLOWED_OBJECT_ACE: u8 = 0x5;
        const ACCESS_DENIED_OBJECT_ACE: u8 = 0x6;
        const ACCESS_ALLOWED_CALLBACK_ACE: u8 = 0x9;
        const ACCESS_DENIED_CALLBACK_ACE: u8 = 0xA;
        const ACCESS_ALLOWED_CALLBACK_OBJECT_ACE: u8 = 0xB;
        const ACCESS_DENIED_CALLBACK_OBJECT_ACE: u8 = 0xC;
        const ACE_OBJECT_TYPE_PRESENT: u32 = 0x1;
        const ACE_INHERITED_OBJECT_TYPE_PRESENT: u32 = 0x2;
        let end = at + size;
        let sid_at = match kind {
            ACCESS_ALLOWED_ACE | ACCESS_ALLOWED_CALLBACK_ACE => at + 8,
            ACCESS_ALLOWED_OBJECT_ACE | ACCESS_ALLOWED_CALLBACK_OBJECT_ACE => {
                let flags = u32_at(acl, at + 8)
                    .filter(|_| at + 12 <= end)
                    .ok_or("ACE out of bounds")?;
                let guids = [ACE_OBJECT_TYPE_PRESENT, ACE_INHERITED_OBJECT_TYPE_PRESENT]
                    .iter()
                    .filter(|flag| flags & **flag != 0)
                    .count();
                at + 12 + 16 * guids
            }
            ACCESS_DENIED_ACE
            | ACCESS_DENIED_OBJECT_ACE
            | ACCESS_DENIED_CALLBACK_ACE
            | ACCESS_DENIED_CALLBACK_OBJECT_ACE => return Ok(None),
            _ => return Err("an ACE of a kind this check does not read"),
        };
        let mask = u32_at(acl, at + 4).ok_or("ACE out of bounds")?;
        let sid = acl.get(sid_at..end).ok_or("ACE out of bounds")?;
        Ok(Some((mask, sid)))
    }

    /// The SIDs the DACL of the self-relative security descriptor `descriptor` grants any of
    /// `rights` on the object itself or, with `below`, on what is made inside it too (an ACE
    /// inherited by files or subdirectories counts, inherit-only or not): for a directory whose
    /// whole tree matters, as the retention store's. Every allow ACE the file system weighs is read
    /// ([`ace_grant`]: plain, callback, object, callback-object); deny ACEs are not weighed, so a
    /// SID listed here may in fact be denied. `Err` for a descriptor that cannot be read or holds
    /// an ACE of another kind (who that one lets in cannot be told), `Ok(["S-1-1-0"])` (Everyone)
    /// for one with no DACL.
    pub fn dacl_grantees(
        descriptor: &[u8],
        rights: u32,
        below: bool,
    ) -> Result<Vec<String>, &'static str> {
        const SE_DACL_PRESENT: u16 = 0x4;
        const SE_SELF_RELATIVE: u16 = 0x8000;
        const OBJECT_INHERIT_ACE: u8 = 0x1;
        const CONTAINER_INHERIT_ACE: u8 = 0x2;
        const INHERIT_ONLY_ACE: u8 = 0x8;
        let control = u16_at(descriptor, 2).ok_or("too short")?;
        if control & SE_SELF_RELATIVE == 0 {
            return Err("not self-relative");
        }
        let dacl_at = u32_at(descriptor, 16).ok_or("too short")? as usize;
        if control & SE_DACL_PRESENT == 0 || dacl_at == 0 {
            return Ok(vec!["S-1-1-0".to_string()]);
        }
        let acl = descriptor.get(dacl_at..).ok_or("DACL out of bounds")?;
        let count = u16_at(acl, 4).ok_or("DACL too short")?;
        let mut at = 8;
        let mut grantees: Vec<String> = Vec::new();
        for _ in 0..count {
            let kind = *acl.get(at).ok_or("ACE out of bounds")?;
            let flags = *acl.get(at + 1).ok_or("ACE out of bounds")?;
            let size = usize::from(u16_at(acl, at + 2).ok_or("ACE out of bounds")?);
            if size < 8 || at + size > acl.len() {
                return Err("ACE out of bounds");
            }
            let applies = flags & INHERIT_ONLY_ACE == 0
                || (below && flags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) != 0);
            if let Some((mask, sid)) = ace_grant(acl, at, kind, size)? {
                if applies && mask & rights != 0 {
                    let sid = sid_string(sid).ok_or("an ACE with a bad SID")?;
                    if !grantees.contains(&sid) {
                        grantees.push(sid);
                    }
                }
            }
            at += size;
        }
        Ok(grantees)
    }

    /// The owner in the self-relative security descriptor `descriptor`, as `S-1-…`. `Err` for a
    /// descriptor that cannot be read or names no owner.
    pub fn descriptor_owner(descriptor: &[u8]) -> Result<String, &'static str> {
        const SE_SELF_RELATIVE: u16 = 0x8000;
        if u16_at(descriptor, 2).ok_or("too short")? & SE_SELF_RELATIVE == 0 {
            return Err("not self-relative");
        }
        let owner_at = u32_at(descriptor, 4).ok_or("too short")? as usize;
        if owner_at == 0 {
            return Err("no owner");
        }
        let owner = descriptor.get(owner_at..).ok_or("owner out of bounds")?;
        sid_string(owner).ok_or("a bad owner SID")
    }

    /// The mandatory label in the SACL of the self-relative security descriptor `descriptor`
    /// that lets a Low-integrity process change the object: its own label (an entry that is not
    /// inherit-only) below Medium integrity, or with `contents` also an inheritable one below
    /// Medium, which what is made in it gets. `None` where there is no such label: no label at
    /// all is the system's own Medium, and one at Medium or above keeps a Low process from
    /// writing whatever its policy bits say (measured: `(ML;;;;;ME)`, `(ML;;NR;;;ME)` and
    /// `(ML;;NX;;;ME)` refuse it as `(ML;;NW;;;ME)` does). `Err` for a SACL that cannot be read.
    pub fn low_label(descriptor: &[u8], contents: bool) -> Result<Option<LowLabel>, &'static str> {
        const SE_SACL_PRESENT: u16 = 0x10;
        const SYSTEM_MANDATORY_LABEL_ACE: u8 = 0x11;
        const OBJECT_INHERIT_ACE: u8 = 0x1;
        const CONTAINER_INHERIT_ACE: u8 = 0x2;
        const NO_PROPAGATE_INHERIT_ACE: u8 = 0x4;
        const INHERIT_ONLY_ACE: u8 = 0x8;
        const INHERITED_ACE: u8 = 0x10;
        /// `SECURITY_MANDATORY_MEDIUM_RID`.
        const MEDIUM: u32 = 0x2000;
        let control = u16_at(descriptor, 2).ok_or("too short")?;
        let sacl_at = u32_at(descriptor, 12).ok_or("too short")? as usize;
        if control & SE_SACL_PRESENT == 0 || sacl_at == 0 {
            return Ok(None);
        }
        let acl = descriptor.get(sacl_at..).ok_or("SACL out of bounds")?;
        let count = u16_at(acl, 4).ok_or("SACL too short")?;
        let mut at = 8;
        let mut found: Option<LowLabel> = None;
        for _ in 0..count {
            let kind = *acl.get(at).ok_or("ACE out of bounds")?;
            let flags = *acl.get(at + 1).ok_or("ACE out of bounds")?;
            let size = usize::from(u16_at(acl, at + 2).ok_or("ACE out of bounds")?);
            if size < 8 || at + size > acl.len() {
                return Err("ACE out of bounds");
            }
            if kind == SYSTEM_MANDATORY_LABEL_ACE {
                let mask = u32_at(acl, at + 4).ok_or("ACE out of bounds")?;
                let sid = &acl[at + 8..at + size];
                // S-1-16-<level>: one sub-authority under the mandatory label authority.
                let level = match (sid.get(1), sid.get(2..8)) {
                    (Some(1), Some([0, 0, 0, 0, 0, 16])) => u32_at(sid, 8),
                    _ => None,
                }
                .ok_or("a label with a bad SID")?;
                let own = flags & INHERIT_ONLY_ACE == 0;
                let passed_down = flags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) != 0;
                if level < MEDIUM && (own || (contents && passed_down)) {
                    let mut ace_flags = String::new();
                    for (bit, text) in [
                        (OBJECT_INHERIT_ACE, "OI"),
                        (CONTAINER_INHERIT_ACE, "CI"),
                        (NO_PROPAGATE_INHERIT_ACE, "NP"),
                        (INHERIT_ONLY_ACE, "IO"),
                        (INHERITED_ACE, "ID"),
                    ] {
                        if flags & bit != 0 {
                            ace_flags.push_str(text);
                        }
                    }
                    let policy: String = [(0x1, "NW"), (0x2, "NR"), (0x4, "NX")]
                        .iter()
                        .filter(|(bit, _)| mask & bit != 0)
                        .map(|(_, text)| *text)
                        .collect();
                    let who = match level {
                        0x1000 => "LW".to_string(),
                        level => format!("S-1-16-{level}"),
                    };
                    let label = LowLabel {
                        ace: format!("(ML;{ace_flags};{policy};;;{who})"),
                        inherited: flags & INHERITED_ACE != 0,
                        for_contents: !own,
                    };
                    // The object's own label first.
                    if found.as_ref().is_none_or(|f| f.for_contents && own) {
                        found = Some(label);
                    }
                }
            }
            at += size;
        }
        Ok(found)
    }

    /// Who besides [`TRUSTED_WRITERS`] and `own` (this account's SID) can replace the file or
    /// directory with the owner, DACL and label of `descriptor`, standing at `place`: its owner,
    /// those its DACL grants the rights that matter there, and every Low-integrity process of
    /// this account where its label is below Medium ([`low_label`]; for the program's directory,
    /// the label what is made in it gets counts too).
    pub fn replacers(
        descriptor: &[u8],
        own: &str,
        place: Place,
    ) -> Result<Replacers, &'static str> {
        let rights = match place {
            Place::Target => TARGET_RIGHTS,
            Place::Above => MOVE_RIGHTS,
            Place::Root => MOVE_RIGHTS & !DELETE,
            Place::Link => LINK_RIGHTS,
        };
        let foreign = |sid: &str| !TRUSTED_WRITERS.contains(&sid) && !sid.eq_ignore_ascii_case(own);
        let owner = descriptor_owner(descriptor)?;
        Ok(Replacers {
            writers: dacl_grantees(descriptor, rights, false)?
                .into_iter()
                .filter(|sid| foreign(sid))
                .collect(),
            owner: foreign(&owner).then_some(owner),
            above: matches!(place, Place::Above | Place::Root),
            link: place == Place::Link,
            low_label: low_label(descriptor, place == Place::Target)?,
            remote: false,
            cloud: false,
        })
    }

    /// The owner, DACL and mandatory label of `path` itself, as a self-relative security
    /// descriptor: a link there (a symbolic link, a junction, a mount point) is read, not
    /// followed, as whoever may replace the link decides what the path names. Reading the label
    /// needs no more than the owner and DACL do (`READ_CONTROL`).
    pub(crate) fn owner_and_dacl(path: &Path) -> io::Result<Vec<u8>> {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        const READ_CONTROL: u32 = 0x0002_0000;
        const FILE_SHARE_ALL: u32 = 0x7;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const OWNER_AND_DACL: u32 = 0x1 | 0x4 | 0x10;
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
            .share_mode(FILE_SHARE_ALL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let mut needed = 0u32;
        // SAFETY: an open handle; a size query (no buffer).
        unsafe {
            GetKernelObjectSecurity(
                file.as_raw_handle(),
                OWNER_AND_DACL,
                std::ptr::null_mut(),
                0,
                &mut needed,
            )
        };
        if needed == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: an open handle and a buffer of at least `needed` bytes that outlives the call.
        if unsafe {
            GetKernelObjectSecurity(
                file.as_raw_handle(),
                OWNER_AND_DACL,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
                &mut needed,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(buf.iter().flat_map(|word| word.to_ne_bytes()).collect())
    }

    /// [`replacers`] of the file or directory at `path` (itself: a link is not followed), and
    /// for the root of a volume whether it is a network drive ([`Replacers::remote`]).
    pub fn replacers_of(path: &Path, own: &str, place: Place) -> io::Result<Replacers> {
        let mut found = replacers(&owner_and_dacl(path)?, own, place).map_err(io::Error::other)?;
        found.remote = path.parent().is_none() && is_network_root(path);
        found.cloud = synced(path, &sync_roots(own));
        Ok(found)
    }

    /// Whether `tag` is a Cloud Files reparse tag (`IO_REPARSE_TAG_CLOUD` and its sixteen
    /// variants): what a sync client puts on the files and folders it keeps in step online.
    pub fn is_cloud_tag(tag: u32) -> bool {
        tag & 0xFFFF_0FFF == 0x9000_001A
    }

    /// The reparse tag of `path` itself (not followed), if it is a reparse point.
    fn reparse_tag(path: &Path) -> Option<u32> {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        const FILE_READ_ATTRIBUTES: u32 = 0x80;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        /// `FileAttributeTagInfo`.
        const ATTRIBUTE_TAG_INFO: i32 = 9;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetFileInformationByHandleEx(
                handle: *mut c_void,
                class: i32,
                info: *mut c_void,
                size: u32,
            ) -> i32;
        }
        let file = std::fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(0x7)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .ok()?;
        // FILE_ATTRIBUTE_TAG_INFO: the attributes, then the tag.
        let mut info = [0u32; 2];
        // SAFETY: an open handle and a buffer of the size given.
        let read = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                ATTRIBUTE_TAG_INFO,
                info.as_mut_ptr().cast(),
                8,
            )
        } != 0;
        (read && info[0] & FILE_ATTRIBUTE_REPARSE_POINT != 0).then_some(info[1])
    }

    /// Whether `path` is a folder or file a sync client keeps in step with an online account: one
    /// of `roots`, or it carries a Cloud Files reparse tag or a placeholder's attributes (content
    /// still online: `FILE_ATTRIBUTE_RECALL_ON_OPEN`, `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`). Of
    /// the path itself, not followed: the chain asks this of every path on the way.
    pub(crate) fn synced(path: &Path, roots: &[PathBuf]) -> bool {
        use std::os::windows::fs::MetadataExt;
        const RECALL: u32 = 0x0004_0000 | 0x0040_0000;
        let key = shown(path).to_string_lossy().to_lowercase();
        if roots
            .iter()
            .any(|root| shown(root).to_string_lossy().to_lowercase() == key)
        {
            return true;
        }
        std::fs::symlink_metadata(path).is_ok_and(|m| m.file_attributes() & RECALL != 0)
            || reparse_tag(path).is_some_and(is_cloud_tag)
    }

    /// The folders a sync client keeps in step with an online account for the account `own`:
    /// OneDrive's (`%OneDrive%`, `%OneDriveConsumer%`, `%OneDriveCommercial%`,
    /// `%USERPROFILE%\OneDrive`), and every sync root registered with Windows for it
    /// ([`registered_sync_roots`]: OneDrive's, SharePoint and Teams libraries, other Cloud Files
    /// providers'). Read once per process.
    fn sync_roots(own: &str) -> Vec<PathBuf> {
        static ROOTS: std::sync::OnceLock<Vec<PathBuf>> = std::sync::OnceLock::new();
        ROOTS
            .get_or_init(|| {
                let mut roots: Vec<PathBuf> =
                    ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"]
                        .iter()
                        .filter_map(|var| std::env::var_os(var).filter(|v| !v.is_empty()))
                        .map(PathBuf::from)
                        .collect();
                if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
                    roots.push(PathBuf::from(profile).join("OneDrive"));
                }
                roots.extend(registered_sync_roots(own));
                roots
            })
            .clone()
    }

    /// The sync roots registered with Windows for the account `own`: under
    /// `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager`, each provider
    /// key's `UserSyncRoots` value named by the account's SID ([`registry_string`]).
    fn registered_sync_roots(own: &str) -> Vec<PathBuf> {
        #[link(name = "advapi32")]
        extern "system" {
            fn RegOpenKeyExW(
                key: isize,
                sub: *const u16,
                options: u32,
                access: u32,
                out: *mut isize,
            ) -> i32;
            fn RegEnumKeyExW(
                key: isize,
                index: u32,
                name: *mut u16,
                name_len: *mut u32,
                reserved: *mut u32,
                class: *mut u16,
                class_len: *mut u32,
                time: *mut c_void,
            ) -> i32;
            fn RegQueryValueExW(
                key: isize,
                name: *const u16,
                reserved: *mut u32,
                kind: *mut u32,
                data: *mut u8,
                data_len: *mut u32,
            ) -> i32;
            fn RegCloseKey(key: isize) -> i32;
        }
        const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
        const KEY_READ: u32 = 0x2_0019;
        const REG_SZ: u32 = 1;
        let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
        let base = wide(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager");
        let mut manager = 0isize;
        // SAFETY: a NUL-terminated name and an out handle, closed below.
        if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, base.as_ptr(), 0, KEY_READ, &mut manager) }
            != 0
        {
            return Vec::new();
        }
        let sid = wide(own);
        let mut roots = Vec::new();
        for index in 0..1024u32 {
            let mut name = [0u16; 512];
            let mut name_len = name.len() as u32;
            // SAFETY: an open key and a buffer of the length given.
            let status = unsafe {
                RegEnumKeyExW(
                    manager,
                    index,
                    name.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if status != 0 {
                break;
            }
            let mut sub: Vec<u16> = name[..(name_len as usize).min(name.len())].to_vec();
            sub.extend("\\UserSyncRoots".encode_utf16());
            sub.push(0);
            let mut user_roots = 0isize;
            // SAFETY: as above.
            if unsafe { RegOpenKeyExW(manager, sub.as_ptr(), 0, KEY_READ, &mut user_roots) } != 0 {
                continue;
            }
            let mut data = vec![0u8; 4096];
            let (mut kind, mut len) = (0u32, data.len() as u32);
            // SAFETY: an open key, a NUL-terminated value name and a buffer of the length given.
            let read = unsafe {
                RegQueryValueExW(
                    user_roots,
                    sid.as_ptr(),
                    std::ptr::null_mut(),
                    &mut kind,
                    data.as_mut_ptr(),
                    &mut len,
                )
            } == 0;
            // SAFETY: opened above.
            unsafe { RegCloseKey(user_roots) };
            if read && kind == REG_SZ {
                if let Some(path) = registry_string(&data[..(len as usize).min(data.len())]) {
                    roots.push(path);
                }
            }
        }
        // SAFETY: opened above.
        unsafe { RegCloseKey(manager) };
        roots
    }

    /// A `REG_SZ` value's bytes (UTF-16, perhaps NUL-terminated) as a path, if it holds one.
    pub(crate) fn registry_string(bytes: &[u8]) -> Option<PathBuf> {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .take_while(|&unit| unit != 0)
            .collect();
        (!units.is_empty()).then(|| PathBuf::from(OsString::from_wide(&units)))
    }

    /// Whether the volume root `root` is a network drive's: a share (`\\server\share\`, as named
    /// or as a mapped drive resolves), or a drive letter the system calls remote.
    fn is_network_root(root: &Path) -> bool {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetDriveTypeW(root: *const u16) -> u32;
        }
        const DRIVE_REMOTE: u32 = 4;
        let text = shown(root).to_string_lossy().into_owned();
        if text.starts_with(r"\\") {
            return true;
        }
        let name: Vec<u16> = text.encode_utf16().chain([0]).collect();
        // SAFETY: a NUL-terminated path.
        unsafe { GetDriveTypeW(name.as_ptr()) == DRIVE_REMOTE }
    }

    /// Whether `path` itself is a link: a reparse point (a junction, a symbolic link, a volume
    /// mount point, ...), looked at without following it.
    fn is_link(path: &Path) -> bool {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        std::fs::symlink_metadata(path)
            .is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }

    /// `path` as it is shown and compared: without the `\\?\` prefix `canonicalize` adds.
    fn shown(path: &Path) -> PathBuf {
        let text = path.to_string_lossy();
        if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
            PathBuf::from(format!(r"\\{unc}"))
        } else {
            PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text))
        }
    }

    /// `target` and every directory above it, as named (made absolute) and with links resolved,
    /// each once: the path as it is opened, and where it stands to `target`. A file is found by
    /// its name in its directory, and loads the libraries beside it, so no one else may add to
    /// that directory either; a directory that is itself the target is the last one so held. A
    /// link anywhere on the way is held as one ([`Place::Link`]).
    fn chain(target: &Path) -> Vec<(PathBuf, Place)> {
        let named = std::path::absolute(target).unwrap_or_else(|_| target.to_path_buf());
        let resolved = std::fs::canonicalize(target).ok();
        let mut out: Vec<(String, PathBuf, Place)> = Vec::new();
        for start in std::iter::once(&named).chain(resolved.as_ref()) {
            let is_dir = std::fs::symlink_metadata(start).is_ok_and(|m| m.is_dir());
            for (depth, path) in start.ancestors().enumerate() {
                let place = match (depth, path.parent()) {
                    _ if is_link(path) => Place::Link,
                    (0, _) => Place::Target,
                    (1, _) if !is_dir => Place::Target,
                    (_, Some(_)) => Place::Above,
                    (_, None) => Place::Root,
                };
                let key = shown(path).to_string_lossy().to_lowercase();
                match out.iter_mut().find(|(seen, ..)| *seen == key) {
                    // Next to one target and above another: the stricter rule.
                    Some((_, _, held)) => *held = held.stricter(place),
                    None => out.push((key, path.to_path_buf(), place)),
                }
            }
        }
        out.into_iter()
            .map(|(_, path, place)| (path, place))
            .collect()
    }

    /// A path on the way to a program that someone else, or a Low-integrity process of this
    /// account, could change ([`refusal_with`]), or whose access could not be read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Refusal {
        /// As shown (no `\\?\`).
        pub path: PathBuf,
        /// What [`replacers_of`] found there, or why it could not be read.
        pub found: Result<Replacers, String>,
    }

    impl Refusal {
        /// `<path> <what is wrong>`, to follow "not running <program>: ".
        pub fn what(&self) -> String {
            match &self.found {
                Ok(found) => format!(
                    "{} {}",
                    self.path.display(),
                    found.describe().unwrap_or_default()
                ),
                Err(e) => format!(
                    "who can write {} could not be read ({e})",
                    self.path.display()
                ),
            }
        }

        /// What the operator can do about it, as a sentence, for a program the miner runs.
        pub fn remedy(&self) -> String {
            self.remedy_with(
                "install the miner and its workers again in a directory this account made",
                "install the workers where only this account and administrators can write \
                 (`%USERPROFILE%\\.zkminer\\provers`, or `C:\\Program Files\\zkminer` for a \
                 service)",
                "unzip the release to a local folder only you can change, such as \
                 `%LOCALAPPDATA%\\Programs\\zkminer`, and run the miner from there",
            )
        }

        /// [`Refusal::remedy`], for a file that is not a program (a configuration, a key file),
        /// with where to keep it instead where an owner (`again`), the access list, a network drive
        /// or a sync client (`elsewhere`) is the problem.
        pub fn remedy_keeping(&self, again: &str, elsewhere: &str) -> String {
            self.remedy_with(again, elsewhere, elsewhere)
        }

        /// The remedy, with what else to do where an owner (`again`) or the access list
        /// (`elsewhere`) is the problem, and where to move what is on a network drive or in a
        /// synced folder (`away`).
        fn remedy_with(&self, again: &str, elsewhere: &str, away: &str) -> String {
            let path = self.path.display();
            let found = match &self.found {
                Ok(found) => found,
                Err(_) => {
                    return "The miner runs nothing it cannot check: let this account read its \
                            access list, or install the workers elsewhere"
                        .to_string()
                }
            };
            let dir = std::fs::symlink_metadata(&self.path).is_ok_and(|m| m.is_dir());
            let mut steps: Vec<String> = Vec::new();
            if found.remote || found.cloud {
                steps.push(away.to_string());
            }
            if found.low_label.is_some() {
                steps.push(if dir {
                    format!(
                        "reset its label (`icacls \"{path}\" /setintegritylevel (OI)(CI)M`), then \
                         delete every file in it you did not install and unpack the release over it \
                         (or into a new directory): a Low-integrity process may have changed or \
                         added files while the label was there, and after the reset they are not \
                         told apart from the release's"
                    )
                } else {
                    format!(
                        "delete it if you did not install it; otherwise reset its label (`icacls \
                         \"{path}\" /setintegritylevel M`) and replace it from the release: a \
                         Low-integrity process may have changed it while the label was there"
                    )
                });
            }
            if found.owner.is_some() {
                steps.push(format!(
                    "an owner can always change who may write it: make Administrators its owner \
                     from an administrator prompt (`icacls \"{path}\" /setowner *S-1-5-32-544 /T \
                     /C`), or {again}"
                ));
            }
            if !found.writers.is_empty() {
                let sids = found
                    .writers
                    .iter()
                    .map(|sid| format!("*{sid}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                steps.push(if found.link {
                    // An entry the link inherited is taken off only once it is its own: `/remove`
                    // takes off explicit entries alone.
                    format!(
                        "name the directory the link points to instead of the link, or take those \
                         entries off the link itself (`icacls \"{path}\" /L /inheritance:d`, then \
                         `icacls \"{path}\" /L /remove:g {sids}`)"
                    )
                } else {
                    format!(
                        "take that access off (`icacls \"{path}\" /inheritance:d`, then {}), or \
                         {elsewhere}: a folder made at the root of a drive inherits the drive's \
                         Modify for Authenticated Users",
                        writers_off(&path.to_string(), &found.writers, dir)
                    )
                });
            }
            let text = steps.join("; or ");
            let mut chars = text.chars();
            chars
                .next()
                .map(|first| first.to_uppercase().chain(chars).collect())
                .unwrap_or_default()
        }
    }

    /// Groups whose members are other people's accounts and the miner's own alike (a service
    /// account is one of Users): what they may write is cut down to read and run, not taken away,
    /// or the miner's own account could lose its only read of its files (`C:\\ProgramData`'s
    /// folders give Users read and run, nothing else of the account's).
    const SHARED_GROUPS: [&str; 6] = [
        "S-1-1-0",
        "S-1-5-11",
        "S-1-5-32-545",
        "S-1-5-4",
        "S-1-5-32-546",
        "S-1-15-2-1",
    ];

    /// The `icacls` commands, backquoted and joined, that leave `writers` no more than read and run
    /// on `path` (a directory: `dir`, for it and what is in it): a group's grants replaced by read
    /// and run ([`SHARED_GROUPS`]), an account's taken off. Run after `/inheritance:d`, which makes
    /// the inherited entries its own: `/grant:r` and `/remove` change only those.
    fn writers_off(path: &str, writers: &[String], dir: bool) -> String {
        let (groups, accounts): (Vec<&String>, Vec<&String>) = writers
            .iter()
            .partition(|sid| SHARED_GROUPS.contains(&sid.as_str()));
        let read = if dir { "(OI)(CI)(RX)" } else { "(RX)" };
        let mut commands = Vec::new();
        if !groups.is_empty() {
            let grants: Vec<String> = groups.iter().map(|sid| format!("*{sid}:{read}")).collect();
            commands.push(format!("`icacls \"{path}\" /grant:r {}`", grants.join(" ")));
        }
        if !accounts.is_empty() {
            let sids: Vec<String> = accounts.iter().map(|sid| format!("*{sid}")).collect();
            commands.push(format!("`icacls \"{path}\" /remove:g {}`", sids.join(" ")));
        }
        commands.join(" and ")
    }

    impl std::fmt::Display for Refusal {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{}. {}", self.what(), self.remedy())
        }
    }

    /// The first of `program`, the directory it is in and every directory above (as named and
    /// with links resolved) that someone else owns or can replace, that a Low-integrity process
    /// of this account can change, or that could not be read, with `look` reading each
    /// ([`replacers_of`]). A Low label one of them inherits is named where it comes from: the
    /// nearest directory above it that carries that label as its own, where resetting it mends
    /// everything below. `None` if there is none.
    pub fn refusal_with(
        program: &Path,
        look: impl Fn(&Path, Place) -> io::Result<Replacers>,
    ) -> Option<Refusal> {
        // In a folder a sync client keeps in step with an online account: said as such first,
        // whatever else could be read through the client.
        if let Some(path) = std::path::absolute(program).ok().and_then(|named| {
            let roots = crate::logon::own_user_sid()
                .map(|own| sync_roots(&own))
                .unwrap_or_default();
            named
                .ancestors()
                .find(|path| synced(path, &roots))
                .map(Path::to_path_buf)
        }) {
            return Some(Refusal {
                path: shown(&path),
                found: Ok(Replacers {
                    cloud: true,
                    ..Replacers::default()
                }),
            });
        }
        // One that is there but whose real location cannot be read (a reparse point of a kind the
        // system cannot follow, put on the file itself) could only be checked as named: refused.
        if std::fs::symlink_metadata(program).is_ok() {
            if let Err(e) = std::fs::canonicalize(program) {
                let named = std::path::absolute(program).unwrap_or_else(|_| program.to_path_buf());
                return Some(Refusal {
                    path: shown(&named),
                    found: Err(format!("where it really is could not be read: {e}")),
                });
            }
        }
        let checked: Vec<(PathBuf, io::Result<Replacers>)> = chain(program)
            .into_iter()
            .map(|(path, place)| {
                let found = look(&path, place);
                (path, found)
            })
            .collect();
        let (path, found) = checked
            .into_iter()
            .find(|(_, found)| !matches!(found, Ok(found) if found.is_empty()))?;
        if let Ok(Replacers {
            low_label: Some(LowLabel {
                inherited: true, ..
            }),
            ..
        }) = &found
        {
            if let Some((source, label)) = label_source(&path) {
                return Some(Refusal {
                    path: shown(&source),
                    found: Ok(Replacers {
                        low_label: Some(label),
                        ..Replacers::default()
                    }),
                });
            }
        }
        Some(Refusal {
            path: shown(&path),
            found: found.map_err(|e| e.to_string()),
        })
    }

    /// The nearest directory above `path` whose Low label (its own, or the one it gives what is
    /// made in it) it did not inherit itself, with that label: where a Low label `path`
    /// inherited comes from, and where resetting it mends `path` and the rest below.
    fn label_source(path: &Path) -> Option<(PathBuf, LowLabel)> {
        path.ancestors().skip(1).find_map(|dir| {
            let label = low_label(&owner_and_dacl(dir).ok()?, true).ok()??;
            (!label.inherited).then(|| (dir.to_path_buf(), label))
        })
    }

    /// Why `program`, found in a directory of `PATH`, is not to be run, with `look` reading who
    /// else can replace a path ([`replacers_of`]): [`refusal_with`]'s path and what is wrong
    /// there ([`Refusal::what`]). `None` if there is nothing.
    pub fn replace_refusal_with(
        program: &Path,
        look: impl Fn(&Path, Place) -> io::Result<Replacers>,
    ) -> Option<String> {
        refusal_with(program, look).map(|refusal| refusal.what())
    }

    /// [`refusal_with`] for this account, as the system says who may change each path.
    pub fn refusal(program: &Path) -> Result<Option<Refusal>, String> {
        let own = crate::logon::own_user_sid()
            .map_err(|e| format!("this account could not be read ({e})"))?;
        Ok(refusal_with(program, |path, place| {
            replacers_of(path, &own, place)
        }))
    }

    /// Why `program`, found in a directory of `PATH`, is not to be run: a principal other than
    /// this account, SYSTEM, Administrators and TrustedInstaller owns or can write it or the
    /// directory it is in, or owns a directory above or can rename or delete what is in one, a
    /// link on the way can be pointed elsewhere by one, a label lets a Low-integrity process
    /// change one of them, or one could not be read ([`refusal`], [`Refusal::what`]). `None` if
    /// no one else can.
    pub fn replace_refusal(program: &Path) -> Option<String> {
        match refusal(program) {
            Ok(found) => found.map(|refusal| refusal.what()),
            Err(why) => Some(why),
        }
    }

    /// Why the program at `program`, which this process is about to start or load, is not to be:
    /// what [`refusal`] finds, with what to do about it ([`Refusal`]'s `Display`). Asked of the
    /// system once per path in this process, before the first start, and kept: nobody else can
    /// change a path that passed, and one that did not stays refused until the miner is started
    /// again. The same rule wherever the program was found (`[prover] worker_binaries`, a
    /// directory searched for workers, beside the miner, `PATH`, a variable naming one).
    pub fn start_refusal(program: &Path) -> Option<String> {
        static CHECKED: std::sync::Mutex<Vec<(String, Option<String>)>> =
            std::sync::Mutex::new(Vec::new());
        let named = std::path::absolute(program).unwrap_or_else(|_| program.to_path_buf());
        let key = shown(&named).to_string_lossy().to_lowercase();
        if let Some((_, answer)) = CHECKED
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .find(|(seen, _)| *seen == key)
        {
            return answer.clone();
        }
        let answer = match start_problem(program) {
            Ok(found) => found.map(|refusal| refusal.to_string()),
            Err(why) => Some(why),
        };
        CHECKED
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push((key, answer.clone()));
        answer
    }

    /// The first entry directly beside `program` (in its directory; for a directory, in it) that
    /// someone else or a Low-integrity process of this account could change, or that a Low process
    /// may have put there: each library (`.dll`), which the program loads from there, held as the
    /// program is ([`Place::Target`] on its own descriptor; a link among them to the whole rule),
    /// and any other file, or `.local` folder, that carries a Low label (a manifest, what a Low
    /// process made; not another directory, which nothing loads from). The directory's own rule keeps others from adding or removing an entry, not
    /// from writing one whose own access list or label lets them. A directory that cannot be listed
    /// refuses: what it holds cannot be told.
    fn library_refusal(program: &Path, own: &str) -> Option<Refusal> {
        let dir = if std::fs::symlink_metadata(program).is_ok_and(|m| m.is_dir()) {
            program.to_path_buf()
        } else {
            program.parent()?.to_path_buf()
        };
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) => {
                return Some(Refusal {
                    path: shown(&dir),
                    found: Err(format!("what is in it could not be listed: {e}")),
                })
            }
        };
        let mut beside: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
        beside.sort();
        beside.into_iter().find_map(|entry| {
            let library = entry
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("dll"));
            if library && is_link(&entry) {
                return refusal_with(&entry, |path, place| replacers_of(path, own, place));
            }
            // Of the directories beside it, only a `.local` folder is read by the loader (a DLL there
            // is taken before System32's, for a program without a manifest). Others are nothing the
            // program loads from, the miner's own Low-writable ones among them (`~/.zkminer/locks`,
            // `risc0-segments`, `%LOCALAPPDATA%\zkminer\worker`, a configured segment directory).
            let local_folder = entry
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("local"));
            if !library
                && !local_folder
                && std::fs::symlink_metadata(&entry).is_ok_and(|m| m.is_dir())
            {
                return None;
            }
            let found = match replacers_of(&entry, own, Place::Target) {
                Ok(found) if library => found,
                // Not a library: only a Low label counts (its owner and access list are its own
                // business, as the program's directory is checked).
                Ok(found) => Replacers {
                    low_label: found.low_label,
                    ..Replacers::default()
                },
                Err(e) if library => {
                    return Some(Refusal {
                        path: shown(&entry),
                        found: Err(e.to_string()),
                    })
                }
                Err(_) => return None,
            };
            (!found.is_empty()).then(|| Refusal {
                path: shown(&entry),
                found: Ok(found),
            })
        })
    }

    /// What [`start_refusal`] finds, unkept: [`refusal`] and then [`library_refusal`].
    fn start_problem(program: &Path) -> Result<Option<Refusal>, String> {
        let own = crate::logon::own_user_sid()
            .map_err(|e| format!("this account could not be read ({e})"))?;
        Ok(
            refusal_with(program, |path, place| replacers_of(path, &own, place))
                .or_else(|| library_refusal(program, &own)),
        )
    }

    /// For `zkminer doctor`: each of `targets` (what the miner runs or reads its settings from),
    /// the directory it is in and every directory above, as named and with links resolved, once
    /// each and only what is there, with who besides `own` could replace it ([`replacers_of`]) or
    /// why that could not be read.
    pub fn replace_report(
        targets: &[PathBuf],
        own: &str,
    ) -> Vec<(PathBuf, Result<Replacers, String>)> {
        let mut all: Vec<(String, PathBuf, Place)> = Vec::new();
        for (path, place) in targets.iter().flat_map(|target| chain(target)) {
            let key = shown(&path).to_string_lossy().to_lowercase();
            match all.iter_mut().find(|(seen, ..)| *seen == key) {
                Some((_, _, held)) => *held = held.stricter(place),
                None => all.push((key, path, place)),
            }
        }
        all.into_iter()
            .filter(|(_, path, _)| std::fs::symlink_metadata(path).is_ok())
            .map(|(_, path, place)| {
                let found = replacers_of(&path, own, place).map_err(|e| e.to_string());
                (shown(&path), found)
            })
            .collect()
    }

    /// Libraries this process loads by name from now on (its own code's, a GPU runtime's, and what
    /// those load in turn with no search flags of their own) are looked for beside the program and
    /// in System32 only, never in the current directory or in a `PATH` directory, where someone
    /// else, or a Low-integrity process of this account, could put a library of that name. The
    /// first thing the miner and every worker binary do on Windows, before any GPU runtime is
    /// touched. What the program imports is resolved before `main` and is not affected. No
    /// directory is added (`LOAD_LIBRARY_SEARCH_USER_DIRS`): no runtime the workers load needs one;
    /// their libraries are beside them (the MSVC runtime, HIP, SYCL and its adapters) or in
    /// System32 (`nvcuda.dll`, `ze_loader.dll`, `OpenCL.dll`, the drivers' own).
    pub fn restrict_library_search() -> io::Result<()> {
        const LOAD_LIBRARY_SEARCH_APPLICATION_DIR: u32 = 0x0000_0200;
        const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
        #[link(name = "kernel32")]
        extern "system" {
            fn SetDefaultDllDirectories(flags: u32) -> i32;
        }
        // SAFETY: a plain kernel32 call with documented flags.
        if unsafe {
            SetDefaultDllDirectories(
                LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// `nvidia-smi`'s file name.
    pub const NVIDIA_SMI_EXE: &str = "nvidia-smi.exe";

    /// The system directory (`C:\Windows\System32`), asked of the system: not read from
    /// `%SystemRoot%` or `PATH`, which whoever started this process chose.
    pub fn system_directory() -> io::Result<PathBuf> {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
        }
        let mut buffer = [0u16; 1024];
        // SAFETY: a buffer of the length given.
        let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
        match length as usize {
            0 => Err(io::Error::last_os_error()),
            n if n >= buffer.len() => {
                Err(io::Error::other("the system directory's path is too long"))
            }
            n => Ok(PathBuf::from(OsString::from_wide(&buffer[..n]))),
        }
    }

    /// A `Command` for Windows PowerShell, by its full path in the system directory
    /// ([`system_directory`]); a command that fails to start if that cannot be read.
    pub fn powershell() -> Command {
        Command::new(
            system_directory()
                .map(|dir| {
                    dir.join("WindowsPowerShell")
                        .join("v1.0")
                        .join("powershell.exe")
                })
                .unwrap_or_default(),
        )
    }

    /// The files named `file_name` in the directories of `path_var` that are searched
    /// ([`path_dirs`]), in order, each with why it is not to be run ([`replace_refusal`]; `None`:
    /// it may be).
    fn candidates<'a>(
        path_var: &OsStr,
        file_name: &'a str,
    ) -> impl Iterator<Item = (PathBuf, Option<String>)> + 'a {
        path_dirs(path_var)
            .into_iter()
            .map(move |dir| dir.join(file_name))
            .filter(|candidate| candidate.is_file())
            .map(|candidate| {
                // The rule every program the miner starts is held to, the libraries beside it
                // included ([`start_problem`]).
                let why = match start_problem(&candidate) {
                    Ok(found) => found.map(|refusal| refusal.what()),
                    Err(why) => Some(why),
                };
                (candidate, why)
            })
    }

    /// The first file named `file_name` in a directory of `path_var` that no one else could
    /// replace. One that someone could is passed over.
    pub fn on_path_in(path_var: &OsStr, file_name: &str) -> Option<PathBuf> {
        candidates(path_var, file_name)
            .find(|(_, why)| why.is_none())
            .map(|(candidate, _)| candidate)
    }

    /// The files [`on_path_in`] passes over before the one it takes (or all of them, when it
    /// takes none), each with why: for a warning that says what was not run.
    pub fn refused_on_path_in(path_var: &OsStr, file_name: &str) -> Vec<(PathBuf, String)> {
        candidates(path_var, file_name)
            .map_while(|(candidate, why)| Some((candidate, why?)))
            .collect()
    }

    /// [`on_path_in`] this process's `PATH`.
    pub fn on_path(file_name: &str) -> Option<PathBuf> {
        on_path_in(&std::env::var_os("PATH")?, file_name)
    }

    /// The copies of `nvidia-smi` on `PATH` that [`nvidia_smi`] does not run because someone
    /// else could replace them, each with why; none where the system directory has one (which is
    /// then the one run, and `PATH` is not looked at).
    pub fn nvidia_smi_refused() -> Vec<(PathBuf, String)> {
        if system_directory().is_ok_and(|dir| dir.join(NVIDIA_SMI_EXE).is_file()) {
            return Vec::new();
        }
        std::env::var_os("PATH")
            .map(|path| refused_on_path_in(&path, NVIDIA_SMI_EXE))
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `PATH`'s empty and relative entries (below the current directory) are not searched; its
    /// absolute ones are, in order.
    #[test]
    fn relative_path_entries_are_not_searched() {
        #[cfg(windows)]
        {
            let path = std::ffi::OsString::from(r"C:\a;;bin;.\here;\no-drive;D:rel;C:\b");
            assert_eq!(
                path_dirs(&path),
                [PathBuf::from(r"C:\a"), PathBuf::from(r"C:\b")]
            );
        }
        #[cfg(not(windows))]
        {
            let path = std::ffi::OsString::from("/a::bin:./here:/b");
            assert_eq!(path_dirs(&path), ["/a", "/b"].map(PathBuf::from));
        }
    }

    /// Only root or this user may own what the miner runs, and no one else may write it; a sticky
    /// directory is fine above it, not as a searched directory.
    #[test]
    fn who_can_replace_a_program_on_unix() {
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
        // /tmp: fine above, not as a directory searched for programs.
        assert_eq!(replace_risk(0o41777, 0, own, true, false, false), None);
        assert!(replace_risk(0o41777, 0, own, true, false, true).is_some());
        // A link's own mode means nothing; its owner does.
        assert_eq!(replace_risk(0o120777, 0, own, false, true, false), None);
        assert!(replace_risk(0o120777, 1001, own, false, true, false).is_some());
    }

    #[cfg(windows)]
    mod windows {
        use super::super::*;
        use std::ffi::c_void;
        use std::io;
        use std::os::windows::ffi::OsStrExt;

        const OWN: &str = "S-1-5-21-1-2-3-1001";
        const OTHER: &str = "S-1-5-21-1-2-3-1002";

        /// A self-relative descriptor from SDDL, as the system gives one.
        fn descriptor(sddl: &str) -> Vec<u8> {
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
                fn LocalFree(mem: *mut c_void) -> *mut c_void;
            }
            let text: Vec<u16> = OsStr::new(sddl).encode_wide().chain([0]).collect();
            let (mut sd, mut size) = (std::ptr::null_mut(), 0u32);
            // SAFETY: a NUL-terminated string and out-pointers; the descriptor is copied, then
            // freed.
            unsafe {
                assert!(
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        text.as_ptr(),
                        1,
                        &mut sd,
                        &mut size
                    ) != 0,
                    "{sddl}"
                );
                let bytes = std::slice::from_raw_parts(sd.cast::<u8>(), size as usize).to_vec();
                LocalFree(sd);
                bytes
            }
        }

        /// A directory of this test's own below the temporary one, removed when dropped.
        struct Scratch(PathBuf);

        impl Scratch {
            fn new(name: &str) -> Self {
                let dir = std::env::temp_dir()
                    .join(format!("zkminer-trust-{name}-{}", std::process::id()));
                let _ = std::fs::remove_dir_all(&dir);
                std::fs::create_dir_all(&dir).unwrap();
                Self(dir)
            }

            fn path(&self) -> &Path {
                &self.0
            }
        }

        impl Drop for Scratch {
            fn drop(&mut self) {
                // A junction first, as itself: never what it points at.
                let _ = std::fs::remove_dir(self.0.join("link"));
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        fn icacls(path: &Path, args: &[&str]) {
            let out = Command::new("icacls")
                .arg(path)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
        }

        /// A file or directory another account owns is someone else's, whatever its access list
        /// says: its owner can rewrite the list. This account and the system's own may own it.
        #[test]
        fn a_foreign_owner_can_replace_whatever_the_dacl_says() {
            let dacl = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";
            for place in [Place::Target, Place::Above, Place::Root] {
                let theirs = replacers(&descriptor(&format!("O:{OTHER}{dacl}")), OWN, place);
                let theirs = theirs.unwrap();
                assert_eq!(theirs.owner.as_deref(), Some(OTHER), "{place:?}");
                assert!(theirs.writers.is_empty());
                assert_eq!(
                    theirs.describe().unwrap(),
                    format!("is owned by {OTHER}"),
                    "{place:?}"
                );
                for owner in [OWN, "SY", "BA", TRUSTED_WRITERS[2]] {
                    let ours = replacers(&descriptor(&format!("O:{owner}{dacl}")), OWN, place);
                    assert_eq!(
                        ours.unwrap(),
                        Replacers {
                            above: place != Place::Target,
                            ..Replacers::default()
                        },
                        "{owner} {place:?}"
                    );
                }
            }
            // Everyone's (a volume without access lists reads so) is no one's in particular.
            let world = replacers(&descriptor("O:WDD:(A;;FA;;;WD)"), OWN, Place::Target).unwrap();
            assert_eq!(
                world.describe().unwrap(),
                "is owned by Everyone (S-1-1-0) and can be written by Everyone (S-1-1-0)"
            );
            assert!(replacers(&descriptor(dacl), OWN, Place::Target).is_err());
            assert!(replacers(&[1, 0], OWN, Place::Target).is_err());
        }

        /// `S-1-1-0` and `S-1-5-11` as binary SIDs.
        const EVERYONE: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        const AUTHENTICATED: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0];

        /// An ACE of type `kind` granting (or denying) `mask` to `sid`: the plain layout, or with
        /// the object kinds' flags word and the GUIDs it names; `tail` after the SID (a callback
        /// ACE's condition).
        fn ace(kind: u8, mask: u32, object_flags: Option<u32>, sid: &[u8], tail: &[u8]) -> Vec<u8> {
            let mut body = mask.to_le_bytes().to_vec();
            if let Some(flags) = object_flags {
                body.extend(flags.to_le_bytes());
                for bit in [1, 2] {
                    if flags & bit != 0 {
                        body.extend([0xab; 16]);
                    }
                }
            }
            body.extend(sid);
            body.extend(tail);
            let size = (4 + body.len()) as u16;
            let mut out = vec![kind, 0];
            out.extend(size.to_le_bytes());
            out.extend(body);
            out
        }

        /// An ACL (revision 4, which object ACEs need) holding `aces`.
        fn acl(aces: &[Vec<u8>]) -> Vec<u8> {
            let body: Vec<u8> = aces.concat();
            let mut out = vec![4, 0];
            out.extend(((8 + body.len()) as u16).to_le_bytes());
            out.extend((aces.len() as u16).to_le_bytes());
            out.extend([0, 0]);
            out.extend(body);
            out
        }

        /// A self-relative descriptor with no owner and `acl` as its DACL.
        fn with_dacl(acl: &[u8]) -> Vec<u8> {
            let mut out = vec![1, 0];
            out.extend((0x8004u16).to_le_bytes());
            out.extend([0u8; 12]);
            out.extend(20u32.to_le_bytes());
            out.extend(acl);
            out
        }

        /// Every kind of allow ACE the file system weighs grants its mask to its SID, whatever
        /// sits around the SID (object GUIDs, a callback's condition); deny ACEs grant nothing;
        /// an ACE of any other kind makes the answer "cannot tell", never "nobody".
        #[test]
        fn allow_aces_of_every_kind_are_read() {
            let write = 0x2;
            let read =
                |aces: &[Vec<u8>]| dacl_grantees(&with_dacl(&acl(aces)), REPLACE_RIGHTS, false);
            let everyone = Ok(vec!["S-1-1-0".to_string()]);
            assert_eq!(read(&[ace(0, write, None, &EVERYONE, &[])]), everyone);
            assert_eq!(
                read(&[ace(9, write, None, &EVERYONE, &[1, 2, 3, 4])]),
                everyone
            );
            for flags in [0, 1, 2, 3] {
                assert_eq!(
                    read(&[ace(5, write, Some(flags), &EVERYONE, &[])]),
                    everyone,
                    "{flags}"
                );
                assert_eq!(
                    read(&[ace(0xB, write, Some(flags), &EVERYONE, &[9, 9, 9, 9])]),
                    everyone,
                    "{flags}"
                );
            }
            // Behind a plain ACE for someone else, in order.
            assert_eq!(
                read(&[
                    ace(0, write, None, &AUTHENTICATED, &[]),
                    ace(5, write, Some(0), &EVERYONE, &[]),
                ]),
                Ok(vec!["S-1-5-11".to_string(), "S-1-1-0".to_string()])
            );
            // Read and run only: no one.
            assert_eq!(
                read(&[ace(5, 0x1200a9, Some(0), &EVERYONE, &[])]),
                Ok(vec![])
            );
            // Denies never grant.
            for kind in [1, 6, 0xA, 0xC] {
                let flags = matches!(kind, 6 | 0xC).then_some(0);
                assert_eq!(read(&[ace(kind, write, flags, &EVERYONE, &[])]), Ok(vec![]));
            }
            // A compound ACE, an audit ACE out of place: not "nobody".
            for kind in [4, 2, 0x11, 0x13] {
                assert!(
                    read(&[ace(kind, write, None, &EVERYONE, &[])]).is_err(),
                    "{kind}"
                );
            }
            // An object ACE whose flags name a GUID it has no room for.
            let mut short = ace(5, write, Some(3), &EVERYONE, &[]);
            short.truncate(12 + 16);
            let size = short.len() as u16;
            short[2..4].copy_from_slice(&size.to_le_bytes());
            assert!(read(&[short]).is_err());
        }

        /// On this host's file system: a file whose DACL lets Everyone write it through an object
        /// ACE (which `icacls` and SDDL never make, but the API stores and NTFS honours) is one
        /// Everyone can write.
        #[test]
        fn an_object_ace_on_a_real_file_is_seen() {
            #[link(name = "advapi32")]
            extern "system" {
                fn InitializeSecurityDescriptor(descriptor: *mut c_void, revision: u32) -> i32;
                fn SetSecurityDescriptorDacl(
                    descriptor: *mut c_void,
                    present: i32,
                    dacl: *const c_void,
                    defaulted: i32,
                ) -> i32;
                fn SetFileSecurityW(
                    name: *const u16,
                    information: u32,
                    descriptor: *const c_void,
                ) -> i32;
            }
            const DACL_SECURITY_INFORMATION: u32 = 0x4;
            const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
            let set_dacl = |path: &Path, acl: &[u8]| {
                // Both aligned as the structures they hold.
                let mut acl_words = vec![0u32; acl.len().div_ceil(4)];
                // SAFETY: copies `acl.len()` bytes into a buffer at least that long.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        acl.as_ptr(),
                        acl_words.as_mut_ptr().cast::<u8>(),
                        acl.len(),
                    )
                };
                let mut sd = [0u64; 8];
                let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
                // SAFETY: an absolute descriptor in a 64-byte buffer (it needs 40), a DACL that
                // outlives the call, a NUL-terminated name.
                unsafe {
                    assert!(InitializeSecurityDescriptor(sd.as_mut_ptr().cast(), 1) != 0);
                    assert!(
                        SetSecurityDescriptorDacl(
                            sd.as_mut_ptr().cast(),
                            1,
                            acl_words.as_ptr().cast(),
                            0
                        ) != 0
                    );
                    SetFileSecurityW(
                        name.as_ptr(),
                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        sd.as_ptr().cast(),
                    ) != 0
                }
            };
            let base = Scratch::new("object-ace");
            let file = base.path().join("worker.exe");
            std::fs::write(&file, b"MZ").unwrap();
            let own = crate::logon::own_user_sid().unwrap();
            let owned = descriptor(&format!("O:{own}"));
            let at = u32::from_le_bytes(owned[4..8].try_into().unwrap()) as usize;
            let own_sid = &owned[at..at + 8 + 4 * usize::from(owned[at + 1])];
            // This account may read and run it and change its DACL; Everyone may write it, through
            // an object ACE.
            let aces = [
                ace(0, 0x1200a9 | 0x4_0000, None, own_sid, &[]),
                ace(5, 0x2 | 0x10_0000, Some(0), &EVERYONE, &[]),
            ];
            assert!(
                set_dacl(&file, &acl(&aces)),
                "{}",
                io::Error::last_os_error()
            );
            // The system lets this account (one of Everyone) write it only through that ACE.
            let opened = {
                use std::os::windows::fs::OpenOptionsExt;
                std::fs::OpenOptions::new().access_mode(0x2).open(&file)
            };
            let found = replacers_of(&file, &own, Place::Target);
            // Back to this account's alone, so the scratch directory can go.
            assert!(set_dacl(
                &file,
                &acl(&[ace(0, 0x1F_01FF, None, own_sid, &[])])
            ));
            assert!(
                opened.is_ok(),
                "the object ACE was not honoured: {opened:?}"
            );
            let found = found.unwrap();
            assert_eq!(found.writers, ["S-1-1-0"], "{found:?}");
            assert!(found.describe().unwrap().contains("Everyone (S-1-1-0)"));
        }

        /// What an access list must not give someone else depends on where the path stands: next
        /// to the program nothing that writes; above it only what renames or deletes; and a
        /// volume's root cannot itself be renamed.
        #[test]
        fn the_rights_that_matter_depend_on_the_place() {
            let of = |aces: &str, place| {
                replacers(
                    &descriptor(&format!("O:BAD:(A;;FA;;;SY){aces}")),
                    OWN,
                    place,
                )
                .unwrap()
                .writers
            };
            let au = vec!["S-1-5-11".to_string()];
            // Create folders (`LC`): what a system volume's root gives every user.
            assert_eq!(of("(A;;LC;;;AU)", Place::Target), au);
            assert!(of("(A;;LC;;;AU)", Place::Above).is_empty());
            assert!(of("(A;;LC;;;AU)", Place::Root).is_empty());
            // Add files and folders, write attributes: what `C:\ProgramData` gives Users.
            assert!(of("(A;CI;0x116;;;BU)", Place::Above).is_empty());
            assert_eq!(of("(A;CI;0x116;;;BU)", Place::Target), ["S-1-5-32-545"]);
            // Modify (it holds DELETE): what a data volume's root gives every user, and what a
            // directory made there inherits. The directory can be renamed away; the root cannot.
            assert_eq!(of("(A;;0x1301bf;;;AU)", Place::Target), au);
            assert_eq!(of("(A;;0x1301bf;;;AU)", Place::Above), au);
            assert!(of("(A;;0x1301bf;;;AU)", Place::Root).is_empty());
            // Delete a child, change the access list or the owner, everything: above too, and on
            // a root.
            for ace in [
                "(A;;DT;;;AU)",
                "(A;;WD;;;AU)",
                "(A;;WO;;;AU)",
                "(A;;GA;;;AU)",
            ] {
                for place in [Place::Target, Place::Above, Place::Root, Place::Link] {
                    assert_eq!(of(ace, place), au, "{ace} {place:?}");
                }
            }
            // A link, wherever it stands: also what points it somewhere else (add a file, add a
            // folder, write its attributes), so what a junction made in `C:\ProgramData`
            // inherits for Users. The program and its directory: writing attributes too (it can
            // make the program a reparse point); above, not.
            assert_eq!(of("(A;CI;0x116;;;BU)", Place::Link), ["S-1-5-32-545"]);
            for ace in ["(A;;0x100;;;AU)", "(A;;0x2;;;AU)", "(A;;0x4;;;AU)"] {
                assert_eq!(of(ace, Place::Link), au, "{ace}");
            }
            assert_eq!(of("(A;;0x100;;;AU)", Place::Target), au);
            for place in [Place::Above, Place::Root] {
                assert!(of("(A;;0x100;;;AU)", place).is_empty(), "{place:?}");
            }
            // Read and run: nowhere. For what is made inside only: not the directory's own.
            for place in [Place::Target, Place::Above, Place::Root, Place::Link] {
                assert!(of("(A;;0x1200a9;;;BU)", place).is_empty());
                assert!(of("(A;OICIIO;GA;;;AU)", place).is_empty());
                assert!(of(&format!("(A;;FA;;;{OWN})"), place).is_empty());
            }
            let moved = Replacers {
                writers: au.clone(),
                above: true,
                ..Replacers::default()
            };
            assert_eq!(
                moved.describe().unwrap(),
                "lets Authenticated Users (S-1-5-11) rename or delete it or what is in it"
            );
            let repointed = Replacers {
                writers: au,
                link: true,
                ..Replacers::default()
            };
            assert_eq!(
                repointed.describe().unwrap(),
                "is a link Authenticated Users (S-1-5-11) can point somewhere else or replace"
            );
            assert_eq!(Replacers::default().describe(), None);
        }

        /// A label below Medium makes what carries it changeable by every Low-integrity process
        /// of this account; for the program's directory, so does one what is made in it gets. A
        /// label at Medium or above, whatever its policy bits, and no label at all, do not.
        #[test]
        fn low_labels_are_read_from_the_descriptor() {
            let label = |sacl: &str, contents| {
                low_label(&descriptor(&format!("O:BAD:(A;;FA;;;SY){sacl}")), contents).unwrap()
            };
            for sacl in [
                "",
                "S:(ML;;NW;;;ME)",
                "S:(ML;;;;;ME)",
                "S:(ML;;NR;;;ME)",
                "S:(ML;OINPIO;NW;;;HI)",
            ] {
                assert_eq!(label(sacl, true), None, "{sacl}");
            }
            assert_eq!(
                label("S:(ML;OICI;NW;;;LW)", false),
                Some(LowLabel {
                    ace: "(ML;OICI;NW;;;LW)".to_string(),
                    inherited: false,
                    for_contents: false,
                })
            );
            assert!(label("S:(ML;ID;NW;;;LW)", false).unwrap().inherited);
            assert_eq!(
                label("S:(ML;;NW;;;S-1-16-0)", false).unwrap().ace,
                "(ML;;NW;;;S-1-16-0)"
            );
            // Only for what is made in it: the program's directory, not one above.
            assert_eq!(label("S:(ML;OIIO;NW;;;LW)", false), None);
            assert!(label("S:(ML;OIIO;NW;;;LW)", true).unwrap().for_contents);
            let at = |sacl: &str, place| {
                replacers(
                    &descriptor(&format!("O:BAD:(A;;FA;;;SY){sacl}")),
                    OWN,
                    place,
                )
                .unwrap()
            };
            assert!(at("S:(ML;OIIO;NW;;;LW)", Place::Target).low_label.is_some());
            assert!(at("S:(ML;OIIO;NW;;;LW)", Place::Above).is_empty());
            for place in [Place::Target, Place::Above, Place::Root, Place::Link] {
                let found = at("S:(ML;OICI;NW;;;LW)", place);
                assert!(!found.is_empty(), "{place:?}");
                assert!(
                    found.describe().unwrap().starts_with(
                        "carries a Low integrity label ((ML;OICI;NW;;;LW)), so every \
                         Low-integrity process of this account"
                    ),
                    "{found:?}"
                );
            }
            assert!(at("S:(ML;OIIO;NW;;;LW)", Place::Target)
                .describe()
                .unwrap()
                .starts_with("gives what is made in it a Low integrity label"));
        }

        /// What each refusal tells the operator to do fits what was found: the command that
        /// resets a label, gives an owner's place to Administrators, or takes an entry off, and
        /// where else the workers can go.
        /// Every account a printed fix names is named by SID (`*S-1-…`): icacls resolves names in
        /// the system's language, and one it cannot map (SYSTEM is `Système` on a French Windows)
        /// voids the whole command.
        #[test]
        fn printed_fixes_name_accounts_by_sid() {
            let writers = vec![
                "S-1-5-18".to_string(),
                "S-1-5-32-544".to_string(),
                "S-1-5-32-545".to_string(),
                "S-1-5-11".to_string(),
                OTHER.to_string(),
            ];
            for found in [
                Replacers {
                    owner: Some(OTHER.to_string()),
                    ..Replacers::default()
                },
                Replacers {
                    writers: writers.clone(),
                    ..Replacers::default()
                },
                Replacers {
                    writers,
                    link: true,
                    ..Replacers::default()
                },
            ] {
                let text = Refusal {
                    path: PathBuf::from(r"C:\zk"),
                    found: Ok(found),
                }
                .remedy();
                for command in icacls_commands(&text) {
                    for arg in command.iter().skip(1).filter(|a| !a.starts_with('/')) {
                        assert!(arg.starts_with("*S-1-"), "{arg} in {text}");
                    }
                }
            }
        }

        #[test]
        fn each_refusal_says_what_to_do() {
            let base = Scratch::new("remedy");
            let file = base.path().join("worker.exe");
            std::fs::write(&file, b"").unwrap();
            let said = |path: &Path, found: Replacers| {
                Refusal {
                    path: path.to_path_buf(),
                    found: Ok(found),
                }
                .to_string()
            };
            let low = || LowLabel {
                ace: "(ML;OICI;NW;;;LW)".to_string(),
                inherited: false,
                for_contents: false,
            };
            let dir = base.path().display();
            let text = said(
                base.path(),
                Replacers {
                    low_label: Some(low()),
                    ..Replacers::default()
                },
            );
            assert!(
                text.contains(&format!(
                    "Reset its label (`icacls \"{dir}\" /setintegritylevel (OI)(CI)M`), then \
                     delete every file in it you did not install"
                )),
                "{text}"
            );
            let text = said(
                &file,
                Replacers {
                    low_label: Some(low()),
                    ..Replacers::default()
                },
            );
            assert!(
                text.contains("Delete it if you did not install it")
                    && text.contains(&format!(
                        "icacls \"{}\" /setintegritylevel M`) and replace it",
                        file.display()
                    )),
                "{text}"
            );
            let text = said(
                base.path(),
                Replacers {
                    owner: Some(OTHER.to_string()),
                    ..Replacers::default()
                },
            );
            assert!(
                text.starts_with(&format!("{dir} is owned by {OTHER}. An owner can always"))
                    && text.contains(&format!("icacls \"{dir}\" /setowner *S-1-5-32-544 /T /C")),
                "{text}"
            );
            let text = said(
                base.path(),
                Replacers {
                    writers: vec!["S-1-5-11".to_string()],
                    ..Replacers::default()
                },
            );
            assert!(
                text.contains(&format!("icacls \"{dir}\" /inheritance:d"))
                    && text.contains(&format!("icacls \"{dir}\" /grant:r *S-1-5-11:(OI)(CI)(RX)"))
                    && text.contains(r"%USERPROFILE%\.zkminer\provers")
                    && text.contains("inherits the drive's Modify for Authenticated Users"),
                "{text}"
            );
            // An account's entry is taken off; a group's, on a file, cut down to read and run.
            let text = said(
                &file,
                Replacers {
                    writers: vec![OTHER.to_string(), "S-1-5-32-545".to_string()],
                    ..Replacers::default()
                },
            );
            assert!(
                text.contains(&format!(
                    "icacls \"{}\" /grant:r *S-1-5-32-545:(RX)",
                    file.display()
                )) && text.contains(&format!("icacls \"{}\" /remove:g *{OTHER}", file.display())),
                "{text}"
            );
            let text = said(
                base.path(),
                Replacers {
                    writers: vec!["S-1-5-32-545".to_string()],
                    link: true,
                    ..Replacers::default()
                },
            );
            assert!(
                text.contains("Name the directory the link points to instead of the link")
                    && text.contains(&format!("icacls \"{dir}\" /L /inheritance:d"))
                    && text.contains(&format!("icacls \"{dir}\" /L /remove:g *S-1-5-32-545")),
                "{text}"
            );
            let text = said(
                Path::new(r"\\server\share\"),
                Replacers {
                    remote: true,
                    ..Replacers::default()
                },
            );
            assert!(
                text.contains("is a network drive")
                    && text.contains(r"`%LOCALAPPDATA%\Programs\zkminer`"),
                "{text}"
            );
            // A file that is not a program (a configuration, a key file) is told where to keep it.
            let kept = Refusal {
                path: PathBuf::from(r"\\server\share\"),
                found: Ok(Replacers {
                    remote: true,
                    ..Replacers::default()
                }),
            }
            .remedy_keeping(
                "keep it in a directory this account made",
                "keep it in `here`",
            );
            assert_eq!(kept, "Keep it in `here`");
            // A synced folder: the program is moved out of it; a file that is not one, kept elsewhere.
            let synced = Refusal {
                path: PathBuf::from(r"C:\Users\me\OneDrive\Desktop\zkminer"),
                found: Ok(Replacers {
                    cloud: true,
                    ..Replacers::default()
                }),
            };
            let text = synced.to_string();
            assert!(
                text.contains("is kept in step with an online account by a sync client")
                    && text.contains(r"`%LOCALAPPDATA%\Programs\zkminer`"),
                "{text}"
            );
            assert_eq!(
                synced.remedy_keeping("again", "keep it in `here`"),
                "Keep it in `here`"
            );
            let text = Refusal {
                path: file.clone(),
                found: Err("denied".to_string()),
            }
            .to_string();
            assert!(
                text.starts_with(&format!(
                    "who can write {} could not be read (denied). The miner",
                    file.display()
                )),
                "{text}"
            );
        }

        /// An owner or writer that is an account of this computer is named by it, with its SID;
        /// a SID the system cannot resolve stays bare.
        #[test]
        fn accounts_are_named() {
            let own = crate::logon::own_user_sid().unwrap();
            let name = principal_name(&own);
            assert!(
                name.ends_with(&format!(" ({own})")) && name.len() > own.len() + 4,
                "{name}"
            );
            assert!(principal_name("S-1-5-32-544").ends_with(" (S-1-5-32-544)"));
            assert_eq!(principal_name(OTHER), OTHER);
            assert_eq!(principal_name("not a SID"), "not a SID");
        }

        /// On this host's file system: a junction on the way to a program whose own access list
        /// lets someone else point it somewhere else is refused, as the program's directory and
        /// above it (one made in a directory that gives Users add-file, add-folder and write
        /// attributes, as `C:\ProgramData` does, inherits exactly that); what it points at is
        /// not the problem, and is still checked.
        #[test]
        fn a_link_others_can_point_elsewhere_is_refused() {
            let base = Scratch::new("repoint");
            let real = base.path().join("real");
            let bin = real.join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            let program = bin.join("tool.exe");
            std::fs::write(&program, b"").unwrap();
            let junction = |link: &Path, to: &Path| {
                let made = Command::new("cmd")
                    .args(["/C", "mklink", "/J"])
                    .arg(link)
                    .arg(to)
                    .output()
                    .unwrap();
                assert!(made.status.success(), "{made:?}");
            };
            // Whatever stands above the temporary directory on this host is not this test's.
            let before = replace_refusal(&program);
            let named = |why: &Option<String>, path: &Path| {
                before.is_some()
                    || why.as_deref().is_some_and(|why| {
                        why.starts_with(&format!("{} is a link ", path.display()))
                    })
            };
            // The program's directory is a junction (`link` -> `real\bin`).
            let link = base.path().join("link");
            junction(&link, &bin);
            assert_eq!(replace_refusal(&link.join("tool.exe")), before);
            icacls(&link, &["/L", "/grant", "*S-1-5-11:(WA)"]);
            let why = replace_refusal(&link.join("tool.exe"));
            assert!(named(&why, &link), "{why:?}");
            assert!(why
                .unwrap()
                .contains("Authenticated Users (S-1-5-11) can point"));
            // Its target is untouched.
            assert_eq!(replace_refusal(&program), before);
            // A junction above, inheriting what `C:\ProgramData` gives Users.
            let data = base.path().join("data");
            std::fs::create_dir(&data).unwrap();
            icacls(&data, &["/grant", "*S-1-5-32-545:(CI)(WD,AD,WEA,WA)"]);
            let above = data.join("zk");
            junction(&above, &real);
            let why = replace_refusal(&above.join("bin").join("tool.exe"));
            let _ = std::fs::remove_dir(&above);
            assert!(named(&why, &above), "{why:?}");
            assert!(why.unwrap().contains("Users (S-1-5-32-545)"));
        }

        /// The `icacls` commands a remedy prints (each between backquotes), as argument lists.
        fn icacls_commands(remedy: &str) -> Vec<Vec<String>> {
            remedy
                .split('`')
                .skip(1)
                .step_by(2)
                .filter_map(|command| command.strip_prefix("icacls "))
                .map(|command| {
                    let (mut args, mut arg, mut quoted) = (Vec::new(), String::new(), false);
                    for c in command.chars() {
                        match c {
                            '"' => quoted = !quoted,
                            ' ' if !quoted => {
                                if !arg.is_empty() {
                                    args.push(std::mem::take(&mut arg));
                                }
                            }
                            c => arg.push(c),
                        }
                    }
                    if !arg.is_empty() {
                        args.push(arg);
                    }
                    args
                })
                .collect()
        }

        /// Run the `icacls` commands `program`'s refusal prints, as printed, until it passes: the
        /// number of rounds that took (at most `rounds`).
        fn mend(program: &Path, rounds: usize) -> usize {
            for round in 0..rounds {
                let Some(found) = refusal(program).unwrap() else {
                    return round;
                };
                let commands = icacls_commands(&found.remedy());
                assert!(!commands.is_empty(), "{found}");
                for args in commands {
                    let out = Command::new("icacls").args(&args).output().unwrap();
                    assert!(out.status.success(), "icacls {args:?}: {out:?}");
                }
            }
            panic!(
                "{} still refused after {rounds} rounds: {:?}",
                program.display(),
                refusal(program)
            );
        }

        /// On this host's file system: the commands each refusal prints, run as printed, mend what
        /// it names, and a group keeps read and run: a folder that gives Users and Authenticated
        /// Users Modify (as one made at a drive's root does), a junction that inherits what
        /// `C:\ProgramData` gives Users, a Low label.
        #[test]
        fn the_printed_remedies_mend_what_they_name() {
            let base = Scratch::new("mend");
            let make = |name: &str| {
                let dir = base.path().join(name);
                std::fs::create_dir(&dir).unwrap();
                std::fs::write(dir.join("tool.exe"), b"MZ").unwrap();
                dir
            };
            let clean = make("clean");
            // Whatever stands above the temporary directory on this host is not this test's.
            if refusal(&clean.join("tool.exe")).unwrap().is_some() {
                return;
            }
            let open = make("open");
            icacls(
                &open,
                &["/grant", "*S-1-5-11:(OI)(CI)M", "*S-1-5-32-545:(OI)(CI)M"],
            );
            assert!(mend(&open.join("tool.exe"), 4) > 0);
            for path in [open.clone(), open.join("tool.exe")] {
                let readers =
                    dacl_grantees(&owner_and_dacl(&path).unwrap(), 0x1 | 0x20, false).unwrap();
                for group in ["S-1-5-11", "S-1-5-32-545"] {
                    assert!(readers.contains(&group.to_string()), "{path:?} {readers:?}");
                }
            }
            let data = base.path().join("data");
            std::fs::create_dir(&data).unwrap();
            icacls(&data, &["/grant", "*S-1-5-32-545:(CI)(WD,AD,WEA,WA)"]);
            let link = data.join("link");
            let made = Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&link)
                .arg(&clean)
                .output()
                .unwrap();
            assert!(made.status.success(), "{made:?}");
            let rounds = mend(&link.join("tool.exe"), 3);
            let _ = std::fs::remove_dir(&link);
            assert!(rounds > 0);
            let low = make("low");
            icacls(&low, &["/setintegritylevel", "(OI)(CI)L"]);
            assert!(mend(&low.join("tool.exe"), 3) > 0);
        }

        /// On this host's file system: anything beside a program that carries a Low label (what a
        /// Low process made there, not only a library) refuses the program before it starts, and
        /// so does a directory whose contents cannot be listed.
        #[test]
        fn a_low_labelled_entry_or_an_unlistable_directory_beside_a_program_refuses_it() {
            let base = Scratch::new("planted");
            let bin = base.path().join("bin");
            std::fs::create_dir(&bin).unwrap();
            let program = bin.join("worker.exe");
            std::fs::write(&program, b"MZ").unwrap();
            // Whatever stands above the temporary directory on this host is not this test's.
            if start_refusal(&program).is_some() {
                return;
            }
            // A Low-writable directory beside it (the miner's own `locks` and `risc0-segments` sit
            // beside a program in `~/.zkminer`) is nothing the program loads from.
            let locks = bin.join("locks");
            std::fs::create_dir(&locks).unwrap();
            icacls(&locks, &["/setintegritylevel", "(OI)(CI)L"]);
            let beside_locks = bin.join("worker-locks.exe");
            std::fs::write(&beside_locks, b"MZ").unwrap();
            assert_eq!(start_refusal(&beside_locks), None);
            // A `.local` folder is: the loader takes a DLL there before System32's.
            let local = bin.join("worker-local.exe.local");
            std::fs::create_dir(&local).unwrap();
            icacls(&local, &["/setintegritylevel", "L"]);
            let redirected = bin.join("worker-local.exe");
            std::fs::write(&redirected, b"MZ").unwrap();
            let why = start_refusal(&redirected).unwrap();
            assert!(
                why.contains("worker-local.exe.local carries a Low integrity label"),
                "{why}"
            );
            std::fs::remove_dir(&local).unwrap();
            let planted = bin.join("worker.exe.manifest");
            std::fs::write(&planted, b"<assembly/>").unwrap();
            icacls(&planted, &["/setintegritylevel", "L"]);
            let again = bin.join("worker-again.exe");
            std::fs::write(&again, b"MZ").unwrap();
            let why = start_refusal(&again).unwrap();
            assert!(
                why.starts_with(&format!(
                    "{} carries a Low integrity label",
                    planted.display()
                )) && why.contains("Delete it if you did not install it"),
                "{why}"
            );
            std::fs::remove_file(&planted).unwrap();
            // This account may not list the directory: what is beside the program cannot be told.
            let own = crate::logon::own_user_sid().unwrap();
            let hidden = base.path().join("hidden");
            std::fs::create_dir(&hidden).unwrap();
            std::fs::write(hidden.join("worker.exe"), b"MZ").unwrap();
            icacls(&hidden, &["/deny", &format!("*{own}:(RD)")]);
            let why = start_refusal(&hidden.join("worker.exe"));
            icacls(&hidden, &["/remove:d", &format!("*{own}")]);
            let why = why.unwrap();
            assert!(why.contains("what is in it could not be listed"), "{why}");
        }

        /// A Cloud Files tag is any of `IO_REPARSE_TAG_CLOUD`'s seventeen; a sync root registered
        /// with Windows is read from its `REG_SZ` value.
        #[test]
        fn cloud_tags_and_registered_roots_are_read() {
            for tag in [0x9000_001A, 0x9000_101A, 0x9000_F01A] {
                assert!(is_cloud_tag(tag), "{tag:#x}");
            }
            for tag in [0xA000_0003, 0x8000_001B, 0x0000_1234, 0x9000_0019] {
                assert!(!is_cloud_tag(tag), "{tag:#x}");
            }
            let value: Vec<u8> = r"C:\Users\me\Contoso\Site - Documents"
                .encode_utf16()
                .chain([0])
                .flat_map(|unit| unit.to_le_bytes())
                .collect();
            assert_eq!(
                registry_string(&value),
                Some(PathBuf::from(r"C:\Users\me\Contoso\Site - Documents"))
            );
            assert_eq!(registry_string(&[0, 0]), None);
            assert_eq!(registry_string(&[]), None);
        }

        /// On this host's file system: a program a sync client keeps in step (here: one that carries
        /// a Cloud Files tag, as every file in a OneDrive folder does) is refused as such, and so is
        /// one below a sync root; the same program without it is not.
        #[test]
        fn a_program_a_sync_client_keeps_is_refused() {
            let base = Scratch::new("cloud");
            let program = base.path().join("worker.exe");
            std::fs::write(&program, b"MZ program").unwrap();
            // Whatever stands above the temporary directory on this host is not this test's.
            let before = refusal(&program).unwrap();
            cloud_tag(&program, true);
            let found = refusal(&program).unwrap();
            cloud_tag(&program, false);
            let found = found.unwrap();
            assert!(
                before.is_some() || (found.path == program && found.found.as_ref().unwrap().cloud),
                "{found}"
            );
            assert!(
                found
                    .to_string()
                    .contains(r"%LOCALAPPDATA%\Programs\zkminer"),
                "{found}"
            );
            assert_eq!(refusal(&program).unwrap(), before);
            // A sync root by its path, as `%OneDrive%` or the registration names it.
            assert!(synced(base.path(), &[base.path().to_path_buf()]));
            assert!(!synced(base.path(), &[]));
            assert!(
                !synced(&program, &[base.path().to_path_buf()]),
                "the root itself only"
            );
        }

        /// Put a Cloud Files tag (`IO_REPARSE_TAG_CLOUD`) on the file `path` (`on`), or take it off,
        /// as a sync client does; with no sync root registered there the filter leaves it be.
        fn cloud_tag(path: &Path, on: bool) {
            reparse_point(path, 0x9000_001A, on);
        }

        /// Put the reparse tag `tag` with a little data on the file `path` (`on`), or take it off,
        /// through a handle with `FILE_WRITE_ATTRIBUTES` alone.
        fn reparse_point(path: &Path, tag: u32, on: bool) {
            #[link(name = "kernel32")]
            extern "system" {
                fn CreateFileW(
                    name: *const u16,
                    access: u32,
                    share: u32,
                    security: *const c_void,
                    disposition: u32,
                    flags: u32,
                    template: *mut c_void,
                ) -> *mut c_void;
                fn DeviceIoControl(
                    handle: *mut c_void,
                    code: u32,
                    input: *const c_void,
                    input_len: u32,
                    output: *mut c_void,
                    output_len: u32,
                    returned: *mut u32,
                    overlapped: *mut c_void,
                ) -> i32;
                fn CloseHandle(handle: *mut c_void) -> i32;
            }
            let data: &[u8] = if on { b"zk-test" } else { b"" };
            let mut buffer = tag.to_le_bytes().to_vec();
            buffer.extend((data.len() as u16).to_le_bytes());
            buffer.extend([0, 0]);
            buffer.extend([0x5a; 16]);
            buffer.extend(data);
            let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
            // SAFETY: a NUL-terminated name; a buffer of the length given; the handle is closed.
            unsafe {
                let handle = CreateFileW(
                    name.as_ptr(),
                    0x100 | 0x10_0000,
                    7,
                    std::ptr::null(),
                    3,
                    0x0020_0000,
                    std::ptr::null_mut(),
                );
                assert!(
                    !handle.is_null() && handle as isize != -1,
                    "{}",
                    io::Error::last_os_error()
                );
                let mut returned = 0u32;
                let done = DeviceIoControl(
                    handle,
                    if on { 0x0009_00A4 } else { 0x0009_00AC },
                    buffer.as_ptr().cast(),
                    buffer.len() as u32,
                    std::ptr::null_mut(),
                    0,
                    &mut returned,
                    std::ptr::null_mut(),
                );
                let error = io::Error::last_os_error();
                CloseHandle(handle);
                assert!(done != 0, "{error}");
            }
        }

        /// Put a third party's reparse tag on the file `path` (`on`), or take it off, through a
        /// handle with `FILE_WRITE_ATTRIBUTES` alone, as anyone holding that right can.
        fn third_party_tag(path: &Path, on: bool) {
            #[link(name = "kernel32")]
            extern "system" {
                fn CreateFileW(
                    name: *const u16,
                    access: u32,
                    share: u32,
                    security: *const c_void,
                    disposition: u32,
                    flags: u32,
                    template: *mut c_void,
                ) -> *mut c_void;
                fn DeviceIoControl(
                    handle: *mut c_void,
                    code: u32,
                    input: *const c_void,
                    input_len: u32,
                    output: *mut c_void,
                    output_len: u32,
                    returned: *mut u32,
                    overlapped: *mut c_void,
                ) -> i32;
                fn CloseHandle(handle: *mut c_void) -> i32;
            }
            const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
            const FSCTL_DELETE_REPARSE_POINT: u32 = 0x0009_00AC;
            const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
            const SYNCHRONIZE: u32 = 0x10_0000;
            const OPEN_EXISTING: u32 = 3;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            // REPARSE_GUID_DATA_BUFFER: a tag without Microsoft's bit, a GUID, the data.
            let data: &[u8] = if on { b"zk-test" } else { b"" };
            let mut buffer = 0x0000_1234u32.to_le_bytes().to_vec();
            buffer.extend((data.len() as u16).to_le_bytes());
            buffer.extend([0, 0]);
            buffer.extend([0x5a; 16]);
            buffer.extend(data);
            let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
            // SAFETY: a NUL-terminated name; a buffer of the length given; the handle is closed.
            unsafe {
                let handle = CreateFileW(
                    name.as_ptr(),
                    FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
                    7,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT,
                    std::ptr::null_mut(),
                );
                assert!(
                    !handle.is_null() && handle as isize != -1,
                    "{}",
                    io::Error::last_os_error()
                );
                let mut returned = 0u32;
                let done = DeviceIoControl(
                    handle,
                    if on {
                        FSCTL_SET_REPARSE_POINT
                    } else {
                        FSCTL_DELETE_REPARSE_POINT
                    },
                    buffer.as_ptr().cast(),
                    buffer.len() as u32,
                    std::ptr::null_mut(),
                    0,
                    &mut returned,
                    std::ptr::null_mut(),
                );
                let error = io::Error::last_os_error();
                CloseHandle(handle);
                assert!(done != 0, "{error}");
            }
        }

        /// On this host's file system: another principal's right to write a program's attributes
        /// (with which alone a handle makes the program a reparse point) refuses it; a program made
        /// such a reparse point, whose real location then cannot be read, is refused; and a library
        /// beside a program that others can write refuses the program before it starts.
        #[test]
        fn attributes_tags_and_libraries_beside_a_program_count() {
            let base = Scratch::new("attributes");
            let program = base.path().join("tool.exe");
            std::fs::write(&program, b"MZ program").unwrap();
            // Whatever stands above the temporary directory on this host is not this test's.
            let before = replace_refusal(&program);
            let open = base.path().join("open.exe");
            std::fs::write(&open, b"MZ").unwrap();
            icacls(&open, &["/grant", "*S-1-5-11:(WA)"]);
            let why = replace_refusal(&open);
            assert!(
                before.is_some()
                    || why
                        .as_deref()
                        .is_some_and(|why| why.contains("Authenticated Users (S-1-5-11)")),
                "{why:?}"
            );
            third_party_tag(&program, true);
            let tagged = refusal(&program).unwrap();
            third_party_tag(&program, false);
            let tagged = tagged.unwrap();
            assert!(
                tagged
                    .what()
                    .contains("where it really is could not be read"),
                "{tagged}"
            );
            assert_eq!(replace_refusal(&program), before);
            let bin = base.path().join("bin");
            std::fs::create_dir(&bin).unwrap();
            std::fs::write(bin.join("worker.exe"), b"MZ").unwrap();
            std::fs::write(bin.join("helper.dll"), b"MZ").unwrap();
            icacls(&bin.join("helper.dll"), &["/grant", "*S-1-5-11:(M)"]);
            let why = start_refusal(&bin.join("worker.exe"));
            assert!(
                before.is_some()
                    || why.as_deref().is_some_and(|why| why.starts_with(&format!(
                        "{} can be written by Authenticated Users",
                        bin.join("helper.dll").display()
                    ))),
                "{why:?}"
            );
        }

        /// On this host's file system: a program below a directory with a Low label (what builds
        /// of the miner put on a directory named for workers to write in) is refused, naming the
        /// directory the label comes from and the command that resets it; after that command it
        /// passes again. A file with a Low label of its own is named itself.
        #[test]
        fn a_low_label_on_the_way_refuses_and_its_reset_mends_it() {
            let base = Scratch::new("label");
            let top = base.path().join("top");
            let provers = top.join("provers");
            std::fs::create_dir_all(&provers).unwrap();
            let program = provers.join("worker.exe");
            std::fs::write(&program, b"").unwrap();
            // Whatever stands above the temporary directory on this host is not this test's.
            let before = refusal(&program).unwrap();
            icacls(&top, &["/setintegritylevel", "(OI)(CI)L"]);
            let found = refusal(&program).unwrap().unwrap();
            let text = found.to_string();
            if before.is_none() {
                assert_eq!(found.path, top, "{text}");
                let label = found.found.as_ref().unwrap().low_label.clone().unwrap();
                assert_eq!(label.ace, "(ML;OICI;NW;;;LW)");
                assert!(text.contains(&format!(
                    "icacls \"{}\" /setintegritylevel (OI)(CI)M",
                    top.display()
                )));
            }
            assert!(text.contains("Low integrity label"), "{text}");
            // The reset the message gives.
            icacls(&top, &["/setintegritylevel", "(OI)(CI)M"]);
            assert_eq!(refusal(&program).unwrap(), before);
            icacls(&program, &["/setintegritylevel", "L"]);
            let found = refusal(&program).unwrap().unwrap();
            assert!(before.is_some() || found.path == program, "{found}");
            icacls(&program, &["/setintegritylevel", "M"]);
            assert_eq!(refusal(&program).unwrap(), before);
        }

        /// The program, its directory and every directory above are asked about, each by the rule
        /// of its place, and the first one someone else can replace (or that cannot be read)
        /// refuses the program.
        #[test]
        fn every_directory_above_a_program_is_checked() {
            let exe = Path::new(r"C:\tools\bin\zkminer-prove-risc0-rocm.exe");
            let asked = std::cell::RefCell::new(Vec::new());
            let clean = |path: &Path, place: Place| {
                asked.borrow_mut().push((path.to_path_buf(), place));
                Ok(Replacers::default())
            };
            assert_eq!(replace_refusal_with(exe, clean), None);
            assert_eq!(
                asked.into_inner(),
                [
                    (exe.to_path_buf(), Place::Target),
                    (PathBuf::from(r"C:\tools\bin"), Place::Target),
                    (PathBuf::from(r"C:\tools"), Place::Above),
                    (PathBuf::from(r"C:\"), Place::Root),
                ]
            );
            // A directory that is itself looked into (one searched for workers): its parent
            // need only keep others from moving it.
            let system = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap();
            let asked = std::cell::RefCell::new(Vec::new());
            let clean = |path: &Path, place: Place| {
                asked.borrow_mut().push(place);
                let _ = path;
                Ok(Replacers::default())
            };
            assert_eq!(replace_refusal_with(&system.join("System32"), clean), None);
            assert_eq!(
                asked.into_inner()[..3],
                [Place::Target, Place::Above, Place::Root]
            );
            let owned_above = |path: &Path, place: Place| {
                Ok(Replacers {
                    owner: (path == Path::new(r"C:\tools")).then(|| OTHER.to_string()),
                    above: place != Place::Target,
                    ..Replacers::default()
                })
            };
            assert_eq!(
                replace_refusal_with(exe, owned_above).unwrap(),
                format!(r"C:\tools is owned by {OTHER}")
            );
            let unreadable = |path: &Path, _: Place| {
                if path == Path::new(r"C:\") {
                    Err(io::Error::other("denied"))
                } else {
                    Ok(Replacers::default())
                }
            };
            assert_eq!(
                replace_refusal_with(exe, unreadable).unwrap(),
                r"who can write C:\ could not be read (denied)"
            );
        }

        /// On this host's file system: a program is refused once another principal may write its
        /// directory, or may rename a directory above it, and for nothing else this test changes.
        #[test]
        fn a_program_below_a_directory_others_can_move_is_refused() {
            let base = Scratch::new("move");
            let above = base.path().join("above");
            let dir = above.join("bin");
            std::fs::create_dir_all(&dir).unwrap();
            let program = dir.join("zkminer-prove-risc0-rocm.exe");
            std::fs::write(&program, b"").unwrap();
            // Whatever stands above the temporary directory on this host is not this test's.
            let before = replace_refusal(&program);
            let named = |why: &Option<String>, path: &Path| {
                why.as_deref()
                    .is_some_and(|why| why.starts_with(&format!("{} ", path.display())))
            };
            // Add files only: a problem in the program's directory, none in one above.
            icacls(&above, &["/grant", "*S-1-5-11:(WD,AD)"]);
            assert_eq!(replace_refusal(&program), before);
            icacls(&dir, &["/grant", "*S-1-5-11:(WD,AD)"]);
            let why = replace_refusal(&program);
            assert!(before.is_some() || named(&why, &dir), "{why:?}");
            assert!(why.unwrap().contains("Authenticated Users (S-1-5-11)"));
            icacls(&dir, &["/remove", "*S-1-5-11"]);
            assert_eq!(replace_refusal(&program), before);
            // Delete (so rename) the directory above: the program is whatever they put there.
            icacls(&above, &["/remove", "*S-1-5-11"]);
            icacls(&above, &["/grant", "*S-1-5-11:(DE)"]);
            let why = replace_refusal(&program);
            assert!(before.is_some() || named(&why, &above), "{why:?}");
            assert!(why
                .unwrap()
                .contains("rename or delete it or what is in it"));
        }

        /// The owner is read from the file itself, and a link's own descriptor is read, not what
        /// it points at; what it points at is checked as well.
        #[test]
        fn owners_are_read_and_links_are_not_followed() {
            let base = Scratch::new("link");
            let real = base.path().join("real");
            std::fs::create_dir(&real).unwrap();
            let program = real.join("tool.exe");
            std::fs::write(&program, b"").unwrap();
            let own = crate::logon::own_user_sid().unwrap();
            assert_eq!(
                replacers_of(&program, &own, Place::Target).unwrap().owner,
                None
            );
            // To an account that is not this one, this account's file is someone else's.
            let as_other = replacers_of(&program, OTHER, Place::Target).unwrap();
            let owner = descriptor_owner(&owner_and_dacl(&program).unwrap()).unwrap();
            if !TRUSTED_WRITERS.contains(&owner.as_str()) {
                assert_eq!(owner, own);
                assert_eq!(as_other.owner, Some(own.clone()));
            }
            let link = base.path().join("link");
            let made = Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&link)
                .arg(&real)
                .output()
                .unwrap();
            assert!(made.status.success(), "{made:?}");
            icacls(&real, &["/grant", "*S-1-5-11:(OI)(CI)M"]);
            let au = "S-1-5-11".to_string();
            let through = |path: &Path| replacers_of(path, &own, Place::Target).unwrap().writers;
            assert!(through(&real).contains(&au));
            assert!(!through(&link).contains(&au), "the link's own descriptor");
            // Run through the link, the program is still what `real` holds.
            let why = replace_refusal(&link.join("tool.exe")).unwrap();
            assert!(why.contains("Authenticated Users (S-1-5-11)"), "{why}");
        }

        /// A process that restricted its library search loads no library by name from its current
        /// directory or a `PATH` directory; one that did not, does (the control). Each case in a
        /// child of this test binary with its own current directory and `PATH`, as the setting is
        /// the whole process's.
        #[test]
        fn a_restricted_search_skips_the_current_directory_and_path() {
            const CHILD: &str = "ZKMINER_TRUST_DLL_CHILD";
            const NAME: &str = "ZKMINER_TRUST_DLL_NAME";
            #[link(name = "kernel32")]
            extern "system" {
                fn LoadLibraryW(name: *const u16) -> *mut c_void;
            }
            if let Some(mode) = std::env::var_os(CHILD) {
                if mode == "restrict" {
                    restrict_library_search().unwrap();
                }
                let name: Vec<u16> = std::env::var_os(NAME)
                    .unwrap()
                    .encode_wide()
                    .chain([0])
                    .collect();
                // SAFETY: a NUL-terminated name of a copy of a System32 library.
                let loaded = !unsafe { LoadLibraryW(name.as_ptr()) }.is_null();
                std::process::exit(if loaded { 10 } else { 20 });
            }
            let base = Scratch::new("dll-search");
            let (cwd, on_path) = (base.path().join("cwd"), base.path().join("path"));
            let system = system_directory().unwrap();
            for (dir, name) in [(&cwd, "zk-in-cwd.dll"), (&on_path, "zk-on-path.dll")] {
                std::fs::create_dir(dir).unwrap();
                std::fs::copy(system.join("winmm.dll"), dir.join(name)).unwrap();
            }
            let path = std::env::join_paths([&on_path, &system]).unwrap();
            for name in ["zk-in-cwd.dll", "zk-on-path.dll"] {
                for (mode, expected) in [("plain", 10), ("restrict", 20)] {
                    let status = Command::new(std::env::current_exe().unwrap())
                        .args([
                            "--exact",
                            "trust::tests::windows::a_restricted_search_skips_the_current_directory_and_path",
                            "--nocapture",
                        ])
                        .env(CHILD, mode)
                        .env(NAME, name)
                        .env("PATH", &path)
                        .current_dir(&cwd)
                        .status()
                        .unwrap();
                    assert_eq!(status.code(), Some(expected), "{name} {mode}");
                }
            }
        }

        /// Every worker binary restricts its library search first thing in its Windows `main`
        /// (risc0's, SP1's, the witness builder's and broker's, the sandbox probe's), as the miner
        /// does.
        #[test]
        fn every_worker_main_restricts_its_library_search_first() {
            let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
            for file in [
                "zkminer-prove-risc0/src/main.rs",
                "zkminer-prove-sp1/src/main.rs",
                "zkminer-witness-builder/src/main.rs",
                "zkminer-witness-broker/src/main.rs",
                "zkminer-witness-winsandbox/src/bin/probe.rs",
            ] {
                let text = std::fs::read_to_string(crates.join(file)).unwrap();
                let lines: Vec<&str> = text.lines().collect();
                // The `main` Windows runs: the last one not kept off Windows by its attribute.
                let main = (0..lines.len())
                    .filter(|&i| lines[i].starts_with("fn main("))
                    .rfind(|&i| {
                        !(i > 0
                            && (lines[i - 1].contains("cfg(unix)")
                                || lines[i - 1].contains("cfg(not(windows))")))
                    })
                    .unwrap_or_else(|| panic!("{file}: no main"));
                let first = lines[main + 1..]
                    .iter()
                    .map(|l| l.trim())
                    .find(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with("#["))
                    .unwrap();
                assert!(
                    first.contains("trust::restrict_library_search()"),
                    "{file}: `main` begins with {first:?}"
                );
            }
        }

        /// The system's tools are named by their full path in the system directory, which is read
        /// from the system; a tool that is nowhere is a command that cannot start, not a name.
        #[test]
        fn system_tools_are_started_by_full_path() {
            let system = system_directory().unwrap();
            assert!(system.is_absolute() && system.join("kernel32.dll").is_file());
            let powershell = powershell();
            let program = Path::new(powershell.get_program());
            assert!(
                program.starts_with(&system) && program.is_file(),
                "{program:?}"
            );
            let smi = nvidia_smi();
            let program = Path::new(smi.get_program());
            assert!(program.is_absolute(), "{program:?}");
            assert_eq!(program.file_name(), Some(OsStr::new(NVIDIA_SMI_EXE)));
            if system.join(NVIDIA_SMI_EXE).is_file() {
                assert!(program.starts_with(&system), "{program:?}");
                assert!(nvidia_smi_refused().is_empty());
            }
            assert_eq!(on_path("zkminer-no-such-tool.exe"), None);
            assert!(path_tool("zkminer-no-such-tool").spawn().is_err());
        }

        /// A tool taken from `PATH` is the first one no one else could replace: one in a
        /// directory others may write is passed over (and named, with why), and so is a relative
        /// entry, whatever comes first.
        #[test]
        fn a_path_tool_others_can_replace_is_passed_over() {
            let base = Scratch::new("tool");
            let (open, kept) = (base.path().join("open"), base.path().join("kept"));
            for dir in [&open, &kept] {
                std::fs::create_dir(dir).unwrap();
                std::fs::write(dir.join("zk-tool.exe"), b"").unwrap();
            }
            icacls(&open, &["/grant", "*S-1-5-11:(OI)(CI)M"]);
            let path = std::env::join_paths([Path::new("relative"), &open, &kept]).unwrap();
            let refused = refused_on_path_in(&path, "zk-tool.exe");
            assert_eq!(refused[0].0, open.join("zk-tool.exe"), "{refused:?}");
            assert!(refused[0].1.contains("Authenticated Users (S-1-5-11)"));
            // Whatever stands above the temporary directory on this host is not this test's.
            if replace_refusal(&kept.join("zk-tool.exe")).is_none() {
                assert_eq!(
                    on_path_in(&path, "zk-tool.exe"),
                    Some(kept.join("zk-tool.exe"))
                );
                assert_eq!(refused.len(), 1, "{refused:?}");
            } else {
                assert_eq!(on_path_in(&path, "zk-tool.exe"), None);
                assert_eq!(refused.len(), 2, "{refused:?}");
            }
            assert_eq!(on_path_in(&path, "zk-absent.exe"), None);
            assert!(refused_on_path_in(&path, "zk-absent.exe").is_empty());
        }
    }
}
