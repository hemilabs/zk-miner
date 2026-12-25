//! Whether someone else on this host could replace a program before this account runs it.
//!
//! What the miner or one of its workers starts runs as the miner's account: beside the miner
//! that is the signing key and the stake. A program taken from `PATH` is only as safe as every
//! directory on the way to it: a `PATH` entry can be a directory another user made (and owns,
//! whatever its access list says today), or one below a directory another user can rename. So a
//! program found on `PATH` is run only when no one but this account and the system's own
//! principals (on Windows SYSTEM, Administrators and TrustedInstaller) owns it, can write it, or
//! can swap it or a directory on the way to it ([`replace_refusal`]).

use std::path::{Path, PathBuf};

#[cfg(windows)]
pub use windows::*;

#[cfg(windows)]
mod windows {
    use super::*;
    use std::ffi::c_void;
    use std::io;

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

    /// Where a path stands to the program that is checked.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Place {
        /// The program itself, or the directory it is in: no one else may write or delete it, or
        /// put something new there ([`REPLACE_RIGHTS`]).
        Target,
        /// A directory above: no one else may rename or delete it or what is in it.
        Above,
        /// The root of a volume, above: as [`Place::Above`], but a root cannot itself be renamed
        /// or deleted, whoever its access list says may (a data volume's gives every user that).
        Root,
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
    }

    impl Replacers {
        pub fn is_empty(&self) -> bool {
            self.owner.is_none() && self.writers.is_empty()
        }

        /// What is wrong, to follow the path in a sentence (`is owned by …`, `can be written by
        /// …`), or `None` if nothing is.
        pub fn describe(&self) -> Option<String> {
            let mut parts = Vec::new();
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
                parts.push(if self.above {
                    format!("lets {names} rename or delete it or what is in it")
                } else {
                    format!("can be written by {names}")
                });
            }
            (!parts.is_empty()).then(|| parts.join(" and "))
        }
    }

    /// A name for a SID an operator knows, where there is a well-known one.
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
            _ => return sid.to_string(),
        };
        format!("{name} ({sid})")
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

    /// The SIDs the DACL of the self-relative security descriptor `descriptor` grants any of
    /// `rights` on the object itself or, with `below`, on what is made inside it too (an ACE
    /// inherited by files or subdirectories counts, inherit-only or not): for a directory whose
    /// whole tree matters, as the retention store's. Deny ACEs are not weighed: a SID listed here
    /// may in fact be denied. `Err` for a descriptor that cannot be read, `Ok(["S-1-1-0"])`
    /// (Everyone) for one with no DACL.
    pub fn dacl_grantees(
        descriptor: &[u8],
        rights: u32,
        below: bool,
    ) -> Result<Vec<String>, &'static str> {
        const SE_DACL_PRESENT: u16 = 0x4;
        const SE_SELF_RELATIVE: u16 = 0x8000;
        const ACCESS_ALLOWED_ACE: u8 = 0;
        const ACCESS_ALLOWED_CALLBACK_ACE: u8 = 9;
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
            if matches!(kind, ACCESS_ALLOWED_ACE | ACCESS_ALLOWED_CALLBACK_ACE)
                && applies
                && u32_at(acl, at + 4).ok_or("ACE out of bounds")? & rights != 0
            {
                let sid = sid_string(&acl[at + 8..at + size]).ok_or("an ACE with a bad SID")?;
                if !grantees.contains(&sid) {
                    grantees.push(sid);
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

    /// Who besides [`TRUSTED_WRITERS`] and `own` (this account's SID) can replace the file or
    /// directory with the owner and DACL of `descriptor`, standing at `place`: its owner, and
    /// those its DACL grants the rights that matter there.
    pub fn replacers(
        descriptor: &[u8],
        own: &str,
        place: Place,
    ) -> Result<Replacers, &'static str> {
        let rights = match place {
            Place::Target => REPLACE_RIGHTS,
            Place::Above => MOVE_RIGHTS,
            Place::Root => MOVE_RIGHTS & !DELETE,
        };
        let foreign = |sid: &str| !TRUSTED_WRITERS.contains(&sid) && !sid.eq_ignore_ascii_case(own);
        let owner = descriptor_owner(descriptor)?;
        Ok(Replacers {
            writers: dacl_grantees(descriptor, rights, false)?
                .into_iter()
                .filter(|sid| foreign(sid))
                .collect(),
            owner: foreign(&owner).then_some(owner),
            above: place != Place::Target,
        })
    }

    /// The owner and DACL of `path` itself, as a self-relative security descriptor: a link there
    /// (a symbolic link or a junction) is read, not followed, as whoever may replace the link
    /// decides what the path names.
    pub(crate) fn owner_and_dacl(path: &Path) -> io::Result<Vec<u8>> {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        const READ_CONTROL: u32 = 0x0002_0000;
        const FILE_SHARE_ALL: u32 = 0x7;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const OWNER_AND_DACL: u32 = 0x1 | 0x4;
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

    /// [`replacers`] of the file or directory at `path` (itself: a link is not followed).
    pub fn replacers_of(path: &Path, own: &str, place: Place) -> io::Result<Replacers> {
        replacers(&owner_and_dacl(path)?, own, place).map_err(io::Error::other)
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
    /// that directory either; a directory that is itself the target is the last one so held.
    fn chain(target: &Path) -> Vec<(PathBuf, Place)> {
        let named = std::path::absolute(target).unwrap_or_else(|_| target.to_path_buf());
        let resolved = std::fs::canonicalize(target).ok();
        let mut out: Vec<(String, PathBuf, Place)> = Vec::new();
        for start in std::iter::once(&named).chain(resolved.as_ref()) {
            let is_dir = std::fs::symlink_metadata(start).is_ok_and(|m| m.is_dir());
            for (depth, path) in start.ancestors().enumerate() {
                let place = match (depth, path.parent()) {
                    (0, _) => Place::Target,
                    (1, _) if !is_dir => Place::Target,
                    (_, Some(_)) => Place::Above,
                    (_, None) => Place::Root,
                };
                let key = shown(path).to_string_lossy().to_lowercase();
                match out.iter_mut().find(|(seen, ..)| *seen == key) {
                    // Next to one target and above another: the stricter rule.
                    Some((_, _, held)) if place == Place::Target => *held = place,
                    Some(_) => {}
                    None => out.push((key, path.to_path_buf(), place)),
                }
            }
        }
        out.into_iter()
            .map(|(_, path, place)| (path, place))
            .collect()
    }

    /// Why `program`, found in a directory of `PATH`, is not to be run, with `look` reading who
    /// else can replace a path ([`replacers_of`]): the first of the program, the directory it is
    /// in and every directory above (as named and with links resolved) that someone else owns or
    /// can replace, or that could not be read. `None` if there is none.
    pub fn replace_refusal_with(
        program: &Path,
        look: impl Fn(&Path, Place) -> io::Result<Replacers>,
    ) -> Option<String> {
        chain(program)
            .into_iter()
            .find_map(|(path, place)| match look(&path, place) {
                Ok(found) => found
                    .describe()
                    .map(|what| format!("{} {what}", shown(&path).display())),
                Err(e) => Some(format!(
                    "who can write {} could not be read ({e})",
                    shown(&path).display()
                )),
            })
    }

    /// Why `program`, found in a directory of `PATH`, is not to be run: a principal other than
    /// this account, SYSTEM, Administrators and TrustedInstaller owns or can write it or the
    /// directory it is in, or owns a directory above or can rename or delete what is in one
    /// ([`replace_refusal_with`]), or that could not be read. `None` if no one else can.
    pub fn replace_refusal(program: &Path) -> Option<String> {
        let own = match crate::logon::own_user_sid() {
            Ok(sid) => sid,
            Err(e) => return Some(format!("this account could not be read ({e})")),
        };
        replace_refusal_with(program, |path, place| replacers_of(path, &own, place))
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
                Some((_, _, held)) if place == Place::Target => *held = place,
                Some(_) => {}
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
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    mod windows {
        use super::super::*;
        use std::ffi::{c_void, OsStr};
        use std::io;
        use std::os::windows::ffi::OsStrExt;
        use std::process::Command;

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
                for place in [Place::Target, Place::Above, Place::Root] {
                    assert_eq!(of(ace, place), au, "{ace} {place:?}");
                }
            }
            // Read and run: nowhere. For what is made inside only: not the directory's own.
            for place in [Place::Target, Place::Above, Place::Root] {
                assert!(of("(A;;0x1200a9;;;BU)", place).is_empty());
                assert!(of("(A;OICIIO;GA;;;AU)", place).is_empty());
                assert!(of(&format!("(A;;FA;;;{OWN})"), place).is_empty());
            }
            let moved = Replacers {
                writers: au,
                above: true,
                ..Replacers::default()
            };
            assert_eq!(
                moved.describe().unwrap(),
                "lets Authenticated Users (S-1-5-11) rename or delete it or what is in it"
            );
            assert_eq!(Replacers::default().describe(), None);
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
    }
}
