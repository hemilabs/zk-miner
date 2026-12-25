//! Windows: who besides the miner's account can reach the retention store and the segment
//! directory.
//!
//! The store's files inherit their ACL from its root (`zkminer-witness-store`'s `fsutil/win.rs`),
//! and with `require_dedicated_mount` the root is a volume's root directory, whose default ACL
//! gives Authenticated Users Modify on everything below it. Another user of the PC could then
//! delete or spoil the bundle a held lock is proven from (the lock is slashed) or read other
//! requesters' witnesses. On Linux the store makes every directory below its root mode 0700; the
//! miner makes the root and the segment directory with a DACL of the same reach when it creates
//! them (`zkminer_config::wallet::create_private_dir`), and checks both where it did not.
//!
//! A directory others can write keeps the witness path from taking new witness jobs (as a key
//! file other users can read is refused on Linux, and SP1's queue directory under a parent others
//! can write): `WITNESS-DISABLED`. The store still opens, so every witness lock already held is
//! proven from it; refusing the store would let each of them lapse and be slashed, the very loss
//! the check is for. A directory others can only read is paged (`RETENTION-EXPOSED`) and served.

use std::path::Path;

/// What is wrong with one directory: who else can write and read it, and whether that refuses new
/// witness jobs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Exposure {
    /// Others can write it: no new witness job is taken.
    pub refuse: bool,
    pub text: String,
}

/// What to say of `dir` (the store root or the segment directory, as `what` names it), given the
/// principals other than this account (`own`, a SID), SYSTEM, Administrators and TrustedInstaller
/// that can write and read its tree, by name. `None` when there are none.
pub(crate) fn exposure(
    what: &str,
    dir: &Path,
    own: &str,
    writers: &[String],
    readers: &[String],
) -> Option<Exposure> {
    let readers: Vec<&String> = readers.iter().filter(|r| !writers.contains(r)).collect();
    if writers.is_empty() && readers.is_empty() {
        return None;
    }
    let mut harm = Vec::new();
    if !writers.is_empty() {
        harm.push(format!(
            "{} can change what is in it (delete or spoil the bundle a held lock is proven \
             from, which slashes the lock)",
            writers.join(", ")
        ));
    }
    if !readers.is_empty() {
        harm.push(format!(
            "{} can read it (other requesters' witnesses)",
            readers
                .iter()
                .map(|r| r.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let refuse = !writers.is_empty();
    Some(Exposure {
        refuse,
        text: format!(
            "the {what} {}: {}. {}{}",
            dir.display(),
            harm.join("; "),
            if refuse {
                "No new witness job is taken until it is fixed (witness locks already held are \
                 still proven). "
            } else {
                ""
            },
            private_dir_remedy(dir, own),
        ),
    })
}

/// How to make `dir` this account's (`own`) alone. A folder: the `icacls` line, every argument
/// quoted and accounts by SID (it works in cmd and PowerShell, in any language of Windows). A
/// volume's root (`E:\`): not its ACL, which every folder on the volume inherits, and which a
/// quoted `"E:\"` does not even reach in cmd (the backslash escapes the quote): a folder of this
/// account's on it instead, made private from its creation.
pub(crate) fn private_dir_remedy(dir: &Path, own: &str) -> String {
    if dir.parent().is_none() {
        return format!(
            "Keep it in a folder of this account's on that volume rather than its root (`zkminer \
             witness init-store --dir \"{}zkminer-store\"` makes one private from its creation; \
             then name that folder in the config), as a root's ACL is every folder's on the volume",
            dir.display()
        );
    }
    format!(
        "Make it this account's alone: `icacls \"{}\" /inheritance:r /grant:r \
         \"*{own}:(OI)(CI)F\" \"*S-1-5-18:(OI)(CI)F\" \"*S-1-5-32-544:(OI)(CI)F\"` (as an \
         administrator if this account does not own it; in cmd or PowerShell)",
        icacls_path(dir)
    )
}

/// `dir` as an `icacls` line quotes it: without a trailing separator, which cmd and the C runtime
/// read with the closing quote as `\"` (a literal quote). Not for a volume's root.
pub(crate) fn icacls_path(dir: &Path) -> String {
    dir.display()
        .to_string()
        .trim_end_matches(['\\', '/'])
        .to_string()
}

/// Windows: [`exposure`] of each of `dirs` (what, path) that exists, read from its ACL
/// (`windows_account::tree_access`); why its ACL could not be read, otherwise.
#[cfg(windows)]
pub(crate) fn check(dirs: &[(&str, &Path)]) -> Vec<Result<Exposure, String>> {
    use zkminer_prover::windows_account::{principal_name, tree_access};
    let own = match zkminer_config::wallet::current_user_sid() {
        Ok(sid) => sid,
        Err(e) => return vec![Err(format!("this account could not be read ({e})"))],
    };
    let names =
        |sids: Vec<String>| -> Vec<String> { sids.iter().map(|s| principal_name(s)).collect() };
    dirs.iter()
        .filter(|(_, dir)| dir.exists())
        .filter_map(|(what, dir)| match tree_access(dir, &own) {
            Ok((writers, readers)) => {
                exposure(what, dir, &own, &names(writers), &names(readers)).map(Ok)
            }
            Err(e) => Some(Err(format!(
                "the {what} {}: its ACL could not be read ({e})",
                dir.display()
            ))),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: &str = "S-1-5-21-1-2-3-1001";

    #[test]
    fn a_directory_only_this_account_reaches_is_fine() {
        assert_eq!(
            exposure("retention store", Path::new("E:\\"), OWN, &[], &[]),
            None
        );
    }

    /// Writers refuse new witness jobs (and are not named again as readers); readers alone page.
    #[test]
    fn writers_refuse_and_readers_page() {
        let au = "Authenticated Users (S-1-5-11)".to_string();
        let bu = "Users (S-1-5-32-545)".to_string();
        let both = exposure(
            "retention store",
            Path::new("E:\\"),
            OWN,
            std::slice::from_ref(&au),
            &[au.clone(), bu.clone()],
        )
        .unwrap();
        assert!(both.refuse);
        assert!(
            both.text
                .contains("Authenticated Users (S-1-5-11) can change")
                && both.text.contains("Users (S-1-5-32-545) can read")
                && !both.text.contains("Authenticated Users (S-1-5-11), ")
                && both.text.contains("No new witness job"),
            "{}",
            both.text
        );
        // A volume's root gets a folder on it, not an ACL for the whole volume (nor a `"E:\"`
        // that cmd reads as an escaped quote).
        #[cfg(windows)]
        assert!(
            both.text.contains(r#"--dir "E:\zkminer-store""#) && !both.text.contains("icacls"),
            "{}",
            both.text
        );
        let read = exposure(
            "segment directory",
            Path::new("D:\\segments"),
            OWN,
            &[],
            std::slice::from_ref(&bu),
        )
        .unwrap();
        assert!(!read.refuse);
        assert_eq!(icacls_path(Path::new("D:\\segments\\")), "D:\\segments");
        assert!(
            read.text
                .starts_with("the segment directory D:\\segments: Users")
                && !read.text.contains("No new witness job")
                && read.text.contains(&format!(
                    r#"`icacls "D:\segments" /inheritance:r /grant:r "*{OWN}:(OI)(CI)F""#
                )),
            "{}",
            read.text
        );
    }
}
