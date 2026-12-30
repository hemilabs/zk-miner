//! Windows: the directory an artifact install works in, which no Low-integrity process can open,
//! and opening what the install moved into place to Low processes again.
//!
//! The workers' installs (`--install-artifacts`) run at Medium integrity beside Low workers that
//! may run a requester's hostile guest. A Low process cannot write the profile's files, but it can
//! open them, hold them open and lock them: a held lock file stalls an install, a held download
//! keeps it from being renamed, and a held file of the unpacked tree keeps that directory from being
//! renamed into place. Below a directory labelled [`CLOSED_TO_LOW`], a Low process opens nothing at
//! all, with any access, not even none, and cannot list it (measured), so an install keeps its lock,
//! its download and its staging tree there ([`make_closed_to_low`]).
//!
//! What is then moved out keeps the label it inherited there, which would keep the Low workers from
//! reading the installed files too: [`open_to_low`] clears it from the installed tree, which needs no
//! privilege, and leaves the tree as any directory of the user's is to Low processes (readable, not
//! writable).

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;

/// Medium, no write up, no read up, no execute up, inherited by every file and directory made below.
pub const CLOSED_TO_LOW: &str = "S:(ML;OICI;NWNRNX;;;ME)";

const LABEL_SECURITY_INFORMATION: u32 = 0x10;
const SE_FILE_OBJECT: i32 = 1;
const SDDL_REVISION_1: u32 = 1;

#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
    fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
        descriptor: *mut c_void,
        revision: u32,
        information: u32,
        sddl: *mut *mut u16,
        length: *mut u32,
    ) -> i32;
    fn GetSecurityDescriptorSacl(
        descriptor: *mut c_void,
        present: *mut i32,
        sacl: *mut *mut c_void,
        defaulted: *mut i32,
    ) -> i32;
    fn SetSecurityInfo(
        handle: *mut c_void,
        object_type: i32,
        information: u32,
        owner: *mut c_void,
        group: *mut c_void,
        dacl: *mut c_void,
        sacl: *mut c_void,
    ) -> u32;
    fn SetNamedSecurityInfoW(
        name: *const u16,
        object_type: i32,
        information: u32,
        owner: *mut c_void,
        group: *mut c_void,
        dacl: *mut c_void,
        sacl: *mut c_void,
    ) -> u32;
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
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *const c_void,
        disposition: u32,
        flags: u32,
        template: *mut c_void,
    ) -> *mut c_void;
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

/// A security descriptor the system allocated, freed on drop.
struct Descriptor(*mut c_void);

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the system with LocalAlloc, freed once.
        unsafe { LocalFree(self.0) };
    }
}

impl Descriptor {
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut descriptor = std::ptr::null_mut();
        // SAFETY: a NUL-terminated string and an out-pointer; the result is owned by `Descriptor`.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Descriptor(descriptor))
    }

    /// Its SACL (where the label is); null for `S:` with nothing in it.
    fn sacl(&self) -> io::Result<*mut c_void> {
        let (mut present, mut sacl, mut defaulted) = (0, std::ptr::null_mut(), 0);
        // SAFETY: a live descriptor and out-pointers.
        if unsafe { GetSecurityDescriptorSacl(self.0, &mut present, &mut sacl, &mut defaulted) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(sacl)
    }
}

/// Creates `dir` (with its parents) if it is missing, and labels it [`CLOSED_TO_LOW`]: every file and
/// directory made in it from then on can be opened by no Low process. The label is set through a
/// handle to `dir` itself, which must be a directory and not a link to one (one there is refused,
/// never followed). The label is read back, so one that did not take is an error.
pub fn make_closed_to_low(dir: &Path) -> io::Result<()> {
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_OWNER: u32 = 0x0008_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const FILE_SHARE_ALL: u32 = 0x7;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    std::fs::create_dir_all(dir)?;
    let name = wide(dir);
    // SAFETY: a NUL-terminated path; the handle is owned by `File` at once.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES,
            FILE_SHARE_ALL,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle as isize == -1 || handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a handle this call just opened, owned from here on.
    let file = unsafe { std::fs::File::from_raw_handle(handle) };
    let metadata = file.metadata()?;
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !metadata.is_dir() {
            return Err(io::Error::other(format!(
                "{} is not a plain directory",
                dir.display()
            )));
        }
    }
    let descriptor = Descriptor::from_sddl(CLOSED_TO_LOW)?;
    // SAFETY: an open handle with WRITE_OWNER (what setting a label at or below this process's own
    // level needs) and a SACL inside a live descriptor.
    let status = unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            descriptor.sacl()?,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if !keeps_low_out(&label_sddl(dir)?) {
        return Err(io::Error::other(format!(
            "the label on {} did not take",
            dir.display()
        )));
    }
    Ok(())
}

/// Removes every mandatory label from `dir` and from everything below it, as the system propagates
/// a label set by name: the label a tree moved out of a [`make_closed_to_low`] directory inherited
/// there. No privilege is needed. Checked on `dir` itself afterwards.
pub fn open_to_low(dir: &Path) -> io::Result<()> {
    let descriptor = Descriptor::from_sddl("S:")?;
    let name = wide(dir);
    // SAFETY: a NUL-terminated path and a SACL inside a live descriptor (null for an empty one).
    let status = unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            descriptor.sacl()?,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if keeps_low_out(&label_sddl(dir)?) {
        return Err(io::Error::other(format!(
            "{} still keeps Low processes out",
            dir.display()
        )));
    }
    Ok(())
}

/// Whether `path` carries a label that keeps Low processes from reading it: one at Medium or above
/// with no-read-up, as a tree moved out of a [`make_closed_to_low`] directory has until
/// [`open_to_low`].
pub fn closed_to_low(path: &Path) -> io::Result<bool> {
    Ok(keeps_low_out(&label_sddl(path)?))
}

/// The label of `path`, as SDDL (`S:...`; `S:` or `S:NO_ACCESS_CONTROL` and the like for none).
fn label_sddl(path: &Path) -> io::Result<String> {
    let name = wide(path);
    let (mut sacl, mut descriptor) = (std::ptr::null_mut(), std::ptr::null_mut());
    // SAFETY: a NUL-terminated path and out-pointers; the descriptor is owned at once. Reading a
    // label needs only READ_CONTROL.
    let status = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sacl,
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let descriptor = Descriptor(descriptor);
    let mut text = std::ptr::null_mut();
    // SAFETY: a live descriptor and an out-pointer; the string is freed below.
    if unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.0,
            SDDL_REVISION_1,
            LABEL_SECURITY_INFORMATION,
            &mut text,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let text = Descriptor(text.cast());
    // SAFETY: a NUL-terminated string the system allocated, alive while `text` is.
    let sddl = unsafe {
        let start = text.0.cast::<u16>();
        let len = (0..).take_while(|&i| *start.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(start, len))
    };
    Ok(sddl)
}

/// Whether the label in `sddl` (`S:(ML;<flags>;<policy>;;;<level>)`) has no-read-up at Medium or above.
fn keeps_low_out(sddl: &str) -> bool {
    sddl.split('(').skip(1).any(|ace| {
        let fields: Vec<&str> = ace.trim_end_matches(')').split(';').collect();
        matches!(fields.as_slice(), ["ML", _, policy, _, _, level]
            if policy.contains("NR") && matches!(*level, "ME" | "MP" | "HI" | "SI"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory under the system's temporary one, removed on drop.
    struct Scratch(std::path::PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn scratch(name: &str) -> Scratch {
        let dir =
            std::env::temp_dir().join(format!("zkminer-labels-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Scratch(dir)
    }

    #[test]
    fn which_labels_keep_low_out() {
        assert!(keeps_low_out("S:(ML;OICI;NWNRNX;;;ME)"));
        assert!(keeps_low_out("S:AI(ML;ID;NWNRNX;;;ME)"));
        assert!(keeps_low_out("S:(ML;;NR;;;HI)"));
        assert!(!keeps_low_out("S:(ML;;NW;;;ME)"));
        assert!(!keeps_low_out("S:(ML;OICI;NWNRNX;;;LW)"));
        assert!(!keeps_low_out("S:AINO_ACCESS_CONTROL"));
        assert!(!keeps_low_out("S:"));
    }

    /// Files made in a closed directory inherit its label; a tree moved out of it keeps that label
    /// until `open_to_low`, which clears it from every file below, however deep.
    #[test]
    fn a_tree_moved_out_of_a_closed_directory_is_opened_to_low() {
        let root = scratch("move");
        let work = root.0.join("work");
        make_closed_to_low(&work).unwrap();
        let staging = work.join("staging");
        std::fs::create_dir_all(staging.join("sub")).unwrap();
        std::fs::write(staging.join("pk.bin"), b"x").unwrap();
        std::fs::write(staging.join("sub").join("deep.bin"), b"y").unwrap();
        assert!(closed_to_low(&staging.join("sub").join("deep.bin")).unwrap());
        let installed = root.0.join("v6.1.0");
        std::fs::rename(&staging, &installed).unwrap();
        assert!(closed_to_low(&installed.join("pk.bin")).unwrap());
        open_to_low(&installed).unwrap();
        for p in [
            installed.clone(),
            installed.join("pk.bin"),
            installed.join("sub").join("deep.bin"),
        ] {
            assert!(!closed_to_low(&p).unwrap(), "{}", p.display());
        }
        // And this process still reads them.
        assert_eq!(std::fs::read(installed.join("pk.bin")).unwrap(), b"x");
    }

    /// A link where the work directory should be is refused, never labelled through.
    #[test]
    fn a_link_is_not_made_a_closed_directory() {
        let root = scratch("link");
        let target = root.0.join("target");
        std::fs::create_dir_all(&target).unwrap();
        let link = root.0.join("work");
        // A junction needs no privilege.
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        let err = make_closed_to_low(&link).unwrap_err();
        assert!(err.to_string().contains("not a plain directory"), "{err}");
        assert!(!closed_to_low(&target).unwrap());
    }
}
