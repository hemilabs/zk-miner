//! A Windows program's embedded manifest ([`crate::windows_manifest`]), read back from its file, and
//! what Windows made of this process's: its ANSI code page and whether long paths are on.

use crate::windows_manifest::{PROGRAM_MANIFEST_ID, RT_MANIFEST};

/// The code page number of UTF-8.
pub const UTF8_CODE_PAGE: u32 = 65001;

/// The headers of a Windows program's image (PE format) that locate its tables, and reading at
/// offsets of it without running off its end.
struct Pe<'a> {
    image: &'a [u8],
    sections: usize,
    section_table: usize,
    /// The data directories: where the first is, and how many there are.
    directories: usize,
    directory_count: u32,
}

impl<'a> Pe<'a> {
    fn of(image: &'a [u8]) -> Option<Self> {
        let mut pe = Pe {
            image,
            sections: 0,
            section_table: 0,
            directories: 0,
            directory_count: 0,
        };
        if image.get(..2)? != b"MZ" {
            return None;
        }
        let header = pe.u32_at(0x3C)? as usize;
        if image.get(header..header.checked_add(4)?)? != b"PE\0\0" {
            return None;
        }
        let coff = header + 4;
        pe.sections = usize::from(pe.u16_at(coff + 2)?);
        let optional = coff + 20;
        pe.section_table = optional + usize::from(pe.u16_at(coff + 16)?);
        // The data directories' count and the first of them, by the optional header's format.
        let (count_at, directories) = match pe.u16_at(optional)? {
            0x20b => (optional + 108, optional + 112),
            0x10b => (optional + 92, optional + 96),
            _ => return None,
        };
        pe.directory_count = pe.u32_at(count_at)?;
        pe.directories = directories;
        Some(pe)
    }

    fn u16_at(&self, at: usize) -> Option<u16> {
        let b = self.image.get(at..at.checked_add(2)?)?;
        Some(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32_at(&self, at: usize) -> Option<u32> {
        let b = self.image.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// The address of data directory `index` (1 the import table, 2 the resource table), if the
    /// image has one.
    fn directory(&self, index: u32) -> Option<u32> {
        if index >= self.directory_count {
            return None;
        }
        let rva = self.u32_at(self.directories + index as usize * 8)?;
        (rva != 0).then_some(rva)
    }

    /// Where the loaded image's address `rva` is in the file.
    fn file_offset(&self, rva: u32) -> Option<usize> {
        (0..self.sections).find_map(|i| {
            let header = self.section_table + i * 40;
            let span = self.u32_at(header + 8)?.max(self.u32_at(header + 16)?);
            let start = self.u32_at(header + 12)?;
            let into = rva.checked_sub(start).filter(|into| *into < span)?;
            Some(self.u32_at(header + 20)?.checked_add(into)? as usize)
        })
    }
}

/// The manifest `image` (a Windows program's bytes, PE format) embeds as `RT_MANIFEST` ID 1, the one
/// Windows reads when it starts the program; `None` for a file that is not such an image or embeds
/// none. Of several languages, the first.
pub fn embedded_manifest(image: &[u8]) -> Option<&[u8]> {
    let pe = Pe::of(image)?;
    let root = pe.file_offset(pe.directory(2)?)?;
    // The entry of the directory at `dir` (from the table's start) for `id`, or its first entry:
    // what the entry points at.
    let entry = |dir: usize, id: Option<u16>| -> Option<u32> {
        let at = root.checked_add(dir)?;
        let count = usize::from(pe.u16_at(at + 12)?) + usize::from(pe.u16_at(at + 14)?);
        (0..count).find_map(|i| {
            let entry = at + 16 + i * 8;
            let name = pe.u32_at(entry)?;
            id.is_none_or(|id| name == u32::from(id))
                .then(|| pe.u32_at(entry + 4))
                .flatten()
        })
    };
    let subdirectory =
        |target: u32| (target & 0x8000_0000 != 0).then_some((target & 0x7FFF_FFFF) as usize);
    let names = subdirectory(entry(0, Some(RT_MANIFEST))?)?;
    let languages = subdirectory(entry(names, Some(PROGRAM_MANIFEST_ID))?)?;
    let data = entry(languages, None)?;
    if data & 0x8000_0000 != 0 {
        return None;
    }
    let data = root.checked_add(data as usize)?;
    let at = pe.file_offset(pe.u32_at(data)?)?;
    image.get(at..at.checked_add(pe.u32_at(data + 4)? as usize)?)
}

/// The DLLs `image` (a Windows program's bytes, PE format) imports by name, in its import table's
/// order, which Windows loads before the program runs (delay-loaded ones are not among them);
/// `None` for a file that is not such an image, or whose table runs off its end.
pub fn imported_dlls(image: &[u8]) -> Option<Vec<String>> {
    /// More than any real program imports: a table that does not end is not read on.
    const MOST: usize = 1024;
    let pe = Pe::of(image)?;
    let Some(table) = pe.directory(1) else {
        return Some(Vec::new());
    };
    let mut at = pe.file_offset(table)?;
    let mut names = Vec::new();
    // One 20-byte descriptor per DLL, the address of its name at +12; one of zeros ends the table.
    loop {
        let descriptor = image.get(at..at.checked_add(20)?)?;
        if descriptor.iter().all(|b| *b == 0) {
            return Some(names);
        }
        let name_at = pe.file_offset(pe.u32_at(at + 12)?)?;
        let name = image.get(name_at..)?;
        let end = name.iter().position(|b| *b == 0)?;
        names.push(String::from_utf8_lossy(&name[..end]).into_owned());
        if names.len() > MOST {
            return None;
        }
        at += 20;
    }
}

/// What a manifest turns on, of the settings [`crate::windows_manifest::MANIFEST`] sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ManifestSettings {
    /// `<activeCodePage>UTF-8</activeCodePage>`.
    pub utf8_code_page: bool,
    /// `<longPathAware>true</longPathAware>`.
    pub long_path_aware: bool,
}

/// [`ManifestSettings`] of the manifest `xml`.
pub fn manifest_settings(xml: &[u8]) -> ManifestSettings {
    let text = String::from_utf8_lossy(xml);
    // The text of each `<element ...>` in the manifest, up to the next tag.
    let values = |element: &str| -> Vec<String> {
        text.split(&format!("<{element}"))
            .skip(1)
            .filter(|rest| rest.starts_with([' ', '>', '\t', '\r', '\n']))
            .filter_map(|rest| rest.split_once('>'))
            .map(|(_, after)| after.split('<').next().unwrap_or("").trim().to_string())
            .collect()
    };
    ManifestSettings {
        utf8_code_page: values("activeCodePage")
            .iter()
            .any(|v| v.eq_ignore_ascii_case("UTF-8")),
        long_path_aware: values("longPathAware")
            .iter()
            .any(|v| v.eq_ignore_ascii_case("true")),
    }
}

/// This process's ANSI code page: the one every narrow ("A") Win32 and C runtime call uses.
/// [`UTF8_CODE_PAGE`] where Windows honoured the embedded manifest (Windows 10 version 1903 and
/// later).
#[cfg(windows)]
pub fn ansi_code_page() -> u32 {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetACP() -> u32;
    }
    // SAFETY: no arguments; reads the process's code page.
    unsafe { GetACP() }
}

/// Whether paths of 260 characters or more work in this process's own Win32 calls: its manifest asks
/// for long paths and the system's `LongPathsEnabled` policy is on. `None` where Windows cannot say
/// (a Windows before version 1607, which has no such setting).
#[cfg(windows)]
pub fn long_paths_on() -> Option<bool> {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(name: *const u16) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    }
    let ntdll: Vec<u16> = "ntdll.dll".encode_utf16().chain([0]).collect();
    // SAFETY: NUL-terminated names; ntdll is loaded in every process and stays loaded.
    let found = unsafe {
        let ntdll = GetModuleHandleW(ntdll.as_ptr());
        if ntdll.is_null() {
            return None;
        }
        GetProcAddress(ntdll, c"RtlAreLongPathsEnabled".as_ptr().cast())
    };
    if found.is_null() {
        return None;
    }
    // SAFETY: `RtlAreLongPathsEnabled` takes nothing and returns a BOOLEAN.
    let enabled: extern "system" fn() -> u8 = unsafe { std::mem::transmute(found) };
    Some(enabled() != 0)
}

/// Bytes free to this user on the disk holding `dir` (`GetDiskFreeSpaceExW`), `None` where that
/// cannot be read. For the workers' installs, which check there is room before they unpack.
#[cfg(windows)]
pub fn free_bytes(dir: &std::path::Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            dir: *const u16,
            free_to_caller: *mut u64,
            total: *mut u64,
            free: *mut u64,
        ) -> i32;
    }
    let dir: Vec<u16> = std::path::absolute(dir)
        .ok()?
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let mut free = 0u64;
    // SAFETY: a NUL-terminated path and an out-pointer that outlives the call; the other two are
    // optional.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            dir.as_ptr(),
            &mut free,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(free)
}

/// For a test of a crate that builds programs: whether this test program, which the crate's build
/// script links as it links the crate's programs, embeds the manifest with both settings, and runs
/// with UTF-8 as its code page. What is wrong, otherwise.
#[cfg(windows)]
pub fn this_program_runs_as_built() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot find this program: {e}"))?;
    let image = std::fs::read(&exe).map_err(|e| format!("cannot read {}: {e}", exe.display()))?;
    let manifest =
        embedded_manifest(&image).ok_or_else(|| format!("{} embeds no manifest", exe.display()))?;
    let settings = manifest_settings(manifest);
    if !(settings.utf8_code_page && settings.long_path_aware) {
        return Err(format!(
            "{}'s manifest does not turn both on: {settings:?}",
            exe.display()
        ));
    }
    match ansi_code_page() {
        UTF8_CODE_PAGE => Ok(()),
        other => Err(format!(
            "this process runs with code page {other}, not UTF-8, though its manifest asks for it"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows_manifest::{manifest_resource, MANIFEST};

    /// The manifest turns on both settings, and the reader sees them, case and spacing aside; a
    /// manifest without them, or with other values, turns on neither.
    #[test]
    fn the_manifest_turns_on_utf8_and_long_paths() {
        assert_eq!(
            manifest_settings(MANIFEST.as_bytes()),
            ManifestSettings {
                utf8_code_page: true,
                long_path_aware: true
            }
        );
        let other = br#"<assembly><application><windowsSettings>
            <activeCodePage xmlns="x">Legacy</activeCodePage><longPathAware> false </longPathAware>
            <activeCodePageX>UTF-8</activeCodePageX></windowsSettings></application></assembly>"#;
        assert_eq!(manifest_settings(other), ManifestSettings::default());
        let spaced =
            b"<activeCodePage>\n utf-8 </activeCodePage><longPathAware>TRUE</longPathAware>";
        assert_eq!(
            manifest_settings(spaced),
            ManifestSettings {
                utf8_code_page: true,
                long_path_aware: true
            }
        );
    }

    /// The `.res` file is what `rc.exe` writes: a 32-byte empty entry, then the manifest as
    /// `RT_MANIFEST` ID 1 with its 32-byte header, padded to four bytes.
    #[test]
    fn the_resource_file_holds_the_manifest_as_resource_one() {
        let res = manifest_resource();
        let u32_at = |at: usize| u32::from_le_bytes(res[at..at + 4].try_into().unwrap());
        let u16_at = |at: usize| u16::from_le_bytes(res[at..at + 2].try_into().unwrap());
        assert_eq!((u32_at(0), u32_at(4)), (0, 32));
        assert!(res[8..32]
            .iter()
            .zip([0xFF, 0xFF, 0, 0, 0xFF, 0xFF, 0, 0])
            .all(|(a, b)| *a == b));
        assert_eq!(u32_at(32) as usize, MANIFEST.len());
        assert_eq!(u32_at(36), 32);
        assert_eq!((u16_at(40), u16_at(42)), (0xFFFF, RT_MANIFEST));
        assert_eq!((u16_at(44), u16_at(46)), (0xFFFF, PROGRAM_MANIFEST_ID));
        assert_eq!(&res[64..64 + MANIFEST.len()], MANIFEST.as_bytes());
        assert_eq!(res.len() % 4, 0);
        assert!(res.len() - (64 + MANIFEST.len()) < 4);
    }

    /// A PE32+ image laid out as a linker lays one out: headers, one `.rsrc` section whose resource
    /// table holds `manifest` under the given type and ID (language 0x409).
    /// The section's address in the images the tests build.
    const SECTION_RVA: u32 = 0x3000;

    /// A PE32+ image laid out as a linker lays one out: headers, then one section, `section`, which
    /// data directory `directory` (1 the import table, 2 the resource table) points at the start of.
    fn image_of(directory: usize, name: &[u8; 8], section: &[u8]) -> Vec<u8> {
        const SECTION_FILE: usize = 0x400;
        let mut image = vec![0u8; SECTION_FILE];
        image[..2].copy_from_slice(b"MZ");
        let pe = 0x80usize;
        image[0x3C..0x40].copy_from_slice(&(pe as u32).to_le_bytes());
        image[pe..pe + 4].copy_from_slice(b"PE\0\0");
        let coff = pe + 4;
        image[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        image[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        let optional_size = 112 + 16 * 8;
        image[coff + 16..coff + 18].copy_from_slice(&(optional_size as u16).to_le_bytes());
        let optional = coff + 20;
        image[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        image[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());
        let entry = optional + 112 + directory * 8;
        image[entry..entry + 4].copy_from_slice(&SECTION_RVA.to_le_bytes());
        let header = optional + optional_size;
        image[header..header + 8].copy_from_slice(name);
        image[header + 8..header + 12].copy_from_slice(&(section.len() as u32).to_le_bytes());
        image[header + 12..header + 16].copy_from_slice(&SECTION_RVA.to_le_bytes());
        image[header + 16..header + 20].copy_from_slice(&(section.len() as u32).to_le_bytes());
        image[header + 20..header + 24].copy_from_slice(&(SECTION_FILE as u32).to_le_bytes());
        image.extend_from_slice(section);
        image
    }

    /// An image whose resource table holds `manifest` under the given type and ID (language 0x409).
    fn image_with(kind: u16, id: u16, manifest: &[u8]) -> Vec<u8> {
        // The resource table: type -> name -> language -> data entry -> the bytes.
        let mut rsrc = Vec::new();
        let directory = |rsrc: &mut Vec<u8>, id: u32, target: u32| {
            rsrc.extend_from_slice(&[0u8; 12]);
            rsrc.extend_from_slice(&0u16.to_le_bytes());
            rsrc.extend_from_slice(&1u16.to_le_bytes());
            rsrc.extend_from_slice(&id.to_le_bytes());
            rsrc.extend_from_slice(&target.to_le_bytes());
        };
        directory(&mut rsrc, u32::from(kind), 0x8000_0000 | 24);
        directory(&mut rsrc, u32::from(id), 0x8000_0000 | 48);
        directory(&mut rsrc, 0x409, 72);
        let data_at = 88u32;
        rsrc.extend_from_slice(&(SECTION_RVA + data_at).to_le_bytes());
        rsrc.extend_from_slice(&(manifest.len() as u32).to_le_bytes());
        rsrc.extend_from_slice(&[0u8; 8]);
        assert_eq!(rsrc.len(), data_at as usize);
        rsrc.extend_from_slice(manifest);
        image_of(2, b".rsrc\0\0\0", &rsrc)
    }

    /// An image whose import table names `dlls`.
    fn image_importing(dlls: &[&str]) -> Vec<u8> {
        let mut idata = vec![0u8; 20 * (dlls.len() + 1)];
        for (i, dll) in dlls.iter().enumerate() {
            let name = SECTION_RVA + idata.len() as u32;
            idata[i * 20 + 12..i * 20 + 16].copy_from_slice(&name.to_le_bytes());
            idata.extend_from_slice(dll.as_bytes());
            idata.push(0);
        }
        image_of(1, b".idata\0\0", &idata)
    }

    /// The import table's DLL names, in order; none for an image without one; nothing for a file
    /// that is not an image or whose table runs off its end.
    #[test]
    fn the_imported_dlls_are_read_back_from_an_image() {
        let image = image_importing(&["KERNEL32.dll", "sp1gnark.dll"]);
        assert_eq!(
            imported_dlls(&image),
            Some(vec!["KERNEL32.dll".to_string(), "sp1gnark.dll".to_string()])
        );
        assert_eq!(
            imported_dlls(&image_with(RT_MANIFEST, 1, b"<x/>")),
            Some(Vec::new())
        );
        assert_eq!(imported_dlls(b"not a program"), None);
        assert_eq!(imported_dlls(&image[..image.len() - 3]), None);
    }

    /// Windows: this test program imports kernel32, as every Rust program there does.
    #[cfg(windows)]
    #[test]
    fn this_program_imports_kernel32() {
        let image = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let dlls = imported_dlls(&image).unwrap();
        assert!(
            dlls.iter().any(|d| d.eq_ignore_ascii_case("kernel32.dll")),
            "{dlls:?}"
        );
    }

    /// The reader finds resource 1 of type `RT_MANIFEST`, and nothing in an image whose manifest has
    /// another ID or type, in a file that is not an image, or in a cut-off one.
    #[test]
    fn the_embedded_manifest_is_read_back_from_an_image() {
        let image = image_with(RT_MANIFEST, 1, MANIFEST.as_bytes());
        assert_eq!(embedded_manifest(&image), Some(MANIFEST.as_bytes()));
        assert_eq!(
            embedded_manifest(&image_with(RT_MANIFEST, 2, b"<x/>")),
            None
        );
        assert_eq!(embedded_manifest(&image_with(16, 1, b"<x/>")), None);
        assert_eq!(embedded_manifest(b"not a program"), None);
        assert_eq!(embedded_manifest(&image[..image.len() - 10]), None);
        for cut in [0x30, 0x90, 0x120, 0x400] {
            assert_eq!(embedded_manifest(&image[..cut]), None, "cut at {cut:#x}");
        }
    }
}
