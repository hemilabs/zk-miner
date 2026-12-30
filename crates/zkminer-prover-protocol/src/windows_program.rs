//! A Windows program's embedded manifest ([`crate::windows_manifest`]), read back from its file, and
//! what Windows made of this process's: its ANSI code page and whether long paths are on.

#[cfg(windows)]
use crate::windows_manifest::{FIXED_FILE_INFO_SIGNATURE, PRODUCT_NAME};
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
    embedded_resource(image, RT_MANIFEST, PROGRAM_MANIFEST_ID)
}

/// The resource of type `kind`, ID `id`, that `image` (a Windows program's bytes, PE format)
/// embeds; `None` for a file that is not such an image or embeds none. Of several languages, the
/// first.
pub fn embedded_resource(image: &[u8], kind: u16, id: u16) -> Option<&[u8]> {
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
    let names = subdirectory(entry(0, Some(kind))?)?;
    let languages = subdirectory(entry(names, Some(id))?)?;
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

/// What to do about a program Windows' application control refused to run.
pub const APPLICATION_CONTROL_REMEDY: &str =
    "allow it in the policy, or turn Smart App Control off (Windows Security, App & browser control)";

/// The application-control feature of Windows that ended a program with exit status `code` (an
/// NTSTATUS: a DLL it loads, or the program itself, refused at load), if that is what the status
/// says: App Control for Business or Smart App Control (`0xC0E90002`, `0xC0E90007`-`0xC0E9000D`),
/// AppLocker or a software restriction policy (`0xC0000361`-`0xC0000364`).
pub fn application_control_status(code: u32) -> Option<&'static str> {
    match code {
        0xC0E9_0002 | 0xC0E9_0007..=0xC0E9_000D => {
            Some("Windows' App Control (an App Control for Business policy or Smart App Control)")
        }
        0xC000_0361..=0xC000_0364 => Some("Windows' AppLocker or a software restriction policy"),
        _ => None,
    }
}

/// [`application_control_status`] for the error a start of a program failed with (a Win32 error,
/// `io::Error::raw_os_error`): 4551 ("An Application Control policy has blocked this file"),
/// 4556-4559 and 4580-4582 (the same, for a file of bad or unknown reputation), 1260 ("This
/// program is blocked by group policy") and 577 (its signature cannot be verified).
pub fn application_control_error(error: i32) -> Option<&'static str> {
    match error {
        4551 | 4556..=4559 | 4580..=4582 => {
            Some("Windows' App Control (an App Control for Business policy or Smart App Control)")
        }
        1260 => Some("Windows' AppLocker or a software restriction policy"),
        577 => Some("Windows' code integrity (its signature cannot be verified)"),
        _ => None,
    }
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
    if ansi_code_page() != UTF8_CODE_PAGE {
        return Err(format!(
            "this process runs with code page {}, not UTF-8, though its manifest asks for it",
            ansi_code_page()
        ));
    }
    // And the version resource beside it, as Windows itself reads it.
    let (version, product) = version_of(&exe)?;
    let want = crate::windows_manifest::version_parts(env!("CARGO_PKG_VERSION"));
    if version != want || product != PRODUCT_NAME {
        return Err(format!(
            "{}'s version resource says {product} {version:?}, not {PRODUCT_NAME} {want:?}",
            exe.display()
        ));
    }
    Ok(())
}

/// The version (`VS_FIXEDFILEINFO`'s file version) and product name (US English, Unicode) of the
/// program at `exe`, as Windows reads its version resource (`GetFileVersionInfoW`).
#[cfg(windows)]
pub fn version_of(exe: &std::path::Path) -> Result<([u16; 4], String), String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "version")]
    extern "system" {
        fn GetFileVersionInfoSizeW(name: *const u16, handle: *mut u32) -> u32;
        fn GetFileVersionInfoW(name: *const u16, handle: u32, len: u32, data: *mut c_void) -> i32;
        fn VerQueryValueW(
            block: *const c_void,
            sub_block: *const u16,
            buffer: *mut *mut c_void,
            len: *mut u32,
        ) -> i32;
    }
    let wide = |s: &std::ffi::OsStr| s.encode_wide().chain([0]).collect::<Vec<u16>>();
    let name = wide(exe.as_os_str());
    let mut ignored = 0u32;
    // SAFETY: a NUL-terminated path and a valid out-pointer.
    let size = unsafe { GetFileVersionInfoSizeW(name.as_ptr(), &mut ignored) };
    if size == 0 {
        return Err(format!("{} has no version resource", exe.display()));
    }
    let mut data = vec![0u8; size as usize];
    // SAFETY: a buffer of the size Windows asked for.
    if unsafe { GetFileVersionInfoW(name.as_ptr(), 0, size, data.as_mut_ptr().cast()) } == 0 {
        return Err(format!("cannot read {}'s version resource", exe.display()));
    }
    // A value of the block, as bytes within `data`.
    let query = |path: &str| -> Option<&[u8]> {
        let sub = wide(std::ffi::OsStr::new(path));
        let mut at: *mut c_void = std::ptr::null_mut();
        let mut len = 0u32;
        // SAFETY: the block read above, a NUL-terminated query and valid out-pointers; what it
        // points at lies within `data`, which outlives the slice.
        let found =
            unsafe { VerQueryValueW(data.as_ptr().cast(), sub.as_ptr(), &mut at, &mut len) };
        (found != 0 && !at.is_null()).then(|| {
            let start = at as usize - data.as_ptr() as usize;
            let bytes = if path == "\\" {
                len as usize
            } else {
                len as usize * 2
            };
            &data[start..(start + bytes).min(data.len())]
        })
    };
    let fixed = query("\\")
        .filter(|f| f.len() >= 52)
        .ok_or("no VS_FIXEDFILEINFO")?;
    let word = |i: usize| u32::from_le_bytes(fixed[i * 4..i * 4 + 4].try_into().unwrap());
    if word(0) != FIXED_FILE_INFO_SIGNATURE {
        return Err("VS_FIXEDFILEINFO has the wrong signature".into());
    }
    let version = [
        word(2) >> 16,
        word(2) & 0xFFFF,
        word(3) >> 16,
        word(3) & 0xFFFF,
    ]
    .map(|p| p as u16);
    let product = query("\\StringFileInfo\\040904B0\\ProductName")
        .map(|b| {
            let units: Vec<u16> = b
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
                .trim_end_matches('\0')
                .to_string()
        })
        .unwrap_or_default();
    Ok((version, product))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows_manifest::{
        program_resources, version_info, version_parts, MANIFEST, RT_VERSION,
    };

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
        let res = program_resources("zkminer-cli", "0.1.0");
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
        // Then the version resource, `RT_VERSION` ID 1, after the manifest's padding.
        let version = (64 + MANIFEST.len()).next_multiple_of(4);
        let info = version_info("zkminer-cli", "0.1.0");
        assert_eq!(u32_at(version) as usize, info.len());
        assert_eq!(
            (u16_at(version + 8), u16_at(version + 10)),
            (0xFFFF, RT_VERSION)
        );
        assert_eq!((u16_at(version + 12), u16_at(version + 14)), (0xFFFF, 1));
        assert_eq!(&res[version + 32..version + 32 + info.len()], &info[..]);
        assert!(res.len() - (version + 32 + info.len()) < 4);
    }

    /// The statuses and errors of a refusal by application control are told from others.
    #[test]
    fn a_refusal_by_application_control_is_named() {
        for code in [
            0xC0E9_0002,
            0xC0E9_0007,
            0xC0E9_000D,
            0xC000_0361,
            0xC000_0364,
        ] {
            assert!(application_control_status(code).is_some(), "{code:#x}");
        }
        for code in [
            0,
            1,
            0xC000_0135,
            0xC0E9_0006,
            0xC0E9_000E,
            0xC000_0365,
            0xC000_0428,
        ] {
            assert!(application_control_status(code).is_none(), "{code:#x}");
        }
        for error in [4551, 4556, 4559, 4580, 4582, 1260, 577] {
            assert!(application_control_error(error).is_some(), "{error}");
        }
        for error in [2, 5, 193, 4552, 4560, 4583] {
            assert!(application_control_error(error).is_none(), "{error}");
        }
    }

    /// The version resource's tree: its length in its first word, the key, the fixed part with its
    /// signature and the version, and the strings a reader looks up.
    #[test]
    fn the_version_resource_names_the_product_and_version() {
        assert_eq!(version_parts("1.22.333"), [1, 22, 333, 0]);
        assert_eq!(version_parts("0.1.0-rc.2+abc"), [0, 1, 0, 0]);
        assert_eq!(version_parts("x"), [0, 0, 0, 0]);
        let info = version_info("zkminer-prove-sp1", "1.2.3");
        let u16_at = |at: usize| u16::from_le_bytes(info[at..at + 2].try_into().unwrap());
        let u32_at = |at: usize| u32::from_le_bytes(info[at..at + 4].try_into().unwrap());
        assert_eq!(usize::from(u16_at(0)), info.len());
        assert_eq!((u16_at(2), u16_at(4)), (52, 0));
        let key: Vec<u8> = "VS_VERSION_INFO\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(&info[6..6 + key.len()], &key[..]);
        let fixed = (6 + key.len()).next_multiple_of(4);
        assert_eq!(u32_at(fixed), 0xFEEF_04BD);
        assert_eq!(
            (u32_at(fixed + 8), u32_at(fixed + 12)),
            ((1 << 16) | 2, 3 << 16)
        );
        let text = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        for needle in [
            "ProductName",
            "zk-miner",
            "zkminer-prove-sp1",
            "1.2.3",
            "040904B0",
        ] {
            assert!(
                info.windows(needle.len() * 2).any(|w| w == text(needle)),
                "{needle}"
            );
        }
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
