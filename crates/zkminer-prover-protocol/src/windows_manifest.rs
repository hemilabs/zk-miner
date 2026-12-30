//! The application manifest every zk-miner program embeds on Windows.
//!
//! It turns on two things, both about how Windows hands paths to code the miner does not write:
//!
//! - **UTF-8 as the process's ANSI code page** (`activeCodePage`, honoured from Windows 10 version
//!   1903). Every narrow ("A") Win32 call and C runtime call in the process then takes and gives
//!   UTF-8. The forks' C++ (the RISC Zero Groth16 provers open the proving key with `CreateFileA`
//!   and `fopen`, the Intel kernels find their sibling libraries with `GetModuleFileNameA`) and the
//!   GPU runtimes read paths that way. Under a legacy code page, the UTF-8 bytes Rust hands them are
//!   another path for any profile with a letter outside ASCII (`C:\Users\José`), and a letter the
//!   code page lacks becomes `?` or a look-alike; with UTF-8 every path means what it says. Rust's
//!   own calls are wide and do not change.
//! - **Long paths** (`longPathAware`): paths of 260 characters or more work in the calls the code
//!   makes itself, where the system's `LongPathsEnabled` policy is on (Windows 10 version 1607 and
//!   later; off unless an administrator turns it on, and the miner does not change it).
//!
//! It also states `asInvoker`, which is what the linker writes into a manifest of its own.
//!
//! Beside it goes a version resource (`VS_VERSIONINFO`): the product, its version and who publishes
//! it, which Explorer's Details tab, Windows' application-control rules and the crash and reliability
//! reports name a program by.
//!
//! Each crate that builds a shipped program includes this file from its build script (`#[path]`)
//! and calls [`embed_in_this_crates_binaries`]. The manifest goes in as a compiled resource that the
//! linker takes like an object file, so no manifest tool and no XML merge is involved: MSVC's
//! linker and LLD (with which the CLI is cross-built) embed the same bytes. Only std here: the
//! build scripts compile this file for the build host.

/// The manifest, as embedded. A program without a `<compatibility>` section runs in the same
/// compatibility mode as one with no manifest at all, so nothing else about it changes.
pub const MANIFEST: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>
"#;

/// `RT_MANIFEST`, the resource type of a manifest.
pub const RT_MANIFEST: u16 = 24;
/// `CREATEPROCESS_MANIFEST_RESOURCE_ID`: the manifest Windows reads when it starts a program.
pub const PROGRAM_MANIFEST_ID: u16 = 1;
/// `RT_VERSION`, the resource type of a version resource.
pub const RT_VERSION: u16 = 16;
/// `VS_VERSION_INFO`, the ID of a program's version resource.
pub const VERSION_ID: u16 = 1;
/// The product every program's version resource names.
pub const PRODUCT_NAME: &str = "zk-miner";
/// Who publishes it: the GitHub organization of its repository.
pub const COMPANY_NAME: &str = "hemilabs";
/// `VS_FIXEDFILEINFO::dwSignature`.
pub const FIXED_FILE_INFO_SIGNATURE: u32 = 0xFEEF_04BD;
/// US English, the language `rc.exe` gives a resource by default.
const LANG_EN_US: u16 = 0x0409;
/// `MOVEABLE | PURE`, the memory flags `rc.exe` writes.
const MOVEABLE_PURE: u16 = 0x0030;

/// For a build script: embed [`MANIFEST`] in every program, test and example the crate builds for
/// Windows with the MSVC toolchain. Does nothing for any other target.
pub fn embed_in_this_crates_binaries() {
    let var = |name: &str| std::env::var(name).unwrap_or_default();
    if var("CARGO_CFG_TARGET_OS") != "windows" || var("CARGO_CFG_TARGET_ENV") != "msvc" {
        return;
    }
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    let res = out.join("zkminer-manifest.res");
    let resources = program_resources(&var("CARGO_PKG_NAME"), &var("CARGO_PKG_VERSION"));
    if let Err(e) = std::fs::write(&res, resources) {
        panic!("cannot write {}: {e}", res.display());
    }
    // An input file to the linker, like an object file: link.exe converts it (cvtres), LLD reads it.
    println!("cargo:rustc-link-arg={}", res.display());
}

/// A 32-bit resource file (`.res`, the format `rc.exe` writes) for the programs of the crate
/// `package` at `version`: the empty entry such a file starts with, [`MANIFEST`] as resource
/// `RT_MANIFEST`, ID 1, then [`version_info`] as `RT_VERSION`, ID 1.
pub fn program_resources(package: &str, version: &str) -> Vec<u8> {
    let mut res = Vec::new();
    resource_entry(&mut res, 0, 0, 0, 0, &[]);
    resource_entry(
        &mut res,
        RT_MANIFEST,
        PROGRAM_MANIFEST_ID,
        MOVEABLE_PURE,
        LANG_EN_US,
        MANIFEST.as_bytes(),
    );
    resource_entry(
        &mut res,
        RT_VERSION,
        VERSION_ID,
        MOVEABLE_PURE,
        LANG_EN_US,
        &version_info(package, version),
    );
    res
}

/// `version` (`major.minor.patch`, anything after a `-` or `+` aside) as the four 16-bit parts of
/// a `VS_FIXEDFILEINFO` version, the last 0; a part that is missing or too large is 0.
pub fn version_parts(version: &str) -> [u16; 4] {
    let core = version.split(['-', '+']).next().unwrap_or_default();
    let mut parts = [0u16; 4];
    for (part, text) in parts.iter_mut().zip(core.split('.').take(3)) {
        *part = text.parse().unwrap_or(0);
    }
    parts
}

/// The `VS_VERSIONINFO` of a program of the crate `package` at `version`: `VS_FIXEDFILEINFO` (an
/// application for Windows NT), then the strings in US English, Unicode (`040904B0`), and the
/// translation that names that table.
pub fn version_info(package: &str, version: &str) -> Vec<u8> {
    let [a, b, c, d] = version_parts(version).map(u32::from);
    let mut fixed = Vec::with_capacity(52);
    for word in [
        FIXED_FILE_INFO_SIGNATURE,
        0x0001_0000,   // dwStrucVersion
        (a << 16) | b, // dwFileVersionMS
        (c << 16) | d, // dwFileVersionLS
        (a << 16) | b, // dwProductVersionMS
        (c << 16) | d, // dwProductVersionLS
        0x3F,          // dwFileFlagsMask
        0,             // dwFileFlags
        0x0004_0004,   // dwFileOS: VOS_NT_WINDOWS32
        1,             // dwFileType: VFT_APP
        0,             // dwFileSubtype
        0,             // dwFileDateMS
        0,             // dwFileDateLS
    ] {
        fixed.extend_from_slice(&word.to_le_bytes());
    }
    let strings: Vec<Vec<u8>> = [
        ("CompanyName", COMPANY_NAME),
        ("FileDescription", package),
        ("FileVersion", version),
        ("InternalName", package),
        ("LegalCopyright", "MIT License"),
        ("ProductName", PRODUCT_NAME),
        ("ProductVersion", version),
    ]
    .iter()
    .map(|(key, value)| {
        let text = utf16z(value);
        let chars = u16::try_from(text.len() / 2).expect("a short string");
        version_node(key, &text, chars, true, &[])
    })
    .collect();
    let table = version_node("040904B0", &[], 0, true, &strings);
    let string_info = version_node("StringFileInfo", &[], 0, true, &[table]);
    let translation = [LANG_EN_US.to_le_bytes(), 1200u16.to_le_bytes()].concat();
    let var = version_node("Translation", &translation, 4, false, &[]);
    let var_info = version_node("VarFileInfo", &[], 0, true, &[var]);
    version_node(
        "VS_VERSION_INFO",
        &fixed,
        52,
        false,
        &[string_info, var_info],
    )
}

/// One node of a `VS_VERSIONINFO` tree: `wLength`, `wValueLength` (`value_length`: bytes, or
/// characters for a string), `wType` (1 for text), the NUL-terminated key, padding to four bytes,
/// the value, then each child after padding to four bytes. `wLength` does not count padding after
/// the last part.
fn version_node(
    key: &str,
    value: &[u8],
    value_length: u16,
    text: bool,
    children: &[Vec<u8>],
) -> Vec<u8> {
    let mut node = vec![0, 0];
    node.extend_from_slice(&value_length.to_le_bytes());
    node.extend_from_slice(&u16::from(text).to_le_bytes());
    node.extend_from_slice(&utf16z(key));
    node.resize(node.len().next_multiple_of(4), 0);
    node.extend_from_slice(value);
    for child in children {
        node.resize(node.len().next_multiple_of(4), 0);
        node.extend_from_slice(child);
    }
    let length = u16::try_from(node.len()).expect("a version resource under 64 KiB");
    node[..2].copy_from_slice(&length.to_le_bytes());
    node
}

/// `text` in UTF-16, little-endian, NUL-terminated.
fn utf16z(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// One resource of a `.res` file, its type and name given by number: `RESOURCEHEADER` (sizes, type,
/// name, data version, memory flags, language, version, characteristics), then the data, padded to
/// four bytes.
fn resource_entry(out: &mut Vec<u8>, kind: u16, id: u16, flags: u16, language: u16, data: &[u8]) {
    const HEADER_BYTES: u32 = 32;
    let data_bytes = u32::try_from(data.len()).expect("a resource under 4 GiB");
    out.extend_from_slice(&data_bytes.to_le_bytes());
    out.extend_from_slice(&HEADER_BYTES.to_le_bytes());
    for ordinal in [kind, id] {
        out.extend_from_slice(&0xFFFFu16.to_le_bytes());
        out.extend_from_slice(&ordinal.to_le_bytes());
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&language.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(4), 0);
}
