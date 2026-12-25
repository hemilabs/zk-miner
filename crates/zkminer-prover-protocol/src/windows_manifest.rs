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
    if let Err(e) = std::fs::write(&res, manifest_resource()) {
        panic!("cannot write {}: {e}", res.display());
    }
    // An input file to the linker, like an object file: link.exe converts it (cvtres), LLD reads it.
    println!("cargo:rustc-link-arg={}", res.display());
}

/// [`MANIFEST`] as a 32-bit resource file (`.res`, the format `rc.exe` writes): the empty entry such a
/// file starts with, then the manifest as resource `RT_MANIFEST`, ID 1.
pub fn manifest_resource() -> Vec<u8> {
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
    res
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
