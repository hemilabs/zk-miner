//! Where the sandboxed binaries live: configured paths, or next to the running `zkminer` binary.

use std::path::{Path, PathBuf};

pub const BUILDER_BINARY: &str = "zkminer-witness-builder";
pub const BROKER_BINARY: &str = "zkminer-witness-broker";
pub const EXECUTE_BINARY: &str = "zkminer-prove-risc0-cpu";
/// The SP1 jobs' execute worker (its `--witness-execute` mode), `[witness] sp1_execute_binary`.
pub const SP1_EXECUTE_BINARY: &str = "zkminer-prove-sp1";
/// The Windows sandbox's self-test probe (`zkminer-witness-winsandbox`), shipped beside the others.
#[cfg(windows)]
pub const PROBE_BINARY: &str = "zkminer-witness-winsandbox-probe";

/// `configured`, or `name` in the directory of the current executable (with the platform's
/// executable suffix: `.exe` on Windows, none on Linux).
pub fn binary(configured: Option<&Path>, name: &str) -> std::io::Result<PathBuf> {
    if let Some(p) = configured {
        return Ok(p.to_path_buf());
    }
    let exe = std::env::current_exe()?;
    let dir = exe
        .parent()
        .ok_or_else(|| std::io::Error::other("the executable has no directory"))?;
    Ok(dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX)))
}
