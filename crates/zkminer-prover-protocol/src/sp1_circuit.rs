//! Where SP1's Groth16 circuit artifacts live and when they are installed, shared by the SP1 worker
//! (whose warm-up installs them) and the miner (which claims no SP1 job while they are missing).
//!
//! The SDK checks the same directory at every Groth16 proof and downloads the whole circuit (6.2 GB,
//! 8.4 GB unpacked) into it when it is not complete. Inside a claimed proof that spends the job's
//! time, and a proof killed mid-download leaves the SDK's `<version>.incomplete.*` directory behind
//! (review I-1). So the miner checks it before each claim, not only at its first warm-up.

use std::path::{Path, PathBuf};

/// The circuit version the pinned SP1 SDK uses (`sp1_prover::SP1_CIRCUIT_VERSION`; the SP1 worker's
/// tests check that they agree).
pub const SP1_CIRCUIT_VERSION: &str = "v6.1.0";

/// The files a complete install has, each non-empty.
pub const REQUIRED_FILES: &[&str] = &[
    "groth16_circuit.bin",
    "groth16_pk.bin",
    "groth16_vk.bin",
    "constraints.json",
];

/// What the SDK's installer downloads into the directory before extracting it, and removes after.
pub const DOWNLOAD_LEFTOVER: &str = "artifacts.tar.gz";

/// The marker the SDK's installer writes once an install is complete
/// (`sp1_prover::build::CIRCUIT_ARTIFACTS_COMPLETE_FILE`, private), and the only thing its
/// `try_install_circuit_artifacts` checks before it downloads the artifacts again.
pub const SDK_COMPLETE_MARKER: &str = ".complete";

/// The prefix of the directory the SDK downloads into beside the install
/// (`<version>.incomplete.XXXXXX`, a `tempfile` directory), which a killed download leaves behind.
pub fn sdk_download_prefix(name: &str) -> String {
    format!("{name}.incomplete.")
}

/// The Groth16 circuit directory the SDK uses: `$SP1_GROTH16_CIRCUIT_PATH/<version>`, else
/// `~/.sp1/circuits/groth16/<version>`. `None` without a home directory.
pub fn groth16_dir() -> Option<PathBuf> {
    let base = match std::env::var_os("SP1_GROTH16_CIRCUIT_PATH") {
        Some(path) if !path.is_empty() => PathBuf::from(path),
        _ => dirs_home()?.join(".sp1").join("circuits/groth16"),
    };
    Some(base.join(SP1_CIRCUIT_VERSION))
}

fn dirs_home() -> Option<PathBuf> {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

/// Whether `dir` holds a complete set of Groth16 circuit artifacts: one the SDK too takes as
/// installed, and so never downloads again in a proof.
pub fn is_complete(dir: &Path) -> bool {
    !dir.join(DOWNLOAD_LEFTOVER).exists()
        && dir.join(SDK_COMPLETE_MARKER).is_file()
        && REQUIRED_FILES.iter().all(|name| {
            std::fs::metadata(dir.join(name)).is_ok_and(|meta| meta.is_file() && meta.len() > 0)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_needs_the_marker_every_file_and_no_leftover() {
        let dir = std::env::temp_dir().join(format!("zkminer-sp1-circuit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!is_complete(&dir));
        for f in REQUIRED_FILES {
            std::fs::write(dir.join(f), b"x").unwrap();
        }
        assert!(!is_complete(&dir), "no marker");
        std::fs::write(dir.join(SDK_COMPLETE_MARKER), b"").unwrap();
        assert!(is_complete(&dir));
        std::fs::write(dir.join(DOWNLOAD_LEFTOVER), b"x").unwrap();
        assert!(!is_complete(&dir), "a download left behind");
        std::fs::remove_file(dir.join(DOWNLOAD_LEFTOVER)).unwrap();
        std::fs::write(dir.join("groth16_pk.bin"), b"").unwrap();
        assert!(!is_complete(&dir), "an empty file");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(groth16_dir().is_none_or(|d| d.ends_with(SP1_CIRCUIT_VERSION)));
        assert_eq!(sdk_download_prefix("v6.1.0"), "v6.1.0.incomplete.");
    }
}
