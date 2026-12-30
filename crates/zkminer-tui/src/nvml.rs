//! Shared NVML singleton for GPU monitoring and tuning.
//!
//! A single `Nvml` instance is initialized lazily on first use and shared
//! across the entire process. This avoids the overhead and potential issues
//! of multiple `nvmlInit_v2()` calls.

use std::sync::OnceLock;

static NVML: OnceLock<Option<nvml_wrapper::Nvml>> = OnceLock::new();

/// Get a reference to the global NVML instance, or None if unavailable.
///
/// Set `ZKMINER_NO_NVML=1` to disable NVML entirely (uses sysfs-only
/// monitoring for NVIDIA GPUs). Useful in VMs where NVML ioctls cause
/// kernel stalls.
pub fn nvml() -> Option<&'static nvml_wrapper::Nvml> {
    NVML.get_or_init(|| {
        if zkminer_config::env::flag("ZKMINER_NO_NVML", false) {
            tracing::info!("NVML disabled via ZKMINER_NO_NVML");
            return None;
        }
        // Windows: NVIDIA's driver installs `nvml.dll` in System32, and it is loaded by its full
        // path there. By name alone it would be looked for beside the miner first, and also in
        // the current directory and on `PATH` if the miner's library search could not be limited
        // (`zkminer_prover_protocol::trust::restrict_library_search`).
        #[cfg(windows)]
        let library = zkminer_prover_protocol::trust::system_directory()
            .map(|dir| dir.join("nvml.dll"))
            .unwrap_or_default();
        #[cfg(windows)]
        let init = nvml_wrapper::Nvml::builder()
            .lib_path(library.as_os_str())
            .init();
        #[cfg(not(windows))]
        let init = nvml_wrapper::Nvml::init();
        match init {
            Ok(nvml) => Some(nvml),
            Err(e) => {
                tracing::warn!("NVML init failed (no NVIDIA driver?): {e}");
                None
            }
        }
    })
    .as_ref()
}
