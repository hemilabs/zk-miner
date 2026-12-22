//! `~/.zkminer/devices.toml`: the devices and backends turned off on the dashboard's Settings
//! screen, kept across restarts.
//!
//! Precedence: `[prover] devices`, `exclude_devices` and `backends` in the config decide which
//! workers start (a device or backend they leave out has no worker, and the dashboard cannot turn
//! it on); this file then turns devices, backends and device x backend pairs off among them, at
//! every start, as the Settings toggles do (they still run, and can be turned back on there).
//! Deleting the file turns everything the config starts back on.
//!
//! The file is written whole by hand (no TOML editor), one array per kind, and read with `toml`.

use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The toggles the Settings screen saves. Ids are benchmark device ids (`gpu0`, `gpu-rocm1`,
/// `gpu-intel0`, `gpu-metal0`, `cpu`) and backend names (`risc0`, `sp1`, `openvm`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeviceToggles {
    pub disabled_devices: BTreeSet<String>,
    pub disabled_backends: BTreeSet<String>,
    /// `[device, backend]` pairs turned off.
    pub disabled_pairs: BTreeSet<(String, String)>,
}

impl DeviceToggles {
    /// `~/.zkminer/devices.toml`.
    pub fn default_path() -> PathBuf {
        crate::ZkMinerConfig::default_dir().join("devices.toml")
    }

    /// Whether nothing is turned off.
    pub fn is_empty(&self) -> bool {
        self.disabled_devices.is_empty()
            && self.disabled_backends.is_empty()
            && self.disabled_pairs.is_empty()
    }

    /// Whether `backend` on benchmark device `device` is turned off: the device, the backend or the
    /// pair.
    pub fn turns_off(&self, device: &str, backend: &str) -> bool {
        self.disabled_devices.contains(device)
            || self.disabled_backends.contains(backend)
            || self
                .disabled_pairs
                .contains(&(device.to_string(), backend.to_string()))
    }

    /// The file at `path`; `None` when there is none.
    pub fn load(path: &Path) -> Result<Option<Self>> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("Failed to read {}", path.display())),
        };
        toml::from_str(&text).map(Some).with_context(|| {
            format!(
                "Failed to parse {} (delete it to start over)",
                path.display()
            )
        })
    }

    /// The file's text.
    pub fn render(&self) -> String {
        let quoted = |s: &str| toml::Value::String(s.to_string()).to_string();
        let list = |items: Vec<String>| format!("[{}]", items.join(", "));
        format!(
            "# Written by the dashboard's Settings screen: what is turned off there, applied at every\n\
             # start among the workers [prover] devices / exclude_devices / backends in the config\n\
             # start. Delete this file to turn them all back on.\n\
             disabled_devices = {}\n\
             disabled_backends = {}\n\
             disabled_pairs = {}\n",
            list(self.disabled_devices.iter().map(|d| quoted(d)).collect()),
            list(self.disabled_backends.iter().map(|b| quoted(b)).collect()),
            list(
                self.disabled_pairs
                    .iter()
                    .map(|(d, b)| format!("[{}, {}]", quoted(d), quoted(b)))
                    .collect()
            ),
        )
    }

    /// Write the file at `path` (its directory made if needed), through a temporary file so a
    /// crash never leaves half of it.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("Failed to create {}", dir.display()))?;
        }
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, self.render())
            .with_context(|| format!("Failed to write {}", tmp.display()))?;
        std::fs::rename(&tmp, path).with_context(|| format!("Failed to write {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is saved reads back the same, an empty set included; a missing file is `None`; an
    /// unknown key is refused.
    #[test]
    fn toggles_round_trip() {
        let dir = std::env::temp_dir().join(format!("zkminer-devices-{}", std::process::id()));
        let path = dir.join("devices.toml");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(DeviceToggles::load(&path).unwrap(), None);
        let t = DeviceToggles {
            disabled_devices: ["gpu1".to_string(), "gpu-rocm0".to_string()].into(),
            disabled_backends: ["sp1".to_string()].into(),
            disabled_pairs: [("gpu0".to_string(), "risc0".to_string())].into(),
        };
        t.save(&path).unwrap();
        assert_eq!(DeviceToggles::load(&path).unwrap(), Some(t.clone()));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("# Written by the dashboard"), "{text}");
        assert!(
            text.contains("disabled_pairs = [[\"gpu0\", \"risc0\"]]"),
            "{text}"
        );
        DeviceToggles::default().save(&path).unwrap();
        let empty = DeviceToggles::load(&path).unwrap().unwrap();
        assert!(empty.is_empty());
        std::fs::write(&path, "disabled_gpus = [\"gpu0\"]\n").unwrap();
        assert!(DeviceToggles::load(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
