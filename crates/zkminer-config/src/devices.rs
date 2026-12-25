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
//!
//! A device id names a card by its place in the list of cards found at start (`gpu1` is the second
//! NVIDIA card), and that place moves when a card is added, removed or moved to another slot. So the
//! file also records, under `[cards]`, the PCI bus id each id it names had when it was written, and
//! a toggle follows its card, not its place ([`DeviceToggles::for_cards`]): an id whose card is now
//! at another place is applied there, and a toggle for a card not found at this start is kept for
//! when it is back. A file without `[cards]` (written by an earlier build) is applied by place once;
//! the next save records the cards. Keys this build does not know (a later release's) are kept as
//! they are when the file is written again.

use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The toggles the Settings screen saves. Ids are benchmark device ids (`gpu0`, `gpu-rocm1`,
/// `gpu-intel0`, `gpu-metal0`, `cpu`) and backend names (`risc0`, `sp1`, `openvm`).
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct DeviceToggles {
    pub disabled_devices: BTreeSet<String>,
    pub disabled_backends: BTreeSet<String>,
    /// `[device, backend]` pairs turned off.
    pub disabled_pairs: BTreeSet<(String, String)>,
    /// The PCI bus id of each card the ids above name, as it was when the file was written.
    pub cards: BTreeMap<String, String>,
    /// Keys this build does not know, written back as they are.
    #[serde(flatten)]
    pub other: toml::Table,
}

impl DeviceToggles {
    /// `~/.zkminer/devices.toml`.
    pub fn default_path() -> PathBuf {
        crate::ZkMinerConfig::default_dir().join("devices.toml")
    }

    /// A file of an earlier build (a card id with no `[cards]` record) bound to cards: each such GPU
    /// id is given the PCI bus id `known` (the cached benchmark's record of which card had that id)
    /// says it named, and then follows that card ([`for_cards`](Self::for_cards)). An id `known` has
    /// no card for cannot be told from its place alone (the cards may have moved since it was
    /// switched off): it is left out of the first, and returned in the second, to be kept in the
    /// file unapplied. `cpu` needs no card. Ids the file already records are left as they are.
    pub fn bind_old_ids(&self, known: &BTreeMap<String, String>) -> (DeviceToggles, DeviceToggles) {
        let mut bound = self.clone();
        let mut unknown = DeviceToggles::default();
        let old = |d: &str| d != "cpu" && !self.cards.contains_key(d);
        for d in self.disabled_devices.iter().filter(|d| old(d)) {
            match known.get(d) {
                Some(bus) => {
                    bound.cards.insert(d.clone(), bus.clone());
                }
                None => {
                    bound.disabled_devices.remove(d);
                    unknown.disabled_devices.insert(d.clone());
                }
            }
        }
        for (d, b) in self.disabled_pairs.iter().filter(|(d, _)| old(d)) {
            match known.get(d) {
                Some(bus) => {
                    bound.cards.insert(d.clone(), bus.clone());
                }
                None => {
                    bound.disabled_pairs.remove(&(d.clone(), b.clone()));
                    unknown.disabled_pairs.insert((d.clone(), b.clone()));
                }
            }
        }
        (bound, unknown)
    }

    /// The toggles as they apply among the cards found at this start (`now`: device id -> PCI bus
    /// id), and those of cards not found now (kept, to be written back with the rest). An id the file
    /// records a card for goes to wherever that card is now; an id it records none for (`cpu`, or a
    /// file from an earlier build) stays where it is. Backends, and unknown keys, are not about a
    /// card: they are in the first.
    pub fn for_cards(&self, now: &BTreeMap<String, String>) -> (DeviceToggles, DeviceToggles) {
        let mut here = DeviceToggles {
            disabled_backends: self.disabled_backends.clone(),
            other: self.other.clone(),
            ..Default::default()
        };
        let mut away = DeviceToggles::default();
        // `Some(id)` where the toggle for `device` applies now, `None` when its card is not here.
        let place = |device: &str| -> Option<String> {
            match self.cards.get(device) {
                None => Some(device.to_string()),
                Some(bus) => now
                    .iter()
                    .find(|(_, b)| *b == bus)
                    .map(|(id, _)| id.clone()),
            }
        };
        let note_away = |away: &mut DeviceToggles, device: &str| {
            if let Some(bus) = self.cards.get(device) {
                away.cards.insert(device.to_string(), bus.clone());
            }
        };
        for d in &self.disabled_devices {
            match place(d) {
                Some(id) => {
                    here.disabled_devices.insert(id);
                }
                None => {
                    away.disabled_devices.insert(d.clone());
                    note_away(&mut away, d);
                }
            }
        }
        for (d, b) in &self.disabled_pairs {
            match place(d) {
                Some(id) => {
                    here.disabled_pairs.insert((id, b.clone()));
                }
                None => {
                    away.disabled_pairs.insert((d.clone(), b.clone()));
                    note_away(&mut away, d);
                }
            }
        }
        (here, away)
    }

    /// What to write: these toggles (`self`, as they apply now), with `now`'s bus id recorded for
    /// each card they name, and those of cards not found now (`away`) kept under their ids. An id
    /// `away` keeps that a card now present holds is renamed out of its way
    /// (`<id>@<bus id>`, which no device id is), so the card at that place now is not turned off.
    pub fn to_save(&self, now: &BTreeMap<String, String>, away: &DeviceToggles) -> DeviceToggles {
        let mut out = DeviceToggles {
            disabled_backends: self.disabled_backends.clone(),
            other: self.other.clone(),
            ..Default::default()
        };
        let record = |out: &mut DeviceToggles, d: &str| {
            if let Some(bus) = now.get(d) {
                out.cards.insert(d.to_string(), bus.clone());
            }
        };
        for d in &self.disabled_devices {
            out.disabled_devices.insert(d.clone());
            record(&mut out, d);
        }
        for (d, b) in &self.disabled_pairs {
            out.disabled_pairs.insert((d.clone(), b.clone()));
            record(&mut out, d);
        }
        let away_id = |d: &str| -> String {
            match away.cards.get(d) {
                Some(bus) if now.contains_key(d) => format!("{d}@{bus}"),
                _ => d.to_string(),
            }
        };
        for d in &away.disabled_devices {
            let id = away_id(d);
            if let Some(bus) = away.cards.get(d) {
                out.cards.insert(id.clone(), bus.clone());
            }
            out.disabled_devices.insert(id);
        }
        for (d, b) in &away.disabled_pairs {
            let id = away_id(d);
            if let Some(bus) = away.cards.get(d) {
                out.cards.insert(id.clone(), bus.clone());
            }
            out.disabled_pairs.insert((id, b.clone()));
        }
        out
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
        // Unknown keys first (a table after `[cards]` would land inside it), as `toml` writes them.
        let other = if self.other.is_empty() {
            String::new()
        } else {
            toml::to_string(&self.other).unwrap_or_default()
        };
        let cards: String = self
            .cards
            .iter()
            .map(|(d, b)| format!("{} = {}\n", quoted(d), quoted(b)))
            .collect();
        let mut text = format!(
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
        );
        text.push_str(&other);
        text.push_str(
            "# The PCI bus id of each card named above, so a toggle follows its card.\n[cards]\n",
        );
        text.push_str(&cards);
        text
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
    /// unknown key (a later release's) is kept and written back.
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
            cards: [("gpu1".to_string(), "0000:02:00.0".to_string())].into(),
            other: Default::default(),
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
        std::fs::write(
            &path,
            "disabled_gpus = [\"gpu0\"]\ndisabled_devices = [\"gpu1\"]\n[later]\nx = 1\n",
        )
        .unwrap();
        let later = DeviceToggles::load(&path).unwrap().unwrap();
        assert!(later.disabled_devices.contains("gpu1"));
        later.save(&path).unwrap();
        let again = DeviceToggles::load(&path).unwrap().unwrap();
        assert_eq!(again, later, "unknown keys are written back as they were");
        assert!(again.other.contains_key("disabled_gpus") && again.other.contains_key("later"));
        std::fs::write(&path, "disabled_devices = 3\n").unwrap();
        assert!(
            DeviceToggles::load(&path).is_err(),
            "a known key of the wrong type"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn cards(list: &[(&str, &str)]) -> BTreeMap<String, String> {
        list.iter()
            .map(|(d, b)| (d.to_string(), b.to_string()))
            .collect()
    }

    /// A card's toggle follows the card, not its place: turned off as `gpu1`, it is still that card
    /// that is off once another card ahead of it is removed (it is `gpu0` now), and the card that
    /// took `gpu1`'s place is not; a card not found at a start keeps its toggle for when it is back,
    /// under an id that turns nothing else off; a file of an earlier build (no cards) applies by
    /// place, and is written again with the cards.
    #[test]
    fn a_toggle_follows_its_card_not_its_place() {
        let off = DeviceToggles {
            disabled_devices: ["gpu1".to_string()].into(),
            disabled_pairs: [("gpu1".to_string(), "sp1".to_string())].into(),
            disabled_backends: ["openvm".to_string()].into(),
            ..Default::default()
        };
        let at_first = cards(&[("gpu0", "0000:01:00.0"), ("gpu1", "0000:02:00.0")]);
        let saved = off.to_save(&at_first, &DeviceToggles::default());
        assert_eq!(saved.cards, cards(&[("gpu1", "0000:02:00.0")]));

        // The first card gone: the second is gpu0 now.
        let (here, away) = saved.for_cards(&cards(&[("gpu0", "0000:02:00.0")]));
        assert_eq!(here.disabled_devices, ["gpu0".to_string()].into());
        assert_eq!(
            here.disabled_pairs,
            [("gpu0".to_string(), "sp1".to_string())].into()
        );
        assert_eq!(here.disabled_backends, ["openvm".to_string()].into());
        assert!(away.is_empty());

        // A new card at gpu1's place and the old one not found: nothing is off on the new card, and
        // the old one's toggle is kept, under an id that is no device's.
        let now = cards(&[("gpu0", "0000:01:00.0"), ("gpu1", "0000:03:00.0")]);
        let (here, away) = saved.for_cards(&now);
        assert!(!here.turns_off("gpu1", "risc0") && !here.turns_off("gpu0", "risc0"));
        assert!(here.turns_off("gpu1", "openvm"));
        assert!(away.disabled_devices.contains("gpu1"));
        let kept = here.to_save(&now, &away);
        assert_eq!(
            kept.disabled_devices,
            ["gpu1@0000:02:00.0".to_string()].into()
        );
        assert_eq!(kept.cards.get("gpu1@0000:02:00.0").unwrap(), "0000:02:00.0");
        // Back, at gpu2: off again there.
        let (here, away) = kept.for_cards(&cards(&[
            ("gpu0", "0000:01:00.0"),
            ("gpu1", "0000:03:00.0"),
            ("gpu2", "0000:02:00.0"),
        ]));
        assert!(here.turns_off("gpu2", "risc0") && here.turns_off("gpu2", "sp1"));
        assert!(!here.turns_off("gpu1", "risc0"));
        assert!(away.is_empty());
    }

    /// A file of an earlier build is bound to cards by the benchmark's record of which card each
    /// id named, not by place: a card that moved keeps its toggle, and an id the record does not
    /// know is not applied to whichever card has that place now, but kept.
    #[test]
    fn an_earlier_builds_file_is_bound_by_the_benchmarks_record_not_by_place() {
        let old = DeviceToggles {
            disabled_devices: ["gpu1".to_string(), "gpu2".to_string(), "cpu".to_string()].into(),
            disabled_pairs: [("gpu1".to_string(), "sp1".to_string())].into(),
            ..Default::default()
        };
        // The benchmark says gpu1 was the card at 02:00.0; it knows nothing of gpu2.
        let known = cards(&[("gpu0", "0000:01:00.0"), ("gpu1", "0000:02:00.0")]);
        let (bound, unknown) = old.bind_old_ids(&known);
        assert_eq!(bound.cards, cards(&[("gpu1", "0000:02:00.0")]));
        assert!(bound.disabled_devices.contains("cpu") && !bound.disabled_devices.contains("gpu2"));
        assert_eq!(unknown.disabled_devices, ["gpu2".to_string()].into());
        // Now the 02:00.0 card is gpu0 (the first one is gone): it is the one off.
        let now = cards(&[("gpu0", "0000:02:00.0"), ("gpu1", "0000:03:00.0")]);
        let (here, away) = bound.for_cards(&now);
        assert!(here.turns_off("gpu0", "risc0") && here.turns_off("gpu0", "sp1"));
        assert!(!here.turns_off("gpu1", "risc0") && !here.turns_off("gpu2", "risc0"));
        assert!(here.turns_off("cpu", "risc0"));
        assert!(away.is_empty());
    }
}
