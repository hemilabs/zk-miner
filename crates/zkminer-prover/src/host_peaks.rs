//! What each card's real proofs took in host memory (RAM and, on Windows, commit), learned per
//! settled proof (`WorkerPool::learn_from_settled_proof`, by `memory::learn_peak`) and kept on disk,
//! so a restart charges a card what its proofs take rather than going back to the defaults
//! measured on another machine. To start a card from the defaults again, stop the miner and remove
//! its entry (or the file).
//!
//! A card is known by its zkVM and PCI bus id (`"risc0@0000:01:00.0"`); one whose bus id is unknown
//! by its slot key, which is kept for the run only. Each record names the card model it was learned
//! on, so a card swapped into the same slot starts from the defaults rather than its predecessor's
//! figures.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

/// The file, in the miner's directory.
pub const FILE_NAME: &str = "host_peaks.json";

/// The default path: `~/.zkminer/host_peaks.json`.
pub fn default_path() -> PathBuf {
    zkminer_config::ZkMinerConfig::default_dir().join(FILE_NAME)
}

/// One card's learned figures, by the po2 its proofs ran at, in bytes (raw peaks: the margin is
/// added when charged).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Card {
    /// `"<zkVM>@<PCI bus id>"`.
    pub card: String,
    /// The card model the figures were learned on (`NVIDIA GeForce RTX 5090`); `None` in a record
    /// written before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default)]
    pub ram: BTreeMap<u8, u64>,
    #[serde(default)]
    pub commit: BTreeMap<u8, u64>,
}

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct File {
    cards: Vec<Card>,
}

/// The figures in `path`, by card; none when there is no file, and none (with a warning) when it
/// cannot be read: a lost record costs only the defaults until the next proof.
pub fn load(path: &Path) -> HashMap<String, Card> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return HashMap::new(),
        Err(e) => {
            tracing::warn!(
                "{}: {e}; starting from the default host-memory figures",
                path.display()
            );
            return HashMap::new();
        }
    };
    match serde_json::from_str::<File>(&text) {
        Ok(file) => file
            .cards
            .into_iter()
            .filter(|c| c.card.contains('@'))
            .map(|c| (c.card.clone(), c))
            .collect(),
        Err(e) => {
            tracing::warn!(
                "{}: not a host-memory record ({e}); starting from the default figures",
                path.display()
            );
            HashMap::new()
        }
    }
}

/// Write `cards` (those known by bus id) to `path`, through a temporary file of its own, flushed to
/// disk and then renamed into place: a reader sees the old file or the new one whole. One fixed
/// temporary name was shared by every save, so two at once truncated each other's file between its
/// creation and its write, and a shorter record over a longer one left trailing bytes that made the
/// next start drop every card's figures.
pub fn save(path: &Path, cards: &HashMap<String, Card>) -> std::io::Result<()> {
    use std::io::Write;
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    // And one rename at a time in this process: Windows refuses a rename onto a file another
    // rename is replacing that moment.
    static SAVING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _saving = SAVING.lock().unwrap_or_else(|e| e.into_inner());
    let mut list: Vec<Card> = cards
        .values()
        .filter(|c| c.card.contains('@'))
        .cloned()
        .collect();
    list.sort_by(|a, b| a.card.cmp(&b.card));
    let text =
        serde_json::to_string_pretty(&File { cards: list }).map_err(std::io::Error::other)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!(
        "json.{}-{}.tmp",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let written = std::fs::File::create(&tmp).and_then(|mut file| {
        file.write_all(text.as_bytes())?;
        file.sync_all()
    });
    let moved = written.and_then(|()| std::fs::rename(&tmp, path));
    if moved.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    moved
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is saved is read back; a card known only by its slot key is not saved; a missing or
    /// damaged file reads as nothing.
    #[test]
    fn figures_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("zkminer-host-peaks-{}", std::process::id()));
        let path = dir.join(FILE_NAME);
        let _ = std::fs::remove_file(&path);
        assert!(load(&path).is_empty());
        let mut cards = HashMap::new();
        cards.insert(
            "sp1@0000:01:00.0".to_string(),
            Card {
                card: "sp1@0000:01:00.0".into(),
                model: Some("NVIDIA GeForce RTX 5090".into()),
                ram: BTreeMap::from([(20, 37 << 30)]),
                commit: BTreeMap::from([(20, 63 << 30)]),
            },
        );
        cards.insert(
            "risc0:cuda:9".to_string(),
            Card {
                card: "risc0:cuda:9".into(),
                ram: BTreeMap::from([(19, 5 << 30)]),
                ..Default::default()
            },
        );
        save(&path, &cards).unwrap();
        let back = load(&path);
        assert_eq!(back.len(), 1);
        assert_eq!(back["sp1@0000:01:00.0"], cards["sp1@0000:01:00.0"]);
        std::fs::write(&path, "not json").unwrap();
        assert!(load(&path).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Saves at once, of records of different lengths, never leave a file that does not read: each
    /// goes through a temporary file of its own and replaces the record whole. None is left behind.
    #[test]
    fn saves_at_once_leave_a_whole_record() {
        let dir =
            std::env::temp_dir().join(format!("zkminer-host-peaks-race-{}", std::process::id()));
        let path = dir.join(FILE_NAME);
        let record = |n: u8| {
            (0..n)
                .map(|i| {
                    let card = format!("sp1@0000:{i:02x}:00.0");
                    (
                        card.clone(),
                        Card {
                            card,
                            model: Some("a card".repeat(usize::from(n))),
                            ram: BTreeMap::from([(20, u64::from(n) << 30)]),
                            commit: BTreeMap::new(),
                        },
                    )
                })
                .collect::<HashMap<_, _>>()
        };
        std::thread::scope(|s| {
            for n in 1..=8u8 {
                let (path, cards) = (&path, record(n));
                s.spawn(move || {
                    for _ in 0..20 {
                        save(path, &cards).unwrap();
                    }
                });
            }
        });
        let back = load(&path);
        let n = back.len();
        assert!((1..=8).contains(&n), "{n} cards");
        assert_eq!(back, record(n as u8));
        let left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name())
            .filter(|name| name != FILE_NAME)
            .collect();
        assert!(left.is_empty(), "{left:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
