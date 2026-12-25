//! Why a worker's one-time setup failed (its warm-up, or the install the miner runs at Medium
//! integrity before a Low worker's), told apart so the miner can retry each kind sensibly and say
//! what to do: the installers put one of these phrases in their error, and [`Kind::of`] finds it.
//!
//! Setup runs on a worker that has run no requester's guest (the miner gives the warm-up a fresh
//! worker), so the text is the worker's own. It decides only how soon the miner tries again and
//! what its page says, never anything about money.

/// The download could not be made or was cut short.
pub const DOWNLOAD: &str = "the download did not complete";
/// What was downloaded (or kept from an earlier download) is not what the pin names.
pub const VERIFY: &str = "it does not match its pinned length and SHA-256";
/// A verified archive did not unpack.
pub const UNPACK: &str = "could not be unpacked";
/// Too little free disk space for the unpack.
pub const DISK: &str = "not enough free disk space";
/// A finished install could not be renamed into place (a file in it is held open).
pub const MOVE: &str = "could not be moved into place";
/// Another install held its lock for longer than an install may wait.
pub const LOCK: &str = "another install held its lock too long";
/// A path that the native code it is handed to cannot open (Windows: letters outside the ANSI code
/// page where Windows ignored the request for UTF-8).
pub const PATH: &str = "has letters outside ASCII";

/// The kinds of setup failure, by the phrase each error carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Download,
    Verify,
    Unpack,
    Disk,
    Move,
    Lock,
    Path,
    /// None of the above: a GPU or runtime fault, a crash, a timeout.
    Other,
}

impl Kind {
    /// The kind of the setup failure described by `message` (an error chain as text): the first of
    /// the phrases above it carries, checked from the most specific.
    pub fn of(message: &str) -> Kind {
        [
            (PATH, Kind::Path),
            (DISK, Kind::Disk),
            (MOVE, Kind::Move),
            (UNPACK, Kind::Unpack),
            (VERIFY, Kind::Verify),
            (LOCK, Kind::Lock),
            (DOWNLOAD, Kind::Download),
        ]
        .into_iter()
        .find_map(|(phrase, kind)| message.contains(phrase).then_some(kind))
        .unwrap_or(Kind::Other)
    }

    /// A short name, for a page's code line.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Download => "download",
            Kind::Verify => "download-mismatch",
            Kind::Unpack => "unpack",
            Kind::Disk => "disk-space",
            Kind::Move => "move-into-place",
            Kind::Lock => "install-lock",
            Kind::Path => "path",
            Kind::Other => "other",
        }
    }

    /// What the operator can do about it, for the page.
    pub fn remedy(self) -> &'static str {
        match self {
            Kind::Download => {
                "check this host's connection to the download (and any proxy); the miner keeps \
                 retrying, less often each time"
            }
            Kind::Verify => {
                "the server sends something other than the pinned file: check for a proxy or \
                 filter that rewrites downloads; nothing that fails the pin is installed"
            }
            Kind::Unpack => {
                "the verified download is kept, so a retry costs no download; the error above \
                 says what the unpack refused"
            }
            Kind::Disk => "free disk space where the error says; the verified download is kept",
            Kind::Move => {
                "a program holds a file of the finished install open (an antivirus scan of the \
                 new files, say); the finished install is kept and moved into place on the next \
                 try"
            }
            Kind::Lock => "another zkminer or install on this host holds the install's lock",
            Kind::Path => "the error names the path and what to change",
            Kind::Other => "the error above says what failed",
        }
    }
}

impl std::fmt::Display for Kind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_phrase_names_its_kind() {
        for (phrase, kind) in [
            (DOWNLOAD, Kind::Download),
            (VERIFY, Kind::Verify),
            (UNPACK, Kind::Unpack),
            (DISK, Kind::Disk),
            (MOVE, Kind::Move),
            (LOCK, Kind::Lock),
            (PATH, Kind::Path),
        ] {
            assert_eq!(
                Kind::of(&format!("warm-up of sp1:cuda:0 failed: x {phrase} y")),
                kind
            );
        }
        assert_eq!(Kind::of("CUDA error 700"), Kind::Other);
        // The more specific phrase wins where an error carries two.
        assert_eq!(Kind::of(&format!("{DISK}; {DOWNLOAD}")), Kind::Disk);
    }
}
