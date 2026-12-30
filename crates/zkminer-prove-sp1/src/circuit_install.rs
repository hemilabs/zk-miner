//! SP1's Groth16 circuit (v6.1.0: a 6.2 GB archive, 8.4 GB unpacked), installed into the staging
//! directory `warmup::ensure_installed` gives it, which then moves it into place.
//!
//! The SDK's own installer is not used for this: it runs `tar` with absolute paths, which Windows'
//! `tar.exe` reads in the ANSI code page, so on a profile with a letter outside it (a Cyrillic name
//! on a Western-locale PC) the unpack always failed; and it deletes the verified archive before it
//! looks at whether the unpack worked, so every retry downloaded the whole archive again. Here:
//!
//! - The download is pinned by length and SHA-256 ([`ARCHIVE_BYTES`], [`ARCHIVE_SHA256`], the
//!   SDK's own pin), both checked while it streams: a server that announces another length is not
//!   read, and one that sends more is cut off at the first chunk past it.
//! - The verified archive is kept until the install is in place (`ensure_installed` removes it
//!   then), and an attempt that finds it hashes it again and unpacks it rather than downloading.
//! - The unpack runs only with room for it on the disk, and `tar` runs in the staging directory with
//!   relative names only, on Windows the system's own `tar.exe` by its full path.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Context, Result};
use sha2::{Digest, Sha256};
use zkminer_prover_protocol::setup_failure;

/// The SHA-256 of the v6.1.0 Groth16 circuit archive: the pin `sp1_prover::build` installs it by
/// (`PINNED_CIRCUIT_ARTIFACTS_SHA256`, not public), which this installer replaces.
pub(crate) const ARCHIVE_SHA256: &str =
    "18beebb6cd0cc9b4d4a240ee4f49511da6c2a7e51724bad4232de538a9147810";
/// Its length: what SP1's server announces (`Content-Length`), and the macOS kit's pin
/// (`scripts/mac/sp1-groth16-v6.1.0.sha256`; a test holds them to each other).
pub(crate) const ARCHIVE_BYTES: u64 = 6_211_807_514;
/// What it unpacks to (the same pin file).
pub(crate) const UNPACKED_BYTES: u64 = 8_414_995_033;
/// Room left on the disk beyond the unpacked files: what else writes there meanwhile (logs, caches).
const ROOM_MARGIN_BYTES: u64 = 1 << 30;

/// The circuit's download: SP1's bucket, the SDK's own address for it.
fn archive_url() -> String {
    format!(
        "{}/{}-groth16.tar.gz",
        sp1_prover::build::CIRCUIT_ARTIFACTS_URL_BASE,
        sp1_prover::SP1_CIRCUIT_VERSION.trim()
    )
}

/// What a download must be: its length and SHA-256 (lowercase hex).
#[derive(Clone, Copy)]
pub(crate) struct Pin<'a> {
    pub bytes: u64,
    pub sha256: &'a str,
}

/// The circuit archive's pin.
pub(crate) const ARCHIVE: Pin<'static> = Pin {
    bytes: ARCHIVE_BYTES,
    sha256: ARCHIVE_SHA256,
};

/// Where an install keeps its download: `archive` once verified, `part` while it streams.
pub(crate) struct ArchivePaths {
    pub archive: PathBuf,
    pub part: PathBuf,
}

/// Steps reported to the miner, and the bytes done of each.
pub(crate) const DOWNLOADING: &str = "Downloading the Groth16 circuit (first run)";
pub(crate) const CHECKING: &str = "Checking the downloaded Groth16 circuit";
pub(crate) const UNPACKING: &str = "Unpacking the Groth16 circuit (first run)";

/// Makes `archive` hold the pinned archive: the one already there if it still matches `pin`, else
/// a fresh download (`download` writes the response to the file it is given, which it creates).
/// `hashed` counts the bytes of a check as it goes, for the progress bar. Whether it downloaded.
pub(crate) fn fetch_archive(
    paths: &ArchivePaths,
    pin: Pin<'_>,
    hashed: &AtomicU64,
    download: impl FnOnce(&Path) -> Result<()>,
) -> Result<bool> {
    if paths.archive.exists() {
        match check_file(&paths.archive, pin, hashed) {
            Ok(()) => return Ok(false),
            Err(e) => {
                tracing::warn!("{e:#}; removing it and downloading the archive again");
                std::fs::remove_file(&paths.archive)
                    .with_context(|| format!("cannot remove {}", paths.archive.display()))?;
            }
        }
    }
    let downloaded = download(&paths.part).and_then(|()| {
        std::fs::rename(&paths.part, &paths.archive).with_context(|| {
            format!(
                "the Groth16 circuit archive {} downloaded but cannot be moved to {}",
                paths.part.display(),
                paths.archive.display()
            )
        })
    });
    if let Err(e) = &downloaded {
        // A transfer that was cut is kept, and the next attempt asks for the rest of it
        // (`download_archive`). Anything else (a body that is not the pinned archive, a write that
        // failed, most often on a full disk the partial file would keep full) starts over.
        if setup_failure::Kind::of(&format!("{e:#}")) != setup_failure::Kind::Download {
            let _ = std::fs::remove_file(&paths.part);
        }
    }
    downloaded.map(|()| true)
}

/// Whether the file at `path` is exactly `pin`'s length with its SHA-256.
fn check_file(path: &Path, pin: Pin<'_>, hashed: &AtomicU64) -> Result<()> {
    let len = std::fs::metadata(path)
        .with_context(|| format!("cannot read {}", path.display()))?
        .len();
    ensure!(
        len == pin.bytes,
        "the kept Groth16 circuit archive {} is {len} bytes, not {}: {}",
        path.display(),
        pin.bytes,
        setup_failure::VERIFY
    );
    let mut file = File::open(path).with_context(|| format!("cannot read {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("cannot read {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        hashed.fetch_add(n as u64, Ordering::Relaxed);
    }
    let got = hex(&hasher.finalize());
    ensure!(
        got == pin.sha256,
        "the kept Groth16 circuit archive {} has SHA-256 {got}, not {}: {}",
        path.display(),
        pin.sha256,
        setup_failure::VERIFY
    );
    Ok(())
}

/// Downloads the circuit archive into `part` (created; removed by [`fetch_archive`] on failure),
/// exactly [`ARCHIVE`]'s length and hash, and syncs it.
pub(crate) fn download_archive(part: &Path) -> Result<()> {
    let url = archive_url();
    tracing::info!(
        "downloading the Groth16 circuit (6.2 GB) from {url} to {}",
        part.display()
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("cannot start a runtime for the download")?;
    runtime.block_on(async {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(30))
            // A server that stops sending is given up on, rather than left to the miner's
            // one-hour bound on the whole warm-up.
            .read_timeout(Duration::from_secs(120))
            .build()
            .context("cannot start an HTTP client for the download")?;
        // What an earlier, cut transfer left, hashed again from the file: the rest is asked for.
        let (resumed, kept) = Body::resume(ARCHIVE, part)?;
        let mut request = client.get(&url);
        if kept > 0 {
            tracing::info!("resuming the Groth16 circuit download after {kept} bytes");
            request = request.header(reqwest::header::RANGE, format!("bytes={kept}-"));
        }
        let mut response = request
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .with_context(|| format!("{url}: {}", setup_failure::DOWNLOAD))?;
        let content_range = response
            .headers()
            .get(reqwest::header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let rest = answer_from(
            response.status().as_u16(),
            content_range.as_deref(),
            kept,
            ARCHIVE.bytes,
        )
        .with_context(|| url.clone())?;
        if let Some(announced) = response.content_length() {
            ensure!(
                announced == ARCHIVE.bytes - rest,
                "{url} announces {announced} bytes, not the Groth16 circuit archive's {} (after \
                 the {rest} kept): not downloaded ({})",
                ARCHIVE.bytes,
                setup_failure::VERIFY
            );
        }
        let (mut out, mut body) = if rest > 0 {
            let out = std::fs::OpenOptions::new()
                .append(true)
                .open(part)
                .with_context(|| format!("cannot write {}", part.display()))?;
            (out, resumed)
        } else {
            let out =
                File::create(part).with_context(|| format!("cannot write {}", part.display()))?;
            (out, Body::new(ARCHIVE))
        };
        while let Some(chunk) = response
            .chunk()
            .await
            .with_context(|| format!("{url}: {}", setup_failure::DOWNLOAD))?
        {
            body.take(&chunk)?;
            out.write_all(&chunk)
                .with_context(|| format!("cannot write {}", part.display()))?;
        }
        body.finish()?;
        out.sync_all()
            .with_context(|| format!("cannot write {}", part.display()))
    })
}

/// Where the body of an answer to a request for the archive starts in the archive: `kept` when
/// a request for the rest after `kept` bytes (`kept > 0`) was answered with exactly that rest
/// (`206`, `Content-Range: bytes kept-last/length`), 0 for a whole archive (`200`). Anything else
/// is refused.
pub(crate) fn answer_from(
    status: u16,
    content_range: Option<&str>,
    kept: u64,
    length: u64,
) -> Result<u64> {
    match status {
        200 => Ok(0),
        206 if kept > 0 => {
            let want = format!("bytes {kept}-{}/{length}", length - 1);
            ensure!(
                content_range.map(str::trim) == Some(want.as_str()),
                "the rest of the Groth16 circuit download was answered with {}, not {want} ({})",
                content_range.unwrap_or("no Content-Range"),
                setup_failure::DOWNLOAD
            );
            Ok(kept)
        }
        other => bail!(
            "the Groth16 circuit download was answered with status {other} ({})",
            setup_failure::DOWNLOAD
        ),
    }
}

/// A download checked as it streams against its [`Pin`].
pub(crate) struct Body<'a> {
    pin: Pin<'a>,
    hasher: Sha256,
    bytes: u64,
}

impl<'a> Body<'a> {
    pub(crate) fn new(pin: Pin<'a>) -> Self {
        Body {
            pin,
            hasher: Sha256::new(),
            bytes: 0,
        }
    }

    /// A body that starts with what an earlier transfer left at `part`, and how many bytes that is:
    /// none when there is no such file, or it is not shorter than the archive (it is removed then).
    pub(crate) fn resume(pin: Pin<'a>, part: &Path) -> Result<(Self, u64)> {
        let mut body = Body::new(pin);
        let Ok(mut file) = File::open(part) else {
            return Ok((body, 0));
        };
        let len = file
            .metadata()
            .with_context(|| format!("cannot read {}", part.display()))?
            .len();
        if len == 0 || len >= pin.bytes {
            drop(file);
            let _ = std::fs::remove_file(part);
            return Ok((body, 0));
        }
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = std::io::Read::read(&mut file, &mut buf)
                .with_context(|| format!("cannot read {}", part.display()))?;
            if n == 0 {
                break;
            }
            body.take(&buf[..n])?;
        }
        let kept = body.bytes;
        Ok((body, kept))
    }

    /// The next `chunk`, which the caller writes only if this accepts it: never one that would take
    /// the body past the pinned length.
    pub(crate) fn take(&mut self, chunk: &[u8]) -> Result<()> {
        ensure!(
            self.bytes + chunk.len() as u64 <= self.pin.bytes,
            "the Groth16 circuit download is longer than the archive's {} bytes: stopped, and \
             nothing of it is kept ({})",
            self.pin.bytes,
            setup_failure::VERIFY
        );
        self.hasher.update(chunk);
        self.bytes += chunk.len() as u64;
        Ok(())
    }

    /// Whether the whole body was the pinned archive.
    pub(crate) fn finish(self) -> Result<()> {
        ensure!(
            self.bytes == self.pin.bytes,
            "the Groth16 circuit download ended after {} of the archive's {} bytes ({})",
            self.bytes,
            self.pin.bytes,
            setup_failure::DOWNLOAD
        );
        let got = hex(&self.hasher.finalize());
        ensure!(
            got == self.pin.sha256,
            "the Groth16 circuit download has SHA-256 {got}, not the pinned {} ({})",
            self.pin.sha256,
            setup_failure::VERIFY
        );
        Ok(())
    }
}

/// Fails, naming the shortfall, unless the disk holding `dir` has room for `needed` bytes more (and a
/// margin). Free space that cannot be read is not held against the install.
pub(crate) fn check_room(dir: &Path, needed: u64, kept: &Path) -> Result<()> {
    let Some(free) = free_bytes(dir) else {
        return Ok(());
    };
    let want = needed.saturating_add(ROOM_MARGIN_BYTES);
    if free < want {
        bail!(
            "{}: unpacking the Groth16 circuit needs {:.1} GB on the disk of {}, and {:.1} GB is \
             free. The verified download is kept at {} (6.2 GB), and the next attempt unpacks it \
             without downloading it again: free {:.1} GB more",
            setup_failure::DISK,
            want as f64 / 1e9,
            dir.display(),
            free as f64 / 1e9,
            kept.display(),
            (want - free) as f64 / 1e9
        );
    }
    Ok(())
}

/// Bytes free to this user on the disk holding `dir`.
#[cfg(windows)]
pub(crate) fn free_bytes(dir: &Path) -> Option<u64> {
    zkminer_prover_protocol::windows_program::free_bytes(dir)
}

/// Bytes free to this user on the disk holding `dir`.
#[cfg(unix)]
pub(crate) fn free_bytes(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: statvfs fills a plain struct, and `path` is a NUL-terminated path.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    // The field types differ by OS (u32 on macOS, u64 on Linux).
    #[allow(clippy::unnecessary_cast)]
    Some((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
}

#[cfg(not(any(windows, unix)))]
pub(crate) fn free_bytes(_dir: &Path) -> Option<u64> {
    None
}

/// The `tar` to unpack with: on Windows the system's own (`<system directory>\tar.exe`, which
/// Windows 10 1803 and later have), never one found first beside this worker or on `PATH`; elsewhere
/// the one on `PATH`, as the SDK runs it.
fn tar_program() -> Result<PathBuf> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
        }
        let mut buf = vec![0u16; 1024];
        // SAFETY: a buffer of the size given.
        let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        ensure!(
            len > 0 && len < buf.len(),
            "cannot locate the Windows system directory: {}",
            std::io::Error::last_os_error()
        );
        let tar = PathBuf::from(std::ffi::OsString::from_wide(&buf[..len])).join("tar.exe");
        ensure!(
            tar.is_file(),
            "{} is missing: unpacking SP1's Groth16 circuit needs the tar.exe that Windows 10 \
             version 1803 and later include",
            tar.display()
        );
        Ok(tar)
    }
    #[cfg(not(windows))]
    {
        Ok(PathBuf::from("tar"))
    }
}

/// Unpacks `archive` (a `.tar.gz`) into the empty directory `into`, then marks it complete as the
/// SDK does ([`zkminer_prover_protocol::sp1_circuit::SDK_COMPLETE_MARKER`]). `tar` runs in `into` and
/// is given only relative names (`-xzf <archive, relative to into>`): Windows' `tar.exe` takes its
/// arguments in the ANSI code page, which turns a letter outside it into `?`, so an absolute path
/// below such a profile names a file that is not there; a relative one is plain ASCII, and the
/// directory it is resolved against is passed to Windows as Unicode. Without `-P`, `tar` refuses
/// `..` in entry names and strips leading `/`, so nothing is written outside `into`.
pub(crate) fn unpack(archive: &Path, into: &Path) -> Result<()> {
    let relative = relative_to(archive, into)?;
    let output = Command::new(tar_program()?)
        .current_dir(into)
        .arg("-xzf")
        .arg(&relative)
        .stdin(std::process::Stdio::null())
        .output()
        .with_context(|| format!("cannot run tar to unpack {}", archive.display()))?;
    if !output.status.success() {
        let said = String::from_utf8_lossy(&output.stderr);
        let said: String = said
            .lines()
            .filter(|l| !l.trim().is_empty())
            .take(6)
            .collect::<Vec<_>>()
            .join(" | ");
        bail!(
            "the Groth16 circuit archive {} {} into {} ({}): {}",
            archive.display(),
            setup_failure::UNPACK,
            into.display(),
            output.status,
            if said.is_empty() {
                "tar said nothing"
            } else {
                &said
            }
        );
    }
    let marker = into.join(zkminer_prover_protocol::sp1_circuit::SDK_COMPLETE_MARKER);
    std::fs::write(&marker, []).with_context(|| format!("cannot write {}", marker.display()))?;
    Ok(())
}

/// `path` as a name relative to the directory `from`: both must be in the same directory tree, with
/// `path`'s directory `from` itself or one of its ancestors (the archive sits in the directory that
/// holds the staging directory).
fn relative_to(path: &Path, from: &Path) -> Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("{} has no file name", path.display()))?;
    let dir = path
        .parent()
        .ok_or_else(|| anyhow!("{} has no directory", path.display()))?;
    let mut up = PathBuf::new();
    let mut at = from;
    while at != dir {
        at = at.parent().ok_or_else(|| {
            anyhow!(
                "{} is not in a directory above {}",
                path.display(),
                from.display()
            )
        })?;
        up.push("..");
    }
    Ok(up.join(name))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::warmup::TestDir;

    fn sha256_hex(bytes: &[u8]) -> String {
        hex(&Sha256::digest(bytes))
    }

    /// The pinned sizes are the macOS kit's, which hashes the same archive's files.
    #[test]
    fn the_pins_agree_with_the_macos_kits() {
        let sums = include_str!("../../../scripts/mac/sp1-groth16-v6.1.0.sha256");
        let value = |prefix: &str| -> u64 {
            sums.lines()
                .find_map(|l| l.strip_prefix(prefix))
                .and_then(|rest| rest.split_whitespace().last())
                .unwrap()
                .parse()
                .unwrap()
        };
        assert_eq!(value("# archive v6.1.0-groth16.tar.gz"), ARCHIVE_BYTES);
        assert_eq!(value("# unpacked"), UNPACKED_BYTES);
        assert_eq!(
            zkminer_prover_protocol::sp1_circuit::SP1_CIRCUIT_VERSION,
            "v6.1.0",
            "a new circuit version needs new pins here"
        );
        assert!(
            archive_url().ends_with("/v6.1.0-groth16.tar.gz"),
            "{}",
            archive_url()
        );
    }

    /// A body is accepted only at exactly the pinned length and hash; a chunk that would take it past
    /// the length is refused before it is written.
    #[test]
    fn a_download_is_held_to_its_pin_as_it_streams() {
        let bytes: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let pin = Pin {
            bytes: bytes.len() as u64,
            sha256: &sha256_hex(&bytes),
        };
        let mut body = Body::new(pin);
        for chunk in bytes.chunks(3000) {
            body.take(chunk).unwrap();
        }
        body.finish().unwrap();

        let mut long = Body::new(pin);
        long.take(&bytes).unwrap();
        let err = long.take(b"x").unwrap_err();
        assert!(format!("{err:#}").contains("longer than"), "{err:#}");

        let mut short = Body::new(pin);
        short.take(&bytes[..9_999]).unwrap();
        let err = short.finish().unwrap_err();
        assert!(format!("{err:#}").contains("ended after 9999"), "{err:#}");

        let other = sha256_hex(b"another archive");
        let mut wrong = Body::new(Pin {
            sha256: &other,
            ..pin
        });
        wrong.take(&bytes).unwrap();
        let err = wrong.finish().unwrap_err();
        assert!(format!("{err:#}").contains("has SHA-256"), "{err:#}");
    }

    /// A verified archive is used again without a download; one that no longer matches its pin is
    /// removed and downloaded again; a failed download leaves no partial file.
    #[test]
    fn a_verified_archive_is_kept_and_never_downloaded_again() {
        let root = TestDir::new();
        let paths = ArchivePaths {
            archive: root.path().join(".v6.1.0-groth16.tar.gz"),
            part: root.path().join(".v6.1.0-groth16.tar.gz.part"),
        };
        let bytes = b"a small archive".to_vec();
        let sha = sha256_hex(&bytes);
        let pin = Pin {
            bytes: bytes.len() as u64,
            sha256: &sha,
        };
        let hashed = AtomicU64::new(0);
        let write = |part: &Path| -> Result<()> { Ok(std::fs::write(part, &bytes)?) };
        assert!(
            fetch_archive(&paths, pin, &hashed, write).unwrap(),
            "downloaded"
        );
        assert!(paths.archive.exists() && !paths.part.exists());
        let refused = |_: &Path| -> Result<()> { panic!("downloaded again") };
        assert!(!fetch_archive(&paths, pin, &hashed, refused).unwrap());
        assert_eq!(hashed.load(Ordering::Relaxed), bytes.len() as u64);

        std::fs::write(&paths.archive, b"a small archivE").unwrap();
        assert!(
            fetch_archive(&paths, pin, &hashed, write).unwrap(),
            "replaced"
        );
        assert_eq!(std::fs::read(&paths.archive).unwrap(), bytes);

        std::fs::remove_file(&paths.archive).unwrap();
        let cut = |part: &Path| -> Result<()> {
            std::fs::write(part, b"half")?;
            Err(anyhow!("connection reset"))
        };
        let err = fetch_archive(&paths, pin, &hashed, cut).unwrap_err();
        assert!(format!("{err:#}").contains("connection reset"), "{err:#}");
        assert!(!paths.part.exists() && !paths.archive.exists());

        // A cut transfer is kept for the next attempt to resume; a body that is not the archive is not.
        let cut = |part: &Path| -> Result<()> {
            std::fs::write(part, b"a small")?;
            Err(anyhow!("connection reset: {}", setup_failure::DOWNLOAD))
        };
        fetch_archive(&paths, pin, &hashed, cut).unwrap_err();
        assert_eq!(std::fs::read(&paths.part).unwrap(), b"a small");
        let wrong = |part: &Path| -> Result<()> {
            std::fs::write(part, b"a small archivE")?;
            Err(anyhow!("wrong hash ({})", setup_failure::VERIFY))
        };
        fetch_archive(&paths, pin, &hashed, wrong).unwrap_err();
        assert!(!paths.part.exists());
    }

    /// A kept partial archive is hashed again and its length asked past; only the exact rest is
    /// accepted, and a server that sends the whole archive again is followed from its start.
    #[test]
    fn a_cut_download_resumes_after_what_was_kept() {
        let root = TestDir::new();
        let part = root.path().join(".v6.1.0-groth16.tar.gz.part");
        let bytes = b"a small archive".to_vec();
        let sha = sha256_hex(&bytes);
        let pin = Pin {
            bytes: bytes.len() as u64,
            sha256: &sha,
        };
        let (_, kept) = Body::resume(pin, &part).unwrap();
        assert_eq!(kept, 0, "nothing kept");
        std::fs::write(&part, &bytes[..7]).unwrap();
        let (mut body, kept) = Body::resume(pin, &part).unwrap();
        assert_eq!(kept, 7);
        body.take(&bytes[7..]).unwrap();
        body.finish().unwrap();
        std::fs::write(&part, &bytes).unwrap();
        assert_eq!(
            Body::resume(pin, &part).unwrap().1,
            0,
            "a whole file is not resumed"
        );
        assert!(!part.exists());

        assert_eq!(answer_from(206, Some("bytes 7-14/15"), 7, 15).unwrap(), 7);
        assert_eq!(answer_from(200, None, 7, 15).unwrap(), 0);
        for (status, range) in [
            (206, Some("bytes 6-14/15")),
            (206, Some("bytes 7-13/15")),
            (206, Some("bytes 7-14/16")),
            (206, None),
            (416, None),
        ] {
            let err = answer_from(status, range, 7, 15).unwrap_err();
            assert_eq!(
                setup_failure::Kind::of(&format!("{err:#}")),
                setup_failure::Kind::Download,
                "{err:#}"
            );
        }
        assert!(
            answer_from(206, Some("bytes 0-14/15"), 0, 15).is_err(),
            "not asked for"
        );
    }

    /// `tar` gets the archive by a relative name from the staging directory, and unpacks there even
    /// when every path above has letters outside the ANSI code page (Windows' `tar.exe` turns those
    /// into `?` in an absolute path); the directory is marked complete as the SDK marks it.
    #[test]
    fn the_unpack_works_below_a_directory_named_outside_the_code_page() {
        let root = TestDir::new();
        let base = root.path().join("Женя-王小明");
        let source = base.join("source");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(source.join("groth16_pk.bin"), b"pk").unwrap();
        std::fs::write(source.join("groth16_vk.bin"), b"vk").unwrap();
        let archive = base.join(".v6.1.0-groth16.tar.gz");
        // Made the same way, by relative names from the source directory.
        let made = Command::new(tar_program().unwrap())
            .current_dir(&source)
            .args([
                "-czf",
                "../.v6.1.0-groth16.tar.gz",
                "groth16_pk.bin",
                "groth16_vk.bin",
            ])
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        let staging = base.join(".v6.1.0.staging.1");
        std::fs::create_dir(&staging).unwrap();
        unpack(&archive, &staging).unwrap();
        assert_eq!(
            std::fs::read(staging.join("groth16_pk.bin")).unwrap(),
            b"pk"
        );
        assert_eq!(
            std::fs::read(staging.join("groth16_vk.bin")).unwrap(),
            b"vk"
        );
        assert!(staging
            .join(zkminer_prover_protocol::sp1_circuit::SDK_COMPLETE_MARKER)
            .exists());

        // A broken archive is an unpack failure that says so, and marks nothing complete.
        std::fs::write(&archive, b"not a tar.gz").unwrap();
        let broken = base.join(".v6.1.0.staging.2");
        std::fs::create_dir(&broken).unwrap();
        let err = unpack(&archive, &broken).unwrap_err();
        assert!(
            format!("{err:#}").contains(setup_failure::UNPACK),
            "{err:#}"
        );
        assert!(!broken
            .join(zkminer_prover_protocol::sp1_circuit::SDK_COMPLETE_MARKER)
            .exists());
    }

    #[test]
    fn a_name_relative_to_the_staging_directory() {
        let base = Path::new("/a/b");
        assert_eq!(
            relative_to(&base.join("x.tar.gz"), &base.join("staging")).unwrap(),
            Path::new("..").join("x.tar.gz")
        );
        assert_eq!(
            relative_to(&base.join("x.tar.gz"), base).unwrap(),
            PathBuf::from("x.tar.gz")
        );
        assert!(relative_to(Path::new("/c/x.tar.gz"), &base.join("staging")).is_err());
    }

    /// The room check names the shortfall and where the download is kept; free space is readable
    /// here.
    #[test]
    fn too_little_room_to_unpack_is_named() {
        let here = std::env::temp_dir();
        let free = free_bytes(&here).expect("free space is readable here");
        let err = check_room(&here, free + (1 << 40), Path::new("kept.tar.gz")).unwrap_err();
        let text = format!("{err:#}");
        assert!(
            text.contains(setup_failure::DISK) && text.contains("kept.tar.gz"),
            "{text}"
        );
        check_room(&here, 0, Path::new("kept.tar.gz")).unwrap();
    }
}
