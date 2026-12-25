//! RISC Zero's `risc0-groth16` component: the Groth16 proving key and witness generator (~6.5 GB)
//! that the final wrap of every proof needs. risc0 looks for it (`risc0_groth16::prove::component`)
//! in `RISC0_GROTH16_DIR`, else in rzup's install, `~/.risc0/extensions/v0.3.0-risc0-groth16`
//! (`$RISC0_HOME` in place of `~/.risc0`), and fails every proof without it.
//!
//! A host with only its GPU driver has no `rzup` to install it with, so the worker installs it
//! itself, in its one-time setup (`WorkerCommand::Warmup`, which the miner runs before claiming any
//! risc0 job): the archive rzup itself downloads, from RISC Zero's artifact store, where it is named
//! by its SHA-256, which is pinned here with its length and checked (a download stops at that
//! length, and a failed one leaves nothing behind); unpacked beside the final directory and renamed
//! into place, so no proof ever sees half of it. A lock file (rzup's own) keeps two workers from
//! installing it at once. The download is the worker's only use of the network, and only before it
//! runs any requester's guest (see `confine` in main.rs).

use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};

/// The version risc0 3.2's risc0-groth16 asks for (`risc0/groth16/src/prove/component.rs` pins
/// 0.3.0: the 2026-12-01.1 setup of the GHSA-2hwm-f3w3-mqh4 `stark_verify` circuit; its witness graph
/// has sha256 9cb7521a5fcf7d52..., which risc0's `fast.rs` checks at load). risc0 3.1 used 0.2.0 and
/// 3.0 used 0.1.0, whose proving keys make proofs the 3.2 verifier rejects. 6.5 GB installed =
/// 6,485,376,977 bytes.
pub(crate) const VERSION: &str = "0.3.0";
/// The first 16 hex digits of that version's `stark_verify_graph.bin` sha256, which risc0's
/// `fast.rs` (`GRAPH_SHA256`) requires before it uses the graph: a log label here, not a check.
#[cfg_attr(not(feature = "metal"), allow(dead_code))]
pub(crate) const GRAPH_SHA256_PREFIX: &str = "9cb7521a5fcf7d52";
/// The archive of that version, as rzup's distribution manifest lists it
/// (`rzup/components/risc0-groth16/distribution_manifest.json`).
/// (rzup's signed manifest, 2026-12-16: 0.3.0 = this blob, 2,634,710,428 bytes; 0.2.0 was 173354ab...,
/// 0.1.0 4b4f2b2f...).
const ARCHIVE_SHA256: &str = "ad8fee543b31e26b98b4eafee99d0ff6ed94391ff4cf2e7e759f797a051c1417";
/// That archive's length, from the same manifest: the most a download may come to. The hash can
/// only be checked once the last byte is on disk, so without it a server could send bytes until
/// the disk is full.
const ARCHIVE_BYTES: u64 = 2_634_710_428;
/// Served from `artifacts.risczero.net`, rzup's current download host: the old S3 bucket
/// (risc0-artifacts.s3.us-west-2.amazonaws.com) now refuses anonymous reads (403). It is the same
/// blob (checked against ARCHIVE_SHA256 on 2026-12-16), and the hash is checked after every download.
const ARCHIVE_URL: &str = "https://artifacts.risczero.net/rzup/components/\
                           risc0-groth16/sha256/ad8fee543b31e26b98b4eafee99d0ff6ed94391ff4cf2e7e759f797a051c1417";
/// The files a complete install holds.
const FILES: [&str; 4] = [
    "stark_verify_graph.bin",
    "stark_verify_final.zkey",
    "fuzzed_msm_results.bin",
    "preprocessed_coeffs.bin",
];

/// Told a long step's name, and its bytes done and in all when known: `report(step, done, total)`.
pub type Progress<'a> = dyn FnMut(&str, Option<u64>, Option<u64>) + 'a;

/// Makes sure the component is where risc0 will look for it, installing it if it is not. What was
/// done, for the log. `report(step, done bytes, total bytes)` is told before each long step, and every
/// second during the download and the unpack.
pub fn ensure_installed(report: &mut Progress<'_>) -> Result<String> {
    if let Some(dir) = std::env::var_os("RISC0_GROTH16_DIR") {
        let dir = PathBuf::from(dir);
        ensure!(
            complete(&dir),
            "RISC0_GROTH16_DIR is {} and does not hold the risc0-groth16 component",
            dir.display()
        );
        return Ok(format!(
            "risc0-groth16 component in {} (RISC0_GROTH16_DIR)",
            dir.display()
        ));
    }
    let home = risc0_home()?;
    let dir = home
        .join("extensions")
        .join(format!("v{VERSION}-risc0-groth16"));
    if complete(&dir) {
        return Ok(format!("risc0-groth16 component in {}", dir.display()));
    }
    // A Low-integrity worker (Windows) cannot write rzup's home: the miner installs the component at
    // its own integrity first (`--install-artifacts`). Say so rather than fail inside the install.
    ensure!(
        !zkminer_prover_protocol::types::is_low_integrity_worker(),
        "the risc0-groth16 component is not installed in {}, and this worker runs at Low integrity, \
         which cannot install it: the miner installs it at Medium integrity before a Low worker's \
         warm-up (`{} {}`); its log says why that did not",
        dir.display(),
        std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "zkminer-prove-risc0".into()),
        zkminer_prover_protocol::types::INSTALL_ARTIFACTS_ARG,
    );
    // A worker that has run a requester's guest is confined, with no network and no write access
    // to rzup's home (`confine` in main.rs): say so rather than fail inside the install.
    ensure!(
        !crate::network_denied(),
        "the risc0-groth16 component is not installed in {}, and this worker cannot download it: \
         it has run a requester's guest, after which a worker has no network. A fresh worker \
         installs it in its warm-up",
        dir.display()
    );
    let tmp = home.join("tmp");
    fs::create_dir_all(&tmp).with_context(|| format!("cannot create {}", tmp.display()))?;
    let lock = open_lock_file(&tmp.join(format!(".risc0-groth16-{VERSION}.lock")))?;
    lock.lock()
        .context("cannot lock the risc0-groth16 install")?;
    if complete(&dir) {
        return Ok(format!(
            "risc0-groth16 component in {} (installed meanwhile)",
            dir.display()
        ));
    }
    // A worker that has run a requester's guest has no network (`confine` in main.rs): say so
    // rather than fail inside the download.
    ensure!(
        !crate::network_denied(),
        "the risc0-groth16 component is not installed in {}, and this worker cannot download it: \
         it has run a requester's guest, after which a worker has no network. A fresh worker \
         installs it in its warm-up",
        dir.display()
    );

    let start = Instant::now();
    tracing::info!(
        "installing the risc0-groth16 component (a 2.6 GB download, 6.5 GB installed) into {}",
        dir.display()
    );
    let archive = tmp.join(format!("risc0-groth16-{VERSION}.tar.xz"));
    let archive_bytes = AtomicU64::new(0);
    report(DOWNLOADING, Some(0), None);
    let part = archive.with_extension("xz.part");
    with_progress(
        report,
        || {
            let total = archive_bytes.load(Ordering::Relaxed);
            (
                DOWNLOADING,
                Some(size_on_disk(&part)),
                (total > 0).then_some(total),
            )
        },
        || download(&archive, &archive_bytes),
    )?;
    report(UNPACKING, Some(0), Some(UNPACKED_BYTES));
    let staging = tmp.join(format!("risc0-groth16-{VERSION}.{}", std::process::id()));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging)?;
    let unpacked = with_progress(
        report,
        || {
            (
                UNPACKING,
                Some(size_on_disk(&staging)),
                Some(UNPACKED_BYTES),
            )
        },
        || {
            File::open(&archive)
                .map(BufReader::new)
                .map(liblzma::bufread::XzDecoder::new_parallel)
                .map(tar::Archive::new)
                .and_then(|mut a| a.unpack(&staging))
        },
    );
    let _ = fs::remove_file(&archive);
    let moved = unpacked
        .with_context(|| {
            format!(
                "cannot unpack the risc0-groth16 archive into {}",
                staging.display()
            )
        })
        .and_then(|()| move_into_place(&staging, &dir));
    if moved.is_err() {
        // Up to 6.5 GB, named by this process: no later install would find it to remove, and a
        // failure here is most often a full disk.
        let _ = fs::remove_dir_all(&staging);
    }
    moved?;
    Ok(format!(
        "installed the risc0-groth16 component in {} in {:.0} s",
        dir.display(),
        start.elapsed().as_secs_f64()
    ))
}

/// Moves the unpacked component `staging` to `dir`, where risc0 looks for it, once it holds every
/// file.
fn move_into_place(staging: &Path, dir: &Path) -> Result<()> {
    ensure!(
        complete(staging),
        "the risc0-groth16 archive does not hold {}",
        FILES.join(", ")
    );
    fs::create_dir_all(dir.parent().expect("a component directory has a parent"))?;
    if dir.exists() {
        fs::remove_dir_all(dir).with_context(|| format!("cannot replace {}", dir.display()))?;
    }
    fs::rename(staging, dir).with_context(|| format!("cannot move it to {}", dir.display()))
}

/// Whether the component is already complete where [ensure_installed] would look for it, without
/// installing anything. The Metal worker starts its witness-graph preload only then (`metal_host`,
/// M7): risc0 caches a failed graph load for the life of the process, so a preload that raced the
/// install would fail every later wrap.
#[cfg_attr(not(feature = "metal"), allow(dead_code))]
pub fn installed() -> bool {
    match std::env::var_os("RISC0_GROTH16_DIR") {
        Some(dir) => complete(Path::new(&dir)),
        None => risc0_home().is_ok_and(|home| {
            complete(
                &home
                    .join("extensions")
                    .join(format!("v{VERSION}-risc0-groth16")),
            )
        }),
    }
}

/// Where the component is when it is complete (`RISC0_GROTH16_DIR`, else rzup's install), without
/// installing anything.
#[cfg_attr(not(feature = "metal"), allow(dead_code))]
pub fn dir() -> Option<PathBuf> {
    let dir = match std::env::var_os("RISC0_GROTH16_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => risc0_home()
            .ok()?
            .join("extensions")
            .join(format!("v{VERSION}-risc0-groth16")),
    };
    complete(&dir).then_some(dir)
}

/// Whether `dir` holds every file of the component.
fn complete(dir: &Path) -> bool {
    FILES
        .iter()
        .all(|f| fs::metadata(dir.join(f)).is_ok_and(|m| m.is_file() && m.len() > 0))
}

/// rzup's home: `$RISC0_HOME`, else `~/.risc0`.
fn risc0_home() -> Result<PathBuf> {
    if let Some(home) = std::env::var_os("RISC0_HOME") {
        return Ok(home.into());
    }
    dirs::home_dir()
        .map(|h| h.join(".risc0"))
        .context("cannot locate the risc0-groth16 component: no home directory")
}

/// Downloads the archive to `to`: exactly its pinned length ([`ARCHIVE_BYTES`]) with its pinned
/// SHA-256, or nothing. A server that announces another length is not asked for the body, one that
/// sends more is cut off at the first byte past it, and whatever fails, no partial file stays.
/// `total` is set to the archive's size.
fn download(to: &Path, total: &AtomicU64) -> Result<()> {
    let client = reqwest::blocking::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(30))
        .timeout(None)
        .build()?;
    let mut response = client
        .get(ARCHIVE_URL)
        .send()
        .and_then(reqwest::blocking::Response::error_for_status)
        .with_context(|| format!("cannot download {ARCHIVE_URL}"))?;
    if let Some(bytes) = response.content_length() {
        ensure!(
            bytes == ARCHIVE_BYTES,
            "{ARCHIVE_URL} announces {bytes} bytes, not the risc0-groth16 archive's \
             {ARCHIVE_BYTES}: not downloaded"
        );
    }
    total.store(ARCHIVE_BYTES, Ordering::Relaxed);
    let part = to.with_extension("xz.part");
    write_part(&part, |out| {
        copy_archive(&mut response, out, ARCHIVE_BYTES, ARCHIVE_SHA256)
    })?;
    if let Err(e) = fs::rename(&part, to) {
        let _ = fs::remove_file(&part);
        return Err(e).with_context(|| format!("cannot move the archive to {}", to.display()));
    }
    Ok(())
}

/// Creates the file `part`, runs `fill` on it and syncs it; removes it again if any of that fails.
/// A partial archive is of no use (a download starts over), and a write that fails is most often a
/// full disk, which the partial file would keep full.
fn write_part(part: &Path, fill: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
    let mut out = File::create(part).with_context(|| format!("cannot write {}", part.display()))?;
    let filled = fill(&mut out).and_then(|()| {
        out.sync_all()
            .with_context(|| format!("cannot write {}", part.display()))
    });
    // Closed first: Windows does not remove an open file.
    drop(out);
    if filled.is_err() {
        let _ = fs::remove_file(part);
    }
    filled
}

/// Copies `body` to `out`. The body must be exactly `expect_bytes` long with SHA-256
/// `expect_sha256`; reading stops at the first byte past `expect_bytes`, which is never written.
fn copy_archive(
    body: &mut impl Read,
    out: &mut impl Write,
    expect_bytes: u64,
    expect_sha256: &str,
) -> Result<()> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0u64;
    loop {
        // One byte more than is still expected: enough to tell a longer body, at its first byte.
        let room = (expect_bytes - total)
            .saturating_add(1)
            .min(buf.len() as u64) as usize;
        let n = match body.read(&mut buf[..room]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).context("the risc0-groth16 download was cut short"),
        };
        ensure!(
            total + n as u64 <= expect_bytes,
            "the risc0-groth16 download is longer than the archive's {expect_bytes} bytes: \
             stopped, and nothing of it is kept"
        );
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])
            .context("cannot write the risc0-groth16 archive")?;
        total += n as u64;
    }
    ensure!(
        total == expect_bytes,
        "the risc0-groth16 download ended after {total} of the archive's {expect_bytes} bytes"
    );
    let got = hex(&hasher.finalize());
    ensure!(
        got == expect_sha256,
        "the risc0-groth16 archive ({total} bytes) has SHA-256 {got}, not {expect_sha256}"
    );
    Ok(())
}

const DOWNLOADING: &str = "Downloading the Groth16 files (first run)";
const UNPACKING: &str = "Unpacking the Groth16 files (first run)";
/// What the pinned component unpacks to, for the unpack's progress bar.
const UNPACKED_BYTES: u64 = 5_812_781_917;
/// How often a long step's progress is reported.
const PROGRESS_EVERY: Duration = Duration::from_secs(1);

/// Runs `step` on a thread of its own, passing `report` what `measure` says every second: the step
/// and its bytes so far. For a download or an unpack whose library reports nothing itself.
fn with_progress<T: Send>(
    report: &mut Progress<'_>,
    measure: impl Fn() -> (&'static str, Option<u64>, Option<u64>),
    step: impl FnOnce() -> T + Send,
) -> T {
    std::thread::scope(|scope| {
        let running = scope.spawn(step);
        let mut reported = Instant::now();
        while !running.is_finished() {
            std::thread::sleep(Duration::from_millis(250));
            if reported.elapsed() >= PROGRESS_EVERY {
                reported = Instant::now();
                let (status, done, total) = measure();
                report(status, done, total);
            }
        }
        running
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// Bytes in `path`, a file or a directory tree; what cannot be read counts as nothing.
fn size_on_disk(path: &Path) -> u64 {
    let Ok(meta) = fs::metadata(path) else {
        return 0;
    };
    if !meta.is_dir() {
        return meta.len();
    }
    fs::read_dir(path)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| size_on_disk(&entry.path()))
        .sum()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The install lock file, readable by its owner only: `flock` needs no write access, so a lock file
/// another account can open is one it can hold, and every warm-up here would wait on it (on a Mac,
/// where every account shares the `staff` group and `~/.risc0` is 0755). An older 0644 one is
/// narrowed too.
fn open_lock_file(path: &std::path::Path) -> Result<File> {
    let mut options = fs::OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        options.mode(0o600);
        let file = options
            .open(path)
            .with_context(|| format!("cannot open {}", path.display()))?;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        options
            .open(path)
            .with_context(|| format!("cannot open {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_component_dir_is_complete_only_with_every_file() {
        let dir = std::env::temp_dir().join(format!("zkminer-groth16-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert!(!complete(&dir));
        for (i, f) in FILES.iter().enumerate() {
            fs::write(dir.join(f), if i == 0 { &b""[..] } else { &b"x"[..] }).unwrap();
        }
        assert!(!complete(&dir), "an empty file is an install cut short");
        fs::write(dir.join(FILES[0]), b"x").unwrap();
        assert!(complete(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    /// The component risc0 3.2 resolves (0.3.0, GHSA-2hwm-f3w3-mqh4), not 3.1's (0.2.0) or 3.0's.
    #[test]
    fn the_pinned_version_is_risc0_3_2s() {
        assert_eq!(VERSION, "0.3.0");
        assert!(ARCHIVE_SHA256.starts_with("ad8fee54"));
        assert_eq!(GRAPH_SHA256_PREFIX, "9cb7521a5fcf7d52");
    }

    #[test]
    fn the_pinned_url_names_the_pinned_hash() {
        assert!(ARCHIVE_URL.ends_with(ARCHIVE_SHA256));
        assert!(!ARCHIVE_URL.contains(char::is_whitespace));
    }

    /// A reader that counts the bytes read from it.
    struct Counted<R>(R, u64);

    impl<R: Read> Read for Counted<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.0.read(buf)?;
            self.1 += n as u64;
            Ok(n)
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        hex(&Sha256::digest(bytes))
    }

    fn part_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zkminer-groth16-part-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("archive.tar.xz.part")
    }

    /// The archive's length is pinned with its hash. A body that goes on past it (a server that
    /// never ends its answer would otherwise fill the disk before any hash is checked) is cut off
    /// at the first byte too many, and nothing of it stays on disk.
    #[test]
    fn a_body_longer_than_the_archive_is_cut_off_and_not_kept() {
        // Longer than one read buffer, and not a multiple of it.
        let expect = (3 << 20) + 5;
        let part = part_path("long");
        let mut endless = Counted(io::repeat(7), 0);
        let err =
            write_part(&part, |out| copy_archive(&mut endless, out, expect, "00")).unwrap_err();
        assert!(format!("{err:#}").contains("longer than"), "{err:#}");
        assert_eq!(
            endless.1,
            expect + 1,
            "read one byte past the pinned length"
        );
        assert!(!part.exists(), "the partial file is removed");
        // Nothing past the pinned length is ever written, whatever the writer.
        let mut written = Vec::new();
        let mut endless = Counted(io::repeat(7), 0);
        assert!(copy_archive(&mut endless, &mut written, expect, "00").is_err());
        assert!(written.len() as u64 <= expect, "{}", written.len());
        let _ = fs::remove_dir_all(part.parent().unwrap());
    }

    /// Exactly the pinned bytes are kept; a body that ends early, or has another hash, is not.
    #[test]
    fn only_the_pinned_bytes_are_kept() {
        let bytes: Vec<u8> = (0..(1u32 << 20) + 77).map(|i| (i % 251) as u8).collect();
        let (len, sha) = (bytes.len() as u64, sha256_hex(&bytes));
        let part = part_path("exact");
        write_part(&part, |out| copy_archive(&mut &bytes[..], out, len, &sha)).unwrap();
        assert_eq!(fs::read(&part).unwrap(), bytes);

        let short = write_part(&part, |out| {
            copy_archive(&mut &bytes[..bytes.len() - 1], out, len, &sha)
        })
        .unwrap_err();
        assert!(format!("{short:#}").contains("ended after"), "{short:#}");
        assert!(!part.exists());

        let other = write_part(&part, |out| {
            copy_archive(&mut &bytes[..], out, len, &sha256_hex(b"another archive"))
        })
        .unwrap_err();
        assert!(format!("{other:#}").contains("has SHA-256"), "{other:#}");
        assert!(!part.exists());
        let _ = fs::remove_dir_all(part.parent().unwrap());
    }

    /// A write that fails (a full disk) leaves no partial file behind, and neither does a read
    /// that fails part-way.
    #[test]
    fn a_failed_write_or_read_leaves_no_partial_file() {
        struct Full(usize);
        impl Write for Full {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.0 < buf.len() {
                    return Err(io::Error::other("no space left on device"));
                }
                self.0 -= buf.len();
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let bytes = vec![1u8; 3 << 20];
        let sha = sha256_hex(&bytes);
        let err = copy_archive(&mut &bytes[..], &mut Full(1 << 20), 3 << 20, &sha).unwrap_err();
        assert!(format!("{err:#}").contains("no space left"), "{err:#}");

        let part = part_path("failed");
        let err = write_part(&part, |out| {
            out.write_all(b"half an archive")?;
            copy_archive(&mut &bytes[..], &mut Full(1 << 20), 3 << 20, &sha)
        })
        .unwrap_err();
        assert!(format!("{err:#}").contains("cannot write"), "{err:#}");
        assert!(!part.exists(), "the partial file is removed");

        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("connection reset"))
            }
        }
        let mut body = (&bytes[..1 << 20]).chain(Broken);
        let err = write_part(&part, |out| copy_archive(&mut body, out, 3 << 20, &sha)).unwrap_err();
        assert!(format!("{err:#}").contains("cut short"), "{err:#}");
        assert!(!part.exists());
        let _ = fs::remove_dir_all(part.parent().unwrap());
    }

    /// The pinned length is the one rzup's manifest lists for the pinned archive.
    #[test]
    fn the_pinned_length_is_the_archives() {
        assert_eq!(ARCHIVE_BYTES, 2_634_710_428);
    }
}
