//! Which of SP1's executors runs guests here.
//!
//! zk-miner runs SP1's portable executor on every platform: this workspace's `.cargo/config.toml`
//! selects it for every build (`SP1_USE_PORTABLE_EXECUTOR=1`), x86-64 Linux included, where SP1's own
//! default is its native x86-64 executor, and the release builds the `sp1-gpu-server`s it ships the
//! same way (Dockerfile.build). The choice is made when SP1 is compiled, so it is checked here, against
//! what was built: a worker built outside this workspace's configuration, or a server that is not one
//! of those builds (installed by hand, say), is refused at the handshake, with the reason, before it
//! runs a guest.

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
use std::{io::Read, path::Path};

/// Why this worker cannot run guests, if its own SP1 was built with the native executor (the guests it
/// measures run in this process).
pub(crate) fn check_worker() -> Result<(), String> {
    if sp1_core_executor::USES_NATIVE_X86_EXECUTOR {
        return Err(
            "this worker was built with SP1's native x86-64 executor, and zk-miner runs SP1's \
             portable one: build it in this workspace, whose .cargo/config.toml selects it \
             (SP1_USE_PORTABLE_EXECUTOR=1), or install a release's"
                .to_string(),
        );
    }
    Ok(())
}

/// What only a build with SP1's native x86-64 executor contains: the name of its translator
/// (sp1-core-executor's `minimal/arch/x86_64`) and the file name its runner is written to
/// (sp1-core-executor-runner's `lib.rs`). A build with the portable executor has neither, and both
/// stay in a stripped binary. Dockerfile.build checks the release's servers for the same two.
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
const NATIVE_EXECUTOR_MARKERS: [&[u8]; 2] = [b"MinimalTranspiler", b"sp1-native-runner"];

/// Why the server at `server` cannot be used, if it was built with SP1's native executor (it runs the
/// guest of every proof), or cannot be read to tell. Only x86-64 Linux has that executor; elsewhere
/// every build is portable.
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
pub(crate) fn check_server(server: &Path) -> Result<(), String> {
    let found = std::fs::File::open(server).and_then(native_marker_in);
    match found {
        Ok(None) => Ok(()),
        Ok(Some(marker)) => Err(format!(
            "{} was built with SP1's native x86-64 executor (it contains {:?}), and zk-miner runs \
             SP1's portable one: install the sp1-gpu-server shipped beside this worker, or build \
             one from the same hemilabs/sp1 commit with SP1_USE_PORTABLE_EXECUTOR=1",
            server.display(),
            String::from_utf8_lossy(marker)
        )),
        Err(e) => Err(format!(
            "cannot read {} to tell which of SP1's executors it was built with ({e})",
            server.display()
        )),
    }
}

/// The first of [`NATIVE_EXECUTOR_MARKERS`] found in `reader`, read in pieces (a server is several
/// hundred MB), each searched together with the end of the one before, so that a marker split across
/// two reads is found.
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
fn native_marker_in(mut reader: impl Read) -> std::io::Result<Option<&'static [u8]>> {
    const PIECE: usize = 8 << 20;
    let finders: Vec<_> = NATIVE_EXECUTOR_MARKERS
        .iter()
        .map(memchr::memmem::Finder::new)
        .collect();
    // Shorter than any marker, so no marker lies wholly in what is kept: each is found once.
    let shortest = NATIVE_EXECUTOR_MARKERS.iter().map(|m| m.len()).min();
    let keep = shortest.unwrap_or(1) - 1;
    let mut buf = vec![0u8; keep + PIECE];
    let mut kept = 0;
    loop {
        let n = match reader.read(&mut buf[kept..]) {
            Ok(0) => return Ok(None),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let end = kept + n;
        for (marker, finder) in NATIVE_EXECUTOR_MARKERS.iter().zip(&finders) {
            if finder.find(&buf[..end]).is_some() {
                return Ok(Some(marker));
            }
        }
        kept = keep.min(end);
        buf.copy_within(end - kept..end, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader that hands out at most `step` bytes per read, so a marker straddles reads.
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    struct Trickle<'a> {
        data: &'a [u8],
        step: usize,
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    impl Read for Trickle<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let n = self.step.min(out.len()).min(self.data.len());
            out[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    #[test]
    fn a_marker_is_found_wherever_the_reads_split_it() {
        for marker in NATIVE_EXECUTOR_MARKERS {
            for offset in [0usize, 1, 5, 4093, 4096] {
                let mut data = vec![b'x'; offset];
                data.extend_from_slice(marker);
                data.extend_from_slice(b"tail");
                for step in [1usize, 3, 7, 16, 17, 4096] {
                    let found = native_marker_in(Trickle { data: &data, step }).unwrap();
                    assert_eq!(found, Some(marker), "offset {offset}, step {step}");
                }
            }
        }
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    #[test]
    fn a_build_without_the_markers_passes() {
        // Each marker but its last byte, and the two run together: no whole marker.
        let mut data = Vec::new();
        for marker in NATIVE_EXECUTOR_MARKERS {
            data.extend_from_slice(&marker[..marker.len() - 1]);
            data.push(b' ');
        }
        for step in [1usize, 5, 1 << 20] {
            assert_eq!(
                native_marker_in(Trickle { data: &data, step }).unwrap(),
                None
            );
        }
        assert_eq!(native_marker_in(std::io::empty()).unwrap(), None);
    }

    /// This workspace's builds select the portable executor (`.cargo/config.toml`), so a test build of
    /// this worker passes its own check.
    #[test]
    fn this_build_runs_the_portable_executor() {
        assert_eq!(check_worker(), Ok(()));
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    #[test]
    fn a_server_with_a_marker_is_refused_and_an_unreadable_one_too() {
        let dir = crate::warmup::TestDir::new();
        let native = dir.path().join("native");
        let mut bytes = vec![0u8; 100];
        bytes.extend_from_slice(b"sp1-native-runner-bin-0123");
        std::fs::write(&native, &bytes).unwrap();
        let why = check_server(&native).unwrap_err();
        assert!(why.contains("native x86-64 executor"), "{why}");

        let portable = dir.path().join("portable");
        std::fs::write(&portable, b"\x7fELF ... sp1-gpu-server").unwrap();
        assert_eq!(check_server(&portable), Ok(()));

        let why = check_server(&dir.path().join("absent")).unwrap_err();
        assert!(why.contains("cannot read"), "{why}");
    }
}
