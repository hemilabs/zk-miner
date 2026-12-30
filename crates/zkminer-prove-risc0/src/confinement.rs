//! Workers that run requester guests are confined (`zkminer_witness_sandbox::confine`).
//!
//! The first command that runs a guest or uses the GPU (`Execute`, `Prove`, `ProgramId`,
//! `Benchmark`, `CalibrateSegmentLimit`, the Intel warm-up's proof, `--benchmark`) first confines
//! this process, every thread it has and everything it starts, for the rest of its life ([`confine`]):
//!
//! - no socket of any kind, Unix ones included (the CUDA driver's own listener, which it opens at
//!   `cuInit`, is opened first and can accept nothing);
//! - read access to the system's files, to what a release ships beside this binary (the workers,
//!   `zkminer-rocm/`, `zkminer-intel/`, shared libraries: never its directory as a whole, which
//!   beside the miner is the one that holds the key), to `LD_LIBRARY_PATH`, the
//!   `risc0-groth16` component (`RISC0_HOME`, `RISC0_GROTH16_DIR`) and, for CUDA, the driver's JIT
//!   cache; write access to a private temporary directory (`TMPDIR`, made at startup by [`prepare`]),
//!   to its own proofs' segment directory (`crate::segments`: its witness proofs' segments go inside
//!   it too, and no other worker's directory is within its reach) and to the GPU caches the build needs
//!   (CUDA: risc0's Groth16 cache; Intel: the SYCL and compute-runtime kernel caches); the GPU
//!   device nodes. Nothing else of the home directory;
//! - no signal to, or `/proc` access to, the miner or another worker.
//!
//! The one-time setup that needs the network (the `risc0-groth16` component's download in
//! `Warmup`) runs before; a `Warmup` after refuses rather than download, and the miner runs it on a
//! fresh worker. Where the Groth16 wrap needs Docker (the CPU build, or Intel with
//! `RISC0_GROTH16_INTEL_PROVER=docker`), a helper process started before the confinement does it
//! (`groth16_wrap`): it never runs a guest, and accepts from the worker only a strictly checked
//! prover input, which the worker makes from its seal.
//!
//! An error means no guest may run: the caller answers the command with it.

#[cfg(target_os = "linux")]
mod imp {
    use std::path::PathBuf;
    use std::sync::OnceLock;

    use zkminer_witness_sandbox::confine::{self, Confinement, Rights, Sockets};

    /// The private temporary directory [`prepare`] made.
    static TMPDIR: OnceLock<PathBuf> = OnceLock::new();
    /// The temporary directory before [`prepare`] pointed `TMPDIR` at the private one.
    static ORIGINAL_TMPDIR: OnceLock<PathBuf> = OnceLock::new();
    /// `--benchmark`'s receipt directory (`ZKMINER_BENCH_RECEIPT_DIR`), writable once confined.
    static BENCHMARK_RECEIPT_DIR: OnceLock<PathBuf> = OnceLock::new();

    /// Before [`confine`], in `--benchmark` mode only: lets the confined worker write the benchmark's
    /// Groth16 receipts to `ZKMINER_BENCH_RECEIPT_DIR` when it is set (made now: once confined it
    /// could not make it). Without this the confinement refuses the write, so the test aid wrote
    /// nothing on Linux. A worker the miner drives never calls it.
    pub fn allow_benchmark_receipt_dir() {
        if let Some(dir) = std::env::var_os("ZKMINER_BENCH_RECEIPT_DIR").filter(|d| !d.is_empty()) {
            let dir = PathBuf::from(dir);
            let _ = std::fs::create_dir_all(&dir);
            let _ = BENCHMARK_RECEIPT_DIR.set(dir);
        }
    }

    /// The temporary directory this process was started with: outside every path the confined
    /// worker may write (the Docker Groth16 helper works there).
    pub fn original_tmpdir() -> PathBuf {
        ORIGINAL_TMPDIR
            .get()
            .cloned()
            .unwrap_or_else(std::env::temp_dir)
    }

    /// At startup, while the process has one thread: a private temporary directory, which `TMPDIR`
    /// then names for everything in this process (risc0's Groth16 work directories, SYCL's).
    pub fn prepare() {
        let _ = ORIGINAL_TMPDIR.set(std::env::temp_dir());
        match confine::private_tmpdir("risc0") {
            Ok(dir) => {
                // SAFETY: called from `main` before any thread exists.
                unsafe { std::env::set_var("TMPDIR", &dir) };
                let _ = TMPDIR.set(dir);
            }
            // Before logging is set up.
            Err(e) => eprintln!(
                "cannot make a private temporary directory ({e}); this worker will refuse to run \
                 guests"
            ),
        }
    }

    pub fn is_confined() -> bool {
        confine::is_active()
    }

    pub fn confine() -> Result<(), String> {
        if confine::report().is_some() {
            // Confined already: the sockets and the filesystems within reach, again.
            return confine::recheck().map_err(|e| e.to_string());
        }
        let tmp = TMPDIR
            .get()
            .ok_or("no private temporary directory to confine this worker to")?;
        crate::groth16_wrap::start_helper_if_needed()?;
        pre_init_gpu();
        let c = policy(tmp)?;
        let report = confine::confine_all_threads(&c).map_err(|e| e.to_string())?;
        tracing::info!("worker confined: {report}");
        Ok(())
    }

    /// Why [`confine`] would refuse, judged before any guest is sent (at the handshake): no
    /// private temporary directory, or a directory the confined worker would write that is a place
    /// no worker may write in (a default cache below a refused home, say). Neither changes while
    /// the worker lives, so it declines its handshake rather than refuse every guest it is sent:
    /// the miner then holds the jobs it has claimed for this backend instead of spending their
    /// attempts on a worker that cannot run them. `None` once confined.
    pub fn refusal() -> Option<String> {
        if confine::report().is_some() {
            return None;
        }
        let Some(tmp) = TMPDIR.get() else {
            return Some("no private temporary directory to confine this worker to".to_string());
        };
        policy(tmp).err()
    }

    fn home() -> Option<PathBuf> {
        dirs::home_dir()
    }

    /// `$XDG_CACHE_HOME`, else `~/.cache`.
    fn cache_home() -> Option<PathBuf> {
        std::env::var_os("XDG_CACHE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| home().map(|h| h.join(".cache")))
    }

    /// `dir` for the confined worker to write in, unless it is a place no worker may write in
    /// (`confine::writable_dir_refusal`: the miner's own directory, one programs or libraries are
    /// loaded from, a shared temporary directory, or one that holds such): then the reason, and
    /// this worker runs no guest. A rule is for everything below its path, whatever the variable
    /// or setting that named the directory was meant for.
    fn allow_write(c: &mut Confinement, dir: impl Into<PathBuf>) -> Result<(), String> {
        let dir = dir.into();
        if let Some(why) = confine::writable_dir_refusal(&dir) {
            return Err(why);
        }
        c.allow(dir, Rights::WRITE);
        Ok(())
    }

    /// A cache directory the confined worker writes ([`allow_write`]): made now (once confined it
    /// could not make it), unless it is refused.
    fn writable_cache(c: &mut Confinement, dir: PathBuf) -> Result<(), String> {
        if let Some(why) = confine::writable_dir_refusal(&dir) {
            return Err(why);
        }
        let _ = std::fs::create_dir_all(&dir);
        c.allow(dir, Rights::WRITE);
        Ok(())
    }

    fn policy(tmp: &std::path::Path) -> Result<Confinement, String> {
        let mut c = Confinement::with_system(Sockets::None);
        // Of its own directory only what a release ships beside a worker (the GPU runtimes it
        // loads from there), and no library directory that would hand over the rest: installed
        // beside the miner, that directory holds the key file, the config and the lock journal.
        c.allow_own_dir();
        c.allow_library_dirs();
        c.allow(tmp, Rights::WRITE);
        // Its proofs' segment files (segments.rs), made at startup.
        if let Some(dir) = crate::segments::dir() {
            allow_write(&mut c, dir)?;
        }
        // `--benchmark`'s receipts, when asked for (`allow_benchmark_receipt_dir`).
        if let Some(dir) = BENCHMARK_RECEIPT_DIR.get() {
            allow_write(&mut c, dir)?;
        }
        // The risc0-groth16 component: rzup's home and the component itself.
        match std::env::var_os("RISC0_HOME") {
            Some(h) => {
                c.allow(PathBuf::from(h), Rights::READ);
            }
            None => {
                if let Some(h) = home() {
                    c.allow(h.join(".risc0"), Rights::READ);
                }
            }
        }
        if let Some(dir) = std::env::var_os("RISC0_GROTH16_DIR") {
            c.allow(PathBuf::from(dir), Rights::READ);
        }
        // Witness proofs: `W` from the retention store. Their segments go to a directory inside
        // this worker's own segment directory, granted above (`crate::witness`), never to the
        // miner's segment directory as a whole (`WITNESS_SEGMENT_DIR_ENV`): every worker's
        // directory is below that one, and a grant is for everything below its path, so one
        // worker could read, spoil or remove the segments of every other worker's proof.
        if let Some(dir) = witness_read_dir() {
            c.allow(dir, Rights::READ);
        }
        if cfg!(any(feature = "cuda", feature = "rocm", feature = "intel")) {
            c.allow_gpu_devices();
        }
        if cfg!(feature = "rocm") {
            // ROCm starts its threads with a CPU set, which glibc applies by thread id.
            c.allow_thread_affinity();
        }
        if cfg!(feature = "cuda") {
            // The driver's JIT cache: read only. This build carries code for its cards, so nothing
            // is compiled; a write that fails is only not cached.
            match std::env::var_os("CUDA_CACHE_PATH") {
                Some(p) => {
                    c.allow(PathBuf::from(p), Rights::READ);
                }
                None => {
                    if let Some(h) = home() {
                        c.allow(h.join(".nv"), Rights::READ);
                    }
                }
            }
            // risc0's Groth16 prover keeps its derived data here (kernels/cuda/disk_cache.cuh).
            if let Some(dir) = std::env::var_os("RISC0_G16_CACHE_DIR")
                .map(PathBuf::from)
                .or_else(|| cache_home().map(|c| c.join("risc0-groth16")))
            {
                writable_cache(&mut c, dir)?;
            }
        }
        if cfg!(feature = "intel") {
            // SYCL and the compute runtime compile kernels on first use and cache them; the
            // warm-up fills these (see `warm_up`).
            for (var, name) in [
                ("SYCL_CACHE_DIR", "libsycl_cache"),
                ("NEO_CACHE_DIR", "neo_compiler_cache"),
            ] {
                if let Some(dir) = std::env::var_os(var)
                    .map(PathBuf::from)
                    .or_else(|| cache_home().map(|c| c.join(name)))
                {
                    writable_cache(&mut c, dir)?;
                }
            }
        }
        Ok(c)
    }

    /// The retention store a witness proof reads its input from, when the miner named one.
    fn witness_read_dir() -> Option<PathBuf> {
        std::env::var_os(zkminer_prover_protocol::types::WITNESS_READ_DIR_ENV)
            .filter(|d| !d.is_empty())
            .map(PathBuf::from)
    }

    /// The CUDA driver opens a Unix socket of its own at initialisation (a listener for sharing
    /// unified memory), which a process without sockets could not: initialise it first. Once it is
    /// up, nothing in it needs a new socket (contexts, streams, resets alike).
    fn pre_init_gpu() {
        #[cfg(feature = "cuda")]
        {
            // SAFETY: dlopen/dlsym with NUL-terminated names; cuInit takes a flags word.
            unsafe {
                let lib =
                    libc::dlopen(c"libcuda.so.1".as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL);
                if lib.is_null() {
                    tracing::warn!(
                        "no CUDA driver (libcuda.so.1) to initialise before confinement"
                    );
                    return;
                }
                let sym = libc::dlsym(lib, c"cuInit".as_ptr());
                if sym.is_null() {
                    return;
                }
                let cu_init: extern "C" fn(u32) -> i32 = std::mem::transmute(sym);
                let rc = cu_init(0);
                if rc != 0 {
                    tracing::warn!("cuInit failed before confinement: {rc}");
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// A directory named for this worker to write in is not granted where a write would reach
        /// what the miner runs or reads; a directory of its own is.
        #[test]
        fn a_directory_the_miner_runs_or_reads_from_is_not_given_for_writing() {
            let mut c = Confinement::new(Sockets::None);
            let own_dir = std::env::current_exe().unwrap();
            let own_dir = own_dir.parent().unwrap();
            for dir in [
                own_dir,
                "/".as_ref(),
                "/tmp".as_ref(),
                "/usr/lib/x".as_ref(),
            ] {
                let refused = allow_write(&mut c, dir);
                assert!(refused.is_err(), "{}", dir.display());
                assert!(writable_cache(&mut c, dir.to_path_buf()).is_err());
            }
            assert!(c.rules().is_empty());
            let own = std::env::temp_dir().join(format!("zkminer-r0-own-{}", std::process::id()));
            allow_write(&mut c, &own).unwrap();
            assert_eq!(c.rules().len(), 1);
        }

        /// The directory this worker is in is never granted, whole or for listing, and neither is
        /// one above it: only entries of it, and only those a release ships beside a worker. In
        /// `~/.zkminer`, beside the miner, the key file is then out of reach.
        #[test]
        fn the_workers_own_directory_is_not_granted() {
            let tmp =
                std::env::temp_dir().join(format!("zkminer-r0-policy-{}", std::process::id()));
            std::fs::create_dir_all(&tmp).unwrap();
            let exe = std::env::current_exe().unwrap();
            let dir = exe.parent().unwrap();
            let c = policy(&tmp).unwrap();
            assert!(c.rules().iter().any(|(p, _)| p == &exe));
            for (path, rights) in c.rules() {
                assert!(
                    !dir.starts_with(path),
                    "the rule on {} ({rights:?}) reaches this worker's directory",
                    path.display()
                );
                if path.parent() == Some(dir) && path != &exe {
                    let name = path.file_name().unwrap().to_string_lossy();
                    assert!(
                        !zkminer_witness_sandbox::reach::is_miner_state(&name),
                        "{name}"
                    );
                }
            }
            let _ = std::fs::remove_dir_all(&tmp);
        }
    }
}

#[cfg(target_os = "linux")]
pub use imp::{
    allow_benchmark_receipt_dir, confine, is_confined, original_tmpdir, prepare, refusal,
};

/// No confinement off Linux, so nothing to refuse.
#[cfg(not(target_os = "linux"))]
pub fn refusal() -> Option<String> {
    None
}

/// No confinement off Linux, so the receipt directory needs no grant.
#[cfg(not(target_os = "linux"))]
pub fn allow_benchmark_receipt_dir() {}

/// No Landlock or seccomp off Linux: nothing to confine with.
#[cfg(not(target_os = "linux"))]
pub fn confine() -> Result<(), String> {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn is_confined() -> bool {
    false
}

#[cfg(not(target_os = "linux"))]
pub fn prepare() {}

#[cfg(not(target_os = "linux"))]
pub fn original_tmpdir() -> std::path::PathBuf {
    std::env::temp_dir()
}
