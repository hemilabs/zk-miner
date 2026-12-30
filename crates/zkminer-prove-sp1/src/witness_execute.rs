//! The one-shot sandboxed execute of an SP1 witness job (`--witness-execute`), the SP1 counterpart
//! of the risc0 CPU worker's (`zkminer-prove-risc0`'s `witness.rs`).
//!
//! # Contract (with `zkminer_prover::witness_exec::run_sp1_witness_execute`)
//! - fd 0: one [`Sp1WitnessExecuteRequest`] frame; fd 1: one [`Sp1WitnessExecuteResponse`] frame,
//!   written only on success; fd 2: logs (guest text included: never parsed); fd 3: `W`, a
//!   read-only regular file or a write-sealed memfd, read with `pread`.
//! - Exit 0, or a [`WitnessExecuteFailure`] code.
//! - **Linux.** The first thing the process does (after dropping its capabilities, which `main`
//!   does first of all) is [`zkminer_witness_sandbox::restrict_self`] with `Profile::ExecuteWorker`,
//!   while it has one thread: from then on it opens no file and keeps only its inherited fds.
//! - **Windows.** The same frames on inherited handles named on argv (after the mode argument, and
//!   [`WITNESS_EXECUTE_BUILD_ARG`] when given: `--handles REQUEST,RESPONSE,W`, or `--handles
//!   RESPONSE` for the build handshake); logs on the standard error handle. The miner applies the
//!   sandbox when it creates the process (`zkminer-witness-winsandbox`'s execute worker role), so
//!   the first thing this does is refuse to run unless its token is an AppContainer's. Its
//!   load-time imports are system DLLs only that need no win32k (the build links the C runtime in
//!   and delay-loads shell32 and ole32, which this mode never loads).
//! - With [`WITNESS_EXECUTE_BUILD_ARG`] after the mode argument: one [`WitnessExecuteBuild`] frame
//!   on fd 1, exit 0; no request, no `W`, no guest, under the same restriction.
//!
//! # The execution
//! As the measure path's (`run_execute_sp1`), so the cycles and public values are what it measures:
//! one stdin element (`prefix ‖ W`), SP1's default context (gas on) with the request's proof nonce,
//! [`witness_execute_opts`] (SP1's defaults, with the request's guest-memory limit: the prove
//! workers' `MEMORY_LIMIT`), [`SP1ExecutorConfig::default`], through
//! `sp1_prover::worker::execute_with_options` directly: no `CpuProver` (whose construction builds
//! a prover this mode never uses) and nothing read from `~/.sp1`. The options SP1 reads from the
//! environment are taken from an empty one: the launcher passes none, and this clears whatever was
//! inherited before reading them. The runtime is current-thread with at most four blocking threads
//! (the executor runs on one; the gas pass runs on the main thread). The pre-claim provability
//! check rides the execution, on a bounded pool of its own (rayon's, at most
//! `WITNESS_SP1_CHECK_THREADS_MAX` threads) and below the proofs' priority, so the process stays
//! within its cgroup's `pids.max` (and its job's thread bound on Windows).
//!
//! [`Sp1WitnessExecuteRequest`]: zkminer_prover_protocol::Sp1WitnessExecuteRequest
//! [`Sp1WitnessExecuteResponse`]: zkminer_prover_protocol::Sp1WitnessExecuteResponse
//! [`WitnessExecuteFailure`]: zkminer_prover_protocol::WitnessExecuteFailure
//! [`WITNESS_EXECUTE_BUILD_ARG`]: zkminer_prover_protocol::WITNESS_EXECUTE_BUILD_ARG
//! [`WitnessExecuteBuild`]: zkminer_prover_protocol::WitnessExecuteBuild
//! [`SP1CoreOpts::default`]: sp1_core_executor::SP1CoreOpts
//! [`SP1ExecutorConfig::default`]: sp1_prover::worker::SP1ExecutorConfig

/// The options an SP1 witness execution runs under, given SP1's guest-memory limit: the sandboxed
/// simulation's and the prove worker's execution before a witness proof (`run_witness_proof`)
/// both take them from here, so every guest the simulation accepts the re-execute accepts too (its
/// limit, the prove workers', is at least the simulation's). Every field SP1 would read
/// from the environment (`SP1CoreOpts::default`) is set to SP1's own default instead: an
/// operator's `GAS_TRACE_CHUNK_THRESHOLD` (the metered gas depends on the chunking), `SHARD_SIZE`
/// or `ELEMENT_THRESHOLD` in the prove worker's environment changes neither run. `memory_limit`
/// is the request's (`Sp1WitnessExecuteRequest::memory_limit`: the prove workers' `MEMORY_LIMIT`,
/// lowered to what the sandbox holds) or the prove worker's own `MEMORY_LIMIT`, and the gas
/// ring has SP1's default two slots, which the dispatcher also gives the prove workers.
pub(crate) fn witness_execute_opts(memory_limit: u64) -> sp1_core_executor::SP1CoreOpts {
    use sp1_core_executor as e;
    e::SP1CoreOpts {
        minimal_trace_chunk_threshold: e::MINIMAL_TRACE_CHUNK_THRESHOLD,
        minimal_trace_chunk_cycles: e::MINIMAL_TRACE_CHUNK_CYCLES,
        gas_trace_chunk_threshold: e::GAS_TRACE_CHUNK_THRESHOLD,
        trace_chunk_slots: e::DEFAULT_TRACE_CHUNK_SLOTS,
        gas_trace_chunk_slots: e::DEFAULT_GAS_TRACE_CHUNK_SLOTS,
        memory_limit,
        // `MAX_SHARD_SIZE` at the pinned commit (private there; not read by an execution).
        shard_size: 1 << 24,
        sharding_threshold: e::ShardingThreshold {
            element_threshold: e::ELEMENT_THRESHOLD,
            height_threshold: e::HEIGHT_THRESHOLD,
        },
        full_size_shards: e::DEFAULT_FULL_SIZE_SHARDS,
        // The rest reads no environment.
        ..e::SP1CoreOpts::default()
    }
}

/// `--witness-execute` on a platform without the mode: refuse, with the typed code.
#[cfg(not(any(target_os = "linux", windows)))]
pub(crate) fn execute_main() -> ! {
    eprintln!("this worker has no witness execute mode here: it runs on Linux and Windows");
    std::process::exit(zkminer_prover_protocol::WitnessExecuteFailure::Unsupported.code())
}

#[cfg(any(target_os = "linux", windows))]
pub(crate) use execute::execute_main;

#[cfg(any(target_os = "linux", windows))]
mod execute {
    use std::fs::File;
    use std::io::{BufWriter, Read, Write};
    #[cfg(target_os = "linux")]
    use std::os::fd::{AsRawFd, FromRawFd};
    #[cfg(target_os = "linux")]
    use std::os::unix::fs::FileExt;
    #[cfg(windows)]
    use std::os::windows::fs::FileExt;
    #[cfg(windows)]
    use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
    use std::sync::Arc;

    use sha2::{Digest as _, Sha256};
    #[cfg(windows)]
    use zkminer_prover_protocol::WITNESS_EXECUTE_HANDLES_ARG;
    #[cfg(target_os = "linux")]
    use zkminer_prover_protocol::WITNESS_EXECUTE_W_FD;
    use zkminer_prover_protocol::{
        read_message, write_message, Sp1WitnessExecuteRequest, Sp1WitnessExecuteResponse,
        WitnessExecuteBuild, WitnessExecuteFailure as Failure, EXECUTE_JOURNAL_MAX_BYTES,
        WITNESS_EXECUTE_BUILD_ARG,
    };

    /// The journal-prefix marker's prefix: `abi.encode(jobId, prover)`.
    const PREFIX_BYTES: usize = 64;

    /// The blocking threads the runtime may start: the executor needs one, deferred-proof checks
    /// another; the rest is slack within the cgroup's `pids.max`.
    const MAX_BLOCKING_THREADS: usize = 4;

    /// The pre-claim check's threads in this mode: every logical CPU up to
    /// [`zkminer_prover_protocol::WITNESS_SP1_CHECK_THREADS_MAX`], which the sandbox's thread bound
    /// leaves room for.
    fn check_threads() -> usize {
        std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .clamp(1, zkminer_prover_protocol::WITNESS_SP1_CHECK_THREADS_MAX)
    }

    /// CPU-seconds and memory the check's precompile layer may spend in this mode: inside the
    /// sandbox's memory cap, beside the guest. Past its event cap the layer stops, and the job is
    /// not refused for it (the executor's notes still cover every event).
    const PRECOMPILE_CHECK_CPU_SECS: u32 = 300;
    const PRECOMPILE_CHECK_BYTES: u64 = 4 << 30;

    /// The variables SP1 reads its execution options from (`SP1CoreOpts::default`,
    /// `SP1ExecutorConfig::default`, the portable executor's tracing) at the pinned commit. Cleared
    /// before they are read, so the execution runs with SP1's defaults, as the measure path does
    /// under the miner's environment, whatever this process inherited.
    const SP1_OPTION_VARS: [&str; 15] = [
        "MINIMAL_TRACE_CHUNK_THRESHOLD",
        "MINIMAL_TRACE_CHUNK_CYCLES",
        "GAS_TRACE_CHUNK_THRESHOLD",
        "TRACE_CHUNK_SLOTS",
        "GAS_TRACE_CHUNK_SLOTS",
        "MEMORY_LIMIT",
        "SHARD_SIZE",
        "ELEMENT_THRESHOLD",
        "HEIGHT_THRESHOLD",
        "FULL_SIZE_SHARDS",
        "SP1_WORKER_NUMBER_OF_GAS_EXECUTORS",
        "SP1_WORKER_GAS_EXECUTOR_BUFFER_SIZE",
        "TRACE_FILE",
        "TRACE_SAMPLE_RATE",
        "DUMP_ELF_OUTPUT",
    ];

    /// How `W` is named in logs.
    #[cfg(target_os = "linux")]
    const W_NAME: &str = "fd 3";
    #[cfg(windows)]
    const W_NAME: &str = "the W handle";

    #[cfg(target_os = "linux")]
    pub(crate) fn execute_main() -> ! {
        // 1. The sandbox, while this is still the only thread: Landlock with no filesystem rights,
        //    the execute worker's seccomp denylist (no open, socket, exec or fork), no new
        //    privileges, not dumpable, no core. Nothing is read before it.
        if let Err(e) =
            zkminer_witness_sandbox::restrict_self(&zkminer_witness_sandbox::Profile::ExecuteWorker)
        {
            let _ = writeln!(
                std::io::stderr(),
                "witness execute: the sandbox could not be applied: {e}"
            );
            std::process::exit(Failure::Sandbox.code());
        }
        // 2. The response goes out on a copy of fd 1, and fd 1 itself becomes fd 2: SP1 prints a
        //    guest's stdout to this process's, and no guest byte may reach the response. `dup` and
        //    `dup2` open nothing.
        let response = match super::super::dup_cloexec(1).and_then(|fd| {
            // SAFETY: `fd` was just duplicated and is owned by nothing else.
            let file = unsafe { File::from_raw_fd(fd) };
            // SAFETY: plain dup2 on two open descriptors.
            if unsafe { libc::dup2(2, 1) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(file)
        }) {
            Ok(f) => f,
            Err(e) => {
                let _ = writeln!(std::io::stderr(), "witness execute: fd 1: {e}");
                std::process::exit(Failure::Internal.code());
            }
        };
        // 3. Logs to fd 2.
        init_logging();
        // 4. A build with SP1's native executor cannot run a guest here (its runner opens shm files
        //    and execs itself, which the sandbox denies): fail the build handshake and every
        //    execution as this worker's, so it is never served and never blamed on a guest.
        refuse_native_executor();
        if std::env::args_os().nth(2).as_deref()
            == Some(std::ffi::OsStr::new(WITNESS_EXECUTE_BUILD_ARG))
        {
            std::process::exit(answer_build(response));
        }
        // SAFETY: fd 3 is ours by the launcher's contract; nothing else in this process uses it.
        let open_w = || unsafe { File::from_raw_fd(WITNESS_EXECUTE_W_FD) };
        std::process::exit(serve(std::io::stdin().lock(), response, open_w))
    }

    /// Windows: the sandbox is the miner's, applied before this process's first instruction; this
    /// only checks it is there, then takes its channels from argv.
    #[cfg(windows)]
    pub(crate) fn execute_main() -> ! {
        // 1. Inside an AppContainer, or nothing at all is read.
        if !zkminer_witness_winsandbox::in_app_container() {
            let _ = writeln!(
                std::io::stderr(),
                "witness execute: not inside the execute worker's AppContainer; refusing to run"
            );
            std::process::exit(Failure::Sandbox.code());
        }
        // And in the job the launcher made for it: a memory cap, and no process beside it.
        if let Err(why) = zkminer_witness_winsandbox::in_confining_job() {
            let _ = writeln!(
                std::io::stderr(),
                "witness execute: not confined by the execute worker's job ({why}); refusing to run"
            );
            std::process::exit(Failure::Sandbox.code());
        }
        // 2. The channels: `[--build] --handles LIST` after the mode argument.
        let args: Vec<String> = std::env::args_os()
            .skip(2)
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let build_mode = args.first().map(String::as_str) == Some(WITNESS_EXECUTE_BUILD_ARG);
        let count = if build_mode { 1 } else { 3 };
        let rest = if build_mode { &args[1..] } else { &args[..] };
        let Some(handles) = split_handles(rest, count) else {
            let _ = writeln!(
                std::io::stderr(),
                "witness execute: expected {WITNESS_EXECUTE_HANDLES_ARG} with {count} handle values"
            );
            std::process::exit(Failure::BadRequest.code());
        };
        // 3. What a guest writes to its stdout goes to the log (SP1 prints it to this process's
        //    standard output, which is none), never to the response, which is a handle of its own.
        guest_stdout_to_stderr();
        // 4. Logs to the standard error handle.
        init_logging();
        refuse_native_executor();
        // SAFETY: each value is a handle the miner passed to this process for this purpose only,
        // taken once.
        let take = |v: usize| unsafe { File::from_raw_handle(v as RawHandle) };
        if build_mode {
            std::process::exit(answer_build(take(handles[0])));
        }
        let (request, response, w) = (take(handles[0]), take(handles[1]), handles[2]);
        std::process::exit(serve(request, response, move || take(w)))
    }

    /// Exits with [`Failure::Unsupported`] when this binary's SP1 was built with the native x86-64
    /// executor ([`crate::executor_build::check_worker`], as the prove worker's handshake checks).
    fn refuse_native_executor() {
        if let Err(why) = crate::executor_build::check_worker() {
            let _ = writeln!(std::io::stderr(), "witness execute: {why}");
            std::process::exit(Failure::Unsupported.code());
        }
    }

    /// `--handles A,B,…` with exactly `count` non-zero decimal values, and nothing after it.
    #[cfg(windows)]
    pub(super) fn split_handles(args: &[String], count: usize) -> Option<Vec<usize>> {
        if args.len() != 2 || args[0] != WITNESS_EXECUTE_HANDLES_ARG {
            return None;
        }
        let values: Vec<usize> = args[1]
            .split(',')
            .map(|v| v.parse().ok().filter(|&v| v != 0))
            .collect::<Option<_>>()?;
        (values.len() == count).then_some(values)
    }

    /// Points the process's standard output (the OS handle Rust's `stdout` writes through, and the C
    /// runtime's descriptor 1) at its standard error.
    #[cfg(windows)]
    fn guest_stdout_to_stderr() {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetStdHandle(std_handle: u32) -> *mut std::ffi::c_void;
            fn SetStdHandle(std_handle: u32, handle: *mut std::ffi::c_void) -> i32;
        }
        extern "C" {
            fn _dup2(from: i32, to: i32) -> i32;
        }
        const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
        const STD_ERROR_HANDLE: u32 = -12i32 as u32;
        // SAFETY: plain FFI on the process's standard handles; nothing else uses them yet.
        unsafe {
            SetStdHandle(STD_OUTPUT_HANDLE, GetStdHandle(STD_ERROR_HANDLE));
            _dup2(2, 1);
        }
    }

    /// Logs to the standard error, from this thread.
    fn init_logging() {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "warn".into()),
            )
            .log_internal_errors(false)
            .init();
    }

    /// The build handshake's answer on `response`; the exit code.
    fn answer_build(response: File) -> i32 {
        let mut out = BufWriter::new(response);
        let sent = write_message(&mut out, &build()).is_ok() && out.flush().is_ok();
        if sent {
            0
        } else {
            Failure::Internal.code()
        }
    }

    /// This executor's build, as every response, the build handshake and the worker's `Hello` name
    /// it.
    fn build() -> WitnessExecuteBuild {
        WitnessExecuteBuild {
            sdk_version: format!("sp1-sdk {}", sp1_sdk::SP1_CIRCUIT_VERSION),
            worker_version: crate::WORKER_VERSION.to_string(),
        }
    }

    /// One execute: the request from `request`, `W` from `open_w` (called once the request is read
    /// and valid), the response to `response`. The exit code.
    fn serve(request: impl Read, response: File, open_w: impl FnOnce() -> File) -> i32 {
        let run = std::panic::AssertUnwindSafe(|| run(request, response, open_w));
        match std::panic::catch_unwind(run) {
            Ok(Ok(())) => 0,
            Ok(Err(failure)) => failure.code(),
            // A malformed or hostile ELF can panic SP1's decoder or executor (the measure path
            // contains the same).
            Err(_) => Failure::Panicked.code(),
        }
    }

    fn run(
        mut request: impl Read,
        response: File,
        open_w: impl FnOnce() -> File,
    ) -> Result<(), Failure> {
        let req: Sp1WitnessExecuteRequest = read_message(&mut request).map_err(|e| {
            tracing::error!("reading the request: {e}");
            Failure::BadRequest
        })?;
        validate(&req)?;
        // Still the only thread of this process's own (Windows: beside the thread lock-down's
        // re-lock thread, which reads no environment): SP1 reads these when the execution starts.
        for var in SP1_OPTION_VARS {
            std::env::remove_var(var);
        }
        // Below the proofs' priority, while this is still the only thread: every thread it starts
        // inherits it (`provability::lower_priority`).
        crate::provability::lower_priority_single_threaded();
        // The pre-claim check's pool (and the ELF decoder's parallel iterators): a bounded number
        // of rayon threads, within the sandbox's thread bound (`ExecFlavour::pids_max`), not one.
        std::env::set_var("RAYON_NUM_THREADS", check_threads().to_string());
        let input = read_w(&req, open_w())?;
        let resp = execute(&req, input)?;
        let mut out = BufWriter::new(response);
        write_message(&mut out, &resp)
            .and_then(|()| out.flush().map_err(Into::into))
            .map_err(|e| {
                tracing::error!("writing the response: {e}");
                Failure::Internal
            })
    }

    pub(super) fn validate(req: &Sp1WitnessExecuteRequest) -> Result<(), Failure> {
        let bad = |what: String| {
            tracing::error!("bad request: {what}");
            Failure::BadRequest
        };
        if !(req.prefix.is_empty() || req.prefix.len() == PREFIX_BYTES) {
            return Err(bad(format!("a {}-byte prefix", req.prefix.len())));
        }
        if req.proof_nonce.is_some() && !req.prefix.is_empty() {
            return Err(bad("both a prefix and a proof nonce".to_string()));
        }
        if req.max_cycles == Some(0) {
            return Err(bad("a cycle cap of 0".to_string()));
        }
        if req.memory_limit == 0 {
            return Err(bad("a guest-memory limit of 0".to_string()));
        }
        Ok(())
    }

    /// `pread` from offset 0 up, as a reader.
    struct Pread<'a> {
        file: &'a File,
        offset: u64,
    }

    impl std::io::Read for Pread<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            #[cfg(target_os = "linux")]
            let n = self.file.read_at(buf, self.offset)?;
            // Moves the file position, harmlessly: the handle is read only through this.
            #[cfg(windows)]
            let n = self.file.seek_read(buf, self.offset)?;
            self.offset += n as u64;
            Ok(n)
        }
    }

    /// Whether `file` cannot change under us: opened read-only, or a memfd sealed against writes and
    /// resizing.
    #[cfg(target_os = "linux")]
    fn read_only_or_sealed(file: &File) -> bool {
        let fd = file.as_raw_fd();
        // SAFETY: fcntl getters on an open descriptor.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags >= 0 && flags & libc::O_ACCMODE == libc::O_RDONLY {
            return true;
        }
        // SAFETY: as above.
        let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
        seals >= 0
            && seals & libc::F_SEAL_GROW != 0
            && seals & libc::F_SEAL_SHRINK != 0
            && seals & (libc::F_SEAL_WRITE | libc::F_SEAL_FUTURE_WRITE) != 0
    }

    /// Windows: whether the handle `file` holds no right to change the file (write or append data,
    /// write attributes or extended attributes, delete, change its ACL or owner), as the object
    /// manager granted it when the handle was opened.
    #[cfg(windows)]
    fn read_only_or_sealed(file: &File) -> bool {
        /// PUBLIC_OBJECT_BASIC_INFORMATION.
        #[repr(C)]
        struct BasicInformation {
            attributes: u32,
            granted_access: u32,
            handle_count: u32,
            pointer_count: u32,
            reserved: [u32; 10],
        }
        #[link(name = "ntdll")]
        extern "system" {
            fn NtQueryObject(
                handle: *mut std::ffi::c_void,
                class: u32,
                info: *mut std::ffi::c_void,
                len: u32,
                ret: *mut u32,
            ) -> i32;
        }
        const OBJECT_BASIC_INFORMATION: u32 = 0;
        // FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | DELETE |
        // WRITE_DAC | WRITE_OWNER (GENERIC_WRITE maps to the first four).
        const CHANGE_RIGHTS: u32 =
            0x2 | 0x4 | 0x10 | 0x100 | 0x0001_0000 | 0x0004_0000 | 0x0008_0000;
        // SAFETY: plain data, filled by the call below.
        let mut info: BasicInformation = unsafe { std::mem::zeroed() };
        // SAFETY: plain FFI with a correctly sized buffer, on a handle this process owns.
        let status = unsafe {
            NtQueryObject(
                file.as_raw_handle(),
                OBJECT_BASIC_INFORMATION,
                &mut info as *mut BasicInformation as *mut std::ffi::c_void,
                std::mem::size_of::<BasicInformation>() as u32,
                std::ptr::null_mut(),
            )
        };
        status >= 0 && info.granted_access & CHANGE_RIGHTS == 0
    }

    /// `prefix ‖ W`, with `W` from `w` (fd 3; Windows: the W handle), checked against the request's
    /// length and hash.
    fn read_w(req: &Sp1WitnessExecuteRequest, w: File) -> Result<Vec<u8>, Failure> {
        let meta = w.metadata().map_err(|e| {
            tracing::error!("{W_NAME}: {e}");
            Failure::BadRequest
        })?;
        if !meta.is_file() || !read_only_or_sealed(&w) {
            tracing::error!("{W_NAME} is not a read-only regular file or a sealed memfd");
            return Err(Failure::BadRequest);
        }
        if meta.len() != req.w_len {
            tracing::error!("W holds {} bytes, the request {}", meta.len(), req.w_len);
            return Err(Failure::InputMismatch);
        }
        let w_len = usize::try_from(req.w_len).map_err(|_| Failure::BadRequest)?;
        let mut input = Vec::new();
        input
            .try_reserve_exact(req.prefix.len() + w_len)
            .map_err(|_| Failure::Internal)?;
        input.extend_from_slice(&req.prefix);
        let read = Pread {
            file: &w,
            offset: 0,
        }
        .take(req.w_len)
        .read_to_end(&mut input)
        .map_err(|e| {
            tracing::error!("reading W: {e}");
            Failure::Internal
        })?;
        if read != w_len {
            tracing::error!("W ended after {read} of its {w_len} bytes");
            return Err(Failure::InputMismatch);
        }
        if <[u8; 32]>::from(Sha256::digest(&input)) != req.input_sha256 {
            tracing::error!("sha256(prefix ‖ W) is not the request's");
            return Err(Failure::InputMismatch);
        }
        Ok(input)
    }

    /// Windows: this process's peak working set, in bytes (its peak resident set).
    #[cfg(windows)]
    fn peak_rss_bytes() -> u64 {
        /// `PROCESS_MEMORY_COUNTERS`.
        #[repr(C)]
        #[derive(Default)]
        struct Counters {
            cb: u32,
            page_fault_count: u32,
            peak_working_set_size: usize,
            working_set_size: usize,
            quota_peak_paged_pool_usage: usize,
            quota_paged_pool_usage: usize,
            quota_peak_non_paged_pool_usage: usize,
            quota_non_paged_pool_usage: usize,
            pagefile_usage: usize,
            peak_pagefile_usage: usize,
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> *mut std::ffi::c_void;
            fn K32GetProcessMemoryInfo(
                process: *mut std::ffi::c_void,
                counters: *mut Counters,
                cb: u32,
            ) -> i32;
        }
        let mut c = Counters {
            cb: std::mem::size_of::<Counters>() as u32,
            ..Default::default()
        };
        // SAFETY: plain FFI with a correctly sized structure.
        if unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut c, c.cb) } == 0 {
            return 0;
        }
        c.peak_working_set_size as u64
    }

    /// This process's peak resident set, in bytes (`getrusage`: `/proc` is out of reach).
    #[cfg(target_os = "linux")]
    fn peak_rss_bytes() -> u64 {
        // SAFETY: getrusage fills the zeroed struct it is given.
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } != 0 {
            return 0;
        }
        (usage.ru_maxrss.max(0) as u64).saturating_mul(1024)
    }

    /// Ends the execute's runtime. After an error (the cycle cap tripped in the report accumulator,
    /// say) SP1's minimal executor can still be running the guest on a blocking thread, which
    /// notices the closed channel only at its next chunk, and a guest spinning on registers closes
    /// none: dropping the runtime would wait for it until the launcher's timeout. So it is left
    /// running, and the process answers and exits at once (`serve`'s caller exits).
    pub(super) fn end_runtime(runtime: tokio::runtime::Runtime, ok: bool) {
        if ok {
            drop(runtime);
        } else {
            runtime.shutdown_background();
        }
    }

    /// The instruction cap the executor stops at, for a cap of `max_cycles` in proving-cost units:
    /// the protocol's, which the prove worker's execution before a witness proof uses too.
    pub(super) fn instruction_cap(max_cycles: u64) -> u64 {
        zkminer_prover_protocol::sp1_witness_instruction_cap(max_cycles)
    }

    /// Execute the guest on `input` as the measure path does (`run_execute_sp1`), with the request's
    /// proof nonce and cycle cap.
    pub(super) fn execute(
        req: &Sp1WitnessExecuteRequest,
        input: Vec<u8>,
    ) -> Result<Sp1WitnessExecuteResponse, Failure> {
        super::super::refuse_oversized_elf(&req.elf).map_err(|e| {
            tracing::error!("the ELF: {e:#}");
            Failure::InvalidElf
        })?;
        let program = sp1_core_executor::Program::from(&req.elf).map_err(|e| {
            tracing::error!("the ELF: {e:#}");
            Failure::InvalidElf
        })?;
        let mut stdin = sp1_sdk::SP1Stdin::new();
        // One input element, consumed by a single `io::read_vec` in the guest, as on the measure
        // and prove paths.
        stdin.write_slice(&input);
        drop(input);
        let mut context = sp1_sdk::SP1ContextBuilder::new();
        if let Some(nonce) = req.proof_nonce {
            context.proof_nonce(nonce);
        }
        if let Some(cap) = req.max_cycles {
            context.max_cycles(instruction_cap(cap));
        }
        // The pre-claim provability check, as on the measure path (`run_execute_sp1`), at the tiers
        // this process was started with (every tier, when the launcher passed none): the notes,
        // completeness, the shape pass, the final-state memory check, and the precompile check
        // (on the measure path a deep check's) in this same execution, up to a cap this sandbox
        // holds. No full check: its records do not fit beside a guest in this sandbox.
        let check = crate::provability::CheckOpts::with_layers(
            zkminer_prover_protocol::sp1_check::Sp1DeepCheckRequest {
                precompile_check: true,
                precompile_event_cap: zkminer_prover_protocol::sp1_check::precompile_event_cap(
                    PRECOMPILE_CHECK_CPU_SECS,
                    PRECOMPILE_CHECK_BYTES,
                    zkminer_prover_protocol::sp1_check::SP1_CHECK_EVENT_CAP,
                ),
                threads: check_threads() as u32,
                full_check_cpu_secs: 0,
                ..Default::default()
            },
        );
        crate::provability::request_check(&mut context, &check);
        let started = std::time::Instant::now();
        let context = context.build();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(MAX_BLOCKING_THREADS)
            .build()
            .map_err(|e| {
                tracing::error!("the runtime: {e}");
                Failure::Internal
            })?;
        let run = runtime.block_on(sp1_prover::worker::execute_with_options(
            Arc::new(program),
            stdin,
            context,
            super::witness_execute_opts(req.memory_limit),
            sp1_prover::worker::SP1ExecutorConfig::default(),
        ));
        end_runtime(runtime, run.is_ok());
        let (public_values, committed_digest, report) = match run {
            Ok(out) => out,
            Err(e) if is_cycle_cap(&e) => {
                tracing::error!("over the cap of {:?} cycles: {e:#}", req.max_cycles);
                return Err(Failure::CycleLimit);
            }
            Err(e) => {
                tracing::error!("the execution failed: {e:#}");
                return Err(Failure::GuestFault);
            }
        };
        let cycles = super::super::sp1_proving_cost(&report);
        if req.max_cycles.is_some_and(|cap| cycles > cap) {
            tracing::error!("{cycles} cycles, over the cap of {:?}", req.max_cycles);
            return Err(Failure::CycleLimit);
        }
        // The on-chain verifier recomputes sha256(public values): a guest that committed them under
        // another digest halts cleanly and no proof of it verifies (`refuse_non_sha256_commitment`).
        if report.exit_code == 0 && public_values.hash() != committed_digest {
            tracing::error!("the public values are committed under a digest other than SHA-256");
            return Err(Failure::Unprovable);
        }
        // A guest that verified another SP1 proof (`verify_sp1_proof`) committed a non-zero
        // deferred-proofs digest: its proof needs those proofs, which a witness job's input never
        // carries. The executor treats the verification as a no-op, so only the digest tells.
        // The portable executor (the only one this mode runs) always reports it.
        match report.deferred_proofs_digest {
            Some(digest) if digest.iter().any(|w| *w != 0) => {
                tracing::error!("the guest verifies another SP1 proof (verify_sp1_proof)");
                return Err(Failure::Unprovable);
            }
            Some(_) => {}
            None => {
                tracing::error!("this executor does not report the deferred-proofs digest");
                return Err(Failure::Internal);
            }
        }
        // A run that halts cleanly may still be one no proof can carry (a raw ecall or access the
        // AIR rejects: a commit past the digest or repeated, an address below 2^16, a jump between
        // instructions, a hint over memory in use, a precompile input out of its field, ...). The
        // portable executor (the only one this mode runs) notes the first such thing it saw.
        // The check's layers say the same of the rest, and fail closed: a layer asked for that did
        // not run refuses too (`provability::read_report`).
        if matches!(report.provability, sp1_sdk::Provability::NotTracked) {
            tracing::error!("this executor does not report whether a run can be proven");
            return Err(Failure::Internal);
        }
        crate::provability::log_report(report.provability_report.as_ref());
        match crate::provability::read_report(
            report.provability_report.as_ref(),
            &check,
            started.elapsed().as_secs_f64(),
        ) {
            Err(reason) => {
                tracing::error!("no proof of this run can be made: {reason}");
                return Err(Failure::Unprovable);
            }
            Ok(summary) if summary.precompile_capped => tracing::warn!(
                "{} precompile events: past the check's cap, the rest were not checked (the \
                 executor's notes were)",
                summary.precompile_events
            ),
            Ok(_) => {}
        }
        // Hashed where they are, and copied only when small enough to be a journal: the guest
        // writes as many as it likes (untouched memory reads as zeros, a few gigabytes in seconds).
        let bytes = public_values.as_slice();
        let public_values_len = public_values_len(bytes.len());
        let public_values_sha256: [u8; 32] = Sha256::digest(bytes).into();
        let public_values = if bytes.len() <= EXECUTE_JOURNAL_MAX_BYTES {
            bytes.to_vec()
        } else {
            Vec::new()
        };
        let WitnessExecuteBuild {
            sdk_version,
            worker_version,
        } = build();
        Ok(Sp1WitnessExecuteResponse {
            public_values,
            public_values_len,
            public_values_sha256,
            exit_code: report.exit_code,
            cycles,
            peak_host_bytes: peak_rss_bytes(),
            sdk_version,
            worker_version,
        })
    }

    /// The length the response reports for `len` bytes of public values: past `u32::MAX` (4 GiB,
    /// which a guest can write) it saturates there, so the miner reads the guest's outcome (a
    /// journal over its limit, or its non-zero exit), as it would of any long journal. Answered as
    /// this worker's own failure, it was retried eight times and never held against the guest.
    pub(super) fn public_values_len(len: usize) -> u32 {
        u32::try_from(len).unwrap_or(u32::MAX)
    }

    /// Whether an execution stopped at its instruction cap: SP1's typed error, or a wording the
    /// measure path knows (`is_sp1_cycle_cap_trip`).
    fn is_cycle_cap(e: &anyhow::Error) -> bool {
        e.chain().any(|c| {
            matches!(
                c.downcast_ref::<sp1_core_executor::ExecutionError>(),
                Some(sp1_core_executor::ExecutionError::ExceededCycleLimit(_))
            )
        }) || super::super::is_sp1_cycle_cap_trip(&format!("{e:#}"))
    }
}

#[cfg(all(test, any(target_os = "linux", windows)))]
mod tests {
    use super::execute::*;
    use zkminer_prover_protocol::{Sp1WitnessExecuteRequest, WitnessExecuteFailure};

    fn request() -> Sp1WitnessExecuteRequest {
        Sp1WitnessExecuteRequest {
            elf: vec![],
            prefix: vec![],
            w_len: 0,
            input_sha256: [0; 32],
            proof_nonce: None,
            max_cycles: None,
            memory_limit: 24 << 30,
        }
    }

    #[test]
    fn a_request_binds_by_one_marker_at_most() {
        assert!(validate(&request()).is_ok());
        let prefixed = Sp1WitnessExecuteRequest {
            prefix: vec![0; 64],
            ..request()
        };
        assert!(validate(&prefixed).is_ok());
        let nonce = Sp1WitnessExecuteRequest {
            proof_nonce: Some([1, 2, 3, 4]),
            ..request()
        };
        assert!(validate(&nonce).is_ok());
        for bad in [
            Sp1WitnessExecuteRequest {
                proof_nonce: Some([1, 2, 3, 4]),
                ..prefixed.clone()
            },
            Sp1WitnessExecuteRequest {
                prefix: vec![0; 32],
                ..request()
            },
            Sp1WitnessExecuteRequest {
                max_cycles: Some(0),
                ..request()
            },
            Sp1WitnessExecuteRequest {
                memory_limit: 0,
                ..request()
            },
        ] {
            assert_eq!(
                validate(&bad),
                Err(WitnessExecuteFailure::BadRequest),
                "{bad:?}"
            );
        }
    }

    /// The witness options are SP1's defaults with the given guest-memory limit, whatever the
    /// environment says: with it cleared they equal `SP1CoreOpts::default()` (so the constants
    /// above are the pinned commit's), and an operator's gas-chunking, shard or memory variables
    /// change nothing.
    #[test]
    fn the_witness_execute_options_are_the_defaults_with_the_given_memory_limit() {
        use sp1_core_executor::SP1CoreOpts;
        const VARS: [&str; 10] = [
            "MINIMAL_TRACE_CHUNK_THRESHOLD",
            "MINIMAL_TRACE_CHUNK_CYCLES",
            "GAS_TRACE_CHUNK_THRESHOLD",
            "TRACE_CHUNK_SLOTS",
            "GAS_TRACE_CHUNK_SLOTS",
            "MEMORY_LIMIT",
            "SHARD_SIZE",
            "ELEMENT_THRESHOLD",
            "HEIGHT_THRESHOLD",
            "FULL_SIZE_SHARDS",
        ];
        for v in VARS {
            std::env::remove_var(v);
        }
        let defaults = SP1CoreOpts::default();
        assert_eq!(super::witness_execute_opts(defaults.memory_limit), defaults);
        for v in VARS {
            std::env::set_var(v, "12345");
        }
        let got = super::witness_execute_opts(7 << 30);
        for v in VARS {
            std::env::remove_var(v);
        }
        assert_eq!(
            got,
            SP1CoreOpts {
                memory_limit: 7 << 30,
                ..defaults
            }
        );
    }

    /// A failed execute does not wait for a blocking task still running the guest.
    #[test]
    fn a_failed_execute_does_not_wait_for_the_guest_still_running() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let spin = stop.clone();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        runtime.spawn_blocking(move || {
            let _ = started_tx.send(());
            while !spin.load(Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });
        started_rx.recv().unwrap();
        let t = std::time::Instant::now();
        end_runtime(runtime, false);
        let took = t.elapsed();
        stop.store(true, Ordering::Relaxed);
        assert!(took < std::time::Duration::from_secs(2), "{took:?}");
    }

    #[test]
    fn the_instruction_cap_stops_a_runaway_above_the_cost_cap() {
        assert_eq!(instruction_cap(1_000), 2_000);
        assert_eq!(instruction_cap(u64::MAX), u64::MAX);
    }

    /// 4 GiB of public values or more (a guest's choice) is reported at `u32::MAX`, a length the
    /// miner holds against the guest (`JournalTooLarge`, or `GuestFailed` with a non-zero exit),
    /// not as this worker's failure.
    #[test]
    fn public_values_past_4_gib_are_reported_at_the_most_a_length_says() {
        assert_eq!(public_values_len(0), 0);
        assert_eq!(public_values_len(32_768), 32_768);
        assert_eq!(public_values_len(u32::MAX as usize), u32::MAX);
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(public_values_len(u32::MAX as usize + 1), u32::MAX);
            assert_eq!(public_values_len(usize::MAX), u32::MAX);
        }
    }

    #[cfg(windows)]
    #[test]
    fn handles_are_exactly_the_count_asked_for() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            split_handles(&a(&["--handles", "4,8,12"]), 3),
            Some(vec![4, 8, 12])
        );
        assert_eq!(split_handles(&a(&["--handles", "4,8"]), 3), None);
        assert_eq!(split_handles(&a(&["--handles", "4,0,8"]), 3), None);
        assert_eq!(split_handles(&a(&["--handles", "4"]), 1), Some(vec![4]));
        assert_eq!(split_handles(&a(&["--handles", "4", "x"]), 1), None);
        assert_eq!(split_handles(&a(&["--handle", "4"]), 1), None);
    }
}
