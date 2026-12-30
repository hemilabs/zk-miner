//! The witness sandbox on Windows: the counterpart of `zkminer-witness-sandbox` (Landlock, seccomp
//! and cgroups on Linux) for the builder runner, the execute worker and the broker.
//!
//! Each sandboxed process is created by the miner, suspended, already inside every restriction,
//! and only then resumed, so nothing it runs, from its first instruction on, is unrestricted:
//!
//! - **An AppContainer of its own for every process** ([`own_container`]: a profile made for it and
//!   deleted with it), holding one capability, its [`Role`]'s ([`container_sid`]), so no two
//!   processes share an AppContainer SID, whichever jobs they serve. An AppContainer process gets no
//!   network at all (no outbound or inbound connection, loopback included: AppContainer loopback is
//!   refused unless exempted, and nothing here exempts it), and reaches only the objects whose ACLs
//!   name its SID, its capability or ALL APPLICATION PACKAGES: not the user's profile, not the
//!   miner's key, configuration or journal. Its token is Low integrity and filtered of privileges.
//!   The files a role needs (its binary, never the DLLs beside it; the broker's config, keys and
//!   spool) are granted to its role's capability by [`grant`]. The folder and the registry storage
//!   Windows makes writable to each AppContainer are left read-only to it.
//! - **A job object** assigned at creation (`PROC_THREAD_ATTRIBUTE_JOB_LIST`): a memory cap counted
//!   on committed memory, an active-process limit (1: no child, and the child-process policy below
//!   refuses one besides), a weighted CPU share for every process ([`Limits::cpu_weight`]: the job's
//!   share holds however many threads it runs, at whatever priority), its priority class fixed (the
//!   one a child of the miner gets anyway: it cannot raise itself to high), kill-on-close (the
//!   process dies with the miner's handle), crash-on-unhandled-exception (no error-reporting dialog
//!   or debugger), and UI restrictions (no desktop, clipboard, atoms or other processes' windows). A
//!   completion port reports a memory-limit hit ([`SandboxedChild::memory_limit_hit`]), as a
//!   cgroup's `oom_kill` count does.
//! - **A watch on what the job's cap does not count.** The job object refuses *private* commit
//!   past the cap; the commit of pagefile-backed sections (`CreateFileMappingW` on no file) is
//!   charged to no job, and no job limit refuses it; nor does one count the kernel memory a process
//!   holds through its handles and threads. So the miner measures every capped process itself,
//!   from before its first instruction and every [`MEMORY_WATCH_EVERY`]: its private and shared
//!   commit and the kernel pool charged to it, together ([`Committed`]), how many handles it holds
//!   and how many threads it runs ([`Role::max_handles`], [`Role::max_threads`]), and ends its job
//!   once one is past its bound ([`SandboxedChild::ended_by_watch`]), reported as the cap's own hit
//!   is. One call commits a section of any size without touching a page, so the watch bounds how
//!   long a process holds more than its cap (one interval, and its own ending), not how much it
//!   asks for meanwhile.
//! - **Process mitigations**: no child processes, win32k system calls disabled, extension points
//!   (AppInit DLLs, IMEs, hooks) disabled, non-system fonts refused, no image loads from a remote
//!   share or with a Low label, strict handle checks, heap termination on corruption, mandatory
//!   high-entropy bottom-up ASLR, DEP. Dynamic code cannot be prohibited: wasmtime compiles the
//!   builder to machine code at run time (as on Linux).
//! - **Only the listed handles are inherited** (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`), and the
//!   environment is `SystemRoot` and `LOCALAPPDATA` (the miner's, which AppContainer creation
//!   requires; the child cannot write there): none of the miner's other variables reach it.
//!
//!   The other direction is not closed here. A handle passed to the child is an inheritable
//!   duplicate from just before its `CreateProcess` until just after, and a process another thread
//!   of the miner starts meanwhile with `std::process::Command` (which inherits every inheritable
//!   handle the process has) gets a copy. That is acceptable because of what the miner starts that
//!   way: helpers it trusts (the SP1 artifact installer, driver tools), which never learn the handle
//!   values. (The installer can run for minutes, downloading, and what it starts inherits what it
//!   did: a copy may stay open in that tree for a while, unused.) Every process that runs untrusted code inherits a list of its own: these sandboxes
//!   and the prover workers (`zkminer_prover::windows_sandbox::spawn_worker`, tested by
//!   `a_worker_inherits_none_of_the_miners_other_inheritable_handles`). The miner's reads of what
//!   a child writes are cancellable, so a write end held elsewhere cannot hang it.
//!
//! [`self_test`] runs `zkminer-witness-winsandbox-probe` inside each profile and checks the
//! resulting properties from inside, not just that the calls succeeded: no internet, no loopback, no
//! user file and none of the miner's own secret files where they are ([`Secrets`]), no child
//! process, the memory cap, an AppContainer token at Low integrity.
//!
//! Compared with Linux, Windows has no system-call filter like seccomp: the kernel surface is
//! narrowed (win32k off, no new processes, AppContainer) but not to a list of calls.
#![cfg(windows)]

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, GetLastError, LocalFree, DUPLICATE_SAME_ACCESS, HANDLE,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW,
    EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, SE_OBJECT_TYPE,
    SE_REGISTRY_KEY, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    FreeSid, ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_CAPABILITIES, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_DELETE_CHILD, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, IsProcessInJob, JobObjectAssociateCompletionPortInformation,
    JobObjectBasicUIRestrictions, JobObjectCpuRateControlInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_ASSOCIATE_COMPLETION_PORT, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_CPU_RATE_CONTROL_ENABLE, JOB_OBJECT_CPU_RATE_CONTROL_WEIGHT_BASED,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PRIORITY_CLASS, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
};
use windows_sys::Win32::System::SystemServices::{
    JOB_OBJECT_MSG_JOB_MEMORY_LIMIT, JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetExitCodeProcess,
    GetPriorityClass, GetProcessHandleCount, InitializeProcThreadAttributeList, ResumeThread,
    UpdateProcThreadAttribute, WaitForSingleObject, BELOW_NORMAL_PRIORITY_CLASS, CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT, DETACHED_PROCESS, EXTENDED_STARTUPINFO_PRESENT,
    IDLE_PRIORITY_CLASS, LPPROC_THREAD_ATTRIBUTE_LIST, NORMAL_PRIORITY_CLASS, PROCESS_INFORMATION,
    PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};
use windows_sys::Win32::System::IO::{
    CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED,
};

pub mod pipe;
mod selftest;
pub use selftest::{
    integrity_rid, private_acl_command, self_test, self_test_role, Check, Report, Secrets,
    PROBE_ALLOC, PROBE_MEMORY_CAP, PROBE_SECTIONS, PROBE_SECTIONS_CAP, PROBE_THREADS_PAST_BOUND,
};

/// Why the sandbox could not be set up. A sandboxed process is never started without it.
#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    #[error("{what}: {source}")]
    Os {
        what: &'static str,
        source: io::Error,
    },
    #[error("{0}")]
    Invalid(String),
}

fn os(what: &'static str) -> SandboxError {
    SandboxError::Os {
        what,
        source: io::Error::last_os_error(),
    }
}

fn os_code(what: &'static str, code: u32) -> SandboxError {
    SandboxError::Os {
        what,
        source: io::Error::from_raw_os_error(code as i32),
    }
}

/// Which sandboxed process: each has an AppContainer (and so a SID) of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// The WASM builder runner: no filesystem, no network, no new processes.
    BuilderRunner,
    /// The CPU-only risc0 execute worker: likewise.
    ExecuteWorker,
    /// The broker: no network of its own (it fetches over connections the miner's connector makes
    /// and relays to it over pipes) and only the paths [`grant`]ed to its SID (its spool).
    Broker,
}

impl Role {
    pub const ALL: [Role; 3] = [Role::BuilderRunner, Role::ExecuteWorker, Role::Broker];

    /// The AppContainer profile name.
    pub fn container_name(self) -> &'static str {
        match self {
            Role::BuilderRunner => "zkminer.witness.runner",
            Role::ExecuteWorker => "zkminer.witness.worker",
            Role::Broker => "zkminer.witness.broker",
        }
    }

    /// The most threads a process of this role may run at once, its own and those Windows starts in
    /// it (the loader's, the thread pool's); past it the miner's watch ends its job. A thread holds
    /// kernel memory that no job limit or process quota counts (its kernel stack), so the memory cap
    /// alone would leave the kernel holding most of a cap more for a process that started threads
    /// until its cap refused one (about 30 KiB of commit each: measured). Linux bounds the same with
    /// the cgroup's `pids.max`: 4 for the runner and the risc0 execute worker, 32 for the SP1 one
    /// (whose pre-claim provability check runs on up to
    /// [`zkminer_prover_protocol::WITNESS_SP1_CHECK_THREADS_MAX`] threads, and a pool of as many),
    /// 32 for the broker; these leave room for the threads Windows adds. An honest runner ran at
    /// most 7, an execute worker 7 before the check (SP1's), a broker 11 (measured on the real
    /// binaries).
    pub const fn max_threads(self) -> u32 {
        match self {
            Role::BuilderRunner => 16,
            Role::ExecuteWorker => {
                24 + 3 * zkminer_prover_protocol::WITNESS_SP1_CHECK_THREADS_MAX as u32
            }
            Role::Broker => 64,
        }
    }

    /// The most handles a process of this role may hold at once; past it the miner's watch ends its
    /// job. What an object holds in the kernel is mostly charged to the pool quota of the process
    /// that made it, which the watch counts against the memory cap ([`Committed::pool`]), but not
    /// all of it: an object's name (up to 64 KiB) and a job object (about 4 KiB) are charged to no
    /// quota (measured), so only their number bounds them. An honest runner held at most 82, an
    /// execute worker 86, a broker 126 (measured); a broker holds one more for each connection it
    /// has relayed (1024 at most) and each body it has spooled, so its bound leaves room for both.
    pub const fn max_handles(self) -> u32 {
        match self {
            Role::BuilderRunner => 1024,
            Role::ExecuteWorker => 1024,
            Role::Broker => 4096,
        }
    }
}

/// A UTF-16, NUL-terminated copy of `s`.
fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}

/// A SID of the sandbox: a process's own AppContainer SID, or a role's capability SID.
pub struct ContainerSid {
    sid: PSID,
    /// Allocated with `LocalAlloc` (a capability SID) rather than by the AppContainer API.
    local: bool,
}

// SAFETY: a SID is plain memory; nothing here mutates it after creation.
unsafe impl Send for ContainerSid {}
unsafe impl Sync for ContainerSid {}

impl Drop for ContainerSid {
    fn drop(&mut self) {
        // SAFETY: allocated by DeriveAppContainerSidFromAppContainerName (FreeSid) or
        // DeriveCapabilitySidsFromName (LocalFree).
        unsafe {
            if self.local {
                LocalFree(self.sid as _);
            } else {
                FreeSid(self.sid);
            }
        }
    }
}

impl ContainerSid {
    pub fn as_psid(&self) -> PSID {
        self.sid
    }

    /// `S-1-15-…`, for logs and tests.
    pub fn to_string_sid(&self) -> String {
        let mut out: *mut u16 = std::ptr::null_mut();
        // SAFETY: plain FFI; the string is LocalFree'd below.
        if unsafe { ConvertSidToStringSidW(self.sid, &mut out) } == 0 || out.is_null() {
            return String::from("?");
        }
        // SAFETY: a NUL-terminated string from the API.
        let s = unsafe {
            let len = (0..).take_while(|&i| *out.add(i) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(out, len))
        };
        // SAFETY: allocated by ConvertSidToStringSidW.
        unsafe { LocalFree(out as _) };
        s
    }
}

/// The capability SID of `role` (`S-1-15-3-…`, derived from its name): what every file a role's
/// processes need is granted to ([`grant`], [`grant_program`]). Each process runs in an
/// AppContainer of its own ([`own_container`]) holding its role's capability, so its file access is
/// its role's, while no other process, of its role or not, holds its AppContainer SID: the objects
/// it is created with and creates itself are granted to that SID, and to no other job's process.
pub fn container_sid(role: Role) -> Result<ContainerSid, SandboxError> {
    use windows_sys::Win32::Security::DeriveCapabilitySidsFromName;
    let name = wide(OsStr::new(role.container_name()));
    let (mut groups, mut ngroups, mut caps, mut ncaps): (*mut PSID, u32, *mut PSID, u32) =
        (std::ptr::null_mut(), 0, std::ptr::null_mut(), 0);
    // SAFETY: a NUL-terminated name; every array and SID it returns is LocalFree'd below or owned.
    if unsafe {
        DeriveCapabilitySidsFromName(
            name.as_ptr(),
            &mut groups,
            &mut ngroups,
            &mut caps,
            &mut ncaps,
        )
    } == 0
    {
        return Err(os("deriving the role's capability SID"));
    }
    // SAFETY: arrays of `ngroups` and `ncaps` SIDs from the call above.
    unsafe {
        for i in 0..ngroups as usize {
            LocalFree(*groups.add(i) as _);
        }
        LocalFree(groups as _);
        let first = (ncaps > 0).then(|| *caps);
        for i in 1..ncaps as usize {
            LocalFree(*caps.add(i) as _);
        }
        LocalFree(caps as _);
        match first {
            Some(sid) if !sid.is_null() => Ok(ContainerSid { sid, local: true }),
            _ => Err(SandboxError::Invalid(format!(
                "no capability SID for {}",
                role.container_name()
            ))),
        }
    }
}

/// A new AppContainer for one process of `role`: a profile of a name no other has, made for it
/// (Windows starts no process in an AppContainer without one) and deleted when the [`Profile`] is
/// dropped, with its folder. Profiles a miner that ended without dropping them left behind are
/// deleted the first time (see [`sweep_profiles`]).
pub fn own_container(role: Role) -> Result<(ContainerSid, Profile), SandboxError> {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    use windows_sys::Win32::Security::Isolation::CreateAppContainerProfile;
    static SEQ: AtomicU64 = AtomicU64::new(0);
    static SWEPT: std::sync::Once = std::sync::Once::new();
    SWEPT.call_once(sweep_profiles);
    let one = PROFILE_CALLS.lock().unwrap_or_else(|p| p.into_inner());
    // Profiles whose deletion failed earlier (their process still exiting): once more.
    let failed: Vec<Vec<u16>> =
        std::mem::take(&mut *UNDELETED.lock().unwrap_or_else(|p| p.into_inner()));
    for name in failed {
        delete_profile(name);
    }
    let r = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    // At most 64 characters.
    let short = role.container_name().rsplit('.').next().unwrap_or("x");
    let name = format!(
        "{PROFILE_PREFIX}{short}.{}.{}.{r:016x}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let wname = wide(OsStr::new(&name));
    let display = wide(OsStr::new(&format!("zkMiner witness {role:?}")));
    let mut attempt = 0u32;
    loop {
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: NUL-terminated strings; no capabilities in the profile (the process gets its
        // role's at creation); the SID is owned below.
        let hr = unsafe {
            CreateAppContainerProfile(
                wname.as_ptr(),
                display.as_ptr(),
                display.as_ptr(),
                std::ptr::null(),
                0,
                &mut sid,
            )
        };
        if hr >= 0 && !sid.is_null() {
            // The lock goes first: the profile, dropped (deleted) if the seal below fails, takes it.
            drop(one);
            let (sid, profile) = (ContainerSid { sid, local: false }, Profile(wname));
            // Its folder, which Windows makes writable to it: read only, so a process that broke out
            // of its executor cannot fill the disk from it (none of the roles writes there: each
            // writes through handles the miner gives it, the broker its spool). The profile is
            // deleted (dropped) if this fails.
            let folder = container_folder(&sid)?;
            grant(&folder, &sid, Access::OnlyReadTree)?;
            // Its registry storage, which Windows makes writable to it too: read only as well.
            // Values written there grow the user's `UsrClass.dat` on the system drive (a full one
            // fails every later profile's creation), and volatile keys hold kernel pool that no
            // counter of the process shows (measured). None of the roles writes there either.
            seal_registry_storage(&name, &sid)?;
            return Ok((sid, profile));
        }
        if attempt >= 4 {
            return Err(SandboxError::Invalid(format!(
                "CreateAppContainerProfile({name}) failed: {hr:#010x}"
            )));
        }
        attempt += 1;
        std::thread::sleep(Duration::from_millis(50 * u64::from(attempt)));
    }
}

/// The folder Windows keeps for an AppContainer profile (`GetAppContainerFolderPath`: under the
/// user's profile, whatever `LOCALAPPDATA` says).
pub fn container_folder(sid: &ContainerSid) -> Result<PathBuf, SandboxError> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Security::Isolation::GetAppContainerFolderPath;
    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(p: *mut core::ffi::c_void);
    }
    let text = wide(OsStr::new(&sid.to_string_sid()));
    let mut out: *mut u16 = std::ptr::null_mut();
    // SAFETY: a NUL-terminated SID string; `out` is freed below.
    let hr = unsafe { GetAppContainerFolderPath(text.as_ptr(), &mut out) };
    if hr < 0 || out.is_null() {
        return Err(SandboxError::Invalid(format!(
            "GetAppContainerFolderPath failed: {hr:#010x}"
        )));
    }
    // SAFETY: a NUL-terminated string from the call above, freed once read.
    let path = unsafe {
        let n = (0..).take_while(|&i| *out.add(i) != 0).count();
        let p = std::ffi::OsString::from_wide(std::slice::from_raw_parts(out, n));
        CoTaskMemFree(out.cast());
        p
    };
    Ok(PathBuf::from(path))
}

/// The names of the profiles [`own_container`] makes: `zkminer.<role>.<miner pid>.<n>.<random>`.
const PROFILE_PREFIX: &str = "zkminer.";

/// Concurrent AppContainer profile calls made `CreateAppContainerProfile` fail with
/// `E_UNEXPECTED`: creation, deletion and the sweep take turns in this process, and a creation
/// (another process's call in flight) is retried a few times.
static PROFILE_CALLS: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Profiles whose deletion failed (kept for the next [`own_container`], which tries again).
static UNDELETED: std::sync::Mutex<Vec<Vec<u16>>> = std::sync::Mutex::new(Vec::new());

/// Deletes the profile `name` (NUL-terminated), retried a few times; one still failing (its
/// process not gone yet) is kept in [`UNDELETED`]. Called with [`PROFILE_CALLS`] held.
fn delete_profile(name: Vec<u16>) {
    use windows_sys::Win32::Security::Isolation::DeleteAppContainerProfile;
    // HRESULT_FROM_WIN32(ERROR_NOT_FOUND): gone already.
    const NOT_FOUND: i32 = 0x8007_0490u32 as i32;
    for attempt in 0..3u64 {
        // SAFETY: a NUL-terminated name.
        let hr = unsafe { DeleteAppContainerProfile(name.as_ptr()) };
        if hr >= 0 || hr == NOT_FOUND {
            return;
        }
        std::thread::sleep(Duration::from_millis(50 * (attempt + 1)));
    }
    UNDELETED
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(name);
}

/// One process's AppContainer profile, deleted (with its folder) when dropped.
pub struct Profile(Vec<u16>);

impl Drop for Profile {
    fn drop(&mut self) {
        let _one = PROFILE_CALLS.lock().unwrap_or_else(|p| p.into_inner());
        delete_profile(std::mem::take(&mut self.0));
    }
}

/// Deletes the profiles [`own_container`] made in miners that are gone (their pid is in the name):
/// one that ended without dropping them (killed, crashed) leaves them, each with a folder. Read
/// from the user's AppContainer mappings (`Moniker` of each SID's key). Also the one profile per
/// role earlier versions used (`zkminer.witness.<role>`), shared by every job's process.
fn sweep_profiles() {
    use windows_sys::Win32::Security::Isolation::DeleteAppContainerProfile;
    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            key: isize,
            sub: *const u16,
            options: u32,
            access: u32,
            out: *mut isize,
        ) -> u32;
        fn RegEnumKeyExW(
            key: isize,
            index: u32,
            name: *mut u16,
            len: *mut u32,
            reserved: *mut u32,
            class: *mut u16,
            class_len: *mut u32,
            time: *mut u64,
        ) -> u32;
        fn RegGetValueW(
            key: isize,
            sub: *const u16,
            value: *const u16,
            flags: u32,
            kind: *mut u32,
            data: *mut u8,
            len: *mut u32,
        ) -> u32;
        fn RegCloseKey(key: isize) -> u32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> HANDLE;
        fn WaitForSingleObject(h: HANDLE, ms: u32) -> u32;
        fn CloseHandle(h: HANDLE) -> i32;
    }
    const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
    const KEY_READ: u32 = 0x2_0019;
    const RRF_RT_REG_SZ: u32 = 0x2;
    let path = wide(OsStr::new(
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings",
    ));
    let mut key = 0isize;
    // SAFETY: plain registry calls on a key closed below; every buffer is sized as passed.
    unsafe {
        if RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, KEY_READ, &mut key) != 0 {
            return;
        }
        let mut gone = Vec::new();
        let moniker = wide(OsStr::new("Moniker"));
        for index in 0.. {
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            let rc = RegEnumKeyExW(
                key,
                index,
                name.as_mut_ptr(),
                &mut len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            if rc != 0 {
                break;
            }
            let mut value = [0u16; 256];
            let mut vlen = (value.len() * 2) as u32;
            let sub = [&name[..len as usize], &[0]].concat();
            if RegGetValueW(
                key,
                sub.as_ptr(),
                moniker.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                value.as_mut_ptr().cast(),
                &mut vlen,
            ) != 0
            {
                continue;
            }
            let text = String::from_utf16_lossy(&value[..(vlen as usize / 2).saturating_sub(1)]);
            if let Some(pid) = profile_miner_pid(&text) {
                let alive = pid == std::process::id() || {
                    let h = OpenProcess(0x0010_0000 /* SYNCHRONIZE */, 0, pid);
                    !h.is_null() && {
                        let running = WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
                        CloseHandle(h);
                        running
                    }
                };
                if !alive {
                    gone.push(text);
                }
            }
        }
        RegCloseKey(key);
        // The one-per-role profiles of earlier versions, no longer used (each with a folder).
        gone.extend(
            [
                "zkminer.witness.runner",
                "zkminer.witness.worker",
                "zkminer.witness.broker",
            ]
            .map(String::from),
        );
        let _one = PROFILE_CALLS.lock().unwrap_or_else(|p| p.into_inner());
        for name in gone {
            DeleteAppContainerProfile(wide(OsStr::new(&name)).as_ptr());
        }
    }
}

/// The miner pid in a profile name of [`own_container`]'s, `None` for any other profile.
fn profile_miner_pid(name: &str) -> Option<u32> {
    let rest = name.strip_prefix(PROFILE_PREFIX)?;
    let mut parts = rest.split('.');
    let role = parts.next()?;
    if !matches!(role, "runner" | "worker" | "broker") {
        return None;
    }
    let pid = parts.next()?.parse().ok()?;
    let seq_ok = parts.next()?.parse::<u64>().is_ok();
    let rand_ok = parts
        .next()
        .is_some_and(|r| r.len() == 16 && r.bytes().all(|b| b.is_ascii_hexdigit()));
    (seq_ok && rand_ok && parts.next().is_none()).then_some(pid)
}

/// What [`grant`] gives a role's SID on a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Read and execute: a binary or DLL the process loads.
    ReadExecute,
    /// Read only.
    Read,
    /// Read, write and delete, inherited by everything below: a directory the process owns (the
    /// broker's spool).
    ReadWriteTree,
    /// Read and execute, inherited by everything below, in place of every allow entry the SID had
    /// there (a process's own AppContainer folder, where Windows grants it full control:
    /// [`own_container`]). Not a deny entry: an AppContainer's check of its package SID passed one.
    OnlyReadTree,
}

/// Adds an allow entry for `sid` on `path` (the path's other entries are kept). The grant persists;
/// granting again is harmless.
pub fn grant(path: &Path, sid: &ContainerSid, access: Access) -> Result<(), SandboxError> {
    let (mask, inherit) = match access {
        Access::ReadExecute => (FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, NO_INHERITANCE),
        Access::Read => (FILE_GENERIC_READ, NO_INHERITANCE),
        Access::ReadWriteTree => (
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE | FILE_DELETE_CHILD,
            SUB_CONTAINERS_AND_OBJECTS_INHERIT,
        ),
        Access::OnlyReadTree => (
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            SUB_CONTAINERS_AND_OBJECTS_INHERIT,
        ),
    };
    let only = access == Access::OnlyReadTree;
    grant_object(
        &wide(path.as_os_str()),
        SE_FILE_OBJECT,
        sid,
        mask,
        inherit,
        only,
    )
}

/// [`grant`] on the object named `name` (NUL-terminated) of `kind`: an allow entry of `mask` for
/// `sid`, inherited as `inherit` says; with `only`, in place of every allow entry the SID had there.
fn grant_object(
    name: &[u16],
    kind: SE_OBJECT_TYPE,
    sid: &ContainerSid,
    mask: u32,
    inherit: u32,
    only: bool,
) -> Result<(), SandboxError> {
    let mut old: *mut ACL = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: plain FFI; `sd` is LocalFree'd below and `old` points into it.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            kind,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut old,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        return Err(os_code("reading an ACL", rc));
    }
    let entry = |mode, mask, inherit| EXPLICIT_ACCESS_W {
        grfAccessPermissions: mask,
        grfAccessMode: mode,
        grfInheritance: inherit,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
            ptstrName: sid.as_psid() as *mut u16,
        },
    };
    // Every allow entry of the SID's removed first, where it is to have only what is granted here.
    let mut eas = Vec::with_capacity(2);
    if only {
        eas.push(entry(
            windows_sys::Win32::Security::Authorization::REVOKE_ACCESS,
            0,
            NO_INHERITANCE,
        ));
    }
    eas.push(entry(GRANT_ACCESS, mask, inherit));
    let mut new: *mut ACL = std::ptr::null_mut();
    // SAFETY: plain FFI; `new` is LocalFree'd below.
    let rc = unsafe { SetEntriesInAclW(eas.len() as u32, eas.as_ptr(), old, &mut new) };
    if rc != 0 {
        // SAFETY: from GetNamedSecurityInfoW.
        unsafe { LocalFree(sd as _) };
        return Err(os_code("building an ACL", rc));
    }
    // SAFETY: plain FFI.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr() as *mut u16,
            kind,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            new,
            std::ptr::null(),
        )
    };
    // SAFETY: both from the APIs above.
    unsafe {
        LocalFree(new as _);
        LocalFree(sd as _);
    }
    if rc != 0 {
        return Err(os_code("writing an ACL", rc));
    }
    Ok(())
}

/// The registry storage Windows makes for the AppContainer profile `profile` (what
/// `GetAppContainerRegistryLocation` opens for the container), as `SetNamedSecurityInfoW` names a
/// key: `CURRENT_USER\…\AppContainer\Storage\<profile>` (NUL-terminated).
fn registry_storage(profile: &str) -> Vec<u16> {
    wide(OsStr::new(&format!(
        r"CURRENT_USER\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Storage\{profile}"
    )))
}

/// Leaves the registry storage of the profile `profile` read-only to its AppContainer `sid`, as
/// [`Access::OnlyReadTree`] leaves its folder: in place of the full control Windows grants it,
/// read, inherited by every key below. Each key below gets the same in place of its own entries:
/// Windows makes one (`Children`) with full control for the container written on it, which no
/// change of its parent's list takes away (measured).
fn seal_registry_storage(profile: &str, sid: &ContainerSid) -> Result<(), SandboxError> {
    const KEY_READ: u32 = 0x2_0019;
    // The keys Windows makes there are few; a tree past this is not one it made.
    const MAX_KEYS: usize = 64;
    let failed = |e: SandboxError| {
        SandboxError::Invalid(format!("the AppContainer's registry storage: {e}"))
    };
    let root = registry_storage(profile);
    let mut keys = vec![root[..root.len() - 1].to_vec()];
    let mut i = 0;
    while i < keys.len() {
        if keys.len() > MAX_KEYS {
            return Err(failed(SandboxError::Invalid(format!(
                "more than {MAX_KEYS} keys"
            ))));
        }
        let key: Vec<u16> = keys[i].iter().copied().chain([0]).collect();
        grant_object(
            &key,
            SE_REGISTRY_KEY,
            sid,
            KEY_READ,
            SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            true,
        )
        .map_err(failed)?;
        for sub in subkeys(&keys[i]).map_err(failed)? {
            let mut below = keys[i].clone();
            below.push(u16::from(b'\\'));
            below.extend(sub);
            keys.push(below);
        }
        i += 1;
    }
    Ok(())
}

/// The names of the keys right below `key` (`CURRENT_USER\…`, as [`registry_storage`] names it,
/// without the NUL).
fn subkeys(key: &[u16]) -> Result<Vec<Vec<u16>>, SandboxError> {
    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(key: isize, sub: *const u16, opt: u32, sam: u32, out: *mut isize) -> u32;
        fn RegEnumKeyExW(
            key: isize,
            index: u32,
            name: *mut u16,
            len: *mut u32,
            reserved: *mut u32,
            class: *mut u16,
            class_len: *mut u32,
            time: *mut u64,
        ) -> u32;
        fn RegCloseKey(key: isize) -> u32;
    }
    const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
    const KEY_ENUMERATE_SUB_KEYS: u32 = 0x0008;
    const ERROR_NO_MORE_ITEMS: u32 = 259;
    let prefix: Vec<u16> = "CURRENT_USER\\".encode_utf16().collect();
    let path: Vec<u16> = key
        .strip_prefix(prefix.as_slice())
        .unwrap_or(key)
        .iter()
        .copied()
        .chain([0])
        .collect();
    let mut h = 0isize;
    // SAFETY: plain registry calls on a key closed below; every buffer is sized as passed.
    unsafe {
        let rc = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            path.as_ptr(),
            0,
            KEY_ENUMERATE_SUB_KEYS,
            &mut h,
        );
        if rc != 0 {
            return Err(os_code("opening a registry key", rc));
        }
        let mut out = Vec::new();
        let listed = loop {
            // The keys Windows makes there are few; more than this is not a tree it made.
            if out.len() > 64 {
                break Err(SandboxError::Invalid("more than 64 keys below one".into()));
            }
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            match RegEnumKeyExW(
                h,
                out.len() as u32,
                name.as_mut_ptr(),
                &mut len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ) {
                0 => out.push(name[..len as usize].to_vec()),
                ERROR_NO_MORE_ITEMS => break Ok(out),
                rc => break Err(os_code("listing a registry key's subkeys", rc)),
            }
        };
        RegCloseKey(h);
        listed
    }
}

/// Grants `sid` read and execute on `program`, and on nothing else.
///
/// Never on the DLLs beside it: they are the miner's directory's, shared with its Low-integrity
/// prover workers, and a DLL whose ACL names an AppContainer SID stopped those workers from loading
/// it (they exited with STATUS_ACCESS_DENIED before their first line, until the entries were
/// removed). The sandboxed binaries are therefore built with the C runtime linked in
/// (`-C target-feature=+crt-static`) and load no DLL from their own directory, only system DLLs,
/// which every AppContainer may read. [`imported_local_dlls`] checks that before a spawn.
pub fn grant_program(program: &Path, sid: &ContainerSid) -> Result<(), SandboxError> {
    grant(program, sid, Access::ReadExecute)
}

/// The DLLs `program` imports that sit in its own directory: a sandboxed binary must import none
/// (see [`grant_program`]), or it fails to start in its AppContainer, which cannot read them.
pub fn imported_local_dlls(program: &Path) -> std::io::Result<Vec<String>> {
    let bytes = std::fs::read(program)?;
    if bytes.get(..2) != Some(b"MZ") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a PE image",
        ));
    }
    let dir = program.parent().unwrap_or(Path::new("."));
    let Some(imports) = pe_imports(&bytes) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "its import table cannot be read",
        ));
    };
    Ok(imports
        .into_iter()
        // API-set names resolve inside the loader, never to a file beside the program.
        .filter(|name| {
            let lower = name.to_ascii_lowercase();
            !lower.starts_with("api-ms-") && !lower.starts_with("ext-ms-")
        })
        // An import named without an extension is `<name>.dll` to the loader.
        .filter(|name| {
            let file = if Path::new(name).extension().is_some() {
                name.clone()
            } else {
                format!("{name}.dll")
            };
            dir.join(file).is_file()
        })
        .collect())
}

/// The most sections the loader accepts in an image (and more than any real one has).
const PE_MAX_SECTIONS: usize = 96;
/// Bounds on what the import table may hold before the image counts as unreadable: a crafted one
/// could otherwise keep the spawn scanning for minutes and allocate the file's size per name.
const PE_MAX_IMPORTS: usize = 4096;
const PE_MAX_NAME: usize = 256;

/// The DLL names in a PE image's import directory; `None` if it cannot be read within bounds (no
/// PE header, a section table past the end, more sections or imports than any real image has).
fn pe_imports(b: &[u8]) -> Option<Vec<String>> {
    let u16_at = |o: usize| {
        b.get(o..o.checked_add(2)?)
            .map(|s| u16::from_le_bytes([s[0], s[1]]) as usize)
    };
    let u32_at = |o: usize| {
        b.get(o..o.checked_add(4)?)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
    };
    let mut out = Vec::new();
    let pe = u32_at(0x3c)?;
    if b.get(pe..pe.checked_add(4)?) != Some(b"PE\0\0") {
        return None;
    }
    let (nsec, opt_size) = (u16_at(pe + 6)?, u16_at(pe + 20)?);
    let opt = pe + 24;
    // PE32+ (0x20b): the data directories start at offset 112 of the optional header.
    let dirs = opt + if u16_at(opt) == Some(0x20b) { 112 } else { 96 };
    let import_rva = u32_at(dirs + 8)?;
    let sections = opt + opt_size;
    if nsec > PE_MAX_SECTIONS || sections + 40 * nsec > b.len() {
        return None;
    }
    if import_rva == 0 {
        return Some(out);
    }
    let to_off = |rva: usize| -> Option<usize> {
        (0..nsec).find_map(|i| {
            let s = sections + 40 * i;
            let (vsize, va, raw) = (u32_at(s + 8)?, u32_at(s + 12)?, u32_at(s + 20)?);
            (rva >= va && rva < va + vsize.max(1)).then(|| rva - va + raw)
        })
    };
    let mut d = to_off(import_rva)?;
    let mut seen = 0;
    while let Some(name_rva) = u32_at(d + 12).filter(|&n| n != 0) {
        // Every descriptor counts, its name readable or not.
        seen += 1;
        if seen > PE_MAX_IMPORTS {
            return None;
        }
        // A truncated or corrupt image may point past its end: that name is skipped, not read.
        if let Some(rest) = to_off(name_rva).and_then(|o| b.get(o..)) {
            let rest = &rest[..rest.len().min(PE_MAX_NAME)];
            let end = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
            out.push(String::from_utf8_lossy(&rest[..end]).into_owned());
        }
        d += 20;
    }
    Some(out)
}

/// [`grant_program`] to `role`'s AppContainer, once per process for each pair (a grant persists in
/// the file's ACL, so a miner that runs for weeks need not rewrite it on every spawn).
pub fn grant_program_once(program: &Path, role: Role) -> Result<(), SandboxError> {
    use std::collections::HashSet;
    use std::sync::Mutex;
    // Keyed by the file as it is now too: its size and its change time, which moves with any write,
    // rename or ACL change (the grant's own included, so it is read after the grant). A binary
    // replaced in place, an update or the same build extracted again with its old modified time, is
    // a new file with no entry for the container: granted again rather than refused until a restart.
    type Granted = (PathBuf, Role, Option<(u64, i64)>);
    static DONE: Mutex<Option<HashSet<Granted>>> = Mutex::new(None);
    let key = |p: &Path| (p.to_path_buf(), role, file_identity(p));
    let mut done = DONE.lock().unwrap_or_else(|p| p.into_inner());
    let now = key(program);
    if now.2.is_some() && done.as_ref().is_some_and(|d| d.contains(&now)) {
        return Ok(());
    }
    grant_program(program, &container_sid(role)?)?;
    done.get_or_insert_with(HashSet::new).insert(key(program));
    Ok(())
}

/// A file's size and change time (`FILE_BASIC_INFO::ChangeTime`), `None` if unreadable.
fn file_identity(path: &Path) -> Option<(u64, i64)> {
    use windows_sys::Win32::Storage::FileSystem::{
        FileBasicInfo, GetFileInformationByHandleEx, FILE_BASIC_INFO,
    };
    let f = std::fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let mut info: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: an open handle and a buffer of the size passed.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            f.as_raw_handle() as HANDLE,
            FileBasicInfo,
            (&mut info as *mut FILE_BASIC_INFO).cast(),
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    (ok != 0).then_some((len, info.ChangeTime))
}

/// The resource caps of one sandboxed process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Committed memory of the whole job, in bytes (`None`: no cap). The job object refuses
    /// private commit past it, and the miner ends the job once its process's private and shared
    /// commit together are past it (the module docs' watch; the job holds that one process: the
    /// child-process policy refuses another whatever `active_processes` says).
    pub memory_bytes: Option<u64>,
    /// Processes in the job at once: 1 (the process itself).
    pub active_processes: u32,
    /// The job's share of the CPU against others, 1–9 (5 is a normal process's); `None`:
    /// [`DEFAULT_CPU_WEIGHT`]. Every job gets one: a job without it gets a share for each busy
    /// thread it runs (16 left a normal thread outside it 8% of the CPU they shared, and none once
    /// they ran time-critical), while a weighted job keeps to its weight whatever its threads do
    /// (measured: weight 2 left that thread two thirds or more).
    pub cpu_weight: Option<u32>,
}

/// The CPU weight of a sandboxed process whose caller names none: the builder runner's and the
/// execute worker's (low, as their cgroups' `cpu.weight` 20 of 100 is on Linux).
pub const DEFAULT_CPU_WEIGHT: u32 = 2;

impl Default for Limits {
    fn default() -> Self {
        Self {
            memory_bytes: None,
            active_processes: 1,
            cpu_weight: None,
        }
    }
}

// PROCESS_CREATION_MITIGATION_POLICY_* (winnt.h): the first DWORD64 of the policy.
const MITIGATION_DEP_ENABLE: u64 = 0x01;
const MITIGATION_SEHOP_ENABLE: u64 = 0x04;
const MITIGATION_HEAP_TERMINATE_ALWAYS_ON: u64 = 1 << 12;
const MITIGATION_BOTTOM_UP_ASLR_ALWAYS_ON: u64 = 1 << 16;
const MITIGATION_HIGH_ENTROPY_ASLR_ALWAYS_ON: u64 = 1 << 20;
const MITIGATION_STRICT_HANDLE_CHECKS_ALWAYS_ON: u64 = 1 << 24;
const MITIGATION_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON: u64 = 1 << 28;
const MITIGATION_EXTENSION_POINT_DISABLE_ALWAYS_ON: u64 = 1 << 32;
const MITIGATION_FONT_DISABLE_ALWAYS_ON: u64 = 1 << 48;
const MITIGATION_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON: u64 = 1 << 52;
const MITIGATION_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON: u64 = 1 << 56;
/// The loader searches System32 before the program's own directory, for every image: a DLL that
/// also exists in System32, loaded at any time (delay-loaded, `LoadLibrary`, a system DLL's
/// dependency), is never taken from beside the program. One found only beside it could still load
/// if the AppContainer can read that directory (none of the miner's is granted to it): the import
/// check before a spawn refuses a program that imports one.
const MITIGATION_IMAGE_LOAD_PREFER_SYSTEM32_ALWAYS_ON: u64 = 1 << 60;
/// PROCESS_CREATION_CHILD_PROCESS_RESTRICTED.
const CHILD_PROCESS_RESTRICTED: u32 = 0x01;

/// The mitigations every sandboxed process starts with (see the module docs).
pub const MITIGATIONS: u64 = MITIGATION_DEP_ENABLE
    | MITIGATION_SEHOP_ENABLE
    | MITIGATION_HEAP_TERMINATE_ALWAYS_ON
    | MITIGATION_BOTTOM_UP_ASLR_ALWAYS_ON
    | MITIGATION_HIGH_ENTROPY_ASLR_ALWAYS_ON
    | MITIGATION_STRICT_HANDLE_CHECKS_ALWAYS_ON
    | MITIGATION_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON
    | MITIGATION_EXTENSION_POINT_DISABLE_ALWAYS_ON
    | MITIGATION_FONT_DISABLE_ALWAYS_ON
    | MITIGATION_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON
    | MITIGATION_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON
    | MITIGATION_IMAGE_LOAD_PREFER_SYSTEM32_ALWAYS_ON;

/// One sandboxed process. Dropping it kills the process (the job is kill-on-close).
pub struct SandboxedChild {
    process: OwnedHandle,
    job: OwnedHandle,
    port: OwnedHandle,
    pid: u32,
    memory_limit_hit: AtomicBool,
    /// The watch on its committed memory, when it has a cap.
    watch: Option<MemoryWatch>,
    /// Its own AppContainer SID (no other process holds it).
    package: String,
    /// Its AppContainer's profile, deleted last: after the job (kill-on-close) ends the process.
    _profile: Profile,
}

impl Drop for SandboxedChild {
    /// Ends the process and waits (briefly) for it to be gone before its profile is deleted (the
    /// fields drop after this): a profile whose process is still exiting may not delete. Its
    /// memory watch ends with it (or at its next look), and its handles close here, before the
    /// job's and the process's own.
    fn drop(&mut self) {
        if let Some(watch) = &self.watch {
            watch.state.stop.store(true, Ordering::Relaxed);
        }
        let _ = self.kill();
        let _ = self.wait_timeout(Duration::from_secs(2));
        if let Some(thread) = self.watch.as_mut().and_then(|w| w.thread.take()) {
            let _ = thread.join();
        }
    }
}

impl SandboxedChild {
    /// Its own AppContainer SID, as a string.
    pub fn package_sid(&self) -> &str {
        &self.package
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The process handle (for duplicating handles into it, or waiting on it).
    pub fn process_handle(&self) -> RawHandle {
        self.process.as_raw_handle()
    }

    /// Kills the process (and anything in its job), as writing `cgroup.kill` does.
    pub fn kill(&self) -> io::Result<()> {
        // SAFETY: plain FFI on the job we own.
        if unsafe { TerminateJobObject(self.job.as_raw_handle() as HANDLE, EXIT_KILLED) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The exit code, if the process has exited.
    pub fn try_wait(&self) -> io::Result<Option<u32>> {
        self.wait_timeout(Duration::ZERO)
    }

    /// Waits at most `timeout` for the process to exit.
    pub fn wait_timeout(&self, timeout: Duration) -> io::Result<Option<u32>> {
        let ms = timeout.as_millis().min(u32::MAX as u128 - 1) as u32;
        // SAFETY: plain FFI on the process we own.
        match unsafe { WaitForSingleObject(self.process.as_raw_handle() as HANDLE, ms) } {
            WAIT_OBJECT_0 => {
                let mut code = 0u32;
                // SAFETY: plain FFI.
                if unsafe { GetExitCodeProcess(self.process.as_raw_handle() as HANDLE, &mut code) }
                    == 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(Some(code))
            }
            WAIT_TIMEOUT => Ok(None),
            _ => Err(io::Error::last_os_error()),
        }
    }

    /// Waits for the process to exit.
    pub fn wait(&self) -> io::Result<u32> {
        loop {
            if let Some(c) = self.wait_timeout(Duration::from_secs(3600))? {
                return Ok(c);
            }
        }
    }

    /// Whether the job hit its memory cap, as a cgroup's `oom_kill`: an allocation was refused, or
    /// the miner's watch ended it for what it held ([`Self::ended_by_watch`]: memory past the cap,
    /// or kernel memory past its role's bounds on threads and handles).
    pub fn memory_limit_hit(&self) -> bool {
        loop {
            let mut msg = 0u32;
            let mut key = 0usize;
            let mut ov: *mut OVERLAPPED = std::ptr::null_mut();
            // SAFETY: plain FFI on the port we own; non-blocking.
            let got = unsafe {
                GetQueuedCompletionStatus(
                    self.port.as_raw_handle() as HANDLE,
                    &mut msg,
                    &mut key,
                    &mut ov,
                    0,
                )
            };
            if got == 0 {
                break;
            }
            if msg == JOB_OBJECT_MSG_JOB_MEMORY_LIMIT || msg == JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT
            {
                self.memory_limit_hit.store(true, Ordering::Relaxed);
            }
        }
        self.memory_limit_hit.load(Ordering::Relaxed) || self.ended_by_watch().is_some()
    }

    /// Why the miner's watch ended the process's job (the module docs' watch). `None` if it did
    /// not.
    pub fn ended_by_watch(&self) -> Option<WatchEnd> {
        self.watch.as_ref()?.state.ended.get().copied()
    }

    /// What the process held when the miner ended its job for it: more than its cap, sections and
    /// kernel pool included. `None` if that never happened (nor if it was ended for its threads or
    /// handles).
    pub fn memory_over_cap(&self) -> Option<Committed> {
        match self.ended_by_watch()? {
            WatchEnd::Memory { held, .. } => Some(held),
            WatchEnd::Threads { .. } | WatchEnd::Handles { .. } => None,
        }
    }

    /// The most threads the process ran at any look of its watch, and the most handles it held (0
    /// without a cap): sampled, as [`Self::peak_shared_memory`] is.
    pub fn peak_threads_and_handles(&self) -> (u32, u32) {
        self.watch.as_ref().map_or((0, 0), |w| {
            (
                w.state.peak_threads.load(Ordering::Relaxed),
                w.state.peak_handles.load(Ordering::Relaxed),
            )
        })
    }

    /// What the process has committed now.
    pub fn committed_memory(&self) -> io::Result<Committed> {
        committed_of(self.process.as_raw_handle() as HANDLE)
    }

    /// The most the process held in shared sections at any look of its watch, in bytes (0 without
    /// a cap): sampled, so a section that came and went between two looks is not in it.
    pub fn peak_shared_memory(&self) -> u64 {
        self.watch
            .as_ref()
            .map_or(0, |w| w.state.peak_shared.load(Ordering::Relaxed))
    }

    /// The job's peak committed memory, in bytes: private commit, as the job object counts it
    /// (sections are not in it: [`Self::peak_shared_memory`]).
    pub fn peak_memory(&self) -> u64 {
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: plain FFI with a correctly sized buffer.
        let ok = unsafe {
            QueryInformationJobObject(
                self.job.as_raw_handle() as HANDLE,
                JobObjectExtendedLimitInformation,
                &mut info as *mut _ as *mut _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            0
        } else {
            info.PeakJobMemoryUsed as u64
        }
    }
}

/// The exit code a killed sandboxed process reports.
pub const EXIT_KILLED: u32 = 0xDEAD;

/// What a process holds, as the system charges it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Committed {
    /// Private commit (heaps, stacks, copy-on-write pages): what a job object's cap counts.
    pub private: u64,
    /// Shared commit: every pagefile-backed section the process holds a handle to or has a view
    /// of, each counted whole and once, whoever created it. Charged to no job.
    pub shared: u64,
    /// Kernel pool charged to the process, paged and nonpaged (`QuotaPagedPoolUsage` +
    /// `QuotaNonPagedPoolUsage`): what its objects hold in the kernel where Windows charges it to
    /// the process, such as data written into its pipes and not read, packets queued on its
    /// completion ports and I/O it has pending (measured: 64 MiB of unread pipe data and 114 MiB of
    /// packets on one port were charged here, under a 64 MiB cap that refused none of it). Charged
    /// to no job either.
    pub pool: u64,
}

impl Committed {
    pub fn total(&self) -> u64 {
        self.private
            .saturating_add(self.shared)
            .saturating_add(self.pool)
    }
}

impl std::fmt::Display for Committed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} bytes ({} committed private, {} in shared sections, {} of kernel pool)",
            self.total(),
            self.private,
            self.shared,
            self.pool
        )
    }
}

/// Why the miner's watch ended a sandboxed process's job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchEnd {
    /// It held more than its memory cap (`cap` bytes): private and shared commit and kernel pool
    /// together.
    Memory { held: Committed, cap: u64 },
    /// It ran more threads than its role may ([`Role::max_threads`]).
    Threads { threads: u32, bound: u32 },
    /// It held more handles than its role may ([`Role::max_handles`]).
    Handles { handles: u32, bound: u32 },
}

impl std::fmt::Display for WatchEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WatchEnd::Memory { held, cap } => {
                write!(f, "it held {held}, over its memory cap of {cap} bytes")
            }
            WatchEnd::Threads { threads, bound } => write!(
                f,
                "it ran {threads} threads, over the {bound} a process of its role may run"
            ),
            WatchEnd::Handles { handles, bound } => write!(
                f,
                "it held {handles} handles, over the {bound} a process of its role may hold"
            ),
        }
    }
}

/// `PROCESS_MEMORY_COUNTERS_EX2` (psapi.h).
#[repr(C)]
struct ProcessMemoryCountersEx2 {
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
    private_usage: usize,
    private_working_set_size: usize,
    shared_commit_usage: u64,
}

#[link(name = "kernel32")]
extern "system" {
    fn K32GetProcessMemoryInfo(
        process: HANDLE,
        counters: *mut ProcessMemoryCountersEx2,
        cb: u32,
    ) -> i32;
}

/// What the process `process` (a handle that may query it) has committed. An error on a Windows
/// that does not report shared commit: one that predates this version of the structure fills an
/// older one and still reports success (measured), leaving the size it wrote in `cb` and the new
/// fields as they were.
fn committed_of(process: HANDLE) -> io::Result<Committed> {
    const UNWRITTEN: u64 = u64::MAX;
    let size = std::mem::size_of::<ProcessMemoryCountersEx2>() as u32;
    // SAFETY: plain data, all zeros valid.
    let mut counters: ProcessMemoryCountersEx2 = unsafe { std::mem::zeroed() };
    counters.cb = size;
    counters.shared_commit_usage = UNWRITTEN;
    // SAFETY: plain FFI with a buffer of the stated size.
    if unsafe { K32GetProcessMemoryInfo(process, &mut counters, size) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if counters.cb < size || counters.shared_commit_usage == UNWRITTEN {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this Windows does not report a process's shared commit (it needs Windows 10 22H2 or \
             Windows 11 22H2 with the September 2023 update, or later)",
        ));
    }
    Ok(Committed {
        private: counters.private_usage as u64,
        shared: counters.shared_commit_usage,
        pool: (counters.quota_paged_pool_usage as u64)
            .saturating_add(counters.quota_non_paged_pool_usage as u64),
    })
}

/// How often a capped process is measured against its cap and its role's bounds (see the module
/// docs). The pause is a timed wait on the process, so it is as coarse as the system's timer: up
/// to about 16 ms longer.
pub const MEMORY_WATCH_EVERY: Duration = Duration::from_millis(20);
/// Measurements in a row that may fail while the process still runs before its job is ended
/// unmeasured (a second of them): a capped process is not left running unwatched. One that is
/// exiting may fail a few on its way out.
const MEMORY_WATCH_FAILURES: u32 = 50;
/// How often the watch also counts a process's threads in the system's process list. At every
/// look it counts the threads it can open ([`threads_of`]), which is cheap; but a process can make
/// a thread whose access list keeps the miner out, and that count passes over it (measured). The
/// list holds every thread, whatever its access list says, and reading it takes several
/// milliseconds on a busy host (7.6 ms measured), so it is read at most this often, once for all
/// the watches of the miner.
pub const THREAD_CENSUS_EVERY: Duration = Duration::from_secs(1);
/// Reads of the process list in a row that may fail before the job is ended unmeasured.
const THREAD_CENSUS_FAILURES: u32 = 3;

/// What the watch holds one process to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bounds {
    /// Its memory cap, in bytes.
    memory: u64,
    /// [`Role::max_threads`].
    threads: u32,
    /// [`Role::max_handles`].
    handles: u32,
}

impl Bounds {
    fn of(role: Role, memory: u64) -> Self {
        Self {
            memory,
            threads: role.max_threads(),
            handles: role.max_handles(),
        }
    }

    /// Why a process that holds `held`, runs `threads` threads and holds `handles` handles is past
    /// these bounds, if it is.
    fn judge(&self, held: Committed, threads: u32, handles: u32) -> Option<WatchEnd> {
        if held.total() > self.memory {
            Some(WatchEnd::Memory {
                held,
                cap: self.memory,
            })
        } else if threads > self.threads {
            Some(WatchEnd::Threads {
                threads,
                bound: self.threads,
            })
        } else if handles > self.handles {
            Some(WatchEnd::Handles {
                handles,
                bound: self.handles,
            })
        } else {
            None
        }
    }
}

/// The watch on one capped process (the module docs).
struct MemoryWatch {
    state: Arc<WatchState>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[derive(Default)]
struct WatchState {
    /// Set when the child is dropped: the watch ends at its next look.
    stop: AtomicBool,
    /// Why the watch ended the process's job, if it did.
    ended: OnceLock<WatchEnd>,
    /// The most it held in shared sections at any look.
    peak_shared: AtomicU64,
    /// The most threads it ran, and handles it held, at any look.
    peak_threads: AtomicU32,
    peak_handles: AtomicU32,
}

impl MemoryWatch {
    /// Starts the watch on `process` (process id `pid`, in `job`, held to `bounds`). Call it before
    /// the process runs. It measures once first: where that fails (a Windows that does not report
    /// shared commit, or whose process list cannot be read), no capped process is started.
    fn start(
        process: &OwnedHandle,
        pid: u32,
        job: &OwnedHandle,
        bounds: Bounds,
    ) -> Result<Self, SandboxError> {
        let failed =
            |what: &'static str| move |source: io::Error| SandboxError::Os { what, source };
        let p = process.as_raw_handle() as HANDLE;
        committed_of(p).map_err(failed("measuring the sandboxed process's committed memory"))?;
        handle_count(p).map_err(failed("counting the sandboxed process's handles"))?;
        threads_of(p, bounds.threads)
            .map_err(failed("counting the sandboxed process's threads"))?;
        census_threads(pid, None).map_err(failed("reading the system's process list"))?;
        // Handles of its own: the watch outlives no handle it uses, whatever the child's owner does.
        let own = |h: &OwnedHandle| {
            h.try_clone()
                .map_err(failed("duplicating a handle for the memory watch"))
        };
        let (process, job) = (own(process)?, own(job)?);
        let state = Arc::new(WatchState::default());
        let thread = std::thread::Builder::new()
            .name("witness-memory-watch".into())
            .stack_size(64 << 10)
            .spawn({
                let state = state.clone();
                move || watch(&process, pid, &job, bounds, &state)
            })
            .map_err(failed("starting the memory watch"))?;
        Ok(Self {
            state,
            thread: Some(thread),
        })
    }
}

/// The watch's thread: until the process is gone (or its owner dropped it), measures it every
/// [`MEMORY_WATCH_EVERY`], counts its threads in the process list every [`THREAD_CENSUS_EVERY`],
/// and ends its job once it is past one of `bounds`.
fn watch(process: &OwnedHandle, pid: u32, job: &OwnedHandle, bounds: Bounds, state: &WatchState) {
    let (process, job) = (
        process.as_raw_handle() as HANDLE,
        job.as_raw_handle() as HANDLE,
    );
    let end = || {
        // SAFETY: plain FFI on a job handle this thread owns.
        unsafe { TerminateJobObject(job, EXIT_KILLED) };
    };
    // Recorded before the job ends: whoever sees it gone sees why.
    let end_for = |why: WatchEnd| {
        let _ = state.ended.set(why);
        end();
    };
    let started = Instant::now();
    let mut census_due = started + THREAD_CENSUS_EVERY;
    let (mut failures, mut census_failures) = (0u32, 0u32);
    loop {
        // The pause between two measurements: it ends at once when the process does.
        // SAFETY: plain FFI on a process handle this thread owns.
        match unsafe { WaitForSingleObject(process, MEMORY_WATCH_EVERY.as_millis() as u32) } {
            WAIT_TIMEOUT => {}
            WAIT_OBJECT_0 => return,
            // A wait that fails on a handle of our own: nothing can be watched.
            _ => return end(),
        }
        if state.stop.load(Ordering::Relaxed) {
            return;
        }
        let measured = committed_of(process).and_then(|held| {
            Ok((
                held,
                threads_of(process, bounds.threads)?,
                handle_count(process)?,
            ))
        });
        match measured {
            Ok((held, threads, handles)) => {
                failures = 0;
                state.peak_shared.fetch_max(held.shared, Ordering::Relaxed);
                state.peak_threads.fetch_max(threads, Ordering::Relaxed);
                state.peak_handles.fetch_max(handles, Ordering::Relaxed);
                if let Some(why) = bounds.judge(held, threads, handles) {
                    return end_for(why);
                }
            }
            Err(_) => {
                failures += 1;
                if failures >= MEMORY_WATCH_FAILURES {
                    return end();
                }
            }
        }
        if Instant::now() >= census_due {
            census_due = Instant::now() + THREAD_CENSUS_EVERY;
            match census_threads(pid, Some(started)) {
                Ok(Some(threads)) => {
                    census_failures = 0;
                    state.peak_threads.fetch_max(threads, Ordering::Relaxed);
                    if threads > bounds.threads {
                        return end_for(WatchEnd::Threads {
                            threads,
                            bound: bounds.threads,
                        });
                    }
                }
                // Not in a list read after it started: it is exiting.
                Ok(None) => census_failures = 0,
                Err(_) => {
                    census_failures += 1;
                    if census_failures >= THREAD_CENSUS_FAILURES {
                        return end();
                    }
                }
            }
        }
    }
}

/// How many handles `process` holds.
fn handle_count(process: HANDLE) -> io::Result<u32> {
    let mut handles = 0u32;
    // SAFETY: plain FFI on a process handle the caller holds.
    if unsafe { GetProcessHandleCount(process, &mut handles) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(handles)
}

#[link(name = "ntdll")]
extern "system" {
    fn NtGetNextThread(
        process: HANDLE,
        thread: HANDLE,
        access: u32,
        attributes: u32,
        flags: u32,
        next: *mut HANDLE,
    ) -> i32;
    fn NtQuerySystemInformation(
        class: u32,
        info: *mut core::ffi::c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
}

/// How many threads of `process` (a handle with every right) this process may open, counted up to
/// `limit` + 1: every thread of an honest sandboxed process, whose threads each grant their owner,
/// the miner's user, `SYNCHRONIZE` (the descriptors in [`spawn`] and the threads' own lock). One a
/// process made closed to the miner is passed over here; [`census_threads`] counts it.
fn threads_of(process: HANDLE, limit: u32) -> io::Result<u32> {
    const STATUS_NO_MORE_ENTRIES: i32 = 0x8000_001A_u32 as i32;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    let mut threads = 0u32;
    let mut current: HANDLE = std::ptr::null_mut();
    loop {
        let mut next: HANDLE = std::ptr::null_mut();
        // SAFETY: plain FFI; `current` is null or a thread handle from the previous call, closed
        // here once the call has used it.
        let status = unsafe { NtGetNextThread(process, current, SYNCHRONIZE, 0, 0, &mut next) };
        if !current.is_null() {
            // SAFETY: a handle this function opened.
            unsafe { CloseHandle(current) };
        }
        if status == STATUS_NO_MORE_ENTRIES {
            return Ok(threads);
        }
        if status < 0 {
            return Err(io::Error::other(format!(
                "NtGetNextThread: status {status:#010x}"
            )));
        }
        threads += 1;
        if threads > limit {
            // SAFETY: the handle the call above opened.
            unsafe { CloseHandle(next) };
            return Ok(threads);
        }
        current = next;
    }
}

/// The system's process list as last read ([`census_threads`]): when, and each process's thread
/// count by process id.
type Census = (Instant, std::collections::HashMap<u32, u32>);
static CENSUS: std::sync::Mutex<Option<Census>> = std::sync::Mutex::new(None);

/// Process `pid`'s threads by the system's process list: the list read last, or read now if that
/// was [`THREAD_CENSUS_EVERY`] ago or more, or before `fresh_from`. `Ok(None)`: `pid` is not in it.
fn census_threads(pid: u32, fresh_from: Option<Instant>) -> io::Result<Option<u32>> {
    let mut census = CENSUS.lock().unwrap_or_else(|p| p.into_inner());
    let stale = census.as_ref().is_none_or(|(at, _)| {
        at.elapsed() >= THREAD_CENSUS_EVERY || fresh_from.is_some_and(|from| *at < from)
    });
    if stale {
        *census = Some((Instant::now(), read_census()?));
    }
    Ok(census
        .as_ref()
        .and_then(|(_, threads)| threads.get(&pid).copied()))
}

/// Each process's thread count by process id, from `NtQuerySystemInformation`'s
/// `SystemProcessInformation` (winternl.h's `SYSTEM_PROCESS_INFORMATION`, 64-bit: the next entry's
/// offset at 0, `NumberOfThreads` at 4, `UniqueProcessId` at 0x50). It needs no privilege, and it
/// lists every process and counts every thread whatever their access lists say.
fn read_census() -> io::Result<std::collections::HashMap<u32, u32>> {
    const SYSTEM_PROCESS_INFORMATION: u32 = 5;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
    // A list past this is not read (it takes about 1 MiB on a busy desktop).
    const MAX_BYTES: usize = 256 << 20;
    if cfg!(not(target_pointer_width = "64")) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the process list is read in its 64-bit layout",
        ));
    }
    let mut buf: Vec<u64> = vec![0; (1 << 20) / 8];
    loop {
        let mut needed = 0u32;
        // SAFETY: a buffer of the length passed.
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
                &mut needed,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            // Room for what it needs now and for processes that start meanwhile.
            let want = (needed as usize).max(buf.len() * 8).saturating_mul(2);
            if want > MAX_BYTES {
                return Err(io::Error::other("the process list is larger than 256 MiB"));
            }
            buf = vec![0; want.div_ceil(8)];
            continue;
        }
        if status < 0 {
            return Err(io::Error::other(format!(
                "NtQuerySystemInformation: status {status:#010x}"
            )));
        }
        break;
    }
    // SAFETY: the buffer's own bytes.
    let bytes: &[u8] = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast(), buf.len() * 8) };
    let u32_at = |at: usize| -> Option<u32> {
        Some(u32::from_ne_bytes(
            bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
        ))
    };
    let u64_at = |at: usize| -> Option<u64> {
        Some(u64::from_ne_bytes(
            bytes.get(at..at.checked_add(8)?)?.try_into().ok()?,
        ))
    };
    let unreadable = || io::Error::new(io::ErrorKind::InvalidData, "the process list is malformed");
    let mut threads = std::collections::HashMap::new();
    let mut at = 0usize;
    // Each entry starts past the previous one, and every one is inside the buffer: bounded.
    loop {
        let (Some(next), Some(count), Some(pid)) = (u32_at(at), u32_at(at + 4), u64_at(at + 0x50))
        else {
            return Err(unreadable());
        };
        threads.insert(pid as u32, count);
        if next == 0 {
            return Ok(threads);
        }
        at = at.checked_add(next as usize).ok_or_else(unreadable)?;
    }
}

/// The priority class a sandboxed process's job holds it to: the one Windows gives a child of this
/// process anyway (normal, or this process's own when that is below normal or idle, which a child
/// inherits), so an honest process runs as it would without the limit. Without it a process may
/// raise its own class to high (no privilege needed), whose threads then run before every
/// normal-priority thread of the miner and its workers (measured: a busy one outside the job got
/// nothing of the CPU they shared, with no CPU weight). With it, raising the class is ignored.
fn sandbox_priority_class() -> u32 {
    // SAFETY: plain FFI on this process's pseudo-handle.
    match unsafe { GetPriorityClass(GetCurrentProcess()) } {
        IDLE_PRIORITY_CLASS => IDLE_PRIORITY_CLASS,
        BELOW_NORMAL_PRIORITY_CLASS => BELOW_NORMAL_PRIORITY_CLASS,
        _ => NORMAL_PRIORITY_CLASS,
    }
}

/// Quotes one argument for `CommandLineToArgvW` / the CRT, as std does.
fn quote_arg(arg: &OsStr, out: &mut Vec<u16>) {
    let w: Vec<u16> = arg.encode_wide().collect();
    let needs = w.is_empty()
        || w.iter()
            .any(|&c| c == b' ' as u16 || c == b'\t' as u16 || c == b'"' as u16);
    if !needs {
        out.extend_from_slice(&w);
        return;
    }
    out.push(b'"' as u16);
    let mut backslashes = 0usize;
    for &c in &w {
        if c == b'\\' as u16 {
            backslashes += 1;
        } else {
            if c == b'"' as u16 {
                out.extend(std::iter::repeat_n(b'\\' as u16, backslashes + 1));
            }
            backslashes = 0;
        }
        out.push(c);
    }
    out.extend(std::iter::repeat_n(b'\\' as u16, backslashes));
    out.push(b'"' as u16);
}

/// Creates `program` inside `role`'s sandbox with `limits`, inheriting exactly `inherit` (each
/// duplicated as an inheritable handle for this process alone) and with the arguments `args`
/// builds from the handle values the child will see, in `inherit`'s order. The program must have
/// been granted to the role's SID ([`grant_program`]), and must import no DLL from its own
/// directory ([`imported_local_dlls`]; refused otherwise).
pub fn spawn(
    program: &Path,
    role: Role,
    limits: Limits,
    inherit: &[RawHandle],
    args: impl FnOnce(&[usize]) -> Vec<OsString>,
) -> Result<SandboxedChild, SandboxError> {
    spawn_with_stderr(program, role, limits, inherit, None, args)
}

/// [`spawn`], with `stderr` (a pipe's write end, say) as the child's standard error: its own
/// diagnostics, which would otherwise go nowhere (a sandboxed process has no console). Standard
/// input and output are none.
pub fn spawn_with_stderr(
    program: &Path,
    role: Role,
    limits: Limits,
    inherit: &[RawHandle],
    stderr: Option<RawHandle>,
    args: impl FnOnce(&[usize]) -> Vec<OsString>,
) -> Result<SandboxedChild, SandboxError> {
    // A program that loads DLLs from its own directory cannot run here (see `grant_program`).
    match imported_local_dlls(program) {
        Ok(local) if !local.is_empty() => {
            return Err(SandboxError::Invalid(format!(
                "{} imports {} from its own directory, which its AppContainer may not read and which \
                 must not be granted to it (the miner's Low-integrity workers load them): build it with \
                 `-C target-feature=+crt-static`",
                program.display(),
                local.join(", ")
            )))
        }
        Ok(_) => {}
        // Unreadable or not an image: it would not start in its sandbox either; say why here.
        Err(e) => {
            return Err(SandboxError::Invalid(format!("{}: its imports cannot be read: {e}", program.display())))
        }
    }
    // Its own AppContainer, holding its role's capability (which its files are granted to).
    let (sid, profile) = own_container(role)?;
    let capability = container_sid(role)?;
    // The job, with every limit set before any process is in it.
    // SAFETY: plain FFI.
    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job.is_null() {
        return Err(os("creating a job object"));
    }
    // SAFETY: just created.
    let job = unsafe { OwnedHandle::from_raw_handle(job as RawHandle) };
    let jh = job.as_raw_handle() as HANDLE;
    let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_PRIORITY_CLASS;
    ext.BasicLimitInformation.ActiveProcessLimit = limits.active_processes.max(1);
    ext.BasicLimitInformation.PriorityClass = sandbox_priority_class();
    if let Some(m) = limits.memory_bytes {
        ext.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        ext.JobMemoryLimit = m as usize;
    }
    // SAFETY: plain FFI with correctly sized structures.
    unsafe {
        if SetInformationJobObject(
            jh,
            JobObjectExtendedLimitInformation,
            &ext as *const _ as *const _,
            std::mem::size_of_val(&ext) as u32,
        ) == 0
        {
            return Err(os("setting the job's limits"));
        }
        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: 0xFF,
        };
        if SetInformationJobObject(
            jh,
            JobObjectBasicUIRestrictions,
            &ui as *const _ as *const _,
            std::mem::size_of_val(&ui) as u32,
        ) == 0
        {
            return Err(os("setting the job's UI restrictions"));
        }
        let mut cpu: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION = std::mem::zeroed();
        cpu.ControlFlags =
            JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_WEIGHT_BASED;
        cpu.Anonymous.Weight = limits.cpu_weight.unwrap_or(DEFAULT_CPU_WEIGHT).clamp(1, 9);
        // Where Windows refuses a CPU rate (Dynamic Fair Share Scheduling, the default on a Remote
        // Desktop session host: error 50, documented), the sandbox runs without its weight rather
        // than not at all; a weight only orders the sandboxes' CPU share.
        if SetInformationJobObject(
            jh,
            JobObjectCpuRateControlInformation,
            &cpu as *const _ as *const _,
            std::mem::size_of_val(&cpu) as u32,
        ) == 0
        {
            let e = os("setting the job's CPU weight");
            if !matches!(&e, SandboxError::Os { source, .. } if source.raw_os_error() == Some(50)) {
                return Err(e);
            }
        }
    }
    // The completion port that reports a memory-limit hit.
    // SAFETY: plain FFI.
    let port = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, std::ptr::null_mut(), 0, 1) };
    if port.is_null() {
        return Err(os("creating a completion port"));
    }
    // SAFETY: just created.
    let port = unsafe { OwnedHandle::from_raw_handle(port as RawHandle) };
    let assoc = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
        CompletionKey: jh,
        CompletionPort: port.as_raw_handle() as HANDLE,
    };
    // SAFETY: plain FFI.
    if unsafe {
        SetInformationJobObject(
            jh,
            JobObjectAssociateCompletionPortInformation,
            &assoc as *const _ as *const _,
            std::mem::size_of_val(&assoc) as u32,
        )
    } == 0
    {
        return Err(os("associating the job's completion port"));
    }

    // Inheritable duplicates of the handles to pass, for this child only (the handle list below
    // names them; nothing else of the miner's is inherited), while no child of the miner's is
    // started with std, which would get them too.
    let window = zkminer_prover_protocol::proc::inherit_lock();
    let mut dups: Vec<OwnedHandle> = Vec::with_capacity(inherit.len());
    for &h in inherit {
        let mut d: HANDLE = std::ptr::null_mut();
        // SAFETY: plain FFI; the caller's handle stays theirs.
        let ok = unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                h as HANDLE,
                GetCurrentProcess(),
                &mut d,
                0,
                1,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if ok == 0 {
            return Err(os("duplicating a handle to pass"));
        }
        // SAFETY: just duplicated.
        dups.push(unsafe { OwnedHandle::from_raw_handle(d as RawHandle) });
    }
    let values: Vec<usize> = dups.iter().map(|d| d.as_raw_handle() as usize).collect();
    // The standard-error handle, inheritable like the others and on the same list.
    let stderr_dup = match stderr {
        Some(h) => {
            let mut d: HANDLE = std::ptr::null_mut();
            // SAFETY: plain FFI; the caller's handle stays theirs.
            if unsafe {
                DuplicateHandle(
                    GetCurrentProcess(),
                    h as HANDLE,
                    GetCurrentProcess(),
                    &mut d,
                    0,
                    1,
                    DUPLICATE_SAME_ACCESS,
                )
            } == 0
            {
                return Err(os("duplicating the standard-error handle"));
            }
            // SAFETY: just duplicated.
            Some(unsafe { OwnedHandle::from_raw_handle(d as RawHandle) })
        }
        None => None,
    };
    let mut handle_list: Vec<HANDLE> = dups.iter().map(|d| d.as_raw_handle() as HANDLE).collect();
    if let Some(e) = &stderr_dup {
        handle_list.push(e.as_raw_handle() as HANDLE);
    }

    let mut cmdline: Vec<u16> = Vec::new();
    quote_arg(program.as_os_str(), &mut cmdline);
    for a in args(&values) {
        cmdline.push(b' ' as u16);
        quote_arg(&a, &mut cmdline);
    }
    cmdline.push(0);

    // The environment: `SystemRoot` (the C runtime and Winsock want it) and `LOCALAPPDATA`, which
    // AppContainer creation requires (it fails with ERROR_ENVVAR_NOT_FOUND without it): the miner's
    // own value, kept as it is (the child cannot write there). Nothing else of the miner's.
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| OsString::from(r"C:\Windows"));
    let local = std::env::var_os("LOCALAPPDATA").unwrap_or_else(|| root.clone());
    let mut env: Vec<u16> = Vec::new();
    for (k, v) in [("SystemRoot", &root), ("LOCALAPPDATA", &local)] {
        env.extend(OsStr::new(k).encode_wide());
        env.push(b'=' as u16);
        env.extend(v.encode_wide());
        env.push(0);
    }
    env.push(0);
    let cwd = wide(&root);

    let mut capabilities = [windows_sys::Win32::Security::SID_AND_ATTRIBUTES {
        Sid: capability.as_psid(),
        Attributes: 0x0000_0004, // SE_GROUP_ENABLED
    }];
    let caps = SECURITY_CAPABILITIES {
        AppContainerSid: sid.as_psid(),
        Capabilities: capabilities.as_mut_ptr(),
        CapabilityCount: 1,
        Reserved: 0,
    };
    let mitigations: u64 = MITIGATIONS;
    let child_policy: u32 = CHILD_PROCESS_RESTRICTED;
    let jobs: [HANDLE; 1] = [jh];
    let attr_count = if handle_list.is_empty() { 4 } else { 5 };

    let mut size = 0usize;
    // SAFETY: the size query.
    unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), attr_count, 0, &mut size) };
    let mut attr_buf = vec![0u8; size];
    let attrs: LPPROC_THREAD_ATTRIBUTE_LIST = attr_buf.as_mut_ptr() as _;
    // SAFETY: a buffer of the size asked for.
    if unsafe { InitializeProcThreadAttributeList(attrs, attr_count, 0, &mut size) } == 0 {
        return Err(os("initializing the attribute list"));
    }
    struct AttrList(LPPROC_THREAD_ATTRIBUTE_LIST);
    impl Drop for AttrList {
        fn drop(&mut self) {
            // SAFETY: initialized above.
            unsafe { DeleteProcThreadAttributeList(self.0) };
        }
    }
    let _attrs_guard = AttrList(attrs);
    let update = |attr: usize,
                  ptr: *const std::ffi::c_void,
                  len: usize,
                  what: &'static str|
     -> Result<(), SandboxError> {
        // SAFETY: each value lives until after CreateProcessW below.
        if unsafe {
            UpdateProcThreadAttribute(
                attrs,
                0,
                attr,
                ptr,
                len,
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        } == 0
        {
            return Err(os(what));
        }
        Ok(())
    };
    update(
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
        &caps as *const _ as _,
        std::mem::size_of_val(&caps),
        "the AppContainer attribute",
    )?;
    update(
        PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY as usize,
        &mitigations as *const _ as _,
        std::mem::size_of_val(&mitigations),
        "the mitigation attribute",
    )?;
    update(
        PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY as usize,
        &child_policy as *const _ as _,
        std::mem::size_of_val(&child_policy),
        "the child-process attribute",
    )?;
    update(
        PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
        jobs.as_ptr() as _,
        std::mem::size_of_val(&jobs),
        "the job attribute",
    )?;
    if !handle_list.is_empty() {
        update(
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            handle_list.as_ptr() as _,
            handle_list.len() * std::mem::size_of::<HANDLE>(),
            "the handle-list attribute",
        )?;
    }

    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    si.lpAttributeList = attrs;
    if let Some(e) = &stderr_dup {
        si.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = std::ptr::null_mut();
        si.StartupInfo.hStdOutput = std::ptr::null_mut();
        si.StartupInfo.hStdError = e.as_raw_handle() as HANDLE;
    }
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let app = wide(program.as_os_str());
    // Created already closed to the GPU workers: SYSTEM, the marker SID and its own package SID
    // every right (the creator's handles are checked against the child's AppContainer token, so
    // both are needed for the miner's to carry them), its owner only to wait. The workers hold the
    // marker deny-only (`zkminer_prover_protocol::logon`), so a Low worker gets nothing in the
    // moment before `lock_down`, where a label cannot be set yet (one at creation needs a privilege:
    // the process is Low from its first instruction). Another job's process, of the same role or
    // not, holds the marker but runs in an AppContainer of its own, without this one's SID: it gets
    // nothing either.
    let birth = Descriptor::new(&birth_sddl(&sid)?)?;
    let process_sa = birth.attributes();
    let thread_sa = birth.attributes();
    // SAFETY: every pointer is valid for the call; the command line is mutable as required.
    let ok = unsafe {
        CreateProcessW(
            app.as_ptr(),
            cmdline.as_mut_ptr(),
            &process_sa,
            &thread_sa,
            if handle_list.is_empty() { 0 } else { 1 },
            // No console at all: a console would need a conhost.exe child, which the child-process policy
            // refuses (the process then fails to start with STATUS_DLL_INIT_FAILED).
            EXTENDED_STARTUPINFO_PRESENT
                | CREATE_SUSPENDED
                | DETACHED_PROCESS
                | CREATE_UNICODE_ENVIRONMENT,
            env.as_ptr() as _,
            cwd.as_ptr(),
            &si.StartupInfo,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(os("creating the sandboxed process"));
    }
    // SAFETY: from CreateProcessW.
    let (process, thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(pi.hProcess as RawHandle),
            OwnedHandle::from_raw_handle(pi.hThread as RawHandle),
        )
    };
    drop(dups);
    drop(stderr_dup);
    drop(window);
    let mut child = SandboxedChild {
        process,
        job,
        port,
        pid: pi.dwProcessId,
        memory_limit_hit: AtomicBool::new(false),
        watch: None,
        package: sid.to_string_sid(),
        _profile: profile,
    };
    // Before its first instruction: a process and thread no Low-integrity process can open, and a
    // token whose default DACL closes everything it creates (the threads its loader starts before
    // its `main` included) to the GPU workers and to every other process of the sandbox. Until here
    // they carry the creation descriptor (`birth_sddl`): SYSTEM, the marker and its own
    // AppContainer SID. The threads it starts itself are also locked by their own hook
    // (`zkminer_prover_protocol::threads::keep_threads_locked`, first thing in each `main`).
    let narrowed =
        lock_down(child.process.as_raw_handle(), thread.as_raw_handle()).and_then(|()| {
            match zkminer_prover_protocol::logon::narrow_default_dacl_of(
                std::os::windows::io::AsHandle::as_handle(&child.process),
            ) {
                Ok(true) => Ok(()),
                Ok(false) => Err(SandboxError::Invalid(
                    "the sandboxed process is not in an AppContainer".into(),
                )),
                Err(e) => Err(SandboxError::Os {
                    what: "narrowing the sandboxed process's default DACL",
                    source: e,
                }),
            }
        });
    if let Err(e) = narrowed {
        let _ = child.kill();
        return Err(e);
    }
    // Watched from before its first instruction: what the job's cap does not count (sections, kernel
    // pool) is measured against it too, and its threads and handles against its role's bounds.
    if let Some(cap) = limits.memory_bytes {
        match MemoryWatch::start(&child.process, child.pid, &child.job, Bounds::of(role, cap)) {
            Ok(watch) => child.watch = Some(watch),
            Err(e) => {
                let _ = child.kill();
                return Err(e);
            }
        }
    }
    // SAFETY: the suspended main thread.
    if unsafe { ResumeThread(thread.as_raw_handle() as HANDLE) } == u32::MAX {
        let e = os("resuming the sandboxed process");
        let _ = child.kill();
        return Err(e);
    }
    Ok(child)
}

/// The descriptor a sandboxed process gets before it runs. Created with the creator's default, it
/// would grant this user every right and carry the child's Low label: any Low-integrity process of
/// the user (a GPU worker running a hostile guest) could open it, inject code, forge an execute's
/// journal or read the broker's key files. So: SYSTEM all; the owner (this user, at Medium: the
/// miner) only to see it, wait for it and end it; and a Medium label refusing read, write and
/// execute up, so a Low process gets no right at all (as the prover's Low workers are locked down,
/// `zkminer_prover::windows_sandbox`). Not the right to duplicate a handle into it: whoever holds
/// that can duplicate the process's own handle to itself out of it, with every right (measured),
/// and so read its memory or run code in it, and the miner, which hands the broker its pipe ends,
/// does that with the handle it created the process with, never by opening it again.
const PROCESS_SDDL: &str = "D:P(A;;0x1FFFFF;;;SY)(A;;0x101001;;;OW)S:(ML;;NWNRNX;;;ME)";
/// What a sandboxed process and its thread are created with, until [`lock_down`]: SYSTEM, the marker
/// SID (`zkminer_prover_protocol::logon::marker_sid`) and the process's own AppContainer SID every right, the
/// owner (this user) only `SYNCHRONIZE` (the `OW` entry also takes away the owner's implicit
/// `WRITE_DAC`). The marker entry is conditional on this user's SID
/// (`zkminer_prover_protocol::logon::marker_ace`): every local logon holds the marker groups, so on
/// its own it would hand the process, until `lock_down`, to every other account of the PC. Read once
/// per process.
fn birth_sddl(package: &ContainerSid) -> Result<String, SandboxError> {
    static MARKER: std::sync::OnceLock<Result<String, String>> = std::sync::OnceLock::new();
    // PROCESS_ALL_ACCESS and THREAD_ALL_ACCESS are both 0x1FFFFF.
    let marker = MARKER
        .get_or_init(|| {
            zkminer_prover_protocol::logon::own_marker_ace("0x1FFFFF").map_err(|e| e.to_string())
        })
        .clone()
        .map_err(|e| SandboxError::Invalid(format!("the marker SID: {e}")))?;
    Ok(format!(
        "D:P(A;;0x1FFFFF;;;SY){marker}(A;;0x1FFFFF;;;{})(A;;0x100000;;;OW)",
        package.to_string_sid()
    ))
}

/// The rights a token gets on an object of `descriptor` (process objects' mapping), by the OS's own
/// `AccessCheck`: for the tests of [`birth_sddl`].
#[cfg(test)]
fn granted(token: &std::os::windows::io::OwnedHandle, descriptor: &Descriptor) -> u32 {
    #[repr(C)]
    struct GenericMapping {
        read: u32,
        write: u32,
        execute: u32,
        all: u32,
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn AccessCheck(
            sd: *mut core::ffi::c_void,
            token: HANDLE,
            desired: u32,
            mapping: *const GenericMapping,
            privileges: *mut core::ffi::c_void,
            privileges_len: *mut u32,
            granted: *mut u32,
            status: *mut i32,
        ) -> i32;
    }
    // PROCESS_ALL_ACCESS and the process object type's generic mapping.
    let mapping = GenericMapping {
        read: 0x0002_0410,
        write: 0x0002_0BEA,
        execute: 0x0012_1001,
        all: 0x001F_FFFF,
    };
    let mut privileges = [0u64; 8];
    let mut len = std::mem::size_of_val(&privileges) as u32;
    let (mut granted, mut status) = (0u32, 0i32);
    // SAFETY: an impersonation token, a valid descriptor, buffers of the sizes passed.
    let ok = unsafe {
        AccessCheck(
            descriptor.0,
            token.as_raw_handle() as HANDLE,
            0x0200_0000, // MAXIMUM_ALLOWED
            &mapping,
            privileges.as_mut_ptr().cast(),
            &mut len,
            &mut granted,
            &mut status,
        )
    };
    assert_ne!(ok, 0, "AccessCheck: {}", io::Error::last_os_error());
    if status != 0 {
        granted
    } else {
        0
    }
}

/// An impersonation token from `primary`, lowered to Low when `low` (a GPU worker's).
#[cfg(test)]
fn impersonation(
    primary: &std::os::windows::io::OwnedHandle,
    low: bool,
) -> std::os::windows::io::OwnedHandle {
    use std::os::windows::io::FromRawHandle;
    #[link(name = "advapi32")]
    extern "system" {
        fn DuplicateTokenEx(
            existing: HANDLE,
            access: u32,
            attributes: *const core::ffi::c_void,
            level: i32,
            kind: i32,
            new: *mut HANDLE,
        ) -> i32;
        fn SetTokenInformation(
            token: HANDLE,
            class: i32,
            info: *const core::ffi::c_void,
            length: u32,
        ) -> i32;
    }
    let mut dup: HANDLE = std::ptr::null_mut();
    // SAFETY: TOKEN_ALL_ACCESS, SecurityImpersonation (2), TokenImpersonation (2), of a token with
    // TOKEN_DUPLICATE.
    let ok = unsafe {
        DuplicateTokenEx(
            primary.as_raw_handle() as HANDLE,
            0x000F_01FF,
            std::ptr::null(),
            2,
            2,
            &mut dup,
        )
    };
    assert_ne!(ok, 0, "{}", io::Error::last_os_error());
    // SAFETY: just made.
    let dup = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(dup as _) };
    if low {
        let mut sid: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x10, 0x00, 0x00];
        #[repr(C)]
        struct Label {
            sid: *mut core::ffi::c_void,
            attributes: u32,
        }
        let label = Label {
            sid: sid.as_mut_ptr().cast(),
            attributes: 0x20,
        };
        // SAFETY: TokenIntegrityLevel (25), a label pointing at a SID that outlives the call.
        let ok = unsafe {
            SetTokenInformation(
                dup.as_raw_handle() as HANDLE,
                25,
                (&label as *const Label).cast(),
                (std::mem::size_of::<Label>() + sid.len()) as u32,
            )
        };
        assert_ne!(ok, 0, "{}", io::Error::last_os_error());
    }
    dup
}

/// The same for its thread: SYSTEM all, the owner query and wait.
const THREAD_SDDL: &str = "D:P(A;;0x1FFFFF;;;SY)(A;;0x100800;;;OW)S:(ML;;NWNRNX;;;ME)";

#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl: *const u16,
        revision: u32,
        descriptor: *mut *mut core::ffi::c_void,
        size: *mut u32,
    ) -> i32;
    fn SetKernelObjectSecurity(
        handle: HANDLE,
        information: u32,
        descriptor: *mut core::ffi::c_void,
    ) -> i32;
}

/// A security descriptor built from SDDL, freed on drop.
struct Descriptor(*mut core::ffi::c_void);

impl Descriptor {
    fn new(sddl: &str) -> Result<Descriptor, SandboxError> {
        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: plain FFI; the descriptor is freed on drop.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                1,
                &mut sd,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(os("building the sandboxed process's descriptor"));
        }
        Ok(Descriptor(sd))
    }

    /// Creation attributes with this descriptor, not inheritable (valid while `self` lives): the
    /// named pipes' (`pipe::PipeSecurity`).
    fn attributes(&self) -> windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
        windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>()
                as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(self.0 as _) };
    }
}

/// Gives directory `dir` a Medium label refusing read, write and execute up, inherited by what is
/// created in it: no Low process of the user (a GPU worker) can read the files the miner writes
/// there, though the user's own temp directory lets it (only write up is refused by the implicit
/// label). Execute up too: with read up refused alone, a Low process still opens a file for
/// execute and reads it through an execute-only mapping.
pub fn label_no_read_up(dir: &Path) -> Result<(), SandboxError> {
    #[link(name = "advapi32")]
    extern "system" {
        fn GetSecurityDescriptorSacl(
            sd: *mut core::ffi::c_void,
            present: *mut i32,
            sacl: *mut *mut ACL,
            defaulted: *mut i32,
        ) -> i32;
    }
    const LABEL_SECURITY_INFORMATION: u32 = 0x10;
    let sd = Descriptor::new("S:(ML;OICI;NWNRNX;;;ME)")?;
    let (mut present, mut defaulted) = (0i32, 0i32);
    let mut sacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: a valid descriptor; the SACL points into it, which lives until the end.
    if unsafe { GetSecurityDescriptorSacl(sd.0, &mut present, &mut sacl, &mut defaulted) } == 0
        || present == 0
    {
        return Err(os("reading the label of the no-read-up descriptor"));
    }
    let path = wide(dir.as_os_str());
    // SAFETY: a NUL-terminated path and a valid SACL; a Medium label is at or below this process's.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            path.as_ptr() as *mut u16,
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            sacl,
        )
    };
    if rc != 0 {
        return Err(SandboxError::Os {
            what: "labelling a directory no-read-up",
            source: io::Error::from_raw_os_error(rc as i32),
        });
    }
    Ok(())
}

/// Sets [`PROCESS_SDDL`] on `process` and [`THREAD_SDDL`] on `thread` (both just created, suspended,
/// with every right on these handles).
fn lock_down(process: RawHandle, thread: RawHandle) -> Result<(), SandboxError> {
    const DACL: u32 = 0x4;
    const LABEL: u32 = 0x10;
    for (handle, sddl) in [(process, PROCESS_SDDL), (thread, THREAD_SDDL)] {
        let sd = Descriptor::new(sddl)?;
        // SAFETY: a live handle with WRITE_DAC and WRITE_OWNER (from CreateProcessW), and a valid
        // descriptor; a Medium label is at or below this process's own level.
        if unsafe { SetKernelObjectSecurity(handle as HANDLE, DACL | LABEL, sd.0) } == 0 {
            return Err(os("locking down the sandboxed process"));
        }
    }
    Ok(())
}

/// The SDDL of `handle`'s DACL and label (for tests and diagnostics).
pub fn security_sddl(handle: RawHandle) -> io::Result<String> {
    #[link(name = "advapi32")]
    extern "system" {
        fn GetKernelObjectSecurity(
            handle: HANDLE,
            information: u32,
            descriptor: *mut core::ffi::c_void,
            len: u32,
            needed: *mut u32,
        ) -> i32;
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor: *mut core::ffi::c_void,
            revision: u32,
            information: u32,
            out: *mut *mut u16,
            len: *mut u32,
        ) -> i32;
    }
    let info = 0x4 | 0x10;
    let mut buf = vec![0u64; 512];
    let mut needed = 0u32;
    // SAFETY: plain FFI with a buffer of the size passed.
    if unsafe {
        GetKernelObjectSecurity(
            handle as HANDLE,
            info,
            buf.as_mut_ptr().cast(),
            (buf.len() * 8) as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut out: *mut u16 = std::ptr::null_mut();
    let mut len = 0u32;
    // SAFETY: a descriptor just read; the string is freed below.
    if unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            buf.as_mut_ptr().cast(),
            1,
            info,
            &mut out,
            &mut len,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `len` UTF-16 units (with the nul), freed after.
    let s = unsafe {
        String::from_utf16_lossy(std::slice::from_raw_parts(
            out,
            len.saturating_sub(1) as usize,
        ))
    };
    // SAFETY: allocated by the conversion.
    unsafe { LocalFree(out as _) };
    Ok(s)
}

/// Duplicates `handle` into `child` (as `SCM_RIGHTS` passes an fd on Linux): the value the child
/// sees, which the caller sends it over an existing channel. The miner's handle stays open.
pub fn duplicate_into(child: &SandboxedChild, handle: RawHandle) -> io::Result<usize> {
    let mut out: HANDLE = std::ptr::null_mut();
    // SAFETY: plain FFI; the target process handle is ours.
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            handle as HANDLE,
            child.process_handle() as HANDLE,
            &mut out,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(out as usize)
}

/// Whether this process runs in an AppContainer (for a sandboxed binary to check its own state).
pub fn in_app_container() -> bool {
    selftest::token_is_app_container()
}

/// Whether this process is in a job that confines it as [`spawn`]'s does (with a memory cap, its
/// [`Limits::memory_bytes`]): a memory limit and no other process beside it. Why not, if not. For
/// a sandboxed binary to check its own state, with [`in_app_container`]: an AppContainer process
/// started some other way would run a guest with neither cap.
pub fn in_confining_job() -> Result<(), String> {
    let mut in_job = 0;
    // SAFETY: plain FFI; a null job asks about any job, and the pseudo-handle needs no closing.
    if unsafe { IsProcessInJob(GetCurrentProcess(), std::ptr::null_mut(), &mut in_job) } == 0 {
        return Err(format!("IsProcessInJob: {}", io::Error::last_os_error()));
    }
    if in_job == 0 {
        return Err("not in a job".into());
    }
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: plain FFI with a correctly sized buffer; a null job is this process's own (the
    // innermost, where jobs nest).
    let ok = unsafe {
        QueryInformationJobObject(
            std::ptr::null_mut(),
            JobObjectExtendedLimitInformation,
            &mut info as *mut _ as *mut _,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(format!(
            "querying its job's limits: {}",
            io::Error::last_os_error()
        ));
    }
    confining_limits(&info)
}

/// [`in_confining_job`] for a job with the limits `info`.
fn confining_limits(info: &JOBOBJECT_EXTENDED_LIMIT_INFORMATION) -> Result<(), String> {
    let basic = &info.BasicLimitInformation;
    let flags = basic.LimitFlags;
    let memory = (flags & JOB_OBJECT_LIMIT_JOB_MEMORY != 0 && info.JobMemoryLimit > 0)
        || (flags & JOB_OBJECT_LIMIT_PROCESS_MEMORY != 0 && info.ProcessMemoryLimit > 0);
    if !memory {
        return Err(format!(
            "its job has no memory limit (limit flags {flags:#x})"
        ));
    }
    if flags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS == 0 || basic.ActiveProcessLimit != 1 {
        return Err(format!(
            "its job does not hold it alone (limit flags {flags:#x}, active processes {})",
            basic.ActiveProcessLimit
        ));
    }
    Ok(())
}

/// Waits for `child` to exit within `timeout`, killing it otherwise; its exit code, or `None` if it
/// had to be killed.
pub fn wait_or_kill(child: &SandboxedChild, timeout: Duration) -> io::Result<Option<u32>> {
    let deadline = Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if let Some(c) = child.wait_timeout(left.min(Duration::from_millis(200)))? {
            return Ok(Some(c));
        }
        if left.is_zero() {
            child.kill()?;
            let _ = child.wait_timeout(Duration::from_secs(10));
            return Ok(None);
        }
    }
}

/// The directory of the current executable (where the sandboxed binaries ship).
pub fn exe_dir() -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    exe.parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no executable directory"))
}

#[doc(hidden)]
pub fn last_error() -> u32 {
    // SAFETY: plain FFI.
    unsafe { GetLastError() }
}

#[cfg(test)]
mod job_tests {
    use super::*;

    fn limits(
        flags: u32,
        active: u32,
        job: usize,
        process: usize,
    ) -> JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        // SAFETY: plain data, all zeros valid.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = flags;
        info.BasicLimitInformation.ActiveProcessLimit = active;
        info.JobMemoryLimit = job;
        info.ProcessMemoryLimit = process;
        info
    }

    /// What `spawn` sets for a capped run is confining; a job without a memory limit, or one that
    /// lets the process start another, is not.
    #[test]
    fn only_a_job_as_spawn_sets_it_confines() {
        let one = JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        let spawned = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_JOB_MEMORY;
        assert_eq!(confining_limits(&limits(spawned, 1, 1 << 30, 0)), Ok(()));
        assert_eq!(
            confining_limits(&limits(
                one | JOB_OBJECT_LIMIT_PROCESS_MEMORY,
                1,
                0,
                1 << 30
            )),
            Ok(())
        );
        for (flags, active, job, process) in [
            (one, 1, 0, 0),
            (one, 1, 1 << 30, 1 << 30),
            (one | JOB_OBJECT_LIMIT_JOB_MEMORY, 1, 0, 0),
            (spawned, 2, 1 << 30, 0),
            (spawned, 0, 1 << 30, 0),
            (spawned & !one, 1, 1 << 30, 0),
        ] {
            assert!(
                confining_limits(&limits(flags, active, job, process)).is_err(),
                "{flags:#x} {active} {job} {process}"
            );
        }
    }

    /// This test process is in no such job (a test runner's job, if any, caps neither).
    #[test]
    fn a_test_process_is_not_confined() {
        assert!(in_confining_job().is_err());
    }

    /// A process is ended for the first bound it is past, memory first; its kernel pool counts
    /// with its commit.
    #[test]
    fn a_process_is_judged_by_each_bound() {
        let b = Bounds {
            memory: 100,
            threads: 4,
            handles: 10,
        };
        let held = |private, shared, pool| Committed {
            private,
            shared,
            pool,
        };
        assert_eq!(b.judge(held(50, 30, 20), 4, 10), None);
        assert_eq!(
            b.judge(held(50, 30, 21), 4, 10),
            Some(WatchEnd::Memory {
                held: held(50, 30, 21),
                cap: 100
            })
        );
        assert_eq!(
            b.judge(held(0, 0, 0), 5, 10),
            Some(WatchEnd::Threads {
                threads: 5,
                bound: 4
            })
        );
        assert_eq!(
            b.judge(held(0, 0, 0), 4, 11),
            Some(WatchEnd::Handles {
                handles: 11,
                bound: 10
            })
        );
        assert!(matches!(
            b.judge(held(101, 0, 0), 99, 99),
            Some(WatchEnd::Memory { .. })
        ));
        assert_eq!(
            Bounds::of(Role::Broker, 7),
            Bounds {
                memory: 7,
                threads: Role::Broker.max_threads(),
                handles: Role::Broker.max_handles(),
            }
        );
        // Each role leaves room for the threads and handles an honest one was measured at.
        for (role, threads, handles) in [
            (Role::BuilderRunner, 7, 82),
            (Role::ExecuteWorker, 7, 86),
            (Role::Broker, 11, 126),
        ] {
            assert!(role.max_threads() >= 2 * threads, "{role:?}");
            assert!(role.max_handles() >= 8 * handles, "{role:?}");
        }
    }

    /// The watch's counts on this process: its threads by the walk (which stops past its limit) and
    /// by the system's process list, and its handles.
    #[test]
    fn threads_and_handles_are_counted() {
        // SAFETY: the pseudo-handle of this process, every right.
        let me = unsafe { GetCurrentProcess() };
        assert!(threads_of(me, 100_000).unwrap() >= 1);
        assert_eq!(threads_of(me, 0).unwrap(), 1, "stops past its limit");
        let listed = read_census().unwrap();
        assert!(listed.get(&std::process::id()).is_some_and(|&n| n >= 1));
        assert!(listed.len() > 1, "every process is listed");
        let cached = census_threads(std::process::id(), None).unwrap();
        assert!(cached.is_some_and(|n| n >= 1));
        assert!(handle_count(me).unwrap() > 0);
    }
}

#[cfg(test)]
mod pe_tests {
    use super::{pe_imports, PE_MAX_IMPORTS};

    /// A truncated or corrupt binary (a partial copy, a half-written update) yields what it can, and
    /// never panics the spawn that reads it.
    #[test]
    fn imports_of_a_truncated_image_never_panic() {
        let b = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let full = pe_imports(&b).expect("this test binary's imports");
        assert!(
            full.iter().any(|d| d.eq_ignore_ascii_case("kernel32.dll")),
            "{full:?}"
        );
        let mut len = 0;
        while len < b.len() {
            let _ = pe_imports(&b[..len]);
            len += 1 + len / 7;
        }
        // Garbage, and a header that points everywhere.
        assert!(pe_imports(&[0xff; 4096]).is_none());
        let mut bad = b[..4096.min(b.len())].to_vec();
        for x in bad.iter_mut().skip(0x40) {
            *x = 0xff;
        }
        let _ = pe_imports(&bad);
    }

    /// A crafted image (every section the header allows, names with no end) is refused at once,
    /// not scanned for minutes.
    #[test]
    fn an_image_beyond_any_real_one_is_refused_quickly() {
        let mut b = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let pe = u32::from_le_bytes(b[0x3c..0x40].try_into().unwrap()) as usize;
        b[pe + 6..pe + 8].copy_from_slice(&0xffffu16.to_le_bytes());
        let t = std::time::Instant::now();
        assert!(pe_imports(&b).is_none());
        assert!(t.elapsed() < std::time::Duration::from_secs(1));
    }

    /// An import table running on into bytes whose names map nowhere is bounded by the descriptors
    /// it visits, not the names it reads.
    #[test]
    fn descriptors_with_unmapped_names_are_counted_too() {
        let b = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let pe = u32::from_le_bytes(b[0x3c..0x40].try_into().unwrap()) as usize;
        let opt = pe + 24;
        let dirs = opt
            + if u16::from_le_bytes([b[opt], b[opt + 1]]) == 0x20b {
                112
            } else {
                96
            };
        let import_rva = u32::from_le_bytes(b[dirs + 8..dirs + 12].try_into().unwrap()) as usize;
        // Find the import directory's file offset as the parser does, then fill from it on with
        // descriptors whose name RVA maps to no section.
        let nsec = u16::from_le_bytes([b[pe + 6], b[pe + 7]]) as usize;
        let sections = opt + u16::from_le_bytes([b[pe + 20], b[pe + 21]]) as usize;
        let off = (0..nsec)
            .find_map(|i| {
                let s = sections + 40 * i;
                let r =
                    |o: usize| u32::from_le_bytes(b[s + o..s + o + 4].try_into().unwrap()) as usize;
                (import_rva >= r(12) && import_rva < r(12) + r(8).max(1))
                    .then(|| import_rva - r(12) + r(20))
            })
            .unwrap();
        let mut big = b.clone();
        big.resize(off + 20 * (PE_MAX_IMPORTS + 10), 0);
        for k in 0..PE_MAX_IMPORTS + 10 {
            let d = off + 20 * k;
            big[d + 12..d + 16].copy_from_slice(&0x7fff_fff0u32.to_le_bytes());
        }
        let t = std::time::Instant::now();
        assert!(pe_imports(&big).is_none());
        assert!(t.elapsed() < std::time::Duration::from_secs(2));
    }
}

#[cfg(test)]
mod birth_tests {
    use super::*;

    /// The descriptor a sandboxed process is created with gives the miner (who creates it) every
    /// right through the marker, and a GPU worker (this token without the marker, at Low) nothing
    /// but to wait, in the moment before it is locked down.
    #[test]
    fn a_worker_gets_nothing_of_a_sandboxed_process_being_created() {
        let sid = container_sid(Role::BuilderRunner).unwrap();
        // Owned by this user, as the object is (AccessCheck wants an owner and a group).
        let out = std::process::Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let user = text
            .trim()
            .rsplit(',')
            .next()
            .unwrap()
            .trim_matches('"')
            .to_string();
        assert!(user.starts_with("S-1-"), "{text}");
        let birth =
            Descriptor::new(&format!("O:{user}G:{user}{}", birth_sddl(&sid).unwrap())).unwrap();
        let own = {
            use std::os::windows::io::FromRawHandle;
            #[link(name = "advapi32")]
            extern "system" {
                fn OpenProcessToken(process: HANDLE, access: u32, token: *mut HANDLE) -> i32;
            }
            let mut t: HANDLE = std::ptr::null_mut();
            // SAFETY: the current process's pseudo-handle; TOKEN_DUPLICATE | TOKEN_QUERY.
            assert_ne!(
                unsafe {
                    OpenProcessToken(
                        windows_sys::Win32::System::Threading::GetCurrentProcess(),
                        0x2 | 0x8,
                        &mut t,
                    )
                },
                0
            );
            // SAFETY: just opened.
            unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(t as _) }
        };
        let miner = granted(&impersonation(&own, false), &birth);
        assert_eq!(
            miner & 0x001F_FFFF,
            0x001F_FFFF,
            "the miner gets every right: {miner:#x}"
        );
        let worker_primary = zkminer_prover_protocol::logon::token_without_marker().unwrap();
        let worker = granted(&impersonation(&worker_primary, true), &birth);
        assert_eq!(
            worker & !0x0010_0000,
            0,
            "a worker gets at most SYNCHRONIZE: {worker:#x}"
        );
        // At Medium too (a worker before it is lowered): still nothing.
        let worker = granted(&impersonation(&worker_primary, false), &birth);
        assert_eq!(worker & !0x0010_0000, 0, "{worker:#x}");
        // Another account of the PC: it holds the marker enabled (every local logon does) but not
        // this user, here this token with its user SID deny-only. Nothing either.
        let other = granted(&impersonation(&without_user(&own), false), &birth);
        assert_eq!(
            other & !0x0010_0000,
            0,
            "a token holding the marker but not this user gets at most SYNCHRONIZE: {other:#x}"
        );
    }

    /// `token` with its user SID deny-only: a token that holds this one's groups, the marker
    /// enabled among them, but matches no allow entry for this user.
    fn without_user(
        token: &std::os::windows::io::OwnedHandle,
    ) -> std::os::windows::io::OwnedHandle {
        use std::os::windows::io::FromRawHandle;
        #[repr(C)]
        struct SidAndAttributes {
            sid: *mut core::ffi::c_void,
            attributes: u32,
        }
        #[link(name = "advapi32")]
        extern "system" {
            fn GetTokenInformation(
                token: HANDLE,
                class: u32,
                info: *mut core::ffi::c_void,
                length: u32,
                returned: *mut u32,
            ) -> i32;
            fn CreateRestrictedToken(
                existing: HANDLE,
                flags: u32,
                disable_count: u32,
                disable: *const SidAndAttributes,
                delete_count: u32,
                delete: *const core::ffi::c_void,
                restrict_count: u32,
                restrict: *const SidAndAttributes,
                new: *mut HANDLE,
            ) -> i32;
        }
        let mut buf = vec![0u64; 64];
        let mut needed = 0u32;
        // SAFETY: TokenUser (1) into a 512-byte buffer, enough for one SID_AND_ATTRIBUTES and SID.
        assert_ne!(
            unsafe {
                GetTokenInformation(
                    token.as_raw_handle() as HANDLE,
                    1,
                    buf.as_mut_ptr().cast(),
                    (buf.len() * 8) as u32,
                    &mut needed,
                )
            },
            0
        );
        // SAFETY: TOKEN_USER: one SID_AND_ATTRIBUTES pointing into `buf`.
        let user = unsafe { (buf.as_ptr() as *const SidAndAttributes).read() };
        let disable = [SidAndAttributes {
            sid: user.sid,
            attributes: 0,
        }];
        let mut restricted: HANDLE = std::ptr::null_mut();
        // SAFETY: a token with TOKEN_DUPLICATE; `disable` points into `buf`, alive for the call.
        assert_ne!(
            unsafe {
                CreateRestrictedToken(
                    token.as_raw_handle() as HANDLE,
                    0,
                    1,
                    disable.as_ptr(),
                    0,
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    &mut restricted,
                )
            },
            0
        );
        // SAFETY: just created.
        unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(restricted as _) }
    }
}

#[cfg(test)]
mod profile_tests {
    use super::*;

    /// Only this crate's own profile names are swept, by the miner pid they carry.
    #[test]
    fn only_our_profile_names_are_swept() {
        assert_eq!(
            profile_miner_pid("zkminer.runner.1234.7.0123456789abcdef"),
            Some(1234)
        );
        assert_eq!(
            profile_miner_pid("zkminer.broker.9.0.fedcba9876543210"),
            Some(9)
        );
        for other in [
            "zkminer.witness.runner",
            "zkminer.runner.1234.7.xyz",
            "zkminer.other.1234.7.0123456789abcdef",
            "zkminer.runner.1234.7.0123456789abcdef.more",
            "Microsoft.Windows.Photos_8wekyb3d8bbwe",
        ] {
            assert_eq!(profile_miner_pid(other), None, "{other}");
        }
    }

    /// Two processes of a role get AppContainers of their own (no shared SID), each with its
    /// profile, deleted when dropped.
    #[test]
    fn each_process_gets_an_appcontainer_of_its_own() {
        let (a, pa) = own_container(Role::BuilderRunner).unwrap();
        let (b, pb) = own_container(Role::BuilderRunner).unwrap();
        assert_ne!(a.to_string_sid(), b.to_string_sid());
        let folder = |p: &Profile| {
            use windows_sys::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;
            let mut sid: PSID = std::ptr::null_mut();
            // SAFETY: a NUL-terminated name.
            let hr = unsafe { DeriveAppContainerSidFromAppContainerName(p.0.as_ptr(), &mut sid) };
            assert!(hr >= 0);
            container_folder_of(&ContainerSid { sid, local: false })
        };
        let fa = folder(&pa);
        assert!(fa.is_some_and(|f| f.is_dir()), "made with a folder");
        drop(pa);
        drop(pb);
        let gone = folder_named_gone(&a);
        assert!(gone, "deleted with its folder");
    }

    fn container_folder_of(sid: &ContainerSid) -> Option<PathBuf> {
        use std::os::windows::ffi::OsStringExt;
        use windows_sys::Win32::Security::Isolation::GetAppContainerFolderPath;
        #[link(name = "ole32")]
        extern "system" {
            fn CoTaskMemFree(p: *mut core::ffi::c_void);
        }
        let text = wide(OsStr::new(&sid.to_string_sid()));
        let mut out: *mut u16 = std::ptr::null_mut();
        // SAFETY: a NUL-terminated SID string; `out` is freed below.
        let hr = unsafe { GetAppContainerFolderPath(text.as_ptr(), &mut out) };
        if hr < 0 || out.is_null() {
            return None;
        }
        // SAFETY: a NUL-terminated string from the call, freed once read.
        unsafe {
            let n = (0..).take_while(|&i| *out.add(i) != 0).count();
            let p = std::ffi::OsString::from_wide(std::slice::from_raw_parts(out, n));
            CoTaskMemFree(out.cast());
            Some(PathBuf::from(p))
        }
    }

    fn folder_named_gone(sid: &ContainerSid) -> bool {
        container_folder_of(sid).is_none_or(|f| !f.exists())
    }

    /// The access list of the object named `name` (NUL-terminated) of `kind`, as SDDL.
    fn dacl_sddl(name: &[u16], kind: SE_OBJECT_TYPE) -> String {
        #[link(name = "advapi32")]
        extern "system" {
            fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor: *mut core::ffi::c_void,
                revision: u32,
                information: u32,
                out: *mut *mut u16,
                len: *mut u32,
            ) -> i32;
        }
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: plain FFI; `sd` is freed below.
        let rc = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                kind,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        assert_eq!(rc, 0, "{}", String::from_utf16_lossy(name));
        let (mut out, mut len) = (std::ptr::null_mut(), 0u32);
        // SAFETY: a descriptor just read; the string is freed below.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                1,
                DACL_SECURITY_INFORMATION,
                &mut out,
                &mut len,
            )
        };
        assert_ne!(ok, 0);
        // SAFETY: `len` UTF-16 units with the NUL; both freed after.
        let s = unsafe {
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(
                out,
                len.saturating_sub(1) as usize,
            ));
            LocalFree(out as _);
            LocalFree(sd as _);
            s
        };
        s
    }

    /// The entries of `sddl` that name `sid`, as `A;<flags>;<rights>`.
    fn entries_of<'a>(sddl: &'a str, sid: &str) -> Vec<&'a str> {
        sddl.split('(')
            .filter_map(|e| e.strip_suffix(&format!(";;;{sid})")))
            .collect()
    }

    /// The registry storage Windows makes for a new AppContainer (full control for it) and the
    /// folder are left read-only to it: every entry naming its SID allows reading only, on the key
    /// and each key below it, and on the folder and each folder below it.
    #[test]
    fn a_new_appcontainer_may_only_read_its_storage() {
        #[link(name = "advapi32")]
        extern "system" {
            fn RegOpenKeyExW(
                key: isize,
                sub: *const u16,
                opt: u32,
                sam: u32,
                out: *mut isize,
            ) -> u32;
            fn RegEnumKeyExW(
                key: isize,
                index: u32,
                name: *mut u16,
                len: *mut u32,
                reserved: *mut u32,
                class: *mut u16,
                class_len: *mut u32,
                time: *mut u64,
            ) -> u32;
            fn RegCloseKey(key: isize) -> u32;
        }
        let (sid, profile) = own_container(Role::BuilderRunner).unwrap();
        let pkg = sid.to_string_sid();
        let name = String::from_utf16_lossy(&profile.0[..profile.0.len() - 1]);
        // The key, and every key below it (named as `SetNamedSecurityInfoW` names them).
        let root = registry_storage(&name);
        let mut keys = vec![String::from_utf16_lossy(&root[..root.len() - 1])];
        let under = wide(OsStr::new(keys[0].trim_start_matches(r"CURRENT_USER\")));
        let mut key = 0isize;
        // SAFETY: plain registry calls on a key closed below; buffers sized as passed.
        unsafe {
            assert_eq!(
                RegOpenKeyExW(
                    0x8000_0001u32 as i32 as isize,
                    under.as_ptr(),
                    0,
                    0x2_0019,
                    &mut key
                ),
                0,
                "the storage key exists"
            );
            for index in 0.. {
                let mut sub = [0u16; 256];
                let mut len = sub.len() as u32;
                let rc = RegEnumKeyExW(
                    key,
                    index,
                    sub.as_mut_ptr(),
                    &mut len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                );
                if rc != 0 {
                    break;
                }
                keys.push(format!(
                    r"{}\{}",
                    keys[0],
                    String::from_utf16_lossy(&sub[..len as usize])
                ));
            }
            RegCloseKey(key);
        }
        for k in &keys {
            let sddl = dacl_sddl(&wide(OsStr::new(k)), SE_REGISTRY_KEY);
            let entries = entries_of(&sddl, &pkg);
            assert!(!entries.is_empty(), "{k}: {sddl}");
            for e in entries {
                assert!(
                    e.starts_with("A;") && e.ends_with(";KR"),
                    "{k}: {e} in {sddl}"
                );
            }
        }
        // The folder, and every folder below it.
        let folder = container_folder(&sid).unwrap();
        let mut dirs = vec![folder.clone()];
        let mut i = 0;
        while i < dirs.len() {
            for entry in std::fs::read_dir(&dirs[i]).unwrap().flatten() {
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    dirs.push(entry.path());
                }
            }
            i += 1;
        }
        for d in &dirs {
            let sddl = dacl_sddl(&wide(d.as_os_str()), SE_FILE_OBJECT);
            for e in entries_of(&sddl, &pkg) {
                // Read and execute (`FRFX`, 0x1200a9), never a right to write, delete or change it.
                assert!(
                    e.starts_with("A;") && (e.ends_with(";FRFX") || e.ends_with(";0x1200a9")),
                    "{}: {e} in {sddl}",
                    d.display()
                );
            }
        }
        println!("{} key(s) and {} folder(s) checked", keys.len(), dirs.len());
        drop(profile);
    }
}

#[cfg(all(test, windows))]
mod windows_manifest_tests {
    /// This test program, linked by the crate's build script as the crate's program is, embeds the
    /// manifest and runs with UTF-8 as its code page.
    #[test]
    fn this_program_embeds_the_windows_manifest() {
        zkminer_prover_protocol::windows_program::this_program_runs_as_built().unwrap();
    }
}
