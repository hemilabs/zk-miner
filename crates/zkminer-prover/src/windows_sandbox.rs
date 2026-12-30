//! Keeping a requester's guest away from the operator's key on Windows.
//!
//! A worker runs a requester's guest program. On Linux it confines itself before the first guest
//! (`zkminer_witness_sandbox::confine`) and the miner is not dumpable; on Windows a worker is a
//! process of the operator's, and one that a guest got code execution in could read the miner's
//! memory (the signing key) or the key on disk. So, on Windows:
//!
//! - The miner's process, and each of its threads, grants this user only what a process manager
//!   needs: query its name and times, wait for it, end it ([`lock_down_this_process`]). No other
//!   process of the user's, a worker included, can read its memory, inject code, or change that
//!   back; an elevated process with `SeDebugPrivilege` still can. Its label (Medium, no write, read
//!   or execute up) keeps even those from Low processes: a Low worker cannot end the miner.
//! - The console host the miner's console lives in (`conhost.exe`, or the process a terminal
//!   started for it) is another process of the user's, which that label does not cover: `zkminer
//!   run` with Low workers gives it the same label when it starts ([`protect_console_host`]), so a
//!   Low worker cannot end it and take the miner's terminal away. Its label only, and only that
//!   process: a terminal program around it, and every other program of the user's, stays as it is.
//! - Every worker is created suspended in a job of its own (`windows_job::new_worker_job`: no
//!   switching desktops, no clipboard, no breakaway; it still shares the operator's desktop, where
//!   it may open windows of its own) and resumed; one that Windows cannot create in it is not
//!   started at all ([`spawn_worker`], [`worker_job_refused`]).
//! - Every worker runs at Low integrity ([`low_il_workers`]): it cannot open the miner at all
//!   (another process of the user's at Medium, only to see and end it), nor write a file or
//!   registry key at Medium. Its temporary, cache and segment directories are made writable at Low
//!   before each Low worker starts ([`low_dirs`]), and the key file, `~/.zkminer/.env`, the lock
//!   journal and the config file get a label that gives Low processes nothing of them: no
//!   reading, and no handle that would keep the miner from replacing them
//!   ([`protect_secrets`], [`write_secret_file`]), the witness broker's config and key files a DACL
//!   no Low worker matches ([`protect_broker_files`]); a Low worker is never started beside one
//!   that could not be closed to it. Other files of the user's it can still read.
//!   What its warm-up downloads or builds in the profile (`~/.risc0`, `~/.sp1`) its binary installs
//!   first, at Medium (`worker::install_artifacts_at_medium`, and [`install_sp1_server`]). No other
//!   Low worker can open its process or first thread at all ([`low_worker_descriptors`]), nor a
//!   thread it starts later but to see it (`zkminer_prover_protocol::threads`); the processes it
//!   starts (SP1's `sp1-gpu-server`) are still open to them, and it shares its temporary and cache
//!   directories with them. It still has the network.
//!   Low workers fail closed: a worker that cannot start at Low (its handshake fails, or its
//!   directories cannot be prepared) is not started at Medium instead but paged and tried again at
//!   Low after a back-off ([`low_il_worker_failed`]), as a Low process could otherwise force the
//!   fallback.
//!
//! `ZKMINER_WINDOWS_LOW_IL_WORKERS=0` runs the workers at Medium instead, for a GPU runtime that
//! does not work at Low: they can then read every file of the user's, the key file and `.env`
//! included. It is paged at every start ([`page_medium_workers`]), and `zkminer doctor` warns.
//!
//! All of this assumes the miner runs as an ordinary user. As LocalSystem the lock-down grants
//! every worker everything (its DACL grants SYSTEM all rights), and as LocalService or
//! NetworkService a worker reaches every other service run as that account; so `zkminer run`
//! refuses these accounts, and an administrator under a service logon, unless
//! [`ALLOW_PRIVILEGED_ACCOUNT_ENV`] is set, and pages an elevated console ([`account_refusal`],
//! [`page_account_risk`]).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{c_void, OsStr, OsString};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{ChildStderr, ChildStdin, ChildStdout, ExitStatus};
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::{Mutex, OnceLock};

mod lowdir;

/// Workers run at Low integrity unless this is `0` (see the module docs): the opt-out, paged at every
/// start ([`page_medium_workers`]). `1`, or anything else, leaves them at Low.
pub const LOW_IL_WORKERS_ENV: &str = "ZKMINER_WINDOWS_LOW_IL_WORKERS";

type Handle = *mut c_void;

// Process and thread rights (winnt.h).
const PROCESS_TERMINATE: u32 = 0x0001;
const PROCESS_VM_READ: u32 = 0x0010;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const PROCESS_ALL_ACCESS: u32 = 0x001F_FFFF;
const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;
const THREAD_ALL_ACCESS: u32 = 0x001F_FFFF;
const SYNCHRONIZE: u32 = 0x0010_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;

const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
const LABEL_SECURITY_INFORMATION: u32 = 0x0000_0010;
const SE_FILE_OBJECT: i32 = 1;
const SDDL_REVISION_1: u32 = 1;

/// What this user keeps on the miner's process: see it in a process list, wait for it, end it.
const PROCESS_USER_RIGHTS: u32 =
    PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | PROCESS_TERMINATE;
/// And on each of its threads.
const THREAD_USER_RIGHTS: u32 = THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE;

/// A directory, and everything made in it, that a Low process may write.
const LOW_WRITABLE_DIR: &str = "S:(ML;OICI;NW;;;LW)";
/// A file that Low processes can neither read nor write, nor open at all (Medium processes are
/// not affected). No-write-up and no-read-up alone leave a Low process the execute rights the
/// DACL grants, and a file opened for execute access with no sharing cannot be replaced or
/// deleted while the handle lives: a journal held so cannot be saved, and the miner then claims
/// nothing. So no-execute-up as well, as on the miner's own process ([`NO_UP_LABEL`]).
const NO_READ_UP_FILE: &str = NO_UP_LABEL;

#[repr(C)]
pub(crate) struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit_handle: i32,
}

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    x: u32,
    y: u32,
    x_size: u32,
    y_size: u32,
    x_count_chars: u32,
    y_count_chars: u32,
    fill_attribute: u32,
    flags: u32,
    show_window: u16,
    reserved2_len: u16,
    reserved2: *mut u8,
    std_input: Handle,
    std_output: Handle,
    std_error: Handle,
}

#[repr(C)]
struct StartupInfoExW {
    startup_info: StartupInfoW,
    attribute_list: *mut c_void,
}

#[repr(C)]
struct ProcessInformation {
    process: Handle,
    thread: Handle,
    process_id: u32,
    thread_id: u32,
}

#[repr(C)]
struct ThreadEntry32 {
    size: u32,
    usage: u32,
    thread_id: u32,
    owner_process_id: u32,
    base_priority: i32,
    delta_priority: i32,
    flags: u32,
}

#[repr(C)]
struct TokenMandatoryLabel {
    sid: *mut c_void,
    attributes: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn GetCurrentProcessId() -> u32;
    fn GetCurrentThread() -> Handle;
    fn LocalFree(mem: *mut c_void) -> *mut c_void;
    fn InitializeProcThreadAttributeList(
        list: *mut c_void,
        count: u32,
        flags: u32,
        size: *mut usize,
    ) -> i32;
    fn UpdateProcThreadAttribute(
        list: *mut c_void,
        flags: u32,
        attribute: usize,
        value: *const c_void,
        size: usize,
        previous: *mut c_void,
        returned: *mut usize,
    ) -> i32;
    fn DeleteProcThreadAttributeList(list: *mut c_void);
    fn CreateProcessW(
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *const SecurityAttributes,
        thread_attributes: *const SecurityAttributes,
        inherit_handles: i32,
        flags: u32,
        environment: *const c_void,
        current_directory: *const u16,
        startup_info: *const StartupInfoExW,
        information: *mut ProcessInformation,
    ) -> i32;
    fn ResumeThread(thread: Handle) -> u32;
    fn TerminateProcess(process: Handle, exit_code: u32) -> i32;
    fn TerminateJobObject(job: Handle, exit_code: u32) -> i32;
    fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
    fn GetExitCodeProcess(process: Handle, exit_code: *mut u32) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
    fn Thread32First(snapshot: Handle, entry: *mut ThreadEntry32) -> i32;
    fn Thread32Next(snapshot: Handle, entry: *mut ThreadEntry32) -> i32;
    fn OpenThread(access: u32, inherit: i32, thread_id: u32) -> Handle;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        attributes: *const SecurityAttributes,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
}

#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
    fn GetSecurityDescriptorSacl(
        descriptor: *mut c_void,
        present: *mut i32,
        sacl: *mut *mut c_void,
        defaulted: *mut i32,
    ) -> i32;
    fn SetNamedSecurityInfoW(
        name: *const u16,
        object_type: i32,
        information: u32,
        owner: *mut c_void,
        group: *mut c_void,
        dacl: *mut c_void,
        sacl: *mut c_void,
    ) -> u32;
    fn SetKernelObjectSecurity(handle: Handle, information: u32, descriptor: *mut c_void) -> i32;
    fn GetSecurityInfo(
        handle: Handle,
        object_type: i32,
        information: u32,
        owner: *mut *mut c_void,
        group: *mut *mut c_void,
        dacl: *mut *mut c_void,
        sacl: *mut *mut c_void,
        descriptor: *mut *mut c_void,
    ) -> u32;
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn SetTokenInformation(token: Handle, class: i32, info: *const c_void, length: u32) -> i32;
    fn CreateProcessAsUserW(
        token: Handle,
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *const SecurityAttributes,
        thread_attributes: *const SecurityAttributes,
        inherit_handles: i32,
        flags: u32,
        environment: *const c_void,
        current_directory: *const u16,
        startup_info: *const StartupInfoExW,
        information: *mut ProcessInformation,
    ) -> i32;
    // The tests read a token's integrity level with it.
    #[cfg(test)]
    fn GetTokenInformation(
        token: Handle,
        class: i32,
        info: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
}

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}

/// A security descriptor made from SDDL, freed on drop.
struct Descriptor(*mut c_void);

impl Descriptor {
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let text = wide(OsStr::new(sddl));
        let mut descriptor = std::ptr::null_mut();
        // SAFETY: a NUL-terminated string and an out-pointer; the result is owned by `Self`.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }

    /// Its SACL (where a mandatory label lives).
    fn sacl(&self) -> io::Result<*mut c_void> {
        let (mut present, mut defaulted, mut sacl) = (0, 0, std::ptr::null_mut());
        // SAFETY: a valid descriptor and out-pointers; the SACL points into the descriptor.
        if unsafe { GetSecurityDescriptorSacl(self.0, &mut present, &mut sacl, &mut defaulted) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        if present == 0 || sacl.is_null() {
            return Err(io::Error::other("the descriptor has no SACL"));
        }
        Ok(sacl)
    }

    /// The parts `information` names, as SDDL.
    fn to_sddl(&self, information: u32) -> io::Result<String> {
        sddl_of(self.0, information)
    }

    /// Kept for the life of the process (the thread hook below reads it from any thread).
    fn leak(self) -> *mut c_void {
        let p = self.0;
        std::mem::forget(self);
        p
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the SDDL conversion, used by nothing any more.
        unsafe { LocalFree(self.0) };
    }
}

/// The parts `information` names of the security descriptor at `descriptor`, as SDDL.
fn sddl_of(descriptor: *mut c_void, information: u32) -> io::Result<String> {
    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor: *mut c_void,
            revision: u32,
            information: u32,
            sddl: *mut *mut u16,
            length: *mut u32,
        ) -> i32;
    }
    let (mut text, mut length) = (std::ptr::null_mut(), 0u32);
    // SAFETY: a valid descriptor (the caller's) and out-pointers; the string is read (its length is
    // in UTF-16 units, the NUL included) and freed here.
    unsafe {
        if ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            information,
            &mut text,
            &mut length,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let units = std::slice::from_raw_parts(text, length.saturating_sub(1) as usize);
        let sddl = String::from_utf16_lossy(units);
        LocalFree(text.cast());
        Ok(sddl.trim_end_matches('\0').to_string())
    }
}

fn set_dacl(handle: Handle, descriptor: *mut c_void) -> io::Result<()> {
    set_security(handle, DACL_SECURITY_INFORMATION, descriptor)
}

fn set_security(handle: Handle, information: u32, descriptor: *mut c_void) -> io::Result<()> {
    // SAFETY: a handle with WRITE_DAC, and WRITE_OWNER for a label (or a pseudo-handle, which has
    // every right), and a valid descriptor.
    if unsafe { SetKernelObjectSecurity(handle, information, descriptor) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The DACL for the miner's process or one of its threads: `user_rights` for this user, the same for
/// whoever owns it (`OWNER RIGHTS`, so the owner's implicit `WRITE_DAC` cannot take the rest back),
/// everything for SYSTEM. Protected, so nothing is inherited.
fn locked_dacl(user: &str, user_rights: u32, all: u32) -> String {
    format!("D:P(A;;{user_rights:#x};;;{user})(A;;{all:#x};;;SY)(A;;{user_rights:#x};;;OW)")
}

/// The label of the miner's process and threads, and of a Low worker's: Medium, no write, read or
/// execute up. A Low process gets no right on it at all, not even the generic execute ones no
/// write or read policy withholds (`TERMINATE`, `SYNCHRONIZE`, `QUERY_LIMITED_INFORMATION`): a Low
/// worker can neither end the miner (nor a sibling) nor tell when one ends. Processes at Medium or
/// above, `zkminer stop` and the miner itself included, are not affected.
const NO_UP_LABEL: &str = "S:(ML;;NWNRNX;;;ME)";

/// [`locked_dacl`] with [`NO_UP_LABEL`].
fn locked_descriptor(user: &str, user_rights: u32, all: u32) -> io::Result<Descriptor> {
    Descriptor::from_sddl(&format!(
        "{}{NO_UP_LABEL}",
        locked_dacl(user, user_rights, all)
    ))
}

/// What [`lock_down_this_process`] sets: the DACL and the label.
const LOCKED_INFORMATION: u32 = DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION;

/// The descriptor every thread of the miner gets once [`lock_down_this_process`] ran.
static THREAD_DESCRIPTOR: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

/// Run by the loader on every thread this process starts, on that thread, before its own code:
/// a thread's object takes its DACL from the token, which grants this user everything, so each
/// new thread locks itself as the ones running at [`lock_down_this_process`] were. (Without it a
/// process of the user's could open one of the miner's threads and change its context.) Only
/// `SetKernelObjectSecurity`, which loads nothing: it runs under the loader lock.
unsafe extern "system" fn on_thread_attach(_module: *mut c_void, reason: u32, _: *mut c_void) {
    const DLL_THREAD_ATTACH: u32 = 2;
    if reason == DLL_THREAD_ATTACH {
        let descriptor = THREAD_DESCRIPTOR.load(Ordering::Acquire);
        if !descriptor.is_null() {
            // SAFETY: the pseudo-handle of the calling thread and a descriptor that is never freed.
            unsafe { SetKernelObjectSecurity(GetCurrentThread(), LOCKED_INFORMATION, descriptor) };
        }
    }
}

/// The TLS callback table entry for [`on_thread_attach`] (`.CRT$XL*`, between the CRT's own
/// `XLA` and `XLZ`, as std's is).
#[used]
#[link_section = ".CRT$XLC"]
static ON_THREAD_ATTACH: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) =
    on_thread_attach;

/// Lock this process and its threads to this user as the module docs say. For the miner's `main`,
/// first thing: everything it does to itself goes through pseudo-handles, which this does not
/// restrict, and it opens only its workers and their children by pid.
///
/// A thread started between its creation and its first instruction (when the loader runs the
/// hook above) still has the token's DACL; a process of the user's that opened it in that window
/// keeps its handle. Elevated processes with `SeDebugPrivilege` are not stopped.
pub fn lock_down_this_process() -> io::Result<()> {
    let user = zkminer_config::wallet::current_user_sid()?;
    let process = locked_descriptor(&user, PROCESS_USER_RIGHTS, PROCESS_ALL_ACCESS)?;
    // SAFETY: the pseudo-handle of this process. Its label may be set at or below this process's
    // own level with no privilege (WRITE_OWNER, which the pseudo-handle has).
    set_security(
        unsafe { GetCurrentProcess() },
        LOCKED_INFORMATION,
        process.0,
    )?;
    let thread = locked_descriptor(&user, THREAD_USER_RIGHTS, THREAD_ALL_ACCESS)?;
    let thread = thread.leak();
    // The threads started from now on lock themselves, then the ones running now are locked.
    THREAD_DESCRIPTOR.store(thread, Ordering::Release);
    // Referenced, so the linker keeps the TLS callback (as std does for its own).
    // SAFETY: a plain read of a static.
    let _ = unsafe { std::ptr::from_ref(&ON_THREAD_ATTACH).read_volatile() };
    lock_running_threads(thread)
}

/// Libraries loaded by name from now on (by this process's code or the libraries it uses: the GPU
/// vendors' telemetry, NVML) are looked for only beside the program and in System32, never in the
/// current directory or on `PATH`, where anyone who can write there could put a library of that
/// name in the miner. For the miner's `main`, first thing. A failure is reported, not fatal: the
/// vendors' libraries are loaded from System32 by full search flags anyway.
pub fn restrict_library_search() {
    // The workers make the same call (`zkminer_prover_protocol::trust::restrict_library_search`).
    if let Err(e) = zkminer_prover_protocol::trust::restrict_library_search() {
        eprintln!("warning: the library search could not be limited to System32 ({e})");
    }
}

/// Locks every thread of this process running now. A thread that ended in the meantime is skipped.
fn lock_running_threads(descriptor: *mut c_void) -> io::Result<()> {
    const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
    // SAFETY: plain kernel32 calls on a snapshot this function owns; `entry` outlives each call.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snapshot as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        let snapshot = OwnedHandle::from_raw_handle(snapshot);
        let me = GetCurrentProcessId();
        let mut entry: ThreadEntry32 = std::mem::zeroed();
        entry.size = std::mem::size_of::<ThreadEntry32>() as u32;
        let mut more = Thread32First(snapshot.as_raw_handle(), &mut entry) != 0;
        let mut failed = None;
        while more {
            if entry.owner_process_id == me {
                let thread = OpenThread(WRITE_DAC | WRITE_OWNER, 0, entry.thread_id);
                if !thread.is_null() {
                    let thread = OwnedHandle::from_raw_handle(thread);
                    if let Err(e) =
                        set_security(thread.as_raw_handle(), LOCKED_INFORMATION, descriptor)
                    {
                        failed = Some(e);
                    }
                }
            }
            more = Thread32Next(snapshot.as_raw_handle(), &mut entry) != 0;
        }
        failed.map_or(Ok(()), Err)
    }
}

/// What became of the label on a process's console host ([`protect_console_host`],
/// [`console_host_status`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsoleHost {
    /// The process has no console (a service without one, a detached start): no console host.
    None,
    /// Its console host (the pid) carries the label, read back: no Low process can end it.
    Labelled(u32),
    /// [`console_host_status`] only: it carries no such label yet, and this account may set it.
    Unlabelled(u32),
    /// It does not carry the label (the pid, when it could be told), and why.
    Unprotected(Option<u32>, String),
    /// It carries no such label, but this account may not even end it (another account's, as
    /// after `runas` into the operator's console, or an elevated one), and so no Low worker of
    /// this account may ([`out_of_reach`]): nothing to protect.
    OutOfReach(u32),
}

/// The pid of the console host of `process` (a handle with `PROCESS_QUERY_LIMITED_INFORMATION`, or
/// the pseudo-handle): the process its console lives in, `conhost.exe` or the one a terminal
/// started for it. `None` for a process with no console.
fn console_host_pid(process: Handle) -> io::Result<Option<u32>> {
    const PROCESS_CONSOLE_HOST_PROCESS: u32 = 49;
    let mut host = 0usize;
    // SAFETY: a process handle and a pointer-sized out value, which is what this class answers.
    let status = unsafe {
        NtQueryInformationProcess(
            process,
            PROCESS_CONSOLE_HOST_PROCESS,
            std::ptr::from_mut(&mut host).cast(),
            std::mem::size_of::<usize>() as u32,
            std::ptr::null_mut(),
        )
    };
    if status < 0 {
        return Err(io::Error::other(format!("status {:#010x}", status as u32)));
    }
    // The low two bits are flags, not part of the pid (a pid is a multiple of four).
    Ok(u32::try_from(host & !3).ok().filter(|pid| *pid != 0))
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(
        process: Handle,
        class: u32,
        info: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
}

/// `PROCESS_BASIC_INFORMATION` (winternl.h).
#[repr(C)]
struct ProcessBasicInformation {
    exit_status: i32,
    peb: *mut c_void,
    affinity: usize,
    base_priority: i32,
    pid: usize,
    parent_pid: usize,
}

/// The pid Windows recorded as the parent of `process` (a handle with
/// `PROCESS_QUERY_LIMITED_INFORMATION`, or the pseudo-handle): the process that started it, which
/// may have ended since, its pid gone to another (see [`label_owner`]).
fn parent_pid(process: Handle) -> io::Result<u32> {
    const PROCESS_BASIC_INFORMATION: u32 = 0;
    // SAFETY: all-zero is a valid value of this plain structure.
    let mut info: ProcessBasicInformation = unsafe { std::mem::zeroed() };
    // SAFETY: a process handle and the structure this class answers, of its own size.
    let status = unsafe {
        NtQueryInformationProcess(
            process,
            PROCESS_BASIC_INFORMATION,
            std::ptr::from_mut(&mut info).cast(),
            std::mem::size_of::<ProcessBasicInformation>() as u32,
            std::ptr::null_mut(),
        )
    };
    if status < 0 {
        return Err(io::Error::other(format!("status {:#010x}", status as u32)));
    }
    u32::try_from(info.parent_pid).map_err(|_| io::Error::other("a parent pid out of range"))
}

/// The process `pid`, opened for `access`.
fn open_pid(pid: u32, access: u32) -> io::Result<OwnedHandle> {
    // SAFETY: a plain kernel32 call; the handle is owned at once.
    unsafe {
        let handle = OpenProcess(access, 0, pid);
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedHandle::from_raw_handle(handle))
    }
}

/// The parts `information` names (the mandatory label, say) of the security descriptor of the
/// process `handle` is open on with `READ_CONTROL`, as SDDL.
fn process_security(handle: Handle, information: u32) -> io::Result<String> {
    const SE_KERNEL_OBJECT: i32 = 6;
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: an open handle and an out-pointer; the descriptor is owned by `Descriptor` at once.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            information,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Descriptor(descriptor).to_sddl(information)
}

/// The label for a console host whose own reads `current` (SDDL): [`NO_UP_LABEL`]'s, at Medium as
/// on the miner's process, or at the level the host has when that is higher (an elevated
/// terminal's, which only an elevated miner may label): a label is never lowered, which would
/// open the host to the Medium processes its level keeps out.
fn console_host_label(current: &str) -> String {
    let level = current
        .split('(')
        .skip(1)
        .find_map(|ace| {
            let fields: Vec<&str> = ace.trim_end_matches(')').split(';').collect();
            match fields.as_slice() {
                ["ML", _, _, _, _, level] if !matches!(*level, "LW" | "ME") => Some(*level),
                _ => None,
            }
        })
        .unwrap_or("ME");
    format!("S:(ML;;NWNRNX;;;{level})")
}

/// The console host `pid`, opened to read its label and set it (`WRITE_OWNER`, which is all a label
/// at or below this process's level needs); why this account cannot, otherwise.
fn open_console_host(pid: u32) -> Result<OwnedHandle, String> {
    open_pid(
        pid,
        READ_CONTROL_RIGHT | WRITE_OWNER | PROCESS_QUERY_LIMITED_INFORMATION,
    )
    .map_err(|e| {
        format!(
            "this account may not change its label ({e}), as with an elevated terminal or \
             another account's"
        )
    })
}

/// Give the console host `pid` of `process` its label ([`console_host_label`]) and read it back;
/// why it does not carry it, otherwise. The label only: its DACL and owner are left as they are.
fn label_console_host(process: Handle, pid: u32) -> Result<(), String> {
    let host = open_console_host(pid)?;
    // The record may name a host that has ended (after Windows 11's default-terminal hand-off the
    // inbox conhost may leave), its pid since another process's: only a console host's program is
    // labelled. The handle keeps the pid from going to yet another one from here on.
    match image_file_name(host.as_raw_handle()) {
        Ok(name) if is_console_host_image(&name) => {}
        Ok(name) => {
            return Err(format!(
                "the process named as its host runs {name}, not a console host (the console's \
                 record may name one that has ended, its pid since another process's); nothing \
                 was labelled"
            ))
        }
        Err(e) => return Err(format!("its program could not be read ({e})")),
    }
    // The handle keeps the pid from going to another process: asked again, it is still the console
    // host, so the process labelled below is the one the console lives in.
    if console_host_pid(process).ok().flatten() != Some(pid) {
        return Err("the console moved to another host while this one was being labelled".into());
    }
    label_open_process(host.as_raw_handle())
}

/// The file name, lower-cased, of the program the process `process` is open on (with
/// `PROCESS_QUERY_LIMITED_INFORMATION`) runs.
fn image_file_name(process: Handle) -> io::Result<String> {
    #[link(name = "kernel32")]
    extern "system" {
        fn QueryFullProcessImageNameW(
            process: Handle,
            flags: u32,
            name: *mut u16,
            size: *mut u32,
        ) -> i32;
    }
    let mut name = vec![0u16; 1024];
    let mut len = name.len() as u32;
    // SAFETY: a process handle, and a buffer of `len` UTF-16 units; `len` comes back as the count
    // written.
    if unsafe { QueryFullProcessImageNameW(process, 0, name.as_mut_ptr(), &mut len) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let path = String::from_utf16_lossy(&name[..(len as usize).min(name.len())]);
    Ok(path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(&path)
        .to_ascii_lowercase())
}

/// Whether `name` ([`image_file_name`]) is a console host's program: the inbox `conhost.exe`, or
/// `OpenConsole.exe`, which Windows Terminal runs (and editors ship) for a pseudoconsole.
fn is_console_host_image(name: &str) -> bool {
    matches!(name, "conhost.exe" | "openconsole.exe")
}

/// Give the process `process` is open on (with `READ_CONTROL` and `WRITE_OWNER`) the console host's
/// label ([`console_host_label`]) and read it back; why it does not carry it, otherwise.
fn label_open_process(process: Handle) -> Result<(), String> {
    let read = || {
        process_security(process, LABEL_SECURITY_INFORMATION)
            .map_err(|e| format!("its label could not be read ({e})"))
    };
    let label = Descriptor::from_sddl(&console_host_label(&read()?)).map_err(|e| e.to_string())?;
    set_security(process, LABEL_SECURITY_INFORMATION, label.0)
        .map_err(|e| format!("its label could not be set ({e})"))?;
    let now = read()?;
    // As for a file: no-write-up, no-read-up and no-execute-up, at Medium or above.
    if !label_closes_file_to_low(&now) {
        return Err(format!("the label did not take (it reads {now})"));
    }
    Ok(())
}

/// Whether this account may not even end the process `pid` (or it has ended): then no Low process
/// of this account may end it either, whose token gets no right this one is refused (the same
/// user, fewer privileges, a deny-only group, a lower level). Another account's process, an
/// elevated one, a SYSTEM service wrapper: nothing a worker could end, nothing to warn of. The
/// probe handle, when one is granted, is closed at once.
fn out_of_reach(pid: u32) -> bool {
    // `ERROR_ACCESS_DENIED` and `ERROR_INVALID_PARAMETER` (no such process).
    matches!(
        open_pid(pid, PROCESS_TERMINATE).map_err(|e| e.raw_os_error()),
        Err(Some(5 | 87))
    )
}

/// Label the process `pid` that started the process `child` is open on (its recorded parent, with
/// `PROCESS_QUERY_LIMITED_INFORMATION`) as the console host is: `Ok(true)` once it carries the label,
/// `Ok(false)` with nothing to protect (no parent, this process, one that has ended, a pid another
/// process took since: one created after `child`, or one this account may not even end, which no
/// Low process of this account may end either: another account's, an elevated one), why not
/// otherwise (one this account, and so a Low worker, may end but this account may not label). The
/// label only: its DACL and owner are left as they are.
fn label_owner(child: Handle, pid: u32) -> Result<bool, String> {
    // `ERROR_INVALID_PARAMETER`: no such process.
    const GONE: i32 = 87;
    // SAFETY: a plain kernel32 call.
    if pid == 0 || pid == unsafe { GetCurrentProcessId() } {
        return Ok(false);
    }
    let owner = match open_pid(
        pid,
        READ_CONTROL_RIGHT | WRITE_OWNER | PROCESS_QUERY_LIMITED_INFORMATION,
    ) {
        Ok(owner) => owner,
        // Gone: nothing to label.
        Err(e) if e.raw_os_error() == Some(GONE) => return Ok(false),
        // Not this account's to label. Where it may not end it either, nothing to protect.
        Err(_) if out_of_reach(pid) => return Ok(false),
        Err(e) => return Err(format!("this account may not change its label ({e})")),
    };
    // Ended already (its object kept by a handle someone still holds): nothing to protect.
    const STILL_ACTIVE: u32 = 259;
    let mut code = 0u32;
    // SAFETY: a handle with PROCESS_QUERY_LIMITED_INFORMATION and a valid pointer.
    if unsafe { GetExitCodeProcess(owner.as_raw_handle(), &mut code) } != 0 && code != STILL_ACTIVE
    {
        return Ok(false);
    }
    // The handle keeps the pid from going to another process from here on; one already taken by a
    // later process is told by its start.
    match (
        crate::memory::handle_starttime(owner.as_raw_handle()),
        crate::memory::handle_starttime(child),
    ) {
        (Some(owner_start), Some(child_start)) if owner_start <= child_start => {}
        (Some(_), Some(_)) => return Ok(false),
        _ => return Err("its start time could not be read".into()),
    }
    label_open_process(owner.as_raw_handle()).map(|()| true)
}

/// [`protect_console_host`] for the console host of `process` (a handle with
/// `PROCESS_QUERY_LIMITED_INFORMATION`, or the pseudo-handle), without the warning.
fn protect_console_host_of(process: Handle) -> ConsoleHost {
    match console_host_pid(process) {
        Ok(None) => ConsoleHost::None,
        Ok(Some(pid)) => match label_console_host(process, pid) {
            Ok(()) => ConsoleHost::Labelled(pid),
            Err(_) if out_of_reach(pid) => ConsoleHost::OutOfReach(pid),
            Err(why) => ConsoleHost::Unprotected(Some(pid), why),
        },
        Err(e) => ConsoleHost::Unprotected(None, format!("it could not be found ({e})")),
    }
}

/// For `zkminer run`, once logging is up and before any worker starts: the console host, the
/// process this one's console lives in, gets the miner's own label ([`NO_UP_LABEL`]), read back.
/// It is a process of this user's like any other, and the miner's process label does not cover
/// it: a Low worker could end it, no console event would tell the miner, and the terminal the
/// miner runs in would be gone. Never fatal: a host that cannot be labelled is warned of once, with
/// why (under a service, paged), unless this account may not even end it (an elevated terminal's,
/// another account's: [`ConsoleHost::OutOfReach`], out of a worker's reach as well); `zkminer
/// doctor` says the same of the terminal it is run in ([`console_host_status`]). A process without a console has no
/// host. With Medium workers ([`low_il_workers`] off) nothing is done: a label at Medium keeps no
/// Medium process out, and such a worker can end the miner itself.
pub fn protect_console_host() {
    if !low_il_workers() {
        return;
    }
    // SAFETY: the pseudo-handle of this process.
    let host = protect_console_host_of(unsafe { GetCurrentProcess() });
    if let ConsoleHost::Labelled(pid)
    | ConsoleHost::Unprotected(Some(pid), _)
    | ConsoleHost::OutOfReach(pid) = host
    {
        protect_terminal(pid);
    }
    if let ConsoleHost::OutOfReach(pid) = host {
        tracing::info!(
            "the console host of the miner's console (pid {pid}) is another account's or an \
             elevated one: this account may not end it, and so no Low-integrity worker of it may"
        );
    }
    if let ConsoleHost::Unprotected(pid, why) = host {
        let pid = pid.map(|pid| format!(" (pid {pid})")).unwrap_or_default();
        // A service's console is nobody's to look at, and doctor checks only its own terminal:
        // there it is a page.
        if crate::windows_account::is_service_logon().unwrap_or(true) {
            tracing::error!(
                "PAGE: CONSOLE-HOST-UNPROTECTED — the console host of the miner's service \
                 console{pid} is not closed to Low-integrity workers: {why}. A requester's guest \
                 that broke out of a worker could end it; the miner then carries on without a \
                 console (and pages DASHBOARD-GONE if it had a dashboard). Run the service as \
                 the dedicated standard account the README's service set-up names"
            );
        } else {
            tracing::warn!(
                "the console host of the miner's terminal{pid} is not closed to Low-integrity \
                 workers: {why}. A requester's guest that broke out of a worker could end it, and \
                 the terminal with it (the miner would then carry on without its dashboard, \
                 paged DASHBOARD-GONE). Start the miner from a terminal this account opened \
                 itself, not elevated, to have it protected (`zkminer doctor` checks the terminal \
                 it is run in)"
            );
        }
    }
}

/// The terminal around the console whose host is `host`: the process that started the host. For
/// a terminal program's console (Windows Terminal, an editor's terminal, an SSH session's) that is
/// the terminal program, and ending it closes the console, which stops the miner as a closed
/// window does (a keep-locks stop, ended by Windows seconds later); for a classic console window,
/// the program that opened it (the shell, or the miner itself). Labelled as the host is, where
/// this account may: Low-integrity processes then can no longer open it at all (to end it, wait
/// for it or query it) for as long as it runs, the miner's run or not; nothing else about it, nor
/// its other tabs, changes. One it may not label is warned of.
fn protect_terminal(host: u32) {
    let Ok(host) = open_pid(host, PROCESS_QUERY_LIMITED_INFORMATION) else {
        return;
    };
    let Ok(owner) = parent_pid(host.as_raw_handle()) else {
        return;
    };
    match label_owner(host.as_raw_handle(), owner) {
        Ok(true) => tracing::info!(
            "the terminal program around the miner's console (pid {owner}) is closed to \
             Low-integrity workers"
        ),
        Ok(false) => {}
        Err(why) => tracing::warn!(
            "the terminal program around the miner's console (pid {owner}) is not closed to \
             Low-integrity workers: {why}. A requester's guest that broke out of a worker could \
             end it, which closes the console: the miner then stops as when its window is closed, \
             and nothing starts it again. Run an unattended miner as a service (README: Windows \
             service)"
        ),
    }
}

/// For `zkminer run` under a service logon, with Low workers: the process that started the miner
/// (the service wrapper, NSSM) gets the console host's label, where this account may. A Low worker
/// could otherwise end it, and with it the service: nothing then stops or restarts the miner as
/// the service. Low-integrity processes can no longer open it at all for as long as it runs; nothing
/// else about it changes. One that cannot be labelled is paged.
pub fn protect_service_host() {
    if !low_il_workers() || !crate::windows_account::is_service_logon().unwrap_or(false) {
        return;
    }
    // SAFETY: the pseudo-handle of this process.
    let me = unsafe { GetCurrentProcess() };
    let Ok(host) = parent_pid(me) else {
        return;
    };
    match label_owner(me, host) {
        Ok(true) => tracing::info!(
            "the service host that started the miner (pid {host}) is closed to Low-integrity \
             workers"
        ),
        Ok(false) => {}
        Err(why) => tracing::error!(
            "PAGE: SERVICE-HOST-UNPROTECTED — the service host that started the miner (pid {host}) \
             is not closed to Low-integrity workers: {why}. A requester's guest that broke out of a \
             worker could end it, and the service with it. Run the service wrapper as the miner's \
             own dedicated account (README: Windows service)"
        ),
    }
}

/// For `zkminer doctor`, read only: this process's console host as [`protect_console_host`] would
/// find it: labelled already (by a miner run in this terminal), not yet but this account may
/// label it, or not for this account to label. Nothing is changed.
pub fn console_host_status() -> ConsoleHost {
    // SAFETY: the pseudo-handle of this process.
    console_host_status_of(unsafe { GetCurrentProcess() })
}

/// [`console_host_status`] for the console host of `process` (a handle with
/// `PROCESS_QUERY_LIMITED_INFORMATION`, or the pseudo-handle).
fn console_host_status_of(process: Handle) -> ConsoleHost {
    let pid = match console_host_pid(process) {
        Ok(None) => return ConsoleHost::None,
        Ok(Some(pid)) => pid,
        Err(e) => return ConsoleHost::Unprotected(None, format!("it could not be found ({e})")),
    };
    let labelled = open_pid(pid, READ_CONTROL_RIGHT)
        .and_then(|host| process_security(host.as_raw_handle(), LABEL_SECURITY_INFORMATION))
        .is_ok_and(|label| label_closes_file_to_low(&label));
    if labelled {
        return ConsoleHost::Labelled(pid);
    }
    match open_console_host(pid) {
        Ok(_) => ConsoleHost::Unlabelled(pid),
        Err(_) if out_of_reach(pid) => ConsoleHost::OutOfReach(pid),
        Err(why) => ConsoleHost::Unprotected(Some(pid), why),
    }
}

/// Set to `1` to let `zkminer run` start anyway as LocalSystem, LocalService or NetworkService, as
/// an administrator under a service logon, or when it cannot tell which account it runs as
/// ([`account_refusal`]). Its workers then run as that account: a requester's guest that breaks
/// out of one has that account's rights, and the lock-down above keeps no worker out of the miner.
pub const ALLOW_PRIVILEGED_ACCOUNT_ENV: &str = "ZKMINER_DANGEROUSLY_ALLOW_PRIVILEGED_ACCOUNT";

/// Why the account the miner runs as is a bad one for running requesters' guests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountRisk {
    /// LocalSystem, LocalService or NetworkService (named). Under LocalSystem a worker is the
    /// whole machine, and the lock-down's DACL, which grants SYSTEM everything, grants it to every
    /// worker too; the other two are shared with other services, which a worker would reach.
    ServiceAccount(&'static str),
    /// An administrator's account under a service logon, whose token UAC never filters: every
    /// worker is an administrator of this PC, as good as SYSTEM.
    AdminService,
    /// An administrator's token with the Administrators group enabled outside a service logon (an
    /// elevated console, or in session 0 an administrator's OpenSSH, WinRM or PsExec logon or a
    /// "highest privileges" scheduled task): so are the workers' tokens.
    Elevated,
    /// An administrator's console that is not elevated (the Administrators group is there for deny
    /// only). UAC is not a security boundary: a worker a guest broke out of can elevate.
    FilteredAdmin,
}

/// What a token whose user is `user_sid` (`S-1-5-…`), with `admin` and under a service logon or
/// not, is: see [`AccountRisk`]. `TokenElevation` plays no part: a standard account's service
/// token holding SeImpersonatePrivilege can read as elevated.
pub fn classify_account(
    user_sid: &str,
    admin: crate::windows_account::AdminState,
    service_logon: bool,
) -> Option<AccountRisk> {
    use crate::windows_account::AdminState;
    match user_sid.trim().to_ascii_uppercase().as_str() {
        "S-1-5-18" => Some(AccountRisk::ServiceAccount("LocalSystem")),
        "S-1-5-19" => Some(AccountRisk::ServiceAccount("LocalService")),
        "S-1-5-20" => Some(AccountRisk::ServiceAccount("NetworkService")),
        _ => match admin {
            AdminState::Full if service_logon => Some(AccountRisk::AdminService),
            AdminState::Full => Some(AccountRisk::Elevated),
            AdminState::Filtered => Some(AccountRisk::FilteredAdmin),
            AdminState::None => None,
        },
    }
}

/// This process's [`AccountRisk`], from its token.
pub fn account_risk() -> io::Result<Option<AccountRisk>> {
    let user = zkminer_config::wallet::current_user_sid()?;
    Ok(classify_account(
        &user,
        crate::windows_account::admin_state()?,
        crate::windows_account::is_service_logon()?,
    ))
}

/// Whether [`ALLOW_PRIVILEGED_ACCOUNT_ENV`] is on (`zkminer_config::env::flag`).
pub fn privileged_account_allowed() -> bool {
    zkminer_config::env::flag(ALLOW_PRIVILEGED_ACCOUNT_ENV, false)
}

/// Why `zkminer run` (and `zkminer simulate`, which runs requesters' guests too) refuses to start as
/// `risk` ([`account_risk`]), or `None` if it starts. A
/// service account (LocalSystem, LocalService, NetworkService), an administrator under a service
/// logon, and an account that could not be told (`Err`: fail closed) are refused unless `allowed`
/// ([`ALLOW_PRIVILEGED_ACCOUNT_ENV`]); an administrator's console is not refused
/// ([`page_account_risk`]).
pub fn account_refusal(risk: &io::Result<Option<AccountRisk>>, allowed: bool) -> Option<String> {
    if allowed {
        return None;
    }
    match risk {
        Ok(Some(AccountRisk::ServiceAccount(account))) => Some(format!(
            "refusing to run as {account}: every prover worker would run as {account} too, so a \
             requester's guest program that broke out of one would have {account}'s rights, and \
             no worker could be kept out of the miner (and its signing key). Run the miner as a \
             dedicated standard user (README: Windows service). To run as {account} anyway, \
             accepting that, set {ALLOW_PRIVILEGED_ACCOUNT_ENV}=1"
        )),
        Ok(Some(AccountRisk::AdminService)) => Some(format!(
            "refusing to run as an administrator under a service logon: its token has the \
             Administrators group enabled (UAC filters no service logon), and so would every \
             prover worker's, so a requester's guest program that broke out of one would be an \
             administrator of this PC and could take the miner's signing key. Run the miner as a \
             dedicated standard user (README: Windows service). To run as this account anyway, \
             accepting that, set {ALLOW_PRIVILEGED_ACCOUNT_ENV}=1"
        )),
        Err(e) => Some(format!(
            "refusing to run: could not tell which account the miner runs as ({e}), so not \
             whether its prover workers would be LocalSystem or an administrator. Set \
             {ALLOW_PRIVILEGED_ACCOUNT_ENV}=1 to start anyway"
        )),
        Ok(_) => None,
    }
}

/// For `zkminer run` and `zkminer simulate`, once logging is up: pages the operator of an account it was allowed to start
/// as ([`account_refusal`]) or of an elevated console, which it starts as anyway, and warns of an
/// administrator's console that is not elevated.
pub fn page_account_risk() {
    match account_risk() {
        Ok(Some(AccountRisk::ServiceAccount(account))) => tracing::error!(
            "PAGE: PRIVILEGED-ACCOUNT — the miner runs as {account} \
             ({ALLOW_PRIVILEGED_ACCOUNT_ENV}=1): its prover workers run as {account}, a \
             requester's guest that breaks out of one has {account}'s rights, and the miner's \
             process lock-down cannot keep the workers out of the miner. Run it as a dedicated \
             standard user (README: Windows service)"
        ),
        Ok(Some(AccountRisk::AdminService)) => tracing::error!(
            "PAGE: PRIVILEGED-ACCOUNT — the miner runs as an administrator under a service logon \
             ({ALLOW_PRIVILEGED_ACCOUNT_ENV}=1): its prover workers hold the Administrators group \
             deny-only, but the miner itself and every other program it starts are administrators \
             of this PC, so a flaw in any of them gives the PC and the miner's key away. Run it \
             as a dedicated standard user (README: Windows service)"
        ),
        Ok(Some(AccountRisk::Elevated)) => tracing::error!(
            "PAGE: ELEVATED — the miner runs as an administrator with the Administrators \
             group enabled (an elevated console, or an OpenSSH, WinRM or PsExec logon or a \
             \"highest privileges\" scheduled task): its prover workers hold that group \
             deny-only, as a console that is not elevated does, but the miner itself and every \
             other program it starts (installs, GPU probes, the witness sandboxes' set-up) are \
             administrators of this PC. {}",
            elevated_remedy(crate::windows_account::always_elevated())
        ),
        Ok(Some(AccountRisk::FilteredAdmin)) => tracing::warn!(
            "the miner runs as an administrator, in a console that is not elevated: UAC is not a \
             security boundary, so a requester's guest that breaks out of a prover worker can \
             become an administrator of this PC. Run it as a dedicated standard user"
        ),
        Ok(None) => {}
        Err(e) => tracing::error!(
            "PAGE: PRIVILEGED-ACCOUNT — could not tell which account the miner runs as ({e}); \
             started anyway ({ALLOW_PRIVILEGED_ACCOUNT_ENV}=1)"
        ),
    }
}

/// What `PAGE: ELEVATED` tells the operator to do: a console that is not elevated where the
/// account has one, and a standard account where it runs everything elevated (`always`: the
/// built-in Administrator on Windows Server, an administrator with UAC off).
pub fn elevated_remedy(always: bool) -> &'static str {
    if always {
        "This account runs every program elevated (the built-in Administrator, as Windows Server \
         runs it by default, or an administrator with UAC off), so no console of it is not \
         elevated: run the miner as the service under its own standard account (README: Windows \
         service)"
    } else {
        "Run it from a console that is not elevated, or as a dedicated standard user"
    }
}

/// Whether workers are to run at Low integrity, read once: yes, unless [`LOW_IL_WORKERS_ENV`] is
/// `0` ([`low_il_from`]).
pub fn low_il_workers() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| low_il_from(std::env::var(LOW_IL_WORKERS_ENV).ok().as_deref()))
}

/// Whether [`LOW_IL_WORKERS_ENV`] set to `value` (`None`: unset) runs the workers at Low: every
/// value but `0`, so that a typo never leaves them at Medium.
pub fn low_il_from(value: Option<&str>) -> bool {
    value.is_none_or(|v| v.trim() != "0")
}

/// The flag's value when it is set to something other than `0`, `1` or nothing (which leaves the
/// workers at Low all the same), for `zkminer doctor`.
pub fn low_il_workers_misset() -> Option<String> {
    std::env::var(LOW_IL_WORKERS_ENV)
        .ok()
        .filter(|v| !matches!(v.trim(), "0" | "1" | ""))
}

/// The opt-out ([`LOW_IL_WORKERS_ENV`]`=0`), paged at every start of a command that runs workers:
/// they run at Medium integrity, as the operator's own processes, and a requester's guest that
/// breaks out of one can read the key file, `.env` and the journal, and send them anywhere.
pub fn page_medium_workers() {
    tracing::error!(
        "PAGE: MEDIUM-WORKERS — {LOW_IL_WORKERS_ENV}=0: the prover workers run at Medium \
         integrity, with every right this user has. A requester's guest program that breaks out of \
         one can read the key file, .env and the job journal and send them anywhere: the wallet \
         and the stake. Unset {LOW_IL_WORKERS_ENV} to run them at Low integrity, the default"
    );
}

/// The worker binary's file name, which names its GPU vendor (`zkminer-prove-risc0-cuda.exe`).
fn worker_name(program: &Path) -> std::borrow::Cow<'_, str> {
    program.file_name().map_or_else(
        || program.as_os_str().to_string_lossy(),
        |n| n.to_string_lossy(),
    )
}

/// A Low worker of `backend` (`program`) did not start (`why`: what failed, the worker's last words
/// when it said any). Low workers fail closed: it is not started at Medium instead, which a Low
/// process could otherwise bring about at will (by ending a sibling before its handshake, or by
/// planting a file where a Low directory goes). The slot stays without a worker and the dispatcher
/// starts one again, at Low, after its back-off.
pub(crate) fn low_il_worker_failed(backend: &str, program: &Path, why: &str) {
    // A risc0 worker without its segment directory: the directory is the cause, not the runtime.
    if why.contains(zkminer_prover_protocol::types::SEGMENT_DIR_DECLINE) {
        return low_dir_failed(backend, program, why);
    }
    tracing::error!("{}", low_il_worker_failed_page(backend, program, why));
}

/// The page of [`low_il_worker_failed`]. It never advises Medium workers: most failed starts are
/// passing ones (a slow start, a driver update), and that remedy hands a guest that breaks out the
/// key for good.
fn low_il_worker_failed_page(backend: &str, program: &Path, why: &str) -> String {
    let name = worker_name(program);
    format!(
        "PAGE: LOW-IL-WORKER-FAILED ({backend}, {name}) — a worker at Low integrity did not start: \
         {why}. It is not started at Medium integrity instead (Low-integrity workers fail closed): \
         this {backend} slot proves nothing until a Low worker starts, which is tried again with \
         back-off. Most such failures pass by themselves: a start slower than the handshake's \
         10 s (a cold or busy disk, an antivirus scanning the worker), a display driver being \
         updated, another antivirus's block (look at its history; Windows' application control \
         and Defender are paged APP-CONTROL-BLOCKED instead). If it fails at every start, run \
         `zkminer doctor` and report the worker's last words above. Do not run the workers at \
         Medium for this ({LOW_IL_WORKERS_ENV}=0): there a guest that breaks out reads the \
         signing key"
    )
}

/// A Low worker's warm-up failed (`why`) on slot `key`, run by `program`: where a GPU runtime needs
/// something Low integrity denies, this is where it shows first, so it is paged with the worker's
/// own words, which name the call that failed.
pub(crate) fn low_il_setup_failed(key: &str, program: &Path, why: &str) {
    let name = worker_name(program);
    tracing::error!(
        "PAGE: LOW-IL-WARMUP-FAILED ({key}, {name}) — a worker at Low integrity failed its \
         warm-up: {why}. If it fails at every start, its GPU runtime may need something Low \
         integrity denies: the call above is the one to report. Do not run the workers at Medium \
         for this ({LOW_IL_WORKERS_ENV}=0): there a guest that breaks out reads the signing key"
    );
}

/// What `CreateProcess` fails with when the worker cannot be created in its job (`spawn`).
const ERROR_NOT_SUPPORTED: i32 = 50;

/// Who refused a program for good, by the `CreateProcess` error `code` (or, negative, the NTSTATUS
/// its loader ended a worker with): Windows' application control as
/// `zkminer_prover_protocol::windows_program` tells it (one classification, shared with the SP1
/// server's start), or Microsoft Defender (225 `ERROR_VIRUS_INFECTED`, 226 `ERROR_VIRUS_DELETED`;
/// `STATUS_VIRUS_INFECTED`/`_DELETED` 0xC0000906-07 for a DLL). Every later start of the same file
/// is refused the same way until someone allows it.
fn refused_by(code: i32) -> Option<&'static str> {
    use zkminer_prover_protocol::windows_program::{
        application_control_error, application_control_status,
    };
    if code < 0 {
        application_control_status(code as u32).or_else(|| {
            matches!(code as u32, 0xC000_0906 | 0xC000_0907).then_some("Microsoft Defender")
        })
    } else {
        application_control_error(code)
            .or_else(|| matches!(code, 225 | 226).then_some("Microsoft Defender"))
    }
}

fn is_app_control_code(code: i32) -> bool {
    code >= 0 && refused_by(code).is_some()
}

/// The same refusals met by the loader, for a DLL the worker loads: the worker exits with the
/// NTSTATUS ([`refused_by`]).
pub(crate) fn is_app_control_status(code: i32) -> bool {
    code < 0 && refused_by(code).is_some()
}

/// Whether `e`, from starting a worker found on disk, refuses this binary for the rest of the run:
/// application control or Defender ([`is_app_control_code`]); the file gone since it was found (2,
/// 3: Defender quarantines a file it refused); or the job Windows will not nest (50). Tagged as a
/// decline ([`decline`]): the backend is then not offered and nothing is claimed for it (a cached
/// measurement made such jobs claimable before), rather than a slot that respawns into the same
/// refusal after its cooldown.
fn refuses_this_binary(code: i32) -> bool {
    is_app_control_code(code) || matches!(code, 2 | 3 | ERROR_NOT_SUPPORTED)
}

/// `e` as a decline (`WORKER_DECLINED`), its words kept.
fn decline(e: io::Error) -> io::Error {
    io::Error::other(format!(
        "{} {e}",
        zkminer_prover_protocol::types::WORKER_DECLINED
    ))
}

/// Windows refused `program` (a worker of `backend`) by application control or Defender (`code`:
/// a `CreateProcess` error, or the NTSTATUS a worker's loader exited with). Paged once per program
/// a run, with what to do; never the Medium opt-out, which Windows refuses alike.
pub(crate) fn app_control_blocked(backend: &str, program: &Path, code: i32) {
    static PAGED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    {
        let mut paged = PAGED.lock().unwrap_or_else(|p| p.into_inner());
        if paged.iter().any(|p| p == program) {
            return;
        }
        paged.push(program.to_path_buf());
    }
    let name = worker_name(program);
    let who = refused_by(code).unwrap_or(
        "Windows (the file is gone since it was found: Microsoft Defender may have quarantined it)",
    );
    tracing::error!(
        "PAGE: APP-CONTROL-BLOCKED ({backend}, {name}) — {who} refused to run {} ({}), an \
         unsigned zk-miner program. This {backend} backend is not offered and claims nothing \
         until it starts again; held locks are driven without it. Application control: {} (Smart \
         App Control cannot be turned back on without a reinstall); the event log \
         Microsoft-Windows-CodeIntegrity/Operational (event 3077) names the rule. Defender: \
         Windows Security > Protection history, restore and allow it (and report the false \
         positive to Microsoft). Running the workers at Medium does not help: Windows refuses \
         them alike",
        program.display(),
        describe_code(code),
        zkminer_prover_protocol::windows_program::APPLICATION_CONTROL_REMEDY
    );
}

/// A refusal's code as the page gives it: a Windows error by number, an NTSTATUS in hex.
fn describe_code(code: i32) -> String {
    if code < 0 {
        format!("status 0x{:08X}", code as u32)
    } else {
        format!("error {code}: {}", io::Error::from_raw_os_error(code))
    }
}

/// This Windows' build number (`RtlGetVersion`, which no compatibility shim changes); 0 if unread.
pub(crate) fn windows_build() -> u32 {
    #[repr(C)]
    struct OsVersionInfoW {
        size: u32,
        major: u32,
        minor: u32,
        build: u32,
        platform: u32,
        service_pack: [u16; 128],
    }
    #[link(name = "ntdll")]
    extern "system" {
        fn RtlGetVersion(info: *mut OsVersionInfoW) -> i32;
    }
    // SAFETY: a zeroed structure whose size field is set, filled by the call.
    unsafe {
        let mut info: OsVersionInfoW = std::mem::zeroed();
        info.size = std::mem::size_of::<OsVersionInfoW>() as u32;
        if RtlGetVersion(&mut info) == 0 {
            info.build
        } else {
            0
        }
    }
}

/// Why Windows refused to create a worker in its job (error 50), by what the miner was started in
/// (`starter`: [`crate::windows_job::starter_job_ui_limits`]) on Windows `build`. Windows nests no
/// job that limits the user interface, as a worker's does, under one that does (measured, build
/// 26300); Microsoft's "Nested Jobs" says no such job nests under any job, which this build does
/// not do, and an older Windows (10) may: then every worker is refused, however the miner starts.
fn job_refused_why(starter: Option<u32>, build: u32) -> String {
    match starter {
        Some(ui) if ui != 0 => format!(
            "the miner runs inside a job that limits the user interface (limits {ui:#x}), made by \
             the program that started it (a launcher, a remote-application shell or a \
             supervisor), and Windows puts no such job inside another. Start the miner outside \
             that program (from a console of its own, as a service, or as a scheduled task) to \
             have the limits back"
        ),
        Some(_) => format!(
            "the miner was started inside another program's job (a launcher, a remote-application \
             shell or a supervisor): a job above that one limits the user interface, or this \
             Windows (build {build}) nests no such job at all. Start the miner outside that \
             program; if this is paged again, this Windows nests none: report it, with build \
             {build}"
        ),
        None => format!(
            "the miner was started in no other job, so this Windows (build {build}) nests no job \
             that limits the user interface inside another (the miner's own, which ends the \
             workers with it), as Microsoft's \"Nested Jobs\" documents; nothing the operator \
             does changes that: report it, with build {build}"
        ),
    }
}

/// A worker of `backend` (`program`) could not be created in a job of its own even without the
/// user-interface limits ([`spawn`]): it is not started, as outside a job nothing would end it with
/// the miner or keep its children counted.
pub(crate) fn worker_job_refused(backend: &str, program: &Path) {
    let name = worker_name(program);
    let build = windows_build();
    let starter = match crate::windows_job::starter_job_ui_limits() {
        Some(ui) => format!("inside another program's job (limits {ui:#x})"),
        None => "in no other job".to_string(),
    };
    tracing::error!(
        "PAGE: WORKER-JOB-REFUSED ({backend}, {name}) — Windows (build {build}) would not create \
         the worker in a job of its own, even one without user-interface limits (error 50; the \
         miner was started {starter}). A worker is not started outside a job, which is what ends \
         it and what it starts with the miner: this {backend} slot proves nothing. Start the \
         miner from a console of its own, as a service or as a scheduled task; if it is refused \
         there too, report it with build {build}"
    );
}

/// Make `dir` (created if missing, with its parents) a directory whose files, those in it now and
/// those made in it from now on, Low processes can neither read nor hold open
/// ([`NO_READ_UP_FILE`]'s label, inherited): for what a crash leaves behind, and for the miner's
/// own state. `dir` must be a directory, not a link to one ([`set_dir_label`]).
pub(crate) fn make_no_read_up_dir(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    set_dir_label(dir, NO_READ_UP_DIR).map(drop)
}

/// The label of a directory whose files Low processes can neither read nor hold open
/// ([`make_no_read_up_dir`]).
const NO_READ_UP_DIR: &str = "S:(ML;OICI;NWNRNX;;;ME)";

/// Make `dir` (created if missing) and everything made in it writable by Low processes. `dir` must
/// be a directory, not a link to one ([`set_dir_label`]). For tests: the directories the miner
/// itself makes for Low workers are made by `lowdir`, closed to changes of the directory itself.
#[cfg(any(test, feature = "testing"))]
fn label_low_writable(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    set_dir_label(dir, LOW_WRITABLE_DIR).map(drop)
}

/// The label the miner gives back to a directory it made Low-writable: Medium, inherited by what is
/// in it (what `icacls <dir> /setintegritylevel (OI)(CI)M` sets).
const MEDIUM_DIR: &str = "S:(ML;OICI;NW;;;ME)";

/// `dir`, named by a setting the miner makes Low-writable for its workers (`[retention]
/// segment_dir`, `SP1_GROTH16_QUEUE_DIR`) but refused for it ([`low_writable_dir_refusal`]), given
/// back a Medium label if it carries the one the miner puts on such a directory: exactly
/// [`LOW_WRITABLE_DIR`]'s entry, as the directory's own (not inherited). That is how the miner
/// tells the label is its own: builds from 21 November to 22 December put that entry on whatever
/// those settings named, before any directory was refused, and the setting still names this one.
/// Through the directory itself, as the label was set, so what below it inherited the Low label
/// inherits the Medium one (a file with a label of its own keeps it). `Ok(true)` when the label was
/// taken off; `Ok(false)` for a directory without that label, or none.
pub fn take_back_own_low_label(dir: &Path) -> io::Result<bool> {
    use zkminer_prover_protocol::trust::{replacers_of, LowLabel, Place};
    if !std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir() && !is_reparse_point(&m)) {
        return Ok(false);
    }
    let own = zkminer_prover_protocol::logon::own_user_sid()?;
    let ours = LowLabel {
        ace: LOW_WRITABLE_DIR.trim_start_matches("S:").to_string(),
        inherited: false,
        for_contents: false,
    };
    if replacers_of(dir, &own, Place::Above)?.low_label != Some(ours) {
        return Ok(false);
    }
    set_dir_label(dir, MEDIUM_DIR)?;
    Ok(true)
}

/// For tests through the pool: [`label_low_writable`], so a mock worker, which runs at Low like any
/// other, can write a file the test reads.
#[cfg(feature = "testing")]
pub fn label_low_writable_for_tests(dir: &Path) -> io::Result<()> {
    label_low_writable(dir)
}

/// Whether `metadata` (of the path itself, not followed) is a link: a symbolic link or a junction.
fn is_reparse_point(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// The SDDL of the label of the object `handle` (opened with `READ_CONTROL`).
fn label_of_handle(handle: Handle) -> io::Result<String> {
    #[link(name = "advapi32")]
    extern "system" {
        fn GetSecurityInfo(
            handle: Handle,
            object_type: i32,
            information: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            descriptor: *mut *mut c_void,
        ) -> u32;
    }
    let (mut sacl, mut descriptor) = (std::ptr::null_mut(), std::ptr::null_mut());
    // SAFETY: an open handle and out-pointers; the descriptor is owned by `Descriptor` at once.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sacl,
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Descriptor(descriptor).to_sddl(LABEL_SECURITY_INFORMATION)
}

/// The two-letter tokens of an SDDL flags or rights field (`OICI`, `NWNRNX`).
fn sddl_tokens(field: &str) -> BTreeSet<&str> {
    (0..field.len() / 2)
        .filter_map(|i| field.get(2 * i..2 * i + 2))
        .collect()
}

/// The mandatory label in `sddl` that applies to the object itself (the first that is not
/// inherit-only), as (its inheritance flags but `ID`, its policy, its level).
fn effective_label(sddl: &str) -> Option<(BTreeSet<&str>, BTreeSet<&str>, &str)> {
    sddl.split('(').skip(1).find_map(|ace| {
        let fields: Vec<&str> = ace.trim_end_matches(')').split(';').collect();
        let ["ML", flags, policy, _, _, level] = fields.as_slice() else {
            return None;
        };
        let mut flags = sddl_tokens(flags);
        if flags.contains("IO") {
            return None;
        }
        // Inherited or set on the object, it is the same label.
        flags.remove("ID");
        Some((flags, sddl_tokens(policy), *level))
    })
}

/// Whether the label in `have` is the one in `want`: the same level, policy and inheritance.
fn same_label(have: &str, want: &str) -> bool {
    effective_label(have).is_some_and(|have| Some(have) == effective_label(want))
}

/// Whether a level in SDDL (`LW`, `S-1-16-0`) is Low or below: one a Low process may set.
fn at_or_below_low(level: &str) -> bool {
    level == "LW"
        || level
            .strip_prefix("S-1-16-")
            .and_then(|rid| rid.parse::<u32>().ok())
            .is_some_and(|rid| rid <= 0x1000)
}

/// Whether [`set_dir_label`] writes a Low-writable directory's label through everything below it
/// rather than on the directory alone, given its label now (`have`, which differs from the one
/// wanted) and whether this process walked it already (`walked`): only the first time, and only
/// for one with no Low label, one that predates the Low tree, whose files may need the label. A Low
/// process may change the label of a directory of the tree, but only to one at or below its own
/// level (its flags, say), and what is inside was born Low or inherits the label: on the
/// directory alone, never a walk through every file a guest left there; and whatever it does to the
/// label, no directory is walked twice in one run of the miner.
fn walks_low_tree(have: Option<&str>, walked: bool) -> bool {
    !walked
        && !have
            .and_then(effective_label)
            .is_some_and(|(_, _, level)| at_or_below_low(level))
}

/// The Low-writable directories this process labelled through everything below them
/// ([`walks_low_tree`]).
static LOW_TREES_WALKED: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

/// Label the directory `path` with `sddl`'s label, through a handle to `path` itself: a link there
/// is refused, not followed, so a label meant for the Low tree never lands on what it points at.
/// Whether it was written: a directory that has that label already is left as it is, as setting
/// an inheritable label rewrites the label of everything below the directory (about 0.1 ms a
/// file), and the Low directories are prepared before every Low worker with whatever workers left
/// in them; and a Low-writable one whose label a Low process could have changed is labelled on the
/// directory alone ([`walks_low_tree`]). What is made in the directory later inherits the label
/// all the same.
fn set_dir_label(path: &Path, sddl: &str) -> io::Result<bool> {
    const READ_CONTROL: u32 = 0x0002_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const FILE_SHARE_ALL: u32 = 0x7;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    #[link(name = "advapi32")]
    extern "system" {
        fn SetSecurityInfo(
            handle: Handle,
            object_type: i32,
            information: u32,
            owner: *mut c_void,
            group: *mut c_void,
            dacl: *mut c_void,
            sacl: *mut c_void,
        ) -> u32;
    }
    let descriptor = Descriptor::from_sddl(sddl)?;
    let sacl = descriptor.sacl()?;
    let name = wide(path.as_os_str());
    // SAFETY: a NUL-terminated path; the handle is owned by `File` at once.
    let dir = unsafe {
        let handle = CreateFileW(
            name.as_ptr(),
            READ_CONTROL | WRITE_OWNER | FILE_READ_ATTRIBUTES,
            FILE_SHARE_ALL,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        );
        if handle as isize == -1 || handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        std::fs::File::from_raw_handle(handle)
    };
    let metadata = dir.metadata()?;
    if is_reparse_point(&metadata) {
        return Err(io::Error::other(format!(
            "{} is a link, not a directory",
            path.display()
        )));
    }
    if !metadata.is_dir() {
        return Err(io::Error::other(format!(
            "{} is a file, not a directory",
            path.display()
        )));
    }
    let have = label_of_handle(dir.as_raw_handle()).ok();
    if have.as_deref().is_some_and(|have| same_label(have, sddl)) {
        return Ok(false);
    }
    let low_tree = sddl == LOW_WRITABLE_DIR;
    if low_tree {
        let walked = LOW_TREES_WALKED
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(path);
        if !walks_low_tree(have.as_deref(), walked) {
            set_security(
                dir.as_raw_handle(),
                LABEL_SECURITY_INFORMATION,
                descriptor.0,
            )?;
            return Ok(true);
        }
    }
    // SAFETY: an open handle with WRITE_OWNER and a SACL inside a live descriptor. Setting a label
    // at or below this process's own level needs no privilege, only WRITE_OWNER.
    let status = unsafe {
        SetSecurityInfo(
            dir.as_raw_handle(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            sacl,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if low_tree {
        LOW_TREES_WALKED
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(path.to_path_buf());
    }
    Ok(true)
}

fn set_label(path: &Path, sddl: &str) -> io::Result<()> {
    let descriptor = Descriptor::from_sddl(sddl)?;
    let sacl = descriptor.sacl()?;
    let name = wide(path.as_os_str());
    // SAFETY: a NUL-terminated path and a SACL inside a live descriptor. Setting a label at or below
    // this process's own level needs no privilege, only WRITE_OWNER, which the user's files grant.
    let status = unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            sacl,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}

/// Label `path` so Low processes cannot read it. Labels, never reads, the file.
fn label_no_read_up(path: &Path) -> io::Result<()> {
    set_label(path, NO_READ_UP_FILE)
}

/// [`label_no_read_up`] on a file whose DACL does not give this user `WRITE_OWNER`, which setting a
/// label needs: one made private with `icacls <file> /inheritance:r /grant:r <account>:R`, say.
/// As its owner this user may still change its DACL (an owner's implicit `WRITE_DAC`), so it adds
/// `WRITE_OWNER` for itself, sets the label, and puts the DACL back as it was. Fails where this user
/// is not the owner either.
fn label_no_read_up_as_owner(path: &Path) -> io::Result<()> {
    const READ_CONTROL: u32 = 0x0002_0000;
    let dacl_handle = open_for(path, READ_CONTROL | WRITE_DAC)?;
    let (mut original, mut dacl) = (std::ptr::null_mut(), std::ptr::null_mut());
    // SAFETY: an open handle and out-pointers; the descriptor is owned by `Descriptor` at once.
    let status = unsafe {
        GetSecurityInfo(
            dacl_handle.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut original,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let original = Descriptor(original);
    // Written back as it was read: an auto-inherited DACL keeps that flag only when the descriptor
    // asks for it (`AR`).
    let original_sddl = with_auto_inherit_kept(&original.to_sddl(DACL_SECURITY_INFORMATION)?);
    let user = zkminer_config::wallet::current_user_sid()?;
    let granted = Descriptor::from_sddl(&format!("{original_sddl}(A;;WO;;;{user})"))?;
    let original = Descriptor::from_sddl(&original_sddl)?;
    set_dacl(dacl_handle.as_raw_handle(), granted.0)?;
    // A handle opened now, as access is checked at the open.
    let labelled = open_for(path, WRITE_OWNER).and_then(|owner_handle| {
        let label = Descriptor::from_sddl(NO_READ_UP_FILE)?;
        set_security(
            owner_handle.as_raw_handle(),
            LABEL_SECURITY_INFORMATION,
            label.0,
        )
    });
    // The DACL as it was, whether or not the label took.
    let restored = set_dacl(dacl_handle.as_raw_handle(), original.0);
    labelled.and(restored)
}

/// `sddl`, a DACL (`D:<flags>(...)`), with `AR` among its flags if `AI` is: so that setting it keeps
/// the auto-inherited flag, which the kernel drops otherwise.
fn with_auto_inherit_kept(sddl: &str) -> String {
    let Some(rest) = sddl.strip_prefix("D:") else {
        return sddl.to_string();
    };
    let flags_end = rest.find('(').unwrap_or(rest.len());
    let (flags, aces) = rest.split_at(flags_end);
    if flags.contains("AI") && !flags.contains("AR") {
        format!("D:{}ARAI{aces}", flags.replace("AI", ""))
    } else {
        sddl.to_string()
    }
}

/// `path` (the file it names, a link followed) opened for `access` and nothing else.
fn open_for(path: &Path, access: u32) -> io::Result<OwnedHandle> {
    const FILE_SHARE_ALL: u32 = 0x7;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let name = wide(path.as_os_str());
    // SAFETY: a NUL-terminated path; the handle is owned at once.
    unsafe {
        let handle = CreateFileW(
            name.as_ptr(),
            access,
            FILE_SHARE_ALL,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        );
        if handle as isize == -1 || handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedHandle::from_raw_handle(handle))
    }
}

/// Whether `path` has a label at Medium or above with no-write-up, no-read-up and no-execute-up,
/// as [`label_no_read_up`] sets: read back, so that a label that did not take, or an older one
/// without no-execute-up, never passes for one that did.
pub(crate) fn has_no_read_up_label(path: &Path) -> io::Result<bool> {
    #[link(name = "advapi32")]
    extern "system" {
        fn GetNamedSecurityInfoW(
            name: *const u16,
            object_type: i32,
            information: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            descriptor: *mut *mut c_void,
        ) -> u32;
    }
    let name = wide(path.as_os_str());
    let (mut sacl, mut descriptor) = (std::ptr::null_mut(), std::ptr::null_mut());
    // SAFETY: a NUL-terminated path and out-pointers; the descriptor is owned by `Descriptor` at
    // once. Reading a label needs only READ_CONTROL.
    let status = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sacl,
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let sddl = Descriptor(descriptor).to_sddl(LABEL_SECURITY_INFORMATION)?;
    Ok(label_closes_file_to_low(&sddl))
}

/// The policy of the label in `sddl` (`S:(ML;<flags>;<policy>;;;<level>)`) when its level is
/// Medium or above (the label that applies to the object: an inherit-only one does not).
fn label_policy_from_medium(sddl: &str) -> Option<&str> {
    sddl.split('(').skip(1).find_map(|ace| {
        let fields: Vec<&str> = ace.trim_end_matches(')').split(';').collect();
        match fields.as_slice() {
            ["ML", flags, policy, _, _, level]
                if matches!(*level, "ME" | "MP" | "HI" | "SI")
                    && !sddl_tokens(flags).contains("IO") =>
            {
                Some(*policy)
            }
            _ => None,
        }
    })
}

/// Whether the label in `sddl` keeps a Low process from reading the file: no-read-up AND
/// no-execute-up at Medium or above, what keeps one from reading a copy no one replaces (one kept
/// in a restore point). No-read-up alone does not: it withholds the generic read rights only, and a
/// Low process the DACL grants still opens the file for execute, maps it with an execute-only view
/// and reads every byte (measured). Builds before this release labelled the key file, `.env`, the
/// journal and the config so.
pub(crate) fn label_keeps_low_from_reading(sddl: &str) -> bool {
    label_policy_from_medium(sddl)
        .is_some_and(|policy| ["NR", "NX"].iter().all(|part| policy.contains(part)))
}

/// Whether the label in `sddl` gives a Low process nothing of a file: no-write-up, no-read-up and
/// no-execute-up, at Medium or above ([`NO_READ_UP_FILE`]).
pub(crate) fn label_closes_file_to_low(sddl: &str) -> bool {
    label_policy_from_medium(sddl)
        .is_some_and(|policy| ["NW", "NR", "NX"].iter().all(|part| policy.contains(part)))
}

/// Label `path` closed to Low processes, as this user's own file or as its owner, and check
/// that the label holds; what went wrong, otherwise. A file whose label closes it already is left
/// as it is: one an administrator labelled, which this account may not label itself (a config in
/// `C:\Program Files`), is not refused for a write it does not need.
fn label_secret(path: &Path) -> Result<(), String> {
    if has_no_read_up_label(path).unwrap_or(false) {
        return Ok(());
    }
    let labelled = label_no_read_up(path).or_else(|e| {
        label_no_read_up_as_owner(path).map_err(|as_owner| format!("{e}; as its owner: {as_owner}"))
    });
    match labelled.and_then(|()| has_no_read_up_label(path).map_err(|e| e.to_string())) {
        Ok(true) => Ok(()),
        Ok(false) => Err("the label did not take".to_string()),
        Err(e) => Err(e),
    }
}

/// Whether the secret `path` is there to be protected: `Ok(false)` only for one that is not
/// (`try_exists`: missing, or below a file), the error for one whose presence could not be told (a
/// name Windows refuses to look up, a volume that does not answer, a filter's refusal). Such a file
/// may well be there, unlabelled: it is one that could not be protected, never one skipped.
fn secret_present(path: &Path) -> Result<bool, String> {
    path.try_exists()
        .map_err(|e| format!("it could not be examined: {e}"))
}

/// Whether `state` (`~/.zkminer`) is a directory to label: one whose presence could not be told
/// is no missing one (as [`secret_present`]), and a file of that name is none to label.
fn state_dir_present(state: &Path) -> Result<bool, String> {
    match std::fs::metadata(state) {
        Ok(m) => Ok(m.is_dir()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("it could not be examined: {e}")),
    }
}

/// The secrets `~/.zkminer` (`state`) may hold whatever the config says now, labelled at every
/// start like the configured ones: the default key file (one left there when the key moved to an
/// environment variable or another file, or after a new key was made in a config of its own, holds
/// a key as much as the configured one), `.env`, and the default config (an older one, whose RPC
/// URLs may carry a provider's key). Others (`key - Copy`) are labelled best effort with the rest of
/// the state ([`label_state`]).
fn default_secrets(state: &Path) -> [PathBuf; 3] {
    [
        state.join("key"),
        state.join(".env"),
        state.join("config.toml"),
    ]
}

/// [`label_secret`] on each of the key file (if the key comes from one), the secrets `~/.zkminer`
/// may hold whatever the config says ([`default_secrets`]), the journal and the miner's config file
/// (`config`: its `[chain]` and `[artifacts]` RPC URLs may carry a provider's key) that exists:
/// those that could not be labelled, in one message with the remedy, one whose presence could not
/// be told among them ([`secret_present`]). No Low process reads the config: the workers are told
/// what they need by the miner.
fn label_secrets(
    key_file: Option<&Path>,
    home: Option<&Path>,
    journal: &Path,
    config: Option<&Path>,
) -> Result<(), String> {
    let state_dir = home.map(|h| h.join(".zkminer"));
    let mut failed = Vec::new();
    // The directory first: what is written in it from then on is born labelled.
    let mut state = None;
    if let Some(dir) = &state_dir {
        match state_dir_present(dir).and_then(|present| {
            if present {
                label_state_dir(dir)?;
            }
            Ok(present)
        }) {
            Ok(present) => state = present.then_some(dir),
            Err(e) => failed.push(format!("{} ({e})", dir.display())),
        }
    }
    let defaults = state_dir.as_deref().map(default_secrets);
    let default_config = state_dir.as_deref().map(|s| s.join("config.toml"));
    failed.extend(
        key_file
            .into_iter()
            .chain(defaults.iter().flatten().map(PathBuf::as_path))
            .chain([journal])
            .chain(config)
            .filter_map(|path| {
                let e = secret_present(path)
                    .and_then(|present| if present { label_secret(path) } else { Ok(()) })
                    .err()?;
                // A config holds no signing key: one closed by its DACL is said, not refused.
                if config == Some(path) || default_config.as_deref() == Some(path) {
                    return unlabelled_config(path, &e);
                }
                Some(format!("{} ({e})", path.display()))
            }),
    );
    if let Some(state) = state {
        label_state(state);
    }
    if failed.is_empty() {
        return Ok(());
    }
    let one = failed.len() == 1;
    Err(format!(
        "{} could not be labelled unreadable to Low-integrity processes, so a Low-integrity worker \
         could read {}: no worker is started until {} labelled. Setting the label needs the right \
         to change the file's owner, which a file made private with icacls and read-only rights \
         does not give the miner's account unless the account owns it: as an administrator, in \
         cmd or PowerShell, run `icacls \"<file>\" /grant \"{}:(WO)\"` (or make the account its \
         owner: `icacls \"<file>\" /setowner \"{}\"`), then start the miner again",
        failed.join(", "),
        if one { "it" } else { "them" },
        if one { "it is" } else { "they are" },
        own_sid_arg(),
        own_sid_arg(),
    ))
}

/// This account as an `icacls` argument names it, by SID (`*S-1-5-21-...`): a line naming an
/// account by name fails on a Windows in another language (French calls SYSTEM `Système`: icacls
/// exits 1332 and changes nothing). `*<this account's SID>` when it cannot be read.
pub fn own_sid_arg() -> String {
    zkminer_config::wallet::current_user_sid()
        .map(|sid| format!("*{sid}"))
        .unwrap_or_else(|_| "*<this account's SID>".to_string())
}

/// What a config file (`path`: the miner's, or `~/.zkminer\config.toml`) that could not be
/// labelled (`why`) means for the Low workers. None, when its DACL keeps every other account and
/// every AppContainer out (`wallet::secret_file_exposure`: only this account, SYSTEM and
/// Administrators): it holds no signing key, and an administrator's file below `C:\Program Files`,
/// which this account may read but not label, is the service layout earlier READMEs gave, so
/// refusing would leave every lock kept across the upgrade unproven. This account's Low workers
/// can still read it (the DACL grants this account, and so them): paged once in this process
/// (`CONFIG-UNLABELLED`), with the command that lets the miner label it. Otherwise, the refusal,
/// with the commands that make it this account's (which may then label it) and its alone.
fn unlabelled_config(path: &Path, why: &str) -> Option<String> {
    static PAGED: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());
    match zkminer_config::wallet::secret_file_exposure(path) {
        Ok(None) => {
            if PAGED
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(path.to_path_buf())
            {
                tracing::error!(
                    "PAGE: CONFIG-UNLABELLED — {}",
                    config_unlabelled_text(path, why)
                );
            }
            None
        }
        Ok(Some(exposure)) => Some(format!(
            "{} ({why}), which other accounts or AppContainers can open too ({}): as its owner or \
             an administrator, in cmd or PowerShell, run `{}` (this account then owns it, and the \
             miner labels it at its next start), or keep the config in this account's own \
             .zkminer",
            path.display(),
            exposure.why,
            exposure.fix
        )),
        Err(e) => Some(format!("{} ({why}; {e})", path.display())),
    }
}

/// The text of `CONFIG-UNLABELLED` for the config `path` that could not be labelled (`why`) but
/// whose DACL is private ([`unlabelled_config`]); `zkminer doctor` says the same.
pub fn config_unlabelled_text(path: &Path, why: &str) -> String {
    format!(
        "the miner's config {} could not be labelled ({why}): its DACL keeps other accounts and \
         AppContainers out, but not this account's Low-integrity workers, which could read its RPC \
         URLs and any provider key in them. It holds no signing key, so the workers start. To \
         close it to them: as an administrator, in cmd or PowerShell, run `icacls \"{}\" /grant \
         \"{}:(WO)\"` (the miner labels it at its next start), or keep the config in this \
         account's own .zkminer",
        path.display(),
        path.display(),
        own_sid_arg()
    )
}

/// For `zkminer doctor`: whether the config `path` that this account cannot label is closed by
/// its DACL instead, so that the miner starts its workers beside it ([`unlabelled_config`]).
pub fn config_closed_by_dacl(path: &Path) -> bool {
    zkminer_config::wallet::secret_file_exposure(path) == Ok(None)
}

/// The label of `~/.zkminer` itself ([`label_state_dir`]): Medium, no write, read or execute up, on
/// the directory object, so a Low process can neither list it nor hold it open (a handle on the
/// directory with list or traverse access and no write sharing makes every rename into it fail, and
/// a journal that cannot be saved stops every claim); and inherited by the files made directly in
/// it from then on (`OI`), not by its subdirectories (`NP`, and no `CI`: their labels are their
/// own), so a file an editor, a restore or an unpack writes there is born closed. A Low process
/// still reaches what is below by its full path (every token bypasses traverse checking) and still
/// reads the directory's attributes: the risc0 worker's `create_dir_all` of `risc0-segments` works.
const STATE_DIR_LABEL: &str = "S:(ML;OINP;NWNRNX;;;ME)";

/// The label of the directories below `~/.zkminer` a Low worker loads or reads programs from
/// ([`PROGRAM_DIRS`]): no write up only, what a directory has without a label, but explicit and
/// inherited by what is made in them, so nothing there can ever inherit one that keeps a worker
/// from loading its own libraries.
const PROGRAM_DIR_LABEL: &str = "S:(ML;OICI;NW;;;ME)";

/// The directories below `~/.zkminer` a Low worker loads or reads programs from: the GPU workers'
/// (`provers`) and, as the Linux layout has it, the others' (`bin`).
const PROGRAM_DIRS: &[&str] = &["provers", "bin"];

/// Label the state directory `state` ([`STATE_DIR_LABEL`]) through a handle to it (a link the
/// operator made there is followed: the label then lands on the directory the state is in) and
/// alone: what is already in it is not walked (the files that matter are labelled by name), and
/// read the label back. The program directories in it ([`PROGRAM_DIRS`]) are labelled first, best
/// effort ([`label_state`] says what failed). One that has the label already is left as it is.
fn label_state_dir(state: &Path) -> Result<(), String> {
    const READ_CONTROL: u32 = 0x0002_0000;
    for name in PROGRAM_DIRS {
        let dir = state.join(name);
        if std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir() && !is_reparse_point(&m)) {
            let _ = set_dir_label(&dir, PROGRAM_DIR_LABEL);
        }
    }
    let handle = open_for(state, READ_CONTROL | WRITE_OWNER).map_err(|e| e.to_string())?;
    let have = label_of_handle(handle.as_raw_handle()).map_err(|e| e.to_string())?;
    if same_label(&have, STATE_DIR_LABEL) {
        return Ok(());
    }
    let label = Descriptor::from_sddl(STATE_DIR_LABEL).map_err(|e| e.to_string())?;
    set_security(handle.as_raw_handle(), LABEL_SECURITY_INFORMATION, label.0)
        .map_err(|e| e.to_string())?;
    let have = label_of_handle(handle.as_raw_handle()).map_err(|e| e.to_string())?;
    if same_label(&have, STATE_DIR_LABEL) {
        Ok(())
    } else {
        Err("the label did not take".to_string())
    }
}

/// The miner's state in `state` (`~/.zkminer`) that a Low worker must not be able to read, hold
/// open or lock, labelled like the journal ([`label_secret`]): every file directly in it (the slash
/// latch, a stop or stake request, the instance lock and its holder, which a Low process that
/// outlived the miner could take and so refuse every later start, what the miner rewrites there
/// and reads again while workers run, and any copy the operator made there; each is born labelled
/// now, [`STATE_DIR_LABEL`], one an older version wrote or one copied in is not), but programs; the
/// directories whose files only the miner reads (the Keccak STARK stage's `pq-seals` and `pq`, the
/// logs, the ELF cache, and a watch-only run's), made if missing so that what is written there
/// later inherits the label; and the program directories' own label ([`PROGRAM_DIRS`]), read back.
/// A file held open with no sharing cannot be replaced, and one a Low process locks a byte of
/// cannot be read: a stop request the miner cannot read is not obeyed, a seal record it cannot
/// rewrite stops a fee bump, an ELF it cannot read again stops every claim of that program. Best
/// effort, with a warning: these are no secrets, and a worker is not kept from starting for one.
fn label_state(state: &Path) {
    if !state.is_dir() {
        return;
    }
    // Every file directly in it, not only those the miner names (the slash latch, a request, the
    // instance lock, what it rewrites): a copy the operator made there (`key - Copy`, an editor's
    // backup of `.env`) or one an older version wrote is as open as the file it copies. Not a
    // program or library: an old layout's worker beside the state must stay loadable at Low.
    let files: Vec<PathBuf> = std::fs::read_dir(state)
        .map(|entries| {
            entries
                .flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
                .map(|e| e.path())
                .filter(|p| {
                    !p.extension().and_then(|x| x.to_str()).is_some_and(|x| {
                        x.eq_ignore_ascii_case("exe") || x.eq_ignore_ascii_case("dll")
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let present_dirs = ["watch"]
        .into_iter()
        .filter(|name| state.join(name).is_dir());
    let failed = files
        .into_iter()
        .filter(|path| !has_no_read_up_label(path).unwrap_or(false))
        .filter_map(|path| {
            let e = label_secret(&path).err()?;
            Some(format!("{} ({e})", path.display()))
        })
        .chain(
            ["pq-seals", "pq", "logs", "elfs"]
                .into_iter()
                .chain(present_dirs)
                .filter_map(|name| {
                    let dir = state.join(name);
                    let e = make_no_read_up_dir(&dir).err()?;
                    Some(format!("{} ({e})", dir.display()))
                }),
        )
        .chain(PROGRAM_DIRS.iter().filter_map(|name| {
            let dir = state.join(name);
            let m = std::fs::symlink_metadata(&dir).ok()?;
            if !m.is_dir() || is_reparse_point(&m) {
                return None;
            }
            let have = open_for(&dir, READ_CONTROL_RIGHT)
                .and_then(|h| label_of_handle(h.as_raw_handle()))
                .ok();
            (!have.is_some_and(|have| same_label(&have, PROGRAM_DIR_LABEL)))
                .then(|| format!("{} (its no-write-up label did not take)", dir.display()))
        }))
        .collect::<Vec<_>>();
    if !failed.is_empty() {
        tracing::warn!(
            "{} could not be labelled closed to Low-integrity processes: a worker a guest broke \
             out of could hold {} open and keep the miner from rewriting {}",
            failed.join(", "),
            if failed.len() == 1 { "it" } else { "them" },
            if failed.len() == 1 { "it" } else { "them" },
        );
    }
}

/// PSReadLine's directory below `appdata` (the roaming application data directory), where
/// PowerShell keeps a command history per host.
fn history_dir(appdata: &Path) -> PathBuf {
    appdata
        .join("Microsoft")
        .join("Windows")
        .join("PowerShell")
        .join("PSReadLine")
}

/// PowerShell's command histories (PSReadLine's `*_history.txt`) below `appdata` (the roaming
/// application data directory): where `$env:ZKMINER_PRIVATE_KEY = "0x..."`, typed at a prompt, is
/// kept for good. PSReadLine's filter for secrets does not match that variable's name.
fn command_histories(appdata: &Path) -> Vec<PathBuf> {
    let Ok(read) = std::fs::read_dir(history_dir(appdata)) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = read
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.to_ascii_lowercase().ends_with("_history.txt"))
        })
        .collect();
    files.sort();
    files
}

/// Whether `path` lies on a network volume: a UNC path (`\\server\share\...`, `\\?\UNC\...`) or a
/// drive letter mapped to one (`DRIVE_REMOTE`). This computer's integrity labels do not hold there:
/// the server checks the label against its own session's token, whose level came from the user's
/// network logon (Medium), not against a Low worker's, so a label set there keeps no worker out.
fn on_network_volume(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    const DRIVE_REMOTE: u32 = 4;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetVolumePathNameW(path: *const u16, mount: *mut u16, length: u32) -> i32;
        fn GetDriveTypeW(root: *const u16) -> u32;
    }
    if let Some(Component::Prefix(prefix)) = path.components().next() {
        if matches!(prefix.kind(), Prefix::UNC(..) | Prefix::VerbatimUNC(..)) {
            return true;
        }
    }
    let name = wide(path.as_os_str());
    let mut root = vec![0u16; 1024];
    // SAFETY: a NUL-terminated path and a buffer of the length given; the root it writes is
    // NUL-terminated.
    unsafe {
        GetVolumePathNameW(name.as_ptr(), root.as_mut_ptr(), root.len() as u32) != 0
            && GetDriveTypeW(root.as_ptr()) == DRIVE_REMOTE
    }
}

/// What a PowerShell history on a network volume holds, as the miner read it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RemoteHistory {
    /// It names this one of the key's variables.
    Names(String),
    /// It holds the key's own text (never said).
    Key,
    /// It names none of them.
    Clean,
    /// It could not be read (why): a Low worker of this account cannot read it either.
    Unreadable(String),
}

/// What to say of the PowerShell history `path`, kept on a network volume, that holds `found`:
/// `Err` (Low workers refused until it is gone) when it names one of the key's variables, with the
/// commands that clear it; a warning otherwise. No label is set there: none would keep a worker
/// out ([`on_network_volume`]).
fn remote_history_finding(path: &Path, found: &RemoteHistory) -> Result<String, String> {
    let local = "`Set-PSReadLineOption -HistorySaveStyle SaveNothing` in your PowerShell profile \
                 (the file `$PROFILE` names), or keep the history on this PC: `mkdir \
                 \"$env:LOCALAPPDATA\\PowerShell\"`, then `Set-PSReadLineOption -HistorySavePath \
                 \"$env:LOCALAPPDATA\\PowerShell\\ConsoleHost_history.txt\"` in that profile";
    let shared = format!(
        "PowerShell's command history {} is on a network share (AppData redirected to a server), \
         where this computer's integrity labels do not hold: a Low-integrity worker can read it",
        path.display()
    );
    match found {
        RemoteHistory::Names(var) => Err(format!(
            "{shared}, and it names the key's variable {var}, so the key may be in it. Keep \
             PowerShell from writing it there ({local}), close every PowerShell window, then \
             delete it (in PowerShell: `Remove-Item -LiteralPath \"{}\"`); if the key was typed \
             there, treat it as exposed and rotate it. It is looked at again before each worker \
             and every 2 minutes: the workers start once it names none",
            path.display()
        )),
        RemoteHistory::Key => Err(format!(
            "{shared}, and it holds the key itself (pasted at a prompt). Treat the key as exposed \
             and rotate it; keep PowerShell from writing the history there ({local}), close every \
             PowerShell window, then delete it (in PowerShell: `Remove-Item -LiteralPath \"{}\"`). \
             It is looked at again before each worker and every 2 minutes",
            path.display()
        )),
        RemoteHistory::Clean => Ok(format!(
            "{shared}. It names none of the key's variables, so the workers start; never type the \
             key at a prompt, or stop the history going there ({local})"
        )),
        RemoteHistory::Unreadable(why) => Ok(format!(
            "{shared}. It could not be checked ({why}), so whether it holds the key is not \
             known; the workers start. Stop the history going there ({local})"
        )),
    }
}

/// The PowerShell histories below `appdata` that are on a network volume, each with
/// [`remote_history_finding`] for the key's variables of `wallet` (`wallet::key_env_names`, and
/// the default): the miner reads them (at Medium it is trusted with the key) rather than label
/// them.
fn remote_histories(
    wallet: Option<&zkminer_config::config::WalletConfig>,
    appdata: &Path,
) -> Vec<(PathBuf, Result<String, String>)> {
    let names = crate::windows_snapshots::key_var_names(
        &wallet
            .map(zkminer_config::wallet::key_env_names)
            .unwrap_or_default(),
    );
    // Read once a change: by size and time of last write, as reading the whole file over the
    // network before every worker costs what it saves nothing.
    type Seen = BTreeMap<PathBuf, (u64, Option<std::time::SystemTime>, RemoteHistory)>;
    static SEEN: Mutex<Seen> = Mutex::new(BTreeMap::new());
    let keys = wallet.and_then(zkminer_config::wallet::key_texts);
    command_histories(appdata)
        .into_iter()
        .filter(|path| on_network_volume(path))
        .map(|path| {
            let stamp = std::fs::metadata(&path)
                .ok()
                .map(|m| (m.len(), m.modified().ok()));
            let cached = stamp.and_then(|(len, at)| {
                SEEN.lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .get(&path)
                    .filter(|(l, a, _)| *l == len && *a == at)
                    .map(|(_, _, found)| found.clone())
            });
            let found = cached.unwrap_or_else(|| {
                let found = remote_history_holds(&path, &names, keys.as_deref().map(Vec::as_slice));
                if let (Some((len, at)), false) =
                    (stamp, matches!(found, RemoteHistory::Unreadable(_)))
                {
                    SEEN.lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .insert(path.clone(), (len, at, found.clone()));
                }
                found
            });
            let finding = remote_history_finding(&path, &found);
            (path, finding)
        })
        .collect()
}

/// What the history at `path` holds: one of the key's variables `names`, or the key's own text
/// (`keys`: `wallet::key_texts`, when the key can be loaded), as the restore-point check looks in
/// an old copy.
fn remote_history_holds(path: &Path, names: &[String], keys: Option<&[String]>) -> RemoteHistory {
    match crate::windows_snapshots::names_in_file(path, names) {
        Ok(Some(var)) => return RemoteHistory::Names(var),
        Ok(None) => {}
        Err(why) => return RemoteHistory::Unreadable(why),
    }
    match keys.map(|keys| crate::windows_snapshots::names_in_file(path, keys)) {
        Some(Ok(Some(_))) => RemoteHistory::Key,
        Some(Err(why)) => RemoteHistory::Unreadable(why),
        _ => RemoteHistory::Clean,
    }
}

/// [`remote_histories`] as the start and the re-check take it: the refusals, and each warning once
/// in this process.
fn remote_history_refusals(
    wallet: Option<&zkminer_config::config::WalletConfig>,
    appdata: Option<&Path>,
) -> Vec<String> {
    static WARNED: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());
    let mut refusals = Vec::new();
    for (path, finding) in appdata
        .map(|a| remote_histories(wallet, a))
        .unwrap_or_default()
    {
        match finding {
            Err(refusal) => refusals.push(refusal),
            Ok(warning) => {
                if WARNED
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(path)
                {
                    tracing::warn!("{warning}");
                }
            }
        }
    }
    refusals
}

/// For `zkminer doctor`, read only: the PowerShell histories below `appdata` on a network volume,
/// each said as the miner says it ([`remote_history_finding`]: `true` when it refuses Low workers).
pub fn remote_history_findings(
    wallet: &zkminer_config::config::WalletConfig,
    appdata: &Path,
) -> Vec<(bool, String)> {
    remote_histories(Some(wallet), appdata)
        .into_iter()
        .map(|(_, finding)| match finding {
            Err(refusal) => (true, refusal),
            Ok(warning) => (false, warning),
        })
        .collect()
}

/// For `zkminer doctor`, read only: the PowerShell histories below `appdata` on this PC that carry
/// no label that keeps Low processes from reading them, as [`secrets_unlabelled`] gives the
/// secrets (the miner labels them at its start).
pub fn histories_unlabelled(appdata: &Path) -> Vec<(PathBuf, Result<bool, String>)> {
    command_histories(appdata)
        .into_iter()
        .filter(|path| !on_network_volume(path))
        .filter_map(|path| unlabelled_secret(&path))
        .collect()
}

/// What else may hold the key where a Low worker can read it, beside the files [`label_secrets`]
/// labels: PowerShell's command histories below `appdata`, labelled like them (labelled, never
/// read: one may hold an `env` key typed at a prompt), but one on a network volume, where no label
/// holds, read for the key's variables instead ([`remote_history_finding`]); and, with the wallet
/// configuration
/// `wallet`, a copy kept in this user's registry environment (`setx`) of any variable the key is or
/// was given as (`wallet::key_env_names`: the configured one, the one `init` imported from, the
/// default; whatever the key source, as a copy outlives a move of the key to a key file), which
/// every process of this user can read and no label can close, or in the machine's or a service's
/// environment, which every user of the PC reads, Low-integrity processes of theirs included.
/// `copies` lists a variable's copies in the registry (`wallet_win::persisted_key_env_copies`).
/// What is wrong, with the remedy, if anything.
fn other_key_copies(
    wallet: Option<&zkminer_config::config::WalletConfig>,
    appdata: Option<&Path>,
    copies: impl Fn(&str) -> Vec<zkminer_config::wallet_win::KeyEnvCopy>,
) -> Result<(), String> {
    let mut wrong = Vec::new();
    // The directory too, so that a history PowerShell starts later (each host keeps its own file)
    // is born labelled. Best effort: each file is labelled by name below and looked at again. Not
    // on a network volume, where no label holds.
    if let Some(dir) = appdata
        .map(history_dir)
        .filter(|d| d.is_dir() && !on_network_volume(d))
    {
        let _ = make_no_read_up_dir(&dir);
    }
    wrong.extend(remote_history_refusals(wallet, appdata));
    let unlabelled: Vec<String> = appdata
        .map(command_histories)
        .unwrap_or_default()
        .iter()
        .filter(|path| !on_network_volume(path))
        .filter_map(|path| {
            label_secret(path)
                .err()
                .map(|e| format!("{} ({e})", path.display()))
        })
        .collect();
    if !unlabelled.is_empty() {
        wrong.push(format!(
            "PowerShell's command history {} could not be labelled unreadable to Low-integrity \
             processes, and may hold the key if it was ever typed at a prompt",
            unlabelled.join(", ")
        ));
    }
    if let Some(wallet) = wallet {
        wrong.extend(key_env_copies_found(wallet, copies));
    }
    if wrong.is_empty() {
        return Ok(());
    }
    Err(format!(
        "{}; no Low worker is started until it is fixed",
        wrong.join("; ")
    ))
}

/// The copies kept in the registry (`copies`: `wallet_win::persisted_key_env_copies`) of any
/// variable the key is or was given as (`wallet::key_env_names`), each said with where it is and
/// the steps that keep the key ([`other_key_copies`]). A machine-wide or service copy too: every
/// user of the PC reads it, and so does every Low-integrity process and every AppContainer of
/// theirs, this user's workers and sandboxes included.
fn key_env_copies_found(
    wallet: &zkminer_config::config::WalletConfig,
    copies: impl Fn(&str) -> Vec<zkminer_config::wallet_win::KeyEnvCopy>,
) -> Vec<String> {
    let mut found = Vec::new();
    for var in zkminer_config::wallet::key_env_names(wallet) {
        for copy in copies(&var) {
            found.push(format!(
                "{} holds a copy of the key's variable, a full copy of a key, which {} can read, \
                 Low-integrity workers included. In this order: {}",
                copy.location,
                if copy.machine_wide {
                    "every user of this PC and every process of theirs"
                } else {
                    "every process of this user"
                },
                zkminer_config::wallet::key_env_copy_steps(wallet, &var, &copy.location)
            ));
        }
    }
    found
}

/// `a` and `b`, with both errors when both failed.
fn both(a: Result<(), String>, b: Result<(), String>) -> Result<(), String> {
    match (a, b) {
        (Err(a), Err(b)) => Err(format!("{a}; {b}")),
        (a, b) => a.and(b),
    }
}

/// What a refusal of Low workers means for the locks already held, said with it: a held lock waits
/// in line for a worker until it must be released, and is then released before its deadline at the
/// job's release penalty, as any lock the miner cannot prove. A start after an upgrade with locks
/// kept comes here when the new checks find a copy of the key an older build left open. The wait
/// is the hold the dispatcher gives a declined backend: [`spawn_worker`] raises the refusal as a
/// decline (`WORKER_DECLINED`), so the backend is not offered for new jobs, its slots are tried
/// again on the decline's back-off, and a held lock is not spent on attempts that cannot start a
/// worker. (A dispatcher without that hold spends a held lock's attempts on the declined backend
/// and releases it at once.)
pub(crate) const HELD_LOCKS_WAIT: &str =
    "Until it is fixed no Low-integrity worker starts: the backend \
     is declined, so no new job is claimed for it, and a lock already held (one kept through a \
     restart too) waits for a worker until it must be released, then is released before its \
     deadline at the job's release penalty. Fix it first (`zkminer doctor` names it): a label or \
     a registry copy is looked at again before each worker and every 2 minutes, a restore point \
     at the next start; the declined workers are tried again 10 minutes on, then less often (up \
     to every hour), and at once by `zkminer stop --keep-locks` and a new start";

/// What [`protect_secrets`] found: `None` until it ran, then whether every secret is labelled (as
/// [`recheck_secrets`] last found it).
static SECRETS: Mutex<Option<Result<(), String>>> = Mutex::new(None);

/// How often [`recheck_secrets`] looks again while the miner runs, besides before every Low worker.
const RECHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(120);

/// What [`protect_secrets`] protected, for [`recheck_secrets`].
#[derive(Debug, Clone)]
struct Protected {
    key_file: Option<PathBuf>,
    wallet: zkminer_config::config::WalletConfig,
    journal: PathBuf,
    config: Option<PathBuf>,
    broker_files: Vec<PathBuf>,
    /// The restore points' verdict at start, which is not looked at again (it reads every
    /// snapshot of the drive).
    snapshots: Result<(), String>,
    /// Whether the last look found everything protected: a change either way is said once.
    live_ok: bool,
    /// Whether the key file was open to other accounts at the last look: paged when it becomes so.
    key_file_open: bool,
}

static PROTECTED: Mutex<Option<Protected>> = Mutex::new(None);

/// Look again at what [`protect_secrets`] protected, while the miner runs: before every Low worker
/// ([`secrets_labelled`]) and every [`RECHECK_EVERY`]. A label lost since the last look (the key
/// file, `.env`, the config or the journal replaced by an editor that saves by writing a new file
/// and renaming it, by a restore or an unpack; a command history PowerShell started since; the
/// state directory made again), or a broker file's DACL, is put back at once and paged
/// (`SECRET-WAS-OPEN`): Low workers that ran meanwhile could have read the file. One that cannot be
/// put back, or a copy of the key's variable in this user's registry environment, refuses Low
/// workers until a later look finds it fixed (paged when it starts, `SECRETS-UNLABELLED`). A key
/// file other accounts may open since the last look is paged (`KEY-FILE-READABLE`). Nothing before
/// [`protect_secrets`] ran, nor with the workers at Medium.
fn recheck_secrets() {
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|p| p.into_inner());
    let Some(mut protected) = PROTECTED.lock().unwrap_or_else(|p| p.into_inner()).clone() else {
        return;
    };
    let (reopened, live) = recheck(
        &protected,
        dirs::home_dir().as_deref(),
        dirs::config_dir().as_deref(),
        zkminer_config::wallet_win::persisted_key_env_copies,
    );
    for path in &reopened {
        tracing::error!("PAGE: SECRET-WAS-OPEN — {}", secret_was_open(path));
    }
    match &live {
        Err(why) if protected.live_ok => {
            tracing::error!("PAGE: SECRETS-UNLABELLED — {why}. {HELD_LOCKS_WAIT}")
        }
        Ok(()) if !protected.live_ok => match &protected.snapshots {
            Ok(()) => tracing::warn!(
                "every secret is closed to Low-integrity workers again: they start again"
            ),
            Err(_) => tracing::warn!(
                "every secret is closed to Low-integrity workers again, but the restore points \
                 found at start still refuse them until the miner starts again \
                 (SECRETS-IN-SNAPSHOT)"
            ),
        },
        _ => {}
    }
    protected.live_ok = live.is_ok();
    let open = protected
        .key_file
        .as_deref()
        .and_then(zkminer_config::wallet::key_file_readable_page_at);
    if let Some(page) = open.as_ref().filter(|_| !protected.key_file_open) {
        tracing::error!("{page}");
    }
    protected.key_file_open = open.is_some();
    let verdict = both(live, protected.snapshots.clone());
    *PROTECTED.lock().unwrap_or_else(|p| p.into_inner()) = Some(protected);
    *SECRETS.lock().unwrap_or_else(|p| p.into_inner()) = Some(verdict);
}

/// [`recheck_secrets`]' look, for the home `home` and the roaming application data `appdata`, with
/// `user_copies` the key's variable's copies in the registry (`wallet_win::persisted_key_env_copies`):
/// what had lost its protection and was given it again, and whether everything is protected now.
fn recheck(
    protected: &Protected,
    home: Option<&Path>,
    appdata: Option<&Path>,
    user_copies: impl Fn(&str) -> Vec<zkminer_config::wallet_win::KeyEnvCopy>,
) -> (Vec<PathBuf>, Result<(), String>) {
    let mut reopened = Vec::new();
    let mut failed = Vec::new();
    let state = home.map(|h| h.join(".zkminer"));
    if let Some(state) = &state {
        match state_dir_present(state) {
            Ok(false) => {}
            Ok(true) => {
                let lost = !has_no_read_up_label(state).unwrap_or(false);
                match label_state_dir(state) {
                    Ok(()) if lost => reopened.push(state.clone()),
                    Ok(()) => {}
                    Err(e) => failed.push(format!("{} ({e})", state.display())),
                }
            }
            Err(e) => failed.push(format!("{} ({e})", state.display())),
        }
    }
    let defaults = state.as_deref().map(default_secrets);
    let histories: Vec<PathBuf> = appdata
        .map(command_histories)
        .unwrap_or_default()
        .into_iter()
        .filter(|path| !on_network_volume(path))
        .collect();
    for path in protected
        .key_file
        .iter()
        .chain(defaults.iter().flatten())
        .chain([&protected.journal])
        .chain(protected.config.iter())
        .chain(histories.iter())
    {
        let is_config = protected.config.as_ref() == Some(path)
            || state
                .as_ref()
                .is_some_and(|s| s.join("config.toml") == *path);
        match secret_present(path) {
            Ok(false) => continue,
            Ok(true) if has_no_read_up_label(path).unwrap_or(false) => continue,
            Ok(true) => match label_secret(path) {
                Ok(()) => reopened.push(path.clone()),
                Err(e) if is_config => failed.extend(unlabelled_config(path, &e)),
                Err(e) => failed.push(format!("{} ({e})", path.display())),
            },
            Err(e) => failed.push(format!("{} ({e})", path.display())),
        }
    }
    let files = if failed.is_empty() {
        Ok(())
    } else {
        let one = failed.len() == 1;
        Err(format!(
            "{} could not be closed to Low-integrity workers again: no Low worker is started until \
             {} fixed",
            failed.join(", "),
            if one { "it is" } else { "they are" }
        ))
    };
    let exposed: Vec<PathBuf> = broker_files_exposed(&protected.broker_files)
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    let brokers = if exposed.is_empty() {
        Ok(())
    } else {
        let protected = protect_broker_files(&exposed);
        if protected.is_ok() {
            reopened.extend(exposed);
        }
        protected
    };
    // The registry's copies of the key's variable: the user's, the machine's and the services'.
    let copies = other_key_copies(Some(&protected.wallet), None, user_copies);
    // A history on a network volume, read again: a key typed there since refuses Low workers.
    let remote = remote_history_refusals(Some(&protected.wallet), appdata);
    let remote = if remote.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{}; no Low worker is started until it is fixed",
            remote.join("; ")
        ))
    };
    (reopened, both(both(files, brokers), both(copies, remote)))
}

/// What [`recheck_secrets`] pages of `path`, which had lost its label (or DACL) and has it again.
fn secret_was_open(path: &Path) -> String {
    let made = std::fs::metadata(path)
        .and_then(|m| m.created())
        .map(|t| {
            chrono::DateTime::<chrono::Utc>::from(t)
                .format("made %Y-%m-%d %H:%M:%S UTC")
                .to_string()
        })
        .unwrap_or_else(|_| "made at a time that cannot be read".to_string());
    format!(
        "{} had lost what keeps Low-integrity workers from reading it ({made}: a save that writes a \
         new file and renames it, as some editors do, a restore or an unpack) and is closed to them \
         again. A worker that ran since then could have read it: if it holds the key, consider the \
         key exposed and rotate it; if it holds a provider's key (an RPC URL's, a broker key \
         file's), replace that key at the provider. Change these files in place (Notepad does) or \
         with the miner stopped",
        path.display()
    )
}

/// What `zkminer init` wrote, labelled at once as the miner's start labels it ([`label_secrets`]:
/// `~/.zkminer`, the key file if the key comes from one, the secrets `~/.zkminer` may hold, the
/// journal and `config`), so that doctor finds them labelled and no Low worker of a miner already
/// running beside them reads them. Nothing with the workers at Medium. What could not be labelled
/// is returned: the miner's start tries again, and starts no worker until it is.
pub fn label_written_secrets(
    wallet: &zkminer_config::config::WalletConfig,
    journal: &Path,
    config: &Path,
) -> Result<(), String> {
    if !low_il_workers() {
        return Ok(());
    }
    let key_file = wallet
        .key_file_path
        .as_deref()
        .filter(|_| wallet.key_source == "file")
        .map(Path::new);
    label_secrets(key_file, dirs::home_dir().as_deref(), journal, Some(config))
}

/// Takes `process` out of Windows' power throttling of its CPU work (`ProcessPowerThrottling`,
/// `PROCESS_POWER_THROTTLING_EXECUTION_SPEED` controlled and off: "HighQoS"). Windows otherwise
/// runs a process whose window is minimized or covered, a service, and on battery every process at
/// its most efficient CPU speed, on efficient cores: a proof admitted at the benchmark's rate then
/// overruns. Per process, not inherited by a child: the miner calls it for itself and for each
/// worker it starts. Needs `PROCESS_SET_INFORMATION` on the handle.
pub fn opt_out_of_power_throttling(process: Handle) -> io::Result<()> {
    #[repr(C)]
    struct PowerThrottlingState {
        version: u32,
        control_mask: u32,
        state_mask: u32,
    }
    const PROCESS_POWER_THROTTLING: i32 = 4;
    const CURRENT_VERSION: u32 = 1;
    const EXECUTION_SPEED: u32 = 0x1;
    #[link(name = "kernel32")]
    extern "system" {
        fn SetProcessInformation(
            process: Handle,
            class: i32,
            information: *const c_void,
            size: u32,
        ) -> i32;
    }
    let state = PowerThrottlingState {
        version: CURRENT_VERSION,
        control_mask: EXECUTION_SPEED,
        state_mask: 0,
    };
    // SAFETY: a valid process handle and a structure of the size given, which outlives the call.
    if unsafe {
        SetProcessInformation(
            process,
            PROCESS_POWER_THROTTLING,
            (&state as *const PowerThrottlingState).cast(),
            std::mem::size_of::<PowerThrottlingState>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// [`opt_out_of_power_throttling`] for this process (the miner), once at its start.
pub fn opt_out_of_power_throttling_here() {
    // SAFETY: the pseudo-handle of this process; nothing to close.
    if let Err(e) = opt_out_of_power_throttling(unsafe { GetCurrentProcess() }) {
        tracing::debug!("power throttling left on for the miner ({e})");
    }
}

/// With Low workers, label the key file (if the key comes from one), `~/.zkminer/.env` and the lock
/// journal so no Low process can read them; a file that does not exist is skipped. Labels, never
/// reads, them, and reads each label back. A file this user may neither label nor, as its owner,
/// open to labelling is paged (`SECRETS-UNLABELLED`), and no Low worker is started in this process
/// ([`spawn_worker`]): a Low worker never runs beside a key it could read. With the workers at
/// Medium (the opt-out), labels nothing and pages that instead ([`page_medium_workers`]). Every
/// command that starts workers calls it first; a process that starts a Low worker without (a test)
/// has `.env` and the journal labelled before its first.
///
/// PowerShell's command histories are labelled too, and a copy in this user's registry environment
/// of any variable the key is or was given as (`wallet`: `wallet::key_env_names`, whatever the key
/// source) refuses Low workers the same way ([`other_key_copies`]), and so does a copy of the key
/// a Low process can read kept in a Volume Shadow Copy (`SECRETS-IN-SNAPSHOT`,
/// [`crate::windows_snapshots`]). The key file is the one `wallet` names if the key comes from one.
///
/// The miner's config file (`config`) is labelled like the key file, and, whatever the workers'
/// integrity, made private to this account by its DACL as a key file is
/// (`wallet::ensure_private_secret_file`): an AppContainer reads a file its DACL grants through the
/// label (measured), and one kept below `C:\Program Files` grants every AppContainer and every
/// account reading. One another account owns is paged (`CONFIG-READABLE`, with the `icacls`
/// commands): the miner goes on, and no witness sandbox starts ([`secrets_closed_to_sandboxes`]).
/// The witness broker's config and key files (`broker_files`) are kept by their DACL instead of a
/// label: the broker reads them at Low in its AppContainer, and what tells it from a Low worker is
/// the DACL's grant to its capability. They get a DACL that grants them to the miner and the
/// broker alone ([`protect_broker_files`]); one that cannot be given it refuses Low workers the
/// same way, and the broker.
pub fn protect_secrets(
    wallet: &zkminer_config::config::WalletConfig,
    journal: &Path,
    config: Option<&Path>,
    broker_files: &[PathBuf],
) {
    // Whatever the workers' integrity: an AppContainer reads through a label.
    if let Some(config) = config {
        match zkminer_config::wallet::ensure_private_secret_file(config, "the miner's config file")
        {
            Ok(had) if had.is_empty() => {}
            Ok(had) => tracing::warn!(
                "the miner's config file {} could be opened by others ({}): it is now this \
                 account's alone (and SYSTEM's)",
                config.display(),
                had.join("; ")
            ),
            Err(why) => tracing::error!("PAGE: CONFIG-READABLE — {why}. {CONFIG_READABLE_MEANS}"),
        }
    }
    // The miner's own secrets: what an older build granted the broker's AppContainer (a broker
    // `key_file` that named one) is taken back, as an AppContainer reads through the label.
    let own = own_secret_files(wallet, journal);
    for path in &own {
        match zkminer_config::wallet::take_back_appcontainer_grants(path) {
            Ok(taken) if taken.is_empty() => {}
            Ok(taken) => tracing::warn!(
                "{} granted AppContainers ({}), which read it whatever its label: taken back, it \
                 is this account's alone (and SYSTEM's). If a witness broker ran beside it, \
                 consider what it holds exposed",
                path.display(),
                taken.join(", ")
            ),
            Err(why) => tracing::error!(
                "PAGE: SECRETS-UNLABELLED — {why}. No witness sandbox starts until it is fixed"
            ),
        }
    }
    *SANDBOX_GUARD.lock().unwrap_or_else(|p| p.into_inner()) = Some(SandboxGuard {
        wallet: wallet.clone(),
        config: config.map(Path::to_path_buf),
        broker_files: broker_files.to_vec(),
        own,
    });
    if !low_il_workers() {
        page_medium_workers();
        return;
    }
    let key_file = wallet
        .key_file_path
        .as_deref()
        .filter(|_| wallet.key_source == "file")
        .map(Path::new);
    let names = zkminer_config::wallet::key_env_names(wallet);
    let labelled = both(
        both(
            label_secrets(key_file, dirs::home_dir().as_deref(), journal, config),
            protect_broker_files(broker_files),
        ),
        other_key_copies(
            Some(wallet),
            dirs::config_dir().as_deref(),
            zkminer_config::wallet_win::persisted_key_env_copies,
        ),
    );
    if let Err(why) = &labelled {
        tracing::error!("PAGE: SECRETS-UNLABELLED — {why}. {HELD_LOCKS_WAIT}");
    }
    // Old unlabelled copies in restore points refuse Low workers too (pages its own).
    let snapshots = crate::windows_snapshots::protect(key_file, &names, config, broker_files);
    *PROTECTED.lock().unwrap_or_else(|p| p.into_inner()) = Some(Protected {
        key_file: key_file.map(Path::to_path_buf),
        wallet: wallet.clone(),
        journal: journal.to_path_buf(),
        config: config.map(Path::to_path_buf),
        broker_files: broker_files.to_vec(),
        snapshots: snapshots.clone(),
        live_ok: labelled.is_ok(),
        key_file_open: key_file
            .and_then(zkminer_config::wallet::key_file_readable_page_at)
            .is_some(),
    });
    *SECRETS.lock().unwrap_or_else(|p| p.into_inner()) = Some(both(labelled, snapshots));
    // And again while the miner runs: a file replaced since is open until it is labelled again.
    static RECHECKS: std::sync::Once = std::sync::Once::new();
    RECHECKS.call_once(|| {
        let started = std::thread::Builder::new()
            .name("zkminer-secrets".into())
            .spawn(|| loop {
                std::thread::sleep(RECHECK_EVERY);
                recheck_secrets();
            });
        if let Err(e) = started {
            tracing::warn!(
                "the secrets' labels are looked at again only before each Low worker, not every \
                 {} s as well: {e}",
                RECHECK_EVERY.as_secs()
            );
        }
    });
}

/// What [`protect_secrets`] was given, for [`secrets_closed_to_sandboxes`]: whatever the workers'
/// integrity, the witness sandboxes run in AppContainers.
#[derive(Clone)]
struct SandboxGuard {
    wallet: zkminer_config::config::WalletConfig,
    config: Option<PathBuf>,
    broker_files: Vec<PathBuf>,
    /// The miner's own secrets ([`own_secret_files`]): none may grant an AppContainer.
    own: Vec<PathBuf>,
}

/// The miner's own secret files, whatever the workers' integrity: the key file the config names
/// (if the key comes from one), `~/.zkminer\key`, `.env` and the journal.
fn own_secret_files(wallet: &zkminer_config::config::WalletConfig, journal: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = wallet
        .key_file_path
        .as_deref()
        .filter(|_| wallet.key_source == "file")
        .map(PathBuf::from)
        .into_iter()
        .collect();
    if let Some(state) = dirs::home_dir().map(|h| h.join(".zkminer")) {
        files.push(state.join("key"));
        files.push(state.join(".env"));
    }
    files.push(journal.to_path_buf());
    files.dedup();
    files
}

static SANDBOX_GUARD: Mutex<Option<SandboxGuard>> = Mutex::new(None);

/// For a test that starts a witness sandbox in a process that is not the miner: what
/// [`protect_secrets`] records for a miner with no secret files at all (a default wallet, no config,
/// no broker files), so [`secrets_closed_to_sandboxes`] lets the sandbox start without looking at,
/// labelling or taking grants back from any file of this account's real `~/.zkminer`. The registry
/// is still looked at for copies of the default key variable.
#[cfg(feature = "testing")]
pub fn test_no_secrets_to_protect() {
    *SANDBOX_GUARD.lock().unwrap_or_else(|p| p.into_inner()) = Some(SandboxGuard {
        wallet: zkminer_config::config::WalletConfig::default(),
        config: None,
        broker_files: Vec::new(),
        own: Vec::new(),
    });
    *SECRETS.lock().unwrap_or_else(|p| p.into_inner()) = Some(Ok(()));
}

/// What a config file other accounts or AppContainers can open means, said with its page
/// (`CONFIG-READABLE`).
const CONFIG_READABLE_MEANS: &str = "Its RPC URLs may carry a provider's key. The miner goes on \
     (its Low-integrity workers cannot read it: the label keeps them out); no witness sandbox \
     starts until it is fixed, as an AppContainer reads it whatever its label";

/// Before a witness sandbox's process (the broker, the builder runner, the execute worker: an
/// AppContainer, at Low) starts, and before witness serving starts at all: whether what it could
/// read is closed to it, looked at now. An AppContainer reads a file whose DACL grants it (`ALL
/// APPLICATION PACKAGES`, which `C:\Program Files` gives what is made below it, a package or a
/// capability) through the Medium label that keeps a Low worker out (measured), and every one is
/// granted reading this user's registry environment: so, whatever the workers' integrity, the
/// miner's config file (its RPC URLs may carry a provider's key) and the witness broker's files
/// must be private by their DACL, and no copy of the key's variable may be kept in the registry
/// (`setx`); and with Low workers, every secret labelled as before a Low worker
/// ([`secrets_labelled`]). Refused when [`protect_secrets`] never ran in this process: nothing was
/// looked at.
pub fn secrets_closed_to_sandboxes() -> Result<(), String> {
    let guard = SANDBOX_GUARD
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    let Some(guard) = guard else {
        return Err(
            "the miner's secrets were not looked at in this process before a sandbox \
                    start (`protect_secrets`)"
                .into(),
        );
    };
    // A broker file an honest save replaced (it inherits its folder's DACL) is given the broker's
    // DACL again first, whatever the workers' integrity: the miner owns those files, and otherwise
    // every builder run and execute check were refused until the next re-check (with Low workers)
    // or the next broker start (with Medium ones). One that cannot be is said by the look below.
    let exposed: Vec<PathBuf> = broker_files_exposed(&guard.broker_files)
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    if !exposed.is_empty() && protect_broker_files(&exposed).is_ok() {
        for path in &exposed {
            tracing::warn!(
                "the witness broker's file {} had lost its DACL (a save that writes a new file, a \
                 copy) and has it again",
                path.display()
            );
        }
    }
    sandbox_reach(
        &guard,
        zkminer_config::wallet::secret_file_exposure,
        zkminer_config::wallet_win::persisted_key_env_copies,
        broker_files_exposed,
        zkminer_config::wallet::appcontainer_grants,
    )?;
    if !low_il_workers() {
        return Ok(());
    }
    secrets_labelled()
}

/// [`secrets_closed_to_sandboxes`]' look at what an AppContainer could read whatever the workers'
/// integrity, with `exposure` judging a file's DACL (`wallet::secret_file_exposure`), `copies`
/// listing a variable's copies in the registry and `broker_exposed` the broker's files a Low
/// worker or another AppContainer could read ([`broker_files_exposed`]).
fn sandbox_reach(
    guard: &SandboxGuard,
    exposure: impl Fn(&Path) -> Result<Option<zkminer_config::wallet::KeyFileExposure>, String>,
    copies: impl Fn(&str) -> Vec<zkminer_config::wallet_win::KeyEnvCopy>,
    broker_exposed: impl Fn(&[PathBuf]) -> Vec<(PathBuf, Result<bool, String>)>,
    grants: impl Fn(&Path) -> Result<Vec<String>, String>,
) -> Result<(), String> {
    let mut wrong = Vec::new();
    for path in &guard.own {
        match grants(path) {
            Ok(sids) if sids.is_empty() => {}
            Ok(sids) => wrong.push(format!(
                "{} grants AppContainers ({}), which read it whatever its label: this account \
                 could not take that back (`zkminer doctor` gives the command)",
                path.display(),
                sids.join(", ")
            )),
            Err(e) => wrong.push(e),
        }
    }
    if let Some(config) = &guard.config {
        match exposure(config) {
            Ok(None) => {}
            Ok(Some(e)) => wrong.push(format!(
                "the miner's config file {} can be opened by others ({}): as its owner or an \
                 administrator, in cmd or PowerShell, run `{}`",
                config.display(),
                e.why,
                e.fix
            )),
            Err(e) => wrong.push(e),
        }
    }
    wrong.extend(key_env_copies_found(&guard.wallet, copies));
    for (file, fixable) in broker_exposed(&guard.broker_files) {
        wrong.push(match fixable {
            Ok(_) => format!(
                "the witness broker's file {} can be read beyond the miner and the broker (it is \
                 given their DACL when the broker starts)",
                file.display()
            ),
            Err(e) => format!("the witness broker's file {} ({e})", file.display()),
        });
    }
    if wrong.is_empty() {
        return Ok(());
    }
    Err(wrong.join("; "))
}

/// Before a Low worker: whether the secrets are labelled ([`protect_secrets`], looked at again
/// first: [`recheck_secrets`]), labelling `.env`, the default journal and the default config first
/// if nothing did.
fn secrets_labelled() -> Result<(), String> {
    recheck_secrets();
    let mut state = SECRETS.lock().unwrap_or_else(|p| p.into_inner());
    if state.is_none() {
        let home = dirs::home_dir();
        // `JobJournal::default_path` in the CLI.
        let journal = home
            .as_deref()
            .unwrap_or(Path::new("."))
            .join(".zkminer")
            .join("job_journal.json");
        // `ZkMinerConfig::default_path`.
        let config = home
            .as_deref()
            .map(|h| h.join(".zkminer").join("config.toml"));
        let labelled = both(
            label_secrets(None, home.as_deref(), &journal, config.as_deref()),
            other_key_copies(None, dirs::config_dir().as_deref(), |_| Vec::new()),
        );
        if let Err(why) = &labelled {
            tracing::error!("PAGE: SECRETS-UNLABELLED — {why}. {HELD_LOCKS_WAIT}");
        }
        let labelled = both(
            labelled,
            crate::windows_snapshots::protect(None, &[], config.as_deref(), &[]),
        );
        *state = Some(labelled);
    }
    state.clone().unwrap_or(Ok(()))
}

/// For `zkminer doctor`, read only: those of `~/.zkminer` itself, the key file, the secrets
/// `~/.zkminer` may hold whatever the config says ([`default_secrets`]), the journal and the config
/// file that exist and have no label that keeps Low processes from reading them, each
/// with whether this account could label it ([`protect_secrets`] does at the miner's start): it
/// may change the file's label, or, as its owner, its DACL; or, for one whose presence could not be
/// told ([`secret_present`]), why. Nothing is changed.
pub fn secrets_unlabelled(
    key_file: Option<&Path>,
    home: &Path,
    journal: &Path,
    config: Option<&Path>,
) -> Vec<(PathBuf, Result<bool, String>)> {
    let state = home.join(".zkminer");
    let defaults = default_secrets(&state);
    // The state directory itself (its label keeps Low processes from holding it open): one whose
    // presence cannot be told is said, as a secret's.
    let state = (state_dir_present(&state) != Ok(false)).then_some(state);
    let mut seen: Vec<&Path> = Vec::new();
    state
        .as_deref()
        .into_iter()
        .chain(key_file)
        .chain(defaults.iter().map(PathBuf::as_path))
        .chain([journal])
        .chain(config)
        .filter(|path| {
            // Each once: the configured key file or config may be a default one.
            let new = !seen.contains(path);
            seen.push(path);
            new
        })
        .filter_map(unlabelled_secret)
        .collect()
}

/// [`secrets_unlabelled`]'s look at one file: `None` when it is missing or labelled; otherwise
/// whether this account could label it (it may change the file's label, or, as its owner, its
/// DACL), or why its presence could not be told.
fn unlabelled_secret(path: &Path) -> Option<(PathBuf, Result<bool, String>)> {
    const READ_CONTROL: u32 = 0x0002_0000;
    let labellable =
        match secret_present(path) {
            Ok(false) => return None,
            Ok(true) if has_no_read_up_label(path).unwrap_or(false) => return None,
            Ok(true) => Ok(open_for(path, WRITE_OWNER).is_ok()
                || open_for(path, READ_CONTROL | WRITE_DAC).is_ok()),
            Err(e) => Err(e),
        };
    Some((path.to_path_buf(), labellable))
}

/// Write `contents` to a new `path` (an existing one is replaced), labelled from its creation so Low
/// processes cannot read it when workers run at Low; a plain write otherwise.
pub fn write_secret_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    if !low_il_workers() {
        return std::fs::write(path, contents);
    }
    write_labelled_file(path, contents)
}

fn write_labelled_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    use std::io::Write;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_ALL: u32 = 0x7;
    const CREATE_NEW: u32 = 1;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    // A new file: an existing one would keep its own descriptor.
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // Only a SACL: the DACL is inherited from the directory, as for any new file.
    let descriptor = Descriptor::from_sddl(NO_READ_UP_FILE)?;
    let attributes = SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32,
        descriptor: descriptor.0,
        inherit_handle: 0,
    };
    let name = wide(path.as_os_str());
    // SAFETY: a NUL-terminated path and a SECURITY_ATTRIBUTES that outlives the call.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_ALL,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if handle as isize == -1 || handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a valid file handle this function owns, handed to `File` to close.
    let mut file = unsafe { std::fs::File::from_raw_handle(handle) };
    file.write_all(contents)
}

/// The DACL of the witness broker's config and key files: protected (nothing inherited), every
/// right to SYSTEM and to this user's processes that hold the marker group (`marker_ace`, an entry
/// for the marker SID conditional on this user's: the miner, the operator's own programs, and the
/// broker's AppContainer process, which the miner starts), reading to the broker's role
/// (`broker`, its capability SID, which an AppContainer process needs besides), and to the owner
/// only `SYNCHRONIZE` (`OWNER RIGHTS`, so that the owner's implicit `READ_CONTROL` and `WRITE_DAC`
/// cannot give a Low worker of the same user the rest). A Low worker holds the marker deny-only
/// (`zkminer_prover_protocol::logon`) and is not the broker: it gets nothing. (The broker runs at
/// Low too; what lets it in is the grant to its capability, which a Medium no-read-up label does
/// not stop for an AppContainer: measured.)
fn broker_file_sddl(marker_ace: &str, broker: &str) -> String {
    format!("D:P(A;;FA;;;SY){marker_ace}(A;;FR;;;{broker})(A;;0x100000;;;OW)")
}

/// Whether a file whose DACL grants reading to `grantees` (`windows_account::dacl_grantees`) is
/// kept from every reader but the miner, the operator's programs and the witness broker: every
/// grantee is SYSTEM, the marker (`marker`: a Low worker holds it deny-only) or the broker's own
/// capability (`broker`). Not this user (its Low workers are it too), and no other AppContainer
/// SID: `ALL APPLICATION PACKAGES`, a package's or another capability would let every
/// AppContainer, or another one, read the broker's provider keys, the builder runner and the
/// execute worker among them.
pub(crate) fn kept_private(grantees: &[String], marker: &str, broker: &str) -> bool {
    grantees.iter().all(|sid| {
        sid == "S-1-5-18" || sid.eq_ignore_ascii_case(marker) || sid.eq_ignore_ascii_case(broker)
    })
}

/// Whether the DACL of `path` keeps it to the miner and the broker ([`kept_private`]).
pub(crate) fn broker_file_kept(path: &Path, marker: &str, broker: &str) -> io::Result<bool> {
    use crate::windows_account::{dacl_grantees, file_dacl, READ_RIGHTS};
    let descriptor = file_dacl(path)?;
    let grantees = dacl_grantees(&descriptor, READ_RIGHTS, false).map_err(io::Error::other)?;
    Ok(kept_private(&grantees, marker, broker))
}

/// The broker's role's capability SID, as a string.
pub(crate) fn broker_capability() -> io::Result<String> {
    Ok(
        zkminer_witness_winsandbox::container_sid(zkminer_witness_winsandbox::Role::Broker)
            .map_err(|e| io::Error::other(e.to_string()))?
            .to_string_sid(),
    )
}

/// [`broker_file_sddl`] for this process (its marker) and the broker's role: (the DACL, the
/// marker, the broker's capability).
fn own_broker_file_sddl() -> io::Result<(String, String, String)> {
    let marker = zkminer_prover_protocol::logon::marker_sid()?;
    let ace = zkminer_prover_protocol::logon::own_marker_ace("FA")?;
    let broker = broker_capability()?;
    Ok((broker_file_sddl(&ace, &broker), marker, broker))
}

/// Give each of `files` that exists (the witness broker's config and the key files it names)
/// [`broker_file_sddl`]'s DACL, through a handle opened for `WRITE_DAC` (this user's own file, or
/// one it owns), and check that it keeps Low workers out: those it does not, and those whose
/// presence could not be told ([`secret_present`]), in one message with the remedy. Nothing is
/// read. With the workers keeping the marker (`ZKMINER_WORKER_KEEP_MARKER=1`) no DACL can tell
/// them from the miner: said, not refused.
pub fn protect_broker_files(files: &[PathBuf]) -> Result<(), String> {
    let mut failed = Vec::new();
    let mut present = Vec::new();
    for path in files {
        match secret_present(path) {
            Ok(true) => present.push(path),
            Ok(false) => {}
            Err(e) => failed.push(format!("{} ({e})", path.display())),
        }
    }
    if !present.is_empty() {
        let (sddl, marker, broker) = match own_broker_file_sddl() {
            Ok(v) => v,
            Err(e) => return Err(format!("the witness broker's files: their DACL ({e})")),
        };
        failed.extend(present.iter().filter_map(|path| {
            let set = Descriptor::from_sddl(&sddl).and_then(|d| {
                let file = open_for(path, READ_CONTROL_RIGHT | WRITE_DAC)?;
                set_dacl(file.as_raw_handle(), d.0)
            });
            match (broker_file_kept(path, &marker, &broker), set) {
                (Ok(true), _) => None,
                (Ok(false), Err(e)) => Some(format!("{} ({e})", path.display())),
                (Ok(false), Ok(())) => Some(format!("{} (the DACL did not take)", path.display())),
                (Err(e), _) => Some(format!("{} ({e})", path.display())),
            }
        }));
        if std::env::var_os("ZKMINER_WORKER_KEEP_MARKER").is_some_and(|v| v == "1") {
            tracing::warn!(
                "ZKMINER_WORKER_KEEP_MARKER=1: the workers hold the marker group, so the witness \
                 broker's config and key files are readable to a Low worker"
            );
        }
    }
    if failed.is_empty() {
        return Ok(());
    }
    let one = failed.len() == 1;
    Err(format!(
        "the witness broker's {} {} could not be made private to the miner and the broker (their \
         DACL keeps Low-integrity workers and every other AppContainer out, as the broker reads {} \
         at Low in its AppContainer): no Low worker and no broker is started until {} fixed. \
         Setting the DACL needs the right to change it, which this account has on its own files: \
         as an administrator, in cmd or PowerShell, make the account the owner (`icacls \
         \"<file>\" /setowner \"{}\"`), then start the miner again",
        if one { "file" } else { "files" },
        failed.join(", "),
        if one { "it" } else { "them" },
        if one { "it is" } else { "they are" },
        own_sid_arg(),
    ))
}

/// For `zkminer doctor`, read only: those of `files` (the broker's config and key files) that
/// exist and that a Low worker could read, each with whether this account could fix it
/// ([`protect_broker_files`] does at the miner's start): it may change the file's DACL; or, for one
/// whose presence could not be told ([`secret_present`]), why.
pub fn broker_files_exposed(files: &[PathBuf]) -> Vec<(PathBuf, Result<bool, String>)> {
    let ids = zkminer_prover_protocol::logon::marker_sid()
        .and_then(|marker| Ok((marker, broker_capability()?)))
        .ok();
    files
        .iter()
        .filter_map(|p| {
            let fixable = match (secret_present(p), &ids) {
                (Ok(false), _) => return None,
                (Err(e), _) => Err(e),
                (Ok(true), None) => Ok(false),
                (Ok(true), Some((marker, broker)))
                    if broker_file_kept(p, marker, broker).unwrap_or(false) =>
                {
                    return None
                }
                (Ok(true), Some(_)) => Ok(open_for(p, READ_CONTROL_RIGHT | WRITE_DAC).is_ok()),
            };
            Some((p.clone(), fixable))
        })
        .collect()
}

/// Write `contents` to a new `path` (an existing one is replaced) with [`broker_file_sddl`]'s DACL
/// from its creation when workers run at Low: a broker config the miner writes (a simulation's
/// copy). A plain write otherwise.
pub fn write_broker_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    use std::io::Write;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const CREATE_NEW: u32 = 1;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    if !low_il_workers() {
        return std::fs::write(path, contents);
    }
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let descriptor = Descriptor::from_sddl(&own_broker_file_sddl()?.0)?;
    let attributes = SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32,
        descriptor: descriptor.0,
        inherit_handle: 0,
    };
    let name = wide(path.as_os_str());
    // SAFETY: a NUL-terminated path and a SECURITY_ATTRIBUTES that outlives the call.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE,
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if handle as isize == -1 || handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a valid file handle this function owns, handed to `File` to close.
    let mut file = unsafe { std::fs::File::from_raw_handle(handle) };
    file.write_all(contents)
}

/// `READ_CONTROL`, which reading a DACL back through a handle needs.
const READ_CONTROL_RIGHT: u32 = 0x0002_0000;

/// The directories a Low worker is pointed at by its environment: (variable, directory name below
/// `%LOCALAPPDATA%\zkminer\worker`).
const LOW_DIRS: &[(&[&str], &str)] = &[
    (&["TMP", "TEMP", "TMPDIR"], "tmp"),
    (&["CUDA_CACHE_PATH"], "cuda-cache"),
    (&["NEO_CACHE_DIR"], "neo"),
    (&["SYCL_CACHE_DIR"], "sycl"),
    (&["RISC0_G16_CACHE_DIR"], "risc0-groth16"),
    (&["AMD_COMGR_CACHE_DIR"], "comgr"),
];

/// The Low-writable directories outside `<local>\zkminer\worker`: `<home>\.zkminer\risc0-segments`
/// and the SP1 Groth16 queue (`~/.zkminer/locks`), which the dispatcher names to the worker.
fn low_dirs_in_home(home: &Path) -> [PathBuf; 2] {
    [
        home.join(".zkminer").join("risc0-segments"),
        zkminer_prover_protocol::types::sp1_groth16_queue_dir(home),
    ]
}

/// The directories a Low worker writes, made and kept usable before every Low worker ([`lowdir`]):
/// (variable, directory) for those it is pointed at, below `<local>\zkminer\worker`, then
/// [`low_dirs_in_home`]. `<local>\zkminer\worker` itself is this user's at Medium, no longer
/// Low-writable, so no Low process can put a file or a link where one of them goes; each of them
/// carries an access list that keeps every process of the user's, Low workers included, from
/// changing the directory itself ([`lowdir::low_dir_dacl`]): its access list, its place, a link in
/// its place. Something there that the miner cannot use (left by an older version's Low worker) is
/// removed as itself or set aside and the directory made again, paged ([`page_low_dir_repaired`]);
/// one below `worker` that cannot be is replaced for this run by one beside it
/// ([`lowdir::stand_in`]). Nothing a Low process made is deleted here: the dead SP1 workers'
/// progress files an older version left in `tmp` go on a background thread.
fn prepare_low_dirs(local: &Path, home: &Path) -> Result<Vec<(&'static str, PathBuf)>, String> {
    let dacl = low_dir_descriptor()?;
    let base = local.join("zkminer").join("worker");
    // Its parent is this user's at Medium: no Low process changes it.
    std::fs::create_dir_all(local.join("zkminer"))
        .map_err(|e| format!("{}: {e}", local.join("zkminer").display()))?;
    let mut repaired: Vec<String> = lowdir::prepare_base(&base)?.into_iter().collect();
    let mut dirs = Vec::new();
    for (vars, name) in LOW_DIRS {
        let dir = base.join(name);
        let dir = match lowdir::prepare(&dir, &dacl) {
            Ok(note) => {
                repaired.extend(note);
                dir
            }
            Err(why) => lowdir::stand_in(&dir, &dacl, &why)?,
        };
        dirs.extend(vars.iter().map(|var| (*var, dir.clone())));
    }
    for dir in low_dirs_in_home(home) {
        // `~/.zkminer` is this user's at Medium (labelled closed to Low processes at start).
        if let Some(parent) = dir.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        repaired.extend(lowdir::prepare(&dir, &dacl)?);
    }
    for note in &repaired {
        page_low_dir_repaired(note);
    }
    static SWEPT: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());
    if SWEPT
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(base.clone())
    {
        lowdir::sweep_progress_files(base.join("tmp"));
    }
    // Named to the worker by letters in ASCII where the profile's path has others: the GPU runtimes
    // and their compilers open these through the ANSI code page, in which `C:\Users\Женя` is
    // `C:\Users\????`.
    Ok(dirs
        .into_iter()
        .map(|(var, dir)| (var, ascii_name(&dir)))
        .collect())
}

/// `dir`, by its short (8.3) name when its own has letters outside ASCII and the short one has
/// none; as it is otherwise (a volume with short names turned off has none to give).
fn ascii_name(dir: &Path) -> PathBuf {
    if dir.as_os_str().to_str().is_some_and(str::is_ascii) {
        return dir.to_path_buf();
    }
    match short_path_name(dir) {
        Some(short) if short.as_os_str().to_str().is_some_and(str::is_ascii) => short,
        _ => {
            tracing::warn!(
                "{} has letters outside ASCII and no short name without them: a GPU runtime may \
                 not open it (turn short names on for its volume, `fsutil 8dot3name set`, or \
                 give the profile a name in ASCII)",
                dir.display()
            );
            dir.to_path_buf()
        }
    }
}

/// The short (8.3) name of the existing `path` (`GetShortPathNameW`), if it has one.
fn short_path_name(path: &Path) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetShortPathNameW(long: *const u16, short: *mut u16, len: u32) -> u32;
    }
    let long = wide(path.as_os_str());
    let mut buf = vec![0u16; 512];
    loop {
        // SAFETY: a NUL-terminated path, and a buffer of the length given.
        let n = unsafe { GetShortPathNameW(long.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        match n as usize {
            0 => return None,
            n if n < buf.len() => {
                return Some(PathBuf::from(OsString::from_wide(&buf[..n])));
            }
            n => buf.resize(n, 0),
        }
    }
}

/// The access list of the Low directories for this user ([`lowdir::low_dir_dacl`]).
fn low_dir_descriptor() -> Result<Descriptor, String> {
    let user = zkminer_config::wallet::current_user_sid()
        .map_err(|e| format!("this account's SID could not be read ({e})"))?;
    Descriptor::from_sddl(&lowdir::low_dir_dacl(&user)).map_err(|e| e.to_string())
}

/// Something a Low process (or the operator) put where a directory of the Low workers goes, or a
/// directory of theirs the miner could not use, was replaced before a Low worker (`note` says what
/// and how): evidence of a guest that got out of a worker, or of an older version's leftovers.
pub(crate) fn page_low_dir_repaired(note: &str) {
    tracing::error!(
        "PAGE: LOW-DIR-REPAIRED — {note}. Only a Low-integrity process (a requester's guest that \
         broke out of a worker) or this account's own programs put such a thing there; the \
         Low-integrity workers go on with the new directory"
    );
}

/// [`prepare_low_dirs`] for the next Low worker: in this user's profile, or below `root` (tests).
/// Done again before every Low worker, not once per process: what an older version's Low worker
/// left there must not reach the next one.
fn low_dirs(root: Option<&Path>) -> Result<Vec<(&'static str, PathBuf)>, String> {
    match root {
        Some(root) => prepare_low_dirs(&root.join("local"), &root.join("home")),
        None => {
            let local = dirs::data_local_dir().ok_or("no local application data directory")?;
            let home = dirs::home_dir().ok_or("no home directory")?;
            prepare_low_dirs(&local, &home)
        }
    }
}

/// For `zkminer doctor`, read only: the Low directories ([`prepare_low_dirs`]) that are a file or a
/// link, not a directory, or that this account cannot open (its access list was changed). Only a
/// Low process (or the operator) does either; the miner replaces such a directory before each Low
/// worker it starts.
pub fn low_dirs_tampered() -> Vec<String> {
    let (Some(local), Some(home)) = (dirs::data_local_dir(), dirs::home_dir()) else {
        return Vec::new();
    };
    let base = local.join("zkminer").join("worker");
    std::iter::once(base.clone())
        .chain(LOW_DIRS.iter().map(|(_, name)| base.join(name)))
        .chain(low_dirs_in_home(&home))
        .filter_map(|dir| match std::fs::symlink_metadata(&dir) {
            Ok(m) if is_reparse_point(&m) => Some(format!("{} is a link", dir.display())),
            Ok(m) if !m.is_dir() => Some(format!("{} is a file", dir.display())),
            Ok(_) if open_for(&dir, READ_CONTROL_RIGHT).is_err() => Some(format!(
                "{} cannot be opened by this account (its access list was changed)",
                dir.display()
            )),
            _ => None,
        })
        .collect()
}

/// Directories a worker is pointed at by its environment that it writes: before every Low worker,
/// the witness proofs' segment directory (`[retention] segment_dir`) and an operator's own
/// `SP1_GROTH16_QUEUE_DIR`. Each is the operator's: one that may not be Low-writable
/// ([`low_writable_dir_refusal`]), that is not a plain directory (a link there is neither followed
/// nor removed), or (the queue) that another account can write, is refused, naming it and what to
/// do: no Low worker starts. One that is missing is made this account's alone
/// (`wallet::create_private_dir`): outside the profile (a volume's root, say) it would otherwise
/// inherit what other users may do.
///
/// The segment directory itself is not Low-writable (an older version's Low label is replaced on
/// the directory alone): every Low worker's own segment directory is made in its `inline` folder,
/// and nothing else in it is written at Low (a witness proof's segments go inside the worker's own
/// directory). `inline` is the miner's, made, repaired and closed to changes like the Low
/// directories ([`lowdir::prepare`]): a file a Low process left in its place made every later
/// risc0 worker refuse every witness proof after its claim. Every Low worker may still write in
/// every other worker's directory below it, as in the temporary and cache directories they share:
/// one that a guest took over can read or spoil another proof's segments, or plant a link there
/// (removed as itself, never followed, when the directory is emptied). An accepted limit: the
/// workers are all this user at Low, and no access list tells one from another.
///
/// The queue directory is written at Low as a whole (the slot files are made in it): it gets the
/// Low directories' access list and label ([`lowdir::prepare_named`]).
fn label_env_dirs(env: &[(OsString, OsString)], home: Option<&Path>) -> Result<(), String> {
    use zkminer_prover_protocol::types::WITNESS_SEGMENT_DIR_ENV;
    for (k, v) in env {
        let segments = k.as_os_str() == OsStr::new(WITNESS_SEGMENT_DIR_ENV);
        let queue = k.as_os_str() == OsStr::new("SP1_GROTH16_QUEUE_DIR");
        if v.is_empty() || !(segments || queue) {
            continue;
        }
        let dir = PathBuf::from(v);
        // The miner's own queue (`~/.zkminer/locks`) is one of the Low directories already.
        if queue
            && home.is_some_and(|h| {
                comparable_dir(&dir)
                    == comparable_dir(&zkminer_prover_protocol::types::sp1_groth16_queue_dir(h))
            })
        {
            continue;
        }
        // A setting the miner refuses (it stays so until the operator changes it): a decline.
        if let Some(why) = low_writable_dir_refusal_in(&dir, home) {
            return Err(declined(&why));
        }
        let what = if segments {
            "the segment directory ([retention] segment_dir)"
        } else {
            "SP1_GROTH16_QUEUE_DIR"
        };
        if std::fs::symlink_metadata(&dir).is_err() {
            zkminer_config::wallet::create_private_dir(&dir)
                .map_err(|e| format!("{what} {}: {e}", dir.display()))?;
        }
        if queue {
            if let Some(why) = queue_dir_exposure(&dir) {
                return Err(declined(&why));
            }
            lowdir::prepare_named(&dir, &low_dir_descriptor()?, what)?;
            continue;
        }
        lowdir::prepare_medium_named(&dir, what)?;
        if let Some(note) = lowdir::prepare(&dir.join("inline"), &low_dir_descriptor()?)? {
            page_low_dir_repaired(&note);
        }
    }
    Ok(())
}

/// Why a directory the operator named for the Low workers to write (`what` at `dir`: `[retention]
/// segment_dir`, `SP1_GROTH16_QUEUE_DIR`) is refused for being in a cloud-synced folder, or `None`:
/// it, or a directory above it, is kept by a sync client (OneDrive's placeholders, and any other on
/// the Cloud Files API, carry a reparse tag of their own). Such a folder is no link to remove, and
/// what workers write there would be uploaded. For `zkminer run`'s start, before any worker; the
/// same is refused before every Low worker ([`label_env_dirs`]).
pub fn cloud_synced_dir_refusal(dir: &Path, what: &str) -> Option<String> {
    dir.ancestors()
        .filter(|at| std::fs::symlink_metadata(at).is_ok())
        .any(lowdir::cloud_synced)
        .then(|| lowdir::cloud_refusal(what, dir))
}

/// Why an operator's `SP1_GROTH16_QUEUE_DIR` (`dir`) is refused for who else can reach it, or
/// `None`: another account that can write in it, or make an entry there, can lock a slot file and
/// keep every SP1 server waiting at its final wrap, for as long as it likes; one whose access list
/// cannot be read, or a link there, is refused too. Checked at `zkminer run`'s start and before every
/// Low worker (it is made this account's alone if missing).
pub fn queue_dir_exposure(dir: &Path) -> Option<String> {
    use crate::windows_account::{principal_name, tree_access};
    match std::fs::symlink_metadata(dir) {
        Ok(m) if is_reparse_point(&m) && lowdir::cloud_synced(dir) => {
            return Some(lowdir::cloud_refusal("SP1_GROTH16_QUEUE_DIR", dir))
        }
        Ok(m) if is_reparse_point(&m) || !m.is_dir() => {
            return Some(format!(
                "SP1_GROTH16_QUEUE_DIR {} is not a plain directory (a link or a file): name a \
                 directory of this account's own, or unset it to use ~/.zkminer/locks",
                dir.display()
            ))
        }
        Ok(_) => {}
        Err(_) => return None,
    }
    let own = match zkminer_config::wallet::current_user_sid() {
        Ok(own) => own,
        Err(e) => return Some(format!("this account's SID could not be read ({e})")),
    };
    let writers = match tree_access(dir, &own) {
        Ok((writers, _)) => writers,
        Err(e) => {
            return Some(format!(
                "the access list of SP1_GROTH16_QUEUE_DIR {} could not be read ({e}): name a \
                 directory of this account's own, or unset it to use ~/.zkminer/locks",
                dir.display()
            ))
        }
    };
    if writers.is_empty() {
        return None;
    }
    let who: Vec<String> = writers.iter().map(|s| principal_name(s)).collect();
    Some(format!(
        "SP1_GROTH16_QUEUE_DIR {dir} can be written by {who}: whoever can lock a slot file there \
         stops every SP1 final wrap for as long as it likes. Unset it (the miner then uses its own \
         ~/.zkminer/locks), name a directory of this account's own, or make this one so: `icacls \
         \"{dir}\" /inheritance:r /grant:r *{own}:(OI)(CI)F *S-1-5-18:(OI)(CI)F \
         *S-1-5-32-544:(OI)(CI)F` (as an administrator if this account does not own it)",
        dir = dir.display(),
        who = who.join(", "),
    ))
}

/// Why the directory `dir` may not be made Low-writable, with inheritance, for the workers (the
/// operator's `[retention] segment_dir` or `SP1_GROTH16_QUEUE_DIR`), or `None`: a Low worker could
/// then plant what the Medium miner runs or trusts. Not this user's home or one above it, nor
/// `~/.zkminer` (discovery searches `~/.zkminer/provers` first; `~/.zkminer/stake-request`),
/// `~/.sp1`, `~/.risc0`, the miner's own directory or a `PATH` entry, one inside them or one above
/// them; but any in the Low directories the miner keeps in the home ([`low_dirs_in_home`]), which
/// are Low-writable anyway. Compared canonicalized and ignoring case ([`comparable_dir`]). Checked
/// at start-up (`zkminer run`) and before every Low worker.
pub fn low_writable_dir_refusal(dir: &Path) -> Option<String> {
    low_writable_dir_refusal_in(dir, dirs::home_dir().as_deref())
}

/// [`low_writable_dir_refusal`] with the home `home`.
fn low_writable_dir_refusal_in(dir: &Path, home: Option<&Path>) -> Option<String> {
    let mut protected: Vec<(PathBuf, bool)> = Vec::new();
    let mut exempt: Vec<PathBuf> = Vec::new();
    if let Some(home) = home {
        // Inside the home is fine: only the directories below that the miner reads matter.
        protected.push((home.to_path_buf(), false));
        protected.extend([".zkminer", ".sp1", ".risc0"].map(|d| (home.join(d), true)));
        exempt.extend(low_dirs_in_home(home));
    }
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
    {
        protected.push((dir, true));
    }
    if let Some(path) = std::env::var_os("PATH") {
        protected.extend(
            std::env::split_paths(&path)
                .filter(|d| d.is_absolute())
                .map(|d| (d, true)),
        );
    }
    low_writable_refusal(dir, &protected, &exempt)
}

/// Why `dir` may not be made Low-writable: it is, or is above, one of `protected`, or is inside one
/// marked so (`true`), unless it is or is inside one of `exempt`. All compared as
/// [`comparable_dir`].
fn low_writable_refusal(
    dir: &Path,
    protected: &[(PathBuf, bool)],
    exempt: &[PathBuf],
) -> Option<String> {
    let at = comparable_dir(dir);
    if exempt.iter().any(|e| at.starts_with(comparable_dir(e))) {
        return None;
    }
    protected.iter().find_map(|(p, inside)| {
        let p_at = comparable_dir(p);
        let why = if p_at == at {
            "is"
        } else if p_at.starts_with(&at) {
            "contains"
        } else if *inside && at.starts_with(&p_at) {
            "is inside"
        } else {
            return None;
        };
        Some(format!(
            "{} {why} {}, which a Low-integrity worker must not be able to write in: it could \
             plant what the miner runs. Point it at a directory of its own",
            dir.display(),
            p.display()
        ))
    })
}

/// `path` as directories are compared on Windows: absolute, its longest existing ancestor with
/// links resolved (without the `\\?\` prefix `canonicalize` adds), lowercased.
pub fn comparable_dir(path: &Path) -> PathBuf {
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut rest = Vec::new();
    let mut base = path.as_path();
    let resolved = loop {
        if let Ok(real) = std::fs::canonicalize(base) {
            break real;
        }
        match (base.parent(), base.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                base = parent;
            }
            _ => break base.to_path_buf(),
        }
    };
    let text = resolved.to_string_lossy();
    let text = if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else {
        text.strip_prefix(r"\\?\").unwrap_or(&text).to_string()
    };
    let mut out = PathBuf::from(text.to_lowercase());
    for name in rest.iter().rev() {
        out.push(name.to_string_lossy().to_lowercase());
    }
    out
}

/// A worker process started by [`spawn_worker`]: what the dispatcher uses of a
/// `std::process::Child`, which cannot be made from a process started any other way.
pub(crate) struct WorkerChild {
    pub stdin: Option<ChildStdin>,
    pub stdout: Option<ChildStdout>,
    pub stderr: Option<ChildStderr>,
    /// The handle it was created with, which may do anything to it whatever access list the
    /// process later sets on itself. Shared only weakly, with what ends a worker from outside its
    /// handle (`crate::stop`): this is still its only owner, but for a worker ended that has not
    /// exited, which `worker::unexited` keeps it for. While it is open the pid is not given to
    /// another process.
    process: std::sync::Arc<OwnedHandle>,
    pid: u32,
    /// Its job (`windows_job::new_worker_job`), which it was created in. Closing it ends whatever
    /// is still in it. Shared only weakly, with the outage recycle's socket check
    /// (`netwatch::register_job`), so this is still its only owner.
    job: std::sync::Arc<OwnedHandle>,
    /// The commit limit on its job, for a worker started with one ([`spawn_worker_limited`]).
    memory_limit: Option<crate::windows_job::JobMemoryLimit>,
    low: bool,
}

impl WorkerChild {
    pub fn id(&self) -> u32 {
        self.pid
    }

    /// The commit limit on its job, if it was started with one and a process of the job has asked
    /// for memory past it (`windows_job::JobMemoryLimit::was_hit`).
    pub(crate) fn memory_limit_hit(&self) -> Option<u64> {
        self.memory_limit
            .as_ref()
            .filter(|limit| limit.was_hit())
            .map(|limit| limit.bytes())
    }

    /// Raises the commit limit on its job by `by` bytes (`windows_job::JobMemoryLimit::raise`), for
    /// one request reserved that much more: the new limit, or `None` for a worker started without
    /// one (nothing to raise). An error when Windows refuses.
    pub(crate) fn raise_memory_limit(&self, by: u64) -> io::Result<Option<u64>> {
        match &self.memory_limit {
            Some(limit) => limit.raise(&self.job, by).map(Some),
            None => Ok(None),
        }
    }

    /// Whether it runs at Low integrity.
    pub fn is_low_integrity(&self) -> bool {
        self.low
    }

    /// Its process handle, for `crate::stop`'s registry (see the field).
    pub(crate) fn process(&self) -> std::sync::Weak<OwnedHandle> {
        std::sync::Arc::downgrade(&self.process)
    }

    /// Its process handle, kept open past this child: for a worker that was ended and has not
    /// exited (`worker::unexited`), which is watched until it does. Its pid is not given to
    /// another process while the handle is open.
    pub(crate) fn process_handle(&self) -> std::sync::Arc<OwnedHandle> {
        self.process.clone()
    }

    /// When it was created (a FILETIME, `memory::pid_starttime`'s unit), read through the handle it
    /// was created with: an `OpenProcess` by pid, which the process's own access list can refuse,
    /// is not needed.
    pub(crate) fn created(&self) -> Option<u64> {
        crate::memory::handle_starttime(self.process.as_raw_handle())
    }

    /// Ends the worker and everything it started (its job), as Unix ends its process group. Ok if it
    /// had ended already.
    pub fn kill(&mut self) -> io::Result<()> {
        // SAFETY: a valid job handle.
        if unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) } != 0 {
            return Ok(());
        }
        // SAFETY: a valid process handle.
        if unsafe { TerminateProcess(self.process.as_raw_handle(), 1) } == 0 {
            let e = io::Error::last_os_error();
            // An ended process refuses to be terminated.
            if self.try_wait().is_ok_and(|s| s.is_some()) {
                return Ok(());
            }
            return Err(e);
        }
        Ok(())
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.wait_for(0)
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        // As std does: a worker reading its stdin must see it close.
        drop(self.stdin.take());
        self.wait_for(u32::MAX)?
            .ok_or_else(|| io::Error::other("the wait ended without an exit"))
    }

    fn wait_for(&self, milliseconds: u32) -> io::Result<Option<ExitStatus>> {
        const WAIT_OBJECT_0: u32 = 0;
        const WAIT_TIMEOUT: u32 = 0x102;
        // SAFETY: a valid process handle; `code` outlives the call.
        unsafe {
            match WaitForSingleObject(self.process.as_raw_handle(), milliseconds) {
                WAIT_OBJECT_0 => {
                    let mut code = 0u32;
                    if GetExitCodeProcess(self.process.as_raw_handle(), &mut code) == 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(Some(ExitStatus::from_raw(code)))
                }
                WAIT_TIMEOUT => Ok(None),
                _ => Err(io::Error::last_os_error()),
            }
        }
    }
}

/// [`spawn_worker_limited`] with no commit limit, as the tests start workers.
#[cfg(test)]
pub(crate) fn spawn_worker(
    backend: &str,
    program: &Path,
    env: Vec<(OsString, OsString)>,
) -> io::Result<WorkerChild> {
    spawn_worker_limited(backend, program, env, None)
}

/// Start the worker `program` for `backend` with exactly `env`, its stdin, stdout and stderr piped
/// to the miner, in a console of its own with no window (`CREATE_NO_WINDOW`: the miner's console
/// events, Ctrl+C above all, must not reach it), in the miner's job and a job of its own, at Low
/// integrity when that is on (see the module docs). Nothing else of the miner's is inherited.
///
/// With Low workers on, a worker whose directories cannot be prepared, or beside a key file it could
/// read ([`protect_secrets`]), is not started at all (the flag fails closed,
/// [`low_il_worker_failed`]), and before the first SP1 worker the server it runs is installed from
/// here ([`install_sp1_server`]).
///
/// Its job's commit is limited to `memory_limit` bytes when that is given
/// (`windows_job::new_worker_job_limited`): for a worker that only measures. Such a worker is not
/// started at all if its job cannot be given the limit.
pub(crate) fn spawn_worker_limited(
    backend: &str,
    program: &Path,
    mut env: Vec<(OsString, OsString)>,
    memory_limit: Option<u64>,
) -> io::Result<WorkerChild> {
    #[cfg(test)]
    let test_root = TEST_LOW_ROOT.with(|root| root.borrow().clone());
    #[cfg(not(test))]
    let test_root: Option<PathBuf> = None;
    let low = low_il_workers() || test_root.is_some();
    // Set below for a Low worker, and only by the miner.
    env.retain(|(k, _)| {
        !k.eq_ignore_ascii_case(zkminer_prover_protocol::types::LOW_INTEGRITY_WORKER_ENV)
    });
    // An AMD worker: what its HIP runtime and the risc0 fork's HIP code reach by a fixed name
    // that any account can take first (`windows_amd`). Refused as a decline, which holds for as
    // long as that thing is there: tried again after the decline back-off.
    if crate::windows_amd::starts_hip(program, &env) {
        if let Some(why) = crate::windows_amd::devdriver_refusal() {
            return Err(io::Error::other(declined(&why)));
        }
    }
    if crate::windows_amd::rocm_prove_worker(program, &env) {
        if let Some(why) = crate::windows_amd::kfd_tree_refusal(program) {
            return Err(io::Error::other(declined(&why)));
        }
    }
    if low {
        // Never beside a key it could read (`protect_secrets`). Unit tests label none of the user's.
        if test_root.is_none() && !cfg!(test) {
            secrets_labelled().map_err(|why| {
                low_il_worker_failed(backend, program, &why);
                // A decline of this host, not a failed start: the backend is not offered for new
                // jobs while it lasts, its slots are tried again on the decline's back-off, and a
                // held lock waits for them as for any declined backend ([`HELD_LOCKS_WAIT`]).
                io::Error::other(declined(&why))
            })?;
        }
        let home = match &test_root {
            Some(root) => Some(root.join("home")),
            None => dirs::home_dir(),
        };
        let local = match &test_root {
            Some(root) => Some(root.join("local")),
            None => dirs::data_local_dir(),
        };
        let failed = |e: String| {
            let why =
                format!("a directory the Low-integrity workers write could not be prepared: {e}");
            low_dir_failed(backend, program, &why);
            io::Error::other(why)
        };
        let dirs = low_dirs(test_root.as_deref())
            .and_then(|dirs| label_env_dirs(&env, home.as_deref()).map(|()| dirs))
            .map_err(failed)?;
        // Last, so they win over the miner's own: a Low process cannot write those.
        env.extend(
            dirs.iter()
                .map(|(var, dir)| (OsString::from(var), dir.into())),
        );
        // Its server's progress file, where no other Low process looks (`lowdir::progress_dir`).
        let progress = if backend == "sp1" {
            let base = local
                .ok_or("no local application data directory")
                .map_err(|e| failed(e.to_string()))?
                .join("zkminer")
                .join("worker");
            let dir = lowdir::progress_dir(&base, &low_dir_descriptor().map_err(failed)?)
                .map_err(failed)?;
            env.push((
                SP1_PROGRESS_FILE_ENV.into(),
                dir.join("progress.txt").into(),
            ));
            install_sp1_server(program, &env);
            Some(dir)
        } else {
            None
        };
        // Its warm-up installs nothing in the profile, which the miner does at Medium
        // (`worker::install_artifacts_at_medium`).
        env.push((
            zkminer_prover_protocol::types::LOW_INTEGRITY_WORKER_ENV.into(),
            "1".into(),
        ));
        #[cfg(test)]
        TEST_SPAWNS.with(|spawns| spawns.borrow_mut().push(low));
        return spawn_limited(program, &[], &env, low, memory_limit)
            .inspect(|child| {
                if let Some(dir) = &progress {
                    lowdir::remove_when_gone(dir.clone(), child.process());
                }
            })
            .map_err(|e| {
                if let Some(dir) = progress {
                    lowdir::remove_later(dir);
                }
                spawn_refused(backend, program, true, e)
            });
    }
    #[cfg(test)]
    TEST_SPAWNS.with(|spawns| spawns.borrow_mut().push(low));
    spawn_limited(program, &[], &env, low, memory_limit)
        .map_err(|e| spawn_refused(backend, program, low, e))
}

/// Pages why a worker of `backend` (`program`, at Low integrity if `low`) was not started, from
/// the error `e` its start failed with; `e` back, as a decline where Windows refuses this binary
/// for good ([`refuses_this_binary`]).
fn spawn_refused(backend: &str, program: &Path, low: bool, e: io::Error) -> io::Error {
    let code = e.raw_os_error().unwrap_or(0);
    // Refused at any integrity: not one for the Medium-integrity advice.
    if code == ERROR_NOT_SUPPORTED {
        worker_job_refused(backend, program);
    } else if is_app_control_code(code) || matches!(code, 2 | 3) {
        app_control_blocked(backend, program, code);
    } else if low {
        low_il_worker_failed(
            backend,
            program,
            &format!("it could not be started at Low: {e}"),
        );
    }
    if refuses_this_binary(code) {
        decline(e)
    } else {
        e
    }
}

/// Where an SP1 worker's server writes its progress (the fork's `PROGRESS_FILE_ENV`): the worker
/// keeps a value it is given.
const SP1_PROGRESS_FILE_ENV: &str = "SP1_PROGRESS_FILE";

/// A Low worker of `backend` (`program`) was not started because a directory it writes could not
/// be prepared (`why` names it, what is wrong and what to do). Paged as any failed Low worker start
/// is, but without the advice to run the workers at Medium integrity: that would not help (they
/// would not need the directory made Low-writable, but a guest that breaks out of one would read
/// the key), and the cause is in the directory, which is where the page points.
pub(crate) fn low_dir_failed(backend: &str, program: &Path, why: &str) {
    let name = worker_name(program);
    tracing::error!(
        "PAGE: LOW-IL-WORKER-FAILED ({backend}, {name}) — a worker at Low integrity was not \
         started: {why}. This {backend} slot proves nothing until it can be, which is tried again \
         with back-off. Do not run the workers at Medium integrity ({LOW_IL_WORKERS_ENV}=0) for \
         this: a guest that broke out of one could read the key"
    );
}

/// A spawn refusal the dispatcher reads as a decline (`WORKER_DECLINED`): it is not tried again
/// at once, the backend is not offered while every slot of it is so refused, and a lock held for
/// it waits for its release point rather than spending its attempts.
fn declined(why: &str) -> String {
    format!("{}: {why}", zkminer_prover_protocol::types::WORKER_DECLINED)
}

/// Tests: `program` with `args` started as a Medium worker whose own handles then carry no right to
/// end it, standing for a process that a driver call keeps from exiting; with a handle that can end
/// it, and one of its job's (the job ends what is in it when its last handle closes).
#[cfg(test)]
pub(crate) fn unkillable_for_test(
    program: &Path,
    args: &[&OsStr],
) -> (WorkerChild, OwnedHandle, OwnedHandle) {
    const DUPLICATE_SAME_ACCESS: u32 = 2;
    const JOB_OBJECT_QUERY: u32 = 0x0004;
    // As the tests below declare it (one signature per symbol in a crate).
    #[link(name = "kernel32")]
    extern "system" {
        fn DuplicateHandle(
            sp: Handle,
            s: Handle,
            tp: Handle,
            t: *mut Handle,
            access: u32,
            inherit: i32,
            options: u32,
        ) -> i32;
    }
    let dup = |handle: &OwnedHandle, access: u32| -> OwnedHandle {
        let mut out: Handle = std::ptr::null_mut();
        let options = if access == 0 {
            DUPLICATE_SAME_ACCESS
        } else {
            0
        };
        // SAFETY: plain kernel32 calls on live handles of this process; the copy is owned at once.
        unsafe {
            assert!(
                DuplicateHandle(
                    GetCurrentProcess(),
                    handle.as_raw_handle(),
                    GetCurrentProcess(),
                    &mut out,
                    access,
                    0,
                    options,
                ) != 0,
                "{}",
                io::Error::last_os_error()
            );
            OwnedHandle::from_raw_handle(out)
        }
    };
    let env: Vec<_> = std::env::vars_os().collect();
    let mut child = spawn(program, args, &env, false).unwrap();
    let (process, job) = (dup(&child.process, 0), dup(&child.job, 0));
    child.process = std::sync::Arc::new(dup(
        &child.process,
        SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
    ));
    child.job = std::sync::Arc::new(dup(&child.job, JOB_OBJECT_QUERY));
    (child, process, job)
}

#[cfg(test)]
thread_local! {
    /// Tests: the workers [`spawn_worker`] starts on this thread run at Low integrity whatever the
    /// flag, with their directories below this root instead of the user's profile.
    pub(crate) static TEST_LOW_ROOT: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
    /// And whether each one it started on this thread was at Low.
    pub(crate) static TEST_SPAWNS: std::cell::RefCell<Vec<bool>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// Run once, by the next [`spawn`] on this thread, while the new worker's pipe ends are
    /// inheritable.
    static TEST_IN_INHERIT_WINDOW: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// SP1 at Low integrity: the worker installs the `sp1-gpu-server` shipped beside it into
/// `~/.sp1/bin`, which a Low process cannot write (and must not: a Medium worker runs what is
/// there). So the miner, at Medium, has the worker binary do just that (`--install-bundled-server`:
/// no GPU, network or guest) once per worker binary and server build, before the first Low worker
/// of it. A failure is logged, and tried again before a later Low worker once its back-off has
/// passed ([`sp1_server_install_due`]: doubling from a minute to an hour, rather than at every
/// spawn, a Medium process start each, while what fails it lasts: an older build of the server
/// still running from `~/.sp1/bin` for another card, say); the second failure in a row is paged
/// with its reason. Meanwhile the Low worker declines SP1 for want of its server, as one does at
/// Medium.
fn install_sp1_server(program: &Path, env: &[(OsString, OsString)]) {
    static DONE: Mutex<BTreeSet<(PathBuf, OsString)>> = Mutex::new(BTreeSet::new());
    /// When each install last failed, and how many times in a row.
    static FAILED: Mutex<BTreeMap<(PathBuf, OsString), (std::time::Instant, u32)>> =
        Mutex::new(BTreeMap::new());
    let server = env
        .iter()
        .rev()
        .find(|(k, _)| k.eq_ignore_ascii_case("SP1_GPU_SERVER_NAME"))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let key = (program.to_path_buf(), server);
    let mut done = DONE.lock().unwrap_or_else(|p| p.into_inner());
    if done.contains(&key) {
        return;
    }
    let mut failed = FAILED.lock().unwrap_or_else(|p| p.into_inner());
    if !sp1_server_install_due(failed.get(&key).copied(), std::time::Instant::now()) {
        return;
    }
    // Bounded: the spawn of every Low SP1 worker waits on these locks meanwhile.
    let mut command = medium_command(program);
    command
        .arg(zkminer_prover_protocol::types::INSTALL_BUNDLED_SERVER_ARG)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k, v)));
    let ran = zkminer_prover_protocol::proc::output_with_timeout(
        &mut command,
        SP1_SERVER_INSTALL_LIMIT,
        64 * 1024,
    );
    let last_line = |stderr: &str| stderr.lines().last().unwrap_or_default().trim().to_string();
    let why = match ran {
        // Its exit status is the answer, whether or not all it wrote was read.
        zkminer_prover_protocol::proc::Outcome::Ran { success: true, .. }
        | zkminer_prover_protocol::proc::Outcome::Incomplete { success: true, .. } => {
            failed.remove(&key);
            done.insert(key);
            return;
        }
        zkminer_prover_protocol::proc::Outcome::Ran { stderr, .. }
        | zkminer_prover_protocol::proc::Outcome::Incomplete { stderr, .. } => format!(
            "{} could not install the SP1 server it ships ({})",
            program.display(),
            last_line(&stderr)
        ),
        zkminer_prover_protocol::proc::Outcome::TimedOut { stderr } => format!(
            "{} did not install the SP1 server it ships within {} min, and was ended ({})",
            program.display(),
            SP1_SERVER_INSTALL_LIMIT.as_secs() / 60,
            last_line(&stderr)
        ),
        zkminer_prover_protocol::proc::Outcome::SpawnFailed { err, .. } => format!(
            "{} could not be run to install the SP1 server it ships ({err})",
            program.display()
        ),
        zkminer_prover_protocol::proc::Outcome::Unsettled { err, stderr } => format!(
            "{} was run to install the SP1 server it ships, and how it ended is not known ({err}; \
             {})",
            program.display(),
            last_line(&stderr)
        ),
    };
    let times = failed.get(&key).map_or(0, |&(_, times)| times) + 1;
    failed.insert(key, (std::time::Instant::now(), times));
    let wait = sp1_server_install_wait(times);
    if times == 2 {
        tracing::error!(
            "PAGE: SETUP-FAILING (SP1 server, {}) — {why}, twice in a row: its Low-integrity \
             workers decline SP1 until it is installed. If an older sp1-gpu-server is still \
             running from ~/.sp1/bin for another card, it is replaced once that one stops. Tried \
             again in {} min",
            worker_name(program),
            wait.as_secs() / 60
        );
    } else {
        tracing::warn!(
            "{why}: its Low-integrity workers decline SP1 until it is installed; tried again in \
             {} min",
            wait.as_secs() / 60
        );
    }
}

/// The longest an SP1 server install ([`install_sp1_server`]) runs: a copy of one file of a few
/// hundred MB, given many times what it takes on a slow disk.
const SP1_SERVER_INSTALL_LIMIT: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// How long after its `times`-th failure in a row an SP1 server install waits before it is tried
/// again: a minute, doubling, at most an hour.
fn sp1_server_install_wait(times: u32) -> std::time::Duration {
    let minutes = 1u64 << times.saturating_sub(1).min(6);
    std::time::Duration::from_secs(minutes.min(60) * 60)
}

/// Whether an SP1 server install whose last failure, if any, was `failed` (when, and how many in a
/// row) is due again at `now`.
fn sp1_server_install_due(
    failed: Option<(std::time::Instant, u32)>,
    now: std::time::Instant,
) -> bool {
    failed.is_none_or(|(at, times)| now.duration_since(at) >= sp1_server_install_wait(times))
}

/// Quote `arg` for a command line as the C runtime parses it back.
fn push_arg(line: &mut Vec<u16>, arg: &OsStr, always_quote: bool) {
    let (quote, backslash) = (u16::from(b'"'), u16::from(b'\\'));
    let arg: Vec<u16> = arg.encode_wide().collect();
    let needs = always_quote
        || arg.is_empty()
        || arg
            .iter()
            .any(|&c| c == quote || c == u16::from(b' ') || c == u16::from(b'\t'));
    if !needs {
        line.extend(arg);
        return;
    }
    line.push(quote);
    let mut backslashes = 0;
    for c in arg {
        if c == backslash {
            backslashes += 1;
        } else {
            if c == quote {
                line.extend(std::iter::repeat_n(backslash, backslashes + 1));
            }
            backslashes = 0;
        }
        line.push(c);
    }
    line.extend(std::iter::repeat_n(backslash, backslashes));
    line.push(quote);
}

fn command_line(program: &Path, args: &[&OsStr]) -> io::Result<Vec<u16>> {
    if program
        .as_os_str()
        .encode_wide()
        .any(|c| c == u16::from(b'"'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a program path with a quote",
        ));
    }
    let mut line = Vec::new();
    push_arg(&mut line, program.as_os_str(), true);
    for arg in args {
        line.push(u16::from(b' '));
        push_arg(&mut line, arg, false);
    }
    line.push(0);
    Ok(line)
}

/// A Unicode environment block: one `name=value` each, the last of a name (matched without case,
/// as Windows does) winning, sorted by name, ending in an empty one.
fn environment_block(env: &[(OsString, OsString)]) -> io::Result<Vec<u16>> {
    let mut vars: BTreeMap<String, (&OsString, &OsString)> = BTreeMap::new();
    for (k, v) in env {
        if k.is_empty() {
            continue;
        }
        let key = k.to_string_lossy().to_uppercase();
        vars.insert(key, (k, v));
    }
    let mut block = Vec::new();
    for (k, v) in vars.into_values() {
        let (k, v): (Vec<u16>, Vec<u16>) = (k.encode_wide().collect(), v.encode_wide().collect());
        if k.contains(&0) || v.contains(&0) || k[1..].contains(&u16::from(b'=')) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an environment variable with a NUL or a misplaced '='",
            ));
        }
        block.extend(k);
        block.push(u16::from(b'='));
        block.extend(v);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

/// What this user keeps on a Low worker's process: what the miner opens one by pid for (see it, its
/// times and memory figures, wait for it, end it).
const LOW_WORKER_USER_RIGHTS: u32 = PROCESS_USER_RIGHTS | PROCESS_VM_READ;

/// The descriptors of a Low worker's process and first thread. A Low worker's token keeps this
/// user's SID, and its default DACL grants that SID everything, so without these any other Low
/// worker could read another's memory (another requester's guest and inputs), run code in it or
/// end it before its handshake. With them, this user gets only [`LOW_WORKER_USER_RIGHTS`] (on the
/// thread, [`THREAD_USER_RIGHTS`]), and the Medium label ([`NO_UP_LABEL`]) keeps every one of those
/// from Low processes, the worker itself by its pid included. The threads the worker starts later
/// close themselves (`zkminer_prover_protocol::threads`); the processes it starts (SP1's
/// `sp1-gpu-server`) keep its token's default DACL, which grants this user every right.
///
/// No object can be created with a label above its creator's token's, and the handles a process's
/// creator gets are checked against the descriptor it gives, which cannot tell the miner from a
/// Low worker of the same user but by the label. So [`spawn`] creates the worker at Medium,
/// suspended, with `at_creation` (all rights for this user, and the label: a Low process can never
/// open it), lowers its token to Low, then narrows it to `before_resume` before it runs. In pairs:
/// (process, thread).
struct LowWorkerDescriptors {
    at_creation: (Descriptor, Descriptor),
    before_resume: (Descriptor, Descriptor),
}

fn low_worker_descriptors() -> io::Result<LowWorkerDescriptors> {
    let user = zkminer_config::wallet::current_user_sid()?;
    let pair = |process_rights: u32, thread_rights: u32| -> io::Result<_> {
        Ok((
            locked_descriptor(&user, process_rights, PROCESS_ALL_ACCESS)?,
            locked_descriptor(&user, thread_rights, THREAD_ALL_ACCESS)?,
        ))
    };
    Ok(LowWorkerDescriptors {
        at_creation: pair(PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS)?,
        before_resume: pair(LOW_WORKER_USER_RIGHTS, THREAD_USER_RIGHTS)?,
    })
}

/// What this user keeps on a process a Low worker starts (SP1's `sp1-gpu-server`, a probe): see it,
/// wait for it, end it. Its default DACL, from the worker's token, grants this user everything, so
/// every other Low worker could read its memory, take its handles (another worker's end of the
/// miner's pipes) or name it as the parent of a process of its own, which then joins that worker's
/// job (and is counted and ended as that worker's). `OWNER RIGHTS` too, or the owner's implicit
/// `WRITE_DAC` would let a Low process take the rest back.
const LOW_CHILD_USER_RIGHTS: u32 = PROCESS_USER_RIGHTS;

/// Starts the watch that narrows the DACL of every process that joins `workers` (the job all
/// workers share, `windows_job::workers_job`) at Low integrity, as soon as it joins: a worker's own
/// process carries the miner's Medium label and descriptor already (`spawn`), and is left alone.
/// The job's completion port hears of every process of its nested jobs too (measured). A process
/// can be opened in the moment before the watch narrows it; a handle taken then is kept. Its threads
/// keep the worker's default DACL (SECURITY.md says what a Low worker can still do to them).
pub(crate) fn watch_worker_children(workers: Handle) -> io::Result<()> {
    const JOB_OBJECT_ASSOCIATE_COMPLETION_PORT_INFORMATION: i32 = 7;
    const JOB_OBJECT_MSG_NEW_PROCESS: u32 = 6;
    const INFINITE: u32 = u32::MAX;
    #[repr(C)]
    struct AssociatePort {
        key: *mut c_void,
        port: Handle,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateIoCompletionPort(
            file: Handle,
            existing: Handle,
            key: usize,
            threads: u32,
        ) -> Handle;
        fn GetQueuedCompletionStatus(
            port: Handle,
            bytes: *mut u32,
            key: *mut usize,
            overlapped: *mut *mut c_void,
            milliseconds: u32,
        ) -> i32;
        // As `windows_job` declares it (one signature per symbol in a crate).
        fn SetInformationJobObject(
            job: *mut c_void,
            class: i32,
            info: *const c_void,
            length: u32,
        ) -> i32;
    }
    let user = zkminer_config::wallet::current_user_sid()?;
    let dacl = Descriptor::from_sddl(&locked_dacl(
        &user,
        LOW_CHILD_USER_RIGHTS,
        PROCESS_ALL_ACCESS,
    ))?;
    // SAFETY: plain kernel32 calls; the port is owned at once, and `associate` outlives its call.
    let port = unsafe {
        let port = CreateIoCompletionPort(-1isize as Handle, std::ptr::null_mut(), 0, 1);
        if port.is_null() {
            return Err(io::Error::last_os_error());
        }
        let port = OwnedHandle::from_raw_handle(port);
        let associate = AssociatePort {
            key: workers,
            port: port.as_raw_handle(),
        };
        if SetInformationJobObject(
            workers,
            JOB_OBJECT_ASSOCIATE_COMPLETION_PORT_INFORMATION,
            (&associate as *const AssociatePort).cast(),
            std::mem::size_of::<AssociatePort>() as u32,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        port
    };
    let (workers, dacl) = (workers as usize, dacl.leak() as usize);
    crate::worker::guard_thread("worker-children-watch".into(), move || loop {
        let (mut message, mut key, mut pid) = (0u32, 0usize, std::ptr::null_mut());
        // SAFETY: a port this thread owns and out-pointers that outlive the call.
        let got = unsafe {
            GetQueuedCompletionStatus(
                port.as_raw_handle(),
                &mut message,
                &mut key,
                &mut pid,
                INFINITE,
            )
        };
        if got != 0 && message == JOB_OBJECT_MSG_NEW_PROCESS {
            narrow_low_child(pid as usize as u32, workers as Handle, dacl as *mut c_void);
        }
    })?;
    Ok(())
}

/// [`watch_worker_children`]: narrows process `pid`'s DACL to `dacl` if it is a Low process in
/// `workers` (looked at through the handle opened for it, so a pid given meanwhile to another
/// process is left alone).
fn narrow_low_child(pid: u32, workers: Handle, dacl: *mut c_void) {
    const READ_CONTROL: u32 = 0x0002_0000;
    #[link(name = "kernel32")]
    extern "system" {
        // As the tests declare them (one signature per symbol in a crate).
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn IsProcessInJob(process: Handle, job: Handle, result: *mut i32) -> i32;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn GetKernelObjectSecurity(
            handle: Handle,
            information: u32,
            descriptor: *mut c_void,
            length: u32,
            needed: *mut u32,
        ) -> i32;
    }
    // SAFETY: plain kernel32/advapi32 calls on a handle owned here, into a buffer of the size given.
    unsafe {
        let process = OpenProcess(
            READ_CONTROL | WRITE_DAC | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        );
        if process.is_null() {
            return;
        }
        let process = OwnedHandle::from_raw_handle(process);
        let mut in_workers = 0;
        if IsProcessInJob(process.as_raw_handle(), workers, &mut in_workers) == 0 || in_workers == 0
        {
            return;
        }
        let mut buf = [0u64; 64];
        let mut needed = 0u32;
        if GetKernelObjectSecurity(
            process.as_raw_handle(),
            LABEL_SECURITY_INFORMATION,
            buf.as_mut_ptr().cast(),
            std::mem::size_of_val(&buf) as u32,
            &mut needed,
        ) == 0
        {
            return;
        }
        let label = sddl_of(buf.as_mut_ptr().cast(), LABEL_SECURITY_INFORMATION);
        if label.is_ok_and(|sddl| sddl.contains(";;;LW)")) {
            let _ = set_dacl(process.as_raw_handle(), dacl);
        }
    }
}

/// The token a Low worker is created with: this process's, with one rarely granted group of it
/// deny-only (`zkminer_prover_protocol::logon`). The objects the witness sandbox creates are granted
/// to that SID (and not this user) until they are locked down, which a label cannot do for a
/// process Low from its first instruction: a worker then gets nothing of them. Every group UAC takes
/// from an administrator's console that is not elevated is deny-only in it too, so a worker of an
/// elevated miner is no administrator (`logon::worker_token`). With `ZKMINER_WORKER_KEEP_MARKER=1`,
/// for a host where a worker needs the marker, the marker is kept: then `None` (this process's own
/// token, as before) unless the miner is elevated.
fn worker_token() -> io::Result<Option<OwnedHandle>> {
    let keep_marker = std::env::var_os("ZKMINER_WORKER_KEEP_MARKER").is_some_and(|v| v == "1");
    zkminer_prover_protocol::logon::worker_token(keep_marker)
}

/// Lower the token of `process` (a worker created suspended, not yet run) to Low integrity. A
/// token's level may always be lowered, by whoever may adjust it: here the miner, whose token that
/// one is a copy of.
fn lower_to_low_integrity(process: Handle) -> io::Result<()> {
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ADJUST_DEFAULT: u32 = 0x0080;
    const TOKEN_INTEGRITY_LEVEL: i32 = 25;
    const SE_GROUP_INTEGRITY: u32 = 0x20;
    // S-1-16-4096: revision 1, one sub-authority, the mandatory label authority (16), Low (0x1000).
    let mut low_sid: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x10, 0x00, 0x00];
    // SAFETY: plain advapi32 calls on a valid process handle; the token is owned as soon as it
    // exists, and `label` and the SID it points to outlive the call that reads them.
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(process, TOKEN_QUERY | TOKEN_ADJUST_DEFAULT, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle::from_raw_handle(token);
        let label = TokenMandatoryLabel {
            sid: low_sid.as_mut_ptr().cast(),
            attributes: SE_GROUP_INTEGRITY,
        };
        if SetTokenInformation(
            token.as_raw_handle(),
            TOKEN_INTEGRITY_LEVEL,
            (&label as *const TokenMandatoryLabel).cast(),
            (std::mem::size_of::<TokenMandatoryLabel>() + low_sid.len()) as u32,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// A name for a worker's pipe that no other process can guess before the pipe exists: this
/// process's id and a count (so no two of its pipes share one), then 128 bits from the randomness
/// std keys its hash maps with (the system's generator). A predictable name could be created
/// first by anyone, and the miner's own creation then fails.
fn pipe_name() -> String {
    use std::hash::{BuildHasher, Hasher};
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let random = || {
        std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish()
    };
    format!(
        r"\\.\pipe\zkminer-worker-{}-{}-{:016x}{:016x}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed),
        random(),
        random()
    )
}

/// The miner's end of a worker's pipe named `name`, which the child reads from (`child_reads`) or
/// writes to: one instance, the first of its name (a name taken already fails), opened for
/// overlapped I/O.
///
/// With the descriptor the witness sandbox gives its pipes (`PIPE_SDDL`): every right to SYSTEM
/// and to its owner, this user, and to no one else, under a Medium label that refuses write, read
/// and execute up. The default descriptor lets Everyone read, and a pipe has this one instance:
/// between its creation and the miner's own connection, a Low worker a guest broke out of, or
/// another account, could connect first (asking only to read its attributes is enough), the
/// miner's connection then failed, and the worker was not started. Now neither can open it at
/// all. The worker's end is inherited as a handle, never opened by name.
fn pipe_server(name: &str, child_reads: bool) -> io::Result<OwnedHandle> {
    const PIPE_ACCESS_INBOUND: u32 = 0x1;
    const PIPE_ACCESS_OUTBOUND: u32 = 0x2;
    const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x8;
    const CAPACITY: u32 = 64 * 1024;
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateNamedPipeW(
            name: *const u16,
            open_mode: u32,
            pipe_mode: u32,
            max_instances: u32,
            out_size: u32,
            in_size: u32,
            timeout: u32,
            attributes: *const SecurityAttributes,
        ) -> Handle;
    }
    let mode = if child_reads {
        PIPE_ACCESS_OUTBOUND
    } else {
        PIPE_ACCESS_INBOUND
    };
    let descriptor = Descriptor::from_sddl(zkminer_witness_winsandbox::pipe::PIPE_SDDL)?;
    let attributes = SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32,
        descriptor: descriptor.0,
        inherit_handle: 0,
    };
    let name = wide(OsStr::new(name));
    // SAFETY: a NUL-terminated name and a SECURITY_ATTRIBUTES that outlives the call; the handle
    // is owned at once.
    unsafe {
        let ours = CreateNamedPipeW(
            name.as_ptr(),
            mode | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_REJECT_REMOTE_CLIENTS,
            1,
            CAPACITY,
            CAPACITY,
            0,
            &attributes,
        );
        if ours as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedHandle::from_raw_handle(ours))
    }
}

/// The child's end of the pipe named `name` ([`pipe_server`]), opened by the miner itself: the
/// pipe's one instance is then taken.
fn pipe_client(name: &str, child_reads: bool) -> io::Result<OwnedHandle> {
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
    const OPEN_EXISTING: u32 = 3;
    // The client is the miner, which opens this end before it hands it to the worker: anonymous to
    // whoever holds the server end (the miner itself here; a server may impersonate its client).
    const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
    const SECURITY_ANONYMOUS: u32 = 0;
    let access = if child_reads {
        GENERIC_READ | FILE_WRITE_ATTRIBUTES
    } else {
        GENERIC_WRITE
    };
    let name = wide(OsStr::new(name));
    // SAFETY: a NUL-terminated name; the handle is owned at once.
    unsafe {
        let theirs = CreateFileW(
            name.as_ptr(),
            access,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
            std::ptr::null_mut(),
        );
        if theirs as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedHandle::from_raw_handle(theirs))
    }
}

/// A pipe: the end the child gets and the miner's. The miner's is opened for overlapped I/O, as
/// std's own pipes are: `ChildStdin`/`ChildStdout` read and write with `ReadFileEx`/`WriteFileEx`,
/// which wait forever on an anonymous pipe from `CreatePipe`. Neither end is inheritable yet: the
/// child's is made so only for the `CreateProcess` call (see [`spawn`]), under the lock every child
/// the miner starts with std is started under (`zkminer_prover_protocol::proc::inherit_lock`), so a
/// process another thread starts that way (which inherits every inheritable handle) does not get a
/// copy.
pub(crate) fn pipe(child_reads: bool) -> io::Result<(OwnedHandle, OwnedHandle)> {
    let name = pipe_name();
    let ours = pipe_server(&name, child_reads)?;
    let theirs = pipe_client(&name, child_reads)?;
    Ok((theirs, ours))
}

/// Make `handle` inheritable, or not.
fn set_inheritable(handle: &OwnedHandle, inheritable: bool) -> io::Result<()> {
    const HANDLE_FLAG_INHERIT: u32 = 1;
    #[link(name = "kernel32")]
    extern "system" {
        fn SetHandleInformation(handle: Handle, mask: u32, flags: u32) -> i32;
    }
    // SAFETY: a valid handle.
    if unsafe {
        SetHandleInformation(
            handle.as_raw_handle(),
            HANDLE_FLAG_INHERIT,
            if inheritable { HANDLE_FLAG_INHERIT } else { 0 },
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The current directory a worker starts in: the directory of `program`, made absolute. A DLL a
/// program imports is looked for in the current directory after System32 and before PATH, and the
/// miner's current one is wherever it was started from (a downloads folder, another vendor's
/// release): a library of any name there would be loaded into the worker before the one PATH holds
/// for it (the HIP or oneAPI runtime), before `main` runs. Its own directory is searched first
/// anyway. `None` (the miner's) if `program` has none.
fn worker_directory(program: &Path) -> Option<PathBuf> {
    std::path::absolute(program)
        .ok()?
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .map(Path::to_path_buf)
}

/// A worker binary the miner runs itself, at its own (Medium) integrity, rather than through
/// [`spawn`]: its GPU listings for discovery, and the installs before a Low worker
/// ([`install_sp1_server`], `worker::install_artifacts_at_medium`). A `Command` for `program` made
/// absolute, in its own directory ([`worker_directory`]) as every worker starts, not the miner's
/// current one.
pub(crate) fn medium_command(program: &Path) -> std::process::Command {
    let program = std::path::absolute(program).unwrap_or_else(|_| program.to_path_buf());
    let mut cmd = std::process::Command::new(&program);
    if let Some(dir) = worker_directory(&program) {
        cmd.current_dir(dir);
    }
    cmd
}

/// The mitigation policy every worker is created with: `PROCESS_CREATION_MITIGATION_POLICY_
/// EXTENSION_POINT_DISABLE_ALWAYS_ON` (winbase.h). Windows then loads none of its legacy extension
/// points into the worker: global window hooks, AppInit DLLs, Winsock layered service providers,
/// legacy IMEs, through which another program of the desktop (an overlay, an FPS counter, a macro
/// tool) would put its DLL, and the channel it keeps to its own program, in a process that runs a
/// requester's guest. A hook another program aims at one of the worker's threads is still loaded
/// (measured, w11-e-gaming R1): the job's user-interface limits keep the worker from hooking other
/// processes, not others from hooking it. Its children (SP1's server) are not created with it.
const WORKER_MITIGATIONS: u64 = 1 << 32;

/// [`spawn_limited`] with no commit limit, as the tests start their children.
#[cfg(test)]
fn spawn(
    program: &Path,
    args: &[&OsStr],
    env: &[(OsString, OsString)],
    low: bool,
) -> io::Result<WorkerChild> {
    spawn_limited(program, args, env, low, None)
}

/// [`spawn_worker_limited`] for any program: `args` after it, exactly `env`, at Low integrity if
/// `low`, in its own directory ([`worker_directory`]), its job's commit limited to `memory_limit`
/// bytes when that is given. Where Windows will not nest the worker's job with its user-interface
/// limits (error 50: the miner was started in a job with such limits, or this Windows nests none,
/// as Microsoft's "Nested Jobs" documents), the worker is created in a job with every other limit
/// (its commit limit included), paged once ([`ui_limits_off`]): it is never started outside a job.
fn spawn_limited(
    program: &Path,
    args: &[&OsStr],
    env: &[(OsString, OsString)],
    low: bool,
    memory_limit: Option<u64>,
) -> io::Result<WorkerChild> {
    #[cfg(test)]
    let refuse_ui = TEST_REFUSE_UI_JOB.with(|r| r.get());
    #[cfg(not(test))]
    let refuse_ui = false;
    let first = if refuse_ui {
        Err(io::Error::from_raw_os_error(ERROR_NOT_SUPPORTED))
    } else {
        spawn_in(program, args, env, low, true, memory_limit)
    };
    match first {
        Err(e) if e.raw_os_error() == Some(ERROR_NOT_SUPPORTED) => {
            let child = spawn_in(program, args, env, low, false, memory_limit)?;
            ui_limits_off(program);
            Ok(child)
        }
        other => other,
    }
}

#[cfg(test)]
thread_local! {
    /// Tests: the worker's job with its user-interface limits is refused (error 50), as on a
    /// Windows that nests no such job.
    static TEST_REFUSE_UI_JOB: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A worker (`program`) was created in a job without user-interface limits ([`spawn`]): paged once a
/// run, naming why by what the miner was started in and the Windows build.
fn ui_limits_off(program: &Path) {
    static PAGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if PAGED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let name = worker_name(program);
    let why = job_refused_why(crate::windows_job::starter_job_ui_limits(), windows_build());
    tracing::error!(
        "PAGE: WORKER-UI-LIMITS-OFF ({name}) — Windows would not create the workers in jobs that \
         limit the user interface (error 50): {why}. They run in jobs with every other limit (they \
         end with the miner, are capped and watched as before), but without the desktop, \
         clipboard, global-atom and system-settings limits; at Low integrity Windows still keeps \
         them from the miner's windows"
    );
}

fn spawn_in(
    program: &Path,
    args: &[&OsStr],
    env: &[(OsString, OsString)],
    low: bool,
    ui_limits: bool,
    memory_limit: Option<u64>,
) -> io::Result<WorkerChild> {
    const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
    const CREATE_SUSPENDED: u32 = 0x0000_0004;
    const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
    const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;
    const PROC_THREAD_ATTRIBUTE_JOB_LIST: usize = 0x0002_000D;
    const PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY: usize = 0x0002_0007;

    // In the miner's job before the first worker: the job all workers share is nested where the
    // first worker is created, and every later one must be created in that same hierarchy.
    crate::windows_job::join();
    let application = wide(program.as_os_str());
    let mut line = command_line(program, args)?;
    let block = environment_block(env)?;
    // In its own directory (`worker_directory`), not the miner's current one.
    let directory = worker_directory(program).map(|dir| wide(dir.as_os_str()));
    let directory_ptr = directory.as_ref().map_or(std::ptr::null(), |d| d.as_ptr());
    // A Low worker's process and first thread get a descriptor of their own (its token's default
    // grants this user, and so every other Low worker, everything): see `LowWorkerDescriptors`.
    let descriptors = if low {
        Some(low_worker_descriptors()?)
    } else {
        None
    };
    let token = if low { worker_token()? } else { None };
    let attributes = descriptors.as_ref().map(|d| {
        let (process, thread) = &d.at_creation;
        [process, thread].map(|descriptor| SecurityAttributes {
            length: std::mem::size_of::<SecurityAttributes>() as u32,
            descriptor: descriptor.0,
            inherit_handle: 0,
        })
    });
    let (process_attributes, thread_attributes) = match &attributes {
        Some([process, thread]) => (process as *const SecurityAttributes, thread as *const _),
        None => (std::ptr::null(), std::ptr::null()),
    };
    let (stdin_child, stdin_ours) = pipe(true)?;
    let (stdout_child, stdout_ours) = pipe(false)?;
    let (stderr_child, stderr_ours) = pipe(false)?;
    // The only handles it inherits.
    let inherited: [Handle; 3] = [
        stdin_child.as_raw_handle(),
        stdout_child.as_raw_handle(),
        stderr_child.as_raw_handle(),
    ];
    // Its job, which it is created in (`PROC_THREAD_ATTRIBUTE_JOB_LIST`): it runs no instruction
    // outside it, and a worker Windows cannot create in it is not created at all. (Assigned after
    // the creation, a refusal left the worker to run without it: the miner started inside another
    // program's job that limits the user interface, where Windows nests no such job.) Made inside
    // the job all workers share, which keeps them at the Normal priority class and under a CPU
    // cap that leaves the miner a CPU of its own (`windows_job::workers_job`): the first job
    // listed is joined first, and the worker's own then nests in it.
    // A measure worker's commit limit is set on it here, before it runs: such a worker never runs
    // without its limit, since what it bounds is a requester's guest, before any claim.
    let (job, memory_limit) = crate::windows_job::new_worker_job_limited(ui_limits, memory_limit)
        .map_err(|e| match memory_limit {
        Some(_) => io::Error::other(format!(
            "its job could not be given its commit limit ({e}), so it was not started"
        )),
        None => e,
    })?;
    let job = std::sync::Arc::new(job);
    let jobs: [Handle; 2] = [crate::windows_job::workers_job()?, job.as_raw_handle()];
    // No legacy extension point loads into it: no global hook, AppInit DLL, Winsock layered
    // provider or legacy IME of another program (`WORKER_MITIGATIONS`).
    let mitigations: u64 = WORKER_MITIGATIONS;

    // SAFETY: the attribute list is sized by the first call, initialised once, deleted below, and
    // `inherited`, `jobs` and `mitigations` outlive every use of it; every structure passed to CreateProcess
    // outlives the call; every handle it returns is owned at once.
    let (process, pid) = unsafe {
        let mut size = 0usize;
        InitializeProcThreadAttributeList(std::ptr::null_mut(), 3, 0, &mut size);
        let mut list = vec![0u64; size.div_ceil(8)];
        let list = list.as_mut_ptr().cast::<c_void>();
        if InitializeProcThreadAttributeList(list, 3, 0, &mut size) == 0 {
            return Err(io::Error::last_os_error());
        }
        struct List(*mut c_void);
        impl Drop for List {
            fn drop(&mut self) {
                // SAFETY: an initialised list.
                unsafe { DeleteProcThreadAttributeList(self.0) };
            }
        }
        let list = List(list);
        for (attribute, value, size) in [
            (
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                inherited.as_ptr().cast::<c_void>(),
                std::mem::size_of_val(&inherited),
            ),
            (
                PROC_THREAD_ATTRIBUTE_JOB_LIST,
                jobs.as_ptr().cast(),
                std::mem::size_of_val(&jobs),
            ),
            (
                PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
                (&mitigations as *const u64).cast(),
                std::mem::size_of_val(&mitigations),
            ),
        ] {
            if UpdateProcThreadAttribute(
                list.0,
                0,
                attribute,
                value,
                size,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        let mut startup: StartupInfoExW = std::mem::zeroed();
        startup.startup_info.cb = std::mem::size_of::<StartupInfoExW>() as u32;
        startup.startup_info.flags = STARTF_USESTDHANDLES;
        startup.startup_info.std_input = inherited[0];
        startup.startup_info.std_output = inherited[1];
        startup.startup_info.std_error = inherited[2];
        startup.attribute_list = list.0;
        let flags = CREATE_SUSPENDED
            | CREATE_UNICODE_ENVIRONMENT
            | EXTENDED_STARTUPINFO_PRESENT
            | CREATE_NO_WINDOW;
        let mut info: ProcessInformation = std::mem::zeroed();
        // Inheritable for this call only (the handle list keeps everything else out of it), and
        // no child of the miner's started with std meanwhile, which would get them too.
        let window = zkminer_prover_protocol::proc::inherit_lock();
        for handle in [&stdin_child, &stdout_child, &stderr_child] {
            set_inheritable(handle, true)?;
        }
        #[cfg(test)]
        if let Some(hook) = TEST_IN_INHERIT_WINDOW.with(|h| h.borrow_mut().take()) {
            hook();
        }
        // At this process's integrity: a Low worker is lowered below, before it runs. A Low worker
        // gets this process's token with the marker group deny-only (`worker_token`).
        let ok = match &token {
            Some(token) => CreateProcessAsUserW(
                token.as_raw_handle(),
                application.as_ptr(),
                line.as_mut_ptr(),
                process_attributes,
                thread_attributes,
                1,
                flags,
                block.as_ptr().cast(),
                directory_ptr,
                &startup,
                &mut info,
            ),
            None => CreateProcessW(
                application.as_ptr(),
                line.as_mut_ptr(),
                process_attributes,
                thread_attributes,
                1,
                flags,
                block.as_ptr().cast(),
                directory_ptr,
                &startup,
                &mut info,
            ),
        };
        let created = io::Error::last_os_error();
        for handle in [&stdin_child, &stdout_child, &stderr_child] {
            let _ = set_inheritable(handle, false);
        }
        drop(window);
        if ok == 0 {
            return Err(created);
        }
        let process = OwnedHandle::from_raw_handle(info.process);
        let thread = OwnedHandle::from_raw_handle(info.thread);
        // No privileges but the kept ones (`windows_account`), before it runs a single instruction:
        // one still there (SeImpersonate, from a service logon) and it is not started at all.
        if let Err(e) = crate::windows_account::strip_worker(process.as_raw_handle()) {
            let allowed = privileged_account_allowed();
            crate::windows_account::worker_privileges_failed(program, &e, allowed);
            if !allowed {
                TerminateProcess(process.as_raw_handle(), 1);
                return Err(e);
            }
        }
        // A Low worker: its token lowered to Low and its process and first thread narrowed to what
        // this user keeps (their Medium label stays), before it runs a single instruction. If
        // either fails it is not started at all, never at Medium.
        if let Some(d) = &descriptors {
            let (process_descriptor, thread_descriptor) = &d.before_resume;
            let lowered = lower_to_low_integrity(process.as_raw_handle()).and_then(|()| {
                for (handle, descriptor) in [
                    (process.as_raw_handle(), process_descriptor),
                    (thread.as_raw_handle(), thread_descriptor),
                ] {
                    set_dacl(handle, descriptor.0)?;
                }
                Ok(())
            });
            if let Err(e) = lowered {
                TerminateProcess(process.as_raw_handle(), 1);
                return Err(e);
            }
        }
        // In the miner's job too, while it is suspended (it is in it already, as the miner's
        // child, unless the miner could not join it).
        crate::windows_job::end_with_this_process(process.as_raw_handle(), info.process_id);
        crate::netwatch::register_job(info.process_id, &job);
        // Out of Windows' power throttling (EcoQoS: the most efficient CPU speed and cores for a
        // minimized console, a service, a laptop on battery): the choice is per process and not
        // inherited from the miner, so it is made for each worker before it runs.
        if let Err(e) = opt_out_of_power_throttling(process.as_raw_handle()) {
            tracing::debug!(
                "worker pid {}: power throttling left on ({e})",
                info.process_id
            );
        }
        if ResumeThread(thread.as_raw_handle()) == u32::MAX {
            let e = io::Error::last_os_error();
            TerminateProcess(process.as_raw_handle(), 1);
            return Err(e);
        }
        (process, info.process_id)
    };
    // The child's ends are the child's alone now: closed here, so the miner sees EOF when it exits.
    drop((stdin_child, stdout_child, stderr_child));
    Ok(WorkerChild {
        stdin: Some(ChildStdin::from(stdin_ours)),
        stdout: Some(ChildStdout::from(stdout_ours)),
        stderr: Some(ChildStderr::from(stderr_ours)),
        process: std::sync::Arc::new(process),
        pid,
        job,
        memory_limit,
        low,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, Read};

    /// The power-throttling opt-out is taken by this process, and is made for each worker before
    /// it is resumed (a child does not inherit it).
    #[test]
    fn workers_are_taken_out_of_power_throttling() {
        // SAFETY: the pseudo-handle of this process.
        opt_out_of_power_throttling(unsafe { GetCurrentProcess() }).unwrap();
        let src = include_str!("windows_sandbox.rs");
        let opt = src
            .find("opt_out_of_power_throttling(process.as_raw_handle())")
            .unwrap();
        let resume = src
            .find("if ResumeThread(thread.as_raw_handle()) == u32::MAX {")
            .unwrap();
        assert!(opt < resume);
    }

    /// A failed Low start names the usual passing causes and what to do, and warns against Medium
    /// workers rather than suggesting them.
    #[test]
    fn a_failed_low_start_never_advises_medium_workers() {
        let page = low_il_worker_failed_page(
            "sp1",
            Path::new(r"C:\p\zkminer-prove-sp1-cuda.exe"),
            "no answer within 10 s",
        );
        assert!(page.starts_with("PAGE: LOW-IL-WORKER-FAILED (sp1, zkminer-prove-sp1-cuda.exe)"));
        assert!(
            page.contains("zkminer doctor") && page.contains("Do not run the workers at Medium")
        );
        assert!(!page.contains("runs every worker at Medium"), "{page}");
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> u32;
        fn IsProcessInJob(process: Handle, job: Handle, result: *mut i32) -> i32;
        fn GetCurrentThreadId() -> u32;
    }
    const PROCESS_VM_WRITE: u32 = 0x0020;
    const PROCESS_CREATE_THREAD: u32 = 0x0002;
    const THREAD_GET_CONTEXT: u32 = 0x0008;
    const THREAD_SET_CONTEXT: u32 = 0x0010;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const HELPER: &str = "ZKMINER_TEST_SANDBOX_HELPER";

    /// `OpenProcess(access, pid)`: Ok, or the error code.
    fn open_process(pid: u32, access: u32) -> Result<(), u32> {
        // SAFETY: plain kernel32 calls; a handle opened is closed at once.
        unsafe {
            let h = OpenProcess(access, 0, pid);
            if h.is_null() {
                return Err(GetLastError());
            }
            drop(OwnedHandle::from_raw_handle(h));
            Ok(())
        }
    }

    fn open_thread(tid: u32, access: u32) -> Result<(), u32> {
        // SAFETY: as `open_process`.
        unsafe {
            let h = OpenThread(access, 0, tid);
            if h.is_null() {
                return Err(GetLastError());
            }
            drop(OwnedHandle::from_raw_handle(h));
            Ok(())
        }
    }

    /// Whether this test runs elevated (High integrity or above), and if so says it is skipping
    /// `what`. An elevated administrator's `SeDebugPrivilege` opens any process and its
    /// `SeTakeOwnershipPrivilege` / `SeRestorePrivilege` rewrite any file's security, so the refusals
    /// these tests assert do not happen for it (the module's own documentation says so). GitHub's
    /// Windows runners run elevated; a miner is not meant to.
    fn skipped_when_elevated(what: &str) -> bool {
        const SECURITY_MANDATORY_HIGH_RID: u32 = 0x3000;
        let elevated = integrity_level() >= SECURITY_MANDATORY_HIGH_RID;
        if elevated {
            eprintln!("skipped: {what} cannot be refused to an elevated process");
        }
        elevated
    }

    /// This process's integrity level (the RID of its label).
    fn integrity_level() -> u32 {
        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_INTEGRITY_LEVEL: i32 = 25;
        // SAFETY: plain advapi32 calls into a pointer-aligned buffer that outlives them.
        unsafe {
            let mut token = std::ptr::null_mut();
            assert!(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0);
            let token = OwnedHandle::from_raw_handle(token);
            let mut buf = [0u64; 16];
            let mut needed = 0;
            assert!(
                GetTokenInformation(
                    token.as_raw_handle(),
                    TOKEN_INTEGRITY_LEVEL,
                    buf.as_mut_ptr().cast(),
                    std::mem::size_of_val(&buf) as u32,
                    &mut needed,
                ) != 0
            );
            let sid = *(buf.as_ptr() as *const *const u8);
            // SID: revision, count, 6-byte authority, then the sub-authorities (the last is the RID).
            let count = *sid.add(1) as usize;
            std::ptr::read_unaligned(sid.add(8 + 4 * (count - 1)) as *const u32)
        }
    }

    /// The test binary itself, running only `test` (an ignored helper) with `env` added.
    fn helper(test: &str, env: &[(&str, String)]) -> std::process::Command {
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--ignored",
            "--exact",
            test,
            "--nocapture",
            "--test-threads=1",
        ])
        .envs(env.iter().map(|(k, v)| (*k, v)))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
        cmd
    }

    /// The witness sandbox (`zkminer-witness-winsandbox`) passes its children's handles as
    /// inheritable duplicates for the moment of their `CreateProcess`, and a process the miner
    /// starts meanwhile with `std::process::Command` (which inherits every inheritable handle) can
    /// get a copy. That is safe only because no worker is started that way: a worker, which runs
    /// guest code, inherits exactly its three pipes (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`). This holds
    /// that: an inheritable handle of the miner's is in a `std` child and not in a worker.
    #[test]
    fn a_worker_inherits_none_of_the_miners_other_inheritable_handles() {
        const DUPLICATE_SAME_ACCESS: u32 = 2;
        const PROCESS_DUP_HANDLE: u32 = 0x0040;
        #[link(name = "kernel32")]
        extern "system" {
            // As `windows_crash` declares it (one signature per symbol in a crate).
            fn CreateEventW(
                attributes: *mut std::ffi::c_void,
                manual: i32,
                initial: i32,
                name: *const u16,
            ) -> isize;
            fn DuplicateHandle(
                sp: Handle,
                s: Handle,
                tp: Handle,
                t: *mut Handle,
                access: u32,
                inherit: i32,
                options: u32,
            ) -> i32;
            fn GetCurrentProcess() -> Handle;
        }
        // No import library for it ships with every SDK: bound to the DLL directly.
        #[link(name = "kernelbase", kind = "raw-dylib")]
        extern "system" {
            fn CompareObjectHandles(a: Handle, b: Handle) -> i32;
        }
        // Whether `process` holds `ours`'s object under `ours`'s value (an inherited handle keeps it).
        let holds = |process: Handle, ours: Handle| -> bool {
            let mut out: Handle = std::ptr::null_mut();
            // SAFETY: plain kernel32 calls on live handles; a handle duplicated is closed at once.
            unsafe {
                if DuplicateHandle(
                    process,
                    ours,
                    GetCurrentProcess(),
                    &mut out,
                    0,
                    0,
                    DUPLICATE_SAME_ACCESS,
                ) == 0
                {
                    return false;
                }
                let out = OwnedHandle::from_raw_handle(out);
                CompareObjectHandles(out.as_raw_handle(), ours) != 0
            }
        };
        let inheritable = SecurityAttributes {
            length: std::mem::size_of::<SecurityAttributes>() as u32,
            descriptor: std::ptr::null_mut(),
            inherit_handle: 1,
        };
        // SAFETY: plain kernel32 call; the handle is owned at once.
        let event = unsafe {
            CreateEventW(
                &inheritable as *const _ as *mut std::ffi::c_void,
                1,
                0,
                std::ptr::null(),
            )
        } as Handle;
        assert!(!event.is_null(), "{}", io::Error::last_os_error());
        // SAFETY: just created.
        let event = unsafe { OwnedHandle::from_raw_handle(event) };
        let cmd = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("cmd.exe");

        // Control: a `std` child inherits it.
        let mut control = std::process::Command::new(&cmd)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // SAFETY: plain kernel32 call; the handle is owned at once.
        let control_process = unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, control.id()) };
        assert!(!control_process.is_null(), "{}", io::Error::last_os_error());
        // SAFETY: just opened.
        let control_process = unsafe { OwnedHandle::from_raw_handle(control_process) };
        assert!(
            control.try_wait().unwrap().is_none(),
            "the control child exited before the check"
        );
        let control_has_it = holds(control_process.as_raw_handle(), event.as_raw_handle());
        let _ = control.kill();
        let _ = control.wait();
        assert!(
            control_has_it,
            "the control child did not inherit the handle: the test proves nothing"
        );

        // A worker does not.
        let env: Vec<_> = std::env::vars_os().collect();
        let mut worker = spawn_worker("test", &cmd, env).unwrap();
        // Alive while it is looked at: an exited process has no handle table, and would pass.
        assert!(
            worker.try_wait().unwrap().is_none(),
            "the worker exited before the check"
        );
        let worker_has_it = holds(worker.process.as_raw_handle(), event.as_raw_handle());
        assert!(
            worker.try_wait().unwrap().is_none(),
            "the worker exited during the check"
        );
        worker.kill().unwrap();
        assert!(
            !worker_has_it,
            "a worker inherited a handle not on its list"
        );
    }

    /// A worker as the workers start (`zkminer_prover_protocol::ipc::take_ipc_stdout`) that starts
    /// a child with std, as the SP1 worker starts its server, and says on its IPC stream whether
    /// that child holds the worker's own stdin (the miner's command pipe) or stderr under their
    /// handle values, as an inherited handle is held.
    #[test]
    #[ignore = "run by a_child_a_worker_starts_holds_none_of_its_pipe_ends"]
    fn std_child_helper() {
        if std::env::var(HELPER).as_deref() != Ok("std-child") {
            return;
        }
        use std::io::Write;
        const DUPLICATE_SAME_ACCESS: u32 = 2;
        const STD_INPUT_HANDLE: u32 = -10i32 as u32;
        const STD_ERROR_HANDLE: u32 = -12i32 as u32;
        // As `windows_crash` and the test above declare them (one signature per symbol in a crate).
        #[link(name = "kernel32")]
        extern "system" {
            fn GetStdHandle(which: u32) -> isize;
            fn DuplicateHandle(
                sp: Handle,
                s: Handle,
                tp: Handle,
                t: *mut Handle,
                access: u32,
                inherit: i32,
                options: u32,
            ) -> i32;
        }
        #[link(name = "kernelbase", kind = "raw-dylib")]
        extern "system" {
            fn CompareObjectHandles(a: Handle, b: Handle) -> i32;
        }
        let mut ipc = zkminer_prover_protocol::ipc::take_ipc_stdout();
        // SAFETY: plain kernel32 calls.
        let (stdin, stderr) = unsafe {
            (
                GetStdHandle(STD_INPUT_HANDLE) as Handle,
                GetStdHandle(STD_ERROR_HANDLE) as Handle,
            )
        };
        let cmd = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("cmd.exe");
        let mut child = std::process::Command::new(cmd)
            .args(["/c", "set /p X="])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let process = child.as_raw_handle();
        let holds = |ours: Handle| -> bool {
            let mut out: Handle = std::ptr::null_mut();
            // SAFETY: plain kernel32 calls on live handles; a handle duplicated is closed at once.
            unsafe {
                if DuplicateHandle(
                    process,
                    ours,
                    GetCurrentProcess(),
                    &mut out,
                    0,
                    0,
                    DUPLICATE_SAME_ACCESS,
                ) == 0
                {
                    return false;
                }
                let out = OwnedHandle::from_raw_handle(out);
                CompareObjectHandles(out.as_raw_handle(), ours) != 0
            }
        };
        let alive = child.try_wait().unwrap().is_none();
        let (stdin_held, stderr_held) = (holds(stdin), holds(stderr));
        let _ = child.kill();
        let _ = child.wait();
        writeln!(
            ipc,
            "CHILD alive={alive} stdin_held={stdin_held} stderr_held={stderr_held}"
        )
        .unwrap();
    }

    /// A child a worker starts with std (SP1's `sp1-gpu-server`, a probe) holds none of the
    /// worker's own ends of the miner's pipes: another Low worker that opens such a child could
    /// otherwise read the first worker's commands out of it, or write into its stderr.
    #[test]
    fn a_child_a_worker_starts_holds_none_of_its_pipe_ends() {
        let mut worker = low_helper_child(
            "windows_sandbox::tests::std_child_helper",
            &[(HELPER, "std-child".into())],
        );
        let out = read_all(&mut worker);
        let status = worker.wait().unwrap();
        assert!(status.success(), "{status:?}\n{out}");
        assert!(
            out.contains("CHILD alive=true stdin_held=false stderr_held=false"),
            "{out}"
        );
    }

    /// Locks itself down as the miner does, starts a thread, and says its pid and both thread ids,
    /// then waits for its stdin to close. Checks on the way that what the miner does to itself and
    /// its children still works.
    #[test]
    #[ignore = "run by a_locked_down_process_refuses_this_user"]
    fn locked_down_helper() {
        if std::env::var(HELPER).as_deref() != Ok("dacl") {
            return;
        }
        // SAFETY: plain kernel32 call.
        let main_tid = unsafe { GetCurrentThreadId() };
        lock_down_this_process().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            // SAFETY: plain kernel32 call.
            tx.send(unsafe { GetCurrentThreadId() }).unwrap();
            std::thread::sleep(std::time::Duration::from_secs(60));
        });
        let new_tid = rx.recv().unwrap();
        // The miner still starts and reads a child, and joins its own job.
        let out = std::process::Command::new("cmd")
            .args(["/c", "echo child-ok"])
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&out.stdout).contains("child-ok"));
        crate::windows_job::join();
        // It still opens itself by its pid, as the miner does for its own times and memory.
        assert_eq!(
            open_process(
                std::process::id(),
                PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE
            ),
            Ok(())
        );
        println!(
            "READY pid={} main={main_tid} new={new_tid}",
            std::process::id()
        );
        let _ = std::io::stdin().read(&mut [0u8; 1]);
        drop(thread);
    }

    /// A process of this user, at the same integrity, can no longer read the locked-down miner's
    /// memory, write it, start a thread in it, change its DACL back, or touch its threads' contexts
    /// (one running at the lock-down and one started after); it can still see it and end it.
    /// [`locked_down_helper`] started (at this process's level), once it is locked down: it, and
    /// its pid and main and new thread ids.
    fn locked_down_child() -> (std::process::Child, u32, u32, u32) {
        let mut child = helper(
            "windows_sandbox::tests::locked_down_helper",
            &[(HELPER, "dacl".into())],
        )
        .spawn()
        .unwrap();
        // The harness prints its own lines first, and the test's name on the same line.
        let mut stdout = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        while !line.contains("READY") {
            line.clear();
            assert!(
                stdout.read_line(&mut line).unwrap() > 0,
                "the helper ended early"
            );
        }
        let field = |name: &str| -> u32 {
            line.split_whitespace()
                .find_map(|w| w.strip_prefix(&format!("{name}=")))
                .unwrap_or_else(|| panic!("no {name} in {line:?}"))
                .parse()
                .unwrap()
        };
        let (pid, main, new) = (field("pid"), field("main"), field("new"));
        (child, pid, main, new)
    }

    #[test]
    fn a_locked_down_process_refuses_this_user() {
        if skipped_when_elevated("opening a locked-down process") {
            return;
        }
        let (mut child, pid, main, new) = locked_down_child();
        let denied = Err(ERROR_ACCESS_DENIED);
        let checks = [
            ("VM_READ", open_process(pid, PROCESS_VM_READ)),
            ("VM_WRITE", open_process(pid, PROCESS_VM_WRITE)),
            ("CREATE_THREAD", open_process(pid, PROCESS_CREATE_THREAD)),
            ("WRITE_DAC", open_process(pid, WRITE_DAC)),
            (
                "main thread context",
                open_thread(main, THREAD_SET_CONTEXT | THREAD_GET_CONTEXT),
            ),
            (
                "new thread context",
                open_thread(new, THREAD_SET_CONTEXT | THREAD_GET_CONTEXT),
            ),
            ("thread WRITE_DAC", open_thread(new, WRITE_DAC)),
        ];
        let still = [
            open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE),
            open_process(pid, PROCESS_TERMINATE),
        ];
        drop(child.stdin.take());
        let _ = child.kill();
        let _ = child.wait();
        // The control: an unlocked process of this user's is open to it.
        assert_eq!(open_process(std::process::id(), PROCESS_VM_READ), Ok(()));
        for (what, got) in checks {
            assert_eq!(got, denied, "{what} was not refused");
        }
        assert_eq!(still, [Ok(()), Ok(())]);
    }

    /// At Low integrity: says its level, then whether it could open the parent for reading, read a
    /// file labelled unreadable to it, write its own directory, and write a Medium one.
    #[test]
    #[ignore = "run by a_low_worker_is_kept_from_the_miner_and_its_secrets"]
    fn low_helper() {
        if std::env::var(HELPER).as_deref() != Ok("low") {
            return;
        }
        let var = |k: &str| std::env::var(k).unwrap();
        let parent: u32 = var("ZKMINER_TEST_PARENT").parse().unwrap();
        println!("LEVEL {:#x}", integrity_level());
        println!(
            "OPEN_PARENT {:?}",
            open_process(parent, PROCESS_VM_READ).map_err(|e| e == ERROR_ACCESS_DENIED)
        );
        let secret = std::fs::read(var("ZKMINER_TEST_SECRET"));
        println!(
            "READ_SECRET {:?}",
            secret.map(|_| ()).map_err(|e| e.raw_os_error())
        );
        let journal = std::fs::read(var("ZKMINER_TEST_JOURNAL"));
        println!(
            "READ_JOURNAL {:?}",
            journal.map(|_| ()).map_err(|e| e.raw_os_error())
        );
        // Opened for execute access with no sharing, and kept: what would keep the miner from
        // replacing the file for as long as this process lives.
        let pin = |path: String| {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_EXECUTE: u32 = 0x20;
            std::fs::OpenOptions::new()
                .access_mode(FILE_EXECUTE)
                .share_mode(0)
                .open(path)
                .map_err(|e| e.raw_os_error())
        };
        let held = pin(var("ZKMINER_TEST_JOURNAL"));
        println!("PIN_JOURNAL {:?}", held.as_ref().map(|_| ()));
        // A pipe of the miner's not yet connected: any open takes its one instance.
        if let Ok(pipe) = std::env::var("ZKMINER_TEST_PIPE") {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_EXECUTE: u32 = 0x20;
            const FILE_READ_ATTRIBUTES: u32 = 0x80;
            const GENERIC_READ: u32 = 0x8000_0000;
            for (what, access) in [
                ("ATTRIBUTES", FILE_READ_ATTRIBUTES | SYNCHRONIZE),
                ("EXECUTE", FILE_EXECUTE),
                ("READ", GENERIC_READ),
            ] {
                let taken = std::fs::OpenOptions::new()
                    .access_mode(access)
                    .open(&pipe)
                    .map(|_| ())
                    .map_err(|e| e.raw_os_error());
                println!("PIPE_{what} {taken:?}");
            }
        }
        if let Ok(old) = std::env::var("ZKMINER_TEST_OLD_LABEL") {
            let held = pin(old);
            println!("PIN_OLD_LABEL {:?}", held.as_ref().map(|_| ()));
        }
        let low = Path::new(&var("ZKMINER_TEST_LOW_DIR")).join("written");
        println!(
            "WRITE_LOW {:?}",
            std::fs::write(&low, b"x").map_err(|e| e.raw_os_error())
        );
        let medium = Path::new(&var("ZKMINER_TEST_MEDIUM_DIR")).join("written");
        println!(
            "WRITE_MEDIUM {:?}",
            std::fs::write(&medium, b"x").map_err(|e| e.raw_os_error())
        );
    }

    #[test]
    fn a_low_worker_is_kept_from_the_miner_and_its_secrets() {
        let dir = std::env::temp_dir().join(format!("zkminer-low-il-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (low_dir, medium_dir) = (dir.join("low"), dir.join("medium"));
        std::fs::create_dir_all(&medium_dir).unwrap();
        label_low_writable(&low_dir).unwrap();
        let secret = dir.join("secret.key");
        std::fs::write(&secret, b"not a key").unwrap();
        label_no_read_up(&secret).unwrap();
        // Written labelled from its creation (as the journal is), and still readable here.
        let journal = dir.join("journal.json");
        write_labelled_file(&journal, b"old").unwrap();
        write_labelled_file(&journal, b"{}").unwrap();
        assert_eq!(std::fs::read(&journal).unwrap(), b"{}");
        // The control: a label without no-execute-up, as these files had.
        let old_label = dir.join("old-label.json");
        std::fs::write(&old_label, b"{}").unwrap();
        set_label(&old_label, "S:(ML;;NWNR;;;ME)").unwrap();

        let mut env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
        for (k, v) in [
            (HELPER, "low".to_string()),
            ("ZKMINER_TEST_PARENT", std::process::id().to_string()),
            ("ZKMINER_TEST_SECRET", secret.display().to_string()),
            ("ZKMINER_TEST_JOURNAL", journal.display().to_string()),
            ("ZKMINER_TEST_OLD_LABEL", old_label.display().to_string()),
            ("ZKMINER_TEST_LOW_DIR", low_dir.display().to_string()),
            ("ZKMINER_TEST_MEDIUM_DIR", medium_dir.display().to_string()),
        ] {
            env.push((k.into(), v.into()));
        }
        let exe = std::env::current_exe().unwrap();
        let args = [
            "--ignored",
            "--exact",
            "windows_sandbox::tests::low_helper",
            "--nocapture",
            "--test-threads=1",
        ]
        .map(OsStr::new);
        let mut child = spawn(&exe, &args, &env, true).unwrap();
        assert!(child.is_low_integrity());
        // In a job of its own.
        let mut in_job = 0;
        // SAFETY: valid process and job handles.
        let ok = unsafe {
            IsProcessInJob(
                child.process.as_raw_handle(),
                child.job.as_raw_handle(),
                &mut in_job,
            )
        };
        assert!(ok != 0 && in_job != 0, "the worker is not in its job");
        let mut out = String::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        let status = child.wait().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(status.success(), "{status:?}\n{out}");
        assert!(out.contains("LEVEL 0x1000"), "not at Low:\n{out}");
        assert!(out.contains("OPEN_PARENT Err(true)"), "{out}");
        assert!(out.contains("READ_SECRET Err(Some(5))"), "{out}");
        assert!(out.contains("READ_JOURNAL Err(Some(5))"), "{out}");
        // Nor hold it open so that the miner cannot replace it, which a label without
        // no-execute-up lets a Low process do.
        assert!(out.contains("PIN_JOURNAL Err(Some(5))"), "{out}");
        assert!(out.contains("PIN_OLD_LABEL Ok(())"), "{out}");
        assert!(out.contains("WRITE_LOW Ok(())"), "{out}");
        assert!(out.contains("WRITE_MEDIUM Err(Some(5))"), "{out}");
    }

    /// The miner's state that holds no secret is closed to Low processes too: the slash latch and
    /// a waiting stop request, the seal records already in `pq-seals`, and what is written there
    /// and in `pq` afterwards. A home without the state directory gets none made.
    #[test]
    fn the_miners_state_files_are_closed_to_low_processes() {
        let home = tempfile::tempdir().unwrap();
        let state = home.path().join(".zkminer");
        label_state(&state);
        assert!(!state.exists());
        let record = state.join("pq-seals").join("job-1");
        std::fs::create_dir_all(&record).unwrap();
        let existing = [
            state.join("slash_latch.json"),
            state.join("stop-request"),
            record.join("seal.bin"),
        ];
        for file in &existing {
            std::fs::write(file, b"x").unwrap();
            assert!(!has_no_read_up_label(file).unwrap(), "{}", file.display());
        }
        // Held or rewritten by the miner and read again while workers run, from an older version:
        // labelled too (a Low process that locked a byte of one would make its reads fail).
        let rewritten = [
            state.join("miner.lock"),
            state.join("benchmarks.json"),
            state.join("sp1_vkeys.json"),
        ];
        for file in &rewritten {
            std::fs::write(file, b"{}").unwrap();
        }
        // A copy the operator made beside the key: closed too; a program beside the state is not
        // (an old layout's worker must stay loadable), nor a file in a directory of its own.
        let copy = state.join("key - Copy");
        std::fs::write(&copy, b"{}").unwrap();
        let program = state.join("old-worker.dll");
        std::fs::write(&program, b"MZ").unwrap();
        let other = state.join("provers").join("notes.txt");
        std::fs::create_dir_all(other.parent().unwrap()).unwrap();
        std::fs::write(&other, b"{}").unwrap();
        label_state(&state);
        assert!(has_no_read_up_label(&copy).unwrap());
        assert!(!has_no_read_up_label(&program).unwrap());
        for file in existing.iter().chain(&rewritten) {
            assert!(has_no_read_up_label(file).unwrap(), "{}", file.display());
        }
        for file in &existing {
            assert_eq!(std::fs::read(file).unwrap(), b"x");
        }
        let later = [
            record.join("groth16.bin"),
            state.join("pq").join("code-level16-1.bin"),
            state.join("logs").join("pages.log"),
            state.join("elfs").join("0xab.elf"),
        ];
        for file in &later {
            std::fs::write(file, b"y").unwrap();
            assert!(has_no_read_up_label(file).unwrap(), "{}", file.display());
        }
        assert!(!has_no_read_up_label(&other).unwrap());
    }

    /// At Low, on a state directory: its attributes, `create_dir_all` of the Low-writable
    /// `risc0-segments` and a file written there (what a risc0 worker does), listing it, reading a
    /// file made in it, loading a library from `provers` and one beside the state, and holding the
    /// directory with list access and no sharing (what would keep the miner from renaming into it):
    /// holding it, it says `HOLDING` and waits for its stdin to close.
    #[test]
    #[ignore = "run by the_state_directory_is_closed_and_new_files_are_born_closed"]
    fn low_state_helper() {
        use std::os::windows::fs::OpenOptionsExt;
        #[link(name = "kernel32")]
        extern "system" {
            // As `windows_crash` and `windows_telemetry` declare them.
            fn LoadLibraryExW(name: *const u16, file: isize, flags: u32) -> isize;
            fn FreeLibrary(module: isize) -> i32;
        }
        if std::env::var(HELPER).as_deref() != Ok("state") {
            return;
        }
        let state = PathBuf::from(std::env::var("ZKMINER_TEST_STATE").unwrap());
        let code = |r: io::Result<()>| r.map_err(|e| e.raw_os_error());
        let load = |path: PathBuf| {
            let name = wide(path.as_os_str());
            // SAFETY: a NUL-terminated path; a module loaded is freed at once.
            unsafe {
                let module = LoadLibraryExW(name.as_ptr(), 0, 0);
                if module == 0 {
                    return Err(GetLastError());
                }
                FreeLibrary(module);
                Ok(())
            }
        };
        println!("LEVEL {:#x}", integrity_level());
        println!("META {:?}", code(std::fs::metadata(&state).map(drop)));
        let segments = state.join("risc0-segments");
        println!("MKDIR {:?}", code(std::fs::create_dir_all(&segments)));
        println!(
            "WRITE_SEGMENTS {:?}",
            code(std::fs::write(segments.join("seg"), b"x"))
        );
        println!("LIST {:?}", code(std::fs::read_dir(&state).map(drop)));
        println!(
            "READ_FRESH {:?}",
            code(std::fs::read(state.join("fresh.env")).map(drop))
        );
        println!(
            "LOAD_PROVERS {:?}",
            load(state.join("provers").join("zk-test-lib.dll"))
        );
        println!("LOAD_BESIDE {:?}", load(state.join("zk-test-lib.dll")));
        const FILE_LIST_DIRECTORY: u32 = 0x1;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let held = std::fs::OpenOptions::new()
            .access_mode(FILE_LIST_DIRECTORY)
            .share_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(&state);
        println!(
            "PIN {:?}",
            held.as_ref().map(drop).map_err(|e| e.raw_os_error())
        );
        if held.is_ok() {
            println!("HOLDING");
            let _ = std::io::stdin().read(&mut [0u8; 1]);
        }
        println!("DONE");
    }

    /// Runs [`low_state_helper`] at Low on `state`; while it holds the directory, tries a save into
    /// it as the journal's (a labelled temporary file renamed over the journal). Its output, and the
    /// save's error code if it had to wait.
    fn low_state_run(state: &Path) -> (String, Option<Result<(), Option<i32>>>) {
        let mut child = low_helper_child(
            "windows_sandbox::tests::low_state_helper",
            &[
                (HELPER, "state".into()),
                ("ZKMINER_TEST_STATE", state.display().to_string()),
            ],
        );
        let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
        let mut out = String::new();
        let mut saved = None;
        for line in lines.by_ref() {
            let line = line.unwrap();
            out.push_str(&line);
            out.push('\n');
            if line == "HOLDING" {
                let (journal, tmp) = (state.join("job_journal.json"), state.join("journal.tmp"));
                saved = Some(
                    write_labelled_file(&tmp, b"{}")
                        .and_then(|()| std::fs::rename(&tmp, &journal))
                        .map_err(|e| e.raw_os_error()),
                );
                let _ = std::fs::remove_file(&tmp);
                drop(child.stdin.take());
            }
        }
        assert!(child.wait().unwrap().success(), "{out}");
        (out, saved)
    }

    /// The key file and config an older build left in `~/.zkminer` under its old label (no-read-up
    /// without no-execute-up, which a Low process reads through) are labelled anew at every start
    /// whatever the key's source now: after a new key was made in a config of its own, the old one
    /// still holds what is left on its address. Doctor names them until then.
    #[test]
    fn a_key_left_in_the_state_directory_is_labelled_whatever_the_key_source() {
        let home = tempfile::tempdir().unwrap();
        let state = home.path().join(".zkminer");
        std::fs::create_dir(&state).unwrap();
        let (key, config) = (state.join("key"), state.join("config.toml"));
        for file in [&key, &config] {
            std::fs::write(file, b"x").unwrap();
            set_label(file, "S:(ML;;NWNR;;;ME)").unwrap();
            assert!(!has_no_read_up_label(file).unwrap());
        }
        let journal = home.path().join("journal.json");
        let named: Vec<PathBuf> = secrets_unlabelled(None, home.path(), &journal, None)
            .into_iter()
            .filter(|(_, labellable)| *labellable == Ok(true))
            .map(|(path, _)| path)
            .collect();
        assert!(named.contains(&key) && named.contains(&config), "{named:?}");
        // Each named once, when the configured key file and config are the default ones.
        let twice = secrets_unlabelled(Some(&key), home.path(), &journal, Some(&config));
        for file in [&key, &config] {
            assert_eq!(
                twice.iter().filter(|(p, _)| p == file).count(),
                1,
                "{twice:?}"
            );
        }
        assert_eq!(
            label_secrets(None, Some(home.path()), &journal, None),
            Ok(())
        );
        assert!(has_no_read_up_label(&key).unwrap() && has_no_read_up_label(&config).unwrap());
        assert!(secrets_unlabelled(None, home.path(), &journal, None).is_empty());
    }

    /// `~/.zkminer` is labelled when it is a directory; a file of that name is none, a missing one
    /// is none, and one whose presence cannot be told is not taken for a missing one.
    #[test]
    fn a_state_directory_that_cannot_be_examined_is_not_taken_for_a_missing_one() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(state_dir_present(dir.path()), Ok(true));
        assert_eq!(state_dir_present(&dir.path().join("missing")), Ok(false));
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        assert_eq!(state_dir_present(&file), Ok(false));
        assert!(state_dir_present(&dir.path().join("n".repeat(300))).is_err());
    }

    /// `~/.zkminer` itself is closed to Low processes (no listing, no handle that would keep the
    /// miner from saving its journal: today's pin, shown first) and hands its label to the files
    /// made in it later, while a Low worker still makes and writes its `risc0-segments` there and
    /// loads its libraries from `provers`, which keeps a no-write-up label of its own; a library
    /// beside the state is born closed (the price of putting programs there).
    #[test]
    fn the_state_directory_is_closed_and_new_files_are_born_closed() {
        let home = tempfile::tempdir().unwrap();
        let state = home.path().join(".zkminer");
        let provers = state.join("provers");
        std::fs::create_dir_all(&provers).unwrap();
        label_low_writable(&state.join("risc0-segments")).unwrap();
        let journal = state.join("job_journal.json");
        write_labelled_file(&journal, b"{}").unwrap();
        // Unlabelled, a Low process holds the directory and the save into it fails.
        let (before, saved) = low_state_run(&state);
        assert!(before.contains("PIN Ok(())"), "{before}");
        assert_eq!(saved, Some(Err(Some(32))), "{before}");

        assert_eq!(
            label_secrets(None, Some(home.path()), &journal, None),
            Ok(())
        );
        // Made after the label: beside the state (closed) and in `provers` (open to Low reading).
        let library = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("version.dll");
        std::fs::copy(&library, provers.join("zk-test-lib.dll")).unwrap();
        std::fs::copy(&library, state.join("zk-test-lib.dll")).unwrap();
        std::fs::write(state.join("fresh.env"), b"RPC_URL=x").unwrap();
        assert!(has_no_read_up_label(&state.join("fresh.env")).unwrap());
        assert!(!has_no_read_up_label(&provers.join("zk-test-lib.dll")).unwrap());
        // A subdirectory made later gets nothing of it.
        let later = state.join("later");
        std::fs::create_dir(&later).unwrap();
        std::fs::write(later.join("f"), b"x").unwrap();
        assert!(!has_no_read_up_label(&later.join("f")).unwrap());
        assert!(secrets_unlabelled(None, home.path(), &journal, None).is_empty());

        let (after, saved) = low_state_run(&state);
        assert!(after.contains("LEVEL 0x1000"), "not at Low:\n{after}");
        assert_eq!(saved, None, "{after}");
        for line in [
            "META Ok(())",
            "MKDIR Ok(())",
            "WRITE_SEGMENTS Ok(())",
            "LIST Err(Some(5))",
            "READ_FRESH Err(Some(5))",
            "LOAD_PROVERS Ok(())",
            "LOAD_BESIDE Err(5)",
            "PIN Err(Some(5))",
        ] {
            assert!(after.contains(line), "{line}:\n{after}");
        }
        // And the journal is saved.
        write_labelled_file(&state.join("journal.tmp"), b"{}").unwrap();
        std::fs::rename(state.join("journal.tmp"), &journal).unwrap();
    }

    /// While the miner runs, a secret replaced by a save that writes a new file and renames it
    /// (which leaves it without the label), a broker file that lost its DACL and a command history
    /// made since are found at the next look, closed again and named; a copy of the key's variable
    /// in this user's registry environment refuses Low workers until it is gone.
    #[test]
    fn a_secret_replaced_while_the_miner_runs_is_closed_again() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        let appdata = root.path().join("appdata");
        let state = home.join(".zkminer");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::create_dir_all(history_dir(&appdata)).unwrap();
        let (key, config, journal) = (
            state.join("key"),
            state.join("config.toml"),
            state.join("job_journal.json"),
        );
        for f in [&key, &config, &journal] {
            write_labelled_file(f, b"not a key").unwrap();
        }
        let protected = Protected {
            key_file: Some(key.clone()),
            wallet: zkminer_config::config::WalletConfig::default(),
            journal: journal.clone(),
            config: Some(config.clone()),
            broker_files: Vec::new(),
            snapshots: Ok(()),
            live_ok: true,
            key_file_open: false,
        };
        let none = |_: &str| Vec::new();
        assert_eq!(
            recheck(&protected, Some(&home), Some(&appdata), none),
            (vec![state.clone()], Ok(())),
            "the directory is labelled at the first look"
        );
        assert_eq!(
            recheck(&protected, Some(&home), Some(&appdata), none),
            (Vec::new(), Ok(()))
        );
        // An editor's save: a new file written elsewhere, renamed over the config.
        let elsewhere = root.path().join("config.toml.new");
        std::fs::write(&elsewhere, b"[chain]").unwrap();
        std::fs::rename(&elsewhere, &config).unwrap();
        assert!(!has_no_read_up_label(&config).unwrap());
        let history = history_dir(&appdata).join("ConsoleHost_history.txt");
        let elsewhere = root.path().join("history.txt");
        std::fs::write(&elsewhere, b"ls\r\n").unwrap();
        std::fs::rename(&elsewhere, &history).unwrap();
        let (reopened, live) = recheck(&protected, Some(&home), Some(&appdata), none);
        assert_eq!(reopened, vec![config.clone(), history.clone()]);
        assert_eq!(live, Ok(()));
        assert!(has_no_read_up_label(&config).unwrap() && has_no_read_up_label(&history).unwrap());
        let page = secret_was_open(&config);
        assert!(
            page.contains("config.toml") && page.contains("rotate"),
            "{page}"
        );
        // A copy of the key's variable in the user's environment: refused until it is gone.
        let user = |name: &str| {
            vec![zkminer_config::wallet_win::KeyEnvCopy {
                location: format!(r"HKCU\Environment ({name})"),
                machine_wide: false,
            }]
        };
        let (_, live) = recheck(&protected, Some(&home), Some(&appdata), user);
        assert!(
            live.as_ref()
                .is_err_and(|why| why.contains(r"HKCU\Environment")),
            "{live:?}"
        );
        assert_eq!(
            recheck(&protected, Some(&home), Some(&appdata), none).1,
            Ok(())
        );
    }

    /// `icacls <path> <args>`, which must succeed.
    fn icacls(path: &Path, args: &[&str]) {
        let out = std::process::Command::new("icacls")
            .arg(path)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "icacls {args:?}: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    /// The file's DACL, as SDDL.
    fn dacl_of(path: &Path) -> String {
        const READ_CONTROL: u32 = 0x0002_0000;
        let file = open_for(path, READ_CONTROL).unwrap();
        let (mut dacl, mut descriptor) = (std::ptr::null_mut(), std::ptr::null_mut());
        // SAFETY: an open handle and out-pointers; the descriptor is owned at once.
        let status = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut descriptor,
            )
        };
        assert_eq!(status, 0);
        Descriptor(descriptor)
            .to_sddl(DACL_SECURITY_INFORMATION)
            .unwrap()
    }

    /// The witness broker's files are kept to the miner and the broker by their DACL alone:
    /// SYSTEM, the marker and the broker's own capability may be granted reading; this user, its
    /// groups, anyone else, and every other AppContainer SID may not (`ALL APPLICATION PACKAGES`
    /// would let the builder runner and the execute worker read the broker's provider keys).
    #[test]
    fn a_broker_file_is_kept_only_by_grants_a_low_worker_lacks() {
        let (marker, broker) = ("S-1-5-15", "S-1-15-3-1024-1-2-3");
        let ok = |sids: &[&str]| {
            kept_private(
                &sids.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                marker,
                broker,
            )
        };
        assert!(ok(&[]));
        assert!(ok(&["S-1-5-18", "S-1-5-15", "S-1-15-3-1024-1-2-3"]));
        assert!(!ok(&["S-1-5-18", "S-1-5-21-1-2-3-1001"]));
        assert!(!ok(&["S-1-5-32-544"]));
        assert!(!ok(&["S-1-3-4"]));
        assert!(!ok(&["S-1-1-0"]));
        assert!(!ok(&["S-1-15-2-1"]), "ALL APPLICATION PACKAGES");
        assert!(!ok(&["S-1-15-2-2"]));
        assert!(!ok(&["S-1-15-2-1-2-3-4-5-6-7"]), "a package");
        assert!(!ok(&["S-1-15-3-1024-9-9-9"]), "another capability");
        assert!(broker_file_sddl(
            "(XA;;FA;;;S-1-5-15;(Member_of {SID(S-1-5-21-1)}))",
            "S-1-15-3-9"
        )
        .starts_with("D:P(A;;FA;;;SY)(XA;;FA;;;S-1-5-15;"));
    }

    /// No witness sandbox starts while the miner's config can be opened by others (an AppContainer
    /// reads it through the label), a copy of the key's variable is kept in the registry, or a
    /// broker file is readable beyond the miner and the broker; each is said with its remedy.
    #[test]
    fn a_sandbox_is_refused_beside_what_an_appcontainer_could_read() {
        let guard = SandboxGuard {
            wallet: zkminer_config::config::WalletConfig::default(),
            config: Some(PathBuf::from(r"C:\Program Files\zkminer\config.toml")),
            broker_files: vec![PathBuf::from(r"C:\broker\rpc.key")],
            own: vec![PathBuf::from(r"C:\zk\key")],
        };
        let no_grants = |_: &Path| Ok(Vec::new());
        let none = |_: &Path| Ok(None);
        let no_copies = |_: &str| Vec::new();
        let private = |_: &[PathBuf]| Vec::new();
        assert_eq!(
            sandbox_reach(&guard, none, no_copies, private, no_grants),
            Ok(())
        );
        let open = |_: &Path| {
            Ok(Some(zkminer_config::wallet::KeyFileExposure {
                why: "an entry (allowed, rights 0x1200a9) for S-1-15-2-1 (ALL APPLICATION \
                      PACKAGES: every AppContainer)"
                    .into(),
                fix: r#"icacls "C:\Program Files\zkminer\config.toml" /inheritance:r"#.into(),
            }))
        };
        let why = sandbox_reach(&guard, open, no_copies, private, no_grants).unwrap_err();
        assert!(
            why.contains("config.toml can be opened by others")
                && why.contains("ALL APPLICATION PACKAGES")
                && why.contains("run `icacls"),
            "{why}"
        );
        let unreadable = |_: &Path| Err("the owner and ACL could not be read".to_string());
        assert!(sandbox_reach(&guard, unreadable, no_copies, private, no_grants).is_err());
        let a_copy = |var: &str| {
            vec![zkminer_config::wallet_win::KeyEnvCopy {
                location: format!(r"HKCU\Environment\{var}"),
                machine_wide: false,
            }]
        };
        let why = sandbox_reach(&guard, none, a_copy, private, no_grants).unwrap_err();
        assert!(
            why.contains(r"HKCU\Environment\ZKMINER_PRIVATE_KEY"),
            "{why}"
        );
        let exposed = |files: &[PathBuf]| vec![(files[0].clone(), Ok(true))];
        let why = sandbox_reach(&guard, none, no_copies, exposed, no_grants).unwrap_err();
        assert!(why.contains(r"C:\broker\rpc.key"), "{why}");
        let granted = |_: &Path| Ok(vec!["S-1-15-3-1024-1".to_string()]);
        let why = sandbox_reach(&guard, none, no_copies, private, granted).unwrap_err();
        assert!(
            why.contains(r"C:\zk\key grants AppContainers (S-1-15-3-1024-1)"),
            "{why}"
        );
    }

    /// The broker's config and key files get a DACL a Low worker cannot read through, the miner
    /// still can, and doctor finds nothing left; a copy the miner writes has it from its creation.
    #[test]
    fn the_broker_files_are_kept_from_low_workers() {
        if skipped_when_elevated("the broker files' DACL") {
            return;
        }
        let dir = std::env::temp_dir().join(format!("zkminer-broker-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("broker.toml");
        let key = dir.join("rpc.key");
        std::fs::write(&config, b"[broker]").unwrap();
        std::fs::write(&key, b"not a key").unwrap();
        let files = vec![config.clone(), key.clone(), dir.join("missing.key")];
        let before = broker_files_exposed(&files);
        let protected = protect_broker_files(&files);
        let after = broker_files_exposed(&files);
        let readable = std::fs::read(&key).map(|b| b == b"not a key");
        // Again, over the DACL it set: still this user's to change.
        let again = protect_broker_files(&files);
        let copy = dir.join("copy.toml");
        let written = write_broker_file(&copy, b"[copy]");
        let copy_exposed = broker_files_exposed(std::slice::from_ref(&copy));
        let mut child = low_helper_child(
            "windows_sandbox::tests::low_helper",
            &[
                (HELPER, "low".into()),
                ("ZKMINER_TEST_PARENT", std::process::id().to_string()),
                ("ZKMINER_TEST_SECRET", key.display().to_string()),
                ("ZKMINER_TEST_JOURNAL", copy.display().to_string()),
                ("ZKMINER_TEST_LOW_DIR", dir.display().to_string()),
                ("ZKMINER_TEST_MEDIUM_DIR", dir.display().to_string()),
            ],
        );
        let out = read_all(&mut child);
        let status = child.wait().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(before, vec![(config, Ok(true)), (key, Ok(true))]);
        assert_eq!(protected, Ok(()));
        assert!(after.is_empty(), "{after:?}");
        assert_eq!(readable.map_err(|e| e.raw_os_error()), Ok(true));
        assert_eq!(again, Ok(()));
        assert_eq!(written.map_err(|e| e.raw_os_error()), Ok(()));
        assert!(copy_exposed.is_empty(), "{copy_exposed:?}");
        assert!(status.success(), "{status:?}\n{out}");
        assert!(out.contains("READ_SECRET Err(Some(5))"), "{out}");
        assert!(out.contains("READ_JOURNAL Err(Some(5))"), "{out}");
    }

    /// The miner's config (its RPC URLs may carry a provider's key) is written labelled unreadable
    /// to Low processes from its creation, and stays so when written again over the old one.
    #[test]
    fn the_config_is_written_labelled() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let config = zkminer_config::ZkMinerConfig::default();
        config.save(Some(&path)).unwrap();
        assert!(has_no_read_up_label(&path).unwrap());
        config.save_template(Some(&path)).unwrap();
        assert!(has_no_read_up_label(&path).unwrap());
        assert!(zkminer_config::ZkMinerConfig::load(Some(&path)).is_ok());
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            1,
            "no temporary file left"
        );
        assert!(
            secrets_unlabelled(None, dir.path(), &dir.path().join("j"), Some(&path)).is_empty()
        );
    }

    /// KL1: a key file made private as the README said (`/inheritance:r /grant:r <account>:R`) no
    /// longer lets its user set the label directly, but its owner still labels it, leaves its DACL
    /// as it was, and a Low worker then cannot read it.
    #[test]
    fn a_private_key_file_is_still_labelled_by_its_owner() {
        if skipped_when_elevated("labelling a private key file") {
            return;
        }
        let dir = std::env::temp_dir().join(format!("zkminer-key-label-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("miner.key");
        std::fs::write(&key, b"not a key").unwrap();
        let user = zkminer_config::wallet::current_user_sid().unwrap();
        icacls(&key, &["/inheritance:r", "/grant:r", &format!("*{user}:R")]);
        let private = dacl_of(&key);
        let journal = dir.join("journal.json");
        let before = secrets_unlabelled(Some(&key), &dir, &journal, None);
        let direct = label_no_read_up(&key).map_err(|e| e.raw_os_error());
        let labelled = label_secret(&key);
        let label_held = has_no_read_up_label(&key).unwrap();
        let after = dacl_of(&key);
        let unlabelled_after = secrets_unlabelled(Some(&key), &dir, &journal, None);
        let mut child = low_helper_child(
            "windows_sandbox::tests::low_helper",
            &[
                (HELPER, "low".into()),
                ("ZKMINER_TEST_PARENT", std::process::id().to_string()),
                ("ZKMINER_TEST_SECRET", key.display().to_string()),
                ("ZKMINER_TEST_JOURNAL", journal.display().to_string()),
                ("ZKMINER_TEST_LOW_DIR", dir.display().to_string()),
                ("ZKMINER_TEST_MEDIUM_DIR", dir.display().to_string()),
            ],
        );
        let out = read_all(&mut child);
        let status = child.wait().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(direct, Err(Some(5)), "the direct label needs WRITE_OWNER");
        assert_eq!(labelled, Ok(()));
        assert!(label_held);
        assert_eq!(after, private, "the DACL was not put back");
        assert_eq!(
            before,
            vec![(key.clone(), Ok(true))],
            "doctor: labellable as its owner"
        );
        assert!(unlabelled_after.is_empty(), "{unlabelled_after:?}");
        assert!(status.success(), "{status:?}\n{out}");
        assert!(out.contains("READ_SECRET Err(Some(5))"), "{out}");
    }

    /// KL1: a key file this user can neither label nor, as its owner, open to labelling (its owner's
    /// rights taken away) is reported, with the remedy, and doctor finds it unlabelled.
    #[test]
    fn a_key_file_that_cannot_be_labelled_is_refused() {
        if skipped_when_elevated("labelling a key file its owner cannot open") {
            return;
        }
        let dir = std::env::temp_dir().join(format!("zkminer-key-nolabel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("miner.key");
        std::fs::write(&key, b"not a key").unwrap();
        let user = zkminer_config::wallet::current_user_sid().unwrap();
        icacls(
            &key,
            &[
                "/inheritance:r",
                "/grant:r",
                &format!("*{user}:R"),
                "/grant:r",
                "*S-1-3-4:R",
            ],
        );
        let journal = dir.join("job_journal.json");
        let refused = label_secrets(Some(&key), None, &journal, None);
        let unlabelled = secrets_unlabelled(Some(&key), &dir, &journal, None);
        let _ = std::fs::remove_dir_all(&dir);
        let why = refused.unwrap_err();
        assert!(
            why.contains("miner.key")
                && why.contains("no worker is started")
                && why.contains("(WO)"),
            "{why}"
        );
        assert_eq!(unlabelled, vec![(key, Ok(false))]);
    }

    /// A secret whose presence cannot be told is not taken for one that is not there: a path below
    /// a file is missing (skipped, as before), but one Windows refuses to look up (a name longer
    /// than a component may be: error 123) may be a file there, unlabelled, and refuses Low
    /// workers, for the key file and `.env` as for the broker's files, and `doctor` names it.
    #[test]
    fn a_secret_that_cannot_be_examined_is_not_taken_for_a_missing_one() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        let journal = dir.path().join("job_journal.json");
        let below_a_file = file.join("key");
        let unexaminable = dir.path().join("k".repeat(300));
        assert_eq!(
            label_secrets(Some(&below_a_file), None, &journal, None),
            Ok(())
        );
        assert_eq!(
            protect_broker_files(std::slice::from_ref(&below_a_file)),
            Ok(())
        );
        assert!(secrets_unlabelled(Some(&below_a_file), dir.path(), &journal, None).is_empty());
        assert!(broker_files_exposed(std::slice::from_ref(&below_a_file)).is_empty());

        let why = label_secrets(Some(&unexaminable), None, &journal, None).unwrap_err();
        assert!(
            why.contains("could not be examined") && why.contains("no worker is started"),
            "{why}"
        );
        let why = protect_broker_files(std::slice::from_ref(&unexaminable)).unwrap_err();
        assert!(why.contains("could not be examined"), "{why}");
        let doctor = secrets_unlabelled(Some(&unexaminable), dir.path(), &journal, None);
        assert!(
            matches!(&doctor[..], [(p, Err(e))] if *p == unexaminable && e.contains("examined")),
            "{doctor:?}"
        );
        let doctor = broker_files_exposed(std::slice::from_ref(&unexaminable));
        assert!(matches!(&doctor[..], [(_, Err(_))]), "{doctor:?}");
    }

    /// PowerShell's command histories are labelled unreadable to Low processes (never read), and a
    /// copy of an `env` key's variable in this user's registry environment refuses Low workers, and
    /// so does a machine-wide or service one. So does a copy left behind once the key moved to a key
    /// file (`init --import-env-key`), under the configured name or the one imported from: the
    /// remedy is then to delete it, the key being in the key file already.
    #[test]
    fn command_histories_are_labelled_and_a_user_registry_copy_refuses() {
        use zkminer_config::config::WalletConfig;
        use zkminer_config::wallet_win::KeyEnvCopy;
        let env_key = WalletConfig::default();
        let file_key = WalletConfig {
            key_source: "file".into(),
            key_file_path: Some(r"C:\Users\u\.zkminer\key".into()),
            imported_key_env_var: Some("MINER_KEY".into()),
            ..WalletConfig::default()
        };
        let dir = std::env::temp_dir().join(format!("zkminer-history-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let histories = dir
            .join("Microsoft")
            .join("Windows")
            .join("PowerShell")
            .join("PSReadLine");
        std::fs::create_dir_all(&histories).unwrap();
        let console = histories.join("ConsoleHost_history.txt");
        let code = histories.join("Visual Studio Code Host_history.txt");
        let other = histories.join("notes.txt");
        for f in [&console, &code, &other] {
            std::fs::write(f, b"Get-ChildItem\r\n").unwrap();
        }
        assert_eq!(command_histories(&dir), vec![console.clone(), code.clone()]);
        let none = |_: &str| Vec::new();
        assert_eq!(other_key_copies(Some(&env_key), Some(&dir), none), Ok(()));
        let labelled = [&console, &code].map(|f| has_no_read_up_label(f).unwrap());
        let other_labelled = has_no_read_up_label(&other).unwrap();
        // A history PowerShell starts later is born labelled: the directory hands it its label.
        let later = histories.join("Later Host_history.txt");
        std::fs::write(&later, b"Get-Date\r\n").unwrap();
        let later_labelled = has_no_read_up_label(&later).unwrap();

        let user = |name: &str| {
            vec![
                KeyEnvCopy {
                    location: format!(r"HKLM\SYSTEM\...\Environment ({name})"),
                    machine_wide: true,
                },
                KeyEnvCopy {
                    location: format!(r"HKCU\Environment ({name})"),
                    machine_wide: false,
                },
            ]
        };
        let refused = other_key_copies(Some(&env_key), None, user).unwrap_err();
        let machine = |name: &str| {
            vec![KeyEnvCopy {
                location: format!("HKLM ({name})"),
                machine_wide: true,
            }]
        };
        let machine_only = other_key_copies(Some(&env_key), None, machine).unwrap_err();
        let left_behind = other_key_copies(Some(&file_key), None, user).unwrap_err();
        let no_config = other_key_copies(None, None, user);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(labelled, [true, true]);
        assert!(later_labelled, "a history made later is born labelled");
        // The directory's label reaches what else is in it, which nothing at Low reads.
        assert!(other_labelled);
        assert!(
            refused.contains(r"HKCU\Environment (ZKMINER_PRIVATE_KEY)")
                && refused.contains("SetEnvironmentVariable('ZKMINER_PRIVATE_KEY', $null, 'User')")
                && refused.contains("no Low worker is started")
                && refused.contains("HKLM"),
            "{refused}"
        );
        // Review 7 WR-1/VWI-2: the key is copied into a key file and its address checked before
        // the copy is deleted; a new key is never the remedy.
        let import = refused.find("--import-env-key").expect("names the import");
        let delete = refused
            .find("SetEnvironmentVariable")
            .expect("names the delete");
        assert!(import < delete, "{refused}");
        assert!(!refused.contains("--generate-key"), "{refused}");
        // A machine-wide or service copy refuses them too: every user reads it, at Low as well.
        assert!(
            machine_only.contains("HKLM (ZKMINER_PRIVATE_KEY)")
                && machine_only.contains("every user of this PC")
                && machine_only.contains("no Low worker is started"),
            "{machine_only}"
        );
        // The key in a key file now: both names' copies refuse, and the remedy deletes them.
        assert!(
            left_behind.contains(r"HKCU\Environment (ZKMINER_PRIVATE_KEY)")
                && left_behind.contains(r"HKCU\Environment (MINER_KEY)")
                && left_behind.contains(r"the key file C:\Users\u\.zkminer\key")
                && left_behind.contains("SetEnvironmentVariable('MINER_KEY', $null, 'User')")
                && left_behind.contains("a full copy of a key")
                && !left_behind.contains("--import-env-key"),
            "{left_behind}"
        );
        assert_eq!(no_config, Ok(()));
        assert!(both(Err("a".into()), Err("b".into())).unwrap_err() == "a; b");
    }

    #[test]
    fn which_labels_keep_low_from_reading() {
        // What a file's label must hold to pass the read-back: no-execute-up too.
        assert!(label_closes_file_to_low("S:(ML;;NWNRNX;;;ME)"));
        assert!(label_closes_file_to_low("S:AI(ML;ID;NWNRNX;;;HI)"));
        assert!(!label_closes_file_to_low("S:(ML;;NWNR;;;ME)"));
        assert!(!label_closes_file_to_low("S:(ML;;NRNX;;;ME)"));
        assert!(!label_closes_file_to_low("S:(ML;;NWNRNX;;;LW)"));
        assert!(!label_closes_file_to_low("S:"));
        // What keeps a Low process from reading a copy: no-read-up and no-execute-up. No-read-up
        // alone (what builds before this release set) does not: an execute view reads the file.
        for (sddl, reads_stopped) in [
            ("S:(ML;;NWNRNX;;;ME)", true),
            ("S:(ML;;NRNX;;;ME)", true),
            ("S:AI(ML;ID;NXNRNW;;;HI)", true),
            ("S:(ML;;NWNR;;;ME)", false),
            ("S:(ML;;NRNW;;;HI)", false),
            ("S:(ML;;NR;;;ME)", false),
            ("S:(ML;;NWNX;;;ME)", false),
            ("S:(ML;;NX;;;ME)", false),
            ("S:(ML;;NW;;;ME)", false),
            ("S:(ML;;NWNRNX;;;LW)", false),
            // An inherit-only label does not apply to the object it is on.
            ("S:(ML;OIIO;NWNRNX;;;ME)", false),
            ("S:", false),
            ("", false),
        ] {
            assert_eq!(label_keeps_low_from_reading(sddl), reads_stopped, "{sddl}");
        }
        assert!(!label_closes_file_to_low("S:(ML;OIIO;NWNRNX;;;ME)"));
    }

    /// The same process at Medium: its environment and pipes work, it gets no handle it was not
    /// given, and it ends with its job.
    #[test]
    fn a_worker_gets_its_environment_and_pipes() {
        let env = vec![
            ("SystemRoot".into(), std::env::var_os("SystemRoot").unwrap()),
            ("ZKMINER_A".into(), "first".into()),
            ("zkminer_a".into(), "last wins".into()),
        ];
        let cmd = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("cmd.exe");
        let args = [
            "/v:on",
            "/c",
            "set ZKMINER_A & echo err 1>&2 & set /p X= & echo got !X!",
        ]
        .map(OsStr::new);
        let mut child = spawn(&cmd, &args, &env, false).unwrap();
        assert!(!child.is_low_integrity());
        {
            use std::io::Write;
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(b"hello\r\n").unwrap();
        }
        let mut out = String::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        let mut err = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut err)
            .unwrap();
        assert!(child.wait().unwrap().success());
        assert!(out.to_uppercase().contains("ZKMINER_A=LAST WINS"), "{out}");
        assert!(!out.contains("first"), "{out}");
        assert!(out.contains("got hello"), "{out}");
        assert!(err.contains("err"), "{err}");
        // A second one, waiting on its stdin, killed.
        let mut child = spawn(&cmd, &["/c", "set /p X="].map(OsStr::new), &env, false).unwrap();
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
    }

    /// The test binary at Low integrity as a worker would start, running only the ignored helper
    /// `test` with `vars` added.
    fn low_helper_child(test: &str, vars: &[(&str, String)]) -> WorkerChild {
        let mut env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
        env.extend(vars.iter().map(|(k, v)| (k.into(), v.into())));
        let args = [
            "--ignored",
            "--exact",
            test,
            "--nocapture",
            "--test-threads=1",
        ]
        .map(OsStr::new);
        spawn(&std::env::current_exe().unwrap(), &args, &env, true).unwrap()
    }

    fn read_all(child: &mut WorkerChild) -> String {
        let mut out = String::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        out
    }

    /// A process the miner starts with std on another thread while a worker is being created
    /// (`nvidia-smi`, the Medium install step) gets none of the worker's pipe ends: the worker's
    /// death is the end of its stream at once, not when that process exits.
    #[test]
    fn a_child_started_while_a_worker_is_created_holds_none_of_its_pipes() {
        let (tx, rx) = std::sync::mpsc::channel();
        TEST_IN_INHERIT_WINDOW.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                let other = std::thread::spawn(|| {
                    let mut sleeper = std::process::Command::new("ping");
                    sleeper
                        .args(["-n", "8", "127.0.0.1"])
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null());
                    zkminer_prover_protocol::proc::spawn(&mut sleeper)
                });
                // Long enough for the other thread's spawn to fall inside this moment.
                std::thread::sleep(std::time::Duration::from_millis(300));
                tx.send(other).unwrap();
            }));
        });
        let cmd = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("cmd.exe");
        let env = vec![("SystemRoot".into(), std::env::var_os("SystemRoot").unwrap())];
        let mut worker = spawn(&cmd, &["/c", "set /p X="].map(OsStr::new), &env, false).unwrap();
        let mut sleeper = rx.recv().unwrap().join().unwrap().unwrap();
        worker.kill().unwrap();
        let started = std::time::Instant::now();
        let mut out = Vec::new();
        let read = worker.stdout.take().unwrap().read_to_end(&mut out);
        let waited = started.elapsed();
        let _ = sleeper.kill();
        let _ = sleeper.wait();
        let _ = worker.wait();
        read.unwrap();
        assert!(
            waited < std::time::Duration::from_secs(2),
            "the dead worker's stream ended only {waited:?} later, when the other child exited"
        );
    }

    /// The miner opens a worker pipe's client end itself, anonymous to the server end: whoever holds
    /// that end gets no token of the miner's to impersonate it with.
    #[test]
    fn a_pipe_client_end_is_anonymous_to_its_server() {
        use std::io::Write;
        #[link(name = "advapi32")]
        extern "system" {
            fn ImpersonateNamedPipeClient(pipe: Handle) -> i32;
            fn OpenThreadToken(
                thread: Handle,
                access: u32,
                as_self: i32,
                token: *mut Handle,
            ) -> i32;
            fn RevertToSelf() -> i32;
        }
        const TOKEN_QUERY: u32 = 0x0008;
        // The child writes, the miner reads: a byte through, so the server end may impersonate.
        let (theirs, ours) = pipe(false).unwrap();
        let mut client = std::fs::File::from(theirs);
        client.write_all(b"x").unwrap();
        let mut server = ChildStdout::from(ours);
        let mut byte = [0u8; 1];
        server.read_exact(&mut byte).unwrap();
        let handle = server.as_raw_handle() as usize;
        // On a thread of its own, which the impersonation changes.
        let got = std::thread::spawn(move || {
            // SAFETY: plain advapi32 calls on a live pipe handle; a token opened is closed at once,
            // and the thread reverts before it ends.
            unsafe {
                if ImpersonateNamedPipeClient(handle as Handle) == 0 {
                    return Err(GetLastError());
                }
                let mut token: Handle = std::ptr::null_mut();
                let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token);
                let error = GetLastError();
                RevertToSelf();
                if opened != 0 {
                    drop(OwnedHandle::from_raw_handle(token));
                    return Ok(());
                }
                Err(error)
            }
        })
        .join()
        .unwrap();
        drop(client);
        // ERROR_CANT_OPEN_ANONYMOUS: the impersonation is anonymous.
        assert_eq!(got, Err(1347), "the server end impersonated the miner");
    }

    /// A worker that asks for `ZKMINER_TEST_ALLOC_MIB` MiB at once and writes it, as SP1's executor
    /// builds the buffer a guest's `write` names.
    #[test]
    #[ignore = "run by a_measure_workers_job_refuses_memory_past_its_limit"]
    fn allocating_helper() {
        if std::env::var(HELPER).as_deref() != Ok("alloc") {
            return;
        }
        let mib: usize = std::env::var("ZKMINER_TEST_ALLOC_MIB")
            .unwrap()
            .parse()
            .unwrap();
        let buffer = std::hint::black_box(vec![1u8; mib << 20]);
        println!("ALLOCATED {}", buffer.len());
    }

    /// A worker that holds `ZKMINER_TEST_HOLD_MIB` MiB of its own and a pagefile-backed section of
    /// `ZKMINER_TEST_SECTION_MIB` MiB (what memmap2's anonymous map makes, here never mapped), says
    /// so, and waits for its stdin to close.
    #[test]
    #[ignore = "run by a_workers_job_is_read_whole_sections_included"]
    fn holding_helper() {
        if std::env::var(HELPER).as_deref() != Ok("hold") {
            return;
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn CreateFileMappingW(
                file: Handle,
                attributes: *const c_void,
                protect: u32,
                size_high: u32,
                size_low: u32,
                name: *const u16,
            ) -> Handle;
        }
        const PAGE_READWRITE: u32 = 0x04;
        let mib = |var: &str| std::env::var(var).unwrap().parse::<u64>().unwrap() << 20;
        let held = std::hint::black_box(vec![1u8; mib("ZKMINER_TEST_HOLD_MIB") as usize]);
        let size = mib("ZKMINER_TEST_SECTION_MIB");
        // SAFETY: a pagefile-backed section of `size` bytes, held (never closed) until exit.
        let section = unsafe {
            CreateFileMappingW(
                -1isize as Handle,
                std::ptr::null(),
                PAGE_READWRITE,
                (size >> 32) as u32,
                size as u32,
                std::ptr::null(),
            )
        };
        assert!(!section.is_null());
        println!("HELD {}", held.len());
        let _ = std::io::stdin().read(&mut [0u8; 1]);
    }

    /// What a worker holds is read by its job, whole: its private commit by the job's own
    /// accounting, and the pagefile-backed sections it holds, which no private figure shows (SP1's
    /// executor maps its trace chunks so). And the miner's processes together hold at least as
    /// much.
    #[test]
    fn a_workers_job_is_read_whole_sections_included() {
        const MIB: u64 = 1 << 20;
        let mut env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
        env.push((HELPER.into(), "hold".into()));
        env.push(("ZKMINER_TEST_HOLD_MIB".into(), "64".into()));
        env.push(("ZKMINER_TEST_SECTION_MIB".into(), "256".into()));
        let args = [
            "--ignored",
            "--exact",
            "windows_sandbox::tests::holding_helper",
            "--nocapture",
            "--test-threads=1",
        ]
        .map(OsStr::new);
        let mut child = spawn(&std::env::current_exe().unwrap(), &args, &env, false).unwrap();
        let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        // After the test harness's own words on the same line.
        while !line.contains("HELD ") {
            line.clear();
            assert!(out.read_line(&mut line).unwrap() > 0, "it ended first");
        }
        let held = crate::memory::job_commit_of(child.id()).expect("its job");
        let ours = crate::memory::ours_now();
        let accounted = crate::windows_job::job_private_commit(
            &crate::netwatch::job_of(child.id()).expect("its job, while the handle holds it"),
        );
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        assert!(held.complete, "{held:?}");
        assert!(held.private >= 64 * MIB, "{held:?}");
        assert!(held.shared >= 256 * MIB, "{held:?}");
        assert!(held.ram >= 64 * MIB, "{held:?}");
        assert!(
            ours.private >= held.private && ours.shared >= held.shared,
            "{ours:?}"
        );
        let (job_now, job_peak) = accounted.expect("the job's own accounting");
        assert!(
            job_now >= 64 * MIB && job_now <= job_peak,
            "{job_now} {job_peak}"
        );
    }

    /// A worker started with a commit limit on its job (a measure worker, `spawn_worker_limited`)
    /// that asks for more than the limit is refused it and dies of it, and the miner learns that the
    /// limit was hit from the job itself, not from anything the worker says. One that stays under
    /// the limit runs as before, and nothing is reported for it.
    #[test]
    fn a_measure_workers_job_refuses_memory_past_its_limit() {
        const LIMIT: u64 = 256 << 20;
        let run = |mib: u64| {
            let mut env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
            env.push((HELPER.into(), "alloc".into()));
            env.push(("ZKMINER_TEST_ALLOC_MIB".into(), mib.to_string().into()));
            let args = [
                "--ignored",
                "--exact",
                "windows_sandbox::tests::allocating_helper",
                "--nocapture",
                "--test-threads=1",
            ]
            .map(OsStr::new);
            let mut child = spawn_limited(
                &std::env::current_exe().unwrap(),
                &args,
                &env,
                false,
                Some(LIMIT),
            )
            .unwrap();
            let out = read_all(&mut child);
            let status = child.wait().unwrap();
            (status, out, child.memory_limit_hit())
        };
        let (status, out, hit) = run(1024);
        assert!(!status.success(), "{out}");
        assert!(!out.contains("ALLOCATED"), "{out}");
        assert_eq!(hit, Some(LIMIT), "the job's port did not report the limit");
        let (status, out, hit) = run(16);
        assert!(status.success(), "{out}");
        assert!(out.contains("ALLOCATED 16777216"), "{out}");
        assert_eq!(hit, None);
    }

    /// A worker's pipe exists for a moment before the miner connects its own end, and has one
    /// instance: whoever opens it first has it, and the worker is then not started. A Low process
    /// of this user (another worker) cannot open it with any access, and its name cannot be
    /// guessed; the miner still connects.
    #[test]
    fn a_workers_pipe_cannot_be_taken_by_a_low_process() {
        let (a, b) = (pipe_name(), pipe_name());
        assert_ne!(a, b);
        let random = |name: &str| name.rsplit('-').next().unwrap().to_string();
        assert!(
            random(&a).len() == 32 && random(&a) != random(&b),
            "{a} {b}"
        );
        for child_reads in [false, true] {
            let name = pipe_name();
            let _ours = pipe_server(&name, child_reads).unwrap();
            // The name is used: a second pipe of it is refused.
            assert!(pipe_server(&name, child_reads).is_err());
            let mut low = low_helper_child(
                "windows_sandbox::tests::low_helper",
                &[
                    (HELPER, "low".into()),
                    ("ZKMINER_TEST_PARENT", std::process::id().to_string()),
                    ("ZKMINER_TEST_SECRET", "absent".into()),
                    ("ZKMINER_TEST_JOURNAL", "absent".into()),
                    ("ZKMINER_TEST_LOW_DIR", "absent".into()),
                    ("ZKMINER_TEST_MEDIUM_DIR", "absent".into()),
                    ("ZKMINER_TEST_PIPE", name.clone()),
                ],
            );
            let out = read_all(&mut low);
            assert!(low.wait().unwrap().success(), "{out}");
            assert!(out.contains("LEVEL 0x1000"), "not at Low:\n{out}");
            for what in ["ATTRIBUTES", "EXECUTE", "READ"] {
                assert!(out.contains(&format!("PIPE_{what} Err(Some(5))")), "{out}");
            }
            pipe_client(&name, child_reads).unwrap();
        }
    }

    /// A Low worker that waits for its stdin to close.
    #[test]
    #[ignore = "run by low_workers_cannot_open_each_other"]
    fn low_waiting_helper() {
        if std::env::var(HELPER).as_deref() != Ok("wait") {
            return;
        }
        let _ = std::io::stdin().read(&mut [0u8; 1]);
    }

    /// A Low worker that says which rights on the process `ZKMINER_TEST_TARGET` it got.
    #[test]
    #[ignore = "run by low_workers_cannot_open_each_other"]
    fn low_probing_helper() {
        if std::env::var(HELPER).as_deref() != Ok("probe") {
            return;
        }
        const PROCESS_VM_OPERATION: u32 = 0x0008;
        const PROCESS_DUP_HANDLE: u32 = 0x0040;
        const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
        let target: u32 = std::env::var("ZKMINER_TEST_TARGET")
            .unwrap()
            .parse()
            .unwrap();
        println!("LEVEL {:#x}", integrity_level());
        for (what, access) in [
            ("VM_READ", PROCESS_VM_READ),
            ("VM_WRITE", PROCESS_VM_WRITE | PROCESS_VM_OPERATION),
            ("CREATE_THREAD", PROCESS_CREATE_THREAD),
            ("DUP_HANDLE", PROCESS_DUP_HANDLE),
            ("SUSPEND_RESUME", PROCESS_SUSPEND_RESUME),
            ("TERMINATE", PROCESS_TERMINATE),
            ("SYNCHRONIZE", SYNCHRONIZE),
            ("WRITE_DAC", WRITE_DAC),
            ("CREATE_PROCESS", 0x0080),
            ("QUERY", PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE),
        ] {
            println!("OPEN {what} {:?}", open_process(target, access));
        }
        // And the threads `ZKMINER_TEST_TARGET_THREADS` (ids, comma-separated), if given.
        let threads = std::env::var("ZKMINER_TEST_TARGET_THREADS").unwrap_or_default();
        for tid in threads.split(',').filter_map(|t| t.parse::<u32>().ok()) {
            const THREAD_SUSPEND_RESUME: u32 = 0x0002;
            for (what, access) in [
                (
                    "CONTEXT",
                    THREAD_SET_CONTEXT | THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME,
                ),
                ("ALL", THREAD_ALL_ACCESS),
                ("QUERY", THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE),
            ] {
                println!("THREAD {tid} {what} {:?}", open_thread(tid, access));
            }
        }
    }

    /// A Low worker as the workers start (`zkminer_prover_protocol::threads::lock_threads`) that,
    /// once running, starts a thread and a process (as SP1's worker starts its server), says their
    /// ids, then waits for its stdin to close and ends its process.
    #[test]
    #[ignore = "run by threads_a_low_worker_starts_later_are_closed_to_its_siblings"]
    fn low_later_helper() {
        if std::env::var(HELPER).as_deref() != Ok("later") {
            return;
        }
        zkminer_prover_protocol::threads::lock_threads().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            // SAFETY: plain kernel32 call.
            tx.send(unsafe { GetCurrentThreadId() }).unwrap();
            std::thread::sleep(std::time::Duration::from_secs(60));
        });
        let tid = rx.recv().unwrap();
        // The worker itself still opens its own thread by its id, to see it.
        println!(
            "OWN_THREAD {:?}",
            open_thread(tid, THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE)
        );
        let mut child = std::process::Command::new("cmd")
            .args(["/c", "set /p X="])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        println!("READY later={tid} child={}", child.id());
        let _ = std::io::stdin().read(&mut [0u8; 1]);
        println!(
            "KILL_CHILD {:?}",
            child.kill().map_err(|e| e.raw_os_error())
        );
        println!("WAIT_CHILD {:?}", child.wait().map(|s| s.success()).ok());
        drop(thread);
    }

    /// RL2: a thread a Low worker starts once running is closed to another Low worker as its first
    /// thread is: no context, no suspending, no end; only seeing it. The worker still starts and
    /// ends a process of its own.
    #[test]
    fn threads_a_low_worker_starts_later_are_closed_to_its_siblings() {
        let mut worker = low_helper_child(
            "windows_sandbox::tests::low_later_helper",
            &[(HELPER, "later".into())],
        );
        let mut stdout = std::io::BufReader::new(worker.stdout.take().unwrap());
        let mut out = String::new();
        let mut line = String::new();
        while !line.contains("READY") {
            line.clear();
            assert!(
                stdout.read_line(&mut line).unwrap() > 0,
                "the helper ended early:\n{out}"
            );
            out.push_str(&line);
        }
        let later: u32 = line
            .split_whitespace()
            .find_map(|w| w.strip_prefix("later="))
            .unwrap_or_else(|| panic!("no thread id in {line:?}"))
            .parse()
            .unwrap();
        let mut probe = low_helper_child(
            "windows_sandbox::tests::low_probing_helper",
            &[
                (HELPER, "probe".into()),
                ("ZKMINER_TEST_TARGET", worker.id().to_string()),
                ("ZKMINER_TEST_TARGET_THREADS", later.to_string()),
            ],
        );
        let probed_out = read_all(&mut probe);
        let probed = probe.wait().unwrap();
        drop(worker.stdin.take());
        stdout.read_to_string(&mut out).unwrap();
        let status = worker.wait().unwrap();
        assert!(status.success(), "{status:?}\n{out}");
        assert!(probed.success(), "{probed:?}\n{probed_out}");
        assert!(
            probed_out.contains("LEVEL 0x1000"),
            "the probe is not at Low:\n{probed_out}"
        );
        for what in ["CONTEXT", "ALL"] {
            assert!(
                probed_out.contains(&format!("THREAD {later} {what} Err({ERROR_ACCESS_DENIED})")),
                "the later thread's {what} was not refused:\n{probed_out}"
            );
        }
        assert!(
            probed_out.contains(&format!("THREAD {later} QUERY Ok(())")),
            "{probed_out}"
        );
        assert!(out.contains("OWN_THREAD Ok(())"), "{out}");
        assert!(out.contains("KILL_CHILD Ok(())"), "{out}");
        assert!(out.contains("WAIT_CHILD Some(false)"), "{out}");
    }

    /// A process a Low worker starts (as SP1's worker starts its server) is closed to another Low
    /// worker as it joins the workers' job: no reading its memory, no taking its handles, no naming
    /// it as the parent of a process (which would join that worker's job), no changing that back;
    /// only seeing it and ending it, as SECURITY.md says.
    #[test]
    fn a_process_a_low_worker_starts_is_closed_to_its_siblings() {
        let mut worker = low_helper_child(
            "windows_sandbox::tests::low_later_helper",
            &[(HELPER, "later".into())],
        );
        let mut stdout = std::io::BufReader::new(worker.stdout.take().unwrap());
        let mut out = String::new();
        let mut line = String::new();
        while !line.contains("READY") {
            line.clear();
            assert!(
                stdout.read_line(&mut line).unwrap() > 0,
                "the helper ended early:\n{out}"
            );
            out.push_str(&line);
        }
        let child: u32 = line
            .split_whitespace()
            .find_map(|w| w.strip_prefix("child="))
            .unwrap_or_else(|| panic!("no child pid in {line:?}"))
            .parse()
            .unwrap();
        // The watch acts as the child joins; give it a moment.
        std::thread::sleep(std::time::Duration::from_millis(500));
        let mut probe = low_helper_child(
            "windows_sandbox::tests::low_probing_helper",
            &[
                (HELPER, "probe".into()),
                ("ZKMINER_TEST_TARGET", child.to_string()),
            ],
        );
        let probed_out = read_all(&mut probe);
        let probed = probe.wait().unwrap();
        drop(worker.stdin.take());
        stdout.read_to_string(&mut out).unwrap();
        let status = worker.wait().unwrap();
        assert!(status.success(), "{status:?}\n{out}");
        assert!(probed.success(), "{probed:?}\n{probed_out}");
        assert!(
            probed_out.contains("LEVEL 0x1000"),
            "the probe is not at Low:\n{probed_out}"
        );
        for what in [
            "VM_READ",
            "VM_WRITE",
            "CREATE_THREAD",
            "DUP_HANDLE",
            "WRITE_DAC",
            "CREATE_PROCESS",
        ] {
            assert!(
                probed_out.contains(&format!("OPEN {what} Err({ERROR_ACCESS_DENIED})")),
                "{what} was not refused on the worker's child:\n{probed_out}"
            );
        }
        for what in ["TERMINATE", "QUERY"] {
            assert!(
                probed_out.contains(&format!("OPEN {what} Ok(())")),
                "{probed_out}"
            );
        }
        assert!(out.contains("KILL_CHILD Ok(())"), "{out}");
    }

    /// The ids of this process's threads that it may open to see, found through its own process
    /// handle (`NtGetNextThread`): what a Low worker can list of itself, whatever label its process
    /// object carries. Its first thread, which the miner labels Medium, is not among them.
    fn own_thread_ids() -> Vec<u32> {
        #[link(name = "ntdll")]
        extern "system" {
            fn NtGetNextThread(
                process: Handle,
                thread: Handle,
                access: u32,
                attributes: u32,
                flags: u32,
                next: *mut Handle,
            ) -> i32;
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetThreadId(thread: Handle) -> u32;
        }
        let mut ids = Vec::new();
        let mut previous: Option<OwnedHandle> = None;
        loop {
            let mut next: Handle = std::ptr::null_mut();
            let from = previous
                .as_ref()
                .map_or(std::ptr::null_mut(), |h| h.as_raw_handle());
            // SAFETY: this process's pseudo-handle and a thread handle of ours (or none); the next
            // one is owned at once.
            let status = unsafe {
                NtGetNextThread(
                    GetCurrentProcess(),
                    from,
                    THREAD_QUERY_LIMITED_INFORMATION,
                    0,
                    0,
                    &mut next,
                )
            };
            if status != 0 {
                return ids;
            }
            // SAFETY: just returned, and ours.
            let next = unsafe { OwnedHandle::from_raw_handle(next) };
            // SAFETY: a valid thread handle.
            ids.push(unsafe { GetThreadId(next.as_raw_handle()) });
            previous = Some(next);
        }
    }

    /// A Low worker with a thread that runs before it closes its threads, as the loader's own
    /// workers do when `main` starts: it closes them as the workers do
    /// (`zkminer_prover_protocol::threads::lock_threads`), says that thread's id and every thread
    /// id it can list of itself, then waits for its stdin to close.
    #[test]
    #[ignore = "run by threads_a_low_worker_had_before_it_closed_them_are_closed_to_its_siblings"]
    fn low_early_thread_helper() {
        if std::env::var(HELPER).as_deref() != Ok("early") {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let (end_tx, end_rx) = std::sync::mpsc::channel::<()>();
        let early = std::thread::spawn(move || {
            // SAFETY: plain kernel32 call.
            tx.send(unsafe { GetCurrentThreadId() }).unwrap();
            let _ = end_rx.recv();
        });
        let early_tid = rx.recv().unwrap();
        zkminer_prover_protocol::threads::lock_threads().unwrap();
        let ids: Vec<String> = own_thread_ids().iter().map(u32::to_string).collect();
        println!("READY early={early_tid} threads={}", ids.join(","));
        let _ = std::io::stdin().read(&mut [0u8; 1]);
        drop(end_tx);
        early.join().unwrap();
    }

    /// The threads a Low worker has before its `main` closes them (the loader's own workers, which
    /// never run the thread-attach hook) are closed to another Low worker too: no context, no
    /// suspending. Its own thread list is no help there: the miner's label on its process object
    /// hides all of its threads from it in a system-wide snapshot.
    #[test]
    fn threads_a_low_worker_had_before_it_closed_them_are_closed_to_its_siblings() {
        let mut worker = low_helper_child(
            "windows_sandbox::tests::low_early_thread_helper",
            &[(HELPER, "early".into())],
        );
        let mut stdout = std::io::BufReader::new(worker.stdout.take().unwrap());
        let mut out = String::new();
        let mut line = String::new();
        while !line.contains("READY") {
            line.clear();
            assert!(
                stdout.read_line(&mut line).unwrap() > 0,
                "the helper ended early:\n{out}"
            );
            out.push_str(&line);
        }
        let field = |name: &str| -> String {
            line.split_whitespace()
                .find_map(|w| w.strip_prefix(&format!("{name}=")))
                .unwrap_or_else(|| panic!("no {name} in {line:?}"))
                .to_string()
        };
        let early: u32 = field("early").parse().unwrap();
        let threads: Vec<u32> = field("threads")
            .split(',')
            .filter_map(|t| t.parse().ok())
            .collect();
        assert!(
            threads.contains(&early),
            "the worker does not list its own thread {early}: {line:?}"
        );
        let mut probe = low_helper_child(
            "windows_sandbox::tests::low_probing_helper",
            &[
                (HELPER, "probe".into()),
                ("ZKMINER_TEST_TARGET", worker.id().to_string()),
                (
                    "ZKMINER_TEST_TARGET_THREADS",
                    threads
                        .iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(","),
                ),
            ],
        );
        let probed_out = read_all(&mut probe);
        let probed = probe.wait().unwrap();
        drop(worker.stdin.take());
        stdout.read_to_string(&mut out).unwrap();
        let status = worker.wait().unwrap();
        assert!(status.success(), "{status:?}\n{out}");
        assert!(probed.success(), "{probed:?}\n{probed_out}");
        assert!(
            probed_out.contains("LEVEL 0x1000"),
            "the probe is not at Low:\n{probed_out}"
        );
        const ERROR_INVALID_PARAMETER: u32 = 87;
        for tid in &threads {
            for what in ["CONTEXT", "ALL"] {
                let refused = format!("THREAD {tid} {what} Err({ERROR_ACCESS_DENIED})");
                // A loader's worker may end meanwhile; the early thread waits for the end.
                let gone = format!("THREAD {tid} {what} Err({ERROR_INVALID_PARAMETER})");
                assert!(
                    probed_out.contains(&refused) || (*tid != early && probed_out.contains(&gone)),
                    "thread {tid}'s {what} was not refused:\n{probed_out}"
                );
            }
        }
    }

    /// Put in a job that sets the user-interface limits `ZKMINER_TEST_UI_LIMITS` (as a launcher
    /// might start the miner), it joins the miner's job as the miner does, then starts a worker,
    /// at Medium and at Low, and says what became of each.
    #[test]
    #[ignore = "run by a_worker_is_never_started_outside_its_job"]
    fn ui_limited_starter_helper() {
        if std::env::var(HELPER).as_deref() != Ok("ui-job") {
            return;
        }
        // As `windows_job` declares them (one signature per symbol in a crate).
        #[link(name = "kernel32")]
        extern "system" {
            fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> *mut c_void;
            fn SetInformationJobObject(
                job: *mut c_void,
                class: i32,
                info: *const c_void,
                length: u32,
            ) -> i32;
            fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
        }
        const JOB_OBJECT_BASIC_UI_RESTRICTIONS: i32 = 4;
        let limits: u32 = std::env::var("ZKMINER_TEST_UI_LIMITS")
            .unwrap()
            .parse()
            .unwrap();
        // SAFETY: plain kernel32 calls; the starter's job is kept open for this process's life.
        let joined = unsafe {
            let outer = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
            assert!(!outer.is_null(), "{}", io::Error::last_os_error());
            assert!(
                SetInformationJobObject(
                    outer,
                    JOB_OBJECT_BASIC_UI_RESTRICTIONS,
                    (&limits as *const u32).cast(),
                    4,
                ) != 0,
                "{}",
                io::Error::last_os_error()
            );
            AssignProcessToJobObject(outer, GetCurrentProcess()) != 0
        };
        if !joined {
            println!("OUTER {:?}", io::Error::last_os_error().raw_os_error());
            return;
        }
        crate::windows_job::join();
        println!("STARTER {:?}", crate::windows_job::starter_job_ui_limits());
        let cmd = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("cmd.exe");
        let env: Vec<_> = std::env::vars_os().collect();
        for low in [false, true] {
            match spawn(&cmd, &["/c", "exit 0"].map(OsStr::new), &env, low) {
                Ok(mut child) => {
                    let mut in_job = 0;
                    // SAFETY: valid process and job handles.
                    let ok = unsafe {
                        IsProcessInJob(
                            child.process.as_raw_handle(),
                            child.job.as_raw_handle(),
                            &mut in_job,
                        )
                    };
                    println!(
                        "SPAWN low={low} Ok in_job={} ui={:#x}",
                        ok != 0 && in_job != 0,
                        job_ui_class(child.job.as_raw_handle())
                    );
                    let _ = child.kill();
                    let _ = child.wait();
                }
                Err(e) => println!("SPAWN low={low} Err({:?})", e.raw_os_error()),
            }
        }
    }

    /// A Low worker that tries to raise its own priority class, and says the class it then has.
    #[test]
    #[ignore = "run by a_worker_keeps_the_normal_priority_class_under_the_workers_cap"]
    fn priority_raising_helper() {
        if std::env::var(HELPER).as_deref() != Ok("priority") {
            return;
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn SetPriorityClass(process: Handle, class: u32) -> i32;
            fn GetPriorityClass(process: Handle) -> u32;
        }
        const HIGH_PRIORITY_CLASS: u32 = 0x80;
        // SAFETY: plain kernel32 calls on this process's pseudo-handle.
        unsafe {
            SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
            println!("CLASS {:#x}", GetPriorityClass(GetCurrentProcess()));
        }
    }

    /// Every worker is in the job all workers share (`windows_job::workers_job`): a Low worker's
    /// raise of its own priority class has no effect there, and the job's CPU cap is set to all
    /// of the machine but one logical CPU.
    #[test]
    fn a_worker_keeps_the_normal_priority_class_under_the_workers_cap() {
        #[link(name = "kernel32")]
        extern "system" {
            fn QueryInformationJobObject(
                job: Handle,
                class: i32,
                info: *mut c_void,
                length: u32,
                returned: *mut u32,
            ) -> i32;
            fn GetActiveProcessorCount(group: u16) -> u32;
        }
        const NORMAL_PRIORITY_CLASS: u32 = 0x20;
        const JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION: i32 = 15;
        let mut worker = low_helper_child(
            "windows_sandbox::tests::priority_raising_helper",
            &[(HELPER, "priority".into())],
        );
        let workers = crate::windows_job::workers_job().unwrap();
        let mut in_workers = 0;
        // SAFETY: valid process and job handles.
        let ok =
            unsafe { IsProcessInJob(worker.process.as_raw_handle(), workers, &mut in_workers) };
        let out = read_all(&mut worker);
        let status = worker.wait().unwrap();
        assert!(status.success(), "{status:?}\n{out}");
        assert!(
            ok != 0 && in_workers != 0,
            "the worker is not in the workers' job"
        );
        assert!(
            out.contains(&format!("CLASS {NORMAL_PRIORITY_CLASS:#x}")),
            "a worker raised its priority class:\n{out}"
        );
        let mut cap = [0u32; 2];
        // SAFETY: a valid job handle and a buffer of the size given.
        let read = unsafe {
            QueryInformationJobObject(
                workers,
                JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION,
                cap.as_mut_ptr().cast(),
                std::mem::size_of_val(&cap) as u32,
                std::ptr::null_mut(),
            )
        };
        assert!(read != 0, "{}", io::Error::last_os_error());
        // Enabled and a hard cap, at all of the machine but one logical CPU.
        assert_eq!(cap[0] & 0x5, 0x5, "{cap:?}");
        // SAFETY: a plain kernel32 call.
        let cpus = unsafe { GetActiveProcessorCount(0xFFFF) };
        assert_eq!(cap[1], crate::windows_job::workers_cpu_rate(cpus));
    }

    /// Windows' refusals of a program for good (application control, Defender, the file gone,
    /// the job it will not nest) are declines; a passing failure is not.
    #[test]
    fn an_app_control_refusal_declines_the_backend() {
        for code in [225, 226, 577, 1260, 4551, 4556, 4559, 4580, 4582, 2, 3, 50] {
            let e = decline(io::Error::from_raw_os_error(code));
            assert!(refuses_this_binary(code), "{code}");
            assert!(
                e.to_string()
                    .starts_with(zkminer_prover_protocol::types::WORKER_DECLINED),
                "{e}"
            );
        }
        for code in [5, 8, 1450, 1455, 87, 193] {
            assert!(!refuses_this_binary(code), "{code}");
        }
        for status in [0xC0E9_0002u32, 0xC0E9_000B, 0xC000_0361, 0xC000_0906] {
            assert!(is_app_control_status(status as i32), "{status:#x}");
        }
        // As the shared classification has it (windows_program): not application control.
        for status in [0xC000_0135u32, 0xC000_0005, 0xC000_0142, 0xC000_0428] {
            assert!(!is_app_control_status(status as i32), "{status:#x}");
        }
        assert!(describe_code(225).starts_with("error 225"));
        assert_eq!(describe_code(0xC0E9_0002u32 as i32), "status 0xC0E90002");
    }

    /// The user-interface limits of `job` (`JOBOBJECT_BASIC_UI_RESTRICTIONS`).
    fn job_ui_class(job: Handle) -> u32 {
        #[link(name = "kernel32")]
        extern "system" {
            // As `windows_job` declares it.
            fn QueryInformationJobObject(
                job: *mut c_void,
                class: i32,
                info: *mut c_void,
                length: u32,
                returned: *mut u32,
            ) -> i32;
        }
        let mut class = 0u32;
        // SAFETY: a valid job handle and a 4-byte buffer.
        unsafe {
            QueryInformationJobObject(
                job,
                4,
                (&mut class as *mut u32).cast(),
                4,
                std::ptr::null_mut(),
            );
        }
        class
    }

    /// A Windows that nests no job with user-interface limits (error 50 for the first try): the
    /// worker is created in a job without them, in its job and running, not refused.
    #[test]
    fn a_worker_whose_ui_limited_job_is_refused_runs_in_a_job_without_them() {
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        let cmd = system.join("System32").join("cmd.exe");
        let env = vec![("SystemRoot".into(), system.into_os_string())];
        for low in [false, true] {
            TEST_REFUSE_UI_JOB.with(|r| r.set(true));
            let spawned = spawn(&cmd, &["/c", "set /p X="].map(OsStr::new), &env, low);
            TEST_REFUSE_UI_JOB.with(|r| r.set(false));
            let mut child = spawned.unwrap();
            let mut in_job = 0;
            // SAFETY: valid process and job handles.
            let ok = unsafe {
                IsProcessInJob(
                    child.process.as_raw_handle(),
                    child.job.as_raw_handle(),
                    &mut in_job,
                )
            };
            let ui = job_ui_class(child.job.as_raw_handle());
            drop(child.stdin.take());
            let _ = child.wait();
            assert!(ok != 0 && in_job != 0, "low {low}: not in its job");
            assert_eq!(ui, 0, "low {low}");
        }
    }

    /// The job refusal's page tells the three cases apart: a starter's job that limits the user
    /// interface (start outside it), one that does not, and none (this Windows nests no such job:
    /// nothing the operator does helps), naming the build.
    #[test]
    fn a_job_refusal_says_which_job_refused_it() {
        let limited = job_refused_why(Some(0xFF), 19045);
        assert!(limited.contains("limits 0xff") && limited.contains("Start the miner outside"));
        let other = job_refused_why(Some(0), 19045);
        assert!(other.contains("another program's job") && other.contains("build 19045"));
        let none = job_refused_why(None, 19045);
        assert!(none.contains("started in no other job") && none.contains("build 19045"));
        assert!(!none.contains("Start the miner outside"));
        assert!(windows_build() >= 10240, "{}", windows_build());
    }

    /// A miner started inside another program's job that limits the user interface (where
    /// Windows nests no job of a worker's) starts no worker at all, rather than one outside its
    /// job; under a job that sets no such limit, every worker is in its own.
    #[test]
    fn a_worker_is_never_started_outside_its_job() {
        let run = |limits: u32| -> String {
            let out = helper(
                "windows_sandbox::tests::ui_limited_starter_helper",
                &[
                    (HELPER, "ui-job".into()),
                    ("ZKMINER_TEST_UI_LIMITS", limits.to_string()),
                ],
            )
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        const JOB_OBJECT_UILIMIT_HANDLES: u32 = 0x0001;
        let limited = run(JOB_OBJECT_UILIMIT_HANDLES);
        if let Some(line) = limited.lines().find(|l| l.contains("OUTER")) {
            eprintln!("skipped: this test's process could not be put in a job ({line})");
            return;
        }
        // Windows nests no job with user-interface limits there (error 50): the worker is created
        // in a job without them, never outside one.
        for low in [false, true] {
            assert!(
                limited.contains(&format!("SPAWN low={low} Ok in_job=true ui=0x0")),
                "a worker was not started in its job under a UI-limited starter:\n{limited}"
            );
        }
        // The page can tell why: the starter's job and its limits are on record.
        assert!(limited.contains("STARTER Some(1)"), "{limited}");
        let plain = run(0);
        assert!(plain.contains("STARTER Some(0)"), "{plain}");
        for low in [false, true] {
            assert!(
                plain.contains(&format!("SPAWN low={low} Ok in_job=true ui=0x3ff"))
                    || plain.contains(&format!("SPAWN low={low} Ok in_job=true ui=0xff")),
                "{plain}"
            );
        }
    }

    /// A Low process gets nothing on the locked-down miner: it can neither end it nor wait for
    /// it, read it or touch its threads (a thread running at the lock-down and one started after).
    /// A process of this user at Medium (`zkminer stop`, a process manager) still sees and ends it.
    #[test]
    fn a_low_process_cannot_end_or_open_the_miner() {
        let (mut miner, pid, main, new) = locked_down_child();
        let mut probe = low_helper_child(
            "windows_sandbox::tests::low_probing_helper",
            &[
                (HELPER, "probe".into()),
                ("ZKMINER_TEST_TARGET", pid.to_string()),
                ("ZKMINER_TEST_TARGET_THREADS", format!("{main},{new}")),
            ],
        );
        let out = read_all(&mut probe);
        let probed = probe.wait().unwrap();
        let still_alive = miner.try_wait().unwrap().is_none();
        let by_medium = [
            open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE),
            open_process(pid, PROCESS_TERMINATE),
        ];
        drop(miner.stdin.take());
        let _ = miner.kill();
        let _ = miner.wait();
        assert!(probed.success(), "{probed:?}\n{out}");
        assert!(
            out.contains("LEVEL 0x1000"),
            "the probe is not at Low:\n{out}"
        );
        for what in [
            "VM_READ",
            "VM_WRITE",
            "CREATE_THREAD",
            "DUP_HANDLE",
            "SUSPEND_RESUME",
            "TERMINATE",
            "WRITE_DAC",
            "QUERY",
        ] {
            assert!(
                out.contains(&format!("OPEN {what} Err({ERROR_ACCESS_DENIED})")),
                "{what} was not refused:\n{out}"
            );
        }
        for tid in [main, new] {
            for what in ["CONTEXT", "ALL", "QUERY"] {
                assert!(
                    out.contains(&format!("THREAD {tid} {what} Err({ERROR_ACCESS_DENIED})")),
                    "thread {tid} {what} was not refused:\n{out}"
                );
            }
        }
        assert!(still_alive, "the Low probe ended the miner");
        assert_eq!(by_medium, [Ok(()), Ok(())]);
    }

    /// `cmd.exe` at its prompt in a console of its own whose window is not shown
    /// (`CREATE_NEW_CONSOLE`), as a terminal gives the miner one: a process with a console host of
    /// its own. Ended when dropped.
    struct ConsoleChild(OwnedHandle);

    impl ConsoleChild {
        fn start() -> Self {
            const STARTF_USESHOWWINDOW: u32 = 0x0000_0001;
            const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
            let cmd = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
                .join("System32")
                .join("cmd.exe");
            let application = wide(cmd.as_os_str());
            let mut line = command_line(&cmd, &[]).unwrap();
            // SAFETY: every structure passed to CreateProcess outlives the call, and the handles it
            // returns are owned at once.
            unsafe {
                let mut startup: StartupInfoExW = std::mem::zeroed();
                startup.startup_info.cb = std::mem::size_of::<StartupInfoW>() as u32;
                // `show_window` stays 0, SW_HIDE.
                startup.startup_info.flags = STARTF_USESHOWWINDOW;
                let mut info: ProcessInformation = std::mem::zeroed();
                let ok = CreateProcessW(
                    application.as_ptr(),
                    line.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    CREATE_NEW_CONSOLE,
                    std::ptr::null(),
                    std::ptr::null(),
                    &startup,
                    &mut info,
                );
                assert!(ok != 0, "{}", io::Error::last_os_error());
                drop(OwnedHandle::from_raw_handle(info.thread));
                Self(OwnedHandle::from_raw_handle(info.process))
            }
        }

        /// Its console host, once it has one. The console is made as the process starts (some
        /// 20-30 ms here), and until then the answer is the pid of the process that created it,
        /// this test's own (measured: the flag bits clear, then the host's pid with the low bit
        /// set). Never this test's console host either, which is not a test's to label.
        fn console_host(&self) -> u32 {
            // SAFETY: the pseudo-handle of this process.
            let ours = console_host_pid(unsafe { GetCurrentProcess() }).unwrap();
            let creator = std::process::id();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            loop {
                match console_host_pid(self.0.as_raw_handle()).unwrap() {
                    Some(pid) if pid != creator && Some(pid) != ours => return pid,
                    _ => {}
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "the child got no console of its own"
                );
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
    }

    impl Drop for ConsoleChild {
        fn drop(&mut self) {
            // SAFETY: a valid process handle.
            unsafe { TerminateProcess(self.0.as_raw_handle(), 1) };
        }
    }

    /// Whether the process `handle` is open on (with `SYNCHRONIZE`) still runs.
    fn running(handle: &OwnedHandle) -> bool {
        const WAIT_TIMEOUT: u32 = 0x102;
        // SAFETY: a valid process handle.
        unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) == WAIT_TIMEOUT }
    }

    /// The rights a Low process of this user (a worker) gets on the process `pid`: the lines of
    /// [`low_probing_helper`].
    fn low_probe(pid: u32) -> String {
        let mut probe = low_helper_child(
            "windows_sandbox::tests::low_probing_helper",
            &[
                (HELPER, "probe".into()),
                ("ZKMINER_TEST_TARGET", pid.to_string()),
            ],
        );
        let out = read_all(&mut probe);
        let probed = probe.wait().unwrap();
        assert!(probed.success(), "{probed:?}\n{out}");
        assert!(
            out.contains("LEVEL 0x1000"),
            "the probe is not at Low:\n{out}"
        );
        out
    }

    /// The console host of a process is a process of this user's that the miner's own label does
    /// not cover: a Low process (a worker) may end it and wait for it, and the terminal goes with
    /// it. Labelled as the miner's is when it starts, it is closed to Low processes. Nothing else
    /// about it changes: this user at Medium still opens it, its owner and DACL are as they were,
    /// and it and its client run on.
    #[test]
    fn a_labelled_console_host_is_closed_to_low_processes() {
        const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
        let child = ConsoleChild::start();
        let process = child.0.as_raw_handle();
        let host = child.console_host();
        let owner_and_dacl = || {
            let host = open_pid(host, READ_CONTROL_RIGHT).unwrap();
            process_security(
                host.as_raw_handle(),
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            )
            .unwrap()
        };
        let as_it_was = owner_and_dacl();

        let before = low_probe(host);
        for what in ["TERMINATE", "SYNCHRONIZE"] {
            assert!(
                before.contains(&format!("OPEN {what} Ok(())")),
                "an unlabelled console host's {what} is expected to be open to Low:\n{before}"
            );
        }
        // What `zkminer doctor` says of it, before and after.
        assert_eq!(
            console_host_status_of(process),
            ConsoleHost::Unlabelled(host)
        );

        assert_eq!(
            protect_console_host_of(process),
            ConsoleHost::Labelled(host)
        );
        assert_eq!(console_host_status_of(process), ConsoleHost::Labelled(host));
        let after = low_probe(host);
        for what in ["TERMINATE", "SYNCHRONIZE", "QUERY"] {
            assert!(
                after.contains(&format!("OPEN {what} Err({ERROR_ACCESS_DENIED})")),
                "{what} was not refused:\n{after}"
            );
        }
        // Labelled already (a second miner in the same terminal): the same answer.
        assert_eq!(
            protect_console_host_of(process),
            ConsoleHost::Labelled(host)
        );

        let by_medium = open_pid(host, PROCESS_TERMINATE | SYNCHRONIZE).unwrap();
        assert_eq!(owner_and_dacl(), as_it_was);
        assert!(running(&by_medium), "the console host ended");
        assert!(running(&child.0), "the console host's client ended");
    }

    /// The process that started another (the terminal around the miner's console, a service's
    /// wrapper) is labelled as the console host is: a Low process (a worker) can end it before,
    /// and not after. Only one started before the process it started (a pid a later process took
    /// since is that one's), never this process, and one that has ended is nothing to label.
    #[test]
    fn the_process_that_started_the_console_is_labelled_too() {
        let spawn = || {
            std::process::Command::new("cmd")
                .args(["/c", "set /p X="])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap()
        };
        let mut older = spawn();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut younger = spawn();
        assert_eq!(
            parent_pid(younger.as_raw_handle()).unwrap(),
            std::process::id()
        );
        assert_eq!(label_owner(older.as_raw_handle(), younger.id()), Ok(false));
        assert_eq!(
            label_owner(younger.as_raw_handle(), std::process::id()),
            Ok(false)
        );
        let before = low_probe(older.id());
        assert!(before.contains("OPEN TERMINATE Ok(())"), "{before}");
        assert_eq!(label_owner(younger.as_raw_handle(), older.id()), Ok(true));
        let after = low_probe(older.id());
        assert!(
            after.contains(&format!("OPEN TERMINATE Err({ERROR_ACCESS_DENIED})")),
            "{after}"
        );
        let older_pid = older.id();
        let _ = older.kill();
        let _ = older.wait();
        drop(older);
        assert_eq!(label_owner(younger.as_raw_handle(), older_pid), Ok(false));
        let _ = younger.kill();
        let _ = younger.wait();
    }

    /// Only a console host's program is labelled as the console's host: a record naming a host that
    /// has ended, its pid since another process's, labels nothing (review W8 L1).
    #[test]
    fn only_a_console_hosts_program_is_labelled_as_one() {
        assert!(is_console_host_image("conhost.exe"));
        assert!(is_console_host_image("openconsole.exe"));
        assert!(!is_console_host_image("cmd.exe"));
        assert!(!is_console_host_image("windowsterminal.exe"));
        // SAFETY: the pseudo-handle of this process.
        let me = image_file_name(unsafe { GetCurrentProcess() }).unwrap();
        assert!(me.ends_with(".exe") && !me.contains('\\'), "{me}");
        assert!(!is_console_host_image(&me));
    }

    /// An owner this account may not label is reported only where this account may end it (and so
    /// a Low worker of it): one it may not even end (another account's, an elevated one) is
    /// nothing to protect.
    #[test]
    fn an_owner_this_account_may_not_end_is_nothing_to_protect() {
        let spawn = || {
            std::process::Command::new("cmd")
                .args(["/c", "set /p X="])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap()
        };
        let sealed = spawn();
        let endable = spawn();
        let younger = spawn();
        // Everyone: SYNCHRONIZE only, and SYNCHRONIZE with PROCESS_TERMINATE. Neither grants
        // WRITE_OWNER; the handles from their creation keep every right.
        for (child, sddl) in [
            (&sealed, "D:P(A;;0x100000;;;WD)"),
            (&endable, "D:P(A;;0x100001;;;WD)"),
        ] {
            let dacl = Descriptor::from_sddl(sddl).unwrap();
            set_dacl(child.as_raw_handle(), dacl.0).unwrap();
        }
        assert_eq!(label_owner(younger.as_raw_handle(), sealed.id()), Ok(false));
        let why = label_owner(younger.as_raw_handle(), endable.id()).unwrap_err();
        assert!(why.contains("may not change its label"), "{why}");
        // The console host's rule is the same (review W8 A1 rest: no false warning or page for
        // another account's host).
        assert!(out_of_reach(sealed.id()));
        assert!(!out_of_reach(endable.id()));
        assert!(!out_of_reach(younger.id()));
        for mut child in [sealed, endable, younger] {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// A process without a console has no console host, and nothing is labelled for it; the label
    /// set is the miner's own at Medium, and never below the level a host already has.
    #[test]
    fn a_process_without_a_console_has_no_host_to_label() {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        let mut child = std::process::Command::new("cmd")
            .args(["/c", "set /p X="])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .creation_flags(DETACHED_PROCESS)
            .spawn()
            .unwrap();
        // Until it has started, the answer is this process's own pid (see
        // `ConsoleChild::console_host`): asked for a label only once it has none.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let mut found = None;
        while std::time::Instant::now() < deadline && found.is_none() {
            if console_host_pid(child.as_raw_handle()).unwrap().is_none() {
                found = Some(protect_console_host_of(child.as_raw_handle()));
            } else {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(found, Some(ConsoleHost::None));

        assert_eq!(console_host_label("S:AI(ML;;NWNR;;;ME)"), NO_UP_LABEL);
        assert_eq!(console_host_label("S:(ML;;NW;;;LW)"), NO_UP_LABEL);
        assert_eq!(console_host_label(""), NO_UP_LABEL);
        assert_eq!(
            console_host_label("S:AI(ML;;NWNR;;;HI)"),
            "S:(ML;;NWNRNX;;;HI)"
        );
    }

    /// What a process a Low worker starts (SP1's `sp1-gpu-server`) holds can be read by the miner
    /// with the rights its narrowed DACL leaves this user ([`LOW_CHILD_USER_RIGHTS`]). Read with
    /// `PROCESS_VM_READ` asked for too, it was refused, and an idle SYCL server's 37 GB read as
    /// nobody's: its slot's next SP1 proof was charged for the memory it reuses, and refused.
    #[test]
    fn a_low_workers_child_is_read_with_the_rights_it_grants() {
        if skipped_when_elevated("the miner's access to a Low worker's child") {
            return;
        }
        let mut child = std::process::Command::new("cmd")
            .args(["/c", "set /p X="])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let user = zkminer_config::wallet::current_user_sid().unwrap();
        let dacl = Descriptor::from_sddl(&locked_dacl(
            &user,
            LOW_CHILD_USER_RIGHTS,
            PROCESS_ALL_ACCESS,
        ))
        .unwrap();
        set_dacl(child.as_raw_handle(), dacl.0).unwrap();
        // As narrowed: this user may not read its memory.
        assert!(open_process(child.id(), PROCESS_VM_READ).is_err());
        let held = crate::memory::tree_memory(child.id(), None);
        let _ = child.kill();
        let _ = child.wait();
        let held = held.expect("the child's memory figures could not be read");
        assert!(held.ram > 0 && held.commit > 0, "{held:?}");
    }

    /// One Low worker cannot read, write, start a thread in, suspend, re-DACL, end or even wait for
    /// another (the label withholds a process's generic execute rights from Low processes too). The
    /// miner (here, at Medium) still opens it as it does by pid, for its times and memory figures
    /// and to end it, and no more.
    #[test]
    fn low_workers_cannot_open_each_other() {
        if skipped_when_elevated("the miner's own access to a Low worker") {
            return;
        }
        let mut target = low_helper_child(
            "windows_sandbox::tests::low_waiting_helper",
            &[(HELPER, "wait".into())],
        );
        let mut probe = low_helper_child(
            "windows_sandbox::tests::low_probing_helper",
            &[
                (HELPER, "probe".into()),
                ("ZKMINER_TEST_TARGET", target.id().to_string()),
            ],
        );
        let out = read_all(&mut probe);
        let probed = probe.wait().unwrap();
        let by_miner = [
            open_process(
                target.id(),
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ,
            ),
            open_process(target.id(), PROCESS_TERMINATE),
            open_process(target.id(), PROCESS_VM_WRITE),
        ];
        let still_alive = target.try_wait().unwrap().is_none();
        drop(target.stdin.take());
        let _ = target.wait();
        assert!(probed.success(), "{probed:?}\n{out}");
        assert!(
            out.contains("LEVEL 0x1000"),
            "the probe is not at Low:\n{out}"
        );
        for what in [
            "VM_READ",
            "VM_WRITE",
            "CREATE_THREAD",
            "DUP_HANDLE",
            "SUSPEND_RESUME",
            "WRITE_DAC",
            "TERMINATE",
            "QUERY",
        ] {
            assert!(
                out.contains(&format!("OPEN {what} Err({ERROR_ACCESS_DENIED})")),
                "{what} was not refused:\n{out}"
            );
        }
        // VM_WRITE, refused to the miner too.
        assert_eq!(by_miner, [Ok(()), Ok(()), Err(ERROR_ACCESS_DENIED)]);
        assert!(still_alive, "the probe ended the other worker");
    }

    /// `cmd /c mklink /J link target`: a junction, which a Low process may make (to a directory it
    /// can write) where a Low directory should be.
    fn junction(link: &Path, target: &Path) {
        let ok = std::process::Command::new("cmd")
            .arg("/c")
            .arg("mklink")
            .arg("/J")
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok, "mklink /J {}", link.display());
    }

    /// A directory named outside ASCII is handed to a worker by its short name where the volume
    /// gives one in ASCII, and as it is otherwise.
    #[test]
    fn low_dirs_are_named_in_ascii_where_they_can_be() {
        let root = std::env::temp_dir().join(format!("zkminer-ascii-dirs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let ascii = root.join("plain");
        let named = root.join("Женя 王小明 long name");
        std::fs::create_dir_all(&ascii).unwrap();
        std::fs::create_dir_all(&named).unwrap();
        assert_eq!(ascii_name(&ascii), ascii);
        let short = ascii_name(&named);
        match short_path_name(&named) {
            // A volume with short names: the worker is given the ASCII one, which is the same
            // directory.
            Some(s) if s.to_str().is_some_and(str::is_ascii) => {
                assert_eq!(short, s);
                std::fs::write(short.join("probe"), b"x").unwrap();
                assert!(named.join("probe").exists());
            }
            _ => assert_eq!(short, named),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A file and a junction planted where Low directories go are replaced by directories, the
    /// junction's target left as it was (not emptied, not made Low-writable); a junction where a
    /// directory is to be labelled for the environment is refused, not followed.
    #[test]
    fn low_dirs_are_repaired_and_links_never_followed() {
        let root = std::env::temp_dir().join(format!("zkminer-low-dirs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (local, home) = (root.join("local"), root.join("home"));
        let worker = local.join("zkminer").join("worker");
        std::fs::create_dir_all(&worker).unwrap();
        let medium = root.join("medium");
        std::fs::create_dir_all(&medium).unwrap();
        std::fs::write(medium.join("kept"), b"x").unwrap();
        std::fs::write(worker.join("neo"), b"planted").unwrap();
        junction(&worker.join("sycl"), &medium);
        std::fs::create_dir_all(home.join(".zkminer")).unwrap();
        junction(&home.join(".zkminer").join("locks"), &medium);

        // Progress files of SP1 workers: a dead one's goes, a live one's stays.
        let tmp = worker.join("tmp");
        std::fs::create_dir_all(&tmp).unwrap();
        let dead = tmp.join("zkminer-sp1-progress-4000000001.txt");
        let live = tmp.join(format!("zkminer-sp1-progress-{}.txt", std::process::id()));
        for p in [&dead, &live] {
            std::fs::write(p, b"3/7").unwrap();
        }

        let dirs = prepare_low_dirs(&local, &home).unwrap();
        // Off the spawner thread (a delete of a file a Low process made may wait); here at once.
        lowdir::sweep_dead_progress_files_now(&tmp);
        assert!(!dead.exists() && live.exists(), "progress files");
        for name in ["neo", "sycl"] {
            let m = std::fs::symlink_metadata(worker.join(name)).unwrap();
            assert!(
                m.is_dir() && !is_reparse_point(&m),
                "{name} is not a plain directory"
            );
        }
        let locks = std::fs::symlink_metadata(home.join(".zkminer").join("locks")).unwrap();
        assert!(locks.is_dir() && !is_reparse_point(&locks));
        assert!(dirs.contains(&("SYCL_CACHE_DIR", worker.join("sycl"))));
        assert!(
            medium.join("kept").exists(),
            "the junction's target was emptied"
        );

        // A link where an environment's directory goes: refused.
        let env_link = root.join("segments");
        junction(&env_link, &medium);
        let refused = label_low_writable(&env_link).unwrap_err().to_string();
        assert!(refused.contains("a link"), "{refused}");

        // At Low: the repaired directory is writable, the junction's old target is not.
        let mut child = low_helper_child(
            "windows_sandbox::tests::low_helper",
            &[
                (HELPER, "low".into()),
                ("ZKMINER_TEST_PARENT", std::process::id().to_string()),
                (
                    "ZKMINER_TEST_SECRET",
                    root.join("none").display().to_string(),
                ),
                (
                    "ZKMINER_TEST_JOURNAL",
                    root.join("none").display().to_string(),
                ),
                (
                    "ZKMINER_TEST_LOW_DIR",
                    worker.join("sycl").display().to_string(),
                ),
                ("ZKMINER_TEST_MEDIUM_DIR", medium.display().to_string()),
            ],
        );
        let out = read_all(&mut child);
        let status = child.wait().unwrap();
        let _ = std::fs::remove_dir_all(&root);
        assert!(status.success(), "{status:?}\n{out}");
        assert!(out.contains("WRITE_LOW Ok(())"), "{out}");
        assert!(out.contains("WRITE_MEDIUM Err(Some(5))"), "{out}");
    }

    /// What a Low worker broke in the Low directories after one started (a file where `tmp` goes,
    /// `risc0-segments` deleted) is repaired before the next one, not left for the rest of the run.
    #[test]
    fn low_dirs_are_repaired_before_every_low_worker() {
        let root = std::env::temp_dir().join(format!("zkminer-low-respawn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        let whoami = system.join("System32").join("whoami.exe");
        let env: Vec<(OsString, OsString)> = vec![("SystemRoot".into(), system.into())];
        TEST_LOW_ROOT.with(|r| *r.borrow_mut() = Some(root.clone()));
        let spawn_once = || {
            let mut child = spawn_worker("risc0", &whoami, env.clone()).unwrap();
            assert!(child.is_low_integrity());
            let _ = child.wait();
        };
        spawn_once();
        let tmp = root
            .join("local")
            .join("zkminer")
            .join("worker")
            .join("tmp");
        let segments = root.join("home").join(".zkminer").join("risc0-segments");
        assert!(tmp.is_dir() && segments.is_dir());
        std::fs::remove_dir_all(&tmp).unwrap();
        std::fs::write(&tmp, b"planted").unwrap();
        std::fs::remove_dir_all(&segments).unwrap();
        spawn_once();
        TEST_LOW_ROOT.with(|r| *r.borrow_mut() = None);
        let repaired = [tmp.is_dir(), segments.is_dir()];
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(repaired, [true, true], "tmp, risc0-segments");
    }

    /// At Low: tries each `verb:path` of `ZKMINER_TEST_ACTIONS` (separated by `|`) and prints
    /// `#<i> <result>`: `create` makes a file, `list` lists a directory, `dacl` gives a directory an
    /// access list that refuses this user everything (`OWNER RIGHTS` takes the owner's implicit
    /// rights too), `open-dac` / `open-delete` / `open-attributes` open the path itself for
    /// `WRITE_DAC` / `DELETE` / `FILE_WRITE_ATTRIBUTES` (what turning a directory into a link in place
    /// takes).
    #[test]
    #[ignore = "run by the Low directory tests"]
    fn low_dir_helper() {
        if std::env::var(HELPER).as_deref() != Ok("lowdir") {
            return;
        }
        const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
        const DELETE: u32 = 0x0001_0000;
        let open = |path: &str, access: u32| -> Result<OwnedHandle, Option<i32>> {
            const OPEN_EXISTING: u32 = 3;
            const BACKUP_SEMANTICS_AND_REPARSE_POINT: u32 = 0x0200_0000 | 0x0020_0000;
            let name = wide(OsStr::new(path));
            // SAFETY: a NUL-terminated path; the handle is owned at once.
            unsafe {
                let h = CreateFileW(
                    name.as_ptr(),
                    access,
                    0x7,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    BACKUP_SEMANTICS_AND_REPARSE_POINT,
                    std::ptr::null_mut(),
                );
                if h as isize == -1 || h.is_null() {
                    return Err(io::Error::last_os_error().raw_os_error());
                }
                Ok(OwnedHandle::from_raw_handle(h))
            }
        };
        println!("LEVEL {:#x}", integrity_level());
        let actions = std::env::var("ZKMINER_TEST_ACTIONS").unwrap();
        for (i, action) in actions.split('|').enumerate() {
            let (verb, path) = action.split_once(':').unwrap();
            let result: Result<(), Option<i32>> = match verb {
                "create" => std::fs::write(path, b"x").map_err(|e| e.raw_os_error()),
                "list" => std::fs::read_dir(path)
                    .map(drop)
                    .map_err(|e| e.raw_os_error()),
                "dacl" => open(path, WRITE_DAC).and_then(|h| {
                    let hostile = Descriptor::from_sddl("D:P(A;;0x80;;;OW)").unwrap();
                    set_dacl(h.as_raw_handle(), hostile.0).map_err(|e| e.raw_os_error())
                }),
                "open-dac" => open(path, WRITE_DAC).map(drop),
                "open-delete" => open(path, DELETE).map(drop),
                "open-attributes" => open(path, FILE_WRITE_ATTRIBUTES).map(drop),
                other => panic!("{other}"),
            };
            println!("#{i} {result:?}");
        }
    }

    /// [`low_dir_helper`] at Low with `actions`; its output.
    fn low_dir_run(actions: &[(&str, &Path)]) -> String {
        let list = actions
            .iter()
            .map(|(verb, path)| format!("{verb}:{}", path.display()))
            .collect::<Vec<_>>()
            .join("|");
        let mut child = low_helper_child(
            "windows_sandbox::tests::low_dir_helper",
            &[(HELPER, "lowdir".into()), ("ZKMINER_TEST_ACTIONS", list)],
        );
        let out = read_all(&mut child);
        assert!(child.wait().unwrap().success(), "{out}");
        assert!(out.contains("LEVEL 0x1000"), "not at Low:\n{out}");
        out
    }

    /// Asserts that action `i` of a [`low_dir_run`] printed `want`.
    fn low_dir_result(out: &str, i: usize, want: &str) {
        assert!(
            out.lines().any(|l| l == format!("#{i} {want}")),
            "action {i}: want {want}\n{out}"
        );
    }

    /// Removes a test's tree, what a Low process gave an access list that refuses every Win32 call
    /// included (deleted through its parent with a native open asking only `DELETE`).
    fn remove_test_tree(root: &Path) {
        fn walk(path: &Path) {
            if let Ok(entries) = std::fs::read_dir(path) {
                for entry in entries.flatten() {
                    walk(&entry.path());
                }
            }
            let _ = lowdir::delete_natively_for_tests(path);
        }
        if std::fs::remove_dir_all(root).is_err() {
            walk(root);
        }
    }

    /// A Low process may make and delete files in the Low directories, and can do nothing to a
    /// directory itself: rewrite its access list, delete or move it, turn it into a link in place
    /// (all of which every later Low worker's start failed on, for good), or put a file where one
    /// of them goes. The directories stay usable for the next worker.
    #[test]
    fn a_low_process_cannot_change_a_low_directory_itself() {
        if skipped_when_elevated("a Low directory's access list") {
            return;
        }
        let root = std::env::temp_dir().join(format!("zkminer-low-acl-{}", std::process::id()));
        remove_test_tree(&root);
        let (local, home) = (root.join("local"), root.join("home"));
        prepare_low_dirs(&local, &home).unwrap();
        let worker = local.join("zkminer").join("worker");
        let (tmp, locks) = (worker.join("tmp"), home.join(".zkminer").join("locks"));
        let out = low_dir_run(&[
            ("create", &tmp.join("written")),
            ("open-dac", &tmp),
            ("open-delete", &worker.join("neo")),
            ("open-attributes", &worker.join("sycl")),
            ("dacl", &locks),
            ("create", &worker.join("planted")),
            ("open-delete", &home.join(".zkminer").join("risc0-segments")),
        ]);
        let again = prepare_low_dirs(&local, &home);
        // Taken as they are: nothing was set aside (the access list read back is the one set).
        let set_aside: Vec<String> = [&worker, &home.join(".zkminer")]
            .iter()
            .flat_map(|d| std::fs::read_dir(d).unwrap().flatten())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".broken-"))
            .collect();
        remove_test_tree(&root);
        low_dir_result(&out, 0, "Ok(())");
        for i in 1..=6 {
            low_dir_result(&out, i, "Err(Some(5))");
        }
        again.unwrap();
        assert!(set_aside.is_empty(), "{set_aside:?}");
    }

    /// A Low directory as an older version left it (the Low label, the access list it inherits:
    /// this user's full control) that a Low process then gave an access list refusing this user
    /// everything, the directory they are made in included, is set aside and made again before the
    /// next Low worker, which was refused for good.
    #[test]
    fn a_low_directory_a_low_process_closed_is_set_aside_and_made_again() {
        if skipped_when_elevated("a Low directory's access list") {
            return;
        }
        let root = std::env::temp_dir().join(format!("zkminer-low-aside-{}", std::process::id()));
        remove_test_tree(&root);
        let (local, home) = (root.join("local"), root.join("home"));
        let worker = local.join("zkminer").join("worker");
        let locks = home.join(".zkminer").join("locks");
        for dir in [&worker, &locks] {
            label_low_writable(dir).unwrap();
        }
        let out = low_dir_run(&[("dacl", &locks), ("dacl", &worker)]);
        low_dir_result(&out, 0, "Ok(())");
        low_dir_result(&out, 1, "Ok(())");
        let prepared = prepare_low_dirs(&local, &home);
        let usable = [&worker, &locks].map(|d| std::fs::read_dir(d).is_ok());
        let aside = |dir: &Path| {
            std::fs::read_dir(dir.parent().unwrap())
                .unwrap()
                .flatten()
                .any(|e| e.file_name().to_string_lossy().contains(".broken-"))
        };
        let set_aside = [aside(&worker), aside(&locks)];
        remove_test_tree(&root);
        let dirs = prepared.unwrap();
        assert!(dirs.contains(&("TMP", worker.join("tmp"))), "{dirs:?}");
        assert_eq!(usable, [true, true], "worker, locks");
        assert_eq!(set_aside, [true, true], "worker, locks");
    }

    /// A file where a Low directory goes, held open without delete sharing by a process that
    /// outlived an older version's worker, can be neither removed nor set aside: the Low workers
    /// use a directory beside it meanwhile (the same one each time) instead of none starting at
    /// all, and the directory itself again once it can be made.
    #[test]
    fn a_held_file_where_a_low_directory_goes_does_not_stop_low_workers() {
        use std::os::windows::fs::OpenOptionsExt;
        let root = tempfile::tempdir().unwrap();
        let (local, home) = (root.path().join("local"), root.path().join("home"));
        let worker = local.join("zkminer").join("worker");
        std::fs::create_dir_all(&worker).unwrap();
        let neo = worker.join("neo");
        std::fs::write(&neo, b"planted").unwrap();
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x1 | 0x2)
            .open(&neo)
            .unwrap();
        let used = |dirs: &[(&str, PathBuf)]| {
            dirs.iter()
                .find(|(var, _)| *var == "NEO_CACHE_DIR")
                .map(|(_, d)| d.clone())
                .unwrap()
        };
        let first = used(&prepare_low_dirs(&local, &home).unwrap());
        let second = used(&prepare_low_dirs(&local, &home).unwrap());
        assert_ne!(first, neo);
        assert_eq!(first.parent(), Some(worker.as_path()));
        assert!(first.is_dir() && first == second, "{first:?} {second:?}");
        drop(held);
        let third = used(&prepare_low_dirs(&local, &home).unwrap());
        assert_eq!(third, neo);
        assert!(neo.is_dir());
    }

    /// A Low process can hold an oplock on a file it made in the shared `tmp` and never let it
    /// go: each delete of that file then waits about ten seconds. The miner deletes what dead
    /// workers left there off the worker spawner thread, so a Low worker's start does not wait.
    #[test]
    fn a_file_held_with_an_oplock_in_tmp_does_not_hold_up_a_low_worker() {
        use std::os::windows::fs::OpenOptionsExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn DeviceIoControl(
                device: Handle,
                code: u32,
                input: *const c_void,
                input_size: u32,
                output: *mut c_void,
                output_size: u32,
                returned: *mut u32,
                overlapped: *mut c_void,
            ) -> i32;
        }
        const FSCTL_REQUEST_OPLOCK: u32 = 0x0009_0240;
        const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
        const ERROR_IO_PENDING: i32 = 997;
        let root = tempfile::tempdir().unwrap();
        let (local, home) = (root.path().join("local"), root.path().join("home"));
        let tmp = local.join("zkminer").join("worker").join("tmp");
        std::fs::create_dir_all(&tmp).unwrap();
        let dead = tmp.join("zkminer-sp1-progress-4000000001.txt");
        std::fs::write(&dead, b"3/7").unwrap();
        let holder = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x7)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(&dead)
            .unwrap();
        // REQUEST_OPLOCK_INPUT_BUFFER: version 1, its size, Read-Handle, a request. The output
        // buffer and the OVERLAPPED live as long as the test process (the request stays pending).
        let input: [u32; 3] = [1 | (12 << 16), 0x1 | 0x2, 0x1];
        let output: &'static mut [u64; 4] = Box::leak(Box::new([0; 4]));
        let overlapped: &'static mut [u64; 4] = Box::leak(Box::new([0; 4]));
        // SAFETY: an open overlapped handle and buffers that outlive the request.
        let ok = unsafe {
            DeviceIoControl(
                holder.as_raw_handle(),
                FSCTL_REQUEST_OPLOCK,
                input.as_ptr().cast(),
                12,
                output.as_mut_ptr().cast(),
                32,
                std::ptr::null_mut(),
                overlapped.as_mut_ptr().cast(),
            )
        };
        let e = io::Error::last_os_error().raw_os_error();
        assert!(ok == 0 && e == Some(ERROR_IO_PENDING), "no oplock: {e:?}");
        // Let go after 8 s whatever happens (a delete on this thread would wait until then).
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(8));
            drop(holder);
        });
        let start = std::time::Instant::now();
        prepare_low_dirs(&local, &home).unwrap();
        let took = start.elapsed();
        release.join().unwrap();
        assert!(took < std::time::Duration::from_secs(3), "took {took:?}");
    }

    /// `[retention] segment_dir` is the operator's and stays closed to Low processes: only the
    /// folder the workers' own directories are made in (`inline`) is Low-writable, and it is the
    /// miner's: a file in its place is replaced by the directory before every Low worker (a risc0
    /// worker without it refused every witness proof after the claim). A link where the segment
    /// directory goes is refused, named, with what to do, and never followed.
    #[test]
    fn the_segment_directory_is_closed_and_its_inline_folder_is_repaired() {
        if skipped_when_elevated("the segment directory's label") {
            return;
        }
        let root = std::env::temp_dir().join(format!("zkminer-low-seg-{}", std::process::id()));
        remove_test_tree(&root);
        let home = root.join("home");
        let segments = root.join("segments");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&segments).unwrap();
        let inline = segments.join("inline");
        std::fs::write(&inline, b"planted").unwrap();
        let env = |dir: &Path| {
            vec![(
                OsString::from(zkminer_prover_protocol::types::WITNESS_SEGMENT_DIR_ENV),
                dir.as_os_str().to_os_string(),
            )]
        };
        let labelled = label_env_dirs(&env(&segments), Some(&home));
        let plain = std::fs::symlink_metadata(&inline).is_ok_and(|m| m.is_dir());
        let out = labelled.as_ref().ok().map(|()| {
            low_dir_run(&[
                ("create", &inline.join("x")),
                ("create", &segments.join("planted")),
                ("open-delete", &inline),
            ])
        });
        let medium = root.join("medium");
        std::fs::create_dir_all(&medium).unwrap();
        let link = root.join("linked");
        junction(&link, &medium);
        let refused = label_env_dirs(&env(&link), Some(&home));
        remove_test_tree(&root);
        labelled.unwrap();
        assert!(plain, "inline is not a directory");
        let out = out.unwrap();
        low_dir_result(&out, 0, "Ok(())");
        low_dir_result(&out, 1, "Err(Some(5))");
        low_dir_result(&out, 2, "Err(Some(5))");
        let refused = refused.unwrap_err();
        assert!(
            refused.contains("rmdir") && !refused.contains(LOW_IL_WORKERS_ENV),
            "{refused}"
        );
    }

    /// An operator's `SP1_GROTH16_QUEUE_DIR` that another account can write is refused: whoever
    /// can lock a slot file there stops every SP1 final wrap. One the miner made is used.
    #[test]
    fn a_queue_directory_others_can_write_is_refused() {
        if skipped_when_elevated("a directory's access list") {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let env = |dir: &Path| {
            vec![(
                OsString::from("SP1_GROTH16_QUEUE_DIR"),
                dir.as_os_str().to_os_string(),
            )]
        };
        let shared = root.path().join("shared");
        std::fs::create_dir_all(&shared).unwrap();
        icacls(&shared, &["/grant", "*S-1-5-11:(OI)(CI)M"]);
        let refused = label_env_dirs(&env(&shared), Some(&home)).unwrap_err();
        assert!(refused.contains("S-1-5-11"), "{refused}");
        let own = root.path().join("own");
        label_env_dirs(&env(&own), Some(&home)).unwrap();
        assert!(own.is_dir());
    }

    /// An SP1 worker's server writes its progress to a file only that worker is told of, in a
    /// directory of its own that no Low process can find by listing (the shared `tmp`, where it
    /// was, let any Low process write a worker's progress by its pid). The directory goes once
    /// the worker has ended.
    #[test]
    fn an_sp1_worker_gets_a_progress_file_of_its_own() {
        use std::io::Write;
        if skipped_when_elevated("a directory's label") {
            return;
        }
        let root =
            std::env::temp_dir().join(format!("zkminer-low-progress-{}", std::process::id()));
        remove_test_tree(&root);
        TEST_LOW_ROOT.with(|r| *r.borrow_mut() = Some(root.clone()));
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        let cmd = system.join("System32").join("cmd.exe");
        let env: Vec<(OsString, OsString)> = vec![("SystemRoot".into(), system.into())];
        let spawned = spawn_worker("sp1", &cmd, env);
        TEST_LOW_ROOT.with(|r| *r.borrow_mut() = None);
        let mut child = spawned.unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"echo PROGRESS=%SP1_PROGRESS_FILE%\r\necho 1/2> \"%SP1_PROGRESS_FILE%\"\r\nexit\r\n")
            .unwrap();
        let out = read_all(&mut child);
        let _ = child.wait();
        let file = out
            .lines()
            .find_map(|l| l.trim().strip_prefix("PROGRESS="))
            .map(PathBuf::from)
            .unwrap_or_default();
        let written = std::fs::read(&file).is_ok();
        let dir = file.parent().map(Path::to_path_buf).unwrap_or_default();
        let listed = low_dir_run(&[("list", dir.parent().unwrap_or(&dir))]);
        drop(child);
        let mut gone = false;
        for _ in 0..100 {
            lowdir::clean_up_now();
            std::thread::sleep(std::time::Duration::from_millis(100));
            if !dir.exists() {
                gone = true;
                break;
            }
        }
        let tmp = root
            .join("local")
            .join("zkminer")
            .join("worker")
            .join("tmp");
        remove_test_tree(&root);
        assert!(written, "{out}");
        assert!(!file.starts_with(&tmp), "{}", file.display());
        low_dir_result(&listed, 0, "Err(Some(5))");
        assert!(gone, "{} is still there", dir.display());
    }

    /// A directory that has the label asked for already is left as it is: setting an inheritable
    /// label rewrites the label of everything below it, which before every Low worker cost time in
    /// proportion to what workers left there. A new directory, or one whose label was changed (its
    /// inheritance taken off, as a Low process may do to its own), is labelled; what is made in one
    /// later inherits the label all the same, and a label inherited from the parent counts.
    #[test]
    fn a_directory_labelled_already_is_not_labelled_again() {
        let dir = tempfile::tempdir().unwrap();
        let low = dir.path().join("low");
        std::fs::create_dir(&low).unwrap();
        // What was there before the tree's first label gets it too (walked, once).
        std::fs::write(low.join("before"), b"x").unwrap();
        assert!(set_dir_label(&low, LOW_WRITABLE_DIR).unwrap(), "a new one");
        assert!(
            label_of(&low.join("before")).contains("NW;;;LW"),
            "{}",
            label_of(&low.join("before"))
        );
        for i in 0..20 {
            std::fs::write(low.join(format!("left-{i}")), b"x").unwrap();
        }
        assert!(!set_dir_label(&low, LOW_WRITABLE_DIR).unwrap(), "again");
        let child = low.join("child");
        std::fs::create_dir(&child).unwrap();
        assert!(
            !set_dir_label(&child, LOW_WRITABLE_DIR).unwrap(),
            "inherited"
        );
        // A Low process changes the directory's flags (it may: the label is Low): labelled again,
        // on the directory alone. (Set from here with propagation, the change took the inherited
        // label off what was inside; the repair walks nothing, so it stays off: no file is
        // visited, however many a guest left there.)
        set_label(&low, "S:(ML;CI;NW;;;LW)").unwrap();
        let left = low.join("left-0");
        assert!(!label_of(&left).contains("ML;"), "{}", label_of(&left));
        assert!(set_dir_label(&low, LOW_WRITABLE_DIR).unwrap(), "changed");
        assert!(
            !label_of(&left).contains("ML;"),
            "walked: {}",
            label_of(&left)
        );
        std::fs::write(low.join("made-after"), b"x").unwrap();
        assert!(
            label_of(&low.join("made-after")).contains("NW;;;LW"),
            "{}",
            label_of(&low.join("made-after"))
        );
        let closed = dir.path().join("closed");
        make_no_read_up_dir(&closed).unwrap();
        assert!(!set_dir_label(&closed, NO_READ_UP_DIR).unwrap());
        std::fs::write(closed.join("later"), b"y").unwrap();
        assert!(has_no_read_up_label(&closed.join("later")).unwrap());
        // The Low directories of a home: the second preparation writes no label. The directory
        // they are in is not Low-writable.
        let root = dir.path().join("root");
        let (local, home) = (root.join("local"), root.join("home"));
        prepare_low_dirs(&local, &home).unwrap();
        let worker = local.join("zkminer").join("worker");
        let written: Vec<bool> = LOW_DIRS
            .iter()
            .map(|(_, name)| worker.join(name))
            .chain(low_dirs_in_home(&home))
            .map(|d| set_dir_label(&d, LOW_WRITABLE_DIR).unwrap())
            .collect();
        assert!(written.iter().all(|w| !w), "{written:?}");
        let base = open_for(&worker, READ_CONTROL_RIGHT)
            .and_then(|h| label_of_handle(h.as_raw_handle()))
            .unwrap();
        assert!(same_label(&base, lowdir::MEDIUM_DIR_LABEL), "{base}");
    }

    /// Before a sandbox starts, a broker file a save replaced is given its DACL back, then the
    /// look is made: never refused for what the miner itself repairs.
    #[test]
    fn a_replaced_broker_file_is_repaired_before_a_sandbox_is_judged() {
        let source = include_str!("windows_sandbox.rs");
        let at = source.find("pub fn secrets_closed_to_sandboxes(").unwrap();
        let body = &source[at..at + source[at..].find("\n}\n").unwrap()];
        let repair = body.find("protect_broker_files(").expect("a repair");
        let look = body.find("sandbox_reach(").expect("a look");
        assert!(repair < look);
    }

    /// An AppContainer reads this user's registry environment, so a witness sandbox's process is
    /// refused beside an open copy of the key as a Low worker is: witness serving checks first,
    /// and each of the execute worker, the broker and the builder runner before it is started.
    #[test]
    fn the_witness_sandboxes_start_only_beside_closed_secrets() {
        for (file, source, start) in [
            (
                "witness_exec/windows.rs",
                include_str!("witness_exec/windows.rs"),
                "ws::spawn_with_stderr(",
            ),
            (
                "broker_proc.rs",
                include_str!("../../zkminer-witness-host/src/broker_proc.rs"),
                "ws::spawn_with_stderr(",
            ),
            (
                "builder_run.rs",
                include_str!("../../zkminer-witness-host/src/builder_run.rs"),
                "ws::spawn_with_stderr(",
            ),
            (
                "runtime.rs",
                include_str!("../../zkminer-cli/src/commands/run/witness/runtime.rs"),
                "BrokerProcess::start(",
            ),
        ] {
            let spawn = source
                .find(start)
                .unwrap_or_else(|| panic!("{file}: {start}"));
            let checked = source[..spawn].rfind("secrets_closed_to_sandboxes");
            // The check stands in the same function, before the start.
            let function = source[..spawn]
                .rfind("\nfn ")
                .max(source[..spawn].rfind(" fn "));
            assert!(
                checked.is_some_and(|c| function.is_none_or(|f| c > f)),
                "{file}: {start} without secrets_closed_to_sandboxes before it"
            );
        }
    }

    /// A PowerShell history on a network share is never taken as labelled (no label holds there):
    /// it refuses Low workers only while it names one of the key's variables, with the commands that
    /// clear it, and is warned of otherwise; a UNC path is a network one without asking the volume,
    /// and a local path is not.
    #[test]
    fn a_history_on_a_network_share_refuses_only_while_it_names_the_key() {
        assert!(on_network_volume(Path::new(
            r"\\files\home\me\AppData\Roaming\x"
        )));
        assert!(on_network_volume(Path::new(r"\\?\UNC\files\home\me\x")));
        let local = std::env::temp_dir();
        assert!(!on_network_volume(&local));
        let path = Path::new(r"\\files\home\me\PSReadLine\ConsoleHost_history.txt");
        let refusal =
            remote_history_finding(path, &RemoteHistory::Names("ZKMINER_PRIVATE_KEY".into()))
                .unwrap_err();
        for part in [
            "network share",
            "names the key's variable ZKMINER_PRIVATE_KEY",
            r#"`Remove-Item -LiteralPath "\\files\home\me\PSReadLine\ConsoleHost_history.txt"`"#,
            "`Set-PSReadLineOption -HistorySaveStyle SaveNothing`",
            r#"`Set-PSReadLineOption -HistorySavePath "$env:LOCALAPPDATA\PowerShell\ConsoleHost_history.txt"`"#,
            r#"`mkdir "$env:LOCALAPPDATA\PowerShell"`"#,
            "the workers start once it names none",
        ] {
            assert!(refusal.contains(part), "{part}: {refusal}");
        }
        let clean = remote_history_finding(path, &RemoteHistory::Clean).unwrap();
        assert!(clean.contains("so the workers start"), "{clean}");
        let unread =
            remote_history_finding(path, &RemoteHistory::Unreadable("offline".into())).unwrap();
        assert!(
            unread.contains("(offline)") && unread.contains("could not be checked"),
            "{unread}"
        );
        // What is read: the names, in the file as the miner reads it.
        let dir = tempfile::tempdir().unwrap();
        let typed = dir.path().join("typed_history.txt");
        std::fs::write(&typed, "cd zk\n$env:My_Key = 'not a key'\n").unwrap();
        let names = crate::windows_snapshots::key_var_names(&["MY_KEY".into()]);
        assert_eq!(
            crate::windows_snapshots::names_in_file(&typed, &names),
            Ok(Some("MY_KEY".to_string()))
        );
        std::fs::write(&typed, "cd zk\n").unwrap();
        assert_eq!(
            crate::windows_snapshots::names_in_file(&typed, &names),
            Ok(None)
        );
        // The key's own text, pasted bare or as a value, is found too, and never said.
        let keys = vec!["0xabcdef".to_string(), "abcdef".to_string()];
        std::fs::write(&typed, "$k = 'ABCDEF'\n").unwrap();
        assert_eq!(
            remote_history_holds(&typed, &names, Some(&keys)),
            RemoteHistory::Key
        );
        std::fs::write(&typed, "cd zk\n").unwrap();
        assert_eq!(
            remote_history_holds(&typed, &names, Some(&keys)),
            RemoteHistory::Clean
        );
        let refusal = remote_history_finding(path, &RemoteHistory::Key).unwrap_err();
        assert!(refusal.contains("holds the key itself") && !refusal.contains("abcdef"));
        assert!(matches!(
            remote_history_holds(&dir.path().join("gone"), &names, None),
            RemoteHistory::Unreadable(_)
        ));
    }

    /// A Low-writable directory is walked only the first time this process labels it, and only
    /// when it carries no Low label (it predates the tree); a label a Low process could have set
    /// (Low or below, whatever its flags) is put back on the directory alone.
    #[test]
    fn a_low_directory_is_walked_once_and_never_for_a_low_label() {
        assert!(walks_low_tree(None, false), "no label: first time");
        assert!(walks_low_tree(Some("S:(ML;OICI;NW;;;ME)"), false));
        assert!(walks_low_tree(Some("S:(ML;;NWNRNX;;;S-1-16-8192)"), false));
        assert!(!walks_low_tree(None, true), "walked already");
        assert!(!walks_low_tree(Some("S:(ML;CI;NW;;;LW)"), false));
        assert!(!walks_low_tree(Some("S:AI(ML;ID;NW;;;LW)"), false));
        assert!(!walks_low_tree(Some("S:(ML;OICI;NWNR;;;S-1-16-0)"), false));
        assert!(!walks_low_tree(Some("S:(ML;;NW;;;S-1-16-4096)"), false));
        // Inherit-only labels are no label of the directory's own.
        assert!(walks_low_tree(Some("S:(ML;OICIIO;NW;;;LW)"), false));
    }

    /// The label of `path`, as SDDL (empty: none).
    fn label_of(path: &Path) -> String {
        const READ_CONTROL: u32 = 0x0002_0000;
        open_for(path, READ_CONTROL)
            .and_then(|h| label_of_handle(h.as_raw_handle()))
            .unwrap()
    }

    #[test]
    fn labels_are_compared_by_what_they_do() {
        assert!(same_label("S:(ML;OICI;NW;;;LW)", LOW_WRITABLE_DIR));
        // Inherited, or with the SACL's own flags: the same label.
        assert!(same_label("S:AI(ML;OICIID;NW;;;LW)", LOW_WRITABLE_DIR));
        assert!(same_label("S:(ML;CIOI;NW;;;LW)", LOW_WRITABLE_DIR));
        // An inherit-only one does not apply to the directory: the next one does.
        assert!(same_label(
            "S:(ML;OICIIO;NW;;;LW)(ML;OICI;NWNRNX;;;ME)",
            NO_READ_UP_DIR
        ));
        assert!(same_label("S:(ML;OICI;NXNRNW;;;ME)", NO_READ_UP_DIR));
        for other in [
            "",
            "S:",
            "S:(ML;;NW;;;LW)",
            "S:(ML;OI;NW;;;LW)",
            "S:(ML;OICI;NW;;;ME)",
            "S:(ML;OICI;NWNR;;;LW)",
            "S:(ML;OICIIO;NW;;;LW)",
        ] {
            assert!(!same_label(other, LOW_WRITABLE_DIR), "{other}");
        }
    }

    /// A Low worker holds the marker group (`zkminer_prover_protocol::logon::MARKERS`) deny-only:
    /// what the witness sandbox grants that SID while it creates a process is nothing to it. The
    /// miner, which starts it, holds it enabled.
    /// The remedy `PAGE: ELEVATED` gives an account that runs everything elevated is one it can
    /// follow; this account (a console that is not elevated) is not one.
    #[test]
    fn an_always_elevated_account_is_told_to_use_a_standard_account() {
        assert!(elevated_remedy(true).contains("service under its own standard account"));
        assert!(!elevated_remedy(true).contains("console that is not elevated, or"));
        assert!(elevated_remedy(false).contains("console that is not elevated"));
        if !crate::windows_account::admin_state()
            .is_ok_and(|s| s == crate::windows_account::AdminState::Full)
        {
            assert!(!crate::windows_account::always_elevated());
        }
    }

    #[test]
    fn a_low_worker_holds_the_marker_deny_only() {
        const DENY_ONLY: u32 = 0x10;
        const ENABLED: u32 = 0x4;
        let marker = zkminer_prover_protocol::logon::marker_sid().unwrap();
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        let cmd = system.join("System32").join("cmd.exe");
        let env = vec![("SystemRoot".into(), system.into_os_string())];
        // Waits on its stdin, so its token can be read while it runs.
        let mut child = spawn(&cmd, &["/c", "set /p X="].map(OsStr::new), &env, true).unwrap();
        let worker = zkminer_prover_protocol::logon::group_attributes(
            std::os::windows::io::AsHandle::as_handle(&child.process),
            &marker,
        );
        // Nor an administrator: no group UAC filters is enabled in the worker's own token,
        // whatever this test runs as (an elevated run's worker included).
        let admin = zkminer_prover_protocol::logon::enabled_uac_filtered(
            std::os::windows::io::AsHandle::as_handle(&child.process),
        );
        drop(child.stdin.take());
        let _ = child.wait();
        assert_eq!(admin.unwrap(), Vec::<String>::new());
        let worker = worker
            .unwrap()
            .expect("the marker is among a worker's groups");
        assert_ne!(worker & DENY_ONLY, 0, "deny-only in a worker: {worker:#x}");
        assert_eq!(worker & ENABLED, 0, "{worker:#x}");
        // SAFETY: the current process's pseudo-handle, valid for the life of the process.
        let this = unsafe { std::os::windows::io::BorrowedHandle::borrow_raw(GetCurrentProcess()) };
        let miner = zkminer_prover_protocol::logon::group_attributes(this, &marker)
            .unwrap()
            .unwrap();
        assert_ne!(miner & ENABLED, 0, "{miner:#x}");
    }

    /// Every worker, at Medium or Low, is created with Windows' legacy extension points off
    /// (`WORKER_MITIGATIONS`): no global hook, AppInit DLL, layered provider or legacy IME of
    /// another program is loaded into it.
    #[test]
    fn a_worker_is_created_with_extension_points_disabled() {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetProcessMitigationPolicy(
                process: Handle,
                policy: i32,
                buffer: *mut c_void,
                length: usize,
            ) -> i32;
        }
        const PROCESS_EXTENSION_POINT_DISABLE_POLICY: i32 = 6;
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        let cmd = system.join("System32").join("cmd.exe");
        let env = vec![("SystemRoot".into(), system.into_os_string())];
        for low in [false, true] {
            // Waits on its stdin, so its policy can be read while it runs.
            let mut child = spawn(&cmd, &["/c", "set /p X="].map(OsStr::new), &env, low).unwrap();
            let mut flags = 0u32;
            // SAFETY: a live process handle of the creation (full access) and a 4-byte buffer.
            let read = unsafe {
                GetProcessMitigationPolicy(
                    child.process.as_raw_handle(),
                    PROCESS_EXTENSION_POINT_DISABLE_POLICY,
                    (&mut flags as *mut u32).cast(),
                    std::mem::size_of::<u32>(),
                )
            };
            let error = io::Error::last_os_error();
            drop(child.stdin.take());
            let _ = child.wait();
            assert_ne!(read, 0, "{error}");
            assert_eq!(flags & 1, 1, "low {low}: extension points on ({flags:#x})");
        }
    }

    /// A worker, at Medium or Low, runs in its own directory, never the miner's current one, where a
    /// DLL of any name would be loaded before the one on PATH.
    #[test]
    fn a_worker_runs_in_its_own_directory() {
        use std::io::Read;
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        let cmd = system.join("cmd.exe");
        let env = vec![(
            OsString::from("SystemRoot"),
            std::env::var_os("SystemRoot").unwrap(),
        )];
        assert_ne!(
            std::env::current_dir().unwrap(),
            system,
            "the test proves nothing"
        );
        for low in [false, true] {
            let mut child = spawn(&cmd, &["/c", "cd"].map(OsStr::new), &env, low).unwrap();
            let mut out = String::new();
            child
                .stdout
                .take()
                .unwrap()
                .read_to_string(&mut out)
                .unwrap();
            let _ = child.wait();
            assert!(
                out.trim().eq_ignore_ascii_case(&system.to_string_lossy()),
                "low {low}: {out}"
            );
        }
        assert_eq!(
            worker_directory(Path::new("zkminer-prove-sp1.exe")),
            Some(std::env::current_dir().unwrap())
        );
    }

    /// A directory a Low worker is to write may not be, contain or be inside one the miner runs or
    /// trusts something from (the home: be or contain only), whatever the case or a link in its
    /// name; the miner's own Low directories in the home may.
    #[test]
    fn a_low_writable_dir_stays_clear_of_what_the_miner_runs() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("Home");
        let tools = tmp.path().join("tools");
        for dir in [home.join(".zkminer").join("provers"), tools.clone()] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let protected = [
            (home.clone(), false),
            (home.join(".zkminer"), true),
            (home.join(".sp1"), true),
            (tools.clone(), true),
        ];
        let exempt = [home.join(".zkminer").join("locks")];
        let refused = |dir: &Path| low_writable_refusal(dir, &protected, &exempt);
        let upper = |p: &Path| PathBuf::from(p.to_string_lossy().to_uppercase());
        for (dir, why) in [
            (home.clone(), " is "),
            (upper(&home), " is "),
            (tmp.path().to_path_buf(), " contains "),
            (home.join(".zkminer"), " is "),
            (upper(&home.join(".zkminer").join("provers")), " is inside "),
            (home.join(".sp1").join("bin"), " is inside "),
            (tools.join("segments"), " is inside "),
            (tmp.path().join("other").join("..").join("tools"), " is "),
        ] {
            let got = refused(&dir);
            assert!(
                got.as_deref().is_some_and(|w| w.contains(why)),
                "{}: {got:?}",
                dir.display()
            );
        }
        for dir in [
            home.join("segments"),
            home.join(".zkminer").join("locks"),
            home.join(".zkminer").join("locks").join("x"),
            tmp.path().join("segments"),
        ] {
            assert_eq!(refused(&dir), None, "{}", dir.display());
        }
        // The real list: this test's own directory, and the home, are refused; a directory of its
        // own below the home is not.
        let exe_dir = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        assert!(low_writable_dir_refusal_in(&exe_dir, Some(&home)).is_some());
        assert!(low_writable_dir_refusal_in(&home, Some(&home)).is_some());
        assert_eq!(
            low_writable_dir_refusal_in(&home.join("segments"), Some(&home)),
            None
        );
        assert_eq!(
            comparable_dir(&upper(&tools.join("not-yet"))),
            comparable_dir(&tools).join("not-yet")
        );
    }

    /// A directory setting the miner refuses for Low workers stops their spawn as a decline: it
    /// lasts until the operator changes the setting, so a held lock waits instead of spending its
    /// attempts on respawns that cannot start.
    #[test]
    fn a_refused_worker_directory_is_a_decline() {
        let exe_dir = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let env = vec![(
            OsString::from(zkminer_prover_protocol::types::WITNESS_SEGMENT_DIR_ENV),
            exe_dir.clone().into_os_string(),
        )];
        let why = label_env_dirs(&env, Some(&exe_dir)).expect_err("the miner's own directory");
        assert!(
            why.starts_with(zkminer_prover_protocol::types::WORKER_DECLINED),
            "{why}"
        );
        assert!(declined("x").starts_with(zkminer_prover_protocol::types::WORKER_DECLINED));
    }

    /// What the miner runs of a worker binary at Medium outside `spawn` (discovery's GPU listings,
    /// the installs before a Low worker) runs in that binary's directory too, by its absolute path.
    #[test]
    fn a_medium_worker_command_runs_in_its_own_directory() {
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        assert_ne!(
            std::env::current_dir().unwrap(),
            system,
            "the test proves nothing"
        );
        let out = medium_command(&system.join("cmd.exe"))
            .args(["/c", "cd"])
            .output()
            .unwrap();
        let out = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.trim().eq_ignore_ascii_case(&system.to_string_lossy()),
            "{out}"
        );
        let relative = medium_command(Path::new("zkminer-prove-sp1.exe"));
        let here = std::env::current_dir().unwrap();
        assert_eq!(relative.get_current_dir(), Some(here.as_path()));
        assert_eq!(
            Path::new(relative.get_program()),
            here.join("zkminer-prove-sp1.exe")
        );
    }

    /// A failed SP1 server install is not run again at every Low SP1 spawn: a minute after the first
    /// failure, then twice as long after each, at most an hour.
    #[test]
    fn a_failed_sp1_server_install_backs_off() {
        use std::time::{Duration, Instant};
        let now = Instant::now();
        assert!(sp1_server_install_due(None, now));
        assert!(!sp1_server_install_due(
            Some((now, 1)),
            now + Duration::from_secs(59)
        ));
        assert!(sp1_server_install_due(
            Some((now, 1)),
            now + Duration::from_secs(60)
        ));
        assert!(!sp1_server_install_due(
            Some((now, 3)),
            now + Duration::from_secs(3 * 60)
        ));
        let minutes: Vec<u64> = (1..=8)
            .map(|times| sp1_server_install_wait(times).as_secs() / 60)
            .collect();
        assert_eq!(minutes, [1, 2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(sp1_server_install_wait(u32::MAX), Duration::from_secs(3600));
    }

    /// X-B: workers run at Low unless the operator opts out with exactly `0`; nothing else (unset,
    /// `1`, a typo) leaves them at Medium. And a worker started with the flag unset is at Low.
    #[test]
    fn low_integrity_is_the_default() {
        assert!(low_il_from(None));
        assert!(low_il_from(Some("1")));
        assert!(low_il_from(Some("")));
        assert!(low_il_from(Some("off")));
        assert!(!low_il_from(Some("0")));
        assert!(!low_il_from(Some(" 0 ")));
        if std::env::var_os(LOW_IL_WORKERS_ENV).is_none() {
            assert!(low_il_workers());
            let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
            let whoami = system.join("System32").join("whoami.exe");
            let env = vec![
                ("SystemRoot".into(), system.into_os_string()),
                (
                    zkminer_prover_protocol::types::LOW_INTEGRITY_WORKER_ENV.into(),
                    "1".into(),
                ),
            ];
            TEST_SPAWNS.with(|s| s.borrow_mut().clear());
            let mut child = spawn_worker("risc0", &whoami, env).unwrap();
            let _ = child.wait();
            assert!(child.is_low_integrity());
            assert_eq!(TEST_SPAWNS.with(|s| s.borrow().clone()), vec![true]);
        }
    }

    /// LocalSystem, LocalService and NetworkService are refused whatever their admin state, and so
    /// is an administrator under a service logon and an account that could not be told, unless
    /// overridden, and the refusal names the override. An administrator's console is not refused
    /// (it is paged or warned), nor is a standard account, nor the README's service account (a
    /// service logon without Administrators, whatever its privileges).
    #[test]
    fn service_accounts_and_admin_services_are_refused_and_consoles_are_not() {
        use crate::windows_account::AdminState;
        let user = "S-1-5-21-1004336348-1177238915-682003330-1001";
        let refused = |risk: io::Result<Option<AccountRisk>>, what: &str| {
            let refusal = account_refusal(&risk, false).expect("refused");
            assert!(
                refusal.contains(what) && refusal.contains(ALLOW_PRIVILEGED_ACCOUNT_ENV),
                "{refusal}"
            );
            assert_eq!(account_refusal(&risk, true), None);
        };
        for (sid, account) in [
            ("S-1-5-18", "LocalSystem"),
            ("s-1-5-19", "LocalService"),
            ("S-1-5-20", "NetworkService"),
        ] {
            for admin in [AdminState::Full, AdminState::Filtered, AdminState::None] {
                for service in [false, true] {
                    let risk = classify_account(sid, admin, service);
                    assert_eq!(risk, Some(AccountRisk::ServiceAccount(account)), "{sid}");
                    refused(Ok(risk), account);
                }
            }
        }
        // Not to be confused with a domain or local account that merely starts the same way.
        assert_eq!(classify_account("S-1-5-180", AdminState::None, false), None);
        let admin_service = classify_account(user, AdminState::Full, true);
        assert_eq!(admin_service, Some(AccountRisk::AdminService));
        refused(Ok(admin_service), "administrator");
        // N-2: an account that could not be told fails closed.
        refused(Err(io::Error::other("no token")), "could not tell");
        for (admin, risk) in [
            (AdminState::Full, Some(AccountRisk::Elevated)),
            (AdminState::Filtered, Some(AccountRisk::FilteredAdmin)),
            (AdminState::None, None),
        ] {
            assert_eq!(classify_account(user, admin, false), risk);
            assert_eq!(account_refusal(&Ok(risk), false), None);
        }
        // An administrator's console that is not elevated stays one under a service logon too.
        assert_eq!(
            classify_account(user, AdminState::Filtered, true),
            Some(AccountRisk::FilteredAdmin)
        );
        assert_eq!(classify_account(user, AdminState::None, true), None);
        // This process's account can be told, and tests do not run as a service account (a CI
        // runner may be an administrator under a service logon).
        let here = account_risk().unwrap();
        assert!(
            !matches!(here, Some(AccountRisk::ServiceAccount(_))),
            "{here:?}"
        );
    }

    #[test]
    fn command_lines_and_environment_blocks() {
        let line = |args: &[&str]| {
            let l = command_line(
                Path::new(r"C:\a b\w.exe"),
                &args.iter().map(OsStr::new).collect::<Vec<_>>(),
            )
            .unwrap();
            String::from_utf16(&l[..l.len() - 1]).unwrap()
        };
        assert_eq!(line(&[]), r#""C:\a b\w.exe""#);
        assert_eq!(
            line(&["plain", "two words", "", r#"q"uote"#, r"tail\"]),
            r#""C:\a b\w.exe" plain "two words" "" "q\"uote" tail\"#
        );
        assert_eq!(line(&[r"a b\"]), r#""C:\a b\w.exe" "a b\\""#);
        assert!(command_line(Path::new("a\"b"), &[]).is_err());
        let block = environment_block(&[
            ("b".into(), "2".into()),
            ("A".into(), "1".into()),
            ("B".into(), "3".into()),
        ])
        .unwrap();
        assert_eq!(String::from_utf16(&block).unwrap(), "A=1\0B=3\0\0");
        assert_eq!(environment_block(&[]).unwrap(), vec![0, 0]);
        assert!(environment_block(&[("A=B".into(), "1".into())]).is_err());
    }

    /// The Low label the miner itself puts on a directory a setting names is taken off it, and off
    /// what below it inherited it; a directory without it, or with a Low label of another make,
    /// is left as it is.
    #[test]
    fn a_low_label_the_miner_set_is_taken_back() {
        use zkminer_prover_protocol::trust::{replacers_of, Place};
        let own = zkminer_prover_protocol::logon::own_user_sid().unwrap();
        let low = |path: &Path| replacers_of(path, &own, Place::Above).unwrap().low_label;
        let base = tempfile::tempdir().unwrap();
        let labelled = base.path().join("labelled");
        let worker = labelled.join("provers").join("worker.exe");
        std::fs::create_dir_all(worker.parent().unwrap()).unwrap();
        std::fs::write(&worker, b"").unwrap();
        label_low_writable(&labelled).unwrap();
        assert!(low(&labelled).is_some() && low(&worker).is_some());
        assert!(take_back_own_low_label(&labelled).unwrap());
        assert_eq!(low(&labelled), None);
        assert_eq!(low(&worker), None, "the file below inherits Medium");
        assert!(
            !take_back_own_low_label(&labelled).unwrap(),
            "nothing left to take"
        );
        // Another make of Low label (no inheritance by files): not the miner's, left alone.
        let other = base.path().join("other");
        std::fs::create_dir(&other).unwrap();
        let out = std::process::Command::new("icacls")
            .arg(&other)
            .args(["/setintegritylevel", "(CI)L"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert!(!take_back_own_low_label(&other).unwrap());
        assert!(low(&other).is_some());
        assert!(!take_back_own_low_label(&base.path().join("missing")).unwrap());
    }
}
