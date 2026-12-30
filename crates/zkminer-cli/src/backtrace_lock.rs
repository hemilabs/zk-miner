//! The Rust standard library prints a panic's backtrace (when `RUST_BACKTRACE` asks for one) and
//! an error's captured backtrace (`RUST_LIB_BACKTRACE`) through its Windows symboliser, which
//! serialises itself on a named mutex, `Local\RustBacktraceMutex<pid>`: it creates (or opens) it
//! with no security descriptor of its own and waits on it without a limit. The name is fixed and
//! the pid public, so a Low-integrity worker (or, for a miner run as a service, where `Local\` is
//! the global namespace, any local account) could create it first, or open and hold the miner's
//! own: the miner's next panic then hung inside the panic hook, before `PAGE: MINER-PANIC`, with no
//! restart and whatever lock the thread held still held.
//!
//! So the miner creates that mutex itself, first thing, granted to this user and SYSTEM only and
//! labelled Medium no-read-up/no-write-up/no-execute-up (a Low process gets no access to it, not
//! even `SYNCHRONIZE`), and keeps it for its life; std then opens this one. If the name is already
//! taken (someone else made it) or it cannot be made, the miner removes both variables from its own
//! environment before anything reads them, so no backtrace is printed (the workers inherit that),
//! and says so once logging is up.

use std::ffi::c_void;
use std::sync::OnceLock;

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit_handle: i32,
}

#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexW(
        attributes: *const SecurityAttributes,
        owned: i32,
        name: *const u16,
    ) -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn GetLastError() -> u32;
    fn LocalFree(mem: *mut c_void) -> *mut c_void;
}

/// std's name for the mutex in process `pid` (backtrace-rs `dbghelp::init`): eight upper-case hex
/// digits, zero-padded.
pub(crate) fn mutex_name(pid: u32) -> String {
    format!("Local\\RustBacktraceMutex{pid:08X}")
}

/// The variables that make std symbolise a backtrace.
const VARIABLES: [&str; 2] = ["RUST_BACKTRACE", "RUST_LIB_BACKTRACE"];

/// What [`protect`] has to say once logging is up.
static NOTE: OnceLock<String> = OnceLock::new();

/// How the mutex came out.
#[derive(Debug)]
pub(crate) enum Made {
    /// Made by this call, protected; its handle is kept for the process's life.
    Ours,
    /// The name was taken already: another process made it.
    Taken,
    /// It could not be made.
    Failed(std::io::Error),
}

/// Create `name` as a mutex granted to this user and SYSTEM only, labelled Medium NW/NR/NX; the
/// handle is left open (never closed) when it is ours.
pub(crate) fn make_protected(name: &str) -> Made {
    const SDDL_REVISION_1: u32 = 1;
    const ERROR_ALREADY_EXISTS: u32 = 183;

    let user = match zkminer_config::wallet::current_user_sid() {
        Ok(u) => u,
        Err(e) => return Made::Failed(e),
    };
    let sddl: Vec<u16> = format!("O:{user}D:P(A;;GA;;;{user})(A;;GA;;;SY)S:(ML;;NWNRNX;;;ME)")
        .encode_utf16()
        .chain([0])
        .collect();
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let mut descriptor: *mut c_void = std::ptr::null_mut();
    // SAFETY: a NUL-terminated SDDL string and an out-pointer; the descriptor is freed below.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Made::Failed(std::io::Error::last_os_error());
    }
    let attributes = SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32,
        descriptor,
        inherit_handle: 0,
    };
    // SAFETY: a valid SECURITY_ATTRIBUTES that outlives the call and a NUL-terminated name.
    let (handle, error) = unsafe {
        let h = CreateMutexW(&attributes, 0, wide.as_ptr());
        (h, GetLastError())
    };
    let failure = std::io::Error::last_os_error();
    // SAFETY: allocated by the conversion above, not used after this.
    unsafe { LocalFree(descriptor) };
    if handle.is_null() {
        return Made::Failed(failure);
    }
    if error == ERROR_ALREADY_EXISTS {
        // SAFETY: a handle this call opened; the object is someone else's.
        unsafe { CloseHandle(handle) };
        return Made::Taken;
    }
    // Kept open for the process's life: std's own CreateMutexA then opens this object.
    Made::Ours
}

/// First thing in the miner's `main`, before any other thread exists: make std's backtrace mutex
/// ours, or, if that cannot be done, stop std from ever waiting on it.
pub(crate) fn protect() {
    let made = make_protected(&mutex_name(std::process::id()));
    let why = match made {
        Made::Ours => return,
        Made::Taken => "another process made it first".to_string(),
        Made::Failed(e) => format!("it could not be made ({e})"),
    };
    let set: Vec<&str> = VARIABLES
        .into_iter()
        .filter(|v| std::env::var_os(v).is_some())
        .collect();
    for v in &set {
        // Before any other thread exists and before std read it (it reads it once, at the first
        // backtrace).
        std::env::remove_var(v);
    }
    let _ = NOTE.set(if set.is_empty() {
        format!(
            "the standard library's backtrace lock (Local\\RustBacktraceMutex) could not be taken by \
             the miner: {why}. Backtraces stay off (RUST_BACKTRACE is not set)"
        )
    } else {
        format!(
            "the standard library's backtrace lock (Local\\RustBacktraceMutex) could not be taken by \
             the miner: {why}. Another program holding it would make the miner's next panic hang \
             before it is paged, so {} {} ignored for this run: no backtraces are printed",
            set.join(" and "),
            if set.len() == 1 { "is" } else { "are" }
        )
    });
}

/// What [`protect`] had to say, once: logged once logging is up.
pub(crate) fn note() -> Option<&'static str> {
    NOTE.get().map(String::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    /// Set in the child's environment to the mutex name it tries ([`low_child`]).
    const CHILD_ENV: &str = "ZKMINER_TEST_BACKTRACE_MUTEX_NAME";

    #[repr(C)]
    struct ThreadEntry32 {
        size: u32,
        usage: u32,
        thread_id: u32,
        owner_pid: u32,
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
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
        fn Thread32First(snapshot: *mut c_void, entry: *mut ThreadEntry32) -> i32;
        fn Thread32Next(snapshot: *mut c_void, entry: *mut ThreadEntry32) -> i32;
        fn OpenThread(access: u32, inherit: i32, thread_id: u32) -> *mut c_void;
        fn ResumeThread(thread: *mut c_void) -> u32;
        fn OpenMutexW(access: u32, inherit: i32, name: *const u16) -> *mut c_void;
        fn WaitForSingleObject(handle: *mut c_void, millis: u32) -> u32;
        fn ReleaseMutex(handle: *mut c_void) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
        fn SetTokenInformation(
            token: *mut c_void,
            class: i32,
            info: *const c_void,
            length: u32,
        ) -> i32;
    }

    const SYNCHRONIZE: u32 = 0x0010_0000;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    /// Lowers `process` (created suspended) to Low integrity, as the miner lowers a worker.
    fn lower_to_low(process: *mut c_void) {
        let mut low: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x10, 0x00, 0x00];
        let mut token = std::ptr::null_mut();
        // SAFETY: a valid process handle; the token is owned at once; the label and its SID
        // outlive the call.
        unsafe {
            assert_ne!(OpenProcessToken(process, 0x0008 | 0x0080, &mut token), 0);
            let token = OwnedHandle::from_raw_handle(token);
            let label = TokenMandatoryLabel {
                sid: low.as_mut_ptr().cast(),
                attributes: 0x20,
            };
            let size = (std::mem::size_of::<TokenMandatoryLabel>() + low.len()) as u32;
            assert_ne!(
                SetTokenInformation(
                    token.as_raw_handle(),
                    25,
                    (&label as *const TokenMandatoryLabel).cast(),
                    size
                ),
                0,
                "{}",
                std::io::Error::last_os_error()
            );
        }
    }

    /// Resumes the threads of `pid` (this test's own child).
    fn resume(pid: u32) {
        // SAFETY: plain toolhelp calls; every handle is owned at once.
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(0x4, 0);
            assert!(!snapshot.is_null() && snapshot as isize != -1);
            let snapshot = OwnedHandle::from_raw_handle(snapshot);
            let mut entry = ThreadEntry32 {
                size: std::mem::size_of::<ThreadEntry32>() as u32,
                usage: 0,
                thread_id: 0,
                owner_pid: 0,
                base_priority: 0,
                delta_priority: 0,
                flags: 0,
            };
            let mut ok = Thread32First(snapshot.as_raw_handle(), &mut entry);
            while ok != 0 {
                if entry.owner_pid == pid {
                    let thread = OpenThread(0x0002, 0, entry.thread_id);
                    assert!(!thread.is_null());
                    let thread = OwnedHandle::from_raw_handle(thread);
                    assert_ne!(ResumeThread(thread.as_raw_handle()), u32::MAX);
                }
                ok = Thread32Next(snapshot.as_raw_handle(), &mut entry);
            }
        }
    }

    /// Run as the child by the test below (a no-op otherwise): tries to open the named mutex for
    /// `SYNCHRONIZE` and take it, as a squatter would, and says how that went.
    #[test]
    fn low_child() {
        let Some(name) = std::env::var_os(CHILD_ENV) else {
            return;
        };
        let name = wide(&name.to_string_lossy());
        // SAFETY: a NUL-terminated name; the handle is owned at once.
        let result = unsafe {
            let h = OpenMutexW(SYNCHRONIZE, 0, name.as_ptr());
            if h.is_null() {
                format!("REFUSED {}", GetLastError())
            } else {
                let h = OwnedHandle::from_raw_handle(h);
                format!("TAKEN {}", WaitForSingleObject(h.as_raw_handle(), 0))
            }
        };
        println!("\nRESULT {result}");
    }

    /// What a Low-integrity child gets trying to take the mutex `name`.
    fn low_child_tries(name: &str) -> String {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "backtrace_lock::tests::low_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, name)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            // Suspended (lowered before it runs), no window.
            .creation_flags(0x0000_0004 | 0x0800_0000)
            .spawn()
            .unwrap();
        lower_to_low(child.as_raw_handle());
        resume(child.id());
        let stdout = child.stdout.take().unwrap();
        let result = BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
            .find_map(|l| l.split_once("RESULT ").map(|(_, r)| r.trim().to_string()))
            .unwrap_or_default();
        let _ = child.wait();
        result
    }

    #[test]
    fn the_name_is_the_standard_librarys() {
        assert_eq!(mutex_name(0x1234), "Local\\RustBacktraceMutex00001234");
        assert_eq!(mutex_name(0xABCD_EF01), "Local\\RustBacktraceMutexABCDEF01");
        assert_eq!(mutex_name(0), "Local\\RustBacktraceMutex00000000");
    }

    /// A Low process can take a mutex made with the default security (what std makes) but gets
    /// nothing of the one the miner makes, which this process itself still opens and takes (as
    /// std's symboliser does); the name made twice is taken the second time.
    #[test]
    fn a_low_process_cannot_take_the_miners_backtrace_mutex() {
        let pid = std::process::id();
        let plain = format!("Local\\zkminer-test-backtrace-{pid}-plain");
        let protected = format!("Local\\zkminer-test-backtrace-{pid}-protected");
        let plain_w = wide(&plain);
        // SAFETY: a NUL-terminated name, default security; owned at once.
        let plain_handle = unsafe {
            let h = CreateMutexW(std::ptr::null(), 0, plain_w.as_ptr());
            assert!(!h.is_null());
            OwnedHandle::from_raw_handle(h)
        };
        assert_eq!(
            low_child_tries(&plain),
            "TAKEN 0",
            "the test detects a take"
        );
        drop(plain_handle);

        assert!(matches!(make_protected(&protected), Made::Ours));
        let result = low_child_tries(&protected);
        assert_eq!(result, "REFUSED 5", "a Low process opened it: {result}");
        // This process opens it as std does (CreateMutexA with no attributes) and takes it.
        let protected_w = wide(&protected);
        // SAFETY: a NUL-terminated name; owned at once; released before the handle closes.
        unsafe {
            let h = CreateMutexW(std::ptr::null(), 0, protected_w.as_ptr());
            assert!(!h.is_null(), "{}", std::io::Error::last_os_error());
            let h = OwnedHandle::from_raw_handle(h);
            assert_eq!(WaitForSingleObject(h.as_raw_handle(), 0), 0);
            assert_ne!(ReleaseMutex(h.as_raw_handle()), 0);
        }
        assert!(matches!(make_protected(&protected), Made::Taken));
    }
}
