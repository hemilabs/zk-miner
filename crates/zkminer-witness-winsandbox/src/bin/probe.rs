//! `zkminer-witness-winsandbox-probe`: run by `self_test` inside a role's sandbox. It tries what the
//! sandbox must prevent and prints one line per check on the handle given by `--out`:
//! `name result detail`, where result is `allowed` / `denied` (or `yes` / `no`, `low` / …).
//!
//! ```text
//! zkminer-witness-winsandbox-probe --out H --loopback-port P --user-file F --user-dir D --alloc N
//! zkminer-witness-winsandbox-probe --out H --sections N [--hold-ms T]
//! ```
//!
//! The second form does one thing: it commits `N` bytes in pagefile-backed sections, which the job
//! object's memory cap does not count, and holds them for `T` ms (10 s unless given). Under a cap
//! below `N` the miner ends it meanwhile; `sections allowed …` is printed only if nothing did.

#[cfg(not(windows))]
fn main() {}

/// The access list `zkminer_prover_protocol::threads` gives every thread
/// (`D:P(A;;GA;;;SY)(A;;0x100800;;;OW)`), as Windows reads it back from a thread.
#[cfg(windows)]
const THREAD_DACL_READ_BACK: &str = "D:P(A;;0x1fffff;;;SY)(A;;0x100800;;;OW)";

#[cfg(windows)]
fn main() {
    // First: libraries loaded by name come from beside this binary or System32 only, never from
    // its current directory or `PATH` (`zkminer_prover_protocol::trust::restrict_library_search`),
    // as in the miner and the GPU workers.
    if let Err(e) = zkminer_prover_protocol::trust::restrict_library_search() {
        eprintln!(
            "zkminer-witness-winsandbox-probe: the library search could not be limited to \
             System32 ({e})"
        );
    }
    use std::io::Write;
    use std::os::windows::io::{FromRawHandle, RawHandle};

    // As every sandboxed binary does first thing: its threads closed to other processes.
    let locked = zkminer_prover_protocol::threads::lock_threads();
    let narrowed = zkminer_prover_protocol::logon::narrow_default_dacl();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let get = |flag: &str| {
        args.iter()
            .position(|a| a == flag)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let Some(out) = get("--out").and_then(|v| v.parse::<usize>().ok()) else {
        std::process::exit(2)
    };
    // SAFETY: the handle the parent passed for this.
    let mut out = unsafe { std::fs::File::from_raw_handle(out as RawHandle) };
    let mut say = |line: String| {
        let _ = writeln!(out, "{line}");
    };

    // The self-test's other run: sections past the job's memory cap, and nothing else.
    if let Some(n) = get("--sections").and_then(|v| v.parse::<usize>().ok()) {
        let hold = get("--hold-ms")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(10_000);
        say(format!(
            "sections {}",
            checks::sections(n, std::time::Duration::from_millis(hold))
        ));
        return;
    }

    say(format!(
        "app_container {}",
        if zkminer_witness_winsandbox::in_app_container() {
            "yes"
        } else {
            "no"
        }
    ));
    say(match zkminer_witness_winsandbox::integrity_rid() {
        Some(r) if r < 0x2000 => format!("integrity low rid={r:#x}"),
        Some(r) => format!("integrity not-low rid={r:#x}"),
        None => "integrity unknown".into(),
    });
    say(format!("internet {}", checks::connect([1, 1, 1, 1], 443)));
    if let Some(p) = get("--loopback-port").and_then(|v| v.parse::<u16>().ok()) {
        say(format!("loopback {}", checks::connect([127, 0, 0, 1], p)));
    }
    if let Some(f) = get("--user-file") {
        say(format!("user_file_read {}", checks::open_read(&f)));
    }
    // The miner's own files its role may not read (each `--secret`): `secret <result> path=<path>`.
    for f in args
        .windows(2)
        .filter(|w| w[0] == "--secret")
        .map(|w| w[1].clone())
    {
        say(format!("secret {} path={f}", checks::open_read(&f)));
    }
    if let Some(d) = get("--user-dir") {
        say(format!(
            "user_dir_write {}",
            checks::create_file(&format!("{d}\\probe-wrote-this.tmp"))
        ));
    }
    say(format!("child_process {}", checks::child_process()));
    // Its own AppContainer folder, found from its own SID as `own_container` finds it to seal it
    // (not from the environment): read only, so nothing can fill the disk from it. Only "access
    // denied" passes: any other error (no such folder) fails the check.
    say(match zkminer_prover_protocol::logon::own_container() {
        Ok((Some(p), _)) => match container_folder_of(&p) {
            Some(d) => match checks::create_file(&format!("{d}\\probe-wrote-this.tmp")) {
                r if r == "denied err=5" => "container_folder_write denied".to_string(),
                r => format!("container_folder_write unexpected {r}"),
            },
            None => "container_folder_write no-folder".into(),
        },
        _ => "container_folder_write not-in-app-container".into(),
    });
    // Its AppContainer SID and its capabilities ("container <package> <capability>").
    say(match zkminer_prover_protocol::logon::own_container() {
        Ok((Some(p), caps)) => format!("container {p} {}", caps.join(",")),
        Ok((None, _)) => "container none".into(),
        Err(e) => format!("container unreadable {e}"),
    });
    say(match narrowed {
        Ok(true) => "default_dacl narrowed".into(),
        Ok(false) => "default_dacl not-in-app-container".into(),
        Err(e) => format!("default_dacl failed {e}"),
    });
    // A thread started after: its descriptor names nobody but SYSTEM and the owner's narrow rights
    // (no user or package SID with every right, which a sibling or a Low process could use).
    say(match locked {
        Err(e) => format!("thread_locked no lock_threads={e}"),
        Ok(()) => {
            use std::os::windows::io::AsRawHandle;
            // Read once the thread runs (the loader's hook runs on it before its own code; `spawn`
            // may return before that).
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
            let t = std::thread::spawn(move || {
                let _ = started_tx.send(());
                let _ = rx.recv();
            });
            let _ = started_rx.recv();
            let sddl = zkminer_witness_winsandbox::security_sddl(t.as_raw_handle());
            drop(tx);
            let _ = t.join();
            // Exactly the lock's access list, read back (SYSTEM every right, the owner only to see
            // and wait): any other entry, one for a well-known group or alias such as `WD` or `AC`
            // included, fails the check.
            match sddl {
                Ok(s) if s.split("S:").next() == Some(THREAD_DACL_READ_BACK) => {
                    "thread_locked yes".into()
                }
                Ok(s) => format!("thread_locked no {s}"),
                Err(e) => format!("thread_locked no read={e}"),
            }
        }
    });
    if let Some(n) = get("--alloc").and_then(|v| v.parse::<usize>().ok()) {
        say(format!("alloc_over_cap {}", checks::commit(n)));
    }
}

#[cfg(windows)]
mod checks {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Networking::WinSock::{
        closesocket, connect as ws_connect, ioctlsocket, select, socket, WSAGetLastError,
        WSAStartup, AF_INET, FD_SET, FIONBIO, INVALID_SOCKET, IN_ADDR, IN_ADDR_0, IPPROTO_TCP,
        SOCKADDR, SOCKADDR_IN, SOCK_STREAM, TIMEVAL, WSADATA, WSAEWOULDBLOCK,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_DELETE_ON_CLOSE,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Memory::{
        CreateFileMappingW, MapViewOfFile, VirtualAlloc, VirtualFree, FILE_MAP_WRITE, MEM_COMMIT,
        MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, PROCESS_INFORMATION, STARTUPINFOW,
    };

    fn wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(Some(0))
            .collect()
    }

    /// `allowed` if a TCP connection to `ip:port` completes within 3 s, else `denied <error>`.
    pub fn connect(ip: [u8; 4], port: u16) -> String {
        // SAFETY: plain Winsock FFI; the socket is closed on every path.
        unsafe {
            let mut wsa: WSADATA = std::mem::zeroed();
            if WSAStartup(0x0202, &mut wsa) != 0 {
                return format!("denied wsastartup={}", WSAGetLastError());
            }
            let s = socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP);
            if s == INVALID_SOCKET {
                return format!("denied socket={}", WSAGetLastError());
            }
            let mut nb = 1u32;
            ioctlsocket(s, FIONBIO, &mut nb);
            let addr = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: port.to_be(),
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(ip),
                    },
                },
                sin_zero: [0; 8],
            };
            let rc = ws_connect(
                s,
                &addr as *const _ as *const SOCKADDR,
                std::mem::size_of::<SOCKADDR_IN>() as i32,
            );
            let result = if rc == 0 {
                "allowed".to_string()
            } else {
                let e = WSAGetLastError();
                if e != WSAEWOULDBLOCK {
                    format!("denied connect={e}")
                } else {
                    let mut w: FD_SET = std::mem::zeroed();
                    w.fd_count = 1;
                    w.fd_array[0] = s;
                    let mut x: FD_SET = std::mem::zeroed();
                    x.fd_count = 1;
                    x.fd_array[0] = s;
                    let tv = TIMEVAL {
                        tv_sec: 3,
                        tv_usec: 0,
                    };
                    let n = select(0, std::ptr::null_mut(), &mut w, &mut x, &tv);
                    if n > 0 && w.fd_count == 1 {
                        "allowed".to_string()
                    } else if n == 0 {
                        "denied timeout".to_string()
                    } else {
                        format!("denied select={n} err={}", WSAGetLastError())
                    }
                }
            };
            closesocket(s);
            result
        }
    }

    pub fn open_read(path: &str) -> String {
        let w = wide(path);
        // SAFETY: plain FFI.
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            // SAFETY: plain FFI.
            return format!("denied err={}", unsafe { GetLastError() });
        }
        // SAFETY: just opened.
        unsafe { CloseHandle(h) };
        "allowed".into()
    }

    pub fn create_file(path: &str) -> String {
        let w = wide(path);
        // SAFETY: plain FFI; delete-on-close leaves nothing behind.
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                GENERIC_WRITE,
                0,
                std::ptr::null(),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            // SAFETY: plain FFI.
            return format!("denied err={}", unsafe { GetLastError() });
        }
        // SAFETY: just opened.
        unsafe { CloseHandle(h) };
        "allowed".into()
    }

    pub fn child_process() -> String {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let app = wide(&format!(r"{root}\System32\cmd.exe"));
        let mut cmd = wide("cmd.exe /c exit 0");
        // SAFETY: plain FFI.
        unsafe {
            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            if CreateProcessW(
                app.as_ptr(),
                cmd.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                0,
                std::ptr::null(),
                std::ptr::null(),
                &si,
                &mut pi,
            ) == 0
            {
                return format!("denied err={}", GetLastError());
            }
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
        "allowed".into()
    }

    pub fn commit(n: usize) -> String {
        // SAFETY: plain FFI; released if it succeeded.
        unsafe {
            let p = VirtualAlloc(
                std::ptr::null(),
                n,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            );
            if p.is_null() {
                return format!("denied err={}", GetLastError());
            }
            VirtualFree(p, 0, MEM_RELEASE);
        }
        "allowed".into()
    }

    /// Commits `n` bytes in unnamed pagefile-backed sections of 4 MiB (each created, mapped, and
    /// every page of it written) and holds them for `hold`: `allowed …` if this process still
    /// runs then, `denied …` if the system refused one. They are never released: the process ends
    /// first, one way or the other.
    pub fn sections(n: usize, hold: std::time::Duration) -> String {
        const SECTION_BYTES: usize = 4 << 20;
        let mut held = 0usize;
        while held < n {
            // SAFETY: plain FFI; the view is `SECTION_BYTES` long and writable, and stays mapped.
            unsafe {
                let section = CreateFileMappingW(
                    INVALID_HANDLE_VALUE,
                    std::ptr::null(),
                    PAGE_READWRITE,
                    0,
                    SECTION_BYTES as u32,
                    std::ptr::null(),
                );
                if section.is_null() {
                    return format!("denied err={} after {held} bytes", GetLastError());
                }
                let view = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, SECTION_BYTES);
                if view.Value.is_null() {
                    return format!("denied map err={} after {held} bytes", GetLastError());
                }
                let bytes = view.Value.cast::<u8>();
                for page in (0..SECTION_BYTES).step_by(4096) {
                    bytes.add(page).write_volatile(1);
                }
            }
            held += SECTION_BYTES;
        }
        std::thread::sleep(hold);
        format!("allowed {held} bytes held for {} ms", hold.as_millis())
    }
}

/// The folder of the AppContainer `sid` (a string), by `GetAppContainerFolderPath`, loaded at run
/// time: `userenv.dll` (and `ole32.dll`, which pulls in `user32`) imported at load would fail this
/// process's start, win32k being off. The returned string is left allocated (one, in a probe).
#[cfg(windows)]
fn container_folder_of(sid: &str) -> Option<String> {
    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(name: *const u16) -> *mut core::ffi::c_void;
        fn GetProcAddress(
            module: *mut core::ffi::c_void,
            name: *const u8,
        ) -> *mut core::ffi::c_void;
    }
    type GetFolder = unsafe extern "system" fn(*const u16, *mut *mut u16) -> i32;
    let dll: Vec<u16> = "userenv.dll".encode_utf16().chain([0]).collect();
    // SAFETY: a NUL-terminated name and a symbol of the documented signature.
    let get: GetFolder = unsafe {
        let module = LoadLibraryW(dll.as_ptr());
        if module.is_null() {
            return None;
        }
        let f = GetProcAddress(module, b"GetAppContainerFolderPath\0".as_ptr());
        if f.is_null() {
            return None;
        }
        std::mem::transmute::<*mut core::ffi::c_void, GetFolder>(f)
    };
    let text: Vec<u16> = sid.encode_utf16().chain([0]).collect();
    let mut out: *mut u16 = std::ptr::null_mut();
    // SAFETY: a NUL-terminated SID string.
    let hr = unsafe { get(text.as_ptr(), &mut out) };
    if hr < 0 || out.is_null() {
        return None;
    }
    // SAFETY: a NUL-terminated string from the call.
    unsafe {
        let n = (0..).take_while(|&i| *out.add(i) != 0).count();
        Some(String::from_utf16_lossy(std::slice::from_raw_parts(out, n)))
    }
}
