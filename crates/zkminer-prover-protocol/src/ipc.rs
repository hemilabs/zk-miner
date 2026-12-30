//! The worker's end of the IPC stream on Windows.

use std::io;
use std::os::windows::io::{AsHandle, AsRawHandle};

/// The real stdout, kept for IPC alone, with the process's stdout pointed at stderr.
///
/// Anything else printing to stdout would corrupt the bincode stream, and the dispatcher kills a
/// worker whose stream it cannot parse: circom-witnesscalc prints during risc0's Groth16 witness,
/// gnark's Go code may print, and `sp1-gpu-server`, a child, announces itself on the stdout it
/// inherits. Two stdouts are redirected: the OS standard handle, which Rust's `println!` writes
/// through and children inherit, and the C runtime's descriptor 1, which C and C++ `printf` use.
/// The handle returned is not inheritable, so no child holds the stream open either.
///
/// Nor does a child hold the worker's other ends of the miner's pipes under their own handles: the
/// standard handles (stdin is the miner's command stream, stderr its log pipe) and descriptor 1's
/// are made not inheritable. A child std starts with every inheritable handle of this process
/// (SP1's `sp1-gpu-server`, a probe), and another Low worker that opens that child could read this
/// worker's commands out of it, or write into its stderr. A child still gets what it is given as
/// its own standard handles: std duplicates the worker's for a child started with
/// `Stdio::inherit()`, so one whose stdin is not set to something else reads the command stream.
///
/// The original stdout handle is closed (by `_dup2`), but a DLL with a C runtime of its own (a GPU
/// runtime's), loaded before, keeps its number as its own descriptor 1: the next handle the worker
/// opened took that number, and that runtime's `printf` (a HIP kernel's) wrote into it, a segment
/// or a proof file (w7-p-guestout L2). So the number is taken again at once by a handle to NUL,
/// kept for the life of the worker ([`hold_with_nul`]).
pub fn take_ipc_stdout() -> std::fs::File {
    #[link(name = "kernel32")]
    extern "system" {
        fn SetStdHandle(std_handle: u32, handle: *mut std::ffi::c_void) -> i32;
        fn GetStdHandle(std_handle: u32) -> *mut std::ffi::c_void;
        fn SetHandleInformation(handle: *mut std::ffi::c_void, mask: u32, flags: u32) -> i32;
    }
    extern "C" {
        fn _dup2(from: i32, to: i32) -> i32;
        fn _get_osfhandle(fd: i32) -> isize;
    }
    const STD_INPUT_HANDLE: u32 = -10i32 as u32;
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    const HANDLE_FLAG_INHERIT: u32 = 1;

    let original = io::stdout().as_raw_handle() as usize;
    // A duplicate, because `_dup2` below closes descriptor 1 and with it the original handle.
    let ipc = io::stdout()
        .as_handle()
        .try_clone_to_owned()
        .expect("failed to duplicate stdout for IPC");
    // SAFETY: plain kernel32 and C runtime calls on this process's own standard handles and
    // descriptors; a handle that is not there (-1 or null) is refused by `SetHandleInformation`.
    unsafe {
        SetStdHandle(STD_OUTPUT_HANDLE, io::stderr().as_raw_handle());
        _dup2(2, 1);
        hold_with_nul(original);
        for handle in [
            GetStdHandle(STD_INPUT_HANDLE),
            GetStdHandle(STD_ERROR_HANDLE),
            _get_osfhandle(1) as *mut std::ffi::c_void,
        ] {
            SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0);
        }
    }
    std::fs::File::from(ipc)
}

/// Take the handle number `value`, just freed, with a handle to NUL, kept open for the life of the
/// process: Windows gives the most recently freed number to the next handle opened, so this is the
/// next open. Tried a few times (another thread may take it first); `false` if it did not come.
fn hold_with_nul(value: usize) -> bool {
    use std::os::windows::io::IntoRawHandle;
    if value == 0 || value == usize::MAX {
        return false;
    }
    let mut extra = Vec::new();
    let mut held = false;
    for _ in 0..8 {
        let Ok(nul) = std::fs::OpenOptions::new().write(true).open("NUL") else {
            break;
        };
        if nul.as_raw_handle() as usize == value {
            // Never closed: the number stays NUL's.
            let _ = nul.into_raw_handle();
            held = true;
            break;
        }
        extra.push(nul);
    }
    drop(extra);
    held
}

#[cfg(test)]
mod tests {
    use std::os::windows::io::AsRawHandle;

    /// The helper, started with its stdout a pipe: takes the IPC stdout as a worker does, and says
    /// what the original stdout's number now names, and whether the IPC end is another number.
    #[test]
    #[ignore = "run by the_original_stdout_number_names_nul_after_the_ipc_takes_stdout"]
    fn stdout_taking_helper() {
        if std::env::var_os("ZKMINER_TEST_IPC_HELPER").is_none() {
            return;
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetFileType(handle: *mut std::ffi::c_void) -> u32;
        }
        let original = std::io::stdout().as_raw_handle();
        let ipc = super::take_ipc_stdout();
        // SAFETY: a handle number of this process, open or not: GetFileType only asks.
        let kind = unsafe { GetFileType(original) };
        eprintln!(
            "ORIGINAL type={kind} same_as_ipc={}",
            ipc.as_raw_handle() == original
        );
    }

    /// After a worker takes its stdout for IPC, the original stdout's number names NUL (a character
    /// device, 2), not the freed number a later file would take, nor the IPC pipe (3).
    #[test]
    fn the_original_stdout_number_names_nul_after_the_ipc_takes_stdout() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ipc::tests::stdout_taking_helper",
                "--ignored",
                "--nocapture",
            ])
            .env("ZKMINER_TEST_IPC_HELPER", "1")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("ORIGINAL type=2 same_as_ipc=false"),
            "{err}\n{}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}
