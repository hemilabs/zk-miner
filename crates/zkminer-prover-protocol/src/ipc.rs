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
