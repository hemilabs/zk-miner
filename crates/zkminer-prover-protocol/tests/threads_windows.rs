//! Windows: a thread left open (as the loader's own workers are, which never run the thread-attach
//! hook) is locked by [`keep_threads_locked`]'s next pass.
#![cfg(windows)]

use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::time::Duration;

#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
    fn SetKernelObjectSecurity(
        handle: *mut c_void,
        information: u32,
        descriptor: *mut c_void,
    ) -> i32;
    fn GetKernelObjectSecurity(
        handle: *mut c_void,
        information: u32,
        descriptor: *mut c_void,
        len: u32,
        needed: *mut u32,
    ) -> i32;
    fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
        descriptor: *mut c_void,
        revision: u32,
        information: u32,
        out: *mut *mut u16,
        len: *mut u32,
    ) -> i32;
}

const DACL: u32 = 0x4;

fn dacl_of(handle: *mut c_void) -> String {
    let mut buf = vec![0u64; 512];
    let mut needed = 0u32;
    // SAFETY: plain FFI with a buffer of the size passed.
    assert_ne!(
        unsafe {
            GetKernelObjectSecurity(
                handle,
                DACL,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
                &mut needed,
            )
        },
        0
    );
    let mut out: *mut u16 = std::ptr::null_mut();
    // SAFETY: a descriptor just read; the string is leaked (a test).
    assert_ne!(
        unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                buf.as_mut_ptr().cast(),
                1,
                DACL,
                &mut out,
                std::ptr::null_mut(),
            )
        },
        0
    );
    let mut n = 0;
    // SAFETY: a NUL-terminated string from the call above.
    unsafe {
        while *out.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(out, n))
    }
}

#[test]
fn a_thread_left_open_is_locked_by_the_next_pass() {
    zkminer_prover_protocol::threads::keep_threads_locked(Duration::from_millis(100)).unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
    let t = std::thread::spawn(move || {
        let _ = started_tx.send(());
        let _ = rx.recv();
    });
    started_rx.recv().unwrap();
    let h = t.as_raw_handle() as *mut c_void;
    assert!(
        dacl_of(h).contains("(A;;0x100800;;;OW)"),
        "locked by the hook: {}",
        dacl_of(h)
    );
    // Open it again, as a thread that never ran the hook is.
    let open: Vec<u16> = "D:(A;;GA;;;WD)".encode_utf16().chain([0]).collect();
    let mut sd = std::ptr::null_mut();
    // SAFETY: a NUL-terminated string; the descriptor is leaked (a test).
    assert_ne!(
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                open.as_ptr(),
                1,
                &mut sd,
                std::ptr::null_mut(),
            )
        },
        0
    );
    // SAFETY: the creator's handle carries every right.
    assert_ne!(unsafe { SetKernelObjectSecurity(h, DACL, sd) }, 0);
    assert!(dacl_of(h).contains(";;;WD)"));
    std::thread::sleep(Duration::from_millis(600));
    let now = dacl_of(h);
    assert!(
        now.contains("(A;;0x100800;;;OW)") && !now.contains(";;;WD)"),
        "{now}"
    );
    drop(tx);
    t.join().unwrap();
}
