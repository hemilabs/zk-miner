//! The job's channel to the broker on Windows: one end of a duplex, byte-mode named pipe opened for
//! overlapped I/O, so that each read and write honours the timeout [`BrokerChannel`] sets (a wait
//! on the I/O's event, then `CancelIoEx`), as `SO_RCVTIMEO` / `SO_SNDTIMEO` bound the socket on
//! Linux.
//!
//! [`pair`] makes both ends in this process: a server instance created with
//! `FILE_FLAG_FIRST_PIPE_INSTANCE` (so a name another process created first is refused, not
//! joined) and `PIPE_REJECT_REMOTE_CLIENTS`, connected at once by this process's own client
//! handle. The miner passes one end to the runner by inheritance and the other to the broker by
//! duplication; nobody opens the pipe by name afterwards, and the server instance count of 1 leaves
//! no instance for anyone else to connect to.

use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_OPERATION_ABORTED,
    ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcessId, WaitForSingleObject, INFINITE,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use crate::runner::BrokerChannel;

/// Each end's buffer: a fetch frame is at most a few MiB, written in pieces.
const BUFFER_BYTES: u32 = 64 << 10;

/// No timeout (the `Option<Duration>` `None`), as stored in the atomics.
const NO_TIMEOUT: u64 = u64::MAX;

/// One end of the pipe. Reads and writes are synchronous for the caller, each bounded by its
/// timeout; a read of 0 bytes is the other end closing.
pub struct PipeChannel {
    handle: OwnedHandle,
    read_timeout_ms: AtomicU64,
    write_timeout_ms: AtomicU64,
}

impl PipeChannel {
    /// Wraps a handle opened with `FILE_FLAG_OVERLAPPED` (both ends from [`pair`] are).
    pub fn from_handle(handle: OwnedHandle) -> Self {
        Self {
            handle,
            read_timeout_ms: AtomicU64::new(NO_TIMEOUT),
            write_timeout_ms: AtomicU64::new(NO_TIMEOUT),
        }
    }

    /// The handle, for passing to a child process.
    pub fn as_raw_handle(&self) -> RawHandle {
        self.handle.as_raw_handle()
    }

    /// The handle, giving up the wrapper.
    pub fn into_handle(self) -> OwnedHandle {
        self.handle
    }

    fn io(&self, buf_ptr: *mut u8, len: usize, write: bool) -> io::Result<usize> {
        let len = len.min(u32::MAX as usize) as u32;
        // SAFETY: a manual-reset event, unnamed, closed by the OwnedHandle below.
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: just created, owned here.
        let _event = unsafe { OwnedHandle::from_raw_handle(event as RawHandle) };
        // SAFETY: zeroed OVERLAPPED is valid; the event is set before use.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = event;
        let h = self.handle.as_raw_handle() as HANDLE;
        let mut done = 0u32;
        // SAFETY: `buf_ptr` is valid for `len` bytes for the whole call: this function waits for the
        // I/O to complete (or to be cancelled and then complete) before it returns.
        let ok = unsafe {
            if write {
                WriteFile(h, buf_ptr as *const u8, len, &mut done, &mut ov)
            } else {
                ReadFile(h, buf_ptr, len, &mut done, &mut ov)
            }
        };
        if ok == 0 {
            // SAFETY: plain FFI.
            let err = unsafe { GetLastError() };
            if err == ERROR_BROKEN_PIPE {
                return if write {
                    Err(io::Error::from(io::ErrorKind::BrokenPipe))
                } else {
                    Ok(0)
                };
            }
            if err != ERROR_IO_PENDING {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            let timeout = if write {
                &self.write_timeout_ms
            } else {
                &self.read_timeout_ms
            }
            .load(Ordering::Relaxed);
            let wait_ms = if timeout == NO_TIMEOUT {
                INFINITE
            } else {
                timeout.min((INFINITE - 1) as u64) as u32
            };
            // SAFETY: plain FFI on the event we own.
            let waited = unsafe { WaitForSingleObject(event, wait_ms) };
            let timed_out = waited == WAIT_TIMEOUT;
            if timed_out {
                // SAFETY: cancels only this I/O; it then completes (aborted or done) below.
                unsafe { CancelIoEx(h, &ov) };
            } else if waited != WAIT_OBJECT_0 {
                let e = io::Error::last_os_error();
                // SAFETY: as above; the I/O must not outlive the buffer.
                unsafe {
                    CancelIoEx(h, &ov);
                    GetOverlappedResult(h, &ov, &mut done, 1);
                }
                return Err(e);
            }
            // SAFETY: waits for the I/O's completion, so the buffer is no longer in use after it.
            let got = unsafe { GetOverlappedResult(h, &ov, &mut done, 1) };
            if got == 0 {
                // SAFETY: plain FFI.
                let err = unsafe { GetLastError() };
                if err == ERROR_OPERATION_ABORTED && timed_out {
                    return Err(io::Error::from(io::ErrorKind::TimedOut));
                }
                if err == ERROR_BROKEN_PIPE {
                    return if write {
                        Err(io::Error::from(io::ErrorKind::BrokenPipe))
                    } else {
                        Ok(0)
                    };
                }
                return Err(io::Error::from_raw_os_error(err as i32));
            }
        }
        Ok(done as usize)
    }
}

impl Read for PipeChannel {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.io(buf.as_mut_ptr(), buf.len(), false)
    }
}

impl Write for PipeChannel {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // WriteFile does not write through the pointer.
        self.io(buf.as_ptr() as *mut u8, buf.len(), true)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl BrokerChannel for PipeChannel {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.read_timeout_ms
            .store(to_ms(timeout)?, Ordering::Relaxed);
        Ok(())
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.write_timeout_ms
            .store(to_ms(timeout)?, Ordering::Relaxed);
        Ok(())
    }
}

/// As `UnixStream::set_read_timeout`: a zero duration is an error.
fn to_ms(timeout: Option<Duration>) -> io::Result<u64> {
    match timeout {
        None => Ok(NO_TIMEOUT),
        Some(d) if d.is_zero() => Err(io::Error::new(io::ErrorKind::InvalidInput, "zero timeout")),
        // At least 1 ms: a sub-millisecond timeout must not become "wait for ever".
        Some(d) => Ok((d.as_millis() as u64).clamp(1, NO_TIMEOUT - 1)),
    }
}

/// A connected pair of channel ends (server, client), neither inheritable: the caller makes the end
/// it hands to a child inheritable for that spawn only (through the spawn's handle list), or
/// duplicates it into the other process.
pub fn pair() -> io::Result<(PipeChannel, PipeChannel)> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    // SAFETY: plain FFI.
    let pid = unsafe { GetCurrentProcessId() };
    // The name only has to be hard to guess, so that no other process creates it first;
    // FILE_FLAG_FIRST_PIPE_INSTANCE refuses it if one did. 64 bits from the OS's randomness (the
    // standard library seeds `RandomState` from it).
    let nonce = {
        use std::hash::{BuildHasher, Hasher};
        std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish()
    };
    let name: Vec<u16> = format!(r"\\.\pipe\zkminer-witness-{pid}-{n}-{nonce:016x}")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    // Only SYSTEM and this user may open it, and nothing at Low (`PIPE_SDDL`).
    let security = zkminer_witness_winsandbox::pipe::PipeSecurity::new()?;
    // SAFETY: plain FFI; the name is NUL-terminated.
    let server = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            BUFFER_BYTES,
            BUFFER_BYTES,
            0,
            security.attributes(),
        )
    };
    if server == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just created.
    let server = unsafe { OwnedHandle::from_raw_handle(server as RawHandle) };
    // SAFETY: plain FFI; the name is NUL-terminated.
    let client = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            // Anonymous to whoever holds the server end (the builder runner holds a job pipe's): a
            // server may impersonate its client, and the client here is the miner.
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
            std::ptr::null_mut(),
        )
    };
    if client == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened.
    let client = unsafe { OwnedHandle::from_raw_handle(client as RawHandle) };
    // The client is already connected; ConnectNamedPipe says so (ERROR_PIPE_CONNECTED). With an
    // OVERLAPPED it cannot block.
    // SAFETY: zeroed OVERLAPPED with a null event is valid for a call that completes at once.
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    // SAFETY: plain FFI.
    let ok = unsafe { ConnectNamedPipe(server.as_raw_handle() as HANDLE, &mut ov) };
    // SAFETY: plain FFI.
    if ok == 0 && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
        return Err(io::Error::last_os_error());
    }
    Ok((
        PipeChannel::from_handle(server),
        PipeChannel::from_handle(client),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn a_pair_carries_bytes_both_ways() {
        let (mut a, mut b) = pair().unwrap();
        a.write_all(b"hello").unwrap();
        let mut buf = [0u8; 5];
        b.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hello");
        // Writes larger than the pipe's buffer complete as the other end reads (another thread).
        let t = std::thread::spawn(move || {
            let mut b2 = b;
            b2.write_all(&vec![7u8; 300_000]).unwrap();
            b2.write_all(&[1u8; 200_000]).unwrap();
            b2
        });
        let mut got = vec![0u8; 300_000];
        a.read_exact(&mut got).unwrap();
        assert!(got.iter().all(|&x| x == 7));
        let mut more = vec![0u8; 200_000];
        a.read_exact(&mut more).unwrap();
        assert!(more.iter().all(|&x| x == 1));
        t.join().unwrap();
    }

    #[test]
    fn a_read_times_out_and_the_channel_still_works() {
        let (mut a, mut b) = pair().unwrap();
        a.set_read_timeout(Some(Duration::from_millis(150)))
            .unwrap();
        let started = Instant::now();
        let e = a.read(&mut [0u8; 4]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() >= Duration::from_millis(140),
            "{:?}",
            started.elapsed()
        );
        b.write_all(b"late").unwrap();
        let mut buf = [0u8; 4];
        a.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"late");
    }

    #[test]
    fn a_closed_end_reads_as_eof_and_writes_as_broken_pipe() {
        let (mut a, b) = pair().unwrap();
        drop(b);
        assert_eq!(a.read(&mut [0u8; 4]).unwrap(), 0);
        assert_eq!(a.write(b"x").unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn a_zero_timeout_is_refused_as_on_unix() {
        let (a, _b) = pair().unwrap();
        assert!(a.set_read_timeout(Some(Duration::ZERO)).is_err());
    }

    /// The miner opens the client end itself, anonymous to the server end, which the builder
    /// runner gets for a job pipe: its holder has no token of the miner's to impersonate.
    #[test]
    fn the_client_end_is_anonymous_to_the_server_end() {
        let (mut server, mut client) = pair().unwrap();
        // A byte through first: a client that wrote nothing cannot be impersonated at all.
        client.write_all(b"x").unwrap();
        server.read_exact(&mut [0u8; 1]).unwrap();
        assert_eq!(impersonate(server.as_raw_handle() as usize), Err(1347));
    }

    /// What the holder of a server end gets by impersonating its client, on a thread of its own
    /// (which reverts before it ends): `Ok` for a token to act with, else the error of the step
    /// that refused (1347, `ERROR_CANT_OPEN_ANONYMOUS_TOKEN`: the client was anonymous).
    fn impersonate(server: usize) -> Result<(), i32> {
        use std::ffi::c_void;
        #[link(name = "advapi32")]
        extern "system" {
            fn ImpersonateNamedPipeClient(pipe: *mut c_void) -> i32;
            fn OpenThreadToken(
                thread: *mut c_void,
                access: u32,
                as_self: i32,
                token: *mut *mut c_void,
            ) -> i32;
            fn RevertToSelf() -> i32;
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentThread() -> *mut c_void;
        }
        const TOKEN_QUERY: u32 = 0x0008;
        std::thread::spawn(move || {
            let error = || io::Error::last_os_error().raw_os_error().unwrap_or(-1);
            // SAFETY: plain advapi32 calls on a live pipe handle; a token opened is owned (and
            // closed) at once, and the thread reverts before it ends.
            unsafe {
                if ImpersonateNamedPipeClient(server as *mut c_void) == 0 {
                    return Err(error());
                }
                let mut token = std::ptr::null_mut();
                let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token);
                let why = error();
                RevertToSelf();
                if opened == 0 {
                    return Err(why);
                }
                drop(OwnedHandle::from_raw_handle(token as RawHandle));
                Ok(())
            }
        })
        .join()
        .unwrap()
    }
}
