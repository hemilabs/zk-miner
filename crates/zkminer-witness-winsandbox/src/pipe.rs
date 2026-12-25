//! Pipes between the miner and a sandboxed child, whose reads and writes on the miner's side can be
//! ended once the child is gone.
//!
//! A child's handles are inherited through `CreateProcessW` (only those on its handle list), but
//! between [`crate::spawn`]'s duplication of them as inheritable and their close, a process the miner
//! spawns at the same moment with `std::process::Command` (which inherits every inheritable handle)
//! could inherit the child's end too: a read would then never see the end of the pipe, and a write
//! into a full pipe would never fail. On Linux killing the cgroup closes every end; here the miner
//! sets a [`StopReads`] once the child is gone, which ends every pending read and write made with it.
//!
//! - [`pipe`]: the miner reads, the child writes (its output, its log).
//! - [`pipe_out`]: the miner writes, the child reads (a request).
//!
//! The miner's end is overlapped; the child's is an ordinary synchronous handle.

use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_OPERATION_ABORTED,
    ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    OPEN_EXISTING, PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND, SECURITY_ANONYMOUS,
    SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects, INFINITE,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A named pipe's descriptor: SYSTEM and its owner (this user) every right, nobody else (the
/// default also lets Everyone read, so any process of the box could connect before this process's
/// own client and fail the pair), and a Medium label refusing read, write and execute up, so no Low
/// process of the user (a GPU worker) can connect either (execute too: an open asking only
/// `FILE_EXECUTE` passes a label that refuses read and write, and takes the pipe's one instance).
/// The sandboxed ends are handed over as handles, never opened by name.
pub const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;OW)S:(ML;;NWNRNX;;;ME)";

/// [`PIPE_SDDL`] as creation attributes for `CreateNamedPipeW` (valid while this lives).
pub struct PipeSecurity {
    _sd: crate::Descriptor,
    sa: windows_sys::Win32::Security::SECURITY_ATTRIBUTES,
}

impl PipeSecurity {
    pub fn new() -> io::Result<PipeSecurity> {
        let sd = crate::Descriptor::new(PIPE_SDDL).map_err(|e| io::Error::other(e.to_string()))?;
        let sa = sd.attributes();
        Ok(PipeSecurity { _sd: sd, sa })
    }

    pub fn attributes(&self) -> *const windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
        &self.sa
    }
}

/// A pipe name no other pipe of this process has, with a random part.
fn unique_name() -> Vec<u16> {
    use std::hash::{BuildHasher, Hasher};
    let r = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    let name = format!(
        r"\\.\pipe\zkminer-witness-{}-{}-{r:016x}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    );
    std::ffi::OsStr::new(&name)
        .encode_wide()
        .chain(Some(0))
        .collect()
}

fn event() -> io::Result<OwnedHandle> {
    // SAFETY: plain FFI; a manual-reset event, initially unsignalled.
    let h = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just created.
    Ok(unsafe { OwnedHandle::from_raw_handle(h as RawHandle) })
}

/// Ends every pending read (and write) of the pipe ends made with it, once set: reads then return
/// what the pipe still holds and, once it is empty, end of file; writes fail with `BrokenPipe`.
/// Cloning shares it.
#[derive(Clone)]
pub struct StopReads(Arc<OwnedHandle>);

impl StopReads {
    pub fn new() -> io::Result<Self> {
        Ok(Self(Arc::new(event()?)))
    }

    /// Sets it (the child is gone: nothing it wrote is still to come, nothing more will be read).
    pub fn stop(&self) {
        // SAFETY: plain FFI on our event.
        unsafe { SetEvent(self.0.as_raw_handle() as HANDLE) };
    }
}

/// One overlapped operation on `h`, waited for, or cancelled once `stop` is set. `Ok(None)`: it
/// was cancelled by the stop, or the other end is gone.
fn overlapped_io(
    h: HANDLE,
    ev: HANDLE,
    stop: &StopReads,
    buf: *mut u8,
    len: u32,
    write: bool,
) -> io::Result<Option<usize>> {
    // SAFETY: plain FFI; `ov` and `buf` outlive the operation (it completes, or is cancelled and
    // waited for, before this returns).
    unsafe {
        ResetEvent(ev);
        let mut ov: OVERLAPPED = std::mem::zeroed();
        ov.hEvent = ev;
        let mut n = 0u32;
        let started = if write {
            WriteFile(h, buf, len, std::ptr::null_mut(), &mut ov)
        } else {
            ReadFile(h, buf, len, std::ptr::null_mut(), &mut ov)
        };
        if started == 0 {
            match GetLastError() {
                ERROR_BROKEN_PIPE | ERROR_NO_DATA => return Ok(None),
                ERROR_IO_PENDING => {}
                e => return Err(io::Error::from_raw_os_error(e as i32)),
            }
            let waits = [ev, stop.0.as_raw_handle() as HANDLE];
            // The operation's event comes first: when both are set, the data wins.
            let w = WaitForMultipleObjects(2, waits.as_ptr(), 0, INFINITE);
            if w == WAIT_OBJECT_0 + 1 {
                CancelIoEx(h, &ov);
            }
        }
        if GetOverlappedResult(h, &ov, &mut n, 1) == 0 {
            return match GetLastError() {
                // The other end closed, or the operation was stopped: the end, either way.
                ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_OPERATION_ABORTED => Ok(None),
                e => Err(io::Error::from_raw_os_error(e as i32)),
            };
        }
        Ok(Some(n as usize))
    }
}

/// The miner's (overlapped) read end of a [`pipe`].
pub struct PipeReader {
    pipe: OwnedHandle,
    event: OwnedHandle,
    stop: StopReads,
}

// SAFETY: handles are process-wide; the reader is used from one thread at a time.
unsafe impl Send for PipeReader {}

impl Read for PipeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = buf.len().min(u32::MAX as usize) as u32;
        let h = self.pipe.as_raw_handle() as HANDLE;
        let ev = self.event.as_raw_handle() as HANDLE;
        Ok(overlapped_io(h, ev, &self.stop, buf.as_mut_ptr(), len, false)?.unwrap_or(0))
    }
}

/// The miner's (overlapped) write end of a [`pipe_out`].
pub struct PipeWriter {
    pipe: OwnedHandle,
    event: OwnedHandle,
    stop: StopReads,
}

// SAFETY: as for `PipeReader`.
unsafe impl Send for PipeWriter {}

impl Write for PipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = buf.len().min(u32::MAX as usize) as u32;
        let h = self.pipe.as_raw_handle() as HANDLE;
        let ev = self.event.as_raw_handle() as HANDLE;
        match overlapped_io(h, ev, &self.stop, buf.as_ptr() as *mut u8, len, true)? {
            Some(n) if n > 0 || buf.is_empty() => Ok(n),
            _ => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the child's end is gone",
            )),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A named pipe of one instance, created here first (a squatter's pipe of the same name makes this
/// fail), local clients only, connected at once by this process's own client: `(server, client)`.
fn connected_pair(
    server_access: u32,
    client_access: u32,
    buffer: u32,
) -> io::Result<(OwnedHandle, OwnedHandle)> {
    let name = unique_name();
    let security = PipeSecurity::new()?;
    // SAFETY: plain FFI.
    let server = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            server_access | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            buffer,
            buffer,
            0,
            security.attributes(),
        )
    };
    if server == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just created.
    let server = unsafe { OwnedHandle::from_raw_handle(server as RawHandle) };
    // SAFETY: plain FFI; a synchronous client end.
    let client = unsafe {
        CreateFileW(
            name.as_ptr(),
            client_access,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            // Anonymous to whoever holds the server end: a server may impersonate its client, and
            // the client here is the miner.
            SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
            std::ptr::null_mut(),
        )
    };
    if client == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened.
    let client = unsafe { OwnedHandle::from_raw_handle(client as RawHandle) };
    let ev = event()?;
    // SAFETY: plain FFI; the client is connected already, so this completes at once.
    unsafe {
        let mut ov: OVERLAPPED = std::mem::zeroed();
        ov.hEvent = ev.as_raw_handle() as HANDLE;
        if ConnectNamedPipe(server.as_raw_handle() as HANDLE, &mut ov) == 0 {
            match GetLastError() {
                ERROR_PIPE_CONNECTED => {}
                ERROR_IO_PENDING => {
                    let mut n = 0u32;
                    if GetOverlappedResult(server.as_raw_handle() as HANDLE, &ov, &mut n, 1) == 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                e => return Err(io::Error::from_raw_os_error(e as i32)),
            }
        }
    }
    Ok((server, client))
}

/// A pipe for one child: `(the miner's read end, the child's write end)`. Neither is inheritable
/// ([`crate::spawn`] duplicates the write end for the child). `buffer` is the pipe's buffer size hint.
pub fn pipe(stop: &StopReads, buffer: u32) -> io::Result<(PipeReader, OwnedHandle)> {
    let (server, client) = connected_pair(PIPE_ACCESS_INBOUND, GENERIC_WRITE, buffer)?;
    Ok((
        PipeReader {
            pipe: server,
            event: event()?,
            stop: stop.clone(),
        },
        client,
    ))
}

/// A pipe into one child: `(the miner's write end, the child's read end)`. Neither is inheritable.
pub fn pipe_out(stop: &StopReads, buffer: u32) -> io::Result<(PipeWriter, OwnedHandle)> {
    let (server, client) = connected_pair(PIPE_ACCESS_OUTBOUND, GENERIC_READ, buffer)?;
    Ok((
        PipeWriter {
            pipe: server,
            event: event()?,
            stop: stop.clone(),
        },
        client,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::time::{Duration, Instant};

    #[test]
    fn a_pipe_reads_to_the_end_and_a_stop_ends_a_pending_read() {
        let stop = StopReads::new().unwrap();
        let (mut r, w) = pipe(&stop, 4096).unwrap();
        let mut w = File::from(w);
        w.write_all(b"hello").unwrap();
        drop(w);
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"hello");

        // A write end that stays open (as one leaked into another process would): the read pends
        // until the stop, and the data written before it is still read.
        let stop = StopReads::new().unwrap();
        let (mut r, w) = pipe(&stop, 4096).unwrap();
        let mut w = File::from(w);
        w.write_all(b"abc").unwrap();
        let s = stop.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            s.stop();
        });
        let started = Instant::now();
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"abc");
        assert!(started.elapsed() >= Duration::from_millis(250));
        t.join().unwrap();
        drop(w);
    }

    /// The miner opens a child's end (the client) itself, anonymous to the server end it keeps:
    /// whoever holds a server end has no token of the miner's to impersonate.
    #[test]
    fn a_client_end_is_anonymous_to_its_server_end() {
        let stop = StopReads::new().unwrap();
        let (mut r, w) = pipe(&stop, 4096).unwrap();
        let mut w = File::from(w);
        // A byte through first: a client that wrote nothing cannot be impersonated at all.
        w.write_all(b"x").unwrap();
        r.read_exact(&mut [0u8; 1]).unwrap();
        assert_eq!(impersonate(r.pipe.as_raw_handle() as usize), Err(1347));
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

    #[test]
    fn an_outbound_pipe_delivers_and_a_stop_ends_a_blocked_write() {
        let stop = StopReads::new().unwrap();
        let (mut w, r) = pipe_out(&stop, 4096).unwrap();
        let reader = std::thread::spawn(move || {
            let mut out = Vec::new();
            File::from(r).read_to_end(&mut out).unwrap();
            out
        });
        let data = vec![7u8; 1 << 20];
        w.write_all(&data).unwrap();
        drop(w);
        assert_eq!(reader.join().unwrap(), data);

        // A read end nobody reads but that stays open: the write blocks until the stop.
        let stop = StopReads::new().unwrap();
        let (mut w, r) = pipe_out(&stop, 4096).unwrap();
        let s = stop.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            s.stop();
        });
        let started = Instant::now();
        let e = w.write_all(&data).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
        assert!(started.elapsed() >= Duration::from_millis(250));
        t.join().unwrap();
        drop(r);

        // A read end that closed: the write fails at once.
        let stop = StopReads::new().unwrap();
        let (mut w, r) = pipe_out(&stop, 4096).unwrap();
        drop(r);
        assert!(w.write_all(b"x").is_err());
    }
}
