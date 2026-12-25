//! Windows: the broker's channels (control, connector, per job) are connected pairs of duplex,
//! byte-mode named pipes opened for overlapped I/O, in place of `AF_UNIX` socketpairs.
//!
//! [`pair`] makes both ends in this process: a server instance created with
//! `FILE_FLAG_FIRST_PIPE_INSTANCE` (a name another process created first is refused, not joined),
//! `PIPE_REJECT_REMOTE_CLIENTS` and an instance limit of 1, connected at once by this process's own
//! client handle. Nobody opens the pipe by name afterwards and no instance is left for anyone else
//! to connect to. The miner keeps the first (server) end: [`Pipe::disconnect`] on it cuts the other
//! end off at once, as `shutdown(SHUT_RDWR)` does on Linux. The other end goes to the broker (by
//! inheritance at spawn, or duplicated into it) or to a builder runner, whose synchronous
//! overlapped `PipeChannel` (`zkminer-witness-builder`) reads it: both ends are overlapped and in
//! byte mode, and the frames (`zkminer_witness::ipc`) are the same as on Linux.
//!
//! [`Pipe`] is the async side (tokio's named-pipe driver, which takes either end): reads and
//! writes through `&self`, so one task can read while another writes, as with a tokio
//! `UnixStream`. A read of 0 bytes is the other end closing.
#![cfg(windows)]

use std::io;
use std::os::windows::io::{
    AsRawHandle, BorrowedHandle, FromRawHandle, IntoRawHandle, OwnedHandle, RawHandle,
};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::windows::named_pipe::NamedPipeClient;
use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_BROKEN_PIPE, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ,
    GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Cryptography::{
    BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileType, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_TYPE_PIPE,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::GetCurrentProcessId;
use windows_sys::Win32::System::IO::OVERLAPPED;

/// Each end's buffer (a fetch frame is at most a few MiB, written in pieces).
pub const BUFFER_BYTES: u32 = 64 << 10;

/// `n` random bytes from the system RNG.
pub(crate) fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut b = [0u8; N];
    // SAFETY: BCryptGenRandom writes exactly N bytes into the buffer.
    let st = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            b.as_mut_ptr(),
            N as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if st != 0 {
        return Err(io::Error::other(format!(
            "BCryptGenRandom: NTSTATUS {st:#x}"
        )));
    }
    Ok(b)
}

/// A connected pair of pipe ends `(server, client)`, both overlapped and not inheritable. The
/// caller makes the end it hands to a child inheritable for that spawn only (the spawn's handle
/// list) or duplicates it into the other process.
pub fn pair() -> io::Result<(OwnedHandle, OwnedHandle)> {
    pair_buffering(BUFFER_BYTES)
}

/// The bytes the connector's channel buffers from the miner toward the broker: a few answers
/// ([`crate::connector::WIRE_RESPONSE_LEN`] each), as the Linux socket's minimum send buffer holds.
pub const CONNECTOR_ANSWER_BUFFER_BYTES: u32 = 256;

/// The connector's channel: a [`pair`] whose server (the miner's) end buffers only
/// [`CONNECTOR_ANSWER_BUFFER_BYTES`] toward the client. A broker that stops reading its answers so
/// stalls the connector's writer after a few of them, which the writer's stall bound then cuts off,
/// as it does on Linux; with a full buffer it would take some 1,300 unread answers first.
pub fn connector_pair() -> io::Result<(OwnedHandle, OwnedHandle)> {
    pair_buffering(CONNECTOR_ANSWER_BUFFER_BYTES)
}

/// A [`pair`] whose server end buffers `server_to_client` bytes toward the client (and
/// [`BUFFER_BYTES`] the other way).
fn pair_buffering(server_to_client: u32) -> io::Result<(OwnedHandle, OwnedHandle)> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    // SAFETY: plain FFI.
    let pid = unsafe { GetCurrentProcessId() };
    // The name only has to be impossible to guess, so that no other process creates it first;
    // FILE_FLAG_FIRST_PIPE_INSTANCE refuses it if one did.
    let nonce = u128::from_ne_bytes(random_bytes::<16>()?);
    let name: Vec<u16> = format!(r"\\.\pipe\zkminer-broker-{pid}-{n}-{nonce:032x}")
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
            server_to_client,
            BUFFER_BYTES,
            0,
            security.attributes(),
        )
    };
    if server == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just created, owned here.
    let server = unsafe { OwnedHandle::from_raw_handle(server as RawHandle) };
    // SAFETY: plain FFI; the name is NUL-terminated.
    let client = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            // Anonymous to whoever holds the server end: a server may impersonate its client, and
            // the client here is the miner.
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
            std::ptr::null_mut(),
        )
    };
    if client == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened, owned here.
    let client = unsafe { OwnedHandle::from_raw_handle(client as RawHandle) };
    // The client is connected already: ConnectNamedPipe says so (ERROR_PIPE_CONNECTED) at once.
    // SAFETY: a zeroed OVERLAPPED (no event) for a call that cannot pend on a connected instance.
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    // SAFETY: plain FFI on the handle we own.
    let ok = unsafe { ConnectNamedPipe(server.as_raw_handle() as HANDLE, &mut ov) };
    // SAFETY: plain FFI.
    if ok == 0 && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
        return Err(io::Error::last_os_error());
    }
    Ok((server, client))
}

/// Whether `h` is a pipe (the Windows counterpart of the `AF_UNIX` stream check).
pub fn is_pipe(h: BorrowedHandle<'_>) -> bool {
    // SAFETY: plain FFI on a borrowed handle.
    unsafe { GetFileType(h.as_raw_handle() as HANDLE) == FILE_TYPE_PIPE }
}

/// One end of a pipe from [`pair`], for tokio. Needs a tokio runtime.
#[derive(Debug)]
pub struct Pipe {
    io: NamedPipeClient,
}

impl Pipe {
    /// Wraps an overlapped pipe handle (either end of [`pair`]).
    pub fn from_handle(h: OwnedHandle) -> io::Result<Self> {
        if !is_pipe(h.as_handle_ref()) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a pipe"));
        }
        let raw = h.into_raw_handle();
        // SAFETY: an owned, overlapped pipe handle; tokio owns (and closes) it from here on. On
        // failure the handle is still ours: closed below.
        match unsafe { NamedPipeClient::from_raw_handle(raw) } {
            Ok(io) => Ok(Self { io }),
            Err(e) => {
                // SAFETY: the handle was not taken.
                drop(unsafe { OwnedHandle::from_raw_handle(raw) });
                Err(e)
            }
        }
    }

    pub async fn readable(&self) -> io::Result<()> {
        self.io.readable().await
    }

    pub async fn writable(&self) -> io::Result<()> {
        self.io.writable().await
    }

    /// One non-blocking read: `WouldBlock` when nothing is there, 0 at end of file (the other
    /// end closed, or a server end disconnected this one).
    pub fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        eof_if_gone(self.io.try_read(buf))
    }

    pub fn try_write(&self, buf: &[u8]) -> io::Result<usize> {
        self.io.try_write(buf)
    }

    /// Reads at least one byte (0 at end of file).
    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            self.io.readable().await?;
            match self.try_read(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                r => return r,
            }
        }
    }

    /// Fills `buf`; `UnexpectedEof` if the other end closes first.
    pub async fn recv_exact(&self, buf: &mut [u8]) -> io::Result<()> {
        let mut off = 0;
        while off < buf.len() {
            match self.recv(&mut buf[off..]).await? {
                0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                n => off += n,
            }
        }
        Ok(())
    }

    pub async fn send_all(&self, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            self.io.writable().await?;
            match self.io.try_write(buf) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => buf = &buf[n..],
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Cuts the other end off at once (`DisconnectNamedPipe`; on a server end only, else nothing
    /// happens): its pending and later reads and writes fail, whoever else holds this end.
    pub fn disconnect(&self) -> bool {
        // SAFETY: plain FFI on the handle tokio owns, alive for `&self`.
        unsafe { DisconnectNamedPipe(self.io.as_raw_handle() as HANDLE) != 0 }
    }

    pub fn as_raw_handle(&self) -> RawHandle {
        self.io.as_raw_handle()
    }

    /// A read half and a write half that can move to different tasks (as `UnixStream::into_split`).
    pub fn into_split(self) -> (OwnedReadHalf, OwnedWriteHalf) {
        let me = Arc::new(self);
        (OwnedReadHalf(me.clone()), OwnedWriteHalf(me))
    }

    fn poll_read_priv(&self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            ready!(self.io.poll_read_ready(cx))?;
            match self.try_read(buf.initialize_unfilled()) {
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn poll_write_priv(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.io.poll_write_ready(cx))?;
            match self.io.try_write(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                r => return Poll::Ready(r),
            }
        }
    }
}

/// A pipe whose other end is gone reads as end of file: closed (`ERROR_BROKEN_PIPE`) or, for a
/// client end, disconnected by the server (`ERROR_PIPE_NOT_CONNECTED`).
fn eof_if_gone(r: io::Result<usize>) -> io::Result<usize> {
    match r {
        Err(e) if matches!(e.raw_os_error(), Some(c) if c == ERROR_BROKEN_PIPE as i32 || c == ERROR_PIPE_NOT_CONNECTED as i32) => {
            Ok(0)
        }
        r => r,
    }
}

trait AsHandleRef {
    fn as_handle_ref(&self) -> BorrowedHandle<'_>;
}

impl AsHandleRef for OwnedHandle {
    fn as_handle_ref(&self) -> BorrowedHandle<'_> {
        std::os::windows::io::AsHandle::as_handle(self)
    }
}

impl AsyncRead for Pipe {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::into_inner(self).poll_read_priv(cx, buf)
    }
}

impl AsyncWrite for Pipe {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::into_inner(self).poll_write_priv(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// The read half of a [`Pipe`].
#[derive(Debug)]
pub struct OwnedReadHalf(Arc<Pipe>);

/// The write half of a [`Pipe`].
#[derive(Debug)]
pub struct OwnedWriteHalf(Arc<Pipe>);

impl OwnedReadHalf {
    pub async fn readable(&self) -> io::Result<()> {
        self.0.readable().await
    }
    pub fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.try_read(buf)
    }
}

impl AsyncRead for OwnedReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.0.poll_read_priv(cx, buf)
    }
}

impl AsyncWrite for OwnedWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.poll_write_priv(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn a_pair_carries_bytes_both_ways_and_reports_eof() {
        let (a, b) = pair().unwrap();
        let (a, b) = (Pipe::from_handle(a).unwrap(), Pipe::from_handle(b).unwrap());
        a.send_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        b.recv_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        // More than the pipe's buffer, while the other end reads.
        let big = vec![7u8; 300_000];
        let (mut rd, _wr) = b.into_split();
        let writer = tokio::spawn(async move {
            let mut a = a;
            a.write_all(&big).await.unwrap();
            a.flush().await.unwrap();
            a
        });
        let mut got = vec![0u8; 300_000];
        rd.read_exact(&mut got).await.unwrap();
        assert!(got.iter().all(|&x| x == 7));
        let a = writer.await.unwrap();
        drop(rd);
        drop(_wr);
        let mut one = [0u8; 1];
        assert_eq!(
            a.recv(&mut one).await.unwrap(),
            0,
            "end of file once the other end closed"
        );
    }

    #[tokio::test]
    async fn disconnect_cuts_the_client_off() {
        let (server, client) = pair().unwrap();
        let (server, client) = (
            Pipe::from_handle(server).unwrap(),
            Pipe::from_handle(client).unwrap(),
        );
        assert!(server.disconnect());
        let mut one = [0u8; 1];
        assert_eq!(
            client.recv(&mut one).await.unwrap(),
            0,
            "a disconnected end reads end of file"
        );
        assert!(client.send_all(b"x").await.is_err());
    }

    /// How many connector answers the server end of `pair` takes while nobody reads the other end
    /// (the last of them waiting for room: the pipe driver keeps one write at a time).
    async fn answers_taken(pair: (OwnedHandle, OwnedHandle)) -> usize {
        let (server, _client) = pair;
        let server = Pipe::from_handle(server).unwrap();
        let answer = [0u8; crate::connector::WIRE_RESPONSE_LEN];
        let mut taken = 0;
        while taken <= 3000 {
            let room =
                tokio::time::timeout(std::time::Duration::from_millis(300), server.writable())
                    .await;
            if room.is_err() {
                break;
            }
            match server.try_write(&answer) {
                Ok(_) => taken += 1,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => panic!("{e}"),
            }
        }
        taken
    }

    /// The connector's channel buffers a few answers toward the broker (measured: five, and a
    /// sixth waiting, as a Linux socket's minimum send buffer holds), a full pair some 1,365: a
    /// broker that stops reading its answers stalls the connector's writer after a few.
    #[tokio::test]
    async fn the_connector_channel_buffers_a_few_answers() {
        let few = answers_taken(connector_pair().unwrap()).await;
        assert!((1..=8).contains(&few), "{few}");
        let many = answers_taken(pair().unwrap()).await;
        assert!(many > 1000, "{many}");
    }

    /// The miner opens the client end itself, anonymous to the server end: its holder has no token
    /// of the miner's to impersonate.
    #[tokio::test]
    async fn the_client_end_is_anonymous_to_the_server_end() {
        let (server, client) = pair().unwrap();
        let (server, client) = (
            Pipe::from_handle(server).unwrap(),
            Pipe::from_handle(client).unwrap(),
        );
        // A byte through first: a client that wrote nothing cannot be impersonated at all.
        client.send_all(b"x").await.unwrap();
        server.recv_exact(&mut [0u8; 1]).await.unwrap();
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

    #[test]
    fn only_pipes_are_pipes() {
        let (a, _b) = pair().unwrap();
        assert!(is_pipe(a.as_handle_ref()));
        let f = tempfile::tempfile().unwrap();
        assert!(!is_pipe(std::os::windows::io::AsHandle::as_handle(&f)));
    }
}
