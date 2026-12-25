//! Windows: frames that carry a handle, artifact sections, and sockets handed over by
//! `WSADuplicateSocketW` — the counterparts of `SCM_RIGHTS`, sealed memfds and passed TCP fds
//! (`fdpass.rs` on Linux).
//!
//! # Handles in frames
//!
//! Windows has no `SCM_RIGHTS`: a handle is put into the other process with `DuplicateHandle`,
//! and its **value** travels in the frame. A frame that carries one is written as
//! `kind | HANDLE_KIND_FLAG ‖ len ‖ value u64 (big-endian) ‖ payload`, `len` counting the value's 8
//! bytes; a reader strips them and returns the frame with its original kind and the value in
//! [`FdFrame::fd`]. No kind of `zkminer_witness::ipc` has the flag bit set, and the Linux frames are
//! unchanged (they never carry it). Which process the value names depends on the direction:
//!
//! - **miner → broker** (`RegisterJob`'s job channel): the miner, the broker's parent holding its
//!   process handle, duplicates the handle **into the broker** ([`duplicate_into`]) before it sends
//!   the value, so the value is the broker's own handle, which the broker takes over.
//! - **broker → miner** (an `Artifact`'s section): the broker cannot open the miner's process (its
//!   AppContainer forbids it), so it sends **its own** handle value and gives the handle up; the
//!   miner pulls it out with `DuplicateHandle(broker, value, …, DUPLICATE_CLOSE_SOURCE)` asking
//!   for read and query access only (`FILE_MAP_READ | SECTION_QUERY`: it checks the section's kind
//!   before mapping it), which also closes the broker's copy ([`RemoteHandle`]). A value the
//!   miner does not want (a late answer, a violation) is closed in the broker the same way.
//!
//! # Artifacts
//!
//! The broker assembles an artifact in memory ([`ArtifactFile`]) and, once complete, puts it in an
//! unnamed pagefile-backed section of exactly its length ([`seal`]); every receiver gets a
//! read-only duplicate of the section handle. The miner maps it read-only and **copies** the bytes
//! into its own memory ([`pull_artifact`]): the copy is what it uses, so nothing the broker does
//! later can change them (the guarantee the seals give on Linux). A section whose view is shorter
//! than the announced length fails the pull.
//!
//! # Sockets
//!
//! The connector duplicates a connected socket for the broker's process id with
//! `WSADuplicateSocketW` and sends the `WSAPROTOCOL_INFOW` bytes ([`share_socket`]); the broker
//! makes its socket from them with `WSASocketW(FROM_PROTOCOL_INFO)` ([`socket_from_protocol_info`]).
//! The broker, in an AppContainer with no network capability, can use a connection it was given
//! but connect nothing itself.
//!
//! `WSADuplicateSocketW` sends nothing: it opens a handle to the socket **in the broker's
//! process** as it is called, and the bytes only name that handle (measured: each call adds one
//! handle to the target process and none to the caller; the socket then has two). Whether the
//! broker ever makes its socket from them or not, that handle keeps the connection open until the
//! broker closes it or ends; the connector's own close changes nothing. So the connector keeps its
//! handle and reads from it whether the broker still holds one ([`socket_handles`]), and can end
//! the connection under the broker ([`end_connection`]): see `connector::handed`.
#![cfg(windows)]

use std::ffi::CStr;
use std::io;
use std::os::windows::io::{
    AsRawHandle, AsRawSocket, BorrowedHandle, FromRawHandle, FromRawSocket, OwnedHandle, RawHandle,
};
use std::sync::{Arc, Mutex, OnceLock};

use windows_sys::Win32::Foundation::{
    DuplicateHandle, DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Networking::WinSock::{
    shutdown, WSADuplicateSocketW, WSAGetLastError, WSASocketW, WSAStartup, AF_INET, AF_INET6,
    FROM_PROTOCOL_INFO, INVALID_SOCKET, IPPROTO_TCP, SD_BOTH, SOCKET, SOCK_STREAM, WSADATA,
    WSAPROTOCOL_INFOW, WSA_FLAG_NO_HANDLE_INHERIT, WSA_FLAG_OVERLAPPED,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, FILE_MAP_READ, FILE_MAP_WRITE,
    MEMORY_MAPPED_VIEW_ADDRESS, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentProcessId};
use zkminer_witness::ipc::{FrameError, FRAME_HEADER_BYTES};

pub use crate::winpipe::is_pipe;
use crate::winpipe::Pipe;

/// The kind bit of a frame that carries a handle value (see the module doc).
pub const HANDLE_KIND_FLAG: u8 = 0x80;
/// The bytes of the handle value in such a frame.
pub const HANDLE_VALUE_BYTES: usize = 8;
/// The bytes of a `WSAPROTOCOL_INFOW` (a handed socket in a connector answer).
pub const PROTOCOL_INFO_LEN: usize = std::mem::size_of::<WSAPROTOCOL_INFOW>();

/// One received frame and the handle value attached to it, if any (see the module doc for which
/// process the value names).
#[derive(Debug)]
pub struct FdFrame {
    pub kind: u8,
    pub payload: Vec<u8>,
    pub fd: Option<u64>,
}

fn frame_bytes(kind: u8, payload: &[u8], handle: Option<u64>) -> io::Result<Vec<u8>> {
    if kind & HANDLE_KIND_FLAG != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a frame kind with the handle bit",
        ));
    }
    let extra = if handle.is_some() {
        HANDLE_VALUE_BYTES
    } else {
        0
    };
    let len =
        u32::try_from(payload.len() + extra).map_err(|_| io::Error::other("frame too large"))?;
    let mut buf = Vec::with_capacity(FRAME_HEADER_BYTES + extra + payload.len());
    buf.push(if handle.is_some() {
        kind | HANDLE_KIND_FLAG
    } else {
        kind
    });
    buf.extend_from_slice(&len.to_be_bytes());
    if let Some(h) = handle {
        buf.extend_from_slice(&h.to_be_bytes());
    }
    buf.extend_from_slice(payload);
    Ok(buf)
}

/// Writes one frame `kind ‖ len ‖ payload`, with the handle value `handle` attached. The caller
/// serializes writers (one frame is written whole before the next starts).
pub async fn send_with_fd_async(
    sock: &Pipe,
    kind: u8,
    payload: &[u8],
    handle: Option<u64>,
) -> io::Result<()> {
    let buf = frame_bytes(kind, payload, handle)?;
    sock.send_all(&buf).await
}

/// Reads one frame. `Ok(None)` is a clean close at a frame boundary; a frame longer than `max`
/// (not counting an attached value) is refused before its payload is read.
pub async fn recv_with_fd_async(sock: &Pipe, max: u32) -> Result<Option<FdFrame>, FrameError> {
    let mut header = [0u8; FRAME_HEADER_BYTES];
    let mut got = 0;
    while got < header.len() {
        let n = sock.recv(&mut header[got..]).await?;
        if n == 0 {
            return if got == 0 {
                Ok(None)
            } else {
                Err(FrameError::Io(io::ErrorKind::UnexpectedEof.into()))
            };
        }
        got += n;
    }
    let has_handle = header[0] & HANDLE_KIND_FLAG != 0;
    let kind = header[0] & !HANDLE_KIND_FLAG;
    let mut len = u32::from_be_bytes(header[1..].try_into().expect("4 bytes"));
    let mut fd = None;
    if has_handle {
        if (len as usize) < HANDLE_VALUE_BYTES {
            return Err(FrameError::Malformed);
        }
        let mut v = [0u8; HANDLE_VALUE_BYTES];
        sock.recv_exact(&mut v).await?;
        len -= HANDLE_VALUE_BYTES as u32;
        fd = Some(u64::from_be_bytes(v));
    }
    if len > max {
        return Err(FrameError::TooLarge { len, max });
    }
    let mut payload = vec![0u8; len as usize];
    sock.recv_exact(&mut payload).await?;
    Ok(Some(FdFrame { kind, payload, fd }))
}

/// The broker process, as the miner holds it: a handle with `PROCESS_DUP_HANDLE` access (the one
/// `CreateProcessW` returned has it) and its process id. Cheap to clone.
#[derive(Debug, Clone)]
pub struct BrokerPeer {
    process: Arc<OwnedHandle>,
    pid: u32,
}

impl BrokerPeer {
    /// `process` (e.g. `zkminer_witness_winsandbox::SandboxedChild::process_handle`) is
    /// duplicated: the caller's handle stays the caller's.
    pub fn new(process: RawHandle, pid: u32) -> io::Result<Self> {
        let mut out: HANDLE = std::ptr::null_mut();
        // SAFETY: plain FFI; the caller's handle is only read.
        let ok = unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                process as HANDLE,
                GetCurrentProcess(),
                &mut out,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: just duplicated, owned here.
        Ok(Self {
            process: Arc::new(unsafe { OwnedHandle::from_raw_handle(out as RawHandle) }),
            pid,
        })
    }

    /// This process as its own "broker" (tests, and the connector's self-test session, which
    /// hands over no socket).
    pub fn current() -> io::Result<Self> {
        // SAFETY: plain FFI; the pseudo handle needs no closing (and is duplicated by `new`).
        Self::new(unsafe { GetCurrentProcess() } as RawHandle, unsafe {
            GetCurrentProcessId()
        })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn process_handle(&self) -> RawHandle {
        self.process.as_raw_handle()
    }
}

/// Duplicates `handle` into `peer` (same access, not inheritable): the value the peer sees, which
/// the caller sends it. The caller's handle stays open.
pub fn duplicate_into(peer: &BrokerPeer, handle: BorrowedHandle<'_>) -> io::Result<u64> {
    let mut out: HANDLE = std::ptr::null_mut();
    // SAFETY: plain FFI; the target process handle is held by `peer`.
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            handle.as_raw_handle() as HANDLE,
            peer.process_handle() as HANDLE,
            &mut out,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(out as usize as u64)
}

/// Closes the handle `value` in `peer`'s process (`DUPLICATE_CLOSE_SOURCE` with no target).
pub fn close_in(peer: &BrokerPeer, value: u64) {
    // SAFETY: plain FFI; closes a handle in the peer's process only.
    unsafe {
        DuplicateHandle(
            peer.process_handle() as HANDLE,
            value as usize as HANDLE,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            0,
            DUPLICATE_CLOSE_SOURCE,
        );
    }
}

/// A handle value in the broker's process that the broker gave up (an artifact section): closed
/// there when dropped, unless [`pull_artifact`] took it.
#[derive(Debug)]
pub struct RemoteHandle {
    peer: BrokerPeer,
    value: Option<u64>,
}

impl RemoteHandle {
    pub fn new(peer: BrokerPeer, value: u64) -> Self {
        Self {
            peer,
            value: Some(value),
        }
    }
}

impl Drop for RemoteHandle {
    fn drop(&mut self) {
        if let Some(v) = self.value.take() {
            close_in(&self.peer, v);
        }
    }
}

/// An artifact being assembled (the broker): bytes in memory until [`seal`] puts them into a
/// section of exactly their length. Clones share it (the cache keeps one). Read it only through
/// the section (`share`).
#[derive(Debug, Clone)]
pub struct ArtifactFile {
    inner: Arc<ArtifactInner>,
}

#[derive(Debug)]
struct ArtifactInner {
    buf: Mutex<Option<Vec<u8>>>,
    section: OnceLock<Section>,
}

#[derive(Debug)]
struct Section {
    handle: OwnedHandle,
    len: u64,
}

/// A new, empty artifact (the counterpart of a sealable memfd; the name is unused).
pub fn memfd(_name: &CStr) -> io::Result<ArtifactFile> {
    Ok(ArtifactFile {
        inner: Arc::new(ArtifactInner {
            buf: Mutex::new(Some(Vec::new())),
            section: OnceLock::new(),
        }),
    })
}

fn sealed() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "the artifact is sealed")
}

/// Puts the bytes written so far into a pagefile-backed section of exactly their length, after
/// which no write is taken (as `F_SEAL_WRITE`). Sealing twice is an error.
pub fn seal(f: &ArtifactFile) -> io::Result<()> {
    let bytes = f
        .inner
        .buf
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .take()
        .ok_or_else(sealed)?;
    let len = bytes.len() as u64;
    // A section cannot be empty: an empty artifact gets one byte, and the announced length 0.
    let size = len.max(1);
    // SAFETY: plain FFI: an unnamed section backed by the paging file.
    let h = unsafe {
        CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            std::ptr::null(),
            PAGE_READWRITE,
            (size >> 32) as u32,
            size as u32,
            std::ptr::null(),
        )
    };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just created, owned here.
    let handle = unsafe { OwnedHandle::from_raw_handle(h as RawHandle) };
    if len > 0 {
        let view = MappedView::new(handle.as_raw_handle(), FILE_MAP_WRITE, bytes.len())?;
        // SAFETY: the view is writable and `bytes.len()` long.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), view.ptr(), bytes.len()) };
    }
    f.inner
        .section
        .set(Section { handle, len })
        .map_err(|_| sealed())
}

impl ArtifactFile {
    /// A shared handle (as `File::try_clone`).
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(self.clone())
    }

    /// The sealed length.
    pub fn sealed_len(&self) -> Option<u64> {
        self.inner.section.get().map(|s| s.len)
    }

    /// A new read-only handle (`FILE_MAP_READ`, and `SECTION_QUERY` so the receiver can check what it is) to the sealed section, for a receiver.
    pub fn share(&self) -> io::Result<OwnedHandle> {
        let s = self
            .inner
            .section
            .get()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not sealed"))?;
        let mut out: HANDLE = std::ptr::null_mut();
        // SAFETY: plain FFI within this process.
        let ok = unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                s.handle.as_raw_handle() as HANDLE,
                GetCurrentProcess(),
                &mut out,
                FILE_MAP_READ | SECTION_QUERY,
                0,
                0,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: just duplicated, owned here.
        Ok(unsafe { OwnedHandle::from_raw_handle(out as RawHandle) })
    }

    /// The sealed bytes (tests).
    pub fn read_all(&self) -> io::Result<Vec<u8>> {
        let s = self
            .inner
            .section
            .get()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not sealed"))?;
        copy_section(s.handle.as_raw_handle(), s.len)
    }

    fn write_buf(&self, b: &[u8]) -> io::Result<usize> {
        let mut g = self.inner.buf.lock().unwrap_or_else(|p| p.into_inner());
        let v = g.as_mut().ok_or_else(sealed)?;
        v.extend_from_slice(b);
        Ok(b.len())
    }
}

impl io::Write for ArtifactFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_buf(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl io::Write for &ArtifactFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_buf(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Writes only append; the position is not used (as the memfd's, which receivers never read by).
impl io::Seek for ArtifactFile {
    fn seek(&mut self, _pos: io::SeekFrom) -> io::Result<u64> {
        Ok(0)
    }
}

/// A mapped view of a section, unmapped on drop.
struct MappedView(MEMORY_MAPPED_VIEW_ADDRESS);

impl MappedView {
    fn new(section: RawHandle, access: u32, len: usize) -> io::Result<Self> {
        // SAFETY: plain FFI; a failure is reported as a null address.
        let v = unsafe { MapViewOfFile(section as HANDLE, access, 0, 0, len) };
        if v.Value.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(v))
    }

    fn ptr(&self) -> *mut u8 {
        self.0.Value.cast()
    }
}

impl Drop for MappedView {
    fn drop(&mut self) {
        // SAFETY: a view this value mapped.
        unsafe { UnmapViewOfFile(self.0) };
    }
}

/// The first `len` bytes of `section`, mapped read-only and copied out. A section shorter than
/// `len` cannot be mapped that far: an error.
fn copy_section(section: RawHandle, len: u64) -> io::Result<Vec<u8>> {
    let n = usize::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "artifact too large"))?;
    if n == 0 {
        return Ok(Vec::new());
    }
    let view = MappedView::new(section, FILE_MAP_READ, n)?;
    let mut out = vec![0u8; n];
    // SAFETY: the view maps at least `n` readable bytes (MapViewOfFile refuses a section shorter
    // than the size asked for).
    unsafe { std::ptr::copy_nonoverlapping(view.ptr() as *const u8, out.as_mut_ptr(), n) };
    Ok(out)
}

/// The miner's side of an `Artifact`: takes the broker's section handle (read and query access only,
/// closing the broker's copy), maps it read-only and copies exactly `len` bytes out. The copy is
/// the artifact; the section is closed.
pub fn pull_artifact(mut remote: RemoteHandle, len: u64) -> io::Result<Vec<u8>> {
    let value = remote.value.take().expect("a handle not yet pulled");
    let mut out: HANDLE = std::ptr::null_mut();
    // SAFETY: plain FFI: the source handle is the broker's, closed there whatever happens.
    let ok = unsafe {
        DuplicateHandle(
            remote.peer.process_handle() as HANDLE,
            value as usize as HANDLE,
            GetCurrentProcess(),
            &mut out,
            // Read to map it; query to check what kind of section it is before mapping.
            FILE_MAP_READ | SECTION_QUERY,
            0,
            DUPLICATE_CLOSE_SOURCE,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just duplicated, owned here.
    let section = unsafe { OwnedHandle::from_raw_handle(out as RawHandle) };
    // The broker names the value; whatever object it names, the miner takes it with the access a
    // read-only mapping and a query need (`FILE_MAP_READ | SECTION_QUERY`, 0x5, which mean something
    // else on another kind of object) and only maps it. Refused here, by its kind, rather than by the mapping that would fail on it.
    if !is_section(section.as_raw_handle())? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the broker named a handle that is not a section",
        ));
    }
    // Only a section whose pages are all there to read: one the broker reserved without committing
    // (no cost to it) faults the copy below on its first page and ends the miner; an image is not an
    // artifact; one shorter than `len` would not map.
    let (attributes, size) = section_basics(section.as_raw_handle())?;
    // The broker makes pagefile-backed sections only: a file-backed one's pages are read from its
    // file, and a read that fails there (a network or placeholder file) faults the copy as well.
    if attributes & (SEC_RESERVE | SEC_IMAGE | SEC_FILE) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the broker's section is not a committed one (attributes {attributes:#x})"),
        ));
    }
    // Shorter than announced: a failed pull, as before (the mapping would refuse it).
    if size < len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("a section of {size} bytes, {len} announced"),
        ));
    }
    copy_section(section.as_raw_handle(), len)
}

const SECTION_QUERY: u32 = 0x0001;
const SEC_IMAGE: u32 = 0x0100_0000;
const SEC_FILE: u32 = 0x0080_0000;
const SEC_RESERVE: u32 = 0x0400_0000;

/// A section's allocation attributes (`SEC_*`) and size (`NtQuerySection`, SectionBasicInformation).
pub fn section_basics(h: RawHandle) -> io::Result<(u32, u64)> {
    #[repr(C)]
    struct SectionBasicInformation {
        base_address: *mut core::ffi::c_void,
        allocation_attributes: u32,
        maximum_size: i64,
    }
    #[link(name = "ntdll")]
    extern "system" {
        fn NtQuerySection(
            handle: HANDLE,
            class: i32,
            info: *mut core::ffi::c_void,
            len: usize,
            returned: *mut usize,
        ) -> i32;
    }
    let mut info = SectionBasicInformation {
        base_address: std::ptr::null_mut(),
        allocation_attributes: 0,
        maximum_size: 0,
    };
    let mut returned = 0usize;
    // SAFETY: plain FFI with a structure of the size passed.
    let status = unsafe {
        NtQuerySection(
            h as HANDLE,
            0,
            (&mut info as *mut SectionBasicInformation).cast(),
            std::mem::size_of::<SectionBasicInformation>(),
            &mut returned,
        )
    };
    if status < 0 {
        return Err(io::Error::other(format!(
            "NtQuerySection: NTSTATUS {status:#x}"
        )));
    }
    Ok((
        info.allocation_attributes,
        u64::try_from(info.maximum_size).unwrap_or(0),
    ))
}

/// Whether `h` is a section (a file mapping), by its object type's name.
pub fn is_section(h: RawHandle) -> io::Result<bool> {
    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }
    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryObject(
            handle: HANDLE,
            class: i32,
            info: *mut core::ffi::c_void,
            len: u32,
            returned: *mut u32,
        ) -> i32;
    }
    const OBJECT_TYPE_INFORMATION: i32 = 2;
    // A PUBLIC_OBJECT_TYPE_INFORMATION and the name it points into, with room to spare.
    let mut buf = vec![0u64; 128];
    let mut returned = 0u32;
    // SAFETY: plain FFI with a buffer of the size passed; aligned for the structure.
    let status = unsafe {
        NtQueryObject(
            h as HANDLE,
            OBJECT_TYPE_INFORMATION,
            buf.as_mut_ptr().cast(),
            (buf.len() * 8) as u32,
            &mut returned,
        )
    };
    if status < 0 {
        return Err(io::Error::other(format!(
            "NtQueryObject: NTSTATUS {status:#x}"
        )));
    }
    // SAFETY: on success the buffer starts with the type's name, which points into the buffer (a
    // null pointer, which the kernel does not return, is read as no name).
    let name = unsafe {
        let u = &*(buf.as_ptr() as *const UnicodeString);
        if u.buffer.is_null() {
            return Ok(false);
        }
        std::slice::from_raw_parts(u.buffer, usize::from(u.length) / 2)
    };
    Ok(String::from_utf16_lossy(name) == "Section")
}

/// Winsock initialized for this process (std does it lazily; a socket made from protocol info
/// needs it first).
pub fn wsa_startup() -> io::Result<()> {
    static DONE: OnceLock<i32> = OnceLock::new();
    let r = *DONE.get_or_init(|| {
        // SAFETY: an out-parameter of the right type; WSACleanup is never called.
        let mut data: WSADATA = unsafe { std::mem::zeroed() };
        unsafe { WSAStartup(0x202, &mut data) }
    });
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r));
    }
    Ok(())
}

/// The protocol info of a duplicate of `sock` for process `pid` (`WSADuplicateSocketW`): the
/// bytes the broker makes its socket from. The caller's socket stays open.
pub fn share_socket(sock: &impl AsRawSocket, pid: u32) -> io::Result<[u8; PROTOCOL_INFO_LEN]> {
    wsa_startup()?;
    // SAFETY: an out-parameter of the right type.
    let mut info: WSAPROTOCOL_INFOW = unsafe { std::mem::zeroed() };
    // SAFETY: plain FFI on a socket the caller holds.
    if unsafe { WSADuplicateSocketW(sock.as_raw_socket() as SOCKET, pid, &mut info) } != 0 {
        // SAFETY: plain FFI.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    let mut out = [0u8; PROTOCOL_INFO_LEN];
    // SAFETY: WSAPROTOCOL_INFOW is plain data of exactly PROTOCOL_INFO_LEN bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(
            (&info as *const WSAPROTOCOL_INFOW).cast::<u8>(),
            out.as_mut_ptr(),
            PROTOCOL_INFO_LEN,
        )
    };
    Ok(out)
}

/// How many handles are open to the socket `sock`, in every process (`NtQueryObject`,
/// ObjectBasicInformation): the caller's is one of them. A socket duplicated for another process
/// ([`share_socket`]) has one more for as long as that process holds it, made into a socket there
/// or not, and one more for each copy it makes of it.
pub fn socket_handles(sock: &impl AsRawSocket) -> io::Result<u32> {
    /// `PUBLIC_OBJECT_BASIC_INFORMATION` (winternl.h).
    #[repr(C)]
    #[derive(Default)]
    struct ObjectBasicInformation {
        attributes: u32,
        granted_access: u32,
        handle_count: u32,
        pointer_count: u32,
        reserved: [u32; 10],
    }
    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryObject(
            handle: HANDLE,
            class: i32,
            info: *mut core::ffi::c_void,
            len: u32,
            returned: *mut u32,
        ) -> i32;
    }
    const OBJECT_BASIC_INFORMATION: i32 = 0;
    let mut info = ObjectBasicInformation::default();
    // SAFETY: plain FFI with a structure of the size passed; a socket is a kernel handle.
    let status = unsafe {
        NtQueryObject(
            sock.as_raw_socket() as usize as HANDLE,
            OBJECT_BASIC_INFORMATION,
            (&mut info as *mut ObjectBasicInformation).cast(),
            std::mem::size_of::<ObjectBasicInformation>() as u32,
            std::ptr::null_mut(),
        )
    };
    if status < 0 {
        return Err(io::Error::other(format!(
            "NtQueryObject: NTSTATUS {status:#x}"
        )));
    }
    Ok(info.handle_count)
}

/// Ends the connection of `sock` in both directions (`shutdown(SD_BOTH)`). It acts on the socket,
/// not on the caller's handle: a process the socket was duplicated for holds a dead connection
/// from then on (measured: the peer sees the end at once, the other handle still open).
pub fn end_connection(sock: &impl AsRawSocket) {
    // SAFETY: plain FFI on a socket the caller holds; a socket that is not connected any more
    // fails the call, which changes nothing.
    unsafe { shutdown(sock.as_raw_socket() as SOCKET, SD_BOTH) };
}

/// The broker's side: a TCP stream socket from the connector's protocol info. Anything but an
/// IPv4 or IPv6 TCP stream socket is refused before a socket is made.
pub fn socket_from_protocol_info(
    bytes: &[u8; PROTOCOL_INFO_LEN],
) -> io::Result<std::net::TcpStream> {
    wsa_startup()?;
    // SAFETY: WSAPROTOCOL_INFOW is plain data (integers and arrays) of exactly these bytes; any
    // bit pattern is a valid value.
    let info: WSAPROTOCOL_INFOW = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast()) };
    let family_ok = info.iAddressFamily == AF_INET as i32 || info.iAddressFamily == AF_INET6 as i32;
    if !family_ok || info.iSocketType != SOCK_STREAM || info.iProtocol != IPPROTO_TCP {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the handed socket is not a TCP stream socket",
        ));
    }
    // SAFETY: plain FFI; the protocol info is the connector's, for this process.
    let s = unsafe {
        WSASocketW(
            FROM_PROTOCOL_INFO,
            FROM_PROTOCOL_INFO,
            FROM_PROTOCOL_INFO,
            &info,
            0,
            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if s == INVALID_SOCKET {
        // SAFETY: plain FFI.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    // SAFETY: a new socket owned here.
    Ok(unsafe { std::net::TcpStream::from_raw_socket(s as u64) })
}

/// Whether this process runs in an AppContainer (`GetTokenInformation(TokenIsAppContainer)` on
/// its own token); `false` if that cannot be read.
pub fn in_app_container() -> bool {
    use windows_sys::Win32::Security::{GetTokenInformation, TokenIsAppContainer, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::OpenProcessToken;
    let mut t: HANDLE = std::ptr::null_mut();
    // SAFETY: plain FFI on this process's pseudo handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut t) } == 0 {
        return false;
    }
    // SAFETY: just opened, owned here.
    let t = unsafe { OwnedHandle::from_raw_handle(t as RawHandle) };
    let mut v = 0u32;
    let mut len = 0u32;
    // SAFETY: plain FFI with a u32 buffer of the stated size.
    let ok = unsafe {
        GetTokenInformation(
            t.as_raw_handle() as HANDLE,
            TokenIsAppContainer,
            (&mut v as *mut u32).cast(),
            4,
            &mut len,
        )
    };
    ok != 0 && v != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::windows::io::{AsHandle, IntoRawHandle};

    use zkminer_witness::ipc::KIND_CONTROL;

    fn pipes() -> (Pipe, Pipe) {
        let (a, b) = crate::winpipe::pair().unwrap();
        (Pipe::from_handle(a).unwrap(), Pipe::from_handle(b).unwrap())
    }

    #[tokio::test]
    async fn frames_with_and_without_handles() {
        let (a, b) = pipes();
        send_with_fd_async(&a, KIND_CONTROL, b"{}", Some(0x1234))
            .await
            .unwrap();
        send_with_fd_async(&a, 7, b"abc", None).await.unwrap();
        let f = recv_with_fd_async(&b, 1024).await.unwrap().unwrap();
        assert_eq!(
            (f.kind, &f.payload[..], f.fd),
            (KIND_CONTROL, &b"{}"[..], Some(0x1234))
        );
        let g = recv_with_fd_async(&b, 3).await.unwrap().unwrap();
        assert_eq!((g.kind, &g.payload[..], g.fd), (7, &b"abc"[..], None));
        // The limit counts the payload, not the value.
        send_with_fd_async(&a, 1, &[0; 11], Some(1)).await.unwrap();
        assert!(matches!(
            recv_with_fd_async(&b, 10).await,
            Err(FrameError::TooLarge { len: 11, max: 10 })
        ));
        // A handle frame too short for its value.
        let (a, b) = pipes();
        a.send_all(&[KIND_CONTROL | HANDLE_KIND_FLAG, 0, 0, 0, 4, 1, 2, 3, 4])
            .await
            .unwrap();
        assert!(matches!(
            recv_with_fd_async(&b, 10).await,
            Err(FrameError::Malformed)
        ));
        assert!(frame_bytes(HANDLE_KIND_FLAG | 1, b"", None).is_err());
    }

    #[tokio::test]
    async fn a_clean_close_at_a_frame_boundary() {
        let (a, b) = pipes();
        send_with_fd_async(&a, 9, b"yz", None).await.unwrap();
        drop(a);
        assert_eq!(
            recv_with_fd_async(&b, 10).await.unwrap().unwrap().payload,
            b"yz"
        );
        assert!(recv_with_fd_async(&b, 10).await.unwrap().is_none());
    }

    #[test]
    fn an_artifact_section_is_pulled_read_only_and_copied() {
        let mut f = memfd(c"t").unwrap();
        f.write_all(b"artifact ").unwrap();
        (&f).write_all(b"bytes").unwrap();
        seal(&f).unwrap();
        assert!(f.write_all(b"x").is_err(), "no write after the seal");
        assert!(seal(&f).is_err());
        assert_eq!(f.sealed_len(), Some(14));
        assert_eq!(
            f.try_clone().unwrap().read_all().unwrap(),
            b"artifact bytes"
        );
        // The broker gives a read-only handle up; the miner (this process) pulls it.
        let peer = BrokerPeer::current().unwrap();
        let value = f.share().unwrap().into_raw_handle() as usize as u64;
        let got = pull_artifact(RemoteHandle::new(peer.clone(), value), 14).unwrap();
        assert_eq!(got, b"artifact bytes");
        // The shared handle was read-only: no writable view of it.
        let ro = f.share().unwrap();
        assert!(MappedView::new(ro.as_raw_handle(), FILE_MAP_WRITE, 14).is_err());
        // A longer announced length than the section fails the pull.
        let value = f.share().unwrap().into_raw_handle() as usize as u64;
        assert!(pull_artifact(RemoteHandle::new(peer.clone(), value), 1 << 20).is_err());
        // An empty artifact.
        let e = memfd(c"e").unwrap();
        seal(&e).unwrap();
        let value = e.share().unwrap().into_raw_handle() as usize as u64;
        assert_eq!(
            pull_artifact(RemoteHandle::new(peer, value), 0).unwrap(),
            Vec::<u8>::new()
        );
    }

    /// A section the broker reserved without committing (its pages fault when read) is refused
    /// before it is mapped; the broker's own sealed section is a committed one.
    #[test]
    fn a_reserved_only_section_is_refused() {
        let s = memfd(c"c").unwrap();
        (&s).write_all(b"committed").unwrap();
        seal(&s).unwrap();
        let (attrs, size) = section_basics(s.share().unwrap().as_raw_handle()).unwrap();
        assert_eq!(
            attrs & (SEC_RESERVE | SEC_IMAGE | SEC_FILE),
            0,
            "{attrs:#x}"
        );
        assert!(size >= 9);
        // 64 MiB reserved, nothing committed.
        // SAFETY: plain FFI; the handle is owned at once.
        let h = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                std::ptr::null(),
                PAGE_READWRITE | SEC_RESERVE,
                0,
                64 << 20,
                std::ptr::null(),
            )
        };
        assert!(!h.is_null());
        // SAFETY: just created.
        let reserved = unsafe { OwnedHandle::from_raw_handle(h as RawHandle) };
        let (attrs, _) = section_basics(reserved.as_raw_handle()).unwrap();
        assert_ne!(attrs & SEC_RESERVE, 0, "{attrs:#x}");
        let peer = BrokerPeer::current().unwrap();
        let value = reserved.into_raw_handle() as usize as u64;
        let e = pull_artifact(RemoteHandle::new(peer.clone(), value), 1 << 20).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        // A section backed by a file (its pages read from the file, a read that can fail): refused.
        let dir =
            std::env::temp_dir().join(format!("zkminer-fdpass-filesection-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("backing");
        std::fs::write(&path, vec![7u8; 4096]).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        const PAGE_READONLY: u32 = 0x02;
        // SAFETY: plain FFI; the handle is owned at once.
        let h = unsafe {
            CreateFileMappingW(
                file.as_raw_handle() as HANDLE,
                std::ptr::null(),
                PAGE_READONLY,
                0,
                0,
                std::ptr::null(),
            )
        };
        assert!(!h.is_null(), "{}", io::Error::last_os_error());
        // SAFETY: just created.
        let mapped = unsafe { OwnedHandle::from_raw_handle(h as RawHandle) };
        let (attrs, _) = section_basics(mapped.as_raw_handle()).unwrap();
        assert_ne!(attrs & SEC_FILE, 0, "{attrs:#x}");
        let value = mapped.into_raw_handle() as usize as u64;
        let e = pull_artifact(RemoteHandle::new(peer, value), 4096).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        drop(file);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The broker names the handle the miner pulls: one that is not a section (a pipe end here) is
    /// refused by its kind, not taken and mapped.
    #[test]
    fn a_handle_that_is_not_a_section_is_refused() {
        let s = memfd(c"s").unwrap();
        seal(&s).unwrap();
        assert!(is_section(s.share().unwrap().as_raw_handle()).unwrap());
        let (a, _b) = crate::winpipe::pair().unwrap();
        assert!(!is_section(a.as_raw_handle()).unwrap());
        let peer = BrokerPeer::current().unwrap();
        let value = a.into_raw_handle() as usize as u64;
        let e = pull_artifact(RemoteHandle::new(peer, value), 0).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
    }

    /// A dropped `RemoteHandle` closes the handle in the peer: the probe pipe's other end then
    /// reads end of file.
    #[tokio::test]
    async fn a_dropped_remote_handle_is_closed_in_the_peer() {
        let (probe, passed) = crate::winpipe::pair().unwrap();
        let probe = Pipe::from_handle(probe).unwrap();
        let peer = BrokerPeer::current().unwrap();
        let value = duplicate_into(&peer, passed.as_handle()).unwrap();
        drop(passed);
        // One copy remains (the duplicate): the probe does not see end of file yet.
        let mut b = [0u8; 1];
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), probe.recv(&mut b))
                .await
                .is_err()
        );
        drop(RemoteHandle::new(peer, value));
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), probe.recv(&mut b))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn a_socket_round_trips_through_protocol_info() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let conn = std::net::TcpStream::connect(addr).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        // SAFETY: plain FFI.
        let info = share_socket(&conn, unsafe { GetCurrentProcessId() }).unwrap();
        drop(conn);
        let mut s = socket_from_protocol_info(&info).unwrap();
        assert_eq!(s.peer_addr().unwrap(), addr);
        s.write_all(b"ping").unwrap();
        let mut b = [0u8; 4];
        server.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"ping");
        // Protocol info of a UDP socket is refused before any socket is made.
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let info = share_socket(&udp, unsafe { GetCurrentProcessId() }).unwrap();
        assert!(socket_from_protocol_info(&info).is_err());
        assert!(socket_from_protocol_info(&[0u8; PROTOCOL_INFO_LEN]).is_err());
    }
}
