//! Windows: the broker is handed no socket. The connector keeps every connection it makes for the
//! broker and relays its bytes over a pipe of its own.
//!
//! A socket handed to another process is a full Winsock socket there, whoever made it. A broker
//! taken over by what it parses could wait for the endpoint to close a handed connection, call
//! `DisconnectEx(TF_REUSE_SOCKET)` on it and `ConnectEx` it to any address: the operator's LAN,
//! the miner's own loopback services, the cloud metadata address (measured on loopback, from an
//! AppContainer with no capability: its network block covers the sockets it creates, not one the
//! miner created). Linux's seccomp filter refuses every such call; Windows has no filter for it. So
//! the socket never leaves the miner: each connection gets a pipe pair ([`crate::winpipe::pair`]:
//! the sandbox's pipe descriptor, a random first-instance name, one instance, connected at once by
//! the miner's own client handle), the client end is duplicated into the broker's process and the
//! miner's copy of it closed, and [`relay`] copies bytes between the socket and the pipe's server
//! end until either side ends. A pipe end cannot be connected anywhere, and the broker can open no
//! other: what it can reach is what the connector opened for it. TLS stays end to end in the broker,
//! which runs it over [`RelayedStream`] as it ran it over the socket; the miner copies ciphertext
//! it never reads, and sets the socket's options itself.
//!
//! **The pipe's bytes.** What the broker writes goes to the endpoint as it is. What the endpoint
//! sends reaches the broker in chunks of at most [`RELAY_CHUNK`] bytes, each after its length (a
//! big-endian `u32`), and the endpoint's end as a chunk of length 0, after everything it sent: a
//! pipe has no half-close to carry it, and ending the pipe would drop what the broker has not read
//! yet. [`RelayedStream`] reads that as a byte stream, the empty chunk as its end; a pipe that ends
//! without one is a connection that broke or was cut, an error to read.
//!
//! **Ends.** Each side's end reaches the other after the last byte it sent. The broker closing its
//! end of the pipe (or exiting) shuts the socket's sending side after the broker's last bytes, and
//! the relay ends: nobody reads what the endpoint still sends. The endpoint ending its sending side
//! is passed on after its last byte; what the broker sends after that still goes to the endpoint,
//! which may still read, until the broker closes its end (an honest one does once it has read the
//! end). So does what the broker sent just before it closed, when the pipe refuses the endpoint's
//! next chunk first. Either way the broker has `drain_within` from then (the connector's
//! answer-stall bound) before the relay is cut. A connection that breaks (a reset) ends the relay
//! at once. When a relay ends, its socket is closed and its pipe disconnected, which fails
//! whatever still waits on it there; every relay of a session ends with the session.
//!
//! **Bounds.** A relay holds two buffers of about [`RELAY_CHUNK`] and at most one write of that size
//! in flight to the pipe (tokio's pipe driver copies a write and keeps one at a time, and reads into
//! a 4 KiB buffer of its own): about 44 KiB of the miner's memory. The kernel holds the socket's
//! buffers, and up to the pipe's quota ([`crate::winpipe::BUFFER_BYTES`]) queued in the pipe toward
//! a broker that does not read, which it charges to the miner (measured: about 65 KiB a relay).
//! What does not fit waits where it is, so a side that stops reading stops the other side's
//! sending, and a relay whose broker stops reading lasts until the broker reads, closes or the
//! session ends: counted all along. A broker may have at most [`held_bound`] relayed connections
//! to one endpoint at once and [`MAX_RELAYS`] in all; past either its requests are answered
//! `RateLimited`, with nothing connected, until one of its relays ends. So relays cost the miner
//! about 110 MiB at the very most (each socket's own buffers on top, as they always were).
//!
//! **Pace.** The relays of a session pay for every chunk they pass on from one [`ByteBudget`]:
//! [`RELAY_BYTES_PER_SEC`] both ways together, [`RELAY_BURST_BYTES`] held for a burst. The miner's
//! runtime also runs the chain watch and the fulfils, and without the budget a broker taken over by
//! what it parses could keep several of its threads copying as fast as a local node takes bytes.
//! Witness RPC traffic (JSON-RPC answers, blobs, artifacts, each under its cap and the broker's
//! in-flight budget) needs a small part of the budget. The copying itself is asynchronous I/O that
//! blocks no thread. Measured on loopback (a debug build on a busy host,
//! `relayed_bytes_arrive_intact_both_ways`, no budget), one relay moved 80 to 140 MB/s each way at
//! the same time, on one thread at a time: the budget holds a session's relays to under half of one
//! thread.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::winpipe::Pipe;

/// Connections to one endpoint a broker may hold beyond twice the endpoint's `max_concurrency`.
pub const HELD_SLACK: usize = 8;
/// Relayed connections a broker session may hold at once, to all its endpoints together.
pub const MAX_RELAYS: usize = 1024;
/// The most bytes of the endpoint's a relay reads before it passes them on, and so the longest
/// chunk the broker is sent.
pub const RELAY_CHUNK: usize = 8 << 10;
/// The bytes of a chunk's length.
const HEADER: usize = 4;
/// The chunk that tells the broker the endpoint ended the connection.
const END: [u8; HEADER] = [0; HEADER];

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// How many connections to an endpoint with `max_concurrency` a broker may hold at once: an honest
/// one has at most that many requests in progress, each on a connection of its own, and keeps at
/// most that many idle ones pooled (`net::Endpoint`), so twice it and [`HELD_SLACK`] to spare.
pub fn held_bound(max_concurrency: u32) -> usize {
    (max_concurrency as usize)
        .saturating_mul(2)
        .saturating_add(HELD_SLACK)
}

/// The relays a session holds, by endpoint and in all.
struct Counts {
    bounds: Vec<usize>,
    held: Vec<usize>,
    total: usize,
    total_bound: usize,
}

impl Counts {
    fn has_room(&self, index: usize) -> bool {
        match (self.held.get(index), self.bounds.get(index)) {
            (Some(held), Some(bound)) => held < bound && self.total < self.total_bound,
            _ => false,
        }
    }
}

/// One relay's place in its endpoint's bound and in the session's: given back when it is dropped,
/// which is when its relay ends, however it ends.
pub(super) struct Slot {
    counts: Arc<Mutex<Counts>>,
    index: usize,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut c = lock(&self.counts);
        c.held[self.index] -= 1;
        c.total -= 1;
    }
}

/// The connections one broker session relays.
pub(super) struct Relays {
    counts: Arc<Mutex<Counts>>,
    budget: Arc<ByteBudget>,
    tasks: JoinSet<()>,
    ended: bool,
}

impl Relays {
    /// For endpoints that may each have `bounds[index]` relays at once, and `total_bound` in all,
    /// all of them copying out of `budget`.
    pub fn new(bounds: Vec<usize>, total_bound: usize, budget: ByteBudget) -> Self {
        Self {
            counts: Arc::new(Mutex::new(Counts {
                held: vec![0; bounds.len()],
                bounds,
                total: 0,
                total_bound,
            })),
            budget: Arc::new(budget),
            tasks: JoinSet::new(),
            ended: false,
        }
    }

    /// The byte budget the session's relays share.
    pub fn budget(&self) -> Arc<ByteBudget> {
        self.budget.clone()
    }

    /// Whether the broker may have another connection to endpoint `index` relayed.
    pub fn has_room(&self, index: usize) -> bool {
        !self.ended && lock(&self.counts).has_room(index)
    }

    /// A place for one more relay to endpoint `index`, when there is room.
    pub fn reserve(&self, index: usize) -> Option<Slot> {
        if self.ended {
            return None;
        }
        let mut c = lock(&self.counts);
        if !c.has_room(index) {
            return None;
        }
        c.held[index] += 1;
        c.total += 1;
        Some(Slot {
            counts: self.counts.clone(),
            index,
        })
    }

    /// Runs `relay` (which holds its [`Slot`]) until it ends or the session does. After
    /// [`Self::end`] it is dropped at once instead, and with it everything it holds.
    pub fn start(&mut self, relay: impl Future<Output = ()> + Send + 'static) {
        while self.tasks.try_join_next().is_some() {}
        if !self.ended {
            self.tasks.spawn(relay);
        }
    }

    /// How many relays are running.
    pub fn len(&self) -> usize {
        lock(&self.counts).total
    }

    /// The session is over: nothing more is started, and the relays still running are returned to
    /// be shut down (outside the lock this is held under).
    pub fn end(&mut self) -> JoinSet<()> {
        self.ended = true;
        std::mem::take(&mut self.tasks)
    }
}

/// The bytes the relays of one broker session may copy a second, both ways together. Witness
/// traffic needs a small part of it: its largest transfers (artifacts and blobs, within the
/// broker's 256 MiB in-flight budget) take seconds at this rate, against deadlines of minutes.
pub const RELAY_BYTES_PER_SEC: u64 = 64 << 20;
/// What the byte budget holds at once: a burst of this much goes through at the link's speed.
pub const RELAY_BURST_BYTES: u64 = 16 << 20;

/// The byte budget the relays of a session share: every chunk a relay passes on is paid for first.
/// One that finds the budget spent waits its turn, and its relay reads nothing meanwhile, so the
/// side it reads from waits too.
pub(super) struct ByteBudget {
    per_sec: f64,
    burst: f64,
    /// The bytes held (below 0: owed by the payers waiting) and when that was counted.
    state: Mutex<(f64, Instant)>,
}

impl ByteBudget {
    /// `per_sec` bytes a second, `burst` held at once (both above 0).
    pub fn new(per_sec: u64, burst: u64) -> Self {
        Self {
            per_sec: per_sec as f64,
            burst: burst as f64,
            state: Mutex::new((burst as f64, Instant::now())),
        }
    }

    /// Pays for `n` bytes: at once while the budget holds them, else once everything paid for
    /// before them is covered. Each payer takes its share as it asks, so payers wait in turn,
    /// each once, and none spins.
    pub async fn pay(&self, n: usize) {
        let owed = {
            let mut s = lock(&self.state);
            let now = Instant::now();
            let earned = now.saturating_duration_since(s.1).as_secs_f64() * self.per_sec;
            *s = ((s.0 + earned).min(self.burst) - n as f64, now);
            -s.0
        };
        if owed > 0.0 {
            let wait =
                Duration::try_from_secs_f64(owed / self.per_sec).unwrap_or(Duration::from_secs(1));
            tokio::time::sleep(wait).await;
        }
    }
}

/// The miner's end of a relay's pipe: disconnected when dropped, which ends the broker's end at
/// once and fails a write still waiting for the broker to read it.
struct ServerEnd(Pipe);

impl Drop for ServerEnd {
    fn drop(&mut self) {
        self.0.disconnect();
    }
}

/// How the endpoint-to-broker direction of a relay ended.
enum Down {
    /// The endpoint ended the connection: everything it sent, and then its end, was passed on.
    Ended,
    /// The broker's end of the pipe closed: what the endpoint still sends has no reader.
    BrokerGone,
    /// The connection broke (a reset).
    Broken,
}

/// Relays one connection: `endpoint`, the connection the connector made, and `pipe`, the server
/// end of the pipe whose other end the broker holds (see the module doc). Each chunk is paid for
/// from `budget` before it is passed on; `slot` is given back when it returns.
pub(super) async fn relay<S>(
    endpoint: S,
    pipe: Pipe,
    drain_within: Duration,
    slot: Slot,
    budget: Arc<ByteBudget>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let _slot = slot;
    let pipe = ServerEnd(pipe);
    let budget = &*budget;
    let (mut endpoint_reads, mut endpoint_writes) = tokio::io::split(endpoint);
    let mut down_buf = vec![0u8; HEADER + RELAY_CHUNK];
    let mut up_buf = vec![0u8; RELAY_CHUNK];
    // Endpoint to broker, in chunks, then the end.
    let down = async {
        loop {
            match endpoint_reads.read(&mut down_buf[HEADER..]).await {
                Ok(0) => {
                    return match pipe.0.send_all(&END).await {
                        Ok(()) => Down::Ended,
                        Err(_) => Down::BrokerGone,
                    }
                }
                Err(_) => return Down::Broken,
                Ok(n) => {
                    budget.pay(n).await;
                    down_buf[..HEADER].copy_from_slice(&(n as u32).to_be_bytes());
                    if pipe.0.send_all(&down_buf[..HEADER + n]).await.is_err() {
                        return Down::BrokerGone;
                    }
                }
            }
        }
    };
    // Broker to endpoint, as it is, then the end: done once the broker has ended (or the
    // endpoint's side broke).
    let up = async {
        loop {
            match pipe.0.recv(&mut up_buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    budget.pay(n).await;
                    if endpoint_writes.write_all(&up_buf[..n]).await.is_err() {
                        return;
                    }
                }
            }
        }
        let _ = endpoint_writes.shutdown().await;
    };
    tokio::pin!(down, up);
    // Set once the endpoint has ended, or the broker's end closed under a write: the broker's
    // direction then has `drain_within` to finish, its end included.
    let drain = tokio::time::sleep(Duration::from_secs(365 * 86_400));
    tokio::pin!(drain);
    let mut draining = false;
    loop {
        tokio::select! {
            // The broker has ended: what it sent and its end reached the endpoint, and nobody
            // reads what the endpoint still sends.
            () = &mut up => return,
            ended = &mut down, if !draining => match ended {
                Down::Broken => return,
                // The endpoint may still read what the broker sends (it ended only its sending
                // side), and the broker's last bytes may still be in the pipe: the broker's
                // direction goes on, until the broker ends.
                Down::Ended | Down::BrokerGone => {
                    draining = true;
                    drain.as_mut().reset(tokio::time::Instant::now() + drain_within);
                }
            },
            () = &mut drain, if draining => {
                tracing::debug!(
                    "connector: the broker did not end a relayed connection in time after the \
                     endpoint's end; cut"
                );
                return;
            }
        }
    }
}

/// The broker's end of a relayed connection: the pipe the miner relays it over, as the byte stream
/// the connection is (see the module doc). Reading yields the endpoint's bytes, then the end; a
/// pipe that ends otherwise fails the read (`ConnectionAborted`: the connection broke, or the miner
/// cut it). Writing sends to the endpoint.
#[derive(Debug)]
pub struct RelayedStream<P = Pipe> {
    pipe: P,
    /// Bytes left in the chunk being read.
    left: usize,
    header: [u8; HEADER],
    /// Bytes of the next chunk's length read so far.
    got: usize,
    ended: bool,
}

impl<P> RelayedStream<P> {
    pub fn new(pipe: P) -> Self {
        Self {
            pipe,
            left: 0,
            header: [0; HEADER],
            got: 0,
            ended: false,
        }
    }

    /// The pipe end it reads and writes.
    pub fn pipe(&self) -> &P {
        &self.pipe
    }
}

fn cut() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "the relayed connection broke or was cut",
    )
}

impl<P: AsyncRead + Unpin> AsyncRead for RelayedStream<P> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        loop {
            if me.ended || buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if me.left == 0 {
                let mut header = ReadBuf::new(&mut me.header[me.got..]);
                ready!(Pin::new(&mut me.pipe).poll_read(cx, &mut header))?;
                let n = header.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(cut()));
                }
                me.got += n;
                if me.got < HEADER {
                    continue;
                }
                me.got = 0;
                match u32::from_be_bytes(me.header) as usize {
                    0 => me.ended = true,
                    len if len <= RELAY_CHUNK => me.left = len,
                    _ => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "a relayed chunk longer than the relay sends",
                        )))
                    }
                }
                continue;
            }
            let mut part = buf.take(me.left);
            let start = part.filled().as_ptr();
            ready!(Pin::new(&mut me.pipe).poll_read(cx, &mut part))?;
            debug_assert_eq!(part.filled().as_ptr(), start);
            let n = part.filled().len();
            if n == 0 {
                return Poll::Ready(Err(cut()));
            }
            // SAFETY: `part` is the start of `buf`'s unfilled part, and its first `n` bytes were
            // just filled.
            unsafe { buf.assume_init(n) };
            buf.advance(n);
            me.left -= n;
            return Poll::Ready(Ok(()));
        }
    }
}

impl<P: AsyncWrite + Unpin> AsyncWrite for RelayedStream<P> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.pipe).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_shutdown(cx)
    }
}

/// hyper's view of a relayed connection: nothing to tell beyond the connection itself (its peer is
/// the connector's word, checked before use).
impl hyper_util::client::legacy::connect::Connection for RelayedStream {
    fn connected(&self) -> hyper_util::client::legacy::connect::Connected {
        hyper_util::client::legacy::connect::Connected::new()
    }
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Read, Write};

    use tokio::time::Instant;

    use super::*;

    /// A pattern that differs at every offset of a long stream.
    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u32).wrapping_mul(2_654_435_761).to_le_bytes()[i % 4] ^ seed)
            .collect()
    }

    /// The chunks of `data` as the relay writes them, `end` closing them.
    fn chunked(data: &[u8], size: usize, end: bool) -> Vec<u8> {
        let mut out = Vec::new();
        for c in data.chunks(size) {
            out.extend_from_slice(&(c.len() as u32).to_be_bytes());
            out.extend_from_slice(c);
        }
        if end {
            out.extend_from_slice(&END);
        }
        out
    }

    /// A budget that never makes a test's relay wait.
    fn unlimited() -> ByteBudget {
        ByteBudget::new(u64::MAX, u64::MAX)
    }

    /// A relay between a loopback connection and a pipe pair, as the connector starts one: the
    /// endpoint's end of the connection, the broker's end of the pipe, the relay's task and the
    /// table its slot is in (one place, so whether it was given back shows).
    async fn relayed(
        drain_within: Duration,
    ) -> (
        std::net::TcpStream,
        RelayedStream,
        tokio::task::JoinHandle<()>,
        Relays,
    ) {
        relayed_with(drain_within, unlimited()).await
    }

    /// [`relayed`], its relay paying from `budget`.
    async fn relayed_with(
        drain_within: Duration,
        budget: ByteBudget,
    ) -> (
        std::net::TcpStream,
        RelayedStream,
        tokio::task::JoinHandle<()>,
        Relays,
    ) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let miner = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (endpoint, _) = listener.accept().unwrap();
        miner.set_nonblocking(true).unwrap();
        let miner = tokio::net::TcpStream::from_std(miner).unwrap();
        let (server, client) = crate::winpipe::pair().unwrap();
        let server = Pipe::from_handle(server).unwrap();
        let broker = RelayedStream::new(Pipe::from_handle(client).unwrap());
        let relays = Relays::new(vec![1], 1, budget);
        let slot = relays.reserve(0).unwrap();
        let task = tokio::spawn(relay(miner, server, drain_within, slot, relays.budget()));
        (endpoint, broker, task, relays)
    }

    /// [`relayed`] over an in-memory connection, for the ends a socket muddles (one closed with
    /// bytes still unread is reset, which drops what its peer has not read either).
    fn relayed_in_memory(
        drain_within: Duration,
    ) -> (
        tokio::io::DuplexStream,
        RelayedStream,
        tokio::task::JoinHandle<()>,
        Relays,
    ) {
        let (endpoint, miner) = tokio::io::duplex(64 << 10);
        let (server, client) = crate::winpipe::pair().unwrap();
        let server = Pipe::from_handle(server).unwrap();
        let broker = RelayedStream::new(Pipe::from_handle(client).unwrap());
        let relays = Relays::new(vec![1], 1, unlimited());
        let slot = relays.reserve(0).unwrap();
        let task = tokio::spawn(relay(miner, server, drain_within, slot, relays.budget()));
        (endpoint, broker, task, relays)
    }

    fn mb_per_s(bytes: usize, t: std::time::Duration) -> f64 {
        bytes as f64 / t.as_secs_f64() / 1e6
    }

    /// The broker's stream reads chunks as the bytes they carry, in pieces of any size, and the
    /// empty chunk as its end.
    #[tokio::test]
    async fn the_stream_reads_chunks_and_their_end() {
        let data = pattern(50_000, 9);
        for size in [1, 7, RELAY_CHUNK] {
            let wire = chunked(&data, size, true);
            // All at once, and one byte at a time (lengths split across reads).
            let mut s = RelayedStream::new(&wire[..]);
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            assert!(got == data, "chunks of {size}");
            let (mut w, r) = tokio::io::duplex(1);
            let writer = tokio::spawn(async move { w.write_all(&wire).await.unwrap() });
            let mut s = RelayedStream::new(r);
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            writer.await.unwrap();
            assert!(got == data, "chunks of {size}, a byte at a time");
            // Nothing after the end.
            let mut more = [0u8; 8];
            assert_eq!(s.read(&mut more).await.unwrap(), 0);
        }
    }

    /// A pipe that ends without the end chunk (in a chunk, in a length, or between chunks) fails
    /// the read after the bytes it carried: the connection broke or was cut. A length past the
    /// relay's chunk is refused.
    #[tokio::test]
    async fn a_stream_without_its_end_is_cut() {
        let data = pattern(3000, 1);
        let whole = chunked(&data, 1000, false);
        for wire in [
            whole.clone(),
            whole[..whole.len() - 10].to_vec(),
            [&whole[..], &[0u8, 0][..]].concat(),
        ] {
            let mut s = RelayedStream::new(&wire[..]);
            let mut got = Vec::new();
            let e = s.read_to_end(&mut got).await.unwrap_err();
            assert_eq!(e.kind(), ErrorKind::ConnectionAborted);
            assert!(data.starts_with(&got));
        }
        let too_long = ((RELAY_CHUNK + 1) as u32).to_be_bytes();
        let mut s = RelayedStream::new(&too_long[..]);
        let e = s.read_to_end(&mut Vec::new()).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidData);
    }

    /// Bytes go through both ways at once, unchanged and in order; the endpoint's end reaches the
    /// broker after the last byte it sent; the broker closes, and the relay ends and gives its
    /// place back.
    #[tokio::test(flavor = "multi_thread")]
    async fn relayed_bytes_arrive_intact_both_ways() {
        const UP: usize = 8 << 20;
        const DOWN: usize = 64 << 20;
        let (endpoint, broker, task, relays) = relayed(Duration::from_secs(10)).await;
        let up = pattern(UP, 1);
        let down = pattern(DOWN, 2);
        // The endpoint reads the broker's bytes while it sends its own, and ends once it has done
        // both (its end ends the relay, as it would end a connection).
        let endpoint_side = std::thread::spawn({
            let down = down.clone();
            let mut endpoint = endpoint;
            move || {
                let mut reader = endpoint.try_clone().unwrap();
                let read_up = std::thread::spawn(move || {
                    let mut got = vec![0u8; UP];
                    let t = std::time::Instant::now();
                    reader.read_exact(&mut got).unwrap();
                    (got, t.elapsed())
                });
                endpoint.write_all(&down).unwrap();
                let read = read_up.join().unwrap();
                endpoint.shutdown(std::net::Shutdown::Write).unwrap();
                (read, endpoint)
            }
        });
        // The broker's side on the runtime's threads, as its HTTP connections are.
        let (mut from_relay, mut to_relay) = tokio::io::split(broker);
        let sending = tokio::spawn(async move {
            to_relay.write_all(&up).await.unwrap();
            (to_relay, up)
        });
        let t = std::time::Instant::now();
        let got = tokio::spawn(async move {
            let mut got = Vec::with_capacity(DOWN);
            from_relay.read_to_end(&mut got).await.unwrap();
            (got, from_relay)
        })
        .await
        .unwrap();
        let down_secs = t.elapsed();
        let (got, from_relay) = got;
        assert!(
            got == down,
            "the endpoint's bytes arrive intact ({} of {DOWN})",
            got.len()
        );
        let ((got_up, up_secs), _endpoint) = endpoint_side.join().unwrap();
        let (to_relay, up) = sending.await.unwrap();
        assert!(got_up == up, "the broker's bytes arrive intact");
        eprintln!(
            "relay: {:.0} MB/s to the broker, {:.0} MB/s to the endpoint at the same time",
            mb_per_s(DOWN, down_secs),
            mb_per_s(UP, up_secs)
        );
        assert!(!task.is_finished(), "the relay waits for the broker's end");
        drop(from_relay.unsplit(to_relay));
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the relay ends with the broker's end")
            .unwrap();
        assert!(relays.has_room(0), "and gives its place back");
    }

    /// The broker's end reaches the endpoint after the last byte the broker sent, and ends the
    /// relay.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_broker_end_reaches_the_endpoint_after_everything_it_sent() {
        let (mut endpoint, mut broker, task, relays) = relayed(Duration::from_secs(10)).await;
        let up = pattern(3 << 20, 3);
        broker.write_all(&up).await.unwrap();
        drop(broker);
        let got = tokio::task::spawn_blocking(move || {
            let mut got = Vec::new();
            endpoint.read_to_end(&mut got).unwrap();
            got
        })
        .await
        .unwrap();
        assert!(got == up, "all of it, then the end ({} bytes)", got.len());
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the relay ends with the broker")
            .unwrap();
        assert!(relays.has_room(0));
    }

    /// A connection that breaks (the endpoint resets it) reaches the broker as a failed read, not
    /// as an end, and ends the relay.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_connection_that_breaks_fails_the_broker_s_read() {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{setsockopt, LINGER, SOL_SOCKET, SO_LINGER};
        let (mut endpoint, mut broker, task, relays) = relayed(Duration::from_secs(10)).await;
        endpoint.write_all(b"part of an answer").unwrap();
        let mut b = [0u8; 4];
        let n = broker.read(&mut b).await.unwrap();
        assert!(n > 0);
        // A zero linger: the endpoint's close resets the connection.
        let linger = LINGER {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: plain FFI with a LINGER of the stated length, on a socket this test holds.
        let r = unsafe {
            setsockopt(
                endpoint.as_raw_socket() as usize,
                SOL_SOCKET,
                SO_LINGER,
                (&linger as *const LINGER).cast(),
                std::mem::size_of::<LINGER>() as i32,
            )
        };
        assert_eq!(r, 0);
        drop(endpoint);
        let mut rest = Vec::new();
        let e = tokio::time::timeout(Duration::from_secs(5), broker.read_to_end(&mut rest))
            .await
            .expect("the break reaches the broker")
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::ConnectionAborted);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the relay ends")
            .unwrap();
        assert!(relays.has_room(0));
    }

    /// A broker that stops reading stops the endpoint's sending: the relay reads no more than it
    /// can pass on, and nothing is lost when the broker reads again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_broker_that_stops_reading_stops_the_endpoint() {
        const AT_MOST: usize = 64 << 20;
        let (endpoint, mut broker, task, _relays) = relayed(Duration::from_secs(10)).await;
        endpoint.set_nonblocking(true).unwrap();
        let mut endpoint = endpoint;
        let sent = tokio::task::spawn_blocking(move || {
            let chunk = pattern(64 << 10, 4);
            let (mut sent, mut stuck) = (0usize, 0);
            while sent < AT_MOST && stuck < 20 {
                match endpoint.write(&chunk) {
                    Ok(n) => {
                        sent += n;
                        stuck = 0;
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        stuck += 1;
                        std::thread::sleep(std::time::Duration::from_millis(25));
                    }
                    Err(e) => panic!("{e}"),
                }
            }
            endpoint.set_nonblocking(false).unwrap();
            endpoint.shutdown(std::net::Shutdown::Write).unwrap();
            (sent, endpoint)
        });
        let (sent, _endpoint) = sent.await.unwrap();
        assert!(
            sent < AT_MOST,
            "the endpoint could send {sent} bytes to a broker that reads nothing"
        );
        eprintln!("relay: a broker reading nothing let the endpoint send {sent} bytes");
        let mut got = Vec::new();
        broker.read_to_end(&mut got).await.unwrap();
        assert_eq!(
            got.len(),
            sent,
            "every byte sent arrives once the broker reads"
        );
        drop(broker);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the relay ends")
            .unwrap();
    }

    /// A broker that does not read the end of a connection the endpoint closed has its pipe cut
    /// `drain_within` after the relay passed the end on: the relay ends and gives its place back,
    /// and the broker's read fails once it has what had already reached it. (The endpoint sends
    /// less than the pipe holds, so the relay reads to the endpoint's end; past that it waits for
    /// the broker, as above.)
    #[tokio::test(flavor = "multi_thread")]
    async fn a_broker_that_does_not_read_the_end_is_cut_after_the_drain_bound() {
        let drain = Duration::from_millis(300);
        let (mut endpoint, mut broker, task, relays) = relayed(drain).await;
        let sent = 48 << 10;
        endpoint.write_all(&pattern(sent, 5)).unwrap();
        drop(endpoint);
        let t = Instant::now();
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the relay ends at the drain bound")
            .unwrap();
        assert!(
            t.elapsed() >= drain - Duration::from_millis(50),
            "{:?}",
            t.elapsed()
        );
        assert!(relays.has_room(0));
        let mut got = Vec::new();
        let e = broker.read_to_end(&mut got).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::ConnectionAborted);
        assert!(
            got.len() < sent,
            "the rest went with the pipe ({} bytes)",
            got.len()
        );
    }

    /// An endpoint that ends only its sending side still reads what the broker sends after that,
    /// until the broker ends.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_endpoint_that_ends_its_side_still_gets_what_the_broker_sends() {
        let (mut endpoint, mut broker, task, relays) = relayed(Duration::from_secs(10)).await;
        endpoint.write_all(b"the answer").unwrap();
        endpoint.shutdown(std::net::Shutdown::Write).unwrap();
        let mut got = Vec::new();
        broker.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"the answer");
        let late = pattern(300 << 10, 6);
        broker.write_all(&late).await.unwrap();
        drop(broker);
        let read = tokio::task::spawn_blocking(move || {
            let mut b = Vec::new();
            endpoint.read_to_end(&mut b).unwrap();
            b
        })
        .await
        .unwrap();
        assert!(
            read == late,
            "the broker's bytes after the endpoint's end: {} of {}",
            read.len(),
            late.len()
        );
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the relay ends with the broker")
            .unwrap();
        assert!(relays.has_room(0));
    }

    /// A broker that sends its last bytes and closes while the endpoint is still sending (which it
    /// does not read): its bytes all reach the endpoint, then its end, though the pipe refuses the
    /// endpoint's next chunk before the relay has read the broker's last ones.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_broker_s_last_bytes_reach_the_endpoint_while_the_endpoint_sends() {
        let (endpoint, mut broker, task, relays) = relayed_in_memory(Duration::from_secs(10));
        let (mut endpoint_reads, mut endpoint_writes) = tokio::io::split(endpoint);
        let sending = tokio::spawn(async move {
            let chunk = pattern(64 << 10, 7);
            while endpoint_writes.write_all(&chunk).await.is_ok() {}
        });
        let last = pattern(512 << 10, 8);
        broker.write_all(&last).await.unwrap();
        drop(broker);
        let mut got = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(10),
            endpoint_reads.read_to_end(&mut got),
        )
        .await
        .expect("the broker's end in time")
        .unwrap();
        assert!(
            got == last,
            "the broker's last bytes: {} of {}",
            got.len(),
            last.len()
        );
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the relay ends with the broker")
            .unwrap();
        assert!(relays.has_room(0));
        tokio::time::timeout(Duration::from_secs(5), sending)
            .await
            .expect("the endpoint's sending fails once the relay has gone")
            .unwrap();
    }

    /// The byte budget: what it holds goes at once, the rest at its rate; payers that come
    /// together wait in turn, each for its own share and those before it.
    #[tokio::test(start_paused = true)]
    async fn the_byte_budget_holds_its_rate() {
        let b = ByteBudget::new(1000, 500);
        let t0 = Instant::now();
        b.pay(500).await;
        assert_eq!(t0.elapsed(), Duration::ZERO, "the burst");
        b.pay(1000).await;
        let one = t0.elapsed();
        assert!(
            one >= Duration::from_secs(1) && one < Duration::from_millis(1010),
            "{one:?}"
        );
        let t1 = Instant::now();
        let (x, y) = tokio::join!(
            async {
                b.pay(250).await;
                t1.elapsed()
            },
            async {
                b.pay(250).await;
                t1.elapsed()
            }
        );
        let (first, second) = (x.min(y), x.max(y));
        assert!(first >= Duration::from_millis(250), "{first:?}");
        assert!(second >= Duration::from_millis(500), "{second:?}");
        assert!(second < Duration::from_millis(520), "{second:?}");
        // Time not spent is saved up to the burst, not past it.
        tokio::time::sleep(Duration::from_secs(60)).await;
        let t2 = Instant::now();
        b.pay(500).await;
        assert_eq!(t2.elapsed(), Duration::ZERO);
        b.pay(100).await;
        assert!(
            t2.elapsed() >= Duration::from_millis(100),
            "{:?}",
            t2.elapsed()
        );
    }

    /// A relay copies no faster than its session's budget: past the burst, the endpoint's bytes
    /// reach the broker at the budget's rate, all of them.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_relay_copies_no_faster_than_its_budget() {
        let (mut endpoint, mut broker, task, _relays) =
            relayed_with(Duration::from_secs(10), ByteBudget::new(1 << 20, 64 << 10)).await;
        let sent = pattern(512 << 10, 9);
        let writer = std::thread::spawn({
            let sent = sent.clone();
            move || {
                endpoint.write_all(&sent).unwrap();
                endpoint.shutdown(std::net::Shutdown::Write).unwrap();
                endpoint
            }
        });
        let t = std::time::Instant::now();
        let mut got = Vec::new();
        broker.read_to_end(&mut got).await.unwrap();
        let took = t.elapsed();
        assert!(got == sent, "{} of {} bytes", got.len(), sent.len());
        // (512 KiB − 64 KiB) at 1 MiB/s, with a little room for the clock.
        assert!(
            took >= std::time::Duration::from_millis(400),
            "512 KiB in {took:?} at 1 MiB/s"
        );
        drop(broker);
        let _endpoint = writer.join().unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the relay ends")
            .unwrap();
    }

    #[test]
    fn the_bound_is_twice_the_concurrency_and_some() {
        assert_eq!(held_bound(8), 24);
        assert_eq!(held_bound(1), 10);
        assert_eq!(held_bound(1024), 2056);
        assert_eq!(held_bound(u32::MAX), 2 * u32::MAX as usize + HELD_SLACK);
    }

    /// Each endpoint has its bound and the session its total; a relay that ends gives its place
    /// back at once.
    #[test]
    fn relays_are_bounded_per_endpoint_and_in_all() {
        let relays = Relays::new(vec![2, 3], 4, unlimited());
        let a: Vec<Slot> = (0..2).map(|_| relays.reserve(0).expect("room")).collect();
        assert!(
            !relays.has_room(0) && relays.reserve(0).is_none(),
            "at its bound"
        );
        assert!(relays.has_room(1), "the other endpoint has its own");
        let b: Vec<Slot> = (0..2).map(|_| relays.reserve(1).expect("room")).collect();
        assert_eq!(relays.len(), 4);
        assert!(
            !relays.has_room(1) && relays.reserve(1).is_none(),
            "the session's total is reached before endpoint 1's bound"
        );
        drop(b);
        assert_eq!(relays.len(), 2);
        assert!(relays.has_room(1) && !relays.has_room(0));
        drop(a);
        assert!(relays.has_room(0));
        // An index the session does not have (none is ever asked for: the session checks the
        // index first) has no room.
        assert!(!relays.has_room(7) && relays.reserve(7).is_none());
    }

    /// Once the session has ended nothing has room, a relay started late is dropped at once (its
    /// place with it), and the relays still running are handed back to be shut down.
    #[tokio::test]
    async fn the_end_of_the_session_ends_every_relay() {
        let mut relays = Relays::new(vec![4], MAX_RELAYS, unlimited());
        let slot = relays.reserve(0).unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        relays.start(async move {
            let _slot = slot;
            // Runs until the session ends it.
            let _ = rx.await;
        });
        assert_eq!(relays.len(), 1);
        let mut running = relays.end();
        assert!(!relays.has_room(0) && relays.reserve(0).is_none());
        running.shutdown().await;
        assert_eq!(relays.len(), 0, "the shut down relay gave its place back");
        assert!(tx.is_closed(), "and was dropped");

        let mut relays = Relays::new(vec![4], MAX_RELAYS, unlimited());
        let slot = relays.reserve(0).unwrap();
        let _ = relays.end();
        relays.start(async move {
            let _slot = slot;
            std::future::pending::<()>().await;
        });
        assert_eq!(
            relays.len(),
            0,
            "a relay started after the end is dropped at once"
        );
    }
}
