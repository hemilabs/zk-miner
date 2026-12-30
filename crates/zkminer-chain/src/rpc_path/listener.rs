//! Who listens at an endpoint on this machine (Windows).
//!
//! An endpoint on loopback is answered by whatever process listens at its address and port. On
//! Windows a worker of this miner can be that process: a Low-integrity worker keeps the network,
//! so a guest that broke out of its executor can listen on a loopback port the node does not hold
//! (the node down, or ended: a Low process may end a program the operator runs as an ordinary
//! one). So can a process of any other account of the PC. Either then answers every request,
//! relaying the real chain where it likes and lying where it pays: that is the lying-endpoint limit
//! of SECURITY.md (the whole stake and the key's ETH), not an outage.
//!
//! So before each request to such an endpoint the miner reads the system's table of listening TCP
//! sockets (`GetExtendedTcpTable`, which needs no administrator), takes every socket a connection
//! to the endpoint can be given (Windows gives it to the most specific binding: those on its address
//! at its port, else its family's wildcard there; a dual-stack IPv6 socket is listed in the IPv4
//! table too) and judges the process that owns each one ([`judge`]). A wildcard socket beside one
//! on the address never gets the connection, so it cannot cut the miner off a working node:
//! - never two processes at once where the connection goes, whatever the list below says: one
//!   took the port beside the other (a socket option the first set allows that, as WSL's localhost
//!   relay does), and either may be given a connection;
//! - never one of this miner's workers (a process in a worker's job);
//! - never one below Medium integrity (the workers are Low, as are other programs' sandboxes);
//! - one of this account, of SYSTEM, LOCAL SERVICE or NETWORK SERVICE (a node run as a service),
//!   or of an account named in `[chain] rpc_listener_accounts` (`"*"`: any account);
//! - one whose token this account cannot read is judged as the account the service manager runs it
//!   as, when it is a running service's process: Windows shows a standard account no service's
//!   token (none of this PC's LocalSystem, LocalService or NetworkService listeners could be read
//!   from a Medium process), but it does show which service a process is and the account that
//!   service is configured to start as, which no other account can change without administrator
//!   rights. So a node run as a service of those three is trusted with no configuration, and one
//!   run as any other service account (`NT SERVICE\geth`, a user) when that account is named;
//! - one whose token this account cannot read and that is no service's only when that list names
//!   an account: Windows lets a standard account read no other account's processes, so the miner
//!   cannot tell the account named there from any other.
//!
//! Anything else gets nothing: the request fails as a transport error, so the endpoint counts as
//! unreachable (its answers are never read), and the refusal is paged (`PAGE:
//! RPC-LISTENER-UNTRUSTED`). Nothing listening at all is an ordinary outage: the request fails the
//! same way (so a process that binds the port just after a look cannot get it either), unpaged.
//!
//! What is left: a look is a moment before the connection is made, and a process that took the port
//! in between would get that connection (one request's: no connection is kept for the next, which
//! gets a look and a connection of its own, `super::client_builder`). It cannot take a port a running node holds alone (Windows
//! refuses a second bind of a held address whatever the second binder sets, unless the holder
//! itself set `SO_REUSEADDR`, as WSL2's localhost relay does: then both are seen and refused), so
//! it would have to end the node in that moment. Linux and macOS are not checked: Linux workers have no sockets,
//! macOS workers are not confined at all (SECURITY.md, "Known limits"), and there any account can
//! still listen at a loopback port the node does not hold.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use alloy::transports::{TransportError, TransportErrorKind, TransportFut};
use alloy_json_rpc::{RequestPacket, ResponsePacket};
use anyhow::Result;
use tower::{Layer, Service};

/// Medium integrity (`SECURITY_MANDATORY_MEDIUM_RID`): an ordinary program of the user's.
const MEDIUM_INTEGRITY: u32 = 0x2000;

/// How often the refusal of one listener is paged again while it lasts.
const REPAGE: Duration = Duration::from_secs(5 * 60);

/// A Windows security identifier in its binary form, as tokens hold it: revision, sub-authority
/// count, the 48-bit authority (big-endian), the sub-authorities (little-endian).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Sid(Vec<u8>);

impl Sid {
    /// The most sub-authorities a SID has.
    const MAX_SUB_AUTHORITIES: usize = 15;

    /// A SID in its string form (`S-1-5-18`).
    pub fn parse(text: &str) -> Option<Sid> {
        let rest = text
            .strip_prefix("S-")
            .or_else(|| text.strip_prefix("s-"))?;
        let mut parts = rest.split('-');
        if parts.next()? != "1" {
            return None;
        }
        let a = parts.next()?;
        let authority = match a.strip_prefix("0x").or_else(|| a.strip_prefix("0X")) {
            Some(hex) => u64::from_str_radix(hex, 16).ok()?,
            None => a.parse().ok()?,
        };
        if authority >> 48 != 0 {
            return None;
        }
        let subs: Vec<u32> = parts.map(|p| p.parse().ok()).collect::<Option<_>>()?;
        if subs.len() > Self::MAX_SUB_AUTHORITIES {
            return None;
        }
        let mut bytes = vec![1, subs.len() as u8];
        bytes.extend_from_slice(&authority.to_be_bytes()[2..]);
        for s in subs {
            bytes.extend_from_slice(&s.to_le_bytes());
        }
        Some(Sid(bytes))
    }

    /// The SID at the start of `bytes` (in a token's buffer), if a whole one is there.
    pub fn from_bytes(bytes: &[u8]) -> Option<Sid> {
        let (&revision, rest) = bytes.split_first()?;
        let count = usize::from(*rest.first()?);
        let len = 8 + 4 * count;
        (revision == 1 && count <= Self::MAX_SUB_AUTHORITIES && bytes.len() >= len)
            .then(|| Sid(bytes[..len].to_vec()))
    }

    /// The binary form.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn sub_authorities(&self) -> impl Iterator<Item = u32> + '_ {
        self.0[8..]
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
    }

    /// The last sub-authority: an integrity label's level (`S-1-16-<level>`).
    #[cfg_attr(not(windows), allow(dead_code))]
    fn last_sub_authority(&self) -> Option<u32> {
        self.sub_authorities().last()
    }
}

impl std::fmt::Display for Sid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut a = [0u8; 8];
        a[2..].copy_from_slice(&self.0[2..8]);
        let authority = u64::from_be_bytes(a);
        write!(f, "S-{}-", self.0[0])?;
        if authority >> 32 == 0 {
            write!(f, "{authority}")?;
        } else {
            write!(f, "0x{authority:012X}")?;
        }
        for s in self.sub_authorities() {
            write!(f, "-{s}")?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for Sid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self}")
    }
}

/// SYSTEM, LOCAL SERVICE or NETWORK SERVICE, the accounts a node run as a Windows service usually
/// has: its name.
fn service_account(sid: &Sid) -> Option<&'static str> {
    match sid.to_string().as_str() {
        "S-1-5-18" => Some("SYSTEM"),
        "S-1-5-19" => Some("LOCAL SERVICE"),
        "S-1-5-20" => Some("NETWORK SERVICE"),
        _ => None,
    }
}

/// An integrity level by its name.
fn level_name(level: u32) -> String {
    match level {
        0 => "Untrusted".into(),
        0x1000 => "Low".into(),
        0x2000 => "Medium".into(),
        0x2100 => "Medium Plus".into(),
        0x3000 => "High".into(),
        0x4000 => "System".into(),
        0x5000 => "Protected".into(),
        l => format!("{l:#x}"),
    }
}

/// `[chain] rpc_listener_accounts`, read: who besides this account and the service accounts may
/// answer at an endpoint on this machine (see the module docs).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListenerPolicy {
    /// The accounts named.
    accounts: Vec<Sid>,
    /// `"*"` was named: any account.
    any_account: bool,
}

impl ListenerPolicy {
    /// The policy `names` give (account names as Windows writes them, SIDs, or `"*"`). A name that
    /// is no account of this PC is an error, so that a typo cannot leave the node refused. Read on
    /// Windows only ([`ListenerGuard::for_url`]).
    pub fn from_names(names: &[String]) -> Result<Self> {
        let mut policy = ListenerPolicy::default();
        for name in names {
            let name = name.trim();
            if name == "*" {
                policy.any_account = true;
            } else if let Some(sid) = Sid::parse(name) {
                policy.accounts.push(sid);
            } else if name.is_empty() {
                anyhow::bail!("[chain] rpc_listener_accounts holds an empty name");
            } else {
                policy.accounts.push(account_sid(name)?);
            }
        }
        Ok(policy)
    }

    /// Whether an account is named: a listener whose account cannot be read is then trusted.
    fn names_any(&self) -> bool {
        self.any_account || !self.accounts.is_empty()
    }
}

/// The SID of the account Windows names `name`.
fn account_sid(name: &str) -> Result<Sid> {
    #[cfg(windows)]
    {
        sys::account_sid(name).map_err(|e| {
            anyhow::anyhow!(
                "[chain] rpc_listener_accounts: {name:?} is not an account of this PC ({e}). \
                 Write it as Windows names it (NT SERVICE\\geth, MYPC\\node) or as a SID"
            )
        })
    }
    #[cfg(not(windows))]
    {
        anyhow::bail!(
            "[chain] rpc_listener_accounts: {name:?}: account names are read on Windows only"
        )
    }
}

/// One process listening where a connection to the endpoint can go, as the miner could see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    pub pid: u32,
    /// The address it listens on: the endpoint's own, or its family's wildcard, at its port.
    pub local: SocketAddr,
    /// One of this miner's workers: a process in a worker's job.
    pub worker: bool,
    /// Its account and integrity level, when this account may read its token.
    pub token: Option<(Sid, u32)>,
    /// When its token cannot be read: the running service whose process it is, and the account the
    /// service manager starts that service as (Windows shows a standard account both, where it does
    /// not show a service's token). A Low process or a worker is never one.
    pub service: Option<(String, Sid)>,
}

/// Why a [`Listener`] is not trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Untrusted {
    /// One of this miner's workers.
    Worker,
    /// Below Medium integrity (its level).
    LowIntegrity(u32),
    /// Another account's, not named in `rpc_listener_accounts`.
    OtherAccount(Sid),
    /// Its account cannot be read from this one, and `rpc_listener_accounts` names none.
    Unidentified,
    /// Another process (this pid) listens at the same address and port: one took it beside the
    /// other (a socket option the first set allows that, as WSL's localhost relay does), so either
    /// may be given a connection.
    Shared(u32),
}

/// Whether `l` may answer the requests of a miner running as `me`, under `policy`.
pub fn judge(l: &Listener, me: &Sid, policy: &ListenerPolicy) -> Result<(), Untrusted> {
    if l.worker {
        return Err(Untrusted::Worker);
    }
    let account = |sid: &Sid| {
        if sid == me
            || policy.any_account
            || service_account(sid).is_some()
            || policy.accounts.contains(sid)
        {
            Ok(())
        } else {
            Err(Untrusted::OtherAccount(sid.clone()))
        }
    };
    match (&l.token, &l.service) {
        (Some((_, level)), _) if *level < MEDIUM_INTEGRITY => Err(Untrusted::LowIntegrity(*level)),
        (Some((sid, _)), _) => account(sid),
        // The service manager names its account: judged as that account, as a token would be.
        (None, Some((_, sid))) => account(sid),
        (None, None) if policy.names_any() => Ok(()),
        (None, None) => Err(Untrusted::Unidentified),
    }
}

/// The SID of the account a service runs as, from its configured start name (`account`) as the
/// service manager gives it: none or `LocalSystem` is SYSTEM; `.\name` a local account; any other
/// name as Windows names it, through `lookup`. `None` when that is no account of this PC.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn service_start_sid(account: &str, lookup: impl Fn(&str) -> Option<Sid>) -> Option<Sid> {
    let account = account.trim();
    if account.is_empty() || account.eq_ignore_ascii_case("LocalSystem") {
        return Sid::parse("S-1-5-18");
    }
    lookup(account.strip_prefix(".\\").unwrap_or(account))
}

/// The address connections to `url` go to when it is on this machine: its loopback literal (an
/// IPv4-mapped one as IPv4), or 127.0.0.1 for `localhost` (`super::localhost_pin`), at its port.
/// `None` for an endpoint elsewhere.
pub fn loopback_target(url: &str) -> Option<SocketAddr> {
    if !zkminer_config::rpc_on_loopback(url) {
        return None;
    }
    let u = zkminer_netguard::Url::parse(url).ok()?;
    let port = u.port_or_known_default()?;
    let host = u.host_str()?;
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let ip = match bare.parse::<IpAddr>() {
        Ok(IpAddr::V6(a)) => a.to_ipv4_mapped().map_or(IpAddr::V6(a), IpAddr::V4),
        Ok(a) => a,
        // `localhost`, the one name `rpc_on_loopback` admits.
        Err(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
    };
    Some(SocketAddr::new(ip, port))
}

/// Of the listening sockets `listening` (local address, owning pid), those a connection to `target`
/// can be given: Windows gives it to the most specific binding, so the sockets on `target`'s own
/// address at its port when there is one (every one of them), else its family's wildcard at the
/// port. A row of the other family never: an IPv6 socket that takes IPv4 connections (dual-stack)
/// is listed in the IPv4 table too, and one that does not cannot take them. A wildcard beside a
/// socket on the address gets nothing, so it is not judged.
pub fn reaching(target: SocketAddr, listening: &[(SocketAddr, u32)]) -> Vec<(SocketAddr, u32)> {
    let at_port = |(local, _): &&(SocketAddr, u32)| {
        local.port() == target.port() && local.is_ipv4() == target.is_ipv4()
    };
    let exact: Vec<_> = listening
        .iter()
        .filter(at_port)
        .filter(|(local, _)| local.ip() == target.ip())
        .copied()
        .collect();
    if !exact.is_empty() {
        return exact;
    }
    listening
        .iter()
        .filter(at_port)
        .filter(|(local, _)| local.ip().is_unspecified())
        .copied()
        .collect()
}

/// A port as the socket tables hold it: in network order, in the word's first two bytes.
#[cfg_attr(not(windows), allow(dead_code))]
fn port_of(word: u32) -> u16 {
    let b = word.to_ne_bytes();
    u16::from_be_bytes([b[0], b[1]])
}

/// The sockets of an IPv4 `TCP_TABLE_OWNER_PID_LISTENER` table as the system writes it, in 32-bit
/// words: the row count, then six words a row (state, local address, local port, remote address,
/// remote port, owning pid; addresses and ports in network order). A row past the end is not read.
#[cfg_attr(not(windows), allow(dead_code))]
fn rows_v4(table: &[u32]) -> Vec<(SocketAddr, u32)> {
    let Some((&n, rows)) = table.split_first() else {
        return Vec::new();
    };
    rows.chunks_exact(6)
        .take(n as usize)
        .map(|r| {
            let ip = Ipv4Addr::from(r[1].to_ne_bytes());
            (SocketAddr::new(IpAddr::V4(ip), port_of(r[2])), r[5])
        })
        .collect()
}

/// The same for IPv6: fourteen words a row (local address in four, its scope, local port, remote
/// address in four, its scope, remote port, state, owning pid).
#[cfg_attr(not(windows), allow(dead_code))]
fn rows_v6(table: &[u32]) -> Vec<(SocketAddr, u32)> {
    let Some((&n, rows)) = table.split_first() else {
        return Vec::new();
    };
    rows.chunks_exact(14)
        .take(n as usize)
        .map(|r| {
            let mut b = [0u8; 16];
            for (i, w) in r[..4].iter().enumerate() {
                b[4 * i..4 * i + 4].copy_from_slice(&w.to_ne_bytes());
            }
            (
                SocketAddr::new(IpAddr::V6(Ipv6Addr::from(b)), port_of(r[5])),
                r[13],
            )
        })
        .collect()
}

static WORKER_PIDS: OnceLock<fn() -> Vec<u32>> = OnceLock::new();

/// Lets the check tell this miner's workers: `source` lists the pids of every process in a worker's
/// job now. Set once, by `zkminer run`, before a worker starts; commands that start no worker have
/// none to tell.
pub fn set_worker_pids(source: fn() -> Vec<u32>) {
    let _ = WORKER_PIDS.set(source);
}

#[cfg_attr(not(windows), allow(dead_code))]
fn worker_pids() -> Vec<u32> {
    WORKER_PIDS.get().map(|f| f()).unwrap_or_default()
}

/// How long a look waits for a connection to an endpoint where no socket is listed.
#[cfg_attr(not(windows), allow(dead_code))]
const UNSEEN_PROBE: Duration = Duration::from_millis(300);

/// `look`, made [`Look::Unseen`] when it found nothing listening but `accepted` (a connection to
/// the endpoint, closed at once) says something answers there.
#[cfg_attr(not(windows), allow(dead_code))]
fn unseen(look: Look, accepted: impl FnOnce() -> bool) -> Look {
    match look {
        Look::Nobody { .. } if accepted() => Look::Unseen,
        other => other,
    }
}

/// What a look at who listens where the endpoint's connections go found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Look {
    /// Every process a connection can reach is trusted (there is at least one).
    Trusted(Vec<Listener>),
    /// Nothing listens there. `v6`: for an endpoint named `localhost`, something listens on IPv6
    /// loopback (or its wildcard) at the port.
    Nobody { v6: bool },
    /// No socket is listed there, yet a connection to it is accepted: something Windows lists no
    /// listener for answers, as a WSL2 distro or container in mirrored networking mode does (it
    /// reserves the port in the host's network service, not with a socket). Its owner cannot be
    /// known, so it is refused, and paged with what to change.
    Unseen,
    /// A process a connection can reach is not trusted.
    Untrusted(Listener, Untrusted),
    /// The system's socket table could not be read (why).
    Unread(String),
}

/// The check of who listens at an endpoint on this machine, made before every request to it (see
/// the module docs).
pub struct ListenerGuard {
    /// The endpoint in the config (`[chain] rpc_url`): what messages name, never its URL (which may
    /// carry a provider key).
    what: &'static str,
    target: SocketAddr,
    /// The URL names `localhost`.
    localhost: bool,
    policy: ListenerPolicy,
    /// The miner's own account.
    me: Sid,
    /// The last refusal paged: when, what it refused, and its text.
    paged: Mutex<Option<(Instant, String, String)>>,
}

impl ListenerGuard {
    /// The guard for `url` (`what` names it in messages), under `names` (`[chain]
    /// rpc_listener_accounts`): `None` for an endpoint that is not on this machine, and off
    /// Windows. An account name that is none of this PC's is an error.
    pub fn for_url(what: &'static str, url: &str, names: &[String]) -> Result<Option<Arc<Self>>> {
        let Some(target) = loopback_target(url) else {
            return Ok(None);
        };
        #[cfg(windows)]
        {
            let policy = ListenerPolicy::from_names(names)?;
            let me = sys::own_sid()
                .map_err(|e| anyhow::anyhow!("could not read this process's account: {e}"))?;
            Ok(Some(Arc::new(Self::new(
                what,
                target,
                super::localhost_pin(url).is_some(),
                policy,
                me,
            ))))
        }
        #[cfg(not(windows))]
        {
            let _ = (what, target, names);
            Ok(None)
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    fn new(
        what: &'static str,
        target: SocketAddr,
        localhost: bool,
        policy: ListenerPolicy,
        me: Sid,
    ) -> Self {
        Self {
            what,
            target,
            localhost,
            policy,
            me,
            paged: Mutex::new(None),
        }
    }

    /// The address connections to the endpoint go to.
    pub fn target(&self) -> SocketAddr {
        self.target
    }

    /// Who listens where a connection to the endpoint would go now, judged.
    pub fn look(&self) -> Look {
        #[cfg(windows)]
        {
            let service_of = |pid| {
                let (name, account) = sys::service_of(pid)?;
                let sid = service_start_sid(&account, |a| sys::account_sid(a).ok())?;
                Some((name, sid))
            };
            let look = self.look_with(sys::listening(), &worker_pids(), sys::token_of, service_of);
            unseen(look, || {
                std::net::TcpStream::connect_timeout(&self.target, UNSEEN_PROBE).is_ok()
            })
        }
        #[cfg(not(windows))]
        {
            // Never built off Windows (`for_url`).
            Look::Nobody { v6: false }
        }
    }

    /// [`Self::look`] on what was read: the listening sockets, the workers' pids, the token of a pid
    /// as `token_of` reads it, and the running service whose process a pid is, with its account, as
    /// `service_of` reads it from the service manager.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn look_with(
        &self,
        listening: std::io::Result<Vec<(SocketAddr, u32)>>,
        workers: &[u32],
        token_of: impl Fn(u32) -> Option<(Sid, u32)>,
        service_of: impl Fn(u32) -> Option<(String, Sid)>,
    ) -> Look {
        let listening = match listening {
            Ok(l) => l,
            Err(e) => return Look::Unread(e.to_string()),
        };
        let reach = reaching(self.target, &listening);
        if reach.is_empty() {
            let v6 = self.localhost
                && listening.iter().any(|(a, _)| {
                    a.port() == self.target.port()
                        && matches!(a.ip(), IpAddr::V6(l) if l.is_loopback() || l.is_unspecified())
                });
            return Look::Nobody { v6 };
        }
        // Two processes where the connection goes: either may get it, so neither is trusted,
        // whatever the list says (a squatter beside a node that let its port be shared).
        if let Some(&(local, other)) = reach.iter().find(|(_, pid)| *pid != reach[0].1) {
            let (_, pid) = reach[0];
            let l = Listener {
                pid,
                local,
                worker: workers.contains(&pid),
                token: None,
                service: None,
            };
            return Look::Untrusted(l, Untrusted::Shared(other));
        }
        let mut trusted = Vec::with_capacity(reach.len());
        for (local, pid) in reach {
            let worker = workers.contains(&pid);
            let l = Listener {
                pid,
                local,
                worker,
                token: if worker { None } else { token_of(pid) },
                service: None,
            };
            // Asked only of a listener whose token cannot be read, and never of a worker.
            let l = Listener {
                service: if l.worker || l.token.is_some() {
                    None
                } else {
                    service_of(pid)
                },
                ..l
            };
            match judge(&l, &self.me, &self.policy) {
                Ok(()) => trusted.push(l),
                Err(why) => return Look::Untrusted(l, why),
            }
        }
        Look::Trusted(trusted)
    }

    /// Ok when a request may go to the endpoint now; otherwise why not, and nothing is sent. A
    /// refusal is paged, again when what it refuses changes and every [`REPAGE`] while it lasts.
    pub fn check(&self) -> std::result::Result<(), String> {
        self.decide(self.look())
    }

    fn decide(&self, look: Look) -> std::result::Result<(), String> {
        let mut paged = self.paged.lock().unwrap_or_else(|p| p.into_inner());
        let key = match &look {
            Look::Trusted(listeners) => {
                if paged.take().is_some() {
                    tracing::warn!(
                        "RPC listener trusted again: {}",
                        self.describe(&Look::Trusted(listeners.clone()))
                    );
                }
                return Ok(());
            }
            Look::Nobody { .. } => return Err(self.describe(&look)),
            Look::Untrusted(l, why) => format!("{}/{why:?}", l.pid),
            Look::Unseen => "unseen".to_string(),
            Look::Unread(_) => "unread".to_string(),
        };
        let now = Instant::now();
        match &*paged {
            Some((at, k, text)) if *k == key && now.duration_since(*at) < REPAGE => {
                Err(text.clone())
            }
            _ => {
                let text = self.describe(&look);
                let code = if look == Look::Unseen {
                    "RPC-LISTENER-UNSEEN"
                } else {
                    "RPC-LISTENER-UNTRUSTED"
                };
                tracing::error!("PAGE: {code} — {text}");
                *paged = Some((now, key, text.clone()));
                Err(text)
            }
        }
    }

    /// What `look` means for the endpoint, in the operator's terms.
    pub fn describe(&self, look: &Look) -> String {
        let (what, target) = (self.what, self.target);
        match look {
            Look::Trusted(listeners) => {
                let who: Vec<String> = listeners.iter().map(|l| self.who(l)).collect();
                format!("{target} ({what}): {}", who.join("; "))
            }
            Look::Nobody { v6: false } => format!("nothing listens at {target} ({what})"),
            Look::Nobody { v6: true } => format!(
                "nothing listens at {target} ({what}); a process listens on [::1] at port {port}, \
                 but the miner connects to localhost as 127.0.0.1: if that is your node, write \
                 http://[::1]:{port} in {what}",
                port = target.port()
            ),
            Look::Untrusted(l, why) => format!(
                "the process listening at {} (pid {}), where the miner's requests to {what} \
                 ({target}) go, is {}: nothing is sent to it, and the endpoint counts as \
                 unreachable while it listens there. {}",
                l.local,
                l.pid,
                self.why(l, why),
                advice(why, what)
            ),
            Look::Unseen => format!(
                "something answers at {target} ({what}) that Windows lists no listener for, so who \
                 it is cannot be known and nothing is sent there. A WSL2 distro or container in \
                 mirrored networking mode does this. Switch it to NAT networking \
                 (`networkingMode=nat` under [wsl2] in %USERPROFILE%\\.wslconfig, then `wsl \
                 --shutdown`): its localhost relay then listens in Windows as the account that \
                 runs WSL, which the miner can judge; or set {what} to the distro's own address \
                 in NAT mode (`hostname -I` in it), which the miner reaches as another host. {HELD}"
            ),
            Look::Unread(e) => format!(
                "the system's table of listening sockets could not be read ({e}), so who listens \
                 at {target} ({what}) is not known: nothing is sent there until it can be read"
            ),
        }
    }

    /// A trusted listener, as the doctor and the "trusted again" line name it.
    fn who(&self, l: &Listener) -> String {
        match &l.token {
            Some((sid, level)) => {
                let account = if *sid == self.me {
                    "this account".to_string()
                } else if let Some(name) = service_account(sid) {
                    name.to_string()
                } else {
                    account_label(sid)
                };
                format!(
                    "pid {} on {}, {account}, {} integrity",
                    l.pid,
                    l.local,
                    level_name(*level)
                )
            }
            None => match &l.service {
                Some((name, sid)) => format!(
                    "pid {} on {}, the service {name} run as {} (as the service manager starts \
                     it)",
                    l.pid,
                    l.local,
                    service_account(sid)
                        .map(str::to_string)
                        .unwrap_or_else(|| account_label(sid))
                ),
                None => format!(
                    "pid {} on {}, an account this one cannot read (trusted because [chain] \
                     rpc_listener_accounts names an account)",
                    l.pid, l.local
                ),
            },
        }
    }

    fn why(&self, l: &Listener, why: &Untrusted) -> String {
        match why {
            Untrusted::Worker => "one of this miner's workers (a process in a worker's job)".into(),
            Untrusted::LowIntegrity(level) => format!(
                "a process at {} integrity, as the miner's workers and other programs' sandboxes \
                 are",
                level_name(*level)
            ),
            Untrusted::OtherAccount(sid) => match (&l.token, &l.service) {
                (None, Some((name, _))) => format!(
                    "the service {name}, which the service manager runs as another account ({})",
                    account_label(sid)
                ),
                _ => format!("a process of another account ({})", account_label(sid)),
            },
            Untrusted::Shared(other) => format!(
                "one of two processes listening at the same address and port (the other is pid \
                 {other}): one took the port beside the other, so either may be given a connection"
            ),
            Untrusted::Unidentified => "a process whose account this one cannot read: another \
                                        account's, a service's, or one that keeps its token from \
                                        this account"
                .into(),
        }
    }
}

/// What the operator can do about a refusal.
fn advice(why: &Untrusted, what: &str) -> String {
    match why {
        Untrusted::Worker | Untrusted::LowIntegrity(_) => {
            "A worker whose guest broke out of its executor can listen on a loopback port your \
             node does not hold, and can end a node run as an ordinary program: see that your \
             node runs, then restart the miner (which ends its workers). README: \"A node on this \
             machine\""
                .to_string()
        }
        Untrusted::Shared(_) => format!(
            "Whatever [chain] rpc_listener_accounts says: stop the process that is not your node \
             (or restart the node so that it holds the port alone), and the miner sends to {what} \
             again. A node that lets its port be shared (WSL's localhost relay does) leaves it to \
             whoever binds beside it. {HELD}"
        ),
        Untrusted::OtherAccount(sid) => format!(
            "If that is your node, add `{}` to the config and restart the miner, or run the node \
             as this account (README: \"A node on this machine\"); otherwise another account of \
             this PC is answering for {what}. {HELD}",
            config_line(&account_entry(sid))
        ),
        Untrusted::Unidentified => format!(
            "If that is your node, add `{}` with the account it runs as (as Windows writes it, \
             MYPC\\name) and restart the miner, or run the node as this account (README: \"A node \
             on this machine\"); `'*'` there trusts any account, and any listener this account \
             cannot read. Otherwise another account of this PC is answering for {what}. {HELD}",
            config_line("<its account>")
        ),
    }
}

/// What a refusal of the operator's own node costs while it lasts.
const HELD: &str = "While it lasts, no lock is proven, fulfilled or released: a lock held at its \
                    cutoff is slashed in full, so fix it before the earliest one";

/// The config line that names `entry` in `[chain] rpc_listener_accounts`.
fn config_line(entry: &str) -> String {
    format!("rpc_listener_accounts = ['{entry}'] under [chain]")
}

/// How `sid` is written in that list: its account name where Windows knows it (and a TOML literal
/// string can hold it), else the SID.
fn account_entry(sid: &Sid) -> String {
    #[cfg(windows)]
    if let Some(name) = sys::account_name(sid).filter(|n| !n.contains('\'') && !n.is_empty()) {
        return name;
    }
    sid.to_string()
}

/// `DOMAIN\name (SID)`, or the SID alone where Windows does not know it.
fn account_label(sid: &Sid) -> String {
    #[cfg(windows)]
    if let Some(name) = sys::account_name(sid) {
        return format!("{name}, {sid}");
    }
    sid.to_string()
}

/// `zkminer doctor`'s line on who listens at the endpoint `url` (`what` names it): `None` for an
/// endpoint not on this machine.
pub enum DoctorLine {
    /// Requests would go out: who listens.
    Pass(String),
    /// Not checked on this OS.
    Info(String),
    /// Requests would be refused: why.
    Fail(String),
}

/// See [`DoctorLine`]. `names` is `[chain] rpc_listener_accounts`.
pub fn doctor_line(what: &'static str, url: &str, names: &[String]) -> Option<DoctorLine> {
    loopback_target(url)?;
    if !cfg!(windows) {
        return Some(DoctorLine::Info(format!(
            "{what} is on this machine; who listens there is checked on Windows only. Here any \
             account of this host can listen at its port while your node does not: start the node \
             before the miner"
        )));
    }
    let guard = match ListenerGuard::for_url(what, url, names) {
        Ok(Some(guard)) => guard,
        Ok(None) => return None,
        Err(e) => return Some(DoctorLine::Fail(format!("{e:#}"))),
    };
    let look = guard.look();
    let text = guard.describe(&look);
    Some(match look {
        Look::Trusted(_) => DoctorLine::Pass(text),
        _ => DoctorLine::Fail(text),
    })
}

/// tower [`Layer`] over the alloy transport: every request passes [`ListenerGuard::check`] first,
/// and one it refuses fails as a transport error without being sent.
#[derive(Clone, Default)]
pub struct ListenerGuardLayer {
    guard: Option<Arc<ListenerGuard>>,
}

impl ListenerGuardLayer {
    /// `None`: no check (an endpoint elsewhere, or not Windows).
    pub fn new(guard: Option<Arc<ListenerGuard>>) -> Self {
        Self { guard }
    }
}

impl<S> Layer<S> for ListenerGuardLayer {
    type Service = ListenerGuardService<S>;
    fn layer(&self, inner: S) -> Self::Service {
        ListenerGuardService {
            inner,
            guard: self.guard.clone(),
        }
    }
}

/// See [`ListenerGuardLayer`].
#[derive(Clone)]
pub struct ListenerGuardService<S> {
    inner: S,
    guard: Option<Arc<ListenerGuard>>,
}

impl<S> Service<RequestPacket> for ListenerGuardService<S>
where
    S: Service<
        RequestPacket,
        Response = ResponsePacket,
        Error = TransportError,
        Future = TransportFut<'static>,
    >,
{
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: RequestPacket) -> Self::Future {
        if let Some(why) = self.guard.as_ref().and_then(|g| g.check().err()) {
            let err = TransportErrorKind::custom_str(&why);
            return Box::pin(async move { Err(err) });
        }
        self.inner.call(req)
    }
}

#[cfg(windows)]
mod sys {
    use super::{rows_v4, rows_v6, Sid};
    use std::ffi::c_void;
    use std::io;
    use std::net::SocketAddr;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TCP_TABLE_OWNER_PID_LISTENER: i32 = 3;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER: i32 = 1;
    const TOKEN_INTEGRITY_LEVEL: i32 = 25;

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            table: *mut c_void,
            size: *mut u32,
            order: i32,
            family: u32,
            class: i32,
            reserved: u32,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn GetCurrentProcess() -> *mut c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
        fn GetTokenInformation(
            token: *mut c_void,
            class: i32,
            info: *mut c_void,
            length: u32,
            returned: *mut u32,
        ) -> i32;
        fn LookupAccountNameW(
            system: *const u16,
            name: *const u16,
            sid: *mut c_void,
            sid_size: *mut u32,
            domain: *mut u16,
            domain_size: *mut u32,
            sid_use: *mut i32,
        ) -> i32;
        fn LookupAccountSidW(
            system: *const u16,
            sid: *const c_void,
            name: *mut u16,
            name_size: *mut u32,
            domain: *mut u16,
            domain_size: *mut u32,
            sid_use: *mut i32,
        ) -> i32;
    }

    /// One family's table of listening TCP sockets, in 32-bit words.
    fn table(family: u32) -> io::Result<Vec<u32>> {
        let mut buf: Vec<u32> = Vec::new();
        let mut size = 0u32;
        // The table can grow between the size query and the read: ask again, a few times.
        for _ in 0..8 {
            let ptr = if buf.is_empty() {
                std::ptr::null_mut()
            } else {
                buf.as_mut_ptr().cast()
            };
            // SAFETY: the buffer and its size in bytes are this call's own.
            match unsafe {
                GetExtendedTcpTable(ptr, &mut size, 0, family, TCP_TABLE_OWNER_PID_LISTENER, 0)
            } {
                0 => return Ok(buf),
                ERROR_INSUFFICIENT_BUFFER => {
                    // Room for some rows more than asked, in case it grows meanwhile.
                    buf = vec![0u32; (size as usize).div_ceil(4) + 64];
                    size = (buf.len() * 4) as u32;
                }
                e => return Err(io::Error::from_raw_os_error(e as i32)),
            }
        }
        Err(io::Error::other("the socket table kept growing"))
    }

    /// Every listening TCP socket of the host, IPv4 and IPv6: its local address and owning pid.
    pub(super) fn listening() -> io::Result<Vec<(SocketAddr, u32)>> {
        let mut out = rows_v4(&table(AF_INET)?);
        out.extend(rows_v6(&table(AF_INET6)?));
        Ok(out)
    }

    fn process_token(process: *mut c_void) -> Option<OwnedHandle> {
        let mut token = std::ptr::null_mut();
        // SAFETY: a valid process handle (or this process's pseudo-handle); `token` is written on
        // success, and owned from here.
        (unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } != 0)
            .then(|| unsafe { OwnedHandle::from_raw_handle(token) })
    }

    /// `class` of `token`'s information, in a buffer aligned for the pointers it holds.
    fn token_info(token: &OwnedHandle, class: i32) -> Option<Vec<u64>> {
        let mut need = 0u32;
        // SAFETY: a size query: no buffer, `need` is written.
        unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                class,
                std::ptr::null_mut(),
                0,
                &mut need,
            )
        };
        if need < std::mem::size_of::<usize>() as u32 || need > 64 * 1024 {
            return None;
        }
        let mut buf = vec![0u64; (need as usize).div_ceil(8)];
        let len = (buf.len() * 8) as u32;
        // SAFETY: a buffer of `len` bytes, owned here.
        let ok = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                class,
                buf.as_mut_ptr().cast(),
                len,
                &mut need,
            )
        };
        (ok != 0).then_some(buf)
    }

    /// The SID a TOKEN_USER or TOKEN_MANDATORY_LABEL in `buf` points to (a SID_AND_ATTRIBUTES comes
    /// first, its SID inside the same buffer).
    fn sid_in(buf: &[u64]) -> Option<Sid> {
        // SAFETY: the buffer's own bytes, as bytes.
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), buf.len() * 8) };
        // SAFETY: `token_info` returns at least a pointer's worth, aligned for it.
        let ptr = unsafe { buf.as_ptr().cast::<usize>().read() };
        let offset = ptr.checked_sub(buf.as_ptr() as usize)?;
        Sid::from_bytes(bytes.get(offset..)?)
    }

    /// Process `pid`'s account and integrity level, when this account may read its token.
    pub(super) fn token_of(pid: u32) -> Option<(Sid, u32)> {
        // SAFETY: plain call; the handle is owned at once.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return None;
        }
        // SAFETY: a handle this call opened.
        let process = unsafe { OwnedHandle::from_raw_handle(h) };
        let token = process_token(process.as_raw_handle())?;
        let user = sid_in(&token_info(&token, TOKEN_USER)?)?;
        let level = sid_in(&token_info(&token, TOKEN_INTEGRITY_LEVEL)?)?.last_sub_authority()?;
        Some((user, level))
    }

    const SC_MANAGER_CONNECT: u32 = 0x0001;
    const SC_MANAGER_ENUMERATE_SERVICE: u32 = 0x0004;
    const SERVICE_QUERY_CONFIG: u32 = 0x0001;
    const SC_ENUM_PROCESS_INFO: i32 = 0;
    const SERVICE_WIN32: u32 = 0x30;
    const SERVICE_ACTIVE: u32 = 0x1;
    const ERROR_MORE_DATA: u32 = 234;

    #[repr(C)]
    struct ServiceStatusProcess {
        service_type: u32,
        current_state: u32,
        controls_accepted: u32,
        win32_exit_code: u32,
        service_specific_exit_code: u32,
        check_point: u32,
        wait_hint: u32,
        process_id: u32,
        service_flags: u32,
    }

    #[repr(C)]
    struct EnumServiceStatusProcess {
        service_name: *const u16,
        display_name: *const u16,
        status: ServiceStatusProcess,
    }

    #[repr(C)]
    struct QueryServiceConfig {
        service_type: u32,
        start_type: u32,
        error_control: u32,
        binary_path_name: *const u16,
        load_order_group: *const u16,
        tag_id: u32,
        dependencies: *const u16,
        service_start_name: *const u16,
        display_name: *const u16,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> *mut c_void;
        fn OpenServiceW(manager: *mut c_void, name: *const u16, access: u32) -> *mut c_void;
        fn CloseServiceHandle(handle: *mut c_void) -> i32;
        fn EnumServicesStatusExW(
            manager: *mut c_void,
            level: i32,
            service_type: u32,
            state: u32,
            services: *mut u8,
            size: u32,
            needed: *mut u32,
            returned: *mut u32,
            resume: *mut u32,
            group: *const u16,
        ) -> i32;
        fn QueryServiceConfigW(
            service: *mut c_void,
            config: *mut c_void,
            size: u32,
            needed: *mut u32,
        ) -> i32;
    }

    /// A service manager or service handle, closed on drop.
    struct ScHandle(*mut c_void);

    impl Drop for ScHandle {
        fn drop(&mut self) {
            // SAFETY: a handle this module opened, closed once.
            unsafe { CloseServiceHandle(self.0) };
        }
    }

    /// The text at `p`, a NUL-terminated wide string inside a buffer Windows filled (bounded).
    fn wide_at(p: *const u16) -> Option<String> {
        if p.is_null() {
            return None;
        }
        let mut len = 0usize;
        // SAFETY: Windows wrote a NUL-terminated string there; at most 1024 units are read.
        while len < 1024 && unsafe { *p.add(len) } != 0 {
            len += 1;
        }
        // SAFETY: the `len` units just read.
        Some(String::from_utf16_lossy(unsafe {
            std::slice::from_raw_parts(p, len)
        }))
    }

    /// The running Win32 service whose process is `pid`, and the account the service manager
    /// starts it as (`lpServiceStartName`): `None` when `pid` is no running service's process, or
    /// the manager cannot say. A standard account may ask both (`SC_MANAGER_ENUMERATE_SERVICE`,
    /// `SERVICE_QUERY_CONFIG`), where it may not read the service's own token.
    pub(super) fn service_of(pid: u32) -> Option<(String, String)> {
        // SAFETY: plain call; the handle is owned at once.
        let manager = unsafe {
            OpenSCManagerW(
                std::ptr::null(),
                std::ptr::null(),
                SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
            )
        };
        if manager.is_null() {
            return None;
        }
        let manager = ScHandle(manager);
        let name = service_name_of(&manager, pid)?;
        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // SAFETY: a NUL-terminated name; the handle is owned at once.
        let service = unsafe { OpenServiceW(manager.0, wide.as_ptr(), SERVICE_QUERY_CONFIG) };
        if service.is_null() {
            return None;
        }
        let service = ScHandle(service);
        let mut need = 0u32;
        // SAFETY: a size query: no buffer, `need` written.
        unsafe { QueryServiceConfigW(service.0, std::ptr::null_mut(), 0, &mut need) };
        if need == 0 || need > 64 * 1024 {
            return None;
        }
        let mut buf = vec![0u64; (need as usize).div_ceil(8)];
        let size = (buf.len() * 8) as u32;
        // SAFETY: a buffer of `size` bytes, aligned for the structure, owned here.
        if unsafe { QueryServiceConfigW(service.0, buf.as_mut_ptr().cast(), size, &mut need) } == 0
        {
            return None;
        }
        // SAFETY: Windows wrote the structure at the buffer's start; its strings point inside it.
        let config = unsafe { &*buf.as_ptr().cast::<QueryServiceConfig>() };
        // No start name is LocalSystem, as the service manager reads it.
        let account = wide_at(config.service_start_name).unwrap_or_default();
        Some((name, account))
    }

    /// The name of a running Win32 service whose process is `pid` (one of a shared process's).
    fn service_name_of(manager: &ScHandle, pid: u32) -> Option<String> {
        let mut resume = 0u32;
        let mut buf: Vec<u64> = vec![0; 8 * 1024];
        // A few rounds: the list may need more room, or come in parts (`resume`).
        for _ in 0..16 {
            let (mut need, mut returned) = (0u32, 0u32);
            let size = (buf.len() * 8) as u32;
            // SAFETY: a buffer of `size` bytes, aligned for the entries, owned here.
            let ok = unsafe {
                EnumServicesStatusExW(
                    manager.0,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32,
                    SERVICE_ACTIVE,
                    buf.as_mut_ptr().cast(),
                    size,
                    &mut need,
                    &mut returned,
                    &mut resume,
                    std::ptr::null(),
                )
            };
            let more = ok == 0
                && io::Error::last_os_error().raw_os_error() == Some(ERROR_MORE_DATA as i32);
            if ok == 0 && !more {
                return None;
            }
            let entries = (returned as usize)
                .min(buf.len() * 8 / std::mem::size_of::<EnumServiceStatusProcess>());
            // SAFETY: Windows wrote `returned` entries at the buffer's start.
            let list = unsafe {
                std::slice::from_raw_parts(buf.as_ptr().cast::<EnumServiceStatusProcess>(), entries)
            };
            if let Some(e) = list.iter().find(|e| e.status.process_id == pid) {
                return wide_at(e.service_name);
            }
            if !more {
                return None;
            }
            if returned == 0 {
                // Not one entry fitted: room for what it asked, within bounds.
                if need as usize > 4 * 1024 * 1024 {
                    return None;
                }
                buf = vec![0; (need as usize).div_ceil(8) + 64];
            }
        }
        None
    }

    /// This process's account.
    pub(super) fn own_sid() -> io::Result<Sid> {
        // SAFETY: this process's pseudo-handle, which needs no closing.
        let token =
            process_token(unsafe { GetCurrentProcess() }).ok_or_else(io::Error::last_os_error)?;
        token_info(&token, TOKEN_USER)
            .and_then(|b| sid_in(&b))
            .ok_or_else(|| io::Error::other("this process's token names no account"))
    }

    /// `sid` in a buffer aligned as Windows expects a SID.
    fn aligned(sid: &Sid) -> Vec<u32> {
        let bytes = sid.as_bytes();
        let mut out = vec![0u32; bytes.len().div_ceil(4)];
        for (i, b) in bytes.iter().enumerate() {
            out[i / 4] |= u32::from(*b) << (8 * (i % 4));
        }
        out
    }

    /// The SID of the account Windows names `name` (`NT SERVICE\geth`, `MYPC\node`, `SYSTEM`).
    pub(super) fn account_sid(name: &str) -> io::Result<Sid> {
        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let (mut sid_size, mut domain_size, mut sid_use) = (0u32, 0u32, 0i32);
        // SAFETY: a size query: no buffers, the sizes written.
        unsafe {
            LookupAccountNameW(
                std::ptr::null(),
                wide.as_ptr(),
                std::ptr::null_mut(),
                &mut sid_size,
                std::ptr::null_mut(),
                &mut domain_size,
                &mut sid_use,
            )
        };
        if sid_size == 0 || sid_size > 256 || domain_size > 1024 {
            return Err(io::Error::last_os_error());
        }
        let mut sid = vec![0u32; (sid_size as usize).div_ceil(4)];
        let mut domain = vec![0u16; domain_size.max(1) as usize];
        // SAFETY: buffers of the sizes passed, owned here.
        let ok = unsafe {
            LookupAccountNameW(
                std::ptr::null(),
                wide.as_ptr(),
                sid.as_mut_ptr().cast(),
                &mut sid_size,
                domain.as_mut_ptr(),
                &mut domain_size,
                &mut sid_use,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the buffer's own bytes.
        let bytes = unsafe { std::slice::from_raw_parts(sid.as_ptr().cast::<u8>(), sid.len() * 4) };
        Sid::from_bytes(bytes).ok_or_else(|| io::Error::other("Windows gave a malformed SID"))
    }

    /// `DOMAIN\name` for `sid`, when Windows knows it.
    pub(super) fn account_name(sid: &Sid) -> Option<String> {
        let sid = aligned(sid);
        let (mut name_size, mut domain_size, mut sid_use) = (0u32, 0u32, 0i32);
        // SAFETY: a size query on a valid SID: no buffers, the sizes written.
        unsafe {
            LookupAccountSidW(
                std::ptr::null(),
                sid.as_ptr().cast(),
                std::ptr::null_mut(),
                &mut name_size,
                std::ptr::null_mut(),
                &mut domain_size,
                &mut sid_use,
            )
        };
        if name_size == 0 || name_size > 1024 || domain_size > 1024 {
            return None;
        }
        let mut name = vec![0u16; name_size as usize];
        let mut domain = vec![0u16; domain_size.max(1) as usize];
        // SAFETY: buffers of the sizes passed, owned here.
        let ok = unsafe {
            LookupAccountSidW(
                std::ptr::null(),
                sid.as_ptr().cast(),
                name.as_mut_ptr(),
                &mut name_size,
                domain.as_mut_ptr(),
                &mut domain_size,
                &mut sid_use,
            )
        };
        if ok == 0 {
            return None;
        }
        let name = String::from_utf16_lossy(name.get(..name_size as usize)?);
        let domain = String::from_utf16_lossy(domain.get(..domain_size as usize)?);
        Some(if domain.is_empty() {
            name
        } else {
            format!("{domain}\\{name}")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(s: &str) -> Sid {
        Sid::parse(s).unwrap()
    }

    const ME: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    const OTHER: &str = "S-1-5-21-1111111111-2222222222-3333333333-1002";

    fn listener(pid: u32, token: Option<(&str, u32)>) -> Listener {
        Listener {
            pid,
            local: "127.0.0.1:8545".parse().unwrap(),
            worker: false,
            token: token.map(|(s, l)| (sid(s), l)),
            service: None,
        }
    }

    fn guard(target: &str, localhost: bool, policy: ListenerPolicy) -> ListenerGuard {
        ListenerGuard::new(
            "[chain] rpc_url",
            target.parse().unwrap(),
            localhost,
            policy,
            sid(ME),
        )
    }

    #[test]
    fn sids_read_and_print_as_windows_writes_them() {
        for s in [
            "S-1-5-18",
            "S-1-16-4096",
            ME,
            "S-1-15-2-1",
            "S-1-0x123456789ABC-1",
            "S-1-5",
        ] {
            assert_eq!(sid(s).to_string(), s, "{s}");
        }
        let system = sid("S-1-5-18");
        assert_eq!(system.as_bytes(), [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
        assert_eq!(Sid::from_bytes(system.as_bytes()), Some(system.clone()));
        // A whole SID is read from the start of a longer buffer, never past a short one.
        let mut longer = system.as_bytes().to_vec();
        longer.extend_from_slice(&[9, 9, 9]);
        assert_eq!(Sid::from_bytes(&longer), Some(system));
        assert_eq!(
            Sid::from_bytes(&[1, 2, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]),
            None
        );
        assert_eq!(Sid::from_bytes(&[2, 0, 0, 0, 0, 0, 0, 5]), None);
        assert_eq!(sid("S-1-16-4096").last_sub_authority(), Some(0x1000));
        for bad in [
            "",
            "S-2-5-18",
            "S-1-",
            "S-1-5-",
            "S-1-5-x",
            "S-1-281474976710656-1",
            "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16",
            "NT SERVICE\\geth",
        ] {
            assert_eq!(Sid::parse(bad), None, "{bad}");
        }
    }

    /// The rules of the module docs, one by one.
    #[test]
    fn a_listener_is_trusted_only_as_the_rules_say() {
        let me = sid(ME);
        let none = ListenerPolicy::default();
        let medium = |s| listener(10, Some((s, 0x2000)));
        // This account, the service accounts, at Medium or above.
        assert_eq!(judge(&medium(ME), &me, &none), Ok(()));
        assert_eq!(judge(&listener(10, Some((ME, 0x3000))), &me, &none), Ok(()));
        for service in ["S-1-5-18", "S-1-5-19", "S-1-5-20"] {
            assert_eq!(
                judge(&listener(10, Some((service, 0x4000))), &me, &none),
                Ok(())
            );
        }
        // Low integrity: never, whatever the account and the list.
        let any = ListenerPolicy::from_names(&["*".into()]).unwrap();
        for policy in [&none, &any] {
            assert_eq!(
                judge(&listener(10, Some((ME, 0x1000))), &me, policy),
                Err(Untrusted::LowIntegrity(0x1000))
            );
            assert_eq!(
                judge(&listener(10, Some(("S-1-5-18", 0))), &me, policy),
                Err(Untrusted::LowIntegrity(0))
            );
        }
        // A worker: never, even with its token unread and an account named.
        let mut worker = medium(ME);
        worker.worker = true;
        assert_eq!(judge(&worker, &me, &any), Err(Untrusted::Worker));
        worker.token = None;
        assert_eq!(judge(&worker, &me, &any), Err(Untrusted::Worker));
        // Another account: refused unless named, or `*`.
        assert_eq!(
            judge(&medium(OTHER), &me, &none),
            Err(Untrusted::OtherAccount(sid(OTHER)))
        );
        let named = ListenerPolicy::from_names(&[OTHER.into()]).unwrap();
        assert_eq!(judge(&medium(OTHER), &me, &named), Ok(()));
        assert_eq!(judge(&medium(OTHER), &me, &any), Ok(()));
        let third = ListenerPolicy::from_names(&["S-1-5-21-1-2-3-500".into()]).unwrap();
        assert_eq!(
            judge(&medium(OTHER), &me, &third),
            Err(Untrusted::OtherAccount(sid(OTHER)))
        );
        // A token this account cannot read: refused unless an account is named.
        let unread = listener(10, None);
        assert_eq!(judge(&unread, &me, &none), Err(Untrusted::Unidentified));
        assert_eq!(judge(&unread, &me, &named), Ok(()));
        assert_eq!(judge(&unread, &me, &any), Ok(()));
    }

    /// A listener whose token cannot be read but which the service manager names as a running
    /// service's process is judged as the account that service runs as: SYSTEM, LOCAL SERVICE and
    /// NETWORK SERVICE with no configuration (a node run as a service), any other account only
    /// when named. Its token, when readable, still decides.
    #[test]
    fn a_service_is_judged_as_the_account_the_service_manager_runs_it_as() {
        let me = sid(ME);
        let none = ListenerPolicy::default();
        let any = ListenerPolicy::from_names(&["*".into()]).unwrap();
        let virtual_account = "S-1-5-80-1-2-3-4-5";
        let service = |account: &str| Listener {
            service: Some(("geth".into(), sid(account))),
            ..listener(10, None)
        };
        for account in ["S-1-5-18", "S-1-5-19", "S-1-5-20", ME] {
            assert_eq!(judge(&service(account), &me, &none), Ok(()), "{account}");
        }
        for account in [virtual_account, OTHER] {
            assert_eq!(
                judge(&service(account), &me, &none),
                Err(Untrusted::OtherAccount(sid(account)))
            );
            let named = ListenerPolicy::from_names(&[account.into()]).unwrap();
            assert_eq!(judge(&service(account), &me, &named), Ok(()));
            assert_eq!(judge(&service(account), &me, &any), Ok(()));
        }
        // An account named that is not the one the service runs as: the service's account
        // decides, where an unread listener with no service would pass.
        let third = ListenerPolicy::from_names(&["S-1-5-21-1-2-3-500".into()]).unwrap();
        assert_eq!(
            judge(&service(OTHER), &me, &third),
            Err(Untrusted::OtherAccount(sid(OTHER)))
        );
        assert_eq!(judge(&listener(10, None), &me, &third), Ok(()));
        // A worker never, whatever the service manager says; a readable Low token never.
        let mut worker = service("S-1-5-18");
        worker.worker = true;
        assert_eq!(judge(&worker, &me, &any), Err(Untrusted::Worker));
        let low = Listener {
            token: Some((sid(ME), 0x1000)),
            ..service("S-1-5-18")
        };
        assert_eq!(judge(&low, &me, &any), Err(Untrusted::LowIntegrity(0x1000)));
    }

    /// The service manager's start names: none or LocalSystem is SYSTEM, `.\name` the local
    /// account `name`, anything else as Windows names it.
    #[test]
    fn a_services_start_name_is_read_as_the_service_manager_writes_it() {
        let asked = std::cell::RefCell::new(Vec::new());
        let lookup = |name: &str| {
            asked.borrow_mut().push(name.to_string());
            (name != "nobody").then(|| sid(OTHER))
        };
        for system in ["", "LocalSystem", " localsystem "] {
            assert_eq!(service_start_sid(system, lookup), Some(sid("S-1-5-18")));
        }
        assert!(asked.borrow().is_empty());
        assert_eq!(service_start_sid(".\\node", lookup), Some(sid(OTHER)));
        assert_eq!(
            service_start_sid("NT AUTHORITY\\LocalService", lookup),
            Some(sid(OTHER))
        );
        assert_eq!(service_start_sid("nobody", lookup), None);
        assert_eq!(
            *asked.borrow(),
            ["node", "NT AUTHORITY\\LocalService", "nobody"]
        );
    }

    /// The service manager is asked about a listener only when its token cannot be read, and
    /// never about a worker.
    #[test]
    fn a_look_asks_the_service_manager_only_about_an_unread_listener() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let g = guard("127.0.0.1:8545", false, ListenerPolicy::default());
        let asked = std::cell::RefCell::new(Vec::new());
        let service_of = |pid| {
            asked.borrow_mut().push(pid);
            Some(("node".to_string(), sid("S-1-5-18")))
        };
        let token_of = |pid| (pid == 1).then(|| (sid(ME), 0x2000));
        // A readable token: the service manager is not asked.
        let readable = Ok(vec![(a("127.0.0.1:8545"), 1)]);
        match g.look_with(readable, &[], token_of, service_of) {
            Look::Trusted(l) => assert_eq!(l[0].service, None),
            other => panic!("{other:?}"),
        }
        assert!(asked.borrow().is_empty());
        // An unread one: asked, and judged as the service's account.
        let unread = Ok(vec![(a("0.0.0.0:8545"), 2)]);
        match g.look_with(unread, &[], token_of, service_of) {
            Look::Trusted(l) => {
                assert_eq!(l[0].service, Some(("node".into(), sid("S-1-5-18"))))
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(*asked.borrow(), [2]);
        asked.borrow_mut().clear();
        let one = Ok(vec![(a("127.0.0.1:8545"), 7)]);
        assert!(matches!(
            g.look_with(one, &[7], token_of, service_of),
            Look::Untrusted(_, Untrusted::Worker)
        ));
        assert!(asked.borrow().is_empty());
    }

    /// A refusal of what may be the operator's own node gives the line to add, and says what it
    /// costs a held lock meanwhile.
    #[test]
    fn a_refused_account_gets_the_config_line_to_add() {
        let g = guard("127.0.0.1:8545", false, ListenerPolicy::default());
        let other = Listener {
            service: Some(("geth".into(), sid(OTHER))),
            ..listener(10, None)
        };
        let text = g.describe(&Look::Untrusted(other, Untrusted::OtherAccount(sid(OTHER))));
        assert!(text.contains("the service geth"), "{text}");
        assert!(text.contains("rpc_listener_accounts = ['"), "{text}");
        assert!(text.contains("slashed in full"), "{text}");
        let unread = g.describe(&Look::Untrusted(
            listener(11, None),
            Untrusted::Unidentified,
        ));
        assert!(
            unread.contains("rpc_listener_accounts = ['<its account>']") && unread.contains("'*'"),
            "{unread}"
        );
        assert!(unread.contains("slashed in full"), "{unread}");
        // A worker's refusal is no configuration matter.
        let worker = Listener {
            worker: true,
            ..listener(12, None)
        };
        let w = g.describe(&Look::Untrusted(worker, Untrusted::Worker));
        assert!(!w.contains("rpc_listener_accounts ="), "{w}");
    }

    #[test]
    fn the_policy_takes_sids_and_a_star_and_refuses_an_empty_name() {
        let p = ListenerPolicy::from_names(&[" S-1-5-18 ".into(), "*".into()]).unwrap();
        assert_eq!(p.accounts, [sid("S-1-5-18")]);
        assert!(p.any_account);
        assert!(ListenerPolicy::from_names(&["  ".into()]).is_err());
        assert_eq!(
            ListenerPolicy::from_names(&[]).unwrap(),
            ListenerPolicy::default()
        );
    }

    #[test]
    fn the_target_is_the_address_connections_go_to() {
        let t = |url: &str| loopback_target(url).map(|a| a.to_string());
        assert_eq!(
            t("http://127.0.0.1:8545").as_deref(),
            Some("127.0.0.1:8545")
        );
        assert_eq!(
            t("http://localhost:8545/rpc").as_deref(),
            Some("127.0.0.1:8545")
        );
        assert_eq!(t("http://LOCALHOST.").as_deref(), Some("127.0.0.1:80"));
        assert_eq!(t("http://[::1]:8545").as_deref(), Some("[::1]:8545"));
        assert_eq!(t("https://127.9.9.9").as_deref(), Some("127.9.9.9:443"));
        assert_eq!(
            t("http://[::ffff:127.0.0.1]:8545").as_deref(),
            Some("127.0.0.1:8545")
        );
        for url in [
            "https://rpc.example.org/v1/KEY",
            "http://10.0.0.5:8545",
            "http://0.0.0.0:8545",
            "not a url",
        ] {
            assert_eq!(t(url), None, "{url}");
        }
    }

    #[test]
    fn a_connection_reaches_its_address_and_the_wildcards_at_its_port() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let listening = [
            (a("127.0.0.1:8545"), 1),
            (a("0.0.0.0:8545"), 2),
            (a("[::]:8545"), 3),
            (a("[::1]:8545"), 4),
            (a("127.0.0.2:8545"), 5),
            (a("127.0.0.1:8546"), 6),
            (a("[::ffff:127.0.0.1]:8545"), 7),
            (a("192.168.1.2:8545"), 8),
        ];
        let pids = |target: &str| -> Vec<u32> {
            reaching(a(target), &listening)
                .into_iter()
                .map(|(_, p)| p)
                .collect()
        };
        // A socket on the address itself takes the connection (Windows gives it to the most
        // specific binding): a wildcard of either family beside it never does.
        assert_eq!(pids("127.0.0.1:8545"), [1]);
        assert_eq!(pids("[::1]:8545"), [4]);
        assert_eq!(pids("127.0.0.2:8545"), [5]);
        assert_eq!(pids("127.0.0.1:9999"), Vec::<u32>::new());
        // With none there, the family's wildcard does: an IPv4 one for an IPv4 target (a
        // dual-stack `[::]` socket is listed there too), never an IPv6 row; and the reverse.
        let wildcards = [
            (a("0.0.0.0:8545"), 2),
            (a("[::]:8545"), 3),
            (a("[::ffff:127.0.0.1]:8545"), 7),
        ];
        let pids_of = |target: &str| -> Vec<u32> {
            reaching(a(target), &wildcards)
                .into_iter()
                .map(|(_, p)| p)
                .collect()
        };
        assert_eq!(pids_of("127.0.0.1:8545"), [2]);
        assert_eq!(pids_of("[::1]:8545"), [3]);
        assert_eq!(
            reaching(a("127.0.0.1:8545"), &[(a("[::]:8545"), 3)]),
            Vec::new()
        );
    }

    /// Rows as `GetExtendedTcpTable` writes them: addresses and ports in network order.
    #[test]
    fn socket_tables_are_read_as_the_system_writes_them() {
        let word = |b: [u8; 4]| u32::from_ne_bytes(b);
        let port = |p: u16| {
            let b = p.to_be_bytes();
            word([b[0], b[1], 0, 0])
        };
        // Two IPv4 rows (the count says three: the missing one is not read).
        let v4 = [
            3,
            2,
            word([127, 0, 0, 1]),
            port(8545),
            0,
            0,
            4242,
            2,
            word([0, 0, 0, 0]),
            port(30303),
            0,
            0,
            7,
        ];
        assert_eq!(
            rows_v4(&v4),
            [
                ("127.0.0.1:8545".parse().unwrap(), 4242),
                ("0.0.0.0:30303".parse().unwrap(), 7)
            ]
        );
        let mut v6 = vec![1];
        let loopback = Ipv6Addr::LOCALHOST.octets();
        for c in loopback.chunks_exact(4) {
            v6.push(word([c[0], c[1], c[2], c[3]]));
        }
        v6.extend([0, port(8545), 0, 0, 0, 0, 0, 0, 2, 99]);
        assert_eq!(rows_v6(&v6), [("[::1]:8545".parse().unwrap(), 99)]);
        assert!(rows_v4(&[]).is_empty() && rows_v6(&[5]).is_empty());
    }

    #[test]
    fn a_look_judges_every_listener_a_connection_can_reach() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let g = guard("127.0.0.1:8545", false, ListenerPolicy::default());
        let me = |_| Some((sid(ME), 0x2000));
        let no_service = |_| None;
        // The node on the address, and Low wildcards of both families beside it, which never
        // get the connection: the node alone is judged.
        let low = |pid| Some((sid(ME), if pid == 1 { 0x2000 } else { 0x1000 }));
        let beside = || {
            Ok(vec![
                (a("127.0.0.1:8545"), 1),
                (a("[::]:8545"), 2),
                (a("0.0.0.0:8545"), 3),
            ])
        };
        match g.look_with(beside(), &[], low, no_service) {
            Look::Trusted(l) => assert_eq!(l.iter().map(|l| l.pid).collect::<Vec<_>>(), [1]),
            other => panic!("{other:?}"),
        }
        // A Low wildcard with nothing on the address gets the connection: refused.
        let wildcard_only = Ok(vec![(a("0.0.0.0:8545"), 3), (a("[::]:8545"), 2)]);
        assert!(matches!(
            g.look_with(wildcard_only, &[], low, no_service),
            Look::Untrusted(l, Untrusted::LowIntegrity(0x1000)) if l.pid == 3
        ));
        // A worker's, whatever its token says.
        let one = || Ok(vec![(a("127.0.0.1:8545"), 1)]);
        assert!(matches!(
            g.look_with(one(), &[7, 1], me, no_service),
            Look::Untrusted(l, Untrusted::Worker) if l.pid == 1
        ));
        // Nothing at the address (a listener elsewhere does not count).
        let elsewhere = Ok(vec![(a("127.0.0.1:8546"), 1), (a("[::1]:8545"), 2)]);
        assert_eq!(
            g.look_with(elsewhere, &[], me, no_service),
            Look::Nobody { v6: false }
        );
        // For `localhost`, a listener on [::1] at the port is named.
        let lh = guard("127.0.0.1:8545", true, ListenerPolicy::default());
        let v6_only = Ok(vec![(a("[::1]:8545"), 2)]);
        let look = lh.look_with(v6_only, &[], me, no_service);
        assert_eq!(look, Look::Nobody { v6: true });
        assert!(lh.describe(&look).contains("http://[::1]:8545"));
        // An unreadable table: not known, so not trusted.
        let unread = Err(std::io::Error::other("no table"));
        assert!(matches!(
            g.look_with(unread, &[], me, no_service),
            Look::Unread(_)
        ));
    }

    /// Nothing listed, yet a connection is accepted (WSL2's mirrored networking): refused, paged
    /// on its own, with what to change; a port that accepts nothing stays an outage.
    #[test]
    fn something_answering_where_nothing_is_listed_is_named() {
        assert_eq!(unseen(Look::Nobody { v6: false }, || true), Look::Unseen);
        assert_eq!(
            unseen(Look::Nobody { v6: false }, || false),
            Look::Nobody { v6: false }
        );
        // Asked only when nothing is listed.
        let trusted = Look::Trusted(vec![listener(1, Some((ME, 0x2000)))]);
        assert_eq!(
            unseen(trusted.clone(), || panic!("asked beside a listed socket")),
            trusted
        );
        let any = ListenerPolicy::from_names(&["*".into()]).unwrap();
        let g = guard("127.0.0.1:8545", false, any);
        let text = g.describe(&Look::Unseen);
        assert!(
            text.contains("mirrored") && text.contains("networkingMode=nat"),
            "{text}"
        );
        assert!(text.contains("slashed in full"), "{text}");
        // Refused whatever the list says; the text is kept while it lasts.
        let first = g.decide(Look::Unseen).unwrap_err();
        assert_eq!(g.decide(Look::Unseen).unwrap_err(), first);
    }

    /// Two processes at the same address and port: refused whatever the list says, for either may
    /// be given a connection (a squatter beside a node that let its port be shared).
    #[test]
    fn two_processes_at_the_endpoints_address_are_refused() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let any = ListenerPolicy::from_names(&["*".into()]).unwrap();
        let g = guard("127.0.0.1:8545", false, any);
        let me = |_| Some((sid(ME), 0x2000));
        let unread = |_| None;
        let no_service = |_| None;
        let two = || Ok(vec![(a("127.0.0.1:8545"), 1), (a("127.0.0.1:8545"), 2)]);
        for look in [
            g.look_with(two(), &[], me, no_service),
            g.look_with(two(), &[], unread, no_service),
        ] {
            match &look {
                Look::Untrusted(l, Untrusted::Shared(other)) => {
                    assert_ne!(l.pid, *other);
                    let text = g.describe(&look);
                    assert!(text.contains("same address and port"), "{text}");
                    assert!(!text.contains("rpc_listener_accounts ="), "{text}");
                }
                other => panic!("{other:?}"),
            }
        }
        // One process with two sockets there is one listener.
        let same = Ok(vec![(a("127.0.0.1:8545"), 1), (a("127.0.0.1:8545"), 1)]);
        assert!(matches!(
            g.look_with(same, &[], me, no_service),
            Look::Trusted(_)
        ));
        // Two at the IPv4 wildcard, with none on the address: the same.
        let wild = Ok(vec![(a("0.0.0.0:8545"), 1), (a("0.0.0.0:8545"), 2)]);
        assert!(matches!(
            g.look_with(wild, &[], me, no_service),
            Look::Untrusted(_, Untrusted::Shared(_))
        ));
    }

    /// A refusal is paged once while it lasts and names what it refused; the request fails each
    /// time; a trusted listener is let through and said to be trusted again.
    #[test]
    fn refusals_fail_every_request_and_say_why() {
        let g = guard("127.0.0.1:8545", false, ListenerPolicy::default());
        let low = Listener {
            token: Some((sid(ME), 0x1000)),
            ..listener(4242, None)
        };
        let refused = Look::Untrusted(low.clone(), Untrusted::LowIntegrity(0x1000));
        let first = g.decide(refused.clone()).unwrap_err();
        assert!(
            first.contains("pid 4242") && first.contains("Low integrity"),
            "{first}"
        );
        assert!(first.contains("nothing is sent to it"), "{first}");
        assert!(!first.contains("http://"), "no URL: {first}");
        assert_eq!(
            g.decide(refused).unwrap_err(),
            first,
            "the same text, not paged again"
        );
        assert!(g.paged.lock().unwrap().is_some());
        let other = Look::Untrusted(
            listener(77, Some((OTHER, 0x2000))),
            Untrusted::OtherAccount(sid(OTHER)),
        );
        let text = g.decide(other).unwrap_err();
        assert!(
            text.contains("another account") && text.contains(OTHER),
            "{text}"
        );
        assert!(text.contains("rpc_listener_accounts"), "{text}");
        let unread = g.decide(Look::Unread("x".into())).unwrap_err();
        assert!(unread.contains("could not be read"), "{unread}");
        // Nothing listening: an ordinary outage, refused without a page.
        assert!(g.decide(Look::Nobody { v6: false }).is_err());
        let node = listener(1, Some((ME, 0x2000)));
        assert_eq!(g.decide(Look::Trusted(vec![node.clone()])), Ok(()));
        assert!(g.paged.lock().unwrap().is_none());
        assert!(g
            .describe(&Look::Trusted(vec![node]))
            .contains("this account"));
    }
}

/// The check against real processes: a throwaway child of this test, lowered to Low integrity as a
/// worker is, listening on IPv6 loopback, and this process itself (Medium, this account).
#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::ffi::c_void;
    use std::io::{BufRead, BufReader};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    /// Set in the child's environment: [`low_listener_child`] then listens.
    const CHILD_ENV: &str = "ZKMINER_TEST_RPC_LOW_LISTENER";
    /// The address the child binds (`[::1]:0` when unset).
    const CHILD_BIND_ENV: &str = "ZKMINER_TEST_RPC_LOW_LISTENER_BIND";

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

    /// Resumes the threads of `pid` (this test's own child: the snapshot is read for it alone).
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

    /// Run as the child by the test below (a no-op otherwise): listens on IPv6 loopback, says its
    /// port, and answers `eth_chainId` as the configured chain's node would, until its stdin
    /// closes.
    #[test]
    fn low_listener_child() {
        use std::io::{Read, Write};
        if std::env::var_os(CHILD_ENV).is_none() {
            return;
        }
        let bind = std::env::var(CHILD_BIND_ENV).unwrap_or_else(|_| "[::1]:0".into());
        let listener = std::net::TcpListener::bind(bind.as_str()).unwrap();
        println!("\nLISTENING {}", listener.local_addr().unwrap().port());
        std::thread::spawn(|| {
            let _ = std::io::stdin().read(&mut [0u8; 1]);
            std::process::exit(0);
        });
        for mut conn in listener.incoming().map_while(Result::ok) {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let body_at = loop {
                match conn.read(&mut chunk) {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
                if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                    let len: usize = head
                        .split("content-length:")
                        .nth(1)
                        .and_then(|s| s.split("\r\n").next())
                        .and_then(|s| s.trim().parse().ok())
                        .unwrap_or(0);
                    if buf.len() >= end + 4 + len {
                        break Some((end + 4, len));
                    }
                }
            };
            let Some((at, len)) = body_at else { continue };
            let req: serde_json::Value =
                serde_json::from_slice(&buf[at..at + len]).unwrap_or_default();
            let body = serde_json::json!({"jsonrpc": "2.0", "id": req["id"], "result": "0xb56c7"})
                .to_string();
            let _ = write!(
                conn,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
        }
    }

    /// [`low_listener_child`] started at Low integrity, bound to `bind`: the child, and the port it
    /// listens on (`None` if it did not).
    fn low_child(bind: &str) -> (std::process::Child, Option<u16>) {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "rpc_path::listener::windows_tests::low_listener_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, "1")
            .env(CHILD_BIND_ENV, bind)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            // Suspended (lowered before it runs), no window.
            .creation_flags(0x0000_0004 | 0x0800_0000)
            .spawn()
            .unwrap();
        lower_to_low(child.as_raw_handle());
        resume(child.id());
        // The harness prints the test's name before it runs, on the same line.
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Some((_, p)) = line.split_once("LISTENING ") {
                    let _ = tx.send(p.trim().parse::<u16>().ok());
                    return;
                }
            }
            let _ = tx.send(None);
        });
        let port = rx
            .recv_timeout(std::time::Duration::from_secs(60))
            .ok()
            .flatten();
        (child, port)
    }

    /// Low wildcard listeners of both families beside a node on `127.0.0.1:P` never get its
    /// connections (Windows gives them to the most specific binding): the node is judged alone and
    /// trusted, and it is the one that answers.
    #[test]
    fn low_wildcards_beside_the_node_do_not_cut_it_off() {
        let node = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = node.local_addr().unwrap().port();
        let mut children = Vec::new();
        for bind in [format!("[::]:{port}"), format!("0.0.0.0:{port}")] {
            let (child, listening) = low_child(&bind);
            children.push(child);
            assert_eq!(
                listening,
                Some(port),
                "the Low child did not listen on {bind}"
            );
        }
        let url = format!("http://127.0.0.1:{port}");
        let guard = ListenerGuard::for_url("[chain] rpc_url", &url, &[])
            .unwrap()
            .unwrap();
        let look = guard.look();
        // A connection made now reaches the node, not a child.
        node.set_nonblocking(false).unwrap();
        let client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (accepted, _) = node.accept().unwrap();
        assert_eq!(accepted.peer_addr().unwrap(), client.local_addr().unwrap());
        for mut c in children {
            let _ = c.kill();
            let _ = c.wait();
        }
        match look {
            Look::Trusted(ls) => {
                assert!(ls.iter().all(|l| l.pid == std::process::id()), "{ls:?}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// A Low-integrity process listening at the endpoint gets no request: the guard refuses it, and
    /// so do both RPC clients, before sending anything.
    #[tokio::test]
    async fn a_low_integrity_listener_is_refused_by_both_clients() {
        let (mut child, port) = low_child("[::1]:0");
        let result = async {
            let port = port.ok_or("the child did not listen")?;
            let url = format!("http://[::1]:{port}");
            // Unchecked, it answers as the node would: what the miner's clients read before.
            let answer: serde_json::Value = reqwest::Client::builder()
                .no_proxy()
                .build()
                .map_err(|e| e.to_string())?
                .post(&url)
                .json(&serde_json::json!({"jsonrpc": "2.0", "id": 7, "method": "eth_chainId"}))
                .send()
                .await
                .map_err(|e| format!("the child did not answer: {e}"))?
                .json()
                .await
                .map_err(|e| format!("the child's answer: {e}"))?;
            if answer["result"] != "0xb56c7" {
                return Err(format!("the child answered {answer}"));
            }
            let guard = ListenerGuard::for_url("[chain] rpc_url", &url, &[])
                .map_err(|e| e.to_string())?
                .ok_or("no guard for a loopback endpoint")?;
            match guard.look() {
                Look::Untrusted(l, Untrusted::LowIntegrity(0x1000)) if l.pid == child.id() => {}
                other => return Err(format!("not refused as Low: {other:?}")),
            }
            // Naming every account does not let a Low process through.
            let guard = ListenerGuard::for_url("[chain] rpc_url", &url, &["*".to_string()])
                .unwrap()
                .unwrap();
            if guard.check().is_ok() {
                return Err("let through with \"*\"".to_string());
            }
            // The chain client's first request is refused before it is sent.
            let mut config = zkminer_config::ZkMinerConfig::default();
            config.chain.rpc_url = url.clone();
            config.chain.chain_id = 743111;
            let a = |b: u8| format!("{:#x}", alloy::primitives::Address::repeat_byte(b));
            config.contracts.hemi_prove = a(0xcc);
            config.contracts.hemi_prove_staking = a(0xbb);
            config.contracts.hemi_prove_registry = a(0xdd);
            config.contracts.hemi_token = a(0xaa);
            match crate::client::ChainClient::new_watch_only(
                &config,
                alloy::primitives::Address::ZERO,
            )
            .await
            {
                Err(e) if format!("{e:#}").contains("Low integrity") => {}
                Err(e) => return Err(format!("another error: {e:#}")),
                Ok(_) => return Err("the chain client connected".to_string()),
            }
            // So is the artifact reader's.
            let reader = crate::hemi_code::HemiCodeReader::new(&url, 743111, 100, 1 << 20)
                .map_err(|e| e.to_string())?;
            match reader.chain_id_for_tests().await {
                Err(why) if why.contains("Low integrity") => Ok(()),
                other => Err(format!("the reader was not refused: {other:?}")),
            }
        }
        .await;
        let _ = child.kill();
        let _ = child.wait();
        result.unwrap();
    }

    /// This process listening (Medium, this account) is trusted, on either loopback family; a port
    /// nobody listens on is nobody's.
    #[test]
    fn this_accounts_own_listener_is_trusted() {
        for addr in [
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        ] {
            let l = std::net::TcpListener::bind(addr).unwrap();
            let target = l.local_addr().unwrap();
            let url = format!("http://{target}");
            let guard = ListenerGuard::for_url("[chain] rpc_url", &url, &[])
                .unwrap()
                .unwrap();
            match guard.look() {
                Look::Trusted(ls) => {
                    assert!(ls.iter().any(|l| l.pid == std::process::id()), "{ls:?}");
                    assert!(guard.check().is_ok());
                    assert!(guard.describe(&Look::Trusted(ls)).contains("this account"));
                }
                other => panic!("{target}: {other:?}"),
            }
            drop(l);
            assert_eq!(guard.look(), Look::Nobody { v6: false }, "{target}");
        }
    }

    /// Live: this test process is no service's, and of the host's listeners whose token this
    /// account cannot read, each one the service manager names runs as an account this PC knows.
    /// Counts only are printed.
    #[test]
    fn the_service_manager_names_unread_service_listeners() {
        assert_eq!(sys::service_of(std::process::id()), None);
        let listening = sys::listening().unwrap();
        let mut pids: Vec<u32> = listening.iter().map(|(_, p)| *p).collect();
        pids.sort_unstable();
        pids.dedup();
        let (mut unread, mut named, mut trusted) = (0, 0, 0);
        let me = sys::own_sid().unwrap();
        for pid in pids {
            if sys::token_of(pid).is_some() {
                continue;
            }
            unread += 1;
            if let Some((name, account)) = sys::service_of(pid) {
                named += 1;
                let sid = service_start_sid(&account, |a| sys::account_sid(a).ok())
                    .unwrap_or_else(|| panic!("service {name}: start name {account:?} unknown"));
                let l = Listener {
                    pid,
                    local: listening.iter().find(|(_, p)| *p == pid).unwrap().0,
                    worker: false,
                    token: None,
                    service: Some((name, sid)),
                };
                if judge(&l, &me, &ListenerPolicy::default()).is_ok() {
                    trusted += 1;
                }
            }
        }
        eprintln!(
            "listening processes whose token this account cannot read: {unread}; named by the \
             service manager: {named}; of those trusted with no configuration: {trusted}"
        );
    }
}
