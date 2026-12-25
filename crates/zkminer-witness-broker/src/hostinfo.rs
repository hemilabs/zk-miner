//! Host facts the broker reads before its sandbox is applied (after it, netlink sockets and files
//! outside the Landlock paths are denied), for its own second-layer floor: the DNS servers
//! (`/etc/resolv.conf` unless `[dns] servers` is set; denied as destinations) and netguard's facts
//! about the host — the prefixes they refuse (connected prefixes and on-link routes, the IPv6
//! site, routes off the default path, the host's DNS servers) and its own addresses (the public NAT
//! ones included), gathered with the config's `[egress]` options. The broker resolves no names
//! (the miner's connector does).
//!
//! The miner sends its own view with `ControlRequest::RefreshPrefixes` ([`refresh_message`]: its
//! facts, gathered with its `[egress]` options, plus its `[egress] deny_cidrs`). The broker keeps
//! the **union** of what it read at startup and the latest refresh (review r2 B2): a refresh adds
//! to its floor and never takes away what its own options found. The authoritative admission is
//! the miner's connector, with the miner's facts and deny CIDRs.
//!
//! **A long list.** A control frame holds 64 KiB and the broker ends its channel on a longer one,
//! so a list of more than [`REFRESH_ENTRIES_PER_FRAME`] entries travels in parts ([`refresh_parts`])
//! that the broker applies as one list, unchanged. A list above [`MAX_REFRESH_ENTRIES`] is not sent
//! at all: the miner sends [`refuse_everything`] in its place, so the broker's second layer refuses
//! every connection until the host's list is shorter. Nothing in between: a list is never trimmed
//! or summarised, which could leave the broker refusing less than the miner's facts do.

use std::io;
use std::net::IpAddr;

use zkminer_netguard::FactsOptions;
use zkminer_witness::ipc::{
    ControlRequest, IpPrefix, MAX_REFRESH_ENTRIES, REFRESH_ENTRIES_PER_FRAME,
};

use crate::config::{BrokerConfig, HostFacts};
use crate::dns::system_servers;
use crate::hooks::EgressHooks;

impl HostFacts {
    /// Blocking: picks the DNS servers and reads netguard's facts about the host.
    pub fn gather(cfg: &BrokerConfig, egress: &dyn EgressHooks) -> io::Result<Self> {
        let dns_servers = if cfg.dns.servers.is_empty() {
            system_servers()
        } else {
            cfg.dns.servers.clone()
        };
        let net = egress.host_facts(&cfg.facts_options)?;
        Ok(Self {
            dns_servers,
            ..Self::from_netguard(&net)
        })
    }

    /// The broker's view of netguard's facts `net`: every prefix they refuse, the own addresses
    /// and the host's DNS servers (no resolver servers).
    pub fn from_netguard(net: &zkminer_netguard::HostFacts) -> Self {
        Self {
            connected: net.refused_prefixes(),
            own_addresses: net.own_addresses().to_vec(),
            dns_servers: Vec::new(),
            resolvers: net.resolvers().to_vec(),
        }
    }
}

/// Every address assigned to an interface of this host (netguard's
/// [`zkminer_netguard::HostFacts::gather_with`] without public-address discovery, sorted).
pub fn own_addresses() -> io::Result<Vec<IpAddr>> {
    let opts = FactsOptions {
        discover_public_addresses: false,
        ..FactsOptions::default()
    };
    Ok(zkminer_netguard::HostFacts::gather_with(&opts)?
        .own_addresses()
        .to_vec())
}

/// Miner side: the `RefreshPrefixes` message for the host's current facts, gathered with `opts`
/// (the miner's `[egress]` options): every prefix they refuse, the miner's `[egress]`
/// `deny_cidrs` (`deny`), and the own addresses.
pub fn refresh_message(
    egress: &dyn EgressHooks,
    opts: &FactsOptions,
    deny: &[zkminer_netguard::Prefix],
) -> io::Result<ControlRequest> {
    Ok(refresh_message_for(&egress.host_facts(opts)?, deny))
}

/// The `RefreshPrefixes` message for `facts` and the miner's deny CIDRs `deny` (sent as refused
/// prefixes: the broker's second layer refuses them like a connected network), as one message
/// whatever its length: [`refresh_parts`] makes the frames it is sent in.
pub fn refresh_message_for(
    facts: &zkminer_netguard::HostFacts,
    deny: &[zkminer_netguard::Prefix],
) -> ControlRequest {
    let (prefixes, own_addresses) = refresh_lists(facts, deny);
    ControlRequest::RefreshPrefixes {
        prefixes,
        own_addresses,
        part: 0,
        more: false,
    }
}

/// What a refresh for `facts` and the miner's deny CIDRs `deny` carries: every prefix they refuse
/// (each once) and the own addresses.
pub fn refresh_lists(
    facts: &zkminer_netguard::HostFacts,
    deny: &[zkminer_netguard::Prefix],
) -> (Vec<IpPrefix>, Vec<IpAddr>) {
    let wire = |p: &zkminer_netguard::Prefix| IpPrefix {
        addr: p.addr,
        len: p.len,
    };
    let mut seen = std::collections::HashSet::new();
    let prefixes = facts
        .refused_prefixes()
        .iter()
        .chain(deny)
        .map(wire)
        .filter(|p| seen.insert(*p))
        .collect();
    (prefixes, facts.own_addresses().to_vec())
}

/// A refresh with more entries than the broker takes ([`MAX_REFRESH_ENTRIES`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{entries} prefixes and addresses, more than the {MAX_REFRESH_ENTRIES} the broker takes")]
pub struct RefreshTooLong {
    pub entries: usize,
}

/// The `RefreshPrefixes` frames that carry `prefixes` and `own_addresses`, in order: one frame for
/// a list of at most [`REFRESH_ENTRIES_PER_FRAME`] entries, else parts of that many (the prefixes
/// first), every one within a control frame's limit. Nothing is left out or changed.
pub fn refresh_parts(
    prefixes: Vec<IpPrefix>,
    own_addresses: Vec<IpAddr>,
) -> Result<Vec<ControlRequest>, RefreshTooLong> {
    let entries = prefixes.len() + own_addresses.len();
    if entries > MAX_REFRESH_ENTRIES {
        return Err(RefreshTooLong { entries });
    }
    let frames = entries.div_ceil(REFRESH_ENTRIES_PER_FRAME).max(1);
    let (mut prefixes, mut own) = (prefixes.into_iter(), own_addresses.into_iter());
    Ok((0..frames)
        .map(|part| {
            let p: Vec<IpPrefix> = prefixes.by_ref().take(REFRESH_ENTRIES_PER_FRAME).collect();
            let o = own
                .by_ref()
                .take(REFRESH_ENTRIES_PER_FRAME - p.len())
                .collect();
            ControlRequest::RefreshPrefixes {
                prefixes: p,
                own_addresses: o,
                part: part as u32,
                more: part + 1 < frames,
            }
        })
        .collect())
}

/// The refresh that makes the broker's floor refuse every address, IPv4 and IPv6: what the miner
/// sends while its own list is too long to send ([`RefreshTooLong`]). The broker's second layer
/// then refuses every socket it is handed, so no fetch goes out until a list that fits replaces
/// it; refusing less than the miner's facts was the alternative.
pub fn refuse_everything() -> (Vec<IpPrefix>, Vec<IpAddr>) {
    let all = |addr: IpAddr| IpPrefix { addr, len: 0 };
    (
        vec![
            all(std::net::Ipv4Addr::UNSPECIFIED.into()),
            all(std::net::Ipv6Addr::UNSPECIFIED.into()),
        ],
        Vec::new(),
    )
}

#[cfg(test)]
mod tests {
    use zkminer_witness::ipc::{encode_control, ControlMessage, MAX_CONTROL_BYTES};

    use super::*;

    #[test]
    fn loopback_is_an_own_address() {
        let a = super::own_addresses().unwrap();
        assert!(a.contains(&"127.0.0.1".parse().unwrap()), "{a:?}");
    }

    /// `n` on-link /64s, as a router advertising prefixes (or a route per container network) makes
    /// them: long spellings, nothing that shortens.
    fn on_link(n: u32) -> Vec<zkminer_netguard::Prefix> {
        (0..n)
            .map(|i| {
                let net = 0xfd12_3456_789a_0000_u64 | u64::from(0x1000 + i);
                zkminer_netguard::Prefix::new(
                    IpAddr::V6(std::net::Ipv6Addr::from(u128::from(net) << 64)),
                    64,
                )
            })
            .collect()
    }

    fn lists_of(parts: &[ControlRequest]) -> (Vec<IpPrefix>, Vec<IpAddr>) {
        let (mut prefixes, mut own) = (Vec::new(), Vec::new());
        for (i, part) in parts.iter().enumerate() {
            let ControlRequest::RefreshPrefixes {
                prefixes: p,
                own_addresses: o,
                part: n,
                more,
            } = part
            else {
                panic!("{part:?}");
            };
            assert_eq!((*n as usize, *more), (i, i + 1 < parts.len()));
            prefixes.extend(p);
            own.extend(o);
        }
        (prefixes, own)
    }

    /// The miner's refresh for a host with 3,000 on-link routes was one 110 KiB frame, which the
    /// broker refused by its header, ending its control channel and with it the broker. It is
    /// sent in frames the broker reads, and they carry the same list.
    #[test]
    fn a_long_refresh_is_sent_in_frames_the_broker_reads() {
        let own: Vec<IpAddr> = (0..40u32)
            .map(|i| {
                IpAddr::V6(std::net::Ipv6Addr::from(
                    (0x2001_0db8_u128 << 96) | u128::from(i),
                ))
            })
            .collect();
        let facts = zkminer_netguard::HostFacts::new(on_link(3_000), own.clone());
        let deny = [
            "203.0.113.0/24".parse().unwrap(),
            // Listed twice (the facts refuse it too): sent once.
            on_link(1)[0],
        ];
        let whole = refresh_message_for(&facts, &deny);
        assert!(
            encode_control(&ControlMessage { id: 1, body: whole }).len()
                > MAX_CONTROL_BYTES as usize,
            "the list this test is about does not fit one frame"
        );
        let (prefixes, own_addresses) = refresh_lists(&facts, &deny);
        assert!(prefixes.len() > 3_000 && own_addresses.len() == 40);
        let twice = IpPrefix {
            addr: deny[1].addr,
            len: deny[1].len,
        };
        assert_eq!(prefixes.iter().filter(|p| **p == twice).count(), 1);
        let parts = refresh_parts(prefixes.clone(), own_addresses.clone()).unwrap();
        assert_eq!(
            parts.len(),
            (prefixes.len() + 40).div_ceil(REFRESH_ENTRIES_PER_FRAME)
        );
        assert!(parts.len() >= 4);
        for part in &parts {
            let len = encode_control(&ControlMessage {
                id: u64::MAX,
                body: part.clone(),
            })
            .len();
            assert!(len <= MAX_CONTROL_BYTES as usize, "{len}");
        }
        assert_eq!(lists_of(&parts), (prefixes, own_addresses));
    }

    #[test]
    fn a_short_refresh_is_one_frame_and_an_empty_one_too() {
        for (p, o) in [(0, 0), (1, 0), (0, 3), (REFRESH_ENTRIES_PER_FRAME - 3, 3)] {
            let prefixes: Vec<IpPrefix> = on_link(p as u32)
                .iter()
                .map(|p| IpPrefix {
                    addr: p.addr,
                    len: p.len,
                })
                .collect();
            let own = vec![IpAddr::from([192, 0, 2, 1]); o];
            let parts = refresh_parts(prefixes.clone(), own.clone()).unwrap();
            assert_eq!(parts.len(), 1, "{p} prefixes, {o} addresses");
            assert_eq!(lists_of(&parts), (prefixes, own));
        }
    }

    /// A list the broker does not take is not trimmed to one it does.
    #[test]
    fn a_refresh_above_the_brokers_limit_is_not_sent() {
        let prefixes: Vec<IpPrefix> = on_link(MAX_REFRESH_ENTRIES as u32)
            .iter()
            .map(|p| IpPrefix {
                addr: p.addr,
                len: p.len,
            })
            .collect();
        assert_eq!(
            refresh_parts(prefixes.clone(), Vec::new()).unwrap().len(),
            MAX_REFRESH_ENTRIES / REFRESH_ENTRIES_PER_FRAME
        );
        assert_eq!(
            refresh_parts(prefixes, vec![IpAddr::from([192, 0, 2, 1])]),
            Err(RefreshTooLong {
                entries: MAX_REFRESH_ENTRIES + 1
            })
        );
    }

    /// What is sent instead refuses every address, in either family and in every spelling of an
    /// IPv4 address, as netguard's floor reads the prefixes.
    #[test]
    fn refusing_everything_refuses_every_address() {
        let (prefixes, own) = refuse_everything();
        assert!(own.is_empty());
        let connected: Vec<zkminer_netguard::Prefix> = prefixes
            .iter()
            .map(|p| {
                assert!(p.is_valid());
                zkminer_netguard::Prefix::new(p.addr, p.len)
            })
            .collect();
        let facts = zkminer_netguard::HostFacts::new(connected, Vec::new());
        for ip in [
            "1.1.1.1",
            "8.8.8.8",
            "203.0.113.9",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:1.1.1.1",
            "64:ff9b::808:808",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(
                facts.connected().iter().any(|p| p.contains(ip)),
                "{ip} is not refused"
            );
            assert!(
                zkminer_netguard::admit(zkminer_netguard::NetMode::Public, ip, &facts, &[])
                    .is_err(),
                "{ip} is admitted"
            );
        }
    }
}
